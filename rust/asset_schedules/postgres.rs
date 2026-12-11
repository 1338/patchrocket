use super::*;
use crate::{postgres_worker::Job, worker::now as epoch};
use ::postgres::{Client, GenericClient, Transaction};

const IDLE: &str = "s.lease_until<=$2 AND NOT EXISTS (SELECT 1 FROM rust_jobs j
    WHERE j.kind='scan-asset' AND j.payload::jsonb->>'id'=s.id AND j.finished_at IS NULL)";
const NATIVE: &str = "s.data::jsonb->>'native'='true'";
const ELIGIBLE_ASSET: &str =
    "EXISTS(SELECT 1 FROM assets a WHERE a.id=s.id AND a.kind IN ('image','repository'))";

pub(crate) fn data(db: &mut Client, id: &str, page: i64) -> Result<Value, Error> {
    let offset = (page.clamp(1, 100_000) - 1) * 25;
    let rows=db.query("SELECT a.id,a.kind,a.name,s.interval_seconds,s.next_at,s.lease_until,s.data,
        EXISTS(SELECT 1 FROM rust_jobs j WHERE j.kind='scan-asset' AND j.payload::jsonb->>'id'=s.id AND j.finished_at IS NULL)
        FROM scan_schedules s JOIN assets a ON a.id=s.id ORDER BY s.next_at,a.id LIMIT 26 OFFSET $1",&[&offset])?
        .into_iter().map(|row| {
            let meta=serde_json::from_str::<Value>(row.try_get(6)?).unwrap_or_default();
            Ok::<_,Error>(json!({"id":row.try_get::<_,String>(0)?,"kind":row.try_get::<_,String>(1)?,"name":row.try_get::<_,String>(2)?,
                "minutes":row.try_get::<_,i64>(3)?/60,"next":row.try_get::<_,i64>(4)?,"lease":row.try_get::<_,i64>(5)?,
                "active":row.try_get::<_,bool>(7)?,"native":meta["native"],"outcome":meta["outcome"],"failure":meta["failure_reason"]}))
        }).collect::<Result<Vec<_>,_>>()?;
    let at = epoch();
    let selected=db.query_opt(&format!("SELECT a.id,a.kind,a.name,coalesce(s.interval_seconds/60,60),
        coalesce(s.data::jsonb->>'native' IS DISTINCT FROM 'true' AND {IDLE},false) FROM assets a
        LEFT JOIN scan_schedules s ON s.id=a.id WHERE a.id=$1 AND a.kind IN ('repository','image')"),&[&id,&at])?
        .map(|row|Ok::<_,Error>(json!({"id":row.try_get::<_,String>(0)?,"kind":row.try_get::<_,String>(1)?,"name":row.try_get::<_,String>(2)?,
            "identity":null,"minutes":row.try_get::<_,i64>(3)?,"adoptable":row.try_get::<_,bool>(4)?}))).transpose()?;
    let mut result = schedule_data(rows, selected, page, at);
    result["scheduler"] = scheduler_summary(db, at)?;
    result["queue_available"] = json!(true);
    Ok(result)
}

pub(crate) fn scheduler_summary(db: &mut impl GenericClient, at: i64) -> Result<Value, Error> {
    let row = db.query_one(
        &format!(
            "SELECT count(*), min(next_at) FROM scan_schedules s WHERE {NATIVE} AND {IDLE}
        AND next_at<=$1 AND {ELIGIBLE_ASSET}"
        ),
        &[&at, &at],
    )?;
    let due: i64 = row.try_get(0)?;
    let oldest: Option<i64> = row.try_get(1)?;
    Ok(
        json!({"due_count":due,"oldest_due":oldest,"latest":queue::scheduler::latest(db,"scan-scheduler")?}),
    )
}

pub(crate) fn save(tx: &mut Transaction<'_>, form: &Form, actor: &str) -> Result<bool, Error> {
    let at = epoch();
    if form.action == "retry" {
        return retry(tx, &form.asset, at, actor);
    }
    let adopted_minutes: Option<i64> = if form.action == "adopt" {
        tx.query_opt(&format!("UPDATE scan_schedules s SET data=jsonb_set(s.data::jsonb,'{{native}}','true'::jsonb)::text
            WHERE s.id=$1 AND s.data::jsonb->>'native' IS DISTINCT FROM 'true' AND {IDLE} AND {ELIGIBLE_ASSET}
            RETURNING interval_seconds/60"), &[&form.asset,&at])?.map(|row| row.try_get(0)).transpose()?
    } else {
        None
    };
    let changed=match form.action.as_str() {
        "save" if (5..=43200).contains(&form.minutes)=>tx.execute(&format!("INSERT INTO scan_schedules AS s
            (id,next_at,lease_until,interval_seconds,data)
            SELECT id,$2,0,$3,'{{\"native\":true}}' FROM assets WHERE id=$1 AND kind IN ('image','repository')
            ON CONFLICT(id) DO UPDATE SET interval_seconds=excluded.interval_seconds,
            data=(s.data::jsonb || excluded.data::jsonb)::text WHERE {IDLE}"),&[&form.asset,&at,&(form.minutes*60)])?,
        "remove"=>tx.execute(&format!("DELETE FROM scan_schedules s WHERE id=$1 AND {NATIVE} AND {IDLE}"),&[&form.asset,&at])?,
        "adopt"=>u64::from(adopted_minutes.is_some()),
        _=>0,
    };
    if changed == 1 {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,'asset_scan_schedule_changed',$2,$3,$4)",
            &[
                &crate::auth::random_hex::<16>()?,
                &actor,
                &at,
                &schedule_event(form, adopted_minutes),
            ],
        )?;
    }
    Ok(changed == 1)
}

pub(crate) fn enqueue_due(db: &mut Client, at: i64, limit: i64) -> Result<usize, Error> {
    let mut tx = db.transaction()?;
    let queued = enqueue_due_in(&mut tx, at, limit, "Scheduler")?;
    tx.commit()?;
    Ok(queued)
}

pub(crate) fn enqueue_due_in(
    tx: &mut Transaction<'_>,
    at: i64,
    limit: i64,
    actor: &str,
) -> Result<usize, Error> {
    let rows = tx.query(
        &format!(
            "SELECT id FROM scan_schedules s WHERE {NATIVE} AND {IDLE}
        AND next_at<=$1 AND {ELIGIBLE_ASSET}
        ORDER BY next_at,id LIMIT $3 FOR UPDATE SKIP LOCKED"
        ),
        &[&at, &at, &limit],
    )?;
    let mut queued = 0;
    for row in rows {
        let id: &str = row.try_get(0)?;
        queued += usize::from(enqueue(tx, id, at, actor)?);
    }
    Ok(queued)
}

pub(crate) fn retry(
    tx: &mut Transaction<'_>,
    id: &str,
    at: i64,
    actor: &str,
) -> Result<bool, Error> {
    let row = tx.query_opt(
        &format!(
            "SELECT s.id FROM scan_schedules s JOIN assets a ON a.id=s.id
        WHERE s.id=$1 AND a.kind IN ('image','repository') AND {NATIVE} AND {IDLE}
         AND s.data::jsonb->>'outcome'='failed' FOR UPDATE OF s"
        ),
        &[&id, &at],
    )?;
    if row.is_none() {
        return Ok(false);
    }
    if !enqueue(tx, id, at, actor)? {
        return Ok(false);
    }
    tx.execute(
        "UPDATE scan_schedules SET next_at=$2 WHERE id=$1",
        &[&id, &at],
    )?;
    Ok(true)
}

fn lock_asset_scan(tx: &mut Transaction<'_>, id: &str) -> Result<(), Error> {
    let key = format!("asset-scan:{id}");
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[&key],
    )?;
    Ok(())
}

fn scan_pending(tx: &mut Transaction<'_>, id: &str) -> Result<bool, Error> {
    Ok(tx.query_one(
        "SELECT EXISTS(SELECT 1 FROM rust_jobs WHERE kind='scan-asset' AND finished_at IS NULL AND payload::jsonb->>'id'=$1)",
        &[&id],
    )?.try_get(0)?)
}

pub(crate) fn queue_once(
    tx: &mut Transaction<'_>,
    id: &str,
    request: &Value,
    actor: &str,
) -> Result<Option<i64>, Error> {
    lock_asset_scan(tx, id)?;
    let row = tx
        .query_opt(
            "SELECT data,kind FROM assets WHERE id=$1 AND kind IN ('image','repository')",
            &[&id],
        )?
        .ok_or("Choose a recorded image or repository.")?;
    let inputs = scan_inputs(&serde_json::from_str(row.try_get(0)?)?, request)?;
    let at = epoch();
    if scan_pending(tx, id)?
        || tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM scan_schedules WHERE id=$1 AND lease_until>$2)",
                &[&id, &at],
            )?
            .try_get::<_, bool>(0)?
    {
        return Ok(None);
    }
    let job = insert_job(
        tx,
        row.try_get(1)?,
        &inputs,
        scan_job_payload(id, &inputs, Some(request)),
        at,
    )?;
    audit_scan(tx, id, job, actor, at, "queued", true)?;
    Ok(Some(job))
}

fn enqueue(tx: &mut Transaction<'_>, id: &str, at: i64, actor: &str) -> Result<bool, Error> {
    lock_asset_scan(tx, id)?;
    if scan_pending(tx, id)? {
        return Ok(false);
    }
    let row = tx.query_one("SELECT data,kind FROM assets WHERE id=$1", &[&id])?;
    let asset: Value = serde_json::from_str(row.try_get(0)?)?;
    let job = insert_job(
        tx,
        row.try_get(1)?,
        &asset,
        scan_job_payload(id, &asset, None),
        at,
    )?;
    tx.execute("UPDATE scan_schedules SET lease_until=$2,data=(data::jsonb || jsonb_build_object('job_id',$3::bigint))::text WHERE id=$1",
        &[&id,&(at+1800),&job])?;
    audit_scan(tx, id, job, actor, at, "queued", false)?;
    Ok(true)
}

pub(crate) fn audit_scan(
    tx: &mut Transaction<'_>,
    asset: &str,
    job: i64,
    actor: &str,
    at: i64,
    outcome: &str,
    manual: bool,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         VALUES ($1,$2,$3,$4,($5::text::jsonb || COALESCE((
            SELECT CASE WHEN kind='scan-linux-host' THEN jsonb_build_object('failure_reason',failure,'worker_pool',payload::jsonb->>'worker_pool','worker_installation',payload::jsonb->>'worker_installation')
                   ELSE jsonb_build_object('cluster_connection',payload::jsonb #> '{manual,cluster_connection}',
                                      'cluster_job',payload::jsonb #> '{manual,cluster_job}',
                                      'image_reference',payload::jsonb #> '{manual,reference}',
                                      'platform',payload::jsonb #> '{manual,platform}',
                                      'docker_target',payload::jsonb #> '{docker_target}',
                                      'worker_installation',payload::jsonb #> '{worker_installation}',
                                      'worker_pool',payload::jsonb #> '{worker_pool}',
                                      'retry_of',payload::jsonb #> '{retry_of}',
                                      'failure_reason',left(failure,500))
                   END
            FROM rust_jobs WHERE id=$6 AND (
                kind='scan-linux-host' AND (failure IS NOT NULL OR payload::jsonb->>'worker_pool' IS NOT NULL)
                OR kind='scan-repository' AND (payload::jsonb->>'worker_pool' IS NOT NULL OR payload::jsonb->>'retry_of' IS NOT NULL)
                OR kind='scan-asset' AND (failure IS NOT NULL OR payload::jsonb #>> '{manual,cluster_job}' IS NOT NULL
                    OR payload::jsonb #> '{docker_target}' IS NOT NULL
                    OR payload::jsonb #>> '{worker_installation}' IS NOT NULL
                    OR payload::jsonb->>'worker_pool' IS NOT NULL))
         ),'{}'::jsonb))::text)",
        &[
            &crate::auth::random_hex::<16>()?,
            &scan_audit_kind(manual),
            &actor,
            &at,
            &scan_event(asset, job, outcome),
            &job,
        ],
    )?;
    Ok(())
}

fn insert_job(
    tx: &mut Transaction<'_>,
    kind: &str,
    asset: &Value,
    mut payload: Value,
    at: i64,
) -> Result<i64, Error> {
    payload["queued_at"] = json!(at);
    let transport = place_asset_scan(
        &crate::database::read::Connection::borrowed_generic(tx),
        kind,
        asset,
        &mut payload,
        true,
    )?;
    Ok(crate::queue::enqueue_postgres(
        tx,
        &transport,
        "scan-asset",
        &payload.to_string(),
        at,
    )?)
}

pub(crate) fn process(db: &mut Client, job: &Job) -> Result<&'static str, Error> {
    let id = job.payload["id"].as_str().unwrap_or_default();
    let key = job.id.to_string();
    let mut tx = db.transaction()?;
    let manual = job.payload["manual"].is_object();
    let current = if manual {
        tx.query_opt(
            "SELECT kind,data FROM assets WHERE id=$1 AND kind IN ('image','repository')",
            &[&id],
        )?
    } else {
        tx.query_opt(
            &format!(
                "SELECT a.kind,a.data FROM scan_schedules s JOIN assets a ON a.id=s.id
          WHERE s.id=$1 AND s.data::jsonb->>'job_id'=$2 AND {NATIVE} FOR UPDATE OF s"
            ),
            &[&id, &key],
        )?
    };
    let Some(row) = current else {
        return superseded(tx, job);
    };
    let kind: &str = row.try_get(0)?;
    let raw: &str = row.try_get(1)?;
    let at = epoch();
    if !job.renew(&mut tx, at)? {
        return Ok("lease_lost");
    }
    if !manual {
        tx.execute(
            "UPDATE scan_schedules SET lease_until=$2 WHERE id=$1",
            &[&id, &(at + 3600)],
        )?;
    }
    tx.commit()?;

    let asset: Value = serde_json::from_str(raw)?;
    let inputs = job_scan_inputs(&asset, &job.payload);
    let mut outcome = match inputs {
        Ok(ref inputs) => scan_asset(db, id, kind, inputs, job)?,
        Err(reason) => Err(reason),
    };
    let mut tx = db.transaction()?;
    if !manual
        && tx
            .query_opt(
                &format!(
                    "SELECT id FROM scan_schedules s WHERE s.id=$1 AND {NATIVE}
        AND s.data::jsonb->>'job_id'=$2 FOR UPDATE"
                ),
                &[&id, &key],
            )?
            .is_none()
    {
        return superseded(tx, job);
    }
    if kind == "image"
        && outcome.is_ok()
        && let Ok(inputs) = &inputs
        && let Err(reason) = image_scan_credential(
            &crate::database::read::Connection::borrowed_transaction(&mut tx),
            inputs,
            &job.payload,
            job.transport(),
            true,
        )?
    {
        outcome = Err(reason);
    }
    let same_asset = tx
        .query_opt(
            "SELECT id FROM assets WHERE id=$1 AND kind=$2 AND data=$3 FOR UPDATE",
            &[&id, &kind, &raw],
        )?
        .is_some();
    if !same_asset {
        outcome = Err("Asset evidence changed while scanning. Retry to use the current evidence.");
    }
    let at = epoch();
    let attempted:String=tx.query_one("SELECT to_char(to_timestamp($1::bigint) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",
        &[&at])?.try_get(0)?;
    let recorded = match outcome {
        Ok(report) => {
            let mut savepoint = tx.transaction()?;
            match record(&mut savepoint, id, raw, &attempted, report) {
                Ok(count) => {
                    savepoint.commit()?;
                    Ok(count)
                }
                Err(_) => {
                    savepoint.rollback()?;
                    Err("Asset scan evidence could not be saved.")
                }
            }
        }
        Err(reason) => Err(reason),
    };
    if !job.finish(&mut tx, epoch(), recorded.as_ref().err().copied())? {
        return Ok("lease_lost");
    }
    let (metadata, status) = match recorded {
        Ok(count) => (
            json!({"native":true,"attempted_at":attempted,"outcome":"passed","findings":count}),
            "complete",
        ),
        Err(reason) => (
            json!({"native":true,"attempted_at":attempted,"outcome":"failed","failure_reason":reason}),
            "failed",
        ),
    };
    audit_scan(&mut tx, id, job.id, "worker", at, status, manual)?;
    if !manual {
        tx.execute(
            "UPDATE scan_schedules SET next_at=$2+interval_seconds,lease_until=0,data=$3 WHERE id=$1",
            &[&id, &at, &metadata.to_string()],
        )?;
    } else if same_asset && inputs.is_ok() && status == "failed" {
        tx.execute(
            "UPDATE assets SET data=(data::jsonb || jsonb_build_object('scan_attempted_at',$2::text,'scan_outcome','failed','scan_failure_reason',$3::text))::text WHERE id=$1",
            &[&id, &attempted, &metadata["failure_reason"].as_str()],
        )?;
    }
    tx.commit()?;
    Ok(status)
}

fn scan_asset(
    db: &mut Client,
    id: &str,
    kind: &str,
    asset: &Value,
    job: &Job,
) -> Result<Result<Evidence, &'static str>, Error> {
    Ok(match kind {
        "repository" => crate::postgres_worker::scan_scheduled_repository(
            db,
            id,
            asset,
            &job.payload,
            job.transport(),
        )?,
        "image" => {
            let credential = match image_scan_credential(
                &crate::database::read::Connection::borrowed_postgres(db),
                asset,
                &job.payload,
                job.transport(),
                false,
            )? {
                Ok(credential) => credential,
                Err(reason) => return Ok(Err(reason)),
            };
            let db = std::cell::RefCell::new(&mut *db);
            scan_image(
                asset,
                credential.as_deref(),
                |settings| registry_scan::scan_postgres(&mut db.borrow_mut(), settings),
                || registry_scan::timeout_postgres(&mut db.borrow_mut()),
            )
        }
        _ => Err("This asset type has no native scan profile."),
    })
}

fn superseded(mut tx: Transaction<'_>, job: &Job) -> Result<&'static str, Error> {
    let saved = job.finish(&mut tx, epoch(), None)?;
    tx.commit()?;
    Ok(if saved { "superseded" } else { "lease_lost" })
}

fn record(
    tx: &mut Transaction<'_>,
    id: &str,
    raw: &str,
    at: &str,
    report: Evidence,
) -> Result<usize, Error> {
    match report {
        Evidence::Infrastructure(report) => {
            crate::infrastructure_scan::record(tx, id, raw, report, at)
        }
        Evidence::Repository(revision, report) => {
            scanner::record_postgres(tx, id, raw, &revision, &report, at)?;
            Ok(report.finding_count())
        }
        Evidence::LocalImage(report) => {
            scanner::record_asset_postgres(tx, id, raw, None, &report, at)?;
            Ok(report.finding_count())
        }
        Evidence::Registry(report) => {
            registry_scan::record_observed_postgres(tx, id, raw, &report, at)?;
            Ok(report.finding_count())
        }
    }
}
