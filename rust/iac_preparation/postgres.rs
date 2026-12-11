use ::postgres::{Client, GenericClient, IsolationLevel, Transaction};

use super::*;
use crate::{postgres_worker::Job, preparation::postgres::event};

pub(crate) fn plan(db: &mut impl GenericClient, finding: &str) -> Result<Option<Target>, Error> {
    Ok(assess_target(db, finding)?.target)
}

pub(crate) fn assess_target(
    db: &mut impl GenericClient,
    finding: &str,
) -> Result<TargetAssessment, Error> {
    let Some(row) = db.query_opt(
        "SELECT a.id,a.data,f.data FROM findings f JOIN assets a ON a.id=f.asset_id
         WHERE f.id=$1 AND f.active=1 AND a.kind='image'",
        &[&finding],
    )?
    else {
        return Ok(TargetAssessment::default());
    };
    let image_id: &str = row.try_get(0)?;
    let records = db
        .query(&trace_sql("$1"), &[&image_id])?
        .into_iter()
        .map(|r| {
            Ok((
                r.try_get(0)?,
                r.try_get(1)?,
                r.try_get(2)?,
                r.try_get(3)?,
                r.try_get(4)?,
                r.try_get(5)?,
                r.try_get(6)?,
                r.try_get(7)?,
                r.try_get(8)?,
                r.try_get(9)?,
                r.try_get(10)?,
            ))
        })
        .map(|row: Result<_, ::postgres::Error>| row.map_err(Into::into));
    target_from_records(row.try_get(1)?, row.try_get(2)?, records)
}

fn upstream_proof(
    db: &mut impl GenericClient,
    target: &Target,
    fixed: &str,
) -> Result<Option<Proof>, Error> {
    let records = db.query(
        "SELECT c.id,c.data,a.id,a.data FROM changes c
         JOIN audit a ON a.id=(SELECT check_row.id FROM audit check_row
             WHERE check_row.change_id=c.id AND check_row.kind='check'
               AND check_row.data::jsonb->>'label'='Upstream image rescan' ORDER BY check_row.id DESC LIMIT 1)
         WHERE c.strategy='iac-image' AND c.status IN ('awaiting_approval','approved','monitoring','deployed')
           AND c.data::jsonb#>>'{plan,fixed}'=$1 AND c.data::jsonb#>>'{plan,platform}'=$2
           AND c.data::jsonb#>>'{finding,advisory}'=$3 AND c.data::jsonb#>>'{finding,type}'=$4
           AND c.data::jsonb#>>'{finding,package}'=$5 ORDER BY a.id DESC",
        &[&fixed,&target.platform,&text(&target.finding,"advisory"),&text(&target.finding,"type"),&text(&target.finding,"package")],
    )?.into_iter().map(|r| Ok((r.try_get(0)?,r.try_get(1)?,r.try_get(2)?,r.try_get(3)?)))
        .map(|row: Result<_, ::postgres::Error>| row.map_err(Into::into));
    proof_from_records(target, fixed, records)
}

pub(crate) fn replacements(db: &mut Client, target: &Target) -> Result<Vec<String>, Error> {
    let rows = db.query(
        "SELECT DISTINCT data::jsonb#>>'{plan,fixed}' AS image FROM changes
         WHERE strategy='iac-image' AND jsonb_typeof(data::jsonb#>'{plan,fixed}')='string'
           AND data::jsonb#>>'{plan,platform}'=$1 AND data::jsonb#>>'{finding,type}'=$2
           AND data::jsonb#>>'{finding,advisory}'=$3 AND data::jsonb#>>'{finding,package}'=$4 ORDER BY image",
        &[&target.platform,&text(&target.finding,"type"),&text(&target.finding,"advisory"),&text(&target.finding,"package")],
    )?;
    let mut found = Vec::new();
    for row in rows {
        let candidate: String = row.try_get(0)?;
        if upstream_proof(db, target, &candidate)?.is_some() {
            found.push(candidate);
            if found.len() == 50 {
                break;
            }
        }
    }
    Ok(found)
}

pub(crate) fn enqueue(
    tx: &mut Transaction<'_>,
    finding: &str,
    fixed: &str,
    actor: &str,
) -> Result<Option<String>, Error> {
    if tx
        .query_opt(
            "SELECT id FROM findings WHERE id=$1 FOR UPDATE",
            &[&finding],
        )?
        .is_none()
    {
        return Ok(None);
    }
    let Some(target) = plan(tx, finding)? else {
        return Ok(None);
    };
    if replacement_reference(&target, fixed).is_none() {
        return Ok(None);
    }
    let proof = upstream_proof(tx, &target, fixed)?;
    let snapshot = preparation_data(&target, fixed, proof.as_ref());
    let data = snapshot.to_string();
    if let Some(row) = tx.query_opt(
        "SELECT id FROM changes WHERE finding_id=$1 AND asset_id=$2 AND strategy='iac-image'
         AND status IN ('queued','patching','verifying','awaiting_approval','approved','monitoring','deployed')
         AND data::jsonb->>'native_iac_preparation'='true' AND data::jsonb->>'revision'=$3
         AND data::jsonb->'plan'=$4::text::jsonb->'plan'
         AND data::jsonb->'finding'=$4::text::jsonb->'finding' ORDER BY created_at DESC LIMIT 1",
        &[&finding,&target.repository_id,&target.revision,&data],
    )? {return Ok(Some(row.try_get(0)?));}
    let id = random::<12>()?;
    tx.execute(
        "INSERT INTO changes(id,asset_id,finding_id,status,created_at,strategy,data)
         VALUES ($1,$2,$3,'queued',to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00','iac-image',$4)",
        &[&id,&target.repository_id,&finding,&data],
    )?;
    let mut payload = json!({"id":id});
    let transport = place_job(
        &crate::database::read::Connection::borrowed_generic(tx),
        &target.repository_id,
        &snapshot,
        &mut payload,
        true,
    )?;
    crate::queue::enqueue_postgres(
        tx,
        &transport,
        "prepare-iac-image",
        &payload.to_string(),
        now()?,
    )?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Infrastructure image pin queued.","actor":actor}),
    )?;
    Ok(Some(id))
}

fn snapshot(
    tx: &mut Transaction<'_>,
    finding: &str,
    fixed: &str,
    expected: &Value,
) -> Result<Option<Candidate>, Error> {
    let Some(target) = plan(tx, finding)? else {
        return Ok(None);
    };
    let prior = if expected["upstream_proof"].is_null() {
        None
    } else {
        let Some(proof) = upstream_proof(tx, &target, fixed)? else {
            return Ok(None);
        };
        Some(proof)
    };
    Ok(
        matches_preparation(&target, fixed, prior.as_ref(), expected)
            .then_some(Candidate { target, prior }),
    )
}

pub(crate) fn retry_data(
    tx: &mut Transaction<'_>,
    finding: &str,
    asset: &str,
    previous: &Value,
) -> Result<Option<Value>, Error> {
    let fixed = text(&previous["plan"], "fixed");
    Ok(
        snapshot(tx, finding, fixed, previous)?.and_then(|candidate| {
            (candidate.target.repository_id == asset)
                .then(|| preparation_data(&candidate.target, fixed, candidate.prior.as_ref()))
        }),
    )
}

pub(crate) fn independent_target(
    db: &mut impl GenericClient,
    finding: &str,
    asset: &str,
    data: &Value,
) -> Result<Option<Target>, Error> {
    Ok(plan(db, finding)?.filter(|target| matches_independent_trace(target, asset, data)))
}

fn checkout(
    db: &mut Client,
    target: &Target,
) -> Result<Option<crate::remote_git::Checkout>, &'static str> {
    if !target.repository.is_empty() {
        return Ok(None);
    }
    let rows = db
        .query(
            "SELECT data FROM inventory_connections WHERE kind='repository'
             AND data::jsonb#>>'{last_discovery,asset_id}'=$1 AND data::jsonb->>'target'=$2
             AND coalesce(data::jsonb->>'subdirectory','')=coalesce($3::text,'')
             AND coalesce(data::jsonb->>'branch','')=coalesce($4::text,'') LIMIT 2",
            &[
                &target.repository_id,
                &target.source_url,
                &target.scope,
                &target.branch,
            ],
        )
        .and_then(|rows| {
            rows.into_iter()
                .map(|row| row.try_get(0))
                .collect::<Result<Vec<String>, _>>()
        })
        .map_err(|_| CHECKOUT_SETTINGS)?;
    checked_checkout(target, &rows, |settings| {
        crate::remote_git::checkout_postgres(db, settings)
    })
}

pub(crate) fn reconstruct_candidate(
    db: &mut Client,
    target: &Target,
    data: &Value,
) -> Result<(), &'static str> {
    let checkout = checkout(db, target)?;
    let patch = argo_patch_postgres(db, target, text(&data["plan"], "fixed"), checkout.as_ref())?;
    reconstruct_at(target, data, checkout.as_ref(), patch)
}

fn argo_patch_postgres(
    db: &mut Client,
    target: &Target,
    fixed: &str,
    checkout: Option<&crate::remote_git::Checkout>,
) -> Result<Option<ArgoPatch>, &'static str> {
    let db = std::cell::RefCell::new(db);
    let resolve =
        |reference: &str| crate::secrets::bundle_postgres(&mut **db.borrow_mut(), reference);
    if target.argo_helm_pin.is_object() {
        argo_helm_patch(target, fixed, checkout, resolve, |baseline| {
            crate::kubernetes::observe_argo_chart_baseline_postgres(&mut db.borrow_mut(), baseline)
        })
        .map(Some)
    } else {
        argo_patch(target, fixed, checkout, resolve)
    }
}

pub(crate) fn independent_scan(
    db: &mut Client,
    target: &Target,
    data: &Value,
) -> Result<(), &'static str> {
    rescan_candidate(target, data, |target, reference, fixed| {
        scan_candidate(db, target, reference, fixed)
    })
}

fn scan_candidate(
    db: &mut Client,
    target: &Target,
    reference: &str,
    fixed: &str,
) -> Result<Value, &'static str> {
    if target.argo_helm_pin.is_object() {
        crate::registry_scan::assess_commit_tags_postgres(
            db,
            &target.observed_image,
            &target.current,
            fixed,
            &target.platform,
            &target.finding,
        )
    } else {
        crate::registry_scan::assess_upstream_postgres(
            db,
            reference,
            fixed,
            &target.platform,
            &target.finding,
        )
    }
}

pub(crate) fn process(db: &mut Client, job: &Job) -> Result<&'static str, Error> {
    const STALE: &str =
        "The deployment trace or upstream scan evidence changed. Refresh inventory and retry.";
    let mut tx = db.transaction()?;
    let Some(id) = job.payload["id"].as_str().filter(|id| hex_id(id, 24)) else {
        let status = finish(
            &mut tx,
            job,
            Some("Invalid infrastructure patch job."),
            "failed",
        )?;
        tx.commit()?;
        return Ok(status);
    };
    let row = tx.query_opt(
        "SELECT finding_id,status,data,asset_id FROM changes WHERE id=$1 AND strategy='iac-image'
         AND data::jsonb->>'native_iac_preparation'='true' AND status IN ('queued','patching','verifying') FOR UPDATE",
        &[&id],
    )?;
    let Some(row) = row else {
        let status = finish(&mut tx, job, None, "superseded")?;
        tx.commit()?;
        return Ok(status);
    };
    if !job.renew(&mut tx, now()?)? {
        return Ok("lease_lost");
    }
    if row.try_get::<_, &str>(1)? == "queued" {
        transition(
            &mut tx,
            id,
            "patching",
            "Checking the committed Deployment and the pinned upstream image.",
        )?;
    }
    let finding: &str = row.try_get(0)?;
    let stored: &str = row.try_get(2)?;
    let asset: &str = row.try_get(3)?;
    let mut data: Value = serde_json::from_str(stored)?;
    let fixed = text(&data["plan"], "fixed").to_owned();
    let candidate = snapshot(&mut tx, finding, &fixed, &data)?
        .filter(|candidate| candidate.target.repository_id == asset);
    let placed = job_placement_matches(
        &crate::database::read::Connection::borrowed_generic(&mut tx),
        asset,
        &data,
        &job.payload,
        job.transport(),
    )?;
    tx.commit()?;
    let output = if !placed {
        Err(WORKER_CHANGED)
    } else {
        candidate.ok_or(STALE).and_then(|candidate| {
            let checkout = checkout(db, &candidate.target)?;
            let patch = argo_patch_postgres(db, &candidate.target, &fixed, checkout.as_ref())?;
            assess(
                candidate,
                &fixed,
                checkout.as_ref(),
                patch,
                |target, reference, pin| scan_candidate(db, target, reference, pin),
            )
        })
    };
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()?;
    if tx.query_opt("SELECT id FROM changes WHERE id=$1 AND status IN ('patching','verifying') AND data=$2 FOR UPDATE",&[&id,&stored])?.is_none() {
        let status=finish(&mut tx,job,None,"superseded")?;
        tx.commit()?;
        return Ok(status);
    }
    let output = match output {
        Ok(pair)
            if snapshot(&mut tx, finding, &fixed, &data)?
                .is_some_and(|candidate| candidate.target.repository_id == asset) =>
        {
            Ok(pair)
        }
        Ok(_) => Err(STALE),
        error => error,
    };
    if let Err(reason) = output {
        let status = finish(&mut tx, job, Some(reason), "failed")?;
        if status == "failed" {
            transition(&mut tx, id, "failed", reason)?;
        }
        tx.commit()?;
        return Ok(status);
    }
    if !job.finish(&mut tx, now()?, None)? {
        return Ok("lease_lost");
    }
    transition(
        &mut tx,
        id,
        "verifying",
        "The candidate changes only the traced container image pin.",
    )?;
    let check = assessment_fields(
        &mut data,
        output.expect("successful assessment has upstream evidence"),
    );
    tx.execute(
        "UPDATE changes SET data=$2 WHERE id=$1",
        &[&id, &data.to_string()],
    )?;
    event(&mut tx, id, "check", pin_check(&data))?;
    event(&mut tx, id, "check", check)?;
    transition(
        &mut tx,
        id,
        "awaiting_approval",
        "Committed image pin and upstream scan verified. Review the infrastructure patch.",
    )?;
    tx.commit()?;
    Ok("complete")
}

fn finish(
    tx: &mut Transaction<'_>,
    job: &Job,
    failure: Option<&str>,
    status: &'static str,
) -> Result<&'static str, Error> {
    Ok(if job.finish(tx, now()?, failure)? {
        status
    } else {
        "lease_lost"
    })
}

fn transition(tx: &mut Transaction<'_>, id: &str, status: &str, note: &str) -> Result<(), Error> {
    tx.execute("UPDATE changes SET status=$2 WHERE id=$1", &[&id, &status])?;
    event(tx, id, "transition", json!({"to":status,"note":note}))
}
