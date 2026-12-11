use ::postgres::{Client, GenericClient, Transaction};

use super::*;

pub(crate) fn plan(db: &mut impl GenericClient, finding: &str) -> Result<Option<Plan>, Failure> {
    let row = db.query_opt(
        "SELECT a.id,a.data,f.data,f.source FROM findings f JOIN assets a ON a.id=f.asset_id
         WHERE f.id=$1 AND f.active=1 AND a.kind='repository'",
        &[&finding],
    )?;
    row.map(|row| {
        plan_from_records(
            row.try_get(0)?,
            row.try_get(1)?,
            row.try_get(2)?,
            row.try_get(3)?,
        )
    })
    .transpose()
    .map(Option::flatten)
}

pub(crate) fn enqueue(
    tx: &mut Transaction<'_>,
    finding: &str,
    actor: &str,
) -> Result<Option<String>, Failure> {
    if tx
        .query_opt(
            "SELECT id FROM findings WHERE id=$1 FOR UPDATE",
            &[&finding],
        )?
        .is_none()
    {
        return Ok(None);
    }
    let Some(plan) = plan(tx, finding)? else {
        return Ok(None);
    };
    if let Some(row) = tx.query_opt(
        "SELECT id FROM changes WHERE finding_id=$1 AND strategy=$2
         AND status IN ('queued','patching','verifying','awaiting_approval','approved','monitoring','deployed')
         AND data::jsonb->>'revision'=$3 AND data::jsonb#>>'{plan,fixed}'=$4
         AND data::jsonb->>'native_preparation'='true' ORDER BY created_at DESC LIMIT 1",
        &[&finding, &plan.strategy, &plan.revision, &plan.fixed],
    )? {
        return Ok(Some(row.try_get(0)?));
    }
    let id = random::<12>()?;
    let data = preparation_data(&plan).to_string();
    tx.execute(
        "INSERT INTO changes(id,asset_id,finding_id,status,created_at,strategy,data)
         VALUES ($1,$2,$3,'queued',to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00',$4,$5)",
        &[&id,&plan.asset,&finding,&plan.strategy,&data],
    )?;
    let mut payload = json!({"id":id});
    let transport = crate::asset_schedules::place_repository_job(
        &crate::database::read::Connection::borrowed_generic(tx),
        &plan.asset,
        &mut payload,
        true,
    )?;
    crate::queue::enqueue_postgres(
        tx,
        &transport,
        "prepare-dependency",
        &payload.to_string(),
        now()?,
    )?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Dependency patch queued.","actor":actor}),
    )?;
    Ok(Some(id))
}

pub(crate) fn settings(db: &mut Client) -> Result<Value, Failure> {
    let Some(row) = db.query_opt("SELECT data FROM operator_settings WHERE id='worker'", &[])?
    else {
        return Ok(json!({"image":"patchrocket-worker:local","network":"none"}));
    };
    Ok(serde_json::from_str(row.try_get(0)?)?)
}

fn timeout(db: &mut Client) -> Result<Duration, Failure> {
    let raw: Option<String> = db
        .query_opt("SELECT data FROM operator_settings WHERE id='scanner'", &[])?
        .map(|row| row.try_get(0))
        .transpose()?;
    scanner::configured_timeout(raw.as_deref())
}

pub(crate) fn verify_candidate(
    db: &mut Client,
    strategy: &str,
    data: &Value,
) -> Result<bool, Failure> {
    verify_candidate_with(&settings(db)?, timeout(db)?, strategy, data)
}

pub(crate) fn retry_data(
    tx: &mut Transaction<'_>,
    finding: &str,
    asset: &str,
    strategy: &str,
    previous: &Value,
) -> Result<Option<Value>, Failure> {
    Ok(plan(tx, finding)?.and_then(|plan| retry_from_plan(&plan, asset, strategy, previous)))
}

pub(crate) fn process(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Failure> {
    let mut tx = db.transaction()?;
    let at = now()?;
    let Some(id) = job.payload["id"].as_str().filter(|id| {
        id.len() == 24
            && id
                .bytes()
                .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
    }) else {
        let saved = job.finish(&mut tx, at, Some("Invalid dependency preparation job."))?;
        tx.commit()?;
        return Ok(if saved { "failed" } else { "lease_lost" });
    };
    let row = tx.query_opt(
        "SELECT finding_id,data,strategy,asset_id FROM changes WHERE id=$1 AND data::jsonb->>'native_preparation'='true'
         AND status IN ('queued','patching','verifying') FOR UPDATE", &[&id],
    )?;
    let Some(row) = row else {
        let saved = job.finish(&mut tx, at, None)?;
        tx.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    };
    if !job.renew(&mut tx, at)? {
        return Ok("lease_lost");
    }
    let finding: String = row.try_get(0)?;
    let raw: String = row.try_get(1)?;
    let strategy: String = row.try_get(2)?;
    let asset: String = row.try_get(3)?;
    let mut data: Value = serde_json::from_str(&raw)?;
    let matches = |plan: &Plan| retry_from_plan(plan, &asset, &strategy, &data).is_some();
    let current = plan(&mut tx, &finding)?.filter(matches);
    let placed = crate::asset_schedules::repository_job_matches(
        &crate::database::read::Connection::borrowed_generic(&mut tx),
        &asset,
        &job.payload,
        job.transport(),
    )?;
    transition(
        &mut tx,
        id,
        "patching",
        "Preparing an isolated dependency patch.",
    )?;
    tx.commit()?;

    let mut checks = Vec::new();
    let mut result = match current {
        _ if !placed => Err("The repository connection or inventory worker changed after preparation was queued. Retry from the current settings.".into()),
        Some(plan) => (|| {
            let config = settings(db)?;
            candidate(&config, timeout(db)?, &plan, &mut checks, || {
                let saved =
                    compatibility::load(&crate::database::read::Connection::borrowed_postgres(db))?;
                if plan.demo {
                    return compatibility::Provider::fixture(&saved);
                }
                compatibility::Provider::from_settings(&saved, |reference| {
                    crate::secrets::bundle_postgres(db, reference)
                })
            })
        })(),
        None => Err("The scan or repository changed. Rescan before preparing the patch.".into()),
    };

    let mut tx = db.transaction()?;
    let unchanged = tx
        .query_opt(
            "SELECT id FROM changes WHERE id=$1 AND status='patching' AND data=$2 FOR UPDATE",
            &[&id, &raw],
        )?
        .is_some();
    let at = now()?;
    if !unchanged {
        let saved = job.finish(&mut tx, at, None)?;
        tx.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    }
    if result.is_ok() {
        tx.query_opt("SELECT id FROM assets WHERE id=$1 FOR SHARE", &[&asset])?;
        tx.query_opt("SELECT id FROM findings WHERE id=$1 FOR SHARE", &[&finding])?;
        if !plan(&mut tx, &finding)?.is_some_and(|plan| matches(&plan)) {
            result = Err(
                "The repository scan changed while preparing the patch. Refresh and retry.".into(),
            );
        }
    }
    let failure = result.as_ref().err().map(ToString::to_string);
    if !job.finish(&mut tx, now()?, failure.as_deref())? {
        return Ok("lease_lost");
    }
    if result.is_ok() {
        transition(
            &mut tx,
            id,
            "verifying",
            "Repository checks finished in the worker sandbox.",
        )?;
    }
    for (kind, evidence) in checks {
        event(&mut tx, id, kind, evidence)?;
    }
    let status = match result {
        Ok((patch, lock_hash, rounds)) => {
            data["patch_sha256"] = json!(digest(patch.as_bytes()));
            data["patch"] = json!(patch);
            data["lock_sha256"] = json!(lock_hash);
            data["ai_attempts"] = json!(rounds);
            tx.execute(
                "UPDATE changes SET data=$2 WHERE id=$1",
                &[&id, &data.to_string()],
            )?;
            transition(
                &mut tx,
                id,
                "awaiting_approval",
                "The package update passed sandbox checks and the dependency rescan.",
            )?;
            "complete"
        }
        Err(error) => {
            transition(&mut tx, id, "failed", &error.to_string())?;
            "failed"
        }
    };
    tx.commit()?;
    Ok(status)
}

fn transition(tx: &mut Transaction<'_>, id: &str, status: &str, note: &str) -> Result<(), Failure> {
    tx.execute("UPDATE changes SET status=$2 WHERE id=$1", &[&id, &status])?;
    event(tx, id, "transition", json!({"to":status,"note":note}))
}

pub(crate) fn event(
    tx: &mut Transaction<'_>,
    id: &str,
    kind: &str,
    data: Value,
) -> Result<(), Failure> {
    tx.execute(
        "INSERT INTO audit(id,change_id,kind,created_at,data)
         VALUES ($1,$2,$3,to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00',$4)",
        &[&audit_id()?, &id, &kind, &data.to_string()],
    )?;
    Ok(())
}
