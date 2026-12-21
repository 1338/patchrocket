use super::*;
use crate::{database::read::Connection as Read, queue};

pub(crate) const KIND: &str = "rollback-docker-runtime";
const CHANGED: &str =
    "The recorded rollout or Docker worker assignment changed. Review the rollback target.";

pub(super) fn rollout_target(db: &Read<'_>, id: &str) -> Result<Option<rollout::Target>, Error> {
    let raw: Option<String> = db.one(
        "SELECT data FROM changes WHERE id=? AND status IN ('deployed','rolling_back')",
        &[&id],
        |row| row.get(0),
    )?;
    raw.as_deref()
        .map(rollout::pinned_rollback)
        .transpose()
        .map(Option::flatten)
}

struct Plan {
    transport: String,
    payload: Value,
    existing: Option<i64>,
}

fn plan(
    db: &Read<'_>,
    id: &str,
    connection: &str,
    actor: &str,
    lock: bool,
) -> Result<Result<Plan, &'static str>, Error> {
    let Some(rollout) = rollout_target(db, id)? else {
        return Ok(Err(
            "Worker rollback needs a recorded Docker socket and daemon ID.",
        ));
    };
    let Some(target) = placed_observation::target(db, connection, lock)? else {
        return Ok(Err(CHANGED));
    };
    if target.context != rollout.context || Some(&target.daemon) != rollout.daemon_id.as_ref() {
        return Ok(Err(
            "Choose the saved Docker host that matches the recorded rollout.",
        ));
    }
    let transport = target.transport();
    let payload = json!({"change_id":id,"target":target,"connection_id":connection,
        "rollout":rollout,"requested_by":actor});
    let existing = match placed_observation::active(db, id, KIND)? {
        Some((job, previous))
            if previous["target"] == payload["target"]
                && previous["rollout"] == payload["rollout"] =>
        {
            Some(job)
        }
        Some(_) => return Ok(Err("A Docker rollback is already queued.")),
        None => None,
    };
    Ok(Ok(Plan {
        transport,
        payload,
        existing,
    }))
}

pub(crate) fn enqueue_sqlite(
    db: &mut Connection,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<Result<i64, &'static str>, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = rollback_sqlite(&tx, id, connection, actor)?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn rollback_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<Result<i64, &'static str>, Error> {
    let Plan {
        transport,
        payload,
        existing,
    } = match plan(&Read::Sqlite(tx), id, connection, actor, false)? {
        Ok(plan) => plan,
        Err(reason) => return Ok(Err(reason)),
    };
    let job = match existing {
        Some(job) => job,
        None => queue::enqueue(tx, &transport, KIND, &payload, crate::worker::now())?,
    };
    Ok(Ok(job))
}

pub(crate) fn enqueue_postgres(
    db: &mut ::postgres::Client,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<Result<i64, &'static str>, Error> {
    let mut tx = db.transaction()?;
    let result = rollback_postgres(&mut tx, id, connection, actor)?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn rollback_postgres(
    tx: &mut ::postgres::Transaction<'_>,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<Result<i64, &'static str>, Error> {
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    let Plan {
        transport,
        payload,
        existing,
    } = match plan(&Read::borrowed_generic(tx), id, connection, actor, true)? {
        Ok(plan) => plan,
        Err(reason) => return Ok(Err(reason)),
    };
    let job = match existing {
        Some(job) => job,
        None => queue::enqueue_postgres(
            tx,
            &transport,
            KIND,
            &payload.to_string(),
            crate::worker::now(),
        )?,
    };
    Ok(Ok(job))
}

fn current(
    db: &Read<'_>,
    id: &str,
    payload: &Value,
    transport: &str,
    lock: bool,
) -> Result<Option<rollout::Target>, Error> {
    if placed_observation::current_target(db, payload, transport, lock)?.is_none() {
        return Ok(None);
    }
    let expected = serde_json::from_value(payload["rollout"].clone()).ok();
    Ok(rollout_target(db, id)?.filter(|target| Some(target) == expected.as_ref()))
}

fn failure(result: rollout::ResultState) -> Option<&'static str> {
    match result {
        rollout::ResultState::RolledBack => None,
        rollout::ResultState::Held { reason } => Some(reason),
        _ => Some(CHANGED),
    }
}

pub(crate) fn sqlite(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let id = job.payload["change_id"].as_str().unwrap_or_default();
    let actor = job.payload["requested_by"].as_str().unwrap_or_default();
    let target = current(&Read::Sqlite(db), id, &job.payload, job.transport(), false)?;
    let reason = match target {
        Some(target) if !actor.is_empty() => {
            failure(rollout::rollback_on(db, id, target, actor, job, |db| {
                Ok(
                    current(&Read::Sqlite(db), id, &job.payload, job.transport(), false)?.is_some()
                        && job.renew(db, crate::worker::now(), crate::worker::LEASE_SECONDS)?,
                )
            })?)
        }
        _ => Some(CHANGED),
    };
    let Some(reason) = reason else {
        return Ok("complete");
    };
    let finished = job.fail(db, crate::worker::now(), reason)?;
    Ok(if !finished { "lease_lost" } else { "failed" })
}

pub(crate) fn postgres(
    db: &mut ::postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let id = job.payload["change_id"].as_str().unwrap_or_default();
    let actor = job.payload["requested_by"].as_str().unwrap_or_default();
    let target = current(
        &Read::borrowed_postgres(db),
        id,
        &job.payload,
        job.transport(),
        false,
    )?;
    let reason = match target {
        Some(target) if !actor.is_empty() => failure(rollout::postgres::rollback_on(
            db,
            id,
            target,
            actor,
            job,
            |tx| {
                Ok(current(
                    &Read::borrowed_generic(tx),
                    id,
                    &job.payload,
                    job.transport(),
                    true,
                )?
                .is_some()
                    && job.renew(tx, crate::worker::now())?)
            },
        )?),
        _ => Some(CHANGED),
    };
    let Some(reason) = reason else {
        return Ok("complete");
    };
    let mut tx = db.transaction()?;
    let finished = job.finish(&mut tx, crate::worker::now(), Some(reason))?;
    tx.commit()?;
    Ok(if !finished { "lease_lost" } else { "failed" })
}

pub(super) fn add_queue_evidence(evidence: &mut Value, payload: &Value, id: i64) {
    evidence["worker_installation"] = payload["target"]["worker"].clone();
    evidence["docker_connection"] = payload["connection_id"].clone();
    evidence["queue_job"] = json!(id);
}
