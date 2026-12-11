use super::*;
use crate::{deployment::postgres::load_stage_at, preparation::postgres::event};
use ::postgres::{Client, GenericClient, Transaction};

pub(crate) fn preview(
    db: &mut Client,
    id: &str,
    previous: &str,
    replacement: &str,
) -> Result<Option<(Target, Stage)>, Error> {
    if !container_name(previous) || !container_name(replacement) {
        return Ok(None);
    }
    let Ok(stage) = load_stage_at(db, id, "monitoring")? else {
        return Ok(None);
    };
    let engine = Engine::current()?;
    let Ok(target) = engine.pair(previous, replacement) else {
        return Ok(None);
    };
    Ok((stage.candidate == target.candidate_image).then_some((target, stage)))
}

pub(crate) fn schedule_stage_matches(
    db: &mut impl GenericClient,
    id: &str,
    expected: &Stage,
) -> Result<bool, Error> {
    Ok(load_stage_at(db, id, "monitoring")?.as_ref().ok() == Some(expected))
}

pub(crate) fn deploy(
    db: &mut Client,
    id: &str,
    [previous, replacement]: [&str; 2],
    expected: Option<&Target>,
    matches_schedule: impl FnOnce(&Target) -> bool,
    guard: impl Fn(&mut Transaction<'_>) -> Result<bool, Error>,
) -> Result<ResultState, Error> {
    if !container_name(previous) || !container_name(replacement) {
        return held("Choose the previous and replacement Docker containers.");
    }
    let engine = match Engine::for_target(expected) {
        Ok(engine) => engine,
        Err(reason) => return held(reason),
    };
    let target = match engine.pair(previous, replacement) {
        Ok(target) => target,
        Err(reason) => return held(reason),
    };
    if !matches_schedule(&target) {
        return held("Docker no longer matches the rollout schedule.");
    }
    run_locked(db, id, &engine, target, None, None, guard)
}

pub(crate) fn rollback(db: &mut Client, id: &str) -> Result<ResultState, Error> {
    rollback_as(db, id, "Local CLI")
}

pub(crate) fn rollback_as(db: &mut Client, id: &str, actor: &str) -> Result<ResultState, Error> {
    let Some((_, raw)) = load(db, id)? else {
        return Ok(ResultState::Missing);
    };
    let (engine, target) = match Engine::for_rollback(&serde_json::from_str(&raw)?) {
        Ok(runtime) => runtime,
        Err(reason) => return held(reason),
    };
    run_locked(db, id, &engine, target, Some(actor), None, |tx| {
        super::super::placed_observation::busy_kind(
            &crate::database::read::Connection::borrowed_generic(tx),
            id,
            super::super::placed_rollback::KIND,
        )
        .map(|busy| !busy)
    })
}

pub(in crate::deployment) fn rollback_on(
    db: &mut Client,
    id: &str,
    target: Target,
    actor: &str,
    job: &crate::postgres_worker::Job,
    guard: impl Fn(&mut Transaction<'_>) -> Result<bool, Error>,
) -> Result<ResultState, Error> {
    let engine = match Engine::for_rollback(&json!({"rollout":target})) {
        Ok((engine, _)) => engine,
        Err(reason) => return held(reason),
    };
    run_locked(db, id, &engine, target, Some(actor), Some(job), guard)
}

pub(crate) fn rollback_summary(db: &mut Client, id: &str) -> Result<Option<Value>, Error> {
    let Some((status, raw)) = load(db, id)? else {
        return Ok(None);
    };
    if !matches!(status.as_str(), "deployed" | "rolling_back" | "rolled_back") {
        return Ok(None);
    }
    Ok(recorded_target(&serde_json::from_str(&raw)?, "")
        .map(|target| json!({"service":target.service,"image":target.rollback_image})))
}

fn run_locked(
    db: &mut Client,
    id: &str,
    engine: &Engine,
    target: Target,
    rollback_actor: Option<&str>,
    job: Option<&crate::postgres_worker::Job>,
    guard: impl Fn(&mut Transaction<'_>) -> Result<bool, Error>,
) -> Result<ResultState, Error> {
    let Some(_file) = lock_service(&target)? else {
        return held("A rollout for this service is already running.");
    };
    let key = serde_json::to_string(&[&target.host, &target.context, &target.service])?;
    let locked: bool = db
        .query_one(
            "SELECT pg_try_advisory_lock(hashtextextended($1,0))",
            &[&key],
        )?
        .try_get(0)?;
    if !locked {
        return held("A rollout for this service is already running.");
    }
    let result = execute(db, id, engine, target, rollback_actor, job, guard);
    db.query_one("SELECT pg_advisory_unlock(hashtextextended($1,0))", &[&key])?;
    result
}

fn execute(
    db: &mut Client,
    id: &str,
    engine: &Engine,
    target: Target,
    rollback_actor: Option<&str>,
    job: Option<&crate::postgres_worker::Job>,
    guard: impl Fn(&mut Transaction<'_>) -> Result<bool, Error>,
) -> Result<ResultState, Error> {
    let rollback = rollback_actor.is_some();
    let (begin, running, done, ready, stop) = if rollback {
        (
            "deployed",
            "rolling_back",
            "rolled_back",
            &target.previous,
            &target.replacement,
        )
    } else {
        (
            "monitoring",
            "rolling_out",
            "deployed",
            &target.replacement,
            &target.previous,
        )
    };
    let mut tx = db.transaction()?;
    let Some(row) = tx.query_opt(
        "SELECT status,data FROM changes WHERE id=$1 FOR UPDATE",
        &[&id],
    )?
    else {
        return Ok(ResultState::Missing);
    };
    if !guard(&mut tx)? {
        return held("The rollout schedule no longer permits execution.");
    }
    let status: &str = row.try_get(0)?;
    let raw: &str = row.try_get(1)?;
    if status != begin && status != running {
        return held("The remediation is outside the required rollout state.");
    }
    let proof = match load_stage_at(&mut tx, id, status)? {
        Ok(proof) if proof.candidate == target.candidate_image => proof,
        Ok(_) => return held("The replacement digest differs from the approved stage."),
        Err(Outcome::Held { reason }) => return held(reason),
        Err(_) => return held("The approved stage is unavailable."),
    };
    let mut change: Value = serde_json::from_str(raw)?;
    if status == running || rollback {
        if !recorded_target(&change, &engine.host).is_some_and(|recorded| recorded.matches(&target))
        {
            return held(
                "Resume using the originally recorded Docker context and immutable container IDs.",
            );
        }
    } else {
        let old = match engine.inspect_target(&target, &target.previous) {
            Ok(old) => old,
            Err(reason) => return held(reason),
        };
        let new = match engine.inspect_target(&target, &target.replacement) {
            Ok(new) => new,
            Err(reason) => return held(reason),
        };
        if !old.healthy() || !new.has_healthcheck() {
            return held(
                "The previous container must be healthy and the replacement must have a healthcheck.",
            );
        }
    }
    let serialized = serde_json::to_value(&target)?;
    if status == begin || change["rollout"] != serialized {
        change["rollout"] = serialized;
        transition(
            &mut tx,
            id,
            running,
            &change,
            "Recorded the immutable container pair before changing Docker state.",
            rollback_actor,
        )?;
    }
    let live = load(&mut tx, id)?;
    tx.commit()?;

    let mut tx = db.transaction()?;
    if !same(&mut tx, id, running, &proof)? || load(&mut tx, id)? != live || !guard(&mut tx)? {
        return held("The staged evidence or schedule changed before Docker execution.");
    }
    tx.commit()?;
    if let Err(reason) = engine.ready(&target, ready) {
        let mut tx = db.transaction()?;
        event(
            &mut tx,
            id,
            "check",
            json!({"label":"Docker target health","passed":false,"log":reason,"round":0,"actor":rollback_actor}),
        )?;
        tx.commit()?;
        return held(reason);
    }
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    if load(&mut tx, id)? != live || !same(&mut tx, id, running, &proof)? {
        return held("The rollout advanced while waiting for health. Refresh before resuming.");
    }
    if !guard(&mut tx)? {
        return held("The rollout schedule no longer permits stopping the current container.");
    }
    let active = match swap(engine, &target, ready, stop) {
        Ok(active) => active,
        Err(SwapFailure::Held(reason)) => return held(reason),
        Err(SwapFailure::Recovery(restored)) => {
            event(
                &mut tx,
                id,
                "check",
                recovery_evidence(restored.as_deref(), &target, rollback_actor),
            )?;
            tx.commit()?;
            return held(recovery_reason(restored.is_some()));
        }
    };
    let mut evidence = json!({
        "label":if rollback {"Rollback Docker image"} else {"Running Docker image"},
        "passed":true,"round":0,"container_id":active.id,"observed_image":active.image,"health":active.health,
        "docker_daemon_id":target.daemon_id,"actor":rollback_actor,
        "log":format!("{} · healthy",active.image)
    });
    if let Some(job) = job {
        if !job.finish(&mut tx, crate::worker::now(), None)? {
            return held("The rollback worker lost its queue lease.");
        }
        crate::deployment::placed_rollback::add_queue_evidence(&mut evidence, &job.payload, job.id);
    }
    event(&mut tx, id, "check", evidence)?;
    let at: String = tx
        .query_one(
            "SELECT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",
            &[],
        )?
        .try_get(0)?;
    change[if rollback {
        "rolled_back_at"
    } else {
        "deployed_at"
    }] = json!(at);
    transition(
        &mut tx,
        id,
        done,
        &change,
        if rollback {
            "Previous container is running healthy at its recorded digest."
        } else {
            "Replacement is running healthy at the staged digest."
        },
        rollback_actor,
    )?;
    tx.commit()?;
    Ok(if rollback {
        ResultState::RolledBack
    } else {
        ResultState::Deployed
    })
}

fn same(db: &mut impl GenericClient, id: &str, status: &str, proof: &Stage) -> Result<bool, Error> {
    Ok(load_stage_at(db, id, status)?.ok().is_some_and(|stage| {
        stage.candidate == proof.candidate
            && stage.approval_event == proof.approval_event
            && stage.scan_event == proof.scan_event
    }))
}

pub(crate) fn load(
    db: &mut impl GenericClient,
    id: &str,
) -> Result<Option<(String, String)>, Error> {
    Ok(db
        .query_opt("SELECT status,data FROM changes WHERE id=$1", &[&id])?
        .map(|r| Ok::<_, ::postgres::Error>((r.try_get(0)?, r.try_get(1)?)))
        .transpose()?)
}

fn transition(
    tx: &mut Transaction<'_>,
    id: &str,
    state: &str,
    data: &Value,
    note: &str,
    actor: Option<&str>,
) -> Result<(), Error> {
    tx.execute(
        "UPDATE changes SET status=$2,data=$3 WHERE id=$1",
        &[&id, &state, &data.to_string()],
    )?;
    event(
        tx,
        id,
        "transition",
        transition_evidence(state, note, actor),
    )
}
