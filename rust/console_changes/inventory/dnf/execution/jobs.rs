use super::*;

enum Dispatch {
    Invalid,
    Finished,
    Deferred(i64),
    Held(Value, &'static str),
    Apply { host: Value, claim: Value },
}

fn dispatch(
    db: &ReadConnection<'_>,
    payload: &Value,
    queue_job: i64,
    transport: &str,
    lock: &str,
) -> Result<Dispatch, Error> {
    let Some((id, connection)) = payload["execution"]
        .as_str()
        .filter(|id| valid_connection(id))
        .zip(
            payload["connection_id"]
                .as_str()
                .filter(|id| valid_connection(id)),
        )
    else {
        return Ok(Dispatch::Invalid);
    };
    let Some(mut claim) = db
        .one(
            "SELECT data FROM operational_audit WHERE id=? AND kind='linux_dnf_apply'",
            &[&id],
            |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
        )?
        .filter(|claim| claim["connection"] == connection && claim["queue_job"] == queue_job)
    else {
        return Ok(Dispatch::Invalid);
    };

    // Serialize the eligibility check with Settings edits and newly recorded simulations.
    let host = read_host(db, connection, lock)?;
    if event_for(db, id, RESULT)?.is_some() {
        return Ok(Dispatch::Finished);
    }
    if event_for(db, id, STARTED)?.is_some() {
        // A reclaimed lease may have already invoked DNF on the target.
        return Ok(Dispatch::Held(claim, "unknown"));
    }
    if let Err(hold) = dispatch_window(&mut claim) {
        return Ok(hold);
    }
    match batches::dispatch_gate(db, &claim["batch"], lock)? {
        batches::DispatchGate::Waiting => return Ok(Dispatch::Deferred(worker::now() + 5)),
        batches::DispatchGate::Ready => {}
        batches::DispatchGate::Missing => return Ok(Dispatch::Held(claim, "batch_missing")),
        batches::DispatchGate::Cancelled => return Ok(Dispatch::Held(claim, "cancelled")),
    }
    let Some(host) = host.filter(|host| host_transport(host) == transport) else {
        return Ok(Dispatch::Held(claim, "configuration_changed"));
    };
    let simulation = super::super::latest(db, connection)?;
    if !simulation.as_ref().is_some_and(|simulation| {
        simulation["audit_id"] == claim["simulation"] && authorization::eligible(&host, simulation)
    }) {
        return Ok(Dispatch::Held(claim, "stale_approval"));
    }
    if claim["wave"].is_number() {
        match waves::readiness(db, &claim)? {
            Ok(Some(evidence)) => claim["wave_evidence"] = json!(evidence),
            Ok(None) => {}
            Err(hold) => match hold.reason {
                canary::Hold::Waiting(_) => return Ok(Dispatch::Deferred(worker::now() + 5)),
                canary::Hold::Stopped(_) => {
                    claim["wave_stop"] = hold.data();
                    return Ok(Dispatch::Held(claim, "wave_stopped"));
                }
            },
        }
    } else {
        match canary::readiness(db, id, &claim)? {
            Ok(Some(evidence)) => claim["canary_evidence"] = evidence,
            Ok(None) => {}
            Err(canary::Hold::Waiting(_)) => return Ok(Dispatch::Deferred(worker::now() + 5)),
            Err(canary::Hold::Stopped(reason)) => {
                claim["canary_stop"] = json!(reason);
                return Ok(Dispatch::Held(claim, "canary_stopped"));
            }
        }
    }
    if let Err(hold) = dispatch_window(&mut claim) {
        return Ok(hold);
    }
    Ok(Dispatch::Apply { host, claim })
}

fn dispatch_window(claim: &mut Value) -> Result<(), Dispatch> {
    match schedule::state(&claim["batch_window"], worker::now()) {
        schedule::State::Waiting(window) => return Err(Dispatch::Deferred(window.starts_at)),
        schedule::State::Closed => return Err(Dispatch::Held(claim.clone(), "window_closed")),
        schedule::State::Invalid => return Err(Dispatch::Held(claim.clone(), "window_invalid")),
        schedule::State::Open(window) => claim["dispatch_window"] = json!(window),
        schedule::State::Unscheduled => {}
    }
    Ok(())
}

pub(crate) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    if job.payload["simulation_action"].is_string() {
        return super::super::simulation_job::sqlite(db, job);
    }
    if job.payload["rollback_plan"].is_string() {
        return batches::recovery::sqlite(db, job);
    }
    if job.payload["verify"] == true {
        return verification::sqlite(db, job);
    }
    let at = worker::now();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let execution = job.payload["execution"].as_str().unwrap_or_default();
    let (host, claim) = match dispatch(
        &ReadConnection::Sqlite(&tx),
        &job.payload,
        job.id,
        job.transport(),
        "",
    )? {
        Dispatch::Apply { host, claim } => {
            if !job.renew(&tx, at, worker::LEASE_SECONDS)? {
                return Ok("lease_lost");
            }
            started_sqlite(&tx, execution, &claim, at)?;
            tx.commit()?;
            (host, claim)
        }
        Dispatch::Deferred(available_at) => {
            if !job.defer(&tx, at, available_at)? {
                return Ok("lease_lost");
            }
            tx.commit()?;
            return Ok("deferred");
        }
        other => {
            let (claim, outcome) = non_apply(other);
            return finish_sqlite(tx, job, execution, claim.as_ref(), outcome);
        }
    };
    let outcome = apply(
        |reference| crate::secrets::bundle(db, reference),
        &host,
        &claim,
        at,
    )
    .unwrap_or("configuration_changed");
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    finish_sqlite(tx, job, execution, Some(&claim), outcome)
}

pub(crate) fn postgres(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    if job.payload["simulation_action"].is_string() {
        return super::super::simulation_job::postgres(db, job);
    }
    if job.payload["rollback_plan"].is_string() {
        return batches::recovery::postgres(db, job);
    }
    if job.payload["verify"] == true {
        return verification::postgres(db, job);
    }
    let at = worker::now();
    let mut tx = db.transaction()?;
    let execution = job.payload["execution"].as_str().unwrap_or_default();
    let decision = dispatch(
        &ReadConnection::borrowed_generic(&mut tx),
        &job.payload,
        job.id,
        job.transport(),
        " FOR UPDATE",
    )?;
    let (host, claim) = match decision {
        Dispatch::Apply { host, claim } => {
            if !job.renew(&mut tx, at)? {
                return Ok("lease_lost");
            }
            let data = start_evidence(&claim, execution, at)?;
            write_postgres(&mut tx, STARTED, "worker", at, &data)?;
            tx.commit()?;
            (host, claim)
        }
        Dispatch::Deferred(available_at) => {
            if !job.defer(&mut tx, at, available_at)? {
                return Ok("lease_lost");
            }
            tx.commit()?;
            return Ok("deferred");
        }
        other => {
            let (claim, outcome) = non_apply(other);
            return finish_postgres(tx, job, execution, claim.as_ref(), outcome);
        }
    };
    let outcome = apply(
        |reference| crate::secrets::bundle_postgres(db, reference),
        &host,
        &claim,
        at,
    )
    .unwrap_or("configuration_changed");
    let tx = db.transaction()?;
    finish_postgres(tx, job, execution, Some(&claim), outcome)
}

fn non_apply(decision: Dispatch) -> (Option<Value>, &'static str) {
    match decision {
        Dispatch::Invalid => (None, "invalid"),
        Dispatch::Finished => (None, "superseded"),
        Dispatch::Held(claim, reason) => (Some(claim), reason),
        Dispatch::Apply { .. } | Dispatch::Deferred(_) => unreachable!("handled before finishing"),
    }
}

fn failure(outcome: &str) -> Option<&'static str> {
    match outcome {
        "installed" | "superseded" => None,
        "unknown" => Some("DNF execution is unconfirmed. Verify the installed version."),
        "invalid" => Some("The DNF queue record is invalid."),
        "window_closed" => Some("The DNF batch maintenance window closed before installation."),
        "window_invalid" => Some("The DNF batch maintenance window is unavailable."),
        _ => Some("The approved DNF transaction was held. See the Linux host's DNF review."),
    }
}

fn status(outcome: &'static str) -> &'static str {
    match outcome {
        "installed" => "complete",
        "superseded" => "superseded",
        _ => "failed",
    }
}

fn start_evidence(claim: &Value, id: &str, at: i64) -> Result<Value, Error> {
    let mut data = receipt(claim, id, "running")?;
    data["started_at"] = json!(at);
    Ok(data)
}

fn started_sqlite(
    tx: &rusqlite::Transaction<'_>,
    execution: &str,
    claim: &Value,
    at: i64,
) -> Result<(), Error> {
    write_sqlite(
        tx,
        STARTED,
        "worker",
        at,
        &start_evidence(claim, execution, at)?,
    )
}

fn finish_sqlite(
    tx: rusqlite::Transaction<'_>,
    job: &crate::queue::ClaimedJob,
    execution: &str,
    claim: Option<&Value>,
    outcome: &'static str,
) -> Result<&'static str, Error> {
    let at = worker::now();
    let finished = match failure(outcome) {
        Some(reason) => job.fail(&tx, at, reason)?,
        None => job.complete(&tx, at)?,
    };
    if !finished {
        return Ok("lease_lost");
    }
    if let Some(claim) = claim {
        let mut data = receipt(claim, execution, outcome)?;
        if claim["auto_verify"] == true && matches!(outcome, "installed" | "unknown") {
            let payload =
                json!({"verify":true,"execution":execution,"connection_id":claim["connection"]});
            data["verification_job"] = json!(crate::queue::enqueue(
                &tx,
                job.transport(),
                KIND,
                &payload,
                at
            )?);
        }
        write_sqlite(&tx, RESULT, "worker", at, &data)?;
    }
    tx.commit()?;
    Ok(status(outcome))
}

fn finish_postgres(
    mut tx: postgres::Transaction<'_>,
    job: &crate::postgres_worker::Job,
    execution: &str,
    claim: Option<&Value>,
    outcome: &'static str,
) -> Result<&'static str, Error> {
    let at = worker::now();
    if !job.finish(&mut tx, at, failure(outcome))? {
        return Ok("lease_lost");
    }
    if let Some(claim) = claim {
        let mut data = receipt(claim, execution, outcome)?;
        if claim["auto_verify"] == true && matches!(outcome, "installed" | "unknown") {
            let payload =
                json!({"verify":true,"execution":execution,"connection_id":claim["connection"]});
            data["verification_job"] = json!(crate::queue::enqueue_postgres(
                &mut tx,
                job.transport(),
                KIND,
                &payload.to_string(),
                at
            )?);
        }
        write_postgres(&mut tx, RESULT, "worker", at, &data)?;
    }
    tx.commit()?;
    Ok(status(outcome))
}

pub(super) fn write_sqlite(
    tx: &rusqlite::Transaction<'_>,
    kind: &str,
    actor: &str,
    at: i64,
    data: &Value,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
        rusqlite::params![
            crate::auth::random_hex::<16>()?,
            kind,
            actor,
            at,
            data.to_string()
        ],
    )?;
    Ok(())
}

pub(super) fn write_postgres(
    tx: &mut postgres::Transaction<'_>,
    kind: &str,
    actor: &str,
    at: i64,
    data: &Value,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
        &[
            &crate::auth::random_hex::<16>()?,
            &kind,
            &actor,
            &at,
            &data.to_string(),
        ],
    )?;
    Ok(())
}

#[test]
fn reclaimed_dnf_job_requires_observation_instead_of_reapplying() {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../../../../schema.sql"))
        .unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let execution = "a".repeat(32);
    let connection = "b".repeat(32);
    let at = worker::now();
    let payload = json!({"execution":execution,"connection_id":connection});
    let queue_job = crate::queue::enqueue(&db, "jobs", KIND, &payload, at).unwrap();
    let evidence = json!({"connection":connection,"queue_job":queue_job,"package":"lab.noarch"});
    db.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,'admin',?3,?4)",
        rusqlite::params![execution,APPLY,at,evidence.to_string()],
    ).unwrap();
    crate::queue::claim(&mut db, "jobs", at, 1)
        .unwrap()
        .unwrap();
    {
        let tx = db.transaction().unwrap();
        started_sqlite(&tx, &execution, &evidence, at).unwrap();
        tx.commit().unwrap();
    }
    let reclaimed = crate::queue::claim(&mut db, "jobs", at + 2, worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(sqlite(&mut db, &reclaimed).unwrap(), "failed");
    let status = latest(&ReadConnection::Sqlite(&db), &connection)
        .unwrap()
        .unwrap();
    assert_eq!(status["outcome"], "unknown");
    assert_eq!(status["can_verify"], true);
    assert!(
        crate::queue::claim(&mut db, "jobs", at + 3, worker::LEASE_SECONDS)
            .unwrap()
            .is_none()
    );
}

#[test]
fn dnf_worker_defers_a_future_window_and_records_expiry_without_starting() {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../../../../schema.sql"))
        .unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let execution = "a".repeat(32);
    let connection = "b".repeat(32);
    let at = worker::now();
    let payload = json!({"execution":execution,"connection_id":connection});
    let queue_job = crate::queue::enqueue(&db, "jobs", KIND, &payload, at).unwrap();
    let mut evidence = json!({
        "connection":connection, "queue_job":queue_job, "package":"lab.noarch",
        "batch_window":{"starts_at":at + 3600, "ends_at":at + 7200}
    });
    db.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,'admin',?3,?4)",
        rusqlite::params![execution,APPLY,at,evidence.to_string()],
    ).unwrap();
    let job = crate::queue::claim(&mut db, "jobs", at, worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(sqlite(&mut db, &job).unwrap(), "deferred");
    assert!(
        crate::queue::claim(&mut db, "jobs", at + 3599, worker::LEASE_SECONDS)
            .unwrap()
            .is_none()
    );

    // A worker returning after the first window closed waits for the weekly repeat.
    let week = 7 * 24 * 60 * 60;
    evidence["batch_window"] = json!({"starts_at":at - 7200,"ends_at":at,"repeat_weeks":1});
    db.execute(
        "UPDATE operational_audit SET data=?2 WHERE id=?1",
        rusqlite::params![execution, evidence.to_string()],
    )
    .unwrap();
    db.execute(
        "UPDATE rust_jobs SET available_at=?2 WHERE id=?1",
        rusqlite::params![queue_job, at],
    )
    .unwrap();
    let job = crate::queue::claim(&mut db, "jobs", at, worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(sqlite(&mut db, &job).unwrap(), "deferred");
    assert!(
        crate::queue::claim(&mut db, "jobs", at + week - 7201, worker::LEASE_SECONDS)
            .unwrap()
            .is_none()
    );

    // Move this fixture's window and due time into the past without waiting for wall time.
    evidence["batch_window"] = json!({"starts_at":at - 7200,"ends_at":at});
    db.execute(
        "UPDATE operational_audit SET data=?2 WHERE id=?1",
        rusqlite::params![execution, evidence.to_string()],
    )
    .unwrap();
    db.execute(
        "UPDATE rust_jobs SET available_at=?2 WHERE id=?1",
        rusqlite::params![queue_job, at],
    )
    .unwrap();
    let job = crate::queue::claim(&mut db, "jobs", at, worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(sqlite(&mut db, &job).unwrap(), "failed");
    let read = ReadConnection::Sqlite(&db);
    assert!(event_for(&read, &execution, STARTED).unwrap().is_none());
    let result = event_for(&read, &execution, RESULT).unwrap().unwrap();
    assert_eq!(result["outcome"], "window_closed");
    assert_eq!(result["batch_window"], evidence["batch_window"]);
}
