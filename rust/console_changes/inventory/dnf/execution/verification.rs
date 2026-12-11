use super::*;

pub(super) fn record(
    store: &mut Store,
    id: &str,
    actor: &str,
    at: i64,
    claim: &Value,
    mut evidence: Value,
) -> Result<(), Error> {
    let saved = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let saved = write_sqlite(&tx, id, actor, at, claim, &mut evidence)?;
            tx.commit()?;
            saved
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let saved = write_postgres(&mut tx, id, actor, at, claim, &mut evidence)?;
            tx.commit()?;
            saved
        }
    };
    if !saved {
        return Err("The latest DNF execution changed while verifying. Refresh its status.".into());
    }
    Ok(())
}

pub(super) fn write_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    actor: &str,
    at: i64,
    claim: &Value,
    evidence: &mut Value,
) -> Result<bool, Error> {
    let host_id = claim["connection"].as_str().ok_or("DNF host not found.")?;
    let Some(host) = current_host(&ReadConnection::Sqlite(tx), host_id, evidence, "")? else {
        return Ok(false);
    };
    // Start collection strictly after verification, even on a fast worker.
    let available_at = worker::now() + 1;
    if inventory_needed(claim, evidence, &host, available_at) {
        let job = crate::connections::enqueue_connection_job(
            tx,
            host_id,
            linux_hosts::KIND,
            "discover",
            available_at,
            None,
        )?;
        evidence["follow_up_inventory"] = json!({"status":"queued","job":job});
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
        rusqlite::params![id, VERIFY, actor, at, evidence.to_string()],
    )?;
    Ok(true)
}

pub(super) fn write_postgres(
    tx: &mut postgres::Transaction<'_>,
    id: &str,
    actor: &str,
    at: i64,
    claim: &Value,
    evidence: &mut Value,
) -> Result<bool, Error> {
    let host_id = claim["connection"].as_str().ok_or("DNF host not found.")?;
    let Some(mut host) = current_host(
        &ReadConnection::borrowed_generic(tx),
        host_id,
        evidence,
        " FOR UPDATE",
    )?
    else {
        return Ok(false);
    };
    let available_at = worker::now() + 1;
    if inventory_needed(claim, evidence, &host, available_at) {
        let job = crate::postgres_worker::enqueue(
            tx,
            host_id,
            linux_hosts::KIND,
            &mut host,
            available_at,
        )?;
        evidence["follow_up_inventory"] = json!({"status":"queued","job":job});
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
        &[&id, &VERIFY, &actor, &at, &evidence.to_string()],
    )?;
    Ok(true)
}

fn current_host(
    db: &ReadConnection<'_>,
    host_id: &str,
    evidence: &Value,
    lock: &str,
) -> Result<Option<Value>, Error> {
    let host = read_host(db, host_id, lock)?;
    if !latest(db, host_id)?
        .is_some_and(|latest| latest["id"] == evidence["execution"] && latest["can_verify"] == true)
    {
        return Ok(None);
    }
    Ok(host)
}

fn inventory_needed(claim: &Value, evidence: &mut Value, host: &Value, at: i64) -> bool {
    if evidence["outcome"] != "verified"
        || !(claim["wave"].is_number() || claim["canary"]["execution"] == evidence["execution"])
    {
        return false;
    }
    let status = if claim["settings_binding"] != authorization::binding(host) {
        "configuration_changed"
    } else if linux_hosts::busy(host, at) {
        "host_busy"
    } else {
        return true;
    };
    evidence["follow_up_inventory"] = json!({"status":status});
    false
}

pub(super) fn pending_job(
    db: &ReadConnection<'_>,
    execution: &str,
    connection: &Value,
) -> Result<Option<i64>, Error> {
    let Some(connection) = connection.as_str() else {
        return Ok(None);
    };
    db.one(
        "SELECT id FROM rust_jobs WHERE finished_at IS NULL AND kind=?
         AND json_extract(payload, '$.execution')=? AND json_extract(payload, '$.connection_id')=?
         AND CAST(json_extract(payload, '$.verify') AS TEXT) IN ('1','true')
         ORDER BY id LIMIT 1",
        &[&KIND, &execution, &connection],
        |row| row.get::<_, i64>(0),
    )
}

fn manual_route(
    db: &ReadConnection<'_>,
    form: &linux_hosts::Form,
    lock: &str,
) -> Result<Option<String>, Error> {
    let host = read_host(db, &form.id, lock)?.ok_or("Choose a saved Linux host.")?;
    if !host["inventory_worker"].is_string() {
        return Err("The assigned DNF worker changed. Refresh and retry verification.".into());
    }
    let status = latest(db, &form.id)?
        .filter(|status| status["id"] == form.dnf_review && status["can_verify"] == true)
        .ok_or("Choose the latest DNF execution after it has returned or timed out.")?;
    Ok(status["verification_pending"]
        .is_null()
        .then(|| host_transport(&host)))
}

pub(super) fn enqueue_manual(
    store: &mut Store,
    form: &linux_hosts::Form,
    actor: &str,
    at: i64,
) -> Result<(), Error> {
    let payload = json!({"execution":form.dnf_review,"connection_id":form.id,"verify":true,"requested_by":actor});
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(transport) = manual_route(&ReadConnection::Sqlite(&tx), form, "")? {
                crate::queue::enqueue(&tx, &transport, KIND, &payload, at)?;
            }
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            if let Some(transport) = manual_route(
                &ReadConnection::borrowed_generic(&mut tx),
                form,
                " FOR UPDATE",
            )? {
                crate::queue::enqueue_postgres(
                    &mut tx,
                    &transport,
                    KIND,
                    &payload.to_string(),
                    at,
                )?;
            }
            tx.commit()?;
        }
    }
    Ok(())
}

struct Target {
    id: String,
    host: Value,
    claim: Value,
    status: Value,
    requested_by: Option<String>,
}

fn target(
    db: &ReadConnection<'_>,
    job: i64,
    payload: &Value,
    transport: &str,
) -> Result<Option<Target>, Error> {
    let Some((id, connection)) = payload["execution"]
        .as_str()
        .filter(|id| valid_id(id))
        .zip(payload["connection_id"].as_str().filter(|id| valid_id(id)))
    else {
        return Ok(None);
    };
    let Some((latest_id, raw, at)) = latest_claim(db, connection)? else {
        return Ok(None);
    };
    if latest_id != id {
        return Ok(None);
    }
    let claim: Value = serde_json::from_str(&raw)?;
    let status = execution_view(db, id, &claim, at)?;
    let requested_by = payload["requested_by"]
        .as_str()
        .filter(|actor| !actor.is_empty());
    let authorized = if requested_by.is_some() {
        transport != "jobs" && status["verification_pending"] == job
    } else {
        claim["auto_verify"] == true && status["verification_job"] == job
    };
    if !authorized || status["can_verify"] != true {
        return Ok(None);
    }
    let Some(host) =
        read_host(db, connection, "")?.filter(|host| host_transport(host) == transport)
    else {
        return Ok(None);
    };
    Ok(Some(Target {
        id: id.to_owned(),
        host,
        claim,
        status,
        requested_by: requested_by.map(str::to_owned),
    }))
}

impl Target {
    fn observe(
        &self,
        resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    ) -> Result<Value, Error> {
        let mut evidence = observe(resolve, &self.host, &self.claim, &self.id, &self.status)
            .or_else(|_| receipt(&self.claim, &self.id, "unverified"))?;
        evidence["automatic"] = json!(self.requested_by.is_none());
        evidence["worker_installation"] = self.host["inventory_worker"].clone();
        Ok(evidence)
    }
}

const VERIFICATION_FAILED: &str =
    "The installed DNF version could not be verified. Retry verification on the Linux host.";

fn status(saved: bool, failed: bool) -> &'static str {
    match (saved, failed) {
        (false, _) => "superseded",
        (true, false) => "complete",
        (true, true) => "failed",
    }
}

pub(super) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    let observation = target(
        &ReadConnection::Sqlite(db),
        job.id,
        &job.payload,
        job.transport(),
    )?
    .map(|target| {
        let evidence = target.observe(|reference| crate::secrets::bundle(db, reference))?;
        Ok::<_, Error>((target, evidence))
    })
    .transpose()?;
    let failed = observation
        .as_ref()
        .is_some_and(|(_, evidence)| evidence["outcome"] == "unverified");
    let at = worker::now();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let saved = if let Some((target, mut evidence)) = observation {
        write_sqlite(
            &tx,
            &crate::auth::random_hex::<16>()?,
            target.requested_by.as_deref().unwrap_or("worker"),
            at,
            &target.claim,
            &mut evidence,
        )?
    } else {
        false
    };
    let finished = if saved && failed {
        job.fail(&tx, at, VERIFICATION_FAILED)?
    } else {
        job.complete(&tx, at)?
    };
    if !finished {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(status(saved, failed))
}

pub(super) fn postgres(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let observation = target(
        &ReadConnection::borrowed_postgres(db),
        job.id,
        &job.payload,
        job.transport(),
    )?
    .map(|target| {
        let evidence =
            target.observe(|reference| crate::secrets::bundle_postgres(db, reference))?;
        Ok::<_, Error>((target, evidence))
    })
    .transpose()?;
    let failed = observation
        .as_ref()
        .is_some_and(|(_, evidence)| evidence["outcome"] == "unverified");
    let at = worker::now();
    let mut tx = db.transaction()?;
    let saved = if let Some((target, mut evidence)) = observation {
        write_postgres(
            &mut tx,
            &crate::auth::random_hex::<16>()?,
            target.requested_by.as_deref().unwrap_or("worker"),
            at,
            &target.claim,
            &mut evidence,
        )?
    } else {
        false
    };
    if !job.finish(
        &mut tx,
        at,
        (saved && failed).then_some(VERIFICATION_FAILED),
    )? {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(status(saved, failed))
}
