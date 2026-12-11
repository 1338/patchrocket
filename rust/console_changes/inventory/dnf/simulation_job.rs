use super::*;

const FAILED: &str = "The DNF simulation could not finish against the saved inventory. Refresh inventory and try again.";

pub(super) fn status(db: &ReadConnection<'_>, connection: &str) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT id,finished_at,failure FROM rust_jobs WHERE kind=?
         AND json_extract(payload, '$.connection_id')=?
         AND json_extract(payload, '$.simulation_action') IS NOT NULL
         ORDER BY id DESC LIMIT 1",
        &[&execution::KIND, &connection],
        |row| {
            let at: Option<i64> = row.get(1)?;
            let failure: Option<String> = row.get(2)?;
            Ok(json!({"job":row.get::<_, i64>(0)?,"pending":at.is_none(),
                "error":failure.map(|_| FAILED)}))
        },
    )
}

fn request(
    db: &ReadConnection<'_>,
    form: &linux_hosts::Form,
    actor: &str,
    lock: &str,
    expected_worker: &Value,
) -> Result<(String, Value), Error> {
    db.one(
        &format!("SELECT id FROM inventory_connections WHERE id=? AND kind='vm'{lock}"),
        &[&form.id],
        |row| row.get::<_, String>(0),
    )?
    .ok_or("Choose a saved Linux host.")?;
    let (host, source) = prepare_simulation(db, form)?;
    if host["inventory_worker"] != *expected_worker {
        return Err("The assigned DNF worker changed. Refresh and retry the simulation.".into());
    }
    if status(db, &form.id)?.is_some_and(|job| job["pending"] == true) {
        return Err("A DNF simulation is already queued for this host. Refresh its status.".into());
    }
    simulation_candidate(form, &host, source.as_ref())?;
    let payload = json!({
        "connection_id":form.id,"simulation_action":form.action,"execution":form.dnf_review,
        "package":form.dnf_package,"installed":form.dnf_installed,
        "candidate":form.dnf_version,"repository":form.dnf_repository,
        "worker_installation":expected_worker,"requested_by":actor,
        "settings_binding":authorization::binding(&host),
        "inventory_started_at":host["boot_observation"]["started_at"]
    });
    let transport = crate::queue::repository_queue(expected_worker.as_str());
    Ok((transport, payload))
}

pub(super) fn enqueue(
    store: &mut Store,
    form: &linux_hosts::Form,
    actor: &str,
    expected_worker: &Value,
) -> Result<Value, Error> {
    let at = worker::now();
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let (transport, payload) = request(
                &ReadConnection::Sqlite(&tx),
                form,
                actor,
                "",
                expected_worker,
            )?;
            crate::queue::enqueue(&tx, &transport, execution::KIND, &payload, at)?;
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let (transport, payload) = request(
                &ReadConnection::borrowed_generic(&mut tx),
                form,
                actor,
                " FOR UPDATE",
                expected_worker,
            )?;
            crate::queue::enqueue_postgres(
                &mut tx,
                &transport,
                execution::KIND,
                &payload.to_string(),
                at,
            )?;
            tx.commit()?;
        }
    }
    Ok(json!({"redirect":format!("{}?edit={}#dnf-candidates", linux_hosts::PATH, form.id)}))
}

fn field<'a>(payload: &'a Value, key: &str) -> &'a str {
    payload[key].as_str().unwrap_or_default()
}

fn form(payload: &Value) -> linux_hosts::Form {
    linux_hosts::Form {
        action: field(payload, "simulation_action").into(),
        id: field(payload, "connection_id").into(),
        dnf_review: field(payload, "execution").into(),
        dnf_package: field(payload, "package").into(),
        dnf_installed: field(payload, "installed").into(),
        dnf_version: field(payload, "candidate").into(),
        dnf_repository: field(payload, "repository").into(),
        ..Default::default()
    }
}

fn current(host: &Value, payload: &Value, transport: &str) -> bool {
    transport != "jobs"
        && transport == crate::queue::repository_queue(host["inventory_worker"].as_str())
        && host["inventory_worker"] == payload["worker_installation"]
        && authorization::binding(host) == payload["settings_binding"]
        && host["boot_observation"]["started_at"] == payload["inventory_started_at"]
}

fn resolve(
    input: Result<(Value, Option<Value>), Error>,
    form: &linux_hosts::Form,
    payload: &Value,
    transport: &str,
    secrets: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Option<Value> {
    let (host, source) = input.ok()?;
    if !matches!(form.action.as_str(), ACTION | ROLLBACK_PLAN)
        || !current(&host, payload, transport)
    {
        return None;
    }
    let mut event = resolve_simulation(form, &host, source.as_ref(), secrets).ok()?;
    event["worker_installation"] = payload["worker_installation"].clone();
    Some(event)
}

pub(super) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    let form = form(&job.payload);
    let event = resolve(
        prepare_simulation(&ReadConnection::Sqlite(db), &form),
        &form,
        &job.payload,
        job.transport(),
        |reference| crate::secrets::bundle(db, reference),
    );
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let event = event.filter(|_| {
        prepare_simulation(&ReadConnection::Sqlite(&tx), &form)
            .ok()
            .is_some_and(|(host, _)| current(&host, &job.payload, job.transport()))
    });
    let at = worker::now();
    let finished = if event.is_some() {
        job.complete(&tx, at)?
    } else {
        job.fail(&tx, at, FAILED)?
    };
    if !finished {
        return Ok("lease_lost");
    }
    if let Some(event) = &event {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![
                field(event, "audit_id"),
                ACTION,
                field(&job.payload, "requested_by"),
                at,
                event.to_string()
            ],
        )?;
    }
    tx.commit()?;
    Ok(if event.is_some() {
        "complete"
    } else {
        "failed"
    })
}

pub(super) fn postgres(
    db: &mut postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let form = form(&job.payload);
    let input = prepare_simulation(&ReadConnection::borrowed_postgres(db), &form);
    let event = resolve(input, &form, &job.payload, job.transport(), |reference| {
        crate::secrets::bundle_postgres(db, reference)
    });
    let mut tx = db.transaction()?;
    let event = if event.is_some()
        && tx
            .query_opt(
                "SELECT id FROM inventory_connections WHERE id=$1 AND kind='vm' FOR UPDATE",
                &[&form.id],
            )?
            .is_some()
        && prepare_simulation(&ReadConnection::borrowed_generic(&mut tx), &form)
            .ok()
            .is_some_and(|(host, _)| current(&host, &job.payload, job.transport()))
    {
        event
    } else {
        None
    };
    let at = worker::now();
    if !job.finish(&mut tx, at, event.is_none().then_some(FAILED))? {
        return Ok("lease_lost");
    }
    if let Some(event) = &event {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
            &[
                &field(event, "audit_id"),
                &ACTION,
                &field(&job.payload, "requested_by"),
                &at,
                &event.to_string(),
            ],
        )?;
    }
    tx.commit()?;
    Ok(if event.is_some() {
        "complete"
    } else {
        "failed"
    })
}
