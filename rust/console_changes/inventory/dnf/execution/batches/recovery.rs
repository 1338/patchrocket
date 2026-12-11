use super::super::jobs::{write_postgres, write_sqlite};
use super::*;

pub(crate) const REQUEST: &str = "linux_dnf_batch_rollback";
pub(crate) const RESULT_KIND: &str = "linux_dnf_batch_rollback_result";

pub(super) fn latest(db: &ReadConnection<'_>, execution: &str) -> Result<Option<Value>, Error> {
    let request = db.one(
        "SELECT id FROM operational_audit WHERE kind='linux_dnf_batch_rollback'
         AND json_extract(data, '$.execution')=? ORDER BY created_at DESC, json_extract(data, '$.order') DESC,id DESC LIMIT 1",
        &[&execution],
        |row| row.get::<_, String>(0),
    )?;
    let Some(request) = request else {
        return Ok(None);
    };
    Ok(Some(
        result(db, &request)?.unwrap_or_else(|| json!({"outcome":"queued"})),
    ))
}

fn result(db: &ReadConnection<'_>, request: &str) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT data FROM operational_audit WHERE kind='linux_dnf_batch_rollback_result'
         AND json_extract(data, '$.request')=? LIMIT 1",
        &[&request],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )
}

fn selection(
    db: &ReadConnection<'_>,
    id: &str,
    selected: &std::collections::BTreeSet<&str>,
    lock: &str,
) -> Result<Vec<Value>, Error> {
    batch(db, id, lock)?.ok_or("Choose a recorded DNF batch.")?;
    let report = report(db, id)?.ok_or("Choose a recorded DNF batch.")?;
    if report["can_prepare_rollback"] != true {
        return Err(
            "Resolve queued, running, and unverified installs before preparing rollback.".into(),
        );
    }
    let mut hosts = Vec::new();
    for job in report["jobs"].as_array().into_iter().flatten() {
        if job["can_prepare_rollback"] == true
            && job["execution"]
                .as_str()
                .is_some_and(|id| selected.contains(id))
        {
            let connection = job["connection"].as_str().ok_or("DNF host not found.")?;
            let host = read_host(db, connection, lock)?.ok_or("DNF host not found.")?;
            let mut item = job.clone();
            item["worker_installation"] = host["inventory_worker"].clone();
            hosts.push(item);
        }
    }
    if hosts.len() != selected.len() {
        return Err("A selected host can no longer prepare rollback. Refresh the batch.".into());
    }
    Ok(hosts)
}

pub(crate) fn submit(
    store: &mut Store,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<Value, Error> {
    let id = form.batch_id.as_str();
    if !valid_id(id) || form.refresh_hosts.len() > linux_hosts::MAX_HEALTH_REFRESH * 33 {
        return Err("Choose a recorded DNF batch and its verified hosts.".into());
    }
    let selected = form
        .refresh_hosts
        .split(',')
        .collect::<std::collections::BTreeSet<_>>();
    if selected.iter().any(|id| !valid_id(id)) {
        return Err("Choose verified hosts from this DNF batch.".into());
    }
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let hosts = selection(&ReadConnection::Sqlite(&tx), id, &selected, "")?;
            for host in hosts {
                let (request, payload, mut evidence) = request(id, &host)?;
                let at = worker::now();
                let job = crate::queue::enqueue(
                    &tx,
                    &crate::queue::repository_queue(host["worker_installation"].as_str()),
                    KIND,
                    &payload,
                    at,
                )?;
                evidence["queue_job"] = json!(job);
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                    rusqlite::params![request, REQUEST, actor, at, evidence.to_string()],
                )?;
            }
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let hosts = selection(
                &ReadConnection::borrowed_generic(&mut tx),
                id,
                &selected,
                " FOR UPDATE",
            )?;
            for host in hosts {
                let (request, payload, mut evidence) = request(id, &host)?;
                let at = worker::now();
                let job = crate::queue::enqueue_postgres(
                    &mut tx,
                    &crate::queue::repository_queue(host["worker_installation"].as_str()),
                    KIND,
                    &payload.to_string(),
                    at,
                )?;
                evidence["queue_job"] = json!(job);
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&request, &REQUEST, &actor, &at, &evidence.to_string()],
                )?;
            }
            tx.commit()?;
        }
    }
    Ok(json!({"redirect":format!("{}?dnf_batch={id}", linux_hosts::PATH)}))
}

fn request(batch: &str, host: &Value) -> Result<(String, Value, Value), Error> {
    let id = crate::auth::random_hex::<16>()?;
    let payload = json!({"rollback_plan":id,"connection_id":host["connection"]});
    let evidence = json!({"batch":batch,"execution":host["execution"],"connection":host["connection"],"worker_installation":host["worker_installation"],"order":order()?});
    Ok((id, payload, evidence))
}

struct Request {
    id: String,
    context: Value,
    form: linux_hosts::Form,
}

fn load(db: &ReadConnection<'_>, job: i64, payload: &Value) -> Result<Option<Request>, Error> {
    let Some(id) = payload["rollback_plan"].as_str().filter(|id| valid_id(id)) else {
        return Ok(None);
    };
    let context = db.one(
        "SELECT data FROM operational_audit WHERE id=? AND kind='linux_dnf_batch_rollback'",
        &[&id],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    let Some(context) = context.filter(|event| {
        event["queue_job"] == job && event["connection"] == payload["connection_id"]
    }) else {
        return Ok(None);
    };
    if result(db, id)?.is_some() {
        return Ok(None);
    }
    Ok(Some(Request {
        id: id.to_owned(),
        form: linux_hosts::Form {
            action: ROLLBACK_PLAN.into(),
            id: context["connection"].as_str().unwrap_or_default().into(),
            dnf_review: context["execution"].as_str().unwrap_or_default().into(),
            ..Default::default()
        },
        context,
    }))
}

impl Request {
    fn resolve(
        &self,
        input: Result<(Value, Option<Value>), Error>,
        transport: &str,
        secrets: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    ) -> Result<Value, Error> {
        let (host, source) = input?;
        if host_transport(&host) != transport {
            return Err("The assigned DNF worker changed.".into());
        }
        let mut event = resolve_simulation(&self.form, &host, source.as_ref(), secrets)?;
        event["worker_installation"] = self.context["worker_installation"].clone();
        event["batch"] = self.context["batch"].clone();
        event["rollback_request"] = json!(self.id);
        Ok(event)
    }

    fn result(
        &self,
        db: &ReadConnection<'_>,
        lock: &str,
        simulation: Result<Value, Error>,
    ) -> Result<(Option<Value>, Value), Error> {
        let host = read_host(db, &self.form.id, lock)?;
        let mut receipt = self.context.clone();
        receipt["request"] = json!(self.id);
        let simulation = match simulation {
            Ok(event)
                if host.is_some_and(|host| {
                    authorization::binding(&host) == event["settings_binding"]
                        && host["boot_observation"]["started_at"] == event["inventory_started_at"]
                }) && rollback_source(db, &self.form.id, &self.form.dnf_review)?.is_some() =>
            {
                receipt["outcome"] = event["outcome"].clone();
                receipt["simulation"] = event["audit_id"].clone();
                Some(event)
            }
            Ok(_) => {
                receipt["outcome"] = json!("stale");
                None
            }
            Err(_) => {
                receipt["outcome"] = json!("unavailable");
                None
            }
        };
        Ok((simulation, receipt))
    }
}

pub(in crate::console_changes::inventory::dnf) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    let request = load(&ReadConnection::Sqlite(db), job.id, &job.payload)?;
    let resolved = request.as_ref().map(|request| {
        request.resolve(
            prepare_simulation(&ReadConnection::Sqlite(db), &request.form),
            job.transport(),
            |reference| crate::secrets::bundle(db, reference),
        )
    });
    let at = worker::now();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !job.complete(&tx, at)? {
        return Ok("lease_lost");
    }
    if let Some((request, resolved)) = request.zip(resolved) {
        let (simulation, receipt) = request.result(&ReadConnection::Sqlite(&tx), "", resolved)?;
        if let Some(simulation) = simulation {
            let id = simulation["audit_id"]
                .as_str()
                .ok_or("DNF simulation record is unavailable.")?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,'worker',?3,?4)",
                rusqlite::params![id, ACTION, at, simulation.to_string()],
            )?;
        }
        write_sqlite(&tx, RESULT_KIND, "worker", at, &receipt)?;
    }
    tx.commit()?;
    Ok("complete")
}

pub(in crate::console_changes::inventory::dnf) fn postgres(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let request = load(&ReadConnection::borrowed_postgres(db), job.id, &job.payload)?;
    let resolved = request.as_ref().map(|request| {
        let input = prepare_simulation(&ReadConnection::borrowed_postgres(db), &request.form);
        request.resolve(input, job.transport(), |reference| {
            crate::secrets::bundle_postgres(db, reference)
        })
    });
    let at = worker::now();
    let mut tx = db.transaction()?;
    if !job.finish(&mut tx, at, None)? {
        return Ok("lease_lost");
    }
    if let Some((request, resolved)) = request.zip(resolved) {
        let (simulation, receipt) = request.result(
            &ReadConnection::borrowed_generic(&mut tx),
            " FOR UPDATE",
            resolved,
        )?;
        if let Some(simulation) = simulation {
            let id = simulation["audit_id"]
                .as_str()
                .ok_or("DNF simulation record is unavailable.")?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,'worker',$3,$4)",
                &[&id, &ACTION, &at, &simulation.to_string()],
            )?;
        }
        write_postgres(&mut tx, RESULT_KIND, "worker", at, &receipt)?;
    }
    tx.commit()?;
    Ok("complete")
}

pub(in crate::console_changes::inventory::dnf) fn validate_batch(
    db: &ReadConnection<'_>,
    source: Option<&str>,
    approvals: &[Value],
    lock: &str,
) -> Result<(), Error> {
    let Some(source) = source else {
        return Ok(());
    };
    let manifest = batch(db, source, lock)?.ok_or("Choose a recorded source DNF batch.")?;
    let jobs = manifest["jobs"]
        .as_array()
        .ok_or("The source DNF batch has no hosts.")?;
    for approval in approvals {
        let origin = approval["rollback_of"]
            .as_str()
            .ok_or("Only approved rollbacks can enter a recovery batch.")?;
        let matches_source = jobs
            .iter()
            .any(|job| job["execution"] == origin && job["connection"] == approval["connection"]);
        let prepared = latest(db, origin)?;
        if !matches_source
            || !prepared.is_some_and(|plan| {
                plan["outcome"] == "single_package" && plan["simulation"] == approval["simulation"]
            })
        {
            return Err("A rollback approval no longer matches the source batch simulation. Refresh the batch.".into());
        }
    }
    Ok(())
}
