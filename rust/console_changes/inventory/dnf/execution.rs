pub(crate) mod batches;
mod canary;
pub(crate) mod jobs;
use crate::maintenance_window as schedule;
mod verification;
mod waves;

use super::*;

pub(super) const APPLY: &str = "linux_dnf_apply";
pub(super) const VERIFY: &str = "linux_dnf_verify";
pub(crate) const KIND: &str = "apply-dnf-update";
const STARTED: &str = "linux_dnf_worker_started";
const RESULT: &str = "linux_dnf_apply_result";
const TIMEOUT: u64 = 600;
const OBSERVE: &[u8] = br#"
set -eu
if [ -e /run/patchrocket-dnf.lock ]; then
    exec 9</run/patchrocket-dnf.lock
    flock -sn 9
fi
name=$1
machine=$2
current=$(sha256sum < /etc/machine-id)
[ "${current%% *}" = "$machine" ]
rpm -q --qf '%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' -- "$name"
"#;

fn latest_claim(
    db: &ReadConnection<'_>,
    connection: &str,
) -> Result<Option<(String, String, i64)>, Error> {
    db.one(
        "SELECT id,data,created_at FROM operational_audit
         WHERE kind='linux_dnf_apply' AND json_extract(data, '$.connection')=?
         ORDER BY created_at DESC, json_extract(data, '$.order') DESC,id DESC LIMIT 1",
        &[&connection],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )
}

pub(super) fn latest(db: &ReadConnection<'_>, connection: &str) -> Result<Option<Value>, Error> {
    let claim = latest_claim(db, connection)?;
    let Some((id, raw, at)) = claim else {
        return Ok(None);
    };
    Ok(Some(execution_view(
        db,
        &id,
        &serde_json::from_str(&raw)?,
        at,
    )?))
}

fn execution_outcome<'a>(
    started: bool,
    result: Option<&'a Value>,
    verification: Option<&'a Value>,
) -> &'a str {
    verification
        .and_then(|event| event["outcome"].as_str())
        .filter(|value| matches!(*value, "verified" | "unchanged"))
        .or_else(|| result.and_then(|event| event["outcome"].as_str()))
        .unwrap_or(if started { "running" } else { "queued" })
}

fn execution_view(
    db: &ReadConnection<'_>,
    id: &str,
    event: &Value,
    at: i64,
) -> Result<Value, Error> {
    let result = event_for(db, id, RESULT)?;
    let queued = event["queue_job"].is_number();
    let worker_started = if queued {
        event_for(db, id, STARTED)?
    } else {
        None
    };
    let started_at = if queued {
        worker_started
            .as_ref()
            .and_then(|event| event["started_at"].as_i64())
    } else {
        Some(at)
    };
    let verification = event_for(db, id, VERIFY)?;
    let outcome = execution_outcome(started_at.is_some(), result.as_ref(), verification.as_ref());
    let can_verify = matches!(outcome, "installed" | "unknown")
        || (outcome == "running"
            && started_at
                .is_some_and(|start| worker::now().saturating_sub(start) >= TIMEOUT as i64));
    let verification_pending = if can_verify {
        verification::pending_job(db, id, &event["connection"])?
    } else {
        None
    };
    let schedule = schedule::state(&event["batch_window"], worker::now());
    let window_pending = outcome == "queued" && matches!(schedule, schedule::State::Waiting(_));
    let window_occurrence = if outcome == "queued" {
        json!(schedule.occurrence())
    } else {
        worker_started
            .as_ref()
            .map(|event| event["dispatch_window"].clone())
            .unwrap_or(Value::Null)
    };
    let paused = outcome == "queued" && batches::paused(db, &event["batch"])?;
    let canary_hold =
        if outcome == "queued" && !window_pending && !paused && event["wave"].is_null() {
            canary::readiness(db, id, event)?
                .err()
                .map(canary::Hold::reason)
        } else {
            result
                .as_ref()
                .and_then(|event| event["canary_stop"].as_str())
        };
    let wave_hold = if outcome == "queued" && !window_pending && !paused {
        waves::readiness(db, event)?.err().map(|hold| hold.data())
    } else {
        result.as_ref().and_then(|event| {
            event["wave_stop"]
                .as_object()
                .map(|_| event["wave_stop"].clone())
        })
    };
    Ok(json!({"id":id,"outcome":outcome,"package":event["package"],
        "candidate":event["candidate"],"installed":event["installed"],"rollback_of":event["rollback_of"],
        "auto_verify":event["auto_verify"],"worker_installation":event["worker_installation"],"paused":paused,"window_pending":window_pending,"started_at":started_at,"queued_at":at,"queue_job":event["queue_job"],"batch":event["batch"],"can_verify":can_verify,"verification_pending":verification_pending,"verification_job":result.as_ref().map(|event| &event["verification_job"]),
        "canary":event["canary"],"canary_hold":canary_hold,"wave":event["wave"],"wave_hold":wave_hold,"batch_window":event["batch_window"],"window_occurrence":window_occurrence,
        "verification":verification.as_ref().map(|event| json!({"outcome":event["outcome"],"observed_version":event["observed_version"],"follow_up_inventory":event["follow_up_inventory"]}))}))
}

pub(super) fn rollback_source(
    db: &ReadConnection<'_>,
    connection: &str,
    id: &str,
) -> Result<Option<Value>, Error> {
    if !valid_connection(id)
        || !latest(db, connection)?.is_some_and(|event| {
            event["id"] == id && event["outcome"] == "verified" && event["rollback_of"].is_null()
        })
    {
        return Ok(None);
    }
    db.one(
        "SELECT data FROM operational_audit WHERE id=? AND kind='linux_dnf_apply'",
        &[&id],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )
}

pub(super) fn requires_verification(event: Option<&Value>) -> bool {
    event.is_some_and(|event| {
        matches!(
            event["outcome"].as_str(),
            Some("queued" | "running" | "installed" | "unknown")
        )
    })
}

pub(super) fn pending(db: &ReadConnection<'_>, connection: &str) -> Result<bool, Error> {
    Ok(requires_verification(latest(db, connection)?.as_ref()))
}
fn event_for(db: &ReadConnection<'_>, id: &str, kind: &str) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT data FROM operational_audit WHERE kind=? AND json_extract(data, '$.execution')=?
         ORDER BY created_at DESC, json_extract(data, '$.order') DESC,id DESC LIMIT 1",
        &[&kind, &id],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )
}

fn order() -> Result<String, Error> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros()
        .to_string())
}

pub(super) const BATCH: &str = "linux_dnf_batch";
pub(super) const RECOVER: &str = "linux_dnf_batch_rollback_apply";

pub(super) fn run(
    store: &mut Store,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<Value, Error> {
    if form.action == RECOVER {
        if !valid_id(&form.batch_id) {
            return Err("Choose a recorded source DNF batch.".into());
        }
        let targets = batch_targets(&form.dnf_batch_reviews, 1)?;
        let batch = crate::auth::random_hex::<16>()?;
        let jobs = enqueue_many(
            store,
            &targets,
            actor,
            BatchOptions {
                id: Some(&batch),
                source_batch: Some(&form.batch_id),
                parallel: 1,
                wave_width: Some(1),
                auto_verify: form.dnf_auto_verify == "1",
                ..BatchOptions::default()
            },
        )?;
        return Ok(
            json!({"batch":batch,"jobs":jobs,"redirect":format!("{}?dnf_batch={batch}",linux_hosts::PATH)}),
        );
    }
    if form.action == BATCH {
        let targets = batch_targets(&form.dnf_batch_reviews, 2)?;
        let batch = crate::auth::random_hex::<16>()?;
        let canary = (!form.dnf_batch_canary.is_empty()).then_some(form.dnf_batch_canary.as_str());
        let window = crate::maintenance_schedules::select(&store.read(), form, worker::now())?;
        let width = waves::width(&form.dnf_wave_width)?;
        let parallel = batches::parallel(&form.dnf_parallel)?;
        let jobs = enqueue_many(
            store,
            &targets,
            actor,
            BatchOptions {
                id: Some(&batch),
                source_batch: None,
                canary,
                window: window.clone(),
                wave_width: width,
                parallel,
                auto_verify: form.dnf_auto_verify == "1",
            },
        )?;
        return Ok(json!({"batch":batch,"jobs":jobs,"batch_window":window,"parallel":parallel}));
    }
    if !valid_id(&form.id) || !valid_id(&form.dnf_review) {
        return Err("Choose a DNF approval or execution from this host.".into());
    }
    if form.action == VERIFY {
        verify(
            store,
            form,
            actor,
            &crate::auth::random_hex::<16>()?,
            worker::now(),
        )?;
    } else {
        enqueue_many(
            store,
            &[(&form.id, &form.dnf_review)],
            actor,
            BatchOptions::default(),
        )?;
    }
    Ok(json!({"redirect":format!("{}?edit={}#dnf-candidates", linux_hosts::PATH, form.id)}))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && crate::onboarding::allowed_id(id)
}

fn batch_targets(raw: &str, minimum: usize) -> Result<Vec<(&str, &str)>, Error> {
    use std::collections::BTreeMap;

    let invalid = format!("Select between {minimum} and 25 approved DNF hosts, each once.");
    if raw.len() > linux_hosts::MAX_HEALTH_REFRESH * 66 {
        return Err(invalid.clone().into());
    }
    let mut targets = BTreeMap::new();
    for pair in raw.split(',') {
        let (host, approval) = pair.split_once(':').ok_or(invalid.as_str())?;
        if !valid_id(host) || !valid_id(approval) || targets.insert(host, approval).is_some() {
            return Err(invalid.clone().into());
        }
    }
    if !(minimum..=linux_hosts::MAX_HEALTH_REFRESH).contains(&targets.len()) {
        return Err(invalid.clone().into());
    }
    // Concurrent batches acquire the PostgreSQL host locks in the same order.
    Ok(targets.into_iter().collect())
}

#[derive(Default)]
struct BatchOptions<'a> {
    id: Option<&'a str>,
    source_batch: Option<&'a str>,
    canary: Option<&'a str>,
    window: Option<schedule::Window>,
    wave_width: Option<usize>,
    auto_verify: bool,
    parallel: usize,
}

fn enqueue_many(
    store: &mut Store,
    targets: &[(&str, &str)],
    actor: &str,
    options: BatchOptions<'_>,
) -> Result<Vec<Value>, Error> {
    let BatchOptions {
        id: batch,
        source_batch,
        canary: canary_host,
        ref window,
        wave_width,
        auto_verify,
        parallel,
    } = options;
    let at = worker::now();
    let available_at = window
        .as_ref()
        .map_or(at, |window| window.starts_at.max(at));
    let mut jobs = Vec::with_capacity(targets.len());
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let db = ReadConnection::Sqlite(&tx);
            let mut prepared = prepare_targets(&db, targets, "")?;
            batches::recovery::validate_batch(&db, source_batch, &prepared, "")?;
            let canary = canary::arrange(&db, &mut prepared, canary_host)?;
            waves::order(&mut prepared, wave_width, canary.is_some())?;
            for (index, approval) in prepared.into_iter().enumerate() {
                let wave = waves::number(wave_width, canary.is_some(), index);
                let execution = canary::execution_id(canary.as_ref(), &approval)?;
                let payload = json!({"execution":execution,"connection_id":approval["connection"]});
                let job = crate::queue::enqueue(
                    &tx,
                    &crate::queue::repository_queue(approval["worker_installation"].as_str()),
                    KIND,
                    &payload,
                    available_at,
                )?;
                jobs.push(batch_item(
                    &execution,
                    job,
                    &approval,
                    canary.as_ref(),
                    wave,
                ));
                let data = claim(approval, job, &options, canary.as_ref(), wave)?.to_string();
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                    rusqlite::params![execution,APPLY,actor,at,data],
                )?;
            }
            if let Some(batch) = batch {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                    rusqlite::params![batch,BATCH,actor,at,json!({"jobs":jobs,"canary":canary,"batch_window":window,"auto_verify":auto_verify,"parallel":parallel,"source_batch":source_batch}).to_string()],
                )?;
            }
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let (mut prepared, canary) = {
                let db = ReadConnection::borrowed_generic(&mut tx);
                let mut prepared = prepare_targets(&db, targets, " FOR UPDATE")?;
                batches::recovery::validate_batch(&db, source_batch, &prepared, " FOR UPDATE")?;
                let canary = canary::arrange(&db, &mut prepared, canary_host)?;
                (prepared, canary)
            };
            waves::order(&mut prepared, wave_width, canary.is_some())?;
            for (index, approval) in prepared.into_iter().enumerate() {
                let wave = waves::number(wave_width, canary.is_some(), index);
                let execution = canary::execution_id(canary.as_ref(), &approval)?;
                let payload = json!({"execution":execution,"connection_id":approval["connection"]});
                let job: i64 = crate::queue::enqueue_postgres(
                    &mut tx,
                    &crate::queue::repository_queue(approval["worker_installation"].as_str()),
                    KIND,
                    &payload.to_string(),
                    available_at,
                )?;
                jobs.push(batch_item(
                    &execution,
                    job,
                    &approval,
                    canary.as_ref(),
                    wave,
                ));
                let data = claim(approval, job, &options, canary.as_ref(), wave)?.to_string();
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&execution,&APPLY,&actor,&at,&data],
                )?;
            }
            if let Some(batch) = batch {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&batch,&BATCH,&actor,&at,&json!({"jobs":jobs,"canary":canary,"batch_window":window,"auto_verify":auto_verify,"parallel":parallel,"source_batch":source_batch}).to_string()],
                )?;
            }
            tx.commit()?;
        }
    }
    Ok(jobs)
}

fn batch_item(
    execution: &str,
    job: i64,
    approval: &Value,
    canary: Option<&Value>,
    wave: Option<usize>,
) -> Value {
    json!({"execution":execution,"job":job,"connection":approval["connection"],"target":approval["target"],
        "approval":approval["approval"],"package":approval["package"],"candidate":approval["candidate"],
        "rollback_of":approval["rollback_of"],"wave":wave,"canary":canary.is_some_and(|canary| canary["execution"] == execution)})
}

fn prepare_targets(
    db: &ReadConnection<'_>,
    targets: &[(&str, &str)],
    lock: &str,
) -> Result<Vec<Value>, Error> {
    let mut machines = std::collections::BTreeSet::new();
    let mut approved = Vec::with_capacity(targets.len());
    for (connection, approval) in targets {
        let event = prepare(db, connection, approval, lock)?;
        let machine = event["machine"]
            .as_str()
            .ok_or("The DNF approval has no machine identity.")?;
        if !machines.insert(machine.to_owned()) {
            return Err(
                "The batch includes more than one SSH connection for the same Linux machine."
                    .into(),
            );
        }
        approved.push(event);
    }
    Ok(approved)
}

fn claim(
    mut event: Value,
    job: i64,
    options: &BatchOptions<'_>,
    canary: Option<&Value>,
    wave: Option<usize>,
) -> Result<Value, Error> {
    event["canary"] = json!(canary);
    event["batch"] = json!(options.id);
    event["source_batch"] = json!(options.source_batch);
    event["batch_window"] = json!(&options.window);
    event["auto_verify"] = json!(options.auto_verify);
    event["wave"] = json!(wave);
    event["queue_job"] = json!(job);
    event["order"] = json!(order()?);
    Ok(event)
}

fn receipt(value: &Value, id: &str, outcome: &str) -> Result<Value, Error> {
    Ok(
        json!({"execution":id,"connection":value["connection"],"asset":value["asset"],
        "approval":value["approval"],"simulation":value["simulation"],"package":value["package"],
        "queue_job":value["queue_job"],"worker_installation":value["worker_installation"],"batch":value["batch"],"source_batch":value["source_batch"],"canary_evidence":value["canary_evidence"],"canary_stop":value["canary_stop"],"wave":value["wave"],"wave_evidence":value["wave_evidence"],"wave_stop":value["wave_stop"],"batch_window":value["batch_window"],"dispatch_window":value["dispatch_window"],
        "installed":value["installed"],"candidate":value["candidate"],"rollback_of":value["rollback_of"],"outcome":outcome,"order":order()?}),
    )
}

fn host_transport(host: &Value) -> String {
    crate::queue::repository_queue(host["inventory_worker"].as_str())
}

fn read_host(db: &ReadConnection<'_>, id: &str, lock: &str) -> Result<Option<Value>, Error> {
    db.one(
        &format!("SELECT data FROM inventory_connections WHERE id=? AND kind='vm'{lock}"),
        &[&id],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )
}

fn prepare(
    db: &ReadConnection<'_>,
    connection: &str,
    approval_id: &str,
    lock: &str,
) -> Result<Value, Error> {
    let host = read_host(db, connection, lock)?.ok_or("Choose a saved Linux host.")?;
    if pending(db, connection)? {
        return Err("Verify the previous DNF execution first.".into());
    }
    let mut approval = authorization::active(db, connection)?
        .filter(|value| value["approval"] == approval_id)
        .ok_or("Choose an unused DNF approval from this host.")?;
    let simulation = super::latest(db, connection)?;
    if !authorization::current(db, connection, &host, Some(&approval), simulation.as_ref())? {
        return Err("The DNF approval is stale. Review a new simulation before applying.".into());
    }
    approval["worker_installation"] = host["inventory_worker"].clone();
    Ok(approval)
}

fn credentials(
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    host: &Value,
    event: &Value,
    check_settings: bool,
) -> Result<(String, Value), Error> {
    let (target, bundle) = linux_hosts::credentials_with(host, resolve)?;
    let (_, known_hosts, port) = linux_hosts::ssh_settings(&bundle, &host["port"])?;
    if event["known_hosts_sha256"] != linux_hosts::archives::pin_digest(known_hosts)
        || event["port"] != port
        || event["target"] != target
        || (check_settings && event["settings_binding"] != authorization::binding(host))
    {
        return Err("The managed SSH connection or pinned keys changed.".into());
    }
    Ok((target.to_owned(), bundle))
}

pub(super) fn arg<'a>(event: &'a Value, key: &str) -> Result<&'a str, Error> {
    event[key]
        .as_str()
        .filter(|value| token(value))
        .ok_or_else(|| "The DNF receipt has invalid package evidence.".into())
}

fn apply(
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    host: &Value,
    event: &Value,
    started_at: i64,
) -> Result<&'static str, Error> {
    let (target, bundle) = credentials(resolve, host, event, true)?;
    let args = [
        "package",
        "installed",
        "candidate",
        "repository",
        "machine",
        "artifact_sha256",
    ]
    .map(|field| arg(event, field))
    .into_iter()
    .collect::<Result<Vec<_>, _>>()?;
    let args = args
        .iter()
        .map(|value| format!("'{value}'"))
        .collect::<Vec<_>>();
    let mut command = Vec::new();
    if !target.starts_with("root@") {
        command.extend(["sudo", "-n", "--"]);
    }
    let operation = if event["rollback_of"].is_string() {
        "rollback-apply"
    } else {
        "apply"
    };
    command.extend(["/usr/bin/python3", "-I", "-", operation]);
    command.extend(args.iter().map(String::as_str));
    let elapsed = worker::now().saturating_sub(started_at).max(0) as u64;
    let remaining = TIMEOUT.saturating_sub(elapsed);
    if remaining == 0 {
        return Ok("unknown");
    }
    if let Some(end) = event["dispatch_window"]["ends_at"].as_i64()
        && worker::now() >= end
    {
        return Ok("window_closed");
    }
    let output = linux_hosts::run_ssh(
        &target,
        &host["port"],
        &bundle,
        SCRIPT,
        &command,
        4096,
        Duration::from_secs(remaining),
    );
    let result: Option<Value> = output
        .ok()
        .and_then(|(ok, output)| ok.then(|| serde_json::from_str(&output).ok()).flatten());
    Ok(
        match result.as_ref().and_then(|value| value["status"].as_str()) {
            Some("installed") => "installed",
            Some("signature_rejected") => "signature_rejected",
            Some("checksum_changed") => "checksum_changed",
            Some(
                "additional_changes" | "candidate_changed" | "installed_changed"
                | "identity_changed" | "conflict" | "unsupported",
            ) => "held",
            Some("busy") => "busy",
            _ => "unknown",
        },
    )
}

fn verify(
    store: &mut Store,
    form: &linux_hosts::Form,
    actor: &str,
    id: &str,
    at: i64,
) -> Result<(), Error> {
    let db = store.read();
    let latest = latest(&db, &form.id)?
        .filter(|event| event["id"] == form.dnf_review && event["can_verify"] == true)
        .ok_or("Choose the latest DNF execution after it has returned or timed out.")?;
    let host = read_host(&db, &form.id, "")?.ok_or("Choose a saved Linux host.")?;
    if host["inventory_worker"].is_string() {
        drop(db);
        return verification::enqueue_manual(store, form, actor, at);
    }
    let raw = db
        .one(
            "SELECT data FROM operational_audit WHERE id=? AND kind='linux_dnf_apply'",
            &[&form.dnf_review],
            |row| row.get::<_, String>(0),
        )?
        .ok_or("DNF execution not found.")?;
    drop(db);
    let event: Value = serde_json::from_str(&raw)?;
    let evidence = observe(
        |reference| match store {
            Store::Sqlite(db) => crate::secrets::bundle(db, reference),
            Store::Postgres(db) => crate::secrets::bundle_postgres(db.as_mut(), reference),
        },
        &host,
        &event,
        &form.dnf_review,
        &latest,
    )?;
    verification::record(store, id, actor, at, &event, evidence)
}

fn observe(
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    host: &Value,
    event: &Value,
    execution: &str,
    latest: &Value,
) -> Result<Value, Error> {
    let (target, bundle) = credentials(resolve, host, event, false)?;
    let package = arg(event, "package")?;
    let machine = arg(event, "machine")?;
    let args = format!("set -- '{package}' '{machine}'\n");
    let script = [args.as_bytes(), OBSERVE].concat();
    let output = linux_hosts::run_ssh(
        &target,
        &host["port"],
        &bundle,
        &script,
        &["/bin/sh", "-s"],
        4096,
        Duration::from_secs(30),
    );
    let installed = output.as_ref().ok().and_then(|(ok, output)| {
        if !ok {
            return None;
        }
        let (name, value) = output.strip_suffix('\n')?.split_once('\t')?;
        (name == package && token(value)).then_some(value)
    });
    let outcome = if installed == event["candidate"].as_str() && installed.is_some() {
        "verified"
    } else if installed == event["installed"].as_str()
        && installed.is_some()
        && latest["outcome"] != "installed"
    {
        "unchanged"
    } else {
        "unverified"
    };
    let mut evidence = receipt(event, execution, outcome)?;
    evidence["observed_version"] = json!(installed);
    evidence["observed_at_ms"] = json!(worker::now_millis());
    Ok(evidence)
}
