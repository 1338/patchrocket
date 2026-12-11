mod authorization;
pub(crate) mod execution;
mod simulation_job;

use std::time::Duration;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use super::*;

pub(crate) fn action(value: &str) -> bool {
    matches!(
        value,
        ACTION
            | ROLLBACK_PLAN
            | authorization::APPROVE
            | authorization::REVOKE
            | execution::BATCH
            | execution::RECOVER
            | execution::batches::CONTROL
            | execution::batches::recovery::REQUEST
            | execution::APPLY
            | execution::VERIFY
    )
}

pub(crate) const ACTION: &str = "linux_dnf_simulate";
const ROLLBACK_PLAN: &str = "linux_dnf_rollback_simulate";
const SCRIPT: &[u8] = include_bytes!("../../../resources/vm-packages/dnf-plan.py");
const ROW_LIMIT: usize = 50;

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Package {
    name: String,
    version: String,
    repository: String,
}

#[derive(Deserialize)]
struct Resolution {
    status: String,
    artifact_sha256: Option<String>,
    #[serde(default)]
    install: Vec<Package>,
    #[serde(default)]
    remove: Vec<Package>,
    #[serde(default)]
    install_count: usize,
    #[serde(default)]
    remove_count: usize,
}

pub(crate) fn token(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:+~^-".contains(&byte))
}

pub(crate) fn dashboard(mut store: Store, form: &linux_hosts::Form, actor: &str) -> Response {
    let result = if matches!(form.action.as_str(), ACTION | ROLLBACK_PLAN) {
        simulate(&mut store, form, actor)
    } else if form.action == execution::batches::recovery::REQUEST {
        execution::batches::recovery::submit(&mut store, form, actor)
    } else if form.action == execution::batches::CONTROL {
        execution::batches::control(&mut store, form, actor)
    } else if matches!(
        form.action.as_str(),
        execution::APPLY | execution::VERIFY | execution::BATCH | execution::RECOVER
    ) {
        execution::run(&mut store, form, actor)
    } else {
        authorization::run(&mut store, form, actor)
    };
    match result {
        Ok(result) => Json(result).into_response(),
        Err(error)
            if error.is::<rusqlite::Error>()
                || error.is::<postgres::Error>()
                || error.is::<serde_json::Error>() =>
        {
            server::api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The DNF action could not be recorded.",
            )
        }
        Err(error) => server::api_error(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string()),
    }
}

pub(crate) fn fleet_approvals(
    db: &ReadConnection<'_>,
) -> Result<std::collections::BTreeMap<String, Value>, Error> {
    Ok(db
        .query(
            "SELECT json_extract(a.data, '$.connection'),a.data FROM operational_audit a
         WHERE a.kind='linux_dnf_approve'
         AND NOT EXISTS (SELECT 1 FROM operational_audit r
             WHERE r.kind IN ('linux_dnf_revoke','linux_dnf_apply')
             AND json_extract(r.data, '$.approval')=a.id)
         ORDER BY a.created_at,a.id",
            &[],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    serde_json::from_str(&row.get::<_, String>(1)?)?,
                ))
            },
        )?
        .into_iter()
        .collect())
}

pub(crate) fn fleet_review(
    db: &ReadConnection<'_>,
    connection: &str,
    host: &Value,
    approval: &Value,
) -> Result<Option<Value>, Error> {
    let simulation = latest(db, connection)?;
    if !authorization::current(db, connection, host, Some(approval), simulation.as_ref())?
        || execution::pending(db, connection)?
    {
        return Ok(None);
    }
    Ok(Some(
        json!({"id":approval["approval"],"package":approval["package"],
        "installed":approval["installed"],"candidate":approval["candidate"],"rollback_of":approval["rollback_of"]}),
    ))
}

pub(crate) fn review(
    db: &ReadConnection<'_>,
    connection: &str,
    host: &Value,
) -> Result<Value, Error> {
    let simulation = latest(db, connection)?;
    let approval = authorization::active(db, connection)?;
    let execution = execution::latest(db, connection)?;
    let mut result = simulation.as_ref().map(display_simulation);
    if let Some((result, simulation)) = result.as_mut().zip(simulation.as_ref()) {
        result["can_approve"] = json!(
            approval.is_none()
                && !execution::requires_verification(execution.as_ref())
                && authorization::reviewable(db, connection, host, simulation)?
        );
    }
    let current =
        authorization::current(db, connection, host, approval.as_ref(), simulation.as_ref())?;
    let approval = approval.map(|value| json!({"id":value["approval"],"simulation":value["simulation"],
        "package":value["package"],"candidate":value["candidate"],"approved_at":value["approved_at"],
        "rollback_of":value["rollback_of"],"current":current}));
    Ok(
        json!({"simulation":result,"simulation_job":simulation_job::status(db, connection)?,"approval":approval,"execution":execution}),
    )
}

fn display_simulation(event: &Value) -> Value {
    let mut safe = event.clone();
    if let Some(fields) = safe.as_object_mut() {
        for field in ["machine", "known_hosts_sha256", "settings_binding"] {
            fields.remove(field);
        }
    }
    safe
}

pub(crate) fn latest(db: &ReadConnection<'_>, connection: &str) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT data FROM operational_audit WHERE kind='linux_dnf_simulate'
         AND json_extract(data, '$.connection')=?
         ORDER BY created_at DESC, json_extract(data, '$.order') DESC, id DESC LIMIT 1",
        &[&connection],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )
}

fn simulate(store: &mut Store, form: &linux_hosts::Form, actor: &str) -> Result<Value, Error> {
    let (host, source) = prepare_simulation(&store.read(), form)?;
    if host["inventory_worker"].is_string() {
        return simulation_job::enqueue(store, form, actor, &host["inventory_worker"]);
    }
    let event = resolve_simulation(form, &host, source.as_ref(), |reference| match store {
        Store::Sqlite(db) => crate::secrets::bundle(db, reference),
        Store::Postgres(db) => crate::secrets::bundle_postgres(db.as_mut(), reference),
    })?;
    let audit = event["audit_id"]
        .as_str()
        .ok_or("DNF simulation record is unavailable.")?;
    let at = event["observed_at"]
        .as_i64()
        .ok_or("DNF simulation time is unavailable.")?;
    let data = event.to_string();
    match store {
        Store::Sqlite(db) => {
            db.execute("INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                rusqlite::params![audit, ACTION, actor, at, data])?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            tx.query_opt(
                "SELECT id FROM inventory_connections WHERE id=$1 AND kind='vm' FOR UPDATE",
                &[&form.id],
            )?
            .ok_or("The Linux host was removed before the simulation finished.")?;
            tx.execute("INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&audit,&ACTION,&actor,&at,&data])?;
            tx.commit()?;
        }
    }
    let mut result = display_simulation(&event);
    let db = store.read();
    result["can_approve"] = json!(
        authorization::reviewable(&db, &form.id, &host, &event)?
            && authorization::active(&db, &form.id)?.is_none()
            && !execution::pending(&db, &form.id)?
    );
    Ok(result)
}

fn prepare_simulation(
    db: &ReadConnection<'_>,
    form: &linux_hosts::Form,
) -> Result<(Value, Option<Value>), Error> {
    if !valid_connection(&form.id) {
        return Err("Choose a saved Linux host.".into());
    }
    let source = if form.action == ROLLBACK_PLAN {
        Some(
            execution::rollback_source(db, &form.id, &form.dnf_review)?
                .ok_or("Only the most recent verified DNF upgrade can be rolled back.")?,
        )
    } else {
        None
    };
    let raw = db
        .one(
            "SELECT data FROM inventory_connections WHERE id=? AND kind='vm'",
            &[&form.id],
            |row| row.get::<_, String>(0),
        )?
        .ok_or("Choose a saved Linux host.")?;
    let host: Value = serde_json::from_str(&raw)?;
    Ok((host, source))
}

fn simulation_candidate<'a>(
    form: &'a linux_hosts::Form,
    host: &Value,
    source: Option<&'a Value>,
) -> Result<(Package, &'a str), Error> {
    let (candidate, installed) = if let Some(source) = source {
        (
            Package {
                name: execution::arg(source, "package")?.to_owned(),
                version: execution::arg(source, "installed")?.to_owned(),
                repository: execution::arg(source, "repository")?.to_owned(),
            },
            execution::arg(source, "candidate")?,
        )
    } else {
        (
            Package {
                name: form.dnf_package.clone(),
                version: form.dnf_version.clone(),
                repository: form.dnf_repository.clone(),
            },
            form.dnf_installed.as_str(),
        )
    };
    if !candidate.name.contains('.')
        || ![
            candidate.name.as_str(),
            &candidate.version,
            &candidate.repository,
            installed,
        ]
        .into_iter()
        .all(token)
    {
        return Err(
            "Choose a candidate with one installed version from the latest DNF report.".into(),
        );
    }
    let observed = &host["boot_observation"];
    let recorded = &observed["dnf_candidates"];
    if host["dnf_candidates"] != true
        || (source.is_none()
            && (!matches!(recorded["status"].as_str(), Some("complete" | "truncated"))
                || !recorded["entries"].as_array().is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry["name"] == candidate.name
                            && entry["candidate"] == candidate.version
                            && entry["repository"] == candidate.repository
                            && entry["installed"] == installed
                    })
                })))
    {
        return Err(
            "The candidate changed or was removed. Collect inventory and select it again.".into(),
        );
    }
    Ok((candidate, installed))
}

fn resolve_simulation(
    form: &linux_hosts::Form,
    host: &Value,
    source: Option<&Value>,
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Value, Error> {
    let (candidate, installed) = simulation_candidate(form, host, source)?;
    let observed = &host["boot_observation"];
    let machine = observed["machine_hash"]
        .as_str()
        .filter(|value| server::asset_id(value))
        .ok_or(
            "Collect inventory from a host with a machine ID before simulating a package update.",
        )?;
    let (target, bundle) = linux_hosts::credentials_with(host, resolve)?;
    let (_, known_hosts, port) = linux_hosts::ssh_settings(&bundle, &host["port"])?;
    if observed["asset_id"] != linux_hosts::ssh_asset_id(target, port) {
        return Err("The SSH port changed. Collect host inventory again.".into());
    }
    let pin = linux_hosts::archives::pin_digest(known_hosts);
    if source.is_some_and(|source| {
        source["asset"] != observed["asset_id"]
            || source["machine"] != machine
            || source["target"] != target
            || source["port"] != port
            || source["known_hosts_sha256"] != pin
    }) {
        return Err(
            "The machine or pinned SSH connection changed since the verified upgrade.".into(),
        );
    }
    let operation = if source.is_some() {
        "rollback-plan"
    } else {
        "plan"
    };
    let args = [
        candidate.name.as_str(),
        installed,
        &candidate.version,
        &candidate.repository,
        machine,
    ]
    .map(|value| format!("'{value}'"));
    let command = [
        "/usr/bin/python3",
        "-I",
        "-",
        operation,
        &args[0],
        &args[1],
        &args[2],
        &args[3],
        &args[4],
    ];
    let output = linux_hosts::run_ssh(
        target,
        &host["port"],
        &bundle,
        SCRIPT,
        &command,
        96 * 1024,
        Duration::from_secs(30),
    );
    let resolution = output.ok().and_then(|(ok, output)| {
        ok.then(|| serde_json::from_str::<Resolution>(&output).ok())
            .flatten()
    });
    let outcome = classify(resolution.as_ref(), &candidate, installed);
    let at = worker::now();
    let audit = crate::auth::random_hex::<16>()?;
    let order = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros()
        .to_string();
    let mut event = json!({"connection":form.id,"asset":observed["asset_id"],"target":target,
        "package":candidate.name,"installed":installed,"candidate":candidate.version,"repository":candidate.repository,
        "inventory_at":observed["finished_at"],"inventory_started_at":observed["started_at"],
        "settings_binding":authorization::binding(host),"known_hosts_sha256":pin,
        "rollback_of":source.as_ref().map(|_| &form.dnf_review),
         "machine":machine,"port":port,"distribution":observed["distribution"],"release":observed["release"],"observed_at":at,"order":order,"outcome":outcome,"audit_id":audit});
    if matches!(outcome, "single_package" | "additional_changes")
        && let Some(result) = resolution
    {
        event["artifact_sha256"] =
            json!(result.artifact_sha256.filter(|sha| server::asset_id(sha)));
        event["install"] = json!(result.install);
        event["remove"] = json!(result.remove);
        event["install_count"] = json!(result.install_count);
        event["remove_count"] = json!(result.remove_count);
    }
    Ok(event)
}

fn classify(result: Option<&Resolution>, candidate: &Package, installed: &str) -> &'static str {
    let Some(result) = result else {
        return "unavailable";
    };
    match result.status.as_str() {
        "identity_changed" => return "identity_changed",
        "installed_changed" => return "installed_changed",
        "candidate_changed" => return "candidate_changed",
        "conflict" => return "conflict",
        "unsupported" => return "unsupported",
        "resolved" => (),
        _ => return "unavailable",
    }
    if result.install_count.min(ROW_LIMIT) != result.install.len()
        || result.remove_count.min(ROW_LIMIT) != result.remove.len()
        || result.install.iter().chain(&result.remove).any(|row| {
            !token(&row.name)
                || !token(&row.version)
                || !(token(&row.repository) || row.repository == "@System")
        })
    {
        return "unavailable";
    }
    if result.install_count <= ROW_LIMIT && !result.install.contains(candidate) {
        return "candidate_changed";
    }
    if result.install_count == 1
        && result.remove_count == 1
        && &result.install[0] == candidate
        && result.remove[0].name == candidate.name
        && result.remove[0].version == installed
        && result.remove[0].repository == "@System"
    {
        "single_package"
    } else {
        "additional_changes"
    }
}
