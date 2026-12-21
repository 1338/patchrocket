pub(crate) mod archive;
pub(crate) mod archive_upload;
pub(crate) mod dnf;
mod kube;
mod plan_apply;
mod plan_docker;
mod repository;
mod ssh;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    cluster_settings, connections, docker_inventory, linux_hosts, registry_settings,
    repository_links,
};

const USAGE: &str = "usage: patchrocket inventory [--postgres DSN_FILE | --sqlite DATABASE_PATH] list [ASSET_ID] | connections | worker-settings IMAGE NETWORK | repository PATH [OPTIONS] | discover CONNECTION_ID | scan-connection CONNECTION_ID | scan ASSET_ID | scan-image REFERENCE [--context NAME] | scan-registry PIN [--platform PLATFORM] [--repository ID] | scan-observed IMAGE_ID [--platform PLATFORM] | scan-running --registry HOST [--registry HOST ...] [--scope SCOPE] [--platform PLATFORM] [--refresh] | link-repository ASSET_ID --repository ID [--relationship built-from|source|deployment|provisioning] | check-plan-review REPOSITORY_ID GIT_COMMIT PLAN_JSON | check-plan-authorization REPOSITORY_ID GIT_COMMIT PLAN_JSON SAVED_PLAN TARGET | record-plan-apply REVIEW_AUDIT_ID PLAN_JSON RUN_ID succeeded|failed | run-plan-apply REPOSITORY_ID WORKDIR SAVED_PLAN TARGET RUN_ID [--engine tofu|terraform] [--rollback-of APPLY_AUDIT_ID] | observe-plan-docker APPLY_AUDIT_ID PLAN_JSON RESOURCE_ADDRESS CONTAINER_ASSET_ID | kubernetes CONTEXT [--namespace NAMESPACE] [--credential REF] [--repository ID] | kubernetes-all CONTEXT [--credential REF] | kubernetes-refresh | docker [--context NAME] [--label FILTER] [--repository ID] | linux-ssh TARGET [--credential REF] [--port PORT] | stage-ssh-archive CONNECTION_ID ZIP_FILE SHA256 | stage-ftps-archive CONNECTION_ID ZIP_FILE SHA256 | activate-ssh-archive CONNECTION_ID AUTHORIZATION_ID | rollback-ssh-archive CONNECTION_ID AUTHORIZATION_ID | observe-ssh-archive CONNECTION_ID ACTIVATION_AUDIT_ID | scan-linux-ssh TARGET [--credential REF] [--port PORT] | docker-ssh TARGET [--credential REF] [--port PORT] | linux | linux-import HOST --snapshot FILE";

pub(super) fn run(
    store: &mut Store,
    action: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<(), Error> {
    let result = match (action, args) {
        ("list", []) => list(store, None)?,
        ("list", [id]) if server::asset_id(id) => list(store, Some(id))?,
        ("connections", []) => json!(store.read().query(
            "SELECT id,kind,name FROM inventory_connections ORDER BY kind,lower(name),id",
            &[],
            |row| row.object(),
        )?),
        ("worker-settings", [image, network]) => {
            if !preparation::valid_worker(image, network) {
                return Err("Enter a local worker image and Docker network name or none.".into());
            }
            let value = json!({"image":image,"network":network});
            match store {
                Store::Sqlite(db) => {
                    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    crate::operational_audit::save_runtime_sqlite(
                        &tx,
                        "worker",
                        &value,
                        "Local CLI",
                    )?;
                    tx.commit()?;
                }
                Store::Postgres(db) => {
                    let mut tx = db.transaction()?;
                    crate::operational_audit::save_runtime_postgres(
                        &mut tx,
                        "worker",
                        &value,
                        "Local CLI",
                    )?;
                    tx.commit()?;
                }
            }
            value
        }
        ("repository", [target, flags @ ..]) => repository::register(store, target, flags)?,
        ("discover" | "scan-connection", [id]) if valid_connection(id) => {
            let action = if action == "discover" {
                "discover"
            } else {
                "scan"
            };
            queue_connection(store, id, action, "Local CLI")?
        }
        ("scan", [id]) if server::asset_id(id) => queue_asset_scan(store, id, &json!({}))?,
        ("scan-registry", [reference, flags @ ..]) => {
            let [platform, repository] =
                named_options(flags, ["--platform", "--repository"], USAGE)?;
            if !repository.is_empty() && !server::asset_id(repository) {
                return Err("Choose a registered repository ID.".into());
            }
            register_registry(store, reference, scan_platform(platform), repository)?
        }
        ("scan-image", [reference, flags @ ..]) => {
            let [context] = named_options(flags, ["--context"], USAGE)?;
            register_docker(store, reference, context)?
        }
        ("scan-observed", [id, flags @ ..]) if server::asset_id(id) => {
            let [platform] = named_options(flags, ["--platform"], USAGE)?;
            queue_asset_scan(store, id, &json!({"platform":scan_platform(platform)}))?
        }
        ("scan-running", flags) => scan_running(store, flags)?,
        ("check-plan-review", [repository, revision, path]) => {
            check_plan_gate(store, repository, revision, path, None)?
        }
        ("check-plan-authorization", [repository, revision, path, binary, target]) => {
            check_plan_gate(store, repository, revision, path, Some((binary, target)))?
        }
        ("record-plan-apply", [review, path, run, outcome]) => {
            record_plan_apply(store, review, path, run, outcome, None)?
        }
        ("run-plan-apply", [repository, checkout, binary, target, run, flags @ ..]) => {
            let [engine, rollback_of] = named_options(flags, ["--engine", "--rollback-of"], USAGE)?;
            plan_apply::run(
                store,
                plan_apply::Inputs {
                    repository,
                    checkout,
                    binary,
                    target,
                    run,
                    engine,
                    rollback_of,
                },
            )?
        }
        ("observe-plan-docker", [apply, path, resource, container]) => {
            plan_docker::observe(store, apply, path, resource, container)?
        }
        ("link-repository", [id, flags @ ..]) if server::asset_id(id) => {
            let [repository, relationship] =
                named_options(flags, ["--repository", "--relationship"], USAGE)?;
            if !server::asset_id(repository) {
                return Err("Choose a registered repository ID.".into());
            }
            let relationship = if relationship.is_empty() {
                "built-from"
            } else {
                relationship
            };
            link_repository(store, id, repository, relationship)?
        }
        ("kubernetes" | "kubernetes-all", [context, flags @ ..]) => {
            kube::discover(store, action, context, flags)?
        }
        ("kubernetes-refresh", []) => kube::refresh(store)?,
        ("docker", flags) => discover_docker(store, flags)?,
        ("linux-ssh" | "scan-linux-ssh" | "docker-ssh", [target, flags @ ..]) => {
            ssh::run(store, action, target, flags)?
        }
        ("stage-ssh-archive" | "stage-ftps-archive", [connection, file, digest]) => {
            require_archive_success(archive::stage(
                store,
                connection,
                file,
                digest,
                action == "stage-ftps-archive",
            )?)?
        }
        ("activate-ssh-archive" | "rollback-ssh-archive", [connection, authorization]) => {
            require_archive_success(archive::activate::run(
                store,
                connection,
                authorization,
                action == "rollback-ssh-archive",
                "Local CLI",
            )?)?
        }
        ("observe-ssh-archive", [connection, activation]) => require_archive_success(
            archive::observe::run(store, connection, activation, "Local CLI")?,
        )?,
        ("linux", []) => record_host(store, linux_hosts::local_snapshot()?)?,
        ("linux-import", [host, flags @ ..]) => {
            let [file] = required_options(flags, ["--snapshot"], USAGE)?;
            record_host(store, linux_hosts::import_snapshot(host, Path::new(file))?)?
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(output, "{result}")?;
    Ok(())
}

fn require_archive_success(event: Value) -> Result<Value, Error> {
    if let Some(reason) = event["reason"].as_str() {
        return Err(format!(
            "{reason} Audit ID {}.",
            event["audit_id"].as_str().unwrap_or_default()
        )
        .into());
    }
    Ok(event)
}

pub(crate) fn archive_dashboard_action(
    mut store: Store,
    form: &linux_hosts::Form,
    actor: &str,
    headers: &axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::{
        http::StatusCode,
        response::{IntoResponse, Redirect},
    };
    use linux_hosts::archives::{CANCEL_UPLOAD, EXECUTE, OBSERVE, RESTORE};

    let result = match form.action.as_str() {
        EXECUTE | RESTORE => archive::activate::run(
            &mut store,
            &form.id,
            &form.archive_authorization,
            form.action == RESTORE,
            actor,
        ),
        OBSERVE => archive::observe::run(&mut store, &form.id, &form.archive_activation, actor),
        CANCEL_UPLOAD => match form.archive_upload_job.parse::<i64>() {
            Ok(job) if job > 0 && crate::onboarding::allowed_id(&form.id) => {
                archive::staging::cancel(&mut store, &form.id, job, actor)
            }
            _ => Err(archive::staging::CANCEL_CONFLICT.into()),
        },
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let wants_json = headers
        .get(axum::http::header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("application/json"));
    match result {
        Ok(event) if form.action != OBSERVE && event["reason"].is_string() => {
            if wants_json {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    axum::Json(json!({
                        "error":event["reason"], "audit_id":event["audit_id"],
                    })),
                )
                    .into_response()
            } else {
                let error = require_archive_success(event).expect_err("recorded archive failure");
                (StatusCode::UNPROCESSABLE_ENTITY, error.to_string()).into_response()
            }
        }
        Ok(_) => {
            let destination = form.destination("", &form.id);
            if wants_json {
                axum::Json(json!({"redirect":destination})).into_response()
            } else {
                Redirect::to(&destination).into_response()
            }
        }
        Err(error)
            if error.is::<rusqlite::Error>()
                || error.is::<postgres::Error>()
                || error.is::<serde_json::Error>() =>
        {
            server::api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The ZIP operation could not be recorded. Check Audit before trying again.",
            )
        }
        Err(error) => {
            let message = error.to_string();
            let status =
                if form.action == CANCEL_UPLOAD && message == archive::staging::CANCEL_CONFLICT {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::UNPROCESSABLE_ENTITY
                };
            if wants_json {
                server::api_error(status, &message)
            } else {
                (status, message).into_response()
            }
        }
    }
}

fn discover_docker(store: &mut Store, flags: &[String]) -> Result<Value, Error> {
    let [context, label, repository] =
        named_options(flags, ["--context", "--label", "--repository"], USAGE)?;
    if !repository.is_empty() && !server::asset_id(repository) {
        return Err("Choose a registered repository ID.".into());
    }
    let snapshot = docker_inventory::collect(
        &json!({"context":context,"target":label,"repository":repository}),
    )?;
    let at = observation_time()?;
    let (host, containers) = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let result = docker_inventory::record_sqlite(&tx, snapshot, &at)?;
            tx.commit()?;
            result
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let result = docker_inventory::record(&mut tx, snapshot, &at)?;
            tx.commit()?;
            result
        }
    };
    Ok(json!({"host":host,"containers":containers}))
}

fn register_registry(
    store: &mut Store,
    reference: &str,
    platform: &str,
    repository: &str,
) -> Result<Value, Error> {
    let settings = json!({"target":reference,"platform":platform,"repository":repository});
    let at = observation_time()?;
    let request = json!({"reference":reference,"platform":platform});
    let (id, job) = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = crate::registry_scan::register(&tx, &settings, &at)?;
            let job = crate::asset_schedules::queue_once(&tx, &id, &request, "Local CLI")?;
            tx.commit()?;
            (id, job)
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let id = crate::registry_scan::register_postgres(&mut tx, &settings, &at)?;
            let job =
                crate::asset_schedules::postgres::queue_once(&mut tx, &id, &request, "Local CLI")?;
            tx.commit()?;
            (id, job)
        }
    };
    Ok(asset_scan_result(&id, job))
}

fn register_docker(store: &mut Store, reference: &str, context: &str) -> Result<Value, Error> {
    let context = if context.is_empty() {
        deployment::rollout::current_context()?
    } else {
        context.to_owned()
    };
    let host = deployment::docker_host_in(Some(&context))?;
    let daemon = deployment::docker_daemon_id(["--host", &host])?;
    let image = deployment::inspect_image(reference, &host)?;
    let id = format!("{:x}", Sha256::digest(format!("image/{}", image.digest)));
    let fields = json!({"digest":image.digest,"reference":reference,"repo_digests":image.repo_digests,"docker_context":context,"docker_daemon_id":daemon});
    let at = observation_time()?;
    let request = json!({"docker_context":context});
    let job = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            crate::registry_scan::upsert_asset(&tx, &id, "image", reference, &at, fields)?;
            let job = crate::asset_schedules::queue_once(&tx, &id, &request, "Local CLI")?;
            tx.commit()?;
            job
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            crate::registry_scan::upsert_asset_postgres(
                &mut tx, &id, "image", reference, &at, fields,
            )?;
            let job =
                crate::asset_schedules::postgres::queue_once(&mut tx, &id, &request, "Local CLI")?;
            tx.commit()?;
            job
        }
    };
    Ok(asset_scan_result(&id, job))
}

fn observation_time() -> Result<String, Error> {
    Ok(chrono::DateTime::from_timestamp(worker::now(), 0)
        .ok_or("Invalid inventory observation time.")?
        .to_rfc3339())
}

fn asset_scan_result(id: &str, job: Option<i64>) -> Value {
    json!({"id":id,"status":if job.is_some() {"queued"} else {"pending"},"job":job})
}

fn scan_platform(value: &str) -> &str {
    if value.is_empty() {
        "linux/amd64"
    } else {
        value
    }
}

fn queue_asset_scan(store: &mut Store, id: &str, request: &Value) -> Result<Value, Error> {
    let job = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let job = crate::asset_schedules::queue_once(&tx, id, request, "Local CLI")?;
            tx.commit()?;
            job
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let job =
                crate::asset_schedules::postgres::queue_once(&mut tx, id, request, "Local CLI")?;
            tx.commit()?;
            job
        }
    };
    Ok(asset_scan_result(id, job))
}

fn scan_running(store: &mut Store, flags: &[String]) -> Result<Value, Error> {
    use crate::{asset_schedules::registry_reference, registry_scan};

    let mut registries = std::collections::BTreeSet::new();
    let mut scope = None;
    let mut platform = None;
    let mut refresh = false;
    for (name, value) in options(flags)? {
        match (name, value) {
            ("--registry", Some(host)) if registry_scan::credential_host(host) => {
                registries.insert(host);
            }
            ("--scope", Some(value))
                if scope.is_none() && !value.is_empty() && !value.chars().any(char::is_control) =>
            {
                scope = Some(value)
            }
            ("--platform", Some(value)) if platform.is_none() && !value.is_empty() => {
                platform = Some(value)
            }
            ("--refresh", None) if !refresh => refresh = true,
            _ => return Err(USAGE.into()),
        }
    }
    if registries.is_empty() {
        return Err("Explicitly select one or more registry hosts.".into());
    }
    let platform = scan_platform(platform.unwrap_or_default());
    if registry_scan::platform_parts(platform).is_none() {
        return Err("Supply a supported Linux platform.".into());
    }
    let scope = scope.unwrap_or_default();
    let images: Vec<(String, String)> = store.read().query(
        "SELECT a.id,a.data FROM assets a WHERE a.kind='image' AND EXISTS(
         SELECT 1 FROM asset_links l JOIN assets c ON c.id=l.source_id AND c.kind='container'
         WHERE l.target_id=a.id AND l.kind='RUNS' AND CAST(json_extract(c.data, '$.running') AS TEXT) IN ('1','true')
           AND (?='' OR json_extract(c.data, '$.scope')=?))
         ORDER BY a.id",
        &[&scope, &scope],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut results = Vec::new();
    for (id, raw) in images {
        let asset: Value = serde_json::from_str(&raw)?;
        if !refresh
            && asset["scan_source"]
                .as_str()
                .is_some_and(|source| !source.is_empty())
            && asset["scan_outcome"] != "failed"
        {
            continue;
        }
        let Some(reference) = registry_reference(&asset) else {
            continue;
        };
        let Some((host, _)) = reference.split_once('/') else {
            continue;
        };
        if !registries.contains(host) {
            continue;
        }
        let request = json!({"platform":platform,"reference":reference});
        results.push(queue_asset_scan(store, &id, &request)?);
    }
    Ok(json!(results))
}

fn record_host(store: &mut Store, asset: worker::Discovery) -> Result<Value, Error> {
    let observed = observation_time()?;
    match store {
        Store::Sqlite(db) => linux_hosts::record_sqlite(db, &asset, &observed)?,
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            linux_hosts::record(&mut tx, &asset, &observed)?;
            tx.commit()?;
        }
    }
    Ok(json!({"id":asset.id,"name":asset.name}))
}

fn valid_connection(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn list(store: &mut Store, id: Option<&str>) -> Result<Value, Error> {
    let db = store.read();
    let assets = match id {
        Some(id) => db.query(
            "SELECT id,kind,name,observed_at FROM assets WHERE id=?",
            &[&id],
            |row| row.object(),
        )?,
        None => db.query(
            "SELECT id,kind,name,observed_at FROM assets ORDER BY kind,lower(name),id",
            &[],
            |row| row.object(),
        )?,
    };
    if id.is_some() && assets.is_empty() {
        return Err("Choose a recorded asset ID.".into());
    }
    let findings = db.query(
        "SELECT id,asset_id,source,last_seen,json_extract(data, '$.advisory') AS advisory,
         json_extract(data, '$.package') AS package FROM findings
         WHERE active=1 AND (?='' OR asset_id=?) ORDER BY last_seen,id",
        &[&id.unwrap_or_default(), &id.unwrap_or_default()],
        |row| row.object(),
    )?;
    Ok(json!({"assets":assets,"findings":findings}))
}

fn check_plan_gate(
    store: &mut Store,
    repository: &str,
    revision: &str,
    path: &str,
    authorization: Option<(&str, &str)>,
) -> Result<Value, Error> {
    if !server::asset_id(repository) || !crate::committed::revision_id(revision) {
        return Err("Supply an infrastructure repository ID and a full Git commit.".into());
    }
    let digest = plan_json_digest(path)?;
    let (kind, binary_digest, target) = if let Some((binary, target)) = authorization {
        if !crate::auth::plan_review::valid_target(target) {
            return Err("Supply the pipeline target used to authorize the plan.".into());
        }
        (
            crate::auth::plan_review::AUTHORIZATION,
            plan_json_digest(binary)?,
            target,
        )
    } else {
        ("infrastructure_plan_review", String::new(), "")
    };
    let revocation_scope = crate::auth::plan_review::REVOCATION_SCOPE;
    let review = store.read().one(
        &format!("SELECT audit.id, audit.actor, audit.created_at FROM operational_audit audit
         JOIN assets a ON a.id=?1 AND a.kind='repository' AND json_extract(a.data, '$.role')='infrastructure'
           AND json_extract(a.data, '$.infra_report.revision')=?2
         WHERE audit.kind=?4 AND json_extract(audit.data, '$.repository')=?1
           AND json_extract(audit.data, '$.revision')=?2 AND json_extract(audit.data, '$.digest')=?3
           AND (?5<>'' OR NOT EXISTS (SELECT 1 FROM approval_policies policy WHERE policy.id=?1
                 AND CAST(json_extract(policy.data, '$.require_plan_authorization') AS TEXT) IN ('1','true')))
           AND (?5='' OR (json_extract(audit.data, '$.binary_digest')=?5 AND json_extract(audit.data, '$.target')=?6))
           AND (?5='' OR NOT EXISTS (SELECT 1 FROM operational_audit revoked
               WHERE {revocation_scope}
                 AND CAST(json_extract(revoked.data, '$.revoked_at_ms') AS BIGINT) >=
                     COALESCE(CAST(json_extract(audit.data, '$.authorized_at_ms') AS BIGINT), audit.created_at*1000)))
         ORDER BY COALESCE(CAST(json_extract(audit.data, '$.authorized_at_ms') AS BIGINT), audit.created_at*1000) DESC,
                  audit.id DESC LIMIT 1"),
        &[&repository, &revision, &digest, &kind, &binary_digest, &target],
        |row| {
            let mut receipt = json!({"audit_id":row.get::<_, String>(0)?, "actor":row.get::<_, String>(1)?,
                "recorded_at":row.get::<_, i64>(2)?, "repository":repository, "scan_revision":revision, "plan_json_sha256":digest});
            if authorization.is_some() {
                receipt["saved_plan_sha256"] = json!(binary_digest);
                receipt["target"] = json!(target);
            }
            Ok(receipt)
        },
    )?;
    review.ok_or_else(|| if authorization.is_some() {
        "No authorization matches the saved plan, JSON, target, and current infrastructure scan revision.".into()
    } else {
        "No recorded review matches this plan JSON and the current infrastructure scan revision.".into()
    })
}

fn plan_json_digest(path: &str) -> Result<String, Error> {
    Ok(format!("{:x}", Sha256::digest(read_plan_json(path)?)))
}

fn read_plan_json(path: &str) -> Result<Vec<u8>, Error> {
    use std::io::Read;

    const FILE_LIMIT: u64 = 20 * 1024 * 1024;
    if !std::fs::metadata(path)?.is_file() {
        return Err("Supply a regular plan file.".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(FILE_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > FILE_LIMIT {
        return Err("Supply a non-empty plan file of at most 20 MiB.".into());
    }
    Ok(bytes)
}

fn record_plan_apply(
    store: &mut Store,
    review: &str,
    path: &str,
    run: &str,
    outcome: &str,
    engine_failure: Option<&str>,
) -> Result<Value, Error> {
    if review.len() != 32
        || !review
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("Supply the audit ID from check-plan-review.".into());
    }
    if run.is_empty()
        || run.len() > 128
        || !run
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
        || !matches!(outcome, "succeeded" | "failed")
    {
        return Err("Supply a pipeline run ID of up to 128 characters and an outcome of succeeded or failed.".into());
    }
    let digest = plan_json_digest(path)?;
    let (repository, revision, kind, target, binary) = store
        .read()
        .one(
            "SELECT json_extract(data, '$.repository'), json_extract(data, '$.revision'), kind,
                    json_extract(data, '$.target'), json_extract(data, '$.binary_digest')
         FROM operational_audit WHERE id=? AND kind IN ('infrastructure_plan_review','infrastructure_plan_authorization')
           AND json_extract(data, '$.digest')=?",
            &[&review, &digest],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?, row.get::<_, Option<String>>(4)?)),
        )?
        .ok_or("The plan JSON does not match the recorded review.")?;
    let mut data = json!({"repository":repository,"revision":revision,"digest":digest,"review":review,"run":run,"outcome":outcome});
    let authorized = kind == crate::auth::plan_review::AUTHORIZATION;
    if authorized {
        data["authorization"] = json!(true);
        data["target"] = json!(target);
        data["binary_digest"] = json!(binary);
    }
    let started = plan_apply_event_id(plan_apply::STARTED, &repository, run);
    if let Some((reserved_authorization, rollback_of)) = store.read().one(
        "SELECT json_extract(data, '$.authorization'), json_extract(data, '$.rollback_of') FROM operational_audit
         WHERE id=? AND kind='infrastructure_plan_apply_started'",
        &[&started],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
    )? {
        if reserved_authorization != review {
            return Err("This pipeline run started under a different apply authorization.".into());
        }
        data["started"] = json!(started);
        if let Some(rollback_of) = rollback_of {
            data["rollback_of"] = json!(rollback_of);
        }
    }
    let id = plan_apply_event_id("infrastructure_plan_apply", &repository, run);
    if let Some(failure) = engine_failure {
        data["engine_failure"] = json!(failure);
    }
    let record = data.to_string();
    let at = worker::now();
    let inserted = match store {
        Store::Sqlite(db) => {
            db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             SELECT ?1,'infrastructure_plan_apply','Local CLI',?2,?3
             WHERE ?4 OR NOT EXISTS (SELECT 1 FROM approval_policies WHERE id=?5
               AND json_extract(data, '$.require_plan_authorization')=1)
             ON CONFLICT(id) DO NOTHING",
                rusqlite::params![id, at, record, authorized, repository],
            )? > 0
        }
        Store::Postgres(db) => {
            db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             SELECT $1,'infrastructure_plan_apply','Local CLI',$2,$3
             WHERE $4 OR NOT EXISTS (SELECT 1 FROM approval_policies WHERE id=$5
               AND data::jsonb->>'require_plan_authorization'='true')
             ON CONFLICT(id) DO NOTHING",
                &[&id, &at, &record, &authorized, &repository],
            )? > 0
        }
    };
    if !inserted {
        let existing = store.read().one(
            "SELECT data FROM operational_audit WHERE id=? AND kind='infrastructure_plan_apply'",
            &[&id], |row| row.get::<_, String>(0),
        )?.ok_or("This repository requires an apply authorization before accepting a new report.")?;
        let stored: Value = serde_json::from_str(&existing)?;
        let mut comparable = stored.clone();
        if engine_failure.is_none()
            && let Some(fields) = comparable.as_object_mut()
        {
            fields.remove("engine_failure");
        }
        if comparable != data {
            return Err(
                "This pipeline run already has a different apply report for the repository.".into(),
            );
        }
        data = stored;
    }
    Ok(json!({"audit_id":id,"recorded":inserted,"apply":data}))
}

fn plan_apply_event_id(kind: &str, repository: &str, run: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(json!([kind, repository, run]).to_string())
    )
}

fn link_repository(
    store: &mut Store,
    id: &str,
    repository: &str,
    relationship: &str,
) -> Result<Value, Error> {
    let form = repository_links::Form {
        asset: id.into(),
        repository: repository.into(),
        relationship: relationship.into(),
        _token: String::new(),
        action: String::new(),
        return_finding: String::new(),
        provisioning_file: None,
        provisioning_revision: None,
    };
    let destination = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let destination = repository_links::save(&tx, &form, "Local CLI")?;
            tx.commit()?;
            destination
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let destination = repository_links::save_postgres(&mut tx, &form, "Local CLI")?;
            tx.commit()?;
            destination
        }
    }
    .ok_or("Choose an eligible asset and a registered source repository.")?;
    Ok(json!({"asset":id,"repository":repository,"relationship":relationship,"url":destination}))
}

pub(crate) fn queue_connection(
    store: &mut Store,
    id: &str,
    action: &str,
    actor: &str,
) -> Result<Value, Error> {
    let kind: String = store
        .read()
        .one(
            "SELECT kind FROM inventory_connections WHERE id=?",
            &[&id],
            |row| row.get(0),
        )?
        .ok_or("Choose a saved inventory connection.")?;
    let status = match store {
        Store::Sqlite(db) => queue_sqlite(db, id, action, &kind, actor)?,
        Store::Postgres(db) => queue_postgres(db, id, action, &kind, actor)?,
    };
    match status {
        "queued" | "scan-queued" | "pending" => {
            Ok(json!({"id":id,"kind":kind,"operation":action,"status":status}))
        }
        "scan-unavailable" => Err("Discover the repository before scanning.".into()),
        _ => Err("Choose a saved connection that supports the requested action.".into()),
    }
}

fn queue_sqlite(
    db: &mut Connection,
    id: &str,
    action: &str,
    kind: &str,
    actor: &str,
) -> Result<&'static str, Error> {
    match (kind, action) {
        ("repository", "discover" | "scan") => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let raw: String = tx.query_row(
                "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
                [id],
                |row| row.get(0),
            )?;
            let status = connections::queue_repository(
                &tx,
                id,
                action,
                &serde_json::from_str(&raw)?,
                actor,
            )?;
            tx.commit()?;
            Ok(status)
        }
        ("registry", "scan") => {
            registry_settings::save_as(db, &registry_form(id, action), actor)?;
            Ok("scan-queued")
        }
        ("cluster", "discover" | "scan" | "delivery" | "argo") => {
            let action = if action == "argo" { "delivery" } else { action };
            cluster_settings::save(db, &cluster_form(id, action))?;
            Ok("queued")
        }
        ("docker", "discover") => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            docker_inventory::save_sqlite(
                &tx,
                &docker_inventory::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
            )?;
            tx.commit()?;
            Ok("queued")
        }
        ("vm", "discover" | "scan" | "docker" | "delivery") => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            linux_hosts::save_sqlite(
                &tx,
                &linux_hosts::Form {
                    id: id.into(),
                    action: action.into(),
                    actor: Some(actor.to_owned()),
                    ..Default::default()
                },
                "discover",
            )?;
            tx.commit()?;
            Ok(if action == "scan" {
                "scan-queued"
            } else {
                "queued"
            })
        }
        _ => Err("Choose a saved connection that supports this operation.".into()),
    }
}

fn queue_postgres(
    db: &mut Client,
    id: &str,
    action: &str,
    kind: &str,
    actor: &str,
) -> Result<&'static str, Error> {
    let mut tx = db.transaction()?;
    let status = match (kind, action) {
        ("repository", "discover" | "scan") => {
            postgres_worker::save_setting(
                &mut tx,
                &postgres_worker::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
                actor,
            )?
            .0
        }
        ("registry", "scan") => {
            registry_settings::save_postgres_as(&mut tx, &registry_form(id, action), actor)?;
            "scan-queued"
        }
        ("cluster", "discover" | "delivery" | "argo" | "scan") => {
            let action = if action == "argo" { "delivery" } else { action };
            cluster_settings::save_postgres(&mut tx, &cluster_form(id, action))?;
            "queued"
        }
        ("docker", "discover") => {
            docker_inventory::save(
                &mut tx,
                &docker_inventory::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
            )?;
            "queued"
        }
        ("vm", "discover" | "scan" | "delivery" | "docker") => {
            linux_hosts::save(
                &mut tx,
                &linux_hosts::Form {
                    id: id.into(),
                    action: action.into(),
                    actor: Some(actor.to_owned()),
                    ..Default::default()
                },
            )?;
            if action == "scan" {
                "scan-queued"
            } else {
                "queued"
            }
        }
        _ => return Err("Choose a saved connection that supports the requested action.".into()),
    };
    tx.commit()?;
    Ok(status)
}

fn cluster_form(id: &str, action: &str) -> cluster_settings::Form {
    cluster_settings::Form {
        id: id.into(),
        action: action.into(),
        ..Default::default()
    }
}

fn registry_form(id: &str, action: &str) -> registry_settings::Form {
    registry_settings::Form {
        id: id.into(),
        action: action.into(),
        ..Default::default()
    }
}
