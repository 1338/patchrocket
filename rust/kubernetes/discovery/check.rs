use std::{
    process::Command,
    time::{Duration, Instant},
};

use postgres::{Client, Transaction};
use sha2::{Digest, Sha256};

use super::*;

pub(crate) const KIND: &str = "check-kubernetes-connection";
pub(crate) const POOL_KIND: &str = "check-pool-repository";
pub(crate) const POOL_CLUSTER_KIND: &str = "check-pool-kubernetes";
pub(crate) const POOL_CLUSTER_AUDIT: &str = "worker_pool_cluster_access_check";

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};

pub(crate) fn pending_response(id: &str, status: &Value) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(json!({"status":status,"statusUrl":format!("/api/kubernetes/checks/{id}")})),
    )
        .into_response()
}

pub(crate) fn status_response(id: &str, data: Option<Value>) -> Response {
    use crate::server::api_error;
    let Some(data) = data else {
        return api_error(
            StatusCode::NOT_FOUND,
            "The check is unavailable or expired.",
        );
    };
    if data["status"] != "complete" {
        return pending_response(id, &data["status"]);
    }
    if data["result"]["passed"] != true {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            data["result"]["message"]
                .as_str()
                .unwrap_or("The connection check failed."),
        );
    }
    Json(data["result"].clone()).into_response()
}
const TTL: i64 = 86400;
const CHANGED: &str = "The saved connection changed after the check was queued.";
const WORKLOADS: [(&str, &str); 5] = [
    ("deployments", "apps"),
    ("statefulsets", "apps"),
    ("daemonsets", "apps"),
    ("replicasets", "apps"),
    ("pods", ""),
];

pub(crate) fn enqueue(tx: &mut Transaction<'_>, id: &str, actor: &str) -> Result<String, Error> {
    crate::worker_pools::lock_catalog(tx)?;
    let Some(mut settings) = connection(tx, id)? else {
        return Err("Choose a saved Kubernetes connection.".into());
    };
    connection_auth(&settings)?;
    settings_namespaces(&settings)?;
    let now = crate::worker::now();
    if let Some(last) = settings["last_connection_check"]["id"].as_str()
        && matches!(
            settings["last_connection_check"]["status"].as_str(),
            Some("queued" | "running")
        )
        && settings["last_connection_check"]["queued_at"]
            .as_i64()
            .is_some_and(|at| now.saturating_sub(at) < 3600)
    {
        return Ok(last.into());
    }
    let data = cluster_check_record(
        &crate::database::read::Connection::borrowed_generic(tx),
        id,
        &settings,
        "test",
        actor,
    )?;
    let pool = data["worker_pool"].clone();
    let check = enqueue_record(tx, data, now)?;
    settings["last_connection_check"] =
        json!({"id":check,"status":"queued","queued_at":now,"worker_pool":pool});
    tx.execute(
        "UPDATE inventory_connections SET data=$2 WHERE id=$1",
        &[&id, &settings.to_string()],
    )?;
    Ok(check)
}

#[derive(serde::Deserialize)]
pub(crate) struct Lookup {
    pub(crate) connection: Option<String>,
    pub(crate) worker_installation: Option<String>,
    pub(crate) worker_pool: Option<String>,
    #[serde(default)]
    credential_mode: String,
    #[serde(default)]
    credential: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    subdirectory: String,
    #[serde(default)]
    branch: String,
}

impl Lookup {
    pub(crate) fn saved_repository_selection(
        &self,
        db: &crate::database::read::Connection<'_>,
    ) -> Result<Value, Error> {
        let id = self
            .connection
            .as_deref()
            .filter(|id| crate::onboarding::allowed_id(id))
            .ok_or("Choose a saved repository connection.")?;
        let raw: String = db
            .one(
                "SELECT data FROM inventory_connections WHERE id=? AND kind='repository'",
                &[&id],
                |row| row.get(0),
            )?
            .ok_or("The saved repository connection is unavailable.")?;
        access_selection("repository", &serde_json::from_str(&raw)?)
    }

    pub(crate) fn repository_selection(&self) -> Result<Value, Error> {
        repository_selection(
            self.target.trim(),
            &self.subdirectory,
            &self.credential,
            &self.branch,
        )
    }
}

pub(crate) fn enqueue_sqlite(
    db: &rusqlite::Connection,
    action: &str,
    selection: Value,
    actor: &str,
    saved_repository: Option<&str>,
    installation: Option<&str>,
) -> Result<String, Error> {
    let installation = installation.or(selection["inventory_worker"].as_str());
    enqueue_sqlite_record(
        db,
        json!({"actor":actor,"action":action,
        "input":{"target":selection["target"]},"selection":selection,
        "saved_repository":saved_repository,"worker_installation":installation,"selection_fingerprint":selection_fingerprint(&selection)}),
    )
}

pub(crate) fn matching_sqlite_check(
    db: &rusqlite::Connection,
    id: &str,
    action: &str,
    selection: &Value,
) -> Result<bool, Error> {
    Ok(sqlite_status(db, id, MCP_ACTOR)?
        .is_some_and(|check| matches_selection(&check, action, selection)))
}

pub(crate) fn enqueue_sqlite_cluster(
    db: &rusqlite::Connection,
    connection: &str,
    actor: &str,
) -> Result<String, Error> {
    let mut settings =
        sqlite_connection(db, connection)?.ok_or("Choose a saved Kubernetes connection.")?;
    connection_auth(&settings)?;
    settings_namespaces(&settings)?;
    let now = crate::worker::now();
    let last = &settings["last_connection_check"];
    if let Some(id) = last["id"].as_str()
        && matches!(last["status"].as_str(), Some("queued" | "running"))
        && sqlite_record(db, id)?.is_some_and(|check| {
            check["actor"] == actor
                && current(&settings, &check, &format!("kube-check:{id}"))
                && last["queued_at"]
                    .as_i64()
                    .is_some_and(|at| now.saturating_sub(at) < 3600)
        })
    {
        return Ok(id.into());
    }
    let data = cluster_check_record(
        &crate::database::read::Connection::Sqlite(db),
        connection,
        &settings,
        "cluster",
        actor,
    )?;
    let pool = data["worker_pool"].clone();
    let id = enqueue_sqlite_record(db, data)?;
    settings["last_connection_check"] =
        json!({"id":id,"status":"queued","queued_at":now,"worker_pool":pool});
    db.execute(
        "UPDATE inventory_connections SET data=?2 WHERE id=?1",
        rusqlite::params![connection, settings.to_string()],
    )?;
    Ok(id)
}

fn sqlite_connection(db: &rusqlite::Connection, id: &str) -> Result<Option<Value>, Error> {
    use rusqlite::OptionalExtension;
    let row: Option<String> = db
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='cluster'",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(row.as_deref().map(serde_json::from_str).transpose()?)
}

fn check_payload(id: &str, data: &Value) -> Value {
    json!({"check":id,"connection_id":data["connection"].as_str().or(data["saved_repository"].as_str())})
}

fn cluster_check_record(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    settings: &Value,
    action: &str,
    actor: &str,
) -> Result<Value, Error> {
    let mut record = json!({"actor":actor,"action":action,"connection":id,
        "worker_installation":settings["inventory_worker"],"fingerprint":fingerprint(settings),
        "input":{"target":settings["target"]}});
    if let Some(pool) = settings["scheduled_worker_pool"].as_str() {
        let name = crate::worker_pools::pool_name(db, pool)?
            .ok_or("Choose a saved Kubernetes inventory pool.")?;
        record["worker_pool"] = json!(pool);
        record["worker_pool_name"] = json!(name);
        record["worker_installation"] = Value::Null;
    }
    Ok(record)
}

fn check_route(data: &Value) -> (&'static str, String) {
    match data["worker_pool"].as_str() {
        Some(id) => (
            if data["connection"].is_string() {
                POOL_CLUSTER_KIND
            } else {
                POOL_KIND
            },
            crate::worker_pools::transport(id),
        ),
        None => (
            KIND,
            crate::queue::repository_queue(data["worker_installation"].as_str()),
        ),
    }
}

pub(crate) fn pool_repository_record(
    db: &crate::database::read::Connection<'_>,
    form: &Lookup,
    action: &str,
    actor: &str,
) -> Result<Value, Error> {
    let Some(pool) = form.worker_pool.as_deref() else {
        return Err("Choose a saved worker pool.".into());
    };
    if action != "repository" || form.connection.is_none() || form.worker_installation.is_some() {
        return Err("Choose one worker pool for a saved repository access check.".into());
    }
    let name = crate::worker_pools::pool_name(db, pool)?.ok_or("Choose a saved worker pool.")?;
    let selection = form.saved_repository_selection(db)?;
    Ok(json!({
        "actor":actor,"action":"repository","input":{"target":selection["target"]},
        "saved_repository":form.connection,"selection":selection,
        "selection_fingerprint":selection_fingerprint(&selection),
        "worker_pool":pool,"worker_pool_name":name
    }))
}

fn pool_source_current(
    db: &crate::database::read::Connection<'_>,
    data: &Value,
) -> Result<bool, Error> {
    if let Some(id) = data["connection"].as_str() {
        let current = db.one(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='cluster'",
            &[&id],
            |row| row.get::<_, String>(0),
        )?;
        let Some(raw) = current else {
            return Ok(false);
        };
        let settings: Value = serde_json::from_str(&raw)?;
        return Ok(data["worker_pool"] == settings["scheduled_worker_pool"]
            && data["fingerprint"] == fingerprint(&settings));
    }
    let Some(id) = data["saved_repository"].as_str() else {
        return Ok(false);
    };
    let raw = db.one(
        "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
        &[&id],
        |row| row.get::<_, String>(0),
    )?;
    let Some(raw) = raw else {
        return Ok(false);
    };
    let settings = serde_json::from_str(&raw)?;
    Ok(access_selection("repository", &settings)
        .is_ok_and(|selection| data["selection_fingerprint"] == selection_fingerprint(&selection)))
}

fn pool_check_current(
    db: &crate::database::read::Connection<'_>,
    data: &Value,
    transport: &str,
    installation: Option<&str>,
) -> Result<bool, Error> {
    let (Some(pool), Some(installation)) = (data["worker_pool"].as_str(), installation) else {
        return Ok(false);
    };
    Ok(crate::worker_pools::transport(pool) == transport
        && crate::worker_pools::member_transport(db, installation)?.as_deref() == Some(transport)
        && pool_source_current(db, data)?)
}

fn pool_audit(data: &Value, id: &str) -> Value {
    json!({
        "check":id,"pool":data["worker_pool"],"name":data["worker_pool_name"],
        "connection":data["connection"].as_str().or(data["saved_repository"].as_str()),"worker_installation":data["worker_installation"],
        "passed":data["result"]["passed"],"revision":data["result"]["revision"],
        "permissions":data["result"]["permissions"],
    })
}

pub(crate) fn enqueue_sqlite_record(
    db: &rusqlite::Connection,
    mut data: Value,
) -> Result<String, Error> {
    let id = crate::connections::random_id()?;
    let now = crate::worker::now();
    data["native"] = json!(true);
    data["status"] = json!("queued");
    data["queued_at"] = json!(now);
    data["expires"] = json!(now + TTL);
    db.execute(
        "DELETE FROM operator_settings WHERE id IN (SELECT id FROM operator_settings
         WHERE id LIKE 'kube-check:%' AND json_valid(data) AND json_extract(data,'$.native') = 1
           AND CAST(json_extract(data,'$.expires') AS INTEGER) <= ?1 ORDER BY id LIMIT 100)",
        [now],
    )?;
    db.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
        rusqlite::params![format!("kube-check:{id}"), data.to_string()],
    )?;
    let (kind, queue) = check_route(&data);
    crate::queue::enqueue(db, &queue, kind, &check_payload(&id, &data), now)?;
    Ok(id)
}

fn sqlite_record(db: &rusqlite::Connection, id: &str) -> Result<Option<Value>, Error> {
    use rusqlite::OptionalExtension;
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(None);
    }
    let row: Option<String> = db
        .query_row(
            "SELECT data FROM operator_settings WHERE id=?1",
            [format!("kube-check:{id}")],
            |row| row.get(0),
        )
        .optional()?;
    let data: Option<Value> = row.as_deref().map(serde_json::from_str).transpose()?;
    Ok(data.filter(|data| {
        data["native"] == true
            && matches!(
                data["action"].as_str(),
                Some("repository" | "contexts" | "namespaces" | "cluster")
            )
            && data["expires"]
                .as_i64()
                .is_some_and(|expires| expires > crate::worker::now())
    }))
}

pub(crate) fn sqlite_status(
    db: &rusqlite::Connection,
    id: &str,
    actor: &str,
) -> Result<Option<Value>, Error> {
    Ok(sqlite_record(db, id)?.filter(|data| data["actor"] == actor))
}

pub(crate) fn process_sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
    installation: Option<&str>,
) -> Result<&'static str, Error> {
    use rusqlite::{TransactionBehavior::Immediate, params};
    let id = job.payload["check"].as_str().unwrap_or_default();
    let key = format!("kube-check:{id}");
    let start = db.transaction_with_behavior(Immediate)?;
    let now = crate::worker::now();
    let Some(mut data) = sqlite_record(&start, id)?
        .filter(|data| matches!(data["status"].as_str(), Some("queued" | "running")))
    else {
        job.complete(&start, now)?;
        start.commit()?;
        return Ok("superseded");
    };
    if !job.renew(&start, now, crate::worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let pooled = matches!(job.kind.as_str(), POOL_KIND | POOL_CLUSTER_KIND);
    let pool_current = !pooled
        || pool_check_current(
            &crate::database::read::Connection::Sqlite(&start),
            &data,
            job.transport(),
            installation,
        )?;
    if pooled {
        data["worker_installation"] = json!(installation);
    }
    let connection = data["connection"].as_str().map(str::to_owned);
    let saved = match &connection {
        Some(id) => {
            sqlite_connection(&start, id)?.filter(|settings| current(settings, &data, &key))
        }
        None => None,
    };
    data["status"] = json!("running");
    start.execute(
        "UPDATE operator_settings SET data=?2 WHERE id=?1",
        params![key, data.to_string()],
    )?;
    start.commit()?;
    let mut report = if !pool_current {
        Err(CHANGED)
    } else if connection.is_some() {
        match saved {
            Some(settings) => {
                probe_with(&settings, |reference| crate::secrets::bundle(db, reference))
            }
            None => Err(CHANGED),
        }
    } else if data["action"] == "repository" {
        repository_probe(&data["selection"], |settings| {
            crate::remote_git::checkout(db, settings).map(|checkout| checkout.revision().to_owned())
        })
    } else {
        lookup_kubernetes(&data, |reference| crate::secrets::bundle(db, reference))
    };
    let finish = db.transaction_with_behavior(Immediate)?;
    let now = crate::worker::now();
    let mut saved = None;
    if pooled && !pool_source_current(&crate::database::read::Connection::Sqlite(&finish), &data)? {
        report = Err(CHANGED);
    }
    if let Some(id) = &connection {
        saved = sqlite_connection(&finish, id)?.filter(|settings| current(settings, &data, &key));
        if saved.is_none() {
            report = Err(CHANGED);
        }
    }
    let result = report.unwrap_or_else(|message| json!({"passed":false,"message":message}));
    let passed = result["passed"] == true;
    let completed = if passed {
        job.complete(&finish, now)?
    } else {
        job.fail(
            &finish,
            now,
            result["message"]
                .as_str()
                .unwrap_or("The connection check failed."),
        )?
    };
    if !completed {
        return Ok("lease_lost");
    }
    if let (Some(id), Some(mut settings)) = (connection, saved) {
        settings["last_connection_check"]["status"] = json!("complete");
        settings["last_connection_check"]["passed"] = result["passed"].clone();
        settings["last_connection_check"]["message"] = result["message"].clone();
        settings["last_connection_check"]["permissions"] = result["permissions"].clone();
        finish.execute(
            "UPDATE inventory_connections SET data=?2 WHERE id=?1",
            params![id, settings.to_string()],
        )?;
    }
    data["selection"] = Value::Null;
    data["result"] = result;
    data["status"] = json!("complete");
    data["checked_at"] = json!(now);
    finish.execute(
        "UPDATE operator_settings SET data=?2 WHERE id=?1",
        params![key, data.to_string()],
    )?;
    if pooled {
        finish.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data)
             VALUES (?1,?2,?3,?4,?5)",
            params![
                crate::auth::random_hex::<16>()?,
                if job.kind == POOL_CLUSTER_KIND {
                    POOL_CLUSTER_AUDIT
                } else {
                    "worker_pool_access_check"
                },
                data["actor"].as_str(),
                now,
                pool_audit(&data, id).to_string()
            ],
        )?;
    }
    finish.commit()?;
    Ok(if passed { "complete" } else { "failed" })
}

pub(crate) fn enqueue_lookup(
    tx: &mut Transaction<'_>,
    action: &str,
    form: &Lookup,
    actor: &str,
) -> Result<String, Error> {
    let selection = form.selection(action)?;
    enqueue_selection(
        tx,
        action,
        selection,
        actor,
        None,
        form.worker_installation.as_deref(),
    )
}

impl Lookup {
    pub(crate) fn selection(&self, action: &str) -> Result<Value, Error> {
        if action == "repository" {
            return self.repository_selection();
        }
        let target = self.target.trim();
        let data = json!({"target":target,"credential_mode":self.credential_mode,"credential":self.credential.trim()});
        if !matches!(action, "contexts" | "namespaces") || saved_auth(&data).is_none() {
            return Err("Choose worker kubeconfig or a managed Kubernetes credential.".into());
        }
        if action == "namespaces" && !valid_context(target) {
            return Err("Choose a valid Kubernetes context.".into());
        }
        Ok(data)
    }
}

pub(crate) const MCP_ACTOR: &str = "local-mcp-operator";

fn repository_selection(
    target: &str,
    subdirectory: &str,
    credential: &str,
    branch: &str,
) -> Result<Value, Error> {
    let remote = crate::remote_git::origin(target).is_some();
    let credential = credential.trim();
    let scope = subdirectory.trim();
    let branch = branch.trim();
    if !branch.is_empty() && (!remote || !crate::remote_git::valid_tracking_branch(branch)) {
        return Err("Enter a valid branch for the HTTPS repository.".into());
    }
    if target.len() > 4096
        || target.chars().any(char::is_control)
        || !(std::path::Path::new(target).is_absolute()
            || remote && (credential.is_empty() || crate::secrets::valid_reference(credential)))
        || scope.len() > 500
        || !scope.is_empty()
            && !scope.split('/').all(|segment| {
                !matches!(segment, "" | "." | "..")
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            })
    {
        return Err("Enter a valid repository and committed directory. Use a valid managed reference if you supply a credential.".into());
    }
    let mut selection =
        json!({"target":target,"subdirectory":scope,"credential":remote.then_some(credential)});
    if !branch.is_empty() {
        selection["branch"] = json!(branch);
    }
    Ok(selection)
}

pub(crate) fn access_selection(kind: &str, fields: &Value) -> Result<Value, Error> {
    let get = |key| fields[key].as_str().unwrap_or_default().trim();
    let target = get("target");
    let credential = get("credential");
    if kind == "repository" {
        let mut selection =
            repository_selection(target, get("subdirectory"), credential, get("branch"))?;
        if let Some(worker) = fields["inventory_worker"].as_str() {
            selection["inventory_worker"] = json!(worker);
        }
        return Ok(selection);
    }
    let mode = fields["credential_mode"]
        .as_str()
        .unwrap_or(if credential.is_empty() {
            "worker"
        } else {
            "managed"
        });
    let credential = if mode == "worker" { "" } else { credential };
    let namespaces = settings_namespaces(fields)?;
    let selection = json!({
        "target":target,"credential_mode":mode,"credential":credential,
        "namespace_mode":if namespaces.is_some() {"selected"} else {"all"},
        "namespaces":namespaces.unwrap_or_default(),
    });
    connection_auth(&selection)?;
    Ok(selection)
}

pub(crate) fn enqueue_selection(
    tx: &mut Transaction<'_>,
    action: &str,
    selection: Value,
    actor: &str,
    saved_repository: Option<&str>,
    installation: Option<&str>,
) -> Result<String, Error> {
    let installation = installation.or(selection["inventory_worker"].as_str());
    enqueue_record(
        tx,
        json!({"actor":actor,"action":action,"input":{"target":selection["target"]},"selection":selection,
            "saved_repository":saved_repository,"worker_installation":installation,"selection_fingerprint":selection_fingerprint(&selection)}),
        crate::worker::now(),
    )
}

pub(crate) fn saved_repository_check(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    settings: &Value,
    now: i64,
) -> Result<Option<Value>, Error> {
    let Ok(selection) = access_selection("repository", settings) else {
        return Ok(None);
    };
    let fingerprint = selection_fingerprint(&selection);
    let latest = db.one(
        "SELECT id,data FROM operator_settings WHERE id LIKE 'kube-check:%'
         AND json_extract(data, '$.saved_repository') = ?1
         AND json_extract(data, '$.selection_fingerprint') = ?2
         ORDER BY CAST(json_extract(data, '$.queued_at') AS BIGINT) DESC, id DESC LIMIT 1",
        &[&id, &fingerprint],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
    )?;
    let Some((key, raw)) = latest else {
        return Ok(None);
    };
    let record: Value = serde_json::from_str(&raw)?;
    if record["expires"]
        .as_i64()
        .is_none_or(|expires| expires <= now)
    {
        return Ok(None);
    }
    let check = key.strip_prefix("kube-check:").unwrap_or_default();
    if check.len() != 32 || !crate::onboarding::allowed_id(check) {
        return Ok(None);
    }
    Ok(Some(
        json!({"id":check,"status":record["status"],"passed":record["result"]["passed"],
        "message":record["result"]["message"],"revision":record["result"]["revision"]}),
    ))
}

fn selection_fingerprint(selection: &Value) -> String {
    format!("{:x}", Sha256::digest(selection.to_string()))
}

pub(crate) fn matching_check(
    tx: &mut Transaction<'_>,
    id: &str,
    action: &str,
    selection: &Value,
) -> Result<bool, Error> {
    let Some(row) = tx.query_opt(
        "SELECT data FROM operator_settings WHERE id=$1 FOR SHARE",
        &[&format!("kube-check:{id}")],
    )?
    else {
        return Ok(false);
    };
    let data: Value = serde_json::from_str(row.try_get(0)?)?;
    Ok(matches_selection(&data, action, selection))
}

fn matches_selection(data: &Value, action: &str, selection: &Value) -> bool {
    data["native"] == true
        && data["actor"] == MCP_ACTOR
        && data["action"] == action
        && data["status"] == "complete"
        && data["result"]["passed"] == true
        && data["expires"]
            .as_i64()
            .is_some_and(|expires| expires > crate::worker::now())
        && data["selection_fingerprint"] == selection_fingerprint(selection)
}

pub(crate) fn enqueue_record(
    tx: &mut Transaction<'_>,
    mut data: Value,
    now: i64,
) -> Result<String, Error> {
    let check = crate::connections::random_id()?;
    let key = format!("kube-check:{check}");
    let payload = check_payload(&check, &data).to_string();
    data["native"] = json!(true);
    data["status"] = json!("queued");
    data["queued_at"] = json!(now);
    data["expires"] = json!(now + TTL);
    tx.execute("WITH expired AS (
        SELECT id FROM operator_settings WHERE id LIKE 'kube-check:%' AND data::jsonb->>'native'='true'
          AND CASE WHEN data::jsonb->>'expires' ~ '^[0-9]{1,18}$'
               THEN (data::jsonb->>'expires')::bigint <= $1 ELSE false END
        ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED
    ) DELETE FROM operator_settings WHERE id IN (SELECT id FROM expired)",&[&now])?;
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,$2)",
        &[&key, &data.to_string()],
    )?;
    let (kind, queue) = check_route(&data);
    crate::queue::enqueue_postgres(tx, &queue, kind, &payload, now)?;
    Ok(check)
}

pub(crate) fn process(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
    installation: &str,
) -> Result<&'static str, Error> {
    let id = job.payload["check"].as_str().unwrap_or_default();
    let key = format!("kube-check:{id}");
    let mut tx = db.transaction()?;
    let pooled = job.transport().starts_with("worker-pool:");
    if pooled {
        crate::worker_pools::lock_catalog(&mut tx)?;
    }
    let row = tx.query_opt(
        "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
        &[&key],
    )?;
    let data = row
        .map(|row| Ok::<Value, Error>(serde_json::from_str(row.try_get(0)?)?))
        .transpose()?;
    let now = crate::worker::now();
    let Some(mut data) = data.filter(|data| {
        data["native"] == true
            && matches!(data["status"].as_str(), Some("queued" | "running"))
            && data["expires"]
                .as_i64()
                .is_some_and(|expires| expires > now)
    }) else {
        job.finish(&mut tx, now, None)?;
        tx.commit()?;
        return Ok("superseded");
    };
    if !job.renew(&mut tx, now)? {
        return Ok("lease_lost");
    }
    let pool_current = !pooled
        || pool_check_current(
            &crate::database::read::Connection::borrowed_generic(&mut tx),
            &data,
            job.transport(),
            Some(installation),
        )?;
    if pooled {
        data["worker_installation"] = json!(installation);
    }
    if matches!(
        data["action"].as_str(),
        Some("contexts" | "namespaces" | "repository" | "cluster")
    ) {
        data["status"] = json!("running");
        tx.execute(
            "UPDATE operator_settings SET data=$2 WHERE id=$1",
            &[&key, &data.to_string()],
        )?;
        tx.commit()?;
        let mut report = if pool_current {
            lookup(db, &data)
        } else {
            Err(CHANGED)
        }
        .unwrap_or_else(|error| json!({"passed":false,"message":error}));
        let mut tx = db.transaction()?;
        if pooled {
            let repository = data["saved_repository"].as_str();
            tx.query_opt(
                "SELECT id FROM inventory_connections WHERE id=$1 FOR SHARE",
                &[&repository],
            )?;
            if !pool_source_current(
                &crate::database::read::Connection::borrowed_generic(&mut tx),
                &data,
            )? {
                report = json!({"passed":false,"message":CHANGED});
            }
        }
        data["selection"] = Value::Null;
        return finish(tx, job, &key, data, report);
    }

    let id = data["connection"].as_str().unwrap_or_default().to_owned();
    let mut settings =
        connection(&mut tx, &id)?.filter(|settings| pool_current && current(settings, &data, &key));
    if let Some(settings) = &mut settings {
        settings["last_connection_check"]["status"] = json!("running");
        tx.execute(
            "UPDATE inventory_connections SET data=$2 WHERE id=$1",
            &[&id, &settings.to_string()],
        )?;
    }
    data["status"] = json!("running");
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&key, &data.to_string()],
    )?;
    tx.commit()?;

    let mut report = match settings {
        Some(settings) => match probe(db, &settings) {
            Ok(report) => report,
            Err(error) => json!({"passed":false,"message":error}),
        },
        None => json!({"passed":false,"message":CHANGED}),
    };
    let mut tx = db.transaction()?;
    if let Some(mut settings) =
        connection(&mut tx, &id)?.filter(|settings| current(settings, &data, &key))
    {
        settings["last_connection_check"]["status"] = json!("complete");
        settings["last_connection_check"]["passed"] = report["passed"].clone();
        settings["last_connection_check"]["message"] = report["message"].clone();
        settings["last_connection_check"]["permissions"] = report["permissions"].clone();
        tx.execute(
            "UPDATE inventory_connections SET data=$2 WHERE id=$1",
            &[&id, &settings.to_string()],
        )?;
    } else {
        report = json!({"passed":false,"message":CHANGED});
    }
    finish(tx, job, &key, data, report)
}

fn finish(
    mut tx: Transaction<'_>,
    job: &crate::postgres_worker::Job,
    key: &str,
    mut data: Value,
    report: Value,
) -> Result<&'static str, Error> {
    let now = crate::worker::now();
    data["status"] = json!("complete");
    data["checked_at"] = json!(now);
    data["result"] = report;
    let passed = data["result"]["passed"] == true;
    let failure = (!passed).then(|| {
        data["result"]["message"]
            .as_str()
            .unwrap_or("Kubernetes check failed.")
    });
    if !job.finish(&mut tx, now, failure)? {
        return Ok("lease_lost");
    }
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&key, &data.to_string()],
    )?;
    if job.transport().starts_with("worker-pool:") {
        tx.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data)
             VALUES ($1,$2,$3,$4,$5)",
            &[
                &crate::auth::random_hex::<16>()?,
                &(if data["connection"].is_string() {
                    POOL_CLUSTER_AUDIT
                } else {
                    "worker_pool_access_check"
                }),
                &data["actor"].as_str(),
                &now,
                &pool_audit(&data, key.trim_start_matches("kube-check:")).to_string(),
            ],
        )?;
    }
    tx.commit()?;
    Ok(if passed { "complete" } else { "failed" })
}

pub(crate) fn status(db: &mut Client, id: &str, actor: &str) -> Result<Option<Value>, Error> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
    {
        return Ok(None);
    }
    let key = format!("kube-check:{id}");
    let Some(row) = db.query_opt("SELECT data FROM operator_settings WHERE id=$1", &[&key])? else {
        return Ok(None);
    };
    let data: Value = serde_json::from_str(row.try_get(0)?)?;
    Ok((data["native"] == true
        && data["actor"] == actor
        && data["expires"]
            .as_i64()
            .is_some_and(|expires| expires > crate::worker::now()))
    .then_some(data))
}

fn repository_probe(
    settings: &Value,
    remote: impl FnOnce(&Value) -> Result<String, &'static str>,
) -> Result<Value, &'static str> {
    let revision =
        if crate::remote_git::origin(settings["target"].as_str().unwrap_or_default()).is_some() {
            remote(settings)?
        } else {
            let discovery = crate::worker::inspect_checkout(settings)?;
            let path = std::path::Path::new(
                discovery.data["path"]
                    .as_str()
                    .ok_or("Could not read the repository path.")?,
            );
            let bytes =
                crate::worker::git_bytes(path, &["rev-parse", "--verify", "HEAD^{commit}"], 128)?;
            let revision = std::str::from_utf8(&bytes)
                .map_err(|_| "Could not read the repository revision.")?
                .trim();
            if let Some(scope) = discovery.data["subdirectory"].as_str() {
                let kind = crate::worker::git_bytes(
                    path,
                    &["cat-file", "-t", &format!("{revision}:{scope}")],
                    128,
                )
                .map_err(|_| "The scope must identify a committed directory.")?;
                if kind.as_slice() != b"tree\n" {
                    return Err("The scope must identify a committed directory.");
                }
            }
            revision.to_owned()
        };
    Ok(
        json!({"passed":true,"revision":revision,"message":"The worker could read the repository and selected committed directory."}),
    )
}

fn lookup(db: &mut Client, data: &Value) -> Result<Value, &'static str> {
    if data["action"] == "repository" {
        return repository_probe(&data["selection"], |settings| {
            crate::remote_git::checkout_postgres(db, settings)
                .map(|checkout| checkout.revision().to_owned())
        });
    }
    lookup_kubernetes(data, |reference| {
        crate::secrets::bundle_postgres(db, reference)
    })
}

fn lookup_kubernetes(
    data: &Value,
    mut bundle: impl FnMut(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Value, &'static str> {
    let settings = &data["selection"];
    if data["action"] == "cluster" {
        return probe_with(settings, bundle);
    }
    if data["action"] == "contexts" {
        let config = match saved_auth(settings).ok_or("Choose a Kubernetes credential.")? {
            super::super::KubeAuth::Worker => run(
                Command::new("kubectl").args(["config", "view", "-o", "json"]),
                Duration::from_secs(8),
            )
            .map_err(|error| {
                super::super::kubectl_execution_issue(
                    error.kind(),
                    "Could not read the worker kubeconfig.",
                )
            })?,
            super::super::KubeAuth::Managed(reference) => {
                let bundle = bundle(&reference)
                    .map_err(|_| "Could not read the managed Kubernetes credential.")?;
                let source = bundle["kubeconfig"]
                    .as_str()
                    .ok_or("Listing managed contexts requires an inline kubeconfig. For EKS, enter a context name manually.")?;
                super::super::parse_managed_config(source)?
            }
        };
        if config["kind"] != "Config" {
            return Err("Could not read kubeconfig contexts.");
        }
        let mut contexts = BTreeSet::new();
        for entry in config["contexts"].as_array().into_iter().flatten() {
            if let Some(name) = entry["name"].as_str().filter(|name| valid_context(name)) {
                contexts.insert(name);
            }
        }
        let current = config["current-context"]
            .as_str()
            .filter(|name| contexts.contains(name));
        return Ok(
            json!({"passed":true,"contexts":contexts.into_iter().take(500).collect::<Vec<_>>(),"currentContext":current}),
        );
    }
    let (context, auth) = connection_auth(settings)?;
    let private = super::super::scoped_config_with(context, &auth, bundle)?;
    let entries = Reader::new(context, private.path()).list(None, "namespaces", "namespaces")?;
    let mut names = BTreeSet::new();
    for entry in &entries {
        let name = entry["metadata"]["name"]
            .as_str()
            .filter(|name| entry["kind"] == "Namespace" && dns_label(name))
            .ok_or("Kubernetes returned an invalid namespace list.")?;
        names.insert(name);
    }
    Ok(
        json!({"passed":true,"namespaceCount":names.len(),"namespaces":names.into_iter().take(500).collect::<Vec<_>>() }),
    )
}

fn connection(tx: &mut Transaction<'_>, id: &str) -> Result<Option<Value>, Error> {
    tx.query_opt(
        "SELECT data FROM inventory_connections WHERE id=$1 AND kind='cluster' FOR UPDATE",
        &[&id],
    )?
    .map(|row| Ok(serde_json::from_str(row.try_get(0)?)?))
    .transpose()
}

fn fingerprint(settings: &Value) -> String {
    let mut fields = vec![
        &settings["target"],
        &settings["credential_mode"],
        &settings["credential"],
        &settings["namespace_mode"],
        &settings["namespaces"],
        &settings["namespace"],
        &settings["all_namespaces"],
    ];
    if settings["inventory_worker"].is_string() {
        fields.push(&settings["inventory_worker"]);
    }
    if settings["scheduled_worker_pool"].is_string() {
        fields.push(&settings["scheduled_worker_pool"]);
    }
    format!("{:x}", Sha256::digest(json!(fields).to_string()))
}

fn current(settings: &Value, data: &Value, key: &str) -> bool {
    settings["last_connection_check"]["id"].as_str() == key.strip_prefix("kube-check:")
        && data["fingerprint"] == fingerprint(settings)
}

fn probe(db: &mut Client, settings: &Value) -> Result<Value, &'static str> {
    probe_with(settings, |reference| {
        crate::secrets::bundle_postgres(db, reference)
    })
}

fn probe_with(
    settings: &Value,
    bundle: impl FnMut(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Value, &'static str> {
    let (context, auth) = connection_auth(settings)?;
    let selected = settings_namespaces(settings)?;
    let private = super::super::scoped_config_with(context, &auth, bundle)?;
    let config = private.path().join("kubeconfig");
    let cache = private.path().join("cache");
    let command = || {
        let mut command = Command::new("kubectl");
        command
            .arg(format!("--kubeconfig={}", config.display()))
            .arg(format!("--cache-dir={}", cache.display()))
            .arg(format!("--context={context}"))
            .arg("--request-timeout=5s");
        command
    };
    let identity_failure = "The worker could not verify the Kubernetes identity. Check connectivity, credentials and SelfSubjectReview access.";
    let identity = run(
        command().args(["auth", "whoami", "-o", "json"]),
        Duration::from_secs(8),
    )
    .map_err(|error| super::super::kubectl_execution_issue(error.kind(), identity_failure))?;
    if identity["kind"] != "SelfSubjectReview"
        || !identity["status"]["userInfo"]["username"]
            .as_str()
            .is_some_and(|name| !name.is_empty() && name != "system:anonymous")
    {
        return Err(identity_failure);
    }

    let scopes: Vec<_> = match &selected {
        Some(scopes) => scopes.iter().map(|name| Some(name.as_str())).collect(),
        None => vec![None],
    };
    let deadline = Instant::now() + Duration::from_secs(35);
    let mut permissions = Vec::new();
    let mut passed = true;
    const RAW: &str = "--raw=/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";
    let request_file = private.path().join("check.json");
    for scope in scopes {
        for (resource, group) in WORKLOADS
            .into_iter()
            .chain(scope.is_none().then_some(("namespaces", "")))
        {
            let mut attributes = json!({"verb":"list","resource":resource,"group":group});
            if let Some(namespace) = scope {
                attributes["namespace"] = json!(namespace);
            }
            let request = json!({"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview",
                "spec":{"resourceAttributes":attributes}});
            let remaining = deadline.saturating_duration_since(Instant::now());
            let mut allowed = None;
            if !remaining.is_zero() {
                std::fs::write(&request_file, request.to_string())
                    .map_err(|_| "Could not prepare the Kubernetes permission review.")?;
                let output = run(
                    command().args(["create", RAW, "-f"]).arg(&request_file),
                    remaining.min(Duration::from_secs(7)),
                );
                allowed = output
                    .ok()
                    .filter(|review| {
                        review["kind"] == "SelfSubjectAccessReview"
                            && review["status"]["evaluationError"]
                                .as_str()
                                .is_none_or(str::is_empty)
                    })
                    .and_then(|review| review["status"]["allowed"].as_bool());
            }
            passed &= allowed == Some(true);
            let name = if group.is_empty() {
                resource.to_owned()
            } else {
                format!("{resource}.{group}")
            };
            permissions.push(json!({"resource":name,"namespace":scope,"allowed":allowed}));
        }
    }
    let message = if passed {
        "The Kubernetes identity has the required inventory permissions."
    } else {
        "The worker could not confirm all required Kubernetes list permissions."
    };
    Ok(json!({"passed":passed,"permissions":permissions,"message":message}))
}

fn run(command: &mut Command, limit: Duration) -> std::io::Result<Value> {
    let output = crate::preparation::run(command, limit)?;
    if output.len() > 1_048_576 {
        return Err(std::io::Error::other(
            "Kubernetes check output exceeded the limit.",
        ));
    }
    serde_json::from_slice(&output).map_err(std::io::Error::other)
}
