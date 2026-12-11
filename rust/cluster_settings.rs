use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Default, Deserialize)]
pub struct Form {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub namespaces: String,
    #[serde(default)]
    pub credential_mode: String,
    #[serde(default)]
    pub credential: String,
    pub argo_namespace: Option<String>,
    pub argo_credential: Option<String>,
    pub build_trace: Option<String>,
    pub repository: Option<String>,
    pub registries: Option<String>,
    pub platform: Option<String>,
    pub interval: Option<String>,
    pub host_asset: Option<String>,
    pub inventory_worker: Option<String>,
    pub worker_pool: Option<String>,
    pub scheduled_worker_pool: Option<String>,
    pub rollout_worker_pool: Option<String>,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub _token: String,
}

#[derive(Deserialize)]
pub(crate) struct SaveForm {
    #[serde(flatten)]
    pub connection: Form,
    #[serde(default)]
    return_to_setup: String,
}

impl SaveForm {
    pub(crate) fn destination(&self, id: &str) -> String {
        if self.return_to_setup == "1"
            && matches!(self.connection.action.as_str(), "" | "save")
            && crate::onboarding::allowed_id(id)
        {
            crate::onboarding::connection_url(id)
        } else {
            "/app/clusters".to_owned()
        }
    }
}

pub(crate) fn saved_contexts(
    db: &crate::database::read::Connection<'_>,
) -> Result<Vec<String>, Error> {
    db.query(
        "SELECT DISTINCT json_extract(data, '$.target') AS context FROM inventory_connections
         WHERE kind='cluster' AND NULLIF(json_extract(data, '$.target'), '') IS NOT NULL
         ORDER BY context",
        &[],
        |row| row.get(0),
    )
}

pub fn data(db: &Connection, edit: Option<&str>) -> Result<Value, Error> {
    let mut query = db.prepare(
        "SELECT id,name,data FROM inventory_connections WHERE kind='cluster'
        ORDER BY lower(name),id LIMIT 250",
    )?;
    let rows = query.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    let mut result = settings_data(rows.map(|row| row.map_err(Into::into)), edit)?;
    populate_pickers(&crate::database::read::Connection::Sqlite(db), &mut result)?;
    Ok(result)
}

pub(crate) fn data_postgres(db: &mut postgres::Client, edit: Option<&str>) -> Result<Value, Error> {
    let rows = db.query("SELECT id,name,data FROM inventory_connections WHERE kind='cluster' ORDER BY lower(name),id LIMIT 250",&[])?;
    let mut result = settings_data(
        rows.into_iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))),
        edit,
    )?;
    populate_pickers(
        &crate::database::read::Connection::borrowed_postgres(db),
        &mut result,
    )?;
    Ok(result)
}

fn populate_pickers(
    db: &crate::database::read::Connection<'_>,
    result: &mut Value,
) -> Result<(), Error> {
    crate::repository_links::populate_repository_picker(db, result)?;
    result["check_workers"] = json!(crate::queue::installations(db)?);
    result["worker_pools"] = crate::worker_pools::options(db)?;
    result["selected_host"] =
        crate::repository_links::saved_choice(db, &result["editing"]["host_asset"], "linux")?;
    Ok(())
}

fn settings_data(
    rows: impl IntoIterator<Item = Result<(String, String, String), Error>>,
    edit: Option<&str>,
) -> Result<Value, Error> {
    let mut entries = Vec::new();
    for row in rows {
        let (id, name, raw) = row?;
        let data: Value = serde_json::from_str(&raw)?;
        let mode = data["namespace_mode"].as_str().unwrap_or(
            if matches!(data["all_namespaces"].as_str(), Some("1"))
                || data["all_namespaces"] == true
            {
                "all"
            } else {
                "selected"
            },
        );
        let namespaces = data["namespaces"].as_array().cloned().unwrap_or_else(|| {
            vec![json!(
                data["namespace"]
                    .as_str()
                    .filter(|v| !v.is_empty())
                    .unwrap_or("default")
            )]
        });
        let credential = data["credential"].as_str().unwrap_or_default();
        let credential_mode =
            data["credential_mode"]
                .as_str()
                .unwrap_or(if credential.is_empty() {
                    "worker"
                } else {
                    "managed"
                });
        entries.push(
            json!({"id":id,"name":name,"target":data["target"],"namespaces":namespaces,"mode":mode,
            "credential_mode":credential_mode,"credential":credential,"inventory_worker":data["inventory_worker"],"scheduled_worker_pool":data["scheduled_worker_pool"],"rollout_worker_pool":data["rollout_worker_pool"],"status":data["status"],"result":data["result"],"asset":data["last_discovery"]["asset_id"].as_str().or(data["last_scan"]["asset_id"].as_str()),"operation":data["operation"],
            "connection_check":data["last_connection_check"],"argo_namespace":data["argo_namespace"],"argo_credential":data["argo_credential"],"build_trace":data["build_trace"],"repository":data["repository"],"registries":data["registries"],"platform":data["platform"],"interval":data["interval"],"host_asset":data["host_asset"]}),
        );
    }
    let editing = edit.and_then(|id| entries.iter().find(|row| row["id"] == id));
    Ok(
        json!({"rows":entries,"editing":editing,"connection_check_available":true,"build_trace_available":true}),
    )
}

pub fn save(db: &mut Connection, form: &Form) -> Result<String, Error> {
    save_as(db, form, "Local CLI")
}

pub(crate) fn save_as(db: &mut Connection, form: &Form, actor: &str) -> Result<String, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id = save_sqlite_as(&tx, form, actor)?;
    tx.commit()?;
    Ok(id)
}

pub(crate) fn save_sqlite(tx: &rusqlite::Transaction<'_>, form: &Form) -> Result<String, Error> {
    save_sqlite_as(tx, form, "Local operator")
}

pub(crate) const POOL_AUDIT: &str = "kubernetes_pool_inventory";
pub(crate) const POOL_CHANGE_AUDIT: &str = "kubernetes_inventory_pool_changed";
pub(crate) const ROLLOUT_POOL_AUDIT: &str = "kubernetes_rollout_pool_changed";

fn choose_request_pool<'a>(
    db: &crate::database::read::Connection<'_>,
    selected: Option<&'a str>,
    data: &'a Value,
) -> Result<Option<&'a str>, Error> {
    let pool = selected.or(data["scheduled_worker_pool"].as_str());
    if let Some(pool) = pool
        && crate::worker_pools::pool_name(db, pool)?.is_none()
    {
        return Err(PlacementError("Choose a saved Kubernetes inventory pool.").into());
    }
    Ok(pool)
}

fn pool_change(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    raw: Option<&str>,
    after: &Value,
    setting: &str,
) -> Result<Option<Value>, Error> {
    let before = raw
        .map(serde_json::from_str::<Value>)
        .transpose()?
        .and_then(|data| data[setting].as_str().map(str::to_owned));
    match crate::worker_pools::scan_pool_feedback(db, id, before.as_deref(), after.as_str())? {
        Some("inventory-worker-busy") => Err(PlacementError(
            "Wait for queued or running Kubernetes work before changing its worker pool.",
        )
        .into()),
        Some(_) => Err(PlacementError("Choose a saved Kubernetes worker pool.").into()),
        None => Ok((before.as_deref() != after.as_str())
            .then(|| json!({"connection":id,"before":before,"after":after}))),
    }
}

fn request_pool<'a>(
    db: &crate::database::read::Connection<'_>,
    form: &'a Form,
    saved: bool,
) -> Result<Option<&'a str>, Error> {
    if form.action == "remove" {
        return Ok(None);
    }
    let Some(pool) = form.worker_pool.as_deref().filter(|pool| !pool.is_empty()) else {
        return Ok(None);
    };
    if !saved
        || !matches!(form.action.as_str(), "discover" | "scan" | "delivery")
        || crate::worker_pools::pool_name(db, pool)?.is_none()
    {
        return Err(
            PlacementError("Choose a saved worker pool for this Kubernetes request.").into(),
        );
    }
    Ok(Some(pool))
}

pub(crate) fn retry_scan_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    actor: &str,
) -> Result<bool, Error> {
    let Some(raw) = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='cluster'",
            [id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    let data: Value = serde_json::from_str(&raw)?;
    let now = crate::worker::now();
    if !data["interval"]
        .as_i64()
        .is_some_and(|minutes| (1..=43200).contains(&minutes))
        || (data["native_scan_schedule"] != true && !data["scheduled_worker_pool"].is_string())
        || data["last_scan"]["status"] != "failed"
        || matches!(data["status"].as_str(), Some("queued" | "running"))
            && data["queued_at"]
                .as_i64()
                .is_some_and(|queued| now.saturating_sub(queued) < 3600)
    {
        return Ok(false);
    }
    crate::cluster_scan::policy(&data)?;
    let pool = choose_request_pool(
        &crate::database::read::Connection::Sqlite(tx),
        crate::connections::retry_scan_pool(&data),
        &data,
    )?;
    let job = crate::connections::enqueue_connection_job_in(
        tx,
        id,
        crate::cluster_scan::KIND,
        "scan",
        now,
        None,
        pool,
    )?;
    if pool.is_some() {
        crate::worker_pools::audit_inventory_sqlite(tx, POOL_AUDIT, id, job, actor, now, "queued")?;
    }
    Ok(true)
}

fn save_sqlite_as(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<String, Error> {
    let read = crate::database::read::Connection::Sqlite(tx);
    let raw: Option<String> = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='cluster'",
            [&form.id],
            |row| row.get(0),
        )
        .optional()?;
    if !form.id.is_empty() && raw.is_none() {
        return Err("Choose an existing Kubernetes connection.".into());
    }
    let selected_pool = request_pool(&read, form, raw.is_some())?;
    if matches!(form.action.as_str(), "discover" | "scan" | "delivery") {
        let data: Value = raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .ok_or("Choose a saved Kubernetes connection.")?;
        let scanning = form.action == "scan";
        if scanning {
            crate::cluster_scan::policy(&data)?;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        if matches!(data["status"].as_str(), Some("queued" | "running"))
            && data["queued_at"]
                .as_i64()
                .is_some_and(|at| now.saturating_sub(at) < 3600)
        {
            return Ok(form.id.clone());
        }
        let pool = choose_request_pool(&read, selected_pool, &data)?;
        let job = crate::connections::enqueue_connection_job_in(
            tx,
            &form.id,
            match form.action.as_str() {
                "scan" => crate::cluster_scan::KIND,
                "delivery" => crate::delivery_discovery::CLUSTER,
                _ => "discover-kubernetes",
            },
            &form.action,
            now,
            None,
            pool,
        )?;
        if pool.is_some() {
            crate::worker_pools::audit_inventory_sqlite(
                tx, POOL_AUDIT, &form.id, job, actor, now, "queued",
            )?;
        }
        return Ok(form.id.clone());
    }
    if form.action == "remove" {
        if raw.is_none() {
            return Err("Choose a saved connection.".into());
        }
        placement_change(&read, &form.id, raw.as_deref(), &Value::Null)?;
        tx.execute("DELETE FROM inventory_connections WHERE id=?1", [&form.id])?;
        return Ok(form.id.clone());
    }
    if !form.action.is_empty() && form.action != "save" {
        return Err("Invalid Kubernetes connection operation.".into());
    }
    let (id, name, data) = connection_record(form, raw.as_deref(), |id, kind| {
        Ok(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind=?2)",
            [id, kind],
            |row| row.get(0),
        )?)
    })?;
    let audit = placement_change(&read, &id, raw.as_deref(), &data["inventory_worker"])?;
    if let Some((before, after)) = audit {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'cluster_inventory_worker',?2,?3,?4)",
            params![crate::connections::random_id()?, actor, crate::worker::now(), json!({"connection":id,"name":name,"before":before,"after":after}).to_string()],
        )?;
    }
    for (setting, event) in [
        ("scheduled_worker_pool", POOL_CHANGE_AUDIT),
        ("rollout_worker_pool", ROLLOUT_POOL_AUDIT),
    ] {
        if let Some(record) = pool_change(&read, &id, raw.as_deref(), &data[setting], setting)? {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                params![crate::connections::random_id()?, event, actor, crate::worker::now(), record.to_string()],
            )?;
        }
    }
    tx.execute(
        "INSERT INTO inventory_connections (id,kind,name,data) VALUES (?1,'cluster',?2,?3)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data",
        params![id, name, data.to_string()],
    )?;
    Ok(id)
}

pub(crate) fn save_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
) -> Result<String, Error> {
    save_postgres_as(tx, form, "Local operator")
}

pub(crate) fn save_postgres_as(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<String, Error> {
    crate::worker_pools::lock_catalog(tx)?;
    let raw: Option<String> = tx
        .query_opt(
            "SELECT data FROM inventory_connections WHERE id=$1 AND kind='cluster' FOR UPDATE",
            &[&form.id],
        )?
        .map(|row| row.try_get(0))
        .transpose()?;
    if !form.id.is_empty() && raw.is_none() {
        return Err("Choose an existing Kubernetes connection.".into());
    }
    let selected_pool = request_pool(
        &crate::database::read::Connection::borrowed_transaction(tx),
        form,
        raw.is_some(),
    )?;
    if matches!(form.action.as_str(), "discover" | "delivery" | "scan") {
        let raw = raw.ok_or("Choose a saved Kubernetes connection.")?;
        let mut data: Value = serde_json::from_str(&raw)?;
        let at = crate::worker::now();
        if matches!(data["status"].as_str(), Some("queued" | "running"))
            && data["queued_at"]
                .as_i64()
                .is_some_and(|queued| at.saturating_sub(queued) < 3600)
        {
            return Ok(form.id.clone());
        }
        let kind = match form.action.as_str() {
            "delivery" => crate::delivery_discovery::CLUSTER,
            "scan" => {
                crate::cluster_scan::policy(&data)?;
                crate::cluster_scan::KIND
            }
            _ => "discover-kubernetes",
        };
        let pool = choose_request_pool(
            &crate::database::read::Connection::borrowed_transaction(tx),
            selected_pool,
            &data,
        )?
        .map(str::to_owned);
        let job =
            crate::postgres_worker::enqueue_in(tx, &form.id, kind, &mut data, at, pool.as_deref())?;
        if pool.is_some() {
            crate::worker_pools::audit_inventory_postgres(
                tx, POOL_AUDIT, &form.id, job, actor, at, "queued",
            )?;
        }
        return Ok(form.id.clone());
    }
    if form.action == "remove" && raw.is_some() {
        placement_change(
            &crate::database::read::Connection::borrowed_transaction(tx),
            &form.id,
            raw.as_deref(),
            &Value::Null,
        )?;
        tx.execute(
            "DELETE FROM inventory_connections WHERE id=$1 AND kind='cluster'",
            &[&form.id],
        )?;
        return Ok(form.id.clone());
    }
    if !form.action.is_empty() && form.action != "save" {
        return Err("Invalid Kubernetes connection operation.".into());
    }
    let (id, name, data) = connection_record(form, raw.as_deref(), |id, kind| {
        Ok(tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind=$2)",
                &[&id, &kind],
            )?
            .try_get(0)?)
    })?;
    let audit = placement_change(
        &crate::database::read::Connection::borrowed_transaction(tx),
        &id,
        raw.as_deref(),
        &data["inventory_worker"],
    )?;
    if let Some((before, after)) = audit {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'cluster_inventory_worker',$2,$3,$4)",
            &[&crate::connections::random_id()?, &actor, &crate::worker::now(), &json!({"connection":id,"name":name,"before":before,"after":after}).to_string()],
        )?;
    }
    for (setting, event) in [
        ("scheduled_worker_pool", POOL_CHANGE_AUDIT),
        ("rollout_worker_pool", ROLLOUT_POOL_AUDIT),
    ] {
        if let Some(record) = pool_change(
            &crate::database::read::Connection::borrowed_transaction(tx),
            &id,
            raw.as_deref(),
            &data[setting],
            setting,
        )? {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&crate::connections::random_id()?, &event, &actor, &crate::worker::now(), &record.to_string()],
            )?;
        }
    }
    tx.execute("INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'cluster',$2,$3)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='cluster'",
        &[&id,&name,&data.to_string()])?;
    Ok(id)
}

#[derive(Debug)]
pub(crate) struct PlacementError(pub(crate) &'static str);

impl std::fmt::Display for PlacementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for PlacementError {}

fn placement_change(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    raw: Option<&str>,
    selected: &Value,
) -> Result<Option<(Value, Value)>, Error> {
    let previous: Value = raw
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_default();
    let before = &previous["inventory_worker"];
    match crate::queue::repository_placement_feedback(db, id, before, selected.as_str())? {
        Some("inventory-worker-busy") => Err(PlacementError(
            "Wait for queued or running Kubernetes work before changing its worker assignment.",
        )
        .into()),
        Some(_) => Err(PlacementError("Choose a recently connected worker installation.").into()),
        None => Ok((before != selected).then(|| (before.clone(), selected.clone()))),
    }
}

fn connection_record<'a>(
    form: &'a Form,
    raw: Option<&str>,
    mut asset_exists: impl FnMut(&str, &str) -> Result<bool, Error>,
) -> Result<(String, &'a str, Value), Error> {
    let name = form.name.trim();
    let target = form.target.trim();
    if name.is_empty()
        || name.chars().count() > 120
        || target.is_empty()
        || target.len() > 256
        || target.starts_with('-')
        || target.chars().any(char::is_control)
    {
        return Err("Enter a valid Kubernetes connection name and context.".into());
    }
    let namespaces: BTreeSet<_> = form
        .namespaces
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|v| !v.is_empty())
        .collect();
    if !matches!(form.mode.as_str(), "selected" | "all")
        || form.mode == "selected"
            && (namespaces.is_empty()
                || namespaces.len() > 20
                || namespaces.iter().any(|name| !valid_namespace(name)))
    {
        return Err("Choose all namespaces or enter up to 20 valid namespace names.".into());
    }
    let selected = if form.mode == "all" {
        Vec::new()
    } else {
        namespaces.into_iter().collect::<Vec<_>>()
    };
    let mut data: Value = raw
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({"interval":0}));
    let credential = form.credential.trim();
    let argo_namespace = form
        .argo_namespace
        .as_deref()
        .map(str::trim)
        .unwrap_or_else(|| data["argo_namespace"].as_str().unwrap_or_default())
        .to_owned();
    let argo_credential = form
        .argo_credential
        .as_deref()
        .map(str::trim)
        .unwrap_or_else(|| data["argo_credential"].as_str().unwrap_or_default())
        .to_owned();
    let build_trace = match form.build_trace.as_deref() {
        Some("static") => json!("static"),
        Some(value) => json!(value == "1"),
        None => data.get("build_trace").cloned().unwrap_or(json!(false)),
    };
    if build_trace == true && argo_namespace.is_empty() {
        return Err(
            "Choose the Argo CD Application namespace to trace Docker build sources.".into(),
        );
    }
    if !argo_namespace.is_empty() && !valid_namespace(&argo_namespace)
        || !argo_credential.is_empty()
            && (argo_namespace.is_empty() || !crate::secrets::valid_reference(&argo_credential))
    {
        return Err(
            "Enter a valid Argo CD namespace and optional managed credential reference.".into(),
        );
    }
    if !((form.credential_mode == "worker" && credential.is_empty())
        || (form.credential_mode == "managed" && crate::secrets::valid_reference(credential)))
    {
        return Err("Choose worker kubeconfig or give a managed credential reference.".into());
    }
    let mut repository_changed = false;
    if let Some(repository) = form.repository.as_deref().map(str::trim) {
        if !repository.is_empty()
            && (!crate::server::asset_id(repository) || !asset_exists(repository, "repository")?)
        {
            return Err("Choose a registered repository asset.".into());
        }
        let next = (!repository.is_empty()).then_some(repository);
        repository_changed = data["repository"] != json!(next);
        data["repository"] = json!(next);
    }
    let previous_pool = data["scheduled_worker_pool"].clone();
    if let Some(pool) = form.scheduled_worker_pool.as_deref() {
        data["scheduled_worker_pool"] = json!((!pool.is_empty()).then_some(pool));
    }
    if let Some(pool) = form.rollout_worker_pool.as_deref() {
        data["rollout_worker_pool"] = json!((!pool.is_empty()).then_some(pool));
    }
    let scans_changed = crate::cluster_scan::configure(&mut data, form)?;
    if previous_pool != data["scheduled_worker_pool"]
        && let Some(fields) = data.as_object_mut()
    {
        fields.remove("last_connection_check");
    }
    let mut host_changed = false;
    if let Some(host) = form.host_asset.as_deref().map(str::trim) {
        if !host.is_empty() && (!crate::server::asset_id(host) || !asset_exists(host, "linux")?) {
            return Err("Choose a recorded Linux host asset.".into());
        }
        let host = json!((!host.is_empty()).then_some(host));
        host_changed = data["host_asset"] != host;
        data["host_asset"] = host;
    }
    let previous_worker = data["inventory_worker"].clone();
    if let Some(worker) = form.inventory_worker.as_deref() {
        data["inventory_worker"] = json!((!worker.is_empty()).then_some(worker));
    }
    let old_target = data["target"].clone();
    let old_scope = data["namespaces"].clone();
    let old_reference = data["credential"].clone();
    data["target"] = json!(target);
    let argo_changed = data["argo_namespace"] != argo_namespace
        || data["argo_credential"] != argo_credential
        || data["build_trace"] != build_trace;
    data["build_trace"] = build_trace;
    data["argo_namespace"] = json!(argo_namespace);
    data["argo_credential"] = json!(argo_credential);
    data["credential_mode"] = json!(form.credential_mode);
    data["credential"] = json!(credential);
    data["namespace_mode"] = json!(form.mode);
    data["namespaces"] = json!(selected);
    data["namespace"] = json!(selected.first().copied().unwrap_or("default"));
    if previous_worker != data["inventory_worker"]
        || argo_changed
        || host_changed
        || repository_changed
        || old_target != data["target"]
        || old_scope != data["namespaces"]
        || old_reference != data["credential"]
    {
        for field in [
            "token",
            "status",
            "operation",
            "result",
            "last_discovery",
            "last_connection_check",
            "last_scan",
        ] {
            if let Some(object) = data.as_object_mut() {
                object.remove(field);
            }
        }
    }
    if scans_changed && let Some(object) = data.as_object_mut() {
        object.remove("last_scan");
        if object.get("operation").is_some_and(|value| value == "scan") {
            for field in ["token", "status", "operation", "result"] {
                object.remove(field);
            }
        }
    }
    data["all_namespaces"] = json!(if form.mode == "all" { "1" } else { "" });
    let id = if form.id.is_empty() {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
        bytes.iter().map(|value| format!("{value:02x}")).collect()
    } else {
        form.id.clone()
    };
    Ok((id, name, data))
}

pub(crate) fn valid_namespace(name: &str) -> bool {
    name.len() <= 63
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}
