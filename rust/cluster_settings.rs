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
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub _token: String,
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
    settings_data(rows.map(|row| row.map_err(Into::into)), edit)
}

pub(crate) fn data_postgres(db: &mut postgres::Client, edit: Option<&str>) -> Result<Value, Error> {
    let rows = db.query("SELECT id,name,data FROM inventory_connections WHERE kind='cluster' ORDER BY lower(name),id LIMIT 250",&[])?;
    settings_data(
        rows.into_iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))),
        edit,
    )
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
            "credential_mode":credential_mode,"credential":credential,"status":data["status"],"result":data["result"],"asset":data["last_discovery"]["asset_id"].as_str().or(data["last_scan"]["asset_id"].as_str()),"operation":data["operation"],
            "connection_check":data["last_connection_check"],"argo_namespace":data["argo_namespace"],"argo_credential":data["argo_credential"],"build_trace":data["build_trace"],"repository":data["repository"],"registries":data["registries"],"platform":data["platform"],"interval":data["interval"],"host_asset":data["host_asset"]}),
        );
    }
    let editing = edit.and_then(|id| entries.iter().find(|row| row["id"] == id));
    Ok(
        json!({"rows":entries,"editing":editing,"connection_check_available":true,"build_trace_available":true}),
    )
}

pub fn save(db: &mut Connection, form: &Form) -> Result<String, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id = save_sqlite(&tx, form)?;
    tx.commit()?;
    Ok(id)
}

pub(crate) fn save_sqlite(tx: &rusqlite::Transaction<'_>, form: &Form) -> Result<String, Error> {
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
        crate::connections::enqueue_connection_job(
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
        )?;
        return Ok(form.id.clone());
    }
    if form.action == "remove" {
        if raw.is_none() {
            return Err("Choose a saved connection.".into());
        }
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
        crate::postgres_worker::enqueue(tx, &form.id, kind, &mut data, at)?;
        return Ok(form.id.clone());
    }
    if form.action == "remove" && raw.is_some() {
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
    tx.execute("INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'cluster',$2,$3)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='cluster'",
        &[&id,&name,&data.to_string()])?;
    Ok(id)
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
    let mut scans_changed = crate::cluster_scan::configure(&mut data, form)?;
    if let Some(host) = form.host_asset.as_deref().map(str::trim) {
        if !host.is_empty() && (!crate::server::asset_id(host) || !asset_exists(host, "linux")?) {
            return Err("Choose a recorded Linux host asset.".into());
        }
        let host = json!((!host.is_empty()).then_some(host));
        scans_changed |= data["host_asset"] != host;
        data["host_asset"] = host;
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
    if argo_changed
        || scans_changed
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
        ] {
            if let Some(object) = data.as_object_mut() {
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
