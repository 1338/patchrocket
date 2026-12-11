use axum::{
    Json,
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect, Response},
};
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
    pub platform: String,
    #[serde(default)]
    pub credential: String,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub interval: String,
    pub inventory_worker: Option<String>,
    pub worker_pool: Option<String>,
    pub scheduled_worker_pool: Option<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub _token: String,
}

#[derive(Deserialize)]
pub(crate) struct SaveForm {
    #[serde(flatten)]
    pub(crate) image: Form,
    #[serde(default)]
    return_to_setup: String,
}

impl SaveForm {
    pub(crate) fn response(&self, id: &str, headers: &HeaderMap) -> Response {
        let destination = self.destination(id);
        if headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|accept| accept.contains("application/json"))
        {
            Json(json!({"redirect":destination})).into_response()
        } else {
            Redirect::to(&destination).into_response()
        }
    }

    pub(crate) fn destination(&self, id: &str) -> String {
        if self.return_to_setup == "1"
            && matches!(self.image.action.as_str(), "" | "save")
            && crate::onboarding::allowed_id(id)
        {
            crate::onboarding::connection_url(id)
        } else {
            "/settings/registry-images".to_owned()
        }
    }
}

pub fn data(db: &Connection, edit: Option<&str>) -> Result<Value, Error> {
    let mut statement=db.prepare("SELECT id,name,data FROM inventory_connections WHERE kind='registry' ORDER BY lower(name),id LIMIT 250")?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    let mut result = listing(rows.map(|row| row.map_err(Into::into)), edit)?;
    let mut statement = db.prepare("SELECT data FROM operator_settings WHERE id LIKE 'registry:%' ORDER BY json_extract(data,'$.host'),id")?;
    let records = statement.query_map([], |row| row.get::<_, String>(0))?;
    result["registry_credentials"] =
        credential_listing(records.map(|row| row.map_err(Into::into)))?;
    result["registry_credential_history"] = json!(credential_history(
        &crate::database::read::Connection::Sqlite(db)
    )?);
    crate::repository_links::populate_repository_picker(
        &crate::database::read::Connection::Sqlite(db),
        &mut result,
    )?;
    result["check_workers"] = json!(crate::queue::installations(
        &crate::database::read::Connection::Sqlite(db)
    )?);
    result["worker_pools"] =
        crate::worker_pools::options(&crate::database::read::Connection::Sqlite(db))?;
    Ok(result)
}

pub(crate) fn data_postgres(db: &mut postgres::Client, edit: Option<&str>) -> Result<Value, Error> {
    let rows=db.query("SELECT id,name,data FROM inventory_connections WHERE kind='registry' ORDER BY lower(name),id LIMIT 250",&[])?;
    let mut result = listing(
        rows.into_iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))),
        edit,
    )?;
    let credentials=db.query("SELECT data FROM operator_settings WHERE id LIKE 'registry:%' ORDER BY data::jsonb->>'host',id",&[])?;
    result["registry_credentials"] =
        credential_listing(credentials.into_iter().map(|row| Ok(row.try_get(0)?)))?;
    result["registry_credential_history"] = json!(credential_history(
        &crate::database::read::Connection::borrowed_postgres(db)
    )?);
    crate::repository_links::populate_repository_picker(
        &crate::database::read::Connection::borrowed_postgres(db),
        &mut result,
    )?;
    result["check_workers"] = json!(crate::queue::installations(
        &crate::database::read::Connection::borrowed_postgres(db)
    )?);
    result["worker_pools"] =
        crate::worker_pools::options(&crate::database::read::Connection::borrowed_postgres(db))?;
    Ok(result)
}

fn credential_listing(
    records: impl IntoIterator<Item = Result<String, Error>>,
) -> Result<Value, Error> {
    let records = records
        .into_iter()
        .map(|raw| {
            let data: Value = serde_json::from_str(&raw?)?;
            Ok::<_, Error>(json!({"host":data["host"],"reference":data["reference"]}))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!(records))
}

pub(crate) fn edit_credential(data: &mut Value, host: Option<&str>) {
    if let Some(host) = host.filter(|host| crate::registry_scan::credential_host(host)) {
        let reference = data["registry_credentials"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|record| record["host"] == host)
            .map(|record| record["reference"].clone());
        data["credential_editor"] = json!({"host":host,"reference":reference});
    }
}

fn listing(
    rows: impl IntoIterator<Item = Result<(String, String, String), Error>>,
    edit: Option<&str>,
) -> Result<Value, Error> {
    let mut values = Vec::new();
    for row in rows {
        let (id, name, raw) = row?;
        let data: Value = serde_json::from_str(&raw)?;
        values.push(json!({"id":id,"name":name,"target":data["target"],"platform":data["platform"],"credential":data["credential"],"repository":data["repository"],
            "interval":data["interval"],"inventory_worker":data["inventory_worker"],"scheduled_worker_pool":data["scheduled_worker_pool"],"status":data["status"],"result":data["result"],"asset":data["last_scan"]["asset_id"]}));
    }
    let editing = edit.and_then(|id| values.iter().find(|row| row["id"] == id));
    Ok(json!({"rows":values,"editing":editing}))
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

fn save_sqlite_as(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<String, Error> {
    let read = crate::database::read::Connection::Sqlite(tx);
    let raw: Option<String> = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='registry'",
            [&form.id],
            |row| row.get(0),
        )
        .optional()?;
    if !form.id.is_empty() && raw.is_none() {
        return Err("Choose a saved registry image.".into());
    }
    let mut data: Value = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    if form.action == "remove" {
        if raw.is_none() {
            return Err("Choose a saved registry image.".into());
        }
        scan_pool_change(
            &read,
            &form.id,
            &data["scheduled_worker_pool"],
            &Value::Null,
        )?;
        placement_change(&read, &form.id, &data["inventory_worker"], &Value::Null)?;
        tx.execute("DELETE FROM inventory_connections WHERE id=?1", [&form.id])?;
        return Ok(form.id.clone());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let override_pool = scan_pool(&read, form, raw.is_some())?;
    let id = if form.action == "scan" && raw.is_some() {
        if !scan_due(&data, now)? {
            return Ok(form.id.clone());
        }
        form.id.clone()
    } else {
        let before = data["inventory_worker"].clone();
        let before_pool = data["scheduled_worker_pool"].clone();
        let (id, name) = configure(form, &mut data, raw.is_some(), now, |repository| {
            Ok(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind='repository')",
                [repository],
                |row| row.get(0),
            )?)
        })?;
        if let Some(record) = placement_change(&read, &id, &before, &data["inventory_worker"])? {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'registry_inventory_worker',?2,?3,?4)",
                params![crate::connections::random_id()?, actor, now, record.to_string()],
            )?;
        }
        if let Some(record) =
            scan_pool_change(&read, &id, &before_pool, &data["scheduled_worker_pool"])?
        {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                params![crate::connections::random_id()?, POOL_CHANGE_AUDIT, actor, now, record.to_string()],
            )?;
        }
        tx.execute(
            "INSERT INTO inventory_connections (id,kind,name,data) VALUES (?1,'registry',?2,?3)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data",
            params![id, name, data.to_string()],
        )?;
        id
    };
    let pool = resolved_scan_pool(&read, override_pool, &data)?;
    let job = crate::connections::enqueue_connection_job_in(
        tx,
        &id,
        "scan-registry-image",
        "scan",
        now,
        None,
        pool,
    )?;
    if pool.is_some() {
        crate::worker_pools::audit_inventory_sqlite(
            tx,
            POOL_SCAN_AUDIT,
            &id,
            job,
            actor,
            now,
            "queued",
        )?;
    }
    Ok(id)
}

#[derive(Debug)]
pub(crate) struct PlacementError(pub(crate) &'static str);

impl std::fmt::Display for PlacementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for PlacementError {}

fn placement_change(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    before: &Value,
    after: &Value,
) -> Result<Option<Value>, Error> {
    match crate::queue::repository_placement_feedback(db, id, before, after.as_str())? {
        Some("inventory-worker-busy") => Err(PlacementError(
            "Wait for queued or running registry scans before changing the scan worker.",
        )
        .into()),
        Some(_) => Err(PlacementError("Choose a recently connected worker installation.").into()),
        None => {
            Ok((before != after).then(|| json!({"connection":id,"before":before,"after":after})))
        }
    }
}

pub(crate) fn save_error(error: &Error) -> &'static str {
    error.downcast_ref::<PlacementError>().map_or(
        "The image could not be saved or queued. Check its digest, platform, credential reference, and interval.",
        |error| error.0,
    )
}

fn scan_pool<'a>(
    db: &crate::database::read::Connection<'_>,
    form: &'a Form,
    saved: bool,
) -> Result<Option<&'a str>, Error> {
    let Some(pool) = form.worker_pool.as_deref().filter(|pool| !pool.is_empty()) else {
        return Ok(None);
    };
    if form.action != "scan" || !saved || crate::worker_pools::pool_name(db, pool)?.is_none() {
        return Err(PlacementError("Choose a saved worker pool for this registry scan.").into());
    }
    Ok(Some(pool))
}

pub(crate) const POOL_SCAN_AUDIT: &str = "registry_pool_scan";
pub(crate) const POOL_CHANGE_AUDIT: &str = "registry_scan_pool_changed";

fn scan_pool_change(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    before: &Value,
    after: &Value,
) -> Result<Option<Value>, Error> {
    match crate::worker_pools::scan_pool_feedback(db, id, before.as_str(), after.as_str())? {
        Some("inventory-worker-busy") => Err(PlacementError(
            "Wait for queued or running registry scans before changing the scan pool.",
        )
        .into()),
        Some(_) => Err(PlacementError("Choose a saved registry scan pool.").into()),
        None => {
            Ok((before != after).then(|| json!({"connection":id,"before":before,"after":after})))
        }
    }
}

fn resolved_scan_pool<'a>(
    db: &crate::database::read::Connection<'_>,
    override_pool: Option<&'a str>,
    data: &'a Value,
) -> Result<Option<&'a str>, Error> {
    let selected = override_pool.or(data["scheduled_worker_pool"].as_str());
    if let Some(pool) = selected
        && crate::worker_pools::pool_name(db, pool)?.is_none()
    {
        return Err(PlacementError("Choose a saved registry scan pool.").into());
    }
    Ok(selected)
}

pub(crate) fn retry_scan_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    actor: &str,
) -> Result<bool, Error> {
    let Some(raw) = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='registry'",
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
        || !scan_due(&data, now)?
    {
        return Ok(false);
    }
    let pool = resolved_scan_pool(
        &crate::database::read::Connection::Sqlite(tx),
        crate::connections::retry_scan_pool(&data),
        &data,
    )?;
    let job = crate::connections::enqueue_connection_job_in(
        tx,
        id,
        "scan-registry-image",
        "scan",
        now,
        None,
        pool,
    )?;
    if pool.is_some() {
        crate::worker_pools::audit_inventory_sqlite(
            tx,
            POOL_SCAN_AUDIT,
            id,
            job,
            actor,
            now,
            "queued",
        )?;
    }
    Ok(true)
}

fn scan_due(data: &Value, now: i64) -> Result<bool, Error> {
    if matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|at| now.saturating_sub(at) < 3600)
    {
        return Ok(false);
    }
    let target = data["target"]
        .as_str()
        .ok_or("Missing registry image reference.")?;
    if crate::registry_scan::validate(target, data["platform"].as_str().unwrap_or("linux/amd64"))
        .is_err()
    {
        return Err("Save the image with an immutable digest before scanning.".into());
    }
    Ok(true)
}

fn configure<'a>(
    form: &'a Form,
    data: &mut Value,
    existing: bool,
    now: i64,
    repository_exists: impl FnOnce(&str) -> Result<bool, Error>,
) -> Result<(String, &'a str), Error> {
    let name = form.name.trim();
    let target = form.target.trim();
    let platform = form.platform.trim();
    let credential = form.credential.trim();
    let repository = form.repository.trim();
    if !repository.is_empty()
        && (repository.len() != 64
            || !repository
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !repository_exists(repository)?)
    {
        return Err("Choose an existing repository asset.".into());
    }
    let interval = form
        .interval
        .parse::<i64>()
        .ok()
        .filter(|minutes| (0..=43_200).contains(minutes))
        .ok_or("Use a scan interval from 0 to 43,200 minutes.")?;
    if name.is_empty()
        || name.chars().count() > 120
        || crate::registry_scan::validate(target, platform).is_err()
        || !credential.is_empty() && !crate::secrets::valid_reference(credential)
    {
        return Err("Enter a name, immutable registry reference, valid platform, and optional managed credential.".into());
    }
    let id = if existing {
        form.id.clone()
    } else {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
        bytes.iter().map(|value| format!("{value:02x}")).collect()
    };
    let before = data["inventory_worker"].clone();
    if let Some(worker) = form.inventory_worker.as_deref() {
        data["inventory_worker"] = json!((!worker.is_empty()).then_some(worker));
    }
    if (before != data["inventory_worker"]
        || data["target"] != target
        || data["platform"] != platform
        || data["credential"] != credential
        || data["repository"] != repository)
        && let Some(fields) = data.as_object_mut()
    {
        fields.remove("last_scan");
    }
    data["target"] = json!(target);
    data["platform"] = json!(platform);
    data["credential"] = json!(credential);
    data["repository"] = json!(repository);
    data["interval"] = json!(interval);
    data["next_at"] = json!(if interval > 0 { now + interval * 60 } else { 0 });
    if let Some(pool) = form.scheduled_worker_pool.as_deref() {
        data["scheduled_worker_pool"] = json!((!pool.is_empty()).then_some(pool));
    }
    // Older schedulers select only native_scan_schedule=true.
    data["native_scan_schedule"] = json!(!data["scheduled_worker_pool"].is_string());
    Ok((id, name))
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
            "SELECT data FROM inventory_connections WHERE id=$1 AND kind='registry' FOR UPDATE",
            &[&form.id],
        )?
        .map(|row| row.try_get(0))
        .transpose()?;
    if !form.id.is_empty() && raw.is_none() {
        return Err("Choose a saved registry image.".into());
    }
    let mut data: Value = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    if !data.is_object() {
        return Err("The saved registry image has invalid settings.".into());
    }
    if form.action == "remove" {
        if raw.is_none() {
            return Err("Choose a saved registry image.".into());
        }
        let read = crate::database::read::Connection::borrowed_transaction(tx);
        scan_pool_change(
            &read,
            &form.id,
            &data["scheduled_worker_pool"],
            &Value::Null,
        )?;
        placement_change(&read, &form.id, &data["inventory_worker"], &Value::Null)?;
        tx.execute(
            "DELETE FROM inventory_connections WHERE id=$1 AND kind='registry'",
            &[&form.id],
        )?;
        return Ok(form.id.clone());
    }
    let now = crate::worker::now();
    let override_pool = scan_pool(
        &crate::database::read::Connection::borrowed_transaction(tx),
        form,
        raw.is_some(),
    )?;
    let id = if form.action == "scan" && raw.is_some() {
        if !scan_due(&data, now)? {
            return Ok(form.id.clone());
        }
        form.id.clone()
    } else {
        let before = data["inventory_worker"].clone();
        let before_pool = data["scheduled_worker_pool"].clone();
        let (id, name) = configure(form, &mut data, raw.is_some(), now, |repository| {
            Ok(tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind='repository')",
                    &[&repository],
                )?
                .try_get(0)?)
        })?;
        if let Some(record) = placement_change(
            &crate::database::read::Connection::borrowed_transaction(tx),
            &id,
            &before,
            &data["inventory_worker"],
        )? {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'registry_inventory_worker',$2,$3,$4)",
                &[&crate::connections::random_id()?, &actor, &now, &record.to_string()],
            )?;
        }
        if let Some(record) = scan_pool_change(
            &crate::database::read::Connection::borrowed_transaction(tx),
            &id,
            &before_pool,
            &data["scheduled_worker_pool"],
        )? {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&crate::connections::random_id()?, &POOL_CHANGE_AUDIT, &actor, &now, &record.to_string()],
            )?;
        }
        tx.execute("INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'registry',$2,$3)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='registry'",
            &[&id,&name,&data.to_string()])?;
        id
    };
    let pool = resolved_scan_pool(
        &crate::database::read::Connection::borrowed_transaction(tx),
        override_pool,
        &data,
    )?
    .map(str::to_owned);
    let job = crate::postgres_worker::enqueue_in(
        tx,
        &id,
        crate::postgres_worker::REGISTRY,
        &mut data,
        now,
        pool.as_deref(),
    )?;
    if pool.is_some() {
        crate::worker_pools::audit_inventory_postgres(
            tx,
            POOL_SCAN_AUDIT,
            &id,
            job,
            actor,
            now,
            "queued",
        )?;
    }
    Ok(id)
}

#[derive(Deserialize)]
pub(crate) struct CredentialForm {
    pub(crate) _token: String,
    host: String,
    #[serde(default)]
    reference: String,
    #[serde(default)]
    action: String,
}

pub(crate) fn save_credential(
    tx: &mut postgres::Transaction<'_>,
    form: &CredentialForm,
    actor: &str,
) -> Result<(), Error> {
    update_credential(
        tx,
        form.host.trim(),
        form.reference.trim(),
        form.action == "remove",
        actor,
    )
}

pub(crate) fn update_credential(
    tx: &mut postgres::Transaction<'_>,
    host: &str,
    reference: &str,
    remove: bool,
    actor: &str,
) -> Result<(), Error> {
    let (id, record) = credential_record(host, reference, remove)?;
    let changed = if let Some(record) = record {
        tx.execute(
            "INSERT INTO operator_settings(id,data) VALUES ($1,$2)
             ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
            &[&id,&record],
        )?
    } else {
        tx.execute("DELETE FROM operator_settings WHERE id=$1", &[&id])?
    };
    if changed > 0 {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,'registry_host_credential_changed',$2,$3,$4)",
            &[
                &crate::auth::random_hex::<16>()?,
                &actor,
                &crate::worker::now(),
                &credential_event(host, remove),
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn save_credential_sqlite(
    db: &rusqlite::Transaction<'_>,
    form: &CredentialForm,
    actor: &str,
) -> Result<(), Error> {
    update_credential_sqlite(
        db,
        form.host.trim(),
        form.reference.trim(),
        form.action == "remove",
        actor,
    )
}

pub(crate) fn update_credential_sqlite(
    db: &rusqlite::Transaction<'_>,
    host: &str,
    reference: &str,
    remove: bool,
    actor: &str,
) -> Result<(), Error> {
    let (id, record) = credential_record(host, reference, remove)?;
    let changed = if let Some(record) = record {
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
             ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
            params![id,record],
        )?
    } else {
        db.execute("DELETE FROM operator_settings WHERE id=?1", [id])?
    };
    if changed > 0 {
        db.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,'registry_host_credential_changed',?2,?3,?4)",
            params![
                crate::auth::random_hex::<16>()?,
                actor,
                crate::worker::now(),
                credential_event(host, remove)
            ],
        )?;
    }
    Ok(())
}

fn credential_event(host: &str, remove: bool) -> String {
    json!({"host":host,"action":if remove {"removed"} else {"saved"}}).to_string()
}

fn credential_history(db: &crate::database::read::Connection<'_>) -> Result<Vec<Value>, Error> {
    db.query(
        "SELECT id, actor, created_at, data FROM operational_audit
         WHERE kind='registry_host_credential_changed'
         ORDER BY created_at DESC, id DESC LIMIT 10",
        &[],
        |row| {
            let raw: String = row.get(3)?;
            let data: Value = serde_json::from_str(&raw)?;
            Ok(
                json!({"id":row.get::<_, String>(0)?, "actor":row.get::<_, String>(1)?,
                "created_at":row.get::<_, i64>(2)?, "host":data["host"], "action":data["action"]}),
            )
        },
    )
}

fn credential_record(
    host: &str,
    reference: &str,
    remove: bool,
) -> Result<(String, Option<String>), Error> {
    if !crate::registry_scan::credential_host(host) {
        return Err("Supply a registry hostname with TLS.".into());
    }
    if !remove && !crate::secrets::valid_reference(reference) {
        return Err("Supply a managed credential reference.".into());
    }
    Ok((
        crate::registry_scan::credential_key(host),
        (!remove).then(|| json!({"host":host,"reference":reference}).to_string()),
    ))
}
