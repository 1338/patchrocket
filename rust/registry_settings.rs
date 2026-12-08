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
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub _token: String,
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
            "interval":data["interval"],"status":data["status"],"result":data["result"],"asset":data["last_scan"]["asset_id"]}));
    }
    let editing = edit.and_then(|id| values.iter().find(|row| row["id"] == id));
    Ok(json!({"rows":values,"editing":editing}))
}

pub fn save(db: &mut Connection, form: &Form) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    save_sqlite(&tx, form)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn save_sqlite(tx: &rusqlite::Transaction<'_>, form: &Form) -> Result<String, Error> {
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
        tx.execute("DELETE FROM inventory_connections WHERE id=?1", [&form.id])?;
        return Ok(form.id.clone());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let id = if form.action == "scan" && raw.is_some() {
        if !scan_due(&data, now)? {
            return Ok(form.id.clone());
        }
        form.id.clone()
    } else {
        let (id, name) = configure(form, &mut data, raw.is_some(), now, |repository| {
            Ok(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind='repository')",
                [repository],
                |row| row.get(0),
            )?)
        })?;
        tx.execute(
            "INSERT INTO inventory_connections (id,kind,name,data) VALUES (?1,'registry',?2,?3)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data",
            params![id, name, data.to_string()],
        )?;
        id
    };
    crate::connections::enqueue_connection_job(tx, &id, "scan-registry-image", "scan", now, None)?;
    Ok(id)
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
    if (data["target"] != target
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
    data["native_scan_schedule"] = json!(true);
    Ok((id, name))
}

pub(crate) fn save_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
) -> Result<String, Error> {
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
    if form.action == "remove" {
        if raw.is_none() {
            return Err("Choose a saved registry image.".into());
        }
        tx.execute(
            "DELETE FROM inventory_connections WHERE id=$1 AND kind='registry'",
            &[&form.id],
        )?;
        return Ok(form.id.clone());
    }
    let mut data: Value = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    if !data.is_object() {
        return Err("The saved registry image has invalid settings.".into());
    }
    let now = crate::worker::now();
    let id = if form.action == "scan" && raw.is_some() {
        if !scan_due(&data, now)? {
            return Ok(form.id.clone());
        }
        form.id.clone()
    } else {
        let (id, name) = configure(form, &mut data, raw.is_some(), now, |repository| {
            Ok(tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind='repository')",
                    &[&repository],
                )?
                .try_get(0)?)
        })?;
        tx.execute("INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'registry',$2,$3)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='registry'",
            &[&id,&name,&data.to_string()])?;
        id
    };
    crate::postgres_worker::enqueue(tx, &id, crate::postgres_worker::REGISTRY, &mut data, now)?;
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
) -> Result<(), Error> {
    update_credential(
        tx,
        form.host.trim(),
        form.reference.trim(),
        form.action == "remove",
    )
}

pub(crate) fn update_credential(
    tx: &mut postgres::Transaction<'_>,
    host: &str,
    reference: &str,
    remove: bool,
) -> Result<(), Error> {
    let (id, record) = credential_record(host, reference, remove)?;
    if let Some(record) = record {
        tx.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",&[&id,&record])?;
    } else {
        tx.execute("DELETE FROM operator_settings WHERE id=$1", &[&id])?;
    }
    Ok(())
}

pub(crate) fn save_credential_sqlite(db: &Connection, form: &CredentialForm) -> Result<(), Error> {
    update_credential_sqlite(
        db,
        form.host.trim(),
        form.reference.trim(),
        form.action == "remove",
    )
}

pub(crate) fn update_credential_sqlite(
    db: &Connection,
    host: &str,
    reference: &str,
    remove: bool,
) -> Result<(), Error> {
    let (id, record) = credential_record(host, reference, remove)?;
    if let Some(record) = record {
        db.execute("INSERT INTO operator_settings(id,data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data", params![id, record])?;
    } else {
        db.execute("DELETE FROM operator_settings WHERE id=?1", [id])?;
    }
    Ok(())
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
