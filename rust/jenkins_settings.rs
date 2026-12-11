use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    database::read::{Connection, Result},
    release_poll::jenkins_server,
    secrets,
};

#[derive(Deserialize)]
pub(crate) struct Form {
    pub(crate) _token: String,
    endpoint: String,
    #[serde(default)]
    reference: String,
    #[serde(default)]
    action: String,
}

pub(crate) fn dashboard(db: &Connection<'_>) -> Result<Vec<Value>> {
    let mut records = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'jenkins:%' ORDER BY id",
        &[],
        |row| {
            let raw: String = row.get(0)?;
            let data: Value = serde_json::from_str(&raw)?;
            Ok(json!({"server":data["server"],"reference":data["reference"]}))
        },
    )?;
    records.sort_by(|left, right| left["server"].as_str().cmp(&right["server"].as_str()));
    Ok(records)
}

pub(crate) fn editor(data: &mut Value, server: Option<&str>) {
    if let Some(server) = server.and_then(jenkins_server) {
        let reference = data["jenkins"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|entry| entry["server"] == server)
            .map(|entry| entry["reference"].clone());
        data["jenkins_editor"] = json!({"server":server,"reference":reference});
    }
}

pub(crate) fn save(db: &rusqlite::Transaction<'_>, form: &Form, actor: &str) -> Result<()> {
    update_sqlite(
        db,
        form.endpoint.trim(),
        form.reference.trim(),
        form.action == "remove-jenkins",
        actor,
    )
    .map(drop)
}

pub(crate) fn update_sqlite(
    db: &rusqlite::Transaction<'_>,
    endpoint: &str,
    reference: &str,
    remove: bool,
    actor: &str,
) -> Result<String> {
    let (server, id, record) = settings(endpoint, reference, remove)?;
    let changed = if let Some(record) = record {
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
            rusqlite::params![id, record],
        )?
    } else {
        db.execute(
            "DELETE FROM operator_settings WHERE id=?1 OR (id LIKE 'jenkins:%' AND json_extract(data,'$.server')=?2)",
            rusqlite::params![id, server],
        )?
    };
    if changed > 0 {
        let (id, now, data) = credential_event(&server, remove)?;
        db.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,'jenkins_credential_changed',?2,?3,?4)",
            rusqlite::params![id, actor, now, data],
        )?;
    }
    Ok(server)
}

pub(crate) fn update_postgres(
    tx: &mut postgres::Transaction<'_>,
    endpoint: &str,
    reference: &str,
    remove: bool,
    actor: &str,
) -> Result<String> {
    let (server, id, record) = settings(endpoint, reference, remove)?;
    let changed = if let Some(record) = record {
        tx.execute(
            "INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
            &[&id,&record],
        )?
    } else {
        tx.execute(
            "DELETE FROM operator_settings WHERE id=$1 OR (id LIKE 'jenkins:%' AND data::jsonb->>'server'=$2)",
            &[&id,&server],
        )?
    };
    if changed > 0 {
        let (id, now, data) = credential_event(&server, remove)?;
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,'jenkins_credential_changed',$2,$3,$4)",
            &[&id, &actor, &now, &data],
        )?;
    }
    Ok(server)
}

fn credential_event(server: &str, remove: bool) -> Result<(String, i64, String)> {
    Ok((
        crate::auth::random_hex::<16>()?,
        crate::worker::now(),
        json!({"server":server,"action":if remove {"removed"} else {"saved"}}).to_string(),
    ))
}

fn settings(
    endpoint: &str,
    reference: &str,
    remove: bool,
) -> Result<(String, String, Option<String>)> {
    let server = jenkins_server(endpoint).ok_or("Enter a valid Jenkins base URL.")?;
    if !remove && !secrets::valid_reference(reference) {
        return Err("Enter a managed Jenkins credential reference.".into());
    }
    let id = format!(
        "jenkins:{}",
        &format!("{:x}", Sha256::digest(server.as_bytes()))[..56]
    );
    let record = (!remove).then(|| json!({"server":server,"reference":reference}).to_string());
    Ok((server, id, record))
}
