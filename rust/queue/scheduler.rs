use postgres::{Client, GenericClient};
use rusqlite::OptionalExtension;
use serde_json::{Map, Value, json};

use crate::database::read::Error;

pub(crate) fn run(
    db: &mut Client,
    name: &str,
    execute: impl FnOnce(&mut Client) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let at = crate::worker::now();
    let key = format!("rust:{name}");
    let started = crate::connections::random_id().ok().and_then(|run| {
        let data = json!({"status":"running","started_at":at,"run":run}).to_string();
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES ($1,$2)
            ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            &[&key, &data],
        )
        .ok()?;
        Some(data)
    });
    let outcome = execute(db);
    if let Some(started) = started {
        let data = finished(at, &outcome);
        let _ = db.execute(
            "UPDATE operator_settings SET data=$2 WHERE id=$1 AND data=$3",
            &[&key, &data.to_string(), &started],
        );
    }
    outcome
}

pub(crate) fn latest(db: &mut impl GenericClient, name: &str) -> Result<Option<Value>, Error> {
    db.query_opt(
        "SELECT data FROM operator_settings WHERE id IN ($1,$2) ORDER BY (id=$1) DESC LIMIT 1",
        &[&format!("rust:{name}"), &name],
    )?
    .map(|row| {
        let mut data: Value = serde_json::from_str(row.try_get(0)?)?;
        if let Some(fields) = data.as_object_mut() {
            fields.retain(|name, _| {
                matches!(
                    name.as_str(),
                    "started_at" | "finished_at" | "status" | "counts" | "note"
                )
            });
        }
        Ok(data)
    })
    .transpose()
}

pub(crate) fn latest_sqlite(
    db: &rusqlite::Connection,
    key: &str,
) -> rusqlite::Result<Option<Value>> {
    Ok(db
        .query_row(
            "SELECT data FROM operator_settings WHERE id = ?1",
            [key],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .and_then(|raw| serde_json::from_str::<Map<String, Value>>(&raw).ok())
        .map(|mut fields| {
            fields.retain(|name, _| {
                ["started_at", "finished_at", "status", "counts", "note"].contains(&name.as_str())
            });
            Value::Object(fields)
        }))
}

pub(crate) fn run_sqlite(
    db: &mut rusqlite::Connection,
    name: &str,
    execute: impl FnOnce(&mut rusqlite::Connection) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let at = crate::worker::now();
    let started = crate::connections::random_id().ok().and_then(|run| {
        let data = json!({"status":"running","started_at":at,"run":run}).to_string();
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
            ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            rusqlite::params![name, data],
        )
        .ok()?;
        Some(data)
    });
    let outcome = execute(db);
    if let Some(started) = started {
        let data = finished(at, &outcome);
        let _ = db.execute(
            "UPDATE operator_settings SET data=?2 WHERE id=?1 AND data=?3",
            rusqlite::params![name, data.to_string(), started],
        );
    }
    outcome
}

fn finished(at: i64, outcome: &Result<Value, Error>) -> Value {
    let mut data = json!({"status":if outcome.is_ok() {"completed"} else {"failed"},
        "started_at":at,"finished_at":crate::worker::now()});
    if let Ok(result) = outcome {
        data["counts"] = result["counts"].clone();
        data["note"] = result["note"].clone();
    }
    data
}

pub(crate) fn scan_counts(assets: usize, connections: usize) -> Value {
    json!({"counts":{"total":assets+connections,"asset_queued":assets,"connection_queued":connections,"queued":assets+connections}})
}
