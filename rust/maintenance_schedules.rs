use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde_json::{Value, json};

use crate::{
    approval::Error,
    console_changes::Store,
    database::read::Connection,
    linux_hosts::Form,
    maintenance_window::{self as window, ScheduleReference, State, Window},
};

pub(crate) const SAVE: &str = "linux_maintenance_schedule_save";
pub(crate) const ARCHIVE: &str = "linux_maintenance_schedule_archive";
const PATH: &str = "/settings/linux-hosts?maintenance_schedules=1";

pub(crate) fn action(action: &str) -> bool {
    matches!(action, SAVE | ARCHIVE)
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn key(id: &str) -> String {
    format!("linux-maintenance:{id}")
}

fn read(db: &Connection<'_>, id: &str, lock: &str) -> Result<Option<Value>, Error> {
    db.one(
        &format!("SELECT data FROM operator_settings WHERE id=?{lock}"),
        &[&key(id)],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )
}

fn available(record: &Value, at: i64) -> bool {
    record["archived"] != true
        && matches!(
            window::state(&record["window"], at),
            State::Open(_) | State::Waiting(_)
        )
}

pub(crate) fn list(db: &Connection<'_>, editor: bool) -> Result<Vec<Value>, Error> {
    let at = crate::worker::now();
    let mut records = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'linux-maintenance:%'",
        &[],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    if !editor {
        records.retain(|record| available(record, at));
    }
    records.sort_by(|left, right| {
        left["name"]
            .as_str()
            .cmp(&right["name"].as_str())
            .then_with(|| left["id"].as_str().cmp(&right["id"].as_str()))
    });
    for record in &mut records {
        record["available"] = json!(available(record, at));
        record["occurrence"] = json!(window::state(&record["window"], at).occurrence());
    }
    Ok(records)
}

pub(crate) fn select(db: &Connection<'_>, form: &Form, at: i64) -> Result<Option<Window>, Error> {
    let id = form.window_template.as_str();
    if id.is_empty() {
        return window::parse(
            &form.window_start,
            &form.window_end,
            &form.window_repeats,
            at,
        );
    }
    if !valid_id(id)
        || !form.window_start.is_empty()
        || !form.window_end.is_empty()
        || !matches!(form.window_repeats.as_str(), "" | "0")
    {
        return Err("Choose a saved maintenance schedule or enter a custom window.".into());
    }
    let record = read(db, id, "")?
        .filter(|record| available(record, at))
        .ok_or("The selected maintenance schedule is archived or has no remaining windows.")?;
    if form.schedule_revision != 0 && record["revision"] != form.schedule_revision {
        return Err(
            "The selected maintenance schedule changed. Reload Settings and review it again."
                .into(),
        );
    }
    let mut window: Window = serde_json::from_value(record["window"].clone())?;
    window.schedule = Some(ScheduleReference {
        id: id.to_owned(),
        name: record["name"]
            .as_str()
            .ok_or("The schedule name is unavailable.")?
            .to_owned(),
        revision: record["revision"]
            .as_u64()
            .ok_or("The schedule revision is unavailable.")?,
    });
    Ok(Some(window))
}

pub(crate) fn repository_selection(
    db: &Connection<'_>,
    selection: &str,
    revision: Option<&str>,
    at: i64,
) -> Result<Value, Error> {
    if selection.is_empty() {
        return Ok(Value::Null);
    }
    let form = Form {
        window_template: selection.to_owned(),
        schedule_revision: revision
            .unwrap_or_default()
            .parse()
            .map_err(|_| "Review the selected maintenance schedule.")?,
        ..Default::default()
    };
    Ok(json!(select(db, &form, at)?))
}

pub(crate) fn dashboard(
    mut store: Store,
    form: &Form,
    actor: &str,
    headers: &HeaderMap,
) -> Response {
    match save(&mut store, form, actor) {
        Ok(())
            if headers
                .get(axum::http::header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("application/json")) =>
        {
            Json(json!({"redirect":PATH})).into_response()
        }
        Ok(()) => Redirect::to(PATH).into_response(),
        Err(error) if error.is::<rusqlite::Error>() || error.is::<postgres::Error>() => {
            crate::server::api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The maintenance schedule could not be saved.",
            )
        }
        Err(error) => {
            crate::server::api_error(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string())
        }
    }
}

fn save(store: &mut Store, form: &Form, actor: &str) -> Result<(), Error> {
    let new = form.window_template.is_empty();
    let id = if new && form.action == SAVE {
        crate::auth::random_hex::<16>()?
    } else if valid_id(&form.window_template) {
        form.window_template.clone()
    } else {
        return Err("Choose a saved maintenance schedule.".into());
    };
    let kind = form.action.as_str();
    let at = crate::worker::now();
    let audit = crate::auth::random_hex::<16>()?;
    let key = key(&id);
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let record = change(&Connection::Sqlite(&tx), &id, form, new, at, "")?;
            tx.execute(
                "INSERT INTO operator_settings(id,data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                rusqlite::params![key, record],
            )?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                rusqlite::params![audit, kind, actor, at, record],
            )?;
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let record = change(
                &Connection::borrowed_generic(&mut tx),
                &id,
                form,
                new,
                at,
                " FOR UPDATE",
            )?;
            tx.execute(
                "INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                &[&key, &record],
            )?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&audit, &kind, &actor, &at, &record],
            )?;
            tx.commit()?;
        }
    }
    Ok(())
}

fn change(
    db: &Connection<'_>,
    id: &str,
    form: &Form,
    new: bool,
    at: i64,
    lock: &str,
) -> Result<String, Error> {
    let current = if new {
        Value::Null
    } else {
        read(db, id, lock)?.ok_or("Choose a saved maintenance schedule.")?
    };
    let revision = current["revision"].as_u64().unwrap_or_default();
    if revision != form.schedule_revision {
        return Err(
            "The maintenance schedule changed. Reload Settings and review it again.".into(),
        );
    }
    let (name, window, archived) = if form.action == ARCHIVE {
        (current["name"].clone(), current["window"].clone(), true)
    } else {
        let name = form.schedule_name.trim();
        if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
            return Err("Enter a schedule name of up to 100 bytes.".into());
        }
        let window = window::parse(
            &form.window_start,
            &form.window_end,
            &form.window_repeats,
            at,
        )?
        .ok_or("Enter a UTC maintenance window.")?;
        (json!(name), json!(window), false)
    };
    Ok(
        json!({"id":id,"name":name,"window":window,"archived":archived,"revision":revision + 1})
            .to_string(),
    )
}

#[test]
fn archived_schedules_are_unavailable_but_existing_batch_snapshots_are_stable() {
    fn read_store(store: &Store) -> Connection<'_> {
        let Store::Sqlite(db) = store else {
            unreachable!("SQLite test fixture")
        };
        Connection::Sqlite(db)
    }

    let sqlite = rusqlite::Connection::open_in_memory().unwrap();
    sqlite.execute_batch(include_str!("schema.sql")).unwrap();
    let mut store = Store::Sqlite(sqlite);
    let at = crate::worker::now();
    let date = |offset| {
        chrono::DateTime::from_timestamp(at + offset, 0)
            .unwrap()
            .format("%Y-%m-%dT%H:%M")
            .to_string()
    };
    let initial = Form {
        action: SAVE.into(),
        schedule_name: "Linux weekly".into(),
        window_start: date(-600),
        window_end: date(3600),
        window_repeats: "1".into(),
        ..Form::default()
    };
    save(&mut store, &initial, "operator").unwrap();
    let id = list(&read_store(&store), false).unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = Form {
        window_template: id.clone(),
        schedule_revision: 1,
        ..Form::default()
    };
    let snapshot = select(&read_store(&store), &request, at).unwrap().unwrap();
    let mut edit = initial;
    edit.window_template = id.clone();
    edit.schedule_revision = 1;
    edit.schedule_name = "Renamed weekly".into();
    save(&mut store, &edit, "operator").unwrap();
    assert!(select(&read_store(&store), &request, at).is_err());
    let archive = Form {
        action: ARCHIVE.into(),
        window_template: id,
        schedule_revision: 2,
        ..Form::default()
    };
    save(&mut store, &archive, "operator").unwrap();
    assert!(list(&read_store(&store), false).unwrap().is_empty());
    assert_eq!(
        list(&read_store(&store), true).unwrap()[0]["archived"],
        true
    );
    let saved = json!(snapshot);
    assert_eq!(saved["schedule"]["name"], "Linux weekly");
    assert_eq!(saved["schedule"]["revision"], 1);
    assert!(matches!(window::state(&saved, at), State::Open(_)));
}
