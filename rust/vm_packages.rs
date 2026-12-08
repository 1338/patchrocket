mod runner;
mod store;
use store::{Backend, Lease, Write};

use postgres::{Client, GenericClient};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    connections,
    database::read::{Connection as ReadConnection, Error},
    linux_hosts, postgres_worker,
    read_api::Query,
    server::asset_id,
    worker,
};

pub(crate) const KIND: &str = "vm-package";
const ACTIVE: &[&str] = &[
    "plan_queued",
    "planning",
    "awaiting_approval",
    "apply_queued",
    "applying",
    "verify_queued",
    "verifying",
    "unverified",
];
const ENABLE: &str = "Enable approved package updates on the managed Linux host in Settings and collect its inventory.";
const CHANGED: &str = "The VM package connection changed. Review Settings and prepare a new plan.";
const UNAVAILABLE: &str = "This package update is no longer available for that action.";

#[derive(Default, Deserialize)]
pub(crate) struct Form {
    pub(crate) _token: String,
    action: String,
    #[serde(default)]
    job: String,
    #[serde(default)]
    package: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    reviewed: String,
}

impl Form {
    pub(crate) async fn multipart(
        mut form: axum::extract::Multipart,
    ) -> Result<Self, axum::extract::multipart::MultipartError> {
        let mut result = Self::default();
        while let Some(field) = form.next_field().await? {
            match field.name() {
                Some("_token") => result._token = field.text().await?,
                Some("action") => result.action = field.text().await?,
                Some("job") => result.job = field.text().await?,
                Some("package") => result.package = field.text().await?,
                Some("version") => result.version = field.text().await?,
                Some("reviewed") => result.reviewed = field.text().await?,
                _ => {}
            }
        }
        Ok(result)
    }
}

struct Connection {
    id: String,
    data: Value,
}

impl Connection {
    fn binding(&self) -> String {
        let port = self
            .data
            .get("port")
            .filter(|value| !value.is_null())
            .cloned()
            .unwrap_or(json!(""));
        let value = json!([self.id, self.data["target"], port, self.data["credential"]]);
        format!("{:x}", Sha256::digest(value.to_string()))
    }

    fn ready(&self, asset: &str) -> bool {
        self.data["target"]
            .as_str()
            .is_some_and(linux_hosts::valid_target)
            && self.data["credential"]
                .as_str()
                .is_some_and(crate::secrets::valid_reference)
            && self.data["last_discovery"]["asset_id"] == asset
            && self.data["last_discovery"]["status"] == "complete"
    }

    fn enabled(&self, asset: &str) -> bool {
        self.ready(asset) && self.data["package_updates"] == "1"
    }
}

fn asset(db: &mut impl GenericClient, id: &str) -> Result<Option<(String, Value)>, Error> {
    db.query_opt(
        "SELECT name,data FROM assets WHERE id=$1 AND kind='linux'",
        &[&id],
    )?
    .map(|row| Ok((row.try_get(0)?, serde_json::from_str(row.try_get(1)?)?)))
    .transpose()
}

fn connection(
    db: &mut impl GenericClient,
    id: &str,
    host: &Value,
    lock: bool,
) -> Result<Option<Connection>, Error> {
    let Some(target) = host_target(id, host) else {
        return Ok(None);
    };
    let sql = if lock {
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND data::jsonb->>'target'=$1 ORDER BY id LIMIT 2 FOR UPDATE"
    } else {
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND data::jsonb->>'target'=$1 ORDER BY id LIMIT 2"
    };
    let rows = db.query(sql, &[&target])?;
    let [row] = rows.as_slice() else {
        return Ok(None);
    };
    Ok(Some(Connection {
        id: row.try_get(0)?,
        data: serde_json::from_str(row.try_get(1)?)?,
    }))
}

fn host_target<'a>(id: &str, host: &'a Value) -> Option<&'a str> {
    let target = host["ssh_alias"].as_str()?;
    (supported(host) && format!("{:x}", Sha256::digest(format!("linux/ssh/{target}"))) == id)
        .then_some(target)
}

fn supported(host: &Value) -> bool {
    host["manager"] == "APT" && matches!(host["distribution"].as_str(), Some("debian" | "ubuntu"))
}

fn enabled(
    db: &mut impl GenericClient,
    id: &str,
    job: Option<&Value>,
    lock: bool,
) -> Result<Connection, Error> {
    let (_, host) = asset(db, id)?.ok_or(ENABLE)?;
    let connection = connection(db, id, &host, lock)?
        .filter(|value| value.enabled(id))
        .ok_or(ENABLE)?;
    if job.is_some_and(|job| job["connection"] != connection.binding()) {
        return Err(CHANGED.into());
    }
    Ok(connection)
}

fn key(asset: &str) -> String {
    format!("vm-package:{}", &asset[..48])
}

fn current(db: &mut impl GenericClient, key: &str, lock: bool) -> Result<Option<Value>, Error> {
    let sql = if lock {
        "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE"
    } else {
        "SELECT data FROM operator_settings WHERE id=$1"
    };
    db.query_opt(sql, &[&key])?
        .map(|row| Ok(serde_json::from_str(row.try_get(0)?)?))
        .transpose()
}

fn set_status(job: &mut Value, status: &str, now: i64) {
    job["status"] = json!(status);
    job["updated_at"] = json!(now);
}

pub(crate) fn mutate(db: &mut Client, id: &str, form: &Form, actor: &str) -> Result<(), Error> {
    mutate_with(Backend::Postgres(db), id, form, actor)
}

pub(crate) fn mutate_sqlite(
    db: &mut rusqlite::Connection,
    id: &str,
    form: &Form,
    actor: &str,
) -> Result<(), Error> {
    mutate_with(Backend::Sqlite(db), id, form, actor)
}

fn mutate_with(mut db: Backend<'_>, id: &str, form: &Form, actor: &str) -> Result<(), Error> {
    if !asset_id(id) {
        return Err("Linux host not found.".into());
    }
    let key = key(id);
    let mut tx = db.begin()?;
    if form.action == "plan" {
        // Serialize the first attempt as well as updates to existing attempts.
        tx.reserve(&key)?;
    }
    let mut job = tx.current(&key)?.ok_or(UNAVAILABLE)?;
    if job.get("asset").is_some_and(|value| value != id) {
        return Err(UNAVAILABLE.into());
    }
    let at = worker::now();
    let status = job["status"].as_str().unwrap_or_default();
    let (next, operation) = match form.action.as_str() {
        "plan" => {
            let package = form.package.trim();
            if !runner::valid_package(package) {
                return Err("Enter one APT package name, optionally with its architecture.".into());
            }
            if ACTIVE.contains(&status) {
                return Err(
                    "Resolve or cancel the current package update before preparing another.".into(),
                );
            }
            let connection = tx.enabled(id, None)?;
            job = json!({"id":connections::random_id()?,"asset":id,"package":package,
                "target":connection.data["target"],"connection":connection.binding(),"requested_by":actor});
            ("plan_queued", Some("plan"))
        }
        _ if job["id"] != form.job => return Err(UNAVAILABLE.into()),
        "approve" if status == "awaiting_approval" => {
            if at >= job["expires_at"].as_i64().unwrap_or_default() {
                return Err("The package plan expired. Cancel it and prepare a new plan.".into());
            }
            if job["plan"]["version"] != form.version || form.reviewed != "1" {
                return Err("Confirm the exact target version and review the maintenance window and recovery plan.".into());
            }
            tx.enabled(id, Some(&job))?;
            job["approved_at"] = json!(at);
            job["approved_by"] = json!(actor);
            ("apply_queued", Some("apply"))
        }
        "verify" if status == "unverified" => {
            tx.enabled(id, Some(&job))?;
            ("verify_queued", Some("verify"))
        }
        "cancel"
            if matches!(
                status,
                "plan_queued" | "awaiting_approval" | "apply_queued" | "unverified"
            ) =>
        {
            (
                if status == "unverified" {
                    "closed_unverified"
                } else {
                    "cancelled"
                },
                None,
            )
        }
        "scan" if status == "verified" => {
            let connection = tx
                .connection(id)?
                .filter(|value| value.ready(id))
                .ok_or(ENABLE)?;
            if inventory_busy(&connection.data) {
                return Err("Wait for the current host inventory job to finish.".into());
            }
            tx.enqueue_scan(connection, &job, at)?;
            tx.commit()?;
            return Ok(());
        }
        _ => return Err(UNAVAILABLE.into()),
    };
    set_status(&mut job, next, at);
    tx.persist(&key, &job, actor)?;
    if let Some(operation) = operation {
        tx.enqueue(
            &json!({"asset":id,"attempt":job["id"],"operation":operation}),
            at,
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn inventory_busy(data: &Value) -> bool {
    matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|at| worker::now().saturating_sub(at) < 3600)
}

pub(crate) fn process(db: &mut Client, row: &postgres_worker::Job) -> Result<&'static str, Error> {
    process_with(Backend::Postgres(db), Lease::Postgres(row))
}

pub(crate) fn process_sqlite(
    db: &mut rusqlite::Connection,
    row: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    process_with(Backend::Sqlite(db), Lease::Sqlite(row))
}

fn process_with(mut db: Backend<'_>, row: Lease<'_>) -> Result<&'static str, Error> {
    let payload = row.payload();
    let asset = payload["asset"].as_str().filter(|id| asset_id(id));
    let attempt = payload["attempt"].as_str();
    let operation = payload["operation"].as_str().unwrap_or_default();
    let states = match operation {
        "plan" => Some(("plan_queued", "planning")),
        "apply" => Some(("apply_queued", "applying")),
        "verify" => Some(("verify_queued", "verifying")),
        _ => None,
    };
    let mut tx = db.begin()?;
    let at = worker::now();
    let (Some(asset), Some(attempt), Some((queued, running))) = (asset, attempt, states) else {
        let reason = "The package update job is invalid.";
        let finished = row.finish(&mut tx, at, Some(reason))?;
        tx.commit()?;
        return Ok(if finished { "failed" } else { "lease_lost" });
    };
    let key = key(asset);
    let Some(mut job) = tx
        .current(&key)?
        .filter(|job| job["id"] == attempt && job["asset"] == asset)
    else {
        let finished = row.finish(&mut tx, at, None)?;
        tx.commit()?;
        return Ok(if finished { "superseded" } else { "lease_lost" });
    };
    if job["status"] == running {
        // A reclaimed lease must never repeat an apply that may already have reached the host.
        let status = if operation == "plan" {
            "failed"
        } else {
            "unverified"
        };
        let reason = "The worker was interrupted before recording a result.";
        return finish(tx, &row, &key, &mut job, status, Some(reason));
    }
    if job["status"] != queued {
        let finished = row.finish(&mut tx, at, None)?;
        tx.commit()?;
        return Ok(if finished { "superseded" } else { "lease_lost" });
    }
    if !row.renew(&mut tx, at)? {
        return Ok("lease_lost");
    }
    set_status(&mut job, running, at);
    tx.persist(&key, &job, "worker")?;
    tx.commit()?;

    let (next, error) = perform(&mut db, &mut job, asset, operation);
    let mut tx = db.begin()?;
    if !tx
        .current(&key)?
        .is_some_and(|current| current["id"] == attempt && current["status"] == running)
    {
        let finished = row.finish(&mut tx, worker::now(), None)?;
        tx.commit()?;
        return Ok(if finished { "superseded" } else { "lease_lost" });
    }
    finish(tx, &row, &key, &mut job, next, error)
}

fn perform(
    db: &mut Backend<'_>,
    job: &mut Value,
    asset: &str,
    operation: &str,
) -> (&'static str, Option<&'static str>) {
    let connection = match db.enabled(asset, Some(job)) {
        Ok(value) => value,
        Err(_) => {
            return (
                if operation == "verify" {
                    "unverified"
                } else {
                    "failed"
                },
                Some(CHANGED),
            );
        }
    };
    if operation == "plan" {
        return match db.run(&connection.data, job, "plan") {
            Ok(plan) => {
                job["plan"] = plan;
                job["expires_at"] = json!(worker::now() + 3600);
                ("awaiting_approval", None)
            }
            Err(reason) => ("failed", Some(reason)),
        };
    }
    if operation == "apply" {
        if worker::now() >= job["expires_at"].as_i64().unwrap_or_default() {
            return (
                "failed",
                Some("The approval expired before the worker started. Prepare a new plan."),
            );
        }
        job["observed"] = Value::Null;
        if let Err(reason) = db.run(&connection.data, job, "apply") {
            return ("unverified", Some(reason));
        }
    }
    let connection = match db.enabled(asset, Some(job)) {
        Ok(value) => value,
        Err(_) => return ("unverified", Some(CHANGED)),
    };
    let mut observed = match db.run(&connection.data, job, "observe") {
        Ok(value) => value,
        Err(reason) => return ("unverified", Some(reason)),
    };
    let verified = ["machine", "name", "architecture", "version"]
        .iter()
        .all(|field| observed[field] == job["plan"][field]);
    observed["at"] = json!(worker::now() * 1000);
    job["observed"] = observed;
    if verified {
        ("verified", None)
    } else {
        (
            "unverified",
            Some("The VM reported a different installed package version or identity."),
        )
    }
}

fn finish(
    mut tx: Write<'_>,
    row: &Lease<'_>,
    key: &str,
    job: &mut Value,
    status: &'static str,
    error: Option<&str>,
) -> Result<&'static str, Error> {
    let at = worker::now();
    if !row.finish(&mut tx, at, error)? {
        return Ok("lease_lost");
    }
    set_status(job, status, at);
    let result = error.unwrap_or(if status == "verified" {
        "A fresh SSH check confirmed the approved package version."
    } else {
        ""
    });
    job["result"] = json!(result);
    tx.persist(key, job, "worker")?;
    tx.commit()?;
    Ok(status)
}

fn job_view(job: &Value) -> Value {
    let mut view = json!({});
    for field in [
        "id",
        "status",
        "package",
        "target",
        "updated_at",
        "expires_at",
        "result",
    ] {
        view[field] = job[field].clone();
    }
    if !job["plan"].is_null() {
        view["plan"] = json!({"name":job["plan"]["name"],"architecture":job["plan"]["architecture"],
            "previous":job["plan"]["previous"],"version":job["plan"]["version"]});
    }
    if !job["observed"].is_null() {
        view["observed"] = json!({"version":job["observed"]["version"],"at":job["observed"]["at"]});
    }
    view
}

fn read_asset(db: &ReadConnection<'_>, id: &str) -> Result<Option<(String, Value)>, Error> {
    db.one(
        "SELECT name,data FROM assets WHERE id=? AND kind='linux'",
        &[&id],
        |row| {
            Ok((
                row.get(0)?,
                serde_json::from_str(&row.get::<_, String>(1)?)?,
            ))
        },
    )
}

fn read_connection(
    db: &ReadConnection<'_>,
    id: &str,
    host: &Value,
) -> Result<Option<Connection>, Error> {
    let Some(target) = host_target(id, host) else {
        return Ok(None);
    };
    let field = db.json_text("data", &["target"]);
    let mut rows = db.query(&format!(
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND {field}=? ORDER BY id LIMIT 2"
    ), &[&target], |row| Ok(Connection { id: row.get(0)?, data: serde_json::from_str(&row.get::<_, String>(1)?)? }))?;
    Ok(if rows.len() == 1 { rows.pop() } else { None })
}

pub(crate) fn panel(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
) -> Result<Option<Value>, Error> {
    if !asset_id(id) {
        return Ok(None);
    }
    let Some((_, host)) = read_asset(db, id)? else {
        return Ok(None);
    };
    let job = db
        .one(
            "SELECT data FROM operator_settings WHERE id=?",
            &[&key(id)],
            |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
        )?
        .filter(|value| value["asset"] == id);
    if job.is_none() && (!supported(&host) || host["ssh_alias"].as_str().is_none_or(str::is_empty))
    {
        return Ok(None);
    }
    let connection = read_connection(db, id, &host)?;
    let ready = connection
        .as_ref()
        .is_some_and(|connection| connection.ready(id));
    let enabled = connection
        .as_ref()
        .is_some_and(|connection| connection.enabled(id));
    let mut followup = Value::Null;
    if let (Some(connection), Some(job)) = (&connection, &job)
        && ready
        && job["status"] == "verified"
    {
        let record = &connection.data["package_scan"];
        let matched = record["attempt"] == job["id"];
        let status = if matched
            && matches!(record["status"].as_str(), Some("queued" | "running"))
            && (!inventory_busy(&connection.data) || record["token"] != connection.data["token"])
        {
            json!("overdue")
        } else if matched {
            record["status"].clone()
        } else {
            Value::Null
        };
        followup = json!({"status":status,"busy":inventory_busy(&connection.data),
            "finished_at":if matched { &record["finished_at"] } else { &Value::Null },
            "failure_reason":if matched { &record["failure_reason"] } else { &Value::Null },
            "findings_url":format!("/findings?asset={id}")});
    }
    let finding = query
        .get("finding")
        .map(String::as_str)
        .filter(|value| asset_id(value));
    let package = if let Some(finding) = finding {
        finding_package(db, id, finding, &host)?
    } else {
        None
    };
    let suffix = finding.map_or_else(String::new, |finding| format!("?finding={finding}"));
    let settings = connection.map_or_else(
        || "/settings/linux-hosts".into(),
        |connection| {
            format!(
                "/settings/linux-hosts?{}",
                serde_urlencoded::to_string([("edit", connection.id)])
                    .expect("serializable Settings link")
            )
        },
    );
    Ok(Some(
        json!({"job":job.as_ref().map(job_view),"ready":ready,"enabled":enabled,
        "package":package,"settings":settings,"action":format!("/assets/{id}/package-update{suffix}"),
        "status_url":format!("/api/assets/{id}/package-update{suffix}"),
        "history_url":format!("/assets/{id}/package-updates#package-update-attempts"),
        "queue_url":format!("/app/queue?vm_asset={id}#vm-package-jobs"),
        "followup_scan":followup}),
    ))
}

fn finding_package(
    db: &ReadConnection<'_>,
    asset: &str,
    finding: &str,
    host: &Value,
) -> Result<Option<String>, Error> {
    let raw: Option<String> = db.one(
        "SELECT data FROM findings WHERE id=? AND asset_id=? AND active=1",
        &[&finding, &asset],
        |row| row.get(0),
    )?;
    let data: Value = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null);
    Ok(data["package"]
        .as_str()
        .filter(|package| {
            runner::valid_package(package)
                && data["fixed"]
                    .as_str()
                    .is_some_and(|value| !value.is_empty())
                && data["type"] == host["distribution"]
        })
        .map(str::to_owned))
}

pub(crate) fn finding_url(db: &ReadConnection<'_>, finding: &str) -> Result<Option<String>, Error> {
    if !asset_id(finding) {
        return Ok(None);
    }
    let Some(id): Option<String> = db.one(
        "SELECT asset_id FROM findings WHERE id=? AND active=1",
        &[&finding],
        |row| row.get(0),
    )?
    else {
        return Ok(None);
    };
    let Some((_, host)) = read_asset(db, &id)?.filter(|(_, host)| {
        supported(host)
            && host["ssh_alias"]
                .as_str()
                .is_some_and(|alias| !alias.is_empty())
    }) else {
        return Ok(None);
    };
    let valid = asset_id(&id) && finding_package(db, &id, finding, &host)?.is_some();
    Ok(valid.then(|| format!("/assets/{id}?finding={finding}#package-updates")))
}

pub(crate) fn history(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
) -> Result<Option<Value>, Error> {
    const PAGE_SIZE: i64 = 50;
    if !asset_id(id) {
        return Ok(None);
    }
    let Some((name, _)) = read_asset(db, id)? else {
        return Ok(None);
    };
    let page = |field: &str| {
        query
            .get(field)
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(1)
            .clamp(1, 100000)
    };
    let list_url = format!("/assets/{id}/package-updates");
    let asset_url = format!("/assets/{id}#package-updates");
    if let Some(attempt) = query.get("attempt") {
        if attempt.len() != 32
            || !attempt
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Ok(None);
        }
        let field = db.json_text("data", &["asset"]);
        let Some((latest, job)) = db.one(
            &format!("SELECT id,data FROM audit WHERE change_id=? AND substr(kind,1,11)='vm_package.' AND {field}=? ORDER BY id DESC LIMIT 1"),
            &[&attempt,&id], |row| Ok((row.get::<_, String>(0)?, serde_json::from_str::<Value>(&row.get::<_, String>(1)?)?)),
        )? else { return Ok(None) };
        let page = page("event_page");
        let offset = (page - 1) * PAGE_SIZE;
        let mut events = db.query(
            &format!("SELECT id,created_at,data FROM audit WHERE change_id=? AND substr(kind,1,11)='vm_package.' AND {field}=? AND id<=?
             ORDER BY id LIMIT 51 OFFSET ?"),
            &[&attempt,&id,&latest,&offset],
            |row| {
                let entry: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
                let observed = job_view(&entry)["observed"].clone();
                Ok(json!({"id":row.get::<_,String>(0)?,"created_at":row.get::<_,String>(1)?,
                    "status":entry["status"],"actor":entry["actor"],"result":entry["result"],"observed":observed}))
            },
        )?;
        let next = events.len() > PAGE_SIZE as usize;
        events.truncate(PAGE_SIZE as usize);
        return Ok(Some(
            json!({"title":"VM package update evidence","asset":name,"asset_url":asset_url,
            "history_url":format!("{list_url}#package-attempt-{attempt}"),"evidence":{"job":job_view(&job),"events":events,"page":page,"next":next}}),
        ));
    }
    let page = page("page");
    let offset = (page - 1) * PAGE_SIZE;
    let field = db.json_text("data", &["asset"]);
    let latest_field = db.json_text("candidate.data", &["asset"]);
    let mut rows = db.query(
        &format!("SELECT started.change_id,started.created_at,latest.created_at,latest.data FROM
        (SELECT id,change_id,created_at FROM audit WHERE kind='vm_package.plan_queued' AND {field}=?
            ORDER BY id DESC LIMIT 51 OFFSET ?) started
        JOIN audit latest ON latest.id=(
            SELECT candidate.id FROM audit candidate WHERE candidate.change_id=started.change_id
              AND substr(candidate.kind,1,11)='vm_package.' AND {latest_field}=?
            ORDER BY candidate.id DESC LIMIT 1)
        ORDER BY started.id DESC"), &[&id,&offset,&id],
        |row| {
            let attempt: String = row.get(0)?;
            let job: Value = serde_json::from_str(&row.get::<_, String>(3)?)?;
            let params = serde_urlencoded::to_string([("attempt",attempt)]).expect("serializable attempt");
            Ok(json!({"job":job_view(&job),"started_at":row.get::<_,String>(1)?,"updated_at":row.get::<_,String>(2)?,
                "url":format!("{list_url}?{params}#recorded-package-update")}))
        },
    )?;
    let next = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    Ok(Some(
        json!({"title":"VM package update history","asset":name,"asset_url":asset_url,
         "history":{"rows":rows,"page":page,"next":next}}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{database::read::Connection as Read, queue};

    #[test]
    fn reclaimed_apply_records_unverified_without_repeating_the_operation() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let asset = "a".repeat(64);
        let attempt = "b".repeat(32);
        let id = key(&asset);
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
            rusqlite::params![
                id,
                json!({"asset":asset,"id":attempt,"status":"applying"}).to_string()
            ],
        )
        .unwrap();
        let at = worker::now();
        queue::enqueue(
            &db,
            "jobs",
            KIND,
            &json!({"asset":asset,"attempt":attempt,"operation":"apply"}),
            at - 5,
        )
        .unwrap();
        assert!(queue::claim(&mut db, "jobs", at - 5, 1).unwrap().is_some());
        let reclaimed = queue::claim(&mut db, "jobs", at, 60).unwrap().unwrap();
        assert_eq!(process_sqlite(&mut db, &reclaimed).unwrap(), "unverified");
        let event: String = Read::Sqlite(&db)
            .one(
                "SELECT kind FROM audit WHERE change_id=?",
                &[&attempt],
                |row| row.get(0),
            )
            .unwrap()
            .unwrap();
        assert_eq!(event, "vm_package.unverified");
        assert!(queue::claim(&mut db, "jobs", at, 60).unwrap().is_none());
    }
}
