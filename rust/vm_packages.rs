use crate::maintenance_window::{self as schedule, State as WindowState};
mod runner;
pub(crate) use runner::{valid_package as valid_apt_package, valid_version as valid_apt_version};
mod store;
use store::{Backend, Lease, Write};

use postgres::{Client, GenericClient};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    connections,
    database::read::{Connection as ReadConnection, Error},
    linux_hosts, postgres_worker, queue,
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
    fn transport(&self) -> String {
        queue::repository_queue(self.data["inventory_worker"].as_str())
    }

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

    fn connected(&self, asset: &str) -> bool {
        connection_matches(&self.data, asset)
    }

    fn ready(&self, asset: &str) -> bool {
        connection_ready(&self.data, asset)
    }

    fn enabled(&self, asset: &str) -> bool {
        self.ready(asset) && self.data["package_updates"] == "1"
    }
}

fn connection_matches(data: &Value, asset: &str) -> bool {
    data["target"]
        .as_str()
        .is_some_and(linux_hosts::valid_target)
        && data["credential"]
            .as_str()
            .is_some_and(crate::secrets::valid_reference)
        && data["last_discovery"]["asset_id"] == asset
}

fn connection_ready(data: &Value, asset: &str) -> bool {
    connection_matches(data, asset) && data["last_discovery"]["status"] == "complete"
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
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND data::jsonb->>'target'=$1 AND data::jsonb#>>'{last_discovery,asset_id}'=$2 ORDER BY id LIMIT 2 FOR UPDATE"
    } else {
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND data::jsonb->>'target'=$1 AND data::jsonb#>>'{last_discovery,asset_id}'=$2 ORDER BY id LIMIT 2"
    };
    let rows = db.query(sql, &[&target, &id])?;
    let [row] = rows.as_slice() else {
        return Ok(None);
    };
    Ok(Some(Connection {
        id: row.try_get(0)?,
        data: serde_json::from_str(row.try_get(1)?)?,
    }))
}

fn host_target<'a>(id: &str, host: &'a Value) -> Option<&'a str> {
    supported(host)
        .then(|| linux_hosts::observed_ssh_target(id, host))
        .flatten()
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
    let mut tx = db.begin()?;
    mutate_transaction(&mut tx, id, form, actor, None)?;
    tx.commit()
}

pub(crate) fn batch_plan_sqlite(
    db: &mut rusqlite::Connection,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<String, Error> {
    batch_plan(Backend::Sqlite(db), form, actor)
}

pub(crate) fn batch_plan_postgres(
    db: &mut Client,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<String, Error> {
    batch_plan(Backend::Postgres(db), form, actor)
}

fn batch_plan(mut db: Backend<'_>, form: &linux_hosts::Form, actor: &str) -> Result<String, Error> {
    let package = form.package.trim();
    if !runner::valid_package(package) {
        return Err("Enter one APT package name, optionally with its architecture.".into());
    }
    let limit = if form.batch_parallel.is_empty() {
        1
    } else {
        form.batch_parallel
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=linux_hosts::MAX_HEALTH_REFRESH).contains(limit))
            .ok_or("Enter a concurrent install limit between 1 and 25.")?
    };
    let mut tx = db.begin()?;
    let window = tx.maintenance_schedule(form)?;
    let targets = tx.batch_plan_assets(form)?;
    let batch = connections::random_id()?;
    let request = Form {
        action: "plan".into(),
        package: package.into(),
        ..Form::default()
    };
    let context = BatchPlan {
        id: &batch,
        canary: targets.canary.as_ref(),
        waves: &targets.waves,
        window,
        source_batch: None,
        limit,
    };
    for asset in &targets.assets {
        mutate_transaction(&mut tx, asset, &request, actor, Some(&context))?;
    }
    tx.audit_batch_plan(&context, package, &targets.assets, actor, worker::now())?;
    tx.commit()?;
    Ok(batch)
}

struct BatchPlan<'a> {
    id: &'a str,
    canary: Option<&'a Value>,
    waves: &'a std::collections::BTreeMap<String, Value>,
    window: Option<BatchWindow>,
    source_batch: Option<&'a str>,
    limit: usize,
}

type BatchWindow = crate::maintenance_window::Window;

#[cfg(test)]
fn batch_window(form: &linux_hosts::Form, now: i64) -> Result<Option<BatchWindow>, Error> {
    schedule::parse(
        &form.window_start,
        &form.window_end,
        &form.window_repeats,
        now,
    )
}

fn window_hold(job: &Value, now: i64) -> Option<&'static str> {
    match schedule::state(&job["batch_window"], now) {
        WindowState::Waiting(_) => Some("Wait for this batch’s UTC maintenance window to open."),
        WindowState::Closed => {
            Some("The batch maintenance window closed. Prepare a new batch to continue.")
        }
        WindowState::Invalid => Some("The batch maintenance window is unavailable."),
        _ => None,
    }
}

fn plan_expiration(job: &Value, now: i64) -> i64 {
    match schedule::state(&job["batch_window"], now) {
        WindowState::Open(window) | WindowState::Waiting(window) => window
            .starts_at
            .max(now)
            .saturating_add(3600)
            .min(window.ends_at),
        WindowState::Unscheduled => now.saturating_add(3600),
        WindowState::Closed | WindowState::Invalid => now,
    }
}

fn recurring_window_available(job: &Value, now: i64) -> bool {
    job["batch_window"]["repeat_weeks"]
        .as_i64()
        .is_some_and(|repeats| repeats > 0)
        && schedule::state(&job["batch_window"], now)
            .occurrence()
            .is_some()
}

fn can_refresh_scheduled_plan(job: &Value, now: i64) -> bool {
    job["status"] == "awaiting_approval"
        && job["expires_at"]
            .as_i64()
            .is_some_and(|expires| now >= expires)
        && recurring_window_available(job, now)
}

fn expired_approval(job: &mut Value, now: i64) -> (&'static str, Option<&'static str>) {
    job["approved_at"] = Value::Null;
    job["approved_by"] = Value::Null;
    if recurring_window_available(job, now) {
        (
            "awaiting_approval",
            Some(
                "The approval expired before installation. Refresh the package plan and approve the new result.",
            ),
        )
    } else {
        (
            "failed",
            Some("The approval expired before the worker started. Prepare a new plan."),
        )
    }
}

pub(crate) fn batch_action_sqlite(
    db: &mut rusqlite::Connection,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<String, Error> {
    match form.action.as_str() {
        linux_hosts::BATCH_PLAN => batch_plan_sqlite(db, form, actor),
        linux_hosts::BATCH_ROLLBACK => batch_rollback(Backend::Sqlite(db), form, actor),
        _ => control_batch(Backend::Sqlite(db), form, actor),
    }
}

pub(crate) fn batch_action_postgres(
    db: &mut Client,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<String, Error> {
    match form.action.as_str() {
        linux_hosts::BATCH_PLAN => batch_plan_postgres(db, form, actor),
        linux_hosts::BATCH_ROLLBACK => batch_rollback(Backend::Postgres(db), form, actor),
        _ => control_batch(Backend::Postgres(db), form, actor),
    }
}

fn batch_rollback(
    mut db: Backend<'_>,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<String, Error> {
    let source = form.batch_id.as_str();
    let selected = linux_hosts::selected_hosts(form)?;
    let mut tx = db.begin()?;
    let report = tx
        .batch_report(source)?
        .ok_or("Choose a recorded package batch.")?;
    if !report["source_batch"].is_null() {
        return Err("Choose the original update batch to prepare a rollback.".into());
    }
    let hosts = report["hosts"]
        .as_array()
        .ok_or("Batch hosts are unavailable.")?;
    let mut targets = hosts
        .iter()
        .filter_map(|host| {
            let asset = host["id"].as_str()?;
            let attempt = host["rollback_attempt"].as_str()?;
            selected.contains(asset).then_some((asset, attempt))
        })
        .collect::<Vec<_>>();
    targets.sort_unstable();
    if targets.len() != selected.len() {
        return Err(
            "A selected host can no longer roll back this batch. Refresh the selection.".into(),
        );
    }
    let batch = connections::random_id()?;
    let waves = std::collections::BTreeMap::new();
    let context = BatchPlan {
        id: &batch,
        canary: None,
        waves: &waves,
        window: None,
        source_batch: Some(source),
        limit: 1,
    };
    let mut assets = Vec::with_capacity(targets.len());
    for (asset, attempt) in targets {
        let request = Form {
            action: "rollback".into(),
            job: attempt.into(),
            ..Form::default()
        };
        mutate_transaction(&mut tx, asset, &request, actor, Some(&context))?;
        assets.push(asset.to_owned());
    }
    tx.set_batch_pause(source, true, actor)?;
    if tx.batch_in_flight(source)? != 0 {
        return Err("Pause the original batch and wait for queued and running installs to finish before preparing rollback.".into());
    }
    tx.audit_batch_plan(
        &context,
        report["package"].as_str().unwrap_or_default(),
        &assets,
        actor,
        worker::now(),
    )?;
    tx.commit()?;
    Ok(batch)
}

fn batch_key(batch: &str) -> String {
    format!("vm-package-batch:{batch}")
}

fn valid_batch_id(batch: &str) -> bool {
    batch.len() == 32
        && batch
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn control_batch(
    mut db: Backend<'_>,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<String, Error> {
    let batch = form.batch_id.as_str();
    if !valid_batch_id(batch) {
        return Err("Choose a recorded package batch.".into());
    }
    let paused = match form.batch_state.as_str() {
        "paused" => true,
        "active" => false,
        _ => return Err("Choose whether to pause or resume this package batch.".into()),
    };
    let mut tx = db.begin()?;
    tx.set_batch_pause(batch, paused, actor)?;
    tx.commit()?;
    Ok(batch.to_owned())
}

fn read_batch_pause(db: &ReadConnection<'_>, batch: &str) -> Result<bool, Error> {
    let paused = db.one(
        "SELECT data FROM operator_settings WHERE id=?",
        &[&batch_key(batch)],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    Ok(paused.is_some_and(|state| state["paused"] == true))
}

const BATCH_PAUSED: &str = "This package batch is paused. Resume it before approving updates.";

fn read_batch_hold(db: &ReadConnection<'_>, job: &Value) -> Result<Option<&'static str>, Error> {
    let Some(batch) = job["batch"].as_str().filter(|batch| valid_batch_id(batch)) else {
        return Ok(None);
    };
    if read_batch_pause(db, batch)? {
        return Ok(Some(BATCH_PAUSED));
    }
    if let Some(reason) = window_hold(job, worker::now()) {
        return Ok(Some(reason));
    }
    if let Some(wave) = job["batch_wave"].as_u64().filter(|wave| *wave > 1) {
        return read_wave_hold(db, batch, wave);
    }
    Ok(None)
}

fn read_wave_hold(
    db: &ReadConnection<'_>,
    batch: &str,
    wave: u64,
) -> Result<Option<&'static str>, Error> {
    let Some(metadata) = db.one(
        "SELECT data FROM operational_audit WHERE id=? AND kind=?",
        &[&batch, &linux_hosts::BATCH_PLAN],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?
    else {
        return Ok(Some("The recorded batch waves are unavailable."));
    };
    let Some(waves) = metadata["waves"].as_object() else {
        return Ok(Some("The recorded batch waves are unavailable."));
    };
    for (asset, policy) in waves {
        let Some(order) = policy["order"].as_u64() else {
            return Ok(Some("The recorded batch waves are unavailable."));
        };
        if order >= wave {
            continue;
        }
        let healthy = wave_host_passed(db, asset, batch, policy)?;
        if !healthy {
            return Ok(Some(
                "Wait for the earlier waves to verify their updates and pass host health checks.",
            ));
        }
    }
    Ok(None)
}

fn wave_host_passed(
    db: &ReadConnection<'_>,
    asset: &str,
    batch: &str,
    policy: &Value,
) -> Result<bool, Error> {
    if !asset_id(asset) {
        return Ok(false);
    }
    let current = db.one(
        "SELECT data FROM operator_settings WHERE id=?",
        &[&key(asset)],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    let Some(job) = current.filter(|job| {
        job["asset"] == asset
            && job["batch"] == batch
            && job["status"] == "verified"
            && job["batch_wave"] == policy["order"]
    }) else {
        return Ok(false);
    };
    let Some((_, host)) = read_asset(db, asset)? else {
        return Ok(false);
    };
    let Some(conn) = read_connection(db, asset, &host)? else {
        return Ok(false);
    };
    Ok(conn.enabled(asset)
        && job["connection"] == conn.binding()
        && ["service_unit", "health_url"]
            .iter()
            .all(|field| conn.data[field] == policy[field])
        && health_hold(asset, &conn.data, &job).is_none())
}

const BATCH_FULL: &str = "This batch has reached its concurrent install limit. Wait for a running or queued install to finish.";

fn read_batch_in_flight(db: &ReadConnection<'_>, batch: &str) -> Result<i64, Error> {
    let membership = db.json_text("data", &["batch"]);
    let status = db.json_text("data", &["status"]);
    Ok(db.one(
        &format!("SELECT COUNT(*) FROM operator_settings WHERE substr(id,1,11)='vm-package:' AND {membership}=? AND {status} IN ('apply_queued','applying')"),
        &[&batch], |row| row.get::<_,i64>(0),
    )?.unwrap_or_default())
}

fn read_batch_approval_hold(
    db: &ReadConnection<'_>,
    job: &Value,
) -> Result<Option<&'static str>, Error> {
    if let Some(reason) = read_batch_hold(db, job)? {
        return Ok(Some(reason));
    }
    let Some((batch, limit)) = job["batch"]
        .as_str()
        .filter(|batch| valid_batch_id(batch))
        .zip(job["batch_parallel"].as_i64().filter(|limit| *limit > 0))
    else {
        return Ok(None);
    };
    Ok((read_batch_in_flight(db, batch)? >= limit).then_some(BATCH_FULL))
}

fn mutate_transaction(
    tx: &mut Write<'_>,
    id: &str,
    form: &Form,
    actor: &str,
    batch: Option<&BatchPlan<'_>>,
) -> Result<(), Error> {
    if !asset_id(id) {
        return Err("Linux host not found.".into());
    }
    let key = key(id);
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
    let (next, execution) = match form.action.as_str() {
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
            let previous = if job["status"] == "verified" {
                job
            } else if health_checks_configured(&connection.data) {
                tx.last_verified(id)?
            } else {
                Value::Null
            };
            if let Some(reason) = health_hold(id, &connection.data, &previous) {
                return Err(reason.into());
            }
            let health_evidence = health_clearance(&connection.data, &previous);
            let prerequisite = health_evidence.as_ref().map(|_| json!({
                "status":"verified", "observed":previous["observed"],
                "service_unit":connection.data["service_unit"], "health_url":connection.data["health_url"],
            }));
            let batch_host_name = batch.map(|_| tx.host_name(&connection.id)).transpose()?;
            job = json!({"id":connections::random_id()?,"asset":id,"package":package,
                "target":connection.data["target"],"connection":connection.binding(),"requested_by":actor,
                "health_clearance":health_evidence,"health_prerequisite":prerequisite,
                "batch":batch.map(|batch| batch.id),"batch_canary":batch.and_then(|batch| batch.canary),
                "batch_host_name":batch_host_name,"batch_parallel":batch.map(|batch| batch.limit),
                "batch_wave":batch.and_then(|batch| batch.waves.get(id)).and_then(|wave| wave["order"].as_u64()),
                "batch_window":batch.and_then(|batch| batch.window.as_ref())});
            ("plan_queued", Some(("plan", connection)))
        }
        "rollback" if job["id"] == form.job && can_prepare_rollback(&job) => {
            let origin = if status == "verified" {
                job
            } else {
                let origin = tx.last_verified(id)?;
                if origin["id"] != job["rollback_of"] {
                    return Err(
                        "The verified update for this rollback is no longer current.".into(),
                    );
                }
                origin
            };
            let connection = tx.enabled(id, Some(&origin))?;
            let source = &origin["plan"];
            if source["machine"] != origin["observed"]["machine"]
                || source["version"] != origin["observed"]["version"]
                || source["previous"].is_null()
            {
                return Err(
                    "The previous installed version has no matching verification evidence.".into(),
                );
            }
            let batch_host_name = batch.map(|_| tx.host_name(&connection.id)).transpose()?;
            job = json!({
                "id":connections::random_id()?,"asset":id,"package":origin["package"],
                "batch":batch.map(|batch| batch.id),"batch_parallel":batch.map(|batch| batch.limit),
                "batch_host_name":batch_host_name,
                "target":connection.data["target"],"connection":connection.binding(),"requested_by":actor,
                "rollback_of":origin["id"], "rollback_target":{
                    "machine":source["machine"],"name":source["name"],"architecture":source["architecture"],
                    "previous":source["version"],"version":source["previous"],
                },
            });
            ("plan_queued", Some(("plan", connection)))
        }
        _ if job["id"] != form.job => return Err(UNAVAILABLE.into()),
        "refresh_plan" if can_refresh_scheduled_plan(&job, at) => {
            let connection = tx.enabled(id, Some(&job))?;
            for field in [
                "plan",
                "expires_at",
                "approved_at",
                "approved_by",
                "approval_canary",
                "execution_canary",
                "dispatch_window",
            ] {
                job[field] = Value::Null;
            }
            job["result"] = json!("");
            ("plan_queued", Some(("plan", connection)))
        }
        "approve" if status == "awaiting_approval" => {
            if let Some(reason) = window_hold(&job, at) {
                return Err(reason.into());
            }
            if at >= job["expires_at"].as_i64().unwrap_or_default() {
                return Err("The package plan expired. Cancel it and prepare a new plan.".into());
            }
            if job["plan"]["version"] != form.version || form.reviewed != "1" {
                return Err("Confirm the exact target version and review the maintenance window and recovery plan.".into());
            }
            let connection = tx.enabled(id, Some(&job))?;
            if let Some(reason) = tx.batch_approval_hold(&job)? {
                return Err(reason.into());
            }
            let canary = tx.canary_gate(id, &job)?;
            if let Some(reason) = planned_health_hold(id, &connection.data, &job).or(canary.hold())
            {
                return Err(reason.into());
            }
            job["approval_canary"] = canary.evidence();
            job["execution_canary"] = Value::Null;
            job["result"] = json!("");
            job["approved_at"] = json!(at);
            job["approved_by"] = json!(actor);
            ("apply_queued", Some(("apply", connection)))
        }
        "verify" if status == "unverified" => {
            let connection = tx.enabled(id, Some(&job))?;
            ("verify_queued", Some(("verify", connection)))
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
        "scan" | "inventory"
            if status == "verified"
                || (form.action == "inventory"
                    && matches!(
                        status,
                        "awaiting_approval" | "cancelled" | "failed" | "closed_unverified"
                    )) =>
        {
            let connection = tx
                .connection(id)?
                .filter(|value| {
                    if form.action == "inventory" {
                        value.connected(id)
                    } else {
                        value.ready(id)
                    }
                })
                .ok_or(ENABLE)?;
            if inventory_busy(&connection.data) {
                return Err("Wait for the current host inventory job to finish.".into());
            }
            if form.action == "inventory" {
                tx.enqueue_inventory(connection, at)?;
            } else {
                tx.enqueue_scan(connection, &job, at)?;
            }
            return Ok(());
        }
        _ => return Err(UNAVAILABLE.into()),
    };
    set_status(&mut job, next, at);
    if let Some((operation, connection)) = execution {
        job["worker_installation"] = connection.data["inventory_worker"].clone();
        tx.enqueue(
            &connection.transport(),
            &json!({"asset":id,"attempt":job["id"],"operation":operation,"connection_id":connection.id}),
            at,
        )?;
    }
    tx.persist(&key, &job, actor)?;
    Ok(())
}

fn can_prepare_rollback(job: &Value) -> bool {
    match job["status"].as_str() {
        Some("verified") => job["rollback_of"].is_null() && job["plan"]["previous"].is_string(),
        Some("failed" | "cancelled") => job["rollback_of"].is_string(),
        _ => false,
    }
}

fn health_checks_configured(connection: &Value) -> bool {
    connection["service_unit"].is_string() || connection["health_url"].is_string()
}

fn planned_health_hold(asset: &str, connection: &Value, job: &Value) -> Option<&'static str> {
    let prerequisite = &job["health_prerequisite"];
    if prerequisite.is_null() {
        return None;
    }
    if prerequisite["service_unit"] != connection["service_unit"]
        || prerequisite["health_url"] != connection["health_url"]
    {
        return Some("Health check settings changed. Cancel this update and prepare a new plan.");
    }
    health_hold(asset, connection, prerequisite)
}

fn health_hold(asset: &str, connection: &Value, job: &Value) -> Option<&'static str> {
    let service = connection["service_unit"].as_str();
    let health = connection["health_url"].as_str();
    if job["status"] != "verified" || (service.is_none() && health.is_none()) {
        return None;
    }
    let discovery = &connection["boot_observation"];
    let recorded = job["observed"]["at"]
        .as_i64()
        .zip(discovery["started_at"].as_i64());
    if connection["last_discovery"]["status"] != "complete"
        || (connection["operation"] == "discover" && inventory_busy(connection))
        || discovery["asset_id"] != asset
        || !recorded
            .is_some_and(|(verified, started)| inventory_after_verification(verified, started))
        || !job["observed"]["machine"]
            .as_str()
            .is_some_and(|machine| discovery["machine_hash"] == machine)
    {
        return Some("Collect fresh host inventory after the previous package verification.");
    }
    if job["observed"]["reboot_marker"] == true && observed_reboot(asset, discovery, job).is_none()
    {
        return Some(
            "Reboot the host in your maintenance window, then collect inventory and check health.",
        );
    }
    if service.is_some_and(|unit| {
        discovery["service"]["unit"] != unit || discovery["service"]["state"] != "active"
    }) {
        return Some(
            "The configured systemd service must be active before preparing another update.",
        );
    }
    if health.is_some_and(|url| {
        discovery["health"]["url"] != url
            || !discovery["health"]["status"]
                .as_u64()
                .is_some_and(|status| (200..300).contains(&status))
    }) {
        return Some(
            "The configured HTTP health endpoint must return 2xx before preparing another update.",
        );
    }
    None
}

fn health_clearance(connection: &Value, previous: &Value) -> Option<Value> {
    if previous["status"] != "verified"
        || (connection["service_unit"].is_null() && connection["health_url"].is_null())
    {
        return None;
    }
    let discovery = &connection["boot_observation"];
    Some(json!({
        "attempt":previous["id"],
        "observed_at":discovery["finished_at"],
        "service":discovery["service"],
        "health":discovery["health"],
        "reboot_observed":previous["observed"]["reboot_marker"] == true,
    }))
}

fn inventory_after_verification(verified: i64, started: i64) -> bool {
    // Older verifications were recorded with only whole-second precision.
    started > verified && (verified % 1000 != 0 || started / 1000 > verified / 1000)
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

    let (next, error) = perform(&mut db, &mut job, asset, operation, &row);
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
    row: &Lease<'_>,
) -> (&'static str, Option<&'static str>) {
    let connection = match db.enabled(asset, Some(job)) {
        Ok(value) if row.matches_connection(&value) => value,
        _ => {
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
        let rollback = !job["rollback_of"].is_null();
        let operation = if rollback { "rollback-plan" } else { "plan" };
        if rollback {
            job["plan"] = job["rollback_target"].clone();
        }
        let result = db.run(&connection.data, job, operation);
        if rollback {
            job["plan"] = Value::Null;
        }
        return match result {
            Ok(plan) if !rollback || plan == job["rollback_target"] => {
                job["plan"] = plan;
                job["expires_at"] = json!(plan_expiration(job, worker::now()));
                ("awaiting_approval", None)
            }
            Ok(_) => (
                "failed",
                Some("The host no longer matches the recorded rollback transition."),
            ),
            Err(reason) => ("failed", Some(reason)),
        };
    }
    if operation == "apply" {
        let now = worker::now();
        if let Some(reason) = window_hold(job, now) {
            job["approved_at"] = Value::Null;
            job["approved_by"] = Value::Null;
            let state = if matches!(
                schedule::state(&job["batch_window"], now),
                WindowState::Waiting(_)
            ) {
                "awaiting_approval"
            } else {
                "failed"
            };
            return (state, Some(reason));
        }
        if now >= job["expires_at"].as_i64().unwrap_or_default() {
            return expired_approval(job, now);
        }
        let batch_hold = db.batch_hold(job).unwrap_or(Some(
            "Batch state is unavailable. Review the batch before approving again.",
        ));
        if let Some(reason) = batch_hold {
            job["approved_at"] = Value::Null;
            job["approved_by"] = Value::Null;
            return ("awaiting_approval", Some(reason));
        }
        let canary = match db.canary_gate(asset, job) {
            Ok(hold) => hold,
            Err(_) => CanaryGate::Held(
                "Canary evidence could not be read. Review the batch before approving again.",
            ),
        };
        if let Some(reason) = planned_health_hold(asset, &connection.data, job).or(canary.hold()) {
            job["approved_at"] = Value::Null;
            job["approved_by"] = Value::Null;
            return ("awaiting_approval", Some(reason));
        }
        job["execution_canary"] = canary.evidence();
        job["dispatch_window"] = json!(schedule::state(&job["batch_window"], now).occurrence());
        job["observed"] = Value::Null;
        let operation = if job["rollback_of"].is_null() {
            "apply"
        } else {
            "rollback-apply"
        };
        if let Err(reason) = db.run(&connection.data, job, operation) {
            if reason == runner::SCHEDULE_EXPIRED {
                return expired_approval(job, worker::now());
            }
            return ("unverified", Some(reason));
        }
    }
    let connection = match db.enabled(asset, Some(job)) {
        Ok(value) if row.matches_connection(&value) => value,
        _ => return ("unverified", Some(CHANGED)),
    };
    let mut observed = match db.run(&connection.data, job, "observe") {
        Ok(value) => value,
        Err(reason) => return ("unverified", Some(reason)),
    };
    let verified = ["machine", "name", "architecture", "version"]
        .iter()
        .all(|field| observed[field] == job["plan"][field]);
    observed["at"] = json!(worker::now_millis());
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
        "health_clearance",
        "batch",
        "batch_canary",
        "batch_wave",
        "batch_window",
        "rollback_of",
        "approval_canary",
        "execution_canary",
        "worker_installation",
        "asset",
    ] {
        view[field] = job[field].clone();
    }
    view["can_refresh_scheduled_plan"] = json!(can_refresh_scheduled_plan(job, worker::now()));
    view["window_occurrence"] = if matches!(
        job["status"].as_str(),
        Some("plan_queued" | "planning" | "awaiting_approval" | "apply_queued")
    ) {
        json!(schedule::state(&job["batch_window"], worker::now()).occurrence())
    } else {
        job["dispatch_window"].clone()
    };
    if !job["plan"].is_null() {
        view["plan"] = json!({"name":job["plan"]["name"],"architecture":job["plan"]["architecture"],
            "previous":job["plan"]["previous"],"version":job["plan"]["version"]});
    }
    if !job["observed"].is_null() {
        view["observed"] = json!({"version":job["observed"]["version"],"at":job["observed"]["at"],
            "reboot_marker":job["observed"]["reboot_marker"]});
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
    if !supported(host) {
        return Ok(None);
    }
    Ok(linux_hosts::observed_connection(db, id, host)?.map(|(id, data)| Connection { id, data }))
}

pub(super) enum CanaryGate {
    NotRequired,
    Held(&'static str),
    Cleared(Value),
}

impl CanaryGate {
    fn hold(&self) -> Option<&'static str> {
        match self {
            Self::Held(reason) => Some(reason),
            _ => None,
        }
    }

    fn evidence(self) -> Value {
        match self {
            Self::Cleared(evidence) => evidence,
            _ => Value::Null,
        }
    }
}

fn read_canary_gate(db: &ReadConnection<'_>, peer: &str, job: &Value) -> Result<CanaryGate, Error> {
    let policy = &job["batch_canary"];
    let Some(canary) = policy["asset"]
        .as_str()
        .filter(|id| *id != peer && asset_id(id))
    else {
        return Ok(CanaryGate::NotRequired);
    };
    let candidate = db.one(
        "SELECT data FROM operator_settings WHERE id=?",
        &[&key(canary)],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    let Some(candidate) = candidate.filter(|candidate| {
        candidate["asset"] == canary
            && candidate["batch"] == job["batch"]
            && candidate["status"] == "verified"
    }) else {
        return Ok(CanaryGate::Held(
            "Wait for the canary’s package update to be verified.",
        ));
    };
    if ["name", "architecture", "previous", "version"]
        .iter()
        .any(|field| job["plan"][field] != candidate["plan"][field])
    {
        return Ok(CanaryGate::Held(
            "The canary used a different package transition. Prepare a separate batch for this version.",
        ));
    }
    let Some((_, canary_host)) = read_asset(db, canary)? else {
        return Ok(CanaryGate::Held(
            "The canary’s Linux inventory is unavailable.",
        ));
    };
    let Some((_, peer_host)) = read_asset(db, peer)? else {
        return Ok(CanaryGate::Held(
            "The target host’s Linux inventory is unavailable.",
        ));
    };
    if ["distribution", "release"]
        .iter()
        .any(|field| peer_host[field] != canary_host[field])
    {
        return Ok(CanaryGate::Held(
            "The canary is on a different Linux release. Prepare a separate batch for this release.",
        ));
    }
    let Some(conn) = read_connection(db, canary, &canary_host)? else {
        return Ok(CanaryGate::Held(
            "The canary’s managed SSH connection is unavailable.",
        ));
    };
    if !conn.enabled(canary) || candidate["connection"] != conn.binding() {
        return Ok(CanaryGate::Held(
            "The canary’s managed SSH connection changed or its inventory is unavailable.",
        ));
    }
    if ["service_unit", "health_url"]
        .iter()
        .any(|field| conn.data[field] != policy[field])
    {
        return Ok(CanaryGate::Held(
            "The canary’s health check settings changed. Prepare a new batch.",
        ));
    }
    if health_hold(canary, &conn.data, &candidate).is_some() {
        return Ok(CanaryGate::Held(
            "Wait for the canary’s post-update inventory and health checks to pass.",
        ));
    }
    let Some(mut evidence) = health_clearance(&conn.data, &candidate) else {
        return Ok(CanaryGate::Held(
            "The canary has no recorded health checks. Prepare a new batch.",
        ));
    };
    evidence["asset"] = json!(canary);
    evidence["version"] = candidate["plan"]["version"].clone();
    evidence["verified_at"] = candidate["observed"]["at"].clone();
    Ok(CanaryGate::Cleared(evidence))
}

fn read_health_hold(
    db: &ReadConnection<'_>,
    id: &str,
    connection: &Value,
    job: &Value,
) -> Result<Option<&'static str>, Error> {
    Ok(match job["status"].as_str() {
        Some("awaiting_approval" | "apply_queued") => planned_health_hold(id, connection, job),
        Some("verified") => health_hold(id, connection, job),
        Some("cancelled" | "failed" | "closed_unverified")
            if health_checks_configured(connection) =>
        {
            let field = db.json_text("data", &["asset"]);
            let previous = db.one(
                &format!("SELECT data FROM audit WHERE kind='vm_package.verified' AND {field}=? ORDER BY id DESC LIMIT 1"),
                &[&id],
                |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
            )?;
            previous
                .as_ref()
                .and_then(|previous| health_hold(id, connection, previous))
        }
        _ => None,
    })
}

pub(crate) fn host_readiness(
    db: &ReadConnection<'_>,
    connection: &Value,
    current: Option<&Value>,
    host: Option<&Value>,
    ambiguous: bool,
) -> Result<Value, Error> {
    if connection["package_updates"] != "1" {
        return Ok(json!({"state":"disabled"}));
    }
    let id = connection["last_discovery"]["asset_id"]
        .as_str()
        .filter(|id| asset_id(id));
    let Some((id, host)) = id.zip(host) else {
        return Ok(json!({"state":"inventory_required"}));
    };
    if host["distribution"].is_string() && host["manager"].is_string() && !supported(host) {
        return Ok(json!({"state":"unsupported"}));
    }
    if ambiguous || host_target(id, host) != connection["target"].as_str() {
        return Ok(json!({"state":"inventory_required"}));
    }
    let current = current.filter(|job| job["asset"] == id);
    let hold = current
        .map(|job| read_health_hold(db, id, connection, job))
        .transpose()?
        .flatten();
    let state = if hold.is_some() {
        "held"
    } else if !connection_ready(connection, id) {
        "inventory_required"
    } else if current
        .and_then(|job| job["status"].as_str())
        .is_some_and(|state| ACTIVE.contains(&state))
    {
        "in_progress"
    } else {
        "ready"
    };
    Ok(
        json!({"state":state,"reason":hold,"package":current.map(|job| &job["package"]),
        "status":current.map(|job| &job["status"])}),
    )
}

pub(crate) fn batch_report(db: &ReadConnection<'_>, batch: &str) -> Result<Option<Value>, Error> {
    if !valid_batch_id(batch) {
        return Ok(None);
    }
    let paused = read_batch_pause(db, batch)?;
    let Some((actor, at, metadata)) = db.one(
        "SELECT actor,created_at,data FROM operational_audit WHERE id=? AND kind=?",
        &[&batch, &linux_hosts::BATCH_PLAN],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                serde_json::from_str::<Value>(&row.get::<_, String>(2)?)?,
            ))
        },
    )?
    else {
        return Ok(None);
    };
    let source_field = db.json_text("data", &["source_batch"]);
    let recovery_batches = db.query(
        &format!("SELECT id FROM operational_audit WHERE kind=? AND {source_field}=? ORDER BY created_at DESC,id LIMIT 25"),
        &[&linux_hosts::BATCH_PLAN,&batch], |row| row.get::<_, String>(0),
    )?;
    let in_flight = read_batch_in_flight(db, batch)?;
    let limit = metadata["parallel"].as_i64();
    let batch_field = db.json_text("data", &["batch"]);
    let asset_field = db.json_text("selected.data", &["asset"]);
    let current_id = db.json_text("current_job.data", &["id"]);
    let attempts = db.query(
        &format!("SELECT selected.change_id,selected.data,assets.name,{current_id} FROM
            (SELECT change_id,data,ROW_NUMBER() OVER (PARTITION BY change_id ORDER BY id DESC) AS position
             FROM audit WHERE {batch_field}=? AND substr(kind,1,11)='vm_package.'
                AND kind NOT IN ('vm_package.reboot_observed','vm_package.reboot_recovered')) selected
            LEFT JOIN assets ON assets.id={asset_field}
            LEFT JOIN operator_settings current_job ON current_job.id='vm-package:' || substr({asset_field},1,48)
            WHERE selected.position=1 ORDER BY lower(assets.name),selected.change_id"),
        &[&batch],
        |row| Ok((row.get::<_, String>(0)?,serde_json::from_str::<Value>(&row.get::<_, String>(1)?)?,
            row.get::<_, Option<String>>(2)?,row.get::<_, Option<String>>(3)?)),
    )?;
    let mut hosts = Vec::with_capacity(attempts.len());
    for (attempt, job, name, current) in attempts {
        let Some(id) = job["asset"].as_str().filter(|id| asset_id(id)) else {
            continue;
        };
        let is_current = current.as_deref() == Some(attempt.as_str()) && name.is_some();
        let is_canary = metadata["canary"]["asset"] == id;
        let mut hold = None;
        let mut rollback_attempt = None;
        if is_current {
            if matches!(
                job["status"].as_str(),
                Some("awaiting_approval" | "apply_queued")
            ) {
                hold = if job["status"] == "awaiting_approval" {
                    read_batch_approval_hold(db, &job)?
                } else {
                    read_batch_hold(db, &job)?
                };
                if hold.is_none() {
                    hold = read_canary_gate(db, id, &job)?.hold();
                }
            }
            if hold.is_none()
                && let Some((_, host)) = read_asset(db, id)?
                && let Some(connection) = read_connection(db, id, &host)?
            {
                hold = read_health_hold(db, id, &connection.data, &job)?;
                if can_prepare_rollback(&job)
                    && job["status"] == "verified"
                    && connection.enabled(id)
                    && job["connection"] == connection.binding()
                {
                    rollback_attempt = Some(attempt.as_str());
                }
            }
        }
        let history_url = name.as_ref().map(|_| {
            format!("/assets/{id}/package-updates?attempt={attempt}#recorded-package-update")
        });
        hosts.push(json!({"id":id,"name":job["batch_host_name"].as_str().or(name.as_deref()).or(job["target"].as_str()),"status":job["status"],
            "version":job["plan"]["version"],"hold":hold,"is_canary":is_canary,"wave":job["batch_wave"],
            "history_url":history_url,"rollback_attempt":rollback_attempt,"package_url":is_current.then(|| format!("/assets/{id}#package-updates"))}));
    }
    hosts.sort_by_key(|host| host["wave"].as_u64().unwrap_or_default());
    Ok(Some(
        json!({"id":batch,"actor":actor,"created_at":at,"package":metadata["package"],"hosts":hosts,"paused":paused,"in_flight":in_flight,"parallel":limit,"window":metadata["window"],"window_occurrence":schedule::state(&metadata["window"], worker::now()).occurrence(),"source_batch":metadata["source_batch"],"recovery_batches":recovery_batches}),
    ))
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
    let reboot_observed_at = if let Some(attempt) = job.as_ref().and_then(|job| job["id"].as_str())
    {
        db.one(
            "SELECT created_at FROM audit WHERE id=? AND change_id=? AND kind='vm_package.reboot_observed'",
            &[&reboot_event_id(attempt), &attempt],
            |row| row.get::<_, String>(0),
        )?.or_else(|| {
            observed_reboot(id, &connection.as_ref()?.data["boot_observation"], job.as_ref()?)
                .map(str::to_owned)
        })
    } else {
        None
    };
    let health_hold_reason = if let (Some(connection), Some(job)) = (&connection, &job) {
        read_health_hold(db, id, &connection.data, job)?
    } else {
        None
    };
    let batch_hold = if let Some(job) = &job
        && matches!(
            job["status"].as_str(),
            Some("awaiting_approval" | "apply_queued")
        ) {
        if job["status"] == "awaiting_approval" {
            read_batch_approval_hold(db, job)?
        } else {
            read_batch_hold(db, job)?
        }
    } else {
        None
    };
    let canary_hold = if let Some(job) = &job
        && matches!(
            job["status"].as_str(),
            Some("awaiting_approval" | "apply_queued")
        ) {
        read_canary_gate(db, id, job)?.hold()
    } else {
        None
    };
    let inventory_available = connection
        .as_ref()
        .is_some_and(|connection| connection.connected(id));
    let inventory_busy = connection
        .as_ref()
        .is_some_and(|connection| inventory_busy(&connection.data));
    let inventory_pending = inventory_busy
        && connection
            .as_ref()
            .is_some_and(|connection| connection.data["operation"] == "discover");
    let connection_inventory_result = connection.as_ref().and_then(|connection| {
        let discovery = &connection.data["last_discovery"];
        (discovery["status"] == "failed").then(|| discovery["result"].clone())
    });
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
        "followup_scan":followup,"can_prepare_rollback":job.as_ref().is_some_and(can_prepare_rollback),"reboot_observed_at":reboot_observed_at,"health_hold":health_hold_reason,"canary_hold":canary_hold,"batch_hold":batch_hold,
        "inventory_available":inventory_available,"inventory_busy":inventory_busy,"inventory_pending":inventory_pending,
        "inventory_result":connection_inventory_result}),
    ))
}

fn observed_reboot<'a>(asset: &str, discovery: &'a Value, job: &Value) -> Option<&'a str> {
    let prior = &job["observed"];
    let before = prior["boot_hash"].as_str()?;
    let current = discovery["boot_hash"].as_str()?;
    let finished = discovery["finished_at"].as_str()?;
    let started = discovery["started_at"].as_i64()?;
    let verified = prior["at"].as_i64()?;
    let later = inventory_after_verification(verified, started);
    (discovery["asset_id"] == asset
        && job["status"] == "verified"
        && prior["reboot_marker"] == true
        && prior["machine"]
            .as_str()
            .is_some_and(|machine| discovery["machine_hash"] == machine)
        && before != current
        && later)
        .then_some(finished)
}

fn reboot_event(asset: &str, observation: &Value, job: Value) -> Option<(String, Value)> {
    if job["asset"] != asset {
        return None;
    }
    let finished = observed_reboot(asset, observation, &job)?;
    let attempt = job["id"].as_str()?;
    Some((
        reboot_event_id(attempt),
        json!({
            "id":attempt, "asset":asset, "package":job["package"], "target":job["target"],
            "actor":"worker", "reboot_observed_at":finished, "service":observation["service"], "health":observation["health"],
            "boot_hash":observation["boot_hash"], "started_at":observation["started_at"],
        }),
    ))
}

fn reboot_event_id(attempt: &str) -> String {
    format!("reboot-{attempt}")
}

fn recovered_after_reboot(initial: &Value, later: &Value) -> bool {
    fn healthy(event: &Value) -> bool {
        (event["service"].is_null() || event["service"]["state"] == "active")
            && (event["health"].is_null()
                || event["health"]["status"]
                    .as_u64()
                    .is_some_and(|status| (200..300).contains(&status)))
    }

    initial["boot_hash"].is_string()
        && initial["boot_hash"] == later["boot_hash"]
        && initial["started_at"]
            .as_i64()
            .zip(later["started_at"].as_i64())
            .is_some_and(|(first, next)| next > first)
        && initial["service"]["unit"] == later["service"]["unit"]
        && initial["health"]["url"] == later["health"]["url"]
        && !healthy(initial)
        && healthy(later)
}

pub(crate) fn record_reboot_sqlite(
    db: &rusqlite::Connection,
    asset: &str,
    observation: &Value,
) -> Result<(), Error> {
    use rusqlite::OptionalExtension;
    let raw: Option<String> = db
        .query_row(
            "SELECT data FROM operator_settings WHERE id=?1",
            [key(asset)],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(raw) = raw
        && let Some((id, event)) = reboot_event(asset, observation, serde_json::from_str(&raw)?)
    {
        let added = db.execute(
            "INSERT INTO audit(id,change_id,kind,created_at,data)
             VALUES (?1,?2,'vm_package.reboot_observed',?3,?4) ON CONFLICT(id) DO NOTHING",
            rusqlite::params![
                id,
                event["id"].as_str(),
                event["reboot_observed_at"].as_str(),
                event.to_string()
            ],
        )?;
        if added == 0 {
            let initial: String =
                db.query_row("SELECT data FROM audit WHERE id=?1", [&id], |row| {
                    row.get(0)
                })?;
            if recovered_after_reboot(&serde_json::from_str(&initial)?, &event) {
                db.execute(
                    "INSERT INTO audit(id,change_id,kind,created_at,data)
                     VALUES (?1,?2,'vm_package.reboot_recovered',?3,?4) ON CONFLICT(id) DO NOTHING",
                    rusqlite::params![
                        format!("recovery-{}", event["id"].as_str().unwrap_or_default()),
                        event["id"].as_str(),
                        event["reboot_observed_at"].as_str(),
                        event.to_string()
                    ],
                )?;
            }
        }
    }
    Ok(())
}

pub(crate) fn record_reboot_postgres(
    tx: &mut postgres::Transaction<'_>,
    asset: &str,
    observation: &Value,
) -> Result<(), Error> {
    if let Some(job) = current(tx, &key(asset), false)?
        && let Some((id, event)) = reboot_event(asset, observation, job)
    {
        let attempt = event["id"].as_str().unwrap_or_default();
        let finished = event["reboot_observed_at"].as_str();
        let raw = event.to_string();
        let added = tx.execute(
            "INSERT INTO audit(id,change_id,kind,created_at,data)
             VALUES ($1,$2,'vm_package.reboot_observed',$3,$4) ON CONFLICT(id) DO NOTHING",
            &[&id, &attempt, &finished, &raw],
        )?;
        if added == 0 {
            let initial: String = tx
                .query_one("SELECT data FROM audit WHERE id=$1", &[&id])?
                .try_get(0)?;
            if recovered_after_reboot(&serde_json::from_str(&initial)?, &event) {
                tx.execute(
                    "INSERT INTO audit(id,change_id,kind,created_at,data)
                     VALUES ($1,$2,'vm_package.reboot_recovered',$3,$4) ON CONFLICT(id) DO NOTHING",
                    &[&format!("recovery-{attempt}"), &attempt, &finished, &raw],
                )?;
            }
        }
    }
    Ok(())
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
            &format!("SELECT id,data FROM audit WHERE change_id=? AND substr(kind,1,11)='vm_package.' AND kind NOT IN ('vm_package.reboot_observed','vm_package.reboot_recovered') AND {field}=? ORDER BY id DESC LIMIT 1"),
            &[&attempt,&id], |row| Ok((row.get::<_, String>(0)?, serde_json::from_str::<Value>(&row.get::<_, String>(1)?)?)),
        )? else { return Ok(None) };
        let page = page("event_page");
        let offset = (page - 1) * PAGE_SIZE;
        let mut events = db.query(
            &format!("SELECT id,created_at,data,kind FROM audit WHERE change_id=? AND substr(kind,1,11)='vm_package.' AND {field}=? AND (id<=? OR kind IN ('vm_package.reboot_observed','vm_package.reboot_recovered'))
             ORDER BY id LIMIT 51 OFFSET ?"),
            &[&attempt,&id,&latest,&offset],
            |row| {
                let entry: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
                let observed = job_view(&entry)["observed"].clone();
                Ok(json!({"id":row.get::<_,String>(0)?,"created_at":row.get::<_,String>(1)?,
                    "status":entry["status"],"kind":row.get::<_,String>(3)?,"service":entry["service"],"health":entry["health"],"actor":entry["actor"],"result":entry["result"],"observed":observed}))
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
              AND substr(candidate.kind,1,11)='vm_package.' AND candidate.kind NOT IN ('vm_package.reboot_observed','vm_package.reboot_recovered') AND {latest_field}=?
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
    fn host_health_hold_requires_fresh_inventory_reboot_and_passing_checks() {
        let job = json!({"status":"verified", "observed":{
            "at":1_735_689_600_001_i64, "machine":"host-machine", "reboot_marker":true, "boot_hash":"old",
        }});
        let mut connection = json!({
            "service_unit":"nginx.service", "health_url":"http://127.0.0.1:8080/health",
            "last_discovery":{"status":"complete"},
            "boot_observation":{
                "asset_id":"host", "machine_hash":"host-machine", "boot_hash":"old",
                "started_at":1_735_689_602_000_i64, "finished_at":"2025-01-01T00:00:03Z",
                "service":{"unit":"nginx.service","state":"active"},
                "health":{"url":"http://127.0.0.1:8080/health","status":503},
            },
        });
        assert!(
            health_hold("host", &connection, &job)
                .unwrap()
                .starts_with("Reboot")
        );
        connection["boot_observation"]["boot_hash"] = json!("new");
        assert!(
            health_hold("host", &connection, &job)
                .unwrap()
                .contains("HTTP")
        );
        connection["boot_observation"]["health"]["status"] = json!(200);
        assert!(health_hold("host", &connection, &job).is_none());
        connection["last_discovery"]["status"] = json!("failed");
        assert!(
            health_hold("host", &connection, &job)
                .unwrap()
                .starts_with("Collect")
        );
        connection["service_unit"] = Value::Null;
        connection["health_url"] = Value::Null;
        assert!(health_hold("host", &connection, &job).is_none());
    }

    #[test]
    fn recovery_requires_later_success_on_the_same_boot_and_checks() {
        let initial = json!({
            "boot_hash":"boot", "started_at":100,
            "service":{"unit":"nginx.service", "state":"failed"},
            "health":{"url":"http://127.0.0.1:8080/health", "status":503},
        });
        let mut later = initial.clone();
        later["started_at"] = json!(200);
        later["service"]["state"] = json!("active");
        assert!(!recovered_after_reboot(&initial, &later));
        later["health"]["status"] = json!(204);
        assert!(recovered_after_reboot(&initial, &later));

        let mut different_boot = later.clone();
        different_boot["boot_hash"] = json!("different boot");
        assert!(!recovered_after_reboot(&initial, &different_boot));
        later["health"]["url"] = json!("http://127.0.0.1:8080/other");
        assert!(!recovered_after_reboot(&initial, &later));
    }

    #[test]
    fn reboot_requires_a_later_observation_for_the_same_machine_and_asset() {
        let job = json!({"status":"verified", "observed":{
            "boot_hash":"old", "machine":"machine", "reboot_marker":true,
            "at":1_735_689_600_000_i64,
        }});
        let discovery = json!({
            "asset_id":"host", "machine_hash":"machine", "boot_hash":"new",
            "started_at":1_735_689_640_000_i64, "finished_at":"2025-01-01T00:01:00Z",
        });
        assert_eq!(
            observed_reboot("host", &discovery, &job),
            Some("2025-01-01T00:01:00Z")
        );
        for (field, invalid) in [
            ("asset_id", "other host"),
            ("machine_hash", "other machine"),
            ("boot_hash", "old"),
        ] {
            let mut invalid_discovery = discovery.clone();
            invalid_discovery[field] = json!(invalid);
            assert_eq!(
                observed_reboot("host", &invalid_discovery, &job),
                None,
                "{field}"
            );
        }
        let mut overlapping_discovery = discovery;
        overlapping_discovery["started_at"] = json!(1_735_689_600_900_i64);
        assert_eq!(observed_reboot("host", &overlapping_discovery, &job), None);
    }

    #[test]
    fn later_waves_require_all_earlier_hosts_to_pass_the_original_health_checks() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let batch = "a".repeat(32);
        let url = "http://127.0.0.1:8080/health";
        let mut waves = serde_json::Map::new();
        for (name, wave, status) in [("east", 1, 200), ("west", 2, 503)] {
            let target = format!("worker@{name}.example.test");
            let asset = linux_hosts::legacy_ssh_asset_id(&target);
            let host = json!({"ssh_alias":target,"manager":"APT","distribution":"debian"});
            let connection = Connection {
                id: name.into(),
                data: json!({"target":target,"credential":"fixture:ssh","package_updates":"1","health_url":url,
                    "last_discovery":{"asset_id":asset,"status":"complete"},
                    "boot_observation":{"asset_id":asset,"started_at":300,"machine_hash":"machine",
                        "health":{"url":url,"status":status}}}),
            };
            let job = json!({"batch":batch,"batch_wave":wave,"asset":asset,"status":"verified",
                "connection":connection.binding(),"observed":{"at":101,"machine":"machine"}});
            db.execute(
                "INSERT INTO assets VALUES (?1,'linux',?2,'now',?3)",
                rusqlite::params![asset, name, host.to_string()],
            )
            .unwrap();
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,'vm',?1,?2)",
                rusqlite::params![name, connection.data.to_string()],
            )
            .unwrap();
            db.execute(
                "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
                rusqlite::params![key(&asset), job.to_string()],
            )
            .unwrap();
            waves.insert(asset, json!({"order":wave,"health_url":url}));
        }
        db.execute("INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES (?1,?2,'reviewer',1,?3)",
            rusqlite::params![batch,linux_hosts::BATCH_PLAN,json!({"waves":waves}).to_string()]).unwrap();
        let read = Read::Sqlite(&db);
        assert!(read_wave_hold(&read, &batch, 2).unwrap().is_none());
        assert!(read_wave_hold(&read, &batch, 3).unwrap().is_some());
        db.execute("UPDATE inventory_connections SET data=json_set(data,'$.boot_observation.health.status',200) WHERE id='west'", []).unwrap();
        assert!(read_wave_hold(&read, &batch, 3).unwrap().is_none());
        db.execute("UPDATE inventory_connections SET data=json_set(data,'$.health_url','http://127.0.0.1:8080/other') WHERE id='east'", []).unwrap();
        assert!(read_wave_hold(&read, &batch, 3).unwrap().is_some());
    }

    #[test]
    fn expired_apt_plans_can_be_refreshed_in_later_weekly_windows() {
        let start = 10_000;
        let end = start + 900;
        let week = 7 * 24 * 60 * 60;
        let mut job = json!({
            "status":"awaiting_approval", "expires_at":end, "approved_at":start, "approved_by":"operator",
            "batch_window":{"starts_at":start,"ends_at":end,"repeat_weeks":1}
        });
        assert!(!can_refresh_scheduled_plan(&job, end - 1));
        assert!(window_hold(&job, end).unwrap().contains("to open"));
        assert!(can_refresh_scheduled_plan(&job, end));
        assert_eq!(plan_expiration(&job, end), end + week);
        assert!(window_hold(&job, start + week).is_none());
        assert_eq!(
            expired_approval(&mut job, start + week).0,
            "awaiting_approval"
        );
        assert!(job["approved_by"].is_null());
        assert!(!can_refresh_scheduled_plan(&job, end + week));
        assert_eq!(expired_approval(&mut job, end + week).0, "failed");
    }

    #[test]
    fn maintenance_window_uses_utc_and_enforces_both_edges() {
        let form = linux_hosts::Form {
            window_start: "2026-01-01T10:00".into(),
            window_end: "2026-01-01T10:45".into(),
            ..Default::default()
        };
        let open = 1_767_261_600;
        let window = batch_window(&form, open - 3600).unwrap().unwrap();
        assert_eq!(window.starts_at, open);
        let job = json!({"batch_window":window});
        assert!(window_hold(&job, open - 1).unwrap().contains("to open"));
        assert!(window_hold(&job, open).is_none());
        assert!(window_hold(&job, window.ends_at - 1).is_none());
        assert!(
            window_hold(&job, window.ends_at)
                .unwrap()
                .contains("closed")
        );
        assert_eq!(plan_expiration(&job, open - 3600), window.ends_at);
        assert!(batch_window(&form, window.ends_at).is_err());
    }

    #[test]
    fn batch_prepares_each_ready_host_and_rejects_stale_selections_atomically() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        for (name, enabled) in [("east", "1"), ("west", "1"), ("disabled", "")] {
            let target = format!("worker@{name}.example.test");
            let asset = linux_hosts::legacy_ssh_asset_id(&target);
            let host = json!({"ssh_alias":target,"manager":"APT","distribution":"debian"});
            let connection = json!({"target":target,"credential":"fixture:ssh","package_updates":enabled,
                "last_discovery":{"asset_id":asset,"status":"complete"}});
            db.execute(
                "INSERT INTO assets VALUES (?1,'linux',?2,'now',?3)",
                rusqlite::params![asset, name, host.to_string()],
            )
            .unwrap();
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,'vm',?1,?2)",
                rusqlite::params![name, connection.to_string()],
            )
            .unwrap();
        }
        let worker_id = "a".repeat(32);
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.inventory_worker',?1) WHERE id='east'",
            [&worker_id],
        )
        .unwrap();
        let mut form = linux_hosts::Form {
            refresh_hosts: "east,disabled".into(),
            package: "bash".into(),
            ..Default::default()
        };
        assert!(batch_plan_sqlite(&mut db, &form, "reviewer").is_err());
        let count = |db: &rusqlite::Connection| {
            db.query_row(
                "SELECT count(*) FROM rust_jobs WHERE kind=?1",
                [KIND],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(count(&db), 0);
        form.refresh_hosts = "west,east".into();
        let batch = batch_plan_sqlite(&mut db, &form, "reviewer").unwrap();
        assert_eq!(count(&db), 2);
        let east_transport: String = db
            .query_row(
                "SELECT queue_name FROM rust_jobs WHERE json_extract(payload,'$.connection_id')='east'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(east_transport, queue::installation_queue(&worker_id));
        let next = queue::claim(&mut db, "jobs", worker::now(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(next.payload["connection_id"], "west");
        assert!(
            queue::claim(&mut db, "jobs", worker::now(), 60)
                .unwrap()
                .is_none()
        );
        let audit_count: i64 = db.query_row(
            "SELECT count(*) FROM audit a JOIN operational_audit b ON b.id=json_extract(a.data,'$.batch')
             WHERE a.kind='vm_package.plan_queued' AND b.kind=?1 AND b.actor='reviewer'",
            [linux_hosts::BATCH_PLAN], |row| row.get(0),
        ).unwrap();
        assert_eq!(audit_count, 2);
        assert!(batch_plan_sqlite(&mut db, &form, "reviewer").is_err());
        assert_eq!(count(&db), 2);
        let report = batch_report(&Read::Sqlite(&db), &batch).unwrap().unwrap();
        assert_eq!(report["hosts"].as_array().unwrap().len(), 2);
        let hosts = report["hosts"].as_array().unwrap();
        let first = hosts[0]["id"].as_str().unwrap();
        let second = hosts[1]["id"].as_str().unwrap();
        for host in [first, second] {
            db.execute(
                "UPDATE operator_settings SET data=json_set(data,'$.status','awaiting_approval',
                '$.expires_at',?2,'$.plan.version','2.0') WHERE id=?1",
                rusqlite::params![key(host), worker::now() + 60],
            )
            .unwrap();
        }
        let approval = |db: &rusqlite::Connection, host: &str| {
            let attempt = db
                .query_row(
                    "SELECT json_extract(data,'$.id') FROM operator_settings WHERE id=?1",
                    [key(host)],
                    |row| row.get(0),
                )
                .unwrap();
            Form {
                action: "approve".into(),
                job: attempt,
                reviewed: "1".into(),
                version: "2.0".into(),
                ..Default::default()
            }
        };
        let first_approval = approval(&db, first);
        let second_approval = approval(&db, second);
        mutate_sqlite(&mut db, first, &first_approval, "reviewer").unwrap();
        assert_eq!(read_batch_in_flight(&Read::Sqlite(&db), &batch).unwrap(), 1);
        let held = mutate_sqlite(&mut db, second, &second_approval, "reviewer").unwrap_err();
        assert_eq!(held.to_string(), BATCH_FULL);
        mutate_sqlite(
            &mut db,
            first,
            &Form {
                action: "cancel".into(),
                job: first_approval.job,
                ..Default::default()
            },
            "reviewer",
        )
        .unwrap();
        mutate_sqlite(&mut db, second, &second_approval, "reviewer").unwrap();
        let mut control = linux_hosts::Form {
            action: linux_hosts::BATCH_CONTROL.into(),
            batch_id: batch.clone(),
            batch_state: "paused".into(),
            ..Default::default()
        };
        batch_action_sqlite(&mut db, &control, "reviewer").unwrap();
        batch_action_sqlite(&mut db, &control, "reviewer").unwrap();
        assert!(read_batch_pause(&Read::Sqlite(&db), &batch).unwrap());
        control.batch_state = "active".into();
        batch_action_sqlite(&mut db, &control, "reviewer").unwrap();
        assert!(!read_batch_pause(&Read::Sqlite(&db), &batch).unwrap());
        let changes: i64 = db
            .query_row(
                "SELECT count(*) FROM operational_audit WHERE kind=?1",
                [linux_hosts::BATCH_CONTROL],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(changes, 2);

        let mark_verified = |db: &mut rusqlite::Connection, asset: &str| {
            let mut store = Backend::Sqlite(db);
            let mut tx = store.begin().unwrap();
            let id = key(asset);
            let mut record = tx.current(&id).unwrap().unwrap();
            record["status"] = json!("verified");
            record["plan"] = json!({"machine":"machine","name":"bash","architecture":"amd64","previous":"1.0","version":"2.0"});
            record["observed"] = json!({"machine":"machine","version":"2.0"});
            tx.persist(&id, &record, "worker").unwrap();
            tx.commit().unwrap();
        };
        mark_verified(&mut db, first);
        let mut recovery = linux_hosts::Form {
            action: linux_hosts::BATCH_ROLLBACK.into(),
            batch_id: batch.clone(),
            refresh_hosts: first.into(),
            ..Default::default()
        };
        let before = count(&db);
        let blocked = batch_action_sqlite(&mut db, &recovery, "reviewer").unwrap_err();
        assert!(blocked.to_string().contains("queued and running installs"));
        assert_eq!(count(&db), before);
        assert!(!read_batch_pause(&Read::Sqlite(&db), &batch).unwrap());
        mark_verified(&mut db, second);
        recovery.refresh_hosts = format!("{first},{second}");
        let recovery_id = batch_action_sqlite(&mut db, &recovery, "reviewer").unwrap();
        assert!(read_batch_pause(&Read::Sqlite(&db), &batch).unwrap());
        let rollback = batch_report(&Read::Sqlite(&db), &recovery_id)
            .unwrap()
            .unwrap();
        assert_eq!(rollback["source_batch"], batch);
        assert_eq!(rollback["hosts"].as_array().unwrap().len(), 2);
        assert_eq!(count(&db), before + 2);

        assert!(report["hosts"][0]["package_url"].is_string());
        db.execute(
            "UPDATE operator_settings SET data=json_set(data,'$.id','superseded') WHERE id LIKE 'vm-package:%'",
            [],
        ).unwrap();
        let historical = batch_report(&Read::Sqlite(&db), &batch).unwrap().unwrap();
        assert_eq!(historical["hosts"].as_array().unwrap().len(), 2);
        assert!(historical["hosts"][0]["package_url"].is_null());
        assert_eq!(
            historical["hosts"][0]["history_url"],
            report["hosts"][0]["history_url"]
        );
    }

    #[test]
    fn queued_apply_returns_to_approval_when_health_has_changed() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let target = "operator@vm.example.test";
        let asset = linux_hosts::legacy_ssh_asset_id(target);
        let attempt = "b".repeat(32);
        let url = "http://127.0.0.1:8080/health";
        let connection = Connection {
            id: "host".into(),
            data: json!({"target":target,"credential":"fixture:ssh","package_updates":"1","health_url":url,
                "last_discovery":{"asset_id":asset,"status":"complete"},
                "boot_observation":{"asset_id":asset,"started_at":200,"machine_hash":"machine",
                    "health":{"url":url,"status":503}}}),
        };
        let job = json!({"asset":asset,"id":attempt,"status":"apply_queued","connection":connection.binding(),
            "expires_at":worker::now()+60,"approved_by":"operator",
            "health_prerequisite":{"status":"verified","health_url":url,"observed":{"at":101,"machine":"machine"}}});
        db.execute(
            "INSERT INTO assets VALUES (?1,'linux','host','now',?2)",
            rusqlite::params![
                asset,
                json!({"ssh_alias":target,"manager":"APT","distribution":"debian"}).to_string()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO inventory_connections VALUES ('host','vm','host',?1)",
            [connection.data.to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
            rusqlite::params![key(&asset), job.to_string()],
        )
        .unwrap();
        let after_window = worker::now();
        let mut closed_attempt = job.clone();
        closed_attempt["batch_window"] =
            json!({"starts_at":after_window-60,"ends_at":after_window});
        db.execute(
            "UPDATE operator_settings SET data=?2 WHERE id=?1",
            rusqlite::params![key(&asset), closed_attempt.to_string()],
        )
        .unwrap();
        queue::enqueue(
            &db,
            "jobs",
            KIND,
            &json!({"asset":asset,"attempt":attempt,"operation":"apply"}),
            after_window,
        )
        .unwrap();
        let closed = queue::claim(&mut db, "jobs", after_window, 60)
            .unwrap()
            .unwrap();
        assert_eq!(process_sqlite(&mut db, &closed).unwrap(), "failed");
        let reason: String = db
            .query_row(
                "SELECT json_extract(data,'$.result') FROM operator_settings WHERE id=?1",
                [key(&asset)],
                |row| row.get(0),
            )
            .unwrap();
        assert!(reason.contains("maintenance window closed"));
        let batch = "c".repeat(32);
        let mut missed_attempt = job.clone();
        missed_attempt["batch"] = json!(batch);
        missed_attempt["batch_window"] =
            json!({"starts_at":after_window-60,"ends_at":after_window,"repeat_weeks":1});
        missed_attempt["expires_at"] = json!(after_window);
        missed_attempt["status"] = json!("awaiting_approval");
        db.execute(
            "UPDATE operator_settings SET data=?2 WHERE id=?1",
            rusqlite::params![key(&asset), missed_attempt.to_string()],
        )
        .unwrap();
        mutate_sqlite(
            &mut db,
            &asset,
            &Form {
                action: "refresh_plan".into(),
                job: attempt.clone(),
                ..Default::default()
            },
            "operator",
        )
        .unwrap();
        let refresh_time = worker::now();
        let refresh = queue::claim(&mut db, "jobs", refresh_time, 60)
            .unwrap()
            .unwrap();
        assert_eq!(refresh.payload["attempt"], attempt);
        assert_eq!(refresh.payload["operation"], "plan");
        let refreshed: String = db
            .query_row(
                "SELECT data FROM operator_settings WHERE id=?1",
                [key(&asset)],
                |row| row.get(0),
            )
            .unwrap();
        let refreshed: Value = serde_json::from_str(&refreshed).unwrap();
        assert_eq!(refreshed["batch"], batch);
        assert_eq!(refreshed["status"], "plan_queued");
        assert!(refreshed["approved_by"].is_null());
        assert!(refresh.complete(&db, refresh_time).unwrap());
        let mut paused_attempt = job.clone();
        paused_attempt["batch"] = json!(batch);
        db.execute(
            "UPDATE operator_settings SET data=?2 WHERE id=?1",
            rusqlite::params![key(&asset), paused_attempt.to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
            rusqlite::params![batch_key(&batch), "{\"paused\":true}"],
        )
        .unwrap();
        let paused_at = worker::now();
        queue::enqueue(
            &db,
            "jobs",
            KIND,
            &json!({"asset":asset,"attempt":attempt,"operation":"apply"}),
            paused_at,
        )
        .unwrap();
        let paused = queue::claim(&mut db, "jobs", paused_at, 60)
            .unwrap()
            .unwrap();
        assert_eq!(
            process_sqlite(&mut db, &paused).unwrap(),
            "awaiting_approval"
        );
        let reason: String = db
            .query_row(
                "SELECT json_extract(data,'$.result') FROM operator_settings WHERE id=?1",
                [key(&asset)],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reason, BATCH_PAUSED);
        db.execute(
            "UPDATE operator_settings SET data=?2 WHERE id=?1",
            rusqlite::params![key(&asset), job.to_string()],
        )
        .unwrap();
        let at = worker::now();
        queue::enqueue(
            &db,
            "jobs",
            KIND,
            &json!({"asset":asset,"attempt":attempt,"operation":"apply"}),
            at,
        )
        .unwrap();
        let queued = queue::claim(&mut db, "jobs", at, 60).unwrap().unwrap();
        assert_eq!(
            process_sqlite(&mut db, &queued).unwrap(),
            "awaiting_approval"
        );
        let audit: Value = Read::Sqlite(&db)
            .one(
                "SELECT data FROM audit WHERE change_id=? AND kind='vm_package.awaiting_approval' ORDER BY id DESC LIMIT 1",
                &[&attempt],
                |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
            )
            .unwrap()
            .unwrap();
        assert!(audit["approved_by"].is_null());
        assert!(
            audit["result"]
                .as_str()
                .unwrap()
                .contains("HTTP health endpoint")
        );
        assert!(queue::claim(&mut db, "jobs", at, 60).unwrap().is_none());
    }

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
