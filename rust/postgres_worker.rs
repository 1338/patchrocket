use std::{
    io::{self, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use postgres::{Client, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    connections, database, queue, scanner,
    worker::{self, Discovery, Outcome},
};

type Error = Box<dyn std::error::Error + Send + Sync>;
const DISCOVER: &str = "discover-repository";
const SCAN: &str = "scan-repository";
pub(crate) const REGISTRY: &str = "scan-registry-image";
const CLUSTER: &str = "discover-kubernetes";
const LEASE: i64 = 3600;

#[derive(Default, Deserialize)]
pub(crate) struct Form {
    #[serde(default)]
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) credential: String,
    #[serde(default)]
    pub(crate) subdirectory: String,
    pub(crate) role: Option<String>,
    pub(crate) editable: Option<String>,
    pub(crate) infra_context: Option<String>,
    pub(crate) canonical_url: Option<String>,
    #[serde(default)]
    pub(crate) interval: String,
    #[serde(default)]
    pub(crate) timeout: String,
    #[serde(default)]
    pub(crate) image: String,
    #[serde(default)]
    pub(crate) network: String,
    #[serde(default)]
    pub(crate) _token: String,
}

pub(crate) struct Job {
    pub(crate) id: i64,
    attempt: i64,
    kind: String,
    connection: String,
    token: String,
    pub(crate) payload: Value,
}

struct Scan {
    asset_id: String,
    asset_data: String,
    revision: String,
    report: scanner::ScanReport,
}

enum Evidence {
    Discovery(Discovery),
    Cluster(crate::kubernetes::discovery::Inventory),
    Host(Discovery),
    Docker(crate::docker_inventory::Snapshot),
    HostScan(Discovery, scanner::ScanReport),
    Registry(crate::registry_scan::Report),
    Scan(Scan),
    Infrastructure(String, String, crate::infrastructure_scan::Report),
    Delivery(crate::delivery_discovery::Snapshot),
}

pub(crate) fn settings(
    db: &mut Client,
    edit: Option<&str>,
    feedback: Option<&str>,
) -> Result<Value, Error> {
    let mut rows = Vec::new();
    for row in db.query("SELECT id,name,data FROM inventory_connections WHERE kind='repository' AND (data::jsonb->>'target' LIKE '/%' OR data::jsonb->>'target' LIKE 'https://%')
        ORDER BY lower(name),id LIMIT 250",&[])? {
        let data:Value=serde_json::from_str(row.try_get(2)?)?;
        rows.push(json!({"id":row.try_get::<_,String>(0)?,"name":row.try_get::<_,String>(1)?,
            "path":data["target"],"status":data["status"],"error":(data["status"]=="failed").then_some(&data["result"]),
            "asset":data["last_discovery"]["asset_id"],"subdirectory":data["subdirectory"],"interval":data["interval"],"credential":data["credential"],"role":data["role"],"infra_context":data["infra_context"],"canonical_url":data["canonical_url"],"editable":data["editable"]}));
    }
    let editing = edit.and_then(|id| rows.iter().find(|row| row["id"] == id));
    let feedback = match feedback {
        Some("queued") => "Discovery queued.",
        Some("scan-queued") => "Scan queued.",
        Some("scanner-saved") => "Scanner settings saved.",
        Some("worker-saved") => "Worker sandbox settings saved.",
        Some("invalid-worker") => "Enter a local worker image and Docker network name or none.",
        Some("removed") => "Connection removed. Recorded assets remain in inventory.",
        Some("pending") => "This connection already has a queued or running job.",
        Some("scan-unavailable") => "Discover the repository before scanning.",
        Some("invalid") => {
            "Enter an absolute checkout path or managed HTTPS URL, a valid interval, and safe repository-relative scope."
        }
        Some("invalid-editable") => "Choose PHP files below src/ for compatibility repair.",
        Some("invalid-timeout") => "Choose a Trivy timeout between 30 and 900 seconds.",
        Some("missing") => "The repository connection could not be found.",
        _ => "",
    };
    let raw = scanner_setting(db)?;
    let timeout = scanner::configured_timeout(raw.as_deref())
        .map(|value| value.as_secs())
        .unwrap_or(180);
    let worker = crate::preparation::postgres::settings(db)?;
    Ok(
        json!({"rows":rows,"editing":editing,"feedback":feedback,"scannerTimeout":timeout,
        "form_encoding":"urlencoded","worker":worker,"queue_available":true,"repository_test_available":true,"infrastructure_available":true}),
    )
}

pub(crate) fn scanner_setting(db: &mut Client) -> Result<Option<String>, postgres::Error> {
    db.query_opt("SELECT data FROM operator_settings WHERE id='scanner'", &[])?
        .map(|row| row.try_get(0))
        .transpose()
}

pub(crate) fn save_setting(
    tx: &mut Transaction<'_>,
    form: &Form,
) -> Result<(&'static str, Option<String>), Error> {
    if form.action == "worker" {
        let image = form.image.trim();
        let network = form.network.trim();
        if !crate::preparation::valid_worker(image, network) {
            return Ok(("invalid-worker", None));
        }
        tx.execute("INSERT INTO operator_settings(id,data) VALUES ('worker',$1) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            &[&json!({"image":image,"network":network}).to_string()])?;
        return Ok(("worker-saved", None));
    }
    if form.action == "scanner" {
        let Some(timeout) = form
            .timeout
            .parse::<u64>()
            .ok()
            .filter(|value| (30..=900).contains(value))
        else {
            return Ok(("invalid-timeout", None));
        };
        tx.execute("INSERT INTO operator_settings(id,data) VALUES ('scanner',$1) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            &[&json!({"timeout":timeout}).to_string()])?;
        return Ok(("scanner-saved", None));
    }
    let current=tx.query_opt("SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='repository' AND (data::jsonb->>'target' LIKE '/%' OR data::jsonb->>'target' LIKE 'https://%') FOR UPDATE",
        &[&form.id])?;
    if current.is_none() && !form.id.is_empty() {
        return Ok(("missing", None));
    }
    if form.action == "remove" && current.is_some() {
        tx.execute("DELETE FROM inventory_connections WHERE id=$1", &[&form.id])?;
        return Ok(("removed", None));
    }
    let mut data: Value = current
        .as_ref()
        .map(|row| serde_json::from_str(row.get::<_, &str>(1)))
        .transpose()?
        .unwrap_or_else(|| json!({}));
    if !data.is_object() {
        return Ok(("invalid", None));
    }
    let at = worker::now();
    if form.action != "save"
        && matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|queued| at.saturating_sub(queued) < LEASE)
    {
        return Ok(("pending", Some(form.id.clone())));
    }
    let id = if form.action == "save" {
        let name = form.name.trim();
        let path = form.path.trim();
        let scope = form.subdirectory.trim();
        let credential = form.credential.trim();
        let remote = crate::remote_git::origin(path).is_some();
        let role = form
            .role
            .as_deref()
            .or(data["role"].as_str())
            .unwrap_or("application");
        let context = form
            .infra_context
            .as_deref()
            .or(data["infra_context"].as_str())
            .unwrap_or_default()
            .trim();
        let canonical = form
            .canonical_url
            .as_deref()
            .or(data["canonical_url"].as_str())
            .unwrap_or_default()
            .trim();
        if !matches!(role, "application" | "infrastructure")
            || context.len() > 253
            || context.chars().any(char::is_control)
            || !canonical.is_empty() && crate::remote_git::origin(canonical).is_none()
        {
            return Ok(("invalid", None));
        }
        let role = role.to_owned();
        let context = if role == "infrastructure" {
            context.to_owned()
        } else {
            String::new()
        };
        let canonical = if remote {
            path.to_owned()
        } else {
            canonical.to_owned()
        };

        let Some(interval) = form
            .interval
            .parse::<i64>()
            .ok()
            .filter(|value| (0..=43200).contains(value))
        else {
            return Ok(("invalid", None));
        };
        if name.is_empty()
            || name.chars().count() > 120
            || !(Path::new(path).is_absolute()
                || remote && crate::secrets::valid_reference(credential))
            || path.len() > 4096
            || path.chars().any(char::is_control)
            || !scope.is_empty()
                && (scope.len() > 500
                    || !scope.split('/').all(|segment| {
                        !matches!(segment, "" | "." | "..")
                            && segment
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                    }))
        {
            return Ok(("invalid", None));
        }
        let id = if form.id.is_empty() {
            connections::random_id()?
        } else {
            form.id.clone()
        };
        let scope = (!scope.is_empty()).then_some(scope);
        let reference = remote.then_some(credential);
        if data["target"] != path
            || data["subdirectory"] != json!(scope)
            || data["credential"] != json!(reference)
            || data["role"] != role
            || data["infra_context"] != context
            || data["canonical_url"] != canonical
        {
            data["last_discovery"] = Value::Null;
            data["last_scan"] = Value::Null;
        }
        if let Some(value) = &form.editable {
            let Some(files) = crate::compatibility::editable_setting(value) else {
                return Ok(("invalid-editable", None));
            };
            data["editable"] = json!(files);
        }
        data["target"] = json!(path);
        data["credential"] = json!(reference);
        data["subdirectory"] = json!(scope);
        data["role"] = json!(role);
        data["infra_context"] = json!(context);
        data["canonical_url"] = json!(canonical);
        data["interval"] = json!(interval);
        data["next_at"] = json!(if interval > 0 { at + interval * 60 } else { 0 });
        data["native_scan_schedule"] = json!(true);
        tx.execute(
            "INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'repository',$2,$3)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data",
            &[&id, &name, &data.to_string()],
        )?;
        id
    } else if current.is_some() && matches!(form.action.as_str(), "discover" | "scan") {
        form.id.clone()
    } else {
        return Ok(("invalid", None));
    };
    if form.action == "scan"
        && data["last_discovery"]["asset_id"]
            .as_str()
            .is_none_or(str::is_empty)
    {
        return Ok(("scan-unavailable", None));
    }
    let kind = if form.action == "scan" {
        SCAN
    } else {
        DISCOVER
    };
    enqueue(tx, &id, kind, &mut data, at)?;
    Ok((
        if kind == SCAN {
            "scan-queued"
        } else {
            "queued"
        },
        Some(id),
    ))
}

pub(crate) fn retry_scan(tx: &mut Transaction<'_>, id: &str, at: i64) -> Result<bool, Error> {
    let Some(row) = tx.query_opt(
        "SELECT kind,data FROM inventory_connections WHERE id=$1
            AND kind IN ('repository','registry','vm','cluster') FOR UPDATE",
        &[&id],
    )?
    else {
        return Ok(false);
    };
    let connection_kind: &str = row.try_get(0)?;
    let mut data: Value = serde_json::from_str(row.try_get(1)?)?;
    let interval = data["interval"]
        .as_i64()
        .filter(|minutes| (1..=43200).contains(minutes));
    let active = matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|queued| at.saturating_sub(queued) < LEASE);
    if active
        || interval.is_none()
        || data["native_scan_schedule"] != true
        || data["last_scan"]["status"] != "failed"
        || connection_kind == "repository" && data["last_discovery"]["status"] != "complete"
    {
        return Ok(false);
    }
    let kind = match connection_kind {
        "vm" => crate::linux_hosts::SCAN,
        "registry" => REGISTRY,
        "cluster" => crate::cluster_scan::KIND,
        _ => SCAN,
    };
    enqueue(tx, id, kind, &mut data, at)?;
    Ok(true)
}

pub(crate) fn enqueue(
    tx: &mut Transaction<'_>,
    id: &str,
    kind: &str,
    data: &mut Value,
    at: i64,
) -> Result<(), Error> {
    let token = connections::random_id()?;
    let payload = json!({"connection_id":id,"token":token}).to_string();
    let operation = operation(kind);
    data["status"] = json!("queued");
    data["operation"] = json!(operation);
    data["token"] = json!(token);
    data["queued_at"] = json!(at);
    data["result"] = json!("");
    data["finished_at"] = Value::Null;
    tx.execute(
        "UPDATE inventory_connections SET data=$2 WHERE id=$1",
        &[&id, &data.to_string()],
    )?;
    tx.execute(
        "INSERT INTO rust_jobs(queue_name,kind,payload,available_at) VALUES ('jobs',$1,$2,$3)",
        &[&kind, &payload, &at],
    )?;
    Ok(())
}

fn operation(kind: &str) -> &'static str {
    match kind {
        SCAN | REGISTRY | crate::linux_hosts::SCAN | crate::cluster_scan::KIND => "scan",
        crate::docker_inventory::SSH_KIND => "docker-inventory",
        crate::delivery_discovery::KIND
        | crate::delivery_discovery::CLUSTER
        | crate::delivery_discovery::cloud::KIND => "delivery",
        _ => "discover",
    }
}

fn enqueue_due(db: &mut Client, at: i64, limit: i64) -> Result<usize, Error> {
    let mut tx = db.transaction()?;
    let due=tx.query("SELECT i.id,i.data,i.kind FROM inventory_connections i WHERE data::jsonb->>'native_scan_schedule'='true'
        AND (kind IN ('registry','vm','cluster') OR (kind='repository' AND (data::jsonb->>'target' LIKE '/%' OR data::jsonb->>'target' LIKE 'https://%')
            AND data::jsonb#>>'{last_discovery,status}'='complete'))
        AND CASE WHEN data::jsonb->>'interval' ~ '^[0-9]{1,5}$' THEN (data::jsonb->>'interval')::bigint BETWEEN 1 AND 43200 ELSE false END
        AND CASE WHEN data::jsonb->>'next_at' ~ '^[0-9]{1,18}$' THEN (data::jsonb->>'next_at')::bigint BETWEEN 1 AND $1 ELSE false END
        AND NOT (COALESCE(data::jsonb->>'status','') IN ('queued','running')
            AND CASE WHEN data::jsonb->>'queued_at' ~ '^[0-9]{1,18}$' THEN (data::jsonb->>'queued_at')::bigint > $1-3600 ELSE false END)
        AND NOT EXISTS (SELECT 1 FROM rust_jobs j WHERE j.finished_at IS NULL
             AND j.payload::jsonb->>'connection_id'=i.id AND j.payload::jsonb->>'token'=i.data::jsonb->>'token')
        ORDER BY (data::jsonb->>'next_at')::bigint,id LIMIT $2 FOR UPDATE SKIP LOCKED", &[&at,&limit])?;
    let queued = due.len();
    for row in due {
        let id: String = row.try_get(0)?;
        let mut data = serde_json::from_str(row.try_get::<_, &str>(1)?)?;
        let kind = match row.try_get::<_, &str>(2)? {
            "registry" => REGISTRY,
            "vm" => crate::linux_hosts::SCAN,
            "cluster" => crate::cluster_scan::KIND,
            _ => SCAN,
        };
        enqueue(&mut tx, &id, kind, &mut data, at)?;
    }
    tx.commit()?;
    Ok(queued)
}

pub(crate) fn claim(db: &mut Client, at: i64, only: Option<i64>) -> Result<Option<Job>, Error> {
    let supported = [
        DISCOVER,
        SCAN,
        REGISTRY,
        CLUSTER,
        crate::cluster_scan::KIND,
        "prepare-dependency",
        "verify-dependency",
        "prepare-iac-image",
        "scan-asset",
        crate::linux_hosts::KIND,
        crate::linux_hosts::SCAN,
        crate::vm_packages::KIND,
        crate::docker_base::KIND,
        crate::executables::workflow::KIND,
        crate::delivery_discovery::KIND,
        crate::delivery_discovery::CLUSTER,
        crate::registry_cleanup::KIND,
        crate::delivery_discovery::cloud::KIND,
        crate::kubernetes::discovery::check::KIND,
        crate::docker_inventory::KIND,
        crate::docker_inventory::SSH_KIND,
    ];
    let row = db.query_opt("UPDATE rust_jobs SET lease_until=$2,claimed_at=$1,attempts=attempts+1
        WHERE id=(SELECT id FROM rust_jobs WHERE queue_name='jobs' AND kind=ANY($3)
            AND ($4::bigint IS NULL OR (id=$4 AND kind='verify-dependency'))
            AND available_at<=$1 AND finished_at IS NULL AND (lease_until IS NULL OR lease_until<=$1)
            ORDER BY available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING id,attempts,kind,payload", &[&at,&(at+LEASE),&&supported[..],&only])?;
    let Some(row) = row else { return Ok(None) };
    let payload: Value = serde_json::from_str(row.try_get(3)?)?;
    Ok(Some(Job {
        id: row.try_get(0)?,
        attempt: row.try_get(1)?,
        kind: row.try_get(2)?,
        connection: payload["connection_id"].as_str().unwrap_or_default().into(),
        token: payload["token"].as_str().unwrap_or_default().into(),
        payload,
    }))
}

impl Job {
    pub(crate) fn renew(&self, tx: &mut Transaction<'_>, at: i64) -> Result<bool, Error> {
        Ok(tx.execute(
            "UPDATE rust_jobs SET lease_until=GREATEST(lease_until,$4)
             WHERE id=$1 AND attempts=$2 AND lease_until>$3 AND finished_at IS NULL",
            &[&self.id, &self.attempt, &at, &(at + LEASE)],
        )? == 1)
    }

    pub(crate) fn finish(
        &self,
        tx: &mut Transaction<'_>,
        at: i64,
        failure: Option<&str>,
    ) -> Result<bool, Error> {
        Ok(tx.execute(
            "UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,finished_at=$3,failure=$4
            WHERE id=$1 AND attempts=$2 AND lease_until>$3 AND finished_at IS NULL",
            &[&self.id, &self.attempt, &at, &failure],
        )? == 1)
    }
}

fn inspect_repository(
    db: &mut Client,
    settings: &Value,
) -> Result<(Discovery, Option<crate::remote_git::Checkout>), &'static str> {
    if settings["target"]
        .as_str()
        .and_then(crate::remote_git::origin)
        .is_none()
    {
        return Ok((worker::inspect_checkout(settings)?, None));
    }
    let checkout = crate::remote_git::checkout_postgres(db, settings)?;
    let known = db
        .query(
            "SELECT id FROM assets WHERE kind='repository' AND data::jsonb->>'source_url'=$1
        AND COALESCE(data::jsonb->>'subdirectory','')=COALESCE($2::text,'') ORDER BY id LIMIT 2",
            &[&checkout.origin(), &checkout.scope()],
        )
        .map_err(|_| "Could not read the recorded repository identity.")?
        .into_iter()
        .map(|row| row.try_get(0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "Could not read the recorded repository identity.")?;
    Ok((
        worker::remote_identity(settings, &checkout, known)?,
        Some(checkout),
    ))
}

fn scan(db: &mut Client, connection: &Value) -> Result<Evidence, &'static str> {
    let (discovered, remote) = inspect_repository(db, connection)?;
    if connection["last_discovery"]["status"] != "complete"
        || connection["last_discovery"]["asset_id"] != discovered.id
    {
        return Err("Complete discovery for this repository before scanning.");
    }
    let raw: String = db
        .query_opt(
            "SELECT data FROM assets WHERE id=$1 AND kind='repository'",
            &[&discovered.id],
        )
        .map_err(|_| "Could not read the discovered repository.")?
        .ok_or("The discovered repository no longer exists.")?
        .try_get(0)
        .map_err(|_| "The discovered repository is invalid.")?;
    let asset: Value =
        serde_json::from_str(&raw).map_err(|_| "The discovered repository is invalid.")?;
    let identity = if remote.is_some() {
        "source_url"
    } else {
        "path"
    };
    if asset[identity] != discovered.data[identity]
        || asset["subdirectory"] != discovered.data["subdirectory"]
    {
        return Err("The repository settings changed. Rediscover before scanning.");
    }
    if asset["demo"] == true {
        return Err("This repository requires another scan profile.");
    }
    let path = match &remote {
        Some(checkout) => checkout.path(),
        None => Path::new(
            asset["path"]
                .as_str()
                .ok_or("The discovered repository path is missing.")?,
        ),
    };
    if asset["role"] == "infrastructure" {
        return crate::infrastructure_scan::scan(path, &asset)
            .map(|report| Evidence::Infrastructure(discovered.id, raw, report));
    }
    let (revision, files) = worker::committed_dependencies(path, asset["subdirectory"].as_str())?;
    let timeout = scanner_setting(db)
        .ok()
        .and_then(|raw| scanner::configured_timeout(raw.as_deref()).ok())
        .ok_or("The repository scan timeout is invalid. Check Scanning Settings.")?;
    let report = scanner::scan_project(&files,timeout)
        .map_err(|_|"The scanner could not complete this repository scan. Check Trivy, its vulnerability database and the configured timeout.")?;
    Ok(Evidence::Scan(Scan {
        asset_id: discovered.id,
        asset_data: raw,
        revision,
        report,
    }))
}

pub(crate) fn scan_scheduled_repository(
    db: &mut Client,
    id: &str,
    asset: &Value,
) -> Result<Result<crate::asset_schedules::Evidence, &'static str>, Error> {
    if asset["demo"] == true {
        return Ok(Err(
            "This repository requires a scan profile unavailable in the Rust worker.",
        ));
    }
    let raw: Option<String> = db
        .query_opt(
            "SELECT data FROM inventory_connections WHERE kind='repository'
        AND data::jsonb#>>'{last_discovery,asset_id}'=$1 AND data::jsonb->>'target'=$2
        AND COALESCE(data::jsonb->>'subdirectory','')=COALESCE($3::text,'') ORDER BY id LIMIT 1",
            &[
                &id,
                &asset["source_url"].as_str(),
                &asset["subdirectory"].as_str(),
            ],
        )?
        .map(|row| row.try_get(0))
        .transpose()?;
    let settings = match raw {
        Some(raw) => serde_json::from_str(&raw)?,
        None => {
            json!({"target":asset["path"],"subdirectory":asset["subdirectory"],"last_discovery":{"status":"complete","asset_id":id}})
        }
    };
    Ok(scan(db, &settings).map(|result| match result {
        Evidence::Scan(scan) => {
            crate::asset_schedules::Evidence::Repository(scan.revision, scan.report)
        }
        Evidence::Infrastructure(_, _, report) => {
            crate::asset_schedules::Evidence::Infrastructure(report)
        }
        _ => unreachable!("repository scans always return repository evidence"),
    }))
}

fn process(db: &mut Client, job: &Job) -> Result<&'static str, Error> {
    let connection_kind = match job.kind.as_str() {
        CLUSTER | crate::delivery_discovery::CLUSTER | crate::cluster_scan::KIND => "cluster",
        crate::linux_hosts::KIND
        | crate::linux_hosts::SCAN
        | crate::delivery_discovery::KIND
        | crate::docker_inventory::SSH_KIND => "vm",
        REGISTRY => "registry",
        crate::docker_inventory::KIND => "docker",
        crate::delivery_discovery::cloud::KIND => "cloud",
        _ => "repository",
    };
    let mut tx = db.transaction()?;
    let raw: Option<String> = tx
        .query_opt(
            "SELECT data FROM inventory_connections WHERE id=$1 AND kind=$2 FOR UPDATE",
            &[&job.connection, &connection_kind],
        )?
        .map(|row| row.try_get(0))
        .transpose()?;
    let mut data = raw
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()?
        .unwrap_or(Value::Null);
    let operation = operation(&job.kind);
    let scanning = operation == "scan";
    if job.token.is_empty()
        || data["token"] != job.token
        || data["operation"] != operation
        || !matches!(data["status"].as_str(), Some("queued" | "running"))
    {
        let saved = job.finish(&mut tx, worker::now(), None)?;
        tx.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    }
    let at = worker::now();
    if !job.renew(&mut tx, at)? {
        return Ok("lease_lost");
    }
    data["status"] = json!("running");
    let followup =
        job.kind == crate::linux_hosts::SCAN && data["package_scan"]["token"] == job.token;
    if followup {
        data["package_scan"]["status"] = json!("running");
    }
    let running = data.to_string();
    tx.execute(
        "UPDATE inventory_connections SET data=$2 WHERE id=$1",
        &[&job.connection, &running],
    )?;
    tx.commit()?;
    let mut result = match job.kind.as_str() {
        SCAN => scan(db, &data),
        crate::delivery_discovery::KIND => {
            crate::delivery_discovery::collect(db, &data).map(Evidence::Delivery)
        }
        REGISTRY => crate::registry_scan::scan_postgres(db, &data).map(Evidence::Registry),
        crate::delivery_discovery::CLUSTER => {
            crate::kubernetes::discovery::delivery_postgres(db, &data, &job.connection)
                .map(Evidence::Delivery)
        }
        crate::delivery_discovery::cloud::KIND => {
            crate::delivery_discovery::cloud::collect(db, &data).map(Evidence::Delivery)
        }
        crate::cluster_scan::KIND if crate::cluster_scan::policy(&data).is_err() => {
            Err("Configure registry hosts and a Linux platform before scanning Kubernetes images.")
        }
        CLUSTER | crate::cluster_scan::KIND => {
            crate::kubernetes::discovery::collect_postgres(db, &data).map(Evidence::Cluster)
        }
        crate::linux_hosts::SCAN => crate::linux_hosts::scan(db, &data)
            .map(|(host, report)| Evidence::HostScan(host, report)),
        crate::linux_hosts::KIND => crate::linux_hosts::discover(db, &data).map(Evidence::Host),
        crate::docker_inventory::KIND => {
            crate::docker_inventory::collect(&data).map(Evidence::Docker)
        }
        crate::docker_inventory::SSH_KIND => {
            crate::docker_inventory::collect_ssh(db, &data).map(Evidence::Docker)
        }
        _ => inspect_repository(db, &data).map(|(discovery, _)| Evidence::Discovery(discovery)),
    };
    let mut tx = db.transaction()?;
    let current: Option<String> = tx
        .query_opt(
            "SELECT data FROM inventory_connections WHERE id=$1 AND kind=$2 FOR UPDATE",
            &[&job.connection, &connection_kind],
        )?
        .map(|row| row.try_get(0))
        .transpose()?;
    let at = worker::now();
    if current.as_deref() != Some(&running) {
        let saved = job.finish(&mut tx, at, None)?;
        tx.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    }
    let scanned = match &result {
        Ok(Evidence::Scan(scan)) => Some((&scan.asset_id, &scan.asset_data)),
        Ok(Evidence::Infrastructure(id, raw, _)) => Some((id, raw)),
        _ => None,
    };
    if let Some((id, raw)) = scanned {
        let current: Option<String> = tx
            .query_opt(
                "SELECT data FROM assets WHERE id=$1 AND kind='repository' FOR UPDATE",
                &[&id],
            )?
            .map(|row| row.try_get(0))
            .transpose()?;
        if current.as_deref() != Some(raw) {
            result = Err("Repository evidence changed during the scan. Retry the scan.");
        }
    }
    let mut failure = result.as_ref().err().copied();
    let observed:String=tx.query_one("SELECT to_char(to_timestamp($1::bigint) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",
        &[&at])?.try_get(0)?;
    let mut queued_images = None;
    let (status, note, asset) = match result {
        Ok(Evidence::Registry(report)) => {
            let mut savepoint = tx.transaction()?;
            match crate::registry_scan::record_postgres(&mut savepoint, &report, &observed) {
                Ok(image) => {
                    savepoint.commit()?;
                    (
                        "complete",
                        format!("{} image findings.", report.finding_count()),
                        Some(image),
                    )
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "Registry scan evidence could not be saved.";
                    failure = Some(reason);
                    ("failed", reason.into(), None)
                }
            }
        }
        Ok(Evidence::Cluster(inventory)) => {
            let mut savepoint = tx.transaction()?;
            let result = (|| -> Result<_, Error> {
                let discovery = crate::kubernetes::discovery::record_postgres(
                    &mut savepoint,
                    inventory,
                    &observed,
                )?;
                if job.kind == crate::cluster_scan::KIND {
                    queued_images = Some(crate::cluster_scan::queue_postgres(
                        &mut savepoint,
                        &discovery.scopes,
                        &data,
                    )?);
                }
                Ok(discovery)
            })();
            match result {
                Ok(discovery) => {
                    savepoint.commit()?;
                    (
                        "complete",
                        if let Some(queued) = queued_images {
                            format!(
                                "{} workloads discovered. {queued} image scans queued.",
                                discovery.workloads
                            )
                        } else if discovery.build_traces == 0 {
                            format!("{} workloads discovered.", discovery.workloads)
                        } else {
                            format!(
                                "{} workloads discovered. {} Docker build traces recorded.",
                                discovery.workloads, discovery.build_traces
                            )
                        },
                        discovery.asset_id,
                    )
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "Kubernetes inventory could not be reconciled.";
                    failure = Some(reason);
                    ("failed", reason.into(), None)
                }
            }
        }
        Ok(Evidence::HostScan(host, report)) => {
            let mut savepoint = tx.transaction()?;
            match crate::linux_hosts::record_scan(&mut savepoint, &host, &report, &observed) {
                Ok(()) => {
                    savepoint.commit()?;
                    data["last_discovery"] =
                        json!({"status":"complete","asset_id":host.id,"finished_at":observed});
                    (
                        "complete",
                        format!(
                            "{} findings from the APT package scan.",
                            report.finding_count()
                        ),
                        Some(host.id),
                    )
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "APT scan evidence could not be saved.";
                    failure = Some(reason);
                    ("failed", reason.into(), None)
                }
            }
        }
        Ok(Evidence::Delivery(snapshot)) => {
            let mut savepoint = tx.transaction()?;
            match crate::delivery_discovery::record(
                &mut savepoint,
                &job.connection,
                snapshot,
                &observed,
            ) {
                Ok(note) => {
                    savepoint.commit()?;
                    ("complete", note, None)
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "Delivery candidates could not be saved.";
                    failure = Some(reason);
                    ("failed", reason.into(), None)
                }
            }
        }
        Ok(Evidence::Docker(snapshot)) => {
            let mut savepoint = tx.transaction()?;
            match crate::docker_inventory::record(&mut savepoint, snapshot, &observed) {
                Ok((host, count)) => {
                    savepoint.commit()?;
                    (
                        "complete",
                        crate::docker_inventory::discovery_summary(count),
                        Some(host),
                    )
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "Docker inventory could not be saved.";
                    failure = Some(reason);
                    ("failed", reason.into(), None)
                }
            }
        }
        Ok(Evidence::Host(host)) => {
            let mut savepoint = tx.transaction()?;
            match crate::linux_hosts::record(&mut savepoint, &host, &observed) {
                Ok(()) => {
                    savepoint.commit()?;
                    (
                        "complete",
                        "Linux package inventory collected.".into(),
                        Some(host.id),
                    )
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "Linux inventory could not be saved.";
                    failure = Some(reason);
                    ("failed", reason.into(), None)
                }
            }
        }
        Ok(Evidence::Discovery(discovery)) => {
            tx.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,'repository',$2,$3,$4)
                ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,name=excluded.name,observed_at=excluded.observed_at,
                data=((CASE WHEN jsonb_typeof(assets.data::jsonb)='object' THEN assets.data::jsonb ELSE '{}'::jsonb END) || excluded.data::jsonb)::text",
                &[&discovery.id,&discovery.name,&observed,&discovery.data.to_string()])?;
            (
                "complete",
                "Repository registered.".into(),
                Some(discovery.id),
            )
        }
        Ok(Evidence::Infrastructure(id, raw, report)) => {
            let mut savepoint = tx.transaction()?;
            match crate::infrastructure_scan::record(&mut savepoint, &id, &raw, report, &observed) {
                Ok(count) => {
                    savepoint.commit()?;
                    (
                        "complete",
                        format!("{count} infrastructure declarations and external references."),
                        Some(id),
                    )
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "Infrastructure declarations could not be reconciled.";
                    failure = Some(reason);
                    ("failed", reason.into(), None)
                }
            }
        }
        Ok(Evidence::Scan(scan)) => {
            scanner::record_postgres(
                &mut tx,
                &scan.asset_id,
                &scan.asset_data,
                &scan.revision,
                &scan.report,
                &observed,
            )?;
            (
                "complete",
                format!("{} dependency findings.", scan.report.finding_count()),
                Some(scan.asset_id),
            )
        }
        Err(reason) => ("failed", reason.into(), None),
    };
    if !job.finish(&mut tx, worker::now(), failure)? {
        return Ok("lease_lost");
    }
    let mut record = json!({"status":status,"result":note,"finished_at":observed});
    if let Some(asset) = asset {
        record["asset_id"] = json!(asset);
    }
    if scanning {
        if let Some(queued) = queued_images {
            record["queued_images"] = json!(queued);
        }
        if let Some(reason) = failure {
            record["failure_reason"] = json!(reason);
        }
        if let Some(minutes) = data["interval"]
            .as_i64()
            .filter(|value| (1..=43200).contains(value))
        {
            data["next_at"] = json!(at + minutes * 60);
        }
        if followup {
            for field in ["status", "finished_at", "failure_reason"] {
                data["package_scan"][field] = record[field].clone();
            }
        }
        data["last_scan"] = record;
    } else if operation == "delivery" {
        data["last_delivery"] = record;
    } else if operation == "docker-inventory" {
        if record["asset_id"].is_null() {
            record["asset_id"] = data["last_docker_inventory"]["asset_id"].clone();
        }
        data["last_docker_inventory"] = record;
    } else {
        if matches!(
            job.kind.as_str(),
            crate::linux_hosts::KIND | crate::docker_inventory::KIND
        ) && status == "failed"
            && let Some(previous) = data["last_discovery"]["asset_id"].as_str()
        {
            record["asset_id"] = json!(previous);
        }
        data["last_discovery"] = record;
    }
    data["status"] = json!(status);
    data["result"] = json!(note);
    data["finished_at"] = json!(observed);
    tx.execute(
        "UPDATE inventory_connections SET data=$2 WHERE id=$1",
        &[&job.connection, &data.to_string()],
    )?;
    tx.commit()?;
    Ok(status)
}

fn work(db: &mut Client) -> Result<Option<Outcome>, Error> {
    let Some(job) = claim(db, worker::now(), None)? else {
        return Ok(None);
    };
    let status = match job.kind.as_str() {
        "scan-asset" => crate::asset_schedules::postgres::process(db, &job)?,
        "prepare-iac-image" => crate::iac_preparation::postgres::process(db, &job)?,
        "prepare-dependency" => crate::preparation::postgres::process(db, &job)?,
        "verify-dependency" => crate::independent::postgres::process(db, &job)?,
        crate::vm_packages::KIND => crate::vm_packages::process(db, &job)?,
        crate::docker_base::KIND => crate::docker_base::postgres::process(db, &job)?,
        crate::executables::workflow::KIND => crate::executables::workflow::process(db, &job)?,
        crate::registry_cleanup::KIND => crate::registry_cleanup::process(db, &job)?,
        crate::kubernetes::discovery::check::KIND => {
            crate::kubernetes::discovery::check::process(db, &job)?
        }
        _ => process(db, &job)?,
    };
    Ok(Some(Outcome { id: job.id, status }))
}

pub(crate) fn scan_schedules(db: &mut Client, limit: Option<i64>) -> Result<Value, Error> {
    use crate::queue::scheduler;
    scheduler::run(db, "scan-scheduler", |db| {
        let at = worker::now();
        if let Some(limit) = limit {
            let assets = crate::asset_schedules::postgres::enqueue_due(db, at, limit)?;
            let connections = enqueue_due(db, at, limit - assets as i64)?;
            return Ok(scheduler::scan_counts(assets, connections));
        }
        let connections = enqueue_due(db, at, 8)?;
        let assets = crate::asset_schedules::postgres::enqueue_due(db, at, 20)?;
        Ok(scheduler::scan_counts(assets, connections))
    })
}

fn run_schedulers(db: &mut Client) -> Result<(), Error> {
    use crate::queue::scheduler;
    scan_schedules(db, None)?;
    scheduler::run(
        db,
        "rollout-scheduler",
        crate::rollout_schedule::postgres::run_due,
    )?;
    scheduler::run(db, "release-poller", crate::release_poll::postgres::run_due)?;
    Ok(())
}

pub fn run(dsn: &str, watch: bool) -> Result<(), Error> {
    let mut db = database::postgresql::connect(dsn)?;
    db.batch_execute("SET lock_timeout='10s'; SET statement_timeout='30s'")?;
    if !watch {
        run_schedulers(&mut db)?;
        serde_json::to_writer(io::stdout().lock(), &work(&mut db)?)?;
        writeln!(io::stdout().lock())?;
        return Ok(());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;
    let mut next = Instant::now();
    let worker = queue::worker_id().map_err(io::Error::other)?;
    let host =
        std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_else(|_| "Worker".into());
    while !stop.load(Ordering::Relaxed) {
        if Instant::now() >= next {
            run_schedulers(&mut db)?;
            heartbeat(&mut db, &worker, host.trim(), false)?;
            next = Instant::now() + Duration::from_secs(15);
        }
        if work(&mut db)?.is_none() {
            thread::sleep(Duration::from_millis(250));
        }
    }
    heartbeat(&mut db, &worker, host.trim(), true)?;
    Ok(())
}

fn heartbeat(db: &mut Client, id: &str, host: &str, stopped: bool) -> Result<(), Error> {
    let data = json!({"host":host,"transports":["jobs"],"seen":worker::now(),"stopped":stopped})
        .to_string();
    db.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",&[&id,&data])?;
    Ok(())
}
