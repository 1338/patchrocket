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
    pub(crate) helm_pin: Option<String>,
    pub(crate) argo_kustomize_pin: Option<String>,
    pub(crate) argo_helm_pin: Option<String>,
    pub(crate) canonical_url: Option<String>,
    pub(crate) branch: Option<String>,
    pub(crate) inventory_worker: Option<String>,
    pub(crate) worker_pool: Option<String>,
    pub(crate) scheduled_worker_pool: Option<String>,
    pub(crate) inventory_token: Option<String>,
    pub(crate) merge_schedule: Option<String>,
    pub(crate) schedule_revision: Option<String>,
    #[serde(default)]
    pub(crate) interval: String,
    #[serde(default)]
    pub(crate) timeout: String,
    pub(crate) from: Option<String>,
    #[serde(default)]
    pub(crate) image: String,
    #[serde(default)]
    pub(crate) network: String,
    #[serde(default)]
    pub(crate) _token: String,
}

pub(crate) struct Job {
    queue: String,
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
            "path":data["target"],"status":data["status"],"error":(data["status"]=="failed").then_some(&data["result"]),"inventory_token":data["token"],
            "asset":data["last_discovery"]["asset_id"],"inventory_worker":data["inventory_worker"],"scheduled_worker_pool":data["scheduled_worker_pool"],"subdirectory":data["subdirectory"],"interval":data["interval"],"credential":data["credential"],"role":data["role"],"infra_context":data["infra_context"],"canonical_url":data["canonical_url"],"branch":data["branch"],"editable":data["editable"],"merge_window":data["merge_window"],"helm_pin":data["helm_pin"],"argo_kustomize_pin":data["argo_kustomize_pin"],"argo_helm_pin":data["argo_helm_pin"]}));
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
        Some("invalid-argo-kustomize-pin") => {
            "Choose a saved source repository, Kubernetes context, workload, and Application file in scope."
        }
        Some(connections::argo_helm::INVALID) => connections::argo_helm::HELP,
        Some("invalid") => {
            "Enter an absolute checkout path or managed HTTPS URL, a valid interval, and safe repository-relative scope."
        }
        Some("invalid-merge-window") => {
            "Choose an available maintenance schedule and review its revision."
        }
        Some("invalid-branch") => "Enter a valid Git branch name.",
        Some("invalid-editable") => "Choose PHP files below src/ for compatibility repair.",
        Some("invalid-inventory-worker") => "Choose a recently recorded inventory worker.",
        Some("invalid-worker-pool") => "Choose a saved worker pool.",
        Some("inventory-worker-busy") => {
            "Wait for queued repository work to finish before changing its inventory worker."
        }
        Some("inventory-canceled") => "Queued repository work canceled.",
        Some("inventory-cancel-unavailable") => {
            "Only repository work that has never been claimed can be canceled here."
        }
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
        "form_encoding":"urlencoded","worker":worker,"queue_available":true,"repository_test_available":true,"infrastructure_available":true,"maintenance_schedules":crate::maintenance_schedules::list(&crate::database::read::Connection::borrowed_postgres(db),false)?}),
    )
}

pub(crate) fn scanner_setting(db: &mut Client) -> Result<Option<String>, postgres::Error> {
    db.query_opt("SELECT data FROM operator_settings WHERE id='scanner'", &[])?
        .map(|row| row.try_get(0))
        .transpose()
}

fn audit_pin_mapping(
    tx: &mut Transaction<'_>,
    actor: &str,
    kind: &str,
    evidence: Option<Value>,
) -> Result<(), Error> {
    if let Some(evidence) = evidence {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
            &[
                &connections::random_id()?,
                &kind,
                &actor,
                &worker::now(),
                &evidence.to_string(),
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn save_setting(
    tx: &mut Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<(&'static str, Option<String>), Error> {
    if form.action == "worker" {
        let image = form.image.trim();
        let network = form.network.trim();
        if !crate::preparation::valid_worker(image, network) {
            return Ok(("invalid-worker", None));
        }
        crate::operational_audit::save_runtime_postgres(
            tx,
            "worker",
            &json!({"image":image,"network":network}),
            actor,
        )?;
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
        crate::operational_audit::save_runtime_postgres(
            tx,
            "scanner",
            &json!({"timeout":timeout}),
            actor,
        )?;
        return Ok(("scanner-saved", None));
    }
    let pool = matches!(form.action.as_str(), "discover" | "scan")
        .then(|| form.worker_pool.as_deref().filter(|pool| !pool.is_empty()))
        .flatten();
    if matches!(form.action.as_str(), "save" | "save-only" | "scan") || pool.is_some() {
        crate::worker_pools::lock_catalog(tx)?;
    }
    let current=tx.query_opt("SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='repository' AND (data::jsonb->>'target' LIKE '/%' OR data::jsonb->>'target' LIKE 'https://%') FOR UPDATE",
        &[&form.id])?;
    if current.is_none() && !form.id.is_empty() {
        return Ok(("missing", None));
    }
    let mut data: Value = current
        .as_ref()
        .map(|row| serde_json::from_str(row.get::<_, &str>(1)))
        .transpose()?
        .unwrap_or_else(|| json!({}));
    if !data.is_object() {
        return Ok(("invalid", None));
    }
    if form.action == "cancel-inventory" && current.is_some() {
        let Some(token) = connections::cancellation_token(&data, form.inventory_token.as_deref())
        else {
            return Ok(("inventory-cancel-unavailable", Some(form.id.clone())));
        };
        let now = worker::now();
        let job = tx.query_opt(
            "UPDATE rust_jobs SET finished_at=$3 WHERE finished_at IS NULL AND attempts=0 AND lease_until IS NULL
             AND kind IN ('discover-repository','scan-repository')
             AND payload::jsonb->>'connection_id'=$1 AND payload::jsonb->>'token'=$2
             RETURNING id, queue_name",
            &[&form.id, &token, &now],
        )?;
        let Some(job) = job else {
            return Ok(("inventory-cancel-unavailable", Some(form.id.clone())));
        };
        let evidence = connections::canceled_inventory(
            &form.id,
            &mut data,
            now,
            job.try_get(0)?,
            job.try_get(1)?,
        );
        tx.execute(
            "UPDATE inventory_connections SET data=$2 WHERE id=$1",
            &[&form.id, &data.to_string()],
        )?;
        audit_pin_mapping(tx, actor, "repository_inventory_canceled", Some(evidence))?;
        return Ok(("inventory-canceled", Some(form.id.clone())));
    }
    if form.action == "remove" && current.is_some() {
        if let Some(status) = queue::repository_placement_feedback(
            &crate::database::read::Connection::borrowed_generic(tx),
            &form.id,
            &data["inventory_worker"],
            None,
        )? {
            return Ok((status, Some(form.id.clone())));
        }
        audit_pin_mapping(
            tx,
            actor,
            crate::operational_audit::HELM_MAPPING,
            crate::iac_preparation::helm_mapping_change(
                &form.id,
                &data,
                &Value::Null,
                &Value::Null,
            ),
        )?;
        audit_pin_mapping(
            tx,
            actor,
            crate::operational_audit::ARGO_KUSTOMIZE_MAPPING,
            crate::iac_preparation::pin_mapping_change(
                "argo_kustomize_pin",
                &form.id,
                &data,
                &Value::Null,
                &Value::Null,
            ),
        )?;
        audit_pin_mapping(
            tx,
            actor,
            crate::operational_audit::ARGO_HELM_MAPPING,
            crate::iac_preparation::pin_mapping_change(
                "argo_helm_pin",
                &form.id,
                &data,
                &Value::Null,
                &Value::Null,
            ),
        )?;
        tx.execute("DELETE FROM inventory_connections WHERE id=$1", &[&form.id])?;
        return Ok(("removed", None));
    }
    let at = worker::now();
    let save_only = form.action == "save-only"
        && (form.id.is_empty() || data["setup_saved_at"].as_i64().is_some_and(|at| at > 0));
    let save = form.action == "save" || save_only;
    if (!save || save_only)
        && matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|queued| at.saturating_sub(queued) < LEASE)
    {
        return Ok(("pending", Some(form.id.clone())));
    }
    let id = if save {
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
        let branch = if remote {
            form.branch
                .as_deref()
                .or(data["branch"].as_str())
                .unwrap_or_default()
                .trim()
        } else {
            ""
        };
        let branch = branch.to_owned();
        if !branch.is_empty() && !crate::remote_git::valid_tracking_branch(&branch) {
            return Ok(("invalid-branch", None));
        }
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
                || remote && (credential.is_empty() || crate::secrets::valid_reference(credential)))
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
        let helm_pin = match crate::iac_preparation::helm_mapping(
            form.helm_pin.as_deref(),
            &data["helm_pin"],
            role == "infrastructure",
            scope,
        ) {
            Ok(mapping) => mapping,
            Err(status) => return Ok((status, Some(id))),
        };
        let argo = match crate::iac_preparation::argo_kustomize_mapping(
            form.argo_kustomize_pin.as_deref(),
            &data["argo_kustomize_pin"],
            role == "infrastructure",
            scope,
            &context,
            &id,
        ) {
            Ok(mapping) => mapping,
            Err(status) => return Ok((status, Some(id))),
        };
        if let Some(source) = argo["source_connection"].as_str() {
            let exists: bool = tx.query_one(
                "SELECT EXISTS(SELECT 1 FROM inventory_connections WHERE id=$1 AND kind='repository'
                                 AND (data::jsonb->>'target' LIKE '/%' OR data::jsonb->>'target' LIKE 'https://%'))",
                &[&source],
            )?.get(0);
            if !exists {
                return Ok(("invalid-argo-kustomize-pin", Some(id)));
            }
        }
        let argo_helm = match connections::argo_helm::setting(
            form.argo_helm_pin.as_deref(),
            &data["argo_helm_pin"],
            role == "infrastructure",
            scope,
            &context,
            &id,
        ) {
            Ok(mapping) => mapping,
            Err(status) => return Ok((status, Some(id))),
        };
        if !connections::argo_helm::valid_sources(
            &crate::database::read::Connection::borrowed_generic(tx),
            &argo_helm,
        )? {
            return Ok((connections::argo_helm::INVALID, Some(id)));
        }

        let scope = (!scope.is_empty()).then_some(scope);
        let reference = remote.then_some(credential);
        let worker = form
            .inventory_worker
            .as_deref()
            .or(data["inventory_worker"].as_str())
            .filter(|value| !value.is_empty());
        if let Some(status) = queue::repository_placement_feedback(
            &crate::database::read::Connection::borrowed_generic(tx),
            &id,
            &data["inventory_worker"],
            worker,
        )? {
            return Ok((status, Some(id)));
        }
        let worker = json!(worker);
        let previous_worker = data["inventory_worker"].clone();
        let previous_pool = data["scheduled_worker_pool"].clone();
        let selected_pool = form
            .scheduled_worker_pool
            .as_deref()
            .or(previous_pool.as_str())
            .filter(|pool| !pool.is_empty());
        if let Some(status) = crate::worker_pools::scan_pool_feedback(
            &crate::database::read::Connection::borrowed_generic(tx),
            &id,
            previous_pool.as_str(),
            selected_pool,
        )? {
            return Ok((status, Some(id)));
        }
        if data["target"] != path
            || data["inventory_worker"] != worker
            || data["subdirectory"] != json!(scope)
            || data["credential"] != json!(reference)
            || data["role"] != role
            || data["infra_context"] != context
            || data["helm_pin"] != helm_pin
            || data["argo_kustomize_pin"] != argo
            || data["argo_helm_pin"] != argo_helm
            || data["canonical_url"] != canonical
            || data["branch"].as_str().unwrap_or_default() != branch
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
        if let Some(selected) = form
            .merge_schedule
            .as_deref()
            .filter(|value| *value != "keep")
        {
            let Ok(window) = crate::maintenance_schedules::repository_selection(
                &crate::database::read::Connection::borrowed_generic(tx),
                selected,
                form.schedule_revision.as_deref(),
                at,
            ) else {
                return Ok(("invalid-merge-window", Some(id)));
            };
            if data["merge_window"] != window {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'repository_merge_window',$2,$3,$4)",
                    &[&connections::random_id()?, &actor, &at, &json!({"connection":id,"name":name,"window":window}).to_string()],
                )?;
                data["merge_window"] = window;
            }
        }
        let argo_audit = crate::iac_preparation::pin_mapping_change(
            "argo_kustomize_pin",
            &id,
            &data,
            &argo,
            &json!(context),
        );
        let argo_helm_audit = crate::iac_preparation::pin_mapping_change(
            "argo_helm_pin",
            &id,
            &data,
            &argo_helm,
            &json!(context),
        );
        let helm_audit =
            crate::iac_preparation::helm_mapping_change(&id, &data, &helm_pin, &json!(context));
        data["target"] = json!(path);
        data["inventory_worker"] = worker;
        data["credential"] = json!(reference);
        data["subdirectory"] = json!(scope);
        data["role"] = json!(role);
        data["infra_context"] = json!(context);
        data["helm_pin"] = helm_pin;
        data["argo_kustomize_pin"] = argo;
        data["argo_helm_pin"] = argo_helm;
        data["branch"] = json!((!branch.is_empty()).then_some(branch));
        data["canonical_url"] = json!(canonical);
        data["interval"] = json!(interval);
        data["next_at"] = json!(if interval > 0 { at + interval * 60 } else { 0 });
        data["scheduled_worker_pool"] = json!(selected_pool);
        // Older schedulers select only native_scan_schedule=true.
        data["native_scan_schedule"] = json!(selected_pool.is_none());
        if save_only {
            data["setup_saved_at"] = json!(at);
        }
        tx.execute(
            "INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'repository',$2,$3)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data",
            &[&id, &name, &data.to_string()],
        )?;
        if previous_worker != data["inventory_worker"] {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'repository_inventory_worker',$2,$3,$4)",
                &[&connections::random_id()?, &actor, &at, &json!({"connection":id,"name":name,"before":previous_worker,"after":data["inventory_worker"]}).to_string()],
            )?;
        }
        if previous_pool != data["scheduled_worker_pool"] {
            audit_pin_mapping(
                tx,
                actor,
                "repository_scan_pool_changed",
                Some(json!({
                    "connection":id,"name":name,"before":previous_pool,"after":data["scheduled_worker_pool"],
                })),
            )?;
        }
        audit_pin_mapping(
            tx,
            actor,
            crate::operational_audit::HELM_MAPPING,
            helm_audit,
        )?;
        audit_pin_mapping(
            tx,
            actor,
            crate::operational_audit::ARGO_KUSTOMIZE_MAPPING,
            argo_audit,
        )?;
        audit_pin_mapping(
            tx,
            actor,
            crate::operational_audit::ARGO_HELM_MAPPING,
            argo_helm_audit,
        )?;
        id
    } else if current.is_some() && matches!(form.action.as_str(), "discover" | "scan") {
        form.id.clone()
    } else {
        return Ok(("invalid", None));
    };
    if save_only {
        return Ok(("saved-for-setup", Some(id)));
    }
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
    let pool = pool
        .or_else(|| {
            if kind == SCAN {
                data["scheduled_worker_pool"].as_str()
            } else {
                None
            }
        })
        .map(str::to_owned);
    if let Some(pool) = pool.as_deref()
        && crate::worker_pools::pool_name(
            &crate::database::read::Connection::borrowed_generic(tx),
            pool,
        )?
        .is_none()
    {
        return Ok(("invalid-worker-pool", Some(id)));
    }
    let job = enqueue_in(tx, &id, kind, &mut data, at, pool.as_deref())?;
    if kind == SCAN
        && let Some(asset) = connections::discovered_asset(&data)
    {
        crate::asset_schedules::postgres::audit_scan(tx, asset, job, actor, at, "queued", true)?;
    }
    Ok((
        if kind == SCAN {
            "scan-queued"
        } else {
            "queued"
        },
        Some(id),
    ))
}

pub(crate) fn retry_scan(
    tx: &mut Transaction<'_>,
    id: &str,
    at: i64,
    actor: &str,
) -> Result<bool, Error> {
    crate::worker_pools::lock_catalog(tx)?;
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
        || (data["native_scan_schedule"] != true && !data["scheduled_worker_pool"].is_string())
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
    let pool = connections::retry_scan_pool(&data).map(str::to_owned);
    if let Some(pool) = pool.as_deref()
        && crate::worker_pools::pool_name(
            &crate::database::read::Connection::borrowed_generic(tx),
            pool,
        )?
        .is_none()
    {
        return Ok(false);
    }
    let original = data["last_scan"]["job_id"].as_i64();
    let job = enqueue_in(tx, id, kind, &mut data, at, pool.as_deref())?;
    if kind == SCAN
        && let Some(original) = original
    {
        tx.execute(
            "UPDATE rust_jobs SET payload=(payload::jsonb || jsonb_build_object('retry_of',$2::bigint))::text WHERE id=$1",
            &[&job, &original],
        )?;
    }
    if kind == crate::cluster_scan::KIND && pool.is_some() {
        crate::worker_pools::audit_inventory_postgres(
            tx,
            crate::cluster_settings::POOL_AUDIT,
            id,
            job,
            actor,
            at,
            "queued",
        )?;
    }
    if kind == REGISTRY && pool.is_some() {
        crate::worker_pools::audit_inventory_postgres(
            tx,
            crate::registry_settings::POOL_SCAN_AUDIT,
            id,
            job,
            actor,
            at,
            "queued",
        )?;
    }
    if matches!(kind, SCAN | crate::linux_hosts::SCAN)
        && let Some(asset) = connections::discovered_asset(&data)
    {
        crate::asset_schedules::postgres::audit_scan(tx, asset, job, actor, at, "queued", true)?;
    }
    Ok(true)
}

pub(crate) fn enqueue(
    tx: &mut Transaction<'_>,
    id: &str,
    kind: &str,
    data: &mut Value,
    at: i64,
) -> Result<i64, Error> {
    enqueue_in(tx, id, kind, data, at, None)
}

pub(crate) fn enqueue_in(
    tx: &mut Transaction<'_>,
    id: &str,
    kind: &str,
    data: &mut Value,
    at: i64,
    pool: Option<&str>,
) -> Result<i64, Error> {
    let token = connections::random_id()?;
    let mut payload = json!({"connection_id":id,"token":token});
    if let Some(pool) = pool {
        payload["worker_pool"] = json!(pool);
    }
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
    let transport = pool
        .map(crate::worker_pools::transport)
        .unwrap_or_else(|| queue::repository_queue(data["inventory_worker"].as_str()));
    Ok(queue::enqueue_postgres(
        tx,
        &transport,
        kind,
        &payload.to_string(),
        at,
    )?)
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
    crate::worker_pools::lock_catalog(&mut tx)?;
    let due=tx.query("SELECT i.id,i.data,i.kind FROM inventory_connections i
        WHERE ((i.data::jsonb->>'native_scan_schedule'='true'
                 AND i.data::jsonb->>'scheduled_worker_pool' IS NULL)
               OR (i.kind IN ('repository','registry','cluster') AND EXISTS (
                   SELECT 1 FROM operator_settings p WHERE p.id='worker-pools'
                   AND (p.data::jsonb->'pools') ? (i.data::jsonb->>'scheduled_worker_pool')
               )))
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
        let mut data: Value = serde_json::from_str(row.try_get::<_, &str>(1)?)?;
        let kind = match row.try_get::<_, &str>(2)? {
            "registry" => REGISTRY,
            "vm" => crate::linux_hosts::SCAN,
            "cluster" => crate::cluster_scan::KIND,
            _ => SCAN,
        };
        let pool = data["scheduled_worker_pool"].as_str().map(str::to_owned);
        let job = enqueue_in(&mut tx, &id, kind, &mut data, at, pool.as_deref())?;
        if kind == REGISTRY && pool.is_some() {
            crate::worker_pools::audit_inventory_postgres(
                &mut tx,
                crate::registry_settings::POOL_SCAN_AUDIT,
                &id,
                job,
                "scheduler",
                at,
                "queued",
            )?;
        }
        if kind == crate::cluster_scan::KIND && pool.is_some() {
            crate::worker_pools::audit_inventory_postgres(
                &mut tx,
                crate::cluster_settings::POOL_AUDIT,
                &id,
                job,
                "scheduler",
                at,
                "queued",
            )?;
        }
        if matches!(kind, SCAN | crate::linux_hosts::SCAN)
            && let Some(asset) = connections::discovered_asset(&data)
        {
            crate::asset_schedules::postgres::audit_scan(
                &mut tx,
                asset,
                job,
                "scheduler",
                at,
                "queued",
                false,
            )?;
        }
    }
    tx.commit()?;
    Ok(queued)
}

pub(crate) fn claim(
    db: &mut Client,
    queue: &str,
    at: i64,
    only: Option<i64>,
) -> Result<Option<Job>, Error> {
    claim_transports(db, &[queue], at, only)
}

pub(crate) fn claim_transports(
    db: &mut impl postgres::GenericClient,
    transports: &[&str],
    at: i64,
    only: Option<i64>,
) -> Result<Option<Job>, Error> {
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
        crate::publication::scheduled::KIND,
        crate::publication::grouped::KIND,
        crate::publication::placed::KIND,
        crate::publication::placed::CHECK_KIND,
        crate::release_poll::KIND,
        crate::ansible_inventory::placed::KIND,
        crate::kubernetes::ROLLOUT_JOB,
        crate::console_changes::inventory::dnf::execution::KIND,
        crate::console_changes::inventory::archive::observe::KIND,
        crate::console_changes::inventory::archive::activate::KIND,
        crate::console_changes::inventory::archive::staging::KIND,
        crate::deployment::placed_observation::KIND,
        crate::rollout_schedule::placed::KIND,
        crate::deployment::placed_rollback::KIND,
        crate::deployment::placed_staging::KIND,
        crate::vm_packages::KIND,
        crate::docker_base::KIND,
        crate::executables::workflow::KIND,
        crate::delivery_discovery::KIND,
        crate::delivery_discovery::CLUSTER,
        crate::registry_cleanup::KIND,
        crate::delivery_discovery::cloud::KIND,
        crate::kubernetes::discovery::check::KIND,
        crate::kubernetes::discovery::check::POOL_KIND,
        crate::kubernetes::discovery::check::POOL_CLUSTER_KIND,
        crate::docker_inventory::KIND,
        crate::docker_inventory::SSH_KIND,
    ];
    let row = db.query_opt("UPDATE rust_jobs SET lease_until=$2,claimed_at=$1,attempts=attempts+1
        WHERE id=(SELECT id FROM rust_jobs WHERE queue_name=ANY($5) AND kind=ANY($3)
            AND ($4::bigint IS NULL OR (id=$4 AND kind='verify-dependency'))
            AND available_at<=$1 AND finished_at IS NULL AND (lease_until IS NULL OR lease_until<=$1)
            ORDER BY array_position($5,queue_name),available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING id,attempts,kind,payload,queue_name", &[&at,&(at+LEASE),&&supported[..],&only,&transports])?;
    let Some(row) = row else { return Ok(None) };
    let payload: Value = serde_json::from_str(row.try_get(3)?)?;
    Ok(Some(Job {
        queue: row.try_get(4)?,
        id: row.try_get(0)?,
        attempt: row.try_get(1)?,
        kind: row.try_get(2)?,
        connection: payload["connection_id"].as_str().unwrap_or_default().into(),
        token: payload["token"].as_str().unwrap_or_default().into(),
        payload,
    }))
}

impl Job {
    pub(crate) fn attempt(&self) -> i64 {
        self.attempt
    }

    pub(crate) fn transport(&self) -> &str {
        &self.queue
    }

    pub(crate) fn renew(&self, tx: &mut Transaction<'_>, at: i64) -> Result<bool, Error> {
        Ok(tx.execute(
            "UPDATE rust_jobs SET lease_until=GREATEST(lease_until,$4)
             WHERE id=$1 AND attempts=$2 AND lease_until>$3 AND finished_at IS NULL AND queue_name=$5",
            &[&self.id, &self.attempt, &at, &(at + LEASE), &self.queue],
        )? == 1)
    }

    pub(crate) fn defer(
        &self,
        tx: &mut Transaction<'_>,
        at: i64,
        available_at: i64,
    ) -> Result<bool, Error> {
        Ok(tx.execute(
            "UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,available_at=$4
             WHERE id=$1 AND attempts=$2 AND lease_until>$3 AND finished_at IS NULL AND queue_name=$5",
            &[&self.id, &self.attempt, &at, &available_at, &self.queue],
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
            WHERE id=$1 AND attempts=$2 AND lease_until>$3 AND finished_at IS NULL AND queue_name=$5",
            &[&self.id, &self.attempt, &at, &failure, &self.queue],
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
        AND COALESCE(data::jsonb->>'subdirectory','')=COALESCE($2::text,'') AND COALESCE(data::jsonb->>'branch','')=COALESCE($3::text,'') ORDER BY id LIMIT 2",
            &[&checkout.origin(), &checkout.scope(), &crate::remote_git::configured_branch(settings)],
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
    let report = scanner::scan_project(&files, timeout).map_err(|error| {
        scanner::execution_issue(error.as_ref(), scanner::REPOSITORY_SCAN_FAILURE)
    })?;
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
    payload: &Value,
    transport: &str,
) -> Result<Result<crate::asset_schedules::Evidence, &'static str>, Error> {
    if asset["demo"] == true {
        return Ok(Err(
            "This repository requires a scan profile unavailable in the Rust worker.",
        ));
    }
    let settings = match crate::asset_schedules::repository_scan_settings(
        &crate::database::read::Connection::borrowed_postgres(db),
        id,
        asset,
        payload,
        transport,
    )? {
        Ok(settings) => settings,
        Err(reason) => return Ok(Err(reason)),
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
        || job.kind == crate::docker_inventory::KIND
            && crate::queue::repository_queue(data["inventory_worker"].as_str()) != job.transport()
        || !matches!(data["status"].as_str(), Some("queued" | "running"))
    {
        let at = worker::now();
        let saved = job.finish(&mut tx, at, None)?;
        if saved {
            audit_connection_outcome(&mut tx, job, at, "superseded", "")?;
        }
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
    let evidence_started_at = worker::now_millis();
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
        if saved {
            audit_connection_outcome(&mut tx, job, at, "superseded", "")?;
        }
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
                        (&job.connection, job.id),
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
                            "{} findings from the Linux package scan.",
                            report.finding_count()
                        ),
                        Some(host.id),
                    )
                }
                Err(_) => {
                    savepoint.rollback()?;
                    let reason = "Linux package scan evidence could not be saved.";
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
                    data["boot_observation"] =
                        crate::linux_hosts::boot_observation(&host, evidence_started_at, &observed);
                    crate::vm_packages::record_reboot_postgres(
                        &mut tx,
                        &host.id,
                        &data["boot_observation"],
                    )?;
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
        if job.kind == SCAN {
            record["job_id"] = json!(job.id);
        }
        if job.kind == crate::linux_hosts::SCAN
            && !followup
            && connections::discovered_asset(&data).is_some()
        {
            record["job_id"] = json!(job.id);
        }
        if let Some(queued) = queued_images {
            record["queued_images"] = json!(queued);
            record["job_id"] = json!(job.id);
        }
        if let Some(reason) = failure {
            record["failure_reason"] = json!(reason);
            if job.kind == crate::linux_hosts::SCAN
                && let Some(id) = data["last_discovery"]["asset_id"].as_str()
            {
                tx.execute(
                    "UPDATE assets SET data=(data::jsonb || jsonb_build_object('scan_attempted_at',$2::text,'scan_outcome','failed'))::text
                     WHERE id=$1 AND kind='linux' AND data::jsonb->>'ssh_alias'=$3
                     AND coalesce(data::jsonb->>'scan_attempted_at','')<=$2",
                    &[&id, &observed, &data["target"].as_str()],
                )?;
                record["asset_id"] = json!(id);
            }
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
        if job.payload["worker_pool"].is_string() {
            record["worker_pool"] = job.payload["worker_pool"].clone();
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
    audit_connection_outcome(&mut tx, job, at, status, &note)?;
    tx.commit()?;
    Ok(status)
}

fn audit_connection_outcome(
    tx: &mut Transaction<'_>,
    job: &Job,
    at: i64,
    status: &str,
    note: &str,
) -> Result<(), Error> {
    if job.kind == crate::delivery_discovery::cloud::KIND {
        return crate::delivery_discovery::cloud::audit_postgres(
            tx,
            &job.connection,
            job.id,
            "worker",
            at,
            status,
            note,
        );
    }
    if job.kind == crate::linux_hosts::KIND {
        return crate::linux_hosts::audit_inventory_postgres(
            tx,
            "worker",
            at,
            &crate::linux_hosts::inventory_audit_data(&job.connection, job.id, status, note),
        );
    }
    if matches!(
        job.kind.as_str(),
        CLUSTER | crate::cluster_scan::KIND | crate::delivery_discovery::CLUSTER
    ) {
        return crate::worker_pools::audit_inventory_postgres(
            tx,
            crate::cluster_settings::POOL_AUDIT,
            &job.connection,
            job.id,
            "worker",
            at,
            status,
        );
    }
    if job.kind == REGISTRY {
        return crate::worker_pools::audit_inventory_postgres(
            tx,
            crate::registry_settings::POOL_SCAN_AUDIT,
            &job.connection,
            job.id,
            "worker",
            at,
            status,
        );
    }
    if matches!(job.kind.as_str(), SCAN | crate::linux_hosts::SCAN)
        && let Some(event) = tx.query_opt(
            "SELECT data::jsonb->>'asset',kind FROM operational_audit WHERE kind IN ('on_demand_asset_scan','scheduled_asset_scan')
             AND data::jsonb->>'job'=$1 AND data::jsonb->>'outcome'='queued'",
            &[&job.id.to_string()],
        )?
    {
        let asset: String = event.try_get(0)?;
        let kind: &str = event.try_get(1)?;
        crate::asset_schedules::postgres::audit_scan(
            tx, &asset, job.id, "worker", at, status, kind == "on_demand_asset_scan",
        )?;
    }
    Ok(())
}

fn work(db: &mut Client, installation_id: &str) -> Result<Option<Outcome>, Error> {
    let directed = queue::installation_queue(installation_id);
    let docker_directed = queue::docker_request_queue(Some(installation_id));
    let mut tx = db.transaction()?;
    crate::worker_pools::lock_catalog(&mut tx)?;
    let pool = crate::worker_pools::member_transport(
        &crate::database::read::Connection::borrowed_generic(&mut tx),
        installation_id,
    )?;
    let transports = queue::worker_transports(&directed, &docker_directed, pool.as_deref());
    let mut job = claim_transports(&mut tx, &transports, worker::now(), None)?;
    if let Some(job) = job
        .as_mut()
        .filter(|job| job.transport().starts_with("worker-pool:"))
    {
        job.payload["worker_installation"] = json!(installation_id);
        tx.execute(
            "UPDATE rust_jobs SET payload=$2 WHERE id=$1",
            &[&job.id, &job.payload.to_string()],
        )?;
    }
    tx.commit()?;
    let Some(job) = job else {
        return Ok(None);
    };
    let status = match job.kind.as_str() {
        "scan-asset" => crate::asset_schedules::postgres::process(db, &job)?,
        "prepare-iac-image" => crate::iac_preparation::postgres::process(db, &job)?,
        "prepare-dependency" => crate::preparation::postgres::process(db, &job)?,
        "verify-dependency" => crate::independent::postgres::process(db, &job)?,
        crate::publication::scheduled::KIND => crate::publication::scheduled::postgres(db, &job)?,
        crate::publication::grouped::KIND => crate::publication::grouped::postgres(db, &job)?,
        crate::publication::placed::KIND => crate::publication::placed::postgres(db, &job)?,
        crate::publication::placed::CHECK_KIND => {
            crate::publication::placed::check_postgres(db, &job)?
        }
        crate::ansible_inventory::placed::KIND => {
            crate::ansible_inventory::placed::postgres(db, &job)?
        }
        crate::release_poll::KIND => crate::release_poll::postgres::process(db, &job)?,
        crate::kubernetes::ROLLOUT_JOB => crate::kubernetes::postgres::process_rollout(db, &job)?,
        crate::rollout_schedule::placed::KIND => {
            crate::rollout_schedule::placed::postgres(db, &job)?
        }
        crate::deployment::placed_rollback::KIND => {
            crate::deployment::placed_rollback::postgres(db, &job)?
        }
        crate::deployment::placed_staging::KIND => {
            crate::deployment::placed_staging::postgres(db, &job)?
        }
        crate::deployment::placed_observation::KIND => {
            crate::deployment::placed_observation::postgres(db, &job)?
        }
        crate::console_changes::inventory::archive::staging::KIND => {
            crate::console_changes::inventory::archive::staging::postgres(db, &job)?
        }
        crate::console_changes::inventory::archive::activate::KIND => {
            crate::console_changes::inventory::archive::activate::postgres(db, &job)?
        }
        crate::console_changes::inventory::archive::observe::KIND => {
            crate::console_changes::inventory::archive::observe::postgres(db, &job)?
        }
        crate::console_changes::inventory::dnf::execution::KIND => {
            crate::console_changes::inventory::dnf::execution::jobs::postgres(db, &job)?
        }
        crate::vm_packages::KIND => crate::vm_packages::process(db, &job)?,
        crate::docker_base::KIND => crate::docker_base::postgres::process(db, &job)?,
        crate::executables::workflow::KIND => crate::executables::workflow::process(db, &job)?,
        crate::registry_cleanup::KIND => crate::registry_cleanup::process(db, &job)?,
        crate::kubernetes::discovery::check::KIND
        | crate::kubernetes::discovery::check::POOL_KIND
        | crate::kubernetes::discovery::check::POOL_CLUSTER_KIND => {
            crate::kubernetes::discovery::check::process(db, &job, installation_id)?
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

fn run_schedulers(db: &mut Client, installation: &str) -> Result<(), Error> {
    use crate::queue::scheduler;
    scan_schedules(db, None)?;
    if let Some(req) =
        crate::campaigns::due(&crate::database::read::Connection::borrowed_postgres(db))?
        && let Err(error) = crate::campaigns::postgres(db, &req, "fleet-scheduler")
    {
        eprintln!("Fleet preparation was held: {error}");
    }
    scheduler::run(db, "rollout-scheduler", |db| {
        crate::rollout_schedule::postgres::run_due_for(db, Some(installation))
    })?;
    scheduler::run(
        db,
        "release-poller",
        crate::release_poll::postgres::enqueue_due,
    )?;
    crate::release_poll::postgres::process_next(db)?;
    Ok(())
}

pub fn run(dsn: &str, watch: bool) -> Result<(), Error> {
    let mut db = database::postgresql::connect(dsn)?;
    db.batch_execute("SET lock_timeout='10s'; SET statement_timeout='30s'")?;
    let worker = queue::worker_id().map_err(io::Error::other)?;
    let host =
        std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_else(|_| "Worker".into());
    let host = host.trim();
    let installation_id = queue::installation_id(std::path::Path::new("var/worker-id"))?;
    if !watch {
        heartbeat(&mut db, &worker, host, &installation_id, false)?;
        let result = (|| {
            run_schedulers(&mut db, &installation_id)?;
            let job = work(&mut db, &installation_id)?;
            let mut stdout = io::stdout().lock();
            serde_json::to_writer(&mut stdout, &job)?;
            writeln!(stdout)?;
            Ok(())
        })();
        return result.and(heartbeat(&mut db, &worker, host, &installation_id, true));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;
    let mut next = Instant::now();
    let mut heartbeat_db = database::postgresql::connect(dsn)?;
    heartbeat_db.batch_execute("SET lock_timeout='2s'; SET statement_timeout='5s'")?;
    heartbeat(&mut db, &worker, host, &installation_id, false)?;
    let result = queue::while_heartbeating(
        || {
            if heartbeat(&mut heartbeat_db, &worker, host, &installation_id, false).is_err() {
                eprintln!("Could not update the PostgreSQL worker heartbeat.");
            }
        },
        || {
            while !stop.load(Ordering::Relaxed) {
                if Instant::now() >= next {
                    run_schedulers(&mut db, &installation_id)?;
                    next = Instant::now() + queue::HEARTBEAT_INTERVAL;
                }
                if work(&mut db, &installation_id)?.is_none() {
                    thread::sleep(Duration::from_millis(250));
                }
            }
            Ok(())
        },
    );
    result.and(heartbeat(&mut db, &worker, host, &installation_id, true))
}

fn heartbeat(
    db: &mut Client,
    id: &str,
    host: &str,
    installation_id: &str,
    stopped: bool,
) -> Result<(), Error> {
    let now = worker::now();
    let data = queue::heartbeat_data(
        host,
        &[
            "jobs",
            queue::DOCKER_REQUEST_QUEUE,
            crate::release_poll::QUEUE,
            crate::worker_pools::CAPABILITY,
        ],
        now,
        stopped,
        Some(installation_id),
    )?;
    db.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",&[&id,&data])?;
    if stopped {
        db.execute(
            "DELETE FROM operator_settings WHERE id LIKE 'worker-presence:%'
             AND data::jsonb->'seen' < to_jsonb($1::bigint)
             AND jsonb_typeof(data::jsonb->'seen') = 'number'",
            &[&now.saturating_sub(86400)],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires PATCHROCKET_TEST_POSTGRES_DSN_FILE"]
    fn postgres_scheduled_repository_and_registry_pool_work_preserve_placement() {
        let path = std::env::var("PATCHROCKET_TEST_POSTGRES_DSN_FILE").unwrap();
        let dsn = std::fs::read_to_string(path).unwrap();
        let mut db = crate::database::postgresql::connect(dsn.trim()).unwrap();
        db.batch_execute(
            "CREATE TEMP TABLE operator_settings (id text PRIMARY KEY, data text NOT NULL);
             CREATE TEMP TABLE inventory_connections (id text PRIMARY KEY, kind text, name text, data text);
             CREATE TEMP TABLE operational_audit (id text, kind text, actor text, created_at bigint, data text);
             CREATE TEMP TABLE rust_jobs (
                id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                queue_name text, kind text, payload text, available_at bigint,
                lease_until bigint, claimed_at bigint, attempts bigint NOT NULL DEFAULT 0,
                failure text, finished_at bigint
             );",
        ).unwrap();
        let pool = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES ('worker-pools',$1)",
            &[&json!({"pools":{(pool):{"name":"Git","members":[]}}}).to_string()],
        )
        .unwrap();
        let mut repository = json!({
            "target":"/workspace","interval":5,"next_at":100,"native_scan_schedule":false,
            "scheduled_worker_pool":pool,"last_discovery":{"status":"complete","asset_id":"repo:fixture"},
        });
        db.execute("INSERT INTO inventory_connections(id,kind,name,data) VALUES ('repository','repository','Fixture',$1)",
            &[&repository.to_string()]).unwrap();
        let old_due: i64 = db.query_one(
            "SELECT count(*) FROM inventory_connections WHERE data::jsonb->>'native_scan_schedule'='true'", &[],
        ).unwrap().get(0);
        assert_eq!(old_due, 0);
        assert_eq!(enqueue_due(&mut db, 100, 20).unwrap(), 1);
        assert_eq!(enqueue_due(&mut db, 100, 20).unwrap(), 0);
        assert!(claim(&mut db, "jobs", 100, None).unwrap().is_none());
        let transport = crate::worker_pools::transport(pool);
        let job = claim(&mut db, &transport, 100, None).unwrap().unwrap();
        assert_eq!(job.payload["worker_pool"], pool);
        let mut tx = db.transaction().unwrap();
        assert!(job.finish(&mut tx, 101, Some("fixture")).unwrap());
        repository["status"] = json!("failed");
        repository["last_scan"] = json!({"status":"failed","worker_pool":pool});
        tx.execute(
            "UPDATE inventory_connections SET data=$1 WHERE id='repository'",
            &[&repository.to_string()],
        )
        .unwrap();
        assert!(retry_scan(&mut tx, "repository", 102, "administrator").unwrap());
        tx.commit().unwrap();
        assert!(claim(&mut db, "jobs", 102, None).unwrap().is_none());
        assert_eq!(
            claim(&mut db, &transport, 102, None)
                .unwrap()
                .unwrap()
                .payload["worker_pool"],
            pool
        );
        let registry = json!({
            "target":format!("registry.example/team/app@sha256:{}", "b".repeat(64)),
            "interval":5,"next_at":110,"native_scan_schedule":false,"scheduled_worker_pool":pool,
        });
        db.execute(
            "INSERT INTO inventory_connections VALUES ('registry','registry','Image',$1)",
            &[&registry.to_string()],
        )
        .unwrap();
        assert_eq!(enqueue_due(&mut db, 110, 20).unwrap(), 1);
        assert_eq!(enqueue_due(&mut db, 110, 20).unwrap(), 0);
        assert!(claim(&mut db, "jobs", 110, None).unwrap().is_none());
        let registry_job = claim(&mut db, &transport, 110, None).unwrap().unwrap();
        assert_eq!(registry_job.kind, REGISTRY);
        let logged: i64 = db.query_one(
            "SELECT count(*) FROM operational_audit WHERE kind='registry_pool_scan' AND actor='scheduler'
               AND data::jsonb->>'job'=$1 AND data::jsonb->>'worker_pool'=$2",
            &[&registry_job.id.to_string(), &pool],
        ).unwrap().get(0);
        assert_eq!(logged, 1);
        let cluster = json!({
            "target":"fixture","registries":"registry.example","platform":"linux/amd64",
            "interval":5,"next_at":115,"native_scan_schedule":false,"scheduled_worker_pool":pool,
        });
        db.execute(
            "INSERT INTO inventory_connections VALUES ('cluster','cluster','Cluster',$1)",
            &[&cluster.to_string()],
        )
        .unwrap();
        assert_eq!(enqueue_due(&mut db, 115, 20).unwrap(), 1);
        assert_eq!(enqueue_due(&mut db, 115, 20).unwrap(), 0);
        assert!(claim(&mut db, "jobs", 115, None).unwrap().is_none());
        let cluster_job = claim(&mut db, &transport, 115, None).unwrap().unwrap();
        assert_eq!(cluster_job.kind, crate::cluster_scan::KIND);
        let logged: i64 = db.query_one(
            "SELECT count(*) FROM operational_audit WHERE kind='kubernetes_pool_inventory' AND actor='scheduler'
               AND data::jsonb->>'job'=$1 AND data::jsonb->>'worker_pool'=$2",
            &[&cluster_job.id.to_string(), &pool],
        ).unwrap().get(0);
        assert_eq!(logged, 1);
    }
}
