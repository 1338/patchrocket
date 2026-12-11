use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::Multipart,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::{auth, database, queue};

pub(crate) mod argo_helm;

const PURPOSE: &str = "settings-local-repositories";

pub fn data(
    db: &Connection,
    selected: Option<&str>,
    feedback: Option<&str>,
) -> Result<Value, crate::approval::Error> {
    let mut statement = db.prepare(
        "SELECT id, name, json_extract(data, '$.target'), json_extract(data, '$.status'),
                json_extract(data, '$.last_discovery.asset_id'), CASE WHEN json_extract(data, '$.status') = 'failed' THEN json_extract(data, '$.result') END,
                CAST(coalesce(json_extract(data, '$.interval'), 0) AS INTEGER), json_extract(data, '$.credential'), json_extract(data, '$.subdirectory'), json_extract(data, '$.editable'), json_extract(data, '$.role'),
                json_extract(data, '$.infra_context'), json_extract(data, '$.canonical_url'), json_extract(data, '$.branch'), json_extract(data, '$.merge_window'), json_extract(data, '$.helm_pin'), json_extract(data, '$.argo_kustomize_pin'), json_extract(data, '$.argo_helm_pin')
                , json_extract(data, '$.inventory_worker'), json_extract(data, '$.token'), json_extract(data, '$.scheduled_worker_pool')
         FROM inventory_connections
         WHERE kind = 'repository' AND (substr(json_extract(data, '$.target'), 1, 1) = '/' OR json_extract(data,'$.target') LIKE 'https://%')
         ORDER BY LOWER(name), id LIMIT 250",
    )?;
    let rows = statement
        .query_map([], |row| {
            let id: String = row.get(0)?;
            let name: String = row.get(1)?;
            let path: String = row.get(2)?;
            let status: Option<String> = row.get(3)?;
            let asset: Option<String> = row.get(4)?;
            let error: Option<String> = row.get(5)?;
            let interval: i64 = row.get(6)?;
            let credential: Option<String> = row.get(7)?;
            let subdirectory: Option<String> = row.get(8)?;
            let editable: Option<String> = row.get(9)?;
            let role: Option<String> = row.get(10)?;
            let context: Option<String> = row.get(11)?;
            let canonical: Option<String> = row.get(12)?;
            let branch: Option<String> = row.get(13)?;
            let window: Option<String> = row.get(14)?;
            let window = window.and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
            let helm_pin: Option<String> = row.get(15)?;
            let helm_pin = helm_pin.and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
            let argo: Option<String> = row.get(16)?;
            let argo = argo.and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
            let argo_helm: Option<String> = row.get(17)?;
            let argo_helm = argo_helm.and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
            let inventory_worker: Option<String> = row.get(18)?;
            let inventory_token: Option<String> = row.get(19)?;
            let scheduled_worker_pool: Option<String> = row.get(20)?;
            Ok(
                json!({"id":id,"name":name,"path":path,"status":status,"asset":asset,"error":error,"inventory_worker":inventory_worker,"inventory_token":inventory_token,"scheduled_worker_pool":scheduled_worker_pool,
                "interval":interval,"credential":credential,"subdirectory":subdirectory,"editable":editable,"role":role,"infra_context":context,"canonical_url":canonical,"branch":branch,"merge_window":window,"helm_pin":helm_pin,"argo_kustomize_pin":argo,"argo_helm_pin":argo_helm}),
            )
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let editing = selected.and_then(|id| rows.iter().find(|row| row["id"] == id));
    let scanner_timeout = db.query_row(
        "SELECT CAST(json_extract(data, '$.timeout') AS INTEGER) FROM operator_settings WHERE id = 'scanner'",
        [], |row| row.get::<_, Option<i64>>(0),
    ).optional()?.flatten().filter(|timeout| (30..=900).contains(timeout)).unwrap_or(180);
    let feedback = match feedback {
        Some("queued") => "Discovery queued.",
        Some("scan-queued") => "Scan queued.",
        Some("scanner-saved") => "Scanner settings saved.",
        Some("worker-saved") => "Worker sandbox settings saved.",
        Some("invalid-worker") => "Enter a local worker image and Docker network name or none.",
        Some("invalid-interval") => "Choose a scan interval from 0 to 43,200 minutes.",
        Some("invalid-timeout") => "Choose a Trivy timeout between 30 and 900 seconds.",
        Some("scan-unavailable") => "Discover the repository before scanning.",
        Some("pending") => "This connection already has a queued or running job.",
        Some("removed") => "Connection removed. Recorded assets remain in inventory.",
        Some("invalid") => {
            "Enter a checkout path or an HTTPS repository URL. Use a valid managed reference if you supply a credential."
        }
        Some("invalid-infrastructure") => {
            "Choose a repository role, a valid Kubernetes context and a canonical HTTPS Git URL."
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
        Some("invalid-scope") => "Enter a safe repository-relative subdirectory.",
        Some("invalid-helm-pin") => {
            "Enter a complete Helm pin mapping with a chart SHA-256, workload, and repository-relative files in scope."
        }
        Some("invalid-argo-kustomize-pin") => {
            "Choose a saved source repository, Kubernetes context, workload, and Application file in scope."
        }
        Some(argo_helm::INVALID) => argo_helm::HELP,
        Some("missing") => "The local repository connection could not be found.",
        _ => "",
    };
    let worker = crate::preparation::worker_settings(db)?;
    Ok(
        json!({"rows":rows,"editing":editing,"feedback":feedback,"scannerTimeout":scanner_timeout,"worker":worker,"repository_test_available":true,"infrastructure_available":true,"maintenance_schedules":crate::maintenance_schedules::list(&crate::database::read::Connection::Sqlite(db), false)?}),
    )
}

pub fn token(headers: &HeaderMap) -> Option<String> {
    auth::form_token(headers, PURPOSE)
}

pub(crate) fn valid_token(headers: &HeaderMap, submitted: &str) -> bool {
    auth::valid_form_token(headers, PURPOSE, submitted)
}

#[derive(Default)]
pub(crate) struct Input {
    pub(crate) action: String,
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) token: String,
    pub(crate) timeout: String,
    pub(crate) from: Option<String>,
    pub(crate) interval: Option<String>,
    pub(crate) credential: Option<String>,
    pub(crate) subdirectory: Option<String>,
    pub(crate) editable: Option<String>,
    pub(crate) role: Option<String>,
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
    pub(crate) image: String,
    pub(crate) network: String,
}

pub async fn submit(db: std::path::PathBuf, headers: HeaderMap, mut form: Multipart) -> Response {
    let mut input = Input::default();
    loop {
        let field = match form.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        let name = field.name().unwrap_or_default().to_owned();
        let value = match field.text().await {
            Ok(value) => value,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        match name.as_str() {
            "action" => input.action = value,
            "id" => input.id = value,
            "name" => input.name = value,
            "path" => input.path = value,
            "_token" => input.token = value,
            "timeout" => input.timeout = value,
            "from" => input.from = Some(value),
            "interval" => input.interval = Some(value),
            "credential" => input.credential = Some(value),
            "subdirectory" => input.subdirectory = Some(value),
            "editable" => input.editable = Some(value),
            "role" => input.role = Some(value),
            "infra_context" => input.infra_context = Some(value),
            "helm_pin" => input.helm_pin = Some(value),
            "argo_kustomize_pin" => input.argo_kustomize_pin = Some(value),
            "argo_helm_pin" => input.argo_helm_pin = Some(value),
            "canonical_url" => input.canonical_url = Some(value),
            "branch" => input.branch = Some(value),
            "inventory_worker" => input.inventory_worker = Some(value),
            "worker_pool" => input.worker_pool = Some(value),
            "scheduled_worker_pool" => input.scheduled_worker_pool = Some(value),
            "inventory_token" => input.inventory_token = Some(value),
            "merge_schedule" => input.merge_schedule = Some(value),
            "schedule_revision" => input.schedule_revision = Some(value),
            "image" => input.image = value,
            "network" => input.network = value,
            _ => {}
        }
    }
    let result = tokio::task::spawn_blocking(move || update(&db, &headers, input)).await;
    match result {
        Ok(Ok(response)) => response,
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "Connection unavailable.").into_response(),
    }
}

fn update(
    db: &Path,
    headers: &HeaderMap,
    input: Input,
) -> Result<Response, crate::approval::Error> {
    let mut db = database::open(db)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(principal) = auth::principal(&tx, headers)? else {
        return Ok(Redirect::to("/login").into_response());
    };
    if principal.role != "admin" || !auth::valid_form_token(headers, PURPOSE, &input.token) {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    if input.action == "worker" {
        let image = input.image.trim();
        let network = input.network.trim();
        if !crate::preparation::valid_worker(image, network) {
            return Ok(feedback("invalid-worker"));
        }
        crate::operational_audit::save_runtime_sqlite(
            &tx,
            "worker",
            &json!({"image":image,"network":network}),
            &principal.actor(),
        )?;
        tx.commit()?;
        return Ok(feedback("worker-saved"));
    }
    if input.action == "scanner" {
        let Some(timeout) = input
            .timeout
            .parse::<i64>()
            .ok()
            .filter(|timeout| (30..=900).contains(timeout))
        else {
            return Ok(scanner_feedback("invalid-timeout", input.from.as_deref()));
        };
        crate::operational_audit::save_runtime_sqlite(
            &tx,
            "scanner",
            &json!({"timeout":timeout}),
            &principal.actor(),
        )?;
        tx.commit()?;
        return Ok(scanner_feedback("scanner-saved", input.from.as_deref()));
    }
    let result = save_repository(&tx, input, &principal.actor())?;
    tx.commit()?;
    Ok(repository_save_response(result))
}

pub(crate) fn save_repository(
    tx: &rusqlite::Transaction<'_>,
    input: Input,
    actor: &str,
) -> Result<(&'static str, Option<String>), crate::approval::Error> {
    let existing: Option<String> = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id = ?1 AND kind = 'repository'
          AND (substr(json_extract(data, '$.target'),1,1)='/' OR json_extract(data,'$.target') LIKE 'https://%')",
            [&input.id],
            |row| row.get(0),
        )
        .optional()?;
    if !input.id.is_empty() && existing.is_none() {
        return Ok(("missing", None));
    }
    if input.action == "remove" && existing.is_some() {
        let data: Value = serde_json::from_str(existing.as_deref().unwrap_or("{}"))?;
        if let Some(status) = queue::repository_placement_feedback(
            &crate::database::read::Connection::Sqlite(tx),
            &input.id,
            &data["inventory_worker"],
            None,
        )? {
            return Ok((status, Some(input.id)));
        }
        audit_pin_mapping(
            tx,
            actor,
            crate::operational_audit::HELM_MAPPING,
            crate::iac_preparation::helm_mapping_change(
                &input.id,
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
                &input.id,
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
                &input.id,
                &data,
                &Value::Null,
                &Value::Null,
            ),
        )?;
        tx.execute(
            "DELETE FROM inventory_connections WHERE id = ?1",
            [&input.id],
        )?;
        return Ok(("removed", None));
    }
    let mut data: Value = existing
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({"interval":0,"editable":[]}));
    if input.action == "cancel-inventory" && existing.is_some() {
        let Some(token) = cancellation_token(&data, input.inventory_token.as_deref()) else {
            return Ok(("inventory-cancel-unavailable", Some(input.id)));
        };
        let now = crate::worker::now();
        let job = tx.query_row(
            "UPDATE rust_jobs SET finished_at=?3 WHERE finished_at IS NULL AND attempts=0 AND lease_until IS NULL
             AND kind IN ('discover-repository','scan-repository')
             AND json_extract(payload,'$.connection_id')=?1 AND json_extract(payload,'$.token')=?2
             RETURNING id, queue_name",
            params![input.id, token, now],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        ).optional()?;
        let Some((job, route)) = job else {
            return Ok(("inventory-cancel-unavailable", Some(input.id)));
        };
        let evidence = canceled_inventory(&input.id, &mut data, now, job, &route);
        tx.execute(
            "UPDATE inventory_connections SET data=?2 WHERE id=?1",
            params![input.id, data.to_string()],
        )?;
        audit_pin_mapping(tx, actor, "repository_inventory_canceled", Some(evidence))?;
        return Ok(("inventory-canceled", Some(input.id)));
    }
    if matches!(input.action.as_str(), "discover" | "scan") && existing.is_some() {
        let pool = input
            .worker_pool
            .as_deref()
            .filter(|pool| !pool.is_empty())
            .or_else(|| {
                if input.action == "scan" {
                    data["scheduled_worker_pool"].as_str()
                } else {
                    None
                }
            });
        if let Some(pool) = pool
            && crate::worker_pools::pool_name(&crate::database::read::Connection::Sqlite(tx), pool)?
                .is_none()
        {
            return Ok(("invalid-worker-pool", Some(input.id)));
        }
        let status = queue_repository_in(tx, &input.id, &input.action, &data, actor, pool, None)?;
        return Ok((status, Some(input.id)));
    }
    let name = input.name.trim();
    let path = input.path.trim();
    let remote = crate::remote_git::origin(path).is_some();
    let credential = input
        .credential
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let scope = input
        .subdirectory
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let save_only = input.action == "save-only"
        && (input.id.is_empty() || data["setup_saved_at"].as_i64().is_some_and(|at| at > 0));
    if save_only
        && matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|queued_at| now.saturating_sub(queued_at) < 3600)
    {
        return Ok(("pending", Some(input.id)));
    }
    let id = match input.action.as_str() {
        "save" | "save-only"
            if (input.action == "save" || save_only)
                && !name.is_empty()
                && name.chars().count() <= 120
                && path.len() <= 4096
                && (path.starts_with('/')
                    || remote
                        && (credential.is_empty()
                            || crate::secrets::valid_reference(credential)))
                && !path.chars().any(char::is_control) =>
        {
            let id = if existing.is_some() {
                input.id
            } else {
                random_id()?
            };
            let worker = input
                .inventory_worker
                .as_deref()
                .or(data["inventory_worker"].as_str())
                .filter(|value| !value.is_empty());
            if let Some(status) = queue::repository_placement_feedback(
                &crate::database::read::Connection::Sqlite(tx),
                &id,
                &data["inventory_worker"],
                worker,
            )? {
                return Ok((status, Some(id)));
            }
            let worker = json!(worker);
            let previous_worker = data["inventory_worker"].clone();
            let previous_pool = data["scheduled_worker_pool"].clone();
            let selected_pool = input
                .scheduled_worker_pool
                .as_deref()
                .or(previous_pool.as_str())
                .filter(|pool| !pool.is_empty());
            if let Some(status) = crate::worker_pools::scan_pool_feedback(
                &crate::database::read::Connection::Sqlite(tx),
                &id,
                previous_pool.as_str(),
                selected_pool,
            )? {
                return Ok((status, Some(id)));
            }
            let role = input
                .role
                .as_deref()
                .or(data["role"].as_str())
                .unwrap_or("application");
            let context = input
                .infra_context
                .as_deref()
                .or(data["infra_context"].as_str())
                .unwrap_or_default()
                .trim();
            let canonical = input
                .canonical_url
                .as_deref()
                .or(data["canonical_url"].as_str())
                .unwrap_or_default()
                .trim();
            let branch = if remote {
                input
                    .branch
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
                return Ok(("invalid-infrastructure", None));
            }
            let helm_pin = match crate::iac_preparation::helm_mapping(
                input.helm_pin.as_deref(),
                &data["helm_pin"],
                role == "infrastructure",
                scope,
            ) {
                Ok(mapping) => mapping,
                Err(status) => return Ok((status, Some(id))),
            };
            let argo = match crate::iac_preparation::argo_kustomize_mapping(
                input.argo_kustomize_pin.as_deref(),
                &data["argo_kustomize_pin"],
                role == "infrastructure",
                scope,
                context,
                &id,
            ) {
                Ok(mapping) => mapping,
                Err(status) => return Ok((status, Some(id))),
            };
            if let Some(source) = argo["source_connection"].as_str() {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM inventory_connections WHERE id=?1 AND kind='repository'
                                     AND (json_extract(data, '$.target') LIKE '/%' OR json_extract(data, '$.target') LIKE 'https://%'))",
                    [source],
                    |row| row.get(0),
                )?;
                if !exists {
                    return Ok(("invalid-argo-kustomize-pin", Some(id)));
                }
            }
            let argo_helm = match argo_helm::setting(
                input.argo_helm_pin.as_deref(),
                &data["argo_helm_pin"],
                role == "infrastructure",
                scope,
                context,
                &id,
            ) {
                Ok(mapping) => mapping,
                Err(status) => return Ok((status, Some(id))),
            };
            if !argo_helm::valid_sources(
                &crate::database::read::Connection::Sqlite(tx),
                &argo_helm,
            )? {
                return Ok((argo_helm::INVALID, Some(id)));
            }

            let role = json!(role);
            let context = json!(if role == "infrastructure" {
                context
            } else {
                ""
            });
            let canonical = json!(if remote { path } else { canonical });
            if (data["target"] != path
                || data["inventory_worker"] != worker
                || data["credential"].as_str().unwrap_or_default() != credential
                || data["subdirectory"].as_str().unwrap_or_default() != scope
                || data["role"] != role
                || data["infra_context"] != context
                || data["helm_pin"] != helm_pin
                || data["argo_kustomize_pin"] != argo
                || data["argo_helm_pin"] != argo_helm
                || data["canonical_url"] != canonical
                || data["branch"].as_str().unwrap_or_default() != branch)
                && let Some(fields) = data.as_object_mut()
            {
                fields.remove("last_discovery");
                fields.remove("last_scan");
            }
            let interval = match input.interval.as_deref() {
                Some(value) => match value
                    .parse::<i64>()
                    .ok()
                    .filter(|value| (0..=43_200).contains(value))
                {
                    Some(value) => value,
                    None => return Ok(("invalid-interval", None)),
                },
                None => 0,
            };
            if let Some(value) = input.editable {
                let Some(files) = crate::compatibility::editable_setting(&value) else {
                    return Ok(("invalid-editable", None));
                };
                data["editable"] = json!(files);
            }
            if let Some(selected) = input
                .merge_schedule
                .as_deref()
                .filter(|value| *value != "keep")
            {
                let Ok(window) = crate::maintenance_schedules::repository_selection(
                    &crate::database::read::Connection::Sqlite(tx),
                    selected,
                    input.schedule_revision.as_deref(),
                    now,
                ) else {
                    return Ok(("invalid-merge-window", Some(id)));
                };
                if data["merge_window"] != window {
                    tx.execute(
                        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'repository_merge_window',?2,?3,?4)",
                        params![random_id()?,actor,now,json!({"connection":id,"name":name,"window":window}).to_string()],
                    )?;
                    data["merge_window"] = window;
                }
            }
            let argo_audit = crate::iac_preparation::pin_mapping_change(
                "argo_kustomize_pin",
                &id,
                &data,
                &argo,
                &context,
            );
            let argo_helm_audit = crate::iac_preparation::pin_mapping_change(
                "argo_helm_pin",
                &id,
                &data,
                &argo_helm,
                &context,
            );
            let helm_audit =
                crate::iac_preparation::helm_mapping_change(&id, &data, &helm_pin, &context);
            data["role"] = role;
            data["infra_context"] = context;
            data["helm_pin"] = helm_pin;
            data["argo_kustomize_pin"] = argo;
            data["argo_helm_pin"] = argo_helm;
            data["branch"] = json!((!branch.is_empty()).then_some(branch));
            data["canonical_url"] = canonical;
            data["target"] = json!(path);
            data["inventory_worker"] = worker;
            if remote {
                data["credential"] = json!(credential);
            } else if let Some(fields) = data.as_object_mut() {
                fields.remove("credential");
            }
            if scope.is_empty() {
                if let Some(fields) = data.as_object_mut() {
                    fields.remove("subdirectory");
                }
            } else if scope.len() <= 500
                && scope.split('/').all(|segment| {
                    !segment.is_empty()
                        && !matches!(segment, "." | "..")
                        && segment
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                })
            {
                data["subdirectory"] = json!(scope);
            } else {
                return Ok(("invalid-scope", None));
            }
            data["interval"] = json!(interval);
            data["next_at"] = json!(if interval > 0 { now + interval * 60 } else { 0 });
            data["scheduled_worker_pool"] = json!(selected_pool);
            // Older schedulers select only native_scan_schedule=true.
            data["native_scan_schedule"] = json!(selected_pool.is_none());
            if save_only {
                data["setup_saved_at"] = json!(now);
            }
            tx.execute(
                "INSERT INTO inventory_connections (id, kind, name, data) VALUES (?1, 'repository', ?2, ?3)
                 ON CONFLICT (id) DO UPDATE SET name = excluded.name, data = excluded.data",
                params![id, name, data.to_string()],
            )?;
            if previous_worker != data["inventory_worker"] {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'repository_inventory_worker',?2,?3,?4)",
                    params![random_id()?, actor, now, json!({"connection":id,"name":name,"before":previous_worker,"after":data["inventory_worker"]}).to_string()],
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
        }
        _ => return Ok(("invalid", None)),
    };
    if save_only {
        return Ok(("saved-for-setup", Some(id)));
    }
    enqueue_connection_job(tx, &id, "discover-repository", "discover", now, None)?;
    Ok(("queued", Some(id)))
}

fn audit_pin_mapping(
    tx: &rusqlite::Transaction<'_>,
    actor: &str,
    kind: &str,
    evidence: Option<Value>,
) -> Result<(), crate::approval::Error> {
    if let Some(evidence) = evidence {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
            params![
                random_id()?,
                kind,
                actor,
                crate::worker::now(),
                evidence.to_string()
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn cancellation_token<'a>(data: &'a Value, expected: Option<&str>) -> Option<&'a str> {
    data["token"]
        .as_str()
        .filter(|token| data["status"] == "queued" && Some(*token) == expected)
}

pub(crate) fn canceled_inventory(
    id: &str,
    data: &mut Value,
    now: i64,
    job: i64,
    route: &str,
) -> Value {
    data["status"] = json!("canceled");
    data["finished_at"] = json!(now);
    data["token"] = Value::Null;
    data["result"] = Value::Null;
    let evidence = json!({
        "connection": id,
        "jobs": [job],
        "job": job,
        "operation": data["operation"],
        "worker": route.strip_prefix("worker-installation:"),
        "worker_pool": route.strip_prefix("worker-pool:"),
    });
    data["inventory_cancellation"] = evidence.clone();
    evidence
}

pub(crate) fn queue_repository(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    action: &str,
    data: &Value,
    actor: &str,
) -> Result<&'static str, crate::approval::Error> {
    let pool = if action == "scan" {
        data["scheduled_worker_pool"].as_str()
    } else {
        None
    };
    if let Some(pool) = pool
        && crate::worker_pools::pool_name(&crate::database::read::Connection::Sqlite(tx), pool)?
            .is_none()
    {
        return Ok("invalid-worker-pool");
    }
    queue_repository_in(tx, id, action, data, actor, pool, None)
}

fn queue_repository_in(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    action: &str,
    data: &Value,
    actor: &str,
    pool: Option<&str>,
    retry_of: Option<i64>,
) -> Result<&'static str, crate::approval::Error> {
    let now = crate::worker::now();
    if !(data["target"]
        .as_str()
        .is_some_and(|target| target.starts_with('/') || target.starts_with("https://")))
    {
        return Ok("missing");
    }
    if matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|queued_at| now.saturating_sub(queued_at) < 3600)
    {
        return Ok("pending");
    }
    let kind = if action == "scan" {
        if data["last_discovery"]["asset_id"]
            .as_str()
            .is_none_or(str::is_empty)
        {
            return Ok("scan-unavailable");
        }
        "scan-repository"
    } else {
        "discover-repository"
    };
    let job = enqueue_connection_job_in(tx, id, kind, action, now, None, pool)?;
    if let Some(original) = retry_of {
        tx.execute(
            "UPDATE rust_jobs SET payload=json_set(payload,'$.retry_of',?2) WHERE id=?1",
            params![job, original],
        )?;
    }
    if action == "scan"
        && let Some(asset) = discovered_asset(data)
    {
        crate::asset_schedules::audit_scan_sqlite(tx, asset, job, actor, now, "queued", true)?;
    }
    Ok(if action == "scan" {
        "scan-queued"
    } else {
        "queued"
    })
}

pub(crate) fn retry_repository_scan(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    actor: &str,
) -> Result<bool, crate::approval::Error> {
    let Some(raw) = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
            [id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    let data: Value = serde_json::from_str(&raw)?;
    if !data["interval"]
        .as_i64()
        .is_some_and(|minutes| (1..=43200).contains(&minutes))
        || (data["native_scan_schedule"] != true && !data["scheduled_worker_pool"].is_string())
        || data["last_scan"]["status"] != "failed"
        || data["last_discovery"]["status"] != "complete"
    {
        return Ok(false);
    }
    let pool = retry_scan_pool(&data);
    if let Some(pool) = pool
        && crate::worker_pools::pool_name(&crate::database::read::Connection::Sqlite(tx), pool)?
            .is_none()
    {
        return Ok(false);
    }
    let original = data["last_scan"]["job_id"].as_i64();
    Ok(queue_repository_in(tx, id, "scan", &data, actor, pool, original)? == "scan-queued")
}

pub(crate) fn retry_scan_pool(data: &Value) -> Option<&str> {
    data["last_scan"]["worker_pool"]
        .as_str()
        .or(data["scheduled_worker_pool"].as_str())
}

pub(crate) fn discovered_asset(data: &Value) -> Option<&str> {
    data["last_discovery"]["asset_id"]
        .as_str()
        .filter(|id| crate::server::asset_id(id))
}

pub(crate) fn enqueue_connection_job(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    kind: &str,
    operation: &str,
    now: i64,
    next_at: Option<i64>,
) -> Result<i64, crate::approval::Error> {
    enqueue_connection_job_in(tx, id, kind, operation, now, next_at, None)
}

pub(crate) fn enqueue_connection_job_in(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    kind: &str,
    operation: &str,
    now: i64,
    next_at: Option<i64>,
    pool: Option<&str>,
) -> Result<i64, crate::approval::Error> {
    let token = random_id()?;
    let worker: Option<String> = tx.query_row(
        "SELECT json_extract(data, '$.inventory_worker') FROM inventory_connections WHERE id=?1",
        [id], |row| row.get(0),
    ).optional()?.flatten();
    let transport = pool
        .map(crate::worker_pools::transport)
        .unwrap_or_else(|| queue::repository_queue(worker.as_deref()));
    let mut payload = json!({"connection_id":id,"token":token});
    if let Some(pool) = pool {
        payload["worker_pool"] = json!(pool);
    }
    let job = queue::enqueue(tx, &transport, kind, &payload, now)?;
    let mut patch = json!({"status":"queued","token":token,"operation":operation,"queued_at":now,
        "result":"","finished_at":null});
    if let Some(next_at) = next_at {
        patch["next_at"] = json!(next_at);
    }
    tx.execute(
        "UPDATE inventory_connections SET data=json_patch(data,?2) WHERE id=?1",
        params![id, patch.to_string()],
    )?;
    Ok(job)
}

pub fn enqueue_due_scans(
    db: &mut Connection,
    now: i64,
    limit: i64,
) -> Result<usize, crate::approval::Error> {
    if limit == 0 {
        return Ok(0);
    }
    const DUE:&str="(kind IN ('registry','cluster') OR (kind='vm' AND length(json_extract(data,'$.credential'))>0) OR (kind='repository'
        AND (substr(json_extract(data,'$.target'),1,1)='/' OR json_extract(data,'$.target') LIKE 'https://%')
        AND json_extract(data,'$.last_discovery.status')='complete'
        AND json_type(data,'$.last_discovery.asset_id')='text'))
        AND ((json_extract(data,'$.native_scan_schedule')=1
              AND json_extract(data,'$.scheduled_worker_pool') IS NULL)
             OR (kind IN ('repository','registry','cluster') AND EXISTS (
                 SELECT 1 FROM operator_settings p, json_each(p.data,'$.pools') pools
                 WHERE p.id='worker-pools' AND pools.key=json_extract(inventory_connections.data,'$.scheduled_worker_pool')
             )))
        AND CAST(json_extract(data,'$.interval') AS INTEGER) BETWEEN 1 AND 43200
        AND CAST(json_extract(data,'$.next_at') AS INTEGER) BETWEEN 1 AND ?1
        AND NOT (coalesce(json_extract(data,'$.status'),'') IN ('queued','running')
            AND coalesce(CAST(json_extract(data,'$.queued_at') AS INTEGER),0)>?1-3600)
        AND NOT EXISTS (SELECT 1 FROM rust_jobs j WHERE j.finished_at IS NULL
            AND json_extract(j.payload,'$.connection_id')=inventory_connections.id
            AND json_extract(j.payload,'$.token')=json_extract(inventory_connections.data,'$.token'))";
    let due: bool = db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM inventory_connections WHERE {DUE})"),
        [now],
        |row| row.get(0),
    )?;
    if !due {
        return Ok(0);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let rows = {
        let mut query=tx.prepare(&format!("SELECT id,kind,CAST(json_extract(data,'$.interval') AS INTEGER),
            json_extract(data,'$.last_discovery.asset_id'),json_extract(data,'$.scheduled_worker_pool')
            FROM inventory_connections WHERE {DUE} ORDER BY CAST(json_extract(data,'$.next_at') AS INTEGER),id LIMIT ?2"))?;
        query
            .query_map([now, limit], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (id, kind, minutes, asset, pool) in &rows {
        let job = enqueue_connection_job_in(
            &tx,
            id,
            match kind.as_str() {
                "registry" => "scan-registry-image",
                "cluster" => crate::cluster_scan::KIND,
                "vm" => crate::linux_hosts::SCAN,
                _ => "scan-repository",
            },
            "scan",
            now,
            Some(now.saturating_add(minutes * 60)),
            pool.as_deref(),
        )?;
        if kind == "registry" && pool.is_some() {
            crate::worker_pools::audit_inventory_sqlite(
                &tx,
                crate::registry_settings::POOL_SCAN_AUDIT,
                id,
                job,
                "scheduler",
                now,
                "queued",
            )?;
        }
        if kind == "cluster" && pool.is_some() {
            crate::worker_pools::audit_inventory_sqlite(
                &tx,
                crate::cluster_settings::POOL_AUDIT,
                id,
                job,
                "scheduler",
                now,
                "queued",
            )?;
        }
        if matches!(kind.as_str(), "vm" | "repository")
            && let Some(asset) = asset.as_deref().filter(|id| crate::server::asset_id(id))
        {
            crate::asset_schedules::audit_scan_sqlite(
                &tx,
                asset,
                job,
                "scheduler",
                now,
                "queued",
                false,
            )?;
        }
    }
    tx.commit()?;
    Ok(rows.len())
}

pub(crate) fn random_id() -> Result<String, std::io::Error> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bytes.iter().map(|value| format!("{value:02x}")).collect())
}

pub(crate) fn repository_save_response(result: (&str, Option<String>)) -> Response {
    match result {
        ("saved-for-setup", Some(id)) => {
            Redirect::to(&crate::onboarding::connection_url(&id)).into_response()
        }
        (status, _) => feedback(status),
    }
}

pub(crate) fn feedback(value: &str) -> Response {
    Redirect::to(&format!("/settings/connections?result={value}")).into_response()
}

pub(crate) fn scanner_feedback(value: &str, from: Option<&str>) -> Response {
    let Some(from) = from.filter(|path| {
        auth::safe_return(path)
            && path.split(['?', '#']).next() == Some("/settings/getting-started")
    }) else {
        return feedback(value);
    };
    let query = serde_urlencoded::to_string([("result", value), ("from", from)])
        .expect("serializable scanner feedback");
    Redirect::to(&format!("/settings/connections?{query}#scanner")).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn scheduled_repository_and_registry_pool_work_is_isolated_and_deduplicated() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let pool = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES ('worker-pools',?1)",
            [json!({"pools":{(pool):{"name":"Git","members":[]}}}).to_string()],
        )
        .unwrap();
        let repository = json!({
            "target":"/workspace","interval":5,"next_at":100,"native_scan_schedule":false,
            "scheduled_worker_pool":pool,"last_discovery":{"status":"complete","asset_id":"repo:fixture"},
        }).to_string();
        db.execute("INSERT INTO inventory_connections(id,kind,name,data) VALUES ('repository','repository','Fixture',?1)",
            [&repository]).unwrap();
        let old_due: i64 = db.query_row(
            "SELECT count(*) FROM inventory_connections WHERE json_extract(data,'$.native_scan_schedule')=1",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(old_due, 0);
        assert_eq!(enqueue_due_scans(&mut db, 100, 20).unwrap(), 1);
        assert_eq!(enqueue_due_scans(&mut db, 100, 20).unwrap(), 0);
        assert!(queue::claim(&mut db, "jobs", 100, 120).unwrap().is_none());
        let job = queue::claim(&mut db, &crate::worker_pools::transport(pool), 100, 120)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, "scan-repository");
        assert_eq!(job.payload["worker_pool"], pool);
        let registry = json!({
            "target":format!("registry.example/team/app@sha256:{}", "b".repeat(64)),
            "interval":5,"next_at":110,"native_scan_schedule":false,"scheduled_worker_pool":pool,
        });
        db.execute(
            "INSERT INTO inventory_connections VALUES ('registry','registry','Image',?1)",
            [registry.to_string()],
        )
        .unwrap();
        assert_eq!(enqueue_due_scans(&mut db, 110, 20).unwrap(), 1);
        assert_eq!(enqueue_due_scans(&mut db, 110, 20).unwrap(), 0);
        assert!(queue::claim(&mut db, "jobs", 110, 120).unwrap().is_none());
        let registry_job = queue::claim(&mut db, &crate::worker_pools::transport(pool), 110, 120)
            .unwrap()
            .unwrap();
        assert_eq!(registry_job.kind, "scan-registry-image");
        let logged: i64 = db.query_row(
            "SELECT count(*) FROM operational_audit WHERE kind='registry_pool_scan' AND actor='scheduler'
             AND json_extract(data,'$.job')=?1 AND json_extract(data,'$.worker_pool')=?2",
            params![registry_job.id,pool], |row| row.get(0),
        ).unwrap();
        assert_eq!(logged, 1);
        let cluster = json!({
            "target":"fixture","registries":"registry.example","platform":"linux/amd64",
            "interval":5,"next_at":115,"native_scan_schedule":false,"scheduled_worker_pool":pool,
        });
        db.execute(
            "INSERT INTO inventory_connections VALUES ('cluster','cluster','Cluster',?1)",
            [cluster.to_string()],
        )
        .unwrap();
        assert_eq!(enqueue_due_scans(&mut db, 115, 20).unwrap(), 1);
        assert_eq!(enqueue_due_scans(&mut db, 115, 20).unwrap(), 0);
        assert!(queue::claim(&mut db, "jobs", 115, 120).unwrap().is_none());
        let cluster_job = queue::claim(&mut db, &crate::worker_pools::transport(pool), 115, 120)
            .unwrap()
            .unwrap();
        assert_eq!(cluster_job.kind, crate::cluster_scan::KIND);
        let logged: i64 = db.query_row(
            "SELECT count(*) FROM operational_audit WHERE kind='kubernetes_pool_inventory' AND actor='scheduler'
             AND json_extract(data,'$.job')=?1 AND json_extract(data,'$.worker_pool')=?2",
            params![cluster_job.id,pool], |row| row.get(0),
        ).unwrap();
        assert_eq!(logged, 1);
    }

    #[test]
    fn cancellation_cannot_target_a_newer_or_already_claimed_job() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        db.execute(
            "INSERT INTO inventory_connections VALUES ('repository','repository','Fixture',?1)",
            [json!({"target":"/workspace","status":"queued","token":"current"}).to_string()],
        )
        .unwrap();
        let job = queue::enqueue(
            &db,
            "jobs",
            "discover-repository",
            &json!({"connection_id":"repository","token":"current"}),
            100,
        )
        .unwrap();
        let cancel = |db: &mut Connection, token: &str| {
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let (result, _) = save_repository(
                &tx,
                Input {
                    action: "cancel-inventory".to_owned(),
                    id: "repository".to_owned(),
                    inventory_token: Some(token.to_owned()),
                    ..Default::default()
                },
                "operator",
            )
            .unwrap();
            tx.commit().unwrap();
            result
        };
        assert_eq!(cancel(&mut db, "previous"), "inventory-cancel-unavailable");
        assert_eq!(
            queue::claim(&mut db, "jobs", 100, 10).unwrap().unwrap().id,
            job
        );
        assert_eq!(cancel(&mut db, "current"), "inventory-cancel-unavailable");
        let unfinished: bool = db
            .query_row(
                "SELECT finished_at IS NULL FROM rust_jobs WHERE id=?1",
                [job],
                |row| row.get(0),
            )
            .unwrap();
        assert!(unfinished);
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.token','next') WHERE id='repository'",
            [],
        )
        .unwrap();
        let pool = "a".repeat(32);
        let route = crate::worker_pools::transport(&pool);
        let next = queue::enqueue(
            &db,
            &route,
            "scan-repository",
            &json!({"connection_id":"repository","token":"next","worker_pool":pool}),
            100,
        )
        .unwrap();
        let other = queue::enqueue(
            &db,
            &route,
            "scan-repository",
            &json!({"connection_id":"repository","token":"other","worker_pool":pool}),
            100,
        )
        .unwrap();
        assert_eq!(cancel(&mut db, "next"), "inventory-canceled");
        let (finished, other_finished): (bool, bool) = db
            .query_row(
                "SELECT (SELECT finished_at IS NOT NULL FROM rust_jobs WHERE id=?1),
                    (SELECT finished_at IS NOT NULL FROM rust_jobs WHERE id=?2)",
                params![next, other],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(finished);
        assert!(!other_finished);
        let evidence: String = db
            .query_row(
                "SELECT data FROM operational_audit WHERE kind='repository_inventory_canceled'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let evidence: Value = serde_json::from_str(&evidence).unwrap();
        assert_eq!(evidence["job"], next);
        assert_eq!(evidence["worker_pool"], pool);
        assert!(evidence["worker"].is_null());
    }

    #[test]
    fn scheduled_registry_scan_waits_for_its_assigned_worker() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let worker = "a".repeat(32);
        db.execute(
            "INSERT INTO inventory_connections VALUES ('image','registry','Fixture',?1)",
            [
                json!({"target":format!("registry.example/team/app@sha256:{}", "b".repeat(64)),
                "interval":5,"next_at":100,"inventory_worker":worker,"native_scan_schedule":true})
                .to_string(),
            ],
        )
        .unwrap();
        assert_eq!(enqueue_due_scans(&mut db, 100, 10).unwrap(), 1);
        assert_eq!(enqueue_due_scans(&mut db, 100, 10).unwrap(), 0);
        assert!(queue::claim(&mut db, "jobs", 100, 10).unwrap().is_none());
        let job = queue::claim(&mut db, &queue::installation_queue(&worker), 100, 10)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, "scan-registry-image");
        assert_eq!(job.payload["connection_id"], "image");
        assert_eq!(
            queue::repository_placement_feedback(
                &crate::database::read::Connection::Sqlite(&db),
                "image",
                &json!(worker),
                None
            )
            .unwrap(),
            Some("inventory-worker-busy"),
        );
    }

    #[test]
    fn schedules_only_native_discovered_connections_and_advances_due_time_atomically() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let asset = "a".repeat(64);
        for (id, native) in [("legacy", false), ("native", true)] {
            db.execute("INSERT INTO inventory_connections VALUES (?1,'repository',?1,?2)",params![id,
                json!({"target":"/workspace","interval":5,"next_at":100,"native_scan_schedule":native,
                    "inventory_worker":"a".repeat(32),"last_discovery":{"status":"complete","asset_id":asset}}).to_string()]).unwrap();
        }
        for (id, credential) in [("native-vm", "vault:ssh"), ("no-credential", "")] {
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,'vm',?1,?2)",
                params![
                    id,
                    json!({"target":"user@vm.example.test","credential":credential,"interval":5,
                    "next_at":100,"native_scan_schedule":true,"inventory_worker":"c".repeat(32)})
                    .to_string()
                ],
            )
            .unwrap();
        }
        assert_eq!(enqueue_due_scans(&mut db, 99, 20).unwrap(), 0);
        assert_eq!(enqueue_due_scans(&mut db, 100, 20).unwrap(), 2);
        assert_eq!(enqueue_due_scans(&mut db, 100, 20).unwrap(), 0);
        assert_eq!(enqueue_due_scans(&mut db, 500, 20).unwrap(), 0);
        let token:(i64,String)=db.query_row("SELECT json_extract(c.data,'$.next_at'),json_extract(j.payload,'$.token')
            FROM inventory_connections c JOIN rust_jobs j ON json_extract(j.payload,'$.connection_id')=c.id
            WHERE c.id='native' AND json_extract(c.data,'$.token')=json_extract(j.payload,'$.token')",[],
            |row|Ok((row.get(0)?,row.get(1)?))).unwrap();
        assert_eq!(token.0, 400);
        assert_eq!(token.1.len(), 32);
        let attributed_job: i64 = db
            .query_row(
                "SELECT j.id FROM operational_audit a JOIN rust_jobs j ON j.id=json_extract(a.data,'$.job')
                 WHERE a.kind='scheduled_asset_scan' AND a.actor='scheduler'
                   AND json_extract(a.data,'$.outcome')='queued' AND json_extract(a.data,'$.asset')=?1
                   AND j.kind='scan-repository' AND json_extract(j.payload,'$.connection_id')='native'",
                [&asset],
                |row| row.get(0),
            )
            .unwrap();
        assert!(attributed_job > 0);
        let transport: String = db
            .query_row(
                "SELECT queue_name FROM rust_jobs WHERE id=?1",
                [attributed_job],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(transport, queue::installation_queue(&"a".repeat(32)));
        let host: (String, String, String) = db
            .query_row(
                "SELECT kind,json_extract(payload,'$.connection_id'),queue_name FROM rust_jobs WHERE kind=?1",
                [crate::linux_hosts::SCAN],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            host,
            (
                crate::linux_hosts::SCAN.to_owned(),
                "native-vm".to_owned(),
                queue::installation_queue(&"c".repeat(32))
            )
        );
    }
}
