use sha2::{Digest, Sha256};

use super::asset_detail::{decode, fields, is_scalar, link, text_list};
use super::*;

pub(super) fn data(db: &Connection, id: &str, query: &Query, role: &str) -> Result<Option<Value>> {
    read_data(&ReadConnection::Sqlite(db), id, query, role).map_err(read_error)
}

pub(super) fn read_data(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
    role: &str,
) -> ReadResult<Option<Value>> {
    if !hex_id(id, 24) {
        return Ok(None);
    }
    let status_sql = remediations::display_status(db);
    let Some(mut change) = read_rows(
        db,
        &format!(
            "SELECT c.*, {status_sql} AS display_status FROM changes c
        LEFT JOIN release_tracking r ON r.id = c.id WHERE c.id = ?"
        ),
        &[id.to_owned()],
    )?
    .pop() else {
        return Ok(None);
    };
    let data = decode(&change["data"])?;
    let plan_data = &data["plan"];
    let binary = change["strategy"] == "standalone-binary";
    change["native_executable"] = json!(binary && data["native_executable"] == true);
    let iac = change["strategy"] == "iac-image";
    let operator = role != "viewer";
    let admin = role == "admin";
    let status = change["status"].as_str().unwrap_or_default();
    let mut plan = if binary {
        let profile = &plan_data["profile"];
        let mut plan = fields(profile, &["path", "digest", "delivery"]);
        if profile["delivery"] == "bundle" {
            plan = fields(
                profile,
                &[
                    "delivery",
                    "bundle_name",
                    "base_image",
                    "output",
                    "path",
                    "additional",
                    "builder",
                    "build",
                    "test",
                ],
            );
        }
        if is_scalar(&plan_data["candidate"]) {
            plan["candidate"] = plan_data["candidate"].clone();
        }
        plan
    } else {
        fields(
            plan_data,
            &[
                "package",
                "installed",
                "current",
                "fixed",
                "namespace",
                "deployment",
                "container",
                "file",
                "dockerfile",
            ],
        )
    };
    if !binary && plan["package"].is_null() && is_scalar(&data["finding"]["package"]) {
        plan["package"] = data["finding"]["package"].clone();
    }
    if change["strategy"] == "docker-base"
        && plan["dockerfile"].is_null()
        && is_scalar(&plan_data["files"][0])
    {
        plan["dockerfile"] = plan_data["files"][0].clone();
    }
    let mut evidence = fields(
        &data,
        &[
            "revision",
            "patch_sha256",
            "lock_sha256",
            "candidate_image",
            "binary_sha256",
        ],
    );
    if binary
        && plan["delivery"] == "bundle"
        && let Some(files) = data["binary_files"].as_array()
    {
        evidence["binary_files"] = json!(
            files
                .iter()
                .map(|file| fields(file, &["output", "path", "sha256", "bytes"]))
                .collect::<Vec<_>>()
        );
    }
    if iac && is_scalar(&data["image_verification"]["image"]) {
        evidence["upstream_image"] = data["image_verification"]["image"].clone();
    }
    if change["strategy"] == "docker-base" && is_scalar(&data["image_verification"]["digest"]) {
        evidence["verification_image_id"] = data["image_verification"]["digest"].clone();
        if is_scalar(&data["image_verification"]["nginx_version"]) {
            evidence["nginx_version"] = data["image_verification"]["nginx_version"].clone();
        }
    }
    let (hold, policy) = remediations::approval_requirements(db, &change)?.unwrap_or_default();
    let policy_url = (admin && policy.is_object())
        .then(|| change["asset_id"].as_str())
        .flatten()
        .map(|asset| {
            link(
                "/settings/policy",
                &[("repository", asset)],
                "#approval-policy-editor",
            )
        });
    let approval = (status == "awaiting_approval").then(|| {
        json!({
            "hold":hold,"verification":null,"requires_administrator":!admin,
            "policy":operator.then_some(&policy),"policy_url":policy_url,
            "policy_version":admin.then(|| policy["version"].as_str().map_or_else(
                || crate::approval::policy_version(None, None), str::to_owned
            ))
        })
    });
    let origin = param(query, "from");
    let from = context(
        origin,
        &[
            "/",
            "/remediations",
            "/app/remediations",
            "/app/queue",
            "/binaries",
        ],
        |_| true,
    );
    let params = from.map_or_else(Vec::new, |from| vec![("from", from)]);
    let base = format!("/remediations/{id}");
    let refresh = link(&base, &params, "");
    let (back, back_label) = match from.and_then(return_path) {
        Some(("/", _, _)) => (origin, "Overview"),
        Some(("/binaries", _, _)) => (origin, "Standalone executables"),
        Some(("/app/queue", _, fragment))
            if fragment == "scheduled-merges" || fragment.starts_with("scheduled-merges/") =>
        {
            (origin, "Scheduled merges")
        }
        Some(("/app/queue", _, fragment))
            if fragment == "release-trackers" || fragment.starts_with("release-trackers/") =>
        {
            (origin, "Release trackers")
        }
        Some(("/app/queue", _, fragment))
            if fragment == "remediation-jobs" || fragment.starts_with("remediation-jobs/") =>
        {
            (origin, "Remediation jobs")
        }
        Some(("/remediations" | "/app/remediations", _, _)) => (origin, "Remediations"),
        _ => ("/remediations", "Remediations"),
    };
    let mut events = Vec::new();
    let mut rollout_observation = Value::Null;
    let mut rollout_unavailable = Value::Null;
    let mut rollout_expected_image = None;
    let rollout_audit = |target: &str| {
        let query = serde_urlencoded::to_string([
            ("kind", crate::operational_audit::KUBERNETES_ROLLOUT),
            ("target", target),
        ])
        .expect("serializable rollout audit filters");
        format!("{}?{query}", crate::operational_audit::PATH)
    };
    for event in read_rows(
        db,
        "SELECT id, kind, created_at, data FROM audit WHERE change_id = ? ORDER BY created_at, id",
        &[id.to_owned()],
    )? {
        let event_data = decode(&event["data"])?;
        let kind = match event["kind"].as_str().unwrap_or_default() {
            "check" if event_data["label"] == "Kubernetes running image" => "rollout_check",
            kind => kind,
        };
        let fields_to_show: &[&str] = match kind {
            "transition" => &["to", "note"],
            crate::assignment::KIND if operator => &["owner", "previous_owner", "actor"],
            crate::assignment::KIND => &["owner"],
            "check"
                if operator
                    && (event_data["label"] == crate::auth::docker_access::REQUEST_CHECK
                        || event_data["label"]
                            == crate::deployment::placed_observation::CANCEL_CHECK) =>
            {
                &["label", "passed", "log", "actor"]
            }
            "check"
                if operator && crate::operational_audit::is_docker_rollout_check(&event_data) =>
            {
                &[
                    "label",
                    "passed",
                    "round",
                    "log",
                    "actor",
                    "container_id",
                    "docker_daemon_id",
                    "observed_image",
                    "health",
                ]
            }
            "check" => &["label", "passed", "round", "log"],
            "rollout_check" => &[
                "label",
                "passed",
                "round",
                "log",
                "ready",
                "expected",
                "unexpected",
            ],
            "independent" => &["passed"],
            "rollout_schedule" if operator => &["status", "actor"],
            "rollout_schedule" => &["status"],
            crate::kubernetes::STAGED_TARGET_AUTHORIZED
            | crate::kubernetes::STAGED_TARGET_REVOKED
                if operator =>
            {
                &[
                    "actor",
                    "context",
                    "namespace",
                    "deployment",
                    "container",
                    "image",
                    "connection_name",
                ]
            }
            "merge" => &["note", "confirmed"],
            "rollout_unavailable"
            | crate::kubernetes::SCOPE_REJECTED
            | "binary_installation_unavailable" => &["note"],
            "release_tracking" if operator => &[
                "status",
                "note",
                "build_revision",
                "build_number",
                "image",
                "ready",
                "expected",
                "connection_name",
                "context",
                "namespace",
                "deployment",
                "container",
                "application",
                "application_namespace",
                "deployment_uid",
                "generation",
                "infrastructure_revision",
                "infrastructure_manifest",
            ],
            "release_tracking" => &[
                "status",
                "note",
                "build_revision",
                "build_number",
                "image",
                "ready",
                "expected",
            ],
            crate::release_poll::REQUEST_EVENT if operator => &["action", "actor", "due_at"],
            crate::release_poll::REQUEST_EVENT => &["action"],
            crate::release_settings::AUDIT_EVENT if operator => &["actor", "scheduled"],
            crate::release_settings::AUDIT_EVENT => &["scheduled"],
            "proposal" => &["provider", "model", "round", "note", "files"],
            _ => &[],
        };
        let mut details = fields(&event_data, fields_to_show);
        if operator
            && matches!(
                kind,
                crate::release_poll::REQUEST_EVENT | crate::release_settings::AUDIT_EVENT
            )
            && let Some(jobs) = event_data["canceled_jobs"].as_array()
        {
            details["canceled_jobs"] =
                json!(jobs.iter().filter_map(Value::as_i64).collect::<Vec<_>>());
        }
        if operator
            && kind == "release_tracking"
            && let Some(sources) = event_data["argo_source_revisions"].as_array()
        {
            details["argo_source_revisions"] = json!(
                sources
                    .iter()
                    .map(|source| fields(source, &["position", "reference", "revision"]))
                    .collect::<Vec<_>>()
            );
        }
        if operator
            && kind == "check"
            && matches!(
                event_data["label"].as_str(),
                Some("Rendered Argo Kustomize image pin" | "Rendered Argo Helm image pin")
            )
            && event_data["argo_render"].is_object()
        {
            details["argo_render"] = fields(
                &event_data["argo_render"],
                &[
                    "application_file",
                    "deployment_revision",
                    "source_repository",
                    "source_revision",
                    "source_overlay",
                    "chart_repository",
                    "chart_target_revision_before",
                    "chart_revision",
                    "chart_path",
                    "values_repository",
                    "values_revision",
                    "candidate_values_revision",
                    "baseline_image",
                    "observed_image",
                    "replacement_image",
                ],
            );
            let (field, audit_kind) = if event_data["label"] == "Rendered Argo Helm image pin" {
                (
                    "candidate_values_revision",
                    crate::operational_audit::ARGO_HELM_RENDER,
                )
            } else {
                (
                    "source_revision",
                    crate::operational_audit::ARGO_KUSTOMIZE_RENDER,
                )
            };
            if admin
                && let Some(revision) = event_data["argo_render"][field]
                    .as_str()
                    .filter(|value| crate::committed::revision_id(value))
            {
                details["render_audit_url"] = json!(format!(
                    "{}?kind={}&target={revision}",
                    crate::operational_audit::PATH,
                    audit_kind,
                ));
            }
        }
        if admin
            && kind == "release_tracking"
            && details["status"] == "verified"
            && let (Some(revision), Some(context), Some(namespace), Some(application)) = (
                details["infrastructure_revision"]
                    .as_str()
                    .filter(|value| crate::publication::commit_id(value)),
                details["context"].as_str(),
                details["application_namespace"].as_str(),
                details["application"].as_str(),
            )
        {
            let asset = crate::kubernetes::discovery::trace::application_id(
                context,
                namespace,
                application,
            );
            let query = serde_urlencoded::to_string([
                ("kind", crate::operational_audit::ARGO_SYNC),
                ("target", revision),
                ("argo_asset", asset.as_str()),
            ])
            .expect("serializable Argo CD audit filters");
            details["infrastructure_sync_audit_url"] =
                json!(format!("{}?{query}", crate::operational_audit::PATH));
        }
        if kind == "rollout_schedule" && operator {
            if let Some(at) = event_data["details"]["not_before"]
                .as_i64()
                .and_then(|at| chrono::DateTime::from_timestamp(at, 0))
            {
                details["earliest"] = json!(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            }
            if let Some(note) = event_data["details"]["note"]
                .as_str()
                .filter(|note| !note.is_empty())
            {
                details["note"] = json!(note);
            }
        }
        if admin
            && kind == crate::release_poll::REQUEST_EVENT
            && let Some(request) = event_data["request"]
                .as_str()
                .filter(|request| hex_id(request, 32))
        {
            details["request_audit_url"] = json!(format!(
                "{}?kind=rollout&target={request}",
                crate::operational_audit::PATH
            ));
        }
        if operator && kind == "transition" && event_data["to"] == "approved" {
            if let Some(independent) = event_data["policy"]["independent"].as_bool() {
                let revision = event_data["policy"]["revision"].as_i64();
                let audit_url = if admin {
                    revision
                        .zip(change["asset_id"].as_str())
                        .map(|(revision, repository)| {
                            let target = format!("policy:{repository}:{revision}");
                            link(
                                crate::operational_audit::PATH,
                                &[("kind", "approval_policy_saved"), ("target", &target)],
                                "",
                            )
                        })
                } else {
                    None
                };
                details["policy"] = json!({
                    "revision":revision,"independent":independent,"audit_url":audit_url
                });
            }
            details["actor"] = event_data["actor"]
                .as_str()
                .filter(|actor| !actor.trim().is_empty())
                .map_or(Value::Null, |actor| json!(actor));
        } else if operator
            && kind == "transition"
            && matches!(
                event_data["to"].as_str(),
                Some("rolling_back" | "rolled_back")
            )
            && let Some(actor) = event_data["actor"]
                .as_str()
                .filter(|actor| !actor.trim().is_empty())
        {
            details["actor"] = json!(actor);
        }
        if matches!(
            kind,
            "rollout_check" | "rollout_unavailable" | crate::kubernetes::SCOPE_REJECTED
        ) && operator
        {
            for field in ["connection", "connection_name", "actor"] {
                if is_scalar(&event_data[field]) {
                    details[field] = event_data[field].clone();
                }
            }
            for field in ["context", "namespace", "deployment", "container"] {
                if let Some(value) = event_data[field].as_str().filter(|value| !value.is_empty()) {
                    details[field] = json!(value);
                }
            }
        }
        let event_url = format!(
            "{refresh}#execution-event-{}",
            event["id"].as_str().unwrap_or_default()
        );
        if kind == "rollout_check" {
            rollout_expected_image = event_data["image"].as_str().map(str::to_owned);
            details["issues"] = json!(text_list(&event_data["issues"]));
            if operator {
                for field in [
                    "image",
                    "declared_image",
                    "deployment_uid",
                    "generation",
                    "resource_version",
                ] {
                    if is_scalar(&event_data[field]) {
                        details[field] = event_data[field].clone();
                    }
                }
                details["ready_pod_uids"] = json!(text_list(&event_data["ready_pod_uids"]));
                if event_data["argo_chart"].is_object() {
                    details["argo_chart"] = fields(
                        &event_data["argo_chart"],
                        &["chart_revision", "application_uid"],
                    );
                }
            }
            if admin {
                if let Some(uid) = details["deployment_uid"]
                    .as_str()
                    .filter(|uid| !uid.is_empty())
                {
                    details["deployment_audit_url"] = json!(rollout_audit(uid));
                }
                if let Some(pods) = details["ready_pod_uids"].as_array() {
                    let links = pods
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|uid| (uid.to_owned(), json!(rollout_audit(uid))))
                        .collect::<serde_json::Map<_, _>>();
                    details["pod_audit_urls"] = Value::Object(links);
                }
            }
            rollout_observation = details.clone();
            rollout_observation["created_at"] = event["created_at"].clone();
            rollout_observation["url"] = json!(event_url);
            if admin && let Some(event_id) = event["id"].as_str() {
                rollout_observation["audit_url"] = json!(rollout_audit(event_id));
            }
            rollout_unavailable = Value::Null;
        } else if matches!(
            kind,
            "rollout_unavailable" | crate::kubernetes::SCOPE_REJECTED
        ) {
            if let Some(image) = event_data["image"].as_str() {
                rollout_expected_image = Some(image.to_owned());
            }
            rollout_unavailable = details.clone();
            rollout_unavailable["held"] = json!(kind == crate::kubernetes::SCOPE_REJECTED);
            rollout_unavailable["created_at"] = event["created_at"].clone();
            rollout_unavailable["url"] = json!(event_url);
            if admin && let Some(event_id) = event["id"].as_str() {
                rollout_unavailable["audit_url"] = json!(rollout_audit(event_id));
            }
        } else if kind == "export" {
            details["url"] = json!(safe_external(&event_data["url"]));
        }
        let mut item = fields(&event, &["id", "kind", "created_at"]);
        item["kind"] = json!(kind);
        item["details"] = details;
        events.push(item);
    }
    let staged_target_history = events.iter().any(|event| {
        matches!(
            event["kind"].as_str(),
            Some(
                crate::kubernetes::STAGED_TARGET_AUTHORIZED
                    | crate::kubernetes::STAGED_TARGET_REVOKED
            )
        )
    });
    let rollout_audit_url = (admin
        && (!rollout_observation.is_null()
            || !rollout_unavailable.is_null()
            || staged_target_history))
        .then(|| rollout_audit(id));
    let rollout_image = if iac {
        data["image_verification"]["image"].as_str()
    } else {
        data["staged_kubernetes_target"]["image"]
            .as_str()
            .or(rollout_expected_image.as_deref())
    };
    let image_audit_url = rollout_image
        .filter(|image| admin && !image.is_empty())
        .map(rollout_audit);
    let rollout_target = operator.then(|| {
        let target = if iac {
            plan_data
        } else {
            &data["staged_kubernetes_target"]
        };
        fields(target, &["context", "namespace", "deployment", "container"])
    });
    let staged_images = text_list(&data["candidate_registry_digests"]);
    let staged_review = if operator
        && !iac
        && !binary
        && status == "monitoring"
        && !staged_images.is_empty()
    {
        let docker_schedule_pending = db
            .one(
                "SELECT id FROM rollout_schedules WHERE id=?1 AND status=?2",
                &[&id, &crate::rollout_schedule::PENDING],
                |row| row.get::<_, String>(0),
            )?
            .is_some();
        let connections = db.query(
            "SELECT id, name, data FROM inventory_connections WHERE kind = 'cluster' ORDER BY lower(name), id",
            &[],
            |row| {
                let config: Value = serde_json::from_str(&row.get::<_,String>(2)?)?;
                Ok(json!({"id":row.get::<_,String>(0)?,"name":row.get::<_,String>(1)?,
                    "context":config["target"],"revision":crate::kubernetes::staged_connection_revision(&config)}))
            },
        )?;
        Some(json!({
            "revision":format!("{:x}", Sha256::digest(change["data"].as_str().unwrap_or_default().as_bytes())),
            "images":staged_images,
            "connections":connections,
            "docker_schedule_pending":docker_schedule_pending,
            "docker_schedule_url":(admin && docker_schedule_pending)
                .then(|| format!("/settings/policy#rollout-schedule-{id}")),
            "selected":fields(&data["staged_kubernetes_target"], &["connection","namespace","deployment","container","image"]),
        }))
    } else {
        None
    };
    let mut rollout = ((iac && matches!(status,"approved"|"deployed"))
        || staged_review.is_some()
        || (!iac && !binary && matches!(status, "monitoring" | "deployed")
            && (!rollout_observation.is_null() || !rollout_unavailable.is_null()))).then(||json!({
        "verified":status=="deployed" && (iac || rollout_observation["passed"] == true),
        "image":rollout_image,"observation":rollout_observation,"unavailable":rollout_unavailable,
        "audit_url":rollout_audit_url,"image_audit_url":image_audit_url,"target":rollout_target,"staged_review":staged_review,
        "staged_authorized":!data["staged_kubernetes_target"].is_null(),
    }));
    if let Some(rollout) = &mut rollout
        && operator
    {
        rollout["worker_check"] = db.one(
            "SELECT id, CASE WHEN finished_at IS NOT NULL AND failure IS NOT NULL THEN 'failed'
                WHEN finished_at IS NOT NULL THEN 'complete'
                WHEN lease_until > ?3 THEN 'running' ELSE 'queued' END,
                failure, json_extract(payload, '$.worker_installation'), json_extract(payload, '$.worker_pool')
             FROM rust_jobs WHERE kind=?1 AND json_extract(payload, '$.id')=?2 ORDER BY id DESC LIMIT 1",
            &[&crate::kubernetes::ROLLOUT_JOB, &id, &crate::worker::now()],
            |row| Ok(json!({"id":row.get::<_, i64>(0)?,"status":row.get::<_, String>(1)?,
                "failure":row.get::<_, Option<String>>(2)?,"worker":row.get::<_, Option<String>>(3)?,
                "worker_pool":row.get::<_, Option<String>>(4)?})),
        )?.unwrap_or(Value::Null);
        if let Some(pool) = rollout["worker_check"]["worker_pool"]
            .as_str()
            .map(str::to_owned)
        {
            let pools = crate::worker_pools::availability(
                db,
                crate::worker::now(),
                &[pool.as_str()].into_iter().collect(),
            )?;
            rollout["worker_check"]["worker_pool_name"] = pools[&pool]["name"].clone();
            rollout["worker_check"]["worker_pool_online"] = pools[&pool]["online"].clone();
        }
    }
    let mut release = match db {
        ReadConnection::Sqlite(db) => crate::release::get(db, id)?.unwrap_or(Value::Null),
        _ => crate::release::postgres::get(db, id)?.unwrap_or(Value::Null),
    };
    if release["tracking"].is_object()
        && let Some(url) = events
            .iter()
            .rev()
            .find_map(|event| event["details"]["request_audit_url"].as_str())
    {
        release["tracking"]["request_audit_url"] = json!(url);
    }
    if admin
        && release["tracking"]["status"] == "verified"
        && let Some(event_id) = events
            .iter()
            .rev()
            .find(|event| {
                event["kind"] == "release_tracking" && event["details"]["status"] == "verified"
            })
            .and_then(|event| event["id"].as_str())
    {
        let query = serde_urlencoded::to_string([("kind", "rollout"), ("target", event_id)])
            .expect("serializable release audit filters");
        release["tracking"]["verification_audit_url"] =
            json!(format!("{}?{query}", crate::operational_audit::PATH));
    }
    if operator {
        let eligible = status == "approved"
            && matches!(
                change["strategy"].as_str(),
                Some("docker-base" | "composer" | "npm" | "gomod")
            )
            && data["image_verification"].is_object();
        crate::release::guidance::decorate(db, id, &data, admin, eligible, &mut release)?;
    }
    let tracking_active =
        release["tracking"]["next_at"].is_string() || release["tracking"]["checking"] == true;
    let original = if binary {
        super::asset_detail::asset_link(&plan_data["binary"])
    } else {
        let finding = change["finding_id"].as_str().unwrap_or_default();
        if hex_id(finding, 64)
            && db
                .one(
                    "SELECT 1 FROM findings f JOIN assets a ON a.id = f.asset_id WHERE f.id = ?",
                    &[&finding],
                    |_| Ok(()),
                )?
                .is_some()
        {
            Some(format!("/findings/{finding}#finding-details"))
        } else {
            None
        }
    };
    let previous = match data["retry_of"].as_str().filter(|previous|hex_id(previous,24) && *previous!=id) {
        Some(previous)=>db.one("SELECT p.id FROM changes p JOIN changes c ON c.id=?1
            WHERE p.id=?2 AND p.status='failed' AND p.asset_id=c.asset_id AND p.finding_id=c.finding_id
            AND p.strategy=c.strategy",&[&id,&previous],|row| row.get::<_,String>(0))?,
        None=>None,
    };
    let next = if status == "failed" {
        db.one("SELECT n.id FROM changes n JOIN changes c ON c.id=?1
            WHERE n.id<>c.id AND n.asset_id=c.asset_id AND n.finding_id=c.finding_id AND n.strategy=c.strategy
            AND json_extract(n.data, '$.retry_of')=c.id ORDER BY n.created_at DESC,n.id LIMIT 1",&[&id],|row|row.get::<_,String>(0))?
            .filter(|next|hex_id(next,24))
    } else {
        None
    };
    let patch = if operator {
        data["patch"].as_str()
    } else {
        None
    };
    let owner = events
        .iter()
        .rev()
        .find(|event| event["kind"] == crate::assignment::KIND)
        .map_or(Value::Null, |event| event["details"]["owner"].clone());
    let mut payload = json!({
        "title":data["title"].as_str().or(data["finding"]["advisory"].as_str()).unwrap_or(&id[..8]),
        "change":fields(&change,&["id","strategy","status","display_status","native_executable"]),"evidence":evidence,"plan":plan,"urls":{
            "back":back,"back_label":back_label,"back_to_release_trackers":back_label == "Release trackers",
            "refresh":refresh,"progress":link(&format!("/api/remediations/{id}"),&params,""),"original":original,
            "previous_attempt":previous.map(|id|link(&format!("/remediations/{id}"),&params,"#execution-timeline")),
            "next_attempt":next.map(|id|link(&format!("/remediations/{id}"),&params,"#execution-timeline")),
            "patch":patch.map(|_|link(&format!("{base}/patch"),&params,""))
        },"owner":owner,"actions":{},"approval":approval,"rollout":rollout,"patch":patch,"pull_request":null,"release":release,"events":events
    });
    payload["progress"] = json!({"active":remediations::ACTIVE.contains(&status)||tracking_active});
    Ok(Some(payload))
}

pub(super) fn safe_external(value: &Value) -> Option<&str> {
    let url = value.as_str()?;
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    (matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        && !authority.is_empty()
        && !authority.contains('@')
        && !url.bytes().any(|b| b <= b' ' || b == 127 || b == b'\\'))
    .then_some(url)
}

pub(super) fn patch(db: &Connection, id: &str) -> Result<Option<String>> {
    read_patch(&ReadConnection::Sqlite(db), id).map_err(read_error)
}

pub(super) fn read_patch(db: &ReadConnection<'_>, id: &str) -> ReadResult<Option<String>> {
    if !hex_id(id, 24) {
        return Ok(None);
    }
    let raw: Option<String> = db.one("SELECT data FROM changes WHERE id = ?", &[&id], |row| {
        row.get(0)
    })?;
    let data: Option<Value> = raw.as_deref().map(serde_json::from_str).transpose()?;
    Ok(data.and_then(|data| data["patch"].as_str().map(str::to_owned)))
}
