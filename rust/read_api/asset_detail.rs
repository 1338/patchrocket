use sha2::{Digest, Sha256};

use super::*;

pub(super) fn data(db: &Connection, id: &str, query: &Query, admin: bool) -> Result<Option<Value>> {
    read_data(&ReadConnection::Sqlite(db), id, query, admin).map_err(read_error)
}

pub(super) fn read_data(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
    admin: bool,
) -> ReadResult<Option<Value>> {
    if !hex_id(id, 64) {
        return Ok(None);
    }
    let scan_state = assets::scan_state();
    let failed_at = assets::FAILED_AT;
    let schedule_state = assets::SCHEDULE_STATE;
    let Some(asset) = read_rows(db, &format!("SELECT a.*, {scan_state} AS scan_state, {failed_at} AS failed_at,
        {schedule_state} AS schedule_state, s.next_at, s.interval_seconds,
        json_extract(s.data, '$.outcome') AS schedule_outcome, json_extract(s.data, '$.attempted_at') AS schedule_attempted_at,
        json_extract(s.data, '$.failure_reason') AS schedule_failure_reason
        FROM assets a LEFT JOIN scan_schedules s ON s.id = a.id WHERE a.id = ?"), &[id.to_owned()])?.pop() else {
        return Ok(None);
    };
    let metadata = decode(&asset["data"])?;
    let image_scan_audit = if admin
        && asset["kind"] == "image"
        && let Some(reference) = crate::asset_schedules::registry_reference(&metadata)
    {
        db.one(
            "SELECT EXISTS(SELECT 1 FROM operational_audit WHERE kind='on_demand_asset_scan'
                AND json_extract(data, '$.image_reference') = ?1)",
            &[&reference],
            |row| row.get::<_, bool>(0),
        )?
        .unwrap_or_default()
        .then(|| {
            link(
                crate::operational_audit::PATH,
                &[("kind", "on_demand_asset_scan"), ("target", &reference)],
                "",
            )
        })
    } else {
        None
    };
    let linux_connection = if admin && asset["kind"] == "linux" {
        crate::linux_hosts::observed_connection(db, id, &metadata)?
    } else {
        None
    };
    let scan = {
        let mut scan = fields(&metadata, &["scan_source", "scanned_at"]);
        scan["scan_state"] = asset["scan_state"].clone();
        scan["scan_attempted_at"] = asset["failed_at"].clone();
        if admin
            && asset["scan_state"] == "failed"
            && metadata["scan_attempted_at"] == asset["failed_at"]
        {
            scan["failure_reason"] = metadata["scan_failure_reason"].clone();
        }
        if asset["scan_state"] == "failed"
            && asset["schedule_outcome"] == "failed"
            && !asset["schedule_attempted_at"].is_null()
            && asset["schedule_attempted_at"] == asset["failed_at"]
        {
            scan["schedule_state"] = asset["schedule_state"].clone();
            if admin {
                scan["failure_reason"] = asset["schedule_failure_reason"].clone();
            }
        }
        if asset["scan_state"] == "failed"
            && let Some((_, connection)) = &linux_connection
            && connection["last_scan"]["status"] == "failed"
            && connection["last_scan"]["finished_at"] == asset["failed_at"]
        {
            scan["failure_reason"] = connection["last_scan"]["failure_reason"].clone();
        }
        scan
    };
    let schedule = (asset["schedule_state"] != "unscheduled").then(|| json!({
        "state":asset["schedule_state"],"interval_minutes":asset["interval_seconds"].as_i64().unwrap_or_default() / 60,
        "next_at":asset["next_at"],"attempted_at":asset["schedule_attempted_at"],"outcome":asset["schedule_outcome"]
    }));
    let findings_query = Query::from([("asset".into(), id.to_owned())]);
    let finding_list = super::finding_list(db, &findings_query)?;
    let mut findings = Vec::new();
    let origin = param(query, "from");
    let (back, back_label) = safe_back(origin);
    let preview_query = if origin == back {
        vec![("from", back)]
    } else {
        Vec::new()
    };
    let asset_url = link(&format!("/assets/{id}"), &preview_query, "");
    for item in finding_list["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .take(25)
    {
        let finding_id = item["id"].as_str().unwrap_or_default();
        let preview = format!("{asset_url}#asset-finding-{finding_id}");
        let mut finding = fields(item, &["id", "source", "asset_name", "last_seen"]);
        finding["active"] = json!(item["active"] == 1);
        finding["details"] = item["details"].clone();
        finding["asset_url"] = json!(asset_link(&item["asset_id"]));
        finding["url"] = json!(link(
            &format!("/findings/{finding_id}"),
            &[("from", &preview)],
            ""
        ));
        findings.push(finding);
    }
    let scope = "WITH RECURSIVE scope(id) AS (SELECT id FROM assets WHERE id = ? UNION SELECT l.target_id FROM asset_links l
        JOIN scope s ON l.source_id = s.id WHERE l.kind IN ('HOSTS', 'RUNS'))";
    let coverage = read_rows(db, &format!("{scope}, coverage AS (
        SELECT {scan_state} AS state FROM scope JOIN assets a ON a.id = scope.id LEFT JOIN scan_schedules s ON s.id = a.id
        ) SELECT COUNT(CASE WHEN state = 'recorded' THEN 1 END) AS recorded, COUNT(CASE WHEN state = 'failed' THEN 1 END) AS failed,
        COUNT(CASE WHEN state = 'unscanned' THEN 1 END) AS unscanned FROM coverage"), &[id.to_owned()])?.pop().expect("aggregate returns one row");
    let has_history = db.one(&format!("{scope} SELECT EXISTS(SELECT 1 FROM findings WHERE asset_id IN (SELECT id FROM scope) AND active = 0)"), &[&id], |row| row.get::<_, bool>(0))?.unwrap_or_default();
    let registry_digests = if asset["kind"] == "image" {
        let mut digests = Vec::new();
        for digest in text_list(&metadata["repo_digests"]) {
            if assets::registry_digest(digest)
                && asset["name"] != digest
                && metadata["digest"] != digest
                && !digests.contains(&digest)
            {
                digests.push(digest);
            }
        }
        digests
    } else {
        Vec::new()
    };
    let infrastructure = metadata["role"] == "infrastructure";
    let report = &metadata["infra_report"];
    let infra_report = (infrastructure && !report.is_null()).then(|| json!({
        "skipped":report["skipped"].as_i64().unwrap_or_default(),
        "skipped_files":list(&report["skipped_files"]).map(|entry| fields(entry, &["path","reason"])).collect::<Vec<_>>(),
        "revision":report["revision"].as_str().filter(|revision| crate::committed::revision_id(revision)),
        "resources":list(&report["resources"]).map(|entry| {
            let mut item = fields(entry, &["kind","name","namespace","namespace_from","path","module_source","module_directory"]);
            item["kustomize_overlays"] = json!(text_list(&entry["kustomize_overlays"]));
            item["declared_images"] = json!(list(&entry["declared_images"]).filter_map(|container| {
                Some(json!({"name":container["name"].as_str()?,"image":container["image"].as_str()?,
                    "init":container["init"] == true}))
            }).collect::<Vec<_>>());
            item["observed_url"] = json!(asset_link(&entry["observed"]));
            item
        }).collect::<Vec<_>>(),
        "external":list(&report["external"]).map(|entry| fields(entry, &["kind","target","path"])).collect::<Vec<_>>(),
        "applications":list(&report["applications"]).map(|entry| {
            let mut item = fields(entry, &["file","name","namespace"]);
            item["sources"] = json!(argo_sources(&entry["sources"]));
            item
        }).collect::<Vec<_>>(),
        "terraform":text_list(&report["terraform"]),
        "kustomize_images":list(&report["kustomize_images"]).map(|entry| fields(entry, &["path","name","new_name","tag","digest"])).collect::<Vec<_>>(),
    }));
    let components = metadata["sbom"]
        .get("components")
        .or_else(|| metadata.get("components"))
        .unwrap_or(&Value::Null);
    let mut facts = fields(
        &metadata,
        &[
            "reference",
            "digest",
            "image",
            "declared_image",
            "revision",
            "role",
            "infra_context",
            "hostname",
            "tools",
            "ssh_alias",
            "ssh_port",
            "os",
            "kernel",
            "manager",
            "controller",
            "platform",
            "discovery_source",
            "collected_at",
            "subdirectory",
            "branch",
            "discovery_state",
            "scope",
            "phase",
            "health",
            "running",
        ],
    );
    if asset["kind"] == "binary" && is_scalar(&metadata["path"]) {
        facts["path"] = metadata["path"].clone();
        if metadata["delivery"] == "bundle" {
            facts["delivery"] = json!("bundle");
        }
    }
    if matches!(asset["kind"].as_str(), Some("docker" | "container"))
        && metadata["daemon_id"].is_string()
    {
        facts["docker_context"] = metadata["context"].clone();
        facts["docker_daemon_id"] = metadata["daemon_id"].clone();
    } else if asset["kind"] == "image" && metadata["docker_daemon_id"].is_string() {
        facts["docker_context"] = metadata["docker_context"].clone();
        facts["docker_daemon_id"] = metadata["docker_daemon_id"].clone();
    }
    let links = read_rows(
        db,
        "SELECT l.*, a.name, a.kind AS asset_kind, a.id, p.path AS provisioning_file,
            NULLIF(p.revision, '') AS provisioning_revision, r.data AS provisioning_repository FROM asset_links l
        JOIN assets a ON a.id = CASE WHEN l.source_id = ?1 THEN l.target_id ELSE l.source_id END
        LEFT JOIN provisioning_link_files p ON l.kind='PROVISIONED_FROM' AND p.asset_id=l.source_id AND p.repository_id=l.target_id
        LEFT JOIN assets r ON r.id=p.repository_id AND r.kind='repository'
        WHERE l.source_id = ?1 OR l.target_id = ?1 ORDER BY l.kind, a.name, a.id, l.source_id",
        &[id.to_owned()],
    )?
    .into_iter()
    .map(|row| {
        let mut entry = fields(
            &row,
            &["name", "asset_kind", "kind", "discovery", "observed_at"],
        );
        let file = row["provisioning_file"].as_str();
        let file_issue = provisioning_file_issue(&row)?;
        entry["url"] = json!(asset_link(&row["id"]).map(|url| {
            if row["source_id"] == id && file_issue.is_none() && let Some(file) = file {
                link(&url, &[("infra_path",file),("infra_exact","1")], "#infrastructure-declarations")
            } else {
                url
            }
        }));
        entry["provisioning_file"] = row["provisioning_file"].clone();
        entry["provisioning_revision"] = row["provisioning_revision"].clone();
        entry["provisioning_file_issue"] = json!(file_issue);
        if admin && file_issue.is_some() && let (Some(host), Some(repository)) = (row["source_id"].as_str(), row["target_id"].as_str()) {
            entry["repair_url"] = json!(link("/settings/connections",
                &[("link_asset",host),("link_repository",repository),("relationship","provisioning")], "#repository-links"));
        }
        let identity = json!([row["source_id"], row["kind"], row["target_id"]]);
        entry["edge"] = json!(format!("{:x}", Sha256::digest(identity.to_string())));
        entry["outgoing"] = json!(row["source_id"] == id);
        Ok(entry)
    })
    .collect::<ReadResult<Vec<_>>>()?;
    let findings_from = format!("{asset_url}#asset-vulnerabilities");
    let linux_scan_connection = linux_connection
        .as_ref()
        .filter(|(_, connection)| {
            connection["credential"]
                .as_str()
                .is_some_and(crate::secrets::valid_reference)
        })
        .map(|(id, _)| id.clone());
    let scan_settings = match (admin, asset["kind"].as_str()) {
        (true, Some("image" | "repository")) => Some(link(
            "/settings/scanning",
            &[("asset", id)],
            "#recurring-scans",
        )),
        (true, Some("linux")) => linux_connection.map(|(connection, _)| {
            link(
                crate::linux_hosts::PATH,
                &[("edit", &connection)],
                "#linux-host-editor",
            )
        }),
        _ => None,
    };
    let urls = json!({
        "back":back,"back_label":back_label,
        "image_scan_audit":image_scan_audit,
        "docker_scan_audit":(admin && asset["kind"] == "image").then(|| {
            metadata["docker_daemon_id"].as_str().filter(|daemon| crate::deployment::valid_docker_daemon_id(daemon))
                .map(|daemon| link(crate::operational_audit::PATH, &[
                    ("kind", "asset_scan_runs"), ("target", id), ("scan_daemon", daemon),
                    ("asset_return", &format!("/assets/{id}#asset-details")),
                ], ""))
        }).flatten(),
        "scan_schedule":scan_settings,
        "scan_workers":(scan["failure_reason"] == crate::scanner::TRIVY_MISSING)
            .then_some("/app/queue?worker_transport=jobs#workers"),
        "scanner_settings":(scan["failure_reason"] == crate::scanner::TRIVY_TIMEOUT)
            .then_some("/settings/connections#scanner"),
        "manage_scan_schedule":(admin && schedule.is_some())
            .then(|| link("/settings/scanning",&[("asset",id)],"#recurring-scans")),
        "link_repository":(admin && matches!(asset["kind"].as_str(),Some("image"|"workload"|"container"|"linux")))
            .then(|| link("/settings/connections",&[("link_asset",id)],"#repository-links")),
        "link_provisioning_host":(admin && infrastructure)
            .then(|| link("/settings/connections",&[("link_repository",id),("relationship","provisioning")],"#repository-links")),
        "sbom":(!metadata["sbom"].is_null()).then(|| format!("/assets/{id}/sbom")),
        "findings":link("/findings", &[("asset",id),("from",&findings_from)], ""),
        "advisories":link("/findings", &[("asset",id),("from",&findings_from),("view","advisories")], ""),
        "scan_history":has_history.then(|| link("/findings", &[("asset",id),("from",&findings_from),("observation","absent")], ""))
    });
    let argo = (asset["kind"] == "argo-application").then(|| argo_data(&metadata));
    let infrastructure_runs = if infrastructure && admin {
        infrastructure_runs(db, id)?
    } else {
        Vec::new()
    };
    Ok(Some(json!({
        "title":asset["name"],"asset":fields(&asset,&["id","kind","observed_at"]),"scan":scan,"scan_coverage":coverage,"scan_schedule":schedule,
        "linux_scan_connection":linux_scan_connection,
        "package_updates":Value::Null,"facts":facts,"declared_images":metadata.get("declared_images").map(text_list),"registry_digests":registry_digests,
        "components":list(components).map(|item|fields(item,&["group","name","version","purl"])).collect::<Vec<_>>(),
        "build_sources":build_sources(&metadata),"delivery_sources":[],"argo":argo,
        "infrastructure":infrastructure,"infra_report":infra_report,"infrastructure_runs":infrastructure_runs,"links":links,
        "findings":findings,"finding_count":finding_list["matchCount"],"urls":urls
    })))
}

fn infrastructure_runs(db: &ReadConnection<'_>, repository: &str) -> ReadResult<Vec<Value>> {
    db.query(
        "WITH observations AS (
           SELECT json_extract(data, '$.apply') AS apply_id,
                  COALESCE(json_extract(data, '$.outcome'), 'verified') AS outcome,
                  ROW_NUMBER() OVER (
                    PARTITION BY json_extract(data, '$.apply'), json_extract(data, '$.resource')
                    ORDER BY COALESCE(CAST(json_extract(data, '$.observed_at_ms') AS BIGINT), created_at * 1000) DESC,
                        CASE WHEN json_extract(data, '$.outcome') = 'unverified' THEN 0 ELSE 1 END,
                        id DESC
                  ) AS position
           FROM operational_audit
           WHERE kind='infrastructure_docker_observation'
             AND json_extract(data, '$.repository')=?
         ), latest AS (
           SELECT apply_id, SUM(CASE WHEN outcome='verified' THEN 1 ELSE 0 END) AS verified,
                  SUM(CASE WHEN outcome='unverified' THEN 1 ELSE 0 END) AS unverified
           FROM observations WHERE position=1 GROUP BY apply_id
         )
         SELECT run.id, run.kind, run.created_at, run.data, report.id, report.created_at,
                json_extract(report.data, '$.outcome'), json_extract(report.data, '$.engine_failure'),
                COALESCE(latest.verified,0), COALESCE(latest.unverified,0)
         FROM operational_audit run
         LEFT JOIN operational_audit report ON report.kind='infrastructure_plan_apply'
           AND report.id=CASE WHEN run.kind='infrastructure_plan_apply_started'
             THEN json_extract(run.data, '$.apply_report') ELSE run.id END
         LEFT JOIN latest ON latest.apply_id=report.id
         WHERE json_extract(run.data, '$.repository')=?
           AND (run.kind='infrastructure_plan_apply_started'
             OR (run.kind='infrastructure_plan_apply' AND NOT EXISTS (
               SELECT 1 FROM operational_audit started WHERE started.kind='infrastructure_plan_apply_started'
                 AND json_extract(started.data, '$.apply_report')=run.id)))
         ORDER BY COALESCE(report.created_at, run.created_at) DESC, run.id DESC LIMIT 10",
        &[&repository,&repository],
        |row| {
            let id: String = row.get(0)?;
            let kind: String = row.get(1)?;
            let started_at: i64 = row.get(2)?;
            let raw: String = row.get(3)?;
            let data: Value = serde_json::from_str(&raw)?;
            let report: Option<String> = row.get(4)?;
            let reported_at: Option<i64> = row.get(5)?;
            let outcome: Option<String> = row.get(6)?;
            let engine_failure: Option<String> = row.get(7)?;
            let observations: i64 = row.get(8)?;
            let unverified_resources: i64 = row.get(9)?;
            let audit = |kind, target| link("/settings/audit", &[("kind",kind),("target",target)], "");
            Ok(json!({
                "id":id, "run":data["run"], "target":data["target"], "revision":data["revision"],
                "started_at":(kind == "infrastructure_plan_apply_started").then_some(started_at),
                "reported_at":reported_at, "outcome":outcome,"observations":observations,
                "unverified_resources":unverified_resources,
                "engine":data["engine"],"engine_failure":engine_failure,
                "start_url":(kind == "infrastructure_plan_apply_started").then(||audit(kind.as_str(),&id)),
                "report_url":report.as_deref().map(|report|audit("infrastructure_plan_apply",report)),
                "rollback_url":data["rollback_of"].as_str().map(|id|audit("infrastructure_plan_apply",id)),
                "observation_url":report.as_deref().filter(|_| observations > 0 || unverified_resources > 0)
                    .map(|report|audit("infrastructure_docker_observation",report)),
            }))
        },
    )
}

#[cfg(test)]
#[test]
fn infrastructure_runs_keep_pending_starts_and_join_reports_and_observations() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    for (id, kind, data) in [
        (
            "pending",
            "infrastructure_plan_apply_started",
            json!({"repository":"repo","run":"pending","apply_report":"pending-report"}),
        ),
        (
            "started",
            "infrastructure_plan_apply_started",
            json!({"repository":"repo","run":"finished","apply_report":"report"}),
        ),
        (
            "report",
            "infrastructure_plan_apply",
            json!({"repository":"repo","run":"finished","outcome":"succeeded","started":"started"}),
        ),
        (
            "failed-start",
            "infrastructure_plan_apply_started",
            json!({"repository":"repo","run":"failed","engine":"tofu","apply_report":"failed"}),
        ),
        (
            "failed",
            "infrastructure_plan_apply",
            json!({"repository":"repo","run":"failed","outcome":"failed","started":"failed-start",
                "engine_failure":"The apply engine exited with code 1."}),
        ),
        (
            "seen-1",
            "infrastructure_docker_observation",
            json!({"repository":"repo","apply":"report","resource":"docker_container.app"}),
        ),
        (
            "seen-2",
            "infrastructure_docker_observation",
            json!({"repository":"repo","apply":"report","resource":"docker_container.app"}),
        ),
        (
            "unverified",
            "infrastructure_docker_observation",
            json!({"repository":"repo","apply":"report","resource":"docker_container.other","outcome":"unverified"}),
        ),
        (
            "other",
            "infrastructure_plan_apply",
            json!({"repository":"other","run":"foreign","outcome":"succeeded"}),
        ),
    ] {
        db.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,'fixture',1,?3)",
            rusqlite::params![id,kind,data.to_string()],
        ).unwrap();
    }
    let rows = infrastructure_runs(&ReadConnection::Sqlite(&db), "repo").unwrap();
    assert_eq!(rows.len(), 3);
    let failed = rows.iter().find(|row| row["run"] == "failed").unwrap();
    assert_eq!(failed["id"], "failed-start");
    assert_eq!(failed["engine"], "tofu");
    assert_eq!(
        failed["engine_failure"],
        "The apply engine exited with code 1."
    );
    assert!(
        failed["report_url"]
            .as_str()
            .unwrap()
            .ends_with("target=failed")
    );
    assert_eq!(
        rows.iter().find(|row| row["run"] == "finished").unwrap()["unverified_resources"],
        1
    );
    let pending = rows.iter().find(|row| row["run"] == "pending").unwrap();
    assert!(pending["report_url"].is_null());
    assert!(pending["start_url"].is_string());
    let finished = rows.iter().find(|row| row["run"] == "finished").unwrap();
    assert_eq!(finished["observations"], 1);
    assert_eq!(
        finished["observation_url"],
        "/settings/audit?kind=infrastructure_docker_observation&target=report"
    );
    let failed = rows.iter().find(|row| row["run"] == "failed").unwrap();
    assert_eq!(failed["outcome"], "failed");
    assert!(failed["observation_url"].is_null());
    for (id, observed_at_ms, outcome) in [
        ("later-failure", 1100, "unverified"),
        ("later-recovery", 1200, "verified"),
    ] {
        db.execute(
            "INSERT INTO operational_audit VALUES (?1,'infrastructure_docker_observation','fixture',1,?2)",
            rusqlite::params![id,json!({"repository":"repo","apply":"report","resource":"docker_container.app",
                "observed_at_ms":observed_at_ms,"outcome":outcome}).to_string()],
        ).unwrap();
        let rows = infrastructure_runs(&ReadConnection::Sqlite(&db), "repo").unwrap();
        let finished = rows.iter().find(|row| row["run"] == "finished").unwrap();
        let verified = i64::from(outcome == "verified");
        assert_eq!(finished["observations"], verified);
        assert_eq!(finished["unverified_resources"], 2 - verified);
    }
}

fn safe_back(origin: &str) -> (&str, &'static str) {
    match return_path(origin) {
        Some(("/settings/getting-started", _, "getting-started-scan-result")) => {
            (origin, "Getting started")
        }
        Some(("/", _, _)) => (origin, "Overview"),
        Some(("/findings", _, _)) => (origin, "Vulnerabilities"),
        Some(("/fleet" | "/app/fleet", _, _)) => (origin, "Fleet"),
        Some(("/binaries", _, _)) => (origin, "Standalone executables"),
        Some(("/assets" | "/app/assets" | "/app", _, _)) => (origin, "Asset inventory"),
        _ => ("/assets", "Asset inventory"),
    }
}

pub(super) fn decode(data: &Value) -> Result<Value> {
    serde_json::from_str(data.as_str().unwrap_or_default()).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .chain(value.as_object().into_iter().flat_map(|map| map.values()))
}

pub(super) fn text_list(value: &Value) -> Vec<&str> {
    list(value).filter_map(Value::as_str).collect()
}

pub(super) fn is_scalar(value: &Value) -> bool {
    value.is_string() || value.is_boolean() || value.is_number()
}

pub(super) fn fields(value: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|&key| {
                value
                    .get(key)
                    .filter(|item| is_scalar(item))
                    .map(|item| (key.to_owned(), item.clone()))
            })
            .collect(),
    )
}

pub(super) fn link(path: &str, query: &[(&str, &str)], fragment: &str) -> String {
    let query = if query.is_empty() {
        String::new()
    } else {
        let encoded =
            serde_urlencoded::to_string(query).expect("serializing string pairs succeeds");
        format!("?{encoded}")
    };
    format!("{path}{query}{fragment}")
}

pub(super) fn provisioning_file_issue(row: &Value) -> ReadResult<Option<&'static str>> {
    let (Some(path), Some(repository)) = (
        row["provisioning_file"].as_str(),
        row["provisioning_repository"].as_str(),
    ) else {
        return Ok(None);
    };
    let repository: Value = serde_json::from_str(repository)?;
    let report = &repository["infra_report"];
    if list(&report["skipped_files"]).any(|file| file["path"] == path) {
        return Ok(Some("Terraform file skipped by the latest scan"));
    }
    Ok(report["terraform"]
        .as_array()
        .is_some_and(|files| !files.iter().any(|file| file == path))
        .then_some("Terraform file missing from the latest scan"))
}

pub(super) fn asset_link(id: &Value) -> Option<String> {
    id.as_str()
        .filter(|id| hex_id(id, 64))
        .map(|id| format!("/assets/{id}"))
}

pub(super) fn build_sources(metadata: &Value) -> Vec<Value> {
    let Some(sources) = metadata["build_sources"].as_object() else {
        return Vec::new();
    };
    sources
        .iter()
        .map(|(context, source)| {
            let mut item = fields(
                source,
                &["repository_name", "revision", "dockerfile", "jenkinsfile"],
            );
            item["context"] = match (
                source["trace_context"].as_str(),
                source["trace_namespace"].as_str(),
            ) {
                (Some(context), Some(namespace)) => json!(format!("{context}/{namespace}")),
                _ => json!(context),
            };
            item["url"] = json!(asset_link(&source["repository"]));
            item["anchor"] = Value::Null;
            item["applications"] =
                json!(source["applications"].as_object().into_iter().flatten().map(|(id, name)|
            json!({"name":name,"url":asset_link(&json!(id)),"anchor":null})).collect::<Vec<_>>());
            item
        })
        .collect()
}

fn argo_sources(entries: &Value) -> Vec<Value> {
    list(entries)
        .map(|source| {
            let mut item = fields(
                source,
                &[
                    "repository",
                    "ref",
                    "revision",
                    "synced_revision",
                    "chart",
                    "path",
                    "release",
                    "image_tag",
                    "image_tag_origin",
                ],
            );
            item["values_files"] = json!(text_list(&source["values_files"]));
            item["kustomize_images"] = json!(text_list(&source["kustomize_images"]));
            item
        })
        .collect()
}

fn argo_data(metadata: &Value) -> Value {
    let mut argo = fields(metadata, &["context", "namespace"]);
    argo["declarations"] = json!(
        metadata["declarations"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(id, definition)| {
                let mut item = fields(
                    definition,
                    &["file", "infra_revision", "destination", "cluster"],
                );
                item["url"] = json!(asset_link(&json!(id)));
                item["sources"] = json!(argo_sources(&definition["sources"]));
                item
            })
            .collect::<Vec<_>>()
    );
    let observation = &metadata["observation"];
    if observation.is_null() {
        argo["observation"] = Value::Null;
    } else {
        let mut item = fields(
            observation,
            &["observed_at", "sync", "health", "destination"],
        );
        item["sources"] = json!(argo_sources(&observation["sources"]));
        if observation["sync_operation"].is_object() {
            let operation = &observation["sync_operation"];
            let mut sync = fields(operation, &["phase", "actor", "automated", "finished_at"]);
            sync["revisions"] = json!(text_list(&operation["revisions"]));
            item["sync_operation"] = sync;
        }
        argo["observation"] = item;
    }
    argo
}

pub(super) fn sbom(db: &Connection, id: &str) -> Result<Option<Value>> {
    read_sbom(&ReadConnection::Sqlite(db), id).map_err(read_error)
}

pub(super) fn read_sbom(db: &ReadConnection<'_>, id: &str) -> ReadResult<Option<Value>> {
    if !hex_id(id, 64) {
        return Ok(None);
    }
    let data: Option<String> = db.one("SELECT data FROM assets WHERE id = ?", &[&id], |row| {
        row.get(0)
    })?;
    let data: Option<Value> = data.as_deref().map(serde_json::from_str).transpose()?;
    Ok(data.and_then(|data| data.get("sbom").filter(|item| !item.is_null()).cloned()))
}
