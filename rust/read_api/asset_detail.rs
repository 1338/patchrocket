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
    let scan = {
        let mut scan = fields(&metadata, &["scan_source", "scanned_at"]);
        scan["scan_state"] = asset["scan_state"].clone();
        scan["scan_attempted_at"] = asset["failed_at"].clone();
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
        "resources":list(&report["resources"]).map(|entry| {
            let mut item = fields(entry, &["kind","name","namespace","namespace_from","path"]);
            item["observed_url"] = json!(asset_link(&entry["observed"]));
            item
        }).collect::<Vec<_>>(),
        "external":list(&report["external"]).map(|entry| fields(entry, &["kind","target","path"])).collect::<Vec<_>>(),
        "terraform":text_list(&report["terraform"])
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
            "revision",
            "role",
            "infra_context",
            "hostname",
            "tools",
            "ssh_alias",
            "os",
            "kernel",
            "manager",
            "controller",
            "platform",
            "discovery_source",
            "collected_at",
            "subdirectory",
            "discovery_state",
            "scope",
            "phase",
            "health",
            "running",
        ],
    );
    if asset["kind"] == "binary" && is_scalar(&metadata["path"]) {
        facts["path"] = metadata["path"].clone();
    }
    let links = read_rows(
        db,
        "SELECT l.*, a.name, a.kind AS asset_kind, a.id FROM asset_links l
        JOIN assets a ON a.id = CASE WHEN l.source_id = ?1 THEN l.target_id ELSE l.source_id END
        WHERE l.source_id = ?1 OR l.target_id = ?1 ORDER BY l.kind, a.name, a.id, l.source_id",
        &[id.to_owned()],
    )?
    .into_iter()
    .map(|row| {
        let mut entry = fields(
            &row,
            &["name", "asset_kind", "kind", "discovery", "observed_at"],
        );
        entry["url"] = json!(asset_link(&row["id"]));
        let identity = json!([row["source_id"], row["kind"], row["target_id"]]);
        entry["edge"] = json!(format!("{:x}", Sha256::digest(identity.to_string())));
        entry["outgoing"] = json!(row["source_id"] == id);
        entry
    })
    .collect::<Vec<_>>();
    let findings_from = format!("{asset_url}#asset-vulnerabilities");
    let urls = json!({
        "back":back,"back_label":back_label,
        "scan_schedule":(admin && matches!(asset["kind"].as_str(),Some("image"|"repository")))
            .then(|| link("/settings/scanning",&[("asset",id)],"recurring-scans")),
        "manage_scan_schedule":(admin && schedule.is_some())
            .then(|| link("/settings/scanning",&[("asset",id)],"recurring-scans")),
        "link_repository":(admin && matches!(asset["kind"].as_str(),Some("image"|"workload"|"container")))
            .then(|| link("/settings/connections",&[("link_asset",id)],"repository-links")),
        "sbom":(!metadata["sbom"].is_null()).then(|| format!("/assets/{id}/sbom")),
        "findings":link("/findings", &[("asset",id),("from",&findings_from)], ""),
        "advisories":link("/findings", &[("asset",id),("from",&findings_from),("view","advisories")], ""),
        "scan_history":has_history.then(|| link("/findings", &[("asset",id),("from",&findings_from),("observation","absent")], ""))
    });
    let argo = (asset["kind"] == "argo-application").then(|| argo_data(&metadata));
    Ok(Some(json!({
        "title":asset["name"],"asset":fields(&asset,&["id","kind","observed_at"]),"scan":scan,"scan_coverage":coverage,"scan_schedule":schedule,
        "package_updates":Value::Null,"facts":facts,"declared_images":metadata.get("declared_images").map(text_list),"registry_digests":registry_digests,
        "components":list(components).map(|item|fields(item,&["group","name","version","purl"])).collect::<Vec<_>>(),
        "build_sources":build_sources(&metadata),"delivery_sources":[],"argo":argo,
        "infrastructure":infrastructure,"infra_report":infra_report,"links":links,
        "findings":findings,"finding_count":finding_list["matchCount"],"urls":urls
    })))
}

fn safe_back(origin: &str) -> (&str, &'static str) {
    match return_path(origin).map(|(path, _, _)| path) {
        Some("/") => (origin, "Overview"),
        Some("/findings") => (origin, "Vulnerabilities"),
        Some("/fleet" | "/app/fleet") => (origin, "Fleet"),
        Some("/binaries") => (origin, "Standalone executables"),
        Some("/assets" | "/app/assets" | "/app") => (origin, "Asset inventory"),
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

fn argo_data(metadata: &Value) -> Value {
    let sources = |entries: &Value| {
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
                    ],
                );
                item["values_files"] = json!(text_list(&source["values_files"]));
                item
            })
            .collect::<Vec<_>>()
    };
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
                item["sources"] = json!(sources(&definition["sources"]));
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
        item["sources"] = json!(sources(&observation["sources"]));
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
