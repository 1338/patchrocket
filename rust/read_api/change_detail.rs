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
        let mut plan = fields(&plan_data["profile"], &["path", "digest"]);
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
    if iac && is_scalar(&data["image_verification"]["image"]) {
        evidence["upstream_image"] = data["image_verification"]["image"].clone();
    }
    if change["strategy"] == "docker-base" && is_scalar(&data["image_verification"]["digest"]) {
        evidence["verification_image_id"] = data["image_verification"]["digest"].clone();
        if is_scalar(&data["image_verification"]["nginx_version"]) {
            evidence["nginx_version"] = data["image_verification"]["nginx_version"].clone();
        }
    }
    let mut change_with_hold = [change.clone()];
    remediations::read_holds(db, &mut change_with_hold)?;
    let approval = (status == "awaiting_approval").then(|| json!({
        "hold":change_with_hold[0]["approval_hold"],"verification":null,"requires_administrator":!admin,"policy_url":null
    }));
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
    for event in read_rows(
        db,
        "SELECT id, kind, created_at, data FROM audit WHERE change_id = ? ORDER BY id",
        &[id.to_owned()],
    )? {
        let event_data = decode(&event["data"])?;
        let kind = event["kind"].as_str().unwrap_or_default();
        let fields_to_show: &[&str] = match kind {
            "transition" => &["to", "note"],
            "check" => &["label", "passed", "round", "log"],
            "rollout_check" => &["label", "passed", "round", "log", "ready", "expected"],
            "independent" => &["passed"],
            "merge" | "rollout_unavailable" | "binary_installation_unavailable" => &["note"],
            "release_tracking" => &["status", "note"],
            "proposal" => &["provider", "model", "round", "note", "files"],
            _ => &[],
        };
        let mut details = fields(&event_data, fields_to_show);
        if matches!(kind, "rollout_check" | "rollout_unavailable") && operator {
            for field in ["connection", "connection_name"] {
                if is_scalar(&event_data[field]) {
                    details[field] = event_data[field].clone();
                }
            }
        }
        let event_url = format!(
            "{refresh}#execution-event-{}",
            event["id"].as_str().unwrap_or_default()
        );
        if kind == "rollout_check" {
            details["issues"] = json!(text_list(&event_data["issues"]));
            rollout_observation = details.clone();
            rollout_observation["created_at"] = event["created_at"].clone();
            rollout_observation["url"] = json!(event_url);
            rollout_unavailable = Value::Null;
        } else if kind == "rollout_unavailable" {
            rollout_unavailable = details.clone();
            rollout_unavailable["created_at"] = event["created_at"].clone();
            rollout_unavailable["url"] = json!(event_url);
        } else if kind == "export" {
            details["url"] = json!(safe_external(&event_data["url"]));
        }
        let mut item = fields(&event, &["id", "kind", "created_at"]);
        item["details"] = details;
        events.push(item);
    }
    let rollout = (iac && matches!(status,"approved"|"deployed")).then(||json!({
        "verified":status=="deployed","image":data["image_verification"]["image"],"observation":rollout_observation,"unavailable":rollout_unavailable
    }));
    let mut release = match db {
        ReadConnection::Sqlite(db) => crate::release::get(db, id)?.unwrap_or(Value::Null),
        _ => crate::release::postgres::get(db, id)?.unwrap_or(Value::Null),
    };
    if operator {
        let eligible = status == "approved"
            && matches!(
                change["strategy"].as_str(),
                Some("docker-base" | "composer" | "npm")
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
    let mut payload = json!({
        "title":data["title"].as_str().or(data["finding"]["advisory"].as_str()).unwrap_or(&id[..8]),
        "change":fields(&change,&["id","strategy","status","display_status","native_executable"]),"evidence":evidence,"plan":plan,"urls":{
            "back":back,"back_label":back_label,"back_to_release_trackers":back_label == "Release trackers",
            "refresh":refresh,"progress":link(&format!("/api/remediations/{id}"),&params,""),"original":original,
            "previous_attempt":previous.map(|id|link(&format!("/remediations/{id}"),&params,"#execution-timeline")),
            "next_attempt":next.map(|id|link(&format!("/remediations/{id}"),&params,"#execution-timeline")),
            "patch":patch.map(|_|link(&format!("{base}/patch"),&params,""))
        },"actions":{},"approval":approval,"rollout":rollout,"patch":patch,"pull_request":null,"release":release,"events":events
    });
    let version = format!("{:x}", Sha256::digest(payload.to_string()));
    payload["progress"] =
        json!({"active":remediations::ACTIVE.contains(&status)||tracking_active,"version":version});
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
