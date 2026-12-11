mod asset_detail;
mod assets;
mod change_detail;
mod finding_detail;
mod findings;
mod fleet;
mod overview;
mod remediations;

use std::collections::HashMap;

use rusqlite::{Connection, Result};
use serde_json::{Value, json};

pub type Query = HashMap<String, String>;
pub type Output = (u16, Value);

pub(crate) const FLEET_EXPOSURE_CSV: &str = "/api/fleet/advisory-impact.csv";

pub(crate) fn fleet_exposure_csv(
    db: &ReadConnection<'_>,
    query: &Query,
) -> ReadResult<axum::response::Response> {
    use axum::{http::header, response::IntoResponse};
    let body = fleet::exposure_csv(db, query)?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=patchrocket-advisory-impact.csv",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response())
}

pub fn handle(db: &Connection, path: &str, query: &Query, admin: bool) -> Result<Option<Output>> {
    match path {
        "/api/findings/group-page" => findings::group_page(db, query).map(Some),
        "/api/fleet" => fleet::data(&ReadConnection::Sqlite(db), query)
            .map(Some)
            .map_err(read_error),
        "/api/assets" => assets::list(db, query, admin).map(Some),
        "/api/remediations" => remediations::list(db, query).map(Some),
        _ if path.starts_with("/api/findings/") && path.ends_with("/history") => {
            let id = path
                .trim_start_matches("/api/findings/")
                .trim_end_matches("/history");
            finding_detail::history(db, id, query).map(|history| {
                Some(history.map_or_else(
                    || error(404, "Finding not found."),
                    |history| (200, history),
                ))
            })
        }
        _ => Ok(None),
    }
}

pub fn overview(db: &Connection, admin: bool) -> Result<Value> {
    overview_read(&ReadConnection::Sqlite(db), admin).map_err(read_error)
}

pub(crate) fn overview_read(db: &ReadConnection<'_>, admin: bool) -> ReadResult<Value> {
    overview::data(db, admin)
}

pub fn findings(db: &Connection, query: &Query) -> Result<Value> {
    findings::data(db, query)
}

pub fn finding_redirect(db: &Connection, query: &Query) -> Result<Option<String>> {
    findings::redirect(db, query)
}

pub fn asset(db: &Connection, id: &str, query: &Query, admin: bool) -> Result<Option<Value>> {
    asset_detail::data(db, id, query, admin)
}

pub fn asset_sbom(db: &Connection, id: &str) -> Result<Option<Value>> {
    asset_detail::sbom(db, id)
}

pub fn remediation(db: &Connection, id: &str, query: &Query, role: &str) -> Result<Option<Value>> {
    change_detail::data(db, id, query, role)
}

pub fn remediation_patch(db: &Connection, id: &str) -> Result<Option<String>> {
    change_detail::patch(db, id)
}

pub fn finding(db: &Connection, id: &str, query: &Query) -> Result<Option<Value>> {
    finding_detail::data(db, id, query)
}

const SIZE: i64 = 50;

fn param<'a>(query: &'a Query, key: &str) -> &'a str {
    query.get(key).map_or("", String::as_str)
}

fn page(query: &Query) -> i64 {
    param(query, "page")
        .parse::<i64>()
        .unwrap_or(1)
        .clamp(1, 100000)
}

fn window(page: i64) -> String {
    format!(" LIMIT {} OFFSET {}", SIZE + 1, (page - 1) * SIZE)
}

fn hex_id(id: &str, length: usize) -> bool {
    id.len() == length
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn id_param(query: &Query, key: &str, length: usize) -> String {
    let candidate = param(query, key).to_ascii_lowercase();
    if hex_id(&candidate, length) {
        candidate
    } else {
        String::new()
    }
}

fn pattern(search: &str) -> String {
    format!(
        "%{}%",
        search
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_")
    )
}

fn error(status: u16, message: &str) -> Output {
    (status, json!({"error":message}))
}

use crate::database::read::{Connection as ReadConnection, Result as ReadResult};

fn read_parameters(params: &[String]) -> Vec<&dyn rusqlite::ToSql> {
    params
        .iter()
        .map(|value| value as &dyn rusqlite::ToSql)
        .collect()
}

fn read_rows(db: &ReadConnection<'_>, sql: &str, params: &[String]) -> ReadResult<Vec<Value>> {
    db.query(sql, &read_parameters(params), |row| row.object())
}

fn read_selected_page(
    db: &ReadConnection<'_>,
    ranked: &str,
    params: &[String],
    id: Option<&str>,
) -> ReadResult<Option<i64>> {
    let Some(id) = id else { return Ok(None) };
    let mut parameters = read_parameters(params);
    parameters.push(&id);
    let sql = format!("SELECT result_position FROM ({ranked}) AS ranked WHERE id = ?");
    let position: Option<i64> = db.one(&sql, &parameters, |row| row.get(0))?;
    Ok(position
        .map(|position| (position - 1) / SIZE + 1)
        .filter(|page| *page <= 100000))
}

fn read_error(error: crate::database::read::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(error)
}

pub(crate) fn asset_list(
    db: &ReadConnection<'_>,
    query: &Query,
    admin: bool,
) -> ReadResult<Output> {
    assets::read_list(db, query, admin)
}

pub(crate) fn asset_details(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
    admin: bool,
) -> ReadResult<Option<Value>> {
    asset_detail::read_data(db, id, query, admin)
}

pub(crate) fn remediation_list(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Output> {
    remediations::read_list(db, query)
}

pub(crate) fn remediation_details(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
    role: &str,
) -> ReadResult<Option<Value>> {
    change_detail::read_data(db, id, query, role)
}

pub(crate) fn fleet_read(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Output> {
    fleet::data(db, query)
}

pub(crate) fn remediation_patch_read(
    db: &ReadConnection<'_>,
    id: &str,
) -> ReadResult<Option<String>> {
    change_detail::read_patch(db, id)
}

pub(crate) fn asset_sbom_read(db: &ReadConnection<'_>, id: &str) -> ReadResult<Option<Value>> {
    asset_detail::read_sbom(db, id)
}

pub(crate) fn finding_details(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
) -> ReadResult<Option<Value>> {
    finding_detail::read_data(db, id, query)
}

pub(crate) fn finding_history_read(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
) -> ReadResult<Option<Value>> {
    finding_detail::read_history(db, id, query)
}

pub(crate) fn finding_list(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Value> {
    findings::read_data(db, query)
}

pub(crate) fn finding_list_redirect(
    db: &ReadConnection<'_>,
    query: &Query,
) -> ReadResult<Option<String>> {
    findings::read_redirect(db, query)
}

pub(crate) fn finding_group_page(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Output> {
    findings::read_group_page(db, query)
}

fn selected<'a>(query: &'a Query, length: usize, visible: &[Value]) -> Option<&'a str> {
    let id = param(query, "selected_result");
    (hex_id(id, length) && !visible.iter().any(|row| row["id"] == id)).then_some(id)
}

fn filter(filters: &mut Vec<String>, params: &mut Vec<String>, name: &str, value: &str) {
    if !value.is_empty() {
        filters.push(format!("{name} = ?"));
        params.push(value.to_owned());
    }
}

fn where_clause(filters: &[String]) -> String {
    if filters.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", filters.join(" AND "))
    }
}

fn return_path(value: &str) -> Option<(&str, &str, &str)> {
    if value.len() > 4096 || value.bytes().any(|b| b <= b' ' || b == 127) {
        return None;
    }
    let (main, fragment) = value.split_once('#').unwrap_or((value, ""));
    let (path, query) = main.split_once('?').unwrap_or((main, ""));
    let path_without_root = path.strip_prefix('/')?;
    if path_without_root.split('/').next().is_some_and(|s| {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "api" | "login" | "logout" | "setup" | "ui"
        )
    }) || path_without_root.trim_end_matches('/').contains("//")
        || path.ends_with("//")
        || !path_without_root
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
        || path_without_root.starts_with('/')
    {
        return None;
    }
    Some((path, query, fragment))
}

fn context<'a>(value: &'a str, paths: &[&str], fragment: impl Fn(&str) -> bool) -> Option<&'a str> {
    let (path, _, section) = return_path(value)?;
    (paths.contains(&path) && fragment(section)).then_some(value)
}

fn runtime_observation_predicate(db: &ReadConnection<'_>) -> String {
    let label = db.json_text("a.data", &["label"]);
    let passed = db.json_text("a.data", &["passed"]);
    let status = db.json_text("a.data", &["status"]);
    let observed_image = db.json_text("a.data", &["observed_image"]);
    let deployment_uid = db.json_text("a.data", &["deployment_uid"]);
    format!("((a.kind IN ('check','rollout_check')
                AND CAST({passed} AS TEXT) IN ('1','true')
                AND (({label}='Running Docker image' AND COALESCE({observed_image},'')<>'')
                  OR ({label} IN ('Kubernetes running image','IaC rollout digest') AND COALESCE({deployment_uid},'')<>'')))
            OR (a.kind='release_tracking' AND {status}='verified'))")
}

pub(crate) fn verified_runtime_observations(
    db: &ReadConnection<'_>,
) -> ReadResult<std::collections::BTreeMap<String, Option<i64>>> {
    let predicate = runtime_observation_predicate(db);
    let observations = db.query(
        &format!("SELECT c.id,c.created_at,a.created_at FROM audit a JOIN changes c ON c.id=a.change_id WHERE {predicate}"),
        &[],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
    )?;
    let mut first = std::collections::BTreeMap::new();
    for (change, created, observed) in observations {
        let duration = timestamp(&created)
            .zip(timestamp(&observed))
            .map(|(created, observed)| observed - created)
            .filter(|duration| *duration >= 0);
        let earliest = first.entry(change).or_insert(None);
        if let Some(duration) = duration {
            *earliest = Some(earliest.map_or(duration, |previous: i64| previous.min(duration)));
        }
    }
    Ok(first)
}

pub(crate) fn timestamp(value: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|time| time.timestamp())
        .ok()
        .or_else(|| {
            ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"]
                .iter()
                .find_map(|format| chrono::NaiveDateTime::parse_from_str(value, format).ok())
                .map(|time| time.and_utc().timestamp())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    fn fixture() -> (Connection, String, String, String) {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let image = "a".repeat(64);
        let runtime = "b".repeat(64);
        let attempt = "c".repeat(24);
        db.execute(
            "INSERT INTO assets VALUES (?, 'image', 'fixture image', '2026-01-01', ?)",
            params![
                image,
                json!({"digest":format!("sha256:{}","d".repeat(64)),"scan_source":"trivy"})
                    .to_string()
            ],
        )
        .unwrap();
        db.execute("INSERT INTO assets VALUES (?, 'container', 'fixture runtime', '2026-01-01', '{\"running\":true}')", [&runtime]).unwrap();
        db.execute(
            "INSERT INTO asset_links VALUES (?, ?, 'RUNS', '2026-01-01', 'fixture')",
            [&runtime, &image],
        )
        .unwrap();
        db.execute(
            "INSERT INTO findings VALUES (?, ?, 'trivy', '2026-01-01', 1, ?)",
            params![
                "e".repeat(64),
                image,
                json!({"advisory":"CVE-EXAMPLE","severity":"HIGH","fixed":"2","package":"fixture"})
                    .to_string()
            ],
        )
        .unwrap();
        db.execute("INSERT INTO changes VALUES (?, ?, ?, 'awaiting_approval', '2026-01-02', 'composer', ?)", params![attempt, image, "e".repeat(64), json!({"finding":{"advisory":"CVE-EXAMPLE"},"patch_sha256":"exact"}).to_string()]).unwrap();
        db.execute("INSERT INTO approval_policies VALUES (?, '{\"independent\":true,\"strategies\":[\"composer\"]}')", [&image]).unwrap();
        (db, image, runtime, attempt)
    }

    #[test]
    fn assets_show_scan_evidence_and_scope_running_observations() {
        let (db, image, runtime, _) = fixture();
        let query = Query::from([("running_image".into(), image.clone())]);
        let (status, data) = handle(&db, "/api/assets", &query, true).unwrap().unwrap();
        assert_eq!(status, 200);
        assert_eq!(data["kind"], "container");
        assert_eq!(data["assets"][0]["id"], runtime);
        assert_eq!(data["runtimeScope"]["name"], "fixture image");
        let query = Query::from([("scan".into(), "recorded".into())]);
        let (_, data) = handle(&db, "/api/assets", &query, true).unwrap().unwrap();
        assert_eq!(data["assets"][0]["id"], image);
        assert_eq!(data["assets"][0]["scan_outcome"], Value::Null);
        assert_eq!(data["assets"][0]["identifiers"][0]["label"], "Image digest");
    }

    #[test]
    fn live_policy_and_dashboard_summary_read_existing_records() {
        let (db, image, _, attempt) = fixture();
        let (_, data) = handle(&db, "/api/remediations", &Query::new(), true)
            .unwrap()
            .unwrap();
        assert_eq!(data["changes"][0]["id"], attempt);
        assert!(
            data["changes"][0]["approval_hold"]
                .as_str()
                .unwrap()
                .contains("independent")
        );
        let summary = overview(&db, true).unwrap();
        assert_eq!(summary["total_assets"], 2);
        assert_eq!(summary["severity"]["HIGH"], 1);
        assert_eq!(summary["fixable"], 1);
        assert_eq!(summary["pending"], 1);
        assert_eq!(summary["findings"][0]["details"]["advisory"], "CVE-EXAMPLE");
        assert_eq!(summary["work"]["approval"][0]["id"], attempt);
        assert!(summary["work"]["approval"][0]["approval_hold"].is_string());
        db.execute(
            "INSERT INTO scan_schedules VALUES (?1, 0, 0, 600, '{\"outcome\":\"failed\",\"attempted_at\":\"2026-01-03T00:00:00+00:00\"}')",
            [&image],
        ).unwrap();
        let work = overview(&db, false).unwrap()["work"].clone();
        assert_eq!(work["failed_assets"][0]["id"], image);
        assert_eq!(work["failed_assets"][0]["failed_schedule"], 1);
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.scanned_at','2026-01-04T00:00:00+00:00') WHERE id=?1",
            [&image],
        ).unwrap();
        assert_eq!(
            overview(&db, false).unwrap()["work"]["failed_assets"],
            json!([])
        );
    }

    #[test]
    fn grouped_finding_lookup_matches_ordered_results() {
        let (db, _, _, _) = fixture();
        let mut query = Query::from([("view".into(), "advisories".into())]);
        let data = findings(&db, &query).unwrap();
        assert_eq!(data["findings"][0]["asset_count"], 1);
        let id = data["findings"][0]["group_id"].as_str().unwrap();
        query.insert("group".into(), format!("advisory-result-{id}"));
        let (_, group) = handle(&db, "/api/findings/group-page", &query, true)
            .unwrap()
            .unwrap();
        assert_eq!(group["page"], 1);
    }
    #[test]
    fn native_detail_pages_show_original_evidence_and_respect_patch_access() {
        let (db, image, _, attempt) = fixture();
        let finding_id = "e".repeat(64);
        db.execute(
            "UPDATE changes SET data = json_set(data, '$.patch', 'fixture patch') WHERE id = ?",
            [&attempt],
        )
        .unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('1', ?, '2026-01-03', 'check', '{\"label\":\"Check\",\"passed\":true}')",
            [&attempt],
        ).unwrap();
        for (id, data) in [
            (
                "2",
                json!({"to":"approved","actor":"fixture-approver","private":"hidden"}),
            ),
            ("3", json!({"to":"approved"})),
            ("4", json!({"to":"failed","actor":"fixture-worker"})),
        ] {
            db.execute(
                "INSERT INTO audit VALUES (?, ?, '2026-01-03', 'transition', ?)",
                params![id, attempt, data.to_string()],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO audit VALUES ('5', ?, '2026-01-03', 'rollout_check', ?)",
            params![
                attempt,
                json!({"passed":false,"context":"east","namespace":"production",
                "deployment":"keystone","container":"web","deployment_uid":"deployment-id",
                "ready_pod_uids":["pod-id"],"kubeconfig":"private-config"})
                .to_string()
            ],
        )
        .unwrap();
        let asset = asset(&db, &image, &Query::new(), true).unwrap().unwrap();
        assert_eq!(asset["finding_count"], 1);
        assert_eq!(asset["findings"][0]["id"], finding_id);
        let query = Query::from([("attempt".into(), attempt.clone())]);
        let finding = finding(&db, &finding_id, &query).unwrap().unwrap();
        assert_eq!(finding["runtime"]["running"], 1);
        assert_eq!(finding["history"]["selected"], attempt);
        assert_eq!(
            finding["history"]["rows"][0]["display_status"],
            "awaiting_approval"
        );
        let viewer = remediation(&db, &attempt, &Query::new(), "viewer")
            .unwrap()
            .unwrap();
        assert!(viewer["patch"].is_null());
        assert!(viewer["events"][1]["details"].get("actor").is_none());
        assert!(viewer["events"][4]["details"].get("context").is_none());
        assert!(
            viewer["events"][4]["details"]
                .get("deployment_uid")
                .is_none()
        );
        assert!(
            viewer["events"][4]["details"]
                .get("ready_pod_uids")
                .is_none()
        );
        let operator = remediation(&db, &attempt, &Query::new(), "operator")
            .unwrap()
            .unwrap();
        assert_eq!(operator["patch"], "fixture patch");
        assert_eq!(operator["events"][0]["details"]["passed"], true);
        assert_eq!(
            operator["events"][1]["details"]["actor"],
            "fixture-approver"
        );
        assert!(operator["events"][1]["details"].get("private").is_none());
        assert_eq!(
            operator["events"][2]["details"].get("actor"),
            Some(&Value::Null)
        );
        assert!(operator["events"][3]["details"].get("actor").is_none());
        let scope = &operator["events"][4]["details"];
        assert_eq!(scope["context"], "east");
        assert_eq!(scope["namespace"], "production");
        assert_eq!(scope["deployment"], "keystone");
        assert_eq!(scope["container"], "web");
        assert_eq!(scope["deployment_uid"], "deployment-id");
        assert_eq!(scope["ready_pod_uids"], json!(["pod-id"]));
        assert!(scope.get("kubeconfig").is_none());
    }
    #[test]
    fn fleet_projects_running_exposure_and_shared_dependency_history() {
        let (db, image, runtime, _attempt) = fixture();
        db.execute(
            "UPDATE assets SET data = json_set(data, '$.sbom', json(?)) WHERE id IN (?, ?)",
            params![
                json!({"components":[{"purl":"pkg:composer/vendor/demo@2","version":"2"}]})
                    .to_string(),
                image,
                runtime
            ],
        )
        .unwrap();
        let query = Query::from([("impact_running".into(), "true".into())]);
        let (_, report) = handle(&db, "/api/fleet", &query, true).unwrap().unwrap();
        assert_eq!(report["exposure"][0]["running_count"], 1);
        assert_eq!(report["exposure"][0]["priority"], 303);
        assert_eq!(
            report["shared"]["pkg:composer/vendor/demo"]["asset_count"],
            2
        );
        assert_eq!(report["history"]["months"]["2026-01"]["verified"], 1);
        let query = Query::from([
            ("dependency".into(), "pkg:composer/vendor/demo".into()),
            ("dependency_version".into(), "2".into()),
        ]);
        let (_, report) = handle(&db, "/api/fleet", &query, true).unwrap().unwrap();
        assert_eq!(report["dependency"]["assets"][0]["versions"], json!(["2"]));
        assert_eq!(report["dependency"]["match_count"], 2);

        db.execute(
            "UPDATE findings SET data = json_set(data, '$.package', ?, '$.type', 'composer') WHERE asset_id = ?",
            params!["=demo,\"quoted\"", image],
        )
        .unwrap();
        let query = Query::from([("impact_running".into(), "true".into())]);
        let csv = fleet::exposure_csv(&ReadConnection::Sqlite(&db), &query).unwrap();
        assert!(csv.contains(",\"'=demo,\"\"quoted\"\"\",\"composer\",\"HIGH\",\"1\","));
        db.execute(
            "UPDATE findings SET data = json_remove(data, '$.fixed')",
            [],
        )
        .unwrap();
        let csv = fleet::exposure_csv(&ReadConnection::Sqlite(&db), &query).unwrap();
        assert!(csv.ends_with(",\"no\"\r\n"));
    }
}
