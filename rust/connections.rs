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
                json_extract(data, '$.infra_context'), json_extract(data, '$.canonical_url')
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
            Ok(
                json!({"id":id,"name":name,"path":path,"status":status,"asset":asset,"error":error,
                "interval":interval,"credential":credential,"subdirectory":subdirectory,"editable":editable,"role":role,"infra_context":context,"canonical_url":canonical}),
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
            "Enter a checkout path or an HTTPS repository URL with a managed credential."
        }
        Some("invalid-infrastructure") => {
            "Choose a repository role, a valid Kubernetes context and a canonical HTTPS Git URL."
        }
        Some("invalid-editable") => "Choose PHP files below src/ for compatibility repair.",
        Some("invalid-scope") => "Enter a safe repository-relative subdirectory.",
        Some("missing") => "The local repository connection could not be found.",
        _ => "",
    };
    let worker = crate::preparation::worker_settings(db)?;
    Ok(
        json!({"rows":rows,"editing":editing,"feedback":feedback,"scannerTimeout":scanner_timeout,"worker":worker,"repository_test_available":true,"infrastructure_available":true}),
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
    pub(crate) interval: Option<String>,
    pub(crate) credential: Option<String>,
    pub(crate) subdirectory: Option<String>,
    pub(crate) editable: Option<String>,
    pub(crate) role: Option<String>,
    pub(crate) infra_context: Option<String>,
    pub(crate) canonical_url: Option<String>,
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
            "interval" => input.interval = Some(value),
            "credential" => input.credential = Some(value),
            "subdirectory" => input.subdirectory = Some(value),
            "editable" => input.editable = Some(value),
            "role" => input.role = Some(value),
            "infra_context" => input.infra_context = Some(value),
            "canonical_url" => input.canonical_url = Some(value),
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
        tx.execute(
            "INSERT INTO operator_settings (id, data) VALUES ('worker', ?1)
             ON CONFLICT (id) DO UPDATE SET data = excluded.data",
            [json!({"image":image,"network":network}).to_string()],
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
            return Ok(feedback("invalid-timeout"));
        };
        tx.execute(
            "INSERT INTO operator_settings (id, data) VALUES ('scanner', ?1)
             ON CONFLICT (id) DO UPDATE SET data = excluded.data",
            [json!({"timeout":timeout}).to_string()],
        )?;
        tx.commit()?;
        return Ok(feedback("scanner-saved"));
    }
    let (status, _) = save_repository(&tx, input)?;
    tx.commit()?;
    Ok(feedback(status))
}

pub(crate) fn save_repository(
    tx: &rusqlite::Transaction<'_>,
    input: Input,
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
    if matches!(input.action.as_str(), "discover" | "scan") && existing.is_some() {
        let status = queue_repository(tx, &input.id, &input.action, &data)?;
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
    let id = match input.action.as_str() {
        "save"
            if !name.is_empty()
                && name.chars().count() <= 120
                && path.len() <= 4096
                && (path.starts_with('/')
                    || remote && crate::secrets::valid_reference(credential))
                && !path.chars().any(char::is_control) =>
        {
            let id = if existing.is_some() {
                input.id
            } else {
                random_id()?
            };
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
            if !matches!(role, "application" | "infrastructure")
                || context.len() > 253
                || context.chars().any(char::is_control)
                || !canonical.is_empty() && crate::remote_git::origin(canonical).is_none()
            {
                return Ok(("invalid-infrastructure", None));
            }
            let role = json!(role);
            let context = json!(if role == "infrastructure" {
                context
            } else {
                ""
            });
            let canonical = json!(if remote { path } else { canonical });
            if (data["target"] != path
                || data["credential"].as_str().unwrap_or_default() != credential
                || data["subdirectory"].as_str().unwrap_or_default() != scope
                || data["role"] != role
                || data["infra_context"] != context
                || data["canonical_url"] != canonical)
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
            data["role"] = role;
            data["infra_context"] = context;
            data["canonical_url"] = canonical;
            data["target"] = json!(path);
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
            data["native_scan_schedule"] = json!(true);
            tx.execute(
                "INSERT INTO inventory_connections (id, kind, name, data) VALUES (?1, 'repository', ?2, ?3)
                 ON CONFLICT (id) DO UPDATE SET name = excluded.name, data = excluded.data",
                params![id, name, data.to_string()],
            )?;
            id
        }
        _ => return Ok(("invalid", None)),
    };
    enqueue_connection_job(tx, &id, "discover-repository", "discover", now, None)?;
    Ok(("queued", Some(id)))
}

pub(crate) fn queue_repository(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    action: &str,
    data: &Value,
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
    enqueue_connection_job(tx, id, kind, action, now, None)?;
    Ok(if action == "scan" {
        "scan-queued"
    } else {
        "queued"
    })
}

pub(crate) fn enqueue_connection_job(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    kind: &str,
    operation: &str,
    now: i64,
    next_at: Option<i64>,
) -> Result<(), crate::approval::Error> {
    let token = random_id()?;
    queue::enqueue(
        tx,
        "jobs",
        kind,
        &json!({"connection_id":id,"token":token}),
        now,
    )?;
    let mut patch = json!({"status":"queued","token":token,"operation":operation,"queued_at":now,
        "result":"","finished_at":null});
    if let Some(next_at) = next_at {
        patch["next_at"] = json!(next_at);
    }
    tx.execute(
        "UPDATE inventory_connections SET data=json_patch(data,?2) WHERE id=?1",
        params![id, patch.to_string()],
    )?;
    Ok(())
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
        AND json_extract(data,'$.native_scan_schedule')=1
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
        let mut query=tx.prepare(&format!("SELECT id,kind,CAST(json_extract(data,'$.interval') AS INTEGER)
            FROM inventory_connections WHERE {DUE} ORDER BY CAST(json_extract(data,'$.next_at') AS INTEGER),id LIMIT ?2"))?;
        query
            .query_map([now, limit], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (id, kind, minutes) in &rows {
        enqueue_connection_job(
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
        )?;
    }
    tx.commit()?;
    Ok(rows.len())
}

pub(crate) fn random_id() -> Result<String, std::io::Error> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bytes.iter().map(|value| format!("{value:02x}")).collect())
}

pub(crate) fn feedback(value: &str) -> Response {
    Redirect::to(&format!("/settings/connections?result={value}")).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn schedules_only_native_discovered_connections_and_advances_due_time_atomically() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        for (id, native) in [("legacy", false), ("native", true)] {
            db.execute("INSERT INTO inventory_connections VALUES (?1,'repository',?1,?2)",params![id,
                json!({"target":"/workspace","interval":5,"next_at":100,"native_scan_schedule":native,
                    "last_discovery":{"status":"complete","asset_id":"recorded"}}).to_string()]).unwrap();
        }
        for (id, credential) in [("native-vm", "vault:ssh"), ("no-credential", "")] {
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,'vm',?1,?2)",
                params![
                    id,
                    json!({"target":"user@vm.example.test","credential":credential,"interval":5,
                    "next_at":100,"native_scan_schedule":true})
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
        let host: (String, String) = db
            .query_row(
                "SELECT kind,json_extract(payload,'$.connection_id') FROM rust_jobs WHERE kind=?1",
                [crate::linux_hosts::SCAN],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            host,
            (crate::linux_hosts::SCAN.to_owned(), "native-vm".to_owned())
        );
    }
}
