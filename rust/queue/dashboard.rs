pub(crate) mod postgres;

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, ToSql, params, types::ValueRef};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::backlog;

const PAGE_SIZE: i64 = 50;
pub(crate) const RECENT_SECONDS: i64 = 45;
const INVENTORY_STATES: &[&str] = &[
    "queued", "running", "complete", "failed", "canceled", "overdue",
];
const INVENTORY_OPERATIONS: &[&str] = &["discover", "scan", "argo", "delivery", "docker-inventory"];
const RELEASE_STATES: &[&str] = &[
    "blocked",
    "due",
    "running",
    "scheduled",
    "paused",
    "complete",
];

fn waiting_docker_worker_update_needed(
    db: &crate::database::read::Connection<'_>,
    now: i64,
    installation: Option<&str>,
) -> crate::database::read::Result<bool> {
    let transport = super::docker_request_queue(installation);
    let waiting = db.one(
        "SELECT id FROM rust_jobs WHERE queue_name=?1 AND finished_at IS NULL
           AND available_at<=?2 AND (lease_until IS NULL OR lease_until<=?2) LIMIT 1",
        &[&transport, &now],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(waiting.is_some() && super::docker_request_worker_update_needed(db, now, installation)?)
}

type Query = BTreeMap<String, String>;

/// Build the existing Preact Queue response from durable records, without enabling mutating controls.
pub fn snapshot(
    db: &Connection,
    query: &Query,
    now: i64,
    admin_actor: Option<&str>,
) -> Result<Value, crate::approval::Error> {
    let tx = db.unchecked_transaction()?;
    let counts = backlog(&tx, now)?;
    let mut queues = Map::new();
    for (queue, transport, name) in [
        ("patches", "jobs", "Inventory, scans and remediation"),
        (
            crate::release_poll::QUEUE,
            crate::release_poll::QUEUE,
            "Release checks",
        ),
        (
            "kubernetes_checks",
            "kubernetes_checks",
            "Connection checks",
        ),
    ] {
        let mut stats = json!(counts.get(queue).unwrap_or(&super::QueueStats::default()));
        let recent_workers = tx.query_row(
            "SELECT count(*) FROM operator_settings w
             WHERE w.id LIKE 'worker-presence:%' AND coalesce(json_extract(w.data, '$.stopped'), 0) = 0
               AND CAST(json_extract(w.data, '$.seen') AS INTEGER) >= ?1
               AND EXISTS (SELECT 1 FROM json_each(w.data, '$.transports') WHERE value = ?2)",
            params![now - RECENT_SECONDS + 1, transport],
            |row| row.get::<_, i64>(0),
        )?;
        stats["name"] = json!(name);
        stats["transport"] = json!(transport);
        stats["recent_workers"] = json!(recent_workers);
        queues.insert(queue.to_owned(), stats);
    }
    let terminal_failures = tx.query_row(
        "SELECT count(*) FROM rust_jobs WHERE finished_at IS NOT NULL AND failure NOT IN (?1, ?2, ?3)",
        [
            crate::deployment::placed_observation::CANCELED,
            crate::release_poll::CANCELED,
            crate::console_changes::inventory::archive::staging::CANCELED,
        ],
        |row| row.get::<_, i64>(0),
    )?;
    queues.insert(
        "failed".to_owned(),
        json!({"name": "Failed messages", "transport": null, "total": counts.get("failed").map_or(0, |stats| stats.total) + terminal_failures}),
    );
    let worker_installation = installation_filter(query);
    let mut assigned_installations: Vec<_> = counts
        .iter()
        .filter_map(|(queue, stats)| {
            let id = queue.strip_prefix("worker-installation:")?;
            super::valid_installation(id).then_some((id, stats.total))
        })
        .collect();
    assigned_installations.sort_by_key(|&(id, total)| (std::cmp::Reverse(total), id));
    assigned_installations.truncate(50);
    let assigned_installations: Vec<_> = assigned_installations
        .into_iter()
        .map(|(id, total)| json!({"id":id,"total":total}))
        .collect();
    let installation_backlog = (!worker_installation.is_empty()).then(|| {
        counts
            .get(&super::installation_queue(worker_installation))
            .map_or_else(|| json!(super::QueueStats::default()), |stats| json!(stats))
    });
    let (workers, worker_transport, worker_page, worker_next) =
        workers(&tx, query, now, worker_installation)?;
    let installation_recent_workers = if worker_installation.is_empty() {
        None
    } else {
        Some(tx.query_row(
            "SELECT count(*) FROM operator_settings w
             WHERE w.id LIKE 'worker-presence:%' AND coalesce(json_extract(w.data, '$.stopped'), 0) = 0
               AND CAST(json_extract(w.data, '$.seen') AS INTEGER) >= ?1
               AND json_extract(w.data, '$.installation_id') = ?2
               AND (?3 = '' OR EXISTS (SELECT 1 FROM json_each(w.data, '$.transports') WHERE value = ?3))",
            params![now - RECENT_SECONDS + 1, worker_installation, worker_transport],
            |row| row.get::<_, i64>(0),
        )?)
    };
    let needs_docker_worker_update = waiting_docker_worker_update_needed(
        &crate::database::read::Connection::Sqlite(&tx),
        now,
        (!worker_installation.is_empty()).then_some(worker_installation),
    )?;
    let mut response = json!({
        "queues": queues, "workers": workers, "workerTransport": worker_transport,
        "workerInstallation": worker_installation,
        "installationRecentWorkers": installation_recent_workers,
        "installationBacklog": installation_backlog,
        "needsDockerWorkerUpdate": needs_docker_worker_update,
        "assignedInstallations": assigned_installations,
        "workerPage": worker_page, "workerNext": worker_next, "workerRecentSeconds": RECENT_SECONDS,
        "canManageSettings": false, "nativeInventorySettings": admin_actor.is_some(), "csrf": null,
        "remediationJobs": remediation_jobs(&tx, query, now)?,
        "releaseTrackers": release_trackers(&tx, query, now)?,
        "scheduledMerges": crate::publication::scheduled::queue_list(
            &crate::database::read::Connection::Sqlite(&tx),
            choice(query, "merge_state", &["pending", "attention", "closed"]),
            value(query, "merge_id"), page(query, "merge_page"),
        )?,
        "scanScheduler": crate::asset_schedules::scheduler_summary(&tx, now)?,
        "connectionScans": connection_scan_summary(&tx, now)?,
        "scanSchedules": scan_schedules(&tx, query, now, admin_actor.is_some())?,
    });
    let properties = response
        .as_object_mut()
        .expect("queue response is a JSON object");
    properties.extend(inventory_jobs(&tx, query, now, admin_actor.is_some())?);
    properties.extend(connection_checks(&tx, query, now, admin_actor)?);
    if admin_actor.is_some() {
        properties.insert(
            "vmPackageJobs".to_owned(),
            vm_package_jobs(&tx, query, now)?,
        );
    }
    response["workerPools"] = crate::worker_pools::queue_availability(
        &crate::database::read::Connection::Sqlite(&tx),
        now,
        &response,
    )?;
    tx.commit()?;

    let version = format!("{:x}", Sha256::digest(response.to_string().as_bytes()));
    if value(query, "known") == version {
        return Ok(json!({"unchanged": true, "version": version, "now": now}));
    }
    response["version"] = json!(version);
    response["now"] = json!(now);
    Ok(response)
}

fn value<'a>(query: &'a Query, key: &str) -> &'a str {
    query.get(key).map_or("", String::as_str)
}

fn choice<'a>(query: &'a Query, key: &str, values: &[&str]) -> &'a str {
    let selected = value(query, key);
    if values.contains(&selected) {
        selected
    } else {
        ""
    }
}

fn page(query: &Query, key: &str) -> i64 {
    value(query, key)
        .parse::<i64>()
        .unwrap_or(1)
        .clamp(1, 100000)
}

fn offset(page: i64) -> i64 {
    (page - 1) * PAGE_SIZE
}

fn hex_id(id: &str, lengths: &[usize]) -> bool {
    lengths.contains(&id.len())
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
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

fn list(
    db: &Connection,
    sql: &str,
    params: &[&dyn ToSql],
    booleans: &[&str],
) -> rusqlite::Result<(Vec<Value>, bool)> {
    let mut statement = db.prepare(sql)?;
    let columns: Vec<String> = statement
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut rows = statement
        .query_map(params, |row| {
            let mut fields = Map::new();
            for (index, column) in columns.iter().enumerate() {
                let cell = match row.get_ref(index)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(number) if booleans.contains(&column.as_str()) => {
                        json!(number != 0)
                    }
                    ValueRef::Integer(number) => json!(number),
                    ValueRef::Real(number) => json!(number),
                    ValueRef::Text(text) => json!(String::from_utf8_lossy(text)),
                    ValueRef::Blob(_) => {
                        return Err(rusqlite::Error::InvalidColumnType(
                            index,
                            column.clone(),
                            rusqlite::types::Type::Blob,
                        ));
                    }
                };
                fields.insert(column.to_owned(), cell);
            }
            Ok(Value::Object(fields))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let next = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    Ok((rows, next))
}

fn installation_filter(query: &Query) -> &str {
    let id = value(query, "worker_installation");
    if id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        id
    } else {
        ""
    }
}

fn workers<'a>(
    db: &Connection,
    query: &'a Query,
    now: i64,
    installation: &str,
) -> rusqlite::Result<(Vec<Value>, &'a str, i64, bool)> {
    let transport = choice(
        query,
        "worker_transport",
        &["jobs", "kubernetes_checks", crate::release_poll::QUEUE],
    );
    let page = page(query, "worker_page");
    let mut statement = db.prepare(
        "SELECT id, data FROM operator_settings
         WHERE id LIKE 'worker-presence:%' AND CAST(json_extract(data, '$.seen') AS INTEGER) >= ?1
           AND (?2 = '' OR EXISTS (SELECT 1 FROM json_each(data, '$.transports') WHERE value = ?2))
           AND (?4 = '' OR json_extract(data, '$.installation_id') = ?4)
         ORDER BY CAST(json_extract(data, '$.seen') AS INTEGER) DESC, id LIMIT 51 OFFSET ?3",
    )?;
    let mut workers = statement
        .query_map(params![now - 86400, transport, offset(page), installation], |row| {
            let id: String = row.get(0)?;
            let raw: String = row.get(1)?;
            let worker: Value = serde_json::from_str(&raw).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(error))
            })?;
            let state = match (worker["stopped"].as_bool(), worker["seen"].as_i64()) {
                (Some(true), _) => "Stopped",
                (_, Some(seen)) if now - seen < RECENT_SECONDS => "Recently seen",
                _ => "Heartbeat overdue",
            };
            Ok(json!({
                "id": id, "host": worker["host"], "pid": worker["pid"].as_u64(), "seen": worker["seen"], "stopped": worker["stopped"],
                "transports": worker["transports"].as_array().cloned().unwrap_or_default(),
                "tools": worker["tools"].as_object(),
                "version": worker["version"].as_str(), "revision": worker["revision"].as_str(),
                "installation_id": worker["installation_id"].as_str(),
                "state": state,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let next = workers.len() > PAGE_SIZE as usize;
    workers.truncate(PAGE_SIZE as usize);
    Ok((workers, transport, page, next))
}

const REMEDIATION_JOBS: &str = "
    SELECT c.id, COALESCE(json_extract(c.data, '$.title'), json_extract(c.data, '$.finding.advisory'), substr(c.id, 1, 8)) AS title,
           c.strategy, 'prepare' AS work, c.status AS stage,
           CASE WHEN c.status IN ('queued', 'failed') THEN c.status ELSE 'running' END AS state,
           coalesce((SELECT a.created_at FROM audit a WHERE a.change_id = c.id ORDER BY a.id DESC LIMIT 1), c.created_at) AS updated_at,
           (SELECT json_extract(j.payload,'$.worker_installation') FROM rust_jobs j
            WHERE j.kind IN ('prepare-dependency','prepare-docker-base','prepare-executable','prepare-iac-image') AND json_extract(j.payload,'$.id')=c.id
              ORDER BY j.id DESC LIMIT 1) AS worker_installation
      FROM changes c WHERE c.status IN ('queued', 'patching', 'verifying', 'adapting', 'failed')
    UNION ALL
    SELECT c.id, coalesce(json_extract(c.data, '$.title'), json_extract(c.data, '$.finding.advisory'), substr(c.id, 1, 8)),
           c.strategy, 'independent', NULL,
           CASE WHEN json_extract(j.data, '$.state') = 'running' AND CAST(json_extract(j.data, '$.lease_until') AS INTEGER) <= ?1
                THEN 'interrupted' ELSE json_extract(j.data, '$.state') END,
           json_extract(j.data, '$.updated_at'), NULL
      FROM changes c JOIN operator_settings j ON j.id = 'independent-verification:' || c.id
     WHERE c.status = 'awaiting_approval'
       AND CAST(json_extract(j.data, '$.patch_sha256') AS TEXT) = CAST(json_extract(c.data, '$.patch_sha256') AS TEXT)
       AND json_extract(j.data, '$.state') IN ('queued', 'running', 'failed')
       AND NOT EXISTS (SELECT 1 FROM rust_jobs native WHERE native.kind='verify-dependency'
          AND json_extract(native.payload, '$.id')=c.id
          AND json_extract(native.payload,'$.patch_sha256')=json_extract(c.data,'$.patch_sha256'))
    UNION ALL
    SELECT c.id, COALESCE(json_extract(c.data,'$.title'),json_extract(c.data,'$.finding.advisory'),substr(c.id,1,8)),
           c.strategy, 'independent', NULL,
           CASE WHEN n.failure IS NOT NULL AND n.finished_at IS NOT NULL THEN 'failed'
                WHEN n.claimed_at IS NULL THEN 'queued'
                WHEN n.lease_until<=?1 THEN 'interrupted' ELSE 'running' END,
           strftime('%Y-%m-%dT%H:%M:%S+00:00',coalesce(n.finished_at,n.claimed_at,n.available_at),'unixepoch'), json_extract(n.payload,'$.worker_installation')
      FROM changes c JOIN rust_jobs n ON n.id=(
        SELECT max(native.id) FROM rust_jobs native WHERE native.kind='verify-dependency'
          AND json_extract(native.payload,'$.id')=c.id
          AND json_extract(native.payload,'$.patch_sha256')=json_extract(c.data,'$.patch_sha256'))
      WHERE c.status='awaiting_approval' AND (n.finished_at IS NULL OR n.failure IS NOT NULL)
";

fn remediation_jobs(db: &Connection, query: &Query, now: i64) -> rusqlite::Result<Value> {
    let state = choice(
        query,
        "job_state",
        &["queued", "running", "failed", "interrupted"],
    );
    let work = choice(query, "job_work", &["prepare", "independent"]);
    let attempt = value(query, "job_attempt").trim().to_ascii_lowercase();
    let attempt = if hex_id(&attempt, &[24]) {
        attempt.as_str()
    } else {
        ""
    };
    let page = page(query, "job_page");
    let (rows, next) = list(
        db,
        &format!("SELECT * FROM ({REMEDIATION_JOBS}) jobs
            WHERE (?2 = '' OR state = ?2) AND (?3 = '' OR work = ?3) AND (?4 = '' OR id = ?4)
            ORDER BY CASE state WHEN 'interrupted' THEN 0 WHEN 'running' THEN 1 WHEN 'queued' THEN 2 ELSE 3 END,
             updated_at IS NULL, CASE WHEN state = 'queued' THEN updated_at END ASC, updated_at DESC, id, work
            LIMIT 51 OFFSET ?5"),
        &[&now, &state, &work, &attempt, &offset(page)],
        &[],
    )?;
    let selection = value(query, "job_selection");
    let mut follow_up = None;
    if let Some((work, id)) = selection.split_once('/')
        && ["prepare", "independent"].contains(&work)
        && hex_id(id, &[24])
        && !rows
            .iter()
            .any(|row| row["id"] == id && row["work"] == work)
    {
        follow_up = db.query_row(
            &format!("SELECT CAST(coalesce(json_extract(c.data, '$.title'), json_extract(c.data, '$.finding.advisory'), substr(c.id, 1, 8)) AS TEXT),
               CASE WHEN ?3 = 'independent' THEN (SELECT max(a.id) FROM audit a WHERE a.change_id = c.id AND a.kind = 'independent') END
             FROM changes c WHERE c.id = ?2
               AND NOT EXISTS (SELECT 1 FROM ({REMEDIATION_JOBS}) jobs WHERE jobs.id = c.id AND jobs.work = ?3)"),
            params![now, id, work],
            |row| Ok(json!({"selection": selection, "title": row.get::<_, String>(0)?, "eventId": row.get::<_, Option<String>>(1)?})),
        ).optional()?;
    }
    Ok(
        json!({"rows": rows, "next": next, "state": state, "work": work, "page": page, "attempt": attempt, "followUp": follow_up}),
    )
}

fn release_trackers(db: &Connection, query: &Query, now: i64) -> rusqlite::Result<Value> {
    use crate::release_poll::{NATIVE, POLLABLE};
    let state = choice(query, "release_state", RELEASE_STATES);
    let search = value(query, "release_q").trim();
    let needle = search.to_ascii_lowercase();
    let exact = if hex_id(&needle, &[24]) {
        needle.as_str()
    } else {
        ""
    };
    let prefix = if (8..24).contains(&needle.len()) && hex_id(&needle, &[needle.len()]) {
        format!("{needle}%")
    } else {
        String::new()
    };
    let page = page(query, "release_page");
    let (rows, next) = list(db, &format!("
        WITH evidence AS (
            SELECT r.id, coalesce(json_extract(c.data, '$.title'), json_extract(c.data, '$.finding.advisory'),
                 json_extract(f.data, '$.advisory'), substr(c.id, 1, 8)) AS title,
               coalesce(json_extract(c.data, '$.finding.advisory'), json_extract(f.data, '$.advisory')) AS advisory,
               r.next_at, {status} AS last_status,
               (SELECT json_extract(j.payload,'$.worker_installation') FROM rust_jobs j
                WHERE j.kind='poll-release' AND j.finished_at IS NULL AND json_extract(j.payload,'$.id')=r.id
                ORDER BY j.id DESC LIMIT 1) AS worker_installation,
               json_extract(r.data, '$.result.stage') AS stage, json_extract(r.data, '$.result.checked_at') AS checked_at,
               CASE WHEN json_extract(r.data,'$.result.status')='verified' AND {status}='blocked' THEN '{incomplete}'
                    WHEN {status} IN ('blocked','waiting','closed')
                    THEN json_extract(r.data, '$.result.note') END AS note,
               CASE WHEN {status} IN ('verified','closed') THEN 'complete'
                    WHEN NOT ({POLLABLE} AND {NATIVE}) THEN 'paused'
                    WHEN r.lease_until > ?1 THEN 'running' WHEN r.next_at > 0 AND r.next_at <= ?1 THEN 'due'
                    WHEN r.next_at > 0 THEN 'scheduled'
                    ELSE 'paused' END AS poll_state
            FROM release_tracking r JOIN changes c ON c.id = r.id LEFT JOIN findings f ON f.id = c.finding_id
        ) SELECT * FROM evidence
        WHERE (?2 = '' OR (?2 = 'blocked' AND last_status = 'blocked') OR poll_state = ?2)
          AND (CASE WHEN ?3 = '' THEN 1 WHEN ?4 != '' THEN id = ?4 ELSE
                lower(title) LIKE lower(?5) ESCAPE '!' OR lower(advisory) LIKE lower(?5) ESCAPE '!'
                OR lower(stage) LIKE lower(?5) ESCAPE '!' OR (?6 != '' AND id LIKE ?6) END)
        ORDER BY CASE WHEN poll_state = 'due' THEN 0 WHEN last_status = 'blocked' THEN 1
                      WHEN poll_state = 'running' THEN 2 WHEN poll_state = 'scheduled' THEN 3 ELSE 4 END,
                 CASE WHEN poll_state IN ('due', 'scheduled') THEN next_at ELSE 0 END,
                 coalesce(checked_at, '') DESC, id
        LIMIT 51 OFFSET ?7",status=crate::release::TRACKER_STATUS,incomplete=crate::release::INCOMPLETE_NOTE),
        &[&now, &state, &search, &exact, &pattern(search), &prefix, &offset(page)], &[])?;
    Ok(
        json!({"rows": rows, "state": state, "states": RELEASE_STATES, "search": search, "page": page, "next": next,
        "poller": crate::release_poll::scheduler_summary(db, now)?}),
    )
}

fn inventory_jobs(
    db: &Connection,
    query: &Query,
    now: i64,
    admin: bool,
) -> rusqlite::Result<Map<String, Value>> {
    let state = choice(query, "inventory_state", INVENTORY_STATES);
    let operation = choice(query, "inventory_operation", INVENTORY_OPERATIONS);
    let search = value(query, "inventory_q").trim();
    let connection = value(query, "inventory_connection");
    let connection = if hex_id(connection, &[32, 64]) {
        connection
    } else {
        ""
    };
    let page = page(query, "inventory_page");
    let cutoff = now - 3600;
    let overdue = db.query_row(
        "SELECT count(*) FROM inventory_connections
         WHERE json_extract(data, '$.status') IN ('queued', 'running')
           AND coalesce(CAST(json_extract(data, '$.queued_at') AS INTEGER), 0) <= ?1",
        [cutoff],
        |row| row.get::<_, i64>(0),
    )?;
    let (rows, next) = list(db, "
        WITH details AS (
            SELECT id, name, kind, json_extract(data, '$.status') AS status,
               json_extract(data, '$.token') AS token,
               json_extract(data, '$.inventory_cancellation') AS cancellation,
               json_extract(data, '$.operation') AS action, CAST(json_extract(data, '$.queued_at') AS TEXT) AS queued,
               CAST(json_extract(data, '$.finished_at') AS TEXT) AS finished,
               CASE WHEN ?2 THEN CAST(json_extract(data, '$.result') AS TEXT) END AS result,
               CASE WHEN ?2 AND kind = 'cluster' AND json_extract(data, '$.operation') = 'scan'
                           AND json_extract(data, '$.status') = 'failed'
                           AND json_extract(data, '$.last_scan.finished_at') = json_extract(data, '$.finished_at')
                           AND json_extract(data, '$.last_scan.status') = 'failed'
                           AND coalesce(json_extract(data, '$.last_scan.failed_images'), '[]') != '[]'
                    THEN 1 ELSE 0 END AS has_failed_images,
               CAST(json_extract(data, '$.queued_at') AS INTEGER) + 3600 AS expires_at
            FROM inventory_connections
        ), inventory_jobs AS (
            SELECT *, CASE WHEN status IN ('queued', 'running') AND coalesce(CAST(queued AS INTEGER), 0) <= ?1
                          THEN 'overdue' ELSE status END AS state
            FROM details WHERE status IN ('queued', 'running', 'complete', 'failed', 'canceled')
              AND (?3 = '' OR action = ?3) AND (?4 = '' OR id = ?4)
              AND (lower(name) LIKE lower(?5) ESCAPE '!' OR id LIKE lower(?5) ESCAPE '!')
        )
        SELECT id, name, kind, status, action, queued, finished, result, has_failed_images, expires_at, state,
               CASE WHEN status = 'canceled' THEN json_extract(cancellation, '$.worker') ELSE (
                   SELECT CASE WHEN j.queue_name LIKE 'worker-pool:%'
                               THEN json_extract(j.payload, '$.worker_installation')
                               ELSE substr(j.queue_name, length('worker-installation:') + 1) END
                   FROM rust_jobs j WHERE
                     (j.queue_name LIKE 'worker-pool:%' OR
                       (j.finished_at IS NULL AND j.queue_name LIKE 'worker-installation:%'))
                     AND json_extract(j.payload, '$.connection_id') = current_job.id
                     AND json_extract(j.payload, '$.token') = current_job.token
                   ORDER BY j.id DESC LIMIT 1
               ) END AS worker_installation,
               CASE WHEN status = 'canceled' THEN json_extract(cancellation, '$.worker_pool') ELSE (
                   SELECT json_extract(j.payload, '$.worker_pool') FROM rust_jobs j
                   WHERE j.queue_name LIKE 'worker-pool:%'
                     AND json_extract(j.payload, '$.connection_id') = current_job.id
                     AND json_extract(j.payload, '$.token') = current_job.token
                   ORDER BY j.id DESC LIMIT 1
               ) END AS worker_pool,
               CASE WHEN ?2 AND status = 'canceled' THEN CAST(json_extract(cancellation, '$.job') AS TEXT)
                    WHEN ?2 AND (action = 'scan' OR kind = 'cloud' AND action = 'delivery') AND token IS NOT NULL THEN (
                   SELECT CAST(j.id AS TEXT)
                   FROM operational_audit a JOIN rust_jobs j ON j.id = json_extract(a.data, '$.job')
                   WHERE (current_job.action = 'scan' AND a.kind IN ('on_demand_asset_scan','scheduled_asset_scan')
                          OR current_job.kind = 'cloud' AND current_job.action = 'delivery' AND a.kind = 'cloud_delivery_discovery')
                     AND a.created_at = CAST(current_job.queued AS INTEGER)
                     AND json_extract(a.data, '$.outcome') = 'queued'
                     AND json_extract(j.payload, '$.connection_id') = current_job.id
                     AND json_extract(j.payload, '$.token') = current_job.token
                   ORDER BY j.id DESC LIMIT 1
               ) END AS audit_job
        FROM inventory_jobs current_job WHERE (?6 = '' OR state = ?6)
        ORDER BY CASE state WHEN 'running' THEN 0 WHEN 'queued' THEN 1 WHEN 'overdue' THEN 2 ELSE 3 END,
                 coalesce(CAST(queued AS INTEGER), 0) DESC, id LIMIT 51 OFFSET ?7",
        &[&cutoff, &admin, &operation, &connection, &pattern(search), &state, &offset(page)],
        &["has_failed_images"])?;
    Ok(Map::from_iter([
        ("connections".to_owned(), json!(rows)),
        ("inventoryStates".to_owned(), json!(INVENTORY_STATES)),
        ("inventoryState".to_owned(), json!(state)),
        (
            "inventoryOperations".to_owned(),
            json!(INVENTORY_OPERATIONS),
        ),
        ("inventoryOperation".to_owned(), json!(operation)),
        ("inventorySearch".to_owned(), json!(search)),
        ("inventoryConnection".to_owned(), json!(connection)),
        ("inventoryPage".to_owned(), json!(page)),
        ("inventoryNext".to_owned(), json!(next)),
        ("inventoryOverdue".to_owned(), json!(overdue)),
    ]))
}

const CONNECTION_SCANS: &str = "
    WITH jobs AS (
        SELECT id, name, kind, data, CAST(json_extract(data, '$.next_at') AS INTEGER) AS next_at,
               CAST(json_extract(data, '$.queued_at') AS INTEGER) AS queued,
               json_extract(data, '$.status') AS status, json_extract(data, '$.operation') AS operation,
               CAST(json_extract(data, '$.finished_at') AS TEXT) AS finished,
               CASE WHEN json_extract(data, '$.status') IN ('queued', 'running')
                         AND coalesce(CAST(json_extract(data, '$.queued_at') AS INTEGER), 0) > ?1 - 3600 THEN 1 ELSE 0 END AS active
        FROM inventory_connections WHERE CAST(json_extract(data, '$.interval') AS INTEGER) > 0
    ) SELECT id, name, kind, next_at, operation,
             CASE WHEN json_extract(data, '$.last_scan') IS NOT NULL THEN json_extract(data, '$.last_scan.status')
                  WHEN operation = 'scan' AND status IN ('complete', 'failed') THEN status END AS outcome,
             CASE WHEN json_extract(data, '$.last_scan') IS NOT NULL THEN CAST(json_extract(data, '$.last_scan.finished_at') AS TEXT)
                  WHEN operation = 'scan' AND status IN ('complete', 'failed') THEN finished END AS checked_at,
             CASE WHEN ?2 AND json_extract(data, '$.last_scan') IS NULL AND operation = 'scan' AND status = 'failed'
                    THEN CAST(json_extract(data, '$.result') AS TEXT)
                  WHEN ?2 AND json_extract(data, '$.last_scan.status') = 'failed'
                    THEN coalesce(CAST(json_extract(data, '$.last_scan.failure_reason') AS TEXT),
                           CASE WHEN operation = 'scan' AND status = 'failed'
                                     AND coalesce(CAST(json_extract(data, '$.last_scan.finished_at') AS TEXT), '') = coalesce(finished, '')
                                THEN CAST(json_extract(data, '$.result') AS TEXT) END) END AS failure_reason,
             CASE WHEN ?2 AND kind = 'cluster' AND json_extract(data, '$.last_scan.status') = 'failed'
                       AND coalesce(json_extract(data, '$.last_scan.failed_images'), '[]') != '[]' THEN 1 ELSE 0 END AS has_failed_images,
             CASE WHEN active THEN queued END AS queued_at,
             CASE WHEN active THEN status WHEN next_at <= ?1 THEN 'due' ELSE 'scheduled' END AS state,
             CASE WHEN (kind IN ('registry','cluster') OR (kind='repository' AND json_extract(data, '$.last_discovery.status')='complete'))
                     AND json_extract(data, '$.last_scan.status')='failed'
                     AND (json_extract(data, '$.native_scan_schedule')=1 OR json_extract(data, '$.scheduled_worker_pool') IS NOT NULL)
                  THEN 1 ELSE 0 END AS native_retry,
             json_extract(data, '$.scheduled_worker_pool') AS schedule_worker_pool,
             json_extract(data, '$.last_scan.worker_pool') AS retry_worker_pool,
             CASE WHEN active THEN (
                 SELECT json_extract(job.payload, '$.worker_pool') FROM rust_jobs job
                 WHERE job.finished_at IS NULL AND job.queue_name LIKE 'worker-pool:%'
                   AND json_extract(job.payload, '$.connection_id')=jobs.id
                   AND json_extract(job.payload, '$.token')=json_extract(jobs.data, '$.token')
                 ORDER BY job.id DESC LIMIT 1
             ) END AS worker_pool
      FROM jobs
";

fn connection_scan_summary(db: &Connection, now: i64) -> rusqlite::Result<Value> {
    let (total, count, oldest) = db.query_row(
        &format!(
            "SELECT count(*), coalesce(sum(state = 'due'), 0),
            min(CASE WHEN state = 'due' THEN next_at END) FROM ({CONNECTION_SCANS})"
        ),
        params![now, false],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        },
    )?;
    Ok(json!({"rows": [], "total": total, "due_count": count, "oldest_due": oldest}))
}

fn scan_schedules(
    db: &Connection,
    query: &Query,
    now: i64,
    admin: bool,
) -> rusqlite::Result<Value> {
    let state = choice(
        query,
        "scan_state",
        &["due", "running", "queued", "scheduled", "inactive"],
    );
    let target = choice(query, "scan_target", &["asset", "connection"]);
    let result = choice(
        query,
        "scan_result",
        &["failed", "successful", "unrecorded"],
    );
    let search = value(query, "scan_q").trim();
    let id = search.to_ascii_lowercase();
    let search_id = hex_id(&id, &[32, 64]).then_some(id);
    let page = page(query, "scan_page");
    let (rows, next) = list(db, &format!("
        SELECT * FROM (
            SELECT s.id, a.name, a.kind, s.next_at, NULL AS operation,
                json_extract(s.data, '$.outcome') AS outcome,
                CAST(json_extract(s.data, '$.attempted_at') AS TEXT) AS checked_at,
                CASE WHEN ?2 THEN CAST(json_extract(s.data, '$.failure_reason') AS TEXT) END AS failure_reason,
                0 AS has_failed_images, CAST(json_extract(j.payload, '$.queued_at') AS INTEGER) AS queued_at,
                CASE WHEN j.lease_until > ?1 THEN 'running' WHEN j.id IS NOT NULL THEN 'queued'
                     WHEN s.lease_until > ?1 THEN 'running'
                     WHEN a.kind NOT IN ('image','repository') OR coalesce(json_extract(s.data, '$.native') = 1, 0) = 0 THEN 'inactive'
                     WHEN s.next_at <= ?1 THEN 'due' ELSE 'scheduled' END AS state,
                'asset' AS target_type, coalesce(json_extract(s.data, '$.native') = 1, 0) AS native_retry,
                NULL AS schedule_worker_pool, NULL AS retry_worker_pool,
                json_extract(j.payload, '$.worker_pool') AS worker_pool
            FROM scan_schedules s JOIN assets a ON a.id = s.id
            LEFT JOIN rust_jobs j ON j.id = (SELECT id FROM rust_jobs WHERE kind='scan-asset' AND finished_at IS NULL
                AND json_extract(payload,'$.id')=s.id ORDER BY id DESC LIMIT 1)
            UNION ALL
            SELECT id,name,kind,next_at,operation,outcome,checked_at,failure_reason,has_failed_images,queued_at,state,
                   'connection',native_retry,schedule_worker_pool,retry_worker_pool,worker_pool
            FROM ({CONNECTION_SCANS}) connection
        ) schedules WHERE (?3 = '' OR state = ?3) AND (?4 = '' OR target_type = ?4)
          AND (CASE ?5 WHEN 'failed' THEN outcome = 'failed' WHEN 'successful' THEN outcome IN ('complete', 'passed')
                         WHEN 'unrecorded' THEN outcome IS NULL ELSE 1 END)
          AND (CASE WHEN ?6 IS NOT NULL THEN id = ?6 ELSE lower(name) LIKE lower(?7) ESCAPE '!' END)
        ORDER BY CASE state WHEN 'due' THEN 0 WHEN 'running' THEN 1 WHEN 'queued' THEN 2 ELSE 3 END,
                 next_at IS NULL, next_at, id, target_type LIMIT 51 OFFSET ?8"),
        &[&now, &admin, &state, &target, &result, &search_id, &pattern(search), &offset(page)],
        &["has_failed_images", "native_retry"])?;
    Ok(
        json!({"rows": rows, "page": page, "next": next, "state": state, "target": target,
        "result": result, "search": search, "searchId": search_id, "nativeRetry":true}),
    )
}

fn connection_checks(
    db: &Connection,
    query: &Query,
    now: i64,
    admin_actor: Option<&str>,
) -> rusqlite::Result<Map<String, Value>> {
    let id = value(query, "check_id");
    let id = if hex_id(id, &[32]) { id } else { "" };
    let state = if id.is_empty() {
        choice(
            query,
            "check_state",
            &[
                "queued", "running", "complete", "passed", "failed", "canceled",
            ],
        )
    } else {
        ""
    };
    let page = if id.is_empty() {
        page(query, "check_page")
    } else {
        1
    };
    let (mut rows, next) = list(db, "
        WITH checks AS (
            SELECT id, data, json_extract(data, '$.status') AS status,
                   CAST(json_extract(data, '$.expires') AS INTEGER) AS expires_at,
                   CASE WHEN json_extract(data, '$.status') = 'complete' AND CAST(json_extract(data, '$.result.canceled') AS TEXT) IN ('1', 'true') THEN 'canceled'
                        WHEN json_extract(data, '$.status') = 'complete' AND CAST(json_extract(data, '$.result.passed') AS TEXT) IN ('0', 'false') THEN 'failed'
                        WHEN json_extract(data, '$.status') = 'complete' AND CAST(json_extract(data, '$.result.passed') AS TEXT) IN ('1', 'true') THEN 'passed'
                        ELSE json_extract(data, '$.status') END AS outcome
            FROM operator_settings WHERE id LIKE 'kube-check:%' AND CAST(json_extract(data, '$.expires') AS INTEGER) > ?1
        )
        SELECT id, json_extract(data, '$.input.target') AS target, json_extract(data, '$.action') AS action,
               json_extract(data, '$.worker_installation') AS worker_installation,
               json_extract(data, '$.worker_pool') AS worker_pool, json_extract(data, '$.worker_pool_name') AS worker_pool_name,
               status, outcome, CAST(json_extract(data, '$.queued_at') AS TEXT) AS queued_at,
               CAST(json_extract(data, '$.checked_at') AS TEXT) AS checked_at,
               CASE WHEN json_extract(data, '$.actor') = ?2 AND outcome = 'passed'
                    AND json_extract(data, '$.action') = 'repository'
                    THEN json_extract(data, '$.result.revision') END AS repository_revision,
               CASE WHEN json_extract(data, '$.actor') = ?2 AND outcome IN ('failed','canceled')
                    THEN CAST(coalesce(json_extract(data, '$.result.error'), json_extract(data, '$.result.message')) AS TEXT) END AS diagnostic
        FROM checks WHERE (?3 = '' OR id = ('kube-check:' || ?3)) AND (?4 = '' OR outcome = ?4)
        ORDER BY CASE outcome WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END, expires_at DESC, id
        LIMIT 51 OFFSET ?5",
        &[&now, &admin_actor, &id, &state, &offset(page)], &[])?;
    for row in &mut rows {
        if row["action"] == "repository" {
            let target = row["target"].as_str().unwrap_or_default();
            if !target.starts_with('/') {
                row["target"] = json!(safe_repository_url(target));
            }
        }
    }
    Ok(Map::from_iter([
        ("checks".to_owned(), json!(rows)),
        ("checkId".to_owned(), json!(id)),
        ("checkPage".to_owned(), json!(page)),
        ("checkNext".to_owned(), json!(next)),
        ("checkState".to_owned(), json!(state)),
    ]))
}

pub(crate) fn safe_repository_url(input: &str) -> String {
    if input.len() > 512 || input.bytes().any(|byte| byte <= b' ' || byte == b'\\') {
        return String::new();
    }
    if let Some((scheme, address)) = input.split_once("://") {
        if !["https", "http", "ssh", "oci"].contains(&scheme) {
            return String::new();
        }
        let address = address.split(['?', '#']).next().unwrap_or_default();
        let (authority, path) = address.split_once('/').unwrap_or((address, ""));
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
        if !url_host(host) || (!port.is_empty() && port.parse::<u16>().is_err()) {
            return String::new();
        }
        let host = host.to_ascii_lowercase();
        let port = if port.is_empty() {
            String::new()
        } else {
            format!(":{port}")
        };
        let path = path.trim_end_matches('/');
        let path = if path.is_empty() {
            String::new()
        } else {
            format!("/{path}")
        };
        return format!("{scheme}://{host}{port}{path}");
    }
    if let Some((user_host, path)) = input.split_once(':')
        && let Some((user, host)) = user_host.split_once('@')
        && !user.is_empty()
        && !user.contains('/')
        && url_host(host)
        && !path.is_empty()
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))
    {
        return format!(
            "ssh://{}/{}",
            host.to_ascii_lowercase(),
            path.trim_matches('/')
        );
    }
    String::new()
}

fn url_host(host: &str) -> bool {
    host.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn vm_package_jobs(db: &Connection, query: &Query, now: i64) -> rusqlite::Result<Value> {
    let selected = choice(
        query,
        "vm_state",
        &[
            "open",
            "approval",
            "verification",
            "worker",
            "closed",
            "all",
        ],
    );
    let state = if selected.is_empty() {
        "open"
    } else {
        selected
    };
    let asset = value(query, "vm_asset");
    let asset = if hex_id(asset, &[64]) { asset } else { "" };
    let key = if asset.is_empty() {
        String::new()
    } else {
        format!("vm-package:{}", &asset[..48])
    };
    let page = if asset.is_empty() {
        page(query, "vm_page")
    } else {
        1
    };
    let (rows, next) = list(db, "
        WITH jobs AS (
            SELECT j.id, a.id AS asset_id, a.name, json_extract(j.data, '$.target') AS target,
                   json_extract(j.data, '$.package') AS package, json_extract(j.data, '$.status') AS status,
                   CAST(json_extract(j.data, '$.result') AS TEXT) AS result,
                   CAST(json_extract(j.data, '$.updated_at') AS INTEGER) AS updated_at,
                   CAST(json_extract(j.data, '$.expires_at') AS INTEGER) AS expires_at
            FROM operator_settings j JOIN assets a ON a.id = json_extract(j.data, '$.asset') AND a.kind = 'linux'
            WHERE j.id LIKE 'vm-package:%'
        )
        SELECT asset_id, name, target, package, status, result, updated_at, expires_at,
             CASE WHEN status = 'awaiting_approval' AND coalesce(expires_at, 0) <= ?1 THEN 1 ELSE 0 END AS approval_expired
        FROM jobs
        WHERE CASE WHEN ?2 != '' THEN id = ?2 ELSE
              CASE ?3
                 WHEN 'open' THEN status IN ('plan_queued', 'planning', 'awaiting_approval', 'apply_queued', 'applying', 'verify_queued', 'verifying', 'unverified', 'failed')
                 WHEN 'approval' THEN status = 'awaiting_approval'
                 WHEN 'verification' THEN status = 'unverified'
                 WHEN 'worker' THEN status IN ('plan_queued', 'planning', 'apply_queued', 'applying', 'verify_queued', 'verifying')
                 WHEN 'closed' THEN status IN ('verified', 'closed_unverified', 'cancelled')
                 ELSE 1 END END
        ORDER BY CASE status WHEN 'unverified' THEN 0 WHEN 'awaiting_approval' THEN 1 WHEN 'failed' THEN 2 ELSE 3 END,
                 updated_at DESC NULLS LAST, asset_id LIMIT 51 OFFSET ?4",
        &[&now, &key, &state, &offset(page)], &["approval_expired"])?;
    Ok(json!({"rows": rows, "state": state, "page": page, "next": next, "asset": asset}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{SCHEMA, enqueue, record_heartbeat};

    #[test]
    fn loads_existing_queue_records_and_filters_diagnostics_by_role() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../schema.sql")).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(
            r#"INSERT INTO assets (id, kind, name, observed_at, data)
                VALUES ('asset', 'repository', 'Example', 'today', '{}');
             INSERT INTO scan_schedules (id, next_at, lease_until, interval_seconds, data)
                VALUES ('asset', 1, 0, 60, '{"native":true,"outcome":"failed","failure_reason":"operator evidence"}');
             INSERT INTO changes (id, asset_id, finding_id, status, created_at, strategy, data)
                VALUES ('aaaaaaaaaaaaaaaaaaaaaaaa', 'asset', 'finding', 'queued', 'today', 'composer', '{"title":"Recorded change"}');
             INSERT INTO inventory_connections (id, kind, name, data)
                VALUES ('connection', 'vm', 'Example VM', '{"interval":15,"next_at":30,"status":"failed","operation":"scan","result":"operator evidence"}');"#,
        )
        .unwrap();
        db.execute(
            "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)",
            params![
                "kube-check:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                json!({
                    "actor": "operator", "status": "complete", "expires": 120,
                    "action": "repository",
                    "input": {"target": "https://user:credential@SOURCE.example/owner/repo?token=credential"},
                    "result": {"passed": false, "error": "diagnostic"},
                }).to_string()
            ],
        )
        .unwrap();
        enqueue(&db, "patches", "fixture", &Value::Null, 30).unwrap();
        let placed_worker = "a".repeat(32);
        enqueue(
            &db,
            &crate::queue::installation_queue(&placed_worker),
            "prepare-dependency",
            &json!({"id":"aaaaaaaaaaaaaaaaaaaaaaaa","worker_installation":placed_worker}),
            30,
        )
        .unwrap();
        record_heartbeat(
            &db,
            "worker-presence:fixture",
            "localhost",
            &["jobs"],
            32,
            false,
        )
        .unwrap();

        let mut query = Query::new();
        let viewer = snapshot(&db, &query, 32, None).unwrap();
        assert_eq!(viewer["queues"]["patches"]["ready"], 1);
        assert_eq!(viewer["queues"]["patches"]["recent_workers"], 1);
        assert_eq!(viewer["workers"][0]["state"], "Recently seen");
        assert_eq!(viewer["workers"][0]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            viewer["remediationJobs"]["rows"][0]["title"],
            "Recorded change"
        );
        assert_eq!(
            viewer["remediationJobs"]["rows"][0]["worker_installation"],
            placed_worker
        );
        assert_eq!(viewer["scanScheduler"]["due_count"], 1);
        assert_eq!(viewer["connectionScans"]["due_count"], 1);
        assert_eq!(viewer["scanSchedules"]["rows"].as_array().unwrap().len(), 2);
        assert!(viewer["scanSchedules"]["rows"][0]["failure_reason"].is_null());
        assert!(viewer["connections"][0]["result"].is_null());
        assert_eq!(
            viewer["checks"][0]["target"],
            "https://source.example/owner/repo"
        );
        assert!(viewer["checks"][0]["diagnostic"].is_null());
        let admin = snapshot(&db, &query, 32, Some("operator")).unwrap();
        assert_eq!(admin["connections"][0]["result"], "operator evidence");
        let legacy_hosts =
            crate::linux_hosts::settings(&crate::database::read::Connection::Sqlite(&db), None)
                .unwrap();
        assert_eq!(
            legacy_hosts["rows"][0]["last_package_scan"]["status"],
            "failed"
        );
        assert_eq!(
            legacy_hosts["rows"][0]["last_package_scan"]["result"],
            "operator evidence"
        );
        assert!(legacy_hosts["rows"][0]["last_package_scan"]["job_id"].is_null());
        assert_eq!(admin["checks"][0]["diagnostic"], "diagnostic");
        assert_eq!(admin["canManageSettings"], false);
        assert!(admin["vmPackageJobs"]["rows"].is_array());

        query.insert(
            "known".into(),
            viewer["version"].as_str().unwrap().to_owned(),
        );
        assert_eq!(snapshot(&db, &query, 33, None).unwrap()["unchanged"], true);
        query.insert("inventory_q".into(), "%".to_owned());
        let filtered = snapshot(&db, &query, 33, None).unwrap();
        assert!(filtered["connections"].as_array().unwrap().is_empty());

        db.execute("UPDATE scan_schedules SET data='{}' WHERE id='asset'", [])
            .unwrap();
        query.clear();
        query.insert("scan_target".into(), "asset".into());
        let legacy = snapshot(&db, &query, 33, None).unwrap();
        assert_eq!(legacy["scanScheduler"]["due_count"], 0);
        assert_eq!(legacy["scanSchedules"]["rows"][0]["state"], "inactive");

        db.execute(
            "UPDATE scan_schedules SET data=?1 WHERE id='asset'",
            [json!({"native":true}).to_string()],
        )
        .unwrap();
        enqueue(
            &db,
            "jobs",
            "scan-asset",
            &json!({"id":"asset","manual":{}}),
            33,
        )
        .unwrap();
        let queued = snapshot(&db, &query, 33, None).unwrap();
        assert_eq!(queued["scanScheduler"]["due_count"], 0);
        assert_eq!(queued["scanSchedules"]["rows"][0]["state"], "queued");
        let settings = crate::asset_schedules::data(&db, "asset", 1).unwrap();
        assert_eq!(settings["scheduler"]["due_count"], 0);
        assert_eq!(settings["rows"][0]["active"], true);
    }
}
