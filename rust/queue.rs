pub mod dashboard;
pub(crate) mod scheduler;

use std::{collections::BTreeMap, sync::mpsc, thread, time::Duration};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde_json::Value;

pub(crate) const DOCKER_REQUEST_QUEUE: &str = "docker-requests";

pub const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS rust_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        queue_name TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload TEXT NOT NULL CHECK (json_valid(payload)),
        available_at INTEGER NOT NULL,
        lease_until INTEGER,
        claimed_at INTEGER,
        attempts INTEGER NOT NULL DEFAULT 0,
        failure TEXT,
        finished_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS rust_jobs_dispatch
        ON rust_jobs (queue_name, available_at, id) WHERE finished_at IS NULL;
";

#[derive(Debug)]
pub struct ClaimedJob {
    pub id: i64,
    pub kind: String,
    pub payload: Value,
    attempt: i64,
    queue: String,
}

pub fn enqueue(
    db: &Connection,
    queue: &str,
    kind: &str,
    payload: &Value,
    available_at: i64,
) -> rusqlite::Result<i64> {
    db.execute(
        "INSERT INTO rust_jobs (queue_name, kind, payload, available_at) VALUES (?1, ?2, ?3, ?4)",
        params![queue, kind, payload.to_string(), available_at],
    )?;
    Ok(db.last_insert_rowid())
}

pub(crate) fn enqueue_postgres(
    db: &mut postgres::Transaction<'_>,
    queue: &str,
    kind: &str,
    payload: &str,
    available_at: i64,
) -> Result<i64, postgres::Error> {
    db.query_one(
        "INSERT INTO rust_jobs(queue_name,kind,payload,available_at)
         VALUES ($1,$2,$3,$4) RETURNING id",
        &[&queue, &kind, &payload, &available_at],
    )?
    .try_get(0)
}

pub fn claim(
    db: &mut Connection,
    queue: &str,
    now: i64,
    lease_seconds: i64,
) -> rusqlite::Result<Option<ClaimedJob>> {
    claim_transports(db, &[queue], now, lease_seconds)
}

pub(crate) fn claim_transports(
    db: &mut Connection,
    transports: &[&str],
    now: i64,
    lease_seconds: i64,
) -> rusqlite::Result<Option<ClaimedJob>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let job = claim_in(&tx, transports, now, lease_seconds)?;
    tx.commit()?;
    Ok(job)
}

pub(crate) fn claim_worker(
    db: &mut Connection,
    installation: &str,
    now: i64,
    lease_seconds: i64,
) -> crate::database::read::Result<Option<ClaimedJob>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let directed = installation_queue(installation);
    let docker_directed = docker_request_queue(Some(installation));
    let pool = crate::worker_pools::member_transport(
        &crate::database::read::Connection::Sqlite(&tx),
        installation,
    )?;
    let transports = worker_transports(&directed, &docker_directed, pool.as_deref());
    let mut job = claim_in(&tx, &transports, now, lease_seconds)?;
    if let Some(job) = job
        .as_mut()
        .filter(|job| job.transport().starts_with("worker-pool:"))
    {
        job.payload["worker_installation"] = serde_json::json!(installation);
        tx.execute(
            "UPDATE rust_jobs SET payload=?2 WHERE id=?1",
            params![job.id, job.payload.to_string()],
        )?;
    }
    tx.commit()?;
    Ok(job)
}

fn claim_in(
    tx: &rusqlite::Transaction<'_>,
    transports: &[&str],
    now: i64,
    lease_seconds: i64,
) -> rusqlite::Result<Option<ClaimedJob>> {
    let lease_until = lease_expiry(now, lease_seconds)?;
    let transports = serde_json::json!(transports).to_string();
    tx.query_row(
        "UPDATE rust_jobs
                SET lease_until = ?3, claimed_at = ?2, attempts = attempts + 1
              WHERE id = (
                  SELECT jobs.id FROM json_each(?1) AS eligible
                   JOIN rust_jobs AS jobs ON jobs.queue_name = eligible.value
                   WHERE jobs.available_at <= ?2 AND jobs.finished_at IS NULL
                     AND (jobs.lease_until IS NULL OR jobs.lease_until <= ?2)
                   ORDER BY eligible.key, jobs.available_at, jobs.id LIMIT 1
              )
              RETURNING id, kind, payload, attempts, queue_name",
        params![transports, now, lease_until],
        |row| {
            let payload: String = row.get(2)?;
            Ok(ClaimedJob {
                id: row.get(0)?,
                kind: row.get(1)?,
                payload: serde_json::from_str(&payload).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?,
                attempt: row.get(3)?,
                queue: row.get(4)?,
            })
        },
    )
    .optional()
}

impl ClaimedJob {
    pub(crate) fn transport(&self) -> &str {
        &self.queue
    }

    pub fn attempt(&self) -> i64 {
        self.attempt
    }

    /// False means the caller lost its lease and must abandon the result.
    pub fn renew(&self, db: &Connection, now: i64, lease_seconds: i64) -> rusqlite::Result<bool> {
        let until = lease_expiry(now, lease_seconds)?;
        let changed = db.execute(
            "UPDATE rust_jobs SET lease_until = MAX(lease_until, ?4)
             WHERE id = ?1 AND attempts = ?2 AND lease_until > ?3 AND finished_at IS NULL AND queue_name = ?5",
            params![self.id, self.attempt, now, until, self.queue],
        )?;
        Ok(changed == 1)
    }

    pub fn complete(&self, db: &Connection, now: i64) -> rusqlite::Result<bool> {
        self.finish(db, now, None)
    }

    pub fn fail(&self, db: &Connection, now: i64, reason: &str) -> rusqlite::Result<bool> {
        self.finish(db, now, Some(reason))
    }

    pub fn retry(
        &self,
        db: &Connection,
        now: i64,
        available_at: i64,
        reason: &str,
    ) -> rusqlite::Result<bool> {
        let changed = db.execute(
            "UPDATE rust_jobs SET lease_until = NULL, claimed_at = NULL, available_at = ?4, failure = ?5
             WHERE id = ?1 AND attempts = ?2 AND lease_until > ?3 AND finished_at IS NULL AND queue_name = ?6",
            params![self.id, self.attempt, now, available_at, reason, self.queue],
        )?;
        Ok(changed == 1)
    }

    pub(crate) fn defer(
        &self,
        db: &Connection,
        now: i64,
        available_at: i64,
    ) -> rusqlite::Result<bool> {
        Ok(db.execute(
            "UPDATE rust_jobs SET lease_until=NULL, claimed_at=NULL, available_at=?4
             WHERE id=?1 AND attempts=?2 AND lease_until>?3 AND finished_at IS NULL AND queue_name = ?5",
            params![self.id, self.attempt, now, available_at, self.queue],
        )? == 1)
    }

    fn finish(&self, db: &Connection, now: i64, failure: Option<&str>) -> rusqlite::Result<bool> {
        let changed = db.execute(
            "UPDATE rust_jobs SET lease_until = NULL, claimed_at = NULL, finished_at = ?3, failure = ?4
             WHERE id = ?1 AND attempts = ?2 AND lease_until > ?3 AND finished_at IS NULL AND queue_name = ?5",
            params![self.id, self.attempt, now, failure, self.queue],
        )?;
        Ok(changed == 1)
    }
}

fn lease_expiry(now: i64, seconds: i64) -> rusqlite::Result<i64> {
    now.checked_add(seconds)
        .filter(|&until| until > now)
        .ok_or_else(|| rusqlite::Error::InvalidParameterName("lease_seconds".to_owned()))
}

#[derive(Serialize)]
struct Heartbeat<'a> {
    host: &'a str,
    version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installation_id: Option<&'a str>,
    pid: u32,
    transports: &'a [&'a str],
    seen: i64,
    stopped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<BTreeMap<&'static str, bool>>,
}

pub(crate) const WORKER_TOOLS: [&str; 10] = [
    "git",
    "trivy",
    "kubectl",
    "kustomize",
    "helm",
    "ssh",
    "docker",
    "aws",
    "az",
    "gcloud",
];

pub(crate) fn active_inventory_workers(
    db: &crate::database::read::Connection<'_>,
    now: i64,
) -> crate::database::read::Result<Vec<Value>> {
    let worker_records = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'worker-presence:%'",
        &[],
        |row| row.get::<_, String>(0),
    )?;
    Ok(worker_records
        .into_iter()
        .filter_map(|raw| serde_json::from_str::<Value>(&raw).ok())
        .filter(|data| {
            data["stopped"] != true
                && data["seen"]
                    .as_i64()
                    .or_else(|| data["seen"].as_str()?.parse().ok())
                    .unwrap_or_default()
                    > now - dashboard::RECENT_SECONDS
        })
        .filter(|data| {
            data["transports"].as_array().is_some_and(|transports| {
                transports
                    .iter()
                    .any(|kind| matches!(kind.as_str(), Some("jobs" | "patches")))
            })
        })
        .collect())
}

pub(crate) fn docker_request_worker_update_needed(
    db: &crate::database::read::Connection<'_>,
    now: i64,
    installation: Option<&str>,
) -> crate::database::read::Result<bool> {
    let workers = active_inventory_workers(db, now)?;
    let mut older_worker = false;
    for worker in workers {
        if installation.is_some_and(|id| worker["installation_id"].as_str() != Some(id)) {
            continue;
        }
        let Some(transports) = worker["transports"].as_array() else {
            continue;
        };
        if transports.iter().any(|name| name == DOCKER_REQUEST_QUEUE) {
            return Ok(false);
        }
        older_worker |= transports.iter().any(|name| name == "jobs");
    }
    Ok(older_worker)
}

pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

pub(crate) fn while_heartbeating<T>(
    mut record: impl FnMut() + Send,
    work: impl FnOnce() -> T,
) -> T {
    thread::scope(|scope| {
        let (stop, heartbeat) = mpsc::channel::<()>();
        scope.spawn(move || {
            while heartbeat.recv_timeout(HEARTBEAT_INTERVAL) == Err(mpsc::RecvTimeoutError::Timeout)
            {
                record();
            }
        });
        let result = work();
        drop(stop);
        result
    })
}

pub(crate) fn heartbeat_data(
    host: &str,
    transports: &[&str],
    now: i64,
    stopped: bool,
    installation_id: Option<&str>,
) -> serde_json::Result<String> {
    let path = std::env::var_os("PATH").filter(|_| transports.contains(&"jobs"));
    let tools = path.map(|path| {
        let directories: Vec<_> = std::env::split_paths(&path).collect();
        WORKER_TOOLS
            .into_iter()
            .map(|tool| (tool, executable_on_path(tool, &directories)))
            .collect()
    });
    serde_json::to_string(&Heartbeat {
        host,
        version: env!("CARGO_PKG_VERSION"),
        revision: build_revision(),
        installation_id,
        pid: std::process::id(),
        transports,
        seen: now,
        stopped,
        tools,
    })
}

pub(crate) fn build_revision() -> Option<&'static str> {
    option_env!("PATCHROCKET_BUILD_REVISION").filter(|revision| {
        revision.len() == 40 && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

pub(crate) fn executable_on_path(tool: &str, directories: &[std::path::PathBuf]) -> bool {
    directories.iter().any(|directory| {
        std::fs::metadata(directory.join(tool)).is_ok_and(|metadata| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            metadata.is_file()
        })
    })
}
pub fn worker_id() -> Result<String, getrandom::Error> {
    let mut random = [0; 12];
    getrandom::fill(&mut random)?;
    let bytes: Vec<String> = random.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("worker-presence:{}", bytes.concat()))
}

pub(crate) fn installation_id(path: &std::path::Path) -> std::io::Result<String> {
    use std::{
        fs,
        io::{self, Write},
    };

    let id = match fs::read_to_string(path) {
        Ok(id) => id,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let id = crate::auth::random_hex::<16>().map_err(io::Error::other)?;
            let directory = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            fs::create_dir_all(directory)?;
            let mut file = tempfile::NamedTempFile::new_in(directory)?;
            writeln!(file, "{id}")?;
            file.as_file().sync_all()?;
            if let Err(error) = file.persist_noclobber(path)
                && error.error.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(error.error);
            }
            fs::read_to_string(path)?
        }
        Err(error) => return Err(error),
    };
    let id = id.trim();
    if !valid_installation(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The worker installation ID is invalid.",
        ));
    }
    Ok(id.to_owned())
}

pub(crate) fn valid_installation(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn installation_queue(id: &str) -> String {
    format!("worker-installation:{id}")
}

pub(crate) fn docker_request_queue(installation: Option<&str>) -> String {
    installation.map_or_else(
        || DOCKER_REQUEST_QUEUE.to_owned(),
        |id| format!("{DOCKER_REQUEST_QUEUE}:{id}"),
    )
}

pub(crate) fn worker_transports<'a>(
    directed: &'a str,
    docker_directed: &'a str,
    pool: Option<&'a str>,
) -> Vec<&'a str> {
    [
        Some(directed),
        Some(docker_directed),
        pool,
        Some("jobs"),
        Some(DOCKER_REQUEST_QUEUE),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub(crate) fn repository_queue(installation: Option<&str>) -> String {
    installation
        .map(installation_queue)
        .unwrap_or_else(|| "jobs".to_owned())
}

pub(crate) fn repository_placement_feedback(
    db: &crate::database::read::Connection<'_>,
    repository: &str,
    previous: &Value,
    selected: Option<&str>,
) -> crate::database::read::Result<Option<&'static str>> {
    if previous.as_str() == selected {
        return Ok(None);
    }
    if let Some(id) = selected
        && (!valid_installation(id) || !installations(db)?.iter().any(|entry| entry["id"] == id))
    {
        return Ok(Some("invalid-inventory-worker"));
    }
    let active = db.one(
        "SELECT id FROM rust_jobs WHERE finished_at IS NULL
         AND ?1 IN (json_extract(payload, '$.connection_id'), json_extract(payload, '$.argo_source_connection_id'),
                    json_extract(payload, '$.argo_chart_connection_id'), json_extract(payload, '$.argo_values_connection_id'),
                    json_extract(payload, '$.release_infra_connection_id'), json_extract(payload, '$.release_cluster_connection_id'), json_extract(payload, '$.publication_cluster_connection_id'))
         LIMIT 1",
        &[&repository],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(active.map(|_| "inventory-worker-busy"))
}
pub(crate) fn installations(
    db: &crate::database::read::Connection<'_>,
) -> crate::database::read::Result<Vec<Value>> {
    let rows = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'worker-presence:%'
         AND CAST(json_extract(data, '$.seen') AS BIGINT) >= ?1
         ORDER BY CAST(json_extract(data, '$.seen') AS BIGINT) DESC,id",
        &[&(crate::worker::now() - 86400)],
        |row| row.get::<_, String>(0),
    )?;
    let mut installations = BTreeMap::new();
    for raw in rows {
        let entry: Value = serde_json::from_str(&raw)?;
        let Some(id) = entry["installation_id"]
            .as_str()
            .filter(|id| valid_installation(id))
        else {
            continue;
        };
        installations
            .entry(id.to_owned())
            .or_insert_with(|| serde_json::json!({"id":id,"host":entry["host"]}));
    }
    Ok(installations.into_values().collect())
}
pub fn record_heartbeat(
    db: &Connection,
    worker: &str,
    host: &str,
    transports: &[&str],
    now: i64,
    stopped: bool,
) -> rusqlite::Result<()> {
    record_presence(db, worker, host, transports, (now, stopped), None)
}

pub(crate) fn record_presence(
    db: &Connection,
    worker: &str,
    host: &str,
    transports: &[&str],
    (now, stopped): (i64, bool),
    installation_id: Option<&str>,
) -> rusqlite::Result<()> {
    let data = heartbeat_data(host, transports, now, stopped, installation_id)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    db.execute(
        "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)
         ON CONFLICT (id) DO UPDATE SET data = excluded.data",
        params![worker, data],
    )?;
    db.execute(
        "DELETE FROM operator_settings WHERE id LIKE 'worker-presence:%'
         AND CAST(json_extract(data, '$.seen') AS INTEGER) < ?1",
        [now.saturating_sub(86400)],
    )?;
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct QueueStats {
    pub total: i64,
    pub ready: i64,
    pub delayed: i64,
    pub claimed: i64,
    pub redeliverable: i64,
    pub oldest_ready: Option<i64>,
    pub next_delayed: Option<i64>,
    pub oldest_claim: Option<i64>,
    pub oldest_redelivery: Option<i64>,
}

pub fn backlog(db: &Connection, now: i64) -> rusqlite::Result<BTreeMap<String, QueueStats>> {
    let mut statement = db.prepare(
        "WITH queue_times AS (
            SELECT CASE WHEN queue_name IN ('jobs', 'docker-requests') THEN 'patches'
                        WHEN queue_name LIKE 'docker-requests:%' THEN 'worker-installation:' || substr(queue_name, length('docker-requests:') + 1)
                        ELSE queue_name END AS queue_name, available_at, claimed_at, lease_until AS expires
              FROM rust_jobs WHERE finished_at IS NULL
        ), queue_states AS (
            SELECT *, CASE WHEN expires > ?1 THEN 'claimed'
                           WHEN available_at > ?1 THEN 'delayed'
                           WHEN expires IS NOT NULL THEN 'redeliverable'
                           ELSE 'ready' END AS state
              FROM queue_times
        )
        SELECT queue_name, COUNT(*), SUM(state = 'ready'), SUM(state = 'delayed'),
               SUM(state = 'claimed'), SUM(state = 'redeliverable'),
               MIN(CASE WHEN state = 'ready' THEN available_at END),
               MIN(CASE WHEN state = 'delayed' THEN available_at END),
               MIN(CASE WHEN state = 'claimed' THEN claimed_at END),
               MIN(CASE WHEN state = 'redeliverable' THEN MAX(available_at, expires) END)
          FROM queue_states GROUP BY queue_name",
    )?;
    statement
        .query_map([now], |row| {
            Ok((
                row.get(0)?,
                QueueStats {
                    total: row.get(1)?,
                    ready: row.get(2)?,
                    delayed: row.get(3)?,
                    claimed: row.get(4)?,
                    redeliverable: row.get(5)?,
                    oldest_ready: row.get(6)?,
                    next_delayed: row.get(7)?,
                    oldest_claim: row.get(8)?,
                    oldest_redelivery: row.get(9)?,
                },
            ))
        })?
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn expired_claim_cannot_overwrite_replacement() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let id = enqueue(&db, "jobs", "fixture", &json!({"id": "test"}), 5).unwrap();
        assert!(claim(&mut db, "jobs", 4, 10).unwrap().is_none());
        let first = claim(&mut db, "jobs", 5, 10).unwrap().unwrap();
        assert!(claim(&mut db, "jobs", 14, 10).unwrap().is_none());
        assert!(first.renew(&db, 14, 10).unwrap());
        assert!(!first.complete(&db, 24).unwrap());
        let replacement = claim(&mut db, "jobs", 24, 10).unwrap().unwrap();
        assert_eq!(replacement.id, id);
        assert_eq!(replacement.attempt(), 2);
        assert_eq!(replacement.payload, json!({"id": "test"}));
        assert!(!first.fail(&db, 25, "stale").unwrap());
        assert!(replacement.complete(&db, 25).unwrap());
        assert!(claim(&mut db, "jobs", 35, 10).unwrap().is_none());
    }

    #[test]
    fn sqlite_claims_and_retries_only_within_the_requested_queue() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let routed = enqueue(&db, "pool-one", "fixture", &Value::Null, 2).unwrap();
        let default = enqueue(&db, "jobs", "fixture", &Value::Null, 1).unwrap();
        assert!(claim(&mut db, "pool-two", 2, 10).unwrap().is_none());
        let first = claim_transports(&mut db, &["pool-one", "jobs"], 2, 10)
            .unwrap()
            .unwrap();
        assert_eq!(first.transport(), "pool-one");
        let fallback = claim_transports(&mut db, &["pool-one", "jobs"], 2, 10)
            .unwrap()
            .unwrap();
        assert_eq!(fallback.transport(), "jobs");
        assert_eq!(fallback.id, default);
        assert_eq!(first.id, routed);
        assert_eq!(first.attempt(), 1);
        let move_job = "UPDATE rust_jobs SET queue_name = ?1 WHERE id = ?2";
        db.execute(move_job, params!["pool-two", routed]).unwrap();
        assert!(!first.renew(&db, 3, 10).unwrap());
        assert!(!first.retry(&db, 3, 5, "test retry").unwrap());
        assert!(!first.defer(&db, 3, 5).unwrap());
        assert!(!first.complete(&db, 3).unwrap());
        db.execute(move_job, params!["pool-one", routed]).unwrap();
        assert_eq!(claim(&mut db, "jobs", 12, 10).unwrap().unwrap().id, default);
        let replacement = claim(&mut db, "pool-one", 12, 10).unwrap().unwrap();
        assert_eq!(replacement.id, routed);
        assert_eq!(replacement.attempt(), 2);
        assert!(!first.complete(&db, 13).unwrap());
        assert!(replacement.complete(&db, 13).unwrap());
    }

    #[test]
    #[ignore = "requires PATCHROCKET_TEST_POSTGRES_DSN_FILE"]
    fn postgres_claims_and_retries_only_within_the_requested_queue() {
        let path = std::env::var("PATCHROCKET_TEST_POSTGRES_DSN_FILE").unwrap();
        let dsn = std::fs::read_to_string(path).unwrap();
        let mut db = crate::database::postgresql::connect(dsn.trim()).unwrap();
        db.batch_execute(
            &SCHEMA
                .replace("CREATE TABLE", "CREATE TEMP TABLE")
                .replace(
                    "INTEGER PRIMARY KEY AUTOINCREMENT",
                    "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
                )
                .replace(" INTEGER", " BIGINT")
                .replace("json_valid(payload)", "CAST(payload AS json) IS NOT NULL"),
        )
        .unwrap();
        let mut tx = db.transaction().unwrap();
        let routed = enqueue_postgres(&mut tx, "pool-one", "verify-dependency", "{}", 2).unwrap();
        let default = enqueue_postgres(&mut tx, "jobs", "verify-dependency", "{}", 1).unwrap();
        tx.commit().unwrap();

        use crate::postgres_worker::{claim, claim_transports};
        assert!(claim(&mut db, "jobs", 2, Some(routed)).unwrap().is_none());
        assert!(claim(&mut db, "pool-two", 2, None).unwrap().is_none());
        let first = claim_transports(&mut db, &["pool-one", "jobs"], 2, None)
            .unwrap()
            .unwrap();
        assert_eq!(first.transport(), "pool-one");
        let fallback = claim_transports(&mut db, &["pool-one", "jobs"], 2, None)
            .unwrap()
            .unwrap();
        assert_eq!(fallback.transport(), "jobs");
        assert_eq!(fallback.id, default);
        assert_eq!(first.id, routed);
        let mut tx = db.transaction().unwrap();
        tx.execute(
            "UPDATE rust_jobs SET queue_name='pool-two' WHERE id=$1",
            &[&routed],
        )
        .unwrap();
        assert!(!first.renew(&mut tx, 3).unwrap());
        assert!(!first.defer(&mut tx, 3, 5).unwrap());
        assert!(!first.finish(&mut tx, 3, None).unwrap());
        tx.rollback().unwrap();
        assert!(
            claim(&mut db, "jobs", 100_000, Some(routed))
                .unwrap()
                .is_none()
        );
        let replacement = claim(&mut db, "pool-one", 100_000, None).unwrap().unwrap();
        assert_eq!(replacement.id, routed);
        let mut tx = db.transaction().unwrap();
        assert!(!first.finish(&mut tx, 100_001, None).unwrap());
        assert!(replacement.finish(&mut tx, 100_001, None).unwrap());
        tx.commit().unwrap();
    }

    #[test]
    fn reports_native_lease_expiration_and_ignores_retired_messages() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(
            "CREATE TABLE messenger_messages (queue_name TEXT, available_at TEXT, delivered_at TEXT);
             INSERT INTO messenger_messages VALUES ('patches', '1970-01-01 00:00:00', '1970-01-01 00:00:01');",
        )
        .unwrap();
        enqueue(&db, "patches", "fixture", &Value::Null, 1).unwrap();
        claim(&mut db, "patches", 1, 3600).unwrap().unwrap();

        let before = backlog(&db, 3601).unwrap();
        assert_eq!(before["patches"].total, 1);
        assert_eq!(before["patches"].claimed, 0);
        assert_eq!(before["patches"].redeliverable, 1);
        assert_eq!(before["patches"].oldest_redelivery, Some(3601));
        assert_eq!(before["patches"].oldest_claim, None);
        let after = backlog(&db, 3602).unwrap();
        assert_eq!(after["patches"].redeliverable, 1);
    }

    #[test]
    fn retries_are_delayed_and_terminal_failures_are_recorded() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let id = enqueue(&db, "jobs", "fixture", &Value::Null, 1).unwrap();
        assert!(claim(&mut db, "other", 10, 10).unwrap().is_none());
        let job = claim(&mut db, "jobs", 1, 10).unwrap().unwrap();
        assert!(job.retry(&db, 4, 6, "temporary").unwrap());
        assert!(claim(&mut db, "jobs", 5, 10).unwrap().is_none());
        let retry = claim(&mut db, "jobs", 6, 10).unwrap().unwrap();
        assert!(retry.fail(&db, 7, "terminal").unwrap());
        let failure = db
            .query_row("SELECT failure FROM rust_jobs WHERE id = ?1", [id], |row| {
                row.get::<_, String>(0)
            })
            .unwrap();
        assert_eq!(failure, "terminal");
    }
}
#[test]
fn concurrent_worker_starts_keep_one_installation_identity() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("worker-id");
    let starts = std::thread::scope(|scope| {
        let first = scope.spawn(|| installation_id(&path).unwrap());
        let second = scope.spawn(|| installation_id(&path).unwrap());
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(starts[0], starts[1]);
    assert_eq!(starts[0], installation_id(&path).unwrap());
    assert_ne!(
        starts[0],
        installation_id(&directory.path().join("another-worker")).unwrap()
    );
}
