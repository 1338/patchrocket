pub mod dashboard;
pub(crate) mod scheduler;

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde_json::Value;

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

pub fn claim(
    db: &mut Connection,
    queue: &str,
    now: i64,
    lease_seconds: i64,
) -> rusqlite::Result<Option<ClaimedJob>> {
    let lease_until = lease_expiry(now, lease_seconds)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let job = tx
        .query_row(
            "UPDATE rust_jobs
                SET lease_until = ?3, claimed_at = ?2, attempts = attempts + 1
              WHERE id = (
                  SELECT id FROM rust_jobs
                   WHERE queue_name = ?1 AND available_at <= ?2 AND finished_at IS NULL
                     AND (lease_until IS NULL OR lease_until <= ?2)
                   ORDER BY available_at, id LIMIT 1
              )
              RETURNING id, kind, payload, attempts",
            params![queue, now, lease_until],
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
                })
            },
        )
        .optional()?;
    tx.commit()?;
    Ok(job)
}

impl ClaimedJob {
    pub fn attempt(&self) -> i64 {
        self.attempt
    }

    /// False means the caller lost its lease and must abandon the result.
    pub fn renew(&self, db: &Connection, now: i64, lease_seconds: i64) -> rusqlite::Result<bool> {
        let until = lease_expiry(now, lease_seconds)?;
        let changed = db.execute(
            "UPDATE rust_jobs SET lease_until = MAX(lease_until, ?4)
             WHERE id = ?1 AND attempts = ?2 AND lease_until > ?3 AND finished_at IS NULL",
            params![self.id, self.attempt, now, until],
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
             WHERE id = ?1 AND attempts = ?2 AND lease_until > ?3 AND finished_at IS NULL",
            params![self.id, self.attempt, now, available_at, reason],
        )?;
        Ok(changed == 1)
    }

    fn finish(&self, db: &Connection, now: i64, failure: Option<&str>) -> rusqlite::Result<bool> {
        let changed = db.execute(
            "UPDATE rust_jobs SET lease_until = NULL, claimed_at = NULL, finished_at = ?3, failure = ?4
             WHERE id = ?1 AND attempts = ?2 AND lease_until > ?3 AND finished_at IS NULL",
            params![self.id, self.attempt, now, failure],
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
    transports: &'a [&'a str],
    seen: i64,
    stopped: bool,
}

pub fn worker_id() -> Result<String, getrandom::Error> {
    let mut random = [0; 12];
    getrandom::fill(&mut random)?;
    let bytes: Vec<String> = random.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("worker-presence:{}", bytes.concat()))
}

pub fn record_heartbeat(
    db: &Connection,
    worker: &str,
    host: &str,
    transports: &[&str],
    now: i64,
    stopped: bool,
) -> rusqlite::Result<()> {
    let data = serde_json::to_string(&Heartbeat {
        host,
        transports,
        seen: now,
        stopped,
    })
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
            SELECT CASE queue_name WHEN 'jobs' THEN 'patches' ELSE queue_name END AS queue_name, available_at, claimed_at, lease_until AS expires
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
