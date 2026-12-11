use super::*;
use rusqlite::OptionalExtension;

pub(crate) const KIND: &str = "stage-zip-release";
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS rust_zip_uploads (
    job_id INTEGER PRIMARY KEY REFERENCES rust_jobs(id) ON DELETE CASCADE,
    content BLOB NOT NULL CHECK(length(content) BETWEEN 1 AND 134217728)
);";
const CAPACITY: i64 = 512 * 1024 * 1024;
const CHANGED: &str = "The host or transfer settings changed before ZIP staging finished. Review the host and upload the ZIP again.";
const UNAVAILABLE: &str = "The assigned worker could not stage the ZIP. Check worker tools, credentials, and target access before uploading again.";
pub(crate) const CANCELED: &str = "The queued ZIP upload was canceled before it started.";
pub(in crate::console_changes::inventory) const CANCEL_CONFLICT: &str = "This ZIP upload is no longer waiting for its first worker claim. Refresh ZIP staging before trying again.";

pub(super) struct Transfer<'a> {
    pub(super) connection: &'a str,
    pub(super) expected: &'a str,
    pub(super) via_ftps: bool,
    pub(super) audit: &'a str,
    pub(super) reclaimed: bool,
}

fn field<'a>(payload: &'a Value, key: &str) -> &'a str {
    payload[key].as_str().unwrap_or_default()
}

fn transfer_binding(host: &Value, ftps: bool) -> String {
    let binding = linux_hosts::archives::binding(host);
    if !ftps {
        return binding;
    }
    let details = json!([
        binding,
        host["archive_ftps_url"],
        host["archive_ftps_inbox"],
        host["archive_ftps_credential"]
    ]);
    format!("{:x}", Sha256::digest(details.to_string()))
}

fn placement(
    db: &ReadConnection<'_>,
    request: &Transfer<'_>,
    actor: &str,
    lock: &str,
) -> Result<(String, Value), Error> {
    let (_, host) = read_stage_host(db, request.connection, lock)?
        .ok_or("Choose a configured Linux host connection.")?;
    if let Some(reason) = missing_stage_setting(&host, request.via_ftps) {
        return Err(reason.into());
    }
    let worker = host["inventory_worker"]
        .as_str()
        .ok_or("The assigned Linux worker changed. Refresh and retry staging.")?;
    Ok((
        crate::queue::installation_queue(worker),
        json!({
            "connection_id":request.connection,"digest":request.expected,"ftps":request.via_ftps,
            "audit_id":request.audit,"requested_by":actor,"worker_installation":worker,
            "settings_binding":transfer_binding(&host, request.via_ftps)
        }),
    ))
}

fn pending(db: &ReadConnection<'_>, payload: &Value) -> Result<Option<i64>, Error> {
    let previous = db.one(
        "SELECT id,payload FROM rust_jobs WHERE kind=? AND finished_at IS NULL
         AND json_extract(payload, '$.connection_id')=? ORDER BY id LIMIT 1",
        &[&KIND, &field(payload, "connection_id")],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                serde_json::from_str::<Value>(&row.get::<_, String>(1)?)?,
            ))
        },
    )?;
    let Some((id, previous)) = previous else {
        return Ok(None);
    };
    if ["digest", "ftps", "worker_installation", "settings_binding"]
        .iter()
        .all(|key| payload[key] == previous[key])
    {
        return Ok(Some(id));
    }
    Err("A different ZIP upload is waiting for this host. Refresh its staging status before uploading again.".into())
}

fn reserve(db: &ReadConnection<'_>, bytes: usize) -> Result<(), Error> {
    let used = db
        .one(
            "SELECT CAST(COALESCE(SUM(length(content)),0) AS BIGINT) FROM rust_zip_uploads",
            &[],
            |row| row.get::<_, i64>(0),
        )?
        .unwrap_or_default();
    if used.saturating_add(bytes as i64) > CAPACITY {
        return Err("The ZIP upload queue is full. Wait for an assigned worker to finish an upload, then try again.".into());
    }
    Ok(())
}

pub(super) fn enqueue(
    store: &mut Store,
    connection: &str,
    bytes: &[u8],
    digest: &str,
    via_ftps: bool,
    actor: &str,
) -> Result<Value, Error> {
    let audit = crate::auth::random_hex::<16>()?;
    let request = Transfer {
        connection,
        expected: digest,
        via_ftps,
        audit: &audit,
        reclaimed: false,
    };
    let at = worker::now();
    let job = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let read = ReadConnection::Sqlite(&tx);
            let (route, payload) = placement(&read, &request, actor, "")?;
            let job = match pending(&read, &payload)? {
                Some(job) => job,
                None => {
                    reserve(&read, bytes.len())?;
                    let job = crate::queue::enqueue(&tx, &route, KIND, &payload, at)?;
                    tx.execute(
                        "INSERT INTO rust_zip_uploads(job_id,content) VALUES (?1,?2)",
                        rusqlite::params![job, bytes],
                    )?;
                    job
                }
            };
            tx.commit()?;
            job
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            tx.query_one("SELECT pg_advisory_xact_lock(473031056310437126)", &[])?;
            let read = ReadConnection::borrowed_generic(&mut tx);
            let (route, payload) = placement(&read, &request, actor, " FOR UPDATE")?;
            let job = match pending(&read, &payload)? {
                Some(job) => job,
                None => {
                    reserve(&read, bytes.len())?;
                    let job = crate::queue::enqueue_postgres(
                        &mut tx,
                        &route,
                        KIND,
                        &payload.to_string(),
                        at,
                    )?;
                    tx.execute(
                        "INSERT INTO rust_zip_uploads(job_id,content) VALUES ($1,$2)",
                        &[&job, &bytes],
                    )?;
                    job
                }
            };
            tx.commit()?;
            job
        }
    };
    Ok(json!({"outcome":"queued","job":job}))
}

fn request(payload: &Value, reclaimed: bool) -> Transfer<'_> {
    Transfer {
        connection: field(payload, "connection_id"),
        expected: field(payload, "digest"),
        via_ftps: payload["ftps"] == true,
        audit: field(payload, "audit_id"),
        reclaimed,
    }
}

fn current(host: &Value, payload: &Value, route: &str) -> bool {
    route != "jobs"
        && route == crate::queue::repository_queue(host["inventory_worker"].as_str())
        && host["inventory_worker"] == payload["worker_installation"]
        && transfer_binding(host, payload["ftps"] == true) == payload["settings_binding"]
}

fn failure(request: &Transfer<'_>, reason: &'static str) -> Value {
    json!({"connection":request.connection,"digest":request.expected,"outcome":"failed","reason":reason,
        "transport":if request.via_ftps { "ftps" } else { "ssh" }})
}

fn send(
    host: Option<(String, Value)>,
    bytes: Option<Vec<u8>>,
    payload: &Value,
    route: &str,
    reclaimed: bool,
    secret: impl FnMut(&str) -> Result<Value, crate::secrets::Error>,
) -> Value {
    let request = request(payload, reclaimed);
    let Some((name, host)) = host.filter(|(_, host)| current(host, payload, route)) else {
        return failure(&request, CHANGED);
    };
    let Some(bytes) =
        bytes.filter(|bytes| validate_upload(request.connection, bytes, request.expected).is_ok())
    else {
        return failure(&request, UNAVAILABLE);
    };
    if let Some(reason) = missing_stage_setting(&host, request.via_ftps) {
        return failure(&request, reason);
    }
    transfer(&request, &name, &host, &bytes, secret)
        .unwrap_or_else(|_| failure(&request, UNAVAILABLE))
}

fn confirm(
    event: &mut Value,
    host: Option<(String, Value)>,
    job: i64,
    payload: &Value,
    route: &str,
) {
    if !host.is_some_and(|(_, host)| current(&host, payload, route)) {
        *event = failure(&request(payload, false), CHANGED);
    }
    event["worker_installation"] = payload["worker_installation"].clone();
    event["queue_job"] = json!(job);
}

pub(crate) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    if !job.renew(db, worker::now(), worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let request = request(&job.payload, job.attempt() > 1);
    let host = read_stage_host(&ReadConnection::Sqlite(db), request.connection, "")?;
    let bytes = db
        .query_row(
            "SELECT content FROM rust_zip_uploads WHERE job_id=?1",
            [job.id],
            |row| row.get(0),
        )
        .optional()?;
    let mut event = send(
        host,
        bytes,
        &job.payload,
        job.transport(),
        request.reclaimed,
        |reference| crate::secrets::bundle(db, reference),
    );
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let host = read_stage_host(&ReadConnection::Sqlite(&tx), request.connection, "")?;
    confirm(&mut event, host, job.id, &job.payload, job.transport());
    let at = worker::now();
    let finished = if let Some(reason) = event["reason"].as_str() {
        job.fail(&tx, at, reason)?
    } else {
        job.complete(&tx, at)?
    };
    if !finished {
        return Ok("lease_lost");
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'ssh_archive_stage',?2,?3,?4)",
        rusqlite::params![request.audit, field(&job.payload,"requested_by"), at, event.to_string()],
    )?;
    tx.execute("DELETE FROM rust_zip_uploads WHERE job_id=?1", [job.id])?;
    tx.commit()?;
    Ok(if event["outcome"] == "staged" {
        "complete"
    } else {
        "failed"
    })
}

pub(crate) fn postgres(
    db: &mut postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let mut lease = db.transaction()?;
    if !job.renew(&mut lease, worker::now())? {
        return Ok("lease_lost");
    }
    lease.commit()?;
    let request = request(&job.payload, job.attempt() > 1);
    let host = read_stage_host(
        &ReadConnection::borrowed_postgres(db),
        request.connection,
        "",
    )?;
    let bytes = db
        .query_opt(
            "SELECT content FROM rust_zip_uploads WHERE job_id=$1",
            &[&job.id],
        )?
        .map(|row| row.get(0));
    let mut event = send(
        host,
        bytes,
        &job.payload,
        job.transport(),
        request.reclaimed,
        |reference| crate::secrets::bundle_postgres(db, reference),
    );
    let mut tx = db.transaction()?;
    let host = read_stage_host(
        &ReadConnection::borrowed_generic(&mut tx),
        request.connection,
        " FOR UPDATE",
    )?;
    confirm(&mut event, host, job.id, &job.payload, job.transport());
    let at = worker::now();
    if !job.finish(&mut tx, at, event["reason"].as_str())? {
        return Ok("lease_lost");
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'ssh_archive_stage',$2,$3,$4)",
        &[&request.audit, &field(&job.payload,"requested_by"), &at, &event.to_string()],
    )?;
    tx.execute("DELETE FROM rust_zip_uploads WHERE job_id=$1", &[&job.id])?;
    tx.commit()?;
    Ok(if event["outcome"] == "staged" {
        "complete"
    } else {
        "failed"
    })
}

pub(crate) fn status(db: &ReadConnection<'_>, connection: &str) -> Result<Option<Value>, Error> {
    let now = worker::now();
    db.one(
        "SELECT j.id,j.finished_at,a.id,a.data,j.attempts,j.lease_until,
                json_extract(j.payload, '$.worker_installation') FROM rust_jobs j
         LEFT JOIN operational_audit a ON a.id=json_extract(j.payload, '$.audit_id') AND a.kind='ssh_archive_stage'
         WHERE j.kind=? AND json_extract(j.payload, '$.connection_id')=? ORDER BY j.id DESC LIMIT 1",
        &[&KIND, &connection],
        |row| {
            let finished: Option<i64> = row.get(1)?;
            let audit: Option<String> = row.get(2)?;
            let event: Option<String> = row.get(3)?;
            let event: Value = event.as_deref().map(serde_json::from_str).transpose()?.unwrap_or(Value::Null);
            let canceled = event["outcome"] == "canceled";
            let attempts: i64 = row.get(4)?;
            let lease: Option<i64> = row.get(5)?;
            let pending_state = if finished.is_some() {
                None
            } else if lease.is_some_and(|until| until > now) {
                Some("claimed")
            } else if attempts > 0 {
                Some("interrupted")
            } else {
                Some("queued")
            };
            Ok(json!({"job":row.get::<_, i64>(0)?,"pending":finished.is_none(),
                "pending_state":pending_state,"worker_installation":row.get::<_, Option<String>>(6)?,
                "can_cancel":finished.is_none() && attempts == 0 && lease.is_none(),
                "canceled":canceled,"error":if canceled { Value::Null } else { event["reason"].clone() },"audit_id":audit}))
        },
    )
}

pub(in crate::console_changes::inventory) fn cancel(
    store: &mut Store,
    connection: &str,
    job: i64,
    actor: &str,
) -> Result<Value, Error> {
    let at = worker::now();
    let receipt = |payload: String| -> Result<(String, String), Error> {
        let payload: Value = serde_json::from_str(&payload)?;
        let request = request(&payload, false);
        let mut event = failure(&request, CANCELED);
        event["outcome"] = json!("canceled");
        event["queue_job"] = json!(job);
        event["worker_installation"] = payload["worker_installation"].clone();
        Ok((request.audit.to_owned(), event.to_string()))
    };
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let payload = tx
                .query_row(
                    "UPDATE rust_jobs SET finished_at=?1,failure=?2
                 WHERE id=?3 AND kind=?4 AND json_extract(payload,'$.connection_id')=?5
                 AND attempts=0 AND lease_until IS NULL AND finished_at IS NULL RETURNING payload",
                    rusqlite::params![at, CANCELED, job, KIND, connection],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .ok_or(CANCEL_CONFLICT)?;
            let (audit, event) = receipt(payload)?;
            tx.execute("DELETE FROM rust_zip_uploads WHERE job_id=?1", [job])?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'ssh_archive_stage',?2,?3,?4)",
                rusqlite::params![audit, actor, at, event],
            )?;
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let payload = tx
                .query_opt(
                    "UPDATE rust_jobs SET finished_at=$1,failure=$2
                 WHERE id=$3 AND kind=$4 AND payload::jsonb->>'connection_id'=$5
                 AND attempts=0 AND lease_until IS NULL AND finished_at IS NULL RETURNING payload",
                    &[&at, &CANCELED, &job, &KIND, &connection],
                )?
                .ok_or(CANCEL_CONFLICT)?
                .try_get::<_, String>(0)?;
            let (audit, event) = receipt(payload)?;
            tx.execute("DELETE FROM rust_zip_uploads WHERE job_id=$1", &[&job])?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'ssh_archive_stage',$2,$3,$4)",
                &[&audit, &actor, &at, &event],
            )?;
            tx.commit()?;
        }
    }
    Ok(json!({"outcome":"canceled","job":job}))
}

pub(crate) fn remove_host_uploads_sqlite(
    tx: &rusqlite::Transaction<'_>,
    connection: &str,
) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM rust_zip_uploads WHERE job_id IN (
         SELECT id FROM rust_jobs WHERE kind=?1 AND json_extract(payload,'$.connection_id')=?2)",
        rusqlite::params![KIND, connection],
    )?;
    Ok(())
}

pub(crate) fn remove_host_uploads_postgres(
    tx: &mut postgres::Transaction<'_>,
    connection: &str,
) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM rust_zip_uploads WHERE job_id IN (
         SELECT id FROM rust_jobs WHERE kind=$1 AND payload::jsonb->>'connection_id'=$2)",
        &[&KIND, &connection],
    )?;
    Ok(())
}

#[test]
fn assigned_upload_survives_queueing_and_drops_bytes_when_settings_change() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../../../schema.sql"))
        .unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    db.execute_batch(SCHEMA).unwrap();
    let connection = "a".repeat(32);
    let worker_id = "b".repeat(32);
    let host = json!({
        "inventory_worker":worker_id, "target":"fixture@archive.example.test",
        "credential":"fixture:ssh", "release_archive_path":"/srv/archive/current.zip"
    });
    db.execute(
        "INSERT INTO inventory_connections (id,kind,name,data) VALUES (?1,'vm','ZIP fixture',?2)",
        rusqlite::params![connection, host.to_string()],
    )
    .unwrap();
    let archive = b"PK\x03\x04fixture";
    let digest = format!("{:x}", Sha256::digest(archive));
    let mut store = Store::Sqlite(db);
    let added = enqueue(&mut store, &connection, archive, &digest, false, "operator").unwrap();
    assert_eq!(
        enqueue(&mut store, &connection, archive, &digest, false, "operator").unwrap(),
        added
    );
    let original = added["job"].as_i64().unwrap();
    let Store::Sqlite(db) = &store else {
        unreachable!()
    };
    assert_eq!(
        crate::queue::repository_placement_feedback(
            &ReadConnection::Sqlite(db),
            &connection,
            &host["inventory_worker"],
            None,
        )
        .unwrap(),
        Some("inventory-worker-busy")
    );
    assert!(cancel(&mut store, &"c".repeat(32), original, "admin").is_err());
    assert_eq!(
        cancel(&mut store, &connection, original, "admin").unwrap()["outcome"],
        "canceled"
    );
    let Store::Sqlite(db) = &store else {
        unreachable!()
    };
    assert_eq!(
        db.query_row("SELECT count(*) FROM rust_zip_uploads", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        status(&ReadConnection::Sqlite(db), &connection)
            .unwrap()
            .unwrap()["canceled"],
        true
    );
    assert_eq!(
        crate::queue::repository_placement_feedback(
            &ReadConnection::Sqlite(db),
            &connection,
            &host["inventory_worker"],
            None,
        )
        .unwrap(),
        None
    );
    let replacement =
        enqueue(&mut store, &connection, archive, &digest, false, "operator").unwrap();
    assert_ne!(replacement["job"], original);
    assert!(cancel(&mut store, &connection, original, "admin").is_err());
    let Store::Sqlite(mut db) = store else {
        unreachable!()
    };
    let stored: Vec<u8> = db
        .query_row("SELECT content FROM rust_zip_uploads", [], |row| row.get(0))
        .unwrap();
    assert_eq!(stored, archive);
    assert!(
        crate::queue::claim(&mut db, "jobs", worker::now(), 60)
            .unwrap()
            .is_none()
    );
    db.execute(
        "UPDATE inventory_connections SET data=json_set(data,'$.release_archive_path','/srv/archive/other.zip') WHERE id=?1",
        [&connection],
    ).unwrap();
    let job = crate::queue::claim(
        &mut db,
        &crate::queue::installation_queue(&worker_id),
        worker::now(),
        60,
    )
    .unwrap()
    .unwrap();
    let staging = status(&ReadConnection::Sqlite(&db), &connection)
        .unwrap()
        .unwrap();
    assert_eq!(staging["pending_state"], "claimed");
    assert_eq!(staging["worker_installation"], worker_id);
    let mut store = Store::Sqlite(db);
    assert!(cancel(&mut store, &connection, job.id, "admin").is_err());
    let Store::Sqlite(db) = store else {
        unreachable!()
    };
    db.execute(
        "UPDATE rust_jobs SET lease_until=?1 WHERE id=?2",
        rusqlite::params![worker::now() - 1, job.id],
    )
    .unwrap();
    let staging = status(&ReadConnection::Sqlite(&db), &connection)
        .unwrap()
        .unwrap();
    assert_eq!(staging["pending_state"], "interrupted");
    assert_eq!(staging["can_cancel"], false);
    let mut store = Store::Sqlite(db);
    assert!(cancel(&mut store, &connection, job.id, "admin").is_err());
    let Store::Sqlite(mut db) = store else {
        unreachable!()
    };
    let job = crate::queue::claim(
        &mut db,
        &crate::queue::installation_queue(&worker_id),
        worker::now(),
        60,
    )
    .unwrap()
    .unwrap();
    assert_eq!(sqlite(&mut db, &job).unwrap(), "failed");
    let remaining: i64 = db
        .query_row("SELECT COUNT(*) FROM rust_zip_uploads", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(remaining, 0);
    let result = status(&ReadConnection::Sqlite(&db), &connection)
        .unwrap()
        .unwrap();
    assert_eq!(result["error"], CHANGED);
}
