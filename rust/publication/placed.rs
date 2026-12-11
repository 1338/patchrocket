use super::*;
use crate::{database::read::Connection as Read, queue};

pub(crate) const KIND: &str = "publish-pull-request";
pub(crate) const CHECK_KIND: &str = "check-pull-request-merge";
const CHECK_CHANGED: &str = "The published pull request or its repository assignment changed. Refresh before checking again.";
const CHECK_FAILED: &str =
    "The provider check did not complete. Review the managed repository credential and try again.";
const CHANGED: &str = "The candidate or repository assignment changed after queuing. Review the current remediation and publish again.";
const LOST: &str =
    "The publication job lease expired. Review the provider pull request before retrying.";

#[derive(Debug)]
pub(crate) enum Outcome {
    Published(String),
    Queued(i64),
}

impl Outcome {
    pub(crate) fn response(self) -> Value {
        match self {
            Self::Published(url) => json!({"url":url}),
            Self::Queued(job) => json!({"status":"queued","job":job}),
        }
    }
}

pub(super) fn payload(
    db: &Read<'_>,
    id: &str,
    connection: &str,
    base: &str,
    actor: &str,
    candidate: &Candidate,
    destination: (&Destination, bool),
) -> Result<Option<Value>, Error> {
    let (dest, lock_cluster) = destination;
    let cluster = argo_cluster(candidate)?;
    let Some(worker) = worker(db, connection, cluster.as_deref(), lock_cluster)? else {
        return Ok(None);
    };
    let evidence = json!([
        candidate.raw,
        candidate.revision,
        candidate.fingerprint,
        dest.remote,
        dest.repository,
        dest.credential,
        dest.branch
    ]);
    Ok(Some(
        json!({"id":id,"connection_id":connection,"base":base,"actor":actor,"worker_installation":worker,
        "publication_cluster_connection_id":cluster,"revision":format!("{:x}", Sha256::digest(evidence.to_string()))}),
    ))
}

pub(super) fn argo_cluster(candidate: &Candidate) -> Result<Option<String>, Error> {
    let data: Value = serde_json::from_str(&candidate.raw)?;
    Ok(data["argo_render"]["chart_baseline"]["cluster_connection"]
        .as_str()
        .map(str::to_owned))
}

#[derive(Debug)]
pub(super) struct PlacementConflict;

impl std::fmt::Display for PlacementConflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("The publication repository and Argo cluster require different workers. Review their assignments in Settings.")
    }
}

impl std::error::Error for PlacementConflict {}

pub(super) fn worker(
    db: &Read<'_>,
    connection: &str,
    cluster: Option<&str>,
    lock: bool,
) -> Result<Option<String>, Error> {
    let repository_worker = scheduled::scheduled_worker(db, connection, lock)?;
    let cluster_worker = if let Some(cluster) = cluster {
        let query = format!(
            "SELECT json_extract(data, '$.inventory_worker') FROM inventory_connections
            WHERE id=?1 AND kind='cluster'{}",
            if lock { " FOR SHARE" } else { "" }
        );
        db.one(&query, &[&cluster], |row| row.get::<_, Option<String>>(0))?
            .flatten()
    } else {
        None
    };
    if repository_worker
        .as_ref()
        .zip(cluster_worker.as_ref())
        .is_some_and(|(repository, cluster)| repository != cluster)
    {
        return Err(PlacementConflict.into());
    }
    Ok(repository_worker.or(cluster_worker))
}

pub(super) fn check_payload(
    db: &Read<'_>,
    id: &str,
    connection: &str,
    actor: &str,
    published: &Value,
    dest: &Destination,
    lock: bool,
) -> Result<Option<Value>, Error> {
    let Some(worker) = scheduled::scheduled_worker(db, connection, lock)? else {
        return Ok(None);
    };
    let evidence = json!([published, dest.remote, dest.credential, dest.branch]);
    Ok(Some(
        json!({"id":id,"connection_id":connection,"actor":actor,"worker_installation":worker,
        "revision":format!("{:x}", Sha256::digest(evidence.to_string()))}),
    ))
}

pub(super) fn validate_check(
    expected: Option<&Value>,
    recorded: &Value,
    route: &str,
) -> Result<(), Error> {
    if expected != Some(recorded) || transport(recorded)? != route {
        return Err(CHECK_CHANGED.into());
    }
    Ok(())
}

pub(super) fn transport(payload: &Value) -> Result<String, Error> {
    Ok(queue::installation_queue(
        payload["worker_installation"].as_str().ok_or(CHANGED)?,
    ))
}

pub(super) fn validate(
    expected: Option<&Value>,
    recorded: &Value,
    route: &str,
) -> Result<(), Error> {
    if expected != Some(recorded) || transport(recorded)? != route {
        return Err(CHANGED.into());
    }
    Ok(())
}

pub(super) fn pending(
    db: &Read<'_>,
    kind: &str,
    payload: &Value,
    route: &str,
) -> Result<Option<i64>, Error> {
    let id = payload["id"].as_str().ok_or(CHANGED)?;
    let row = db.one(
        "SELECT id, queue_name, payload FROM rust_jobs WHERE kind=?1 AND finished_at IS NULL
           AND json_extract(payload, '$.id')=?2 ORDER BY id LIMIT 1",
        &[&kind, &id],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    )?;
    let Some((id, queue, raw)) = row else {
        return Ok(None);
    };
    let mut existing: Value = serde_json::from_str(&raw)?;
    existing["actor"] = payload["actor"].clone();
    if queue != route || existing != *payload {
        return Err(
            "A different request for this action is already queued for this remediation.".into(),
        );
    }
    Ok(Some(id))
}

pub(crate) fn view(db: &Read<'_>, id: &str, kind: &str) -> Result<Value, Error> {
    Ok(db.one(
        "SELECT id, CASE WHEN finished_at IS NOT NULL AND failure IS NOT NULL THEN 'failed'
                 WHEN finished_at IS NOT NULL THEN 'complete'
                 WHEN lease_until > ?3 THEN 'running' ELSE 'queued' END,
                 failure, json_extract(payload, '$.worker_installation')
         FROM rust_jobs WHERE kind=?1 AND json_extract(payload, '$.id')=?2 ORDER BY id DESC LIMIT 1",
        &[&kind, &id, &crate::worker::now()],
        |row| Ok(json!({"id":row.get::<_, i64>(0)?,"status":row.get::<_, String>(1)?,
            "failure":row.get::<_, Option<String>>(2)?,"worker":row.get::<_, Option<String>>(3)?})),
    )?.unwrap_or(Value::Null))
}

pub(super) fn fields(payload: &Value) -> Result<[&str; 4], Error> {
    Ok([
        payload["id"].as_str().ok_or(CHANGED)?,
        payload["connection_id"].as_str().ok_or(CHANGED)?,
        payload["base"].as_str().ok_or(CHANGED)?,
        payload["actor"].as_str().ok_or(CHANGED)?,
    ])
}

pub(super) fn failure(error: &Error) -> &'static str {
    match error.to_string().as_str() {
        CHANGED => CHANGED,
        LOST => LOST,
        _ => {
            "Publication did not complete. Review the provider pull request and repository Settings before retrying."
        }
    }
}

pub(crate) fn sqlite(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let [id, connection, base, actor] = fields(&job.payload)?;
    match publish_inner(db, id, connection, base, actor, Some(job)) {
        Ok(_) => Ok("complete"),
        Err(error) => Ok(crate::worker::fail_job(db, job, failure(&error))?),
    }
}

pub(crate) fn postgres(
    db: &mut ::postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let [id, connection, base, actor] = fields(&job.payload)?;
    match super::postgres::publish_inner(db, id, connection, base, actor, Some(job)) {
        Ok(_) => Ok("complete"),
        Err(error) => {
            let mut tx = db.transaction()?;
            let finished = job.finish(&mut tx, crate::worker::now(), Some(failure(&error)))?;
            tx.commit()?;
            Ok(if finished { "failed" } else { "lease_lost" })
        }
    }
}

fn check_fields(payload: &Value) -> Result<[&str; 3], Error> {
    Ok([
        payload["id"].as_str().ok_or(CHECK_CHANGED)?,
        payload["connection_id"].as_str().ok_or(CHECK_CHANGED)?,
        payload["actor"].as_str().ok_or(CHECK_CHANGED)?,
    ])
}

pub(super) fn check_result(
    result: Result<ProviderMerge, Error>,
    queued: bool,
) -> Result<ProviderMerge, Error> {
    match result {
        Err(error)
            if queued
                && matches!(
                    error.downcast_ref::<ProviderIssue>(),
                    Some(ProviderIssue::StillOpen)
                ) =>
        {
            Ok(ProviderMerge {
                commit: None,
                request_sent: false,
            })
        }
        result => result,
    }
}

fn check_failure(error: &Error) -> &'static str {
    match error.to_string().as_str() {
        CHECK_CHANGED => CHECK_CHANGED,
        "The managed repository credential is unavailable." => {
            "The managed repository credential is unavailable."
        }
        _ => CHECK_FAILED,
    }
}

pub(crate) fn check_sqlite(
    db: &mut Connection,
    job: &queue::ClaimedJob,
) -> Result<&'static str, Error> {
    let [id, connection, actor] = check_fields(&job.payload)?;
    match merge_inner(db, id, connection, true, actor, None, Some(job)) {
        Ok(()) => Ok("complete"),
        Err(error) => Ok(crate::worker::fail_job(db, job, check_failure(&error))?),
    }
}

pub(crate) fn check_postgres(
    db: &mut ::postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let [id, connection, actor] = check_fields(&job.payload)?;
    match super::postgres::merge_inner(db, id, connection, true, actor, None, Some(job)) {
        Ok(()) => Ok("complete"),
        Err(error) => {
            let mut tx = db.transaction()?;
            let finished =
                job.finish(&mut tx, crate::worker::now(), Some(check_failure(&error)))?;
            tx.commit()?;
            Ok(if finished { "failed" } else { "lease_lost" })
        }
    }
}

pub(super) fn require_lease(owned: bool) -> Result<(), Error> {
    if owned { Ok(()) } else { Err(LOST.into()) }
}
