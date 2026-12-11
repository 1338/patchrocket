use super::*;
use crate::{
    auth::docker_access::{self, Request},
    database::read::Connection as Read,
    queue,
};

pub(crate) const KIND: &str = "verify-docker-runtime";
const CHANGED: &str = "The staged image, Docker target, or worker assignment changed. Review the current target before retrying.";
const UNMATCHED: &str =
    "The container has not reached the expected running image. The observation was recorded.";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct Target {
    pub(crate) connection: String,
    pub(crate) context: String,
    pub(crate) daemon: String,
    pub(crate) worker: Option<String>,
}

impl Target {
    pub(crate) fn transport(&self) -> String {
        queue::repository_queue(self.worker.as_deref())
    }

    pub(super) fn request_transport(&self) -> String {
        queue::docker_request_queue(self.worker.as_deref())
    }

    pub(super) fn confirmed_socket(&self) -> Result<String, &'static str> {
        let socket = docker_host_in(Some(&self.context))?;
        self.confirm_daemon(&socket)?;
        Ok(socket)
    }

    pub(super) fn confirm_daemon(&self, socket: &str) -> Result<(), &'static str> {
        if docker_daemon_id(["--host", socket])? != self.daemon {
            return Err("The worker’s Docker daemon differs from the saved rollout target.");
        }
        Ok(())
    }
}

pub(crate) fn targets(
    db: &Read<'_>,
    id: Option<&str>,
    lock: bool,
) -> Result<Vec<(Target, String)>, Error> {
    let sql = format!(
        "SELECT c.id,c.name,json_extract(a.data, '$.context'),json_extract(a.data, '$.daemon_id'),
                json_extract(c.data, '$.inventory_worker')
         FROM inventory_connections c JOIN assets a ON a.id=json_extract(c.data, '$.last_discovery.asset_id')
         WHERE c.kind='docker' AND a.kind='docker'
           AND json_extract(a.data, '$.context') IS NOT NULL AND json_extract(a.data, '$.daemon_id') IS NOT NULL
           AND (CAST(?1 AS TEXT) IS NULL OR c.id=?1)
         ORDER BY lower(c.name),c.id{}",
        if lock { " FOR SHARE OF c" } else { "" },
    );
    let mut result = db.query(&sql, &[&id], |row| {
        Ok((
            Target {
                connection: row.get(0)?,
                context: row.get(2)?,
                daemon: row.get(3)?,
                worker: row.get(4)?,
            },
            row.get(1)?,
        ))
    })?;
    result.retain(|(target, _)| {
        crate::docker_inventory::valid_context(&target.context)
            && valid_docker_daemon_id(&target.daemon)
            && target
                .worker
                .as_deref()
                .is_none_or(queue::valid_installation)
    });
    Ok(result)
}

pub(crate) fn target(db: &Read<'_>, id: &str, lock: bool) -> Result<Option<Target>, Error> {
    Ok(targets(db, Some(id), lock)?
        .into_iter()
        .next()
        .map(|(target, _)| target))
}

fn fingerprint(stage: &Stage) -> String {
    format!(
        "{:x}",
        Sha256::digest(json!([stage.raw, stage.approval_event, stage.scan_event]).to_string())
    )
}

pub(crate) fn active(db: &Read<'_>, id: &str, kind: &str) -> Result<Option<(i64, Value)>, Error> {
    db.one(
        "SELECT id,payload FROM rust_jobs WHERE kind=? AND finished_at IS NULL
         AND json_extract(payload, '$.change_id')=? ORDER BY id LIMIT 1",
        &[&kind, &id],
        |row| {
            Ok((
                row.get(0)?,
                serde_json::from_str(&row.get::<_, String>(1)?)?,
            ))
        },
    )
}

pub(super) fn busy(db: &Read<'_>, id: &str) -> Result<bool, Error> {
    busy_kind(db, id, KIND)
}

pub(super) fn busy_kind(db: &Read<'_>, id: &str, kind: &str) -> Result<bool, Error> {
    Ok(active(db, id, kind)?.is_some())
}

struct Plan {
    payload: Value,
    transport: String,
    existing: Option<i64>,
}

fn plan(
    db: &Read<'_>,
    stage: &Stage,
    id: &str,
    connection: &str,
    container: &str,
    requester: &Request,
    lock: bool,
) -> Result<Result<Plan, &'static str>, Error> {
    if !container_name(container) {
        return Ok(Err("Supply a Docker container name or ID."));
    }
    let Some(target) = target(db, connection, lock)? else {
        return Ok(Err(
            "Choose a saved Docker host with a recorded daemon ID. Run discovery first.",
        ));
    };
    let transport = target.request_transport();
    let mut payload = json!({"change_id":id,"connection_id":connection,"container":container,
        "target":target,"stage":fingerprint(stage)});
    requester.record(&mut payload);
    if !docker_access::request_allowed(db, &payload, lock)? {
        return Ok(Err(docker_access::REQUEST_REVOKED));
    }
    let existing = match active(db, id, KIND)? {
        Some((job, previous))
            if [
                "target",
                "stage",
                "container",
                "requested_by",
                "request_authority",
            ]
            .iter()
            .all(|key| payload[key] == previous[key]) =>
        {
            Some(job)
        }
        Some(_) => {
            return Ok(Err(
                "A Docker runtime verification is already queued for this remediation.",
            ));
        }
        None => None,
    };
    Ok(Ok(Plan {
        payload,
        transport,
        existing,
    }))
}

fn reason(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Held { reason } | Outcome::InspectionFailed { reason } => reason,
        Outcome::Unmatched => UNMATCHED,
        Outcome::Missing => "Remediation not found.",
        _ => CHANGED,
    }
}

pub(crate) fn enqueue_sqlite(
    db: &mut Connection,
    id: &str,
    connection: &str,
    container: &str,
    requester: &Request,
) -> Result<Result<i64, &'static str>, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let stage = match load_stage(&tx, id)? {
        Ok(stage) => stage,
        Err(outcome) => return Ok(Err(reason(&outcome))),
    };
    let Plan {
        payload,
        transport,
        existing,
    } = match plan(
        &Read::Sqlite(&tx),
        &stage,
        id,
        connection,
        container,
        requester,
        false,
    )? {
        Ok(plan) => plan,
        Err(reason) => return Ok(Err(reason)),
    };
    let job = match existing {
        Some(job) => job,
        None => queue::enqueue(&tx, &transport, KIND, &payload, crate::worker::now())?,
    };
    tx.commit()?;
    Ok(Ok(job))
}

pub(crate) fn enqueue_postgres(
    db: &mut ::postgres::Client,
    id: &str,
    connection: &str,
    container: &str,
    requester: &Request,
) -> Result<Result<i64, &'static str>, Error> {
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    let stage = match postgres::load_stage_at(&mut tx, id, "monitoring")? {
        Ok(stage) => stage,
        Err(outcome) => return Ok(Err(reason(&outcome))),
    };
    let Plan {
        payload,
        transport,
        existing,
    } = match plan(
        &Read::borrowed_generic(&mut tx),
        &stage,
        id,
        connection,
        container,
        requester,
        true,
    )? {
        Ok(plan) => plan,
        Err(reason) => return Ok(Err(reason)),
    };
    let job = match existing {
        Some(job) => job,
        None => queue::enqueue_postgres(
            &mut tx,
            &transport,
            KIND,
            &payload.to_string(),
            crate::worker::now(),
        )?,
    };
    tx.commit()?;
    Ok(Ok(job))
}

pub(crate) const CANCELED: &str = "The queued Docker request was canceled by an administrator.";
pub(crate) const CANCEL_CHECK: &str = "Cancel queued Docker request";
const CANCEL_REQUEST: &str = "UPDATE rust_jobs SET finished_at=?1,failure=?2
    WHERE id=?3 AND json_extract(payload, '$.change_id')=?4
      AND kind IN (?5,?6) AND (queue_name=?7 OR queue_name LIKE ?8)
      AND finished_at IS NULL AND attempts=0 AND lease_until IS NULL RETURNING id";

fn cancel_request(db: &Read<'_>, change: &str, job: i64) -> Result<bool, Error> {
    let queue_pattern = format!("{}:%", queue::DOCKER_REQUEST_QUEUE);
    Ok(db
        .one(
            CANCEL_REQUEST,
            &[
                &crate::worker::now(),
                &CANCELED,
                &job,
                &change,
                &KIND,
                &super::placed_staging::KIND,
                &queue::DOCKER_REQUEST_QUEUE,
                &queue_pattern,
            ],
            |row| row.get::<_, i64>(0),
        )?
        .is_some())
}

fn cancellation_event(job: i64, actor: &str) -> Value {
    json!({"label":CANCEL_CHECK,"passed":true,"log":format!("Canceled queued job {job}."),
        "actor":actor,"job":job})
}

pub(crate) fn cancel_sqlite(
    db: &mut Connection,
    change: &str,
    job: i64,
    actor: &str,
) -> Result<bool, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !cancel_request(&Read::Sqlite(&tx), change, job)? {
        return Ok(false);
    }
    crate::preparation::event(&tx, change, "check", cancellation_event(job, actor))?;
    tx.commit()?;
    Ok(true)
}

pub(crate) fn cancel_postgres(
    db: &mut ::postgres::Client,
    change: &str,
    job: i64,
    actor: &str,
) -> Result<bool, Error> {
    let mut tx = db.transaction()?;
    if !cancel_request(&Read::borrowed_generic(&mut tx), change, job)? {
        return Ok(false);
    }
    crate::preparation::postgres::event(&mut tx, change, "check", cancellation_event(job, actor))?;
    tx.commit()?;
    Ok(true)
}

pub(crate) fn cancellation_audit_url(status: &Value) -> Option<String> {
    let job = status["job"].as_i64()?;
    (status["canceled"] == true).then(|| format!("/settings/audit?kind=rollout&target={job}"))
}

pub(crate) fn dashboard(db: &Read<'_>, id: &str, kind: &str) -> Result<Value, Error> {
    let mut targets = targets(db, None, false)?;
    if kind == super::placed_rollback::KIND {
        let rollout = super::placed_rollback::rollout_target(db, id)?;
        targets.retain(|(target, _)| {
            rollout.as_ref().is_some_and(|rollout| {
                target.context == rollout.context
                    && Some(&target.daemon) == rollout.daemon_id.as_ref()
            })
        });
    }
    let source = if kind == KIND && !targets.is_empty() {
        db.one(
            "SELECT json_extract(data, '$.staged_docker_source') FROM changes WHERE id=?",
            &[&id],
            |row| {
                let raw: Option<String> = row.get(0)?;
                Ok(raw
                    .as_deref()
                    .map(serde_json::from_str::<Value>)
                    .transpose()?)
            },
        )?
        .flatten()
    } else {
        None
    };
    let default_target = source
        .as_ref()
        .and_then(|source| {
            targets.iter().find(|(target, _)| {
                source["connection"] == target.connection
                    && source["context"] == target.context
                    && source["daemon"] == target.daemon
            })
        })
        .map(|(target, _)| target.connection.as_str())
        .or_else(|| {
            if kind == super::placed_rollback::KIND
                && let [(target, _)] = targets.as_slice()
                && target.worker.is_some()
            {
                return Some(target.connection.as_str());
            }
            None
        });
    let options = targets
        .iter()
        .map(|(target, name)| {
            json!({
                "id":target.connection,"name":name,"context":target.context
            })
        })
        .collect::<Vec<_>>();
    let now = crate::worker::now();
    let mut status = db.one(
        "SELECT id,payload,finished_at,failure,queue_name,lease_until,attempts FROM rust_jobs WHERE kind=?
         AND json_extract(payload, '$.change_id')=? ORDER BY id DESC LIMIT 1",
        &[&kind, &id],
        |row| {
            let at: Option<i64> = row.get(2)?;
            let failure: Option<String> = row.get(3)?;
            let transport: String = row.get(4)?;
            let lease: Option<i64> = row.get(5)?;
            let attempts: i64 = row.get(6)?;
            let payload: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
            let worker = payload["target"]["worker"].as_str().filter(|id| queue::valid_installation(id));
            let protected = transport == queue::docker_request_queue(worker);
            Ok((json!({"job":row.get::<_, i64>(0)?,"pending":at.is_none(),"error":failure,
                "worker":worker,"connection":payload["connection_id"],"container":payload["container"],"reference":payload["reference"],
                "cancelable":protected && at.is_none() && attempts==0 && lease.is_none(),
                "canceled":failure.as_deref()==Some(CANCELED)}),
                protected && at.is_none() && lease.is_none_or(|until| until <= now)))
        },
    )?;
    if let Some((status, true)) = &mut status {
        status["worker_update_needed"] = json!(queue::docker_request_worker_update_needed(
            db,
            now,
            status["worker"].as_str(),
        )?);
    }
    let status = status.map(|(status, _)| status);
    Ok(json!({"targets":options,"status":status,"default_target":default_target}))
}

pub(super) struct Evidence<'a> {
    pub(super) target: &'a Target,
    pub(super) actor: &'a str,
    pub(super) job: i64,
}

pub(super) fn decorate_evidence(event: &mut Value, proof: &Evidence<'_>) {
    event["docker_connection"] = json!(proof.target.connection);
    event["docker_context"] = json!(proof.target.context);
    event["expected_docker_daemon_id"] = json!(proof.target.daemon);
    if event["observed_image"].is_string()
        || event["label"] == "Rebuilt image scan" && event["passed"] == true
    {
        event["docker_daemon_id"] = json!(proof.target.daemon);
    }
    event["worker_installation"] = json!(proof.target.worker);
    event["queue_job"] = json!(proof.job);
    event["actor"] = json!(proof.actor);
}

pub(super) fn authorization_hold(payload: &Value, job: i64, target: &Target) -> Value {
    let mut event = json!({
        "label": docker_access::REQUEST_CHECK,
        "passed": false,
        "log": docker_access::REQUEST_REVOKED,
    });
    decorate_evidence(
        &mut event,
        &Evidence {
            target,
            actor: payload["requested_by"].as_str().unwrap_or_default(),
            job,
        },
    );
    event
}

fn inspect_target(target: &Target, container: &str) -> Result<Runtime, &'static str> {
    let socket = target.confirmed_socket()?;
    let observed = inspect_at(&socket, container, false)?;
    target.confirm_daemon(&socket)?;
    Ok(observed)
}

pub(crate) fn current_target(
    db: &Read<'_>,
    payload: &Value,
    transport: &str,
    lock: bool,
) -> Result<Option<Target>, Error> {
    let connection = payload["connection_id"].as_str().unwrap_or_default();
    let Some(current) = target(db, connection, lock)? else {
        return Ok(None);
    };
    let saved = serde_json::from_value::<Target>(payload["target"].clone()).ok();
    let assigned = current.transport() == transport
        || (payload.get("request_authority").is_some() && current.request_transport() == transport);
    Ok((saved.as_ref() == Some(&current) && assigned).then_some(current))
}

fn runtime_input(stage: Result<Stage, Outcome>, payload: &Value) -> Option<(Stage, &str, &str)> {
    let stage = stage
        .ok()
        .filter(|stage| fingerprint(stage) == payload["stage"])?;
    let container = payload["container"]
        .as_str()
        .filter(|container| container_name(container))?;
    let actor = payload["requested_by"]
        .as_str()
        .filter(|actor| !actor.is_empty())?;
    Some((stage, container, actor))
}

pub(crate) fn sqlite(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let id = job.payload["change_id"].as_str().unwrap_or_default();
    let expected = current_target(&Read::Sqlite(db), &job.payload, job.transport(), false)?;
    let input = runtime_input(load_stage(db, id)?, &job.payload);
    let at = crate::worker::now();
    if !job.renew(db, at, crate::worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let authorized = docker_access::request_allowed(&Read::Sqlite(db), &job.payload, false)?;
    let observation = expected
        .as_ref()
        .filter(|_| authorized)
        .zip(input.as_ref())
        .map(|(target, (_, container, _))| inspect_target(target, container));
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = current_target(&Read::Sqlite(&tx), &job.payload, job.transport(), false)?;
    let outcome = if !authorized
        || !docker_access::request_allowed(&Read::Sqlite(&tx), &job.payload, false)?
    {
        if let Some(target) = current.as_ref() {
            crate::preparation::event(
                &tx,
                id,
                "check",
                authorization_hold(&job.payload, job.id, target),
            )?;
        }
        Outcome::Held {
            reason: docker_access::REQUEST_REVOKED,
        }
    } else {
        match (current.as_ref(), input, observation) {
            (Some(target), Some((stage, _, actor)), Some(observation))
                if load_stage(&tx, id)?.as_ref().ok() == Some(&stage) =>
            {
                let proof = Evidence {
                    target,
                    actor,
                    job: job.id,
                };
                record_observation_in(&tx, id, &stage, observation, Some(&proof))?
            }
            _ => Outcome::Held { reason: CHANGED },
        }
    };
    let at = crate::worker::now();
    let finished = if outcome == Outcome::Verified {
        job.complete(&tx, at)?
    } else {
        job.fail(&tx, at, reason(&outcome))?
    };
    if !finished {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(if outcome == Outcome::Verified {
        "complete"
    } else {
        "failed"
    })
}

pub(crate) fn postgres(
    db: &mut ::postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let id = job.payload["change_id"].as_str().unwrap_or_default();
    let expected = current_target(
        &Read::borrowed_postgres(db),
        &job.payload,
        job.transport(),
        false,
    )?;
    let input = runtime_input(postgres::load_stage_at(db, id, "monitoring")?, &job.payload);
    let mut lease = db.transaction()?;
    if !job.renew(&mut lease, crate::worker::now())? {
        return Ok("lease_lost");
    }
    lease.commit()?;
    let authorized =
        docker_access::request_allowed(&Read::borrowed_postgres(db), &job.payload, false)?;
    let observation = expected
        .as_ref()
        .filter(|_| authorized)
        .zip(input.as_ref())
        .map(|(target, (_, container, _))| inspect_target(target, container));
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    let current = current_target(
        &Read::borrowed_generic(&mut tx),
        &job.payload,
        job.transport(),
        true,
    )?;
    let outcome = if !authorized
        || !docker_access::request_allowed(&Read::borrowed_generic(&mut tx), &job.payload, true)?
    {
        if let Some(target) = current.as_ref() {
            crate::preparation::postgres::event(
                &mut tx,
                id,
                "check",
                authorization_hold(&job.payload, job.id, target),
            )?;
        }
        Outcome::Held {
            reason: docker_access::REQUEST_REVOKED,
        }
    } else {
        match (current.as_ref(), input, observation) {
            (Some(target), Some((stage, _, actor)), Some(observation))
                if postgres::load_stage_at(&mut tx, id, "monitoring")?
                    .as_ref()
                    .ok()
                    == Some(&stage) =>
            {
                let proof = Evidence {
                    target,
                    actor,
                    job: job.id,
                };
                postgres::record_observation_in(&mut tx, id, &stage, observation, Some(&proof))?
            }
            _ => Outcome::Held { reason: CHANGED },
        }
    };
    if !job.finish(
        &mut tx,
        crate::worker::now(),
        (outcome != Outcome::Verified).then(|| reason(&outcome)),
    )? {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(if outcome == Outcome::Verified {
        "complete"
    } else {
        "failed"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_warning_returns_only_after_a_docker_lease_expires() {
        let directory = tempfile::tempdir().unwrap();
        let db = crate::database::initialize(&directory.path().join("test.db")).unwrap();
        let now = crate::worker::now();
        let worker = "a".repeat(32);
        db.execute(
            "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)",
            rusqlite::params![
                "worker-presence:older-worker",
                json!({"installation_id":worker,"transports":["jobs"], "seen":now}).to_string()
            ],
        )
        .unwrap();
        let job = queue::enqueue(
            &db,
            &queue::docker_request_queue(Some(&worker)),
            KIND,
            &json!({"change_id":"example","target":{"worker":worker}}),
            now,
        )
        .unwrap();
        let status = || dashboard(&Read::Sqlite(&db), "example", KIND).unwrap()["status"].clone();

        assert_eq!(status()["worker_update_needed"], true);
        db.execute(
            "UPDATE rust_jobs SET lease_until=?1 WHERE id=?2",
            rusqlite::params![now + 600, job],
        )
        .unwrap();
        let leased = status();
        assert_eq!(leased["pending"], true);
        assert!(leased["worker_update_needed"].is_null());
        db.execute(
            "UPDATE rust_jobs SET lease_until=?1 WHERE id=?2",
            rusqlite::params![now - 1, job],
        )
        .unwrap();
        assert_eq!(status()["worker_update_needed"], true);

        let queue_warning = || {
            queue::dashboard::snapshot(&db, &Default::default(), now, None).unwrap()
                ["needsDockerWorkerUpdate"]
                .clone()
        };
        assert_eq!(queue_warning(), false);
        queue::enqueue(
            &db,
            queue::DOCKER_REQUEST_QUEUE,
            KIND,
            &json!({"change_id":"shared"}),
            now,
        )
        .unwrap();
        assert_eq!(queue_warning(), true);
    }
}
