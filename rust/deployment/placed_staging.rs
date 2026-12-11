use super::*;
use crate::{
    auth::docker_access::{self, Request},
    database::read::Connection as Read,
    queue,
};
use placed_observation::{
    Evidence, Target, active, authorization_hold, current_target, decorate_evidence, target,
};

pub(crate) const KIND: &str = "stage-docker-image";
pub(super) const BUSY: &str = "A Docker image staging job is already queued for this remediation.";
const CHANGED: &str = "The approved patch, Docker target, or worker assignment changed. Review the current target before staging again.";
const TIMEOUT_SETTING: &str = "Check the Trivy timeout in Scanning Settings.";

fn fingerprint(approved: &ApprovedCandidate) -> String {
    sha256(
        json!([approved.raw, approved.approval_event])
            .to_string()
            .as_bytes(),
    )
}

struct Plan {
    payload: Value,
    transport: String,
    existing: Option<i64>,
}

fn plan(
    db: &Read<'_>,
    approved: &ApprovedCandidate,
    id: &str,
    connection: &str,
    reference: &str,
    requester: &Request,
    lock: bool,
) -> Result<Result<Plan, &'static str>, Error> {
    if !image_reference(reference) {
        return Ok(Err("Supply a local Docker image reference."));
    }
    let Some(target) = target(db, connection, lock)? else {
        return Ok(Err(
            "Choose a saved Docker host with a recorded daemon ID. Run discovery first.",
        ));
    };
    let transport = target.request_transport();
    let mut payload = json!({"change_id":id,"connection_id":connection,"reference":reference,
        "target":target,"approval":fingerprint(approved)});
    requester.record(&mut payload);
    if !docker_access::request_allowed(db, &payload, lock)? {
        return Ok(Err(docker_access::REQUEST_REVOKED));
    }
    let existing = match active(db, id, KIND)? {
        Some((job, previous))
            if [
                "reference",
                "target",
                "approval",
                "requested_by",
                "request_authority",
            ]
            .iter()
            .all(|key| payload[key] == previous[key]) =>
        {
            Some(job)
        }
        Some(_) => return Ok(Err(BUSY)),
        None => None,
    };
    Ok(Ok(Plan {
        payload,
        transport,
        existing,
    }))
}

fn reason(outcome: &StageOutcome) -> &'static str {
    match outcome {
        StageOutcome::Held { reason } => reason,
        StageOutcome::Missing => "Remediation not found.",
        StageOutcome::Staged { .. } => CHANGED,
    }
}

pub(crate) fn enqueue_sqlite(
    db: &mut Connection,
    id: &str,
    connection: &str,
    reference: &str,
    requester: &Request,
) -> Result<Result<i64, &'static str>, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let approved = match approved_candidate(&tx, id)? {
        Ok(candidate) => candidate,
        Err(outcome) => return Ok(Err(reason(&outcome))),
    };
    let Plan {
        payload,
        transport,
        existing,
    } = match plan(
        &Read::Sqlite(&tx),
        &approved,
        id,
        connection,
        reference,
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
    reference: &str,
    requester: &Request,
) -> Result<Result<i64, &'static str>, Error> {
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    let approved = match postgres::approved(&mut tx, id)? {
        Ok(candidate) => candidate,
        Err(outcome) => return Ok(Err(reason(&outcome))),
    };
    let Plan {
        payload,
        transport,
        existing,
    } = match plan(
        &Read::borrowed_generic(&mut tx),
        &approved,
        id,
        connection,
        reference,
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

pub(super) fn stage_image_scope(image: &mut Value, placement: Option<&Evidence<'_>>) {
    if let Some(placement) = placement {
        image["docker_context"] = json!(placement.target.context);
        image["docker_daemon_id"] = json!(placement.target.daemon);
    }
}

pub(super) fn stage_change_scope(change: &mut Value, placement: Option<&Evidence<'_>>) {
    if let Some(placement) = placement {
        change["staged_docker_source"] = json!({
            "connection":placement.target.connection,"context":placement.target.context,
            "daemon":placement.target.daemon,
        });
    }
}

struct Input<'a> {
    approved: ApprovedCandidate,
    reference: &'a str,
    actor: &'a str,
}

fn input(approved: Result<ApprovedCandidate, StageOutcome>, payload: &Value) -> Option<Input<'_>> {
    let approved = approved
        .ok()
        .filter(|approval| fingerprint(approval) == payload["approval"])?;
    let reference = payload["reference"]
        .as_str()
        .filter(|reference| image_reference(reference))?;
    let actor = payload["requested_by"]
        .as_str()
        .filter(|actor| !actor.is_empty())?;
    Some(Input {
        approved,
        reference,
        actor,
    })
}

fn assess(
    target: &Target,
    input: &Input<'_>,
    timeout: Duration,
) -> Result<AssessedImage, &'static str> {
    let socket = target.confirmed_socket()?;
    let result = assess_image_at(input.reference, &input.approved, timeout, &socket)?;
    target.confirm_daemon(&socket)?;
    Ok(result)
}

fn failed_evidence(reason: &str, proof: &Evidence<'_>) -> Value {
    let mut event = json!({"label":"Rebuilt image scan","passed":false,"round":0,"log":reason});
    decorate_evidence(&mut event, proof);
    event
}

pub(crate) fn sqlite(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let id = job.payload["change_id"].as_str().unwrap_or_default();
    let expected = current_target(&Read::Sqlite(db), &job.payload, job.transport(), false)?;
    let input = input(approved_candidate(db, id)?, &job.payload);
    if !job.renew(db, crate::worker::now(), crate::worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let authorized = docker_access::request_allowed(&Read::Sqlite(db), &job.payload, false)?;
    let result = expected
        .as_ref()
        .filter(|_| authorized)
        .zip(input.as_ref())
        .map(|(target, input)| {
            let timeout = scanner::timeout(db).map_err(|_| TIMEOUT_SETTING)?;
            assess(target, input, timeout)
        });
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
        StageOutcome::Held {
            reason: docker_access::REQUEST_REVOKED,
        }
    } else {
        match (current.as_ref(), input, result) {
            (Some(target), Some(input), Some(result))
                if approved_candidate(&tx, id)?.as_ref().ok() == Some(&input.approved) =>
            {
                let proof = Evidence {
                    target,
                    actor: input.actor,
                    job: job.id,
                };
                match result {
                    Ok(assessed) => record_stage_in(
                        &tx,
                        id,
                        input.reference,
                        &input.approved,
                        assessed,
                        Some(&proof),
                    )?,
                    Err(reason) => {
                        let at: String = tx.query_row(
                            "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
                            [],
                            |row| row.get(0),
                        )?;
                        audit(&tx, id, "check", &at, &failed_evidence(reason, &proof))?;
                        StageOutcome::Held { reason }
                    }
                }
            }
            _ => StageOutcome::Held { reason: CHANGED },
        }
    };
    let at = crate::worker::now();
    let success = matches!(outcome, StageOutcome::Staged { .. });
    let finished = if success {
        job.complete(&tx, at)?
    } else {
        job.fail(&tx, at, reason(&outcome))?
    };
    if !finished {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(if success { "complete" } else { "failed" })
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
    let input = input(postgres::approved(db, id)?, &job.payload);
    let mut lease = db.transaction()?;
    if !job.renew(&mut lease, crate::worker::now())? {
        return Ok("lease_lost");
    }
    lease.commit()?;
    let authorized =
        docker_access::request_allowed(&Read::borrowed_postgres(db), &job.payload, false)?;
    let result = if let Some((target, input)) =
        expected.as_ref().filter(|_| authorized).zip(input.as_ref())
    {
        let raw: Option<String> = db
            .query_opt("SELECT data FROM operator_settings WHERE id='scanner'", &[])?
            .map(|row| row.try_get(0))
            .transpose()?;
        Some(
            scanner::configured_timeout(raw.as_deref())
                .map_err(|_| TIMEOUT_SETTING)
                .and_then(|timeout| assess(target, input, timeout)),
        )
    } else {
        None
    };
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
        StageOutcome::Held {
            reason: docker_access::REQUEST_REVOKED,
        }
    } else {
        match (current.as_ref(), input, result) {
            (Some(target), Some(input), Some(result))
                if postgres::approved(&mut tx, id)?.as_ref().ok() == Some(&input.approved) =>
            {
                let proof = Evidence {
                    target,
                    actor: input.actor,
                    job: job.id,
                };
                match result {
                    Ok(assessed) => {
                        let mut savepoint = tx.transaction()?;
                        let outcome = postgres::record_stage_in(
                            &mut savepoint,
                            id,
                            input.reference,
                            &input.approved,
                            assessed,
                            Some(&proof),
                        )?;
                        if matches!(outcome, StageOutcome::Staged { .. }) {
                            savepoint.commit()?;
                        }
                        outcome
                    }
                    Err(reason) => {
                        crate::preparation::postgres::event(
                            &mut tx,
                            id,
                            "check",
                            failed_evidence(reason, &proof),
                        )?;
                        StageOutcome::Held { reason }
                    }
                }
            }
            _ => StageOutcome::Held { reason: CHANGED },
        }
    };
    let success = matches!(outcome, StageOutcome::Staged { .. });
    if !job.finish(
        &mut tx,
        crate::worker::now(),
        (!success).then(|| reason(&outcome)),
    )? {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(if success { "complete" } else { "failed" })
}
