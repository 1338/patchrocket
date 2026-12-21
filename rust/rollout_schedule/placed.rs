use super::*;
use crate::{
    database::read::Connection as Read,
    deployment::{self, placed_observation},
    queue, worker,
};

pub(crate) const KIND: &str = "check-docker-rollout-target";
const CANCELED: &str = "The operator canceled this rollout target check.";
const CHANGED: &str =
    "The staged image or Docker host assignment changed. Review the rollout and submit again.";

#[derive(Deserialize, Serialize)]
pub(crate) struct Request {
    pub change_id: String,
    pub connection_id: String,
    pub containers: [String; 2],
    pub not_before: i64,
    pub canary: Option<String>,
    pub window: Value,
    pub requested_by: String,
}

impl Request {
    pub(crate) fn immediate(
        change: &str,
        connection: &str,
        containers: [&str; 2],
        actor: &str,
    ) -> Self {
        Self {
            change_id: change.to_owned(),
            connection_id: connection.to_owned(),
            containers: containers.map(str::to_owned),
            not_before: 0,
            canary: None,
            window: Value::Null,
            requested_by: actor.to_owned(),
        }
    }

    fn earliest(&self) -> i64 {
        if self.not_before == 0 {
            worker::now()
        } else {
            self.not_before
        }
    }
}

struct Plan {
    transport: String,
    payload: Value,
    existing: Option<i64>,
}

fn plan(
    db: &Read<'_>,
    request: &Request,
    stage: Result<deployment::Stage, deployment::Outcome>,
    lock: bool,
) -> Result<Result<Plan, &'static str>, Error> {
    let Ok(stage) = stage else {
        return Ok(Err(
            "Schedule an approved change with a scanned and staged replacement.",
        ));
    };
    if !change_id(&request.change_id)
        || request
            .canary
            .as_deref()
            .is_some_and(|id| !change_id(id) || id == request.change_id)
        || !request
            .containers
            .iter()
            .all(|name| deployment::container_name(name))
        || request.containers[0] == request.containers[1]
    {
        return Ok(Err(
            "Choose a staged change, two distinct containers, and an optional distinct canary.",
        ));
    }
    let schedule_exists = db.one(
        "SELECT id FROM rollout_schedules WHERE id=? AND (status<>'canceled' OR lease_until<>0)",
        &[&request.change_id],
        |row| row.get::<_, String>(0),
    )?.is_some();
    if schedule_exists {
        return Ok(Err("This change already has a rollout schedule."));
    }
    let Some(target) = placed_observation::target(db, &request.connection_id, lock)? else {
        return Ok(Err("Choose a discovered Docker host."));
    };
    if target.worker.is_none() {
        return Ok(Err(
            "Assign a worker to the Docker host in Settings before scheduling.",
        ));
    }
    let transport = target.transport();
    let mut payload = serde_json::to_value(request)?;
    payload["target"] = json!(target);
    payload["stage"] = json!(stage.schedule_fingerprint());
    let existing = match placed_observation::active(db, &request.change_id, KIND)? {
        Some((job, previous)) if previous == payload => Some(job),
        Some(_) => return Ok(Err("A target check is already queued for this change.")),
        None => None,
    };
    Ok(Ok(Plan {
        transport,
        payload,
        existing,
    }))
}

pub(crate) fn enqueue_sqlite(db: &mut Connection, request: &Request) -> Result<Mutation, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = target_sqlite(&tx, request)?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn target_sqlite(
    tx: &rusqlite::Transaction<'_>,
    request: &Request,
) -> Result<Mutation, Error> {
    let stage = deployment::load_stage_at(tx, &request.change_id, "monitoring")?;
    let plan = match plan(&Read::Sqlite(tx), request, stage, false)? {
        Ok(plan) => plan,
        Err(reason) => return held(reason),
    };
    let job = match plan.existing {
        Some(job) => job,
        None => queue::enqueue(tx, &plan.transport, KIND, &plan.payload, worker::now())?,
    };
    Ok(Mutation::TargetCheckQueued { job })
}

pub(crate) fn enqueue_postgres(
    db: &mut ::postgres::Client,
    request: &Request,
) -> Result<Mutation, Error> {
    let mut tx = db.transaction()?;
    let result = target_postgres(&mut tx, request)?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn target_postgres(
    tx: &mut ::postgres::Transaction<'_>,
    request: &Request,
) -> Result<Mutation, Error> {
    tx.query_opt(
        "SELECT id FROM changes WHERE id=$1 FOR UPDATE",
        &[&request.change_id],
    )?;
    let stage = deployment::postgres::load_stage_at(tx, &request.change_id, "monitoring")?;
    let plan = match plan(&Read::borrowed_generic(tx), request, stage, true)? {
        Ok(plan) => plan,
        Err(reason) => return held(reason),
    };
    let job = match plan.existing {
        Some(job) => job,
        None => queue::enqueue_postgres(
            tx,
            &plan.transport,
            KIND,
            &plan.payload.to_string(),
            worker::now(),
        )?,
    };
    Ok(Mutation::TargetCheckQueued { job })
}

fn inspect(
    db: &Read<'_>,
    input: &Request,
    payload: &Value,
    transport: &str,
    stage: Result<deployment::Stage, deployment::Outcome>,
) -> Result<Result<rollout::Target, &'static str>, Error> {
    let Some(route) = placed_observation::current_target(db, payload, transport, false)? else {
        return Ok(Err(CHANGED));
    };
    let Ok(stage) = stage else {
        return Ok(Err(CHANGED));
    };
    if stage.schedule_fingerprint() != payload["stage"] {
        return Ok(Err(CHANGED));
    }
    let [previous, replacement] = &input.containers;
    Ok(
        rollout::inspect_scheduled_pair(&route.context, &route.daemon, [previous, replacement])
            .and_then(|pair| {
                if !stage.matches_candidate(&pair.candidate_image) {
                    return Err("The replacement digest differs from the approved stage.");
                }
                Ok(pair)
            }),
    )
}

fn outcome(result: Mutation) -> Option<&'static str> {
    match result {
        Mutation::Scheduled => None,
        Mutation::Held { reason } => Some(reason),
        Mutation::Canceled | Mutation::TargetCheckQueued { .. } => Some(CHANGED),
    }
}

pub(crate) fn sqlite(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let input: Request = serde_json::from_value(job.payload.clone())?;
    if !job.renew(db, worker::now(), worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let stage = deployment::load_stage_at(db, &input.change_id, "monitoring")?;
    let inspected = inspect(
        &Read::Sqlite(db),
        &input,
        &job.payload,
        job.transport(),
        stage,
    )?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let route = placed_observation::current_target(
        &Read::Sqlite(&tx),
        &job.payload,
        job.transport(),
        false,
    )?;
    let stage = deployment::load_stage_at(&tx, &input.change_id, "monitoring")?;
    let failure = match (inspected, route, stage) {
        (Ok(target), Some(route), Ok(stage))
            if stage.schedule_fingerprint() == job.payload["stage"] =>
        {
            outcome(record_schedule(
                &tx,
                &input.change_id,
                target,
                input.earliest(),
                input.canary.as_deref(),
                input.window,
                ScheduleAttribution {
                    actor: &input.requested_by,
                    placement: Some(&route),
                    stage: &stage,
                },
            )?)
        }
        (Err(reason), _, _) => Some(reason),
        _ => Some(CHANGED),
    };
    let at = worker::now();
    if !(match failure {
        Some(reason) => job.fail(&tx, at, reason)?,
        None => job.complete(&tx, at)?,
    }) {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(if failure.is_some() {
        "failed"
    } else {
        "complete"
    })
}

pub(crate) fn postgres(
    db: &mut ::postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let input: Request = serde_json::from_value(job.payload.clone())?;
    let mut lease = db.transaction()?;
    if !job.renew(&mut lease, worker::now())? {
        return Ok("lease_lost");
    }
    lease.commit()?;
    let stage = deployment::postgres::load_stage_at(db, &input.change_id, "monitoring")?;
    let inspected = inspect(
        &Read::borrowed_postgres(db),
        &input,
        &job.payload,
        job.transport(),
        stage,
    )?;
    let mut tx = db.transaction()?;
    tx.query_opt(
        "SELECT id FROM changes WHERE id=$1 FOR UPDATE",
        &[&input.change_id],
    )?;
    let route = placed_observation::current_target(
        &Read::borrowed_generic(&mut tx),
        &job.payload,
        job.transport(),
        true,
    )?;
    let stage = deployment::postgres::load_stage_at(&mut tx, &input.change_id, "monitoring")?;
    let failure = match (inspected, route, stage) {
        (Ok(target), Some(route), Ok(stage))
            if stage.schedule_fingerprint() == job.payload["stage"] =>
        {
            outcome(super::postgres::record_schedule(
                &mut tx,
                &input.change_id,
                target,
                input.earliest(),
                input.canary.as_deref(),
                input.window,
                ScheduleAttribution {
                    actor: &input.requested_by,
                    placement: Some(&route),
                    stage: &stage,
                },
            )?)
        }
        (Err(reason), _, _) => Some(reason),
        _ => Some(CHANGED),
    };
    if !job.finish(&mut tx, worker::now(), failure)? {
        return Ok("lease_lost");
    }
    tx.commit()?;
    Ok(if failure.is_some() {
        "failed"
    } else {
        "complete"
    })
}

pub(super) fn cancel_sqlite(db: &Connection, change: &str) -> Result<Option<i64>, Error> {
    Ok(db
        .query_row(
            "UPDATE rust_jobs SET finished_at=?1, failure=?2, lease_until=NULL, claimed_at=NULL
         WHERE id=(SELECT id FROM rust_jobs WHERE kind=?3 AND finished_at IS NULL
           AND json_extract(payload,'$.change_id')=?4 ORDER BY id LIMIT 1) RETURNING id",
            params![worker::now(), CANCELED, KIND, change],
            |row| row.get(0),
        )
        .optional()?)
}

pub(super) fn cancel_postgres(
    tx: &mut ::postgres::Transaction<'_>,
    change: &str,
) -> Result<Option<i64>, Error> {
    let at = worker::now();
    Ok(tx
        .query_opt(
            "UPDATE rust_jobs SET finished_at=$1, failure=$2, lease_until=NULL, claimed_at=NULL
         WHERE id=(SELECT id FROM rust_jobs WHERE kind=$3 AND finished_at IS NULL
           AND payload::jsonb->>'change_id'=$4 ORDER BY id LIMIT 1)
         AND finished_at IS NULL RETURNING id",
            &[&at, &CANCELED, &KIND, &change],
        )?
        .map(|row| row.try_get(0))
        .transpose()?)
}

pub(super) fn settings(db: &Read<'_>) -> Result<Value, Error> {
    let targets = placed_observation::targets(db, None, false)?
        .into_iter()
        .filter_map(|(target, name)| {
            target
                .worker
                .map(|_| json!({"id":target.connection,"name":name,"context":target.context}))
        })
        .collect::<Vec<_>>();
    let checks = db.query(
        "SELECT id,payload,finished_at,failure FROM rust_jobs j WHERE kind=?1 AND (failure IS NULL OR failure<>?2)
         AND NOT EXISTS (SELECT 1 FROM rust_jobs newer WHERE newer.kind=j.kind AND newer.id>j.id
           AND json_extract(newer.payload, '$.change_id')=json_extract(j.payload, '$.change_id'))
         ORDER BY id DESC LIMIT 50",
        &[&KIND, &CANCELED],
        |row| {
            let at: Option<i64> = row.get(2)?;
            let failure: Option<String> = row.get(3)?;
            let payload: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
            Ok(
                json!({"job":row.get::<_, i64>(0)?,"change":payload["change_id"],
                "worker":payload["target"]["worker"],"pending":at.is_none(),"error":failure}),
            )
        },
    )?;
    Ok(json!({"targets":targets,"checks":checks.into_iter()
        .filter(|check| check["pending"] == true || check["error"].is_string()).collect::<Vec<_>>()}))
}
