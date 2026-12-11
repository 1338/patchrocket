use super::*;
use crate::{deployment::rollout::postgres as docker, preparation::postgres::event};
use ::postgres::{Client, GenericClient, Transaction};

pub(crate) fn parse_timestamp(db: &mut Client, input: &str) -> Result<Option<i64>, Error> {
    if !valid_timestamp(input) {
        return Ok(None);
    }
    let utc = format!("{}Z", &input[..19]);
    let unix: i64 = db
        .query_one(
            "SELECT extract(epoch FROM $1::text::timestamptz)::bigint",
            &[&utc],
        )?
        .try_get(0)?;
    let offset = if input.len() == 25 {
        let bytes = input.as_bytes();
        let hours = i64::from(decimal(&bytes[20..22]).expect("validated offset hours"));
        let minutes = i64::from(decimal(&bytes[23..25]).expect("validated offset minutes"));
        let sign = if bytes[19] == b'-' { -1 } else { 1 };
        sign * (hours * 3600 + minutes * 60)
    } else {
        0
    };
    Ok(Some(unix - offset))
}

pub(crate) fn add(
    db: &mut Client,
    id: &str,
    previous: &str,
    replacement: &str,
    at: i64,
    canary: Option<&str>,
) -> Result<Mutation, Error> {
    add_with_window(
        db,
        id,
        [previous, replacement],
        at,
        canary,
        Value::Null,
        "Local CLI",
    )
}

pub(crate) fn add_with_window(
    db: &mut Client,
    id: &str,
    [previous, replacement]: [&str; 2],
    at: i64,
    canary: Option<&str>,
    window: Value,
    actor: &str,
) -> Result<Mutation, Error> {
    let canary = canary.filter(|id| !id.is_empty());
    if !change_id(id) || canary.is_some_and(|canary| !change_id(canary) || canary == id) {
        return held("Choose a staged change and a distinct canary.");
    }
    let before = docker::load(db, id)?;
    let Some((target, stage)) = docker::preview(db, id, previous, replacement)? else {
        return held(
            "Choose distinct matching service containers with the staged replacement digest.",
        );
    };
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    if docker::load(&mut tx, id)? != before || !docker::schedule_stage_matches(&mut tx, id, &stage)?
    {
        return held("The staged change advanced while confirming the rollout targets.");
    }
    let result = record_schedule(
        &mut tx,
        id,
        target,
        at,
        canary,
        window,
        ScheduleAttribution {
            actor,
            placement: None,
            stage: &stage,
        },
    )?;
    tx.commit()?;
    Ok(result)
}

pub(super) fn record_schedule(
    tx: &mut Transaction<'_>,
    id: &str,
    target: rollout::Target,
    at: i64,
    canary: Option<&str>,
    window: Value,
    ScheduleAttribution {
        actor,
        placement,
        stage,
    }: ScheduleAttribution<'_>,
) -> Result<Mutation, Error> {
    if let Some(canary) = canary
        && !canary_verified(tx, canary)?
        && !canary_pending(tx, canary)?
    {
        return held("Choose a scheduled or runtime-verified canary.");
    }
    let schedule = Schedule {
        native: true,
        previous: target.previous.clone(),
        replacement: target.replacement.clone(),
        context: target.context.clone(),
        service: target.service.clone(),
        target: Some(target),
        worker_installation: placement.and_then(|route| route.worker.clone()),
        placement: placement.cloned(),
        staged_evidence: Some(stage.rollout_evidence()),
        canary: canary.map(str::to_owned),
        token: None,
        retry_at: None,
        last_error: None,
        window,
        dispatch_window: Value::Null,
    };
    if tx.execute("INSERT INTO rollout_schedules(id,not_before,lease_until,status,data) VALUES ($1,$2,0,$3,$4)
        ON CONFLICT(id) DO UPDATE SET not_before=excluded.not_before,status=excluded.status,data=excluded.data
        WHERE rollout_schedules.status='canceled' AND rollout_schedules.lease_until=0",&[&id,&at,&schedule.pending_status(),&serde_json::to_string(&schedule)?])?!=1 {
        return held("This change already has a rollout schedule.");
    }
    audit(
        tx,
        id,
        "scheduled",
        actor,
        json!({"not_before":at,"canary":canary,"context":schedule.context,"service":schedule.service,
        "previous":schedule.previous,"replacement":schedule.replacement,"window":schedule.window,"worker_installation":schedule.worker_installation,"docker_daemon_id":schedule.target.as_ref().and_then(|target| target.daemon_id.as_deref())}),
    )?;
    Ok(Mutation::Scheduled)
}

pub(crate) fn cancel(db: &mut Client, id: &str) -> Result<Mutation, Error> {
    cancel_as(db, id, "Local CLI")
}

pub(crate) fn cancel_as(db: &mut Client, id: &str, actor: &str) -> Result<Mutation, Error> {
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    if let Some(job) = placed::cancel_postgres(&mut tx, id)? {
        audit(
            &mut tx,
            id,
            "canceled",
            actor,
            json!({"target_check_job":job}),
        )?;
        tx.commit()?;
        return Ok(Mutation::Canceled);
    }
    if tx.execute("UPDATE rollout_schedules SET status='canceled'
        WHERE id=$1 AND lease_until=0 AND data::jsonb->>'native'='true'
        AND (status IN ($2,'rust_placed_scheduled') OR (status='failed'
             AND EXISTS (SELECT 1 FROM changes WHERE id=$1 AND status='monitoring')))
        AND NOT EXISTS(SELECT 1 FROM changes WHERE id=$1 AND status IN ('rolling_out','rolling_back'))",&[&id,&PENDING])?!=1 {
        return held("Only an unclaimed native rollout that has not started can be canceled.");
    }
    audit(&mut tx, id, "canceled", actor, json!({}))?;
    tx.commit()?;
    Ok(Mutation::Canceled)
}

fn canary_pending(db: &mut impl GenericClient, id: &str) -> Result<bool, Error> {
    Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM changes c JOIN rollout_schedules s ON s.id=c.id
         WHERE c.id=$1 AND c.strategy NOT IN ('standalone-binary','iac-image') AND c.status IN ('monitoring','rolling_out')
         AND s.status IN ($2,'rust_placed_scheduled') AND s.data::jsonb->>'native'='true')",&[&id,&PENDING])?.try_get(0)?)
}

fn canary_verified(db: &mut impl GenericClient, id: &str) -> Result<bool, Error> {
    let Some(row)=db.query_opt("SELECT data FROM changes WHERE id=$1 AND status='deployed' AND strategy NOT IN ('standalone-binary','iac-image')",&[&id])? else {
        return Ok(false);
    };
    let data: Value = serde_json::from_str(row.try_get(0)?)?;
    let Some(image) = data["candidate_image"]
        .as_str()
        .filter(|image| image_id(image))
    else {
        return Ok(false);
    };
    let Some(at) = data["deployed_at"]
        .as_str()
        .filter(|value| !value.is_empty())
    else {
        return Ok(false);
    };
    if let Some(row) = db.query_opt(
        "SELECT data FROM audit WHERE change_id=$1 AND kind='check' AND created_at >= $2
        AND data::jsonb->>'label'='Running Docker image' ORDER BY id DESC LIMIT 1",
        &[&id, &at],
    )? {
        let record: Value = serde_json::from_str(row.try_get(0)?)?;
        if record["passed"] != true {
            return Ok(false);
        }
        if record.get("observed_image").is_some() {
            return Ok(record["observed_image"] == image && record["health"] == "healthy");
        }
        return Ok(record["log"]
            .as_str()
            .is_some_and(|log| log.ends_with(&format!(" · {image} · running · healthy"))));
    }
    let pair = &data["rollout"];
    if !pair["previous"].as_str().is_some_and(container_id)
        || !pair["replacement"].as_str().is_some_and(container_id)
        || pair["previous"] == pair["replacement"]
    {
        return Ok(false);
    }
    Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM audit WHERE change_id=$1 AND kind='transition' AND created_at >= $2
        AND data::jsonb->>'to'='deployed' AND data::jsonb->>'note'=
        'Replacement healthy at the approved digest. Previous container retained for rollback.')",&[&id,&at])?.try_get(0)?)
}

fn ready(db: &mut impl GenericClient, schedule: &Schedule) -> Result<bool, Error> {
    match schedule.canary.as_deref() {
        Some(id) => canary_verified(db, id),
        None => Ok(true),
    }
}

fn completed(db: &mut impl GenericClient, id: &str, schedule: &Schedule) -> Result<bool, Error> {
    let Some((status, raw)) = docker::load(db, id)? else {
        return Ok(false);
    };
    if status != "deployed" {
        return Ok(false);
    }
    let data: Value = serde_json::from_str(&raw)?;
    Ok(schedule.matches_evidence(&data["rollout"])
        && schedule.stage_matches(|| {
            Ok(crate::deployment::postgres::load_stage_at(db, id, "deployed")?.ok())
        })?
        && canary_verified(db, id)?)
}

pub(crate) fn run_due(db: &mut Client) -> Result<Value, Error> {
    run_due_for(db, None)
}

pub(crate) fn run_due_for(db: &mut Client, installation: Option<&str>) -> Result<Value, Error> {
    let at = epoch()?;
    let due:bool=db.query_one("SELECT EXISTS(SELECT 1 FROM rollout_schedules WHERE status=$1 AND lease_until<=$2
        AND not_before<=$2 AND data::jsonb->>'native'='true' AND COALESCE((data::jsonb->>'retry_at')::bigint,0)<=$2)",
        &[&PENDING,&at])?.try_get(0)?;
    let mut local = None;
    let mut processed = 0;
    for _ in 0..MAX_BATCH {
        let placed = match installation {
            Some(installation) => claim(db, None, Some(installation), epoch()?)?,
            None => None,
        };
        let claim = if let Some(claim) = placed {
            claim
        } else if due {
            if local.is_none() {
                let Ok(endpoint) = rollout::current_context_and_daemon() else {
                    return Ok(json!({"counts":{"total":processed},"note":DOCKER_UNAVAILABLE}));
                };
                local = Some(endpoint);
            }
            let (context, daemon) = local.as_ref().expect("local endpoint resolved");
            let Some(claim) = claim(db, Some((context, daemon.as_deref())), None, epoch()?)? else {
                break;
            };
            claim
        } else {
            break;
        };
        let result = if completed(db, &claim.id, &claim.schedule)? {
            rollout::ResultState::Deployed
        } else if let Some((_, reason)) = window_hold(
            &claim.schedule,
            docker::load(db, &claim.id)?
                .as_ref()
                .map(|(status, _)| status.as_str()),
            epoch()?,
        ) {
            rollout::ResultState::Held { reason }
        } else if !claim.schedule.route_current(
            &crate::database::read::Connection::borrowed_postgres(db),
            false,
        )? {
            rollout::ResultState::Held {
                reason: "The saved Docker host assignment changed after scheduling.",
            }
        } else if !stage_current(db, &claim)? {
            rollout::ResultState::Held {
                reason: "The staged approval or image scan changed after scheduling.",
            }
        } else {
            docker::deploy(
                db,
                &claim.id,
                [&claim.schedule.previous, &claim.schedule.replacement],
                claim.schedule.target.as_ref(),
                |target| {
                    target.context == claim.schedule.context
                        && target.service == claim.schedule.service
                        && claim
                            .schedule
                            .target
                            .as_ref()
                            .is_none_or(|recorded| recorded.matches(target))
                },
                |tx| {
                    let at = epoch()?;
                    if !owned(tx, &claim, at)?
                        || !stage_current(tx, &claim)?
                        || !claim.schedule.route_current(
                            &crate::database::read::Connection::borrowed_generic(tx),
                            true,
                        )?
                        || window_hold(
                            &claim.schedule,
                            docker::load(tx, &claim.id)?
                                .as_ref()
                                .map(|(status, _)| status.as_str()),
                            at,
                        )
                        .is_some()
                    {
                        return Ok(false);
                    }
                    if let Some(canary) = claim.schedule.canary.as_deref() {
                        tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR SHARE", &[&canary])?;
                    }
                    ready(tx, &claim.schedule)
                },
            )
            .unwrap_or(rollout::ResultState::Held {
                reason: "The rollout was interrupted. Check the Docker service and change status.",
            })
        };
        processed += 1;
        if finish(db, claim, result, epoch()?)? {
            break;
        }
    }
    let note = (processed == 0).then_some(NO_MATCH);
    Ok(json!({"counts":{"total":processed},"note":note}))
}

fn claim(
    db: &mut Client,
    local: Option<(&str, Option<&str>)>,
    installation: Option<&str>,
    at: i64,
) -> Result<Option<Claim>, Error> {
    let (context, daemon) = local.unwrap_or_default();
    let pending = if installation.is_some() {
        PLACED_PENDING
    } else {
        PENDING
    };
    let mut tx = db.transaction()?;
    let rows=tx.query("SELECT s.id,s.data FROM rollout_schedules s LEFT JOIN changes c ON c.id=s.id
        WHERE s.status=$1 AND s.not_before<=$2 AND s.lease_until<=$2 AND s.data::jsonb->>'native'='true'
        AND COALESCE((s.data::jsonb->>'retry_at')::bigint,0)<=$2
        AND (($5::text IS NULL AND s.data::jsonb->>'context'=$3
            AND (s.data::jsonb#>>'{target,daemon_id}' IS NULL OR s.data::jsonb#>>'{target,daemon_id}'=$4))
          OR ($5::text IS NOT NULL AND s.data::jsonb->>'worker_installation'=$5
            AND s.data::jsonb#>>'{target,daemon_id}' IS NOT NULL AND s.data::jsonb#>>'{target,host}' IS NOT NULL))
        AND (s.data::jsonb->>'window' IS NOT NULL OR s.data::jsonb->>'canary' IS NULL OR c.status='deployed' OR EXISTS(
           SELECT 1 FROM changes prerequisite WHERE prerequisite.id=s.data::jsonb->>'canary' AND prerequisite.status='deployed'))
        ORDER BY s.not_before,s.id FOR UPDATE OF s SKIP LOCKED",&[&pending,&at,&context,&daemon,&installation])?;
    for row in rows {
        let id: String = row.try_get(0)?;
        let Ok(mut schedule) = serde_json::from_str::<Schedule>(row.try_get(1)?) else {
            continue;
        };
        if !schedule.native
            || !container_id(&schedule.previous)
            || !container_id(&schedule.replacement)
            || schedule.previous == schedule.replacement
            || schedule.canary.as_deref() == Some(&id)
        {
            continue;
        }
        let status = docker::load(&mut tx, &id)?.map(|(status, _)| status);
        if window_hold(&schedule, status.as_deref(), at).is_none()
            && !ready(&mut tx, &schedule)?
            && !completed(&mut tx, &id, &schedule)?
        {
            continue;
        }
        if !already_started(status.as_deref()) {
            schedule.dispatch_window = json!(window::state(&schedule.window, at).occurrence());
        }
        schedule.token = Some(random()?);
        schedule.retry_at = None;
        let raw = serde_json::to_string(&schedule)?;
        let lease_until = at + LEASE_SECONDS;
        tx.execute(
            "UPDATE rollout_schedules SET data=$2,lease_until=$3 WHERE id=$1",
            &[&id, &raw, &lease_until],
        )?;
        tx.commit()?;
        return Ok(Some(Claim {
            id,
            schedule,
            lease_until,
            raw,
        }));
    }
    Ok(None)
}

fn stage_current(db: &mut impl GenericClient, claim: &Claim) -> Result<bool, Error> {
    claim.schedule.stage_matches(|| {
        let status = docker::load(db, &claim.id)?
            .map(|(status, _)| status)
            .unwrap_or_default();
        Ok(crate::deployment::postgres::load_stage_at(db, &claim.id, &status)?.ok())
    })
}

fn owned(tx: &mut Transaction<'_>, claim: &Claim, at: i64) -> Result<bool, Error> {
    Ok(tx.query_opt("SELECT id FROM rollout_schedules WHERE id=$1 AND data=$2 AND status=$3 AND lease_until=$4 AND lease_until>$5 FOR UPDATE",
        &[&claim.id,&claim.raw,&claim.schedule.pending_status(),&claim.lease_until,&at])?.is_some())
}

fn finish(
    db: &mut Client,
    claim: Claim,
    result: rollout::ResultState,
    at: i64,
) -> Result<bool, Error> {
    let mut tx = db.transaction()?;
    if !owned(&mut tx, &claim, at)? {
        return Ok(false);
    }
    let status = docker::load(&mut tx, &claim.id)?.map(|(status, _)| status);
    let mut schedule = claim.schedule;
    schedule.token = None;
    let pending = schedule.pending_status();
    let (state, note) = match result {
        rollout::ResultState::Deployed if completed(&mut tx, &claim.id, &schedule)? => {
            ("deployed", None)
        }
        rollout::ResultState::Held { .. }
            if window_hold(&schedule, status.as_deref(), at).is_some() =>
        {
            finish_window_hold(&mut schedule, status.as_deref(), at)
        }
        rollout::ResultState::Held { reason }
            if status.as_deref() == Some("rolling_out") || !ready(&mut tx, &schedule)? =>
        {
            schedule.retry_at = Some(at + RETRY_SECONDS);
            (PENDING, Some(reason))
        }
        rollout::ResultState::Held { reason } => ("failed", Some(reason)),
        _ => (
            "failed",
            Some("The rollout did not provide verified matching runtime evidence."),
        ),
    };
    let state = if state == PENDING { pending } else { state };
    schedule.last_error = note.map(str::to_owned);
    tx.execute(
        "UPDATE rollout_schedules SET status=$2,lease_until=0,data=$3 WHERE id=$1",
        &[&claim.id, &state, &serde_json::to_string(&schedule)?],
    )?;
    audit(
        &mut tx,
        &claim.id,
        if state == pending { "retry" } else { state },
        "Scheduler",
        json!({"note":note,"window":schedule.window,"dispatch_window":schedule.dispatch_window,"worker_installation":schedule.worker_installation,"docker_daemon_id":schedule.target.as_ref().and_then(|target| target.daemon_id.as_deref())}),
    )?;
    tx.commit()?;
    Ok(state == "failed")
}

pub(crate) fn snapshot(db: &mut Client) -> Result<Value, Error> {
    let staged = list(db, true)?;
    let canaries = list(db, false)?;
    let rows=db.query("SELECT s.id,s.status,s.not_before,s.lease_until,s.data,c.data::jsonb->>'title',
        prerequisite.data::jsonb->>'title',prerequisite.status,prerequisite_schedule.status,c.status
        FROM rollout_schedules s LEFT JOIN changes c ON c.id=s.id
        LEFT JOIN changes prerequisite ON prerequisite.id=s.data::jsonb->>'canary'
        LEFT JOIN rollout_schedules prerequisite_schedule ON prerequisite_schedule.id=prerequisite.id
        ORDER BY CASE WHEN s.status IN ('scheduled','rust_scheduled','rust_placed_scheduled') THEN 0 ELSE 1 END,s.not_before,s.id",&[])?;
    let mut schedules = Vec::new();
    for row in rows {
        let status: &str = row.try_get(1)?;
        let lease: i64 = row.try_get(3)?;
        let data: Value = serde_json::from_str(row.try_get(4)?)?;
        let native = data["native"] == true;
        let mut canary_status: Option<&str> = row.try_get(7)?;
        if native
            && matches!(status, PENDING | PLACED_PENDING)
            && canary_status == Some("deployed")
            && let Some(canary) = data["canary"].as_str()
            && !canary_verified(db, canary)?
        {
            canary_status = Some("unverified");
        }
        let change_status: Option<&str> = row.try_get(9)?;
        let can_cancel = native
            && (matches!(status, PENDING | PLACED_PENDING)
                || (status == "failed" && change_status == Some("monitoring")))
            && lease == 0
            && !matches!(change_status, Some("rolling_out" | "rolling_back"));
        schedules.push(json!({"id":row.try_get::<_,&str>(0)?,"status":display_status(status),"not_before":row.try_get::<_,i64>(2)?,
            "lease_until":lease,"title":row.try_get::<_,Option<&str>>(5)?,"canary":data["canary"],"canary_title":row.try_get::<_,Option<&str>>(6)?,
            "canary_status":canary_status,"canary_schedule_status":row.try_get::<_,Option<&str>>(8)?.map(display_status),
            "docker_daemon_id":data["target"]["daemon_id"],"worker_installation":data["worker_installation"],
            "context":data["context"],"service":data["service"],"retry_at":data["retry_at"],"last_error":data["last_error"],"can_cancel":can_cancel,"native":native,"window":data["window"],"window_occurrence":schedule_occurrence(&data,status)}));
    }
    Ok(
        json!({"staged":staged,"canaries":canaries,"rollouts":schedules,"rollout_available":true,"rollout_scheduler":crate::queue::scheduler::latest(db,"rollout-scheduler")?,
        "rollout_placement":placed::settings(&crate::database::read::Connection::borrowed_postgres(db))?}),
    )
}

fn list(db: &mut Client, staged: bool) -> Result<Vec<Value>, Error> {
    let rows=db.query("SELECT c.id,c.strategy,c.status,c.data::jsonb->>'title',a.name
        FROM changes c LEFT JOIN assets a ON a.id=c.asset_id LEFT JOIN rollout_schedules s ON s.id=c.id
        WHERE c.strategy NOT IN ('standalone-binary','iac-image') AND c.data::jsonb->>'candidate_image' LIKE 'sha256:%'
        AND c.data::jsonb->>'staged_kubernetes_target' IS NULL
        AND CASE WHEN $1 THEN c.status='monitoring' AND (s.id IS NULL OR (s.status='canceled' AND s.lease_until=0)) ELSE c.status='deployed'
            OR (c.status IN ('monitoring','rolling_out') AND s.status IN ($2,'rust_placed_scheduled') AND s.data::jsonb->>'native'='true') END
        ORDER BY c.created_at DESC,c.id",&[&staged,&PENDING])?;
    let mut found = Vec::new();
    for row in rows {
        let id: &str = row.try_get(0)?;
        let status: &str = row.try_get(2)?;
        if status != "deployed" || canary_verified(db, id)? {
            found.push(json!({"id":id,"strategy":row.try_get::<_,&str>(1)?,"status":status,
                "title":row.try_get::<_,Option<&str>>(3)?,"asset_name":row.try_get::<_,Option<&str>>(4)?}));
        }
    }
    Ok(found)
}

fn audit(
    tx: &mut Transaction<'_>,
    id: &str,
    action: &str,
    actor: &str,
    details: Value,
) -> Result<(), Error> {
    event(
        tx,
        id,
        "rollout_schedule",
        json!({"status":action,"actor":actor,"details":details}),
    )
}
