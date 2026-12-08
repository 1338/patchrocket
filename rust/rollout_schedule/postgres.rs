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
    let canary = canary.filter(|id| !id.is_empty());
    if !change_id(id) || canary.is_some_and(|canary| !change_id(canary) || canary == id) {
        return held("Choose a staged change and a distinct canary.");
    }
    let before = docker::load(db, id)?;
    let Some(target) = docker::preview(db, id, previous, replacement)? else {
        return held(
            "Choose distinct matching service containers with the staged replacement digest.",
        );
    };
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    if docker::load(&mut tx, id)? != before {
        return held("The staged change advanced while confirming the rollout targets.");
    }
    if let Some(canary) = canary
        && !canary_verified(&mut tx, canary)?
        && !canary_pending(&mut tx, canary)?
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
        canary: canary.map(str::to_owned),
        token: None,
        retry_at: None,
        last_error: None,
    };
    if tx.execute("INSERT INTO rollout_schedules(id,not_before,lease_until,status,data) VALUES ($1,$2,0,$3,$4)
        ON CONFLICT(id) DO NOTHING",&[&id,&at,&PENDING,&serde_json::to_string(&schedule)?])?!=1 {
        return held("This change already has a rollout schedule.");
    }
    audit(
        &mut tx,
        id,
        "scheduled",
        json!({"not_before":at,"canary":canary,"context":schedule.context,"service":schedule.service,
        "previous":schedule.previous,"replacement":schedule.replacement}),
    )?;
    tx.commit()?;
    Ok(Mutation::Scheduled)
}

pub(crate) fn cancel(db: &mut Client, id: &str) -> Result<Mutation, Error> {
    let mut tx = db.transaction()?;
    if tx.execute("UPDATE rollout_schedules SET status='canceled'
        WHERE id=$1 AND status=$2 AND lease_until=0 AND data::jsonb->>'native'='true'
        AND NOT EXISTS(SELECT 1 FROM changes WHERE id=$1 AND status IN ('rolling_out','rolling_back'))",&[&id,&PENDING])?!=1 {
        return held("Only an unclaimed native rollout that has not started can be canceled.");
    }
    audit(&mut tx, id, "canceled", json!({}))?;
    tx.commit()?;
    Ok(Mutation::Canceled)
}

fn canary_pending(db: &mut impl GenericClient, id: &str) -> Result<bool, Error> {
    Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM changes c JOIN rollout_schedules s ON s.id=c.id
         WHERE c.id=$1 AND c.strategy NOT IN ('standalone-binary','iac-image') AND c.status IN ('monitoring','rolling_out')
         AND s.status=$2 AND s.data::jsonb->>'native'='true')",&[&id,&PENDING])?.try_get(0)?)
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
    let target = &data["rollout"];
    Ok(target["previous"] == schedule.previous
        && target["replacement"] == schedule.replacement
        && target["context"] == schedule.context
        && target["service"] == schedule.service
        && canary_verified(db, id)?)
}

pub(crate) fn run_due(db: &mut Client) -> Result<Value, Error> {
    let at = epoch()?;
    let due:bool=db.query_one("SELECT EXISTS(SELECT 1 FROM rollout_schedules WHERE status=$1 AND lease_until<=$2
        AND not_before<=$2 AND data::jsonb->>'native'='true' AND COALESCE((data::jsonb->>'retry_at')::bigint,0)<=$2)",
        &[&PENDING,&at])?.try_get(0)?;
    if !due {
        return Ok(json!({"counts":{"total":0}}));
    }
    let Ok(context) = rollout::current_context() else {
        return Ok(
            json!({"counts":{"total":0},"note":"A rollout is due, but this worker could not read its Docker context."}),
        );
    };
    let mut processed = 0;
    for _ in 0..MAX_BATCH {
        let Some(claim) = claim(db, &context, epoch()?)? else {
            break;
        };
        let result =
            if completed(db, &claim.id, &claim.schedule)? {
                rollout::ResultState::Deployed
            } else {
                docker::deploy(
                db,
                &claim.id,
                &claim.schedule.previous,
                &claim.schedule.replacement,
                |target| {
                    target.context == claim.schedule.context
                        && target.service == claim.schedule.service
                        && claim
                            .schedule
                            .target
                            .as_ref()
                            .is_none_or(|recorded| recorded == target)
                },
                |tx| {
                    if !owned(tx,&claim,epoch()?)? {return Ok(false);}
                    if let Some(canary)=claim.schedule.canary.as_deref() {
                        tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR SHARE",&[&canary])?;
                    }
                    ready(tx,&claim.schedule)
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
    let note = (processed == 0).then_some(
        "No due rollout matched this worker's Docker context and verified prerequisites.",
    );
    Ok(json!({"counts":{"total":processed},"note":note}))
}

fn claim(db: &mut Client, context: &str, at: i64) -> Result<Option<Claim>, Error> {
    let mut tx = db.transaction()?;
    let rows=tx.query("SELECT s.id,s.data FROM rollout_schedules s LEFT JOIN changes c ON c.id=s.id
        WHERE s.status=$1 AND s.not_before<=$2 AND s.lease_until<=$2 AND s.data::jsonb->>'native'='true'
        AND s.data::jsonb->>'context'=$3 AND COALESCE((s.data::jsonb->>'retry_at')::bigint,0)<=$2
        AND (s.data::jsonb->>'canary' IS NULL OR c.status='deployed' OR EXISTS(
           SELECT 1 FROM changes prerequisite WHERE prerequisite.id=s.data::jsonb->>'canary' AND prerequisite.status='deployed'))
        ORDER BY s.not_before,s.id FOR UPDATE OF s SKIP LOCKED",&[&PENDING,&at,&context])?;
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
        if !ready(&mut tx, &schedule)? && !completed(&mut tx, &id, &schedule)? {
            continue;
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

fn owned(tx: &mut Transaction<'_>, claim: &Claim, at: i64) -> Result<bool, Error> {
    Ok(tx.query_opt("SELECT id FROM rollout_schedules WHERE id=$1 AND data=$2 AND status=$3 AND lease_until=$4 AND lease_until>$5 FOR UPDATE",
        &[&claim.id,&claim.raw,&PENDING,&claim.lease_until,&at])?.is_some())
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
    let (state, note) = match result {
        rollout::ResultState::Deployed if completed(&mut tx, &claim.id, &schedule)? => {
            ("deployed", None)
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
    schedule.last_error = note.map(str::to_owned);
    tx.execute(
        "UPDATE rollout_schedules SET status=$2,lease_until=0,data=$3 WHERE id=$1",
        &[&claim.id, &state, &serde_json::to_string(&schedule)?],
    )?;
    audit(
        &mut tx,
        &claim.id,
        if state == PENDING { "retry" } else { state },
        json!({"note":note}),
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
        ORDER BY CASE WHEN s.status IN ('scheduled','rust_scheduled') THEN 0 ELSE 1 END,s.not_before,s.id",&[])?;
    let mut schedules = Vec::new();
    for row in rows {
        let status: &str = row.try_get(1)?;
        let lease: i64 = row.try_get(3)?;
        let data: Value = serde_json::from_str(row.try_get(4)?)?;
        let native = data["native"] == true;
        let mut canary_status: Option<&str> = row.try_get(7)?;
        if native
            && status == PENDING
            && canary_status == Some("deployed")
            && let Some(canary) = data["canary"].as_str()
            && !canary_verified(db, canary)?
        {
            canary_status = Some("unverified");
        }
        let can_cancel = native
            && status == PENDING
            && lease == 0
            && !matches!(
                row.try_get::<_, Option<&str>>(9)?,
                Some("rolling_out" | "rolling_back")
            );
        schedules.push(json!({"id":row.try_get::<_,&str>(0)?,"status":display_status(status),"not_before":row.try_get::<_,i64>(2)?,
            "lease_until":lease,"title":row.try_get::<_,Option<&str>>(5)?,"canary":data["canary"],"canary_title":row.try_get::<_,Option<&str>>(6)?,
            "canary_status":canary_status,"canary_schedule_status":row.try_get::<_,Option<&str>>(8)?.map(display_status),
            "context":data["context"],"service":data["service"],"retry_at":data["retry_at"],"last_error":data["last_error"],"can_cancel":can_cancel,"native":native}));
    }
    Ok(
        json!({"staged":staged,"canaries":canaries,"rollouts":schedules,"rollout_available":true,"rollout_scheduler":crate::queue::scheduler::latest(db,"rollout-scheduler")?}),
    )
}

fn list(db: &mut Client, staged: bool) -> Result<Vec<Value>, Error> {
    let rows=db.query("SELECT c.id,c.strategy,c.status,c.data::jsonb->>'title',a.name
        FROM changes c LEFT JOIN assets a ON a.id=c.asset_id LEFT JOIN rollout_schedules s ON s.id=c.id
        WHERE c.strategy NOT IN ('standalone-binary','iac-image') AND c.data::jsonb->>'candidate_image' LIKE 'sha256:%'
        AND CASE WHEN $1 THEN c.status='monitoring' AND s.id IS NULL ELSE c.status='deployed'
            OR (c.status IN ('monitoring','rolling_out') AND s.status=$2 AND s.data::jsonb->>'native'='true') END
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

fn audit(tx: &mut Transaction<'_>, id: &str, action: &str, details: Value) -> Result<(), Error> {
    event(
        tx,
        id,
        "rollout_schedule",
        json!({"status":action,"details":details}),
    )
}
