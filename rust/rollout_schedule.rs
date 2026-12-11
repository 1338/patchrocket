use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::deployment::{Error, rollout};
use crate::maintenance_window::{self as window, State as WindowState};

pub(crate) mod placed;
pub(crate) mod postgres;

pub(crate) const PENDING: &str = "rust_scheduled";
const PLACED_PENDING: &str = "rust_placed_scheduled";
const LEASE_SECONDS: i64 = 900;
const RETRY_SECONDS: i64 = 60;
const MAX_BATCH: usize = 5;
const NO_MATCH: &str = "This worker found no due rollout matching its Docker context, daemon, and verified prerequisites.";
const DOCKER_UNAVAILABLE: &str =
    "A rollout is due, but this worker could not read its Docker context.";

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Mutation {
    Scheduled,
    TargetCheckQueued { job: i64 },
    Canceled,
    Held { reason: &'static str },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Schedule {
    native: bool,
    previous: String,
    replacement: String,
    context: String,
    service: String,
    canary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<rollout::Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worker_installation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    placement: Option<crate::deployment::placed_observation::Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged_evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    window: Value,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    dispatch_window: Value,
}

impl Schedule {
    fn route_current(
        &self,
        db: &crate::database::read::Connection<'_>,
        lock: bool,
    ) -> Result<bool, Error> {
        let Some(expected) = &self.placement else {
            return Ok(self.worker_installation.is_none());
        };
        let current =
            crate::deployment::placed_observation::target(db, &expected.connection, lock)?;
        Ok(current.as_ref() == Some(expected) && expected.worker == self.worker_installation)
    }

    fn stage_matches(
        &self,
        stage: impl FnOnce() -> Result<Option<crate::deployment::Stage>, Error>,
    ) -> Result<bool, Error> {
        let Some(expected) = &self.staged_evidence else {
            return Ok(true);
        };
        Ok(stage()?.is_some_and(|stage| stage.rollout_evidence() == *expected))
    }

    fn pending_status(&self) -> &'static str {
        if self.worker_installation.is_some() {
            PLACED_PENDING
        } else {
            PENDING
        }
    }

    fn matches_evidence(&self, evidence: &Value) -> bool {
        if let Some(expected) = &self.target {
            return serde_json::from_value::<rollout::Target>(evidence.clone())
                .is_ok_and(|observed| expected.matches(&observed));
        }
        evidence["previous"] == self.previous
            && evidence["replacement"] == self.replacement
            && evidence["context"] == self.context
            && evidence["service"] == self.service
    }
}

struct ScheduleAttribution<'a> {
    actor: &'a str,
    placement: Option<&'a crate::deployment::placed_observation::Target>,
    stage: &'a crate::deployment::Stage,
}

struct Claim {
    id: String,
    schedule: Schedule,
    lease_until: i64,
    raw: String,
}

fn already_started(status: Option<&str>) -> bool {
    matches!(status, Some("rolling_out" | "deployed"))
}

fn window_hold(
    schedule: &Schedule,
    status: Option<&str>,
    now: i64,
) -> Option<(Option<i64>, &'static str)> {
    if already_started(status) {
        return None;
    }
    match window::state(&schedule.window, now) {
        WindowState::Waiting(next) => Some((
            Some(next.starts_at),
            "Waiting for the next maintenance window.",
        )),
        WindowState::Closed => Some((
            None,
            "The final maintenance window closed before rollout started.",
        )),
        WindowState::Invalid => Some((None, "The maintenance schedule is unavailable.")),
        _ => None,
    }
}

fn finish_window_hold(
    schedule: &mut Schedule,
    status: Option<&str>,
    now: i64,
) -> (&'static str, Option<&'static str>) {
    let Some((retry, reason)) = window_hold(schedule, status, now) else {
        unreachable!("window hold checked above");
    };
    schedule.retry_at = retry;
    (
        if retry.is_some() { PENDING } else { "failed" },
        Some(reason),
    )
}

fn schedule_occurrence(data: &Value, status: &str) -> Value {
    if matches!(status, PENDING | PLACED_PENDING) {
        json!(
            epoch()
                .ok()
                .and_then(|now| window::state(&data["window"], now).occurrence())
        )
    } else {
        data["dispatch_window"].clone()
    }
}

pub(crate) fn saved_window(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    revision: &str,
    manual: &str,
) -> Result<Option<(i64, Value)>, Error> {
    if id.is_empty() {
        return Ok(None);
    }
    if !manual.is_empty() {
        return Err("Choose a maintenance schedule or enter a manual earliest time.".into());
    }
    let at = epoch()?;
    let form = crate::linux_hosts::Form {
        window_template: id.to_owned(),
        schedule_revision: revision
            .parse()
            .map_err(|_| "Review the selected maintenance schedule.")?,
        ..Default::default()
    };
    let snapshot = json!(crate::maintenance_schedules::select(db, &form, at)?);
    let occurrence = window::state(&snapshot, at)
        .occurrence()
        .ok_or("The selected maintenance schedule has no remaining windows.")?;
    Ok(Some((at.max(occurrence.starts_at), snapshot)))
}

pub fn parse_timestamp(db: &Connection, input: &str) -> rusqlite::Result<Option<i64>> {
    if !valid_timestamp(input) {
        return Ok(None);
    }
    db.query_row("SELECT unixepoch(?1)", [input], |row| row.get(0))
}

fn valid_timestamp(input: &str) -> bool {
    let bytes = input.as_bytes();
    if !matches!(bytes.len(), 20 | 25)
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    let Some(year) = decimal(&bytes[..4]) else {
        return false;
    };
    let Some(month) = decimal(&bytes[5..7]) else {
        return false;
    };
    let Some(day) = decimal(&bytes[8..10]) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if year == 0
        || day == 0
        || day > days
        || decimal(&bytes[11..13]).is_none_or(|hour| hour > 23)
        || decimal(&bytes[14..16]).is_none_or(|minute| minute > 59)
        || decimal(&bytes[17..19]).is_none_or(|second| second > 59)
    {
        return false;
    }
    match &bytes[19..] {
        [b'Z'] => true,
        [b'+' | b'-', hour @ .., b':', minute_a, minute_b] => {
            decimal(hour).is_some_and(|hour| hour <= 23)
                && decimal(&[*minute_a, *minute_b]).is_some_and(|minute| minute <= 59)
        }
        _ => false,
    }
}

fn decimal(bytes: &[u8]) -> Option<u32> {
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

pub fn add(
    db: &mut Connection,
    id: &str,
    previous: &str,
    replacement: &str,
    not_before: i64,
    canary: Option<&str>,
) -> Result<Mutation, Error> {
    add_with_window(
        db,
        id,
        [previous, replacement],
        not_before,
        canary,
        Value::Null,
        "Local CLI",
    )
}

pub(crate) fn add_with_window(
    db: &mut Connection,
    id: &str,
    [previous, replacement]: [&str; 2],
    not_before: i64,
    canary: Option<&str>,
    window: Value,
    actor: &str,
) -> Result<Mutation, Error> {
    let canary = canary.filter(|id| !id.is_empty());
    if !change_id(id) || canary.is_some_and(|canary| !change_id(canary) || canary == id) {
        return held("Choose a staged change and a distinct canary.");
    }
    let Some((before_status, before_data)) = change(db, id)? else {
        return held("Schedule an approved change with a scanned and staged replacement.");
    };
    if before_status != "monitoring" {
        return held("Schedule an approved change with a scanned and staged replacement.");
    }
    let Some((target, stage)) = rollout::preview(db, id, previous, replacement)? else {
        return held(
            "Choose distinct matching service containers with the staged replacement digest.",
        );
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if change(&tx, id)? != Some((before_status, before_data))
        || !rollout::schedule_stage_matches(&tx, id, &stage)?
    {
        return held("The staged change advanced while confirming the rollout targets.");
    }
    let result = record_schedule(
        &tx,
        id,
        target,
        not_before,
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

fn record_schedule(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    target: rollout::Target,
    not_before: i64,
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
    let data = Schedule {
        native: true,
        previous: target.previous.clone(),
        replacement: target.replacement.clone(),
        canary: canary.map(str::to_owned),
        context: target.context.clone(),
        service: target.service.clone(),
        target: Some(target),
        worker_installation: placement.and_then(|route| route.worker.clone()),
        placement: placement.cloned(),
        staged_evidence: Some(stage.rollout_evidence()),
        token: None,
        retry_at: None,
        last_error: None,
        window,
        dispatch_window: Value::Null,
    };
    let added = tx.execute(
        "INSERT INTO rollout_schedules (id, not_before, lease_until, status, data)
         VALUES (?1, ?2, 0, ?3, ?4)
         ON CONFLICT (id) DO UPDATE SET not_before=excluded.not_before,status=excluded.status,data=excluded.data
         WHERE rollout_schedules.status='canceled' AND rollout_schedules.lease_until=0",
        params![id, not_before, data.pending_status(), serde_json::to_string(&data)?],
    )?;
    if added != 1 {
        return held("This change already has a rollout schedule.");
    }
    audit(
        tx,
        id,
        "scheduled",
        actor,
        &json!({
            "not_before":not_before, "canary":canary, "context":data.context, "service":data.service,
            "previous":data.previous,"replacement":data.replacement,"window":data.window,
            "worker_installation":data.worker_installation,"docker_daemon_id":data.target.as_ref().and_then(|target| target.daemon_id.as_deref()),
        }),
    )?;
    Ok(Mutation::Scheduled)
}

pub fn cancel(db: &mut Connection, id: &str) -> Result<Mutation, Error> {
    cancel_as(db, id, "Local CLI")
}

pub(crate) fn cancel_as(db: &mut Connection, id: &str, actor: &str) -> Result<Mutation, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(job) = placed::cancel_sqlite(&tx, id)? {
        audit(&tx, id, "canceled", actor, &json!({"target_check_job":job}))?;
        tx.commit()?;
        return Ok(Mutation::Canceled);
    }
    let canceled = tx.execute(
        "UPDATE rollout_schedules SET status = 'canceled'
         WHERE id = ?1 AND lease_until = 0 AND json_extract(data, '$.native') = 1
           AND (status IN (?2,'rust_placed_scheduled') OR (status = 'failed'
                AND EXISTS (SELECT 1 FROM changes c WHERE c.id = ?1 AND c.status = 'monitoring')))
           AND NOT EXISTS (SELECT 1 FROM changes c WHERE c.id = ?1 AND c.status IN ('rolling_out', 'rolling_back'))",
        params![id, PENDING],
    )?;
    if canceled != 1 {
        return held("Only an unclaimed native rollout that has not started can be canceled.");
    }
    audit(&tx, id, "canceled", actor, &json!({}))?;
    tx.commit()?;
    Ok(Mutation::Canceled)
}

fn held(reason: &'static str) -> Result<Mutation, Error> {
    Ok(Mutation::Held { reason })
}

pub fn snapshot(db: &Connection) -> Result<Value, Error> {
    let staged = list_changes(db, true)?;
    let canaries = list_changes(db, false)?;
    let mut statement = db.prepare(
        "SELECT s.id, s.status, s.not_before, s.lease_until, s.data,
                json_extract(c.data, '$.title'), json_extract(prerequisite.data, '$.title'),
                prerequisite.status, prerequisite_schedule.status, c.status
         FROM rollout_schedules s LEFT JOIN changes c ON c.id = s.id
         LEFT JOIN changes prerequisite ON prerequisite.id = json_extract(s.data, '$.canary')
         LEFT JOIN rollout_schedules prerequisite_schedule ON prerequisite_schedule.id = prerequisite.id
         ORDER BY CASE WHEN s.status IN ('scheduled','rust_scheduled','rust_placed_scheduled') THEN 0 ELSE 1 END, s.not_before, s.id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut schedules = Vec::new();
    for (
        id,
        status,
        not_before,
        lease_until,
        raw,
        title,
        canary_title,
        mut canary_status,
        canary_schedule_status,
        change_status,
    ) in rows
    {
        let data: Value = serde_json::from_str(&raw)?;
        let native = data["native"] == true;
        if native
            && matches!(status.as_str(), PENDING | PLACED_PENDING)
            && let Some(canary) = data["canary"].as_str()
            && canary_status.as_deref() == Some("deployed")
            && !canary_verified(db, canary)?
        {
            canary_status = Some("unverified".to_owned());
        }
        let can_cancel = native
            && (matches!(status.as_str(), PENDING | PLACED_PENDING)
                || (status == "failed" && change_status.as_deref() == Some("monitoring")))
            && lease_until == 0
            && !matches!(
                change_status.as_deref(),
                Some("rolling_out" | "rolling_back")
            );
        schedules.push(json!({
            "id":id, "status": display_status(&status), "not_before":not_before,
            "lease_until":lease_until, "title":title, "canary":data["canary"], "canary_title":canary_title,
            "canary_status":canary_status, "canary_schedule_status":canary_schedule_status.as_deref().map(display_status),
            "context":data["context"], "service":data["service"], "last_error":data["last_error"],"retry_at":data["retry_at"],
            "docker_daemon_id":data["target"]["daemon_id"],"worker_installation":data["worker_installation"],
            "can_cancel":can_cancel, "native":native,"window":data["window"],
            "window_occurrence":schedule_occurrence(&data, &status),
        }));
    }
    Ok(
        json!({"staged":staged,"canaries":canaries,"rollouts":schedules,"rollout_available":true,
        "rollout_scheduler":crate::queue::scheduler::latest_sqlite(db,"rollout-scheduler")?,
        "rollout_placement":placed::settings(&crate::database::read::Connection::Sqlite(db))?}),
    )
}

fn list_changes(db: &Connection, staged: bool) -> Result<Vec<Value>, Error> {
    let mut stmt = db.prepare(
        "SELECT c.id, c.strategy, c.status, json_extract(c.data, '$.title'), a.name
         FROM changes c LEFT JOIN assets a ON a.id = c.asset_id LEFT JOIN rollout_schedules s ON s.id = c.id
         WHERE c.strategy NOT IN ('standalone-binary','iac-image')
           AND json_extract(c.data, '$.candidate_image') LIKE 'sha256:%'
           AND json_extract(c.data, '$.staged_kubernetes_target') IS NULL
           AND CASE WHEN ?1 THEN c.status = 'monitoring' AND (s.id IS NULL OR (s.status='canceled' AND s.lease_until=0))
                    ELSE c.status = 'deployed'
                        OR (c.status IN ('monitoring','rolling_out') AND s.status IN ('rust_scheduled','rust_placed_scheduled') AND json_extract(s.data, '$.native') = 1) END
         ORDER BY c.created_at DESC, c.id",
    )?;
    let mut rows = Vec::new();
    let mut selected = stmt.query([staged])?;
    while let Some(row) = selected.next()? {
        let id: String = row.get(0)?;
        let status: String = row.get(2)?;
        if status != "deployed" || canary_verified(db, &id)? {
            rows.push(json!({
                "id":id,"strategy":row.get::<_, String>(1)?,"status":status,
                "title":row.get::<_, Option<String>>(3)?,"asset_name":row.get::<_, Option<String>>(4)?,
            }));
        }
    }
    Ok(rows)
}

fn display_status(status: &str) -> &str {
    if matches!(status, PENDING | PLACED_PENDING) {
        "scheduled"
    } else {
        status
    }
}

fn change(db: &Connection, id: &str) -> rusqlite::Result<Option<(String, String)>> {
    db.query_row(
        "SELECT status, data FROM changes WHERE id = ?1",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
}

fn canary_pending(db: &Connection, id: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes c JOIN rollout_schedules s ON s.id = c.id
          WHERE c.id = ?1 AND c.strategy NOT IN ('standalone-binary','iac-image')
            AND c.status IN ('monitoring','rolling_out') AND s.status IN (?2,'rust_placed_scheduled') AND json_extract(s.data, '$.native') = 1)",
        params![id, PENDING],
        |row| row.get(0),
    )
}

fn canary_verified(db: &Connection, id: &str) -> Result<bool, Error> {
    let data = db.query_row(
        "SELECT data FROM changes WHERE id = ?1 AND status = 'deployed' AND strategy NOT IN ('standalone-binary','iac-image')",
        [id],
        |row| row.get::<_, String>(0),
    ).optional()?;
    let Some(data) = data else { return Ok(false) };
    let data: Value = serde_json::from_str(&data)?;
    let Some(image) = data["candidate_image"]
        .as_str()
        .filter(|image| image_id(image))
    else {
        return Ok(false);
    };
    let Some(deployed_at) = data["deployed_at"]
        .as_str()
        .filter(|value| !value.is_empty())
    else {
        return Ok(false);
    };
    let latest = db
        .query_row(
            "SELECT data FROM audit WHERE change_id = ?1 AND kind = 'check' AND created_at >= ?2
          AND json_extract(data, '$.label') = 'Running Docker image' ORDER BY id DESC LIMIT 1",
            params![id, deployed_at],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if let Some(latest) = latest {
        let record: Value = serde_json::from_str(&latest)?;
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
    // Older controlled Docker rollouts persisted the successful health observation in their transition.
    let pair = &data["rollout"];
    if !pair["previous"].as_str().is_some_and(container_id)
        || !pair["replacement"].as_str().is_some_and(container_id)
        || pair["previous"] == pair["replacement"]
    {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM audit WHERE change_id = ?1 AND kind = 'transition' AND created_at >= ?2
                AND json_extract(data, '$.to') = 'deployed'
                AND json_extract(data, '$.note') = 'Replacement healthy at the approved digest. Previous container retained for rollback.')",
        params![id, deployed_at],
        |row| row.get(0),
    )?)
}

fn canary_ready(db: &Connection, schedule: &Schedule) -> Result<bool, Error> {
    match schedule.canary.as_deref() {
        Some(id) => canary_verified(db, id),
        None => Ok(true),
    }
}

pub fn run_due(db: &mut Connection) -> Result<BTreeMap<String, String>, Error> {
    let (outcomes, note) = run_due_batch(db, MAX_BATCH, None)?;
    if note == Some(DOCKER_UNAVAILABLE) {
        return Err(DOCKER_UNAVAILABLE.into());
    }
    Ok(outcomes)
}

pub(crate) fn run_worker(db: &mut Connection, installation: Option<&str>) -> Result<Value, Error> {
    let (outcomes, note) = run_due_batch(db, 1, installation)?;
    Ok(json!({"counts":{"total":outcomes.len()},"note":note}))
}

fn run_due_batch(
    db: &mut Connection,
    limit: usize,
    installation: Option<&str>,
) -> Result<(BTreeMap<String, String>, Option<&'static str>), Error> {
    let mut outcomes = BTreeMap::new();
    let now = epoch()?;
    if let Some(installation) = installation {
        for _ in 0..limit {
            let Some(claim) = claim_route(db, None, Some(installation), epoch()?)? else {
                break;
            };
            let outcome = run_claim(db, &claim)?;
            if let Some((id, status)) = finish(db, claim, outcome, epoch()?)? {
                outcomes.insert(id, status.to_owned());
            }
        }
        if !outcomes.is_empty() {
            return Ok((outcomes, None));
        }
    }
    let due: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM rollout_schedules WHERE status = ?1 AND lease_until <= ?2 AND not_before <= ?2
          AND json_extract(data, '$.native') = 1 AND COALESCE(json_extract(data, '$.retry_at'), 0) <= ?2)",
        params![PENDING, now],
        |row| row.get(0),
    )?;
    if !due {
        return Ok((outcomes, None));
    }
    let Ok((context, daemon)) = rollout::current_context_and_daemon() else {
        return Ok((outcomes, Some(DOCKER_UNAVAILABLE)));
    };
    for _ in 0..limit {
        let Some(claim) = claim_next(db, &context, daemon.as_deref(), epoch()?)? else {
            break;
        };
        let outcome = run_claim(db, &claim)?;
        if let Some(final_state) = finish(db, claim, outcome, epoch()?)? {
            let failed = final_state.1 == "failed";
            outcomes.insert(final_state.0, final_state.1.to_owned());
            if failed {
                break;
            }
        }
    }
    let note = outcomes.is_empty().then_some(NO_MATCH);
    Ok((outcomes, note))
}

fn claim_next(
    db: &mut Connection,
    context: &str,
    daemon: Option<&str>,
    now: i64,
) -> Result<Option<Claim>, Error> {
    claim_route(db, Some((context, daemon)), None, now)
}

fn claim_route(
    db: &mut Connection,
    local: Option<(&str, Option<&str>)>,
    installation: Option<&str>,
    now: i64,
) -> Result<Option<Claim>, Error> {
    let (context, daemon) = local.unwrap_or_default();
    let pending = if installation.is_some() {
        PLACED_PENDING
    } else {
        PENDING
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let selected = {
        let mut stmt = tx.prepare(
            "SELECT s.id, s.data FROM rollout_schedules s LEFT JOIN changes c ON c.id = s.id
             WHERE s.status = ?1 AND s.not_before <= ?2 AND s.lease_until <= ?2
               AND json_extract(s.data, '$.native') = 1
               AND ((?5 IS NULL AND json_extract(s.data, '$.context') = ?3
                    AND (json_extract(s.data, '$.target.daemon_id') IS NULL OR json_extract(s.data, '$.target.daemon_id') = ?4))
                    OR (?5 IS NOT NULL AND json_extract(s.data, '$.worker_installation') = ?5
                        AND json_extract(s.data, '$.target.daemon_id') IS NOT NULL
                        AND json_extract(s.data, '$.target.host') IS NOT NULL))
               AND COALESCE(json_extract(s.data, '$.retry_at'), 0) <= ?2
               AND (json_extract(s.data, '$.window') IS NOT NULL OR json_extract(s.data, '$.canary') IS NULL OR c.status = 'deployed'
                    OR EXISTS(SELECT 1 FROM changes prerequisite
                        WHERE prerequisite.id = json_extract(s.data, '$.canary') AND prerequisite.status = 'deployed'))
             ORDER BY s.not_before, s.id",
        )?;
        let mut rows = stmt.query(params![pending, now, context, daemon, installation])?;
        let mut candidate = None;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let raw: String = row.get(1)?;
            let Ok(schedule) = serde_json::from_str::<Schedule>(&raw) else {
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
            let status = change(&tx, &id)?.map(|(status, _)| status);
            if window_hold(&schedule, status.as_deref(), now).is_some()
                || canary_ready(&tx, &schedule)?
                || completed(&tx, &id, &schedule)?
            {
                candidate = Some((id, raw, schedule));
                break;
            }
        }
        candidate
    };
    let Some((id, previous, mut schedule)) = selected else {
        return Ok(None);
    };
    if !already_started(
        change(&tx, &id)?
            .as_ref()
            .map(|(status, _)| status.as_str()),
    ) {
        schedule.dispatch_window = json!(window::state(&schedule.window, now).occurrence());
    }
    schedule.token = Some(random()?);
    schedule.retry_at = None;
    let raw = serde_json::to_string(&schedule)?;
    let lease_until = now + LEASE_SECONDS;
    let updated = tx.execute(
        "UPDATE rollout_schedules SET data = ?2, lease_until = ?3
         WHERE id = ?1 AND status = ?4 AND data = ?5 AND lease_until <= ?6 AND not_before <= ?6",
        params![id, raw, lease_until, pending, previous, now],
    )?;
    if updated != 1 {
        return Ok(None);
    }
    tx.commit()?;
    Ok(Some(Claim {
        id,
        schedule,
        lease_until,
        raw,
    }))
}

impl Claim {
    fn owned(&self, db: &Connection, now: i64) -> rusqlite::Result<bool> {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM rollout_schedules WHERE id = ?1 AND data = ?2
               AND status = ?3 AND lease_until = ?4 AND lease_until > ?5)",
            params![
                self.id,
                self.raw,
                self.schedule.pending_status(),
                self.lease_until,
                now
            ],
            |row| row.get(0),
        )
    }

    fn permitted(&self, db: &Connection, now: i64) -> Result<bool, Error> {
        let status = change(db, &self.id)?.map(|(status, _)| status);
        Ok(self.owned(db, now)?
            && self
                .schedule
                .route_current(&crate::database::read::Connection::Sqlite(db), false)?
            && self.schedule.stage_matches(|| {
                Ok(crate::deployment::load_stage_at(
                    db,
                    &self.id,
                    status.as_deref().unwrap_or_default(),
                )?
                .ok())
            })?
            && window_hold(&self.schedule, status.as_deref(), now).is_none()
            && canary_ready(db, &self.schedule)?)
    }
}

fn completed(db: &Connection, id: &str, schedule: &Schedule) -> Result<bool, Error> {
    let Some((status, raw)) = change(db, id)? else {
        return Ok(false);
    };
    if status != "deployed" {
        return Ok(false);
    }
    let data: Value = serde_json::from_str(&raw)?;
    Ok(schedule.matches_evidence(&data["rollout"])
        && schedule
            .stage_matches(|| Ok(crate::deployment::load_stage_at(db, id, "deployed")?.ok()))?
        && canary_verified(db, id)?)
}

fn run_claim(db: &mut Connection, claim: &Claim) -> Result<rollout::ResultState, Error> {
    if completed(db, &claim.id, &claim.schedule)? {
        return Ok(rollout::ResultState::Deployed);
    }
    if let Some((status, _)) = change(db, &claim.id)?
        && status == "deployed"
    {
        return Ok(rollout::ResultState::Held {
            reason: "The change's runtime evidence does not match the recorded rollout pair.",
        });
    }
    if let Some((_, reason)) = window_hold(
        &claim.schedule,
        change(db, &claim.id)?
            .as_ref()
            .map(|(status, _)| status.as_str()),
        epoch()?,
    ) {
        return Ok(rollout::ResultState::Held { reason });
    }
    if !claim
        .schedule
        .route_current(&crate::database::read::Connection::Sqlite(db), false)?
    {
        return Ok(rollout::ResultState::Held {
            reason: "The saved Docker host assignment changed after scheduling.",
        });
    }
    if !claim.schedule.stage_matches(|| {
        let status = change(db, &claim.id)?
            .map(|(status, _)| status)
            .unwrap_or_default();
        Ok(crate::deployment::load_stage_at(db, &claim.id, &status)?.ok())
    })? {
        return Ok(rollout::ResultState::Held {
            reason: "The staged approval or image scan changed after scheduling.",
        });
    }
    Ok(rollout::deploy_guarded(
        db,
        &claim.id,
        [&claim.schedule.previous, &claim.schedule.replacement],
        claim.schedule.target.as_ref(),
        |db| claim.permitted(db, epoch()?),
    )
    .unwrap_or(rollout::ResultState::Held {
        reason: "The rollout was interrupted. Check the Docker service and change status.",
    }))
}

fn finish(
    db: &mut Connection,
    claim: Claim,
    result: rollout::ResultState,
    now: i64,
) -> Result<Option<(String, &'static str)>, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !claim.owned(&tx, now)? {
        return Ok(None);
    }
    let status = change(&tx, &claim.id)?.map(|(status, _)| status);
    let mut schedule = claim.schedule;
    schedule.token = None;
    let pending = schedule.pending_status();
    let (state, result_message) = match result {
        rollout::ResultState::Deployed if completed(&tx, &claim.id, &schedule)? => {
            ("deployed", None)
        }
        rollout::ResultState::Held { .. }
            if window_hold(&schedule, status.as_deref(), now).is_some() =>
        {
            finish_window_hold(&mut schedule, status.as_deref(), now)
        }
        rollout::ResultState::Held { reason } if status.as_deref() == Some("rolling_out") => {
            schedule.retry_at = Some(now + RETRY_SECONDS);
            (PENDING, Some(reason))
        }
        rollout::ResultState::Held { reason } => {
            if !canary_ready(&tx, &schedule)? {
                schedule.retry_at = Some(now + RETRY_SECONDS);
                (PENDING, Some(reason))
            } else {
                ("failed", Some(reason))
            }
        }
        _ => (
            "failed",
            Some("The rollout did not provide verified matching runtime evidence."),
        ),
    };
    let state = if state == PENDING { pending } else { state };
    schedule.last_error = result_message.map(str::to_owned);
    let updated = tx.execute(
        "UPDATE rollout_schedules SET status = ?2, lease_until = 0, data = ?3
         WHERE id = ?1 AND status = ?4 AND data = ?5 AND lease_until = ?6",
        params![
            claim.id,
            state,
            serde_json::to_string(&schedule)?,
            pending,
            claim.raw,
            claim.lease_until
        ],
    )?;
    if updated != 1 {
        return Ok(None);
    }
    let result = if state == pending { "retry" } else { state };
    audit(
        &tx,
        &claim.id,
        result,
        "Scheduler",
        &json!({"note":result_message,"window":schedule.window,"dispatch_window":schedule.dispatch_window,"worker_installation":schedule.worker_installation,"docker_daemon_id":schedule.target.as_ref().and_then(|target| target.daemon_id.as_deref())}),
    )?;
    tx.commit()?;
    Ok(Some((claim.id, result)))
}

fn change_id(id: &str) -> bool {
    id.len() == 24 && lowercase_hex(id)
}

fn container_id(id: &str) -> bool {
    id.len() == 64 && lowercase_hex(id)
}

fn image_id(image: &str) -> bool {
    image.strip_prefix("sha256:").is_some_and(container_id)
}

fn lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn random() -> Result<String, Error> {
    let mut bytes = [0; 12];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bytes.iter().map(|value| format!("{value:02x}")).collect())
}

fn epoch() -> Result<i64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

fn audit(
    db: &Connection,
    id: &str,
    action: &str,
    actor: &str,
    details: &Value,
) -> Result<(), Error> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros();
    let event = format!("{stamp:020}-{}", random()?);
    db.execute(
        "INSERT INTO audit (id, change_id, kind, created_at, data)
         VALUES (?1, ?2, 'rollout_schedule', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), ?3)",
        params![
            event,
            id,
            json!({"status":action,"actor":actor,"details":details}).to_string()
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANGE: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";
    const CANARY: &str = "bbbbbbbbbbbbbbbbbbbbbbbb";
    const LEGACY: &str = "cccccccccccccccccccccccc";
    const IMAGE: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const STAMP: &str = "2026-12-01T10:00:00+00:00";

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        db
    }

    fn schedule(db: &Connection, id: &str, status: &str, native: bool, canary: Option<&str>) {
        let entry = Schedule {
            native,
            previous: "a".repeat(64),
            replacement: "b".repeat(64),
            context: "default".to_owned(),
            service: "service".to_owned(),
            canary: canary.map(str::to_owned),
            target: None,
            worker_installation: None,
            placement: None,
            staged_evidence: None,
            token: None,
            retry_at: None,
            last_error: None,
            window: Value::Null,
            dispatch_window: Value::Null,
        };
        db.execute(
            "INSERT INTO rollout_schedules VALUES (?1, 100, 0, ?2, ?3)",
            params![id, status, serde_json::to_string(&entry).unwrap()],
        )
        .unwrap();
    }

    fn put_change(db: &Connection, id: &str, status: &str) {
        let data = json!({
            "candidate_image":IMAGE, "deployed_at":STAMP,
            "rollout":{"previous":"a".repeat(64),"replacement":"b".repeat(64),"context":"default","service":"service"},
        });
        db.execute(
            "INSERT INTO changes (id,asset_id,finding_id,status,created_at,strategy,data)
             VALUES (?1,'repo','finding',?2,?3,'composer',?4)
             ON CONFLICT(id) DO UPDATE SET status=excluded.status, data=excluded.data",
            params![id, status, STAMP, data.to_string()],
        )
        .unwrap();
    }

    fn evidence(db: &Connection, id: &str, image: &str) {
        db.execute(
            "INSERT INTO audit VALUES (?1,?2,?3,'check',?4)",
            params![
                format!("event-{id}"), id, STAMP,
                json!({"label":"Running Docker image","passed":true,"observed_image":image,"health":"healthy"}).to_string(),
            ],
        ).unwrap();
    }

    #[test]
    fn maintenance_window_defers_canary_holds_and_in_progress_rollouts_can_finish() {
        let mut db = db();
        let week = 7 * 24 * 60 * 60;
        put_change(&db, CHANGE, "monitoring");
        put_change(&db, CANARY, "monitoring");
        schedule(&db, CHANGE, PENDING, true, Some(CANARY));
        db.execute(
            "UPDATE rollout_schedules SET data=json_set(data,'$.window',json(?2)) WHERE id=?1",
            params![
                CHANGE,
                json!({"starts_at":100,"ends_at":200,"repeat_weeks":1}).to_string()
            ],
        )
        .unwrap();
        assert!(claim_next(&mut db, "default", None, 150).unwrap().is_none());
        let after_close = claim_next(&mut db, "default", None, 200).unwrap().unwrap();
        let (_, note) = window_hold(&after_close.schedule, Some("monitoring"), 200).unwrap();
        assert_eq!(
            finish(
                &mut db,
                after_close,
                rollout::ResultState::Held { reason: note },
                200
            )
            .unwrap()
            .unwrap()
            .1,
            "retry"
        );
        assert!(
            claim_next(&mut db, "default", None, 99 + week)
                .unwrap()
                .is_none()
        );

        // The outstanding canary still blocks the repeat but cannot prevent final expiry.
        assert!(
            claim_next(&mut db, "default", None, 150 + week)
                .unwrap()
                .is_none()
        );
        let final_close = claim_next(&mut db, "default", None, 200 + week)
            .unwrap()
            .unwrap();
        assert!(window_hold(&final_close.schedule, Some("rolling_out"), 200 + week).is_none());
        let (_, note) = window_hold(&final_close.schedule, Some("monitoring"), 200 + week).unwrap();
        assert_eq!(
            finish(
                &mut db,
                final_close,
                rollout::ResultState::Held { reason: note },
                200 + week
            )
            .unwrap()
            .unwrap()
            .1,
            "failed"
        );
        assert!(
            claim_next(&mut db, "default", None, 201 + week)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn timestamps_require_a_valid_explicit_offset() {
        let db = db();
        assert_eq!(
            parse_timestamp(&db, "2024-02-29T11:23:59+01:00").unwrap(),
            parse_timestamp(&db, "2024-02-29T10:23:59Z").unwrap(),
        );
        assert!(
            parse_timestamp(&db, "2024-02-29T10:23:59Z")
                .unwrap()
                .is_some()
        );
        for malformed in [
            "2025-02-29T10:23:59Z",
            "2024-02-30T10:23:59Z",
            "2024-02-29 10:23:59Z",
            "2024-02-29T10:23:59",
            "2024-02-29T24:23:59Z",
            "2024-02-29T10:23:59+00:60",
            "2024-02-29T10:23:59+24:00",
        ] {
            assert_eq!(
                parse_timestamp(&db, malformed).unwrap(),
                None,
                "{malformed}"
            );
        }
    }

    #[test]
    fn imported_schedules_are_visible_but_never_claimed_or_canceled() {
        let mut db = db();
        schedule(&db, LEGACY, "scheduled", false, None);
        schedule(&db, CHANGE, PENDING, true, None);
        let rows = snapshot(&db).unwrap()["rollouts"]
            .as_array()
            .unwrap()
            .clone();
        assert!(rows.iter().any(|row| row["id"] == LEGACY
            && row["status"] == "scheduled"
            && row["can_cancel"] == false));
        assert!(rows.iter().any(|row| row["id"] == CHANGE
            && row["status"] == "scheduled"
            && row["can_cancel"] == true));
        assert!(matches!(
            cancel(&mut db, LEGACY).unwrap(),
            Mutation::Held { .. }
        ));
        assert_eq!(cancel(&mut db, CHANGE).unwrap(), Mutation::Canceled);
        assert!(claim_next(&mut db, "default", None, 100).unwrap().is_none());
    }

    #[test]
    fn canary_needs_matching_health_evidence_and_is_rechecked_after_claim() {
        let mut db = db();
        put_change(&db, CHANGE, "monitoring");
        put_change(&db, CANARY, "deployed");
        schedule(&db, CHANGE, PENDING, true, Some(CANARY));
        assert!(claim_next(&mut db, "default", None, 100).unwrap().is_none());
        evidence(&db, CANARY, &format!("sha256:{}", "e".repeat(64)));
        assert!(claim_next(&mut db, "default", None, 100).unwrap().is_none());
        db.execute(
            "UPDATE audit SET data = json_set(data, '$.observed_image', ?1)",
            [IMAGE],
        )
        .unwrap();
        let lease = claim_next(&mut db, "default", None, 100).unwrap().unwrap();
        assert!(lease.permitted(&db, 101).unwrap());
        put_change(&db, CANARY, "rolling_back");
        assert!(!lease.permitted(&db, 101).unwrap());
        assert!(matches!(
            cancel(&mut db, CHANGE).unwrap(),
            Mutation::Held { .. }
        ));
    }

    #[test]
    fn expired_claim_cannot_overwrite_replacement_claim_or_verified_state() {
        let mut db = db();
        put_change(&db, CHANGE, "monitoring");
        schedule(&db, CHANGE, PENDING, true, None);
        let old = claim_next(&mut db, "default", None, 100).unwrap().unwrap();
        let current = claim_next(&mut db, "default", None, old.lease_until)
            .unwrap()
            .unwrap();
        assert!(!old.permitted(&db, current.lease_until - 1).unwrap());
        assert!(
            finish(
                &mut db,
                old,
                rollout::ResultState::Deployed,
                current.lease_until - 1
            )
            .unwrap()
            .is_none()
        );
        put_change(&db, CHANGE, "deployed");
        evidence(&db, CHANGE, IMAGE);
        assert_eq!(
            finish(
                &mut db,
                current,
                rollout::ResultState::Deployed,
                100 + LEASE_SECONDS + 1
            )
            .unwrap(),
            Some((CHANGE.to_owned(), "deployed")),
        );
    }

    #[test]
    fn a_pinned_schedule_requires_evidence_from_the_recorded_docker_endpoint() {
        let mut db = db();
        put_change(&db, CHANGE, "deployed");
        evidence(&db, CHANGE, IMAGE);
        schedule(&db, CHANGE, PENDING, true, None);
        let target = rollout::Target {
            context: "default".to_owned(),
            host: "unix:///var/run/docker.sock".to_owned(),
            daemon_id: Some("example-daemon".to_owned()),
            service: "service".to_owned(),
            previous: "a".repeat(64),
            replacement: "b".repeat(64),
            rollback_image: format!("sha256:{}", "a".repeat(64)),
            candidate_image: IMAGE.to_owned(),
        };
        db.execute(
            "UPDATE rollout_schedules SET data=json_set(data,'$.target',json(?1)) WHERE id=?2",
            params![serde_json::to_string(&target).unwrap(), CHANGE],
        )
        .unwrap();
        assert!(claim_next(&mut db, "default", None, 100).unwrap().is_none());
        assert!(
            claim_next(&mut db, "default", Some("other-daemon"), 100)
                .unwrap()
                .is_none()
        );
        let claim = claim_next(&mut db, "default", target.daemon_id.as_deref(), 100)
            .unwrap()
            .unwrap();
        let mut wrong_endpoint = target.clone();
        wrong_endpoint.host = "unix:///run/other/docker.sock".to_owned();
        let mut wrong_daemon = target.clone();
        wrong_daemon.daemon_id = Some("different-daemon".to_owned());
        for (observed, expected) in [
            (wrong_endpoint, false),
            (wrong_daemon, false),
            (target, true),
        ] {
            db.execute(
                "UPDATE changes SET data=json_set(data,'$.rollout',json(?1)) WHERE id=?2",
                params![serde_json::to_string(&observed).unwrap(), CHANGE],
            )
            .unwrap();
            assert_eq!(completed(&db, CHANGE, &claim.schedule).unwrap(), expected);
        }
    }

    #[test]
    fn canceling_a_claimed_target_check_fences_its_worker() {
        let mut db = db();
        put_change(&db, CHANGE, "monitoring");
        let queue = "worker-installation:fixture";
        let at = epoch().unwrap();
        let id = crate::queue::enqueue(&db, queue, placed::KIND, &json!({"change_id":CHANGE}), at)
            .unwrap();
        let claimed = crate::queue::claim(&mut db, queue, at, 60)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, id);
        assert_eq!(
            cancel_as(&mut db, CHANGE, "fixture-admin").unwrap(),
            Mutation::Canceled
        );
        assert!(!claimed.complete(&db, at).unwrap());
        assert!(
            crate::queue::claim(&mut db, queue, at, 60)
                .unwrap()
                .is_none()
        );
        let details: String = db
            .query_row(
                "SELECT data FROM audit WHERE change_id=?1 AND kind='rollout_schedule'",
                [CHANGE],
                |row| row.get(0),
            )
            .unwrap();
        let details: Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["actor"], "fixture-admin");
        assert_eq!(details["details"]["target_check_job"], id);
    }

    #[test]
    fn placed_schedule_claim_and_retry_require_the_assigned_worker() {
        let mut db = db();
        put_change(&db, CHANGE, "rolling_out");
        schedule(&db, CHANGE, PLACED_PENDING, true, None);
        let owner = "a".repeat(32);
        let other = "b".repeat(32);
        let target = rollout::Target {
            context: "fixture".into(),
            host: "unix:///var/run/docker.sock".into(),
            daemon_id: Some("fixture-daemon".into()),
            service: "fixture".into(),
            previous: "a".repeat(64),
            replacement: "b".repeat(64),
            rollback_image: format!("sha256:{}", "c".repeat(64)),
            candidate_image: IMAGE.to_owned(),
        };
        db.execute(
            "UPDATE rollout_schedules SET data=json_set(data,'$.worker_installation',?2,'$.target',json(?3)) WHERE id=?1",
            params![CHANGE, owner, serde_json::to_string(&target).unwrap()],
        ).unwrap();
        assert!(
            claim_next(&mut db, "default", Some("fixture-daemon"), 100)
                .unwrap()
                .is_none()
        );
        assert!(
            claim_route(&mut db, None, Some(&other), 100)
                .unwrap()
                .is_none()
        );
        let claim = claim_route(&mut db, None, Some(&owner), 100)
            .unwrap()
            .unwrap();
        assert!(claim.owned(&db, 101).unwrap());
        assert_eq!(
            finish(
                &mut db,
                claim,
                rollout::ResultState::Held {
                    reason: "Retry fixture"
                },
                101
            )
            .unwrap(),
            Some((CHANGE.to_owned(), "retry")),
        );
        assert!(
            claim_route(&mut db, None, Some(&other), 161)
                .unwrap()
                .is_none()
        );
        assert!(
            claim_route(&mut db, None, Some(&owner), 161)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn interrupted_rollout_retries_without_permitting_cancellation() {
        let mut db = db();
        put_change(&db, CHANGE, "rolling_out");
        schedule(&db, CHANGE, PENDING, true, None);
        let active = claim_next(&mut db, "default", None, 100).unwrap().unwrap();
        assert_eq!(
            finish(
                &mut db,
                active,
                rollout::ResultState::Held {
                    reason: "Retryable health wait."
                },
                101,
            )
            .unwrap(),
            Some((CHANGE.to_owned(), "retry")),
        );
        assert!(matches!(
            cancel(&mut db, CHANGE).unwrap(),
            Mutation::Held { .. }
        ));
        assert!(claim_next(&mut db, "default", None, 160).unwrap().is_none());
        assert!(claim_next(&mut db, "default", None, 161).unwrap().is_some());
    }
}
