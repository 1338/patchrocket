use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::deployment::{Error, rollout};

pub(crate) mod postgres;

const PENDING: &str = "rust_scheduled";
const LEASE_SECONDS: i64 = 900;
const RETRY_SECONDS: i64 = 60;
const MAX_BATCH: usize = 5;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Mutation {
    Scheduled,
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
    token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
}

struct Claim {
    id: String,
    schedule: Schedule,
    lease_until: i64,
    raw: String,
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
    let Some((previous, replacement, context, service)) =
        rollout::preview(db, id, previous, replacement)?
    else {
        return held(
            "Choose distinct matching service containers with the staged replacement digest.",
        );
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if change(&tx, id)? != Some((before_status, before_data)) {
        return held("The staged change advanced while confirming the rollout targets.");
    }
    if let Some(canary) = canary
        && !canary_verified(&tx, canary)?
        && !canary_pending(&tx, canary)?
    {
        return held("Choose a scheduled or runtime-verified canary.");
    }
    let data = Schedule {
        native: true,
        previous,
        replacement,
        canary: canary.map(str::to_owned),
        context,
        service,
        target: None,
        token: None,
        retry_at: None,
        last_error: None,
    };
    let added = tx.execute(
        "INSERT INTO rollout_schedules (id, not_before, lease_until, status, data)
         VALUES (?1, ?2, 0, ?3, ?4) ON CONFLICT (id) DO NOTHING",
        params![id, not_before, PENDING, serde_json::to_string(&data)?],
    )?;
    if added != 1 {
        return held("This change already has a rollout schedule.");
    }
    audit(
        &tx,
        id,
        "scheduled",
        &json!({
            "not_before":not_before, "canary":canary, "context":data.context, "service":data.service,
            "previous":data.previous,"replacement":data.replacement,
        }),
    )?;
    tx.commit()?;
    Ok(Mutation::Scheduled)
}

pub fn cancel(db: &mut Connection, id: &str) -> Result<Mutation, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let canceled = tx.execute(
        "UPDATE rollout_schedules SET status = 'canceled'
         WHERE id = ?1 AND status = ?2 AND lease_until = 0 AND json_extract(data, '$.native') = 1
           AND NOT EXISTS (SELECT 1 FROM changes c WHERE c.id = ?1 AND c.status IN ('rolling_out', 'rolling_back'))",
        params![id, PENDING],
    )?;
    if canceled != 1 {
        return held("Only an unclaimed native rollout that has not started can be canceled.");
    }
    audit(&tx, id, "canceled", &json!({}))?;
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
         ORDER BY CASE WHEN s.status IN ('scheduled','rust_scheduled') THEN 0 ELSE 1 END, s.not_before, s.id",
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
            && status == PENDING
            && let Some(canary) = data["canary"].as_str()
            && canary_status.as_deref() == Some("deployed")
            && !canary_verified(db, canary)?
        {
            canary_status = Some("unverified".to_owned());
        }
        let can_cancel = native
            && status == PENDING
            && lease_until == 0
            && !matches!(
                change_status.as_deref(),
                Some("rolling_out" | "rolling_back")
            );
        schedules.push(json!({
            "id":id, "status": display_status(&status), "not_before":not_before,
            "lease_until":lease_until, "title":title, "canary":data["canary"], "canary_title":canary_title,
            "canary_status":canary_status, "canary_schedule_status":canary_schedule_status.as_deref().map(display_status),
            "context":data["context"], "service":data["service"], "last_error":data["last_error"],
            "can_cancel":can_cancel, "native":native,
        }));
    }
    Ok(json!({"staged":staged,"canaries":canaries,"rollouts":schedules,"rollout_available":true}))
}

fn list_changes(db: &Connection, staged: bool) -> Result<Vec<Value>, Error> {
    let mut stmt = db.prepare(
        "SELECT c.id, c.strategy, c.status, json_extract(c.data, '$.title'), a.name
         FROM changes c LEFT JOIN assets a ON a.id = c.asset_id LEFT JOIN rollout_schedules s ON s.id = c.id
         WHERE c.strategy NOT IN ('standalone-binary','iac-image')
           AND json_extract(c.data, '$.candidate_image') LIKE 'sha256:%'
           AND CASE WHEN ?1 THEN c.status = 'monitoring' AND s.id IS NULL
                    ELSE c.status = 'deployed'
                        OR (c.status IN ('monitoring','rolling_out') AND s.status = 'rust_scheduled' AND json_extract(s.data, '$.native') = 1) END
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
    if status == PENDING {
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
            AND c.status IN ('monitoring','rolling_out') AND s.status = ?2 AND json_extract(s.data, '$.native') = 1)",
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
    run_due_batch(db, MAX_BATCH)
}

pub(crate) fn run_due_batch(
    db: &mut Connection,
    limit: usize,
) -> Result<BTreeMap<String, String>, Error> {
    let mut outcomes = BTreeMap::new();
    let now = epoch()?;
    let due: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM rollout_schedules WHERE status = ?1 AND lease_until <= ?2 AND not_before <= ?2
          AND json_extract(data, '$.native') = 1 AND COALESCE(json_extract(data, '$.retry_at'), 0) <= ?2)",
        params![PENDING, now],
        |row| row.get(0),
    )?;
    if !due {
        return Ok(outcomes);
    }
    let context = rollout::current_context()?;
    for _ in 0..limit {
        let Some(claim) = claim_next(db, &context, epoch()?)? else {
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
    Ok(outcomes)
}

fn claim_next(db: &mut Connection, context: &str, now: i64) -> Result<Option<Claim>, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let selected = {
        let mut stmt = tx.prepare(
            "SELECT s.id, s.data FROM rollout_schedules s LEFT JOIN changes c ON c.id = s.id
             WHERE s.status = ?1 AND s.not_before <= ?2 AND s.lease_until <= ?2
               AND json_extract(s.data, '$.native') = 1 AND json_extract(s.data, '$.context') = ?3
               AND COALESCE(json_extract(s.data, '$.retry_at'), 0) <= ?2
               AND (json_extract(s.data, '$.canary') IS NULL OR c.status = 'deployed'
                    OR EXISTS(SELECT 1 FROM changes prerequisite
                        WHERE prerequisite.id = json_extract(s.data, '$.canary') AND prerequisite.status = 'deployed'))
             ORDER BY s.not_before, s.id",
        )?;
        let mut rows = stmt.query(params![PENDING, now, context])?;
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
            if canary_ready(&tx, &schedule)? || completed(&tx, &id, &schedule)? {
                candidate = Some((id, raw, schedule));
                break;
            }
        }
        candidate
    };
    let Some((id, previous, mut schedule)) = selected else {
        return Ok(None);
    };
    schedule.token = Some(random()?);
    schedule.retry_at = None;
    let raw = serde_json::to_string(&schedule)?;
    let lease_until = now + LEASE_SECONDS;
    let updated = tx.execute(
        "UPDATE rollout_schedules SET data = ?2, lease_until = ?3
         WHERE id = ?1 AND status = ?4 AND data = ?5 AND lease_until <= ?6 AND not_before <= ?6",
        params![id, raw, lease_until, PENDING, previous, now],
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
            params![self.id, self.raw, PENDING, self.lease_until, now],
            |row| row.get(0),
        )
    }

    fn permitted(&self, db: &Connection, now: i64) -> Result<bool, Error> {
        Ok(self.owned(db, now)? && canary_ready(db, &self.schedule)?)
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
    let target = &data["rollout"];
    Ok(target["previous"] == schedule.previous
        && target["replacement"] == schedule.replacement
        && target["context"] == schedule.context
        && target["service"] == schedule.service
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
    Ok(rollout::deploy_guarded(
        db,
        &claim.id,
        &claim.schedule.previous,
        &claim.schedule.replacement,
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
    let (state, result_message) = match result {
        rollout::ResultState::Deployed if completed(&tx, &claim.id, &schedule)? => {
            ("deployed", None)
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
    schedule.last_error = result_message.map(str::to_owned);
    let updated = tx.execute(
        "UPDATE rollout_schedules SET status = ?2, lease_until = 0, data = ?3
         WHERE id = ?1 AND status = ?4 AND data = ?5 AND lease_until = ?6",
        params![
            claim.id,
            state,
            serde_json::to_string(&schedule)?,
            PENDING,
            claim.raw,
            claim.lease_until
        ],
    )?;
    if updated != 1 {
        return Ok(None);
    }
    let result = if state == PENDING { "retry" } else { state };
    audit(&tx, &claim.id, result, &json!({"note":result_message}))?;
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

fn audit(db: &Connection, id: &str, action: &str, details: &Value) -> Result<(), Error> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros();
    let event = format!("{stamp:020}-{}", random()?);
    db.execute(
        "INSERT INTO audit (id, change_id, kind, created_at, data)
         VALUES (?1, ?2, 'rollout_schedule', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), ?3)",
        params![
            event,
            id,
            json!({"status":action,"details":details}).to_string()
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
            token: None,
            retry_at: None,
            last_error: None,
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
        assert!(claim_next(&mut db, "default", 100).unwrap().is_none());
    }

    #[test]
    fn canary_needs_matching_health_evidence_and_is_rechecked_after_claim() {
        let mut db = db();
        put_change(&db, CHANGE, "monitoring");
        put_change(&db, CANARY, "deployed");
        schedule(&db, CHANGE, PENDING, true, Some(CANARY));
        assert!(claim_next(&mut db, "default", 100).unwrap().is_none());
        evidence(&db, CANARY, &format!("sha256:{}", "e".repeat(64)));
        assert!(claim_next(&mut db, "default", 100).unwrap().is_none());
        db.execute(
            "UPDATE audit SET data = json_set(data, '$.observed_image', ?1)",
            [IMAGE],
        )
        .unwrap();
        let lease = claim_next(&mut db, "default", 100).unwrap().unwrap();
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
        let old = claim_next(&mut db, "default", 100).unwrap().unwrap();
        let current = claim_next(&mut db, "default", old.lease_until)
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
    fn interrupted_rollout_retries_without_permitting_cancellation() {
        let mut db = db();
        put_change(&db, CHANGE, "rolling_out");
        schedule(&db, CHANGE, PENDING, true, None);
        let active = claim_next(&mut db, "default", 100).unwrap().unwrap();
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
        assert!(claim_next(&mut db, "default", 160).unwrap().is_none());
        assert!(claim_next(&mut db, "default", 161).unwrap().is_some());
    }
}
