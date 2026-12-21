use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::policy::{ApprovalPolicy, IndependentProof};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub(crate) fn unassigned_pending_count(
    db: &crate::database::read::Connection<'_>,
) -> Result<i64, Error> {
    Ok(db
        .one(
            &format!(
                "SELECT COUNT(*) FROM changes c WHERE c.status='awaiting_approval' AND {} IS NULL",
                crate::assignment::owner_sql("c.id"),
            ),
            &[],
            |row| row.get::<_, i64>(0),
        )?
        .unwrap_or_default())
}

pub(crate) fn pending_wait_starts(
    db: &crate::database::read::Connection<'_>,
    now: i64,
) -> Result<std::collections::BTreeMap<String, Option<i64>>, Error> {
    let destination = db.json_text("a.data", &["to"]);
    let pending = db.query(
        &format!(
            "SELECT c.id, a.created_at FROM changes c
            LEFT JOIN audit a ON a.change_id=c.id AND a.kind='transition'
                AND {destination}='awaiting_approval'
            WHERE c.status='awaiting_approval'"
        ),
        &[],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
    )?;
    let mut latest = std::collections::BTreeMap::<_, Option<i64>>::new();
    for (id, timestamp) in pending {
        let entered = timestamp.as_deref().and_then(crate::read_api::timestamp);
        let last = latest.entry(id).or_default();
        *last = (*last).max(entered);
    }
    for entered in latest.values_mut() {
        *entered = entered.filter(|entered| *entered <= now);
    }
    Ok(latest)
}

pub enum Outcome {
    Approved { section: &'static str },
    Missing,
    Held(&'static str),
}

const POLICY_CHANGED: &str =
    "The repository policy changed. Refresh and review it before approving.";

pub(crate) fn policy_version(policy: Option<&str>, revision: Option<i64>) -> String {
    match policy {
        Some(policy) => format!(
            "{}:{:x}",
            revision.unwrap_or_default(),
            Sha256::digest(policy)
        ),
        None => "default".to_owned(),
    }
}

pub fn approve(tx: Transaction<'_>, id: &str, actor: &str) -> Result<Outcome, Error> {
    approve_reviewed(tx, id, actor, None)
}

pub(crate) fn approve_reviewed(
    tx: Transaction<'_>,
    id: &str,
    actor: &str,
    reviewed_policy: Option<&str>,
) -> Result<Outcome, Error> {
    let Some((strategy, status, raw, policy, finding, asset, revision)) = tx
        .query_row(
            "SELECT c.strategy, c.status, c.data, p.data, c.finding_id, c.asset_id,
                (SELECT CASE WHEN h.data=p.data THEN h.revision END FROM approval_policy_history h
                 WHERE h.repository_id=p.id ORDER BY h.revision DESC LIMIT 1) FROM changes c
         LEFT JOIN approval_policies p ON c.asset_id = p.id WHERE c.id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(Outcome::Missing);
    };
    if let Some(reason) = status_hold(&status) {
        return Ok(Outcome::Held(reason));
    }
    if reviewed_policy.is_some_and(|version| version != policy_version(policy.as_deref(), revision))
    {
        return Ok(Outcome::Held(POLICY_CHANGED));
    }
    let data: Value = serde_json::from_str(&raw)?;
    if strategy == "standalone-binary"
        && data["native_executable"] == true
        && !crate::executables::workflow::sqlite::approval_ready(&tx, id, &asset, &data)?
    {
        return Ok(Outcome::Held(
            "The executable registration or verified artifact changed. Build the candidate again.",
        ));
    }
    if strategy == "iac-image"
        && data["native_iac_preparation"] == true
        && crate::iac_preparation::independent_target(&tx, &finding, &asset, &data)?.is_none()
    {
        return Ok(Outcome::Held(deployment_trace_hold(&data)));
    }
    if let Some(label) = crate::iac_preparation::argo_render_label(&data) {
        let render: Option<String> = tx
            .query_row(
                "SELECT data FROM audit WHERE change_id=?1 AND kind='check'
             AND json_extract(data, '$.label')=?2 ORDER BY created_at DESC,id DESC LIMIT 1",
                [id, label],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(reason) = argo_render_hold(&data, render.as_deref())? {
            return Ok(Outcome::Held(reason));
        }
    }
    if let Some(policy) = &policy
        && let Some(reason) = policy_hold(&tx, id, &strategy, &data, policy)?
    {
        return Ok(Outcome::Held(reason));
    }

    let (note, section) = approval_note(&strategy, &data);
    let audit_id = approval_event_id()?;
    let updated = tx.execute(
        "UPDATE changes SET status = 'approved' WHERE id = ?1 AND status = 'awaiting_approval'",
        [id],
    )?;
    if updated != 1 {
        return Ok(Outcome::Held("The change status advanced before approval."));
    }
    tx.execute(
        "INSERT INTO audit (id, change_id, kind, created_at, data)
         VALUES (?1, ?2, 'transition', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), ?3)",
        params![
            audit_id,
            id,
            approval_record(note, actor, policy.as_deref(), revision, &data)?.to_string()
        ],
    )?;
    tx.commit()?;
    Ok(Outcome::Approved { section })
}

pub(crate) fn approve_postgres(
    mut tx: postgres::Transaction<'_>,
    id: &str,
    actor: &str,
    reviewed_policy: Option<&str>,
) -> Result<Outcome, Error> {
    let Some(change) = tx.query_opt(
        "SELECT c.strategy,c.status,c.data,p.data,c.asset_id,c.finding_id,
            (SELECT CASE WHEN h.data=p.data THEN h.revision END FROM approval_policy_history h
             WHERE h.repository_id=p.id ORDER BY h.revision DESC LIMIT 1) FROM changes c
        LEFT JOIN approval_policies p ON c.asset_id=p.id WHERE c.id=$1 FOR UPDATE OF c",
        &[&id],
    )?
    else {
        return Ok(Outcome::Missing);
    };
    let status: String = change.try_get(1)?;
    if let Some(reason) = status_hold(&status) {
        return Ok(Outcome::Held(reason));
    }
    let policy: Option<String> = change.try_get(3)?;
    let revision: Option<i64> = change.try_get(6)?;
    if reviewed_policy.is_some_and(|version| version != policy_version(policy.as_deref(), revision))
    {
        return Ok(Outcome::Held(POLICY_CHANGED));
    }
    let strategy: String = change.try_get(0)?;
    let data: Value = serde_json::from_str(change.try_get(2)?)?;
    if strategy == "standalone-binary"
        && data["native_executable"] == true
        && !crate::executables::workflow::approval_ready(&mut tx, id, change.try_get(4)?, &data)?
    {
        return Ok(Outcome::Held(
            "The executable registration or verified artifact changed. Prepare a new build.",
        ));
    }

    if strategy == "iac-image"
        && data["native_iac_preparation"] == true
        && crate::iac_preparation::postgres::independent_target(
            &mut tx,
            change.try_get(5)?,
            change.try_get(4)?,
            &data,
        )?
        .is_none()
    {
        return Ok(Outcome::Held(deployment_trace_hold(&data)));
    }
    if let Some(label) = crate::iac_preparation::argo_render_label(&data) {
        let render: Option<String> = tx
            .query_opt(
                "SELECT data FROM audit WHERE change_id=$1 AND kind='check'
             AND data::jsonb->>'label'=$2 ORDER BY created_at DESC,id DESC LIMIT 1",
                &[&id, &label],
            )?
            .map(|row| row.try_get(0))
            .transpose()?;
        if let Some(reason) = argo_render_hold(&data, render.as_deref())? {
            return Ok(Outcome::Held(reason));
        }
    }

    if let Some(policy) = &policy {
        let policy: ApprovalPolicy = serde_json::from_str(policy)?;
        let hold = policy.hold::<Error>(&strategy,data.get("patch_sha256"),|| {
            let proof:Option<String>=tx.query_opt("SELECT data FROM audit WHERE change_id=$1 AND kind='independent' ORDER BY id DESC LIMIT 1",&[&id])?
                .map(|row|row.try_get(0)).transpose()?;
            Ok(proof_for(&data,proof.as_deref())?)
        })?;
        if let Some(hold) = hold {
            return Ok(Outcome::Held(hold.reason));
        }
    }
    let (note, section) = approval_note(&strategy, &data);
    let audit_id = approval_event_id()?;
    let data = approval_record(note, actor, policy.as_deref(), revision, &data)?.to_string();
    let updated = tx.execute(
        "UPDATE changes SET status='approved' WHERE id=$1 AND status='awaiting_approval'",
        &[&id],
    )?;
    if updated != 1 {
        return Ok(Outcome::Held("The change status advanced before approval."));
    }
    tx.execute("INSERT INTO audit (id,change_id,kind,created_at,data)
        VALUES ($1,$2,'transition',to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC','YYYY-MM-DD') || 'T' || to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC','HH24:MI:SS') || '+00:00',$3)",&[&audit_id,&id,&data])?;
    tx.commit()?;
    Ok(Outcome::Approved { section })
}

fn deployment_trace_hold(data: &Value) -> &'static str {
    if data["plan"]["argo_helm_pin"].is_object() {
        "The Argo Helm mapping, source connections, or workload observation changed. Review repository Settings, refresh inventory, and prepare the patch again."
    } else if data["plan"]["argo_kustomize_pin"].is_object() {
        "The Argo Kustomize mapping, source connection, or workload observation changed. Review repository Settings, refresh inventory, and prepare the patch again."
    } else {
        "The Deployment trace changed. Refresh inventory and prepare again."
    }
}

fn argo_render_hold(data: &Value, raw: Option<&str>) -> Result<Option<&'static str>, Error> {
    let check: Value = raw
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null);
    let binding = &data["argo_render_patch_sha256"];
    if data["plan"]["argo_helm_pin"].is_object() && !binding.is_string() {
        return Ok(Some(
            "The Argo Helm patch lacks bound render evidence. Prepare the patch again before approval.",
        ));
    }
    if binding.is_null() && data["argo_render"].is_null() && check["argo_render"].is_null() {
        return Ok(None);
    }
    let bound_patch = binding.as_str().is_some_and(|digest| {
        check["patch_sha256"] == digest
            && data["patch_sha256"] == digest
            && data["patch"]
                .as_str()
                .is_some_and(|patch| format!("{:x}", Sha256::digest(patch.as_bytes())) == digest)
    });
    let matches = check["passed"] == true
        && check["argo_render"].is_object()
        && check["argo_render"] == data["argo_render"]
        && (binding.is_null() && check["patch_sha256"].is_null() || bound_patch);
    Ok((!matches).then_some("The recorded Argo render check differs from this patch. Prepare the patch again before approval."))
}

fn approval_record(
    note: &str,
    actor: &str,
    policy: Option<&str>,
    revision: Option<i64>,
    change: &Value,
) -> serde_json::Result<Value> {
    let mut record = json!({"to":"approved","note":note,"actor":actor});
    if change["plan"]["profile"]["delivery"] == "bundle" {
        record["delivery"] = json!("bundle");
    }
    for key in ["patch_sha256", "binary_sha256"] {
        if let Some(digest) = change[key]
            .as_str()
            .filter(|value| crate::linux_hosts::archives::valid_digest(value))
        {
            record[key] = json!(digest);
        }
    }
    if let Some(policy) = policy {
        let snapshot: Value = serde_json::from_str(policy)?;
        record["policy"] = json!({"revision":revision,"independent":snapshot["independent"]});
    }
    Ok(record)
}

pub(crate) fn proof_for(
    data: &Value,
    raw: Option<&str>,
) -> serde_json::Result<Option<IndependentProof>> {
    let details: Option<Value> = raw.map(serde_json::from_str).transpose()?;
    details
        .filter(|proof| {
            (data["native_executable"] != true
                || (data["binary_sha256"].is_string()
                    && data["binary_sha256"] == proof["binary_sha256"]))
                && (data["native_iac_preparation"] != true
                    || (data["image_verification"].is_object()
                        && data["image_verification"] == proof["image_verification"]))
        })
        .map(serde_json::from_value)
        .transpose()
        .map(Option::flatten)
}

fn status_hold(status: &str) -> Option<&'static str> {
    if matches!(
        status,
        "approved" | "monitoring" | "rolling_out" | "deployed" | "rolling_back" | "rolled_back"
    ) {
        return Some("This change is already approved. Refresh to review the recorded approval.");
    }
    if status != "awaiting_approval" {
        return Some("The change must pass verification before approval.");
    }
    None
}

fn approval_note(strategy: &str, data: &Value) -> (&'static str, &'static str) {
    match strategy {
        "standalone-binary" if data["plan"]["profile"]["delivery"] == "bundle" => (
            "Verified deployment bundle approved for distribution.",
            "binary-bundle",
        ),
        "standalone-binary" => (
            "Verified executable approved for rollout by the local operator.",
            "binary-installation",
        ),
        "iac-image" => (
            "Verified infrastructure image update approved by the local operator.",
            "execution-timeline",
        ),
        _ => (
            "Approved for a controlled build by the local operator.",
            "execution-timeline",
        ),
    }
}

fn approval_event_id() -> Result<String, Error> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let mut random = [0; 6];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    let suffix: String = random.iter().map(|value| format!("{value:02x}")).collect();
    Ok(format!("{:020}-{suffix}", elapsed.as_micros()))
}

pub(crate) fn policy_hold(
    db: &Connection,
    id: &str,
    strategy: &str,
    data: &Value,
    policy: &str,
) -> Result<Option<&'static str>, Error> {
    let policy: ApprovalPolicy = serde_json::from_str(policy)?;
    let hold = policy.hold::<Error>(strategy, data.get("patch_sha256"), || {
        let proof: Option<String> = db.query_row(
            "SELECT data FROM audit WHERE change_id=?1 AND kind='independent' ORDER BY id DESC LIMIT 1",
            [id],
            |row| row.get(0),
        ).optional()?;
        Ok(proof_for(data, proof.as_deref())?)
    })?;
    Ok(hold.map(|hold| hold.reason))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, TransactionBehavior};

    fn approve_fixture(db: &mut Connection) -> Outcome {
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        approve(tx, "c", "operator").unwrap()
    }

    #[test]
    fn commits_approval_with_audit_only_after_matching_proof() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(
            r#"INSERT INTO changes VALUES ('c','r','f','awaiting_approval','time','composer','{"patch_sha256":"digest"}');
               INSERT INTO approval_policies VALUES ('r','{"strategies":["composer"],"independent":true}');
               INSERT INTO approval_policy_history SELECT id, 3, 0, 'administrator', data FROM approval_policies;
               INSERT INTO audit VALUES ('1','c','time','independent','{"passed":true,"patch_sha256":"stale"}');"#,
        ).unwrap();
        assert!(matches!(approve_fixture(&mut db), Outcome::Held(_)));
        db.execute_batch(r#"INSERT INTO audit VALUES ('2','c','time','independent','{"passed":true,"patch_sha256":"digest"}');"#).unwrap();
        assert!(matches!(approve_fixture(&mut db), Outcome::Approved { .. }));
        assert!(matches!(approve_fixture(&mut db), Outcome::Held(_)));
        let record: (String, i64) = db.query_row(
            "SELECT status, (SELECT count(*) FROM audit WHERE kind = 'transition') FROM changes",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(record, ("approved".to_owned(), 1));
        let report = crate::operational_audit::report(
            &crate::database::read::Connection::Sqlite(&db),
            &[("kind".into(), "remediation_approved".into())].into(),
        )
        .unwrap();
        let events = report["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["actor"], "operator");
        assert_eq!(events[0]["target"], "c");
        assert_eq!(
            events[0]["outcome"],
            "Approved · Policy revision 3 · Independent verification required"
        );
        assert!(events[0]["created_at"].as_i64().is_some());
    }
}
