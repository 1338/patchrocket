use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use crate::policy::{ApprovalPolicy, IndependentProof};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub enum Outcome {
    Approved { section: &'static str },
    Missing,
    Held(&'static str),
}

pub fn approve(tx: Transaction<'_>, id: &str, actor: &str) -> Result<Outcome, Error> {
    let Some((strategy, status, raw, policy, finding, asset)) = tx
        .query_row(
            "SELECT c.strategy, c.status, c.data, p.data, c.finding_id, c.asset_id FROM changes c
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
        return Ok(Outcome::Held(
            "The Deployment trace changed. Refresh inventory and prepare again.",
        ));
    }
    if let Some(policy) = policy
        && let Some(reason) = policy_hold(&tx, id, &strategy, &data, &policy)?
    {
        return Ok(Outcome::Held(reason));
    }

    let (note, section) = approval_note(&strategy);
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
            json!({"to":"approved","note":note,"actor":actor}).to_string()
        ],
    )?;
    tx.commit()?;
    Ok(Outcome::Approved { section })
}

pub(crate) fn approve_postgres(
    mut tx: postgres::Transaction<'_>,
    id: &str,
    actor: &str,
) -> Result<Outcome, Error> {
    let Some(change) = tx.query_opt(
        "SELECT c.strategy,c.status,c.data,p.data,c.asset_id,c.finding_id FROM changes c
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
        return Ok(Outcome::Held(
            "The Deployment trace changed. Refresh inventory and prepare again.",
        ));
    }

    if let Some(policy) = change.try_get::<_, Option<String>>(3)? {
        let policy: ApprovalPolicy = serde_json::from_str(&policy)?;
        let hold = policy.hold::<Error>(&strategy,data.get("patch_sha256"),|| {
            let proof:Option<String>=tx.query_opt("SELECT data FROM audit WHERE change_id=$1 AND kind='independent' ORDER BY id DESC LIMIT 1",&[&id])?
                .map(|row|row.try_get(0)).transpose()?;
            Ok(proof_for(&data,proof.as_deref())?)
        })?;
        if let Some(hold) = hold {
            return Ok(Outcome::Held(hold.reason));
        }
    }
    let (note, section) = approval_note(&strategy);
    let audit_id = approval_event_id()?;
    let data = json!({"to":"approved","note":note,"actor":actor}).to_string();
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

fn approval_note(strategy: &str) -> (&'static str, &'static str) {
    match strategy {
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
    }
}
