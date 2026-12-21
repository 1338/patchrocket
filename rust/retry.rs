use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{approval::Error, iac_preparation, preparation, queue};

pub(crate) mod postgres;

struct Attempt {
    asset: String,
    finding: String,
    strategy: String,
    data: Value,
}

fn failed(db: &Connection, id: &str) -> Result<Option<Attempt>, Error> {
    let row = db.query_row(
        "SELECT asset_id,finding_id,strategy,data FROM changes WHERE id=?1 AND status='failed'
         AND (strategy IN ('composer','npm','gomod') OR (strategy='iac-image' AND json_extract(data,'$.native_iac_preparation')=1)
           OR (strategy='standalone-binary' AND json_extract(data,'$.native_executable')=1)
           OR (strategy='docker-base' AND json_extract(data,'$.native_docker_base')=1))",
        [id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get::<_, String>(3)?)),
    ).optional()?;
    row.map(|(asset, finding, strategy, raw)| {
        Ok(Attempt {
            asset,
            finding,
            strategy,
            data: serde_json::from_str(&raw)?,
        })
    })
    .transpose()
}

pub fn available(db: &Connection, id: &str) -> Result<bool, Error> {
    Ok(failed(db, id)?.is_some_and(|attempt| attempt.data["plan"].is_object()))
}

pub fn enqueue(tx: &Transaction<'_>, previous: &str, actor: &str) -> Result<Option<String>, Error> {
    let Some(attempt) = failed(tx, previous)? else {
        return Ok(None);
    };
    let id = retry_id(previous);
    if let Some(matches) = tx.query_row(
        "SELECT asset_id=?2 AND finding_id=?3 AND strategy=?4 AND coalesce(json_extract(data,'$.retry_of')=?5,0)
         FROM changes WHERE id=?1",
        params![id,attempt.asset,attempt.finding,attempt.strategy,previous], |row|row.get::<_,bool>(0),
    ).optional()? {
        return Ok(matches.then_some(id));
    }
    let (fresh, job) = match attempt.strategy.as_str() {
        "docker-base" => (
            crate::docker_base::sqlite::retry_data(
                tx,
                &attempt.finding,
                &attempt.asset,
                &attempt.data,
            )?,
            crate::docker_base::KIND,
        ),
        "standalone-binary" => (
            crate::executables::workflow::sqlite::retry_data(tx, &attempt.asset, &attempt.data)?,
            crate::executables::workflow::KIND,
        ),
        "iac-image" => (
            iac_preparation::retry_data(tx, &attempt.finding, &attempt.asset, &attempt.data)?,
            "prepare-iac-image",
        ),
        _ => (
            preparation::retry_data(
                tx,
                &attempt.finding,
                &attempt.asset,
                &attempt.strategy,
                &attempt.data,
            )?,
            "prepare-dependency",
        ),
    };
    let Some(mut data) = fresh else {
        return Ok(None);
    };
    data["retry_of"] = json!(previous);
    let now: i64 = tx.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    tx.execute(
        "INSERT INTO changes (id,asset_id,finding_id,status,created_at,strategy,data)
        VALUES (?1,?2,?3,'queued',strftime('%Y-%m-%dT%H:%M:%S+00:00',?6,'unixepoch'),?4,?5)",
        params![
            id,
            attempt.asset,
            attempt.finding,
            attempt.strategy,
            data.to_string(),
            now
        ],
    )?;
    let mut payload = json!({"id":id});
    let transport = if job == "prepare-iac-image" {
        iac_preparation::place_job(
            &crate::database::read::Connection::Sqlite(tx),
            &attempt.asset,
            &data,
            &mut payload,
            false,
        )?
    } else if matches!(
        job,
        "prepare-dependency" | crate::docker_base::KIND | crate::executables::workflow::KIND
    ) {
        crate::asset_schedules::place_repository_job(
            &crate::database::read::Connection::Sqlite(tx),
            &attempt.asset,
            &mut payload,
            false,
        )?
    } else {
        "jobs".to_owned()
    };
    queue::enqueue(tx, &transport, job, &payload, now)?;
    let mut random = [0u8; 6];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros();
    tx.execute("INSERT INTO audit (id,change_id,kind,created_at,data)
        VALUES (?1,?2,'transition',strftime('%Y-%m-%dT%H:%M:%S+00:00',?4,'unixepoch'),?3)",
        params![format!("{micros:020}-{suffix}"),id,json!({
            "to":"queued","note":"Preparation retried from the recorded candidate inputs.","actor":actor,"retry_of":previous
        }).to_string(),now])?;
    Ok(Some(id))
}

fn retry_id(previous: &str) -> String {
    format!("{:x}", Sha256::digest(previous.as_bytes()))[..24].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Connection, String) {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let asset = json!({"path":"/tmp/source","revision":"a".repeat(40)});
        let finding = json!({"type":"npm","package":"sample","version":"1.0.0","fixed":"1.0.1","advisory":"FIXTURE"});
        db.execute(
            "INSERT INTO assets VALUES ('a','repository','Fixture','time',?1)",
            [asset.to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO findings VALUES ('f','a','Trivy','time',1,?1)",
            [finding.to_string()],
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        let failed = preparation::enqueue(&tx, "f", "operator").unwrap().unwrap();
        tx.execute("DELETE FROM rust_jobs", []).unwrap();
        tx.execute("UPDATE changes SET status='failed',data=json_set(data,'$.patch','old patch','$.patch_sha256','old digest','$.plan.checks',json_array('npm ci')) WHERE id=?1", [&failed]).unwrap();
        tx.commit().unwrap();
        (db, failed)
    }

    #[test]
    fn queues_one_linked_retry_without_copying_candidate_evidence() {
        let (mut db, failed) = fixture();
        let tx = db.transaction().unwrap();
        let next = enqueue(&tx, &failed, "operator").unwrap().unwrap();
        assert_ne!(next, failed);
        assert_eq!(
            enqueue(&tx, &failed, "operator").unwrap(),
            Some(next.clone())
        );
        let raw: String = tx
            .query_row(
                "SELECT data FROM changes WHERE id=?1 AND status='queued'",
                [&next],
                |row| row.get(0),
            )
            .unwrap();
        let data: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(data["retry_of"], failed);
        assert!(data.get("patch").is_none());
        assert!(data.get("patch_sha256").is_none());
        let count: i64 = tx.query_row("SELECT count(*) FROM rust_jobs WHERE kind='prepare-dependency' AND json_extract(payload,'$.id')=?1", [&next], |row|row.get(0)).unwrap();
        assert_eq!(count, 1);
        assert!(available(&tx, &failed).unwrap());
        assert!(!available(&tx, &next).unwrap());
    }

    #[test]
    fn rejects_retry_after_the_recorded_scan_changes() {
        let (mut db, failed) = fixture();
        let tx = db.transaction().unwrap();
        tx.execute(
            "UPDATE assets SET data=json_set(data,'$.revision',?1)",
            ["b".repeat(40)],
        )
        .unwrap();
        assert!(enqueue(&tx, &failed, "operator").unwrap().is_none());
        let count: i64 = tx
            .query_row("SELECT count(*) FROM rust_jobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
}
