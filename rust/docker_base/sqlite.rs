use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    database::read::{Connection as ReadConnection, Error},
    preparation::event,
    queue::{self, ClaimedJob},
    remote_git,
    worker::now,
};

use super::{
    postgres::{self, Form, Target, build_with, record_build, snapshot_with, text},
    *,
};

pub(crate) fn plan(db: &Connection, finding: &str) -> Result<Option<Target>, Error> {
    postgres::plan_with(&ReadConnection::Sqlite(db), finding)
}

pub(crate) fn verified_overlay_base(
    db: &Connection,
    target: &Target,
) -> Result<Option<String>, Error> {
    postgres::verified_overlay_with(&ReadConnection::Sqlite(db), target)
}

pub(crate) fn enqueue(
    tx: &Transaction<'_>,
    finding: &str,
    form: &Form,
    actor: &str,
) -> Result<Option<String>, Error> {
    let Some(target) = plan(tx, finding)? else {
        return Ok(None);
    };
    let Some(snapshot) = form.snapshot(&target) else {
        return Ok(None);
    };
    let mut existing = tx.prepare(
        "SELECT id,data FROM changes WHERE finding_id=?1 AND asset_id=?2 AND strategy='docker-base'
         AND status IN ('queued','patching','verifying','awaiting_approval','approved','monitoring','deployed')
         AND json_extract(data,'$.native_docker_base')=1 ORDER BY created_at DESC,id DESC",
    )?;
    let rows = existing.query_map(params![finding, target.source.repository], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (id, raw) = row?;
        let data: Value = serde_json::from_str(&raw)?;
        if snapshot
            .as_object()
            .is_some_and(|fields| fields.iter().all(|(key, value)| data[key] == *value))
        {
            return Ok(Some(id));
        }
    }
    let id = crate::connections::random_id()?[..24].to_owned();
    let at = now();
    tx.execute("INSERT INTO changes(id,asset_id,finding_id,status,created_at,strategy,data)
        VALUES (?1,?2,?3,'queued',strftime('%Y-%m-%dT%H:%M:%S+00:00',?5,'unixepoch'),'docker-base',?4)",
        params![id,target.source.repository,finding,snapshot.to_string(),at])?;
    let mut payload = json!({"id":id});
    let transport = crate::asset_schedules::place_repository_job(
        &ReadConnection::Sqlite(tx),
        &target.source.repository,
        &mut payload,
        false,
    )?;
    queue::enqueue(tx, &transport, KIND, &payload, at)?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Docker base-image replacement queued.","actor":actor}),
    )?;
    Ok(Some(id))
}

fn snapshot(
    db: &Connection,
    finding: &str,
    asset: &str,
    stored: &Value,
) -> Result<Option<(Target, Value)>, Error> {
    snapshot_with(plan(db, finding)?, asset, stored)
}

pub(crate) fn retry_data(
    tx: &Connection,
    finding: &str,
    asset: &str,
    stored: &Value,
) -> Result<Option<Value>, Error> {
    Ok(snapshot(tx, finding, asset, stored)?.map(|(_, data)| data))
}

fn build_selected(
    db: &Connection,
    target: &Target,
    inputs: &Value,
) -> Result<Build, (&'static str, &'static str)> {
    let timeout = scanner::timeout(db).map_err(|_| {
        (
            "Rebuilt image scan",
            "Check the Trivy timeout in Scanning Settings.",
        )
    })?;
    let worker = if inputs["plan"]["nginx_overlay"] == true {
        preparation::worker_settings(db).map_err(|_| {
            (
                "Frontend workspace build",
                "Could not read the npm worker settings.",
            )
        })?
    } else {
        Value::Null
    };
    build_with(target, inputs, timeout, &worker, |settings, branch| {
        remote_git::checkout_branch(db, settings, Some(branch))
    })
}

pub(crate) fn process(db: &mut Connection, job: &ClaimedJob) -> Result<&'static str, Error> {
    const STALE: (&str, &str) = (
        "Traced source revision",
        "The finding, Dockerfile trace, or source connection changed. Refresh inventory and retry.",
    );
    let id = text(&job.payload, "id");
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row = tx.query_row("SELECT asset_id,finding_id,data FROM changes WHERE id=?1 AND strategy='docker-base'
        AND json_extract(data,'$.native_docker_base')=1 AND status IN ('queued','patching','verifying')",
        [id], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?))).optional()?;
    let Some((asset, finding, raw)) = row else {
        return finish_superseded(tx, job);
    };
    if !job.renew(&tx, now(), crate::worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let mut data: Value = serde_json::from_str(&raw)?;
    let inputs = snapshot(&tx, &finding, &asset, &data)?;
    let placed = crate::asset_schedules::repository_job_matches(
        &ReadConnection::Sqlite(&tx),
        &asset,
        &job.payload,
        job.transport(),
    )?;
    transition(
        &tx,
        id,
        "patching",
        "Preparing the traced Dockerfile and checking the rebuilt image.",
    )?;
    tx.commit()?;

    let output = if placed {
        inputs.map_or(Err(STALE), |(target, inputs)| {
            build_selected(db, &target, &inputs)
        })
    } else {
        Err(WORKER_CHANGED)
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND status='patching' AND data=?2)",
        params![id, raw],
        |row| row.get::<_, bool>(0),
    )? {
        return finish_superseded(tx, job);
    }
    let output = match output {
        Ok(_) if snapshot(&tx, &finding, &asset, &data)?.is_none() => Err(STALE),
        outcome => outcome,
    };
    match output {
        Ok(mut build) => {
            if !job.complete(&tx, now())? {
                return Ok("lease_lost");
            }
            transition(
                &tx,
                id,
                "verifying",
                if build.nginx_version.is_some() {
                    "The committed Dockerfile replaces the traced nginx overlay with a pinned base."
                } else {
                    "The committed Dockerfile changed only the traced static base reference."
                },
            )?;
            let checks = record_build(&mut data, &build);
            tx.execute(
                "UPDATE changes SET data=?2 WHERE id=?1",
                params![id, data.to_string()],
            )?;
            for check in checks {
                event(&tx, id, "check", check)?;
            }
            transition(
                &tx,
                id,
                "awaiting_approval",
                "The exact rebuilt image was scanned. Review the patch before deployment.",
            )?;
            tx.commit()?;
            build.image.keep = true;
            Ok("complete")
        }
        Err((label, reason)) => {
            if !job.fail(&tx, now(), reason)? {
                return Ok("lease_lost");
            }
            event(
                &tx,
                id,
                "check",
                json!({"label":label,"passed":false,"round":0,"log":reason}),
            )?;
            transition(&tx, id, "failed", reason)?;
            tx.commit()?;
            Ok("failed")
        }
    }
}

fn transition(tx: &Transaction<'_>, id: &str, status: &str, note: &str) -> Result<(), Error> {
    tx.execute(
        "UPDATE changes SET status=?2 WHERE id=?1",
        params![id, status],
    )?;
    event(tx, id, "transition", json!({"to":status,"note":note}))
}

fn finish_superseded(tx: Transaction<'_>, job: &ClaimedJob) -> Result<&'static str, Error> {
    let finished = job.complete(&tx, now())?;
    tx.commit()?;
    Ok(if finished { "superseded" } else { "lease_lost" })
}

pub(crate) fn verify_independent(
    db: &mut Connection,
    id: &str,
    asset: &str,
    finding: &str,
    raw: &str,
    data: &Value,
    audit: crate::independent::VerificationAudit<'_>,
) -> Result<crate::independent::Outcome, Error> {
    use crate::independent::Outcome;
    const STALE: &str = "The recorded Dockerfile or image trace changed. Prepare a new candidate.";
    let intact = data["patch"].as_str().is_some_and(|patch| {
        !patch.is_empty()
            && data["patch_sha256"] == format!("{:x}", Sha256::digest(patch.as_bytes()))
    });
    if !intact {
        return Ok(Outcome::Rejected(
            "The source patch does not match the recorded SHA-256.",
        ));
    }
    let inputs = snapshot(db, finding, asset, data)?;
    let outcome = match inputs {
        Some((target, inputs)) => build_selected(db, &target, &inputs)
            .map_err(|(_, reason)| reason)
            .and_then(|build| {
                if build.hash == data["patch_sha256"] && build.patch == data["patch"] {
                    Ok(())
                } else {
                    Err("The independent build did not reproduce the approved candidate patch.")
                }
            }),
        None => Err(STALE),
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unchanged: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND strategy='docker-base' AND status='awaiting_approval' AND data=?2)",
        [id,raw], |row| row.get(0),
    )?;
    if !unchanged || (outcome.is_ok() && snapshot(&tx, finding, asset, data)?.is_none()) {
        return Ok(Outcome::Rejected(STALE));
    }
    let passed = outcome.is_ok();
    let patch = data["patch_sha256"].as_str();
    event(
        &tx,
        id,
        "check",
        json!({"label":"Independent · Docker build and scan","round":0,"passed":passed,"patch_sha256":patch,
        "log":outcome.err().unwrap_or("The independent Docker build and scan reproduced the recorded patch.")}),
    )?;
    event(
        &tx,
        id,
        "independent",
        audit.annotate(json!({"passed":passed,"patch_sha256":patch})),
    )?;
    tx.commit()?;
    Ok(if passed {
        Outcome::Passed
    } else {
        Outcome::Failed
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traced_candidate_deduplicates_and_can_retry_when_source_is_unavailable() {
        let directory = tempfile::tempdir().unwrap();
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let repository = "a".repeat(64);
        let source = json!({"path":directory.path().join("missing-checkout")});
        db.execute(
            "INSERT INTO assets VALUES (?1,'repository','Fixture source','time',?2)",
            params![repository, source.to_string()],
        )
        .unwrap();
        let worker = "d".repeat(32);
        db.execute(
            "INSERT INTO inventory_connections VALUES ('repository','repository','Fixture',?1)",
            [json!({"target":source["path"],"inventory_worker":worker,
              "last_discovery":{"asset_id":repository}})
            .to_string()],
        )
        .unwrap();
        let image = json!({
            "digest":format!("example.test/fixture/image@sha256:{}","b".repeat(64)),
            "platform":"linux/amd64",
            "build_sources":{"fixture":{
                "repository":repository,"dockerfile":"Dockerfile","revision":"a".repeat(40)
            }}
        });
        db.execute(
            "INSERT INTO assets VALUES ('image','image','Fixture image','time',?1)",
            [image.to_string()],
        )
        .unwrap();
        let finding = json!({"type":"debian","package":"sample","version":"1.0","fixed":"1.1","advisory":"FIXTURE"});
        db.execute(
            "INSERT INTO findings VALUES ('finding','image','Trivy','time',1,?1)",
            [finding.to_string()],
        )
        .unwrap();
        let form = Form {
            token: String::new(),
            current: "debian:12".into(),
            fixed: format!("docker.io/library/debian:12@sha256:{}", "c".repeat(64)),
            branch: "main".into(),
            context: ".".into(),
            mode: "static".into(),
        };
        let tx = db.transaction().unwrap();
        let id = enqueue(&tx, "finding", &form, "operator").unwrap().unwrap();
        assert_eq!(
            enqueue(&tx, "finding", &form, "operator").unwrap(),
            Some(id.clone())
        );
        tx.commit().unwrap();

        assert!(
            queue::claim(&mut db, "jobs", now(), crate::worker::LEASE_SECONDS)
                .unwrap()
                .is_none()
        );
        let transport = queue::installation_queue(&worker);
        let job = queue::claim(&mut db, &transport, now(), crate::worker::LEASE_SECONDS)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, KIND);
        assert_eq!(process(&mut db, &job).unwrap(), "failed");
        let failure: String = db
            .query_row(
                "SELECT json_extract(data,'$.log') FROM audit WHERE change_id=?1 AND kind='check'",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            failure,
            "The chosen branch is unavailable in the configured checkout."
        );

        let tx = db.transaction().unwrap();
        let next = crate::retry::enqueue(&tx, &id, "operator")
            .unwrap()
            .unwrap();
        assert_ne!(id, next);
        tx.commit().unwrap();
        let retry = queue::claim(&mut db, &transport, now(), crate::worker::LEASE_SECONDS)
            .unwrap()
            .unwrap();
        assert_eq!(retry.kind, KIND);
        assert_eq!(retry.payload["id"], next);
        assert_eq!(process(&mut db, &retry).unwrap(), "failed");
    }
}
