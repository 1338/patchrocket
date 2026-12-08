use ::postgres::{Client, Transaction};

use super::*;
use crate::{
    postgres_worker::Job,
    preparation::postgres::{event, verify_candidate},
    worker::now,
};

pub(crate) fn enqueue(tx: &mut Transaction<'_>, id: &str) -> Result<bool, Error> {
    let row = tx.query_opt(
        "SELECT data::jsonb->>'patch_sha256' FROM changes WHERE id=$1 AND status='awaiting_approval'
         AND (strategy IN ('npm','composer') OR (strategy='docker-base' AND data::jsonb->>'native_docker_base'='true') OR (strategy='standalone-binary' AND data::jsonb->>'native_executable'='true') OR (strategy='iac-image' AND data::jsonb->>'native_iac_preparation'='true')) AND jsonb_typeof(data::jsonb->'patch')='string'
         AND jsonb_typeof(data::jsonb->'patch_sha256')='string' FOR UPDATE", &[&id],
    )?;
    let Some(row) = row else {
        return Ok(false);
    };
    let digest: String = row.try_get(0)?;
    let payload = json!({"id":id,"patch_sha256":digest}).to_string();
    tx.execute(
        "INSERT INTO rust_jobs(queue_name,kind,payload,available_at)
         SELECT 'jobs','verify-dependency',$1,$4 WHERE NOT EXISTS (
           SELECT 1 FROM rust_jobs WHERE kind='verify-dependency' AND finished_at IS NULL
           AND payload::jsonb->>'id'=$2 AND payload::jsonb->>'patch_sha256'=$3)",
        &[&payload, &id, &digest, &now()],
    )?;
    Ok(true)
}

pub(crate) fn decorate(
    db: &mut Client,
    id: &str,
    detail: &mut Value,
    csrf: &mut Value,
    headers: &axum::http::HeaderMap,
) -> Result<(), Error> {
    if !detail["approval"].is_object() || detail["approval"]["hold"].is_null() {
        return Ok(());
    }
    let row = db.query_opt(
        "SELECT data::jsonb->>'patch_sha256' FROM changes WHERE id=$1 AND status='awaiting_approval'
         AND (strategy IN ('npm','composer') OR (strategy='docker-base' AND data::jsonb->>'native_docker_base'='true') OR (strategy='standalone-binary' AND data::jsonb->>'native_executable'='true') OR (strategy='iac-image' AND data::jsonb->>'native_iac_preparation'='true')) AND jsonb_typeof(data::jsonb->'patch')='string'
         AND jsonb_typeof(data::jsonb->'patch_sha256')='string'", &[&id],
    )?;
    let Some(row) = row else {
        return Ok(());
    };
    let digest: String = row.try_get(0)?;
    let mut active = false;
    if let Some(row) = db.query_opt(
        "SELECT claimed_at,finished_at,failure FROM rust_jobs WHERE kind='verify-dependency'
         AND payload::jsonb->>'id'=$1 AND payload::jsonb->>'patch_sha256'=$2 ORDER BY id DESC LIMIT 1",
        &[&id,&digest],
    )? {
        let claimed: Option<i64> = row.try_get(0)?;
        let finished: Option<i64> = row.try_get(1)?;
        let failure: Option<String> = row.try_get(2)?;
        active = finished.is_none();
        let state = match (active, claimed.is_some(), failure.is_some()) {
            (true,true,_) => "running",
            (true,false,_) => "queued",
            (false,_,true) => "failed",
            (false,_,false) => "passed",
        };
        detail["approval"]["verification"] = json!({"state":state,"note":failure});
        detail["progress"]["active"] = json!(active || detail["progress"]["active"] == true);
        detail["progress"]["version"] = json!(super::digest(detail.to_string().as_bytes()));
    }
    if !active {
        detail["actions"]["independent_verification"] =
            json!(format!("/remediations/{id}/independent-verification"));
        csrf["independent_verification"] = json!(crate::auth::form_token(
            headers,
            &format!("independent-verification-{id}")
        ));
    }
    Ok(())
}

pub(crate) fn process(db: &mut Client, job: &Job) -> Result<&'static str, Error> {
    let id = job.payload["id"].as_str().unwrap_or_default();
    let expected = job.payload["patch_sha256"].as_str().unwrap_or_default();
    let mut tx = db.transaction()?;
    let row = tx.query_opt(
        "SELECT strategy,data,finding_id,asset_id FROM changes WHERE id=$1 AND status='awaiting_approval'
         AND (strategy IN ('npm','composer') OR (strategy='docker-base' AND data::jsonb->>'native_docker_base'='true') OR (strategy='standalone-binary' AND data::jsonb->>'native_executable'='true') OR (strategy='iac-image' AND data::jsonb->>'native_iac_preparation'='true')) AND data::jsonb->>'patch_sha256'=$2 FOR UPDATE",
        &[&id, &expected],
    )?;
    let Some(row) = row else {
        let saved = job.finish(
            &mut tx,
            now(),
            Some("The queued verification belongs to an unavailable candidate."),
        )?;
        tx.commit()?;
        return Ok(if saved { "failed" } else { "lease_lost" });
    };
    if !job.renew(&mut tx, now())? {
        return Ok("lease_lost");
    }
    let strategy: String = row.try_get(0)?;
    let raw: String = row.try_get(1)?;
    let data: Value = serde_json::from_str(&raw)?;
    let finding: String = row.try_get(2)?;
    let asset: String = row.try_get(3)?;
    tx.commit()?;
    let docker = strategy == "docker-base";
    let binary = strategy == "standalone-binary";
    let iac = strategy == "iac-image";
    let iac_target = if iac {
        crate::iac_preparation::postgres::independent_target(db, &finding, &asset, &data)?
    } else {
        None
    };
    let (passed, note, execution, build_reason) = if iac {
        match iac_target
            .as_ref()
            .ok_or("The Deployment trace changed. Refresh inventory and prepare again.")
            .and_then(|target| {
                crate::iac_preparation::reconstruct_candidate(target, &data).map(|()| target)
            }) {
            Ok(target) => {
                let scan = crate::iac_preparation::postgres::independent_scan(db, target, &data);
                (
                    true,
                    "The reconstructed manifest matches the recorded patch.",
                    Some(scan.is_ok()),
                    scan.err(),
                )
            }
            Err(note) => (false, note, None, None),
        }
    } else if docker || binary {
        let passed = data["patch"]
            .as_str()
            .is_some_and(|patch| !patch.is_empty() && super::digest(patch.as_bytes()) == expected);
        let note = if passed {
            "The source patch matches the recorded SHA-256."
        } else {
            "The source patch does not match the recorded SHA-256."
        };
        let build = passed.then(|| {
            if binary {
                crate::executables::workflow::verify_independent(db, &asset, &data)
            } else {
                crate::docker_base::postgres::verify_independent(db, &finding, &asset, &data)
            }
        });
        let execution = build.map(|result| result.is_ok());
        let build_reason = build.and_then(Result::err);
        (passed, note, execution, build_reason)
    } else {
        let (passed, note) = match inspect(&strategy, &data) {
            Outcome::StructuralPassed => (
                true,
                "The patch and lockfile matched the recorded candidate.",
            ),
            Outcome::Rejected(note) | Outcome::Unavailable(note) => (false, note),
            _ => unreachable!("structural inspection always supplies a verdict"),
        };
        let execution = passed
            .then(|| verify_candidate(db, &strategy, &data).ok())
            .flatten();
        (passed, note, execution, None)
    };
    let mut tx = db.transaction()?;
    let current = tx.query_opt(
        "SELECT id FROM changes WHERE id=$1 AND status='awaiting_approval' AND strategy=$2 AND data=$3 FOR UPDATE",
        &[&id,&strategy,&raw],
    )?.is_some()
        && (!docker || crate::docker_base::postgres::matches_snapshot(&mut tx,&finding,&asset,&data)?)
        && (!binary || crate::executables::workflow::matches_snapshot(&mut tx,&asset,&data)?)
        && (!iac || iac_target.is_none()
            || crate::iac_preparation::postgres::independent_target(&mut tx,&finding,&asset,&data)?.is_some());
    let failure = if !current {
        Some("The candidate changed while verifying. Refresh and retry.")
    } else {
        match execution {
            Some(true) => None,
            Some(false) => {
                Some(build_reason.unwrap_or("The independent build, tests or scan failed."))
            }
            None if passed => Some(BUILD_PROFILE_REQUIRED),
            None => Some(note),
        }
    };
    if !job.finish(&mut tx, now(), failure)? {
        return Ok("lease_lost");
    }
    if current {
        event(
            &mut tx,
            id,
            "check",
            json!({
                "label":"Independent · Candidate reconstruction","round":0,"passed":passed,"log":note,"patch_sha256":expected
            }),
        )?;
        if iac {
            event(
                &mut tx,
                id,
                "independent",
                iac_proof(&data, execution == Some(true)),
            )?;
        }
        if let Some(passed) = execution {
            event(
                &mut tx,
                id,
                "check",
                json!({"label":if binary {"Independent · Executable rebuild and tests"} else if iac {"Independent · Upstream image rescan"} else {"Independent · Candidate build, tests and scan"},
                    "log":build_reason,
                    "round":0,"passed":passed}),
            )?;
            if !iac {
                let mut proof = json!({"passed":passed,"patch_sha256":expected});
                if binary {
                    proof["binary_sha256"] = data["binary_sha256"].clone();
                }
                event(&mut tx, id, "independent", proof)?;
            }
        }
    }
    tx.commit()?;
    Ok(if failure.is_none() {
        "complete"
    } else {
        "failed"
    })
}
