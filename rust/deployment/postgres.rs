use std::cell::RefCell;

use super::*;
use crate::preparation::postgres::event;
use ::postgres::{Client, GenericClient, IsolationLevel};

fn approval(db: &mut impl GenericClient, id: &str) -> Result<Option<String>, Error> {
    Ok(db.query_opt("SELECT id FROM audit WHERE change_id=$1 AND kind='transition' AND data::jsonb->>'to'='approved'
       ORDER BY id DESC LIMIT 1",&[&id])?.map(|row|row.try_get(0)).transpose()?)
}

fn approved(
    db: &mut impl GenericClient,
    id: &str,
) -> Result<Result<ApprovedCandidate, StageOutcome>, Error> {
    let row = db.query_opt(
        "SELECT status,strategy,data,asset_id FROM changes WHERE id=$1",
        &[&id],
    )?;
    let stored = row
        .map(|row| {
            Ok::<_, ::postgres::Error>((
                row.try_get(0)?,
                row.try_get(1)?,
                row.try_get(2)?,
                row.try_get(3)?,
            ))
        })
        .transpose()?;
    let db = RefCell::new(db);
    candidate_from_records(
        stored,
        |asset| {
            Ok(db
                .borrow_mut()
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind='repository')",
                    &[&asset],
                )?
                .try_get(0)?)
        },
        || approval(&mut **db.borrow_mut(), id),
    )
}

pub(super) fn load_stage_at(
    db: &mut impl GenericClient,
    id: &str,
    status: &str,
) -> Result<Result<Stage, Outcome>, Error> {
    let row = db.query_opt(
        "SELECT status,strategy,data FROM changes WHERE id=$1",
        &[&id],
    )?;
    let stored = row
        .map(|row| Ok::<_, ::postgres::Error>((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?)))
        .transpose()?;
    staged_candidate(stored, status, || {
        let approved = approval(db, id)?;
        let scan = match approved.as_deref() {
            Some(approved) => db
                .query_opt(
                    "SELECT id,data FROM audit WHERE change_id=$1 AND kind='check'
                AND id>$2 AND data::jsonb->>'label'='Rebuilt image scan' ORDER BY id DESC LIMIT 1",
                    &[&id, &approved],
                )?
                .map(|row| Ok::<_, ::postgres::Error>((row.try_get(0)?, row.try_get(1)?)))
                .transpose()?,
            None => None,
        };
        Ok((approved, scan))
    })
}

pub(crate) fn stage(db: &mut Client, id: &str, reference: &str) -> Result<StageOutcome, Error> {
    if !image_reference(reference) {
        return Ok(StageOutcome::Held {
            reason: "Supply a local Docker image reference.",
        });
    }
    let approved_candidate = match approved(db, id)? {
        Ok(candidate) => candidate,
        Err(outcome) => return Ok(outcome),
    };
    let raw: Option<String> = db
        .query_opt("SELECT data FROM operator_settings WHERE id='scanner'", &[])?
        .map(|row| row.try_get(0))
        .transpose()?;
    let Ok(timeout) = scanner::configured_timeout(raw.as_deref()) else {
        return Ok(StageOutcome::Held {
            reason: "Check the Trivy timeout in Scanning Settings.",
        });
    };
    let assessed = match assess_image(reference, &approved_candidate, timeout) {
        Ok(image) => image,
        Err(reason) => return Ok(StageOutcome::Held { reason }),
    };
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    if approved(&mut tx, id)?.as_ref().ok() != Some(&approved_candidate) {
        return Ok(StageOutcome::Held {
            reason: "The approved change advanced while scanning the rebuilt image.",
        });
    }
    let at = timestamp(&mut tx)?;
    let source = assessed.report.source();
    let image = assessed.image;
    let asset = sha256(format!("image/{}", image.digest).as_bytes());
    let previous = tx.query_opt(
        "SELECT kind,data FROM assets WHERE id=$1 FOR UPDATE",
        &[&asset],
    )?;
    let previous = match previous {
        Some(row) if row.try_get::<_, &str>(0)? == "image" => {
            serde_json::from_str(row.try_get(1)?)?
        }
        Some(_) => {
            return Ok(StageOutcome::Held {
                reason: "Existing image inventory data is invalid.",
            });
        }
        None => json!({}),
    };
    let Some((data, repo_digests)) = staged_asset(previous, &image, reference, &approved_candidate)
    else {
        return Ok(StageOutcome::Held {
            reason: "Existing image inventory data is invalid.",
        });
    };
    let data = data.to_string();
    tx.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,'image',$2,$3,$4)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,data=excluded.data",
        &[&asset,&reference,&at,&data])?;
    scanner::record_asset_postgres(&mut tx, &asset, &data, None, &assessed.report, &at)?;
    tx.execute("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery)
        VALUES ($1,$2,'BUILT_FROM',$3,'Operator build attestation')
        ON CONFLICT(source_id,target_id,kind) DO UPDATE SET observed_at=excluded.observed_at,discovery=excluded.discovery",
        &[&asset,&approved_candidate.asset_id,&at])?;
    let mut change: Value = serde_json::from_str(&approved_candidate.raw)?;
    change["candidate_image"] = json!(image.digest);
    change["candidate_registry_digests"] = json!(repo_digests);
    tx.execute(
        "UPDATE changes SET status='monitoring',data=$2 WHERE id=$1",
        &[&id, &change.to_string()],
    )?;
    event(
        &mut tx,
        id,
        "transition",
        json!({"to":"monitoring","note":"Rebuilt image scanned. Waiting to observe the replacement running."}),
    )?;
    event(
        &mut tx,
        id,
        "check",
        json!({"label":"Rebuilt image scan","passed":true,"round":0,"source":source,
        "log":format!("{source} · {}",image.digest),"image":image.digest,"package":approved_candidate.package,
        "advisories":approved_candidate.advisories}),
    )?;
    tx.commit()?;
    Ok(StageOutcome::Staged {
        image: image.digest,
    })
}

pub(crate) fn observe(db: &mut Client, id: &str, container: &str) -> Result<Outcome, Error> {
    if !container_name(container) {
        return Ok(Outcome::Held {
            reason: "Supply a Docker container name or ID.",
        });
    }
    let stage = match load_stage_at(db, id, "monitoring")? {
        Ok(stage) => stage,
        Err(outcome) => return Ok(outcome),
    };
    let observation = inspect(container);
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    if load_stage_at(&mut tx, id, "monitoring")?.as_ref().ok() != Some(&stage) {
        return Ok(Outcome::Held {
            reason: "The staged change advanced while inspecting Docker. Refresh before retrying.",
        });
    }
    let (verified, evidence) = runtime_evidence(&stage, &observation);
    event(&mut tx, id, "check", evidence)?;
    let outcome = match observation {
        Err(reason) => Outcome::InspectionFailed { reason },
        Ok(_) if !verified => Outcome::Unmatched,
        Ok(_) => {
            let mut data: Value = serde_json::from_str(&stage.raw)?;
            data["deployed_at"] = json!(timestamp(&mut tx)?);
            tx.execute(
                "UPDATE changes SET status='deployed',data=$2 WHERE id=$1",
                &[&id, &data.to_string()],
            )?;
            event(
                &mut tx,
                id,
                "transition",
                json!({"to":"deployed","note":"Observed the verified image digest in a running container."}),
            )?;
            Outcome::Verified
        }
    };
    tx.commit()?;
    Ok(outcome)
}

fn timestamp(db: &mut impl GenericClient) -> Result<String, Error> {
    Ok(db
        .query_one(
            "SELECT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",
            &[],
        )?
        .try_get(0)?)
}
