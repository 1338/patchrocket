use ::postgres::{Client, GenericClient, IsolationLevel};
use std::cell::RefCell;

use super::*;
use crate::preparation::postgres::event;

fn load_change(
    db: &mut impl GenericClient,
    id: &str,
) -> Result<Option<(String, String, String)>, Error> {
    Ok(db
        .query_opt(
            "SELECT strategy,status,data FROM changes WHERE id=$1",
            &[&id],
        )?
        .map(|r| Ok::<_, ::postgres::Error>((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?)))
        .transpose()?)
}

fn approval(db: &mut impl GenericClient, id: &str) -> Result<Option<String>, Error> {
    Ok(db.query_opt(
        "SELECT id FROM audit WHERE change_id=$1 AND kind='transition' AND data::jsonb->>'to'='approved'
         ORDER BY id DESC LIMIT 1", &[&id],
    )?.map(|row| row.try_get(0)).transpose()?)
}

fn latest_check(
    db: &mut impl GenericClient,
    id: &str,
    label: &str,
) -> Result<Option<(String, Value)>, Error> {
    db.query_opt(
        "SELECT id,data FROM audit WHERE change_id=$1 AND kind='check' AND data::jsonb->>'label'=$2
         ORDER BY id DESC LIMIT 1",
        &[&id, &label],
    )?
    .map(|row| Ok((row.try_get(0)?, serde_json::from_str(row.try_get(1)?)?)))
    .transpose()
}

fn plan(db: &mut impl GenericClient, id: &str) -> Result<Result<Plan, Outcome>, Error> {
    let change = load_change(db, id)?;
    let db = RefCell::new(db);
    iac_plan_with(
        change,
        || approval(&mut **db.borrow_mut(), id),
        || latest_check(&mut **db.borrow_mut(), id, "Upstream image rescan"),
    )
}

fn staged_evidence(
    db: &mut impl GenericClient,
    id: &str,
    image: &str,
) -> Result<Result<StagedEvidence, Outcome>, Error> {
    let change = load_change(db, id)?;
    let db = RefCell::new(db);
    staged_evidence_with(
        change,
        image,
        || approval(&mut **db.borrow_mut(), id),
        || latest_check(&mut **db.borrow_mut(), id, "Rebuilt image scan"),
    )
}

pub(crate) fn export_manifest(
    db: &mut Client,
    id: &str,
    source: &Path,
    container: &str,
    image: &str,
) -> Result<String, Error> {
    let mut snapshot = db
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()?;
    let evidence = staged_evidence(&mut snapshot, id, image)?;
    validate_staged_export_connection(&evidence, |connection| {
        Ok(snapshot
            .query_opt(
                "SELECT data FROM inventory_connections WHERE id=$1 AND kind='cluster'",
                &[&connection],
            )?
            .map(|row| row.try_get(0))
            .transpose()?)
    })?;
    snapshot.commit()?;
    render_staged_manifest(evidence, source, container, image)
}

fn staged_plan(
    db: &mut impl GenericClient,
    id: &str,
    connection: &str,
    scope: [&str; 4],
) -> Result<Result<Plan, Outcome>, Error> {
    staged_selection(db, id, connection, scope, true)
}

fn staged_selection(
    db: &mut impl GenericClient,
    id: &str,
    connection: &str,
    scope: [&str; 4],
    require_authorization: bool,
) -> Result<Result<Plan, Outcome>, Error> {
    let evidence = staged_evidence(db, id, scope[3])?;
    let raw = db.query_opt(
        "SELECT data FROM inventory_connections WHERE id=$1 AND kind='cluster'",
        &[&connection],
    )?;
    staged_plan_with(
        evidence,
        raw.as_ref().map(|row| row.try_get(0)).transpose()?,
        scope,
        require_authorization.then_some(connection),
        |namespace_id| {
            Ok(db
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind='namespace')",
                    &[&namespace_id],
                )?
                .try_get(0)?)
        },
    )
}

pub(crate) fn authorize_staged(
    db: &mut Client,
    id: &str,
    form: &StagedTargetForm,
    actor: &str,
) -> Result<Outcome, Error> {
    let mut tx = db.transaction()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    if form.revokes() {
        let (data, record) = match revocation_change(load_change(&mut tx, id)?, form, actor)? {
            Ok(result) => result,
            Err(outcome) => return Ok(outcome),
        };
        tx.execute("UPDATE changes SET data=$2 WHERE id=$1", &[&id, &data])?;
        event(&mut tx, id, STAGED_TARGET_REVOKED, record)?;
        tx.commit()?;
        return Ok(Outcome::Verified);
    }
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM rollout_schedules WHERE id=$1 AND status=$2)",
            &[&id, &crate::rollout_schedule::PENDING],
        )?
        .try_get::<_, bool>(0)?
    {
        return Ok(Outcome::Held {
            reason: "Cancel the scheduled Docker rollout before authorizing a Kubernetes target.",
        });
    }
    tx.query_opt(
        "SELECT id FROM inventory_connections WHERE id=$1 FOR SHARE",
        &[&form.connection],
    )?;
    let plan = match staged_selection(&mut tx, id, &form.connection, form.scope(), false)? {
        Ok(plan) => plan,
        Err(outcome) => return Ok(outcome),
    };
    let Some(cluster) = cluster(&mut tx, &form.connection, &plan.target)? else {
        return Ok(Outcome::Held {
            reason: SCOPE_REJECTED_REASON,
        });
    };
    let Some((data, record)) = authorization_change(&plan, &cluster, form, actor)? else {
        return Ok(Outcome::Held {
            reason: "The staged change has changed. Refresh and review the target again.",
        });
    };
    tx.execute("UPDATE changes SET data=$2 WHERE id=$1", &[&id, &data])?;
    event(&mut tx, id, STAGED_TARGET_AUTHORIZED, record)?;
    tx.commit()?;
    Ok(Outcome::Verified)
}

pub(crate) fn connections(db: &mut Client, id: &str) -> Result<Vec<Value>, Error> {
    let Ok(plan) = plan(db, id)? else {
        return Ok(Vec::new());
    };
    let rows = db.query(
        "SELECT id,name,data FROM inventory_connections WHERE kind='cluster'
        AND data::jsonb->>'target'=$1 ORDER BY lower(name),id",
        &[&plan.target.context],
    )?;
    let mut options = Vec::new();
    for row in rows {
        let id: String = row.try_get(0)?;
        let data = serde_json::from_str(row.try_get(2)?)?;
        if rollout_connection_eligible(&plan, &id, &data)? {
            options.push(json!({"id":id,"name":row.try_get::<_,String>(1)?}));
        }
    }
    Ok(options)
}

fn cluster(
    db: &mut impl GenericClient,
    id: &str,
    target: &Target,
) -> Result<Option<Cluster>, Error> {
    let Some(row) = db.query_opt(
        "SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='cluster'",
        &[&id],
    )?
    else {
        return Ok(None);
    };
    let raw: String = row.try_get(1)?;
    let data = serde_json::from_str(&raw)?;
    let Some(auth) = connection_auth(&data, target) else {
        return Ok(None);
    };
    Ok(Some(Cluster {
        auth,
        id: id.into(),
        name: row.try_get(0)?,
        raw,
    }))
}

pub(crate) fn verify(
    db: &mut Client,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<Outcome, Error> {
    verify_target(db, id, connection, None, actor, None)
}

pub(crate) fn verify_staged(
    db: &mut Client,
    id: &str,
    connection: &str,
    scope: [&str; 4],
) -> Result<Outcome, Error> {
    verify_staged_as(db, id, connection, scope, "Local CLI")
}

pub(crate) fn verify_staged_as(
    db: &mut Client,
    id: &str,
    connection: &str,
    scope: [&str; 4],
    actor: &str,
) -> Result<Outcome, Error> {
    verify_target(db, id, connection, Some(scope), actor, None)
}

fn verify_target(
    db: &mut Client,
    id: &str,
    connection: &str,
    scope: Option<[&str; 4]>,
    actor: &str,
    job: Option<&crate::postgres_worker::Job>,
) -> Result<Outcome, Error> {
    fn load(
        db: &mut impl GenericClient,
        id: &str,
        connection: &str,
        scope: Option<[&str; 4]>,
    ) -> Result<Result<Plan, Outcome>, Error> {
        match scope {
            Some(scope) => staged_plan(db, id, connection, scope),
            None => plan(db, id),
        }
    }

    let approved = match load(db, id, connection, scope)? {
        Ok(plan) => plan,
        Err(outcome) => return Ok(outcome),
    };
    let selected = cluster(db, connection, &approved.target)?;
    let request = selected
        .as_ref()
        .map(|cluster| placed_request(&approved, cluster, id, actor, scope))
        .transpose()?
        .flatten();
    if let Some(job) = job {
        if !route_matches(&job.payload, job.transport(), request.as_ref()) {
            return Ok(Outcome::Held {
                reason: ROUTE_CHANGED,
            });
        }
    } else if let Some((transport, payload)) = request {
        let mut tx = db.transaction()?;
        tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
        tx.query_opt(
            "SELECT id FROM inventory_connections WHERE id=$1 AND kind='cluster' FOR SHARE",
            &[&connection],
        )?;
        if load(&mut tx, id, connection, scope)?.ok().as_ref() != Some(&approved)
            || cluster(&mut tx, connection, &approved.target)? != selected
        {
            return Ok(Outcome::Held {
                reason: ROUTE_CHANGED,
            });
        }
        let job = match pending_job(
            &crate::database::read::Connection::borrowed_transaction(&mut tx),
            &transport,
            &payload,
        )? {
            Some(id) => id,
            None => crate::queue::enqueue_postgres(
                &mut tx,
                &transport,
                ROLLOUT_JOB,
                &payload.to_string(),
                crate::worker::now(),
            )?,
        };
        tx.commit()?;
        return Ok(Outcome::Queued { job });
    }
    let evidence = selected.as_ref().map(|selected| {
        inspect_approved_with(
            &approved,
            selected,
            |context, auth| {
                scoped_config_with(context, auth, |reference| {
                    crate::secrets::bundle_postgres(db, reference)
                })
            },
            read_argo_application,
            inspect_config,
        )
    });
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    let connection_row = tx.query_opt(
        "SELECT name FROM inventory_connections WHERE id=$1 AND kind='cluster' FOR SHARE",
        &[&connection],
    )?;
    if load(&mut tx, id, connection, scope)?.as_ref().ok() != Some(&approved)
        || cluster(&mut tx, connection, &approved.target)? != selected
    {
        return Ok(Outcome::Held {
            reason: "The approved remediation or Kubernetes connection changed during verification.",
        });
    }
    let Some((selected, evidence)) = selected.zip(evidence) else {
        if let Some(row) = connection_row {
            let name: String = row.try_get(0)?;
            event(
                &mut tx,
                id,
                SCOPE_REJECTED,
                scope_rejection(&approved.target, connection, &name, actor),
            )?;
        }
        tx.commit()?;
        return Ok(Outcome::Held {
            reason: SCOPE_REJECTED_REASON,
        });
    };
    let outcome = match evidence {
        Err(reason) => {
            event(
                &mut tx,
                id,
                "rollout_unavailable",
                runtime_unavailable(
                    &approved,
                    &selected,
                    reason,
                    actor,
                    job.map(|job| &job.payload),
                ),
            )?;
            Outcome::Unavailable { reason }
        }
        Ok(evidence) => {
            event(
                &mut tx,
                id,
                if approved.iac {
                    "rollout_check"
                } else {
                    "check"
                },
                runtime_record(
                    &approved,
                    &selected,
                    &evidence,
                    actor,
                    job.map(|job| &job.payload),
                )?,
            )?;
            if evidence.passed {
                let mut data: Value = serde_json::from_str(&approved.raw)?;
                let at:String = tx.query_one("SELECT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",&[])?.try_get(0)?;
                data["deployed_at"] = json!(at);
                tx.execute(
                    "UPDATE changes SET status='deployed',data=$2 WHERE id=$1",
                    &[&id, &data.to_string()],
                )?;
                event(
                    &mut tx,
                    id,
                    "transition",
                    json!({"to":"deployed","note":if approved.iac { "Observed the verified upstream digest in all ready Kubernetes replicas." } else { "Observed the verified registry digest in every replica of the selected Kubernetes deployment." }}),
                )?;
                Outcome::Verified
            } else {
                Outcome::Unmatched
            }
        }
    };
    if let Some(job) = job
        && !job.finish(&mut tx, crate::worker::now(), job_failure(&outcome))?
    {
        return Ok(Outcome::Held { reason: LEASE_LOST });
    }
    tx.commit()?;
    Ok(outcome)
}

pub(crate) fn process_rollout(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let id = job.payload["id"].as_str().ok_or("Missing remediation")?;
    let connection = job.payload["connection_id"]
        .as_str()
        .ok_or("Missing Kubernetes connection")?;
    let actor = job.payload["actor"]
        .as_str()
        .ok_or("Missing verification requester")?;
    let scope = queued_scope(&job.payload)?;
    let outcome = verify_target(db, id, connection, scope, actor, Some(job))?;
    if let Outcome::Held { reason: LEASE_LOST } = outcome {
        return Ok("lease_lost");
    }
    if matches!(outcome, Outcome::Held { .. } | Outcome::Missing) {
        let mut tx = db.transaction()?;
        let done = job.finish(&mut tx, crate::worker::now(), job_failure(&outcome))?;
        tx.commit()?;
        return Ok(if done { "failed" } else { "lease_lost" });
    }
    Ok(if outcome == Outcome::Verified {
        "complete"
    } else {
        "failed"
    })
}
