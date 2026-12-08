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
    snapshot.commit()?;
    render_staged_manifest(evidence, source, container, image)
}

fn staged_plan(
    db: &mut impl GenericClient,
    id: &str,
    connection: &str,
    scope: [&str; 4],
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
        let data = serde_json::from_str(row.try_get(2)?)?;
        if connection_auth(&data, &plan.target).is_some() {
            options
                .push(json!({"id":row.try_get::<_,String>(0)?,"name":row.try_get::<_,String>(1)?}));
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

pub(crate) fn verify(db: &mut Client, id: &str, connection: &str) -> Result<Outcome, Error> {
    verify_target(db, id, connection, None)
}

pub(crate) fn verify_staged(
    db: &mut Client,
    id: &str,
    connection: &str,
    scope: [&str; 4],
) -> Result<Outcome, Error> {
    verify_target(db, id, connection, Some(scope))
}

fn verify_target(
    db: &mut Client,
    id: &str,
    connection: &str,
    scope: Option<[&str; 4]>,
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
    let Some(selected) = cluster(db, connection, &approved.target)? else {
        return Ok(Outcome::Held {
            reason: "Choose a Kubernetes connection for the traced context and namespace.",
        });
    };
    let evidence = scoped_config_with(&approved.target.context, &selected.auth, |reference| {
        crate::secrets::bundle_postgres(db, reference)
    })
    .and_then(|scratch| inspect_config(&approved.target, scratch.path()));
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()?;
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
    tx.query_opt(
        "SELECT id FROM inventory_connections WHERE id=$1 AND kind='cluster' FOR SHARE",
        &[&connection],
    )?;
    if load(&mut tx, id, connection, scope)?.as_ref().ok() != Some(&approved)
        || cluster(&mut tx, connection, &approved.target)?.as_ref() != Some(&selected)
    {
        return Ok(Outcome::Held {
            reason: "The approved remediation or Kubernetes connection changed during verification.",
        });
    }
    let outcome = match evidence {
        Err(reason) => {
            event(
                &mut tx,
                id,
                "rollout_unavailable",
                json!({"connection":selected.id,"connection_name":selected.name,"note":reason}),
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
                runtime_record(&approved, &selected, &evidence)?,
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
    tx.commit()?;
    Ok(outcome)
}
