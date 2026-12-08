use super::*;
use crate::{policy::ApprovalPolicy, preparation::postgres::event};
use ::postgres::{Client, GenericClient};

fn candidate(db: &mut impl GenericClient, id: &str) -> Result<Option<Candidate>, Error> {
    let Some(row)=db.query_opt("SELECT data,strategy FROM changes WHERE id=$1
        AND status IN ('awaiting_approval','approved','monitoring','deployed') AND strategy<>'standalone-binary'",&[&id])? else {
        return Ok(None);
    };
    let checks = db
        .query(
            "SELECT data FROM audit WHERE change_id=$1 AND kind='check' ORDER BY id",
            &[&id],
        )?
        .into_iter()
        .map(|r| r.try_get(0).map_err(Into::into));
    candidate_from_records(id, row.try_get(0)?, row.try_get(1)?, checks)
}

fn publication(db: &mut impl GenericClient, id: &str) -> Result<Value, Error> {
    Ok(db
        .query_opt(
            "SELECT data FROM audit WHERE change_id=$1 AND kind='export' ORDER BY id DESC LIMIT 1",
            &[&id],
        )?
        .map(|r| Ok::<_, Error>(serde_json::from_str(r.try_get(0)?)?))
        .transpose()?
        .unwrap_or(Value::Null))
}

fn merge_evidence(
    db: &mut impl GenericClient,
    id: &str,
    publication: &Value,
) -> Result<Value, Error> {
    let (Some(url), Some(head)) = (publication["url"].as_str(), publication["head"].as_str())
    else {
        return Ok(Value::Null);
    };
    let Some(row) = db.query_opt(
        "SELECT id,created_at,data FROM audit WHERE change_id=$1 AND kind='merge'
        AND data::jsonb->>'url'=$2 AND data::jsonb->>'head'=$3
        ORDER BY COALESCE(data::jsonb->'confirmed'='true'::jsonb,false) DESC,id DESC LIMIT 1",
        &[&id, &url, &head],
    )?
    else {
        return Ok(Value::Null);
    };
    let event_id: &str = row.try_get(0)?;
    let created: &str = row.try_get(1)?;
    let data: Value = serde_json::from_str(row.try_get(2)?)?;
    Ok(
        json!({"confirmed":data["confirmed"]==true,"created_at":created,"commit":data["merge_commit"],
        "url":format!("/remediations/{id}#execution-event-{event_id}")}),
    )
}

pub(crate) fn panel(
    db: &mut Client,
    id: &str,
    operator: bool,
    admin: bool,
) -> Result<Option<Value>, Error> {
    let Some(row) = db.query_opt("SELECT status FROM changes WHERE id=$1", &[&id])? else {
        return Ok(None);
    };
    let status: &str = row.try_get(0)?;
    let saved = publication(db, id)?;
    let evidence = merge_evidence(db, id, &saved)?;
    let candidate = if operator { candidate(db, id)? } else { None };
    let rows = if candidate.is_some() {
        db.query("SELECT id,name,data FROM inventory_connections WHERE kind='repository' ORDER BY name,id",&[])?
    } else {
        Vec::new()
    };
    publication_panel(
        &saved,
        candidate,
        status,
        evidence,
        operator,
        admin,
        rows.into_iter()
            .map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?))),
    )
}

fn destination(db: &mut impl GenericClient, id: &str) -> Result<Option<Destination>, Error> {
    let raw: Option<String> = db
        .query_opt(
            "SELECT data FROM inventory_connections WHERE id=$1 AND kind='repository'",
            &[&id],
        )?
        .map(|r| r.try_get(0))
        .transpose()?;
    Ok(raw.as_deref().and_then(Destination::from_connection))
}

pub(crate) fn publish(
    db: &mut Client,
    id: &str,
    connection: &str,
    base: &str,
) -> Result<String, Error> {
    locked(db, id, |db| {
        if !remote_git::valid_base(base) {
            return Err("Enter a valid base branch.".into());
        }
        let current = candidate(db, id)?
            .ok_or("Publication requires a verified patch and passing recorded checks.")?;
        let dest = destination(db, connection)?
            .filter(|dest| dest.allowed(&current))
            .ok_or(
                "Choose a supported repository with the required source and managed credentials.",
            )?;
        if dest.traced(&current) && base != current.base {
            return Err("Publish to the branch recorded in verification evidence.".into());
        }
        let bundle = checked_bundle(&dest, secrets::bundle_postgres(db, &dest.credential))?;
        let token = bundle["token"].as_str().expect("validated bundle");
        let head = remote_git::publish_branch(
            &dest.remote,
            &bundle,
            base,
            id,
            &current.revision,
            &current.patch,
        )?;
        let branch = format!("patchrocket/{id}");
        let url = provider_publish(&dest, token, base, &branch, &head, &current.body)?;
        let mut tx = db.transaction()?;
        tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
        if candidate(&mut tx, id)?.as_ref() != Some(&current)
            || destination(&mut tx, connection)?.as_ref() != Some(&dest)
        {
            return Err("The change or connection advanced during publication. Review the provider pull request before retrying.".into());
        }
        let record = json!({"url":url,"provider":dest.provider,"repository":dest.repository,"base":base,"head":head,"patch_sha256":current.fingerprint});
        let seen:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM audit WHERE change_id=$1 AND kind='export' AND data::jsonb=$2::text::jsonb)",
            &[&id,&record.to_string()])?.try_get(0)?;
        if !seen {
            event(&mut tx, id, "export", record)?;
        }
        tx.commit()?;
        Ok(url)
    })
}

fn require_policy(
    db: &mut impl GenericClient,
    id: &str,
    candidate: &Candidate,
) -> Result<(), Error> {
    let row=db.query_one("SELECT c.status,p.data FROM changes c LEFT JOIN approval_policies p ON c.asset_id=p.id WHERE c.id=$1",&[&id])?;
    if !merge_status(row.try_get(0)?) {
        return Err("Approve the verified patch before merging.".into());
    }
    if let Some(raw) = row.try_get::<_, Option<&str>>(1)? {
        let policy: ApprovalPolicy = serde_json::from_str(raw)?;
        let data: Value = serde_json::from_str(&candidate.raw)?;
        let hold=policy.hold::<Error>(&candidate.strategy,data.get("patch_sha256"),|| {
            let proof:Option<String>=db.query_opt("SELECT data FROM audit WHERE change_id=$1 AND kind='independent' ORDER BY id DESC LIMIT 1",&[&id])?
                .map(|r|r.try_get(0)).transpose()?;
            Ok(crate::approval::proof_for(&data, proof.as_deref())?)
        })?;
        if let Some(hold) = hold {
            return Err(hold.reason.into());
        }
    }
    Ok(())
}

pub(crate) fn merge(
    db: &mut Client,
    id: &str,
    connection: &str,
    check_only: bool,
) -> Result<(), Error> {
    locked(db, id, |db| {
        let current = candidate(db, id)?
            .ok_or("Merging requires an intact verified patch and passing checks.")?;
        require_policy(db, id, &current)?;
        let saved = publication(db, id)?;
        let recorded = Published::from_audit(&saved, &current)
            .ok_or("Publish this verified patch through PatchRocket before merging.")?;
        let dest = destination(db, connection)?
            .filter(|dest| recorded.matches(dest) && dest.allowed(&current))
            .ok_or("Choose a managed connection for the published repository.")?;
        if merge_evidence(db, id, &saved)?["confirmed"] == true {
            return Ok(());
        }
        let bundle = checked_bundle(&dest, secrets::bundle_postgres(db, &dest.credential))?;
        let token = bundle["token"].as_str().expect("validated bundle");
        let merged = provider_merge(&dest, &recorded, id, &current, token, check_only, || {
            if candidate(db, id)?.as_ref() != Some(&current)
                || publication(db, id)? != saved
                || destination(db, connection)?.as_ref() != Some(&dest)
            {
                return Err(
                    "The change, connection, or publication advanced. Refresh before merging."
                        .into(),
                );
            }
            require_policy(db, id, &current)
        })?;
        let mut tx = db.transaction()?;
        tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
        if candidate(&mut tx, id)?.as_ref() != Some(&current) || publication(&mut tx, id)? != saved
        {
            return Err(
                "The change or publication advanced. Refresh and check the provider result.".into(),
            );
        }
        let evidence = merge_evidence(&mut tx, id, &saved)?;
        if evidence.is_null() || (evidence["confirmed"] != true && merged.is_some()) {
            event(
                &mut tx,
                id,
                "merge",
                json!({"url":recorded.url,"head":recorded.head,"confirmed":merged.is_some(),"merge_commit":merged,
                "note":if merged.is_some() {"Pull request merge confirmed by the provider."} else {"Merge requested. Awaiting provider confirmation."}}),
            )?;
        }
        tx.commit()?;
        Ok(())
    })
}

fn locked<T>(
    db: &mut Client,
    id: &str,
    action: impl FnOnce(&mut Client) -> Result<T, Error>,
) -> Result<T, Error> {
    let key = format!("publication:{id}");
    let locked: bool = db
        .query_one(
            "SELECT pg_try_advisory_lock(hashtextextended($1,0))",
            &[&key],
        )?
        .try_get(0)?;
    if !locked {
        return Err("A pull request action is already running for this remediation.".into());
    }
    let result = action(db);
    db.query_one("SELECT pg_advisory_unlock(hashtextextended($1,0))", &[&key])?;
    result
}
