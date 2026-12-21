use super::*;
use crate::{policy::ApprovalPolicy, preparation::postgres::event};
use ::postgres::{Client, GenericClient};

pub(super) fn candidate(db: &mut impl GenericClient, id: &str) -> Result<Option<Candidate>, Error> {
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

pub(super) fn publication(db: &mut impl GenericClient, id: &str) -> Result<Value, Error> {
    Ok(db
        .query_opt(
            "SELECT data FROM audit WHERE change_id=$1 AND kind='export' ORDER BY id DESC LIMIT 1",
            &[&id],
        )?
        .map(|r| Ok::<_, Error>(serde_json::from_str(r.try_get(0)?)?))
        .transpose()?
        .unwrap_or(Value::Null))
}

pub(super) fn merge_evidence(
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
        AND (data::jsonb->>'base' IS NULL OR data::jsonb->>'base'=$4)
        AND (data::jsonb->>'base_revision' IS NULL OR data::jsonb->>'base_revision'=$5)
        AND (data::jsonb->>'patch_sha256' IS NULL OR data::jsonb->>'patch_sha256'=$6)
        ORDER BY COALESCE(data::jsonb->'confirmed'='true'::jsonb,false) DESC,id DESC LIMIT 1",
        &[
            &id,
            &url,
            &head,
            &publication["base"].as_str(),
            &publication["base_revision"].as_str(),
            &publication["patch_sha256"].as_str(),
        ],
    )?
    else {
        return Ok(Value::Null);
    };
    let event_id: &str = row.try_get(0)?;
    let created: &str = row.try_get(1)?;
    let data: Value = serde_json::from_str(row.try_get(2)?)?;
    Ok(
        json!({"confirmed":data["confirmed"]==true,"created_at":created,"commit":data["merge_commit"],"merge_request_sent":data["merge_request_sent"],"maintenance":data["maintenance"],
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
    let scheduled = scheduled::view(
        &crate::database::read::Connection::borrowed_postgres(db),
        id,
        &saved,
    )?;
    let merge_allowed = operator
        && merge_status(status)
        && (evidence["confirmed"] != true
            || scheduled
                .as_ref()
                .is_some_and(|row| row["can_recover"] == true));
    let mut panel = publication_panel(
        &saved,
        candidate,
        status,
        evidence,
        merge_allowed,
        admin,
        rows.into_iter()
            .map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?))),
    )?;
    if let Some(panel) = &mut panel {
        panel["scheduled_merge"] = json!(scheduled);
        if operator {
            panel["worker_publication"] = placed::view(
                &crate::database::read::Connection::borrowed_postgres(db),
                id,
                placed::KIND,
            )?;
            panel["worker_merge_check"] = placed::view(
                &crate::database::read::Connection::borrowed_postgres(db),
                id,
                placed::CHECK_KIND,
            )?;
        }
    }
    Ok(panel)
}

pub(super) fn destination(
    db: &mut impl GenericClient,
    id: &str,
) -> Result<Option<Destination>, Error> {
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
    actor: &str,
) -> Result<placed::Outcome, Error> {
    publish_inner(db, id, connection, base, actor, None)
}

pub(super) fn publish_inner(
    db: &mut Client,
    id: &str,
    connection: &str,
    base: &str,
    actor: &str,
    job: Option<&crate::postgres_worker::Job>,
) -> Result<placed::Outcome, Error> {
    locked(db, id, |db| {
        if !remote_git::valid_base(base) {
            return Err("Enter a valid base branch.".into());
        }
        let current = candidate(db, id)?
            .ok_or("Publication requires a verified patch and passing recorded checks.")?;
        require_pin_mapping(
            &crate::database::read::Connection::borrowed_postgres(db),
            id,
            &current,
        )?;
        let dest = destination(db, connection)?
            .filter(|dest| dest.allowed(&current))
            .ok_or(
                "Choose a supported repository with the required source and managed credentials.",
            )?;
        if dest.traced(&current) && base != current.base {
            return Err("Publish to the branch recorded in verification evidence.".into());
        }
        let request = |db: &mut Client| {
            placed::payload(
                &crate::database::read::Connection::borrowed_postgres(db),
                id,
                connection,
                base,
                actor,
                &current,
                (&dest, false),
            )
        };
        if let Some(job) = job {
            placed::validate(request(db)?.as_ref(), &job.payload, job.transport())?;
        } else {
            let mut tx = db.transaction()?;
            tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
            tx.query_opt(
                "SELECT id FROM inventory_connections WHERE id=$1 AND kind='repository' FOR SHARE",
                &[&connection],
            )?;
            let read = crate::database::read::Connection::borrowed_transaction(&mut tx);
            if let Some(payload) =
                placed::payload(&read, id, connection, base, actor, &current, (&dest, true))?
            {
                let route = placed::transport(&payload)?;
                let pending = placed::pending(&read, placed::KIND, &payload, &route)?;
                drop(read);
                if candidate(&mut tx, id)?.as_ref() != Some(&current)
                    || destination(&mut tx, connection)?.as_ref() != Some(&dest)
                {
                    return Err(
                        "The remediation or repository changed. Refresh before publishing.".into(),
                    );
                }
                let job = match pending {
                    Some(job) => job,
                    None => crate::queue::enqueue_postgres(
                        &mut tx,
                        &route,
                        placed::KIND,
                        &payload.to_string(),
                        crate::worker::now(),
                    )?,
                };
                tx.commit()?;
                return Ok(placed::Outcome::Queued(job));
            }
            drop(read);
            tx.commit()?;
        }
        let recheck = |db: &mut Client| -> Result<(), Error> {
            recheck_before_publish(db, id, connection, &current, &dest)?;
            let payload = request(db)?;
            if let Some(job) = job {
                placed::validate(payload.as_ref(), &job.payload, job.transport())?;
                let mut tx = db.transaction()?;
                placed::require_lease(job.renew(&mut tx, crate::worker::now())?)?;
                tx.commit()?;
            } else if payload.is_some() {
                return Err(
                    "The repository now requires an assigned worker. Submit publication again."
                        .into(),
                );
            }
            Ok(())
        };
        let bundle = checked_bundle(&dest, secrets::bundle_postgres(db, &dest.credential))?;
        let token = bundle["token"].as_str().expect("validated bundle");
        let head = remote_git::publish_branch_checked(
            &dest.remote,
            &bundle,
            base,
            id,
            &current.revision,
            &current.patch,
            || recheck(db),
        )?;
        require_pin_mapping(
            &crate::database::read::Connection::borrowed_postgres(db),
            id,
            &current,
        )?;
        let branch = format!("patchrocket/{id}");
        let publication = provider_publish(
            &dest,
            token,
            (base, &current.revision),
            &branch,
            &head,
            &current.body,
            || recheck(db),
        );
        if let Err(error) = &publication
            && let Some(hold) =
                publication_base_hold(error, &dest, base, &current.revision, &head, actor)
        {
            let mut tx = db.transaction()?;
            if let Some(job) = job {
                placed::require_lease(job.renew(&mut tx, crate::worker::now())?)?;
            }
            event(&mut tx, id, PUBLICATION_BASE_HOLD_KIND, hold)?;
            tx.commit()?;
        }
        let url = publication?;
        let mut tx = db.transaction()?;
        tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
        if candidate(&mut tx, id)?.as_ref() != Some(&current)
            || destination(&mut tx, connection)?.as_ref() != Some(&dest)
        {
            return Err("The change or connection advanced during publication. Review the provider pull request before retrying.".into());
        }
        require_pin_mapping(
            &crate::database::read::Connection::borrowed_generic(&mut tx),
            id,
            &current,
        )?;
        let record = json!({"url":url,"provider":dest.provider,"repository":dest.repository,"base":base,"base_revision":current.revision,"head":head,"patch_sha256":current.fingerprint});
        if let Some(job) = job {
            let payload = placed::payload(
                &crate::database::read::Connection::borrowed_transaction(&mut tx),
                id,
                connection,
                base,
                actor,
                &current,
                (&dest, false),
            )?;
            placed::validate(payload.as_ref(), &job.payload, job.transport())?;
            placed::require_lease(job.finish(&mut tx, crate::worker::now(), None)?)?;
        }
        record_publication(&mut tx, id, record, actor)?;
        tx.commit()?;
        Ok(placed::Outcome::Published(url))
    })
}

fn recheck_before_publish(
    db: &mut Client,
    id: &str,
    connection: &str,
    current: &Candidate,
    dest: &Destination,
) -> Result<(), Error> {
    recheck_argo_helm_tag(current, |tag, platform, recorded, data| {
        recheck_argo_helm_postgres(db, tag, platform, recorded, data)
    })?;
    if candidate(db, id)?.as_ref() != Some(current)
        || destination(db, connection)?.as_ref() != Some(dest)
    {
        return Err(
            "The change or connection advanced before publication. Review it before retrying."
                .into(),
        );
    }
    require_pin_mapping(
        &crate::database::read::Connection::borrowed_postgres(db),
        id,
        current,
    )?;
    Ok(())
}

pub(super) fn recheck_argo_helm_postgres(
    db: &mut Client,
    tag: &str,
    platform: &str,
    artifact: &Value,
    data: &Value,
) -> Result<(), &'static str> {
    crate::registry_scan::recheck_commit_tag_postgres(db, tag, platform, artifact)?;
    crate::iac_preparation::recheck_argo_helm_chart(data, |baseline| {
        crate::kubernetes::observe_argo_chart_baseline_postgres(db, baseline)
    })
}

fn record_publication(
    db: &mut ::postgres::Transaction<'_>,
    id: &str,
    mut record: Value,
    actor: &str,
) -> Result<(), Error> {
    let seen:bool=db.query_one("SELECT EXISTS(SELECT 1 FROM audit WHERE change_id=$1 AND kind='export' AND ((data::jsonb - 'actor')=$2::text::jsonb
            OR NOT (data::jsonb ? 'base_revision') AND (data::jsonb - 'actor')=($2::text::jsonb - 'base_revision')))",
            &[&id,&record.to_string()])?.try_get(0)?;
    if !seen {
        record["actor"] = json!(actor);
        event(db, id, "export", record)?;
    }
    Ok(())
}

pub(super) fn require_policy(
    db: &mut impl GenericClient,
    id: &str,
    candidate: &Candidate,
) -> Result<(), Error> {
    require_pin_mapping(
        &crate::database::read::Connection::borrowed_generic(db),
        id,
        candidate,
    )?;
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

fn enforce_merge_windows(
    db: &mut Client,
    id: &str,
    recorded: &Published,
    dest: &Destination,
    actor: &str,
) -> Result<Value, Error> {
    let now = crate::worker::now();
    let windows = merge_windows(
        &crate::database::read::Connection::borrowed_postgres(db),
        dest,
    )?;
    let result = dispatch_windows(&windows, now);
    if result.is_err() {
        let mut tx = db.transaction()?;
        event(
            &mut tx,
            id,
            "merge_window_held",
            hold_evidence(recorded, actor, &windows, now),
        )?;
        tx.commit()?;
    }
    result
}

pub(crate) fn merge(
    db: &mut Client,
    id: &str,
    connection: &str,
    check_only: bool,
    actor: &str,
) -> Result<(), Error> {
    merge_with_request(db, id, connection, check_only, actor, None)
}

pub(super) fn merge_with_request(
    db: &mut Client,
    id: &str,
    connection: &str,
    check_only: bool,
    actor: &str,
    request: Option<&Value>,
) -> Result<(), Error> {
    merge_inner(db, id, connection, check_only, actor, request, None)
}

pub(super) fn merge_inner(
    db: &mut Client,
    id: &str,
    connection: &str,
    check_only: bool,
    actor: &str,
    request: Option<&Value>,
    job: Option<&crate::postgres_worker::Job>,
) -> Result<(), Error> {
    locked(db, id, |db| {
        let saved = publication(db, id)?;
        if !check_only {
            scheduled::validate_publication(&saved, request)?;
        }
        let current = candidate(db, id)?
            .ok_or("Merging requires an intact verified patch and passing checks.")?;
        if !check_only {
            require_policy(db, id, &current)?;
        }
        let recorded = Published::from_audit(&saved, &current)
            .ok_or("Publish this verified patch through PatchRocket before merging.")?;
        let dest = destination(db, connection)?
            .filter(|dest| recorded.matches(dest) && dest.allowed(&current))
            .ok_or("Choose a managed connection for the published repository.")?;
        if check_only && let Some(request) = request {
            scheduled::validate_observation(&saved, &current, &dest, request)?;
        }
        if merge_evidence(db, id, &saved)?["confirmed"] == true {
            if check_only && request.is_none() {
                let mut tx = db.transaction()?;
                tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
                if publication(&mut tx, id)? == saved {
                    scheduled::recover_postgres(&mut tx, id, &saved, actor)?;
                }
                if let Some(job) = job {
                    placed::require_lease(job.finish(&mut tx, crate::worker::now(), None)?)?;
                }
                tx.commit()?;
            }
            return Ok(());
        }
        if check_only && request.is_none() {
            if let Some(job) = job {
                let read = crate::database::read::Connection::borrowed_postgres(db);
                let payload =
                    placed::check_payload(&read, id, connection, actor, &saved, &dest, false)?;
                placed::validate_check(payload.as_ref(), &job.payload, job.transport())?;
            } else {
                let mut tx = db.transaction()?;
                tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
                let read = crate::database::read::Connection::borrowed_transaction(&mut tx);
                let payload =
                    placed::check_payload(&read, id, connection, actor, &saved, &dest, true)?;
                if let Some(payload) = payload {
                    let route = placed::transport(&payload)?;
                    let existing = placed::pending(&read, placed::CHECK_KIND, &payload, &route)?;
                    drop(read);
                    if publication(&mut tx, id)? != saved
                        || destination(&mut tx, connection)?.as_ref() != Some(&dest)
                    {
                        return Err(
                            "The publication or repository changed. Refresh before checking again."
                                .into(),
                        );
                    }
                    if existing.is_none() {
                        crate::queue::enqueue_postgres(
                            &mut tx,
                            &route,
                            placed::CHECK_KIND,
                            &payload.to_string(),
                            crate::worker::now(),
                        )?;
                    }
                    tx.commit()?;
                    return Ok(());
                }
                drop(read);
                tx.commit()?;
            }
        }

        if !check_only {
            scheduled::validate_dispatch(
                &crate::database::read::Connection::borrowed_postgres(db),
                id,
                request,
                &saved,
                &current,
                &dest,
            )?;
        }
        if !check_only {
            enforce_merge_windows(db, id, &recorded, &dest, actor)?;
            if request.is_none() && scheduled::queue_postgres_mode(db, id, connection, actor, true)?
            {
                return Ok(());
            }
        }
        let mut maintenance = Value::Null;
        let bundle = checked_bundle(&dest, secrets::bundle_postgres(db, &dest.credential))
            .map_err(PreDispatchHold)?;
        let token = bundle["token"].as_str().expect("validated bundle");
        let merged = provider_merge(&dest, &recorded, id, &current, token, check_only, || {
            recheck_argo_helm_tag(&current, |tag, platform, recorded, data| {
                recheck_argo_helm_postgres(db, tag, platform, recorded, data)
            })?;
            if candidate(db, id)?.as_ref() != Some(&current)
                || publication(db, id)? != saved
                || destination(db, connection)?.as_ref() != Some(&dest)
            {
                return Err(
                    "The change, connection, or publication advanced. Refresh before merging."
                        .into(),
                );
            }
            require_policy(db, id, &current)?;
            scheduled::validate_dispatch(
                &crate::database::read::Connection::borrowed_postgres(db),
                id,
                request,
                &saved,
                &current,
                &dest,
            )?;
            maintenance = enforce_merge_windows(db, id, &recorded, &dest, actor)?;
            Ok(())
        });
        let merged = placed::check_result(merged, job.is_some())?;
        let mut tx = db.transaction()?;
        tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
        if candidate(&mut tx, id)?.as_ref() != Some(&current) || publication(&mut tx, id)? != saved
        {
            return Err(
                "The change or publication advanced. Refresh and check the provider result.".into(),
            );
        }
        if let Some(job) = job {
            if destination(&mut tx, connection)?.as_ref() != Some(&dest) {
                return Err("The repository changed during provider confirmation.".into());
            }
            let read = crate::database::read::Connection::borrowed_transaction(&mut tx);
            let payload =
                placed::check_payload(&read, id, connection, actor, &saved, &dest, false)?;
            placed::validate_check(payload.as_ref(), &job.payload, job.transport())?;
            drop(read);
            placed::require_lease(job.finish(&mut tx, crate::worker::now(), None)?)?;
        }
        if !check_only && let Some(request) = request {
            scheduled::validate_lease(
                &crate::database::read::Connection::borrowed_transaction(&mut tx),
                request,
                true,
            )?;
        }
        let evidence = merge_evidence(&mut tx, id, &saved)?;
        if maintenance.is_null() {
            maintenance = evidence["maintenance"].clone();
        }
        if evidence.is_null() || (evidence["confirmed"] != true && merged.commit.is_some()) {
            event(
                &mut tx,
                id,
                "merge",
                merged.evidence(&recorded, &saved, actor, maintenance),
            )?;
        }
        if check_only
            && request.is_none()
            && (merged.commit.is_some() || evidence["confirmed"] == true)
        {
            scheduled::recover_postgres(&mut tx, id, &saved, actor)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires PATCHROCKET_TEST_POSTGRES_DSN_FILE"]
    fn postgres_publication_retry_preserves_original_receipts() {
        let path = std::env::var("PATCHROCKET_TEST_POSTGRES_DSN_FILE").unwrap();
        let dsn = std::fs::read_to_string(path).unwrap();
        let mut db = crate::database::postgresql::connect(dsn.trim()).unwrap();
        db.batch_execute(
            "CREATE TEMP TABLE audit(id TEXT, change_id TEXT, kind TEXT, created_at TEXT, data TEXT)",
        )
        .unwrap();
        let mut tx = db.transaction().unwrap();
        let mut payload =
            json!({"url":"https://github.com/acme/demo/pull/42","head":"b".repeat(40)});
        event(&mut tx, "legacy", "export", payload.clone()).unwrap();
        payload["base_revision"] = json!("a".repeat(40));
        record_publication(&mut tx, "legacy", payload.clone(), "retrying-operator").unwrap();
        record_publication(&mut tx, "current", payload.clone(), "publisher").unwrap();
        record_publication(&mut tx, "current", payload, "retrying-operator").unwrap();
        tx.commit().unwrap();

        let receipts = db
            .query("SELECT data FROM audit ORDER BY change_id", &[])
            .unwrap();
        assert_eq!(receipts.len(), 2);
        let current: Value = serde_json::from_str(receipts[0].get(0)).unwrap();
        assert_eq!(current["actor"], "publisher");
        assert_eq!(current["base_revision"], "a".repeat(40));
        let legacy: Value = serde_json::from_str(receipts[1].get(0)).unwrap();
        assert!(legacy["actor"].is_null());
        assert!(legacy["base_revision"].is_null());
    }
}
