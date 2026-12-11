use super::*;

pub(super) const INITIAL_DELAY: i64 = 15;
const RETRY_DELAYS: [i64; 4] = [30, 60, 120, 240];
const TIMEOUT: &str =
    "The provider still has no confirmed merge. Check provider status before retrying.";
const STALE: &str = "The publication changed before scheduled merge confirmation.";

pub(super) fn begin(record: &mut Value, job: i64, next: i64) {
    record["status"] = json!("confirming");
    record["confirmation_job"] = json!(job);
    record["confirmation_attempts"] = json!(0);
    record["next_confirmation_at"] = json!(next);
    record["confirmation_result"] = Value::Null;
    record["note"] = Value::Null;
}

fn current(db: &Read<'_>, id: &str, job: i64, lock: &str) -> Result<Option<Value>, Error> {
    Ok(state(db, id, lock)?
        .filter(|record| record["status"] == "confirming" && record["confirmation_job"] == job))
}

enum Observation {
    Confirmed(Value),
    Pending {
        result: String,
        retry_at: Option<i64>,
    },
    Changed,
    PlacementChanged,
}

pub(super) fn same_publication(saved: &Value, record: &Value) -> bool {
    let binding = &record["binding"];
    saved["head"].is_string()
        && saved["head"] == binding["head"]
        && saved["url"] == binding["url"]
        && saved["patch_sha256"] == binding["fingerprint"]
        && binding
            .get("base")
            .is_none_or(|base| base == &saved["base"])
        && saved
            .get("base_revision")
            .is_none_or(|revision| revision == &binding["revision"])
}

pub(super) fn evidence(record: &Value) -> Value {
    json!({"attempts":record["confirmation_attempts"],
        "next_at":record["next_confirmation_at"],"last_result":record["confirmation_result"]})
}

fn pending(error: Option<&Error>) -> Observation {
    let issue = error.and_then(|error| {
        error
            .downcast_ref::<PreDispatchHold>()
            .map_or(error, |hold| &hold.0)
            .downcast_ref::<ProviderIssue>()
    });
    let result = match issue {
        Some(ProviderIssue::Http { status, retry_at })
            if status.as_u16() == 429 || status.as_u16() == 403 && retry_at.is_some() =>
        {
            "The provider rate-limited the confirmation check.".into()
        }
        Some(ProviderIssue::Http { status, .. }) if status.as_u16() == 401 || status.as_u16() == 403 =>
            "The provider denied access. Check the managed repository credential.".into(),
        Some(ProviderIssue::Http { status, .. }) if status.as_u16() == 404 =>
            "The pull request was unavailable. Check its URL and the managed repository credential.".into(),
        Some(issue) => issue.to_string(),
        None if error.is_none() => "The provider has yet to confirm the merge.".into(),
        None => "The confirmation check failed. Review the pull request and its managed repository connection.".into(),
    };
    let retry_at = match issue {
        Some(ProviderIssue::Http { retry_at, .. }) => *retry_at,
        _ => None,
    };
    Observation::Pending { result, retry_at }
}

pub(super) fn resume_at(record: &Value, now: i64) -> i64 {
    record["provider_retry_at"].as_i64().unwrap_or(now).max(now)
}

fn finish(record: &mut Value, observation: Observation, at: i64) -> Option<i64> {
    record["actor"] = json!("worker");
    let attempts = record["confirmation_attempts"].as_u64().unwrap_or_default();
    record["confirmation_attempts"] = json!(attempts + 1);
    record["next_confirmation_at"] = Value::Null;
    record["provider_retry_at"] = Value::Null;
    let note = match observation {
        Observation::Confirmed(evidence) => {
            confirm_record(record, &evidence);
            return None;
        }
        Observation::Changed => {
            record["confirmation_result"] = Value::Null;
            STALE
        }
        Observation::PlacementChanged => {
            record["confirmation_result"] = Value::Null;
            WORKER_CHANGED
        }
        Observation::Pending { result, retry_at } => {
            record["confirmation_result"] = json!(result);
            record["provider_retry_at"] = json!(retry_at);
            if let Some(delay) = RETRY_DELAYS.get(attempts as usize) {
                let next = (at + delay).max(retry_at.unwrap_or(at));
                record["next_confirmation_at"] = json!(next);
                return Some(next);
            }
            TIMEOUT
        }
    };
    record["status"] = json!("unconfirmed");
    record["note"] = json!(note);
    None
}

pub(super) fn sqlite(
    db: &mut Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    let id = job.payload["change"].as_str().unwrap_or_default();
    let error = if let Some(record) = current(&Read::Sqlite(db), id, job.id, "")?
        && placement_matches(&Read::Sqlite(db), &record, &job.payload, job.transport())?
        && same_publication(&saved_publication(db, id)?, &record)
    {
        let connection = record["connection"].as_str().unwrap_or_default();
        merge_with_request(db, id, connection, true, "worker", Some(&record)).err()
    } else {
        None
    };
    let at = crate::worker::now();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(mut record) = current(&Read::Sqlite(&tx), id, job.id, "")? else {
        return Ok(if job.complete(&tx, at)? {
            tx.commit()?;
            "superseded"
        } else {
            "lease_lost"
        });
    };
    let saved = saved_publication(&tx, id)?;
    let observation = if same_publication(&saved, &record) {
        let evidence = merge_evidence(&tx, id, &saved)?;
        if evidence["confirmed"] == true {
            Observation::Confirmed(evidence)
        } else if !placement_matches(&Read::Sqlite(&tx), &record, &job.payload, job.transport())? {
            Observation::PlacementChanged
        } else {
            pending(error.as_ref())
        }
    } else {
        Observation::Changed
    };
    let retry = finish(&mut record, observation, at);
    let ok = if let Some(retry) = retry {
        job.defer(&tx, at, retry)?
    } else if let Some(note) = record["note"].as_str() {
        job.fail(&tx, at, note)?
    } else {
        job.complete(&tx, at)?
    };
    if !ok {
        return Ok("lease_lost");
    }
    save_sqlite(
        &tx,
        id,
        &record,
        if retry.is_some() {
            "merge_confirmation_waiting"
        } else {
            "merge_confirmation_finished"
        },
    )?;
    tx.commit()?;
    Ok(if retry.is_some() {
        "deferred"
    } else if record["note"].is_string() {
        "failed"
    } else {
        "complete"
    })
}

pub(super) fn postgres(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    let id = job.payload["change"].as_str().unwrap_or_default();
    let error = if let Some(record) = current(&Read::borrowed_postgres(db), id, job.id, "")?
        && placement_matches(
            &Read::borrowed_postgres(db),
            &record,
            &job.payload,
            job.transport(),
        )?
        && same_publication(&postgres::publication(db, id)?, &record)
    {
        let connection = record["connection"].as_str().unwrap_or_default();
        postgres::merge_with_request(db, id, connection, true, "worker", Some(&record)).err()
    } else {
        None
    };
    let at = crate::worker::now();
    let mut tx = db.transaction()?;
    let Some(mut record) = current(&Read::borrowed_generic(&mut tx), id, job.id, " FOR UPDATE")?
    else {
        return Ok(if job.finish(&mut tx, at, None)? {
            tx.commit()?;
            "superseded"
        } else {
            "lease_lost"
        });
    };
    let saved = postgres::publication(&mut tx, id)?;
    let observation = if same_publication(&saved, &record) {
        let evidence = postgres::merge_evidence(&mut tx, id, &saved)?;
        if evidence["confirmed"] == true {
            Observation::Confirmed(evidence)
        } else if !placement_matches(
            &Read::borrowed_generic(&mut tx),
            &record,
            &job.payload,
            job.transport(),
        )? {
            Observation::PlacementChanged
        } else {
            pending(error.as_ref())
        }
    } else {
        Observation::Changed
    };
    let retry = finish(&mut record, observation, at);
    let ok = if let Some(retry) = retry {
        job.defer(&mut tx, at, retry)?
    } else {
        job.finish(&mut tx, at, record["note"].as_str())?
    };
    if !ok {
        return Ok("lease_lost");
    }
    save_postgres(
        &mut tx,
        id,
        &record,
        if retry.is_some() {
            "merge_confirmation_waiting"
        } else {
            "merge_confirmation_finished"
        },
    )?;
    tx.commit()?;
    Ok(if retry.is_some() {
        "deferred"
    } else if record["note"].is_string() {
        "failed"
    } else {
        "complete"
    })
}

#[test]
fn confirmation_retries_only_within_the_attempt_limit() {
    let mut record = json!({});
    begin(&mut record, 42, 1000);
    for delay in RETRY_DELAYS {
        assert_eq!(finish(&mut record, pending(None), 1000), Some(1000 + delay));
        assert_eq!(record["status"], "confirming");
        assert_eq!(record["next_confirmation_at"], 1000 + delay);
    }
    assert_eq!(finish(&mut record, pending(None), 1000), None);
    assert_eq!(record["status"], "unconfirmed");
    assert_eq!(record["confirmation_attempts"], 5);
    assert!(record["next_confirmation_at"].is_null());
    let credential_error: Error = PreDispatchHold(
        ProviderIssue::Http {
            status: reqwest::StatusCode::FORBIDDEN,
            retry_at: None,
        }
        .into(),
    )
    .into();
    let Observation::Pending { result, .. } = pending(Some(&credential_error)) else {
        panic!("Expected a pending provider check");
    };
    assert_eq!(
        result,
        "The provider denied access. Check the managed repository credential."
    );
    assert_eq!(record["note"], TIMEOUT);

    begin(&mut record, 43, 1000);
    let commit = "d".repeat(40);
    assert_eq!(
        finish(
            &mut record,
            Observation::Confirmed(json!({"commit":commit})),
            1000
        ),
        None
    );
    assert_eq!(record["status"], "confirmed");
    assert_eq!(record["merge_commit"], commit);
    assert!(record["note"].is_null());
}

#[test]
fn confirmation_backoff_survives_the_retry_limit_and_resume() {
    let mut record = json!({});
    begin(&mut record, 42, 1000);
    let limited: Error = PreDispatchHold(
        ProviderIssue::Http {
            status: reqwest::StatusCode::TOO_MANY_REQUESTS,
            retry_at: Some(1700),
        }
        .into(),
    )
    .into();
    assert_eq!(
        finish(&mut record, pending(Some(&limited)), 1000),
        Some(1700)
    );
    assert_eq!(
        record["confirmation_result"],
        "The provider rate-limited the confirmation check."
    );
    record["confirmation_attempts"] = json!(4);
    let unavailable: Error = ProviderIssue::Http {
        status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
        retry_at: Some(2600),
    }
    .into();
    assert_eq!(finish(&mut record, pending(Some(&unavailable)), 1700), None);
    assert_eq!(record["status"], "unconfirmed");
    assert_eq!(resume_at(&record, 1800), 2600);
    assert_eq!(resume_at(&record, 2700), 2700);
}

#[test]
fn confirmation_worker_stops_when_the_publication_changes() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../../schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let id = "cccccccccccccccccccccccc";
    let at = crate::worker::now();
    let job =
        crate::queue::enqueue(&db, "jobs", KIND, &json!({"change":id,"observe":true}), at).unwrap();
    let mut record = json!({"binding":{"head":"same","url":"https://example.test/pr/1",
        "base":"production","revision":"verified","fingerprint":"patch"}});
    let mut matching = json!({"head":"same","url":"https://example.test/pr/1","base":"production",
        "base_revision":"verified","patch_sha256":"patch"});
    assert!(same_publication(&matching, &record));
    matching["base_revision"] = json!("different");
    assert!(!same_publication(&matching, &record));
    matching.as_object_mut().unwrap().remove("base_revision");
    assert!(same_publication(&matching, &record));
    begin(&mut record, job, at);
    db.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
        params![key(id), record.to_string()],
    )
    .unwrap();
    audit(
        &db,
        id,
        "export",
        &json!({"head":"same","url":"https://example.test/pr/1","base":"staging",
            "base_revision":"verified","patch_sha256":"patch"}),
    )
    .unwrap();
    let claimed = crate::queue::claim(&mut db, "jobs", at, crate::worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(sqlite(&mut db, &claimed).unwrap(), "failed");
    let record = state(&Read::Sqlite(&db), id, "").unwrap().unwrap();
    assert_eq!(record["status"], "unconfirmed");
    assert_eq!(record["note"], STALE);
    assert!(
        crate::queue::claim(&mut db, "jobs", at, crate::worker::LEASE_SECONDS)
            .unwrap()
            .is_none()
    );
}
