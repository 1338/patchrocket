use super::*;
use crate::{database::read::Connection as Read, maintenance_window};
use ::postgres::{Client, Transaction};

mod confirmation;

pub(crate) const KIND: &str = "merge-pull-request";
const WORKER_CHANGED: &str = "The publication repository or its worker assignment changed. Review Settings and queue the operation again.";

pub(super) fn scheduled_worker(
    db: &Read<'_>,
    connection: &str,
    lock: bool,
) -> Result<Option<String>, Error> {
    let query = format!(
        "SELECT json_extract(data, '$.inventory_worker') FROM inventory_connections
         WHERE id=?1 AND kind='repository'{}",
        if lock { " FOR SHARE" } else { "" },
    );
    Ok(db
        .one(&query, &[&connection], |row| {
            row.get::<_, Option<String>>(0)
        })?
        .flatten())
}

fn current_worker(db: &Read<'_>, record: &Value) -> Result<Option<String>, Error> {
    let connection = record["connection"].as_str().unwrap_or_default();
    placed::worker(
        db,
        connection,
        record["publication_cluster_connection_id"].as_str(),
        false,
    )
}

fn placement_matches(
    db: &Read<'_>,
    record: &Value,
    payload: &Value,
    transport: &str,
) -> Result<bool, Error> {
    let connection = record["connection"].as_str().unwrap_or_default();
    let worker = match current_worker(db, record) {
        Err(error) if error.is::<placed::PlacementConflict>() => return Ok(false),
        result => result?,
    };
    Ok(
        crate::queue::repository_queue(worker.as_deref()) == transport
            && payload["connection_id"]
                .as_str()
                .is_none_or(|id| id == connection),
    )
}

fn placed_payload(id: &str, record: &Value, observe: bool) -> Value {
    json!({"change":id,"observe":observe,"connection_id":record["connection"],
        "worker_installation":record["worker_installation"],"publication_cluster_connection_id":record["publication_cluster_connection_id"]})
}

fn key(id: &str) -> String {
    format!("merge-queue:{id}")
}

pub(super) fn state(db: &Read<'_>, id: &str, lock: &str) -> Result<Option<Value>, Error> {
    db.one(
        &format!("SELECT data FROM operator_settings WHERE id=?{lock}"),
        &[&key(id)],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )
}

pub(super) fn view(db: &Read<'_>, id: &str, saved: &Value) -> Result<Option<Value>, Error> {
    Ok(state(db, id, "")?.map(|record| {
        json!({
            "status":record["status"],"window":record["window"],"note":record["note"],"immediate":record["immediate"] == true,
            "base":record["binding"]["base"].as_str().filter(|value| remote_git::valid_base(value)),
            "can_recover":can_recover(&record, saved),
            "can_resume_confirmation":can_resume_confirmation(&record, saved),
            "confirmation":confirmation::evidence(&record),
        })
    }))
}

fn can_recover(record: &Value, saved: &Value) -> bool {
    matches!(
        record["status"].as_str(),
        Some("confirming" | "unconfirmed" | "submitted")
    ) && confirmation::same_publication(saved, record)
}

fn can_resume_confirmation(record: &Value, saved: &Value) -> bool {
    record["status"] == "unconfirmed"
        && record["binding"]["revision"].is_string()
        && record["binding"]["remote"].is_string()
        && confirmation::same_publication(saved, record)
}

pub(crate) fn queue_list(
    db: &Read<'_>,
    filter: &str,
    lookup: &str,
    page: i64,
) -> Result<Value, Error> {
    const PAGE_SIZE: i64 = 25;
    let limit = PAGE_SIZE + 1;
    let offset = page.saturating_sub(1).saturating_mul(PAGE_SIZE);
    let mut rows = db.query(
        "WITH merges AS (
             SELECT c.id, COALESCE(json_extract(c.data, '$.title'), c.id) AS title, s.data,
                    json_extract(s.data, '$.status') AS state,
                    CAST(json_extract(s.data, '$.window.starts_at') AS BIGINT) AS opens,
                    CAST(json_extract(s.data, '$.window.ends_at') AS BIGINT) AS closes
             FROM operator_settings s JOIN changes c ON s.id='merge-queue:' || c.id
             WHERE s.id LIKE 'merge-queue:%'
         )
         SELECT id,title,state,opens,closes,data FROM merges
         WHERE (?1='' OR (?1='pending' AND state IN ('queued','running','confirming'))
             OR (?1='attention' AND state IN ('held','unconfirmed','expired'))
             OR (?1='closed' AND state IN ('submitted','confirmed','cancelled')))
             AND (?4='' OR id=?4)
         ORDER BY CASE WHEN state IN ('queued','running','confirming') THEN 0
                       WHEN state IN ('held','unconfirmed','expired') THEN 1 ELSE 2 END,
                  CASE WHEN state IN ('queued','running','confirming') THEN opens END ASC, opens DESC,id LIMIT ?2 OFFSET ?3",
        &[&filter, &limit, &offset, &lookup],
        |row| {
            let record: Value = serde_json::from_str(&row.get::<_, String>(5)?)?;
            Ok(json!({
                "id":row.get::<_, String>(0)?, "title":row.get::<_, String>(1)?,
                "status":row.get::<_, String>(2)?, "opens":row.get::<_, i64>(3)?, "closes":row.get::<_, Option<i64>>(4)?,
                "immediate":record["immediate"] == true,
                "requested_by":record["requested_by"],"note":record["note"],"worker_installation":record["worker_installation"],
                "base":record["binding"]["base"].as_str().filter(|value| remote_git::valid_base(value)),
                "merge_commit": record["merge_commit"].as_str().filter(|value| commit_id(value)),
                "confirmation":confirmation::evidence(&record),
            }))
        },
    )?;
    let next = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    Ok(json!({"rows":rows,"state":filter,"lookup":lookup,"page":page,"next":next}))
}

fn active(record: &Value) -> bool {
    matches!(
        record["status"].as_str(),
        Some("queued" | "running" | "confirming")
    )
}

fn binding(
    publication: &Value,
    candidate: &Candidate,
    dest: &Destination,
    windows: &[Value],
) -> Value {
    json!({"url":publication["url"],"head":publication["head"],"fingerprint":candidate.fingerprint,
        "revision":candidate.revision,"base":publication["base"],"remote":dest.remote,"windows":windows})
}

fn prepare(
    db: &Read<'_>,
    id: &str,
    connection: &str,
    actor: &str,
    saved: &Value,
    (candidate, dest): (&Candidate, &Destination),
    immediate: bool,
) -> Result<Value, Error> {
    if state(db, id, "")?.as_ref().is_some_and(active) {
        return Err("A merge is already queued for this pull request.".into());
    }
    let windows = merge_windows(db, dest)?;
    let now = crate::worker::now();
    let window = if immediate {
        dispatch_windows(&windows, now)?;
        maintenance_window::overlap(&windows, now).map_or_else(
            || json!({"starts_at":now}),
            |open| json!({"starts_at":now,"ends_at":open.ends_at}),
        )
    } else {
        json!(
            maintenance_window::overlap(&windows, now)
                .filter(|window| window.starts_at > now)
                .ok_or("Choose a repository with an upcoming common maintenance window.")?
        )
    };
    Ok(json!({
        "change":id,"connection":connection,"requested_by":actor,"actor":actor,"status":"queued",
        "binding":binding(saved,candidate,dest,&windows),"window":window,"immediate":immediate
    }))
}

fn window_closed(record: &Value, now: i64) -> bool {
    record["window"]["ends_at"]
        .as_i64()
        .map_or(record["immediate"] != true, |end| now >= end)
}

fn dispatch_binding_matches(request: &Value, mut expected: Value) -> bool {
    let recorded = &request["binding"];
    if recorded.get("base").is_none() {
        expected
            .as_object_mut()
            .expect("publication binding")
            .remove("base");
    }
    recorded == &expected
}

pub(super) fn validate_publication(saved: &Value, request: Option<&Value>) -> Result<(), Error> {
    if request.is_some_and(|request| !confirmation::same_publication(saved, request)) {
        return Err(PreDispatchHold("The recorded publication changed after this merge was queued. Review the current pull request and base branch before scheduling again.".into()).into());
    }
    Ok(())
}

pub(super) fn validate_lease(db: &Read<'_>, request: &Value, lock: bool) -> Result<(), Error> {
    let Some(attempt) = request["dispatch_attempt"].as_i64() else {
        return Ok(());
    };
    let job = request["job"].as_i64().ok_or("The merge job is missing.")?;
    let query = format!(
        "SELECT id FROM rust_jobs WHERE id=?1 AND attempts=?2 AND kind=?3 AND lease_until>?4
         AND finished_at IS NULL{}",
        if lock { " FOR UPDATE" } else { "" },
    );
    if db
        .one(
            &query,
            &[&job, &attempt, &KIND, &crate::worker::now()],
            |row| row.get::<_, i64>(0),
        )?
        .is_none()
    {
        return Err(PreDispatchHold(
            "The merge worker lease expired. Check provider status before retrying.".into(),
        )
        .into());
    }
    Ok(())
}

pub(super) fn validate_dispatch(
    db: &Read<'_>,
    id: &str,
    request: Option<&Value>,
    saved: &Value,
    candidate: &Candidate,
    dest: &Destination,
) -> Result<(), Error> {
    let current = state(db, id, "")?;
    if let Some(request) = request {
        validate_publication(saved, Some(request))?;
        validate_lease(db, request, false)?;
        let now = crate::worker::now();
        if !current
            .is_some_and(|entry| entry["job"] == request["job"] && entry["status"] == "running")
            || !dispatch_binding_matches(
                request,
                binding(saved, candidate, dest, &merge_windows(db, dest)?),
            )
            || request["window"]["starts_at"]
                .as_i64()
                .is_none_or(|at| now < at)
            || window_closed(request, now)
            || (request.get("publication_cluster_connection_id").is_some()
                && request["publication_cluster_connection_id"].as_str()
                    != placed::argo_cluster(candidate)?.as_deref())
            || (request.get("worker_installation").is_some()
                && request["worker_installation"].as_str()
                    != current_worker(db, request)?.as_deref())
        {
            return Err(PreDispatchHold("The repository settings or scheduled window changed. Review the settings before scheduling again.".into()).into());
        }
    } else if current.as_ref().is_some_and(active) {
        return Err("A scheduled merge is active for this pull request. View its status in the queue before merging manually.".into());
    }
    Ok(())
}

pub(crate) fn queue_sqlite(
    db: &mut Connection,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<(), Error> {
    queue_sqlite_mode(db, id, connection, actor, false)?;
    Ok(())
}

pub(super) fn queue_sqlite_mode(
    db: &mut Connection,
    id: &str,
    connection: &str,
    actor: &str,
    immediate: bool,
) -> Result<bool, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let candidate = candidate(&tx, id)?
        .ok_or("Merging requires an intact verified patch and passing checks.")?;
    require_merge_policy(&tx, id, &candidate)?;
    let saved = saved_publication(&tx, id)?;
    let dest = eligible_destination(destination(&tx, connection)?, &saved, &candidate)?;
    if merge_evidence(&tx, id, &saved)?["confirmed"] == true {
        return Err("The provider has already confirmed this merge.".into());
    }
    let cluster = placed::argo_cluster(&candidate)?;
    let worker = placed::worker(&Read::Sqlite(&tx), connection, cluster.as_deref(), false)?;
    if immediate && worker.is_none() {
        return Ok(false);
    }
    let mut record = prepare(
        &Read::Sqlite(&tx),
        id,
        connection,
        actor,
        &saved,
        (&candidate, &dest),
        immediate,
    )?;
    record["worker_installation"] = json!(worker);
    record["publication_cluster_connection_id"] = json!(cluster);
    let job = crate::queue::enqueue(
        &tx,
        &crate::queue::repository_queue(worker.as_deref()),
        KIND,
        &placed_payload(id, &record, false),
        opens(&record)?,
    )?;
    record["job"] = json!(job);
    save_sqlite(&tx, id, &record, "merge_scheduled")?;
    tx.commit()?;
    Ok(true)
}

pub(crate) fn queue_postgres(
    db: &mut Client,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<(), Error> {
    queue_postgres_mode(db, id, connection, actor, false)?;
    Ok(())
}

pub(super) fn queue_postgres_mode(
    db: &mut Client,
    id: &str,
    connection: &str,
    actor: &str,
    immediate: bool,
) -> Result<bool, Error> {
    let mut tx = db.transaction()?;
    lock_change(&mut tx, id)?;
    let candidate = postgres::candidate(&mut tx, id)?
        .ok_or("Merging requires an intact verified patch and passing checks.")?;
    postgres::require_policy(&mut tx, id, &candidate)?;
    let saved = postgres::publication(&mut tx, id)?;
    let dest = eligible_destination(
        postgres::destination(&mut tx, connection)?,
        &saved,
        &candidate,
    )?;
    if postgres::merge_evidence(&mut tx, id, &saved)?["confirmed"] == true {
        return Err("The provider has already confirmed this merge.".into());
    }
    let cluster = placed::argo_cluster(&candidate)?;
    let worker = placed::worker(
        &Read::borrowed_generic(&mut tx),
        connection,
        cluster.as_deref(),
        true,
    )?;
    if immediate && worker.is_none() {
        return Ok(false);
    }
    let mut record = prepare(
        &Read::borrowed_generic(&mut tx),
        id,
        connection,
        actor,
        &saved,
        (&candidate, &dest),
        immediate,
    )?;
    record["worker_installation"] = json!(worker);
    record["publication_cluster_connection_id"] = json!(cluster);
    let job = crate::queue::enqueue_postgres(
        &mut tx,
        &crate::queue::repository_queue(worker.as_deref()),
        KIND,
        &placed_payload(id, &record, false).to_string(),
        opens(&record)?,
    )?;
    record["job"] = json!(job);
    save_postgres(&mut tx, id, &record, "merge_scheduled")?;
    tx.commit()?;
    Ok(true)
}

fn resume_record(
    record: Option<Value>,
    saved: &Value,
    candidate: &Candidate,
    dest: &Destination,
    connection: &str,
    actor: &str,
) -> Result<Value, Error> {
    let mut record = record
        .filter(|record| can_resume_confirmation(record, saved))
        .ok_or(
            "Only an unconfirmed scheduled merge with the same publication can resume checks.",
        )?;
    validate_observation(saved, candidate, dest, &record)?;
    record["connection"] = json!(connection);
    record["actor"] = json!(actor);
    record["previous_confirmation_job"] = record["confirmation_job"].clone();
    Ok(record)
}

pub(crate) fn resume_confirmation_sqlite(
    db: &mut Connection,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let saved = saved_publication(&tx, id)?;
    let candidate = candidate(&tx, id)?
        .ok_or("Checking merge status requires the verified patch and its passing checks.")?;
    let dest = eligible_destination(destination(&tx, connection)?, &saved, &candidate)?;
    let mut record = resume_record(
        state(&Read::Sqlite(&tx), id, "")?,
        &saved,
        &candidate,
        &dest,
        connection,
        actor,
    )?;
    if merge_evidence(&tx, id, &saved)?["confirmed"] == true {
        recover_sqlite(&tx, id, &saved, actor)?;
    } else {
        let next = confirmation::resume_at(&record, crate::worker::now());
        let cluster = placed::argo_cluster(&candidate)?;
        let worker = placed::worker(&Read::Sqlite(&tx), connection, cluster.as_deref(), false)?;
        record["publication_cluster_connection_id"] = json!(cluster);
        record["worker_installation"] = json!(worker);
        let job = crate::queue::enqueue(
            &tx,
            &crate::queue::repository_queue(worker.as_deref()),
            KIND,
            &placed_payload(id, &record, true),
            next,
        )?;
        confirmation::begin(&mut record, job, next);
        save_sqlite(&tx, id, &record, "merge_confirmation_resumed")?;
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn resume_confirmation_postgres(
    db: &mut Client,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<(), Error> {
    let mut tx = db.transaction()?;
    lock_change(&mut tx, id)?;
    let saved = postgres::publication(&mut tx, id)?;
    let candidate = postgres::candidate(&mut tx, id)?
        .ok_or("Checking merge status requires the verified patch and its passing checks.")?;
    let dest = eligible_destination(
        postgres::destination(&mut tx, connection)?,
        &saved,
        &candidate,
    )?;
    let mut record = resume_record(
        state(&Read::borrowed_generic(&mut tx), id, " FOR UPDATE")?,
        &saved,
        &candidate,
        &dest,
        connection,
        actor,
    )?;
    if postgres::merge_evidence(&mut tx, id, &saved)?["confirmed"] == true {
        recover_postgres(&mut tx, id, &saved, actor)?;
    } else {
        let next = confirmation::resume_at(&record, crate::worker::now());
        let cluster = placed::argo_cluster(&candidate)?;
        let worker = placed::worker(
            &Read::borrowed_generic(&mut tx),
            connection,
            cluster.as_deref(),
            true,
        )?;
        record["publication_cluster_connection_id"] = json!(cluster);
        record["worker_installation"] = json!(worker);
        let job: i64 = crate::queue::enqueue_postgres(
            &mut tx,
            &crate::queue::repository_queue(worker.as_deref()),
            KIND,
            &placed_payload(id, &record, true).to_string(),
            next,
        )?;
        confirmation::begin(&mut record, job, next);
        save_postgres(&mut tx, id, &record, "merge_confirmation_resumed")?;
    }
    tx.commit()?;
    Ok(())
}

pub(super) fn validate_observation(
    saved: &Value,
    candidate: &Candidate,
    dest: &Destination,
    request: &Value,
) -> Result<(), Error> {
    let source = &request["binding"];
    if !confirmation::same_publication(saved, request)
        || candidate.fingerprint != source["fingerprint"]
        || candidate.revision != source["revision"]
        || dest.remote != source["remote"]
    {
        return Err("The publication changed before scheduled merge confirmation.".into());
    }
    Ok(())
}

fn eligible_destination(
    dest: Option<Destination>,
    saved: &Value,
    candidate: &Candidate,
) -> Result<Destination, Error> {
    let published = Published::from_audit(saved, candidate)
        .ok_or("Publish this verified patch through PatchRocket before merging.")?;
    dest.filter(|dest| published.matches(dest) && dest.allowed(candidate))
        .ok_or_else(|| "Choose a managed connection for the published repository.".into())
}

fn opens(record: &Value) -> Result<i64, Error> {
    record["window"]["starts_at"]
        .as_i64()
        .ok_or_else(|| "The scheduled merge has no opening time.".into())
}

fn lock_change(tx: &mut Transaction<'_>, id: &str) -> Result<(), Error> {
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?
        .ok_or("Remediation not found.")?;
    Ok(())
}

fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    record: &Value,
    kind: &str,
) -> Result<(), Error> {
    tx.execute("INSERT INTO operator_settings(id,data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        params![key(id), record.to_string()])?;
    audit(tx, id, kind, record)
}

fn save_postgres(
    tx: &mut Transaction<'_>,
    id: &str,
    record: &Value,
    kind: &str,
) -> Result<(), Error> {
    tx.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        &[&key(id), &record.to_string()])?;
    crate::preparation::postgres::event(tx, id, kind, record.clone())
}

fn confirm_record(record: &mut Value, evidence: &Value) {
    record["status"] = json!("confirmed");
    record["note"] = Value::Null;
    record["merge_commit"] = json!(evidence["commit"].as_str().filter(|value| commit_id(value)));
    record["next_confirmation_at"] = Value::Null;
    record["confirmation_result"] = Value::Null;
    record["provider_retry_at"] = Value::Null;
}

fn recovered_record(
    db: &Read<'_>,
    id: &str,
    saved: &Value,
    actor: &str,
    lock: &str,
    evidence: &Value,
) -> Result<Option<Value>, Error> {
    if evidence["confirmed"] != true {
        return Ok(None);
    }
    Ok(state(db, id, lock)?
        .filter(|record| can_recover(record, saved))
        .map(|mut record| {
            confirm_record(&mut record, evidence);
            record["actor"] = json!(actor);
            record
        }))
}

pub(super) fn recover_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    saved: &Value,
    actor: &str,
) -> Result<(), Error> {
    let evidence = merge_evidence(tx, id, saved)?;
    if let Some(record) = recovered_record(&Read::Sqlite(tx), id, saved, actor, "", &evidence)? {
        save_sqlite(tx, id, &record, "merge_schedule_recovered")?;
    }
    Ok(())
}

pub(super) fn recover_postgres(
    tx: &mut Transaction<'_>,
    id: &str,
    saved: &Value,
    actor: &str,
) -> Result<(), Error> {
    let evidence = postgres::merge_evidence(tx, id, saved)?;
    if let Some(record) = recovered_record(
        &Read::borrowed_generic(tx),
        id,
        saved,
        actor,
        " FOR UPDATE",
        &evidence,
    )? {
        save_postgres(tx, id, &record, "merge_schedule_recovered")?;
    }
    Ok(())
}

fn cancellable(db: &Read<'_>, id: &str, actor: &str, lock: &str) -> Result<Value, Error> {
    let mut record = state(db, id, lock)?
        .filter(|record| record["status"] == "queued")
        .ok_or("Only queued merges can be cancelled.")?;
    record["status"] = json!("cancelled");
    record["actor"] = json!(actor);
    Ok(record)
}

pub(crate) fn cancel_sqlite(db: &mut Connection, id: &str, actor: &str) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let record = cancellable(&Read::Sqlite(&tx), id, actor, "")?;
    tx.execute("UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,finished_at=?2 WHERE id=?1 AND kind=?3 AND finished_at IS NULL",
        params![record["job"].as_i64(),crate::worker::now(),KIND])?;
    save_sqlite(&tx, id, &record, "merge_schedule_cancelled")?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn cancel_postgres(db: &mut Client, id: &str, actor: &str) -> Result<(), Error> {
    let mut tx = db.transaction()?;
    lock_change(&mut tx, id)?;
    let record = cancellable(&Read::borrowed_generic(&mut tx), id, actor, " FOR UPDATE")?;
    tx.execute("UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,finished_at=$2 WHERE id=$1 AND kind=$3 AND finished_at IS NULL",
        &[&record["job"].as_i64(), &crate::worker::now(), &KIND])?;
    save_postgres(&mut tx, id, &record, "merge_schedule_cancelled")?;
    tx.commit()?;
    Ok(())
}

fn stopped_confirmation(
    db: &Read<'_>,
    id: &str,
    actor: &str,
    lock: &str,
) -> Result<(Value, i64), Error> {
    let mut record = state(db, id, lock)?
        .filter(|record| record["status"] == "confirming")
        .ok_or("Automatic confirmation is no longer active.")?;
    let job = record["confirmation_job"]
        .as_i64()
        .ok_or("The confirmation job is unavailable.")?;
    record["status"] = json!("unconfirmed");
    record["actor"] = json!(actor);
    record["next_confirmation_at"] = Value::Null;
    record["note"] = json!(
        "Automatic confirmation stopped. Check merge status or resume automatic confirmation."
    );
    Ok((record, job))
}

pub(crate) fn stop_confirmation_sqlite(
    db: &mut Connection,
    id: &str,
    actor: &str,
) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (record, job) = stopped_confirmation(&Read::Sqlite(&tx), id, actor, "")?;
    let stopped = tx.execute(
        "UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,finished_at=?2
         WHERE id=?1 AND kind=?3 AND finished_at IS NULL
           AND json_extract(payload,'$.observe')=1 AND json_extract(payload,'$.change')=?4",
        params![job, crate::worker::now(), KIND, id],
    )?;
    if stopped != 1 {
        return Err("The confirmation job is no longer active. Refresh its status.".into());
    }
    save_sqlite(&tx, id, &record, "merge_confirmation_stopped")?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn stop_confirmation_postgres(
    db: &mut Client,
    id: &str,
    actor: &str,
) -> Result<(), Error> {
    let mut tx = db.transaction()?;
    lock_change(&mut tx, id)?;
    let (record, job) =
        stopped_confirmation(&Read::borrowed_generic(&mut tx), id, actor, " FOR UPDATE")?;
    let stopped = tx.execute(
        "UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,finished_at=$2
         WHERE id=$1 AND kind=$3 AND finished_at IS NULL
           AND payload::jsonb->'observe'='true'::jsonb AND payload::jsonb->>'change'=$4",
        &[&job, &crate::worker::now(), &KIND, &id],
    )?;
    if stopped != 1 {
        return Err("The confirmation job is no longer active. Refresh its status.".into());
    }
    save_postgres(&mut tx, id, &record, "merge_confirmation_stopped")?;
    tx.commit()?;
    Ok(())
}

enum Work {
    Start(Value),
    Finish(Value),
    Superseded,
}

fn work(
    db: &Read<'_>,
    id: &str,
    job: i64,
    at: i64,
    lock: &str,
    placed: (&Value, &str),
) -> Result<Work, Error> {
    let Some(mut record) = state(db, id, lock)?.filter(|entry| {
        entry["job"] == job && matches!(entry["status"].as_str(), Some("queued" | "running"))
    }) else {
        return Ok(Work::Superseded);
    };
    record["actor"] = json!("worker");
    if record["status"] == "running" {
        record["status"] = json!("unconfirmed");
        record["note"] = json!(
            "The previous worker was interrupted. Check provider merge status before trying again."
        );
        return Ok(Work::Finish(record));
    }
    if window_closed(&record, at) {
        record["status"] = json!("expired");
        record["note"] = json!("The scheduled window closed before the worker started.");
        return Ok(Work::Finish(record));
    }
    if !placement_matches(db, &record, placed.0, placed.1)? {
        record["status"] = json!("held");
        record["note"] = json!(WORKER_CHANGED);
        return Ok(Work::Finish(record));
    }
    record["status"] = json!("running");
    Ok(Work::Start(record))
}

fn outcome(record: &mut Value, result: Result<(), Error>) -> &'static str {
    match result {
        Ok(()) => {
            record["status"] = json!("submitted");
            "complete"
        }
        Err(error) if error.is::<PreDispatchHold>() => {
            record["status"] = json!("held");
            record["note"] = json!(format!("Held before merge dispatch. {error}"));
            "failed"
        }
        Err(_) => {
            record["status"] = json!("unconfirmed");
            record["note"] = json!(
                "The scheduled merge did not complete. Check provider merge status and review the current change before retrying."
            );
            "failed"
        }
    }
}

pub(crate) fn sqlite(
    db: &mut Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    if job.payload["observe"] == true {
        return confirmation::sqlite(db, job);
    }
    let Some(id) = job.payload["change"]
        .as_str()
        .filter(|id| crate::server::change_id(id))
    else {
        job.fail(db, crate::worker::now(), "The scheduled merge is invalid.")?;
        return Ok("failed");
    };
    let at = crate::worker::now();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut record = match work(
        &Read::Sqlite(&tx),
        id,
        job.id,
        at,
        "",
        (&job.payload, job.transport()),
    )? {
        Work::Start(mut record) => {
            record["dispatch_attempt"] = json!(job.attempt());
            if !job.renew(&tx, at, crate::worker::LEASE_SECONDS)? {
                return Ok("lease_lost");
            }
            save_sqlite(&tx, id, &record, "merge_schedule_started")?;
            tx.commit()?;
            record
        }
        Work::Finish(record) => {
            if !job.fail(&tx, at, record["note"].as_str().unwrap_or_default())? {
                return Ok("lease_lost");
            }
            save_sqlite(&tx, id, &record, "merge_schedule_finished")?;
            tx.commit()?;
            return Ok("failed");
        }
        Work::Superseded => {
            if !job.complete(&tx, at)? {
                return Ok("lease_lost");
            }
            tx.commit()?;
            return Ok("superseded");
        }
    };
    let result = merge_with_request(
        db,
        id,
        record["connection"].as_str().unwrap_or_default(),
        false,
        record["requested_by"].as_str().unwrap_or("worker"),
        Some(&record),
    );
    let status = outcome(&mut record, result);
    record["actor"] = json!("worker");
    let at = crate::worker::now();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let finished = if status == "complete" {
        job.complete(&tx, at)?
    } else {
        job.fail(&tx, at, record["note"].as_str().unwrap_or_default())?
    };
    if !finished {
        return Ok("lease_lost");
    }
    if status == "complete" {
        let saved = saved_publication(&tx, id)?;
        let evidence = merge_evidence(&tx, id, &saved)?;
        if confirmation::same_publication(&saved, &record) && evidence["confirmed"] == true {
            confirm_record(&mut record, &evidence);
        } else {
            let next = at + confirmation::INITIAL_DELAY;
            let confirmation = crate::queue::enqueue(
                &tx,
                job.transport(),
                KIND,
                &placed_payload(id, &record, true),
                next,
            )?;
            confirmation::begin(&mut record, confirmation, next);
        }
    }
    save_sqlite(&tx, id, &record, "merge_schedule_finished")?;
    tx.commit()?;
    Ok(status)
}

pub(crate) fn postgres(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    if job.payload["observe"] == true {
        return confirmation::postgres(db, job);
    }
    let at = crate::worker::now();
    let mut tx = db.transaction()?;
    let Some(id) = job.payload["change"]
        .as_str()
        .filter(|id| crate::server::change_id(id))
    else {
        job.finish(&mut tx, at, Some("The scheduled merge is invalid."))?;
        tx.commit()?;
        return Ok("failed");
    };
    let mut record = match work(
        &Read::borrowed_generic(&mut tx),
        id,
        job.id,
        at,
        " FOR UPDATE",
        (&job.payload, job.transport()),
    )? {
        Work::Start(mut record) => {
            record["dispatch_attempt"] = json!(job.attempt());
            if !job.renew(&mut tx, at)? {
                return Ok("lease_lost");
            }
            save_postgres(&mut tx, id, &record, "merge_schedule_started")?;
            tx.commit()?;
            record
        }
        Work::Finish(record) => {
            if !job.finish(&mut tx, at, record["note"].as_str())? {
                return Ok("lease_lost");
            }
            save_postgres(&mut tx, id, &record, "merge_schedule_finished")?;
            tx.commit()?;
            return Ok("failed");
        }
        Work::Superseded => {
            if !job.finish(&mut tx, at, None)? {
                return Ok("lease_lost");
            }
            tx.commit()?;
            return Ok("superseded");
        }
    };
    let result = postgres::merge_with_request(
        db,
        id,
        record["connection"].as_str().unwrap_or_default(),
        false,
        record["requested_by"].as_str().unwrap_or("worker"),
        Some(&record),
    );
    let status = outcome(&mut record, result);
    record["actor"] = json!("worker");
    let mut tx = db.transaction()?;
    if !job.finish(&mut tx, crate::worker::now(), record["note"].as_str())? {
        return Ok("lease_lost");
    }
    if status == "complete" {
        let saved = postgres::publication(&mut tx, id)?;
        let evidence = postgres::merge_evidence(&mut tx, id, &saved)?;
        if confirmation::same_publication(&saved, &record) && evidence["confirmed"] == true {
            confirm_record(&mut record, &evidence);
        } else {
            let next = crate::worker::now() + confirmation::INITIAL_DELAY;
            let confirmation = crate::queue::enqueue_postgres(
                &mut tx,
                job.transport(),
                KIND,
                &placed_payload(id, &record, true).to_string(),
                next,
            )?;
            confirmation::begin(&mut record, confirmation, next);
        }
    }
    save_postgres(&mut tx, id, &record, "merge_schedule_finished")?;
    tx.commit()?;
    Ok(status)
}

#[test]
fn queued_dispatch_keeps_the_saved_base_and_accepts_legacy_bindings() {
    let mut request = json!({"binding":{"head":"head","base":"production"}});
    assert!(dispatch_binding_matches(
        &request,
        json!({"head":"head","base":"production"})
    ));
    assert!(!dispatch_binding_matches(
        &request,
        json!({"head":"head","base":"staging"})
    ));
    request["binding"].as_object_mut().unwrap().remove("base");
    assert!(dispatch_binding_matches(
        &request,
        json!({"head":"head","base":"production"})
    ));
}

#[test]
fn scheduled_registry_hold_records_that_merge_was_never_sent() {
    let mut record = json!({"status":"running","binding":{"head":"head","url":"https://example.test/pr/1","fingerprint":"patch"}});
    let saved = json!({"head":"head","url":"https://example.test/pr/1","patch_sha256":"patch"});
    let message =
        "The approved image tag changed registry digests. Prepare and approve the patch again.";
    assert_eq!(
        outcome(&mut record, Err(PreDispatchHold(message.into()).into())),
        "failed"
    );
    assert_eq!(record["status"], "held");
    assert_eq!(
        record["note"],
        format!("Held before merge dispatch. {message}")
    );
    assert!(!can_recover(&record, &saved));
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    let id = "aaaaaaaaaaaaaaaaaaaaaaaa";
    record["window"] = json!({"starts_at":1,"ends_at":2});
    db.execute(
        "INSERT INTO changes VALUES (?1,'asset','finding','approved','2026-01-01','iac-image','{}')",
        [id],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
        params![key(id), record.to_string()],
    )
    .unwrap();
    let attention = queue_list(&Read::Sqlite(&db), "attention", id, 1).unwrap();
    assert_eq!(attention["rows"][0]["status"], "held");
    assert_eq!(attention["rows"][0]["note"], record["note"]);

    assert_eq!(
        outcome(&mut record, Err("Provider response lost.".into())),
        "failed"
    );
    assert_eq!(record["status"], "unconfirmed");
    assert!(can_recover(&record, &saved));
}

#[test]
fn stopping_confirmation_cannot_finish_the_merge_dispatch_job() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let id = "a".repeat(24);
    let at = crate::worker::now();
    let dispatch = crate::queue::enqueue(&db, "jobs", KIND, &json!({"change":id}), at).unwrap();
    let observe =
        crate::queue::enqueue(&db, "jobs", KIND, &json!({"change":id,"observe":true}), at).unwrap();
    let mut record = json!({"status":"confirming","confirmation_job":dispatch,
        "next_confirmation_at":at,"provider_retry_at":at + 600});
    let save = |db: &Connection, record: &Value| {
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
             ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            params![key(&id), record.to_string()],
        )
        .unwrap();
    };
    save(&db, &record);
    assert!(stop_confirmation_sqlite(&mut db, &id, "operator").is_err());
    record["confirmation_job"] = json!(observe);
    save(&db, &record);
    stop_confirmation_sqlite(&mut db, &id, "operator").unwrap();
    let stopped = state(&Read::Sqlite(&db), &id, "").unwrap().unwrap();
    assert_eq!(stopped["status"], "unconfirmed");
    assert!(stopped["next_confirmation_at"].is_null());
    assert_eq!(confirmation::resume_at(&stopped, at), at + 600);
    let next = crate::queue::claim(&mut db, "jobs", at, crate::worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(next.id, dispatch);
    assert!(
        crate::queue::claim(&mut db, "jobs", at, crate::worker::LEASE_SECONDS)
            .unwrap()
            .is_none()
    );
}

#[test]
fn retargeted_scheduled_merge_is_held_before_provider_access() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let id = "a".repeat(24);
    let at = crate::worker::now();
    let job = crate::queue::enqueue(&db, "jobs", KIND, &json!({"change":id}), at).unwrap();
    let url = "https://github.com/acme/demo/pull/42";
    let target = json!({"url":url,"head":"head","base":"staging","patch_sha256":"patch"});
    audit(&db, &id, "export", &target).unwrap();
    db.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
        params![
            key(&id),
            json!({"status":"queued","job":job,
            "window":{"starts_at":at - 1,"ends_at":at + 3600},
            "binding":{"url":url,"head":"head","base":"production","fingerprint":"patch"}})
            .to_string()
        ],
    )
    .unwrap();
    let claimed = crate::queue::claim(&mut db, "jobs", at, crate::worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(sqlite(&mut db, &claimed).unwrap(), "failed");
    let record = state(&Read::Sqlite(&db), &id, "").unwrap().unwrap();
    assert_eq!(record["status"], "held");
    assert!(
        record["note"]
            .as_str()
            .unwrap()
            .starts_with("Held before merge dispatch. The recorded publication changed")
    );
    assert!(record["confirmation_job"].is_null());
}

#[test]
fn legacy_dispatch_is_held_if_the_repository_now_requires_a_worker() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let id = "a".repeat(24);
    let at = crate::worker::now();
    let job = crate::queue::enqueue(&db, "jobs", KIND, &json!({"change":id}), at).unwrap();
    db.execute(
        "INSERT INTO inventory_connections VALUES ('repository','repository','Fixture',?1)",
        [json!({"inventory_worker":"a".repeat(32)}).to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
        params![
            key(&id),
            json!({"status":"queued","job":job,"connection":"repository",
            "window":{"starts_at":at - 1,"ends_at":at + 3600}})
            .to_string()
        ],
    )
    .unwrap();
    let claim = crate::queue::claim(&mut db, "jobs", at, crate::worker::LEASE_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(sqlite(&mut db, &claim).unwrap(), "failed");
    let record = state(&Read::Sqlite(&db), &id, "").unwrap().unwrap();
    assert_eq!(record["status"], "held");
    assert_eq!(record["note"], WORKER_CHANGED);
}

#[test]
fn expired_or_interrupted_merge_jobs_never_dispatch_to_a_provider() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let now = crate::worker::now();
    for (id, phase, expected) in [
        ("aaaaaaaaaaaaaaaaaaaaaaaa", "queued", "expired"),
        ("bbbbbbbbbbbbbbbbbbbbbbbb", "running", "unconfirmed"),
    ] {
        let job = crate::queue::enqueue(&db, "jobs", KIND, &json!({"change":id}), now).unwrap();
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
            params![
                key(id),
                json!({"status":phase,"job":job,"window":{"starts_at":now - 60,"ends_at":now}})
                    .to_string()
            ],
        )
        .unwrap();
        let claimed = crate::queue::claim(&mut db, "jobs", now, crate::worker::LEASE_SECONDS)
            .unwrap()
            .unwrap();
        assert_eq!(sqlite(&mut db, &claimed).unwrap(), "failed");
        let record = state(&Read::Sqlite(&db), id, "").unwrap().unwrap();
        assert_eq!(record["status"], expected);
    }
    assert!(
        crate::queue::claim(&mut db, "jobs", now, crate::worker::LEASE_SECONDS)
            .unwrap()
            .is_none()
    );
}

#[test]
fn manual_confirmation_closes_only_the_matching_publication_once() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    let id = "dddddddddddddddddddddddd";
    let url = "https://example.test/pr/1";
    let record = json!({"status":"unconfirmed","job":7,"note":"Confirmation timed out",
        "binding":{"head":"old","url":url,"fingerprint":"patch"}});
    db.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
        params![key(id), record.to_string()],
    )
    .unwrap();
    let tx = db.transaction().unwrap();
    recover_sqlite(
        &tx,
        id,
        &json!({"head":"new","url":url,"patch_sha256":"patch"}),
        "operator",
    )
    .unwrap();
    assert_eq!(state(&Read::Sqlite(&tx), id, "").unwrap().unwrap(), record);

    let saved = json!({"head":"old","url":url,"patch_sha256":"patch"});
    recover_sqlite(&tx, id, &saved, "operator").unwrap();
    assert_eq!(state(&Read::Sqlite(&tx), id, "").unwrap().unwrap(), record);
    let commit = "c".repeat(40);
    audit(
        &tx,
        id,
        "merge",
        &json!({"head":"old","url":url,"confirmed":true,"merge_commit":commit}),
    )
    .unwrap();
    recover_sqlite(&tx, id, &saved, "operator").unwrap();
    recover_sqlite(&tx, id, &saved, "another-operator").unwrap();
    let current = state(&Read::Sqlite(&tx), id, "").unwrap().unwrap();
    assert_eq!(current["status"], "confirmed");
    assert_eq!(current["actor"], "operator");
    assert_eq!(current["merge_commit"], commit);
    assert!(current["note"].is_null());
    let events: i64 = tx
        .query_row(
            "SELECT count(*) FROM audit WHERE change_id=?1 AND kind='merge_schedule_recovered'",
            [id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(events, 1);
    tx.commit().unwrap();
}
