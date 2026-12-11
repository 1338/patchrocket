use std::{io::Read, time::Duration};

use reqwest::{Url, blocking::Client, redirect::Policy};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::secrets;

pub(crate) mod postgres;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub(crate) const QUEUE: &str = "release-checks";
pub(crate) const KIND: &str = "poll-release";
const WORKER_CHANGED: &str = "Release inputs have no matching worker placement for this check. Review the repository and Kubernetes assignments in Settings.";
type PlacedPoll<'a> = (&'a Value, &'a str);

fn placement(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    tracker: &Value,
    lock: bool,
) -> Result<(String, Value), Error> {
    let mut payload = json!({
        "id": id,
        "connection_id": null,
        "release_infra_connection_id": null,
        "release_cluster_connection_id": null,
    });
    let asset: Option<String> =
        db.one("SELECT asset_id FROM changes WHERE id=?1", &[&id], |row| {
            row.get(0)
        })?;
    let mut transport = if let Some(asset) = asset {
        crate::asset_schedules::place_repository_job(db, &asset, &mut payload, lock)?
    } else {
        "jobs".to_owned()
    };
    for (setting, field, kind) in [
        (
            "infra_connection",
            "release_infra_connection_id",
            "repository",
        ),
        (
            "cluster_connection",
            "release_cluster_connection_id",
            "cluster",
        ),
    ] {
        let Some(connection) = tracker["settings"][setting]
            .as_str()
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        payload[field] = json!(connection);
        let query = format!(
            "SELECT json_extract(data, '$.inventory_worker') FROM inventory_connections
             WHERE id=?1 AND kind=?2{}",
            if lock { " FOR SHARE" } else { "" },
        );
        if let Some(worker) = db
            .one(&query, &[&connection, &kind], |row| {
                row.get::<_, Option<String>>(0)
            })?
            .flatten()
        {
            let required = crate::queue::installation_queue(&worker);
            if transport != "jobs" && transport != required {
                payload["placement_conflict"] = json!(true);
            }
            payload["worker_installation"] = json!(worker);
            transport = required;
        }
    }
    if payload["placement_conflict"] == true {
        payload["worker_installation"] = Value::Null;
        transport = QUEUE.to_owned();
    }
    Ok((
        if transport == "jobs" {
            QUEUE.to_owned()
        } else {
            transport
        },
        payload,
    ))
}

fn placement_eligible(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    tracker: &Value,
    queued: Option<PlacedPoll<'_>>,
) -> Result<bool, Error> {
    let (expected, current) = placement(db, id, tracker, false)?;
    if current["placement_conflict"] == true {
        return Ok(false);
    }
    let Some((payload, transport)) = queued else {
        return Ok(expected == QUEUE);
    };
    Ok(expected == transport
        && payload["placement_conflict"] != true
        && [
            "connection_id",
            "release_infra_connection_id",
            "release_cluster_connection_id",
        ]
        .iter()
        .all(|key| {
            payload
                .get(*key)
                .is_none_or(|saved| *saved == current[*key])
        }))
}
const LEASE_SECONDS: i64 = 1800;
const RETRY_SECONDS: i64 = 60;
const MAX_BODY: usize = 1_048_576;
const BITBUCKET: &str = "https://api.bitbucket.org/2.0/repositories";
const BUILD_TREE: &str = "builds[number,result,building,actions[lastBuiltRevision[SHA1]]]{0,50}";
pub(crate) const POLLABLE: &str =
    "c.status='approved' AND c.strategy NOT IN ('standalone-binary','iac-image')
    AND coalesce(json_extract(r.data,'$.result.status'),'') NOT IN ('verified','closed')";
pub(crate) const NATIVE: &str = "coalesce(json_extract(r.data,'$.native')=1,0)";
pub(crate) const REQUEST_EVENT: &str = "release_polling_requested";
pub(crate) const CANCELED: &str =
    "The queued release check was canceled before it started because polling was paused.";

fn request_evidence(
    actor: &str,
    deadline: i64,
    request: Option<&str>,
    canceled_jobs: &[i64],
) -> Value {
    json!({"action":if deadline > 0 { "check" } else { "pause" },"actor":actor,
        "due_at":(deadline > 0).then_some(deadline),"request":request,"canceled_jobs":canceled_jobs})
}

fn take_request(tracker: &mut Value) -> Option<String> {
    tracker
        .as_object_mut()?
        .remove("pending_request")?
        .as_str()
        .map(str::to_owned)
}

fn requested_result(request: &str, actor: &str, status: &str, note: &str) -> Value {
    json!({"request":request,"actor":actor,"status":status,"note":note})
}

pub(crate) fn poll_result_audit(result: &Value, request: Option<(&str, &str)>) -> Value {
    let mut event = json!({"status":result["status"],"note":result["note"]});
    if let Some((id, actor)) = request {
        event["request"] = json!(id);
        event["actor"] = json!(actor);
    }
    if result["status"] == "verified" {
        let upstream = &result["native_upstream"];
        let rollout = &result["checks"]["Kubernetes rollout"];
        for (field, value) in [
            ("build_revision", &upstream["build_revision"]),
            ("build_number", &upstream["build_number"]),
            ("image", &result["artifact"]["image"]),
            ("ready", &rollout["ready"]),
            ("expected", &rollout["expected"]),
        ] {
            if value.is_string() || value.is_u64() {
                event[field] = value.clone();
            }
        }
        for field in [
            "connection",
            "connection_name",
            "context",
            "namespace",
            "deployment",
            "container",
            "application",
            "application_namespace",
            "deployment_uid",
            "generation",
            "infrastructure_revision",
            "infrastructure_manifest",
        ] {
            if rollout[field].is_string() || rollout[field].is_u64() {
                event[field] = rollout[field].clone();
            }
        }
        if let Some(revisions) =
            result["checks"]["Argo CD sync"]["argo_source_revisions"].as_array()
        {
            event["argo_source_revisions"] = json!(revisions);
        }
    }
    event
}

pub(crate) fn cancel_request(tracker: &mut Value, actor: &str) -> Option<Value> {
    let request = take_request(tracker)?;
    Some(requested_result(
        &request,
        actor,
        "superseded",
        "Scheduled polling was disabled before a result was recorded.",
    ))
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Missing,
    InProgress,
    NotDue,
    Superseded,
    Held {
        reason: &'static str,
    },
    Unchanged {
        state: String,
    },
    Recorded {
        state: String,
        stage: String,
        note: String,
    },
}

pub fn due_ids(db: &Connection, now: i64, limit: usize) -> rusqlite::Result<Vec<String>> {
    scheduled_ids(db, now, limit, false)
}

pub(crate) fn enqueue_due(db: &mut Connection, now: i64) -> Result<Value, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let selected: Option<(String, String)> = tx
        .query_row(
            &format!(
                "SELECT r.id,r.data FROM release_tracking r JOIN changes c ON c.id=r.id
        WHERE r.next_at>0 AND r.next_at<=?1 AND r.lease_until<=?1 AND {POLLABLE} AND {NATIVE}
        AND NOT EXISTS (SELECT 1 FROM rust_jobs j WHERE j.kind=?2
            AND j.finished_at IS NULL AND json_extract(j.payload,'$.id')=r.id)
        ORDER BY r.next_at,r.id LIMIT 1"
            ),
            params![now, KIND],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((id, raw)) = &selected {
        let (transport, payload) = placement(
            &crate::database::read::Connection::Sqlite(&tx),
            id,
            &serde_json::from_str(raw)?,
            false,
        )?;
        crate::queue::enqueue(&tx, &transport, KIND, &payload, now)?;
    }
    tx.commit()?;
    Ok(json!({"counts":{"total":usize::from(selected.is_some())}}))
}

pub(crate) fn process_next(db: &mut Connection) -> Result<(), Error> {
    let Some(job) = crate::queue::claim(db, QUEUE, crate::worker::now(), LEASE_SECONDS)? else {
        return Ok(());
    };
    process(db, &job)?;
    Ok(())
}

pub(crate) fn process(
    db: &mut Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    let id = job.payload["id"]
        .as_str()
        .ok_or("Missing release tracker ID.")?;
    let outcome = check_placed(
        db,
        id,
        true,
        &http()?,
        Some((&job.payload, job.transport())),
    )?;
    let at = crate::worker::now();
    if let Outcome::Held {
        reason: WORKER_CHANGED,
    } = outcome
    {
        return Ok(if job.fail(db, at, WORKER_CHANGED)? {
            "failed"
        } else {
            "lease_lost"
        });
    }
    Ok(if job.complete(db, at)? {
        "complete"
    } else {
        "lease_lost"
    })
}

pub(crate) fn scheduled_ids(
    db: &Connection,
    now: i64,
    limit: usize,
    native_only: bool,
) -> rusqlite::Result<Vec<String>> {
    db.prepare(&format!(
        "SELECT r.id FROM release_tracking r JOIN changes c ON c.id=r.id
        WHERE r.next_at > 0 AND r.next_at <= ?1 AND r.lease_until <= ?1 AND {POLLABLE}
          AND (?3=0 OR {NATIVE}) ORDER BY r.next_at,r.id LIMIT ?2"
    ))?
    .query_map(params![now, limit.clamp(1, 50), native_only], |row| {
        row.get(0)
    })?
    .collect()
}

pub(crate) fn scheduler_summary(db: &Connection, now: i64) -> rusqlite::Result<Value> {
    let (due, oldest) = db.query_row(
        &format!(
            "SELECT count(*), min(r.next_at)
        FROM release_tracking r JOIN changes c ON c.id=r.id
        WHERE r.next_at>0 AND r.next_at<=?1 AND r.lease_until<=?1 AND {POLLABLE} AND {NATIVE}"
        ),
        [now],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
    )?;
    let latest = crate::queue::scheduler::latest_sqlite(db, "release-poller")?;
    Ok(json!({"due_count":due,"oldest_due":oldest,"latest":latest}))
}

pub(crate) fn cancel_unclaimed(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
) -> rusqlite::Result<Vec<i64>> {
    tx.prepare(
        "UPDATE rust_jobs SET finished_at=unixepoch(),failure=?3
            WHERE kind=?1 AND json_extract(payload,'$.id')=?2
            AND attempts=0 AND lease_until IS NULL AND finished_at IS NULL RETURNING id",
    )?
    .query_map(params![KIND, id, CANCELED], |row| row.get::<_, i64>(0))?
    .collect::<rusqlite::Result<Vec<_>>>()
}

pub(crate) fn set_schedule(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    at: i64,
    actor: &str,
) -> Result<bool, Error> {
    let previous = tx
        .query_row(
            "SELECT json_extract(data,'$.pending_request') FROM release_tracking WHERE id=?1",
            [id],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    let request = (at > 0).then(crate::auth::random_hex::<16>).transpose()?;
    if tx.execute(
        "UPDATE release_tracking SET next_at=?2,data=json_set(data,'$.native',json('true'),'$.pending_request',?3)
        WHERE id=?1 AND lease_until<=unixepoch()
        AND coalesce(json_extract(data,'$.result.status'),'') NOT IN ('verified','closed')
        AND EXISTS(SELECT 1 FROM changes c WHERE c.id=?1 AND c.status='approved'
          AND c.strategy NOT IN ('standalone-binary','iac-image'))",
        params![id, at, request],
    )? != 1 { return Ok(false); }
    let canceled_jobs = if at <= 0 {
        cancel_unclaimed(tx, id)?
    } else {
        Vec::new()
    };
    if let Some(previous) = previous {
        crate::preparation::event(
            tx,
            id,
            "release_tracking",
            requested_result(
                &previous,
                actor,
                "superseded",
                "A later polling request replaced this check before a result was recorded.",
            ),
        )?;
    }
    crate::preparation::event(
        tx,
        id,
        REQUEST_EVENT,
        request_evidence(actor, at, request.as_deref(), &canceled_jobs),
    )?;
    Ok(true)
}

pub fn check(db: &mut Connection, id: &str, due_only: bool) -> Result<Outcome, Error> {
    check_with(db, id, due_only, &http()?)
}

fn http() -> Result<Http, Error> {
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .no_proxy()
        .build()
        .map_err(|_| "Could not initialize the release poller.")?;
    Ok(Http(client))
}

struct Poll {
    tracker: Value,
    raw: String,
    change: Value,
    raw_change: String,
    export: String,
    lease: i64,
    next_at: i64,
}

fn claim(
    db: &mut Connection,
    id: &str,
    due_only: bool,
    queued: Option<PlacedPoll<'_>>,
) -> Result<Result<Poll, Outcome>, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = clock(&tx)?;
    let row=tx.query_row("SELECT r.data,r.next_at,r.lease_until,c.data,c.status,c.strategy,
        (SELECT json_extract(a.data,'$.url') FROM audit a WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1)
        FROM release_tracking r JOIN changes c ON c.id=r.id WHERE r.id=?1",[id],|row|Ok((
        row.get::<_,String>(0)?,row.get::<_,i64>(1)?,row.get::<_,i64>(2)?,row.get::<_,String>(3)?,
        row.get::<_,String>(4)?,row.get::<_,String>(5)?,row.get::<_,Option<String>>(6)?
    ))).optional()?;
    let Some((raw, next_at, current_lease, raw_change, state, strategy, export)) = row else {
        return Ok(Err(Outcome::Missing));
    };
    let mut tracker: Value = serde_json::from_str(&raw)?;
    let terminal = text(&tracker["result"], "status");
    if matches!(terminal, "verified" | "closed") {
        return Ok(Err(Outcome::Unchanged {
            state: terminal.into(),
        }));
    }
    if current_lease > now {
        return Ok(Err(Outcome::InProgress));
    }
    if due_only && (next_at == 0 || next_at > now || queued.is_some() && tracker["native"] != true)
    {
        return Ok(Err(Outcome::NotDue));
    }
    if state != "approved" || matches!(strategy.as_str(), "standalone-binary" | "iac-image") {
        return Ok(Err(Outcome::Held {
            reason: "Release polling requires an approved published image remediation.",
        }));
    }
    let change: Value = serde_json::from_str(&raw_change)?;
    let export = export.filter(|url| publication(text(&change, "source_url"), url).is_some());
    let placed = placement_eligible(
        &crate::database::read::Connection::Sqlite(&tx),
        id,
        &tracker,
        queued,
    )?;
    if !placed && queued.is_none() {
        return Ok(Err(Outcome::Held {
            reason: WORKER_CHANGED,
        }));
    }
    let held = if !placed {
        Some(WORKER_CHANGED)
    } else if export.is_none() {
        Some("The tracked Bitbucket pull request is unavailable.")
    } else if change["image_verification"]
        .as_object()
        .is_none_or(|value| value.is_empty())
        || !branch(text(&change, "base_branch"))
    {
        Some("The release has incomplete source and image verification evidence.")
    } else {
        None
    };
    if let Some(reason) = held {
        if due_only || tracker["pending_request"].is_string() {
            tracker["poll_hold"] = json!(reason);
            if let Some(request) = take_request(&mut tracker) {
                crate::preparation::event(
                    &tx,
                    id,
                    "release_tracking",
                    requested_result(
                        &request,
                        if due_only { "worker" } else { "Unknown" },
                        "held",
                        reason,
                    ),
                )?;
            }
            tx.execute(
                "UPDATE release_tracking SET next_at=?2,data=?3 WHERE id=?1",
                params![id, now + RETRY_SECONDS, tracker.to_string()],
            )?;
            tx.commit()?;
        }
        return Ok(Err(Outcome::Held { reason }));
    }
    let lease = now + LEASE_SECONDS;
    let updated=tx.execute("UPDATE release_tracking SET lease_until=?2 WHERE id=?1 AND lease_until=?3 AND next_at=?4 AND data=?5",
        params![id,lease,current_lease,next_at,raw])?;
    if updated != 1 {
        return Ok(Err(Outcome::InProgress));
    }
    tx.commit()?;
    Ok(Ok(Poll {
        tracker,
        raw,
        change,
        raw_change,
        export: export.expect("a poll without a hold has a publication"),
        lease,
        next_at,
    }))
}

fn check_with(
    db: &mut Connection,
    id: &str,
    due_only: bool,
    remote: &impl Remote,
) -> Result<Outcome, Error> {
    check_placed(db, id, due_only, remote, None)
}

fn check_placed(
    db: &mut Connection,
    id: &str,
    due_only: bool,
    remote: &impl Remote,
    queued: Option<PlacedPoll<'_>>,
) -> Result<Outcome, Error> {
    let mut poll = match claim(db, id, due_only, queued)? {
        Ok(poll) => poll,
        Err(outcome) => return Ok(outcome),
    };
    let previous = poll.tracker["result"].clone();
    let result = observe(db, id, &poll, remote);
    let mut status = result.state;
    let stage = result.stage;
    let mut note = result.note;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = clock(&tx)?;
    let retained: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM release_tracking WHERE id=?1
        AND lease_until=?2 AND lease_until>?3 AND next_at=?4 AND data=?5)",
        params![id, poll.lease, now, poll.next_at, poll.raw],
        |row| row.get(0),
    )?;
    if !retained {
        return Ok(Outcome::Superseded);
    }
    let unchanged: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes c WHERE c.id=?1
        AND c.status='approved' AND c.data=?2 AND (SELECT json_extract(a.data,'$.url') FROM audit a
          WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1)=?3)",
        params![id, poll.raw_change, poll.export],
        |row| row.get(0),
    )?;
    if !unchanged {
        tx.execute(
            "UPDATE release_tracking SET lease_until=0 WHERE id=?1 AND lease_until=?2",
            params![id, poll.lease],
        )?;
        tx.commit()?;
        return Ok(Outcome::Superseded);
    }
    let mut evidence = result.evidence;
    evidence["status"] = json!(status);
    evidence["stage"] = json!(stage);
    evidence["note"] = json!(note);
    let checked_at: String = tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00',?1,'unixepoch')",
        [now],
        |row| row.get(0),
    )?;
    evidence["checked_at"] = json!(checked_at);
    let request = take_request(&mut poll.tracker);
    poll.tracker.as_object_mut().unwrap().remove("poll_hold");
    poll.tracker["result"] = evidence;
    let next_at = if result.schedule {
        now + RETRY_SECONDS
    } else {
        0
    };
    tx.execute(
        "UPDATE release_tracking SET data=?2,next_at=?3,lease_until=0 WHERE id=?1",
        params![id, poll.tracker.to_string(), next_at],
    )?;
    if status == "verified" {
        let projected: String = tx.query_row(
            &format!(
                "SELECT {} FROM release_tracking r JOIN changes c ON c.id=r.id WHERE r.id=?1",
                crate::release::TRACKER_STATUS
            ),
            [id],
            |row| row.get(0),
        )?;
        if projected != "verified" {
            status = "blocked";
            note = crate::release::INCOMPLETE_NOTE.into();
            poll.tracker["result"]["status"] = json!(status);
            poll.tracker["result"]["note"] = json!(note);
            tx.execute(
                "UPDATE release_tracking SET data=?2,next_at=?3 WHERE id=?1",
                params![id, poll.tracker.to_string(), now + RETRY_SECONDS],
            )?;
        }
    }
    if let Some(request) = request {
        crate::preparation::event(
            &tx,
            id,
            "release_tracking",
            poll_result_audit(
                &poll.tracker["result"],
                Some((&request, if due_only { "worker" } else { "Unknown" })),
            ),
        )?;
    } else if previous["status"] != status || previous["note"] != note || previous["stage"] != stage
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros();
        let mut random = [0u8; 6];
        getrandom::fill(&mut random).map_err(std::io::Error::other)?;
        let suffix: String = random.iter().map(|value| format!("{value:02x}")).collect();
        let audit_id = format!("{nanos:020}-{suffix}");
        tx.execute("INSERT INTO audit (id,change_id,kind,created_at,data) VALUES (?1,?2,'release_tracking',?3,?4)",
            params![audit_id,id,checked_at,poll_result_audit(&poll.tracker["result"],None).to_string()])?;
    }
    tx.commit()?;
    Ok(Outcome::Recorded {
        state: status.into(),
        stage,
        note,
    })
}

struct Evaluation {
    state: &'static str,
    stage: String,
    note: String,
    evidence: Value,
    schedule: bool,
}

fn evaluation(
    evidence: Value,
    state: &'static str,
    stage: &str,
    note: &str,
    schedule: bool,
) -> Evaluation {
    Evaluation {
        state,
        stage: stage.into(),
        note: note.into(),
        evidence,
        schedule,
    }
}

enum Access<'a> {
    Bearer(&'a str),
    Basic(&'a str, &'a str),
}

trait PollingStore {
    fn bundle(&self, reference: &str) -> Result<Value, ()>;
    fn jenkins(&self, job: &str) -> Result<String, Error>;
    fn artifact(
        &self,
        change: &Value,
        revision: &str,
        previous: &Value,
        credential: &Value,
        scanned: bool,
    ) -> Result<Value, &'static str>;
    fn infrastructure(
        &self,
        settings: &Value,
        source: &str,
        revision: &str,
        image_tag: &str,
    ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str>;
    fn runtime(
        &self,
        settings: &Value,
        pin: &crate::release_infrastructure::Pin,
        artifact: &Value,
        source: &str,
        revision: &str,
    ) -> Result<Option<Value>, &'static str>;
}

impl PollingStore for Connection {
    fn bundle(&self, reference: &str) -> Result<Value, ()> {
        secrets::bundle(self, reference).map_err(|_| ())
    }
    fn jenkins(&self, job: &str) -> Result<String, Error> {
        jenkins_reference(self, job)
    }
    fn artifact(
        &self,
        change: &Value,
        revision: &str,
        previous: &Value,
        credential: &Value,
        scanned: bool,
    ) -> Result<Value, &'static str> {
        crate::registry_scan::verify_release_artifact(
            self, change, revision, previous, credential, scanned,
        )
    }
    fn infrastructure(
        &self,
        settings: &Value,
        source: &str,
        revision: &str,
        image_tag: &str,
    ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str> {
        crate::release_infrastructure::verify(self, settings, source, revision, image_tag)
    }
    fn runtime(
        &self,
        settings: &Value,
        pin: &crate::release_infrastructure::Pin,
        artifact: &Value,
        source: &str,
        revision: &str,
    ) -> Result<Option<Value>, &'static str> {
        crate::kubernetes::release_runtime(self, settings, pin, artifact, source, revision)
    }
}

trait Remote<D: PollingStore = Connection> {
    fn bundle(&self, db: &D, reference: &str) -> Result<Value, ()>;
    fn get(&self, url: &str, access: Access<'_>, query: &[(&str, &str)]) -> Result<Value, ()>;
    fn artifact(
        &self,
        db: &D,
        change: &Value,
        revision: &str,
        previous: &Value,
        credential: &Value,
        scanned: bool,
    ) -> Result<Value, &'static str> {
        db.artifact(change, revision, previous, credential, scanned)
    }
    fn infrastructure(
        &self,
        db: &D,
        settings: &Value,
        source: &str,
        revision: &str,
        image_tag: &str,
    ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str> {
        db.infrastructure(settings, source, revision, image_tag)
    }
    fn runtime(
        &self,
        db: &D,
        settings: &Value,
        pin: &crate::release_infrastructure::Pin,
        artifact: &Value,
        source: &str,
        revision: &str,
    ) -> Result<Option<Value>, &'static str> {
        db.runtime(settings, pin, artifact, source, revision)
    }
}

struct Http(Client);
impl<D: PollingStore> Remote<D> for Http {
    fn bundle(&self, db: &D, reference: &str) -> Result<Value, ()> {
        if !secrets::valid_reference(reference) {
            return Err(());
        }
        db.bundle(reference)
    }

    fn get(&self, url: &str, access: Access<'_>, query: &[(&str, &str)]) -> Result<Value, ()> {
        let request = self
            .0
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .query(query);
        let request = match access {
            Access::Bearer(token) => request.bearer_auth(token),
            Access::Basic(name, token) => request.basic_auth(name, Some(token)),
        };
        let response = request.send().map_err(|_| ())?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(());
        }
        let mut body = Vec::new();
        response
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| ())?;
        if body.len() > MAX_BODY {
            return Err(());
        }
        let value: Value = serde_json::from_slice(&body).map_err(|_| ())?;
        if !value.is_object() {
            return Err(());
        }
        Ok(value)
    }
}

fn observe<D: PollingStore>(db: &D, id: &str, poll: &Poll, remote: &impl Remote<D>) -> Evaluation {
    let source = text(&poll.change, "source_url");
    let (repository, number) =
        publication(source, &poll.export).expect("leased tracker has a validated Bitbucket URL");
    let settings = &poll.tracker["settings"];
    let mut evidence = poll.tracker["result"].clone();
    if !evidence.is_object() {
        evidence = json!({});
    }
    if !evidence["checks"].is_object() {
        evidence["checks"] = json!({});
    }
    let previous_stage = text(&evidence, "stage").to_owned();
    let downstream = evidence["artifact"].is_object()
        || [
            "Harbor image and rescan",
            "Infrastructure pin",
            "Argo CD sync",
            "Kubernetes rollout",
        ]
        .iter()
        .any(|label| evidence["checks"][*label].is_object());
    let bitbucket_failure = |data, note| evaluation(data, "blocked", "Bitbucket", note, true);
    let Ok(bundle) = remote.bundle(db, text(settings, "bitbucket_credential")) else {
        return bitbucket_failure(evidence, "Check the managed Bitbucket repository token.");
    };
    let token = text(&bundle, "token");
    if bundle["repository"] != source || bundle["username"] != "x-token-auth" || !credential(token)
    {
        return bitbucket_failure(
            evidence,
            "The Bitbucket credential must scope a repository access token to this exact repository.",
        );
    }
    let base = format!("{BITBUCKET}/{repository}");
    let pull = format!("{base}/pullrequests/{number}");
    let Ok(pr) = remote.get(&pull, Access::Bearer(token), &[]) else {
        return bitbucket_failure(
            evidence,
            "Could not read the recorded Bitbucket pull request.",
        );
    };
    let branch = format!("patchrocket/{id}");
    if pr["id"].as_u64() != Some(u64::from(number))
        || pr["source"]["branch"]["name"] != branch
        || pr["destination"]["branch"]["name"] != text(&poll.change, "base_branch")
        || pr["source"]["repository"]["full_name"] != repository
        || pr["destination"]["repository"]["full_name"] != repository
    {
        return bitbucket_failure(
            evidence,
            "The Bitbucket pull request does not match the recorded repository and branches.",
        );
    }
    let previous_merge = text(&evidence["checks"]["Bitbucket merge"], "detail").to_owned();
    let previous_publication = text(&evidence["checks"]["Bitbucket merge"], "url").to_owned();
    match text(&pr, "state") {
        "MERGED" => {}
        "DECLINED" | "SUPERSEDED" if previous_merge.is_empty() && !downstream => {
            return evaluation(
                evidence,
                "closed",
                "Bitbucket",
                "Bitbucket reports that the tracked pull request closed before merging.",
                false,
            );
        }
        "OPEN" if previous_merge.is_empty() && !downstream => {
            return evaluation(
                evidence,
                "waiting",
                "Bitbucket",
                "Waiting for Bitbucket to record the merge.",
                true,
            );
        }
        _ => {
            return bitbucket_failure(
                evidence,
                "Bitbucket did not confirm the previously recorded merge or returned an unsupported pull request state.",
            );
        }
    }
    let abbreviated = text(&pr["merge_commit"], "hash");
    if !(7..=40).contains(&abbreviated.len()) || !hex(abbreviated) {
        return bitbucket_failure(evidence, "Bitbucket returned an invalid merge commit.");
    }
    let merge = if abbreviated.len() == 40 {
        abbreviated.to_owned()
    } else {
        let url = format!("{base}/commit/{abbreviated}");
        let Ok(resolved) = remote.get(&url, Access::Bearer(token), &[]) else {
            return bitbucket_failure(
                evidence,
                "Could not resolve the full Bitbucket merge commit.",
            );
        };
        let hash = text(&resolved, "hash");
        if hash.len() != 40 || !hex(hash) || !hash.starts_with(abbreviated) {
            return bitbucket_failure(
                evidence,
                "The full Bitbucket commit does not match the recorded merge.",
            );
        }
        hash.into()
    };
    if !previous_merge.is_empty() && previous_merge != merge
        || downstream && (previous_merge.is_empty() || previous_publication != poll.export)
    {
        return bitbucket_failure(
            evidence,
            "The current merge does not match the stored downstream release evidence.",
        );
    }
    let pinned = &evidence["checks"]["Pinned source commit"];
    let revision = if pinned.is_object() {
        if pinned["passed"] == false {
            return bitbucket_failure(
                evidence,
                "The stored pinned source revision did not pass its recorded check.",
            );
        }
        let Some(pin) = text(pinned, "detail")
            .strip_suffix(" descends from the merge commit")
            .filter(|pin| pin.len() == 40 && hex(pin) && *pin != merge)
        else {
            return bitbucket_failure(evidence, "The stored pinned source revision is incomplete.");
        };
        let url = format!("{base}/merge-base/{merge}..{pin}");
        if !remote
            .get(&url, Access::Bearer(token), &[])
            .is_ok_and(|data| data["hash"] == merge)
        {
            return bitbucket_failure(
                evidence,
                "Bitbucket did not confirm the pinned source as a descendant of the merge commit.",
            );
        }
        pin.to_owned()
    } else {
        merge.clone()
    };
    evidence["checks"]["Bitbucket merge"] = json!({"detail":merge,"url":poll.export});
    let failure = |data, note| evaluation(data, "blocked", "Jenkins", note, true);
    let Some(job) = jenkins_job(text(settings, "jenkins_job")) else {
        return failure(
            evidence,
            "Configure a valid Jenkins job URL for this release.",
        );
    };
    let reference = text(settings, "jenkins_credential");
    let reference = if reference.is_empty() {
        db.jenkins(&job).unwrap_or_default()
    } else {
        reference.to_owned()
    };
    let Ok(bundle) = remote.bundle(db, &reference) else {
        return failure(
            evidence,
            "Check the configured Jenkins credential for this job.",
        );
    };
    let Some((username, token)) = scoped_jenkins_auth(&job, &bundle) else {
        return failure(
            evidence,
            "The Jenkins credential must be scoped to this job or an enclosing Jenkins server.",
        );
    };
    let url = format!("{job}/api/json");
    let Ok(builds) = remote.get(
        &url,
        Access::Basic(username, token),
        &[("tree", BUILD_TREE)],
    ) else {
        return failure(
            evidence,
            "Could not read the configured Jenkins job's build evidence.",
        );
    };
    let Some(builds) = builds["builds"].as_array() else {
        return failure(evidence, "Jenkins did not return a build list.");
    };
    let Some(build) = builds
        .iter()
        .take(50)
        .filter_map(|build| match_build(build, &revision))
        .max_by_key(|build| build.0)
    else {
        return evaluation(
            evidence,
            "waiting",
            "Jenkins",
            "Waiting for Jenkins to report a build of the exact source commit.",
            true,
        );
    };
    if !build.1 {
        return evaluation(
            evidence,
            "waiting",
            "Jenkins",
            "Waiting for Jenkins to record a successful build of the exact source commit.",
            true,
        );
    }
    let build_number = build.0;
    let check = json!({"detail":format!("#{build_number} succeeded"),"url":format!("{job}/{build_number}/")});
    // Downstream observations may refer to a particular already recorded build. Keep
    // that record intact and store the fresh upstream result separately.
    if !downstream || !evidence["checks"]["Jenkins build"].is_object() {
        evidence["checks"]["Jenkins build"] = check;
    }
    evidence["native_upstream"] =
        json!({"merge_commit":merge,"build_revision":revision,"build_number":build_number});
    if poll.change["observed_image"].is_string() && poll.change["plan"]["platform"].is_string() {
        let previous = &evidence["artifact"];
        let checked = &evidence["checks"]["Harbor image and rescan"];
        let scanned = previous["image"].is_string()
            && previous["image"] == checked["detail"]
            && checked["passed"] != false;
        match remote.artifact(
            db,
            &poll.change,
            &revision,
            previous,
            &settings["registry_credential"],
            scanned,
        ) {
            Ok(artifact) => {
                evidence["checks"]["Harbor image and rescan"] =
                    json!({"detail":artifact["image"],"passed":true});
                evidence["artifact"] = artifact;
                if !text(settings, "infra_connection").is_empty() {
                    match remote.infrastructure(
                        db,
                        settings,
                        source,
                        &revision,
                        text(&evidence["artifact"], "tag"),
                    ) {
                        Ok(Some(pin)) => {
                            let detail = format!("{} at {}", pin.manifest, pin.commit);
                            if evidence["checks"]["Infrastructure pin"]["detail"] != detail {
                                clear_runtime_evidence(&mut evidence);
                            }
                            evidence["checks"]["Infrastructure pin"] =
                                json!({"detail":detail,"passed":true});
                            evidence["argo_application_namespace"] =
                                json!(&pin.application_namespace);
                            if !text(settings, "cluster_connection").is_empty() {
                                return observe_runtime(
                                    db, remote, settings, &pin, source, &revision, evidence,
                                );
                            }
                            return evaluation(
                                evidence,
                                "waiting",
                                "Argo CD and Kubernetes",
                                "The committed Application pins the release. Argo CD and workload observations are still required.",
                                true,
                            );
                        }
                        Ok(None) => {
                            clear_runtime_evidence(&mut evidence);
                            return evaluation(
                                evidence,
                                "waiting",
                                "infra repository",
                                "Waiting for the infrastructure repository to pin the tracked source and release image tag.",
                                true,
                            );
                        }
                        Err(reason) => {
                            return evaluation(
                                evidence,
                                "blocked",
                                "infra repository",
                                reason,
                                true,
                            );
                        }
                    }
                }
                let stage = if previous_stage == "Argo CD and Kubernetes" {
                    "Argo CD and Kubernetes"
                } else {
                    "infra repository"
                };
                return evaluation(
                    evidence,
                    "waiting",
                    stage,
                    "The registry artifact and rescan are verified. Infrastructure and runtime observations are still required.",
                    true,
                );
            }
            Err(reason) => return evaluation(evidence, "blocked", "Harbor", reason, true),
        }
    }
    let stage = if downstream
        && matches!(
            previous_stage.as_str(),
            "infra repository" | "Argo CD and Kubernetes"
        ) {
        &previous_stage
    } else {
        "Harbor"
    };
    evaluation(
        evidence,
        "waiting",
        stage,
        "Bitbucket and Jenkins evidence confirmed. Registry and runtime observations are still required.",
        false,
    )
}

fn clear_runtime_evidence(evidence: &mut Value) {
    if let Some(checks) = evidence["checks"].as_object_mut() {
        for label in ["Infrastructure pin", "Argo CD sync", "Kubernetes rollout"] {
            checks.remove(label);
        }
    }
    if let Some(fields) = evidence.as_object_mut() {
        fields.remove("argo_application_namespace");
    }
}

fn observe_runtime<D: PollingStore>(
    db: &D,
    remote: &impl Remote<D>,
    settings: &Value,
    pin: &crate::release_infrastructure::Pin,
    source: &str,
    revision: &str,
    mut evidence: Value,
) -> Evaluation {
    let stage = "Argo CD and Kubernetes";
    if let Some(checks) = evidence["checks"].as_object_mut() {
        checks.remove("Argo CD sync");
        checks.remove("Kubernetes rollout");
    }
    match remote.runtime(db, settings, pin, &evidence["artifact"], source, revision) {
        Ok(Some(mut rollout)) => {
            let passed = rollout["passed"] == true;
            if passed {
                rollout["infrastructure_revision"] = json!(pin.commit);
                rollout["infrastructure_manifest"] = json!(pin.manifest);
            }
            evidence["checks"]["Argo CD sync"] = json!({
                "detail":format!("{} is synced and healthy",text(settings,"application")),"passed":true
            });
            if let Some(revisions) = rollout
                .as_object_mut()
                .and_then(|fields| fields.remove("argo_source_revisions"))
            {
                evidence["checks"]["Argo CD sync"]["argo_source_revisions"] = revisions;
            }
            evidence["checks"]["Kubernetes rollout"] = rollout;
            if passed {
                evaluation(
                    evidence,
                    "verified",
                    stage,
                    "Verified the scanned digest in every ready replica.",
                    false,
                )
            } else {
                evaluation(
                    evidence,
                    "waiting",
                    stage,
                    "Waiting for every Kubernetes replica to run the scanned digest.",
                    true,
                )
            }
        }
        Ok(None) => evaluation(
            evidence,
            "waiting",
            stage,
            "Waiting for Argo CD to report the pinned release as synced and healthy.",
            true,
        ),
        Err(reason) => evaluation(evidence, "blocked", stage, reason, true),
    }
}

fn match_build(build: &Value, revision: &str) -> Option<(u64, bool)> {
    let number = build["number"].as_u64().filter(|number| *number > 0)?;
    let matches = build["actions"]
        .as_array()?
        .iter()
        .any(|action| action["lastBuiltRevision"]["SHA1"] == revision);
    matches.then_some((
        number,
        build["building"] != true && build["result"] == "SUCCESS",
    ))
}

fn jenkins_reference(db: &Connection, job: &str) -> Result<String, Error> {
    let mut query =
        db.prepare("SELECT data FROM operator_settings WHERE id LIKE 'jenkins:%' ORDER BY id")?;
    let mut rows = query.query([])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push(row.get(0)?);
    }
    jenkins_from_records(records, job)
}

fn jenkins_from_records(records: Vec<String>, job: &str) -> Result<String, Error> {
    Ok(jenkins_connection(records, job)?
        .map(|(_, reference)| reference)
        .unwrap_or_default())
}

pub(crate) fn jenkins_connection(
    records: Vec<String>,
    job: &str,
) -> Result<Option<(String, String)>, Error> {
    let mut closest = String::new();
    let mut selected = String::new();
    for raw in records {
        let data: Value = serde_json::from_str(&raw)?;
        let Some(server) = jenkins_server(text(&data, "server")) else {
            continue;
        };
        let reference = text(&data, "reference");
        if server.len() > closest.len()
            && comparison(&server, job)
            && secrets::valid_reference(reference)
        {
            closest = server;
            selected = reference.into();
        }
    }
    Ok((!closest.is_empty()).then_some((closest, selected)))
}

fn comparison(server: &str, job: &str) -> bool {
    job.strip_prefix(server)
        .is_some_and(|suffix| suffix.starts_with("/job/"))
}

pub(crate) fn publication<'a>(source: &'a str, export: &str) -> Option<(&'a str, u32)> {
    let prefix = "https://bitbucket.org/";
    let repo = source.strip_prefix(prefix)?.strip_suffix(".git")?;
    let (team, name) = repo.split_once('/')?;
    let part = |value: &str| {
        !value.is_empty()
            && value.len() <= 100
            && !matches!(value, "." | "..")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    };
    if !part(team) || !part(name) {
        return None;
    }
    let prefix = format!("{prefix}{repo}/pull-requests/");
    let number = export.strip_prefix(&prefix)?;
    if number.is_empty()
        || number.len() > 9
        || number.starts_with('0')
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((repo, number.parse().ok()?))
}

fn branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 101
        && !branch.contains("..")
        && branch.as_bytes()[0].is_ascii_alphanumeric()
        && branch
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
}

fn credential(value: &str) -> bool {
    !value.is_empty() && value.len() <= 8192 && !value.chars().any(char::is_control)
}
fn hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}
fn clock(db: &Connection) -> rusqlite::Result<i64> {
    db.query_row("SELECT unixepoch()", [], |row| row.get(0))
}

fn jenkins_prefix(value: &str) -> Option<(Url, &str)> {
    if value.is_empty()
        || value.len() > 512
        || value
            .bytes()
            .any(|byte| byte <= b' ' || matches!(byte, 127 | b'\\'))
    {
        return None;
    }
    let (scheme, rest) = value.split_once("://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let url = Url::parse(value).ok()?;
    if authority.contains('@')
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
        || !(scheme == "https"
            || scheme == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
    {
        return None;
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    Some((url, path))
}

fn jenkins_auth(bundle: &Value) -> Option<(&str, &str)> {
    let username = text(bundle, "username");
    let token = text(bundle, "token");
    (credential(username) && !username.contains(':') && credential(token))
        .then_some((username, token))
}

fn scoped_jenkins_auth<'a>(job: &str, bundle: &'a Value) -> Option<(&'a str, &'a str)> {
    let allowed = if let Some(scoped) = bundle.get("job") {
        scoped
            .as_str()
            .and_then(jenkins_job)
            .is_some_and(|scope| job == scope)
    } else {
        bundle["server"]
            .as_str()
            .and_then(jenkins_server)
            .is_some_and(|scope| comparison(&scope, job))
    };
    jenkins_auth(bundle).filter(|_| allowed)
}

pub(crate) fn validate_jenkins_job_bundle(
    target: &str,
    bundle: &Value,
) -> Result<(), &'static str> {
    let job = jenkins_job(target).ok_or("Enter a valid Jenkins job URL before testing.")?;
    scoped_jenkins_auth(&job, bundle)
        .map(drop)
        .ok_or("The Jenkins credential must identify this exact job or an enclosing server and contain a username and token.")
}

pub(crate) fn validate_jenkins_server_bundle(
    target: &str,
    bundle: &Value,
) -> Result<(), &'static str> {
    let server = jenkins_server(target).ok_or("Enter a valid Jenkins base URL before testing.")?;
    if bundle.get("job").is_none()
        && bundle["server"].as_str().and_then(jenkins_server).as_ref() == Some(&server)
        && jenkins_auth(bundle).is_some()
    {
        Ok(())
    } else {
        Err(
            "The shared Jenkins credential must identify this exact server and contain a username and token.",
        )
    }
}

pub(crate) fn jenkins_server(value: &str) -> Option<String> {
    let (url, path) = jenkins_prefix(value)?;
    if !path.is_empty() && !path.split('/').all(context_segment) {
        return None;
    }
    Some(url.as_str().trim_end_matches('/').into())
}

pub(crate) fn jenkins_job(value: &str) -> Option<String> {
    let (url, path) = jenkins_prefix(value)?;
    let parts = path.split('/').collect::<Vec<_>>();
    let first = parts.iter().position(|part| *part == "job")?;
    if !parts[..first].iter().all(|part| context_segment(part)) {
        return None;
    }
    let mut jobs = parts[first..].chunks_exact(2);
    if !jobs
        .by_ref()
        .all(|part| part[0] == "job" && job_segment(part[1]))
        || !jobs.remainder().is_empty()
    {
        return None;
    }
    Some(url.as_str().trim_end_matches('/').into())
}

fn context_segment(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn job_segment(part: &str) -> bool {
    if part.is_empty()
        || part.starts_with('.')
        || !part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-%".contains(&byte))
    {
        return false;
    }
    let mut normalized = part.as_bytes().to_vec();
    while normalized.contains(&b'%') {
        let mut decoded = Vec::with_capacity(normalized.len());
        let mut index = 0;
        while index < normalized.len() {
            let byte = normalized[index];
            if byte != b'%' {
                decoded.push(byte);
                index += 1;
                continue;
            }
            let Some(encoded) = normalized
                .get(index + 1..index + 3)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .and_then(|value| u8::from_str_radix(value, 16).ok())
            else {
                return false;
            };
            decoded.push(encoded);
            index += 3;
        }
        normalized = decoded;
    }
    !matches!(normalized.as_slice(), b"." | b"..")
        && !normalized
            .iter()
            .any(|byte| *byte < 32 || matches!(byte, 127 | b'/' | b'\\'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque};

    const ID: &str = "cccccccccccccccccccccccc";
    const REPOSITORY: &str = "test/source";
    const SOURCE: &str = "https://bitbucket.org/test/source.git";
    const PR: &str = "https://bitbucket.org/test/source/pull-requests/8";
    const JOB: &str = "https://jenkins.example.test/build/job/source";
    const MERGE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PIN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    struct Fixture {
        responses: RefCell<VecDeque<(String, Value)>>,
        alter_candidate: bool,
        registry: Option<Result<Value, &'static str>>,
        infra_commit: Option<String>,
        rollout: Option<Value>,
    }
    impl Fixture {
        fn new(responses: Vec<(String, Value)>) -> Self {
            Self {
                responses: RefCell::new(responses.into()),
                alter_candidate: false,
                registry: None,
                infra_commit: None,
                rollout: None,
            }
        }
        fn finished(&self) {
            assert!(self.responses.borrow().is_empty());
        }
    }
    impl Remote for Fixture {
        fn runtime(
            &self,
            _: &Connection,
            settings: &Value,
            pin: &crate::release_infrastructure::Pin,
            artifact: &Value,
            source: &str,
            revision: &str,
        ) -> Result<Option<Value>, &'static str> {
            assert_eq!(settings["cluster_connection"], "managed-cluster");
            assert_eq!(pin.application_namespace, "argocd");
            assert!(artifact["image"].is_string());
            assert_eq!((source, revision), (SOURCE, MERGE));
            Ok(self.rollout.clone())
        }
        fn infrastructure(
            &self,
            _: &Connection,
            settings: &Value,
            source: &str,
            revision: &str,
            image_tag: &str,
        ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str> {
            assert_eq!(settings["infra_connection"], "managed-infra");
            assert_eq!(revision, MERGE);
            assert_eq!(source, SOURCE);
            assert_eq!(image_tag, format!("registry.example/team/app:{revision}"));
            Ok(self
                .infra_commit
                .as_ref()
                .map(|commit| crate::release_infrastructure::Pin {
                    commit: commit.clone(),
                    manifest: "apps/app.yaml".into(),
                    application_namespace: "argocd".into(),
                    definition: Value::Null,
                    repository: "https://git.example/team/infra.git".into(),
                }))
        }
        fn artifact(
            &self,
            _: &Connection,
            _: &Value,
            revision: &str,
            previous: &Value,
            credential: &Value,
            scanned: bool,
        ) -> Result<Value, &'static str> {
            assert_eq!(revision, MERGE);
            assert_eq!(scanned, previous.is_object());
            assert_eq!(credential, "test:registry");
            self.registry.clone().expect("unexpected registry check")
        }

        fn bundle(&self, db: &Connection, reference: &str) -> Result<Value, ()> {
            match reference {
                "test:bitbucket" => Ok(
                    json!({"repository":SOURCE,"username":"x-token-auth","token":"fake-git-secret"}),
                ),
                "test:jenkins" => {
                    if self.alter_candidate {
                        db.execute("UPDATE changes SET status='monitoring' WHERE id=?1", [ID])
                            .unwrap();
                    }
                    Ok(
                        json!({"server":"https://jenkins.example.test/build","username":"fixture","token":"fake-jenkins-secret"}),
                    )
                }
                _ => Err(()),
            }
        }
        fn get(&self, url: &str, access: Access<'_>, query: &[(&str, &str)]) -> Result<Value, ()> {
            let (expected, value) = self
                .responses
                .borrow_mut()
                .pop_front()
                .expect("unexpected remote call");
            assert_eq!(url, expected);
            if url.starts_with(BITBUCKET) {
                assert!(matches!(access, Access::Bearer("fake-git-secret")));
                assert!(query.is_empty());
            } else {
                assert!(matches!(
                    access,
                    Access::Basic("fixture", "fake-jenkins-secret")
                ));
                assert_eq!(query, [("tree", BUILD_TREE)]);
            }
            Ok(value)
        }
    }

    fn tracker(result: Value) -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let change = json!({"source_url":SOURCE,"base_branch":"main","image_verification":{"advisories":["CVE-fixture"]}});
        db.execute("INSERT INTO changes VALUES (?1,'asset','finding','approved','2026-01-01','docker-base',?2)",
            params![ID,change.to_string()]).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('export',?1,'2026-01-02','export',?2)",
            params![ID, json!({"url":PR}).to_string()],
        )
        .unwrap();
        let tracker = json!({"settings":{"bitbucket_credential":"test:bitbucket","jenkins_job":JOB},"result":result});
        db.execute(
            "INSERT INTO release_tracking VALUES (?1,1,0,?2)",
            params![ID, tracker.to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operator_settings VALUES ('jenkins:fixture',?1)",
            [
                json!({"server":"https://jenkins.example.test/build","reference":"test:jenkins"})
                    .to_string(),
            ],
        )
        .unwrap();
        db
    }

    #[test]
    fn assigned_release_poll_does_not_run_on_the_dashboard_or_default_worker() {
        let mut db = tracker(json!({"status":"waiting"}));
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let worker = "a".repeat(32);
        db.execute(
            "INSERT INTO inventory_connections VALUES ('infra','repository','Fixture',?1)",
            [json!({"target":"/workspace","inventory_worker":worker}).to_string()],
        )
        .unwrap();
        db.execute(
            "UPDATE release_tracking SET data=json_set(data,'$.native',json('true'),'$.settings.infra_connection','infra')",
            [],
        ).unwrap();
        assert_eq!(enqueue_due(&mut db, 2).unwrap()["counts"]["total"], 1);
        assert_eq!(enqueue_due(&mut db, 3).unwrap()["counts"]["total"], 0);
        assert!(
            crate::queue::claim(&mut db, QUEUE, 2, 10)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            check(&mut db, ID, false).unwrap(),
            Outcome::Held {
                reason: WORKER_CHANGED
            }
        );
        let transport = crate::queue::installation_queue(&worker);
        let job = crate::queue::claim(&mut db, &transport, 2, 10)
            .unwrap()
            .unwrap();
        assert_eq!(job.payload["release_infra_connection_id"], "infra");
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.inventory_worker',?1)",
            ["b".repeat(32)],
        )
        .unwrap();
        let now = crate::worker::now();
        db.execute("UPDATE rust_jobs SET lease_until=?1", [now + 10])
            .unwrap();
        assert_eq!(process(&mut db, &job).unwrap(), "failed");
        assert_eq!(state(&db).0["poll_hold"], WORKER_CHANGED);
        assert_eq!(state(&db).0["result"]["status"], "waiting");
    }

    #[test]
    fn release_poll_holds_when_repository_and_cluster_require_different_workers() {
        let db = tracker(json!({"status":"waiting"}));
        let repository_worker = "a".repeat(32);
        let cluster_worker = "b".repeat(32);
        for (id, kind, worker) in [
            ("infra", "repository", &repository_worker),
            ("cluster", "cluster", &cluster_worker),
        ] {
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,?2,'Fixture',?3)",
                params![id, kind, json!({"inventory_worker":worker}).to_string()],
            )
            .unwrap();
        }
        let read = crate::database::read::Connection::Sqlite(&db);
        let tracker =
            json!({"settings":{"infra_connection":"infra","cluster_connection":"cluster"}});
        let (transport, payload) = placement(&read, ID, &tracker, false).unwrap();
        assert_eq!(transport, QUEUE);
        assert_eq!(payload["placement_conflict"], true);
        assert_eq!(payload["release_infra_connection_id"], "infra");
        assert_eq!(payload["release_cluster_connection_id"], "cluster");
        assert!(!placement_eligible(&read, ID, &tracker, Some((&payload, QUEUE))).unwrap());

        let tracker = json!({"settings":{"cluster_connection":"cluster"}});
        let (transport, payload) = placement(&read, ID, &tracker, false).unwrap();
        assert_eq!(transport, crate::queue::installation_queue(&cluster_worker));
        assert!(placement_eligible(&read, ID, &tracker, Some((&payload, &transport))).unwrap());
    }

    #[test]
    fn queued_release_poll_holds_when_an_input_is_added_on_the_same_worker() {
        let db = tracker(json!({"status":"waiting"}));
        let worker = "a".repeat(32);
        for (id, kind) in [("infra", "repository"), ("cluster", "cluster")] {
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,?2,'Fixture',?3)",
                params![id, kind, json!({"inventory_worker":worker}).to_string()],
            )
            .unwrap();
        }
        let read = crate::database::read::Connection::Sqlite(&db);
        let original = json!({"settings":{"infra_connection":"infra"}});
        let (transport, payload) = placement(&read, ID, &original, false).unwrap();
        assert!(placement_eligible(&read, ID, &original, Some((&payload, &transport))).unwrap());

        let changed =
            json!({"settings":{"infra_connection":"infra","cluster_connection":"cluster"}});
        assert_eq!(placement(&read, ID, &changed, false).unwrap().0, transport);
        assert!(!placement_eligible(&read, ID, &changed, Some((&payload, &transport))).unwrap());

        let mut legacy_payload = payload;
        legacy_payload
            .as_object_mut()
            .unwrap()
            .remove("release_cluster_connection_id");
        assert!(
            placement_eligible(&read, ID, &changed, Some((&legacy_payload, &transport))).unwrap()
        );
    }

    #[test]
    fn scheduler_queues_only_one_job_for_a_due_native_tracker() {
        let mut db = tracker(json!({"status":"waiting"}));
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        assert_eq!(enqueue_due(&mut db, 2).unwrap()["counts"]["total"], 0);
        db.execute(
            "UPDATE release_tracking SET data=json_set(data,'$.native',json('true'))",
            [],
        )
        .unwrap();
        assert_eq!(enqueue_due(&mut db, 2).unwrap()["counts"]["total"], 1);
        assert_eq!(enqueue_due(&mut db, 2).unwrap()["counts"]["total"], 0);
        assert!(
            crate::queue::claim(&mut db, "jobs", 2, 10)
                .unwrap()
                .is_none()
        );
        let job = crate::queue::claim(&mut db, QUEUE, 2, 10).unwrap().unwrap();
        assert_eq!(job.payload["id"], ID);
        assert_eq!(enqueue_due(&mut db, 3).unwrap()["counts"]["total"], 0);
    }

    fn pr(hash: &str, state: &str) -> (String, Value) {
        (
            format!("{BITBUCKET}/{REPOSITORY}/pullrequests/8"),
            json!({"id":8,"state":state,
            "source":{"branch":{"name":format!("patchrocket/{ID}")},"repository":{"full_name":REPOSITORY}},
            "destination":{"branch":{"name":"main"},"repository":{"full_name":REPOSITORY}},
            "merge_commit":{"hash":hash}}),
        )
    }

    fn builds(revision: &str, outcome: &str) -> (String, Value) {
        (
            format!("{JOB}/api/json"),
            json!({"builds":[
                {"number":13,"result":"SUCCESS","building":false,"actions":[{"lastBuiltRevision":{"SHA1":"unrelated"}}]},
                {"number":12,"result":outcome,"building":false,"actions":[{"lastBuiltRevision":{"SHA1":revision}}]}
            ]}),
        )
    }

    fn state(db: &Connection) -> (Value, i64, i64) {
        db.query_row(
            "SELECT data,next_at,lease_until FROM release_tracking WHERE id=?1",
            [ID],
            |row| {
                Ok((
                    serde_json::from_str::<Value>(&row.get::<_, String>(0)?).unwrap(),
                    row.get(1)?,
                    row.get(2)?,
                ))
            },
        )
        .unwrap()
    }

    #[test]
    fn pausing_records_which_unstarted_request_was_superseded() {
        let mut db = tracker(json!({"status":"waiting"}));
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let now = clock(&db).unwrap();
        let tx = db.transaction().unwrap();
        assert!(set_schedule(&tx, ID, now, "operator").unwrap());
        tx.commit().unwrap();
        let requested = state(&db).0["pending_request"].clone();
        assert!(requested.is_string());
        let transport = crate::queue::installation_queue(&"a".repeat(32));
        crate::queue::enqueue(&db, &transport, KIND, &json!({"id":ID}), now).unwrap();
        let claimed = crate::queue::claim(&mut db, &transport, now, 10)
            .unwrap()
            .unwrap();
        let queued = crate::queue::enqueue(&db, &transport, KIND, &json!({"id":ID}), now).unwrap();

        let tx = db.transaction().unwrap();
        assert!(set_schedule(&tx, ID, 0, "administrator").unwrap());
        tx.commit().unwrap();
        assert!(state(&db).0["pending_request"].is_null());
        let result: String = db
            .query_row(
                "SELECT data FROM audit WHERE kind='release_tracking'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let result: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(result["request"], requested);
        assert_eq!(result["status"], "superseded");
        assert_eq!(result["actor"], "administrator");
        assert!(claimed.renew(&db, now, 10).unwrap());
        assert!(
            crate::queue::claim(&mut db, &transport, now, 10)
                .unwrap()
                .is_none()
        );
        let pause: String = db.query_row(
            "SELECT data FROM audit WHERE kind='release_polling_requested' AND json_extract(data,'$.action')='pause'",
            [], |row| row.get(0)).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&pause).unwrap()["canceled_jobs"],
            json!([queued])
        );
    }

    #[test]
    fn worker_filters_legacy_trackers_and_defers_held_native_trackers() {
        let mut db = tracker(json!({"status":"waiting"}));
        let now = clock(&db).unwrap();
        assert!(scheduled_ids(&db, now, 1, true).unwrap().is_empty());
        db.execute(
            "UPDATE release_tracking SET data=json_set(data,'$.native',json('true'))",
            [],
        )
        .unwrap();
        db.execute("DELETE FROM audit", []).unwrap();
        assert_eq!(scheduled_ids(&db, now, 1, true).unwrap(), [ID]);
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        assert!(crate::worker::run_once(&mut db).unwrap().is_none());
        assert!(scheduled_ids(&db, now, 1, true).unwrap().is_empty());
        assert_eq!(state(&db).2, 0);
    }

    #[test]
    fn exact_build_records_registry_proof_without_marking_release_verified() {
        let mut db = tracker(json!({"status":"waiting","checks":{}}));
        let image = format!("registry.example/team/app@sha256:{}", "a".repeat(64));
        db.execute(
            "UPDATE changes SET data=json_set(data,'$.observed_image',?1,'$.plan.platform','linux/amd64')",
            [&image],
        ).unwrap();
        db.execute("UPDATE release_tracking SET data=json_set(data,'$.settings.registry_credential','test:registry')", []).unwrap();
        let artifact = json!({"image":image,"tag":format!("registry.example/team/app:{MERGE}"),
            "digests":[format!("sha256:{}","a".repeat(64))]});
        let mut remote = Fixture::new(vec![pr(MERGE, "MERGED"), builds(MERGE, "SUCCESS")]);
        remote.registry = Some(Ok(artifact.clone()));
        assert!(matches!(check_with(&mut db, ID, true, &remote).unwrap(),
            Outcome::Recorded {state,stage,..} if state=="waiting" && stage=="infra repository"));
        let (stored, next, lease) = state(&db);
        assert_eq!(stored["result"]["artifact"], artifact);
        assert_eq!(
            stored["result"]["checks"]["Harbor image and rescan"]["passed"],
            true
        );
        assert!(next > clock(&db).unwrap() && lease == 0);
        remote.finished();
        let mut remote = Fixture::new(vec![pr(MERGE, "MERGED"), builds(MERGE, "SUCCESS")]);
        remote.registry = Some(Err("The tracked registry artifact changed digest."));
        assert!(matches!(check_with(&mut db,ID,false,&remote).unwrap(),
            Outcome::Recorded {state,stage,..} if state=="blocked" && stage=="Harbor"));
        assert_eq!(state(&db).0["result"]["artifact"], artifact);
        db.execute("UPDATE release_tracking SET data=json_set(data,'$.settings.infra_connection','managed-infra')", []).unwrap();
        let mut remote = Fixture::new(vec![pr(MERGE, "MERGED"), builds(MERGE, "SUCCESS")]);
        remote.registry = Some(Ok(artifact.clone()));
        remote.infra_commit = Some("d".repeat(40));
        assert!(matches!(check_with(&mut db,ID,false,&remote).unwrap(),
            Outcome::Recorded {state,stage,..} if state=="waiting" && stage=="Argo CD and Kubernetes"));
        let observed = state(&db).0;
        assert_eq!(
            observed["result"]["checks"]["Infrastructure pin"]["detail"],
            format!("apps/app.yaml at {}", "d".repeat(40))
        );
        assert_eq!(observed["result"]["argo_application_namespace"], "argocd");
        let mut remote = Fixture::new(vec![pr(MERGE, "MERGED"), builds(MERGE, "SUCCESS")]);
        remote.registry = Some(Ok(artifact));
        assert!(matches!(check_with(&mut db,ID,false,&remote).unwrap(),
            Outcome::Recorded {state,stage,..} if state=="waiting" && stage=="infra repository"));
        assert!(state(&db).0["result"]["checks"]["Infrastructure pin"].is_null());
    }

    #[test]
    fn terminal_release_requires_a_complete_sync_and_replica_evidence_chain() {
        let mut db = tracker(json!({"status":"waiting","checks":{}}));
        let digest = format!("sha256:{}", "a".repeat(64));
        let image = format!("registry.example/team/app@{digest}");
        db.execute("UPDATE changes SET data=json_set(data,'$.observed_image',?1,'$.plan.platform','linux/amd64','$.finding.type','alpine','$.finding.package','fixture')",[&image]).unwrap();
        db.execute("UPDATE release_tracking SET data=json_set(data,'$.settings.registry_credential','test:registry',
            '$.settings.infra_connection','managed-infra','$.settings.infra_file','apps/app.yaml','$.settings.application','app',
            '$.settings.namespace','production','$.settings.deployment','app','$.settings.container','app',
            '$.settings.cluster_connection','managed-cluster')", []).unwrap();
        let artifact = json!({"image":image,"tag":format!("registry.example/team/app:{MERGE}"),"digests":[digest]});
        let argo_source_revisions = json!([{"position":1,"reference":"charts/app","revision":"e".repeat(40)},
            {"position":2,"reference":"values","revision":MERGE}]);
        for (rollout, expected) in [
            (None, "waiting"),
            (
                Some(
                    json!({"passed":false,"expected":2,"ready":1,"unexpected":1,"issues":["Unexpected digest"]}),
                ),
                "waiting",
            ),
            (
                Some(json!({"passed":true,"expected":2,"ready":1,"unexpected":0,"issues":[]})),
                "blocked",
            ),
            (
                Some(
                    json!({"passed":true,"expected":2,"ready":2,"unexpected":0,"issues":[],
                    "argo_source_revisions":argo_source_revisions}),
                ),
                "verified",
            ),
        ] {
            let mut remote = Fixture::new(vec![pr(MERGE, "MERGED"), builds(MERGE, "SUCCESS")]);
            remote.registry = Some(Ok(artifact.clone()));
            remote.infra_commit = Some("d".repeat(40));
            remote.rollout = rollout;
            assert!(matches!(check_with(&mut db,ID,false,&remote).unwrap(),
                Outcome::Recorded {state,stage,..} if state==expected && stage=="Argo CD and Kubernetes"));
            remote.finished();
        }
        let (stored, next, lease) = state(&db);
        assert_eq!((next, lease), (0, 0));
        assert_eq!(stored["result"]["checks"]["Kubernetes rollout"]["ready"], 2);
        let audit: String = db
            .query_row(
                "SELECT data FROM audit WHERE kind='release_tracking' AND json_extract(data, '$.status')='verified'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let audit: Value = serde_json::from_str(&audit).unwrap();
        assert_eq!(audit["image"], artifact["image"]);
        assert_eq!(audit["build_revision"], MERGE);
        assert_eq!(audit["ready"], 2);
        assert_eq!(audit["infrastructure_revision"], "d".repeat(40));
        assert_eq!(audit["argo_source_revisions"], argo_source_revisions);
        assert_eq!(
            crate::release::get(&db, ID).unwrap().unwrap()["tracking"]["status"],
            "verified"
        );
    }

    #[test]
    fn exact_merge_and_successful_build_stop_at_registry_without_verifying_deployment() {
        let mut db = tracker(json!({"status":"waiting","checks":{}}));
        let fixture = Fixture::new(vec![
            pr(&MERGE[..12], "MERGED"),
            (
                format!("{BITBUCKET}/{REPOSITORY}/commit/{}", &MERGE[..12]),
                json!({"hash":MERGE}),
            ),
            builds(MERGE, "SUCCESS"),
        ]);
        assert_eq!(due_ids(&db, clock(&db).unwrap(), 2).unwrap(), [ID]);
        let result = check_with(&mut db, ID, true, &fixture).unwrap();
        assert!(
            matches!(result,Outcome::Recorded{state,stage,..} if state=="waiting"&&stage=="Harbor")
        );
        fixture.finished();
        let (stored, next, lease) = state(&db);
        assert_eq!(
            stored["result"]["checks"]["Bitbucket merge"]["detail"],
            MERGE
        );
        assert_eq!(
            stored["result"]["checks"]["Jenkins build"]["detail"],
            "#12 succeeded"
        );
        assert_eq!(stored["result"]["native_upstream"]["build_revision"], MERGE);
        assert!(stored["result"]["artifact"].is_null());
        assert_eq!((next, lease), (0, 0));
        assert_eq!(
            check_with(&mut db, ID, true, &fixture).unwrap(),
            Outcome::NotDue
        );
        let all = db
            .prepare("SELECT data FROM audit")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join("\n");
        assert!(!all.contains("fake-git-secret") && !all.contains("fake-jenkins-secret"));
    }

    #[test]
    fn pinned_descendant_recheck_preserves_downstream_and_their_existing_build() {
        let previous = json!({"status":"waiting","stage":"Argo CD and Kubernetes","artifact":{"image":"historical"},
            "checks":{"Bitbucket merge":{"detail":MERGE,"url":PR},
                "Pinned source commit":{"detail":format!("{PIN} descends from the merge commit")},
                "Jenkins build":{"detail":"#8 succeeded","url":format!("{JOB}/8/")},
                "Harbor image and rescan":{"detail":"historical"},
                "Kubernetes rollout":{"passed":false,"expected":2,"ready":1}}});
        let mut db = tracker(previous.clone());
        let fixture = Fixture::new(vec![
            pr(MERGE, "MERGED"),
            (
                format!("{BITBUCKET}/{REPOSITORY}/merge-base/{MERGE}..{PIN}"),
                json!({"hash":MERGE}),
            ),
            builds(PIN, "SUCCESS"),
        ]);
        assert!(
            matches!(check_with(&mut db,ID,false,&fixture).unwrap(),Outcome::Recorded{stage,..} if stage=="Argo CD and Kubernetes")
        );
        fixture.finished();
        let (stored, _, _) = state(&db);
        assert_eq!(stored["result"]["artifact"], previous["artifact"]);
        assert_eq!(stored["result"]["checks"], previous["checks"]);
        assert_eq!(stored["result"]["native_upstream"]["build_revision"], PIN);
        assert_eq!(stored["result"]["status"], "waiting");
    }

    #[test]
    fn unrelated_success_and_changed_candidate_cannot_create_evidence() {
        let mut db = tracker(json!({"status":"waiting","checks":{}}));
        let failed = Fixture::new(vec![pr(MERGE, "MERGED"), builds(MERGE, "FAILURE")]);
        assert!(
            matches!(check_with(&mut db,ID,true,&failed).unwrap(),Outcome::Recorded{state,stage,..} if state=="waiting"&&stage=="Jenkins")
        );
        let (stored, next, lease) = state(&db);
        assert!(next > clock(&db).unwrap());
        assert_eq!(lease, 0);
        assert!(stored["result"]["checks"]["Jenkins build"].is_null());
        let mut race = Fixture::new(vec![pr(MERGE, "MERGED"), builds(MERGE, "SUCCESS")]);
        race.alter_candidate = true;
        assert_eq!(
            check_with(&mut db, ID, false, &race).unwrap(),
            Outcome::Superseded
        );
        race.finished();
        assert_eq!(state(&db), (stored, next, 0));
    }

    #[test]
    fn terminal_rows_and_untrusted_urls_never_call_remote_services() {
        let mut db = tracker(json!({"status":"verified","artifact":{"image":"historical"}}));
        let fixture = Fixture::new(vec![]);
        assert!(
            matches!(check_with(&mut db,ID,false,&fixture).unwrap(),Outcome::Unchanged{state} if state=="verified")
        );
        fixture.finished();
        assert!(jenkins_job("http://jenkins.example.test/job/project").is_none());
        assert!(jenkins_job("https://user:cred@jenkins.example.test/job/project").is_none());
        assert!(jenkins_job("https://jenkins.example.test/job/%252e%252e").is_none());
        assert!(jenkins_job("https://jenkins.example.test/job/sub%252fpath").is_none());
        assert!(
            publication(
                SOURCE,
                "https://bitbucket.example.test/test/source/pull-requests/8"
            )
            .is_none()
        );
    }
}
