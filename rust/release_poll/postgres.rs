use ::postgres::{Client, GenericClient, Transaction};
use std::cell::RefCell;

use super::*;
use crate::preparation::postgres::event;

pub(crate) const POLLABLE: &str =
    "c.status='approved' AND c.strategy NOT IN ('standalone-binary','iac-image')
    AND coalesce(r.data::jsonb#>>'{result,status}','') NOT IN ('verified','closed')";
pub(crate) const NATIVE: &str = "coalesce(r.data::jsonb->>'native'='true',false)";

struct Store<'a>(RefCell<&'a mut Client>);

impl PollingStore for Store<'_> {
    fn bundle(&self, reference: &str) -> Result<Value, ()> {
        secrets::bundle_postgres(&mut **self.0.borrow_mut(), reference).map_err(|_| ())
    }

    fn jenkins(&self, job: &str) -> Result<String, Error> {
        let rows = self.0.borrow_mut().query(
            "SELECT data FROM operator_settings WHERE id LIKE 'jenkins:%' ORDER BY id",
            &[],
        )?;
        let records = rows
            .into_iter()
            .map(|r| r.try_get(0))
            .collect::<Result<Vec<_>, _>>()?;
        jenkins_from_records(records, job)
    }

    fn artifact(
        &self,
        change: &Value,
        revision: &str,
        previous: &Value,
        credential: &Value,
        scanned: bool,
    ) -> Result<Value, &'static str> {
        crate::registry_scan::verify_release_postgres(
            &mut self.0.borrow_mut(),
            change,
            revision,
            previous,
            credential,
            scanned,
        )
    }

    fn infrastructure(
        &self,
        settings: &Value,
        source: &str,
        revision: &str,
        image_tag: &str,
    ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str> {
        crate::release_infrastructure::verify_postgres(
            &mut self.0.borrow_mut(),
            settings,
            source,
            revision,
            image_tag,
        )
    }

    fn runtime(
        &self,
        settings: &Value,
        pin: &crate::release_infrastructure::Pin,
        artifact: &Value,
        source: &str,
        revision: &str,
    ) -> Result<Option<Value>, &'static str> {
        crate::kubernetes::release_runtime_postgres(
            &mut self.0.borrow_mut(),
            settings,
            pin,
            artifact,
            source,
            revision,
        )
    }
}

pub(crate) fn due_ids(db: &mut Client, limit: i64) -> Result<Vec<String>, Error> {
    let now = crate::worker::now();
    Ok(db
        .query(
            &format!(
                "SELECT r.id FROM release_tracking r JOIN changes c ON c.id=r.id
        WHERE r.next_at>0 AND r.next_at<=$1 AND r.lease_until<=$1 AND {POLLABLE} AND {NATIVE}
        ORDER BY r.next_at,r.id LIMIT $2"
            ),
            &[&now, &limit],
        )?
        .into_iter()
        .map(|row| row.try_get(0))
        .collect::<Result<_, _>>()?)
}

pub(crate) fn scheduler_summary(db: &mut impl GenericClient, now: i64) -> Result<Value, Error> {
    let row = db.query_one(
        &format!(
            "SELECT count(*), min(r.next_at)
        FROM release_tracking r JOIN changes c ON c.id=r.id
        WHERE r.next_at>0 AND r.next_at<=$1 AND r.lease_until<=$1 AND {POLLABLE} AND {NATIVE}"
        ),
        &[&now],
    )?;
    let due: i64 = row.try_get(0)?;
    let oldest: Option<i64> = row.try_get(1)?;
    let latest = crate::queue::scheduler::latest(db, "release-poller")?;
    Ok(json!({"due_count":due,"oldest_due":oldest,"latest":latest}))
}

pub(crate) fn enqueue_due(db: &mut Client) -> Result<Value, Error> {
    let now = crate::worker::now();
    let mut tx = db.transaction()?;
    let scheduled = tx.query_opt(
        &format!(
            "SELECT r.id,r.data FROM release_tracking r JOIN changes c ON c.id=r.id
        WHERE r.next_at>0 AND r.next_at<=$1 AND r.lease_until<=$1 AND {POLLABLE} AND {NATIVE}
        AND NOT EXISTS (SELECT 1 FROM rust_jobs j WHERE j.kind=$2
            AND j.finished_at IS NULL AND j.payload::jsonb->>'id'=r.id)
        ORDER BY r.next_at,r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED"
        ),
        &[&now, &KIND],
    )?;
    if let Some(row) = &scheduled {
        let id: String = row.try_get(0)?;
        // A scheduler can commit its enqueue after this transaction's candidate
        // query takes its snapshot. Recheck with the tracker row locked.
        let queued: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM rust_jobs WHERE kind=$1
             AND finished_at IS NULL AND payload::jsonb->>'id'=$2)",
                &[&KIND, &id],
            )?
            .try_get(0)?;
        if queued {
            return Ok(json!({"counts":{"total":0}}));
        }
        let tracker = serde_json::from_str(row.try_get(1)?)?;
        let (transport, payload) = placement(
            &crate::database::read::Connection::borrowed_generic(&mut tx),
            &id,
            &tracker,
            true,
        )?;
        crate::queue::enqueue_postgres(&mut tx, &transport, KIND, &payload.to_string(), now)?;
    }
    tx.commit()?;
    Ok(json!({"counts":{"total":usize::from(scheduled.is_some())}}))
}

pub(crate) fn process_next(db: &mut Client) -> Result<(), Error> {
    let Some(job) = crate::postgres_worker::claim(db, QUEUE, crate::worker::now(), None)? else {
        return Ok(());
    };
    process(db, &job)?;
    Ok(())
}

pub(crate) fn process(
    db: &mut Client,
    job: &crate::postgres_worker::Job,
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
    let reason = matches!(
        outcome,
        Outcome::Held {
            reason: WORKER_CHANGED
        }
    )
    .then_some(WORKER_CHANGED);
    let mut tx = db.transaction()?;
    let saved = job.finish(&mut tx, crate::worker::now(), reason)?;
    tx.commit()?;
    Ok(if !saved {
        "lease_lost"
    } else if reason.is_some() {
        "failed"
    } else {
        "complete"
    })
}

pub(crate) fn cancel_unclaimed(
    tx: &mut Transaction<'_>,
    id: &str,
) -> Result<Vec<i64>, ::postgres::Error> {
    tx.query(
        "UPDATE rust_jobs SET finished_at=$4,failure=$3
            WHERE kind=$1 AND payload::jsonb->>'id'=$2
            AND attempts=0 AND lease_until IS NULL AND finished_at IS NULL RETURNING id",
        &[&KIND, &id, &CANCELED, &crate::worker::now()],
    )?
    .into_iter()
    .map(|row| row.try_get::<_, i64>(0))
    .collect::<Result<Vec<_>, _>>()
}

pub(crate) fn set_schedule(
    tx: &mut Transaction<'_>,
    id: &str,
    at: i64,
    actor: &str,
) -> Result<bool, Error> {
    let previous = tx
        .query_opt(
            "SELECT data::jsonb->>'pending_request' FROM release_tracking WHERE id=$1 FOR UPDATE",
            &[&id],
        )?
        .map(|row| row.try_get::<_, Option<String>>(0))
        .transpose()?
        .flatten();
    let request = (at > 0).then(crate::auth::random_hex::<16>).transpose()?;
    if tx.execute("UPDATE release_tracking r SET next_at=$2,data=(r.data::jsonb || jsonb_build_object('native',true,'pending_request',$4::text))::text
        FROM changes c WHERE c.id=r.id AND r.id=$1 AND r.lease_until<=$3 AND c.status='approved'
        AND c.strategy NOT IN ('standalone-binary','iac-image')
        AND COALESCE(r.data::jsonb#>>'{result,status}','') NOT IN ('verified','closed')",
        &[&id,&at,&crate::worker::now(),&request])? != 1 { return Ok(false); }
    let canceled_jobs = if at <= 0 {
        cancel_unclaimed(tx, id)?
    } else {
        Vec::new()
    };
    if let Some(previous) = previous {
        event(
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
    event(
        tx,
        id,
        REQUEST_EVENT,
        request_evidence(actor, at, request.as_deref(), &canceled_jobs),
    )?;
    Ok(true)
}

pub(crate) fn check(db: &mut Client, id: &str, due_only: bool) -> Result<Outcome, Error> {
    check_with(db, id, due_only, &http()?)
}

fn claim(
    db: &mut Client,
    id: &str,
    due_only: bool,
    queued: Option<PlacedPoll<'_>>,
) -> Result<Result<Poll, Outcome>, Error> {
    let mut tx = db.transaction()?;
    let now = crate::worker::now();
    let Some(row)=tx.query_opt("SELECT r.data,r.next_at,r.lease_until,c.data,c.status,c.strategy,
        (SELECT a.data::jsonb->>'url' FROM audit a WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1)
        FROM release_tracking r JOIN changes c ON c.id=r.id WHERE r.id=$1 FOR UPDATE OF r",&[&id])? else {
        return Ok(Err(Outcome::Missing));
    };
    let raw: String = row.try_get(0)?;
    let next_at: i64 = row.try_get(1)?;
    let raw_change: String = row.try_get(3)?;
    let mut tracker: Value = serde_json::from_str(&raw)?;
    let terminal = text(&tracker["result"], "status");
    if matches!(terminal, "verified" | "closed") {
        return Ok(Err(Outcome::Unchanged {
            state: terminal.into(),
        }));
    }
    if row.try_get::<_, i64>(2)? > now {
        return Ok(Err(Outcome::InProgress));
    }
    if due_only && (tracker["native"] != true || next_at <= 0 || next_at > now) {
        return Ok(Err(Outcome::NotDue));
    }
    if row.try_get::<_, &str>(4)? != "approved"
        || matches!(
            row.try_get::<_, &str>(5)?,
            "standalone-binary" | "iac-image"
        )
    {
        return Ok(Err(Outcome::Held {
            reason: "Release polling requires an approved published image remediation.",
        }));
    }
    let change: Value = serde_json::from_str(&raw_change)?;
    let export = row
        .try_get::<_, Option<String>>(6)?
        .filter(|url| publication(text(&change, "source_url"), url).is_some());
    let placed = placement_eligible(
        &crate::database::read::Connection::borrowed_generic(&mut tx),
        id,
        &tracker,
        queued,
    )?;
    if !placed && queued.is_none() {
        return Ok(Err(Outcome::Held {
            reason: WORKER_CHANGED,
        }));
    }
    let reason = if !placed {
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
    if let Some(reason) = reason {
        tracker["poll_hold"] = json!(reason);
        if let Some(request) = take_request(&mut tracker) {
            event(
                &mut tx,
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
            "UPDATE release_tracking SET next_at=$2,data=$3 WHERE id=$1",
            &[&id, &(now + RETRY_SECONDS), &tracker.to_string()],
        )?;
        tx.commit()?;
        return Ok(Err(Outcome::Held { reason }));
    }
    let lease = now + LEASE_SECONDS;
    tx.execute(
        "UPDATE release_tracking SET lease_until=$2 WHERE id=$1",
        &[&id, &lease],
    )?;
    tx.commit()?;
    Ok(Ok(Poll {
        tracker,
        raw,
        change,
        raw_change,
        export: export.expect("validated publication"),
        lease,
        next_at,
    }))
}

fn check_with(
    db: &mut Client,
    id: &str,
    due_only: bool,
    remote: &impl for<'a> Remote<Store<'a>>,
) -> Result<Outcome, Error> {
    check_placed(db, id, due_only, remote, None)
}

fn check_placed(
    db: &mut Client,
    id: &str,
    due_only: bool,
    remote: &impl for<'a> Remote<Store<'a>>,
    queued: Option<PlacedPoll<'_>>,
) -> Result<Outcome, Error> {
    let mut poll = match claim(db, id, due_only, queued)? {
        Ok(poll) => poll,
        Err(outcome) => return Ok(outcome),
    };
    let previous = poll.tracker["result"].clone();
    let mut result = observe(&Store(RefCell::new(db)), id, &poll, remote);
    let mut tx = db.transaction()?;
    let now = crate::worker::now();
    // Settings writes lock the change first, then its tracker.
    tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR SHARE", &[&id])?;
    let retained = tx
        .query_opt(
            "SELECT id FROM release_tracking WHERE id=$1 AND lease_until=$2 AND lease_until>$3
        AND next_at=$4 AND data=$5 FOR UPDATE",
            &[&id, &poll.lease, &now, &poll.next_at, &poll.raw],
        )?
        .is_some();
    if !retained {
        return Ok(Outcome::Superseded);
    }
    let unchanged:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM changes c WHERE c.id=$1 AND c.status='approved' AND c.data=$2
        AND (SELECT a.data::jsonb->>'url' FROM audit a WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1)=$3)",
        &[&id,&poll.raw_change,&poll.export])?.try_get(0)?;
    if !unchanged {
        tx.execute(
            "UPDATE release_tracking SET lease_until=0 WHERE id=$1",
            &[&id],
        )?;
        tx.commit()?;
        return Ok(Outcome::Superseded);
    }
    let checked_at:String=tx.query_one("SELECT to_char(to_timestamp($1::bigint) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",
        &[&now])?.try_get(0)?;
    result.evidence["status"] = json!(result.state);
    result.evidence["stage"] = json!(result.stage);
    result.evidence["note"] = json!(result.note);
    result.evidence["checked_at"] = json!(checked_at);
    let request = take_request(&mut poll.tracker);
    poll.tracker.as_object_mut().unwrap().remove("poll_hold");
    poll.tracker["result"] = result.evidence;
    let next = if result.schedule {
        now + RETRY_SECONDS
    } else {
        0
    };
    tx.execute(
        "UPDATE release_tracking SET data=$2,next_at=$3,lease_until=0 WHERE id=$1",
        &[&id, &poll.tracker.to_string(), &next],
    )?;
    if result.state == "verified" {
        let projected: String = tx
            .query_one(
                &format!(
                    "SELECT {} FROM release_tracking r JOIN changes c ON c.id=r.id WHERE r.id=$1",
                    crate::release::postgres::TRACKER_STATUS
                ),
                &[&id],
            )?
            .try_get(0)?;
        if projected != "verified" {
            result.state = "blocked";
            result.note = crate::release::INCOMPLETE_NOTE.into();
            poll.tracker["result"]["status"] = json!(result.state);
            poll.tracker["result"]["note"] = json!(result.note);
            tx.execute(
                "UPDATE release_tracking SET data=$2,next_at=$3 WHERE id=$1",
                &[&id, &poll.tracker.to_string(), &(now + RETRY_SECONDS)],
            )?;
        }
    }
    if let Some(request) = request {
        event(
            &mut tx,
            id,
            "release_tracking",
            poll_result_audit(
                &poll.tracker["result"],
                Some((&request, if due_only { "worker" } else { "Unknown" })),
            ),
        )?;
    } else if previous["status"] != result.state
        || previous["note"] != result.note
        || previous["stage"] != result.stage
    {
        event(
            &mut tx,
            id,
            "release_tracking",
            poll_result_audit(&poll.tracker["result"], None),
        )?;
    }
    tx.commit()?;
    Ok(Outcome::Recorded {
        state: result.state.into(),
        stage: result.stage,
        note: result.note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "cccccccccccccccccccccccc";
    const SOURCE: &str = "https://bitbucket.org/test/source.git";
    const MERGE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const JOB: &str = "https://ci.example.test/job/source";
    const IMAGE_REPO: &str = "harbor.example.test/test/source";

    struct Fixture {
        ready: bool,
        alter_publication: bool,
    }

    impl Remote<Store<'_>> for Fixture {
        fn bundle(&self, db: &Store<'_>, reference: &str) -> Result<Value, ()> {
            match reference {
                "test:bitbucket" => {
                    Ok(json!({"repository":SOURCE,"username":"x-token-auth","token":"fixture"}))
                }
                "test:jenkins" => {
                    if self.alter_publication {
                        db.0.borrow_mut()
                            .execute(
                                "DELETE FROM audit WHERE change_id=$1 AND kind='export'",
                                &[&ID],
                            )
                            .unwrap();
                    }
                    Ok(json!({"job":JOB,"username":"fixture","token":"fixture"}))
                }
                _ => Err(()),
            }
        }

        fn get(&self, url: &str, _: Access<'_>, _: &[(&str, &str)]) -> Result<Value, ()> {
            if url == format!("{BITBUCKET}/test/source/pullrequests/8") {
                return Ok(
                    json!({"id":8,"state":"MERGED","merge_commit":{"hash":MERGE},
                    "source":{"branch":{"name":format!("patchrocket/{ID}")},"repository":{"full_name":"test/source"}},
                    "destination":{"branch":{"name":"main"},"repository":{"full_name":"test/source"}}}),
                );
            }
            assert_eq!(url, format!("{JOB}/api/json"));
            Ok(
                json!({"builds":[{"number":12,"result":"SUCCESS","actions":[{"lastBuiltRevision":{"SHA1":MERGE}}]}]}),
            )
        }

        fn artifact(
            &self,
            _: &Store<'_>,
            _: &Value,
            revision: &str,
            _: &Value,
            _: &Value,
            _: bool,
        ) -> Result<Value, &'static str> {
            assert_eq!(revision, MERGE);
            let digest = format!("sha256:{}", "d".repeat(64));
            Ok(
                json!({"image":format!("{IMAGE_REPO}@{digest}"),"tag":format!("{IMAGE_REPO}:{revision}"),"digests":[digest]}),
            )
        }

        fn infrastructure(
            &self,
            _: &Store<'_>,
            _: &Value,
            _: &str,
            revision: &str,
            image_tag: &str,
        ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str> {
            assert_eq!(image_tag, format!("{IMAGE_REPO}:{revision}"));
            Ok(Some(crate::release_infrastructure::Pin {
                commit: "b".repeat(40),
                manifest: "app.yaml".into(),
                application_namespace: "argocd".into(),
                definition: Value::Null,
                repository: "https://git.example.test/team/infra.git".into(),
            }))
        }

        fn runtime(
            &self,
            _: &Store<'_>,
            _: &Value,
            _: &crate::release_infrastructure::Pin,
            _: &Value,
            _: &str,
            _: &str,
        ) -> Result<Option<Value>, &'static str> {
            Ok(Some(
                json!({"passed":self.ready,"expected":2,"ready":if self.ready {2} else {1},
                "unexpected":0,"issues":if self.ready {vec![]} else {vec!["digest mismatch"]}}),
            ))
        }
    }

    #[test]
    #[ignore = "requires PATCHROCKET_TEST_POSTGRES_DSN_FILE"]
    fn postgres_poller_records_matching_replica_evidence_and_discards_superseded_work() {
        let path = std::env::var("PATCHROCKET_TEST_POSTGRES_DSN_FILE").unwrap();
        let dsn = std::fs::read_to_string(path).unwrap();
        let mut db = crate::database::postgresql::connect(dsn.trim()).unwrap();
        db.batch_execute(
            &include_str!("../schema.sql")
                .replace("CREATE TABLE", "CREATE TEMP TABLE")
                .replace(" INTEGER ", " BIGINT "),
        )
        .unwrap();
        let publication =
            json!({"url":"https://bitbucket.org/test/source/pull-requests/8"}).to_string();
        let change=json!({"source_url":SOURCE,"base_branch":"main","image_verification":{"advisories":["CVE-fixture"]},
            "finding":{"package":"fixture","type":"alpine"},"observed_image":format!("{IMAGE_REPO}@sha256:{}","c".repeat(64)),
            "plan":{"platform":"linux/amd64"}}).to_string();
        let tracker=json!({"native":true,"settings":{"bitbucket_credential":"test:bitbucket","jenkins_job":JOB,
            "jenkins_credential":"test:jenkins","infra_connection":"infra","infra_file":"app.yaml",
            "application":"application","namespace":"workloads","deployment":"deployment","container":"container",
            "cluster_connection":"cluster"},"result":{"status":"waiting","checks":{}}}).to_string();
        db.execute("INSERT INTO changes VALUES ($1,'asset','finding','approved','2026-01-01','docker-base',$2)",&[&ID,&change]).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('export',$1,'2026-01-01','export',$2)",
            &[&ID, &publication],
        )
        .unwrap();
        db.execute(
            "INSERT INTO release_tracking VALUES ($1,1,0,$2)",
            &[&ID, &tracker],
        )
        .unwrap();
        db.batch_execute(
            &crate::queue::SCHEMA
                .replace("CREATE TABLE", "CREATE TEMP TABLE")
                .replace(
                    "INTEGER PRIMARY KEY AUTOINCREMENT",
                    "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
                )
                .replace(" INTEGER", " BIGINT")
                .replace("json_valid(payload)", "CAST(payload AS json) IS NOT NULL"),
        )
        .unwrap();
        let worker = "a".repeat(32);
        db.execute(
            "INSERT INTO inventory_connections VALUES ('infra','repository','Fixture',$1)",
            &[&json!({"target":"/workspace","inventory_worker":worker}).to_string()],
        )
        .unwrap();
        assert_eq!(enqueue_due(&mut db).unwrap()["counts"]["total"], 1);
        assert_eq!(enqueue_due(&mut db).unwrap()["counts"]["total"], 0);
        assert!(
            crate::postgres_worker::claim(&mut db, QUEUE, crate::worker::now(), None)
                .unwrap()
                .is_none()
        );
        let transport = crate::queue::installation_queue(&worker);
        let job = crate::postgres_worker::claim(&mut db, &transport, crate::worker::now(), None)
            .unwrap()
            .unwrap();
        let assigned = Some((&job.payload, job.transport()));

        let stale = Fixture {
            ready: true,
            alter_publication: true,
        };
        let mut earlier_tracker: Value = serde_json::from_str(&tracker).unwrap();
        earlier_tracker["settings"]
            .as_object_mut()
            .unwrap()
            .remove("cluster_connection");
        let (earlier_transport, earlier_payload) = placement(
            &crate::database::read::Connection::borrowed_generic(&mut db),
            ID,
            &earlier_tracker,
            false,
        )
        .unwrap();
        assert_eq!(earlier_transport, transport);
        assert_eq!(
            check_placed(
                &mut db,
                ID,
                true,
                &stale,
                Some((&earlier_payload, &earlier_transport)),
            )
            .unwrap(),
            Outcome::Held {
                reason: WORKER_CHANGED
            }
        );
        assert_eq!(
            db.query_one("SELECT COUNT(*) FROM audit WHERE id='export'", &[])
                .unwrap()
                .get::<_, i64>(0),
            1
        );
        let held: String = db
            .query_one("SELECT data FROM release_tracking", &[])
            .unwrap()
            .get(0);
        let held_snapshot: Value = serde_json::from_str(&held).unwrap();
        assert_eq!(held_snapshot["poll_hold"], WORKER_CHANGED);
        assert_eq!(held_snapshot["result"]["status"], "waiting");
        db.execute("UPDATE release_tracking SET next_at=1", &[])
            .unwrap();
        assert_eq!(
            check_with(&mut db, ID, true, &stale).unwrap(),
            Outcome::Held {
                reason: WORKER_CHANGED
            }
        );
        assert_eq!(
            check_placed(&mut db, ID, true, &stale, assigned).unwrap(),
            Outcome::Superseded
        );
        let row = db
            .query_one("SELECT data,next_at,lease_until FROM release_tracking", &[])
            .unwrap();
        assert_eq!(row.get::<_, String>(0), held);
        assert_eq!(row.get::<_, i64>(2), 0);
        db.execute(
            "INSERT INTO audit VALUES ('export',$1,'2026-01-01','export',$2)",
            &[&ID, &publication],
        )
        .unwrap();

        let pending = Fixture {
            ready: false,
            alter_publication: false,
        };
        assert!(
            matches!(check_placed(&mut db,ID,true,&pending,assigned).unwrap(),Outcome::Recorded {state,..} if state=="waiting")
        );
        let row = db
            .query_one("SELECT next_at,lease_until FROM release_tracking", &[])
            .unwrap();
        assert!(row.get::<_, i64>(0) > crate::worker::now());
        assert_eq!(row.get::<_, i64>(1), 0);

        db.execute("UPDATE release_tracking SET next_at=1", &[])
            .unwrap();
        let ready = Fixture {
            ready: true,
            alter_publication: false,
        };
        assert!(
            matches!(check_placed(&mut db,ID,true,&ready,assigned).unwrap(),Outcome::Recorded {state,..} if state=="verified")
        );
        let row = db
            .query_one("SELECT data,next_at,lease_until FROM release_tracking", &[])
            .unwrap();
        assert_eq!(row.get::<_, i64>(1), 0);
        assert_eq!(row.get::<_, i64>(2), 0);
        let evidence: Value = serde_json::from_str(row.get(0)).unwrap();
        assert!(evidence.get("poll_hold").is_none());
        assert_eq!(
            evidence["result"]["checks"]["Kubernetes rollout"]["ready"],
            2
        );
        let audit = db.query_one(
            "SELECT data FROM audit WHERE kind='release_tracking' AND data::jsonb->>'status'='verified'",
            &[],
        ).unwrap();
        let audit: Value = serde_json::from_str(audit.get(0)).unwrap();
        assert_eq!(audit["image"], evidence["result"]["artifact"]["image"]);
        assert_eq!(
            audit["build_revision"],
            evidence["result"]["native_upstream"]["build_revision"]
        );
        assert_eq!(audit["ready"], 2);
    }
}
