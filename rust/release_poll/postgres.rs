use ::postgres::{Client, Transaction};
use std::cell::RefCell;

use super::*;
use crate::preparation::postgres::event;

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
    ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str> {
        crate::release_infrastructure::verify_postgres(
            &mut self.0.borrow_mut(),
            settings,
            source,
            revision,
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
    Ok(db.query("SELECT r.id FROM release_tracking r JOIN changes c ON c.id=r.id
        WHERE r.next_at>0 AND r.next_at<=$1 AND r.lease_until<=$1 AND c.status='approved'
          AND c.strategy NOT IN ('standalone-binary','iac-image') AND r.data::jsonb->>'native'='true'
          AND COALESCE(r.data::jsonb#>>'{result,status}','') NOT IN ('verified','closed') ORDER BY r.next_at,r.id LIMIT $2",
        &[&now,&limit])?.into_iter().map(|row| row.try_get(0)).collect::<Result<_,_>>()?)
}

pub(crate) fn run_due(db: &mut Client) -> Result<Value, Error> {
    let outcome = due_ids(db, 1)?
        .first()
        .map(|id| check(db, id, true))
        .transpose()?;
    Ok(json!({"counts":{"total":usize::from(outcome.is_some())}}))
}

pub(crate) fn set_schedule(tx: &mut Transaction<'_>, id: &str, at: i64) -> Result<bool, Error> {
    Ok(tx.execute("UPDATE release_tracking r SET next_at=$2,data=(r.data::jsonb || jsonb_build_object('native',true))::text
        FROM changes c WHERE c.id=r.id AND r.id=$1 AND r.lease_until<=$3 AND c.status='approved'
        AND c.strategy NOT IN ('standalone-binary','iac-image')
        AND COALESCE(r.data::jsonb#>>'{result,status}','') NOT IN ('verified','closed')",
        &[&id,&at,&crate::worker::now()])?==1)
}

pub(crate) fn check(db: &mut Client, id: &str, due_only: bool) -> Result<Outcome, Error> {
    check_with(db, id, due_only, &http()?)
}

fn claim(db: &mut Client, id: &str, due_only: bool) -> Result<Result<Poll, Outcome>, Error> {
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
    let tracker: Value = serde_json::from_str(&raw)?;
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
    let reason = if export.is_none() {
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
        tx.execute(
            "UPDATE release_tracking SET next_at=$2 WHERE id=$1",
            &[&id, &(now + RETRY_SECONDS)],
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
    let mut poll = match claim(db, id, due_only)? {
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
    if previous["status"] != result.state
        || previous["note"] != result.note
        || previous["stage"] != result.stage
    {
        event(
            &mut tx,
            id,
            "release_tracking",
            json!({"status":result.state,"note":result.note}),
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
            _: &str,
        ) -> Result<Option<crate::release_infrastructure::Pin>, &'static str> {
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

        let stale = Fixture {
            ready: true,
            alter_publication: true,
        };
        assert_eq!(
            check_with(&mut db, ID, true, &stale).unwrap(),
            Outcome::Superseded
        );
        let row = db
            .query_one("SELECT data,next_at,lease_until FROM release_tracking", &[])
            .unwrap();
        assert_eq!(row.get::<_, String>(0), tracker);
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
            matches!(check_with(&mut db,ID,true,&pending).unwrap(),Outcome::Recorded {state,..} if state=="waiting")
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
            matches!(check_with(&mut db,ID,true,&ready).unwrap(),Outcome::Recorded {state,..} if state=="verified")
        );
        let row = db
            .query_one("SELECT data,next_at,lease_until FROM release_tracking", &[])
            .unwrap();
        assert_eq!(row.get::<_, i64>(1), 0);
        assert_eq!(row.get::<_, i64>(2), 0);
        let evidence: Value = serde_json::from_str(row.get(0)).unwrap();
        assert_eq!(
            evidence["result"]["checks"]["Kubernetes rollout"]["ready"],
            2
        );
    }
}
