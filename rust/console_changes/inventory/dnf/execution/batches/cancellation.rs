use super::super::jobs::{write_postgres, write_sqlite};
use super::*;

struct Queued {
    job: i64,
    evidence: Value,
}

fn queued(db: &ReadConnection<'_>, id: &str, lock: &str) -> Result<Option<Vec<Queued>>, Error> {
    let manifest = batch(db, id, lock)?.ok_or("Choose a recorded DNF batch.")?;
    if control_state(db, id)?["cancelled"] == true {
        return Ok(None);
    }
    let mut queued = Vec::new();
    for item in manifest["jobs"]
        .as_array()
        .ok_or("The DNF batch has no host records.")?
    {
        let execution = item["execution"]
            .as_str()
            .ok_or("The DNF execution is unavailable.")?;
        let job = item["job"].as_i64().ok_or("The DNF job is unavailable.")?;
        if event_for(db, execution, STARTED)?.is_some()
            || event_for(db, execution, RESULT)?.is_some()
        {
            continue;
        }
        let claim = db
            .one(
                "SELECT data FROM operational_audit WHERE id=? AND kind='linux_dnf_apply'",
                &[&execution],
                |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
            )?
            .filter(|claim| claim["batch"] == id && claim["queue_job"] == job)
            .ok_or("The DNF job does not match the recorded batch.")?;
        queued.push(Queued {
            job,
            evidence: receipt(&claim, execution, "cancelled")?,
        });
    }
    Ok(Some(queued))
}

fn control_event(id: &str, count: usize) -> Result<Value, Error> {
    Ok(json!({"batch":id,"cancelled":true,"count":count,"order":order()?}))
}

const REASON: &str = "The operator cancelled this queued DNF change.";

pub(super) fn run(store: &mut Store, id: &str, actor: &str) -> Result<(), Error> {
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(jobs) = queued(&ReadConnection::Sqlite(&tx), id, "")? else {
                return Ok(());
            };
            let at = worker::now();
            let mut count = 0;
            for Queued { job, evidence } in jobs {
                if tx.execute(
                    "UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,finished_at=?2,failure=?3
                     WHERE id=?1 AND kind=?4 AND finished_at IS NULL",
                    rusqlite::params![job, at, REASON, KIND],
                )? == 1
                {
                    write_sqlite(&tx, RESULT, actor, at, &evidence)?;
                    count += 1;
                }
            }
            if count > 0 {
                write_sqlite(&tx, CONTROL, actor, at, &control_event(id, count)?)?;
            }
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let Some(jobs) = queued(
                &ReadConnection::borrowed_generic(&mut tx),
                id,
                " FOR UPDATE",
            )?
            else {
                return Ok(());
            };
            let at = worker::now();
            let mut count = 0;
            for Queued { job, evidence } in jobs {
                if tx.execute(
                    "UPDATE rust_jobs SET lease_until=NULL,claimed_at=NULL,finished_at=$2,failure=$3
                     WHERE id=$1 AND kind=$4 AND finished_at IS NULL",
                    &[&job, &at, &REASON, &KIND],
                )? == 1
                {
                    write_postgres(&mut tx, RESULT, actor, at, &evidence)?;
                    count += 1;
                }
            }
            if count > 0 {
                write_postgres(&mut tx, CONTROL, actor, at, &control_event(id, count)?)?;
            }
            tx.commit()?;
        }
    }
    Ok(())
}
