use std::collections::{BTreeSet, HashMap};

use super::*;

const PAGE_SIZE: usize = 20;

pub(crate) fn view(db: &ReadConnection<'_>, before: Option<&str>) -> Result<Value, Error> {
    let cursor = before
        .and_then(|value| value.split_once(':'))
        .and_then(|(at, id)| {
            at.parse::<i64>()
                .ok()
                .filter(|_| valid_id(id))
                .map(|at| (at, id))
        });
    let (at, id) = cursor.unwrap_or((i64::MAX, ""));
    let limit = (PAGE_SIZE + 1) as i64;
    let mut manifests = db.query(
        "SELECT id,actor,created_at,data FROM operational_audit
         WHERE kind='linux_dnf_batch' AND (created_at < ?1 OR (created_at = ?1 AND id < ?2))
         ORDER BY created_at DESC,id DESC LIMIT ?3",
        &[&at, &id, &limit],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                serde_json::from_str::<Value>(&row.get::<_, String>(3)?)?,
            ))
        },
    )?;
    let has_more = manifests.len() > PAGE_SIZE;
    manifests.truncate(PAGE_SIZE);
    let next = manifests
        .last()
        .filter(|_| has_more)
        .map(|(id, _, at, _)| format!("{at}:{id}"));
    let mut evidence = evidence_for_page(db, manifests.iter().map(|(id, _, _, _)| id))?;
    let mut rows = Vec::with_capacity(manifests.len());
    for (id, actor, at, manifest) in manifests {
        let jobs = manifest["jobs"]
            .as_array()
            .ok_or("DNF batch hosts are unavailable.")?;
        let packages = jobs
            .iter()
            .filter_map(|job| job["package"].as_str())
            .collect::<BTreeSet<_>>();
        let mut batch = evidence.remove(&id).unwrap_or_default();
        let mut counts = Counts::default();
        for job in jobs {
            let evidence = job["execution"]
                .as_str()
                .and_then(|id| batch.executions.remove(id))
                .unwrap_or_default();
            let outcome = execution_outcome(
                evidence.started,
                evidence.result.as_ref(),
                evidence.verification.as_ref(),
            );
            counts.add(outcome);
        }
        let state = batch.control;
        rows.push(json!({
            "id":id, "actor":actor, "created_at":at, "source_batch":manifest["source_batch"],
            "packages":packages.iter().take(3).collect::<Vec<_>>(), "other_packages":packages.len().saturating_sub(3),
            "total":jobs.len(), "counts":counts, "paused":state["paused"] == true, "cancelled":state["cancelled"] == true
        }));
    }
    Ok(json!({"rows":rows,"next":next,"has_cursor":cursor.is_some()}))
}

#[derive(Default)]
struct Evidence {
    started: bool,
    result: Option<Value>,
    verification: Option<Value>,
}

#[derive(Default)]
struct BatchEvidence {
    executions: HashMap<String, Evidence>,
    control: Value,
}

fn evidence_for_page<'a>(
    db: &ReadConnection<'_>,
    ids: impl Iterator<Item = &'a String>,
) -> Result<HashMap<String, BatchEvidence>, Error> {
    let ids = ids.map(|id| id as &dyn rusqlite::ToSql).collect::<Vec<_>>();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let bindings = vec!["?"; ids.len()].join(",");
    let rows = db.query(
        &format!("SELECT kind,data FROM operational_audit
         WHERE kind IN ('linux_dnf_worker_started','linux_dnf_apply_result','linux_dnf_verify','linux_dnf_batch_control')
         AND json_extract(data, '$.batch') IN ({bindings})
         ORDER BY created_at,json_extract(data, '$.order'),id"),
        &ids,
        |row| Ok((row.get::<_, String>(0)?, serde_json::from_str::<Value>(&row.get::<_, String>(1)?)?)),
    )?;
    let mut batches = HashMap::<String, BatchEvidence>::new();
    for (kind, event) in rows {
        let Some(batch) = event["batch"].as_str() else {
            continue;
        };
        let batch = batches.entry(batch.to_owned()).or_default();
        if kind == CONTROL {
            batch.control = event;
            continue;
        }
        let Some(id) = event["execution"].as_str() else {
            continue;
        };
        let evidence = batch.executions.entry(id.to_owned()).or_default();
        match kind.as_str() {
            STARTED => evidence.started = true,
            RESULT => evidence.result = Some(event),
            VERIFY => evidence.verification = Some(event),
            _ => {}
        }
    }
    Ok(batches)
}

#[derive(Default, serde::Serialize)]
struct Counts {
    queued: usize,
    running: usize,
    needs_verification: usize,
    verified: usize,
    ended: usize,
}

impl Counts {
    fn add(&mut self, outcome: &str) {
        *match outcome {
            "queued" => &mut self.queued,
            "running" => &mut self.running,
            "installed" | "unknown" => &mut self.needs_verification,
            "verified" => &mut self.verified,
            _ => &mut self.ended,
        } += 1;
    }
}

#[test]
fn paginates_equal_timestamps_and_summarizes_the_latest_evidence() {
    let sqlite = rusqlite::Connection::open_in_memory().unwrap();
    sqlite
        .execute_batch(include_str!("../../../../../schema.sql"))
        .unwrap();
    let insert = |id: &str, kind: &str, data: Value| {
        sqlite.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,'operator',1,?3)",
            rusqlite::params![id,kind,data.to_string()],
        ).unwrap();
    };
    for batch in 0..=PAGE_SIZE {
        insert(
            &format!("{batch:032x}"),
            BATCH,
            json!({"jobs":[{"execution":"first"},{"execution":"second"}]}),
        );
    }
    let newest = format!("{PAGE_SIZE:032x}");
    insert(
        "started",
        STARTED,
        json!({"batch":newest,"execution":"first"}),
    );
    insert(
        "applied",
        RESULT,
        json!({"batch":newest,"execution":"first","outcome":"installed"}),
    );
    insert(
        "verified",
        VERIFY,
        json!({"batch":newest,"execution":"first","outcome":"verified"}),
    );
    insert("paused", CONTROL, json!({"batch":newest,"paused":true}));
    let db = ReadConnection::Sqlite(&sqlite);
    let recent = view(&db, None).unwrap();
    assert_eq!(recent["rows"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(recent["rows"][0]["id"], newest);
    assert_eq!(recent["rows"][0]["counts"]["verified"], 1);
    assert_eq!(recent["rows"][0]["counts"]["queued"], 1);
    assert_eq!(recent["rows"][0]["paused"], true);

    let older = view(&db, recent["next"].as_str()).unwrap();
    assert_eq!(older["rows"].as_array().unwrap().len(), 1);
    assert_eq!(older["rows"][0]["id"], format!("{:032x}", 0));
    assert!(older["next"].is_null());
}
