use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{approval::Error, queue, registry_scan, scanner};

pub(crate) mod postgres;

#[derive(Deserialize)]
pub struct Form {
    pub asset: String,
    #[serde(default)]
    pub minutes: i64,
    pub action: String,
    pub _token: String,
}

const IDLE: &str = "lease_until<=unixepoch() AND NOT EXISTS(SELECT 1 FROM rust_jobs j
    WHERE j.kind='scan-asset' AND json_extract(j.payload,'$.id')=scan_schedules.id AND j.finished_at IS NULL)";
const NATIVE: &str = "json_extract(data,'$.native')=1";

pub fn data(db: &Connection, id: &str, page: i64) -> rusqlite::Result<Value> {
    let mut statement=db.prepare("SELECT a.id,a.kind,a.name,s.interval_seconds,s.next_at,s.lease_until,s.data
        FROM scan_schedules s JOIN assets a ON a.id=s.id ORDER BY s.next_at,a.id LIMIT 26 OFFSET ?1")?;
    let rows=statement.query_map([(page.clamp(1,100_000)-1)*25],|row| {
        let meta=serde_json::from_str::<Value>(&row.get::<_,String>(6)?).unwrap_or_default();
        Ok(json!({"id":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,"name":row.get::<_,String>(2)?,
            "minutes":row.get::<_,i64>(3)?/60,"next":row.get::<_,i64>(4)?,"lease":row.get::<_,i64>(5)?,
            "native":meta["native"],"outcome":meta["outcome"],"failure":meta["failure_reason"]}))
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    let selected=db.query_row("SELECT a.id,a.kind,a.name,coalesce(s.interval_seconds/60,60) FROM assets a
        LEFT JOIN scan_schedules s ON s.id=a.id WHERE a.id=?1 AND a.kind IN ('repository','image')",[id],|row|
        Ok(json!({"id":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,"name":row.get::<_,String>(2)?,"identity":null,"minutes":row.get::<_,i64>(3)?}))).optional()?;
    Ok(schedule_data(rows, selected, page, now()?))
}

fn schedule_data(mut rows: Vec<Value>, selected: Option<Value>, page: i64, now: i64) -> Value {
    let next = rows.len() > 25;
    rows.truncate(25);
    json!({"rows":rows,"selected":selected,"next":next,"page":page.clamp(1,100_000),"now":now})
}

pub fn save(db: &Connection, form: &Form) -> rusqlite::Result<bool> {
    let changed=match form.action.as_str(){
        "save" if (5..=43200).contains(&form.minutes)=>db.execute(&format!("INSERT INTO scan_schedules
            (id,next_at,lease_until,interval_seconds,data)
            SELECT id,unixepoch(),0,?2,'{{\"native\":true}}' FROM assets WHERE id=?1 AND kind IN ('image','repository')
            ON CONFLICT(id) DO UPDATE SET interval_seconds=excluded.interval_seconds,data=json_patch(scan_schedules.data,excluded.data)
            WHERE {IDLE}"),params![form.asset,form.minutes*60])?,
        "remove"=>db.execute(&format!("DELETE FROM scan_schedules WHERE id=?1 AND {NATIVE} AND {IDLE}"),[&form.asset])?,
        "retry"=>db.execute(&format!("UPDATE scan_schedules SET next_at=unixepoch() WHERE id=?1 AND {NATIVE} AND {IDLE}
            AND json_extract(data,'$.outcome')='failed'"),[&form.asset])?,
        _=>0,
    };
    Ok(changed == 1)
}

pub fn enqueue_due(db: &mut Connection, at: i64, limit: i64) -> Result<usize, Error> {
    if limit == 0 {
        return Ok(0);
    }
    let filter = format!(
        "{NATIVE} AND {IDLE} AND next_at<=?1 AND EXISTS(SELECT 1 FROM assets a WHERE a.id=scan_schedules.id AND a.kind IN ('image','repository'))"
    );
    if !db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM scan_schedules WHERE {filter})"),
        [at],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(0);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let ids = {
        let mut query = tx.prepare(&format!(
            "SELECT id FROM scan_schedules WHERE {filter} ORDER BY next_at,id LIMIT ?2"
        ))?;
        query
            .query_map([at, limit], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for id in &ids {
        let job = queue::enqueue(&tx, "jobs", "scan-asset", &json!({"id":id}), at)?;
        tx.execute("UPDATE scan_schedules SET lease_until=?2,data=json_set(data,'$.job_id',?3) WHERE id=?1",
            params![id,at.saturating_add(1800),job])?;
    }
    tx.commit()?;
    Ok(ids.len())
}

pub(crate) enum Evidence {
    Infrastructure(crate::infrastructure_scan::Report),
    Repository(String, scanner::ScanReport),
    LocalImage(scanner::ScanReport),
    Registry(registry_scan::Report),
}

fn scan(
    db: &Connection,
    id: &str,
    kind: &str,
    asset: &Value,
) -> Result<Result<Evidence, &'static str>, Error> {
    Ok(match kind {
        "repository" => crate::worker::scan_scheduled_repository(db, id, asset)?,
        "image" => scan_image(
            asset,
            |settings| registry_scan::scan(db, settings),
            || scanner::timeout(db).map_err(|_| "The scanner timeout is invalid. Check Settings."),
        ),
        _ => Err("This asset type has no native scan profile."),
    })
}

pub(crate) fn registry_reference(asset: &Value) -> Option<String> {
    let original = asset["digest"].as_str()?;
    let (_, digest) = original.rsplit_once("@sha256:")?;
    let stored = asset["registry_reference"].as_str();
    let mut reference = stored
        .filter(|reference| {
            reference
                .rsplit_once("@sha256:")
                .is_some_and(|(_, hash)| hash == digest)
        })
        .unwrap_or(original)
        .to_owned();
    let first = reference.split('/').next().unwrap_or_default();
    if (!first.contains('.') && !first.contains(':')) || !reference.contains('/') {
        let prefix = if reference.contains('/') {
            "docker.io/"
        } else {
            "docker.io/library/"
        };
        reference = format!("{prefix}{reference}");
    }
    Some(reference)
}

fn scan_image(
    asset: &Value,
    registry: impl FnOnce(&Value) -> Result<registry_scan::Report, &'static str>,
    timeout: impl FnOnce() -> Result<std::time::Duration, &'static str>,
) -> Result<Evidence, &'static str> {
    const FAILED: &str = "Trivy could not scan the recorded asset. Check the image or repository and scanner configuration.";
    let digest = asset["digest"].as_str().unwrap_or_default();
    if let Some(reference) = registry_reference(asset) {
        let settings = json!({"target":reference,"platform":asset["platform"]});
        registry(&settings).map(Evidence::Registry)
    } else if digest.strip_prefix("sha256:").is_some_and(|value| {
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        let timeout = timeout()?;
        let socket = crate::deployment::docker_host_in(asset["docker_context"].as_str());
        socket.and_then(|socket| {
            scanner::scan_docker_image(digest, &socket, timeout, None)
                .map(Evidence::LocalImage)
                .map_err(|_| FAILED)
        })
    } else {
        Err("The image has no supported immutable digest.")
    }
}

pub(crate) fn scan_inputs(data: &Value, request: &Value) -> Result<Value, Error> {
    let mut asset = data.clone();
    if let Some(context) = request["docker_context"].as_str() {
        asset["docker_context"] = json!(context);
    }
    if let Some(platform) = request["platform"].as_str() {
        let reference = registry_reference(data)
            .ok_or("Choose an observed image pinned to a registry digest.")?;
        registry_scan::validate(&reference, platform)?;
        asset["platform"] = json!(platform);
    }
    if !request["reference"].is_null()
        && registry_reference(data).as_deref() != request["reference"].as_str()
    {
        return Err("The observed registry image changed. Select the current observation.".into());
    }
    Ok(asset)
}

pub(crate) fn queue_once(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    request: &Value,
) -> Result<Option<i64>, Error> {
    let raw: String = tx
        .query_row(
            "SELECT data FROM assets WHERE id=?1 AND kind IN ('image','repository')",
            [id],
            |row| row.get(0),
        )
        .optional()?
        .ok_or("Choose a recorded image or repository.")?;
    scan_inputs(&serde_json::from_str(&raw)?, request)?;
    let running: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM rust_jobs WHERE kind='scan-asset' AND finished_at IS NULL AND json_extract(payload,'$.id')=?1)
           OR EXISTS(SELECT 1 FROM scan_schedules WHERE id=?1 AND lease_until>unixepoch())",
        [id], |row| row.get(0),
    )?;
    if running {
        return Ok(None);
    }
    Ok(Some(queue::enqueue(
        tx,
        "jobs",
        "scan-asset",
        &json!({"id":id,"manual":request}),
        now()?,
    )?))
}

pub fn process(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let id = job.payload["id"].as_str().unwrap_or_default();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let manual = job.payload["manual"].is_object();
    let current = if manual {
        tx.query_row(
            "SELECT kind,data FROM assets WHERE id=?1 AND kind IN ('image','repository')",
            [id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
    } else {
        tx.query_row("SELECT a.kind,a.data FROM scan_schedules s JOIN assets a ON a.id=s.id
          WHERE s.id=?1 AND json_extract(s.data,'$.job_id')=?2 AND json_extract(s.data,'$.native')=1",
        params![id,job.id],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).optional()?
    };
    let Some((kind, raw)) = current else {
        let completed = job.complete(&tx, now()?)?;
        tx.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    };
    if !job.renew(&tx, now()?, 3600)? {
        return Ok("lease_lost");
    }
    if !manual {
        tx.execute(
            "UPDATE scan_schedules SET lease_until=unixepoch()+3600 WHERE id=?1",
            [id],
        )?;
    }
    tx.commit()?;
    let asset: Value = serde_json::from_str(&raw)?;
    let inputs = scan_inputs(&asset, &job.payload["manual"]);
    let mut outcome = match inputs {
        Ok(ref inputs) => scan(db, id, &kind, inputs)?,
        Err(_) => Err("The observed image changed before the scan could run."),
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current: bool = manual || tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM scan_schedules WHERE id=?1 AND json_extract(data,'$.native')=1
        AND json_extract(data,'$.job_id')=?2)",
        params![id, job.id],
        |row| row.get(0),
    )?;
    if !current {
        let completed = job.complete(&tx, now()?)?;
        tx.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    }
    let same_asset = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind=?2 AND data=?3)",
        params![id, kind, raw],
        |row| row.get::<_, bool>(0),
    )?;
    if !same_asset {
        outcome = Err("Asset evidence changed while scanning. Retry to use the current evidence.");
    }
    let at = now()?;
    let attempted: String = tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00',?1,'unixepoch')",
        [at],
        |row| row.get(0),
    )?;
    let (meta, status) = match outcome {
        Ok(report) => {
            if !job.complete(&tx, at)? {
                return Ok("lease_lost");
            }
            let count = match report {
                Evidence::Infrastructure(report) => {
                    crate::infrastructure_scan::record_sqlite(&tx, id, &raw, report, &attempted)?
                }
                Evidence::Repository(revision, report) => {
                    scanner::record(&tx, id, &revision, &report, &attempted)?;
                    report.finding_count()
                }
                Evidence::LocalImage(report) => {
                    scanner::record_image(&tx, id, &report, &attempted)?;
                    report.finding_count()
                }
                Evidence::Registry(report) => {
                    registry_scan::record_observed(&tx, id, &report, &attempted)?;
                    report.finding_count()
                }
            };
            (
                json!({"native":true,"attempted_at":attempted,"outcome":"passed","findings":count}),
                "complete",
            )
        }
        Err(reason) => {
            if !job.fail(&tx, at, reason)? {
                return Ok("lease_lost");
            }
            (
                json!({"native":true,"attempted_at":attempted,"outcome":"failed","failure_reason":reason}),
                "failed",
            )
        }
    };
    if !manual {
        tx.execute(
            "UPDATE scan_schedules SET next_at=?2+interval_seconds,lease_until=0,data=?3 WHERE id=?1",
            params![id, at, meta.to_string()],
        )?;
    } else if same_asset && inputs.is_ok() && status == "failed" {
        tx.execute(
            "UPDATE assets SET data=json_set(data,'$.scan_attempted_at',?2,'$.scan_outcome','failed') WHERE id=?1",
            params![id, attempted],
        )?;
    }
    tx.commit()?;
    Ok(status)
}

fn now() -> rusqlite::Result<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_work_stays_fenced_and_retries_only_after_a_recorded_failure() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        db.execute_batch("INSERT INTO assets VALUES ('native','image','Fixture','time','{}'),('legacy','image','Legacy','time','{}');
            INSERT INTO scan_schedules VALUES ('legacy',1,0,300,'{}');").unwrap();
        let mut form = Form {
            asset: "native".into(),
            minutes: 5,
            action: "save".into(),
            _token: String::new(),
        };
        assert!(save(&db, &form).unwrap());
        let started = now().unwrap();
        assert_eq!(enqueue_due(&mut db, started, 20).unwrap(), 1);
        assert_eq!(enqueue_due(&mut db, started, 20).unwrap(), 0);
        form.action = "remove".into();
        assert!(!save(&db, &form).unwrap());
        let job = queue::claim(&mut db, "jobs", started, 3600)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, "scan-asset");
        assert_eq!(process(&mut db, &job).unwrap(), "failed");
        let (lease,outcome):(i64,String)=db.query_row("SELECT lease_until,json_extract(data,'$.outcome') FROM scan_schedules WHERE id='native'",
            [],|row|Ok((row.get(0)?,row.get(1)?))).unwrap();
        assert_eq!(lease, 0);
        assert_eq!(outcome, "failed");
        assert_eq!(enqueue_due(&mut db, now().unwrap(), 20).unwrap(), 0);
        form.action = "retry".into();
        assert!(save(&db, &form).unwrap());
        assert_eq!(enqueue_due(&mut db, now().unwrap(), 20).unwrap(), 1);
        assert_eq!(
            db.query_row(
                "SELECT next_at FROM scan_schedules WHERE id='legacy'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }
}
