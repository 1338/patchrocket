use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{approval::Error, queue, registry_scan, scanner};

pub(crate) mod postgres;

#[derive(Deserialize)]
pub struct Form {
    #[serde(default)]
    pub asset: String,
    #[serde(default)]
    pub minutes: i64,
    pub action: String,
    pub _token: String,
}

const NO_PENDING_JOB: &str = "NOT EXISTS(SELECT 1 FROM rust_jobs j
    WHERE j.kind='scan-asset' AND json_extract(j.payload,'$.id')=scan_schedules.id AND j.finished_at IS NULL)";
const NATIVE: &str = "json_extract(data,'$.native')=1";

pub fn data(db: &Connection, id: &str, page: i64) -> rusqlite::Result<Value> {
    let mut statement=db.prepare("SELECT a.id,a.kind,a.name,s.interval_seconds,s.next_at,s.lease_until,s.data,
        EXISTS(SELECT 1 FROM rust_jobs j WHERE j.kind='scan-asset' AND json_extract(j.payload,'$.id')=s.id AND j.finished_at IS NULL)
        FROM scan_schedules s JOIN assets a ON a.id=s.id ORDER BY s.next_at,a.id LIMIT 26 OFFSET ?1")?;
    let rows=statement.query_map([(page.clamp(1,100_000)-1)*25],|row| {
        let meta=serde_json::from_str::<Value>(&row.get::<_,String>(6)?).unwrap_or_default();
        Ok(json!({"id":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,"name":row.get::<_,String>(2)?,
            "minutes":row.get::<_,i64>(3)?/60,"next":row.get::<_,i64>(4)?,"lease":row.get::<_,i64>(5)?,
            "active":row.get::<_,bool>(7)?,"native":meta["native"],"outcome":meta["outcome"],"failure":meta["failure_reason"]}))
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    let selected=db.query_row(&format!("SELECT a.id,a.kind,a.name,coalesce(scan_schedules.interval_seconds/60,60),
        coalesce(scan_schedules.lease_until<=unixepoch() AND coalesce(json_extract(scan_schedules.data,'$.native')=1,0)=0 AND {NO_PENDING_JOB},0)
        FROM assets a LEFT JOIN scan_schedules ON scan_schedules.id=a.id
        WHERE a.id=?1 AND a.kind IN ('repository','image')"),[id],|row|
        Ok(json!({"id":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,"name":row.get::<_,String>(2)?,"identity":null,
            "minutes":row.get::<_,i64>(3)?,"adoptable":row.get::<_,bool>(4)?}))).optional()?;
    let at = now()?;
    let mut result = schedule_data(rows, selected, page, at);
    result["scheduler"] = scheduler_summary(db, at)?;
    Ok(result)
}

pub(crate) fn scheduler_summary(db: &Connection, at: i64) -> rusqlite::Result<Value> {
    let (due, oldest) = db.query_row(
        &format!(
            "SELECT count(*), min(next_at) FROM scan_schedules WHERE {}",
            due_filter()
        ),
        [at],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
    )?;
    Ok(
        json!({"due_count":due,"oldest_due":oldest,"latest":queue::scheduler::latest_sqlite(db,"scan-scheduler")?}),
    )
}

fn schedule_data(mut rows: Vec<Value>, selected: Option<Value>, page: i64, now: i64) -> Value {
    let next = rows.len() > 25;
    rows.truncate(25);
    json!({"rows":rows,"selected":selected,"next":next,"page":page.clamp(1,100_000),"now":now})
}

fn save(db: &Connection, form: &Form) -> rusqlite::Result<bool> {
    let changed=match form.action.as_str(){
        "save" if (5..=43200).contains(&form.minutes)=>db.execute(&format!("INSERT INTO scan_schedules
            (id,next_at,lease_until,interval_seconds,data)
            SELECT id,unixepoch(),0,?2,'{{\"native\":true}}' FROM assets WHERE id=?1 AND kind IN ('image','repository')
            ON CONFLICT(id) DO UPDATE SET interval_seconds=excluded.interval_seconds,data=json_patch(scan_schedules.data,excluded.data)
            WHERE lease_until<=unixepoch() AND {NO_PENDING_JOB}"),params![form.asset,form.minutes*60])?,
        "remove"=>db.execute(&format!("DELETE FROM scan_schedules WHERE id=?1 AND {NATIVE} AND lease_until<=unixepoch() AND {NO_PENDING_JOB}"),[&form.asset])?,
        _=>0,
    };
    Ok(changed == 1)
}

pub(crate) fn save_audited(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<bool, Error> {
    if form.action == "retry" {
        return retry(tx, &form.asset, crate::worker::now(), actor);
    }
    let adopted_minutes = if form.action == "adopt" {
        tx.query_row(
            &format!(
                "UPDATE scan_schedules SET data=json_set(data,'$.native',json('true'))
            WHERE id=?1 AND coalesce({NATIVE},0)=0 AND lease_until<=unixepoch() AND {NO_PENDING_JOB}
            AND EXISTS (SELECT 1 FROM assets WHERE id=?1 AND kind IN ('image','repository'))
            RETURNING interval_seconds/60"
            ),
            [&form.asset],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
    } else {
        None
    };
    let changed = if form.action == "adopt" {
        adopted_minutes.is_some()
    } else {
        save(tx, form)?
    };
    if changed {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,'asset_scan_schedule_changed',?2,?3,?4)",
            params![
                crate::auth::random_hex::<16>()?,
                actor,
                crate::worker::now(),
                schedule_event(form, adopted_minutes)
            ],
        )?;
    }
    Ok(changed)
}

fn schedule_event(form: &Form, adopted_minutes: Option<i64>) -> String {
    json!({"asset":form.asset,"action":form.action,
        "minutes":adopted_minutes.or_else(|| (form.action == "save").then_some(form.minutes))})
    .to_string()
}

pub fn enqueue_due(db: &mut Connection, at: i64, limit: i64) -> Result<usize, Error> {
    if limit == 0 {
        return Ok(0);
    }
    let filter = due_filter();
    if !db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM scan_schedules WHERE {filter})"),
        [at],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(0);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let queued = enqueue_due_in(&tx, at, limit, "Scheduler")?;
    tx.commit()?;
    Ok(queued)
}

fn due_filter() -> String {
    format!(
        "{NATIVE} AND {NO_PENDING_JOB} AND lease_until<=?1 AND next_at<=?1 AND EXISTS(SELECT 1 FROM assets a WHERE a.id=scan_schedules.id AND a.kind IN ('image','repository'))"
    )
}

pub(crate) fn enqueue_due_in(
    tx: &rusqlite::Transaction<'_>,
    at: i64,
    limit: i64,
    actor: &str,
) -> Result<usize, Error> {
    let filter = due_filter();
    let ids = {
        let mut query = tx.prepare(&format!(
            "SELECT id FROM scan_schedules WHERE {filter} ORDER BY next_at,id LIMIT ?2"
        ))?;
        query
            .query_map([at, limit], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for id in &ids {
        enqueue_scheduled(tx, id, at, actor)?;
    }
    Ok(ids.len())
}

pub(crate) fn retry(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    at: i64,
    actor: &str,
) -> Result<bool, Error> {
    let eligible = tx.execute(
        &format!("UPDATE scan_schedules SET next_at=?2 WHERE id=?1 AND {NATIVE} AND lease_until<=?2 AND {NO_PENDING_JOB}
                 AND json_extract(data,'$.outcome')='failed'
                 AND EXISTS(SELECT 1 FROM assets a WHERE a.id=scan_schedules.id AND a.kind IN ('image','repository'))"),
        params![id, at],
    )? == 1;
    if eligible {
        enqueue_scheduled(tx, id, at, actor)?;
    }
    Ok(eligible)
}

fn enqueue_scheduled(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    at: i64,
    actor: &str,
) -> Result<(), Error> {
    let (kind, raw): (String, String) =
        tx.query_row("SELECT kind,data FROM assets WHERE id=?1", [id], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    let asset: Value = serde_json::from_str(&raw)?;
    let mut payload = scan_job_payload(id, &asset, None);
    payload["queued_at"] = json!(at);
    let transport = place_asset_scan(
        &crate::database::read::Connection::Sqlite(tx),
        &kind,
        &asset,
        &mut payload,
        false,
    )?;
    let job = queue::enqueue(tx, &transport, "scan-asset", &payload, at)?;
    tx.execute(
        "UPDATE scan_schedules SET lease_until=?2,data=json_set(data,'$.job_id',?3) WHERE id=?1",
        params![id, at.saturating_add(1800), job],
    )?;
    audit_scan_sqlite(tx, id, job, actor, at, "queued", false)?;
    Ok(())
}

fn scan_audit_kind(manual: bool) -> &'static str {
    if manual {
        "on_demand_asset_scan"
    } else {
        "scheduled_asset_scan"
    }
}

fn scan_event(asset: &str, job: i64, outcome: &str) -> String {
    json!({"asset":asset,"job":job,"outcome":outcome}).to_string()
}

pub(crate) fn audit_scan_sqlite(
    tx: &rusqlite::Transaction<'_>,
    asset: &str,
    job: i64,
    actor: &str,
    at: i64,
    outcome: &str,
    manual: bool,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         VALUES (?1,?2,?3,?4,json_patch(?5,COALESCE((
            SELECT CASE WHEN kind='scan-linux-host' THEN json_object('failure_reason',failure,'worker_pool',json_extract(payload,'$.worker_pool'),'worker_installation',json_extract(payload,'$.worker_installation'))
                   ELSE json_object('cluster_connection',json_extract(payload,'$.manual.cluster_connection'),
                               'cluster_job',json_extract(payload,'$.manual.cluster_job'),
                               'image_reference',json_extract(payload,'$.manual.reference'),
                               'platform',json_extract(payload,'$.manual.platform'),
                               'docker_target',json_extract(payload,'$.docker_target'),
                               'worker_installation',json_extract(payload,'$.worker_installation'),
                               'worker_pool',json_extract(payload,'$.worker_pool'),
                               'retry_of',json_extract(payload,'$.retry_of'),
                               'failure_reason',substr(failure,1,500))
                   END
            FROM rust_jobs WHERE id=?6 AND (
                kind='scan-linux-host' AND (failure IS NOT NULL OR json_extract(payload,'$.worker_pool') IS NOT NULL)
                OR kind='scan-repository' AND (json_extract(payload,'$.worker_pool') IS NOT NULL OR json_extract(payload,'$.retry_of') IS NOT NULL)
                OR kind='scan-asset' AND (failure IS NOT NULL OR json_extract(payload,'$.manual.cluster_job') IS NOT NULL
                    OR json_extract(payload,'$.docker_target') IS NOT NULL
                    OR json_extract(payload,'$.worker_installation') IS NOT NULL
                    OR json_extract(payload,'$.worker_pool') IS NOT NULL))
         ),'{}')))",
        params![
            crate::auth::random_hex::<16>()?,
            scan_audit_kind(manual),
            actor,
            at,
            scan_event(asset, job, outcome),
            job
        ],
    )?;
    Ok(())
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
    job: &queue::ClaimedJob,
) -> Result<Result<Evidence, &'static str>, Error> {
    Ok(match kind {
        "repository" => {
            crate::worker::scan_scheduled_repository(db, id, asset, &job.payload, job.transport())?
        }
        "image" => {
            let credential = match image_scan_credential(
                &crate::database::read::Connection::Sqlite(db),
                asset,
                &job.payload,
                job.transport(),
                false,
            )? {
                Ok(credential) => credential,
                Err(reason) => return Ok(Err(reason)),
            };
            scan_image(
                asset,
                credential.as_deref(),
                |settings| registry_scan::scan(db, settings),
                || {
                    scanner::timeout(db)
                        .map_err(|_| "The scanner timeout is invalid. Check Settings.")
                },
            )
        }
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
    credential: Option<&str>,
    registry: impl FnOnce(&Value) -> Result<registry_scan::Report, &'static str>,
    timeout: impl FnOnce() -> Result<std::time::Duration, &'static str>,
) -> Result<Evidence, &'static str> {
    const FAILED: &str = "Trivy could not scan the recorded asset. Check the image or repository and scanner configuration.";
    let digest = asset["digest"].as_str().unwrap_or_default();
    if let Some(reference) = registry_reference(asset) {
        let settings =
            json!({"target":reference,"platform":asset["platform"],"credential":credential});
        registry(&settings).map(Evidence::Registry)
    } else if digest.strip_prefix("sha256:").is_some_and(|value| {
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        let timeout = timeout()?;
        let socket = crate::deployment::docker_host_in(asset["docker_context"].as_str())?;
        if let Some(expected) = asset["docker_daemon_id"].as_str()
            && crate::deployment::docker_daemon_id(["--host", &socket])? != expected
        {
            return Err("The worker’s Docker daemon differs from the recorded image observation.");
        }
        scanner::scan_docker_image(digest, &socket, timeout, None)
            .map(Evidence::LocalImage)
            .map_err(|error| scanner::execution_issue(error.as_ref(), FAILED))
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

fn local_docker_target(asset: &Value) -> Option<Value> {
    let daemon = asset["docker_daemon_id"].as_str()?;
    let context = asset["docker_context"].as_str()?;
    registry_reference(asset)
        .is_none()
        .then(|| json!({"context":context,"daemon":daemon}))
}

fn scan_job_payload(id: &str, asset: &Value, manual: Option<&Value>) -> Value {
    let mut payload = json!({"id":id});
    if let Some(request) = manual {
        payload["manual"] = request.clone();
    }
    if let Some(target) = local_docker_target(asset) {
        payload["docker_target"] = target;
    }
    payload
}

fn repository_scan_connection(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    asset: &Value,
    lock: bool,
) -> Result<Option<(String, Value)>, Error> {
    let source = asset["source_url"].as_str();
    let scope = asset["subdirectory"].as_str();
    let sql = format!(
        "SELECT id,data FROM inventory_connections WHERE kind='repository'
        AND json_extract(data, '$.last_discovery.asset_id')=?1
        AND (json_extract(data, '$.target')=?2 OR (?2 IS NULL AND json_extract(data, '$.target') LIKE '/%'))
        AND coalesce(json_extract(data, '$.subdirectory'),'')=coalesce(?3,'')
        ORDER BY id LIMIT 1{}",
        if lock { " FOR SHARE" } else { "" }
    );
    db.one(&sql, &[&id, &source, &scope], |row| {
        let raw: String = row.get(1)?;
        Ok((row.get(0)?, serde_json::from_str(&raw)?))
    })
}

const REGISTRY_PLACEMENT_CONFLICT: &str = "Matching registry image settings require different workers, pools, or credentials. Review Registry images before scanning.";
const REGISTRY_PLACEMENT_CHANGED: &str =
    "The registry image settings or scan route changed after queuing. Queue a new scan.";

struct RegistryAssignment {
    connection: String,
    worker: Option<String>,
    pool: Option<String>,
    credential: String,
}

impl RegistryAssignment {
    fn transport(&self) -> String {
        self.pool
            .as_deref()
            .map(crate::worker_pools::transport)
            .unwrap_or_else(|| queue::repository_queue(self.worker.as_deref()))
    }

    fn revision(&self) -> String {
        use sha2::{Digest, Sha256};
        let route = self.pool.as_deref().map(crate::worker_pools::transport);
        let placement = route.as_deref().or(self.worker.as_deref());
        format!(
            "{:x}",
            Sha256::digest(json!([self.connection, placement, self.credential]).to_string())
        )
    }
}

fn registry_assignment(
    db: &crate::database::read::Connection<'_>,
    asset: &Value,
    lock: bool,
) -> Result<Result<Option<RegistryAssignment>, &'static str>, Error> {
    let Some(reference) = registry_reference(asset) else {
        return Ok(Ok(None));
    };
    let platform = asset["platform"]
        .as_str()
        .filter(|platform| !platform.is_empty())
        .unwrap_or("linux/amd64");
    let sql = format!(
        "SELECT id, json_extract(data, '$.inventory_worker'), coalesce(json_extract(data, '$.credential'),'')
             , json_extract(data, '$.scheduled_worker_pool')
         FROM inventory_connections WHERE kind='registry'
             AND json_extract(data, '$.target')=?1 AND json_extract(data, '$.platform')=?2
             AND (json_extract(data, '$.inventory_worker') IS NOT NULL
                  OR json_extract(data, '$.scheduled_worker_pool') IS NOT NULL)
         ORDER BY id{}",
        if lock { " FOR SHARE" } else { "" },
    );
    let mut rows = db
        .query(&sql, &[&reference, &platform], |row| {
            Ok(RegistryAssignment {
                connection: row.get(0)?,
                worker: row.get(1)?,
                credential: row.get(2)?,
                pool: row.get(3)?,
            })
        })?
        .into_iter();
    let assignment = rows.next();
    if let Some(selected) = &assignment {
        let transport = selected.transport();
        if rows.any(|row| row.transport() != transport || row.credential != selected.credential) {
            return Ok(Err(REGISTRY_PLACEMENT_CONFLICT));
        }
        if let Some(pool) = selected.pool.as_deref()
            && crate::worker_pools::pool_name(db, pool)?.is_none()
        {
            return Ok(Err(REGISTRY_PLACEMENT_CHANGED));
        }
    }
    Ok(Ok(assignment))
}

const DOCKER_PLACEMENT_CONFLICT: &str = "Matching Docker host settings assign different workers to this daemon and context. Review Docker hosts before scanning.";
const DOCKER_PLACEMENT_CHANGED: &str =
    "The Docker host or assigned worker changed after the scan was queued. Queue a new scan.";

struct DockerAssignment {
    connection: String,
    worker: String,
}

fn docker_assignment(
    db: &crate::database::read::Connection<'_>,
    target: &Value,
    lock: bool,
) -> Result<Result<Option<DockerAssignment>, &'static str>, Error> {
    let sql = format!(
        "SELECT c.id, json_extract(c.data, '$.inventory_worker')
         FROM inventory_connections c JOIN assets a ON a.id=json_extract(c.data, '$.last_discovery.asset_id')
         WHERE c.kind='docker' AND a.kind='docker'
           AND json_extract(a.data, '$.context')=?1 AND json_extract(a.data, '$.daemon_id')=?2
           AND json_extract(c.data, '$.inventory_worker') IS NOT NULL
         ORDER BY c.id{}",
        if lock { " FOR SHARE OF c" } else { "" },
    );
    let context = target["context"].as_str().unwrap_or_default();
    let daemon = target["daemon"].as_str().unwrap_or_default();
    let mut rows = db
        .query(&sql, &[&context, &daemon], |row| {
            Ok(DockerAssignment {
                connection: row.get(0)?,
                worker: row.get(1)?,
            })
        })?
        .into_iter();
    let selected = rows.next();
    if let Some(assignment) = &selected
        && rows.any(|other| other.worker != assignment.worker)
    {
        return Ok(Err(DOCKER_PLACEMENT_CONFLICT));
    }
    Ok(Ok(selected))
}

fn docker_scan_placement(
    db: &crate::database::read::Connection<'_>,
    target: &Value,
    payload: &Value,
    transport: &str,
    lock: bool,
) -> Result<Result<(), &'static str>, Error> {
    if payload["docker_placement_conflict"] == true {
        return Ok(Err(DOCKER_PLACEMENT_CONFLICT));
    }
    Ok(match docker_assignment(db, target, lock)? {
        Ok(Some(assignment))
            if payload["connection_id"] == assignment.connection
                && payload["worker_installation"] == assignment.worker
                && transport == queue::installation_queue(&assignment.worker) =>
        {
            Ok(())
        }
        Ok(None) if payload["connection_id"].is_null() && transport == "jobs" => Ok(()),
        Err(reason) => Err(reason),
        _ => Err(DOCKER_PLACEMENT_CHANGED),
    })
}

fn image_scan_credential(
    db: &crate::database::read::Connection<'_>,
    asset: &Value,
    payload: &Value,
    transport: &str,
    lock: bool,
) -> Result<Result<Option<String>, &'static str>, Error> {
    if let Some(target) = local_docker_target(asset) {
        return Ok(docker_scan_placement(db, &target, payload, transport, lock)?.map(|()| None));
    }
    if payload["registry_placement_conflict"] == true {
        return Ok(Err(REGISTRY_PLACEMENT_CONFLICT));
    }
    let assignment = match registry_assignment(db, asset, lock)? {
        Ok(assignment) => assignment,
        Err(reason) => return Ok(Err(reason)),
    };
    Ok(match assignment {
        Some(assignment)
            if payload["connection_id"] == assignment.connection
                && payload["registry_revision"] == assignment.revision()
                && transport == assignment.transport() =>
        {
            Ok(Some(assignment.credential))
        }
        None if payload["registry_revision"].is_null() && transport == "jobs" => Ok(None),
        _ => Err(REGISTRY_PLACEMENT_CHANGED),
    })
}

fn place_asset_scan(
    db: &crate::database::read::Connection<'_>,
    kind: &str,
    asset: &Value,
    payload: &mut Value,
    lock: bool,
) -> Result<String, Error> {
    if kind != "repository" {
        if let Some(target) = local_docker_target(asset) {
            return Ok(match docker_assignment(db, &target, lock)? {
                Ok(Some(assignment)) => {
                    let route = queue::installation_queue(&assignment.worker);
                    payload["connection_id"] = json!(assignment.connection);
                    payload["worker_installation"] = json!(assignment.worker);
                    route
                }
                Ok(None) => "jobs".to_owned(),
                Err(_) => {
                    payload["docker_placement_conflict"] = json!(true);
                    "jobs".to_owned()
                }
            });
        }
        return Ok(match registry_assignment(db, asset, lock)? {
            Ok(Some(assignment)) => {
                let route = assignment.transport();
                payload["registry_revision"] = json!(assignment.revision());
                payload["connection_id"] = json!(assignment.connection);
                if let Some(pool) = assignment.pool {
                    payload["worker_pool"] = json!(pool);
                } else {
                    payload["worker_installation"] = json!(assignment.worker);
                }
                route
            }
            Ok(None) => "jobs".to_owned(),
            Err(_) => {
                payload["registry_placement_conflict"] = json!(true);
                "jobs".to_owned()
            }
        });
    }
    let id = payload["id"].as_str().unwrap_or_default().to_owned();
    place_repository_work(db, &id, asset, payload, lock)
}

fn place_repository_work(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    asset: &Value,
    payload: &mut Value,
    lock: bool,
) -> Result<String, Error> {
    if let Some((connection, settings)) = repository_scan_connection(db, id, asset, lock)? {
        payload["connection_id"] = json!(connection);
        payload["worker_installation"] = settings["inventory_worker"].clone();
        return Ok(queue::repository_queue(
            settings["inventory_worker"].as_str(),
        ));
    }
    Ok("jobs".to_owned())
}

pub(crate) fn place_repository_job(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    payload: &mut Value,
    lock: bool,
) -> Result<String, Error> {
    let Some(asset) = repository_asset(db, id)? else {
        return Ok("jobs".to_owned());
    };
    place_repository_work(db, id, &asset, payload, lock)
}

fn repository_asset(
    db: &crate::database::read::Connection<'_>,
    id: &str,
) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT data FROM assets WHERE id=?1 AND kind='repository'",
        &[&id],
        |row| {
            let raw: String = row.get(0)?;
            Ok(serde_json::from_str(&raw)?)
        },
    )
}

pub(crate) fn repository_job_matches(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    payload: &Value,
    transport: &str,
) -> Result<bool, Error> {
    let Some(asset) = repository_asset(db, id)? else {
        return Ok(transport == "jobs" && payload["connection_id"].is_null());
    };
    Ok(repository_scan_settings(db, id, &asset, payload, transport)?.is_ok())
}

pub(crate) fn repository_scan_settings(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    asset: &Value,
    payload: &Value,
    transport: &str,
) -> Result<Result<Value, &'static str>, Error> {
    let connection = repository_scan_connection(db, id, asset, false)?;
    let worker = connection
        .as_ref()
        .and_then(|(_, data)| data["inventory_worker"].as_str());
    if queue::repository_queue(worker) != transport
        || payload["connection_id"].as_str().is_some_and(|expected| {
            connection
                .as_ref()
                .is_none_or(|(actual, _)| actual != expected)
        })
    {
        return Ok(Err(
            "The repository connection or inventory worker changed after the scan was queued. Queue a new scan.",
        ));
    }
    Ok(Ok(connection.map(|(_, settings)| settings).unwrap_or_else(|| {
        json!({"target":asset["path"],"subdirectory":asset["subdirectory"],"last_discovery":{"status":"complete","asset_id":id}})
    })))
}

fn job_scan_inputs(asset: &Value, payload: &Value) -> Result<Value, &'static str> {
    let asset = scan_inputs(asset, &payload["manual"])
        .map_err(|_| "The observed image changed before the scan could run.")?;
    if let Some(target) = payload.get("docker_target")
        && local_docker_target(&asset).as_ref() != Some(target)
    {
        return Err(
            "The recorded Docker image target changed after the scan was queued. Queue a new scan.",
        );
    }
    Ok(asset)
}

pub(crate) fn queue_once(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    request: &Value,
    actor: &str,
) -> Result<Option<i64>, Error> {
    let (kind, raw): (String, String) = tx
        .query_row(
            "SELECT kind,data FROM assets WHERE id=?1 AND kind IN ('image','repository')",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or("Choose a recorded image or repository.")?;
    let inputs = scan_inputs(&serde_json::from_str(&raw)?, request)?;
    let running: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM rust_jobs WHERE kind='scan-asset' AND finished_at IS NULL AND json_extract(payload,'$.id')=?1)
           OR EXISTS(SELECT 1 FROM scan_schedules WHERE id=?1 AND lease_until>unixepoch())",
        [id], |row| row.get(0),
    )?;
    if running {
        return Ok(None);
    }
    let at = now()?;
    let mut payload = scan_job_payload(id, &inputs, Some(request));
    payload["queued_at"] = json!(at);
    let transport = place_asset_scan(
        &crate::database::read::Connection::Sqlite(tx),
        &kind,
        &inputs,
        &mut payload,
        false,
    )?;
    let job = queue::enqueue(tx, &transport, "scan-asset", &payload, at)?;
    audit_scan_sqlite(tx, id, job, actor, at, "queued", true)?;
    Ok(Some(job))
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
    let inputs = job_scan_inputs(&asset, &job.payload);
    let mut outcome = match inputs {
        Ok(ref inputs) => scan(db, id, &kind, inputs, job)?,
        Err(reason) => Err(reason),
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
    if kind == "image"
        && outcome.is_ok()
        && let Ok(inputs) = &inputs
        && let Err(reason) = image_scan_credential(
            &crate::database::read::Connection::Sqlite(&tx),
            inputs,
            &job.payload,
            job.transport(),
            false,
        )?
    {
        outcome = Err(reason);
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
    audit_scan_sqlite(&tx, id, job.id, "worker", at, status, manual)?;
    if !manual {
        tx.execute(
            "UPDATE scan_schedules SET next_at=?2+interval_seconds,lease_until=0,data=?3 WHERE id=?1",
            params![id, at, meta.to_string()],
        )?;
    } else if same_asset && inputs.is_ok() && status == "failed" {
        tx.execute(
            "UPDATE assets SET data=json_set(data,'$.scan_attempted_at',?2,'$.scan_outcome','failed','$.scan_failure_reason',?3) WHERE id=?1",
            params![id, attempted, meta["failure_reason"].as_str()],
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
    fn registry_asset_scan_holds_conflicts_and_rejects_stale_credentials() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let db_read = crate::database::read::Connection::Sqlite(&db);
        let reference = format!("registry.example/team/app@sha256:{}", "b".repeat(64));
        let asset = json!({"digest":reference});
        let worker = "a".repeat(32);
        let insert = |id, installation, credential| {
            db.execute("INSERT INTO inventory_connections VALUES (?1,'registry','Fixture',?2)",
                params![id,json!({"target":reference,"platform":"linux/amd64","inventory_worker":installation,
                    "credential":credential}).to_string()]).unwrap();
        };
        insert("primary", &worker, "vault:private");
        let mut payload = scan_job_payload("image", &asset, None);
        let assigned = place_asset_scan(&db_read, "image", &asset, &mut payload, false).unwrap();
        assert_eq!(assigned, queue::installation_queue(&worker));
        assert_eq!(payload["connection_id"], "primary");
        assert!(!payload.to_string().contains("vault:private"));
        assert_eq!(
            image_scan_credential(&db_read, &asset, &payload, &assigned, false).unwrap(),
            Ok(Some("vault:private".into()))
        );
        assert_eq!(
            image_scan_credential(&db_read, &asset, &payload, "jobs", false).unwrap(),
            Err(REGISTRY_PLACEMENT_CHANGED)
        );

        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.credential','vault:other')",
            [],
        )
        .unwrap();
        assert_eq!(
            image_scan_credential(&db_read, &asset, &payload, &assigned, false).unwrap(),
            Err(REGISTRY_PLACEMENT_CHANGED)
        );
        let pool = "d".repeat(32);
        db.execute(
            "INSERT INTO operator_settings VALUES ('worker-pools',?1)",
            [json!({"pools":{(&pool):{"name":"Registry","members":[]}}}).to_string()],
        )
        .unwrap();
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.scheduled_worker_pool',?1) WHERE id='primary'",
            [&pool],
        ).unwrap();
        let mut pooled = scan_job_payload("image", &asset, None);
        let route = place_asset_scan(&db_read, "image", &asset, &mut pooled, false).unwrap();
        assert_eq!(route, crate::worker_pools::transport(&pool));
        assert_eq!(pooled["worker_pool"], pool);
        assert!(pooled["worker_installation"].is_null());
        assert_eq!(
            image_scan_credential(&db_read, &asset, &pooled, &route, false).unwrap(),
            Ok(Some("vault:other".into()))
        );
        assert_eq!(
            image_scan_credential(&db_read, &asset, &pooled, &assigned, false).unwrap(),
            Err(REGISTRY_PLACEMENT_CHANGED)
        );
        let other_platform = json!({"digest":reference,"platform":"linux/arm64"});
        assert_eq!(
            place_asset_scan(&db_read, "image", &other_platform, &mut json!({}), false).unwrap(),
            "jobs"
        );
        insert("other", &"c".repeat(32), "vault:other");
        let mut conflict = scan_job_payload("image", &asset, None);
        assert_eq!(
            place_asset_scan(&db_read, "image", &asset, &mut conflict, false).unwrap(),
            "jobs"
        );
        assert_eq!(
            image_scan_credential(&db_read, &asset, &conflict, "jobs", false).unwrap(),
            Err(REGISTRY_PLACEMENT_CONFLICT)
        );
    }

    #[test]
    fn due_local_scan_uses_the_observed_daemon_assignment_and_holds_conflicts() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let image = "a".repeat(64);
        let worker = "b".repeat(32);
        let other = "c".repeat(32);
        let asset = json!({"docker_context":"default","docker_daemon_id":"first"});
        db.execute(
            "INSERT INTO assets VALUES (?1,'image','fixture','now',?2)",
            params![image, asset.to_string()],
        )
        .unwrap();
        for (host, daemon, id, installation) in [
            ("host-first", "first", "primary", &worker),
            ("host-second", "second", "unrelated", &other),
        ] {
            db.execute(
                "INSERT INTO assets VALUES (?1,'docker','default','now',?2)",
                params![
                    host,
                    json!({"context":"default","daemon_id":daemon}).to_string()
                ],
            )
            .unwrap();
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,'docker','fixture',?2)",
                params![
                    id,
                    json!({"last_discovery":{"asset_id":host},"inventory_worker":installation})
                        .to_string()
                ],
            )
            .unwrap();
        }
        let at = 100;
        db.execute(
            "INSERT INTO scan_schedules VALUES (?1,100,0,60,'{\"native\":true}')",
            [&image],
        )
        .unwrap();
        assert_eq!(enqueue_due(&mut db, at, 1).unwrap(), 1);
        assert!(queue::claim(&mut db, "jobs", at, 60).unwrap().is_none());
        let route = queue::installation_queue(&worker);
        let job = queue::claim(&mut db, &route, at, 60).unwrap().unwrap();
        assert_eq!(job.payload["connection_id"], "primary");
        let read = crate::database::read::Connection::Sqlite(&db);
        assert_eq!(
            image_scan_credential(&read, &asset, &job.payload, &route, false).unwrap(),
            Ok(None)
        );
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.last_discovery.asset_id','host-first') WHERE id='unrelated'",
            [],
        ).unwrap();
        let mut conflict = scan_job_payload(&image, &asset, Some(&json!({})));
        assert_eq!(
            place_asset_scan(&read, "image", &asset, &mut conflict, false).unwrap(),
            "jobs"
        );
        assert_eq!(
            image_scan_credential(&read, &asset, &conflict, "jobs", false).unwrap(),
            Err(DOCKER_PLACEMENT_CONFLICT)
        );
        assert_eq!(
            image_scan_credential(&read, &asset, &job.payload, &route, false).unwrap(),
            Err(DOCKER_PLACEMENT_CONFLICT)
        );
        db.execute("DELETE FROM inventory_connections WHERE id='primary'", [])
            .unwrap();
        assert_eq!(
            image_scan_credential(&read, &asset, &job.payload, &route, false).unwrap(),
            Err(DOCKER_PLACEMENT_CHANGED)
        );
    }

    #[test]
    fn queued_local_scans_keep_their_docker_target() {
        let original = json!({"docker_context":"default","docker_daemon_id":"first"});
        let changed = json!({"docker_context":"default","docker_daemon_id":"second"});
        let request = json!({});
        for manual in [None, Some(&request)] {
            let job = scan_job_payload("image", &original, manual);
            assert_eq!(
                job["docker_target"],
                json!({"context":"default","daemon":"first"})
            );
            assert!(job_scan_inputs(&original, &job).is_ok());
            assert!(job_scan_inputs(&changed, &job).is_err());
        }
        assert!(job_scan_inputs(&changed, &json!({"id":"image"})).is_ok());
    }

    #[test]
    fn scheduled_repository_asset_scan_keeps_its_connection_and_worker() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let asset = json!({"source_url":null,"path":"/checkout"});
        let installation = "a".repeat(32);
        db.execute(
            "INSERT INTO assets VALUES ('asset','repository','Fixture','time',?1)",
            [asset.to_string()],
        )
        .unwrap();
        db.execute("INSERT INTO inventory_connections VALUES ('repository','repository','Fixture',?1)",
            [json!({"target":"/checkout","inventory_worker":installation,"last_discovery":{"asset_id":"asset"}}).to_string()]).unwrap();
        db.execute(
            "INSERT INTO scan_schedules VALUES ('asset',1,0,300,'{\"native\":true}')",
            [],
        )
        .unwrap();
        assert_eq!(enqueue_due(&mut db, 100, 1).unwrap(), 1);
        assert!(queue::claim(&mut db, "jobs", 100, 3600).unwrap().is_none());
        let transport = queue::installation_queue(&installation);
        let job = queue::claim(&mut db, &transport, 100, 3600)
            .unwrap()
            .unwrap();
        assert_eq!(job.payload["connection_id"], "repository");
        assert_eq!(job.payload["worker_installation"], installation);
        db.execute(
            "DELETE FROM inventory_connections WHERE id='repository'",
            [],
        )
        .unwrap();
        assert!(
            repository_scan_settings(
                &crate::database::read::Connection::Sqlite(&db),
                "asset",
                &asset,
                &job.payload,
                &transport
            )
            .unwrap()
            .is_err()
        );
    }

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
        let tx = db.transaction().unwrap();
        assert!(retry(&tx, &form.asset, now().unwrap(), "operator").unwrap());
        assert!(!retry(&tx, &form.asset, now().unwrap(), "operator").unwrap());
        tx.commit().unwrap();
        assert_eq!(enqueue_due(&mut db, now().unwrap(), 20).unwrap(), 0);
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
