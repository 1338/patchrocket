use super::{Inventory, Upload};
use crate::{database::read::Connection as Read, queue, worker};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) const KIND: &str = "import-ansible-repository";
const CHANGED: &str =
    "The inventory repository or its worker assignment changed. Preview the inventory again.";
const TTL: i64 = 3600;

#[derive(serde::Serialize, serde::Deserialize)]
struct Request {
    repository: String,
    #[serde(default)]
    repository_pool: String,
    path: String,
    ssh_user: String,
    credential: String,
    group: String,
    preview: bool,
    add_groups: bool,
    expected_preview: String,
    actor: String,
    binding: String,
    expires: i64,
}

enum Route {
    Installation(String),
    Pool(String),
}

impl Route {
    fn transport(&self) -> String {
        match self {
            Self::Installation(id) => queue::installation_queue(id),
            Self::Pool(id) => crate::worker_pools::transport(id),
        }
    }

    fn installation(&self) -> Option<&str> {
        match self {
            Self::Installation(id) => Some(id),
            Self::Pool(_) => None,
        }
    }

    fn pool(&self) -> Option<&str> {
        match self {
            Self::Pool(id) => Some(id),
            Self::Installation(_) => None,
        }
    }
}

fn route(
    db: &Read<'_>,
    repository: &str,
    pool: &str,
) -> Result<Option<(Route, String, Value)>, super::Error> {
    let raw = db.one(
        "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
        &[&repository],
        |row| row.get::<_, String>(0),
    )?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let settings: Value = serde_json::from_str(&raw)?;
    let placement = if !pool.is_empty() {
        if crate::worker_pools::pool_name(db, pool)?.is_none() {
            return Ok(None);
        }
        Route::Pool(pool.into())
    } else {
        let Some(worker) = settings["inventory_worker"]
            .as_str()
            .filter(|id| queue::valid_installation(id))
        else {
            return Ok(None);
        };
        Route::Installation(worker.into())
    };
    let route_key = placement
        .installation()
        .map(str::to_owned)
        .unwrap_or_else(|| placement.transport());
    let binding = json!([
        repository,
        route_key,
        settings["target"],
        settings["branch"],
        settings["subdirectory"],
        settings["credential"],
        settings["credential_mode"]
    ]);
    Ok(Some((
        placement,
        format!("{:x}", Sha256::digest(binding.to_string())),
        settings,
    )))
}

impl Request {
    fn new(input: &Upload, actor: &str, binding: String) -> Result<Self, &'static str> {
        if !input.inventory.is_empty() || !crate::onboarding::allowed_id(&input.repository) {
            return Err(super::SOURCE_REQUIRED);
        }
        let path = input.inventory_path.trim();
        if !crate::committed::relative_path(path) || path.len() > 512 {
            return Err("Enter a path relative to the saved repository scope.");
        }
        if !input.credential.is_empty() && !crate::secrets::valid_reference(&input.credential) {
            return Err("Use a managed SSH credential reference.");
        }
        if !input.preview
            && (input.expected_preview.len() != 64
                || !input
                    .expected_preview
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err("Preview the committed inventory before importing.");
        }
        Ok(Self {
            repository: input.repository.clone(),
            repository_pool: input.repository_pool.clone(),
            path: path.into(),
            ssh_user: input.ssh_user.clone(),
            credential: input.credential.clone(),
            group: input.group.clone(),
            preview: input.preview,
            add_groups: input.add_groups,
            expected_preview: input.expected_preview.clone(),
            actor: actor.into(),
            binding,
            expires: worker::now() + TTL,
        })
    }

    fn upload(&self) -> Upload {
        Upload {
            repository: self.repository.clone(),
            repository_pool: self.repository_pool.clone(),
            inventory_path: self.path.clone(),
            ssh_user: self.ssh_user.clone(),
            credential: self.credential.clone(),
            group: self.group.clone(),
            preview: self.preview,
            add_groups: self.add_groups,
            expected_preview: self.expected_preview.clone(),
            ..Upload::default()
        }
    }

    fn settings(
        &self,
        db: &Read<'_>,
        transport: &str,
        installation: &Value,
    ) -> Result<Option<Value>, super::Error> {
        if worker::now() >= self.expires {
            return Ok(None);
        }
        if !self.repository_pool.is_empty() {
            let Some(worker) = installation.as_str() else {
                return Ok(None);
            };
            if crate::worker_pools::member_transport(db, worker)?.as_deref() != Some(transport) {
                return Ok(None);
            }
        }
        Ok(route(db, &self.repository, &self.repository_pool)?
            .filter(|(route, binding, _)| {
                *binding == self.binding && route.transport() == transport
            })
            .map(|(_, _, settings)| settings))
    }

    fn inventory(
        &self,
        settings: &Value,
        installation: &Value,
        fetch: impl FnOnce() -> Result<crate::remote_git::Checkout, &'static str>,
    ) -> Result<Inventory, &'static str> {
        Inventory::from_source(self.upload(), |_, path| {
            let (contents, mut source) = super::source_file(settings, path, fetch)?;
            source["placement"] = json!(self.binding);
            if self.repository_pool.is_empty() {
                source["worker_installation"] = settings["inventory_worker"].clone();
            } else {
                source["worker_pool"] = json!(self.repository_pool);
                source["worker_installation"] = installation.clone();
            }
            Ok((contents, source))
        })
    }
}

fn stored(id: &str, request: &Request, route: &Route) -> (String, Value, Value) {
    (
        format!("ansible-repository-import:{id}"),
        json!({"request":request,"worker_installation":route.installation(),"worker_pool":route.pool()}),
        json!({"request_id":id,"connection":request.repository,"worker_installation":route.installation(),"worker_pool":route.pool()}),
    )
}

fn missing_route(input: &Upload) -> Option<Result<Value, &'static str>> {
    (!input.repository_pool.is_empty())
        .then_some(Err("Choose a saved Git repository and worker pool."))
}

pub(crate) fn enqueue_sqlite(
    db: &mut rusqlite::Connection,
    input: &Upload,
    actor: &str,
) -> Result<Option<Result<Value, &'static str>>, super::Error> {
    if input.repository.is_empty() {
        return Ok(missing_route(input));
    }
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let Some((placement, binding, _)) = route(
        &Read::Sqlite(&tx),
        &input.repository,
        &input.repository_pool,
    )?
    else {
        return Ok(missing_route(input));
    };
    let request = match Request::new(input, actor, binding) {
        Ok(request) => request,
        Err(error) => return Ok(Some(Err(error))),
    };
    tx.execute(
        "DELETE FROM operator_settings WHERE id IN (
            SELECT id FROM operator_settings WHERE id LIKE 'ansible-repository-import:%'
            AND json_extract(data, '$.request.expires') <= ?1
            ORDER BY id LIMIT 100
        )",
        [worker::now()],
    )?;
    let id = crate::auth::random_hex::<16>()?;
    let (key, mut record, payload) = stored(&id, &request, &placement);
    let job = queue::enqueue(&tx, &placement.transport(), KIND, &payload, worker::now())?;
    record["job_id"] = json!(job);
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
        rusqlite::params![key, record.to_string()],
    )?;
    tx.commit()?;
    Ok(Some(Ok(
        json!({"request_id":id,"job_id":job,"worker_installation":placement.installation(),"worker_pool":placement.pool()}),
    )))
}

pub(crate) fn enqueue_postgres(
    db: &mut postgres::Client,
    input: &Upload,
    actor: &str,
) -> Result<Option<Result<Value, &'static str>>, super::Error> {
    if input.repository.is_empty() {
        return Ok(missing_route(input));
    }
    let mut tx = db.transaction()?;
    if !input.repository_pool.is_empty() {
        crate::worker_pools::lock_catalog(&mut tx)?;
    }
    tx.query_opt(
        "SELECT id FROM inventory_connections WHERE id=$1 FOR SHARE",
        &[&input.repository],
    )?;
    let Some((placement, binding, _)) = route(
        &Read::borrowed_generic(&mut tx),
        &input.repository,
        &input.repository_pool,
    )?
    else {
        return Ok(missing_route(input));
    };
    let request = match Request::new(input, actor, binding) {
        Ok(request) => request,
        Err(error) => return Ok(Some(Err(error))),
    };
    tx.execute(
        "DELETE FROM operator_settings WHERE id IN (
            SELECT id FROM operator_settings WHERE id LIKE 'ansible-repository-import:%'
            AND (data::jsonb #>> '{request,expires}')::bigint <= $1
            ORDER BY id LIMIT 100
        )",
        &[&worker::now()],
    )?;
    let id = crate::auth::random_hex::<16>()?;
    let (key, mut record, payload) = stored(&id, &request, &placement);
    let job = queue::enqueue_postgres(
        &mut tx,
        &placement.transport(),
        KIND,
        &payload.to_string(),
        worker::now(),
    )?;
    record["job_id"] = json!(job);
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,$2)",
        &[&key, &record.to_string()],
    )?;
    tx.commit()?;
    Ok(Some(Ok(
        json!({"request_id":id,"job_id":job,"worker_installation":placement.installation(),"worker_pool":placement.pool()}),
    )))
}

fn record(db: &Read<'_>, id: &str) -> Result<Option<Value>, super::Error> {
    if !crate::onboarding::allowed_id(id) {
        return Ok(None);
    }
    let key = format!("ansible-repository-import:{id}");
    db.one(
        "SELECT data FROM operator_settings WHERE id=?1",
        &[&key],
        |row| row.get::<_, String>(0),
    )?
    .map(|raw| serde_json::from_str(&raw).map_err(Into::into))
    .transpose()
}

pub(crate) fn status(db: &Read<'_>, id: &str, actor: &str) -> Result<Option<Value>, super::Error> {
    let Some(record) = record(db, id)? else {
        return Ok(None);
    };
    if record["request"]["actor"] != actor
        || record["request"]["expires"].as_i64().unwrap_or_default() <= worker::now()
    {
        return Ok(None);
    }
    let request: Request = serde_json::from_value(record["request"].clone())?;
    let mut outcome = record
        .get("outcome")
        .cloned()
        .unwrap_or_else(|| json!({"pending":true}));
    outcome["confirming"] = json!(!request.preview);
    outcome["worker_installation"] = record["worker_installation"].clone();
    outcome["worker_pool"] = record["worker_pool"].clone();
    let route = record["worker_pool"]
        .as_str()
        .map(|pool| Route::Pool(pool.into()))
        .or_else(|| {
            record["worker_installation"]
                .as_str()
                .map(|worker| Route::Installation(worker.into()))
        });
    if outcome["pending"] == true
        && let (Some(job), Some(route)) = (record["job_id"].as_i64(), route)
    {
        let now = worker::now();
        let transport = route.transport();
        let current = db.one(
            "SELECT lease_until, attempts, finished_at FROM rust_jobs
             WHERE id=?1 AND kind=?2 AND queue_name=?3",
            &[&job, &KIND, &transport],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            },
        )?;
        if let Some((lease, attempts, finished)) = current {
            let recent = match route {
                Route::Pool(pool) => crate::worker_pools::has_recent_worker(db, &pool, now)?,
                Route::Installation(worker) => db.one(
                    "SELECT 1 FROM operator_settings WHERE id LIKE 'worker-presence:%'
                     AND json_extract(data, '$.installation_id') = ?1
                     AND CAST(json_extract(data, '$.seen') AS BIGINT) >= ?2
                     AND COALESCE(CAST(json_extract(data, '$.stopped') AS TEXT), '0') IN ('0','false')
                     LIMIT 1",
                    &[&worker, &(now - queue::dashboard::RECENT_SECONDS + 1)],
                    |_| Ok(()),
                )?.is_some(),
            };
            let state = match (finished, lease, recent) {
                (Some(_), _, _) => "finishing",
                (_, Some(until), _) if until > now => "running",
                (_, _, false) => "worker_offline",
                _ => "queued",
            };
            outcome["job"] = json!({"id":job,"state":state,"attempts":attempts});
        }
    }
    outcome["draft"] = json!({
        "repository":request.repository,"inventory_path":request.path,"ssh_user":request.ssh_user,
        "credential":request.credential,"group":request.group,
        "expected_preview":request.expected_preview,
    });
    if !request.repository_pool.is_empty() {
        outcome["draft"]["repository_pool"] = json!(request.repository_pool);
    }
    if request.add_groups {
        outcome["draft"]["add_groups"] = json!("1");
    }
    Ok(Some(outcome))
}

fn result(outcome: Result<Value, super::Error>) -> Result<Value, super::Error> {
    match outcome {
        Ok(value) => Ok(json!({"result":value})),
        Err(error) if error.is::<super::PreviewChanged>() => {
            Ok(json!({"error":super::PREVIEW_CHANGED,"status":409}))
        }
        Err(error) if error.is::<super::GroupLimit>() => {
            Ok(json!({"error":error.to_string(),"status":422}))
        }
        Err(error) => Err(error),
    }
}

fn failure(reason: &str) -> Value {
    json!({"error":reason,"status":422})
}

pub(crate) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &queue::ClaimedJob,
) -> Result<&'static str, super::Error> {
    let id = job.payload["request_id"].as_str().unwrap_or_default();
    let Some(mut record) = record(&Read::Sqlite(db), id)? else {
        job.fail(db, worker::now(), CHANGED)?;
        return Ok("failed");
    };
    let request: Request = serde_json::from_value(record["request"].clone())?;
    let installation = &job.payload["worker_installation"];
    let lease = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !job.renew(&lease, worker::now(), worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let settings = request.settings(&Read::Sqlite(&lease), job.transport(), installation)?;
    lease.commit()?;
    let inventory = match settings {
        Some(settings) => request.inventory(&settings, &job.payload["worker_installation"], || {
            crate::remote_git::checkout(db, &settings)
        }),
        None => Err(CHANGED),
    };
    let mut tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let outcome = if request
        .settings(&Read::Sqlite(&tx), job.transport(), installation)?
        .is_none()
    {
        failure(CHANGED)
    } else {
        match inventory {
            Err(error) => failure(error),
            Ok(inventory) if request.preview => result(inventory.preview(&Read::Sqlite(&tx)))?,
            Ok(inventory) => {
                let staged = tx.savepoint()?;
                let outcome = inventory.save_sqlite_in(&staged, &request.actor);
                if outcome.is_ok() {
                    staged.commit()?;
                }
                result(outcome)?
            }
        }
    };
    let completed = outcome.get("result").is_some();
    let held = if completed {
        job.complete(&tx, worker::now())?
    } else {
        job.fail(
            &tx,
            worker::now(),
            outcome["error"].as_str().unwrap_or(CHANGED),
        )?
    };
    if !held {
        return Ok("lease_lost");
    }
    record["outcome"] = outcome;
    tx.execute(
        "UPDATE operator_settings SET data=?2 WHERE id=?1",
        rusqlite::params![
            format!("ansible-repository-import:{id}"),
            record.to_string()
        ],
    )?;
    tx.commit()?;
    Ok(if completed { "complete" } else { "failed" })
}

pub(crate) fn postgres(
    db: &mut postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, super::Error> {
    let id = job.payload["request_id"].as_str().unwrap_or_default();
    let record = record(&Read::borrowed_postgres(db), id)?;
    let mut lease = db.transaction()?;
    let Some(mut record) = record else {
        job.finish(&mut lease, worker::now(), Some(CHANGED))?;
        lease.commit()?;
        return Ok("failed");
    };
    let request: Request = serde_json::from_value(record["request"].clone())?;
    let installation = &job.payload["worker_installation"];
    if !request.repository_pool.is_empty() {
        crate::worker_pools::lock_catalog(&mut lease)?;
    }
    if !job.renew(&mut lease, worker::now())? {
        return Ok("lease_lost");
    }
    let settings = request.settings(
        &Read::borrowed_generic(&mut lease),
        job.transport(),
        installation,
    )?;
    lease.commit()?;
    let inventory = match settings {
        Some(settings) => request.inventory(&settings, &job.payload["worker_installation"], || {
            crate::remote_git::checkout_postgres(db, &settings)
        }),
        None => Err(CHANGED),
    };
    let mut tx = db.transaction()?;
    if !request.repository_pool.is_empty() {
        crate::worker_pools::lock_catalog(&mut tx)?;
    }
    // Use the import's lock order before checking the source and writing hosts.
    tx.batch_execute("SET LOCAL lock_timeout='10s'; LOCK TABLE inventory_connections IN SHARE ROW EXCLUSIVE MODE")?;
    let outcome = if request
        .settings(
            &Read::borrowed_generic(&mut tx),
            job.transport(),
            installation,
        )?
        .is_none()
    {
        failure(CHANGED)
    } else {
        match inventory {
            Err(error) => failure(error),
            Ok(inventory) if request.preview => {
                result(inventory.preview(&Read::borrowed_generic(&mut tx)))?
            }
            Ok(inventory) => {
                let mut staged = tx.transaction()?;
                let outcome = inventory.save_postgres_in(&mut staged, &request.actor);
                if outcome.is_ok() {
                    staged.commit()?;
                } else {
                    staged.rollback()?;
                }
                result(outcome)?
            }
        }
    };
    let error = outcome["error"].as_str();
    if !job.finish(&mut tx, worker::now(), error)? {
        return Ok("lease_lost");
    }
    let completed = error.is_none();
    record["outcome"] = outcome;
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[
            &format!("ansible-repository-import:{id}"),
            &record.to_string(),
        ],
    )?;
    tx.commit()?;
    Ok(if completed { "complete" } else { "failed" })
}
