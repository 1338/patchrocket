use rusqlite::params;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    database::read::{Connection as Read, Result},
    queue, worker,
};

pub(crate) const PATH: &str = "/settings/worker-pools";
pub(crate) const PURPOSE: &str = "settings-worker-pools";
pub(crate) const CAPABILITY: &str = "worker-pools";
const KEY: &str = "worker-pools";

pub(crate) fn audit_inventory_sqlite(
    tx: &rusqlite::Transaction<'_>,
    event: &str,
    connection: &str,
    job: i64,
    actor: &str,
    at: i64,
    outcome: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         SELECT ?1,?2,?3,?4,json_object('connection',?5,'job',id,'outcome',?6,'job_kind',kind,
             'worker_pool',json_extract(payload,'$.worker_pool'),
             'worker_installation',json_extract(payload,'$.worker_installation'))
         FROM rust_jobs WHERE id=?7 AND queue_name LIKE 'worker-pool:%'",
        params![
            crate::connections::random_id()?,
            event,
            actor,
            at,
            connection,
            outcome,
            job
        ],
    )?;
    Ok(())
}

pub(crate) fn audit_inventory_postgres(
    tx: &mut postgres::Transaction<'_>,
    event: &str,
    connection: &str,
    job: i64,
    actor: &str,
    at: i64,
    outcome: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         SELECT $1,$2,$3,$4,jsonb_build_object('connection',$5::text,'job',id,'outcome',$6::text,'job_kind',kind,
             'worker_pool',payload::jsonb->>'worker_pool',
             'worker_installation',payload::jsonb->>'worker_installation')::text
         FROM rust_jobs WHERE id=$7 AND queue_name LIKE 'worker-pool:%'",
        &[
            &crate::connections::random_id()?,
            &event,
            &actor,
            &at,
            &connection,
            &outcome,
            &job,
        ],
    )?;
    Ok(())
}

pub(crate) fn transport(id: &str) -> String {
    format!("worker-pool:{id}")
}

pub(crate) fn options(db: &Read<'_>) -> Result<Value> {
    Ok(json!(
        catalog(db)?
            .pools
            .into_iter()
            .map(|(id, pool)| { json!({"id":id,"name":pool.name}) })
            .collect::<Vec<_>>()
    ))
}

pub(crate) fn pool_name(db: &Read<'_>, id: &str) -> Result<Option<String>> {
    Ok(catalog(db)?.pools.remove(id).map(|pool| pool.name))
}

pub(crate) fn member_transport(db: &Read<'_>, installation: &str) -> Result<Option<String>> {
    Ok(catalog(db)?
        .pools
        .into_iter()
        .find_map(|(id, pool)| pool.members.contains(installation).then(|| transport(&id))))
}

pub(crate) fn lock_catalog(tx: &mut postgres::Transaction<'_>) -> Result<()> {
    tx.query_opt(
        "SELECT id FROM operator_settings WHERE id=$1 FOR SHARE",
        &[&KEY],
    )?;
    Ok(())
}

pub(crate) fn scan_pool_feedback(
    db: &Read<'_>,
    connection: &str,
    previous: Option<&str>,
    selected: Option<&str>,
) -> Result<Option<&'static str>> {
    if previous == selected {
        return Ok(None);
    }
    if let Some(id) = selected
        && pool_name(db, id)?.is_none()
    {
        return Ok(Some("invalid-worker-pool"));
    }
    let pending = db.one(
        "SELECT id FROM rust_jobs WHERE finished_at IS NULL AND kind IN ('scan-repository','scan-registry-image','scan-asset','discover-kubernetes','discover-kubernetes-delivery','scan-kubernetes-images','check-pool-kubernetes','verify-kubernetes-rollout')
         AND json_extract(payload, '$.connection_id')=?1 LIMIT 1",
        &[&connection],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(pending.map(|_| "inventory-worker-busy"))
}

fn changes_blocked(db: &Read<'_>, form: &Form) -> Result<bool> {
    if !matches!(form.action.as_str(), "delete" | "remove-member") {
        return Ok(false);
    }
    if form.action == "delete"
        && db
            .one(
                "SELECT id FROM inventory_connections WHERE kind IN ('repository','registry','cluster')
          AND ?1 IN (json_extract(data, '$.scheduled_worker_pool'), json_extract(data, '$.rollout_worker_pool')) LIMIT 1",
                &[&form.pool],
                |row| row.get::<_, String>(0),
            )?
            .is_some()
    {
        return Ok(true);
    }
    let queue = transport(&form.pool);
    let at = worker::now();
    Ok(db
        .one(
            "SELECT id FROM rust_jobs WHERE queue_name=?1 AND finished_at IS NULL
         AND (?2='delete' OR lease_until>?3) LIMIT 1",
            &[&queue, &form.action, &at],
            |row| row.get::<_, i64>(0),
        )?
        .is_some())
}

#[derive(Default, Deserialize, Serialize)]
struct Catalog {
    pools: BTreeMap<String, Pool>,
}

#[derive(Deserialize, Serialize)]
struct Pool {
    name: String,
    members: BTreeSet<String>,
}

#[derive(Deserialize)]
pub(crate) struct Form {
    pub(crate) _token: String,
    action: String,
    #[serde(default)]
    pool: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    worker: String,
    #[serde(default)]
    check: String,
}

impl Form {
    pub(crate) fn success(&self) -> &'static str {
        if Cancellation::from_action(&self.action).is_some() {
            "canceled"
        } else {
            "saved"
        }
    }
}

fn catalog(db: &Read<'_>) -> Result<Catalog> {
    let raw = db.one(
        "SELECT data FROM operator_settings WHERE id=?1",
        &[&KEY],
        |row| row.get::<_, String>(0),
    )?;
    Ok(raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_default())
}

#[derive(Default, Serialize)]
struct Activity {
    recent_workers: usize,
    runnable: i64,
    running: i64,
}

fn eligible_installations(db: &Read<'_>, at: i64) -> Result<BTreeSet<String>> {
    let recent = at - queue::dashboard::RECENT_SECONDS + 1;
    let active = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'worker-presence:%'
         AND CAST(json_extract(data, '$.seen') AS BIGINT) >= ?1",
        &[&recent],
        |row| {
            let raw: String = row.get(0)?;
            Ok(serde_json::from_str::<Value>(&raw)?)
        },
    )?;
    Ok(active
        .iter()
        .filter(|data| {
            data["stopped"] != true
                && data["transports"].as_array().is_some_and(|transports| {
                    transports.iter().any(|transport| transport == CAPABILITY)
                })
        })
        .filter_map(|data| data["installation_id"].as_str().map(str::to_owned))
        .collect())
}

pub(crate) fn has_recent_worker(db: &Read<'_>, pool: &str, at: i64) -> Result<bool> {
    let Some(pool) = catalog(db)?.pools.remove(pool) else {
        return Ok(false);
    };
    Ok(!pool.members.is_disjoint(&eligible_installations(db, at)?))
}

pub(crate) fn queue_availability(db: &Read<'_>, at: i64, snapshot: &Value) -> Result<Value> {
    let visible: BTreeSet<_> = [
        &snapshot["connections"],
        &snapshot["checks"],
        &snapshot["scanSchedules"]["rows"],
    ]
    .into_iter()
    .filter_map(Value::as_array)
    .flatten()
    .flat_map(|job| {
        ["worker_pool", "schedule_worker_pool", "retry_worker_pool"]
            .into_iter()
            .filter_map(move |key| job[key].as_str())
    })
    .collect();
    availability(db, at, &visible)
}

pub(crate) fn availability(db: &Read<'_>, at: i64, visible: &BTreeSet<&str>) -> Result<Value> {
    if visible.is_empty() {
        return Ok(json!({}));
    }
    let eligible = eligible_installations(db, at)?;
    Ok(Value::Object(
        catalog(db)?
            .pools
            .into_iter()
            .filter(|(id, _)| visible.contains(id.as_str()))
            .map(|(id, pool)| {
                let online = !pool.members.is_disjoint(&eligible);
                (id, json!({"name": pool.name, "online": online}))
            })
            .collect(),
    ))
}

fn activity(db: &Read<'_>, catalog: &Catalog, at: i64) -> Result<BTreeMap<String, Activity>> {
    if catalog.pools.is_empty() {
        return Ok(BTreeMap::new());
    }
    let eligible = eligible_installations(db, at)?;
    let mut activity: BTreeMap<_, _> = catalog
        .pools
        .iter()
        .map(|(id, pool)| {
            let recent_workers = pool
                .members
                .iter()
                .filter(|member| eligible.contains(member.as_str()))
                .count();
            (
                id.clone(),
                Activity {
                    recent_workers,
                    ..Activity::default()
                },
            )
        })
        .collect();
    let jobs = db.query(
        "SELECT substr(queue_name,13),
         SUM(CASE WHEN available_at<=?1 AND (lease_until IS NULL OR lease_until<=?1) THEN 1 ELSE 0 END),
         SUM(CASE WHEN lease_until>?1 THEN 1 ELSE 0 END)
         FROM rust_jobs WHERE queue_name LIKE 'worker-pool:%' AND finished_at IS NULL
         GROUP BY queue_name",
        &[&at],
        |row| Ok((row.get::<_, String>(0)?,row.get::<_, i64>(1)?,row.get::<_, i64>(2)?)),
    )?;
    for (pool, runnable, running) in jobs {
        if let Some(state) = activity.get_mut(&pool) {
            state.runnable = runnable;
            state.running = running;
        }
    }
    Ok(activity)
}

pub(crate) fn offline_runnable_jobs(db: &Read<'_>, at: i64) -> Result<i64> {
    Ok(activity(db, &catalog(db)?, at)?
        .into_values()
        .filter(|state| state.recent_workers == 0)
        .map(|state| state.runnable)
        .sum())
}

pub(crate) fn settings(db: &Read<'_>) -> Result<Value> {
    let catalog = catalog(db)?;
    let workers = queue::installations(db)?;
    let default = workers
        .iter()
        .filter(|worker| {
            !catalog.pools.values().any(|pool| {
                worker["id"]
                    .as_str()
                    .is_some_and(|id| pool.members.contains(id))
            })
        })
        .collect::<Vec<_>>();
    let pending = db.query(
        "SELECT substr(j.queue_name,13),
            coalesce(json_extract(j.payload, '$.check'),json_extract(j.payload, '$.request_id')),
            c.name, j.kind, CAST(json_extract(r.data, '$.request.preview') AS TEXT)
         FROM rust_jobs j LEFT JOIN inventory_connections c
           ON c.id=coalesce(json_extract(j.payload, '$.connection_id'),json_extract(j.payload, '$.connection')) AND c.kind='repository'
         LEFT JOIN operator_settings r ON r.id='ansible-repository-import:' || json_extract(j.payload, '$.request_id')
         WHERE j.kind IN (?1,?2) AND j.queue_name LIKE 'worker-pool:%'
           AND j.finished_at IS NULL AND j.attempts=0 AND j.lease_until IS NULL
         ORDER BY j.available_at,j.id",
        &[&crate::kubernetes::discovery::check::POOL_KIND, &crate::ansible_inventory::placed::KIND],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        },
    )?;
    let mut checks: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (pool, id, name, job_kind, preview) in pending {
        let kind = if job_kind == crate::ansible_inventory::placed::KIND {
            if matches!(preview.as_deref(), Some("1" | "true")) {
                "import-preview"
            } else {
                "import-confirmation"
            }
        } else {
            "access-check"
        };
        checks
            .entry(pool)
            .or_default()
            .push(json!({"id":id,"name":name,"kind":kind}));
    }
    let activity = activity(db, &catalog, worker::now())?;
    Ok(
        json!({"pools":catalog.pools,"workers":workers,"default_workers":default,"checks":checks,"activity":activity}),
    )
}

fn name(form: &Form, catalog: &Catalog) -> std::result::Result<String, &'static str> {
    let name = form.name.trim();
    if name.is_empty() || name.len() > 80 || name.chars().any(char::is_control) {
        return Err("name");
    }
    let normalized = name.to_lowercase();
    if normalized == "default"
        || catalog.pools.iter().any(|(id, pool)| {
            (form.action != "rename" || id != &form.pool) && pool.name.to_lowercase() == normalized
        })
    {
        return Err("duplicate");
    }
    Ok(name.into())
}

fn apply(
    catalog: &mut Catalog,
    form: &Form,
    known: &[Value],
    new_id: &str,
) -> std::result::Result<Option<Value>, &'static str> {
    let action = form.action.as_str();
    if action == "create" {
        let name = name(form, catalog)?;
        catalog.pools.insert(
            new_id.into(),
            Pool {
                name: name.clone(),
                members: BTreeSet::new(),
            },
        );
        return Ok(Some(json!({"pool":new_id,"name":name,"action":action})));
    }
    let pool = catalog.pools.get(&form.pool).ok_or("pool")?;
    let old_name = pool.name.clone();
    let mut evidence = json!({"pool":form.pool,"name":old_name,"action":action});
    let changed = match action {
        "rename" => {
            let name = name(form, catalog)?;
            if name == old_name {
                return Ok(None);
            }
            evidence["name"] = json!(name);
            evidence["previous_name"] = json!(old_name);
            catalog.pools.get_mut(&form.pool).ok_or("pool")?.name = name;
            true
        }
        "enroll" => {
            if !known.iter().any(|worker| worker["id"] == form.worker) {
                return Err("worker");
            }
            if catalog
                .pools
                .iter()
                .any(|(id, pool)| id != &form.pool && pool.members.contains(&form.worker))
            {
                return Err("assigned");
            }
            evidence["worker_installation"] = json!(form.worker);
            catalog
                .pools
                .get_mut(&form.pool)
                .ok_or("pool")?
                .members
                .insert(form.worker.clone())
        }
        "remove-member" => {
            evidence["worker_installation"] = json!(form.worker);
            catalog
                .pools
                .get_mut(&form.pool)
                .ok_or("pool")?
                .members
                .remove(&form.worker)
        }
        "delete" => {
            if !pool.members.is_empty() {
                return Err("members");
            }
            catalog.pools.remove(&form.pool);
            true
        }
        _ => return Err("invalid"),
    };
    Ok(changed.then_some(evidence))
}

enum Cancellation {
    RepositoryCheck,
    AnsibleImport,
}

impl Cancellation {
    fn from_action(action: &str) -> Option<Self> {
        match action {
            "cancel-check" => Some(Self::RepositoryCheck),
            "cancel-import" => Some(Self::AnsibleImport),
            _ => None,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::RepositoryCheck => crate::kubernetes::discovery::check::POOL_KIND,
            Self::AnsibleImport => crate::ansible_inventory::placed::KIND,
        }
    }

    fn key(&self, id: &str) -> String {
        match self {
            Self::RepositoryCheck => format!("kube-check:{id}"),
            Self::AnsibleImport => format!("ansible-repository-import:{id}"),
        }
    }

    fn audit_kind(&self) -> &'static str {
        match self {
            Self::RepositoryCheck => "worker_pool_access_check",
            Self::AnsibleImport => "worker_pool_import_canceled",
        }
    }
}

fn cancellation_record(raw: &str, at: i64, target: &Cancellation) -> Result<String> {
    let mut record: Value = serde_json::from_str(raw)?;
    match target {
        Cancellation::RepositoryCheck => {
            record["status"] = json!("complete");
            record["checked_at"] = json!(at);
            record["selection"] = Value::Null;
            record["result"] = json!({
                "passed":false,"canceled":true,"message":"An administrator canceled this check before it ran.",
            });
        }
        Cancellation::AnsibleImport => {
            record["outcome"] = json!({
                "canceled":true,"status":409,
                "error":"An administrator canceled this inventory request before it ran.",
            });
        }
    }
    Ok(record.to_string())
}

fn cancellation_evidence(form: &Form, pool: &Pool, payload: &str) -> Result<String> {
    let payload: Value = serde_json::from_str(payload)?;
    let connection = payload["connection_id"]
        .as_str()
        .or(payload["connection"].as_str());
    Ok(json!({
        "check":form.check,"pool":form.pool,"name":pool.name,
        "connection":connection,"canceled":true,
    })
    .to_string())
}

fn cancel_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    pool: &Pool,
    actor: &str,
    target: &Cancellation,
) -> Result<std::result::Result<(), &'static str>> {
    use rusqlite::{OptionalExtension, params};
    let now = worker::now();
    let payload: Option<String> = tx
        .query_row(
            "UPDATE rust_jobs SET finished_at=?1 WHERE kind=?2 AND queue_name=?3
          AND coalesce(json_extract(payload,'$.check'),json_extract(payload,'$.request_id'))=?4 AND finished_at IS NULL
          AND attempts=0 AND lease_until IS NULL RETURNING payload",
            params![
                now,
                target.kind(),
                transport(&form.pool),
                form.check
            ],
            |row| row.get(0),
        )
        .optional()?;
    let Some(payload) = payload else {
        return Ok(Err("check-unavailable"));
    };
    let key = target.key(&form.check);
    if let Some(raw) = tx
        .query_row(
            "SELECT data FROM operator_settings WHERE id=?1",
            [&key],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        tx.execute(
            "UPDATE operator_settings SET data=?2 WHERE id=?1",
            params![key, cancellation_record(&raw, now, target)?],
        )?;
    }
    tx.execute(
        "INSERT INTO operational_audit(id,kind,actor,created_at,data)
         VALUES (?1,?2,?3,?4,?5)",
        params![
            crate::auth::random_hex::<16>()?,
            target.audit_kind(),
            actor,
            now,
            cancellation_evidence(form, pool, &payload)?
        ],
    )?;
    Ok(Ok(()))
}

fn cancel_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
    pool: &Pool,
    actor: &str,
    target: &Cancellation,
) -> Result<std::result::Result<(), &'static str>> {
    let now = worker::now();
    let row = tx.query_opt(
        "UPDATE rust_jobs SET finished_at=$1 WHERE kind=$2 AND queue_name=$3
          AND coalesce(payload::jsonb->>'check',payload::jsonb->>'request_id')=$4 AND finished_at IS NULL
          AND attempts=0 AND lease_until IS NULL RETURNING payload",
        &[
            &now,
            &target.kind(),
            &transport(&form.pool),
            &form.check,
        ],
    )?;
    let Some(row) = row else {
        return Ok(Err("check-unavailable"));
    };
    let payload: String = row.try_get(0)?;
    let key = target.key(&form.check);
    if let Some(row) = tx.query_opt(
        "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
        &[&key],
    )? {
        let raw: String = row.try_get(0)?;
        tx.execute(
            "UPDATE operator_settings SET data=$2 WHERE id=$1",
            &[&key, &cancellation_record(&raw, now, target)?],
        )?;
    }
    tx.execute(
        "INSERT INTO operational_audit(id,kind,actor,created_at,data)
         VALUES ($1,$2,$3,$4,$5)",
        &[
            &crate::auth::random_hex::<16>()?,
            &target.audit_kind(),
            &actor,
            &now,
            &cancellation_evidence(form, pool, &payload)?,
        ],
    )?;
    Ok(Ok(()))
}

pub(crate) fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<std::result::Result<(), &'static str>> {
    let read = Read::Sqlite(tx);
    if changes_blocked(&read, form)? {
        return Ok(Err("busy"));
    }
    let mut catalog = catalog(&read)?;
    if let Some(target) = Cancellation::from_action(&form.action) {
        return match catalog.pools.get(&form.pool) {
            Some(pool) if crate::onboarding::allowed_id(&form.check) => {
                cancel_sqlite(tx, form, pool, actor, &target)
            }
            _ => Ok(Err("check-unavailable")),
        };
    }
    let workers = queue::installations(&read)?;
    let id = crate::auth::random_hex::<16>()?;
    let evidence = match apply(&mut catalog, form, &workers, &id) {
        Ok(Some(evidence)) => evidence,
        Ok(None) => return Ok(Ok(())),
        Err(error) => return Ok(Err(error)),
    };
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        rusqlite::params![KEY, serde_json::to_string(&catalog)?],
    )?;
    tx.execute(
        "INSERT INTO operational_audit(id,kind,actor,created_at,data)
         VALUES (?1,'worker_pool_changed',?2,?3,?4)",
        rusqlite::params![id, actor, worker::now(), evidence.to_string()],
    )?;
    Ok(Ok(()))
}

pub(crate) fn save_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<std::result::Result<(), &'static str>> {
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO NOTHING",
        &[&KEY, &serde_json::to_string(&Catalog::default())?],
    )?;
    let raw: String = tx
        .query_one(
            "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
            &[&KEY],
        )?
        .try_get(0)?;
    let mut catalog: Catalog = serde_json::from_str(&raw)?;
    if let Some(target) = Cancellation::from_action(&form.action) {
        return match catalog.pools.get(&form.pool) {
            Some(pool) if crate::onboarding::allowed_id(&form.check) => {
                cancel_postgres(tx, form, pool, actor, &target)
            }
            _ => Ok(Err("check-unavailable")),
        };
    }
    let read = Read::borrowed_generic(tx);
    if changes_blocked(&read, form)? {
        return Ok(Err("busy"));
    }
    let workers = queue::installations(&read)?;
    let id = crate::auth::random_hex::<16>()?;
    let evidence = match apply(&mut catalog, form, &workers, &id) {
        Ok(Some(evidence)) => evidence,
        Ok(None) => return Ok(Ok(())),
        Err(error) => return Ok(Err(error)),
    };
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&KEY, &serde_json::to_string(&catalog)?],
    )?;
    tx.execute(
        "INSERT INTO operational_audit(id,kind,actor,created_at,data)
         VALUES ($1,'worker_pool_changed',$2,$3,$4)",
        &[&id, &actor, &worker::now(), &evidence.to_string()],
    )?;
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, TransactionBehavior};

    #[test]
    fn member_revocation_waits_for_a_lease_and_recovery_keeps_the_pool() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE operator_settings (id TEXT PRIMARY KEY, data TEXT NOT NULL);
             CREATE TABLE operational_audit (id TEXT, kind TEXT, actor TEXT, created_at INTEGER, data TEXT);",
        ).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let first = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let second = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let other = "cccccccccccccccccccccccccccccccc";
        let pool = "dddddddddddddddddddddddddddddddd";
        let catalog = Catalog {
            pools: BTreeMap::from([(
                pool.into(),
                Pool {
                    name: "Private network".into(),
                    members: BTreeSet::from([first.into(), second.into()]),
                },
            )]),
        };
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
            rusqlite::params![KEY, serde_json::to_string(&catalog).unwrap()],
        )
        .unwrap();

        let at = worker::now();
        let transport = transport(pool);
        let check = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let id = queue::enqueue(
            &db,
            &transport,
            crate::kubernetes::discovery::check::POOL_KIND,
            &json!({"check":check}),
            at,
        )
        .unwrap();
        assert!(
            queue::claim_worker(&mut db, other, at, 120)
                .unwrap()
                .is_none()
        );
        let original = queue::claim_worker(&mut db, first, at, 120)
            .unwrap()
            .unwrap();
        assert_eq!(original.id, id);

        let revoke = Form {
            _token: String::new(),
            action: "remove-member".into(),
            pool: pool.into(),
            name: String::new(),
            worker: first.into(),
            check: String::new(),
        };
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(save_sqlite(&tx, &revoke, "admin").unwrap(), Err("busy"));
        let cancel = Form {
            action: "cancel-check".into(),
            check: check.into(),
            ..revoke
        };
        assert_eq!(
            save_sqlite(&tx, &cancel, "admin").unwrap(),
            Err("check-unavailable")
        );
        let revoke = Form {
            action: "remove-member".into(),
            ..cancel
        };
        tx.rollback().unwrap();

        db.execute(
            "UPDATE rust_jobs SET lease_until=?1 WHERE id=?2",
            rusqlite::params![at, id],
        )
        .unwrap();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(save_sqlite(&tx, &revoke, "admin").unwrap(), Ok(()));
        tx.commit().unwrap();
        assert!(
            queue::claim_worker(&mut db, first, at, 120)
                .unwrap()
                .is_none()
        );
        let replacement = queue::claim_worker(&mut db, second, at, 120)
            .unwrap()
            .unwrap();
        assert_eq!(replacement.id, id);
        assert_eq!(replacement.transport(), transport);
        assert_eq!(replacement.attempt(), 2);
        assert!(!original.complete(&db, at).unwrap());
        assert!(replacement.complete(&db, at).unwrap());
    }
}
