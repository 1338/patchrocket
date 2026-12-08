mod operations;

use super::*;
use crate::database::read::Error;
use ::postgres::{Client, Transaction, types::ToSql};

const WORKERS: &str = "
    SELECT id, data::jsonb AS info,
           CASE WHEN data::jsonb->>'seen' ~ '^[0-9]{1,18}$'
                THEN (data::jsonb->>'seen')::bigint END AS seen
    FROM operator_settings WHERE id LIKE 'worker-presence:%'
";

const INVENTORY: &str = "
    WITH details AS (
        SELECT id,name,kind,data::jsonb AS info FROM inventory_connections
    ), jobs AS (
        SELECT id,name,kind,info->>'status' AS status,info->>'operation' AS action,
               info->>'finished_at' AS finished,info->>'result' AS result,
               CASE WHEN info->>'queued_at' ~ '^[0-9]{1,18}$' THEN (info->>'queued_at')::bigint END AS queued
        FROM details WHERE info->>'status' IN ('queued','running','complete','failed')
    ), inventory AS (
        SELECT *, queued + 3600 AS expires_at,
               CASE WHEN status IN ('queued','running') AND coalesce(queued,0) <= $1
                    THEN 'overdue' ELSE status END AS state FROM jobs
    )
";

pub(crate) fn snapshot(
    db: &mut Client,
    query: &Query,
    now: i64,
    admin_actor: Option<&str>,
    csrf: Value,
) -> Result<Value, Error> {
    let admin = admin_actor.is_some();
    let mut tx = db
        .build_transaction()
        .read_only(true)
        .isolation_level(::postgres::IsolationLevel::RepeatableRead)
        .start()?;
    let (queue, failures) = backlog(&mut tx, now)?;
    let worker_page = page(query, "worker_page");
    let worker_transport = choice(query, "worker_transport", &["jobs"]);
    let (workers, worker_next) = rows(
        &mut tx,
        &format!(
            "
        SELECT row_to_json(worker)::text FROM (
            SELECT id, info->>'host' AS host, seen, info->'stopped' AS stopped,
                   CASE WHEN jsonb_typeof(info->'transports')='array'
                       THEN info->'transports' ELSE '[]'::jsonb END AS transports,
                   CASE WHEN info->>'stopped'='true' THEN 'Stopped'
                        WHEN seen >= $1 THEN 'Recently seen' ELSE 'Heartbeat overdue' END AS state
            FROM ({WORKERS}) w WHERE seen >= $2 AND ($3 = '' OR (info->'transports') ? $3)
            ORDER BY seen DESC,id LIMIT 51 OFFSET $4
        ) worker"
        ),
        &[
            &(now - RECENT_SECONDS + 1),
            &(now - 86400),
            &worker_transport,
            &offset(worker_page),
        ],
    )?;
    let inventory = inventory(&mut tx, query, now, admin)?;
    let remediation = operations::remediation(&mut tx, query, now)?;
    let releases = operations::releases(&mut tx, query, now)?;
    let (scans, scheduler, connection_scans) = operations::scans(&mut tx, query, now, admin)?;
    let packages = admin
        .then(|| operations::packages(&mut tx, query, now))
        .transpose()?;
    let checks = checks(&mut tx, query, now, admin_actor)?;
    tx.commit()?;
    let mut response = json!({

        "remediationJobs":remediation,"releaseTrackers":releases,"scanSchedules":scans,
        "scanScheduler":scheduler,"connectionScans":connection_scans,
        "queues":{"patches":queue,"failed":{"name":"Failed messages","transport":null,"total":failures}},
        "workers":workers,"workerTransport":worker_transport,"workerPage":worker_page,"workerNext":worker_next,
        "workerRecentSeconds":RECENT_SECONDS,"canManageSettings":false,"nativeInventorySettings":admin,"csrf":csrf,
    });
    response
        .as_object_mut()
        .expect("queue response is a JSON object")
        .extend(inventory.into_iter().chain(checks));
    if let Some(packages) = packages {
        response["vmPackageJobs"] = packages;
    }
    let version = format!("{:x}", Sha256::digest(response.to_string()));
    if value(query, "known") == version {
        return Ok(json!({"unchanged":true,"version":version,"now":now}));
    }
    response["version"] = json!(version);
    response["now"] = json!(now);
    Ok(response)
}

fn backlog(tx: &mut Transaction<'_>, now: i64) -> Result<(Value, i64), Error> {
    let stats = tx.query_one(
        "WITH jobs AS (
            SELECT available_at,claimed_at,lease_until,
                   CASE WHEN lease_until>$1 THEN 'claimed'
                        WHEN available_at>$1 THEN 'delayed'
                        WHEN lease_until IS NOT NULL THEN 'redeliverable'
                        ELSE 'ready' END AS state
            FROM rust_jobs WHERE queue_name='jobs' AND finished_at IS NULL
        )
        SELECT count(*), count(*) FILTER (WHERE state='ready'), count(*) FILTER (WHERE state='delayed'),
               count(*) FILTER (WHERE state='claimed'), count(*) FILTER (WHERE state='redeliverable'),
               min(available_at) FILTER (WHERE state='ready'), min(available_at) FILTER (WHERE state='delayed'),
               min(claimed_at) FILTER (WHERE state='claimed'),
               min(greatest(available_at,lease_until)) FILTER (WHERE state='redeliverable'),
               (SELECT count(*) FROM rust_jobs WHERE finished_at IS NOT NULL AND failure IS NOT NULL)
        FROM jobs",
        &[&now],
    )?;
    let workers:i64 = tx.query_one(&format!("SELECT count(*) FROM ({WORKERS}) w
        WHERE seen >= $1 AND info->>'stopped' IS DISTINCT FROM 'true' AND (info->'transports') ? 'jobs'"),
        &[&(now-RECENT_SECONDS+1)])?.try_get(0)?;
    Ok((
        json!({
            "name":"Inventory, scans and remediation","transport":"jobs","recent_workers":workers,
            "total":stats.try_get::<_,i64>(0)?,"ready":stats.try_get::<_,i64>(1)?,"delayed":stats.try_get::<_,i64>(2)?,
            "claimed":stats.try_get::<_,i64>(3)?,"redeliverable":stats.try_get::<_,i64>(4)?,
            "oldest_ready":stats.try_get::<_,Option<i64>>(5)?,"next_delayed":stats.try_get::<_,Option<i64>>(6)?,
            "oldest_claim":stats.try_get::<_,Option<i64>>(7)?,"oldest_redelivery":stats.try_get::<_,Option<i64>>(8)?
        }),
        stats.try_get(9)?,
    ))
}

fn inventory(
    tx: &mut Transaction<'_>,
    query: &Query,
    now: i64,
    admin: bool,
) -> Result<Map<String, Value>, Error> {
    let state = choice(query, "inventory_state", INVENTORY_STATES);
    let operation = choice(query, "inventory_operation", INVENTORY_OPERATIONS);
    let search = value(query, "inventory_q").trim();
    let connection = value(query, "inventory_connection");
    let connection = if hex_id(connection, &[32, 64]) {
        connection
    } else {
        ""
    };
    let page = page(query, "inventory_page");
    let cutoff = now - 3600;
    let overdue: i64 = tx
        .query_one(
            &format!("{INVENTORY} SELECT count(*) FROM inventory WHERE state='overdue'"),
            &[&cutoff],
        )?
        .try_get(0)?;
    let (rows,next)=rows(tx,&format!("{INVENTORY}
        SELECT row_to_json(job)::text FROM (
            SELECT id,name,kind,status,action,queued,finished,expires_at,state,
                   CASE WHEN $2 THEN result END AS result
            FROM inventory
            WHERE ($3='' OR state=$3) AND ($4='' OR action=$4) AND ($5='' OR id=$5)
                AND ($6='' OR strpos(lower(name),lower($6))>0 OR strpos(lower(id),lower($6))>0)
            ORDER BY CASE state WHEN 'running' THEN 0 WHEN 'queued' THEN 1 WHEN 'overdue' THEN 2 ELSE 3 END,
                     queued DESC NULLS LAST,id LIMIT 51 OFFSET $7
        ) job"), &[&cutoff,&admin,&state,&operation,&connection,&search,&offset(page)])?;
    Ok(Map::from_iter([
        ("connections".into(), json!(rows)),
        ("inventoryStates".into(), json!(INVENTORY_STATES)),
        ("inventoryState".into(), json!(state)),
        ("inventoryOperations".into(), json!(INVENTORY_OPERATIONS)),
        ("inventoryOperation".into(), json!(operation)),
        ("inventorySearch".into(), json!(search)),
        ("inventoryConnection".into(), json!(connection)),
        ("inventoryPage".into(), json!(page)),
        ("inventoryNext".into(), json!(next)),
        ("inventoryOverdue".into(), json!(overdue)),
    ]))
}

fn rows(
    tx: &mut Transaction<'_>,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Result<(Vec<Value>, bool), Error> {
    let mut values = tx
        .query(sql, params)?
        .into_iter()
        .map(|row| {
            let raw: &str = row.try_get(0)?;
            Ok(serde_json::from_str(raw)?)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let next = values.len() > PAGE_SIZE as usize;
    values.truncate(PAGE_SIZE as usize);
    Ok((values, next))
}

fn checks(
    tx: &mut Transaction<'_>,
    query: &Query,
    now: i64,
    actor: Option<&str>,
) -> Result<Map<String, Value>, Error> {
    let id = value(query, "check_id");
    let id = if hex_id(id, &[32]) { id } else { "" };
    let state = if id.is_empty() {
        choice(
            query,
            "check_state",
            &["queued", "running", "complete", "passed", "failed"],
        )
    } else {
        ""
    };
    let page = if id.is_empty() {
        page(query, "check_page")
    } else {
        1
    };
    let (checks,next)=rows(tx,"
        WITH checks AS (
            SELECT id,data::jsonb AS info FROM operator_settings
            WHERE id LIKE 'kube-check:%' AND data::jsonb->>'native'='true'
              AND CASE WHEN data::jsonb->>'expires' ~ '^[0-9]{1,18}$'
                   THEN (data::jsonb->>'expires')::bigint>$1 ELSE false END
        ), results AS (
            SELECT id,info#>>'{input,target}' AS target,info->>'action' AS action,info->>'status' AS status,
                   info->>'queued_at' AS queued_at,info->>'checked_at' AS checked_at,info->>'expires' AS expires,
                   CASE WHEN info->>'status'='complete' AND info#>>'{result,passed}'='true' THEN 'passed'
                        WHEN info->>'status'='complete' AND info#>>'{result,passed}'='false' THEN 'failed'
                        ELSE info->>'status' END AS outcome,
                   CASE WHEN info->>'actor'=$2 THEN info#>>'{result,message}' END AS diagnostic
            FROM checks
        ) SELECT row_to_json(entry)::text FROM (
            SELECT id,target,action,status,queued_at,checked_at,outcome,
                   CASE WHEN outcome='failed' THEN diagnostic END AS diagnostic
            FROM results WHERE ($3='' OR id='kube-check:' || $3) AND ($4='' OR outcome=$4)
            ORDER BY CASE outcome WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END,
                expires DESC,id LIMIT 51 OFFSET $5
        ) entry", &[&now,&actor,&id,&state,&offset(page)])?;
    Ok(Map::from_iter([
        ("checks".into(), json!(checks)),
        ("checkId".into(), json!(id)),
        ("checkState".into(), json!(state)),
        ("checkPage".into(), json!(page)),
        ("checkNext".into(), json!(next)),
    ]))
}
