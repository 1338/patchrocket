use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::*;

pub(crate) fn configure(
    db: &Transaction<'_>,
    form: &Form,
    remove: bool,
    actor: &str,
) -> Result<(), Error> {
    let (key, settings) = configuration(form, remove)?;
    let previous = raw_record(db, &key)?;
    let (settings, event) = configure_worker(
        &Read::Sqlite(db),
        previous.as_deref(),
        settings,
        form.worker_installation.as_deref(),
    )?;
    if let Some(data) = settings {
        db.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            params![key, data],
        )?;
    } else {
        db.execute("DELETE FROM operator_settings WHERE id=?1", [key])?;
    }
    if let Some(event) = event {
        db.execute("INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'registry_cleanup_worker',?2,?3,?4)",
            params![crate::connections::random_id()?, actor, crate::worker::now(), event.to_string()])?;
    }
    Ok(())
}

pub(crate) fn dashboard(db: &Connection, query: &HashMap<String, String>) -> Result<Value, Error> {
    dashboard_with(query, ViewStore::Sqlite(db))
}

pub(crate) fn mutate(
    db: &Transaction<'_>,
    action: &str,
    form: &Form,
    actor: &str,
) -> Result<String, Error> {
    mutate_with(MutationStore::Sqlite(db), action, form, actor)
}

pub(super) fn raw_record(db: &Connection, key: &str) -> Result<Option<String>, Error> {
    Ok(db
        .query_row(
            "SELECT data FROM operator_settings WHERE id=?1",
            [key],
            |row| row.get(0),
        )
        .optional()?)
}

pub(super) fn record(db: &Connection, key: &str) -> Result<Option<Value>, Error> {
    decode(raw_record(db, key)?)
}

fn decode(data: Option<String>) -> Result<Option<Value>, Error> {
    Ok(data.as_deref().map(serde_json::from_str).transpose()?)
}

pub(super) fn configurations(db: &Connection) -> Result<Vec<Value>, Error> {
    let mut query = db.prepare(
        "SELECT data FROM operator_settings WHERE id LIKE 'registry-cleanup-config:%'
        ORDER BY json_extract(data,'$.host'),id",
    )?;
    let records = query.query_map([], |row| row.get::<_, String>(0))?;
    records
        .map(|record| Ok(serde_json::from_str(&record?)?))
        .collect()
}

pub(super) fn history(
    db: &Connection,
    status: &str,
    exact: Option<&str>,
    search: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<Value>, Error> {
    let mut query = db.prepare("SELECT data FROM operator_settings
        WHERE id LIKE 'registry-cleanup-job:%' AND (?1='' OR json_extract(data,'$.status')=?1)
          AND CASE WHEN ?2 IS NOT NULL THEN id=?2 ELSE ?3='' OR instr(lower(
            coalesce(json_extract(data,'$.host'),'') || '/' || coalesce(json_extract(data,'$.repository'),'') ||
            '@' || coalesce(json_extract(data,'$.digest'),'')),lower(?3))>0 END
        ORDER BY json_extract(data,'$.created_at') DESC NULLS LAST,id LIMIT ?4 OFFSET ?5")?;
    let records = query.query_map(params![status, exact, search, limit, offset], |row| {
        row.get::<_, String>(0)
    })?;
    records
        .map(|record| Ok(serde_json::from_str(&record?)?))
        .collect()
}

pub(super) fn candidate(
    db: &Connection,
    asset: &str,
) -> Result<Result<Value, &'static str>, Error> {
    let data = decode(
        db.query_row(
            "SELECT data FROM assets WHERE id=?1 AND kind='image'",
            [asset],
            |row| row.get(0),
        )
        .optional()?,
    )?;
    candidate_with(data.as_ref(), asset, |digest| {
        Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM asset_links link
          JOIN assets image ON image.id=link.target_id AND image.kind='image'
          JOIN assets container ON container.id=link.source_id AND container.kind='container'
          WHERE link.kind='RUNS' AND CAST(json_extract(container.data,'$.running') AS TEXT) IN ('1','true')
          AND (image.id=?1 OR (instr(json_extract(image.data,'$.digest'),'@')>0
                    AND substr(json_extract(image.data,'$.digest'),instr(json_extract(image.data,'$.digest'),'@')+1)=?2)))",
        params![asset,digest], |row| row.get(0),
    )?)
    })
}

pub(super) fn transition(
    db: &Connection,
    key: &str,
    job: &Value,
    actor: &str,
) -> Result<(), Error> {
    let (kind, event) = transition_event(job, actor)?;
    let at = timestamp(db)?;
    db.execute(
        "UPDATE operator_settings SET data=?2 WHERE id=?1",
        params![key, job.to_string()],
    )?;
    let event_id = crate::connections::random_id()?;
    db.execute("INSERT INTO audit(id,change_id,kind,created_at,data) VALUES (?1,'registry-cleanup',?2,?3,?4)",
        params![event_id,kind,at,event.to_string()])?;
    Ok(())
}

pub(super) fn timestamp(db: &Connection) -> Result<String, Error> {
    Ok(db.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
        [],
        |row| row.get(0),
    )?)
}

pub(crate) fn process(
    db: &mut Connection,
    queue: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    use super::worker::{CHANGED, valid_approval};
    use rusqlite::TransactionBehavior::Immediate;

    let tx = db.transaction_with_behavior(Immediate)?;
    let entry = queue.payload["request"]
        .as_str()
        .filter(|id| request_id(id))
        .map(|id| format!("registry-cleanup-job:{id}"))
        .map(|key| Ok::<_, Error>(record(&tx, &key)?.map(|job| (key, job))))
        .transpose()?
        .flatten();
    let Some((key, mut job)) = entry.filter(|(_, job)| {
        job["token"].is_string()
            && job["token"] == queue.payload["token"]
            && matches!(job["status"].as_str(), Some("queued" | "running"))
    }) else {
        queue.complete(&tx, crate::worker::now())?;
        tx.commit()?;
        return Ok("superseded");
    };
    if job["status"] == "running" {
        return finish(
            tx,
            queue,
            &key,
            job,
            Err(
                "The previous cleanup was interrupted. Inspect the registry before requesting cleanup again.",
            ),
        );
    }
    if !queue.renew(&tx, crate::worker::now(), crate::worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    job["status"] = json!("running");
    transition(&tx, &key, &job, "worker")?;
    tx.commit()?;

    let prepared = preflight(db, &job, &queue.payload, queue.transport());
    let tx = db.transaction_with_behavior(Immediate)?;
    if !queue.renew(&tx, crate::worker::now(), crate::worker::LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    let outcome = match prepared {
        Ok((registry, checked_clusters)) => {
            let current = record(&tx, &key)?;
            let image = candidate(&tx, job["asset"].as_str().unwrap_or_default())?;
            if current.as_ref() != Some(&job)
                || !valid_approval(&job)
                || !MutationStore::Sqlite(&tx).matches_configuration(&job)?
                || !image.is_ok_and(|image| same_image(&image, &job))
                || clusters(&tx)? != checked_clusters
            {
                Err(CHANGED)
            } else {
                registry.delete_and_verify(job["digest"].as_str().unwrap_or_default())
            }
        }
        Err(error) => Err(error),
    };
    finish(tx, queue, &key, job, outcome)
}

pub(super) fn clusters(db: &Connection) -> Result<Vec<Value>, Error> {
    let mut query =
        db.prepare("SELECT data FROM inventory_connections WHERE kind='cluster' ORDER BY id")?;
    let rows = query.query_map([], |row| row.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
}

fn preflight(
    db: &Connection,
    job: &Value,
    payload: &Value,
    transport: &str,
) -> Result<(manifest::Registry, Vec<Value>), &'static str> {
    use super::worker::{CHANGED, check_registry, valid_approval};

    if !valid_approval(job)
        || !candidate(db, job["asset"].as_str().unwrap_or_default())
            .map_err(|_| CHANGED)?
            .is_ok_and(|image| same_image(&image, job))
    {
        return Err(CHANGED);
    }
    let key = config_id(job["host"].as_str().ok_or(CHANGED)?);
    let raw = raw_record(db, &key)
        .map_err(|_| CHANGED)?
        .filter(|raw| configuration_matches(raw, job))
        .ok_or(CHANGED)?;
    let settings: Value = serde_json::from_str(&raw).map_err(|_| CHANGED)?;
    let clusters = clusters(db).map_err(|_| "Could not load saved Kubernetes clusters.")?;
    if !route_matches(&settings, &clusters, job, payload, transport) {
        return Err("The cleanup worker or Kubernetes assignments changed after approval.");
    }
    let credential = settings["credential"].as_str().ok_or(CHANGED)?;
    let secret = crate::secrets::bundle(db, credential)
        .map_err(|_| "Could not load the managed registry cleanup credential.")?;
    let registry = check_registry(job, &settings, &secret, &clusters, |settings| {
        crate::kubernetes::discovery::cleanup::references_with(settings, |reference| {
            crate::secrets::bundle(db, reference)
        })
    })?;
    Ok((registry, clusters))
}

fn finish(
    tx: Transaction<'_>,
    queue: &crate::queue::ClaimedJob,
    key: &str,
    mut job: Value,
    outcome: Result<(), &'static str>,
) -> Result<&'static str, Error> {
    let now = crate::worker::now();
    let (saved, state, status, message) = match outcome {
        Ok(()) => (
            queue.complete(&tx, now)?,
            "verified",
            "complete",
            "Registry confirmed the exact artifact is absent.",
        ),
        Err(error) => (queue.fail(&tx, now, error)?, "failed", "failed", error),
    };
    if !saved {
        return Ok("lease_lost");
    }
    job["status"] = json!(state);
    job["result"] = json!(message);
    job["finished_at"] = json!(timestamp(&tx)?);
    transition(&tx, key, &job, "worker")?;
    tx.commit()?;
    Ok(status)
}
