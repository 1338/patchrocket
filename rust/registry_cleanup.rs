mod manifest;
pub(crate) mod sqlite;
mod worker;

pub(crate) use worker::{KIND, process};

use std::collections::HashMap;

use postgres::{Client, GenericClient, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    database::read::Connection as Read,
    secrets::{Error, valid_reference},
};

const STATUS: &[&str] = &[
    "awaiting_approval",
    "queued",
    "running",
    "verified",
    "failed",
    "cancelled",
];
const PAGE_SIZE: i64 = 25;

#[derive(Deserialize)]
pub(crate) struct Form {
    #[serde(default)]
    pub(crate) _token: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    credential: String,
    worker_installation: Option<String>,
    #[serde(default)]
    asset: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    digest: String,
    #[serde(default)]
    reviewed: String,
}

pub(crate) fn configure(
    tx: &mut Transaction<'_>,
    form: &Form,
    remove: bool,
    actor: &str,
) -> Result<(), Error> {
    let (id, settings) = configuration(form, remove)?;
    let previous: Option<String> = tx
        .query_opt(
            "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
            &[&id],
        )?
        .map(|row| row.try_get(0))
        .transpose()?;
    let (settings, event) = configure_worker(
        &Read::borrowed_transaction(tx),
        previous.as_deref(),
        settings,
        form.worker_installation.as_deref(),
    )?;
    if let Some(data) = settings {
        tx.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data", &[&id,&data])?;
    } else {
        tx.execute("DELETE FROM operator_settings WHERE id=$1", &[&id])?;
    }
    if let Some(event) = event {
        tx.execute("INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'registry_cleanup_worker',$2,$3,$4)",
            &[&crate::connections::random_id()?, &actor, &crate::worker::now(), &event.to_string()])?;
    }
    Ok(())
}

#[derive(Debug)]
struct PlacementError(&'static str);

impl std::fmt::Display for PlacementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for PlacementError {}

pub(crate) fn request_error(error: &Error) -> &'static str {
    error.downcast_ref::<PlacementError>().map_or(
        "The cleanup request could not be updated. Check its current state, registry settings, and runtime observations.",
        |error| error.0,
    )
}

fn configure_worker(
    db: &Read<'_>,
    previous: Option<&str>,
    mut settings: Option<Value>,
    selection: Option<&str>,
) -> Result<(Option<String>, Option<Value>), Error> {
    let previous: Value = previous
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_default();
    let before = previous["worker_installation"].as_str();
    let after = settings.as_ref().and_then(|_| match selection {
        Some(id) => (!id.is_empty()).then_some(id),
        None => before,
    });
    if let Some(worker) = after
        && before != after
        && !crate::queue::installations(db)?
            .iter()
            .any(|entry| entry["id"] == worker)
    {
        return Err(PlacementError("Choose a recently connected cleanup worker.").into());
    }
    if let Some(data) = &mut settings
        && let Some(worker) = after
    {
        data["worker_installation"] = json!(worker);
    }
    let event = (before != after).then(|| {
        json!({
            "host":settings.as_ref().unwrap_or(&previous)["host"],"before":before,"after":after,
        })
    });
    Ok((settings.map(|data| data.to_string()), event))
}

fn configuration(form: &Form, remove: bool) -> Result<(String, Option<Value>), Error> {
    let host = form.host.trim().to_ascii_lowercase();
    let (domain, port) = host.split_once(':').unwrap_or((&host, ""));
    if domain.len() > 253
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        || (host.contains(':')
            && (!port.bytes().all(|byte| byte.is_ascii_digit())
                || port.parse::<u16>().ok().is_none_or(|value| value == 0)))
    {
        return Err("Enter a valid registry host.".into());
    }
    let id = config_id(&host);
    if remove {
        return Ok((id, None));
    }
    let credential = form.credential.trim();
    if !matches!(form.provider.as_str(), "harbor" | "oci") || !valid_reference(credential) {
        return Err("Choose a supported registry API and managed cleanup credential.".into());
    }
    let data = json!({"host":host,"provider":form.provider,"credential":credential});
    Ok((id, Some(data)))
}

pub(crate) fn dashboard(db: &mut Client, query: &HashMap<String, String>) -> Result<Value, Error> {
    dashboard_with(query, ViewStore::Postgres(db))
}

enum ViewStore<'a> {
    Postgres(&'a mut Client),
    Sqlite(&'a rusqlite::Connection),
}

fn dashboard_with(
    query: &HashMap<String, String>,
    mut store: ViewStore<'_>,
) -> Result<Value, Error> {
    let search = query
        .get("cleanup_q")
        .map(|search| search.trim())
        .filter(|search| search.len() <= 512)
        .unwrap_or_default();
    let status = query
        .get("cleanup_state")
        .map(String::as_str)
        .filter(|state| STATUS.contains(state))
        .unwrap_or_default();
    let page = query
        .get("cleanup_page")
        .and_then(|page| page.parse::<i64>().ok())
        .unwrap_or(1)
        .clamp(1, 100_000);
    let request = query.get("request").filter(|request| request_id(request));
    let offset = (page - 1) * PAGE_SIZE;
    let limit = PAGE_SIZE + 1;
    let exact = request_id(&search.to_ascii_lowercase())
        .then(|| format!("registry-cleanup-job:{}", search.to_ascii_lowercase()));
    let mut history = match &mut store {
        ViewStore::Postgres(db) => db.query(
        "SELECT data FROM operator_settings
        WHERE id LIKE 'registry-cleanup-job:%' AND ($1 = '' OR data::jsonb->>'status' = $1)
          AND CASE WHEN $2::text IS NOT NULL THEN id=$2 ELSE
            $3 = '' OR strpos(lower(concat(data::jsonb->>'host', '/', data::jsonb->>'repository', '@', data::jsonb->>'digest')),lower($3)) > 0 END
        ORDER BY data::jsonb->>'created_at' DESC NULLS LAST,id LIMIT $4 OFFSET $5",
        &[&status,&exact,&search,&limit,&offset],
    )?.into_iter().map(read_record).collect::<Result<Vec<_>,_>>()?,

        ViewStore::Sqlite(db) => sqlite::history(db, status, exact.as_deref(), search, limit, offset)?,
    };
    let next = history.len() > PAGE_SIZE as usize;
    history.truncate(PAGE_SIZE as usize);
    let history: Vec<_> = history
        .into_iter()
        .map(|job| {
            json!({
                "id":job["id"],"host":job["host"],"repository":job["repository"],
                "digest":job["digest"],"status":job["status"],"created_at":job["created_at"]
            })
        })
        .collect();
    let configuration = match &mut store {
        ViewStore::Postgres(db) => db.query(
          "SELECT data FROM operator_settings WHERE id LIKE 'registry-cleanup-config:%' ORDER BY data::jsonb->>'host',id", &[],
        )?.into_iter().map(read_record).collect::<Result<Vec<_>,_>>()?,
        ViewStore::Sqlite(db) => sqlite::configurations(db)?,
    };
    let workers = match &mut store {
        ViewStore::Postgres(db) => crate::queue::installations(&Read::borrowed_postgres(db))?,
        ViewStore::Sqlite(db) => crate::queue::installations(&Read::Sqlite(db))?,
    };
    let job = request
        .map(|id| store.record(&format!("registry-cleanup-job:{id}")))
        .transpose()?
        .flatten();
    let job = job.map(|mut job| {
        if let Some(fields) = job.as_object_mut() {
            fields.remove("token");
            fields.remove("configuration");
        }
        job
    });
    let asset = query
        .get("asset")
        .filter(|asset| crate::server::asset_id(asset));
    let from = query.get("from").filter(|from| {
        from.strip_prefix("/findings/")
            .is_some_and(crate::server::asset_id)
    });
    let (candidate, error) = if let Some(asset) = asset.filter(|_| request.is_none()) {
        let candidate = match &mut store {
            ViewStore::Postgres(db) => candidate(*db, asset)?,
            ViewStore::Sqlite(db) => sqlite::candidate(db, asset)?,
        };
        match candidate {
            Ok(mut image) => {
                let key = request_key(&image);
                image["request"] = store
                    .record(&key)?
                    .map(|job| json!({"id":job["id"],"status":job["status"]}))
                    .unwrap_or_default();
                (image, None)
            }
            Err(error) => (Value::Null, Some(error)),
        }
    } else {
        (Value::Null, None)
    };
    let mut context = json!({"cleanup_q":search,"cleanup_state":status,"cleanup_page":page});
    if let Some(asset) = asset {
        context["asset"] = json!(asset);
    }
    if let Some(from) = from {
        context["from"] = json!(from);
    }
    Ok(json!({
        "configuration": configuration,
        "workers": workers,
        "requestId": request,
        "job": job,
        "history": {"rows":history,"next":next,"page":page},
        "context": context,
        "candidate": candidate,
        "error": error,
        "native": true
    }))
}

impl ViewStore<'_> {
    fn record(&mut self, key: &str) -> Result<Option<Value>, Error> {
        match self {
            Self::Postgres(db) => db
                .query_opt("SELECT data FROM operator_settings WHERE id=$1", &[&key])?
                .map(read_record)
                .transpose(),
            Self::Sqlite(db) => sqlite::record(db, key),
        }
    }
}

fn request_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn read_record(row: postgres::Row) -> Result<Value, Error> {
    Ok(serde_json::from_str(row.try_get(0)?)?)
}

fn config_id(host: &str) -> String {
    format!(
        "registry-cleanup-config:{}",
        &format!("{:x}", Sha256::digest(host.as_bytes()))[..32]
    )
}

fn request_key(image: &Value) -> String {
    let identity = format!(
        "{}/{}@{}",
        image["host"].as_str().unwrap_or_default(),
        image["repository"].as_str().unwrap_or_default(),
        image["digest"].as_str().unwrap_or_default()
    );
    format!(
        "registry-cleanup-job:{}",
        &format!("{:x}", Sha256::digest(identity.as_bytes()))[..32]
    )
}

fn candidate(
    db: &mut impl GenericClient,
    asset: &str,
) -> Result<Result<Value, &'static str>, Error> {
    let row = db.query_opt(
        "SELECT data FROM assets WHERE id=$1 AND kind='image'",
        &[&asset],
    )?;
    let data = row.map(read_record).transpose()?;
    candidate_with(data.as_ref(), asset, |digest| {
        Ok(db
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM asset_links link
          JOIN assets image ON image.id=link.target_id AND image.kind='image'
          JOIN assets container ON container.id=link.source_id AND container.kind='container'
          WHERE link.kind='RUNS' AND container.data::jsonb->>'running' IN ('1','true')
          AND (image.id=$1 OR split_part(image.data::jsonb->>'digest','@',2)=$2))",
                &[&asset, &digest],
            )?
            .try_get(0)?)
    })
}

fn candidate_with(
    data: Option<&Value>,
    asset: &str,
    running: impl FnOnce(&str) -> Result<bool, Error>,
) -> Result<Result<Value, &'static str>, Error> {
    const INVALID: &str = "Choose a registry image with an exact SHA-256 digest.";
    let Some(data) = data else {
        return Ok(Err(INVALID));
    };
    let Some(reference) = data["digest"].as_str() else {
        return Ok(Err(INVALID));
    };
    let Some((image, digest)) = reference.rsplit_once('@') else {
        return Ok(Err(INVALID));
    };
    let Some((host, path)) = image.split_once('/') else {
        return Ok(Err(INVALID));
    };
    let repository = if let Some((path, tag)) = path.rsplit_once(':') {
        if tag.is_empty()
            || !tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return Ok(Err(INVALID));
        }
        path
    } else {
        path
    };
    let canonical = format!("{host}/{repository}@{digest}");
    if crate::registry_scan::validate(&canonical, "linux/amd64").is_err() {
        return Ok(Err(INVALID));
    }

    if running(digest)? {
        return Ok(Err(
            "PatchRocket has observed this digest in a running container.",
        ));
    }
    Ok(Ok(
        json!({"asset":asset,"host":host,"repository":repository,"digest":digest}),
    ))
}

pub(crate) fn mutate(
    tx: &mut Transaction<'_>,
    action: &str,
    form: &Form,
    actor: &str,
) -> Result<String, Error> {
    mutate_with(MutationStore::Postgres(tx), action, form, actor)
}

enum MutationStore<'a, 'tx> {
    Postgres(&'a mut Transaction<'tx>),
    Sqlite(&'a rusqlite::Connection),
}

fn mutate_with(
    mut store: MutationStore<'_, '_>,
    action: &str,
    form: &Form,
    actor: &str,
) -> Result<String, Error> {
    let (key, job) = if action == "propose" {
        if !crate::server::asset_id(&form.asset) {
            return Err("Choose a saved registry image.".into());
        }
        let mut job = store.candidate(&form.asset)??;
        let config_key = config_id(job["host"].as_str().ok_or("Registry host missing.")?);
        let raw = store
            .lock_record(&config_key, true)?
            .ok_or("Configure cleanup for this registry first.")?;
        let settings: Value = serde_json::from_str(&raw)?;
        if settings["provider"] == "harbor"
            && !job["repository"]
                .as_str()
                .is_some_and(|path| path.contains('/'))
        {
            return Err("A Harbor artifact needs a project and repository.".into());
        }
        let key = request_key(&job);
        let prior = store.reserve(&key)?;
        if !prior["status"].is_null()
            && !matches!(prior["status"].as_str(), Some("failed" | "cancelled"))
        {
            return Err("A cleanup request already exists for this artifact.".into());
        }
        job["status"] = json!("awaiting_approval");
        job["id"] = json!(key.strip_prefix("registry-cleanup-job:"));
        job["actor"] = json!(actor);
        job["provider"] = settings["provider"].clone();
        job["configuration"] = json!(format!("{:x}", Sha256::digest(raw.as_bytes())));
        job["created_at"] = json!(store.timestamp()?);
        (key, job)
    } else if matches!(action, "approve" | "cancel") && request_id(&form.id) {
        let key = format!("registry-cleanup-job:{}", form.id);
        let raw = store
            .lock_record(&key, false)?
            .ok_or("Cleanup request unavailable.")?;
        let mut job: Value = serde_json::from_str(&raw)?;
        if action == "approve" {
            if job["status"] != "awaiting_approval"
                || job["digest"] != form.digest
                || form.reviewed != "1"
            {
                return Err(
                    "Confirm the exact digest and review deployment and rollback references."
                        .into(),
                );
            }
            let image =
                store.candidate(job["asset"].as_str().ok_or("Cleanup asset unavailable.")?)??;
            if !same_image(&image, &job) || !store.matches_configuration(&job)? {
                return Err("The artifact or cleanup configuration changed.".into());
            }
            let config_key = config_id(job["host"].as_str().ok_or("Registry host missing.")?);
            let settings: Value = serde_json::from_str(
                &store
                    .lock_record(&config_key, true)?
                    .ok_or("Configure cleanup for this registry first.")?,
            )?;
            let clusters = store.clusters()?;
            let worker = cleanup_worker(&settings, &clusters).map_err(PlacementError)?;
            let token = crate::connections::random_id()?;
            let at = crate::worker::now();
            let payload = json!({"request":form.id,"token":token,"worker_installation":worker});
            store.enqueue(&crate::queue::repository_queue(worker), &payload, at)?;
            job["worker_installation"] = json!(worker);
            job["status"] = json!("queued");
            job["approved_at"] = json!(at);
            job["approved_by"] = json!(actor);
            job["token"] = json!(token);
        } else {
            if !matches!(job["status"].as_str(), Some("awaiting_approval" | "queued")) {
                return Err("Only a pending cleanup can be cancelled.".into());
            }
            job["status"] = json!("cancelled");
            job["finished_at"] = json!(store.timestamp()?);
        }
        (key, job)
    } else {
        return Err("Choose a cleanup request.".into());
    };
    let id = job["id"]
        .as_str()
        .filter(|id| request_id(id))
        .ok_or("Invalid cleanup request.")?
        .to_owned();
    store.transition(&key, &job, actor)?;
    Ok(id)
}

impl MutationStore<'_, '_> {
    fn candidate(&mut self, asset: &str) -> Result<Result<Value, &'static str>, Error> {
        match self {
            Self::Postgres(tx) => candidate(*tx, asset),
            Self::Sqlite(db) => sqlite::candidate(db, asset),
        }
    }

    fn lock_record(&mut self, key: &str, shared: bool) -> Result<Option<String>, Error> {
        match self {
            Self::Postgres(tx) => {
                let sql = if shared {
                    "SELECT data FROM operator_settings WHERE id=$1 FOR SHARE"
                } else {
                    "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE"
                };
                Ok(tx
                    .query_opt(sql, &[&key])?
                    .map(|row| row.try_get(0))
                    .transpose()?)
            }
            Self::Sqlite(db) => sqlite::raw_record(db, key),
        }
    }

    fn reserve(&mut self, key: &str) -> Result<Value, Error> {
        let sql =
            "INSERT INTO operator_settings(id,data) VALUES ($1,'{}') ON CONFLICT(id) DO NOTHING";
        match self {
            Self::Postgres(tx) => tx.execute(sql, &[&key])?,
            Self::Sqlite(db) => db.execute(sql, [key])? as u64,
        };
        let raw = self
            .lock_record(key, false)?
            .ok_or("Cleanup request unavailable.")?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn matches_configuration(&mut self, job: &Value) -> Result<bool, Error> {
        let key = config_id(job["host"].as_str().ok_or("Registry host missing.")?);
        Ok(self
            .lock_record(&key, true)?
            .is_some_and(|raw| configuration_matches(&raw, job)))
    }

    fn clusters(&mut self) -> Result<Vec<Value>, Error> {
        match self {
            Self::Postgres(tx) => worker::clusters(*tx, true),
            Self::Sqlite(db) => sqlite::clusters(db),
        }
    }

    fn enqueue(&mut self, transport: &str, payload: &Value, at: i64) -> Result<(), Error> {
        match self {
            Self::Postgres(tx) => {
                crate::queue::enqueue_postgres(tx, transport, KIND, &payload.to_string(), at)?;
            }
            Self::Sqlite(db) => {
                crate::queue::enqueue(db, transport, KIND, payload, at)?;
            }
        }
        Ok(())
    }

    fn timestamp(&mut self) -> Result<String, Error> {
        match self {
            Self::Postgres(tx) => timestamp(*tx),
            Self::Sqlite(db) => sqlite::timestamp(db),
        }
    }

    fn transition(&mut self, key: &str, job: &Value, actor: &str) -> Result<(), Error> {
        match self {
            Self::Postgres(tx) => transition(tx, key, job, actor),
            Self::Sqlite(db) => sqlite::transition(db, key, job, actor),
        }
    }
}

fn cleanup_worker<'a>(
    settings: &'a Value,
    clusters: &'a [Value],
) -> Result<Option<&'a str>, &'static str> {
    let mut assignments = std::iter::once(settings)
        .chain(clusters)
        .filter_map(|data| data["worker_installation"].as_str());
    let selected = assignments.next();
    if selected.is_some_and(|worker| assignments.any(|other| other != worker)) {
        return Err(
            "Cleanup requires one worker that can reach the registry and all saved Kubernetes clusters. Review their worker assignments.",
        );
    }
    Ok(selected)
}

fn route_matches(
    settings: &Value,
    clusters: &[Value],
    job: &Value,
    payload: &Value,
    transport: &str,
) -> bool {
    cleanup_worker(settings, clusters).is_ok_and(|worker| {
        worker == job["worker_installation"].as_str()
            && job["worker_installation"] == payload["worker_installation"]
            && crate::queue::repository_queue(worker) == transport
    })
}

fn configuration_matches(raw: &str, job: &Value) -> bool {
    job["configuration"] == format!("{:x}", Sha256::digest(raw.as_bytes()))
}

fn same_image(image: &Value, job: &Value) -> bool {
    ["host", "repository", "digest"]
        .iter()
        .all(|field| image[field] == job[field])
}

fn checked_configuration(db: &mut impl GenericClient, job: &Value) -> Result<Option<Value>, Error> {
    let key = config_id(job["host"].as_str().ok_or("Registry host missing.")?);
    let Some(row) = db.query_opt(
        "SELECT data FROM operator_settings WHERE id=$1 FOR SHARE",
        &[&key],
    )?
    else {
        return Ok(None);
    };
    let raw: &str = row.try_get(0)?;
    if !configuration_matches(raw, job) {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(raw)?))
}

fn matches_configuration(db: &mut impl GenericClient, job: &Value) -> Result<bool, Error> {
    Ok(checked_configuration(db, job)?.is_some())
}

fn transition(tx: &mut Transaction<'_>, key: &str, job: &Value, actor: &str) -> Result<(), Error> {
    let (kind, event) = transition_event(job, actor)?;
    let at = timestamp(tx)?;
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&key, &job.to_string()],
    )?;
    let event_id = crate::connections::random_id()?;
    tx.execute("INSERT INTO audit(id,change_id,kind,created_at,data) VALUES ($1,'registry-cleanup',$2,$3,$4)",
        &[&event_id,&kind,&at,&event.to_string()])?;
    Ok(())
}

fn transition_event(job: &Value, actor: &str) -> Result<(String, Value), Error> {
    let kind = format!(
        "registry_cleanup.{}",
        job["status"].as_str().ok_or("Invalid cleanup status.")?
    );
    let event = json!({"id":job["id"],"host":job["host"],"repository":job["repository"],
        "digest":job["digest"],"actor":actor,"result":job["result"],"worker_installation":job["worker_installation"]});
    Ok((kind, event))
}

fn timestamp(db: &mut impl GenericClient) -> Result<String, Error> {
    Ok(db.query_one("SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'", &[])?.try_get(0)?)
}

#[cfg(test)]
mod placement_tests {
    use super::*;

    #[test]
    fn cleanup_requires_one_worker_to_cover_all_saved_clusters() {
        let registry = json!({"worker_installation":"registry-worker"});
        let unassigned = json!({});
        let matching = json!({"worker_installation":"registry-worker"});
        let other = json!({"worker_installation":"other-worker"});
        let approved = json!({"worker_installation":"registry-worker"});
        assert_eq!(
            cleanup_worker(&registry, std::slice::from_ref(&matching)),
            Ok(Some("registry-worker"))
        );
        assert_eq!(
            cleanup_worker(&unassigned, std::slice::from_ref(&other)),
            Ok(Some("other-worker"))
        );
        assert!(cleanup_worker(&registry, std::slice::from_ref(&other)).is_err());
        assert!(!route_matches(
            &registry,
            &[other],
            &approved,
            &approved,
            "worker-installation:registry-worker"
        ));
        assert!(!route_matches(
            &registry,
            std::slice::from_ref(&matching),
            &approved,
            &approved,
            "jobs"
        ));
        assert!(route_matches(
            &registry,
            &[matching],
            &approved,
            &approved,
            "worker-installation:registry-worker"
        ));
        assert!(route_matches(
            &unassigned,
            &[],
            &unassigned,
            &unassigned,
            "jobs"
        ));
    }
}
