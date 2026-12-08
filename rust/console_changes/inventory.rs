mod kube;
mod repository;
mod ssh;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    cluster_settings, connections, docker_inventory, linux_hosts, registry_settings,
    repository_links,
};

const USAGE: &str = "usage: patchrocket inventory [--postgres DSN_FILE | --sqlite DATABASE_PATH] list [ASSET_ID] | connections | repository PATH [OPTIONS] | discover CONNECTION_ID | scan-connection CONNECTION_ID | scan ASSET_ID | scan-image REFERENCE [--context NAME] | scan-registry PIN [--platform PLATFORM] [--repository ID] | scan-observed IMAGE_ID [--platform PLATFORM] | scan-running --registry HOST [--registry HOST ...] [--scope SCOPE] [--platform PLATFORM] [--refresh] | link-repository ASSET_ID --repository ID [--relationship built-from|source|deployment] | kubernetes CONTEXT [--namespace NAMESPACE] [--credential REF] [--repository ID] | kubernetes-all CONTEXT [--credential REF] | kubernetes-refresh | docker [--context NAME] [--label FILTER] [--repository ID] | linux-ssh TARGET [--credential REF] [--port PORT] | scan-linux-ssh TARGET [--credential REF] [--port PORT] | docker-ssh TARGET [--credential REF] [--port PORT] | linux | linux-import HOST --snapshot FILE";

pub(super) fn run(
    store: &mut Store,
    action: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<(), Error> {
    let result = match (action, args) {
        ("list", []) => list(store, None)?,
        ("list", [id]) if server::asset_id(id) => list(store, Some(id))?,
        ("connections", []) => json!(store.read().query(
            "SELECT id,kind,name FROM inventory_connections ORDER BY kind,lower(name),id",
            &[],
            |row| row.object(),
        )?),
        ("repository", [target, flags @ ..]) => repository::register(store, target, flags)?,
        ("discover" | "scan-connection", [id]) if valid_connection(id) => {
            let action = if action == "discover" {
                "discover"
            } else {
                "scan"
            };
            queue_connection(store, id, action)?
        }
        ("scan", [id]) if server::asset_id(id) => queue_asset_scan(store, id, &json!({}))?,
        ("scan-registry", [reference, flags @ ..]) => {
            let [platform, repository] =
                named_options(flags, ["--platform", "--repository"], USAGE)?;
            if !repository.is_empty() && !server::asset_id(repository) {
                return Err("Choose a registered repository ID.".into());
            }
            register_registry(store, reference, scan_platform(platform), repository)?
        }
        ("scan-image", [reference, flags @ ..]) => {
            let [context] = named_options(flags, ["--context"], USAGE)?;
            register_docker(store, reference, context)?
        }
        ("scan-observed", [id, flags @ ..]) if server::asset_id(id) => {
            let [platform] = named_options(flags, ["--platform"], USAGE)?;
            queue_asset_scan(store, id, &json!({"platform":scan_platform(platform)}))?
        }
        ("scan-running", flags) => scan_running(store, flags)?,
        ("link-repository", [id, flags @ ..]) if server::asset_id(id) => {
            let [repository, relationship] =
                named_options(flags, ["--repository", "--relationship"], USAGE)?;
            if !server::asset_id(repository) {
                return Err("Choose a registered repository ID.".into());
            }
            let relationship = if relationship.is_empty() {
                "built-from"
            } else {
                relationship
            };
            link_repository(store, id, repository, relationship)?
        }
        ("kubernetes" | "kubernetes-all", [context, flags @ ..]) => {
            kube::discover(store, action, context, flags)?
        }
        ("kubernetes-refresh", []) => kube::refresh(store)?,
        ("docker", flags) => discover_docker(store, flags)?,
        ("linux-ssh" | "scan-linux-ssh" | "docker-ssh", [target, flags @ ..]) => {
            ssh::run(store, action, target, flags)?
        }
        ("linux", []) => record_host(store, linux_hosts::local_snapshot()?)?,
        ("linux-import", [host, flags @ ..]) => {
            let [file] = required_options(flags, ["--snapshot"], USAGE)?;
            record_host(store, linux_hosts::import_snapshot(host, Path::new(file))?)?
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(output, "{result}")?;
    Ok(())
}

fn discover_docker(store: &mut Store, flags: &[String]) -> Result<Value, Error> {
    let [context, label, repository] =
        named_options(flags, ["--context", "--label", "--repository"], USAGE)?;
    if !repository.is_empty() && !server::asset_id(repository) {
        return Err("Choose a registered repository ID.".into());
    }
    let snapshot = docker_inventory::collect(
        &json!({"context":context,"target":label,"repository":repository}),
    )?;
    let at = observation_time()?;
    let (host, containers) = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let result = docker_inventory::record_sqlite(&tx, snapshot, &at)?;
            tx.commit()?;
            result
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let result = docker_inventory::record(&mut tx, snapshot, &at)?;
            tx.commit()?;
            result
        }
    };
    Ok(json!({"host":host,"containers":containers}))
}

fn register_registry(
    store: &mut Store,
    reference: &str,
    platform: &str,
    repository: &str,
) -> Result<Value, Error> {
    let settings = json!({"target":reference,"platform":platform,"repository":repository});
    let at = observation_time()?;
    let request = json!({"reference":reference,"platform":platform});
    let (id, job) = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = crate::registry_scan::register(&tx, &settings, &at)?;
            let job = crate::asset_schedules::queue_once(&tx, &id, &request)?;
            tx.commit()?;
            (id, job)
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let id = crate::registry_scan::register_postgres(&mut tx, &settings, &at)?;
            let job = crate::asset_schedules::postgres::queue_once(&mut tx, &id, &request)?;
            tx.commit()?;
            (id, job)
        }
    };
    Ok(asset_scan_result(&id, job))
}

fn register_docker(store: &mut Store, reference: &str, context: &str) -> Result<Value, Error> {
    let context = if context.is_empty() {
        deployment::rollout::current_context()?
    } else {
        context.to_owned()
    };
    let host = deployment::docker_host_in(Some(&context))?;
    let image = deployment::inspect_image(reference, &host)?;
    let id = format!("{:x}", Sha256::digest(format!("image/{}", image.digest)));
    let fields = json!({"digest":image.digest,"reference":reference,"repo_digests":image.repo_digests,"docker_context":context});
    let at = observation_time()?;
    let request = json!({"docker_context":context});
    let job = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            crate::registry_scan::upsert_asset(&tx, &id, "image", reference, &at, fields)?;
            let job = crate::asset_schedules::queue_once(&tx, &id, &request)?;
            tx.commit()?;
            job
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            crate::registry_scan::upsert_asset_postgres(
                &mut tx, &id, "image", reference, &at, fields,
            )?;
            let job = crate::asset_schedules::postgres::queue_once(&mut tx, &id, &request)?;
            tx.commit()?;
            job
        }
    };
    Ok(asset_scan_result(&id, job))
}

fn observation_time() -> Result<String, Error> {
    Ok(chrono::DateTime::from_timestamp(worker::now(), 0)
        .ok_or("Invalid inventory observation time.")?
        .to_rfc3339())
}

fn asset_scan_result(id: &str, job: Option<i64>) -> Value {
    json!({"id":id,"status":if job.is_some() {"queued"} else {"pending"},"job":job})
}

fn scan_platform(value: &str) -> &str {
    if value.is_empty() {
        "linux/amd64"
    } else {
        value
    }
}

fn queue_asset_scan(store: &mut Store, id: &str, request: &Value) -> Result<Value, Error> {
    let job = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let job = crate::asset_schedules::queue_once(&tx, id, request)?;
            tx.commit()?;
            job
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let job = crate::asset_schedules::postgres::queue_once(&mut tx, id, request)?;
            tx.commit()?;
            job
        }
    };
    Ok(asset_scan_result(id, job))
}

fn scan_running(store: &mut Store, flags: &[String]) -> Result<Value, Error> {
    use crate::{asset_schedules::registry_reference, registry_scan};

    let mut registries = std::collections::BTreeSet::new();
    let mut scope = None;
    let mut platform = None;
    let mut refresh = false;
    for (name, value) in options(flags)? {
        match (name, value) {
            ("--registry", Some(host)) if registry_scan::credential_host(host) => {
                registries.insert(host);
            }
            ("--scope", Some(value))
                if scope.is_none() && !value.is_empty() && !value.chars().any(char::is_control) =>
            {
                scope = Some(value)
            }
            ("--platform", Some(value)) if platform.is_none() && !value.is_empty() => {
                platform = Some(value)
            }
            ("--refresh", None) if !refresh => refresh = true,
            _ => return Err(USAGE.into()),
        }
    }
    if registries.is_empty() {
        return Err("Explicitly select one or more registry hosts.".into());
    }
    let platform = scan_platform(platform.unwrap_or_default());
    if registry_scan::platform_parts(platform).is_none() {
        return Err("Supply a supported Linux platform.".into());
    }
    let scope = scope.unwrap_or_default();
    let images: Vec<(String, String)> = store.read().query(
        "SELECT a.id,a.data FROM assets a WHERE a.kind='image' AND EXISTS(
         SELECT 1 FROM asset_links l JOIN assets c ON c.id=l.source_id AND c.kind='container'
         WHERE l.target_id=a.id AND l.kind='RUNS' AND CAST(json_extract(c.data, '$.running') AS TEXT) IN ('1','true')
           AND (?='' OR json_extract(c.data, '$.scope')=?))
         ORDER BY a.id",
        &[&scope, &scope],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut results = Vec::new();
    for (id, raw) in images {
        let asset: Value = serde_json::from_str(&raw)?;
        if !refresh
            && asset["scan_source"]
                .as_str()
                .is_some_and(|source| !source.is_empty())
            && asset["scan_outcome"] != "failed"
        {
            continue;
        }
        let Some(reference) = registry_reference(&asset) else {
            continue;
        };
        let Some((host, _)) = reference.split_once('/') else {
            continue;
        };
        if !registries.contains(host) {
            continue;
        }
        let request = json!({"platform":platform,"reference":reference});
        results.push(queue_asset_scan(store, &id, &request)?);
    }
    Ok(json!(results))
}

fn record_host(store: &mut Store, asset: worker::Discovery) -> Result<Value, Error> {
    let observed = observation_time()?;
    match store {
        Store::Sqlite(db) => linux_hosts::record_sqlite(db, &asset, &observed)?,
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            linux_hosts::record(&mut tx, &asset, &observed)?;
            tx.commit()?;
        }
    }
    Ok(json!({"id":asset.id,"name":asset.name}))
}

fn valid_connection(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn list(store: &mut Store, id: Option<&str>) -> Result<Value, Error> {
    let db = store.read();
    let assets = match id {
        Some(id) => db.query(
            "SELECT id,kind,name,observed_at FROM assets WHERE id=?",
            &[&id],
            |row| row.object(),
        )?,
        None => db.query(
            "SELECT id,kind,name,observed_at FROM assets ORDER BY kind,lower(name),id",
            &[],
            |row| row.object(),
        )?,
    };
    if id.is_some() && assets.is_empty() {
        return Err("Choose a recorded asset ID.".into());
    }
    let findings = db.query(
        "SELECT id,asset_id,source,last_seen,json_extract(data, '$.advisory') AS advisory,
         json_extract(data, '$.package') AS package FROM findings
         WHERE active=1 AND (?='' OR asset_id=?) ORDER BY last_seen,id",
        &[&id.unwrap_or_default(), &id.unwrap_or_default()],
        |row| row.object(),
    )?;
    Ok(json!({"assets":assets,"findings":findings}))
}

fn link_repository(
    store: &mut Store,
    id: &str,
    repository: &str,
    relationship: &str,
) -> Result<Value, Error> {
    let form = repository_links::Form {
        asset: id.into(),
        repository: repository.into(),
        relationship: relationship.into(),
        _token: String::new(),
    };
    let destination = match store {
        Store::Sqlite(db) => repository_links::save(db, &form)?,
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let destination = repository_links::save_postgres(&mut tx, &form)?;
            tx.commit()?;
            destination
        }
    }
    .ok_or("Choose an eligible asset and a registered source repository.")?;
    Ok(json!({"asset":id,"repository":repository,"relationship":relationship,"url":destination}))
}

pub(crate) fn queue_connection(store: &mut Store, id: &str, action: &str) -> Result<Value, Error> {
    let kind: String = store
        .read()
        .one(
            "SELECT kind FROM inventory_connections WHERE id=?",
            &[&id],
            |row| row.get(0),
        )?
        .ok_or("Choose a saved inventory connection.")?;
    let status = match store {
        Store::Sqlite(db) => queue_sqlite(db, id, action, &kind)?,
        Store::Postgres(db) => queue_postgres(db, id, action, &kind)?,
    };
    match status {
        "queued" | "scan-queued" | "pending" => {
            Ok(json!({"id":id,"kind":kind,"operation":action,"status":status}))
        }
        "scan-unavailable" => Err("Discover the repository before scanning.".into()),
        _ => Err("Choose a saved connection that supports the requested action.".into()),
    }
}

fn queue_sqlite(
    db: &mut Connection,
    id: &str,
    action: &str,
    kind: &str,
) -> Result<&'static str, Error> {
    match (kind, action) {
        ("repository", "discover" | "scan") => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let raw: String = tx.query_row(
                "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
                [id],
                |row| row.get(0),
            )?;
            let status =
                connections::queue_repository(&tx, id, action, &serde_json::from_str(&raw)?)?;
            tx.commit()?;
            Ok(status)
        }
        ("registry", "scan") => {
            registry_settings::save(db, &registry_form(id, action))?;
            Ok("scan-queued")
        }
        ("cluster", "discover" | "scan" | "delivery" | "argo") => {
            let action = if action == "argo" { "delivery" } else { action };
            cluster_settings::save(db, &cluster_form(id, action))?;
            Ok("queued")
        }
        ("docker", "discover") => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            docker_inventory::save_sqlite(
                &tx,
                &docker_inventory::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
            )?;
            tx.commit()?;
            Ok("queued")
        }
        ("vm", "discover" | "scan" | "docker" | "delivery") => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            linux_hosts::save_sqlite(
                &tx,
                &linux_hosts::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
                "discover",
            )?;
            tx.commit()?;
            Ok(if action == "scan" {
                "scan-queued"
            } else {
                "queued"
            })
        }
        _ => Err("Choose a saved connection that supports this operation.".into()),
    }
}

fn queue_postgres(
    db: &mut Client,
    id: &str,
    action: &str,
    kind: &str,
) -> Result<&'static str, Error> {
    let mut tx = db.transaction()?;
    let status = match (kind, action) {
        ("repository", "discover" | "scan") => {
            postgres_worker::save_setting(
                &mut tx,
                &postgres_worker::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
            )?
            .0
        }
        ("registry", "scan") => {
            registry_settings::save_postgres(&mut tx, &registry_form(id, action))?;
            "scan-queued"
        }
        ("cluster", "discover" | "delivery" | "argo" | "scan") => {
            let action = if action == "argo" { "delivery" } else { action };
            cluster_settings::save_postgres(&mut tx, &cluster_form(id, action))?;
            "queued"
        }
        ("docker", "discover") => {
            docker_inventory::save(
                &mut tx,
                &docker_inventory::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
            )?;
            "queued"
        }
        ("vm", "discover" | "scan" | "delivery" | "docker") => {
            linux_hosts::save(
                &mut tx,
                &linux_hosts::Form {
                    id: id.into(),
                    action: action.into(),
                    ..Default::default()
                },
            )?;
            if action == "scan" {
                "scan-queued"
            } else {
                "queued"
            }
        }
        _ => return Err("Choose a saved connection that supports the requested action.".into()),
    };
    tx.commit()?;
    Ok(status)
}

fn cluster_form(id: &str, action: &str) -> cluster_settings::Form {
    cluster_settings::Form {
        id: id.into(),
        action: action.into(),
        ..Default::default()
    }
}

fn registry_form(id: &str, action: &str) -> registry_settings::Form {
    registry_settings::Form {
        id: id.into(),
        action: action.into(),
        ..Default::default()
    }
}
