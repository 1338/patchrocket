use postgres::{Client, Transaction};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    cluster_settings,
    database::read::{Connection, Error},
    jenkins_settings, linux_hosts, registry_settings, secrets,
};

#[derive(Deserialize)]
pub(crate) struct Form {
    #[serde(default)]
    pub(crate) _token: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    candidate: String,
    #[serde(default)]
    connection: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    reference: String,
    #[serde(default)]
    cluster: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    port: String,
}

impl Form {
    pub(crate) fn destination(&self) -> &'static str {
        match self.action.as_str() {
            "save-jenkins" | "remove-jenkins" => "/settings/delivery-discovery#jenkins-credentials",
            _ => super::PATH,
        }
    }
}

pub(super) fn dashboard(db: &mut Client, reports: Vec<Value>) -> Result<Value, Error> {
    let cluster_settings = cluster_settings::data_postgres(db, None)?;
    dashboard_data(
        &Connection::borrowed_postgres(db),
        reports,
        cluster_settings,
    )
}

pub(super) fn dashboard_sqlite(db: &Connection<'_>, reports: Vec<Value>) -> Result<Value, Error> {
    let Connection::Sqlite(connection) = db else {
        return Err("SQLite store unavailable.".into());
    };
    dashboard_data(db, reports, cluster_settings::data(connection, None)?)
}

fn dashboard_data(
    db: &Connection<'_>,
    mut reports: Vec<Value>,
    cluster_settings: Value,
) -> Result<Value, Error> {
    let cloud = super::cloud::settings(db)?;
    let workers = crate::queue::active_inventory_workers(db, crate::worker::now())?;
    let cloud_tools = ["aws", "az", "gcloud"]
        .map(|tool| {
            let reported = |available| {
                workers
                    .iter()
                    .any(|worker| worker["tools"][tool] == available)
            };
            let state = match (reported(true), reported(false)) {
                _ if workers.is_empty() => "no_workers",
                (true, true) => "mixed",
                (false, true) if workers.iter().all(|worker| worker["tools"][tool] == false) => {
                    "missing"
                }
                _ if workers
                    .iter()
                    .any(|worker| !worker["tools"][tool].is_boolean()) =>
                {
                    "unreported"
                }
                _ => "available",
            };
            (tool, state)
        })
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    let jenkins = jenkins_settings::dashboard(db)?;
    let bindings = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'delivery-binding:%'",
        &[],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    for report in &mut reports {
        for item in report["candidates"].as_array_mut().into_iter().flatten() {
            if let Some(binding) = bindings
                .iter()
                .find(|binding| binding["candidate"] == item["id"])
            {
                item["binding"] =
                    json!({"target":binding["target"],"connection_id":binding["connection_id"]});
            }
        }
    }
    let clusters: Vec<_> = cluster_settings["rows"].as_array().into_iter().flatten()
        .map(|cluster| json!({"id":cluster["id"],"name":cluster["name"],"argo_namespace":cluster["argo_namespace"]}))
        .collect();
    Ok(
        json!({"reports":reports,"jenkins":jenkins,"clusters":clusters,
        "cloud":cloud,"cloud_tools":cloud_tools}),
    )
}

pub(crate) fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<(), Error> {
    let reference = form.reference.trim();
    let endpoint = form.endpoint.trim();
    if matches!(form.action.as_str(), "save-jenkins" | "remove-jenkins") {
        jenkins_settings::update_sqlite(
            tx,
            endpoint,
            reference,
            form.action == "remove-jenkins",
            actor,
        )?;
        return Ok(());
    }
    if form.action != "adopt" || !crate::server::asset_id(&form.candidate) {
        return Err("Choose a current delivery service observation.".into());
    }
    let current: String = tx
        .query_row(
            "SELECT candidate.value FROM operator_settings report
         JOIN json_each(report.data,'$.candidates') candidate
         WHERE report.id LIKE 'delivery-source:%'
           AND coalesce(json_extract(report.data,'$.connection_id'),'')=?1
           AND json_extract(candidate.value,'$.id')=?2
           AND json_extract(candidate.value,'$.retained') IS NOT 1
         ORDER BY report.id LIMIT 1",
            params![form.connection, form.candidate],
            |row| row.get(0),
        )
        .optional()?
        .ok_or("Run discovery again before adopting this service.")?;
    let item: Value = serde_json::from_str(&current)?;
    let (target, cluster) = match item["kind"].as_str() {
        Some("jenkins") => (
            jenkins_settings::update_sqlite(tx, endpoint, reference, false, actor)?,
            None,
        ),
        Some("harbor" | "registry") => {
            registry_settings::update_credential_sqlite(tx, endpoint, reference, false, actor)?;
            (endpoint.to_owned(), None)
        }
        Some("argocd") => {
            let id = form.cluster.trim();
            let namespace = form.namespace.trim();
            let (_, name) = argo_sqlite(tx, id, namespace, reference, false)?;
            (format!("{name} / {namespace}"), Some(id.to_owned()))
        }
        Some(kind @ ("vm" | "cluster")) => {
            let id = infrastructure(InfrastructureStore::Sqlite(tx), kind, &item, form)?;
            (endpoint.to_owned(), Some(id))
        }
        _ => return Err("This delivery observation has no configurable adapter.".into()),
    };
    let id = format!("delivery-binding:{}", &form.candidate[..47]);
    let data = json!({"candidate":form.candidate,"target":target,"connection_id":cluster});
    tx.execute("INSERT INTO operator_settings(id,data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        params![id,data.to_string()])?;
    Ok(())
}

pub(crate) fn save(tx: &mut Transaction<'_>, form: &Form, actor: &str) -> Result<(), Error> {
    let reference = form.reference.trim();
    let endpoint = form.endpoint.trim();
    if matches!(form.action.as_str(), "save-jenkins" | "remove-jenkins") {
        jenkins_settings::update_postgres(
            tx,
            endpoint,
            reference,
            form.action == "remove-jenkins",
            actor,
        )?;
        return Ok(());
    }
    if form.action != "adopt" || !crate::server::asset_id(&form.candidate) {
        return Err("Choose a current delivery service observation.".into());
    }
    let row = tx.query_opt(
        "SELECT candidate::text FROM operator_settings report
        CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(report.data::jsonb->'candidates')='array'
            THEN report.data::jsonb->'candidates' ELSE '[]'::jsonb END) current(candidate)
        WHERE report.id LIKE 'delivery-source:%' AND coalesce(report.data::jsonb->>'connection_id','')=$1
            AND candidate->>'id'=$2 AND candidate->>'retained' IS DISTINCT FROM 'true'
        ORDER BY report.id LIMIT 1",
        &[&form.connection, &form.candidate],
    )?.ok_or("Run discovery again before adopting this service.")?;
    let item = record(row)?;
    let (target, cluster) = match item["kind"].as_str() {
        Some("jenkins") => (
            jenkins_settings::update_postgres(tx, endpoint, reference, false, actor)?,
            None,
        ),
        Some("harbor" | "registry") => {
            registry_settings::update_credential(tx, endpoint, reference, false, actor)?;
            (endpoint.to_owned(), None)
        }
        Some("argocd") => {
            let (id, name) = argo(
                tx,
                form.cluster.trim(),
                form.namespace.trim(),
                reference,
                false,
            )?;
            (format!("{name} / {}", form.namespace.trim()), Some(id))
        }
        Some(kind @ ("vm" | "cluster")) => {
            let id = infrastructure(InfrastructureStore::Postgres(tx), kind, &item, form)?;
            (endpoint.to_owned(), Some(id))
        }
        _ => return Err("This delivery observation has no configurable adapter.".into()),
    };
    let id = format!("delivery-binding:{}", &form.candidate[..47]);
    let data = json!({"candidate":form.candidate,"target":target,"connection_id":cluster});
    tx.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        &[&id,&data.to_string()])?;
    Ok(())
}

enum InfrastructureStore<'a, 'b> {
    Sqlite(&'a rusqlite::Transaction<'b>),
    Postgres(&'a mut Transaction<'b>),
}

fn infrastructure(
    mut store: InfrastructureStore<'_, '_>,
    kind: &str,
    item: &Value,
    form: &Form,
) -> Result<String, Error> {
    let target = form.endpoint.trim();
    let reference = form.reference.trim();
    let namespace = form.namespace.trim();
    let namespace = if namespace.is_empty() {
        "default"
    } else {
        namespace
    };
    let port = form.port.trim();
    let ssh_port = if port.is_empty() {
        22
    } else {
        port.parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or("Enter a valid SSH port.")?
    };
    if kind == "vm" && (!linux_hosts::valid_target(target) || !secrets::valid_reference(reference))
    {
        return Err("Enter an SSH destination and managed SSH credential.".into());
    }
    if kind == "cluster" && !cluster_settings::valid_namespace(namespace) {
        return Err("Enter a valid Kubernetes namespace.".into());
    }

    let rows = match &mut store {
        InfrastructureStore::Postgres(tx) => {
            // Serialize adoptions for the same identity before looking for reusable rows.
            let identity = json!([kind, target, reference]);
            tx.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                &[&identity.to_string()],
            )?;
            tx.query(
                "SELECT id,data FROM inventory_connections WHERE kind=$1 AND data::jsonb->>'target'=$2
                 AND coalesce(data::jsonb->>'credential','')=$3 ORDER BY id",
                &[&kind, &target, &reference],
            )?.into_iter().map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
                .collect::<Result<Vec<(String, String)>, postgres::Error>>()?
        }
        InfrastructureStore::Sqlite(tx) => {
            let mut query = tx.prepare(
                "SELECT id,data FROM inventory_connections WHERE kind=?1 AND json_extract(data,'$.target')=?2
                 AND coalesce(json_extract(data,'$.credential'),'')=?3 ORDER BY id",
            )?;
            query
                .query_map(params![kind, target, reference], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
    };
    for (id, raw) in rows {
        let data: Value = serde_json::from_str(&raw)?;
        let matches = if kind == "vm" {
            let saved = data["port"]
                .as_str()
                .and_then(|port| port.parse::<u16>().ok())
                .or_else(|| {
                    data["port"]
                        .as_u64()
                        .and_then(|port| u16::try_from(port).ok())
                })
                .unwrap_or(22);
            saved == ssh_port
        } else {
            crate::kubernetes::discovery::settings_namespaces(&data)
                .is_ok_and(|scope| scope.is_none_or(|namespaces| namespaces.contains(namespace)))
        };
        if matches {
            return Ok(id);
        }
    }

    let name = item["label"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .chars()
        .take(120)
        .collect::<String>();
    if kind == "vm" {
        let host = linux_hosts::Form {
            action: "save".into(),
            name,
            target: target.into(),
            port: port.into(),
            credential: reference.into(),
            ..Default::default()
        };
        return match store {
            InfrastructureStore::Postgres(tx) => linux_hosts::save(tx, &host),
            InfrastructureStore::Sqlite(tx) => linux_hosts::save_sqlite(tx, &host, "discover"),
        };
    }
    let mut cluster = cluster_settings::Form {
        repository: None,
        registries: None,
        platform: None,
        interval: None,
        host_asset: None,
        inventory_worker: None,
        worker_pool: None,
        scheduled_worker_pool: None,
        rollout_worker_pool: None,
        id: String::new(),
        name,
        target: target.into(),
        namespaces: namespace.into(),
        credential_mode: if reference.is_empty() {
            "worker".into()
        } else {
            "managed".into()
        },
        credential: reference.into(),
        argo_namespace: None,
        argo_credential: None,
        build_trace: None,
        mode: "selected".into(),
        action: "save".into(),
        _token: String::new(),
    };
    match store {
        InfrastructureStore::Postgres(tx) => {
            cluster.id = cluster_settings::save_postgres(tx, &cluster)?;
            cluster.action = "discover".into();
            cluster_settings::save_postgres(tx, &cluster)
        }
        InfrastructureStore::Sqlite(tx) => {
            cluster.id = cluster_settings::save_sqlite(tx, &cluster)?;
            cluster.action = "discover".into();
            cluster_settings::save_sqlite(tx, &cluster)
        }
    }
}

pub(crate) fn argo(
    tx: &mut Transaction<'_>,
    id: &str,
    namespace: &str,
    reference: &str,
    replace: bool,
) -> Result<(String, String), Error> {
    let row = tx
        .query_opt(
            "SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='cluster' FOR UPDATE",
            &[&id],
        )?
        .ok_or("Choose a saved Kubernetes connection.")?;
    let name: String = row.try_get(0)?;
    let raw: String = row.try_get(1)?;
    let data: Value = serde_json::from_str(&raw)?;
    let form = argo_form(id, &name, &data, namespace, reference, replace)?;
    cluster_settings::save_postgres(tx, &form)?;
    Ok((id.into(), name))
}

pub(crate) fn argo_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    namespace: &str,
    reference: &str,
    replace: bool,
) -> Result<(String, String), Error> {
    let (name, raw): (String, String) = tx
        .query_row(
            "SELECT name,data FROM inventory_connections WHERE id=?1 AND kind='cluster'",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or("Choose a saved Kubernetes connection.")?;
    let data: Value = serde_json::from_str(&raw)?;
    let form = argo_form(id, &name, &data, namespace, reference, replace)?;
    cluster_settings::save_sqlite(tx, &form)?;
    Ok((id.into(), name))
}

fn argo_form(
    id: &str,
    name: &str,
    data: &Value,
    namespace: &str,
    reference: &str,
    replace: bool,
) -> Result<cluster_settings::Form, Error> {
    if namespace.is_empty() || matches!(data["status"].as_str(), Some("queued" | "running")) {
        return Err(
            "Choose an Argo CD namespace and wait for any active cluster operation.".into(),
        );
    }
    let saved_namespace = data["argo_namespace"].as_str().unwrap_or_default();
    let scope = crate::kubernetes::discovery::settings_namespaces(data)?;
    let mode = if scope.is_some() { "selected" } else { "all" };
    let namespaces = scope.into_iter().flatten().collect::<Vec<_>>().join(",");
    let credential = data["credential"].as_str().unwrap_or_default();
    let effective = if reference.is_empty() && saved_namespace == namespace {
        data["argo_credential"].as_str().unwrap_or_default()
    } else {
        reference
    };
    let form = cluster_settings::Form {
        repository: None,
        registries: None,
        platform: None,
        interval: None,
        host_asset: None,
        inventory_worker: None,
        worker_pool: None,
        scheduled_worker_pool: None,
        rollout_worker_pool: None,
        id: id.into(),
        name: name.to_owned(),
        target: data["target"].as_str().unwrap_or_default().into(),
        namespaces,
        credential_mode: data["credential_mode"]
            .as_str()
            .unwrap_or(if credential.is_empty() {
                "worker"
            } else {
                "managed"
            })
            .into(),
        credential: credential.into(),
        argo_namespace: Some(namespace.into()),
        argo_credential: Some(effective.into()),
        build_trace: None,
        mode: mode.into(),
        action: "save".into(),
        _token: String::new(),
    };
    if !replace && !saved_namespace.is_empty() && saved_namespace != namespace {
        return Err("Choose a cluster connection without a different Argo CD namespace.".into());
    }
    Ok(form)
}

fn record(row: postgres::Row) -> Result<Value, Error> {
    Ok(serde_json::from_str(row.try_get(0)?)?)
}
