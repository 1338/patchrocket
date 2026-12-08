use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::{
    database::read::{Connection, Result},
    jenkins_settings,
    kubernetes::{
        discovery::{settings_namespaces, trace::identity},
        release_auth_status,
    },
    registry_scan, release_infrastructure, release_poll, remote_git, secrets,
};

pub(super) type SavedConnection = (String, String, Value);

pub(super) fn suggest(
    db: &Connection<'_>,
    id: &str,
    change: &Value,
    repositories: &[SavedConnection],
    clusters: &[SavedConnection],
) -> Result<Map<String, Value>> {
    let source = text(change, "source_url");
    let references = repositories
        .iter()
        .filter_map(|(_, _, data)| {
            let url = data["canonical_url"]
                .as_str()
                .filter(|url| !url.is_empty())
                .unwrap_or_else(|| text(data, "target"));
            let reference = text(data, "credential");
            (url == source
                && text(data, "subdirectory").is_empty()
                && secrets::valid_reference(reference))
            .then_some(reference)
        })
        .collect::<BTreeSet<_>>();
    let mut defaults = Map::new();
    if let Some(observed) = change["observed_image"]
        .as_str()
        .filter(|image| registry_scan::validate(image, "linux/amd64").is_ok())
        && let Some((image_repo, _)) = observed.split_once('@')
    {
        defaults = history(db, id, source, image_repo)?;
        if let Some(workload) = workload(db, source, observed, repositories, clusters)? {
            defaults.extend(workload);
            if !defaults.contains_key("jenkins_job") {
                let servers = jenkins_settings::dashboard(db)?;
                if let [server] = servers.as_slice()
                    && let Some(job) = release_poll::jenkins_job(&format!(
                        "{}/job/{}",
                        text(server, "server"),
                        defaults
                            .get("deployment")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                    ))
                {
                    defaults.insert("jenkins_job".into(), json!(job));
                }
            }
        }
    }
    if references.len() == 1
        && let Some(reference) = references.first()
    {
        defaults.insert("bitbucket_credential".into(), json!(reference));
    }
    for (field, connections) in [
        ("infra_connection", repositories),
        ("cluster_connection", clusters),
    ] {
        if let Some(id) = defaults.get(field).and_then(Value::as_str)
            && !connections.iter().any(|(record_id, _, _)| record_id == id)
        {
            defaults.remove(field);
        }
    }
    Ok(defaults)
}

fn history(
    db: &Connection<'_>,
    id: &str,
    source: &str,
    image_repo: &str,
) -> Result<Map<String, Value>> {
    let source_field = db.json_text("c.data", &["source_url"]);
    let observed = db.json_text("c.data", &["observed_image"]);
    let status = match db {
        Connection::Sqlite(_) => super::TRACKER_STATUS,
        _ => super::postgres::TRACKER_STATUS,
    };
    let prefix = format!("{image_repo}@");
    let rows = db.query(
        &format!(
            "SELECT r.data FROM release_tracking r JOIN changes c ON c.id=r.id
         WHERE r.id<>?1 AND {source_field}=?2 AND substr({observed},1,length(CAST(?3 AS TEXT)))=?3
          AND {status}='verified'"
        ),
        &[&id, &source, &prefix],
        |row| row.get::<_, String>(0),
    )?;
    let mut consensus = None;
    for raw in rows {
        let record: Value = serde_json::from_str(&raw)?;
        let settings = &record["settings"];
        let mut candidate = Map::new();
        for key in [
            "infra_connection",
            "infra_branch",
            "infra_file",
            "application",
            "namespace",
            "cluster_connection",
            "deployment",
            "container",
        ] {
            if let Some(value) = settings[key].as_str().filter(|value| !value.is_empty()) {
                candidate.insert(key.into(), json!(value));
            }
        }
        for key in ["jenkins_credential", "registry_credential"] {
            if let Some(value) = settings[key]
                .as_str()
                .filter(|value| secrets::valid_reference(value))
            {
                candidate.insert(key.into(), json!(value));
            }
        }
        if let Some(job) = settings["jenkins_job"]
            .as_str()
            .and_then(release_poll::jenkins_job)
        {
            candidate.insert("jenkins_job".into(), json!(job));
        }
        if consensus
            .as_ref()
            .is_some_and(|earlier| *earlier != candidate)
        {
            return Ok(Map::new());
        }
        consensus = Some(candidate);
    }
    Ok(consensus.unwrap_or_default())
}

fn workload(
    db: &Connection<'_>,
    source: &str,
    image: &str,
    repositories: &[SavedConnection],
    clusters: &[SavedConnection],
) -> Result<Option<Map<String, Value>>> {
    let Some(source) = identity(source) else {
        return Ok(None);
    };
    let observed = db.json_text("c.data", &["image"]);
    let running = db.json_text("c.data", &["running"]);
    let state = db.json_text("c.data", &["discovery_state"]);
    let controller = db.json_text("w.data", &["controller"]);
    let rows = db.query(
        &format!(
            "SELECT DISTINCT w.name,c.name,c.data,app.data FROM assets c
        JOIN asset_links pc ON pc.target_id=c.id AND pc.kind='HOSTS'
        JOIN assets pod ON pod.id=pc.source_id AND pod.kind='pod'
        JOIN asset_links wp ON wp.target_id=pod.id AND wp.kind='HOSTS'
        JOIN assets w ON w.id=wp.source_id AND w.kind='workload'
        JOIN asset_links wa ON wa.source_id=w.id AND wa.kind='MANAGED_BY'
        JOIN assets app ON app.id=wa.target_id AND app.kind='argo-application'
        WHERE c.kind='container' AND {observed}=?1 AND CAST({running} AS TEXT) IN ('1','true')
          AND {state}='observed' AND {controller}='Deployment'"
        ),
        &[&image],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        },
    )?;
    let mut matches = BTreeMap::new();
    for (deployment, container, runtime, application) in rows {
        if !release_infrastructure::valid_name(&deployment)
            || !release_infrastructure::valid_name(&container)
        {
            continue;
        }
        let runtime: Value = serde_json::from_str(&runtime)?;
        let app: Value = serde_json::from_str(&application)?;
        let context = text(&app, "context");
        for (infra_asset, declaration) in app["declarations"].as_object().into_iter().flatten() {
            if let Some(settings) = declaration_settings(
                db,
                &source,
                text(&runtime, "scope"),
                context,
                infra_asset,
                declaration,
                (repositories, clusters),
            )? {
                let mut settings = settings;
                settings.insert("deployment".into(), json!(deployment));
                settings.insert("container".into(), json!(container));
                matches.insert(Value::Object(settings.clone()).to_string(), settings);
            }
        }
    }
    Ok(if matches.len() == 1 {
        matches.into_values().next()
    } else {
        None
    })
}

fn declaration_settings(
    db: &Connection<'_>,
    source: &str,
    scope: &str,
    context: &str,
    infra_asset: &str,
    declaration: &Value,
    (repositories, clusters): (&[SavedConnection], &[SavedConnection]),
) -> Result<Option<Map<String, Value>>> {
    let namespace = text(declaration, "destination");
    let app_namespace = text(declaration, "namespace");
    let app = text(declaration, "name");
    let path = text(declaration, "file");
    let Some(sources) = declaration["sources"].as_array() else {
        return Ok(None);
    };
    if declaration["in_cluster"] != true
        || scope != format!("{context}/{namespace}")
        || context.is_empty()
        || ![namespace, app_namespace, app]
            .into_iter()
            .all(release_infrastructure::valid_name)
        || !crate::iac_preparation::valid_path(path)
        || !sources
            .iter()
            .any(|entry| identity(text(entry, "repository")).as_deref() == Some(source))
    {
        return Ok(None);
    }
    let Some(raw) = db.one(
        "SELECT data FROM assets WHERE id=?1 AND kind='repository'",
        &[&infra_asset],
        |row| row.get::<_, String>(0),
    )?
    else {
        return Ok(None);
    };
    let data: Value = serde_json::from_str(&raw)?;
    let Some(infra) =
        identity(text(&data, "canonical_url")).or_else(|| identity(text(&data, "source_url")))
    else {
        return Ok(None);
    };
    let branches = sources
        .iter()
        .filter_map(|entry| {
            let branch = text(entry, "revision");
            (identity(text(entry, "repository")).as_ref() == Some(&infra)
                && remote_git::valid_base(branch))
            .then_some(branch)
        })
        .collect::<BTreeSet<_>>();
    let infrastructure = repositories
        .iter()
        .filter(|(_, _, data)| {
            data["role"] == "infrastructure"
                && release_infrastructure::connection_value(data).is_some()
                && identity(text(data, "canonical_url"))
                    .or_else(|| identity(text(data, "target")))
                    .as_ref()
                    == Some(&infra)
        })
        .collect::<Vec<_>>();
    let Some(branch) = branches.first().filter(|_| branches.len() == 1) else {
        return Ok(None);
    };
    let [(repository, _, _)] = infrastructure.as_slice() else {
        return Ok(None);
    };
    let mut exact = Vec::new();
    let mut all = Vec::new();
    for (id, _, data) in clusters {
        if data["target"] != context
            || data["argo_namespace"] != app_namespace
            || release_auth_status(data, Some(namespace)).1
        {
            continue;
        }
        match settings_namespaces(data) {
            Ok(Some(namespaces)) if namespaces.contains(namespace) => exact.push(id),
            Ok(None) => all.push(id),
            _ => {}
        }
    }
    let [cluster] = (if exact.is_empty() { &all } else { &exact }).as_slice() else {
        return Ok(None);
    };
    let value = json!({"infra_connection":repository,"infra_branch":branch,"infra_file":path,
        "cluster_connection":cluster,"application":app,"namespace":namespace});
    Ok(value.as_object().cloned())
}

fn text<'a>(data: &'a Value, key: &str) -> &'a str {
    data[key].as_str().unwrap_or_default()
}
