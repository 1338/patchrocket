use postgres::{Client, Transaction};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use super::*;
use crate::{
    committed, deployment, queue::dashboard::safe_repository_url, remote_git, worker::git_bytes,
};

const RELATION: &str = "Jenkinsfile and observed image tag";
const OWNERSHIP: &str = "Native Argo CD resource inventory";
const DECLARATION: &str = "Native Argo CD Helm release declaration";

#[derive(Default)]
pub(super) struct Trace {
    argo_namespace: Option<String>,
    apps: Vec<Application>,
    workloads: BTreeMap<String, (String, bool)>,
    images: BTreeMap<(String, String), Vec<Source>>,
}

struct Application {
    id: String,
    name: String,
    data: Value,
    repositories: BTreeSet<String>,
    resources: BTreeSet<(String, String, String)>,
    declared: bool,
}

struct Repository {
    id: String,
    name: String,
    raw: String,
    path: String,
    url: String,
    credential: Option<(String, String)>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Build {
    jenkinsfile: String,
    dockerfile: String,
    image: String,
}

struct Source {
    repository: String,
    repository_name: String,
    repository_raw: String,
    connection: Option<(String, String)>,
    revision: String,
    build: Build,
    applications: BTreeMap<String, String>,
}

fn text<'a>(data: &'a Value, key: &str) -> &'a str {
    data[key]
        .as_str()
        .filter(|value| value.len() <= 512 && !value.chars().any(char::is_control))
        .unwrap_or_default()
}

pub(crate) fn identity(raw: &str) -> Option<String> {
    let url = safe_repository_url(raw);
    let (scheme, address) = url.split_once("://")?;
    let (_, path) = address.split_once('/')?;
    if !matches!(scheme, "http" | "https" | "ssh")
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    Some(address.strip_suffix(".git").unwrap_or(address).into())
}

fn app(context: &str, namespace: &str, value: &Value) -> Result<Application, &'static str> {
    if value["kind"] != "Application"
        || value["apiVersion"] != "argoproj.io/v1alpha1"
        || value["metadata"]["namespace"] != namespace
    {
        return Err("Argo CD returned an Application outside the configured scope.");
    }
    let name = object_name(value)?;
    let spec = &value["spec"];
    let status = &value["status"];
    let server = safe_repository_url(text(&spec["destination"], "server"));
    let destination = text(&spec["destination"], "namespace");
    let cluster = text(&spec["destination"], "name");
    let in_cluster =
        server == "https://kubernetes.default.svc" || server.is_empty() && cluster == "in-cluster";
    let mut repositories = BTreeSet::new();
    let mut sources = Vec::new();
    let entries = spec["sources"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(&spec["source"]));
    for (index, source) in entries.iter().enumerate() {
        let repository = safe_repository_url(text(source, "repoURL"));
        if repository.is_empty() {
            continue;
        }
        if let Some(key) = identity(&repository) {
            repositories.insert(key);
        }
        let helm = &source["helm"];
        let tag_parameter = helm["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .rev()
            .find(|parameter| parameter["name"] == "image.tag");
        let (image_tag, image_tag_origin) = match tag_parameter {
            Some(parameter) => (text(parameter, "value"), "parameter"),
            None => (text(&helm["valuesObject"]["image"], "tag"), "values_object"),
        };
        let source_strings = |values: &Value| {
            values
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|value| {
                    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
                })
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let synced = status["sync"]["revisions"][index]
            .as_str()
            .filter(|value| committed::revision_id(value))
            .or_else(|| (index == 0).then(|| text(&status["sync"], "revision")));
        sources.push(json!({"repository":repository,"path":text(source,"path"),"chart":text(source,"chart"),
            "ref":text(source,"ref"),"revision":text(source,"targetRevision"),"synced_revision":synced,
            "release":text(helm,"releaseName"),"image_tag":image_tag,
            "image_tag_origin":(!image_tag.is_empty()).then_some(image_tag_origin),
            "values_files":source_strings(&helm["valueFiles"]),
            "kustomize_images":source_strings(&source["kustomize"]["images"])}));
    }
    let resources = status["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|resource| {
            let (namespace, kind, name) = (
                text(resource, "namespace"),
                text(resource, "kind"),
                text(resource, "name"),
            );
            (in_cluster
                && dns_label(namespace)
                && matches!(kind, "Deployment" | "StatefulSet" | "DaemonSet")
                && (resource["group"].is_null() || resource["group"] == "apps")
                && !name.is_empty()
                && name.split('.').all(dns_label))
            .then(|| (namespace.into(), kind.into(), name.into()))
        })
        .collect::<BTreeSet<(String, String, String)>>();
    let resource_data = resources
        .iter()
        .map(|(namespace, kind, name)| json!({"namespace":namespace,"kind":kind,"name":name}))
        .collect::<Vec<_>>();
    let mut observation = json!({"namespace":namespace,"name":name,"file":null,"sources":sources,
        "resources":resource_data,"destination":destination,"cluster":if server.is_empty() { cluster } else { &server },
        "in_cluster":in_cluster,"sync":text(&status["sync"],"status"),"health":text(&status["health"],"status")});
    let operation = &status["operationState"];
    let result = &operation["syncResult"];
    let phase = text(operation, "phase");
    if !phase.is_empty() {
        let initiator = &operation["operation"]["initiatedBy"];
        let revisions = result["revisions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .chain(result["revision"].as_str())
            .filter(|revision| committed::revision_id(revision))
            .collect::<BTreeSet<_>>();
        observation["sync_operation"] = json!({
            "phase":phase,"actor":text(initiator,"username"),
            "automated":initiator["automated"] == true,"finished_at":text(operation,"finishedAt"),
            "revisions":revisions
        });
    }
    Ok(Application {
        id: application_id(context, namespace, name),
        name: name.into(),
        data: observation,
        repositories,
        resources,
        declared: false,
    })
}

pub(crate) fn application_id(context: &str, namespace: &str, name: &str) -> String {
    asset_id("argo-application", &format!("{context}/{namespace}/{name}"))
}

#[cfg(test)]
#[test]
fn latest_sync_operation_keeps_its_own_revision_and_actor() {
    let revision = "a".repeat(40);
    let value = json!({
        "kind":"Application","apiVersion":"argoproj.io/v1alpha1",
        "metadata":{"namespace":"argocd","name":"production"},
        "status":{
            "sync":{"status":"OutOfSync","revision":"b".repeat(40)},
            "operationState":{
                "phase":"Succeeded","finishedAt":"2026-12-09T10:00:00Z",
                "operation":{"initiatedBy":{"username":"release-operator"}},
                "syncResult":{"revision":revision}
            }
        }
    });
    let application = app("prod", "argocd", &value).unwrap();
    let observation = &application.data;
    assert_eq!(observation["sync"], "OutOfSync");
    assert_eq!(
        observation["sync_operation"],
        json!({
            "phase":"Succeeded","finished_at":"2026-12-09T10:00:00Z",
            "actor":"release-operator","automated":false,"revisions":[revision]
        })
    );
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../../schema.sql")).unwrap();
    let mut store = Store::Sqlite(&db);
    for _ in 0..2 {
        record_sync_operation(&mut store, &application, "prod", "argocd").unwrap();
    }
    let (count, actor, evidence): (i64, String, String) = db
        .query_row(
            "SELECT count(*), max(actor), max(data) FROM operational_audit WHERE kind=?",
            [crate::operational_audit::ARGO_SYNC],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!((count, actor.as_str()), (1, "release-operator"));
    let evidence: Value = serde_json::from_str(&evidence).unwrap();
    assert_eq!(evidence["asset"], application.id);
    assert_eq!(evidence["operation"]["revisions"], json!([revision]));
    let report = crate::operational_audit::report(
        &crate::database::read::Connection::Sqlite(&db),
        &std::collections::HashMap::from([
            ("kind".into(), crate::operational_audit::ARGO_SYNC.into()),
            ("target".into(), application.id),
        ]),
    )
    .unwrap();
    let events = report["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["actor"], "release-operator");
    assert_eq!(events[0]["argo_application"], "production");
    assert!(events[0]["outcome"].as_str().unwrap().contains(&revision));
}

pub(super) enum TraceDb<'a> {
    Postgres(&'a mut Client),
    Sqlite(&'a Connection),
}

pub(super) fn collect(
    mut db: TraceDb<'_>,
    inventory: &Inventory,
    argo_namespace: Option<&str>,
    entries: Vec<Value>,
    build_trace: bool,
) -> Result<Trace, &'static str> {
    let mut trace = Trace {
        argo_namespace: argo_namespace.map(str::to_owned),
        ..Trace::default()
    };
    let mut ids = BTreeSet::new();
    for entry in entries {
        let app = app(
            &inventory.context,
            argo_namespace.ok_or("Argo CD namespace is unavailable.")?,
            &entry,
        )?;
        if !ids.insert(app.id.clone()) {
            return Err("Argo CD returned repeated Application identities.");
        }
        trace.apps.push(app);
    }
    let mut releases = BTreeMap::<(String, String), BTreeSet<usize>>::new();
    let declared = declared_applications(&mut db, &inventory.context)
        .map_err(|_| "Could not read the recorded Argo CD declarations.")?;
    for (id, name, raw) in declared {
        let data: Value = serde_json::from_str(&raw)
            .map_err(|_| "Could not read the recorded Argo CD declarations.")?;
        if ids.contains(&id)
            || (!data["observation"].is_null() && data["namespace"].as_str() != argo_namespace)
        {
            continue;
        }
        let Some(declarations) = data["declarations"].as_object() else {
            continue;
        };
        if declarations.len() != 1 {
            continue;
        }
        let Some(declaration) = declarations
            .values()
            .next()
            .filter(|item| item["in_cluster"] == true)
        else {
            continue;
        };
        let destination = text(declaration, "destination");
        if !dns_label(destination) {
            continue;
        }
        let entries = declaration["sources"].as_array().into_iter().flatten();
        let repositories = entries
            .clone()
            .filter_map(|source| identity(text(source, "repository")))
            .collect();
        let index = trace.apps.len();
        for source in entries {
            let release = text(source, "release");
            if dns_label(release) {
                releases
                    .entry((destination.into(), release.into()))
                    .or_default()
                    .insert(index);
            }
        }
        trace.apps.push(Application {
            id,
            name,
            data: Value::Null,
            repositories,
            resources: BTreeSet::new(),
            declared: true,
        });
    }
    let mut resources = BTreeMap::<_, Vec<_>>::new();
    for (index, app) in trace.apps.iter().enumerate() {
        for resource in &app.resources {
            resources.entry(resource.clone()).or_default().push(index);
        }
    }
    if resources.is_empty() && releases.is_empty() {
        return Ok(trace);
    }
    let repositories = if build_trace {
        registered(&mut db).map_err(
            |_| "Could not read the registered application repositories for build tracing.",
        )?
    } else {
        BTreeMap::new()
    };
    let mut cache = BTreeMap::new();
    let mut budget = 32;
    for (namespace, data) in &inventory.namespaces {
        let owners = data
            .workloads
            .iter()
            .filter_map(|(uid, workload)| {
                let key = (
                    namespace.clone(),
                    workload.kind.clone(),
                    workload.name.clone(),
                );
                let index = if let Some(matches) = resources.get(&key) {
                    let [index] = matches.as_slice() else {
                        return None;
                    };
                    if data
                        .workloads
                        .values()
                        .filter(|other| other.name == workload.name && other.kind == workload.kind)
                        .take(2)
                        .count()
                        != 1
                    {
                        return None;
                    }
                    *index
                } else {
                    if data
                        .workloads
                        .values()
                        .filter(|other| other.name == workload.name)
                        .take(2)
                        .count()
                        != 1
                    {
                        return None;
                    }
                    let matches = releases.get(&(namespace.clone(), workload.name.clone()))?;
                    if matches.len() != 1 {
                        return None;
                    }
                    *matches.first()?
                };
                Some((uid.as_str(), index))
            })
            .collect::<BTreeMap<_, _>>();
        for (uid, index) in &owners {
            let workload = asset_id("workload", &format!("{}/{}", inventory.context, uid));
            trace.workloads.insert(
                workload,
                (trace.apps[*index].id.clone(), trace.apps[*index].declared),
            );
        }
        for pod in data.pods.values() {
            let Some(index) = pod_owner(pod, data).and_then(|uid| owners.get(uid)) else {
                continue;
            };
            let app = &trace.apps[*index];
            for container in pod.containers.iter().filter(|container| container.running) {
                let Some((image, revision)) =
                    observed_revision(&container.reference, &container.image)
                else {
                    continue;
                };
                for identity in &app.repositories {
                    let Some([repository]) = repositories.get(identity).map(Vec::as_slice) else {
                        continue;
                    };
                    let key = (repository.id.clone(), revision.to_owned());
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        cache.entry(key.clone())
                    {
                        if budget == 0 {
                            return Err(
                                "Build tracing exceeded its repository and revision limit. Narrow the workload namespace scope.",
                            );
                        }
                        budget -= 1;
                        entry.insert(read_builds(&mut db, repository, revision));
                    }
                    let (builds, connection) = &cache[&key];
                    for build in builds.iter().filter(|build| build.image == image) {
                        let found = trace
                            .images
                            .entry((container.image.clone(), namespace.clone()))
                            .or_default();
                        let index = found.iter().position(|source| {
                            source.repository == repository.id
                                && source.revision == revision
                                && source.build == *build
                        });
                        let index = index.unwrap_or_else(|| {
                            found.push(Source {
                                repository: repository.id.clone(),
                                repository_name: repository.name.clone(),
                                repository_raw: repository.raw.clone(),
                                connection: connection.clone(),
                                revision: revision.into(),
                                build: build.clone(),
                                applications: BTreeMap::new(),
                            });
                            found.len() - 1
                        });
                        found[index]
                            .applications
                            .insert(app.id.clone(), app.name.clone());
                    }
                }
            }
        }
    }
    Ok(trace)
}

fn observed_revision<'a>(reference: &'a str, digest: &str) -> Option<(&'a str, &'a str)> {
    let (image, revision) = reference.rsplit_once(':')?;
    let (immutable, sha) = digest.rsplit_once('@')?;
    (image == immutable
        && !image.contains('@')
        && committed::revision_id(revision)
        && deployment::image_id(sha))
    .then_some((image, revision))
}

fn declared_applications(
    db: &mut TraceDb<'_>,
    context: &str,
) -> Result<Vec<(String, String, String)>, Error> {
    Ok(match db {
        TraceDb::Postgres(db) => db.query("SELECT id,name,data FROM assets WHERE kind='argo-application' AND data::jsonb->>'context'=$1 AND jsonb_typeof(data::jsonb->'declarations')='object'", &[&context])?
            .into_iter().map(|row| Ok((row.try_get(0)?,row.try_get(1)?,row.try_get(2)?))).collect::<Result<Vec<_>,postgres::Error>>()?,
        TraceDb::Sqlite(db) => {
            let mut query = db.prepare("SELECT id,name,data FROM assets WHERE kind='argo-application' AND json_extract(data,'$.context')=?1 AND json_type(data,'$.declarations')='object'")?;
            query.query_map([context], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?
        }
    })
}

type RepositoryRow = (String, String, String, Option<String>, Option<String>);

fn registered(db: &mut TraceDb<'_>) -> Result<BTreeMap<String, Vec<Repository>>, Error> {
    let rows: Vec<RepositoryRow> = match db {
        TraceDb::Postgres(db) => db.query("SELECT a.id,a.name,a.data,c.id,c.data FROM assets a LEFT JOIN LATERAL (
          SELECT id,data FROM inventory_connections WHERE kind='repository'
          AND data::jsonb#>>'{last_discovery,asset_id}'=a.id
          AND data::jsonb->>'target' IN (a.data::jsonb->>'source_url',a.data::jsonb->>'canonical_url')
          AND COALESCE(data::jsonb->>'subdirectory','')='' ORDER BY id LIMIT 1
        ) c ON true WHERE a.kind='repository' AND COALESCE(a.data::jsonb->>'subdirectory','')=''
        AND COALESCE(a.data::jsonb->>'role','')<>'infrastructure' AND COALESCE(a.data::jsonb->>'demo','false')<>'true'
        ORDER BY a.id", &[])?.into_iter().map(|row| Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?, row.try_get(3)?, row.try_get(4)?))).collect::<Result<Vec<_>,postgres::Error>>()?,
        TraceDb::Sqlite(db) => {
            let mut query = db.prepare("SELECT a.id,a.name,a.data,c.id,c.data FROM assets a
                LEFT JOIN inventory_connections c ON c.id=(
                    SELECT id FROM inventory_connections WHERE kind='repository'
                       AND json_extract(data,'$.last_discovery.asset_id')=a.id
                       AND json_extract(data,'$.target') IN (json_extract(a.data,'$.source_url'),json_extract(a.data,'$.canonical_url'))
                       AND coalesce(json_extract(data,'$.subdirectory'),'')='' ORDER BY id LIMIT 1
                ) WHERE a.kind='repository' AND coalesce(json_extract(a.data,'$.subdirectory'),'')=''
                   AND coalesce(json_extract(a.data,'$.role'),'')<>'infrastructure'
                   AND coalesce(CAST(json_extract(a.data,'$.demo') AS TEXT),'false') NOT IN ('1','true')
                ORDER BY a.id")?;
            query.query_map([], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
    };
    let mut repositories = BTreeMap::<String, Vec<Repository>>::new();
    for (id, name, raw, connection, settings) in rows {
        let data: Value = serde_json::from_str(&raw)?;
        let canonical = text(&data, "canonical_url");
        let source = text(&data, "source_url");
        let Some(key) = identity(canonical).or_else(|| identity(source)) else {
            continue;
        };
        let path = text(&data, "path").to_owned();
        let credential = connection.zip(settings);
        if !Path::new(&path).is_absolute() && credential.is_none() {
            continue;
        }
        let url = remote_git::origin(source)
            .or_else(|| remote_git::origin(canonical))
            .unwrap_or_default();
        let records = repositories.entry(key).or_default();
        if records
            .iter()
            .any(|entry| !path.is_empty() && entry.path == path)
        {
            continue;
        }
        records.push(Repository {
            id,
            name,
            raw,
            path,
            url: url.into(),
            credential,
        });
    }
    Ok(repositories)
}

fn read_builds(
    db: &mut TraceDb<'_>,
    repository: &Repository,
    revision: &str,
) -> (Vec<Build>, Option<(String, String)>) {
    if Path::new(&repository.path).is_absolute()
        && let Ok(builds) = inspect(Path::new(&repository.path), revision)
    {
        return (builds, None);
    }
    if let Some((id, raw)) = &repository.credential
        && let Ok(data) = serde_json::from_str::<Value>(raw)
        && remote_git::origin(text(&data, "target")) == Some(repository.url.as_str())
        && let Ok(checkout) = remote_git::checkout_commit(
            &repository.url,
            text(&data, "credential"),
            revision,
            true,
            |reference| match db {
                TraceDb::Postgres(db) => crate::secrets::bundle_postgres(&mut **db, reference),
                TraceDb::Sqlite(db) => crate::secrets::bundle(db, reference),
            },
        )
        && let Ok(builds) = inspect(checkout.path(), revision)
    {
        return (builds, Some((id.clone(), raw.clone())));
    }
    (Vec::new(), None)
}

fn inspect(repo: &Path, revision: &str) -> Result<Vec<Build>, &'static str> {
    if !committed::revision_id(revision)
        || git_bytes(
            repo,
            &["--no-replace-objects", "cat-file", "-t", revision],
            64,
        )? != b"commit\n"
    {
        return Err("The observed revision is missing from the source repository.");
    }
    let entries = git_bytes(
        repo,
        &[
            "--no-replace-objects",
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            revision,
        ],
        8_000_000,
    )?;
    let paths = entries
        .split(|byte| *byte == 0)
        .filter_map(|bytes| std::str::from_utf8(bytes).ok())
        .filter(|file| committed::relative_path(file))
        .collect::<BTreeSet<_>>();
    let mut builds = Vec::new();
    for file in paths.iter().filter(|file| {
        file.rsplit('/')
            .next()
            .is_some_and(|name| name == "Jenkinsfile" || name.ends_with(".Jenkinsfile"))
    }) {
        let contents = committed::text(repo, revision, file)?;
        if let Some((image, dockerfile)) = definition(&contents)
            && paths.contains(dockerfile.as_str())
            && committed::text(repo, revision, &dockerfile).is_ok()
        {
            builds.push(Build {
                jenkinsfile: (*file).into(),
                dockerfile,
                image,
            });
        }
    }
    Ok(builds)
}

fn definition(pipeline: &str) -> Option<(String, String)> {
    let mut comment = false;
    let active = pipeline
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            let was_comment = comment;
            if line.starts_with("/*") {
                comment = !line.contains("*/");
                return false;
            }
            if was_comment && line.contains("*/") {
                comment = false;
            }
            !was_comment && !line.starts_with('#') && !line.starts_with("//")
        })
        .collect::<Vec<_>>();
    let lines = active.iter().copied();
    let tokens = lines
        .clone()
        .flat_map(str::split_ascii_whitespace)
        .collect::<Vec<_>>();
    let exactly_one = |flag: &str| {
        let mut values = tokens.iter().enumerate().filter_map(|(index, token)| {
            if let Some(value) = token
                .strip_prefix(flag)
                .and_then(|suffix| suffix.strip_prefix('='))
            {
                Some(value.trim_matches(['\'', '"']))
            } else if *token == flag {
                tokens
                    .get(index + 1)
                    .map(|value| value.trim_matches(['\'', '"']))
            } else {
                None
            }
        });
        let value = values.next()?;
        values.next().is_none().then_some(value)
    };
    let (variable, revision) = exactly_one("--destination")?.split_once(':')?;
    let is_variable = |value: &str, name: &str| {
        value.strip_prefix('$').is_some_and(|identifier| {
            identifier == name
                || identifier
                    .strip_prefix('{')
                    .and_then(|v| v.strip_suffix('}'))
                    == Some(name)
        })
    };
    if !is_variable(variable, "IMAGE") || !is_variable(revision, "GIT_COMMIT") {
        return None;
    }
    let (directory, dockerfile) = exactly_one("--dockerfile")?.split_once('/')?;
    if !is_variable(directory, "WORKSPACE") || !crate::docker_base::path(dockerfile) {
        return None;
    }
    let setting = |key: &str| {
        let mut assignments = lines.clone().filter_map(|line| {
            let (name, value) = line.trim().split_once('=')?;
            (name.trim_end() == key).then_some(value)
        });
        let value = assignments.next()?.trim().trim_end_matches(';').trim_end();
        if assignments.next().is_some() {
            return None;
        }
        let quote = value.chars().next()?;
        if !matches!(quote, '\'' | '"') {
            return None;
        }
        let inner = value.strip_prefix(quote)?.strip_suffix(quote)?;
        (!inner.contains(['\'', '"'])).then_some(inner)
    };
    let image = setting("IMAGE")?;
    let (registry, path) = image.split_once('/')?;
    let image = if is_variable(registry, "REGISTRY") {
        format!("{}/{path}", setting("REGISTRY")?)
    } else {
        image.into()
    };
    crate::registry_scan::validate(&format!("{image}@sha256:{}", "0".repeat(64)), "linux/amd64")
        .ok()?;
    Some((image, dockerfile.into()))
}

impl Trace {
    pub(super) fn record(
        self,
        store: &mut Store<'_, '_>,
        context: &str,
        namespaces: &[&str],
        all: bool,
        at: &str,
    ) -> Result<usize, Error> {
        let scopes = namespaces
            .iter()
            .map(|namespace| format!("{context}/{namespace}"))
            .collect::<Vec<_>>();
        if let Some(namespace) = &self.argo_namespace {
            let ids = self
                .apps
                .iter()
                .map(|app| app.id.as_str())
                .collect::<Vec<_>>();
            clear_app_observations(store, context, namespace, &ids)?;
            for mut app in self.apps.into_iter().filter(|app| !app.declared) {
                app.data["observed_at"] = json!(at);
                record_sync_operation(store, &app, context, namespace)?;
                store.store(
                    &app.id,
                    "argo-application",
                    &app.name,
                    at,
                    json!({"context":context,"namespace":namespace,
                    "name":app.name,"observation":app.data,"observation_source":OWNERSHIP}),
                )?;
            }
        }
        clear_workload_links(store, context, &scopes, all)?;
        for (workload, (application, declared)) in self.workloads {
            store.link(
                &workload,
                &application,
                "MANAGED_BY",
                at,
                if declared { DECLARATION } else { OWNERSHIP },
            )?;
        }
        let mut traces = BTreeMap::<String, BTreeMap<String, Value>>::new();
        for ((digest, namespace), sources) in self.images {
            let [source] = sources.as_slice() else {
                continue;
            };
            if !unchanged(store, source)? {
                continue;
            }
            let key = format!("native-argo:{context}/{namespace}");
            traces.entry(digest).or_default().insert(key,json!({
                "trace_context":context,"trace_namespace":namespace,
                "repository":source.repository,"repository_name":source.repository_name,
                "revision":source.revision,"dockerfile":source.build.dockerfile,"jenkinsfile":source.build.jenkinsfile,
                "applications":source.applications,
            }));
        }
        let digests = traces.keys().map(String::as_str).collect::<Vec<_>>();
        for (id, raw) in image_records(
            store,
            &digests,
            context,
            all && self.argo_namespace.is_some(),
        )? {
            let data: Value = serde_json::from_str(&raw)?;
            let previous = data["build_sources"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            let mut merged = previous.clone();
            merged.retain(|key, source| {
                !(source["trace_context"] == context
                    && (all
                        || source["trace_namespace"]
                            .as_str()
                            .is_some_and(|namespace| namespaces.contains(&namespace)))
                    || all && self.argo_namespace.is_some() && key == context)
            });
            if let Some(add) = traces.get(text(&data, "digest")) {
                merged.extend(add.iter().map(|(key, value)| (key.clone(), value.clone())));
            }
            if previous != merged {
                write_sources(store, &id, merged, at)?;
            }
        }
        Ok(traces.values().map(BTreeMap::len).sum())
    }
}

fn record_sync_operation(
    store: &mut Store<'_, '_>,
    app: &Application,
    context: &str,
    namespace: &str,
) -> Result<(), Error> {
    let operation = &app.data["sync_operation"];
    let Ok(finished) = chrono::DateTime::parse_from_rfc3339(text(operation, "finished_at")) else {
        return Ok(());
    };
    let id = asset_id(
        "argo-sync-operation",
        &format!("{}/{}", app.id, finished.to_utc().to_rfc3339()),
    );
    let actor = match text(operation, "actor") {
        "" if operation["automated"] == true => "Automated",
        "" => "Unknown",
        actor => actor,
    };
    let data = json!({
        "asset":app.id,"application":app.name,"context":context,"namespace":namespace,
        "operation":operation
    })
    .to_string();
    let observed = crate::worker::now();
    let kind = crate::operational_audit::ARGO_SYNC;
    match store {
        Store::Sqlite(db) => db.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,?2,?3,?4,?5) ON CONFLICT(id) DO NOTHING",
            params![id, kind, actor, observed, data],
        )?,
        Store::Postgres(db) => db.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING",
            &[&id, &kind, &actor, &observed, &data],
        )? as usize,
    };
    Ok(())
}

fn unchanged(store: &mut Store<'_, '_>, source: &Source) -> Result<bool, Error> {
    match store {
        Store::Postgres(tx) => unchanged_postgres(tx, source),
        Store::Sqlite(db) => {
            let present = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind='repository' AND data=?2)",
                [&source.repository, &source.repository_raw],
                |row| row.get::<_, bool>(0),
            )?;
            if !present {
                return Ok(false);
            }
            match &source.connection {
                Some((id,data)) => Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM inventory_connections WHERE id=?1 AND kind='repository' AND data=?2)",
                    [id,data], |row| row.get(0))?),
                None => Ok(true),
            }
        }
    }
}

fn unchanged_postgres(tx: &mut Transaction<'_>, source: &Source) -> Result<bool, Error> {
    let verified = tx
        .query_opt(
            "SELECT id FROM assets WHERE id=$1 AND kind='repository' AND data=$2 FOR SHARE",
            &[&source.repository, &source.repository_raw],
        )?
        .is_some();
    if let Some((id, data)) = &source.connection {
        return Ok(verified && tx.query_opt("SELECT id FROM inventory_connections WHERE id=$1 AND kind='repository' AND data=$2 FOR SHARE",
            &[&id,&data])?.is_some());
    }
    Ok(verified)
}

fn write_sources(
    store: &mut Store<'_, '_>,
    image: &str,
    sources: serde_json::Map<String, Value>,
    at: &str,
) -> Result<(), Error> {
    let repositories = sources
        .values()
        .filter_map(|source| source["repository"].as_str())
        .filter(|id| valid_asset_id(id))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let payload = Value::Object(sources).to_string();
    match store {
        Store::Postgres(tx) => {
            let keep = repositories.iter().map(String::as_str).collect::<Vec<_>>();
            tx.execute("UPDATE assets SET data=jsonb_set(data::jsonb,'{build_sources}',$2::text::jsonb)::text WHERE id=$1 AND kind='image'",
                &[&image,&payload])?;
            tx.execute("DELETE FROM asset_links WHERE source_id=$1 AND kind='BUILD_SOURCE' AND discovery=$2 AND NOT(target_id=ANY($3))",
                &[&image,&RELATION,&keep])?;
        }
        Store::Sqlite(db) => {
            db.execute("UPDATE assets SET data=json_set(data,'$.build_sources',json(?2)) WHERE id=?1 AND kind='image'", [image,&payload])?;
            db.execute("DELETE FROM asset_links WHERE source_id=?1 AND kind='BUILD_SOURCE' AND discovery=?2
                AND target_id NOT IN (SELECT value FROM json_each(?3))", [image,RELATION,&json!(repositories).to_string()])?;
        }
    }
    for repository in repositories {
        store.link(image, &repository, "BUILD_SOURCE", at, RELATION)?;
    }
    Ok(())
}

fn clear_app_observations(
    store: &mut Store<'_, '_>,
    context: &str,
    namespace: &str,
    ids: &[&str],
) -> Result<(), Error> {
    match store {
        Store::Postgres(tx) => {
            tx.execute("UPDATE assets SET data=(data::jsonb || jsonb_build_object('observation',NULL))::text
                WHERE kind='argo-application' AND data::jsonb->>'context'=$1 AND data::jsonb->>'namespace'=$2
                AND data::jsonb->>'observation_source'=$3 AND NOT(id=ANY($4)) AND data::jsonb->>'observation' IS NOT NULL",
                &[&context,&namespace,&OWNERSHIP,&ids])?;
        }
        Store::Sqlite(db) => {
            db.execute("UPDATE assets SET data=json_set(data,'$.observation',NULL)
                WHERE kind='argo-application' AND json_extract(data,'$.context')=?1 AND json_extract(data,'$.namespace')=?2
                AND json_extract(data,'$.observation_source')=?3 AND id NOT IN (SELECT value FROM json_each(?4))
                AND json_extract(data,'$.observation') IS NOT NULL", [context,namespace,OWNERSHIP,&json!(ids).to_string()])?;
        }
    }
    Ok(())
}

fn clear_workload_links(
    store: &mut Store<'_, '_>,
    context: &str,
    scopes: &[String],
    all: bool,
) -> Result<(), Error> {
    match store {
        Store::Postgres(tx) => {
            tx.execute("DELETE FROM asset_links l USING assets a
            WHERE l.source_id=a.id AND l.kind='MANAGED_BY' AND l.discovery=ANY($1) AND a.kind='workload'
            AND (a.data::jsonb->>'scope'=ANY($2) OR ($3 AND left(a.data::jsonb->>'scope',length($4)+1)=$4||'/'
                AND position('/' IN substr(a.data::jsonb->>'scope',length($4)+2))=0))",
            &[&[OWNERSHIP,DECLARATION].as_slice(),&scopes,&all,&context])?;
        }
        Store::Sqlite(db) => {
            db.execute(
                "DELETE FROM asset_links WHERE kind='MANAGED_BY' AND discovery IN (?1,?2)
                AND source_id IN (SELECT id FROM assets WHERE kind='workload'
                  AND (json_extract(data,'$.scope') IN (SELECT value FROM json_each(?3))
                    OR (?4 AND substr(json_extract(data,'$.scope'),1,length(?5)+1)=?5||'/'
                      AND instr(substr(json_extract(data,'$.scope'),length(?5)+2),'/')=0)))",
                rusqlite::params![
                    OWNERSHIP,
                    DECLARATION,
                    json!(scopes).to_string(),
                    all,
                    context
                ],
            )?;
        }
    }
    Ok(())
}

fn image_records(
    store: &mut Store<'_, '_>,
    digests: &[&str],
    context: &str,
    remove_legacy: bool,
) -> Result<Vec<(String, String)>, Error> {
    Ok(match store {
        Store::Postgres(tx) => {
            let rows = tx.query("SELECT id,data FROM assets WHERE kind='image'
            AND (data::jsonb->>'digest'=ANY($1) OR EXISTS(SELECT 1 FROM
            jsonb_each(CASE WHEN jsonb_typeof(data::jsonb->'build_sources')='object' THEN data::jsonb->'build_sources' ELSE '{}'::jsonb END) source
            WHERE source.value->>'trace_context'=$2 OR ($3 AND source.key=$2))) ORDER BY id FOR UPDATE",
            &[&digests,&context,&remove_legacy])?;
            rows.into_iter()
                .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
                .collect::<Result<Vec<_>, postgres::Error>>()?
        }
        Store::Sqlite(db) => {
            let mut query = db.prepare("SELECT id,data FROM assets WHERE kind='image' AND (
                json_extract(data,'$.digest') IN (SELECT value FROM json_each(?1)) OR EXISTS(
                  SELECT 1 FROM json_each(CASE WHEN json_type(data,'$.build_sources')='object' THEN json_extract(data,'$.build_sources') ELSE '{}' END) source
                  WHERE (CASE WHEN source.type='object' THEN json_extract(source.value,'$.trace_context') END = ?2) OR (?3 AND source.key=?2)
                )) ORDER BY id")?;
            query
                .query_map(
                    rusqlite::params![json!(digests).to_string(), context, remove_legacy],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
    })
}

pub(crate) fn lock(tx: &mut Transaction<'_>) -> Result<(), Error> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubernetes:build-trace',0))",
        &[],
    )?;
    Ok(())
}

pub(crate) fn mirror(
    tx: &mut Transaction<'_>,
    image: &str,
    digest: &str,
    raw: &str,
    at: &str,
) -> Result<(), Error> {
    mirror_with(&mut Store::Postgres(tx), image, digest, Some(raw), at)
}

pub(crate) fn mirror_sqlite(
    tx: &rusqlite::Transaction<'_>,
    image: &str,
    digest: &str,
    at: &str,
) -> Result<(), Error> {
    mirror_with(&mut Store::Sqlite(tx), image, digest, None, at)
}

fn mirror_with(
    store: &mut Store<'_, '_>,
    image: &str,
    digest: &str,
    raw: Option<&str>,
    at: &str,
) -> Result<(), Error> {
    let runtime = asset_id("image", digest);
    if runtime == image || !store.exists(&runtime, "image")? {
        return Ok(());
    }
    let observed = store.existing(&runtime)?;
    if observed["digest"] != digest {
        return Ok(());
    }
    let data = match raw {
        Some(raw) => serde_json::from_str(raw)?,
        None => store.existing(image)?,
    };
    let previous = data["build_sources"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut sources = previous.clone();
    sources.retain(|_, source| source["trace_context"].is_null());
    if let Some(entries) = observed["build_sources"].as_object() {
        sources.extend(
            entries
                .iter()
                .filter(|(_, source)| !source["trace_context"].is_null())
                .map(|(key, source)| (key.clone(), source.clone())),
        );
    }
    if sources != previous {
        write_sources(store, image, sources, at)?;
    }
    Ok(())
}

pub(crate) fn static_application(value: &Value, path: &str) -> Option<Value> {
    let namespace = value["metadata"]["namespace"]
        .as_str()
        .filter(|name| dns_label(name))?;
    let mut definition = value.clone();
    definition["status"] = Value::Null;
    let mut declaration = app("", namespace, &definition).ok()?.data;
    declaration["file"] = json!(path);
    Some(declaration)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_application_image_overrides_on_the_source_that_defines_them() {
        let value = json!({
            "kind":"Application","apiVersion":"argoproj.io/v1alpha1",
            "metadata":{"namespace":"argocd","name":"shop"},
            "spec":{"sources":[
                {"repoURL":"https://charts.example.test","chart":"shop","helm":{
                    "parameters":[{"name":"image.tag","value":"old"},{"name":"image.tag","value":"candidate"}],
                    "valuesObject":{"image":{"tag":"inline"}}
                }},
                {"repoURL":"https://git.example.test/team/gitops","path":"overlays/demo",
                    "kustomize":{"images":["shop=example.test/team/shop:next","invalid\nentry",42]}},
                {"repoURL":"https://git.example.test/team/other","helm":{
                    "valuesObject":{"image":{"tag":"inline"}}
                }}
            ]}
        });
        let live = app("demo", "argocd", &value).unwrap().data;
        let committed = static_application(&value, "apps/shop.yaml").unwrap();
        assert_eq!(live["sources"], committed["sources"]);
        assert_eq!(live["sources"][0]["image_tag"], "candidate");
        assert_eq!(live["sources"][0]["image_tag_origin"], "parameter");
        assert_eq!(live["sources"][0]["kustomize_images"], json!([]));
        assert_eq!(
            live["sources"][1]["kustomize_images"],
            json!(["shop=example.test/team/shop:next"])
        );
        assert_eq!(live["sources"][2]["image_tag"], "inline");
        assert_eq!(live["sources"][2]["image_tag_origin"], "values_object");
    }

    #[test]
    fn sqlite_traces_a_running_image_to_committed_source_and_reconciles_its_scope() {
        let scratch = tempfile::tempdir().unwrap();
        let checkout = scratch.path();
        let image = "registry.example.test/team/app";
        std::fs::write(checkout.join("Dockerfile"), "FROM scratch\n").unwrap();
        std::fs::write(checkout.join("Jenkinsfile"), concat!(
            "IMAGE = 'registry.example.test/team/app'\n",
            "/kaniko/executor --dockerfile=$WORKSPACE/Dockerfile --destination=$IMAGE:$GIT_COMMIT\n",
        )).unwrap();
        for args in [
            &["init", "-q"][..],
            &["add", "Dockerfile", "Jenkinsfile"],
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.test",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "Fixture",
            ],
        ] {
            assert!(
                std::process::Command::new("git")
                    .current_dir(checkout)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let revision =
            String::from_utf8(git_bytes(checkout, &["rev-parse", "HEAD"], 128).unwrap()).unwrap();
        let revision = revision.trim();
        let digest = format!("{image}@sha256:{}", "a".repeat(64));
        let runtime_id = asset_id("image", &digest);
        let source_id = "b".repeat(64);
        let url = "https://git.example.test/team/app.git";
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../../schema.sql")).unwrap();
        db.execute(
            "INSERT INTO assets VALUES (?1,'repository','Application','before',?2)",
            rusqlite::params![
                source_id,
                json!({"path":checkout,"canonical_url":url}).to_string()
            ],
        )
        .unwrap();
        db.execute("INSERT INTO assets VALUES ('application','argo-application','App','before',?1)",
            [json!({"context":"fixture","namespace":"argocd","declarations":{"infra":{
                "destination":"prod","in_cluster":true,"sources":[{"repository":url,"release":"app"}]}}}).to_string()]).unwrap();

        let inventory = |running| Inventory {
            context: "fixture".into(),
            all: false,
            repository: None,
            host_asset: None,
            trace: Trace::default(),
            namespaces: [(
                "prod".into(),
                Namespace {
                    workloads: [(
                        "owner".into(),
                        Workload {
                            name: "app".into(),
                            kind: "Deployment".into(),
                            images: vec![digest.clone()],
                        },
                    )]
                    .into(),
                    replicas: [("replica".into(), "owner".into())].into(),
                    pods: [(
                        "pod".into(),
                        Pod {
                            name: "app-pod".into(),
                            phase: "Running".into(),
                            owner: Some(PodOwner::ReplicaSet("replica".into())),
                            containers: vec![Container {
                                name: "app".into(),
                                image: digest.clone(),
                                reference: format!("{image}:{revision}"),
                                declared_image: None,
                                running,
                                ready: running,
                            }],
                        },
                    )]
                    .into(),
                },
            )]
            .into(),
        };
        let mut observed = inventory(true);
        observed.trace = collect(TraceDb::Sqlite(&db), &observed, None, Vec::new(), true).unwrap();
        let tx = db.transaction().unwrap();
        let result = super::record(&tx, observed, "now").unwrap();
        assert_eq!(result.build_traces, 1);
        let data = Store::Sqlite(&tx).existing(&runtime_id).unwrap();
        assert_eq!(
            data["build_sources"]["native-argo:fixture/prod"]["revision"],
            revision
        );
        assert_eq!(
            data["build_sources"]["native-argo:fixture/prod"]["repository"],
            source_id
        );
        assert_eq!(tx.query_row("SELECT COUNT(*) FROM asset_links WHERE source_id=?1 AND kind='BUILD_SOURCE' AND target_id=?2",
            [&runtime_id,&source_id], |row| row.get::<_,i64>(0)).unwrap(), 1);
        tx.commit().unwrap();

        let mut observed = inventory(false);
        observed.trace = collect(TraceDb::Sqlite(&db), &observed, None, Vec::new(), true).unwrap();
        let tx = db.transaction().unwrap();
        let result = super::record(&tx, observed, "later").unwrap();
        assert_eq!(result.build_traces, 0);
        let data = Store::Sqlite(&tx).existing(&runtime_id).unwrap();
        assert_eq!(data["build_sources"], json!({}));
        assert_eq!(
            tx.query_row(
                "SELECT COUNT(*) FROM asset_links WHERE source_id=?1 AND kind='BUILD_SOURCE'",
                [&runtime_id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn only_a_static_committed_build_definition_can_identify_a_source() {
        let pipeline = concat!(
            "REGISTRY = 'registry.example.test'\n",
            "IMAGE = '$REGISTRY/team/app'\n",
            "/kaniko/executor --dockerfile=$WORKSPACE/app/Dockerfile --destination=$IMAGE:$GIT_COMMIT\n",
        );
        assert_eq!(
            definition(pipeline),
            Some((
                "registry.example.test/team/app".into(),
                "app/Dockerfile".into()
            ))
        );
        let duplicate = format!("{pipeline}--dockerfile=$WORKSPACE/other/Dockerfile\n");
        assert!(definition(&duplicate).is_none());
        assert!(definition(&format!("{pipeline}IMAGE = getImage()\n")).is_none());
        assert!(definition(&pipeline.replace("$GIT_COMMIT", "latest")).is_none());
        assert!(definition(&format!("/*\n{pipeline}*/\n")).is_none());
        assert!(definition(&pipeline.replace("app/Dockerfile", "../Dockerfile")).is_none());
    }

    #[test]
    fn observation_binds_the_full_commit_tag_to_the_same_image_repository() {
        let revision = "a".repeat(40);
        let reference = format!("registry.example.test/team/app:{revision}");
        let digest = format!("registry.example.test/team/app@sha256:{}", "b".repeat(64));
        assert_eq!(
            observed_revision(&reference, &digest),
            Some(("registry.example.test/team/app", revision.as_str()))
        );
        assert!(
            observed_revision(&reference, &digest.replace("/team/app", "/team/other")).is_none()
        );
        assert!(observed_revision("registry.example.test/team/app:latest", &digest).is_none());
    }
}
