use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use super::{
    Error, controller, dns_label, hash, kubectl, registry_digest, runtime_image, saved_auth,
    scoped_config, sha256_digest,
};

pub(crate) mod check;
pub(crate) mod cleanup;
pub(crate) mod trace;

const API_LIMIT: u64 = 40_000_000;
const WORKLOADS: &str = "deployments.apps,statefulsets.apps,daemonsets.apps";

pub struct Inventory {
    context: String,
    all: bool,
    repository: Option<Option<String>>,
    host_asset: Option<String>,
    namespaces: BTreeMap<String, Namespace>,
    trace: trace::Trace,
}

#[derive(Default)]
struct Namespace {
    workloads: BTreeMap<String, Workload>,
    replicas: HashMap<String, String>,
    pods: BTreeMap<String, Pod>,
}

struct Workload {
    name: String,
    kind: String,
    images: Vec<String>,
}

struct Pod {
    name: String,
    phase: String,
    owner: Option<PodOwner>,
    containers: Vec<Container>,
}

enum PodOwner {
    ReplicaSet(String),
    Workload { uid: String, kind: &'static str },
}

struct Container {
    name: String,
    image: String,
    reference: String,
    declared_image: Option<String>,
    running: bool,
    ready: bool,
}

pub struct Discovery {
    pub(crate) scopes: Vec<String>,
    pub workloads: usize,
    pub build_traces: usize,
    pub asset_id: Option<String>,
}

pub fn collect(db: &Connection, settings: &Value) -> Result<Inventory, &'static str> {
    collect_with(
        settings,
        |context, auth| scoped_config(db, context, auth),
        |inventory, private, cli| {
            collect_trace(
                settings,
                inventory,
                private,
                cli,
                |reference| crate::secrets::bundle(db, reference),
                |inventory, namespace, applications, build_trace| {
                    trace::collect(
                        trace::TraceDb::Sqlite(db),
                        inventory,
                        namespace,
                        applications,
                        build_trace,
                    )
                },
            )
        },
    )
}

pub(crate) fn collect_postgres(
    db: &mut postgres::Client,
    settings: &Value,
) -> Result<Inventory, &'static str> {
    let db = std::cell::RefCell::new(db);
    let bundle =
        |reference: &str| crate::secrets::bundle_postgres(&mut **db.borrow_mut(), reference);
    collect_with(
        settings,
        |context, auth| super::scoped_config_with(context, auth, bundle),
        |inventory, private, cli| {
            collect_trace(
                settings,
                inventory,
                private,
                cli,
                bundle,
                |inventory, namespace, applications, build_trace| {
                    trace::collect(
                        trace::TraceDb::Postgres(&mut db.borrow_mut()),
                        inventory,
                        namespace,
                        applications,
                        build_trace,
                    )
                },
            )
        },
    )
}

fn collect_trace(
    settings: &Value,
    inventory: &Inventory,
    private: &tempfile::TempDir,
    cli: &Reader,
    bundle: impl Fn(&str) -> Result<Value, crate::secrets::Error>,
    collect: impl FnOnce(
        &Inventory,
        Option<&str>,
        Vec<Value>,
        bool,
    ) -> Result<trace::Trace, &'static str>,
) -> Result<trace::Trace, &'static str> {
    let mode = &settings["build_trace"];
    if mode == "static" {
        return collect(inventory, None, Vec::new(), true);
    }
    let Some(namespace) = settings["argo_namespace"]
        .as_str()
        .filter(|name| dns_label(name))
    else {
        return match mode {
            Value::Bool(true) => Err("Choose the Argo CD Application namespace in Settings."),
            _ => Ok(trace::Trace::default()),
        };
    };
    let auth = settings["argo_credential"]
        .as_str()
        .filter(|reference| !reference.is_empty());
    let applications = if let Some(reference) = auth {
        if !super::managed_reference(reference) {
            return Err("Configure a valid managed Argo CD credential in Settings.");
        }
        let dedicated = super::scoped_config_with(
            &inventory.context,
            &super::KubeAuth::Managed(reference.into()),
            &bundle,
        )?;
        if super::cluster_endpoint(dedicated.path())? != super::cluster_endpoint(private.path())? {
            return Err(
                "The Argo CD and workload credentials must address the same Kubernetes API.",
            );
        }
        Reader::new(&inventory.context, dedicated.path()).list(
            Some(namespace),
            "applications.argoproj.io",
            "Argo CD Applications",
        )?
    } else {
        cli.list(
            Some(namespace),
            "applications.argoproj.io",
            "Argo CD Applications",
        )?
    };
    collect(inventory, Some(namespace), applications, mode == true)
}

fn valid_context(value: &str) -> bool {
    (1..=253).contains(&value.len())
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn connection_auth(settings: &Value) -> Result<(&str, super::KubeAuth), &'static str> {
    let context = settings["target"]
        .as_str()
        .filter(|value| valid_context(value))
        .ok_or("Choose a valid Kubernetes context.")?;
    let auth = saved_auth(settings)
        .ok_or("Choose a worker kubeconfig or a managed Kubernetes credential.")?;
    Ok((context, auth))
}

pub(crate) fn delivery_postgres(
    db: &mut postgres::Client,
    settings: &Value,
    id: &str,
) -> Result<crate::delivery_discovery::Snapshot, &'static str> {
    delivery_with(settings, id, |reference| {
        crate::secrets::bundle_postgres(db, reference)
    })
}

pub(crate) fn delivery_sqlite(
    db: &Connection,
    settings: &Value,
    id: &str,
) -> Result<crate::delivery_discovery::Snapshot, &'static str> {
    delivery_with(settings, id, |reference| {
        crate::secrets::bundle(db, reference)
    })
}

fn delivery_with(
    settings: &Value,
    id: &str,
    mut read: impl FnMut(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<crate::delivery_discovery::Snapshot, &'static str> {
    use crate::delivery_discovery::cluster::{self, Probe};

    let (context, auth) = connection_auth(settings)?;
    let selected = settings_namespaces(settings)?;
    let private = super::scoped_config_with(context, &auth, &mut read)?;
    let reader = Reader::new(context, private.path());
    let scopes: Vec<_> = match &selected {
        Some(namespaces) => namespaces.iter().map(|name| Some(name.as_str())).collect(),
        None => vec![None],
    };
    let scope = match scopes.as_slice() {
        [Some(namespace)] => namespace.to_string(),
        [None] => "all namespaces".into(),
        _ => scopes
            .iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>()
            .join(", "),
    };
    let probe = |reader: &Reader, namespace: Option<&str>, name, resource, kind| Probe {
        namespace: namespace.map(str::to_owned),
        name,
        objects: reader
            .list(namespace, resource, name)
            .ok()
            .filter(|entries| {
                entries.iter().all(|entry| {
                    entry["kind"] == kind
                        && object_name(entry).is_ok()
                        && entry["metadata"]["namespace"]
                            .as_str()
                            .is_some_and(|actual| {
                                dns_label(actual)
                                    && namespace.is_none_or(|expected| actual == expected)
                            })
                })
            }),
    };
    let mut probes = Vec::new();
    for namespace in scopes {
        for (name, resource, kind) in cluster::PROBES {
            probes.push(probe(&reader, namespace, name, resource, kind));
        }
    }
    if let Some(namespace) = settings["argo_namespace"]
        .as_str()
        .filter(|name| dns_label(name))
    {
        let applications = |reader: &Reader| {
            probe(
                reader,
                Some(namespace),
                "applications",
                "applications.argoproj.io",
                "Application",
            )
        };
        let observed = if let Some(reference) = settings["argo_credential"]
            .as_str()
            .filter(|reference| !reference.is_empty())
        {
            (|| {
                if !super::managed_reference(reference) {
                    return None;
                }
                let dedicated = super::scoped_config_with(
                    context,
                    &super::KubeAuth::Managed(reference.into()),
                    &mut read,
                )
                .ok()?;
                if super::cluster_endpoint(dedicated.path()).ok()?
                    != super::cluster_endpoint(private.path()).ok()?
                {
                    return None;
                }
                Some(applications(&Reader::new(context, dedicated.path())))
            })()
            .unwrap_or_else(|| Probe {
                namespace: Some(namespace.into()),
                name: "applications",
                objects: None,
            })
        } else {
            applications(&reader)
        };
        probes.push(observed);
    }
    cluster::snapshot(context, id, &scope, probes)
}

fn collect_with(
    settings: &Value,
    config: impl FnOnce(&str, &super::KubeAuth) -> Result<tempfile::TempDir, &'static str>,
    trace: impl FnOnce(&Inventory, &tempfile::TempDir, &Reader) -> Result<trace::Trace, &'static str>,
) -> Result<Inventory, &'static str> {
    let (context, auth) = connection_auth(settings)?;
    let selected = settings_namespaces(settings)?;
    let private = config(context, &auth)?;
    let cli = Reader::new(context, private.path());
    let namespaces = match &selected {
        Some(namespaces) => namespaces.clone(),
        None => {
            let entries = cli.list(None, "namespaces", "namespaces")?;
            let mut namespaces = BTreeSet::new();
            for entry in &entries {
                let name = entry["metadata"]["name"]
                    .as_str()
                    .filter(|name| dns_label(name))
                    .ok_or("Kubernetes returned an invalid namespace identity.")?;
                if entry["kind"] != "Namespace" || !namespaces.insert(name.to_owned()) {
                    return Err("Kubernetes returned an invalid or repeated namespace identity.");
                }
            }
            namespaces
        }
    };
    let mut inventory = Inventory {
        context: context.to_owned(),
        trace: trace::Trace::default(),
        all: selected.is_none(),
        host_asset: settings["host_asset"]
            .as_str()
            .filter(|id| valid_asset_id(id))
            .map(str::to_owned),
        repository: settings.get("repository").map(|repository| {
            repository
                .as_str()
                .filter(|id| valid_asset_id(id))
                .map(str::to_owned)
        }),
        namespaces: namespaces
            .into_iter()
            .map(|name| (name, Namespace::default()))
            .collect(),
    };
    match selected {
        Some(namespaces) => {
            for namespace in namespaces {
                inventory.insert(
                    Some(&namespace),
                    Resource::Workload,
                    cli.list(Some(&namespace), WORKLOADS, "workloads")?,
                )?;
                inventory.insert(
                    Some(&namespace),
                    Resource::ReplicaSet,
                    cli.list(Some(&namespace), "replicasets.apps", "ReplicaSets")?,
                )?;
                inventory.insert(
                    Some(&namespace),
                    Resource::Pod,
                    cli.list(Some(&namespace), "pods", "pods")?,
                )?;
            }
        }
        None => {
            inventory.insert(
                None,
                Resource::Workload,
                cli.list(None, WORKLOADS, "workloads")?,
            )?;
            inventory.insert(
                None,
                Resource::ReplicaSet,
                cli.list(None, "replicasets.apps", "ReplicaSets")?,
            )?;
            inventory.insert(None, Resource::Pod, cli.list(None, "pods", "pods")?)?;
        }
    }
    inventory.trace = trace(&inventory, &private, &cli)?;
    Ok(inventory)
}

pub(crate) fn settings_namespaces(
    settings: &Value,
) -> Result<Option<BTreeSet<String>>, &'static str> {
    const BAD: &str = "Choose all namespaces or up to 20 valid Kubernetes namespaces.";
    let names = match settings["namespace_mode"].as_str() {
        Some("all") => return Ok(None),
        Some("selected") => settings["namespaces"].as_array().cloned().ok_or(BAD)?,
        None if settings["namespace_mode"].is_null() => {
            if settings["all_namespaces"] == "1" || settings["all_namespaces"] == true {
                return Ok(None);
            }
            settings["namespaces"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| {
                    vec![json!(
                        settings["namespace"]
                            .as_str()
                            .filter(|name| !name.is_empty())
                            .unwrap_or("default")
                    )]
                })
        }
        _ => return Err(BAD),
    };
    if names.is_empty() || names.len() > 20 {
        return Err(BAD);
    }
    let names = names
        .iter()
        .map(|name| {
            name.as_str()
                .filter(|name| dns_label(name))
                .map(str::to_owned)
                .ok_or(BAD)
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(Some(names))
}

struct Reader {
    config: String,
    cache: String,
    context: String,
}

impl Reader {
    fn new(context: &str, directory: &std::path::Path) -> Self {
        Self {
            config: format!("--kubeconfig={}", directory.join("kubeconfig").display()),
            cache: format!("--cache-dir={}", directory.join("cache").display()),
            context: format!("--context={context}"),
        }
    }

    fn list(
        &self,
        namespace: Option<&str>,
        resources: &str,
        description: &'static str,
    ) -> Result<Vec<Value>, &'static str> {
        let scope = match namespace {
            Some(namespace) => format!("--namespace={namespace}"),
            None if resources == "namespaces" => String::new(),
            None => "--all-namespaces".to_owned(),
        };
        let mut args = vec![
            &self.config[..],
            &self.cache,
            &self.context,
            "--request-timeout=20s",
        ];
        if !scope.is_empty() {
            args.push(&scope);
        }
        args.extend(["get", resources, "--chunk-size=0", "-o", "json"]);
        let mut result = kubectl(&args, API_LIMIT, description)?;
        let continued = &result["metadata"]["continue"];
        if !continued.is_null() && continued != "" {
            return Err("Kubernetes returned an incomplete paginated discovery response.");
        }
        match result["items"].take() {
            Value::Array(items) => Ok(items),
            _ => Err("Kubernetes returned an incomplete discovery response."),
        }
    }
}

#[derive(Clone, Copy)]
enum Resource {
    Workload,
    ReplicaSet,
    Pod,
}

impl Inventory {
    fn insert(
        &mut self,
        requested: Option<&str>,
        category: Resource,
        entries: Vec<Value>,
    ) -> Result<(), &'static str> {
        for entry in entries {
            let namespace = entry["metadata"]["namespace"]
                .as_str()
                .filter(|namespace| requested.is_none_or(|requested| requested == *namespace))
                .ok_or("Kubernetes returned a resource outside the selected namespace.")?;
            let scope = self.namespaces.get_mut(namespace)
                .ok_or("A Kubernetes resource was returned outside the discovered namespace inventory. Retry discovery.")?;
            let uid = entry["metadata"]["uid"]
                .as_str()
                .filter(|uid| valid_uid(uid))
                .ok_or("Kubernetes returned a resource without an immutable identity.")?;
            let previous = match category {
                Resource::Workload => scope
                    .workloads
                    .insert(uid.to_owned(), workload(&entry)?)
                    .is_some(),
                Resource::ReplicaSet => {
                    if entry["kind"] != "ReplicaSet" {
                        return Err("Kubernetes returned unexpected ReplicaSet data.");
                    }
                    // Store every identity so duplicate or ambiguous owners fail the discovery.
                    let owner = controller(&entry, "Deployment").unwrap_or_default();
                    scope
                        .replicas
                        .insert(uid.to_owned(), owner.to_owned())
                        .is_some()
                }
                Resource::Pod => scope.pods.insert(uid.to_owned(), pod(&entry)?).is_some(),
            };
            if previous {
                return Err("Kubernetes returned repeated resource identities.");
            }
        }
        Ok(())
    }
}

fn workload(object: &Value) -> Result<Workload, &'static str> {
    let kind = object["kind"]
        .as_str()
        .filter(|kind| matches!(*kind, "Deployment" | "StatefulSet" | "DaemonSet"))
        .ok_or("Kubernetes returned an unsupported workload controller.")?;
    let name = object_name(object)?;
    let images = object["spec"]["template"]["spec"]["containers"]
        .as_array()
        .ok_or("Kubernetes returned a workload without a pod template.")?
        .iter()
        .filter_map(|entry| entry["image"].as_str())
        .filter(|image| valid_image_reference(image))
        .map(str::to_owned)
        .collect();
    Ok(Workload {
        kind: kind.to_owned(),
        name: name.to_owned(),
        images,
    })
}

fn pod(object: &Value) -> Result<Pod, &'static str> {
    if object["kind"] != "Pod" {
        return Err("Kubernetes returned invalid pod data.");
    }
    let name = object_name(object)?;
    let phase = object["status"]["phase"]
        .as_str()
        .filter(|phase| {
            matches!(
                *phase,
                "Pending" | "Running" | "Succeeded" | "Failed" | "Unknown"
            )
        })
        .unwrap_or("Unknown");
    let owner = controller(object, "ReplicaSet")
        .map(|uid| PodOwner::ReplicaSet(uid.to_owned()))
        .or_else(|| {
            ["StatefulSet", "DaemonSet"].into_iter().find_map(|kind| {
                controller(object, kind).map(|uid| PodOwner::Workload {
                    uid: uid.to_owned(),
                    kind,
                })
            })
        });
    let present = !matches!(phase, "Succeeded" | "Failed")
        && object["metadata"]["deletionTimestamp"].is_null();
    let mut observed = Vec::new();
    let mut names = HashSet::new();
    for status in object["status"]["containerStatuses"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let name = status["name"]
            .as_str()
            .filter(|name| dns_label(name))
            .ok_or("Kubernetes returned an invalid pod container identity.")?;
        if !names.insert(name) {
            return Err("Kubernetes returned repeated pod container identities.");
        }
        let Some(image) = status["imageID"]
            .as_str()
            .map(runtime_image)
            .filter(|image| sha256_digest(image) || registry_digest(image).is_some())
        else {
            continue;
        };
        let reference = status["image"]
            .as_str()
            .filter(|image| valid_image_reference(image))
            .unwrap_or(image);
        let declared_image = object["spec"]["containers"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|container| container["name"] == name)
            .and_then(|container| container["image"].as_str())
            .filter(|image| valid_image_reference(image))
            .map(str::to_owned);
        let running = present && status["state"]["running"].is_object();
        observed.push(Container {
            name: name.to_owned(),
            image: image.to_owned(),
            reference: reference.to_owned(),
            declared_image,
            running,
            ready: running && status["ready"] == true,
        });
    }
    Ok(Pod {
        name: name.to_owned(),
        phase: phase.to_owned(),
        owner,
        containers: observed,
    })
}

fn valid_image_reference(value: &str) -> bool {
    if registry_digest(value).is_some() || sha256_digest(value) {
        return true;
    }
    (1..=512).contains(&value.len())
        && !value.starts_with(':')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-/:".contains(&byte))
}

fn object_name(value: &Value) -> Result<&str, &'static str> {
    value["metadata"]["name"]
        .as_str()
        .filter(|name| name.len() <= 253 && name.split('.').all(dns_label))
        .ok_or("Kubernetes returned an invalid resource name.")
}

fn valid_uid(value: &str) -> bool {
    (1..=253).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_asset_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn record(db: &Transaction<'_>, inventory: Inventory, at: &str) -> Result<Discovery, Error> {
    record_traced(Store::Sqlite(db), inventory, at)
}

pub(crate) fn record_postgres(
    db: &mut postgres::Transaction<'_>,
    inventory: Inventory,
    at: &str,
) -> Result<Discovery, Error> {
    db.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubernetes:' || $1,0))",
        &[&inventory.context],
    )?;
    trace::lock(db)?;
    record_traced(Store::Postgres(db), inventory, at)
}

fn record_traced(
    mut store: Store<'_, '_>,
    mut inventory: Inventory,
    at: &str,
) -> Result<Discovery, Error> {
    let trace = std::mem::take(&mut inventory.trace);
    let context = inventory.context.clone();
    let namespaces = inventory.namespaces.keys().cloned().collect::<Vec<_>>();
    let all = inventory.all;
    let mut discovery = record_with(&mut store, inventory, at)?;
    discovery.build_traces = trace.record(
        &mut store,
        &context,
        &namespaces.iter().map(String::as_str).collect::<Vec<_>>(),
        all,
        at,
    )?;
    Ok(discovery)
}

fn record_with(db: &mut Store<'_, '_>, inventory: Inventory, at: &str) -> Result<Discovery, Error> {
    let mut identities = HashSet::new();
    if inventory.namespaces.values().any(|scope| {
        scope
            .workloads
            .keys()
            .chain(scope.replicas.keys())
            .chain(scope.pods.keys())
            .any(|uid| !identities.insert(uid))
    }) {
        return Err(
            "Kubernetes returned repeated resource identities across namespace scopes.".into(),
        );
    }
    let context = &inventory.context;
    let cluster_id = asset_id("cluster", context);
    db.store(&cluster_id, "cluster", context, at, json!({}))?;
    if let Some(host) = inventory.host_asset.as_deref()
        && db.exists(host, "linux")?
    {
        db.link(host, &cluster_id, "HOSTS", at, "Operator association")?;
    }
    let count = inventory.namespaces.len();
    let result_asset = match count {
        0 => None,
        1 => inventory
            .namespaces
            .keys()
            .next()
            .map(|namespace| asset_id("namespace", &format!("{context}/{namespace}"))),
        _ => Some(cluster_id.clone()),
    };
    let mut workloads = 0;
    for (name, namespace) in &inventory.namespaces {
        workloads += namespace.workloads.len();
        record_namespace(
            db,
            &cluster_id,
            context,
            name,
            namespace,
            inventory.repository.as_ref().map(Option::as_deref),
            at,
        )?;
    }
    if inventory.all {
        for namespace in db
            .previous_namespaces(&cluster_id, context)?
            .into_iter()
            .flatten()
        {
            if !inventory.namespaces.contains_key(&namespace) && dns_label(&namespace) {
                db.mark_absent(&format!("{context}/{namespace}"), &HashSet::new())?;
            }
        }
    }
    Ok(Discovery {
        workloads,
        build_traces: 0,
        asset_id: result_asset,
        scopes: inventory
            .namespaces
            .keys()
            .map(|name| format!("{context}/{name}"))
            .collect(),
    })
}

fn pod_owner<'a>(pod: &'a Pod, data: &'a Namespace) -> Option<&'a str> {
    match &pod.owner {
        Some(PodOwner::ReplicaSet(replica)) => data.replicas.get(replica).and_then(|uid| {
            data.workloads
                .get(uid)
                .filter(|workload| workload.kind == "Deployment")
                .map(|_| uid)
        }),
        Some(PodOwner::Workload { uid, kind }) => data
            .workloads
            .get(uid)
            .filter(|workload| workload.kind == *kind)
            .map(|_| uid),
        None => None,
    }
    .map(String::as_str)
}

fn record_namespace(
    db: &mut Store<'_, '_>,
    cluster_id: &str,
    context: &str,
    namespace: &str,
    data: &Namespace,
    association: Option<Option<&str>>,
    at: &str,
) -> Result<(), Error> {
    let scope = format!("{context}/{namespace}");
    let id = asset_id("namespace", &scope);
    let previous = db.existing(&id)?;
    let repository = association
        .unwrap_or_else(|| previous["repository"].as_str())
        .filter(|id| valid_asset_id(id));
    let repository = match repository {
        Some(id) if db.repository_exists(id)? => Some(id),
        _ => None,
    };
    db.store(
        &id,
        "namespace",
        namespace,
        at,
        json!({"context":context,"namespace":namespace,"managed":true,"repository":repository}),
    )?;
    db.link(cluster_id, &id, "HOSTS", at, "Kubernetes")?;
    for (uid, workload) in &data.workloads {
        let workload_id = asset_id("workload", &format!("{context}/{uid}"));
        db.store(
            &workload_id,
            "workload",
            &workload.name,
            at,
            json!({
                "controller":workload.kind,"declared_images":workload.images,"scope":scope,
            }),
        )?;
        db.link(&id, &workload_id, "HOSTS", at, "Kubernetes")?;
    }
    let mut observed = HashSet::new();
    for (uid, pod) in &data.pods {
        let pod_id = asset_id("pod", &format!("{context}/{uid}"));
        let owner =
            pod_owner(pod, data).map(|uid| asset_id("workload", &format!("{context}/{uid}")));
        db.store(
            &pod_id,
            "pod",
            &pod.name,
            at,
            json!({"phase":pod.phase,"scope":scope}),
        )?;
        let parent = owner.as_deref().unwrap_or(&id);
        db.remove_other_links(&pod_id, parent, true)?;
        db.link(parent, &pod_id, "HOSTS", at, "Kubernetes")?;
        for container in &pod.containers {
            let image = asset_id("image", &container.image);
            db.store(
                &image,
                "image",
                &container.reference,
                at,
                json!({"digest":container.image,"reference":container.reference}),
            )?;
            let container_id =
                asset_id("container", &format!("{context}/{uid}/{}", container.name));
            db.store(
                &container_id,
                "container",
                &container.name,
                at,
                json!({
                    "running":container.running,"ready":container.ready,"image":container.image,
                    "reference":container.reference,"scope":scope,"discovery_state":"observed",
                    "declared_image":container.declared_image,
                }),
            )?;
            db.remove_other_links(&container_id, &image, false)?;
            db.link(&pod_id, &container_id, "HOSTS", at, "Kubernetes")?;
            db.link(&container_id, &image, "RUNS", at, "Kubernetes")?;
            if let Some(repository) = repository {
                db.link(&image, repository, "BUILT_FROM", at, "Operator association")?;
            }
            observed.insert(container_id);
        }
    }
    db.mark_absent(&scope, &observed)
}

fn mark_absent(db: &Connection, scope: &str, observed: &HashSet<String>) -> Result<(), Error> {
    let mut statement = db.prepare(
        "SELECT id FROM assets WHERE kind='container' AND json_extract(data, '$.scope')=?1
           AND (COALESCE(json_extract(data, '$.discovery_state'), '') <> 'absent' OR json_extract(data, '$.running') = 1)",
    )?;
    let existing = statement
        .query_map([scope], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut update = db.prepare(
        "UPDATE assets SET data=json_set(data,'$.discovery_state','absent','$.running',json('false'),'$.ready',json('false')) WHERE id=?1",
    )?;
    for id in existing {
        if !observed.contains(&id) {
            update.execute([id])?;
        }
    }
    Ok(())
}

fn asset_id(kind: &str, key: &str) -> String {
    hash(format!("{kind}/{key}").as_bytes())
}

fn existing(db: &Connection, id: &str) -> Result<Value, Error> {
    let data = db
        .query_row("SELECT data FROM assets WHERE id=?1", [id], |row| {
            row.get::<_, String>(0)
        })
        .optional()?;
    Ok(data
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({})))
}

fn store(
    db: &Connection,
    id: &str,
    kind: &str,
    name: &str,
    at: &str,
    mut data: Value,
) -> Result<(), Error> {
    let mut previous = existing(db, id)?;
    if !previous.is_object() {
        previous = json!({});
    }
    previous
        .as_object_mut()
        .expect("asset data is an object")
        .append(data.as_object_mut().expect("discovered data is an object"));
    db.execute(
        "INSERT INTO assets (id,kind,name,observed_at,data) VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,name=excluded.name,observed_at=excluded.observed_at,data=excluded.data",
        params![id,kind,name,at,previous.to_string()],
    )?;
    Ok(())
}

fn link(
    db: &Connection,
    source: &str,
    target: &str,
    kind: &str,
    at: &str,
    discovery: &str,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO asset_links (source_id,target_id,kind,observed_at,discovery) VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(source_id,target_id,kind) DO UPDATE SET observed_at=excluded.observed_at",
        params![source,target,kind,at,discovery],
    )?;
    Ok(())
}

enum Store<'a, 'b> {
    Sqlite(&'a Connection),
    Postgres(&'a mut postgres::Transaction<'b>),
}

impl Store<'_, '_> {
    fn previous_namespaces(
        &mut self,
        cluster: &str,
        context: &str,
    ) -> Result<Vec<Option<String>>, Error> {
        match self {
            Self::Sqlite(db) => {
                let mut query=db.prepare("SELECT json_extract(a.data,'$.namespace') FROM asset_links l
                    JOIN assets a ON a.id=l.target_id AND a.kind='namespace'
                    WHERE l.source_id=?1 AND l.kind='HOSTS' AND l.discovery='Kubernetes' AND json_extract(a.data,'$.context')=?2")?;
                Ok(query.query_map([cluster,context], |r|r.get(0))?.collect::<Result<_,_>>()?)
            }
            Self::Postgres(db) => Ok(db.query("SELECT a.data::jsonb->>'namespace' FROM asset_links l
                JOIN assets a ON a.id=l.target_id AND a.kind='namespace'
                WHERE l.source_id=$1 AND l.kind='HOSTS' AND l.discovery='Kubernetes' AND a.data::jsonb->>'context'=$2",&[&cluster,&context])?
                .into_iter().map(|r|r.try_get(0)).collect::<Result<_,_>>()?),
        }
    }

    fn repository_exists(&mut self, id: &str) -> Result<bool, Error> {
        self.exists(id, "repository")
    }

    fn exists(&mut self, id: &str, kind: &str) -> Result<bool, Error> {
        let sql = "SELECT EXISTS(SELECT 1 FROM assets WHERE id=";
        match self {
            Self::Sqlite(db) => {
                Ok(db.query_row(&format!("{sql}?1 AND kind=?2)"), [id, kind], |r| r.get(0))?)
            }
            Self::Postgres(db) => Ok(db
                .query_one(&format!("{sql}$1 AND kind=$2)"), &[&id, &kind])?
                .try_get(0)?),
        }
    }

    fn existing(&mut self, id: &str) -> Result<Value, Error> {
        match self {
            Self::Sqlite(db) => existing(db, id),
            Self::Postgres(db) => db
                .query_opt("SELECT data FROM assets WHERE id=$1", &[&id])?
                .map(|r| Ok(serde_json::from_str(r.try_get(0)?)?))
                .transpose()
                .map(|v| v.unwrap_or_else(|| json!({}))),
        }
    }

    fn store(
        &mut self,
        id: &str,
        kind: &str,
        name: &str,
        at: &str,
        data: Value,
    ) -> Result<(), Error> {
        match self {
            Self::Sqlite(db) => store(db, id, kind, name, at, data),
            Self::Postgres(db) => {
                db.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,$2,$3,$4,$5)
                    ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,name=excluded.name,observed_at=excluded.observed_at,
                    data=((CASE WHEN jsonb_typeof(assets.data::jsonb)='object' THEN assets.data::jsonb ELSE '{}'::jsonb END) || excluded.data::jsonb)::text",
                    &[&id,&kind,&name,&at,&data.to_string()])?;
                Ok(())
            }
        }
    }

    fn link(
        &mut self,
        source: &str,
        target: &str,
        kind: &str,
        at: &str,
        discovery: &str,
    ) -> Result<(), Error> {
        match self {
            Self::Sqlite(db) => {
                link(db, source, target, kind, at, discovery)?;
            }
            Self::Postgres(db) => {
                db.execute("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery) VALUES ($1,$2,$3,$4,$5)
                  ON CONFLICT(source_id,target_id,kind) DO UPDATE SET observed_at=excluded.observed_at",
                  &[&source,&target,&kind,&at,&discovery])?;
            }
        }
        Ok(())
    }

    fn remove_other_links(&mut self, id: &str, keep: &str, hosts: bool) -> Result<(), Error> {
        match self {
            Self::Sqlite(db) => {
                let sql = if hosts {
                    "DELETE FROM asset_links WHERE target_id=?1 AND source_id<>?2 AND kind='HOSTS' AND discovery='Kubernetes'"
                } else {
                    "DELETE FROM asset_links WHERE source_id=?1 AND kind='RUNS' AND target_id<>?2"
                };
                db.execute(sql, [id, keep])?;
            }
            Self::Postgres(db) => {
                let sql = if hosts {
                    "DELETE FROM asset_links WHERE target_id=$1 AND source_id<>$2 AND kind='HOSTS' AND discovery='Kubernetes'"
                } else {
                    "DELETE FROM asset_links WHERE source_id=$1 AND kind='RUNS' AND target_id<>$2"
                };
                db.execute(sql, &[&id, &keep])?;
            }
        }
        Ok(())
    }

    fn mark_absent(&mut self, scope: &str, observed: &HashSet<String>) -> Result<(), Error> {
        match self {
            Self::Sqlite(db) => mark_absent(db, scope, observed),
            Self::Postgres(db) => {
                let observed: Vec<&str> = observed.iter().map(String::as_str).collect();
                db.execute("UPDATE assets SET data=(data::jsonb || jsonb_build_object('discovery_state','absent','running',false,'ready',false))::text
                    WHERE kind='container' AND data::jsonb->>'scope'=$1 AND NOT(id=ANY($2))
                    AND (COALESCE(data::jsonb->>'discovery_state','') <> 'absent' OR data::jsonb->>'running' IN ('true','1'))",
                    &[&scope,&observed])?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: &str = "kube-fixture";
    const NS: &str = "production";
    const TIME: &str = "2026-12-01T10:00:00+00:00";
    const IMAGE: &str = "registry.example/team/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../schema.sql")).unwrap();
        db
    }

    fn inventory(namespaces: &[&str], all: bool) -> Inventory {
        Inventory {
            context: CTX.to_owned(),
            trace: trace::Trace::default(),
            all,
            repository: None,
            host_asset: None,
            namespaces: namespaces
                .iter()
                .map(|name| ((*name).to_owned(), Namespace::default()))
                .collect(),
        }
    }

    fn resources() -> (Vec<Value>, Vec<Value>, Vec<Value>) {
        let workload = json!({
            "kind":"Deployment","metadata":{"name":"app","uid":"deployment","namespace":NS},
            "spec":{"template":{"spec":{"containers":[{"image":"registry.example/team/app:latest"}]}}},
        });
        let replica = json!({
            "kind":"ReplicaSet","metadata":{"name":"app-rs","uid":"replica","namespace":NS,"ownerReferences":[
                {"controller":true,"kind":"Deployment","uid":"deployment"}
            ]},
        });
        let pod = json!({
            "kind":"Pod","metadata":{"name":"app-pod","uid":"pod","namespace":NS,"ownerReferences":[
                {"controller":true,"kind":"ReplicaSet","uid":"replica"}
            ]},
            "spec":{"containers":[{"name":"web","image":IMAGE}]},
            "status":{"phase":"Running","containerStatuses":[
                {"name":"web","imageID":format!("docker-pullable://{IMAGE}"),"image":"registry.example/team/app:latest",
                    "ready":true,"state":{"running":{}}},
                {"name":"sidecar","imageID":"registry.example/unverified:latest","image":"registry.example/unverified:latest",
                    "ready":true,"state":{"running":{}}},
            ]},
        });
        (vec![workload], vec![replica], vec![pod])
    }

    #[test]
    fn discovery_links_only_scoped_immutable_runtime_evidence_and_preserves_history() {
        let mut db = db();
        let scope = format!("{CTX}/{NS}");
        let image = asset_id("image", IMAGE);
        store(
            &db,
            &image,
            "image",
            "previous",
            TIME,
            json!({"digest":IMAGE,"scan_source":"Trivy"}),
        )
        .unwrap();
        for (id, scope) in [
            ("prior", &scope[..]),
            ("outside", "kube-fixture/development"),
        ] {
            store(
                &db,
                id,
                "container",
                id,
                TIME,
                json!({"scope":scope,"running":true}),
            )
            .unwrap();
        }

        let mut inventory = inventory(&[NS], false);
        let (sets, replicas, pods) = resources();
        inventory
            .insert(Some(NS), Resource::Workload, sets)
            .unwrap();
        inventory
            .insert(Some(NS), Resource::ReplicaSet, replicas)
            .unwrap();
        inventory.insert(Some(NS), Resource::Pod, pods).unwrap();
        let tx = db.transaction().unwrap();
        let discovered = record(&tx, inventory, TIME).unwrap();
        tx.commit().unwrap();
        assert_eq!(discovered.workloads, 1);
        assert_eq!(
            discovered.asset_id.as_deref(),
            Some(asset_id("namespace", &scope).as_str())
        );

        let workload = asset_id("workload", &format!("{CTX}/deployment"));
        let pod = asset_id("pod", &format!("{CTX}/pod"));
        let container = asset_id("container", &format!("{CTX}/pod/web"));
        for (source, target, kind) in [
            (workload, pod.clone(), "HOSTS"),
            (pod, container.clone(), "HOSTS"),
            (container.clone(), image.clone(), "RUNS"),
        ] {
            assert!(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM asset_links WHERE source_id=?1 AND target_id=?2 AND kind=?3)",
                params![source,target,kind], |row| row.get::<_,bool>(0),
            ).unwrap());
        }
        assert_eq!(existing(&db, &image).unwrap()["scan_source"], "Trivy");
        assert_eq!(existing(&db, &container).unwrap()["declared_image"], IMAGE);
        assert_eq!(existing(&db, "prior").unwrap()["discovery_state"], "absent");
        assert_eq!(existing(&db, "prior").unwrap()["running"], false);
        assert_eq!(existing(&db, "outside").unwrap()["running"], true);
        assert!(
            existing(&db, &asset_id("container", &format!("{CTX}/pod/sidecar"))).unwrap()["image"]
                .is_null()
        );
    }

    #[test]
    fn invalid_scope_cannot_modify_inventory() {
        let mut inventory = inventory(&[NS, "development"], false);
        let (_, _, mut pods) = resources();
        pods[0]["metadata"]["namespace"] = json!("development");
        assert!(inventory.insert(Some(NS), Resource::Pod, pods).is_err());
        assert!(
            inventory
                .namespaces
                .values()
                .all(|scope| scope.pods.is_empty())
        );
        assert!(
            settings_namespaces(&json!({"namespace_mode":"selected","namespaces":["-all"]}))
                .is_err()
        );
        assert_eq!(
            settings_namespaces(&json!({"namespace_mode":"all"})).unwrap(),
            None
        );
    }

    #[test]
    fn complete_cluster_inventory_marks_removed_namespaces_absent() {
        let mut db = db();
        let mut old = inventory(&[NS], true);
        let (_, _, pods) = resources();
        old.insert(None, Resource::Pod, pods).unwrap();
        let tx = db.transaction().unwrap();
        record(&tx, old, TIME).unwrap();
        tx.commit().unwrap();
        let container = asset_id("container", &format!("{CTX}/pod/web"));
        assert_eq!(existing(&db, &container).unwrap()["running"], true);

        let tx = db.transaction().unwrap();
        record(&tx, inventory(&["development"], true), TIME).unwrap();
        tx.commit().unwrap();
        let retired = existing(&db, &container).unwrap();
        assert_eq!(retired["running"], false);
        assert_eq!(retired["discovery_state"], "absent");
    }
}
