use super::*;

pub(crate) const PROBES: [(&str, &str, &str); 3] = [
    ("services", "services", "Service"),
    ("ingresses", "ingresses.networking.k8s.io", "Ingress"),
    ("deployments", "deployments.apps", "Deployment"),
];

pub(crate) struct Probe {
    pub(crate) namespace: Option<String>,
    pub(crate) name: &'static str,
    pub(crate) objects: Option<Vec<Value>>,
}

fn value<'a>(object: &'a Value, key: &str) -> &'a str {
    object[key]
        .as_str()
        .filter(|value| field(value))
        .unwrap_or_default()
}
fn items(object: &Value) -> impl Iterator<Item = &Value> {
    object.as_array().into_iter().flatten()
}

fn host(raw: &str) -> Option<String> {
    if !field(raw) {
        return None;
    }
    if let Ok(ip) = raw.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        });
    }
    let name = raw.trim_end_matches('.').to_ascii_lowercase();
    (name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }))
    .then_some(name)
}

fn resource_kind(metadata: &Value) -> Option<&'static str> {
    let name = value(metadata, "name");
    let words = name.split(['-', '_', '.']).collect::<Vec<_>>();
    if [
        "agent",
        "controller",
        "redis",
        "notifier",
        "notifications",
        "dex",
        "exporter",
        "database",
        "db",
        "jobservice",
        "trivy",
    ]
    .iter()
    .any(|token| words.contains(token))
        || name.contains("repo-server")
    {
        return None;
    }
    kind(name)
        .or_else(|| kind(value(&metadata["labels"], "app.kubernetes.io/name")))
        .or_else(|| kind(value(&metadata["labels"], "app.kubernetes.io/instance")))
}

struct Candidates<'a> {
    context: &'a str,
    id: &'a str,
    found: BTreeMap<String, Value>,
    seen: BTreeSet<(String, &'static str)>,
}

impl Candidates<'_> {
    fn add(
        &mut self,
        service: &'static str,
        namespace: &str,
        label: &str,
        endpoint: &str,
        source: (&str, &str),
    ) {
        let (probe, evidence) = source;
        if !field(endpoint) || !field(label) {
            return;
        }
        let scope = format!("{}/{namespace}", self.context);
        let identity = if endpoint.contains(".svc") || service == "argocd" {
            &scope
        } else {
            ""
        };
        let id = format!(
            "{:x}",
            Sha256::digest(format!("{service}/{endpoint}/{identity}"))
        );
        self.seen.insert((namespace.into(), service));
        self.found.entry(id.clone()).or_insert_with(|| {
            json!({"id":id,"kind":service,"endpoint":endpoint,"label":label,
            "namespace":namespace,"connection_id":self.id,"evidence":evidence,"probe":probe})
        });
    }
}

pub(crate) fn snapshot(
    context: &str,
    id: &str,
    scope: &str,
    probes: Vec<Probe>,
) -> Result<Snapshot, &'static str> {
    let mut objects = BTreeMap::<_, Vec<Value>>::new();
    let mut unavailable = BTreeSet::new();
    for probe in probes {
        if let Some(entries) = probe.objects {
            objects.entry(probe.name).or_default().extend(entries);
        } else {
            unavailable.insert((
                probe.namespace.unwrap_or_else(|| "*".into()),
                probe.name.into(),
            ));
        }
    }
    if objects.is_empty() {
        return Err(
            "The Kubernetes identity could not list delivery resources in the saved scope.",
        );
    }
    let mut services = BTreeMap::new();
    for object in objects.get("services").into_iter().flatten() {
        let meta = &object["metadata"];
        if let Some(service) = resource_kind(meta) {
            services.insert(
                (value(meta, "namespace"), value(meta, "name")),
                (service, object),
            );
        }
    }
    let mut candidates = Candidates {
        context,
        id,
        found: BTreeMap::new(),
        seen: BTreeSet::new(),
    };
    let mut external = BTreeSet::new();
    for ingress in objects.get("ingresses").into_iter().flatten() {
        let meta = &ingress["metadata"];
        let (namespace, name) = (value(meta, "namespace"), value(meta, "name"));
        let tls = items(&ingress["spec"]["tls"])
            .flat_map(|item| items(&item["hosts"]))
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>();
        for rule in items(&ingress["spec"]["rules"]) {
            let rule_host = value(rule, "host");
            let Some(hostname) = host(rule_host) else {
                continue;
            };
            let scheme = if tls.contains(rule_host) {
                "https"
            } else {
                "http"
            };
            for path in items(&rule["http"]["paths"]) {
                let backend = value(&path["backend"]["service"], "name");
                let Some(service) = services
                    .get(&(namespace, backend))
                    .map(|(kind, _)| *kind)
                    .or_else(|| kind(backend))
                    .or_else(|| resource_kind(meta))
                else {
                    continue;
                };
                let prefix = value(path, "path");
                let prefix = if prefix.starts_with('/')
                    && prefix
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
                {
                    prefix.trim_end_matches('/')
                } else {
                    ""
                };
                candidates.add(
                    service,
                    namespace,
                    name,
                    &format!("{scheme}://{hostname}{prefix}"),
                    ("ingresses", "Kubernetes Ingress"),
                );
                external.insert((namespace, backend));
            }
        }
    }
    for ((namespace, name), (kind, service)) in services {
        if external.contains(&(namespace, name)) {
            continue;
        }
        let mut endpoints = BTreeSet::new();
        for entry in items(&service["status"]["loadBalancer"]["ingress"]) {
            let Some(host) = host(value(entry, "hostname")).or_else(|| host(value(entry, "ip")))
            else {
                continue;
            };
            let mut web = false;
            for port in items(&service["spec"]["ports"]) {
                let Some(number) = port["port"]
                    .as_u64()
                    .filter(|number| (1..=65535).contains(number))
                else {
                    continue;
                };
                let name = value(port, "name");
                if !name.starts_with("http") && !matches!(number, 80 | 443 | 5000 | 8080 | 8443) {
                    continue;
                }
                let scheme = if name.contains("https") || matches!(number, 443 | 8443) {
                    "https"
                } else {
                    "http"
                };
                let endpoint =
                    if (scheme == "https" && number == 443) || (scheme == "http" && number == 80) {
                        format!("{scheme}://{host}")
                    } else {
                        format!("{scheme}://{host}:{number}")
                    };
                endpoints.insert(endpoint);
                web = true;
            }
            if !web {
                endpoints.insert(host);
            }
        }
        if endpoints.is_empty() {
            if let Some(endpoint) = host(&format!("{name}.{namespace}.svc")) {
                candidates.add(
                    kind,
                    namespace,
                    name,
                    &endpoint,
                    ("services", "Kubernetes Service"),
                );
            }
        } else {
            for endpoint in endpoints {
                candidates.add(
                    kind,
                    namespace,
                    name,
                    &endpoint,
                    ("services", "Kubernetes LoadBalancer Service"),
                );
            }
        }
    }
    for object in objects.get("deployments").into_iter().flatten() {
        let meta = &object["metadata"];
        let (namespace, name) = (value(meta, "namespace"), value(meta, "name"));
        let kind = resource_kind(meta).or_else(|| {
            items(&object["spec"]["template"]["spec"]["containers"])
                .find_map(|container| image_kind(value(container, "image")))
        });
        if let Some(kind) = kind
            && !candidates.seen.contains(&(namespace.into(), kind))
            && let Some(endpoint) = host(&format!("{name}.{namespace}.svc"))
        {
            candidates.add(
                kind,
                namespace,
                name,
                &endpoint,
                ("deployments", "Kubernetes Deployment"),
            );
        }
    }
    for object in objects.get("applications").into_iter().flatten() {
        let namespace = value(&object["metadata"], "namespace");
        if !candidates.seen.contains(&(namespace.into(), "argocd"))
            && let Some(endpoint) = host(&format!("{namespace}.svc"))
        {
            candidates.add(
                "argocd",
                namespace,
                &format!("Argo CD / {namespace}"),
                &endpoint,
                ("applications", "Argo CD Applications"),
            );
        }
    }
    Ok(Snapshot {
        source: format!("Kubernetes · {context} / {scope}"),
        entries: candidates.found,
        systemd: false,
        docker: None,
        source_type: Source::Kubernetes,
        unavailable,
    })
}
