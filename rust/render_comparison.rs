use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::Path,
    process::Command,
    time::Duration,
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use yaml_rust2::Yaml;

use crate::{iac_preparation::yaml_documents, kubernetes::pod_spec_path};

type Error = Box<dyn std::error::Error + Send + Sync>;
const MAX_RENDER_BYTES: u64 = 1_048_576;
mod argo_helm;
mod helm_pin;
pub(crate) mod kustomize;
pub use argo_helm::{
    ArgoHelmManagedSources, ArgoHelmPin, ArgoHelmSources, inspect_argo_helm_sources,
    prepare_argo_helm_pin, prepare_argo_helm_pin_with_managed_sources,
    prepare_argo_helm_pin_with_resolved_chart,
};
pub use helm_pin::{HelmChart, HelmPin, prepare_helm_pin};
const MAX_CHART_BYTES: usize = 16 * 1024 * 1024;
pub use kustomize::{
    ArgoKustomizePin, compare_application_commits, compare_commits, prepare_application_pin,
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Resource {
    api_version: String,
    kind: String,
    namespace: String,
    name: String,
}

#[derive(Serialize)]
struct ImageChange {
    resource: Resource,
    container: String,
    container_type: &'static str,
    before: String,
    after: String,
}

#[derive(Default, Serialize)]
pub struct Comparison {
    #[serde(skip_serializing_if = "Option::is_none")]
    application_destination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chart_package_sha256: Option<String>,
    image_changes: Vec<ImageChange>,
    other_changes: Vec<Resource>,
    added: Vec<Resource>,
    removed: Vec<Resource>,
}

impl Comparison {
    pub fn verify_deployment_pin(
        &self,
        namespace: &str,
        deployment: &str,
        container: &str,
        before: &str,
        after: &str,
    ) -> Result<(), &'static str> {
        if namespace.is_empty() || crate::iac_preparation::replacement_pin(before, after).is_none()
        {
            return Err(
                "Supply an explicit namespace and different SHA-256 pins from the same upstream image repository.",
            );
        }
        self.verify_deployment_image(namespace, deployment, container, before, after)
    }

    pub fn verify_deployment_tag(
        &self,
        namespace: &str,
        deployment: &str,
        container: &str,
        before: &str,
        after: &str,
    ) -> Result<(), &'static str> {
        use crate::iac_preparation::commit_tag;
        if namespace.is_empty()
            || before == after
            || commit_tag(before).is_none()
            || commit_tag(before).map(|(repo, _)| repo) != commit_tag(after).map(|(repo, _)| repo)
        {
            return Err(
                "Supply different full Git commit tags from the same registry image repository.",
            );
        }
        self.verify_deployment_image(namespace, deployment, container, before, after)
    }

    pub(crate) fn verify_deployment_image(
        &self,
        namespace: &str,
        deployment: &str,
        container: &str,
        before: &str,
        after: &str,
    ) -> Result<(), &'static str> {
        if self
            .application_destination
            .as_deref()
            .is_some_and(|value| value != namespace)
        {
            return Err("The requested namespace differs from the Application destination.");
        }
        if !self.added.is_empty() || !self.removed.is_empty() || !self.other_changes.is_empty() {
            return Err(
                "The rendered candidate also changes resources or fields beyond the expected image pin.",
            );
        }
        let [change] = self.image_changes.as_slice() else {
            return Err("The rendered candidate must change exactly one container image.");
        };
        if change.resource.api_version != "apps/v1"
            || change.resource.kind != "Deployment"
            || (change.resource.namespace != namespace
                && !(change.resource.namespace.is_empty()
                    && self.application_destination.as_deref() == Some(namespace)))
            || change.resource.name != deployment
            || change.container_type != "containers"
            || change.container != container
            || change.before != before
            || change.after != after
        {
            return Err(
                "The rendered image change differs from the expected Deployment, container, or image references.",
            );
        }
        Ok(())
    }
}

fn read_yaml(path: &Path) -> Result<String, Error> {
    if !path.metadata()?.is_file() {
        return Err("Supply a regular Kubernetes YAML file.".into());
    }
    let mut yaml = String::new();
    File::open(path)?
        .take(MAX_RENDER_BYTES + 1)
        .read_to_string(&mut yaml)?;
    if yaml.len() as u64 > MAX_RENDER_BYTES {
        return Err("Kubernetes YAML files must be at most 1 MiB.".into());
    }
    Ok(yaml)
}

pub fn compare_files(before: &Path, after: &Path) -> Result<Comparison, Error> {
    compare(&read_yaml(before)?, &read_yaml(after)?)
}

pub fn compare_helm_values(
    chart: &Path,
    release: &str,
    namespace: &str,
    values: &Path,
    baseline_pin: &Path,
    candidate_pin: &Path,
    expected_chart: Option<&str>,
) -> Result<Comparison, Error> {
    if !chart.metadata()?.is_file() || chart.extension().is_none_or(|ext| ext != "tgz") {
        return Err("Supply a local Helm chart package (.tgz).".into());
    }
    if !crate::kubernetes::dns_label(release) || !crate::kubernetes::dns_label(namespace) {
        return Err("Supply a Helm release and namespace using lowercase DNS labels.".into());
    }
    let mut chart_bytes = Vec::new();
    File::open(chart)?
        .take(MAX_CHART_BYTES as u64 + 1)
        .read_to_end(&mut chart_bytes)?;
    if chart_bytes.len() > MAX_CHART_BYTES {
        return Err("Helm chart packages must be at most 16 MiB.".into());
    }
    let sha256 = format!("sha256:{:x}", Sha256::digest(&chart_bytes));
    if expected_chart.is_some_and(|expected| expected != sha256) {
        return Err("The Helm chart package SHA-256 does not match the expected digest.".into());
    }
    let workspace = tempfile::tempdir()?;
    let package = workspace.path().join("chart.tgz");
    fs::write(&package, chart_bytes)?;
    let shared = workspace.path().join("shared.yaml");
    fs::write(&shared, read_yaml(values)?)?;
    let render = |input: &Path, filename: &str| -> Result<String, Error> {
        let pin = workspace.path().join(filename);
        fs::write(&pin, read_yaml(input)?)?;
        let output = crate::preparation::run(
            Command::new("helm")
                .args(["template", release])
                .arg(&package)
                .args([
                    "--namespace",
                    namespace,
                    "--dry-run=client",
                    "--include-crds",
                    "-f",
                ])
                .arg(&shared)
                .arg("-f")
                .arg(&pin),
            Duration::from_secs(30),
        )
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                "Install Helm on PATH to render local chart packages."
            } else {
                "Helm could not render the chart package with the supplied values."
            }
        })?;
        if output.len() as u64 > MAX_RENDER_BYTES {
            return Err("Rendered manifests must be at most 1 MiB per revision.".into());
        }
        Ok(String::from_utf8(output)?)
    };
    let mut report = compare(
        &render(baseline_pin, "baseline.yaml")?,
        &render(candidate_pin, "candidate.yaml")?,
    )?;
    report.chart_package_sha256 = Some(sha256);
    Ok(report)
}

fn resources(raw: &str) -> Result<BTreeMap<Resource, Yaml>, Error> {
    let mut resources = BTreeMap::new();
    for doc in yaml_documents(raw)? {
        if doc.is_null() {
            continue;
        }
        let field = |value: &Yaml| {
            value
                .as_str()
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or("Every rendered resource needs an API version, kind, and metadata name.")
        };
        let namespace = match &doc["metadata"]["namespace"] {
            Yaml::BadValue | Yaml::Null => String::new(),
            value => field(value)?,
        };
        let key = Resource {
            api_version: field(&doc["apiVersion"])?,
            kind: field(&doc["kind"])?,
            namespace,
            name: field(&doc["metadata"]["name"])?,
        };
        if resources.insert(key, doc).is_some() {
            return Err(
                "The rendered input contains duplicate Kubernetes resource identities.".into(),
            );
        }
    }
    Ok(resources)
}

fn compare(before: &str, after: &str) -> Result<Comparison, Error> {
    let before = resources(before)?;
    let after = resources(after)?;
    let mut report = Comparison {
        added: after
            .keys()
            .filter(|key| !before.contains_key(*key))
            .cloned()
            .collect(),
        ..Comparison::default()
    };
    for (resource, original) in before {
        let Some(updated) = after.get(&resource) else {
            report.removed.push(resource);
            continue;
        };
        if same_yaml(&original, updated) {
            continue;
        }
        let mut expected = original;
        if let Some(path) = pod_spec_path(&resource.api_version, &resource.kind)
            && let Some(pod) = subobject(&mut expected, path)
        {
            let candidate = path.iter().fold(updated, |node, key| &node[*key]);
            for key in ["containers", "initContainers", "ephemeralContainers"] {
                if let Some(Yaml::Array(containers)) = subobject(pod, &[key]) {
                    for container in containers {
                        let (Some(name), Some(before)) =
                            (container["name"].as_str(), container["image"].as_str())
                        else {
                            continue;
                        };
                        let mut matches = candidate[key]
                            .as_vec()
                            .into_iter()
                            .flatten()
                            .filter(|entry| entry["name"].as_str() == Some(name));
                        let Some(after) = matches.next().and_then(|entry| entry["image"].as_str())
                        else {
                            continue;
                        };
                        if matches.next().is_none() && before != after {
                            report.image_changes.push(ImageChange {
                                resource: resource.clone(),
                                container: name.to_owned(),
                                container_type: key,
                                before: before.to_owned(),
                                after: after.to_owned(),
                            });
                            container["image"] = Yaml::String(after.to_owned());
                        }
                    }
                }
            }
        }
        if !same_yaml(&expected, updated) {
            report.other_changes.push(resource);
        }
    }
    Ok(report)
}

fn same_yaml(left: &Yaml, right: &Yaml) -> bool {
    match (left, right) {
        (Yaml::Hash(left), Yaml::Hash(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .all(|(key, value)| right.get(key).is_some_and(|other| same_yaml(value, other)))
        }
        (Yaml::Array(left), Yaml::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| same_yaml(left, right))
        }
        _ => left == right,
    }
}

fn subobject<'a>(mut value: &'a mut Yaml, path: &[&str]) -> Option<&'a mut Yaml> {
    for key in path {
        let Yaml::Hash(fields) = value else {
            return None;
        };
        value = fields.get_mut(&Yaml::String((*key).to_owned()))?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment(name: &str, image: &str, replicas: usize) -> String {
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n  namespace: test\n\
            spec:\n  replicas: {replicas}\n  template:\n    spec:\n      containers:\n      - name: app\n        image: {image}\n"
        )
    }

    #[test]
    fn compares_reordered_resources_and_retains_non_image_differences() {
        let before = format!(
            "{}---\n{}",
            deployment("api", "fixture/api:1", 1),
            deployment("worker", "fixture/worker:1", 1)
        );
        let after = format!(
            "{}---\n{}",
            deployment("worker", "fixture/worker:2", 2),
            deployment("api", "fixture/api:2", 1)
        );
        let report = compare(&before, &after).unwrap();
        assert_eq!(report.image_changes.len(), 2);
        assert_eq!(report.image_changes[0].resource.name, "api");
        assert_eq!(report.image_changes[0].after, "fixture/api:2");
        assert_eq!(report.other_changes.len(), 1);
        assert_eq!(report.other_changes[0].name, "worker");
        assert!(report.added.is_empty() && report.removed.is_empty());
    }

    #[test]
    fn reports_resource_identity_changes_and_rejects_duplicate_resources() {
        let before = deployment("api", "fixture/api:1", 1);
        let after = deployment("web", "fixture/api:1", 1);
        let report = compare(&before, &after).unwrap();
        assert_eq!(report.added[0].name, "web");
        assert_eq!(report.removed[0].name, "api");
        assert!(report.image_changes.is_empty());
        assert!(compare(&format!("{before}---\n{before}"), &after).is_err());
    }

    #[test]
    fn ignores_mapping_order_and_keeps_sequence_order() {
        let before = format!(
            "{}        args: [first, second]\n",
            deployment("api", "fixture/api:1", 1)
        );
        let after = deployment("api", "fixture/api:2", 1).replace(
            "        image: fixture/api:2",
            "        args: [first, second]\n        image: fixture/api:2",
        );
        let report = compare(&before, &after).unwrap();
        assert_eq!(report.image_changes.len(), 1);
        assert!(report.other_changes.is_empty());
        let reordered = after.replace("[first, second]", "[second, first]");
        assert_eq!(compare(&before, &reordered).unwrap().other_changes.len(), 1);
    }

    #[test]
    fn verifies_commit_tags_against_the_application_namespace() {
        let before = format!("registry.example/team/app:{}", "a".repeat(40));
        let after = format!("registry.example/team/app:{}", "b".repeat(40));
        let render = |image| deployment("api", image, 1).replace("  namespace: test\n", "");
        let mut report = compare(&render(&before), &render(&after)).unwrap();
        assert!(
            report
                .verify_deployment_tag("production", "api", "app", &before, &after)
                .is_err()
        );
        report.application_destination = Some("production".into());
        assert!(
            report
                .verify_deployment_tag("production", "api", "app", &before, &after)
                .is_ok()
        );
        assert!(
            report
                .verify_deployment_tag("acceptance", "api", "app", &before, &after)
                .is_err()
        );
        assert!(
            report
                .verify_deployment_pin("production", "api", "app", &before, &after)
                .is_err()
        );
    }

    #[test]
    fn verifies_one_exact_pin_and_rejects_collateral_changes() {
        let current = format!("registry.example/fixture/api@sha256:{}", "a".repeat(64));
        let replacement = format!("registry.example/fixture/api@sha256:{}", "b".repeat(64));
        let before = deployment("api", &current, 1);
        let after = deployment("api", &replacement, 1);
        let report = compare(&before, &after).unwrap();
        assert!(
            report
                .verify_deployment_pin("test", "api", "app", &current, &replacement)
                .is_ok()
        );
        assert!(
            report
                .verify_deployment_pin("other", "api", "app", &current, &replacement)
                .is_err()
        );
        let collateral = compare(&before, &deployment("api", &replacement, 2)).unwrap();
        assert!(
            collateral
                .verify_deployment_pin("test", "api", "app", &current, &replacement)
                .is_err()
        );
    }
}
