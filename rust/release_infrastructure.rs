use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};

use crate::{iac_preparation, remote_git, secrets};

const SETTINGS: &str = "Configure the infrastructure repository, branch, Application file, name, and destination namespace in Release polling.";

pub(crate) struct Pin {
    pub(crate) commit: String,
    pub(crate) manifest: String,
    pub(crate) application_namespace: String,
    pub(crate) definition: Value,
    pub(crate) repository: String,
}

pub(crate) fn connection(raw: &str) -> Option<Value> {
    let data: Value = serde_json::from_str(raw).ok()?;
    connection_value(&data)
}

pub(crate) fn connection_value(data: &Value) -> Option<Value> {
    let target = data["target"]
        .as_str()
        .and_then(remote_git::origin)
        .or_else(|| data["canonical_url"].as_str().and_then(remote_git::origin))?;
    let credential = data["credential"]
        .as_str()
        .filter(|value| secrets::valid_reference(value))?;
    Some(json!({"target":target,"credential":credential}))
}

pub(crate) fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|segment| {
            segment.len() <= 63
                && segment
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && segment
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

pub(crate) fn verify(
    db: &Connection,
    settings: &Value,
    source: &str,
    revision: &str,
    image_tag: &str,
) -> Result<Option<Pin>, &'static str> {
    verify_with(settings, source, revision, image_tag, |id, branch| {
        let raw: Option<String> = db
            .query_row(
                "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| "Could not read the configured infrastructure connection.")?;
        let connection = raw.as_deref().and_then(connection).ok_or(SETTINGS)?;
        remote_git::checkout_branch(db, &connection, Some(branch))
    })
}

pub(crate) fn verify_postgres(
    db: &mut postgres::Client,
    settings: &Value,
    source: &str,
    revision: &str,
    image_tag: &str,
) -> Result<Option<Pin>, &'static str> {
    verify_with(settings, source, revision, image_tag, |id, branch| {
        let raw: Option<String> = db
            .query_opt(
                "SELECT data FROM inventory_connections WHERE id=$1 AND kind='repository'",
                &[&id],
            )
            .and_then(|row| row.map(|row| row.try_get(0)).transpose())
            .map_err(|_| "Could not read the configured infrastructure connection.")?;
        let connection = raw.as_deref().and_then(connection).ok_or(SETTINGS)?;
        remote_git::checkout_postgres_branch(db, &connection, Some(branch))
    })
}

fn verify_with(
    settings: &Value,
    source: &str,
    revision: &str,
    image_tag: &str,
    checkout: impl FnOnce(&str, &str) -> Result<remote_git::Checkout, &'static str>,
) -> Result<Option<Pin>, &'static str> {
    let field = |key| settings[key].as_str().unwrap_or_default();
    let file = field("infra_file");
    let branch = field("infra_branch");
    let name = field("application");
    let namespace = field("namespace");
    if !iac_preparation::valid_path(file)
        || !remote_git::valid_base(branch)
        || !valid_name(name)
        || !valid_name(namespace)
    {
        return Err(SETTINGS);
    }
    let checkout = checkout(field("infra_connection"), branch)?;
    let contents = iac_preparation::committed_manifest(checkout.path(), checkout.revision(), file)?;
    let definition = application(&contents)?;
    let namespace = application_pin(
        &definition,
        name,
        namespace,
        source,
        revision,
        image_tag,
        false,
    )?;
    Ok(namespace.map(|(application_namespace, _)| Pin {
        commit: checkout.revision().into(),
        manifest: file.into(),
        application_namespace,
        definition,
        repository: checkout.origin().into(),
    }))
}

fn application(contents: &str) -> Result<Value, &'static str> {
    let documents = iac_preparation::yaml_documents(contents)?;
    let [app] = documents.as_slice() else {
        return Err("The infrastructure file must contain one Argo CD Application.");
    };
    crate::kubernetes::yaml_json(app)
        .ok_or("The committed Application contains unsupported YAML values.")
}

fn sources(app: &Value) -> Result<&[Value], &'static str> {
    let spec = &app["spec"];
    match &spec["sources"] {
        Value::Array(values) => Ok(values),
        Value::Null => Ok(std::slice::from_ref(&spec["source"])),
        _ => Err("The Application sources are invalid."),
    }
}

fn synced_revision(app: &Value, position: usize) -> &Value {
    let sync = &app["status"]["sync"];
    if let Some(revisions) = sync["revisions"].as_array() {
        return revisions.get(position).unwrap_or(&Value::Null);
    }
    if position == 0 {
        &sync["revision"]
    } else {
        &Value::Null
    }
}

/// Return the live revisions in the exact order of an observed multi-source Application.
/// A pending comparison or a changed source yields no attestation.
pub(crate) fn attest_ordered_argo_sources<'a>(
    committed: &Value,
    live: &'a Value,
    deployment: Option<&str>,
) -> Result<Option<Vec<&'a str>>, &'static str> {
    let identity = |app: &Value| {
        app["kind"] == "Application"
            && app["apiVersion"]
                .as_str()
                .is_some_and(|version| version.starts_with("argoproj.io/"))
            && ["name", "namespace"]
                .iter()
                .all(|key| app["metadata"][*key].as_str().is_some_and(valid_name))
    };
    if !identity(committed) || !identity(live) {
        return Err("Supply Argo CD Applications with explicit names and namespaces.");
    }
    let destination = &committed["spec"]["destination"];
    let namespace = destination["namespace"]
        .as_str()
        .filter(|value| crate::kubernetes::dns_label(value))
        .ok_or("The committed Application needs an explicit destination namespace.")?;
    if live["apiVersion"] != committed["apiVersion"]
        || live["metadata"]["name"] != committed["metadata"]["name"]
        || live["metadata"]["namespace"] != committed["metadata"]["namespace"]
        || &live["spec"]["destination"] != destination
    {
        return Ok(None);
    }
    if live["status"]["sync"]["status"] != "Synced"
        || live["status"]["health"]["status"] != "Healthy"
    {
        return Ok(None);
    }
    let sources = sources(committed)?;
    if sources.len() < 2 || live["spec"]["sources"].as_array().map(Vec::as_slice) != Some(sources) {
        return Ok(None);
    }
    let sync = &live["status"]["sync"];
    if sync["comparedTo"]["sources"].as_array().map(Vec::as_slice) != Some(sources) {
        return Ok(None);
    }
    if !sync["comparedTo"]["destination"].is_null()
        && &sync["comparedTo"]["destination"] != destination
    {
        return Ok(None);
    }
    let Some(revisions) = sync["revisions"]
        .as_array()
        .filter(|revisions| revisions.len() == sources.len())
    else {
        return Ok(None);
    };
    let full_commit = crate::publication::commit_id;
    let revisions = sources
        .iter()
        .zip(revisions)
        .map(|(source, resolved)| {
            let repository = source["repoURL"]
                .as_str()
                .filter(|value| !value.is_empty())?;
            let resolved = resolved.as_str().filter(|value| !value.is_empty())?;
            let git = source["chart"].is_null() && !repository.starts_with("oci://");
            let pinned = source["targetRevision"]
                .as_str()
                .filter(|value| full_commit(value));
            (!git || full_commit(resolved) && pinned.is_none_or(|value| value == resolved))
                .then_some(resolved)
        })
        .collect::<Option<Vec<_>>>();
    if revisions.is_some()
        && let Some(deployment) = deployment
    {
        require_managed_deployment(live, namespace, deployment)?;
    }
    Ok(revisions)
}

fn require_managed_deployment(
    app: &Value,
    namespace: &str,
    name: &str,
) -> Result<(), &'static str> {
    if !app["status"]["resources"]
        .as_array()
        .is_some_and(|resources| {
            resources.iter().any(|resource| {
                resource["group"] == "apps"
                    && resource["kind"] == "Deployment"
                    && resource["name"] == name
                    && resource["namespace"] == namespace
            })
        })
    {
        return Err("Argo CD does not list the tracked Deployment as a managed resource.");
    }
    Ok(())
}

fn application_pin(
    app: &Value,
    name: &str,
    namespace: &str,
    repository: &str,
    revision: &str,
    image_tag: &str,
    synced: bool,
) -> Result<Option<(String, Option<usize>)>, &'static str> {
    if app["kind"].as_str() != Some("Application")
        || !app["apiVersion"]
            .as_str()
            .is_some_and(|version| version.starts_with("argoproj.io/"))
    {
        return Err("The infrastructure file must declare an Argo CD Application.");
    }
    let application_namespace = app["metadata"]["namespace"]
        .as_str()
        .filter(|value| valid_name(value))
        .ok_or("The committed Application needs an explicit namespace.")?;
    let spec = &app["spec"];
    let destination = &spec["destination"];
    let in_cluster = destination["server"].as_str() == Some("https://kubernetes.default.svc")
        || destination["server"].as_str().is_none_or(str::is_empty)
            && destination["name"].as_str() == Some("in-cluster");
    if !in_cluster
        || app["metadata"]["name"].as_str() != Some(name)
        || destination["namespace"].as_str() != Some(namespace)
    {
        return Err(
            "The committed Application does not match the configured name or in-cluster destination.",
        );
    }
    let repository = repo_identity(repository)
        .ok_or("The tracked application has no valid HTTPS source repository.")?;
    let sources = sources(app)?;
    let mut pinned_sources = Vec::new();
    let mut helm_sources = Vec::new();
    let mut kustomize_sources = Vec::new();
    for (position, source) in sources.iter().enumerate() {
        if source["repoURL"].as_str().and_then(repo_identity) == Some(repository)
            && source["targetRevision"].as_str() == Some(revision)
            && (!synced || synced_revision(app, position) == revision)
        {
            pinned_sources.push(source);
            if source["helm"].is_null()
                && source["chart"].is_null()
                && source["path"].as_str().is_some_and(|path| !path.is_empty())
                && kustomize_tag(source, image_tag)
            {
                kustomize_sources.push(position);
            }
        }
        let helm = &source["helm"];
        let parameters = helm["parameters"].as_array().into_iter().flatten();
        let mut tags = parameters.filter(|parameter| parameter["name"] == "image.tag");
        let tag = match tags.next() {
            Some(parameter) if tags.next().is_none() => parameter["value"].as_str(),
            Some(_) => return Ok(None),
            None => helm["valuesObject"]["image"]["tag"].as_str(),
        };
        if tag == Some(revision) {
            helm_sources.push(source);
        }
    }
    let helm_pinned = match (pinned_sources.as_slice(), helm_sources.as_slice()) {
        ([source], [chart]) => helm_values_source_matches(sources, source, chart),
        _ => false,
    };
    Ok(match (helm_pinned, kustomize_sources.as_slice()) {
        (true, []) => Some((application_namespace.into(), None)),
        (false, [position]) => Some((application_namespace.into(), Some(*position))),
        _ => None,
    })
}

fn helm_values_source_matches(sources: &[Value], source: &Value, chart: &Value) -> bool {
    if std::ptr::eq(source, chart) {
        return true;
    }
    let aliases: Vec<_> = chart["helm"]["valueFiles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|file| file.as_str()?.strip_prefix('$')?.split_once('/'))
        .map(|(alias, _)| alias)
        .collect();
    // Older layouts carry a build commit source without external values files.
    if aliases.is_empty() && sources.iter().all(|source| source["ref"].is_null()) {
        return true;
    }
    let Some(alias) = source["ref"].as_str().filter(|alias| !alias.is_empty()) else {
        return false;
    };
    aliases.contains(&alias)
        && sources
            .iter()
            .filter(|source| source["ref"] == alias)
            .count()
            == 1
}

fn kustomize_tag(source: &Value, image_tag: &str) -> bool {
    let Some((repository, _)) = image_tag.rsplit_once(':') else {
        return false;
    };
    let Some(images) = source["kustomize"]["images"].as_array() else {
        return false;
    };
    fn rule(entry: &Value) -> Option<(&str, &str)> {
        let rule = entry.as_str()?;
        if let Some((key, target)) = rule.split_once('=') {
            return Some((key, target));
        }
        let name = rule.split_once('@').map_or(rule, |(name, _)| name);
        let key = name
            .rsplit_once(':')
            .filter(|(_, suffix)| !suffix.contains('/'))
            .map_or(name, |(key, _)| key);
        Some((key, rule))
    }
    // The full output reference must appear once. Reject another rule for the same
    // source name or for the output repository, either of which can change the result.
    let mut candidates = images
        .iter()
        .filter_map(rule)
        .filter(|(_, target)| *target == image_tag);
    let Some((key, _)) = candidates.next() else {
        return false;
    };
    if candidates.next().is_some() || key.is_empty() {
        return false;
    }
    !images
        .iter()
        .filter_map(rule)
        .any(|(other, target)| target != image_tag && (other == key || other == repository))
}

pub(crate) fn synced(
    app: &Value,
    pin: &Pin,
    settings: &Value,
    source: &str,
    revision: &str,
    image_tag: &str,
) -> Result<Option<Vec<Value>>, &'static str> {
    let field = |key| settings[key].as_str().unwrap_or_default();
    let Some((application_namespace, kustomize_source)) = application_pin(
        app,
        field("application"),
        field("namespace"),
        source,
        revision,
        image_tag,
        true,
    )?
    else {
        return Ok(None);
    };
    if application_namespace != pin.application_namespace
        || app["status"]["sync"]["status"] != "Synced"
        || app["status"]["health"]["status"] != "Healthy"
    {
        return Ok(None);
    }
    let repo = repo_identity(&pin.repository)
        .ok_or("The infrastructure repository identity is invalid.")?;
    let live = sources(app)?;
    let declared = sources(&pin.definition)?;
    if application_pin(
        &pin.definition,
        field("application"),
        field("namespace"),
        source,
        revision,
        image_tag,
        false,
    )?
    .is_none_or(|(_, position)| position != kustomize_source)
    {
        return Ok(None);
    }
    let source_revisions = if let Some(position) = kustomize_source {
        let Some(expected) = declared.get(position) else {
            return Ok(None);
        };
        let source = &live[position];
        if ["repoURL", "targetRevision", "path", "kustomize"]
            .iter()
            .any(|field| source[*field] != expected[*field])
        {
            return Ok(None);
        }
        Vec::new()
    } else if live.len() > 1 {
        // Argo applies sources and Helm values files in order.
        let Some(revisions) = attest_ordered_argo_sources(&pin.definition, app, None)? else {
            return Ok(None);
        };
        live.iter().zip(revisions).enumerate().map(|(position, (source, revision))| {
            json!({
                "position": position + 1,
                "reference": source["ref"].as_str().or_else(|| source["chart"].as_str()).or_else(|| source["path"].as_str()),
                "revision": revision
            })
        }).collect()
    } else {
        if live != declared {
            return Ok(None);
        }
        Vec::new()
    };
    for declared in declared {
        if declared["repoURL"].as_str().and_then(repo_identity) == Some(repo)
            && (declared["path"].is_string() || declared["chart"].is_string())
            && !live.iter().enumerate().any(|(position, source)| {
                source["repoURL"].as_str().and_then(repo_identity) == Some(repo)
                    && source["path"] == declared["path"]
                    && source["chart"] == declared["chart"]
                    && source["helm"]["releaseName"] == declared["helm"]["releaseName"]
                    && synced_revision(app, position).as_str() == Some(pin.commit.as_str())
            })
        {
            return Ok(None);
        }
    }
    require_managed_deployment(app, field("namespace"), field("deployment"))?;
    Ok(Some(source_revisions))
}

fn repo_identity(url: &str) -> Option<&str> {
    remote_git::origin(url).map(|url| url.strip_suffix(".git").unwrap_or(url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attests_a_branch_only_from_matching_live_argo_sources() {
        let chart = "a".repeat(40);
        let values = "b".repeat(40);
        let committed = json!({
            "apiVersion":"argoproj.io/v1alpha1","kind":"Application",
            "metadata":{"name":"shop","namespace":"argocd"},
            "spec":{"destination":{"name":"in-cluster","namespace":"production"},"sources":[
                {"repoURL":"https://git.example/team/infra.git","targetRevision":"main","path":"charts/shop",
                    "helm":{"valueFiles":["$values/common.yaml","$values/production.yaml"]}},
                {"repoURL":"https://git.example/team/source.git","targetRevision":values,"ref":"values"}
            ]}
        });
        let mut live = committed.clone();
        live["status"] = json!({
            "sync":{"status":"Synced","revisions":[chart,values],"comparedTo":{
                "sources":committed["spec"]["sources"],"destination":committed["spec"]["destination"]
            }},"health":{"status":"Healthy"},
            "resources":[{"group":"apps","kind":"Deployment","name":"shop","namespace":"production"}]
        });
        assert_eq!(
            attest_ordered_argo_sources(&committed, &live, Some("shop")).unwrap(),
            Some(vec![chart.as_str(), values.as_str()])
        );
        assert!(attest_ordered_argo_sources(&committed, &live, Some("other")).is_err());
        for (path, replacement) in [
            ("/metadata/name", json!("other")),
            ("/metadata/namespace", json!("other")),
            ("/spec/destination/namespace", json!("other")),
            ("/status/sync/status", json!("OutOfSync")),
            ("/status/health/status", json!("Degraded")),
            (
                "/status/sync/comparedTo/destination/namespace",
                json!("other"),
            ),
            ("/spec/sources/0/targetRevision", json!("other")),
            (
                "/status/sync/comparedTo/sources/0/targetRevision",
                json!("other"),
            ),
            ("/status/sync/revisions", json!([values, chart])),
            ("/status/sync/revisions", json!([chart])),
            ("/status/sync/revisions", json!(["main", values])),
            ("/status/sync/revisions", json!([chart, "c".repeat(40)])),
        ] {
            let mut changed = live.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            assert_eq!(
                attest_ordered_argo_sources(&committed, &changed, Some("shop")).unwrap(),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn application_requires_both_pins_and_honors_helm_parameter_precedence() {
        let revision = "a".repeat(40);
        let yaml = format!(
            r#"
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: app
  namespace: argocd
spec:
  destination:
    server: https://kubernetes.default.svc
    namespace: production
  sources:
    - repoURL: https://bitbucket.org/team/source
      targetRevision: "{revision}"
      ref: values
    - repoURL: https://git.example/team/infra.git
      path: charts/application
      helm:
        valueFiles:
          - $values/values.yaml
          - $values/production.yaml
        valuesObject:
          image:
            tag: "{revision}"
        parameters:
          - name: image.tag
            value: "{revision}"
"#
        );
        let check = |contents: &str| {
            application_pin(
                &application(contents)?,
                "app",
                "production",
                "https://bitbucket.org/team/source.git",
                &revision,
                "",
                false,
            )
        };
        assert_eq!(check(&yaml).unwrap(), Some(("argocd".into(), None)));
        assert_eq!(
            check(&yaml.replace("value: ", "value: old # ")).unwrap(),
            None
        );
        assert_eq!(
            check(&yaml.replace("/team/source", "/team/other")).unwrap(),
            None
        );
        assert_eq!(
            check(&yaml.replace("ref: values", "ref: unused")).unwrap(),
            None
        );
        assert_eq!(
            check(&yaml.replace(
                "path: charts/application",
                "ref: values\n      path: charts/application"
            ))
            .unwrap(),
            None
        );
        assert!(check(&yaml.replace("namespace: production", "namespace: staging")).is_err());
        assert!(check(&format!("{yaml}\n---\n{yaml}")).is_err());
        let definition = application(&yaml).unwrap();
        let infra_commit = "b".repeat(40);
        let pin = Pin {
            commit: infra_commit.clone(),
            manifest: "app.yaml".into(),
            application_namespace: "argocd".into(),
            definition: definition.clone(),
            repository: "https://git.example/team/infra.git".into(),
        };
        let settings = json!({"application":"app","namespace":"production","deployment":"app"});
        let mut live = definition;
        live["status"] = json!({"sync":{"status":"Synced","revisions":[revision,infra_commit],
            "comparedTo":{"sources":live["spec"]["sources"]}},
            "health":{"status":"Healthy"},"resources":[{"group":"apps","kind":"Deployment","namespace":"production","name":"app"}]});
        let repo = "https://bitbucket.org/team/source.git";
        assert_eq!(
            synced(&live, &pin, &settings, repo, &revision, "").unwrap(),
            Some(vec![
                json!({"position":1,"reference":"values","revision":revision}),
                json!({"position":2,"reference":"charts/application","revision":infra_commit}),
            ])
        );
        let mut edited = live.clone();
        edited["spec"]["sources"][1]["helm"]["valueFiles"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(
            synced(&edited, &pin, &settings, repo, &revision, "")
                .unwrap()
                .is_none()
        );
        edited = live.clone();
        edited["spec"]["sources"][1]["path"] = json!("charts/other");
        assert!(
            synced(&edited, &pin, &settings, repo, &revision, "")
                .unwrap()
                .is_none()
        );
        edited = live.clone();
        edited["spec"]["sources"][0]["ref"] = json!("other");
        assert!(
            synced(&edited, &pin, &settings, repo, &revision, "")
                .unwrap()
                .is_none()
        );
        edited = live.clone();
        edited["spec"]["sources"][1]["helm"]["parameters"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"image.tag","value":revision}));
        assert!(
            application_pin(&edited, "app", "production", repo, &revision, "", true)
                .unwrap()
                .is_none()
        );
        live["status"]["sync"]["revisions"][1] = json!("c".repeat(40));
        assert!(
            synced(&live, &pin, &settings, repo, &revision, "")
                .unwrap()
                .is_none()
        );

        let overlay_pin = Pin {
            repository: "https://git.example/team/deploy.git".into(),
            ..pin
        };
        let check = |live: &Value| {
            synced(live, &overlay_pin, &settings, repo, &revision, "")
                .unwrap()
                .is_some()
        };
        assert!(check(&live));
        for invalid in [
            json!([revision]),
            json!([revision, "main"]),
            json!([revision, "", infra_commit]),
        ] {
            live["status"]["sync"]["revisions"] = invalid;
            assert!(!check(&live));
        }
        let mut pinned_chart = overlay_pin;
        pinned_chart.definition["spec"]["sources"][1]["targetRevision"] = json!(infra_commit);
        live["spec"] = pinned_chart.definition["spec"].clone();
        live["status"]["sync"]["revisions"] = json!([revision, infra_commit]);
        assert!(
            synced(&live, &pinned_chart, &settings, repo, &revision, "")
                .unwrap()
                .is_none()
        );
        live["status"]["sync"]["comparedTo"]["sources"] = live["spec"]["sources"].clone();
        live["status"]["sync"]["revisions"] = json!([revision, "c".repeat(40)]);
        assert!(
            synced(&live, &pinned_chart, &settings, repo, &revision, "")
                .unwrap()
                .is_none()
        );
        live["status"]["sync"]["revisions"][1] = json!(infra_commit);
        assert!(
            synced(&live, &pinned_chart, &settings, repo, &revision, "")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn kustomize_release_needs_the_exact_artifact_and_the_same_committed_source() {
        let revision = "a".repeat(40);
        let repo = "https://bitbucket.org/team/source.git";
        let image_tag = format!("registry.example:5000/team/app:{revision}");
        let committed = json!({
            "apiVersion":"argoproj.io/v1alpha1","kind":"Application",
            "metadata":{"name":"app","namespace":"argocd"},
            "spec":{"destination":{"name":"in-cluster","namespace":"production"},"source":{
                "repoURL":repo,"targetRevision":revision,"path":"overlays/production",
                "kustomize":{"images":[format!("app={image_tag}"),"sidecar=registry.example/team/sidecar:stable"]}
            }}
        });
        let settings = json!({"application":"app","namespace":"production","deployment":"app"});
        let pin = Pin {
            commit: "b".repeat(40),
            manifest: "apps/app.yaml".into(),
            application_namespace: "argocd".into(),
            definition: committed.clone(),
            repository: "https://bitbucket.org/team/deploy.git".into(),
        };
        let check = |application: &Value| {
            synced(application, &pin, &settings, repo, &revision, &image_tag)
                .unwrap()
                .is_some()
        };
        let mut live = committed;
        live["status"] = json!({"sync":{"status":"Synced","revision":revision},
            "health":{"status":"Healthy"},"resources":[{"group":"apps","kind":"Deployment","namespace":"production","name":"app"}]});
        assert!(check(&live));
        let mut edited = live.clone();
        edited["spec"]["source"]["path"] = json!("overlays/acceptance");
        assert!(!check(&edited));
        edited = live.clone();
        edited["spec"]["source"]["kustomize"]["images"][0] =
            json!(format!("app=registry.example:5000/team/other:{revision}"));
        assert!(!check(&edited));
        edited = live.clone();
        edited["spec"]["source"]["kustomize"]["images"][1] =
            json!("app=registry.example/team/app:stale");
        assert!(!check(&edited));
        edited = live.clone();
        edited["spec"]["source"]["helm"]["parameters"] =
            json!([{"name":"image.tag","value":revision}]);
        assert!(!check(&edited));
        live["status"]["sync"]["revision"] = json!("c".repeat(40));
        assert!(!check(&live));
    }
}
