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
) -> Result<Option<Pin>, &'static str> {
    verify_with(settings, source, revision, |id, branch| {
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
) -> Result<Option<Pin>, &'static str> {
    verify_with(settings, source, revision, |id, branch| {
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
    let namespace = application_pin(&definition, name, namespace, source, revision, false)?;
    Ok(namespace.map(|application_namespace| Pin {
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

fn application_pin(
    app: &Value,
    name: &str,
    namespace: &str,
    repository: &str,
    revision: &str,
    synced: bool,
) -> Result<Option<String>, &'static str> {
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
    let mut source_pinned = false;
    let mut image_pinned = false;
    for (position, source) in sources(app)?.iter().enumerate() {
        if source["repoURL"].as_str().and_then(repo_identity) == Some(repository)
            && source["targetRevision"].as_str() == Some(revision)
            && (!synced || synced_revision(app, position) == revision)
        {
            source_pinned = true;
        }
        let helm = &source["helm"];
        let mut tag = helm["valuesObject"]["image"]["tag"].as_str();
        if let Some(parameters) = helm["parameters"].as_array() {
            for parameter in parameters {
                if parameter["name"].as_str() == Some("image.tag") {
                    tag = parameter["value"].as_str();
                }
            }
        }
        image_pinned |= tag == Some(revision);
    }
    Ok((source_pinned && image_pinned).then(|| application_namespace.into()))
}

pub(crate) fn synced(
    app: &Value,
    pin: &Pin,
    settings: &Value,
    source: &str,
    revision: &str,
) -> Result<bool, &'static str> {
    let field = |key| settings[key].as_str().unwrap_or_default();
    if application_pin(
        app,
        field("application"),
        field("namespace"),
        source,
        revision,
        true,
    )?
    .as_deref()
        != Some(pin.application_namespace.as_str())
        || app["status"]["sync"]["status"] != "Synced"
        || app["status"]["health"]["status"] != "Healthy"
    {
        return Ok(false);
    }
    let repo = repo_identity(&pin.repository)
        .ok_or("The infrastructure repository identity is invalid.")?;
    let live = sources(app)?;
    for declared in sources(&pin.definition)? {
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
            return Ok(false);
        }
    }
    if !app["status"]["resources"]
        .as_array()
        .is_some_and(|resources| {
            resources.iter().any(|resource| {
                resource["group"] == "apps"
                    && resource["kind"] == "Deployment"
                    && resource["name"] == field("deployment")
                    && resource["namespace"] == field("namespace")
            })
        })
    {
        return Err("Argo CD does not list the tracked Deployment as a managed resource.");
    }
    Ok(true)
}

fn repo_identity(url: &str) -> Option<&str> {
    remote_git::origin(url).map(|url| url.strip_suffix(".git").unwrap_or(url))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    - repoURL: https://git.example/team/infra.git
      path: charts/application
      helm:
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
                false,
            )
        };
        assert_eq!(check(&yaml).unwrap().as_deref(), Some("argocd"));
        assert_eq!(
            check(&yaml.replace("value: ", "value: old # ")).unwrap(),
            None
        );
        assert_eq!(
            check(&yaml.replace("/team/source", "/team/other")).unwrap(),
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
        live["status"] = json!({"sync":{"status":"Synced","revisions":[revision,infra_commit]},
            "health":{"status":"Healthy"},"resources":[{"group":"apps","kind":"Deployment","namespace":"production","name":"app"}]});
        let repo = "https://bitbucket.org/team/source.git";
        assert!(synced(&live, &pin, &settings, repo, &revision).unwrap());
        live["status"]["sync"]["revisions"][1] = json!("c".repeat(40));
        assert!(!synced(&live, &pin, &settings, repo, &revision).unwrap());
    }
}
