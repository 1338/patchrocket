pub mod discovery;
mod eks;
pub(crate) mod postgres;

use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use yaml_rust2::{
    Yaml, YamlLoader,
    parser::{Event, Parser},
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Missing,
    Held { reason: &'static str },
    Unavailable { reason: &'static str },
    Unmatched,
    Verified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    context: String,
    namespace: String,
    deployment: String,
    container: String,
    declared_images: Vec<String>,
    runtime_image: String,
}

#[derive(PartialEq, Eq)]
struct Plan {
    raw: String,
    status: &'static str,
    approval: String,
    check: String,
    target: Target,
    iac: bool,
}

#[derive(PartialEq, Eq)]
struct Cluster {
    auth: KubeAuth,
    id: String,
    name: String,
    raw: String,
}

#[derive(PartialEq, Eq)]
enum KubeAuth {
    Worker,
    Managed(String),
}

#[derive(Debug, Serialize)]
struct Evidence {
    passed: bool,
    expected: u64,
    ready: u64,
    unexpected: u64,
    issues: Vec<&'static str>,
    deployment_uid: String,
    generation: u64,
    resource_version: String,
    ready_pod_uids: Vec<String>,
}

pub fn verify_iac(db: &mut Connection, id: &str, connection: &str) -> Result<Outcome, Error> {
    verify(db, id, connection, |db| iac_plan(db, id), inspect)
}

pub fn verify_staged(
    db: &mut Connection,
    id: &str,
    connection: &str,
    namespace: &str,
    deployment: &str,
    container: &str,
    image: &str,
) -> Result<Outcome, Error> {
    verify(
        db,
        id,
        connection,
        |db| staged_plan(db, id, connection, namespace, deployment, container, image),
        inspect,
    )
}

pub fn connections_for_iac(db: &Connection, id: &str) -> Result<Vec<Value>, Error> {
    let Ok(plan) = iac_plan(db, id)? else {
        return Ok(Vec::new());
    };
    let mut statement = db.prepare(
        "SELECT id, name, data FROM inventory_connections WHERE kind = 'cluster'
         AND json_extract(data, '$.target') = ?1 ORDER BY lower(name), id",
    )?;
    let rows = statement
        .query_map([&plan.target.context], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut options = Vec::new();
    for (id, name, raw) in rows {
        if connection_auth(&serde_json::from_str(&raw)?, &plan.target).is_some() {
            options.push(json!({"id":id,"name":name}));
        }
    }
    Ok(options)
}

fn verify(
    db: &mut Connection,
    id: &str,
    connection: &str,
    load: impl Fn(&Connection) -> Result<Result<Plan, Outcome>, Error>,
    observe: impl FnOnce(&Connection, &Target, &Cluster) -> Result<Evidence, &'static str>,
) -> Result<Outcome, Error> {
    let plan = match load(db)? {
        Ok(plan) => plan,
        Err(outcome) => return Ok(outcome),
    };
    let Some(cluster) = load_cluster(db, connection, &plan.target)? else {
        return Ok(Outcome::Held {
            reason: "Choose a Kubernetes connection for the traced context and namespace.",
        });
    };
    let evidence = observe(db, &plan.target, &cluster);

    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if load(&tx)?.ok().as_ref() != Some(&plan)
        || load_cluster(&tx, connection, &plan.target)?.as_ref() != Some(&cluster)
    {
        return Ok(Outcome::Held {
            reason: "The approved remediation or Kubernetes connection changed during verification.",
        });
    }
    let at: String = tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')",
        [],
        |row| row.get(0),
    )?;
    let outcome = match evidence {
        Err(reason) => {
            audit(
                &tx,
                id,
                "rollout_unavailable",
                &at,
                &json!({
                    "connection":cluster.id, "connection_name":cluster.name, "note":reason
                }),
            )?;
            Outcome::Unavailable { reason }
        }
        Ok(evidence) => {
            let passed = evidence.passed;
            let record = runtime_record(&plan, &cluster, &evidence)?;
            audit(
                &tx,
                id,
                if plan.iac { "rollout_check" } else { "check" },
                &at,
                &record,
            )?;
            if passed {
                let mut data: Value = serde_json::from_str(&plan.raw)?;
                data["deployed_at"] = json!(at);
                let changed = tx.execute(
                    "UPDATE changes SET status = 'deployed', data = ?2 WHERE id = ?1 AND status = ?3 AND data = ?4",
                    params![id, data.to_string(), plan.status, plan.raw],
                )?;
                if changed != 1 {
                    return Ok(Outcome::Held {
                        reason: "The approved change advanced before recording Kubernetes evidence.",
                    });
                }
                audit(
                    &tx,
                    id,
                    "transition",
                    &at,
                    &json!({
                        "to":"deployed", "note":if plan.iac {
                            "Observed the verified upstream digest in all ready Kubernetes replicas."
                        } else { "Observed the verified registry digest in every replica of the selected Kubernetes deployment." }
                    }),
                )?;
                Outcome::Verified
            } else {
                Outcome::Unmatched
            }
        }
    };
    tx.commit()?;
    Ok(outcome)
}

fn runtime_record(plan: &Plan, cluster: &Cluster, evidence: &Evidence) -> Result<Value, Error> {
    let mut record = serde_json::to_value(evidence)?;
    record["label"] = json!(if plan.iac {
        "IaC rollout digest"
    } else {
        "Kubernetes running image"
    });
    record["round"] = json!(0);
    record["image"] = json!(plan.target.runtime_image);
    record["connection"] = json!(cluster.id);
    record["connection_name"] = json!(cluster.name);
    record["context"] = json!(plan.target.context);
    record["namespace"] = json!(plan.target.namespace);
    record["deployment"] = json!(plan.target.deployment);
    record["container"] = json!(plan.target.container);
    record["log"] = json!(format!(
        "{}/{} ready at {}",
        evidence.ready, evidence.expected, plan.target.runtime_image
    ));
    Ok(record)
}

fn load_change(db: &Connection, id: &str) -> rusqlite::Result<Option<(String, String, String)>> {
    db.query_row(
        "SELECT strategy, status, data FROM changes WHERE id = ?1",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()
}

fn iac_plan(db: &Connection, id: &str) -> Result<Result<Plan, Outcome>, Error> {
    iac_plan_with(
        load_change(db, id)?,
        || approval(db, id).map_err(Into::into),
        || latest_check(db, id, "Upstream image rescan"),
    )
}

fn iac_plan_with(
    change: Option<(String, String, String)>,
    approval: impl FnOnce() -> Result<Option<String>, Error>,
    check: impl FnOnce() -> Result<Option<(String, Value)>, Error>,
) -> Result<Result<Plan, Outcome>, Error> {
    let Some((strategy, status, raw)) = change else {
        return Ok(Err(Outcome::Missing));
    };
    if strategy != "iac-image" || status != "approved" {
        return held("Approve the infrastructure update before verifying the deployed digest.");
    }
    let data: Value = serde_json::from_str(&raw)?;
    let spec = &data["plan"];
    let artifact = &data["image_verification"];
    let target = (
        spec["context"].as_str(),
        spec["namespace"].as_str(),
        spec["deployment"].as_str(),
        spec["container"].as_str(),
        spec["fixed"].as_str(),
        artifact["image"].as_str(),
        data["finding"]["advisory"].as_str(),
    );
    let (
        Some(context),
        Some(namespace),
        Some(deployment),
        Some(container),
        Some(declared),
        Some(image),
        Some(advisory),
    ) = target
    else {
        return held("The approved infrastructure remediation is missing traced target evidence.");
    };
    let Some((declared_repo, declared_digest)) = registry_digest(declared) else {
        return held("The infrastructure update has no approved digest-pinned image declaration.");
    };
    let Some((image_repo, image_digest)) = registry_digest(image) else {
        return held("The infrastructure update has no verified runtime image digest.");
    };
    let root_verified = artifact["digests"].as_array().is_some_and(|digests| {
        digests.first().is_some_and(|root| root == declared_digest)
            && digests.iter().any(|digest| digest == image_digest)
    });
    let advisory_verified = !advisory.is_empty()
        && artifact["advisories"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item == advisory));
    if !valid_scope(context, namespace, deployment, container)
        || declared_repo != image_repo
        || !root_verified
        || !advisory_verified
        || data["candidate_image"] != image
        || !valid_patch(&data)
    {
        return held(
            "The approved infrastructure update has incomplete verified image provenance.",
        );
    }
    let Some(approval) = approval()? else {
        return held("The infrastructure update requires recorded patch approval.");
    };
    let Some((check, result)) = check()? else {
        return held("The upstream image requires a passing scan before rollout verification.");
    };
    if check >= approval
        || result["passed"] != true
        || !(result["image"] == image && result["advisory"] == advisory
            || result["log"] == format!("{image} · {advisory} absent"))
    {
        return held(
            "The upstream image assessment does not match the approved infrastructure update.",
        );
    }
    Ok(Ok(Plan {
        raw,
        status: "approved",
        approval,
        check,
        iac: true,
        target: Target {
            context: context.into(),
            namespace: namespace.into(),
            deployment: deployment.into(),
            container: container.into(),
            declared_images: vec![declared.into(), image.into()],
            runtime_image: image.into(),
        },
    }))
}

fn staged_plan(
    db: &Connection,
    id: &str,
    connection: &str,
    namespace: &str,
    deployment: &str,
    container: &str,
    image: &str,
) -> Result<Result<Plan, Outcome>, Error> {
    let cluster: Option<String> = db
        .query_row(
            "SELECT data FROM inventory_connections WHERE id = ?1 AND kind = 'cluster'",
            [connection],
            |row| row.get(0),
        )
        .optional()?;
    staged_plan_with(
        staged_evidence(db, id, image)?,
        cluster.as_deref(),
        [namespace, deployment, container, image],
        |namespace_id| {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id = ?1 AND kind = 'namespace')",
                [namespace_id],
                |row| row.get(0),
            )?)
        },
    )
}

struct StagedEvidence {
    raw: String,
    approval: String,
    check: String,
}

pub(crate) fn export_manifest(
    db: &Connection,
    id: &str,
    source: &Path,
    container: &str,
    image: &str,
) -> Result<String, Error> {
    let snapshot = db.unchecked_transaction()?;
    let evidence = staged_evidence(&snapshot, id, image)?;
    snapshot.commit()?;
    render_staged_manifest(evidence, source, container, image)
}

fn render_staged_manifest(
    evidence: Result<StagedEvidence, Outcome>,
    source: &Path,
    container: &str,
    image: &str,
) -> Result<String, Error> {
    match evidence {
        Ok(_) => {}
        Err(Outcome::Held { reason }) => return Err(reason.into()),
        Err(_) => return Err("The staged change could not be found.".into()),
    }
    const MAX_BYTES: usize = 1_000_000;
    if !source.metadata()?.is_file() {
        return Err("Choose a Deployment YAML file.".into());
    }
    let mut raw = String::new();
    std::fs::File::open(source)?
        .take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut raw)?;
    if raw.len() > MAX_BYTES {
        return Err("Choose a Deployment YAML file no larger than 1 MB.".into());
    }
    let mut documents = crate::iac_preparation::yaml_documents(&raw)?;
    let [deployment] = documents.as_mut_slice() else {
        return Err("Expected one Kubernetes apps/v1 Deployment.".into());
    };
    if deployment["apiVersion"].as_str() != Some("apps/v1")
        || deployment["kind"].as_str() != Some("Deployment")
    {
        return Err("Expected one Kubernetes apps/v1 Deployment.".into());
    }
    let containers = &deployment["spec"]["template"]["spec"]["containers"];
    let mut matches = containers
        .as_vec()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, entry)| entry["name"].as_str() == Some(container));
    let Some((index, entry)) = matches.next() else {
        return Err("The named container must occur exactly once.".into());
    };
    if matches.next().is_some() {
        return Err("The named container must occur exactly once.".into());
    }
    let mut updated = entry
        .as_hash()
        .cloned()
        .ok_or("Expected a container mapping.")?;
    updated.insert(Yaml::String("image".into()), Yaml::String(image.into()));
    let mut containers = containers
        .as_vec()
        .cloned()
        .ok_or("Expected a container list.")?;
    containers[index] = Yaml::Hash(updated);
    fn replace(document: &mut Yaml, keys: &[&str], value: Yaml) -> Result<(), Error> {
        let Some((key, rest)) = keys.split_first() else {
            *document = value;
            return Ok(());
        };
        let Yaml::Hash(mapping) = document else {
            return Err("Expected a Deployment container list.".into());
        };
        let entry = mapping
            .get_mut(&Yaml::String((*key).into()))
            .ok_or("Expected a Deployment container list.")?;
        replace(entry, rest, value)
    }
    replace(
        deployment,
        &["spec", "template", "spec", "containers"],
        Yaml::Array(containers),
    )?;
    let mut rendered = String::new();
    yaml_rust2::YamlEmitter::new(&mut rendered).dump(deployment)?;
    if crate::iac_preparation::yaml_documents(&rendered)? != documents {
        return Err("The rendered Deployment did not preserve the manifest fields.".into());
    }
    Ok(rendered)
}

fn staged_evidence(
    db: &Connection,
    id: &str,
    image: &str,
) -> Result<Result<StagedEvidence, Outcome>, Error> {
    staged_evidence_with(
        load_change(db, id)?,
        image,
        || Ok(approval(db, id)?),
        || latest_check(db, id, "Rebuilt image scan"),
    )
}

fn staged_evidence_with(
    change: Option<(String, String, String)>,
    image: &str,
    approval: impl FnOnce() -> Result<Option<String>, Error>,
    check: impl FnOnce() -> Result<Option<(String, Value)>, Error>,
) -> Result<Result<StagedEvidence, Outcome>, Error> {
    let Some((strategy, status, raw)) = change else {
        return Ok(Err(Outcome::Missing));
    };
    if status != "monitoring" || matches!(strategy.as_str(), "iac-image" | "standalone-binary") {
        return held("Stage the rebuilt image before checking the running Kubernetes digest.");
    }
    let data: Value = serde_json::from_str(&raw)?;
    let candidate = data["candidate_image"]
        .as_str()
        .filter(|digest| sha256_digest(digest));
    let Some(candidate) = candidate else {
        return held("The staged rebuild is missing its verified image digest.");
    };
    if registry_digest(image).is_none()
        || !data["candidate_registry_digests"]
            .as_array()
            .is_some_and(|digests| digests.iter().any(|digest| digest == image))
    {
        return held("Choose a registry digest associated with the staged image.");
    }
    let Some(approval) = approval()? else {
        return held("The staged image requires recorded patch approval.");
    };
    let Some((check, result)) = check()? else {
        return held("The staged image requires a passing rebuilt image scan.");
    };
    if check <= approval
        || result["passed"] != true
        || !(result["image"] == candidate
            || result["log"].as_str().is_some_and(|log| {
                log.rsplit_once(" · ")
                    .is_some_and(|(_, digest)| digest == candidate)
            }))
    {
        return held("The scan does not match the approved staged image.");
    }
    Ok(Ok(StagedEvidence {
        raw,
        approval,
        check,
    }))
}

fn staged_plan_with(
    evidence: Result<StagedEvidence, Outcome>,
    cluster: Option<&str>,
    [namespace, deployment, container, image]: [&str; 4],
    registered: impl FnOnce(&str) -> Result<bool, Error>,
) -> Result<Result<Plan, Outcome>, Error> {
    let StagedEvidence {
        raw,
        approval,
        check,
    } = match evidence {
        Ok(evidence) => evidence,
        Err(outcome) => return Ok(Err(outcome)),
    };
    let cluster: Value = cluster
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null);
    let context = cluster["target"].as_str().unwrap_or_default();
    if !valid_scope(context, namespace, deployment, container) {
        return held("Choose a Kubernetes connection, namespace, deployment and container.");
    }
    let namespace_id = hash(format!("namespace/{context}/{namespace}").as_bytes());
    if !registered(&namespace_id)? {
        return held("Register the selected Kubernetes namespace before observing the deployment.");
    }
    Ok(Ok(Plan {
        raw,
        status: "monitoring",
        approval,
        check,
        iac: false,
        target: Target {
            context: context.into(),
            namespace: namespace.into(),
            deployment: deployment.into(),
            container: container.into(),
            declared_images: vec![image.into()],
            runtime_image: image.into(),
        },
    }))
}

fn held<T>(reason: &'static str) -> Result<Result<T, Outcome>, Error> {
    Ok(Err(Outcome::Held { reason }))
}

fn valid_patch(data: &Value) -> bool {
    data["patch"]
        .as_str()
        .is_some_and(|patch| !patch.is_empty() && data["patch_sha256"] == hash(patch.as_bytes()))
}

fn approval(db: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    db.query_row(
        "SELECT id FROM audit WHERE change_id = ?1 AND kind = 'transition' AND json_extract(data, '$.to') = 'approved'
         ORDER BY id DESC LIMIT 1", [id], |row| row.get(0),
    ).optional()
}

fn latest_check(db: &Connection, id: &str, label: &str) -> Result<Option<(String, Value)>, Error> {
    db.query_row(
        "SELECT id,data FROM audit WHERE change_id = ?1 AND kind = 'check' AND json_extract(data, '$.label') = ?2
          ORDER BY id DESC LIMIT 1",
        params![id,label], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?)),
    ).optional()?.map(|(id,raw)| Ok((id,serde_json::from_str(&raw)?))).transpose()
}

fn load_cluster(db: &Connection, id: &str, target: &Target) -> Result<Option<Cluster>, Error> {
    let row = db
        .query_row(
            "SELECT name, data FROM inventory_connections WHERE id = ?1 AND kind = 'cluster'",
            [id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    let Some((name, raw)) = row else {
        return Ok(None);
    };
    let data: Value = serde_json::from_str(&raw)?;
    Ok(connection_auth(&data, target).map(|auth| Cluster {
        auth,
        id: id.to_owned(),
        name,
        raw,
    }))
}

fn connection_auth(data: &Value, target: &Target) -> Option<KubeAuth> {
    if data["target"] != target.context || !covers_namespace(data, &target.namespace) {
        return None;
    }
    saved_auth(data)
}

fn saved_auth(data: &Value) -> Option<KubeAuth> {
    let reference = data["credential"]
        .as_str()
        .filter(|value| !value.is_empty());
    match (data["credential_mode"].as_str(), reference) {
        (Some("worker"), None) if data["credential"].is_null() || data["credential"] == "" => {
            Some(KubeAuth::Worker)
        }
        (Some("managed"), Some(reference)) if managed_reference(reference) => {
            Some(KubeAuth::Managed(reference.to_owned()))
        }
        (None, Some(reference))
            if data["credential_mode"].is_null() && managed_reference(reference) =>
        {
            Some(KubeAuth::Managed(reference.to_owned()))
        }
        _ => None,
    }
}

pub(crate) fn release_auth_status(
    data: &Value,
    workload_namespace: Option<&str>,
) -> (&'static str, bool, bool) {
    let workload = saved_auth(data);
    let workload_access_required = workload.is_none();
    let workload_scope_mismatch =
        workload_namespace.is_some_and(|namespace| !covers_namespace(data, namespace));
    let argo = match data["argo_credential"]
        .as_str()
        .filter(|reference| !reference.is_empty())
    {
        Some(reference)
            if managed_reference(reference)
                && data["argo_namespace"]
                    .as_str()
                    .is_some_and(|value| !value.is_empty()) =>
        {
            "dedicated"
        }
        Some(_) => "required",
        None => match workload {
            Some(KubeAuth::Worker) => "worker",
            Some(KubeAuth::Managed(_)) => "cluster",
            None => "required",
        },
    };
    (argo, workload_access_required, workload_scope_mismatch)
}

fn managed_reference(reference: &str) -> bool {
    reference.split_once(':').is_some_and(|(manager, locator)| {
        (1..=32).contains(&manager.len())
            && manager
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && manager
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && (1..=1024).contains(&locator.len())
            && !locator.starts_with('-')
            && !locator.chars().any(char::is_control)
    })
}

fn covers_namespace(data: &Value, namespace: &str) -> bool {
    match data["namespace_mode"].as_str() {
        Some("all") => return true,
        Some("selected") => {
            return data["namespaces"]
                .as_array()
                .is_some_and(|namespaces| namespaces.iter().any(|entry| entry == namespace));
        }
        None if data["namespace_mode"].is_null() => {}
        _ => return false,
    }
    if data["all_namespaces"] == true || data["all_namespaces"] == "1" {
        return true;
    }
    if let Some(namespaces) = data["namespaces"].as_array() {
        return namespaces.iter().any(|entry| entry == namespace);
    }
    data["namespace"]
        .as_str()
        .filter(|name| !name.is_empty())
        .unwrap_or("default")
        == namespace
}

fn valid_scope(context: &str, namespace: &str, deployment: &str, container: &str) -> bool {
    !context.is_empty()
        && context.len() <= 253
        && context.trim() == context
        && !context.chars().any(char::is_control)
        && dns_label(namespace)
        && dns_label(container)
        && deployment.len() <= 253
        && deployment.split('.').all(dns_label)
}

fn dns_label(value: &str) -> bool {
    let alnum = |byte: &u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9');
    value.len() <= 63
        && value.as_bytes().first().is_some_and(alnum)
        && value.as_bytes().last().is_some_and(alnum)
        && value
            .as_bytes()
            .iter()
            .all(|byte| alnum(byte) || *byte == b'-')
}

fn registry_digest(value: &str) -> Option<(&str, &str)> {
    if value.len() > 512
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-/:@".contains(&byte))
    {
        return None;
    }
    let (reference, digest) = value.split_once('@')?;
    if !sha256_digest(digest) {
        return None;
    }
    let (registry, path) = reference.split_once('/')?;
    if registry.is_empty() || path.split('/').any(str::is_empty) {
        return None;
    }
    let tail = path.rsplit('/').next()?;
    let name = tail.split_once(':').map_or(tail, |(name, _)| name);
    if name.is_empty() {
        return None;
    }
    Some((
        &reference[..reference.len() - tail.len() + name.len()],
        digest,
    ))
}

fn sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn inspect(db: &Connection, target: &Target, cluster: &Cluster) -> Result<Evidence, &'static str> {
    let scratch = scoped_config(db, &target.context, &cluster.auth)?;
    inspect_config(target, scratch.path())
}

fn inspect_config(target: &Target, scratch: &Path) -> Result<Evidence, &'static str> {
    let context = format!("--context={}", target.context);
    let config_path = scratch.join("kubeconfig");
    let config = format!("--kubeconfig={}", config_path.display());
    let cache = format!("--cache-dir={}", scratch.join("cache").display());
    let namespace = format!("--namespace={}", target.namespace);
    let base = [
        &config[..],
        &context,
        &namespace,
        &cache,
        "--request-timeout=20s",
        "get",
    ];
    let mut deployment = base.to_vec();
    deployment.extend(["deployments.apps", &target.deployment, "-o", "json"]);
    let state = kubectl(&deployment, 2_000_000, "the Deployment")?;
    let mut replicasets = base.to_vec();
    replicasets.extend(["replicasets.apps", "--chunk-size=0", "-o", "json"]);
    let replicas = kubectl(&replicasets, 20_000_000, "ReplicaSets")?;
    let mut pods = base.to_vec();
    pods.extend(["pods", "--chunk-size=0", "-o", "json"]);
    let pods = kubectl(&pods, 20_000_000, "pods")?;
    let confirmed = kubectl(&deployment, 2_000_000, "the Deployment")?;
    evaluate(target, &state, &replicas, &pods, &confirmed)
}

pub(crate) fn release_runtime(
    db: &Connection,
    settings: &Value,
    pin: &crate::release_infrastructure::Pin,
    artifact: &Value,
    source: &str,
    revision: &str,
) -> Result<Option<Value>, &'static str> {
    release_runtime_with(
        settings,
        pin,
        artifact,
        source,
        revision,
        |id| {
            Ok(db
                .query_row(
                    "SELECT name,data FROM inventory_connections WHERE id=?1 AND kind='cluster'",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?)
        },
        |context, auth| scoped_config(db, context, auth),
    )
}

pub(crate) fn release_runtime_postgres(
    db: &mut ::postgres::Client,
    settings: &Value,
    pin: &crate::release_infrastructure::Pin,
    artifact: &Value,
    source: &str,
    revision: &str,
) -> Result<Option<Value>, &'static str> {
    let db = std::cell::RefCell::new(db);
    release_runtime_with(
        settings,
        pin,
        artifact,
        source,
        revision,
        |id| {
            Ok(db
                .borrow_mut()
                .query_opt(
                    "SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='cluster'",
                    &[&id],
                )?
                .map(|r| Ok::<_, ::postgres::Error>((r.try_get(0)?, r.try_get(1)?)))
                .transpose()?)
        },
        |context, auth| {
            scoped_config_with(context, auth, |reference| {
                crate::secrets::bundle_postgres(&mut **db.borrow_mut(), reference)
            })
        },
    )
}

fn release_runtime_with(
    settings: &Value,
    pin: &crate::release_infrastructure::Pin,
    artifact: &Value,
    source: &str,
    revision: &str,
    mut load: impl FnMut(&str) -> Result<Option<(String, String)>, Error>,
    mut config: impl FnMut(&str, &KubeAuth) -> Result<tempfile::TempDir, &'static str>,
) -> Result<Option<Value>, &'static str> {
    let field = |key| settings[key].as_str().unwrap_or_default();
    let connection = field("cluster_connection");
    let (connection_name, raw) = load(connection)
        .map_err(|_| "Could not read the saved Kubernetes connection.")?
        .ok_or("Choose a saved Kubernetes connection for this release.")?;
    let scope: Value =
        serde_json::from_str(&raw).map_err(|_| "The saved Kubernetes connection is invalid.")?;
    let context = scope["target"].as_str().unwrap_or_default();
    let (namespace, deployment, container) =
        (field("namespace"), field("deployment"), field("container"));
    let application = field("application");
    if !valid_scope(context, namespace, deployment, container)
        || !crate::release_infrastructure::valid_name(application)
        || !dns_label(&pin.application_namespace)
    {
        return Err("Configure a valid Kubernetes deployment, container, and Application target.");
    }
    let image = artifact["image"]
        .as_str()
        .ok_or("The scanned artifact lacks an immutable digest.")?;
    let (repository, digest) =
        registry_digest(image).ok_or("The scanned artifact lacks an immutable registry digest.")?;
    let tag = format!("{repository}:{revision}");
    if artifact["tag"] != tag {
        return Err("The scanned artifact does not match the tracked release tag.");
    }
    let mut declared_images = vec![tag];
    let digests = artifact["digests"]
        .as_array()
        .filter(|digests| (1..=2).contains(&digests.len()))
        .ok_or("The scanned artifact lacks its platform evidence.")?;
    for candidate in digests {
        let candidate = candidate
            .as_str()
            .filter(|value| sha256_digest(value))
            .ok_or("The scanned artifact lists an invalid registry digest.")?;
        declared_images.push(format!("{repository}@{candidate}"));
    }
    if !digests.iter().any(|entry| entry == digest) {
        return Err("The scanned artifact is missing the selected platform digest.");
    }
    let target = Target {
        context: context.into(),
        namespace: namespace.into(),
        deployment: deployment.into(),
        container: container.into(),
        declared_images,
        runtime_image: image.into(),
    };
    let auth = connection_auth(&scope, &target)
        .ok_or("The saved Kubernetes connection does not cover the target workload namespace.")?;
    let argo_namespace = scope["argo_namespace"]
        .as_str()
        .filter(|value| !value.is_empty());
    if argo_namespace.is_some_and(|value| value != pin.application_namespace)
        || argo_namespace.is_none() && !covers_namespace(&scope, &pin.application_namespace)
    {
        return Err("The Application namespace is outside the saved Argo CD scope.");
    }
    let dedicated = match scope["argo_credential"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        Some(reference) if argo_namespace.is_some() && managed_reference(reference) => {
            Some(KubeAuth::Managed(reference.into()))
        }
        Some(_) => {
            return Err("Configure a managed Argo CD credential and its Application namespace.");
        }
        None => None,
    };
    let workload_config = config(context, &auth)?;
    let argo_config = dedicated
        .as_ref()
        .map(|auth| config(context, auth))
        .transpose()?;
    if let Some(argo) = &argo_config
        && cluster_endpoint(argo.path())? != cluster_endpoint(workload_config.path())?
    {
        return Err("The Argo CD and workload credentials must address the same Kubernetes API.");
    }
    let argo_config = argo_config.as_ref().unwrap_or(&workload_config);
    let config = format!(
        "--kubeconfig={}",
        argo_config.path().join("kubeconfig").display()
    );
    let cache = format!("--cache-dir={}", argo_config.path().join("cache").display());
    let context_arg = format!("--context={context}");
    let namespace_arg = format!("--namespace={}", pin.application_namespace);
    let read = || {
        kubectl(
            &[
                &config,
                &cache,
                &context_arg,
                &namespace_arg,
                "--request-timeout=20s",
                "get",
                "applications.argoproj.io",
                application,
                "-o",
                "json",
            ],
            2_000_000,
            "the Argo CD Application",
        )
    };
    let app = read()?;
    if !crate::release_infrastructure::synced(&app, pin, settings, source, revision)? {
        return Ok(None);
    }
    let result = inspect_config(&target, workload_config.path())?;
    let confirmed = read()?;
    let stable = ["uid", "resourceVersion"].iter().all(|key| {
        app["metadata"][*key]
            .as_str()
            .is_some_and(|value| !value.is_empty() && confirmed["metadata"][*key] == value)
    });
    if !stable
        || !crate::release_infrastructure::synced(&confirmed, pin, settings, source, revision)?
    {
        return Ok(None);
    }
    if load(connection).map_err(|_| "Could not recheck the saved Kubernetes connection.")?
        != Some((connection_name, raw))
    {
        return Err("The Kubernetes connection changed during release verification.");
    }
    let mut evidence = serde_json::to_value(&result)
        .map_err(|_| "Could not encode the release runtime observation.")?;
    evidence["detail"] = json!(format!(
        "{} of {} replicas ready on the scanned digest",
        result.ready, result.expected
    ));
    evidence["image"] = json!(image);
    Ok(Some(evidence))
}

fn cluster_endpoint(directory: &Path) -> Result<Value, &'static str> {
    let file = std::fs::File::open(directory.join("kubeconfig"))
        .map_err(|_| "Could not read the scoped Kubernetes configuration.")?;
    let config: Value = serde_json::from_reader(file)
        .map_err(|_| "Could not read the scoped Kubernetes configuration.")?;
    let cluster = &config["clusters"][0]["cluster"];
    Ok(json!([
        cluster["server"],
        cluster["tls-server-name"],
        cluster["certificate-authority-data"]
    ]))
}

fn scoped_config(
    db: &Connection,
    context_name: &str,
    auth: &KubeAuth,
) -> Result<tempfile::TempDir, &'static str> {
    scoped_config_with(context_name, auth, |reference| {
        crate::secrets::bundle(db, reference)
    })
}

fn scoped_config_with(
    context_name: &str,
    auth: &KubeAuth,
    read_bundle: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<tempfile::TempDir, &'static str> {
    let context = format!("--context={context_name}");
    let scratch = tempfile::tempdir().map_err(|_| "Could not isolate the worker kubeconfig.")?;
    let config = match auth {
        KubeAuth::Worker => {
            let config = kubectl(
                &[
                    &context,
                    "config",
                    "view",
                    "--minify",
                    "--flatten",
                    "--raw",
                    "-o",
                    "json",
                ],
                1_000_000,
                "the worker kubeconfig",
            )?;
            if !config_matches(&config, context_name) {
                return Err(
                    "The worker kubeconfig did not resolve the registered Kubernetes context with TLS validation.",
                );
            }
            config
        }
        KubeAuth::Managed(reference) => {
            let bundle = read_bundle(reference)
                .map_err(|_| "Could not read the configured managed Kubernetes credential.")?;
            if bundle["kubeconfig"].is_null() {
                eks::config(&bundle, context_name, scratch.path())?
            } else {
                let source = bundle["kubeconfig"]
                    .as_str()
                    .ok_or("The managed bundle requires an inline kubeconfig.")?;
                managed_config(source, context_name)?
            }
        }
    };
    let config_path = scratch.path().join("kubeconfig");
    let bytes =
        serde_json::to_vec(&config).map_err(|_| "Could not isolate the worker kubeconfig.")?;
    let mut file = tempfile::NamedTempFile::new_in(scratch.path())
        .map_err(|_| "Could not isolate the worker kubeconfig.")?;
    file.write_all(&bytes)
        .map_err(|_| "Could not isolate the worker kubeconfig.")?;
    let _persisted = file
        .persist(&config_path)
        .map_err(|_| "Could not isolate the worker kubeconfig.")?;

    Ok(scratch)
}

fn config_matches(config: &Value, context: &str) -> bool {
    if config["kind"] != "Config" || config["current-context"] != context {
        return false;
    }
    let Some(entries) = config["contexts"]
        .as_array()
        .filter(|entries| entries.len() == 1)
    else {
        return false;
    };
    let Some(clusters) = config["clusters"]
        .as_array()
        .filter(|entries| entries.len() == 1)
    else {
        return false;
    };
    entries[0]["name"] == context
        && entries[0]["context"]["cluster"] == clusters[0]["name"]
        && clusters[0]["cluster"]["server"]
            .as_str()
            .is_some_and(|server| server.starts_with("https://"))
        && clusters[0]["cluster"]["insecure-skip-tls-verify"] != true
}

fn parse_managed_config(source: &str) -> Result<Value, &'static str> {
    const INVALID: &str =
        "The managed bundle requires valid YAML or JSON with one inline kubeconfig.";
    if source.is_empty() || source.len() > 131_072 {
        return Err(INVALID);
    }
    let mut parser = Parser::new_from_str(source);
    let mut depth = 0usize;
    loop {
        let (event, _) = parser.next_token().map_err(|_| INVALID)?;
        match event {
            Event::StreamEnd => break,
            Event::Scalar(_, _, 0, None) => {}
            Event::MappingStart(0, None) | Event::SequenceStart(0, None) if depth < 24 => {
                depth += 1
            }
            Event::MappingEnd | Event::SequenceEnd => depth = depth.saturating_sub(1),
            Event::StreamStart | Event::DocumentStart | Event::DocumentEnd => {}
            _ => return Err(INVALID),
        }
    }
    let documents = YamlLoader::load_from_str(source).map_err(|_| INVALID)?;
    let [document] = documents.as_slice() else {
        return Err(INVALID);
    };
    let config = yaml_json(document).ok_or(INVALID)?;
    if config["kind"] != "Config"
        || !(config["apiVersion"].is_null() || config["apiVersion"] == "v1")
    {
        return Err(INVALID);
    }
    Ok(config)
}

fn managed_config(source: &str, context: &str) -> Result<Value, &'static str> {
    let config = parse_managed_config(source)?;
    select_managed_config(&config, context)
}

pub(crate) fn validate_managed_bundle(bundle: &Value, context: &str) -> Result<(), &'static str> {
    if bundle["kubeconfig"].is_null() {
        return eks::validate(bundle);
    }
    let source = bundle["kubeconfig"]
        .as_str()
        .ok_or("Supply an inline kubeconfig in the managed bundle.")?;
    let config = parse_managed_config(source)?;
    if !context.is_empty() {
        return select_managed_config(&config, context).map(drop);
    }
    config["contexts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["name"].as_str().filter(|name| !name.is_empty()))
        .find_map(|name| select_managed_config(&config, name).ok())
        .map(drop)
        .ok_or("The managed kubeconfig must include a context with inline credentials and HTTPS.")
}

fn select_managed_config(config: &Value, context: &str) -> Result<Value, &'static str> {
    const INVALID: &str =
        "The managed bundle requires valid YAML or JSON with one inline kubeconfig.";
    let selected = named(&config["contexts"], context)
        .ok_or("The managed kubeconfig does not contain the registered context.")?;
    let cluster_name = selected["context"]["cluster"].as_str().ok_or(INVALID)?;
    let user_name = selected["context"]["user"].as_str().ok_or(INVALID)?;
    let cluster = &named(&config["clusters"], cluster_name).ok_or(INVALID)?["cluster"];
    let user = &named(&config["users"], user_name).ok_or(INVALID)?["user"];
    if !safe_managed_cluster(cluster) || !safe_managed_user(user) {
        return Err(
            "Managed kubeconfig requires HTTPS, inline credentials, and no plugins or external paths.",
        );
    }
    // Serialize only the selected tuple. Other contexts and arbitrary extensions never reach kubectl.
    Ok(json!({
        "apiVersion":"v1", "kind":"Config", "current-context":context,
        "contexts":[{"name":context,"context":{"cluster":"patchrocket","user":"patchrocket"}}],
        "clusters":[{"name":"patchrocket","cluster":cluster}],
        "users":[{"name":"patchrocket","user":user}],
    }))
}

pub(crate) fn yaml_json(value: &Yaml) -> Option<Value> {
    match value {
        Yaml::String(value) => Some(json!(value)),
        Yaml::Integer(value) => Some(json!(value)),
        Yaml::Boolean(value) => Some(json!(value)),
        Yaml::Null => Some(Value::Null),
        Yaml::Array(values) => values
            .iter()
            .map(yaml_json)
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Yaml::Hash(values) => values
            .iter()
            .map(|(key, value)| Some((key.as_str()?.to_owned(), yaml_json(value)?)))
            .collect::<Option<serde_json::Map<_, _>>>()
            .map(Value::Object),
        _ => None,
    }
}

fn allowed_keys(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|fields| fields.keys().all(|key| allowed.contains(&key.as_str())))
}

fn safe_managed_cluster(cluster: &Value) -> bool {
    if !allowed_keys(
        cluster,
        &["server", "certificate-authority-data", "tls-server-name"],
    ) {
        return false;
    }
    let server = cluster["server"]
        .as_str()
        .filter(|value| {
            value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".:/-[]".contains(&byte))
        })
        .and_then(|value| reqwest::Url::parse(value).ok());
    if !server.is_some_and(|server| {
        server.scheme() == "https"
            && server.host().is_some()
            && server.username().is_empty()
            && server.password().is_none()
            && server.path() == "/"
            && server.query().is_none()
            && server.fragment().is_none()
    }) {
        return false;
    }
    if let Some(ca) = cluster.get("certificate-authority-data")
        && !base64_data(ca)
    {
        return false;
    }
    cluster.get("tls-server-name").is_none_or(|value| {
        value.as_str().is_some_and(|name| {
            (1..=253).contains(&name.len())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-:".contains(&byte))
        })
    })
}

fn safe_managed_user(user: &Value) -> bool {
    if !allowed_keys(
        user,
        &["token", "client-certificate-data", "client-key-data"],
    ) {
        return false;
    }
    let token = user.get("token");
    let certificate = user.get("client-certificate-data");
    let key = user.get("client-key-data");
    let inline_token = token.is_some_and(|value| {
        value.as_str().is_some_and(|token| {
            !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic())
        })
    });
    let inline_certificate = certificate.is_some_and(base64_data) && key.is_some_and(base64_data);
    (inline_token || (inline_certificate && token.is_none()))
        && ((certificate.is_none() && key.is_none()) || inline_certificate)
}

fn base64_data(value: &Value) -> bool {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    value
        .as_str()
        .filter(|raw| !raw.is_empty())
        .is_some_and(|raw| STANDARD.decode(raw).is_ok())
}

fn evaluate(
    target: &Target,
    state: &Value,
    replicasets: &Value,
    pods: &Value,
    confirmed: &Value,
) -> Result<Evidence, &'static str> {
    let deployment_uid = identity(state, target)?;
    let generation = state["metadata"]["generation"]
        .as_u64()
        .filter(|generation| *generation > 0)
        .ok_or("Kubernetes returned incomplete Deployment generation metadata.")?;
    let resource_version = state["metadata"]["resourceVersion"]
        .as_str()
        .filter(|version| !version.is_empty())
        .ok_or("Kubernetes returned incomplete Deployment resource-version metadata.")?;
    let confirmed_uid = identity(confirmed, target)?;
    let expected = match state["spec"].get("replicas") {
        None => 1,
        Some(value) => value
            .as_u64()
            .ok_or("Kubernetes returned an invalid Deployment replica count.")?,
    };
    if [replicasets, pods].iter().any(|list| {
        let continued = &list["metadata"]["continue"];
        !continued.is_null() && continued != ""
    }) {
        return Err("Kubernetes returned incomplete paginated replica evidence.");
    }
    let known_replicas = replicasets["items"]
        .as_array()
        .ok_or("Kubernetes returned an invalid ReplicaSet list.")?;
    let known_pods = pods["items"]
        .as_array()
        .ok_or("Kubernetes returned an invalid pod list.")?;
    let mut owners = HashMap::new();
    for replica in known_replicas {
        if controller(replica, "Deployment") == Some(deployment_uid) {
            let uid = namespace_uid(replica, target, "ReplicaSet")?;
            if owners
                .insert(uid, !replica["metadata"]["deletionTimestamp"].is_null())
                .is_some()
            {
                return Err("Kubernetes returned duplicate ReplicaSet identities.");
            }
        }
    }
    let mut uids = HashSet::new();
    let mut ready_pod_uids = Vec::new();
    let mut unexpected = 0u64;
    for pod in known_pods {
        let Some(retiring) = controller(pod, "ReplicaSet").and_then(|owner| owners.get(owner))
        else {
            continue;
        };
        let phase = pod["status"]["phase"].as_str();
        if matches!(phase, Some("Succeeded" | "Failed")) {
            continue;
        }
        let uid = namespace_uid(pod, target, "Pod")?;
        if !uids.insert(uid) {
            return Err("Kubernetes returned duplicate pod identities.");
        }
        let actual = named(&pod["status"]["containerStatuses"], &target.container);
        let ready = named_type(&pod["status"]["conditions"], "Ready")
            .is_some_and(|condition| condition["status"] == "True");
        if !retiring
            && phase == Some("Running")
            && ready
            && pod["metadata"]["deletionTimestamp"].is_null()
            && actual.is_some_and(|container| {
                container["ready"] == true
                    && container["state"]["running"].is_object()
                    && container["imageID"]
                        .as_str()
                        .is_some_and(|value| runtime_image(value) == target.runtime_image)
            })
        {
            ready_pod_uids.push(uid.to_owned());
        } else {
            unexpected += 1;
        }
    }
    ready_pod_uids.sort();
    let ready = ready_pod_uids.len() as u64;
    let declared = named(
        &state["spec"]["template"]["spec"]["containers"],
        &target.container,
    )
    .and_then(|container| container["image"].as_str());
    let checks = [
        (expected > 0, "The Deployment requests no replicas."),
        (
            declared.is_some_and(|declared| {
                target.declared_images.iter().any(|image| image == declared)
            }),
            "The Deployment template has a different container image.",
        ),
        (
            state["status"]["observedGeneration"].as_u64() == Some(generation),
            "Kubernetes has yet to observe the current Deployment generation.",
        ),
        (
            state["status"]["availableReplicas"].as_u64() == Some(expected),
            "The available replica count differs from the requested count.",
        ),
        (
            expected == ready,
            "The ready replica count at the verified digest differs from the requested count.",
        ),
        (
            unexpected == 0,
            "Some active pods are terminating or have no ready container at the verified digest.",
        ),
        (
            confirmed_uid == deployment_uid
                && confirmed["metadata"]["resourceVersion"] == resource_version
                && confirmed["metadata"]["generation"].as_u64() == Some(generation)
                && confirmed["spec"] == state["spec"]
                && confirmed["status"] == state["status"],
            "The Deployment changed while the replica evidence was being read.",
        ),
    ];
    let issues: Vec<_> = checks
        .into_iter()
        .filter_map(|(passed, issue)| (!passed).then_some(issue))
        .collect();
    Ok(Evidence {
        passed: issues.is_empty(),
        expected,
        ready,
        unexpected,
        issues,
        deployment_uid: deployment_uid.to_owned(),
        generation,
        resource_version: resource_version.to_owned(),
        ready_pod_uids,
    })
}

fn identity<'a>(deployment: &'a Value, target: &Target) -> Result<&'a str, &'static str> {
    if deployment["apiVersion"] != "apps/v1"
        || deployment["metadata"]["name"] != target.deployment
        || !deployment["metadata"]["deletionTimestamp"].is_null()
    {
        return Err("Kubernetes did not return the selected active Deployment.");
    }
    namespace_uid(deployment, target, "Deployment")
}

fn namespace_uid<'a>(
    resource: &'a Value,
    target: &Target,
    kind: &str,
) -> Result<&'a str, &'static str> {
    if resource["kind"] != kind || resource["metadata"]["namespace"] != target.namespace {
        return Err("Kubernetes returned evidence outside the selected namespace.");
    }
    resource["metadata"]["uid"]
        .as_str()
        .filter(|uid| !uid.is_empty() && uid.len() <= 253)
        .ok_or("Kubernetes returned an incomplete resource identity.")
}

fn controller<'a>(resource: &'a Value, kind: &str) -> Option<&'a str> {
    let owner = unique(&resource["metadata"]["ownerReferences"], |owner| {
        owner["controller"] == true
    })?;
    (owner["kind"] == kind)
        .then(|| owner["uid"].as_str())
        .flatten()
}

fn named<'a>(list: &'a Value, name: &str) -> Option<&'a Value> {
    unique(list, |item| item["name"] == name)
}

fn named_type<'a>(list: &'a Value, name: &str) -> Option<&'a Value> {
    unique(list, |item| item["type"] == name)
}

fn unique(list: &Value, matches: impl Fn(&Value) -> bool) -> Option<&Value> {
    let mut entries = list.as_array()?.iter().filter(|entry| matches(entry));
    let found = entries.next()?;
    entries.next().is_none().then_some(found)
}

fn runtime_image(value: &str) -> &str {
    let Some((scheme, image)) = value.split_once("://") else {
        return value;
    };
    if scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+.-".contains(&byte))
    {
        image
    } else {
        value
    }
}

fn kubectl(args: &[&str], max: u64, resource: &'static str) -> Result<Value, &'static str> {
    let failure = match resource {
        "the worker kubeconfig" => "Could not read the worker kubeconfig and registered context.",
        "the Deployment" => {
            "Could not read the Deployment from Kubernetes. Check the connection and permissions."
        }
        "ReplicaSets" => {
            "Could not read ReplicaSets from Kubernetes. Check the connection and permissions."
        }
        "namespaces" => {
            "Could not list Kubernetes namespaces. Check the connection and permissions."
        }
        "workloads" => "Could not list Kubernetes workloads. Check the connection and permissions.",
        _ => "Could not read pods from Kubernetes. Check the connection and permissions.",
    };
    let output = command_output(Command::new("kubectl").args(args), max, failure)?;
    serde_json::from_slice(&output).map_err(|_| "Kubernetes returned invalid JSON evidence.")
}

fn command_output(
    command: &mut Command,
    max: u64,
    failure: &'static str,
) -> Result<Vec<u8>, &'static str> {
    let output = tempfile::NamedTempFile::new().map_err(|_| failure)?;
    let stream = output.reopen().map_err(|_| failure)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(stream))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failure)?;
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if output
            .as_file()
            .metadata()
            .map_or(true, |metadata| metadata.len() > max)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(failure);
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failure);
            }
        }
    }
    let mut data = Vec::new();
    output
        .as_file()
        .take(max + 1)
        .read_to_end(&mut data)
        .map_err(|_| failure)?;
    if data.len() as u64 > max {
        return Err(failure);
    }
    Ok(data)
}

fn audit(db: &Connection, id: &str, kind: &str, at: &str, data: &Value) -> Result<(), Error> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros();
    let mut bytes = [0; 6];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    let suffix: String = bytes.iter().map(|value| format!("{value:02x}")).collect();
    let event = format!("{stamp:020}-{suffix}");
    db.execute(
        "INSERT INTO audit (id, change_id, kind, created_at, data) VALUES (?1,?2,?3,?4,?5)",
        params![event, id, kind, at, data.to_string()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(digit: char) -> String {
        format!(
            "registry.example/team/app@sha256:{}",
            digit.to_string().repeat(64)
        )
    }

    fn fixtures() -> (Target, Value, Value, Value) {
        let runtime = image('a');
        let declared = image('b').replace("/app@", "/app:release@");
        let target = Target {
            context: "worker".into(),
            namespace: "production".into(),
            deployment: "app".into(),
            container: "web".into(),
            declared_images: vec![declared.clone(), runtime.clone()],
            runtime_image: runtime.clone(),
        };
        let deployment = json!({
            "apiVersion":"apps/v1","kind":"Deployment",
            "metadata":{"name":"app","namespace":"production","uid":"workload","generation":2,"resourceVersion":"100"},
            "spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"web","image":declared}]}}},
            "status":{"observedGeneration":2,"availableReplicas":1},
        });
        let replicasets = json!({"items":[
            {"kind":"ReplicaSet","metadata":{"uid":"owned","namespace":"production","ownerReferences":[
                {"controller":true,"kind":"Deployment","uid":"workload"}
            ]}},
            {"kind":"ReplicaSet","metadata":{"uid":"other","namespace":"production","ownerReferences":[
                {"controller":true,"kind":"Deployment","uid":"other-workload"}
            ]}},
        ]});
        let pods = json!({"items":[
            {"kind":"Pod","metadata":{"uid":"running","namespace":"production","ownerReferences":[
                {"controller":true,"kind":"ReplicaSet","uid":"owned"}
            ]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[
                {"name":"web","ready":true,"state":{"running":{}},"imageID":format!("docker-pullable://{runtime}")}
            ]}},
            {"kind":"Pod","metadata":{"uid":"unrelated","namespace":"production","ownerReferences":[
                {"controller":true,"kind":"ReplicaSet","uid":"other"}
            ]},"status":{"phase":"Running"}},
        ]});
        (target, deployment, replicasets, pods)
    }

    #[test]
    fn requires_ready_owned_pods_at_exact_observed_digest_and_stable_generation() {
        let (target, deployment, replicasets, pods) = fixtures();
        let valid = evaluate(&target, &deployment, &replicasets, &pods, &deployment).unwrap();
        assert!(valid.passed);
        assert_eq!(valid.ready_pod_uids, ["running"]);

        let mut stale = deployment.clone();
        stale["metadata"]["resourceVersion"] = json!("101");
        assert!(
            !evaluate(&target, &deployment, &replicasets, &pods, &stale)
                .unwrap()
                .passed
        );
        let mut old = pods.clone();
        old["items"][0]["status"]["containerStatuses"][0]["imageID"] = json!(image('b'));
        assert!(
            !evaluate(&target, &deployment, &replicasets, &old, &deployment)
                .unwrap()
                .passed
        );
        let mut terminating = pods.clone();
        terminating["items"][0]["metadata"]["deletionTimestamp"] = json!("2026-12-01T10:00:00Z");
        assert_eq!(
            evaluate(
                &target,
                &deployment,
                &replicasets,
                &terminating,
                &deployment
            )
            .unwrap()
            .unexpected,
            1
        );
        let mut unready = pods.clone();
        unready["items"][0]["status"]["conditions"] = json!([]);
        assert!(
            !evaluate(&target, &deployment, &replicasets, &unready, &deployment)
                .unwrap()
                .passed
        );
        let mut paginated = pods;
        paginated["metadata"] = json!({"continue":"remaining"});
        assert!(evaluate(&target, &deployment, &replicasets, &paginated, &deployment).is_err());
    }

    fn change_fixture(db: &Connection) {
        let (target, _, _, _) = fixtures();
        let patch = "verified patch";
        let data = json!({
            "patch":patch,"patch_sha256":hash(patch.as_bytes()),"candidate_image":target.runtime_image,
            "finding":{"advisory":"CVE-fixture"},
            "plan":{"context":target.context,"namespace":target.namespace,"deployment":target.deployment,
                "container":target.container,"fixed":target.declared_images[0]},
            "image_verification":{"image":target.runtime_image,"advisories":["CVE-fixture"],"digests":[
                registry_digest(&target.declared_images[0]).unwrap().1,
                registry_digest(&target.runtime_image).unwrap().1
            ]},
        });
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute(
            "INSERT INTO changes VALUES ('change','source','finding','approved','today','iac-image',?1)",
            [data.to_string()],
        ).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('01','change','today','check',?1), ('02','change','today','transition',?2)",
            params![
                json!({"label":"Upstream image rescan","passed":true,"log":format!("{} · CVE-fixture absent",target.runtime_image)}).to_string(),
                json!({"to":"approved"}).to_string(),
            ],
        ).unwrap();
        db.execute(
            "INSERT INTO inventory_connections VALUES ('kube','cluster','Worker cluster',?1), ('managed','cluster','Managed cluster',?2)",
            params![
                json!({"target":"worker","credential_mode":"worker","namespace_mode":"selected","namespaces":["production"]}).to_string(),
                json!({"target":"worker","credential_mode":"managed","credential":"vault:token","namespace_mode":"all"}).to_string(),
            ],
        ).unwrap();
    }

    #[test]
    fn records_failure_and_verifies_only_with_approval_scope_and_exact_provenance() {
        let mut db = Connection::open_in_memory().unwrap();
        change_fixture(&db);
        assert_eq!(
            connections_for_iac(&db, "change").unwrap(),
            vec![
                json!({"id":"managed","name":"Managed cluster"}),
                json!({"id":"kube","name":"Worker cluster"})
            ]
        );
        db.execute(
            r#"UPDATE inventory_connections SET data = json_set(data, '$.namespace_mode', 'selected', '$.namespaces', json('["infra"]')) WHERE id = 'managed'"#,
            [],
        ).unwrap();
        assert!(matches!(
            verify(
                &mut db,
                "change",
                "managed",
                |db| iac_plan(db, "change"),
                |_, _, _| panic!("unexpected inspection")
            )
            .unwrap(),
            Outcome::Held { .. }
        ));
        assert_eq!(
            verify(
                &mut db,
                "change",
                "kube",
                |db| iac_plan(db, "change"),
                |_, _, _| Err("Kubernetes unavailable.")
            )
            .unwrap(),
            Outcome::Unavailable {
                reason: "Kubernetes unavailable."
            },
        );
        assert_eq!(load_change(&db, "change").unwrap().unwrap().1, "approved");

        let (target, deployment, replicasets, pods) = fixtures();
        let mut not_ready = pods.clone();
        not_ready["items"][0]["status"]["phase"] = json!("Pending");
        assert_eq!(
            verify(
                &mut db,
                "change",
                "kube",
                |db| iac_plan(db, "change"),
                |_, target, _| evaluate(target, &deployment, &replicasets, &not_ready, &deployment)
            )
            .unwrap(),
            Outcome::Unmatched
        );
        assert_eq!(load_change(&db, "change").unwrap().unwrap().1, "approved");
        db.execute(
            "UPDATE changes SET data = json_set(data, '$.image_verification.image', ?1)",
            [image('e')],
        )
        .unwrap();
        assert!(matches!(
            verify(
                &mut db,
                "change",
                "kube",
                |db| iac_plan(db, "change"),
                |_, _, _| panic!("unexpected inspection")
            )
            .unwrap(),
            Outcome::Held { .. }
        ));
        db.execute(
            "UPDATE changes SET data = json_set(data, '$.image_verification.image', ?1)",
            [&target.runtime_image],
        )
        .unwrap();
        assert_eq!(
            verify(
                &mut db,
                "change",
                "kube",
                |db| iac_plan(db, "change"),
                |_, target, _| evaluate(target, &deployment, &replicasets, &pods, &deployment)
            )
            .unwrap(),
            Outcome::Verified
        );
        assert_eq!(load_change(&db, "change").unwrap().unwrap().1, "deployed");
        let passed = db.query_row(
            "SELECT count(*) FROM audit WHERE kind='rollout_check' AND json_extract(data, '$.passed') = 1",
            [], |row| row.get::<_, i64>(0),
        ).unwrap();
        assert_eq!(passed, 1);
    }

    #[test]
    fn a_connection_change_discards_in_flight_ready_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("app.db");
        let mut db = Connection::open(&file).unwrap();
        change_fixture(&db);
        let other = Connection::open(file).unwrap();
        let (_, deployment, replicasets, pods) = fixtures();
        assert!(matches!(
            verify(
                &mut db,
                "change",
                "kube",
                |db| iac_plan(db, "change"),
                |_, target, _| {
                    other
                        .execute(
                            "UPDATE inventory_connections SET name='Updated' WHERE id='kube'",
                            [],
                        )
                        .unwrap();
                    evaluate(target, &deployment, &replicasets, &pods, &deployment)
                }
            )
            .unwrap(),
            Outcome::Held { .. }
        ));
        assert_eq!(load_change(&db, "change").unwrap().unwrap().1, "approved");
    }

    #[test]
    fn worker_kubeconfig_is_pinned_to_the_requested_tls_context() {
        let config = json!({"kind":"Config","current-context":"worker",
            "contexts":[{"name":"worker","context":{"cluster":"local"}}],
            "clusters":[{"name":"local","cluster":{"server":"https://kubernetes.example"}}],
        });
        assert!(config_matches(&config, "worker"));
        assert!(!config_matches(&config, "another"));
        let mut insecure = config;
        insecure["clusters"][0]["cluster"]["insecure-skip-tls-verify"] = json!(true);
        assert!(!config_matches(&insecure, "worker"));
    }

    #[test]
    fn managed_kubeconfig_only_serializes_the_selected_inline_tuple() {
        let config = r#"
apiVersion: v1
kind: Config
current-context: unused
contexts:
- name: worker
  context: {cluster: safe, user: worker-user}
- name: unused
  context: {cluster: other, user: skip-user}
clusters:
- name: safe
  cluster: {server: https://kubernetes.example:6443}
- name: other
  cluster: {server: https://other.example}
users:
- name: worker-user
  user: {token: fixture-token}
- name: skip-user
  user: {exec: {command: fixture-should-not-run}}
"#;
        let scoped = managed_config(config, "worker").unwrap();
        assert!(config_matches(&scoped, "worker"));
        assert_eq!(scoped["users"][0]["user"]["token"], "fixture-token");
        assert!(!scoped.to_string().contains("fixture-should-not-run"));
        assert!(managed_config(config, "absent").is_err());
        assert!(managed_config(config, "unused").is_err());
        for malformed in [
            config.replace("token: fixture-token", "tokenFile: /local/file"),
            config.replace(
                "token: fixture-token",
                "client-certificate: /local/file, client-key: /local/key",
            ),
            config.replace("token: fixture-token", "token: &token fixture-token"),
            config.replace("token: fixture-token", "token: !custom fixture-token"),
            config.replace(
                "token: fixture-token",
                "token: fixture-token, auth-provider: {name: gcp}",
            ),
            config.replace(
                "token: fixture-token",
                "token: fixture-token, token: replaced",
            ),
            config.replace(
                "https://kubernetes.example:6443",
                "http://kubernetes.example:6443",
            ),
            config.replace(
                "https://kubernetes.example:6443",
                "https://example.test@different.example",
            ),
            config.replace(
                "https://kubernetes.example:6443",
                "https://kubernetes.example:6443, certificate-authority: /local/ca",
            ),
            config.replace(
                "https://kubernetes.example:6443",
                "https://kubernetes.example:6443, insecure-skip-tls-verify: true",
            ),
        ] {
            assert!(managed_config(&malformed, "worker").is_err());
        }
    }
}
