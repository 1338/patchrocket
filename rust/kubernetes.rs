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
use serde::{Deserialize, Serialize};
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
    Queued { job: i64 },
}

pub(crate) const ROLLOUT_JOB: &str = "verify-kubernetes-rollout";
const ROUTE_CHANGED: &str =
    "The approved remediation or Kubernetes worker assignment changed after queuing.";
const LEASE_LOST: &str =
    "The Kubernetes verification lease expired before evidence could be recorded.";

fn placement_revision(plan: &Plan, cluster: &Cluster) -> Result<String, Error> {
    let settings: Value = serde_json::from_str(&cluster.raw)?;
    let mut fields = vec![
        json!(hash(plan.raw.as_bytes())),
        json!(plan.status),
        json!(cluster.id),
        json!(staged_connection_revision(&settings)),
        settings["argo_namespace"].clone(),
        settings["argo_credential"].clone(),
        settings["inventory_worker"].clone(),
    ];
    if settings["rollout_worker_pool"].is_string() {
        fields.push(settings["rollout_worker_pool"].clone());
    }
    Ok(hash(json!(fields).to_string().as_bytes()))
}

fn placed_request(
    plan: &Plan,
    cluster: &Cluster,
    id: &str,
    actor: &str,
    scope: Option<[&str; 4]>,
) -> Result<Option<(String, Value)>, Error> {
    let settings: Value = serde_json::from_str(&cluster.raw)?;
    let mut payload = json!({
        "id":id,"connection_id":cluster.id,"actor":actor,"scope":scope,
        "revision":placement_revision(plan, cluster)?,
    });
    let transport = if let Some(pool) = settings["rollout_worker_pool"].as_str() {
        payload["worker_pool"] = json!(pool);
        crate::worker_pools::transport(pool)
    } else if let Some(installation) = settings["inventory_worker"].as_str() {
        payload["worker_installation"] = json!(installation);
        crate::queue::installation_queue(installation)
    } else {
        return Ok(None);
    };
    Ok(Some((transport, payload)))
}

fn route_matches(job: &Value, transport: &str, request: Option<&(String, Value)>) -> bool {
    request.is_some_and(|(queue, payload)| {
        queue == transport
            && (!payload["worker_pool"].is_string()
                || job["worker_installation"]
                    .as_str()
                    .is_some_and(crate::queue::valid_installation))
            && same_request(job, payload)
    })
}

fn same_request(job: &Value, payload: &Value) -> bool {
    if payload["worker_pool"].is_string() && job["worker_installation"].is_string() {
        let mut job = job.clone();
        if let Some(fields) = job.as_object_mut() {
            fields.remove("worker_installation");
        }
        job == *payload
    } else {
        job == payload
    }
}

fn queued_scope(payload: &Value) -> Result<Option<[&str; 4]>, Error> {
    if payload["scope"].is_null() {
        return Ok(None);
    }
    let scope: Vec<_> = payload["scope"]
        .as_array()
        .ok_or("Missing Kubernetes scope")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    Ok(Some(
        scope.try_into().map_err(|_| "Invalid Kubernetes scope")?,
    ))
}

fn job_failure(outcome: &Outcome) -> Option<&'static str> {
    match outcome {
        Outcome::Verified => None,
        Outcome::Unmatched => Some("The expected digest was not observed on every ready replica."),
        Outcome::Unavailable { reason } | Outcome::Held { reason } => Some(reason),
        _ => Some("The Kubernetes runtime check could not be completed."),
    }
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

pub(crate) const SCOPE_REJECTED: &str = "rollout_scope_rejected";
pub(crate) const STAGED_TARGET_AUTHORIZED: &str = "staged_kubernetes_target_authorized";
pub(crate) const STAGED_TARGET_REVOKED: &str = "staged_kubernetes_target_revoked";
const SCOPE_REJECTED_REASON: &str =
    "Choose a Kubernetes connection for the traced context and namespace.";

#[derive(Debug, Serialize)]
struct Evidence {
    passed: bool,
    expected: u64,
    ready: u64,
    unexpected: u64,
    declared_image: Option<String>,
    issues: Vec<&'static str>,
    deployment_uid: String,
    generation: u64,
    resource_version: String,
    ready_pod_uids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argo_chart: Option<ArgoChartEvidence>,
}

pub(crate) struct ArgoChartBaseline<'a> {
    pub(crate) context: &'a str,
    pub(crate) namespace: &'a str,
    pub(crate) deployment: &'a str,
    pub(crate) container: &'a str,
    pub(crate) application: &'a Value,
    pub(crate) chart_index: usize,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ArgoChartEvidence {
    pub(crate) cluster_connection: String,
    pub(crate) cluster_scope_sha256: String,
    pub(crate) application_uid: String,
    pub(crate) chart_revision: String,
    pub(crate) source_revisions: Vec<String>,
    pub(crate) sources_sha256: String,
}

pub fn verify_iac(db: &mut Connection, id: &str, connection: &str) -> Result<Outcome, Error> {
    verify_iac_as(db, id, connection, "Local CLI")
}

pub(crate) fn verify_iac_as(
    db: &mut Connection,
    id: &str,
    connection: &str,
    actor: &str,
) -> Result<Outcome, Error> {
    verify(db, id, connection, actor, |db| iac_plan(db, id), inspect)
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
    verify_staged_as(
        db,
        id,
        connection,
        [namespace, deployment, container, image],
        "Local CLI",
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
        if rollout_connection_eligible(&plan, &id, &serde_json::from_str(&raw)?)? {
            options.push(json!({"id":id,"name":name}));
        }
    }
    Ok(options)
}

fn verify(
    db: &mut Connection,
    id: &str,
    connection: &str,
    actor: &str,
    load: impl Fn(&Connection) -> Result<Result<Plan, Outcome>, Error>,
    observe: impl FnOnce(&Connection, &Plan, &Cluster) -> Result<Evidence, &'static str>,
) -> Result<Outcome, Error> {
    verify_request(
        db,
        id,
        connection,
        actor,
        load,
        observe,
        RolloutRequest::default(),
    )
}

#[derive(Default)]
struct RolloutRequest<'a> {
    scope: Option<[&'a str; 4]>,
    job: Option<&'a crate::queue::ClaimedJob>,
}

fn verify_request(
    db: &mut Connection,
    id: &str,
    connection: &str,
    actor: &str,
    load: impl Fn(&Connection) -> Result<Result<Plan, Outcome>, Error>,
    observe: impl FnOnce(&Connection, &Plan, &Cluster) -> Result<Evidence, &'static str>,
    RolloutRequest { scope, job }: RolloutRequest<'_>,
) -> Result<Outcome, Error> {
    let plan = match load(db)? {
        Ok(plan) => plan,
        Err(outcome) => return Ok(outcome),
    };
    let cluster = load_cluster(db, connection, &plan.target)?;
    let request = cluster
        .as_ref()
        .map(|cluster| placed_request(&plan, cluster, id, actor, scope))
        .transpose()?
        .flatten();
    if let Some(job) = job {
        if !route_matches(&job.payload, job.transport(), request.as_ref()) {
            return Ok(Outcome::Held {
                reason: ROUTE_CHANGED,
            });
        }
    } else if let Some((transport, payload)) = request {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if load(&tx)?.ok().as_ref() != Some(&plan)
            || load_cluster(&tx, connection, &plan.target)? != cluster
        {
            return Ok(Outcome::Held {
                reason: ROUTE_CHANGED,
            });
        }
        let job = match pending_job(
            &crate::database::read::Connection::Sqlite(&tx),
            &transport,
            &payload,
        )? {
            Some(id) => id,
            None => {
                crate::queue::enqueue(&tx, &transport, ROLLOUT_JOB, &payload, crate::worker::now())?
            }
        };
        tx.commit()?;
        return Ok(Outcome::Queued { job });
    }
    let evidence = cluster.as_ref().map(|cluster| observe(db, &plan, cluster));

    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if load(&tx)?.ok().as_ref() != Some(&plan)
        || load_cluster(&tx, connection, &plan.target)? != cluster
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
    let Some((cluster, evidence)) = cluster.zip(evidence) else {
        let name: Option<String> = tx
            .query_row(
                "SELECT name FROM inventory_connections WHERE id=?1 AND kind='cluster'",
                [connection],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(name) = name {
            audit(
                &tx,
                id,
                SCOPE_REJECTED,
                &at,
                &scope_rejection(&plan.target, connection, &name, actor),
            )?;
        }
        tx.commit()?;
        return Ok(Outcome::Held {
            reason: SCOPE_REJECTED_REASON,
        });
    };
    let outcome = match evidence {
        Err(reason) => {
            audit(
                &tx,
                id,
                "rollout_unavailable",
                &at,
                &runtime_unavailable(&plan, &cluster, reason, actor, job.map(|job| &job.payload)),
            )?;
            Outcome::Unavailable { reason }
        }
        Ok(evidence) => {
            let passed = evidence.passed;
            let record = runtime_record(
                &plan,
                &cluster,
                &evidence,
                actor,
                job.map(|job| &job.payload),
            )?;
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
    if let Some(job) = job {
        let now = crate::worker::now();
        let finished = match job_failure(&outcome) {
            Some(reason) => job.fail(&tx, now, reason)?,
            None => job.complete(&tx, now)?,
        };
        if !finished {
            return Ok(Outcome::Held { reason: LEASE_LOST });
        }
    }
    tx.commit()?;
    Ok(outcome)
}

fn pending_job(
    db: &crate::database::read::Connection<'_>,
    queue: &str,
    payload: &Value,
) -> Result<Option<i64>, Error> {
    let change = payload["id"].as_str().unwrap_or_default();
    let revision = payload["revision"].as_str().unwrap_or_default();
    let pending = db.query(
        "SELECT id,payload FROM rust_jobs WHERE queue_name=?1 AND kind=?2
         AND json_extract(payload, '$.id')=?3 AND json_extract(payload, '$.revision')=?4
         AND finished_at IS NULL ORDER BY id",
        &[&queue, &ROLLOUT_JOB, &change, &revision],
        |row| {
            let raw: String = row.get(1)?;
            Ok((row.get::<_, i64>(0)?, serde_json::from_str::<Value>(&raw)?))
        },
    )?;
    Ok(pending
        .into_iter()
        .find(|(_, job)| same_request(job, payload))
        .map(|(id, _)| id))
}

fn record_runtime_worker(record: &mut Value, job: Option<&Value>) {
    if let Some(job) = job {
        for field in ["worker_pool", "worker_installation"] {
            if let Some(value) = job[field].as_str() {
                record[field] = json!(value);
            }
        }
    }
}

pub(crate) fn process_rollout(
    db: &mut Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    let id = job.payload["id"].as_str().ok_or("Missing remediation")?;
    let connection = job.payload["connection_id"]
        .as_str()
        .ok_or("Missing Kubernetes connection")?;
    let actor = job.payload["actor"]
        .as_str()
        .ok_or("Missing verification requester")?;
    let scope = queued_scope(&job.payload)?;
    let outcome = verify_request(
        db,
        id,
        connection,
        actor,
        |db| match scope {
            Some([namespace, deployment, container, image]) => {
                staged_plan(db, id, connection, namespace, deployment, container, image)
            }
            None => iac_plan(db, id),
        },
        inspect,
        RolloutRequest {
            scope,
            job: Some(job),
        },
    )?;
    if let Outcome::Held { reason: LEASE_LOST } = outcome {
        return Ok("lease_lost");
    }
    if matches!(outcome, Outcome::Held { .. } | Outcome::Missing) {
        return Ok(crate::worker::fail_job(
            db,
            job,
            job_failure(&outcome).unwrap_or(ROUTE_CHANGED),
        )?);
    }
    Ok(if outcome == Outcome::Verified {
        "complete"
    } else {
        "failed"
    })
}

fn runtime_record(
    plan: &Plan,
    cluster: &Cluster,
    evidence: &Evidence,
    actor: &str,
    job: Option<&Value>,
) -> Result<Value, Error> {
    let mut record = serde_json::to_value(evidence)?;
    record["label"] = json!(if plan.iac {
        "IaC rollout digest"
    } else {
        "Kubernetes running image"
    });
    record["round"] = json!(0);
    record["actor"] = json!(actor);
    record_runtime_scope(&mut record, plan, cluster);
    record_runtime_worker(&mut record, job);
    record["log"] = json!(format!(
        "{}/{} ready at {}",
        evidence.ready, evidence.expected, plan.target.runtime_image
    ));
    Ok(record)
}

fn runtime_unavailable(
    plan: &Plan,
    cluster: &Cluster,
    reason: &str,
    actor: &str,
    job: Option<&Value>,
) -> Value {
    let mut record = json!({"note":reason,"actor":actor});
    record_runtime_scope(&mut record, plan, cluster);
    record_runtime_worker(&mut record, job);
    record
}

fn record_runtime_scope(record: &mut Value, plan: &Plan, cluster: &Cluster) {
    record["connection"] = json!(cluster.id);
    record["connection_name"] = json!(cluster.name);
    record_target(record, &plan.target);
}

fn scope_rejection(target: &Target, connection: &str, name: &str, actor: &str) -> Value {
    let mut record = json!({"note":SCOPE_REJECTED_REASON,"actor":actor,"connection":connection,"connection_name":name});
    record_target(&mut record, target);
    record
}

fn record_target(record: &mut Value, target: &Target) {
    record["image"] = json!(target.runtime_image);
    record["context"] = json!(target.context);
    record["namespace"] = json!(target.namespace);
    record["deployment"] = json!(target.deployment);
    record["container"] = json!(target.container);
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
    let Some((image_repo, image_digest)) = registry_digest(image) else {
        return held("The infrastructure update has no verified runtime image digest.");
    };
    let argo_helm = spec["argo_helm_pin"].is_object();
    let declaration_verified = if argo_helm {
        let Some((declared_repo, _)) = crate::iac_preparation::commit_tag(declared) else {
            return held(
                "The Argo Helm update has no approved full commit-tagged image declaration.",
            );
        };
        declared_repo == image_repo
            && image
                .split_once('@')
                .is_some_and(|(repository, _)| repository == image_repo)
            && artifact["tag"] == declared
            && artifact["digests"].as_array().is_some_and(|digests| {
                (1..=2).contains(&digests.len())
                    && digests
                        .iter()
                        .all(|digest| digest.as_str().is_some_and(sha256_digest))
                    && digests.last().is_some_and(|digest| digest == image_digest)
            })
    } else {
        let Some((declared_repo, declared_digest)) = registry_digest(declared) else {
            return held(
                "The infrastructure update has no approved digest-pinned image declaration.",
            );
        };
        declared_repo == image_repo
            && artifact["digests"].as_array().is_some_and(|digests| {
                digests.first().is_some_and(|root| root == declared_digest)
                    && digests.iter().any(|digest| digest == image_digest)
            })
    };
    let advisory_verified = !advisory.is_empty()
        && artifact["advisories"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item == advisory));
    if !valid_scope(context, namespace, deployment, container)
        || !declaration_verified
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
            declared_images: if argo_helm {
                vec![declared.into()]
            } else {
                vec![declared.into(), image.into()]
            },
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
    staged_selection(
        db,
        id,
        connection,
        [namespace, deployment, container, image],
        true,
    )
}

fn staged_selection(
    db: &Connection,
    id: &str,
    connection: &str,
    scope: [&str; 4],
    require_authorization: bool,
) -> Result<Result<Plan, Outcome>, Error> {
    let cluster: Option<String> = db
        .query_row(
            "SELECT data FROM inventory_connections WHERE id = ?1 AND kind = 'cluster'",
            [connection],
            |row| row.get(0),
        )
        .optional()?;
    staged_plan_with(
        staged_evidence(db, id, scope[3])?,
        cluster.as_deref(),
        scope,
        require_authorization.then_some(connection),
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
    validate_staged_export_connection(&evidence, |connection| {
        Ok(snapshot
            .query_row(
                "SELECT data FROM inventory_connections WHERE id=?1 AND kind='cluster'",
                [connection],
                |row| row.get::<_, String>(0),
            )
            .optional()?)
    })?;
    snapshot.commit()?;
    render_staged_manifest(evidence, source, container, image)
}

fn validate_staged_export_connection(
    evidence: &Result<StagedEvidence, Outcome>,
    lookup: impl FnOnce(&str) -> Result<Option<String>, Error>,
) -> Result<(), Error> {
    let Ok(evidence) = evidence else {
        return Ok(());
    };
    let data: Value = serde_json::from_str(&evidence.raw)?;
    let authorization = &data["staged_kubernetes_target"];
    if authorization.is_null() {
        return Ok(());
    }
    let configured = match authorization["connection"].as_str() {
        Some(connection) => lookup(connection)?
            .map(|raw| serde_json::from_str::<Value>(&raw))
            .transpose()?,
        None => None,
    };
    if configured.is_none_or(|config| {
        authorization["connection_revision"] != staged_connection_revision(&config)
    }) {
        return Err("The authorized Kubernetes connection changed or is unavailable. Review the target again before exporting the manifest.".into());
    }
    Ok(())
}

fn render_staged_manifest(
    evidence: Result<StagedEvidence, Outcome>,
    source: &Path,
    container: &str,
    image: &str,
) -> Result<String, Error> {
    let evidence = match evidence {
        Ok(evidence) => evidence,
        Err(Outcome::Held { reason }) => return Err(reason.into()),
        Err(_) => return Err("The staged change could not be found.".into()),
    };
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
    let staged: Value = serde_json::from_str(&evidence.raw)?;
    let authorization = &staged["staged_kubernetes_target"];
    if !authorization.is_null()
        && (authorization["approval"] != evidence.approval
            || authorization["scan"] != evidence.check
            || authorization["image"] != image
            || authorization["container"] != container
            || authorization["namespace"].as_str().is_none()
            || authorization["namespace"].as_str() != deployment["metadata"]["namespace"].as_str()
            || authorization["deployment"].as_str().is_none()
            || authorization["deployment"].as_str() != deployment["metadata"]["name"].as_str())
    {
        return Err("Choose a Deployment manifest with the explicitly authorized namespace, name, container and staged image. Review the Kubernetes target again if the scan or approval changed.".into());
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
    cluster_raw: Option<&str>,
    [namespace, deployment, container, image]: [&str; 4],
    authorized_connection: Option<&str>,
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
    let cluster: Value = cluster_raw
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null);
    let context = cluster["target"].as_str().unwrap_or_default();
    if !valid_scope(context, namespace, deployment, container) {
        return held("Choose a Kubernetes connection, namespace, deployment and container.");
    }
    let target = Target {
        context: context.into(),
        namespace: namespace.into(),
        deployment: deployment.into(),
        container: container.into(),
        declared_images: vec![image.into()],
        runtime_image: image.into(),
    };
    if let Some(connection) = authorized_connection {
        let data: Value = serde_json::from_str(&raw)?;
        let expected = staged_authorization(&target, connection, &cluster, &approval, &check);
        if data["staged_kubernetes_target"] != expected {
            return held(
                "Authorize this staged image and Kubernetes target in the remediation dashboard before verification.",
            );
        }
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
        target,
    }))
}

#[derive(Deserialize)]
pub(crate) struct StagedTargetForm {
    pub(crate) _token: String,
    pub(crate) connection: String,
    connection_revision: String,
    namespace: String,
    deployment: String,
    container: String,
    image: String,
    revision: String,
    operation: Option<String>,
}

impl StagedTargetForm {
    pub(crate) fn verifies(&self) -> bool {
        self.operation.as_deref() == Some("verify")
    }

    fn revokes(&self) -> bool {
        self.operation.as_deref() == Some("revoke")
    }

    pub(crate) fn scope(&self) -> [&str; 4] {
        [
            &self.namespace,
            &self.deployment,
            &self.container,
            &self.image,
        ]
    }
}

pub(crate) fn verify_staged_as(
    db: &mut Connection,
    id: &str,
    connection: &str,
    [namespace, deployment, container, image]: [&str; 4],
    actor: &str,
) -> Result<Outcome, Error> {
    verify_request(
        db,
        id,
        connection,
        actor,
        |db| staged_plan(db, id, connection, namespace, deployment, container, image),
        inspect,
        RolloutRequest {
            scope: Some([namespace, deployment, container, image]),
            job: None,
        },
    )
}

pub(crate) fn staged_connection_revision(data: &Value) -> String {
    let configuration = json!([
        data["target"],
        data["credential_mode"],
        data["credential"],
        data["namespace_mode"],
        data["namespaces"],
        data["all_namespaces"],
        data["namespace"]
    ]);
    hash(configuration.to_string().as_bytes())
}

fn staged_authorization(
    target: &Target,
    connection: &str,
    cluster: &Value,
    approval: &str,
    check: &str,
) -> Value {
    let mut record = json!({"connection":connection, "connection_revision":staged_connection_revision(cluster),
        "approval":approval, "scan":check});
    record_target(&mut record, target);
    record
}

fn authorization_change(
    plan: &Plan,
    cluster: &Cluster,
    form: &StagedTargetForm,
    actor: &str,
) -> Result<Option<(String, Value)>, Error> {
    let cluster_data: Value = serde_json::from_str(&cluster.raw)?;
    if form.revision != hash(plan.raw.as_bytes())
        || form.connection_revision != staged_connection_revision(&cluster_data)
    {
        return Ok(None);
    }
    let mut data: Value = serde_json::from_str(&plan.raw)?;
    let mut record = staged_authorization(
        &plan.target,
        &cluster.id,
        &cluster_data,
        &plan.approval,
        &plan.check,
    );
    data["staged_kubernetes_target"] = record.clone();
    record["actor"] = json!(actor);
    record["connection_name"] = json!(cluster.name);
    Ok(Some((data.to_string(), record)))
}

fn revocation_change(
    change: Option<(String, String, String)>,
    form: &StagedTargetForm,
    actor: &str,
) -> Result<Result<(String, Value), Outcome>, Error> {
    let Some((_, status, raw)) = change else {
        return Ok(Err(Outcome::Missing));
    };
    if status != "monitoring" || form.revision != hash(raw.as_bytes()) {
        return held("The staged change has changed. Refresh and review the target again.");
    }
    let mut data: Value = serde_json::from_str(&raw)?;
    let Some(mut authorization) = data
        .as_object_mut()
        .and_then(|object| object.remove("staged_kubernetes_target"))
        .filter(Value::is_object)
    else {
        return held("This staged change has no Kubernetes target authorization to revoke.");
    };
    authorization["actor"] = json!(actor);
    Ok(Ok((data.to_string(), authorization)))
}

pub(crate) fn authorize_staged(
    db: &mut Connection,
    id: &str,
    form: &StagedTargetForm,
    actor: &str,
) -> Result<Outcome, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if form.revokes() {
        let (data, record) = match revocation_change(load_change(&tx, id)?, form, actor)? {
            Ok(result) => result,
            Err(outcome) => return Ok(outcome),
        };
        save_staged_target(&tx, id, &data, STAGED_TARGET_REVOKED, &record)?;
        tx.commit()?;
        return Ok(Outcome::Verified);
    }
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM rollout_schedules WHERE id=?1 AND status=?2)",
        params![id, crate::rollout_schedule::PENDING],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(Outcome::Held {
            reason: "Cancel the scheduled Docker rollout before authorizing a Kubernetes target.",
        });
    }
    let plan = match staged_selection(&tx, id, &form.connection, form.scope(), false)? {
        Ok(plan) => plan,
        Err(outcome) => return Ok(outcome),
    };
    let Some(cluster) = load_cluster(&tx, &form.connection, &plan.target)? else {
        return Ok(Outcome::Held {
            reason: SCOPE_REJECTED_REASON,
        });
    };
    let Some((data, record)) = authorization_change(&plan, &cluster, form, actor)? else {
        return Ok(Outcome::Held {
            reason: "The staged change has changed. Refresh and review the target again.",
        });
    };
    save_staged_target(&tx, id, &data, STAGED_TARGET_AUTHORIZED, &record)?;
    tx.commit()?;
    Ok(Outcome::Verified)
}

fn save_staged_target(
    tx: &Connection,
    id: &str,
    data: &str,
    kind: &str,
    record: &Value,
) -> Result<(), Error> {
    tx.execute("UPDATE changes SET data=?2 WHERE id=?1", params![id, data])?;
    let at: String = tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')",
        [],
        |row| row.get(0),
    )?;
    audit(tx, id, kind, &at, record)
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

fn rollout_connection_eligible(plan: &Plan, id: &str, data: &Value) -> Result<bool, Error> {
    if connection_auth(data, &plan.target).is_none() {
        return Ok(false);
    }
    let change: Value = serde_json::from_str(&plan.raw)?;
    let render = &change["argo_render"];
    if !plan.iac || !branch_chart_evidence(render) {
        return Ok(true);
    }
    let application_namespace = render["chart_application_after"]["metadata"]["namespace"]
        .as_str()
        .filter(|namespace| dns_label(namespace));
    Ok(render["chart_baseline"]["cluster_connection"] == id
        && application_namespace.is_some_and(|namespace| argo_auth(data, namespace).is_ok()))
}

fn branch_chart_evidence(render: &Value) -> bool {
    [
        "chart_baseline",
        "chart_application_before",
        "chart_application_after",
        "chart_source_index",
        "chart_target_revision_before",
    ]
    .iter()
    .any(|field| !render[*field].is_null())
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

pub(crate) fn dns_label(value: &str) -> bool {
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

fn inspect(db: &Connection, plan: &Plan, cluster: &Cluster) -> Result<Evidence, &'static str> {
    inspect_approved_with(
        plan,
        cluster,
        |context, auth| scoped_config(db, context, auth),
        read_argo_application,
        inspect_config,
    )
}

fn inspect_approved_with(
    plan: &Plan,
    cluster: &Cluster,
    mut config: impl FnMut(&str, &KubeAuth) -> Result<tempfile::TempDir, &'static str>,
    mut read: impl FnMut(&Path, &str, &str, &str) -> Result<Value, &'static str>,
    observe: impl FnOnce(&Target, &Path) -> Result<Evidence, &'static str>,
) -> Result<Evidence, &'static str> {
    let target = &plan.target;
    let raw: Value = serde_json::from_str(&plan.raw)
        .map_err(|_| "The approved remediation evidence is invalid.")?;
    let render = &raw["argo_render"];
    if !plan.iac || !branch_chart_evidence(render) {
        let scratch = config(&target.context, &cluster.auth)?;
        return observe(target, scratch.path());
    }

    let malformed = "The approved Argo Helm patch lacks the frozen chart evidence.";
    let baseline: ArgoChartEvidence =
        serde_json::from_value(render["chart_baseline"].clone()).map_err(|_| malformed)?;
    let application_before = &render["chart_application_before"];
    let application = &render["chart_application_after"];
    let namespace = application["metadata"]["namespace"]
        .as_str()
        .filter(|value| dns_label(value))
        .ok_or(malformed)?;
    let name = application["metadata"]["name"]
        .as_str()
        .filter(|value| crate::release_infrastructure::valid_name(value))
        .ok_or(malformed)?;
    let index = render["chart_source_index"]
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or(malformed)?;
    let destination = &application["spec"]["destination"];
    if !raw["plan"]["argo_helm_pin"].is_object()
        || !crate::committed::revision_id(&baseline.chart_revision)
        || baseline.source_revisions.get(index) != Some(&baseline.chart_revision)
        || application_before["spec"]["sources"][index]["targetRevision"]
            != render["chart_target_revision_before"]
        || render["chart_target_revision_before"]
            .as_str()
            .is_none_or(str::is_empty)
        || hash(application_before["spec"]["sources"].to_string().as_bytes())
            != baseline.sources_sha256
        || application_before["metadata"] != application["metadata"]
        || &application_before["spec"]["destination"] != destination
        || application["spec"]["sources"][index]["targetRevision"] != baseline.chart_revision
        || destination["namespace"] != target.namespace
        || !(destination["server"] == "https://kubernetes.default.svc"
            && destination["name"].is_null()
            || destination["server"].is_null() && destination["name"] == "in-cluster")
    {
        return Err(malformed);
    }
    if cluster.id != baseline.cluster_connection {
        return Err(
            "Choose the Kubernetes connection recorded when the Argo Helm chart was frozen.",
        );
    }
    let scope: Value = serde_json::from_str(&cluster.raw)
        .map_err(|_| "The saved Kubernetes connection is invalid.")?;
    let (workload_config, argo_config) =
        scoped_argo_configs(&scope, target, namespace, &mut config)?;
    let endpoint = cluster_endpoint(workload_config.path())?;
    if argo_cluster_fingerprint(&scope, &endpoint) != baseline.cluster_scope_sha256 {
        return Err("The Kubernetes connection changed since the Argo Helm chart was frozen.");
    }
    let argo_config = argo_config.as_ref().unwrap_or(&workload_config);
    let mut read_app = || read(argo_config.path(), &target.context, namespace, name);
    let observed = read_app()?;
    let revisions = crate::release_infrastructure::attest_ordered_argo_sources(
        application,
        &observed,
        Some(&target.deployment),
    )?
    .filter(|revisions| revisions.get(index).copied() == Some(&baseline.chart_revision))
    .ok_or("Argo CD has not confirmed the exact approved Application and frozen chart commit.")?;
    if observed["metadata"]["uid"] != baseline.application_uid {
        return Err(
            "The live Argo CD Application differs from the Application recorded during preparation.",
        );
    }
    let mut evidence = observe(target, workload_config.path())?;
    let confirmed = read_app()?;
    if !stable_argo_application(&observed, &confirmed)
        || crate::release_infrastructure::attest_ordered_argo_sources(
            application,
            &confirmed,
            Some(&target.deployment),
        )?
        .as_ref()
            != Some(&revisions)
    {
        return Err("The Argo CD Application changed during rollout verification.");
    }
    evidence.argo_chart = Some(ArgoChartEvidence {
        source_revisions: revisions.into_iter().map(str::to_owned).collect(),
        sources_sha256: hash(application["spec"]["sources"].to_string().as_bytes()),
        ..baseline
    });
    Ok(evidence)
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
    let (workload_config, argo_config) =
        scoped_argo_configs(&scope, &target, &pin.application_namespace, &mut config)?;
    let argo_config = argo_config.as_ref().unwrap_or(&workload_config);
    let read = || {
        read_argo_application(
            argo_config.path(),
            context,
            &pin.application_namespace,
            application,
        )
    };
    let app = read()?;
    let image_tag = artifact["tag"].as_str().unwrap_or_default();
    if crate::release_infrastructure::synced(&app, pin, settings, source, revision, image_tag)?
        .is_none()
    {
        return Ok(None);
    }
    let result = inspect_config(&target, workload_config.path())?;
    let confirmed = read()?;
    if !stable_argo_application(&app, &confirmed) {
        return Ok(None);
    }
    let Some(source_revisions) = crate::release_infrastructure::synced(
        &confirmed, pin, settings, source, revision, image_tag,
    )?
    else {
        return Ok(None);
    };
    if load(connection).map_err(|_| "Could not recheck the saved Kubernetes connection.")?
        != Some((connection_name.clone(), raw))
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
    if !source_revisions.is_empty() {
        evidence["argo_source_revisions"] = json!(source_revisions);
    }
    for (field, value) in [
        ("connection", connection),
        ("connection_name", connection_name.as_str()),
        ("context", context),
        ("namespace", namespace),
        ("deployment", deployment),
        ("container", container),
        ("application", application),
        ("application_namespace", pin.application_namespace.as_str()),
    ] {
        evidence[field] = json!(value);
    }
    Ok(Some(evidence))
}

fn scoped_argo_configs(
    scope: &Value,
    target: &Target,
    application_namespace: &str,
    mut config: impl FnMut(&str, &KubeAuth) -> Result<tempfile::TempDir, &'static str>,
) -> Result<(tempfile::TempDir, Option<tempfile::TempDir>), &'static str> {
    let auth = connection_auth(scope, target)
        .ok_or("The saved Kubernetes connection does not cover the target workload namespace.")?;
    let dedicated = argo_auth(scope, application_namespace)?;
    let workload_config = config(&target.context, &auth)?;
    let argo_config = dedicated
        .as_ref()
        .map(|auth| config(&target.context, auth))
        .transpose()?;
    if let Some(argo) = &argo_config
        && cluster_endpoint(argo.path())? != cluster_endpoint(workload_config.path())?
    {
        return Err("The Argo CD and workload credentials must address the same Kubernetes API.");
    }
    Ok((workload_config, argo_config))
}

fn argo_auth(scope: &Value, application_namespace: &str) -> Result<Option<KubeAuth>, &'static str> {
    let argo_namespace = scope["argo_namespace"]
        .as_str()
        .filter(|value| !value.is_empty());
    if argo_namespace.is_some_and(|value| value != application_namespace)
        || argo_namespace.is_none() && !covers_namespace(scope, application_namespace)
    {
        return Err("The Application namespace is outside the saved Argo CD scope.");
    }
    match scope["argo_credential"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        Some(reference) if argo_namespace.is_some() && managed_reference(reference) => {
            Ok(Some(KubeAuth::Managed(reference.into())))
        }
        Some(_) => Err("Configure a managed Argo CD credential and its Application namespace."),
        None => Ok(None),
    }
}

const ARGO_CLUSTER_SETTINGS: &str = "Configure one saved Kubernetes connection covering the traced workload and Argo CD Application namespaces.";
const ARGO_CHART_NOT_SYNCED: &str =
    "Argo CD has not confirmed the exact committed Application sources and managed Deployment.";

fn matching_argo_cluster(
    records: Vec<(String, String)>,
    target: &Target,
    application_namespace: &str,
) -> Result<(String, Value), &'static str> {
    let mut matched = None;
    for (id, raw) in records {
        let scope = serde_json::from_str(&raw)
            .map_err(|_| "The saved Kubernetes connection is invalid.")?;
        if connection_auth(&scope, target).is_some()
            && argo_auth(&scope, application_namespace).is_ok()
        {
            if matched.is_some() {
                return Err(ARGO_CLUSTER_SETTINGS);
            }
            matched = Some((id, scope));
        }
    }
    matched.ok_or(ARGO_CLUSTER_SETTINGS)
}

fn argo_cluster_fingerprint(scope: &Value, endpoint: &Value) -> String {
    hash(json!({
        "target":scope["target"], "credential_mode":scope["credential_mode"], "credential":scope["credential"],
        "namespace_mode":scope["namespace_mode"], "namespaces":scope["namespaces"],
        "namespace":scope["namespace"], "all_namespaces":scope["all_namespaces"],
        "argo_namespace":scope["argo_namespace"], "argo_credential":scope["argo_credential"],
        "endpoint":endpoint,
    }).to_string().as_bytes())
}

pub(crate) fn observe_argo_chart_baseline(
    db: &Connection,
    input: &ArgoChartBaseline<'_>,
) -> Result<ArgoChartEvidence, &'static str> {
    observe_argo_chart_with(
        input,
        |context| {
            let mut rows = db.prepare(
                "SELECT id,data FROM inventory_connections WHERE kind='cluster' AND json_extract(data, '$.target')=?1",
            )?;
            Ok(rows
                .query_map([context], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?)
        },
        |context, auth| scoped_config(db, context, auth),
        read_argo_application,
    )
}

pub(crate) fn observe_argo_chart_baseline_postgres(
    db: &mut ::postgres::Client,
    input: &ArgoChartBaseline<'_>,
) -> Result<ArgoChartEvidence, &'static str> {
    let db = std::cell::RefCell::new(db);
    observe_argo_chart_with(
        input,
        |context| {
            Ok(db.borrow_mut().query(
                "SELECT id,data FROM inventory_connections WHERE kind='cluster' AND data::jsonb->>'target'=$1",
                &[&context],
            )?.into_iter().map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
                .collect::<Result<_, ::postgres::Error>>()?)
        },
        |context, auth| {
            scoped_config_with(context, auth, |reference| {
                crate::secrets::bundle_postgres(&mut **db.borrow_mut(), reference)
            })
        },
        read_argo_application,
    )
}

fn observe_argo_chart_with(
    input: &ArgoChartBaseline<'_>,
    mut load: impl FnMut(&str) -> Result<Vec<(String, String)>, Error>,
    config: impl FnMut(&str, &KubeAuth) -> Result<tempfile::TempDir, &'static str>,
    mut read: impl FnMut(&Path, &str, &str, &str) -> Result<Value, &'static str>,
) -> Result<ArgoChartEvidence, &'static str> {
    let application = input.application["metadata"]["name"]
        .as_str()
        .filter(|name| crate::release_infrastructure::valid_name(name))
        .ok_or("The committed Application needs a valid name.")?;
    let application_namespace = input.application["metadata"]["namespace"]
        .as_str()
        .filter(|namespace| dns_label(namespace))
        .ok_or("The committed Application needs an explicit namespace.")?;
    let destination = &input.application["spec"]["destination"];
    if !valid_scope(
        input.context,
        input.namespace,
        input.deployment,
        input.container,
    ) || destination["namespace"] != input.namespace
        || !(destination["server"] == "https://kubernetes.default.svc"
            && destination["name"].is_null()
            || destination["server"].is_null() && destination["name"] == "in-cluster")
    {
        return Err("The committed Application must target the traced in-cluster workload.");
    }
    let chart = &input.application["spec"]["sources"][input.chart_index];
    if !chart["helm"].is_object()
        || !chart["chart"].is_null()
        || !chart["path"].is_string()
        || chart["repoURL"]
            .as_str()
            .and_then(crate::remote_git::origin)
            .is_none()
    {
        return Err("The traced Application does not declare the expected Git Helm chart source.");
    }
    let target = Target {
        context: input.context.into(),
        namespace: input.namespace.into(),
        deployment: input.deployment.into(),
        container: input.container.into(),
        declared_images: Vec::new(),
        runtime_image: String::new(),
    };
    let mut select = || {
        matching_argo_cluster(
            load(input.context).map_err(|_| "Could not read the saved Kubernetes connections.")?,
            &target,
            application_namespace,
        )
    };
    let (cluster_connection, scope) = select()?;
    let (workload_config, argo_config) =
        scoped_argo_configs(&scope, &target, application_namespace, config)?;
    let endpoint = cluster_endpoint(workload_config.path())?;
    let cluster_scope_sha256 = argo_cluster_fingerprint(&scope, &endpoint);
    let argo_config = argo_config.as_ref().unwrap_or(&workload_config);
    let mut read_app = || {
        read(
            argo_config.path(),
            input.context,
            application_namespace,
            application,
        )
    };
    let observed = read_app()?;
    let source_revisions = crate::release_infrastructure::attest_ordered_argo_sources(
        input.application,
        &observed,
        Some(input.deployment),
    )?
    .ok_or(ARGO_CHART_NOT_SYNCED)?;
    let chart_revision = source_revisions
        .get(input.chart_index)
        .copied()
        .filter(|revision| crate::committed::revision_id(revision))
        .ok_or("Argo CD did not confirm a full commit for the chart source.")?;
    let confirmed = read_app()?;
    if !stable_argo_application(&observed, &confirmed)
        || crate::release_infrastructure::attest_ordered_argo_sources(
            input.application,
            &confirmed,
            Some(input.deployment),
        )?
        .as_ref()
            != Some(&source_revisions)
    {
        return Err("The Argo CD Application changed while checking the chart baseline.");
    }
    let (confirmed_connection, confirmed_scope) = select()?;
    if confirmed_connection != cluster_connection
        || argo_cluster_fingerprint(&confirmed_scope, &endpoint) != cluster_scope_sha256
    {
        return Err("The Kubernetes connection changed while checking the chart baseline.");
    }
    Ok(ArgoChartEvidence {
        cluster_connection,
        cluster_scope_sha256,
        application_uid: observed["metadata"]["uid"]
            .as_str()
            .unwrap_or_default()
            .into(),
        chart_revision: chart_revision.into(),
        source_revisions: source_revisions.into_iter().map(str::to_owned).collect(),
        sources_sha256: hash(input.application["spec"]["sources"].to_string().as_bytes()),
    })
}

fn stable_argo_application(first: &Value, second: &Value) -> bool {
    ["uid", "resourceVersion"].iter().all(|key| {
        first["metadata"][*key]
            .as_str()
            .is_some_and(|value| !value.is_empty() && second["metadata"][*key] == value)
    })
}

fn read_argo_application(
    directory: &Path,
    context: &str,
    application_namespace: &str,
    application: &str,
) -> Result<Value, &'static str> {
    let config = format!("--kubeconfig={}", directory.join("kubeconfig").display());
    let cache = format!("--cache-dir={}", directory.join("cache").display());
    let context_arg = format!("--context={context}");
    let namespace_arg = format!("--namespace={}", application_namespace);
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

pub(crate) fn pod_spec_path(api: &str, kind: &str) -> Option<&'static [&'static str]> {
    Some(match (api, kind) {
        ("v1", "Pod") => &["spec"],
        ("v1", "ReplicationController")
        | ("apps/v1", "Deployment" | "DaemonSet" | "ReplicaSet" | "StatefulSet")
        | ("batch/v1", "Job") => &["spec", "template", "spec"],
        ("batch/v1", "CronJob") => &["spec", "jobTemplate", "spec", "template", "spec"],
        _ => return None,
    })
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
        declared_image: declared
            .filter(|image| {
                !image.is_empty() && image.len() <= 512 && !image.chars().any(char::is_control)
            })
            .map(str::to_owned),
        issues,
        deployment_uid: deployment_uid.to_owned(),
        generation,
        resource_version: resource_version.to_owned(),
        ready_pod_uids,
        argo_chart: None,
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
        .map_err(|error| kubectl_execution_issue(error.kind(), failure))?;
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

pub(crate) fn kubectl_execution_issue(
    kind: std::io::ErrorKind,
    fallback: &'static str,
) -> &'static str {
    match kind {
        std::io::ErrorKind::NotFound => {
            "kubectl could not be found. Install kubectl and check PATH on the PatchRocket instance running this check."
        }
        std::io::ErrorKind::PermissionDenied => {
            "PatchRocket cannot execute kubectl. Check executable permissions."
        }
        _ => fallback,
    }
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
    fn argo_read_requires_saved_namespace_and_matching_api_endpoint() {
        let (target, _, _, _) = fixtures();
        let scope = json!({"target":"worker","credential_mode":"worker",
            "namespace_mode":"selected","namespaces":["production"],"argo_namespace":"argocd","argo_credential":"fixture:argo"});
        let wrong_namespace = scoped_argo_configs(&scope, &target, "other-argo", |_, _| {
            panic!("Check namespace authorization before reading credentials.")
        });
        assert_eq!(
            wrong_namespace.err(),
            Some("The Application namespace is outside the saved Argo CD scope.")
        );
        let wrong_endpoint = scoped_argo_configs(&scope, &target, "argocd", |_, auth| {
            let directory = tempfile::tempdir().unwrap();
            let server = match auth {
                KubeAuth::Worker => "https://cluster.example",
                KubeAuth::Managed(_) => "https://other.example",
            };
            std::fs::write(
                directory.path().join("kubeconfig"),
                json!({"clusters":[{"cluster":{"server":server}}]}).to_string(),
            )
            .unwrap();
            Ok(directory)
        });
        assert_eq!(
            wrong_endpoint.err(),
            Some("The Argo CD and workload credentials must address the same Kubernetes API.")
        );
    }

    #[test]
    fn chart_baseline_requires_unique_scope_and_stable_live_argo_evidence() {
        let revision = "a".repeat(40);
        let values = "b".repeat(40);
        let application = json!({
            "apiVersion":"argoproj.io/v1alpha1","kind":"Application",
            "metadata":{"name":"shop","namespace":"argocd"},
            "spec":{"destination":{"name":"in-cluster","namespace":"production"},"sources":[
                {"repoURL":"https://git.example/team/values.git","targetRevision":values,"ref":"values"},
                {"repoURL":"https://git.example/team/chart.git","targetRevision":"main","path":"charts/shop",
                    "helm":{"valueFiles":["$values/common.yaml","$values/production.yaml"]}}
            ]}
        });
        let mut live = application.clone();
        live["metadata"]["uid"] = json!("live-application");
        live["metadata"]["resourceVersion"] = json!("1");
        live["status"] = json!({
            "sync":{"status":"Synced","revisions":[values,revision],"comparedTo":{
                "sources":application["spec"]["sources"],"destination":application["spec"]["destination"]
            }},"health":{"status":"Healthy"},
            "resources":[{"group":"apps","kind":"Deployment","name":"shop","namespace":"production"}]
        });
        let input = ArgoChartBaseline {
            context: "worker",
            namespace: "production",
            deployment: "shop",
            container: "web",
            application: &application,
            chart_index: 1,
        };
        let scope = json!({"target":"worker","credential_mode":"worker",
            "namespace_mode":"selected","namespaces":["production"],"argo_namespace":"argocd"});
        let mut wrong_scope = scope.clone();
        wrong_scope["argo_namespace"] = json!("other-argo");
        let rows = vec![
            ("primary".into(), scope.to_string()),
            ("outside".into(), wrong_scope.to_string()),
        ];
        let config = |context: &str, _: &KubeAuth| {
            assert_eq!(context, "worker");
            let directory = tempfile::tempdir().unwrap();
            std::fs::write(
                directory.path().join("kubeconfig"),
                json!({"clusters":[{"cluster":{"server":"https://cluster.example"}}]}).to_string(),
            )
            .unwrap();
            Ok(directory)
        };
        let observe = |rows: Vec<(String, String)>, second: &Value| {
            let mut observed = [&live, second].into_iter();
            observe_argo_chart_with(
                &input,
                |context| {
                    assert_eq!(context, "worker");
                    Ok(rows.clone())
                },
                config,
                |_, context, namespace, name| {
                    assert_eq!((context, namespace, name), ("worker", "argocd", "shop"));
                    Ok(observed.next().unwrap().clone())
                },
            )
        };
        let result = observe(rows.clone(), &live).unwrap();
        assert_eq!(result.cluster_connection, "primary");
        assert_eq!(result.application_uid, "live-application");
        assert_eq!(result.chart_revision, revision);
        assert_eq!(result.source_revisions, [values, revision]);
        assert_eq!(
            result.sources_sha256,
            hash(application["spec"]["sources"].to_string().as_bytes())
        );
        let mut changed = live.clone();
        changed["metadata"]["resourceVersion"] = json!("2");
        assert_eq!(
            observe(rows, &changed).unwrap_err(),
            "The Argo CD Application changed while checking the chart baseline."
        );
        assert_eq!(
            observe(
                vec![
                    ("a".into(), scope.to_string()),
                    ("b".into(), scope.to_string())
                ],
                &live
            )
            .unwrap_err(),
            ARGO_CLUSTER_SETTINGS
        );
        assert_eq!(
            observe(vec![("outside".into(), wrong_scope.to_string())], &live).unwrap_err(),
            ARGO_CLUSTER_SETTINGS
        );
    }

    #[test]
    fn branch_backed_rollout_checks_the_frozen_argo_application_around_workload_observation() {
        use std::cell::Cell;

        let (mut target, mut deployment, replicasets, pods) = fixtures();
        let chart = "1".repeat(40);
        let values = "2".repeat(40);
        let tag = format!("registry.example/team/app:{values}");
        target.declared_images = vec![tag.clone()];
        deployment["spec"]["template"]["spec"]["containers"][0]["image"] = json!(tag);
        let mut application = json!({
            "apiVersion":"argoproj.io/v1alpha1","kind":"Application",
            "metadata":{"name":"shop","namespace":"argocd"},
            "spec":{"destination":{"name":"in-cluster","namespace":"production"},"sources":[
                {"repoURL":"https://git.example/team/infra.git","targetRevision":chart,"path":"charts/shop",
                    "helm":{"valueFiles":["$values/common.yaml","$values/production.yaml"]}},
                {"repoURL":"https://git.example/team/shop.git","targetRevision":values,"ref":"values"}
            ]}
        });
        let scope = json!({"target":"worker","credential_mode":"worker",
            "namespace_mode":"selected","namespaces":["production"],"argo_namespace":"argocd"});
        let endpoint = json!(["https://cluster.example", null, null]);
        let prior_values = "3".repeat(40);
        let mut application_before = application.clone();
        application_before["spec"]["sources"][0]["targetRevision"] = json!("main");
        application_before["spec"]["sources"][1]["targetRevision"] = json!(prior_values);
        let baseline = ArgoChartEvidence {
            cluster_connection: "selected".into(),
            cluster_scope_sha256: argo_cluster_fingerprint(&scope, &endpoint),
            application_uid: "app-uid".into(),
            chart_revision: chart.clone(),
            source_revisions: vec![chart.clone(), prior_values],
            sources_sha256: hash(application_before["spec"]["sources"].to_string().as_bytes()),
        };
        let plan = Plan {
            raw: json!({"plan":{"argo_helm_pin":{}}, "argo_render":{
                "chart_baseline":baseline,"chart_application_after":application,"chart_source_index":0,
                "chart_application_before":application_before,"chart_target_revision_before":"main"
            }}).to_string(),
            status: "approved",
            approval: "02".into(),
            check: "01".into(),
            target,
            iac: true,
        };
        let cluster = Cluster {
            auth: KubeAuth::Worker,
            id: "selected".into(),
            name: "Worker cluster".into(),
            raw: scope.to_string(),
        };
        assert!(rollout_connection_eligible(&plan, "selected", &scope).unwrap());
        assert!(!rollout_connection_eligible(&plan, "another", &scope).unwrap());
        let mut wrong_namespace = scope.clone();
        wrong_namespace["argo_namespace"] = json!("elsewhere");
        assert!(!rollout_connection_eligible(&plan, "selected", &wrong_namespace).unwrap());
        application["metadata"]["uid"] = json!("app-uid");
        application["metadata"]["resourceVersion"] = json!("100");
        application["status"] = json!({
            "sync":{"status":"Synced","revisions":[chart,values],"comparedTo":{
                "sources":application["spec"]["sources"],"destination":application["spec"]["destination"]
            }},"health":{"status":"Healthy"},
            "resources":[{"group":"apps","kind":"Deployment","name":"app","namespace":"production"}]
        });
        let run = |plan: &Plan, before: &Value, after: &Value| {
            let reads = Cell::new(0);
            inspect_approved_with(
                plan,
                &cluster,
                |_, _| {
                    let config = tempfile::tempdir().unwrap();
                    std::fs::write(
                        config.path().join("kubeconfig"),
                        json!({"clusters":[{"cluster":{"server":"https://cluster.example"}}]})
                            .to_string(),
                    )
                    .unwrap();
                    Ok(config)
                },
                |_, context, namespace, name| {
                    assert_eq!((context, namespace, name), ("worker", "argocd", "shop"));
                    reads.set(reads.get() + 1);
                    Ok(if reads.get() == 1 { before } else { after }.clone())
                },
                |target, _| {
                    assert_eq!(reads.get(), 1);
                    evaluate(target, &deployment, &replicasets, &pods, &deployment)
                },
            )
        };
        let evidence = run(&plan, &application, &application).unwrap();
        assert!(evidence.passed);
        assert_eq!(
            evidence.argo_chart.unwrap().source_revisions,
            [chart, values]
        );

        let mut changed = application.clone();
        changed["metadata"]["resourceVersion"] = json!("101");
        assert_eq!(
            run(&plan, &application, &changed).unwrap_err(),
            "The Argo CD Application changed during rollout verification."
        );
        changed = application.clone();
        changed["metadata"]["uid"] = json!("other-app");
        assert_eq!(
            run(&plan, &changed, &changed).unwrap_err(),
            "The live Argo CD Application differs from the Application recorded during preparation."
        );
        changed = application.clone();
        changed["status"]["sync"]["revisions"][0] = json!("4".repeat(40));
        assert_eq!(
            run(&plan, &changed, &changed).unwrap_err(),
            "Argo CD has not confirmed the exact approved Application and frozen chart commit."
        );
        let mut incomplete: Value = serde_json::from_str(&plan.raw).unwrap();
        incomplete["argo_render"]["chart_baseline"] = Value::Null;
        incomplete["argo_render"]["chart_application_after"] = Value::Null;
        let incomplete = Plan {
            raw: incomplete.to_string(),
            ..plan
        };
        assert_eq!(
            run(&incomplete, &application, &application).unwrap_err(),
            "The approved Argo Helm patch lacks the frozen chart evidence."
        );
    }

    #[test]
    fn pending_docker_schedule_holds_kubernetes_target_authorization() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute(
            "INSERT INTO rollout_schedules VALUES ('change', 0, 0, ?1, '{}')",
            [crate::rollout_schedule::PENDING],
        )
        .unwrap();
        let form: StagedTargetForm = serde_json::from_value(json!({
            "_token":"","connection":"cluster","connection_revision":"","revision":"",
            "namespace":"production","deployment":"shop","container":"app","image":"fixture"
        }))
        .unwrap();
        assert_eq!(
            authorize_staged(&mut db, "change", &form, "fixture").unwrap(),
            Outcome::Held {
                reason: "Cancel the scheduled Docker rollout before authorizing a Kubernetes target."
            }
        );
    }

    #[test]
    fn staged_manifest_export_respects_the_authorized_target() {
        let (target, _, _, _) = fixtures();
        let cluster = json!({"target":target.context,"credential_mode":"worker"});
        let binding = staged_authorization(&target, "production", &cluster, "approval", "scan");
        let evidence = |binding: &Value, check: &str| {
            Ok(StagedEvidence {
                raw: json!({"staged_kubernetes_target":binding}).to_string(),
                approval: "approval".into(),
                check: check.into(),
            })
        };
        let source = tempfile::NamedTempFile::new().unwrap();
        let manifest = format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {}\n  namespace: {}\nspec:\n  template:\n    spec:\n      containers:\n      - name: {}\n        image: registry.example/team/app:baseline\n",
            target.deployment, target.namespace, target.container
        );
        std::fs::write(source.path(), &manifest).unwrap();
        let render = |binding: &Value, check: &str| {
            render_staged_manifest(
                evidence(binding, check),
                source.path(),
                &target.container,
                &target.runtime_image,
            )
        };
        assert!(
            render(&binding, "scan")
                .unwrap()
                .contains(&target.runtime_image)
        );
        assert!(render(&binding, "other-scan").is_err());
        std::fs::write(
            source.path(),
            manifest.replace("namespace: production", "namespace: acceptance"),
        )
        .unwrap();
        assert!(render(&binding, "scan").is_err());
        assert!(render(&Value::Null, "scan").is_ok());
        assert!(
            validate_staged_export_connection(&evidence(&binding, "scan"), |_| Ok(Some(
                cluster.to_string()
            )))
            .is_ok()
        );
        assert!(
            validate_staged_export_connection(&evidence(&binding, "scan"), |_| Ok(None)).is_err()
        );
    }

    #[test]
    fn staged_observation_requires_the_authorized_connection_scope_and_scan() {
        let (target, _, _, _) = fixtures();
        let cluster =
            json!({"target":target.context,"credential_mode":"worker","namespaces":["production"]});
        let connection = "production-connection";
        let binding = staged_authorization(&target, connection, &cluster, "approval", "scan");
        let scope = [
            &*target.namespace,
            &*target.deployment,
            &*target.container,
            &*target.runtime_image,
        ];
        let plan = |raw: Value, config: &Value, scope, connection, check: &str| {
            staged_plan_with(
                Ok(StagedEvidence {
                    raw: raw.to_string(),
                    approval: "approval".into(),
                    check: check.into(),
                }),
                Some(&config.to_string()),
                scope,
                Some(connection),
                |_| Ok(true),
            )
            .unwrap()
        };
        let bound = json!({"staged_kubernetes_target":binding});
        assert!(plan(bound.clone(), &cluster, scope, connection, "scan").is_ok());
        assert!(plan(json!({}), &cluster, scope, connection, "scan").is_err());
        assert!(plan(bound.clone(), &cluster, scope, "other-connection", "scan").is_err());
        assert!(
            plan(
                bound.clone(),
                &cluster,
                ["acceptance", scope[1], scope[2], scope[3]],
                connection,
                "scan"
            )
            .is_err()
        );
        assert!(plan(bound.clone(), &cluster, scope, connection, "later-scan").is_err());
        let mut edited = cluster.clone();
        edited["credential_mode"] = json!("managed");
        edited["credential"] = json!("fixture:other-cluster");
        assert!(plan(bound.clone(), &edited, scope, connection, "scan").is_err());
        let mut discovered = cluster;
        discovered["last_discovery"] = json!({"status":"complete"});
        assert!(plan(bound, &discovered, scope, connection, "scan").is_ok());
    }

    #[test]
    fn requires_ready_owned_pods_at_exact_observed_digest_and_stable_generation() {
        let (target, deployment, replicasets, pods) = fixtures();
        let valid = evaluate(&target, &deployment, &replicasets, &pods, &deployment).unwrap();
        assert!(valid.passed);
        assert_eq!(valid.ready_pod_uids, ["running"]);
        assert_eq!(
            valid.declared_image.as_deref(),
            deployment["spec"]["template"]["spec"]["containers"][0]["image"].as_str()
        );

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
    fn pooled_rollout_deduplicates_an_active_attempt_and_holds_a_changed_route() {
        let mut db = Connection::open_in_memory().unwrap();
        change_fixture(&db);
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let pool = "a".repeat(32);
        let installation = "b".repeat(32);
        db.execute(
            "INSERT INTO operator_settings VALUES ('worker-pools',?1)",
            [
                json!({"pools":{(&pool):{"name":"Kubernetes","members":[installation]}}})
                    .to_string(),
            ],
        )
        .unwrap();
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.rollout_worker_pool',?1) WHERE id='kube'",
            [&pool],
        ).unwrap();
        let Outcome::Queued { job } =
            verify_iac_as(&mut db, "change", "kube", "Fixture operator").unwrap()
        else {
            panic!("Expected a pooled runtime check");
        };
        let now = crate::worker::now();
        assert!(
            crate::queue::claim(&mut db, "jobs", now, 300)
                .unwrap()
                .is_none()
        );
        let claimed = crate::queue::claim_worker(&mut db, &installation, now, 300)
            .unwrap()
            .unwrap();
        assert_eq!(job, claimed.id);
        assert_eq!(claimed.payload["worker_installation"], installation);
        assert!(matches!(
            verify_iac_as(&mut db, "change", "kube", "Fixture operator").unwrap(),
            Outcome::Queued { job: repeated } if repeated == job
        ));
        db.execute(
            "UPDATE inventory_connections SET data=json_remove(data,'$.rollout_worker_pool') WHERE id='kube'",
            [],
        ).unwrap();
        let result = verify_request(
            &mut db,
            "change",
            "kube",
            "Fixture operator",
            |db| iac_plan(db, "change"),
            |_, _, _| panic!("A stale pool must hold before cluster access"),
            RolloutRequest {
                scope: None,
                job: Some(&claimed),
            },
        )
        .unwrap();
        assert!(matches!(
            result,
            Outcome::Held {
                reason: ROUTE_CHANGED
            }
        ));
        assert_eq!(load_change(&db, "change").unwrap().unwrap().1, "approved");
    }

    #[test]
    fn expired_rollout_job_cannot_publish_observed_runtime_evidence() {
        let mut db = Connection::open_in_memory().unwrap();
        change_fixture(&db);
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let installation = "a".repeat(32);
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.inventory_worker',?1) WHERE id='kube'",
            [&installation],
        ).unwrap();
        let Outcome::Queued { job } =
            verify_iac_as(&mut db, "change", "kube", "Fixture operator").unwrap()
        else {
            panic!("Expected an assigned runtime check");
        };
        let queue = crate::queue::installation_queue(&installation);
        let claimed = crate::queue::claim(&mut db, &queue, crate::worker::now(), 300)
            .unwrap()
            .unwrap();
        assert_eq!(job, claimed.id);
        let result = verify_request(
            &mut db,
            "change",
            "kube",
            "Fixture operator",
            |db| iac_plan(db, "change"),
            |db, plan, _| {
                db.execute("UPDATE rust_jobs SET lease_until=0 WHERE id=?1", [job])
                    .unwrap();
                let (_, deployment, replica_sets, pods) = fixtures();
                evaluate(&plan.target, &deployment, &replica_sets, &pods, &deployment)
            },
            RolloutRequest {
                scope: None,
                job: Some(&claimed),
            },
        )
        .unwrap();
        assert_eq!(result, Outcome::Held { reason: LEASE_LOST });
        assert_eq!(load_change(&db, "change").unwrap().unwrap().1, "approved");
        let observations: i64 = db
            .query_row(
                "SELECT count(*) FROM audit WHERE kind='rollout_check'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(observations, 0);
    }

    #[test]
    fn argo_helm_verification_requires_exact_declared_tag_and_observed_digest() {
        let db = Connection::open_in_memory().unwrap();
        change_fixture(&db);
        let (_, _, raw) = load_change(&db, "change").unwrap().unwrap();
        let mut data: Value = serde_json::from_str(&raw).unwrap();
        let tag = format!("registry.example/team/app:{}", "a".repeat(40));
        data["plan"]["argo_helm_pin"] = json!({"application_file":"apps/app.yaml"});
        data["plan"]["fixed"] = json!(&tag);
        data["image_verification"]["tag"] = json!(&tag);
        let plan_for = |data: &Value| {
            iac_plan_with(
                Some(("iac-image".into(), "approved".into(), data.to_string())),
                || Ok(Some("02".into())),
                || {
                    Ok(Some((
                        "01".into(),
                        json!({"passed":true,"image":image('a'),"advisory":"CVE-fixture"}),
                    )))
                },
            )
            .unwrap()
        };
        let Ok(plan) = plan_for(&data) else {
            panic!("The scanned Argo Helm tag must reach verification.");
        };
        let mut wrong_tag = data.clone();
        wrong_tag["image_verification"]["tag"] =
            json!(format!("registry.example/team/app:{}", "b".repeat(40)));
        assert!(matches!(plan_for(&wrong_tag), Err(Outcome::Held { .. })));
        let mut wrong_platform = data;
        wrong_platform["image_verification"]["digests"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert!(matches!(
            plan_for(&wrong_platform),
            Err(Outcome::Held { .. })
        ));
        let target = &plan.target;
        assert_eq!(target.declared_images, vec![tag.clone()]);
        let (_, mut deployment, replicasets, mut pods) = fixtures();
        let apply_declaration = |deployment: &mut Value, declaration: &str| {
            deployment["spec"]["template"]["spec"]["containers"][0]["image"] = json!(declaration);
        };
        apply_declaration(&mut deployment, &tag);
        assert!(
            evaluate(target, &deployment, &replicasets, &pods, &deployment)
                .unwrap()
                .passed
        );
        apply_declaration(&mut deployment, &image('a'));
        assert!(
            !evaluate(target, &deployment, &replicasets, &pods, &deployment)
                .unwrap()
                .passed
        );
        apply_declaration(&mut deployment, &tag);
        pods["items"][0]["status"]["containerStatuses"][0]["imageID"] = json!(image('b'));
        assert!(
            !evaluate(target, &deployment, &replicasets, &pods, &deployment)
                .unwrap()
                .passed
        );
    }

    #[test]
    fn records_failure_and_verifies_only_with_approval_scope_and_exact_provenance() {
        let mut db = Connection::open_in_memory().unwrap();
        change_fixture(&db);
        db.execute(
            "INSERT INTO inventory_connections VALUES ('other','cluster','Second cluster',?1)",
            [json!({"target":"second-cluster","credential_mode":"worker",
                "namespace_mode":"selected","namespaces":["production"]})
            .to_string()],
        )
        .unwrap();
        assert_eq!(
            connections_for_iac(&db, "change").unwrap(),
            vec![
                json!({"id":"managed","name":"Managed cluster"}),
                json!({"id":"kube","name":"Worker cluster"})
            ]
        );
        assert!(matches!(
            verify(
                &mut db,
                "change",
                "other",
                "fixture-operator",
                |db| iac_plan(db, "change"),
                |_, _, _| panic!("the same namespace in another context must not be inspected"),
            )
            .unwrap(),
            Outcome::Held { .. }
        ));
        assert_eq!(load_change(&db, "change").unwrap().unwrap().1, "approved");
        let rejected: String = db.query_row(
            "SELECT data FROM audit WHERE change_id='change' AND kind='rollout_scope_rejected' AND json_extract(data, '$.connection')='other'",
            [],
            |row| row.get(0),
        ).unwrap();
        let rejected: Value = serde_json::from_str(&rejected).unwrap();
        assert_eq!(rejected["actor"], "fixture-operator");
        assert_eq!(rejected["context"], "worker");
        assert!(rejected.get("passed").is_none());
        db.execute(
            r#"UPDATE inventory_connections SET data = json_set(data, '$.namespace_mode', 'selected', '$.namespaces', json('["infra"]')) WHERE id = 'managed'"#,
            [],
        ).unwrap();
        assert!(matches!(
            verify(
                &mut db,
                "change",
                "managed",
                "fixture-operator",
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
                "fixture-operator",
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
        let unavailable = db
            .query_row(
                "SELECT data FROM audit WHERE change_id='change' AND kind='rollout_unavailable'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap();
        let unavailable: Value = serde_json::from_str(&unavailable).unwrap();
        assert_eq!(unavailable["actor"], "fixture-operator");
        assert_eq!(unavailable["context"], target.context);
        assert_eq!(unavailable["namespace"], target.namespace);
        assert_eq!(unavailable["deployment"], target.deployment);
        assert_eq!(unavailable["container"], target.container);
        let mut not_ready = pods.clone();
        not_ready["items"][0]["status"]["phase"] = json!("Pending");
        assert_eq!(
            verify(
                &mut db,
                "change",
                "kube",
                "fixture-operator",
                |db| iac_plan(db, "change"),
                |_, plan, _| evaluate(
                    &plan.target,
                    &deployment,
                    &replicasets,
                    &not_ready,
                    &deployment
                )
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
                "fixture-operator",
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
                "fixture-operator",
                |db| iac_plan(db, "change"),
                |_, plan, _| evaluate(&plan.target, &deployment, &replicasets, &pods, &deployment)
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
        let report = crate::operational_audit::report(
            &crate::database::read::Connection::Sqlite(&db),
            &[
                ("kind".into(), "rollout".into()),
                ("target".into(), "kube".into()),
                ("actor".into(), "fixture-operator".into()),
            ]
            .into(),
        )
        .unwrap();
        let events = report["events"].as_array().unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().any(|event| {
            event["outcome"]
                .as_str()
                .unwrap()
                .starts_with("Expected digest verified")
        }));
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
                "fixture-operator",
                |db| iac_plan(db, "change"),
                |_, plan, _| {
                    other
                        .execute(
                            "UPDATE inventory_connections SET name='Updated' WHERE id='kube'",
                            [],
                        )
                        .unwrap();
                    evaluate(&plan.target, &deployment, &replicasets, &pods, &deployment)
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
