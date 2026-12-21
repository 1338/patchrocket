pub(crate) mod placed_observation;
pub(crate) mod placed_rollback;
pub(crate) mod placed_staging;
pub(crate) mod postgres;
pub mod rollout;
use std::{
    io::Read,
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::scanner;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Missing,
    Held { reason: &'static str },
    InspectionFailed { reason: &'static str },
    Unmatched,
    Verified,
}

#[derive(PartialEq, Eq)]
pub(crate) struct Stage {
    strategy: String,
    raw: String,
    candidate: String,
    approval_event: String,
    scan_event: String,
}

impl Stage {
    pub(crate) fn schedule_fingerprint(&self) -> String {
        sha256(
            json!([self.raw, self.approval_event, self.scan_event])
                .to_string()
                .as_bytes(),
        )
    }

    pub(crate) fn rollout_evidence(&self) -> String {
        sha256(
            json!([
                self.strategy,
                self.candidate,
                self.approval_event,
                self.scan_event
            ])
            .to_string()
            .as_bytes(),
        )
    }

    pub(crate) fn matches_candidate(&self, image: &str) -> bool {
        self.candidate == image
    }
}

#[derive(Deserialize)]
struct Runtime {
    id: String,
    name: String,
    image: String,
    running: bool,
    paused: bool,
    restarting: bool,
    health: Value,
    #[serde(default)]
    ports: Value,
    #[serde(default)]
    health_test: Value,
}

#[derive(Debug, PartialEq)]
pub(crate) struct PlannedDockerPort<'a> {
    pub(crate) internal: u16,
    pub(crate) protocol: &'a str,
    pub(crate) ip: IpAddr,
    pub(crate) external: Option<u16>,
}

impl Runtime {
    fn matches(&self, candidate: &str) -> bool {
        self.running
            && !self.paused
            && !self.restarting
            && (self.health.is_null() || self.health == "healthy")
            && self.image == candidate
    }
}

/// Observe a container through the Docker CLI and save evidence for a staged image.
pub fn observe(db: &mut Connection, change_id: &str, container: &str) -> Result<Outcome, Error> {
    observe_with(db, change_id, container, inspect)
}

fn observe_with(
    db: &mut Connection,
    change_id: &str,
    container: &str,
    inspect: impl FnOnce(&str) -> Result<Runtime, &'static str>,
) -> Result<Outcome, Error> {
    if !container_name(container) {
        return Ok(Outcome::Held {
            reason: "Supply a Docker container name or ID.",
        });
    }
    let stage = match load_stage(db, change_id)? {
        Ok(stage) => stage,
        Err(outcome) => return Ok(outcome),
    };
    if placed_observation::busy(&crate::database::read::Connection::Sqlite(db), change_id)? {
        return Ok(Outcome::Held {
            reason: "A Docker runtime verification is already queued for this remediation.",
        });
    }
    let observation = inspect(container);
    record_observation(db, change_id, stage, observation)
}

fn load_stage(db: &Connection, change_id: &str) -> Result<Result<Stage, Outcome>, Error> {
    load_stage_at(db, change_id, "monitoring")
}

pub(crate) fn load_stage_at(
    db: &Connection,
    change_id: &str,
    required_status: &str,
) -> Result<Result<Stage, Outcome>, Error> {
    let stored = db
        .query_row(
            "SELECT status, strategy, data FROM changes WHERE id = ?1",
            [change_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    staged_candidate(stored, required_status, || {
        let approval_event: Option<String> = db
            .query_row(
                "SELECT id FROM audit WHERE change_id = ?1 AND kind = 'transition'
           AND json_extract(data, '$.to') = 'approved' ORDER BY id DESC LIMIT 1",
                [change_id],
                |row| row.get(0),
            )
            .optional()?;
        let scan = match approval_event.as_deref() {
            Some(approval) => db
                .query_row(
                    "SELECT id,data FROM audit WHERE change_id=?1 AND kind='check' AND id>?2
                 AND json_extract(data,'$.label')='Rebuilt image scan' ORDER BY id DESC LIMIT 1",
                    params![change_id, approval],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?,
            None => None,
        };
        Ok((approval_event, scan))
    })
}

type StageProof = (Option<String>, Option<(String, String)>);

fn staged_candidate(
    stored: Option<(String, String, String)>,
    required_status: &str,
    proof: impl FnOnce() -> Result<StageProof, Error>,
) -> Result<Result<Stage, Outcome>, Error> {
    let Some((status, strategy, raw)) = stored else {
        return Ok(Err(Outcome::Missing));
    };
    if status != required_status {
        return Ok(Err(Outcome::Held {
            reason: "Record the rebuilt image before observing the running container.",
        }));
    }
    if matches!(strategy.as_str(), "standalone-binary" | "iac-image") {
        return Ok(Err(Outcome::Held {
            reason: "Use the deployment verification workflow for this remediation strategy.",
        }));
    }
    let data: Value = serde_json::from_str(&raw)?;
    if !data["staged_kubernetes_target"].is_null() {
        return Ok(Err(Outcome::Held {
            reason: "This staged image is authorized for Kubernetes. Verify it through the authorized Kubernetes target.",
        }));
    }
    let Some(candidate) = data["candidate_image"]
        .as_str()
        .filter(|image| image_id(image))
    else {
        return Ok(Err(Outcome::Held {
            reason: "The staged replacement has no valid Docker image digest.",
        }));
    };
    let (approval_event, scan) = proof()?;
    let Some(approval_event) = approval_event else {
        return Ok(Err(Outcome::Held {
            reason: "The rebuilt image requires recorded patch approval.",
        }));
    };
    if let Some((scan_event, scan)) = scan {
        let scan: Value = serde_json::from_str(&scan)?;
        let matches_candidate = if let Some(image) = scan["image"].as_str() {
            image == candidate
        } else {
            scan["log"]
                .as_str()
                .and_then(|log| log.rsplit_once(" · "))
                .is_some_and(|(_, image)| image == candidate)
        };
        if scan["passed"] == true && matches_candidate {
            return Ok(Ok(Stage {
                strategy,
                raw,
                candidate: candidate.to_owned(),
                approval_event,
                scan_event,
            }));
        }
    }
    Ok(Err(Outcome::Held {
        reason: "The staged digest requires a passing rebuilt image scan.",
    }))
}

fn record_observation(
    db: &mut Connection,
    id: &str,
    stage: Stage,
    observation: Result<Runtime, &'static str>,
) -> Result<Outcome, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if load_stage(&tx, id)?.ok().as_ref() != Some(&stage) {
        return Ok(Outcome::Held {
            reason: "The staged change advanced while inspecting Docker. Refresh before retrying.",
        });
    }
    if placed_observation::busy(&crate::database::read::Connection::Sqlite(&tx), id)? {
        return Ok(Outcome::Held {
            reason: "A Docker runtime verification is already queued for this remediation.",
        });
    }
    let outcome = record_observation_in(&tx, id, &stage, observation, None)?;
    if !matches!(outcome, Outcome::Held { .. }) {
        tx.commit()?;
    }
    Ok(outcome)
}

fn record_observation_in(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    stage: &Stage,
    observation: Result<Runtime, &'static str>,
    placement: Option<&placed_observation::Evidence<'_>>,
) -> Result<Outcome, Error> {
    let (verified, mut evidence) = runtime_evidence(stage, &observation);
    if let Some(placement) = placement {
        placed_observation::decorate_evidence(&mut evidence, placement);
    }
    let observed_at: String = tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')",
        [],
        |row| row.get(0),
    )?;
    audit(tx, id, "check", &observed_at, &evidence)?;
    let outcome = match observation {
        Err(reason) => Outcome::InspectionFailed { reason },
        Ok(_) if !verified => Outcome::Unmatched,
        Ok(_) => {
            let mut data: Value = serde_json::from_str(&stage.raw)?;
            data["deployed_at"] = json!(observed_at);
            let affected = tx.execute(
                "UPDATE changes SET status = 'deployed', data = ?2 WHERE id = ?1 AND status = 'monitoring' AND data = ?3",
                params![id, data.to_string(), stage.raw],
            )?;
            if affected != 1 {
                return Ok(Outcome::Held {
                    reason: "The staged change advanced before recording the observation.",
                });
            }
            audit(
                tx,
                id,
                "transition",
                &observed_at,
                &json!({
                    "to": "deployed", "note": "Observed the verified image digest in a running container.",
                }),
            )?;
            Outcome::Verified
        }
    };
    Ok(outcome)
}

fn runtime_evidence(stage: &Stage, observation: &Result<Runtime, &'static str>) -> (bool, Value) {
    let verified = observation
        .as_ref()
        .is_ok_and(|runtime| runtime.matches(&stage.candidate));
    let evidence = match &observation {
        Ok(runtime) => {
            let state = match (runtime.running, runtime.paused, runtime.restarting) {
                (_, true, _) => "paused",
                (_, _, true) => "restarting",
                (true, _, _) => "running",
                _ => "stopped",
            };
            let mut log = format!("{} · {} · {state}", runtime.name, runtime.image);
            if let Some(health) = runtime.health.as_str() {
                log.push_str(" · ");
                log.push_str(health);
            }
            json!({
                "label": "Running Docker image", "passed": verified, "round": 0, "log": log,
                "container_id": runtime.id, "expected_image": stage.candidate, "observed_image": runtime.image,
                "running": runtime.running, "paused": runtime.paused, "restarting": runtime.restarting,
                "health": runtime.health,
            })
        }
        Err(reason) => json!({
            "label": "Running Docker image", "passed": false, "round": 0, "log": reason,
            "expected_image": stage.candidate,
        }),
    };
    (verified, evidence)
}

fn audit(
    db: &Connection,
    change_id: &str,
    kind: &str,
    at: &str,
    data: &Value,
) -> Result<(), Error> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let mut random = [0; 6];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    let suffix: String = random.iter().map(|value| format!("{value:02x}")).collect();
    let id = format!("{:020}-{suffix}", elapsed.as_micros());
    db.execute(
        "INSERT INTO audit (id, change_id, kind, created_at, data) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, change_id, kind, at, data.to_string()],
    )?;
    Ok(())
}

pub(crate) fn container_name(value: &str) -> bool {
    value.len() <= 128
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

pub(crate) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn image_id(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(digest)
}

fn local_socket(value: &str) -> bool {
    value
        .strip_prefix("unix://")
        .is_some_and(|path| Path::new(path).is_absolute() && !path.chars().any(char::is_control))
}

pub(crate) fn docker_host() -> Result<String, &'static str> {
    docker_host_in(None)
}

pub(crate) fn docker_host_in(context: Option<&str>) -> Result<String, &'static str> {
    let mut args = Vec::new();
    if let Some(context) = context {
        if !crate::docker_inventory::valid_context(context) {
            return Err("The recorded Docker context name is invalid.");
        }
        args.extend(["--context", context]);
    }
    args.extend([
        "context",
        "inspect",
        "--format",
        "{{json .Endpoints.docker.Host}}",
    ]);
    let host = docker(&args, 16_384)?;
    let host: String = serde_json::from_slice(&host)
        .map_err(|_| "Docker did not report the configured context endpoint.")?;
    if !local_socket(&host) {
        return Err("The configured Docker context must use a local Unix socket.");
    }
    Ok(host)
}

fn inspect(container: &str) -> Result<Runtime, &'static str> {
    let host = docker_host()?;
    inspect_at(&host, container, false)
}

pub(crate) fn observe_plan_container(
    context: &str,
    container_id: &str,
    name: &str,
    image: &str,
    ports: &[PlannedDockerPort<'_>],
    health_test: Option<&Value>,
) -> Result<Value, &'static str> {
    if !digest(container_id) || !container_name(name) || !image_id(image) {
        return Err(
            "Supply a recorded container ID, plan container name, and immutable Docker image ID.",
        );
    }
    let host = docker_host_in(Some(context))?;
    let runtime = inspect_at(
        &host,
        container_id,
        !ports.is_empty() || health_test.is_some(),
    )?;
    if runtime.id != container_id || runtime.name != name || !runtime.matches(image) {
        return Err(
            "Docker did not observe the recorded container running the planned image with passing health when configured.",
        );
    }
    let mut evidence = json!({"container_id":runtime.id,"name":runtime.name,"image":runtime.image,"health":runtime.health});
    if !ports.is_empty() {
        evidence["ports"] = json!(observed_plan_ports(&runtime.ports, ports)?);
    }
    if let Some(expected) = health_test {
        verify_plan_health(&runtime, expected)?;
        evidence["planned_healthcheck_matched"] = json!(true);
    }
    Ok(evidence)
}

fn verify_plan_health(runtime: &Runtime, expected: &Value) -> Result<(), &'static str> {
    let expected_health = if expected[0] == "NONE" {
        Value::Null
    } else {
        json!("healthy")
    };
    if &runtime.health_test != expected || runtime.health != expected_health {
        return Err(
            "Docker did not observe the health check specified in the reviewed plan in its expected state.",
        );
    }
    Ok(())
}

fn observed_plan_ports(
    ports: &Value,
    planned: &[PlannedDockerPort<'_>],
) -> Result<Vec<Value>, &'static str> {
    let mut matched = std::collections::BTreeSet::new();
    let mut evidence = Vec::new();
    // Reserve fixed host ports before verifying bindings with automatically assigned ports.
    for port in planned
        .iter()
        .filter(|port| port.external.is_some())
        .chain(planned.iter().filter(|port| port.external.is_none()))
    {
        let key = format!("{}/{}", port.internal, port.protocol);
        let found = ports[&key]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|binding| {
                let ip = binding["HostIp"].as_str()?.parse::<IpAddr>().ok()?;
                let external = binding["HostPort"].as_str()?.parse::<u16>().ok()?;
                (ip == port.ip
                    && external > 0
                    && port.external.is_none_or(|value| value == external)
                    && matched.insert((key.clone(), ip, external)))
                .then_some(external)
            })
            .ok_or("Docker did not observe the host port bindings from the reviewed plan.")?;
        evidence.push(json!({"internal":port.internal,"protocol":port.protocol,"ip":port.ip,"external":found}));
    }
    Ok(evidence)
}

pub(crate) fn observe_plan_removal(
    context: &str,
    container_id: &str,
    name: &str,
) -> Result<Value, &'static str> {
    if !digest(container_id) || !container_name(name) {
        return Err("Supply a recorded container ID and the original container name.");
    }
    let host = docker_host_in(Some(context))?;
    let filters = [
        format!("id={container_id}"),
        format!("name=^/?{}$", name.replace('.', r"\.")),
    ];
    for filter in &filters {
        let output = docker(
            &[
                "--host",
                &host,
                "container",
                "ls",
                "--all",
                "--no-trunc",
                "--filter",
                filter,
                "--format",
                "{{.ID}}",
            ],
            16_384,
        )?;
        if !output.iter().all(u8::is_ascii_whitespace) {
            return Err("Docker still reports the planned container ID or name.");
        }
    }
    Ok(json!({"container_id":container_id,"name":name,"removed":true}))
}

fn inspect_at(
    host: &str,
    container: &str,
    include_configuration: bool,
) -> Result<Runtime, &'static str> {
    const FORMAT: &str = concat!(
        r#"{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Image}},"#,
        r#""running":{{json .State.Running}},"paused":{{json .State.Paused}},"#,
        r#""restarting":{{json .State.Restarting}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}"#,
    );
    let format = if include_configuration {
        format!(
            r#"{FORMAT}{}"#,
            r#","ports":{{json .NetworkSettings.Ports}},"health_test":{{with .Config.Healthcheck}}{{json .Test}}{{else}}null{{end}}}"#
        )
    } else {
        format!("{FORMAT}}}")
    };
    let observed = docker(
        &[
            "--host",
            host,
            "container",
            "inspect",
            "--format",
            &format,
            "--",
            container,
        ],
        if include_configuration {
            65_536
        } else {
            16_384
        },
    )?;
    let mut runtime: Runtime = serde_json::from_slice(&observed)
        .map_err(|_| "Docker did not report complete container runtime evidence.")?;
    runtime.name = runtime.name.trim_start_matches('/').to_owned();
    if !digest(&runtime.id)
        || !container_name(&runtime.name)
        || !image_id(&runtime.image)
        || !(runtime.health.is_null()
            || matches!(
                runtime.health.as_str(),
                Some("healthy" | "unhealthy" | "starting" | "none")
            ))
    {
        return Err("Docker returned invalid container runtime evidence.");
    }
    Ok(runtime)
}

pub(crate) fn docker_start_issue(kind: std::io::ErrorKind, fallback: &'static str) -> &'static str {
    match kind {
        std::io::ErrorKind::NotFound => "Docker CLI could not be found in the worker's PATH.",
        std::io::ErrorKind::PermissionDenied => {
            "The worker could not execute the Docker CLI. Check executable permissions."
        }
        _ => fallback,
    }
}

pub(crate) const DOCKER_INSPECTION_FAILED: &str =
    "Could not inspect Docker. Check context access and the container name.";
pub(crate) const DOCKER_OUTPUT_LIMIT: &str =
    "Docker inspection output exceeded the supported size.";

pub(crate) fn valid_docker_daemon_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 120
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":-".contains(&byte))
}

pub(crate) fn docker_daemon_id(selector: [&str; 2]) -> Result<String, &'static str> {
    let daemon = docker(
        &[selector[0], selector[1], "info", "--format", "{{.ID}}"],
        4096,
    )?;
    std::str::from_utf8(&daemon)
        .ok()
        .map(str::trim)
        .filter(|id| valid_docker_daemon_id(id))
        .map(str::to_owned)
        .ok_or("Docker did not report a valid daemon identity.")
}

pub(crate) fn docker(args: &[&str], max_output: u64) -> Result<Vec<u8>, &'static str> {
    let mut command = Command::new("docker");
    if matches!(args.first(), Some(&"--host" | &"--context")) {
        // Use the explicit Docker endpoint or context rather than inherited selectors.
        command
            .env_remove("DOCKER_CONTEXT")
            .env_remove("DOCKER_HOST");
    }
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            docker_start_issue(error.kind(), "Docker CLI could not start on the worker.")
        })?;
    let stdout = child.stdout.take().expect("Docker stdout is piped");
    thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut output = Vec::new();
            stdout
                .take(max_output + 1)
                .read_to_end(&mut output)
                .map(|_| output)
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Docker inspection timed out.");
                }
            }
        };
        let output = reader
            .join()
            .map_err(|_| "Could not read Docker inspection evidence.")?
            .map_err(|_| "Could not read Docker inspection evidence.")?;
        if output.len() as u64 > max_output {
            return Err(DOCKER_OUTPUT_LIMIT);
        }
        if !status.success() {
            return Err(DOCKER_INSPECTION_FAILED);
        }
        Ok(output)
    })
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StageOutcome {
    Missing,
    Held { reason: &'static str },
    Staged { image: String },
}

#[derive(PartialEq, Eq)]
enum Provenance {
    Lockfile {
        sha256: String,
        ecosystem: String,
    },
    VerifiedBase {
        image: String,
        base: String,
        ecosystem: String,
    },
}

#[derive(PartialEq, Eq)]
struct ApprovedCandidate {
    asset_id: String,
    raw: String,
    approval_event: String,
    patch_sha256: String,
    provenance: Provenance,
    advisories: Vec<String>,
    package: String,
    demo: bool,
}

#[derive(Deserialize)]
pub(crate) struct Image {
    pub(crate) digest: String,
    #[serde(default)]
    pub(crate) repo_digests: Option<Vec<String>>,
    labels: Value,
}

struct AssessedImage {
    image: Image,
    report: scanner::ScanReport,
}

pub fn stage(db: &mut Connection, change_id: &str, reference: &str) -> Result<StageOutcome, Error> {
    if !image_reference(reference) {
        return Ok(StageOutcome::Held {
            reason: "Supply a local Docker image reference.",
        });
    }
    if placed_observation::busy_kind(
        &crate::database::read::Connection::Sqlite(db),
        change_id,
        placed_staging::KIND,
    )? {
        return Ok(StageOutcome::Held {
            reason: placed_staging::BUSY,
        });
    }
    let approved = match approved_candidate(db, change_id)? {
        Ok(candidate) => candidate,
        Err(outcome) => return Ok(outcome),
    };
    let timeout = match scanner::timeout(db) {
        Ok(timeout) => timeout,
        Err(_) => {
            return Ok(StageOutcome::Held {
                reason: "Check the Trivy timeout in Scanning Settings.",
            });
        }
    };
    let assessed = match assess_image(reference, &approved, timeout) {
        Ok(assessed) => assessed,
        Err(reason) => return Ok(StageOutcome::Held { reason }),
    };
    record_stage(db, change_id, reference, approved, assessed)
}

fn approved_candidate(
    db: &Connection,
    id: &str,
) -> Result<Result<ApprovedCandidate, StageOutcome>, Error> {
    let stored = db
        .query_row(
            "SELECT status, strategy, data, asset_id FROM changes WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    candidate_from_records(
        stored,
        |asset_id| {
            let registered: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id = ?1 AND kind = 'repository')",
                [&asset_id],
                |row| row.get(0),
            )?;
            Ok(registered)
        },
        || {
            let approval_event: Option<String> = db
                .query_row(
                    "SELECT id FROM audit WHERE change_id = ?1 AND kind = 'transition'
           AND json_extract(data, '$.to') = 'approved' ORDER BY id DESC LIMIT 1",
                    [id],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(approval_event)
        },
    )
}

type CandidateRecord = (String, String, String, String);

fn candidate_from_records(
    stored: Option<CandidateRecord>,
    registered: impl FnOnce(&str) -> Result<bool, Error>,
    approval: impl FnOnce() -> Result<Option<String>, Error>,
) -> Result<Result<ApprovedCandidate, StageOutcome>, Error> {
    let Some((status, strategy, raw, asset_id)) = stored else {
        return Ok(Err(StageOutcome::Missing));
    };
    if status != "approved" {
        return Ok(Err(StageOutcome::Held {
            reason: "Approve the patch before recording a rebuilt image.",
        }));
    }
    if !registered(&asset_id)? {
        return Ok(Err(StageOutcome::Held {
            reason: "The approved change has no registered source repository.",
        }));
    }
    let data: Value = serde_json::from_str(&raw)?;
    let demo = data["demo"] == true;
    if demo
        && !crate::demo::finding(
            data["source"].as_str().unwrap_or_default(),
            &data["finding"],
        )
    {
        return Ok(Err(StageOutcome::Held {
            reason: "The image requires valid synthetic advisory evidence.",
        }));
    }
    let approval_event = approval()?;
    let Some(approval_event) = approval_event else {
        return Ok(Err(StageOutcome::Held {
            reason: "The rebuilt image requires recorded patch approval.",
        }));
    };
    let Some(patch_sha256) = data["patch_sha256"].as_str().filter(|hash| digest(hash)) else {
        return Ok(Err(StageOutcome::Held {
            reason: "The approved patch is missing its verified fingerprint.",
        }));
    };
    if !data["patch"]
        .as_str()
        .is_some_and(|patch| !patch.is_empty() && sha256(patch.as_bytes()) == patch_sha256)
    {
        return Ok(Err(StageOutcome::Held {
            reason: "The stored patch does not match the approved fingerprint.",
        }));
    }
    let (Some(advisory), Some(package)) = (
        data["finding"]["advisory"].as_str(),
        data["finding"]["package"].as_str(),
    ) else {
        return Ok(Err(StageOutcome::Held {
            reason: "The change has no recorded advisory and package.",
        }));
    };
    if advisory.is_empty() || package.is_empty() {
        return Ok(Err(StageOutcome::Held {
            reason: "The change has no recorded advisory and package.",
        }));
    }
    let mut advisories = vec![advisory.to_owned()];
    let provenance = match strategy.as_str() {
        "composer" | "npm" | "gomod" => {
            if let Some(covered) = data["plan"]["advisories"].as_array() {
                advisories.extend(covered.iter().filter_map(Value::as_str).map(str::to_owned));
                advisories.sort();
                advisories.dedup();
            }
            let Some(lock) = data["lock_sha256"].as_str().filter(|hash| digest(hash)) else {
                return Ok(Err(StageOutcome::Held {
                    reason: "The approved change has no verified dependency lockfile.",
                }));
            };
            Provenance::Lockfile {
                sha256: lock.to_owned(),
                ecosystem: strategy,
            }
        }
        "docker-base" => {
            let verification = &data["image_verification"];
            let Some(image) = verification["digest"].as_str().filter(|id| image_id(id)) else {
                return Ok(Err(StageOutcome::Held {
                    reason: "The base image change has no exactly verified local replacement image.",
                }));
            };
            let base_field =
                if data["native_docker_base"] == true && data["plan"]["nginx_overlay"] == true {
                    "base_image"
                } else {
                    "fixed"
                };
            let Some(base) = data["plan"][base_field]
                .as_str()
                .filter(|base| registry_image(base))
            else {
                return Ok(Err(StageOutcome::Held {
                    reason: "The approved replacement base is missing its pinned registry digest.",
                }));
            };
            let Some(selected) = verification["advisories"]
                .as_array()
                .filter(|items| !items.is_empty())
            else {
                return Ok(Err(StageOutcome::Held {
                    reason: "The verified image has no recorded advisory scope.",
                }));
            };
            for advisory in selected {
                let Some(advisory) = advisory.as_str().filter(|item| !item.is_empty()) else {
                    return Ok(Err(StageOutcome::Held {
                        reason: "The verified image has an invalid advisory scope.",
                    }));
                };
                if !advisories.iter().any(|existing| existing == advisory) {
                    advisories.push(advisory.to_owned());
                }
            }
            Provenance::VerifiedBase {
                image: image.to_owned(),
                base: base.to_owned(),
                ecosystem: verification["ecosystem"]
                    .as_str()
                    .unwrap_or("alpine")
                    .to_owned(),
            }
        }
        _ => {
            return Ok(Err(StageOutcome::Held {
                reason: "Use the deployment verification workflow for this remediation strategy.",
            }));
        }
    };
    Ok(Ok(ApprovedCandidate {
        asset_id,
        raw,
        approval_event,
        patch_sha256: patch_sha256.to_owned(),
        provenance,
        advisories,
        package: package.to_owned(),
        demo,
    }))
}

impl ApprovedCandidate {
    fn verify_image<'a>(
        &'a self,
        image: &'a Image,
    ) -> Result<(&'a str, Option<&'a str>), &'static str> {
        if image.labels["org.patchrocket.patch-sha256"] != self.patch_sha256 {
            return Err("The rebuilt image is missing the approved patch SHA-256 label.");
        }
        match &self.provenance {
            Provenance::VerifiedBase {
                image: expected,
                base,
                ecosystem,
            } => {
                if image.digest != *expected || image.labels["org.patchrocket.base"] != *base {
                    return Err(
                        "The local image does not match the verified replacement digest and base.",
                    );
                }
                Ok((ecosystem, None))
            }
            Provenance::Lockfile { sha256, ecosystem } => {
                if image.labels["org.patchrocket.candidate-sha256"] != *sha256 {
                    return Err(
                        "The rebuilt image is missing the verified lockfile SHA-256 label.",
                    );
                }
                let filename = if ecosystem == "gomod" {
                    "go.sum"
                } else if ecosystem == "npm" {
                    "package-lock.json"
                } else {
                    "composer.lock"
                };
                let Some(path) = image.labels["org.patchrocket.lock-path"]
                    .as_str()
                    .filter(|path| lock_path(path, filename))
                else {
                    return Err(
                        "The image must identify the verified lockfile by a safe absolute path.",
                    );
                };
                Ok((ecosystem, Some(path)))
            }
        }
    }
}

pub(crate) fn inspect_image(reference: &str, host: &str) -> Result<Image, &'static str> {
    if !image_reference(reference) {
        return Err("Supply a valid Docker image reference.");
    }
    const FORMAT: &str = r#"{"digest":{{json .Id}},"repo_digests":{{json .RepoDigests}},"labels":{{json (index .Config "Labels")}}}"#;
    let metadata = docker(
        &[
            "--host", host, "image", "inspect", "--format", FORMAT, "--", reference,
        ],
        131_072,
    )?;
    let image: Image = serde_json::from_slice(&metadata)
        .map_err(|_| "Docker did not report complete image provenance.")?;
    if !image_id(&image.digest) {
        return Err("Docker did not report an immutable image digest.");
    }
    Ok(image)
}

fn assess_image(
    reference: &str,
    candidate: &ApprovedCandidate,
    timeout: Duration,
) -> Result<AssessedImage, &'static str> {
    assess_image_at(reference, candidate, timeout, &docker_host()?)
}

fn assess_image_at(
    reference: &str,
    candidate: &ApprovedCandidate,
    timeout: Duration,
    host: &str,
) -> Result<AssessedImage, &'static str> {
    let image = inspect_image(reference, host)?;
    let (ecosystem, path) = candidate.verify_image(&image)?;
    let mut fixture_report = None;
    if let (
        Provenance::Lockfile {
            sha256: expected, ..
        },
        Some(path),
    ) = (&candidate.provenance, path)
    {
        let archive = image_lock(host, &image.digest, path)?;
        let bytes = lock_archive(&archive, path.rsplit('/').next().unwrap_or_default())?;
        if sha256(bytes) != *expected {
            return Err("The rebuilt image does not contain the verified lockfile.");
        }
        if candidate.demo {
            if image.labels["org.patchrocket.fixture"] != "true" || path != "/fixture/composer.lock"
            {
                return Err("The synthetic assessment requires a fixture image.");
            }
            fixture_report = Some(
                scanner::fixture_report(bytes)
                    .map_err(|_| "Could not read the fixture image assessment.")?,
            );
        }
    }
    let report = if let Some(report) = fixture_report {
        report
    } else {
        scanner::scan_image(
            &image.digest,
            host,
            timeout,
            ecosystem,
            path,
            &candidate.package,
        )
        .map_err(|error| {
            scanner::execution_issue(
                error.as_ref(),
                "Trivy did not complete assessment of the approved dependency in this image.",
            )
        })?
    };
    if candidate
        .advisories
        .iter()
        .any(|advisory| report.contains_advisory(advisory, &candidate.package))
    {
        return Err(
            "The rebuilt image still contains a selected advisory for the affected package.",
        );
    }
    Ok(AssessedImage { image, report })
}

pub(crate) fn image_lock(host: &str, image: &str, path: &str) -> Result<Vec<u8>, &'static str> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| "Could not reserve a temporary lockfile inspection container.")?;
    let suffix: String = bytes.iter().map(|value| format!("{value:02x}")).collect();
    let name = format!("patchrocket-image-inspect-{suffix}");
    let created = docker(
        &[
            "--host",
            host,
            "container",
            "create",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--label=org.patchrocket.temporary=image-lock-inspection",
            "--entrypoint=/bin/false",
            "--name",
            &name,
            "--",
            image,
        ],
        16_384,
    );
    let copied = match created {
        Ok(output) if std::str::from_utf8(&output).is_ok_and(|id| digest(id.trim())) => docker(
            &[
                "--host",
                host,
                "container",
                "cp",
                "--",
                &format!("{name}:{path}"),
                "-",
            ],
            16_004_096,
        ),
        _ => Err("Could not read the lockfile from the local rebuilt image."),
    };
    let removed = docker(
        &["--host", host, "container", "rm", "-v", "--", &name],
        16_384,
    );
    let archive = copied?;
    removed
        .map_err(|_| "Could not remove PatchRocket's temporary lockfile inspection container.")?;
    Ok(archive)
}

pub(crate) fn lock_archive<'a>(
    archive: &'a [u8],
    filename: &str,
) -> Result<&'a [u8], &'static str> {
    const INVALID: &str = "Expected a single regular lockfile in the rebuilt image.";
    let header = archive.get(..512).ok_or(INVALID)?;
    let name = header[..100]
        .split(|byte| *byte == 0)
        .next()
        .ok_or(INVALID)?;
    if name != filename.as_bytes()
        || !matches!(header[156], 0 | b'0')
        || header[345..500].iter().any(|byte| *byte != 0)
    {
        return Err(INVALID);
    }
    let checksum: u32 = header[..148]
        .iter()
        .chain(header[156..].iter())
        .map(|byte| u32::from(*byte))
        .sum::<u32>()
        + 8 * u32::from(b' ');
    if tar_number(&header[148..156]) != Some(checksum as usize) {
        return Err(INVALID);
    }
    let size = tar_number(&header[124..136])
        .filter(|size| (1..=16_000_000).contains(size))
        .ok_or(INVALID)?;
    let end = 512 + size.next_multiple_of(512);
    if archive
        .get(end..)
        .is_none_or(|tail| tail.len() < 1024 || tail.iter().any(|byte| *byte != 0))
    {
        return Err(INVALID);
    }
    Ok(&archive[512..512 + size])
}

fn tar_number(field: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(field).ok()?.trim_matches([' ', '\0']);
    usize::from_str_radix(text, 8).ok()
}

fn lock_path(path: &str, filename: &str) -> bool {
    path.len() <= 512
        && path.rsplit('/').next() == Some(filename)
        && path.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|segment| {
                !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            })
        })
}

fn image_reference(value: &str) -> bool {
    value.len() <= 512
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-/:@".contains(&byte))
}

fn registry_image(value: &str) -> bool {
    image_reference(value) && value.rsplit_once('@').is_some_and(|(_, id)| image_id(id))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn record_stage(
    db: &mut Connection,
    id: &str,
    reference: &str,
    approved: ApprovedCandidate,
    assessed: AssessedImage,
) -> Result<StageOutcome, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if approved_candidate(&tx, id)?.ok().as_ref() != Some(&approved) {
        return Ok(StageOutcome::Held {
            reason: "The approved change advanced while scanning the rebuilt image.",
        });
    }
    if placed_observation::busy_kind(
        &crate::database::read::Connection::Sqlite(&tx),
        id,
        placed_staging::KIND,
    )? {
        return Ok(StageOutcome::Held {
            reason: placed_staging::BUSY,
        });
    }
    let outcome = record_stage_in(&tx, id, reference, &approved, assessed, None)?;
    if matches!(outcome, StageOutcome::Staged { .. }) {
        tx.commit()?;
    }
    Ok(outcome)
}

fn record_stage_in(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    reference: &str,
    approved: &ApprovedCandidate,
    assessed: AssessedImage,
    placement: Option<&placed_observation::Evidence<'_>>,
) -> Result<StageOutcome, Error> {
    let observed_at: String = tx.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')",
        [],
        |row| row.get(0),
    )?;
    let source = assessed.report.source();
    let image = assessed.image;
    let asset_id = sha256(format!("image/{}", image.digest).as_bytes());
    let previous: Value = tx
        .query_row(
            "SELECT data FROM assets WHERE id = ?1 AND kind = 'image'",
            [&asset_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    let Some((mut previous, repo_digests)) = staged_asset(previous, &image, reference, approved)
    else {
        return Ok(StageOutcome::Held {
            reason: "Existing image inventory data is invalid.",
        });
    };
    placed_staging::stage_image_scope(&mut previous, placement);
    tx.execute(
        "INSERT INTO assets (id, kind, name, observed_at, data) VALUES (?1, 'image', ?2, ?3, ?4)
         ON CONFLICT (id) DO UPDATE SET name = excluded.name, observed_at = excluded.observed_at, data = excluded.data",
        params![asset_id, reference, observed_at, previous.to_string()],
    )?;
    scanner::record_image(tx, &asset_id, &assessed.report, &observed_at)?;
    tx.execute(
        "INSERT INTO asset_links (source_id, target_id, kind, observed_at, discovery)
         VALUES (?1, ?2, 'BUILT_FROM', ?3, 'Operator build attestation')
         ON CONFLICT (source_id, target_id, kind) DO UPDATE SET observed_at = excluded.observed_at, discovery = excluded.discovery",
        params![asset_id, approved.asset_id, observed_at],
    )?;
    let mut change: Value = serde_json::from_str(&approved.raw)?;
    change["candidate_image"] = json!(image.digest);
    change["candidate_registry_digests"] = json!(repo_digests);
    placed_staging::stage_change_scope(&mut change, placement);
    let updated = tx.execute(
        "UPDATE changes SET status = 'monitoring', data = ?2 WHERE id = ?1 AND status = 'approved' AND data = ?3",
        params![id, change.to_string(), approved.raw],
    )?;
    if updated != 1 {
        return Err("The approved change advanced before recording the rebuilt image.".into());
    }
    audit(
        tx,
        id,
        "transition",
        &observed_at,
        &json!({
            "to": "monitoring", "note": "Rebuilt image scanned. Waiting to observe the replacement running.",
        }),
    )?;
    let mut evidence = json!({
        "label": "Rebuilt image scan", "passed": true, "round": 0, "source": source,
        "log": format!("{source} · {}", image.digest), "image": image.digest,
        "package": approved.package, "advisories": approved.advisories,
    });
    if let Some(placement) = placement {
        placed_observation::decorate_evidence(&mut evidence, placement);
    }
    audit(tx, id, "check", &observed_at, &evidence)?;
    Ok(StageOutcome::Staged {
        image: image.digest,
    })
}

fn staged_asset(
    mut data: Value,
    image: &Image,
    reference: &str,
    approved: &ApprovedCandidate,
) -> Option<(Value, Vec<String>)> {
    if data.as_array().is_some_and(Vec::is_empty) {
        data = json!({});
    }
    if !data.is_object() {
        return None;
    }
    let repo_digests: Vec<String> = image
        .repo_digests
        .iter()
        .flatten()
        .filter(|reference| registry_image(reference))
        .cloned()
        .collect();
    data["digest"] = json!(image.digest);
    data["reference"] = json!(reference);
    data["repo_digests"] = json!(repo_digests);
    data["patch"] = json!(approved.patch_sha256);
    Some((data, repo_digests))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANDIDATE: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OLD_IMAGE: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn database() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        db.execute(
            "INSERT INTO changes VALUES ('change', 'asset', 'finding', 'monitoring', 'today', 'composer', ?1)",
            [json!({"candidate_image": CANDIDATE, "existing": true}).to_string()],
        ).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('01', 'change', 'today', 'transition', ?1),
             ('02', 'change', 'today', 'check', ?2)",
            params![
                json!({"to": "approved"}).to_string(),
                json!({"label": "Rebuilt image scan", "passed": true, "log": format!("Trivy · {CANDIDATE}")}).to_string(),
            ],
        ).unwrap();
        db
    }

    fn runtime(image: &str) -> Runtime {
        Runtime {
            id: "c".repeat(64),
            name: "target".to_owned(),
            image: image.to_owned(),
            running: true,
            paused: false,
            restarting: false,
            health: json!("healthy"),
            ports: Value::Null,
            health_test: Value::Null,
        }
    }

    #[test]
    fn planned_health_check_requires_same_test_and_expected_state() {
        let expected = json!(["CMD", "test", "-d", "/proc/1"]);
        let mut observed = runtime(CANDIDATE);
        assert!(verify_plan_health(&observed, &expected).is_err());
        observed.health_test = expected.clone();
        assert!(verify_plan_health(&observed, &expected).is_ok());
        observed.health = Value::Null;
        assert!(verify_plan_health(&observed, &expected).is_err());
        observed.health_test = json!(["NONE"]);
        assert!(verify_plan_health(&observed, &json!(["NONE"])).is_ok());
    }

    #[test]
    fn planned_ports_require_distinct_live_bindings_on_the_expected_address() {
        let binding = |external| PlannedDockerPort {
            internal: 8080,
            protocol: "tcp",
            ip: "127.0.0.1".parse().unwrap(),
            external,
        };
        let ports = json!({"8080/tcp":[
            {"HostIp":"127.0.0.1","HostPort":"19000"},
            {"HostIp":"127.0.0.1","HostPort":"19001"}
        ]});
        let observed = observed_plan_ports(&ports, &[binding(None), binding(Some(19000))]).unwrap();
        assert_eq!(observed[0]["external"], 19000);
        assert_eq!(observed[1]["external"], 19001);
        assert!(observed_plan_ports(&ports, &[binding(Some(19002))]).is_err());
        let ports = json!({"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"19000"}]});
        assert!(observed_plan_ports(&ports, &[binding(Some(19000))]).is_err());
    }

    fn deployed(db: &Connection) -> bool {
        db.query_row(
            "SELECT status = 'deployed' AND json_extract(data, '$.deployed_at') IS NOT NULL
                    AND json_extract(data, '$.existing') = 1 FROM changes",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn lock_archive_hash(archive: &[u8], filename: &str) -> Result<String, &'static str> {
        lock_archive(archive, filename).map(sha256)
    }

    #[test]
    fn refuses_inspection_until_approval_and_a_passing_scan_match_the_staged_digest() {
        let mut db = database();
        assert!(matches!(
            observe_with(&mut db, "missing", "target", |_| panic!(
                "unexpected inspection"
            ))
            .unwrap(),
            Outcome::Missing
        ));
        db.execute("UPDATE changes SET status = 'approved'", [])
            .unwrap();
        assert!(matches!(
            observe_with(&mut db, "change", "target", |_| panic!(
                "unexpected inspection"
            ))
            .unwrap(),
            Outcome::Held { .. }
        ));
        db.execute("UPDATE changes SET status = 'monitoring'", [])
            .unwrap();
        db.execute(
            "UPDATE audit SET data = json_set(data, '$.image', ?1) WHERE id = '02'",
            [OLD_IMAGE],
        )
        .unwrap();
        assert!(matches!(
            observe_with(&mut db, "change", "target", |_| panic!(
                "unexpected inspection"
            ))
            .unwrap(),
            Outcome::Held { .. }
        ));
        db.execute("DELETE FROM audit WHERE id = '01'", []).unwrap();
        assert!(matches!(
            observe_with(&mut db, "change", "target", |_| panic!(
                "unexpected inspection"
            ))
            .unwrap(),
            Outcome::Held { .. }
        ));
        assert!(!deployed(&db));
    }

    #[test]
    fn records_mismatches_and_only_verifies_a_running_healthy_candidate() {
        let mut db = database();
        for observation in [
            runtime(OLD_IMAGE),
            Runtime {
                running: false,
                ..runtime(CANDIDATE)
            },
            Runtime {
                paused: true,
                ..runtime(CANDIDATE)
            },
            Runtime {
                restarting: true,
                ..runtime(CANDIDATE)
            },
            Runtime {
                health: json!("starting"),
                ..runtime(CANDIDATE)
            },
            Runtime {
                health: json!("unhealthy"),
                ..runtime(CANDIDATE)
            },
        ] {
            assert_eq!(
                observe_with(&mut db, "change", "target", |_| Ok(observation)).unwrap(),
                Outcome::Unmatched
            );
            assert!(!deployed(&db));
        }
        assert_eq!(
            observe_with(&mut db, "change", "target", |_| Err("Docker unavailable")).unwrap(),
            Outcome::InspectionFailed {
                reason: "Docker unavailable"
            }
        );
        assert!(!deployed(&db));
        assert_eq!(
            observe_with(&mut db, "change", "target", |_| Ok(runtime(CANDIDATE))).unwrap(),
            Outcome::Verified
        );
        assert!(deployed(&db));
        let audit = db
            .query_row(
                "SELECT count(*), coalesce(sum(json_extract(data, '$.passed')), 0) FROM audit
             WHERE kind = 'check' AND json_extract(data, '$.label') = 'Running Docker image'",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(audit, (8, 1));
        assert!(matches!(
            observe_with(&mut db, "change", "target", |_| panic!(
                "unexpected reinspection"
            ))
            .unwrap(),
            Outcome::Held { .. }
        ));
    }

    #[test]
    fn does_not_save_results_for_a_stage_that_changed_during_inspection() {
        let mut db = database();
        let stage = load_stage(&db, "change").unwrap().unwrap();
        db.execute(
            "UPDATE changes SET data = json_set(data, '$.candidate_image', ?1)",
            [OLD_IMAGE],
        )
        .unwrap();
        assert!(matches!(
            record_observation(&mut db, "change", stage, Ok(runtime(CANDIDATE))).unwrap(),
            Outcome::Held { .. }
        ));
        assert!(!deployed(&db));
        let count = db
            .query_row("SELECT count(*) FROM audit", [], |row| row.get::<_, i64>(0))
            .unwrap();
        assert_eq!(count, 2);
    }

    fn regular_tar(filename: &str, content: &[u8], kind: u8) -> Vec<u8> {
        let mut archive = vec![0; 512 + content.len().next_multiple_of(512) + 1024];
        archive[..filename.len()].copy_from_slice(filename.as_bytes());
        archive[156] = kind;
        let size = format!("{:011o}\0", content.len());
        archive[124..136].copy_from_slice(size.as_bytes());
        archive[148..156].fill(b' ');
        let sum: u32 = archive[..512].iter().map(|byte| u32::from(*byte)).sum();
        archive[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        archive[512..512 + content.len()].copy_from_slice(content);
        archive
    }

    #[test]
    fn lockfile_provenance_requires_the_exact_approved_patch_and_regular_lock_bytes() {
        let db = database();
        let patch = "an approved patch";
        let lockfile = b"the independently verified dependency lock";
        let patch_hash = sha256(patch.as_bytes());
        let lock_hash = sha256(lockfile);
        let data = json!({
            "patch": patch, "patch_sha256": patch_hash, "lock_sha256": lock_hash,
            "finding": {"advisory": "CVE-fixture", "package":"test/package"},
        });
        db.execute(
            "INSERT INTO assets (id,kind,name,observed_at,data) VALUES ('asset','repository','Repo','time','{}')",
            [],
        ).unwrap();
        db.execute(
            "UPDATE changes SET status = 'approved', data = ?1",
            [data.to_string()],
        )
        .unwrap();
        let approved = approved_candidate(&db, "change").unwrap().unwrap();
        let mut image = Image {
            digest: CANDIDATE.to_owned(),
            repo_digests: None,
            labels: json!({
                "org.patchrocket.patch-sha256": patch_hash,
                "org.patchrocket.candidate-sha256": lock_hash,
                "org.patchrocket.lock-path": "/app/composer.lock",
            }),
        };
        assert_eq!(
            approved.verify_image(&image).unwrap(),
            ("composer", Some("/app/composer.lock"))
        );
        image.labels["org.patchrocket.lock-path"] = json!("/app/../composer.lock");
        assert!(approved.verify_image(&image).is_err());
        assert_eq!(
            lock_archive_hash(
                &regular_tar("composer.lock", lockfile, b'0'),
                "composer.lock"
            )
            .unwrap(),
            lock_hash
        );
        assert!(
            lock_archive_hash(
                &regular_tar("composer.lock", lockfile, b'2'),
                "composer.lock"
            )
            .is_err()
        );
        assert!(
            lock_archive_hash(
                &regular_tar("package-lock.json", lockfile, b'0'),
                "composer.lock"
            )
            .is_err()
        );
        db.execute(
            "UPDATE changes SET data = json_set(data, '$.patch', 'modified')",
            [],
        )
        .unwrap();
        assert!(matches!(
            approved_candidate(&db, "change").unwrap(),
            Err(StageOutcome::Held { .. })
        ));
    }

    #[test]
    fn verifies_docker_base_against_the_exact_recorded_build_digest() {
        let base = format!("registry.example/base@{OLD_IMAGE}");
        let approved = ApprovedCandidate {
            asset_id: "asset".into(),
            raw: "{}".into(),
            approval_event: "01".into(),
            patch_sha256: sha256(b"patch"),
            advisories: vec!["CVE-fixture".into()],
            package: "nginx".into(),
            provenance: Provenance::VerifiedBase {
                image: CANDIDATE.to_owned(),
                base: base.clone(),
                ecosystem: "alpine".into(),
            },
            demo: false,
        };
        let mut image = Image {
            digest: OLD_IMAGE.to_owned(),
            repo_digests: None,
            labels: json!({"org.patchrocket.patch-sha256": approved.patch_sha256, "org.patchrocket.base": base}),
        };
        assert!(approved.verify_image(&image).is_err());
        image.digest = CANDIDATE.to_owned();
        assert_eq!(approved.verify_image(&image).unwrap(), ("alpine", None));
    }

    #[test]
    fn validates_runtime_selectors_and_local_socket_endpoints() {
        assert!(container_name("target-1.local"));
        assert!(!container_name("--help"));
        assert!(!container_name("target\n"));
        assert!(local_socket("unix:///var/run/docker.sock"));
        assert!(!local_socket("unix://relative/docker.sock"));
        assert!(!local_socket("tcp://127.0.0.1:2376"));
        assert!(!local_socket("ssh://dockerd@host.example"));
        assert!(
            Runtime {
                health: Value::Null,
                ..runtime(CANDIDATE)
            }
            .matches(CANDIDATE)
        );
    }
}
