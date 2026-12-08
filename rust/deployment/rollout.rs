use std::{
    fs::{self, File, OpenOptions},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    Error, Outcome, Stage, audit, container_name, digest, docker, docker_host, image_id,
    load_stage_at,
};

pub(crate) mod postgres;

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ResultState {
    Deployed,
    RolledBack,
    Missing,
    Held { reason: &'static str },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Target {
    pub(crate) context: String,
    pub(crate) host: String,
    pub(crate) service: String,
    pub(crate) previous: String,
    pub(crate) replacement: String,
    pub(crate) rollback_image: String,
    pub(crate) candidate_image: String,
}

#[derive(Deserialize)]
struct Container {
    id: String,
    image: String,
    service: Option<String>,
    healthcheck: Option<Vec<String>>,
    health: Option<String>,
    running: bool,
    paused: bool,
    restarting: bool,
}

impl Container {
    fn healthy(&self) -> bool {
        self.running
            && !self.paused
            && !self.restarting
            && self.health.as_deref() == Some("healthy")
    }

    fn has_healthcheck(&self) -> bool {
        self.healthcheck
            .as_ref()
            .and_then(|values| values.first())
            .is_some_and(|value| matches!(value.as_str(), "CMD" | "CMD-SHELL"))
    }

    fn stopped(&self) -> bool {
        !self.running && !self.paused && !self.restarting
    }
}

pub fn deploy(
    db: &mut Connection,
    id: &str,
    previous: &str,
    replacement: &str,
) -> Result<ResultState, Error> {
    deploy_guarded(db, id, previous, replacement, |_| Ok(true))
}

pub fn deploy_guarded(
    db: &mut Connection,
    id: &str,
    previous: &str,
    replacement: &str,
    guard: impl Fn(&Connection) -> Result<bool, Error>,
) -> Result<ResultState, Error> {
    if !container_name(previous) || !container_name(replacement) {
        return held("Choose the previous and replacement Docker containers.");
    }
    let engine = match Engine::current() {
        Ok(engine) => engine,
        Err(reason) => return held(reason),
    };
    let target = match engine.pair(previous, replacement) {
        Ok(target) => target,
        Err(reason) => return held(reason),
    };
    let Some(_lock) = lock_service(&target)? else {
        return held("A rollout for this service is already running.");
    };
    execute(db, id, &engine, target, false, guard)
}

pub type Preview = (String, String, String, String);

pub fn preview(
    db: &Connection,
    id: &str,
    previous: &str,
    replacement: &str,
) -> Result<Option<Preview>, Error> {
    if !container_name(previous) || !container_name(replacement) {
        return Ok(None);
    }
    let Ok(stage) = load_stage_at(db, id, "monitoring")? else {
        return Ok(None);
    };
    let engine = Engine::current()?;
    let Ok(target) = engine.pair(previous, replacement) else {
        return Ok(None);
    };
    if target.candidate_image != stage.candidate {
        return Ok(None);
    }
    Ok(Some((
        target.previous,
        target.replacement,
        target.context,
        target.service,
    )))
}

pub fn current_context() -> Result<String, &'static str> {
    Ok(Engine::current()?.context)
}

fn recorded_target(data: &Value, host: &str) -> Option<Target> {
    let mut entry = data.get("rollout")?.as_object()?.clone();
    // Existing PHP records pin Docker container IDs, context, service and rollback image.
    entry.entry("host").or_insert_with(|| json!(host));
    entry
        .entry("candidate_image")
        .or_insert_with(|| data["candidate_image"].clone());
    let target: Target = serde_json::from_value(Value::Object(entry)).ok()?;
    (valid_service(&target.service)
        && digest(&target.previous)
        && digest(&target.replacement)
        && target.previous != target.replacement
        && image_id(&target.rollback_image)
        && image_id(&target.candidate_image)
        && target.rollback_image != target.candidate_image)
        .then_some(target)
}

pub(crate) fn rollback_summary(db: &Connection, id: &str) -> Result<Option<Value>, Error> {
    let Some((status, raw)) = load(db, id)? else {
        return Ok(None);
    };
    if !matches!(status.as_str(), "deployed" | "rolling_back" | "rolled_back") {
        return Ok(None);
    }
    let data: Value = serde_json::from_str(&raw)?;
    Ok(recorded_target(&data, "")
        .map(|target| json!({"service":target.service,"image":target.rollback_image})))
}

pub fn rollback(db: &mut Connection, id: &str) -> Result<ResultState, Error> {
    let Some((_, raw)) = load(db, id)? else {
        return Ok(ResultState::Missing);
    };
    let data: Value = serde_json::from_str(&raw)?;
    let engine = match Engine::current() {
        Ok(engine) => engine,
        Err(reason) => return held(reason),
    };
    let Some(target) = recorded_target(&data, &engine.host) else {
        return held("Rollback needs a valid recorded Docker rollout target.");
    };
    if engine.host != target.host || engine.context != target.context {
        return held("Use the original Docker context and socket for rollback.");
    }
    let Some(_lock) = lock_service(&target)? else {
        return held("A rollout for this service is already running.");
    };
    execute(db, id, &engine, target, true, |_| Ok(true))
}

struct Engine {
    context: String,
    host: String,
}

impl Engine {
    fn current() -> Result<Self, &'static str> {
        let context = docker(&["context", "show"], 4096)?;
        let context = std::str::from_utf8(&context)
            .map_err(|_| "Docker did not report its active context.")?
            .trim();
        if context.is_empty() || context.chars().any(char::is_control) {
            return Err("Docker did not report its active context.");
        }
        Ok(Self {
            context: context.into(),
            host: docker_host()?,
        })
    }

    fn pair(&self, previous: &str, replacement: &str) -> Result<Target, &'static str> {
        let old = self.inspect(previous)?;
        let new = self.inspect(replacement)?;
        let service = old
            .service
            .clone()
            .filter(|service| valid_service(service) && new.service.as_ref() == Some(service))
            .ok_or("Choose two containers with the same PatchRocket service label.")?;
        if old.id == new.id || old.image == new.image || !new.has_healthcheck() {
            return Err(
                "Choose distinct containers with different image digests and a replacement healthcheck.",
            );
        }
        Ok(Target {
            context: self.context.clone(),
            host: self.host.clone(),
            service,
            previous: old.id,
            replacement: new.id,
            rollback_image: old.image,
            candidate_image: new.image,
        })
    }

    fn inspect(&self, id: &str) -> Result<Container, &'static str> {
        const FORMAT: &str = concat!(
            r#"{"id":{{json .Id}},"image":{{json .Image}},"service":{{json (index .Config.Labels "org.patchrocket.service")}},"#,
            r#""healthcheck":{{with .Config.Healthcheck}}{{json .Test}}{{else}}null{{end}},"#,
            r#""running":{{json .State.Running}},"paused":{{json .State.Paused}},"restarting":{{json .State.Restarting}},"#,
            r#""health":{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}}"#
        );
        let output = docker(
            &[
                "--host",
                &self.host,
                "container",
                "inspect",
                "--format",
                FORMAT,
                "--",
                id,
            ],
            16_384,
        )?;
        let mut container: Container = serde_json::from_slice(&output)
            .map_err(|_| "Docker did not return valid rollout evidence.")?;
        if !digest(&container.id) || !image_id(&container.image) {
            return Err("Docker did not return immutable rollout identifiers.");
        }
        if container.service.as_deref() == Some("") {
            container.service = None;
        }
        Ok(container)
    }

    fn inspect_target(&self, target: &Target, id: &str) -> Result<Container, &'static str> {
        let container = self.inspect(id)?;
        let expected = if id == target.previous {
            &target.rollback_image
        } else {
            &target.candidate_image
        };
        if container.id != id
            || &container.image != expected
            || container.service.as_deref() != Some(&target.service)
        {
            return Err("A recorded rollout container no longer matches its digest and service.");
        }
        Ok(container)
    }

    fn ready(&self, target: &Target, id: &str) -> Result<Container, &'static str> {
        let first = self.inspect_target(target, id)?;
        if !first.has_healthcheck() || first.paused || first.restarting {
            return Err("The target needs an active Docker healthcheck.");
        }
        if first.stopped() {
            docker(
                &["--host", &self.host, "container", "start", "--", id],
                4096,
            )?;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let actual = self.inspect_target(target, id)?;
            if actual.healthy() {
                return Ok(actual);
            }
            if actual.stopped()
                || actual.health.as_deref() == Some("unhealthy")
                || Instant::now() >= deadline
            {
                return Err("The target container did not become healthy.");
            }
            thread::sleep(Duration::from_secs(1));
        }
    }

    fn stop(&self, target: &Target, id: &str) -> Result<(), &'static str> {
        if self.inspect_target(target, id)?.running {
            docker(
                &[
                    "--host",
                    &self.host,
                    "container",
                    "stop",
                    "--time",
                    "10",
                    "--",
                    id,
                ],
                4096,
            )?;
        }
        Ok(())
    }
}

fn lock_service(target: &Target) -> Result<Option<File>, Error> {
    // Same lock directory and key as the Symfony rollout path.
    fs::create_dir_all("var/rollout-locks")?;
    let key = format!(
        "{:x}",
        Sha256::digest(format!("{}\0{}", target.context, target.service))
    );
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(Path::new("var/rollout-locks").join(key))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

fn execute(
    db: &mut Connection,
    id: &str,
    engine: &Engine,
    target: Target,
    rollback: bool,
    guard: impl Fn(&Connection) -> Result<bool, Error>,
) -> Result<ResultState, Error> {
    let (begin, running, done, ready, stop) = if rollback {
        (
            "deployed",
            "rolling_back",
            "rolled_back",
            &target.previous,
            &target.replacement,
        )
    } else {
        (
            "monitoring",
            "rolling_out",
            "deployed",
            &target.replacement,
            &target.previous,
        )
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !guard(&tx)? {
        return held("The rollout schedule no longer permits execution.");
    }
    let Some((status, raw)) = load(&tx, id)? else {
        return Ok(ResultState::Missing);
    };
    if status != begin && status != running {
        return held("The remediation is outside the required rollout state.");
    }
    let mut change: Value = serde_json::from_str(&raw)?;
    let proof = match load_stage_at(&tx, id, &status)? {
        Ok(proof) if proof.candidate == target.candidate_image => proof,
        Ok(_) => return held("The replacement digest differs from the approved stage."),
        Err(Outcome::Held { reason }) => return held(reason),
        Err(_) => return held("The approved stage is unavailable."),
    };
    if status == running || rollback {
        if recorded_target(&change, &engine.host).as_ref() != Some(&target) {
            return held(
                "Resume using the originally recorded Docker context and immutable container IDs.",
            );
        }
    } else {
        let old = match engine.inspect_target(&target, &target.previous) {
            Ok(container) => container,
            Err(reason) => return held(reason),
        };
        let new = match engine.inspect_target(&target, &target.replacement) {
            Ok(container) => container,
            Err(reason) => return held(reason),
        };
        if !old.healthy() || !new.has_healthcheck() {
            return held(
                "The previous container must be healthy and the replacement must have a healthcheck.",
            );
        }
    }
    let serialized = serde_json::to_value(&target)?;
    if status == begin || change["rollout"] != serialized {
        change["rollout"] = serialized;
        move_change(
            &tx,
            id,
            &status,
            &raw,
            running,
            &change,
            "Recorded the immutable container pair before changing Docker state.",
        )?;
    }
    tx.commit()?;
    let Some((live_status, live_data)) = load(db, id)? else {
        return Ok(ResultState::Missing);
    };
    if live_status != running || !same_stage(db, id, running, &proof)? {
        return held("The staged evidence changed before Docker execution.");
    }
    if !guard(db)? {
        return held("The rollout schedule no longer permits activation.");
    }
    let activation = engine.ready(&target, ready);
    if let Err(reason) = activation {
        let observed_at = time(db)?;
        audit(
            db,
            id,
            "check",
            &observed_at,
            &json!({"label":"Docker target health","passed":false,"log":reason,"round":0}),
        )?;
        return held(reason);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if load(&tx, id)? != Some((live_status.clone(), live_data.clone()))
        || !same_stage(&tx, id, running, &proof)?
    {
        return held("The rollout advanced while waiting for health. Refresh before resuming.");
    }
    if !guard(&tx)? {
        return held("The rollout schedule no longer permits stopping the current container.");
    }
    // Hold the change write lock while swapping and collecting final evidence.
    let active = match swap(engine, &target, ready, stop) {
        Ok(active) => active,
        Err(SwapFailure::Held(reason)) => return held(reason),
        Err(SwapFailure::Recovery(restored)) => {
            audit(&tx, id, "check", &time(&tx)?, &recovery_evidence(restored))?;
            tx.commit()?;
            return held(recovery_reason(restored));
        }
    };
    let observed_at = time(&tx)?;
    audit(
        &tx,
        id,
        "check",
        &observed_at,
        &json!({
            "label":if rollback {"Rollback Docker image"} else {"Running Docker image"},
            "passed":true,"round":0,"container_id":active.id,"observed_image":active.image,"health":active.health,
            "log":format!("{} · healthy",active.image)
        }),
    )?;
    let mut data: Value = serde_json::from_str(&live_data)?;
    data[if rollback {
        "rolled_back_at"
    } else {
        "deployed_at"
    }] = json!(observed_at);
    move_change(
        &tx,
        id,
        running,
        &live_data,
        done,
        &data,
        if rollback {
            "Previous container is running healthy at its recorded digest."
        } else {
            "Replacement is running healthy at the staged digest."
        },
    )?;
    tx.commit()?;
    Ok(if rollback {
        ResultState::RolledBack
    } else {
        ResultState::Deployed
    })
}

enum SwapFailure {
    Held(&'static str),
    Recovery(bool),
}

fn swap(
    engine: &Engine,
    target: &Target,
    ready: &str,
    stop: &str,
) -> Result<Container, SwapFailure> {
    let active = engine
        .inspect_target(target, ready)
        .map_err(SwapFailure::Held)?;
    if !active.healthy() {
        return Err(SwapFailure::Held(
            "The target lost health before the previous container was stopped.",
        ));
    }
    engine.stop(target, stop).map_err(SwapFailure::Held)?;
    let active = match engine.inspect_target(target, &active.id) {
        Ok(active) if active.healthy() => active,
        _ => return Err(SwapFailure::Recovery(engine.ready(target, stop).is_ok())),
    };
    if !engine
        .inspect_target(target, stop)
        .map_err(SwapFailure::Held)?
        .stopped()
    {
        return Err(SwapFailure::Held(
            "Docker did not confirm the other container stopped.",
        ));
    }
    Ok(active)
}

fn recovery_evidence(restored: bool) -> Value {
    json!({"label":"Restore previous Docker state","passed":restored,"round":0,
        "log":"The target lost confirmed health after the other container was stopped."})
}

fn recovery_reason(restored: bool) -> &'static str {
    if restored {
        "The target lost confirmed health. The other container was restored."
    } else {
        "The target lost confirmed health and Docker could not confirm restoration. Inspect both containers before resuming."
    }
}

fn same_stage(db: &Connection, id: &str, status: &str, proof: &Stage) -> Result<bool, Error> {
    Ok(load_stage_at(db, id, status)?.ok().is_some_and(|stage| {
        stage.candidate == proof.candidate
            && stage.approval_event == proof.approval_event
            && stage.scan_event == proof.scan_event
    }))
}

fn load(db: &Connection, id: &str) -> rusqlite::Result<Option<(String, String)>> {
    db.query_row("SELECT status,data FROM changes WHERE id=?1", [id], |row| {
        Ok((row.get(0)?, row.get(1)?))
    })
    .optional()
}

fn move_change(
    db: &Connection,
    id: &str,
    from: &str,
    raw: &str,
    to: &str,
    data: &Value,
    note: &str,
) -> Result<(), Error> {
    let changed = db.execute(
        "UPDATE changes SET status=?2,data=?3 WHERE id=?1 AND status=?4 AND data=?5",
        params![id, to, data.to_string(), from, raw],
    )?;
    if changed != 1 {
        return Err("The rollout state changed.".into());
    }
    audit(
        db,
        id,
        "transition",
        &time(db)?,
        &json!({"to":to,"note":note}),
    )?;
    Ok(())
}

fn time(db: &Connection) -> rusqlite::Result<String> {
    db.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
        [],
        |row| row.get(0),
    )
}

fn valid_service(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && !value.chars().any(char::is_control)
}
fn held(reason: &'static str) -> Result<ResultState, Error> {
    Ok(ResultState::Held { reason })
}
