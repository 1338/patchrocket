use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{database, queue, scanner};

pub(crate) const LEASE_SECONDS: i64 = 3600;
const QUEUE: &str = "jobs";
const IDLE_WAIT: Duration = Duration::from_millis(250);
type WorkerResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Debug, Serialize)]
pub struct Outcome {
    pub id: i64,
    pub status: &'static str,
}

#[derive(Deserialize)]
struct RepositoryJob {
    connection_id: String,
    token: String,
}

pub(crate) struct Discovery {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) data: Value,
}

#[derive(Clone, Copy)]
enum RepositoryAction {
    Discover,
    Cluster,
    ClusterScan,
    Docker,
    Linux,
    LinuxScan,
    SshDocker,
    SshDelivery,
    ClusterDelivery,
    CloudDelivery,
    Scan,
    RegistryScan,
}

impl RepositoryAction {
    fn operation(self) -> &'static str {
        match self {
            Self::Discover | Self::Cluster | Self::Docker | Self::Linux => "discover",
            Self::SshDocker => "docker-inventory",
            Self::SshDelivery | Self::ClusterDelivery | Self::CloudDelivery => "delivery",
            Self::Scan | Self::RegistryScan | Self::ClusterScan | Self::LinuxScan => "scan",
        }
    }
    fn connection_kind(self) -> &'static str {
        match self {
            Self::Cluster | Self::ClusterScan | Self::ClusterDelivery => "cluster",
            Self::RegistryScan => "registry",
            Self::CloudDelivery => "cloud",
            Self::Docker => "docker",
            Self::Linux | Self::LinuxScan | Self::SshDocker | Self::SshDelivery => "vm",
            _ => "repository",
        }
    }
}

enum RepositoryResult {
    Discovery(Discovery),
    ClusterInventory(crate::kubernetes::discovery::Inventory),
    ClusterDiscovery(crate::kubernetes::discovery::Discovery),
    RegistryReport(crate::registry_scan::Report),
    DockerInventory(crate::docker_inventory::Snapshot),
    Delivery(crate::delivery_discovery::Snapshot),
    DeliveryRecorded(String),
    LinuxInventory(Discovery, Option<scanner::ScanReport>),
    LinuxRecorded {
        asset_id: String,
        findings: Option<usize>,
    },
    DockerRecorded {
        asset_id: String,
        containers: usize,
    },
    RegistryRecorded {
        asset_id: String,
        findings: usize,
    },

    Scan(Scan),
}

struct Scan {
    asset_id: String,
    asset_data: String,
    evidence: crate::asset_schedules::Evidence,
}

struct Presence {
    id: String,
    host: String,
    installation_id: Option<String>,
}

impl Presence {
    fn record(&self, db: &Connection, stopped: bool) {
        let _ = queue::record_presence(
            db,
            &self.id,
            &self.host,
            &[
                QUEUE,
                queue::DOCKER_REQUEST_QUEUE,
                crate::release_poll::QUEUE,
                crate::worker_pools::CAPABILITY,
            ],
            (now(), stopped),
            self.installation_id.as_deref(),
        );
    }
}

fn with_presence<T>(
    db: &mut Connection,
    identity_file: Option<&Path>,
    process: impl FnOnce(&mut Connection, &Presence) -> WorkerResult<T>,
) -> WorkerResult<T> {
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_else(|_| "Worker".into());
    let default_identity = db.path().filter(|path| !path.is_empty()).map(|path| {
        let mut path = std::ffi::OsString::from(path);
        path.push(".worker-id");
        std::path::PathBuf::from(path)
    });
    let installation_id = identity_file
        .or(default_identity.as_deref())
        .map(queue::installation_id)
        .transpose()?;
    let presence = Presence {
        id: queue::worker_id().map_err(std::io::Error::other)?,
        host: host.trim().to_owned(),
        installation_id,
    };
    presence.record(db, false);
    let result = process(db, &presence);
    presence.record(db, true);
    result
}

pub(crate) fn scan_schedules(
    db: &mut Connection,
    limit: Option<i64>,
) -> WorkerResult<serde_json::Value> {
    use crate::queue::scheduler;
    scheduler::run_sqlite(db, "scan-scheduler", |db| {
        let at = now();
        if let Some(limit) = limit {
            let assets = crate::asset_schedules::enqueue_due(db, at, limit)?;
            let connections = crate::connections::enqueue_due_scans(db, at, limit - assets as i64)?;
            return Ok(scheduler::scan_counts(assets, connections));
        }
        let connections = crate::connections::enqueue_due_scans(db, at, 20)?;
        let assets = crate::asset_schedules::enqueue_due(db, at, 20)?;
        Ok(scheduler::scan_counts(assets, connections))
    })
}

pub fn run_once(db: &mut Connection) -> WorkerResult<Option<Outcome>> {
    run_once_with_identity(db, None)
}

pub fn run_once_with_identity(
    db: &mut Connection,
    identity_file: Option<&Path>,
) -> WorkerResult<Option<Outcome>> {
    with_presence(db, identity_file, |db, presence| {
        scan_schedules(db, None)?;
        poll_release(db)?;
        poll_rollout(db, presence.installation_id.as_deref());
        process_one(db, presence.installation_id.as_deref())
    })
}

pub fn run_forever(db: &mut Connection, stop: &AtomicBool) -> WorkerResult<()> {
    run_forever_with_identity(db, stop, None)
}

pub fn run_forever_with_identity(
    db: &mut Connection,
    stop: &AtomicBool,
    identity_file: Option<&Path>,
) -> WorkerResult<()> {
    let heartbeat = db
        .path()
        .filter(|path| !path.is_empty())
        .map(Path::new)
        .map(database::open)
        .transpose()?;
    with_presence(db, identity_file, |db, presence| {
        let installation_id = presence.installation_id.as_deref();
        if let Some(heartbeat) = heartbeat {
            queue::while_heartbeating(
                move || presence.record(&heartbeat, false),
                || work_until_stopped(db, stop, None, installation_id),
            )
        } else {
            // An in-memory connection cannot be reopened by the heartbeat thread.
            work_until_stopped(db, stop, Some(presence), installation_id)
        }
    })
}

fn work_until_stopped(
    db: &mut Connection,
    stop: &AtomicBool,
    presence: Option<&Presence>,
    installation_id: Option<&str>,
) -> WorkerResult<()> {
    let mut last_heartbeat = Instant::now();
    let mut next_schedule_poll = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if let Some(presence) = presence
            && last_heartbeat.elapsed() >= queue::HEARTBEAT_INTERVAL
        {
            presence.record(db, false);
            last_heartbeat = Instant::now();
        }
        if Instant::now() >= next_schedule_poll {
            match scan_schedules(db, None).and_then(|_| poll_release(db)) {
                Ok(_) => {
                    poll_rollout(db, installation_id);
                    next_schedule_poll = Instant::now() + queue::HEARTBEAT_INTERVAL;
                }
                Err(error) if database_is_busy(error.as_ref()) => {
                    next_schedule_poll = Instant::now() + IDLE_WAIT
                }
                Err(error) => return Err(error),
            }
        }
        match process_one(db, installation_id) {
            Ok(Some(_)) => {}
            Ok(None) => thread::sleep(IDLE_WAIT),
            Err(error) if database_is_busy(error.as_ref()) => thread::sleep(IDLE_WAIT),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn poll_release(db: &mut Connection) -> WorkerResult<()> {
    if let Some(req) = crate::campaigns::due(&crate::database::read::Connection::Sqlite(db))?
        && let Err(error) = crate::campaigns::sqlite(db, &req, "fleet-scheduler")
    {
        eprintln!("Fleet preparation was held: {error}");
    }
    queue::scheduler::run_sqlite(db, "release-poller", |db| {
        crate::release_poll::enqueue_due(db, now())
    })?;
    crate::release_poll::process_next(db)?;
    Ok(())
}

fn poll_rollout(db: &mut Connection, installation: Option<&str>) {
    if let Err(error) = queue::scheduler::run_sqlite(db, "rollout-scheduler", |db| {
        crate::rollout_schedule::run_worker(db, installation)
    }) && !database_is_busy(error.as_ref())
    {
        eprintln!("Could not process scheduled Docker rollouts: {error}");
    }
}

fn database_is_busy(error: &(dyn Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(code, _))
            if matches!(code.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

fn process_one(
    db: &mut Connection,
    installation_id: Option<&str>,
) -> WorkerResult<Option<Outcome>> {
    let job = match installation_id {
        Some(id) => queue::claim_worker(db, id, now(), LEASE_SECONDS)?,
        None => queue::claim_transports(
            db,
            &[QUEUE, queue::DOCKER_REQUEST_QUEUE],
            now(),
            LEASE_SECONDS,
        )?,
    };
    let Some(job) = job else {
        return Ok(None);
    };
    let action = match job.kind.as_str() {
        "discover-repository" => Some(RepositoryAction::Discover),
        "discover-kubernetes" => Some(RepositoryAction::Cluster),
        crate::cluster_scan::KIND => Some(RepositoryAction::ClusterScan),
        crate::docker_inventory::KIND => Some(RepositoryAction::Docker),
        crate::docker_inventory::SSH_KIND => Some(RepositoryAction::SshDocker),
        crate::delivery_discovery::cloud::KIND => Some(RepositoryAction::CloudDelivery),
        crate::delivery_discovery::KIND => Some(RepositoryAction::SshDelivery),
        crate::delivery_discovery::CLUSTER => Some(RepositoryAction::ClusterDelivery),
        crate::linux_hosts::KIND => Some(RepositoryAction::Linux),
        crate::linux_hosts::SCAN => Some(RepositoryAction::LinuxScan),
        "scan-repository" => Some(RepositoryAction::Scan),
        "scan-registry-image" => Some(RepositoryAction::RegistryScan),
        _ => None,
    };
    if job.kind == crate::ansible_inventory::placed::KIND {
        let status = crate::ansible_inventory::placed::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::release_poll::KIND {
        let status = crate::release_poll::process(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::docker_base::KIND {
        let status = crate::docker_base::sqlite::process(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::registry_cleanup::KIND {
        let status = crate::registry_cleanup::sqlite::process(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if matches!(
        job.kind.as_str(),
        crate::kubernetes::discovery::check::KIND
            | crate::kubernetes::discovery::check::POOL_KIND
            | crate::kubernetes::discovery::check::POOL_CLUSTER_KIND
    ) {
        let status =
            crate::kubernetes::discovery::check::process_sqlite(db, &job, installation_id)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::executables::workflow::KIND {
        let status = crate::executables::workflow::sqlite::process(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::publication::scheduled::KIND {
        let status = crate::publication::scheduled::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::rollout_schedule::placed::KIND {
        let status = crate::rollout_schedule::placed::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::deployment::placed_rollback::KIND {
        let status = crate::deployment::placed_rollback::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::deployment::placed_staging::KIND {
        let status = crate::deployment::placed_staging::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::deployment::placed_observation::KIND {
        let status = crate::deployment::placed_observation::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::console_changes::inventory::archive::staging::KIND {
        let status = crate::console_changes::inventory::archive::staging::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::console_changes::inventory::archive::activate::KIND {
        let status = crate::console_changes::inventory::archive::activate::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::console_changes::inventory::archive::observe::KIND {
        let status = crate::console_changes::inventory::archive::observe::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::console_changes::inventory::dnf::execution::KIND {
        let status = crate::console_changes::inventory::dnf::execution::jobs::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::vm_packages::KIND {
        let status = crate::vm_packages::process_sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::publication::placed::CHECK_KIND {
        let status = crate::publication::placed::check_sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::publication::grouped::KIND {
        let status = crate::publication::grouped::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::publication::placed::KIND {
        let status = crate::publication::placed::sqlite(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == crate::kubernetes::ROLLOUT_JOB {
        let status = crate::kubernetes::process_rollout(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == "scan-asset" {
        let status = crate::asset_schedules::process(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == "prepare-iac-image" {
        let status = crate::iac_preparation::process(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == "prepare-dependency" {
        let status = crate::preparation::process(db, &job)?;
        return Ok(Some(Outcome { id: job.id, status }));
    }
    if job.kind == "verify-dependency" {
        use crate::independent::Outcome::*;
        let audit = crate::independent::VerificationAudit {
            actor: job.payload["actor"].as_str().unwrap_or_default(),
            job: Some(job.id),
        };
        let result = match (
            job.payload["id"].as_str(),
            job.payload["patch_sha256"].as_str(),
        ) {
            (Some(id), Some(digest))
                if crate::independent::verification_matches(
                    &crate::database::read::Connection::Sqlite(db),
                    id,
                    &job.payload,
                    job.transport(),
                )? =>
            {
                crate::independent::verify(db, id, digest, audit)?
            }
            (Some(_), Some(_)) => Unavailable(crate::independent::WORKER_CHANGED),
            _ => Missing,
        };
        let status = match result {
            Passed => {
                if job.complete(db, now())? {
                    "complete"
                } else {
                    "lease_lost"
                }
            }
            Failed => fail_job(db, &job, "Independent verification failed.")?,
            Unavailable(note) | Rejected(note) => {
                crate::independent::finish_without_proof(db, &job, audit, note)?
            }
            Missing | StructuralPassed => crate::independent::finish_without_proof(
                db,
                &job,
                audit,
                "Verification candidate unavailable.",
            )?,
        };
        return Ok(Some(Outcome { id: job.id, status }));
    }
    let status = match (
        action,
        serde_json::from_value::<RepositoryJob>(job.payload.clone()),
    ) {
        (Some(action), Ok(request)) => process_repository(db, &job, request, action)?,
        (Some(_), Err(_)) => fail_job(db, &job, "Invalid inventory job.")?,
        (None, _) => fail_job(db, &job, "This job type has no Rust worker handler.")?,
    };
    Ok(Some(Outcome { id: job.id, status }))
}

pub(crate) fn fail_job(
    db: &Connection,
    job: &queue::ClaimedJob,
    failure: &str,
) -> rusqlite::Result<&'static str> {
    Ok(if job.fail(db, now(), failure)? {
        "failed"
    } else {
        "lease_lost"
    })
}

fn process_repository(
    db: &mut Connection,
    job: &queue::ClaimedJob,
    request: RepositoryJob,
    action: RepositoryAction,
) -> WorkerResult<&'static str> {
    let start = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let raw = start
        .query_row(
            "SELECT data FROM inventory_connections WHERE id = ?1 AND kind = ?2",
            params![request.connection_id, action.connection_kind()],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        let at = now();
        let saved = job.complete(&start, at)?;
        if saved {
            audit_connection_outcome(
                &start,
                action,
                job.id,
                &request.connection_id,
                at,
                "superseded",
                "",
            )?;
        }
        start.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    };
    let mut data: Value = match serde_json::from_str(&raw) {
        Ok(Value::Object(data)) => Value::Object(data),
        _ => {
            let status = fail_job(&start, job, "Invalid inventory connection settings.")?;
            start.commit()?;
            return Ok(status);
        }
    };
    if request.token.is_empty()
        || data["token"] != request.token
        || data["operation"] != action.operation()
        || matches!(action, RepositoryAction::Docker)
            && queue::repository_queue(data["inventory_worker"].as_str()) != job.transport()
        || !matches!(data["status"].as_str(), Some("queued" | "running"))
    {
        let at = now();
        let saved = job.complete(&start, at)?;
        if saved {
            audit_connection_outcome(
                &start,
                action,
                job.id,
                &request.connection_id,
                at,
                "superseded",
                "",
            )?;
        }
        start.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    }
    if !job.renew(&start, now(), LEASE_SECONDS)? {
        return Ok("lease_lost");
    }
    data["status"] = json!("running");
    let followup = matches!(action, RepositoryAction::LinuxScan)
        && data["package_scan"]["token"] == request.token;
    if followup {
        data["package_scan"]["status"] = json!("running");
    }
    let running = data.to_string();
    start.execute(
        "UPDATE inventory_connections SET data = ?2 WHERE id = ?1",
        params![request.connection_id, running],
    )?;
    start.commit()?;

    let evidence_started_at = now_millis();
    let mut outcome = match action {
        RepositoryAction::Discover => {
            if data["target"]
                .as_str()
                .and_then(crate::remote_git::origin)
                .is_some()
            {
                crate::remote_git::checkout(db, &data)
                    .and_then(|checkout| remote_discovery(db, &data, &checkout))
                    .map(RepositoryResult::Discovery)
            } else {
                inspect_checkout(&data).map(RepositoryResult::Discovery)
            }
        }
        RepositoryAction::ClusterScan if crate::cluster_scan::policy(&data).is_err() => {
            Err("Configure registry hosts and a Linux platform before scanning Kubernetes images.")
        }
        RepositoryAction::Cluster | RepositoryAction::ClusterScan => {
            crate::kubernetes::discovery::collect(db, &data).map(RepositoryResult::ClusterInventory)
        }
        RepositoryAction::Linux => crate::linux_hosts::discover_sqlite(db, &data)
            .map(|host| RepositoryResult::LinuxInventory(host, None)),
        RepositoryAction::LinuxScan => crate::linux_hosts::scan_sqlite(db, &data)
            .map(|(host, report)| RepositoryResult::LinuxInventory(host, Some(report))),
        RepositoryAction::SshDocker => crate::docker_inventory::collect_ssh_sqlite(db, &data)
            .map(RepositoryResult::DockerInventory),
        RepositoryAction::CloudDelivery => {
            crate::delivery_discovery::cloud::collect_sqlite(db, &data)
                .map(RepositoryResult::Delivery)
        }
        RepositoryAction::SshDelivery => {
            crate::delivery_discovery::collect_sqlite(db, &data).map(RepositoryResult::Delivery)
        }
        RepositoryAction::ClusterDelivery => {
            crate::kubernetes::discovery::delivery_sqlite(db, &data, &request.connection_id)
                .map(RepositoryResult::Delivery)
        }
        RepositoryAction::Docker => {
            crate::docker_inventory::collect(&data).map(RepositoryResult::DockerInventory)
        }
        RepositoryAction::Scan => scan_checkout(db, &data)?.map(RepositoryResult::Scan),
        RepositoryAction::RegistryScan => {
            crate::registry_scan::scan(db, &data).map(RepositoryResult::RegistryReport)
        }
    };
    let finished = now();
    let write = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Ok(RepositoryResult::Scan(scan)) = &outcome
        && !write.query_row(
            "SELECT EXISTS(SELECT 1 FROM assets WHERE id = ?1 AND kind = 'repository' AND data = ?2)",
            params![scan.asset_id, scan.asset_data],
            |row| row.get::<_, bool>(0),
        )?
    {
        outcome = Err("Repository evidence changed during the scan. Retry the scan.");
    }
    let finished_at: String = write.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00', ?1, 'unixepoch')",
        [finished],
        |row| row.get(0),
    )?;
    if !write.query_row(
        "SELECT EXISTS(SELECT 1 FROM inventory_connections WHERE id=?1 AND kind=?2 AND data=?3)",
        params![request.connection_id, action.connection_kind(), running],
        |row| row.get::<_, bool>(0),
    )? {
        let saved = job.complete(&write, finished)?;
        if saved {
            audit_connection_outcome(
                &write,
                action,
                job.id,
                &request.connection_id,
                finished,
                "superseded",
                "",
            )?;
        }
        write.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    }
    let mut queued_images = None;
    let outcome = match outcome {
        Ok(RepositoryResult::ClusterInventory(inventory)) => {
            write.execute_batch("SAVEPOINT cluster_inventory")?;
            let result = (|| -> WorkerResult<_> {
                let discovery =
                    crate::kubernetes::discovery::record(&write, inventory, &finished_at)?;
                if matches!(action, RepositoryAction::ClusterScan) {
                    queued_images = Some(crate::cluster_scan::queue_sqlite(
                        &write,
                        &discovery.scopes,
                        &data,
                        (&request.connection_id, job.id),
                    )?);
                }
                Ok(discovery)
            })();
            match result {
                Ok(discovery) => {
                    write.execute_batch("RELEASE cluster_inventory")?;
                    Ok(RepositoryResult::ClusterDiscovery(discovery))
                }
                Err(_) => {
                    write.execute_batch(
                        "ROLLBACK TO cluster_inventory; RELEASE cluster_inventory",
                    )?;
                    Err("Kubernetes inventory or image scan jobs could not be saved.")
                }
            }
        }
        Ok(RepositoryResult::LinuxInventory(host, report)) => {
            write.execute_batch("SAVEPOINT linux_inventory")?;
            let result = (|| -> WorkerResult<()> {
                crate::linux_hosts::record_sqlite(&write, &host, &finished_at)?;
                if let Some(report) = &report {
                    scanner::record_asset(&write, &host.id, "linux", None, report, &finished_at)?;
                }
                Ok(())
            })();
            if result.is_ok() {
                write.execute_batch("RELEASE linux_inventory")?;
                if matches!(action, RepositoryAction::Linux) {
                    data["boot_observation"] = crate::linux_hosts::boot_observation(
                        &host,
                        evidence_started_at,
                        &finished_at,
                    );
                    crate::vm_packages::record_reboot_sqlite(
                        &write,
                        &host.id,
                        &data["boot_observation"],
                    )?;
                }
                Ok(RepositoryResult::LinuxRecorded {
                    asset_id: host.id,
                    findings: report.as_ref().map(scanner::ScanReport::finding_count),
                })
            } else {
                write.execute_batch("ROLLBACK TO linux_inventory; RELEASE linux_inventory")?;
                Err("Linux host inventory or scan evidence could not be saved.")
            }
        }
        Ok(RepositoryResult::Delivery(snapshot)) => {
            write.execute_batch("SAVEPOINT delivery_discovery")?;
            match crate::delivery_discovery::record_sqlite(
                &write,
                &request.connection_id,
                snapshot,
                &finished_at,
            ) {
                Ok(summary) => {
                    write.execute_batch("RELEASE delivery_discovery")?;
                    Ok(RepositoryResult::DeliveryRecorded(summary))
                }
                Err(_) => {
                    write.execute_batch(
                        "ROLLBACK TO delivery_discovery; RELEASE delivery_discovery",
                    )?;
                    Err("Delivery candidates could not be saved.")
                }
            }
        }
        Ok(RepositoryResult::DockerInventory(snapshot)) => {
            write.execute_batch("SAVEPOINT docker_inventory")?;
            match crate::docker_inventory::record_sqlite(&write, snapshot, &finished_at) {
                Ok((asset_id, containers)) => {
                    write.execute_batch("RELEASE docker_inventory")?;
                    Ok(RepositoryResult::DockerRecorded {
                        asset_id,
                        containers,
                    })
                }
                Err(_) => {
                    write
                        .execute_batch("ROLLBACK TO docker_inventory; RELEASE docker_inventory")?;
                    Err("Docker inventory could not be saved.")
                }
            }
        }
        Ok(RepositoryResult::RegistryReport(report)) => {
            let findings = report.finding_count();
            let asset_id = crate::registry_scan::record(&write, &report, &finished_at)?;
            Ok(RepositoryResult::RegistryRecorded { asset_id, findings })
        }
        outcome => outcome,
    };
    let (status, result) = match &outcome {
        Ok(RepositoryResult::Discovery(_)) => ("complete", "Repository registered.".to_owned()),
        Ok(RepositoryResult::ClusterDiscovery(discovery)) => (
            "complete",
            if let Some(queued) = queued_images {
                format!(
                    "{} Kubernetes workloads discovered. {queued} image scans queued.",
                    discovery.workloads
                )
            } else if discovery.build_traces > 0 {
                format!(
                    "{} Kubernetes workloads discovered. {} Docker build sources traced.",
                    discovery.workloads, discovery.build_traces
                )
            } else {
                format!("{} Kubernetes workloads discovered.", discovery.workloads)
            },
        ),
        Ok(RepositoryResult::Scan(scan)) => (
            "complete",
            match &scan.evidence {
                crate::asset_schedules::Evidence::Infrastructure(report) => format!(
                    "{} infrastructure declarations.",
                    report.declaration_count()
                ),
                crate::asset_schedules::Evidence::Repository(_, report) => {
                    format!("{} dependency findings.", report.finding_count())
                }
                _ => unreachable!(),
            },
        ),
        Ok(RepositoryResult::RegistryRecorded { findings, .. }) => {
            ("complete", format!("{findings} image findings."))
        }
        Ok(RepositoryResult::DockerRecorded { containers, .. }) => (
            "complete",
            crate::docker_inventory::discovery_summary(*containers),
        ),
        Ok(RepositoryResult::LinuxRecorded { findings, .. }) => (
            "complete",
            match findings {
                Some(count) => format!("{count} findings from the Linux package scan."),
                None => "Linux package inventory collected.".to_owned(),
            },
        ),
        Ok(RepositoryResult::DeliveryRecorded(summary)) => ("complete", summary.clone()),
        Err(failure) => ("failed", (*failure).to_owned()),
        Ok(
            RepositoryResult::ClusterInventory(_)
            | RepositoryResult::RegistryReport(_)
            | RepositoryResult::DockerInventory(_)
            | RepositoryResult::LinuxInventory(_, _)
            | RepositoryResult::Delivery(_),
        ) => {
            unreachable!()
        }
    };
    data["status"] = json!(status);
    data["result"] = json!(result);
    data["finished_at"] = json!(finished_at);
    let mut record = json!({"status": status, "result": result, "finished_at": finished_at});
    match action {
        RepositoryAction::Discover | RepositoryAction::Cluster => {
            if let Ok(RepositoryResult::Discovery(discovery)) = &outcome {
                record["asset_id"] = json!(discovery.id);
            }
            if let Ok(RepositoryResult::ClusterDiscovery(cluster)) = &outcome
                && let Some(id) = &cluster.asset_id
            {
                record["asset_id"] = json!(id);
            }
            data["last_discovery"] = record;
        }
        RepositoryAction::SshDelivery
        | RepositoryAction::ClusterDelivery
        | RepositoryAction::CloudDelivery => {
            data["last_delivery"] = record;
        }
        RepositoryAction::Docker | RepositoryAction::SshDocker | RepositoryAction::Linux => {
            let field = if matches!(action, RepositoryAction::SshDocker) {
                "last_docker_inventory"
            } else {
                "last_discovery"
            };
            record["asset_id"] = match &outcome {
                Ok(
                    RepositoryResult::DockerRecorded { asset_id, .. }
                    | RepositoryResult::LinuxRecorded { asset_id, .. },
                ) => json!(asset_id),
                _ => data[field]["asset_id"].clone(),
            };
            data[field] = record;
        }
        RepositoryAction::Scan
        | RepositoryAction::RegistryScan
        | RepositoryAction::ClusterScan
        | RepositoryAction::LinuxScan => {
            if matches!(action, RepositoryAction::Scan) {
                record["job_id"] = json!(job.id);
            }
            if let Ok(RepositoryResult::Scan(scan)) = &outcome {
                record["asset_id"] = json!(scan.asset_id);
            } else if let Ok(RepositoryResult::ClusterDiscovery(discovery)) = &outcome {
                record["asset_id"] = json!(discovery.asset_id);
                record["queued_images"] = json!(queued_images);
                record["job_id"] = json!(job.id);
            } else if let Ok(RepositoryResult::RegistryRecorded { asset_id, .. }) = &outcome {
                record["asset_id"] = json!(asset_id);
            } else if let Ok(RepositoryResult::LinuxRecorded { asset_id, .. }) = &outcome {
                record["asset_id"] = json!(asset_id);
                data["last_discovery"] =
                    json!({"status":"complete","asset_id":asset_id,"finished_at":finished_at});
            } else if let Some(asset_id) = data["last_scan"]["asset_id"].as_str() {
                record["asset_id"] = json!(asset_id);
            }
            if matches!(action, RepositoryAction::LinuxScan)
                && !followup
                && crate::connections::discovered_asset(&data).is_some()
            {
                record["job_id"] = json!(job.id);
            }
            if outcome.is_err() {
                record["failure_reason"] = json!(result);
                if matches!(action, RepositoryAction::LinuxScan)
                    && let Some(id) = data["last_discovery"]["asset_id"].as_str()
                {
                    write.execute(
                        "UPDATE assets SET data=json_set(data,'$.scan_attempted_at',?2,'$.scan_outcome','failed')
                         WHERE id=?1 AND kind='linux' AND json_extract(data,'$.ssh_alias')=?3
                         AND coalesce(json_extract(data,'$.scan_attempted_at'),'')<=?2",
                        params![id, finished_at, data["target"].as_str()],
                    )?;
                    record["asset_id"] = json!(id);
                }
            }
            if followup {
                for field in ["status", "finished_at", "failure_reason"] {
                    data["package_scan"][field] = record[field].clone();
                }
            }
            if job.payload["worker_pool"].is_string() {
                record["worker_pool"] = job.payload["worker_pool"].clone();
            }
            data["last_scan"] = record;
            let interval = data["interval"]
                .as_i64()
                .or_else(|| data["interval"].as_str()?.parse().ok());
            if let Some(minutes) = interval.filter(|minutes| (1..=43200).contains(minutes)) {
                data["next_at"] = json!(finished + minutes * 60);
            }
        }
    }
    let changed = write.execute(
        "UPDATE inventory_connections SET data = ?3 WHERE id = ?1 AND kind = ?4 AND data = ?2",
        params![
            request.connection_id,
            running,
            data.to_string(),
            action.connection_kind()
        ],
    )?;
    if changed == 0 {
        let saved = job.complete(&write, finished)?;
        if saved {
            audit_connection_outcome(
                &write,
                action,
                job.id,
                &request.connection_id,
                finished,
                "superseded",
                "",
            )?;
        }
        write.commit()?;
        return Ok(if saved { "superseded" } else { "lease_lost" });
    }
    let saved = match outcome {
        Ok(RepositoryResult::Discovery(discovery)) => {
            store_asset(&write, discovery, &finished_at)?;
            job.complete(&write, finished)?
        }
        Ok(
            RepositoryResult::ClusterDiscovery(_)
            | RepositoryResult::RegistryRecorded { .. }
            | RepositoryResult::DockerRecorded { .. }
            | RepositoryResult::LinuxRecorded { .. }
            | RepositoryResult::DeliveryRecorded(_),
        ) => job.complete(&write, finished)?,
        Ok(RepositoryResult::Scan(scan)) => {
            match scan.evidence {
                crate::asset_schedules::Evidence::Infrastructure(report) => {
                    crate::infrastructure_scan::record_sqlite(
                        &write,
                        &scan.asset_id,
                        &scan.asset_data,
                        report,
                        &finished_at,
                    )?;
                }
                crate::asset_schedules::Evidence::Repository(revision, report) => {
                    scanner::record(&write, &scan.asset_id, &revision, &report, &finished_at)?;
                }
                _ => unreachable!(),
            }
            job.complete(&write, finished)?
        }
        Err(failure) => job.fail(&write, finished, failure)?,
        Ok(
            RepositoryResult::ClusterInventory(_)
            | RepositoryResult::RegistryReport(_)
            | RepositoryResult::DockerInventory(_)
            | RepositoryResult::LinuxInventory(_, _)
            | RepositoryResult::Delivery(_),
        ) => {
            unreachable!()
        }
    };
    if !saved {
        return Ok("lease_lost");
    }
    audit_connection_outcome(
        &write,
        action,
        job.id,
        &request.connection_id,
        finished,
        status,
        &result,
    )?;
    write.commit()?;
    Ok(status)
}

fn audit_connection_outcome(
    tx: &rusqlite::Transaction<'_>,
    action: RepositoryAction,
    job: i64,
    connection: &str,
    at: i64,
    status: &str,
    note: &str,
) -> WorkerResult<()> {
    if matches!(action, RepositoryAction::CloudDelivery) {
        return crate::delivery_discovery::cloud::audit_sqlite(
            tx, connection, job, "worker", at, status, note,
        );
    }
    if matches!(action, RepositoryAction::Linux) {
        return crate::linux_hosts::audit_inventory_sqlite(
            tx,
            "worker",
            at,
            &crate::linux_hosts::inventory_audit_data(connection, job, status, note),
        );
    }
    if action.connection_kind() == "cluster" {
        return crate::worker_pools::audit_inventory_sqlite(
            tx,
            crate::cluster_settings::POOL_AUDIT,
            connection,
            job,
            "worker",
            at,
            status,
        );
    }
    if matches!(action, RepositoryAction::RegistryScan) {
        return crate::worker_pools::audit_inventory_sqlite(
            tx,
            crate::registry_settings::POOL_SCAN_AUDIT,
            connection,
            job,
            "worker",
            at,
            status,
        );
    }
    if matches!(action, RepositoryAction::Scan | RepositoryAction::LinuxScan)
        && let Some((asset, kind)) = tx.query_row(
            "SELECT json_extract(data,'$.asset'),kind FROM operational_audit WHERE kind IN ('on_demand_asset_scan','scheduled_asset_scan')
             AND json_extract(data,'$.job')=?1 AND json_extract(data,'$.outcome')='queued'",
            [job], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        ).optional()?
    {
        crate::asset_schedules::audit_scan_sqlite(tx, &asset, job, "worker", at, status, kind == "on_demand_asset_scan")?;
    }
    Ok(())
}

fn scan_checkout(db: &Connection, connection: &Value) -> WorkerResult<Result<Scan, &'static str>> {
    let remote = if connection["target"]
        .as_str()
        .and_then(crate::remote_git::origin)
        .is_some()
    {
        match crate::remote_git::checkout(db, connection) {
            Ok(checkout) => Some(checkout),
            Err(error) => return Ok(Err(error)),
        }
    } else {
        None
    };
    let identity = match &remote {
        Some(checkout) => remote_discovery(db, connection, checkout),
        None => inspect_checkout(connection),
    };
    let discovery = match identity {
        Ok(discovery) => discovery,
        Err(failure) => return Ok(Err(failure)),
    };
    let recorded = &connection["last_discovery"];
    if recorded["status"] != "complete" || recorded["asset_id"] != discovery.id {
        return Ok(Err(
            "Complete discovery for this repository before scanning.",
        ));
    }
    let asset_data = db
        .query_row(
            "SELECT data FROM assets WHERE id = ?1 AND kind = 'repository'",
            [&discovery.id],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let Some(asset_data) = asset_data else {
        return Ok(Err("The discovered repository asset no longer exists."));
    };
    let Ok(asset) = serde_json::from_str::<Value>(&asset_data) else {
        return Ok(Err("The discovered repository evidence is invalid."));
    };
    let same_source = if remote.is_some() {
        asset["source_url"] == discovery.data["source_url"]
    } else {
        asset["path"] == discovery.data["path"]
    };
    if !same_source || asset["subdirectory"] != discovery.data["subdirectory"] {
        return Ok(Err(
            "The repository settings changed. Rediscover before scanning.",
        ));
    }
    if asset["demo"] == true {
        return Ok(Err(
            "This repository requires a scan profile unavailable in the Rust worker.",
        ));
    }
    let path = match &remote {
        Some(checkout) => checkout.path(),
        None => Path::new(
            asset["path"]
                .as_str()
                .expect("local asset path was already validated"),
        ),
    };
    if asset["role"] == "infrastructure" {
        return Ok(
            crate::infrastructure_scan::scan(path, &asset).map(|report| Scan {
                asset_id: discovery.id,
                asset_data,
                evidence: crate::asset_schedules::Evidence::Infrastructure(report),
            }),
        );
    }
    let (revision, files) = match committed_dependencies(path, asset["subdirectory"].as_str()) {
        Ok(files) => files,
        Err(failure) => return Ok(Err(failure)),
    };
    let Ok(timeout) = scanner::timeout(db) else {
        return Ok(Err(
            "The repository scan timeout is invalid. Check Scanning Settings.",
        ));
    };
    let report = match scanner::scan_project(&files, timeout) {
        Ok(report) => report,
        Err(error) => {
            return Ok(Err(scanner::execution_issue(
                error.as_ref(),
                scanner::REPOSITORY_SCAN_FAILURE,
            )));
        }
    };
    Ok(Ok(Scan {
        asset_id: discovery.id,
        asset_data,
        evidence: crate::asset_schedules::Evidence::Repository(revision, report),
    }))
}

pub(crate) fn scan_scheduled_repository(
    db: &Connection,
    id: &str,
    asset: &Value,
    payload: &Value,
    transport: &str,
) -> WorkerResult<Result<crate::asset_schedules::Evidence, &'static str>> {
    if asset["demo"] == true {
        return Ok(Err(
            "This repository requires a scan profile unavailable in the Rust worker.",
        ));
    }
    let connection = match crate::asset_schedules::repository_scan_settings(
        &crate::database::read::Connection::Sqlite(db),
        id,
        asset,
        payload,
        transport,
    )? {
        Ok(settings) => settings,
        Err(reason) => return Ok(Err(reason)),
    };
    Ok(scan_checkout(db, &connection)?.map(|scan| scan.evidence))
}

const DEPENDENCY_FILES: &[&str] = &[
    "composer.json",
    "composer.lock",
    "package.json",
    "package-lock.json",
    "go.mod",
    "go.sum",
];
const MAX_FILE_BYTES: usize = 16_000_000;
const MAX_INPUT_BYTES: usize = 32_000_000;
type DependencyFiles = BTreeMap<&'static str, Vec<u8>>;

pub(crate) fn committed_dependencies(
    path: &Path,
    scope: Option<&str>,
) -> Result<(String, DependencyFiles), &'static str> {
    let revision = git(path, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let revision = revision.trim().to_owned();
    if !git_id(&revision) {
        return Err("The repository requires a committed Git revision before scanning.");
    }
    let tree = match scope {
        Some(scope) => format!("{revision}:{scope}"),
        None => revision.clone(),
    };
    let mut args = vec!["ls-tree", "-z", "-l", &tree, "--"];
    args.extend(DEPENDENCY_FILES);
    let index = git_bytes(path, &args, 4096)?;
    let index = std::str::from_utf8(&index)
        .map_err(|_| "Could not read the committed dependency files.")?;
    let mut files = BTreeMap::new();
    let mut total = 0;
    for entry in index.split_terminator('\0') {
        let (metadata, file) = entry
            .split_once('\t')
            .ok_or("Could not read the committed dependency files.")?;
        let file = DEPENDENCY_FILES
            .iter()
            .copied()
            .find(|&name| name == file)
            .ok_or("Could not read the committed dependency files.")?;
        let fields = metadata.split_ascii_whitespace().collect::<Vec<_>>();
        let [mode, kind, object, size] = fields.as_slice() else {
            return Err("Could not read the committed dependency files.");
        };
        if !matches!(*mode, "100644" | "100755") || *kind != "blob" || !git_id(object) {
            return Err("Dependency inputs must be committed regular files.");
        }
        let size = size
            .parse::<usize>()
            .ok()
            .filter(|size| *size <= MAX_FILE_BYTES)
            .ok_or("A committed dependency file exceeds the scan size limit.")?;
        total += size;
        if total > MAX_INPUT_BYTES {
            return Err("The committed dependency inputs exceed the scan size limit.");
        }
        let bytes = git_bytes(path, &["cat-file", "blob", object], size)?;
        if bytes.len() != size {
            return Err("Could not read the committed dependency files.");
        }
        files.insert(file, bytes);
    }
    Ok((revision, files))
}

fn git_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn inspect_checkout(data: &Value) -> Result<Discovery, &'static str> {
    let target = Path::new(data["target"].as_str().unwrap_or_default());
    if !target.is_absolute() {
        return Err("Supply an absolute path to a local Git checkout.");
    }
    let path = target
        .canonicalize()
        .map_err(|_| "The local repository path does not exist or is inaccessible.")?;
    let top_level = git(&path, &["rev-parse", "--show-toplevel"])?;
    if Path::new(top_level.trim_end_matches('\n')) != path {
        return Err("Register the root of a Git working tree.");
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("The checkout name must be valid UTF-8.")?;
    let key = path
        .to_str()
        .ok_or("The checkout path must be valid UTF-8.")?;
    let mut key = key.to_owned();
    let mut name = name.to_owned();
    let subdirectory = data["subdirectory"]
        .as_str()
        .filter(|value| !value.is_empty());
    if let Some(scope) = subdirectory {
        if !scope.split('/').all(|segment| valid_segment(segment, true)) {
            return Err("Provide a repository-relative directory without traversal segments.");
        }
        if git(&path, &["cat-file", "-t", &format!("HEAD:{scope}")])
            .as_deref()
            .map(str::trim)
            != Ok("tree")
        {
            return Err("The scope must identify a committed directory.");
        }
        key.push('#');
        key.push_str(scope);
        name.push('/');
        name.push_str(scope);
    }
    let mut editable = Vec::new();
    for file in data["editable"]
        .as_str()
        .unwrap_or_default()
        .split_whitespace()
    {
        let valid = file
            .strip_prefix("src/")
            .and_then(|file| file.strip_suffix(".php"))
            .is_some_and(|file| file.split('/').all(|segment| valid_segment(segment, false)));
        if !valid {
            return Err("Editable files must be PHP files below src/.");
        }
        if !editable.contains(&file) {
            editable.push(file);
        }
    }
    let mut asset_data = json!({
        "path": path, "source_url": null, "subdirectory": subdirectory, "editable": editable, "demo": false,
    });
    if let Some(role) = data["role"].as_str().filter(|role| !role.is_empty()) {
        if !matches!(role, "application" | "infrastructure") {
            return Err("Choose an application or GitOps/infrastructure repository role.");
        }
        asset_data["role"] = json!(role);
        asset_data["helm_pin"] = data["helm_pin"].clone();
        asset_data["argo_kustomize_pin"] = data["argo_kustomize_pin"].clone();
        asset_data["argo_helm_pin"] = data["argo_helm_pin"].clone();
        asset_data["infra_context"] = json!(
            data["infra_context"]
                .as_str()
                .filter(|value| !value.is_empty())
        );
    }
    if let Some(canonical) = data["canonical_url"].as_str() {
        let canonical = if canonical.is_empty() {
            None
        } else {
            let safe = crate::queue::dashboard::safe_repository_url(canonical);
            if safe.is_empty() {
                return Err("Enter a Git repository URL for matching Argo CD sources.");
            }
            Some(safe)
        };
        asset_data["canonical_url"] = json!(canonical);
    }
    let id = format!(
        "{:x}",
        Sha256::digest(format!("repository/{key}").as_bytes())
    );
    Ok(Discovery {
        id,
        name,
        data: asset_data,
    })
}

fn remote_discovery(
    db: &Connection,
    connection: &Value,
    checkout: &crate::remote_git::Checkout,
) -> Result<Discovery, &'static str> {
    let scope = checkout.scope();
    let url = checkout.origin();
    let known: Vec<String> = {
        let mut query=db.prepare("SELECT id FROM assets WHERE kind='repository' AND json_extract(data,'$.source_url')=?1
            AND coalesce(json_extract(data,'$.subdirectory'),'')=coalesce(?2,'') AND coalesce(json_extract(data,'$.branch'),'')=coalesce(?3,'') ORDER BY id LIMIT 2")
            .map_err(|_|"Could not read the recorded repository identity.")?;
        query
            .query_map(
                params![url, scope, crate::remote_git::configured_branch(connection)],
                |row| row.get(0),
            )
            .and_then(|rows| rows.collect::<rusqlite::Result<_>>())
            .map_err(|_| "Could not read the recorded repository identity.")?
    };
    remote_identity(connection, checkout, known)
}

pub(crate) fn remote_identity(
    connection: &Value,
    checkout: &crate::remote_git::Checkout,
    known: Vec<String>,
) -> Result<Discovery, &'static str> {
    let url = checkout.origin();
    let scope = checkout.scope();
    let branch = crate::remote_git::configured_branch(connection);
    if known.len() > 1 {
        return Err("Multiple recorded assets match this repository and scope.");
    }
    let id = known
        .into_iter()
        .next()
        .unwrap_or_else(|| remote_repository_id(url, scope, branch));
    let mut data = json!({"source_url":url,"canonical_url":url,"subdirectory":scope,"demo":false,"discovered_revision":checkout.revision()});
    if let Some(branch) = branch {
        data["branch"] = json!(branch);
    }
    if let Some(role) = connection["role"]
        .as_str()
        .filter(|role| matches!(*role, "application" | "infrastructure"))
    {
        data["role"] = json!(role);
    }
    if let Some(context) = connection["infra_context"].as_str() {
        data["infra_context"] = json!(context);
    }
    data["helm_pin"] = connection["helm_pin"].clone();
    data["argo_kustomize_pin"] = connection["argo_kustomize_pin"].clone();
    data["argo_helm_pin"] = connection["argo_helm_pin"].clone();
    Ok(Discovery {
        id,
        name: checkout.name().to_owned(),
        data,
    })
}

fn remote_repository_id(url: &str, scope: Option<&str>, branch: Option<&str>) -> String {
    let mut key = scope.map_or_else(|| url.to_owned(), |scope| format!("{url}#{scope}"));
    if let Some(branch) = branch {
        key.push_str("#branch=");
        key.push_str(branch);
    }
    format!("{:x}", Sha256::digest(format!("repository/{key}")))
}

fn valid_segment(segment: &str, dots: bool) -> bool {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    segment.bytes().next().is_some_and(word)
        && segment
            .bytes()
            .all(|byte| word(byte) || (dots && byte == b'.'))
}

fn store_asset(db: &Connection, discovery: Discovery, observed_at: &str) -> WorkerResult<()> {
    let stored = db
        .query_row(
            "SELECT data FROM assets WHERE id = ?1",
            [&discovery.id],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let mut data = match stored {
        Some(stored) => serde_json::from_str::<Value>(&stored)?,
        None => json!({}),
    };
    if !data.is_object() {
        data = json!({});
    }
    let fields = data.as_object_mut().expect("asset data is an object");
    if let Value::Object(discovered) = discovery.data {
        fields.extend(discovered);
    }
    db.execute(
        "INSERT INTO assets (id, kind, name, observed_at, data)
         VALUES (?1, 'repository', ?2, ?3, ?4)
         ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, name = excluded.name,
            observed_at = excluded.observed_at, data = excluded.data",
        params![discovery.id, discovery.name, observed_at, data.to_string()],
    )?;
    Ok(())
}

fn git(path: &Path, args: &[&str]) -> Result<String, &'static str> {
    let bytes = git_bytes(path, args, 16384)?;
    String::from_utf8(bytes).map_err(|_| "The checkout path must be valid UTF-8.")
}

pub(crate) fn git_bytes(
    path: &Path,
    args: &[&str],
    max_output: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GIT_") {
            command.env_remove(name);
        }
    }
    let mut child = command
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("LC_ALL", "C")
        .args(["--no-pager", "-C"])
        .arg(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| crate::remote_git::git_execution_issue(error.kind()))?;
    let stdout = child.stdout.take().expect("Git stdout is piped");
    let stderr = child.stderr.take().expect("Git stderr is piped");
    thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut output = Vec::new();
            stdout
                .take((max_output + 1) as u64)
                .read_to_end(&mut output)
                .map(|_| output)
        });
        let diagnostic = scope.spawn(|| {
            let mut prefix = Vec::new();
            let _ = stderr.take(4096).read_to_end(&mut prefix);
            prefix
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Git did not respond within the worker time limit.");
                }
            }
        };
        let output = reader
            .join()
            .map_err(|_| "Could not read the Git checkout.")?
            .map_err(|_| "Could not read the Git checkout.")?;
        if output.len() > max_output {
            return Err("Git output exceeded the repository scan size limit.");
        }
        if !status.success() {
            let prefix = diagnostic.join().unwrap_or_default();
            if prefix.starts_with(b"fatal: detected dubious ownership ") {
                return Err(
                    "Git refused this checkout because it is owned by a different user. Check the worker's checkout permissions and Git safe directories.",
                );
            }
            return Err("Git could not read the requested checkout evidence.");
        }
        Ok(output)
    })
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(crate) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_repository_identity_separates_explicit_branches() {
        let url = "https://git.example.test/team/app.git";
        assert_eq!(
            remote_repository_id(url, Some("manifests"), None),
            format!(
                "{:x}",
                Sha256::digest(format!("repository/{url}#manifests"))
            )
        );
        assert_ne!(
            remote_repository_id(url, Some("manifests"), Some("deploy/east")),
            remote_repository_id(url, Some("manifests"), Some("deploy/west"))
        );
        assert_ne!(
            remote_repository_id(url, Some("manifests"), None),
            remote_repository_id(url, Some("manifests"), Some("main"))
        );
    }

    struct Checkout(std::path::PathBuf);

    impl Drop for Checkout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn database() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        db
    }

    fn schedule(db: &Connection, target: &Path) {
        let data = json!({
            "target":target, "operation":"discover", "status":"queued", "token":"actual", "queued_at":now()
        });
        db.execute(
            "INSERT INTO inventory_connections (id, kind, name, data) VALUES ('connection', 'repository', 'Test', ?1)",
            [data.to_string()],
        ).unwrap();
        queue::enqueue(
            db,
            QUEUE,
            "discover-repository",
            &json!({"connection_id":"connection","token":"actual"}),
            now(),
        )
        .unwrap();
    }

    #[test]
    fn continuous_worker_stops_with_one_presence_record() {
        let directory = Checkout(std::env::temp_dir().join(format!(
            "patchrocket-worker-{}",
            queue::worker_id()
                .unwrap()
                .trim_start_matches("worker-presence:"),
        )));
        fs::create_dir(&directory.0).unwrap();
        let db_path = directory.0.join("queue.db");
        let db = Connection::open(&db_path).unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let id = queue::enqueue(&db, QUEUE, "unsupported-job", &Value::Null, now()).unwrap();

        let stop = AtomicBool::new(false);
        thread::scope(|scope| {
            let handler = scope.spawn(|| {
                let mut worker_db = Connection::open(db_path).unwrap();
                run_forever(&mut worker_db, &stop).unwrap();
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            let completed = loop {
                match db.query_row(
                    "SELECT finished_at IS NOT NULL FROM rust_jobs WHERE id = ?1",
                    [id],
                    |row| row.get::<_, bool>(0),
                ) {
                    Ok(false) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(20))
                    }
                    finished => break finished,
                }
            };
            stop.store(true, Ordering::Relaxed);
            handler.join().unwrap();
            assert!(completed.unwrap());
        });

        let presence = db
            .query_row(
                "SELECT count(*), coalesce(sum(json_extract(data, '$.stopped')), 0)
             FROM operator_settings WHERE id LIKE 'worker-presence:%'",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(presence, (1, 1));
    }

    fn checkout() -> Checkout {
        let checkout = Checkout(std::env::temp_dir().join(format!(
            "patchrocket-discovery-{}",
            queue::worker_id().unwrap().trim_start_matches("worker-presence:"),
        )));
        fs::create_dir(&checkout.0).unwrap();
        assert!(
            Command::new("git")
                .arg("init")
                .arg("--quiet")
                .arg(&checkout.0)
                .status()
                .unwrap()
                .success()
        );
        checkout
    }

    #[test]
    fn committed_scan_inputs_exclude_modified_and_untracked_files() {
        let checkout = checkout();
        let committed = vec![b' '; 150_000];
        fs::write(checkout.0.join("package-lock.json"), &committed).unwrap();
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&checkout.0)
                .args(["add", "--", "package-lock.json"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(&checkout.0)
                .args([
                    "-c",
                    "user.name=PatchRocket Test",
                    "-c",
                    "user.email=test@example.test",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "--quiet",
                    "-m",
                    "Record dependency inputs"
                ])
                .status()
                .unwrap()
                .success()
        );
        fs::write(checkout.0.join("package-lock.json"), "modified").unwrap();
        fs::write(checkout.0.join("go.sum"), "untracked").unwrap();

        let (revision, files) = committed_dependencies(&checkout.0, None).unwrap();
        assert!(git_id(&revision));
        assert_eq!(files.len(), 1);
        assert_eq!(files["package-lock.json"], committed);
    }

    #[test]
    fn scan_without_discovery_records_a_failure_without_touching_assets() {
        let checkout = checkout();
        let mut db = database();
        let data =
            json!({"target":checkout.0, "operation":"scan", "status":"queued", "token":"actual"});
        db.execute(
            "INSERT INTO inventory_connections (id, kind, name, data) VALUES ('connection', 'repository', 'Test', ?1)",
            [data.to_string()],
        ).unwrap();
        queue::enqueue(
            &db,
            QUEUE,
            "scan-repository",
            &json!({"connection_id":"connection","token":"actual"}),
            now(),
        )
        .unwrap();

        assert_eq!(run_once(&mut db).unwrap().unwrap().status, "failed");
        let (diagnostic, count) = db.query_row(
            "SELECT json_extract(data, '$.last_scan.failure_reason'), (SELECT count(*) FROM assets)
             FROM inventory_connections WHERE id = 'connection'",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        ).unwrap();
        assert!(diagnostic.contains("Complete discovery"));
        assert_eq!(count, 0);
    }

    #[test]
    fn discovers_a_local_checkout_and_preserves_existing_asset_evidence() {
        let checkout = checkout();
        let target = checkout.0.canonicalize().unwrap();
        let asset_id = format!(
            "{:x}",
            Sha256::digest(format!("repository/{}", target.display()).as_bytes())
        );
        let mut db = database();
        db.execute(
            "INSERT INTO assets (id, kind, name, observed_at, data) VALUES (?1, 'repository', 'Example', 'earlier', '{\"scan_source\":\"previous\"}')",
            [&asset_id],
        ).unwrap();
        schedule(&db, &target);

        assert_eq!(run_once(&mut db).unwrap().unwrap().status, "complete");
        let raw: String = db
            .query_row(
                "SELECT data FROM assets WHERE id = ?1",
                [&asset_id],
                |row| row.get(0),
            )
            .unwrap();
        let asset: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(asset["path"], json!(target));
        assert_eq!(asset["scan_source"], "previous");
        let data: String = db
            .query_row("SELECT data FROM inventory_connections", [], |row| {
                row.get(0)
            })
            .unwrap();
        let connection: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(connection["last_discovery"]["asset_id"], asset_id);
        assert!(run_once(&mut db).unwrap().is_none());
    }

    #[test]
    fn rejects_nonlocal_targets_without_an_asset_or_success_evidence() {
        let mut db = database();
        schedule(&db, Path::new("https://example.org/repository"));
        assert_eq!(run_once(&mut db).unwrap().unwrap().status, "failed");
        let counts = db.query_row(
            "SELECT (SELECT count(*) FROM assets), (SELECT count(*) FROM rust_jobs WHERE failure IS NOT NULL)",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        ).unwrap();
        assert_eq!(counts, (0, 1));
    }

    #[test]
    fn superseded_discovery_does_not_change_connection_state() {
        let mut db = database();
        schedule(&db, Path::new("/changed"));
        db.execute(
            "UPDATE inventory_connections SET data = json_set(data, '$.token', 'replacement')",
            [],
        )
        .unwrap();
        assert_eq!(run_once(&mut db).unwrap().unwrap().status, "superseded");
        let raw: String = db
            .query_row("SELECT data FROM inventory_connections", [], |row| {
                row.get(0)
            })
            .unwrap();
        let data: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(data["token"], "replacement");
        assert_eq!(data["status"], "queued");
        assert!(data["last_discovery"].is_null());
    }
}
