use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) mod postgres;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

const MAX_PATCH: usize = 300_000;
const MAX_TREE: usize = 16 * 1024 * 1024;
const MAX_LOCKFILE: usize = 32 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);
const BUILD_PROFILE_REQUIRED: &str = "The independent build, test and scan checks could not run. Review the worker profile and retry.";

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Missing,
    Rejected(&'static str),
    Unavailable(&'static str),
    StructuralPassed,
    Passed,
    Failed,
}

#[derive(Clone, Copy)]
pub(crate) struct VerificationAudit<'a> {
    pub actor: &'a str,
    pub job: Option<i64>,
}

impl VerificationAudit<'_> {
    pub(crate) fn annotate(self, mut proof: Value) -> Value {
        proof["actor"] = json!(self.actor);
        if let Some(job) = self.job {
            proof["job"] = json!(job);
        }
        proof
    }
}

pub(crate) fn verify(
    db: &mut Connection,
    id: &str,
    digest: &str,
    audit: VerificationAudit<'_>,
) -> Result<Outcome, Error> {
    verify_with(
        db,
        id,
        Some(digest),
        audit,
        crate::preparation::verify_candidate,
    )
}

fn verify_with(
    db: &mut Connection,
    id: &str,
    expected_digest: Option<&str>,
    audit: VerificationAudit<'_>,
    run_candidate: impl FnOnce(&Connection, &str, &Value) -> Result<bool, Error>,
) -> Result<Outcome, Error> {
    let candidate = db
        .query_row(
            "SELECT strategy, status, data, finding_id, asset_id FROM changes WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((strategy, status, raw, finding, asset)) = candidate else {
        return Ok(Outcome::Missing);
    };
    if status != "awaiting_approval" {
        return Ok(Outcome::Rejected(
            "Independent verification requires a candidate awaiting approval.",
        ));
    }
    let data: Value = serde_json::from_str(&raw)?;
    if expected_digest.is_some_and(|digest| data["patch_sha256"] != digest) {
        return Ok(Outcome::Rejected(
            "The queued verification belongs to an earlier patch.",
        ));
    }
    if strategy == "standalone-binary" && data["native_executable"] == true {
        return crate::executables::workflow::sqlite::verify_independent(
            db, id, &asset, &raw, &data, audit,
        );
    }
    if strategy == "docker-base" && data["native_docker_base"] == true {
        return crate::docker_base::sqlite::verify_independent(
            db, id, &asset, &finding, &raw, &data, audit,
        );
    }
    let iac = strategy == "iac-image" && data["native_iac_preparation"] == true;
    let target = if iac {
        crate::iac_preparation::independent_target(db, &finding, &asset, &data)?
    } else {
        None
    };
    let reconstruction = if iac {
        match &target {
            Some(target) => {
                match crate::iac_preparation::reconstruct_candidate(db, target, &data) {
                    Ok(()) => Outcome::StructuralPassed,
                    Err(note) => Outcome::Rejected(note),
                }
            }
            None => Outcome::Rejected(
                "The Deployment trace changed. Refresh inventory and prepare again.",
            ),
        }
    } else {
        inspect(&strategy, &data)
    };
    let (passed, note) = match reconstruction {
        Outcome::StructuralPassed => (
            true,
            if iac {
                "The reconstructed manifest matches the recorded patch."
            } else {
                "The patch and lockfile matched the recorded candidate."
            },
        ),
        Outcome::Rejected(note) | Outcome::Unavailable(note) => (false, note),
        outcome => return Ok(outcome),
    };
    let scan = target
        .as_ref()
        .filter(|_| passed)
        .map(|target| crate::iac_preparation::independent_scan(db, target, &data));
    let execution = match &scan {
        Some(result) => Some(result.is_ok()),
        None if passed => run_candidate(db, &strategy, &data).ok(),
        None => None,
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unchanged: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes WHERE id = ?1 AND strategy = ?2 AND status = 'awaiting_approval' AND data = ?3)",
        params![id,strategy,raw],
        |row| row.get(0),
    )?;
    if !unchanged
        || (iac
            && target.is_some()
            && crate::iac_preparation::independent_target(&tx, &finding, &asset, &data)?.is_none())
    {
        return Ok(Outcome::Rejected(
            "The candidate changed while verifying. Refresh and retry.",
        ));
    }
    append_audit(
        &tx,
        id,
        "check",
        json!({
            "label": "Independent · Candidate reconstruction",
            "round": 0,
            "passed": passed,
            "log": note,
            "patch_sha256": data["patch_sha256"].as_str(),
        }),
    )?;
    if iac {
        append_audit(
            &tx,
            id,
            "independent",
            audit.annotate(iac_proof(&data, execution == Some(true))),
        )?;
    }
    let outcome = match execution {
        Some(passed) => {
            append_audit(
                &tx,
                id,
                "check",
                json!({
                    "label": if iac { "Independent · Upstream image rescan" } else { "Independent · Candidate build, tests and scan" },
                    "log": scan.and_then(Result::err),
                    "round": 0,
                    "passed": passed,
                }),
            )?;
            if !iac {
                append_audit(
                    &tx,
                    id,
                    "independent",
                    audit.annotate(json!({"passed":passed,"patch_sha256":data["patch_sha256"]})),
                )?;
            }
            if passed {
                Outcome::Passed
            } else {
                Outcome::Failed
            }
        }
        None if passed => Outcome::Unavailable(BUILD_PROFILE_REQUIRED),
        None => reconstruction,
    };
    tx.commit()?;
    Ok(outcome)
}

pub(crate) fn finish_without_proof(
    db: &mut Connection,
    job: &crate::queue::ClaimedJob,
    audit: VerificationAudit<'_>,
    reason: &str,
) -> Result<&'static str, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !job.fail(&tx, crate::worker::now(), reason)? {
        return Ok("lease_lost");
    }
    if let Some(id) = job.payload["id"]
        .as_str()
        .filter(|id| crate::server::change_id(id))
    {
        let has_proof = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM audit WHERE change_id=?1 AND kind='independent'
             AND json_extract(data, '$.job')=?2)",
            params![id, job.id],
            |row| row.get::<_, bool>(0),
        )?;
        if !has_proof {
            append_audit(
                &tx,
                id,
                "independent_unavailable",
                audit.annotate(json!({})),
            )?;
        }
    }
    tx.commit()?;
    Ok("failed")
}

fn iac_proof(data: &Value, passed: bool) -> Value {
    json!({"passed":passed,"patch_sha256":data["patch_sha256"],"image_verification":data["image_verification"]})
}

pub(crate) fn audit_job_url(job: i64) -> String {
    format!("/settings/audit?kind=independent_verification&target={job}")
}

pub(crate) fn enqueue_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    digest: &str,
    actor: &str,
) -> Result<(), Error> {
    let active: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM rust_jobs WHERE kind='verify-dependency'
         AND finished_at IS NULL AND json_extract(payload,'$.id')=?1
         AND json_extract(payload,'$.patch_sha256')=?2)",
        params![id, digest],
        |row| row.get(0),
    )?;
    if !active {
        let mut payload = json!({"id":id,"patch_sha256":digest,"actor":actor});
        let transport = verification_placement(
            &crate::database::read::Connection::Sqlite(tx),
            id,
            &mut payload,
            false,
        )?;
        let job = crate::queue::enqueue(
            tx,
            &transport,
            "verify-dependency",
            &payload,
            crate::worker::now(),
        )?;
        let audit = VerificationAudit {
            actor,
            job: Some(job),
        };
        append_audit(tx, id, "independent_queued", audit.annotate(json!({})))?;
    }
    Ok(())
}

fn placed_repository_asset(
    db: &crate::database::read::Connection<'_>,
    id: &str,
) -> Result<Option<String>, Error> {
    db.one(
        "SELECT asset_id FROM changes WHERE id=?1 AND (strategy IN ('composer','npm','gomod')
          OR (strategy='docker-base' AND CAST(json_extract(data, '$.native_docker_base') AS TEXT) IN ('1','true'))
          OR (strategy='standalone-binary' AND CAST(json_extract(data, '$.native_executable') AS TEXT) IN ('1','true')))",
        &[&id],
        |row| row.get(0),
    )
}

pub(crate) fn verification_placement(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    payload: &mut Value,
    lock: bool,
) -> Result<String, Error> {
    if let Some((repository, data)) = iac_placement_candidate(db, id)? {
        return crate::iac_preparation::place_job(db, &repository, &data, payload, lock);
    }
    match placed_repository_asset(db, id)? {
        Some(asset) => crate::asset_schedules::place_repository_job(db, &asset, payload, lock),
        None => Ok("jobs".to_owned()),
    }
}

pub(crate) fn verification_matches(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    payload: &Value,
    transport: &str,
) -> Result<bool, Error> {
    if let Some((repository, data)) = iac_placement_candidate(db, id)? {
        return crate::iac_preparation::job_placement_matches(
            db,
            &repository,
            &data,
            payload,
            transport,
        );
    }
    match placed_repository_asset(db, id)? {
        Some(asset) => {
            crate::asset_schedules::repository_job_matches(db, &asset, payload, transport)
        }
        None => Ok(transport == "jobs"),
    }
}

fn iac_placement_candidate(
    db: &crate::database::read::Connection<'_>,
    id: &str,
) -> Result<Option<(String, Value)>, Error> {
    db.one(
        "SELECT asset_id,data FROM changes WHERE id=?1 AND strategy='iac-image'
            AND CAST(json_extract(data, '$.native_iac_preparation') AS TEXT) IN ('1','true')",
        &[&id],
        |row| {
            let raw: String = row.get(1)?;
            Ok((row.get(0)?, serde_json::from_str(&raw)?))
        },
    )
}
pub(crate) const WORKER_CHANGED: &str = "The repository inputs have no matching worker placement for this verification. Review repository Settings and queue a new check.";

fn append_audit(db: &Connection, id: &str, kind: &str, audit: Value) -> Result<(), Error> {
    let mut random = [0; 6];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let suffix: String = random.iter().map(|value| format!("{value:02x}")).collect();
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let audit_id = format!("{:020}-{suffix}", elapsed.as_micros());
    db.execute(
        "INSERT INTO audit (id, change_id, kind, created_at, data)
         VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), ?4)",
        params![audit_id, id, kind, audit.to_string()],
    )?;
    Ok(())
}

pub fn inspect(strategy: &str, data: &Value) -> Outcome {
    let lock = match strategy {
        "composer" => "composer.lock",
        "npm" => "package-lock.json",
        "gomod" => "go.sum",
        _ => {
            return Outcome::Unavailable(
                "Independent verification for this remediation strategy is unavailable in the Rust worker.",
            );
        }
    };
    let Some(patch) = data["patch"]
        .as_str()
        .filter(|patch| !patch.is_empty() && patch.len() <= MAX_PATCH)
    else {
        return Outcome::Rejected(
            "Expected a non-empty candidate text patch no larger than 300 KB.",
        );
    };
    if data["patch_sha256"].as_str() != Some(&digest(patch.as_bytes())) {
        return Outcome::Rejected("Candidate patch integrity check failed.");
    }
    if !patch.contains("\n@@") || patch.lines().any(|line| line == "GIT binary patch") {
        return Outcome::Rejected("Independent reconstruction requires a text diff.");
    }
    let Some(revision) = data["revision"]
        .as_str()
        .filter(|id| (id.len() == 40 || id.len() == 64) && lower_hex(id))
    else {
        return Outcome::Rejected("The candidate has no full recorded Git commit ID.");
    };
    let Some(lock_digest) = data["lock_sha256"]
        .as_str()
        .filter(|digest| digest.len() == 64 && lower_hex(digest))
    else {
        return Outcome::Rejected("The candidate has no recorded lockfile digest.");
    };
    let Some(repository) = data["repository"]
        .as_str()
        .map(Path::new)
        .filter(|path| path.is_absolute())
    else {
        return Outcome::Unavailable(
            "Independent reconstruction requires the recorded local repository.",
        );
    };
    let Some(files) = data["plan"]["files"].as_array() else {
        return Outcome::Rejected("The candidate has no recorded patch file scope.");
    };
    if strategy == "gomod" && files != &[json!("go.mod"), json!("go.sum")] {
        return Outcome::Rejected("Unexpected Go module patch scope.");
    }
    let scoped_lock;
    let lock = match crate::preparation::dependency_scope(strategy, data) {
        Ok(Some(scope)) => {
            scoped_lock = format!("{scope}/{lock}");
            if files != &[json!(format!("{scope}/package.json")), json!(scoped_lock)] {
                return Outcome::Rejected(
                    "The dependency files do not match the recorded project scope.",
                );
            }
            scoped_lock.as_str()
        }
        Ok(None) => lock,
        Err(reason) => return Outcome::Rejected(reason),
    };
    let allowed: HashSet<_> = files
        .iter()
        .chain(
            data["editable"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|_| strategy == "composer"),
        )
        .filter_map(Value::as_str)
        .collect();
    let Some(objects) = object_directory(repository) else {
        return Outcome::Unavailable("The recorded local Git object database could not be opened.");
    };
    match reconstruct(&objects, revision, patch, &allowed, lock, lock_digest) {
        Ok(()) => Outcome::StructuralPassed,
        Err(outcome) => outcome,
    }
}

fn object_directory(repository: &Path) -> Option<PathBuf> {
    let marker = repository.join(".git");
    let gitdir = if marker.is_dir() {
        marker
    } else if marker.is_file() {
        let marker = fs::read_to_string(marker).ok()?;
        let path = marker.trim_end().strip_prefix("gitdir: ")?;
        if path.is_empty() {
            return None;
        }
        repository.join(path)
    } else {
        repository.to_path_buf()
    };
    let common = gitdir.join("commondir");
    let gitdir = if common.is_file() {
        let common = fs::read_to_string(common).ok()?;
        gitdir.join(common.trim_end())
    } else {
        gitdir
    };
    let objects = gitdir.join("objects").canonicalize().ok()?;
    (objects.is_dir() && !objects.as_os_str().as_bytes().contains(&b'\n')).then_some(objects)
}

fn reconstruct(
    objects: &Path,
    revision: &str,
    patch: &str,
    allowed: &HashSet<&str>,
    lock: &str,
    lock_digest: &str,
) -> Result<(), Outcome> {
    let scratch = tempfile::Builder::new()
        .prefix("patchrocket-independent-")
        .tempdir()
        .map_err(|_| Outcome::Unavailable("An isolated Git directory could not be created."))?;
    let git = Git {
        root: scratch.path(),
    };
    let format = if revision.len() == 64 {
        "--object-format=sha256"
    } else {
        "--object-format=sha1"
    };
    git.run(&["init", "--bare", "--template=", format], 1024, None)
        .map_err(|_| {
            Outcome::Unavailable(
                "The installed Git cannot create the required isolated object format.",
            )
        })?;
    let mut reference = objects.as_os_str().as_bytes().to_vec();
    reference.push(b'\n');
    fs::write(scratch.path().join("objects/info/alternates"), reference).map_err(|_| {
        Outcome::Unavailable("The isolated Git directory could not load the recorded objects.")
    })?;
    let read = |command: &[&str], size| {
        git.run(command, size, None).map_err(|_| {
            Outcome::Rejected(
                "The candidate could not be reconstructed from its recorded Git revision.",
            )
        })
    };
    if read(&["cat-file", "-t", revision], 64)? != b"commit\n" {
        return Err(Outcome::Rejected(
            "The recorded revision is not a Git commit.",
        ));
    }
    let base = read(&["ls-tree", "-r", "-z", revision], MAX_TREE)?;
    if nul_fields(&base).any(|entry| {
        let header = entry
            .split(|byte| *byte == b'\t')
            .next()
            .unwrap_or_default();
        let start = header.starts_with(b"100644 blob ") || header.starts_with(b"100755 blob ");
        let path = entry.get(header.len() + 1..).unwrap_or_default();
        !start
            || path.is_empty()
            || path == b"vendor"
            || path.starts_with(b"vendor/")
            || path == b"node_modules"
            || path.starts_with(b"node_modules/")
    }) {
        return Err(Outcome::Rejected(
            "The base contains unsupported tracked files.",
        ));
    }
    read(&["read-tree", revision], 1024)?;
    let patch_file = scratch.path().join("candidate.patch");
    fs::write(&patch_file, patch.as_bytes())
        .map_err(|_| Outcome::Unavailable("The isolated patch file could not be created."))?;
    git.run(
        &["apply", "--cached", "--whitespace=nowarn", "-"],
        1024,
        Some(&patch_file),
    )
    .map_err(|_| Outcome::Rejected("The recorded patch does not apply to the base revision."))?;
    let changed = read(
        &[
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            revision,
            "--",
        ],
        MAX_TREE,
    )?;
    let mut entries = nul_fields(&changed);
    let mut changed_files = 0;
    while let Some(header) = entries.next() {
        let Some(path) = entries
            .next()
            .and_then(|path| std::str::from_utf8(path).ok())
        else {
            return Err(Outcome::Rejected(
                "The candidate contains an unsupported file path.",
            ));
        };
        let fields = header.split(|byte| *byte == b' ').collect::<Vec<_>>();
        let edited = fields.len() == 5
            && fields[4] == b"M"
            && matches!(fields[0], b":100644" | b":100755")
            && fields[0].get(1..) == Some(fields[1]);
        if !edited || !allowed.contains(path) {
            return Err(Outcome::Rejected(
                "The candidate changed a file or mode outside the recorded patch scope.",
            ));
        }
        changed_files += 1;
    }
    if changed_files == 0 {
        return Err(Outcome::Rejected(
            "The reconstructed patch changes no tracked files.",
        ));
    }
    let lock = format!(":{lock}");
    let lockfile = read(&["cat-file", "blob", &lock], MAX_LOCKFILE)?;
    if digest(&lockfile) != lock_digest {
        return Err(Outcome::Rejected(
            "The reconstructed lockfile does not match the recorded candidate.",
        ));
    }
    Ok(())
}

fn nul_fields(output: &[u8]) -> impl Iterator<Item = &[u8]> {
    output
        .strip_suffix(b"\0")
        .unwrap_or(output)
        .split(|byte| *byte == 0)
        .filter(|item| !item.is_empty())
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn digest(value: &[u8]) -> String {
    format!("{:x}", Sha256::digest(value))
}

struct Git<'a> {
    root: &'a Path,
}

impl Git<'_> {
    fn run(&self, arguments: &[&str], limit: usize, input: Option<&Path>) -> io::Result<Vec<u8>> {
        let input = input
            .map(File::open)
            .transpose()?
            .map_or(Stdio::null(), Stdio::from);
        let mut child = Command::new("git")
            .current_dir(self.root)
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            )
            .env("HOME", self.root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(arguments)
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child.stdout.take().expect("Git stdout is piped");
        thread::scope(|scope| {
            let read = scope.spawn(move || {
                let mut output = Vec::new();
                stdout.take(limit as u64 + 1).read_to_end(&mut output)?;
                if output.len() > limit {
                    return Err(io::Error::other("Git output exceeded the limit."));
                }
                Ok(output)
            });
            let deadline = Instant::now() + TIMEOUT;
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    result => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(result.err().unwrap_or_else(|| {
                            io::Error::new(io::ErrorKind::TimedOut, "Git timed out.")
                        }));
                    }
                }
            };
            let output = read
                .join()
                .map_err(|_| io::Error::other("Git output reader stopped."))??;
            if !status?.success() {
                return Err(io::Error::other("Git failed."));
            }
            Ok(output)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE_AUDIT: VerificationAudit<'_> = VerificationAudit {
        actor: "fixture-verifier",
        job: Some(42),
    };
    use crate::policy::{ApprovalPolicy, IndependentProof};

    fn fixture() -> (tempfile::TempDir, Value) {
        fixture_at("package-lock.json")
    }

    fn fixture_at(lock: &str) -> (tempfile::TempDir, Value) {
        let scratch = tempfile::Builder::new()
            .prefix("patchrocket-independent-")
            .tempdir()
            .unwrap();
        let git = Git {
            root: scratch.path(),
        };
        git.run(&["init", "--template="], 1024, None).unwrap();
        let baseline = b"{\"lockfileVersion\":3,\"version\":\"1.0.0\"}\n";
        let candidate = b"{\"lockfileVersion\":3,\"version\":\"1.0.1\"}\n";
        fs::create_dir_all(scratch.path().join(lock).parent().unwrap()).unwrap();
        fs::write(scratch.path().join(lock), baseline).unwrap();
        git.run(&["add", "--", lock], 1024, None).unwrap();
        git.run(
            &[
                "-c",
                "user.name=PatchRocket Tests",
                "-c",
                "user.email=tests@example.test",
                "commit",
                "-m",
                "Record baseline",
            ],
            1024,
            None,
        )
        .unwrap();
        let revision =
            String::from_utf8(git.run(&["rev-parse", "HEAD"], 128, None).unwrap()).unwrap();
        fs::write(scratch.path().join(lock), candidate).unwrap();
        let patch =
            String::from_utf8(git.run(&["diff", "--", lock], MAX_PATCH, None).unwrap()).unwrap();
        let data = json!({
            "repository": scratch.path(), "revision":revision.trim(), "patch":patch,
            "patch_sha256":digest(patch.as_bytes()), "lock_sha256":digest(candidate),
            "plan":{"files":[lock]}
        });
        (scratch, data)
    }

    #[test]
    fn unavailable_queued_candidate_records_the_job_without_approval_proof() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let change = "c".repeat(24);
        let id = crate::queue::enqueue(
            &db,
            "jobs",
            "verify-dependency",
            &json!({"id":change,"patch_sha256":"stale","actor":"fixture-verifier"}),
            crate::worker::now(),
        )
        .unwrap();
        let job = crate::queue::claim(&mut db, "jobs", crate::worker::now(), 3600)
            .unwrap()
            .unwrap();
        let audit = VerificationAudit {
            actor: "fixture-verifier",
            job: Some(id),
        };
        assert_eq!(
            finish_without_proof(&mut db, &job, audit, "Candidate missing").unwrap(),
            "failed"
        );
        assert_eq!(
            finish_without_proof(&mut db, &job, audit, "Candidate missing").unwrap(),
            "lease_lost"
        );
        let report = crate::operational_audit::report(
            &crate::database::read::Connection::Sqlite(&db),
            &[
                ("kind".into(), "independent_verification".into()),
                ("target".into(), id.to_string()),
            ]
            .into(),
        )
        .unwrap();
        let events = report["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["outcome"], "No proof produced");
        assert_eq!(events[0]["actor"], "fixture-verifier");
        assert_eq!(events[0]["job"], id);
        let proof_count: i64 = db
            .query_row(
                "SELECT count(*) FROM audit WHERE kind='independent'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(proof_count, 0);
    }

    #[test]
    fn reconstructs_only_the_scoped_lockfile() {
        let (_scratch, mut data) = fixture_at("apps/web/package-lock.json");
        data["subdirectory"] = json!("apps/web");
        data["plan"]["files"] = json!(["apps/web/package.json", "apps/web/package-lock.json"]);
        assert_eq!(inspect("npm", &data), Outcome::StructuralPassed);
        data["plan"]["files"][0] = json!("package.json");
        assert!(matches!(inspect("npm", &data), Outcome::Rejected(_)));
    }

    #[test]
    fn checks_exact_commit_patch_paths_and_lockfile_using_isolated_objects() {
        let (_scratch, mut data) = fixture();
        assert_eq!(inspect("npm", &data), Outcome::StructuralPassed);
        data["plan"]["files"] = json!(["package.json"]);
        assert!(matches!(inspect("npm",&data), Outcome::Rejected(note) if note.contains("scope")));
        data["plan"]["files"] = json!(["package-lock.json"]);
        data["lock_sha256"] = json!("f".repeat(64));
        assert!(
            matches!(inspect("npm",&data), Outcome::Rejected(note) if note.contains("lockfile"))
        );
        data["patch_sha256"] = json!("0".repeat(64));
        assert!(
            matches!(inspect("npm",&data), Outcome::Rejected(note) if note.contains("integrity"))
        );
        assert!(matches!(
            inspect("iac-image", &data),
            Outcome::Unavailable(_)
        ));
    }

    #[test]
    fn structural_success_never_satisfies_live_approval_policy() {
        let (_scratch, data) = fixture();
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let id = "c".repeat(24);
        db.execute(
            "INSERT INTO changes VALUES (?1,'repo','finding','awaiting_approval','time','npm',?2)",
            params![id, data.to_string()],
        )
        .unwrap();
        assert!(matches!(
            verify_with(&mut db, &id, None, FIXTURE_AUDIT, |_, _, _| Err(
                "Worker profile unavailable".into()
            ))
            .unwrap(),
            Outcome::Unavailable(_)
        ));
        let audit = db
            .query_row(
                "SELECT kind, data FROM audit WHERE change_id = ?1",
                [&id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(audit.0, "check");
        assert_eq!(
            serde_json::from_str::<Value>(&audit.1).unwrap()["passed"],
            true
        );
        let policy: ApprovalPolicy =
            serde_json::from_value(json!({"strategies":["npm"],"independent":true})).unwrap();
        let holds = policy
            .hold("npm", data.get("patch_sha256"), || {
                Ok::<Option<IndependentProof>, ()>(None)
            })
            .unwrap();
        assert_eq!(holds.unwrap().code, "independent_verification_required");
    }
    #[test]
    fn only_a_completed_execution_records_proof_for_the_unchanged_candidate() {
        let (_scratch, data) = fixture();
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let id = "c".repeat(24);
        db.execute(
            "INSERT INTO changes VALUES (?1,'repo','finding','awaiting_approval','time','npm',?2)",
            params![id, data.to_string()],
        )
        .unwrap();
        assert_eq!(
            verify_with(
                &mut db,
                &id,
                None,
                FIXTURE_AUDIT,
                |_, strategy, candidate| {
                    assert_eq!(strategy, "npm");
                    assert_eq!(*candidate, data);
                    Ok(true)
                }
            )
            .unwrap(),
            Outcome::Passed
        );
        assert_eq!(
            verify_with(&mut db, &id, None, FIXTURE_AUDIT, |_, _, _| Ok(false)).unwrap(),
            Outcome::Failed
        );
        assert!(matches!(verify_with(&mut db,&id, None, FIXTURE_AUDIT, |db,_,_| {
            db.execute("UPDATE changes SET data = json_set(data, '$.patch_sha256', 'changed') WHERE id = ?1", [&id])?;
            Ok(false)
        }).unwrap(),Outcome::Rejected(_)));
        let mut statement = db
            .prepare(
                "SELECT data FROM audit WHERE change_id = ?1 AND kind = 'independent' ORDER BY id",
            )
            .unwrap();
        let proofs = statement
            .query_map([&id], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(proofs.len(), 2);
        assert_eq!(
            serde_json::from_str::<Value>(&proofs[0]).unwrap(),
            json!({"passed":true,"actor":"fixture-verifier","job":42,"patch_sha256":data["patch_sha256"]})
        );
        let report = crate::operational_audit::report(
            &crate::database::read::Connection::Sqlite(&db),
            &[("kind".into(), "independent_verification".into())].into(),
        )
        .unwrap();
        let outcomes: Vec<_> = report["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["outcome"].as_str().unwrap())
            .collect();
        assert_eq!(outcomes, ["Failed", "Passed"]);
    }
}
