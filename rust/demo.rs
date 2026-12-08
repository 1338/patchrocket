use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

use rusqlite::{Connection, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    database, deployment,
    preparation::{self, Failure},
    scanner, worker,
};

const FIXTURE: &str = "var/demo/patchrocket";
const BASELINE: &str = "patchrocket-native-fixture-baseline";
const WORKER: &str = "patchrocket-worker:local";
const FIXTURE_LABEL: &str = "org.patchrocket.fixture=true";
const LOCK: &str = "/fixture/composer.lock";

pub(crate) fn rule(
    package: &str,
) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    match package {
        "demo/slugger" => Some((
            "PP-DEMO-001",
            "2.0.0",
            "HIGH",
            "Slugger compatibility update",
        )),
        "demo/clock" => Some(("PP-DEMO-002", "1.0.1", "CRITICAL", "Clock patch release")),
        _ => None,
    }
}

pub(crate) fn finding(source: &str, data: &Value) -> bool {
    source == scanner::DEMO_SOURCE
        && data["type"] == "composer"
        && data["package"]
            .as_str()
            .and_then(rule)
            .is_some_and(|(advisory, fixed, _, _)| {
                data["advisory"] == advisory && data["fixed"] == fixed
            })
}

pub(crate) fn replay(package: &str, sources: &BTreeMap<String, String>) -> Result<Value, Failure> {
    let source = sources
        .get("src/Title.php")
        .filter(|source| package == "demo/slugger" && source.contains("Slugger::slug("))
        .ok_or("No recorded proposal for this fixture.")?;
    Ok(json!({"src/Title.php":source.replace("Slugger::slug(", "Slugger::normalize(")}))
}

pub fn cli(action: &str, change: Option<&str>, out: &mut impl Write) -> Result<(), Failure> {
    let mut db = database::initialize(Path::new("var/patchrocket.db"))?;
    match (action, change) {
        ("setup", None) => setup(&mut db, out),
        ("queue", None) => queue(&mut db, out),
        ("stage", Some(id)) if crate::server::change_id(id) => stage(&mut db, id, out),
        ("rollout", Some(id)) if crate::server::change_id(id) => rollout(&mut db, id, out),
        _ => Err(
            "usage: patchrocket demo setup | queue | stage CHANGE_ID | rollout CHANGE_ID".into(),
        ),
    }
}

fn setup(db: &mut Connection, out: &mut impl Write) -> Result<(), Failure> {
    let host = deployment::docker_host()?;
    let fixture = initialize_checkout(&host)?;
    let revision = revision(&fixture)?;
    let snapshot = tempfile::tempdir()?;
    let work = preparation::checkout(snapshot.path(), &fixture, &revision)?;
    let lock = fs::read(work.join("composer.lock"))?;
    let report = scanner::fixture_report(&lock)?;
    if report.finding_count() != 2 {
        return Err("The baseline fixture must contain both synthetic advisories.".into());
    }
    composer(&host, &work, &["install", "--prefer-dist"])?;
    build(&host, &work, &format!("{BASELINE}:local"), &[])?;
    let digest = inspect_digest(&host, &format!("{BASELINE}:local"))?;
    let image_report = image_report(&host, &digest)?;
    let container = ensure_running(&host, BASELINE, &digest)?;
    let tx = db.transaction()?;
    let at = timestamp(&tx)?;
    let repository = repository_id(&fixture)?;
    asset(
        &tx,
        &repository,
        "repository",
        "PatchRocket demo repository",
        &at,
        json!({
            "path":fixture,"revision":revision,"demo":true,"editable":["src/Title.php"]
        }),
    )?;
    scanner::record(&tx, &repository, &revision, &report, &at)?;
    let image = asset_id("image", &digest);
    asset(
        &tx,
        &image,
        "image",
        BASELINE,
        &at,
        json!({"digest":digest,"reference":format!("{BASELINE}:local"),"demo":true}),
    )?;
    scanner::record_image(&tx, &image, &image_report, &at)?;
    link(&tx, &image, &repository, "BUILT_FROM", &at)?;
    record_container(&tx, &container, BASELINE, &image, &at)?;
    tx.commit()?;
    writeln!(
        out,
        "Synthetic repository {repository}, baseline image {digest}"
    )?;
    Ok(())
}

fn queue(db: &mut Connection, out: &mut impl Write) -> Result<(), Failure> {
    let repository = repository_id(&Path::new(FIXTURE).canonicalize()?)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let active = {
        let mut query = tx.prepare(
            "SELECT id,data FROM findings WHERE asset_id=?1 AND source=?2 AND active=1 ORDER BY id",
        )?;
        query
            .query_map(params![repository, scanner::DEMO_SOURCE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if active.is_empty() {
        return Err("Run patchrocket demo setup before queuing the synthetic findings.".into());
    }
    let mut changes = Vec::new();
    for (id, raw) in active {
        let data: Value = serde_json::from_str(&raw)?;
        let change = preparation::enqueue(&tx, &id, "Demo CLI")?
            .ok_or("Could not queue the synthetic remediation.")?;
        changes.push((
            data["advisory"].as_str().unwrap_or_default().to_owned(),
            change,
        ));
    }
    tx.commit()?;
    for (advisory, change) in changes {
        writeln!(out, "{advisory} {change}")?;
    }
    Ok(())
}

fn stage(db: &mut Connection, id: &str, out: &mut impl Write) -> Result<(), Failure> {
    let fixture = Path::new(FIXTURE).canonicalize()?;
    let (state, data) = change(db, id, &fixture, &["approved", "monitoring"])?;
    if state == "monitoring" {
        let digest = staged_digest(&data)?;
        writeln!(out, "Staged {digest}")?;
        return Ok(());
    }
    let revision = data["revision"]
        .as_str()
        .ok_or("Missing fixture revision.")?;
    let patch = data["patch"].as_str().ok_or("Missing fixture patch.")?;
    let sha = hash(patch.as_bytes());
    if data["patch_sha256"] != sha
        || !revision.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !matches!(revision.len(), 40 | 64)
    {
        return Err("The approved fixture patch or revision is invalid.".into());
    }
    let host = deployment::docker_host()?;
    let scratch = tempfile::tempdir()?;
    let work = preparation::checkout(scratch.path(), &fixture, revision)?;
    let patch_file = scratch.path().join("candidate.patch");
    fs::write(&patch_file, patch)?;
    preparation::run(
        Command::new("git")
            .current_dir(&work)
            .arg("apply")
            .arg(&patch_file),
        Duration::from_secs(30),
    )?;
    composer(&host, &work, &["install", "--prefer-dist"])?;
    let lock = hash(&fs::read(work.join("composer.lock"))?);
    if data["lock_sha256"] != lock {
        return Err("The fixture build changed the verified lockfile.".into());
    }
    let image = format!("patchrocket-native-fixture:{id}");
    build(
        &host,
        &work,
        &image,
        &[
            "--label",
            &format!("org.patchrocket.patch-sha256={sha}"),
            "--label",
            &format!("org.patchrocket.candidate-sha256={lock}"),
            "--label",
            &format!("org.patchrocket.lock-path={LOCK}"),
        ],
    )?;
    match deployment::stage(db, id, &image)? {
        deployment::StageOutcome::Staged { image } => writeln!(out, "Staged {image}")?,
        deployment::StageOutcome::Held { reason } => return Err(reason.into()),
        deployment::StageOutcome::Missing => {
            return Err("The fixture change is unavailable.".into());
        }
    }
    Ok(())
}

fn rollout(db: &mut Connection, id: &str, out: &mut impl Write) -> Result<(), Failure> {
    let fixture = Path::new(FIXTURE).canonicalize()?;
    let (state, data) = change(db, id, &fixture, &["monitoring", "deployed"])?;
    let digest = staged_digest(&data)?;
    let host = deployment::docker_host()?;
    let name = format!("patchrocket-native-fixture-{id}");
    let container = ensure_running(&host, &name, digest)?;
    let tx = db.transaction()?;
    let at = timestamp(&tx)?;
    record_container(&tx, &container, &name, &asset_id("image", digest), &at)?;
    tx.commit()?;
    if state == "monitoring" && deployment::observe(db, id, &name)? != deployment::Outcome::Verified
    {
        return Err("The staged fixture digest has no passing running observation.".into());
    }
    if let Some(baseline) = inspect_container(&host, BASELINE)?
        && baseline.fixture == "true"
        && baseline.running
    {
        docker(&host, &["stop", "--", &baseline.id])?;
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.running',json('false')) WHERE id=?1",
            [asset_id("container", &baseline.id)],
        )?;
    }
    writeln!(out, "Running digest verified {digest}")?;
    Ok(())
}

fn staged_digest(data: &Value) -> Result<&str, Failure> {
    data["candidate_image"]
        .as_str()
        .filter(|value| deployment::image_id(value))
        .ok_or_else(|| "The fixture change has no recorded staged digest.".into())
}

fn change(
    db: &Connection,
    id: &str,
    fixture: &Path,
    required: &[&str],
) -> Result<(String, Value), Failure> {
    let (state, raw): (String, String) = db.query_row(
        "SELECT status,data FROM changes WHERE id=?1 AND asset_id=?2",
        params![id, repository_id(fixture)?],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let data: Value = serde_json::from_str(&raw)?;
    if !required.contains(&state.as_str())
        || data["demo"] != true
        || !finding(
            data["source"].as_str().unwrap_or_default(),
            &data["finding"],
        )
    {
        return Err(format!(
            "The demo requires a fixture remediation in state {}.",
            required.join(" or ")
        )
        .into());
    }
    Ok((state, data))
}

fn initialize_checkout(host: &str) -> Result<PathBuf, Failure> {
    let fixture = Path::new(FIXTURE);
    if !fixture.join(".git").is_dir() {
        let parent = fixture.parent().ok_or("Missing demo directory.")?;
        fs::create_dir_all(parent)?;
        let scratch = tempfile::tempdir_in(parent.canonicalize()?)?;
        copy_files(Path::new("demo/fixture"), scratch.path())?;
        composer(host, scratch.path(), &["update", "--no-audit"])?;
        for args in [
            &["init", "-q"][..],
            &[
                "add",
                "--",
                "composer.json",
                "composer.lock",
                "packages",
                "phpunit.xml",
                "phpstan.neon",
                "public",
                "src",
                "tests",
            ],
            &[
                "-c",
                "user.name=PatchRocket",
                "-c",
                "user.email=demo@patchrocket.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-qm",
                "Synthetic advisory baseline",
            ],
        ] {
            worker::git_bytes(scratch.path(), args, 4096)?;
        }
        fs::rename(scratch.path(), fixture)?;
    }
    Ok(fixture.canonicalize()?)
}

fn copy_files(source: &Path, destination: &Path) -> Result<(), Failure> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            fs::create_dir(&target)?;
            copy_files(&entry.path(), &target)?;
        } else if entry.file_type()?.is_file() {
            fs::copy(entry.path(), target)?;
        } else {
            return Err("Expected regular files in the bundled demo fixture.".into());
        }
    }
    Ok(())
}

fn composer(host: &str, work: &Path, args: &[&str]) -> Result<(), Failure> {
    let mut command = vec!["composer"];
    command.extend(args);
    let config = json!({"image":WORKER,"network":"none"});
    if !preparation::sandbox_on(&config, work, &command, true, true, Some(host)) {
        return Err("Fixture Composer failed in the local worker image.".into());
    }
    Ok(())
}

fn docker(host: &str, args: &[&str]) -> Result<Vec<u8>, Failure> {
    Ok(preparation::run(
        Command::new("docker").args(["--host", host]).args(args),
        Duration::from_secs(120),
    )?)
}

fn build(host: &str, work: &Path, image: &str, labels: &[&str]) -> Result<(), Failure> {
    let mut args = vec![
        "build",
        "--network",
        "none",
        "-f",
        "demo/runtime.Dockerfile",
        "--label",
        FIXTURE_LABEL,
        "-t",
        image,
    ];
    args.extend(labels);
    args.push(
        work.to_str()
            .ok_or("Expected a UTF-8 fixture checkout path.")?,
    );
    docker(host, &args)?;
    Ok(())
}

fn inspect_digest(host: &str, image: &str) -> Result<String, Failure> {
    let output = docker(
        host,
        &["image", "inspect", "--format", "{{.Id}}", "--", image],
    )?;
    let digest = std::str::from_utf8(&output)?.trim();
    if !deployment::image_id(digest) {
        return Err("Docker did not report an immutable fixture image digest.".into());
    }
    Ok(digest.to_owned())
}

fn image_report(host: &str, digest: &str) -> Result<scanner::ScanReport, Failure> {
    let archive = deployment::image_lock(host, digest, LOCK)?;
    scanner::fixture_report(deployment::lock_archive(&archive, "composer.lock")?)
}

#[derive(Deserialize)]
struct Container {
    id: String,
    image: String,
    running: bool,
    health: Value,
    fixture: String,
}

fn inspect_container(host: &str, name: &str) -> Result<Option<Container>, Failure> {
    const FORMAT: &str = r#"{"id":{{json .Id}},"image":{{json .Image}},"running":{{json .State.Running}},"health":{{with .State.Health}}{{json .Status}}{{else}}null{{end}},"fixture":{{json (index .Config.Labels "org.patchrocket.fixture")}}}"#;
    let output = docker(
        host,
        &["container", "inspect", "--format", FORMAT, "--", name],
    );
    output
        .ok()
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()
        .map_err(Into::into)
}

fn ensure_running(host: &str, name: &str, digest: &str) -> Result<Container, Failure> {
    if let Some(container) = inspect_container(host, name)? {
        if container.fixture != "true" || container.image != digest {
            return Err(
                "The container name is already in use for a different image or workload.".into(),
            );
        }
        if !container.running {
            docker(host, &["start", "--", &container.id])?;
        }
    } else {
        docker(
            host,
            &[
                "run",
                "-d",
                "--pull=never",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,mode=1777,size=32m",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--label",
                FIXTURE_LABEL,
                "--name",
                name,
                "--",
                digest,
            ],
        )?;
    }
    for _ in 0..15 {
        if let Some(container) = inspect_container(host, name)?
            && container.running
            && container.fixture == "true"
            && container.image == digest
            && container.health == "healthy"
        {
            return Ok(container);
        }
        thread::sleep(Duration::from_secs(1));
    }
    Err("Docker did not observe a healthy fixture container at the expected digest.".into())
}

fn asset(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    name: &str,
    at: &str,
    data: Value,
) -> Result<(), Failure> {
    tx.execute(
        "INSERT INTO assets(id,kind,name,observed_at,data) VALUES (?1,?2,?3,?4,?5)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,
        data=json_patch(assets.data,excluded.data)",
        params![id, kind, name, at, data.to_string()],
    )?;
    Ok(())
}

fn link(
    tx: &Transaction<'_>,
    origin: &str,
    target: &str,
    kind: &str,
    at: &str,
) -> Result<(), Failure> {
    tx.execute(
        "INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery)
        VALUES (?1,?2,?3,?4,'Demo Docker observation') ON CONFLICT(source_id,target_id,kind)
        DO UPDATE SET observed_at=excluded.observed_at",
        params![origin, target, kind, at],
    )?;
    Ok(())
}

fn record_container(
    tx: &Transaction<'_>,
    container: &Container,
    name: &str,
    image: &str,
    at: &str,
) -> Result<(), Failure> {
    let id = asset_id("container", &container.id);
    asset(
        tx,
        &id,
        "container",
        name,
        at,
        json!({"container":container.id,"image":container.image,
        "running":container.running,"health":container.health,"demo":true}),
    )?;
    link(tx, &id, image, "RUNS", at)
}

fn timestamp(db: &Connection) -> rusqlite::Result<String> {
    db.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
        [],
        |row| row.get(0),
    )
}

fn revision(path: &Path) -> Result<String, Failure> {
    let output = worker::git_bytes(path, &["rev-parse", "--verify", "HEAD^{commit}"], 128)?;
    Ok(std::str::from_utf8(&output)?.trim().to_owned())
}

fn repository_id(path: &Path) -> Result<String, Failure> {
    Ok(asset_id(
        "repository",
        path.to_str()
            .ok_or("Expected a UTF-8 fixture checkout path.")?,
    ))
}

fn asset_id(kind: &str, key: &str) -> String {
    hash(format!("{kind}/{key}").as_bytes())
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
