use std::fmt::Write;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use semver::Version;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{compatibility, queue, scanner, worker::git_bytes};

mod go;
pub(crate) mod postgres;

pub(crate) type Failure = Box<dyn std::error::Error + Send + Sync>;
const FILE_LIMIT: u64 = 16_000_000;
const LIMIT: Duration = Duration::from_secs(120);

pub struct Plan {
    strategy: &'static str,
    package: String,
    installed: String,
    fixed: String,
    path: String,
    subdirectory: Option<String>,
    revision: String,
    asset: String,
    source: String,
    finding: Value,
    advisories: Vec<String>,
    editable: Vec<String>,
    demo: bool,
}

impl Plan {
    pub fn strategy(&self) -> &'static str {
        self.strategy
    }

    fn tree(&self) -> String {
        match &self.subdirectory {
            Some(scope) => format!("{}:{scope}", self.revision),
            None => self.revision.clone(),
        }
    }

    fn repository_files(&self) -> [String; 2] {
        self.files().map(|name| match &self.subdirectory {
            Some(scope) => format!("{scope}/{name}"),
            None => name.to_owned(),
        })
    }

    fn files(&self) -> [&'static str; 2] {
        if self.strategy == "gomod" {
            ["go.mod", "go.sum"]
        } else if self.strategy == "npm" {
            ["package.json", "package-lock.json"]
        } else {
            ["composer.json", "composer.lock"]
        }
    }
}

pub(crate) fn dependency_scope<'a>(
    strategy: &str,
    data: &'a Value,
) -> Result<Option<&'a str>, &'static str> {
    match &data["subdirectory"] {
        Value::Null => Ok(None),
        Value::String(scope) if strategy == "npm" && crate::committed::relative_path(scope) => {
            Ok(Some(scope))
        }
        _ => Err("Invalid dependency project directory."),
    }
}

pub fn plan(db: &Connection, finding: &str) -> Result<Option<Plan>, Failure> {
    read_plan(&crate::database::read::Connection::Sqlite(db), finding)
}

pub(crate) fn read_plan(
    db: &crate::database::read::Connection<'_>,
    finding: &str,
) -> Result<Option<Plan>, Failure> {
    let Some((id, evidence, raw, source)) = db.one(
        "SELECT a.id, a.data, f.data, f.source FROM findings f JOIN assets a ON a.id = f.asset_id
         WHERE f.id = ? AND f.active = 1 AND a.kind = 'repository'",
        &[&finding],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        },
    )?
    else {
        return Ok(None);
    };
    hydrate(db, plan_from_records(id, &evidence, &raw, source)?)
}

fn minimum_fix(raw: &str, installed: &Version) -> Option<(Version, String)> {
    raw.split(',')
        .map(str::trim)
        .filter_map(|value| {
            let parsed = version(value)?;
            (&parsed > installed && parsed.pre.is_empty() && parsed.build.is_empty())
                .then(|| (parsed, value.to_owned()))
        })
        .min()
}

fn hydrate(
    db: &crate::database::read::Connection<'_>,
    plan: Option<Plan>,
) -> Result<Option<Plan>, Failure> {
    let Some(mut plan) = plan else {
        return Ok(None);
    };
    let installed = version(&plan.installed).ok_or("Invalid installed version.")?;
    if !plan.demo {
        let others = db.query(
            "SELECT data FROM findings WHERE asset_id=? AND active=1 AND source=?
             AND json_extract(data, '$.package')=? AND json_extract(data, '$.version')=?
             AND json_extract(data, '$.type')=? ORDER BY id",
            &[
                &plan.asset,
                &plan.source,
                &plan.package,
                &plan.installed,
                &plan.strategy,
            ],
            |r| Ok(serde_json::from_str::<Value>(&r.get::<_, String>(0)?)?),
        )?;
        for other in others {
            if other["target"] != plan.finding["target"] {
                continue;
            }
            let Some(name) = other["advisory"].as_str().filter(|v| !v.is_empty()) else {
                continue;
            };
            let Some((v, fixed)) = other["fixed"]
                .as_str()
                .and_then(|raw| minimum_fix(raw, &installed))
            else {
                continue;
            };
            if Some(v) > version(&plan.fixed) {
                plan.fixed = fixed;
            }
            plan.advisories.push(name.into());
        }
    }
    plan.advisories.sort();
    plan.advisories.dedup();
    Ok(Some(plan))
}

fn plan_from_records(
    id: String,
    evidence: &str,
    raw: &str,
    source: String,
) -> Result<Option<Plan>, Failure> {
    let asset: Value = serde_json::from_str(evidence)?;
    let data: Value = serde_json::from_str(raw)?;
    let (Some(path), Some(revision), Some(package), Some(installed), Some(fixed)) = (
        asset["path"].as_str(),
        asset["revision"].as_str(),
        data["package"].as_str(),
        data["version"].as_str(),
        data["fixed"].as_str(),
    ) else {
        return Ok(None);
    };
    let strategy = match data["type"].as_str() {
        Some("npm") => "npm",
        Some("gomod") => "gomod",
        Some("composer") => "composer",
        _ => return Ok(None),
    };
    let demo = asset["demo"] == true;
    if demo && !crate::demo::finding(&source, &data) {
        return Ok(None);
    }
    let Ok(subdirectory) = dependency_scope(strategy, &asset) else {
        return Ok(None);
    };
    let expected = match strategy {
        "gomod" => "go.mod",
        "npm" => "package-lock.json",
        _ => "composer.lock",
    };
    if data["target"].as_str().is_some_and(|target| {
        target != expected
            && subdirectory.is_none_or(|scope| target != format!("{scope}/{expected}"))
    }) {
        return Ok(None);
    }
    if asset["role"] == "infrastructure"
        || !valid_package(strategy, package)
        || !Path::new(path).is_absolute()
        || !git_oid(revision)
        || data["advisory"].as_str().is_none_or(str::is_empty)
    {
        return Ok(None);
    }
    let Some(installed_version) = version(installed) else {
        return Ok(None);
    };
    let Some((_, fixed)) = minimum_fix(fixed, &installed_version) else {
        return Ok(None);
    };
    Ok(Some(Plan {
        strategy,
        package: package.into(),
        installed: installed.into(),
        fixed,
        path: path.into(),
        subdirectory: subdirectory.map(str::to_owned),
        revision: revision.into(),
        asset: id,
        source,
        advisories: vec![data["advisory"].as_str().unwrap_or_default().into()],
        finding: data,
        demo,
        editable: asset["editable"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|path| compatibility::editable_path(path))
            .take(32)
            .map(str::to_owned)
            .collect(),
    }))
}

fn version(value: &str) -> Option<Version> {
    let value = value.strip_prefix('v').unwrap_or(value);
    Version::parse(value).ok()
}

fn valid_package(strategy: &str, package: &str) -> bool {
    fn segment(value: &str) -> bool {
        value.len() <= 214
            && value
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'_' | b'-' | b'.')
            })
    }
    match (strategy, package.split_once('/')) {
        ("gomod", _) => crate::committed::relative_path(package) && package.contains('/'),
        ("npm", None) => segment(package),
        ("npm", Some((scope, name))) => {
            scope.strip_prefix('@').is_some_and(segment) && segment(name)
        }
        ("composer", Some((vendor, name))) => segment(vendor) && segment(name),
        _ => false,
    }
}

fn git_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn preparation_data(plan: &Plan) -> Value {
    json!({
        "native_preparation":true,"subdirectory":plan.subdirectory,"editable":plan.editable,"demo":plan.demo,"repository":plan.path,"revision":plan.revision,
        "finding":plan.finding,"source":plan.source,"plan":{"package":plan.package,"installed":plan.installed,
        "fixed":plan.fixed,"files":plan.repository_files(),"advisories":plan.advisories}
    })
}

pub(crate) fn retry_data(
    db: &Connection,
    finding: &str,
    asset: &str,
    strategy: &str,
    previous: &Value,
) -> Result<Option<Value>, Failure> {
    let Some(plan) = plan(db, finding)? else {
        return Ok(None);
    };
    Ok(retry_from_plan(&plan, asset, strategy, previous))
}

fn retry_from_plan(plan: &Plan, asset: &str, strategy: &str, previous: &Value) -> Option<Value> {
    let data = preparation_data(plan);
    (plan.asset == asset
        && plan.strategy == strategy
        && previous["demo"].as_bool().unwrap_or(false) == plan.demo
        && [
            "repository",
            "revision",
            "finding",
            "source",
            "editable",
            "subdirectory",
        ]
        .iter()
        .all(|key| data[key] == previous[key])
        && (previous["plan"]["advisories"].is_null() && plan.advisories.len() == 1
            || data["plan"]["advisories"] == previous["plan"]["advisories"])
        && ["package", "installed", "fixed", "files"]
            .iter()
            .all(|key| data["plan"][key] == previous["plan"][key]))
    .then_some(data)
}

fn existing(
    db: &crate::database::read::Connection<'_>,
    plan: &Plan,
) -> Result<Option<String>, Failure> {
    let snapshot = preparation_data(plan);
    let rows=db.query("SELECT id,data FROM changes WHERE asset_id=? AND strategy=? AND status IN
    ('queued','patching','verifying','awaiting_approval','approved','monitoring','deployed') AND json_extract(data, '$.revision')=? AND json_extract(data, '$.plan.package')=? ORDER BY created_at DESC,id",
    &[&plan.asset,&plan.strategy,&plan.revision,&plan.package],|row|Ok((row.get::<_,String>(0)?,serde_json::from_str::<Value>(&row.get::<_,String>(1)?)?)))?;
    Ok(rows
        .into_iter()
        .find(|(_, d)| {
            d["native_preparation"] == true
                && d["finding"]["target"] == snapshot["finding"]["target"]
                && d["source"] == snapshot["source"]
                && d["subdirectory"] == snapshot["subdirectory"]
                && d["plan"] == snapshot["plan"]
        })
        .map(|(id, _)| id))
}

pub fn enqueue(
    tx: &Transaction<'_>,
    finding: &str,
    actor: &str,
) -> Result<Option<String>, Failure> {
    let Some(plan) = plan(tx, finding)? else {
        return Ok(None);
    };
    if let Some(id) = existing(&crate::database::read::Connection::Sqlite(tx), &plan)? {
        return Ok(Some(id));
    }
    let id = random::<12>()?;
    let data = preparation_data(&plan);
    tx.execute(
        "INSERT INTO changes (id,asset_id,finding_id,status,created_at,strategy,data)
        VALUES (?1,?2,?3,'queued',strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?4,?5)",
        params![id, plan.asset, finding, plan.strategy, data.to_string()],
    )?;
    let mut payload = json!({"id":id});
    let transport = crate::asset_schedules::place_repository_job(
        &crate::database::read::Connection::Sqlite(tx),
        &plan.asset,
        &mut payload,
        false,
    )?;
    queue::enqueue(tx, &transport, "prepare-dependency", &payload, now()?)?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Dependency patch queued.","actor":actor}),
    )?;
    Ok(Some(id))
}

// Trace local checkouts only when the worker can witness the branch at the
// scanned commit. A canonical URL alone never establishes a publication base.
fn trace_source(
    db: &crate::database::read::Connection<'_>,
    asset: &str,
    data: &mut Value,
) -> Result<(), Failure> {
    let Some(raw) = db.one(
        "SELECT data FROM assets WHERE id=? AND kind='repository'",
        &[&asset],
        |r| r.get::<_, String>(0),
    )?
    else {
        return Ok(());
    };
    let repository: Value = serde_json::from_str(&raw)?;
    let Some(origin) = repository["canonical_url"]
        .as_str()
        .and_then(crate::remote_git::origin)
    else {
        return Ok(());
    };
    if data["demo"] == true
        || data["revision"] != repository["revision"]
        || data["repository"] != repository["path"]
    {
        return Ok(());
    }
    if let (Some(path), Some(revision)) = (data["repository"].as_str(), data["revision"].as_str())
        && let Some(base) = crate::committed::branch_at(Path::new(path), revision)
    {
        data["source_url"] = json!(origin);
        data["base_branch"] = json!(base);
    }
    Ok(())
}

pub fn process(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Failure> {
    let Some(id) = job.payload["id"]
        .as_str()
        .filter(|value| value.len() == 24 && value.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        job.fail(db, now()?, "Invalid dependency preparation job.")?;
        return Ok("failed");
    };
    let start = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row = start.query_row(
        "SELECT finding_id,status,data,asset_id,strategy FROM changes WHERE id=?1 AND json_extract(data,'$.native_preparation') = 1",
        [id],
        |row| {
            let text = |index: usize| row.get::<_, String>(index);
            Ok((text(0)?, text(1)?, text(2)?, text(3)?, text(4)?))
        },
    ).optional()?;
    let Some((finding, status, stored, asset, strategy)) = row else {
        job.complete(&start, now()?)?;
        start.commit()?;
        return Ok("superseded");
    };
    if !matches!(status.as_str(), "queued" | "patching" | "verifying") {
        job.complete(&start, now()?)?;
        start.commit()?;
        return Ok("superseded");
    }
    let data: Value = serde_json::from_str(&stored)?;
    let matches = |plan: &Plan| retry_from_plan(plan, &asset, &strategy, &data).is_some();
    let current = plan(&start, &finding)?;
    let placed = crate::asset_schedules::repository_job_matches(
        &crate::database::read::Connection::Sqlite(&start),
        &asset,
        &job.payload,
        job.transport(),
    )?;
    transition(
        &start,
        id,
        "patching",
        "Preparing an isolated dependency patch.",
    )?;
    start.commit()?;

    let mut checks = Vec::new();
    let result = if !placed {
        Err("The repository connection or inventory worker changed after preparation was queued. Retry from the current settings.".into())
    } else if let Some(plan) = current.filter(matches) {
        (|| {
            candidate(
                &worker_settings(db)?,
                scanner::timeout(db)?,
                &plan,
                &mut checks,
                || {
                    let settings =
                        compatibility::load(&crate::database::read::Connection::Sqlite(db))?;
                    if plan.demo {
                        return compatibility::Provider::fixture(&settings);
                    }
                    compatibility::Provider::from_settings(&settings, |reference| {
                        crate::secrets::bundle(db, reference)
                    })
                },
            )
        })()
    } else {
        Err("The scan or repository changed. Rescan before preparing the patch.".into())
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let timestamp = now()?;
    let result = if result.is_ok() && !plan(&tx, &finding)?.is_some_and(|plan| matches(&plan)) {
        Err("The repository scan changed while preparing the patch. Refresh and retry.".into())
    } else {
        result
    };
    match result {
        Ok((patch, lock_hash, rounds)) => {
            if !job.complete(&tx, timestamp)? {
                return Ok("lease_lost");
            }
            transition(
                &tx,
                id,
                "verifying",
                "Repository checks finished in the worker sandbox.",
            )?;
            for (kind, evidence) in checks {
                event(&tx, id, kind, evidence)?;
            }
            let mut data = data;
            trace_source(
                &crate::database::read::Connection::Sqlite(&tx),
                &asset,
                &mut data,
            )?;
            data["patch_sha256"] = json!(digest(patch.as_bytes()));
            data["patch"] = json!(patch);
            data["lock_sha256"] = json!(lock_hash);
            data["ai_attempts"] = json!(rounds);
            tx.execute(
                "UPDATE changes SET data=?2 WHERE id=?1",
                params![id, data.to_string()],
            )?;
            transition(
                &tx,
                id,
                "awaiting_approval",
                "The package update passed sandbox checks and the dependency rescan.",
            )?;
            tx.commit()?;
            Ok("complete")
        }
        Err(error) => {
            let message = error.to_string();
            if !job.fail(&tx, timestamp, &message)? {
                return Ok("lease_lost");
            }
            for (kind, evidence) in checks {
                event(&tx, id, kind, evidence)?;
            }
            transition(&tx, id, "failed", &message)?;
            tx.commit()?;
            Ok("failed")
        }
    }
}

// Some packages ship a synchronized set of adapters under @<package>/.
// Keep direct adapters that peer on the affected package on the same release.
// Never rewrite aliases, Git dependencies, or independently versioned adapters.
fn align_npm_adapters(source: &mut Value, lock: &mut Value, plan: &Plan) -> bool {
    let mut aligned = std::collections::BTreeSet::new();
    let namespace = format!("@{}/", plan.package);
    for section in ["dependencies", "devDependencies"] {
        let Some(dependencies) = source.get_mut(section).and_then(Value::as_object_mut) else {
            continue;
        };
        for (name, spec) in dependencies {
            if !name.starts_with(&namespace) || !valid_package("npm", name) {
                continue;
            }
            let entry = &lock["packages"][format!("node_modules/{name}")];
            let tracks_installed = |value: &Value| {
                value.as_str().is_some_and(|s| {
                    s.strip_prefix('^')
                        .or_else(|| s.strip_prefix('~'))
                        .unwrap_or(s)
                        == plan.installed
                })
            };
            if entry["version"] == plan.installed
                && tracks_installed(spec)
                && tracks_installed(&entry["peerDependencies"][&plan.package])
            {
                *spec = json!(plan.fixed);
                aligned.insert(format!("node_modules/{name}"));
            }
        }
    }
    if !aligned.is_empty() {
        // npm may otherwise keep the old exact peers while replacing the root.
        if let Some(packages) = lock["packages"].as_object_mut() {
            packages.remove(&format!("node_modules/{}", plan.package));
            for name in &aligned {
                packages.remove(name);
            }
        }
    }
    !aligned.is_empty()
}

fn candidate(
    config: &Value,
    timeout: Duration,
    plan: &Plan,
    evidence: &mut Vec<(&'static str, Value)>,
    provider: impl FnOnce() -> Result<Option<compatibility::Provider>, Failure>,
) -> Result<(String, String, u64), Failure> {
    let repo = Path::new(&plan.path);
    let head = git_bytes(repo, &["rev-parse", "--verify", "HEAD^{commit}"], 256)
        .map_err(|_| "Could not read the current repository revision.")?;
    if std::str::from_utf8(&head)?.trim() != plan.revision {
        return Err(
            "Scan the current repository revision before preparing a dependency patch.".into(),
        );
    }
    let scratch = tempfile::tempdir()?;
    let work = checkout(scratch.path(), repo, &plan.tree())?;
    let baseline = if plan.strategy == "composer" && !plan.editable.is_empty() {
        Some(compatibility::sources(&work, &plan.editable))
    } else {
        None
    };
    let diff = scratch.path().join("diff");
    fs::create_dir(&diff)?;
    let [manifest, lock] = plan.files();
    let original_manifest = read_regular(&work.join(manifest))?;
    let original_lock = read_regular(&work.join(lock))?;
    if plan.strategy == "gomod" {
        go::prepare(config, &work, plan, evidence)?;
        let mut checks = vec![];
        let result = verify_checks(timeout, config, &work, plan, &mut checks);
        evidence.extend(
            checks
                .into_iter()
                .map(|(label, passed)| ("check", json!({"label":label,"passed":passed,"round":0}))),
        );
        result?;
        let updated = read_regular(&work.join(manifest))?;
        let sum = read_regular(&work.join(lock))?;
        let old = BTreeMap::from([
            (manifest.to_owned(), original_manifest),
            (lock.to_owned(), original_lock),
        ]);
        let new = BTreeMap::from([
            (manifest.to_owned(), updated),
            (lock.to_owned(), sum.clone()),
        ]);
        return Ok((diff_files(&diff, old, new)?, digest(&sum), 0));
    }
    let mut source: Value = serde_json::from_slice(&original_manifest)?;
    if locked_version(plan, &original_lock)?
        .as_deref()
        .and_then(version)
        != version(&plan.installed)
    {
        return Err("The lockfile no longer matches the recorded finding.".into());
    }
    let npm = plan.strategy == "npm";
    let sections = if npm {
        ["dependencies", "devDependencies"]
    } else {
        ["require", "require-dev"]
    };
    let section = sections
        .into_iter()
        .find(|section| source[*section][&plan.package].is_string())
        .ok_or("This native preparation strategy requires a direct dependency.")?;
    if npm && (source.get("workspaces").is_some() || !source["scripts"]["test"].is_string()) {
        return Err("npm preparation requires a single package with a test script.".into());
    }
    if npm {
        let mut locked = serde_json::from_slice(&original_lock)?;
        if align_npm_adapters(&mut source, &mut locked, plan) {
            fs::write(work.join(lock), serde_json::to_vec_pretty(&locked)?)?;
        }
    }
    source[section][&plan.package] = json!(plan.fixed);
    fs::write(
        work.join(manifest),
        format!("{}\n", serde_json::to_string_pretty(&source)?),
    )?;
    let package_version = format!("{}:{}", plan.package, plan.fixed);
    let resolve: &[&str] = if npm {
        &["npm", "install", "--package-lock-only"]
    } else {
        &[
            "composer",
            "update",
            &package_version,
            "--with-all-dependencies",
            "--prefer-dist",
            "--no-audit",
        ]
    };
    let resolved = sandbox(config, &work, resolve, true, true);
    evidence.push((
        "check",
        json!({"label":"Resolve dependency update","passed":resolved,"round":0}),
    ));
    if !resolved {
        return Err("Resolve dependency update failed.".into());
    }
    let revised_manifest = read_regular(&work.join(manifest))?;
    let revised_lock = read_regular(&work.join(lock))?;
    if locked_version(plan, &revised_lock)?
        .as_deref()
        .and_then(version)
        != version(&plan.fixed)
    {
        return Err("The resolver did not install the requested fixed version.".into());
    }

    let mut round = 0;
    let mut provider = Some(provider);
    let mut active = None;
    let mut original_sources = BTreeMap::new();
    let mut replacements = BTreeMap::new();
    loop {
        let mut checks = Vec::new();
        let verified = verify_checks(timeout, config, &work, plan, &mut checks);
        let failures: Vec<_> = checks
            .iter()
            .filter(|(_, passed)| !passed)
            .map(|(label, _)| *label)
            .collect();
        evidence.extend(checks.iter().map(|(label, passed)| {
            (
                "check",
                json!({"label":label,"passed":passed,"round":round}),
            )
        }));
        let Err(failure) = verified else {
            break;
        };
        let Some(baseline) = &baseline else {
            return Err(failure);
        };
        if failures.is_empty()
            || failures
                .iter()
                .any(|label| !matches!(*label, "PHPUnit" | "PHPStan"))
            || !checks.contains(&("Dependency rescan", true))
        {
            return Err(failure);
        }
        if let Some(load) = provider.take() {
            active = load()?;
            if active.is_some() {
                original_sources = baseline
                    .as_ref()
                    .map_err(|error| error.to_string())?
                    .clone();
                if compatibility::sources(&work, &plan.editable)? != original_sources {
                    return Err("The resolver changed an allowlisted source file.".into());
                }
            }
        }
        let Some(configured) = active
            .as_ref()
            .filter(|configured| round < configured.limit)
        else {
            return Err(failure);
        };
        round += 1;
        let sources = compatibility::sources(&work, &plan.editable)?;
        let name = configured.name;
        let model = &configured.model;
        let result = configured
            .propose(&json!({"package":plan.package,"upgraded_to":plan.fixed,
            "editable_files":sources,"failed_checks":failures}))
            .and_then(|proposal| compatibility::replacements(&sources, proposal));
        match result {
            Ok(updates) => {
                let paths: Vec<_> = updates.keys().collect();
                evidence.push((
                    "proposal",
                    json!({"round":round,"provider":name,"model":model,"files":paths}),
                ));
                for (path, replacement) in &updates {
                    fs::write(work.join(path), replacement)?;
                }
                replacements.extend(updates);
            }
            Err(_) => evidence.push((
                "proposal",
                json!({"round":round,"provider":name,
                "model":model,"note":"The provider failed or returned an invalid proposal."}),
            )),
        }
    }

    let [manifest, lock] = plan.repository_files();
    let mut originals = BTreeMap::from([
        (manifest.to_owned(), original_manifest),
        (lock.to_owned(), original_lock),
    ]);
    let mut files = BTreeMap::from([(manifest, revised_manifest), (lock, revised_lock.clone())]);
    for (name, revised) in replacements {
        originals.insert(
            name.clone(),
            original_sources
                .remove(&name)
                .ok_or("Missing source baseline.")?
                .into_bytes(),
        );
        files.insert(name, revised.into_bytes());
    }
    Ok((
        diff_files(&diff, originals, files)?,
        digest(&revised_lock),
        round,
    ))
}

fn diff_files(
    diff: &Path,
    originals: BTreeMap<String, Vec<u8>>,
    files: BTreeMap<String, Vec<u8>>,
) -> Result<String, Failure> {
    for (name, original) in &originals {
        let path = diff.join(name);
        fs::create_dir_all(path.parent().ok_or("Missing diff directory.")?)?;
        fs::write(path, original)?;
    }
    git(diff, &["init", "--quiet"])?;
    let names = originals.keys().map(String::as_str).collect::<Vec<_>>();
    let mut add = vec!["add", "--"];
    add.extend(names.iter().copied());
    git(diff, &add)?;
    for (name, revised) in files {
        fs::write(diff.join(name), revised)?;
    }
    let mut args = vec!["diff", "--no-ext-diff", "--no-textconv", "--binary", "--"];
    args.extend(names);
    let patch = git(diff, &args)?;
    let patch = String::from_utf8(patch)?;
    if patch.len() > 300_000 {
        return Err("The candidate patch exceeds the review size limit.".into());
    }
    if patch.is_empty() {
        return Err("The resolver produced no candidate patch.".into());
    }
    Ok(patch)
}

pub(crate) fn checkout(
    scratch: &Path,
    repo: &Path,
    revision: &str,
) -> Result<std::path::PathBuf, Failure> {
    let archive = git_bytes(
        repo,
        &["--no-replace-objects", "archive", "--format=tar", revision],
        128 * 1024 * 1024,
    )?;
    let work = scratch.join("checkout");
    fs::create_dir(&work)?;
    let archive_file = scratch.join("archive.tar");
    fs::write(&archive_file, archive)?;
    run(
        Command::new("tar")
            .args(["-xf"])
            .arg(&archive_file)
            .arg("-C")
            .arg(&work),
        LIMIT,
    )
    .map_err(|_| "Could not extract the scanned revision.")?;
    Ok(work)
}

// Vite bundles its test configuration beside the installed dependencies.
// Keep the checkout read-only and discard both caches with the test container.
fn npm_test_caches(work: &Path) -> Result<&'static [&'static str], Failure> {
    let modules = work.join("node_modules");
    if !modules.try_exists()? {
        return Ok(&[]);
    }
    if !modules.symlink_metadata()?.is_dir() {
        return Err("Expected a regular npm modules directory.".into());
    }
    if !modules.join("vite").try_exists()? {
        return Ok(&[]);
    }
    for name in [".vite-temp", ".vite"] {
        let path = modules.join(name);
        if !path.try_exists()? {
            fs::create_dir(&path)?;
        }
        if !path.symlink_metadata()?.is_dir() {
            return Err("Expected a regular npm cache directory.".into());
        }
    }
    Ok(&[
        "--tmpfs",
        "/app/node_modules/.vite-temp:rw,nosuid,nodev,size=16m,mode=1777",
        "--tmpfs",
        "/app/node_modules/.vite:rw,nosuid,nodev,size=32m,mode=1777",
    ])
}

fn verify_checks(
    timeout: Duration,
    config: &Value,
    work: &Path,
    plan: &Plan,
    checks: &mut Vec<(&'static str, bool)>,
) -> Result<(), Failure> {
    let [manifest, lock] = plan.files();
    let revised_manifest = read_regular(&work.join(manifest))?;
    let revised_lock = read_regular(&work.join(lock))?;
    if plan.strategy == "gomod" {
        go::verify(config, work, plan, checks)?;
    } else if plan.strategy == "npm" {
        check(
            checks,
            "npm ci",
            sandbox(config, work, &["npm", "ci"], true, true),
        )?;
        let caches = npm_test_caches(work)?;
        check(
            checks,
            "npm test",
            sandbox_with(config, work, &["npm", "test"], false, false, None, caches),
        )?;
    } else {
        check(
            checks,
            "Composer validate",
            sandbox(
                config,
                work,
                &["composer", "validate", "--no-check-publish"],
                false,
                false,
            ),
        )?;
        checks.push((
            "PHPUnit",
            sandbox(
                config,
                work,
                &[
                    "php",
                    "/tools/vendor/bin/phpunit",
                    "--do-not-cache-result",
                    "--fail-on-empty-test-suite",
                    "--fail-on-warning",
                ],
                false,
                false,
            ),
        ));
        checks.push((
            "PHPStan",
            sandbox(
                config,
                work,
                &[
                    "php",
                    "/tools/vendor/bin/phpstan",
                    "analyse",
                    "--no-progress",
                    "--memory-limit=384M",
                ],
                false,
                false,
            ),
        ));
    }
    if revised_manifest != read_regular(&work.join(manifest))?
        || revised_lock != read_regular(&work.join(lock))?
    {
        return Err("The checks changed the recorded dependency candidate.".into());
    }
    let files = BTreeMap::from([
        (manifest, revised_manifest.clone()),
        (lock, revised_lock.clone()),
    ]);
    let report = if plan.demo {
        scanner::fixture_report(&revised_lock)?
    } else {
        scanner::scan_project(&files, timeout).map_err(|error| {
            scanner::execution_issue(
                error.as_ref(),
                "Trivy did not complete the dependency rescan.",
            )
        })?
    };
    let passed = plan
        .advisories
        .iter()
        .all(|advisory| !report.contains_advisory(advisory, &plan.package));
    check(checks, "Dependency rescan", passed)?;
    if checks.iter().any(|(_, passed)| !passed) {
        return Err("Required repository verification checks failed.".into());
    }
    Ok(())
}

pub fn verify_candidate(db: &Connection, strategy: &str, data: &Value) -> Result<bool, Failure> {
    verify_candidate_with(&worker_settings(db)?, scanner::timeout(db)?, strategy, data)
}

fn verify_candidate_with(
    config: &Value,
    timeout: Duration,
    strategy: &str,
    data: &Value,
) -> Result<bool, Failure> {
    let Some(path) = data["repository"]
        .as_str()
        .filter(|path| Path::new(path).is_absolute())
    else {
        return Err("Expected a local repository.".into());
    };
    let Some(revision) = data["revision"]
        .as_str()
        .filter(|revision| git_oid(revision))
    else {
        return Err("Expected an exact Git base.".into());
    };
    let strategy = match strategy {
        "npm" => "npm",
        "gomod" => "gomod",
        "composer" => "composer",
        _ => return Err("Unsupported independent verification strategy.".into()),
    };
    let package = data["plan"]["package"]
        .as_str()
        .filter(|package| valid_package(strategy, package))
        .ok_or("Invalid candidate package.")?;
    let fixed = data["plan"]["fixed"]
        .as_str()
        .filter(|fixed| version(fixed).is_some())
        .ok_or("Invalid fixed package version.")?;
    let demo = data["demo"] == true;
    if demo
        && !crate::demo::finding(
            data["source"].as_str().unwrap_or_default(),
            &data["finding"],
        )
    {
        return Err("Invalid synthetic advisory evidence.".into());
    }
    let advisory = data["finding"]["advisory"]
        .as_str()
        .filter(|advisory| !advisory.is_empty())
        .ok_or("Missing advisory identity.")?;
    let patch = data["patch"].as_str().ok_or("Missing recorded patch.")?;
    if data["patch_sha256"] != digest(patch.as_bytes()) {
        return Err("Candidate digest changed.".into());
    }
    let subdirectory = dependency_scope(strategy, data)?;
    let plan = Plan {
        subdirectory: subdirectory.map(str::to_owned),
        strategy,
        package: package.into(),
        installed: String::new(),
        fixed: fixed.into(),
        path: path.into(),
        revision: revision.into(),
        asset: String::new(),
        source: String::new(),
        finding: json!({"advisory":advisory}),
        advisories: {
            let mut list = vec![advisory.to_owned()];
            if !data["plan"]["advisories"].is_null() {
                list.extend(serde_json::from_value::<Vec<String>>(
                    data["plan"]["advisories"].clone(),
                )?);
            }
            list
        },
        demo,
        editable: Vec::new(),
    };
    let scratch = tempfile::tempdir()?;
    let work = checkout(scratch.path(), Path::new(path), &plan.tree())?;
    let input = scratch.path().join("candidate.patch");
    fs::write(&input, patch)?;
    // The verified diff is repository-relative, but the sandbox contains only this project.
    let strip = 1 + subdirectory.map_or(0, |scope| scope.split('/').count());
    git(
        &work,
        &[
            "apply",
            &format!("-p{strip}"),
            "--",
            input.to_str().ok_or("Invalid patch path.")?,
        ],
    )?;
    let lock = read_regular(&work.join(plan.files()[1]))?;
    if data["lock_sha256"] != digest(&lock)
        || (strategy != "gomod"
            && locked_version(&plan, &lock)?.as_deref().and_then(version) != version(fixed))
    {
        return Err("Patched lockfile does not match the recorded candidate.".into());
    }
    let mut checks = Vec::new();
    if strategy == "composer" {
        check(
            &mut checks,
            "Composer install",
            sandbox(
                config,
                &work,
                &["composer", "install", "--prefer-dist", "--no-progress"],
                true,
                true,
            ),
        )?;
        if lock != read_regular(&work.join(plan.files()[1]))? {
            return Err("Composer install changed the verified lockfile.".into());
        }
    }
    verify_checks(timeout, config, &work, &plan, &mut checks)?;
    Ok(true)
}

fn git(path: &Path, args: &[&str]) -> Result<Vec<u8>, Failure> {
    run(
        Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(path)
            .args(args),
        LIMIT,
    )
    .map_err(|error| match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => {
            crate::remote_git::git_execution_issue(error.kind()).into()
        }
        _ => "Could not build the dependency patch diff.".into(),
    })
}

fn locked_version(plan: &Plan, bytes: &[u8]) -> Result<Option<String>, Failure> {
    let lock: Value = serde_json::from_slice(bytes)?;
    let value = if plan.strategy == "npm" {
        if !matches!(lock["lockfileVersion"].as_u64(), Some(2 | 3)) {
            return Err("Expected an npm lockfile v2 or v3.".into());
        }
        &lock["packages"][format!("node_modules/{}", plan.package)]["version"]
    } else {
        let package = ["packages", "packages-dev"]
            .into_iter()
            .flat_map(|key| lock[key].as_array().into_iter().flatten())
            .find(|value| value["name"] == plan.package);
        package.map_or(&Value::Null, |value| &value["version"])
    };
    Ok(value.as_str().map(str::to_owned))
}

fn read_regular(path: &Path) -> Result<Vec<u8>, Failure> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > FILE_LIMIT {
        return Err("Expected a regular dependency file within the size limit.".into());
    }
    let mut result = Vec::new();
    File::open(path)?
        .take(FILE_LIMIT + 1)
        .read_to_end(&mut result)?;
    if result.len() as u64 > FILE_LIMIT {
        return Err("Dependency file exceeded the size limit.".into());
    }
    Ok(result)
}

pub fn worker_settings(db: &Connection) -> Result<Value, Failure> {
    read_settings(&crate::database::read::Connection::Sqlite(db))
}

fn read_settings(db: &crate::database::read::Connection<'_>) -> Result<Value, Failure> {
    let mut value = db
        .one(
            "SELECT data FROM operator_settings WHERE id='worker'",
            &[],
            |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
        )?
        .unwrap_or_else(|| json!({"image":"patchrocket-worker:local","network":"none"}));
    crate::campaigns::worker_image(db, &mut value)?;
    Ok(value)
}

pub fn valid_worker(image: &str, network: &str) -> bool {
    fn field(value: &str, max: usize, extra: &[u8]) -> bool {
        value.len() <= max
            && value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
    }
    field(image, 251, b"./_:@-") && field(network, 128, b"_.-")
}

fn sandbox(settings: &Value, path: &Path, command: &[&str], write: bool, resolve: bool) -> bool {
    sandbox_on(settings, path, command, write, resolve, None)
}

pub(crate) fn sandbox_on(
    settings: &Value,
    path: &Path,
    command: &[&str],
    write: bool,
    resolve: bool,
    socket: Option<&str>,
) -> bool {
    sandbox_with(settings, path, command, write, resolve, socket, &[])
}

pub(crate) fn sandbox_with(
    settings: &Value,
    path: &Path,
    command: &[&str],
    write: bool,
    resolve: bool,
    socket: Option<&str>,
    docker_args: &[&str],
) -> bool {
    let docker_command = || {
        let mut command = Command::new("docker");
        if let Some(socket) = socket {
            command
                .env_remove("DOCKER_CONTEXT")
                .env_remove("DOCKER_HOST")
                .args(["--host", socket]);
        }
        command
    };
    let selected = if command.first() == Some(&"go") {
        settings.get("go_image").unwrap_or(&settings["image"])
    } else {
        &settings["image"]
    };
    let Some(image) = selected.as_str() else {
        return false;
    };
    let Some(network) = settings["network"].as_str() else {
        return false;
    };
    if !valid_worker(image, network) {
        return false;
    }
    let network = if resolve { network } else { "none" };
    if network != "none"
        && !run(
            docker_command().args([
                "network",
                "inspect",
                "--format",
                "{{.Driver}}",
                "--",
                network,
            ]),
            Duration::from_secs(10),
        )
        .is_ok_and(|driver| String::from_utf8_lossy(&driver).trim() == "bridge")
    {
        return false;
    }
    let identity = || -> Option<String> {
        let uid = run(Command::new("id").arg("-u"), Duration::from_secs(5)).ok()?;
        let gid = run(Command::new("id").arg("-g"), Duration::from_secs(5)).ok()?;
        let uid = std::str::from_utf8(&uid).ok()?.trim().parse::<u32>().ok()?;
        let gid = std::str::from_utf8(&gid).ok()?.trim().parse::<u32>().ok()?;
        (uid != 0).then(|| format!("{uid}:{gid}"))
    };
    let (Some(identity), Ok(name)) = (identity(), random::<10>()) else {
        return false;
    };
    let name = format!("patchrocket-job-{name}");
    let Some(path) = path.to_str().filter(|value| !value.contains(',')) else {
        return false;
    };
    let mount = format!(
        "type=bind,source={path},target=/app{}",
        if write { "" } else { ",readonly" }
    );
    let mut docker = docker_command();
    docker.args([
        "run",
        "--rm",
        "--pull=never",
        "--name",
        &name,
        "--init",
        "--network",
        network,
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        if command[0] == "go" {
            "--memory=4g"
        } else {
            "--memory=512m"
        },
        if command[0] == "go" {
            "--memory-swap=4g"
        } else {
            "--memory-swap=512m"
        },
        if command[0] == "go" {
            "--cpus=4"
        } else {
            "--cpus=1.5"
        },
        "--pids-limit=128",
        "--ulimit",
        if command[0] == "go" {
            "fsize=536870912:536870912"
        } else {
            "fsize=134217728:134217728"
        },
        "--user",
        &identity,
        "--tmpfs",
        if command[0] == "go" {
            "/tmp:rw,nosuid,nodev,size=2g,mode=1777"
        } else {
            "/tmp:rw,nosuid,nodev,size=256m,mode=1777"
        },
        "--env",
        "HOME=/tmp",
        "--env",
        "COMPOSER_HOME=/tmp/composer",
        "--env",
        "COMPOSER_AUTH={}",
        "--workdir",
        "/app",
        "--mount",
        &mount,
    ]);
    docker.args(docker_args).args([image, command[0]]);
    match command[0] {
        "npm" => {
            docker.args([
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--userconfig=/dev/null",
                "--fetch-retries=0",
            ]);
        }
        "composer" => {
            docker.args([
                "--no-ansi",
                "--no-interaction",
                "--no-plugins",
                "--no-scripts",
            ]);
        }
        _ => {}
    }
    docker.args(&command[1..]);
    let result = run(
        &mut docker,
        if command[0] == "go" {
            Duration::from_secs(900)
        } else {
            LIMIT
        },
    );
    if result.is_err() {
        let _ = run(
            docker_command().args(["rm", "-f", "--", &name]),
            Duration::from_secs(15),
        );
    }
    result.is_ok()
}

pub(crate) fn run(command: &mut Command, limit: Duration) -> io::Result<Vec<u8>> {
    let mut output = tempfile::tempfile()?;
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output.try_clone()?)
        .spawn()?;
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(io::Error::other("Command failed."));
            }
            break;
        }
        if Instant::now() >= deadline || output.metadata()?.len() > FILE_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("Command exceeded its execution limit."));
        }
        thread::sleep(Duration::from_millis(25));
    }
    use std::io::{Seek, SeekFrom};
    output.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    output.take(FILE_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > FILE_LIMIT {
        return Err(io::Error::other("Command output exceeded its limit."));
    }
    Ok(bytes)
}

fn check(
    checks: &mut Vec<(&'static str, bool)>,
    label: &'static str,
    passed: bool,
) -> Result<(), Failure> {
    checks.push((label, passed));
    if passed {
        Ok(())
    } else {
        Err(format!("{label} failed.").into())
    }
}

fn transition(tx: &Transaction<'_>, id: &str, state: &str, note: &str) -> Result<(), Failure> {
    tx.execute(
        "UPDATE changes SET status=?2 WHERE id=?1",
        params![id, state],
    )?;
    event(tx, id, "transition", json!({"to":state,"note":note}))
}

pub(crate) fn event(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    data: Value,
) -> Result<(), Failure> {
    let audit = audit_id()?;
    tx.execute(
        "INSERT INTO audit (id,change_id,kind,created_at,data)
        VALUES (?1,?2,?3,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?4)",
        params![audit, id, kind, data.to_string()],
    )?;
    Ok(())
}

fn audit_id() -> Result<String, Failure> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros();
    Ok(format!("{stamp:020}-{}", random::<6>()?))
}

fn random<const N: usize>() -> Result<String, io::Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let mut result = String::with_capacity(N * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").expect("writing to a string cannot fail");
    }
    Ok(result)
}

fn now() -> Result<i64, Failure> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vite_caches_are_only_mounted_in_regular_dependency_directories() {
        let scratch = tempfile::tempdir().unwrap();
        let work = scratch.path();
        assert!(npm_test_caches(work).unwrap().is_empty());
        fs::create_dir_all(work.join("node_modules/vite")).unwrap();
        let caches = npm_test_caches(work).unwrap();
        assert_eq!(caches.iter().filter(|arg| **arg == "--tmpfs").count(), 2);
        let path = work.join("node_modules/.vite");
        fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink(work, &path).unwrap();
        assert!(npm_test_caches(work).is_err());
    }

    #[test]
    fn scoped_npm_plan_binds_retry_and_lockstep_adapters_to_the_scanned_project() {
        let asset = json!({"path":"/repo","revision":"a".repeat(40),"subdirectory":"apps/web"});
        let finding = json!({"type":"npm","package":"router","advisory":"test","version":"2.0.0","fixed":"2.1.0"});
        let plan = plan_from_records(
            "a".into(),
            &asset.to_string(),
            &finding.to_string(),
            "Trivy".into(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.tree(), format!("{}:apps/web", "a".repeat(40)));
        let mut data = preparation_data(&plan);
        assert_eq!(
            data["plan"]["files"],
            json!(["apps/web/package.json", "apps/web/package-lock.json"])
        );
        assert!(retry_from_plan(&plan, "a", "npm", &data).is_some());
        data["subdirectory"] = json!("apps/other");
        assert!(retry_from_plan(&plan, "a", "npm", &data).is_none());
        for scope in ["", "../web", "/root", "apps/.git", "apps//web"] {
            assert!(dependency_scope("npm", &json!({"subdirectory":scope})).is_err());
        }
        assert!(dependency_scope("composer", &asset).is_err());

        let mut source = json!({"dependencies":{"@router/node":"^2.0.0","@router/extra":"1.0.0","@other/node":"2.0.0"},
            "devDependencies":{"@router/dev":"~2.0.0","@router/alias":"npm:other@2.0.0"}});
        let peer = json!({"version":"2.0.0","peerDependencies":{"router":"2.0.0"}});
        let mut lock = json!({"packages":{"node_modules/router":{"version":"2.0.0"},
            "node_modules/@router/node":peer,"node_modules/@router/dev":peer,"node_modules/@other/node":peer,
            "node_modules/@router/alias":peer,"node_modules/@router/extra":{"version":"1.0.0"}}});
        assert!(align_npm_adapters(&mut source, &mut lock, &plan));
        assert_eq!(source["dependencies"]["@router/node"], "2.1.0");
        assert_eq!(source["devDependencies"]["@router/dev"], "2.1.0");
        assert_eq!(source["dependencies"]["@router/extra"], "1.0.0");
        assert_eq!(source["dependencies"]["@other/node"], "2.0.0");
        assert_eq!(
            source["devDependencies"]["@router/alias"],
            "npm:other@2.0.0"
        );
        assert!(lock["packages"]["node_modules/@router/node"].is_null());
        assert_eq!(lock["packages"]["node_modules/@other/node"], peer);
        assert_eq!(lock["packages"]["node_modules/@router/alias"], peer);
    }

    #[test]
    fn enqueues_only_a_supported_current_candidate_and_reuses_active_job() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let revision = "a".repeat(40);
        db.execute(
            "INSERT INTO assets VALUES ('a','repository','Fixture','time',?1)",
            [json!({"path":"/tmp/test","revision":revision}).to_string()],
        )
        .unwrap();
        let worker = "a".repeat(32);
        db.execute(
            "INSERT INTO inventory_connections VALUES ('repository','repository','Fixture',?1)",
            [json!({"target":"/tmp/test","inventory_worker":worker,
              "last_discovery":{"asset_id":"a"}})
            .to_string()],
        )
        .unwrap();
        let finding = json!({"type":"npm","package":"@scope/package","version":"1.0.0",
            "fixed":"2.0.0, 0.9.9, 1.0.1, 1.0.2-beta","advisory":"FIXTURE"});
        db.execute(
            "INSERT INTO findings VALUES ('f','a','Trivy','time',1,?1)",
            [finding.to_string()],
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        let candidate = plan(&tx, "f").unwrap().unwrap();
        assert_eq!(candidate.fixed, "1.0.1");
        let first = enqueue(&tx, "f", "operator").unwrap().unwrap();
        assert_eq!(enqueue(&tx, "f", "operator").unwrap(), Some(first));
        let count: i64 = tx
            .query_row("SELECT count(*) FROM rust_jobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let transport: String = tx
            .query_row("SELECT queue_name FROM rust_jobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(transport, queue::installation_queue(&worker));
        tx.execute("UPDATE findings SET active=0", []).unwrap();
        assert!(enqueue(&tx, "f", "operator").unwrap().is_none());
        tx.commit().unwrap();
    }
}
