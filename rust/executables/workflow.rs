use std::{path::PathBuf, process::Command};

use postgres::{IsolationLevel, Transaction};

use crate::{
    connections,
    postgres_worker::Job,
    preparation::{self, postgres::event},
    server::change_id,
    worker::{git_bytes, now},
};

use super::*;

pub(crate) mod sqlite;

pub(crate) const KIND: &str = "prepare-executable";
const WORKER_CHANGED: &str =
    "The source repository or inventory worker changed after the executable build was queued.";
const STRATEGY: &str = "standalone-binary";
const SOURCE_CHECK: &str = "Executable source and recipe";
const BUILD_CHECK: &str = "Build standalone executable";
const TEST_CHECK: &str = "Verify standalone executable";
const HOST_CHECK: &str = "Installed executable SHA-256";
const ARTIFACT_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS rust_executable_artifacts (
    change_id TEXT PRIMARY KEY REFERENCES changes(id) ON DELETE CASCADE,
    digest TEXT NOT NULL, content BYTEA NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 134217728)
)";

#[derive(Default)]
pub(crate) struct BuildForm {
    pub(crate) token: String,
    pub(crate) binary: String,
    candidate: String,
    from: String,
}

impl BuildForm {
    pub(crate) async fn read(
        mut form: axum::extract::Multipart,
    ) -> Result<Self, axum::extract::multipart::MultipartError> {
        let mut result = Self::default();
        while let Some(field) = form.next_field().await? {
            match field.name() {
                Some("_token") => result.token = field.text().await?,
                Some("binary") => result.binary = field.text().await?,
                Some("candidate") => result.candidate = field.text().await?,
                Some("from") => result.from = field.text().await?,
                _ => (),
            }
        }
        Ok(result)
    }
}

struct Registration {
    name: String,
    id: String,
    raw: String,
    profile: Value,
    source: Source,
    host: Option<Host>,
}

impl Registration {
    fn open(db: &mut impl GenericClient, id: &str, lock: bool) -> Result<Self, Error> {
        let query = if lock {
            "SELECT name,data FROM assets WHERE id=$1 AND kind='binary' FOR SHARE"
        } else {
            "SELECT name,data FROM assets WHERE id=$1 AND kind='binary'"
        };
        let row = db
            .query_opt(query, &[&id])?
            .ok_or(invalid("binary", "Choose a registered executable."))?;
        let name = row.try_get(0)?;
        let raw: String = row.try_get(1)?;
        let profile = Self::profile(&raw)?;
        let source = source(db, text(&profile, "repository"))?;
        let host = location_host(db, text(&profile, "host"))?;
        Ok(Self {
            name,
            id: id.into(),
            raw,
            profile,
            source,
            host,
        })
    }

    fn profile(raw: &str) -> Result<Value, Error> {
        let profile = serde_json::from_str(raw)?;
        if !committed::revision_id(text(&profile, "revision"))
            || !installed_path(text(&profile, "path"))
            || match text(&profile, "delivery") {
                "" | "installed" => !digest(text(&profile, "digest")),
                "bundle" => {
                    !text(&profile, "host").is_empty()
                        || profile.get("digest").is_some()
                        || bundle::outputs(&profile).is_err()
                }
                _ => true,
            }
            || !builder(text(&profile, "builder"))
            || ["build", "test", "output"].iter().any(|key| {
                let value = text(&profile, key);
                value.len() > 240 || !committed::relative_path(value)
            })
        {
            return Err(invalid(
                "binary",
                "Confirm the source and build settings in the executable registration.",
            )
            .into());
        }
        Ok(profile)
    }

    fn source_binding(&self) -> String {
        let remote = self
            .source
            .remote
            .as_ref()
            .map(|(id, host)| json!([id, host.data["target"], host.data["credential"]]));
        format!(
            "{:x}",
            Sha256::digest(json!([self.source.path, remote]).to_string())
        )
    }

    fn data(&self, candidate: &str) -> Value {
        json!({"native_executable":true,"title":self.name,"revision":self.profile["revision"],
            "repository":self.source.path,"source_binding":self.source_binding(),"source":"Operator source link",
            "plan":{"binary":self.id,"candidate":candidate,"profile":self.profile}})
    }

    fn unchanged(&self, tx: &mut Transaction<'_>) -> Result<bool, Error> {
        if tx
            .query_opt(
                "SELECT id FROM assets WHERE id=$1 AND kind='binary' AND data=$2 FOR SHARE",
                &[&self.id, &self.raw],
            )?
            .is_none()
            || tx
                .query_opt(
                    "SELECT id FROM assets WHERE id=$1 AND kind='repository' AND data=$2 FOR SHARE",
                    &[&text(&self.profile, "repository"), &self.source.raw],
                )?
                .is_none()
        {
            return Ok(false);
        }
        for (id, kind, config) in self
            .host
            .as_ref()
            .map(|host| (text(&self.profile, "host"), "vm", &host.raw))
            .into_iter()
            .chain(
                self.source
                    .remote
                    .as_ref()
                    .map(|(id, host)| (id.as_str(), "repository", &host.raw)),
            )
        {
            if tx.query_opt("SELECT id FROM inventory_connections WHERE id=$1 AND kind=$2 AND data=$3 FOR SHARE",&[&id,&kind,&config])?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn is_bundle(&self) -> bool {
        self.profile["delivery"] == "bundle"
    }

    fn observe(&self, db: &mut Client) -> Result<String, Invalid> {
        self.observe_with(|reference| crate::secrets::bundle_postgres(db, reference))
    }

    fn observe_with(
        &self,
        resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    ) -> Result<String, Invalid> {
        let path = text(&self.profile, "path");
        if let Some(host) = &self.host {
            let configured = text(&host.data, "target");
            let port = |data: &Value| {
                data["port"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .or_else(|| data["port"].as_u64().map(|value| value.to_string()))
            };
            if self.profile["target"] != configured || port(&self.profile) != port(&host.data) {
                return Err(invalid(
                    "host",
                    "The host address changed. Confirm the executable registration before continuing.",
                ));
            }
            let (digest, binding) = remote_digest_with(host, path, resolve)?;
            if self
                .profile
                .get("credential_binding")
                .is_some_and(|expected| *expected != binding)
            {
                return Err(invalid(
                    "host",
                    "The SSH pin or port changed. Confirm the executable registration before continuing.",
                ));
            }
            return Ok(digest);
        }
        if self
            .profile
            .get("local_host")
            .is_some_and(|expected| expected.as_str() != local_hostname().ok().as_deref())
        {
            return Err(invalid(
                "host",
                "The worker is on a different host. Use the saved host or register a managed SSH connection.",
            ));
        }
        local_digest(path)
    }
}

pub(crate) fn enqueue(
    tx: &mut Transaction<'_>,
    form: &BuildForm,
    actor: &str,
) -> Result<String, Error> {
    let candidate = form.candidate.trim();
    if !committed::revision_id(candidate) {
        return Err(invalid("candidate", "Enter the full Git SHA of the fixing commit.").into());
    }
    let id = form.binary.as_str();
    if !asset_id(id) {
        return Err(invalid("binary", "Choose a registered executable.").into());
    }
    if tx
        .query_opt(
            "SELECT id FROM assets WHERE id=$1 AND kind='binary' FOR UPDATE",
            &[&id],
        )?
        .is_none()
    {
        return Err(invalid("binary", "Choose a registered executable.").into());
    }
    let registration = Registration::open(tx, id, false)?;
    if registration.profile["revision"] == candidate {
        return Err(invalid(
            "candidate",
            "The fixing commit must differ from the source baseline.",
        )
        .into());
    }
    let record = registration.data(candidate);
    let attempt = if let Some(row) = tx.query_opt(
        "SELECT id FROM changes WHERE strategy='standalone-binary' AND status IN ('queued','patching','verifying','awaiting_approval','approved')
        AND data::jsonb->>'native_executable'='true' AND data::jsonb->'plan'=$1::text::jsonb
        AND data::jsonb->>'source_binding'=$2 ORDER BY created_at DESC LIMIT 1",
        &[&record["plan"].to_string(),&text(&record,"source_binding")],
    )? {
        row.try_get(0)?
    } else {
        let attempt = connections::random_id()?[..24].to_owned();
        tx.execute("INSERT INTO changes(id,asset_id,finding_id,status,created_at,strategy,data)
            VALUES ($1,$2,'','queued',to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00',$3,$4)",
            &[&attempt,&text(&registration.profile,"repository"),&STRATEGY,&record.to_string()])?;
        let mut payload = json!({"id":attempt});
        let transport = crate::asset_schedules::place_repository_job(
            &crate::database::read::Connection::borrowed_generic(tx),
            text(&registration.profile, "repository"), &mut payload, true,
        )?;
        crate::queue::enqueue_postgres(tx, &transport, KIND, &payload.to_string(), now())?;
        event(tx,&attempt,"transition",json!({"to":"queued","note":"Standalone executable build queued.","actor":actor}))?;
        attempt
    };
    let from = safe_return(&form.from);
    Ok(url(
        &format!("/remediations/{attempt}"),
        &[("from", from)],
        "execution-timeline",
    ))
}

fn registration(
    db: &mut impl GenericClient,
    asset: &str,
    data: &Value,
) -> Result<Option<Registration>, Error> {
    let id = text(&data["plan"], "binary");
    let candidate = text(&data["plan"], "candidate");
    if !asset_id(id) || !committed::revision_id(candidate) || data["native_executable"] != true {
        return Ok(None);
    }
    let record = match Registration::open(db, id, false) {
        Ok(record) => record,
        Err(error) if error.is::<Invalid>() => return Ok(None),
        Err(error) => return Err(error),
    };
    let expected = record.data(candidate);
    Ok((text(&record.profile, "repository") == asset
        && expected
            .as_object()
            .is_some_and(|fields| fields.iter().all(|(key, value)| data[key] == *value)))
    .then_some(record))
}

pub(crate) fn retry_data(
    tx: &mut Transaction<'_>,
    asset: &str,
    data: &Value,
) -> Result<Option<Value>, Error> {
    Ok(registration(tx, asset, data)?.map(|record| record.data(text(&data["plan"], "candidate"))))
}

#[derive(Deserialize)]
pub(crate) struct Download {
    pub(crate) file: Option<usize>,
}

struct Candidate {
    files: Value,
    patch: String,
    proof: String,
    file: Vec<u8>,
    checks: Vec<String>,
}

fn build(
    db: &mut Client,
    registered: &Registration,
    candidate: &str,
) -> Result<Candidate, (String, &'static str)> {
    build_with(&mut RegistrationDb::Postgres(db), registered, candidate)
}

fn build_with(
    db: &mut RegistrationDb<'_>,
    registered: &Registration,
    candidate: &str,
) -> Result<Candidate, (String, &'static str)> {
    let failed = |label: &str, why| (label.to_owned(), why);
    let profile = &registered.profile;
    let base = text(profile, "revision");
    let checkout = registered
        .source
        .remote
        .as_ref()
        .map(|(_, remote)| {
            remote_git::checkout_commit(
                text(&remote.data, "target"),
                text(&remote.data, "credential"),
                candidate,
                false,
                |reference| db.bundle(reference),
            )
            .map_err(|why| failed(SOURCE_CHECK, why))
        })
        .transpose()?;
    let repo = checkout.as_ref().map_or_else(
        || Path::new(&registered.source.path),
        remote_git::Checkout::path,
    );
    for commit in [base, candidate] {
        if git_bytes(
            repo,
            &["--no-replace-objects", "cat-file", "-t", commit],
            64,
        )
        .as_deref()
            != Ok(b"commit\n")
        {
            return Err(failed(
                SOURCE_CHECK,
                "Both the source baseline and fixing revision must be full Git commit IDs.",
            ));
        }
    }
    if base == candidate
        || git_bytes(
            repo,
            &[
                "--no-replace-objects",
                "merge-base",
                "--is-ancestor",
                base,
                candidate,
            ],
            64,
        )
        .is_err()
    {
        return Err(failed(
            SOURCE_CHECK,
            "The fixing commit must descend from the baseline source commit.",
        ));
    }
    let diff = git_bytes(
        repo,
        &[
            "--no-replace-objects",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--no-renames",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            base,
            candidate,
            "--",
        ],
        300_000,
    )
    .map_err(|_| {
        failed(
            SOURCE_CHECK,
            "The fixing commit must produce a text patch up to 300 KB.",
        )
    })?;
    let patch = String::from_utf8(diff)
        .ok()
        .filter(|patch| {
            !patch.is_empty()
                && !patch
                    .lines()
                    .any(|line| line.starts_with("Binary files ") || line == "GIT binary patch")
        })
        .ok_or_else(|| {
            failed(
                SOURCE_CHECK,
                "The fixing commit must produce a reviewable text patch.",
            )
        })?;
    let recipe = [text(profile, "build"), text(profile, "test")];
    let mut scripts = Vec::new();
    for file in recipe {
        let before = committed::text(repo, base, file).map_err(|why| failed(SOURCE_CHECK, why))?;
        let after =
            committed::text(repo, candidate, file).map_err(|why| failed(SOURCE_CHECK, why))?;
        if before.is_empty() || before != after {
            return Err(failed(
                SOURCE_CHECK,
                "The fixing commit changed a configured build or test script.",
            ));
        }
        scripts.push(before);
    }
    let tree = git_bytes(
        repo,
        &["--no-replace-objects", "ls-tree", "-r", "-z", candidate],
        16_000_000,
    )
    .map_err(|why| failed(SOURCE_CHECK, why))?;
    if tree
        .split(|byte| *byte == 0)
        .filter(|line| !line.is_empty())
        .any(|line| {
            let Some(tab) = line.iter().position(|byte| *byte == b'\t') else {
                return true;
            };
            let meta = &line[..tab];
            let path = &line[tab + 1..];
            !(meta.starts_with(b"100644 blob ") || meta.starts_with(b"100755 blob "))
                || path.starts_with(b"vendor/")
                || path.starts_with(b"node_modules/")
        })
    {
        return Err(failed(
            SOURCE_CHECK,
            "The executable build needs regular tracked files without symlinks or submodules.",
        ));
    }
    let scratch = tempfile::tempdir()
        .map_err(|_| failed(BUILD_CHECK, "Could not create an isolated build workspace."))?;
    let work = preparation::checkout(scratch.path(), repo, candidate)
        .map_err(|_| failed(BUILD_CHECK, "Could not export the fixing commit."))?;
    for (file, script) in recipe.into_iter().zip(&scripts) {
        if regular(&work, file)
            .and_then(|path| fs::read(path).ok())
            .as_deref()
            != Some(script.as_bytes())
        {
            return Err(failed(
                SOURCE_CHECK,
                "The exported workspace does not match the recorded build and test scripts.",
            ));
        }
    }
    let outputs = bundle::outputs(profile).map_err(|why| failed(SOURCE_CHECK, why.message))?;
    if outputs
        .iter()
        .any(|output| fs::symlink_metadata(work.join(output.source)).is_ok())
    {
        return Err(failed(
            BUILD_CHECK,
            "The build script must create every executable at a new output path.",
        ));
    }
    let socket = deployment::docker_host().map_err(|why| failed(BUILD_CHECK, why))?;
    let builder =
        builder_id(&socket, text(profile, "builder")).map_err(|why| failed(BUILD_CHECK, why))?;
    let settings =
        json!({"image":builder,"network":"none","executable_bundle":registered.is_bundle()});
    let mut checks = vec![SOURCE_CHECK.to_owned()];
    go_checks(
        db,
        (repo, base, candidate),
        &work,
        scratch.path(),
        &socket,
        &builder,
        &mut checks,
    )?;
    let mut sandbox_args = vec!["--entrypoint=/bin/sh"];
    let epoch;
    if registered.is_bundle() {
        // Compilers can embed the build clock and the random container hostname.
        let seconds = git_bytes(
            repo,
            &[
                "--no-replace-objects",
                "log",
                "-1",
                "--no-show-signature",
                "--format=%ct",
                candidate,
            ],
            32,
        )
        .ok()
        .and_then(|bytes| std::str::from_utf8(&bytes).ok()?.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            failed(
                SOURCE_CHECK,
                "The fixing commit needs a valid build timestamp.",
            )
        })?;
        epoch = format!("--env=SOURCE_DATE_EPOCH={seconds}");
        sandbox_args.extend(["--hostname=patchrocket-build", epoch.as_str()]);
    }
    let run = |file: &str, write| {
        let file = format!("./{file}");
        let args = outputs
            .iter()
            .map(|output| format!("./{}", output.source))
            .collect::<Vec<_>>();
        let command = std::iter::once(file.as_str())
            .chain(args.iter().map(String::as_str))
            .collect::<Vec<_>>();
        preparation::sandbox_with(
            &settings,
            &work,
            &command,
            write,
            false,
            Some(&socket),
            &sandbox_args,
        )
    };
    if !run(recipe[0], true) {
        return Err(failed(
            BUILD_CHECK,
            "The sandboxed standalone executable build failed.",
        ));
    }
    let mut files = Vec::new();
    let mut remaining = MAX_BINARY;
    for &output in &outputs {
        let path = regular(&work, output.source).ok_or_else(|| {
            failed(
                BUILD_CHECK,
                "The build did not produce all configured executables as regular files.",
            )
        })?;
        let file = binary_bytes(&path, remaining).map_err(|why| failed(BUILD_CHECK, why))?;
        remaining -= file.len() as u64;
        files.push((output, file));
    }
    checks.push(BUILD_CHECK.into());
    if regular(&work, recipe[1])
        .and_then(|path| fs::read(path).ok())
        .as_deref()
        != Some(scripts[1].as_bytes())
    {
        return Err(failed(
            TEST_CHECK,
            "The build changed the committed test script.",
        ));
    }
    if !run(recipe[1], false)
        || files.iter().any(|(output, bytes)| {
            regular(&work, output.source).and_then(|path| local_digest(path.to_str()?).ok())
                != Some(format!("{:x}", Sha256::digest(bytes)))
        })
    {
        return Err(failed(
            TEST_CHECK,
            "The read-only test failed or an executable digest changed.",
        ));
    }
    checks.push(TEST_CHECK.into());
    let (file, files) = if registered.is_bundle() {
        let archive = bundle::pack(profile, candidate, &builder, &patch, &files)
            .map_err(|why| failed("Package deployment bundle", why))?;
        checks.push("Package deployment bundle".into());
        archive
    } else {
        (files.pop().expect("single executable").1, Value::Null)
    };
    let proof = format!("{:x}", Sha256::digest(&file));
    if profile["digest"] == proof {
        return Err(failed(
            TEST_CHECK,
            "The built executable is identical to the already installed executable.",
        ));
    }
    Ok(Candidate {
        files,
        patch,
        proof,
        file,
        checks,
    })
}

fn builder_id(socket: &str, reference: &str) -> Result<String, &'static str> {
    let mut docker = Command::new("docker");
    docker
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_HOST")
        .args([
            "--host", socket, "image", "inspect", "--format", "{{.Id}}", "--", reference,
        ]);
    let bytes = preparation::run(&mut docker, Duration::from_secs(20)).map_err(
        |_| "The configured immutable builder is unavailable in the worker's local Docker context.",
    )?;
    let digest = std::str::from_utf8(&bytes)
        .map(str::trim)
        .ok()
        .filter(|id| deployment::image_id(id))
        .ok_or("Docker returned an invalid builder image ID.")?;
    if deployment::image_id(reference) && digest != reference {
        return Err(
            "The inspected Docker builder did not match the configured immutable image ID.",
        );
    }
    Ok(digest.into())
}

fn regular(work: &Path, path: &str) -> Option<PathBuf> {
    if !committed::relative_path(path) {
        return None;
    }
    let mut current = work.to_path_buf();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        current.push(part);
        let metadata = fs::symlink_metadata(&current).ok()?;
        if parts.peek().is_some() && !metadata.is_dir()
            || parts.peek().is_none() && !metadata.is_file()
        {
            return None;
        }
    }
    Some(current)
}

fn binary_bytes(path: &Path, remaining: u64) -> Result<Vec<u8>, &'static str> {
    const BAD: &str = "The build must produce regular executable files totaling at most 128 MiB.";
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| BAD)?;
    let metadata = file.metadata().map_err(|_| BAD)?;
    if !metadata.is_file()
        || metadata.mode() & 0o111 == 0
        || !(1..=remaining).contains(&metadata.len())
    {
        return Err(BAD);
    }
    let mut output = Vec::with_capacity(metadata.len() as usize);
    file.take(remaining + 1)
        .read_to_end(&mut output)
        .map_err(|_| BAD)?;
    if output.len() as u64 != metadata.len() {
        return Err(BAD);
    }
    Ok(output)
}

fn go_checks(
    db: &mut RegistrationDb<'_>,
    source: (&Path, &str, &str),
    work: &Path,
    scratch: &Path,
    socket: &str,
    image: &str,
    checks: &mut Vec<String>,
) -> Result<(), (String, &'static str)> {
    const GO: &str = "Go module verification";
    let (repo, base, candidate) = source;
    let failure = |why| (GO.into(), why);
    let paths = git_bytes(
        repo,
        &[
            "--no-replace-objects",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            base,
            candidate,
            "--",
        ],
        16_000_000,
    )
    .map_err(failure)?;
    let mut modules = std::collections::BTreeSet::new();
    for file in paths
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        let path = std::str::from_utf8(file)
            .map_err(|_| failure("Changed source paths must be UTF-8."))?;
        let leaf = path.rsplit('/').next().unwrap_or_default();
        if matches!(leaf, "go.work" | "go.work.sum") {
            return Err(failure(
                "Go workspace changes require separate module-scoped verification.",
            ));
        }
        if !matches!(leaf, "go.mod" | "go.sum") && !leaf.ends_with(".go") {
            continue;
        }
        let mut directory = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        loop {
            let manifest = if directory.is_empty() {
                "go.mod".into()
            } else {
                format!("{directory}/go.mod")
            };
            if regular(work, &manifest).is_some() {
                modules.insert(directory);
                break;
            }
            if directory.is_empty() {
                return Err(failure(
                    "Changed Go files need a regular tracked go.mod in the fixing commit.",
                ));
            }
            directory = directory.rsplit_once('/').map_or("", |(parent, _)| parent);
        }
    }
    if modules.len() > 20 {
        return Err(failure(
            "The fixing commit exceeds the Go module verification limit.",
        ));
    }
    if modules.is_empty() {
        return Ok(());
    }
    let worker = match db {
        RegistrationDb::Postgres(db) => preparation::postgres::settings(db).ok(),
        RegistrationDb::Sqlite(db) => preparation::worker_settings(db).ok(),
    }
    .ok_or_else(|| failure("Could not load the Go resolver network."))?;
    let settings = json!({"image":image,"network":worker["network"]});
    for (index, module) in modules.into_iter().enumerate() {
        let cache = scratch.join(format!("go-cache-{index}"));
        fs::create_dir(&cache).map_err(|_| failure("Could not allocate private Go caches."))?;
        let bind = format!(
            "type=bind,source={},target=/go-cache",
            cache
                .to_str()
                .filter(|path| !path.contains(','))
                .ok_or_else(|| failure("The worker cannot mount the Go cache path."))?
        );
        let workdir = if module.is_empty() {
            "/app".into()
        } else {
            format!("/app/{module}")
        };
        let config = [
            "--workdir",
            &workdir,
            "--mount",
            &bind,
            "--env",
            "GOCACHE=/go-cache/build",
            "--env",
            "GOMODCACHE=/go-cache/mod",
            "--env",
            "GOPATH=/go-cache",
            "--env",
            "GOTOOLCHAIN=local",
            "--env",
            "GOWORK=off",
        ];
        let vendored = work.join(module).join("vendor/modules.txt").is_file();
        let mode = if vendored {
            "-mod=vendor"
        } else {
            "-mod=readonly"
        };
        let label = if module.is_empty() { "." } else { module };
        let run = |operation: &[&str], resolve| {
            preparation::sandbox_with(
                &settings,
                work,
                operation,
                false,
                resolve,
                Some(socket),
                &config,
            )
        };
        if !vendored {
            if !run(&["go", "mod", "download"], true) {
                return Err((
                    format!("go mod download ({label})"),
                    "Go module download failed in the configured resolver sandbox.",
                ));
            }
            checks.push(format!("go mod download ({label})"));
        }
        for (command, args) in [
            ("test", vec!["go", "test", mode, "./..."]),
            (
                "build",
                vec!["go", "build", mode, "-o", "/tmp/go-output/", "./..."],
            ),
        ] {
            let label = format!("go {command} ({label})");
            if !run(&args, false) {
                return Err((label, "The unprivileged Go verification failed."));
            }
            checks.push(label);
        }
    }
    Ok(())
}

pub(crate) fn install_schema(db: &mut impl GenericClient) -> Result<(), Error> {
    db.batch_execute(ARTIFACT_SCHEMA)?;
    Ok(())
}

fn ensure_schema(tx: &mut Transaction<'_>) -> Result<(), Error> {
    if !tx
        .query_one(
            "SELECT to_regclass('rust_executable_artifacts') IS NOT NULL",
            &[],
        )?
        .try_get::<_, bool>(0)?
    {
        tx.query_one("SELECT pg_advisory_xact_lock(473031056310437125)", &[])?;
        install_schema(tx)?;
    }
    Ok(())
}

fn transition(tx: &mut Transaction<'_>, id: &str, status: &str, note: &str) -> Result<(), Error> {
    tx.execute("UPDATE changes SET status=$2 WHERE id=$1", &[&id, &status])?;
    event(tx, id, "transition", json!({"to":status,"note":note}))
}

pub(crate) fn process(db: &mut Client, job: &Job) -> Result<&'static str, Error> {
    let id = text(&job.payload, "id");
    let mut tx = db.transaction()?;
    let row = tx.query_opt("SELECT asset_id,data FROM changes WHERE id=$1 AND strategy='standalone-binary'
        AND status IN ('queued','patching','verifying') AND data::jsonb->>'native_executable'='true' FOR UPDATE",&[&id])?;
    let Some(row) = row else {
        return finish(tx, job, None, "superseded");
    };
    if !job.renew(&mut tx, now())? {
        return Ok("lease_lost");
    }
    let asset: &str = row.try_get(0)?;
    let raw: &str = row.try_get(1)?;
    let mut data: Value = serde_json::from_str(raw)?;
    let inputs = registration(&mut tx, asset, &data)?;
    let placed = crate::asset_schedules::repository_job_matches(
        &crate::database::read::Connection::borrowed_generic(&mut tx),
        asset,
        &job.payload,
        job.transport(),
    )?;
    transition(
        &mut tx,
        id,
        "patching",
        "Building and testing the fixing commit in an isolated workspace.",
    )?;
    tx.commit()?;
    let candidate = text(&data["plan"], "candidate");
    let output = inputs.as_ref().filter(|_| placed).map_or_else(
        || {
            Err((
                SOURCE_CHECK.into(),
                if placed { CHANGED } else { WORKER_CHANGED },
            ))
        },
        |registered| {
            if !registered.is_bundle() {
            let hash = registered
                .observe(db)
                .map_err(|error| (HOST_CHECK.into(), error.message))?;
            if registered.profile["digest"] != hash {
                return Err((
                    HOST_CHECK.into(),
                    "The installed digest changed. Confirm its source revision before building.",
                ));
            }
            }
            build(db, registered, candidate)
        },
    );
    let mut tx = db.transaction()?;
    if tx
        .query_opt(
            "SELECT id FROM changes WHERE id=$1 AND status='patching' AND data=$2 FOR UPDATE",
            &[&id, &raw],
        )?
        .is_none()
    {
        return finish(tx, job, None, "superseded");
    }
    let output = match (output, inputs.as_ref()) {
        (Ok(_), Some(registration)) if !registration.unchanged(&mut tx)? => {
            Err((SOURCE_CHECK.into(), CHANGED))
        }
        (output, _) => output,
    };
    match output {
        Ok(candidate) => {
            if !job.finish(&mut tx, now(), None)? {
                return Ok("lease_lost");
            }
            ensure_schema(&mut tx)?;
            tx.execute(
                "INSERT INTO rust_executable_artifacts(change_id,digest,content) VALUES ($1,$2,$3)",
                &[&id, &candidate.proof, &candidate.file],
            )?;
            transition(
                &mut tx,
                id,
                "verifying",
                "The sandboxed build and tests produced a verified executable.",
            )?;
            data["patch_sha256"] =
                json!(format!("{:x}", Sha256::digest(candidate.patch.as_bytes())));
            data["patch"] = json!(candidate.patch);
            data["binary_sha256"] = json!(candidate.proof);
            if candidate.files.is_array() {
                data["binary_files"] = candidate.files;
            }
            tx.execute(
                "UPDATE changes SET data=$2 WHERE id=$1",
                &[&id, &data.to_string()],
            )?;
            for label in candidate.checks {
                event(
                    &mut tx,
                    id,
                    "check",
                    json!({"label":label,"passed":true,"round":0}),
                )?;
            }
            transition(
                &mut tx,
                id,
                "awaiting_approval",
                "Review the source patch and verified executable before approval.",
            )?;
            tx.commit()?;
            Ok("complete")
        }
        Err((label, reason)) => {
            if !job.finish(&mut tx, now(), Some(reason))? {
                return Ok("lease_lost");
            }
            event(
                &mut tx,
                id,
                "check",
                json!({"label":label,"passed":false,"log":reason,"round":0}),
            )?;
            transition(&mut tx, id, "failed", reason)?;
            tx.commit()?;
            Ok("failed")
        }
    }
}

fn finish(
    mut tx: Transaction<'_>,
    job: &Job,
    error: Option<&str>,
    status: &'static str,
) -> Result<&'static str, Error> {
    let finished = job.finish(&mut tx, now(), error)?;
    tx.commit()?;
    Ok(if finished { status } else { "lease_lost" })
}

pub(crate) fn matches_snapshot(
    tx: &mut Transaction<'_>,
    asset: &str,
    data: &Value,
) -> Result<bool, Error> {
    let Some(registration) = registration(tx, asset, data)? else {
        return Ok(false);
    };
    registration.unchanged(tx)
}

pub(crate) fn verify_independent(
    db: &mut Client,
    asset: &str,
    data: &Value,
) -> Result<(), &'static str> {
    let registered = registration(db, asset, data)
        .map_err(|_| CHANGED)?
        .ok_or(CHANGED)?;
    let candidate =
        build(db, &registered, text(&data["plan"], "candidate")).map_err(|(_, reason)| reason)?;
    if data["binary_sha256"] != candidate.proof
        || data["patch"] != candidate.patch
        || data["binary_files"] != candidate.files
    {
        return Err(
            "The independent build did not reproduce both the executable digest and source patch.",
        );
    }
    Ok(())
}

pub(crate) fn approval_ready(
    tx: &mut Transaction<'_>,
    id: &str,
    asset: &str,
    data: &Value,
) -> Result<bool, Error> {
    if !matches_snapshot(tx, asset, data)? {
        return Ok(false);
    }
    let hash = text(data, "binary_sha256");
    let patch = text(data, "patch");
    if !digest(hash)
        || patch.is_empty()
        || patch.len() > 300_000
        || format!("{:x}", Sha256::digest(patch.as_bytes())) != text(data, "patch_sha256")
    {
        return Ok(false);
    }
    Ok(tx.query_opt(
        "SELECT change_id FROM rust_executable_artifacts WHERE change_id=$1 AND digest=$2 AND encode(sha256(content),'hex')=$2 FOR SHARE",
        &[&id,&hash],
    )?.is_some())
}

pub(crate) fn download(
    db: &mut Client,
    id: &str,
    index: Option<usize>,
) -> Result<Option<(String, Vec<u8>)>, Error> {
    if !change_id(id) {
        return Ok(None);
    }
    let row = db.query_opt(
        "SELECT c.data FROM changes c WHERE c.id=$1 AND c.strategy='standalone-binary'
        AND c.status IN ('approved','deployed') AND c.data::jsonb->>'native_executable'='true'
        AND (c.data::jsonb#>>'{plan,profile,delivery}' IS DISTINCT FROM 'bundle'
            OR EXISTS (SELECT 1 FROM audit a WHERE a.change_id=c.id AND a.kind='transition'
                AND a.data::jsonb->>'to'='approved' AND a.data::jsonb->>'binary_sha256'=c.data::jsonb->>'binary_sha256'))",
        &[&id],
    )?;
    let Some(row) = row else { return Ok(None) };
    let raw: String = row.try_get(0)?;
    let data: Value = serde_json::from_str(&raw)?;
    let expected = text(&data, "binary_sha256");
    if !digest(expected) {
        return Ok(None);
    }
    let artifact = db.query_opt(
        "SELECT a.content FROM rust_executable_artifacts a JOIN changes c ON c.id=a.change_id
         WHERE a.change_id=$1 AND a.digest=$2 AND c.data=$3 AND c.status IN ('approved','deployed')",
        &[&id,&expected,&raw],
    )?.map(|row|row.try_get::<_,Vec<u8>>(0)).transpose()?;
    Ok(artifact
        .filter(|file| format!("{:x}", Sha256::digest(file)) == expected)
        .and_then(|file| bundle::download(&data, file, index)))
}

pub(crate) enum Installation {
    Missing,
    Held(&'static str),
    Recorded,
}

pub(crate) fn verify_installation(
    db: &mut Client,
    id: &str,
    actor: &str,
) -> Result<Installation, Error> {
    let row = db.query_opt(
        "SELECT asset_id,status,data FROM changes WHERE id=$1 AND strategy='standalone-binary'
        AND data::jsonb->>'native_executable'='true'",
        &[&id],
    )?;
    let Some(row) = row else {
        return Ok(Installation::Missing);
    };
    let asset: &str = row.try_get(0)?;
    if row.try_get::<_, &str>(1)? != "approved" {
        return Ok(Installation::Held(
            "Approve the executable before verifying its installation.",
        ));
    }
    let raw: &str = row.try_get(2)?;
    let mut data: Value = serde_json::from_str(raw)?;
    let Some(registered) = registration(db, asset, &data)? else {
        return Ok(Installation::Held(CHANGED));
    };
    if registered.is_bundle() {
        return Ok(Installation::Held(
            "A deployment bundle has no registered installation to verify.",
        ));
    }
    let actual = registered.observe(db);
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()?;
    if tx
        .query_opt(
            "SELECT id FROM changes WHERE id=$1 AND status='approved' AND data=$2 FOR UPDATE",
            &[&id, &raw],
        )?
        .is_none()
        || tx
            .query_opt(
                "SELECT id FROM assets WHERE id=$1 AND kind='binary' FOR UPDATE",
                &[&registered.id],
            )?
            .is_none()
        || !registered.unchanged(&mut tx)?
    {
        return Ok(Installation::Held(CHANGED));
    }
    let actual = match actual {
        Ok(actual) => actual,
        Err(problem) => {
            event(
                &mut tx,
                id,
                "binary_installation_unavailable",
                json!({"note":problem.message,"actor":actor}),
            )?;
            tx.commit()?;
            return Ok(Installation::Held(problem.message));
        }
    };
    let matches = data["binary_sha256"] == actual;
    event(
        &mut tx,
        id,
        "check",
        json!({"label":HOST_CHECK,"passed":matches,"round":0,"log":actual,
            "phase":"binary_installation","actor":actor}),
    )?;
    if !matches {
        tx.commit()?;
        return Ok(Installation::Held(
            "The installed executable digest differs from the approved artifact.",
        ));
    }
    let at: String=tx.query_one("SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",&[])?.try_get(0)?;
    let mut profile = registered.profile;
    profile["revision"] = data["plan"]["candidate"].clone();
    profile["digest"] = json!(actual);
    data["deployed_at"] = json!(at);
    tx.execute(
        "UPDATE assets SET data=$2,observed_at=$3 WHERE id=$1 AND kind='binary'",
        &[&registered.id, &profile.to_string(), &at],
    )?;
    tx.execute(
        "UPDATE changes SET data=$2 WHERE id=$1",
        &[&id, &data.to_string()],
    )?;
    transition(
        &mut tx,
        id,
        "deployed",
        "The installed executable matches the approved artifact.",
    )?;
    tx.commit()?;
    Ok(Installation::Recorded)
}
