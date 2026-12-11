use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Url;
use rusqlite::Connection;
use serde_json::Value;

const FETCH_TIMEOUT: Duration = Duration::from_secs(90);
const LOCAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PACK_BYTES: u64 = 512 * 1024 * 1024;
const MAX_OUTPUT: u64 = 8192;
const GIT_CONFIG: [(&str, &str); 7] = [
    ("http.followRedirects", "false"),
    ("http.sslVerify", "true"),
    ("credential.helper", ""),
    ("core.hooksPath", "/dev/null"),
    ("http.lowSpeedLimit", "1024"),
    ("http.lowSpeedTime", "30"),
    ("fetch.unpackLimit", "1"),
];
const FETCH_FAILED: &str = "The worker could not fetch the configured HTTPS repository. Check the URL, Git branch, and credential. If the server uses a private CA, check the managed CA certificate or the worker's certificate trust store.";

pub struct Checkout {
    _scratch: tempfile::TempDir,
    repository: PathBuf,
    origin: String,
    revision: String,
    scope: Option<String>,
}

impl Checkout {
    pub fn path(&self) -> &Path {
        &self.repository
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn name(&self) -> &str {
        let basename = self.origin.rsplit('/').next().unwrap_or(&self.origin);
        basename.strip_suffix(".git").unwrap_or(basename)
    }

    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }
}

pub fn origin(target: &str) -> Option<&str> {
    let path = target.strip_prefix("https://")?.split_once('/')?.1;
    let valid_segment = |segment: &str| {
        !matches!(segment, "" | "." | "..")
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    if target.len() > 512 || !path.contains('/') || !path.split('/').all(valid_segment) {
        return None;
    }
    let url = Url::parse(target).ok()?;
    let host = url.host_str()?;
    let authority = target.strip_prefix("https://")?.split_once('/')?.0;
    (host
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        && !authority.contains('@')
        && authority
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':'))
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && path.rsplit('/').next() != Some(".git"))
    .then_some(target)
}

pub fn checkout(db: &Connection, connection: &Value) -> Result<Checkout, &'static str> {
    checkout_branch(db, connection, configured_branch(connection))
}

pub(crate) fn checkout_branch(
    db: &Connection,
    connection: &Value,
    branch: Option<&str>,
) -> Result<Checkout, &'static str> {
    checkout_using(connection, branch, |reference| {
        crate::secrets::bundle(db, reference)
    })
}

pub(crate) fn checkout_postgres(
    db: &mut postgres::Client,
    connection: &Value,
) -> Result<Checkout, &'static str> {
    checkout_postgres_branch(db, connection, configured_branch(connection))
}

pub(crate) fn checkout_postgres_branch(
    db: &mut postgres::Client,
    connection: &Value,
    branch: Option<&str>,
) -> Result<Checkout, &'static str> {
    checkout_using(connection, branch, |reference| {
        crate::secrets::bundle_postgres(db, reference)
    })
}

pub(crate) fn checkout_commit(
    target: &str,
    reference: &str,
    revision: &str,
    shallow: bool,
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Checkout, &'static str> {
    let origin =
        origin(target).ok_or("Supply an HTTPS Git repository URL without embedded credentials.")?;
    if !crate::committed::revision_id(revision) {
        return Err("Supply a full recorded source revision.");
    }
    let bundle = resolve(reference).map_err(
        |_| "The managed Git credential is unavailable. Check the configured secret reference.",
    )?;
    let authorization = authorization(origin, &bundle)?;
    let scratch = tempfile::tempdir().map_err(|_| "Could not create a private Git workspace.")?;
    let repository = scratch.path().join("repository");
    let mut init = git_command(scratch.path());
    init.args(["init", "--bare", "--quiet", "--template="]);
    if revision.len() == 64 {
        init.arg("--object-format=sha256");
    }
    init.arg("repository");
    run(init, scratch.path(), LOCAL_TIMEOUT, None)?;
    let mut fetch = git_command(&repository);
    fetch.arg("fetch");
    if shallow {
        fetch.arg("--depth=1");
    }
    fetch.args([
        "--no-tags",
        "--no-recurse-submodules",
        "--",
        origin,
        revision,
    ]);
    let ca = write_repository_ca(scratch.path(), &bundle)?;
    authorize(&mut fetch, origin, &authorization, ca.as_deref());
    run(fetch, scratch.path(), FETCH_TIMEOUT, Some(&repository))?;
    if local_git(
        &repository,
        &["rev-parse", "--verify", "FETCH_HEAD^{commit}"],
    )? != revision
    {
        return Err("The repository did not return the exact recorded commit.");
    }
    Ok(Checkout {
        _scratch: scratch,
        repository,
        origin: origin.into(),
        revision: revision.into(),
        scope: None,
    })
}

fn checkout_using(
    connection: &Value,
    branch: Option<&str>,
    read_bundle: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Checkout, &'static str> {
    if branch.is_some_and(|branch| !valid_tracking_branch(branch)) {
        return Err("Choose a valid Git branch.");
    }
    let origin = connection["target"]
        .as_str()
        .and_then(origin)
        .ok_or("Supply an HTTPS Git repository URL without embedded credentials.")?;
    let reference = connection["credential"].as_str().unwrap_or_default();
    let scope = connection["subdirectory"]
        .as_str()
        .filter(|scope| !scope.is_empty());
    if scope.is_some_and(|scope| !valid_scope(scope)) {
        return Err("Supply a repository-relative directory without traversal segments.");
    }
    if reference.is_empty() {
        return checkout_with(origin, scope, branch, None);
    }
    let bundle = read_bundle(reference).map_err(
        |_| "The managed Git credential is unavailable. Check the configured secret reference.",
    )?;
    let credentials = authorization(origin, &bundle)?;
    checkout_with(origin, scope, branch, Some((&credentials, &bundle)))
}

fn valid_scope(scope: &str) -> bool {
    scope.len() <= 512
        && scope.split('/').all(|segment| {
            let word = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
            segment.bytes().next().is_some_and(word)
                && segment.bytes().all(|byte| word(byte) || byte == b'.')
        })
}

fn authorization(origin: &str, bundle: &Value) -> Result<String, &'static str> {
    let (username, token) = bundle_credentials(origin, bundle)?;
    let credentials = STANDARD.encode(format!("{username}:{token}"));
    Ok(format!("Authorization: Basic {credentials}"))
}

pub(crate) fn validate_bundle(target: &str, bundle: &Value) -> Result<(), &'static str> {
    let origin = origin(target).ok_or("Enter the exact HTTPS repository URL.")?;
    bundle_credentials(origin, bundle)?;
    repository_ca(bundle).map(drop)
}

fn repository_ca(bundle: &Value) -> Result<Option<&str>, &'static str> {
    let Some(value) = bundle
        .get("ca_certificate")
        .filter(|value| !value.is_null())
    else {
        return Ok(None);
    };
    let error = "Supply a PEM-encoded CA certificate or CA bundle for Git.";
    let pem = value
        .as_str()
        .filter(|pem| pem.len() <= 65536)
        .ok_or(error)?;
    let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|_| error)?;
    if certs.is_empty() {
        return Err(error);
    }
    let mut verifier = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false);
    for certificate in certs {
        verifier = verifier.add_root_certificate(certificate);
    }
    verifier.build().map_err(|_| error)?;
    Ok(Some(pem))
}

fn write_repository_ca(scratch: &Path, bundle: &Value) -> Result<Option<PathBuf>, &'static str> {
    let Some(certificate) = repository_ca(bundle)? else {
        return Ok(None);
    };
    let path = scratch.join("repository-ca.pem");
    fs::write(&path, certificate).map_err(|_| "Could not write the private Git CA file.")?;
    Ok(Some(path))
}

fn bundle_credentials<'a>(
    origin: &str,
    bundle: &'a Value,
) -> Result<(&'a str, &'a str), &'static str> {
    let valid =
        |value: &str| (1..=4096).contains(&value.len()) && !value.chars().any(char::is_control);
    let username = bundle["username"]
        .as_str()
        .filter(|value| valid(value) && !value.contains(':'));
    let token = bundle["token"].as_str().filter(|value| valid(value));
    let failure = "The managed Git credential must identify this exact repository and contain a username and token.";
    let (Some(username), Some(token)) = (username, token) else {
        return Err(failure);
    };
    if bundle["repository"] != origin {
        return Err(failure);
    }
    Ok((username, token))
}

/// Publish the verified patch at an exact base revision without replacing an existing branch.
pub fn publish_branch(
    remote: &str,
    bundle: &Value,
    base: &str,
    change_id: &str,
    revision: &str,
    patch: &str,
) -> Result<String, &'static str> {
    publish_branch_checked(remote, bundle, base, change_id, revision, patch, || Ok(()))
}

pub(crate) fn publish_branch_checked<E: From<&'static str>>(
    remote: &str,
    bundle: &Value,
    base: &str,
    change_id: &str,
    revision: &str,
    patch: &str,
    before_push: impl FnOnce() -> Result<(), E>,
) -> Result<String, E> {
    let remote = origin(remote).ok_or("Choose a valid HTTPS repository.")?;
    let authorization = authorization(remote, bundle)?;
    if !valid_base(base)
        || change_id.len() != 24
        || !lower_hex(change_id)
        || !matches!(revision.len(), 40 | 64)
        || !lower_hex(revision)
    {
        return Err("Supply a valid base branch, change ID, and verified commit ID.".into());
    }
    let scratch = tempfile::tempdir().map_err(|_| "Could not create a private Git workspace.")?;
    let repository = scratch.path().join("repository");
    let mut init = git_command(scratch.path());
    init.args(["init", "--bare", "--quiet", "--template=", "repository"]);
    run(init, scratch.path(), LOCAL_TIMEOUT, None)?;

    let base_ref = format!("refs/heads/{base}");
    let publish_ref = format!("refs/heads/patchrocket/{change_id}");
    local_git(&repository, &["check-ref-format", &base_ref])?;
    let ca = write_repository_ca(scratch.path(), bundle)?;
    let network = |args: &[&str]| {
        let mut command = git_command(&repository);
        command.args(args);
        authorize(&mut command, remote, &authorization, ca.as_deref());
        run(command, scratch.path(), FETCH_TIMEOUT, Some(&repository))
    };
    network(&["fetch", "--depth=1", "--no-tags", "--", remote, &base_ref])?;
    let commit = verified_commit(&repository, revision, patch)?;
    let remote_base = network(&["ls-remote", "--refs", "--", remote, &base_ref])?;
    if remote_base != format!("{revision}\t{base_ref}") {
        return Err("The remote base changed. Reverify the patch before publishing.".into());
    }
    let remote_head = network(&["ls-remote", "--refs", "--", remote, &publish_ref])?;
    if remote_head.is_empty() {
        before_push()?;
        network(&[
            "push",
            &format!("--force-with-lease={publish_ref}:"),
            "--",
            remote,
            &format!("{commit}:{publish_ref}"),
        ])?;
    } else if remote_head != format!("{commit}\t{publish_ref}") {
        return Err("The existing remediation branch contains a different commit.".into());
    }
    Ok(commit)
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn valid_base(value: &str) -> bool {
    (1..=101).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
}

pub(crate) fn configured_branch(settings: &Value) -> Option<&str> {
    settings["branch"]
        .as_str()
        .filter(|branch| !branch.is_empty())
}

pub(crate) fn valid_tracking_branch(value: &str) -> bool {
    valid_base(value)
        && value != "HEAD"
        && !value.contains("..")
        && !value.ends_with('.')
        && value.split('/').all(|segment| {
            !segment.is_empty() && !segment.starts_with('.') && !segment.ends_with(".lock")
        })
}
fn local_git(repository: &Path, args: &[&str]) -> Result<String, &'static str> {
    let mut command = git_command(repository);
    command.args(args);
    run(command, repository, LOCAL_TIMEOUT, None)
}

fn verified_commit(repository: &Path, revision: &str, patch: &str) -> Result<String, &'static str> {
    if local_git(
        repository,
        &["rev-parse", "--verify", "FETCH_HEAD^{commit}"],
    )? != revision
    {
        return Err("The remote base changed. Reverify the patch before publishing.");
    }
    if patch.is_empty() || patch.len() > 2_000_000 {
        return Err("The verified patch is empty or exceeds the publication size limit.");
    }
    local_git(repository, &["read-tree", revision])?;
    let mut input =
        tempfile::tempfile_in(repository).map_err(|_| "Could not open private patch input.")?;
    input
        .write_all(patch.as_bytes())
        .and_then(|_| input.rewind())
        .map_err(|_| "Could not write private patch input.")?;
    let mut apply = git_command(repository);
    apply
        .args(["apply", "--cached", "--whitespace=nowarn", "-"])
        .stdin(Stdio::from(input));
    run(apply, repository, LOCAL_TIMEOUT, None)
        .map_err(|_| "The verified patch could not be applied to the recorded revision.")?;
    let tree = local_git(repository, &["write-tree"])?;
    if tree == local_git(repository, &["rev-parse", &format!("{revision}^{{tree}}")])? {
        return Err("The verified patch does not change the recorded tree.");
    }
    let date = local_git(
        repository,
        &["show", "--no-patch", "--format=%cI", revision],
    )?;
    let mut commit = git_command(repository);
    commit
        .args([
            "-c",
            "commit.gpgSign=false",
            "commit-tree",
            &tree,
            "-p",
            revision,
            "-m",
            "Apply verified PatchRocket remediation",
        ])
        .env("GIT_AUTHOR_NAME", "PatchRocket")
        .env("GIT_AUTHOR_EMAIL", "patchrocket@localhost")
        .env("GIT_COMMITTER_NAME", "PatchRocket")
        .env("GIT_COMMITTER_EMAIL", "patchrocket@localhost")
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", date);
    run(commit, repository, LOCAL_TIMEOUT, None)
}

fn authorize(command: &mut Command, origin: &str, authorization: &str, ca: Option<&Path>) {
    let index = GIT_CONFIG.len();
    command
        .env("GIT_CONFIG_COUNT", (index + 1).to_string())
        .env(
            format!("GIT_CONFIG_KEY_{index}"),
            format!("http.{origin}.extraHeader"),
        )
        .env(format!("GIT_CONFIG_VALUE_{index}"), authorization);
    if let Some(ca) = ca {
        let index = index + 1;
        command
            .env("GIT_CONFIG_COUNT", (index + 1).to_string())
            .env(
                format!("GIT_CONFIG_KEY_{index}"),
                format!("http.{origin}.sslCAInfo"),
            )
            .env(format!("GIT_CONFIG_VALUE_{index}"), ca);
    }
}

fn checkout_with(
    origin: &str,
    scope: Option<&str>,
    branch: Option<&str>,
    managed: Option<(&str, &Value)>,
) -> Result<Checkout, &'static str> {
    let scratch = tempfile::Builder::new()
        .prefix("patchrocket-git-")
        .tempdir()
        .map_err(|_| "Could not create the private Git checkout directory.")?;
    let repository = scratch.path().join("repository");
    let mut clone = git_command(scratch.path());
    clone.args([
        "clone",
        "--bare",
        "--quiet",
        "--depth=1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
        "--no-local",
        "--template=",
    ]);
    if let Some(branch) = branch {
        clone.args(["--branch", branch]);
    }
    clone.args(["--", origin, "repository"]);
    // Configuration values passed through the environment do not enter Git's arguments
    // or the checkout's on-disk configuration. Only the exact origin path gets the header.
    if let Some((authorization, bundle)) = managed {
        let ca = write_repository_ca(scratch.path(), bundle)?;
        authorize(&mut clone, origin, authorization, ca.as_deref());
    }
    run(clone, scratch.path(), FETCH_TIMEOUT, Some(&repository))?;
    if let Some(branch) = branch
        && !local_git(&repository, &["symbolic-ref", "HEAD"])
            .is_ok_and(|head| head == format!("refs/heads/{branch}"))
    {
        return Err("The infrastructure checkout did not resolve the configured branch.");
    }

    let mut revision = git_command(&repository);
    revision.args(["rev-parse", "--verify", "HEAD^{commit}"]);
    let revision = run(revision, scratch.path(), LOCAL_TIMEOUT, None)?;
    if !matches!(revision.len(), 40 | 64)
        || !revision
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("The repository did not resolve to a full commit ID.");
    }
    if let Some(scope) = scope {
        let mut tree = git_command(&repository);
        tree.args(["cat-file", "-t", &format!("{revision}:{scope}")]);
        if run(tree, scratch.path(), LOCAL_TIMEOUT, None).as_deref() != Ok("tree") {
            return Err("The configured directory is not a committed tree at HEAD.");
        }
    }
    Ok(Checkout {
        _scratch: scratch,
        repository,
        origin: origin.to_owned(),
        revision,
        scope: scope.map(str::to_owned),
    })
}

fn git_command(directory: &Path) -> Command {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GIT_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(directory)
        .process_group(0)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/bin/false")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "https")
        .env("GIT_CONFIG_COUNT", GIT_CONFIG.len().to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    for (index, (key, value)) in GIT_CONFIG.iter().enumerate() {
        command
            .env(format!("GIT_CONFIG_KEY_{index}"), key)
            .env(format!("GIT_CONFIG_VALUE_{index}"), value);
    }
    command
}

fn run(
    mut command: Command,
    scratch: &Path,
    timeout: Duration,
    repository: Option<&Path>,
) -> Result<String, &'static str> {
    let mut output =
        tempfile::tempfile_in(scratch).map_err(|_| "Could not open private Git output.")?;
    let stdout = output
        .try_clone()
        .map_err(|_| "Could not open private Git output.")?;
    let mut child = command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| git_execution_issue(error.kind()))?;
    let mut stderr = child.stderr.take().expect("Git stderr is piped");
    thread::scope(|scope| {
        let diagnostic = scope.spawn(|| {
            let mut prefix = Vec::new();
            let _ = stderr.by_ref().take(MAX_OUTPUT).read_to_end(&mut prefix);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            prefix
        });
        if let Err(failure) = wait(&mut child, &output, timeout, repository) {
            if !matches!(child.try_wait(), Ok(Some(_))) {
                terminate(&mut child);
            }
            if failure == FETCH_FAILED && repository.is_some() {
                let prefix = diagnostic.join().unwrap_or_default();
                return Err(fetch_diagnostic(&String::from_utf8_lossy(&prefix)));
            }
            return Err(failure);
        }
        Ok(())
    })?;
    // Reading through a cap prevents a child from returning a large response to the worker.
    output.seek(SeekFrom::Start(0)).map_err(|_| FETCH_FAILED)?;
    let mut bytes = Vec::new();
    output
        .take(MAX_OUTPUT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FETCH_FAILED)?;
    if bytes.len() as u64 > MAX_OUTPUT {
        return Err("Git exceeded the worker output limit.");
    }
    Ok(String::from_utf8(bytes)
        .map_err(|_| FETCH_FAILED)?
        .trim()
        .to_owned())
}

fn fetch_diagnostic(stderr: &str) -> &'static str {
    const CERTIFICATE: &str = "Git could not verify the HTTPS repository certificate. Check the managed CA certificate or the worker's certificate trust store.";
    const ACCESS: &str = "Git could not access the HTTPS repository. Check the repository permissions and managed Git credential.";

    for line in stderr
        .lines()
        .filter_map(|line| line.strip_prefix("fatal: "))
    {
        if line.starts_with("Authentication failed for ") {
            return ACCESS;
        }
        let Some((_, cause)) = line.split_once("': ") else {
            continue;
        };
        if cause.starts_with("SSL certificate problem:")
            || cause.starts_with("server certificate verification failed")
        {
            return CERTIFICATE;
        }
        if matches!(
            cause,
            "terminal prompts disabled"
                | "The requested URL returned error: 401"
                | "The requested URL returned error: 403"
        ) {
            return ACCESS;
        }
    }
    FETCH_FAILED
}

pub(crate) fn git_execution_issue(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::NotFound => {
            "Git could not be found. Install Git and check PATH on the PatchRocket instance running this operation."
        }
        std::io::ErrorKind::PermissionDenied => {
            "PatchRocket cannot execute Git. Check executable permissions."
        }
        _ => "Git could not start on the worker host.",
    }
}

fn wait(
    child: &mut Child,
    output: &File,
    timeout: Duration,
    repository: Option<&Path>,
) -> Result<(), &'static str> {
    let start = Instant::now();
    loop {
        if output.metadata().map_err(|_| FETCH_FAILED)?.len() > MAX_OUTPUT {
            return Err("Git exceeded the worker output limit.");
        }
        if repository.is_some_and(|path| pack_size(path) > MAX_PACK_BYTES) {
            return Err("Git exceeded the worker checkout size limit.");
        }
        if let Some(status) = child.try_wait().map_err(|_| FETCH_FAILED)? {
            if !status.success() {
                return Err(FETCH_FAILED);
            }
            if repository.is_some_and(|path| pack_size(path) > MAX_PACK_BYTES) {
                return Err("Git exceeded the worker checkout size limit.");
            }
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err("Git exceeded the worker checkout timeout.");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn pack_size(repository: &Path) -> u64 {
    // The shallow HTTPS fetch retains objects in packs because fetch.unpackLimit is set to 1.
    fs::read_dir(repository.join("objects/pack"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.metadata().ok())
        .fold(0, |total, metadata| total.saturating_add(metadata.len()))
}

fn terminate(child: &mut Child) {
    // Git starts its HTTPS transport as a child process. Kill the dedicated process
    // group as well as the direct child so a timed out fetch cannot survive cleanup.
    let group = format!("-{}", child.id());
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &group])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_diagnostics_report_the_failure_without_git_output() {
        let url = "https://git.example.test/private/repository";
        for cause in [
            "SSL certificate problem: self-signed certificate",
            "server certificate verification failed. CAfile: fixture-private-key",
        ] {
            let stderr = format!("fatal: unable to access '{url}': {cause}");
            let message = fetch_diagnostic(&stderr);
            assert!(message.contains("could not verify the HTTPS repository certificate"));
            assert!(!message.contains(url));
            assert!(!message.contains("fixture-private-key"));
        }
        for stderr in [
            format!("fatal: Authentication failed for '{url}'"),
            format!("fatal: could not read Username for '{url}': terminal prompts disabled"),
            format!("fatal: unable to access '{url}': The requested URL returned error: 403"),
        ] {
            let message = fetch_diagnostic(&stderr);
            assert!(
                message.contains("Check the repository permissions and managed Git credential")
            );
            assert!(!message.contains(url));
        }
        assert_eq!(
            fetch_diagnostic("remote: fatal: Authentication failed for fixture"),
            FETCH_FAILED
        );
        assert_eq!(
            fetch_diagnostic(&format!(
                "fatal: unable to access '{url}': Failed to connect to git.example.test"
            )),
            FETCH_FAILED
        );
    }

    #[test]
    fn verbose_git_diagnostics_do_not_fail_a_successful_operation() {
        let scratch = tempfile::tempdir().unwrap();
        let mut command = Command::new("sh");
        command.args(["-c", "head -c 131072 /dev/zero >&2; printf 'completed'"]);
        assert_eq!(
            run(command, scratch.path(), LOCAL_TIMEOUT, None),
            Ok("completed".into())
        );
    }

    #[test]
    fn publication_builds_a_repeatable_commit_on_the_exact_fetched_base() {
        let scratch = tempfile::tempdir().unwrap();
        let work = scratch.path();
        local_git(work, &["init", "--quiet", "--template="]).unwrap();
        fs::write(work.join("example.txt"), "old\n").unwrap();
        local_git(work, &["add", "example.txt"]).unwrap();
        local_git(
            work,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.test",
                "commit",
                "--quiet",
                "-m",
                "Base",
            ],
        )
        .unwrap();
        let revision = local_git(work, &["rev-parse", "HEAD"]).unwrap();
        let repository = work.join(".git");
        fs::write(repository.join("FETCH_HEAD"), format!("{revision}\n")).unwrap();
        let patch = "diff --git a/example.txt b/example.txt\n--- a/example.txt\n+++ b/example.txt\n@@ -1 +1 @@\n-old\n+new\n";
        assert!(verified_commit(&repository, &"a".repeat(40), patch).is_err());
        assert!(verified_commit(&repository, &revision, "invalid patch").is_err());
        let commit = verified_commit(&repository, &revision, patch).unwrap();
        assert_eq!(
            verified_commit(&repository, &revision, patch).unwrap(),
            commit
        );
        assert_eq!(
            local_git(&repository, &["rev-parse", &format!("{commit}^")]).unwrap(),
            revision
        );
        assert_eq!(
            local_git(&repository, &["show", &format!("{commit}:example.txt")]).unwrap(),
            "new"
        );
        assert_eq!(
            fs::read_to_string(work.join("example.txt")).unwrap(),
            "old\n"
        );
    }
    use serde_json::json;

    #[test]
    fn only_accepts_explicit_https_repository_origins() {
        for valid in [
            "https://git.example.test/team/project.git",
            "https://git.example.test:8443/group/subgroup/project",
        ] {
            assert_eq!(origin(valid), Some(valid));
        }
        for invalid in [
            "http://git.example.test/team/project.git",
            "https://user:token@git.example.test/team/project",
            "https://git.example.test/team/project?token=hidden",
            "https://git.example.test/team/project#revision",
            "https://git.example.test/team/../another/project",
            "https://git.example.test/team/%2e%2e/project",
            "https://git.example.test/team\\group/project",
            "https://git.example.test/project",
            "https://git.example.test/team//project",
            "file:///tmp/project",
        ] {
            assert_eq!(origin(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn matches_managed_credentials_to_exact_origin_without_command_arguments() {
        let url = "https://git.example.test/team/project.git";
        let credential = json!({"repository":url,"username":"worker","token":"fixture-token"});
        assert!(validate_bundle(url, &credential).is_ok());
        let mut malformed_ca = credential.clone();
        malformed_ca["ca_certificate"] = json!("not a certificate");
        assert_eq!(
            validate_bundle(url, &malformed_ca),
            Err("Supply a PEM-encoded CA certificate or CA bundle for Git.")
        );
        assert_eq!(
            authorization(url, &credential).unwrap(),
            format!(
                "Authorization: Basic {}",
                STANDARD.encode("worker:fixture-token")
            )
        );
        assert!(authorization("https://git.example.test/other/project.git", &credential).is_err());
        assert!(
            authorization(
                url,
                &json!({"repository":url,"username":"bad:name","token":"token"})
            )
            .is_err()
        );
        assert!(
            authorization(
                url,
                &json!({"repository":url,"username":"worker","token":"token\n"})
            )
            .is_err()
        );
        let command = git_command(Path::new("."));
        assert!(
            command
                .get_args()
                .all(|argument| !argument.to_string_lossy().contains("credential"))
        );
        assert!(
            command
                .get_envs()
                .any(|(name, value)| name == "GIT_ALLOW_PROTOCOL"
                    && value.is_some_and(|value| value == "https"))
        );
    }

    #[test]
    fn scope_is_a_plain_committed_directory_path() {
        assert!(valid_scope("application/sub-directory.v1"));
        for invalid in [
            "",
            "/",
            "../other",
            "path/.git",
            "path//subdir",
            "path:/other",
        ] {
            assert!(!valid_scope(invalid), "{invalid}");
        }
    }
}
