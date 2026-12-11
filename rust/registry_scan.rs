use std::{
    error::Error, ffi::OsString, fs, net::Ipv4Addr, os::unix::fs::PermissionsExt, path::Path,
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{scanner, secrets};

type Failure = Box<dyn Error + Send + Sync>;
const DEFAULT_PLATFORM: &str = "linux/amd64";
const INVALID_TARGET: &str = "Supply a fully qualified registry image digest and Linux platform.";
const CREDENTIAL_HELPER: &str = "docker-credential-patchrocket-registry";

pub struct Report {
    target: Target,
    evidence: scanner::ScanReport,
}

impl Report {
    pub fn finding_count(&self) -> usize {
        self.evidence.finding_count()
    }
}

struct Target {
    reference: String,
    host: String,
    platform: String,
    repository: Option<String>,
}

struct Credentials {
    username: String,
    token: String,
    ca_certificate: Option<String>,
}

pub fn validate(target: &str, platform: &str) -> Result<(), &'static str> {
    parse_target(target, platform).map(|_| ())
}

pub fn scan(db: &Connection, settings: &Value) -> Result<Report, &'static str> {
    let target = configured_target(settings)?;
    check_repository(db, &target).map_err(|_| "Supply a registered source repository.")?;
    let credentials = credentials(db, &target.host, settings)?;
    let timeout = scanner::timeout(db)
        .map_err(|_| "The Trivy timeout is invalid. Check Scanning Settings.")?;
    scan_with_binary(target, credentials.as_ref(), timeout, Path::new("trivy")).map_err(|error| {
        scanner::execution_issue(
            error.as_ref(),
            "Trivy could not scan and verify the configured registry digest and platform.",
        )
    })
}

pub(crate) fn scan_postgres(
    db: &mut postgres::Client,
    settings: &Value,
) -> Result<Report, &'static str> {
    let target = configured_target(settings)?;
    check_repository_postgres(db, &target).map_err(|_| "Supply a registered source repository.")?;
    let credentials = credentials_postgres(db, &target.host, settings)?;
    let timeout = timeout_postgres(db)?;
    scan_with_binary(target, credentials.as_ref(), timeout, Path::new("trivy")).map_err(|error| {
        scanner::execution_issue(
            error.as_ref(),
            "Trivy could not scan and verify the configured registry digest and platform.",
        )
    })
}

pub(crate) fn timeout_postgres(db: &mut postgres::Client) -> Result<Duration, &'static str> {
    let error = "Check the Trivy timeout in Scanning Settings.";
    let raw: Option<String> = db
        .query_opt("SELECT data FROM operator_settings WHERE id='scanner'", &[])
        .and_then(|row| row.map(|row| row.try_get(0)).transpose())
        .map_err(|_| error)?;
    scanner::configured_timeout(raw.as_deref()).map_err(|_| error)
}

fn credentials_postgres(
    db: &mut postgres::Client,
    host: &str,
    settings: &Value,
) -> Result<Option<Credentials>, &'static str> {
    let db = std::cell::RefCell::new(db);
    credentials_with(
        host,
        settings,
        |key| {
            Ok(db
                .borrow_mut()
                .query_opt("SELECT data FROM operator_settings WHERE id=$1", &[&key])?
                .map(|row| row.try_get(0))
                .transpose()?)
        },
        |reference| secrets::bundle_postgres(&mut **db.borrow_mut(), reference),
    )
}

fn check_repository_postgres(
    db: &mut impl postgres::GenericClient,
    target: &Target,
) -> Result<(), Failure> {
    if let Some(repository) = &target.repository
        && !db
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind='repository')",
                &[&repository],
            )?
            .try_get::<_, bool>(0)?
    {
        return Err("Supply a registered source repository.".into());
    }
    Ok(())
}

pub(crate) fn verify_release_artifact(
    db: &Connection,
    change: &Value,
    revision: &str,
    previous: &Value,
    reference: &Value,
    scanned: bool,
) -> Result<Value, &'static str> {
    verify_release_with(
        change,
        revision,
        previous,
        scanned,
        |host| credentials(db, host, &json!({"credential":reference})),
        || scanner::timeout(db).map_err(|_| "Check the Trivy timeout in Scanning Settings."),
    )
}

pub(crate) fn verify_release_postgres(
    db: &mut postgres::Client,
    change: &Value,
    revision: &str,
    previous: &Value,
    reference: &Value,
    scanned: bool,
) -> Result<Value, &'static str> {
    let db = std::cell::RefCell::new(db);
    verify_release_with(
        change,
        revision,
        previous,
        scanned,
        |host| credentials_postgres(&mut db.borrow_mut(), host, &json!({"credential":reference})),
        || timeout_postgres(&mut db.borrow_mut()),
    )
}

fn verify_release_with(
    change: &Value,
    revision: &str,
    previous: &Value,
    scanned: bool,
    credential: impl FnOnce(&str) -> Result<Option<Credentials>, &'static str>,
    timeout: impl FnOnce() -> Result<Duration, &'static str>,
) -> Result<Value, &'static str> {
    let platform = change["plan"]["platform"].as_str().ok_or(INVALID_TARGET)?;
    let observed = change["observed_image"].as_str().ok_or(INVALID_TARGET)?;
    let host = parse_target(observed, platform)?;
    let repository = observed.split_once('@').ok_or(INVALID_TARGET)?.0;
    if !hex(revision, 40) {
        return Err("Supply a full tracked source commit.");
    }
    let credentials = credential(host)?
        .ok_or("Configure managed pull credentials for the observed registry in Settings.")?;
    let scratch =
        tempfile::tempdir().map_err(|_| "Could not create an isolated registry workspace.")?;
    let variables = auth_environment(scratch.path(), host, Some(&credentials))
        .map_err(|_| "Could not prepare isolated registry credentials.")?;
    let tag = format!("{repository}:{revision}");
    let resolved = resolve_tag(
        scratch.path(),
        &variables,
        &tag,
        repository,
        platform,
        "manifest.json",
    )?;
    confirm_tag_revision(
        scratch.path(),
        &variables,
        &resolved.image,
        platform,
        revision,
        "config.json",
    )?;
    let artifact = resolved.evidence(&tag);
    if previous.is_object()
        && ["image", "tag", "digests"]
            .iter()
            .any(|key| previous[*key] != artifact[*key])
    {
        return Err(
            "The tracked registry artifact changed digest. Review it before restarting tracking.",
        );
    }
    if scanned {
        return Ok(artifact);
    }

    let target = configured_target(&json!({"target":resolved.image,"platform":platform}))?;
    let timeout = timeout()?;
    let raw = scanner::remote_image_raw(
        Path::new("trivy"),
        scratch.path(),
        &resolved.image,
        platform,
        timeout,
        &variables,
    )
    .map_err(|error| {
        scanner::execution_issue(
            error.as_ref(),
            "Trivy could not rescan the release artifact.",
        )
    })?;
    verify_identity(&target, &raw)
        .map_err(|_| "Trivy did not confirm the release digest and platform.")?;
    verify_release_scan(change, &raw)?;
    Ok(artifact)
}

pub(crate) fn recheck_commit_tag(
    db: &Connection,
    approved_tag: &str,
    platform: &str,
    recorded: &Value,
) -> Result<(), &'static str> {
    recheck_commit_tag_with(approved_tag, platform, recorded, |host| {
        credentials(db, host, &Value::Null)
    })
}

pub(crate) fn recheck_commit_tag_postgres(
    db: &mut postgres::Client,
    approved_tag: &str,
    platform: &str,
    recorded: &Value,
) -> Result<(), &'static str> {
    recheck_commit_tag_with(approved_tag, platform, recorded, |host| {
        credentials_postgres(db, host, &Value::Null)
    })
}

fn recheck_commit_tag_with(
    approved_tag: &str,
    platform: &str,
    recorded: &Value,
    credential: impl FnOnce(&str) -> Result<Option<Credentials>, &'static str>,
) -> Result<(), &'static str> {
    let incomplete = "The approved commit tag has incomplete registry evidence. Prepare and approve the patch again.";
    let (repository, revision) =
        crate::iac_preparation::commit_tag(approved_tag).ok_or(incomplete)?;
    let image = recorded["image"].as_str().ok_or(incomplete)?;
    let host = parse_target(image, platform)?;
    if recorded["tag"] != approved_tag
        || image.split_once('@').map(|(repo, _)| repo) != Some(repository)
    {
        return Err(incomplete);
    }
    let credentials = credential(host)?;
    let scratch =
        tempfile::tempdir().map_err(|_| "Could not create an isolated registry workspace.")?;
    let variables = auth_environment(scratch.path(), host, credentials.as_ref())
        .map_err(|_| "Could not prepare isolated registry credentials.")?;
    let artifact = resolve_tag(
        scratch.path(),
        &variables,
        approved_tag,
        repository,
        platform,
        "approved-manifest.json",
    )?;
    let resolved = artifact.evidence(approved_tag);
    if resolved["image"] != image || resolved["digests"] != recorded["digests"] {
        return Err(
            "The approved image tag changed registry digests. Prepare and approve the patch again.",
        );
    }
    confirm_tag_revision(
        scratch.path(),
        &variables,
        image,
        platform,
        revision,
        "approved-config.json",
    )
}

pub(crate) fn assess_commit_tags(
    db: &Connection,
    observed: &str,
    baseline: &str,
    candidate: &str,
    platform: &str,
    finding: &Value,
) -> Result<Value, &'static str> {
    assess_commit_tags_with(
        observed,
        baseline,
        candidate,
        platform,
        finding,
        |host| credentials(db, host, &Value::Null),
        || scanner::timeout(db).map_err(|_| "Check the Trivy timeout in Scanning Settings."),
    )
}

pub(crate) fn assess_commit_tags_postgres(
    db: &mut postgres::Client,
    observed: &str,
    baseline: &str,
    candidate: &str,
    platform: &str,
    finding: &Value,
) -> Result<Value, &'static str> {
    let db = std::cell::RefCell::new(db);
    assess_commit_tags_with(
        observed,
        baseline,
        candidate,
        platform,
        finding,
        |host| credentials_postgres(&mut db.borrow_mut(), host, &Value::Null),
        || timeout_postgres(&mut db.borrow_mut()),
    )
}

fn assess_commit_tags_with(
    observed: &str,
    baseline: &str,
    candidate: &str,
    platform: &str,
    finding: &Value,
    credential: impl FnOnce(&str) -> Result<Option<Credentials>, &'static str>,
    timeout: impl FnOnce() -> Result<Duration, &'static str>,
) -> Result<Value, &'static str> {
    let host = parse_target(observed, platform)?;
    let (repository, observed_digest) = observed.split_once('@').ok_or(INVALID_TARGET)?;
    let (_, baseline_revision) = crate::iac_preparation::commit_tag(baseline)
        .filter(|(source, _)| *source == repository)
        .ok_or("Supply the baseline commit tag from the observed image repository.")?;
    let (_, candidate_revision) = crate::iac_preparation::commit_tag(candidate)
        .filter(|(source, revision)| *source == repository && *revision != baseline_revision)
        .ok_or("Supply a different commit tag from the observed image repository.")?;
    let credentials = credential(host)?;
    let scratch =
        tempfile::tempdir().map_err(|_| "Could not create an isolated registry workspace.")?;
    let variables = auth_environment(scratch.path(), host, credentials.as_ref())
        .map_err(|_| "Could not prepare isolated registry credentials.")?;
    let baseline_artifact = resolve_tag(
        scratch.path(),
        &variables,
        baseline,
        repository,
        platform,
        "baseline-manifest.json",
    )?;
    if baseline_artifact.root_digest != observed_digest
        && baseline_artifact.platform_digest != observed_digest
    {
        return Err("The baseline tag does not resolve to the observed runtime image digest.");
    }
    confirm_tag_revision(
        scratch.path(),
        &variables,
        &baseline_artifact.image,
        platform,
        baseline_revision,
        "baseline-config.json",
    )?;
    let candidate_artifact = resolve_tag(
        scratch.path(),
        &variables,
        candidate,
        repository,
        platform,
        "candidate-manifest.json",
    )?;
    if candidate_artifact.platform_digest == baseline_artifact.platform_digest {
        return Err("The replacement resolved to the platform digest already running.");
    }
    confirm_tag_revision(
        scratch.path(),
        &variables,
        &candidate_artifact.image,
        platform,
        candidate_revision,
        "candidate-config.json",
    )?;
    scan_upstream_artifact(
        scratch.path(),
        &variables,
        &candidate_artifact.image,
        platform,
        finding,
        timeout()?,
    )?;
    let mut baseline_evidence = baseline_artifact.evidence(baseline);
    baseline_evidence["observed_image"] = json!(observed);
    let mut proof = candidate_artifact.evidence(candidate);
    proof["baseline"] = baseline_evidence;
    proof["advisories"] = json!([finding["advisory"]]);
    Ok(proof)
}

pub(crate) fn assess_upstream(
    db: &Connection,
    reference: &str,
    pin: &str,
    platform: &str,
    finding: &Value,
) -> Result<Value, &'static str> {
    assess_upstream_with(
        reference,
        pin,
        platform,
        finding,
        |host| credentials(db, host, &Value::Null),
        || scanner::timeout(db).map_err(|_| "Check the Trivy timeout in Scanning Settings."),
    )
}

pub(crate) fn assess_upstream_postgres(
    db: &mut postgres::Client,
    reference: &str,
    pin: &str,
    platform: &str,
    finding: &Value,
) -> Result<Value, &'static str> {
    let db = std::cell::RefCell::new(db);
    assess_upstream_with(
        reference,
        pin,
        platform,
        finding,
        |host| credentials_postgres(&mut db.borrow_mut(), host, &Value::Null),
        || timeout_postgres(&mut db.borrow_mut()),
    )
}

fn assess_upstream_with(
    reference: &str,
    pin: &str,
    platform: &str,
    finding: &Value,
    credential: impl FnOnce(&str) -> Result<Option<Credentials>, &'static str>,
    timeout: impl FnOnce() -> Result<Duration, &'static str>,
) -> Result<Value, &'static str> {
    let host = parse_target(reference, platform)?;
    let (repository, requested) = reference.split_once('@').ok_or(INVALID_TARGET)?;
    let credentials = credential(host)?;
    let scratch =
        tempfile::tempdir().map_err(|_| "Could not create an isolated registry workspace.")?;
    let variables = auth_environment(scratch.path(), host, credentials.as_ref())
        .map_err(|_| "Could not prepare isolated registry credentials.")?;
    let manifest = inspect_release(
        scratch.path(),
        &variables,
        reference,
        "{{json .Manifest}}",
        "manifest.json",
    )?;
    let (root, digest) = release_manifest(&manifest, platform)?;
    if root != requested {
        return Err(
            "The upstream registry did not confirm the requested image index or manifest digest.",
        );
    }
    let image = format!("{repository}@{digest}");
    scan_upstream_artifact(
        scratch.path(),
        &variables,
        &image,
        platform,
        finding,
        timeout()?,
    )?;
    let artifact = ResolvedArtifact {
        image,
        root_digest: root.into(),
        platform_digest: digest.into(),
    };
    let mut proof = artifact.evidence(pin);
    proof["advisories"] = json!([finding["advisory"]]);
    Ok(proof)
}

fn scan_upstream_artifact(
    scratch: &Path,
    variables: &[(&str, OsString)],
    image: &str,
    platform: &str,
    finding: &Value,
    timeout: Duration,
) -> Result<(), &'static str> {
    let target = configured_target(&json!({"target":image,"platform":platform}))?;
    let raw = scanner::remote_image_raw(
        Path::new("trivy"),
        scratch,
        image,
        platform,
        timeout,
        variables,
    )
    .map_err(|error| {
        scanner::execution_issue(
            error.as_ref(),
            "Trivy could not scan the pinned upstream image.",
        )
    })?;
    verify_identity(&target, &raw)
        .map_err(|_| "Trivy did not confirm the upstream digest and platform.")?;
    verify_upstream_scan(&raw, finding)
}

struct ResolvedArtifact {
    image: String,
    root_digest: String,
    platform_digest: String,
}

impl ResolvedArtifact {
    fn evidence(&self, tag: &str) -> Value {
        let digests = if self.root_digest == self.platform_digest {
            json!([self.root_digest])
        } else {
            json!([self.root_digest, self.platform_digest])
        };
        json!({"image":self.image,"tag":tag,"digests":digests})
    }
}

fn resolve_tag(
    scratch: &Path,
    variables: &[(&str, OsString)],
    tag: &str,
    repository: &str,
    platform: &str,
    output: &str,
) -> Result<ResolvedArtifact, &'static str> {
    let manifest = inspect_release(scratch, variables, tag, "{{json .Manifest}}", output)?;
    let (root, digest) = release_manifest(&manifest, platform)?;
    Ok(ResolvedArtifact {
        image: format!("{repository}@{digest}"),
        root_digest: root.into(),
        platform_digest: digest.into(),
    })
}

fn confirm_tag_revision(
    scratch: &Path,
    variables: &[(&str, OsString)],
    image: &str,
    platform: &str,
    revision: &str,
    output: &str,
) -> Result<(), &'static str> {
    let config = inspect_release(scratch, variables, image, "{{json .Image}}", output)?;
    verify_release_config(&config, platform, revision)
}

fn verify_upstream_scan(raw: &Value, finding: &Value) -> Result<(), &'static str> {
    let invalid = "Trivy returned incomplete analysis for the selected upstream advisory.";
    let advisory = finding["advisory"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(invalid)?;
    let ecosystem = finding["type"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(invalid)?;
    let results = raw["Results"]
        .as_array()
        .filter(|_| raw["SchemaVersion"].as_u64().is_some())
        .ok_or(invalid)?;
    if !results.iter().any(|entry| {
        entry["Type"] == ecosystem
            && matches!(entry["Class"].as_str(), Some("os-pkgs" | "lang-pkgs"))
            && entry["Packages"]
                .as_array()
                .is_some_and(|packages| !packages.is_empty())
    }) {
        return Err(invalid);
    }
    for entry in results {
        let vulnerabilities = &entry["Vulnerabilities"];
        if !vulnerabilities.is_null() && !vulnerabilities.is_array() {
            return Err(invalid);
        }
        for row in vulnerabilities.as_array().into_iter().flatten() {
            let id = row["VulnerabilityID"]
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or(invalid)?;
            if id == advisory {
                return Err("The pinned upstream image still reports the selected advisory.");
            }
        }
    }
    Ok(())
}

fn inspect_release(
    scratch: &Path,
    variables: &[(&str, OsString)],
    reference: &str,
    field: &str,
    output: &str,
) -> Result<Value, &'static str> {
    let path = scratch.join(output);
    scanner::run_with_environment(
        Path::new("docker"),
        scratch,
        &["buildx", "imagetools", "inspect", "--format", field, reference],
        &path,
        Duration::from_secs(45),
        variables,
    )
    .map_err(|error| match error.downcast_ref::<scanner::ExecutionFailure>() {
        Some(scanner::ExecutionFailure::Start(kind)) => crate::deployment::docker_start_issue(
            *kind,
            "Docker CLI could not start on the worker.",
        ),
        Some(scanner::ExecutionFailure::Timeout) => {
            "Docker Buildx timed out while inspecting the tracked artifact. Check registry connectivity."
        }
        None => "Could not inspect the tracked artifact. Check Docker Buildx, registry credentials, and the image reference.",
    })?;
    let reader =
        fs::File::open(path).map_err(|_| "Could not read the registry inspection result.")?;
    serde_json::from_reader(reader)
        .map_err(|_| "Docker Buildx returned invalid registry inspection data.")
}

fn release_manifest<'a>(
    manifest: &'a Value,
    platform: &str,
) -> Result<(&'a str, &'a str), &'static str> {
    let digest = |entry: &'a Value| {
        entry["digest"]
            .as_str()
            .filter(|value| {
                value
                    .strip_prefix("sha256:")
                    .is_some_and(|value| hex(value, 64))
            })
            .ok_or("The registry did not return an immutable image digest.")
    };
    let root = digest(manifest)?;
    let Some(entries) = manifest.get("manifests") else {
        return Ok((root, root));
    };
    let (arch, variant) = platform_parts(platform).ok_or(INVALID_TARGET)?;
    let mut matching = entries
        .as_array()
        .ok_or("The registry returned an invalid image index.")?
        .iter()
        .filter(|entry| {
            let p = &entry["platform"];
            p["os"] == "linux" && p["architecture"] == arch && p["variant"].as_str() == variant
        });
    let entry = matching
        .next()
        .filter(|_| matching.next().is_none())
        .ok_or("The registry did not identify one manifest for the tracked platform.")?;
    Ok((root, digest(entry)?))
}

fn verify_release_config(
    config: &Value,
    platform: &str,
    revision: &str,
) -> Result<(), &'static str> {
    let (arch, variant) = platform_parts(platform).ok_or(INVALID_TARGET)?;
    if config["os"] != "linux"
        || config["architecture"] != arch
        || config["variant"]
            .as_str()
            .is_some_and(|actual| Some(actual) != variant)
    {
        return Err("The registry image platform does not match the observed workload.");
    }
    if config["config"]["Labels"]["org.opencontainers.image.revision"] != revision {
        return Err("The registry image revision label does not match the tracked source commit.");
    }
    Ok(())
}

fn verify_release_scan(change: &Value, raw: &Value) -> Result<(), &'static str> {
    let invalid = "The change has incomplete advisory or package evidence.";
    let package = change["finding"]["package"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(invalid)?;
    let ecosystem = change["finding"]["type"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(invalid)?;
    let selected = change["image_verification"]["advisories"]
        .as_array()
        .filter(|entries| {
            !entries.is_empty()
                && entries
                    .iter()
                    .all(|entry| entry.as_str().is_some_and(|s| !s.is_empty()))
        })
        .ok_or(invalid)?;
    let results = raw["Results"]
        .as_array()
        .filter(|_| raw["SchemaVersion"].as_u64().is_some())
        .ok_or("Trivy returned incomplete analysis for the release image.")?;
    if !results
        .iter()
        .any(|entry| entry["Class"] == "os-pkgs" && entry["Type"] == ecosystem)
        || results.iter().any(|entry| {
            entry["Vulnerabilities"].as_array().is_some_and(|findings| {
                findings.iter().any(|finding| {
                    finding["PkgName"] == package && selected.contains(&finding["VulnerabilityID"])
                })
            })
        })
    {
        return Err("The release rescan did not clear all selected advisories.");
    }
    Ok(())
}

fn configured_target(settings: &Value) -> Result<Target, &'static str> {
    let reference = settings["target"].as_str().ok_or(INVALID_TARGET)?;
    let platform = settings["platform"]
        .as_str()
        .filter(|platform| !platform.is_empty())
        .unwrap_or(DEFAULT_PLATFORM);
    let host = parse_target(reference, platform)?;
    let repository = settings["repository"]
        .as_str()
        .filter(|repository| !repository.is_empty());
    if repository.is_some_and(|repository| !hex(repository, 64)) {
        return Err("Supply a registered source repository.");
    }
    Ok(Target {
        reference: reference.to_owned(),
        platform: platform.to_owned(),
        host: host.to_owned(),
        repository: repository.map(str::to_owned),
    })
}

fn parse_target<'a>(target: &'a str, platform: &str) -> Result<&'a str, &'static str> {
    let (registry, remainder) = target.split_once('/').ok_or(INVALID_TARGET)?;
    let (path, digest) = remainder.rsplit_once("@sha256:").ok_or(INVALID_TARGET)?;
    if target.len() > 1024
        || !valid_registry_host(registry)
        || !path.split('/').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(|byte| identifier(*byte))
                && segment
                    .bytes()
                    .all(|byte| identifier(byte) || matches!(byte, b'.' | b'_' | b'-'))
        })
        || !hex(digest, 64)
        || platform_parts(platform).is_none()
    {
        return Err(INVALID_TARGET);
    }
    Ok(registry)
}

pub(crate) fn credential_host(host: &str) -> bool {
    valid_registry_host(host) && registry_uses_https(host)
}

fn valid_registry_host(registry: &str) -> bool {
    let (host, port) = registry
        .split_once(':')
        .map_or((registry, None), |(host, port)| (host, Some(port)));
    !(host.len() > 253
        || (!host.contains('.') && port.is_none())
        || port.is_some_and(|port| {
            !(1..=5).contains(&port.len())
                || !port.bytes().all(|byte| byte.is_ascii_digit())
                || port.parse::<u16>().ok().filter(|port| *port > 0).is_none()
        })
        || !host.split('.').all(|segment| {
            segment.len() <= 63
                && segment
                    .as_bytes()
                    .first()
                    .is_some_and(|byte| identifier(*byte))
                && segment
                    .as_bytes()
                    .last()
                    .is_some_and(|byte| identifier(*byte))
                && segment.bytes().all(|byte| identifier(byte) || byte == b'-')
        }))
}

pub(crate) fn credential_key(host: &str) -> String {
    let digest = format!("{:x}", Sha256::digest(host));
    format!("registry:{}", &digest[..48])
}

fn identifier(byte: u8) -> bool {
    byte.is_ascii_digit() || byte.is_ascii_lowercase()
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn platform_parts(platform: &str) -> Option<(&str, Option<&str>)> {
    let platform = platform.strip_prefix("linux/")?;
    let (architecture, variant) = platform
        .split_once('/')
        .map_or((platform, None), |(architecture, variant)| {
            (architecture, Some(variant))
        });
    (!architecture.is_empty()
        && architecture.len() <= 30
        && architecture.bytes().all(identifier)
        && variant.is_none_or(|variant| {
            variant.strip_prefix('v').is_some_and(|suffix| {
                (1..=4).contains(&suffix.len()) && suffix.bytes().all(|byte| byte.is_ascii_digit())
            })
        }))
    .then_some((architecture, variant))
}

fn check_repository(db: &Connection, target: &Target) -> Result<(), Failure> {
    if let Some(repository) = &target.repository {
        let exists = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM assets WHERE id = ?1 AND kind = 'repository')",
            [repository],
            |row| row.get::<_, bool>(0),
        )?;
        if !exists {
            return Err("Supply a registered source repository.".into());
        }
    }
    Ok(())
}

fn credentials(
    db: &Connection,
    host: &str,
    settings: &Value,
) -> Result<Option<Credentials>, &'static str> {
    credentials_with(
        host,
        settings,
        |key| {
            Ok(db
                .query_row(
                    "SELECT data FROM operator_settings WHERE id=?1",
                    [key],
                    |row| row.get(0),
                )
                .optional()?)
        },
        |reference| secrets::bundle(db, reference),
    )
}

fn credentials_with(
    host: &str,
    settings: &Value,
    setting: impl FnOnce(&str) -> Result<Option<String>, Failure>,
    bundle: impl FnOnce(&str) -> Result<Value, secrets::Error>,
) -> Result<Option<Credentials>, &'static str> {
    let invalid = "The configured registry credential reference is unavailable.";
    let reference = settings["credential"]
        .as_str()
        .filter(|reference| !reference.is_empty());
    let configured = if reference.is_none() {
        let raw = setting(&credential_key(host)).map_err(|_| invalid)?;
        raw.as_deref()
            .map(serde_json::from_str::<Value>)
            .transpose()
            .map_err(|_| invalid)?
    } else {
        None
    };
    let reference = reference.or_else(|| {
        configured
            .as_ref()
            .and_then(|config| config["reference"].as_str())
    });
    let Some(reference) = reference else {
        return Ok(None);
    };
    if !registry_uses_https(host) {
        return Err("Use a TLS registry hostname for managed pull credentials.");
    }
    let bundle = bundle(reference).map_err(|_| invalid)?;
    exact_credentials(host, &bundle).map(Some)
}

fn registry_uses_https(host: &str) -> bool {
    let host = host.split_once(':').map_or(host, |(host, _)| host);
    // Trivy's registry transport defaults to HTTP for loopback and RFC 1918 addresses.
    // A private DNS name with TLS remains eligible for managed credentials.
    !matches!(host, "localhost" | "127.0.0.1")
        && !host.ends_with(".localhost")
        && host
            .parse::<Ipv4Addr>()
            .ok()
            .is_none_or(|address| !address.is_private() && !address.is_loopback())
}

fn exact_credentials(host: &str, data: &Value) -> Result<Credentials, &'static str> {
    let invalid =
        "The registry credential must identify this exact host and contain a username and token.";
    let valid =
        |value: &str| (1..=4096).contains(&value.len()) && !value.chars().any(char::is_control);
    let username = data["username"]
        .as_str()
        .filter(|value| valid(value) && !value.contains(':'))
        .ok_or(invalid)?;
    let token = data["token"]
        .as_str()
        .filter(|value| valid(value))
        .ok_or(invalid)?;
    if data["host"] != host {
        return Err(invalid);
    }
    Ok(Credentials {
        username: username.to_owned(),
        token: token.to_owned(),
        ca_certificate: registry_ca(data)?.map(str::to_owned),
    })
}

pub(crate) fn registry_ca(bundle: &Value) -> Result<Option<&str>, &'static str> {
    let Some(value) = bundle
        .get("ca_certificate")
        .filter(|value| !value.is_null())
    else {
        return Ok(None);
    };
    let invalid = "Supply a PEM-encoded CA certificate or CA bundle for the registry.";
    let pem = value
        .as_str()
        .filter(|pem| pem.len() <= 65536)
        .ok_or(invalid)?;
    let certificates =
        reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|_| invalid)?;
    if certificates.is_empty() {
        return Err(invalid);
    }
    let mut verifier = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false);
    for certificate in certificates {
        verifier = verifier.add_root_certificate(certificate);
    }
    verifier.build().map_err(|_| invalid)?;
    Ok(Some(pem))
}

pub(crate) fn validate_credentials(host: &str, data: &Value) -> Result<(), &'static str> {
    if !credential_host(host) {
        return Err("Supply the exact registry hostname with TLS.");
    }
    exact_credentials(host, data).map(drop)
}

fn scan_with_binary(
    target: Target,
    credentials: Option<&Credentials>,
    timeout: Duration,
    binary: &Path,
) -> Result<Report, Failure> {
    let scratch = tempfile::Builder::new()
        .prefix("patchrocket-registry-")
        .tempdir()?;
    let paths = auth_environment(scratch.path(), &target.host, credentials)?;
    let raw = scanner::remote_image_raw(
        binary,
        scratch.path(),
        &target.reference,
        &target.platform,
        timeout,
        &paths,
    )?;
    verify_identity(&target, &raw)?;
    let evidence = scanner::remote_image_report(binary, scratch.path(), raw)?;
    Ok(Report { target, evidence })
}

fn auth_environment(
    scratch: &Path,
    host: &str,
    credentials: Option<&Credentials>,
) -> Result<Vec<(&'static str, OsString)>, Failure> {
    let docker_config = scratch.join("docker-config");
    fs::create_dir(&docker_config)?;
    let mut variables = vec![
        ("DOCKER_CONFIG", docker_config.as_os_str().to_owned()),
        ("DOCKER_AUTH_CONFIG", OsString::new()),
        ("REGISTRY_AUTH_FILE", OsString::new()),
        ("GITHUB_TOKEN", OsString::new()),
    ];
    let config = match credentials {
        None => json!({"auths":{}}),
        Some(credentials) => {
            if let Some(pem) = &credentials.ca_certificate {
                let cert_dir = scratch.join("registry-ca");
                fs::create_dir(&cert_dir)?;
                fs::write(cert_dir.join("ca.pem"), pem)?;
                // Both Trivy and the Buildx CLI plugin use Go's system root pool.
                // Extend its existing directory lookup only for this operation.
                let inherited = std::env::var_os("SSL_CERT_DIR")
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| "/etc/ssl/certs:/etc/pki/tls/certs".into());
                let directories = std::env::join_paths(
                    std::env::split_paths(&inherited).chain(std::iter::once(cert_dir)),
                )?;
                variables.push(("SSL_CERT_DIR", directories));
            }
            let server = if matches!(host, "docker.io" | "index.docker.io") {
                "https://index.docker.io/v1/"
            } else {
                host
            };
            let helper = scratch.join(CREDENTIAL_HELPER);
            fs::write(
                &helper,
                r#"#!/bin/sh
[ "$#" = 1 ] && [ "$1" = get ] || exit 1
IFS= read -r server || [ -n "$server" ] || exit 1
[ "$server" = "$PATCHROCKET_REGISTRY_AUTH_SERVER" ] || exit 1
printf '%s\n' "$PATCHROCKET_REGISTRY_AUTH_RECORD"
"#,
            )?;
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o700))?;
            let inherited_path = std::env::var_os("PATH").unwrap_or_default();
            let paths = std::env::join_paths(
                std::iter::once(scratch.to_owned()).chain(std::env::split_paths(&inherited_path)),
            )?;
            let record = json!({"ServerURL":server,"Username":credentials.username,"Secret":credentials.token});
            variables.extend([
                ("PATH", paths),
                ("PATCHROCKET_REGISTRY_AUTH_SERVER", server.into()),
                (
                    "PATCHROCKET_REGISTRY_AUTH_RECORD",
                    record.to_string().into(),
                ),
            ]);
            json!({"auths":{}, "credHelpers":{(server):"patchrocket-registry"}})
        }
    };
    fs::write(docker_config.join("config.json"), config.to_string())?;
    Ok(variables)
}

fn verify_identity(target: &Target, raw: &Value) -> Result<(), Failure> {
    if raw["ArtifactType"] != "container_image"
        || raw["ArtifactName"] != target.reference
        || !raw["Metadata"]["RepoDigests"]
            .as_array()
            .is_some_and(|digests| {
                digests
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|reported| matches_digest(target, reported))
            })
    {
        return Err("Trivy did not report the configured immutable repository digest.".into());
    }
    let (architecture, variant) = platform_parts(&target.platform).ok_or(INVALID_TARGET)?;
    let config = &raw["Metadata"]["ImageConfig"];
    if config["os"] != "linux"
        || config["architecture"] != architecture
        || variant.is_some_and(|variant| {
            config["variant"] != variant
                && !(architecture == "arm64" && variant == "v8" && config["variant"].is_null())
        })
    {
        return Err("Trivy did not analyze the configured Linux image platform.".into());
    }
    Ok(())
}

fn matches_digest(target: &Target, reported: &str) -> bool {
    if target.reference == reported {
        return true;
    }
    if !matches!(target.host.as_str(), "docker.io" | "index.docker.io") {
        return false;
    }
    let expected = target
        .reference
        .split_once('/')
        .map_or("", |(_, repo)| repo);
    let observed = reported
        .strip_prefix("docker.io/")
        .or_else(|| reported.strip_prefix("index.docker.io/"))
        .unwrap_or(reported);
    let expected = expected.strip_prefix("library/").unwrap_or(expected);
    let observed = observed.strip_prefix("library/").unwrap_or(observed);
    expected == observed
}

pub(crate) fn record_observed(
    db: &Transaction<'_>,
    id: &str,
    report: &Report,
    at: &str,
) -> Result<(), Failure> {
    let host = &report.target.host;
    let registry = format!("{:x}", Sha256::digest(format!("registry/{host}")));
    upsert_asset(db, &registry, "registry", host, at, json!({}))?;
    upsert_link(db, &registry, id, "HOSTS", at, "Observed image registry")?;
    db.execute(
        "UPDATE assets SET data=json_set(data,'$.platform',?2,'$.registry_reference',?3) WHERE id=?1 AND kind='image'",
        params![id, report.target.platform, report.target.reference],
    )?;
    scanner::record_image(db, id, &report.evidence, at)
}

pub fn record(db: &Transaction<'_>, report: &Report, at: &str) -> Result<String, Failure> {
    let image = register_target(db, &report.target, at, "ASSOCIATED_SOURCE")?;
    scanner::record_image(db, &image, &report.evidence, at)?;
    crate::kubernetes::discovery::trace::mirror_sqlite(db, &image, &report.target.reference, at)?;
    Ok(image)
}

pub(crate) fn register(
    db: &Transaction<'_>,
    settings: &Value,
    at: &str,
) -> Result<String, Failure> {
    register_target(db, &configured_target(settings)?, at, "BUILT_FROM")
}

fn register_target(
    db: &Transaction<'_>,
    target: &Target,
    at: &str,
    relation: &str,
) -> Result<String, Failure> {
    check_repository(db, target)?;
    let (registry, image) = inventory_ids(target);
    upsert_asset(db, &registry, "registry", &target.host, at, json!({}))?;
    upsert_asset(
        db,
        &image,
        "image",
        &target.reference,
        at,
        json!({
            "digest":target.reference, "registry_reference":target.reference, "platform":target.platform, "origin":"registry",
        }),
    )?;
    upsert_link(db, &registry, &image, "HOSTS", at, "Registry registration")?;
    if let Some(source) = &target.repository {
        upsert_link(db, &image, source, relation, at, "Operator association")?;
    }
    Ok(image)
}

fn inventory_ids(target: &Target) -> (String, String) {
    (
        format!("{:x}", Sha256::digest(format!("registry/{}", target.host))),
        format!(
            "{:x}",
            Sha256::digest(format!("image/{}#{}", target.reference, target.platform))
        ),
    )
}

pub(crate) fn record_observed_postgres(
    db: &mut postgres::Transaction<'_>,
    id: &str,
    raw: &str,
    report: &Report,
    at: &str,
) -> Result<(), Failure> {
    let host = &report.target.host;
    let (registry, _) = inventory_ids(&report.target);
    upsert_asset_postgres(db, &registry, "registry", host, at, json!({}))?;
    upsert_link_postgres(db, &registry, id, "HOSTS", at, "Observed image registry")?;
    let mut data: Value = serde_json::from_str(raw)?;
    let fields = data
        .as_object_mut()
        .ok_or("Observed image data is invalid.")?;
    fields.insert("platform".into(), json!(report.target.platform));
    fields.insert("registry_reference".into(), json!(report.target.reference));
    scanner::record_asset_postgres(db, id, &data.to_string(), None, &report.evidence, at)
}

pub(crate) fn record_postgres(
    db: &mut postgres::Transaction<'_>,
    report: &Report,
    at: &str,
) -> Result<String, Failure> {
    let target = &report.target;
    crate::kubernetes::discovery::trace::lock(db)?;
    let (image, raw) = register_target_postgres(db, target, at, "ASSOCIATED_SOURCE")?;
    scanner::record_asset_postgres(db, &image, &raw, None, &report.evidence, at)?;
    crate::kubernetes::discovery::trace::mirror(db, &image, &target.reference, &raw, at)?;
    Ok(image)
}

pub(crate) fn register_postgres(
    db: &mut postgres::Transaction<'_>,
    settings: &Value,
    at: &str,
) -> Result<String, Failure> {
    let (id, _) = register_target_postgres(db, &configured_target(settings)?, at, "BUILT_FROM")?;
    Ok(id)
}

fn register_target_postgres(
    db: &mut postgres::Transaction<'_>,
    target: &Target,
    at: &str,
    relation: &str,
) -> Result<(String, String), Failure> {
    check_repository_postgres(db, target)?;
    let (registry, image) = inventory_ids(target);
    upsert_asset_postgres(db, &registry, "registry", &target.host, at, json!({}))?;
    let raw = upsert_asset_postgres(
        db,
        &image,
        "image",
        &target.reference,
        at,
        json!({
            "digest":target.reference,"registry_reference":target.reference,"platform":target.platform,"origin":"registry",
        }),
    )?;
    upsert_link_postgres(db, &registry, &image, "HOSTS", at, "Registry registration")?;
    if let Some(repository) = &target.repository {
        upsert_link_postgres(db, &image, repository, relation, at, "Operator association")?;
    }
    Ok((image, raw))
}

pub(crate) fn upsert_asset_postgres(
    db: &mut postgres::Transaction<'_>,
    id: &str,
    kind: &str,
    name: &str,
    at: &str,
    fields: Value,
) -> Result<String, Failure> {
    let row=db.query_opt("INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,
        data=((CASE WHEN assets.data::jsonb='[]'::jsonb THEN '{}'::jsonb ELSE assets.data::jsonb END) || excluded.data::jsonb)::text
        WHERE assets.kind=excluded.kind AND (jsonb_typeof(assets.data::jsonb)='object' OR assets.data::jsonb='[]'::jsonb)
        RETURNING data",&[&id,&kind,&name,&at,&fields.to_string()])?;
    row.ok_or("A registry asset ID conflicts with existing or invalid inventory.".into())
        .and_then(|row| Ok(row.try_get(0)?))
}

fn upsert_link_postgres(
    db: &mut postgres::Transaction<'_>,
    source: &str,
    target: &str,
    kind: &str,
    at: &str,
    discovery: &str,
) -> Result<(), Failure> {
    db.execute("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT(source_id,target_id,kind) DO UPDATE SET observed_at=excluded.observed_at,discovery=excluded.discovery",
        &[&source,&target,&kind,&at,&discovery])?;
    Ok(())
}

pub(crate) fn upsert_asset(
    db: &Connection,
    id: &str,
    kind: &str,
    name: &str,
    at: &str,
    fields: Value,
) -> Result<(), Failure> {
    let existing = db
        .query_row(
            "SELECT data FROM assets WHERE id = ?1 AND kind = ?2",
            params![id, kind],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let mut data = existing
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    // PHP has historically serialized an empty associative record as [].
    if data.as_array().is_some_and(Vec::is_empty) {
        data = json!({});
    }
    let data_fields = data
        .as_object_mut()
        .ok_or("Registry asset data is invalid.")?;
    data_fields.extend(
        fields
            .as_object()
            .ok_or("Registry asset fields are invalid.")?
            .clone(),
    );
    let changed = db.execute(
        "INSERT INTO assets (id,kind,name,observed_at,data) VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,data=excluded.data
         WHERE assets.kind=excluded.kind",
        params![id, kind, name, at, data.to_string()],
    )?;
    if changed != 1 {
        return Err("A registry asset ID conflicts with existing inventory.".into());
    }
    Ok(())
}

fn upsert_link(
    db: &Connection,
    source: &str,
    target: &str,
    kind: &str,
    at: &str,
    discovery: &str,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO asset_links (source_id,target_id,kind,observed_at,discovery) VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(source_id,target_id,kind) DO UPDATE SET observed_at=excluded.observed_at,discovery=excluded.discovery",
        params![source, target, kind, at, discovery],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_tag_recheck_rejects_mismatched_evidence_before_resolving_credentials() {
        let tag = format!("registry.example/team/app:{}", "a".repeat(40));
        let wrong_tag = format!("registry.example/team/app:{}", "b".repeat(40));
        let wrong_image = format!("other.example/team/app@sha256:{}", "c".repeat(64));
        for evidence in [
            json!({"tag":wrong_tag,"image":reference()}),
            json!({"tag":tag,"image":wrong_image}),
        ] {
            let result = recheck_commit_tag_with(&tag, "linux/amd64", &evidence, |_| {
                panic!("Invalid approval evidence must not resolve credentials.")
            });
            assert!(result.unwrap_err().contains("incomplete registry evidence"));
        }
    }

    #[test]
    fn commit_tags_hold_cross_repository_or_unchanged_pins_before_registry_access() {
        let observed = reference();
        let revision = "a".repeat(40);
        let baseline = format!("registry.example/team/app:{revision}");
        let other = format!("other.example/team/app:{}", "b".repeat(40));
        for (old, new, expected) in [
            (
                other.as_str(),
                baseline.as_str(),
                "Supply the baseline commit tag from the observed image repository.",
            ),
            (
                baseline.as_str(),
                other.as_str(),
                "Supply a different commit tag from the observed image repository.",
            ),
            (
                baseline.as_str(),
                baseline.as_str(),
                "Supply a different commit tag from the observed image repository.",
            ),
        ] {
            assert_eq!(
                assess_commit_tags_with(
                    &observed,
                    old,
                    new,
                    "linux/amd64",
                    &Value::Null,
                    |_| panic!("Invalid tag pairs must not resolve credentials."),
                    || panic!("Invalid tag pairs must not inspect scanner settings."),
                ),
                Err(expected),
            );
        }
    }

    #[test]
    fn release_requires_one_matching_manifest_exact_revision_and_clean_scan() {
        let root = format!("sha256:{}", "a".repeat(64));
        let digest = format!("sha256:{}", "b".repeat(64));
        let entry = json!({"digest":digest,"platform":{"os":"linux","architecture":"amd64"}});
        let mut manifest = json!({"digest":root,"manifests":[entry]});
        assert_eq!(
            release_manifest(&manifest, "linux/amd64").unwrap(),
            (root.as_str(), digest.as_str())
        );
        assert!(release_manifest(&manifest, "linux/arm64").is_err());
        manifest["manifests"].as_array_mut().unwrap().push(entry);
        assert!(release_manifest(&manifest, "linux/amd64").is_err());
        let revision = "c".repeat(40);
        let config = json!({"os":"linux","architecture":"amd64","config":{"Labels":{"org.opencontainers.image.revision":revision}}});
        assert!(verify_release_config(&config, "linux/amd64", &revision).is_ok());
        assert!(verify_release_config(&config, "linux/amd64", &"d".repeat(40)).is_err());
        let change = json!({"finding":{"package":"fixture","type":"alpine"},"image_verification":{"advisories":["CVE-fixture"]}});
        let mut scan = json!({"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Type":"alpine","Vulnerabilities":[]} ]});
        assert!(verify_release_scan(&change, &scan).is_ok());
        scan["Results"][0]["Vulnerabilities"] =
            json!([{"PkgName":"fixture","VulnerabilityID":"CVE-fixture"}]);
        assert!(verify_release_scan(&change, &scan).is_err());
        scan["Results"] = json!([]);
        assert!(verify_release_scan(&change, &scan).is_err());
    }
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    fn reference() -> String {
        format!("registry.example/team/app@sha256:{}", "a".repeat(64))
    }

    fn image_report(reference: &str, digest: &str) -> Value {
        json!({
            "SchemaVersion":2, "ArtifactName":reference,"ArtifactType":"container_image",
            "Metadata":{"RepoDigests":[digest],"ImageConfig":{"os":"linux","architecture":"amd64"}}
        })
    }

    #[test]
    fn rejects_mutable_or_ambiguous_references_and_checks_digest_platform() {
        let reference = reference();
        assert!(validate(&reference, "linux/amd64").is_ok());
        assert!(validate(&reference, "linux/arm64/v8").is_ok());
        for invalid in [
            "registry.example/team/app:latest".to_owned(),
            reference.replace("registry.example", "https://registry.example"),
            reference.replace("registry.example", "registry.example:+443"),
            reference.replace("team/app", "team/../app"),
            reference.replace("registry.example", "registry"),
            reference.replace("team/app", "team//app"),
        ] {
            assert!(validate(&invalid, "linux/amd64").is_err(), "{invalid}");
        }
        assert!(validate(&reference, "windows/amd64").is_err());

        let target = configured_target(&json!({"target":reference})).unwrap();
        let correct = image_report(&reference, &reference);
        assert!(verify_identity(&target, &correct).is_ok());
        let mut incorrect = correct.clone();
        incorrect["Metadata"]["RepoDigests"][0] =
            json!(reference.replace("team/app", "another/app"));
        assert!(verify_identity(&target, &incorrect).is_err());
        let mut incorrect = correct.clone();
        incorrect["Metadata"]["ImageConfig"]["architecture"] = json!("arm64");
        assert!(verify_identity(&target, &incorrect).is_err());
        let mut incorrect = correct;
        incorrect["ArtifactName"] = json!("registry.example/team/app:latest");
        assert!(verify_identity(&target, &incorrect).is_err());
    }

    #[test]
    fn docker_hub_normalization_preserves_repository_and_digest() {
        let reference = format!("docker.io/library/alpine@sha256:{}", "a".repeat(64));
        let target = configured_target(&json!({"target":reference})).unwrap();
        let alias = reference.replace("docker.io/library/", "");
        let report = image_report(&reference, &alias);
        assert!(verify_identity(&target, &report).is_ok());
        let wrong = alias.replace("alpine", "untrusted/alpine");
        assert!(verify_identity(&target, &image_report(&reference, &wrong)).is_err());
    }

    #[test]
    fn supplies_credentials_only_to_the_scoped_registry_helper() {
        let scratch = tempfile::tempdir().unwrap();
        let bundle =
            json!({"host":"registry.example","username":"fixture","token":"only-current-host"});
        assert!(exact_credentials("other.example", &bundle).is_err());
        assert!(!registry_uses_https("10.2.3.4:5000"));
        assert!(!registry_uses_https("worker.localhost:5000"));
        assert!(registry_uses_https("registry.corporate.lan:5443"));
        let credentials = exact_credentials("registry.example", &bundle).unwrap();
        let environment =
            auth_environment(scratch.path(), "registry.example", Some(&credentials)).unwrap();
        for entry in ["docker-config/config.json", CREDENTIAL_HELPER] {
            let contents = fs::read_to_string(scratch.path().join(entry)).unwrap();
            assert!(!contents.contains("only-current-host"));
        }
        let call = |host: &str| {
            let mut helper = Command::new(scratch.path().join(CREDENTIAL_HELPER))
                .arg("get")
                .envs(environment.iter().map(|(key, value)| (*key, value)))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            helper
                .stdin
                .take()
                .unwrap()
                .write_all(host.as_bytes())
                .unwrap();
            helper.wait_with_output().unwrap()
        };
        let rejected = call("other.example");
        assert!(!rejected.status.success());
        assert!(rejected.stdout.is_empty());
        let result = call("registry.example");
        assert!(result.status.success());
        let returned: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(returned["Secret"], "only-current-host");
    }

    #[test]
    fn validates_optional_registry_ca_before_using_the_credential() {
        let host = "registry.example:5443";
        let mut bundle = json!({"host":host,"username":"fixture","token":"only-current-host"});
        assert!(validate_credentials(host, &bundle).is_ok());
        for invalid in [
            json!(1),
            json!("not a certificate"),
            json!("-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----"),
            json!("x".repeat(65_537)),
        ] {
            bundle["ca_certificate"] = invalid;
            assert_eq!(
                validate_credentials(host, &bundle),
                Err("Supply a PEM-encoded CA certificate or CA bundle for the registry.")
            );
        }
    }

    #[test]
    fn scans_only_remote_source_and_records_existing_registry_asset_keys() {
        let scratch = tempfile::tempdir().unwrap();
        let trivy = scratch.path().join("trivy");
        fs::write(&trivy, r#"#!/bin/sh
set -eu
[ "$1" = --config ]
case "$3" in
  image)
    [ "$4" = --image-src ] && [ "$5" = remote ]
    [ "$6" = --platform ] && [ "$7" = linux/amd64 ]
    [ "$8" = --cache-backend ] && [ "$9" = memory ]
    [ -f "$DOCKER_CONFIG/config.json" ]
    for reference do :; done
    printf '{"SchemaVersion":2,"ArtifactType":"container_image","ArtifactName":"%s","Metadata":{"RepoDigests":["%s"],"ImageConfig":{"os":"linux","architecture":"amd64"}},"Results":[{"Target":"alpine","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-fixture","PkgName":"fixture","InstalledVersion":"1.0"}]}]}' "$reference" "$reference"
    ;;
  convert)
    [ -f scan-report.json ]
    printf '{"bomFormat":"CycloneDX","components":[]}'
    ;;
  *) exit 1 ;;
esac
"#).unwrap();
        fs::set_permissions(&trivy, fs::Permissions::from_mode(0o700)).unwrap();
        let reference = reference();
        let repository = "b".repeat(64);
        let target =
            configured_target(&json!({"target":reference,"repository":repository})).unwrap();
        let report = scan_with_binary(target, None, Duration::from_secs(30), &trivy).unwrap();
        assert_eq!(report.finding_count(), 1);
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let expected = format!(
            "{:x}",
            Sha256::digest(format!("image/{reference}#linux/amd64"))
        );
        db.execute(
            "INSERT INTO assets VALUES (?1,'repository','source','before','{}')",
            [&repository],
        )
        .unwrap();
        db.execute(
            "INSERT INTO assets VALUES (?1,'image','image','before','{\"label\":\"preserved\"}')",
            [&expected],
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        let id = record(&tx, &report, "now").unwrap();
        tx.commit().unwrap();
        assert_eq!(id, expected);
        let (asset, checks): (String, i64) = db.query_row(
            "SELECT data, (SELECT count(*) FROM findings WHERE asset_id=?1 AND active=1) FROM assets WHERE id=?1",
            [&id], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        let asset: Value = serde_json::from_str(&asset).unwrap();
        assert_eq!(checks, 1);
        assert_eq!(asset["label"], "preserved");
        assert_eq!(asset["digest"], reference);
        assert_eq!(asset["scan_outcome"], "complete");
        assert_eq!(asset["sbom"]["bomFormat"], "CycloneDX");
        let links = db.query_row("SELECT count(*) FROM asset_links WHERE (kind='HOSTS' AND target_id=?1) OR (kind='ASSOCIATED_SOURCE' AND source_id=?1 AND target_id=?2)",
            params![id, repository], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(links, 2);
    }
}
