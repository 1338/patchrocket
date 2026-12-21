use std::{
    collections::BTreeMap,
    error::Error,
    ffi::OsString,
    fmt::Write,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SOURCE: &str = "Trivy";
const MAX_INPUT: usize = 16_000_000;
const MAX_OUTPUT: u64 = 128 * 1024 * 1024;
const PROFILES: [(&str, [&str; 2]); 3] = [
    ("composer", ["composer.json", "composer.lock"]),
    ("npm", ["package.json", "package-lock.json"]),
    ("gomod", ["go.sum", "go.mod"]),
];
type ScanResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub(crate) const TRIVY_MISSING: &str =
    "Trivy could not be found on the worker. Install Trivy and check the worker PATH.";
pub(crate) const TRIVY_TIMEOUT: &str =
    "Trivy exceeded the configured scan timeout. Review the timeout in Settings.";

#[derive(Debug)]
pub(crate) enum ExecutionFailure {
    Start(io::ErrorKind),
    Timeout,
}

impl ExecutionFailure {
    fn message(&self) -> &'static str {
        match self {
            Self::Start(io::ErrorKind::NotFound) => TRIVY_MISSING,
            Self::Start(io::ErrorKind::PermissionDenied) => {
                "The worker cannot execute Trivy. Check executable permissions on the worker."
            }
            Self::Start(_) => "The worker could not start Trivy. Check the worker installation.",
            Self::Timeout => TRIVY_TIMEOUT,
        }
    }
}

impl std::fmt::Display for ExecutionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl Error for ExecutionFailure {}

pub(crate) fn execution_issue(
    error: &(dyn Error + 'static),
    fallback: &'static str,
) -> &'static str {
    error
        .downcast_ref::<ExecutionFailure>()
        .map_or(fallback, ExecutionFailure::message)
}

pub(crate) const REPOSITORY_SCAN_FAILURE: &str = "The scanner could not complete this repository scan. Check Trivy, its vulnerability database and the configured timeout.";

pub struct ScanReport {
    source: &'static str,
    findings: Vec<Finding>,
    sbom: Value,
}

impl ScanReport {
    pub(crate) fn source(&self) -> &'static str {
        self.source
    }
    pub fn finding_count(&self) -> usize {
        self.findings.len()
    }
    pub fn contains_advisory(&self, advisory: &str, package: &str) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.advisory == advisory && finding.package == package)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn image_report_must_cover_the_inspected_image_and_dependency() {
        let mut report = json!({
            "ArtifactType": "container_image", "Metadata":{"ImageID":"digest"},
            "Results":[{"Target":"app/composer.lock","Type":"composer",
                "Packages":[{"Name":"project/package","Version":"2.0"}]}]
        });
        assert!(
            require_image_analysis(
                &report,
                "digest",
                "composer",
                Some("/app/composer.lock"),
                "project/package"
            )
            .is_ok()
        );
        assert!(
            require_image_analysis(
                &report,
                "other",
                "composer",
                Some("/app/composer.lock"),
                "project/package"
            )
            .is_err()
        );
        assert!(
            require_image_analysis(
                &report,
                "digest",
                "composer",
                Some("/other/composer.lock"),
                "project/package"
            )
            .is_err()
        );
        report["Results"][0]["Packages"] = json!([]);
        assert!(
            require_image_analysis(
                &report,
                "digest",
                "composer",
                Some("/app/composer.lock"),
                "project/package"
            )
            .is_err()
        );
    }

    #[test]
    fn runs_trivy_on_supplied_dependency_files_and_converts_report() {
        let helper = Scratch::create().unwrap();
        let binary = helper.path.join("trivy");
        fs::write(&binary, r#"#!/bin/sh
set -eu
[ "$1" = --config ]
[ "$2" = trivy.yaml ]
case "$3" in
    fs)
        [ "$(cat scan-input/composer.lock)" = committed ]
        [ "$(ls -A scan-input | wc -l)" = 2 ]
        printf '%s' '{"SchemaVersion":2,"Results":[{"Target":"composer.lock","Type":"composer","Vulnerabilities":[{"VulnerabilityID":"CVE-fixture","PkgName":"vendor/package","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"high","CVSS":{"test":{"V3Score":8.7}}}]}]}'
        ;;
    convert)
        [ -s scan-report.json ]
        printf '%s' '{"bomFormat":"CycloneDX","components":[]}'
        ;;
    *) exit 1 ;;
esac
"#).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        let files = BTreeMap::from([
            ("composer.json", b"{}".to_vec()),
            ("composer.lock", b"committed".to_vec()),
            ("unrelated.txt", b"must not be staged".to_vec()),
        ]);
        let report = scan_project_with_binary(&files, Duration::from_secs(30), &binary).unwrap();
        assert_eq!(report.finding_count(), 1);
        assert_eq!(report.findings[0].severity, "HIGH");
        assert_eq!(report.findings[0].cvss, Some(8.7));
        assert_eq!(report.sbom["bomFormat"], "CycloneDX");
    }

    #[test]
    fn rejects_partial_lockfile_analysis() {
        let report =
            json!({"SchemaVersion": 2, "Results": [{"Target": "go.mod", "Type": "gomod"}]});
        assert!(
            normalize(
                &report,
                &[("gomod", "go.mod"), ("npm", "package-lock.json")]
            )
            .is_err()
        );
    }

    #[test]
    fn preserves_legacy_finding_ids_and_updates_only_the_scanner_source() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute("INSERT INTO assets VALUES ('asset', 'repository', 'Test', 'before', '{\"path\":\"/repo\"}')", []).unwrap();
        db.execute("INSERT INTO findings VALUES ('earlier', 'asset', 'Trivy', 'before', 1, '{}'), ('other', 'asset', 'Other scanner', 'before', 1, '{}')", []).unwrap();
        let report = ScanReport {
            source: SOURCE,
            findings: normalize(&json!({"SchemaVersion":2,"Results":[{
                "Target":"composer.lock","Type":"composer","Vulnerabilities":[{
                    "VulnerabilityID":"CVE-fixture","PkgName":"vendor/ñ","InstalledVersion":"1.0"
                }]
            }]}), &[("composer", "composer.lock")]).unwrap(),
            sbom: json!({"bomFormat":"CycloneDX"}),
        };
        let transaction = db.transaction().unwrap();
        record(&transaction, "asset", "revision", &report, "now").unwrap();
        transaction.commit().unwrap();
        let existing_identity =
            br#"["asset","Trivy","CVE-fixture","vendor/\u00f1","composer.lock"]"#;
        let expected = format!("{:x}", Sha256::digest(existing_identity));
        let id: String = db
            .query_row(
                "SELECT id FROM findings WHERE source = 'Trivy' AND active = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(id, expected);
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM findings WHERE id = 'other' AND active = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        let persisted: String = db
            .query_row("SELECT data FROM assets WHERE id = 'asset'", [], |row| {
                row.get(0)
            })
            .unwrap();
        let persisted: Value = serde_json::from_str(&persisted).unwrap();
        assert_eq!(persisted["path"], "/repo");
        assert_eq!(persisted["revision"], "revision");
        assert_eq!(persisted["sbom"], report.sbom);
        assert_eq!(persisted["scan_outcome"], "complete");
        assert_eq!(persisted["scan_attempted_at"], "now");
    }
}

#[derive(Serialize)]
struct Finding {
    advisory: String,
    package: String,
    version: String,
    fixed: String,
    severity: String,
    title: String,
    target: String,
    #[serde(rename = "type")]
    ecosystem: String,
    url: Option<String>,
    cvss: Option<f64>,
}

pub fn timeout(db: &Connection) -> ScanResult<Duration> {
    let raw = db
        .query_row(
            "SELECT data FROM operator_settings WHERE id = 'scanner'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    configured_timeout(raw.as_deref())
}

pub(crate) fn configured_timeout(raw: Option<&str>) -> ScanResult<Duration> {
    let value: Option<Value> = raw.map(serde_json::from_str).transpose()?;
    let seconds = value
        .as_ref()
        .and_then(|value| value["timeout"].as_u64())
        .unwrap_or(180);
    if !(30..=900).contains(&seconds) {
        return Err("Choose a Trivy timeout between 30 and 900 seconds.".into());
    }
    Ok(Duration::from_secs(seconds))
}

pub fn scan_project(files: &BTreeMap<&str, Vec<u8>>, timeout: Duration) -> ScanResult<ScanReport> {
    scan_project_with_binary(files, timeout, Path::new("trivy"))
}

fn scan_project_with_binary(
    files: &BTreeMap<&str, Vec<u8>>,
    timeout: Duration,
    binary: &Path,
) -> ScanResult<ScanReport> {
    let scratch = Scratch::create()?;
    let input = scratch.path.join("scan-input");
    fs::create_dir(&input)?;
    let mut expected = Vec::new();
    for (profile, names) in PROFILES {
        let lockfile = match profile {
            "gomod" => "go.sum",
            _ => names[1],
        };
        if !files.contains_key(lockfile) {
            continue;
        }
        for name in names {
            let bytes = files
                .get(name)
                .ok_or("A committed manifest is missing for a dependency lockfile.")?;
            if bytes.len() > MAX_INPUT {
                return Err(
                    "A dependency manifest or lockfile exceeds the scanner input limit.".into(),
                );
            }
            fs::write(input.join(name), bytes)?;
        }
        expected.push((profile, names[1]));
    }
    if expected.is_empty() {
        return Err("The repository has no supported dependency lockfile.".into());
    }

    fs::write(scratch.path.join("trivy.yaml"), "{}\n")?;
    fs::write(scratch.path.join("trivy.ignore"), "")?;
    let timeout_arg = format!("{}s", timeout.as_secs());
    let report_path = scratch.path.join("scan-report.json");
    run(
        binary,
        &scratch.path,
        &[
            "--config",
            "trivy.yaml",
            "fs",
            "--no-progress",
            "--ignorefile",
            "trivy.ignore",
            "--offline-scan",
            "--timeout",
            &timeout_arg,
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--exit-code",
            "0",
            "--",
            "scan-input",
        ],
        &report_path,
        timeout + Duration::from_secs(10),
    )?;
    let raw: Value = serde_json::from_reader(File::open(&report_path)?)?;
    let findings = normalize(&raw, &expected)?;
    let sbom = convert(binary, &scratch.path)?;
    Ok(ScanReport {
        source: SOURCE,
        findings,
        sbom,
    })
}

#[derive(Debug)]
pub(crate) struct MissingLinuxPackageEvidence;

impl MissingLinuxPackageEvidence {
    pub(crate) const MESSAGE: &str =
        "Trivy returned no analyzed packages for the expected Linux distribution.";
}

impl std::fmt::Display for MissingLinuxPackageEvidence {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(Self::MESSAGE)
    }
}

impl Error for MissingLinuxPackageEvidence {}

pub(crate) fn uses_sqlite_rpm(family: &str) -> bool {
    matches!(family, "rocky" | "alma" | "redhat")
}

pub(crate) fn scan_linux_packages(
    os_release: &[u8],
    package_status: &[u8],
    family: &str,
    release: &str,
    timeout: Duration,
) -> ScanResult<ScanReport> {
    let binary = Path::new("trivy");
    let scratch = Scratch::create()?;
    fs::create_dir_all(scratch.path.join("rootfs/etc"))?;
    let database = match family {
        "debian" | "ubuntu" => "var/lib/dpkg/status",
        "alpine" => "lib/apk/db/installed",
        family if uses_sqlite_rpm(family) => "var/lib/rpm/rpmdb.sqlite",
        _ => return Err("Unsupported Linux package database.".into()),
    };
    let database = scratch.path.join("rootfs").join(database);
    fs::create_dir_all(database.parent().expect("package database has a parent"))?;
    fs::write(scratch.path.join("rootfs/etc/os-release"), os_release)?;
    fs::write(database, package_status)?;
    fs::write(scratch.path.join("trivy.yaml"), "{}\n")?;
    fs::write(scratch.path.join("trivy.ignore"), "")?;
    let timeout_arg = format!("{}s", timeout.as_secs());
    let distro = format!("{family}/{release}");
    let report_path = scratch.path.join("scan-report.json");
    run(
        binary,
        &scratch.path,
        &[
            "--config",
            "trivy.yaml",
            "rootfs",
            "--distro",
            &distro,
            "--no-progress",
            "--ignorefile",
            "trivy.ignore",
            "--offline-scan",
            "--timeout",
            &timeout_arg,
            "--scanners",
            "vuln",
            "--pkg-types",
            "os",
            "--list-all-pkgs",
            "--format",
            "json",
            "--exit-code",
            "0",
            "--",
            "rootfs",
        ],
        &report_path,
        timeout + Duration::from_secs(10),
    )?;
    let raw: Value = serde_json::from_reader(File::open(&report_path)?)?;
    if !raw["Results"].as_array().is_some_and(|targets| {
        targets.iter().any(|target| {
            target["Class"] == "os-pkgs"
                && target["Type"] == family
                && required_str(target, "Target").is_ok()
                && target["Packages"].as_array().is_some_and(|packages| {
                    packages.iter().any(|package| {
                        ["Name", "Version"].iter().all(|field| {
                            package[*field]
                                .as_str()
                                .is_some_and(|value| !value.is_empty())
                        })
                    })
                })
        })
    }) {
        return Err(MissingLinuxPackageEvidence.into());
    }
    let findings = normalize(&raw, &[])?;
    let sbom = convert(binary, &scratch.path)?;
    Ok(ScanReport {
        source: SOURCE,
        findings,
        sbom,
    })
}

pub(crate) fn scan_image(
    image: &str,
    socket: &str,
    timeout: Duration,
    ecosystem: &str,
    lock_path: Option<&str>,
    package: &str,
) -> ScanResult<ScanReport> {
    scan_docker_image(
        image,
        socket,
        timeout,
        Some((ecosystem, lock_path, package)),
    )
}

pub(crate) fn scan_docker_image(
    image: &str,
    socket: &str,
    timeout: Duration,
    dependency: Option<(&str, Option<&str>, &str)>,
) -> ScanResult<ScanReport> {
    let binary = Path::new("trivy");
    let scratch = Scratch::create()?;
    fs::write(scratch.path.join("trivy.yaml"), "{}\n")?;
    fs::write(scratch.path.join("trivy.ignore"), "")?;
    let report_path = scratch.path.join("scan-report.json");
    run(
        binary,
        &scratch.path,
        &[
            "--config",
            "trivy.yaml",
            "image",
            "--image-src",
            "docker",
            "--docker-host",
            socket,
            "--no-progress",
            "--ignorefile",
            "trivy.ignore",
            "--offline-scan",
            "--timeout",
            &format!("{}s", timeout.as_secs()),
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--list-all-pkgs",
            "--exit-code",
            "0",
            "--",
            image,
        ],
        &report_path,
        timeout + Duration::from_secs(10),
    )?;
    let raw: Value = serde_json::from_reader(File::open(&report_path)?)?;
    if let Some((ecosystem, lock_path, package)) = dependency {
        require_image_analysis(&raw, image, ecosystem, lock_path, package)?;
    } else if raw["ArtifactType"] != "container_image"
        || raw["Metadata"]["ImageID"] != image
        || raw["Results"].as_array().is_none_or(Vec::is_empty)
    {
        return Err("Trivy did not confirm the requested local image and scan targets.".into());
    }
    let findings = normalize(&raw, &[])?;
    let sbom = convert(binary, &scratch.path)?;
    Ok(ScanReport {
        source: SOURCE,
        findings,
        sbom,
    })
}

pub(crate) fn remote_image_raw(
    binary: &Path,
    scratch: &Path,
    reference: &str,
    platform: &str,
    timeout: Duration,
    variables: &[(&str, OsString)],
) -> ScanResult<Value> {
    fs::write(scratch.join("trivy.yaml"), "{}\n")?;
    fs::write(scratch.join("trivy.ignore"), "")?;
    let report_path = scratch.join("scan-report.json");
    run_with_environment(
        binary,
        scratch,
        &[
            "--config",
            "trivy.yaml",
            "image",
            "--image-src",
            "remote",
            "--platform",
            platform,
            "--cache-backend",
            "memory",
            "--no-progress",
            "--ignorefile",
            "trivy.ignore",
            "--offline-scan",
            "--timeout",
            &format!("{}s", timeout.as_secs()),
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--list-all-pkgs",
            "--exit-code",
            "0",
            "--",
            reference,
        ],
        &report_path,
        timeout + Duration::from_secs(10),
        variables,
    )?;
    Ok(serde_json::from_reader(File::open(report_path)?)?)
}

pub(crate) fn remote_image_report(
    binary: &Path,
    scratch: &Path,
    mut raw: Value,
) -> ScanResult<ScanReport> {
    // Trivy omits the Results array when a valid image has no package targets.
    if raw.get("Results").is_none_or(Value::is_null) {
        raw["Results"] = json!([]);
    }
    let findings = normalize(&raw, &[])?;
    let sbom = convert(binary, scratch)?;
    Ok(ScanReport {
        source: SOURCE,
        findings,
        sbom,
    })
}

fn require_image_analysis(
    raw: &Value,
    image: &str,
    ecosystem: &str,
    lock_path: Option<&str>,
    package: &str,
) -> ScanResult<()> {
    if raw["ArtifactType"] != "container_image" || raw["Metadata"]["ImageID"] != image {
        return Err("Trivy did not report the inspected Docker image digest.".into());
    }
    let scanned_file = |target: &Value| {
        lock_path.is_some_and(|path| {
            target["Target"].as_str().is_some_and(|target| {
                target.trim_start_matches('/').trim_start_matches("./")
                    == path.trim_start_matches('/')
            })
        })
    };
    let analyzed = raw["Results"].as_array().is_some_and(|results| {
        results.iter().any(|target| {
            let ecosystem_matches = match ecosystem {
                "composer" => target["Type"] == "composer" && scanned_file(target),
                "gomod" => target["Class"] == "lang-pkgs" && target["Type"] == "gobinary",
                "npm" => {
                    (target["Type"] == "npm" && scanned_file(target))
                        || (target["Class"] == "lang-pkgs" && target["Type"] == "node-pkg")
                }
                _ => {
                    lock_path.is_none()
                        && target["Class"] == "os-pkgs"
                        && target["Type"] == ecosystem
                }
            };
            ecosystem_matches
                && target["Packages"].as_array().is_some_and(|packages| {
                    packages.iter().any(|entry| {
                        entry["Name"] == package
                            && entry["Version"]
                                .as_str()
                                .is_some_and(|version| !version.is_empty())
                    })
                })
        })
    });
    if !analyzed {
        return Err(
            "Trivy did not analyze the approved dependency in the replacement image.".into(),
        );
    }
    Ok(())
}

fn convert(binary: &Path, scratch: &Path) -> ScanResult<Value> {
    let sbom_path = scratch.join("sbom.json");
    run(
        binary,
        scratch,
        &[
            "--config",
            "trivy.yaml",
            "convert",
            "--format",
            "cyclonedx",
            "--",
            "scan-report.json",
        ],
        &sbom_path,
        Duration::from_secs(180),
    )?;
    let sbom: Value = serde_json::from_reader(File::open(sbom_path)?)?;
    if sbom["bomFormat"] != "CycloneDX" {
        return Err("Trivy returned an unrecognized CycloneDX report.".into());
    }
    Ok(sbom)
}

fn normalize(raw: &Value, expected: &[(&str, &str)]) -> ScanResult<Vec<Finding>> {
    if raw["SchemaVersion"].as_u64().is_none() {
        return Err("Trivy returned an unrecognized vulnerability report.".into());
    }
    let results = raw["Results"]
        .as_array()
        .ok_or("Trivy returned no analyzed targets.")?;
    for (profile, filename) in expected {
        if !results.iter().any(|target| {
            target["Type"] == *profile
                && target["Target"]
                    .as_str()
                    .and_then(|name| Path::new(name).file_name())
                    .is_some_and(|name| name == *filename)
        }) {
            return Err(
                "Trivy did not report an analyzed lockfile for every selected ecosystem.".into(),
            );
        }
    }

    let mut findings = Vec::new();
    for result in results {
        let vulnerabilities = match result.get("Vulnerabilities") {
            Some(Value::Null) | None => continue,
            Some(Value::Array(items)) => items,
            Some(_) => return Err("Trivy returned invalid vulnerability entries.".into()),
        };
        let target = required_str(result, "Target")?;
        let ecosystem = required_str(result, "Type")?;
        for item in vulnerabilities {
            let advisory = required_str(item, "VulnerabilityID")?;
            let url = item["PrimaryURL"].as_str().filter(|url| {
                url.split_once("://").is_some_and(|(scheme, _)| {
                    scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
                })
            });
            let cvss = item["CVSS"]
                .as_object()
                .into_iter()
                .flat_map(|scores| scores.values())
                .filter_map(|score| score["V3Score"].as_f64())
                .reduce(f64::max);
            findings.push(Finding {
                advisory: advisory.to_owned(),
                package: required_str(item, "PkgName")?.to_owned(),
                version: required_str(item, "InstalledVersion")?.to_owned(),
                fixed: item["FixedVersion"].as_str().unwrap_or_default().to_owned(),
                severity: item["Severity"]
                    .as_str()
                    .unwrap_or("UNKNOWN")
                    .to_ascii_uppercase(),
                title: item["Title"].as_str().unwrap_or(advisory).to_owned(),
                target: target.to_owned(),
                ecosystem: ecosystem.to_owned(),
                url: url.map(str::to_owned),
                cvss,
            });
        }
    }
    Ok(findings)
}

fn required_str<'a>(value: &'a Value, field: &str) -> ScanResult<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| format!("Trivy report is missing a valid {field} field.").into())
}

pub(crate) const DEMO_SOURCE: &str = "Demo advisories";

pub(crate) fn fixture_report(lock: &[u8]) -> ScanResult<ScanReport> {
    let lock: Value = serde_json::from_slice(lock)?;
    let packages = lock["packages"]
        .as_array()
        .ok_or("The fixture lockfile has no package list.")?;
    let dev = lock["packages-dev"].as_array().into_iter().flatten();
    let mut findings = Vec::new();
    let mut components = Vec::new();
    for package in packages.iter().chain(dev) {
        let name = required_str(package, "name")?;
        let installed = required_str(package, "version")?;
        components.push(json!({"type":"library","name":name,"version":installed}));
        if let Some((advisory, fixed, severity, title)) = crate::demo::rule(name) {
            let version = semver::Version::parse(installed.trim_start_matches('v'))?;
            if version < semver::Version::parse(fixed)? {
                findings.push(Finding {
                    advisory: advisory.into(),
                    package: name.into(),
                    version: installed.into(),
                    fixed: fixed.into(),
                    severity: severity.into(),
                    title: title.into(),
                    target: "composer.lock".into(),
                    ecosystem: "composer".into(),
                    url: None,
                    cvss: None,
                });
            }
        }
    }
    Ok(ScanReport {
        source: DEMO_SOURCE,
        findings,
        sbom: json!({"bomFormat":"CycloneDX","specVersion":"1.5",
        "version":1,"components":components}),
    })
}

pub fn record(
    db: &Transaction<'_>,
    asset_id: &str,
    revision: &str,
    report: &ScanReport,
    observed_at: &str,
) -> ScanResult<()> {
    record_asset(
        db,
        asset_id,
        "repository",
        Some(revision),
        report,
        observed_at,
    )
}

pub(crate) fn record_image(
    db: &Transaction<'_>,
    asset_id: &str,
    report: &ScanReport,
    observed_at: &str,
) -> ScanResult<()> {
    record_asset(db, asset_id, "image", None, report, observed_at)
}

pub(crate) fn record_asset(
    db: &Transaction<'_>,
    asset_id: &str,
    kind: &str,
    revision: Option<&str>,
    report: &ScanReport,
    observed_at: &str,
) -> ScanResult<()> {
    let raw = db.query_row(
        "SELECT data FROM assets WHERE id = ?1 AND kind = ?2",
        params![asset_id, kind],
        |row| row.get::<_, String>(0),
    )?;
    let data = scan_asset_data(&raw, revision, report, observed_at)?;

    db.execute(
        "UPDATE findings SET active = 0 WHERE asset_id = ?1 AND source = ?2",
        params![asset_id, report.source],
    )?;
    {
        let mut upsert = db.prepare_cached(
            "INSERT INTO findings (id, asset_id, source, last_seen, active, data)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)
             ON CONFLICT (id) DO UPDATE SET last_seen = excluded.last_seen, active = 1, data = excluded.data",
        )?;
        for finding in &report.findings {
            upsert.execute(params![
                fingerprint(asset_id, report.source, finding)?,
                asset_id,
                report.source,
                observed_at,
                serde_json::to_string(finding)?,
            ])?;
        }
    }
    db.execute(
        "UPDATE assets SET data = ?2 WHERE id = ?1",
        params![asset_id, data.to_string()],
    )?;
    Ok(())
}

fn scan_asset_data(
    raw: &str,
    revision: Option<&str>,
    report: &ScanReport,
    observed_at: &str,
) -> ScanResult<Value> {
    let mut data: Value = serde_json::from_str(raw)?;
    let fields = data
        .as_object_mut()
        .ok_or("Repository asset data is invalid.")?;
    fields.insert("sbom".into(), report.sbom.clone());
    fields.insert("scan_source".into(), json!(report.source));
    fields.insert("scanned_at".into(), json!(observed_at));
    fields.insert("scan_attempted_at".into(), json!(observed_at));
    fields.insert("scan_outcome".into(), json!("complete"));
    fields.remove("scan_failure_reason");
    if let Some(revision) = revision {
        fields.insert("revision".into(), json!(revision));
    }

    Ok(data)
}

pub(crate) fn record_postgres(
    db: &mut postgres::Transaction<'_>,
    asset_id: &str,
    raw: &str,
    revision: &str,
    report: &ScanReport,
    observed_at: &str,
) -> ScanResult<()> {
    record_asset_postgres(db, asset_id, raw, Some(revision), report, observed_at)
}

pub(crate) fn record_asset_postgres(
    db: &mut postgres::Transaction<'_>,
    asset_id: &str,
    raw: &str,
    revision: Option<&str>,
    report: &ScanReport,
    observed_at: &str,
) -> ScanResult<()> {
    let data = scan_asset_data(raw, revision, report, observed_at)?.to_string();
    db.execute(
        "UPDATE findings SET active=0 WHERE asset_id=$1 AND source=$2",
        &[&asset_id, &report.source],
    )?;
    let upsert = db.prepare(
        "INSERT INTO findings(id,asset_id,source,last_seen,active,data) VALUES ($1,$2,$3,$4,1,$5)
        ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen,active=1,data=excluded.data",
    )?;
    for finding in &report.findings {
        db.execute(
            &upsert,
            &[
                &fingerprint(asset_id, report.source, finding)?,
                &asset_id,
                &report.source,
                &observed_at,
                &serde_json::to_string(finding)?,
            ],
        )?;
    }
    db.execute("UPDATE assets SET data=$2 WHERE id=$1", &[&asset_id, &data])?;
    Ok(())
}

fn fingerprint(asset_id: &str, source: &str, finding: &Finding) -> ScanResult<String> {
    let identity = serde_json::to_string(&[
        asset_id,
        source,
        &finding.advisory,
        &finding.package,
        &finding.target,
    ])?;
    // PHP's Store::json escapes non-ASCII UTF-16 units when it computes finding IDs.
    let mut escaped = String::new();
    for character in identity.chars() {
        if character.is_ascii() {
            escaped.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                write!(escaped, "\\u{unit:04x}")?;
            }
        }
    }
    Ok(format!("{:x}", Sha256::digest(escaped)))
}

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn create() -> ScanResult<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
        let suffix: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir()
            .canonicalize()?
            .join(format!("patchrocket-scan-{suffix}"));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(binary: &Path, cwd: &Path, args: &[&str], output: &Path, limit: Duration) -> ScanResult<()> {
    run_with_environment(binary, cwd, args, output, limit, &[])
}

pub(crate) fn run_with_environment(
    binary: &Path,
    cwd: &Path,
    args: &[&str],
    output: &Path,
    limit: Duration,
    variables: &[(&str, OsString)],
) -> ScanResult<()> {
    let stream = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    let mut command = Command::new(binary);
    for (name, _) in std::env::vars_os() {
        let name_text = name.to_string_lossy();
        if name_text.starts_with("TRIVY_") && name_text != "TRIVY_CACHE_DIR" {
            command.env_remove(name);
        }
    }
    let mut child = command
        .envs(variables.iter().map(|(name, value)| (*name, value)))
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stream))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| ExecutionFailure::Start(error.kind()))?;
    let result = wait(&mut child, output, limit);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn wait(child: &mut Child, output: &Path, limit: Duration) -> ScanResult<()> {
    let start = Instant::now();
    loop {
        if fs::metadata(output)?.len() > MAX_OUTPUT {
            return Err("Trivy exceeded the scanner output limit.".into());
        }
        if let Some(status) = child.try_wait()? {
            if status.success() {
                if fs::metadata(output)?.len() > MAX_OUTPUT {
                    return Err("Trivy exceeded the scanner output limit.".into());
                }
                return Ok(());
            }
            return Err(format!("Trivy failed ({status}).").into());
        }
        if start.elapsed() >= limit {
            return Err(ExecutionFailure::Timeout.into());
        }
        thread::sleep(Duration::from_millis(25));
    }
}
