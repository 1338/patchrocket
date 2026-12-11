use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{committed, deployment, preparation, registry_scan, scanner};

mod overlay;
pub(crate) mod postgres;
pub(crate) mod sqlite;

pub(crate) const KIND: &str = "prepare-docker-base";
const WORKER_CHANGED: (&str, &str) = (
    "Repository worker placement",
    "The source repository or inventory worker changed after this job was queued. Retry from the current settings.",
);

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Source {
    pub(crate) repository: String,
    pub(crate) dockerfile: String,
    pub(crate) revision: String,
}

struct Selection<'a> {
    base_branch: &'a str,
    current: &'a str,
    fixed: &'a str,
    context: &'a str,
    overlay: bool,
}

pub(crate) fn path(file: &str) -> bool {
    committed::relative_path(file)
        && file.rsplit('/').next().is_some_and(|last| {
            last == "Dockerfile"
                || last
                    .strip_prefix("Dockerfile.")
                    .is_some_and(|suffix| !suffix.is_empty())
        })
}

fn source(image: &Value) -> Option<Source> {
    let list = &image["build_sources"];
    let mut result = None;
    for value in list
        .as_object()
        .into_iter()
        .flat_map(|map| map.values())
        .chain(list.as_array().into_iter().flatten())
    {
        let (Some(repository), Some(dockerfile), Some(revision)) = (
            value["repository"].as_str(),
            value["dockerfile"].as_str(),
            value["revision"].as_str(),
        ) else {
            continue;
        };
        if !crate::server::asset_id(repository)
            || !path(dockerfile)
            || !committed::revision_id(revision)
        {
            return None;
        }
        let candidate = Source {
            repository: repository.into(),
            dockerfile: dockerfile.into(),
            revision: revision.into(),
        };
        if result.as_ref().is_some_and(|value| *value != candidate) {
            return None;
        }
        result = Some(candidate);
    }
    result
}

fn valid_base_reference(image: &str) -> bool {
    (1..=512).contains(&image.len())
        && image.as_bytes()[0].is_ascii_alphanumeric()
        && image
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-/:@".contains(&byte))
}

fn valid_replacement(image: &str, platform: &str) -> bool {
    if !valid_base_reference(image) {
        return false;
    }
    let Some((name, digest)) = image.split_once('@') else {
        return false;
    };
    let Some((registry, path)) = name.split_once('/') else {
        return false;
    };
    let tag = path
        .rsplit('/')
        .next()
        .and_then(|component| component.rsplit_once(':'))
        .map(|(_, tag)| tag);
    let path = if let Some(tag) = tag {
        if !(1..=128).contains(&tag.len())
            || !tag.as_bytes()[0].is_ascii_alphanumeric()
            || !tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return false;
        }
        &path[..path.len() - tag.len() - 1]
    } else {
        path
    };
    registry_scan::validate(&format!("{registry}/{path}@{digest}"), platform).is_ok()
}

fn edit(raw: &str, current: &str, fixed: &str) -> Result<String, &'static str> {
    let mut selected = None;
    let mut current_is_stage_alias = false;
    let mut continued = false;
    let mut offset = 0;
    for line in raw.split_inclusive('\n') {
        let body = line
            .trim_end_matches(['\r', '\n'])
            .trim_matches([' ', '\t']);
        if body.starts_with('#') {
            let directive = body
                .trim_start_matches('#')
                .trim_start()
                .to_ascii_lowercase();
            if directive.starts_with("escape") && directive.contains('=')
                || directive.starts_with("syntax") && directive.contains('=')
            {
                return Err("Use a Dockerfile with the default escape character and frontend.");
            }
        } else if !body.is_empty() {
            if body.contains("<<") {
                return Err(
                    "Dockerfiles with heredoc instructions are unavailable for static base edits.",
                );
            }
            if !continued {
                let mut words = body.split_ascii_whitespace();
                if words
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case("FROM"))
                {
                    let mut image = words
                        .next()
                        .ok_or("The traced Dockerfile has an incomplete FROM instruction.")?;
                    if image.starts_with("--platform=") {
                        image = words
                            .next()
                            .ok_or("The traced Dockerfile has an incomplete FROM instruction.")?;
                    }
                    if body.ends_with('\\') || image.starts_with("--") {
                        return Err(
                            "The Dockerfile contains a FROM instruction that cannot be edited statically.",
                        );
                    }
                    if image == current {
                        if selected.is_some() {
                            return Err(
                                "The current base must occur in exactly one external static FROM instruction.",
                            );
                        }
                        let start = offset + (image.as_ptr() as usize - line.as_ptr() as usize);
                        selected = Some(start..start + image.len());
                    }
                    if words
                        .next()
                        .is_some_and(|word| word.eq_ignore_ascii_case("AS"))
                        && let Some(alias) = words.next()
                    {
                        current_is_stage_alias |= alias.eq_ignore_ascii_case(current);
                    }
                }
            }
            continued = body.ends_with('\\');
        }
        offset += line.len();
    }
    let range = selected
        .filter(|_| !current_is_stage_alias)
        .ok_or("The current base must occur in exactly one external static FROM instruction.")?;
    let mut edited = String::with_capacity(raw.len() + fixed.len());
    edited.push_str(&raw[..range.start]);
    edited.push_str(fixed);
    edited.push_str(&raw[range.end..]);
    Ok(edited)
}

fn context(default_context: &str, proposed: &str) -> Option<String> {
    let context = if proposed.is_empty() {
        default_context
    } else {
        proposed
    };
    (context == "." || committed::relative_path(context)).then(|| context.to_owned())
}

fn directory(root: &Path, relative: &str) -> Result<PathBuf, &'static str> {
    let mut path = root.to_path_buf();
    if relative != "." {
        for part in relative.split('/') {
            path.push(part);
            if !fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
                return Err("The build context must be a committed directory inside the checkout.");
            }
        }
    }
    Ok(path)
}

struct CandidateImage {
    host: String,
    tag: String,
    keep: bool,
}

impl CandidateImage {
    fn command(&self) -> Command {
        let mut command = Command::new("docker");
        command
            .env_remove("DOCKER_CONTEXT")
            .env_remove("DOCKER_HOST")
            .env_remove("BUILDX_BUILDER")
            .args(["--host", &self.host]);
        command
    }
}

impl Drop for CandidateImage {
    fn drop(&mut self) {
        if !self.keep {
            let _ = preparation::run(
                self.command().args(["image", "rm", "--", &self.tag]),
                Duration::from_secs(30),
            );
        }
    }
}

struct Build {
    patch: String,
    hash: String,
    digest: String,
    image: CandidateImage,
    frontend_built: bool,
    nginx_version: Option<String>,
}

fn build(
    repository: &Path,
    data: &Value,
    timeout: Duration,
    worker: &Value,
) -> Result<Build, (&'static str, &'static str)> {
    const PATCH: &str = "Dockerfile reference";
    const BUILD: &str = "Local container build";
    const SCAN: &str = "Rebuilt image scan";
    let plan = &data["plan"];
    let field = |key| plan[key].as_str().unwrap_or_default();
    let file = field("dockerfile");
    let revision = data["revision"].as_str().unwrap_or_default();
    let fixed = field("fixed");
    let current = field("current");
    let platform = field("platform");
    let context = field("context");
    let is_overlay = plan["nginx_overlay"] == true;
    let base = if is_overlay {
        field("base_image")
    } else {
        fixed
    };
    let valid_reference = if is_overlay {
        current == overlay::CURRENT
            && overlay::replacement(base, platform).as_deref() == Some(fixed)
            && context == field("module")
            && path(file)
            && Path::new(file).parent() == Some(Path::new(context))
            && overlay::available(&data["finding"], context)
            && plan["package_fixed"] == data["finding"]["fixed"]
    } else {
        valid_base_reference(current) && valid_replacement(fixed, platform) && current != fixed
    };
    if !path(file) || !valid_reference || (context != "." && !committed::relative_path(context)) {
        return Err((PATCH, "The recorded Dockerfile inputs are invalid."));
    }
    let raw = committed::text(repository, revision, file).map_err(|why| (PATCH, why))?;
    let (edited, patch) = if is_overlay {
        let (edited, deleted) = overlay::edit_overlay(&raw, fixed).map_err(|why| (PATCH, why))?;
        let patch = committed::patch_after_deletions(file, &raw, &edited, &deleted)
            .map_err(|why| (PATCH, why))?;
        (edited, patch)
    } else {
        let edited = edit(&raw, current, fixed).map_err(|why| (PATCH, why))?;
        let patch =
            committed::single_line_patch(file, &raw, &edited).map_err(|why| (PATCH, why))?;
        (edited, patch)
    };
    let hash = format!("{:x}", Sha256::digest(patch.as_bytes()));
    let scratch = tempfile::tempdir().map_err(|_| {
        (
            BUILD,
            "The worker could not create a temporary Docker build workspace.",
        )
    })?;
    let work = preparation::checkout(scratch.path(), repository, revision)
        .map_err(|_| (BUILD, "The traced source commit could not be exported."))?;
    let parent = Path::new(file)
        .parent()
        .and_then(Path::to_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(".");
    let dockerfile = directory(&work, parent).map_err(|why| (BUILD, why))?.join(
        Path::new(file)
            .file_name()
            .expect("validated Dockerfile path"),
    );
    let build_context = directory(&work, context).map_err(|why| (BUILD, why))?;
    if !fs::symlink_metadata(&dockerfile).is_ok_and(|metadata| metadata.is_file())
        || fs::read(&dockerfile).ok().as_deref() != Some(raw.as_bytes())
    {
        return Err((
            BUILD,
            "The exported Dockerfile did not match the recorded committed file.",
        ));
    }
    fs::write(&dockerfile, &edited)
        .map_err(|_| (BUILD, "Could not write the candidate Dockerfile."))?;
    let host = deployment::docker_host().map_err(|why| (BUILD, why))?;
    let frontend_built = is_overlay
        && overlay::prepare_dist(
            (repository, revision),
            scratch.path(),
            &build_context,
            context,
            &edited,
            worker,
            &host,
        )?;

    let tag = format!(
        "patchrocket-verification:{}",
        crate::connections::random_id()
            .map_err(|_| (BUILD, "Could not allocate a unique build tag."))?
    );
    let image = CandidateImage {
        host,
        tag,
        keep: false,
    };
    let id_file = scratch.path().join("image-id");
    let mut command = image.command();
    command
        .args([
            "build",
            "--network",
            "none",
            "--platform",
            platform,
            "--label",
            &format!("org.patchrocket.patch-sha256={hash}"),
            "--label",
            &format!("org.patchrocket.base={base}"),
            "--tag",
            &image.tag,
            "--iidfile",
        ])
        .arg(&id_file)
        .arg("--file")
        .arg(&dockerfile);
    if is_overlay {
        command.args(["--build-arg", "BASE_REGISTRY=docker.io"]);
    }
    command.arg("--").arg(build_context);
    preparation::run(&mut command, Duration::from_secs(300))
        .map_err(|_| (BUILD,"Docker could not build the pinned candidate. Check the worker context, base pull access and build inputs."))?;
    let digest = fs::read_to_string(id_file)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| deployment::image_id(value))
        .ok_or((BUILD, "Docker did not record an immutable local image ID."))?;
    let metadata = preparation::run(
        image.command().args(["image","inspect","--format",r#"{"id":{{json .Id}},"os":{{json .Os}},"architecture":{{json .Architecture}},"labels":{{json .Config.Labels}}}"#,"--",&digest]),
        Duration::from_secs(20),
    ).map_err(|_| (BUILD,"The built Docker image could not be inspected."))?;
    let metadata: Value = serde_json::from_slice(&metadata)
        .map_err(|_| (BUILD, "Docker returned invalid build evidence."))?;
    if metadata["id"] != digest
        || metadata["os"] != "linux"
        || metadata["architecture"] != platform.trim_start_matches("linux/")
        || metadata["labels"]["org.patchrocket.base"] != base
        || metadata["labels"]["org.patchrocket.patch-sha256"] != hash
    {
        return Err((
            BUILD,
            "The built image did not match the selected platform and candidate inputs.",
        ));
    }
    let nginx_version = if is_overlay {
        Some(
            overlay::runtime(&image, &digest, field("package_fixed"))
                .map_err(|why| (overlay::RUNTIME_CHECK, why))?,
        )
    } else {
        None
    };
    let ecosystem = field("ecosystem");
    let package = data["finding"]["package"].as_str().unwrap_or_default();
    let report = scanner::scan_image(&digest, &image.host, timeout, ecosystem, None, package)
        .map_err(|error| {
            (
                SCAN,
                scanner::execution_issue(
                    error.as_ref(),
                    "Trivy did not confirm the requested image and OS package.",
                ),
            )
        })?;
    let advisories = data["plan"]["advisories"]
        .as_array()
        .filter(|items| !items.is_empty())
        .ok_or((SCAN, "The candidate advisory scope is missing."))?;
    if advisories.iter().any(|item| {
        item.as_str()
            .is_none_or(|advisory| report.contains_advisory(advisory, package))
    }) {
        return Err((
            SCAN,
            "A selected advisory is still present in the rebuilt image.",
        ));
    }
    Ok(Build {
        patch,
        hash,
        digest,
        image,
        frontend_built,
        nginx_version,
    })
}

fn evidence(build: &Build, data: &Value) -> Value {
    let mut evidence = json!({"digest":build.digest,"tag":build.image.tag,"ecosystem":data["plan"]["ecosystem"],
        "advisories":data["plan"]["advisories"],"platform":data["plan"]["platform"]});
    if let Some(version) = &build.nginx_version {
        evidence["nginx_version"] = json!(version);
        evidence["runtime"] = json!(format!(
            "Unprivileged nginx configuration passed. Installed nginx package: {version}"
        ));
    }
    evidence
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIX: &str = "docker.io/library/alpine:3.21@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn only_a_unique_external_static_from_is_eligible() {
        let raw = "# FROM alpine:3.20\r\n  fRoM --platform=linux/amd64 alpine:3.20 AS stage\r\nFROM stage\r\n";
        let fixed = edit(raw, "alpine:3.20", FIX).unwrap();
        assert_eq!(
            fixed,
            format!(
                "# FROM alpine:3.20\r\n  fRoM --platform=linux/amd64 {FIX} AS stage\r\nFROM stage\r\n"
            )
        );
        assert!(edit(raw, "stage", FIX).is_err());
        assert!(
            edit(
                "FROM alpine:3.20 AS first\nFROM alpine:3.20\n",
                "alpine:3.20",
                FIX
            )
            .is_err()
        );
        assert!(edit("RUN <<EOF\nFROM alpine:3.20\nEOF\n", "alpine:3.20", FIX).is_err());
        assert!(edit("FROM \\\n alpine:3.20\n", "alpine:3.20", FIX).is_err());
        assert!(valid_replacement(FIX, "linux/amd64"));
        assert!(!valid_replacement(
            "docker.io/library/alpine:3.21",
            "linux/amd64"
        ));
    }
}
