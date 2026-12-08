use std::{
    collections::BTreeSet, fs, io::ErrorKind, os::unix::fs::PermissionsExt, path::Path,
    time::Duration,
};

use super::*;

pub(super) const RUNTIME_CHECK: &str = "nginx configuration and package";
const INSTALL_CHECK: &str = "Frontend dependency install";
const FRONTEND_CHECK: &str = "Frontend workspace build";
pub(super) const REGISTRY_ARG: &str = "ARG BASE_REGISTRY=docker.io";
pub(super) const CURRENT: &str = concat!(
    "$",
    "{BASE_REGISTRY}/nginxinc/nginx-unprivileged:1.30-alpine"
);
const TEMPLATE: &str = concat!("$", "{BASE_REGISTRY}/");

pub(super) fn available(finding: &Value, module: &str) -> bool {
    finding["type"] == "alpine"
        && finding["package"] == "nginx"
        && finding["fixed"].as_str().is_some_and(package_version)
        && !module.is_empty()
        && module.as_bytes()[0].is_ascii_alphanumeric()
        && module.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.-".contains(&byte)
        })
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn version(value: &str) -> bool {
    let parts = value.split('.').collect::<Vec<_>>();
    parts.len() == 3 && parts.iter().all(|part| digits(part))
}

pub(super) fn package_version(value: &str) -> bool {
    value.len() <= 80
        && value
            .split_once("-r")
            .is_some_and(|(version_text, revision)| version(version_text) && digits(revision))
}

pub(super) fn replacement(base: &str, platform: &str) -> Option<String> {
    let image = base.strip_prefix("docker.io/nginx/nginx-unprivileged:")?;
    let (tag, _) = image.split_once('@')?;
    if !tag.strip_suffix("-alpine").is_some_and(version) || !valid_replacement(base, platform) {
        return None;
    }
    Some(format!("{TEMPLATE}{}", base.strip_prefix("docker.io/")?))
}

pub(super) fn edit_overlay(
    raw: &str,
    fixed: &str,
) -> Result<(String, BTreeSet<usize>), &'static str> {
    const BAD: &str = "The traced Dockerfile does not match the nginx binary and modules overlay.";
    const BINARY: &str = "COPY --from=nginx-patched /usr/sbin/nginx /usr/sbin/nginx";
    const MODULES: &str =
        "COPY --from=nginx-patched /usr/lib/nginx/modules/ /usr/lib/nginx/modules/";
    let lines = raw.split_inclusive('\n').collect::<Vec<_>>();
    let mut removed = BTreeSet::new();
    let mut stage = None;
    let mut binary = None;
    let mut modules = None;
    let mut registry_arg = false;
    let mut first_stage = false;
    let mut continued = false;
    for (index, line) in lines.iter().enumerate() {
        let body = line.trim();
        if body.starts_with('#') || body.is_empty() {
            continue;
        }
        let was_continued = continued;
        continued = body.ends_with('\\');
        let mut words = body.split_ascii_whitespace();
        let instruction = words.next().unwrap_or_default();
        if !was_continued
            && instruction.eq_ignore_ascii_case("ARG")
            && words
                .next()
                .is_some_and(|word| word == "BASE_REGISTRY" || word.starts_with("BASE_REGISTRY="))
        {
            if body != REGISTRY_ARG || registry_arg || first_stage {
                return Err(
                    "Keep the committed Docker Hub registry argument ahead of the first build stage.",
                );
            }
            registry_arg = true;
        }
        if !was_continued && instruction.eq_ignore_ascii_case("FROM") {
            first_stage = true;
        }
        if !body.contains("nginx-patched") {
            continue;
        }
        if was_continued || continued || body.contains("<<") {
            return Err(BAD);
        }
        match body {
            BINARY if binary.is_none() => binary = Some(index),
            MODULES if modules.is_none() => modules = Some(index),
            _ if stage.is_none()
                && body
                    .strip_prefix(&format!("FROM {TEMPLATE}library/nginx:"))
                    .and_then(|tail| tail.strip_suffix("-alpine AS nginx-patched"))
                    .is_some_and(|tag| tag.split('.').all(digits)) =>
            {
                stage = Some(index)
            }
            _ => return Err(BAD),
        }
        removed.insert(index);
    }
    let (Some(stage), Some(binary), Some(modules)) = (stage, binary, modules) else {
        return Err(BAD);
    };
    if !(registry_arg && stage < binary && stage < modules) {
        return Err(BAD);
    }
    if stage >= 2
        && lines[stage - 2].trim_start().starts_with("# nginx ")
        && lines[stage - 1]
            .trim_start()
            .starts_with("# binary from the official image")
    {
        removed.extend([stage - 2, stage - 1]);
    }
    let base_index = lines
        .iter()
        .position(|line| {
            let mut words = line.split_ascii_whitespace();
            words
                .next()
                .is_some_and(|word| word.eq_ignore_ascii_case("FROM"))
                && words.find(|word| !word.starts_with("--platform=")) == Some(CURRENT)
        })
        .ok_or(BAD)?;
    if !(stage < base_index && base_index < binary && base_index < modules)
        || lines[base_index + 1..binary.max(modules)]
            .iter()
            .any(|line| {
                line.split_ascii_whitespace()
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case("FROM"))
            })
    {
        return Err(BAD);
    }
    // The overlay stage must be only the external nginx source.
    if lines[stage + 1..base_index]
        .iter()
        .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
    {
        return Err(BAD);
    }
    let remaining = lines
        .iter()
        .enumerate()
        .filter(|(index, _)| !removed.contains(index))
        .map(|(_, line)| *line)
        .collect::<String>();
    if remaining.contains("nginx-patched") {
        return Err(BAD);
    }
    Ok((edit(&remaining, CURRENT, fixed)?, removed))
}

fn needs_dist(dockerfile: &str) -> bool {
    dockerfile.lines().any(|line| {
        let mut words = line.split_ascii_whitespace();
        if !words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("COPY"))
        {
            return false;
        }
        let sources = words
            .skip_while(|word| word.starts_with("--"))
            .collect::<Vec<_>>();
        let is_dist = |path: &str| path.trim_start_matches("./").trim_end_matches('/') == "dist";
        if sources.first().is_some_and(|word| word.starts_with('[')) {
            return serde_json::from_str::<Vec<String>>(&sources.join(" "))
                .ok()
                .and_then(|parts| {
                    parts
                        .split_last()
                        .map(|(_, sources)| sources.iter().any(|source| is_dist(source)))
                })
                .unwrap_or(false);
        }
        sources
            .split_last()
            .is_some_and(|(_, paths)| paths.iter().any(|path| is_dist(path)))
    })
}

pub(super) fn prepare_dist(
    source: (&Path, &str),
    scratch: &Path,
    build_context: &Path,
    module: &str,
    input: &str,
    worker: &Value,
    socket: &str,
) -> Result<bool, (&'static str, &'static str)> {
    let (repository, revision) = source;
    if !needs_dist(input) {
        return Ok(false);
    }
    let destination = build_context.join("dist");
    match fs::symlink_metadata(&destination) {
        Ok(info) if info.is_dir() => {
            safe_files(&destination).map_err(|why| (FRONTEND_CHECK, why))?;
            return Ok(false);
        }
        Err(error) if error.kind() == ErrorKind::NotFound => (),
        _ => {
            return Err((
                FRONTEND_CHECK,
                "The committed dist must be a regular directory.",
            ));
        }
    }
    let workspace = scratch.join("frontend");
    fs::create_dir(&workspace).map_err(|_| {
        (
            FRONTEND_CHECK,
            "Could not create an isolated npm build workspace.",
        )
    })?;
    let build = preparation::checkout(&workspace, repository, revision).map_err(|_| {
        (
            FRONTEND_CHECK,
            "Could not export the committed npm workspace.",
        )
    })?;
    for path in [
        "package-lock.json".to_owned(),
        format!("{module}/package.json"),
    ] {
        let raw = committed::text(repository, revision, &path).map_err(|_| {
            (
                INSTALL_CHECK,
                "The npm workspace requires a committed lockfile and module manifest.",
            )
        })?;
        let file = build.join(path);
        if !fs::symlink_metadata(&file).is_ok_and(|info| info.is_file())
            || fs::read(file).ok().as_deref() != Some(raw.as_bytes())
        {
            return Err((
                INSTALL_CHECK,
                "The exported npm workspace inputs do not match the committed files.",
            ));
        }
    }
    if !preparation::sandbox_on(worker, &build, &["npm", "ci"], true, true, Some(socket)) {
        return Err((
            INSTALL_CHECK,
            "npm ci failed in the configured worker sandbox.",
        ));
    }
    let module_arg = format!("--workspace=./{module}");
    if !preparation::sandbox_on(
        worker,
        &build,
        &["npm", "run", "build", &module_arg],
        true,
        false,
        Some(socket),
    ) {
        return Err((
            FRONTEND_CHECK,
            "The frontend workspace build failed in the isolated worker sandbox.",
        ));
    }
    let output = directory(&build, module)
        .map_err(|why| (FRONTEND_CHECK, why))?
        .join("dist");
    let entries = safe_files(&output).map_err(|why| (FRONTEND_CHECK, why))?;
    fs::create_dir(&destination)
        .and_then(|_| {
            for (path, is_dir) in entries {
                let relative = path
                    .strip_prefix(&output)
                    .expect("workspace file must be under dist");
                let target = destination.join(relative);
                if is_dir {
                    fs::create_dir(target)?;
                } else {
                    fs::copy(path, &target)?;
                    fs::set_permissions(&target, fs::Permissions::from_mode(0o644))?;
                }
            }
            Ok(())
        })
        .map_err(|_| {
            (
                FRONTEND_CHECK,
                "Could not copy the verified frontend output into the Docker context.",
            )
        })?;
    Ok(true)
}

fn safe_files(output: &Path) -> Result<Vec<(PathBuf, bool)>, &'static str> {
    const INVALID: &str = "The frontend build must produce a bounded, non-empty dist directory containing only regular files.";
    if !fs::symlink_metadata(output).is_ok_and(|info| info.is_dir()) {
        return Err(INVALID);
    }
    let mut files = Vec::new();
    let mut pending = vec![output.to_path_buf()];
    let mut bytes = 0_u64;
    let mut count = 0;
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).map_err(|_| INVALID)? {
            let path = entry.map_err(|_| INVALID)?.path();
            let info = fs::symlink_metadata(&path).map_err(|_| INVALID)?;
            if files.len() == 10_000
                || (!info.is_file() && !info.is_dir())
                || path.as_os_str().len() > 4096
            {
                return Err(INVALID);
            }
            if info.is_dir() {
                pending.push(path.clone());
            } else {
                bytes = bytes.saturating_add(info.len());
                count += 1;
                if bytes > 128 * 1024 * 1024 {
                    return Err(INVALID);
                }
            }
            files.push((path, info.is_dir()));
        }
    }
    if count == 0 {
        return Err(INVALID);
    }
    Ok(files)
}

pub(super) fn runtime(
    image: &CandidateImage,
    digest: &str,
    fixed: &str,
) -> Result<String, &'static str> {
    const SCRIPT: &str = r#"
[ "$(id -u)" -ne 0 ]
nginx -t
version="$(nginx -v 2>&1)"
package="$(awk '/^P:nginx$/ { installed=1; next } installed && /^V:/ { print substr($0, 3); exit }' /lib/apk/db/installed)"
test -n "$package"
comparison="$(apk version -t "$package" "$1")"
case "$comparison" in "="|">") ;; *) exit 1 ;; esac
test "$version" = "nginx version: nginx/${package%-r*}"
printf '%s\n' "$package"
"#;
    const FAILED: &str = "The built image did not pass the unprivileged nginx configuration and installed package checks.";
    if !package_version(fixed) {
        return Err(FAILED);
    }
    let name = format!(
        "patchrocket-job-{}",
        crate::connections::random_id().map_err(|_| FAILED)?
    );
    let output = preparation::run(
        image.command().args([
            "run",
            "--rm",
            "--pull=never",
            "--name",
            &name,
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=32m,mode=1777",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=128m",
            "--pids-limit=32",
            "--entrypoint",
            "/bin/sh",
            digest,
            "-ec",
            SCRIPT,
            "verify",
            fixed,
        ]),
        Duration::from_secs(30),
    );
    if output.is_err() {
        let _ = preparation::run(
            image.command().args(["rm", "-f", "--", &name]),
            Duration::from_secs(15),
        );
    }
    let output = output.map_err(|_| FAILED)?;
    let installed = std::str::from_utf8(&output).map_err(|_| FAILED)?.trim();
    if !package_version(installed) {
        return Err(FAILED);
    }
    Ok(installed.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "docker.io/nginx/nginx-unprivileged:1.30.7-alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn dockerfile() -> String {
        [
            REGISTRY_ARG.to_owned(),
            format!("FROM {TEMPLATE}library/nginx:1.30.7-alpine AS nginx-patched"),
            format!("FROM {CURRENT}"),
            "COPY --from=nginx-patched /usr/sbin/nginx /usr/sbin/nginx".into(),
            "COPY --from=nginx-patched /usr/lib/nginx/modules/ /usr/lib/nginx/modules/".into(),
            "COPY dist /usr/share/nginx/html".into(),
            "EXPOSE 8080".into(),
        ]
        .join("\r\n")
    }

    #[test]
    fn overlay_removes_only_the_expected_stage_and_copy_instructions() {
        let pinned = replacement(PIN, "linux/amd64").unwrap();
        let raw = dockerfile();
        let (updated, deleted) = edit_overlay(&raw, &pinned).unwrap();
        assert_eq!(
            updated,
            format!(
                "{REGISTRY_ARG}\r\nFROM {pinned}\r\nCOPY dist /usr/share/nginx/html\r\nEXPOSE 8080"
            )
        );
        let patch =
            committed::patch_after_deletions("app/Dockerfile", &raw, &updated, &deleted).unwrap();
        assert_eq!(
            patch
                .lines()
                .filter(|line| line.starts_with("-COPY "))
                .count(),
            2
        );
        assert!(
            edit_overlay(
                &raw.replace(
                    "COPY --from=nginx-patched /usr/sbin/nginx /usr/sbin/nginx",
                    "RUN echo unexpected"
                ),
                &pinned
            )
            .is_err()
        );
        assert!(
            edit_overlay(
                &format!("{raw}\nCOPY --from=nginx-patched /foo /bar"),
                &pinned
            )
            .is_err()
        );
        assert!(
            edit_overlay(
                &raw.replace("BASE_REGISTRY=docker.io", "BASE_REGISTRY=other.example"),
                &pinned
            )
            .is_err()
        );
        assert!(
            replacement(
                &PIN.replace("nginx/nginx-unprivileged", "library/nginx"),
                "linux/amd64"
            )
            .is_none()
        );
    }

    #[test]
    fn frontend_outputs_reject_nested_links_and_empty_trees() {
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("dist");
        fs::create_dir(&output).unwrap();
        assert!(safe_files(&output).is_err());
        fs::write(output.join("index.html"), "fixture").unwrap();
        fs::create_dir(output.join("assets")).unwrap();
        assert!(safe_files(&output).is_ok());
        std::os::unix::fs::symlink(scratch.path(), output.join("assets/linked")).unwrap();
        assert!(safe_files(&output).is_err());
        assert!(needs_dist(
            r#"COPY --chown=101:101 ["./dist/", "/usr/share/nginx/html"]"#
        ));
        assert!(!needs_dist("COPY package.json ./dist"));
    }
}
