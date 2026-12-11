use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};
use yaml_rust2::Yaml;

use super::{Comparison, Error, MAX_RENDER_BYTES, compare, read_yaml};
use crate::{iac_preparation::yaml_documents, preparation, worker::git_bytes};

const FILES: [&str; 3] = ["kustomization.yaml", "kustomization.yml", "Kustomization"];

pub fn compare_commits(
    repository: &Path,
    overlay: &Path,
    baseline: &str,
    candidate: &str,
) -> Result<Comparison, Error> {
    let before = render(repository, overlay, baseline)?;
    let after = render(repository, overlay, candidate)?;
    compare(&before, &after)
}

pub fn compare_application_commits(
    deployment: &Path,
    file: &str,
    baseline: &str,
    candidate: &str,
    source: &Path,
) -> Result<Comparison, Error> {
    let before = read_application(&crate::committed::text(deployment, baseline, file)?)?;
    let after = read_application(&crate::committed::text(deployment, candidate, file)?)?;
    let paths = git_bytes(
        deployment,
        &[
            "--no-replace-objects",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            baseline,
            candidate,
            "--",
        ],
        64 * 1024,
    )?;
    if paths.strip_suffix(&[0]) != Some(file.as_bytes()) {
        return Err(
            "The compared deployment commits must differ only in the selected Application file."
                .into(),
        );
    }
    compare_application(source, before, after)
}

fn read_application(contents: &str) -> Result<Value, Error> {
    let documents = yaml_documents(contents)?;
    let [document] = documents.as_slice() else {
        return Err("Supply a file containing one Argo CD Application.".into());
    };
    Ok(crate::kubernetes::yaml_json(document).ok_or("Unsupported Application YAML values.")?)
}

pub(crate) fn application_source(contents: &str) -> Result<(String, String, String), Error> {
    let mut application = read_application(contents)?;
    take_application_images(&mut application)?;
    let source = &application["spec"]["source"];
    let repository = source["repoURL"]
        .as_str()
        .ok_or("Missing Application source repository.")?;
    let revision = source["targetRevision"]
        .as_str()
        .filter(|value| crate::committed::revision_id(value))
        .ok_or("The Application Kustomize source must pin a full Git commit.")?;
    let path = source["path"]
        .as_str()
        .filter(|path| *path == "." || crate::committed::relative_path(path))
        .ok_or("Supply a repository-relative Kustomize source path.")?;
    Ok((repository.into(), revision.into(), path.into()))
}

pub struct ArgoKustomizePin<'a> {
    pub deployment_repository: &'a Path,
    pub application_file: &'a str,
    pub deployment_revision: &'a str,
    pub source_repository: &'a Path,
    pub namespace: &'a str,
    pub deployment: &'a str,
    pub container: &'a str,
    pub before: &'a str,
    pub after: &'a str,
}

pub fn prepare_application_pin(pin: &ArgoKustomizePin<'_>) -> Result<String, Error> {
    let raw = crate::committed::text(
        pin.deployment_repository,
        pin.deployment_revision,
        pin.application_file,
    )?;
    let before = read_application(&raw)?;
    let tag = crate::iac_preparation::commit_tag(pin.before);
    if let Some((repository, revision)) = tag
        && (before["spec"]["source"]["targetRevision"].as_str() != Some(revision)
            || pin.after.split_once('@').map(|(repo, _)| repo) != Some(repository)
            || crate::registry_scan::validate(pin.after, "linux/amd64").is_err())
    {
        return Err("The Application image tag must match the pinned source commit and the replacement must be a digest from the same registry repository.".into());
    }
    let mut after = before.clone();
    let images = take_application_images(&mut after)?;
    let matching: Vec<_> = images
        .iter()
        .enumerate()
        .filter(|(_, rule)| {
            rule.split_once('=')
                .map_or(rule.as_str(), |(_, image)| image)
                == pin.before
        })
        .collect();
    let [(index, rule)] = matching.as_slice() else {
        return Err(
            "The Application must contain one override for the exact current image.".into(),
        );
    };
    let mut overrides = images.clone();
    overrides[*index] = match rule.split_once('=') {
        Some((alias, _)) => format!("{alias}={}", pin.after),
        None => pin.after.to_owned(),
    };
    after["spec"]["source"]["kustomize"]["images"] = serde_json::json!(overrides);
    let mut edited = None;
    for (offset, _) in raw.match_indices(rule.as_str()).take(64) {
        let mut candidate = raw.clone();
        candidate.replace_range(offset..offset + rule.len(), &overrides[*index]);
        if read_application(&candidate).is_ok_and(|parsed| parsed == after) {
            edited = Some(candidate);
            break;
        }
    }
    let edited =
        edited.ok_or("The matching Application override must be a single-line YAML value.")?;
    let report = compare_application(pin.source_repository, before, after)?;
    if tag.is_some() {
        report.verify_deployment_image(
            pin.namespace,
            pin.deployment,
            pin.container,
            pin.before,
            pin.after,
        )?;
    } else {
        report.verify_deployment_pin(
            pin.namespace,
            pin.deployment,
            pin.container,
            pin.before,
            pin.after,
        )?;
    }
    Ok(crate::committed::single_line_patch(
        pin.application_file,
        &raw,
        &edited,
    )?)
}

fn compare_application(
    source: &Path,
    mut before: Value,
    mut after: Value,
) -> Result<Comparison, Error> {
    let baseline_images = take_application_images(&mut before)?;
    let candidate_images = take_application_images(&mut after)?;
    if before != after
        || baseline_images.len() != candidate_images.len()
        || baseline_images
            .iter()
            .zip(&candidate_images)
            .filter(|(left, right)| left != right)
            .count()
            != 1
    {
        return Err(
            "The Application commits must differ only in one existing Kustomize image override."
                .into(),
        );
    }
    let definition = &before["spec"]["source"];
    let path = definition["path"]
        .as_str()
        .ok_or("Supply an explicit Kustomize source path.")?;
    if path != "." && !crate::committed::relative_path(path) {
        return Err("Supply a repository-relative Kustomize source path.".into());
    }
    let revision = definition["targetRevision"]
        .as_str()
        .filter(|value| crate::committed::revision_id(value))
        .ok_or("The Application Kustomize source must pin a full Git commit.")?;
    let render = |images: &[String]| render_with_images(source, Path::new(path), revision, images);
    let mut report = compare(&render(&baseline_images)?, &render(&candidate_images)?)?;
    report.application_destination = before["spec"]["destination"]["namespace"]
        .as_str()
        .map(str::to_owned);
    Ok(report)
}

fn take_application_images(application: &mut Value) -> Result<Vec<String>, Error> {
    let spec = &application["spec"];
    let source = &spec["source"];
    if application["apiVersion"] != "argoproj.io/v1alpha1"
        || application["kind"] != "Application"
        || !spec["sources"].is_null()
        || ["chart", "helm", "plugin", "directory"]
            .iter()
            .any(|key| !source[*key].is_null())
        || source["repoURL"].as_str().is_none_or(str::is_empty)
        || !spec["destination"]["namespace"]
            .as_str()
            .is_some_and(crate::kubernetes::dns_label)
        || source["kustomize"]
            .as_object()
            .is_none_or(|fields| fields.len() != 1)
    {
        return Err("Use a single-source Argo CD Application with an explicit destination namespace and only Kustomize image overrides.".into());
    }
    let images = application["spec"]["source"]["kustomize"]["images"].take();
    images
        .as_array()
        .filter(|images| (1..=64).contains(&images.len()))
        .and_then(|images| {
            images
                .iter()
                .map(|value| {
                    let image = value.as_str()?;
                    (!image.is_empty()
                        && image.len() <= 512
                        && image.as_bytes()[0].is_ascii_alphanumeric()
                        && image
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/:@=".contains(&byte)))
                    .then(|| image.to_owned())
                })
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| "The Application requires valid Kustomize image override strings.".into())
}

fn render(repository: &Path, overlay: &Path, revision: &str) -> Result<String, Error> {
    render_with_images(repository, overlay, revision, &[])
}

fn render_with_images(
    repository: &Path,
    overlay: &Path,
    revision: &str,
    images: &[String],
) -> Result<String, Error> {
    if !matches!(revision.len(), 40 | 64) || !revision.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("Supply a full committed Git revision for each render.".into());
    }
    // Archive only a commit, and make the result independent of Git replacement refs.
    let kind = git_bytes(
        repository,
        &["--no-replace-objects", "cat-file", "-t", revision],
        64,
    )?;
    if kind != b"commit\n" {
        return Err("The requested Git revision is not a commit.".into());
    }
    let scratch = tempfile::tempdir()?;
    let checkout = preparation::checkout(scratch.path(), repository, revision)?.canonicalize()?;
    let directory = local_path(&checkout, &checkout, overlay)?;
    validate_graph(&checkout, &directory, &mut BTreeSet::new())?;
    if !images.is_empty() {
        preparation::run(
            Command::new("kustomize")
                .current_dir(&directory)
                .args(["edit", "set", "image"])
                .args(images),
            Duration::from_secs(30),
        )
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                "Install Kustomize on the validation worker to apply Application image overrides."
            } else {
                "Kustomize could not apply the committed Application image overrides."
            }
        })?;
    }
    Ok(render_directory(&directory)?)
}

fn render_directory(directory: &Path) -> Result<String, &'static str> {
    let output = preparation::run(
        Command::new("kubectl")
            .args([
                "kustomize",
                "--load-restrictor=LoadRestrictionsRootOnly",
                "--enable-alpha-plugins=false",
                "--enable-helm=false",
                "--network=false",
            ])
            .arg(directory),
        Duration::from_secs(30),
    )
    .map_err(|error| {
        crate::kubernetes::kubectl_execution_issue(
            error.kind(),
            "Could not render the committed overlay with kubectl kustomize.",
        )
    })?;
    if output.len() as u64 > MAX_RENDER_BYTES {
        return Err("Rendered manifests must be at most 1 MiB per revision.");
    }
    String::from_utf8(output).map_err(|_| "The rendered Kubernetes manifests must be UTF-8.")
}

pub(crate) fn prepare_image_pin(
    repository: &Path,
    revision: &str,
    file: &str,
    image: &str,
    current: &str,
    fixed: &str,
    verify: impl FnOnce(&Comparison) -> Result<(), &'static str>,
) -> Result<String, &'static str> {
    let scratch =
        tempfile::tempdir().map_err(|_| "Could not create an isolated Kustomize workspace.")?;
    let root = preparation::checkout(scratch.path(), repository, revision)
        .and_then(|path| Ok(path.canonicalize()?))
        .map_err(|_| "Could not open the committed Kustomize checkout.")?;
    let source = local_path(&root, &root, Path::new(file))
        .map_err(|_| "The scanned Kustomization path is unavailable in the committed checkout.")?;
    let directory = source
        .parent()
        .ok_or("The Kustomization file has no parent directory.")?;
    validate_graph(&root, directory, &mut BTreeSet::new()).map_err(
        |_| "The overlay uses references or directives outside the supported local render profile.",
    )?;
    require_overlay_root(repository, revision, &root, &source, directory)
        .map_err(|_| "The overlay's scope could not be isolated. Review other Kustomizations that may include it.")?;

    let original = read_yaml(&source).map_err(|_| "Could not read the committed Kustomization.")?;
    let edited = edit_pin(&original, image, current, fixed)?;
    let before = render_directory(directory)?;
    fs::write(&source, &edited)
        .map_err(|_| "Could not write the isolated candidate Kustomization.")?;
    let after = render_directory(directory)?;
    verify(
        &compare(&before, &after)
            .map_err(|_| "Could not compare the baseline and candidate Kubernetes renders.")?,
    )?;
    crate::committed::single_line_patch(file, &original, &edited)
}

fn require_overlay_root(
    repository: &Path,
    revision: &str,
    root: &Path,
    source: &Path,
    directory: &Path,
) -> Result<(), Error> {
    let paths = git_bytes(
        repository,
        &[
            "--no-replace-objects",
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            revision,
        ],
        2 * 1024 * 1024,
    )?;
    for path in paths
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        let path = Path::new(std::str::from_utf8(path)?);
        if !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| FILES.contains(&name))
        {
            continue;
        }
        let file = local_path(root, root, path)?;
        if file == source {
            continue;
        }
        let parent = file
            .parent()
            .ok_or("The Kustomization file has no parent directory.")?;
        for doc in yaml_documents(&read_yaml(&file)?)? {
            if ["resources", "bases", "components"].iter().any(|field| {
                doc[*field]
                    .as_vec()
                    .into_iter()
                    .flatten()
                    .filter_map(Yaml::as_str)
                    .any(|reference| {
                        let reference = Path::new(reference);
                        reference.is_relative()
                            && parent
                                .join(reference)
                                .canonicalize()
                                .is_ok_and(|path| path == directory || path == source)
                    })
            }) {
                return Err("Another Kustomization includes the matching overlay. Review the wider rollout scope.".into());
            }
        }
    }
    Ok(())
}

fn edit_pin(raw: &str, image: &str, current: &str, fixed: &str) -> Result<String, &'static str> {
    let (_, current_digest) = current
        .rsplit_once('@')
        .ok_or("Expected the current SHA-256 pin.")?;
    let (_, fixed_digest) = fixed
        .rsplit_once('@')
        .ok_or("Expected a replacement SHA-256 pin.")?;
    let mut expected = yaml_documents(raw)?;
    let [doc] = expected.as_mut_slice() else {
        return Err("Expected one Kustomization document.");
    };
    let images = doc["images"]
        .as_vec()
        .ok_or("Expected Kustomization image overrides.")?;
    let mut matching = images
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry["name"].as_str() == Some(image));
    let Some((index, entry)) = matching.next() else {
        return Err("The committed override no longer matches the scan.");
    };
    if matching.next().is_some() || entry["digest"].as_str() != Some(current_digest) {
        return Err("The committed file must contain one override with the scanned digest.");
    }
    doc["images"][index]["digest"] = Yaml::String(fixed_digest.to_owned());
    for (offset, _) in raw.match_indices(current_digest).take(16) {
        let mut edited = raw.to_owned();
        edited.replace_range(offset..offset + current_digest.len(), fixed_digest);
        if yaml_documents(&edited).is_ok_and(|parsed| parsed == expected) {
            return Ok(edited);
        }
    }
    Err("The Kustomize override needs a single-line digest value.")
}

fn local_path(root: &Path, directory: &Path, reference: &Path) -> Result<PathBuf, Error> {
    let error = "Kustomize references must resolve to regular local files or directories in the committed checkout.";
    let mut resolved = directory.to_owned();
    for segment in reference.components() {
        match segment {
            Component::CurDir => {}
            Component::ParentDir if resolved != root => {
                resolved.pop();
            }
            Component::Normal(segment)
                if segment.to_str().is_some_and(|value| {
                    value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                }) =>
            {
                resolved.push(segment)
            }
            _ => return Err(error.into()),
        }
    }
    if !resolved.starts_with(root) || resolved.canonicalize().ok().as_ref() != Some(&resolved) {
        return Err(error.into());
    }
    let kind = fs::symlink_metadata(&resolved)?.file_type();
    if !kind.is_file() && !kind.is_dir() {
        return Err(error.into());
    }
    Ok(resolved)
}

fn validate_graph(
    root: &Path,
    directory: &Path,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), Error> {
    if !visited.insert(directory.to_owned()) {
        return Ok(());
    }
    if visited.len() > 64 {
        return Err("The overlay references too many local Kustomize directories.".into());
    }
    let files: Vec<_> = FILES
        .iter()
        .filter(|name| directory.join(name).exists())
        .collect();
    let [file] = files.as_slice() else {
        return Err("Each overlay directory must have exactly one Kustomization file.".into());
    };
    let file = local_path(root, directory, Path::new(file))?;
    let docs = yaml_documents(&read_yaml(&file)?)?;
    let [document] = docs.as_slice() else {
        return Err("Expected one Kustomization document per file.".into());
    };
    let allowed = [
        "apiVersion",
        "kind",
        "metadata",
        "resources",
        "bases",
        "components",
        "images",
        "namespace",
        "namePrefix",
        "nameSuffix",
        "commonLabels",
        "labels",
        "commonAnnotations",
        "replicas",
    ];
    if document.as_hash().is_none_or(|fields| {
        fields
            .keys()
            .any(|key| key.as_str().is_none_or(|key| !allowed.contains(&key)))
    }) {
        return Err(
            "The overlay uses directives outside the supported local render profile.".into(),
        );
    }
    for field in ["resources", "bases", "components"] {
        if document[field].is_badvalue() {
            continue;
        }
        let entries = document[field]
            .as_vec()
            .ok_or("Expected a list of local Kustomize references.")?;
        for entry in entries {
            let reference = entry
                .as_str()
                .filter(|value| !value.is_empty())
                .ok_or("Expected a local Kustomize reference.")?;
            let path = local_path(root, directory, Path::new(reference))?;
            if path.is_dir() {
                validate_graph(root, &path, visited)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_local_references_and_rejects_external_resources_before_rendering() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let overlay = root.join("prod");
        fs::create_dir(&overlay).unwrap();
        fs::write(root.join("deployment.yaml"), "kind: Deployment\n").unwrap();
        let file = overlay.join("kustomization.yaml");
        fs::write(&file, "resources: [../deployment.yaml]\n").unwrap();
        assert!(validate_graph(&root, &overlay, &mut BTreeSet::new()).is_ok());
        fs::write(&file, "resources: [https://example.test/base]\n").unwrap();
        assert!(validate_graph(&root, &overlay, &mut BTreeSet::new()).is_err());
        fs::write(&file, "generators: [generator.yaml]\n").unwrap();
        assert!(validate_graph(&root, &overlay, &mut BTreeSet::new()).is_err());
        std::os::unix::fs::symlink(root.join("deployment.yaml"), overlay.join("alias.yaml"))
            .unwrap();
        fs::write(&file, "resources: [alias.yaml]\n").unwrap();
        assert!(validate_graph(&root, &overlay, &mut BTreeSet::new()).is_err());
    }
}
