use std::{fs, path::Path, process::Command, time::Duration};

use serde_json::Value;

use super::{Error, MAX_RENDER_BYTES, compare};
use crate::{
    committed, iac_preparation::commit_tag, preparation, remote_git::Checkout, worker::git_bytes,
};

pub struct ArgoHelmPin<'a> {
    pub deployment_repository: &'a Path,
    pub deployment_revision: &'a str,
    pub application_file: &'a str,
    pub chart_repository: &'a Path,
    pub values_repository: &'a Path,
    pub namespace: &'a str,
    pub deployment: &'a str,
    pub container: &'a str,
    pub before: &'a str,
    pub after: &'a str,
    pub advance_values: bool,
}

pub struct ArgoHelmSources {
    pub application: Value,
    pub chart_origin: String,
    pub chart_revision: String,
    pub chart_branch: Option<String>,
    pub chart_path: String,
    pub values_origin: String,
    pub values_revision: String,
    pub values_alias: String,
    pub values_files: Vec<String>,
    pub image_tag: String,
    pub release: String,
    pub chart_index: usize,
    force_string: bool,
}

#[derive(Default)]
pub struct ArgoHelmManagedSources<'a> {
    pub chart: Option<&'a Checkout>,
    pub values: Option<&'a Checkout>,
    pub candidate_values: Option<&'a Checkout>,
}

pub fn inspect_argo_helm_sources(
    deployment_repository: &Path,
    deployment_revision: &str,
    application_file: &str,
    namespace: &str,
) -> Result<ArgoHelmSources, Error> {
    let raw = committed::text(deployment_repository, deployment_revision, application_file)?;
    application_sources(parse(&raw)?, namespace)
}

pub fn prepare_argo_helm_pin(pin: &ArgoHelmPin<'_>) -> Result<String, Error> {
    prepare_argo_helm_pin_with_managed_sources(pin, ArgoHelmManagedSources::default())
}

pub fn prepare_argo_helm_pin_with_managed_sources(
    pin: &ArgoHelmPin<'_>,
    managed: ArgoHelmManagedSources<'_>,
) -> Result<String, Error> {
    prepare_argo_helm_pin_at_chart(pin, managed, None)
}

/// Render and freeze a moving chart source using the exact commit independently
/// attested by the caller for this Application and chart source index.
pub fn prepare_argo_helm_pin_with_resolved_chart(
    pin: &ArgoHelmPin<'_>,
    managed: ArgoHelmManagedSources<'_>,
    resolved_chart: &str,
) -> Result<String, Error> {
    prepare_argo_helm_pin_at_chart(pin, managed, Some(resolved_chart))
}

fn prepare_argo_helm_pin_at_chart(
    pin: &ArgoHelmPin<'_>,
    managed: ArgoHelmManagedSources<'_>,
    resolved_chart: Option<&str>,
) -> Result<String, Error> {
    let (registry, before_tag) =
        commit_tag(pin.before).ok_or("Supply the current full commit-tagged image.")?;
    let (_, after_tag) = commit_tag(pin.after)
        .filter(|(candidate, tag)| *candidate == registry && *tag != before_tag)
        .ok_or("Supply a different full commit tag in the same image repository.")?;
    let raw = committed::text(
        pin.deployment_repository,
        pin.deployment_revision,
        pin.application_file,
    )?;
    let sources = application_sources(parse(&raw)?, pin.namespace)?;
    let chart_revision = match (sources.chart_branch.as_ref(), resolved_chart) {
        (None, None) => sources.chart_revision.as_str(),
        (Some(_), Some(commit)) if committed::revision_id(commit) => commit,
        (Some(_), _) => {
            return Err("The chart branch requires an attested full Git commit.".into());
        }
        (None, Some(_)) => {
            return Err("An attested chart commit can only freeze a chart branch.".into());
        }
    };
    if sources.image_tag != before_tag {
        return Err("The Helm image.tag parameter must match the expected baseline tag.".into());
    }
    check_source(
        pin.chart_repository,
        &sources.chart_origin,
        chart_revision,
        managed.chart,
    )?;
    check_source(
        pin.values_repository,
        &sources.values_origin,
        &sources.values_revision,
        managed.values,
    )?;
    let values_revision = sources.values_revision.as_str();
    let candidate_values = if pin.advance_values {
        if values_revision != before_tag {
            return Err("The baseline image tag must match the pinned values commit.".into());
        }
        match managed.candidate_values {
            Some(checkout) => check_source(
                checkout.path(),
                &sources.values_origin,
                after_tag,
                Some(checkout),
            )?,
            None => require_commit(pin.values_repository, after_tag)?,
        }
        after_tag
    } else {
        if managed.candidate_values.is_some() {
            return Err(
                "Separate candidate values require advancing the pinned values commit.".into(),
            );
        }
        values_revision
    };
    let candidate_repository = managed
        .candidate_values
        .map_or(pin.values_repository, Checkout::path);

    let chart_index = sources.chart_index;
    let mut expected = sources.application;
    expected["spec"]["sources"][chart_index]["helm"]["parameters"][0]["value"] =
        Value::String(after_tag.into());
    let mut edit = edit_commit(&raw, &expected, before_tag, after_tag)
        .ok_or("The image.tag parameter must be an editable YAML scalar.")?;
    if pin.advance_values {
        expected["spec"]["sources"][1 - chart_index]["targetRevision"] =
            Value::String(candidate_values.into());
        edit = edit_commit(&edit, &expected, values_revision, candidate_values)
            .ok_or("The values targetRevision must be an editable YAML scalar.")?;
    }
    if let Some(branch) = sources.chart_branch.as_deref() {
        expected["spec"]["sources"][chart_index]["targetRevision"] =
            Value::String(chart_revision.into());
        edit = edit_chart_revision(&edit, &expected, branch, chart_revision)
            .ok_or("The chart targetRevision must be an editable YAML scalar.")?;
    }
    let patch = committed::line_patch(
        pin.application_file,
        &raw,
        &edit,
        1 + usize::from(pin.advance_values) + usize::from(resolved_chart.is_some()),
    )?;

    let workspace = tempfile::tempdir()?;
    let chart = workspace.path().join("chart");
    export_chart(
        pin.chart_repository,
        chart_revision,
        &sources.chart_path,
        &chart,
    )?;
    let set = if sources.force_string {
        "--set-string"
    } else {
        "--set"
    };
    let render = |tag: &str, repository: &Path, values_commit: &str| -> Result<String, Error> {
        let mut command = Command::new("helm");
        command
            .current_dir(workspace.path())
            .args(["template", &sources.release])
            .arg(&chart)
            .args([
                "--namespace",
                pin.namespace,
                "--dry-run=client",
                "--include-crds",
            ])
            .env("HELM_CONFIG_HOME", workspace.path().join("config"))
            .env("HELM_CACHE_HOME", workspace.path().join("cache"))
            .env("HELM_DATA_HOME", workspace.path().join("data"));
        for (index, path) in sources.values_files.iter().enumerate() {
            let copy = workspace.path().join(format!("values-{index}.yaml"));
            fs::write(&copy, committed::text(repository, values_commit, path)?)?;
            command.arg("-f").arg(copy);
        }
        let output = preparation::run(
            command.arg(set).arg(format!("image.tag={tag}")),
            Duration::from_secs(30),
        )
        .map_err(|_| "Helm could not render the pinned Application inputs.")?;
        if output.len() as u64 > MAX_RENDER_BYTES {
            return Err("Rendered manifests must be at most 1 MiB per revision.".into());
        }
        Ok(String::from_utf8(output)?)
    };
    let mut report = compare(
        &render(before_tag, pin.values_repository, values_revision)?,
        &render(after_tag, candidate_repository, candidate_values)?,
    )?;
    report.application_destination = Some(pin.namespace.into());
    report.verify_deployment_tag(
        pin.namespace,
        pin.deployment,
        pin.container,
        pin.before,
        pin.after,
    )?;
    Ok(patch)
}

fn application_sources(application: Value, namespace: &str) -> Result<ArgoHelmSources, Error> {
    let spec = &application["spec"];
    let name = application["metadata"]["name"]
        .as_str()
        .ok_or("The Application needs a name.")?;
    let destination = &spec["destination"];
    if destination["namespace"] != namespace
        || !(destination["server"] == "https://kubernetes.default.svc"
            && destination["name"].is_null()
            || destination["server"].is_null() && destination["name"] == "in-cluster")
        || !crate::kubernetes::dns_label(namespace)
    {
        return Err("The Application must target the requested in-cluster namespace.".into());
    }
    let Some([first, second]) = spec["sources"].as_array().map(Vec::as_slice) else {
        return Err("Supply one Git Helm source and one external Git values source.".into());
    };
    if !spec["source"].is_null() || !spec["sourceHydrator"].is_null() {
        return Err("Supply an Application using only the two declared sources.".into());
    }
    let (chart_index, chart, values) = match (first["helm"].is_object(), second["helm"].is_object())
    {
        (true, false) => (0, first, second),
        (false, true) => (1, second, first),
        _ => return Err("Supply exactly one Git Helm source.".into()),
    };
    require_fields(chart, &["repoURL", "targetRevision", "path", "helm"])?;
    require_fields(values, &["repoURL", "targetRevision", "ref"])?;
    let helm = &chart["helm"];
    require_fields(helm, &["releaseName", "valueFiles", "parameters"])?;
    let release = helm["releaseName"].as_str().unwrap_or(name);
    if !crate::kubernetes::dns_label(release) {
        return Err("Supply a Helm release with a lowercase DNS label.".into());
    }
    let Some([parameter]) = helm["parameters"].as_array().map(Vec::as_slice) else {
        return Err("Supply a single Helm image.tag parameter.".into());
    };
    require_fields(parameter, &["name", "value", "forceString"])?;
    let image_tag = parameter["value"]
        .as_str()
        .filter(|value| committed::revision_id(value))
        .filter(|_| {
            parameter["name"] == "image.tag"
                && (parameter["forceString"].is_null() || parameter["forceString"].is_boolean())
        })
        .ok_or("The Helm image.tag parameter must be a full Git commit tag.")?;
    let values_alias = values["ref"]
        .as_str()
        .filter(|alias| committed::relative_path(alias) && !alias.contains('/'))
        .ok_or("Supply a valid external values alias.")?;
    let values_files = helm["valueFiles"]
        .as_array()
        .filter(|files| !files.is_empty() && files.len() <= 16)
        .ok_or("Supply between one and sixteen ordered external values files.")?
        .iter()
        .map(|file| {
            file.as_str()
                .and_then(|path| path.strip_prefix('$'))
                .and_then(|file| file.split_once('/'))
                .filter(|(alias, path)| *alias == values_alias && committed::relative_path(path))
                .map(|(_, path)| path.into())
                .ok_or("Every values file must use the declared external Git alias and a safe relative path.")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let chart_origin = source_origin(chart)?;
    let chart_revision = chart["targetRevision"]
        .as_str()
        .filter(|value| committed::revision_id(value) || safe_chart_branch(value))
        .ok_or("The chart source must specify a full Git commit or a safe branch selector.")?;
    let chart_branch = (!committed::revision_id(chart_revision)).then(|| chart_revision.to_owned());
    let values_origin = source_origin(values)?;
    let values_revision = values["targetRevision"]
        .as_str()
        .filter(|value| committed::revision_id(value))
        .ok_or("The values source must pin a full Git commit.")?;
    let chart_path = chart["path"]
        .as_str()
        .filter(|path| *path == "." || committed::relative_path(path))
        .ok_or("Supply a repository-relative chart path.")?;
    Ok(ArgoHelmSources {
        chart_origin: chart_origin.into(),
        chart_revision: chart_revision.into(),
        chart_branch,
        chart_path: chart_path.into(),
        values_origin: values_origin.into(),
        values_revision: values_revision.into(),
        values_alias: values_alias.into(),
        values_files,
        image_tag: image_tag.into(),
        release: release.into(),
        chart_index,
        force_string: parameter["forceString"] == true,
        application,
    })
}

fn edit_commit(raw: &str, expected: &Value, before: &str, after: &str) -> Option<String> {
    raw.match_indices(before).take(64).find_map(|(offset, _)| {
        let mut edited = raw.to_owned();
        edited.replace_range(offset..offset + before.len(), after);
        parse(&edited)
            .is_ok_and(|application| &application == expected)
            .then_some(edited)
    })
}

fn edit_chart_revision(raw: &str, expected: &Value, branch: &str, commit: &str) -> Option<String> {
    let mut start = 0;
    let quoted = format!("\"{commit}\"");
    raw.split_inclusive('\n')
        .filter_map(|line| {
            let line_start = start;
            start += line.len();
            let (_, value) = line.split_once("targetRevision")?;
            let value_start = line_start + line.len() - value.len();
            Some(
                value
                    .match_indices(branch)
                    .map(move |(offset, _)| value_start + offset),
            )
        })
        .flatten()
        .take(64)
        .find_map(|offset| {
            [commit, &quoted].into_iter().find_map(|replacement| {
                let mut edited = raw.to_owned();
                edited.replace_range(offset..offset + branch.len(), replacement);
                parse(&edited)
                    .is_ok_and(|application| &application == expected)
                    .then_some(edited)
            })
        })
}

fn parse(contents: &str) -> Result<Value, Error> {
    let yaml = crate::strict_yaml::document(contents)
        .ok_or("Supply one unambiguous Application document.")?;
    let value =
        crate::kubernetes::yaml_json(&yaml).ok_or("Unsupported Application YAML values.")?;
    if value["kind"] != "Application" || value["apiVersion"] != "argoproj.io/v1alpha1" {
        return Err("Supply an Argo CD Application.".into());
    }
    Ok(value)
}

fn require_fields(value: &Value, allowed: &[&str]) -> Result<(), Error> {
    if value
        .as_object()
        .is_none_or(|fields| fields.keys().any(|key| !allowed.contains(&key.as_str())))
    {
        return Err(
            "The Application uses source or Helm options outside this render profile.".into(),
        );
    }
    Ok(())
}

fn source_origin(source: &Value) -> Result<&str, Error> {
    source["repoURL"]
        .as_str()
        .and_then(crate::remote_git::origin)
        .ok_or_else(|| "The Application source must declare an HTTPS Git origin.".into())
}

fn safe_chart_branch(value: &str) -> bool {
    let branch = value.strip_prefix("refs/heads/").unwrap_or(value);
    !branch.starts_with("refs/") && crate::remote_git::valid_tracking_branch(branch)
}

fn check_source(
    repository: &Path,
    origin: &str,
    revision: &str,
    managed: Option<&Checkout>,
) -> Result<(), Error> {
    if let Some(checkout) = managed {
        if checkout.path() != repository
            || checkout.origin() != origin
            || checkout.revision() != revision
        {
            return Err(
                "The managed checkout must match the committed Application source and revision."
                    .into(),
            );
        }
    } else {
        let configured = git_bytes(
            repository,
            &["config", "--local", "--get", "remote.origin.url"],
            4096,
        )?;
        let configured = std::str::from_utf8(&configured)?.trim_end_matches('\n');
        if crate::remote_git::origin(configured) != Some(origin) {
            return Err(
                "The local checkout origin must match the committed Application source.".into(),
            );
        }
    }
    require_commit(repository, revision)
}

fn require_commit(repository: &Path, revision: &str) -> Result<(), Error> {
    let commit = format!("{revision}^{{commit}}");
    if git_bytes(
        repository,
        &["--no-replace-objects", "rev-parse", "--verify", &commit],
        128,
    )? != format!("{revision}\n").as_bytes()
    {
        return Err("The pinned source revision must be available as a Git commit.".into());
    }
    Ok(())
}

fn export_chart(repository: &Path, revision: &str, path: &str, target: &Path) -> Result<(), Error> {
    let mut args = vec![
        "--no-replace-objects",
        "--literal-pathspecs",
        "ls-tree",
        "-r",
        "-z",
        revision,
        "--",
    ];
    if path != "." {
        args.push(path);
    }
    let entries = git_bytes(repository, &args, 512 * 1024)?;
    let entries = std::str::from_utf8(&entries)?
        .strip_suffix('\0')
        .ok_or("The committed chart is empty.")?;
    let prefix = format!("{path}/");
    let mut remaining = 64 * 1024 * 1024;
    for (index, entry) in entries.split('\0').enumerate() {
        let (meta, file) = entry
            .split_once('\t')
            .ok_or("Invalid committed chart entry.")?;
        let parts: Vec<_> = meta.split(' ').collect();
        let ["100644" | "100755", "blob", object] = parts.as_slice() else {
            return Err("The committed Helm chart must contain only regular files.".into());
        };
        let file = if path == "." {
            file
        } else {
            file.strip_prefix(&prefix)
                .ok_or("The committed Helm chart path must be a directory.")?
        };
        if !committed::revision_id(object)
            || !Path::new(file)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
            || file.is_empty()
            || index >= 512
        {
            return Err(
                "The Helm chart exceeds the supported Git tree limits or contains an invalid path."
                    .into(),
            );
        }
        let bytes = git_bytes(
            repository,
            &["--no-replace-objects", "cat-file", "blob", object],
            remaining,
        )?;
        remaining -= bytes.len();
        let destination = target.join(file);
        fs::create_dir_all(destination.parent().ok_or("Invalid chart path.")?)?;
        fs::write(destination, bytes)?;
    }
    Ok(())
}
