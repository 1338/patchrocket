use std::{fs, path::Path};

use super::{Error, MAX_CHART_BYTES, compare_helm_values};
use crate::{committed, iac_preparation, strict_yaml};

pub enum HelmChart<'a> {
    Local(&'a Path),
    Committed(&'a str),
}

pub struct HelmPin<'a> {
    pub chart: HelmChart<'a>,
    pub chart_sha256: &'a str,
    pub release: &'a str,
    pub namespace: &'a str,
    pub repository: &'a Path,
    pub revision: &'a str,
    pub values_file: &'a str,
    pub pin_file: &'a str,
    pub value_path: &'a str,
    pub deployment: &'a str,
    pub container: &'a str,
    pub before: &'a str,
    pub after: &'a str,
}

pub fn prepare_helm_pin(pin: &HelmPin<'_>) -> Result<String, Error> {
    let replacement = iac_preparation::replacement_pin(pin.before, pin.after)
        .ok_or("Supply different digest pins from the same upstream image repository.")?;
    let values = committed::text(pin.repository, pin.revision, pin.values_file)?;
    let baseline = committed::text(pin.repository, pin.revision, pin.pin_file)?;
    let candidate = edit_pin(&baseline, pin.value_path, pin.before, &replacement)?;
    let workspace = tempfile::tempdir()?;
    let committed_chart = workspace.path().join("chart.tgz");
    let chart = match pin.chart {
        HelmChart::Local(path) => path,
        HelmChart::Committed(file) => {
            if Path::new(file).extension().is_none_or(|ext| ext != "tgz") {
                return Err("Supply a committed Helm chart package (.tgz).".into());
            }
            fs::write(
                &committed_chart,
                committed::bytes(pin.repository, pin.revision, file, MAX_CHART_BYTES)?,
            )?;
            &committed_chart
        }
    };
    let shared_path = workspace.path().join("shared.yaml");
    let baseline_path = workspace.path().join("baseline.yaml");
    let candidate_path = workspace.path().join("candidate.yaml");
    fs::write(&shared_path, values)?;
    fs::write(&baseline_path, &baseline)?;
    fs::write(&candidate_path, &candidate)?;
    let comparison = compare_helm_values(
        chart,
        pin.release,
        pin.namespace,
        &shared_path,
        &baseline_path,
        &candidate_path,
        Some(pin.chart_sha256),
    )?;
    comparison.verify_deployment_pin(
        pin.namespace,
        pin.deployment,
        pin.container,
        pin.before,
        &replacement,
    )?;
    Ok(committed::single_line_patch(
        pin.pin_file,
        &baseline,
        &candidate,
    )?)
}

fn edit_pin(raw: &str, path: &str, before: &str, after: &str) -> Result<String, Error> {
    if !committed::relative_path(path) {
        return Err("Supply a slash-separated YAML mapping path to the image pin.".into());
    }
    let read = |raw: &str| {
        let document = strict_yaml::document(raw)?;
        path.split('/')
            .fold(&document, |parent, key| &parent[key])
            .as_str()
            .map(str::to_owned)
    };
    let (_, before_digest) = before
        .rsplit_once('@')
        .ok_or("Expected a baseline digest.")?;
    let (_, after_digest) = after
        .rsplit_once('@')
        .ok_or("Expected a candidate digest.")?;
    let selected = read(raw);
    let (before, after) = if selected.as_deref() == Some(before) {
        (before, after)
    } else if selected.as_deref() == Some(before_digest) {
        (before_digest, after_digest)
    } else {
        return Err(
            "The selected Helm value does not contain the expected baseline image pin.".into(),
        );
    };
    let key = path.rsplit('/').next().unwrap_or(path);
    // Let the YAML parser identify which matching line belongs to the selected mapping.
    let mut marked = String::with_capacity(raw.len());
    let mut matches = Vec::new();
    let mut offset = 0;
    for line in raw.split_inclusive('\n') {
        let value = line
            .trim_start()
            .strip_prefix(key)
            .and_then(|line| line.strip_prefix(':'));
        let scalar = value.map(|value| value.split('#').next().unwrap_or(value).trim());
        if scalar.is_some_and(|scalar| {
            scalar == before
                || scalar.strip_prefix('"').and_then(|s| s.strip_suffix('"')) == Some(before)
                || scalar.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) == Some(before)
        }) {
            let position = line
                .find(before)
                .ok_or("Could not locate the Helm image pin.")?;
            matches.push(offset + position);
            let marker = format!("patchrocket-image-pin-{}", matches.len());
            marked.push_str(&line.replacen(before, &marker, 1));
        } else {
            marked.push_str(line);
        }
        offset += line.len();
    }
    let position = read(&marked)
        .and_then(|value| {
            value
                .strip_prefix("patchrocket-image-pin-")?
                .parse::<usize>()
                .ok()
        })
        .and_then(|index| matches.get(index.checked_sub(1)?).copied())
        .ok_or("The selected Helm image pin must be an editable scalar on its own line.")?;
    let mut edited = raw.to_owned();
    edited.replace_range(position..position + before.len(), after);
    Ok(edited)
}

#[cfg(test)]
#[test]
fn edits_qualified_image_or_digest_without_changing_other_values() {
    let before = format!("registry.example.test/shop@sha256:{}", "a".repeat(64));
    let after = format!("registry.example.test/shop@sha256:{}", "b".repeat(64));
    let original = format!("image:\n  primary: \"{before}\" # retain\n  secondary: {before}\n");
    let edited = edit_pin(&original, "image/primary", &before, &after).unwrap();
    assert_eq!(
        edited,
        format!("image:\n  primary: \"{after}\" # retain\n  secondary: {before}\n")
    );
    let (_, digest) = before.split_once('@').unwrap();
    assert_eq!(
        edit_pin(&format!("pin: {digest}\n"), "pin", &before, &after).unwrap(),
        format!("pin: sha256:{}\n", "b".repeat(64))
    );
    assert!(edit_pin(&original, "image/missing", &before, &after).is_err());
    let original = format!("acceptance:\n  image: {before}\nproduction:\n  image: {before}\n");
    assert_eq!(
        edit_pin(&original, "production/image", &before, &after).unwrap(),
        format!("acceptance:\n  image: {before}\nproduction:\n  image: {after}\n")
    );
}
