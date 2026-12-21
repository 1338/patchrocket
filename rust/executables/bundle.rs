//! Host-independent builds use the same approval, artifact and rebuild pipeline as installed files.
use super::*;

pub(super) fn identity(repository: &str, name: &str) -> Result<String, Invalid> {
    if name.len() > 80 || name.contains('/') || !committed::relative_path(name) {
        return Err(invalid(
            "bundle_name",
            "Use a short bundle name with letters, digits, dots, underscores or hyphens.",
        ));
    }
    Ok(format!(
        "{:x}",
        Sha256::digest(format!("binary-bundle/{repository}/{name}"))
    ))
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Output<'a> {
    pub source: &'a str,
    pub destination: &'a str,
}

fn overlap(a: &str, b: &str) -> bool {
    Path::new(a).starts_with(b) || Path::new(b).starts_with(a)
}

pub(super) fn outputs(profile: &Value) -> Result<Vec<Output<'_>>, Invalid> {
    let mut files = vec![Output {
        source: text(profile, "output"),
        destination: text(profile, "path"),
    }];
    if profile["delivery"] != "bundle" {
        return Ok(files);
    }
    identity(text(profile, "repository"), text(profile, "bundle_name"))?;
    let image = text(profile, "base_image");
    if !image.is_empty() && (!image.contains('@') || !builder(image)) {
        return Err(invalid(
            "base_image",
            "Pin the base image by repository and SHA-256 digest.",
        ));
    }
    let additional = text(profile, "additional");
    let bad_line = || {
        invalid(
            "additional",
            "Use one output path and one absolute destination per line, separated by a space.",
        )
    };
    if additional.len() > 16384 {
        return Err(bad_line());
    }
    for line in additional.lines().filter(|line| !line.trim().is_empty()) {
        let mut parts = line.split_ascii_whitespace();
        let source = parts.next().ok_or_else(bad_line)?;
        let destination = parts.next().ok_or_else(bad_line)?;
        if parts.next().is_some()
            || !committed::relative_path(source)
            || source.len() > 240
            || !installed_path(destination)
        {
            return Err(bad_line());
        }
        if files.len() == 32
            || files
                .iter()
                .any(|file| overlap(source, file.source) || overlap(destination, file.destination))
        {
            return Err(invalid(
                "additional",
                "Use up to 32 files with distinct, non-overlapping outputs and destinations.",
            ));
        }
        files.push(Output {
            source,
            destination,
        });
    }
    Ok(files)
}

// The caller authenticates the operator and validates the whole approved artifact first.
// Select by manifest position only. Never accept a path or extract the archive to disk.
pub(super) fn download(
    data: &Value,
    bytes: Vec<u8>,
    index: Option<usize>,
) -> Option<(String, Vec<u8>)> {
    let profile = &data["plan"]["profile"];
    if profile["delivery"] != "bundle" {
        let path = text(profile, "path");
        return (index.is_none() && installed_path(path))
            .then(|| (path.rsplit('/').next().unwrap().to_owned(), bytes));
    }
    let Some(index) = index else {
        let name = text(profile, "bundle_name");
        identity(text(profile, "repository"), name).ok()?;
        let hash = text(data, "binary_sha256");
        return digest(hash).then(|| (format!("{name}-{}.tar", &hash[..16]), bytes));
    };
    let files = outputs(profile).ok()?;
    let path = files.get(index)?.destination;
    let metadata = data["binary_files"].get(index)?;
    if !installed_path(path) || metadata["path"] != path {
        return None;
    }
    let mut archive = tar::Archive::new(bytes.as_slice());
    let entry = archive.entries().ok()?.nth(index)?.ok()?;
    if !entry.header().entry_type().is_file()
        || entry.path().ok()?.as_ref() != Path::new(&format!("rootfs{path}"))
        || !(1..=MAX_BINARY).contains(&entry.size())
        || metadata["bytes"] != entry.size()
    {
        return None;
    }
    let mut contents = Vec::new();
    entry.take(MAX_BINARY + 1).read_to_end(&mut contents).ok()?;
    (metadata["sha256"] == format!("{:x}", Sha256::digest(&contents)))
        .then(|| (path.rsplit('/').next().unwrap().to_owned(), contents))
}

// Fixed modes, owners, ordering and timestamps make independent builds byte-comparable.
fn append(
    archive: &mut tar::Builder<Vec<u8>>,
    path: &str,
    mode: u32,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(mode);
    header.set_size(bytes.len() as u64);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    archive
        .append_data(&mut header, path, bytes)
        .map_err(|_| "Could not write the deployment archive.")
}

pub(super) fn pack(
    profile: &Value,
    candidate: &str,
    builder_id: &str,
    patch: &str,
    files: &[(Output<'_>, Vec<u8>)],
) -> Result<(Vec<u8>, Value), &'static str> {
    let mut archive = tar::Builder::new(Vec::new());
    let mut manifest = Vec::new();
    let mut sums = String::new();
    for (output, bytes) in files {
        let path = format!("rootfs{}", output.destination);
        let hash = format!("{:x}", Sha256::digest(bytes));
        append(&mut archive, &path, 0o755, bytes)?;
        manifest.push(json!({"output":output.source,"path":output.destination,"sha256":hash,"bytes":bytes.len(),"mode":"0755"}));
        sums.push_str(&format!("{hash}  {path}\n"));
    }
    let base = text(profile, "base_image");
    let from = if base.is_empty() {
        "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}".to_owned()
    } else {
        format!("FROM {base}")
    };
    let dockerfile = format!("{from}\nCOPY rootfs/ /\n");
    let metadata = json!({
        "format": "patchrocket-bundle-v1", "name":profile["bundle_name"],
        "repository":profile["repository"], "baseline":profile["revision"], "commit":candidate,
        "patch_sha256":format!("{:x}", Sha256::digest(patch.as_bytes())),
        "builder":profile["builder"], "builder_id":builder_id, "base_image":profile["base_image"],
        "build":profile["build"], "test":profile["test"], "files":manifest
    })
    .to_string();
    for (name, contents) in [("Dockerfile", dockerfile), ("manifest.json", metadata)] {
        append(&mut archive, name, 0o644, contents.as_bytes())?;
        sums.push_str(&format!(
            "{:x}  {name}\n",
            Sha256::digest(contents.as_bytes())
        ));
    }
    append(&mut archive, "SHA256SUMS", 0o644, sums.as_bytes())?;
    let bytes = archive
        .into_inner()
        .ok()
        .filter(|bytes| bytes.len() as u64 <= MAX_BINARY)
        .ok_or("The complete deployment archive must fit within 128 MiB.")?;
    Ok((bytes, Value::Array(manifest)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn recipe() -> Value {
        json!({
            "delivery":"bundle", "bundle_name":"php-linux-amd64", "repository":"r",
            "output":"dist/php", "path":"/usr/local/bin/php",
            "additional":"dist/php-fpm /usr/local/sbin/php-fpm",
            "base_image":format!("example.test:5000/base@sha256:{}", "a".repeat(64)),
            "builder":format!("sha256:{}", "b".repeat(64)), "revision":"baseline",
            "build":"build.sh", "test":"test.sh"
        })
    }

    #[test]
    fn refuses_ambiguous_destinations_paths_and_unpinned_images() {
        let mut profile = recipe();
        for bad in [
            "dist/php-fpm /usr/local/bin/php",
            "dist/php-fpm /usr/local/bin/php/extra",
            "dist/php-fpm /usr/local",
            "dist/php /usr/local/sbin/php-fpm",
            "dist/../php /usr/local/sbin/php-fpm",
            "dist/php-fpm /../secret",
            "dist/php-fpm opt/service",
            "dist/php-fpm /opt/service ignored",
        ] {
            profile["additional"] = json!(bad);
            assert!(outputs(&profile).is_err(), "{bad}");
        }
        profile["additional"] = json!(
            (0..32)
                .map(|i| format!("out{i} /opt/app{i}\n"))
                .collect::<String>()
        );
        assert!(outputs(&profile).is_err());
        profile["additional"] = json!("");
        for bad in [
            "alpine:latest",
            "sha256:aaaa",
            "image\nRUN anything",
            "base@sha256:b",
        ] {
            profile["base_image"] = json!(bad);
            assert!(outputs(&profile).is_err());
        }
        for bad in ["", "a/b", "invalid name", "bad\"name", ".."] {
            assert!(identity("r", bad).is_err());
        }
        assert_ne!(identity("r", "php").unwrap(), identity("s", "php").unwrap());
    }

    #[test]
    fn reproducible_tar_binds_the_pinned_base_source_and_all_executables() {
        let profile = recipe();
        let files = outputs(&profile)
            .unwrap()
            .into_iter()
            .map(|output| (output, output.source.as_bytes().to_vec()))
            .collect::<Vec<_>>();
        let build = |revision| pack(&profile, revision, "builder", "diff", &files).unwrap();
        let (archive, metadata) = build("fix");
        assert_eq!(archive, build("fix").0);
        assert_ne!(archive, build("other").0);
        let mut data = json!({"plan":{"profile":profile},"binary_files":metadata});
        assert_eq!(
            download(&data, archive.clone(), Some(1)),
            Some(("php-fpm".to_owned(), b"dist/php-fpm".to_vec()))
        );
        assert!(download(&data, archive.clone(), Some(2)).is_none());
        data["binary_files"][0]["sha256"] = json!("invalid");
        assert!(download(&data, archive.clone(), Some(0)).is_none());
        let mut contents = BTreeMap::new();
        for entry in tar::Archive::new(archive.as_slice()).entries().unwrap() {
            let mut entry = entry.unwrap();
            let name = entry.path().unwrap().to_str().unwrap().to_owned();
            assert!(entry.header().entry_type().is_file());
            assert_eq!(entry.header().mtime().unwrap(), 0);
            assert_eq!(
                entry.header().mode().unwrap(),
                if name.starts_with("rootfs/") {
                    0o755
                } else {
                    0o644
                }
            );
            let mut bytes = String::new();
            entry.read_to_string(&mut bytes).unwrap();
            assert!(contents.insert(name, bytes).is_none());
        }
        assert_eq!(contents.len(), 5);
        assert_eq!(
            contents["Dockerfile"],
            format!("FROM {}\nCOPY rootfs/ /\n", text(&profile, "base_image"))
        );
        let manifest: Value = serde_json::from_str(&contents["manifest.json"]).unwrap();
        assert_eq!(manifest["commit"], "fix");
        assert_eq!(manifest["baseline"], "baseline");
        assert_eq!(manifest["files"].as_array().unwrap().len(), 2);
        for file in manifest["files"].as_array().unwrap() {
            let path = format!("rootfs{}", text(file, "path"));
            let hash = format!("{:x}", Sha256::digest(contents[&path].as_bytes()));
            assert_eq!(file["sha256"], hash);
            assert!(contents["SHA256SUMS"].contains(&format!("{hash}  {path}\n")));
        }
    }
}
