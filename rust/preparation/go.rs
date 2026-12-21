use super::*;

// Restrict the resolver to an existing direct requirement. Local replacements,
// toolchain downloads and parent workspaces cannot be reconstructed in isolation.
fn requirement(manifest: &[u8], package: &str) -> Result<String, Failure> {
    let mut group = false;
    let mut found = None;
    for line in std::str::from_utf8(manifest)?.lines() {
        let (body, comment) = line.split_once("//").unwrap_or((line, ""));
        let words: Vec<_> = body.split_whitespace().collect();
        let dep = match words.as_slice() {
            ["replace", ..] => {
                return Err(
                    "Go modules with replacements require a separate build profile.".into(),
                );
            }
            ["require", "("] => {
                group = true;
                continue;
            }
            [")"] => {
                group = false;
                continue;
            }
            ["require", name, v] => Some((*name, *v)),
            [name, v] if group => Some((*name, *v)),
            _ => None,
        };
        if let Some((name, v)) = dep
            && name == package
        {
            if found.is_some() || comment.trim_start().starts_with("indirect") {
                return Err("Select a single direct Go module requirement.".into());
            }
            found = Some(v.to_owned());
        }
    }
    found.ok_or_else(|| "The selected Go module must be a direct dependency.".into())
}

fn tool(
    config: &Value,
    work: &Path,
    cmd: &[&str],
    write: bool,
    network: bool,
) -> Result<bool, Failure> {
    let cache = work
        .parent()
        .ok_or("Missing sandbox parent.")?
        .join("go-cache");
    if !cache.exists() {
        fs::create_dir(&cache)?;
    }
    let mount = format!(
        "type=bind,source={},target=/cache",
        cache.to_str().ok_or("Invalid scratch path.")?
    );
    Ok(sandbox_with(
        config,
        work,
        cmd,
        write,
        network,
        None,
        &[
            "--mount",
            &mount,
            "--env",
            "GOPATH=/cache",
            "--env",
            "GOTMPDIR=/cache",
            "--env",
            "GOCACHE=/cache/build",
            "--env",
            "GOMODCACHE=/cache/pkg/mod",
            "--env",
            "GOFLAGS=-modcacherw",
            "--env",
            "GOWORK=off",
            "--env",
            "GOTOOLCHAIN=local",
            "--env",
            "GOMAXPROCS=4",
            "--env",
            "GOENV=off",
        ],
    ))
}

pub(super) fn prepare(
    config: &Value,
    work: &Path,
    plan: &Plan,
    evidence: &mut Vec<(&'static str, Value)>,
) -> Result<(), Failure> {
    let installed = requirement(&read_regular(&work.join("go.mod"))?, &plan.package)?;
    if version(&installed) != version(&plan.installed)
        || work.join("vendor").try_exists()?
        || work.join("go.work").try_exists()?
    {
        return Err("Rescan this Go project or use a standalone module without vendored dependencies or workspaces.".into());
    }
    let arg = format!("{}@v{}", plan.package, plan.fixed.trim_start_matches('v'));
    for (label, cmd) in [
        ("Resolve Go module", vec!["go", "get", &arg]),
        ("Tidy Go module", vec!["go", "mod", "tidy"]),
    ] {
        let passed = tool(config, work, &cmd, true, true)?;
        evidence.push(("check", json!({"label":label,"passed":passed,"round":0})));
        if !passed {
            return Err(format!("{label} failed. Check the Go worker image, resolver network and module constraints.").into());
        }
    }
    Ok(())
}

pub(super) fn verify(
    config: &Value,
    work: &Path,
    plan: &Plan,
    checks: &mut Vec<(&'static str, bool)>,
) -> Result<(), Failure> {
    let actual = requirement(&read_regular(&work.join("go.mod"))?, &plan.package)?;
    if version(&actual) != version(&plan.fixed) {
        return Err("The resolved Go version differs from the reviewed fix.".into());
    }
    check(
        checks,
        "Go module download",
        tool(config, work, &["go", "mod", "download"], false, true)?,
    )?;
    check(
        checks,
        "Go module verification",
        tool(config, work, &["go", "mod", "verify"], false, false)?,
    )?;
    check(
        checks,
        "Go tests",
        tool(
            config,
            work,
            &["go", "test", "-mod=readonly", "-count=1", "./..."],
            false,
            false,
        )?,
    )?;
    Ok(())
}

#[test]
fn accepts_only_unambiguous_direct_requirements() {
    let name = "example.org/team/lib";
    assert_eq!(
        requirement(b"require (\n example.org/team/lib v1.2.3\n)", name).unwrap(),
        "v1.2.3"
    );
    for manifest in [
        "require example.org/team/lib v1.2.3 // indirect",
        "require example.org/team/lib v1.2.3\nreplace example.org/team/lib => ../other",
        "require other v1.2.3",
    ] {
        assert!(requirement(manifest.as_bytes(), name).is_err());
    }
}
