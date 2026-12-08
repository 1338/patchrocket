use std::{fs, path::Path, process::Command};

use serde_json::json;

use super::{Error, Store, TIME, id};

pub(super) fn vm_history(store: &mut Store<'_>) -> Result<(), Error> {
    let now = crate::worker::now();
    for (label, status) in [
        ("approval", "awaiting_approval"),
        ("live-approval", "awaiting_approval"),
        ("verification", "unverified"),
        ("verified", "verified"),
    ] {
        let target = format!("fixture@{label}.example.invalid");
        let name = format!("Package queue fixture {label}");
        let asset = store.asset(
            "linux",
            &format!("ssh/{target}"),
            &name,
            json!({"ssh_alias":target,"manager":"APT","distribution":"debian"}),
        )?;
        store.connection(
            "vm",
            &name,
            json!({
                "target":target,"credential":"fixture:vm-package","package_updates":true,
                "last_discovery":{"status":"complete","asset_id":asset},
            }),
        )?;
        let attempt = id(&format!("patchrocket fixture package attempt:{label}"));
        let attempt = &attempt[..32];
        let plan = json!({
            "machine":"a".repeat(64),"name":"openssl","architecture":"amd64","previous":"3.0.2-1","version":"3.0.2-2",
        });
        let mut job = json!({
            "id":attempt,"asset":asset,"target":target,"package":"openssl:amd64","actor":"fixture-admin",
            "status":status,"plan":plan,"updated_at":now,
            "expires_at":if label=="live-approval" {now+900} else {now-10},
        });
        if status != "awaiting_approval" {
            let verified = status == "verified";
            job["observed"] = json!({"name":"openssl","architecture":"amd64","at":TIME,"version":if verified {"3.0.2-2"} else {"3.0.2-1"}});
            job["result"] = json!(if verified {
                "A fresh SSH check confirmed the approved package version."
            } else {
                "The VM reported a different installed version."
            });
        }
        store.setting(&format!("vm-package:{}", &asset[..48]), job.clone())?;
        let mut queued = job.clone();
        queued["status"] = json!("plan_queued");
        package_event(store, attempt, 0, "plan_queued", &queued)?;
        if status == "verified" {
            let mut approved = job.clone();
            approved["status"] = json!("apply_queued");
            approved["actor"] = json!("fixture-admin");
            approved
                .as_object_mut()
                .ok_or("Invalid fixture package record.")?
                .remove("observed");
            package_event(store, attempt, 1, "apply_queued", &approved)?;
            job["actor"] = json!("worker");
        }
        package_event(store, attempt, 2, status, &job)?;
        if status == "verified" {
            for number in 1..=49 {
                let historical = id(&format!("patchrocket fixture package history:{number}"));
                let historical = &historical[..32];
                queued["id"] = json!(historical);
                package_event(store, historical, number * 2, "plan_queued", &queued)?;
                let mut canceled = queued.clone();
                canceled["status"] = json!("cancelled");
                canceled["plan"]["version"] = json!(format!("3.0.2-{}", number + 2));
                package_event(store, historical, number * 2 + 1, "cancelled", &canceled)?;
            }
        }
    }
    Ok(())
}

fn package_event(
    store: &mut Store<'_>,
    attempt: &str,
    sequence: usize,
    state: &str,
    data: &serde_json::Value,
) -> Result<(), Error> {
    let event = format!("{sequence:020}-{attempt}");
    store.insert(
        "INSERT INTO audit(id,change_id,kind,created_at,data) VALUES ($1,$2,$3,$4,$5)",
        &[
            &event,
            attempt,
            &format!("vm_package.{state}"),
            TIME,
            &data.to_string(),
        ],
    )
}

pub(super) fn executable_builds(store: &mut Store<'_>, scratch: &Path) -> Result<(), Error> {
    let root = scratch.join("executable-builds");
    fs::create_dir(&root)?;
    let checkout = root.join("source");
    fs::create_dir(&checkout)?;
    git(&checkout, &["init", "-q"])?;
    fs::write(checkout.join("README.md"), "Fixture source\n")?;
    fs::create_dir(checkout.join("tools"))?;
    fs::write(
        checkout.join("tools/build.sh"),
        "#!/bin/sh\nset -eu\nmkdir -p \"$(dirname \"$1\")\"\nprintf '#!/bin/sh\\nexit 0\\n' >\"$1\"\nchmod +x \"$1\"\n",
    )?;
    fs::write(
        checkout.join("tools/test.sh"),
        "#!/bin/sh\nset -eu\ntest -x \"$1\"\n\"$1\"\n",
    )?;
    git(
        &checkout,
        &["add", "README.md", "tools/build.sh", "tools/test.sh"],
    )?;
    git(&checkout, &["commit", "-qm", "Installed revision"])?;
    let installed = git(&checkout, &["rev-parse", "HEAD"])?;
    fs::write(checkout.join("README.md"), "Fixture source update\n")?;
    git(&checkout, &["commit", "-qam", "Fixing revision"])?;
    let candidate = git(&checkout, &["rev-parse", "HEAD"])?;

    let checkout = checkout
        .to_str()
        .ok_or("Fixture checkout path is not UTF-8.")?;
    let source = store.asset(
        "repository",
        checkout,
        "Fixture build source",
        json!({"path":checkout,"revision":installed,"editable":[],"demo":false}),
    )?;
    const RUNNER: &str = "#!/bin/sh\nexit 0\n";
    let path = root.join("fixture-runner");
    fs::write(&path, RUNNER)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let digest = id(RUNNER);
    let profile = json!({
        "path":path,"host":"","target":"","port":"","repository":source,"revision":installed,"digest":digest,
        "builder":format!("sha256:{}","e".repeat(64)),"output":"dist/fixture-runner","build":"tools/build.sh","test":"tools/test.sh",
    });
    let binary = store.asset(
        "binary",
        "fixture-primary-runner",
        "Fixture runner",
        profile.clone(),
    )?;
    let mut other_profile = profile.clone();
    other_profile["path"] = json!(root.join("missing-runner"));
    let other = store.asset(
        "binary",
        "fixture-other-runner",
        "Other runner",
        other_profile.clone(),
    )?;
    store.insert(
        "UPDATE assets SET observed_at=$1 WHERE id=$2",
        &["2026-11-20T07:00:00+00:00", &binary],
    )?;
    for number in 1..=20 {
        let mut comparison = profile.clone();
        comparison["path"] = json!(format!("/opt/fixture-runner/comparison-{number}"));
        store.asset(
            "binary",
            &format!("fixture-comparison-runner-{number}"),
            &format!("Fixture comparison {number:02}"),
            comparison,
        )?;
    }
    for (prefix, title, target, approved, status, recorded_profile) in [
        (
            "a",
            "Matching installation build",
            &binary,
            digest.clone(),
            "approved",
            &profile,
        ),
        (
            "b",
            "Mismatched installation build",
            &binary,
            "b".repeat(64),
            "approved",
            &profile,
        ),
        (
            "c",
            "Unrelated executable build",
            &other,
            "c".repeat(64),
            "approved",
            &other_profile,
        ),
        (
            "d",
            "Executable ready for approval",
            &other,
            "d".repeat(64),
            "awaiting_approval",
            &other_profile,
        ),
    ] {
        store.change(
            &prefix.repeat(24),
            &source,
            "",
            status,
            "standalone-binary",
            json!({
                "title":title,"revision":installed,"binary_sha256":approved,
                "plan":{"binary":target,"candidate":candidate,"profile":recorded_profile},
            }),
        )?;
    }
    store.event(
        &"c".repeat(24),
        "check",
        json!({"label":"Installed executable SHA-256","passed":false,"round":0,"log":digest}),
    )
}

fn git(checkout: &Path, args: &[&str]) -> Result<String, Error> {
    let output = Command::new("git")
        .current_dir(checkout)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "Fixture Git command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}
