use std::time::Duration;

use serde_json::{Value, json};

use crate::linux_hosts;

const SCRIPT: &str = include_str!("../../resources/vm-packages/apt.sh");
const INVALID: &str = "The worker could not validate package evidence from the VM.";

pub(crate) fn valid_package(package: &str) -> bool {
    let (name, architecture) = package.split_once(':').unwrap_or((package, ""));
    valid_name(name) && (!package.contains(':') || valid_arch(architecture))
}

fn valid_name(name: &str) -> bool {
    (2..=128).contains(&name.len())
        && lowercase_or_digit(name.as_bytes()[0])
        && name
            .bytes()
            .all(|byte| lowercase_or_digit(byte) || b"+.-".contains(&byte))
}

fn valid_arch(arch: &str) -> bool {
    (1..=32).contains(&arch.len())
        && lowercase_or_digit(arch.as_bytes()[0])
        && arch
            .bytes()
            .all(|byte| lowercase_or_digit(byte) || byte == b'-')
}

fn lowercase_or_digit(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn valid_machine(machine: &str) -> bool {
    machine.len() == 64
        && machine
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(crate) fn valid_version(version: &str) -> bool {
    (1..=200).contains(&version.len())
        && version.as_bytes()[0].is_ascii_digit()
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".:+~-".contains(&byte))
}

pub(super) const SCHEDULE_EXPIRED: &str =
    "The package maintenance window or approval expired before SSH dispatch.";

pub(super) fn run(
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    connection: &Value,
    job: &Value,
    operation: &str,
) -> Result<Value, &'static str> {
    let package = job["package"]
        .as_str()
        .filter(|value| valid_package(value))
        .ok_or(INVALID)?;
    let (machine, arch, previous, version) = match operation {
        "plan" => ("", "", "", ""),
        "apply" | "observe" | "rollback-plan" | "rollback-apply" => {
            let plan = &job["plan"];
            (
                plan["machine"]
                    .as_str()
                    .filter(|v| valid_machine(v))
                    .ok_or(INVALID)?,
                plan["architecture"]
                    .as_str()
                    .filter(|v| valid_arch(v))
                    .ok_or(INVALID)?,
                plan["previous"]
                    .as_str()
                    .filter(|v| valid_version(v))
                    .ok_or(INVALID)?,
                plan["version"]
                    .as_str()
                    .filter(|v| valid_version(v))
                    .ok_or(INVALID)?,
            )
        }
        _ => return Err(INVALID),
    };
    let (target, bundle) = linux_hosts::credentials_with(connection, resolve)?;
    let (_, _, port) = linux_hosts::ssh_settings(&bundle, &connection["port"])?;
    if job["asset"] != linux_hosts::ssh_asset_id(target, port)
        && job["asset"] != linux_hosts::legacy_ssh_asset_id(target)
    {
        return Err("The effective SSH port changed. Collect host inventory again.");
    }
    // Every substituted field is constrained to shell-independent ASCII tokens.
    let script = format!(
        "export LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l\nset -- '{operation}' '{package}' '{machine}' '{arch}' '{previous}' '{version}'\n{SCRIPT}"
    );
    let apply = matches!(operation, "apply" | "rollback-apply");
    let command: &[&str] = if apply && !target.starts_with("root@") {
        &["sudo", "-n", "--", "/bin/sh", "-s"]
    } else {
        &["/bin/sh", "-s"]
    };
    if apply
        && let Some(closes) = job["dispatch_window"]["ends_at"].as_i64()
        && crate::worker::now() >= closes.min(job["expires_at"].as_i64().unwrap_or(closes))
    {
        return Err(SCHEDULE_EXPIRED);
    }
    let (success, output) = linux_hosts::run_ssh(
        target,
        &connection["port"],
        &bundle,
        script.as_bytes(),
        command,
        4096,
        Duration::from_secs(if apply { 600 } else { 90 }),
    )?;
    if !success {
        return Err(match output.trim() {
            "unsupported_os" => "The SSH host did not report Ubuntu or Debian.",
            "missing_identity" => "The host has no machine ID for binding the approval to this VM.",
            "not_installed" => "The selected package is not installed.",
            "ambiguous_package" => {
                "Multiple architectures match. Select a package with its architecture."
            }
            "identity_changed" => "The VM identity or package architecture changed.",
            "version_changed" => {
                "The installed version or APT candidate changed. Prepare a new plan."
            }
            "held_package" => "The selected package is held.",
            "unhealthy_packages" => "dpkg reported pending or inconsistent package state.",
            "no_upgrade" => "There is no newer candidate in the host’s current APT indexes.",
            "simulation_failed" => "APT could not simulate the exact package transition.",
            "additional_changes" => "APT could not confirm a single-package transition.",
            "busy" => "Another PatchRocket package update is in progress on this VM.",
            "install_failed" => {
                "APT did not complete the install. Check the VM’s package manager logs."
            }
            _ => {
                "The VM package operation failed. Check SSH, package manager access and sudo for applies."
            }
        });
    }
    if apply {
        return Ok(Value::Null);
    }
    parse(package, operation, &output)
}

fn parse(package: &str, operation: &str, output: &str) -> Result<Value, &'static str> {
    let fields = output
        .trim_end_matches(['\r', '\n'])
        .split('\t')
        .collect::<Vec<_>>();
    let (identity, name, architecture, installed, candidate, reboot_marker, boot_hash) =
        match (operation, fields.as_slice()) {
            ("plan" | "rollback-plan", [identity, name, arch, installed, candidate])
                if valid_version(candidate) && candidate != installed =>
            {
                (
                    *identity,
                    *name,
                    *arch,
                    *installed,
                    Some(*candidate),
                    None,
                    None,
                )
            }
            ("observe", [identity, name, arch, installed]) => {
                (*identity, *name, *arch, *installed, None, None, None)
            }
            (
                "observe",
                [
                    identity,
                    name,
                    arch,
                    installed,
                    marker @ ("present" | "absent"),
                ],
            ) => (
                *identity,
                *name,
                *arch,
                *installed,
                None,
                Some(*marker == "present"),
                None,
            ),
            (
                "observe",
                [
                    identity,
                    name,
                    arch,
                    installed,
                    marker @ ("present" | "absent"),
                    boot,
                ],
            ) if boot.is_empty() || valid_machine(boot) => (
                *identity,
                *name,
                *arch,
                *installed,
                None,
                Some(*marker == "present"),
                (!boot.is_empty()).then_some(*boot),
            ),
            _ => return Err(INVALID),
        };
    let (expected, arch) = package.split_once(':').unwrap_or((package, ""));
    if !valid_machine(identity)
        || !valid_name(name)
        || !valid_arch(architecture)
        || !valid_version(installed)
        || expected != name
        || (!arch.is_empty() && architecture != arch)
    {
        return Err(INVALID);
    }
    let mut result =
        json!({"machine":identity,"name":name,"architecture":architecture,"version":installed});
    if let Some(candidate) = candidate {
        result["previous"] = json!(installed);
        result["version"] = json!(candidate);
    }
    if let Some(marker) = reboot_marker {
        result["reboot_marker"] = json!(marker);
    }
    if let Some(boot) = boot_hash {
        result["boot_hash"] = json!(boot);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_evidence_must_match_the_requested_name_and_architecture() {
        let machine = "a".repeat(64);
        let plan = format!("{machine}\tlibc6\tamd64\t2.36-9+deb12u1\t2.36-9+deb12u2\n");

        let parsed = parse("libc6:amd64", "plan", &plan).unwrap();
        assert_eq!(parsed["previous"], "2.36-9+deb12u1");
        assert_eq!(parsed["version"], "2.36-9+deb12u2");

        assert!(parse("libc6:arm64", "plan", &plan).is_err());
        assert!(parse("libssl3", "plan", &plan).is_err());
        assert!(parse("libc6", "observe", &plan).is_err());
        assert!(parse("libc6", "plan", &format!("{plan}unexpected\n")).is_err());
        assert!(
            parse(
                "libc6",
                "plan",
                &plan.replace("2.36-9+deb12u2", "2.36-9+deb12u1")
            )
            .is_err()
        );
    }
}
