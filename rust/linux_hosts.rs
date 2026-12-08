use std::{
    collections::BTreeMap,
    io::{Read, Seek, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use postgres::{Client, Transaction};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    connections,
    database::read::{Connection as ReadConnection, Error},
    postgres_worker, scanner, secrets,
    worker::Discovery,
};

pub(crate) const PATH: &str = "/settings/linux-hosts";
pub(crate) const KIND: &str = "discover-linux-host";
pub(crate) const SCAN: &str = "scan-linux-host";
const COLLECTOR: &[u8] = include_bytes!("../bin/host-inventory");
const APT_COLLECTOR: &[u8] = br#"
if [ -r /etc/os-release ] && [ -r /var/lib/dpkg/status ]; then
    base64 -w 0 /etc/os-release
    printf '\n'
    base64 -w 0 /var/lib/dpkg/status
    printf '\n'
fi
"#;
const MAX_SNAPSHOT: u64 = 8_000_000;

#[derive(Default, Deserialize)]
pub(crate) struct Form {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) port: String,
    #[serde(default)]
    pub(crate) interval: String,
    #[serde(default)]
    pub(crate) package_updates: String,
    pub(crate) docker_inventory: Option<String>,
    pub(crate) docker_sudo: Option<String>,
    #[serde(default)]
    pub(crate) credential: String,
    pub(crate) _token: String,
}

pub(crate) fn valid_target(target: &str) -> bool {
    let Some((user, host)) = target.split_once('@') else {
        return false;
    };
    if user.is_empty()
        || user.len() > 64
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return false;
    }
    host.parse::<std::net::Ipv6Addr>().is_ok()
        || (!host.is_empty()
            && host.len() <= 253
            && host.trim_end_matches('.').split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }))
}

fn port(text: &str) -> Option<u16> {
    text.parse().ok().filter(|value| *value != 0)
}

pub(crate) fn settings(db: &ReadConnection<'_>, edit: Option<&str>) -> Result<Value, Error> {
    let entries = db.query(
        "SELECT id,name,data FROM inventory_connections WHERE kind='vm' ORDER BY lower(name),id",
        &[],
        |row| {
        let data: String = row.get(2_usize)?;
        let data: Value = serde_json::from_str(&data)?;
        Ok(json!({"id": row.get::<_,String>(0_usize)?, "name": row.get::<_,String>(1_usize)?,
            "target":data["target"], "port":data["port"], "credential":data["credential"],
            "needs_credential":!data["credential"].as_str().is_some_and(secrets::valid_reference), "ansible_groups":data["ansible_groups"],
            "status":data["status"], "operation":data["operation"], "result":data["result"],
            "interval":data["interval"], "docker_inventory":crate::delivery_discovery::enabled(&data["docker_inventory"]), "docker_sudo":crate::delivery_discovery::enabled(&data["docker_sudo"]), "package_updates":data["package_updates"] == "1", "asset":data["last_discovery"]["asset_id"].as_str().or(data["last_scan"]["asset_id"].as_str()), "docker_asset":data["last_docker_inventory"]["asset_id"]}))
        },
    )?;
    let editing = edit.and_then(|id| entries.iter().find(|row| row["id"] == id));
    Ok(
        json!({"rows":entries,"editing":editing,"delivery_available":true,"package_updates_available":true}),
    )
}

pub(crate) fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    registration_operation: &str,
) -> Result<String, Error> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='vm'",
            [&form.id],
            |row| row.get(0),
        )
        .optional()?;
    let mut data = existing_host(raw.as_deref(), form)?;
    let at = crate::worker::now();
    if form.action == "remove" {
        tx.execute(
            "DELETE FROM inventory_connections WHERE id=?1 AND kind='vm'",
            [&form.id],
        )?;
        return Ok(form.id.clone());
    }
    let (id, kind) = match form.action.as_str() {
        "discover" | "scan" | "delivery" | "docker" => {
            check_operation(&data, &form.action, |host| {
                Ok(tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind='linux')",
                    [host],
                    |row| row.get(0),
                )?)
            })?;
            let kind = (!busy(&data, at)).then(|| connection_kind(&form.action));
            (form.id.clone(), kind)
        }
        "save" => {
            let kind = configure_host(form, &mut data, at, registration_operation)?;
            let id = host_id(form)?;
            tx.execute(
                "INSERT INTO inventory_connections(id,kind,name,data) VALUES (?1,'vm',?2,?3)
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='vm'",
                params![id, form.name.trim(), data.to_string()],
            )?;
            (id, kind)
        }
        _ => return Err("Choose a supported Linux host operation.".into()),
    };
    if let Some(kind) = kind {
        let operation = match kind {
            SCAN => "scan",
            crate::docker_inventory::SSH_KIND => "docker-inventory",
            crate::delivery_discovery::KIND => "delivery",
            _ => "discover",
        };
        connections::enqueue_connection_job(tx, &id, kind, operation, at, None)?;
    }
    Ok(id)
}

pub(crate) fn save(tx: &mut Transaction<'_>, form: &Form) -> Result<String, Error> {
    save_for_operation(tx, form, "discover")
}

pub(crate) fn save_for_operation(
    tx: &mut Transaction<'_>,
    form: &Form,
    registration_operation: &str,
) -> Result<String, Error> {
    let raw: Option<String> = tx
        .query_opt(
            "SELECT data FROM inventory_connections WHERE id=$1 AND kind='vm' FOR UPDATE",
            &[&form.id],
        )?
        .map(|row| row.try_get(0))
        .transpose()?;
    let mut data = existing_host(raw.as_deref(), form)?;
    let at = crate::worker::now();
    match form.action.as_str() {
        "remove" => {
            tx.execute(
                "DELETE FROM inventory_connections WHERE id=$1 AND kind='vm'",
                &[&form.id],
            )?;
            return Ok(form.id.clone());
        }
        "discover" | "scan" | "delivery" | "docker" => {
            check_operation(&data, &form.action, |host| {
                Ok(tx
                    .query_opt(
                        "SELECT id FROM assets WHERE id=$1 AND kind='linux'",
                        &[&host],
                    )?
                    .is_some())
            })?;
            if !busy(&data, at) {
                postgres_worker::enqueue(
                    tx,
                    &form.id,
                    connection_kind(&form.action),
                    &mut data,
                    at,
                )?;
            }
            return Ok(form.id.clone());
        }
        "save" => (),
        _ => return Err("Choose a Linux host operation.".into()),
    }
    let kind = configure_host(form, &mut data, at, registration_operation)?;
    let id = host_id(form)?;
    tx.execute(
        "INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'vm',$2,$3)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='vm'",
        &[&id,&form.name.trim(),&data.to_string()],
    )?;
    if let Some(kind) = kind {
        postgres_worker::enqueue(tx, &id, kind, &mut data, at)?;
    }
    Ok(id)
}

fn host_id(form: &Form) -> Result<String, Error> {
    Ok(if form.id.is_empty() {
        connections::random_id()?
    } else {
        form.id.clone()
    })
}

fn existing_host(raw: Option<&str>, form: &Form) -> Result<Value, Error> {
    if raw.is_none() && (!form.id.is_empty() || form.action != "save") {
        return Err("Choose a saved Linux host.".into());
    }
    Ok(raw
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({})))
}

fn busy(data: &Value, at: i64) -> bool {
    matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|then| at.saturating_sub(then) < 3600)
}

fn check_operation(
    data: &Value,
    operation: &str,
    host_exists: impl FnOnce(&str) -> Result<bool, Error>,
) -> Result<(), Error> {
    if !data["credential"]
        .as_str()
        .is_some_and(secrets::valid_reference)
    {
        return Err("Configure a managed SSH credential before queuing work.".into());
    }
    if operation == "docker" {
        if !crate::delivery_discovery::enabled(&data["docker_inventory"]) {
            return Err("Enable Docker inventory for this Linux host in Settings.".into());
        }
        let target = data["target"]
            .as_str()
            .ok_or("Choose a saved SSH destination.")?;
        let host = format!("{:x}", Sha256::digest(format!("linux/ssh/{target}")));
        if !host_exists(&host)? {
            return Err("Collect Linux inventory for this SSH host first.".into());
        }
    }
    Ok(())
}

fn configure_host(
    form: &Form,
    data: &mut Value,
    at: i64,
    registration_operation: &str,
) -> Result<Option<&'static str>, Error> {
    let (name, target, credential) = (form.name.trim(), form.target.trim(), form.credential.trim());
    if name.is_empty()
        || name.chars().count() > 120
        || name.chars().any(char::is_control)
        || !valid_target(target)
        || !secrets::valid_reference(credential)
        || (!form.port.is_empty() && port(&form.port).is_none())
    {
        return Err(
            "Enter a name, SSH destination, optional port and managed credential reference.".into(),
        );
    }
    let interval = if form.interval.is_empty() {
        0
    } else {
        form.interval
            .parse::<i64>()
            .ok()
            .filter(|value| (0..=43200).contains(value))
            .ok_or("Enter an APT scan interval in minutes from 0 to 43200.")?
    };
    let schedule_changed =
        data["interval"] != interval || data["native_scan_schedule"] != (interval > 0);
    if schedule_changed {
        data["interval"] = json!(interval);
        data["native_scan_schedule"] = json!(interval > 0);
        data["next_at"] = json!(if interval > 0 { at + interval * 60 } else { 0 });
    }
    let updates = if form.package_updates == "1" { "1" } else { "" };
    let updates_changed = data["package_updates"] != updates;
    data["package_updates"] = json!(updates);
    let mut delivery_changed = false;
    for (field, option) in [
        ("docker_inventory", &form.docker_inventory),
        ("docker_sudo", &form.docker_sudo),
    ] {
        if let Some(value) = option {
            let enabled = value == "1";
            if crate::delivery_discovery::enabled(&data[field]) != enabled {
                delivery_changed = true;
                data[field] = json!(enabled);
            }
        }
    }
    let changed =
        data["target"] != target || data["credential"] != credential || data["port"] != form.port;
    if changed {
        let fields = data.as_object_mut().ok_or("Invalid host settings.")?;
        for field in [
            "token",
            "status",
            "operation",
            "result",
            "last_discovery",
            "last_scan",
            "package_scan",
            "last_delivery",
            "last_docker_inventory",
        ] {
            fields.remove(field);
        }
    }
    data["target"] = json!(target);
    data["credential"] = json!(credential);
    data["port"] = json!(form.port);
    if changed {
        Ok(Some(connection_kind(registration_operation)))
    } else if (schedule_changed || updates_changed || delivery_changed)
        && matches!(data["status"].as_str(), Some("queued" | "running"))
    {
        Ok(Some(connection_kind(
            data["operation"].as_str().unwrap_or_default(),
        )))
    } else {
        Ok(None)
    }
}

fn connection_kind(operation: &str) -> &'static str {
    match operation {
        "scan" => SCAN,
        "delivery" => crate::delivery_discovery::KIND,
        "docker" | "docker-inventory" => crate::docker_inventory::SSH_KIND,
        _ => KIND,
    }
}

pub(crate) fn discover(db: &mut Client, data: &Value) -> Result<Discovery, &'static str> {
    discover_with(data, |reference| secrets::bundle_postgres(db, reference))
}

pub(crate) fn discover_sqlite(
    db: &rusqlite::Connection,
    data: &Value,
) -> Result<Discovery, &'static str> {
    discover_with(data, |reference| secrets::bundle(db, reference))
}

fn discover_with(
    data: &Value,
    read: impl FnOnce(&str) -> Result<Value, secrets::Error>,
) -> Result<Discovery, &'static str> {
    let (target, bundle) = credentials_with(data, read)?;
    let output = collect(target, &data["port"], &bundle, COLLECTOR, MAX_SNAPSHOT)?;
    snapshot(target, &output)
}

pub(crate) fn scan(
    db: &mut Client,
    data: &Value,
) -> Result<(Discovery, scanner::ScanReport), &'static str> {
    let timeout = postgres_worker::scanner_setting(db)
        .ok()
        .and_then(|raw| scanner::configured_timeout(raw.as_deref()).ok())
        .ok_or("The scanner timeout is invalid. Check Settings → Connections.")?;
    scan_with(data, timeout, |reference| {
        secrets::bundle_postgres(db, reference)
    })
}

pub(crate) fn scan_sqlite(
    db: &rusqlite::Connection,
    data: &Value,
) -> Result<(Discovery, scanner::ScanReport), &'static str> {
    let timeout = scanner::timeout(db)
        .map_err(|_| "The scanner timeout is invalid. Check Settings → Connections.")?;
    scan_with(data, timeout, |reference| secrets::bundle(db, reference))
}

fn scan_with(
    data: &Value,
    timeout: Duration,
    read: impl FnOnce(&str) -> Result<Value, secrets::Error>,
) -> Result<(Discovery, scanner::ScanReport), &'static str> {
    let (target, bundle) = credentials_with(data, read)?;
    let script = [COLLECTOR, APT_COLLECTOR].concat();
    let output = collect(target, &data["port"], &bundle, &script, 32_000_000)?;
    let (inventory, apt) = output
        .rsplit_once("\nEND\n")
        .ok_or("The host did not return a complete package snapshot.")?;
    if inventory.len() as u64 > MAX_SNAPSHOT {
        return Err("The host inventory exceeded its size limit.");
    }
    let host = snapshot(target, &format!("{inventory}\nEND"))?;
    let family = host.data["distribution"]
        .as_str()
        .filter(|value| matches!(*value, "debian" | "ubuntu"))
        .ok_or("APT scanning supports Ubuntu and Debian hosts.")?;
    if host.data["manager"] != "APT" {
        return Err("APT scanning requires an installed dpkg package database.");
    }
    let release = host.data["release"]
        .as_str()
        .filter(|value| {
            value.len() <= 32
                && value.split('.').all(|segment| {
                    !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit())
                })
        })
        .ok_or("The host did not report a supported numeric Ubuntu or Debian release.")?;
    let mut records = apt.lines();
    let os_release = decode_metadata(records.next(), 65_536)?;
    let package_status = decode_metadata(records.next(), 24_000_000)?;
    if !package_status.split(|byte| *byte == b'\n').any(|line| {
        line.strip_prefix(b"Status: ")
            .is_some_and(|status| status.ends_with(b" ok installed"))
    }) {
        return Err("The APT package database did not contain installed packages.");
    }
    if records.next().is_some() {
        return Err("The host returned unexpected APT metadata.");
    }
    let description =
        std::str::from_utf8(&os_release).map_err(|_| "The host returned invalid OS metadata.")?;
    if !description
        .lines()
        .any(|line| os_field(line, "ID=", family))
        || !description
            .lines()
            .any(|line| os_field(line, "VERSION_ID=", release))
    {
        return Err("The APT metadata did not match the host distribution and release.");
    }
    let report = scanner::scan_apt(&os_release, &package_status, family, release, timeout)
        .map_err(|_| "The APT scan failed. Check Trivy, its vulnerability database and the configured timeout.")?;
    Ok((host, report))
}

fn decode_metadata(line: Option<&str>, limit: usize) -> Result<Vec<u8>, &'static str> {
    line.and_then(|value| STANDARD.decode(value).ok())
        .filter(|value| !value.is_empty() && value.len() <= limit)
        .ok_or("The host returned incomplete or invalid APT metadata.")
}

fn os_field(line: &str, key: &str, expected: &str) -> bool {
    line.strip_prefix(key).is_some_and(|value| {
        value == expected
            || value
                .strip_prefix('"')
                .and_then(|quoted| quoted.strip_suffix('"'))
                == Some(expected)
    })
}

pub(crate) fn credentials<'a>(
    db: &mut Client,
    data: &'a Value,
) -> Result<(&'a str, Value), &'static str> {
    credentials_with(data, |reference| secrets::bundle_postgres(db, reference))
}

pub(crate) fn credentials_with(
    data: &Value,
    read: impl FnOnce(&str) -> Result<Value, secrets::Error>,
) -> Result<(&str, Value), &'static str> {
    let target = data["target"]
        .as_str()
        .filter(|value| valid_target(value))
        .ok_or("Enter an explicit SSH user and host in Settings.")?;
    let reference = data["credential"]
        .as_str()
        .ok_or("Configure a managed SSH credential.")?;
    let bundle =
        read(reference).map_err(|_| "The managed SSH credential could not be resolved.")?;
    Ok((target, bundle))
}

const SSH_FAILURE: &str =
    "SSH collection failed. Check the worker SSH client, pinned host key and host access.";

fn collect(
    target: &str,
    override_port: &Value,
    bundle: &Value,
    script: &[u8],
    limit: u64,
) -> Result<String, &'static str> {
    let (success, output) = run_ssh(
        target,
        override_port,
        bundle,
        script,
        &["sh", "-s"],
        limit,
        Duration::from_secs(45),
    )?;
    if success {
        Ok(output)
    } else {
        Err(SSH_FAILURE)
    }
}

pub(crate) fn ssh_settings<'a>(
    bundle: &'a Value,
    override_port: &Value,
) -> Result<(&'a str, &'a str, u16), &'static str> {
    let key = bundle["private_key"]
        .as_str()
        .filter(|value| value.contains("PRIVATE KEY-----"));
    let hosts = bundle["known_hosts"]
        .as_str()
        .filter(|value| !value.trim().is_empty());
    let (Some(key), Some(hosts)) = (key, hosts) else {
        return Err("Supply private_key and known_hosts in the managed SSH credential.");
    };
    let value = if override_port.is_null() || override_port.as_str() == Some("") {
        &bundle["port"]
    } else {
        override_port
    };
    let port = match value {
        Value::Null => Some(22),
        Value::String(value) => port(value),
        value => value
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n != 0),
    }
    .ok_or("The SSH port is invalid.")?;
    Ok((key, hosts, port))
}

pub(crate) fn run_ssh(
    target: &str,
    override_port: &Value,
    bundle: &Value,
    script: &[u8],
    command: &[&str],
    limit: u64,
    timeout: Duration,
) -> Result<(bool, String), &'static str> {
    const FAILURE: &str = SSH_FAILURE;
    let (key, hosts, port) = ssh_settings(bundle, override_port)?;
    let root = tempfile::tempdir().map_err(|_| FAILURE)?;
    let identity = root.path().join("identity");
    let known_hosts = root.path().join("known_hosts");
    for (path, contents) in [(&identity, key), (&known_hosts, hosts)] {
        use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| FAILURE)?;
        writeln!(file, "{}", contents.trim_end()).map_err(|_| FAILURE)?;
    }
    let mut process = Command::new("ssh");
    process
        .args(["-F", "/dev/null", "-T", "-i"])
        .arg(identity)
        .args(["-p", &port.to_string(), "-o"])
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .args([
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "--",
            target,
        ])
        .args(command);
    capture(&mut process, script, limit, timeout).map_err(|_| FAILURE)
}

fn capture(
    process: &mut Command,
    script: &[u8],
    limit: u64,
    timeout: Duration,
) -> Result<(bool, String), &'static str> {
    const FAILURE: &str = "The host collector did not produce a readable snapshot.";
    let mut input = tempfile::tempfile().map_err(|_| FAILURE)?;
    input
        .write_all(script)
        .and_then(|_| input.rewind())
        .map_err(|_| FAILURE)?;
    let mut output = tempfile::tempfile().map_err(|_| FAILURE)?;
    let mut child = process
        .stdin(input)
        .stdout(output.try_clone().map_err(|_| FAILURE)?)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FAILURE)?;
    let deadline = Instant::now() + timeout;
    loop {
        if output.metadata().map_or(true, |file| file.len() > limit) || Instant::now() >= deadline {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut text = String::new();
                output
                    .rewind()
                    .and_then(|_| output.take(limit + 1).read_to_string(&mut text))
                    .map_err(|_| FAILURE)?;
                return if text.len() as u64 <= limit {
                    Ok((status.success(), text))
                } else {
                    Err(FAILURE)
                };
            }
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(FAILURE)
}

fn snapshot(target: &str, text: &str) -> Result<Discovery, &'static str> {
    const INVALID: &str = "The host did not return a complete version 1 package snapshot.";
    let mut lines = text.lines();
    if lines.next() != Some("PATCHROCKET-HOST\t1") || lines.next_back() != Some("END") {
        return Err(INVALID);
    }
    let mut metadata = BTreeMap::new();
    let mut packages = BTreeMap::new();
    for line in lines {
        let mut fields = line.split('\t');
        match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some("package"), Some(name), Some(version), None)
                if !name.is_empty()
                    && !version.is_empty()
                    && name.len() <= 512
                    && version.len() <= 2048
                    && !name.chars().chain(version.chars()).any(char::is_control) =>
            {
                packages.insert(name, json!({"name":name,"version":version}));
            }
            (
                Some(
                    key @ ("hostname" | "kernel" | "ID" | "VERSION_ID" | "PRETTY_NAME" | "manager"
                    | "collected_at" | "tools"),
                ),
                Some(value),
                None,
                None,
            ) if value.len() <= 2048 && !value.chars().any(char::is_control) => {
                metadata.insert(key, value);
            }
            _ => return Err(INVALID),
        }
    }
    if ["hostname", "kernel", "manager"]
        .iter()
        .any(|key| metadata.get(key).is_none_or(|value| value.is_empty()))
    {
        return Err(INVALID);
    }
    Ok(Discovery {
        id: format!("{:x}", Sha256::digest(format!("linux/ssh/{target}"))),
        name: target.into(),
        data: json!({"hostname":metadata["hostname"], "ssh_alias":target,
            "os":metadata.get("PRETTY_NAME").copied().unwrap_or("Linux"), "distribution":metadata.get("ID"),
            "release":metadata.get("VERSION_ID"), "kernel":metadata["kernel"], "manager":metadata["manager"],
            "components":packages.into_values().collect::<Vec<_>>(), "discovery_source":"SSH probe",
            "collected_at":metadata.get("collected_at"), "tools":metadata.get("tools")}),
    })
}

pub(crate) fn local_snapshot() -> Result<Discovery, Error> {
    let (success, text) = capture(
        Command::new("sh").arg("-s"),
        COLLECTOR,
        MAX_SNAPSHOT,
        Duration::from_secs(30),
    )?;
    if !success {
        return Err("The local host collector failed.".into());
    }
    let mut asset = snapshot("", &text)?;
    asset.name = asset.data["hostname"]
        .as_str()
        .ok_or("Missing hostname.")?
        .to_owned();
    asset.id = format!("{:x}", Sha256::digest(format!("linux/{}", asset.name)));
    asset.data["ssh_alias"] = Value::Null;
    asset.data["discovery_source"] = json!("Local probe");
    Ok(asset)
}

pub(crate) fn import_snapshot(host: &str, file: &std::path::Path) -> Result<Discovery, Error> {
    if !(1..=128).contains(&host.len())
        || !host.as_bytes()[0].is_ascii_alphanumeric()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        || !file.metadata()?.is_file()
    {
        return Err("Supply a stable host name and a snapshot file up to 8 MB.".into());
    }
    let mut text = String::new();
    std::fs::File::open(file)?
        .take(MAX_SNAPSHOT + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_SNAPSHOT {
        return Err("Supply a snapshot file up to 8 MB.".into());
    }
    let mut asset = snapshot(host, &text)?;
    asset.id = format!("{:x}", Sha256::digest(format!("linux/agent/{host}")));
    asset.name = asset.data["hostname"]
        .as_str()
        .ok_or("Missing hostname.")?
        .to_owned();
    asset.data["ssh_alias"] = Value::Null;
    asset.data["discovery_source"] = json!("Imported agent snapshot");
    Ok(asset)
}

pub(crate) fn record_sqlite(
    db: &rusqlite::Connection,
    host: &Discovery,
    observed: &str,
) -> Result<(), Error> {
    let changed = db.execute(
        "INSERT INTO assets(id,kind,name,observed_at,data) VALUES (?1,'linux',?2,?3,?4)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,
        data=json_set(json_patch(assets.data,excluded.data),'$.ssh_alias',json_extract(excluded.data,'$.ssh_alias'))
        WHERE assets.kind='linux'",
        rusqlite::params![host.id,host.name,observed,host.data.to_string()],
    )?;
    if changed != 1 {
        return Err("Host identity conflicts with an existing asset.".into());
    }
    Ok(())
}

pub(crate) fn record(
    tx: &mut Transaction<'_>,
    host: &Discovery,
    observed: &str,
) -> Result<(), Error> {
    let changed = tx.execute(
        "INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,'linux',$2,$3,$4)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,
        data=((CASE WHEN jsonb_typeof(assets.data::jsonb)='object' THEN assets.data::jsonb ELSE '{}'::jsonb END) || excluded.data::jsonb)::text
        WHERE assets.kind='linux'",
        &[&host.id,&host.name,&observed,&host.data.to_string()],
    )?;
    if changed != 1 {
        return Err("Host identity conflicts with an existing asset.".into());
    }
    Ok(())
}

pub(crate) fn record_scan(
    tx: &mut Transaction<'_>,
    host: &Discovery,
    report: &scanner::ScanReport,
    observed: &str,
) -> Result<(), Error> {
    record(tx, host, observed)?;
    let raw: String = tx
        .query_one("SELECT data FROM assets WHERE id=$1", &[&host.id])?
        .try_get(0)?;
    scanner::record_asset_postgres(tx, &host.id, &raw, None, report, observed)
}
