use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Duration,
};

use postgres::{Client, Transaction};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    database::read::{Connection, Error},
    linux_hosts,
};

pub(crate) mod adoption;
pub(crate) mod cloud;
pub(crate) mod cluster;

pub(crate) const PATH: &str = "/settings/delivery-discovery";
pub(crate) const CLUSTER: &str = "discover-kubernetes-delivery";
pub(crate) const KIND: &str = "discover-delivery-services";

pub(crate) struct Snapshot {
    source: String,
    entries: BTreeMap<String, Value>,
    systemd: bool,
    docker: Option<bool>,
    source_type: Source,
    unavailable: BTreeSet<(String, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Ssh,
    Kubernetes,
    Cloud,
}

pub(crate) fn collect(db: &mut Client, settings: &Value) -> Result<Snapshot, &'static str> {
    let (target, bundle) = linux_hosts::credentials(db, settings)?;
    collect_ssh(settings, target, &bundle)
}

pub(crate) fn collect_sqlite(
    db: &rusqlite::Connection,
    settings: &Value,
) -> Result<Snapshot, &'static str> {
    let (target, bundle) =
        linux_hosts::credentials_with(settings, |reference| crate::secrets::bundle(db, reference))?;
    collect_ssh(settings, target, &bundle)
}

fn collect_ssh(settings: &Value, target: &str, bundle: &Value) -> Result<Snapshot, &'static str> {
    let docker = enabled(&settings["docker_inventory"]);
    let mut script = String::from(
        r#"
export LC_ALL=C
if command -v systemctl >/dev/null 2>&1 &&
   units="$(systemctl list-units --type=service --state=running --no-legend --no-pager --plain 2>/dev/null)"; then
    printf 'probe\tsystemd\n'
    printf '%s\n' "$units" | awk '$1 ~ /\.service$/ { print "service\t" $1 }'
fi
"#,
    );
    if docker {
        let command = if enabled(&settings["docker_sudo"]) {
            "sudo -n -- docker"
        } else {
            "docker"
        };
        script.push_str(&format!(r#"
if containers="$({command} container ls --format '{{{{.Names}}}}\t{{{{.Image}}}}\t{{{{.Ports}}}}' 2>/dev/null)"; then
    printf 'probe\tdocker\n'
    printf '%s\n' "$containers" | awk 'NF {{ print "docker\t" $0 }}'
fi
"#));
    }
    let (success, output) = linux_hosts::run_ssh(
        target,
        &settings["port"],
        bundle,
        script.as_bytes(),
        &["sh", "-s"],
        1_048_576,
        Duration::from_secs(30),
    )?;
    if !success {
        return Err("The SSH delivery probe failed.");
    }
    let host = target.split_once('@').expect("validated SSH destination").1;
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_ascii_lowercase()
    };
    let port = settings["port"]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| settings["port"].as_u64().map(|value| value.to_string()));
    let source = port.map_or_else(
        || format!("SSH · {host}"),
        |port| format!("SSH · {host}:{port}"),
    );
    parse(&host, source, docker, &output)
}

pub(crate) fn enabled(value: &Value) -> bool {
    value == true || value == "1" || value == 1
}

fn kind(name: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    let words = name.split(['-', '_', '.']).collect::<Vec<_>>();
    for kind in ["jenkins", "argocd", "harbor", "gitlab", "flux", "registry"] {
        if words.contains(&kind)
            || (kind == "argocd" && words.windows(2).any(|words| words == ["argo", "cd"]))
        {
            return Some(kind);
        }
    }
    words
        .windows(2)
        .any(|words| matches!(words, ["actions", "runner"] | ["github", "runner"]))
        .then_some("github-runner")
}

fn image_kind(image: &str) -> Option<&'static str> {
    let image = image.to_ascii_lowercase();
    for (marker, kind) in [
        ("jenkins/jenkins", "jenkins"),
        ("goharbor/harbor-core", "harbor"),
        ("goharbor/nginx-photon", "harbor"),
        ("goharbor/harbor-portal", "harbor"),
        ("argoproj/argocd", "argocd"),
        ("gitlab/gitlab-", "gitlab"),
        ("fluxcd/", "flux"),
        ("actions-runner", "github-runner"),
    ] {
        if image.contains(marker) {
            return Some(kind);
        }
    }
    (image.rsplit('/').next()?.split([':', '@']).next() == Some("registry")).then_some("registry")
}

fn field(text: &str) -> bool {
    !text.is_empty() && text.len() <= 512 && !text.chars().any(char::is_control)
}

fn parse(
    host: &str,
    source: String,
    docker_enabled: bool,
    output: &str,
) -> Result<Snapshot, &'static str> {
    let mut systemd = false;
    let mut docker = false;
    let mut entries = BTreeMap::new();
    let mut docker_kinds = BTreeSet::new();
    let mut services = Vec::new();
    for line in output.lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        match fields.as_slice() {
            ["probe", "systemd"] => systemd = true,
            ["probe", "docker"] if docker_enabled => docker = true,
            ["service", name] if systemd && field(name) => services.push(*name),
            ["docker", name, image, ports] if docker && field(name) && field(image) => {
                let service = kind(name).or_else(|| image_kind(image));
                let Some(service) = service else { continue };
                docker_kinds.insert(service);
                let mut endpoints = ports
                    .split(',')
                    .filter_map(|mapping| published(host, mapping.trim(), service))
                    .collect::<BTreeSet<_>>();
                if endpoints.is_empty() {
                    endpoints.insert(host.into());
                }
                for endpoint in endpoints {
                    insert(
                        &mut entries,
                        service,
                        &endpoint,
                        name,
                        "Running Docker container",
                    );
                }
            }
            _ => return Err("The SSH delivery probe returned malformed or unsupported evidence."),
        }
    }
    if !systemd && !docker {
        return Err(
            "The SSH connection could not read running systemd units or Docker containers.",
        );
    }
    for name in services {
        if let Some(service) = kind(name).filter(|kind| !docker_kinds.contains(kind)) {
            insert(&mut entries, service, host, name, "Running systemd unit");
        }
    }
    Ok(Snapshot {
        source,
        entries,
        systemd,
        docker: docker_enabled.then_some(docker),
        source_type: Source::Ssh,
        unavailable: BTreeSet::new(),
    })
}

fn published(host: &str, mapping: &str, kind: &str) -> Option<String> {
    let (external, internal) = mapping.split_once("->")?;
    let (address, port) = external.rsplit_once(':')?;
    let bind = address.trim_matches(['[', ']']).parse::<IpAddr>().ok()?;
    let external = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    let internal = internal
        .strip_suffix("/tcp")?
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)?;
    if bind.is_loopback() || kind == "jenkins" && internal == 50000 {
        return None;
    }
    let scheme = if matches!(internal, 443 | 8443) {
        "https"
    } else {
        "http"
    };
    Some(
        if (scheme == "https" && external == 443) || (scheme == "http" && external == 80) {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{external}")
        },
    )
}

fn insert(
    entries: &mut BTreeMap<String, Value>,
    kind: &str,
    endpoint: &str,
    name: &str,
    evidence: &str,
) {
    let id = format!("{:x}", Sha256::digest(format!("{kind}/{endpoint}/")));
    entries.entry(id.clone()).or_insert_with(|| {
        json!({"id":id,"kind":kind,"endpoint":endpoint,"label":name,
        "evidence":evidence,"namespace":"","connection_id":""})
    });
}

fn report_key(id: &str, source: Source) -> String {
    format!(
        "delivery-source:{}",
        &format!(
            "{:x}",
            Sha256::digest(format!(
                "{}/{id}",
                match source {
                    Source::Kubernetes => "native-kubernetes",
                    Source::Ssh => "native-ssh",
                    Source::Cloud => "native-cloud",
                }
            ))
        )[..48]
    )
}

pub(crate) fn record_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    snapshot: Snapshot,
    at: &str,
) -> Result<String, Error> {
    let key = report_key(id, snapshot.source_type);
    let old: Option<String> = tx
        .query_row(
            "SELECT data FROM operator_settings WHERE id=?1",
            [&key],
            |row| row.get(0),
        )
        .optional()?;
    let old = old
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null);
    let (report, summary) = merge_report(id, snapshot, at, &old);
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        params![key, report.to_string()],
    )?;
    Ok(summary)
}

pub(crate) fn record(
    tx: &mut Transaction<'_>,
    id: &str,
    snapshot: Snapshot,
    at: &str,
) -> Result<String, Error> {
    let key = report_key(id, snapshot.source_type);
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,'{}') ON CONFLICT(id) DO NOTHING",
        &[&key],
    )?;
    let row = tx.query_one(
        "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
        &[&key],
    )?;
    let old: Value = serde_json::from_str(row.try_get(0)?)?;
    let (report, summary) = merge_report(id, snapshot, at, &old);
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&key, &report.to_string()],
    )?;
    Ok(summary)
}

fn merge_report(id: &str, mut snapshot: Snapshot, at: &str, old: &Value) -> (Value, String) {
    let count = snapshot.entries.len();
    if old["source"] == snapshot.source {
        for entry in old["candidates"].as_array().into_iter().flatten() {
            let evidence = entry["evidence"].as_str();
            let unavailable = evidence == Some("Running Docker container")
                && snapshot.docker == Some(false)
                || evidence == Some("Running systemd unit") && !snapshot.systemd;
            let probe = entry["probe"].as_str().unwrap_or_default();
            let namespace = entry["namespace"].as_str().unwrap_or_default();
            let unavailable = if snapshot.source_type != Source::Ssh {
                snapshot
                    .unavailable
                    .contains(&(namespace.into(), probe.into()))
                    || snapshot.unavailable.contains(&("*".into(), probe.into()))
            } else {
                unavailable
            };
            if unavailable
                && let Some(id) = entry["id"].as_str()
                && !snapshot.entries.contains_key(id)
            {
                let mut entry = entry.clone();
                if entry["observed_at"].is_null() {
                    entry["observed_at"] = old["observed_at"].clone();
                }
                entry["retained"] = json!(true);
                snapshot.entries.insert(id.into(), entry);
            }
        }
    }
    let mut warnings = Vec::new();
    if snapshot.source_type == Source::Ssh && !snapshot.systemd {
        warnings.push("Systemd metadata was unavailable.".to_owned());
    }
    if snapshot.docker == Some(false) {
        warnings.push("Docker metadata was unavailable.".to_owned());
    }
    for (namespace, probe) in snapshot.unavailable {
        warnings.push(if snapshot.source_type == Source::Cloud {
            format!("Could not list cloud {probe}.")
        } else if namespace == "*" {
            format!("Could not list {probe} across all namespaces.")
        } else {
            format!("Could not list {probe} in {namespace}.")
        });
    }
    let report = json!({"source":snapshot.source,"observed_at":at,"candidates":snapshot.entries.into_values().collect::<Vec<_>>(),
        "warnings":warnings,"connection_id":id});
    let summary = if warnings.is_empty() {
        format!("{count} delivery candidates observed.")
    } else {
        format!(
            "{count} delivery candidates observed. {}",
            warnings.join(" ")
        )
    };
    (report, summary)
}

pub(crate) fn settings(db: &mut Client) -> Result<Value, Error> {
    let reports = reports(&Connection::borrowed_postgres(db))?;
    adoption::dashboard(db, reports)
}

pub(crate) fn settings_sqlite(db: &rusqlite::Connection) -> Result<Value, Error> {
    let read = Connection::Sqlite(db);
    adoption::dashboard_sqlite(&read, reports(&read)?)
}

fn reports(db: &Connection<'_>) -> Result<Vec<Value>, Error> {
    db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'delivery-source:%' ORDER BY id",
        &[],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_services_exclude_loopback_and_worker_ports() {
        let host = "[2001:db8::10]";
        let output = concat!(
            "probe\tsystemd\nservice\tjenkins.service\nservice\tharbor.service\n",
            "probe\tdocker\ndocker\tci\tjenkins/jenkins:latest\t",
            "0.0.0.0:8443->8443/tcp, 0.0.0.0:50000->50000/tcp, 127.0.0.1:8080->8080/tcp\n",
        );
        let report = parse(host, "fixture".into(), true, output).unwrap();
        assert_eq!(report.entries.len(), 2);
        let ci = report
            .entries
            .values()
            .find(|item| item["kind"] == "jenkins")
            .unwrap();
        assert_eq!(ci["endpoint"], "https://[2001:db8::10]:8443");
        assert_eq!(ci["evidence"], "Running Docker container");
        assert!(
            parse(
                host,
                "fixture".into(),
                true,
                "docker\tunknown\tregistry:2\t\n"
            )
            .is_err()
        );
    }
}
