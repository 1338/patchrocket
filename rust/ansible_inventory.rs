use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::{extract::Multipart, http::StatusCode};
use postgres::Client;
use rusqlite::{TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use yaml_rust2::Yaml;

use crate::{database::read::Error, linux_hosts, secrets, strict_yaml};

pub(crate) const MAX_BYTES: usize = 512 * 1024;
const MAX_HOSTS: usize = 1000;
const VARIABLES: [&str; 5] = [
    "ansible_host",
    "ansible_user",
    "ansible_port",
    "ansible_connection",
    "patchrocket_credential",
];

#[derive(Default)]
pub(crate) struct Upload {
    pub inventory: String,
    pub ssh_user: String,
    pub credential: String,
    pub group: String,
}

impl Upload {
    pub(crate) async fn multipart(
        mut multipart: Multipart,
    ) -> Result<Self, (StatusCode, &'static str)> {
        let mut upload = Self::default();
        let mut supplied = HashSet::new();
        while let Some(field) = multipart.next_field().await.map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "Could not read the Ansible inventory upload.",
            )
        })? {
            let name = field.name().unwrap_or_default().to_owned();
            if !supplied.insert(name.clone()) {
                return Err((StatusCode::BAD_REQUEST, "Supply each inventory field once."));
            }
            let limit = if name == "inventory" { MAX_BYTES } else { 1057 };
            let bytes = field
                .bytes()
                .await
                .ok()
                .filter(|bytes| bytes.len() <= limit)
                .ok_or((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Upload an Ansible inventory of 512 KiB or less.",
                ))?;
            let value = std::str::from_utf8(&bytes)
                .map_err(|_| (StatusCode::BAD_REQUEST, "Upload a UTF-8 Ansible inventory."))?;
            let destination = match name.as_str() {
                "inventory" => &mut upload.inventory,
                "ssh_user" => &mut upload.ssh_user,
                "credential" => &mut upload.credential,
                "group" => &mut upload.group,
                _ => return Err((StatusCode::BAD_REQUEST, "Unknown inventory field.")),
            };
            destination.push_str(value);
        }
        Ok(upload)
    }
}

struct Connection {
    name: String,
    target: String,
    port: String,
    credential: String,
    groups: BTreeSet<String>,
}

type Variables<'a> = BTreeMap<&'static str, &'a Yaml>;

#[derive(Default)]
struct Host<'a> {
    inherited: Variables<'a>,
    explicit: Variables<'a>,
    conflicts: BTreeSet<&'static str>,
    ambiguous: bool,
    groups: BTreeSet<String>,
}

pub(crate) struct Inventory {
    connections: Vec<Connection>,
    skipped: usize,
}

impl Inventory {
    pub(crate) fn read(upload: &Upload) -> Result<Self, &'static str> {
        if upload.inventory.len() > MAX_BYTES {
            return Err("Upload an Ansible inventory of 512 KiB or less.");
        }
        let ssh_user = upload.ssh_user.trim();
        let credential = upload.credential.trim();
        let group = upload.group.trim();
        if !ssh_user.is_empty()
            && (!ssh_user
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                || !linux_hosts::valid_target(&format!("{ssh_user}@example.invalid")))
        {
            return Err("Enter a valid default SSH user.");
        }
        if !credential.is_empty() && !secrets::valid_reference(credential) {
            return Err("Use a default credential reference in manager:secret format.");
        }

        let malformed =
            "Upload static Ansible YAML or a JSON export from ansible-inventory --list.";
        let doc = strict_yaml::document(&upload.inventory).ok_or(malformed)?;
        let mapping = doc
            .as_hash()
            .filter(|value| !value.contains_key(&Yaml::String("plugin".into())))
            .ok_or(malformed)?;
        let mut hosts = BTreeMap::new();
        if mapping.contains_key(&Yaml::String("_meta".into())) {
            exported(&doc, &mut hosts)?;
        } else {
            let defaults = variables(&doc["all"]["vars"]);
            for (name, entry) in mapping {
                if let Some(name) = name.as_str().filter(|_| entry.as_hash().is_some()) {
                    let mut path = vec!["all"];
                    if name != "all" {
                        path.push(name);
                    }
                    static_group(&mut hosts, entry, &mut path, &defaults)?;
                }
            }
        }
        let mut result = Self {
            connections: Vec::new(),
            skipped: 0,
        };
        for (name, host) in hosts {
            if !group.is_empty() && !host.groups.contains(group) {
                continue;
            }
            if let Some(connection) = host.into_connection(name, ssh_user, credential) {
                result.connections.push(connection);
            } else {
                result.skipped += 1;
            }
        }
        if result.connections.is_empty() && result.skipped == 0 {
            return Err("The inventory contains no hosts in the selected group.");
        }
        Ok(result)
    }

    pub(crate) fn save(self, db: &mut Client) -> Result<Value, Error> {
        let mut tx = db.transaction()?;
        // Serialize the comparison and insert with other inventory connection writes.
        tx.batch_execute(
            "SET LOCAL lock_timeout='10s';
             LOCK TABLE inventory_connections IN SHARE ROW EXCLUSIVE MODE",
        )?;
        let records = tx
            .query(
                "SELECT LOWER(name), LOWER(data::jsonb->>'target')
             FROM inventory_connections WHERE kind='vm'",
                &[],
            )?
            .into_iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<Result<Vec<_>, postgres::Error>>()?;
        let result = self.save_with(records, |id, name, data| {
            Ok(tx.execute(
                "INSERT INTO inventory_connections(id,kind,name,data)
                 VALUES ($1,'vm',$2,$3) ON CONFLICT(id) DO NOTHING",
                &[&id, &name, &data],
            )? as usize)
        })?;
        tx.commit()?;
        Ok(result)
    }

    pub(crate) fn save_sqlite(self, db: &mut rusqlite::Connection) -> Result<Value, Error> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let records = {
            let mut query = tx.prepare(
                "SELECT LOWER(name), LOWER(json_extract(data,'$.target'))
                 FROM inventory_connections WHERE kind='vm'",
            )?;
            query
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let result = self.save_with(records, |id, name, data| {
            Ok(tx.execute(
                "INSERT INTO inventory_connections(id,kind,name,data)
                 VALUES (?1,'vm',?2,?3) ON CONFLICT(id) DO NOTHING",
                params![id, name, data],
            )?)
        })?;
        tx.commit()?;
        Ok(result)
    }

    fn save_with(
        self,
        records: Vec<(String, Option<String>)>,
        mut insert: impl FnMut(&str, &str, &str) -> Result<usize, Error>,
    ) -> Result<Value, Error> {
        let (mut names, mut targets) = (HashSet::new(), HashSet::new());
        for (name, target) in records {
            names.insert(name);
            targets.extend(target);
        }
        let total = self.connections.len();
        let mut added = 0;
        for connection in self.connections {
            let name = connection.name.to_ascii_lowercase();
            let target = connection.target.to_ascii_lowercase();
            if names.contains(&name) || targets.contains(&target) {
                continue;
            }
            let id = format!(
                "{:x}",
                Sha256::digest(format!("ansible/vm/{target}").as_bytes())
            );
            let data = json!({
                "target":connection.target,"port":connection.port,"credential":connection.credential,
                "interval":0,"next_at":0,"ansible_groups":connection.groups,
                "docker_inventory":false,"docker_sudo":false,"package_updates":""
            });
            added += insert(&id, &connection.name, &data.to_string())?;
            names.insert(name);
            targets.insert(target);
        }
        Ok(json!({"added":added,"existing":total-added,"skipped":self.skipped}))
    }
}

impl Host<'_> {
    fn into_connection(
        mut self,
        name: String,
        ssh_user: &str,
        credential: &str,
    ) -> Option<Connection> {
        if self.ambiguous
            || self
                .conflicts
                .iter()
                .any(|key| !self.explicit.contains_key(key))
            || name.len() > 120
            || !name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return None;
        }
        self.inherited.extend(self.explicit);
        let field = |key| {
            self.inherited
                .get(key)
                .copied()
                .filter(|value| !value.is_null())
        };
        let address = match field("ansible_host") {
            Some(value) => value.as_str()?,
            None => &name,
        };
        let user = match field("ansible_user") {
            Some(value) => value.as_str()?,
            None => ssh_user,
        };
        let connection = match field("ansible_connection") {
            Some(value) => value.as_str()?,
            None => "ssh",
        };
        let target = format!("{user}@{address}");
        if !linux_hosts::valid_target(&target)
            || !matches!(
                connection,
                "ssh" | "ansible.builtin.ssh" | "smart" | "paramiko" | "paramiko_ssh"
            )
            || address
                .trim_end_matches('.')
                .eq_ignore_ascii_case("localhost")
            || address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
        {
            return None;
        }
        let port = match field("ansible_port") {
            None => String::new(),
            Some(value) if value.as_str() == Some("") => String::new(),
            Some(value) => value
                .as_i64()
                .and_then(|port| u16::try_from(port).ok())
                .or_else(|| value.as_str()?.parse::<u16>().ok())
                .filter(|port| *port > 0)?
                .to_string(),
        };
        let reference = field("patchrocket_credential")
            .map_or(credential, |value| value.as_str().unwrap_or_default());
        let reference = if secrets::valid_reference(reference) {
            reference
        } else {
            ""
        };
        self.groups.remove("all");
        Some(Connection {
            name,
            target,
            port,
            credential: reference.to_owned(),
            groups: self.groups,
        })
    }
}

fn variables(doc: &Yaml) -> Variables<'_> {
    VARIABLES
        .into_iter()
        .filter_map(|name| {
            let value = &doc[name];
            (!value.is_badvalue()).then_some((name, value))
        })
        .collect()
}

fn static_group<'a>(
    hosts: &mut BTreeMap<String, Host<'a>>,
    group: &'a Yaml,
    path: &mut Vec<&'a str>,
    inherited: &Variables<'a>,
) -> Result<(), &'static str> {
    let mut defaults = inherited.clone();
    defaults.extend(variables(&group["vars"]));
    for (name, entry) in group["hosts"].as_hash().into_iter().flatten() {
        let name = match name {
            Yaml::String(name) => name.clone(),
            Yaml::Integer(number) => number.to_string(),
            _ => continue,
        };
        if !entry.is_null() && entry.as_hash().is_none() {
            continue;
        }
        let host = hosts.entry(name).or_default();
        for (&key, &value) in &defaults {
            if *host.inherited.entry(key).or_insert(value) != value {
                host.conflicts.insert(key);
            }
        }
        for (key, value) in variables(entry) {
            host.ambiguous |= host
                .explicit
                .insert(key, value)
                .is_some_and(|old| old != value);
        }
        host.groups
            .extend(path.iter().map(|name| (*name).to_owned()));
        enforce_host_limit(hosts)?;
    }
    for (name, child) in group["children"].as_hash().into_iter().flatten() {
        if let Some(name) = name.as_str().filter(|_| child.as_hash().is_some()) {
            path.push(name);
            static_group(hosts, child, path, &defaults)?;
            path.pop();
        }
    }
    Ok(())
}

fn exported<'a>(doc: &'a Yaml, hosts: &mut BTreeMap<String, Host<'a>>) -> Result<(), &'static str> {
    let mapping = doc.as_hash().ok_or("Expected an Ansible export mapping.")?;
    if mapping.len() > 257 {
        return Err("Split this Ansible export into inventories of up to 256 groups.");
    }
    let hostvars = &doc["_meta"]["hostvars"];
    for group in mapping
        .keys()
        .filter_map(Yaml::as_str)
        .filter(|name| *name != "_meta")
    {
        let mut pending = vec![group];
        let mut visited = HashSet::new();
        while let Some(name) = pending.pop() {
            if !visited.insert(name) {
                continue;
            }
            for host in doc[name]["hosts"]
                .as_vec()
                .into_iter()
                .flatten()
                .filter_map(Yaml::as_str)
            {
                let record = hosts.entry(host.to_owned()).or_insert_with(|| Host {
                    explicit: variables(&hostvars[host]),
                    ..Host::default()
                });
                record.groups.insert(group.to_owned());
                enforce_host_limit(hosts)?;
            }
            pending.extend(
                doc[name]["children"]
                    .as_vec()
                    .into_iter()
                    .flatten()
                    .filter_map(Yaml::as_str),
            );
        }
    }
    Ok(())
}

fn enforce_host_limit(hosts: &BTreeMap<String, Host<'_>>) -> Result<(), &'static str> {
    if hosts.len() > MAX_HOSTS {
        return Err("Split this export into inventories of up to 1,000 hosts.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_variables_resolve_conflicting_group_defaults() {
        let inventory = Inventory::read(&Upload {
            inventory: r#"
site_a:
  vars: { ansible_user: one }
  hosts:
    accepted: { ansible_user: override }
    ambiguous: null
site_b:
  vars: { ansible_user: two }
  hosts:
    accepted: null
    ambiguous: null
"#
            .into(),
            ..Upload::default()
        })
        .unwrap();
        assert_eq!(inventory.skipped, 1);
        assert_eq!(inventory.connections.len(), 1);
        assert_eq!(inventory.connections[0].target, "override@accepted");
        assert_eq!(
            inventory.connections[0].groups,
            BTreeSet::from(["site_a".into(), "site_b".into()])
        );
    }
}
