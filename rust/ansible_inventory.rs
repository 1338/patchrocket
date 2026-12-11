use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use axum::{
    extract::Multipart,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use postgres::Client;
use rusqlite::{TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use yaml_rust2::Yaml;

use crate::{database::read::Error, linux_hosts, secrets, strict_yaml};

pub(crate) mod placed;

pub(crate) const MAX_BYTES: usize = 512 * 1024;
const GENERATED_ALIAS_PREFIX: &str = "patchrocket_";

pub(crate) fn affected_hosts(
    db: &crate::database::read::Connection<'_>,
    receipt: &str,
) -> Result<BTreeSet<String>, Error> {
    let raw = db.one(
        "SELECT data FROM operational_audit WHERE kind='ansible_inventory_import' AND id=?1",
        &[&receipt],
        |row| row.get::<_, String>(0),
    )?;
    let receipt = raw
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()?
        .unwrap_or_default();
    Ok(["added_hosts", "group_updates"]
        .into_iter()
        .flat_map(|key| {
            receipt[key]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|host| host["id"].as_str())
                .filter(|id| crate::onboarding::allowed_id(id))
                .map(str::to_owned)
        })
        .collect())
}

pub(crate) fn export(
    db: &crate::database::read::Connection<'_>,
    group: Option<&str>,
) -> Result<Response, Error> {
    let rows = db.query(
        "SELECT c.id,c.name,c.data,a.id,json_extract(a.data, '$.ssh_alias'),
            CAST(json_extract(a.data, '$.ssh_port') AS TEXT) FROM inventory_connections c
         LEFT JOIN assets a ON a.kind='linux' AND a.id=json_extract(c.data, '$.last_discovery.asset_id')
         WHERE c.kind='vm' ORDER BY c.id",
        &[],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        },
    )?;
    let mut names = HashMap::new();
    let mut selected = Vec::new();
    for (id, name, raw, observed_id, observed_target, observed_port) in rows {
        *names.entry(name.to_ascii_lowercase()).or_insert(0_u32) += 1;
        let data: Value = serde_json::from_str(&raw)?;
        if group.is_some_and(|group| {
            !data["ansible_groups"]
                .as_array()
                .is_some_and(|groups| groups.iter().any(|entry| entry == group))
        }) {
            continue;
        }
        selected.push((id, name, data, observed_id, observed_target, observed_port));
    }
    if group.is_some() && selected.is_empty() {
        return Ok((
            StatusCode::NOT_FOUND,
            "No saved Linux hosts match this Ansible group.",
        )
            .into_response());
    }
    let mut hosts = BTreeMap::new();
    let mut children = BTreeMap::<_, BTreeMap<_, Value>>::new();
    for (id, name, data, observed_id, observed_target, observed_port) in &selected {
        let target = data["target"]
            .as_str()
            .filter(|target| linux_hosts::valid_target(target))
            .ok_or("A saved Linux host is missing a valid SSH destination.")?;
        let (user, address) = target
            .split_once('@')
            .expect("validated SSH target has a user");
        let alias = if export_alias(name) && names[&name.to_ascii_lowercase()] == 1 {
            name.clone()
        } else {
            format!("{GENERATED_ALIAS_PREFIX}{:x}", Sha256::digest(id))
        };
        let mut variables = json!({"ansible_host":address,"ansible_user":user});
        let configured_port = data["port"]
            .as_str()
            .and_then(|value| value.parse::<u16>().ok())
            .or_else(|| {
                data["port"]
                    .as_u64()
                    .and_then(|value| u16::try_from(value).ok())
            })
            .filter(|port| *port > 0);
        let port = configured_port.or_else(|| {
            observed_port
                .as_deref()
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|port| {
                    *port > 0
                        && observed_target.as_deref() == Some(target)
                        && observed_id.as_deref() == Some(&linux_hosts::ssh_asset_id(target, *port))
                })
        });
        if let Some(port) = port {
            variables["ansible_port"] = json!(port);
        }
        hosts.insert(alias.clone(), variables);
        for name in data["ansible_groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|name| {
                !matches!(*name, "all" | "ungrouped") && group.is_none_or(|group| *name == group)
            })
        {
            children
                .entry(name)
                .or_default()
                .insert(alias.clone(), Value::Null);
        }
    }
    let children: BTreeMap<_, _> = children
        .into_iter()
        .map(|(name, hosts)| (name, json!({"hosts":hosts})))
        .collect();
    let document =
        serde_json::to_string_pretty(&json!({"all":{"hosts":hosts,"children":children}}))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/yaml; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=patchrocket-inventory.yaml",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        document,
    )
        .into_response())
}

fn export_alias(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !matches!(lower.as_str(), "all" | "ungrouped")
        && !lower.starts_with(GENERATED_ALIAS_PREFIX)
        && name
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}
pub(crate) const PREVIEW_CHANGED: &str =
    "The saved host inventory changed. Preview the import again.";
#[derive(Debug)]
pub(crate) struct PreviewChanged;
impl std::fmt::Display for PreviewChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(PREVIEW_CHANGED)
    }
}
impl std::error::Error for PreviewChanged {}
#[derive(Debug)]
pub(crate) struct GroupLimit;

impl std::fmt::Display for GroupLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("A host can belong to at most 256 saved groups.")
    }
}
impl std::error::Error for GroupLimit {}
const MAX_HOSTS: usize = 1000;
const VARIABLES: [&str; 8] = [
    "ansible_host",
    "ansible_user",
    "ansible_port",
    "ansible_ssh_host",
    "ansible_ssh_user",
    "ansible_ssh_port",
    "ansible_connection",
    "patchrocket_credential",
];

#[derive(Default)]
pub(crate) struct Upload {
    pub inventory: String,
    pub repository: String,
    pub repository_pool: String,
    pub inventory_path: String,
    pub ssh_user: String,
    pub credential: String,
    pub group: String,
    pub preview: bool,
    pub add_groups: bool,
    pub expected_preview: String,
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
                "preview" if value == "1" => {
                    upload.preview = true;
                    continue;
                }
                "add_groups" if value == "1" => {
                    upload.add_groups = true;
                    continue;
                }
                "inventory" => &mut upload.inventory,
                "repository" => &mut upload.repository,
                "repository_pool" => &mut upload.repository_pool,
                "inventory_path" => &mut upload.inventory_path,
                "ssh_user" => &mut upload.ssh_user,
                "credential" => &mut upload.credential,
                "group" => &mut upload.group,
                "expected_preview" => &mut upload.expected_preview,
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
type GroupValues<'a> = BTreeMap<&'static str, GroupValue<'a>>;

#[derive(Clone)]
struct GroupValue<'a> {
    path: Vec<&'a str>,
    value: &'a Yaml,
}

type SavedHost = (String, String, Option<String>, Option<String>, String);

#[derive(Default)]
struct Host<'a> {
    inherited: BTreeMap<&'static str, Vec<GroupValue<'a>>>,
    explicit: Variables<'a>,
    inline_port: Option<String>,
    conflicting_ports: bool,
    conflicting_variables: BTreeSet<&'static str>,
    groups: BTreeSet<String>,
}

pub(crate) struct Inventory {
    connections: Vec<Connection>,
    skipped: usize,
    skipped_hosts: Vec<(Option<String>, &'static str)>,
    group: Option<String>,
    groups: BTreeSet<String>,
    expected_preview: Option<String>,
    preview: bool,
    add_groups: bool,
    source: Option<Value>,
}

impl Inventory {
    pub(crate) fn from_sqlite(
        upload: Upload,
        db: &rusqlite::Connection,
    ) -> Result<Self, &'static str> {
        Self::from_source(upload, |id, path| {
            let raw: String = db
                .query_row(
                    "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
                    [id],
                    |row| row.get(0),
                )
                .map_err(|_| SOURCE_REQUIRED)?;
            let settings = serde_json::from_str(&raw).map_err(|_| SOURCE_REQUIRED)?;
            source_file(&settings, path, || {
                crate::remote_git::checkout(db, &settings)
            })
        })
    }

    pub(crate) fn from_postgres(upload: Upload, db: &mut Client) -> Result<Self, &'static str> {
        Self::from_source(upload, |id, path| {
            let raw: String = db
                .query_one(
                    "SELECT data FROM inventory_connections WHERE id=$1 AND kind='repository'",
                    &[&id],
                )
                .and_then(|row| row.try_get(0))
                .map_err(|_| SOURCE_REQUIRED)?;
            let settings = serde_json::from_str(&raw).map_err(|_| SOURCE_REQUIRED)?;
            source_file(&settings, path, || {
                crate::remote_git::checkout_postgres(db, &settings)
            })
        })
    }

    fn from_source(
        mut upload: Upload,
        load: impl FnOnce(&str, &str) -> Result<(String, Value), &'static str>,
    ) -> Result<Self, &'static str> {
        let source = if upload.repository.is_empty() {
            if !upload.inventory_path.is_empty() {
                return Err(SOURCE_REQUIRED);
            }
            None
        } else {
            if !upload.inventory.is_empty() || !crate::onboarding::allowed_id(&upload.repository) {
                return Err(SOURCE_REQUIRED);
            }
            if !upload.preview && upload.expected_preview.is_empty() {
                return Err("Preview the committed inventory before importing.");
            }
            let (contents, mut source) = load(&upload.repository, upload.inventory_path.trim())?;
            source["connection"] = json!(upload.repository);
            upload.inventory = contents;
            Some(source)
        };
        let mut inventory = Self::read(&upload)?;
        inventory.source = source;
        Ok(inventory)
    }

    pub(crate) fn read(upload: &Upload) -> Result<Self, &'static str> {
        if upload.add_groups && !upload.preview && upload.expected_preview.is_empty() {
            return Err("Preview the group additions before importing.");
        }
        if upload.inventory.len() > MAX_BYTES {
            return Err("Upload an Ansible inventory of 512 KiB or less.");
        }
        let ssh_user = upload.ssh_user.trim();
        let credential = upload.credential.trim();
        let group = upload.group.trim();
        if group.len() > 120 || group.chars().any(char::is_control) {
            return Err("Enter an inventory group of 120 bytes or less.");
        }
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
            let defaults = group_values(&doc["all"]["vars"], &["all"]);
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
            skipped_hosts: Vec::new(),
            group: (!group.is_empty() && group != "all").then(|| group.to_owned()),
            expected_preview: (!upload.preview && !upload.expected_preview.is_empty())
                .then(|| upload.expected_preview.clone()),
            preview: upload.preview,
            add_groups: upload.add_groups,
            source: None,
            groups: if upload.preview {
                hosts
                    .values()
                    .flat_map(|host| &host.groups)
                    .filter(|name| {
                        *name != "all" && name.len() <= 120 && !name.chars().any(char::is_control)
                    })
                    .cloned()
                    .collect()
            } else {
                BTreeSet::new()
            },
        };
        for (name, host) in hosts {
            if result
                .group
                .as_ref()
                .is_some_and(|group| !host.groups.contains(group))
            {
                continue;
            }
            match host.into_connection(&name, ssh_user, credential) {
                Ok(connection) => result.connections.push(connection),
                Err(reason) => {
                    result.skipped += 1;
                    if upload.preview && result.skipped_hosts.len() < 20 {
                        let label = (name.len() <= 120 && !name.chars().any(char::is_control))
                            .then_some(name);
                        result.skipped_hosts.push((label, reason));
                    }
                }
            }
        }
        if result.connections.is_empty() && result.skipped == 0 {
            return Err("The inventory contains no hosts in the selected group.");
        }
        Ok(result)
    }

    pub(crate) fn save(self, db: &mut Client, actor: &str) -> Result<Value, Error> {
        let mut tx = db.transaction()?;
        let result = self.save_postgres_in(&mut tx, actor)?;
        tx.commit()?;
        Ok(result)
    }

    fn save_postgres_in(
        self,
        tx: &mut postgres::Transaction<'_>,
        actor: &str,
    ) -> Result<Value, Error> {
        // Serialize the comparison and insert with other inventory connection writes.
        tx.batch_execute(
            "SET LOCAL lock_timeout='10s';
             LOCK TABLE inventory_connections IN SHARE ROW EXCLUSIVE MODE",
        )?;
        let records = tx
            .query(
                "SELECT id, LOWER(name), data::jsonb->>'target', data::jsonb->>'port', data
             FROM inventory_connections WHERE kind='vm' ORDER BY id",
                &[],
            )?
            .into_iter()
            .map(|row| {
                Ok((
                    row.try_get(0)?,
                    row.try_get(1)?,
                    row.try_get(2)?,
                    row.try_get(3)?,
                    row.try_get(4)?,
                ))
            })
            .collect::<Result<Vec<_>, postgres::Error>>()?;
        let mut result = self.save_with(records, |id, name, data| {
            let changed = if let Some(name) = name {
                tx.execute(
                    "INSERT INTO inventory_connections(id,kind,name,data)
                     VALUES ($1,'vm',$2,$3) ON CONFLICT(id) DO NOTHING",
                    &[&id, &name, &data],
                )?
            } else {
                tx.execute(
                    "UPDATE inventory_connections SET data=jsonb_set(data::jsonb,'{ansible_groups}',$2::text::jsonb)::text
                     WHERE id=$1 AND kind='vm'",
                    &[&id, &data],
                )?
            };
            Ok(changed as usize)
        })?;
        let import_id = crate::auth::random_hex::<16>()?;
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,'ansible_inventory_import',$2,$3,$4)",
            &[
                &import_id,
                &actor,
                &crate::worker::now(),
                &result.to_string(),
            ],
        )?;
        result["import_id"] = json!(import_id);
        Ok(result)
    }

    pub(crate) fn preview(
        self,
        db: &crate::database::read::Connection<'_>,
    ) -> Result<Value, Error> {
        let records = db.query(
            "SELECT id, LOWER(name), json_extract(data, '$.target'), CAST(json_extract(data, '$.port') AS TEXT), data
             FROM inventory_connections WHERE kind='vm' ORDER BY id",
            &[],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )?;
        let mut hosts = Vec::new();
        let groups = json!(self.groups);
        let skipped_hosts = self
            .skipped_hosts
            .iter()
            .map(|(name, reason)| json!({"name":name,"reason":reason}))
            .collect::<Vec<_>>();
        let mut counts = self.save_with(records, |_, name, raw| {
            if let Some(name) = name.filter(|_| hosts.len() < 20) {
                let host: Value = serde_json::from_str(raw)?;
                hosts.push(
                    json!({"name":name,"target":host["target"],"port":host["port"],
                    "groups":host["ansible_groups"],"needs_credential":host["credential"] == ""}),
                );
            }
            Ok(1)
        })?;
        counts["hosts"] = json!(hosts);
        counts["groups"] = groups;
        counts["skipped_hosts"] = json!(skipped_hosts);
        Ok(counts)
    }

    pub(crate) fn save_sqlite(
        self,
        db: &mut rusqlite::Connection,
        actor: &str,
    ) -> Result<Value, Error> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = self.save_sqlite_in(&tx, actor)?;
        tx.commit()?;
        Ok(result)
    }

    fn save_sqlite_in(self, tx: &rusqlite::Connection, actor: &str) -> Result<Value, Error> {
        let records = {
            let mut query = tx.prepare(
                "SELECT id, LOWER(name), json_extract(data, '$.target'), CAST(json_extract(data, '$.port') AS TEXT), data
                 FROM inventory_connections WHERE kind='vm' ORDER BY id",
            )?;
            query
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut result = self.save_with(records, |id, name, data| {
            Ok(if let Some(name) = name {
                tx.execute(
                    "INSERT INTO inventory_connections(id,kind,name,data)
                     VALUES (?1,'vm',?2,?3) ON CONFLICT(id) DO NOTHING",
                    params![id, name, data],
                )?
            } else {
                tx.execute(
                    "UPDATE inventory_connections SET data=json_set(data,'$.ansible_groups',json(?2))
                     WHERE id=?1 AND kind='vm'",
                    params![id, data],
                )?
            })
        })?;
        let import_id = crate::auth::random_hex::<16>()?;
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,'ansible_inventory_import',?2,?3,?4)",
            params![import_id, actor, crate::worker::now(), result.to_string()],
        )?;
        result["import_id"] = json!(import_id);
        Ok(result)
    }

    fn save_with(
        self,
        records: Vec<SavedHost>,
        mut persist: impl FnMut(&str, Option<&str>, &str) -> Result<usize, Error>,
    ) -> Result<Value, Error> {
        let (mut names, mut targets) = (HashMap::new(), HashMap::new());
        let mut ambiguous_names = HashSet::new();
        let mut ambiguous_targets = HashSet::new();
        if self.add_groups {
            let (mut seen_names, mut seen_targets) = (HashSet::new(), HashSet::new());
            for connection in &self.connections {
                let name = connection.name.to_ascii_lowercase();
                let target = inventory_ssh_identity(
                    &connection.target,
                    inventory_port(Some(&connection.port)),
                );
                if !seen_names.insert(name.clone()) {
                    ambiguous_names.insert(name);
                }
                if !seen_targets.insert(target.clone()) {
                    ambiguous_targets.insert(target);
                }
            }
        }
        let mut saved_data = HashMap::new();
        for (id, name, target, port, raw) in records {
            if names.contains_key(&name) {
                ambiguous_names.insert(name.clone());
            }
            names.entry(name).or_insert_with(|| Some(id.clone()));
            if self.add_groups {
                saved_data.insert(id.clone(), raw);
            }
            if let Some(target) = target {
                let identity = inventory_ssh_identity(&target, inventory_port(port.as_deref()));
                if targets.contains_key(&identity) {
                    ambiguous_targets.insert(identity.clone());
                }
                targets.entry(identity).or_insert(Some(id));
            }
        }
        let total = self.connections.len();
        let mut added = 0;
        let mut needs_credential = 0;
        let mut added_hosts = Vec::new();
        let mut group_updates = Vec::new();
        let mut existing_hosts = Vec::new();
        let mut duplicate_hosts = Vec::new();
        let mut duplicates = 0;
        let mut fingerprint = Sha256::new();
        for connection in self.connections {
            let name = connection.name.to_ascii_lowercase();
            let target =
                inventory_ssh_identity(&connection.target, inventory_port(Some(&connection.port)));
            let name_match = names.get(&name);
            let target_match = targets.get(&target);
            if name_match.is_some() || target_match.is_some() {
                let saved_name_match = name_match.and_then(Option::as_deref);
                let saved_target_match = target_match.and_then(Option::as_deref);
                let duplicate = saved_name_match.is_none() && saved_target_match.is_none();
                let evidence = json!({
                    "name":connection.name,
                    "target":connection.target,
                    "port":connection.port,
                    "name_exists":name_match.is_some(),
                    "target_exists":target_match.is_some(),
                    "saved_name_match":saved_name_match,
                    "saved_target_match":saved_target_match,
                });
                fingerprint.update(evidence.to_string().as_bytes());
                if self.add_groups
                    && let Some(id) = saved_name_match.filter(|id| Some(*id) == saved_target_match)
                    && !ambiguous_names.contains(&name)
                    && !ambiguous_targets.contains(&target)
                    && let Some(raw) = saved_data.remove(id)
                {
                    let saved: Value = serde_json::from_str(&raw)?;
                    let previous: BTreeSet<_> = saved["ansible_groups"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    let groups: BTreeSet<_> = previous
                        .iter()
                        .copied()
                        .chain(connection.groups.iter().map(String::as_str))
                        .collect();
                    if groups.len() > 256 {
                        return Err(GroupLimit.into());
                    }
                    let update = json!({"id":id,"name":connection.name,"previous_groups":previous,"groups":groups});
                    fingerprint.update(update.to_string().as_bytes());
                    if previous != groups {
                        persist(id, None, &json!(groups).to_string())?;
                        group_updates.push(update);
                    }
                }
                duplicates += usize::from(duplicate);
                let matches = if duplicate {
                    &mut duplicate_hosts
                } else {
                    &mut existing_hosts
                };
                if self.preview && matches.len() < 20 {
                    matches.push(evidence);
                }
                continue;
            }
            let id = format!(
                "{:x}",
                Sha256::digest(format!("ansible/ssh/{target}").as_bytes())
            );
            let data = json!({
                "target":connection.target,"port":connection.port,"credential":connection.credential,
                "interval":0,"next_at":0,"ansible_groups":connection.groups,
                "docker_inventory":false,"docker_sudo":false,"package_updates":""
            });
            let data = data.to_string();
            let inserted = persist(&id, Some(&connection.name), &data)?;
            if inserted > 0 {
                fingerprint.update(json!([id, connection.name, data]).to_string().as_bytes());
                if !self.preview {
                    added_hosts.push(json!({"id": id, "name": connection.name}));
                }
            }
            added += inserted;
            if connection.credential.is_empty() {
                needs_credential += inserted;
            }
            names.insert(name, None);
            targets.insert(target, None);
        }
        let mut result = json!({"added":added,"existing":total-added,"skipped":self.skipped,"duplicates":duplicates,
            "needs_credential":needs_credential,"group":self.group});
        if self.add_groups {
            result["group_updates_count"] = json!(group_updates.len());
            if self.preview {
                group_updates.truncate(20);
            }
        }
        let mut executing_worker = None;
        if let Some(mut source) = self.source {
            if source["worker_pool"].is_string() {
                executing_worker = source
                    .as_object_mut()
                    .and_then(|source| source.remove("worker_installation"));
            }
            result["source"] = source;
        }
        fingerprint.update(result.to_string().as_bytes());
        if let Some(worker) = executing_worker {
            result["source"]["worker_installation"] = worker;
        }
        if self.add_groups {
            result["group_updates"] = json!(group_updates);
        }
        let fingerprint = format!("{:x}", fingerprint.finalize());
        if self
            .expected_preview
            .as_ref()
            .is_some_and(|expected| *expected != fingerprint)
        {
            return Err(PreviewChanged.into());
        }
        if self.preview {
            result["fingerprint"] = json!(fingerprint);
            result["existing_hosts"] = json!(existing_hosts);
            result["duplicate_hosts"] = json!(duplicate_hosts);
        } else {
            result["added_hosts"] = json!(added_hosts);
        }
        Ok(result)
    }
}

const SOURCE_REQUIRED: &str =
    "Choose one saved Git connection and a committed inventory file, or upload an inventory.";

fn source_file(
    settings: &Value,
    path: &str,
    fetch: impl FnOnce() -> Result<crate::remote_git::Checkout, &'static str>,
) -> Result<(String, Value), &'static str> {
    use crate::{committed, worker};
    use std::path::Path;
    if !committed::relative_path(path) {
        return Err("Enter a path relative to the saved repository scope.");
    }
    let file = match settings["subdirectory"]
        .as_str()
        .filter(|scope| !scope.is_empty())
    {
        Some(scope) => format!("{scope}/{path}"),
        None => path.to_owned(),
    };
    let target = settings["target"].as_str().ok_or(SOURCE_REQUIRED)?;
    let checkout;
    let local;
    let revision;
    let (repo, commit) = if crate::remote_git::origin(target).is_some() {
        checkout = fetch()?;
        (checkout.path(), checkout.revision())
    } else {
        local = worker::inspect_checkout(settings)?;
        let repo = Path::new(local.data["path"].as_str().ok_or(SOURCE_REQUIRED)?);
        revision = String::from_utf8(worker::git_bytes(
            repo,
            &[
                "--no-replace-objects",
                "rev-parse",
                "--verify",
                "HEAD^{commit}",
            ],
            100,
        )?)
        .map_err(|_| "The saved checkout revision is unavailable.")?;
        (repo, revision.trim())
    };
    let contents = String::from_utf8(committed::bytes(repo, commit, &file, MAX_BYTES)?)
        .map_err(|_| "The committed inventory must be UTF-8.")?;
    Ok((
        contents,
        json!({"file":file,"relative_path":path,"revision":commit}),
    ))
}

fn inventory_ssh_identity(target: &str, port: u16) -> String {
    let normalized = target.split_once('@').map(|(user, host)| {
        let host = host
            .parse::<std::net::Ipv6Addr>()
            .map(|address| address.to_string())
            .unwrap_or_else(|_| host.to_ascii_lowercase());
        format!("{user}@{host}")
    });
    linux_hosts::ssh_identity(normalized.as_deref().unwrap_or(target), port)
}

pub(crate) fn recent_imports(
    db: &crate::database::read::Connection<'_>,
) -> Result<Vec<Value>, Error> {
    db.query(
        "SELECT id, actor, created_at, data FROM operational_audit
         WHERE kind='ansible_inventory_import' ORDER BY created_at DESC, id DESC LIMIT 10",
        &[],
        |row| {
            let raw: String = row.get(3)?;
            let counts: Value = serde_json::from_str(&raw)?;
            Ok(
                json!({"id":row.get::<_, String>(0)?, "actor":row.get::<_, String>(1)?,
                "created_at":row.get::<_, i64>(2)?, "added":counts["added"],
                "existing":counts["existing"],"skipped":counts["skipped"],"duplicates":counts["duplicates"],
                "needs_credential":counts["needs_credential"],"group":counts["group"],"group_updates_count":counts["group_updates_count"]}),
            )
        },
    )
}

fn inventory_port(port: Option<&str>) -> u16 {
    port.and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port > 0)
        .unwrap_or(22)
}

impl Host<'_> {
    fn into_connection(
        mut self,
        name: &str,
        ssh_user: &str,
        credential: &str,
    ) -> Result<Connection, &'static str> {
        let field = |key| {
            self.explicit
                .get(key)
                .copied()
                .or_else(|| {
                    self.inherited
                        .get(key)?
                        .first()
                        .map(|candidate| candidate.value)
                })
                .filter(|value| !value.is_null())
        };
        let ssh_key = |generic, plugin| {
            if self.explicit.contains_key(plugin) || self.inherited.contains_key(plugin) {
                plugin
            } else {
                generic
            }
        };
        let address_key = ssh_key("ansible_host", "ansible_ssh_host");
        let user_key = ssh_key("ansible_user", "ansible_ssh_user");
        let port_key = ssh_key("ansible_port", "ansible_ssh_port");
        let inline_port = (port_key == "ansible_port")
            .then_some(self.inline_port.as_deref())
            .flatten();
        let effective_keys = [
            address_key,
            user_key,
            port_key,
            "ansible_connection",
            "patchrocket_credential",
        ];
        if effective_keys
            .iter()
            .any(|key| self.conflicting_variables.contains(key))
            || (self.conflicting_ports
                && inline_port.is_some()
                && !self.explicit.contains_key(port_key))
            || self.inherited.iter().any(|(key, candidates)| {
                effective_keys.contains(key)
                    && !self.explicit.contains_key(key)
                    && (*key != port_key || inline_port.is_none())
                    && candidates
                        .windows(2)
                        .any(|pair| pair[0].value != pair[1].value)
            })
        {
            return Err(
                "Conflicting inventory definitions. Set the SSH values on this host or upload an ansible-inventory --list JSON export.",
            );
        }
        let literal_ipv6 = name.parse::<std::net::Ipv6Addr>().is_ok();
        if !literal_ipv6
            && (name.len() > 120
                || !name
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)))
        {
            return Err(
                "Use an IPv6 address or a host name containing letters, numbers, dots, underscores or hyphens.",
            );
        }
        let address = match field(address_key) {
            Some(value) => value
                .as_str()
                .ok_or("Enter an SSH host name or IP address.")?,
            None => name,
        };
        let user = match field(user_key) {
            Some(value) => value.as_str().ok_or("Enter an SSH user for this host.")?,
            None => ssh_user,
        };
        let connection = match field("ansible_connection") {
            Some(value) => value.as_str().ok_or("Select an SSH connection type.")?,
            None => "ssh",
        };
        let target = format!("{user}@{address}");
        if !matches!(
            connection,
            "ssh" | "ansible.builtin.ssh" | "smart" | "paramiko" | "paramiko_ssh"
        ) {
            return Err("This connection type uses a transport other than SSH.");
        }
        if address
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
            || address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
        {
            return Err(
                "Use an address reachable from the worker. Loopback hosts are skipped during import.",
            );
        }
        if !linux_hosts::valid_target(&target) {
            return Err(
                "Enter a valid SSH destination and user, or set a default SSH user for this import.",
            );
        }
        let port = match (self.explicit.get(port_key), inline_port) {
            (None, Some(port)) => normalized_port(port.parse().ok())?,
            _ => match field(port_key) {
                None => String::new(),
                Some(value) if value.as_str() == Some("") => String::new(),
                Some(value) => normalized_port(
                    value
                        .as_i64()
                        .and_then(|port| u16::try_from(port).ok())
                        .or_else(|| value.as_str()?.parse().ok()),
                )?,
            },
        };
        let reference = field("patchrocket_credential")
            .map_or(credential, |value| value.as_str().unwrap_or_default());
        let reference = if secrets::valid_reference(reference) {
            reference
        } else {
            ""
        };
        self.groups.remove("all");
        Ok(Connection {
            name: name.to_owned(),
            target,
            port,
            credential: reference.to_owned(),
            groups: self.groups,
        })
    }
}

fn normalized_port(port: Option<u16>) -> Result<String, &'static str> {
    port.filter(|port| *port > 0)
        .map(|port| port.to_string())
        .ok_or("Enter an SSH port between 1 and 65535.")
}

fn split_inline_port(host: &str) -> (&str, Option<&str>) {
    let numeric_port =
        |port: &str| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
    if let Some((address, suffix)) = host.strip_prefix('[').and_then(|host| host.split_once(']'))
        && address.parse::<std::net::Ipv6Addr>().is_ok()
    {
        if suffix.is_empty() {
            return (address, None);
        }
        if let Some(port) = suffix.strip_prefix(':').filter(|port| numeric_port(port)) {
            return (address, Some(port));
        }
    }
    if host.parse::<std::net::Ipv6Addr>().is_err()
        && let Some((name, port)) = host.rsplit_once(':')
        && numeric_port(port)
    {
        return (name, Some(port));
    }
    (host, None)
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

fn group_values<'a>(doc: &'a Yaml, path: &[&'a str]) -> GroupValues<'a> {
    variables(doc)
        .into_iter()
        .map(|(key, value)| {
            (
                key,
                GroupValue {
                    path: path.to_vec(),
                    value,
                },
            )
        })
        .collect()
}

fn static_group<'a>(
    hosts: &mut BTreeMap<String, Host<'a>>,
    group: &'a Yaml,
    path: &mut Vec<&'a str>,
    inherited: &GroupValues<'a>,
) -> Result<(), &'static str> {
    let mut defaults = inherited.clone();
    defaults.extend(group_values(&group["vars"], path));
    for (name, entry) in group["hosts"].as_hash().into_iter().flatten() {
        let name = match name {
            Yaml::String(name) => name.clone(),
            Yaml::Integer(number) => number.to_string(),
            _ => continue,
        };
        if !entry.is_null() && entry.as_hash().is_none() {
            continue;
        }
        let (name, port) = split_inline_port(&name);
        for name in expand_host_names(name.to_owned())? {
            let host = hosts.entry(name).or_default();
            if let Some(port) = port {
                let saved = host.inline_port.get_or_insert_with(|| port.to_owned());
                host.conflicting_ports |= saved.parse::<u16>().ok() != port.parse::<u16>().ok();
            }
            for (&key, value) in &defaults {
                let candidates = host.inherited.entry(key).or_default();
                if candidates.iter().any(|candidate| {
                    candidate.path.starts_with(&value.path)
                        && (candidate.path != value.path || candidate.value == value.value)
                }) {
                    continue;
                }
                candidates.retain(|candidate| {
                    candidate.path == value.path || !value.path.starts_with(&candidate.path)
                });
                candidates.push(value.clone());
            }
            for (key, value) in variables(entry) {
                if host
                    .explicit
                    .insert(key, value)
                    .is_some_and(|old| old != value)
                {
                    host.conflicting_variables.insert(key);
                }
            }
            host.groups
                .extend(path.iter().map(|name| (*name).to_owned()));
            enforce_host_limit(hosts)?;
        }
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

fn expand_host_names(name: String) -> Result<Vec<String>, &'static str> {
    const INVALID: &str = "Use an ascending Ansible host range with a positive stride, or upload its resolved JSON export.";
    const TOO_MANY: &str = "Split this inventory into uploads of up to 1,000 hosts.";
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if name.len() > 120 {
        return Ok(vec![name]);
    }
    let mut expanded = vec![name];
    while let Some(open) = expanded[0].find('[') {
        let close = expanded[0][open..].find(']').ok_or(INVALID)? + open;
        let bounds = expanded[0][open + 1..close].split(':').collect::<Vec<_>>();
        let (start, end, step) = match bounds.as_slice() {
            [start, end] => (*start, *end, 1),
            [start, end, step] => (
                *start,
                *end,
                step.parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or(INVALID)?,
            ),
            _ => return Err(INVALID),
        };
        let letter = |value: &str| {
            let [byte] = value.as_bytes() else {
                return None;
            };
            LETTERS
                .iter()
                .position(|letter| letter == byte)
                .map(|index| index as u64)
        };
        let alphabetic = letter(start).zip(letter(end));
        let width = if start.starts_with('0') && start.len() > 1 {
            if start.len() != end.len() {
                return Err(INVALID);
            }
            start.len()
        } else {
            0
        };
        let (start, end) = match alphabetic {
            Some(bounds) => bounds,
            None => (
                if start.is_empty() {
                    0
                } else {
                    start.parse::<u64>().map_err(|_| INVALID)?
                },
                end.parse::<u64>().map_err(|_| INVALID)?,
            ),
        };
        let distance = end.checked_sub(start).ok_or(INVALID)?;
        if distance / step as u64 >= (MAX_HOSTS / expanded.len()) as u64 {
            return Err(TOO_MANY);
        }
        let mut next = Vec::new();
        for host in &expanded {
            let open = host.find('[').ok_or(INVALID)?;
            let close = host[open..].find(']').ok_or(INVALID)? + open;
            for number in (start..=end).step_by(step) {
                let part = if alphabetic.is_some() {
                    char::from(LETTERS[number as usize]).to_string()
                } else {
                    format!("{number:0width$}")
                };
                next.push(format!("{}{part}{}", &host[..open], &host[close + 1..]));
            }
        }
        expanded = next;
    }
    Ok(expanded)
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
    #[test]
    fn all_scope_includes_every_host_in_export() {
        let inventory = super::Inventory::read(&super::Upload {
            group: "all".into(),
            ssh_user: "operator".into(),
            inventory: r#"{
                "_meta": {"hostvars": {}},
                "all": {"children": ["web"]},
                "web": {"hosts": ["web.example.invalid"]},
                "ungrouped": {"hosts": ["standalone.example.invalid"]}
            }"#
            .into(),
            ..super::Upload::default()
        })
        .unwrap();
        assert!(inventory.group.is_none());
        assert_eq!(inventory.connections.len(), 2);
    }

    use super::*;

    #[test]
    fn ssh_plugin_variables_override_generic_values_in_yaml_and_exports() {
        let inputs = [
            r#"
web:
  vars: { ansible_ssh_host: node.example.invalid, ansible_ssh_port: 2244 }
  hosts:
    "app:2222": { ansible_host: generic.example.invalid, ansible_ssh_user: deploy }
"#,
            r#"{
                "_meta": {"hostvars": {"app": {
                    "ansible_host": "generic.example.invalid", "ansible_port": 2222,
                    "ansible_ssh_host": "node.example.invalid", "ansible_ssh_port": 2244,
                    "ansible_ssh_user": "deploy"
                }}},
                "web": {"hosts": ["app"]}
            }"#,
        ];
        for input in inputs {
            let inventory = Inventory::read(&Upload {
                inventory: input.into(),
                ..Upload::default()
            })
            .unwrap();
            assert_eq!(inventory.skipped, 0);
            let host = &inventory.connections[0];
            assert_eq!(host.target, "deploy@node.example.invalid");
            assert_eq!(host.port, "2244");
        }
    }

    #[test]
    fn only_effective_ssh_variables_can_make_a_host_ambiguous() {
        let inventory = Inventory::read(&Upload {
            ssh_user: "operator".into(),
            inventory: r#"
first:
  vars: { ansible_ssh_port: null }
  hosts:
    shadowed: { ansible_host: first.example.invalid, ansible_ssh_host: node.example.invalid }
    ambiguous: null
second:
  vars: { ansible_ssh_port: 2244 }
  hosts:
    shadowed: { ansible_host: second.example.invalid, ansible_ssh_port: 2222 }
    ambiguous: null
"#
            .into(),
            ..Upload::default()
        })
        .unwrap();
        assert_eq!(inventory.skipped, 1);
        assert_eq!(
            inventory.connections[0].target,
            "operator@node.example.invalid"
        );
        assert_eq!(inventory.connections[0].port, "2222");
    }

    #[test]
    fn inline_ssh_ports_override_defaults_and_support_bracketed_ipv6() {
        let inventory = Inventory::read(&Upload {
            inventory: r#"
web:
  vars: { ansible_user: fixture, ansible_port: 2244 }
  hosts:
    "app[01:02].example.invalid:2222": null
    "explicit.example.invalid:2224": { ansible_port: 2225 }
    "[2001:db8::1]:2201": null
"#
            .into(),
            ..Upload::default()
        })
        .unwrap();
        let hosts: Vec<_> = inventory
            .connections
            .iter()
            .map(|host| (host.name.as_str(), host.target.as_str(), host.port.as_str()))
            .collect();
        assert_eq!(inventory.skipped, 0);
        assert_eq!(
            hosts,
            [
                ("2001:db8::1", "fixture@2001:db8::1", "2201"),
                (
                    "app01.example.invalid",
                    "fixture@app01.example.invalid",
                    "2222"
                ),
                (
                    "app02.example.invalid",
                    "fixture@app02.example.invalid",
                    "2222"
                ),
                (
                    "explicit.example.invalid",
                    "fixture@explicit.example.invalid",
                    "2225"
                ),
            ]
        );
    }

    #[test]
    fn expands_composed_host_ranges_with_an_upload_limit() {
        assert_eq!(
            expand_host_names("web[01:03:2]-[a:b].example.invalid".into()).unwrap(),
            [
                "web01-a.example.invalid",
                "web01-b.example.invalid",
                "web03-a.example.invalid",
                "web03-b.example.invalid",
            ]
        );
        assert!(
            expand_host_names("web[00:99]-[00:99]".into())
                .unwrap_err()
                .contains("1,000")
        );
        assert!(expand_host_names("web[1:2:0]".into()).is_err());
        assert!(expand_host_names("web[02:9]".into()).is_err());
    }

    #[test]
    fn stale_preview_rolls_back_new_hosts_and_audit() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let mut upload = Upload {
            inventory: "all:\n  hosts:\n    server.example.invalid:\n      ansible_user: fixture\n"
                .into(),
            ..Upload::default()
        };
        Inventory::read(&upload)
            .unwrap()
            .save_sqlite(&mut db, "fixture-admin")
            .unwrap();
        upload.preview = true;
        let preview = Inventory::read(&upload)
            .unwrap()
            .preview(&crate::database::read::Connection::Sqlite(&db))
            .unwrap();
        upload.preview = false;
        db.execute("DELETE FROM inventory_connections", []).unwrap();
        upload.expected_preview = preview["fingerprint"].as_str().unwrap().into();
        let error = Inventory::read(&upload)
            .unwrap()
            .save_sqlite(&mut db, "fixture-admin")
            .unwrap_err();
        assert!(error.is::<PreviewChanged>());
        let count = db
            .query_row("SELECT COUNT(*) FROM inventory_connections", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        let history = recent_imports(&crate::database::read::Connection::Sqlite(&db)).unwrap();
        assert_eq!(history.len(), 1);
    }

    #[test]
    fn imports_different_ssh_ports_and_skips_a_repeat_endpoint() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let upload = Upload {
            inventory: r#"
all:
  vars: { ansible_host: gateway.example.invalid, ansible_user: fixture }
  hosts:
    first: { ansible_port: 2201 }
    second: { ansible_port: 2202 }
    second-alias: { ansible_port: 2202 }
"#
            .into(),
            ..Upload::default()
        };
        let import = || Inventory::read(&upload).unwrap();
        let saved = import().save_sqlite(&mut db, "fixture-admin").unwrap();
        assert_eq!(saved["added"], 2);
        assert_eq!(saved["existing"], 1);
        let repeat = import().save_sqlite(&mut db, "fixture-admin").unwrap();
        assert_eq!(repeat["added"], 0);
        assert_eq!(repeat["existing"], 3);
    }

    #[test]
    fn preserves_ssh_username_case_without_colliding_with_legacy_import_ids() {
        assert_eq!(
            inventory_ssh_identity("Operator@2001:DB8:0:0:0:0:0:1", 2222),
            inventory_ssh_identity("Operator@2001:db8::1", 2222)
        );
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let persisted = format!(
            "{:x}",
            Sha256::digest(b"ansible/vm/operator@gateway.example.invalid#22")
        );
        db.execute(
            "INSERT INTO inventory_connections VALUES (?1,'vm','legacy',?2)",
            params![
                persisted,
                json!({"target":"Operator@GATEWAY.example.invalid"}).to_string()
            ],
        )
        .unwrap();
        let upload = Upload {
            inventory: r#"
all:
  vars: { ansible_host: gateway.example.invalid }
  hosts:
    old-alias: { ansible_user: Operator }
    new-account: { ansible_user: operator }
"#
            .into(),
            ..Upload::default()
        };
        let saved = Inventory::read(&upload)
            .unwrap()
            .save_sqlite(&mut db, "fixture-admin")
            .unwrap();
        assert_eq!(saved["added"], 1);
        assert_eq!(saved["existing"], 1);
        let retained: String = db
            .query_row(
                "SELECT json_extract(data,'$.target') FROM inventory_connections WHERE id=?1",
                [persisted],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, "Operator@GATEWAY.example.invalid");
        let repeated = Inventory::read(&upload)
            .unwrap()
            .save_sqlite(&mut db, "fixture-admin")
            .unwrap();
        assert_eq!(repeated["added"], 0);
        assert_eq!(repeated["existing"], 2);
    }

    #[test]
    fn import_rolls_back_if_its_audit_record_cannot_be_saved() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch("DROP TABLE operational_audit").unwrap();
        let inventory = Inventory::read(&Upload {
            inventory: "all:\n  hosts:\n    server.example.invalid:\n      ansible_user: fixture\n"
                .into(),
            ..Upload::default()
        })
        .unwrap();
        assert!(inventory.save_sqlite(&mut db, "fixture-admin").is_err());
        let count = db
            .query_row("SELECT COUNT(*) FROM inventory_connections", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }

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
