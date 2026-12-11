pub(crate) mod archives;
pub(crate) mod scan_schedules;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, Write},
    process::{Command, ExitStatus, Stdio},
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
pub(crate) fn filter_return(query: &str) -> String {
    host_list_return(host_list_filters(query))
}

fn host_list_filters(query: &str) -> BTreeMap<String, String> {
    serde_urlencoded::from_str::<Vec<(String, String)>>(query)
        .unwrap_or_default()
        .into_iter()
        .filter(|(key, value)| match key.as_str() {
            "host_q" => value.len() <= 256,
            "host_group" => value.len() <= 120,
            "host_import" => value.len() == 32 && crate::onboarding::allowed_id(value),
            "host_credentials" | "host_inventory_failed" | "host_scan_failed" => value == "1",
            "host_manager" => matches!(value.as_str(), "APT" | "DNF" | "APK" | "unrecorded"),
            "host_updates" => matches!(
                value.as_str(),
                "ready"
                    | "held"
                    | "in_progress"
                    | "inventory_required"
                    | "unsupported"
                    | "disabled"
            ),
            _ => false,
        })
        .collect()
}

fn host_list_return(filters: BTreeMap<String, String>) -> String {
    if filters.is_empty() {
        PATH.to_owned()
    } else {
        let query = serde_urlencoded::to_string(filters).expect("host filter strings serialize");
        format!("{PATH}?{query}#saved-linux-hosts")
    }
}

pub(crate) const BATCH_ROLLBACK: &str = "linux_package_batch_rollback";
pub(crate) const BATCH_CONTROL: &str = "linux_package_batch_control";
pub(crate) const BATCH_PLAN: &str = "linux_package_batch_plan";
pub(crate) const HEALTH_REFRESH: &str = "linux_health_refresh";
pub(crate) const GROUP_REFRESH: &str = "linux_group_inventory_refresh";
const GROUP_REFRESH_ERROR: &str = "Select up to 25 idle hosts in this Ansible group or import with a managed SSH credential. Refresh Settings before retrying a changed selection.";
pub(crate) const GROUP_SCAN: &str = "linux_group_package_scan";
pub(crate) const GROUP_SCAN_ERROR: &str = "Select up to 25 idle hosts in this Ansible group or import with a managed SSH credential and supported Linux inventory. Refresh Settings before retrying a changed selection.";
pub(crate) const GROUP_CREDENTIAL: &str = "linux_group_assign_credential";
pub(crate) const EDIT_GROUPS: &str = "edit_ansible_groups";
pub(crate) const EDIT_GROUPS_ERROR: &str = "Enter up to 256 Ansible group names of 120 bytes each, one per line. Reload if group membership changed since you opened the editor.";
pub(crate) const GROUP_CREDENTIAL_ERROR: &str = "Select 1 to 25 idle hosts in this Ansible group or import that need a credential or share the same current reference. Enter a different managed SSH credential reference. Reload and review the selection if it changed.";
pub(crate) const MAX_HEALTH_REFRESH: usize = 25;

pub(crate) const KIND: &str = "discover-linux-host";
pub(crate) const INVENTORY_AUDIT: &str = "linux_inventory_collection";

pub(crate) fn inventory_audit_data(
    connection: &str,
    job: i64,
    outcome: &str,
    note: &str,
) -> String {
    json!({"connection":connection,"job":job,"outcome":outcome,"note":note}).to_string()
}

fn inventory_audit_with_placement(
    db: &ReadConnection<'_>,
    evidence: &str,
) -> Result<String, Error> {
    let mut entry: Value = serde_json::from_str(evidence)?;
    let Some(job) = entry["job"].as_i64() else {
        return Ok(evidence.into());
    };
    let placement = db.one(
        "SELECT json_extract(payload, '$.worker_pool'), json_extract(payload, '$.worker_installation')
         FROM rust_jobs WHERE id=?1 AND queue_name LIKE 'worker-pool:%'",
        &[&job],
        |row| Ok((row.get::<_, Option<String>>(0)?,row.get::<_, Option<String>>(1)?)),
    )?;
    if let Some((pool, worker)) = placement {
        entry["worker_pool"] = json!(pool);
        if let Some(worker) = worker {
            entry["worker_installation"] = json!(worker);
        }
        return Ok(entry.to_string());
    }
    Ok(evidence.into())
}

pub(crate) fn audit_inventory_sqlite(
    tx: &rusqlite::Transaction<'_>,
    actor: &str,
    at: i64,
    evidence: &str,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
        params![
            crate::auth::random_hex::<16>()?,
            INVENTORY_AUDIT,
            actor,
            at,
            inventory_audit_with_placement(&ReadConnection::Sqlite(tx), evidence)?
        ],
    )?;
    Ok(())
}

pub(crate) fn audit_inventory_postgres(
    tx: &mut Transaction<'_>,
    actor: &str,
    at: i64,
    evidence: &str,
) -> Result<(), Error> {
    let evidence = inventory_audit_with_placement(&ReadConnection::borrowed_generic(tx), evidence)?;
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
        &[
            &crate::auth::random_hex::<16>()?,
            &INVENTORY_AUDIT,
            &actor,
            &at,
            &evidence,
        ],
    )?;
    Ok(())
}
pub(crate) const SCAN: &str = "scan-linux-host";
const COLLECTOR: &[u8] = include_bytes!("../bin/host-inventory");
const PACKAGE_DATABASE_COLLECTOR: &[u8] = br#"
database=
if command -v dpkg-query >/dev/null 2>&1; then
    database=/var/lib/dpkg/status
elif command -v apk >/dev/null 2>&1; then
    for candidate in /lib/apk/db/installed /usr/lib/apk/db/installed; do
        if [ -r "$candidate" ]; then
            database=$candidate
            break
        fi
    done
elif [ "${rpm_snapshot:-}" = ready ] && [ -r /etc/os-release ]; then
    python3 - "$rpm_database" <<'PATCHROCKET_RPM_SNAPSHOT'
import base64
import pathlib
import sqlite3
import sys
import tempfile

with tempfile.TemporaryDirectory() as work:
    snapshot = pathlib.Path(work) / 'rpmdb.sqlite'
    source = sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri() + '?mode=ro', uri=True, timeout=5)
    target = sqlite3.connect(snapshot)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    if snapshot.stat().st_size <= 24_000_000:
        print(base64.b64encode(pathlib.Path('/etc/os-release').read_bytes()).decode('ascii'))
        print(base64.b64encode(snapshot.read_bytes()).decode('ascii'))
PATCHROCKET_RPM_SNAPSHOT
    exit 0
fi
if [ -r /etc/os-release ] && [ -n "$database" ] && [ -r "$database" ]; then
    base64 -w 0 /etc/os-release
    printf '\n'
    base64 -w 0 "$database"
    printf '\n'
fi
"#;
pub(crate) mod offline;

const MAX_SNAPSHOT: u64 = 8_000_000;

#[derive(Default, Deserialize)]
pub(crate) struct Form {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) refresh_hosts: String,
    #[serde(default)]
    pub(crate) refresh_group: String,
    #[serde(default)]
    pub(crate) refresh_import: String,
    #[serde(default)]
    pub(crate) refresh_pool: String,
    #[serde(default)]
    pub(crate) ansible_groups: String,
    #[serde(default)]
    pub(crate) previous_ansible_groups: String,
    #[serde(default)]
    pub(crate) package: String,
    #[serde(default)]
    pub(crate) canary_host: String,
    #[serde(default)]
    pub(crate) batch_parallel: String,
    #[serde(default)]
    pub(crate) wave_size: String,
    #[serde(default)]
    pub(crate) window_start: String,
    #[serde(default)]
    pub(crate) window_end: String,
    #[serde(default)]
    pub(crate) batch_id: String,
    #[serde(default)]
    pub(crate) batch_state: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) port: String,
    #[serde(default)]
    pub(crate) interval: String,
    pub(crate) inventory_worker: Option<String>,
    #[serde(default)]
    pub(crate) previous_scan_intervals: String,
    #[serde(default)]
    pub(crate) package_updates: String,
    pub(crate) service_unit: Option<String>,
    pub(crate) health_url: Option<String>,
    pub(crate) release_archive_path: Option<String>,
    pub(crate) release_archive_health_header: Option<String>,
    pub(crate) dnf_candidates: Option<String>,
    pub(crate) dnf_approvals: Option<String>,
    #[serde(default)]
    pub(crate) dnf_review: String,
    #[serde(default)]
    pub(crate) dnf_batch_reviews: String,
    #[serde(default)]
    pub(crate) dnf_batch_canary: String,
    #[serde(default)]
    pub(crate) dnf_wave_width: String,
    #[serde(default)]
    pub(crate) dnf_parallel: String,
    #[serde(default)]
    #[serde(alias = "dnf_window_repeats")]
    pub(crate) window_repeats: String,
    #[serde(default)]
    pub(crate) window_template: String,
    #[serde(default)]
    pub(crate) schedule_name: String,
    #[serde(default)]
    pub(crate) schedule_revision: u64,
    #[serde(default)]
    pub(crate) dnf_auto_verify: String,
    #[serde(default)]
    pub(crate) dnf_package: String,
    #[serde(default)]
    pub(crate) dnf_installed: String,
    #[serde(default)]
    pub(crate) dnf_version: String,
    #[serde(default)]
    pub(crate) dnf_repository: String,
    pub(crate) archive_ftps_url: Option<String>,
    pub(crate) archive_ftps_inbox: Option<String>,
    pub(crate) archive_ftps_credential: Option<String>,
    #[serde(default)]
    pub(crate) archive_stage: String,
    #[serde(default)]
    pub(crate) archive_upload_job: String,
    #[serde(default)]
    pub(crate) archive_activation: String,
    #[serde(default)]
    pub(crate) archive_authorization: String,
    #[serde(default)]
    pub(crate) archive_baseline: String,
    pub(crate) docker_inventory: Option<String>,
    pub(crate) docker_sudo: Option<String>,
    #[serde(default)]
    pub(crate) credential: String,
    #[serde(default)]
    pub(crate) previous_credential: String,
    #[serde(default)]
    pub(crate) return_asset: String,
    #[serde(skip)]
    pub(crate) actor: Option<String>,
    #[serde(skip)]
    pub(crate) group_request: Option<String>,
    pub(crate) _token: String,
}

impl Form {
    fn ansible_scope_field(&self) -> &'static str {
        if self.refresh_import.is_empty() {
            "group"
        } else {
            "import"
        }
    }

    fn ansible_scope(&self) -> &str {
        if self.refresh_import.is_empty() {
            &self.refresh_group
        } else {
            &self.refresh_import
        }
    }

    pub(crate) fn prepare_group_request(&mut self) -> Result<(), crate::auth::AuthError> {
        if matches!(
            self.action.as_str(),
            GROUP_REFRESH | GROUP_SCAN | GROUP_CREDENTIAL | scan_schedules::GROUP_SCHEDULE
        ) {
            self.group_request = Some(crate::auth::random_hex::<16>()?);
        }
        Ok(())
    }

    fn audit_request_id(&self) -> Result<String, crate::auth::AuthError> {
        match &self.group_request {
            Some(id) => Ok(id.clone()),
            None => crate::auth::random_hex::<16>(),
        }
    }

    pub(crate) fn destination(&self, query: &str, saved_id: &str) -> String {
        if self.action == "save"
            && crate::onboarding::allowed_id(saved_id)
            && let Ok(fields) =
                serde_urlencoded::from_str::<std::collections::HashMap<String, String>>(query)
            && fields.get("setup").is_some_and(|value| value == "1")
        {
            return crate::onboarding::filtered_connection_url(saved_id, &fields);
        }
        if self.action == "scan" && crate::server::asset_id(&self.return_asset) {
            return format!(
                "/assets/{}?scan_request=submitted#scan-failure",
                self.return_asset
            );
        }
        if (archives::action(&self.action) || archives::dashboard_operation(&self.action))
            && crate::onboarding::allowed_id(&self.id)
        {
            if self.action == archives::CANCEL_UPLOAD {
                return format!("{PATH}?edit={}#archive-upload", self.id);
            }
            return format!("{PATH}?edit={}#archive-review", self.id);
        }
        if self.action == "discover"
            && crate::onboarding::allowed_id(&self.id)
            && let Ok(fields) =
                serde_urlencoded::from_str::<std::collections::HashMap<String, String>>(query)
        {
            if fields
                .get("archive_review")
                .is_some_and(|value| value == "1")
            {
                return format!("{PATH}?edit={}#archive-review", self.id);
            }
            if fields
                .get("archive_upload")
                .is_some_and(|value| value == "1")
            {
                return format!("{PATH}?edit={}#archive-upload", self.id);
            }
        }
        if matches!(
            self.action.as_str(),
            GROUP_CREDENTIAL | GROUP_REFRESH | GROUP_SCAN | scan_schedules::GROUP_SCHEDULE
        ) {
            let mut filters = host_list_filters(query);
            filters.remove("host_credentials");
            if !self.refresh_import.is_empty() {
                filters.remove("host_group");
                filters.insert("host_import".into(), self.refresh_import.clone());
            } else {
                filters.insert("host_group".into(), self.refresh_group.clone());
            }
            filters.insert("inventory_hosts".into(), self.refresh_hosts.clone());
            if let Some(request) = &self.group_request {
                filters.insert("group_request".into(), request.clone());
            }
            return host_list_return(filters);
        }
        filter_return(query)
    }

    fn check_asset(&self, data: &Value) -> Result<(), Error> {
        if !self.return_asset.is_empty()
            && (self.action != "scan"
                || !crate::server::asset_id(&self.return_asset)
                || data["last_discovery"]["asset_id"] != self.return_asset)
        {
            return Err("The connection no longer matches this Linux asset.".into());
        }
        Ok(())
    }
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

pub(crate) fn ssh_identity(target: &str, port: u16) -> String {
    format!("{target}#{port}")
}

pub(crate) fn ssh_asset_id(target: &str, port: u16) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("linux/ssh/{}", ssh_identity(target, port)))
    )
}

pub(crate) fn legacy_ssh_asset_id(target: &str) -> String {
    format!("{:x}", Sha256::digest(format!("linux/ssh/{target}")))
}

pub(crate) fn observed_ssh_target<'a>(id: &str, host: &'a Value) -> Option<&'a str> {
    let target = host["ssh_alias"].as_str()?;
    let expected = if host["ssh_port"].is_null() {
        legacy_ssh_asset_id(target)
    } else {
        let port = u16::try_from(host["ssh_port"].as_u64()?)
            .ok()
            .filter(|port| *port > 0)?;
        ssh_asset_id(target, port)
    };
    (expected == id).then_some(target)
}

pub(crate) fn observed_connection(
    db: &ReadConnection<'_>,
    asset: &str,
    host: &Value,
) -> Result<Option<(String, Value)>, Error> {
    let Some(target) = observed_ssh_target(asset, host) else {
        return Ok(None);
    };
    let field = db.json_text("data", &["target"]);
    let discovered = db.json_text("data", &["last_discovery", "asset_id"]);
    let mut rows = db.query(&format!(
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND {field}=? AND {discovered}=? ORDER BY id LIMIT 2"
    ), &[&target, &asset], |row| Ok((row.get(0)?, serde_json::from_str(&row.get::<_, String>(1)?)?)))?;
    Ok(if rows.len() == 1 { rows.pop() } else { None })
}

pub(crate) fn settings_view(
    db: &ReadConnection<'_>,
    query: &std::collections::HashMap<String, String>,
) -> Result<Value, Error> {
    if query
        .get("maintenance_schedules")
        .is_some_and(|value| value == "1")
    {
        return Ok(
            json!({"maintenance_schedule_editor":crate::maintenance_schedules::list(db, true)?}),
        );
    }
    if query.get("dnf_batches").is_some_and(|value| value == "1") {
        return Ok(json!({"dnf_batch_history":
            crate::console_changes::inventory::dnf::execution::batches::history::view(
                db, query.get("before").map(String::as_str)
            )?}));
    }
    if let Some(batch) = query.get("dnf_batch") {
        return Ok(json!({"dnf_batch_requested":true,
            "dnf_batch":crate::console_changes::inventory::dnf::execution::batches::report(db, batch)?}));
    }
    if let Some(batch) = query.get("batch") {
        return Ok(
            json!({"batch_requested":true,"package_batch":crate::vm_packages::batch_report(db, batch)?}),
        );
    }
    let mut view = settings(db, query.get("edit").map(String::as_str))?;
    if let Some(receipt) = query
        .get("host_import")
        .filter(|id| id.len() == 32 && crate::onboarding::allowed_id(id))
    {
        view["host_import"] =
            json!({"id":receipt,"hosts":crate::ansible_inventory::affected_hosts(db, receipt)?});
    }
    view["maintenance_schedules"] = json!(crate::maintenance_schedules::list(db, false)?);
    view["worker_pools"] = crate::worker_pools::options(db)?;
    view["ansible_repositories"] = json!(db.query(
        "SELECT id,name FROM inventory_connections WHERE kind='repository' ORDER BY LOWER(name),id",
        &[],
        |row| Ok(json!({"id":row.get::<_, String>(0)?,"name":row.get::<_, String>(1)?}))
    )?);
    if let Some(import_id) = query
        .get("import")
        .filter(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        let receipt = db.query(
            "SELECT data FROM operational_audit WHERE kind='ansible_inventory_import' AND id=?1",
            &[import_id],
            |row| row.get::<_, String>(0),
        )?;
        if let Some(raw) = receipt.first() {
            view["import"] = serde_json::from_str(raw)?;
            view["import"]["id"] = json!(import_id);
        }
    }
    if let Some(request) = query
        .get("group_request")
        .filter(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        && let Some(scope) = query.get("host_import").or_else(|| query.get("host_group"))
        && let Some((kind, raw)) = db.one(
            "SELECT kind, data
             FROM operational_audit
             WHERE id = ?1 AND coalesce(json_extract(data, '$.import'), json_extract(data, '$.group')) = ?2
               AND kind IN (?3, ?4, ?5, ?6)",
            &[
                request,
                scope,
                &GROUP_REFRESH,
                &GROUP_SCAN,
                &GROUP_CREDENTIAL,
                &scan_schedules::GROUP_SCHEDULE,
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?
    {
        let receipt: Value = serde_json::from_str(&raw)?;
        let count = receipt["queued"].as_u64().unwrap_or_else(|| {
            receipt["hosts"]
                .as_array()
                .map_or(0, |hosts| hosts.len() as u64)
        });
        view["group_request"] = json!({
            "id":request,"scope":scope,"kind":kind,"count":count,"rotation":receipt["rotation"] == true,
        });
    }
    Ok(view)
}

pub(crate) fn settings(db: &ReadConnection<'_>, edit: Option<&str>) -> Result<Value, Error> {
    let connections = db.query(
        "SELECT c.id,c.name,c.data,a.data,j.data,
                COUNT(*) OVER (PARTITION BY json_extract(c.data, '$.last_discovery.asset_id'), json_extract(c.data, '$.target'))
         FROM inventory_connections c
         LEFT JOIN assets a ON a.kind='linux' AND a.id=coalesce(
             json_extract(c.data, '$.last_discovery.asset_id'), json_extract(c.data, '$.last_scan.asset_id'))
         LEFT JOIN operator_settings j ON j.id='vm-package:' || substr(json_extract(c.data, '$.last_discovery.asset_id'),1,48)
         WHERE c.kind='vm' ORDER BY lower(c.name),c.id",
        &[],
        |row| {
        let data: String = row.get(2_usize)?;
        let data: Value = serde_json::from_str(&data)?;
        let observed = row.get::<_,Option<String>>(3_usize)?
            .map(|raw| serde_json::from_str::<Value>(&raw)).transpose()?;
        let package_scan_unavailable = observed.as_ref()
            .filter(|host| host["distribution"].is_string() && host["manager"].is_string())
            .and_then(|host| package_scan_family(host).err());
        let current = row.get::<_,Option<String>>(4_usize)?
            .map(|raw| serde_json::from_str::<Value>(&raw)).transpose()?;
        let ambiguous = row.get::<_,i64>(5_usize)? > 1;
        // Older connections stored the latest completed scan in the top-level job fields.
        let last_package_scan = data["last_scan"].as_object().map(|scan| json!({
            "status":scan.get("status"), "result":scan.get("result"), "finished_at":scan.get("finished_at"),
            "job_id":scan.get("job_id"),
        })).or_else(|| {
            (data["operation"] == "scan" && matches!(data["status"].as_str(), Some("complete" | "failed")))
                .then(|| json!({"status":data["status"], "result":data["result"], "finished_at":data["finished_at"]}))
        });
        let mut entry = json!({"id": row.get::<_,String>(0_usize)?, "name": row.get::<_,String>(1_usize)?,
            "observed_os":observed.as_ref().and_then(|host|host["os"].as_str()),
            "package_manager":observed.as_ref().and_then(|host|host["manager"].as_str()),
            "package_scan_unavailable":package_scan_unavailable,
            "group_scan_ready":connections::discovered_asset(&data).is_some()
                && observed.as_ref().is_some_and(|host| package_scan_family(host).is_ok()),
            "target":data["target"], "port":data["port"], "credential":data["credential"],
            "needs_credential":!data["credential"].as_str().is_some_and(secrets::valid_reference), "ansible_groups":data["ansible_groups"],
            "status":data["status"], "operation":data["operation"], "result":data["result"],
            "inventory_busy":busy(&data, crate::worker::now()),
            "service_unit":data["service_unit"], "service":data["boot_observation"]["service"],
            "health_url":data["health_url"], "health_status":data["boot_observation"]["health"]["status"],
            "release_archive_path":data["release_archive_path"],
            "release_archive_health_header":data["release_archive_health_header"],
            "archive_ftps_url":data["archive_ftps_url"], "archive_ftps_inbox":data["archive_ftps_inbox"],
            "archive_ftps_credential":data["archive_ftps_credential"],
            "release_archive":data["boot_observation"]["release_archive"].as_object()
                .filter(|archive| archive.get("path") == data.get("release_archive_path")),
            "health_checked":data["boot_observation"]["health"].is_object(),
            "dnf_candidates_enabled":data["dnf_candidates"] == true,
            "dnf_approvals_enabled":data["dnf_approvals"] == true,
            "dnf_health_configured":data["service_unit"].is_string() || data["health_url"].is_string(),
            "checks_observed_at":data["boot_observation"]["finished_at"],
            "last_inventory_collection":data["last_discovery"].as_object().map(|collection| json!({
                "status":collection.get("status"), "result":collection.get("result"),
                "finished_at":collection.get("finished_at"),
            })),
            "last_package_scan":last_package_scan,
            "last_successful_package_scan_at":observed.as_ref().and_then(|host|host["scanned_at"].as_str()),
            "next_package_scan":data["next_at"].as_i64().filter(|at| *at > 0 && data["native_scan_schedule"] == true),
            "scheduled_minutes":scheduled_interval(&data),
            "interval":data["interval"], "docker_inventory":crate::delivery_discovery::enabled(&data["docker_inventory"]), "docker_sudo":crate::delivery_discovery::enabled(&data["docker_sudo"]), "package_updates":data["package_updates"] == "1", "asset":data["last_discovery"]["asset_id"].as_str().or(data["last_scan"]["asset_id"].as_str()), "docker_asset":data["last_docker_inventory"]["asset_id"]});
        entry["inventory_worker"] = data["inventory_worker"].clone();
        Ok((entry, data, current, observed, ambiguous))
        },
    )?;
    let approvals = crate::console_changes::inventory::dnf::fleet_approvals(db)?;
    let mut entries = Vec::with_capacity(connections.len());
    for (mut entry, data, current, observed, ambiguous) in connections {
        entry["update_readiness"] = crate::vm_packages::host_readiness(
            db,
            &data,
            current.as_ref(),
            observed.as_ref(),
            ambiguous,
        )?;
        if let Some(id) = entry["id"].as_str()
            && let Some(approval) = approvals.get(id)
        {
            entry["dnf_fleet_approval"] = json!(
                crate::console_changes::inventory::dnf::fleet_review(db, id, &data, approval,)?
            );
        }
        if edit.is_some_and(|id| entry["id"] == id) {
            entry["staged_archives"] = archives::recent(db, edit.expect("matched host"), &data)?;
            if entry["release_archive_path"].is_string() {
                use crate::console_changes::inventory::archive_upload::unavailable;
                if data["inventory_worker"].is_null() {
                    entry["archive_staging_unavailable"] =
                        json!({"ssh":unavailable("ssh"),"ftps":unavailable("ftps")});
                }
                entry["archive_staging_job"] =
                    crate::console_changes::inventory::archive::staging::status(
                        db,
                        edit.expect("matched host"),
                    )?
                    .unwrap_or(Value::Null);
            }
            if entry["dnf_candidates_enabled"] == true {
                entry["dnf_candidates"] = data["boot_observation"]["dnf_candidates"].clone();
            }
            entry["dnf_review"] = crate::console_changes::inventory::dnf::review(
                db,
                edit.expect("matched host"),
                &data,
            )?;
        }
        entries.push(entry);
    }
    let editing = edit.and_then(|id| entries.iter().find(|row| row["id"] == id));
    Ok(
        json!({"check_workers":crate::queue::installations(db)?,"rows":entries,"editing":editing,"health_refresh_limit":MAX_HEALTH_REFRESH,"delivery_available":true,"package_updates_available":true,
            "recent_imports":crate::ansible_inventory::recent_imports(db)?}),
    )
}

pub(crate) fn selected_hosts(form: &Form) -> Result<std::collections::BTreeSet<&str>, Error> {
    if form.refresh_hosts.len() > MAX_HEALTH_REFRESH * 129 {
        return Err("Select up to 25 Linux hosts.".into());
    }
    let ids = form
        .refresh_hosts
        .split(',')
        .collect::<std::collections::BTreeSet<_>>();
    if ids.len() > MAX_HEALTH_REFRESH
        || ids.iter().any(|id| {
            id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
    {
        return Err("Select up to 25 Linux hosts.".into());
    }
    Ok(ids)
}

pub(crate) struct BatchTargets {
    pub(crate) assets: Vec<String>,
    pub(crate) canary: Option<Value>,
    pub(crate) waves: BTreeMap<String, Value>,
}

pub(crate) fn batch_plan_assets(
    db: &ReadConnection<'_>,
    form: &Form,
) -> Result<BatchTargets, Error> {
    let ids = selected_hosts(form)?;
    let records = settings(db, None)?;
    let rows = records["rows"]
        .as_array()
        .expect("Linux host settings rows");
    let mut assets = rows
        .iter()
        .filter_map(|row| {
            let id = row["id"].as_str()?;
            if !ids.contains(id) || row["update_readiness"]["state"] != "ready" {
                return None;
            }
            row["asset"].as_str().map(str::to_owned)
        })
        .collect::<Vec<_>>();
    assets.sort_unstable();
    assets.dedup();
    if assets.len() != ids.len() {
        return Err(
            "The host selection changed. Refresh Linux Hosts and choose ready hosts again.".into(),
        );
    }
    let canary = if form.canary_host.is_empty() {
        None
    } else {
        let row = rows
            .iter()
            .find(|row| {
                row["id"] == form.canary_host
                    && row["asset"]
                        .as_str()
                        .is_some_and(|id| assets.iter().any(|asset| asset == id))
            })
            .filter(|row| {
                assets.len() > 1
                    && (row["service_unit"].is_string() || row["health_url"].is_string())
            })
            .ok_or("Select a host in this batch with a configured health check as the canary.")?;
        Some(
            json!({"asset":row["asset"],"service_unit":row["service_unit"],"health_url":row["health_url"]}),
        )
    };
    let wave_size = if form.wave_size.is_empty() {
        None
    } else {
        Some(
            form.wave_size
                .parse::<usize>()
                .ok()
                .filter(|size| (1..=MAX_HEALTH_REFRESH).contains(size))
                .ok_or("Enter a wave size between 1 and 25.")?,
        )
    };
    let mut waves = BTreeMap::new();
    if let Some(size) = wave_size {
        let canary_id = canary.as_ref().and_then(|value| value["asset"].as_str());
        let mut index = 0;
        for row in rows
            .iter()
            .filter(|row| row["id"].as_str().is_some_and(|id| ids.contains(id)))
        {
            let Some(asset) = row["asset"].as_str() else {
                continue;
            };
            if row["service_unit"].is_null() && row["health_url"].is_null() {
                return Err(
                    "Configure a health check on every host before preparing waves.".into(),
                );
            }
            let wave = if Some(asset) == canary_id {
                1
            } else {
                let wave = 1 + usize::from(canary_id.is_some()) + index / size;
                index += 1;
                wave
            };
            waves.insert(
                asset.to_owned(),
                json!({"order":wave,
                "service_unit":row["service_unit"],"health_url":row["health_url"]}),
            );
        }
    }
    Ok(BatchTargets {
        assets,
        canary,
        waves,
    })
}

fn refresh_hosts(db: &ReadConnection<'_>, form: &Form) -> Result<Vec<String>, Error> {
    if let Some(error) = group_selection_error(&form.action) {
        return Ok(ansible_scope_targets(db, form, error)?
            .into_iter()
            .map(str::to_owned)
            .collect());
    }
    let ids = selected_hosts(form)?;
    let settings = settings(db, None)?;
    let rows = settings["rows"]
        .as_array()
        .expect("Linux host settings rows");
    let mut held = rows
        .iter()
        .filter_map(|row| {
            let id = row["id"].as_str()?;
            (ids.contains(id)
                && row["update_readiness"]["state"] == "held"
                && row["needs_credential"] == false)
                .then(|| id.to_owned())
        })
        .collect::<Vec<_>>();
    held.sort_unstable();
    Ok(held)
}

fn can_refresh(data: &Value, form: &Form, at: i64) -> bool {
    !busy(data, at)
        && data["credential"]
            .as_str()
            .is_some_and(secrets::valid_reference)
        && (!matches!(form.action.as_str(), GROUP_REFRESH | GROUP_SCAN)
            || !form.refresh_import.is_empty()
            || data["ansible_groups"]
                .as_array()
                .is_some_and(|groups| groups.iter().any(|group| group == &form.refresh_group)))
}

pub(crate) fn group_selection_error(action: &str) -> Option<&'static str> {
    match action {
        GROUP_REFRESH => Some(GROUP_REFRESH_ERROR),
        GROUP_SCAN => Some(GROUP_SCAN_ERROR),
        GROUP_CREDENTIAL => Some(GROUP_CREDENTIAL_ERROR),
        scan_schedules::GROUP_SCHEDULE => Some(scan_schedules::ERROR),
        _ => None,
    }
}

#[derive(serde::Serialize)]
struct RefreshJob {
    connection: String,
    name: String,
    job: i64,
}

fn refresh_audit(
    form: &Form,
    queued: &[RefreshJob],
) -> Result<(String, &'static str, String, String), Error> {
    let actor = form.actor.clone().ok_or("Administrator required.")?;
    let hosts = queued
        .iter()
        .map(|entry| entry.connection.as_str())
        .collect::<Vec<_>>();
    let mut evidence = json!({"hosts":hosts,"queued":queued.len()});
    let kind = if matches!(form.action.as_str(), GROUP_REFRESH | GROUP_SCAN) {
        evidence[form.ansible_scope_field()] = json!(form.ansible_scope());
        evidence["jobs"] = json!(queued);
        if !form.refresh_pool.is_empty() {
            evidence["worker_pool"] = json!(form.refresh_pool);
        }
        if form.action == GROUP_SCAN {
            GROUP_SCAN
        } else {
            GROUP_REFRESH
        }
    } else {
        HEALTH_REFRESH
    };
    Ok((form.audit_request_id()?, kind, actor, evidence.to_string()))
}

fn group_scan_asset(
    data: &Value,
    read_asset: impl FnOnce(&str) -> Result<Option<String>, Error>,
) -> Result<&str, Error> {
    let asset = connections::discovered_asset(data).ok_or(GROUP_SCAN_ERROR)?;
    let raw = read_asset(asset)?.ok_or(GROUP_SCAN_ERROR)?;
    let observed: Value = serde_json::from_str(&raw)?;
    package_scan_family(&observed).map_err(|_| GROUP_SCAN_ERROR)?;
    Ok(asset)
}

fn refresh_pool<'a>(db: &ReadConnection<'_>, form: &'a Form) -> Result<Option<&'a str>, Error> {
    if form.refresh_pool.is_empty() {
        return Ok(None);
    }
    if !matches!(form.action.as_str(), GROUP_REFRESH | GROUP_SCAN)
        || crate::worker_pools::pool_name(db, &form.refresh_pool)?.is_none()
    {
        return Err("Choose a saved worker pool.".into());
    }
    Ok(Some(&form.refresh_pool))
}

fn refresh_sqlite(tx: &rusqlite::Transaction<'_>, form: &Form) -> Result<(), Error> {
    let pool = refresh_pool(&ReadConnection::Sqlite(tx), form)?;
    let at = crate::worker::now();
    let scan = form.action == GROUP_SCAN;
    let selection_error = group_selection_error(&form.action);
    let (kind, operation) = if scan {
        (SCAN, "scan")
    } else {
        (KIND, "discover")
    };
    let mut queued = Vec::new();
    for id in refresh_hosts(&ReadConnection::Sqlite(tx), form)? {
        let Some((name, raw)): Option<(String, String)> = tx
            .query_row(
                "SELECT name,data FROM inventory_connections WHERE id=?1 AND kind='vm'",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
        else {
            if let Some(error) = selection_error {
                return Err(error.into());
            }
            continue;
        };
        let data = serde_json::from_str(&raw)?;
        if can_refresh(&data, form, at) {
            let asset = if scan {
                Some(group_scan_asset(&data, |asset| {
                    Ok(tx
                        .query_row(
                            "SELECT data FROM assets WHERE id=?1 AND kind='linux'",
                            [asset],
                            |row| row.get(0),
                        )
                        .optional()?)
                })?)
            } else {
                None
            };
            let job =
                connections::enqueue_connection_job_in(tx, &id, kind, operation, at, None, pool)?;
            if let Some(asset) = asset {
                let actor = form.actor.as_deref().ok_or("Administrator required.")?;
                crate::asset_schedules::audit_scan_sqlite(
                    tx, asset, job, actor, at, "queued", true,
                )?;
            }
            if form.action == GROUP_REFRESH {
                audit_inventory_sqlite(
                    tx,
                    form.actor.as_deref().ok_or("Administrator required.")?,
                    at,
                    &inventory_audit_data(
                        &id,
                        job,
                        "queued",
                        "Requested in an Ansible inventory refresh",
                    ),
                )?;
            }
            queued.push(RefreshJob {
                connection: id,
                name,
                job,
            });
        } else if let Some(error) = selection_error {
            return Err(error.into());
        }
    }
    if !queued.is_empty() {
        let (id, kind, actor, data) = refresh_audit(form, &queued)?;
        tx.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
            params![id, kind, actor, at, data],
        )?;
    }
    Ok(())
}

fn refresh_postgres(tx: &mut Transaction<'_>, form: &Form) -> Result<(), Error> {
    if !form.refresh_pool.is_empty() {
        crate::worker_pools::lock_catalog(tx)?;
    }
    let pool = refresh_pool(&ReadConnection::borrowed_generic(tx), form)?;
    let at = crate::worker::now();
    let scan = form.action == GROUP_SCAN;
    let selection_error = group_selection_error(&form.action);
    let mut queued = Vec::new();
    for id in refresh_hosts(&ReadConnection::borrowed_generic(tx), form)? {
        let Some(row) = tx.query_opt(
            "SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='vm' FOR UPDATE",
            &[&id],
        )?
        else {
            if let Some(error) = selection_error {
                return Err(error.into());
            }
            continue;
        };
        let mut data = serde_json::from_str(row.try_get(1)?)?;
        if can_refresh(&data, form, at) {
            let asset = if scan {
                Some(
                    group_scan_asset(&data, |asset| {
                        Ok(tx
                            .query_opt(
                                "SELECT data FROM assets WHERE id=$1 AND kind='linux'",
                                &[&asset],
                            )?
                            .map(|row| row.try_get(0))
                            .transpose()?)
                    })?
                    .to_owned(),
                )
            } else {
                None
            };
            let job = postgres_worker::enqueue_in(
                tx,
                &id,
                if scan { SCAN } else { KIND },
                &mut data,
                at,
                pool,
            )?;
            if let Some(asset) = asset {
                let actor = form.actor.as_deref().ok_or("Administrator required.")?;
                crate::asset_schedules::postgres::audit_scan(
                    tx, &asset, job, actor, at, "queued", true,
                )?;
            }
            if form.action == GROUP_REFRESH {
                audit_inventory_postgres(
                    tx,
                    form.actor.as_deref().ok_or("Administrator required.")?,
                    at,
                    &inventory_audit_data(
                        &id,
                        job,
                        "queued",
                        "Requested in an Ansible inventory refresh",
                    ),
                )?;
            }
            queued.push(RefreshJob {
                connection: id,
                name: row.try_get(0)?,
                job,
            });
        } else if let Some(error) = selection_error {
            return Err(error.into());
        }
    }
    if !queued.is_empty() {
        let (id, kind, actor, data) = refresh_audit(form, &queued)?;
        tx.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
            &[&id, &kind, &actor, &at, &data],
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn refresh_queues_only_selected_held_hosts_and_skips_duplicates_and_busy_hosts() {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    let tx = db.transaction().unwrap();
    for (name, checked, is_busy) in [
        ("held-one", true, false),
        ("held-two", true, false),
        ("healthy", false, false),
        ("busy", true, true),
        ("unselected", true, false),
    ] {
        let target = format!("worker@{name}.example.test");
        let asset = legacy_ssh_asset_id(&target);
        let host = json!({"ssh_alias":target,"manager":"APT","distribution":"debian"});
        let data = json!({"target":target,"credential":"fixture:ssh","package_updates":"1",
            "health_url":checked.then_some("http://127.0.0.1:8080/health"),
            "status":if is_busy { "running" } else { "complete" },
            "queued_at":crate::worker::now(),"last_discovery":{"asset_id":asset,"status":"complete"}});
        tx.execute(
            "INSERT INTO assets VALUES (?1,'linux',?2,'now',?3)",
            params![asset, name, host.to_string()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO inventory_connections VALUES (?1,'vm',?1,?2)",
            params![name, data.to_string()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO operator_settings(id,data) VALUES (?1,?2)",
            params![
                format!("vm-package:{}", &asset[..48]),
                json!({"asset":asset,"status":"verified"}).to_string(),
            ],
        )
        .unwrap();
    }
    let form = Form {
        refresh_hosts: "held-one,held-two,held-one,healthy,busy".into(),
        actor: Some("reviewer".into()),
        ..Form::default()
    };
    refresh_sqlite(&tx, &form).unwrap();
    refresh_sqlite(&tx, &form).unwrap();
    let (actor, raw): (String, String) = tx
        .query_row(
            "SELECT actor,data FROM operational_audit WHERE kind=?1",
            [HEALTH_REFRESH],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(actor, "reviewer");
    assert_eq!(
        serde_json::from_str::<Value>(&raw).unwrap(),
        json!({"hosts":["held-one","held-two"],"queued":2})
    );
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM rust_jobs WHERE kind=?1",
            [KIND],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
}

fn credential_assignment(form: &Form, raw: &str, at: i64) -> Result<Value, Error> {
    let mut data: Value = serde_json::from_str(raw)?;
    let current = data["credential"]
        .as_str()
        .filter(|value| secrets::valid_reference(value));
    let previous = form.previous_credential.trim();
    let matches_review = if previous.is_empty() {
        current.is_none()
    } else {
        current == Some(previous) && previous != form.credential.trim()
    };
    if (!form.refresh_group.is_empty()
        && !data["ansible_groups"]
            .as_array()
            .is_some_and(|groups| groups.iter().any(|group| group == &form.refresh_group)))
        || !matches_review
        || busy(&data, at)
        || !secrets::valid_reference(form.credential.trim())
    {
        return Err(GROUP_CREDENTIAL_ERROR.into());
    }
    clear_connection_observations(&mut data)?;
    data["archive_settings_revision"] = json!(crate::auth::random_hex::<16>()?);
    data["dnf_settings_revision"] = json!(crate::auth::random_hex::<16>()?);
    data["credential"] = json!(form.credential.trim());
    Ok(data)
}

fn ansible_scope_targets<'a>(
    db: &ReadConnection<'_>,
    form: &'a Form,
    error: &'static str,
) -> Result<BTreeSet<&'a str>, Error> {
    let hosts = selected_hosts(form)?;
    if form.refresh_import.is_empty() {
        return if form.refresh_group.is_empty()
            || form.refresh_group.len() > 120
            || form.refresh_group.chars().any(char::is_control)
        {
            Err(error.into())
        } else {
            Ok(hosts)
        };
    }
    if !form.refresh_group.is_empty()
        || form.refresh_import.len() != 32
        || !crate::onboarding::allowed_id(&form.refresh_import)
    {
        return Err(error.into());
    }
    let affected = crate::ansible_inventory::affected_hosts(db, &form.refresh_import)?;
    if !hosts.iter().all(|id| affected.contains(*id)) {
        return Err(error.into());
    }
    Ok(hosts)
}

fn credential_assignment_evidence(form: &Form, hosts: Vec<Value>) -> Value {
    let mut evidence =
        json!({"hosts":hosts,"rotation":!form.previous_credential.trim().is_empty()});
    evidence[form.ansible_scope_field()] = json!(form.ansible_scope());
    evidence
}

fn assign_credentials_sqlite(tx: &rusqlite::Transaction<'_>, form: &Form) -> Result<(), Error> {
    let at = crate::worker::now();
    let request = form.audit_request_id()?;
    let mut hosts = Vec::new();
    for id in ansible_scope_targets(&ReadConnection::Sqlite(tx), form, GROUP_CREDENTIAL_ERROR)? {
        let saved: Option<(String, String)> = tx
            .query_row(
                "SELECT data,name FROM inventory_connections WHERE id=?1 AND kind='vm'",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (raw, name) = saved.ok_or(GROUP_CREDENTIAL_ERROR)?;
        let data = credential_assignment(form, &raw, at)?;
        hosts.push(json!({"connection":id,"name":name}));
        tx.execute(
            "UPDATE inventory_connections SET data=?1 WHERE id=?2 AND kind='vm'",
            params![data.to_string(), id],
        )?;
        let interval = scheduled_interval(&data);
        audit_configuration_sqlite(
            tx,
            form,
            id,
            (interval, interval),
            &["SSH credential"],
            Some(&request),
            at,
        )?;
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
        params![
            request,
            GROUP_CREDENTIAL,
            form.actor.as_deref().unwrap_or("Unknown"),
            at,
            credential_assignment_evidence(form, hosts).to_string()
        ],
    )?;
    Ok(())
}

fn assign_credentials_postgres(tx: &mut Transaction<'_>, form: &Form) -> Result<(), Error> {
    let at = crate::worker::now();
    let request = form.audit_request_id()?;
    let mut hosts = Vec::new();
    let targets = ansible_scope_targets(
        &ReadConnection::borrowed_generic(tx),
        form,
        GROUP_CREDENTIAL_ERROR,
    )?;
    for id in targets {
        let saved: Option<(String, String)> = tx
            .query_opt(
                "SELECT data,name FROM inventory_connections WHERE id=$1 AND kind='vm' FOR UPDATE",
                &[&id],
            )?
            .map(|row| Ok::<_, postgres::Error>((row.try_get(0)?, row.try_get(1)?)))
            .transpose()?;
        let (raw, name) = saved.ok_or(GROUP_CREDENTIAL_ERROR)?;
        let data = credential_assignment(form, &raw, at)?;
        hosts.push(json!({"connection":id,"name":name}));
        tx.execute(
            "UPDATE inventory_connections SET data=$1 WHERE id=$2 AND kind='vm'",
            &[&data.to_string(), &id],
        )?;
        let interval = scheduled_interval(&data);
        audit_configuration_postgres(
            tx,
            form,
            id,
            (interval, interval),
            &["SSH credential"],
            Some(&request),
            at,
        )?;
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
        &[
            &request,
            &GROUP_CREDENTIAL,
            &form.actor.as_deref().unwrap_or("Unknown"),
            &at,
            &credential_assignment_evidence(form, hosts).to_string(),
        ],
    )?;
    Ok(())
}

#[derive(Debug)]
struct InventoryPlacementError(&'static str);

impl std::fmt::Display for InventoryPlacementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for InventoryPlacementError {}

pub(crate) fn placement_message(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    error
        .downcast_ref::<InventoryPlacementError>()
        .map(|error| error.0)
}

fn inventory_placement_change(
    db: &ReadConnection<'_>,
    id: &str,
    before: &Value,
    after: &Value,
) -> Result<Option<String>, Error> {
    match crate::queue::repository_placement_feedback(db, id, before, after.as_str())? {
        Some("inventory-worker-busy") => Err(InventoryPlacementError(
            "Wait for queued or running Linux host work before changing its worker.",
        )
        .into()),
        Some(_) => {
            Err(InventoryPlacementError("Choose a recently connected inventory worker.").into())
        }
        None => Ok((before != after)
            .then(|| json!({"connection":id,"before":before,"after":after}).to_string())),
    }
}

fn inventory_placement_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    id: &str,
    before: &Value,
    after: &Value,
    at: i64,
) -> Result<(), Error> {
    if let Some(record) =
        inventory_placement_change(&ReadConnection::Sqlite(tx), id, before, after)?
    {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'linux_inventory_worker',?2,?3,?4)",
            params![crate::auth::random_hex::<16>()?, &form.actor, at, record],
        )?;
    }
    Ok(())
}

fn inventory_placement_postgres(
    tx: &mut Transaction<'_>,
    form: &Form,
    id: &str,
    before: &Value,
    after: &Value,
    at: i64,
) -> Result<(), Error> {
    if let Some(record) =
        inventory_placement_change(&ReadConnection::borrowed_transaction(tx), id, before, after)?
    {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'linux_inventory_worker',$2,$3,$4)",
            &[&crate::auth::random_hex::<16>()?, &form.actor, &at, &record],
        )?;
    }
    Ok(())
}

pub(crate) fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    registration_operation: &str,
) -> Result<String, Error> {
    if form.action == scan_schedules::GROUP_SCHEDULE {
        scan_schedules::save_sqlite(tx, form)?;
        return Ok(String::new());
    }
    if form.action == GROUP_CREDENTIAL {
        assign_credentials_sqlite(tx, form)?;
        return Ok(String::new());
    }
    if matches!(
        form.action.as_str(),
        HEALTH_REFRESH | GROUP_REFRESH | GROUP_SCAN
    ) {
        refresh_sqlite(tx, form)?;
        return Ok(String::new());
    }
    let saved: Option<(String, String)> = tx
        .query_row(
            "SELECT data,name FROM inventory_connections WHERE id=?1 AND kind='vm'",
            [&form.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let mut data = existing_host(saved.as_ref().map(|(raw, _)| raw.as_str()), form)?;
    form.check_asset(&data)?;
    let at = crate::worker::now();
    if form.action == EDIT_GROUPS {
        if let Some(event) = edit_groups(form, &mut data)? {
            tx.execute(
                "UPDATE inventory_connections SET data=?2 WHERE id=?1 AND kind='vm'",
                params![form.id, data.to_string()],
            )?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
                 VALUES (?1,'linux_host_configuration',?2,?3,?4)",
                params![crate::auth::random_hex::<16>()?, &form.actor, at, event],
            )?;
        }
        return Ok(form.id.clone());
    }
    if archives::action(&form.action) {
        if let Some(event) = archives::prepare(&ReadConnection::Sqlite(tx), form, &data)? {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                params![crate::auth::random_hex::<16>()?, &form.action, &form.actor, at, event.to_string()],
            )?;
        }
        return Ok(form.id.clone());
    }
    let previous_interval = scheduled_interval(&data);
    if form.action == "remove" {
        tx.execute(
            "DELETE FROM inventory_connections WHERE id=?1 AND kind='vm'",
            [&form.id],
        )?;
        crate::console_changes::inventory::archive::staging::remove_host_uploads_sqlite(
            tx, &form.id,
        )?;
        audit_configuration_sqlite(tx, form, &form.id, (previous_interval, 0), &[], None, at)?;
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
            let previous = data.clone();
            let kind = configure_host(form, &mut data, at, registration_operation)?;
            let changed = saved.as_ref().map_or_else(Vec::new, |(_, name)| {
                changed_host_settings(name, form.name.trim(), &previous, &data)
            });
            let id = host_id(form)?;
            inventory_placement_sqlite(
                tx,
                form,
                &id,
                &previous["inventory_worker"],
                &data["inventory_worker"],
                at,
            )?;
            tx.execute(
                "INSERT INTO inventory_connections(id,kind,name,data) VALUES (?1,'vm',?2,?3)
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='vm'",
                params![id, form.name.trim(), data.to_string()],
            )?;
            audit_configuration_sqlite(
                tx,
                form,
                &id,
                (previous_interval, scheduled_interval(&data)),
                &changed,
                None,
                at,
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
        let job = connections::enqueue_connection_job(tx, &id, kind, operation, at, None)?;
        if kind == KIND {
            audit_inventory_sqlite(
                tx,
                form.actor.as_deref().unwrap_or("Unknown"),
                at,
                &inventory_audit_data(&id, job, "queued", ""),
            )?;
        }
        if form.action == "scan"
            && let (Some(actor), Some(asset)) = (&form.actor, connections::discovered_asset(&data))
        {
            crate::asset_schedules::audit_scan_sqlite(tx, asset, job, actor, at, "queued", true)?;
        }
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
    if form.action == scan_schedules::GROUP_SCHEDULE {
        scan_schedules::save_postgres(tx, form)?;
        return Ok(String::new());
    }
    if form.action == GROUP_CREDENTIAL {
        assign_credentials_postgres(tx, form)?;
        return Ok(String::new());
    }
    if matches!(
        form.action.as_str(),
        HEALTH_REFRESH | GROUP_REFRESH | GROUP_SCAN
    ) {
        refresh_postgres(tx, form)?;
        return Ok(String::new());
    }
    let saved: Option<(String, String)> = tx
        .query_opt(
            "SELECT data,name FROM inventory_connections WHERE id=$1 AND kind='vm' FOR UPDATE",
            &[&form.id],
        )?
        .map(|row| Ok::<_, postgres::Error>((row.try_get(0)?, row.try_get(1)?)))
        .transpose()?;
    let mut data = existing_host(saved.as_ref().map(|(raw, _)| raw.as_str()), form)?;
    form.check_asset(&data)?;
    let at = crate::worker::now();
    if form.action == EDIT_GROUPS {
        if let Some(event) = edit_groups(form, &mut data)? {
            tx.execute(
                "UPDATE inventory_connections SET data=$2 WHERE id=$1 AND kind='vm'",
                &[&form.id, &data.to_string()],
            )?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
                 VALUES ($1,'linux_host_configuration',$2,$3,$4)",
                &[&crate::auth::random_hex::<16>()?, &form.actor, &at, &event],
            )?;
        }
        return Ok(form.id.clone());
    }
    if archives::action(&form.action) {
        let event = archives::prepare(&ReadConnection::borrowed_generic(tx), form, &data)?;
        if let Some(event) = event {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&crate::auth::random_hex::<16>()?, &form.action, &form.actor, &at, &event.to_string()],
            )?;
        }
        return Ok(form.id.clone());
    }
    let previous_interval = scheduled_interval(&data);
    match form.action.as_str() {
        "remove" => {
            tx.execute(
                "DELETE FROM inventory_connections WHERE id=$1 AND kind='vm'",
                &[&form.id],
            )?;
            crate::console_changes::inventory::archive::staging::remove_host_uploads_postgres(
                tx, &form.id,
            )?;
            audit_configuration_postgres(
                tx,
                form,
                &form.id,
                (previous_interval, 0),
                &[],
                None,
                at,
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
                let job = postgres_worker::enqueue(
                    tx,
                    &form.id,
                    connection_kind(&form.action),
                    &mut data,
                    at,
                )?;
                if form.action == "discover" {
                    audit_inventory_postgres(
                        tx,
                        form.actor.as_deref().unwrap_or("Unknown"),
                        at,
                        &inventory_audit_data(&form.id, job, "queued", ""),
                    )?;
                }
                if form.action == "scan"
                    && let (Some(actor), Some(asset)) =
                        (&form.actor, connections::discovered_asset(&data))
                {
                    crate::asset_schedules::postgres::audit_scan(
                        tx, asset, job, actor, at, "queued", true,
                    )?;
                }
            }
            return Ok(form.id.clone());
        }
        "save" => (),
        _ => return Err("Choose a Linux host operation.".into()),
    }
    let previous = data.clone();
    let kind = configure_host(form, &mut data, at, registration_operation)?;
    let changed = saved.as_ref().map_or_else(Vec::new, |(_, name)| {
        changed_host_settings(name, form.name.trim(), &previous, &data)
    });
    let id = host_id(form)?;
    inventory_placement_postgres(
        tx,
        form,
        &id,
        &previous["inventory_worker"],
        &data["inventory_worker"],
        at,
    )?;
    tx.execute(
        "INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'vm',$2,$3)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='vm'",
        &[&id,&form.name.trim(),&data.to_string()],
    )?;
    audit_configuration_postgres(
        tx,
        form,
        &id,
        (previous_interval, scheduled_interval(&data)),
        &changed,
        None,
        at,
    )?;
    if let Some(kind) = kind {
        let job = postgres_worker::enqueue(tx, &id, kind, &mut data, at)?;
        if kind == KIND {
            audit_inventory_postgres(
                tx,
                form.actor.as_deref().unwrap_or("Unknown"),
                at,
                &inventory_audit_data(&id, job, "queued", ""),
            )?;
        }
    }
    Ok(id)
}

fn scheduled_interval(data: &Value) -> i64 {
    if data["native_scan_schedule"] == true {
        data["interval"].as_i64().unwrap_or_default()
    } else {
        0
    }
}

fn set_scan_interval(data: &mut Value, interval: i64, at: i64) {
    data["interval"] = json!(interval);
    data["native_scan_schedule"] = json!(interval > 0);
    data["next_at"] = json!(if interval > 0 { at + interval * 60 } else { 0 });
}

fn schedule_event<'a>(
    form: &'a Form,
    id: &str,
    previous: i64,
    current: i64,
) -> Option<(&'a str, String)> {
    let actor = form.actor.as_deref().filter(|_| previous != current)?;
    Some((
        actor,
        json!({"connection":id,"previous_minutes":previous,"minutes":current,"action":form.action})
            .to_string(),
    ))
}

fn changed_host_settings(
    name: &str,
    new_name: &str,
    before: &Value,
    after: &Value,
) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if name != new_name {
        changed.push("Name");
    }
    for (field, label, default) in [
        ("target", "SSH destination", Value::Null),
        ("port", "SSH port", json!("")),
        ("credential", "SSH credential", json!("")),
        ("interval", "Scan interval", json!(0)),
        ("native_scan_schedule", "Native scan schedule", json!(false)),
        ("service_unit", "Systemd check", Value::Null),
        ("health_url", "HTTP check", Value::Null),
        ("release_archive_path", "ZIP path", Value::Null),
        (
            "release_archive_health_header",
            "ZIP health header",
            Value::Null,
        ),
        ("archive_ftps_url", "FTPS URL", Value::Null),
        ("archive_ftps_inbox", "FTPS inbox", Value::Null),
        ("archive_ftps_credential", "FTPS credential", Value::Null),
        ("package_updates", "APT updates", json!("")),
        ("dnf_candidates", "DNF candidates", json!(false)),
        ("dnf_approvals", "DNF approvals", json!(false)),
        ("docker_inventory", "Docker inventory", json!(false)),
        ("docker_sudo", "Docker sudo access", json!(false)),
    ] {
        if before.get(field).unwrap_or(&default) != after.get(field).unwrap_or(&default) {
            changed.push(label);
        }
    }
    changed
}

fn configuration_events(
    form: &Form,
    id: &str,
    previous: i64,
    current: i64,
    changed: &[&str],
    group_request: Option<&str>,
) -> Vec<(&'static str, String)> {
    let outcome = match form.action.as_str() {
        "remove" => "Removed",
        "save" if form.id.is_empty() => "Added",
        _ => "Updated",
    };
    let mut events = vec![(
        "linux_host_configuration",
        json!({
            "connection": id,
            "outcome": outcome,
            "changed_settings": changed,
            "group_request": group_request,
        })
        .to_string(),
    )];
    if let Some((_, event)) = schedule_event(form, id, previous, current) {
        events.push(("linux_scan_schedule_changed", event));
    }
    events
}

fn audit_configuration_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    id: &str,
    intervals: (i64, i64),
    changed: &[&str],
    group_request: Option<&str>,
    at: i64,
) -> Result<(), Error> {
    let actor = form.actor.as_deref().unwrap_or("Unknown");
    for (kind, event) in
        configuration_events(form, id, intervals.0, intervals.1, changed, group_request)
    {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,?2,?3,?4,?5)",
            params![crate::auth::random_hex::<16>()?, kind, actor, at, event],
        )?;
    }
    Ok(())
}

fn audit_configuration_postgres(
    tx: &mut Transaction<'_>,
    form: &Form,
    id: &str,
    intervals: (i64, i64),
    changed: &[&str],
    group_request: Option<&str>,
    at: i64,
) -> Result<(), Error> {
    let actor = form.actor.as_deref().unwrap_or("Unknown");
    for (kind, event) in
        configuration_events(form, id, intervals.0, intervals.1, changed, group_request)
    {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,$2,$3,$4,$5)",
            &[
                &crate::auth::random_hex::<16>()?,
                &kind,
                &actor,
                &at,
                &event,
            ],
        )?;
    }
    Ok(())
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

fn edit_groups(form: &Form, data: &mut Value) -> Result<Option<String>, Error> {
    let previous = data["ansible_groups"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let reviewed = serde_json::from_str::<Vec<Value>>(&form.previous_ansible_groups)
        .map_err(|_| EDIT_GROUPS_ERROR)?;
    let groups: std::collections::BTreeSet<_> = form
        .ansible_groups
        .lines()
        .map(str::trim)
        .filter(|group| !group.is_empty())
        .collect();
    if previous != reviewed
        || groups.len() > 256
        || groups.iter().any(|group| {
            *group == "all" || group.len() > 120 || group.chars().any(char::is_control)
        })
    {
        return Err(EDIT_GROUPS_ERROR.into());
    }
    let groups = json!(groups);
    if previous
        == groups
            .as_array()
            .expect("group set serializes as an array")
            .as_slice()
    {
        return Ok(None);
    }
    data["ansible_groups"] = groups;
    Ok(Some(
        json!({
            "connection":form.id,"outcome":"Updated","changed_settings":["Ansible groups"],
            "previous_groups":previous,"groups":data["ansible_groups"],
        })
        .to_string(),
    ))
}

pub(crate) fn busy(data: &Value, at: i64) -> bool {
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
        let host = data["last_discovery"]["asset_id"]
            .as_str()
            .ok_or("Collect Linux inventory for this SSH host first.")?;
        if !host_exists(host)? {
            return Err("Collect Linux inventory for this SSH host first.".into());
        }
    }
    Ok(())
}

fn clear_connection_observations(data: &mut Value) -> Result<(), Error> {
    let fields = data.as_object_mut().ok_or("Invalid host settings.")?;
    for field in [
        "token",
        "status",
        "operation",
        "result",
        "last_discovery",
        "boot_observation",
        "last_scan",
        "package_scan",
        "last_delivery",
        "last_docker_inventory",
    ] {
        fields.remove(field);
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
            .ok_or("Enter a package scan interval in minutes from 0 to 43200.")?
    };
    let schedule_changed =
        data["interval"] != interval || data["native_scan_schedule"] != (interval > 0);
    if schedule_changed {
        set_scan_interval(data, interval, at);
    }
    let mut service_changed = false;
    if let Some(unit) = form.service_unit.as_deref().map(str::trim) {
        if !unit.is_empty() && !valid_service_unit(unit) {
            return Err("Enter a systemd service unit such as nginx.service.".into());
        }
        let unit = (!unit.is_empty()).then_some(unit);
        service_changed = data["service_unit"].as_str() != unit;
        data["service_unit"] = json!(unit);
        if service_changed && data["boot_observation"].is_object() {
            data["boot_observation"]["service"] = Value::Null;
        }
    }
    let mut health_changed = false;
    if let Some(url) = form.health_url.as_deref().map(str::trim) {
        if !url.is_empty() && !valid_health_url(url) {
            return Err("Enter a loopback HTTP URL with a port and path, such as http://127.0.0.1:8080/health.".into());
        }
        let url = (!url.is_empty()).then_some(url);
        health_changed = data["health_url"].as_str() != url;
        data["health_url"] = json!(url);
        if health_changed && data["boot_observation"].is_object() {
            data["boot_observation"]["health"] = Value::Null;
        }
    }
    let mut archive_changed = false;
    if let Some(path) = form.release_archive_path.as_deref().map(str::trim) {
        if !path.is_empty() && !valid_release_archive_path(path) {
            return Err("Enter an absolute ZIP path using letters, numbers, dots, underscores or hyphens in each directory and file name.".into());
        }
        let path = (!path.is_empty()).then_some(path);
        archive_changed = data["release_archive_path"].as_str() != path;
        data["release_archive_path"] = json!(path);
        if archive_changed && data["boot_observation"].is_object() {
            data["boot_observation"]["release_archive"] = Value::Null;
        }
    }
    if let Some(header) = form.release_archive_health_header.as_deref().map(str::trim) {
        if !header.is_empty() && !archives::valid_health_header(header) {
            return Err("Enter a release HTTP header name with letters, digits or hyphens.".into());
        }
        let previous = archives::health_header(data).to_owned();
        let header = header.to_ascii_lowercase();
        data["release_archive_health_header"] = json!(
            (!header.is_empty() && header != archives::DEFAULT_HEALTH_HEADER).then_some(header)
        );
        archive_changed |= archives::health_header(data) != previous;
    }
    archives::configure_ftps(form, data)?;
    let mut candidates_changed = false;
    if let Some(value) = &form.dnf_candidates {
        let enabled = value == "1";
        candidates_changed = (data["dnf_candidates"] == true) != enabled;
        data["dnf_candidates"] = json!(enabled);
        if candidates_changed && data["boot_observation"].is_object() {
            data["boot_observation"]["dnf_candidates"] = Value::Null;
        }
    }
    let mut dnf_approvals_changed = false;
    if let Some(value) = &form.dnf_approvals {
        let enabled = value == "1";
        dnf_approvals_changed = (data["dnf_approvals"] == true) != enabled;
        data["dnf_approvals"] = json!(enabled);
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
    if let Some(worker) = form.inventory_worker.as_deref() {
        data["inventory_worker"] = json!((!worker.is_empty()).then_some(worker));
    }
    let changed =
        data["target"] != target || data["credential"] != credential || data["port"] != form.port;
    if changed {
        clear_connection_observations(data)?;
    }
    if changed || archive_changed || service_changed || health_changed {
        data["archive_settings_revision"] = json!(crate::auth::random_hex::<16>()?);
    }
    if changed || candidates_changed || dnf_approvals_changed || service_changed || health_changed {
        data["dnf_settings_revision"] = json!(crate::auth::random_hex::<16>()?);
    }
    data["target"] = json!(target);
    data["credential"] = json!(credential);
    data["port"] = json!(form.port);
    if changed {
        Ok(Some(connection_kind(registration_operation)))
    } else if (schedule_changed
        || updates_changed
        || delivery_changed
        || service_changed
        || health_changed
        || archive_changed
        || candidates_changed)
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

pub(crate) fn valid_service_unit(unit: &str) -> bool {
    unit.len() <= 128
        && unit.strip_suffix(".service").is_some_and(|name| {
            name.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@".contains(&byte))
        })
}

pub(crate) fn valid_health_url(url: &str) -> bool {
    url.len() <= 256
        && url
            .strip_prefix("http://127.0.0.1:")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(port, path)| {
                !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && port.parse::<u16>().is_ok_and(|port| port != 0)
                    && path
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.~".contains(&byte))
            })
}

#[cfg(test)]
#[test]
fn health_check_accepts_only_explicit_http_loopback_endpoints() {
    assert!(valid_health_url("http://127.0.0.1:8080/health/readiness"));
    assert!(valid_health_url("http://127.0.0.1:1/"));
    for url in [
        "https://127.0.0.1:8080/health",
        "http://127.0.0.1:0/health",
        "http://127.0.0.1:65536/health",
        "http://127.0.0.1:8080",
        "http://127.0.0.1:8080@host/health",
        "http://127.0.0.1:8080/health?token=secret",
        "http://127.0.0.1:8080/health'example",
        "http://127.0.0.2:8080/health",
    ] {
        assert!(!valid_health_url(url), "{url}");
    }
}

pub(crate) fn valid_release_archive_path(path: &str) -> bool {
    path.len() <= 512
        && path.ends_with(".zip")
        && path.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|segment| {
                !matches!(segment, "" | "." | ".." | ".patchrocket-staging")
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            })
        })
}

#[test]
fn release_archive_path_is_absolute_and_safe_for_the_collector() {
    assert!(valid_release_archive_path("/srv/app-1/current.zip"));
    for path in [
        "current.zip",
        "/srv/../current.zip",
        "/srv//current.zip",
        "/srv/archive.tar",
        "/srv/'test.zip",
        "/srv/$(id).zip",
        "/srv/a b.zip",
    ] {
        assert!(!valid_release_archive_path(path), "{path}");
    }
}

fn discover_with(
    data: &Value,
    read: impl FnOnce(&str) -> Result<Value, secrets::Error>,
) -> Result<Discovery, &'static str> {
    let (target, bundle) = credentials_with(data, read)?;
    let unit = data["service_unit"]
        .as_str()
        .filter(|unit| valid_service_unit(unit));
    let url = data["health_url"]
        .as_str()
        .filter(|url| valid_health_url(url));
    let archive_path = data["release_archive_path"]
        .as_str()
        .filter(|path| valid_release_archive_path(path));
    let script = format!(
        "patchrocket_service_unit='{}'\npatchrocket_health_url='{}'\npatchrocket_release_archive='{}'\npatchrocket_dnf_candidates={}\n",
        unit.unwrap_or_default(),
        url.unwrap_or_default(),
        archive_path.unwrap_or_default(),
        u8::from(data["dnf_candidates"] == true),
    );
    let script = [script.as_bytes(), COLLECTOR].concat();
    let output = collect(target, &data["port"], &bundle, &script, MAX_SNAPSHOT)?;
    let mut host = ssh_snapshot(target, &data["port"], &bundle, &output)?;
    if let Some(unit) = unit {
        let state = host.data["service_state"].as_str().unwrap_or("unavailable");
        host.data["service"] = json!({"unit":unit,"state":state});
    }
    if let Some(url) = url {
        host.data["health"] = json!({"url":url,"status":host.data["health_status"]});
    }
    if let Some(path) = archive_path {
        let (_, known_hosts, port) = ssh_settings(&bundle, &data["port"])?;
        host.data["release_archive"] = json!({"path":path,"sha256":host.data["archive_sha256"],
            "known_hosts_sha256":archives::pin_digest(known_hosts),"port":port});
    }
    if data["dnf_candidates"] == true {
        let (_, known_hosts, port) = ssh_settings(&bundle, &data["port"])?;
        host.data["dnf_ssh_identity"] =
            json!({"pin":archives::pin_digest(known_hosts),"port":port});
    }
    if data["dnf_candidates"] == true && host.data["dnf_candidates"].is_null() {
        let status = if host.data["manager"] == "DNF" {
            "unavailable"
        } else {
            "unsupported"
        };
        host.data["dnf_candidates"] = json!({"status":status,"entries":[]});
    }
    let facts = host.data.as_object_mut().expect("inventory object");
    facts.remove("archive_sha256");
    facts.remove("service_state");
    facts.remove("health_status");
    Ok(host)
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
    let script = [COLLECTOR, PACKAGE_DATABASE_COLLECTOR].concat();
    let output = collect(target, &data["port"], &bundle, &script, 32_000_000)?;
    let (inventory, metadata) = output
        .rsplit_once("\nEND\n")
        .ok_or("The host did not return a complete package snapshot.")?;
    if inventory.len() as u64 > MAX_SNAPSHOT {
        return Err("The host inventory exceeded its size limit.");
    }
    let host = ssh_snapshot(target, &data["port"], &bundle, &format!("{inventory}\nEND"))?;
    let family = package_scan_family(&host.data)?;
    let release = host.data["release"]
        .as_str()
        .filter(|value| {
            value.len() <= 32
                && value.split('.').all(|segment| {
                    !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit())
                })
        })
        .ok_or("The host did not report a supported numeric Linux release.")?;
    let mut records = metadata.lines();
    let rpm = scanner::uses_sqlite_rpm(family);
    if rpm && metadata.trim().is_empty() {
        return Err(
            "RPM scans require Python 3 with sqlite3 and read access to the SQLite RPM database.",
        );
    }
    let os_release = decode_metadata(records.next(), 65_536)?;
    let package_status = decode_metadata(records.next(), 24_000_000)?;
    let mut lines = package_status.split(|byte| *byte == b'\n');
    let installed = if rpm {
        package_status.starts_with(b"SQLite format 3\0")
    } else if family == "alpine" {
        lines.any(|line| line.starts_with(b"P:") && line.len() > 2)
    } else {
        lines.any(|line| {
            line.strip_prefix(b"Status: ")
                .is_some_and(|status| status.ends_with(b" ok installed"))
        })
    };
    if !installed {
        return Err("The package database did not contain installed packages.");
    }
    if records.next().is_some() {
        return Err("The host returned unexpected package metadata.");
    }
    let description =
        std::str::from_utf8(&os_release).map_err(|_| "The host returned invalid OS metadata.")?;
    let distribution = host.data["distribution"].as_str().unwrap_or_default();
    if !description
        .lines()
        .any(|line| os_field(line, "ID=", distribution))
        || !description
            .lines()
            .any(|line| os_field(line, "VERSION_ID=", release))
    {
        return Err("The package metadata did not match the host distribution and release.");
    }
    let report = scanner::scan_linux_packages(&os_release, &package_status, family, release, timeout)
        .map_err(|error| {
            if error.is::<scanner::MissingLinuxPackageEvidence>() {
                scanner::MissingLinuxPackageEvidence::MESSAGE
            } else {
                scanner::execution_issue(error.as_ref(),
                    "The Linux package scan failed. Check Trivy, its vulnerability database and the configured timeout.")
            }
        })?;
    Ok((host, report))
}

fn package_scan_family(host: &Value) -> Result<&'static str, &'static str> {
    let release9 = host["release"]
        .as_str()
        .is_some_and(|release| release == "9" || release.starts_with("9."));
    let family = match (host["distribution"].as_str(), host["manager"].as_str()) {
        (Some("debian"), Some("APT")) => Ok("debian"),
        (Some("ubuntu"), Some("APT")) => Ok("ubuntu"),
        (Some("alpine"), Some("APK")) => Ok("alpine"),
        (Some("rocky"), Some("DNF")) if release9 => Ok("rocky"),
        (Some("almalinux"), Some("DNF")) if release9 => Ok("alma"),
        (Some("rhel"), Some("DNF")) if release9 => Ok("redhat"),
        (Some("debian" | "ubuntu"), _) => Err("The host did not report a dpkg package database."),
        (Some("alpine"), _) => Err("The host did not report an APK package database."),
        _ => Err(
            "Package vulnerability scans support Debian, Ubuntu, Alpine, Rocky Linux 9, AlmaLinux 9 and Red Hat Enterprise Linux 9 hosts.",
        ),
    }?;
    if scanner::uses_sqlite_rpm(family) {
        match host["rpm_snapshot"].as_str() {
            Some("database") => {
                return Err("The SSH account needs read access to a SQLite RPM database.");
            }
            Some("python") => {
                return Err(
                    "RPM scans require Python 3 with sqlite3 on the host. Collect inventory again after installing it.",
                );
            }
            _ => (),
        }
    }
    Ok(family)
}

fn decode_metadata(line: Option<&str>, limit: usize) -> Result<Vec<u8>, &'static str> {
    line.and_then(|value| STANDARD.decode(value).ok())
        .filter(|value| !value.is_empty() && value.len() <= limit)
        .ok_or("The host returned incomplete or invalid package metadata.")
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
const MAX_SSH_DIAGNOSTIC: u64 = 256 * 1024;

fn ssh_connection_failure(diagnostic: &str) -> Option<&'static str> {
    if diagnostic.contains("Host key verification failed") {
        Some(
            "SSH could not verify the pinned host key. Confirm the host identity and update known_hosts in the managed SSH credential.",
        )
    } else if diagnostic.contains("Permission denied (") {
        Some(
            "SSH authentication was rejected. Check the saved SSH user and the managed key's authorization on the host.",
        )
    } else if diagnostic.contains("Could not resolve hostname") {
        Some(
            "The worker could not resolve the SSH hostname. Check the saved destination and worker DNS.",
        )
    } else if [
        "Connection refused",
        "Connection timed out",
        "No route to host",
        "Network is unreachable",
    ]
    .iter()
    .any(|reason| diagnostic.contains(reason))
    {
        Some(
            "The worker could not reach SSH. Check the saved port, the SSH service and the network path from the worker.",
        )
    } else {
        None
    }
}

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

fn ssh_key_material(bundle: &Value) -> Result<(&str, &str), &'static str> {
    let key = bundle["private_key"]
        .as_str()
        .filter(|value| value.contains("PRIVATE KEY-----"));
    let hosts = bundle["known_hosts"]
        .as_str()
        .filter(|value| !value.trim().is_empty());
    let (Some(key), Some(hosts)) = (key, hosts) else {
        return Err("Supply private_key and known_hosts in the managed SSH credential.");
    };
    Ok((key, hosts))
}

fn ssh_port(bundle_port: &Value, override_port: &Value) -> Result<u16, &'static str> {
    let value = if override_port.is_null() || override_port.as_str() == Some("") {
        bundle_port
    } else {
        override_port
    };
    match value {
        Value::Null => Some(22),
        Value::String(value) => port(value),
        value => value
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n != 0),
    }
    .ok_or("The SSH port is invalid.")
}

pub(crate) fn ssh_settings<'a>(
    bundle: &'a Value,
    override_port: &Value,
) -> Result<(&'a str, &'a str, u16), &'static str> {
    let (key, hosts) = ssh_key_material(bundle)?;
    Ok((key, hosts, ssh_port(&bundle["port"], override_port)?))
}

pub(crate) struct SshCredentialCheck<'a> {
    bundle_port: &'a Value,
    known_hosts: tempfile::NamedTempFile,
}

impl<'a> SshCredentialCheck<'a> {
    const TOOL_ERROR: &'static str = "Could not check the credential with the dashboard SSH tools.";

    pub(crate) fn new(bundle: &'a Value) -> Result<Self, &'static str> {
        let (key, pins) = ssh_key_material(bundle)?;
        let mut identity = tempfile::NamedTempFile::new().map_err(|_| Self::TOOL_ERROR)?;
        writeln!(identity, "{}", key.trim_end()).map_err(|_| Self::TOOL_ERROR)?;
        let readable = Command::new("ssh-keygen")
            .args(["-y", "-P", "", "-f"])
            .arg(identity.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| Self::TOOL_ERROR)?;
        if !readable.success() {
            return Err(
                "The managed SSH credential must contain a readable private key that does not require a passphrase.",
            );
        }
        let mut known_hosts = tempfile::NamedTempFile::new().map_err(|_| Self::TOOL_ERROR)?;
        for line in pins
            .lines()
            .filter(|line| line.split_whitespace().next() != Some("@revoked"))
        {
            writeln!(known_hosts, "{line}").map_err(|_| Self::TOOL_ERROR)?;
        }
        Ok(Self {
            bundle_port: &bundle["port"],
            known_hosts,
        })
    }

    pub(crate) fn check(
        &self,
        destination: &str,
        override_port: &Value,
    ) -> Result<(), &'static str> {
        let host = destination
            .split_once('@')
            .filter(|_| valid_target(destination))
            .map(|(_, host)| host.to_ascii_lowercase())
            .ok_or("Enter an explicit SSH user and host before testing.")?;
        let port = ssh_port(self.bundle_port, override_port)?;
        let host = if port == 22 {
            host
        } else {
            format!("[{host}]:{port}")
        };
        let status = Command::new("ssh-keygen")
            .args(["-l", "-F", &host, "-f"])
            .arg(self.known_hosts.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| Self::TOOL_ERROR)?;
        if status.success() {
            Ok(())
        } else {
            Err(
                "The managed SSH credential has no matching known_hosts key for this destination and port.",
            )
        }
    }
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
    let mut diagnostic = tempfile::tempfile().map_err(|_| FAILURE)?;
    process
        .env("LC_ALL", "C")
        .stderr(diagnostic.try_clone().map_err(|_| FAILURE)?)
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
    let (status, output) = capture(&mut process, script, limit, timeout, Some(&diagnostic)).map_err(|error| match error {
        CaptureFailure::Start(std::io::ErrorKind::NotFound) =>
            "The SSH client could not be found. Install OpenSSH client and check the worker PATH.",
        CaptureFailure::Start(std::io::ErrorKind::PermissionDenied) =>
            "The worker cannot execute the SSH client. Check executable permissions.",
        CaptureFailure::Timeout =>
            "The SSH operation exceeded its time limit. Check the connection and host responsiveness.",
        _ => FAILURE,
    })?;
    if status.code() == Some(255) {
        let mut text = Vec::new();
        if diagnostic
            .rewind()
            .and_then(|_| diagnostic.take(MAX_SSH_DIAGNOSTIC).read_to_end(&mut text))
            .is_ok()
            && let Some(message) = ssh_connection_failure(&String::from_utf8_lossy(&text))
        {
            return Err(message);
        }
    }
    Ok((status.success(), output))
}

enum CaptureFailure {
    Start(std::io::ErrorKind),
    Read,
    Timeout,
}

#[cfg(test)]
#[test]
fn ssh_connection_failures_use_fixed_operator_messages() {
    for (diagnostic, guidance) in [
        ("Host key verification failed.", "pinned host key"),
        (
            "Permission denied (publickey).",
            "authentication was rejected",
        ),
        ("Could not resolve hostname example.test", "worker DNS"),
        (
            "ssh: connect to host example.test port 22: Connection refused",
            "saved port",
        ),
    ] {
        let message =
            ssh_connection_failure(&format!("private stderr marker: {diagnostic}")).unwrap();
        assert!(message.contains(guidance));
        assert!(!message.contains("private stderr marker"));
        assert!(!message.contains("example.test"));
    }
    assert!(ssh_connection_failure("unexpected remote output").is_none());
}

#[cfg(test)]
#[test]
fn collector_distinguishes_launch_failure_from_timeout() {
    let workspace = tempfile::tempdir().unwrap();
    assert!(matches!(
        capture(
            &mut Command::new(workspace.path().join("missing-command")),
            b"",
            4096,
            Duration::from_secs(1),
            None,
        ),
        Err(CaptureFailure::Start(std::io::ErrorKind::NotFound))
    ));
    assert!(matches!(
        capture(
            Command::new("sleep").arg("1"),
            b"",
            4096,
            Duration::from_millis(10),
            None,
        ),
        Err(CaptureFailure::Timeout)
    ));
}

fn capture(
    process: &mut Command,
    script: &[u8],
    limit: u64,
    timeout: Duration,
    diagnostic: Option<&File>,
) -> Result<(ExitStatus, String), CaptureFailure> {
    let mut input = tempfile::tempfile().map_err(|_| CaptureFailure::Read)?;
    input
        .write_all(script)
        .and_then(|_| input.rewind())
        .map_err(|_| CaptureFailure::Read)?;
    let mut output = tempfile::tempfile().map_err(|_| CaptureFailure::Read)?;
    let mut child = process
        .stdin(input)
        .stdout(output.try_clone().map_err(|_| CaptureFailure::Read)?)
        .spawn()
        .map_err(|error| CaptureFailure::Start(error.kind()))?;
    let deadline = Instant::now() + timeout;
    let failure = loop {
        if output.metadata().map_or(true, |file| file.len() > limit)
            || diagnostic.is_some_and(|file| {
                file.metadata()
                    .map_or(true, |metadata| metadata.len() > MAX_SSH_DIAGNOSTIC)
            })
        {
            break CaptureFailure::Read;
        }
        if Instant::now() >= deadline {
            break CaptureFailure::Timeout;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut text = String::new();
                output
                    .rewind()
                    .and_then(|_| output.take(limit + 1).read_to_string(&mut text))
                    .map_err(|_| CaptureFailure::Read)?;
                return if text.len() as u64 <= limit {
                    Ok((status, text))
                } else {
                    Err(CaptureFailure::Read)
                };
            }
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => break CaptureFailure::Read,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(failure)
}

fn ssh_snapshot(
    target: &str,
    override_port: &Value,
    bundle: &Value,
    text: &str,
) -> Result<Discovery, &'static str> {
    let (_, _, port) = ssh_settings(bundle, override_port)?;
    let mut asset = snapshot(target, text)?;
    asset.id = ssh_asset_id(target, port);
    asset.data["ssh_port"] = json!(port);
    Ok(asset)
}

fn snapshot(target: &str, text: &str) -> Result<Discovery, &'static str> {
    const INVALID: &str = "The host did not return a complete version 1 package snapshot.";
    let mut lines = text.lines();
    if lines.next() != Some("PATCHROCKET-HOST\t1") || lines.next_back() != Some("END") {
        return Err(INVALID);
    }
    let mut metadata = BTreeMap::new();
    let mut packages = BTreeMap::new();
    let mut candidates = Vec::new();
    let mut alternate_versions = BTreeMap::<_, std::collections::BTreeSet<String>>::new();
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
                if let Some(previous) =
                    packages.insert(name, json!({"name":name,"version":version}))
                    && let Some(previous) = previous["version"]
                        .as_str()
                        .filter(|previous| *previous != version)
                {
                    alternate_versions
                        .entry(name)
                        .or_default()
                        .insert(previous.to_owned());
                }
            }
            (Some("dnf_candidate"), Some(package), Some(version), Some(repository))
                if fields.next().is_none()
                    && candidates.len() < 100
                    && [package, version, repository].iter().all(|value| {
                        !value.is_empty()
                            && value.len() <= 256
                            && !value.chars().any(char::is_control)
                    }) =>
            {
                candidates.push((package, version, repository));
            }
            (
                Some(
                    key @ ("hostname" | "kernel" | "ID" | "VERSION_ID" | "PRETTY_NAME" | "manager"
                    | "collected_at" | "tools" | "rpm_snapshot" | "machine_hash"
                    | "boot_hash" | "service_state" | "health_status" | "archive_sha256"
                    | "dnf_candidates"),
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
    let dnf_candidates = metadata.get("dnf_candidates")
        .filter(|status| matches!(**status, "complete" | "truncated" | "unavailable" | "unsupported"))
        .map(|status| {
            let entries = candidates.into_iter().filter(|_| matches!(*status, "complete" | "truncated")).filter_map(|(name, version, repository)| {
                let package = packages.get(name)?;
                let installed = package["version"].as_str()?;
                let installed = if let Some(versions) = alternate_versions.get_mut(name) {
                    versions.insert(installed.to_owned());
                    versions.iter().cloned().collect::<Vec<_>>().join(", ")
                } else {
                    installed.to_owned()
                };
                Some(json!({"name":name,"installed":installed,"candidate":version,"repository":repository}))
            }).collect::<Vec<_>>();
            json!({"status":status,"entries":entries})
        });
    Ok(Discovery {
        id: legacy_ssh_asset_id(target),
        name: target.into(),
        data: json!({"hostname":metadata["hostname"], "ssh_alias":target,
            "os":metadata.get("PRETTY_NAME").copied().unwrap_or("Linux"), "distribution":metadata.get("ID"),
            "release":metadata.get("VERSION_ID"), "kernel":metadata["kernel"], "manager":metadata["manager"],
            "components":packages.into_values().collect::<Vec<_>>(), "discovery_source":"SSH probe",
            "collected_at":metadata.get("collected_at"), "tools":metadata.get("tools"),
            "rpm_snapshot":metadata.get("rpm_snapshot"), "dnf_candidates":dnf_candidates,
            "machine_hash":metadata.get("machine_hash").filter(|hash| crate::server::asset_id(hash)),
            "archive_sha256": metadata.get("archive_sha256").filter(|hash| archives::valid_digest(hash)),
            "health_status": metadata.get("health_status").and_then(|status| status.parse::<u16>().ok()).filter(|status| (200..=599).contains(status)),
            "service_state": metadata.get("service_state").filter(|state| matches!(**state,
                "active" | "inactive" | "failed" | "activating" | "deactivating" | "reloading")),
            "boot_hash":metadata.get("boot_hash").filter(|hash| crate::server::asset_id(hash))}),
    })
}

pub(crate) fn local_snapshot() -> Result<Discovery, Error> {
    let (success, text) = capture(
        Command::new("sh").arg("-s").stderr(Stdio::null()),
        COLLECTOR,
        MAX_SNAPSHOT,
        Duration::from_secs(30),
        None,
    )
    .map_err(|_| "The host collector did not produce a readable snapshot.")?;
    if !success.success() {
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
    if !file.metadata()?.is_file() {
        return Err("Supply a snapshot file up to 8 MB.".into());
    }
    let mut text = String::new();
    std::fs::File::open(file)?
        .take(MAX_SNAPSHOT + 1)
        .read_to_string(&mut text)?;
    parse_imported_snapshot(host, &text)
}

fn parse_imported_snapshot(host: &str, text: &str) -> Result<Discovery, Error> {
    if !(1..=128).contains(&host.len())
        || !host.as_bytes()[0].is_ascii_alphanumeric()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        || text.len() as u64 > MAX_SNAPSHOT
    {
        return Err("Supply a stable host name and a snapshot file up to 8 MB.".into());
    }
    let mut asset = snapshot(host, text)?;
    asset.id = format!("{:x}", Sha256::digest(format!("linux/agent/{host}")));
    asset.name = asset.data["hostname"]
        .as_str()
        .ok_or("Missing hostname.")?
        .to_owned();
    asset.data["ssh_alias"] = Value::Null;
    asset.data["discovery_source"] = json!("Imported agent snapshot");
    Ok(asset)
}

pub(crate) fn boot_observation(host: &Discovery, started_at: i64, finished_at: &str) -> Value {
    json!({
        "asset_id": host.id,
        "started_at": started_at,
        "machine_hash": host.data["machine_hash"],
        "boot_hash": host.data["boot_hash"],
        "service": host.data["service"],
        "health": host.data["health"],
        "release_archive": host.data["release_archive"],
        "dnf_candidates": host.data["dnf_candidates"],
        "dnf_ssh_identity": host.data["dnf_ssh_identity"],
        "distribution": host.data["distribution"],
        "release": host.data["release"],
        "finished_at": finished_at,
    })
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
