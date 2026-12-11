use std::collections::{BTreeSet, HashMap};

use axum::http::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    auth,
    database::read::{Connection, Result},
    queue, secrets, worker,
};

const PAGE_SIZE: usize = 10;
const PATH: &str = "/settings/getting-started";
const API: &str = "/api/settings/getting-started";

#[derive(Deserialize)]
pub(crate) struct Form {
    pub id: String,
    pub _token: String,
    #[serde(flatten)]
    filters: HashMap<String, String>,
}

impl Form {
    pub(crate) fn destination(&self) -> String {
        filtered_connection_url(&self.id, &self.filters)
    }
}

pub(crate) fn filtered_connection_url(id: &str, query: &HashMap<String, String>) -> String {
    let filters = Filters::new(query);
    let query = serde_urlencoded::to_string(parameters(&filters, id, queue_return(query)))
        .expect("serializable checklist filters");
    format!("{PATH}?{query}#getting-started-discovery/{id}")
}

pub(crate) fn connection_url(id: &str) -> String {
    format!("{PATH}?connection={id}#getting-started-discovery/{id}")
}

fn queue_return(query: &HashMap<String, String>) -> Option<&str> {
    query.get("from").map(String::as_str).filter(|path| {
        auth::safe_return(path)
            && path.split(['?', '#']).next() == Some("/app/queue")
            && path.split_once('#').is_some_and(|(_, anchor)| {
                anchor == "inventory-jobs"
                    || anchor
                        .strip_prefix("inventory-jobs/")
                        .is_some_and(allowed_id)
            })
    })
}

fn worker_setup_return(query: &HashMap<String, String>) -> Option<Value> {
    let path = query.get("from")?;
    let search = path.strip_prefix("/app/queue?")?.strip_suffix("#workers")?;
    let pairs = serde_urlencoded::from_str::<Vec<(String, String)>>(search).ok()?;
    let mut transports = pairs.iter().filter(|(key, _)| key == "worker_transport");
    let transport = transports.next().map(|(_, value)| value.as_str());
    let mut installations = pairs.iter().filter(|(key, _)| key == "worker_installation");
    let installation = installations.next().map(|(_, value)| value.as_str());
    if !auth::safe_return(path) || transports.next().is_some() || installations.next().is_some() {
        return None;
    }
    let installation = installation.filter(|id| crate::queue::valid_installation(id));
    if transport != Some("jobs") && !(transport.is_none() && installation.is_some()) {
        return None;
    }
    Some(json!({"transport":"jobs","url":path,"installation":installation}))
}

fn parameters(
    filters: &Filters<'_>,
    selected: &str,
    from: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut parameters = filters.parameters(selected);
    if let Some(from) = from {
        parameters.push(("from", from.to_owned()));
    }
    parameters
}

struct Filters<'a> {
    search: &'a str,
    result: &'a str,
    job: &'a str,
    group: &'a str,
    import: &'a str,
    credentials: bool,
    page: usize,
}

impl<'a> Filters<'a> {
    fn new(query: &'a HashMap<String, String>) -> Self {
        let value = |key| query.get(key).map_or("", String::as_str);
        let result = value("discovery_result");
        let job = value("discovery_job");
        let group = value("discovery_group").trim();
        Self {
            search: value("discovery_q").trim(),
            result: if matches!(result, "failed" | "complete" | "unrecorded") {
                result
            } else {
                ""
            },
            job: if matches!(job, "queued" | "running" | "overdue") {
                job
            } else {
                ""
            },
            credentials: matches!(value("discovery_credentials"), "1" | "on" | "true"),
            group: if group.len() <= 120 && !group.chars().any(char::is_control) {
                group
            } else {
                ""
            },
            import: query
                .get("discovery_import")
                .filter(|id| id.len() == 32 && allowed_id(id))
                .map_or("", String::as_str),
            page: value("discovery_page")
                .parse::<usize>()
                .unwrap_or(1)
                .clamp(1, 100_000),
        }
    }

    fn parameters(&self, selected: &str) -> Vec<(&'static str, String)> {
        [
            ("connection", selected.to_owned()),
            ("discovery_q", self.search.to_owned()),
            ("discovery_result", self.result.to_owned()),
            ("discovery_job", self.job.to_owned()),
            ("discovery_group", self.group.to_owned()),
            ("discovery_import", self.import.to_owned()),
            (
                "discovery_credentials",
                if self.credentials {
                    "1".into()
                } else {
                    String::new()
                },
            ),
            (
                "discovery_page",
                if self.page > 1 {
                    self.page.to_string()
                } else {
                    String::new()
                },
            ),
        ]
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .collect()
    }
}

pub(crate) fn allowed_id(id: &str) -> bool {
    matches!(id.len(), 32 | 64)
        && id
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
}

pub(crate) fn first_scan_complete(db: &Connection<'_>) -> Result<bool> {
    Ok(db
        .one(
            "SELECT EXISTS(SELECT 1 FROM assets
         WHERE NULLIF(json_extract(data, '$.scanned_at'), '') IS NOT NULL)",
            &[],
            |row| row.get::<_, bool>(0),
        )?
        .unwrap_or_default())
}

fn latest_scan(db: &Connection<'_>, asset: &str) -> Result<Option<Value>> {
    let Some((id, name, scanned_at, source)) = db.one(
        "SELECT id, name, json_extract(data, '$.scanned_at'), json_extract(data, '$.scan_source') FROM assets
         WHERE NULLIF(json_extract(data, '$.scanned_at'), '') IS NOT NULL AND (?1 = '' OR id = ?1)
         ORDER BY json_extract(data, '$.scanned_at') DESC, id LIMIT 1",
        &[&asset],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        },
    )?
    else {
        return Ok(None);
    };
    let infrastructure = source.as_deref() == Some(crate::infrastructure_scan::SOURCE);
    let section = if infrastructure {
        "infrastructure-declarations"
    } else {
        "asset-vulnerabilities"
    };
    Ok(Some(
        json!({"name":name,"scanned_at":scanned_at,"infrastructure":infrastructure,
        "url":format!("/assets/{id}#{section}"),
        "audit_url":crate::operational_audit::scan_history_link(db, &id)?}),
    ))
}

pub(crate) fn snapshot(
    db: &Connection<'_>,
    query: &HashMap<String, String>,
    headers: &HeaderMap,
) -> Result<Value> {
    let postgres = !matches!(db, Connection::Sqlite(_));
    let now = worker::now();
    let filters = Filters::new(query);
    let imported_hosts = (!filters.import.is_empty())
        .then(|| crate::ansible_inventory::affected_hosts(db, filters.import))
        .transpose()?;
    let selected = query
        .get("connection")
        .filter(|id| allowed_id(id))
        .map_or("", String::as_str);
    let connections = db.query(
        "SELECT id,kind,name,data FROM inventory_connections ORDER BY lower(name),id",
        &[],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        },
    )?;
    let sources = connections
        .iter()
        .filter(|(_, kind, _, _)| kind == "repository")
        .count();
    let targets = connections.len() - sources;
    let imported_count = imported_hosts.as_ref().map(|hosts| {
        connections
            .iter()
            .filter(|(id, _, _, _)| hosts.contains(id))
            .count()
    });
    let mut discovery = Vec::new();
    let mut selection = None;
    let mut resume = None;
    let mut scan_candidates = Vec::new();
    let mut busy = false;
    let mut groups = BTreeSet::new();
    let search = filters.search.to_lowercase();
    for (id, kind, name, raw) in connections {
        if imported_hosts
            .as_ref()
            .is_some_and(|hosts| !hosts.contains(&id))
        {
            continue;
        }
        let data: Value = serde_json::from_str(&raw)?;
        let mut matches_group = filters.group.is_empty();
        if kind == "vm" {
            for group in data["ansible_groups"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !group.is_empty() && group.len() <= 120 && !group.chars().any(char::is_control) {
                    matches_group |= group == filters.group;
                    groups.insert(group.to_owned());
                }
            }
        }
        let entry = connection(&id, &kind, &name, &data, now);
        if allowed_id(&id) && entry["edit_url"].is_string() && entry["scan"]["status"] != "complete"
        {
            let recent = ["discovery", "scan"]
                .iter()
                .filter_map(|key| {
                    entry[*key]["finished_at"]
                        .as_str()
                        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                        .map(|time| time.timestamp())
                })
                .chain([number(&data["queued_at"]), number(&data["setup_saved_at"])])
                .max()
                .unwrap_or_default();
            if recent > 0 && resume.as_ref().is_none_or(|(saved, _)| recent > *saved) {
                let query = serde_urlencoded::to_string([("connection", id.as_str())])?;
                resume = Some((
                    recent,
                    json!({"name":name,
                    "url":format!("{PATH}?{query}#getting-started-discovery/{id}")}),
                ));
            }
        }
        if scan_candidates.len() < 2
            && entry["can_scan"] == true
            && entry["busy"] == false
            && entry["needs_credential"] == false
        {
            scan_candidates.push(json!({"id": id, "name": name}));
        }
        if id == selected {
            let mut focused = entry.clone();
            let pending_pool =
                if let Some(token) = data["token"].as_str().filter(|_| entry["busy"] == true) {
                    db.one(
                        "SELECT json_extract(payload, '$.worker_pool') FROM rust_jobs
                     WHERE finished_at IS NULL AND queue_name LIKE 'worker-pool:%'
                     AND json_extract(payload, '$.connection_id')=?1
                     AND json_extract(payload, '$.token')=?2 ORDER BY id DESC LIMIT 1",
                        &[&id, &token],
                        |row| row.get::<_, Option<String>>(0),
                    )?
                    .flatten()
                } else {
                    None
                };
            let scan_pool = matches!(kind.as_str(), "repository" | "registry" | "cluster")
                .then(|| data["scheduled_worker_pool"].as_str())
                .flatten();
            let pools = crate::worker_pools::availability(
                db,
                now,
                &pending_pool
                    .as_deref()
                    .into_iter()
                    .chain(scan_pool)
                    .collect(),
            )?;
            for (field, pool) in [
                ("pending_pool", pending_pool.as_deref()),
                ("scan_pool", scan_pool),
            ] {
                if let Some(id) = pool
                    && let Some(details) = pools.get(id)
                {
                    focused[field] = details.clone();
                    focused[field]["id"] = json!(id);
                }
            }
            if kind == "repository" {
                focused["access_check"] =
                    json!(crate::kubernetes::discovery::check::saved_repository_check(
                        db, &id, &data, now
                    )?);
            } else if kind == "cluster" {
                let check = &data["last_connection_check"];
                if check["id"]
                    .as_str()
                    .is_some_and(|id| id.len() == 32 && allowed_id(id))
                {
                    let overdue = matches!(check["status"].as_str(), Some("queued" | "running"))
                        && now.saturating_sub(number(&check["queued_at"])) >= 3600;
                    focused["access_check"] = if overdue {
                        json!({"id":check["id"],"status":"overdue","passed":false,
                            "message":"The check is overdue. Check the worker and retry."})
                    } else {
                        json!({"id":check["id"],"status":check["status"],
                            "passed":check["passed"],"message":check["message"]})
                    };
                }
            }
            selection = Some(focused);
        }
        let matches_search =
            search.is_empty() || id == search || name.to_lowercase().contains(&search);
        if matches_search && matches_group {
            busy |= entry["busy"] == true;
        }
        let matches_result = match filters.result {
            "" => true,
            "unrecorded" => entry["discovery"].is_null(),
            result => entry["discovery"]["status"] == result,
        };
        let matches_job = match filters.job {
            "" => true,
            "overdue" => {
                matches!(entry["job"]["status"].as_str(), Some("queued" | "running"))
                    && entry["busy"] == false
            }
            state => entry["job"]["status"] == state && entry["busy"] == true,
        };
        if matches_search
            && matches_group
            && matches_result
            && matches_job
            && (!filters.credentials || entry["needs_credential"] == true)
        {
            discovery.push(entry);
        }
    }
    busy |= selection
        .as_ref()
        .is_some_and(|entry| entry["busy"] == true);
    let mut visible = discovery
        .into_iter()
        .skip((filters.page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE + 1)
        .collect::<Vec<_>>();
    let next = visible.len() > PAGE_SIZE;
    visible.truncate(PAGE_SIZE);
    let mut focus_connection = selection.clone();
    let selection = selection.filter(|_| !visible.iter().any(|entry| entry["id"] == selected));
    let active_workers = queue::active_inventory_workers(db, now)?;
    let revision = queue::build_revision();
    let mut different_worker_builds = 0;
    let mut unreported_worker_builds = 0;
    for worker in &active_workers {
        let version = worker["version"].as_str();
        let worker_revision = worker["revision"].as_str();
        if version.is_some_and(|version| version != env!("CARGO_PKG_VERSION"))
            || matches!((revision, worker_revision), (Some(expected), Some(actual)) if expected != actual)
        {
            different_worker_builds += 1;
        } else if version.is_none() || (revision.is_some() && worker_revision.is_none()) {
            unreported_worker_builds += 1;
        }
    }
    let transports: &[&str] = if active_workers.is_empty() {
        &[]
    } else {
        &["jobs"]
    };
    let missing_worker_tools: Vec<_> = queue::WORKER_TOOLS
        .into_iter()
        .filter(|tool| {
            !active_workers.is_empty()
                && active_workers
                    .iter()
                    .all(|worker| worker["tools"][tool] == false)
        })
        .collect();
    let mixed_worker_tools: Vec<_> = queue::WORKER_TOOLS
        .into_iter()
        .filter(|tool| {
            active_workers
                .iter()
                .any(|worker| worker["tools"][tool] == true)
                && active_workers
                    .iter()
                    .any(|worker| worker["tools"][tool] == false)
        })
        .collect();
    if let Some(connection) = &mut focus_connection
        && let Some(id) = connection["inventory_worker"].as_str()
    {
        let eligible: Vec<_> = active_workers
            .iter()
            .filter(|worker| {
                worker["installation_id"] == id
                    && worker["transports"].as_array().is_some_and(|transports| {
                        transports.iter().any(|transport| transport == "jobs")
                    })
            })
            .collect();
        let tool = match connection["kind"].as_str() {
            Some("cluster") => "kubectl",
            Some("registry") => "trivy",
            Some("vm") => "ssh",
            Some("docker") => "docker",
            _ => "git",
        };
        connection["assigned_worker"] = json!({
            "ready":!eligible.is_empty(),
            "missing_tool":!eligible.is_empty() && eligible.iter().all(|worker| worker["tools"][tool] == false),
            "mixed_tool":eligible.iter().any(|worker| worker["tools"][tool] == false)
                && eligible.iter().any(|worker| worker["tools"][tool] == true),
            "tool":tool,
        });
    }
    let count =
        |sql| -> Result<i64> { Ok(db.one(sql, &[], |row| row.get(0))?.unwrap_or_default()) };
    let from = queue_return(query);
    let worker_setup = worker_setup_return(query);
    let query = serde_urlencoded::to_string(parameters(&filters, selected, from))?;
    let status_url = if query.is_empty() {
        API.to_owned()
    } else {
        format!("{API}?{query}")
    };
    if let Some(connection) = &mut focus_connection
        && let Some(asset) = connection["scan"]["asset_id"].as_str().or_else(|| {
            matches!(connection["kind"].as_str(), Some("repository" | "vm"))
                .then(|| connection["discovery"]["asset_id"].as_str())
                .flatten()
        })
    {
        connection["scan_evidence"] = json!(latest_scan(db, asset)?);
    }
    if let Some(connection) = &mut focus_connection
        && connection["kind"] == "cluster"
        && let Some(parent) = connection["scan"]["job_id"].as_i64()
    {
        connection["image_scans"] = json!(
            db.one(
                "WITH completed AS (
                SELECT DISTINCT CAST(json_extract(data, '$.job') AS BIGINT) AS job
                FROM operational_audit
                WHERE kind='on_demand_asset_scan' AND json_extract(data, '$.outcome')='complete'
                   AND CAST(json_extract(data, '$.cluster_job') AS BIGINT)=?1
                   AND json_extract(data, '$.cluster_connection')=?2
             )
             SELECT count(*),
                    count(*) FILTER (WHERE j.finished_at IS NULL),
                    count(completed.job),
                    count(*) FILTER (WHERE j.finished_at IS NOT NULL AND j.failure IS NOT NULL)
             FROM rust_jobs j LEFT JOIN completed ON completed.job=j.id
             WHERE j.id > ?1 AND j.kind='scan-asset'
               AND CAST(json_extract(j.payload, '$.manual.cluster_job') AS BIGINT)=?1
               AND json_extract(j.payload, '$.manual.cluster_connection')=?2",
                &[&parent, &selected],
                |row| {
                    let total: i64 = row.get(0)?;
                    let pending: i64 = row.get(1)?;
                    let completed: i64 = row.get(2)?;
                    let failed: i64 = row.get(3)?;
                    Ok((total > 0).then(|| {
                        json!({"pending":pending,"completed":completed,"failed":failed,
                    "unavailable":total-pending-completed-failed})
                    }))
                },
            )?
            .flatten()
        );
        if connection["image_scans"]["pending"]
            .as_i64()
            .is_some_and(|count| count > 0)
        {
            let waiting = db.query(
                "SELECT json_extract(payload, '$.worker_pool'), count(*) FROM rust_jobs
                 WHERE kind='scan-asset' AND finished_at IS NULL AND queue_name LIKE 'worker-pool:%'
                   AND CAST(json_extract(payload, '$.manual.cluster_job') AS BIGINT)=?1
                   AND json_extract(payload, '$.manual.cluster_connection')=?2
                 GROUP BY json_extract(payload, '$.worker_pool')",
                &[&parent, &selected],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )?;
            let pools = crate::worker_pools::availability(
                db,
                now,
                &waiting.iter().map(|(pool, _)| pool.as_str()).collect(),
            )?;
            connection["image_scan_pools"] = json!(waiting.into_iter().filter_map(|(id, count)| {
                let pool = pools.get(&id)?;
                Some(json!({"id":id,"name":pool["name"],"online":pool["online"],"pending":count}))
            }).collect::<Vec<_>>());
        }
    }
    if let Some(connection) = &mut focus_connection
        && connection["image_scans"]["failed"]
            .as_i64()
            .is_some_and(|count| count > 0)
        && let Some(parent) = connection["scan"]["job_id"].as_i64()
    {
        connection["image_scans"]["failures"] = json!(db.query(
            "SELECT id, json_extract(payload, '$.manual.reference'), failure
             FROM rust_jobs WHERE id > ?1 AND kind='scan-asset'
               AND CAST(json_extract(payload, '$.manual.cluster_job') AS BIGINT)=?1
               AND json_extract(payload, '$.manual.cluster_connection')=?2
               AND finished_at IS NOT NULL AND failure IS NOT NULL
             ORDER BY id DESC LIMIT 5",
            &[&parent, &selected],
            |row| {
                let reason: String = row.get(2)?;
                Ok(
                    json!({"job":row.get::<_, i64>(0)?,"reference":row.get::<_, String>(1)?,
                    "reason":reason.chars().take(500).collect::<String>(),
                    "scanner_recovery":scanner_recovery(&reason)}),
                )
            },
        )?);
    }
    let latest_scan = latest_scan(db, "")?;
    let urls = json!({"status":status_url,"queue":"/app/queue#workers","inventory_workers":"/app/queue?worker_transport=jobs#workers",
        "inventory_jobs":"/app/queue#inventory-jobs","sources":"/settings/connections","targets":"/settings",
        "inventory":"/assets","secrets":"/settings/secrets","policy":"/settings/policy","overview":"/"});
    Ok(json!({
        "native":true,"checked_at":now,"transports":transports,"sources":sources,"targets":targets,
        "assets":count("SELECT count(*) FROM assets")?,
        "first_scan_complete":latest_scan.is_some(),"latest_scan":latest_scan,
        "credential_managers":count("SELECT count(*) FROM operator_settings WHERE id LIKE 'manager:%'")?,
        "discovery":visible,"discovery_selection":selection,"focus_connection":focus_connection,"discovery_q":filters.search,"discovery_result":filters.result,
        "discovery_job":filters.job,"discovery_credentials":filters.credentials,"discovery_page":filters.page,
        "discovery_group":filters.group,"discovery_groups":groups,
        "discovery_import":filters.import,"discovery_import_count":imported_count,
        "missing_worker_tools":missing_worker_tools,
        "mixed_worker_tools":mixed_worker_tools,
        "active_inventory_workers":active_workers.len(),
        "different_worker_builds":different_worker_builds,
        "unreported_worker_builds":unreported_worker_builds,
        "discovery_next":next,"discovery_busy":busy,
        "first_scan_candidate":if scan_candidates.len() == 1 { scan_candidates.pop() } else { None },
        "resume_connection":if selected.is_empty() { resume.map(|(_, target)| target) } else { None },
        "queueReturn":from,
        "workerSetupReturn":worker_setup,
        "csrf":{"onboarding-discover":auth::form_token(headers,"onboarding-discover"),"onboarding-scan":auth::form_token(headers,"onboarding-scan"),"repository-test":crate::connections::token(headers),"cluster-test":auth::form_token(headers,"settings-cluster-worker")},
        "worker_command":if postgres {"patchrocket worker --postgres DSN_FILE --watch"} else {"patchrocket worker DATABASE_PATH --watch"},
        "database_backend":if postgres {"postgresql"} else {"sqlite"},
        "target_urls":{"vm":crate::linux_hosts::PATH,"docker":crate::docker_inventory::PATH,
            "registry":"/settings/registry-images","cluster":"/app/clusters"},
        "urls":urls,
    }))
}

fn number(value: &Value) -> i64 {
    value
        .as_i64()
        .or_else(|| value.as_str()?.parse().ok())
        .unwrap_or_default()
}

fn connection(id: &str, kind: &str, name: &str, data: &Value, now: i64) -> Value {
    let requires_credential = match kind {
        "vm" => true,
        "cluster" => data["credential_mode"] != "worker",
        _ => false,
    };
    let needs_credential = requires_credential
        && !data["credential"]
            .as_str()
            .is_some_and(secrets::valid_reference);
    let saved_status = data["status"].as_str();
    let active = matches!(saved_status, Some("queued" | "running"));
    let busy = active && number(&data["queued_at"]) > now - 3600;
    let discovery = evidence(data, "last_discovery", "discover");
    let scan = evidence(data, "last_scan", "scan");
    let path = match kind {
        "vm" => Some(crate::linux_hosts::PATH),
        "docker" => Some(crate::docker_inventory::PATH),
        "repository" => Some("/settings/connections"),
        "cluster" => Some("/app/clusters"),
        "registry" => Some("/settings/registry-images"),
        _ => None,
    };
    let edit_url = path.map(|path| format!("{path}?edit={id}"));
    let can_scan = kind == "registry"
        || (discovery["status"] == "complete"
            && match kind {
                "vm" | "repository" => true,
                "cluster" => crate::cluster_scan::policy(data).is_ok(),
                _ => false,
            });
    let scan_blocker = (kind == "cluster" && discovery["status"] == "complete" && !can_scan)
        .then_some("Configure registry hosts to scan running Kubernetes images.");
    json!({
        "id":id,"kind":kind,"name":name,"inventory_worker":data["inventory_worker"],"busy":busy,"needs_credential":needs_credential,
        "guided_repository":kind == "repository" && number(&data["setup_saved_at"]) > 0,
        "infrastructure_repository":kind == "repository" && data["role"] == "infrastructure",
        "can_discover":path.is_some() && kind!="registry","can_scan":can_scan,"edit_url":edit_url,
        "has_job":data["operation"].is_string(),"job":{"operation":data["operation"],"status":data["status"]},
        "discovery":discovery,"scan":scan,"scan_blocker":scan_blocker,
    })
}

fn evidence(data: &Value, key: &str, operation: &str) -> Value {
    let record = if data[key].is_object() {
        &data[key]
    } else if data["operation"] == operation {
        data
    } else {
        return Value::Null;
    };
    let Some(status @ ("complete" | "failed")) = record["status"].as_str() else {
        return Value::Null;
    };
    let text = |key: &str| {
        record[key]
            .as_str()
            .map(|value| value.chars().take(500).collect::<String>())
    };
    let failure_reason =
        text("failure_reason").or_else(|| (status == "failed").then(|| text("result")).flatten());
    json!({"status":status,"finished_at":text("finished_at"),"result":text("result"),
        "scanner_recovery":failure_reason.as_deref().and_then(scanner_recovery),
        "failure_reason":failure_reason,
        "job_id":record["job_id"].as_i64(),
        "asset_id":record["asset_id"].as_str().filter(|id|crate::server::asset_id(id))})
}

fn scanner_recovery(reason: &str) -> Option<&'static str> {
    match reason {
        crate::scanner::TRIVY_MISSING => Some("worker_tools"),
        crate::scanner::TRIVY_TIMEOUT => Some("timeout"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_checks_distinguish_worker_builds_from_stopped_or_expired_heartbeats() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let now = worker::now();
        let current = env!("CARGO_PKG_VERSION");
        let revision = queue::build_revision();
        for (id, version, reported_revision, seen, stopped) in [
            ("current", Some(current), revision, now, false),
            ("older", Some("0.1.0"), None, now, false),
            ("unreported", None, None, now, false),
            ("stopped", Some("0.1.0"), None, now, true),
            ("expired", None, None, now - 60, false),
        ] {
            db.execute(
                "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)",
                rusqlite::params![
                    format!("worker-presence:{id}"),
                    json!({"transports":["jobs"],"seen":seen,"stopped":stopped,
                        "version":version,"revision":reported_revision})
                    .to_string(),
                ],
            )
            .unwrap();
        }
        let view = snapshot(&Connection::Sqlite(&db), &HashMap::new(), &HeaderMap::new()).unwrap();
        assert_eq!(view["active_inventory_workers"], 3);
        assert_eq!(view["different_worker_builds"], 1);
        assert_eq!(view["unreported_worker_builds"], 1);
    }
}
