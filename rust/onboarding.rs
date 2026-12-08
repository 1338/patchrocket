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
        let filters = Filters::new(&self.filters);
        let query = serde_urlencoded::to_string(parameters(
            &filters,
            &self.id,
            queue_return(&self.filters),
        ))
        .expect("serializable checklist filters");
        format!("{PATH}?{query}#getting-started-discovery/{}", self.id)
    }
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
    credentials: bool,
    page: usize,
}

impl<'a> Filters<'a> {
    fn new(query: &'a HashMap<String, String>) -> Self {
        let value = |key| query.get(key).map_or("", String::as_str);
        let result = value("discovery_result");
        let job = value("discovery_job");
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

pub(crate) fn snapshot(
    db: &Connection<'_>,
    query: &HashMap<String, String>,
    headers: &HeaderMap,
) -> Result<Value> {
    let postgres = !matches!(db, Connection::Sqlite(_));
    let now = worker::now();
    let filters = Filters::new(query);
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
    let mut discovery = Vec::new();
    let mut selection = None;
    let mut busy = false;
    let search = filters.search.to_lowercase();
    for (id, kind, name, raw) in connections {
        let data: Value = serde_json::from_str(&raw)?;
        let entry = connection(&id, &kind, &name, &data, now);
        if id == selected {
            selection = Some(entry.clone());
        }
        let matches_search =
            search.is_empty() || id == search || name.to_lowercase().contains(&search);
        if matches_search {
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
    let selection = selection.filter(|_| !visible.iter().any(|entry| entry["id"] == selected));
    let worker_records = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'worker-presence:%'",
        &[],
        |row| row.get::<_, String>(0),
    )?;
    let transports = worker_records
        .into_iter()
        .filter_map(|raw| serde_json::from_str::<Value>(&raw).ok())
        .filter(|data| {
            data["stopped"] != true
                && number(&data["seen"]) > now - queue::dashboard::RECENT_SECONDS
        })
        .flat_map(|data| data["transports"].as_array().cloned().unwrap_or_default())
        .filter_map(|kind| match kind.as_str() {
            Some("jobs" | "patches") => Some("jobs"),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let count =
        |sql| -> Result<i64> { Ok(db.one(sql, &[], |row| row.get(0))?.unwrap_or_default()) };
    let from = queue_return(query);
    let query = serde_urlencoded::to_string(parameters(&filters, selected, from))?;
    let status_url = if query.is_empty() {
        API.to_owned()
    } else {
        format!("{API}?{query}")
    };
    Ok(json!({
        "native":true,"checked_at":now,"transports":transports,"sources":sources,"targets":targets,
        "assets":count("SELECT count(*) FROM assets")?,
        "credential_managers":count("SELECT count(*) FROM operator_settings WHERE id LIKE 'manager:%'")?,
        "discovery":visible,"discovery_selection":selection,"discovery_q":filters.search,"discovery_result":filters.result,
        "discovery_job":filters.job,"discovery_credentials":filters.credentials,"discovery_page":filters.page,
        "discovery_next":next,"discovery_busy":busy,
        "queueReturn":from,
        "csrf":{"onboarding-discover":auth::form_token(headers,"onboarding-discover"),"onboarding-scan":auth::form_token(headers,"onboarding-scan")},
        "worker_command":if postgres {"patchrocket worker --postgres DSN_FILE --watch"} else {"patchrocket worker DATABASE_PATH --watch"},
        "target_urls":{"vm":crate::linux_hosts::PATH,"docker":crate::docker_inventory::PATH,
            "registry":"/settings/registry-images","cluster":"/app/clusters"},
        "urls":{"status":status_url,"queue":"/app/queue#workers","inventory_workers":"/app/queue?worker_transport=jobs#workers",
            "inventory_jobs":"/app/queue#inventory-jobs","sources":"/settings/connections","targets":"/settings",
            "inventory":"/assets","secrets":"/settings/secrets","policy":"/settings/policy","overview":"/"},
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
        "repository" => data["target"]
            .as_str()
            .is_some_and(|target| target.starts_with("https://")),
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
        "id":id,"kind":kind,"name":name,"busy":busy,"needs_credential":needs_credential,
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
    json!({"status":status,"finished_at":text("finished_at"),"result":text("result"),
        "failure_reason":text("failure_reason").or_else(|| (status=="failed").then(||text("result")).flatten()),
        "asset_id":record["asset_id"].as_str().filter(|id|crate::server::asset_id(id))})
}
