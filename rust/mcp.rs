mod write;

use std::{
    error::Error,
    io::{self, BufRead, Read, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::database::read::{Connection, Row};
use rusqlite::{OpenFlags, params};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::policy::{ApprovalPolicy, IndependentProof};

const PROTOCOL_VERSION: &str = "2025-11-25";
const MAX_REQUEST: u64 = 256 * 1024;
type Failure = Box<dyn Error + Send + Sync>;
type ToolResult = Result<Value, Failure>;

pub fn serve(path: &Path, write: bool) -> Result<(), Failure> {
    let db = rusqlite::Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::from_secs(5))?;
    run(
        &Connection::Sqlite(&db),
        write.then_some(write::Backend::Sqlite(path)),
        io::stdin().lock(),
        io::stdout().lock(),
    )?;
    Ok(())
}

pub fn serve_postgres(dsn: &str, write: bool) -> Result<(), Failure> {
    let db = Connection::postgres(dsn)?;
    run(
        &db,
        write.then_some(write::Backend::Postgres(dsn)),
        io::stdin().lock(),
        io::stdout().lock(),
    )?;
    Ok(())
}

fn run(
    db: &Connection<'_>,
    writer: Option<write::Backend<'_>>,
    mut input: impl BufRead,
    mut output: impl Write,
) -> io::Result<()> {
    let mut negotiated = None;
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = (&mut input)
            .take(MAX_REQUEST + 1)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            return Ok(());
        }
        let response = if size as u64 > MAX_REQUEST {
            if !line.ends_with(b"\n") {
                input.skip_until(b'\n')?;
            }
            Some(rpc_error(
                Value::Null,
                -32600,
                "Request exceeds the MCP message limit",
            ))
        } else {
            match serde_json::from_slice::<Value>(&line) {
                Ok(request) => dispatch(db, writer, &mut negotiated, request),
                Err(_) => Some(rpc_error(Value::Null, -32700, "Parse error")),
            }
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

fn dispatch(
    db: &Connection<'_>,
    writer: Option<write::Backend<'_>>,
    negotiated: &mut Option<&'static str>,
    request: Value,
) -> Option<Value> {
    if request["jsonrpc"] != "2.0" || request["method"].as_str().is_none() {
        return Some(rpc_error(Value::Null, -32600, "Invalid Request"));
    }
    let method = request["method"].as_str()?;
    let id = request.get("id")?.clone();
    if !(id.is_string() || id.is_i64() || id.is_u64()) {
        return Some(rpc_error(Value::Null, -32600, "Invalid Request"));
    }

    let parameters = &request["params"];
    let result = match method {
        "initialize" if negotiated.is_none() => {
            let Some(requested) = parameters["protocolVersion"].as_str() else {
                return Some(rpc_error(id, -32602, "Missing protocolVersion"));
            };
            let version = ["2024-11-05", "2025-03-26", "2025-06-18", PROTOCOL_VERSION]
                .into_iter()
                .find(|version| *version == requested)
                .unwrap_or(PROTOCOL_VERSION);
            *negotiated = Some(version);
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "PatchRocket", "version": env!("CARGO_PKG_VERSION")}
            })
        }
        "ping" => json!({}),
        _ if negotiated.is_none() => {
            return Some(rpc_error(id, -32002, "Initialize the MCP session first"));
        }
        "tools/list" => json!({"tools": session_tools(writer.is_some())}),
        "tools/call" => {
            let Some(name) = parameters["name"].as_str() else {
                return Some(rpc_error(id, -32602, "Missing tool name"));
            };
            let definitions = session_tools(writer.is_some());
            let Some(tool) = definitions.iter().find(|tool| tool["name"] == name) else {
                return Some(rpc_error(id, -32602, "Unknown tool"));
            };
            let no_arguments = json!({});
            let arguments = parameters.get("arguments").unwrap_or(&no_arguments);
            if let Err(message) = validate(arguments, &tool["inputSchema"]) {
                return Some(rpc_error(id, -32602, &message));
            }
            let result = if tool["annotations"]["readOnlyHint"] == true {
                execute(db, name, arguments)
            } else if let Some(writer) = writer {
                write::execute(db, writer, name, arguments)
            } else {
                Err(ToolError("This MCP session is read-only.").into())
            };
            let (data, error) = match result {
                Ok(data) => (data, false),
                Err(error) => {
                    let message = error.downcast_ref::<ToolError>().map_or(
                        "PatchRocket could not complete the request. Check the recorded data.",
                        |error| error.0,
                    );
                    (json!({"error": message}), true)
                }
            };
            let mut result = json!({
                "content": [{"type": "text", "text": data.to_string()}],
                "isError": error
            });
            if matches!(negotiated, Some("2025-06-18" | PROTOCOL_VERSION)) {
                result["structuredContent"] = data;
            }
            result
        }
        _ => return Some(rpc_error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn session_tools(writable: bool) -> Vec<Value> {
    let mut tools = definitions();
    if writable {
        tools.extend(write::definitions());
    }
    tools
}

fn definitions() -> Vec<Value> {
    let identifier = |length| json!({"type":"string","minLength":length,"maxLength":length,"pattern":format!("^[a-f0-9]{{{length}}}$")});
    let limit = json!({"type":"integer","minimum":1,"maximum":50, "default":20});
    let offset = json!({"type":"integer","minimum":0,"maximum":10000,"default":0});
    vec![
        definition(
            "findings_list",
            "List active findings, highest severity first.",
            json!({
                "limit": limit, "offset": offset, "asset_id": identifier(64),
                "advisory": {"type":"string","maxLength":128},
                "severity":{"type":"string","enum":["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"]}
            }),
            &[],
        ),
        definition(
            "findings_get",
            "Inspect a finding recorded by PatchRocket.",
            json!({
                "finding_id": identifier(64)
            }),
            &["finding_id"],
        ),
        definition(
            "remediations_list",
            "List recent remediation attempts with their dashboard status.",
            json!({
                "limit": limit,"offset": offset,"finding_id": identifier(64)
            }),
            &[],
        ),
        definition(
            "remediation_get",
            "Read remediation status, checks, and recorded rollout evidence.",
            json!({
                "change_id": identifier(24)
            }),
            &["change_id"],
        ),
        definition(
            "patch_get",
            "Read the verified patch diff and its SHA-256 hash.",
            json!({
                "change_id": identifier(24)
            }),
            &["change_id"],
        ),
        definition(
            "connections_list",
            "List configured inventory connections and discovery state, excluding credentials.",
            json!({
                "limit": limit, "offset": offset,
                "kind":{"type":"string","enum":["repository","cluster","registry","docker","vm"]}
            }),
            &[],
        ),
        definition(
            "connection_check",
            "Read a recorded MCP worker connection check.",
            json!({
                "check_id": identifier(32)
            }),
            &["check_id"],
        ),
        definition(
            "delivery_integrations_list",
            "List configured Jenkins servers and registry hosts without credentials.",
            json!({}),
            &[],
        ),
    ]
}

fn definition(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name, "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required, "additionalProperties": false},
        "annotations": {"readOnlyHint": true, "destructiveHint": false}
    })
}

fn validate(arguments: &Value, schema: &Value) -> Result<(), String> {
    let args = arguments
        .as_object()
        .ok_or("Tool arguments must be an object")?;
    for field in schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !args.contains_key(field) {
            return Err(format!("Missing argument: {field}"));
        }
    }
    for (field, value) in args {
        let rule = &schema["properties"][field];
        let valid = match rule["type"].as_str() {
            Some("object") => validate(value, rule).is_ok(),
            Some("array") => value.as_array().is_some_and(|items| {
                items.len() as u64 <= rule["maxItems"].as_u64().unwrap_or(u64::MAX)
                    && items.iter().all(|item| valid_text(item, &rule["items"]))
            }),
            Some("boolean") => value.is_boolean(),
            Some("integer") => value.as_i64().is_some_and(|number| {
                rule["minimum"].as_i64().is_some_and(|min| number >= min)
                    && rule["maximum"].as_i64().is_some_and(|max| number <= max)
            }),
            Some("string") => valid_text(value, rule),
            _ => return Err(format!("Unknown argument: {field}")),
        };
        if !valid {
            return Err(format!("Invalid argument: {field}"));
        }
    }
    Ok(())
}

fn valid_text(value: &Value, rule: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        if let Some(choices) = rule["enum"].as_array() {
            return choices.contains(value);
        }
        let length = text.chars().count() as u64;
        let maximum = rule["maxLength"].as_u64().unwrap_or(u64::MAX);
        if rule["pattern"].is_string() {
            length == maximum
                && text
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        } else {
            length <= maximum && length >= rule["minLength"].as_u64().unwrap_or(0)
        }
    })
}

#[derive(Debug)]
struct ToolError(&'static str);

impl std::fmt::Display for ToolError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl Error for ToolError {}

fn execute(db: &Connection<'_>, name: &str, args: &Value) -> ToolResult {
    match name {
        "findings_list" => findings(db, args),
        "findings_get" => one_finding(db, arg(args, "finding_id")),
        "remediations_list" => remediations(db, args),
        "remediation_get" => remediation(db, arg(args, "change_id")),
        "patch_get" => patch(db, arg(args, "change_id")),
        "connections_list" => connections(db, args),
        "connection_check" => connection_check(db, arg(args, "check_id")),
        "delivery_integrations_list" => integrations(db),
        _ => Err(ToolError("Unknown tool.").into()),
    }
}

fn arg<'a>(args: &'a Value, key: &str) -> &'a str {
    args[key].as_str().unwrap_or_default()
}

fn bounds(args: &Value) -> (i64, i64) {
    (
        args["limit"].as_i64().unwrap_or(20),
        args["offset"].as_i64().unwrap_or(0),
    )
}

fn fields(data: &Value, names: &[&str]) -> Map<String, Value> {
    names
        .iter()
        .filter_map(|name| {
            data.get(*name)
                .map(|value| ((*name).to_owned(), value.clone()))
        })
        .collect()
}

fn decode(row: &Row<'_>, index: usize) -> ToolResult {
    let raw: String = row.get(index)?;
    Ok(serde_json::from_str(&raw)?)
}

fn merge(mut base: Value, addition: Map<String, Value>) -> Value {
    if let Some(object) = base.as_object_mut() {
        object.extend(addition);
    }
    base
}

const FINDING: &str =
    "SELECT f.id, f.asset_id, a.name, a.kind, f.active, f.source, f.last_seen, f.data
    FROM findings f JOIN assets a ON a.id = f.asset_id";

fn finding_row(row: &Row<'_>) -> ToolResult {
    let id: String = row.get(0)?;
    Ok(merge(
        json!({
            "finding_id": id, "asset_id": row.get::<_, String>(1)?, "asset_name": row.get::<_, String>(2)?,
            "asset_kind": row.get::<_, String>(3)?, "active": row.get::<_, i64>(4)? != 0,
            "source": row.get::<_, String>(5)?, "last_seen": row.get::<_, String>(6)?,
            "dashboard_url": format!("/findings/{id}")
        }),
        fields(
            &decode(row, 7)?,
            &[
                "advisory", "severity", "package", "type", "version", "fixed", "title",
            ],
        ),
    ))
}

fn findings(db: &Connection<'_>, args: &Value) -> ToolResult {
    let (limit, offset) = bounds(args);
    let severity = db.json_text("f.data", &["severity"]);
    let advisory = db.json_text("f.data", &["advisory"]);
    let rows = db.query(&format!("
        {FINDING} WHERE f.active = 1
        AND (?1 IS NULL OR {severity} = ?1)
        AND (?2 IS NULL OR {advisory} = ?2)
        AND (?3 IS NULL OR f.asset_id = ?3)
        ORDER BY CASE {severity}
            WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
            f.last_seen DESC, f.id LIMIT ?4 OFFSET ?5"
    ),
            params![
                args["severity"].as_str(),
                args["advisory"].as_str(),
                args["asset_id"].as_str(),
                limit + 1,
                offset
            ],
            finding_row,
        )?;
    Ok(list("findings", rows, limit))
}

fn one_finding(db: &Connection<'_>, id: &str) -> ToolResult {
    let mut finding = db
        .one(&format!("{FINDING} WHERE f.id = ?1"), &[&id], finding_row)?
        .ok_or(ToolError("The finding does not exist."))?;
    finding["preparation"] = Value::Null;
    Ok(finding)
}

fn list(key: &str, mut rows: Vec<Value>, limit: i64) -> Value {
    let limit = limit as usize;
    let more = rows.len() > limit;
    rows.truncate(limit);
    json!({(key): rows, "has_more": more})
}

fn change_sql(db: &Connection<'_>) -> String {
    let release_status = db.json_text("r.data", &["result", "status"]);
    let settings = db.json_text("r.data", &["settings"]);
    format!("SELECT c.id, c.finding_id, c.status, c.strategy, c.created_at,
    CASE WHEN c.strategy = 'standalone-binary' AND c.status IN ('approved', 'deployed') THEN 'binary_' || c.status
         WHEN c.status = 'approved' AND {release_status} = 'verified' THEN 'release_verified'
         ELSE c.status END, c.data, r.next_at, r.data, p.data, {settings}
    FROM changes c
    LEFT JOIN release_tracking r ON r.id = c.id
    LEFT JOIN approval_policies p ON p.id = c.asset_id")
}

fn change_row(row: &Row<'_>) -> ToolResult {
    let id: String = row.get(0)?;
    Ok(json!({
        "change_id": id, "dashboard_url": format!("/remediations/{id}"),
        "finding_id": row.get::<_, String>(1)?, "status": row.get::<_, String>(2)?,
        "strategy": row.get::<_, String>(3)?, "created_at": row.get::<_, String>(4)?,
        "display_status": row.get::<_, String>(5)?
    }))
}

fn remediations(db: &Connection<'_>, args: &Value) -> ToolResult {
    let (limit, offset) = bounds(args);
    let query = change_sql(db);
    let rows = db.query(&format!("
        {query} WHERE (?1 IS NULL OR c.finding_id = ?1) ORDER BY c.created_at DESC, c.id DESC LIMIT ?2 OFFSET ?3"
    ),
            params![args["finding_id"].as_str(), limit + 1, offset],
            change_row,
        )?;
    Ok(list("remediations", rows, limit))
}

fn remediation(db: &Connection<'_>, id: &str) -> ToolResult {
    let query = change_sql(db);
    let (mut summary, data, next, tracked, policy, settings_json) = db
        .one(&format!("{query} WHERE c.id = ?1"), &[&id], |row| {
            Ok((
                change_row(row)?,
                decode(row, 6)?,
                row.get::<_, Option<i64>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<String>>(10)?,
            ))
        })?
        .ok_or(ToolError("The remediation does not exist."))?;
    let mut timeline = db.query("SELECT id, kind, created_at, data FROM audit WHERE change_id = ?1 ORDER BY created_at DESC, id DESC LIMIT 40", &[&id], |row| {
        let kind: String = row.get(1)?;
        let evidence = decode(row, 3)?;
        let mut detail = fields(&evidence, &[
            "to", "note", "label", "passed", "round", "status", "url", "confirmed", "image",
            "ready", "expected", "unexpected", "issues", "patch_sha256",
        ]);
        if kind == "check" && crate::operational_audit::is_docker_rollout_check(&evidence) {
            detail.extend(fields(&evidence, &["expected_image", "observed_image", "container_id", "health", "actor"]));
        }
        let kubernetes_observation = kind == "rollout_check"
            || (kind == "check" && evidence["label"] == "Kubernetes running image");
        if kubernetes_observation || matches!(kind.as_str(),
            "rollout_unavailable" | crate::kubernetes::SCOPE_REJECTED |
            crate::kubernetes::STAGED_TARGET_AUTHORIZED | crate::kubernetes::STAGED_TARGET_REVOKED
        ) {
            detail.extend(fields(&evidence, &[
                "connection", "connection_name", "context", "namespace", "deployment", "container", "actor",
            ]));
        }
        if kubernetes_observation {
            detail.extend(fields(&evidence, &[
                "declared_image", "deployment_uid", "generation", "resource_version", "ready_pod_uids",
            ]));
        }
        if kind == "transition" && matches!(evidence["to"].as_str(), Some("approved" | "rolling_back" | "rolled_back")) {
            detail.extend(fields(&evidence, &["actor"]));
        }
        if kind == "proposal" {
            detail.extend(fields(&evidence, &["provider", "model"]));
        }
        match kind.as_str() {
            "release_tracking" => {
                detail.extend(fields(&evidence, &["request", "actor"]));
                if evidence["status"] == "verified" {
                    detail.extend(fields(&evidence, &["build_revision", "build_number", "connection", "connection_name",
                        "context", "namespace", "deployment", "container", "application", "application_namespace",
                        "deployment_uid", "generation", "infrastructure_revision", "infrastructure_manifest"]));
                }
            }
            crate::release_poll::REQUEST_EVENT => {
                detail.extend(fields(&evidence, &["request", "action", "actor"]));
            }
            "export" | "publication_base_held" => {
                detail.extend(fields(&evidence, &["provider", "repository", "base", "base_revision", "head", "actor"]));
            }
            "merge" => {
                detail.extend(fields(&evidence, &["head", "actor"]));
                if evidence["confirmed"] == true {
                    detail.extend(fields(&evidence, &["merge_commit"]));
                }
            }
            _ => {}
        }
        Ok(merge(json!({"id": row.get::<_, String>(0)?, "kind": kind, "created_at": row.get::<_, String>(2)?}), detail))
    })?;
    timeline.reverse();

    let publication = latest_data(db, id, "export")?;
    let approval = if let Some(policy) = policy.filter(|_| summary["status"] == "awaiting_approval")
    {
        let policy: ApprovalPolicy = serde_json::from_str(&policy)?;
        let hold = policy.hold(arg(&summary, "strategy"), data.get("patch_sha256"), || {
            let result = latest_data(db, id, "independent")?
                .map(serde_json::from_value::<IndependentProof>)
                .transpose()?;
            Ok::<_, Failure>(result)
        })?;
        json!(hold)
    } else {
        Value::Null
    };
    let tracking = if let Some(tracked) = tracked {
        let tracked: Value = serde_json::from_str(&tracked)?;
        let settings = &tracked["settings"];
        let release = &tracked["result"];
        let version = tracking_settings_version(settings_json.as_deref());
        json!({
            "next_check_at": next,
            "settings_version": version,
            "settings": fields(settings, &[
                "jenkins_job", "infra_connection", "infra_branch", "infra_file", "cluster_connection",
                "application", "namespace", "deployment", "container",
            ]),
            "result": fields(release, &["status", "stage", "note", "checked_at", "checks"]),
            "artifact": release.get("artifact").map(|artifact| fields(artifact, &["image", "tag", "digests"])),
        })
    } else {
        Value::Null
    };
    summary["patch_sha256"] = data["patch_sha256"].clone();
    summary["source_revision"] = data["revision"].clone();
    summary["files"] = data["plan"]
        .get("files")
        .cloned()
        .unwrap_or_else(|| json!([]));
    summary["candidate_image"] = data["candidate_image"].clone();
    summary["deployed_at"] = data["deployed_at"].clone();
    summary["approval_hold"] = approval;
    summary["pull_request"] = json!(
        publication.map(|data| fields(&data, &["url", "provider", "repository", "base", "head"]))
    );
    summary["tracking"] = tracking;
    summary["timeline"] = json!(timeline);
    Ok(summary)
}

fn latest_data(db: &Connection<'_>, id: &str, kind: &str) -> Result<Option<Value>, Failure> {
    db.one(
        "SELECT data FROM audit WHERE change_id = ?1 AND kind = ?2 ORDER BY id DESC LIMIT 1",
        params![id, kind],
        |row| decode(row, 0),
    )
}

fn patch(db: &Connection<'_>, id: &str) -> ToolResult {
    let (status, data) = db
        .one(
            "SELECT status, data FROM changes WHERE id = ?1",
            &[&id],
            |row| Ok((row.get::<_, String>(0)?, decode(row, 1)?)),
        )?
        .ok_or(ToolError("The remediation does not exist."))?;
    let unavailable = ToolError("No verified patch is available.");
    let (Some(patch), Some(hash)) = (data["patch"].as_str(), data["patch_sha256"].as_str()) else {
        return Err(unavailable.into());
    };
    if !matches!(
        status.as_str(),
        "awaiting_approval"
            | "approved"
            | "monitoring"
            | "rolling_out"
            | "deployed"
            | "rolling_back"
            | "rolled_back"
    ) || hash != format!("{:x}", Sha256::digest(patch.as_bytes()))
    {
        return Err(unavailable.into());
    }
    if patch.len() > 131072 {
        return Err(ToolError(
            "This diff exceeds the MCP response limit. Download it from the remediation dashboard.",
        )
        .into());
    }
    Ok(json!({"change_id": id, "patch_sha256": hash, "patch": patch}))
}

fn connections(db: &Connection<'_>, args: &Value) -> ToolResult {
    let (limit, offset) = bounds(args);
    let rows = db.query(
        "SELECT id, kind, name, data FROM inventory_connections
        WHERE (?1 IS NULL OR kind = ?1) ORDER BY kind, name, id LIMIT ?2 OFFSET ?3",
        params![args["kind"].as_str(), limit + 1, offset],
        connection_row,
    )?;
    Ok(list("connections", rows, limit))
}

fn connection_row(row: &Row<'_>) -> ToolResult {
    let kind: String = row.get(1)?;
    let data = decode(row, 3)?;
    let target = arg(&data, "target");
    let target = if kind == "repository" && !target.starts_with('/') {
        safe_url(target)
    } else {
        target.to_owned()
    };
    let namespace_mode = arg(&data, "namespace_mode");
    let all_namespaces =
        namespace_mode == "all" || namespace_mode.is_empty() && truthy(&data["all_namespaces"]);
    let namespaces = if kind != "cluster" || all_namespaces {
        Value::Null
    } else {
        data.get("namespaces").cloned().unwrap_or_else(|| {
            json!([data["namespace"]
                .as_str()
                .filter(|name| !name.is_empty())
                .unwrap_or("default")])
        })
    };
    Ok(merge(
        json!({
            "connection_id": row.get::<_, String>(0)?, "kind": kind, "name": row.get::<_, String>(2)?,
            "target": target, "has_managed_credential": truthy(&data["credential"]),
            "canonical_url": data["canonical_url"].as_str().map(safe_url), "namespaces": namespaces,
        }),
        fields(
            &data,
            &[
                "role",
                "subdirectory",
                "branch",
                "infra_context",
                "platform",
                "argo_namespace",
                "interval",
                "status",
                "operation",
                "finished_at",
            ],
        ),
    ))
}

fn tracking_settings_version(settings: Option<&str>) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("[{}]", settings.unwrap_or("null")))
    )
}

fn connection_check(db: &Connection<'_>, id: &str) -> ToolResult {
    let data = db.one(
        "SELECT data FROM operator_settings WHERE id = ?1",
        &[&format!("kube-check:{id}")],
        |row| decode(row, 0),
    )?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let data = data
        .filter(|data| {
            data["actor"] == crate::kubernetes::discovery::check::MCP_ACTOR
                && data["expires"]
                    .as_u64()
                    .is_some_and(|expires| expires > now)
        })
        .ok_or(ToolError(
            "The check is unknown or expired. Start a new worker check.",
        ))?;
    Ok(merge(
        json!({"check_id": id, "status": data["status"], "expires_at": data["expires"]}),
        fields(
            &data["result"],
            &[
                "passed",
                "revision",
                "endpoint",
                "error",
                "message",
                "permissions",
            ],
        ),
    ))
}

fn integrations(db: &Connection<'_>) -> ToolResult {
    let rows = db.query(
        "SELECT id,data FROM operator_settings WHERE id LIKE 'jenkins:%' OR id LIKE 'registry:%' ORDER BY id",
        &[], |row| Ok((row.get::<_, String>(0)?,decode(row,1)?)),
    )?;
    let mut values = json!({"jenkins_servers": [], "registry_hosts": []});
    for (id, data) in rows {
        let (kind, key) = if id.starts_with("jenkins:") {
            ("jenkins_servers", "server")
        } else {
            ("registry_hosts", "host")
        };
        if let Some(value) = data[key].as_str() {
            values[kind]
                .as_array_mut()
                .expect("integration list")
                .push(json!(value));
        }
    }
    Ok(values)
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::String(value) => !value.is_empty() && value != "0",
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|value| value != 0.0),
        Value::Array(values) => !values.is_empty(),
        Value::Object(values) => !values.is_empty(),
        Value::Null => false,
    }
}

fn safe_url(value: &str) -> String {
    if value.len() > 512 || value.bytes().any(|byte| byte <= b' ' || byte == b'\\') {
        return String::new();
    }
    let valid_host = |host: &str| {
        host.as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    };
    let Some((scheme, rest)) = value.split_once("://") else {
        if let Some((user, host_path)) = value.split_once('@')
            && !user.is_empty()
            && !user.contains(['/', ':'])
            && let Some((host, path)) = host_path.split_once(':')
            && valid_host(host)
            && !path.is_empty()
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
        {
            return format!(
                "ssh://{}/{}",
                host.to_ascii_lowercase(),
                path.trim_matches('/')
            );
        }
        return String::new();
    };
    if !matches!(scheme, "https" | "http" | "ssh" | "oci") {
        return String::new();
    }
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let Ok(authority) = authority.parse::<axum::http::uri::Authority>() else {
        return String::new();
    };
    if !valid_host(authority.host()) {
        return String::new();
    }
    let path = path.trim_end_matches('/');
    let mut safe = format!("{scheme}://{}", authority.host().to_ascii_lowercase());
    if let Some(port) = authority.port() {
        safe.push(':');
        safe.push_str(port.as_str());
    }
    if !path.is_empty() {
        safe.push('/');
        safe.push_str(path);
    }
    safe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_tool_discovery_use_one_json_response_per_request() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let mut output = Vec::new();
        run(&Connection::Sqlite(&db), None, &b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"[..], &mut output).unwrap();
        let messages: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|message| serde_json::from_str(message).unwrap())
            .collect();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(messages[1]["result"]["tools"].as_array().unwrap().len(), 8);
        assert!(
            messages[1]["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .all(|tool| tool["annotations"]["readOnlyHint"] == true)
        );
    }

    #[test]
    fn sqlite_mcp_saves_only_the_repository_access_checked_by_the_worker() {
        let scratch = tempfile::tempdir().unwrap();
        let repository = scratch.path().join("source");
        std::fs::create_dir_all(repository.join("app")).unwrap();
        std::fs::write(repository.join("app/README.md"), "fixture").unwrap();
        for args in [
            &["init", "-q"][..],
            &["add", "app"],
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.test",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "Fixture",
            ],
        ] {
            assert!(
                std::process::Command::new("git")
                    .current_dir(&repository)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        let path = scratch.path().join("patchrocket.db");
        let mut db = crate::database::initialize(&path).unwrap();
        let read = crate::database::open(&path).unwrap();
        let read = Connection::Sqlite(&read);
        let call = |name, arguments| {
            dispatch(&read, Some(write::Backend::Sqlite(&path)), &mut Some("2025-06-18"),
                json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}}))
                .unwrap()["result"].clone()
        };
        let request = json!({"kind":"repository","settings":{
            "name":"Fixture","target":repository,"subdirectory":"app"
        }});
        assert_eq!(call("connection_save", request.clone())["isError"], true);
        let queued = call(
            "connection_test",
            json!({
                "kind":"repository","target":repository,"subdirectory":"app"
            }),
        );
        let id = queued["structuredContent"]["check_id"]
            .as_str()
            .expect("queued check ID");
        let mut save = request;
        save["check_id"] = json!(id);
        assert_eq!(call("connection_save", save.clone())["isError"], true);

        crate::worker::run_once(&mut db)
            .unwrap()
            .expect("processed check");
        let checked = call("connection_check", json!({"check_id":id}));
        assert_eq!(checked["structuredContent"]["passed"], true, "{checked}");
        let mut changed = save.clone();
        changed["settings"]["subdirectory"] = json!("");
        assert_eq!(call("connection_save", changed)["isError"], true);

        let saved = call("connection_save", save);
        assert_eq!(saved["isError"], false, "{saved}");
        assert_eq!(saved["structuredContent"]["name"], "Fixture");
        assert_eq!(
            call("connections_list", json!({}))["structuredContent"]["connections"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn configuration_schemas_validate_nested_settings_and_namespace_types() {
        let tools = session_tools(true);
        let schema = |name| &tools.iter().find(|tool| tool["name"] == name).unwrap()["inputSchema"];
        assert!(
            validate(
                &json!({"kind":"cluster","target":"fixture","namespaces":["prod"]}),
                schema("connection_test"),
            )
            .is_ok()
        );
        assert!(
            validate(
                &json!({"kind":"cluster","target":"fixture","namespaces":[{"name":"prod"}]}),
                schema("connection_test"),
            )
            .is_err()
        );
        assert!(validate(
            &json!({"kind":"vm","settings":{"name":"Fixture","target":"user@example.test","docker_sudo":"1"}}),
            schema("connection_save"),
        ).is_err());
        assert!(validate(
            &json!({"change_id":"a".repeat(24),"settings":{"scheduled":true,"raw_token":"rejected"}}),
            schema("deployment_tracking_configure"),
        ).is_err());
    }

    #[test]
    fn connections_remove_repository_credentials_and_managed_references() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let data = json!({"target": "https://user:pass@Code.EXAMPLE/project.git?token=hidden", "credential": "manager:secret"});
        db.execute(
            "INSERT INTO inventory_connections VALUES ('id', 'repository', 'Test', ?1)",
            [data.to_string()],
        )
        .unwrap();
        let result = execute(&Connection::Sqlite(&db), "connections_list", &json!({})).unwrap();
        assert_eq!(
            result["connections"][0]["target"],
            "https://code.example/project.git"
        );
        assert_eq!(result["connections"][0]["has_managed_credential"], true);
        let text = result.to_string();
        for secret in ["user:pass", "manager:secret", "token=hidden"] {
            assert!(!text.contains(secret));
        }
    }

    #[test]
    fn remediation_exposes_kubernetes_scope_and_observations_without_raw_audit_data() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let id = "a".repeat(24);
        db.execute(
            "INSERT INTO changes VALUES (?1, '', '', 'approved', '', 'iac-image', '{}')",
            [&id],
        )
        .unwrap();
        let mut observation = json!({
            "connection":"cluster-id", "connection_name":"Staging", "context":"staging",
            "namespace":"shop", "deployment":"web", "container":"app", "actor":"Operator",
            "image":"web@sha256:expected", "declared_image":"web:v2", "passed":true,
            "ready":2, "expected":2, "deployment_uid":"deployment-uid", "generation":3,
            "resource_version":"42", "ready_pod_uids":["pod-1","pod-2"],
            "log":"hidden log", "connection_revision":"hidden revision", "kubeconfig":"hidden config",
        });
        for (event, kind, label) in [
            ("1", "rollout_check", "IaC rollout digest"),
            ("2", "check", "Kubernetes running image"),
            ("3", crate::kubernetes::SCOPE_REJECTED, ""),
            ("4", crate::kubernetes::STAGED_TARGET_AUTHORIZED, ""),
            ("5", "check", "Unrelated check"),
            ("6", "rollout_unavailable", ""),
            ("7", crate::kubernetes::STAGED_TARGET_REVOKED, ""),
        ] {
            observation["label"] = json!(label);
            db.execute(
                "INSERT INTO audit (id, change_id, kind, created_at, data) VALUES (?1, ?2, ?3, 'now', ?4)",
                params![event, id, kind, observation.to_string()],
            )
            .unwrap();
        }
        let result = remediation(&Connection::Sqlite(&db), &id).unwrap();
        let timeline = result["timeline"].as_array().unwrap();
        for event in &timeline[..2] {
            assert_eq!(event["connection"], "cluster-id");
            assert_eq!(event["namespace"], "shop");
            assert_eq!(event["deployment"], "web");
            assert_eq!(event["container"], "app");
            assert_eq!(event["actor"], "Operator");
            assert_eq!(event["image"], "web@sha256:expected");
            assert_eq!(event["deployment_uid"], "deployment-uid");
            assert_eq!(event["ready_pod_uids"], json!(["pod-1", "pod-2"]));
        }
        for index in [2, 3, 5, 6] {
            assert_eq!(timeline[index]["connection_name"], "Staging");
            assert!(timeline[index].get("ready_pod_uids").is_none());
        }
        assert!(timeline[4].get("connection").is_none());
        assert!(!result.to_string().contains("hidden"));
    }

    #[test]
    fn remediation_tracks_verified_release_and_publication_evidence_over_stdio() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let id = "a".repeat(24);
        db.execute(
            "INSERT INTO changes VALUES (?1, '', '', 'approved', '', 'composer', '{}')",
            [&id],
        )
        .unwrap();
        let commit = "b".repeat(40);
        let evidence = json!({
            "status":"verified","build_revision":commit,"build_number":8,"image":"registry.example/app@sha256:fixture",
            "ready":2,"expected":2,"request":"request-id","actor":"operator","action":"check",
            "repository":"team/deploy","provider":"bitbucket","base":"production","base_revision":commit,
            "head":commit,"confirmed":true,"merge_commit":commit,"credential":"hidden reference","log":"hidden log",
        });
        for (index, kind) in [
            "export",
            "merge",
            crate::release_poll::REQUEST_EVENT,
            "release_tracking",
        ]
        .into_iter()
        .enumerate()
        {
            db.execute(
                "INSERT INTO audit (id, change_id, kind, created_at, data) VALUES (?1, ?2, ?3, 'now', ?4)",
                params![index.to_string(), id, kind, evidence.to_string()],
            ).unwrap();
        }
        let input = format!(
            "{}\n{}\n",
            json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
            json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"remediation_get","arguments":{"change_id":id}}
            })
        );
        let mut output = Vec::new();
        run(
            &Connection::Sqlite(&db),
            None,
            input.as_bytes(),
            &mut output,
        )
        .unwrap();
        let response: Value = serde_json::from_str(
            std::str::from_utf8(&output)
                .unwrap()
                .lines()
                .nth(1)
                .unwrap(),
        )
        .unwrap();
        let result = &response["result"]["structuredContent"];
        let timeline = result["timeline"]
            .as_array()
            .expect("sent a remediation timeline");
        assert_eq!(timeline[0]["base_revision"], commit);
        assert_eq!(timeline[1]["merge_commit"], commit);
        assert_eq!(timeline[2]["request"], timeline[3]["request"]);
        assert_eq!(timeline[3]["build_revision"], commit);
        assert_eq!(timeline[3]["build_number"], 8);
        assert_eq!(timeline[3]["ready"], 2);
        assert!(!result.to_string().contains("hidden"));
    }

    #[test]
    fn patch_requires_the_recorded_digest_and_a_verified_state() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let patch_text = "recorded diff";
        let data = json!({"patch": patch_text, "patch_sha256": format!("{:x}", Sha256::digest(patch_text))});
        let id = "a".repeat(24);
        db.execute(
            "INSERT INTO changes VALUES (?1, '', '', 'awaiting_approval', '', 'composer', ?2)",
            params![id, data.to_string()],
        )
        .unwrap();
        assert_eq!(
            patch(&Connection::Sqlite(&db), &id).unwrap()["patch"],
            patch_text
        );
        db.execute("UPDATE changes SET status = 'queued'", [])
            .unwrap();
        assert!(patch(&Connection::Sqlite(&db), &id).is_err());
        db.execute(
            "UPDATE changes SET status = 'approved', data = json_set(data, '$.patch', 'modified')",
            [],
        )
        .unwrap();
        assert!(patch(&Connection::Sqlite(&db), &id).is_err());
    }
}
