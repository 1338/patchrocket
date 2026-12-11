use super::*;
use crate::{
    cluster_settings, delivery_discovery::adoption, docker_inventory, jenkins_settings,
    kubernetes::discovery::check, linux_hosts, postgres_worker, registry_settings,
    release_settings,
};
use postgres::Transaction;

pub(super) fn definitions() -> Vec<Value> {
    let id =
        |size| json!({"type":"string","pattern":"^[a-f0-9]+$","minLength":size,"maxLength":size});
    let text = |maximum| json!({"type":"string","maxLength":maximum});
    let choice = |values: &[&str]| json!({"type":"string","enum":values});
    let number = |minimum, maximum| json!({"type":"integer","minimum":minimum,"maximum":maximum});
    let object = |props, required: &[&str]| json!({"type":"object","properties":props,"required":required,"additionalProperties":false});
    let tool = |name, description, properties, required: &[&str], destructive| {
        let mut result = definition(name, description, properties, required);
        result["annotations"] = json!({"readOnlyHint":false,"destructiveHint":destructive});
        result
    };
    let credential = text(1057);
    let pk = id(32);
    let mut access = json!({
        "target":text(1024),"credential":credential,"subdirectory":text(500),"branch":text(101),
        "credential_mode":choice(&["managed","worker"]),"namespace_mode":choice(&["all","selected"]),
        "namespaces":{"type":"array","maxItems":20,"items":text(63)}
    });
    let properties = access.as_object_mut().expect("access schema");
    properties.insert("kind".into(), choice(&["repository", "cluster"]));
    let check_properties = access.clone();
    access
        .as_object_mut()
        .expect("access schema")
        .remove("kind");
    let settings = merge(access, json!({
        "name":text(120),"canonical_url":text(1024),"role":choice(&["application","infrastructure"]),
        "infra_context":text(253),"editable":text(2000),"interval":number(0,43200),"platform":text(64),
        "repository":id(64),"context":text(256),"port":number(1,65535),"registries":text(2000),"host_asset":id(64),
        "docker_inventory":{"type":"boolean"},"docker_sudo":{"type":"boolean"},"package_updates":{"type":"boolean"}
    }).as_object().expect("settings schema").clone());
    let tracker = object(
        json!({
            "jenkins_job":text(1024),"bitbucket_credential":credential,"jenkins_credential":credential,
            "registry_credential":credential,"infra_connection":pk,"infra_branch":text(101),"infra_file":text(1024),
            "application":text(253),"namespace":text(63),"cluster_connection":pk,"deployment":text(253),
            "container":text(63),"scheduled":{"type":"boolean"}
        }),
        &[],
    );
    vec![
        tool(
            "connection_test",
            "Queue a Rust worker check of repository access or Kubernetes permissions for the proposed scope.",
            check_properties,
            &["kind", "target"],
            false,
        ),
        tool(
            "connection_save",
            "Save a native connection. Changed repository and Kubernetes access require a passing check of the same settings.",
            json!({"kind":choice(&["repository","cluster","registry","docker","vm"]),"connection_id":pk,"check_id":pk,
                "settings":object(settings,&["name","target"])}),
            &["kind", "settings"],
            true,
        ),
        tool(
            "jenkins_configure",
            "Save a Jenkins server with a managed credential reference.",
            json!({"server":text(1024),"credential":credential}),
            &["server", "credential"],
            true,
        ),
        tool(
            "registry_configure",
            "Set the managed pull credential reference for a registry host.",
            json!({"host":text(253),"credential":credential}),
            &["host", "credential"],
            true,
        ),
        tool(
            "argocd_configure",
            "Configure the Argo CD namespace and optional credential for a saved Kubernetes connection.",
            json!({"connection_id":pk,"namespace":text(63),"credential":credential}),
            &["connection_id", "namespace"],
            true,
        ),
        tool(
            "deployment_tracking_configure",
            "Save release tracking inputs for the verified image remediation.",
            json!({"change_id":id(24),"settings_version":id(64),"settings":tracker}),
            &["change_id", "settings"],
            true,
        ),
    ]
}

pub(super) fn execute(
    read: &Connection<'_>,
    store: &mut Store,
    name: &str,
    args: &Value,
) -> ToolResult {
    if name == "deployment_tracking_configure" {
        return tracker_configure(read, store, args);
    }
    if name == "jenkins_configure" {
        let endpoint = arg(args, "server").trim();
        let reference = arg(args, "credential").trim();
        let invalid =
            |_| ToolError("Choose a Jenkins base URL and a managed credential reference.");
        match store {
            Store::Sqlite(db) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                jenkins_settings::update_sqlite(&tx, endpoint, reference, false, ACTOR)
                    .map_err(invalid)?;
                tx.commit()?;
            }
            Store::Postgres(db) => {
                let mut tx = db.transaction()?;
                jenkins_settings::update_postgres(&mut tx, endpoint, reference, false, ACTOR)
                    .map_err(invalid)?;
                tx.commit()?;
            }
        }
        return Ok(json!({"status":"saved"}));
    }
    let mut tx = match store {
        Store::Sqlite(db) => {
            ConfigTransaction::Sqlite(db.transaction_with_behavior(TransactionBehavior::Immediate)?)
        }
        Store::Postgres(db) => ConfigTransaction::Postgres(db.transaction()?),
    };
    match name {
        "connection_test" => {
            let action = arg(args, "kind");
            allow_access_fields(action, args)?;
            let settings = check::access_selection(action, args)
                .map_err(|_| ToolError("Enter valid access settings and a supported scope."))?;
            let id = match &mut tx {
                ConfigTransaction::Sqlite(tx) => {
                    check::enqueue_sqlite(tx, action, settings, check::MCP_ACTOR, None, None)?
                }
                ConfigTransaction::Postgres(tx) => {
                    check::enqueue_selection(tx, action, settings, check::MCP_ACTOR, None, None)?
                }
            };
            tx.commit()?;
            Ok(json!({"check_id":id,"status":"queued"}))
        }
        "connection_save" => {
            let id = connection_save(&mut tx, args)?;
            tx.commit()?;
            read.one(
                "SELECT id,kind,name,data FROM inventory_connections WHERE id=?",
                &[&id],
                connection_row,
            )?
            .ok_or_else(|| ToolError("The saved connection is unavailable.").into())
        }
        "registry_configure" => {
            let host = arg(args, "host").trim();
            let reference = arg(args, "credential").trim();
            let result = match &mut tx {
                ConfigTransaction::Sqlite(tx) => registry_settings::update_credential_sqlite(
                    tx,
                    host,
                    reference,
                    false,
                    check::MCP_ACTOR,
                ),
                ConfigTransaction::Postgres(tx) => registry_settings::update_credential(
                    tx,
                    host,
                    reference,
                    false,
                    check::MCP_ACTOR,
                ),
            };
            result.map_err(|_| {
                ToolError("Choose a registry hostname with TLS and a managed credential reference.")
            })?;
            let response = match &tx {
                ConfigTransaction::Sqlite(_) => json!({"status":"saved"}),
                ConfigTransaction::Postgres(_) => json!({"saved":true}),
            };
            tx.commit()?;
            Ok(response)
        }
        "argocd_configure" => {
            let reference = arg(args, "credential").trim();
            let id = arg(args, "connection_id");
            let namespace = arg(args, "namespace").trim();
            match &mut tx {
                ConfigTransaction::Sqlite(tx) => adoption::argo_sqlite(tx, id, namespace, reference, true),
                ConfigTransaction::Postgres(tx) => adoption::argo(tx, id, namespace, reference, true),
            }.map_err(|_| ToolError("Choose a saved Kubernetes connection, a valid namespace and an optional managed credential."))?;
            tx.commit()?;
            Ok(json!({"saved":true,"connection_id":id}))
        }
        _ => Err(ToolError("Unknown tool.").into()),
    }
}

fn allow_access_fields(kind: &str, args: &Value) -> Result<(), Failure> {
    let disallowed: &[&str] = if kind == "repository" {
        &["credential_mode", "namespace_mode", "namespaces"]
    } else {
        &["subdirectory", "branch"]
    };
    if disallowed.iter().any(|name| args.get(name).is_some()) {
        return Err(ToolError(
            "The requested access settings do not apply to this connection type.",
        )
        .into());
    }
    Ok(())
}

enum ConfigTransaction<'a> {
    Sqlite(rusqlite::Transaction<'a>),
    Postgres(Transaction<'a>),
}

impl ConfigTransaction<'_> {
    fn commit(self) -> Result<(), Failure> {
        match self {
            Self::Sqlite(tx) => tx.commit()?,
            Self::Postgres(tx) => tx.commit()?,
        }
        Ok(())
    }
}

fn connection_save(tx: &mut ConfigTransaction<'_>, args: &Value) -> Result<String, Failure> {
    let kind = arg(args, "kind");
    let id = arg(args, "connection_id");
    let settings = args["settings"].as_object().expect("validated settings");
    let allowed: &[&str] = match kind {
        "repository" => &[
            "credential",
            "subdirectory",
            "branch",
            "canonical_url",
            "role",
            "infra_context",
            "editable",
            "interval",
        ],
        "cluster" => &[
            "credential",
            "credential_mode",
            "namespace_mode",
            "namespaces",
            "repository",
            "registries",
            "platform",
            "interval",
            "host_asset",
        ],
        "docker" => &["context", "repository"],
        "registry" => &["credential", "platform", "repository", "interval"],
        "vm" => &[
            "credential",
            "port",
            "interval",
            "docker_inventory",
            "docker_sudo",
            "package_updates",
        ],
        _ => return Err(ToolError("Unsupported connection type.").into()),
    };
    if settings
        .keys()
        .any(|key| !matches!(key.as_str(), "name" | "target") && !allowed.contains(&key.as_str()))
    {
        return Err(
            ToolError("The supplied setting does not apply to this connection type.").into(),
        );
    }

    let previous: Option<Value> = if id.is_empty() {
        None
    } else {
        use rusqlite::OptionalExtension;
        let raw: Option<String> = match tx {
            ConfigTransaction::Sqlite(tx) => tx
                .query_row(
                    "SELECT data FROM inventory_connections WHERE id=?1 AND kind=?2",
                    [id, kind],
                    |row| row.get(0),
                )
                .optional()?,
            ConfigTransaction::Postgres(tx) => tx
                .query_opt(
                    "SELECT data FROM inventory_connections WHERE id=$1 AND kind=$2 FOR UPDATE",
                    &[&id, &kind],
                )?
                .map(|row| row.try_get(0))
                .transpose()?,
        };
        let raw = raw.ok_or(ToolError(
            "Choose a saved connection of the requested type.",
        ))?;
        Some(serde_json::from_str(&raw)?)
    };
    let mut fields = previous.clone().unwrap_or_else(|| json!({}));
    fields = merge(fields, settings.clone());
    if matches!(kind, "repository" | "cluster") {
        let selection = check::access_selection(kind, &fields)
            .map_err(|_| ToolError("Enter valid access settings and a supported scope."))?;
        let same_access = previous
            .as_ref()
            .and_then(|saved| check::access_selection(kind, saved).ok())
            .is_some_and(|saved| saved == selection);
        if !same_access {
            let check_id = arg(args, "check_id");
            let matches = match tx {
                ConfigTransaction::Sqlite(tx) => {
                    check::matching_sqlite_check(tx, check_id, kind, &selection)?
                }
                ConfigTransaction::Postgres(tx) => {
                    check::matching_check(tx, check_id, kind, &selection)?
                }
            };
            if !matches {
                return Err(ToolError(
                    "Run a passing worker check of these exact access settings before saving.",
                )
                .into());
            }
        }
        fields = merge(
            fields,
            selection
                .as_object()
                .expect("checked access settings")
                .clone(),
        );
    }
    save_form(tx, id, kind, &fields).map_err(|_| {
        ToolError("The connection could not be saved. Check its target, scope, and configuration.")
            .into()
    })
}

fn save_form(
    tx: &mut ConfigTransaction<'_>,
    id: &str,
    kind: &str,
    fields: &Value,
) -> Result<String, Failure> {
    let get = |key| arg(fields, key).trim().to_owned();
    let interval = fields["interval"].as_i64().unwrap_or_default().to_string();
    let optional = |key: &str| fields[key].as_str().map(str::to_owned);
    let enabled = |key: &str| {
        if truthy(&fields[key]) {
            "1".to_owned()
        } else {
            String::new()
        }
    };
    let name = get("name");
    let target = get("target");
    let credential = get("credential");
    let id = id.to_owned();
    let action = "save".to_owned();
    match kind {
        "repository" => {
            let (_, id) = match tx {
                ConfigTransaction::Sqlite(tx) => crate::connections::save_repository(
                    tx,
                    crate::connections::Input {
                        id,
                        name,
                        path: target,
                        credential: Some(credential),
                        action,
                        interval: Some(interval),
                        subdirectory: Some(get("subdirectory")),
                        role: optional("role"),
                        canonical_url: optional("canonical_url"),
                        branch: optional("branch"),
                        infra_context: optional("infra_context"),
                        editable: optional("editable"),
                        ..Default::default()
                    },
                    check::MCP_ACTOR,
                )?,
                ConfigTransaction::Postgres(tx) => postgres_worker::save_setting(
                    tx,
                    &postgres_worker::Form {
                        id,
                        name,
                        path: target,
                        credential,
                        action,
                        interval,
                        subdirectory: get("subdirectory"),
                        role: optional("role"),
                        canonical_url: optional("canonical_url"),
                        branch: optional("branch"),
                        infra_context: optional("infra_context"),
                        editable: optional("editable"),
                        ..Default::default()
                    },
                    check::MCP_ACTOR,
                )?,
            };
            id.ok_or_else(|| ToolError("Invalid repository settings.").into())
        }
        "cluster" => {
            let form = cluster_settings::Form {
                id,
                name,
                target,
                credential,
                action,
                namespaces: fields["namespaces"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(","),
                mode: get("namespace_mode"),
                credential_mode: get("credential_mode"),
                repository: optional("repository"),
                registries: optional("registries"),
                platform: optional("platform"),
                interval: Some(interval),
                host_asset: optional("host_asset"),
                ..Default::default()
            };
            match tx {
                ConfigTransaction::Sqlite(tx) => cluster_settings::save_sqlite(tx, &form),
                ConfigTransaction::Postgres(tx) => cluster_settings::save_postgres(tx, &form),
            }
        }
        "registry" => {
            let form = registry_settings::Form {
                id,
                name,
                target,
                credential,
                action,
                interval,
                platform: fields["platform"].as_str().unwrap_or("linux/amd64").into(),
                repository: get("repository"),
                ..Default::default()
            };
            match tx {
                ConfigTransaction::Sqlite(tx) => registry_settings::save_sqlite(tx, &form),
                ConfigTransaction::Postgres(tx) => registry_settings::save_postgres(tx, &form),
            }
        }
        "docker" => {
            let form = docker_inventory::Form {
                id,
                name,
                target,
                action,
                context: get("context"),
                repository: get("repository"),
                ..Default::default()
            };
            match tx {
                ConfigTransaction::Sqlite(tx) => docker_inventory::save_sqlite(tx, &form),
                ConfigTransaction::Postgres(tx) => docker_inventory::save(tx, &form),
            }
        }
        "vm" => {
            let form = linux_hosts::Form {
                id,
                name,
                target,
                credential,
                action,
                interval,
                port: fields["port"]
                    .as_u64()
                    .map(|number| number.to_string())
                    .unwrap_or_else(|| get("port")),
                package_updates: enabled("package_updates"),
                docker_inventory: Some(enabled("docker_inventory")),
                docker_sudo: Some(enabled("docker_sudo")),
                ..Default::default()
            };
            match tx {
                ConfigTransaction::Sqlite(tx) => linux_hosts::save_sqlite(tx, &form, "discover"),
                ConfigTransaction::Postgres(tx) => linux_hosts::save(tx, &form),
            }
        }
        _ => Err(ToolError("Unsupported connection type.").into()),
    }
}

fn tracker_configure(read: &Connection<'_>, store: &mut Store, args: &Value) -> ToolResult {
    let id = arg(args, "change_id");
    let changed = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row = Connection::Sqlite(&tx).one(
                "SELECT json_extract(data, '$.settings'),next_at FROM release_tracking WHERE id=?",
                &[&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let form = tracking_form(id, args, row)?;
            let changed = release_settings::save_sqlite(&tx, &form, ACTOR)?;
            tx.commit()?;
            changed
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            tx.query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?;
            let row = tx.query_opt("SELECT CAST(data AS json)#>>'{settings}',next_at FROM release_tracking WHERE id=$1 FOR UPDATE", &[&id])?
                .map(|r| Ok::<_, postgres::Error>((r.try_get(0)?, r.try_get(1)?)))
                .transpose()?;
            let form = tracking_form(id, args, row)?;
            let changed = release_settings::save_postgres(&mut tx, &form, ACTOR)?;
            tx.commit()?;
            changed
        }
    };
    let mut result = remediation(read, id)?;
    result["settings_changed"] = json!(changed);
    Ok(result)
}

fn tracking_form(
    id: &str,
    args: &Value,
    current: Option<(Option<String>, i64)>,
) -> Result<release_settings::Form, Failure> {
    let (previous, next) = current.unwrap_or_default();
    let expected = args["settings_version"].as_str();
    if expected != Some(tracking_settings_version(previous.as_deref()).as_str())
        && (previous.is_some() || expected.is_some())
    {
        return Err(ToolError("The release tracker settings changed. Read the current settings version and try again.").into());
    }
    let mut fields: Value = previous
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    fields = merge(
        fields,
        args["settings"]
            .as_object()
            .expect("validated tracker settings")
            .clone(),
    );
    fields["change"] = json!(id);
    fields["_token"] = json!("");
    if fields["scheduled"].is_null() {
        fields["scheduled"] = json!(next > 0);
    }
    if fields["infra_branch"].is_null() {
        fields["infra_branch"] = json!("main");
    }
    serde_json::from_value(fields).map_err(|_| {
        ToolError("Supply the required Bitbucket credential reference and Jenkins job URL.").into()
    })
}
