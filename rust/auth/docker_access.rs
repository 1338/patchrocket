use super::account::{error, unprocessable};
use super::*;
use crate::database::read::Connection as Read;
use serde::Serialize;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Grant {
    pub(crate) repository: String,
    pub(crate) connection: String,
}

pub(crate) fn scope(account: &Value) -> Option<Vec<Grant>> {
    let value = &account["docker_scope"];
    (!value.is_null()).then(|| parse(value).unwrap_or_default())
}

fn parse(value: &Value) -> Option<Vec<Grant>> {
    let mut grants: Vec<Grant> = serde_json::from_value(value.clone()).ok()?;
    if grants.len() > 25
        || !grants.iter().all(|grant| {
            crate::server::asset_id(&grant.repository)
                && crate::queue::valid_installation(&grant.connection)
        })
    {
        return None;
    }
    grants.sort_unstable();
    grants.dedup();
    Some(grants)
}

pub(super) fn resolve(
    db: &Read<'_>,
    payload: &Value,
    previous: &Value,
    role: &str,
) -> Result<Result<Option<Vec<Grant>>, Response>, AuthError> {
    let saved = scope(previous);
    let Some(value) = payload.get("docker_scope") else {
        return Ok(Ok(saved));
    };
    if let Some(expected) = payload.get("expected_docker_scope") {
        let expected = if expected.is_null() {
            None
        } else if let Some(expected) = parse(expected) {
            Some(expected)
        } else {
            return Ok(Err(unprocessable(
                "Reload this user before changing Docker access.",
            )));
        };
        if expected != saved {
            return Ok(Err(error(
                StatusCode::CONFLICT,
                "Docker access changed. Reload this user before saving.",
            )));
        }
    }
    if value.is_null() {
        return Ok(Ok(None));
    }
    let Some(grants) = parse(value).filter(|_| role == "operator") else {
        return Ok(Err(unprocessable(
            "Choose valid Docker access grants for an Operator.",
        )));
    };
    for grant in &grants {
        if saved.as_ref().is_some_and(|saved| saved.contains(grant)) {
            continue;
        }
        let exists = db
            .one(
                "SELECT a.id FROM assets a JOIN inventory_connections c ON c.id=?
             WHERE a.id=? AND a.kind='repository' AND c.kind='docker'",
                &[&grant.connection, &grant.repository],
                |row| row.get::<_, String>(0),
            )
            .map_err(|error| AuthError(error.to_string()))?
            .is_some();
        if !exists {
            return Ok(Err(unprocessable(
                "Choose a registered repository and Docker host.",
            )));
        }
    }
    Ok(Ok(Some(grants)))
}

fn repository(db: &Read<'_>, change: &str) -> crate::database::read::Result<Option<String>> {
    db.one(
        "SELECT a.id FROM changes c JOIN assets a ON a.id=c.asset_id
         WHERE c.id=? AND a.kind='repository'",
        &[&change],
        |row| row.get(0),
    )
}

pub(crate) const REQUEST_REVOKED: &str = "The requester's Docker authorization changed. Submit a new request from an authorized account.";
pub(crate) const REQUEST_CHECK: &str = "Docker authorization check";

#[derive(Deserialize, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
enum Authority {
    Account { username: String, version: String },
    External,
    Local,
}

pub(crate) struct Request {
    actor: String,
    authority: Authority,
}

impl Request {
    pub(crate) fn dashboard(principal: &Principal) -> Self {
        Self {
            actor: principal.actor(),
            authority: match principal.local_account() {
                Some(username) => Authority::Account {
                    username: username.to_owned(),
                    version: principal.version.clone(),
                },
                None => Authority::External,
            },
        }
    }

    pub(crate) fn local(actor: &str) -> Self {
        Self {
            actor: actor.to_owned(),
            authority: Authority::Local,
        }
    }

    pub(crate) fn record(&self, payload: &mut Value) {
        payload["requested_by"] = json!(self.actor);
        payload["request_authority"] = json!(self.authority);
    }
}

pub(crate) fn request_allowed(
    db: &Read<'_>,
    payload: &Value,
    lock_account: bool,
) -> crate::database::read::Result<bool> {
    let Some(authority) = payload.get("request_authority") else {
        // This actor label could only be set by the CLI in older builds.
        return Ok(payload["requested_by"] == "Local CLI");
    };
    let authority = match serde_json::from_value(authority.clone()) {
        Ok(authority) => authority,
        Err(_) => return Ok(false),
    };
    let Authority::Account { username, version } = authority else {
        return Ok(true);
    };
    let key = format!("auth:local:{username}");
    let query = if lock_account {
        "SELECT data FROM operator_settings WHERE id=? FOR SHARE"
    } else {
        "SELECT data FROM operator_settings WHERE id=?"
    };
    let Some(raw) = db.one(query, &[&key], |row| row.get::<_, String>(0))? else {
        return Ok(false);
    };
    let account: Value = serde_json::from_str(&raw)?;
    match account_role(&account, &version) {
        Some("admin") => Ok(true),
        Some("operator") => scope_allows(
            db,
            scope(&account).as_deref(),
            payload["change_id"].as_str().unwrap_or_default(),
            payload["connection_id"].as_str().unwrap_or_default(),
        ),
        _ => Ok(false),
    }
}

pub(crate) fn allowed(
    db: &Read<'_>,
    principal: &Principal,
    change: &str,
    connection: &str,
) -> crate::database::read::Result<bool> {
    scope_allows(
        db,
        principal
            .docker_scope
            .as_deref()
            .filter(|_| principal.role == "operator"),
        change,
        connection,
    )
}

fn scope_allows(
    db: &Read<'_>,
    scope: Option<&[Grant]>,
    change: &str,
    connection: &str,
) -> crate::database::read::Result<bool> {
    let Some(scope) = scope else {
        return Ok(true);
    };
    if connection.is_empty() {
        return Ok(false);
    }
    Ok(repository(db, change)?.is_some_and(|repository| {
        scope
            .iter()
            .any(|grant| grant.repository == repository && grant.connection == connection)
    }))
}

pub(crate) fn filter_placement(
    db: &Read<'_>,
    principal: &Principal,
    change: &str,
    placement: &mut Value,
) -> crate::database::read::Result<bool> {
    let Some(scope) = principal
        .docker_scope
        .as_ref()
        .filter(|_| principal.role == "operator")
    else {
        return Ok(true);
    };
    let repository = repository(db, change)?;
    placement["require_target"] = json!(true);
    let permits = |connection: &Value| {
        repository.as_ref().is_some_and(|repository| {
            scope
                .iter()
                .any(|grant| &grant.repository == repository && connection == &grant.connection)
        })
    };
    if !permits(&placement["status"]["connection"]) {
        placement["status"] = Value::Null;
    }
    if !permits(&placement["default_target"]) {
        placement["default_target"] = Value::Null;
    }
    let Some(targets) = placement["targets"].as_array_mut() else {
        return Ok(false);
    };
    targets.retain(|host| {
        repository.as_ref().is_some_and(|repository| {
            scope
                .iter()
                .any(|grant| &grant.repository == repository && host["id"] == grant.connection)
        })
    });
    Ok(!targets.is_empty())
}

pub(super) fn labeled_grants(
    db: &Read<'_>,
    account: &Value,
) -> Result<Option<Vec<Value>>, AuthError> {
    scope(account)
        .map(|grants| {
            grants.into_iter().map(|grant| {
        let name = db.one(
            "SELECT name FROM assets WHERE id=? AND kind='repository'",
            &[&grant.repository],
            |row| row.get::<_, String>(0),
        ).map_err(|error| AuthError(error.to_string()))?;
        Ok(json!({"repository":grant.repository,"connection":grant.connection,"name":name}))
    }).collect()
        })
        .transpose()
}

pub(crate) fn audit_summary(event: &Value) -> String {
    if event["docker_scope_changed"] != true {
        return String::new();
    }
    let previous = parse(&event["previous_docker_scope"]).unwrap_or_default();
    let current = scope(event);
    let mut notes = Vec::new();
    match current.as_deref() {
        Some([]) => notes.push("Docker access limited to an empty grant set".to_owned()),
        Some(grants) => notes.extend(grants.iter().map(|grant| {
            format!(
                "Docker grant for repository {} on host {}",
                grant.repository, grant.connection
            )
        })),
        None if event["role"] == "operator" => {
            notes.push("Docker access set to installation-wide".to_owned())
        }
        None => (),
    }
    notes.extend(
        previous
            .iter()
            .filter(|grant| {
                current
                    .as_ref()
                    .is_none_or(|current| !current.contains(grant))
            })
            .map(|grant| {
                format!(
                    "Docker grant removed for repository {} on host {}",
                    grant.repository, grant.connection
                )
            }),
    );
    if notes.is_empty() {
        return " · Docker access updated".to_owned();
    }
    format!(" · {}", notes.join(" · "))
}

pub(super) fn host_options(db: &Read<'_>) -> Result<Vec<Value>, AuthError> {
    db.query(
        "SELECT id,name FROM inventory_connections WHERE kind='docker' ORDER BY lower(name),id",
        &[],
        |row| Ok(json!({"id":row.get::<_, String>(0)?,"name":row.get::<_, String>(1)?})),
    )
    .map_err(|error| AuthError(error.to_string()))
}
