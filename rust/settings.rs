use std::collections::HashMap;

use axum::{
    Json,
    extract::Multipart,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use rusqlite::{Connection, Transaction, params};
use serde_json::{Value, json};

use crate::auth;

pub(crate) const POLICY: &str = "settings-policy";
pub(crate) const POLICY_EDIT_CONFLICT: &str = "This policy changed after you opened the editor. Reload to review the saved revision before saving.";
pub(crate) const CURRENT_POLICY: &str =
    "SELECT p.data, (SELECT CASE WHEN h.data=p.data THEN h.revision END FROM approval_policy_history h
     WHERE h.repository_id=p.id ORDER BY h.revision DESC LIMIT 1) FROM approval_policies p WHERE p.id = ";
pub(crate) const STRATEGIES: [&str; 6] = [
    "composer",
    "npm",
    "gomod",
    "docker-base",
    "iac-image",
    "standalone-binary",
];

pub fn policies(db: &Connection, query: &HashMap<String, String>) -> rusqlite::Result<Value> {
    policies_read(&crate::database::read::Connection::Sqlite(db), query).map_err(|error| {
        error
            .downcast::<rusqlite::Error>()
            .map(|error| *error)
            .unwrap_or(rusqlite::Error::InvalidQuery)
    })
}

pub(crate) fn policies_read(
    db: &crate::database::read::Connection<'_>,
    query: &HashMap<String, String>,
) -> crate::database::read::Result<Value> {
    let search = query.get("policy_q").map_or("", |value| value.trim());
    let scope = query.get("policy_scope").map_or("", String::as_str);
    let scope = match scope {
        "default" | "custom" => scope,
        _ => "",
    };
    let page = query
        .get("policy_page")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(1)
        .clamp(1, 100000);
    let pattern = format!(
        "%{}%",
        search
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_")
    );
    let id = (search.len() == 64 && search.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| search.to_ascii_lowercase());
    let mut rows = db.query(
        "SELECT a.id, a.name, p.data, json_extract(a.data, '$.role') FROM assets a LEFT JOIN approval_policies p ON p.id = a.id
         WHERE a.kind = 'repository'
           AND (?1 = '' OR (?1 = 'default' AND p.id IS NULL) OR (?1 = 'custom' AND p.id IS NOT NULL))
           AND CASE WHEN ?2 IS NOT NULL THEN a.id = ?2 ELSE LOWER(a.name) LIKE LOWER(?3) ESCAPE '!' END
         ORDER BY LOWER(a.name), a.id LIMIT 26 OFFSET ?4",
        &[&scope,&id,&pattern,&((page-1)*25)],policy_row)?;
    let next = rows.len() > 25;
    rows.truncate(25);
    let selected = match query.get("repository") {
        Some(id) => db.one(
            "SELECT a.id, a.name, p.data, json_extract(a.data, '$.role'),
                (SELECT CASE WHEN h.data=p.data THEN h.revision END FROM approval_policy_history h
                 WHERE h.repository_id=p.id ORDER BY h.revision DESC LIMIT 1)
             FROM assets a LEFT JOIN approval_policies p ON p.id = a.id
             WHERE a.kind = 'repository' AND a.id = ?1",
            &[id],
            |row| {
                let mut policy = policy_row(row)?;
                let raw: Option<String> = row.get(2)?;
                policy["version"] =
                    json!(crate::approval::policy_version(raw.as_deref(), row.get(4)?));
                Ok(policy)
            },
        )?,
        None => None,
    };
    let history = if let Some(repository) = selected.as_ref().and_then(|row| row["id"].as_str()) {
        db.query(
            "SELECT revision, saved_at, actor, data FROM approval_policy_history
             WHERE repository_id = ?1 ORDER BY revision DESC LIMIT 10",
            &[&repository],
            policy_history_row,
        )?
    } else {
        Vec::new()
    };
    Ok(json!({
        "policy_filters":{"policy_q":search,"policy_scope":scope,"policy_page":page},
        "policy_results":{"rows":rows,"next":next},
        "selected_repository":selected,
        "policy_history":history,
        "rollout_available":false
    }))
}

pub fn policy_token(headers: &HeaderMap) -> Option<String> {
    auth::form_token(headers, POLICY)
}

pub async fn save_policy(
    database: std::path::PathBuf,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let Ok(form) = policy_fields(&mut form).await else {
        return error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let response =
        tokio::task::spawn_blocking(move || update_policy(&database, &headers, form)).await;
    response.unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Policy unavailable."))
}

#[derive(Default)]
pub(crate) struct PolicyForm {
    pub repository: String,
    pub token: String,
    pub strategies: Vec<String>,
    pub independent: bool,
    pub require_plan_authorization: Option<bool>,
    pub version: Option<String>,
}

pub(crate) async fn policy_fields(
    form: &mut Multipart,
) -> Result<PolicyForm, axum::extract::multipart::MultipartError> {
    let mut policy = PolicyForm::default();
    while let Some(field) = form.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        let value = field.text().await?;
        match name.as_str() {
            "repository" => policy.repository = value,
            "_token" => policy.token = value,
            "strategies[]" => policy.strategies.push(value),
            "independent" => {
                policy.independent = matches!(value.as_str(), "on" | "1" | "true" | "yes")
            }
            "require_plan_authorization" => {
                policy.require_plan_authorization =
                    Some(matches!(value.as_str(), "on" | "1" | "true" | "yes"));
            }
            "policy_version" => policy.version = Some(value),
            _ => {}
        }
    }
    Ok(policy)
}

fn update_policy(path: &std::path::Path, headers: &HeaderMap, form: PolicyForm) -> Response {
    use rusqlite::OptionalExtension;
    let repository = form.repository;
    let result = (|| {
        let mut db = crate::database::open(path)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, headers)? else {
            return Ok(error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if principal.role != "admin" {
            return Ok(error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        if !auth::valid_form_token(headers, POLICY, &form.token) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your settings session expired. Reload the page and try again.",
                    "code":"csrf_expired"
                })),
            )
                .into_response());
        }
        let data = match policy_data(
            &form.strategies,
            form.independent,
            form.require_plan_authorization,
        ) {
            Some(data) => data,
            None => {
                return Ok(error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Choose a supported strategy.",
                ));
            }
        };
        if let Some(expected) = &form.version {
            let (raw, revision): (Option<String>, Option<i64>) = tx
                .query_row(&format!("{CURRENT_POLICY}?1"), [&repository], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .optional()?
                .unwrap_or_default();
            if *expected != crate::approval::policy_version(raw.as_deref(), revision) {
                return Ok(error(StatusCode::CONFLICT, POLICY_EDIT_CONFLICT));
            }
        }
        if !store_policy(&tx, &repository, &data, Some(&principal.actor()))? {
            return Ok(error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose a registered repository.",
            ));
        }
        tx.commit()?;
        let query = serde_urlencoded::to_string([("repository", repository)])?;
        Ok(
            Json(json!({"redirect":format!("/settings/policy?{query}#approval-policy-editor")}))
                .into_response(),
        )
    })();
    result.unwrap_or_else(|_: Box<dyn std::error::Error>| {
        error(StatusCode::INTERNAL_SERVER_ERROR, "Policy unavailable.")
    })
}

pub(crate) fn policy_data(
    strategies: &[String],
    independent: bool,
    require_plan_authorization: Option<bool>,
) -> Option<String> {
    strategies
        .iter()
        .all(|strategy| STRATEGIES.contains(&strategy.as_str()))
        .then(|| {
            let mut data = json!({"strategies":strategies,"independent":independent});
            if let Some(required) = require_plan_authorization {
                data["require_plan_authorization"] = json!(required);
            }
            data.to_string()
        })
}

pub(crate) fn store_policy(
    tx: &Transaction<'_>,
    repository: &str,
    data: &str,
    actor: Option<&str>,
) -> rusqlite::Result<bool> {
    use rusqlite::OptionalExtension;
    let Some(stored): Option<String> = tx
        .query_row(
            "INSERT INTO approval_policies (id,data)
         SELECT id,?2 FROM assets WHERE id=?1 AND kind='repository'
         ON CONFLICT(id) DO UPDATE SET data=json_patch(approval_policies.data,excluded.data)
         RETURNING data",
            params![repository, data],
            |row| row.get(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    tx.execute(
        "INSERT INTO approval_policy_history (repository_id, revision, saved_at, actor, data)
         SELECT ?1, COALESCE(MAX(revision), 0) + 1, ?2, ?3, ?4
         FROM approval_policy_history WHERE repository_id = ?1",
        params![
            repository,
            crate::worker::now(),
            actor.unwrap_or_default(),
            stored
        ],
    )?;
    Ok(true)
}

pub(crate) fn store_policy_postgres(
    tx: &mut postgres::Transaction<'_>,
    repository: &str,
    data: &str,
    actor: Option<&str>,
) -> Result<bool, postgres::Error> {
    // The policy upsert locks this repository's policy row through the history insert.
    let Some(stored) = tx.query_opt(
        "INSERT INTO approval_policies (id,data)
         SELECT id,$2 FROM assets WHERE id=$1 AND kind='repository' FOR UPDATE
         ON CONFLICT(id) DO UPDATE SET data=(approval_policies.data::jsonb || excluded.data::jsonb)::text
         RETURNING data",
        &[&repository, &data],
    )? else {
        return Ok(false);
    };
    let stored: String = stored.try_get(0)?;
    tx.execute(
        "INSERT INTO approval_policy_history (repository_id, revision, saved_at, actor, data)
         SELECT $1, COALESCE(MAX(revision), 0) + 1, $2, $3, $4
         FROM approval_policy_history WHERE repository_id = $1",
        &[
            &repository,
            &crate::worker::now(),
            &actor.unwrap_or_default(),
            &stored,
        ],
    )?;
    Ok(true)
}

fn policy_history_row(
    row: &crate::database::read::Row<'_>,
) -> crate::database::read::Result<Value> {
    let revision: i64 = row.get(0)?;
    let saved_at: i64 = row.get(1)?;
    let actor: String = row.get(2)?;
    let data: String = row.get(3)?;
    let data: Value = serde_json::from_str(&data)?;
    Ok(json!({
        "revision":revision,"saved_at":saved_at,"actor":(!actor.is_empty()).then_some(actor),
        "strategies":data["strategies"],"independent":data["independent"],
        "require_plan_authorization":data["require_plan_authorization"],
    }))
}

fn policy_row(row: &crate::database::read::Row<'_>) -> crate::database::read::Result<Value> {
    let id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let stored: Option<String> = row.get(2)?;
    let role: Option<String> = row.get(3)?;
    let policy = stored
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
    Ok(json!({
        "id":id,"name":name,"custom":policy.is_some(),"infrastructure":role.as_deref()==Some("infrastructure"),
        "require_plan_authorization":policy.as_ref().is_some_and(|data|data["require_plan_authorization"]==true),
        "strategies":policy.as_ref().and_then(|data|data.get("strategies")).cloned().unwrap_or_else(||json!([])),
        "independent":policy.as_ref().and_then(|data|data.get("independent")).and_then(Value::as_bool).unwrap_or_default()
    }))
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error":message}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_and_history_share_a_transaction() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute(
            "INSERT INTO assets (id,kind,name,observed_at,data)
             VALUES ('source','repository','Fixture source','today','{}')",
            [],
        )
        .unwrap();
        let original = policy_data(&["composer".into()], false, Some(true)).unwrap();
        let tx = db.transaction().unwrap();
        assert!(store_policy(&tx, "source", &original, Some("administrator")).unwrap());
        tx.commit().unwrap();

        db.execute_batch(
            "CREATE TRIGGER reject_history BEFORE INSERT ON approval_policy_history
             BEGIN SELECT RAISE(ABORT, 'history unavailable'); END;",
        )
        .unwrap();
        let replacement = policy_data(&["npm".into()], true, None).unwrap();
        let tx = db.transaction().unwrap();
        assert!(store_policy(&tx, "source", &replacement, None).is_err());
        drop(tx);

        let data = policies(
            &db,
            &HashMap::from([("repository".into(), "source".into())]),
        )
        .unwrap();
        assert_eq!(
            data["selected_repository"]["strategies"],
            json!(["composer"])
        );
        assert_eq!(data["policy_history"].as_array().unwrap().len(), 1);
        assert_eq!(data["policy_history"][0]["actor"], "administrator");
        db.execute_batch("DROP TRIGGER reject_history").unwrap();
        let tx = db.transaction().unwrap();
        assert!(store_policy(&tx, "source", &replacement, None).unwrap());
        tx.commit().unwrap();
        let data = policies(
            &db,
            &HashMap::from([("repository".into(), "source".into())]),
        )
        .unwrap();
        assert_eq!(data["selected_repository"]["strategies"], json!(["npm"]));
        assert_eq!(
            data["selected_repository"]["require_plan_authorization"],
            true
        );
        assert_eq!(
            data["policy_history"][0]["require_plan_authorization"],
            true
        );
    }
}
