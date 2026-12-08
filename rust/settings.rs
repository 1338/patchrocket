use std::collections::HashMap;

use axum::{
    Json,
    extract::Multipart,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::auth;

pub(crate) const POLICY: &str = "settings-policy";
pub(crate) const STRATEGIES: [&str; 5] = [
    "composer",
    "npm",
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
        "SELECT a.id, a.name, p.data FROM assets a LEFT JOIN approval_policies p ON p.id = a.id
         WHERE a.kind = 'repository'
           AND (?1 = '' OR (?1 = 'default' AND p.id IS NULL) OR (?1 = 'custom' AND p.id IS NOT NULL))
           AND CASE WHEN ?2 IS NOT NULL THEN a.id = ?2 ELSE LOWER(a.name) LIKE LOWER(?3) ESCAPE '!' END
         ORDER BY LOWER(a.name), a.id LIMIT 26 OFFSET ?4",
        &[&scope,&id,&pattern,&((page-1)*25)],policy_row)?;
    let next = rows.len() > 25;
    rows.truncate(25);
    let selected = match query.get("repository") {
        Some(id) => db.one(
            "SELECT a.id, a.name, p.data FROM assets a LEFT JOIN approval_policies p ON p.id = a.id
             WHERE a.kind = 'repository' AND a.id = ?1",
            &[id],
            policy_row,
        )?,
        None => None,
    };
    Ok(json!({
        "policy_filters":{"policy_q":search,"policy_scope":scope,"policy_page":page},
        "policy_results":{"rows":rows,"next":next},
        "selected_repository":selected,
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
    let Ok((repository, token, strategies, independent)) = policy_fields(&mut form).await else {
        return error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let response = tokio::task::spawn_blocking(move || {
        update_policy(
            &database,
            &headers,
            repository,
            &token,
            &strategies,
            independent,
        )
    })
    .await;
    response.unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Policy unavailable."))
}

pub(crate) async fn policy_fields(
    form: &mut Multipart,
) -> Result<(String, String, Vec<String>, bool), axum::extract::multipart::MultipartError> {
    let (mut repository, mut token, mut strategies, mut independent) =
        (String::new(), String::new(), Vec::new(), false);
    while let Some(field) = form.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        let value = field.text().await?;
        match name.as_str() {
            "repository" => repository = value,
            "_token" => token = value,
            "strategies[]" => strategies.push(value),
            "independent" => independent = matches!(value.as_str(), "on" | "1" | "true" | "yes"),
            _ => {}
        }
    }
    Ok((repository, token, strategies, independent))
}

fn update_policy(
    path: &std::path::Path,
    headers: &HeaderMap,
    repository: String,
    token: &str,
    strategies: &[String],
    independent: bool,
) -> Response {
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
        if !auth::valid_form_token(headers, POLICY, token) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your settings session expired. Reload the page and try again.",
                    "code":"csrf_expired"
                })),
            )
                .into_response());
        }
        let data = match policy_data(strategies, independent) {
            Some(data) => data,
            None => {
                return Ok(error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Choose a supported strategy.",
                ));
            }
        };
        if !store_policy(&tx, &repository, &data)? {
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

pub(crate) fn policy_data(strategies: &[String], independent: bool) -> Option<String> {
    strategies
        .iter()
        .all(|strategy| STRATEGIES.contains(&strategy.as_str()))
        .then(|| json!({"strategies":strategies,"independent":independent}).to_string())
}

pub(crate) fn store_policy(
    db: &Connection,
    repository: &str,
    data: &str,
) -> rusqlite::Result<bool> {
    Ok(db.execute(
        "INSERT INTO approval_policies (id,data)
         SELECT id,?2 FROM assets WHERE id=?1 AND kind='repository'
         ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        params![repository, data],
    )? == 1)
}

pub(crate) fn store_policy_postgres(
    db: &mut impl postgres::GenericClient,
    repository: &str,
    data: &str,
) -> Result<bool, postgres::Error> {
    Ok(db.execute(
        "INSERT INTO approval_policies (id,data)
         SELECT id,$2 FROM assets WHERE id=$1 AND kind='repository'
         ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        &[&repository, &data],
    )? == 1)
}

fn policy_row(row: &crate::database::read::Row<'_>) -> crate::database::read::Result<Value> {
    let id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let stored: Option<String> = row.get(2)?;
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
        "id":id,"name":name,"custom":policy.is_some(),
        "strategies":policy.as_ref().and_then(|data|data.get("strategies")).cloned().unwrap_or_else(||json!([])),
        "independent":policy.as_ref().and_then(|data|data.get("independent")).and_then(Value::as_bool).unwrap_or_default()
    }))
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error":message}))).into_response()
}
