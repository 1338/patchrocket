use axum::{
    Json,
    extract::Multipart,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use crate::{auth, server::api_error};

pub(crate) const KIND: &str = "remediation_assignment";

pub(crate) fn owner_sql(change: &str) -> String {
    format!(
        "(SELECT json_extract(a.data, '$.owner') FROM audit a WHERE a.change_id = {change}
        AND a.kind = '{KIND}' ORDER BY a.id DESC LIMIT 1)"
    )
}

pub(crate) async fn form(mut form: Multipart) -> Result<(String, String), StatusCode> {
    let (mut owner, mut token) = (None, None);
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        let target = match field.name() {
            Some("owner") => &mut owner,
            Some("_token") => &mut token,
            _ => continue,
        };
        *target = Some(field.text().await.map_err(|_| StatusCode::BAD_REQUEST)?);
    }
    owner.zip(token).ok_or(StatusCode::BAD_REQUEST)
}

pub(crate) fn authorize(
    headers: &HeaderMap,
    principal: Option<auth::Principal>,
    id: &str,
    token: &str,
) -> Result<String, StatusCode> {
    let principal = principal.ok_or(StatusCode::UNAUTHORIZED)?;
    if principal.role != "admin"
        || !auth::valid_form_token(headers, &format!("assignment-{id}"), token)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(principal.actor())
}

enum Update {
    Missing,
    InvalidOwner,
    Unchanged,
    Event(Value),
}

fn update(
    current: Option<Option<String>>,
    requested: &str,
    actor: &str,
    lookup: impl FnOnce(&str) -> Result<Option<String>, crate::approval::Error>,
) -> Result<Update, crate::approval::Error> {
    let Some(current) = current else {
        return Ok(Update::Missing);
    };
    let requested = requested.trim();
    let owner = if requested.is_empty() {
        None
    } else {
        if !auth::valid_username(requested) {
            return Ok(Update::InvalidOwner);
        }
        let Some(raw) = lookup(&format!("auth:local:{}", requested.to_ascii_lowercase()))? else {
            return Ok(Update::InvalidOwner);
        };
        let account: Value = serde_json::from_str(&raw)?;
        let username = account["username"]
            .as_str()
            .filter(|name| name.eq_ignore_ascii_case(requested));
        if account["disabled"] == true
            || !matches!(account["role"].as_str(), Some("admin" | "operator"))
            || username.is_none()
        {
            return Ok(Update::InvalidOwner);
        }
        username.map(str::to_owned)
    };
    Ok(if current == owner {
        Update::Unchanged
    } else {
        Update::Event(json!({"actor":actor,"owner":owner,"previous_owner":current}))
    })
}

fn result(
    id: &str,
    update: Update,
    write: impl FnOnce(&str, &str, &str) -> Result<(), crate::approval::Error>,
) -> Result<Response, crate::approval::Error> {
    match update {
        Update::Missing => return Ok(api_error(StatusCode::NOT_FOUND, "Remediation not found.")),
        Update::InvalidOwner => {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Enter the username of an enabled operator or administrator.",
            ));
        }
        Update::Unchanged => {}
        Update::Event(data) => {
            let at = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
            let event_id = format!("{:020}-{}", at.timestamp_micros(), auth::random_hex::<6>()?);
            write(&event_id, &at.to_rfc3339(), &data.to_string())?;
        }
    }
    Ok(Json(json!({"redirect":format!("/remediations/{id}#attempt-summary")})).into_response())
}

pub(crate) fn sqlite(
    tx: &Transaction<'_>,
    id: &str,
    owner: &str,
    actor: &str,
) -> Result<Response, crate::approval::Error> {
    let current = tx
        .query_row(
            &format!(
                "SELECT {} FROM changes WHERE id=?1",
                owner_sql("changes.id")
            ),
            [id],
            |row| row.get(0),
        )
        .optional()?;
    let assignment = update(current, owner, actor, |key| {
        Ok(tx
            .query_row(
                "SELECT data FROM operator_settings WHERE id=?1",
                [key],
                |row| row.get(0),
            )
            .optional()?)
    })?;
    result(id, assignment, |event, at, data| {
        tx.execute(
            "INSERT INTO audit(id,change_id,kind,created_at,data) VALUES (?1,?2,?3,?4,?5)",
            params![event, id, KIND, at, data],
        )?;
        Ok(())
    })
}

pub(crate) fn postgres(
    tx: &mut postgres::Transaction<'_>,
    id: &str,
    owner: &str,
    actor: &str,
) -> Result<Response, crate::approval::Error> {
    // Read the latest assignment after acquiring the lock so concurrent requests serialize.
    if tx
        .query_opt("SELECT id FROM changes WHERE id=$1 FOR UPDATE", &[&id])?
        .is_none()
    {
        return result(id, Update::Missing, |_, _, _| Ok(()));
    }
    let current = tx.query_opt(
        "SELECT data::jsonb->>'owner' FROM audit WHERE change_id=$1 AND kind=$2 ORDER BY id DESC LIMIT 1",
        &[&id,&KIND],
    )?.map(|row| row.try_get(0)).transpose()?.flatten();
    let assignment = update(Some(current), owner, actor, |key| {
        Ok(tx
            .query_opt(
                "SELECT data FROM operator_settings WHERE id=$1 FOR SHARE",
                &[&key],
            )?
            .map(|row| row.try_get(0))
            .transpose()?)
    })?;
    result(id, assignment, |event, at, data| {
        tx.execute(
            "INSERT INTO audit(id,change_id,kind,created_at,data) VALUES ($1,$2,$3,$4,$5)",
            &[&event, &id, &KIND, &at, &data],
        )?;
        Ok(())
    })
}
