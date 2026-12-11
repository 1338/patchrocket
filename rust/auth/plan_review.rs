use axum::{
    Form, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{LocalDatabase, LocalState};
use crate::database::read::Connection as ReadConnection;

pub(crate) const AUTHORIZATION: &str = "infrastructure_plan_authorization";
pub(crate) const REVOCATION_PURPOSE: &str = "infrastructure-plan-revoke";
pub(crate) const REVOCATION_SCOPE: &str = "
    revoked.kind='infrastructure_plan_revoked'
    AND json_extract(revoked.data, '$.repository')=json_extract(audit.data, '$.repository')
    AND json_extract(revoked.data, '$.revision')=json_extract(audit.data, '$.revision')
    AND json_extract(revoked.data, '$.digest')=json_extract(audit.data, '$.digest')
    AND json_extract(revoked.data, '$.binary_digest')=json_extract(audit.data, '$.binary_digest')
    AND json_extract(revoked.data, '$.target')=json_extract(audit.data, '$.target')";

pub(crate) fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 128
        && target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
}

pub(super) fn routes() -> Router<LocalState> {
    Router::new()
        .route("/assets/{id}/plan-review", post(record))
        .route("/settings/audit/revoke-plan-authorization", post(revoke))
}

pub(super) fn purpose(id: &str) -> String {
    format!("infrastructure-plan-review-{id}")
}

#[derive(Deserialize)]
struct Review {
    _token: String,
    digest: String,
    revision: String,
    confirmed: Option<String>,
    authorize: Option<String>,
    binary_digest: Option<String>,
    target: Option<String>,
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

async fn record(
    State(state): State<LocalState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(review): Form<Review>,
) -> Response {
    super::run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(user) = db.principal(&headers)? else {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        };
        if user.role != "admin" || !super::valid_form_token(&headers, &purpose(&id), &review._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        if !crate::server::asset_id(&id)
            || !crate::committed::revision_id(&review.revision)
            || !valid_digest(&review.digest)
            || review.confirmed.as_deref() != Some("yes")
        {
            return Ok(crate::server::api_error(StatusCode::UNPROCESSABLE_ENTITY,
                "Choose a plan and confirm its source revision before recording the review."));
        }
        let mut data = json!({"repository":id,"revision":review.revision,"digest":review.digest});
        let kind = if review.authorize.as_deref() == Some("yes") {
            let Some((binary, target)) = review.binary_digest.as_deref().filter(|value| valid_digest(value))
                .zip(review.target.as_deref().filter(|value| valid_target(value)))
            else {
                return Ok(crate::server::api_error(StatusCode::UNPROCESSABLE_ENTITY,
                    "Choose the saved plan file and supply its pipeline target before authorizing apply."));
            };
            data["binary_digest"] = json!(binary);
            data["target"] = json!(target);
            data["authorized_at_ms"] = json!(crate::worker::now_millis());
            AUTHORIZATION
        } else {
            "infrastructure_plan_review"
        };
        let data = data.to_string();
        let event_id = super::random_hex::<16>()?;
        let actor = user.actor();
        let now = crate::worker::now();
        let inserted = match db {
            LocalDatabase::Sqlite(db) => db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
                 SELECT ?1,?2,?3,?4,?5 FROM assets WHERE id=?6 AND kind='repository'
                   AND json_extract(data,'$.role')='infrastructure' AND json_extract(data,'$.infra_report.revision')=?7",
                rusqlite::params![event_id,kind,actor,now,data,id,review.revision],
            )? > 0,
            LocalDatabase::Postgres(mut db) => db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
                 SELECT $1,$2,$3,$4,$5 FROM assets WHERE id=$6 AND kind='repository'
                   AND data::jsonb->>'role'='infrastructure' AND data::jsonb#>>'{infra_report,revision}'=$7",
                &[&event_id,&kind,&actor,&now,&data,&id,&review.revision],
            )? > 0,
        };
        if !inserted {
            return Ok(crate::server::api_error(StatusCode::CONFLICT,
                "The saved infrastructure scan has changed. Reopen this repository and verify the plan revision."));
        }
        Ok(Redirect::to(&format!("/settings/audit?kind={kind}&target={event_id}")).into_response())
    }).await
}

#[derive(Deserialize)]
struct Revocation {
    _token: String,
    authorization: String,
}

pub(crate) fn existing_revocation(
    db: &ReadConnection<'_>,
    authorization: &str,
) -> Result<Option<String>, super::AuthError> {
    db.one(
        &format!(
            "SELECT revoked.id FROM operational_audit audit JOIN operational_audit revoked
             ON {REVOCATION_SCOPE}
             WHERE audit.id=?
               AND CAST(json_extract(revoked.data, '$.revoked_at_ms') AS BIGINT) >=
                   COALESCE(CAST(json_extract(audit.data, '$.authorized_at_ms') AS BIGINT), audit.created_at*1000)
             ORDER BY CAST(json_extract(revoked.data, '$.revoked_at_ms') AS BIGINT), revoked.id LIMIT 1"
        ),
        &[&authorization],
        |row| row.get(0),
    )
    .map_err(|error| super::AuthError(error.to_string()))
}

pub(crate) fn lock_apply_scope(
    tx: &mut ::postgres::Transaction<'_>,
    repository: &str,
) -> Result<(), ::postgres::Error> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended('plan-revocation:' || $1, 0))",
        &[&repository],
    )?;
    Ok(())
}

async fn revoke(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<Revocation>,
) -> Response {
    super::run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(user) = db.principal(&headers)? else {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        };
        if user.role != "admin" || !super::valid_form_token(&headers, REVOCATION_PURPOSE, &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let authorization = &form.authorization;
        if authorization.len() != 32 || !authorization.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
            return Ok(StatusCode::UNPROCESSABLE_ENTITY.into_response());
        }
        let raw: Option<String> = match &mut db {
            LocalDatabase::Sqlite(db) => {
                use rusqlite::OptionalExtension;
                db.query_row("SELECT data FROM operational_audit WHERE id=?1 AND kind=?2",
                    [authorization.as_str(), AUTHORIZATION], |row| row.get(0)).optional()?
            }
            LocalDatabase::Postgres(db) => db.query_opt(
                "SELECT data FROM operational_audit WHERE id=$1 AND kind=$2",
                &[authorization, &AUTHORIZATION],
            )?.map(|row| row.try_get(0)).transpose()?,
        };
        let Some(raw) = raw else { return Ok(StatusCode::NOT_FOUND.into_response()); };
        let approved: Value = serde_json::from_str(&raw)?;
        let repository = approved["repository"].as_str().filter(|id| crate::server::asset_id(id))
            .ok_or(super::AuthError("The authorization has no valid repository.".into()))?;
        let milliseconds = crate::worker::now_millis();
        let data = json!({"repository":repository,"revision":approved["revision"],"digest":approved["digest"],
            "binary_digest":approved["binary_digest"],"target":approved["target"],
            "authorization":authorization,"revoked_at_ms":milliseconds}).to_string();
        let event = format!("{:x}", Sha256::digest(format!("infrastructure_plan_revoked/{authorization}")));
        let now = milliseconds / 1000;
        let actor = user.actor();
        let receipt = match db {
            LocalDatabase::Sqlite(mut db) => {
                let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                if let Some(previous) = existing_revocation(&ReadConnection::Sqlite(&tx), authorization)? {
                    previous
                } else {
                    tx.execute("INSERT INTO operational_audit(id,kind,actor,created_at,data)
                    VALUES (?1,'infrastructure_plan_revoked',?2,?3,?4) ON CONFLICT(id) DO NOTHING",
                        rusqlite::params![event,actor,now,data])?;
                    tx.commit()?;
                    event
                }
            }
            LocalDatabase::Postgres(mut db) => {
                let mut tx = db.transaction()?;
                lock_apply_scope(&mut tx, repository)?;
                if let Some(previous) = existing_revocation(&ReadConnection::borrowed_generic(&mut tx), authorization)? {
                    previous
                } else {
                    tx.execute("INSERT INTO operational_audit(id,kind,actor,created_at,data)
                    VALUES ($1,'infrastructure_plan_revoked',$2,$3,$4) ON CONFLICT(id) DO NOTHING",
                        &[&event,&actor,&now,&data])?;
                    tx.commit()?;
                    event
                }
            }
        };
        Ok(Redirect::to(&format!("/settings/audit?kind=infrastructure_plan_revoked&target={receipt}")).into_response())
    }).await
}
