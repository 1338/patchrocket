use ::postgres::{Client, GenericClient};
use axum::http::HeaderMap;
use serde_json::Value;

use super::{
    AuthError, BOOTSTRAP, Principal, SESSION, account, cookie, digest, logout_token, now,
    random_hex, setup_state_matches, valid_username, verified_version,
};
use crate::database::postgresql;

impl From<::postgres::Error> for AuthError {
    fn from(_: ::postgres::Error) -> Self {
        Self("The PostgreSQL authentication store is unavailable.".to_owned())
    }
}

pub(super) fn connect(dsn: &str) -> Result<Client, AuthError> {
    let mut db = postgresql::connect(dsn).map_err(|error| AuthError(error.to_string()))?;
    db.batch_execute("SET lock_timeout='10s'; SET statement_timeout='15s'")?;
    Ok(db)
}

pub(super) fn read_setting(
    db: &mut impl GenericClient,
    key: &str,
) -> Result<Option<Value>, AuthError> {
    let raw = db
        .query_opt("SELECT data FROM operator_settings WHERE id=$1", &[&key])?
        .map(|row| row.try_get::<_, String>(0))
        .transpose()?;
    Ok(raw.as_deref().map(serde_json::from_str).transpose()?)
}

pub(super) fn principal(
    db: &mut impl GenericClient,
    headers: &HeaderMap,
) -> Result<Option<Principal>, AuthError> {
    let Some(token) = cookie(headers, SESSION).filter(|_| super::dashboard_host(headers)) else {
        return Ok(None);
    };
    let id = digest(token);
    let at = now();
    let Some(row)=db.query_opt(
        "SELECT s.username,s.version,s.active_at,s.verified_at,a.data
          FROM rust_dashboard_sessions s JOIN operator_settings a ON a.id='auth:local:' || s.username
          WHERE s.id=$1 AND s.created_at>$2 AND s.active_at>$3",
        &[&id,&(at-43200),&(at-3600)],
    )? else {return super::oauth::postgres_principal(db, token)};
    let account: Value = serde_json::from_str(row.try_get(4)?)?;
    let version: String = row.try_get(1)?;
    let Some(role) = super::account_role(&account, &version) else {
        return Ok(None);
    };
    let active: i64 = row.try_get(2)?;
    if at - active >= 60 {
        db.execute(
            "UPDATE rust_dashboard_sessions SET active_at=$1 WHERE id=$2 AND active_at<$1",
            &[&at, &id],
        )?;
    }
    Ok(Some(Principal {
        username: row.try_get(0)?,
        role: role.to_owned(),
        logout_token: logout_token(token),
        version,
        verified_at: row.try_get(3)?,
        external: None,
        audit_grant: super::AuditGrant::from_account(&account),
        docker_scope: super::docker_access::scope(&account),
    }))
}

pub(super) fn create_account(
    db: &mut Client,
    username: &str,
    password: &str,
    code: &str,
) -> Result<Result<String, &'static str>, AuthError> {
    if let Some(reason) = super::setup_input_problem(username, password) {
        return Ok(Err(reason));
    }
    let invalid = super::INVALID_SETUP_CODE;
    let state = read_setting(db, BOOTSTRAP)?.unwrap_or(Value::Null);
    if !setup_state_matches(&state, code) {
        return Ok(Err(invalid));
    }
    let hash = account::password_hash(password)?;
    let version = random_hex::<16>()?;
    let mut tx = db.transaction()?;
    let raw: String = tx
        .query_one(
            "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
            &[&BOOTSTRAP],
        )?
        .try_get(0)?;
    let state: Value = serde_json::from_str(&raw)?;
    if !setup_state_matches(&state, code) {
        return Ok(Err(invalid));
    }
    let record = super::bootstrap_account(username, &hash, &version);
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,$2)",
        &[&format!("auth:local:{username}"), &record],
    )?;
    tx.execute(
        "UPDATE operator_settings SET data=$1 WHERE id=$2",
        &[&r#"{"initialized":true}"#, &BOOTSTRAP],
    )?;
    let session = start_session(&mut tx, username, &version)?;
    account::postgres_account::audit(
        &mut tx,
        "setup.claimed",
        serde_json::json!({
            "actor":username,"account":username
        }),
    )?;
    tx.commit()?;
    Ok(Ok(session))
}

pub(super) fn login(
    db: &mut Client,
    username: &str,
    password: &str,
) -> Result<Option<String>, AuthError> {
    if password.len() > 72 || password.contains('\0') {
        return Ok(None);
    }
    let account = if valid_username(username) {
        read_setting(db, &format!("auth:local:{username}"))?.unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let Some(version) = verified_version(&account, password) else {
        return Ok(None);
    };
    let mut tx = db.transaction()?;
    let session = start_session(&mut tx, username, version)?;
    tx.commit()?;
    Ok(Some(session))
}

pub(super) fn start_session(
    db: &mut impl GenericClient,
    username: &str,
    version: &str,
) -> Result<String, AuthError> {
    let token = random_hex::<32>()?;
    let at = now();
    db.execute(
        "DELETE FROM rust_dashboard_sessions WHERE created_at<=$1 OR active_at<=$2",
        &[&(at - 43200), &(at - 3600)],
    )?;
    db.execute("INSERT INTO rust_dashboard_sessions(id,username,version,created_at,active_at,verified_at) VALUES ($1,$2,$3,$4,$4,$4)",
        &[&digest(&token),&username,&version,&at])?;
    Ok(token)
}

pub(super) fn rate_limit(db: &mut Client) -> Result<bool, AuthError> {
    let at = now();
    let key = digest("127.0.0.1");
    let row=db.query_one("INSERT INTO dashboard_auth_attempts(id,attempts,expires_at) VALUES ($1,1,$2::bigint)
        ON CONFLICT(id) DO UPDATE SET attempts=CASE WHEN dashboard_auth_attempts.expires_at <= $3::bigint THEN 1
            ELSE least(dashboard_auth_attempts.attempts+1,10) END,
        expires_at=CASE WHEN dashboard_auth_attempts.expires_at <= $3::bigint THEN excluded.expires_at ELSE dashboard_auth_attempts.expires_at END
        RETURNING CAST(attempts AS bigint)",&[&key,&(at+300),&at])?;
    Ok(row.try_get::<_, i64>(0)? < 10)
}

pub(super) fn logout(db: &mut Client, token: &str) -> Result<(), AuthError> {
    let mut tx = db.transaction()?;
    let id = digest(token);
    tx.execute("DELETE FROM rust_dashboard_sessions WHERE id=$1", &[&id])?;
    tx.execute("DELETE FROM rust_oidc_sessions WHERE id=$1", &[&id])?;
    tx.commit()?;
    Ok(())
}
