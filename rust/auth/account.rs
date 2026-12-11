pub(super) mod postgres_account;

use crate::auth::docker_access;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use rusqlite::{Connection, TransactionBehavior, named_params, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    AuditGrant, AuthError, AuthState, Principal, SESSION, constant_eq, cookie, digest, now, open,
    principal, random_hex, rate_limit, read_setting, run_auth, set_cookie, start_session,
    valid_username,
};

pub(super) const ACCOUNT_CHANGED: &str = "The signed-in account changed. Sign out in a separate tab and sign back in to the account shown on this form before retrying.";

const MAX_AUDIT_REPOSITORIES: usize = 25;

fn audit_repository_ids(value: &Value) -> Option<Vec<String>> {
    let rows = value
        .as_array()
        .filter(|rows| rows.len() <= MAX_AUDIT_REPOSITORIES)?;
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        ids.push(
            row.as_str()
                .filter(|id| crate::server::asset_id(id))?
                .to_owned(),
        );
    }
    ids.sort_unstable();
    ids.dedup();
    Some(ids)
}

fn resolve_audit_grant(
    db: &crate::database::read::Connection<'_>,
    payload: &Value,
    previous: &Value,
    role: &str,
) -> Result<Result<AuditGrant, Response>, AuthError> {
    let saved = AuditGrant::from_account(previous);
    let conflict = || {
        error(
            StatusCode::CONFLICT,
            "Audit access changed. Reload this user before saving.",
        )
    };
    if payload["expected_audit_read"]
        .as_bool()
        .is_some_and(|expected| expected != saved.all)
    {
        return Ok(Err(conflict()));
    }
    for field in [
        "audit_independent_verification",
        "expected_audit_independent_verification",
    ] {
        if !payload[field].is_null() && !payload[field].is_boolean() {
            return Ok(Err(unprocessable(
                "Choose whether to grant independent verification access.",
            )));
        }
    }
    let expected_verification = payload["expected_audit_independent_verification"].as_bool();
    if expected_verification.is_some_and(|expected| expected != saved.independent_verification) {
        return Ok(Err(conflict()));
    }
    let requested_verification = payload["audit_independent_verification"].as_bool();
    let expected = &payload["expected_audit_repositories"];
    if !expected.is_null() {
        let Some(expected) = audit_repository_ids(expected) else {
            return Ok(Err(unprocessable(
                "Reload this user before changing audit access.",
            )));
        };
        if expected != saved.repositories {
            return Ok(Err(conflict()));
        }
    }
    let requested = &payload["audit_repositories"];
    let repositories = if requested.is_null() {
        saved.repositories.clone()
    } else {
        let Some(ids) = audit_repository_ids(requested) else {
            return Ok(Err(unprocessable(
                "Choose up to 25 registered repositories for audit access.",
            )));
        };
        ids
    };
    let all = payload["audit_read"].as_bool().unwrap_or(saved.all);
    if requested_verification == Some(true) && (role != "viewer" || all || repositories.is_empty())
    {
        return Ok(Err(unprocessable(
            "Select repository audit coverage to grant independent verification access.",
        )));
    }
    if role != "viewer" {
        if payload["audit_read"] == true || !requested.is_null() && !repositories.is_empty() {
            return Ok(Err(unprocessable(
                "Read-only audit access can be granted to a Viewer.",
            )));
        }
        return Ok(Ok(AuditGrant::default()));
    }
    if all && !repositories.is_empty() {
        return Ok(Err(unprocessable(
            "Choose all repositories or select individual repositories.",
        )));
    }
    if expected.is_null() && !saved.repositories.is_empty() && repositories != saved.repositories {
        return Ok(Err(conflict()));
    }
    for id in repositories
        .iter()
        .filter(|id| !saved.repositories.contains(id))
    {
        let exists = db
            .one(
                "SELECT id FROM assets WHERE id=? AND kind='repository'",
                &[id],
                |row| row.get::<_, String>(0),
            )
            .map_err(|error| AuthError(error.to_string()))?;
        if exists.is_none() {
            return Ok(Err(unprocessable(
                "Choose registered repository assets for audit access.",
            )));
        }
    }
    let independent_verification = !all
        && !repositories.is_empty()
        && requested_verification.unwrap_or(saved.independent_verification);
    if saved.independent_verification
        && independent_verification
        && repositories != saved.repositories
        && expected_verification.is_none()
    {
        return Ok(Err(conflict()));
    }
    Ok(Ok(AuditGrant {
        all,
        repositories,
        independent_verification,
    }))
}

fn audit_repository_labels(
    db: &crate::database::read::Connection<'_>,
    account: &Value,
) -> Result<Vec<Value>, AuthError> {
    AuditGrant::from_account(account)
        .repositories
        .into_iter()
        .map(|id| {
            let name = db
                .one(
                    "SELECT name FROM assets WHERE id=? AND kind='repository'",
                    &[&id],
                    |row| row.get::<_, String>(0),
                )
                .map_err(|error| AuthError(error.to_string()))?;
            Ok(json!({"id":id,"name":name}))
        })
        .collect()
}

pub(super) fn routes() -> Router<AuthState> {
    Router::new()
        .route("/api/profile", get(profile))
        .route("/api/profile/token", get(profile_token))
        .route("/api/profile/{action}", post(update_profile))
        .route("/api/admin/users", get(users))
        .route("/api/admin/users/{username}", put(save_user))
        .route(
            "/api/admin/users/{username}/revoke-sessions",
            post(revoke_user),
        )
}

#[derive(Deserialize)]
struct ProfileQuery {
    #[serde(default)]
    account: String,
}

async fn profile(State(state): State<AuthState>, headers: HeaderMap) -> Response {
    run_auth(headers, move |headers| {
        let db = open(&state.db)?;
        let Some(user) = principal(&db, &headers)? else {
            return sign_in_required(&db);
        };
        let session = cookie(&headers, SESSION).expect("a principal requires a session");
        let remaining = (user.verified_at + 900 - now()).max(0);
        let account = user.local_account();
        let provider = user.external.as_ref().map(|external| external.provider.as_str());
        let subject = user.external.as_ref().map(|external| external.subject.as_str());
        let (methods, providers) = if let Some(account) = account {
            (methods(&db, account)?, super::oauth::choices(&db, None)?)
        } else {
            (vec![json!({"id":provider,"type":"provider","label":provider,"provider":provider,"subject":subject})], Vec::new())
        };
        Ok(Json(json!({
            "user": {"role": user.role, "label": user.username, "account": account, "provider": provider, "subject": subject},
            "methods": methods,
            "providers": providers,
            "csrf": csrf("profile", session),
            "logoutCsrf": user.logout_token,
            "recent": remaining > 0,
            "confirmation_remaining": remaining,
            "notices": {},
        }))
        .into_response())
    })
    .await
}

async fn profile_token(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Query(query): Query<ProfileQuery>,
) -> Response {
    run_auth(headers, move |headers| {
        let db = open(&state.db)?;
        let Some(user) = principal(&db, &headers)? else {
            return sign_in_required(&db);
        };
        if user.local_account() != Some(&query.account) {
            return Ok(error(StatusCode::CONFLICT, ACCOUNT_CHANGED));
        }
        let session = cookie(&headers, SESSION).expect("a principal requires a session");
        Ok(Json(json!({"profile": csrf("profile", session)})).into_response())
    })
    .await
}

async fn update_profile(
    State(state): State<AuthState>,
    Path(action): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    run_auth(headers, move |headers| {
        if !matches!(action.as_str(), "password" | "unlink" | "revoke-sessions" | "reauthenticate") {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let mut db = open(&state.db)?;
        let Some(user) = principal(&db, &headers)? else {
            return sign_in_required(&db);
        };
        let session = cookie(&headers, SESSION).expect("a principal requires a session");
        if !check_csrf("profile", session, &headers) {
            return Ok(expired_csrf("Your profile session expired. Reload and try again."));
        }
        let Some(username) = user.local_account() else {
            return Ok(error(StatusCode::FORBIDDEN, "Sign in with a managed PatchRocket account to change credentials."));
        };
        if !payload.is_object() {
            return Ok(error(StatusCode::BAD_REQUEST, "Send a JSON object."));
        }
        if payload.get("account").is_some_and(|account| account.as_str() != Some(username)) {
            return Ok(error(StatusCode::CONFLICT, ACCOUNT_CHANGED));
        }
        if matches!(action.as_str(), "password" | "reauthenticate") && !rate_limit(&mut db)? {
            return Ok(error(StatusCode::TOO_MANY_REQUESTS, "Too many attempts. Try again in five minutes."));
        }

        let key = format!("auth:local:{username}");
        let Some(mut account) = read_setting(&db, &key)? else {
            return sign_in_required(&db);
        };
        if account["version"].as_str() != Some(&user.version) {
            return sign_in_required(&db);
        }
        let mut password = None;
        if matches!(action.as_str(), "password" | "reauthenticate") {
            let field = if action == "password" { "currentPassword" } else { "password" };
            let current = payload[field].as_str().unwrap_or_default();
            if current.len() > 72 || current.contains('\0')
                || !bcrypt::verify(current, account["password"].as_str().unwrap_or_default()).unwrap_or(false)
            {
                return Ok(unprocessable("Enter the current account password."));
            }
            if action == "password" {
                let proposed = payload["password"].as_str().unwrap_or_default();
                if !valid_password(proposed) {
                    return Ok(unprocessable("Enter a password between 12 and 72 bytes."));
                }
                password = Some(password_hash(proposed)?);
            }
        }

        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(response) = guard_write(&transaction, &headers, &user, false)? {
            return Ok(response);
        }
        let signed_out = matches!(action.as_str(), "unlink" | "revoke-sessions");
        if signed_out && user.verified_at + 900 <= now() {
            return Ok((StatusCode::FORBIDDEN, Json(json!({
                "error": "Confirm your current account password before continuing.",
                "code": "profile_confirmation_required"
            }))).into_response());
        }
        let next_session = match action.as_str() {
            "reauthenticate" => {
                let sql = if user.external.is_some() {
                    "UPDATE rust_oidc_sessions SET data=json_set(data,'$.verified_at',?1) WHERE id=?2"
                } else {
                    "UPDATE rust_dashboard_sessions SET verified_at=?1 WHERE id=?2"
                };
                if transaction.execute(sql,params![now(),digest(session)])? != 1 {
                    return sign_in_required(&transaction);
                }
                None
            }
            "password" => {
                let version = random_hex::<16>()?;
                account["password"] = json!(password);
                account["version"] = json!(version);
                write(&transaction, &key, &account)?;
                audit(&transaction, "password.changed", json!({"actor": username, "account": username}))?;
                Some(start_session(&transaction, username, &version)?)
            }
            "unlink" => {
                let id = payload["id"].as_str().unwrap_or_default();
                if id.len() != 64 || !id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
                    return Ok(unprocessable("Choose a linked provider sign-in method."));
                }
                let link_key = format!("auth:link:{id}");
                let Some(mut link) = read_setting(&transaction, &link_key)? else {
                    return Ok(unprocessable("Choose a linked provider sign-in method."));
                };
                if link["account"].as_str() != Some(username) || link["enabled"].as_bool() != Some(true) {
                    return Ok(unprocessable("Choose a linked provider sign-in method."));
                }
                link["enabled"] = json!(false);
                write(&transaction, &link_key, &link)?;
                rotate(&transaction, username, username, &mut account)?;
                audit(&transaction, "identity.unlinked", json!({
                    "actor": username, "account": username, "provider": link["provider"]
                }))?;
                None
            }
            "revoke-sessions" => {
                rotate(&transaction, username, username, &mut account)?;
                None
            }
            _ => unreachable!(),
        };
        if signed_out || next_session.is_some() {
            transaction.execute("DELETE FROM rust_dashboard_sessions WHERE id=?1",[digest(session)])?;
            super::oauth::revoke(&transaction,session)?;
        }
        transaction.commit()?;
        let mut response = Json(json!({"ok": true, "signedOut": signed_out})).into_response();
        if signed_out {
            set_cookie(&mut response, SESSION, "", 0)?;
        } else if let Some(token) = next_session {
            set_cookie(&mut response, SESSION, &token, 43200)?;
        }
        Ok(response)
    }).await
}

#[derive(Deserialize)]
struct UserQuery {
    page: Option<String>,
    #[serde(default)]
    q: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    edit: String,
    #[serde(default)]
    exact: String,
}

async fn users(
    State(state): State<AuthState>,
    headers: HeaderMap,
    Query(query): Query<UserQuery>,
) -> Response {
    run_auth(headers, move |headers| {
        let db = open(&state.db)?;
        let session = match admin(&db, &headers, false)? {
            Ok((_, token)) => token,
            Err(response) => return Ok(response),
        };

        let page = query.page.as_deref().and_then(|page| page.parse::<i64>().ok()).unwrap_or(1).clamp(1, 100000);
        let paginated = query.page.is_some();
        let search = if paginated { query.q.trim() } else { "" };
        let pattern = format!("%{}%", search.replace('!', "!!").replace('%', "!%").replace('_', "!_"));
        let exact = matches!(query.exact.as_str(), "1" | "true" | "on" | "yes");
        let role = if paginated { query.role.as_str() } else { "" };
        let state = if paginated { query.state.as_str() } else { "" };
        let mut query_accounts = db.prepare(
            "SELECT data FROM operator_settings WHERE id LIKE 'auth:local:%'
            AND (:search = '' OR
                (:exact AND id = 'auth:local:' || lower(:search)) OR
                (NOT :exact AND lower(json_extract(data, '$.username')) LIKE lower(:pattern) ESCAPE '!'))
            AND (:role NOT IN ('admin', 'operator', 'viewer') OR json_extract(data, '$.role') = :role)
            AND (:state NOT IN ('enabled', 'disabled') OR
                COALESCE(json_extract(data, '$.disabled'), 0) = (:state = 'disabled'))
            ORDER BY id LIMIT :limit OFFSET :offset",
        )?;
        let rows = query_accounts.query_map(
            named_params!{
                ":search": search, ":pattern": pattern, ":exact": exact,
                ":role": role, ":state": state,
                ":limit": if paginated { 26 } else { -1 },
                ":offset": (page - 1) * 25
            },
            |row| row.get::<_, String>(0),
        )?.collect::<Result<Vec<_>, _>>()?;
        let next = paginated && rows.len() > 25;
        let accounts = rows.iter().take(if paginated { 25 } else { rows.len() }).map(|row| {
            account_view(&db, serde_json::from_str(row)?)
        }).collect::<Result<Vec<_>, AuthError>>()?;
        let mut data = json!({
            "accounts": accounts,
            "roles": {"viewer": "Viewer", "operator": "Operator", "admin": "Administrator"},
            "csrf": csrf("users", session),
        });
        if paginated {
            let mut selected = read_setting(&db, &format!("auth:local:{}", query.edit))?
                .map(|account| account_view(&db, account)).transpose()?;
            if let Some(record) = selected.as_mut() {
                record["audit_repository_labels"] = json!(audit_repository_labels(
                    &crate::database::read::Connection::Sqlite(&db), record,
                )?);
                record["docker_scope_labels"] = json!(docker_access::labeled_grants(&crate::database::read::Connection::Sqlite(&db), record)?);
            }
            data["docker_host_options"] = json!(docker_access::host_options(&crate::database::read::Connection::Sqlite(&db))?);
            data["page"] = json!(page);
            data["next"] = json!(next);
            data["selected"] = json!(selected);
        }
        Ok(Json(data).into_response())
    }).await
}

async fn save_user(
    State(state): State<AuthState>,
    Path(username): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = open(&state.db)?;
        let actor = match admin(&db, &headers, true)? {
            Ok((actor, _)) => actor,
            Err(response) => return Ok(response),
        };
        if !payload.is_object() {
            return Ok(error(StatusCode::BAD_REQUEST, "Send a JSON object."));
        }
        let username = username.to_ascii_lowercase();
        if !valid_username(&username) {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let role = payload["role"].as_str().unwrap_or_default();
        let mode = payload["mode"].as_str().unwrap_or_default();
        if !payload["mode"].is_null() && !matches!(mode, "create" | "edit") {
            return Ok(unprocessable("Choose whether to create or edit the user."));
        }
        if !payload["disabled"].is_null() && !payload["disabled"].is_boolean() {
            return Ok(unprocessable("Choose whether account access is enabled."));
        }
        if !payload["audit_read"].is_null() && !payload["audit_read"].is_boolean() {
            return Ok(unprocessable("Choose whether the user can read operational audit."));
        }
        if !payload["expected_audit_read"].is_null() && !payload["expected_audit_read"].is_boolean() {
            return Ok(unprocessable("Reload this user before changing audit access."));
        }
        if payload["audit_read"] == true && role != "viewer" {
            return Ok(unprocessable("Read-only audit access can be granted to a Viewer."));
        }
        if !payload["password"].is_null() && !payload["password"].is_string() {
            return Ok(unprocessable("Enter valid text for password."));
        }
        let password = payload["password"].as_str().unwrap_or_default();
        let password = if !password.is_empty() || mode == "create" {
            if !valid_password(password) {
                return Ok(unprocessable("Enter a password between 12 and 72 bytes."));
            }
            Some(password_hash(password)?)
        } else {
            None
        };
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(response) = guard_write(&transaction, &headers, &actor, true)? {
            return Ok(response);
        }
        let key = format!("auth:local:{username}");
        let existing = read_setting(&transaction, &key)?;
        if mode == "create" && existing.is_some() {
            return Ok(unprocessable("A user with this username already exists. Choose another username or edit that user."));
        }
        if mode == "edit" && existing.is_none() {
            return Ok(unprocessable("This user is no longer available. Return to Users and choose an account."));
        }
        let previous = existing.as_ref().unwrap_or(&Value::Null);
        let bootstrap = previous["bootstrap"].as_bool().unwrap_or(false);
        let previously_disabled = previous["disabled"].as_bool().unwrap_or(false);
        let disabled = payload["disabled"].as_bool().unwrap_or(previously_disabled);
        if !matches!(role, "admin" | "operator" | "viewer") || (bootstrap && (role != "admin" || disabled)) {
            return Ok(unprocessable("Choose a valid role. The first administrator retains administrative access."));
        }
        let previous_grant = AuditGrant::from_account(previous);
        let grant = match resolve_audit_grant(&crate::database::read::Connection::Sqlite(&transaction), &payload, previous, role)? {
            Ok(grant) => grant,
            Err(response) => return Ok(response),
        };
        let previous_scope = docker_access::scope(previous);
        let docker_scope = match docker_access::resolve(&crate::database::read::Connection::Sqlite(&transaction), &payload, previous, role)? {
            Ok(scope) => scope,
            Err(response) => return Ok(response),
        };
        if let Some(response) = stale_user_edit(&payload, previous) {
            return Ok(response);
        }
        if password.is_none() && previous["role"].as_str() == Some(role) && disabled == previously_disabled && grant == previous_grant && docker_scope == previous_scope {
            return Ok(Json(json!({"ok": true})).into_response());
        }
        let password_changed = password.is_some();
        let password = password.as_deref().or_else(|| previous["password"].as_str());
        let Some(password) = password else {
            return Ok(unprocessable("Enter a password between 12 and 72 bytes."));
        };
        write(&transaction, &key, &json!({
            "username": username, "role": role, "password": password, "version": random_hex::<16>()?,
            "bootstrap": bootstrap, "disabled": disabled, "audit_read": grant.all, "audit_repositories":grant.repositories, "audit_independent_verification":grant.independent_verification,"docker_scope":docker_scope,
        }))?;
        audit(&transaction, if existing.is_some() {"account.updated"} else {"account.created"}, json!({
            "actor": actor.actor(), "account": username, "role": role, "disabled": disabled, "password_changed": password_changed, "audit_read": grant.all, "audit_repositories":grant.repositories, "audit_independent_verification":grant.independent_verification, "audit_read_changed": grant != previous_grant,"docker_scope_changed":docker_scope != previous_scope,"docker_scope":docker_scope,"previous_docker_scope":previous_scope
        }))?;
        transaction.commit()?;
        Ok(Json(json!({"ok": true})).into_response())
    }).await
}

async fn revoke_user(
    State(state): State<AuthState>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = open(&state.db)?;
        let actor = match admin(&db, &headers, true)? {
            Ok((actor, _)) => actor,
            Err(response) => return Ok(response),
        };
        if !valid_username(&username) || username != username.to_ascii_lowercase() {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(response) = guard_write(&transaction, &headers, &actor, true)? {
            return Ok(response);
        }
        let Some(mut account) = read_setting(&transaction, &format!("auth:local:{username}"))?
        else {
            return Ok(unprocessable("The account changed. Sign in and try again."));
        };
        rotate(&transaction, &actor.actor(), &username, &mut account)?;
        transaction.commit()?;
        let signed_out = actor.local_account() == Some(username.as_str());
        let mut response = Json(json!({"ok": true, "signedOut": signed_out})).into_response();
        if signed_out {
            set_cookie(&mut response, SESSION, "", 0)?;
        }
        Ok(response)
    })
    .await
}

fn edit_revision(account: &Value) -> Option<String> {
    account["version"]
        .as_str()
        .map(|version| digest(&format!("user-edit:{version}")))
}

fn stale_user_edit(payload: &Value, account: &Value) -> Option<Response> {
    let expected = payload.get("expected_account_revision")?;
    let revision = edit_revision(account);
    if expected
        .as_str()
        .is_some_and(|expected| revision.as_deref() == Some(expected))
    {
        return None;
    }
    Some((
        StatusCode::CONFLICT,
        Json(json!({
            "error": "This user changed while you were editing. Reload the user and review the current settings before saving.",
            "code": "account_edit_stale",
        })),
    ).into_response())
}

fn account_view(db: &Connection, mut account: Value) -> Result<Value, AuthError> {
    let username = account["username"].as_str().unwrap_or_default();
    let methods = methods(db, username)?;
    let revision = edit_revision(&account);
    if let Some(account) = account.as_object_mut() {
        account.remove("password");
        account.remove("version");
        account.insert("edit_revision".to_owned(), json!(revision));
        account.entry("disabled").or_insert(json!(false));
        account.insert("methods".to_owned(), json!(methods));
    }
    Ok(account)
}

fn methods(db: &Connection, username: &str) -> Result<Vec<Value>, AuthError> {
    let mut statement = db.prepare(
        "SELECT data FROM operator_settings WHERE id LIKE 'auth:link:%'
         AND json_extract(data, '$.account') = ?1 AND json_extract(data, '$.enabled') = 1 ORDER BY id",
    )?;
    let rows = statement.query_map([username], |row| row.get::<_, String>(0))?;
    let mut methods = vec![json!({"id": "password", "type": "password", "label": "Password"})];
    for row in rows {
        let mut link: Value = serde_json::from_str(&row?)?;
        if let Some(link_fields) = link.as_object_mut() {
            link_fields.remove("account");
            link_fields.remove("enabled");
            methods.push(link);
        }
    }
    Ok(methods)
}

fn admin<'a>(
    db: &Connection,
    headers: &'a HeaderMap,
    write: bool,
) -> Result<Result<(Principal, &'a str), Response>, AuthError> {
    let Some(user) = principal(db, headers)? else {
        return Ok(Err(sign_in_required(db)?));
    };
    if user.role != "admin" {
        return Ok(Err(forbidden_role()));
    }
    let session = cookie(headers, SESSION).expect("a principal requires a session");
    if write && !check_csrf("users", session, headers) {
        return Ok(Err(expired_csrf(
            "Your settings session expired. Reload and try again.",
        )));
    }
    Ok(Ok((user, session)))
}

fn guard_write(
    db: &Connection,
    headers: &HeaderMap,
    user: &Principal,
    require_admin: bool,
) -> Result<Option<Response>, AuthError> {
    let Some(current) = principal(db, headers)? else {
        return Ok(Some(sign_in_required(db)?));
    };
    if current.username != user.username || current.version != user.version {
        return Ok(Some(error(StatusCode::CONFLICT, ACCOUNT_CHANGED)));
    }
    if require_admin && current.role != "admin" {
        return Ok(Some(forbidden_role()));
    }
    Ok(None)
}

fn rotate(
    db: &Connection,
    actor: &str,
    username: &str,
    account: &mut Value,
) -> Result<(), AuthError> {
    account["version"] = json!(random_hex::<16>()?);
    write(db, &format!("auth:local:{username}"), account)?;
    audit(
        db,
        "sessions.revoked",
        json!({"actor": actor, "account": username}),
    )?;
    Ok(())
}

pub(super) fn write(db: &Connection, key: &str, value: &Value) -> Result<(), AuthError> {
    db.execute(
        "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)
         ON CONFLICT (id) DO UPDATE SET data = excluded.data",
        params![key, value.to_string()],
    )?;
    Ok(())
}

pub(super) fn audit(db: &Connection, kind: &str, data: Value) -> Result<(), AuthError> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time before UNIX epoch")
        .as_micros();
    let suffix = random_hex::<6>()?;
    let id = format!("{timestamp:020}-{suffix}");
    db.execute(
        "INSERT INTO audit (id, change_id, kind, created_at, data)
         VALUES (?1, 'auth', ?2, strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), ?3)",
        params![id, kind, data.to_string()],
    )?;
    Ok(())
}

fn csrf(purpose: &str, session: &str) -> String {
    digest(&format!("{purpose}:{session}"))
}

pub(super) fn check_csrf(purpose: &str, session: &str, headers: &HeaderMap) -> bool {
    headers
        .get("x-csrf-token")
        .and_then(|token| token.to_str().ok())
        .is_some_and(|token| constant_eq(&csrf(purpose, session), token))
}

pub(super) fn expired_csrf(message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": message, "code": "csrf_expired"})),
    )
        .into_response()
}

fn forbidden_role() -> Response {
    error(
        StatusCode::FORBIDDEN,
        "Your dashboard role does not allow this action.",
    )
}

fn sign_in_required(db: &Connection) -> Result<Response, AuthError> {
    let login = if super::initialized(db)? {
        "/login"
    } else {
        "/setup"
    };
    Ok((
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "Sign in to continue.", "login": login})),
    )
        .into_response())
}

pub(super) fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

pub(super) fn unprocessable(message: &str) -> Response {
    error(StatusCode::UNPROCESSABLE_ENTITY, message)
}

pub(super) fn valid_password(password: &str) -> bool {
    (12..=72).contains(&password.len()) && !password.contains('\0')
}

pub(super) fn password_hash(password: &str) -> Result<String, AuthError> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|error| AuthError(error.to_string()))
}
