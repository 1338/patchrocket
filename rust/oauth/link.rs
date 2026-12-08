use ::postgres::Client as Pg;
use axum::{Json, routing::post};

use super::super::{account, postgres, set_cookie};
use super::*;

#[derive(Deserialize, Serialize)]
pub(super) struct Intent {
    account: String,
    version: String,
    session: String,
}

pub(in crate::auth) fn routes() -> Router<LocalState> {
    Router::new().route("/api/profile/link", post(begin))
}

pub(in crate::auth) fn providers(db: &mut Pg) -> Result<Vec<Value>, AuthError> {
    choices_from_records(postgres_records(db)?, None)
}

async fn begin(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    use crate::server::api_error;

    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(user) = db.principal(&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        let session = cookie(&headers, SESSION).expect("a principal requires a session");
        if !account::check_csrf("profile", session, &headers) {
            return Ok(account::expired_csrf(
                "Your profile session expired. Reload and try again.",
            ));
        }
        let Some(username) = user.local_account() else {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Sign in with a managed PatchRocket account to link a provider.",
            ));
        };
        if !input.is_object() {
            return Ok(api_error(StatusCode::BAD_REQUEST, "Send a JSON object."));
        }
        if input
            .get("account")
            .is_some_and(|account| account.as_str() != Some(username))
        {
            return Ok(api_error(StatusCode::CONFLICT, account::ACCOUNT_CHANGED));
        }
        if user.verified_at.saturating_add(900) <= now() {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Confirm your current account password before continuing.",
                    "code":"profile_confirmation_required"
                })),
            )
                .into_response());
        }
        let alias = input["provider"].as_str().unwrap_or_default();
        let Some(provider) = db.provider(alias)?.filter(Provider::usable) else {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose an enabled identity provider.",
            ));
        };
        let Ok(endpoints) = http_client().and_then(|http| endpoints(&http, &provider)) else {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Could not start sign-in with this provider.",
            ));
        };
        let state = random_hex::<24>()?;
        let browser = random_hex::<32>()?;
        let flow = Flow {
            version: provider.version.clone(),
            callback: callback_url(&headers, alias)?,
            nonce: random_hex::<24>()?,
            verifier: random_hex::<32>()?,
            return_path: None,
            endpoints,
            link: Some(Intent {
                account: username.to_owned(),
                version: user.version,
                session: digest(session),
            }),
        };
        let url = authorization_url(&provider, &flow, &state)?;
        db.store_flow(alias, &state, &browser, &flow)?;
        let mut response = Json(json!({"redirect":url.as_str()})).into_response();
        set_flow_cookie(&mut response, alias, &browser, 600)?;
        Ok(response)
    })
    .await
}

pub(super) fn result(success: bool) -> Response {
    Redirect::to(if success {
        "/app/profile?link=linked"
    } else {
        "/app/profile?link=failed"
    })
    .into_response()
}

pub(super) fn matches(
    db: &mut LocalDatabase,
    headers: &HeaderMap,
    intent: &Intent,
) -> Result<bool, AuthError> {
    if !matches_session(headers, intent) {
        return Ok(false);
    }
    Ok(matches_principal(db.principal(headers)?, intent))
}

fn matches_session(headers: &HeaderMap, intent: &Intent) -> bool {
    cookie(headers, SESSION).is_some_and(|token| constant_eq(&digest(token), &intent.session))
}

fn matches_principal(user: Option<Principal>, intent: &Intent) -> bool {
    user.is_some_and(|user| {
        user.local_account() == Some(&intent.account)
            && user.version == intent.version
            && user.verified_at.saturating_add(900) > now()
    })
}

pub(super) fn complete(
    db: &mut LocalDatabase,
    headers: &HeaderMap,
    provider: &Provider,
    identity: Identity,
    intent: &Intent,
) -> Result<Response, AuthError> {
    if !matches_session(headers, intent) {
        return Ok(result(false));
    }
    match db {
        LocalDatabase::Sqlite(db) => complete_sqlite(db, headers, provider, identity, intent),
        LocalDatabase::Postgres(db) => complete_postgres(db, headers, provider, identity, intent),
    }
}

fn complete_postgres(
    db: &mut Pg,
    headers: &HeaderMap,
    provider: &Provider,
    identity: Identity,
    intent: &Intent,
) -> Result<Response, AuthError> {
    let mut tx = db.transaction()?;
    storage::lock_provider(&mut tx, &provider.alias)?;
    let Some(current) = storage::postgres_provider(&mut tx, &provider.alias)?.filter(|current| {
        current.usable() && current.version == identity.version && !current.blocked(&identity)
    }) else {
        return Ok(result(false));
    };
    let account_key = format!("auth:local:{}", intent.account);
    let Some(row) = tx.query_opt(
        "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
        &[&account_key],
    )?
    else {
        return Ok(result(false));
    };
    let mut account_record: Value = serde_json::from_str(row.try_get(0)?)?;
    if !matches_principal(postgres::principal(&mut tx, headers)?, intent) {
        return Ok(result(false));
    }
    let key = link_key(&identity, &current)?;
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,'{}') ON CONFLICT(id) DO NOTHING",
        &[&key],
    )?;
    let existing: Value = serde_json::from_str(
        tx.query_one(
            "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
            &[&key],
        )?
        .try_get(0)?,
    )?;
    if existing["enabled"] == true {
        return Ok(result(false));
    }
    let entry = record(&key, &current, &identity, intent);
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&key, &entry.to_string()],
    )?;
    let version = random_hex::<16>()?;
    account_record["version"] = json!(version);
    tx.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&account_key, &account_record.to_string()],
    )?;
    let deletes = tx.execute(
        "DELETE FROM rust_dashboard_sessions WHERE id=$1",
        &[&intent.session],
    )? + tx.execute(
        "DELETE FROM rust_oidc_sessions WHERE id=$1",
        &[&intent.session],
    )?;
    if deletes != 1 {
        return Ok(result(false));
    }
    let session = postgres::start_session(&mut tx, &intent.account, &version)?;
    account::postgres_account::audit(
        &mut tx,
        "identity.linked",
        json!({
            "actor":intent.account,"account":intent.account,"provider":current.alias
        }),
    )?;
    tx.commit()?;
    successful_response(&current.alias, &session)
}

fn complete_sqlite(
    db: &mut Connection,
    headers: &HeaderMap,
    provider: &Provider,
    identity: Identity,
    intent: &Intent,
) -> Result<Response, AuthError> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let Some(current) = get_provider(&tx, &provider.alias)?.filter(|current| {
        current.usable() && current.version == identity.version && !current.blocked(&identity)
    }) else {
        return Ok(result(false));
    };
    if !matches_principal(super::super::principal(&tx, headers)?, intent) {
        return Ok(result(false));
    }
    let account_key = format!("auth:local:{}", intent.account);
    let Some(mut account_record) = read_setting(&tx, &account_key)? else {
        return Ok(result(false));
    };
    let key = link_key(&identity, &current)?;
    if read_setting(&tx, &key)?.is_some_and(|existing| existing["enabled"] == true) {
        return Ok(result(false));
    }
    account::write(&tx, &key, &record(&key, &current, &identity, intent))?;
    let version = random_hex::<16>()?;
    account_record["version"] = json!(version);
    account::write(&tx, &account_key, &account_record)?;
    tx.execute(
        "DELETE FROM rust_dashboard_sessions WHERE id=?1",
        [&intent.session],
    )?;
    tx.execute(
        "DELETE FROM rust_oidc_sessions WHERE id=?1",
        [&intent.session],
    )?;
    let session = super::super::start_session(&tx, &intent.account, &version)?;
    account::audit(
        &tx,
        "identity.linked",
        json!({
            "actor":intent.account,"account":intent.account,"provider":current.alias
        }),
    )?;
    tx.commit()?;
    successful_response(&current.alias, &session)
}

fn record(key: &str, provider: &Provider, identity: &Identity, intent: &Intent) -> Value {
    json!({"id":key.strip_prefix("auth:link:"),"type":provider.kind,"account":intent.account,
        "provider":provider.alias,"subject":identity.subject,"label":identity.label,"enabled":true})
}

fn successful_response(alias: &str, session: &str) -> Result<Response, AuthError> {
    let mut response = result(true);
    set_cookie(&mut response, SESSION, session, 43200)?;
    set_flow_cookie(&mut response, alias, "", 0)?;
    Ok(response)
}
