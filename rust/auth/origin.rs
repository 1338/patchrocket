use axum::{
    Form, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, uri::Authority},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AuthError, Backend, LocalDatabase, LocalState};

const SETTING: &str = "auth:public-origin";
const PURPOSE: &str = "access-public-origin";
const VERIFIED_ORIGIN: &str = "patchrocket-verified-origin";
const DESTINATION: &str = "/settings/access#public-origin";

pub(super) fn routes() -> Router<LocalState> {
    Router::new().route("/settings/access/public-origin", post(save))
}

fn normalize(raw: &str) -> Option<String> {
    let authority = raw.strip_prefix("https://")?.trim_end_matches('/');
    if authority.len() > 255 || authority.contains('@') {
        return None;
    }
    let authority = authority.parse::<Authority>().ok()?;
    let parsed = reqwest::Url::parse(raw).ok()?;
    if parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || authority.host().ends_with('.')
        || authority
            .port()
            .is_some_and(|_| authority.port_u16().is_none())
    {
        return None;
    }
    let host = parsed.host_str()?;
    if host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return None;
    }
    // The proxy must be able to preserve this exact DNS name or IP in Host.
    if !host.eq_ignore_ascii_case(authority.host()) {
        return None;
    }
    Some(parsed.origin().ascii_serialization())
}

fn value(record: Option<Value>) -> Option<String> {
    normalize(record?.get("origin")?.as_str()?)
}

pub(in crate::auth) fn sqlite(db: &rusqlite::Connection) -> Result<Option<String>, AuthError> {
    Ok(value(super::read_setting(db, SETTING)?))
}

pub(in crate::auth) fn postgres(
    db: &mut impl ::postgres::GenericClient,
) -> Result<Option<String>, AuthError> {
    Ok(value(super::postgres::read_setting(db, SETTING)?))
}

pub(in crate::auth) fn token(headers: &HeaderMap) -> Option<String> {
    super::form_token(headers, PURPOSE)
}

pub(in crate::auth) fn verified(headers: &HeaderMap) -> Option<&str> {
    headers.get(VERIFIED_ORIGIN)?.to_str().ok()
}

pub(crate) async fn accept(mut request: Request, next: Next, backend: Backend) -> Response {
    let headers = request.headers_mut();
    headers.remove(VERIFIED_ORIGIN);
    if super::local_host(headers) {
        return next.run(request).await;
    }
    if super::forwarded(headers) || headers.get_all(header::HOST).iter().count() != 1 {
        return StatusCode::FORBIDDEN.into_response();
    }
    let requested = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(|host| {
            let authority = host.parse::<Authority>().ok()?;
            normalize(&format!("https://{authority}"))
        });
    let Some(requested) = requested else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let saved = tokio::task::spawn_blocking(move || match backend.open()? {
        LocalDatabase::Sqlite(db) => sqlite(&db),
        LocalDatabase::Postgres(mut db) => postgres(db.as_mut()),
    })
    .await;
    match saved {
        Ok(Ok(Some(origin))) if origin == requested => {
            let Ok(value) = HeaderValue::from_str(&origin) else {
                return StatusCode::FORBIDDEN.into_response();
            };
            headers.insert(VERIFIED_ORIGIN, value);
        }
        Ok(Ok(_)) => return StatusCode::FORBIDDEN.into_response(),
        _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }

    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .cloned()
        .collect();
    headers.remove(header::SET_COOKIE);
    for mut cookie in cookies {
        if let Ok(value) = cookie.to_str()
            && let Ok(secure) = HeaderValue::from_str(&format!("{value}; Secure"))
        {
            cookie = secure;
        }
        headers.append(header::SET_COOKIE, cookie);
    }
    response
}

#[derive(Deserialize)]
struct OriginForm {
    _token: String,
    origin: String,
}

async fn save(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<OriginForm>,
) -> Response {
    super::run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(user) = db.principal(&headers)? else {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        };
        if user.role != "admin" || !super::valid_form_token(&headers, PURPOSE, &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let raw = form.origin.trim();
        let origin = normalize(raw);
        if !raw.is_empty() && origin.is_none() {
            return Ok(crate::server::api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Enter a public HTTPS origin with no path, query, credentials, or fragment.",
            ));
        }
        let data = json!({"origin":origin}).to_string();
        let sql = "INSERT INTO operator_settings(id,data)
                   SELECT $1,$2 WHERE $3 <> '' OR EXISTS(SELECT 1 FROM operator_settings WHERE id=$1)
                   ON CONFLICT(id) DO UPDATE SET data=excluded.data
                   WHERE operator_settings.data <> excluded.data";
        let event = json!({"actor":user.actor(), "origin":origin});
        let origin_value = origin.as_deref().unwrap_or_default();
        match db {
            LocalDatabase::Sqlite(mut db) => {
                let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                if tx.execute(sql, [SETTING, &data, origin_value])? > 0 {
                    super::account::audit(&tx, "public_origin.changed", event)?;
                }
                tx.commit()?;
            }
            LocalDatabase::Postgres(mut db) => {
                let mut tx = db.transaction()?;
                if tx.execute(sql, &[&SETTING, &data, &origin_value])? > 0 {
                    super::account::postgres_account::audit(&mut tx, "public_origin.changed", event)?;
                }
                tx.commit()?;
            }
        }
        if super::local_host(&headers) || origin.as_deref() == verified(&headers) {
            Ok(Redirect::to(DESTINATION).into_response())
        } else {
            Ok(
                "Public origin saved. Open the new HTTPS origin or reconnect through loopback."
                    .into_response(),
            )
        }
    })
    .await
}
