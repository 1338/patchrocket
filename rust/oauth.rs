use std::{collections::HashMap, io::Read, time::Duration};

use axum::{
    Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use crypto_secretbox::{KeyInit, XSalsa20Poly1305, aead::Aead};
use reqwest::{Url, blocking::Client, redirect::Policy};
use ring::{hmac, signature};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    AuthError, LocalDatabase, LocalState, Principal, SESSION, constant_eq, cookie, digest,
    logout_token, now, random_hex, read_setting, run_auth, safe_return,
};

#[path = "oauth/settings.rs"]
pub(super) mod settings;

#[path = "oauth/link.rs"]
pub(super) mod link;

#[path = "oauth/storage.rs"]
mod storage;
pub(super) use storage::postgres_principal;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS rust_oidc_flows (
    id TEXT PRIMARY KEY, alias TEXT NOT NULL, browser TEXT NOT NULL,
    expires_at INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rust_oidc_sessions (
    id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at INTEGER NOT NULL, active_at INTEGER NOT NULL
);";

const GITHUB_ISSUER: &str = "https://github.com";
const GITHUB_AUTHORIZE: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN: &str = "https://github.com/login/oauth/access_token";
const GITHUB_PROFILE: &str = "https://api.github.com/user";

const FACEBOOK_ISSUER: &str = "https://www.facebook.com";
const FACEBOOK_AUTHORIZE: &str = "https://www.facebook.com/v25.0/dialog/oauth";
const FACEBOOK_TOKEN: &str = "https://graph.facebook.com/v25.0/oauth/access_token";
const FACEBOOK_PROFILE: &str = "https://graph.facebook.com/v25.0/me";

const FLOW_COOKIE: &str = "patchrocket_oidc";
const MAX_RESPONSE: u64 = 1024 * 1024;

#[derive(Clone, Deserialize, Serialize)]
struct Provider {
    alias: String,
    #[serde(rename = "type")]
    kind: String,
    issuer: String,
    client_id: String,
    version: String,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    claim: String,
    #[serde(default)]
    additional_scopes: String,
    #[serde(default)]
    default_role: String,
    #[serde(default)]
    subjects: Value,
    #[serde(default)]
    claims: Value,
}

#[derive(Deserialize, Serialize)]
struct Flow {
    version: String,
    callback: String,
    nonce: String,
    verifier: String,
    return_path: Option<String>,
    endpoints: Endpoints,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<link::Intent>,
}

#[derive(Deserialize, Serialize)]
struct Endpoints {
    authorize: String,
    token: String,
    jwks: Option<String>,
    #[serde(rename = "basic_auth")]
    basic: bool,
}

#[derive(Deserialize, Serialize)]
struct Identity {
    alias: String,
    version: String,
    subject: String,
    label: String,
    claims: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Session {
    identity: Identity,
    linked: Option<Linked>,
}

#[derive(Deserialize, Serialize)]
struct Linked {
    id: String,
    username: String,
    version: String,
}

#[derive(Debug)]
struct SignInError(&'static str);

impl From<SignInError> for AuthError {
    fn from(error: SignInError) -> Self {
        Self(error.0.to_owned())
    }
}

pub(super) fn routes() -> Router<LocalState> {
    Router::new()
        .route("/login/{alias}/start", get(start))
        .route("/login/{alias}/callback", get(callback))
        .merge(settings::routes())
}

pub(super) fn choices(db: &Connection, target: Option<&str>) -> Result<Vec<Value>, AuthError> {
    let mut statement =
        db.prepare("SELECT data FROM operator_settings WHERE id LIKE 'auth:idp:%' ORDER BY id")?;
    let records = statement.query_map([], |row| row.get::<_, String>(0))?;
    choices_from_records(records.collect::<Result<Vec<_>, _>>()?, target)
}

fn postgres_records(db: &mut ::postgres::Client) -> Result<Vec<String>, AuthError> {
    Ok(db
        .query(
            "SELECT data FROM operator_settings WHERE id LIKE 'auth:idp:%' ORDER BY id",
            &[],
        )?
        .into_iter()
        .map(|row| row.try_get(0))
        .collect::<Result<_, _>>()?)
}

fn choices_from_records(
    records: Vec<String>,
    target: Option<&str>,
) -> Result<Vec<Value>, AuthError> {
    let mut choices = Vec::new();
    for record in records {
        let Ok(provider) = serde_json::from_str::<Provider>(&record) else {
            continue;
        };
        if !provider.usable() {
            continue;
        }
        let mut path = format!("/login/{}/start", provider.alias);
        if let Some(target) = target {
            let query = serde_urlencoded::to_string([("return", target)])
                .map_err(|error| AuthError(error.to_string()))?;
            path.push('?');
            path.push_str(&query);
        }
        choices.push(json!({"alias":provider.alias,"label":provider.label(),"url":path}));
    }
    Ok(choices)
}

async fn start(
    State(state): State<LocalState>,
    Path(alias): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        if db.bootstrap()?["initialized"] != true {
            return Ok(Redirect::to("/setup").into_response());
        }
        let Some(provider) = db.provider(&alias)?.filter(Provider::usable) else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        let return_path = query
            .get("return")
            .filter(|target| safe_return(target))
            .cloned();
        let callback = callback_url(&headers, &alias)?;
        let client = match http_client() {
            Ok(client) => client,
            Err(_) => return Ok(sign_in_failed(return_path.as_deref())),
        };
        let endpoints = match endpoints(&client, &provider) {
            Ok(endpoints) => endpoints,
            Err(_) => return Ok(sign_in_failed(return_path.as_deref())),
        };
        let state = random_hex::<24>()?;
        let browser = random_hex::<32>()?;
        let flow = Flow {
            link: None,
            version: provider.version.clone(),
            callback,
            nonce: random_hex::<24>()?,
            verifier: random_hex::<32>()?,
            return_path,
            endpoints,
        };
        let authorize = authorization_url(&provider, &flow, &state)?;
        db.store_flow(&alias, &state, &browser, &flow)?;
        let mut response = Redirect::to(authorize.as_str()).into_response();
        set_flow_cookie(&mut response, &alias, &browser, 600)?;
        Ok(response)
    })
    .await
}

async fn callback(
    State(state): State<LocalState>,
    Path(alias): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut response = run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        if db.bootstrap()?["initialized"] != true {
            return Ok(Redirect::to("/setup").into_response());
        }
        let (Some(state), Some(browser)) = (query.get("state"), cookie(&headers, FLOW_COOKIE))
        else {
            return Ok(sign_in_failed(None));
        };
        if !valid_alias(&alias)
            || state.len() != 48
            || !state.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Ok(sign_in_failed(None));
        }
        let Some(flow) = db.consume_flow(&alias, state, browser)? else {
            return Ok(sign_in_failed(None));
        };
        let response = || {
            if flow.link.is_some() {
                link::result(false)
            } else {
                sign_in_failed(flow.return_path.as_deref())
            }
        };
        if let Some(intent) = &flow.link
            && !link::matches(&mut db, &headers, intent)?
        {
            return Ok(response());
        }
        let Some(provider) = db.provider(&alias)?.filter(Provider::usable) else {
            return Ok(response());
        };
        if flow.version != provider.version
            || flow.callback != callback_url(&headers, &alias)?
            || query.contains_key("error")
        {
            return Ok(response());
        }
        let Some(code) = query.get("code").filter(|code| valid_token(code, 4096)) else {
            return Ok(response());
        };
        let identity = match http_client()
            .and_then(|client| finish(&client, &provider, &flow, code, &mut db))
        {
            Ok(identity) => identity,
            Err(_) => return Ok(response()),
        };
        if let Some(intent) = &flow.link {
            return link::complete(&mut db, &headers, &provider, identity, intent);
        }
        let Some(token) =
            db.create_external_session(&alias, identity, cookie(&headers, SESSION))?
        else {
            return Ok(response());
        };
        let mut response = Redirect::to(flow.return_path.as_deref().unwrap_or("/")).into_response();
        let session_cookie = HeaderValue::from_str(&format!(
            "{SESSION}={token}; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax"
        ))
        .map_err(|error| AuthError(error.to_string()))?;
        response
            .headers_mut()
            .append(header::SET_COOKIE, session_cookie);
        set_flow_cookie(&mut response, &alias, "", 0)?;
        Ok(response)
    })
    .await;
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn consume_flow(
    db: &Connection,
    alias: &str,
    state: &str,
    browser: &str,
) -> Result<Option<Flow>, AuthError> {
    let raw = db.query_row(
        "DELETE FROM rust_oidc_flows WHERE id = ?1 AND alias = ?2 AND browser = ?3 AND expires_at > ?4 RETURNING data",
        params![digest(state), alias, digest(browser), now()],
        |row| row.get::<_, String>(0),
    ).optional()?;
    Ok(raw.as_deref().map(serde_json::from_str).transpose()?)
}

pub(super) fn revoke(db: &Connection, token: &str) -> Result<(), AuthError> {
    db.execute(
        "DELETE FROM rust_oidc_sessions WHERE id = ?1",
        [digest(token)],
    )?;
    Ok(())
}

pub(super) fn principal(db: &Connection, token: &str) -> Result<Option<Principal>, AuthError> {
    let id = digest(token);
    let timestamp = now();
    let row = db.query_row(
        "SELECT data, active_at FROM rust_oidc_sessions WHERE id = ?1 AND created_at > ?2 AND active_at > ?3",
        params![id, timestamp - 43200, timestamp - 3600],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
    ).optional()?;
    let Some((raw, active)) = row else {
        return Ok(None);
    };
    let stored: Value = serde_json::from_str(&raw)?;
    let verified_at = stored["verified_at"]
        .as_i64()
        .unwrap_or_default()
        .min(timestamp);
    let session: Session = serde_json::from_value(stored)?;
    let identity = &session.identity;
    let Some(provider) = get_provider(db, &identity.alias)?.filter(Provider::usable) else {
        return Ok(None);
    };
    if provider.version != identity.version {
        return Ok(None);
    }
    let mut resolved = resolve_session(&session, &provider, token, |id| read_setting(db, id))?;
    if resolved.is_some() && timestamp - active >= 60 {
        db.execute(
            "UPDATE rust_oidc_sessions SET active_at = ?1 WHERE id = ?2 AND active_at < ?1",
            params![timestamp, id],
        )?;
    }
    if let Some(user) = resolved
        .as_mut()
        .filter(|user| user.local_account().is_some())
    {
        user.verified_at = verified_at;
    }
    Ok(resolved)
}

fn resolve_session(
    session: &Session,
    provider: &Provider,
    token: &str,
    mut read: impl FnMut(&str) -> Result<Option<Value>, AuthError>,
) -> Result<Option<Principal>, AuthError> {
    let identity = &session.identity;
    let link = read(&link_key(identity, provider)?)?;
    let (username, role, version, account, audit_grant, docker_scope) =
        if let Some(linked) = &session.linked {
            let Some(link) = link else {
                return Ok(None);
            };
            if link["id"] != linked.id
                || link["account"] != linked.username
                || link["enabled"] != true
                || provider.blocked(identity)
            {
                return Ok(None);
            }
            let Some(account) = read(&format!("auth:local:{}", linked.username))? else {
                return Ok(None);
            };
            let Some(role) = account["role"].as_str().filter(|role| allowed_role(role)) else {
                return Ok(None);
            };
            if account["version"] != linked.version || account["disabled"] == true {
                return Ok(None);
            }
            (
                identity.label.clone(),
                role.to_owned(),
                linked.version.clone(),
                Some(linked.username.clone()),
                super::AuditGrant::from_account(&account),
                super::docker_access::scope(&account),
            )
        } else {
            if link.is_some() {
                return Ok(None);
            }
            let Some(role) = provider.role(identity) else {
                return Ok(None);
            };
            (
                identity.label.clone(),
                role.to_owned(),
                identity.version.clone(),
                None,
                super::AuditGrant::default(),
                None,
            )
        };
    Ok(Some(Principal {
        username,
        role,
        version,
        logout_token: logout_token(token),
        verified_at: 0,
        audit_grant,
        docker_scope,
        external: Some(super::ExternalIdentity {
            provider: identity.alias.clone(),
            subject: identity.subject.clone(),
            account,
        }),
    }))
}

fn approved_session(
    provider: &Provider,
    identity: Identity,
    mut read: impl FnMut(&str) -> Result<Option<Value>, AuthError>,
) -> Result<Option<Session>, AuthError> {
    let link = read(&link_key(&identity, provider)?)?;
    let linked = if let Some(link) = link {
        let (Some(id), Some(username)) = (link["id"].as_str(), link["account"].as_str()) else {
            return Ok(None);
        };
        if link["enabled"] != true
            || provider.blocked(&identity)
            || !super::valid_username(username)
        {
            return Ok(None);
        }
        let Some(account) = read(&format!("auth:local:{username}"))? else {
            return Ok(None);
        };
        let Some(version) = account["version"].as_str() else {
            return Ok(None);
        };
        if account["disabled"] == true || !account["role"].as_str().is_some_and(allowed_role) {
            return Ok(None);
        }
        Some(Linked {
            id: id.to_owned(),
            username: username.to_owned(),
            version: version.to_owned(),
        })
    } else {
        if provider.role(&identity).is_none() {
            return Ok(None);
        }
        None
    };
    Ok(Some(Session { identity, linked }))
}

fn link_key(identity: &Identity, provider: &Provider) -> Result<String, AuthError> {
    let client = if provider.kind == "facebook" {
        provider.client_id.as_str()
    } else {
        ""
    };
    let serialized = serde_json::to_string(&[provider.issuer.as_str(), client, &identity.subject])?;
    // The existing PHP installation hashes the JSON array with UTF-16 escapes for non-ASCII input.
    let mut escaped = String::new();
    for character in serialized.chars() {
        if character.is_ascii() {
            escaped.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                escaped.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Ok(format!("auth:link:{}", digest(&escaped)))
}

impl Provider {
    fn usable(&self) -> bool {
        valid_alias(&self.alias)
            && match self.kind.as_str() {
                "github" => self.issuer == GITHUB_ISSUER,
                "facebook" => self.issuer == FACEBOOK_ISSUER,
                "oidc" | "google" | "microsoft" => issuer_url(&self.issuer).is_ok(),
                _ => false,
            }
            && match (&self.reference, &self.secret) {
                (Some(reference), None) => valid_reference(reference),
                (None, Some(_)) => true,
                _ => false,
            }
            && !self.version.is_empty()
    }

    fn label(&self) -> &'static str {
        match self.kind.as_str() {
            "github" => "GitHub",
            "facebook" => "Facebook Login",
            "google" => "Google",
            "microsoft" => "Microsoft Entra ID",
            _ => "OpenID Connect",
        }
    }

    fn blocked(&self, identity: &Identity) -> bool {
        if let Some(role) = mapping(&self.subjects, &identity.subject) {
            return !allowed_role(role);
        }
        identity
            .claims
            .iter()
            .any(|claim| mapping(&self.claims, claim).is_some_and(|role| !allowed_role(role)))
    }

    fn role(&self, identity: &Identity) -> Option<&str> {
        if self.blocked(identity) {
            return None;
        }
        if let Some(role) = mapping(&self.subjects, &identity.subject) {
            return Some(role);
        }
        ["admin", "operator", "viewer"]
            .into_iter()
            .find(|role| {
                identity
                    .claims
                    .iter()
                    .any(|claim| mapping(&self.claims, claim) == Some(*role))
            })
            .or((self.default_role == "viewer").then_some("viewer"))
    }
}

fn mapping<'a>(rules: &'a Value, key: &str) -> Option<&'a str> {
    match rules {
        Value::Array(values) => key
            .parse::<usize>()
            .ok()
            .filter(|index| index.to_string() == key)
            .and_then(|index| values.get(index))
            .map(|value| value.as_str().unwrap_or_default()),
        Value::Object(object) => object
            .get(key)
            .map(|value| value.as_str().unwrap_or_default()),
        _ => None,
    }
}

fn allowed_role(role: &str) -> bool {
    matches!(role, "admin" | "operator" | "viewer")
}

fn get_provider(db: &Connection, alias: &str) -> Result<Option<Provider>, AuthError> {
    provider_from_setting(alias, |id| read_setting(db, id))
}

fn provider_from_setting(
    alias: &str,
    read: impl FnOnce(&str) -> Result<Option<Value>, AuthError>,
) -> Result<Option<Provider>, AuthError> {
    if !valid_alias(alias) {
        return Ok(None);
    }
    Ok(read(&format!("auth:idp:{alias}"))?
        .map(serde_json::from_value::<Provider>)
        .transpose()?
        .filter(|data| data.alias == alias))
}

fn valid_alias(alias: &str) -> bool {
    (1..=32).contains(&alias.len())
        && alias
            .bytes()
            .next()
            .is_some_and(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9'))
        && alias
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn endpoint_url(raw: &str) -> Result<Url, SignInError> {
    if !raw.starts_with("https://") || !valid_token(raw, 2048) || raw.contains('\\') {
        return Err(SignInError(
            "Identity provider endpoints must use HTTPS without embedded credentials.",
        ));
    }
    Url::parse(raw)
        .ok()
        .filter(|url| {
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        })
        .ok_or(SignInError(
            "Identity provider endpoints must use HTTPS without embedded credentials.",
        ))
}

fn issuer_url(raw: &str) -> Result<Url, SignInError> {
    let url = endpoint_url(raw)?;
    if raw.len() > 512 || url.query().is_some() {
        return Err(SignInError(
            "Enter the exact HTTPS issuer from the provider metadata.",
        ));
    }
    Ok(url)
}

fn callback_url(headers: &HeaderMap, alias: &str) -> Result<String, AuthError> {
    if let Some(origin) = super::origin::verified(headers) {
        return Ok(format!("{origin}/login/{alias}/callback"));
    }
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AuthError("The dashboard callback has no host.".to_owned()))?;
    Ok(format!("http://{host}/login/{alias}/callback"))
}

fn authorization_url(provider: &Provider, flow: &Flow, state: &str) -> Result<Url, SignInError> {
    let mut authorize = endpoint_url(&flow.endpoints.authorize)?;
    let mut scopes = match provider.kind.as_str() {
        "github" => vec!["read:user"],
        "facebook" => vec!["public_profile"],
        _ => vec!["openid", "profile"],
    };
    for scope in provider.additional_scopes.split_ascii_whitespace() {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    let scope = scopes.join(if provider.kind == "facebook" {
        ","
    } else {
        " "
    });
    let mut parameters = authorize.query_pairs_mut();
    parameters.extend_pairs([
        ("response_type", "code"),
        ("client_id", &provider.client_id),
        ("redirect_uri", &flow.callback),
        ("state", state),
        ("scope", &scope),
    ]);
    if provider.kind != "facebook" {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(flow.verifier.as_bytes()));
        parameters
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge);
        if provider.kind != "github" {
            parameters.append_pair("nonce", &flow.nonce);
        }
    }
    parameters.finish();
    drop(parameters);
    Ok(authorize)
}

fn http_client() -> Result<Client, SignInError> {
    Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| SignInError("Could not start the identity provider HTTPS client."))
}

fn remote_json(request: reqwest::blocking::RequestBuilder) -> Result<Value, SignInError> {
    let failure = || SignInError("Could not verify the identity provider response.");
    let response = request
        .header("Accept", "application/json")
        .send()
        .map_err(|_| failure())?
        .error_for_status()
        .map_err(|_| failure())?;
    if !response.status().is_success() {
        return Err(failure());
    }
    let mut body = Vec::new();
    response
        .take(MAX_RESPONSE + 1)
        .read_to_end(&mut body)
        .map_err(|_| failure())?;
    if body.len() as u64 > MAX_RESPONSE {
        return Err(failure());
    }
    serde_json::from_slice::<Value>(&body)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(failure)
}

fn endpoints(client: &Client, provider: &Provider) -> Result<Endpoints, SignInError> {
    let oauth = match provider.kind.as_str() {
        "github" => Some((GITHUB_AUTHORIZE, GITHUB_TOKEN)),
        "facebook" => Some((FACEBOOK_AUTHORIZE, FACEBOOK_TOKEN)),
        _ => None,
    };
    if let Some((authorize, token)) = oauth {
        return Ok(Endpoints {
            authorize: authorize.to_owned(),
            token: token.to_owned(),
            jwks: None,
            basic: false,
        });
    }
    issuer_url(&provider.issuer)?;
    let location = format!(
        "{}/.well-known/openid-configuration",
        provider.issuer.trim_end_matches('/')
    );
    let metadata = remote_json(client.get(location))?;
    let auth = metadata.get("token_endpoint_auth_methods_supported");
    let basic = auth.is_none()
        || auth
            .and_then(Value::as_array)
            .is_some_and(|methods| methods.iter().any(|method| method == "client_secret_basic"));
    let post = auth
        .and_then(Value::as_array)
        .is_some_and(|methods| methods.iter().any(|method| method == "client_secret_post"));
    if metadata["issuer"] != provider.issuer || !(basic || post) {
        return Err(SignInError(
            "The OIDC discovery metadata does not match the configured issuer or client authentication.",
        ));
    }
    let address =
        |name| endpoint_url(metadata[name].as_str().unwrap_or_default()).map(|url| url.into());
    Ok(Endpoints {
        authorize: address("authorization_endpoint")?,
        token: address("token_endpoint")?,
        jwks: Some(address("jwks_uri")?),
        basic,
    })
}

fn finish(
    client: &Client,
    provider: &Provider,
    flow: &Flow,
    code: &str,
    db: &mut LocalDatabase,
) -> Result<Identity, SignInError> {
    let secret = resolve_secret(db, provider)?;
    if provider.kind == "facebook" {
        return facebook_identity(client, provider, flow, code, &secret);
    }
    let mut fields = vec![
        ("code", code),
        ("redirect_uri", flow.callback.as_str()),
        ("grant_type", "authorization_code"),
        ("code_verifier", flow.verifier.as_str()),
    ];
    let github = provider.kind == "github";
    let token_endpoint = if github {
        GITHUB_TOKEN
    } else {
        &flow.endpoints.token
    };
    let mut request = client.post(endpoint_url(token_endpoint)?);
    if !github && flow.endpoints.basic {
        request = request.basic_auth(
            form_component(&provider.client_id),
            Some(form_component(&secret)),
        );
    } else {
        fields.push(("client_id", &provider.client_id));
        fields.push(("client_secret", &secret));
    }
    let encoded = serde_urlencoded::to_string(fields)
        .map_err(|_| SignInError("Could not encode the OAuth exchange."))?;
    let token = remote_json(
        request
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(encoded),
    )?;
    if github {
        let access = access_token(&token)?;
        let profile = remote_json(
            client
                .get(GITHUB_PROFILE)
                .bearer_auth(access)
                .header("User-Agent", "PatchRocket"),
        )?;
        return oauth_identity(provider, &profile);
    }
    let token = token["id_token"]
        .as_str()
        .filter(|token| valid_token(token, 32768))
        .ok_or(SignInError("The provider did not return a valid ID token."))?;
    let jwks = flow.endpoints.jwks.as_deref().ok_or(SignInError(
        "The provider did not supply a signing-key endpoint.",
    ))?;
    let keys = remote_json(client.get(endpoint_url(jwks)?))?;
    verify_token(provider, &flow.nonce, token, &keys, now())
}

fn access_token(response: &Value) -> Result<&str, SignInError> {
    response["access_token"]
        .as_str()
        .filter(|token| valid_token(token, 4096))
        .ok_or(SignInError(
            "The provider did not return a valid access token.",
        ))
}

fn facebook_identity(
    client: &Client,
    provider: &Provider,
    flow: &Flow,
    code: &str,
    secret: &str,
) -> Result<Identity, SignInError> {
    let token = remote_json(client.get(FACEBOOK_TOKEN).query(&[
        ("client_id", provider.client_id.as_str()),
        ("code", code),
        ("redirect_uri", &flow.callback),
        ("client_secret", secret),
    ]))?;
    let access = access_token(&token)?;
    let proof = facebook_proof(access, secret);
    let profile = remote_json(
        client
            .get(FACEBOOK_PROFILE)
            .bearer_auth(access)
            .header("User-Agent", "PatchRocket")
            .query(&[("fields", "id,name"), ("appsecret_proof", &proof)]),
    )?;
    oauth_identity(provider, &profile)
}

fn facebook_proof(access: &str, secret: &str) -> String {
    hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        access.as_bytes(),
    )
    .as_ref()
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect()
}

fn valid_reference(reference: &str) -> bool {
    reference.split_once(':').is_some_and(|(manager, name)| {
        valid_alias(manager)
            && (1..=1024).contains(&name.len())
            && !name.starts_with('-')
            && !name.bytes().any(|byte| byte < b' ')
    })
}

fn resolve_secret(db: &mut LocalDatabase, provider: &Provider) -> Result<String, SignInError> {
    if let Some(reference) = &provider.reference {
        let result = match db {
            LocalDatabase::Sqlite(db) => crate::secrets::bundle(db, reference),
            LocalDatabase::Postgres(db) => crate::secrets::bundle_postgres(db.as_mut(), reference),
        };
        let bundle =
            result.map_err(|_| SignInError("The identity provider credential is unavailable."))?;
        let secret = bundle["client_secret"].as_str().unwrap_or_default();
        return valid_token(secret, 4096)
            .then(|| secret.to_owned())
            .ok_or(SignInError("The identity provider credential is invalid."));
    }
    decrypt(provider, &app_secret()?)
}

fn oauth_identity(provider: &Provider, profile: &Value) -> Result<Identity, SignInError> {
    let absent = || SignInError("The provider profile did not include a stable account ID.");
    let subject = match &profile["id"] {
        Value::String(value) => value.clone(),
        Value::Number(value) if value.is_u64() => value.to_string(),
        _ => return Err(absent()),
    };
    if !(1..=31).contains(&subject.len())
        || subject.starts_with('0')
        || !subject.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(absent());
    }
    let label = profile
        .get("name")
        .filter(|value| !value.is_null())
        .unwrap_or(&profile["login"])
        .as_str()
        .filter(|label| valid_identity_text(label) && !label.trim().is_empty())
        .unwrap_or(&subject)
        .to_owned();
    Ok(Identity {
        alias: provider.alias.clone(),
        version: provider.version.clone(),
        subject,
        label,
        claims: Vec::new(),
    })
}

fn valid_identity_text(text: &str) -> bool {
    !text.is_empty() && text.len() <= 255 && !text.bytes().any(|byte| byte < b' ')
}

fn form_component(value: &str) -> String {
    let mut query = Url::parse("https://localhost/").expect("literal URL");
    query.query_pairs_mut().append_pair("", value);
    query
        .query()
        .unwrap_or_default()
        .trim_start_matches('=')
        .to_owned()
}

fn app_secret() -> Result<String, SignInError> {
    let secret = std::env::var("APP_SECRET")
        .ok()
        .or_else(|| {
            std::fs::read_to_string("var/app-secret")
                .ok()
                .map(|file| file.trim().to_owned())
        })
        .filter(|secret| secret.len() >= 32)
        .ok_or(SignInError(
            "A stable application secret of at least 32 characters is required.",
        ))?;
    Ok(secret)
}

fn decrypt(provider: &Provider, master: &str) -> Result<String, SignInError> {
    let failed = || SignInError("The identity provider credential is unavailable.");
    let hmac = cipher_key(provider, master);
    let cipher = XSalsa20Poly1305::new_from_slice(hmac.as_ref()).map_err(|_| failed())?;
    let encoded = provider
        .secret
        .as_deref()
        .filter(|secret| secret.len() <= 6000)
        .ok_or_else(failed)?;
    let bytes = STANDARD.decode(encoded).map_err(|_| failed())?;
    if bytes.len() < 40 {
        return Err(failed());
    }
    let (nonce, ciphertext) = bytes.split_at(24);
    let secret = cipher
        .decrypt(nonce.into(), ciphertext)
        .map_err(|_| failed())?;
    String::from_utf8(secret)
        .ok()
        .filter(|secret| valid_token(secret, 4096))
        .ok_or_else(failed)
}

fn cipher_key(provider: &Provider, master: &str) -> hmac::Tag {
    let context = format!(
        "patchrocket-settings-v1:dashboard-idp:{}:{}:{}",
        provider.alias, provider.issuer, provider.client_id
    );
    hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, master.as_bytes()),
        context.as_bytes(),
    )
}

fn verify_token(
    provider: &Provider,
    nonce: &str,
    token: &str,
    keys: &Value,
    timestamp: i64,
) -> Result<Identity, SignInError> {
    let invalid = || SignInError("The ID token signature or lifetime could not be verified.");
    let (signed, sig) = token.rsplit_once('.').ok_or_else(invalid)?;
    let (header, claims) = signed.split_once('.').ok_or_else(invalid)?;
    let header = decode_part(header)?;
    let key_id = header["kid"]
        .as_str()
        .filter(|key| valid_token(key, 255))
        .ok_or_else(invalid)?;
    if header["alg"] != "RS256" || header.get("crit").is_some() || header.get("b64").is_some() {
        return Err(invalid());
    }
    let mut matching = keys["keys"].as_array().into_iter().flatten().filter(|key| {
        key["kid"] == key_id
            && key["kty"] == "RSA"
            && key.get("use").is_none_or(|value| value == "sig")
            && key.get("alg").is_none_or(|value| value == "RS256")
            && key.get("key_ops").is_none_or(|operations| {
                operations
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item == "verify"))
            })
    });
    let key = matching.next().ok_or_else(invalid)?;
    if matching.next().is_some() {
        return Err(invalid());
    }
    let decode_key = |name| {
        key[name]
            .as_str()
            .filter(|component| component.len() <= 1600)
            .and_then(|component| URL_SAFE_NO_PAD.decode(component).ok())
            .ok_or_else(invalid)
    };
    let modulus = decode_key("n")?;
    let exponent = decode_key("e")?;
    let signature = URL_SAFE_NO_PAD.decode(sig).map_err(|_| invalid())?;
    let rsa = signature::RsaPublicKeyComponents {
        n: &modulus,
        e: &exponent,
    };
    rsa.verify(
        &signature::RSA_PKCS1_2048_8192_SHA256,
        signed.as_bytes(),
        &signature,
    )
    .map_err(|_| invalid())?;
    validate_claims(provider, nonce, &decode_part(claims)?, timestamp)
}

fn decode_part(value: &str) -> Result<Value, SignInError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object)
        .ok_or(SignInError("The ID token could not be decoded."))
}

fn validate_claims(
    provider: &Provider,
    nonce: &str,
    claims: &Value,
    timestamp: i64,
) -> Result<Identity, SignInError> {
    let unmatched = || SignInError("The ID token did not match the sign-in request.");
    let audience = match &claims["aud"] {
        Value::String(value) => vec![value.as_str()],
        Value::Array(values) => values
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(unmatched)?,
        _ => return Err(unmatched()),
    };
    if claims["iss"] != provider.issuer
        || !audience.contains(&provider.client_id.as_str())
        || ((audience.len() > 1 || claims.get("azp").is_some())
            && claims["azp"] != provider.client_id)
        || claims["exp"]
            .as_i64()
            .is_none_or(|expires| expires <= timestamp)
        || claims["iat"]
            .as_i64()
            .is_none_or(|issued| !(timestamp - 900..=timestamp + 60).contains(&issued))
        || claims
            .get("nbf")
            .is_some_and(|start| start.as_i64().is_none_or(|start| start > timestamp))
        || claims["nonce"]
            .as_str()
            .is_none_or(|value| !constant_eq(value, nonce))
    {
        return Err(unmatched());
    }
    let subject = claims["sub"]
        .as_str()
        .filter(|subject| valid_identity_text(subject))
        .ok_or_else(unmatched)?;
    let label = claims["name"]
        .as_str()
        .filter(|label| valid_identity_text(label) && !label.trim().is_empty())
        .unwrap_or(subject);
    let mapped = match claims.get(&provider.claim) {
        Some(Value::Array(values)) => values
            .iter()
            .take(200)
            .filter_map(Value::as_str)
            .filter(|claim| valid_identity_text(claim))
            .map(str::to_owned)
            .collect(),
        Some(Value::String(value)) if valid_identity_text(value) => vec![value.clone()],
        _ => Vec::new(),
    };
    Ok(Identity {
        alias: provider.alias.clone(),
        version: provider.version.clone(),
        subject: subject.to_owned(),
        label: label.to_owned(),
        claims: mapped,
    })
}

fn valid_token(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && !value.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
}

fn set_flow_cookie(
    response: &mut Response,
    alias: &str,
    value: &str,
    age: u16,
) -> Result<(), AuthError> {
    let cookie = HeaderValue::from_str(&format!(
        "{FLOW_COOKIE}={value}; Path=/login/{alias}/callback; Max-Age={age}; HttpOnly; SameSite=Lax"
    ))
    .map_err(|error| AuthError(error.to_string()))?;
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(())
}

fn sign_in_failed(target: Option<&str>) -> Response {
    let mut fields = vec![("oauth_error", "1")];
    if let Some(target) = target {
        fields.push(("return", target));
    }
    let fields = serde_urlencoded::to_string(fields).unwrap_or_else(|_| "oauth_error=1".to_owned());
    Redirect::to(&format!("/login?{fields}")).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Provider {
        serde_json::from_value(json!({
            "alias":"fixture", "type":"oidc", "issuer":"https://id.example.invalid",
            "client_id":"client", "version":"v1", "claim":"groups", "default_role":"viewer",
            "subjects": {"allowed":"operator"}, "claims":{"release":"admin","blocked":""},
            "secret":"bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5uWpleS6rM9dvIuF3ONU2PdPHXUXSbCPRHEYFzEnM7rLPau2k="
        })).unwrap()
    }

    #[test]
    fn opens_legacy_libsodium_secret_and_binds_provider_context() {
        let mut provider = fixture();
        let master = "fixture-master-that-is-at-least-32-bytes";
        assert_eq!(decrypt(&provider, master).unwrap(), "fixture-only-secret");
        provider.client_id = "other".to_owned();
        assert!(decrypt(&provider, master).is_err());
    }

    #[test]
    fn verifies_rs256_and_rejects_nonce_expiry_or_tampered_signature() {
        let provider = fixture();
        let token = concat!(
            "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ.",
            "eyJpc3MiOiJodHRwczovL2lkLmV4YW1wbGUuaW52YWxpZCIsInN1YiI6Im9wZXJhdG9yLTEyMyIsIm5hbWUiOiJGaXh0dXJlIG9wZXJhdG9yIiwiYXVkIjoiY2xpZW50Iiwibm9uY2UiOiJmaXh0dXJlLW5vbmNlIiwiaWF0IjoxOTAwMDAwMDAwLCJleHAiOjE5MDAwMDA2MDAsImdyb3VwcyI6WyJyZWxlYXNlIl19.",
            "RQ35qjEFB0ZVkukTu4fNy40HfvVjFE66Q-QCKSBhWhxromaHf2axzWUv9_3Vrn_QmFNKWds_aWCDrk0LPKjjdlEjeh-QTQ57OaIc6uSiLJgpAXHDzoFoN7_5J9bjxMx-p45hgkR-vqMLDtpSKlZTStGJDykgvuv38DcjzjEpbDzqb7X6L6YcNIxHDe7gyYXBECwwr0I7BEBQY13hzR7c87sFssu6LmYf5RvuSZxd1gJwVDVY9VsRsEhir0ziq_a4W2-ctrLwwXpLSUmc2mIHieJgh9rgSlchD1Q9ZuGmW0mBEURYnT-iow17F9DytovekGo-JfRqxsUR3S5RniEoIw"
        );
        let keys = json!({"keys":[{
            "kty":"RSA","kid":"fixture","use":"sig","alg":"RS256","e":"AQAB",
            "n":"zEoYWn5BnDskDxYjW67cQ5GsiuU20ZngbArgizut8lrfQubMEIvRNbcb_9hv00pp6sY_kkqBLMIrFTNICcfC21D3CFlIhaelsdWNz1--Ll42oWe4VPK5pZ5RkmQHNib7_WKxwUWe-1fLpYlq6WaaUlIEfLuGgPaHGqNMveHx192IFjsO6jhqVneyERfaAH971JXDA3iZTHoV5wW5r-VjHwFlu0LGDzRLc0UKbOad_YG0yPygym7T4N0xMhusu5HQUhHand4F4OFXYe8Y44gGneU4k6zIwi06tGqNjg9qVaMZMRDoN1gQBRBNyNDQur_f3DUDHkul1o_iCdB5UULHUQ"
        }]});
        let now = 1_900_000_100;
        let identity = verify_token(&provider, "fixture-nonce", token, &keys, now).unwrap();
        assert_eq!(identity.subject, "operator-123");
        assert_eq!(provider.role(&identity), Some("admin"));
        assert!(verify_token(&provider, "wrong", token, &keys, now).is_err());
        assert!(verify_token(&provider, "fixture-nonce", token, &keys, now + 500).is_err());
        let mut other = provider.clone();
        other.client_id = "different-client".to_owned();
        assert!(verify_token(&other, "fixture-nonce", token, &keys, now).is_err());
        other.client_id = provider.client_id.clone();
        other.issuer = "https://other.invalid".to_owned();
        assert!(verify_token(&other, "fixture-nonce", token, &keys, now).is_err());
        let corrupted = format!("{}AAA", &token[..token.len() - 3]);
        assert!(verify_token(&provider, "fixture-nonce", &corrupted, &keys, now).is_err());
    }

    #[test]
    fn subject_precedence_and_claim_denials_take_priority() {
        let provider = fixture();
        let mut identity = Identity {
            alias: provider.alias.clone(),
            version: provider.version.clone(),
            label: "Account".to_owned(),
            subject: "allowed".to_owned(),
            claims: vec!["release".to_owned(), "blocked".to_owned()],
        };
        assert_eq!(provider.role(&identity), Some("operator"));
        identity.subject = "unspecified".to_owned();
        assert_eq!(provider.role(&identity), None);
        identity.claims.pop();
        assert_eq!(provider.role(&identity), Some("admin"));
        identity.claims.clear();
        assert_eq!(provider.role(&identity), Some("viewer"));
    }

    #[test]
    fn github_uses_fixed_endpoints_and_pkce_and_maps_the_numeric_account_id() {
        let mut provider = fixture();
        provider.kind = "github".to_owned();
        provider.issuer = GITHUB_ISSUER.to_owned();
        provider.additional_scopes = "read:user user:email".to_owned();
        provider.subjects = json!({"1234":"operator","9876":""});
        assert!(provider.usable());
        assert_eq!(provider.label(), "GitHub");
        let flow = Flow {
            link: None,
            version: provider.version.clone(),
            callback: "http://localhost/login/fixture/callback".to_owned(),
            nonce: "unused".to_owned(),
            verifier: "verifier".to_owned(),
            return_path: None,
            endpoints: endpoints(&http_client().unwrap(), &provider).unwrap(),
        };
        assert_eq!(flow.endpoints.token, GITHUB_TOKEN);
        assert!(flow.endpoints.jwks.is_none());
        let url = authorization_url(&provider, &flow, "state").unwrap();
        assert_eq!(url.host_str(), Some("github.com"));
        assert_eq!(url.path(), "/login/oauth/authorize");
        let parameters = url.query_pairs().collect::<HashMap<_, _>>();
        assert_eq!(parameters["scope"], "read:user user:email");
        assert_eq!(parameters["code_challenge_method"], "S256");
        assert_eq!(parameters["state"], "state");
        assert!(!parameters.contains_key("nonce"));

        let user = oauth_identity(
            &provider,
            &json!({"id":1234,"name":"Fixture user","login":"mutable-handle","roles":["admin"]}),
        )
        .unwrap();
        assert_eq!(user.subject, "1234");
        assert_eq!(user.label, "Fixture user");
        assert_eq!(provider.role(&user), Some("operator"));
        assert!(user.claims.is_empty());
        let blocked = oauth_identity(&provider, &json!({"id":"9876","login":"someone"})).unwrap();
        assert_eq!(provider.role(&blocked), None);
        for id in [
            json!("admin"),
            json!("01"),
            json!(0),
            json!(-10),
            Value::Null,
        ] {
            assert!(oauth_identity(&provider, &json!({"id": id, "login":"1234"})).is_err());
        }
    }

    #[test]
    fn facebook_binds_links_to_the_client_and_uses_graph_appsecret_proof() {
        let mut provider = fixture();
        provider.kind = "facebook".to_owned();
        provider.issuer = FACEBOOK_ISSUER.to_owned();
        provider.additional_scopes = "email public_profile".to_owned();
        let endpoints = endpoints(&http_client().unwrap(), &provider).unwrap();
        assert_eq!(endpoints.token, FACEBOOK_TOKEN);
        assert!(endpoints.jwks.is_none());
        let flow = Flow {
            link: None,
            version: provider.version.clone(),
            callback: "http://localhost/login/fixture/callback".to_owned(),
            nonce: "unused".to_owned(),
            verifier: "unused".to_owned(),
            return_path: None,
            endpoints,
        };
        let url = authorization_url(&provider, &flow, "state").unwrap();
        assert_eq!(url.path(), "/v25.0/dialog/oauth");
        let parameters = url.query_pairs().collect::<HashMap<_, _>>();
        assert_eq!(parameters["scope"], "public_profile,email");
        assert_eq!(parameters["state"], "state");
        assert!(!parameters.contains_key("nonce"));
        assert!(!parameters.contains_key("code_challenge"));
        assert_eq!(
            facebook_proof("fixture-token", "fixture-secret"),
            "88552bcfc4e604ae737b7b224ffa5123aa0153c71dd1c5f0a02c3eeffd7fa0c7"
        );

        let identity =
            oauth_identity(&provider, &json!({"id":"1234","name":"Fixture user"})).unwrap();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE operator_settings (id TEXT PRIMARY KEY, data TEXT NOT NULL);",
        )
        .unwrap();
        let id = digest(r#"["https://www.facebook.com","client","1234"]"#);
        db.execute(
            "INSERT INTO operator_settings VALUES (?1, '{}')",
            [format!("auth:link:{id}")],
        )
        .unwrap();
        assert!(
            read_setting(&db, &link_key(&identity, &provider).unwrap())
                .unwrap()
                .is_some()
        );
        provider.client_id = "other".to_owned();
        assert!(
            read_setting(&db, &link_key(&identity, &provider).unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn binds_flow_to_browser_and_consumes_only_once() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let flow = Flow {
            link: None,
            version: "v1".to_owned(),
            callback: "http://localhost/login/fixture/callback".to_owned(),
            nonce: "nonce".to_owned(),
            verifier: "verifier".to_owned(),
            return_path: None,
            endpoints: Endpoints {
                authorize: "https://id.example.invalid/auth".to_owned(),
                token: String::new(),
                jwks: None,
                basic: true,
            },
        };
        let build = authorization_url(&fixture(), &flow, "state").unwrap();
        let parameters = build.query_pairs().collect::<HashMap<_, _>>();
        assert_eq!(parameters["code_challenge_method"], "S256");
        assert_eq!(
            parameters["code_challenge"],
            URL_SAFE_NO_PAD.encode(Sha256::digest("verifier"))
        );
        assert_eq!(parameters["nonce"], "nonce");
        db.execute(
            "INSERT INTO rust_oidc_flows VALUES (?1, 'fixture', ?2, ?3, ?4)",
            params![
                digest("state"),
                digest("browser"),
                super::now() + 60,
                serde_json::to_string(&flow).unwrap()
            ],
        )
        .unwrap();
        assert!(
            consume_flow(&db, "fixture", "state", "wrong")
                .unwrap()
                .is_none()
        );
        assert!(
            consume_flow(&db, "other", "state", "browser")
                .unwrap()
                .is_none()
        );
        assert!(
            consume_flow(&db, "fixture", "state", "browser")
                .unwrap()
                .is_some()
        );
        assert!(
            consume_flow(&db, "fixture", "state", "browser")
                .unwrap()
                .is_none()
        );
    }
}
