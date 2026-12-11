use super::super::account;
use std::collections::{BTreeMap, HashMap};

use axum::{
    Form, Json, Router,
    extract::{Multipart, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use crypto_secretbox::{
    XSalsa20Poly1305,
    aead::{Aead, KeyInit},
};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    AuthError, FACEBOOK_ISSUER, GITHUB_ISSUER, LocalDatabase, LocalState, Provider, SignInError,
    app_secret, callback_url, cipher_key, get_provider, issuer_url, random_hex, run_auth,
    valid_alias, valid_reference, valid_token,
};

const DESTINATION: &str = "/settings/access#identity-providers";
const EDIT: &str = "access-provider";
const REMOVE: &str = "access-provider-remove";

pub(super) fn routes() -> Router<LocalState> {
    Router::new()
        .route("/api/settings/access/provider", post(multipart_provider))
        .route("/settings/access/provider", post(form_provider))
        .route("/settings/access/provider-remove", post(remove_provider))
}

pub(in crate::auth) fn page(
    db: &Connection,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<(Value, Value), AuthError> {
    let mut statement =
        db.prepare("SELECT data FROM operator_settings WHERE id LIKE 'auth:idp:%' ORDER BY id")?;
    let records = statement.query_map([], |row| row.get::<_, String>(0))?;
    let records = records.collect::<Result<Vec<_>, _>>()?;
    page_from_records(records, headers, query, crate::auth::origin::sqlite(db)?)
}

pub(in crate::auth) fn postgres_page(
    db: &mut ::postgres::Client,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<(Value, Value), AuthError> {
    let (mut data, csrf) = page_from_records(
        super::postgres_records(db)?,
        headers,
        query,
        crate::auth::origin::postgres(db)?,
    )?;
    data["identity_providers_only"] = json!(true);
    Ok((data, csrf))
}

fn page_from_records(
    records: Vec<String>,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
    origin: Option<String>,
) -> Result<(Value, Value), AuthError> {
    let callback = |alias: &str| match &origin {
        Some(origin) => Ok(format!("{origin}/login/{alias}/callback")),
        None => callback_url(headers, alias),
    };
    let labels = json!({"oidc":"OpenID Connect","microsoft":"Microsoft Entra ID","google":"Google","github":"GitHub","facebook":"Facebook Login"});
    let mut providers = serde_json::Map::new();
    for record in records {
        let provider: Provider = serde_json::from_str(&record)?;
        if !valid_alias(&provider.alias) || labels.get(&provider.kind).is_none() {
            continue;
        }
        let alias = provider.alias.clone();
        let data = json!({
            "alias": alias, "type": provider.kind, "issuer": provider.issuer, "client_id": provider.client_id,
            "default_role": provider.default_role, "additional_scopes": provider.additional_scopes,
            "claim": provider.claim, "subjects": provider.subjects, "claims": provider.claims,
            "has_secret": provider.secret.is_some(), "reference": provider.reference, "callback": callback(&provider.alias)?
        });
        providers.insert(alias, data);
    }
    let editing = query
        .get("provider")
        .and_then(|alias| providers.get(alias))
        .cloned();
    let kind = query.get("type").filter(|kind| labels.get(*kind).is_some());
    let data = json!({
        "enabled": true, "public_origin":origin, "accounts": {}, "types": labels, "providers": providers,
        "editing_provider": editing, "access_view": query.get("add").filter(|view| view.as_str() == "provider"),
        "provider_type": kind, "callback_template": callback("callback-alias")?,
        "roles": {"viewer":"Viewer","operator":"Operator","admin":"Administrator"},
        "vault_destinations": [],
    });
    let csrf = json!({
        "provider": super::super::form_token(headers, EDIT),
        "public-origin": crate::auth::origin::token(headers),
        "provider-remove": super::super::form_token(headers, REMOVE),
    });
    Ok((data, csrf))
}

async fn multipart_provider(
    State(state): State<LocalState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let mut fields = HashMap::new();
    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => {
                let Some(name) = field.name().map(str::to_owned) else {
                    continue;
                };
                if field.file_name().is_some() || fields.contains_key(&name) {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "Send one text value for each provider setting.",
                    );
                }
                let Ok(value) = field.text().await else {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "Send one text value for each provider setting.",
                    );
                };
                fields.insert(name, value);
            }
            Ok(None) => break,
            Err(_) => return error(StatusCode::BAD_REQUEST, "Send valid provider settings."),
        }
    }
    save_provider(state, headers, fields, true).await
}

async fn form_provider(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response {
    save_provider(state, headers, fields, false).await
}

async fn save_provider(
    state: LocalState,
    headers: HeaderMap,
    fields: HashMap<String, String>,
    json_response: bool,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let token = field(&fields, "_token");
        match &mut db {
            LocalDatabase::Sqlite(db) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let principal = match guard(super::super::principal(&tx, &headers)?, &headers, EDIT, token) {
                    Ok(principal) => principal,
                    Err(response) => return Ok(response),
                };
                let config = match parse_provider(&fields, |alias| get_provider(&tx, alias)) {
                    Ok(config) => config,
                    Err(issue) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, issue.0)),
                };
                write_provider(&tx, &config)?;
                account::audit(&tx, "provider.saved", json!({
                    "actor":principal.actor(), "provider":config.alias, "type":config.kind
                }))?;
                tx.commit()?;
            }
            LocalDatabase::Postgres(db) => {
                let mut tx = db.transaction()?;
                let principal = match guard(crate::auth::postgres::principal(&mut tx, &headers)?, &headers, EDIT, token) {
                    Ok(principal) => principal,
                    Err(response) => return Ok(response),
                };
                let alias = field(&fields, "alias").trim().to_ascii_lowercase();
                if valid_alias(&alias) {
                    super::storage::lock_provider(&mut tx, &alias)?;
                }
                let config = match parse_provider(&fields, |alias| super::storage::postgres_provider(&mut tx, alias)) {
                    Ok(config) => config,
                    Err(issue) => return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, issue.0)),
                };
                tx.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                     &[&format!("auth:idp:{}", config.alias), &serde_json::to_string(&config)?])?;
                account::postgres_account::audit(&mut tx, "provider.saved", json!({
                    "actor":principal.actor(), "provider":config.alias, "type":config.kind
                }))?;
                tx.commit()?;
            }
        }
        Ok(if json_response {
            Json(json!({"redirect": DESTINATION})).into_response()
        } else {
            Redirect::to(DESTINATION).into_response()
        })
    })
    .await
}

#[derive(Deserialize)]
struct Remove {
    alias: String,
    #[serde(rename = "_token")]
    token: String,
}

async fn remove_provider(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<Remove>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        if let Err(response) = guard(db.principal(&headers)?, &headers, REMOVE, &form.token) {
            return Ok(response);
        }
        if !valid_alias(&form.alias) {
            return Ok(error(
                StatusCode::NOT_FOUND,
                "The identity provider does not exist.",
            ));
        }
        let id = format!("auth:idp:{}", form.alias);
        match &mut db {
            LocalDatabase::Sqlite(db) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let principal = match guard(
                    super::super::principal(&tx, &headers)?,
                    &headers,
                    REMOVE,
                    &form.token,
                ) {
                    Ok(principal) => principal,
                    Err(response) => return Ok(response),
                };
                if tx.execute("DELETE FROM operator_settings WHERE id=?1", [&id])? > 0 {
                    account::audit(
                        &tx,
                        "provider.removed",
                        json!({
                            "actor":principal.actor(), "provider":form.alias
                        }),
                    )?;
                }
                tx.commit()?;
            }
            LocalDatabase::Postgres(db) => {
                let mut tx = db.transaction()?;
                let principal = match guard(
                    crate::auth::postgres::principal(&mut tx, &headers)?,
                    &headers,
                    REMOVE,
                    &form.token,
                ) {
                    Ok(principal) => principal,
                    Err(response) => return Ok(response),
                };
                super::storage::lock_provider(&mut tx, &form.alias)?;
                if tx.execute("DELETE FROM operator_settings WHERE id=$1", &[&id])? > 0 {
                    account::postgres_account::audit(
                        &mut tx,
                        "provider.removed",
                        json!({
                            "actor":principal.actor(), "provider":form.alias
                        }),
                    )?;
                }
                tx.commit()?;
            }
        }
        Ok(Redirect::to(DESTINATION).into_response())
    })
    .await
}

fn guard(
    user: Option<crate::auth::Principal>,
    headers: &HeaderMap,
    purpose: &str,
    token: &str,
) -> Result<crate::auth::Principal, Response> {
    let Some(user) = user else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"Sign in to continue.","login":"/login"})),
        )
            .into_response());
    };
    if user.role != "admin" {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Your dashboard role does not allow this action.",
        ));
    }
    if !super::super::valid_form_token(headers, purpose, token) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Your settings session expired. Reload the page and try again.",
        ));
    }
    Ok(user)
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error":message}))).into_response()
}

fn field<'a>(fields: &'a HashMap<String, String>, name: &str) -> &'a str {
    fields.get(name).map_or("", String::as_str)
}

fn parse_provider(
    fields: &HashMap<String, String>,
    previous: impl FnOnce(&str) -> Result<Option<Provider>, AuthError>,
) -> Result<Provider, SignInError> {
    let alias = field(fields, "alias").trim().to_ascii_lowercase();
    let kind = field(fields, "type");
    let client = field(fields, "client_id").trim();
    let scope = field(fields, "additional_scopes").trim();
    let claim = field(fields, "claim").trim();
    let default = field(fields, "default_role");
    let identifier = |value: &str| {
        value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    };
    if !valid_alias(&alias)
        || !matches!(
            kind,
            "oidc" | "google" | "microsoft" | "github" | "facebook"
        )
        || !(1..=255).contains(&client.len())
        || !identifier(client)
        || !matches!(default, "" | "viewer")
        || claim.len() > 64
        || !identifier(claim)
        || scope.len() > 255
        || (!scope.is_empty()
            && !scope.split(' ').all(|scope| {
                !scope.is_empty()
                    && scope.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'_' | b':' | b'/' | b'.' | b'-')
                    })
            }))
    {
        return Err(SignInError(
            "Check the provider alias, client ID, scopes and default access.",
        ));
    }
    let issuer = match kind {
        "google" => "https://accounts.google.com".to_owned(),
        "github" => GITHUB_ISSUER.to_owned(),
        "facebook" => FACEBOOK_ISSUER.to_owned(),
        "microsoft" => entra_issuer(field(fields, "issuer").trim())?,
        _ => field(fields, "issuer").trim().to_owned(),
    };
    issuer_url(&issuer)?;
    let subjects = rules(field(fields, "subjects"))?;
    let claims = rules(field(fields, "claims"))?;
    if !claims.is_empty() && (claim.is_empty() || matches!(kind, "github" | "facebook")) {
        return Err(SignInError(
            "Claim mapping requires an OIDC provider and a claim name.",
        ));
    }
    let failed = || SignInError("Identity provider settings could not be saved.");
    let mut provider = Provider {
        alias,
        issuer,
        kind: kind.to_owned(),
        client_id: client.to_owned(),
        claim: claim.to_owned(),
        additional_scopes: scope.to_owned(),
        default_role: default.to_owned(),
        subjects: json!(subjects),
        claims: json!(claims),
        reference: None,
        version: random_hex::<16>().map_err(|_| failed())?,
        secret: None,
    };
    let secret = field(fields, "secret");
    let reference = field(fields, "reference").trim();
    if !reference.is_empty() {
        if !secret.is_empty() || !valid_reference(reference) {
            return Err(SignInError(
                "Enter one valid credential reference or a client secret.",
            ));
        }
        provider.reference = Some(reference.to_owned());
    } else if secret.is_empty() {
        let previous = previous(&provider.alias).map_err(|_| failed())?;
        provider.secret = previous
            .filter(|previous| {
                previous.kind == provider.kind
                    && previous.issuer == provider.issuer
                    && previous.client_id == provider.client_id
            })
            .and_then(|previous| previous.secret);
        if provider.secret.is_none() {
            return Err(SignInError(
                "Enter the client secret or select a managed credential.",
            ));
        }
    } else {
        if !valid_token(secret, 4096) {
            return Err(SignInError("Enter a valid single-line client secret."));
        }
        provider.secret = Some(encrypt(&provider, &app_secret()?, secret)?);
    }
    Ok(provider)
}

fn write_provider(db: &Connection, provider: &Provider) -> Result<(), AuthError> {
    db.execute(
        "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)
         ON CONFLICT (id) DO UPDATE SET data = excluded.data",
        params![
            format!("auth:idp:{}", provider.alias),
            serde_json::to_string(provider)?
        ],
    )?;
    Ok(())
}

fn entra_issuer(issuer: &str) -> Result<String, SignInError> {
    const PREFIX: &str = "https://login.microsoftonline.com/";
    const SUFFIX: &str = "/v2.0";
    let tenant = issuer
        .strip_prefix(PREFIX)
        .and_then(|issuer| issuer.strip_suffix(SUFFIX))
        .unwrap_or(issuer);
    if tenant.len() != 36
        || !tenant.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        return Err(SignInError(
            "Enter the Microsoft Entra tenant ID or its tenant-specific v2 issuer.",
        ));
    }
    Ok(format!("{PREFIX}{}{SUFFIX}", tenant.to_ascii_lowercase()))
}

fn rules(input: &str) -> Result<BTreeMap<String, String>, SignInError> {
    if input.len() > 20000 {
        return Err(SignInError("Role mappings are limited to 20 KB."));
    }
    let mut rules = BTreeMap::new();
    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let (key, role) = line.split_once('=').ok_or(SignInError(
            "Enter each role mapping on its own line as value=role.",
        ))?;
        let (key, role) = (key.trim(), role.trim());
        if !matches!(role, "viewer" | "operator" | "admin" | "deny") {
            return Err(SignInError(
                "Enter each role mapping on its own line as value=role.",
            ));
        }
        if key.is_empty()
            || key.len() > 255
            || key.bytes().any(|byte| byte < b' ')
            || rules
                .insert(
                    key.to_owned(),
                    if role == "deny" {
                        String::new()
                    } else {
                        role.to_owned()
                    },
                )
                .is_some()
        {
            return Err(SignInError(
                "Role mappings must have distinct, non-empty values.",
            ));
        }
    }
    Ok(rules)
}

fn encrypt(provider: &Provider, master: &str, secret: &str) -> Result<String, SignInError> {
    let failed = || SignInError("The identity provider credential could not be encrypted.");
    let key = cipher_key(provider, master);
    let cipher = XSalsa20Poly1305::new_from_slice(key.as_ref()).map_err(|_| failed())?;
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(|_| failed())?;
    let encrypted = cipher
        .encrypt((&nonce).into(), secret.as_bytes())
        .map_err(|_| failed())?;
    Ok(STANDARD.encode([nonce.as_slice(), encrypted.as_slice()].concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_settings_accept_exactly_one_valid_credential_source() {
        let db = Connection::open_in_memory().unwrap();
        let mut fields = [
            ("alias", "example"),
            ("type", "facebook"),
            ("client_id", "client"),
            ("reference", "vault:dashboard/identity"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
        let provider = parse_provider(&fields, |alias| get_provider(&db, alias)).unwrap();
        assert_eq!(provider.issuer, FACEBOOK_ISSUER);
        assert_eq!(
            provider.reference.as_deref(),
            Some("vault:dashboard/identity")
        );
        assert!(provider.secret.is_none());
        assert!(provider.usable());
        fields.insert("secret".to_owned(), "fixture-secret".to_owned());
        assert!(parse_provider(&fields, |alias| get_provider(&db, alias)).is_err());
        fields.remove("secret");
        fields.insert("reference".to_owned(), "vault:-option".to_owned());
        assert!(parse_provider(&fields, |alias| get_provider(&db, alias)).is_err());
        fields.insert(
            "reference".to_owned(),
            "vault:dashboard/identity".to_owned(),
        );
        fields.insert("claim".to_owned(), "groups".to_owned());
        fields.insert("claims".to_owned(), "operators=admin".to_owned());
        assert!(parse_provider(&fields, |alias| get_provider(&db, alias)).is_err());
    }
}
