use crate::secrets::reference_check;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Form, Json, Router,
    extract::{Multipart, Path as RoutePath, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header, uri::Authority},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::dashboard;

mod account;
pub(crate) mod docker_access;
#[path = "oauth.rs"]
mod oauth;
pub(crate) mod origin;
pub(crate) mod plan_review;
mod postgres;

const BOOTSTRAP: &str = "auth:bootstrap";
const SESSION: &str = "patchrocket_session";
const FORM_TOKEN: &str = "patchrocket_form";
const DUMMY_HASH: &str = "$2y$12$RjoNCF6pYT8eKdRsRTC3uOVcoT8F4wScQiJ4000cnVSiBM/5ZUFPa";

pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS rust_dashboard_sessions (
    id TEXT PRIMARY KEY, username TEXT NOT NULL, version TEXT NOT NULL,
    created_at INTEGER NOT NULL, active_at INTEGER NOT NULL, verified_at INTEGER NOT NULL
);";

pub fn install(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    db.execute_batch(oauth::SCHEMA)
}

pub(crate) fn postgres_schema() -> String {
    format!("{SCHEMA}\n{}", oauth::SCHEMA).replace(" INTEGER ", " BIGINT ")
}

#[derive(Debug)]
pub struct AuthError(String);

impl std::fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for AuthError {}

impl From<rusqlite::Error> for AuthError {
    fn from(error: rusqlite::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<serde_json::Error> for AuthError {
    fn from(error: serde_json::Error) -> Self {
        Self(error.to_string())
    }
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub username: String,
    pub role: String,
    pub logout_token: String,
    audit_grant: AuditGrant,
    docker_scope: Option<Vec<docker_access::Grant>>,
    version: String,
    verified_at: i64,
    external: Option<ExternalIdentity>,
}

#[derive(Clone, Debug)]
struct ExternalIdentity {
    provider: String,
    subject: String,
    account: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AuditGrant {
    all: bool,
    repositories: Vec<String>,
    independent_verification: bool,
}

impl AuditGrant {
    fn from_account(account: &Value) -> Self {
        let all = account["audit_read"] == true;
        let repositories = account["audit_repositories"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|id| crate::server::asset_id(id))
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        Self {
            all,
            repositories,
            independent_verification: account["audit_independent_verification"] == true,
        }
    }
}

impl Principal {
    pub(crate) fn can_read_audit(&self) -> bool {
        self.role == "admin"
            || self.role == "viewer"
                && (self.audit_grant.all || !self.audit_grant.repositories.is_empty())
    }

    pub(crate) fn audit_repository_scope(
        &self,
    ) -> Option<crate::operational_audit::RepositoryScope<'_>> {
        (self.role == "viewer" && !self.audit_grant.all).then_some(
            crate::operational_audit::RepositoryScope {
                repositories: &self.audit_grant.repositories,
                independent_verification: self.audit_grant.independent_verification,
            },
        )
    }

    fn local_account(&self) -> Option<&str> {
        self.external.as_ref().map_or_else(
            || Some(self.username.as_str()),
            |external| external.account.as_deref(),
        )
    }

    pub fn actor(&self) -> String {
        if let Some(account) = self.local_account() {
            account.to_owned()
        } else if let Some(external) = &self.external {
            format!("{}:{}", external.provider, external.subject)
        } else {
            self.username.clone()
        }
    }
}

#[derive(Clone)]
struct AuthState {
    db: PathBuf,
}

#[derive(Deserialize, Default)]
struct SignIn {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    _token: String,
    #[serde(rename = "return")]
    return_path: Option<String>,
    #[serde(skip)]
    oauth_error: bool,
}

#[derive(Deserialize)]
struct ReturnQuery {
    oauth_error: Option<String>,
    #[serde(rename = "return")]
    return_path: Option<String>,
}

#[derive(Clone)]
struct LocalState {
    backend: Backend,
    template: PathBuf,
}

#[derive(Clone)]
pub(crate) enum Backend {
    Sqlite(PathBuf),
    Postgres(Arc<str>),
}

enum LocalDatabase {
    Sqlite(Connection),
    Postgres(Box<::postgres::Client>),
}

impl LocalDatabase {
    fn bootstrap(&mut self) -> Result<Value, AuthError> {
        Ok(match self {
            Self::Sqlite(db) => read_setting(db, BOOTSTRAP)?,
            Self::Postgres(db) => postgres::read_setting(db.as_mut(), BOOTSTRAP)?,
        }
        .unwrap_or(Value::Null))
    }

    fn principal(&mut self, headers: &HeaderMap) -> Result<Option<Principal>, AuthError> {
        match self {
            Self::Sqlite(db) => principal(db, headers),
            Self::Postgres(db) => postgres::principal(db.as_mut(), headers),
        }
    }

    fn rate_limit(&mut self) -> Result<bool, AuthError> {
        match self {
            Self::Sqlite(db) => rate_limit(db),
            Self::Postgres(db) => postgres::rate_limit(db),
        }
    }

    fn create_account(
        &mut self,
        username: &str,
        password: &str,
        code: &str,
    ) -> Result<Result<String, &'static str>, AuthError> {
        match self {
            Self::Sqlite(db) => create_account(db, username, password, code),
            Self::Postgres(db) => postgres::create_account(db, username, password, code),
        }
    }

    fn login(&mut self, username: &str, password: &str) -> Result<Option<String>, AuthError> {
        match self {
            Self::Sqlite(db) => login(db, username, password),
            Self::Postgres(db) => postgres::login(db, username, password),
        }
    }

    fn logout(&mut self, token: &str) -> Result<(), AuthError> {
        match self {
            Self::Sqlite(db) => {
                let transaction = db.unchecked_transaction()?;
                transaction.execute(
                    "DELETE FROM rust_dashboard_sessions WHERE id=?1",
                    [digest(token)],
                )?;
                oauth::revoke(&transaction, token)?;
                transaction.commit()?;
                Ok(())
            }
            Self::Postgres(db) => postgres::logout(db, token),
        }
    }
}

impl Backend {
    fn open(&self) -> Result<LocalDatabase, AuthError> {
        match self {
            Self::Sqlite(path) => open(path).map(LocalDatabase::Sqlite),
            Self::Postgres(dsn) => {
                postgres::connect(dsn).map(|db| LocalDatabase::Postgres(Box::new(db)))
            }
        }
    }

    fn bootstrap_command(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "patchrocket bootstrap DATABASE_PATH",
            Self::Postgres(_) => "patchrocket bootstrap --postgres DSN_FILE",
        }
    }
}

pub(crate) fn router(db: PathBuf, template: PathBuf) -> Router {
    local_router(LocalState {
        backend: Backend::Sqlite(db.clone()),
        template,
    })
    .merge(
        Router::new()
            .merge(account::routes())
            .with_state(AuthState { db }),
    )
}

pub(crate) fn postgres_router(dsn: Arc<str>, template: PathBuf) -> Router {
    let state = LocalState {
        backend: Backend::Postgres(dsn),
        template,
    };
    local_router(state.clone()).merge(
        Router::new()
            .merge(account::postgres_account::routes())
            .route("/", get(postgres_dashboard))
            .route("/assets", get(postgres_dashboard))
            .route("/app/assets", get(postgres_dashboard))
            .route("/app/profile", get(postgres_dashboard))
            .route("/app/users", get(postgres_dashboard))
            .route("/app/queue", get(postgres_dashboard))
            .route("/api/queue", get(postgres_dashboard))
            .route("/settings/scan-retry", post(postgres_scan_retry))
            .route("/settings/run", post(postgres_scan_retry))
            .route("/settings", get(postgres_dashboard))
            .route("/account", get(postgres_dashboard))
            .route("/assets/{id}", get(postgres_dashboard))
            .route("/binaries", get(postgres_dashboard))
            .route(
                "/settings/delivery-discovery",
                get(postgres_dashboard).post(postgres_delivery_adoption),
            )
            .route(
                "/settings/delivery-discovery/cloud",
                post(postgres_cloud_discovery),
            )
            .route("/settings/executables", get(postgres_dashboard))
            .route("/api/binaries/save-token", get(postgres_dashboard))
            .route("/binaries/save", post(postgres_save_executable))
            .route("/binaries/build", post(postgres_build_executable))
            .route("/api/binaries/build-token", get(postgres_dashboard))
            .route(
                "/remediations/{id}/binary",
                get(postgres_download_executable),
            )
            .route(
                "/remediations/{id}/verify-binary",
                post(postgres_verify_executable),
            )
            .route(
                "/api/remediations/{id}/verify-binary-token",
                get(postgres_dashboard),
            )
            .route("/assets/{id}/sbom", get(postgres_dashboard))
            .route("/assets/{id}/package-update", post(postgres_vm_package))
            .route("/assets/{id}/package-updates", get(postgres_dashboard))
            .route("/api/assets/{id}/package-update", get(postgres_dashboard))
            .route("/findings", get(postgres_dashboard))
            .route("/findings/{id}", get(postgres_dashboard))
            .route("/findings/{id}/prepare", post(postgres_prepare))
            .route("/api/findings/{id}/prepare-token", get(postgres_dashboard))
            .route("/api/assets", get(postgres_dashboard))
            .route("/api/fleet", get(postgres_dashboard))
            .route(crate::read_api::FLEET_EXPOSURE_CSV, get(postgres_dashboard))
            .route("/fleet", get(postgres_dashboard))
            .route("/app/fleet", get(postgres_dashboard))
            .route(
                "/settings/linux-hosts",
                get(postgres_dashboard).post(postgres_save_linux_hosts),
            )
            .route(
                crate::docker_inventory::PATH,
                get(postgres_dashboard).post(postgres_save_docker_hosts),
            )
            .route(
                crate::console_changes::inventory::archive_upload::PATH,
                post(postgres_stage_linux_archive).layer(axum::extract::DefaultBodyLimit::max(
                    crate::console_changes::inventory::archive_upload::BODY_LIMIT,
                )),
            )
            .route(
                crate::linux_hosts::offline::DOWNLOAD_PATH,
                get(crate::linux_hosts::offline::download),
            )
            .route(
                crate::linux_hosts::offline::PATH,
                post(postgres_import_offline_inventory).layer(
                    axum::extract::DefaultBodyLimit::max(crate::linux_hosts::offline::BODY_LIMIT),
                ),
            )
            .route(
                "/api/settings/linux-hosts/ansible-inventory/{id}",
                get(postgres_ansible_inventory_status),
            )
            .route(
                "/api/settings/linux-hosts/ansible-inventory",
                post(postgres_import_ansible_inventory).layer(
                    axum::extract::DefaultBodyLimit::max(
                        crate::ansible_inventory::MAX_BYTES + 16 * 1024,
                    ),
                ),
            )
            .route("/api/findings/group-page", get(postgres_dashboard))
            .route("/api/findings/{id}/history", get(postgres_dashboard))
            .route("/remediations", get(postgres_dashboard))
            .route("/app/remediations", get(postgres_dashboard))
            .route("/remediations/{id}", get(postgres_dashboard))
            .route("/remediations/{id}/patch", get(postgres_dashboard))
            .route(
                "/remediations/{id}/tracking",
                post(postgres_release_tracking),
            )
            .route(
                "/api/remediations/{id}/tracking-token",
                get(postgres_dashboard),
            )
            .route(
                "/remediations/{id}/pull-request",
                post(postgres_pull_request),
            )
            .route(
                "/remediations/{id}/retry-preparation",
                post(postgres_retry_preparation),
            )
            .route(
                "/api/remediations/{id}/retry-preparation-token",
                get(postgres_dashboard),
            )
            .route("/remediations/{id}/approve", post(postgres_approve))
            .route(
                "/remediations/{id}/assignment",
                post(postgres_assign_remediation),
            )
            .route(
                "/remediations/{id}/independent-verification",
                post(postgres_queue_verification),
            )
            .route("/api/remediations", get(postgres_dashboard))
            .route("/api/remediations/{id}", get(postgres_dashboard))
            .route(
                "/api/remediations/{id}/approval-tokens",
                get(postgres_dashboard),
            )
            .route(
                "/settings/connections",
                get(postgres_dashboard).post(postgres_connections),
            )
            .route("/settings/getting-started", get(postgres_dashboard))
            .route(crate::operational_audit::PATH, get(postgres_dashboard))
            .route("/api/settings/getting-started", get(postgres_dashboard))
            .route(
                "/settings/onboarding-discover",
                post(postgres_onboarding_action),
            )
            .route(
                "/settings/onboarding-scan",
                post(postgres_onboarding_action),
            )
            .route(crate::compatibility::PATH, get(postgres_dashboard))
            .route(
                "/settings/release-polling",
                get(postgres_dashboard).post(postgres_release_settings),
            )
            .route("/settings/registry-cleanup", get(postgres_dashboard))
            .route(
                "/settings/registry-cleanup/{action}",
                post(postgres_registry_cleanup),
            )
            .route(
                "/settings/registry-images",
                get(postgres_dashboard).post(postgres_registry_settings),
            )
            .route(
                "/settings/registry-images/credential",
                post(postgres_registry_credential),
            )
            .route(
                "/settings/scanning",
                get(postgres_dashboard).post(postgres_asset_schedule),
            )
            .route("/api/settings/inventory-picker", get(postgres_dashboard))
            .route("/settings/link", post(postgres_save_repository_link))
            .route(
                "/api/settings/repository-link-assets",
                get(postgres_dashboard),
            )
            .route(crate::monitoring::PATH, get(postgres_dashboard))
            .route(crate::worker_pools::PATH, get(postgres_dashboard))
            .route("/settings/policy", get(postgres_dashboard))
            .route(
                "/api/settings/operations/policy",
                post(postgres_save_policy),
            )
            .route(
                "/api/settings/operations/rollout",
                post(postgres_schedule_rollout),
            )
            .route("/settings/rollout-cancel", post(postgres_cancel_rollout))
            .route("/settings/access", get(postgres_dashboard))
            .route("/api/repositories/test", post(postgres_repository_test))
            .route("/api/kubernetes/{action}", post(postgres_kube_lookup))
            .route(
                "/api/kubernetes/checks/{id}",
                get(postgres_kube_lookup_status),
            )
            .route("/app/clusters", get(postgres_dashboard))
            .route("/settings/kubernetes/worker", post(postgres_save_cluster))
            .route(
                "/settings/kubernetes/worker/check",
                post(postgres_check_cluster),
            )
            .route(
                "/remediations/{id}/docker-deployment/{operation}",
                post(postgres_docker_deployment),
            )
            .route("/remediations/{id}/verify-iac", post(postgres_verify_iac))
            .route(
                "/remediations/{id}/authorize-kubernetes",
                post(postgres_authorize_staged_kubernetes),
            )
            .route(
                "/api/remediations/{id}/verify-iac-token",
                get(postgres_dashboard),
            )
            .route("/settings/secrets", get(postgres_dashboard))
            .route("/settings/secrets/manager", post(postgres_save_manager))
            .route("/settings/secrets/ansible", post(postgres_import_ansible))
            .route("/api/settings/secrets/bundle", post(postgres_store_bundle))
            .route(
                reference_check::PATH,
                get(postgres_dashboard).post(postgres_test_credential),
            )
            .with_state(state),
    )
}

fn local_router(state: LocalState) -> Router {
    Router::new()
        .merge(oauth::routes())
        .merge(origin::routes())
        .merge(plan_review::routes())
        .merge(oauth::link::routes())
        .route("/setup", get(setup_page).post(setup_submit))
        .route("/login", get(login_page).post(login_submit))
        .route(
            "/api/fleet/campaigns",
            get(fleet_campaigns).post(save_fleet_campaign),
        )
        .route("/metrics", get(scrape_metrics))
        .route(
            crate::monitoring::GRAFANA_PATH,
            get(download_grafana_dashboard),
        )
        .route(crate::monitoring::PATH, post(save_monitoring))
        .route(crate::worker_pools::PATH, post(save_worker_pools))
        .route("/logout", post(logout))
        .route("/assets/{id}/scan", post(scan_asset_now))
        .route(crate::compatibility::PATH, post(save_compatibility))
        .route(
            crate::compatibility::models::PATH,
            post(discover_compatibility_models),
        )
        .with_state(state)
}

pub(crate) fn asset_scan_action(
    detail: &mut Value,
    id: &str,
    result: Option<&str>,
    role: &str,
    headers: &HeaderMap,
    csrf: &mut Value,
) {
    if role == "admin" && detail["infra_report"]["revision"].is_string() {
        csrf["infrastructure-plan-review"] = json!(form_token(headers, &plan_review::purpose(id)));
    }
    if role == "admin" && detail["linux_scan_connection"].is_string() {
        csrf["host-scan"] = json!(form_token(headers, "settings-linux-hosts"));
        if result == Some("submitted") {
            detail["scan_request"] =
                json!("Package scan requested. Refresh to see the latest result.");
            detail["urls"]["scan_audit"] = json!(format!(
                "/settings/audit?kind=on_demand_asset_scan&target={id}"
            ));
        }
    }
    if !matches!(role, "admin" | "operator")
        || !matches!(
            detail["asset"]["kind"].as_str(),
            Some("image" | "repository")
        )
    {
        return;
    }
    detail["urls"]["scan_now"] = json!(format!("/assets/{id}/scan"));
    csrf["asset-scan"] = json!(form_token(headers, &format!("scan-asset-{id}")));
    detail["scan_request"] = match result {
        Some("queued") => json!("Scan queued."),
        Some("pending") => json!("A scan is already queued or running."),
        _ => Value::Null,
    };
}

pub(crate) fn asset_scan_audit_link(
    detail: &mut Value,
    db: &crate::database::read::Connection<'_>,
    asset: &str,
    query: &std::collections::HashMap<String, String>,
) -> crate::database::read::Result<()> {
    if let Some(url) = crate::operational_audit::scan_history_link(db, asset)? {
        detail["urls"]["scan_history"] = json!(url);
    }
    if query
        .get("scan_request")
        .is_none_or(|value| value != "queued")
    {
        return Ok(());
    }
    let Some(job) = query
        .get("scan_job")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|id| *id > 0)
    else {
        return Ok(());
    };
    if db.one(
        "SELECT id FROM operational_audit WHERE kind='on_demand_asset_scan'
         AND json_extract(data, '$.asset')=?1 AND CAST(json_extract(data, '$.job') AS TEXT)=?2 LIMIT 1",
        &[&asset, &job.to_string()],
        |row| row.get::<_, String>(0),
    )?.is_some() {
        detail["urls"]["scan_audit"] = json!(format!("/settings/audit?kind=on_demand_asset_scan&target={job}"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct AssetScanForm {
    _token: String,
}

async fn scan_asset_now(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    Form(form): Form<AssetScanForm>,
) -> Response {
    use crate::{
        asset_schedules,
        server::{api_error, asset_id},
    };
    if !asset_id(&id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if !matches!(principal.role.as_str(), "admin" | "operator")
            || !valid_form_token(&headers, &format!("scan-asset-{id}"), &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let queued = match db {
            LocalDatabase::Sqlite(mut db) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let result = asset_schedules::queue_once(&tx, &id, &json!({}), &principal.actor());
                if result.is_ok() {
                    tx.commit()?;
                }
                result
            }
            LocalDatabase::Postgres(mut db) => {
                let mut tx = db.transaction()?;
                let result = asset_schedules::postgres::queue_once(
                    &mut tx,
                    &id,
                    &json!({}),
                    &principal.actor(),
                );
                if result.is_ok() {
                    tx.commit()?;
                }
                result
            }
        };
        match queued {
            Ok(job) => {
                let destination = match job {
                    Some(job) => format!("/assets/{id}?scan_request=queued&scan_job={job}"),
                    None => format!("/assets/{id}?scan_request=pending"),
                };
                Ok(Redirect::to(&destination).into_response())
            }
            Err(_) => Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "The asset scan could not be queued.",
            )),
        }
    })
    .await
}

pub fn issue_bootstrap(db: &mut Connection) -> Result<String, AuthError> {
    let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if initialized(&transaction)? {
        return Err(AuthError(
            "The initial administrator is already configured.".to_owned(),
        ));
    }
    let code = save_bootstrap(&transaction)?;
    transaction.commit()?;
    Ok(code)
}

pub fn issue_initial_bootstrap(db: &mut Connection) -> Result<Option<String>, AuthError> {
    let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if read_setting(&transaction, BOOTSTRAP)?.is_some_and(|state| {
        state["initialized"] != false || state["expires"] != 0 || state.get("hash").is_some()
    }) {
        return Ok(None);
    }
    let code = save_bootstrap(&transaction)?;
    transaction.commit()?;
    Ok(Some(code))
}

fn save_bootstrap(db: &Connection) -> Result<String, AuthError> {
    let (code, data) = bootstrap_record()?;
    db.execute(
        "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)
         ON CONFLICT (id) DO UPDATE SET data = excluded.data",
        params![BOOTSTRAP, data],
    )?;
    Ok(code)
}

pub(crate) fn bootstrap_record() -> Result<(String, String), AuthError> {
    let code = random_hex::<20>()?;
    let data = json!({"hash": digest(&code), "expires": now() + 1800, "initialized": false});
    Ok((code, data.to_string()))
}

pub fn initialized(db: &Connection) -> Result<bool, AuthError> {
    Ok(read_setting(db, BOOTSTRAP)?
        .and_then(|state| state["initialized"].as_bool())
        .unwrap_or(false))
}

pub fn principal(db: &Connection, headers: &HeaderMap) -> Result<Option<Principal>, AuthError> {
    if !dashboard_host(headers) {
        return Ok(None);
    }
    let Some(token) = cookie(headers, SESSION) else {
        return Ok(None);
    };
    let id = digest(token);
    let timestamp = now();
    let session = db
        .query_row(
            "SELECT username, version, active_at, verified_at FROM rust_dashboard_sessions
             WHERE id = ?1 AND created_at > ?2 AND active_at > ?3",
            params![id, timestamp - 43200, timestamp - 3600],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((username, version, active, verified_at)) = session else {
        return oauth::principal(db, token);
    };
    let Some(account) = read_setting(db, &format!("auth:local:{username}"))? else {
        return Ok(None);
    };
    let Some(role) = account_role(&account, &version) else {
        return Ok(None);
    };
    if timestamp - active >= 60 {
        db.execute(
            "UPDATE rust_dashboard_sessions SET active_at = ?1 WHERE id = ?2 AND active_at < ?1",
            params![timestamp, id],
        )?;
    }
    Ok(Some(Principal {
        username,
        role: role.to_owned(),
        logout_token: logout_token(token),
        version,
        verified_at,
        external: None,
        audit_grant: AuditGrant::from_account(&account),
        docker_scope: docker_access::scope(&account),
    }))
}

/// Returns a purpose-bound CSRF token for a previously authenticated request.
pub fn form_token(headers: &HeaderMap, purpose: &str) -> Option<String> {
    cookie(headers, SESSION).map(|session| digest(&format!("form:{purpose}:{session}")))
}

/// Validates a CSRF token after the session principal and role have been checked.
pub fn valid_form_token(headers: &HeaderMap, purpose: &str, value: &str) -> bool {
    form_token(headers, purpose).is_some_and(|expected| constant_eq(&expected, value))
}

pub fn provider_settings(
    db: &Connection,
    headers: &HeaderMap,
    query: &std::collections::HashMap<String, String>,
) -> Result<(Value, Value), AuthError> {
    oauth::settings::page(db, headers, query)
}

async fn setup_page(State(state): State<LocalState>, headers: HeaderMap) -> Response {
    sign_in(state, headers, true, SignIn::default(), false).await
}

async fn setup_submit(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<SignIn>,
) -> Response {
    sign_in(state, headers, true, form, true).await
}

async fn login_page(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Query(query): Query<ReturnQuery>,
) -> Response {
    sign_in(
        state,
        headers,
        false,
        SignIn {
            return_path: query.return_path,
            oauth_error: query.oauth_error.as_deref() == Some("1"),
            ..SignIn::default()
        },
        false,
    )
    .await
}

async fn login_submit(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<SignIn>,
) -> Response {
    sign_in(state, headers, false, form, true).await
}

async fn sign_in(
    state: LocalState,
    headers: HeaderMap,
    setup: bool,
    form: SignIn,
    submitted: bool,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let bootstrap = db.bootstrap()?;
        let already_initialized = bootstrap["initialized"].as_bool() == Some(true);
        if setup == already_initialized {
            return Ok(Redirect::temporary(if setup { "/login" } else { "/setup" }).into_response());
        }
        let return_path = form.return_path.as_deref().filter(|path| safe_return(path));
        let target = return_path.unwrap_or("/");
        if !setup && db.principal(&headers)?.is_some() {
            return Ok(Redirect::to(target).into_response());
        }
        let form_cookie = cookie(&headers, FORM_TOKEN);
        if submitted && !form_cookie.is_some_and(|cookie| constant_eq(cookie, &form._token)) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let token = match form_cookie {
            Some(token) => token.to_owned(),
            None => random_hex::<32>()?,
        };
        let code_expires_at = bootstrap["expires"].as_i64().filter(|expires| setup && *expires > now());
        let code_ready = code_expires_at.is_some();
        let mut status = StatusCode::OK;
        let mut error = form.oauth_error.then_some("The identity provider sign-in could not be completed.");
        if submitted {
            let username = form.username.trim().to_ascii_lowercase();
            if setup && !code_ready {
                status = StatusCode::UNPROCESSABLE_ENTITY;
                error = Some("Generate a one-time setup code from the console.");
            } else if !db.rate_limit()? {
                status = StatusCode::TOO_MANY_REQUESTS;
                error = Some("Too many attempts. Try again in five minutes.");
            } else if setup {
                match db.create_account(&username, &form.password, form.code.trim())? {
                    Ok(session) => return session_redirect("/settings/getting-started", &session),
                    Err(message) => {
                        status = StatusCode::UNPROCESSABLE_ENTITY;
                        error = Some(message);
                    }
                }
            } else if let Some(session) = db.login(&username, &form.password)? {
                return session_redirect(target, &session);
            } else {
                status = StatusCode::UNAUTHORIZED;
                error = Some("The username or password is incorrect.");
            }
        }

        let providers = if setup {Vec::new()} else {db.provider_choices(return_path)?};
        let view = if setup { "setup" } else { "login" };
        let username = if !submitted && setup { "admin".to_owned() } else { form.username.chars().take(40).collect() };
        let mut response = page(
            &state.template,
            status,
            json!({
                "view": view,
                "data": {"error": error, "code_ready": code_ready, "code_expires_at": code_expires_at, "bootstrap_command": state.backend.bootstrap_command(), "compose_quickstart": matches!(&state.backend, Backend::Sqlite(_)), "username": username, "providers": providers, "return": return_path},
                "csrf": {(view): token},
                "notices": {},
                "menu": null,
                "account": null
            }),
        );
        if form_cookie.is_none() {
            set_cookie(&mut response, FORM_TOKEN, &token, 1800)?;
        }
        Ok(response)
    }).await
}

async fn logout(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<SignIn>,
) -> Response {
    run_auth(headers, move |headers| {
        let Some(token) = cookie(&headers, SESSION) else {
            return Ok(StatusCode::FORBIDDEN.into_response());
        };
        if !constant_eq(&logout_token(token), &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let mut db = state.backend.open()?;
        db.logout(token)?;
        let mut response = Redirect::to("/login").into_response();
        set_cookie(&mut response, SESSION, "", 0)?;
        Ok(response)
    })
    .await
}

async fn postgres_dashboard(
    State(state): State<LocalState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    use crate::{database::read::Connection as ReadConnection, read_api};
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let initialized = db.bootstrap()?["initialized"] == true;
        let principal = if initialized { db.principal(&headers)? } else {None};
        let Some(principal) = principal else {
            let login = if initialized {"/login"} else {"/setup"};
            if uri.path().starts_with("/api/") {
                return Ok((StatusCode::UNAUTHORIZED,Json(json!({"error":"Sign in to continue.","login":login}))).into_response());
            }
            let query = serde_urlencoded::to_string([("return", uri.to_string())])
                .expect("serialization of a return path succeeds");
            return Ok(Redirect::to(&format!("{login}?{query}")).into_response());
        };
        let LocalDatabase::Postgres(db) = &mut db else {
            return Ok(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        };
        let failed = |_| AuthError("Could not read PostgreSQL dashboard data.".into());
        let query: read_api::Query = serde_urlencoded::from_str(uri.query().unwrap_or_default())
            .map_err(|_| AuthError("Invalid dashboard query.".into()))?;
        let admin = principal.role == "admin";
        let read = ReadConnection::borrowed_postgres(db);
        let not_found = || page(&state.template,StatusCode::NOT_FOUND,json!({"view":"error","data":{"status":404}}));
        let mut csrf = json!({});
        let (view, mut data) = match uri.path() {
            "/" => ("overview",read_api::overview_read(&read,admin).map_err(failed)?),
            read_api::FLEET_EXPOSURE_CSV => return read_api::fleet_exposure_csv(&read, &query).map_err(failed),
            "/assets" | "/app/assets" => ("assets",json!({})),
            reference_check::PATH => return Ok(reference_check::token_response(&headers, admin)),
            "/api/binaries/save-token" => {
                if !admin {
                    return Ok(crate::server::api_error(StatusCode::FORBIDDEN,"Administrator access required."));
                }
                return Ok(Json(json!({"binary-save":form_token(&headers,"binary-save")})).into_response());
            }
            "/api/binaries/build-token" => {
                if !matches!(principal.role.as_str(),"admin" | "operator") {
                    return Ok(crate::server::api_error(StatusCode::FORBIDDEN,"Operator access required."));
                }
                return Ok(Json(json!({"binary-build":form_token(&headers,"binary-build")})).into_response());
            }
            path @ ("/binaries" | "/settings/executables") => {
                let settings = path == "/settings/executables";
                if settings && !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                match crate::executables::page(db,&query,settings,admin).map_err(failed)? {
                    crate::executables::Page::Data(mut data) => {
                        if settings {
                            csrf["save"] = json!(form_token(&headers,"binary-save"));
                        } else if matches!(principal.role.as_str(),"admin"|"operator") {
                            data["build_action"] = json!("/binaries/build");
                            data["build_token_url"] = json!("/api/binaries/build-token");
                            csrf["build"] = json!(form_token(&headers,"binary-build"));
                        }
                        (if settings {"settings-executables"} else {"binaries"},data)
                    }
                    crate::executables::Page::Redirect(path) => return Ok(Redirect::to(&path).into_response()),
                }
            }

            "/settings" | "/app/users" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                (if uri.path() == "/settings" {"settings"} else {"users"},json!({}))
            }
            "/api/queue" => {
                drop(read);
                let csrf=if admin {json!({
                    "scan-retry":form_token(&headers,"settings-scan-retry"),
                    "run":form_token(&headers,"settings-run"),
                })} else {Value::Null};
                let snapshot=crate::queue::dashboard::postgres::snapshot(db,&query.into_iter().collect(),now(),admin.then(||principal.actor()).as_deref(),csrf).map_err(failed)?;
                return Ok(Json(snapshot).into_response());
            }
            "/app/queue" => ("queue",json!({})),
            "/app/profile" | "/account" => ("profile",json!({})),
            "/fleet" | "/app/fleet" => ("fleet",json!({})),
            "/settings/delivery-discovery" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                csrf["adoption"]=json!(form_token(&headers,"settings-delivery-adoption"));
                csrf["cloud"]=json!(form_token(&headers,"settings-cloud-discovery"));
                csrf["manager-test"]=json!(form_token(&headers,reference_check::PURPOSE));
                let mut data = crate::delivery_discovery::settings(db).map_err(failed)?;
                crate::jenkins_settings::editor(&mut data,query.get("jenkins").map(String::as_str));
                ("native-delivery-discovery",data)
            }
            crate::docker_inventory::PATH => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                csrf["docker"]=json!(form_token(&headers,"settings-docker-hosts"));
                ("docker-hosts",crate::docker_inventory::settings(&ReadConnection::borrowed_postgres(db),query.get("edit").map(String::as_str)).map_err(failed)?)
            }
            "/settings/linux-hosts" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                if query.get("format").is_some_and(|format| format == "ansible") {
                    return crate::ansible_inventory::export(
                        &read, query.get("host_group").map(String::as_str).filter(|group| !group.is_empty())
                    ).map_err(failed);
                }
                drop(read);
                csrf["host"]=json!(form_token(&headers,"settings-linux-hosts"));
                csrf["ansible_inventory"]=json!(form_token(&headers,"settings-ansible-inventory"));
                csrf["offline_inventory"]=json!(form_token(&headers,crate::linux_hosts::offline::PURPOSE));
                let data=crate::linux_hosts::settings_view(&ReadConnection::borrowed_postgres(db), &query).map_err(failed)?;
                csrf["manager-test"] = json!(form_token(&headers, reference_check::PURPOSE));
                ("linux-hosts",data)
            }
            "/app/clusters" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                csrf["cluster"]=json!(form_token(&headers,"settings-cluster-worker"));
                csrf["manager-test"] = json!(form_token(&headers, reference_check::PURPOSE));
                ("worker-clusters",crate::cluster_settings::data_postgres(db,query.get("edit").map(String::as_str)).map_err(failed)?)
            }
            "/settings/release-polling" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                csrf["release"]=json!(form_token(&headers,"settings-release-polling"));
                csrf["manager-test"]=json!(form_token(&headers,reference_check::PURPOSE));
                ("release-polling",crate::release_settings::data_postgres(db,query.get("edit").map(String::as_str)).map_err(failed)?)
            }
            "/settings/registry-cleanup" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                csrf["cleanup"]=json!(form_token(&headers,"settings-registry-cleanup"));
                ("settings-registry_cleanup",crate::registry_cleanup::dashboard(db,&query).map_err(failed)?)
            }
            "/settings/registry-images" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                csrf["registry"]=json!(form_token(&headers,"settings-registry-image"));
                csrf["credential"]=json!(form_token(&headers,"settings-registry-credential"));
                let mut data = crate::registry_settings::data_postgres(db,query.get("edit").map(String::as_str)).map_err(failed)?;
                crate::registry_settings::edit_credential(&mut data, query.get("host").map(String::as_str));
                csrf["manager-test"] = json!(form_token(&headers, reference_check::PURPOSE));
                ("registry-images",data)
            }
            "/settings/scanning" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                let asset=query.get("asset").map_or("",String::as_str);
                let page=query.get("page").and_then(|value|value.parse().ok()).unwrap_or(1);
                csrf["schedule"]=json!(form_token(&headers,"settings-asset-schedule"));
                let mut data = crate::asset_schedules::postgres::data(db,asset,page).map_err(failed)?;
                data["dispatched"] = json!(query.get("dispatched").and_then(|value| value.parse::<u8>().ok()).filter(|count| *count <= 20));
                ("asset-schedules",data)
            }
            "/api/settings/inventory-picker" | "/api/settings/repository-link-assets" => {
                use crate::server::api_error;
                if !admin {
                    return Ok(api_error(StatusCode::FORBIDDEN,"Administrator access required."));
                }
                let field=|key|query.get(key).map_or("",String::as_str);
                let page=field("page").parse().unwrap_or(1);
                return Ok(match crate::repository_links::picker_read(&read,field("scope"),field("q"),page).map_err(failed)? {
                    Some(data)=>Json(data).into_response(),
                    None=>api_error(StatusCode::BAD_REQUEST,"Choose an inventory asset type or repository relationship."),
                });
            }
            "/settings/policy" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                let mut data=crate::settings::policies_read(&read,&query).map_err(failed)?;
                drop(read);
                let mut schedule=crate::rollout_schedule::postgres::snapshot(db).map_err(failed)?;
                if let (Some(data),Some(schedule))=(data.as_object_mut(),schedule.as_object_mut()) {
                    data.append(schedule);
                }
                data["rollout_change"]=json!(query.get("rollout_change").filter(|id|crate::server::change_id(id)));
                data["maintenance_schedules"]=json!(crate::maintenance_schedules::list(&ReadConnection::borrowed_postgres(db),false).map_err(failed)?);
                csrf=json!({"policy":crate::settings::policy_token(&headers),"rollout":form_token(&headers,"settings-rollout"),
                    "rollout-cancel":form_token(&headers,"settings-rollout-cancel")});
                ("settings-policy",data)
            }
            "/settings/access" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                let (data, tokens) = oauth::settings::postgres_page(db, &headers, &query)?;
                csrf = tokens;
                ("settings-access",data)
            }
            "/settings/secrets" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                drop(read);
                csrf = json!({"manager":form_token(&headers,"settings-secret-manager"),
                    "bundle":form_token(&headers,crate::secrets::STORE_PURPOSE),
                    "ansible":form_token(&headers,"settings-ansible-vault")});
                csrf["manager-test"] = json!(form_token(&headers, reference_check::PURPOSE));
                ("settings-native-secrets",crate::secrets::settings_postgres(db).map_err(failed)?)
            }
            crate::compatibility::PATH => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                let saved=crate::compatibility::load(&read).map_err(failed)?;
                csrf["compatibility"]=json!(form_token(&headers,"settings-compatibility"));
                ("settings-compatibility",crate::compatibility::dashboard(&saved,query.get("result").map(String::as_str)))
            }
            "/settings/getting-started" | "/api/settings/getting-started" => {
                let api = uri.path().starts_with("/api/");
                if !admin {
                    if api {
                        return Ok(crate::server::api_error(StatusCode::FORBIDDEN,"Administrator access required."));
                    }
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                let data=crate::onboarding::snapshot(&read,&query,&headers).map_err(failed)?;
                if api {
                    return Ok(Json(data).into_response());
                }
                ("settings-getting-started",data)
            }
            crate::operational_audit::PATH => {
                if !principal.can_read_audit() {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                let data=crate::operational_audit::for_principal(&read,&query,admin,principal.audit_repository_scope()).map_err(failed)?;
                if query.get("format").is_some_and(|format| format == "csv") {
                    return Ok(crate::operational_audit::csv(&data));
                }
                if admin {
                    csrf["plan-revoke"] = json!(form_token(&headers, plan_review::REVOCATION_PURPOSE));
                }
                (if admin {"settings-audit"} else {"audit-review"},data)
            }
            crate::worker_pools::PATH => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                let mut data = crate::worker_pools::settings(&read).map_err(failed)?;
                data["result"] = json!(query.get("result"));
                csrf["worker_pools"] = json!(form_token(&headers, crate::worker_pools::PURPOSE));
                ("settings-worker-pools",data)
            }
            crate::monitoring::PATH => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                let mut data = crate::monitoring::settings(&read).map_err(failed)?;
                data["invalid"] = json!(query.get("result").is_some_and(|result| result=="invalid"));
                csrf["monitoring"] = json!(form_token(&headers, crate::monitoring::PURPOSE));
                ("settings-monitoring",data)
            }
            "/settings/connections" => {
                if !admin {
                    return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                }
                let field=|key|query.get(key).map_or("",String::as_str);
                let links=crate::repository_links::form_data_read(&read,field("link_asset"),field("link_repository"),field("relationship")).map_err(failed)?;
                let contexts=crate::cluster_settings::saved_contexts(&read).map_err(failed)?;
                let changes=crate::repository_links::recent_changes(&read).map_err(failed)?;
                let check_workers=crate::queue::installations(&read).map_err(failed)?;
                let worker_pools=crate::worker_pools::options(&read).map_err(failed)?;
                drop(read);
                csrf["connections"]=json!(crate::connections::token(&headers));
                csrf["link"]=json!(form_token(&headers,"settings-link"));
                let mut data=crate::postgres_worker::settings(db,query.get("edit").map(String::as_str),query.get("result").map(String::as_str)).map_err(failed)?;
                data["repository_link"]=links;
                data["repository_picker"]=json!("/api/settings/inventory-picker");
                data["kubernetes_contexts"]=json!(contexts);
                data["repository_link_changes"]=json!(changes);
                data["connection_filters"]=json!({});
                data["check_workers"]=json!(check_workers);
                data["worker_pools"]=worker_pools;
                csrf["manager-test"] = json!(form_token(&headers, reference_check::PURPOSE));
                ("settings-local-repositories",data)
            }
            "/remediations" | "/app/remediations" => ("remediations",json!({})),
            "/findings" => {
                if let Some(destination) = read_api::finding_list_redirect(&read,&query).map_err(failed)? {
                    return Ok(Redirect::to(&destination).into_response());
                }
                ("findings",read_api::finding_list(&read,&query).map_err(failed)?)
            }
            path if path.starts_with("/api/assets/") && path.ends_with("/package-update") => {
                use crate::server::api_error;
                if !admin {
                    return Ok(api_error(StatusCode::FORBIDDEN, "Administrator access required."));
                }
                let id = path.trim_start_matches("/api/assets/").trim_end_matches("/package-update");
                drop(read);
                let Some(mut data) = crate::vm_packages::panel(&ReadConnection::borrowed_postgres(db),id,&query).map_err(failed)? else {
                    return Ok(api_error(StatusCode::NOT_FOUND, "Package updates unavailable."));
                };
                data["csrf"] = json!(form_token(&headers,&format!("vm-package-{id}")));
                return Ok(Json(data).into_response());
            }
            path if path.starts_with("/assets/") => {
                let id = path.trim_start_matches("/assets/");
                if let Some(id) = id.strip_suffix("/sbom") {
                    return Ok(read_api::asset_sbom_read(&read,id).map_err(failed)?
                        .map_or_else(not_found,crate::server::sbom_download));
                }
                if let Some(id) = id.strip_suffix("/package-updates") {
                    if !admin {
                        return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                    }
                    drop(read);
                    let Some(data) = crate::vm_packages::history(&ReadConnection::borrowed_postgres(db),id,&query).map_err(failed)? else {
                        return Ok(not_found());
                    };
                    ("vm-package-history",data)
                } else {
                    let Some(mut detail) = read_api::asset_details(&read,id,&query,admin).map_err(failed)? else {
                        return Ok(not_found());
                    };
                    if admin {
                        drop(read);
                        if detail["asset"]["kind"] == "binary" {
                            detail["urls"]["manage"] = json!(crate::executables::manage(id));
                        }
                        let read = ReadConnection::borrowed_postgres(db);
                        asset_scan_audit_link(&mut detail, &read, id, &query).map_err(failed)?;
                        if let Some(panel) = crate::vm_packages::panel(&read,id,&query).map_err(failed)? {
                            detail["package_updates"] = panel;
                            csrf["vm-package"] = json!(form_token(&headers,&format!("vm-package-{id}")));
                        }
                    }
                    asset_scan_action(&mut detail, id, query.get("scan_request").map(String::as_str), &principal.role, &headers, &mut csrf);
                    ("asset",detail)
                }
            }
            path if path.starts_with("/findings/") => {
                let id = path.trim_start_matches("/findings/");
                let Some(mut detail) = read_api::finding_details(&read,id,&query).map_err(failed)? else {
                    return Ok(not_found());
                };
                if matches!(principal.role.as_str(), "admin" | "operator") {
                    drop(read);
                    if admin {
                        if let Some(row) = db.query_opt("SELECT a.id FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=$1 AND a.kind='image'", &[&id])? {
                            let asset: &str = row.try_get(0)?;
                            let from = format!("/findings/{id}");
                            let context = serde_urlencoded::to_string([("asset",asset),("from",from.as_str())])
                                .map_err(|error| AuthError(error.to_string()))?;
                            detail["cleanup_url"] = json!(format!("/settings/registry-cleanup?{context}#cleanup-artifact"));
                        }
                        detail["package_update_url"] = json!(crate::vm_packages::finding_url(&ReadConnection::borrowed_postgres(db),id).map_err(failed)?);
                    }
                    if let Some(plan) = crate::preparation::postgres::plan(db.as_mut(),id).map_err(failed)? {
                        let purpose = format!("prepare-{id}");
                        detail["preparation"] = json!({"strategy":plan.strategy(), "action":format!("/findings/{id}/prepare"),
                            "token_scope":purpose,"token_url":format!("/api/findings/{id}/prepare-token")});
                        csrf["prepare"] = json!(form_token(&headers,&purpose));
                    } else if let Some(target) = crate::docker_base::postgres::plan(db.as_mut(),id).map_err(failed)? {
                        let purpose = format!("prepare-{id}");
                        let context = crate::docker_base::postgres::default_context(&target.source);
                        let overlay = crate::docker_base::postgres::overlay_available(&target);
                        let overlay_base = crate::docker_base::postgres::verified_overlay_base(db,&target).map_err(failed)?;
                        detail["preparation"] = json!({"strategy":"docker-base","native_docker_base":true,"overlay_available":overlay,"overlay_base":overlay_base,
                            "action":format!("/findings/{id}/prepare"),"token_scope":purpose,"token_url":format!("/api/findings/{id}/prepare-token"),
                            "source":target.source,"default_context":context,
                            "repository":{"name":target.name,"url":format!("/assets/{}",target.source.repository)}});
                        csrf["prepare"] = json!(form_token(&headers,&purpose));
                    } else {
                        let assessment = crate::iac_preparation::postgres::assess_target(db.as_mut(),id).map_err(failed)?;
                        if let Some(target) = assessment.target {
                            let replacements = crate::iac_preparation::postgres::replacements(db,&target).map_err(failed)?;
                            let purpose = format!("prepare-{id}");
                            detail["preparation"] = json!({"strategy":"iac-image","action":format!("/findings/{id}/prepare"),
                                "token_scope":purpose,"token_url":format!("/api/findings/{id}/prepare-token"),
                                "source":target,"repository":{"name":target.repository_name,"url":format!("/assets/{}",target.repository_id)},
                                "recorded_replacements":replacements});
                            csrf["prepare"] = json!(form_token(&headers,&purpose));
                        } else if let Some(blocker) = assessment.blocker() {
                            detail["preparation"] = blocker;
                        }
                    }
                }
                ("finding",detail)
            }
            path if path.ends_with("/prepare-token") => {
                use crate::server::{api_error, asset_id};
                if !matches!(principal.role.as_str(), "admin" | "operator") {
                    return Ok(api_error(StatusCode::FORBIDDEN, "Operator access required."));
                }
                let id = path.trim_start_matches("/api/findings/").trim_end_matches("/prepare-token");
                drop(read);
                if !asset_id(id) || (crate::preparation::postgres::plan(db.as_mut(),id).map_err(failed)?.is_none()
                    && crate::iac_preparation::postgres::plan(db.as_mut(),id).map_err(failed)?.is_none()
                    && crate::docker_base::postgres::plan(db.as_mut(),id).map_err(failed)?.is_none()) {
                    return Ok(api_error(StatusCode::NOT_FOUND, "Finding preparation unavailable."));
                }
                let purpose = format!("prepare-{id}");
                return Ok(Json(json!({(purpose.clone()):form_token(&headers,&purpose)})).into_response());
            }
            path if path.ends_with("/history") => {
                let id = path.trim_start_matches("/api/findings/").trim_end_matches("/history");
                return Ok(match read_api::finding_history_read(&read,id,&query).map_err(failed)? {
                    Some(history) => Json(history).into_response(),
                    None => (StatusCode::NOT_FOUND,Json(json!({"error":"Finding not found."}))).into_response(),
                });
            }
            path if path.starts_with("/remediations/") || path.starts_with("/api/remediations/") => {
                let api = path.starts_with("/api/");
                let tail = path.trim_start_matches("/api").trim_start_matches("/remediations/");
                if let Some(id) = tail.strip_suffix("/patch") {
                    if principal.role == "viewer" {
                        return Ok(page(&state.template,StatusCode::FORBIDDEN,json!({"view":"error","data":{"status":403}})));
                    }
                    return Ok(read_api::remediation_patch_read(&read,id).map_err(failed)?
                        .map_or_else(not_found,|patch|crate::server::patch_download(id,patch)));
                }
                if let Some(id)=tail.strip_suffix("/retry-preparation-token") {
                    use crate::server::{api_error,change_id};
                    if !matches!(principal.role.as_str(),"admin"|"operator") {
                        return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
                    }
                    drop(read);
                    if !change_id(id) || !crate::retry::postgres::available(db,id).map_err(failed)? {
                        return Ok(api_error(StatusCode::NOT_FOUND,"Preparation retry unavailable."));
                    }
                    let purpose=format!("retry-preparation-{id}");
                    return Ok(Json(json!({(purpose.clone()):form_token(&headers,&purpose)})).into_response());
                }
                if let Some(id)=tail.strip_suffix("/tracking-token") {
                    use crate::server::{api_error,change_id};
                    if !matches!(principal.role.as_str(),"admin"|"operator") {
                        return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
                    }
                    if !change_id(id) || read.one("SELECT id FROM release_tracking WHERE id=?1",&[&id],|row|row.get::<_,String>(0)).map_err(failed)?.is_none() {
                        return Ok(api_error(StatusCode::NOT_FOUND,"Release tracking unavailable."));
                    }
                    let purpose=format!("release-tracking-{id}");
                    return Ok(Json(json!({(purpose.clone()):form_token(&headers,&purpose)})).into_response());
                }
                if let Some(id) = tail.strip_suffix("/verify-iac-token") {
                    use crate::server::{api_error,change_id};
                    if !matches!(principal.role.as_str(), "admin" | "operator") {
                        return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
                    }
                    if !change_id(id) {
                        return Ok(api_error(StatusCode::NOT_FOUND,"Remediation not found."));
                    }
                    drop(read);
                    if crate::kubernetes::postgres::connections(db,id).map_err(failed)?.is_empty() {
                        return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"The approved update has no eligible Kubernetes connection."));
                    }
                    let purpose = format!("verify-iac-{id}");
                    return Ok(Json(json!({(purpose.clone()):form_token(&headers,&purpose)})).into_response());
                }
                if let Some(id) = tail.strip_suffix("/verify-binary-token") {
                    use crate::server::{api_error,change_id};
                    if !matches!(principal.role.as_str(),"admin"|"operator") {
                        return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
                    }
                    if !change_id(id) || read.one("SELECT id FROM changes WHERE id=?1 AND strategy='standalone-binary'
                        AND status='approved' AND json_extract(data, '$.native_executable')='true'
                        AND COALESCE(json_extract(data, '$.plan.profile.delivery'),'')<>'bundle'",&[&id],|row|row.get::<_,String>(0))
                        .map_err(failed)?.is_none() {
                        return Ok(api_error(StatusCode::NOT_FOUND,"Executable verification unavailable."));
                    }
                    let purpose = format!("verify-binary-{id}");
                    return Ok(Json(json!({(purpose.clone()):form_token(&headers,&purpose)})).into_response());
                }
                let (id, tokens) = tail.strip_suffix("/approval-tokens").map_or((tail,false),|id|(id,true));
                let Some(mut detail) = read_api::remediation_details(&read,id,&query,&principal.role).map_err(failed)? else {
                    return Ok(if api {crate::server::api_error(StatusCode::NOT_FOUND,"Remediation not found.")} else {not_found()});
                };
                let operator = matches!(principal.role.as_str(),"admin"|"operator");
                if operator && detail["change"]["native_executable"] == true {
                    if matches!(detail["change"]["status"].as_str(),Some("approved"|"deployed")) {
                        detail["urls"]["binary_download"] = json!(format!("/remediations/{id}/binary"));
                    }
                    if detail["change"]["status"] == "approved" && detail["plan"]["delivery"] != "bundle" {
                        detail["actions"]["binary_verify"] = json!(format!("/remediations/{id}/verify-binary"));
                        detail["urls"]["binary_verify_token"] = json!(format!("/api/remediations/{id}/verify-binary-token"));
                        csrf["binary_verify"] = json!(form_token(&headers,&format!("verify-binary-{id}")));
                    }
                }
                if admin {
                    detail["actions"]["assignment"] = json!(format!("/remediations/{id}/assignment"));
                    csrf["assignment"] = json!(form_token(&headers, &format!("assignment-{id}")));
                }
                let purpose = format!("approve-{id}");
                let verify = format!("independent-verification-{id}");
                if tokens {
                    return Ok(if admin {
                        Json(json!({(purpose.clone()):form_token(&headers,&purpose),
                            (verify.clone()):form_token(&headers,&verify)})).into_response()
                    } else {crate::server::api_error(StatusCode::FORBIDDEN,"Administrator access required.")});
                }
                if admin && detail["approval"].is_object() {
                    detail["urls"]["approval_tokens"] = json!(format!("/api/remediations/{id}/approval-tokens"));
                    if detail["approval"]["hold"].is_null() {
                        detail["actions"]["approve"] = json!(format!("/remediations/{id}/approve"));
                        csrf["approve"] = json!(form_token(&headers,&purpose));
                    }
                    drop(read);
                    crate::independent::postgres::decorate(db,id,&mut detail,&mut csrf,&headers).map_err(failed)?;
                }
                if matches!(principal.role.as_str(), "admin" | "operator")
                    && matches!(detail["change"]["strategy"].as_str(),Some("npm"|"composer"|"gomod"|"docker-base"))
                {
                    let status=detail["change"]["status"].as_str().unwrap_or_default();
                    let rollback=if matches!(status,"deployed"|"rolling_back"|"rolled_back") {
                        crate::deployment::rollout::postgres::rollback_summary(db,id).map_err(failed)?
                    } else {None};
                    let operation=match status {
                        "approved"=>Some("stage"),
                        "monitoring" if detail["rollout"]["staged_authorized"] != true=>Some("observe"),
                        "deployed"|"rolling_back" if admin && rollback.is_some()=>Some("rollback"),
                        _=>None,
                    };
                    if let Some(operation)=operation {
                        detail["docker_deployment"]=json!({"operation":operation,"action":format!("/remediations/{id}/docker-deployment/{operation}")});
                        let kind = match operation {
                            "rollback" => crate::deployment::placed_rollback::KIND,
                            "stage" => crate::deployment::placed_staging::KIND,
                            _ => crate::deployment::placed_observation::KIND,
                        };
                        detail["docker_deployment"]["placement"]=crate::deployment::placed_observation::dashboard(
                            &crate::database::read::Connection::borrowed_postgres(db),id,kind,
                        ).map_err(failed)?;
                        if !docker_access::filter_placement(
                            &crate::database::read::Connection::borrowed_postgres(db), &principal, id,
                            &mut detail["docker_deployment"]["placement"],
                        ).map_err(failed)? {
                            detail["docker_deployment"] = Value::Null;
                        }
                        let placement_status = &detail["docker_deployment"]["placement"]["status"];
                        let can_cancel = admin && placement_status["cancelable"] == true;
                        let cancellation_audit = admin.then(|| crate::deployment::placed_observation::cancellation_audit_url(placement_status)).flatten();
                        if placement_status["pending"] == true
                            || (placement_status["job"].is_number() && placement_status["error"].is_null())
                        {
                            detail["progress"]["active"] = json!(true);
                        }
                        if let Some(url) = cancellation_audit {
                            detail["docker_deployment"]["cancellation_audit"]=json!(url);
                        }
                        if can_cancel {
                            detail["docker_deployment"]["cancel_action"]=json!(format!("/remediations/{id}/docker-deployment/cancel"));
                            csrf["docker_cancel"]=json!(form_token(&headers,&format!("docker-cancel-{id}")));
                        }
                        csrf["docker_deployment"]=json!(form_token(&headers,&format!("docker-{operation}-{id}")));
                    }
                    if let Some(rollback)=rollback { detail["docker_rollback"]=rollback; }
                }
                if operator && detail["change"]["status"]=="failed" && crate::retry::postgres::available(db,id).map_err(failed)? {
                    let purpose=format!("retry-preparation-{id}");
                    detail["actions"]["retry_preparation"]=json!(format!("/remediations/{id}/retry-preparation"));
                    detail["urls"]["retry_preparation_token"]=json!(format!("/api/remediations/{id}/retry-preparation-token"));
                    csrf["retry_preparation"]=json!(form_token(&headers,&purpose));
                }
                if let Some(mut publication)=crate::publication::postgres::panel(db,id,operator,admin).map_err(failed)? {
                    let can_stop_confirmation = operator && publication["scheduled_merge"]["status"] == "confirming";
                    if can_stop_confirmation || ["publish_repositories","merge_repositories"].iter()
                        .any(|key|publication[*key].as_array().is_some_and(|rows|!rows.is_empty())) {
                        detail["actions"]["pull_request"]=json!(format!("/remediations/{id}/pull-request"));
                        csrf["pull_request"]=json!(form_token(&headers,&format!("pull-request-{id}")));
                    }
                    if publication["merge_evidence"]["confirmed"]==true {
                        if detail["release"].is_object() {
                            publication["runtime_url"]=json!("#release-tracking");
                        } else if detail["rollout"].is_object() {
                            publication["runtime_url"]=json!("#runtime-verification");
                        }
                    }
                    detail["pull_request"]=publication;
                }
                if matches!(principal.role.as_str(),"admin"|"operator") && detail["release"]["url"].is_string()
                    && detail["change"]["status"]=="approved"
                    && !matches!(detail["release"]["tracking"]["status"].as_str(),Some("verified"|"closed"))
                    && detail["release"]["tracking"]["invalid_terminal"]!=true
                {
                    detail["actions"]["release_tracking"]=json!(format!("/remediations/{id}/tracking"));
                    detail["urls"]["release_tracking_token"]=json!(format!("/api/remediations/{id}/tracking-token"));
                    detail["release"]["can_pause"]=json!(admin);
                    csrf["release_tracking"]=json!(form_token(&headers,&format!("release-tracking-{id}")));
                    if admin {
                        detail["vault_destinations"] = json!(crate::secrets::write_destinations(&ReadConnection::borrowed_postgres(db)).map_err(failed)?);
                        csrf["native-vault-store"] = json!(form_token(&headers,crate::secrets::STORE_PURPOSE));
                        csrf["manager-test"] = json!(form_token(&headers,reference_check::PURPOSE));
                    }
                }
                crate::server::attach_staged_target_action(&mut detail, &mut csrf, &headers, id);
                if detail["change"]["strategy"] == "iac-image" && detail["rollout"].is_object() && detail["rollout"]["verified"] != true {
                    let clusters = crate::kubernetes::postgres::connections(db,id).map_err(failed)?;
                    detail["rollout"]["native_connections"] = json!(true);
                    if admin {
                        detail["rollout"]["settings_url"] = json!("/app/clusters");
                    }
                    if !clusters.is_empty() && matches!(principal.role.as_str(), "admin" | "operator") {
                        detail["actions"]["verify_iac"]=json!(format!("/remediations/{id}/verify-iac"));
                        detail["urls"]["verify_iac_token"]=json!(format!("/api/remediations/{id}/verify-iac-token"));
                        csrf["verify_iac"]=json!(form_token(&headers,&format!("verify-iac-{id}")));
                    }
                    detail["rollout"]["clusters"]=json!(clusters);
                }
                crate::server::stamp_remediation_progress(&mut detail);
                if api {
                    return Ok(crate::server::remediation_progress_response(detail, csrf, &query));
                }
                ("change",detail)
            }
            path => {
                let result = if path == "/api/assets" {
                    read_api::asset_list(&read,&query,admin)
                } else if path == "/api/fleet" {
                    read_api::fleet_read(&read,&query)
                } else if path == "/api/remediations" {
                    read_api::remediation_list(&read,&query)
                } else {
                    read_api::finding_group_page(&read,&query)
                };
                let (status,data) = result.map_err(failed)?;
                let status=StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                return Ok((status,Json(data)).into_response());
            }
        };
        if admin && crate::secrets::vault_editor(view) {
            data["vault_destinations"] = json!(crate::secrets::write_destinations(&ReadConnection::borrowed_postgres(db)).map_err(failed)?);
            csrf["native-vault-store"] = json!(form_token(&headers, crate::secrets::STORE_PURPOSE));
        }
        let mut workspace_links = json!([{"url":"/","label":"Overview","active":view=="overview"},
                {"url":"/assets","label":"Asset inventory","active":matches!(view,"assets"|"asset")},
                {"url":"/app/fleet","label":"Fleet","key":"fleet","active":view=="fleet"},
                {"url":"/binaries","label":"Standalone executables","key":"binaries","active":view=="binaries"},
                {"url":"/findings","label":"Vulnerabilities","active":matches!(view,"findings"|"finding")},
                {"url":"/remediations","label":"Remediations","active":matches!(view,"remediations"|"change")},
                {"url":"/app/queue","label":"Queue","active":view=="queue"}]);
        if !admin && principal.can_read_audit() {
            workspace_links.as_array_mut().expect("workspace links").push(
                json!({"url":crate::operational_audit::PATH,"label":"Audit history","active":view=="audit-review"}));
        }
        Ok(page(&state.template,StatusCode::OK,json!({
            "view":view,"data":data,"csrf":csrf,
            "account":{"label":principal.username,"role":principal.role,"logout":principal.logout_token,"profile_available":true},
            "menu":{"workspace":workspace_links,
                "settingsActive":view=="settings",
                "settings":if admin {json!([{"url":"/settings/getting-started","label":"Getting started","key":"getting-started","active":view=="settings-getting-started"},{"url":"/settings/access","label":"Access","key":"access","active":view=="settings-access"},{"url":"/app/users","label":"Users","key":"users","active":view=="users"},{"url":"/settings/connections","label":"Connections","key":"connections","active":view=="settings-local-repositories"},
                    {"url":crate::operational_audit::PATH,"label":"Audit history","key":"audit","active":view=="settings-audit"},
                    {"url":crate::monitoring::PATH,"label":"Monitoring","key":"monitoring","active":view=="settings-monitoring"},
                    {"url":crate::worker_pools::PATH,"label":"Worker pools","key":"worker-pools","active":view=="settings-worker-pools"},
                    {"url":"/settings/release-polling","label":"Release polling","key":"integrations","active":view=="release-polling"},
                    {"url":crate::compatibility::PATH,"label":"Compatibility repair","key":"compatibility","active":view=="settings-compatibility"},
                    {"url":"/settings/policy","label":"Policy and rollout","key":"policy","active":view=="settings-policy"},
                    {"url":"/settings/scanning","label":"Asset scan schedules","key":"scanning","active":view=="asset-schedules"},
                    {"url":"/settings/registry-cleanup","label":"Registry cleanup","key":"registry-cleanup","active":view=="settings-registry_cleanup"},
                    {"url":"/settings/registry-images","label":"Registry images","key":"registry-images","active":view=="registry-images"},
                    {"url":"/settings/linux-hosts","label":"Linux hosts","key":"linux-hosts","active":view=="linux-hosts"},
                    {"url":crate::docker_inventory::PATH,"label":"Docker hosts","key":"docker-hosts","active":view=="docker-hosts"},
                    {"url":"/settings/delivery-discovery","label":"Delivery discovery","key":"discovery","active":view=="native-delivery-discovery"},
                    {"url":"/settings/executables","label":"Standalone executables","key":"executables","active":view=="settings-executables"},
                    {"url":"/app/clusters","label":"Kubernetes clusters","key":"clusters","active":view=="worker-clusters"},
                    {"url":"/settings/secrets","label":"Secrets managers","key":"secrets","active":view=="settings-native-secrets"}])} else {json!([])}}
        })))
    }).await
}

async fn postgres_save_executable(
    State(state): State<LocalState>,
    request: axum::extract::Request,
) -> Response {
    use crate::server::api_error;
    use axum::extract::FromRequest;

    let headers = request.headers().clone();
    let multipart = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("multipart/form-data"));
    let form = if multipart {
        match Multipart::from_request(request, &state).await {
            Ok(form) => crate::executables::Form::multipart(form).await.ok(),
            Err(_) => None,
        }
    } else {
        Form::<crate::executables::Form>::from_request(request, &state)
            .await
            .ok()
            .map(|Form(form)| form)
    };
    let Some(form) = form else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Invalid executable registration form.",
        );
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        if let Some(response) =
            postgres_admin_form(db.as_mut(), &headers, "binary-save", &form._token)?
        {
            return Ok(response);
        }
        let wants_json = headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("application/json"));
        Ok(match crate::executables::save(&mut db, &form) {
            Ok(destination) if wants_json => Json(json!({"redirect":destination})).into_response(),
            Ok(destination) => Redirect::to(&destination).into_response(),
            Err(error) => {
                if let Some(problem) = error.downcast_ref::<crate::executables::Invalid>() {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"error":problem.message,"field":problem.field})),
                    )
                        .into_response()
                } else {
                    api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Executable registration is unavailable.",
                    )
                }
            }
        })
    })
    .await
}

async fn postgres_build_executable(
    State(state): State<LocalState>,
    headers: HeaderMap,
    form: Multipart,
) -> Response {
    use crate::{executables, server::api_error};
    let Ok(form) = executables::workflow::BuildForm::read(form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid executable build form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx,&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if !matches!(principal.role.as_str(),"admin"|"operator") {
            return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
        }
        if !valid_form_token(&headers,"binary-build",&form.token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your build form expired. Reload and retry.","code":"csrf_expired"}))).into_response());
        }
        Ok(match executables::workflow::enqueue(&mut tx,&form,&principal.actor()) {
            Ok(redirect) => {
                tx.commit()?;
                if headers.get(header::ACCEPT).and_then(|value|value.to_str().ok()).is_some_and(|accept|accept.contains("application/json")) {
                    Json(json!({"redirect":redirect})).into_response()
                } else {
                    Redirect::to(&redirect).into_response()
                }
            }
            Err(error) => {
                if let Some(problem) = error.downcast_ref::<executables::Invalid>() {
                    (StatusCode::UNPROCESSABLE_ENTITY,Json(json!({"error":problem.message,"field":problem.field}))).into_response()
                } else {
                    api_error(StatusCode::INTERNAL_SERVER_ERROR,"Executable build unavailable.")
                }
            }
        })
    }).await
}

async fn postgres_download_executable(
    State(state): State<LocalState>,
    Query(download): Query<crate::executables::workflow::Download>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Response {
    use crate::{executables::workflow, server::api_error};
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access required.",
            ));
        }
        Ok(match workflow::download(&mut db, &id, download.file) {
            Ok(Some((name, bytes))) => {
                let disposition =
                    HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))
                        .map_err(|_| AuthError("Invalid executable filename.".into()))?;
                (
                    [
                        (
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/octet-stream"),
                        ),
                        (header::CONTENT_DISPOSITION, disposition),
                    ],
                    bytes,
                )
                    .into_response()
            }
            Ok(None) => api_error(
                StatusCode::NOT_FOUND,
                "Approve a verified executable before downloading it.",
            ),
            Err(_) => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Executable download unavailable.",
            ),
        })
    })
    .await
}

async fn postgres_verify_executable(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::{
        executables::workflow::{self, Installation},
        server::{api_error, change_id, multipart_token},
    };
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(token) = multipart_token(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(),&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if !matches!(principal.role.as_str(),"admin"|"operator") {
            return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
        }
        if !valid_form_token(&headers,&format!("verify-binary-{id}"),&token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your verification form expired. Reload and retry.","code":"csrf_expired"}))).into_response());
        }
        Ok(match workflow::verify_installation(&mut db,&id,&principal.actor()) {
            Ok(Installation::Recorded) => Json(json!({"redirect":format!("/remediations/{id}#binary-installation")})).into_response(),
            Ok(Installation::Held(reason)) => api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
            Ok(Installation::Missing) => api_error(StatusCode::NOT_FOUND,"Executable remediation not found."),
            Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR,"Installation verification unavailable."),
        })
    }).await
}

async fn postgres_vm_package(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    request: axum::extract::Request,
) -> Response {
    use crate::server::{api_error, asset_id};
    if !asset_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Linux host not found.");
    }
    use axum::extract::FromRequest;
    let headers = request.headers().clone();
    let query: crate::read_api::Query =
        serde_urlencoded::from_str(request.uri().query().unwrap_or_default()).unwrap_or_default();
    let finding = query
        .get("finding")
        .filter(|finding| asset_id(finding))
        .map(|finding| format!("?finding={finding}"))
        .unwrap_or_default();
    let multipart = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("multipart/form-data"));
    let form = if multipart {
        match Multipart::from_request(request, &state).await {
            Ok(form) => crate::vm_packages::Form::multipart(form).await.ok(),
            Err(_) => None,
        }
    } else {
        Form::<crate::vm_packages::Form>::from_request(request, &state)
            .await
            .ok()
            .map(|Form(form)| form)
    };
    let Some(form) = form else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid package update form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let purpose = format!("vm-package-{id}");
        if let Some(response) = postgres_admin_form(db.as_mut(), &headers, &purpose, &form._token)?
        {
            return Ok(response);
        }
        let actor = postgres::principal(db.as_mut(), &headers)?
            .ok_or_else(|| AuthError("Sign in required.".into()))?;
        if let Err(error) = crate::vm_packages::mutate(&mut db, &id, &form, &actor.username) {
            if error.is::<::postgres::Error>() || error.is::<serde_json::Error>() {
                return Err(AuthError("Package update operation unavailable.".into()));
            }
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                &error.to_string(),
            ));
        }
        let destination = format!("/assets/{id}{finding}#package-updates");
        let json_requested = headers
            .get(axum::http::header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|accept| accept.contains("application/json"));
        Ok(if json_requested {
            Json(json!({"redirect":destination})).into_response()
        } else {
            Redirect::to(&destination).into_response()
        })
    })
    .await
}

async fn postgres_save_docker_hosts(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(mut form): Form<crate::docker_inventory::Form>,
) -> Response {
    postgres_settings_form(
        state, headers, "settings-docker-hosts", form._token.clone(), crate::docker_inventory::PATH,
        "Check the Docker context, label, source repository, and assigned worker. Wait for any active discovery before editing.",
        move |tx, principal| {
            form.actor = Some(principal.actor());
            crate::docker_inventory::save(tx, &form).map(drop)
        },
    ).await
}

async fn postgres_stage_linux_archive(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    Query(options): Query<crate::console_changes::inventory::archive_upload::Options>,
    request: axum::extract::Request,
) -> Response {
    crate::console_changes::inventory::archive_upload::stage(request, id, options, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err("PostgreSQL store unavailable.".into());
        };
        let principal = postgres::principal(db.as_mut(), headers)?;
        Ok((crate::console_changes::Store::Postgres(db), principal))
    })
    .await
}

async fn postgres_save_linux_hosts(
    State(state): State<LocalState>,
    headers: HeaderMap,
    uri: Uri,
    Form(mut form): Form<crate::linux_hosts::Form>,
) -> Response {
    if crate::maintenance_schedules::action(&form.action)
        || crate::console_changes::inventory::dnf::action(&form.action)
        || crate::linux_hosts::archives::dashboard_operation(&form.action)
        || matches!(
            form.action.as_str(),
            crate::linux_hosts::BATCH_PLAN
                | crate::linux_hosts::BATCH_CONTROL
                | crate::linux_hosts::BATCH_ROLLBACK
        )
    {
        use crate::server::api_error;
        return run_auth(headers, move |headers| {
            let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
                return Err(AuthError("PostgreSQL store unavailable.".into()));
            };
            let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
                return Ok(Redirect::to("/login").into_response());
            };
            if principal.role != "admin"
                || !valid_form_token(&headers, "settings-linux-hosts", &form._token)
            {
                return Ok(StatusCode::FORBIDDEN.into_response());
            }
            if crate::maintenance_schedules::action(&form.action) {
                return Ok(crate::maintenance_schedules::dashboard(
                    crate::console_changes::Store::Postgres(db),
                    &form,
                    &principal.actor(),
                    &headers,
                ));
            }
            if crate::console_changes::inventory::dnf::action(&form.action) {
                return Ok(crate::console_changes::inventory::dnf::dashboard(
                    crate::console_changes::Store::Postgres(db),
                    &form,
                    &principal.actor(),
                ));
            }
            if crate::linux_hosts::archives::dashboard_operation(&form.action) {
                return Ok(crate::console_changes::inventory::archive_dashboard_action(
                    crate::console_changes::Store::Postgres(db),
                    &form,
                    &principal.actor(),
                    &headers,
                ));
            }
            let batch = match crate::vm_packages::batch_action_postgres(
                db.as_mut(),
                &form,
                &principal.actor(),
            ) {
                Ok(batch) => batch,
                Err(error) => {
                    return Ok(api_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &error.to_string(),
                    ));
                }
            };
            let destination = format!("/settings/linux-hosts?batch={batch}");
            Ok(
                if headers
                    .get(axum::http::header::ACCEPT)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|accept| accept.contains("application/json"))
                {
                    axum::Json(json!({"redirect":destination})).into_response()
                } else {
                    Redirect::to(&destination).into_response()
                },
            )
        })
        .await;
    }
    if form.prepare_group_request().is_err() {
        return crate::server::api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Group request unavailable.",
        );
    }
    postgres_settings_form_with_destination(
        state,
        headers,
        "settings-linux-hosts",
        form._token.clone(),
        if crate::linux_hosts::archives::action(&form.action) {
            crate::linux_hosts::archives::REVIEW_ERROR
        } else if form.action == crate::linux_hosts::EDIT_GROUPS {
            crate::linux_hosts::EDIT_GROUPS_ERROR
        } else if let Some(message) = crate::linux_hosts::group_selection_error(&form.action) {
            message
        } else {
            "Check the SSH destination, port, managed credential reference and scan interval."
        },
        move |tx, principal| {
            form.actor = Some(principal.actor());
            let saved = crate::linux_hosts::save(tx, &form)?;
            Ok(form.destination(uri.query().unwrap_or_default(), &saved))
        },
    )
    .await
}

async fn postgres_ansible_inventory_status(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Response {
    use crate::{ansible_inventory::placed, database::read::Connection as Read, server::api_error};
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        Ok(
            match placed::status(
                &Read::borrowed_postgres(db.as_mut()),
                &id,
                &principal.actor(),
            )
            .map_err(|error| AuthError(error.to_string()))?
            {
                Some(result) => Json(result).into_response(),
                None => api_error(
                    StatusCode::NOT_FOUND,
                    "This inventory request is unavailable. Preview the inventory again.",
                ),
            },
        )
    })
    .await
}

async fn postgres_import_offline_inventory(
    State(state): State<LocalState>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    crate::linux_hosts::offline::upload(headers, multipart, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err("PostgreSQL store unavailable.".into());
        };
        let principal = postgres::principal(db.as_mut(), headers)?;
        Ok((crate::console_changes::Store::Postgres(db), principal))
    })
    .await
}

async fn postgres_import_ansible_inventory(
    State(state): State<LocalState>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    use crate::{ansible_inventory, server::api_error};
    let upload = match ansible_inventory::Upload::multipart(multipart).await {
        Ok(upload) => upload,
        Err((status, message)) => return api_error(status, message),
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in to continue."));
        };
        if principal.role != "admin" {
            return Ok(api_error(StatusCode::FORBIDDEN,"Administrator access required."));
        }
        let token = headers.get("x-csrf-token").and_then(|value| value.to_str().ok()).unwrap_or_default();
        if !valid_form_token(&headers, "settings-ansible-inventory", token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your settings session expired. Reload the page and try again.","code":"csrf_expired"}))).into_response());
        }
        if let Some(queued) = ansible_inventory::placed::enqueue_postgres(db.as_mut(), &upload, &principal.actor()).map_err(|error| AuthError(error.to_string()))? {
            return Ok(match queued {
                Ok(value) => (StatusCode::ACCEPTED, Json(value)).into_response(),
                Err(error) => api_error(StatusCode::UNPROCESSABLE_ENTITY, error),
            });
        }
        let preview = upload.preview;
        let inventory = match ansible_inventory::Inventory::from_postgres(upload, db.as_mut()) {
            Ok(inventory) => inventory,
            Err(message) => return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,message)),
        };
        let result = if preview {
            inventory.preview(&crate::database::read::Connection::borrowed_postgres(db.as_mut()))
        } else {
            inventory.save(db.as_mut(), &principal.actor())
        };
        match result {
            Ok(counts) => Ok(Json(counts).into_response()),
            Err(error) if error.is::<ansible_inventory::PreviewChanged>() =>
                Ok(api_error(StatusCode::CONFLICT,ansible_inventory::PREVIEW_CHANGED)),
            Err(error) if error.is::<ansible_inventory::GroupLimit>() =>
                Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,&error.to_string())),
            Err(_) => Ok(api_error(StatusCode::SERVICE_UNAVAILABLE,"Could not save the inventory. Try again.")),
        }
    }).await
}

async fn postgres_repository_test(
    state: State<LocalState>,
    headers: HeaderMap,
    form: Json<crate::kubernetes::discovery::check::Lookup>,
) -> Response {
    postgres_kube_lookup(state, RoutePath("repository".into()), headers, form).await
}

async fn postgres_kube_lookup(
    State(state): State<LocalState>,
    RoutePath(action): RoutePath<String>,
    headers: HeaderMap,
    Json(form): Json<crate::kubernetes::discovery::check::Lookup>,
) -> Response {
    use crate::server::api_error;
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        let token = headers
            .get("x-csrf-token")
            .and_then(|token| token.to_str().ok())
            .unwrap_or_default();
        let valid=if action=="repository" {
            crate::connections::valid_token(&headers,token)
        } else {
            valid_form_token(&headers,"settings-cluster-worker",token)
        };
        if principal.role!="admin" || !valid {
            return Ok(api_error(StatusCode::FORBIDDEN,"Administrator access and a current form token are required."));
        }
        use crate::kubernetes::discovery::check;
        if form.worker_pool.is_some() {
            crate::worker_pools::lock_catalog(&mut tx).map_err(|error| AuthError(error.to_string()))?;
            let record = match check::pool_repository_record(
                &crate::database::read::Connection::borrowed_generic(&mut tx), &form, &action, &principal.actor(),
            ) {
                Ok(record) => record,
                Err(error) => return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string())),
            };
            let id = check::enqueue_record(&mut tx, record, crate::worker::now())
                .map_err(|error| AuthError(error.to_string()))?;
            tx.commit()?;
            return Ok(check::pending_response(&id, &json!("queued")));
        }
        if let Some(id) = form.worker_installation.as_deref()
            && (!matches!(action.as_str(), "repository" | "contexts" | "namespaces") || !crate::queue::installations(&crate::database::read::Connection::borrowed_generic(&mut tx)).map_err(|error| AuthError(error.to_string()))?.iter().any(|entry| entry["id"] == id))
        {
            return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, "Choose a recently recorded worker installation."));
        }
        let result = if action == "repository" && form.connection.is_some() {
            let selection = form.saved_repository_selection(&crate::database::read::Connection::borrowed_generic(&mut tx));
            selection.and_then(|selection| check::enqueue_selection(&mut tx, &action, selection, &principal.actor(), form.connection.as_deref(), form.worker_installation.as_deref()))
        } else {
            check::enqueue_lookup(&mut tx, &action, &form, &principal.actor())
        };
        let Ok(id) = result else {
            let message=if action=="repository" {"Enter a valid repository, committed directory and managed credential for HTTPS access."}
                else {"Choose valid kubeconfig settings and a context when listing namespaces."};
            return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,message));
        };
        tx.commit()?;
        Ok(crate::kubernetes::discovery::check::pending_response(&id, &json!("queued")))
    })
    .await
}

async fn postgres_kube_lookup_status(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Response {
    use crate::server::api_error;
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access is required.",
            ));
        }
        let data = crate::kubernetes::discovery::check::status(&mut db, &id, &principal.actor())
            .map_err(|_| AuthError("Could not read the Kubernetes check.".into()))?;
        Ok(crate::kubernetes::discovery::check::status_response(
            &id, data,
        ))
    })
    .await
}

#[derive(Deserialize)]
struct ClusterCheckForm {
    id: String,
    _token: String,
    #[serde(default)]
    return_to_setup: String,
}

async fn postgres_check_cluster(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<ClusterCheckForm>,
) -> Response {
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx,&headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role!="admin" || !valid_form_token(&headers,"settings-cluster-worker",&form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let Ok(check) = crate::kubernetes::discovery::check::enqueue(&mut tx,&form.id,&principal.actor()) else {
            return Ok((StatusCode::UNPROCESSABLE_ENTITY,"Choose a saved Kubernetes connection with a valid context and namespace selection.").into_response());
        };
        tx.commit()?;
        let destination = if form.return_to_setup == "1" && crate::onboarding::allowed_id(&form.id) {
            crate::onboarding::connection_url(&form.id)
        } else {
            format!("/app/queue?check_id={check}#connection-checks/{check}")
        };
        Ok(Redirect::to(&destination).into_response())
    }).await
}

async fn postgres_save_cluster(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::cluster_settings::SaveForm>,
) -> Response {
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !valid_form_token(&headers, "settings-cluster-worker", &form.connection._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let id = match crate::cluster_settings::save_postgres_as(&mut tx, &form.connection, &principal.username) {
            Ok(id) => id,
            Err(error) => return Ok((
                StatusCode::UNPROCESSABLE_ENTITY,
                error.downcast_ref::<crate::cluster_settings::PlacementError>().map_or("The connection could not be saved. Check its context and namespace selection.", |error| error.0),
            )
                .into_response()),
        };
        tx.commit()?;
        Ok(Redirect::to(&form.destination(&id)).into_response())
    })
    .await
}

async fn postgres_pull_request(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::{
        publication::postgres as publication,
        server::{api_error, change_id, pull_request_fields},
    };
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(fields) = pull_request_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access required.",
            ));
        }
        let field = |key| fields.get(key).map_or("", String::as_str);
        if !valid_form_token(&headers, &format!("pull-request-{id}"), field("_token")) {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Your remediation form expired. Reload the page and try again.",
            ));
        }
        let outcome = match field("operation") {
            "publish" => publication::publish(
                &mut db,
                &id,
                field("connection"),
                field("base"),
                &principal.actor(),
            )
            .map(drop),
            "queue_merge" => crate::publication::scheduled::queue_postgres(
                &mut db,
                &id,
                field("connection"),
                &principal.actor(),
            ),
            "resume_confirmation" => crate::publication::scheduled::resume_confirmation_postgres(
                &mut db,
                &id,
                field("connection"),
                &principal.actor(),
            ),
            "stop_confirmation" => crate::publication::scheduled::stop_confirmation_postgres(
                &mut db,
                &id,
                &principal.actor(),
            ),
            "cancel_merge" => {
                crate::publication::scheduled::cancel_postgres(&mut db, &id, &principal.actor())
            }
            "merge" => {
                publication::merge(&mut db, &id, field("connection"), false, &principal.actor())
            }
            "check_merge" => {
                publication::merge(&mut db, &id, field("connection"), true, &principal.actor())
            }
            _ => {
                return Ok(api_error(
                    StatusCode::BAD_REQUEST,
                    "Choose a pull request action.",
                ));
            }
        };
        Ok(match outcome {
            Ok(()) => {
                Json(json!({"redirect":format!("/remediations/{id}#pull-request")})).into_response()
            }
            Err(error)
                if error.is::<::postgres::Error>()
                    || error.is::<serde_json::Error>()
                    || error.is::<reqwest::Error>() =>
            {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The pull request action is unavailable.",
                )
            }
            Err(error) => api_error(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string()),
        })
    })
    .await
}

async fn postgres_release_tracking(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::server::{
        api_error, change_id, tracking_fields, tracking_save_error, tracking_save_form,
        tracking_saved,
    };
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Release tracking unavailable.");
    }
    let Ok(fields) = tracking_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers|{
        let operation=fields["operation"].as_str().unwrap_or_default();
        let token=fields["_token"].as_str().unwrap_or_default();
        let LocalDatabase::Postgres(mut db)=state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx=db.transaction()?;
        let Some(principal)=postgres::principal(&mut tx,&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if !matches!(principal.role.as_str(),"admin"|"operator") || operation=="pause"&&principal.role!="admin" {
            return Ok(api_error(StatusCode::FORBIDDEN,"This dashboard role cannot change release polling."));
        }
        if !valid_form_token(&headers,&format!("release-tracking-{id}"),token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your remediation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        if operation=="save" {
            let Ok(form)=tracking_save_form(&id,fields) else {
                return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"Supply the tracker settings and their current settings version."));
            };
            return Ok(match crate::release_settings::save_postgres(&mut tx,&form,&principal.actor()) {
                Ok(_) => { tx.commit()?; tracking_saved() },
                Err(error) => tracking_save_error(error.as_ref()),
            });
        }
        let (at,message)=match operation {
            "check"=>(crate::worker::now(),"Release check queued for the next poll."),
            "pause"=>(0,"Release polling paused."),
            _=>return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"Choose a supported polling action.")),
        };
        match crate::release_poll::postgres::set_schedule(&mut tx,&id,at,&principal.actor()) {
            Ok(true)=>{
                tx.commit()?;
                Ok(Json(json!({"message":message})).into_response())
            }
            Ok(false)=>Ok(api_error(StatusCode::CONFLICT,"This tracker is unavailable, complete, or already being checked.")),
            Err(_)=>Ok(api_error(StatusCode::INTERNAL_SERVER_ERROR,"Release polling is unavailable.")),
        }
    }).await
}

async fn postgres_save_repository_link(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::repository_links::Form>,
) -> Response {
    use crate::server::{api_error, asset_id};
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let principal =
            match postgres_admin_principal(&mut tx, &headers, "settings-link", &form._token)? {
                Ok(principal) => principal,
                Err(response) => return Ok(response),
            };
        if !asset_id(&form.asset) || !asset_id(&form.repository) {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose valid inventory asset IDs.",
            ));
        }
        let destination = if form.action == "remove" {
            crate::repository_links::remove_postgres(&mut tx, &form, &principal.actor())
        } else {
            crate::repository_links::save_postgres(&mut tx, &form, &principal.actor())
        };
        let destination = match destination {
            Err(error) if error.is::<crate::repository_links::ProvisioningScanChanged>() => {
                return Ok(Redirect::to(
                    &crate::repository_links::provisioning_review_destination(&form),
                )
                .into_response());
            }
            Err(error) if error.is::<crate::repository_links::InvalidProvisioningFile>() => {
                return Ok(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &error.to_string(),
                ));
            }
            other => {
                other.map_err(|_| AuthError("The repository link could not be saved.".into()))?
            }
        };
        let Some(destination) = destination else {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                if form.action == "remove" {
                    "Only operator-created repository links can be removed here."
                } else {
                    "Choose an eligible asset and a registered source repository."
                },
            ));
        };
        tx.commit()?;
        Ok(Redirect::to(&destination).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct QueueScanRetry {
    id: String,
    _token: String,
    #[serde(default)]
    operation: String,
    #[serde(default, rename = "return")]
    return_path: String,
}

async fn postgres_onboarding_action(
    State(state): State<LocalState>,
    uri: Uri,
    headers: HeaderMap,
    Form(form): Form<crate::onboarding::Form>,
) -> Response {
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        Ok(crate::server::onboarding_submit(
            crate::console_changes::Store::Postgres(db),
            &uri,
            &headers,
            &form,
            &principal,
        ))
    })
    .await
}

async fn postgres_scan_retry(
    State(state): State<LocalState>,
    uri: Uri,
    headers: HeaderMap,
    Form(form): Form<QueueScanRetry>,
) -> Response {
    use crate::server::api_error;
    let connection = uri.path() == "/settings/run";
    let purpose = if connection {
        "settings-run"
    } else {
        "settings-scan-retry"
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin" || !valid_form_token(&headers, purpose, &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let queued = if connection {
            form.operation == "scan"
                && crate::postgres_worker::retry_scan(&mut tx, &form.id, now(), &principal.actor())
                    .map_err(|_| AuthError("Could not queue the scan.".into()))?
        } else {
            crate::server::asset_id(&form.id)
                && crate::asset_schedules::postgres::retry(
                    &mut tx,
                    &form.id,
                    now(),
                    &principal.actor(),
                )
                .map_err(|_| AuthError("Could not queue the scan.".into()))?
        };
        if !queued {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "The scan is already active or the failed schedule is unavailable.",
            ));
        }
        tx.commit()?;
        let destination = if safe_return(&form.return_path)
            && form.return_path.split(['?', '#']).next() == Some("/app/queue")
        {
            &form.return_path
        } else {
            "/app/queue#scheduled-scans"
        };
        Ok(Redirect::to(destination).into_response())
    })
    .await
}

async fn postgres_asset_schedule(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::asset_schedules::Form>,
) -> Response {
    if form.action == "dispatch" {
        return run_auth(headers, move |headers| {
            let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
                return Err(AuthError("PostgreSQL store unavailable.".into()));
            };
            let mut tx = db.transaction()?;
            let principal = match postgres_admin_principal(
                &mut tx,
                &headers,
                "settings-asset-schedule",
                &form._token,
            )? {
                Ok(principal) => principal,
                Err(response) => return Ok(response),
            };
            let count = crate::asset_schedules::postgres::enqueue_due_in(
                &mut tx,
                now(),
                20,
                &principal.actor(),
            )
            .map_err(|_| AuthError("Due scans could not be queued.".into()))?;
            tx.commit()?;
            Ok(crate::server::scan_dispatch_response(count))
        })
        .await;
    }
    postgres_settings_form(state,headers,"settings-asset-schedule",form._token.clone(),"/settings/scanning#saved-scan-schedules",
        "Choose an image or repository and an interval between 5 minutes and 30 days. Active scans must finish before editing.",
        move |tx, principal|{
            if !crate::server::asset_id(&form.asset) || !crate::asset_schedules::postgres::save(tx,&form,&principal.actor())? {
                return Err("The schedule could not be updated.".into());
            }
            Ok(())
        }).await
}

async fn postgres_cloud_discovery(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::delivery_discovery::cloud::Form>,
) -> Response {
    postgres_settings_form(
        state,headers,"settings-cloud-discovery",form._token.clone(),"/settings/delivery-discovery#cloud-discovery",
        "Enter a valid AWS account and region, Azure subscription, or Google Cloud project, and select a credential source.",
        move |tx, principal| crate::delivery_discovery::cloud::save(tx,&form,&principal.actor()),
    ).await
}

async fn postgres_delivery_adoption(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::delivery_discovery::adoption::Form>,
) -> Response {
    postgres_settings_form(
        state,headers,"settings-delivery-adoption",form._token.clone(),form.destination(),
        "Choose a current observation and valid connection settings. Check the managed credential and whether the cluster is busy.",
        move |tx, principal| crate::delivery_discovery::adoption::save(tx,&form,&principal.actor()),
    ).await
}

async fn postgres_registry_cleanup(
    State(state): State<LocalState>,
    headers: HeaderMap,
    axum::extract::Path(action): axum::extract::Path<String>,
    Form(form): Form<crate::registry_cleanup::Form>,
) -> Response {
    if matches!(action.as_str(), "propose" | "approve" | "cancel") {
        return run_auth(headers, move |headers| {
            let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
                return Err(AuthError("PostgreSQL store unavailable.".into()));
            };
            let mut tx = db.transaction()?;
            let Some(principal) = postgres::principal(&mut tx, &headers)? else {
                return Ok(Redirect::to("/login").into_response());
            };
            if principal.role != "admin"
                || !valid_form_token(&headers, "settings-registry-cleanup", &form._token)
            {
                return Ok(StatusCode::FORBIDDEN.into_response());
            }
            let id =
                match crate::registry_cleanup::mutate(&mut tx, &action, &form, &principal.username)
                {
                    Ok(id) => id,
                    Err(error) => {
                        return Ok(crate::server::api_error(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            crate::registry_cleanup::request_error(&error),
                        ));
                    }
                };
            tx.commit()?;
            Ok(Redirect::to(&format!(
                "/settings/registry-cleanup?request={id}#cleanup-request"
            ))
            .into_response())
        })
        .await;
    }
    let remove = match action.as_str() {
        "configure" => false,
        "disconnect" => true,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    postgres_settings_form(
        state,
        headers,
        "settings-registry-cleanup",
        form._token.clone(),
        "/settings/registry-cleanup#cleanup-credentials",
        "Enter a registry host, supported API, and managed cleanup credential.",
        move |tx, actor| crate::registry_cleanup::configure(tx, &form, remove, &actor.actor()),
    )
    .await
}

async fn postgres_registry_credential(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::registry_settings::CredentialForm>,
) -> Response {
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let principal = match postgres_admin_principal(
            &mut tx,
            &headers,
            "settings-registry-credential",
            &form._token,
        )? {
            Ok(principal) => principal,
            Err(response) => return Ok(response),
        };
        if crate::registry_settings::save_credential(&mut tx, &form, &principal.actor()).is_err() {
            return Ok((
                StatusCode::UNPROCESSABLE_ENTITY,
                "Enter a TLS registry host and a managed credential reference.",
            )
                .into_response());
        }
        tx.commit()?;
        Ok(Redirect::to("/settings/registry-images#registry-host-credentials").into_response())
    })
    .await
}

async fn postgres_registry_settings(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::registry_settings::SaveForm>,
) -> Response {
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !valid_form_token(&headers, "settings-registry-image", &form.image._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let id = match crate::registry_settings::save_postgres_as(
            &mut tx,
            &form.image,
            &principal.actor(),
        ) {
            Ok(id) => id,
            Err(error) => {
                return Ok((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    crate::registry_settings::save_error(&error),
                )
                    .into_response());
            }
        };
        tx.commit()?;
        Ok(form.response(&id, &headers))
    })
    .await
}

async fn postgres_release_settings(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::release_settings::Form>,
) -> Response {
    postgres_settings_form(state,headers,"settings-release-polling",form._token.clone(),"/settings/release-polling",
        "The polling settings could not be saved. Check the credentials and Jenkins job, or wait for the in-progress check.",
        move |tx, principal|crate::release_settings::save_postgres(tx,&form,&principal.actor()).map(drop)).await
}

async fn postgres_save_policy(
    State(state): State<LocalState>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::{approval, server::api_error, settings};
    let Ok(form) = settings::policy_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let principal =
            match postgres_admin_principal(&mut tx, &headers, settings::POLICY, &form.token)? {
                Ok(principal) => principal,
                Err(response) => return Ok(response),
            };
        let Some(data) = settings::policy_data(
            &form.strategies,
            form.independent,
            form.require_plan_authorization,
        ) else {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose a supported strategy.",
            ));
        };
        let id = form.repository;
        if let Some(expected) = &form.version {
            // Serialize the comparison with every policy writer, including first-time saves.
            tx.query_opt(
                "SELECT id FROM assets WHERE id=$1 AND kind='repository' FOR UPDATE",
                &[&id],
            )?;
            let current = tx.query_opt(&format!("{}$1", settings::CURRENT_POLICY), &[&id])?;
            let (raw, revision): (Option<String>, Option<i64>) = current
                .map(|row| (row.get(0), row.get(1)))
                .unwrap_or_default();
            if *expected != approval::policy_version(raw.as_deref(), revision) {
                return Ok(api_error(
                    StatusCode::CONFLICT,
                    settings::POLICY_EDIT_CONFLICT,
                ));
            }
        }
        if !settings::store_policy_postgres(&mut tx, &id, &data, Some(&principal.actor()))? {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose a registered repository.",
            ));
        }
        tx.commit()?;
        let query = serde_urlencoded::to_string([("repository", id)])
            .expect("a single query parameter serializes");
        Ok(
            Json(json!({"redirect":format!("/settings/policy?{query}#approval-policy-editor")}))
                .into_response(),
        )
    })
    .await
}

async fn postgres_schedule_rollout(
    State(state): State<LocalState>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let mut fields = std::collections::HashMap::new();
    let result = async {
        while let Some(field) = form.next_field().await? {
            let name = field.name().unwrap_or_default().to_owned();
            fields.insert(name, field.text().await?);
        }
        Ok::<(), axum::extract::multipart::MultipartError>(())
    }
    .await;
    if result.is_err() {
        return crate::server::api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    }
    postgres_rollout_action(state, headers, fields, false).await
}

async fn postgres_cancel_rollout(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(fields): Form<std::collections::HashMap<String, String>>,
) -> Response {
    postgres_rollout_action(state, headers, fields, true).await
}

async fn postgres_rollout_action(
    state: LocalState,
    headers: HeaderMap,
    fields: std::collections::HashMap<String, String>,
    cancel: bool,
) -> Response {
    use crate::{
        rollout_schedule::{Mutation, postgres as schedules},
        server::api_error,
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let field = |key| fields.get(key).map_or("", String::as_str);
        let purpose = if cancel {
            "settings-rollout-cancel"
        } else {
            "settings-rollout"
        };
        let principal =
            match postgres_admin_principal(db.as_mut(), &headers, purpose, field("_token"))? {
                Ok(principal) => principal,
                Err(response) => return Ok(response),
            };
        let actor = principal.actor();
        let outcome = if cancel {
            schedules::cancel_as(&mut db, field("change"), &actor)
        } else {
            let (at, window) = match crate::rollout_schedule::saved_window(
                &crate::database::read::Connection::borrowed_postgres(&mut db),
                field("window_template"),
                field("schedule_revision"),
                field("not_before"),
            ) {
                Ok(Some(selected)) => selected,
                Ok(None) => {
                    let Some(at) = schedules::parse_timestamp(&mut db, field("not_before"))
                        .map_err(|_| AuthError("Invalid rollout time.".into()))?
                    else {
                        return Ok(api_error(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "Choose an earliest time with an explicit UTC offset.",
                        ));
                    };
                    (at, Value::Null)
                }
                Err(error) => {
                    return Ok(api_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &error.to_string(),
                    ));
                }
            };
            if !field("docker_connection").is_empty() {
                crate::rollout_schedule::placed::enqueue_postgres(
                    &mut db,
                    &crate::rollout_schedule::placed::Request {
                        change_id: field("change").to_owned(),
                        connection_id: field("docker_connection").to_owned(),
                        containers: [
                            field("previous").to_owned(),
                            field("replacement").to_owned(),
                        ],
                        not_before: at,
                        canary: Some(field("canary"))
                            .filter(|id| !id.is_empty())
                            .map(str::to_owned),
                        window,
                        requested_by: actor.clone(),
                    },
                )
            } else {
                schedules::add_with_window(
                    &mut db,
                    field("change"),
                    [field("previous"), field("replacement")],
                    at,
                    Some(field("canary")),
                    window,
                    &actor,
                )
            }
        };
        Ok(match outcome {
            Ok(Mutation::Scheduled | Mutation::TargetCheckQueued { .. }) => {
                Json(json!({"redirect":"/settings/policy#rollout-schedules"})).into_response()
            }
            Ok(Mutation::Canceled) => {
                Redirect::to("/settings/policy#rollout-schedules").into_response()
            }
            Ok(Mutation::Held { reason }) => api_error(StatusCode::UNPROCESSABLE_ENTITY, reason),
            Err(_) => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Rollout scheduling unavailable.",
            ),
        })
    })
    .await
}

fn postgres_admin_form(
    db: &mut impl ::postgres::GenericClient,
    headers: &HeaderMap,
    purpose: &str,
    token: &str,
) -> Result<Option<Response>, AuthError> {
    Ok(postgres_admin_principal(db, headers, purpose, token)?.err())
}

fn postgres_admin_principal(
    db: &mut impl ::postgres::GenericClient,
    headers: &HeaderMap,
    purpose: &str,
    token: &str,
) -> Result<Result<Principal, Response>, AuthError> {
    use crate::server::api_error;
    let Some(principal) = postgres::principal(db, headers)? else {
        return Ok(Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Sign in required.",
        )));
    };
    if principal.role != "admin" {
        return Ok(Err(api_error(
            StatusCode::FORBIDDEN,
            "Administrator access required.",
        )));
    }
    if !valid_form_token(headers, purpose, token) {
        return Ok(Err((StatusCode::FORBIDDEN,Json(json!({"error":"Your settings session expired. Reload the page and try again.","code":"csrf_expired"}))).into_response()));
    }
    Ok(Ok(principal))
}

async fn postgres_docker_deployment(
    State(state): State<LocalState>,
    RoutePath((id, operation)): RoutePath<(String, String)>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::{
        deployment::{self, Outcome, StageOutcome},
        server::{api_error, change_id, docker_fields},
    };
    if !change_id(&id)
        || !matches!(
            operation.as_str(),
            "stage" | "observe" | "rollback" | "cancel"
        )
    {
        return api_error(StatusCode::NOT_FOUND, "Deployment action not found.");
    }
    let Ok((token, resource, connection)) = docker_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db)=state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal)=postgres::principal(db.as_mut(),&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if !matches!(principal.role.as_str(),"admin"|"operator") {
            return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
        }
        if matches!(operation.as_str(),"rollback"|"cancel") && principal.role!="admin" {
            return Ok(api_error(StatusCode::FORBIDDEN,"Administrator access required."));
        }
        if !valid_form_token(&headers,&format!("docker-{operation}-{id}"),&token) {
            return Ok(api_error(StatusCode::FORBIDDEN,"Your remediation form expired. Reload the page and try again."));
        }
        if operation=="cancel" {
            let Ok(job)=resource.parse::<i64>() else {
                return Ok(api_error(StatusCode::BAD_REQUEST,"Choose the queued Docker request to cancel."));
            };
            return Ok(if deployment::placed_observation::cancel_postgres(&mut db,&id,job,&principal.actor())
                .map_err(|error| AuthError(error.to_string()))? {
                Json(json!({"redirect":format!("/remediations/{id}#docker-deployment")})).into_response()
            } else {
                api_error(StatusCode::CONFLICT,"The Docker request is no longer waiting to be claimed. Refresh its status.")
            });
        }
        if !docker_access::allowed(
            &crate::database::read::Connection::borrowed_postgres(db.as_mut()), &principal, &id, &connection,
        ).map_err(|error| AuthError(error.to_string()))? {
            return Ok(api_error(StatusCode::FORBIDDEN, "This account cannot deploy to that Docker host for this repository."));
        }
        let redirect=||Json(json!({"redirect":format!("/remediations/{id}#docker-deployment")})).into_response();
        let result=if operation=="rollback" && !connection.is_empty() {
            deployment::placed_rollback::enqueue_postgres(
                &mut db,&id,&connection,&principal.actor(),
            ).map(|result|match result {
                Ok(_) => redirect(),
                Err(reason) => api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
            })
        } else if operation=="stage" && !connection.is_empty() {
            deployment::placed_staging::enqueue_postgres(
                &mut db,&id,&connection,resource.trim(),&docker_access::Request::dashboard(&principal),
            ).map(|result|match result {
                Ok(_) => redirect(),
                Err(reason) => api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
            })
        } else if operation=="observe" && !connection.is_empty() {
            deployment::placed_observation::enqueue_postgres(
                &mut db,&id,&connection,resource.trim(),&docker_access::Request::dashboard(&principal),
            ).map(|result|match result {
                Ok(_) => redirect(),
                Err(reason) => api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
            })
        } else if operation=="stage" {
            deployment::postgres::stage(&mut db,&id,resource.trim()).map(|outcome|match outcome {
                StageOutcome::Missing=>api_error(StatusCode::NOT_FOUND,"Remediation not found."),
                StageOutcome::Held{reason}=>api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
                StageOutcome::Staged{..}=>redirect(),
            })
        } else if operation=="rollback" {
            use deployment::rollout::ResultState;
            deployment::rollout::postgres::rollback_as(&mut db,&id,&principal.actor()).map(|result|match result {
                ResultState::Missing=>api_error(StatusCode::NOT_FOUND,"Remediation not found."),
                ResultState::Held{reason}=>api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
                ResultState::RolledBack=>redirect(),
                ResultState::Deployed=>api_error(StatusCode::INTERNAL_SERVER_ERROR,"The rollback result is unavailable."),
            })
        } else {
            deployment::postgres::observe(&mut db,&id,resource.trim()).map(|outcome|match outcome {
                Outcome::Missing=>api_error(StatusCode::NOT_FOUND,"Remediation not found."),
                Outcome::Held{reason}|Outcome::InspectionFailed{reason}=>api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
                Outcome::Unmatched=>api_error(StatusCode::UNPROCESSABLE_ENTITY,"The container has not reached the expected running image. The observation was recorded."),
                Outcome::Verified=>redirect(),
            })
        };
        Ok(match result {
            Ok(response)=>response,
            Err(error) if error.downcast_ref::<::postgres::Error>().and_then(|error| error.code())
                == Some(&::postgres::error::SqlState::T_R_SERIALIZATION_FAILURE) => {
                    api_error(StatusCode::CONFLICT,"The remediation or image inventory changed. Refresh and retry.")
            }
            Err(_)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,"The Docker deployment action is unavailable."),
        })
    }).await
}

async fn postgres_authorize_staged_kubernetes(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    form: Multipart,
) -> Response {
    use crate::server::{api_error, change_id, rollout_response, staged_target_fields};
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Some(form) = staged_target_fields(form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid Kubernetes target.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(), &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator")
            || !valid_form_token(
                &headers,
                &format!("authorize-kubernetes-{id}"),
                &form._token,
            )
        {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access and a current form token are required.",
            ));
        }
        let actor = principal.actor();
        let outcome = if form.verifies() {
            crate::kubernetes::postgres::verify_staged_as(
                &mut db,
                &id,
                &form.connection,
                form.scope(),
                &actor,
            )
        } else {
            crate::kubernetes::postgres::authorize_staged(&mut db, &id, &form, &actor)
        };
        Ok(match outcome {
            Ok(outcome) => rollout_response(&id, outcome),
            Err(_) => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The Kubernetes rollout action is unavailable.",
            ),
        })
    })
    .await
}

async fn postgres_verify_iac(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::server::{api_error, change_id, rollout_fields, rollout_response};

    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok((token, connection)) = rollout_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let Some(principal) = postgres::principal(db.as_mut(),&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if !matches!(principal.role.as_str(),"admin"|"operator") {
            return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
        }
        if !valid_form_token(&headers,&format!("verify-iac-{id}"),&token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your remediation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        Ok(match crate::kubernetes::postgres::verify(&mut db,&id,&connection,&principal.username) {
            Ok(outcome) => rollout_response(&id,outcome),
            Err(error) if error.downcast_ref::<::postgres::Error>().and_then(|error| error.code())
                == Some(&::postgres::error::SqlState::T_R_SERIALIZATION_FAILURE) => {
                    api_error(StatusCode::CONFLICT,"The remediation or Kubernetes connection changed. Refresh and retry.")
            }
            Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR,"The runtime check is unavailable."),
        })
    }).await
}

async fn postgres_save_manager(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::secrets::ManagerInput>,
) -> Response {
    postgres_settings_form(
        state,
        headers,
        "settings-secret-manager",
        form._token.clone(),
        "/settings/secrets",
        "The secrets manager could not be saved. Check its name, scope, URL and token.",
        move |tx, _| crate::secrets::configure_postgres(tx, &form),
    )
    .await
}

async fn postgres_import_ansible(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::secrets::ansible::Form>,
) -> Response {
    postgres_settings_form(state, headers, "settings-ansible-vault", form._token.clone(), "/settings/secrets",
        "The vault could not be imported. Check the encrypted file, password reference and field mapping.",
        move |tx, _| crate::secrets::ansible::import_postgres(tx, &form)).await
}

async fn discover_compatibility_models(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Json(input): Json<crate::compatibility::models::Input>,
) -> Response {
    use crate::{compatibility, server::api_error};
    let mut response = run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        if principal.role != "admin" {
            return Ok(api_error(StatusCode::FORBIDDEN, "Administrator access required."));
        }
        let token = headers.get("x-csrf-token").and_then(|value| value.to_str().ok()).unwrap_or_default();
        if !valid_form_token(&headers, "settings-compatibility", token) {
            return Ok((StatusCode::FORBIDDEN, Json(json!({"error":"Your settings session expired. Reload the page and try again.","code":"csrf_expired"}))).into_response());
        }
        let result = match &mut db {
            LocalDatabase::Sqlite(db) => {
                let saved = read_setting(db, "ai")?.unwrap_or_default();
                compatibility::models::discover(&input, &saved, |reference| crate::secrets::bundle(db, reference))
            }
            LocalDatabase::Postgres(db) => {
                let saved = postgres::read_setting(db.as_mut(), "ai")?.unwrap_or_default();
                compatibility::models::discover(&input, &saved, |reference| crate::secrets::bundle_postgres(db.as_mut(), reference))
            }
        };
        Ok(match result {
            Ok(data) => Json(data).into_response(),
            Err(error) => api_error(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string()),
        })
    }).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}

async fn download_grafana_dashboard(
    State(state): State<LocalState>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<crate::read_api::Query>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        };
        if principal.role != "admin" {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        if query.get("format").is_some_and(|format| format == "tar") {
            return crate::monitoring::grafana_provisioning_download()
                .map_err(|error| AuthError(error.to_string()));
        }
        Ok(crate::monitoring::grafana_download())
    })
    .await
}

async fn scrape_metrics(State(state): State<LocalState>, headers: HeaderMap) -> Response {
    use crate::{database::read::Connection as Read, monitoring};
    run_auth(headers, move |headers| {
        let response = match &mut state.backend.open()? {
            LocalDatabase::Sqlite(db) => monitoring::scrape(&Read::Sqlite(db), &headers),
            LocalDatabase::Postgres(db) => {
                monitoring::scrape(&Read::borrowed_postgres(db.as_mut()), &headers)
            }
        };
        Ok(response.unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response()))
    })
    .await
}

async fn fleet_campaigns(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    use crate::{campaigns, database::read::Connection as Read};
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        };
        if !principal.can_read_audit() || principal.audit_repository_scope().is_some() {
            return Ok(Json(json!({"restricted":true})).into_response());
        }
        let admin = principal.role == "admin";
        let page = query
            .get("page")
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(1)
            .max(1);
        let mut view = match &mut db {
            LocalDatabase::Sqlite(db) => campaigns::list(&Read::Sqlite(db), admin, page),
            LocalDatabase::Postgres(db) => {
                campaigns::list(&Read::borrowed_postgres(db.as_mut()), admin, page)
            }
        }
        .map_err(|e| AuthError(e.to_string()))?;
        if admin {
            view["token"] = json!(form_token(&headers, "fleet-campaign"));
        }
        Ok(Json(view).into_response())
    })
    .await
}

async fn save_fleet_campaign(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Json(req): Json<crate::campaigns::Request>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        };
        if principal.role != "admin" || !valid_form_token(&headers, "fleet-campaign", &req._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let result = match &mut db {
            LocalDatabase::Sqlite(db) => crate::campaigns::sqlite(db, &req, &principal.actor()),
            LocalDatabase::Postgres(db) => crate::campaigns::postgres(db, &req, &principal.actor()),
        };
        Ok(match result {
            Ok(data) => Json(data).into_response(),
            Err(error) => {
                let message = error.to_string();
                let reason = if [
                    "Select ",
                    "Choose ",
                    "Group ",
                    "The campaign ",
                    "No failed ",
                    "Waiting for ",
                    "Check the package",
                    "All batches ",
                    "There are no ",
                    "The selection ",
                    "A selected ",
                    "The group ",
                    "Only ",
                    "This repository ",
                ]
                .iter()
                .any(|prefix| message.starts_with(prefix))
                {
                    &message
                } else {
                    "Campaign held. Check the selection, permissions and worker configuration."
                };
                (StatusCode::CONFLICT, Json(json!({"error":reason}))).into_response()
            }
        })
    })
    .await
}

async fn save_worker_pools(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::worker_pools::Form>,
) -> Response {
    use crate::worker_pools;
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !valid_form_token(&headers, worker_pools::PURPOSE, &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let result = match &mut db {
            LocalDatabase::Sqlite(db) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let result = worker_pools::save_sqlite(&tx, &form, &principal.actor())
                    .map_err(|error| AuthError(error.to_string()))?;
                tx.commit()?;
                result
            }
            LocalDatabase::Postgres(db) => {
                let mut tx = db.transaction()?;
                let result = worker_pools::save_postgres(&mut tx, &form, &principal.actor())
                    .map_err(|error| AuthError(error.to_string()))?;
                tx.commit()?;
                result
            }
        };
        let destination = format!(
            "{}?result={}",
            worker_pools::PATH,
            result.err().unwrap_or_else(|| form.success())
        );
        Ok(Redirect::to(&destination).into_response())
    })
    .await
}

async fn save_monitoring(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::monitoring::Form>,
) -> Response {
    use crate::monitoring;
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !valid_form_token(&headers, monitoring::PURPOSE, &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let Ok(value) = monitoring::replacement(&form) else {
            return Ok(Redirect::to("/settings/monitoring?result=invalid").into_response());
        };
        match &mut db {
            LocalDatabase::Sqlite(db) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                monitoring::save_sqlite(&tx, &value, &principal.actor())
                    .map_err(|error| AuthError(error.to_string()))?;
                tx.commit()?;
            }
            LocalDatabase::Postgres(db) => {
                let mut tx = db.transaction()?;
                monitoring::save_postgres(&mut tx, &value, &principal.actor())
                    .map_err(|error| AuthError(error.to_string()))?;
                tx.commit()?;
            }
        }
        Ok(Redirect::to(monitoring::PATH).into_response())
    })
    .await
}

async fn save_compatibility(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::compatibility::Form>,
) -> Response {
    use crate::compatibility;
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin" || !valid_form_token(&headers, "settings-compatibility", &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let invalid = || Redirect::to("/settings/compatibility?result=invalid").into_response();
        match &mut db {
            LocalDatabase::Sqlite(db) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let saved = read_setting(&tx, "ai")?.unwrap_or_default();
                let Ok(updated) = compatibility::save(&saved, form) else { return Ok(invalid()); };
                tx.execute("INSERT INTO operator_settings(id,data) VALUES ('ai',?1)
                    ON CONFLICT(id) DO UPDATE SET data=excluded.data", [updated.to_string()])?;
                tx.commit()?;
            }
            LocalDatabase::Postgres(db) => {
                let mut tx = db.transaction()?;
                tx.execute("INSERT INTO operator_settings(id,data) VALUES ('ai','{}') ON CONFLICT(id) DO NOTHING", &[])?;
                let raw: String = tx.query_one("SELECT data FROM operator_settings WHERE id='ai' FOR UPDATE", &[])?.try_get(0)?;
                let saved = serde_json::from_str(&raw)?;
                let Ok(updated) = compatibility::save(&saved, form) else { return Ok(invalid()); };
                tx.execute("UPDATE operator_settings SET data=$1 WHERE id='ai'", &[&updated.to_string()])?;
                tx.commit()?;
            }
        }
        Ok(Redirect::to("/settings/compatibility?result=saved").into_response())
    }).await
}

async fn postgres_settings_form(
    state: LocalState,
    headers: HeaderMap,
    purpose: &'static str,
    token: String,
    destination: impl Into<String>,
    failure: &'static str,
    action: impl FnOnce(
        &mut ::postgres::Transaction<'_>,
        &Principal,
    ) -> Result<(), crate::secrets::Error>
    + Send
    + 'static,
) -> Response {
    let destination = destination.into();
    postgres_settings_form_with_destination(
        state,
        headers,
        purpose,
        token,
        failure,
        move |tx, principal| {
            action(tx, principal)?;
            Ok(destination)
        },
    )
    .await
}

async fn postgres_settings_form_with_destination(
    state: LocalState,
    headers: HeaderMap,
    purpose: &'static str,
    token: String,
    failure: &'static str,
    action: impl FnOnce(
        &mut ::postgres::Transaction<'_>,
        &Principal,
    ) -> Result<String, crate::secrets::Error>
    + Send
    + 'static,
) -> Response {
    run_auth(headers, move |headers| {
        let json_response = purpose == "settings-linux-hosts"
            && headers
                .get(axum::http::header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|accept| accept.contains("application/json"));
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin" || !valid_form_token(&headers, purpose, &token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let destination = match action(&mut tx, &principal) {
            Ok(destination) => destination,
            Err(error) => {
                let failure = if purpose == "settings-linux-hosts" {
                    crate::linux_hosts::placement_message(error.as_ref()).unwrap_or(failure)
                } else {
                    failure
                };
                return Ok(if json_response {
                    crate::server::api_error(StatusCode::UNPROCESSABLE_ENTITY, failure)
                } else {
                    (StatusCode::UNPROCESSABLE_ENTITY, failure).into_response()
                });
            }
        };
        tx.commit()?;
        Ok(if json_response {
            axum::Json(json!({"redirect":destination})).into_response()
        } else {
            Redirect::to(&destination).into_response()
        })
    })
    .await
}

async fn postgres_test_credential(
    State(state): State<LocalState>,
    headers: HeaderMap,
    fields: axum::extract::Multipart,
) -> Response {
    let form = match reference_check::Form::read(fields).await {
        Ok(form) => form,
        Err(error) => return error.into_response(),
    };
    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(crate::server::api_error(
                StatusCode::UNAUTHORIZED,
                "Sign in required.",
            ));
        };
        let LocalDatabase::Postgres(db) = &mut db else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        Ok(reference_check::response(
            &headers,
            principal.role == "admin",
            form,
            |reference| crate::secrets::bundle_postgres(db.as_mut(), reference),
        ))
    })
    .await
}

async fn postgres_store_bundle(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<std::collections::HashMap<String, String>>,
) -> Response {
    use crate::server::api_error;

    run_auth(headers, move |headers| {
        let mut db = state.backend.open()?;
        let Some(principal) = db.principal(&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        let field = |key| form.get(key).map_or("", String::as_str);
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        if !valid_form_token(&headers, crate::secrets::STORE_PURPOSE, field("_token")) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your settings session expired. Try again.",
                    "code":"csrf_expired",
                })),
            )
                .into_response());
        }
        let LocalDatabase::Postgres(db) = &mut db else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        Ok(
            match crate::secrets::store_bundle_postgres(db, field("name"), field("bundle")) {
                Ok(reference) => Json(json!({"reference":reference})).into_response(),
                Err(_) => api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "The vault could not create the requested credential.",
                ),
            },
        )
    })
    .await
}

async fn postgres_connections(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Form(form): Form<crate::postgres_worker::Form>,
) -> Response {
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        let token = crate::connections::token(&headers);
        if principal.role != "admin"
            || !token.is_some_and(|token| constant_eq(&token, &form._token))
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let result = crate::postgres_worker::save_setting(&mut tx, &form, &principal.actor())
            .map_err(|_| AuthError("The repository connection could not be saved.".into()))?;
        tx.commit()?;
        if form.action == "scanner" {
            return Ok(crate::connections::scanner_feedback(
                result.0,
                form.from.as_deref(),
            ));
        }
        Ok(crate::connections::repository_save_response(result))
    })
    .await
}

async fn postgres_prepare(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::server::{api_error, asset_id, preparation_response};

    if !asset_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Finding not found.");
    }
    let Ok(form) = crate::docker_base::postgres::Form::read(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("application/json"));
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx,&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(StatusCode::FORBIDDEN, "Operator access required."));
        }
        if !valid_form_token(&headers, &format!("prepare-{id}"), &form.token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your preparation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        let actor = principal.actor();
        let docker_base = form.docker_base();
        let candidate = if docker_base {
            crate::docker_base::postgres::enqueue(&mut tx,&id,&form,&actor)
        } else if form.fixed.is_empty() {
            crate::preparation::postgres::enqueue(&mut tx,&id,&actor)
        } else {
            crate::iac_preparation::postgres::enqueue(&mut tx,&id,&form.fixed,&actor)
        };
        match candidate {
            Ok(Some(change)) => {
                tx.commit()?;
                preparation_response(&id,&change,wants_json).map_err(|_|AuthError("Preparation unavailable.".into()))
            }
            Ok(None) => Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, form.invalid_selection())),
            Err(_) => Ok(api_error(StatusCode::INTERNAL_SERVER_ERROR,"Preparation unavailable.")),
        }
    }).await
}

async fn postgres_retry_preparation(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::server::{api_error, change_id, multipart_token};
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(token) = multipart_token(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers|{
        let LocalDatabase::Postgres(mut db)=state.backend.open()? else {return Err(AuthError("PostgreSQL store unavailable.".into()));};
        let mut tx=db.transaction()?;
        let Some(principal)=postgres::principal(&mut tx,&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if !matches!(principal.role.as_str(),"admin"|"operator") {
            return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));
        }
        if !valid_form_token(&headers,&format!("retry-preparation-{id}"),&token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your preparation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        match crate::retry::postgres::enqueue(&mut tx,&id,&principal.actor()) {
            Ok(Some(next))=>{
                tx.commit()?;
                Ok(Json(json!({"redirect":format!("/remediations/{next}#execution-timeline")})).into_response())
            }
            Ok(None)=>Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"The recorded preparation inputs are no longer available. Review the current finding before preparing another candidate.")),
            Err(_)=>Ok(api_error(StatusCode::INTERNAL_SERVER_ERROR,"Preparation retry unavailable.")),
        }
    }).await
}

async fn postgres_queue_verification(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::server::{api_error, change_id, multipart_token};

    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(token) = multipart_token(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let Some(principal) = postgres::principal(&mut tx,&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if principal.role != "admin" {
            return Ok(api_error(StatusCode::FORBIDDEN, "Administrator access required."));
        }
        if !valid_form_token(&headers, &format!("independent-verification-{id}"), &token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your remediation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        match crate::independent::postgres::enqueue(&mut tx,&id,&principal.actor()) {
            Ok(true) => {
                tx.commit()?;
                Ok(Json(json!({"redirect":format!("/remediations/{id}#approval")})).into_response())
            }
            Ok(false) => Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, "The candidate is unavailable for native independent verification.")),
            Err(_) => Ok(api_error(StatusCode::INTERNAL_SERVER_ERROR,"Verification unavailable.")),
        }
    }).await
}

async fn postgres_assign_remediation(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    form: Multipart,
) -> Response {
    use crate::server::{api_error, change_id};

    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok((owner, token)) = crate::assignment::form(form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid assignment form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db) = state.backend.open()? else {
            return Err(AuthError("PostgreSQL store unavailable.".into()));
        };
        let mut tx = db.transaction()?;
        let actor = match crate::assignment::authorize(
            &headers,
            postgres::principal(&mut tx, &headers)?,
            &id,
            &token,
        ) {
            Ok(actor) => actor,
            Err(status) => {
                return Ok(api_error(
                    status,
                    "Administrator access and a current form token are required.",
                ));
            }
        };
        let response = crate::assignment::postgres(&mut tx, &id, &owner, &actor)
            .map_err(|_| AuthError("The assignment could not be saved.".into()))?;
        tx.commit()?;
        Ok(response)
    })
    .await
}

async fn postgres_approve(
    State(state): State<LocalState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::{
        approval,
        server::{api_error, approval_form, approval_response},
    };
    if id.len() != 24
        || !id
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
    {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok((token, reviewed_policy)) = approval_form(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    run_auth(headers, move |headers| {
        let LocalDatabase::Postgres(mut db)=state.backend.open()? else {return Err(AuthError("PostgreSQL store unavailable.".into()));};
        let mut tx = db.build_transaction().isolation_level(::postgres::IsolationLevel::Serializable).start()?;
        let Some(principal) = postgres::principal(&mut tx,&headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));
        };
        if principal.role != "admin" {
            return Ok(api_error(StatusCode::FORBIDDEN,"Administrator access required."));
        }
        if !valid_form_token(&headers,&format!("approve-{id}"),&token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your remediation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        let outcome=approval::approve_postgres(tx,&id,&principal.actor(),reviewed_policy.as_deref());
        match outcome {
            Ok(outcome) => Ok(approval_response(&id,outcome)),
            Err(error) if error.downcast_ref::<::postgres::Error>().and_then(|error| error.code())
                == Some(&::postgres::error::SqlState::T_R_SERIALIZATION_FAILURE) => {
                Ok(api_error(StatusCode::CONFLICT,"The remediation or policy changed. Refresh and retry."))
            }
            Err(_) => Ok(api_error(StatusCode::INTERNAL_SERVER_ERROR,"Approval unavailable.")),
        }
    }).await
}

async fn run_auth(
    headers: HeaderMap,
    action: impl FnOnce(HeaderMap) -> Result<Response, AuthError> + Send + 'static,
) -> Response {
    let mut response = if !dashboard_host(&headers) {
        StatusCode::FORBIDDEN.into_response()
    } else {
        match tokio::task::spawn_blocking(move || action(headers)).await {
            Ok(Ok(response)) => response,
            _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn create_account(
    db: &mut Connection,
    username: &str,
    password: &str,
    code: &str,
) -> Result<Result<String, &'static str>, AuthError> {
    if let Some(reason) = setup_input_problem(username, password) {
        return Ok(Err(reason));
    }
    let invalid = INVALID_SETUP_CODE;
    if !setup_code_matches(db, code)? {
        return Ok(Err(invalid));
    }
    let hash = account::password_hash(password)?;
    let version = random_hex::<16>()?;
    let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !setup_code_matches(&transaction, code)? {
        return Ok(Err(invalid));
    }
    let data = bootstrap_account(username, &hash, &version);
    transaction.execute(
        "INSERT INTO operator_settings (id, data) VALUES (?1, ?2)",
        params![format!("auth:local:{username}"), data],
    )?;
    transaction.execute(
        "UPDATE operator_settings SET data = ?1 WHERE id = ?2",
        params![r#"{"initialized":true}"#, BOOTSTRAP],
    )?;
    let session = start_session(&transaction, username, &version)?;
    account::audit(
        &transaction,
        "setup.claimed",
        json!({
            "actor":username,"account":username
        }),
    )?;
    transaction.commit()?;
    Ok(Ok(session))
}

fn setup_code_matches(db: &Connection, code: &str) -> Result<bool, AuthError> {
    let state = read_setting(db, BOOTSTRAP)?.unwrap_or(Value::Null);
    Ok(setup_state_matches(&state, code))
}

const INVALID_SETUP_CODE: &str =
    "The setup code is invalid or expired. Generate a new one from the console.";

fn setup_input_problem(username: &str, password: &str) -> Option<&'static str> {
    if !valid_username(username) {
        return Some("Enter a username of 2 to 40 letters, digits, dots, underscores or hyphens.");
    }
    (!account::valid_password(password)).then_some("Enter a password between 12 and 72 bytes.")
}

pub(crate) fn setup_state_matches(state: &Value, code: &str) -> bool {
    code.len() == 40
        && state["initialized"].as_bool() == Some(false)
        && state["expires"]
            .as_i64()
            .is_some_and(|expires| expires > now())
        && state["hash"]
            .as_str()
            .is_some_and(|hash| constant_eq(hash, &digest(code)))
}

fn bootstrap_account(username: &str, hash: &str, version: &str) -> String {
    json!({"username": username, "role": "admin", "password": hash, "version": version, "bootstrap": true}).to_string()
}

fn account_role<'a>(account: &'a Value, version: &str) -> Option<&'a str> {
    if account["disabled"] == true || account["version"].as_str() != Some(version) {
        return None;
    }
    account["role"]
        .as_str()
        .filter(|role| matches!(*role, "admin" | "operator" | "viewer"))
}

fn verified_version<'a>(account: &'a Value, password: &str) -> Option<&'a str> {
    let hash = account["password"].as_str().unwrap_or(DUMMY_HASH);
    let matches = bcrypt::verify(password, hash).unwrap_or(false);
    account["version"]
        .as_str()
        .filter(|_| matches && account["disabled"] != true)
}

fn login(db: &Connection, username: &str, password: &str) -> Result<Option<String>, AuthError> {
    if password.len() > 72 || password.contains('\0') {
        return Ok(None);
    }
    let account = if valid_username(username) {
        read_setting(db, &format!("auth:local:{username}"))?.unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    match verified_version(&account, password) {
        Some(version) => Ok(Some(start_session(db, username, version)?)),
        None => Ok(None),
    }
}

fn start_session(db: &Connection, username: &str, version: &str) -> Result<String, AuthError> {
    let token = random_hex::<32>()?;
    let timestamp = now();
    db.execute(
        "DELETE FROM rust_dashboard_sessions WHERE created_at <= ?1 OR active_at <= ?2",
        params![timestamp - 43200, timestamp - 3600],
    )?;
    db.execute(
        "INSERT INTO rust_dashboard_sessions (id, username, version, created_at, active_at, verified_at)
         VALUES (?1, ?2, ?3, ?4, ?4, ?4)",
        params![digest(&token), username, version, timestamp],
    )?;
    Ok(token)
}

fn rate_limit(db: &mut Connection) -> Result<bool, AuthError> {
    let timestamp = now();
    // The Rust HTTP listener only accepts local connections.
    let key = digest("127.0.0.1");
    let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute(
        "DELETE FROM dashboard_auth_attempts WHERE expires_at <= ?1",
        [timestamp],
    )?;
    let attempts: i64 = transaction.query_row(
        "INSERT INTO dashboard_auth_attempts (id, attempts, expires_at) VALUES (?1, 1, ?2)
         ON CONFLICT (id) DO UPDATE SET attempts = min(dashboard_auth_attempts.attempts + 1, 10)
         RETURNING attempts",
        params![key, timestamp + 300],
        |row| row.get(0),
    )?;
    transaction.commit()?;
    Ok(attempts < 10)
}

fn read_setting(db: &Connection, key: &str) -> Result<Option<Value>, AuthError> {
    let data: Option<String> = db
        .query_row(
            "SELECT data FROM operator_settings WHERE id = ?1",
            [key],
            |row| row.get(0),
        )
        .optional()?;
    Ok(data.as_deref().map(serde_json::from_str).transpose()?)
}

fn open(path: &Path) -> Result<Connection, AuthError> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(db)
}

pub(crate) fn valid_username(username: &str) -> bool {
    (2..=40).contains(&username.len())
        && username.as_bytes()[0].is_ascii_alphanumeric()
        && username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn dashboard_host(headers: &HeaderMap) -> bool {
    local_host(headers) || origin::verified(headers).is_some()
}

fn forwarded(headers: &HeaderMap) -> bool {
    [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
}

fn local_host(headers: &HeaderMap) -> bool {
    if forwarded(headers) || headers.get_all(header::HOST).iter().count() != 1 {
        return false;
    }
    headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(|host| host.parse::<Authority>().ok())
        .is_some_and(|host| {
            host.host().eq_ignore_ascii_case("localhost")
                || matches!(host.host(), "127.0.0.1" | "[::1]")
                || fixture_role_host(&host)
        })
}

fn fixture_role_host(host: &Authority) -> bool {
    cfg!(debug_assertions)
        && std::env::var_os("PATCHROCKET_PREVIEW_ROLES").is_some_and(|value| value == "1")
        && host
            .host()
            .strip_prefix("patchrocket-")
            .and_then(|host| host.strip_suffix(".localhost"))
            .and_then(|host| host.split_once('-'))
            .is_some_and(|(role, port)| {
                matches!(role, "admin" | "operator" | "viewer")
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && port
                        .parse::<u16>()
                        .is_ok_and(|port| Some(port) == host.port_u16())
            })
}

pub(crate) fn safe_return(value: &str) -> bool {
    if value.len() > 4096 || value.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return false;
    }
    let path = value.split(['?', '#']).next().unwrap_or_default();
    let Some(path) = path.strip_prefix('/') else {
        return false;
    };
    let segments = path.strip_suffix('/').unwrap_or(path).split('/');
    (path.is_empty()
        || segments.clone().all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        }))
        && !segments.take(1).any(|segment| {
            matches!(
                segment.to_ascii_lowercase().as_str(),
                "api" | "login" | "logout" | "setup" | "ui"
            )
        })
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|entry| entry.trim().split_once('='))
        .find_map(|(key, value)| {
            (key == name && value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then_some(value)
        })
}

fn set_cookie(
    response: &mut Response,
    name: &str,
    value: &str,
    max_age: u32,
) -> Result<(), AuthError> {
    let cookie = HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict"
    ))
    .map_err(|error| AuthError(error.to_string()))?;
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(())
}

fn session_redirect(target: &str, session: &str) -> Result<Response, AuthError> {
    let mut response = Redirect::to(target).into_response();
    set_cookie(&mut response, SESSION, session, 43200)?;
    set_cookie(&mut response, FORM_TOKEN, "", 0)?;
    Ok(response)
}

fn page(template: &Path, status: StatusCode, payload: Value) -> Response {
    let shell = std::fs::read_to_string(template)
        .ok()
        .and_then(|template| dashboard::render(&template, &payload));
    match shell {
        Some(shell) => (
            status,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
                (
                    header::CONTENT_SECURITY_POLICY,
                    shell.content_security_policy,
                ),
            ],
            shell.html,
        )
            .into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Build the dashboard with npm ci and npm run build.",
        )
            .into_response(),
    }
}

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn logout_token(session: &str) -> String {
    digest(&format!("logout:{session}"))
}

fn constant_eq(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

pub(crate) fn random_hex<const N: usize>() -> Result<String, AuthError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|error| AuthError(error.to_string()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before UNIX epoch")
        .as_secs() as i64
}

#[cfg(debug_assertions)]
pub(crate) fn fixture_password_hash(password: &str) -> Result<String, AuthError> {
    account::password_hash(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_return_paths_reject_other_origins_and_auth_routes() {
        for value in [
            "/",
            "/app/queue?status=failed#scheduled-scans",
            "/settings/access",
        ] {
            assert!(safe_return(value), "{value}");
        }
        for value in [
            "//external.example",
            "/\\external.example",
            "/%2fexternal",
            "/api/assets",
            "/Login",
            "/x//y",
            "/x\ny",
        ] {
            assert!(!safe_return(value), "{value}");
        }
    }

    #[test]
    fn verifies_existing_php_password_hashes() {
        let db = Connection::open_in_memory().unwrap();
        install(&db).unwrap();
        db.execute_batch(
            "CREATE TABLE operator_settings (id TEXT PRIMARY KEY, data TEXT NOT NULL);",
        )
        .unwrap();
        let data = json!({
            "username": "legacy",
            "role": "operator",
            "version": "legacy-version",
            "password": "$2y$04$ANiW.tbHdNmB.yOpH56PmOCJ70dEqFawYY8md1mFz7dvce8GttlIS"
        });
        db.execute(
            "INSERT INTO operator_settings VALUES ('auth:local:legacy', ?1)",
            [data.to_string()],
        )
        .unwrap();
        assert!(login(&db, "legacy", "legacy-password").unwrap().is_some());
        assert!(
            login(&db, "legacy", "incorrect-password")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn bootstrap_can_only_be_used_once_and_sessions_follow_the_account_version() {
        let mut db = Connection::open_in_memory().unwrap();
        install(&db).unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let code = issue_initial_bootstrap(&mut db).unwrap().unwrap();
        assert!(issue_initial_bootstrap(&mut db).unwrap().is_none());
        let session = create_account(&mut db, "admin", "secret-password", &code)
            .unwrap()
            .unwrap();
        assert!(initialized(&db).unwrap());
        assert!(issue_initial_bootstrap(&mut db).unwrap().is_none());
        assert!(issue_bootstrap(&mut db).is_err());
        assert!(
            create_account(&mut db, "admin2", "secret-password", &code)
                .unwrap()
                .is_err()
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION}={session}")).unwrap(),
        );
        let user = principal(&db, &headers).unwrap().unwrap();
        assert_eq!((&*user.username, &*user.role), ("admin", "admin"));
        assert_eq!(user.logout_token, logout_token(&session));
        db.execute("UPDATE operator_settings SET data = json_set(data, '$.version', 'new') WHERE id = 'auth:local:admin'", []).unwrap();
        assert!(principal(&db, &headers).unwrap().is_none());
    }

    #[test]
    fn initial_bootstrap_preserves_an_expired_claim_until_operator_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let mut db = crate::database::initialize(&directory.path().join("fresh.db")).unwrap();
        let expired = issue_initial_bootstrap(&mut db).unwrap().unwrap();
        db.execute(
            "UPDATE operator_settings SET data = json_set(data, '$.expires', 0) WHERE id = ?1",
            [BOOTSTRAP],
        )
        .unwrap();
        assert!(issue_initial_bootstrap(&mut db).unwrap().is_none());
        assert!(
            create_account(&mut db, "admin", "secret-password", &expired)
                .unwrap()
                .is_err()
        );
        let replacement = issue_bootstrap(&mut db).unwrap();
        assert_ne!(replacement, expired);
        assert!(
            create_account(&mut db, "admin", "secret-password", &replacement)
                .unwrap()
                .is_ok()
        );
    }
}
