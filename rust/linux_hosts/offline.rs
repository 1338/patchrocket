use axum::{
    Json,
    extract::Multipart,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::{Error, MAX_SNAPSHOT};
use crate::{auth::Principal, console_changes::Store, server::api_error};

pub(crate) const PATH: &str = "/api/settings/linux-hosts/offline-inventory";
pub(crate) const DOWNLOAD_PATH: &str = "/downloads/host-inventory";

pub(crate) async fn download() -> impl IntoResponse {
    (
        [
            ("content-type", "text/plain; charset=utf-8"),
            ("content-disposition", "attachment; filename=host-inventory"),
        ],
        super::COLLECTOR,
    )
}

pub(crate) const PURPOSE: &str = "settings-offline-linux-inventory";
pub(crate) const AUDIT: &str = "linux_offline_inventory_import";
pub(crate) const BODY_LIMIT: usize = MAX_SNAPSHOT as usize + 16 * 1024;

pub(crate) async fn upload(
    headers: HeaderMap,
    mut multipart: Multipart,
    open: impl FnOnce(&HeaderMap) -> Result<(Store, Option<Principal>), Error> + Send + 'static,
) -> Response {
    let token = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !crate::auth::valid_form_token(&headers, PURPOSE, token) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error":"Your settings session expired. Reload the page and try again.",
                "code":"csrf_expired",
            })),
        )
            .into_response();
    }
    let mut host = None;
    let mut file = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(error) => return api_error(error.status(), "Could not read the snapshot upload."),
        };
        let destination = match field.name() {
            Some("host") if host.is_none() => &mut host,
            Some("snapshot") if file.is_none() => &mut file,
            _ => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "Upload one snapshot and one stable host ID.",
                );
            }
        };
        match field.bytes().await {
            Ok(bytes) => *destination = Some(bytes),
            Err(error) => return api_error(error.status(), "Could not read the snapshot upload."),
        }
    }
    let (Some(host), Some(file)) = (host, file) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Choose a snapshot and enter a stable host ID.",
        );
    };

    let result = tokio::task::spawn_blocking(move || -> Result<Response, Error> {
        let (mut store, principal) = open(&headers)?;
        let Some(principal) = principal else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        let (Ok(host), Ok(text)) = (std::str::from_utf8(&host), std::str::from_utf8(&file)) else {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Use a UTF-8 snapshot from the PatchRocket host collector.",
            ));
        };
        let asset = match super::parse_imported_snapshot(host, text) {
            Ok(asset) => asset,
            Err(error) => {
                return Ok(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &error.to_string(),
                ));
            }
        };
        Ok((
            StatusCode::CREATED,
            Json(save(&mut store, &asset, &principal.actor())?),
        )
            .into_response())
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not record the offline inventory.",
        ),
    }
}

fn save(store: &mut Store, asset: &crate::worker::Discovery, actor: &str) -> Result<Value, Error> {
    let id = crate::auth::random_hex::<16>()?;
    let at = crate::worker::now();
    let observed = chrono::DateTime::from_timestamp(at, 0)
        .ok_or("Invalid inventory observation time.")?
        .to_rfc3339();
    let evidence = json!({"asset":asset.id,"captured_at":asset.data["collected_at"]}).to_string();
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            super::record_sqlite(&tx, asset, &observed)?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                rusqlite::params![id, AUDIT, actor, at, evidence],
            )?;
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            super::record(&mut tx, asset, &observed)?;
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&id,&AUDIT,&actor,&at,&evidence],
            )?;
            tx.commit()?;
        }
    }
    Ok(json!({"asset":asset.id,"name":asset.name,"receipt":id}))
}
