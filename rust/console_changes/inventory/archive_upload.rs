use std::time::Duration;

use axum::{
    Json,
    body::Bytes,
    extract::{FromRequest, Multipart, Request},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use super::*;

pub(crate) const PATH: &str = "/api/settings/linux-hosts/{id}/archive-stage";
pub(crate) const BODY_LIMIT: usize = archive::LIMIT as usize + 16 * 1024;
static UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub(crate) fn unavailable(transport: &str) -> Option<&'static str> {
    let path = std::env::var_os("PATH")?;
    let directories: Vec<_> = std::env::split_paths(&path).collect();
    if !crate::queue::executable_on_path("ssh", &directories) {
        Some("ZIP staging needs the SSH client on the dashboard server's PATH.")
    } else if transport == "ftps" && !crate::queue::executable_on_path("curl", &directories) {
        Some("FTPS staging needs curl with FTP and TLS support on the dashboard server's PATH.")
    } else {
        None
    }
}

#[derive(Deserialize)]
pub(crate) struct Options {
    digest: String,
    transport: String,
}

pub(crate) async fn stage(
    request: Request,
    id: String,
    options: Options,
    open: impl Fn(&HeaderMap) -> Result<(Store, Option<crate::auth::Principal>), Error>
    + Clone
    + Send
    + 'static,
) -> Response {
    use crate::server::api_error;

    let headers = request.headers().clone();
    let preflight = open.clone();
    let preflight_headers = headers.clone();
    let preflight_id = id.clone();
    let transport = options.transport.clone();
    let valid_options = valid_connection(&id)
        && linux_hosts::archives::valid_digest(&options.digest)
        && matches!(options.transport.as_str(), "ssh" | "ftps");
    match tokio::task::spawn_blocking(move || {
        let (mut store, _) = authorize(&preflight, &preflight_headers)?;
        if !valid_options {
            return Err(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose a Linux host and transport and enter a lowercase SHA-256 digest.",
            ));
        }
        let (_, data) = archive::stage_host(&mut store, &preflight_id)
            .map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not read the selected Linux host.",
                )
            })?
            .ok_or_else(|| {
                api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Choose a configured Linux host connection.",
                )
            })?;
        if data["inventory_worker"].is_null()
            && let Some(reason) = unavailable(&transport)
        {
            return Err(api_error(StatusCode::UNPROCESSABLE_ENTITY, reason));
        }
        if let Some(reason) = archive::missing_stage_setting(&data, transport == "ftps") {
            return Err(api_error(StatusCode::UNPROCESSABLE_ENTITY, reason));
        }
        Ok(())
    })
    .await
    {
        Ok(Ok(())) => (),
        Ok(Err(response)) => return response,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not check dashboard access.",
            );
        }
    }
    let Ok(permit) = UPLOADS.try_acquire() else {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Two archive uploads are in progress. Try again when one finishes.",
        );
    };
    let bytes = match tokio::time::timeout(Duration::from_secs(120), read_zip(request)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(response)) => return response,
        Err(_) => {
            return api_error(
                StatusCode::REQUEST_TIMEOUT,
                "The ZIP upload did not finish in time.",
            );
        }
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A slow upload can outlive the session or the administrator role.
        let (mut store, actor) = match authorize(&open, &headers) {
            Ok(access) => access,
            Err(response) => return response,
        };
        match archive::stage_bytes(
            &mut store,
            &id,
            &bytes,
            &options.digest,
            options.transport == "ftps",
            &actor,
        ) {
            Ok(event) if event["reason"].is_string() => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error":event["reason"],"audit_id":event["audit_id"]})),
            )
                .into_response(),
            Ok(_) => {
                Json(json!({"redirect":format!("{}?edit={id}#archive-review", linux_hosts::PATH)}))
                    .into_response()
            }
            Err(error)
                if error.is::<rusqlite::Error>()
                    || error.is::<postgres::Error>()
                    || error.is::<serde_json::Error>() =>
            {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not record ZIP staging. Check Audit before retrying.",
                )
            }
            Err(error) => api_error(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string()),
        }
    })
    .await
    {
        Ok(response) => response,
        Err(_) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ZIP staging did not finish.",
        ),
    }
}

fn authorize(
    open: impl FnOnce(&HeaderMap) -> Result<(Store, Option<crate::auth::Principal>), Error>,
    headers: &HeaderMap,
) -> Result<(Store, String), Response> {
    use crate::server::api_error;
    let (store, principal) = open(headers).map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The dashboard database is unavailable.",
        )
    })?;
    let principal =
        principal.ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."))?;
    if principal.role != "admin" {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Administrator access required.",
        ));
    }
    let token = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !crate::auth::valid_form_token(headers, "settings-linux-hosts", token) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Reload the host editor to refresh the form token.",
        ));
    }
    Ok((store, principal.actor()))
}

async fn read_zip(request: Request) -> Result<Bytes, Response> {
    use crate::server::api_error;
    let bad = || api_error(StatusCode::BAD_REQUEST, "Choose one ZIP archive to upload.");
    let malformed = |error: axum::extract::multipart::MultipartError| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "The ZIP archive exceeds 128 MiB.",
            )
        } else {
            bad()
        }
    };
    let mut body = Multipart::from_request(request, &())
        .await
        .map_err(|_| bad())?;
    let field = body
        .next_field()
        .await
        .map_err(malformed)?
        .ok_or_else(bad)?;
    if field.name() != Some("archive")
        || !field.file_name().is_some_and(|name| name.ends_with(".zip"))
    {
        return Err(bad());
    }
    let bytes = field.bytes().await.map_err(malformed)?;
    if bytes.len() as u64 > archive::LIMIT {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "The ZIP archive exceeds 128 MiB.",
        ));
    }
    if body.next_field().await.map_err(malformed)?.is_some() {
        return Err(bad());
    }
    Ok(bytes)
}
