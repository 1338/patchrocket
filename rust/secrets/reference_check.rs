use axum::extract::{Multipart, multipart::MultipartError};
use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use crate::{kubernetes, linux_hosts, registry_scan, remote_git};

pub(crate) const PATH: &str = "/api/settings/secrets/manager-test";
pub(crate) const PURPOSE: &str = "settings-manager-test";

pub(crate) fn token_response(headers: &HeaderMap, admin: bool) -> Response {
    if !admin {
        return crate::server::api_error(StatusCode::FORBIDDEN, "Administrator access required.");
    }
    Json(
        json!({"manager-test": crate::auth::form_token(headers, PURPOSE),
        "native-vault-store": crate::auth::form_token(headers, super::STORE_PURPOSE)}),
    )
    .into_response()
}

pub(crate) fn response(
    headers: &HeaderMap,
    admin: bool,
    form: Form,
    resolve: impl FnOnce(&str) -> Result<Value, super::Error>,
) -> Response {
    if !admin {
        return crate::server::api_error(StatusCode::FORBIDDEN, "Administrator access required.");
    }
    if !crate::auth::valid_form_token(headers, PURPOSE, &form.token) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "Your settings session expired. Try again.",
                "code": "csrf_expired",
            })),
        )
            .into_response();
    }
    match form.check(resolve) {
        Ok(message) => Json(json!({"message": message})).into_response(),
        Err(message) => crate::server::api_error(StatusCode::UNPROCESSABLE_ENTITY, message),
    }
}

#[derive(Default)]
pub(crate) struct Form {
    pub(crate) token: String,
    reference: String,
    kind: String,
    target: String,
}

impl Form {
    pub(crate) async fn read(mut fields: Multipart) -> Result<Self, MultipartError> {
        let mut form = Self::default();
        while let Some(field) = fields.next_field().await? {
            match field.name() {
                Some("_token") => form.token = field.text().await?,
                Some("reference") => form.reference = field.text().await?,
                Some("credential_kind") => form.kind = field.text().await?,
                Some("target") => form.target = field.text().await?,
                _ => {}
            }
        }
        Ok(form)
    }

    pub(crate) fn check(
        &self,
        resolve: impl FnOnce(&str) -> Result<Value, super::Error>,
    ) -> Result<&'static str, &'static str> {
        let reference = self.reference.trim();
        let kind = self.kind.as_str();
        let target = self.target.trim();
        if !matches!(kind, "" | "git" | "ssh" | "kubeconfig" | "registry") {
            return Err("Choose a supported connection credential type.");
        }
        if !super::valid_reference(reference) {
            return Err("Enter a managed reference in manager:secret format.");
        }
        let bundle = resolve(reference)
            .map_err(|_| "The secrets manager could not read this credential reference.")?;
        match kind {
            "git" => remote_git::validate_bundle(target, &bundle)?,
            "ssh" => {
                linux_hosts::ssh_settings(&bundle, &json!(target))?;
            }
            "kubeconfig" => kubernetes::validate_managed_bundle(&bundle, target)?,
            "registry" => registry_scan::validate_credentials(target, &bundle)?,
            _ => return Ok("The secrets manager returned a credential bundle."),
        }
        Ok("The credential bundle passed validation.")
    }
}
