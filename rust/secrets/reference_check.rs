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
        Err(message) => crate::server::api_error(StatusCode::UNPROCESSABLE_ENTITY, &message),
    }
}

#[derive(Default)]
pub(crate) struct Form {
    pub(crate) token: String,
    reference: String,
    kind: String,
    target: String,
    destination: Option<String>,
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
                Some("destination") => form.destination = Some(field.text().await?),
                _ => {}
            }
        }
        Ok(form)
    }

    pub(crate) fn check(
        &self,
        resolve: impl FnOnce(&str) -> Result<Value, super::Error>,
    ) -> Result<&'static str, std::borrow::Cow<'static, str>> {
        let reference = self.reference.trim();
        let kind = self.kind.as_str();
        let target = self.target.trim();
        if !matches!(
            kind,
            "" | "git"
                | "ssh"
                | "kubeconfig"
                | "registry"
                | "jenkins"
                | "jenkins-job"
                | "ftps"
                | "ssh-group"
        ) {
            return Err("Choose a supported connection credential type.".into());
        }
        if !super::valid_reference(reference) {
            return Err("Enter a managed reference in manager:secret format.".into());
        }
        let group = if kind == "ssh-group" {
            let hosts: Vec<(String, String)> = serde_json::from_str(target)
                .map_err(|_| "Select 1 to 25 Linux hosts before testing the shared credential.")?;
            if !(1..=linux_hosts::MAX_HEALTH_REFRESH).contains(&hosts.len())
                || hosts.iter().any(|(destination, port)| {
                    !linux_hosts::valid_target(destination) || port.len() > 5
                })
            {
                return Err(
                    "Select 1 to 25 Linux hosts with valid SSH destinations and ports.".into(),
                );
            }
            hosts
        } else {
            Vec::new()
        };
        let bundle = resolve(reference)
            .map_err(|_| "The secrets manager could not read this credential reference.")?;
        match kind {
            "ssh-group" => {
                let credential = linux_hosts::SshCredentialCheck::new(&bundle)?;
                let failures = group
                    .iter()
                    .filter_map(|(destination, port)| {
                        credential
                            .check(destination, &json!(port))
                            .err()
                            .map(|reason| format!("{destination} ({reason})"))
                    })
                    .collect::<Vec<_>>();
                if failures.is_empty() {
                    return Ok(
                        "The SSH credential pins every selected destination and port. Inventory collection checks access.",
                    );
                }
                return Err(format!(
                    "SSH credential check failed for {} of {} selected hosts. {}",
                    failures.len(),
                    group.len(),
                    failures.join(" ")
                )
                .into());
            }
            "git" => remote_git::validate_bundle(target, &bundle)?,
            "ssh" => {
                if let Some(destination) = self.destination.as_deref() {
                    linux_hosts::SshCredentialCheck::new(&bundle)?
                        .check(destination.trim(), &json!(target))?;
                    return Ok(
                        "The SSH private key is readable and the bundle pins this destination and port. Inventory collection checks access.",
                    );
                }
                linux_hosts::ssh_settings(&bundle, &json!(target))?;
            }
            "kubeconfig" => kubernetes::validate_managed_bundle(&bundle, target)?,
            "registry" => registry_scan::validate_credentials(target, &bundle)?,
            "ftps" => {
                linux_hosts::archives::ftps_url(target)
                    .ok_or("Enter a valid explicit-FTPS directory URL before testing.")?;
                if self
                    .destination
                    .as_deref()
                    .is_some_and(|inbox| !linux_hosts::archives::ftps_inbox(inbox.trim()))
                {
                    return Err(
                        "Enter a valid absolute Linux inbox path without a trailing slash.".into(),
                    );
                }
                linux_hosts::archives::ftps_credentials(&bundle)?;
                return Ok(
                    "The FTPS credential bundle passed validation. Staging checks the server and TLS certificate.",
                );
            }
            "jenkins-job" => {
                crate::release_poll::validate_jenkins_job_bundle(target, &bundle)?;
                return Ok(
                    "The credential bundle matches this Jenkins job. Release polling checks job access.",
                );
            }
            "jenkins" => {
                crate::release_poll::validate_jenkins_server_bundle(target, &bundle)?;
                return Ok(
                    "The credential bundle matches this Jenkins server. Job access is checked during release polling.",
                );
            }
            _ => return Ok("The secrets manager returned a credential bundle."),
        }
        Ok("The credential bundle passed validation.")
    }
}
