use std::{path::Path, process::Command};

use serde_json::{Value, json};

use super::{command_output, safe_managed_cluster, safe_managed_user};
use crate::delivery_discovery::cloud::configure_aws_credentials;

const TOKEN_FAILED: &str = "Could not obtain an EKS token using the referenced AWS credential.";

struct Settings<'a> {
    region: &'a str,
    cluster_name: &'a str,
    cluster: Value,
}

impl<'a> Settings<'a> {
    fn read(bundle: &'a Value) -> Result<Self, &'static str> {
        let region = bundle["region"]
            .as_str()
            .filter(|value| {
                (1..=40).contains(&value.len())
                    && value.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
            .ok_or("Supply a valid AWS region for the managed EKS credential.")?;
        let cluster_name = bundle["cluster_name"]
            .as_str()
            .filter(|value| {
                value.len() <= 100
                    && value
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            })
            .ok_or("Supply a valid EKS cluster name.")?;
        let cluster = json!({
            "server": bundle["server"],
            "certificate-authority-data": bundle["ca_data"],
        });
        if !safe_managed_cluster(&cluster) {
            return Err("Supply an HTTPS EKS endpoint and base64 certificate authority data.");
        }
        Ok(Self {
            region,
            cluster_name,
            cluster,
        })
    }

    fn command(&self, bundle: &Value, scratch: &Path) -> Result<Command, &'static str> {
        let mut command = Command::new("aws");
        command
            .current_dir(scratch)
            .args(["--no-cli-pager", "eks", "get-token"])
            .arg(format!("--region={}", self.region))
            .arg(format!("--cluster-name={}", self.cluster_name))
            .args(["--output", "json"]);
        configure_aws_credentials(&mut command, bundle, scratch).map_err(
            |_| "Supply the AWS access key and secret key, and a valid session token if used.",
        )?;
        Ok(command)
    }

    fn kubeconfig(self, context: &str, response: &[u8]) -> Result<Value, &'static str> {
        let response: Value = serde_json::from_slice(response).map_err(|_| TOKEN_FAILED)?;
        let user = json!({"token": response["status"]["token"]});
        if !safe_managed_user(&user) {
            return Err(TOKEN_FAILED);
        }
        Ok(json!({
            "apiVersion":"v1", "kind":"Config", "current-context":context,
            "contexts":[{"name":context,"context":{"cluster":"patchrocket","user":"patchrocket"}}],
            "clusters":[{"name":"patchrocket","cluster":self.cluster}],
            "users":[{"name":"patchrocket","user":user}],
        }))
    }
}

pub(super) fn validate(bundle: &Value) -> Result<(), &'static str> {
    Settings::read(bundle)?
        .command(bundle, Path::new("."))
        .map(drop)
}

pub(super) fn config(bundle: &Value, context: &str, scratch: &Path) -> Result<Value, &'static str> {
    let settings = Settings::read(bundle)?;
    let output = command_output(
        &mut settings.command(bundle, scratch)?,
        64 * 1024,
        TOKEN_FAILED,
    )?;
    settings.kubeconfig(context, &output)
}
