use std::{
    io::Write,
    process::{Command, Stdio},
};

use super::*;

pub(super) fn upload(
    endpoint: &reqwest::Url,
    bundle: &Value,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let (user, password) = linux_hosts::archives::ftps_credentials(bundle)?;
    let credential = format!("{user}:{password}")
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let failed =
        "FTPS upload failed. Check the directory, credential, certificate, and passive data ports.";
    let mut artifact = tempfile::NamedTempFile::new().map_err(|_| failed)?;
    artifact.write_all(bytes).map_err(|_| failed)?;
    let mut command = Command::new("curl");
    command.args([
        "--disable",
        "--silent",
        "--globoff",
        "--noproxy",
        "*",
        "--proto",
        "=ftp",
        "--ssl-reqd",
        "--ftp-skip-pasv-ip",
        "--connect-timeout",
        "10",
        "--max-time",
        "90",
        "--config",
        "-",
    ]);
    let mut ca = None;
    if let Some(pem) = bundle["ca_certificate"].as_str() {
        let mut certificate = tempfile::NamedTempFile::new().map_err(|_| failed)?;
        certificate.write_all(pem.as_bytes()).map_err(|_| failed)?;
        command.arg("--cacert").arg(certificate.path());
        ca = Some(certificate);
    }
    let mut child = command
        .arg("--upload-file")
        .arg(artifact.path())
        .arg("--url")
        .arg(endpoint.as_str())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                "The pipeline runner needs curl with FTP and TLS support."
            } else {
                failed
            }
        })?;
    let input = child
        .stdin
        .take()
        .ok_or(failed)
        .and_then(|mut input| writeln!(input, "user = \"{credential}\"").map_err(|_| failed));
    let status = child.wait().map_err(|_| failed)?;
    drop(ca);
    if input.is_ok() && status.success() {
        Ok(())
    } else {
        Err(failed)
    }
}
