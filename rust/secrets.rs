pub mod ansible;
pub(crate) mod reference_check;
use std::{
    io::{Read, Seek},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use crypto_secretbox::{KeyInit, XSalsa20Poly1305, aead::Aead};
use reqwest::{Url, blocking::Client, redirect::Policy};
use ring::hmac;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
const LIMIT: u64 = 131_072;
const TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Default, Deserialize)]
pub struct ManagerInput {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub writer: String,
    #[serde(default)]
    pub clear_writer: Option<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub _token: String,
}

pub fn settings(db: &Connection) -> Result<Value, Error> {
    let mut query =
        db.prepare("SELECT id,data FROM operator_settings WHERE id LIKE 'manager:%' ORDER BY id")?;
    let rows = query.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    manager_settings(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub(crate) fn settings_postgres(db: &mut postgres::Client) -> Result<Value, Error> {
    let rows = db.query(
        "SELECT id,data FROM operator_settings WHERE id LIKE 'manager:%' ORDER BY id",
        &[],
    )?;
    manager_settings(
        rows.into_iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<Result<Vec<_>, postgres::Error>>()?,
    )
}

fn manager_settings(rows: Vec<(String, String)>) -> Result<Value, Error> {
    let mut managers = Vec::new();
    for (id, raw) in rows {
        let data: Value = serde_json::from_str(&raw)?;
        managers.push(json!({"name":id.trim_start_matches("manager:"),"kind":data["type"],
            "scope":data["scope"],"address":data["address"],"has_token":data["token"].is_string(),"has_writer":data["writer_token"].is_string()}));
    }
    Ok(json!({"managers":managers}))
}

pub fn configure(db: &mut Connection, input: &ManagerInput) -> Result<(), Error> {
    let name = input.name.trim();
    if !valid_name(name) {
        return Err("Use a lowercase manager name of up to 32 characters.".into());
    }
    let id = format!("manager:{name}");
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let existing = manager(&tx, name)?;
    match manager_record(input, name, existing.as_ref())? {
        Some(data) => {
            tx.execute(
                "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
                ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                params![id, data.to_string()],
            )?;
        }
        None => {
            tx.execute("DELETE FROM operator_settings WHERE id=?1", [id])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn configure_postgres(
    db: &mut postgres::Transaction<'_>,
    input: &ManagerInput,
) -> Result<(), Error> {
    let name = input.name.trim();
    if !valid_name(name) {
        return Err("Use a lowercase manager name of up to 32 characters.".into());
    }
    let id = format!("manager:{name}");
    db.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[&id],
    )?;
    let existing = postgres_manager(db, name)?;
    match manager_record(input, name, existing.as_ref())? {
        Some(data) => {
            db.execute(
                "INSERT INTO operator_settings(id,data) VALUES ($1,$2)
                ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                &[&id, &data.to_string()],
            )?;
        }
        None => {
            db.execute("DELETE FROM operator_settings WHERE id=$1", &[&id])?;
        }
    }
    Ok(())
}

fn manager_record(
    input: &ManagerInput,
    name: &str,
    existing: Option<&Value>,
) -> Result<Option<Value>, Error> {
    if input.action == "remove" {
        return Ok(None);
    }
    if existing.is_some_and(|value| value["type"] == "ansible-vault") {
        return Err("This manager is an Ansible Vault import.".into());
    }
    let kind = input.kind.as_str();
    let scope = input.scope.trim();
    if !matches!(kind, "vault" | "aws" | "azure" | "gcp" | "onepassword")
        || (matches!(kind, "vault" | "aws" | "gcp") && !valid_scope(scope))
    {
        return Err("Choose a supported provider and enter its required scope.".into());
    }
    let mut data = json!({"name":name,"type":kind,"scope":if matches!(kind,"azure"|"onepassword"){""}else{scope}});
    if kind == "vault" && !input.address.is_empty() {
        let address = vault_address(&input.address)
            .ok_or("Enter an HTTPS Vault URL or a loopback HTTP URL.")?;
        data["address"] = json!(address);
        if input.token.is_empty() {
            let prior = existing
                .filter(|value| value["type"] == "vault" && value["address"] == address)
                .and_then(|value| value["token"].as_str())
                .ok_or("Enter a Vault token for this address.")?;
            data["token"] = json!(prior);
        } else {
            if !valid_token(&input.token) {
                return Err("Enter a single-line Vault token.".into());
            }
            data["token"] = json!(seal(&input.token, &format!("vault:{name}:{address}"))?);
        }
        if !input.writer.is_empty() {
            if input.clear_writer.is_some() || !valid_token(&input.writer) {
                return Err(
                    "Supply a single-line Vault write token or clear the saved token.".into(),
                );
            }
            data["writer_token"] = json!(seal(
                &input.writer,
                &format!("vault-writer:{name}:{address}")
            )?);
        } else if input.clear_writer.is_none()
            && let Some(prior) = existing
                .filter(|value| value["address"] == address && value["scope"] == scope)
                .and_then(|value| value["writer_token"].as_str())
        {
            data["writer_token"] = json!(prior);
        }
    } else if !input.token.is_empty() || !input.address.is_empty() || !input.writer.is_empty() {
        return Err("A Vault token requires a Vault address.".into());
    }
    Ok(Some(data))
}

pub fn oauth_client_secret(db: &Connection, reference: &str) -> Result<String, Error> {
    let bundle = bundle(db, reference)?;
    bundle["client_secret"]
        .as_str()
        .filter(|value| valid_token(value))
        .map(str::to_owned)
        .ok_or_else(|| "The credential bundle needs a valid client_secret.".into())
}

pub fn valid_reference(reference: &str) -> bool {
    reference.split_once(':').is_some_and(|(name, locator)| {
        valid_name(name)
            && !locator.is_empty()
            && locator.len() <= 1024
            && !locator.starts_with('-')
            && !locator.chars().any(char::is_control)
    })
}

pub fn bundle(db: &Connection, reference: &str) -> Result<Value, Error> {
    resolve_with(reference, true, &mut |name| manager(db, name))
}

pub(crate) fn bundle_postgres(
    db: &mut impl postgres::GenericClient,
    reference: &str,
) -> Result<Value, Error> {
    resolve_with(reference, true, &mut |name| postgres_manager(db, name))
}

fn resolve_with(
    reference: &str,
    allow_ansible: bool,
    lookup: &mut impl FnMut(&str) -> Result<Option<Value>, Error>,
) -> Result<Value, Error> {
    let (name, locator) = reference
        .split_once(':')
        .filter(|_| valid_reference(reference))
        .ok_or("Enter a managed reference in manager:secret format.")?;
    let data = lookup(name)?.ok_or("The configured secrets manager is unavailable.")?;
    let provider = data["type"].as_str().unwrap_or_default();
    let scope = data["scope"].as_str().unwrap_or_default();
    if matches!(provider, "vault" | "aws" | "gcp") && !valid_scope(scope) {
        return Err("The configured manager scope is invalid.".into());
    }
    let raw = match provider {
        "ansible-vault" if allow_ansible => return ansible::resolve(lookup, locator, &data),
        "vault" if data["address"].is_string() => return vault_bundle(name, scope, locator, &data),
        "vault" => command(
            "vault",
            &[
                "kv",
                "get",
                &format!("-mount={scope}"),
                "-field=value",
                locator,
            ],
        )?,
        "aws" => command(
            "aws",
            &[
                "--no-cli-pager",
                "secretsmanager",
                "get-secret-value",
                &format!("--secret-id={locator}"),
                &format!("--region={scope}"),
                "--query",
                "SecretString",
                "--output",
                "text",
            ],
        )?,
        "gcp" => command(
            "gcloud",
            &[
                "secrets",
                "versions",
                "access",
                "latest",
                &format!("--secret={locator}"),
                &format!("--project={scope}"),
                "--quiet",
            ],
        )?,
        "azure" if valid_azure(locator) => command(
            "az",
            &[
                "keyvault",
                "secret",
                "show",
                &format!("--id={locator}"),
                "--query",
                "value",
                "--output",
                "tsv",
                "--only-show-errors",
            ],
        )?,
        "onepassword" if locator.starts_with("op://") => command("op", &["read", locator])?,
        _ => return Err("This manager or reference is unavailable.".into()),
    };
    json_object(&raw)
}

fn manager(db: &Connection, name: &str) -> Result<Option<Value>, Error> {
    let raw: Option<String> = db
        .query_row(
            "SELECT data FROM operator_settings WHERE id=?1",
            [format!("manager:{name}")],
            |row| row.get(0),
        )
        .optional()?;
    Ok(raw.as_deref().map(serde_json::from_str).transpose()?)
}

fn postgres_manager(
    db: &mut impl postgres::GenericClient,
    name: &str,
) -> Result<Option<Value>, Error> {
    let id = format!("manager:{name}");
    let raw: Option<String> = db
        .query_opt("SELECT data FROM operator_settings WHERE id=$1", &[&id])?
        .map(|row| row.try_get(0))
        .transpose()?;
    Ok(raw.as_deref().map(serde_json::from_str).transpose()?)
}

fn vault_bundle(name: &str, scope: &str, locator: &str, data: &Value) -> Result<Value, Error> {
    let failed = || -> Error { "Could not read the configured Vault KV v2 credential.".into() };
    let raw_address = data["address"].as_str().ok_or_else(failed)?;
    let address = vault_address(raw_address).ok_or_else(failed)?;
    let mut url = Url::parse(&address).map_err(|_| failed())?;
    {
        let mut path = url.path_segments_mut().map_err(|_| failed())?;
        path.clear().extend(["v1", scope, "data"]);
        for entry in locator.split('/') {
            if entry.is_empty() || matches!(entry, "." | "..") {
                return Err(failed());
            }
            path.push(entry);
        }
    }
    let encoded = data["token"].as_str().ok_or_else(failed)?;
    let token = open(encoded, &format!("vault:{name}:{raw_address}"))?;
    if !valid_token(&token) {
        return Err(failed());
    }
    let client = Client::builder()
        .timeout(TIMEOUT)
        .redirect(Policy::none())
        .no_proxy()
        .build()
        .map_err(|_| failed())?;
    let response = client
        .get(url)
        .header("X-Vault-Token", token)
        .send()
        .map_err(|_| failed())?;
    if !response.status().is_success() {
        return Err(failed());
    }
    let raw = read_bounded(response).map_err(|_| failed())?;
    let value: Value = serde_json::from_slice(&raw).map_err(|_| failed())?;
    let bundle = value["data"]["data"]["value"].as_str().ok_or_else(failed)?;
    json_object(bundle.as_bytes())
}

pub(crate) const STORE_PURPOSE: &str = "settings-secret-bundle";

pub(crate) fn vault_editor(view: &str) -> bool {
    matches!(
        view,
        "settings-access"
            | "settings-compatibility"
            | "settings-local-repositories"
            | "registry-images"
            | "worker-clusters"
            | "linux-hosts"
            | "release-polling"
            | "native-delivery-discovery"
            | "settings-native-secrets"
            | "settings-registry_cleanup"
    )
}

pub(crate) fn write_destinations(
    db: &crate::database::read::Connection<'_>,
) -> Result<Vec<String>, Error> {
    let rows = db.query(
        "SELECT id,data FROM operator_settings WHERE id LIKE 'manager:%' ORDER BY id",
        &[],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
    )?;
    let data = manager_settings(rows)?;
    Ok(data["managers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|manager| {
            (manager["kind"] == "vault"
                && manager["has_writer"] == true
                && manager["address"].is_string())
            .then(|| manager["name"].as_str())
            .flatten()
            .map(str::to_owned)
        })
        .collect())
}

pub fn store_bundle(db: &Connection, name: &str, raw: &str) -> Result<String, Error> {
    store_bundle_with(name, raw, || manager(db, name))
}

pub(crate) fn store_bundle_postgres(
    db: &mut postgres::Client,
    name: &str,
    raw: &str,
) -> Result<String, Error> {
    store_bundle_with(name, raw, || postgres_manager(db, name))
}

fn store_bundle_with(
    name: &str,
    raw: &str,
    lookup: impl FnOnce() -> Result<Option<Value>, Error>,
) -> Result<String, Error> {
    let failed = || -> Error {
        "Vault could not create the credential with the configured token and mount.".into()
    };
    if raw.len() > 100_000 || !valid_name(name) {
        return Err(failed());
    }
    let data: Value = json_object(raw.as_bytes())?;
    if data.as_object().is_none_or(serde_json::Map::is_empty) {
        return Err(failed());
    }
    let manager = lookup()?
        .filter(|data| data["type"] == "vault")
        .ok_or_else(failed)?;
    let address = manager["address"].as_str().ok_or_else(failed)?;
    let url = vault_address(address).ok_or_else(failed)?;
    let scope = manager["scope"]
        .as_str()
        .filter(|scope| valid_scope(scope))
        .ok_or_else(failed)?;
    let encrypted = manager["writer_token"]
        .as_str()
        .ok_or("Configure a Vault write token before storing bundles.")?;
    let token = open(encrypted, &format!("vault-writer:{name}:{address}"))?;
    if !valid_token(&token) {
        return Err(failed());
    }
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    use std::fmt::Write;
    let mut key = String::new();
    for byte in random {
        write!(key, "{byte:02x}").expect("writing to a string cannot fail");
    }
    let path = format!("patchrocket/dashboard/{key}");
    let target = format!("{url}/v1/{scope}/data/{path}");
    let client = Client::builder()
        .timeout(TIMEOUT)
        .redirect(Policy::none())
        .no_proxy()
        .build()
        .map_err(|_| failed())?;
    let response = client
        .post(target)
        .header("X-Vault-Token", token)
        .json(&json!({"options":{"cas":0},"data":{"value":raw}}))
        .send()
        .map_err(|_| failed())?;
    if !response.status().is_success() {
        return Err(failed());
    }
    Ok(format!("{name}:{path}"))
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}
fn valid_scope(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}
fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}
fn vault_address(raw: &str) -> Option<String> {
    if raw.len() > 512 || raw.bytes().any(|byte| byte <= b' ' || byte == b'\\') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || url.scheme() == "http" && local)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}
fn valid_azure(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let allowed = url.host_str().is_some_and(|host| {
        [
            ".vault.azure.net",
            ".vault.usgovcloudapi.net",
            ".vault.azure.cn",
        ]
        .iter()
        .any(|suffix| {
            host.strip_suffix(suffix).is_some_and(|name| {
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        })
    });
    allowed
        && url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path().strip_prefix("/secrets/").is_some_and(|path| {
            let parts: Vec<_> = path.split('/').collect();
            matches!(parts.len(), 1 | 2)
                && parts.iter().all(|p| {
                    !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        })
}
fn cipher(context: &str) -> Result<XSalsa20Poly1305, Error> {
    let master = std::env::var("APP_SECRET")
        .ok()
        .or_else(|| {
            std::fs::read_to_string("var/app-secret")
                .ok()
                .map(|value| value.trim().to_owned())
        })
        .filter(|value| value.len() >= 32)
        .ok_or("A stable application secret is required.")?;
    let label = if context.is_empty() {
        "patchrocket-settings-v1".to_owned()
    } else {
        format!("patchrocket-settings-v1:{context}")
    };
    let key = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, master.as_bytes()),
        label.as_bytes(),
    );
    XSalsa20Poly1305::new_from_slice(key.as_ref()).map_err(|_| "Invalid credential key.".into())
}
pub(crate) fn seal(value: &str, context: &str) -> Result<String, Error> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
    let sealed = cipher(context)?
        .encrypt((&nonce).into(), value.as_bytes())
        .map_err(|_| "Could not encrypt the token.")?;
    Ok(STANDARD.encode([nonce.as_slice(), &sealed].concat()))
}
pub(crate) fn open(value: &str, context: &str) -> Result<String, Error> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| "Could not decode the saved token.")?;
    if !(40..=4136).contains(&decoded.len()) {
        return Err("Invalid encrypted token.".into());
    }
    let (nonce, sealed) = decoded.split_at(24);
    let nonce: [u8; 24] = nonce.try_into()?;
    let clear = cipher(context)?
        .decrypt((&nonce).into(), sealed)
        .map_err(|_| "Could not decrypt the saved token.")?;
    Ok(String::from_utf8(clear).map_err(|_| "Invalid saved token.")?)
}
fn json_object(raw: &[u8]) -> Result<Value, Error> {
    let failed = || -> Error { "The manager did not return a JSON credential object.".into() };
    let data: Value = serde_json::from_slice(raw).map_err(|_| failed())?;
    if !data.is_object() || raw.len() as u64 > LIMIT {
        return Err(failed());
    }
    Ok(data)
}
fn read_bounded(reader: impl Read) -> Result<Vec<u8>, Error> {
    let mut raw = Vec::new();
    reader.take(LIMIT + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > LIMIT {
        return Err("The managed credential exceeded its size limit.".into());
    }
    Ok(raw)
}
fn command(program: &str, args: &[&str]) -> Result<Vec<u8>, Error> {
    run_command(Command::new(program).args(args))
}

fn run_command(command: &mut Command) -> Result<Vec<u8>, Error> {
    let failed = || -> Error { "Could not read a credential from the configured manager.".into() };
    let mut output = tempfile::tempfile().map_err(|_| failed())?;
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(output.try_clone().map_err(|_| failed())?)
        .spawn()
        .map_err(|_| failed())?;
    let until = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None)
                if Instant::now() < until
                    && output.metadata().is_ok_and(|entry| entry.len() <= LIMIT) =>
            {
                std::thread::sleep(Duration::from_millis(25))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed());
            }
        }
    }
    output.rewind().map_err(|_| failed())?;
    read_bounded(output)
}
