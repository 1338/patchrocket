use std::{fs, process::Command};

use rusqlite::{Connection, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use yaml_rust2::Yaml;

use super::{Error, manager, run_command, valid_name};

const INPUT_LIMIT: usize = 524_288;

#[derive(Deserialize)]
pub struct Form {
    pub name: String,
    pub password_reference: String,
    pub ciphertext: String,
    #[serde(default)]
    pub mapping: String,
    pub _token: String,
}

pub fn import(db: &mut Connection, form: &Form) -> Result<(), Error> {
    if !valid_name(&form.name) {
        return Err("Use a lowercase manager name.".into());
    }
    let prior = manager(db, &form.name)?;
    if prior
        .as_ref()
        .is_some_and(|value| value["type"] != "ansible-vault")
    {
        return Err("That name is already assigned to another provider.".into());
    }
    let data = import_record(form, &mut |name| manager(db, name))?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if manager(&tx, &form.name)? != prior {
        return Err("The connection changed during the import.".into());
    }
    tx.execute(
        "INSERT INTO operator_settings (id,data) VALUES (?1,?2)
        ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        params![format!("manager:{}", form.name), data.to_string()],
    )?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn import_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
) -> Result<(), Error> {
    if !valid_name(&form.name) {
        return Err("Use a lowercase manager name.".into());
    }
    let id = format!("manager:{}", form.name);
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[&id],
    )?;
    if super::postgres_manager(tx, &form.name)?
        .is_some_and(|value| value["type"] != "ansible-vault")
    {
        return Err("That name is already assigned to another provider.".into());
    }
    let data = import_record(form, &mut |name| super::postgres_manager(tx, name))?;
    tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,$2)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data",
        &[&id, &data.to_string()],
    )?;
    Ok(())
}

fn import_record(
    form: &Form,
    lookup: &mut impl FnMut(&str) -> Result<Option<Value>, Error>,
) -> Result<Value, Error> {
    let fields = parse_fields(&form.mapping)?;
    let document = read(lookup, &form.password_reference, &form.ciphertext, &fields)?;
    let names = document.keys().cloned().collect::<Vec<_>>();
    Ok(
        json!({"name":form.name,"type":"ansible-vault","scope":form.password_reference,
        "ciphertext":form.ciphertext,"fields":fields,"bundles":names}),
    )
}

pub(super) fn resolve(
    lookup: &mut impl FnMut(&str) -> Result<Option<Value>, Error>,
    locator: &str,
    data: &Value,
) -> Result<Value, Error> {
    if !data["bundles"]
        .as_array()
        .is_some_and(|names| names.iter().any(|name| name == locator))
    {
        return Err("The named credential bundle is unavailable.".into());
    }
    let password = data["scope"]
        .as_str()
        .ok_or("Missing password reference.")?;
    let encrypted = data["ciphertext"]
        .as_str()
        .ok_or("Missing Ansible vault contents.")?;
    let fields = data["fields"].as_object().cloned().unwrap_or_default();
    let mut bundles = read(lookup, password, encrypted, &fields)?;
    bundles
        .remove(locator)
        .ok_or_else(|| "The named credential bundle is unavailable.".into())
}

fn read(
    lookup: &mut impl FnMut(&str) -> Result<Option<Value>, Error>,
    reference: &str,
    encrypted: &str,
    fields: &Map<String, Value>,
) -> Result<Map<String, Value>, Error> {
    let failed =
        || -> Error { "Could not read the Ansible Vault file or its configured password.".into() };
    if encrypted.len() > INPUT_LIMIT || !valid_envelope(encrypted) {
        return Err(failed());
    }
    let bundle = super::resolve_with(reference, false, lookup)?;
    let password = bundle["password"]
        .as_str()
        .filter(|value| {
            !value.trim().is_empty() && value.len() <= 4096 && !value.contains(['\0', '\r', '\n'])
        })
        .ok_or_else(failed)?;
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("vault.yml");
    let key = dir.path().join("password");
    let config = dir.path().join("ansible.cfg");
    fs::write(&input, encrypted)?;
    fs::write(&key, format!("{password}\n"))?;
    fs::write(&config, "[defaults]\n")?;
    let mut command = Command::new("ansible-vault");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("ANSIBLE_") {
            command.env_remove(name);
        }
    }
    let raw = run_command(
        command
            .current_dir(dir.path())
            .env("ANSIBLE_CONFIG", &config)
            .env("ANSIBLE_HOME", dir.path())
            .env("ANSIBLE_LOCAL_TEMP", dir.path().join("tmp"))
            .env("ANSIBLE_NOCOLOR", "1")
            .args(["view", "--vault-password-file"])
            .arg(&key)
            .arg(&input),
    )
    .map_err(|_| failed())?;
    let text = std::str::from_utf8(&raw).map_err(|_| failed())?;
    bundle_map(text, fields)
}

fn valid_envelope(raw: &str) -> bool {
    let Some((header, body)) = raw.split_once('\n') else {
        return false;
    };
    let mut parts = header.trim_end_matches('\r').split(';');
    parts.next() == Some("$ANSIBLE_VAULT")
        && matches!(parts.next(), Some("1.1" | "1.2"))
        && parts.next() == Some("AES256")
        && parts
            .next()
            .is_none_or(|name| field_name(name, b"_.-", 120))
        && parts.next().is_none()
        && !body.trim().is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || matches!(b, b'\r' | b'\n'))
}

fn field_name(name: &str, extra: &[u8], limit: usize) -> bool {
    !name.is_empty()
        && name.len() <= limit
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn parse_fields(raw: &str) -> Result<Map<String, Value>, Error> {
    let mut fields = Map::new();
    for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let (key, value) = line
            .split_once('=')
            .ok_or("Use field=ansible_variable mappings.")?;
        let (key, value) = (key.trim(), value.trim());
        if !field_name(key, b"_", 64)
            || !key.as_bytes()[0].is_ascii_lowercase()
            || key.bytes().any(|byte| byte.is_ascii_uppercase())
            || !field_name(value, b"_", 120)
            || !(value.as_bytes()[0].is_ascii_alphabetic() || value.starts_with('_'))
            || fields.len() >= 40
            || fields.insert(key.into(), json!(value)).is_some()
        {
            return Err("Use up to 40 unique field=ansible_variable mappings.".into());
        }
    }
    Ok(fields)
}

fn bundle_map(text: &str, fields: &Map<String, Value>) -> Result<Map<String, Value>, Error> {
    let failed = || -> Error {
        "The vault must contain a bounded YAML or JSON mapping without tags or aliases.".into()
    };
    let doc = crate::strict_yaml::document(text).ok_or_else(failed)?;
    let doc = convert(&doc).ok_or_else(failed)?;
    let mapping = doc.as_object().ok_or_else(failed)?;
    if !fields.is_empty() {
        let mut selected = Map::new();
        for (key, value) in fields {
            let v = value
                .as_str()
                .and_then(|key| mapping.get(key))
                .ok_or("A mapped field was not found.")?;
            selected.insert(key.clone(), v.clone());
        }
        return Ok(Map::from_iter([(
            "default".into(),
            Value::Object(selected),
        )]));
    }
    let bundles: Map<String, Value> = mapping
        .iter()
        .filter(|(key, value)| field_name(key, b"_.-", 120) && value.is_object())
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if bundles.is_empty() || bundles.len() > 100 {
        return Err("Provide between 1 and 100 named credential mappings.".into());
    }
    Ok(bundles)
}

fn convert(value: &Yaml) -> Option<Value> {
    Some(match value {
        Yaml::Real(number) => json!(
            number
                .parse::<f64>()
                .ok()
                .filter(|number| number.is_finite())?
        ),
        Yaml::Integer(number) => json!(number),
        Yaml::String(text) => json!(text),
        Yaml::Boolean(flag) => json!(flag),
        Yaml::Null => Value::Null,
        Yaml::Array(items) => Value::Array(items.iter().map(convert).collect::<Option<Vec<_>>>()?),
        Yaml::Hash(items) => Value::Object(
            items
                .iter()
                .map(|(key, value)| Some((key.as_str()?.to_owned(), convert(value)?)))
                .collect::<Option<Map<String, Value>>>()?,
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_reads_plain_named_or_mapped_credential_bundles() {
        assert_eq!(
            bundle_map("service:\n  password: sample\n", &Map::new()).unwrap()["service"]["password"],
            "sample"
        );
        let fields = parse_fields("client_secret = oauth_key").unwrap();
        assert_eq!(
            bundle_map("oauth_key: sample\n", &fields).unwrap()["default"]["client_secret"],
            "sample"
        );
        for bad in [
            "a: &secret {password: sample}\nb: *secret",
            "a: !custom {password: sample}",
            "---\na: {b: 1}\n---\nc: {d: 2}",
        ] {
            assert!(bundle_map(bad, &Map::new()).is_err());
        }
    }
}
