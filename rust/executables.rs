use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

use postgres::{Client, GenericClient};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    committed,
    database::read::{Connection as ReadConnection, Error},
    deployment, linux_hosts,
    read_api::Query,
    remote_git,
    server::asset_id,
};

mod bundle;
pub(crate) mod workflow;
const POST: &str = "/binaries/save";
const SETTINGS: &str = "/settings/executables";
const LIST: &str = "/binaries";
const PAGE_SIZE: i64 = 20;
const MAX_BINARY: u64 = 128 * 1024 * 1024;
const REPOSITORY: &str = "Choose a registered application repository root.";
const HOST: &str = "Choose a Linux host connection with a managed SSH credential.";
const OBSERVATION: &str =
    "Could not read the installed executable. Check its path, execute permissions and host access.";
const CHANGED: &str =
    "The executable, host or repository registration changed. Reload Settings and retry.";

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Form {
    pub(crate) _token: String,
    edit: String,
    from: String,
    delivery: String,
    bundle_name: String,
    additional: String,
    base_image: String,
    host: String,
    path: String,
    repository: String,
    revision: String,
    builder: String,
    output: String,
    build: String,
    test: String,
}

impl Form {
    pub(crate) async fn multipart(
        mut form: axum::extract::Multipart,
    ) -> Result<Self, axum::extract::multipart::MultipartError> {
        let mut result = Self::default();
        while let Some(field) = form.next_field().await? {
            match field.name() {
                Some("_token") => result._token = field.text().await?,
                Some("edit") => result.edit = field.text().await?,
                Some("from") => result.from = field.text().await?,
                Some("delivery") => result.delivery = field.text().await?,
                Some("bundle_name") => result.bundle_name = field.text().await?,
                Some("additional") => result.additional = field.text().await?,
                Some("base_image") => result.base_image = field.text().await?,
                Some("host") => result.host = field.text().await?,
                Some("path") => result.path = field.text().await?,
                Some("repository") => result.repository = field.text().await?,
                Some("revision") => result.revision = field.text().await?,
                Some("builder") => result.builder = field.text().await?,
                Some("output") => result.output = field.text().await?,
                Some("build") => result.build = field.text().await?,
                Some("test") => result.test = field.text().await?,
                _ => {}
            }
        }
        Ok(result)
    }
}

#[derive(Debug)]
pub(crate) struct Invalid {
    pub(crate) field: &'static str,
    pub(crate) message: &'static str,
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.message)
    }
}

impl std::error::Error for Invalid {}

fn invalid(field: &'static str, message: &'static str) -> Invalid {
    Invalid { field, message }
}

struct Host {
    name: String,
    data: Value,
    raw: String,
}

struct Source {
    path: String,
    raw: String,
    remote: Option<(String, Host)>,
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn eligible_source(data: &Value) -> bool {
    text(data, "subdirectory").is_empty() && data["role"] != "infrastructure"
}

fn location_host(db: &mut impl GenericClient, id: &str) -> Result<Option<Host>, Error> {
    if id.is_empty() {
        return Ok(None);
    }
    let Some(row) = db.query_opt(
        "SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='vm'",
        &[&id],
    )?
    else {
        return Err(invalid("host", HOST).into());
    };
    let raw: String = row.try_get(1)?;
    Ok(Some(host_record(row.try_get(0)?, raw)?))
}

fn host_record(name: String, raw: String) -> Result<Host, Error> {
    let data: Value = serde_json::from_str(&raw)?;
    if !linux_hosts::valid_target(text(&data, "target"))
        || !crate::secrets::valid_reference(text(&data, "credential"))
    {
        return Err(invalid("host", HOST).into());
    }
    Ok(Host { name, data, raw })
}

fn source(db: &mut impl GenericClient, id: &str) -> Result<Source, Error> {
    if !asset_id(id) {
        return Err(invalid("repository", REPOSITORY).into());
    }
    let Some(row) = db.query_opt(
        "SELECT data FROM assets WHERE id=$1 AND kind='repository'",
        &[&id],
    )?
    else {
        return Err(invalid("repository", REPOSITORY).into());
    };
    source_record(row.try_get(0)?, |url| {
        db.query(
            "SELECT id,name,data FROM inventory_connections WHERE kind='repository'
             AND data::jsonb->>'target'=$1 AND data::jsonb#>>'{last_discovery,asset_id}'=$2
             AND COALESCE(data::jsonb->>'subdirectory','')='' ORDER BY id LIMIT 2",
            &[&url, &id],
        )?
        .into_iter()
        .map(|row| Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?)))
        .collect()
    })
}

fn source_record(
    raw: String,
    connections: impl FnOnce(&str) -> Result<Vec<(String, String, String)>, Error>,
) -> Result<Source, Error> {
    let data: Value = serde_json::from_str(&raw)?;
    if !eligible_source(&data) {
        return Err(invalid("repository", REPOSITORY).into());
    }
    let path = text(&data, "path").to_owned();
    if Path::new(&path).is_absolute() {
        return Ok(Source {
            path,
            raw,
            remote: None,
        });
    }
    let url = remote_git::origin(text(&data, "source_url"))
        .or_else(|| remote_git::origin(text(&data, "canonical_url")))
        .ok_or(invalid("repository", REPOSITORY))?;
    let mut rows = connections(url)?;
    if rows.len() != 1 {
        return Err(invalid(
            "repository",
            "Choose one discovered managed connection for the application repository.",
        )
        .into());
    }
    let (id, name, config) = rows.pop().expect("one managed connection");
    let connection: Value = serde_json::from_str(&config)?;
    if !crate::secrets::valid_reference(text(&connection, "credential")) {
        return Err(invalid(
            "repository",
            "Save a managed Git credential on the repository connection.",
        )
        .into());
    }
    Ok(Source {
        path,
        raw,
        remote: Some((
            id,
            Host {
                name,
                data: connection,
                raw: config,
            },
        )),
    })
}

fn digest(value: &str) -> bool {
    deployment::image_id(&format!("sha256:{value}"))
}

fn installed_path(value: &str) -> bool {
    value
        .strip_prefix('/')
        .is_some_and(committed::relative_path)
}

fn builder(value: &str) -> bool {
    if deployment::image_id(value) {
        return true;
    }
    match value.split_once('@') {
        Some((image, id)) => {
            deployment::image_id(id)
                && image.len() <= 512
                && image
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && image.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._:/-".contains(&byte)
                })
        }
        None => false,
    }
}

fn local_hostname() -> Result<String, Invalid> {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty() && name.len() <= 253 && !name.chars().any(char::is_control))
        .ok_or(invalid(
            "host",
            "Could not determine the PatchRocket host identity.",
        ))
}

fn local_digest(path: &str) -> Result<String, Invalid> {
    let unavailable = || invalid("path", OBSERVATION);
    let absolute = fs::canonicalize(path).map_err(|_| unavailable())?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(&absolute)
        .map_err(|_| unavailable())?;
    let before = file.metadata().map_err(|_| unavailable())?;
    if !before.is_file() || before.mode() & 0o111 == 0 || !(1..=MAX_BINARY).contains(&before.len())
    {
        return Err(unavailable());
    }
    let mut buffer = [0; 65_536];
    let mut hash = Sha256::new();
    let mut reader = (&file).take(MAX_BINARY + 1);
    let mut count = 0;
    loop {
        let size = reader.read(&mut buffer).map_err(|_| unavailable())?;
        if size == 0 {
            break;
        }
        count += size as u64;
        hash.update(&buffer[..size]);
    }
    let after = fs::metadata(path).map_err(|_| unavailable())?;
    if count != before.len()
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
        || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    {
        return Err(invalid(
            "path",
            "The installed executable changed while it was being read. Retry the observation.",
        ));
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn remote_digest_with(
    host: &Host,
    path: &str,
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<(String, String), Invalid> {
    let script = format!(
        "set -eu\nfile='{path}'\ntest -f \"$file\"; test -x \"$file\"\nsize=$(stat -Lc %s -- \"$file\")\ntest \"$size\" -gt 0; test \"$size\" -le {MAX_BINARY}\n        before=$(stat -Lc '%d:%i:%s:%y:%z' -- \"$file\")\nhash=$(sha256sum < \"$file\")\n        test \"$before\" = \"$(stat -Lc '%d:%i:%s:%y:%z' -- \"$file\")\"\nprintf '%s\\n' \"$hash\"\n"
    );
    let (target, bundle) = linux_hosts::credentials_with(&host.data, resolve)
        .map_err(|message| invalid("host", message))?;
    let (success, output) = linux_hosts::run_ssh(
        target,
        &host.data["port"],
        &bundle,
        script.as_bytes(),
        &["sh", "-s"],
        1024,
        Duration::from_secs(30),
    )
    .map_err(|message| invalid("host", message))?;
    let hash = output
        .trim_end_matches(['\r', '\n'])
        .strip_suffix("  -")
        .filter(|hash| success && digest(hash))
        .ok_or_else(|| invalid("path", OBSERVATION))?;
    let binding = json!([
        target,
        host.data["port"],
        bundle["port"],
        bundle["known_hosts"]
    ]);
    let binding = format!("{:x}", Sha256::digest(binding.to_string()));
    Ok((hash.into(), binding))
}

fn duplicate_location(host: &str, path: &str) -> String {
    format!("{:x}", Sha256::digest(format!("binary/{host}/{path}")))
}

enum RegistrationDb<'a> {
    Postgres(&'a mut Client),
    Sqlite(&'a rusqlite::Connection),
}

impl RegistrationDb<'_> {
    fn source(&mut self, id: &str) -> Result<Source, Error> {
        match self {
            Self::Postgres(db) => source(*db, id),
            Self::Sqlite(db) => {
                if !asset_id(id) {
                    return Err(invalid("repository", REPOSITORY).into());
                }
                let raw: String = db
                    .query_row(
                        "SELECT data FROM assets WHERE id=?1 AND kind='repository'",
                        [id],
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or(invalid("repository", REPOSITORY))?;
                source_record(raw, |url| {
                    let mut query = db.prepare(
                        "SELECT id,name,data FROM inventory_connections WHERE kind='repository'
                         AND json_extract(data,'$.target')=?1 AND json_extract(data,'$.last_discovery.asset_id')=?2
                         AND COALESCE(json_extract(data,'$.subdirectory'),'')='' ORDER BY id LIMIT 2",
                    )?;
                    Ok(query
                        .query_map([url, id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()?)
                })
            }
        }
    }

    fn location_host(&mut self, id: &str) -> Result<Option<Host>, Error> {
        if id.is_empty() {
            return Ok(None);
        }
        match self {
            Self::Postgres(db) => location_host(*db, id),
            Self::Sqlite(db) => {
                let (name, raw): (String, String) = db
                    .query_row(
                        "SELECT name,data FROM inventory_connections WHERE id=?1 AND kind='vm'",
                        [id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?
                    .ok_or(invalid("host", HOST))?;
                Ok(Some(host_record(name, raw)?))
            }
        }
    }

    fn prior(&mut self, id: &str) -> Result<Option<String>, Error> {
        let read = match self {
            Self::Postgres(db) => ReadConnection::borrowed_postgres(db),
            Self::Sqlite(db) => ReadConnection::Sqlite(db),
        };
        read.one(
            "SELECT data FROM assets WHERE id=? AND kind='binary'",
            &[&id],
            |row| row.get(0),
        )
    }

    fn bundle(&mut self, reference: &str) -> Result<Value, crate::secrets::Error> {
        match self {
            Self::Postgres(db) => crate::secrets::bundle_postgres(*db, reference),
            Self::Sqlite(db) => crate::secrets::bundle(db, reference),
        }
    }
}

struct InstalledHost {
    identity: String,
    name: String,
    data: Value,
}

struct PendingRegistration {
    id: String,
    display: String,
    installed: Option<InstalledHost>,
    record: Value,
    prior: Option<String>,
    repository: Source,
    host: Option<Host>,
}

impl PendingRegistration {
    fn observed_connections(&self) -> impl Iterator<Item = (&str, &Host, &str)> {
        self.host
            .as_ref()
            .map(|host| (text(&self.record, "host"), host, "vm"))
            .into_iter()
            .chain(
                self.repository
                    .remote
                    .as_ref()
                    .map(|(id, source)| (id.as_str(), source, "repository")),
            )
    }

    fn links(&self) -> impl Iterator<Item = (&str, &str, &str, &str)> {
        self.installed
            .iter()
            .map(|host| {
                (
                    host.identity.as_str(),
                    self.id.as_str(),
                    "HOSTS",
                    "Registered executable",
                )
            })
            .chain(std::iter::once((
                self.id.as_str(),
                text(&self.record, "repository"),
                "BUILT_FROM",
                "Operator source link",
            )))
    }
}

pub(crate) fn save(db: &mut Client, form: &Form) -> Result<String, Error> {
    let pending = prepare_registration(&mut RegistrationDb::Postgres(db), form)?;
    let id = &pending.id;
    let repo_id = text(&pending.record, "repository");
    let mut tx = db.transaction()?;
    if tx
        .query_opt(
            "SELECT id FROM assets WHERE id=$1 AND kind='repository' AND data=$2 FOR SHARE",
            &[&repo_id, &pending.repository.raw],
        )?
        .is_none()
    {
        return Err(invalid("repository", CHANGED).into());
    }
    for (id, connection, kind) in pending.observed_connections() {
        if tx.query_opt("SELECT id FROM inventory_connections WHERE id=$1 AND kind=$2 AND data=$3 FOR SHARE",
            &[&id,&kind,&connection.raw])?.is_none() {
            return Err(invalid(if kind=="vm" {"host"} else {"repository"},CHANGED).into());
        }
    }
    let at: String = tx.query_one("SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00'",&[])?.try_get(0)?;
    let changed = tx.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,'binary',$2,$3,$4)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,data=excluded.data
        WHERE assets.kind='binary' AND assets.data=$5", &[&id,&pending.display,&at,&pending.record.to_string(),&pending.prior])?;
    if changed != 1 {
        return Err(invalid("path", CHANGED).into());
    }
    if let Some(host) = &pending.installed {
        tx.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,'linux',$2,$3,$4) ON CONFLICT(id) DO NOTHING",
        &[&host.identity,&host.name,&at,&host.data.to_string()])?;
        if !tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind='linux')",
                &[&host.identity],
            )?
            .try_get::<_, bool>(0)?
        {
            return Err(invalid(
                "host",
                "The executable host identity conflicts with existing inventory.",
            )
            .into());
        }
    }
    tx.execute("DELETE FROM asset_links WHERE (target_id=$1 AND kind='HOSTS' AND discovery='Registered executable')
        OR (source_id=$1 AND kind='BUILT_FROM' AND discovery='Operator source link')",&[&id])?;
    for (from, to, kind, evidence) in pending.links() {
        tx.execute("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery) VALUES ($1,$2,$3,$4,$5)
            ON CONFLICT(source_id,target_id,kind) DO UPDATE SET observed_at=excluded.observed_at",&[&from,&to,&kind,&at,&evidence])?;
    }
    tx.commit()?;
    Ok(registration_url(&pending.id, form))
}

pub(crate) fn save_sqlite(db: &mut rusqlite::Connection, form: &Form) -> Result<String, Error> {
    let pending = prepare_registration(&mut RegistrationDb::Sqlite(db), form)?;
    let id = &pending.id;
    let repo_id = text(&pending.record, "repository");
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind='repository' AND data=?2)",
        params![repo_id, pending.repository.raw],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(invalid("repository", CHANGED).into());
    }
    for (id, connection, kind) in pending.observed_connections() {
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM inventory_connections WHERE id=?1 AND kind=?2 AND data=?3)",
            params![id,kind,connection.raw], |row| row.get::<_, bool>(0),
        )? {
            return Err(invalid(if kind=="vm" {"host"} else {"repository"},CHANGED).into());
        }
    }
    let stamp = chrono::DateTime::from_timestamp(crate::worker::now(), 0)
        .ok_or("Invalid observation time.")?;
    let at = stamp.to_rfc3339();
    let changed = tx.execute(
        "INSERT INTO assets(id,kind,name,observed_at,data) VALUES (?1,'binary',?2,?3,?4)
         ON CONFLICT(id) DO UPDATE SET name=excluded.name,observed_at=excluded.observed_at,data=excluded.data
         WHERE assets.kind='binary' AND assets.data=?5",
        params![id,pending.display,at,pending.record.to_string(),pending.prior],
    )?;
    if changed != 1 {
        return Err(invalid("path", CHANGED).into());
    }
    if let Some(host) = &pending.installed {
        tx.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES (?1,'linux',?2,?3,?4) ON CONFLICT(id) DO NOTHING",
        params![host.identity,host.name,at,host.data.to_string()])?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind='linux')",
            [&host.identity],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(invalid(
                "host",
                "The executable host identity conflicts with existing inventory.",
            )
            .into());
        }
    }
    tx.execute("DELETE FROM asset_links WHERE (target_id=?1 AND kind='HOSTS' AND discovery='Registered executable')
        OR (source_id=?1 AND kind='BUILT_FROM' AND discovery='Operator source link')",[id])?;
    for (from, to, kind, evidence) in pending.links() {
        tx.execute("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery) VALUES (?1,?2,?3,?4,?5)
            ON CONFLICT(source_id,target_id,kind) DO UPDATE SET observed_at=excluded.observed_at",
            params![from,to,kind,at,evidence])?;
    }
    tx.commit()?;
    Ok(registration_url(id, form))
}

fn prepare_registration(
    db: &mut RegistrationDb<'_>,
    form: &Form,
) -> Result<PendingRegistration, Error> {
    let path = form.path.trim();
    let host_id = form.host.trim();
    let repo_id = form.repository.trim();
    let bundle_name = form.bundle_name.trim();
    let bundle = match form.delivery.as_str() {
        "" | "installed" => false,
        "bundle" if host_id.is_empty() => true,
        _ => {
            return Err(invalid(
                "delivery",
                "Choose an installed executable or a host-independent bundle.",
            )
            .into());
        }
    };
    let id = if bundle {
        bundle::identity(repo_id, bundle_name)?
    } else {
        duplicate_location(host_id, path)
    };
    if !installed_path(path) {
        return Err(invalid("path", "Enter an absolute executable destination path.").into());
    }
    if !form.edit.is_empty() && (!asset_id(&form.edit) || form.edit != id) {
        return Err(invalid("path", "Register a new executable to change its identity.").into());
    }
    let revision = form.revision.trim();
    if !committed::revision_id(revision) {
        return Err(invalid(
            "revision",
            "Enter the full Git commit ID for the source baseline.",
        )
        .into());
    }
    let recipe = [
        ("build", form.build.trim()),
        ("test", form.test.trim()),
        ("output", form.output.trim()),
    ];
    for (field, input) in recipe {
        if input.len() > 240 || !committed::relative_path(input) {
            return Err(
                invalid(field, "Enter a repository-relative path without traversal.").into(),
            );
        }
    }
    let builder_image = form.builder.trim();
    if !builder(builder_image) {
        return Err(invalid(
            "builder",
            "Enter an immutable local builder image ID or registry digest.",
        )
        .into());
    }
    let mut record = json!({"path":path,"repository":repo_id,"revision":revision,
        "builder":builder_image,"build":recipe[0].1,"test":recipe[1].1,"output":recipe[2].1});
    if bundle {
        record["delivery"] = json!("bundle");
        record["bundle_name"] = json!(bundle_name);
        record["additional"] = json!(form.additional.trim());
        record["base_image"] = json!(form.base_image.trim());
        bundle::outputs(&record)?;
    }
    let source = db.source(repo_id)?;
    let host = db.location_host(host_id)?;
    let prior = db.prior(&id)?;
    if bundle && form.edit.is_empty() && prior.is_some() {
        return Err(invalid("bundle_name", "This repository already has a bundle with that name. Edit its registration or choose another name.").into());
    }
    if !form.edit.is_empty() && prior.is_none() {
        return Err(invalid("path", CHANGED).into());
    }
    let checkout = source
        .remote
        .as_ref()
        .map(|(_, connection)| {
            remote_git::checkout_commit(
                text(&connection.data, "target"),
                text(&connection.data, "credential"),
                revision,
                true,
                |reference| db.bundle(reference),
            )
            .map_err(|message| invalid("revision", message))
        })
        .transpose()?;
    let directory = checkout
        .as_ref()
        .map_or_else(|| Path::new(&source.path), remote_git::Checkout::path);
    for (field, input) in recipe.into_iter().take(2) {
        if !committed::text(directory, revision, input).is_ok_and(|content| !content.is_empty()) {
            return Err(invalid(
                field,
                "Choose a regular committed script from the baseline source commit.",
            )
            .into());
        }
    }
    if bundle {
        return Ok(PendingRegistration {
            id,
            display: format!("{bundle_name} · Deployment bundle"),
            installed: None,
            record,
            prior,
            repository: source,
            host: None,
        });
    }
    let (hash, binding, host_key, name, local, port, target) = if let Some(host) = &host {
        let target = text(&host.data, "target");
        let (hash, binding) = remote_digest_with(host, path, |reference| db.bundle(reference))?;
        (
            hash,
            Some(binding),
            format!("ssh/{target}"),
            host.name.clone(),
            None,
            host.data.get("port").cloned().unwrap_or(Value::Null),
            target,
        )
    } else {
        let name = local_hostname()?;
        (
            local_digest(path)?,
            None,
            name.clone(),
            name.clone(),
            Some(name),
            json!(""),
            "",
        )
    };
    let display = format!(
        "{} · {name}",
        path.rsplit('/').next().expect("validated installed path")
    );
    let host_identity = format!("{:x}", Sha256::digest(format!("linux/{host_key}")));
    record["host"] = json!(host_id);
    record["target"] = json!(target);
    record["port"] = port;
    record["digest"] = json!(hash);
    if let Some(local) = local {
        record["local_host"] = json!(local);
    }
    if let Some(binding) = binding {
        record["credential_binding"] = json!(binding);
    }
    let (host_name, host_data) = if target.is_empty() {
        (name.clone(), json!({"hostname":name}))
    } else {
        (target.to_owned(), json!({"ssh_alias":target}))
    };
    Ok(PendingRegistration {
        id,
        display,
        installed: Some(InstalledHost {
            identity: host_identity,
            name: host_name,
            data: host_data,
        }),
        record,
        prior,
        repository: source,
        host,
    })
}

fn registration_url(id: &str, form: &Form) -> String {
    url(
        SETTINGS,
        &[("edit", id), ("from", safe_return(&form.from))],
        "executable-registration",
    )
}

fn safe_return(value: &str) -> &str {
    if value.len() > 4096 || value.chars().any(char::is_control) || value.contains('\\') {
        return "";
    }
    let path = value.split(['?', '#']).next().unwrap_or_default();
    if path == LIST || path.strip_prefix("/assets/").is_some_and(asset_id) {
        value
    } else {
        ""
    }
}

fn url(path: &str, fields: &[(&str, &str)], fragment: &str) -> String {
    let fields = fields
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .collect::<Vec<_>>();
    let query =
        serde_urlencoded::to_string(fields).expect("executable links only contain text fields");
    let query = if query.is_empty() {
        query
    } else {
        format!("?{query}")
    };
    format!("{path}{query}#{fragment}")
}

pub(crate) enum Page {
    Data(Value),
    Redirect(String),
}

pub(crate) fn page(
    db: &mut Client,
    query: &Query,
    settings: bool,
    admin: bool,
) -> Result<Page, Error> {
    let mut tx = db
        .build_transaction()
        .read_only(true)
        .isolation_level(postgres::IsolationLevel::RepeatableRead)
        .start()?;
    let result = page_read(
        &ReadConnection::borrowed_transaction(&mut tx),
        query,
        settings,
        admin,
    )?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn page_sqlite(
    db: &rusqlite::Connection,
    query: &Query,
    settings: bool,
    admin: bool,
) -> Result<Page, Error> {
    let tx = db.unchecked_transaction()?;
    let result = page_read(&ReadConnection::Sqlite(&tx), query, settings, admin)?;
    tx.commit()?;
    Ok(result)
}

fn page_read(
    db: &ReadConnection<'_>,
    query: &Query,
    settings: bool,
    admin: bool,
) -> Result<Page, Error> {
    const FIELDS: &[&str] = &[
        "delivery",
        "bundle_name",
        "additional",
        "base_image",
        "host",
        "path",
        "repository",
        "revision",
        "builder",
        "output",
        "build",
        "test",
    ];
    let repository = db.json_text("b.data", &["repository"]);
    let path = db.json_text("b.data", &["path"]);
    let revision = db.json_text("b.data", &["revision"]);
    let digest = db.json_text("b.data", &["digest"]);
    let position = if matches!(db, ReadConnection::Sqlite(_)) {
        "instr"
    } else {
        "strpos"
    };
    let matching = format!("FROM assets b LEFT JOIN assets r ON r.id={repository} AND r.kind='repository'
        WHERE b.kind='binary' AND {position}(lower(b.name || ' ' || coalesce({path},'') || ' ' ||
            coalesce(r.name,'') || ' ' || coalesce({revision},'') || ' ' || coalesce({digest},'') || ' ' || b.id),lower(?))>0");
    let field = |key| query.get(key).map_or("", String::as_str);
    let edit = field("edit");
    let search = &field("q").trim().chars().take(512).collect::<String>();
    let (sort, order) = match field("sort") {
        "newest" => ("newest", "b.observed_at DESC,lower(b.name),b.id"),
        "oldest" => ("oldest", "b.observed_at ASC,lower(b.name),b.id"),
        _ => ("", "lower(b.name),b.id"),
    };
    let page = field("page").parse::<i64>().unwrap_or(1).clamp(1, 100000);
    let page_text = if page > 1 {
        page.to_string()
    } else {
        String::new()
    };
    let from = safe_return(field("from"));
    let scope = [("q", search.as_str()), ("sort", sort), ("page", &page_text)];
    let base = if settings { SETTINGS } else { LIST };
    let edit_data: Option<String> = if admin && asset_id(edit) {
        db.one(
            "SELECT data FROM assets WHERE id=? AND kind='binary'",
            &[&edit],
            |row| row.get(0),
        )?
    } else {
        None
    };
    if !settings && edit_data.is_some() {
        let origin = url(LIST, &scope, &format!("executable-result-{edit}"));
        return Ok(Page::Redirect(url(
            SETTINGS,
            &[("edit", edit), ("from", &origin)],
            "executable-registration",
        )));
    }
    let selected = field("locate_executable");
    if asset_id(selected) {
        let row: Option<i64> = db.one(&format!(
            "SELECT position FROM (SELECT b.id,row_number() OVER (ORDER BY {order}) position {matching}) matches WHERE id=?"
        ), &[&search,&selected], |row| row.get(0))?;
        let locate_page = row
            .map(|position| (position - 1) / PAGE_SIZE + 1)
            .filter(|page| *page > 1)
            .map(|page| page.to_string())
            .unwrap_or_default();
        let needle = if row.is_some() { search } else { selected };
        return Ok(Page::Redirect(url(
            base,
            &[
                ("q", needle),
                ("sort", sort),
                ("page", &locate_page),
                ("from", from),
            ],
            &format!("executable-result-{selected}"),
        )));
    }
    let count: i64 = db
        .one(&format!("SELECT count(*) {matching}"), &[&search], |row| {
            row.get(0)
        })?
        .unwrap_or_default();
    let rows = db.query(&format!("SELECT b.id,b.name,b.observed_at,b.data,r.id,r.name {matching} ORDER BY {order} LIMIT ? OFFSET ?"),
        &[&search,&PAGE_SIZE,&((page-1)*PAGE_SIZE)], |row| {
            let data: Value = serde_json::from_str(&row.get::<_, String>(3)?)?;
            let source_id: Option<String> = row.get(4)?;
            let source_name: Option<String> = row.get(5)?;
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, data, source_id.zip(source_name)))
        })?;
    let mut assets = Vec::new();
    for (id, name, observed, data, source) in rows {
        let origin = url(LIST, &scope, &format!("executable-result-{id}"));
        let asset_url = url(
            &format!("/assets/{id}"),
            &[("from", &origin)],
            "asset-title",
        );
        let return_to = if settings { from } else { &origin };
        let edit_url = admin.then(|| {
            url(
                SETTINGS,
                &[("edit", &id), ("from", return_to)],
                "executable-registration",
            )
        });
        let source = source.filter(|(id,_)| asset_id(id)).map(|(id,name)| {
            json!({"name":name,"url":url(&format!("/assets/{id}"),&[("from",&origin)],"asset-title")})
        });
        assets.push(json!({"id":id,"name":name,"observed_at":observed,"url":asset_url,"origin":origin,"edit_url":edit_url,
            "source":source,"delivery":data["delivery"],"base_image":data["base_image"],"path":data["path"],"revision":data["revision"],"digest":data["digest"]}));
    }
    let search_is_registration = if asset_id(search) {
        db.one(
            "SELECT id FROM assets WHERE id=? AND kind='binary'",
            &[&search],
            |row| row.get::<_, String>(0),
        )?
        .is_some()
    } else {
        false
    };
    let registration = if settings && admin {
        let hosts = db.query("SELECT id,name,data FROM inventory_connections WHERE kind='vm' ORDER BY lower(name),id",&[], |row| {
            let config: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
            let managed = linux_hosts::valid_target(text(&config,"target")) && crate::secrets::valid_reference(text(&config,"credential"));
            Ok(json!({"id":row.get::<_,String>(0)?,"name":row.get::<_,String>(1)?,"managed":managed}))
        })?;
        let root = db.json_text("r.data", &["subdirectory"]);
        let role = db.json_text("r.data", &["role"]);
        let local = db.json_text("r.data", &["path"]);
        let source_url = db.json_text("r.data", &["source_url"]);
        let canonical = db.json_text("r.data", &["canonical_url"]);
        let linked = db.json_text("c.data", &["last_discovery", "asset_id"]);
        let target = db.json_text("c.data", &["target"]);
        let directory = db.json_text("c.data", &["subdirectory"]);
        let credential = db.json_text("c.data", &["credential"]);
        let repositories = db
            .query(
                &format!(
                    "SELECT r.id,r.name FROM assets r WHERE r.kind='repository'
                AND COALESCE({root},'')='' AND COALESCE({role},'')<>'infrastructure'
                AND ({local} LIKE '/%' OR EXISTS(SELECT 1 FROM inventory_connections c
                    WHERE c.kind='repository' AND {linked}=r.id AND {target} IN({source_url},{canonical})
                    AND COALESCE({directory},'')='' AND COALESCE({credential},'')<>''))
                ORDER BY lower(r.name),r.id"
                ),
                &[],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )?
            .into_iter()
            .filter(|(id, _)| asset_id(id))
            .map(|(id, name)| json!({"id":id,"name":name}))
            .collect::<Vec<_>>();
        let data: Value = edit_data
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or(Value::Null);
        let fields = FIELDS
            .iter()
            .filter_map(|field| {
                data[*field]
                    .as_str()
                    .map(|value| ((*field).to_owned(), json!(value)))
            })
            .collect::<serde_json::Map<String, Value>>();
        Some(
            json!({"hosts":hosts,"repositories":repositories,"fields":fields,"edit":edit,"missing":!edit.is_empty() && edit_data.is_none(),
            "action":POST,"token_url":"/api/binaries/save-token","connections_url":"/settings/connections","cancel_url":url(SETTINGS,&[("from",from)],"executable-results")}),
        )
    } else {
        None
    };
    let settings_url = (admin && !settings).then(|| {
        url(
            SETTINGS,
            &[("from", &url(LIST, &scope, "executable-results"))],
            "executable-registration",
        )
    });
    Ok(Page::Data(
        json!({"title":"Standalone executables","binaries":assets,"registration":registration,
        "build_action":null,"build_token_url":null,"settings":settings,"from":(!from.is_empty()).then_some(from),
        "search":search,"sort":sort,"page":page,"count":count,"search_is_registration":search_is_registration,
        "last_page":((count+PAGE_SIZE-1)/PAGE_SIZE).max(1),"settings_url":settings_url}),
    ))
}

pub(crate) fn manage(id: &str) -> String {
    url(
        SETTINGS,
        &[("edit", id), ("from", &format!("/assets/{id}#asset-title"))],
        "executable-registration",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn local_registration_hashes_the_executable_and_rejects_non_executable_files() {
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("app");
        fs::write(&executable, b"fixture executable").unwrap();
        assert!(local_digest(executable.to_str().unwrap()).is_err());
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.path().join("installed");
        std::os::unix::fs::symlink(&executable, &link).unwrap();
        assert_eq!(
            local_digest(link.to_str().unwrap()).unwrap(),
            format!("{:x}", Sha256::digest(b"fixture executable"))
        );
        OpenOptions::new()
            .write(true)
            .open(&executable)
            .unwrap()
            .set_len(MAX_BINARY + 1)
            .unwrap();
        assert!(local_digest(link.to_str().unwrap()).is_err());
        assert!(local_digest(root.path().to_str().unwrap()).is_err());
    }
}
