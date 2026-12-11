use std::collections::{BTreeMap, BTreeSet};

use postgres::{Client, Transaction};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    connections,
    database::read::{Connection, Error},
    deployment, postgres_worker,
    server::asset_id,
    worker,
};

pub(crate) const KIND: &str = "discover-docker-host";
pub(crate) const SSH_KIND: &str = "discover-ssh-docker";
pub(crate) const PATH: &str = "/settings/docker-hosts";
const MAX_CONTAINERS: usize = 2048;
const CONTAINER_LIMIT_MESSAGE: &str =
    "Use a narrower label filter to discover up to 2,048 containers at a time.";

#[derive(Default, Deserialize)]
pub(crate) struct Form {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) context: String,
    #[serde(default)]
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) repository: String,
    #[serde(default)]
    pub(crate) inventory_worker: Option<String>,
    #[serde(skip)]
    pub(crate) actor: Option<String>,
    pub(crate) action: String,
    pub(crate) _token: String,
}

pub(crate) fn settings(db: &Connection<'_>, edit: Option<&str>) -> Result<Value, Error> {
    let source = db.json_text("c.data", &["repository"]);
    let rows = db.query(
        &format!("SELECT c.id,c.name,c.data,a.id,a.name FROM inventory_connections c
         LEFT JOIN assets a ON a.id={source} AND a.kind='repository'
         WHERE c.kind='docker' ORDER BY lower(c.name),c.id"),
        &[],
        |row| {
            let raw: String = row.get(2)?;
            let data: Value = serde_json::from_str(&raw)?;
            let source = match row.get::<_, Option<String>>(3)? {
                Some(id) => json!({"id":id,"name":row.get::<_,String>(4)?,"kind":"repository"}),
                None => Value::Null,
            };
            Ok(json!({"id":row.get::<_,String>(0)?,"name":row.get::<_,String>(1)?,
                "context":data["context"],"target":data["target"],"repository":source,"inventory_worker":data["inventory_worker"],
                "status":data["status"],"busy":busy(&data,worker::now()),"result":data["result"],"asset":data["last_discovery"]["asset_id"]}))
        },
    )?;
    let editing = edit.and_then(|id| rows.iter().find(|row| row["id"] == id));
    Ok(json!({"rows":rows,"editing":editing,"check_workers":crate::queue::installations(db)?}))
}

fn placement_change(
    db: &Connection<'_>,
    form: &Form,
    id: &str,
    data: &mut Value,
) -> Result<Option<String>, Error> {
    let Some(selected) = form.inventory_worker.as_deref() else {
        return Ok(None);
    };
    let selected = (!selected.is_empty()).then_some(selected);
    let previous = data["inventory_worker"].clone();
    match crate::queue::repository_placement_feedback(db, id, &previous, selected)? {
        Some("inventory-worker-busy") => {
            return Err(
                "Wait for queued or running Docker work before changing its worker.".into(),
            );
        }
        Some(_) => return Err("Choose a recently connected Docker worker.".into()),
        None => {}
    }
    data["inventory_worker"] = json!(selected);
    Ok((previous != data["inventory_worker"]).then(|| {
        json!({
            "connection":id,"name":form.name.trim(),"before":previous,"after":selected
        })
        .to_string()
    }))
}

pub(crate) fn save_sqlite(tx: &rusqlite::Transaction<'_>, form: &Form) -> Result<String, Error> {
    let current: Option<String> = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='docker'",
            [&form.id],
            |row| row.get(0),
        )
        .optional()?;
    let at = worker::now();
    let mut data = current_settings(current.as_deref(), form, at)?;
    if form.action == "remove" {
        tx.execute(
            "DELETE FROM inventory_connections WHERE id=?1 AND kind='docker'",
            [&form.id],
        )?;
        return Ok(form.id.clone());
    }
    let id = if form.action == "save" {
        let id = save_settings(form, &mut data, |repository| {
            Ok(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind='repository')",
                [repository],
                |row| row.get(0),
            )?)
        })?;
        if let Some(record) = placement_change(&Connection::Sqlite(tx), form, &id, &mut data)? {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,'docker_inventory_worker',?2,?3,?4)",
                params![connections::random_id()?, &form.actor, at, record],
            )?;
        }
        tx.execute(
            "INSERT INTO inventory_connections(id,kind,name,data) VALUES (?1,'docker',?2,?3)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='docker'",
            params![id, form.name.trim(), data.to_string()],
        )?;
        id
    } else {
        form.id.clone()
    };
    connections::enqueue_connection_job(tx, &id, KIND, "discover", at, None)?;
    Ok(id)
}

pub(crate) fn save(tx: &mut Transaction<'_>, form: &Form) -> Result<String, Error> {
    let current = tx.query_opt(
        "SELECT data FROM inventory_connections WHERE id=$1 AND kind='docker' FOR UPDATE",
        &[&form.id],
    )?;
    let raw = current
        .as_ref()
        .map(|row| row.try_get::<_, &str>(0))
        .transpose()?;
    let at = worker::now();
    let mut data = current_settings(raw, form, at)?;
    if form.action == "remove" {
        tx.execute(
            "DELETE FROM inventory_connections WHERE id=$1 AND kind='docker'",
            &[&form.id],
        )?;
        return Ok(form.id.clone());
    }
    let id = if form.action == "save" {
        let id = save_settings(form, &mut data, |repository| {
            Ok(tx
                .query_opt(
                    "SELECT id FROM assets WHERE id=$1 AND kind='repository'",
                    &[&repository],
                )?
                .is_some())
        })?;
        if let Some(record) =
            placement_change(&Connection::borrowed_transaction(tx), form, &id, &mut data)?
        {
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,'docker_inventory_worker',$2,$3,$4)",
                &[&connections::random_id()?, &form.actor, &at, &record],
            )?;
        }
        tx.execute(
            "INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'docker',$2,$3)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name,data=excluded.data WHERE inventory_connections.kind='docker'",
            &[&id, &form.name.trim(), &data.to_string()],
        )?;
        id
    } else {
        form.id.clone()
    };
    postgres_worker::enqueue(tx, &id, KIND, &mut data, at)?;
    Ok(id)
}

fn current_settings(current: Option<&str>, form: &Form, at: i64) -> Result<Value, Error> {
    if !matches!(form.action.as_str(), "save" | "remove" | "discover") {
        return Err("Choose a Docker inventory operation.".into());
    }
    if current.is_none() && (!form.id.is_empty() || form.action != "save") {
        return Err("Choose a saved Docker connection.".into());
    }
    let data = current
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    if busy(&data, at) {
        return Err("Wait for this Docker discovery to finish.".into());
    }
    Ok(data)
}

fn save_settings(
    form: &Form,
    data: &mut Value,
    repository_exists: impl FnOnce(&str) -> Result<bool, Error>,
) -> Result<String, Error> {
    let name = form.name.trim();
    let context = form.context.trim();
    let label = form.target.trim();
    let repository = form.repository.trim();
    if name.is_empty()
        || name.chars().count() > 120
        || name.chars().any(char::is_control)
        || (!context.is_empty() && !valid_context(context))
        || !valid_label(label)
        || (!repository.is_empty() && (!asset_id(repository) || !repository_exists(repository)?))
    {
        return Err(
            "Enter a name, optional Docker context, label filter, and saved repository.".into(),
        );
    }
    let id = if form.id.is_empty() {
        connections::random_id()?
    } else {
        form.id.clone()
    };
    if data["context"] != context || data["target"] != label {
        data["last_discovery"] = Value::Null;
    }
    data["context"] = json!(context);
    data["target"] = json!(label);
    data["repository"] = json!(repository);
    data["interval"] = json!(0);
    data["next_at"] = json!(0);
    Ok(id)
}

fn busy(data: &Value, at: i64) -> bool {
    matches!(data["status"].as_str(), Some("queued" | "running"))
        && data["queued_at"]
            .as_i64()
            .is_some_and(|then| at.saturating_sub(then) < 3600)
}

pub(crate) fn valid_context(context: &str) -> bool {
    !context.is_empty()
        && context.len() <= 120
        && !context.starts_with('-')
        && context
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn valid_label(label: &str) -> bool {
    let key = label.split_once('=').map_or(label, |(key, _)| key);
    label.len() <= 512
        && !label.chars().any(char::is_control)
        && (label.is_empty()
            || (!key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-/".contains(&byte))))
}

#[derive(Deserialize)]
struct Container {
    id: String,
    name: String,
    image: String,
    reference: String,
    running: bool,
    health: Option<String>,
    service: Option<String>,
}

#[derive(Deserialize)]
struct Image {
    digest: String,
    #[serde(default)]
    repo_digests: Option<Vec<String>>,
    labels: Value,
}

pub(crate) struct Snapshot {
    context: String,
    daemon_id: Option<String>,
    local: bool,
    ssh_host: Option<String>,
    label: String,
    repository: String,
    containers: Vec<Container>,
    images: BTreeMap<String, Image>,
}

const CONTAINER: &str = concat!(
    r#"{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Image}},"reference":{{json .Config.Image}},"#,
    r#""running":{{json .State.Running}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}},"#,
    r#""service":{{with index .Config "Labels"}}{{json (index . "org.patchrocket.service")}}{{else}}null{{end}}}"#,
);

const IMAGE: &str = concat!(
    r#"{"digest":{{json .Id}},"repo_digests":{{json (index . "RepoDigests")}},"labels":{ "#,
    r#"{{with index .Config "Labels"}}"patch":{{json (index . "org.patchrocket.patch-sha256")}},"#,
    r#""candidate":{{json (index . "org.patchrocket.candidate-sha256")}},"#,
    r#""base":{{json (index . "org.patchrocket.base")}},"#,
    r#""lock_path":{{json (index . "org.patchrocket.lock-path")}}{{end}}}}"#,
);

pub(crate) fn collect(settings: &Value) -> Result<Snapshot, &'static str> {
    let label = settings["target"].as_str().unwrap_or_default();
    if !valid_label(label) {
        return Err("The Docker label filter is invalid.");
    }
    let context = match settings["context"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        Some(context) => context.to_owned(),
        None => {
            let bytes = deployment::docker(&["context", "show"], 4096)?;
            let context = std::str::from_utf8(&bytes)
                .map_err(|_| "Docker returned an invalid context name.")?
                .trim();
            if context == "default"
                && std::env::var_os("DOCKER_HOST").is_some_and(|host| !host.is_empty())
            {
                return Err(
                    "The worker has a DOCKER_HOST override. Select an explicit Docker context in this connection before discovery.",
                );
            }
            context.to_owned()
        }
    };
    if !valid_context(&context) {
        return Err("The Docker context name is invalid.");
    }
    let context_name = deployment::docker(
        &["--context", &context, "context", "inspect", "--format", "{{.Name}}", "--", &context],
        4096,
    )
    .map_err(|error| match error {
        deployment::DOCKER_INSPECTION_FAILED =>
            "The worker could not read the Docker context. Check the context name and the worker’s Docker configuration.",
        _ => error,
    })?;
    if std::str::from_utf8(&context_name).map(str::trim) != Ok(context.as_str()) {
        return Err("Docker returned a different context from the one requested.");
    }

    let mut list = vec![
        "--context",
        &context,
        "container",
        "ls",
        "--all",
        "--quiet",
        "--no-trunc",
    ];
    let filter = format!("label={label}");
    if !label.is_empty() {
        list.extend(["--filter", &filter]);
    }
    let output = deployment::docker(&list, ((MAX_CONTAINERS + 1) * 65) as u64).map_err(|error| match error {
        deployment::DOCKER_OUTPUT_LIMIT => CONTAINER_LIMIT_MESSAGE,
        deployment::DOCKER_INSPECTION_FAILED =>
            "The worker could not list containers in the Docker context. Check daemon availability and the worker’s access.",
        _ => error,
    })?;
    let ids = std::str::from_utf8(&output)
        .map_err(|_| "Docker returned invalid container IDs.")?
        .split_whitespace()
        .collect::<BTreeSet<_>>();
    if ids.len() > MAX_CONTAINERS {
        return Err(CONTAINER_LIMIT_MESSAGE);
    }
    if ids.iter().any(|id| !asset_id(id)) {
        return Err("Docker returned a noncanonical container ID.");
    }
    let containers: Vec<Container> =
        inspect(&context, "container", CONTAINER, ids.iter().copied())?;
    if containers
        .iter()
        .map(|container| container.id.as_str())
        .collect::<BTreeSet<_>>()
        != ids
        || containers.iter().any(|container| {
            !deployment::image_id(&container.image)
                || container.name.trim_start_matches('/').is_empty()
                || container.name.len() > 255
                || container.name.chars().any(char::is_control)
        })
    {
        return Err("The Docker container snapshot changed during discovery. Try again.");
    }
    let image_ids = containers
        .iter()
        .map(|container| container.image.as_str())
        .collect::<BTreeSet<_>>();
    let images: Vec<Image> = inspect(&context, "image", IMAGE, image_ids.iter().copied())?;
    if images
        .iter()
        .map(|image| image.digest.as_str())
        .collect::<BTreeSet<_>>()
        != image_ids
    {
        return Err("The Docker image snapshot changed during discovery. Try again.");
    }
    let daemon = deployment::docker_daemon_id(["--context", &context])?;
    Ok(Snapshot {
        local: deployment::docker_host_in(Some(&context)).is_ok(),
        ssh_host: None,
        context,
        daemon_id: Some(daemon),
        label: label.to_owned(),
        repository: settings["repository"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        containers,
        images: images
            .into_iter()
            .map(|image| (image.digest.clone(), image))
            .collect(),
    })
}

pub(crate) fn collect_ssh(db: &mut Client, settings: &Value) -> Result<Snapshot, &'static str> {
    let (target, bundle) = crate::linux_hosts::credentials(db, settings)?;
    collect_ssh_with(settings, target, &bundle)
}

pub(crate) fn collect_ssh_sqlite(
    db: &rusqlite::Connection,
    settings: &Value,
) -> Result<Snapshot, &'static str> {
    let (target, bundle) = crate::linux_hosts::credentials_with(settings, |reference| {
        crate::secrets::bundle(db, reference)
    })?;
    collect_ssh_with(settings, target, &bundle)
}

fn collect_ssh_with(
    settings: &Value,
    target: &str,
    bundle: &Value,
) -> Result<Snapshot, &'static str> {
    if !crate::delivery_discovery::enabled(&settings["docker_inventory"]) {
        return Err("Enable Docker inventory for this Linux host in Settings.");
    }
    let (_, _, port) = crate::linux_hosts::ssh_settings(bundle, &settings["port"])?;
    if settings["last_discovery"]["asset_id"] != crate::linux_hosts::ssh_asset_id(target, port) {
        return Err("Collect Linux inventory for this SSH host first.");
    }
    let docker = if crate::delivery_discovery::enabled(&settings["docker_sudo"]) {
        "sudo -n -- docker"
    } else {
        "docker"
    };
    let script = format!(
        r#"
set -efu
docker_read() {{ {docker} "$@"; }}
ids="$(docker_read container ls --all --quiet --no-trunc)"
set -- $ids
[ "$#" -le {MAX_CONTAINERS} ]
printf '%s\n' "$#"
for id do
    docker_read container inspect --format '{CONTAINER}' -- "$id"
    image="$(docker_read container inspect --format '{{{{.Image}}}}' -- "$id")"
    docker_read image inspect --format '{IMAGE}' -- "$image"
done
printf 'END\n'
"#
    );
    let (success, output) = crate::linux_hosts::run_ssh(
        target,
        &settings["port"],
        bundle,
        script.as_bytes(),
        &["sh", "-s"],
        8_000_000,
        std::time::Duration::from_secs(60),
    )?;
    const INVALID: &str = "The remote Docker daemon did not return a complete immutable inventory.";
    if !success {
        return Err("Remote Docker inventory failed. Check the configured Docker access.");
    }
    let mut lines = output.lines();
    let count = lines
        .next()
        .and_then(|line| line.parse::<usize>().ok())
        .filter(|count| *count <= MAX_CONTAINERS)
        .ok_or(INVALID)?;
    let mut containers = Vec::with_capacity(count);
    let mut images = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let container: Container =
            serde_json::from_str(lines.next().ok_or(INVALID)?).map_err(|_| INVALID)?;
        let image: Image =
            serde_json::from_str(lines.next().ok_or(INVALID)?).map_err(|_| INVALID)?;
        if !asset_id(&container.id)
            || !deployment::image_id(&container.image)
            || image.digest != container.image
            || container.name.trim_start_matches('/').is_empty()
            || container.name.len() > 255
            || container.name.chars().any(char::is_control)
            || !image.labels.is_object()
            || !seen.insert(container.id.clone())
        {
            return Err(INVALID);
        }
        images.insert(image.digest.clone(), image);
        containers.push(container);
    }
    if lines.next() != Some("END") || lines.next().is_some() {
        return Err(INVALID);
    }
    Ok(Snapshot {
        context: format!("ssh/{}", crate::linux_hosts::ssh_identity(target, port)),
        daemon_id: None,
        ssh_host: Some(target.to_owned()),
        local: false,
        label: String::new(),
        repository: String::new(),
        containers,
        images,
    })
}

fn remote_digest<'a>(image: &'a Image, reference: &str) -> &'a str {
    let reference = reference.split('@').next().unwrap_or_default();
    let repository = reference
        .rfind(':')
        .filter(|colon| !reference[colon + 1..].contains('/'))
        .map_or(reference, |colon| &reference[..colon]);
    let digests = image.repo_digests.as_deref().unwrap_or_default();
    let mut valid = digests.iter().filter(|value| {
        value
            .rsplit_once('@')
            .is_some_and(|(_, digest)| deployment::image_id(digest))
    });
    let matching = valid.clone().find(|value| {
        value
            .split_once('@')
            .is_some_and(|(name, _)| name == repository)
    });
    matching
        .or_else(|| {
            let first = valid.next()?;
            valid.next().is_none().then_some(first)
        })
        .map_or(&image.digest, String::as_str)
}

fn inspect<'a, T: serde::de::DeserializeOwned>(
    context: &str,
    kind: &str,
    format: &str,
    ids: impl Iterator<Item = &'a str>,
) -> Result<Vec<T>, &'static str> {
    let ids = ids.collect::<Vec<_>>();
    let mut rows = Vec::with_capacity(ids.len());
    for batch in ids.chunks(64) {
        let mut args = vec![
            "--context",
            context,
            kind,
            "inspect",
            "--format",
            format,
            "--",
        ];
        args.extend(batch);
        let output = deployment::docker(&args, 2_000_000)?;
        let text = std::str::from_utf8(&output)
            .map_err(|_| "Docker returned invalid inventory evidence.")?;
        for line in text.lines() {
            rows.push(
                serde_json::from_str(line)
                    .map_err(|_| "Docker returned invalid inventory evidence.")?,
            );
        }
    }
    if ids.len() != rows.len() {
        return Err("The Docker inventory was incomplete. Try discovery again.");
    }
    Ok(rows)
}

pub(crate) fn discovery_summary(containers: usize) -> String {
    let noun = if containers == 1 {
        "container"
    } else {
        "containers"
    };
    format!("{containers} Docker {noun} inventoried.")
}

pub(crate) fn record(
    tx: &mut Transaction<'_>,
    snapshot: Snapshot,
    at: &str,
) -> Result<(String, usize), Error> {
    record_with(&mut Store::Postgres(tx), snapshot, at)
}

pub(crate) fn record_sqlite(
    tx: &rusqlite::Transaction<'_>,
    snapshot: Snapshot,
    at: &str,
) -> Result<(String, usize), Error> {
    record_with(&mut Store::Sqlite(tx), snapshot, at)
}

enum Store<'a, 'b> {
    Sqlite(&'a rusqlite::Transaction<'b>),
    Postgres(&'a mut Transaction<'b>),
}

fn record_with(
    store: &mut Store<'_, '_>,
    snapshot: Snapshot,
    at: &str,
) -> Result<(String, usize), Error> {
    let context = snapshot.context.as_str();
    let scope = snapshot
        .daemon_id
        .as_ref()
        .map(|daemon| format!("{context}/{daemon}"));
    let scope = scope.as_deref().unwrap_or(context);
    let host = identity("docker", scope);
    let linux = snapshot
        .ssh_host
        .as_ref()
        .map(|_| identity("linux", context));
    if let Some(linux) = linux.as_deref()
        && !store.exists(linux, "linux")?
    {
        return Err("Collect Linux inventory for this SSH host first.".into());
    }
    if !snapshot.repository.is_empty() && !store.exists(&snapshot.repository, "repository")? {
        return Err("The associated source repository is unavailable.".into());
    }
    store.asset(
        &host,
        "docker",
        snapshot.ssh_host.as_deref().unwrap_or(context),
        at,
        json!({"context":context,"scope":snapshot.label,"daemon_id":snapshot.daemon_id}),
    )?;
    if let Some(linux) = linux.as_deref() {
        store.link(linux, &host, "HOSTS", at)?;
    }
    let mut recorded = BTreeSet::new();
    for container in &snapshot.containers {
        let id = identity("container", &format!("{scope}/{}", container.id));
        let image = snapshot
            .images
            .get(&container.image)
            .ok_or("Missing Docker image evidence.")?;
        let digest = if linux.is_some() {
            remote_digest(image, &container.reference)
        } else {
            &image.digest
        };
        let image_id = identity("image", digest);
        if recorded.insert(digest) {
            let reference = if container.reference.is_empty() {
                &image.digest
            } else {
                &container.reference
            };
            let mut data = image.labels.clone();
            data["digest"] = json!(digest);
            data["repo_digests"] = json!(image.repo_digests);
            data["reference"] = json!(reference);
            if snapshot.local {
                data["docker_context"] = json!(context);
                data["docker_daemon_id"] = json!(snapshot.daemon_id);
            }
            store.asset(&image_id, "image", reference, at, data)?;
            if !snapshot.repository.is_empty() {
                store.link(&image_id, &snapshot.repository, "BUILT_FROM", at)?;
            }
        }
        let mut container_data = json!({"container":container.id,"context":context,"daemon_id":snapshot.daemon_id,"image":digest,
            "reference":container.reference,"running":container.running,"health":container.health,"service":container.service});
        if snapshot.ssh_host.is_some() {
            container_data["scope"] = json!(format!(
                "SSH Docker/{}",
                context.strip_prefix("ssh/").unwrap_or(context)
            ));
        }
        store.asset(
            &id,
            "container",
            container.name.trim_start_matches('/'),
            at,
            container_data,
        )?;
        store.link(&host, &id, "HOSTS", at)?;
        store.clear_previous_image(&id, &image_id)?;
        store.link(&id, &image_id, "RUNS", at)?;
    }
    Ok((host, snapshot.containers.len()))
}

impl Store<'_, '_> {
    fn exists(&mut self, id: &str, kind: &str) -> Result<bool, Error> {
        match self {
            Self::Sqlite(tx) => Ok(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind=?2)",
                [id, kind],
                |row| row.get(0),
            )?),
            Self::Postgres(tx) => Ok(tx
                .query_opt(
                    "SELECT id FROM assets WHERE id=$1 AND kind=$2 FOR SHARE",
                    &[&id, &kind],
                )?
                .is_some()),
        }
    }

    fn asset(
        &mut self,
        id: &str,
        kind: &str,
        name: &str,
        at: &str,
        data: Value,
    ) -> Result<(), Error> {
        match self {
            Self::Sqlite(tx) => crate::registry_scan::upsert_asset(tx, id, kind, name, at, data),
            Self::Postgres(tx) => {
                crate::registry_scan::upsert_asset_postgres(tx, id, kind, name, at, data).map(drop)
            }
        }
    }

    fn clear_previous_image(&mut self, container: &str, image: &str) -> Result<(), Error> {
        match self {
            Self::Sqlite(tx) => tx.execute(
                "DELETE FROM asset_links WHERE source_id=?1 AND kind='RUNS' AND target_id<>?2",
                [container, image],
            )?,
            Self::Postgres(tx) => tx.execute(
                "DELETE FROM asset_links WHERE source_id=$1 AND kind='RUNS' AND target_id<>$2",
                &[&container, &image],
            )? as usize,
        };
        Ok(())
    }

    fn link(&mut self, origin: &str, target: &str, kind: &str, at: &str) -> Result<(), Error> {
        let discovery = if kind == "BUILT_FROM" {
            "Operator association"
        } else {
            "Docker"
        };
        match self {
            Self::Sqlite(tx) => tx.execute(
                "INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery)
                VALUES (?1,?2,?3,?4,?5) ON CONFLICT(source_id,target_id,kind)
                DO UPDATE SET observed_at=excluded.observed_at",
                rusqlite::params![origin, target, kind, at, discovery],
            )?,
            Self::Postgres(tx) => tx.execute(
                "INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery)
                VALUES ($1,$2,$3,$4,$5) ON CONFLICT(source_id,target_id,kind)
                DO UPDATE SET observed_at=excluded.observed_at",
                &[&origin, &target, &kind, &at, &discovery],
            )? as usize,
        };
        Ok(())
    }
}

fn identity(kind: &str, key: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{kind}/{key}").as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_equal_contexts_on_distinct_daemons_separate() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let tx = db.transaction().unwrap();
        let at = "2026-01-03T00:00:00+00:00";
        let legacy = identity("docker", "default");
        let mut store = Store::Sqlite(&tx);
        store
            .asset(
                &legacy,
                "docker",
                "default",
                at,
                json!({"context":"default"}),
            )
            .unwrap();
        let container_id = "1".repeat(64);
        let digest = format!("sha256:{}", "2".repeat(64));
        let collect = |daemon: &str| Snapshot {
            context: "default".into(),
            daemon_id: Some(daemon.into()),
            local: true,
            ssh_host: None,
            label: String::new(),
            repository: String::new(),
            containers: vec![Container {
                id: container_id.clone(),
                name: "same-container".into(),
                image: digest.clone(),
                reference: "example.test/app:latest".into(),
                running: true,
                health: None,
                service: None,
            }],
            images: BTreeMap::from([(
                digest.clone(),
                Image {
                    digest: digest.clone(),
                    repo_digests: None,
                    labels: json!({}),
                },
            )]),
        };
        let (first, _) = record_sqlite(&tx, collect("daemon-one"), at).unwrap();
        let (second, _) = record_sqlite(&tx, collect("daemon-two"), at).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, legacy);
        assert_ne!(second, legacy);
        assert_eq!(
            record_sqlite(&tx, collect("daemon-one"), at).unwrap().0,
            first
        );
        assert!(Store::Sqlite(&tx).exists(&legacy, "docker").unwrap());
        let target = |host: &str| -> String {
            tx.query_row(
                "SELECT target_id FROM asset_links WHERE source_id=?1 AND kind='HOSTS'",
                [host],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_ne!(target(&first), target(&second));
    }
}
