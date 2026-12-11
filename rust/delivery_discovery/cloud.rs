use std::{io::Read, os::unix::fs::OpenOptionsExt, process::Command};

use reqwest::{Url, blocking::Client as Http, redirect::Policy};
use serde::Deserialize;

use super::*;

pub(crate) const KIND: &str = "discover-cloud-delivery";
pub(crate) const AUDIT: &str = "cloud_delivery_discovery";
const MAX_RESPONSE: u64 = 4_194_304;
const BAD_REPLY: &str = "The cloud provider returned an unusable response.";
const PROBES: [&str; 3] = ["registries", "clusters", "machines"];

#[derive(Deserialize)]
pub(crate) struct Form {
    #[serde(default)]
    pub(crate) _token: String,
    provider: String,
    scope: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    credential: String,
    #[serde(default)]
    worker_identity: String,
}

struct Scope {
    provider: &'static str,
    scope: String,
    region: String,
}

impl Scope {
    fn new(provider: &str, scope: &str, region: &str) -> Result<Self, &'static str> {
        let scope = scope.trim();
        let region = region.trim();
        let (provider, scope, region) = match provider {
            "aws"
                if scope.len() == 12
                    && scope.bytes().all(|byte| byte.is_ascii_digit())
                    && aws_region(region) =>
            {
                ("aws", scope.to_owned(), region.to_owned())
            }
            "azure" if uuid(scope) => ("azure", scope.to_ascii_lowercase(), String::new()),
            "gcp"
                if (6..=30).contains(&scope.len())
                    && scope.as_bytes()[0].is_ascii_lowercase()
                    && scope
                        .as_bytes()
                        .last()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    && scope.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    }) =>
            {
                ("gcp", scope.to_owned(), String::new())
            }
            _ => {
                return Err(
                    "Enter a valid AWS account and region, Azure subscription, or Google Cloud project.",
                );
            }
        };
        Ok(Self {
            provider,
            scope,
            region,
        })
    }

    fn label(&self) -> String {
        match self.provider {
            "aws" => format!("AWS · {} / {}", self.scope, self.region),
            "azure" => format!("Azure · {}", self.scope),
            _ => format!("GCP · {}", self.scope),
        }
    }
}

fn uuid(value: &str) -> bool {
    value.split('-').map(str::len).eq([8, 4, 4, 4, 12])
        && value
            .bytes()
            .all(|byte| byte == b'-' || byte.is_ascii_hexdigit())
}

fn aws_region(value: &str) -> bool {
    let parts: Vec<_> = value.split('-').collect();
    (3..=5).contains(&parts.len())
        && value.len() <= 32
        && parts[0].len() == 2
        && parts[..parts.len() - 1]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_lowercase()))
        && parts
            .last()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn cloud_settings(form: &Form) -> Result<(String, String, Value), Error> {
    let scope = Scope::new(&form.provider, &form.scope, &form.region)?;
    let credential = form.credential.trim();
    if !(credential.is_empty() && form.worker_identity == "1"
        || !credential.is_empty()
            && form.worker_identity != "1"
            && crate::secrets::valid_reference(credential))
    {
        return Err("Choose a managed credential or the worker's cloud identity.".into());
    }
    let label = scope.label();
    let id = format!("{:x}", Sha256::digest(format!("cloud-delivery/{label}")));
    let data = json!({"provider":scope.provider,"scope":scope.scope,"region":scope.region,"credential":credential});
    Ok((id, label, data))
}

fn busy(previous: &Value, at: i64) -> bool {
    matches!(previous["status"].as_str(), Some("queued" | "running"))
        && previous["queued_at"]
            .as_i64()
            .is_some_and(|queued| at.saturating_sub(queued) < 3600)
}

pub(crate) fn save(tx: &mut Transaction<'_>, form: &Form, actor: &str) -> Result<(), Error> {
    let (id, label, mut settings) = cloud_settings(form)?;
    tx.execute("INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,'cloud',$2,$3) ON CONFLICT(id) DO NOTHING",
        &[&id,&label,&settings.to_string()])?;
    let row = tx.query_one(
        "SELECT data FROM inventory_connections WHERE id=$1 AND kind='cloud' FOR UPDATE",
        &[&id],
    )?;
    let previous: Value = serde_json::from_str(row.try_get(0)?)?;
    let at = crate::worker::now();
    if busy(&previous, at) {
        return Ok(());
    }
    settings["last_delivery"] = previous["last_delivery"].clone();
    let job = crate::postgres_worker::enqueue(tx, &id, KIND, &mut settings, at)?;
    audit_postgres(tx, &id, job, actor, at, "queued", "")
}

pub(crate) fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<(), Error> {
    let (id, label, mut settings) = cloud_settings(form)?;
    let previous: Option<String> = tx
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='cloud'",
            [&id],
            |row| row.get(0),
        )
        .optional()?;
    let at = crate::worker::now();
    if let Some(raw) = previous {
        let previous: Value = serde_json::from_str(&raw)?;
        if busy(&previous, at) {
            return Ok(());
        }
        settings["last_delivery"] = previous["last_delivery"].clone();
    }
    let changed = tx.execute(
        "INSERT INTO inventory_connections(id,kind,name,data) VALUES (?1,'cloud',?2,?3)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE inventory_connections.kind='cloud'",
        params![id, label, settings.to_string()],
    )?;
    if changed != 1 {
        return Err("Cloud connection identity conflicts with an existing connection.".into());
    }
    let job = crate::connections::enqueue_connection_job(tx, &id, KIND, "delivery", at, None)?;
    audit_sqlite(tx, &id, job, actor, at, "queued", "")
}

pub(crate) fn audit_postgres(
    tx: &mut Transaction<'_>,
    connection: &str,
    job: i64,
    actor: &str,
    at: i64,
    outcome: &str,
    note: &str,
) -> Result<(), Error> {
    let id = crate::auth::random_hex::<16>()?;
    let evidence = json!({"connection":connection,"job":job,"outcome":outcome,"note":note});
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
        &[&id, &AUDIT, &actor, &at, &evidence.to_string()],
    )?;
    Ok(())
}

pub(crate) fn audit_sqlite(
    tx: &rusqlite::Transaction<'_>,
    connection: &str,
    job: i64,
    actor: &str,
    at: i64,
    outcome: &str,
    note: &str,
) -> Result<(), Error> {
    let id = crate::auth::random_hex::<16>()?;
    let evidence = json!({"connection":connection,"job":job,"outcome":outcome,"note":note});
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
        params![id, AUDIT, actor, at, evidence.to_string()],
    )?;
    Ok(())
}

pub(super) fn settings(db: &Connection<'_>) -> Result<Vec<Value>, Error> {
    let now = crate::worker::now();
    db.query("SELECT name,data,id FROM inventory_connections WHERE kind='cloud' ORDER BY name,id", &[], |row| {
        let label: String = row.get(0)?;
        let settings: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let overdue = matches!(settings["status"].as_str(), Some("queued" | "running")) && !busy(&settings, now);
        Ok(json!({"id":row.get::<_, String>(2)?,"label":label,"provider":settings["provider"],"scope":settings["scope"],"region":settings["region"],
            "credential":settings["credential"],"status":settings["status"],"result":settings["result"],"overdue":overdue}))
    })
}

pub(crate) fn collect(db: &mut Client, settings: &Value) -> Result<Snapshot, &'static str> {
    collect_with(settings, |reference| {
        crate::secrets::bundle_postgres(db, reference)
    })
}

pub(crate) fn collect_sqlite(
    db: &rusqlite::Connection,
    settings: &Value,
) -> Result<Snapshot, &'static str> {
    collect_with(settings, |reference| crate::secrets::bundle(db, reference))
}

fn collect_with(
    settings: &Value,
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Snapshot, &'static str> {
    let scope = Scope::new(
        text(settings, "provider"),
        text(settings, "scope"),
        text(settings, "region"),
    )?;
    let credential = text(settings, "credential");
    let secret = if credential.is_empty() {
        None
    } else {
        Some(resolve(credential).map_err(|_| "Could not load the cloud credential.")?)
    };
    let scratch = tempfile::tempdir().map_err(|_| "Could not prepare cloud discovery.")?;
    let reads = match scope.provider {
        "aws" => aws(&scope, secret.as_ref(), scratch.path())?,
        "azure" => azure(&scope, secret.as_ref())?,
        _ => gcp(&scope, secret.as_ref(), scratch.path())?,
    };
    snapshot(&scope, reads)
}

type List = Result<Vec<Value>, &'static str>;

fn cli(command: &mut Command) -> Result<Value, &'static str> {
    let output =
        crate::preparation::run(command, Duration::from_secs(22)).map_err(|_| BAD_REPLY)?;
    if output.len() as u64 > MAX_RESPONSE {
        return Err(BAD_REPLY);
    }
    serde_json::from_slice(&output).map_err(|_| BAD_REPLY)
}

fn list(value: Value, field: Option<&str>) -> List {
    let mut result = value;
    let value = match field {
        Some(field) => result[field].take(),
        None => result,
    };
    match value {
        Value::Array(values) => Ok(values),
        _ => Err(BAD_REPLY),
    }
}

fn isolate(command: &mut Command, prefix: &str) {
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with(prefix) {
            command.env_remove(name);
        }
    }
}

fn credential<'a>(secret: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    secret[key]
        .as_str()
        .filter(|value| !value.trim().is_empty() && value.len() <= 65536 && !value.contains('\0'))
        .ok_or("The cloud credential bundle is missing a required field.")
}

pub(crate) fn configure_aws_credentials(
    command: &mut Command,
    secret: &Value,
    scratch: &std::path::Path,
) -> Result<(), &'static str> {
    isolate(command, "AWS_");
    command
        .env("AWS_ACCESS_KEY_ID", credential(secret, "access_key_id")?)
        .env(
            "AWS_SECRET_ACCESS_KEY",
            credential(secret, "secret_access_key")?,
        )
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_CONFIG_FILE", scratch.join("config"))
        .env("AWS_SHARED_CREDENTIALS_FILE", scratch.join("credentials"));
    if !secret["session_token"].is_null() {
        command.env("AWS_SESSION_TOKEN", credential(secret, "session_token")?);
    }
    Ok(())
}

fn aws(
    scope: &Scope,
    secret: Option<&Value>,
    scratch: &std::path::Path,
) -> Result<[List; 3], &'static str> {
    let run = |args: &[&str]| {
        let mut command = Command::new("aws");
        command
            .args([
                "--no-cli-pager",
                "--region",
                &scope.region,
                "--output",
                "json",
            ])
            .args(args);
        if let Some(secret) = secret {
            configure_aws_credentials(&mut command, secret, scratch)?;
        }
        cli(&mut command)
    };
    if run(&["sts", "get-caller-identity"])?["Account"] != scope.scope {
        return Err("The AWS identity does not match the selected account.");
    }
    Ok([
        run(&[
            "ecr",
            "describe-repositories",
            "--registry-id",
            &scope.scope,
        ])
        .and_then(|v| list(v, Some("repositories"))),
        run(&["eks", "list-clusters"]).and_then(|v| list(v, Some("clusters"))),
        run(&["ec2", "describe-instances"])
            .and_then(|v| list(v, Some("Reservations")))
            .and_then(|reservations| {
                let mut instances = Vec::new();
                for reservation in reservations {
                    instances.extend(list(reservation, Some("Instances"))?);
                }
                Ok(instances)
            }),
    ])
}

fn gcp(
    scope: &Scope,
    secret: Option<&Value>,
    scratch: &std::path::Path,
) -> Result<[List; 3], &'static str> {
    use std::io::Write;
    let credential_file = scratch.join("service-account.json");
    if let Some(secret) = secret {
        let account = secret.get("service_account").unwrap_or(secret);
        let key = credential(account, "private_key")?;
        let email = credential(account, "client_email")?;
        if account["type"] != "service_account"
            || !key.starts_with("-----BEGIN PRIVATE KEY-----")
            || !email.ends_with(".gserviceaccount.com")
            || !email.contains('@')
        {
            return Err("Provide a Google Cloud service account key.");
        }
        let mut copy = json!({"type":"service_account","private_key":key,"client_email":email,
            "token_uri":"https://oauth2.googleapis.com/token"});
        if !account["private_key_id"].is_null() {
            copy["private_key_id"] = json!(credential(account, "private_key_id")?);
        }
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&credential_file)
            .map_err(|_| "Could not prepare Google Cloud credentials.")?;
        file.write_all(copy.to_string().as_bytes())
            .map_err(|_| "Could not prepare Google Cloud credentials.")?;
    }
    let run = |args: &[&str]| {
        let mut command = Command::new("gcloud");
        command
            .args(args)
            .args(["--project", &scope.scope, "--quiet", "--format=json"]);
        if secret.is_some() {
            isolate(&mut command, "CLOUDSDK_");
            command
                .env_remove("GOOGLE_APPLICATION_CREDENTIALS")
                .env("CLOUDSDK_CONFIG", scratch)
                .env("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", &credential_file);
        }
        cli(&mut command).and_then(|v| list(v, None))
    };
    Ok([
        run(&["artifacts", "repositories", "list", "--location=all"]),
        run(&["container", "clusters", "list"]),
        run(&["compute", "instances", "list"]),
    ])
}

fn azure(scope: &Scope, secret: Option<&Value>) -> Result<[List; 3], &'static str> {
    let client = Http::builder()
        .https_only(true)
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| BAD_REPLY)?;
    let token = if let Some(secret) = secret {
        let tenant = credential(secret, "tenant_id")?;
        let id = credential(secret, "client_id")?;
        if !uuid(tenant) || !uuid(id) {
            return Err("Enter an Azure tenant and application client ID.");
        }
        let secret = credential(secret, "client_secret")?;
        let response = http_json(
            client
                .post(format!(
                    "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
                ))
                .form(&[
                    ("client_id", id),
                    ("client_secret", secret),
                    ("grant_type", "client_credentials"),
                    ("scope", "https://management.azure.com/.default"),
                ]),
        )?;
        credential(&response, "access_token")?.to_owned()
    } else {
        let response = cli(Command::new("az").args([
            "account",
            "get-access-token",
            "--subscription",
            &scope.scope,
            "--resource=https://management.azure.com/",
            "--only-show-errors",
            "--output=json",
        ]))?;
        credential(&response, "accessToken")?.to_owned()
    };
    Ok([
        azure_list(
            &client,
            scope,
            "Microsoft.ContainerRegistry/registries",
            "2023-07-01",
            &token,
        ),
        azure_list(
            &client,
            scope,
            "Microsoft.ContainerService/managedClusters",
            "2024-05-01",
            &token,
        ),
        azure_list(
            &client,
            scope,
            "Microsoft.Compute/virtualMachines",
            "2024-07-01",
            &token,
        ),
    ])
}

fn azure_list(client: &Http, scope: &Scope, resource: &str, version: &str, token: &str) -> List {
    let path = format!("/subscriptions/{}/providers/{resource}", scope.scope);
    let mut url = Url::parse(&format!(
        "https://management.azure.com{path}?api-version={version}"
    ))
    .map_err(|_| BAD_REPLY)?;
    let mut entries = Vec::new();
    for _ in 0..15 {
        let response = http_json(client.get(url).bearer_auth(token))?;
        let next = response["nextLink"].clone();
        entries.extend(list(response, Some("value"))?);
        if next.is_null() || next == "" {
            return Ok(entries);
        }
        url = Url::parse(next.as_str().ok_or(BAD_REPLY)?).map_err(|_| BAD_REPLY)?;
        if url.scheme() != "https"
            || url.host_str() != Some("management.azure.com")
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.path() != path
        {
            return Err(BAD_REPLY);
        }
    }
    Err(BAD_REPLY)
}

fn http_json(request: reqwest::blocking::RequestBuilder) -> Result<Value, &'static str> {
    let response = request
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|_| BAD_REPLY)?;
    if !response.status().is_success() {
        return Err(BAD_REPLY);
    }
    let mut body = Vec::new();
    response
        .take(MAX_RESPONSE + 1)
        .read_to_end(&mut body)
        .map_err(|_| BAD_REPLY)?;
    if body.len() as u64 > MAX_RESPONSE {
        return Err(BAD_REPLY);
    }
    serde_json::from_slice(&body).map_err(|_| BAD_REPLY)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn first<'a>(values: &[&'a str]) -> &'a str {
    values
        .iter()
        .copied()
        .find(|value| !value.is_empty())
        .unwrap_or_default()
}

fn snapshot(scope: &Scope, reads: [List; 3]) -> Result<Snapshot, &'static str> {
    let mut result = Snapshot {
        source: scope.label(),
        source_type: Source::Cloud,
        entries: BTreeMap::new(),
        systemd: false,
        docker: None,
        unavailable: BTreeSet::new(),
    };
    for (probe, read) in PROBES.into_iter().zip(reads) {
        match read {
            Ok(items) => {
                for item in items {
                    normalize(&mut result, scope, probe, &item);
                }
            }
            Err(_) => {
                result.unavailable.insert(("*".into(), probe.into()));
            }
        }
    }
    if result.unavailable.len() == PROBES.len() {
        return Err("Cloud discovery could not read any configured resource types.");
    }
    Ok(result)
}

fn normalize(report: &mut Snapshot, scope: &Scope, probe: &str, item: &Value) {
    let name = text(item, "name");
    let (kind, endpoint, label, resource) = match (scope.provider, probe) {
        ("aws", "registries") => {
            let host = text(item, "repositoryUri")
                .split('/')
                .next()
                .unwrap_or_default();
            (
                "registry",
                host,
                format!("Amazon ECR · {host}"),
                host.to_owned(),
            )
        }
        ("aws", "clusters") => {
            let name = item.as_str().unwrap_or_default();
            (
                "cluster",
                name,
                format!("{name} · Amazon EKS"),
                format!("{}/{name}", scope.region),
            )
        }
        ("azure", "registries") => (
            "registry",
            text(&item["properties"], "loginServer"),
            format!("{name} · Azure Container Registry"),
            text(item, "id").to_owned(),
        ),
        ("azure", "clusters") => (
            "cluster",
            first(&[
                text(&item["properties"], "privateFQDN"),
                text(&item["properties"], "fqdn"),
                name,
            ]),
            format!("{name} · AKS"),
            text(item, "id").to_owned(),
        ),
        ("gcp", "registries") => {
            let parts: Vec<_> = name.split('/').collect();
            if item["format"] != "DOCKER"
                || parts.len() != 6
                || parts[0] != "projects"
                || parts[2] != "locations"
                || parts[4] != "repositories"
                || parts[3].is_empty()
                || !parts[3]
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                return;
            }
            let host = format!("{}-docker.pkg.dev", parts[3]);
            add(
                report,
                scope,
                probe,
                "registry",
                &host,
                &format!("Google Artifact Registry · {}", parts[3]),
                &host,
            );
            return;
        }
        ("gcp", "clusters") => (
            "cluster",
            first(&[text(item, "endpoint"), name]),
            format!("{name} · GKE"),
            format!("{}/{name}", text(item, "location")),
        ),
        (_, "machines") => {
            machine(report, scope, item);
            return;
        }
        _ => return,
    };
    add(report, scope, probe, kind, endpoint, &label, &resource);
}

fn machine(report: &mut Snapshot, scope: &Scope, item: &Value) {
    let mut tags = BTreeMap::new();
    let (name, address, provider, id) = match scope.provider {
        "aws" => {
            for tag in item["Tags"].as_array().into_iter().flatten() {
                tags.insert(text(tag, "Key").to_ascii_lowercase(), text(tag, "Value"));
            }
            let id = text(item, "InstanceId");
            (
                first(&[tags.get("name").copied().unwrap_or_default(), id]),
                first(&[
                    text(item, "PublicDnsName"),
                    text(item, "PrivateDnsName"),
                    text(item, "PrivateIpAddress"),
                    id,
                ]),
                "Amazon EC2",
                id,
            )
        }
        "azure" => {
            object_tags(&item["tags"], &mut tags);
            let name = text(item, "name");
            (
                name,
                first(&[text(&item["properties"]["osProfile"], "computerName"), name]),
                "Azure VM",
                text(item, "id"),
            )
        }
        _ => {
            object_tags(&item["labels"], &mut tags);
            let name = text(item, "name");
            let interface = &item["networkInterfaces"][0];
            (
                name,
                first(&[
                    text(&interface["accessConfigs"][0], "natIP"),
                    text(interface, "networkIP"),
                    name,
                ]),
                "Compute Engine",
                first(&[text(item, "selfLink"), name]),
            )
        }
    };
    add(
        report,
        scope,
        "machines",
        "vm",
        address,
        &format!("{name} · {provider}"),
        id,
    );
    let endpoint = first(&[
        tags.get("patchrocket-endpoint")
            .copied()
            .unwrap_or_default(),
        tags.get("patchrocket_endpoint")
            .copied()
            .unwrap_or_default(),
    ]);
    if !Url::parse(endpoint).ok().is_some_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    }) {
        return;
    }
    for hint in std::iter::once(name).chain(
        [
            "service",
            "application",
            "app.kubernetes.io/name",
            "patchrocket-service",
        ]
        .iter()
        .filter_map(|key| tags.get(*key).copied()),
    ) {
        if let Some(kind @ ("jenkins" | "harbor" | "argocd")) = super::kind(hint) {
            add(
                report,
                scope,
                "machines",
                kind,
                endpoint,
                &format!("{name} · {provider} metadata"),
                id,
            );
        }
    }
}

fn object_tags<'a>(value: &'a Value, tags: &mut BTreeMap<String, &'a str>) {
    for (key, value) in value.as_object().into_iter().flatten() {
        if let Some(value) = value.as_str() {
            tags.insert(key.to_ascii_lowercase(), value);
        }
    }
}

fn add(
    report: &mut Snapshot,
    scope: &Scope,
    probe: &str,
    kind: &str,
    endpoint: &str,
    label: &str,
    resource: &str,
) {
    if !field(endpoint) || !field(label) || !field(resource) || endpoint.starts_with('-') {
        return;
    }
    let id = format!(
        "{:x}",
        Sha256::digest(format!("{}/{kind}/{endpoint}/{resource}", scope.label()))
    );
    report.entries.entry(id.clone()).or_insert_with(|| {
        json!({"id":id,"kind":kind,"endpoint":endpoint,"label":label,
        "evidence":report.source,"probe":probe,"resource_id":resource,"namespace":""})
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_cloud_inventory_and_keeps_failed_categories_separate() {
        let azure = Scope::new("azure", "ABCDEF00-0000-0000-0000-000000000000", "").unwrap();
        let report = snapshot(
            &azure,
            [
                Ok(vec![json!({"name":"registry","id":"acr","properties":{"loginServer":"acr.azurecr.io"}})]),
                Ok(vec![json!({"name":"cluster","id":"aks","properties":{"privateFQDN":"aks.internal","fqdn":"aks.example.test"}})]),
                Err(BAD_REPLY),
            ],
        ).unwrap();
        assert_eq!(
            report.source,
            "Azure · abcdef00-0000-0000-0000-000000000000"
        );
        assert!(
            report
                .entries
                .values()
                .any(|entry| entry["endpoint"] == "aks.internal")
        );
        assert!(
            report
                .entries
                .values()
                .any(|entry| entry["endpoint"] == "acr.azurecr.io")
        );
        assert_eq!(report.unavailable, [("*".into(), "machines".into())].into());
        assert!(snapshot(&azure, [Err(BAD_REPLY), Err(BAD_REPLY), Err(BAD_REPLY)]).is_err());
    }

    #[test]
    fn validates_cloud_scopes_without_accepting_extra_cli_flags() {
        assert!(Scope::new("aws", "123456789012", "us-gov-west-1").is_ok());
        assert!(Scope::new("aws", "123456789012", "eu-west-1 --profile").is_err());
        assert!(Scope::new("gcp", "sample-project", "").is_ok());
        assert!(Scope::new("gcp", "--config", "").is_err());
    }
}
