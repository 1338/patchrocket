use std::{
    collections::BTreeSet,
    fmt::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use yaml_rust2::{
    Yaml, YamlLoader,
    parser::{Event, Parser},
};

use crate::{queue, worker::git_bytes};

pub(crate) mod postgres;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
const WORKER_CHANGED: &str = "The deployment repositories do not share an eligible worker, or their assignment changed. Review repository Settings and retry.";

pub(crate) fn place_job(
    db: &crate::database::read::Connection<'_>,
    repository: &str,
    data: &Value,
    payload: &mut Value,
    lock: bool,
) -> Result<String, Error> {
    let main = crate::asset_schedules::place_repository_job(db, repository, payload, lock)?;
    let mut transport = main;
    for (field, connection) in [
        (
            "argo_source_connection_id",
            &data["plan"]["argo_kustomize_pin"]["source_connection"],
        ),
        (
            "argo_chart_connection_id",
            &data["plan"]["argo_helm_pin"]["chart_connection"],
        ),
        (
            "argo_values_connection_id",
            &data["plan"]["argo_helm_pin"]["values_connection"],
        ),
    ] {
        let Some(id) = connection.as_str() else {
            continue;
        };
        let query = format!(
            "SELECT json_extract(data, '$.inventory_worker') FROM inventory_connections WHERE id=?1 AND kind='repository'{}",
            if lock { " FOR SHARE" } else { "" },
        );
        let Some(worker) = db.one(&query, &[&id], |row| row.get::<_, Option<String>>(0))? else {
            payload["placement_conflict"] = json!(true);
            continue;
        };
        payload[field] = json!(id);
        if let Some(worker) = worker {
            let required = queue::installation_queue(&worker);
            if transport == "jobs" {
                transport = required;
                payload["worker_installation"] = json!(worker);
            } else if transport != required {
                payload["placement_conflict"] = json!(true);
            }
        }
    }
    if payload["placement_conflict"] == true {
        payload["worker_installation"] = Value::Null;
        return Ok("jobs".to_owned());
    }
    Ok(transport)
}

pub(crate) fn job_placement_matches(
    db: &crate::database::read::Connection<'_>,
    repository: &str,
    data: &Value,
    payload: &Value,
    transport: &str,
) -> Result<bool, Error> {
    let mut current = json!({});
    let expected = place_job(db, repository, data, &mut current, false)?;
    Ok(payload["placement_conflict"] != true
        && current["placement_conflict"] != true
        && expected == transport
        && [
            "connection_id",
            "argo_source_connection_id",
            "argo_chart_connection_id",
            "argo_values_connection_id",
        ]
        .iter()
        .all(|field| payload[*field].is_null() || payload[*field] == current[*field]))
}
const MAX_MANIFEST: usize = 1_048_576;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Target {
    pub repository_id: String,
    pub repository_name: String,
    pub context: String,
    pub namespace: String,
    pub deployment: String,
    pub container: String,
    pub file: String,
    pub current: String,
    pub platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kustomize_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    helm_pin: Option<HelmMapping>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argo_kustomize_pin: Option<ArgoKustomizeMapping>,
    #[serde(skip_serializing_if = "Value::is_null")]
    argo_helm_pin: Value,
    #[serde(skip)]
    argo_helm_chart: Value,
    #[serde(skip)]
    argo_helm_values: Value,
    #[serde(skip)]
    argo_source: Value,
    #[serde(skip)]
    repository: String,
    #[serde(skip)]
    scope: Option<String>,
    #[serde(skip)]
    branch: Option<String>,
    #[serde(skip)]
    revision: String,
    #[serde(skip)]
    source_url: String,
    #[serde(skip)]
    finding: Value,
    #[serde(skip)]
    observed_image: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HelmMapping {
    chart: String,
    digest: String,
    release: String,
    namespace: String,
    deployment: String,
    container: String,
    values: String,
    file: String,
    key: String,
}

pub(crate) fn helm_mapping_change(
    connection: &str,
    previous: &Value,
    mapping: &Value,
    context: &Value,
) -> Option<Value> {
    pin_mapping_change("helm_pin", connection, previous, mapping, context)
}

pub(crate) fn pin_mapping_change(
    key: &str,
    connection: &str,
    previous: &Value,
    mapping: &Value,
    context: &Value,
) -> Option<Value> {
    let before = &previous[key];
    if before.is_null() && mapping.is_null()
        || before == mapping && &previous["infra_context"] == context
    {
        return None;
    }
    let evidence = |mapping: &Value, context: &Value| {
        let mut item = mapping.clone();
        if item.is_object() {
            item["context"] = context.clone();
        }
        item
    };
    Some(
        json!({"connection":connection,"before":evidence(before,&previous["infra_context"]),
        "after":evidence(mapping, context)}),
    )
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ArgoKustomizeMapping {
    source_connection: String,
    file: String,
    namespace: String,
    deployment: String,
    container: String,
}

pub(crate) fn argo_kustomize_mapping(
    submitted: Option<&str>,
    saved: &Value,
    enabled: bool,
    scope: &str,
    context: &str,
    connection: &str,
) -> Result<Value, &'static str> {
    const INVALID: &str = "invalid-argo-kustomize-pin";
    if !enabled || submitted == Some("") {
        return Ok(Value::Null);
    }
    let raw = match submitted {
        Some(raw) => serde_json::from_str(raw).map_err(|_| INVALID)?,
        None => saved.clone(),
    };
    if raw.is_null() {
        return Ok(raw);
    }
    let mapping: ArgoKustomizeMapping = serde_json::from_value(raw.clone()).map_err(|_| INVALID)?;
    if context.is_empty()
        || mapping.source_connection == connection
        || mapping.source_connection.len() != 32
        || !mapping
            .source_connection
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || !crate::committed::relative_path(&mapping.file)
        || (!scope.is_empty()
            && !mapping
                .file
                .strip_prefix(scope)
                .is_some_and(|rest| rest.starts_with('/')))
        || ![&mapping.namespace, &mapping.deployment, &mapping.container]
            .into_iter()
            .all(|name| crate::release_infrastructure::valid_name(name))
    {
        return Err(INVALID);
    }
    Ok(raw)
}

pub(crate) fn helm_mapping(
    submitted: Option<&str>,
    saved: &Value,
    enabled: bool,
    scope: &str,
) -> Result<Value, &'static str> {
    if !enabled || submitted == Some("") {
        return Ok(Value::Null);
    }
    let raw = match submitted {
        Some(raw) => serde_json::from_str(raw).map_err(|_| "invalid-helm-pin")?,
        None => saved.clone(),
    };
    if raw.is_null() {
        return Ok(raw);
    }
    let mapping: HelmMapping =
        serde_json::from_value(raw.clone()).map_err(|_| "invalid-helm-pin")?;
    let path_in_scope = |file: &str| {
        crate::committed::relative_path(file)
            && (scope.is_empty()
                || file
                    .strip_prefix(scope)
                    .is_some_and(|rest| rest.starts_with('/')))
    };
    if !mapping.chart.ends_with(".tgz")
        || ![&mapping.chart, &mapping.values, &mapping.file]
            .into_iter()
            .all(|file| path_in_scope(file))
        || mapping.values == mapping.file
        || !crate::committed::relative_path(&mapping.key)
        || !mapping
            .digest
            .strip_prefix("sha256:")
            .is_some_and(|digest| hex_id(digest, 64))
        || ![&mapping.release, &mapping.namespace, &mapping.container]
            .into_iter()
            .all(|value| dns_label(value))
        || mapping.deployment.len() > 253
        || !mapping.deployment.split('.').all(dns_label)
    {
        return Err("invalid-helm-pin");
    }
    Ok(raw)
}

#[derive(PartialEq, Eq)]
struct ImageRef {
    repository: String,
    digest: String,
}

fn image_ref(input: &str, qualified: bool) -> Option<ImageRef> {
    if input.len() > 512 {
        return None;
    }
    let (locator, digest) = input.split_once('@')?;
    let hex = digest.strip_prefix("sha256:")?;
    if !hex_id(hex, 64) {
        return None;
    }
    let last = locator.rfind('/').map_or(0, |index| index + 1);
    let bare = match locator[last..].split_once(':') {
        Some((_, tag)) => {
            if tag.is_empty()
                || tag.len() > 128
                || !tag.as_bytes()[0].is_ascii_alphanumeric() && tag.as_bytes()[0] != b'_'
                || !tag
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            {
                return None;
            }
            &locator[..last + locator[last..].find(':')?]
        }
        None => locator,
    };
    let (host, path) = bare.split_once('/').unwrap_or(("", bare));
    let hostname =
        !host.is_empty() && (host.contains('.') || host.contains(':') || host == "localhost");
    if qualified && !hostname {
        return None;
    }
    let (host, path) = if hostname {
        (host, path.to_owned())
    } else if host.is_empty() {
        ("docker.io", format!("library/{bare}"))
    } else {
        ("docker.io", bare.to_owned())
    };
    let (name, port) = host
        .split_once(':')
        .map_or((host, None), |(host, port)| (host, Some(port)));
    if !name.split('.').all(dns_label)
        || port.is_some_and(|port| {
            !port.bytes().all(|byte| byte.is_ascii_digit())
                || port.parse::<u16>().map_or(true, |port| port == 0)
        })
        || !path.split('/').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
                })
        })
    {
        return None;
    }
    let host = if host == "index.docker.io" {
        "docker.io"
    } else {
        host
    };
    let repository = if host == "docker.io" && !path.contains('/') {
        format!("{host}/library/{path}")
    } else {
        format!("{host}/{path}")
    };
    Some(ImageRef {
        repository,
        digest: digest.into(),
    })
}

fn valid_platform(platform: &str) -> bool {
    let Some(arch) = platform.strip_prefix("linux/") else {
        return false;
    };
    let (arch, variant) = arch
        .split_once('/')
        .map_or((arch, None), |(arch, variant)| (arch, Some(variant)));
    !arch.is_empty()
        && arch
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && variant.is_none_or(|variant| {
            variant.strip_prefix('v').is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
}

fn dns_label(value: &str) -> bool {
    let alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    value.len() <= 63
        && value.as_bytes().first().is_some_and(alnum)
        && value.as_bytes().last().is_some_and(alnum)
        && value
            .as_bytes()
            .iter()
            .all(|byte| alnum(byte) || *byte == b'-')
}

pub(crate) fn valid_path(path: &str) -> bool {
    path.len() <= 512
        && (path.ends_with(".yml") || path.ends_with(".yaml"))
        && path.split('/').all(|part| {
            part.as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                && !part.ends_with('.')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        })
}

fn valid_kustomization_path(path: &str) -> bool {
    match path.rsplit('/').next() {
        Some("kustomization.yaml" | "kustomization.yml") => valid_path(path),
        Some("Kustomization") => valid_path(&format!("{path}.yaml")),
        _ => false,
    }
}

fn hex_id(id: &str, length: usize) -> bool {
    id.len() == length
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn text<'a>(data: &'a Value, key: &str) -> &'a str {
    data[key].as_str().unwrap_or_default()
}

pub fn plan(db: &Connection, finding: &str) -> Result<Option<Target>, Error> {
    Ok(assess_target(db, finding)?.target)
}

#[derive(Default)]
pub(crate) struct TargetAssessment {
    pub(crate) target: Option<Target>,
    pub(crate) conflicts: Vec<Value>,
    pub(crate) transformed: Vec<Value>,
    unavailable_argo: Vec<Value>,
    mapped_argo_helm: Vec<Value>,
}

pub(crate) const AMBIGUOUS_TARGET: &str = "More than one deployment target matches this image. Review the linked repositories and workloads before preparing an image-pin patch.";
pub(crate) const TRANSFORMED_TARGET: &str = "Kustomize transforms a matching deployment declaration. Review the overlay paths in the infrastructure repository before changing the image pin.";

impl TargetAssessment {
    pub(crate) fn blocker(&self) -> Option<Value> {
        if !self.mapped_argo_helm.is_empty() {
            Some(json!({
                "error":"The mapped Argo Helm Application owns this image pin. Check the saved chart and values repositories, rediscover the deployment repository, and confirm the workload declares a full commit tag.",
                "mapped_argo_helm":self.mapped_argo_helm,"unavailable_argo":self.unavailable_argo,
                "transformed":self.transformed,"conflicts":self.conflicts
            }))
        } else if !self.unavailable_argo.is_empty() {
            Some(json!({
                "error":"The Argo Kustomize source mapping is unavailable. Check the source connection and rediscover the deployment repository before preparing a patch.",
                "unavailable_argo":self.unavailable_argo,"transformed":self.transformed,"conflicts":self.conflicts
            }))
        } else if !self.transformed.is_empty() {
            Some(
                json!({"error":TRANSFORMED_TARGET,"transformed":self.transformed,"conflicts":self.conflicts}),
            )
        } else if !self.conflicts.is_empty() {
            Some(json!({"error":AMBIGUOUS_TARGET,"conflicts":self.conflicts}))
        } else {
            None
        }
    }
}

pub(crate) fn assess_target(db: &Connection, finding: &str) -> Result<TargetAssessment, Error> {
    let Some((image_id, image, finding)) = db
        .query_row(
            "SELECT a.id,a.data,f.data FROM findings f
        JOIN assets a ON a.id=f.asset_id WHERE f.id=?1 AND f.active=1 AND a.kind='image'",
            [finding],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(TargetAssessment::default());
    };
    let mut statement = db.prepare(&trace_sql("?1"))?;
    let records = statement
        .query_map([image_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
                row.get(10)?,
            ))
        })?
        .map(|row| row.map_err(Into::into));
    target_from_records(&image, &finding, records)
}

fn trace_sql(parameter: &str) -> String {
    let active_mapping = if parameter == "$1" {
        "ic.data::jsonb#>>'{last_discovery,asset_id}'=r.id
         AND ic.data::jsonb->'helm_pin'=r.data::jsonb->'helm_pin'"
    } else {
        "json_extract(ic.data,'$.last_discovery.asset_id')=r.id
         AND json_extract(ic.data,'$.helm_pin')=json_extract(r.data,'$.helm_pin')"
    };
    let (active_argo, source_id) = if parameter == "$1" {
        (
            "ic.data::jsonb#>>'{last_discovery,asset_id}'=r.id AND ic.data::jsonb->'argo_kustomize_pin'=r.data::jsonb->'argo_kustomize_pin'",
            "r.data::jsonb#>>'{argo_kustomize_pin,source_connection}'",
        )
    } else {
        (
            "json_extract(ic.data,'$.last_discovery.asset_id')=r.id AND json_extract(ic.data,'$.argo_kustomize_pin')=json_extract(r.data,'$.argo_kustomize_pin')",
            "json_extract(r.data,'$.argo_kustomize_pin.source_connection')",
        )
    };
    let active_helm_argo = active_argo.replace("argo_kustomize_pin", "argo_helm_pin");
    let chart_id = source_id
        .replace("argo_kustomize_pin", "argo_helm_pin")
        .replace("source_connection", "chart_connection");
    let values_id = chart_id.replace("chart_connection", "values_connection");
    format!(
        "SELECT r.id,r.name,r.data,w.id,w.name,c.name,c.data,
         EXISTS(SELECT 1 FROM inventory_connections ic WHERE ic.kind='repository' AND {active_mapping}),
         (SELECT src.data FROM inventory_connections src WHERE src.kind='repository' AND src.id={source_id}
           AND EXISTS(SELECT 1 FROM inventory_connections ic WHERE ic.kind='repository' AND {active_argo})),
         (SELECT src.data FROM inventory_connections src WHERE src.kind='repository' AND src.id={chart_id}
           AND EXISTS(SELECT 1 FROM inventory_connections ic WHERE ic.kind='repository' AND {active_helm_argo})),
         (SELECT src.data FROM inventory_connections src WHERE src.kind='repository' AND src.id={values_id}
           AND EXISTS(SELECT 1 FROM inventory_connections ic WHERE ic.kind='repository' AND {active_helm_argo}))
         FROM asset_links runs
        JOIN assets c ON c.id=runs.source_id AND c.kind='container'
        JOIN asset_links child ON child.target_id=c.id AND child.kind='HOSTS'
        JOIN assets p ON p.id=child.source_id AND p.kind='pod'
        JOIN asset_links parent ON parent.target_id=p.id AND parent.kind='HOSTS'
        JOIN assets w ON w.id=parent.source_id AND w.kind='workload'
        JOIN asset_links source ON source.source_id=w.id AND source.kind='DEPLOYED_FROM'
        JOIN assets r ON r.id=source.target_id AND r.kind='repository'
        WHERE runs.target_id={parameter} AND runs.kind='RUNS' ORDER BY r.id,w.id,c.id"
    )
}

type Trace = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn target_from_records(
    image: &str,
    finding: &str,
    records: impl IntoIterator<Item = Result<Trace, Error>>,
) -> Result<TargetAssessment, Error> {
    let image: Value = serde_json::from_str(image)?;
    let finding: Value = serde_json::from_str(finding)?;
    let observed_image = text(&image, "digest");
    let Some(observed) = image_ref(observed_image, false) else {
        return Ok(TargetAssessment::default());
    };
    let platform = text(&image, "platform");
    if !valid_platform(platform)
        || ["advisory", "type", "package"]
            .iter()
            .any(|key| text(&finding, key).is_empty())
    {
        return Ok(TargetAssessment::default());
    }
    let mut targets = Vec::new();
    let mut transformed = Vec::new();
    let mut conflicting_mappings = Vec::new();
    let mut unavailable_argo = Vec::new();
    let mut mapped_argo_helm = Vec::new();
    for row in records {
        let (
            repository_id,
            repository_name,
            repository,
            workload_id,
            deployment,
            container,
            runtime,
            active_mapping,
            argo_source,
            argo_helm_chart,
            argo_helm_values,
        ) = row?;
        let repository: Value = serde_json::from_str(&repository)?;
        let runtime: Value = serde_json::from_str(&runtime)?;
        let context = text(&repository, "infra_context");
        let revision = text(&repository, "revision");
        let path = text(&repository, "path");
        let scope = repository["subdirectory"]
            .as_str()
            .filter(|scope| !scope.is_empty());
        let managed_origin = repository["source_url"]
            .as_str()
            .and_then(crate::remote_git::origin);
        let current = runtime["declared_image"]
            .as_str()
            .unwrap_or_else(|| text(&runtime, "reference"));
        let current_matches = image_ref(current, false).is_some_and(|pin| {
            pin.repository == observed.repository && pin.digest == observed.digest
        });
        if repository["role"] != "infrastructure"
            || !(repository["subdirectory"].is_null() || repository["subdirectory"].is_string())
            || !(Path::new(path).is_absolute() || (path.is_empty() && managed_origin.is_some()))
            || !(hex_id(revision, 40) || hex_id(revision, 64))
            || context.is_empty()
            || context.len() > 253
            || context.trim() != context
            || context.chars().any(char::is_control)
            || deployment.len() > 253
            || !deployment.split('.').all(dns_label)
            || !dns_label(&container)
            || !(runtime["running"] == true || runtime["running"] == 1)
        {
            continue;
        }
        let current_tag_matches = commit_tag(current).is_some_and(|(repository, _)| {
            repository == observed.repository
                && runtime["discovery_state"] == "observed"
                && runtime["image"].as_str() == Some(observed_image)
        });
        let target = |namespace: &str, file: &str, kustomize_image, helm_pin| Target {
            repository_id: repository_id.clone(),
            repository_name: repository_name.clone(),
            context: context.into(),
            namespace: namespace.into(),
            deployment: deployment.clone(),
            container: container.clone(),
            file: file.into(),
            current: current.into(),
            platform: platform.into(),
            kustomize_image,
            helm_pin,
            argo_kustomize_pin: None,
            argo_helm_pin: Value::Null,
            argo_helm_chart: Value::Null,
            argo_helm_values: Value::Null,
            argo_source: Value::Null,
            repository: path.into(),
            scope: scope.map(str::to_owned),
            branch: crate::remote_git::configured_branch(&repository).map(str::to_owned),
            revision: revision.into(),
            source_url: if path.is_empty() || text(&repository, "canonical_url").is_empty() {
                text(&repository, "source_url").into()
            } else {
                text(&repository, "canonical_url").into()
            },
            finding: finding.clone(),
            observed_image: observed_image.into(),
        };
        let argo_helm = &repository["argo_helm_pin"];
        let namespace = text(argo_helm, "namespace");
        let file = text(argo_helm, "application_file");
        if argo_helm["deployment"] == deployment
            && argo_helm["container"] == container
            && runtime["scope"] == format!("{context}/{namespace}")
            && (current_matches || current_tag_matches)
            && dns_label(namespace)
            && valid_path(file)
        {
            let competing = [&repository["helm_pin"], &repository["argo_kustomize_pin"]]
                .into_iter()
                .find(|mapping| {
                    mapping["deployment"] == deployment
                        && mapping["container"] == container
                        && mapping["namespace"] == namespace
                });
            if let Some(competing) = competing {
                for file in [file, text(competing, "file")] {
                    conflicting_mappings.push(json!({"repository":repository_name,"file":file,
                        "context":context,"namespace":namespace,"deployment":deployment,"container":container}));
                }
                continue;
            }
            if current_tag_matches
                && let (Some(chart), Some(values)) = (argo_helm_chart, argo_helm_values)
            {
                let mut found = target(namespace, file, None, None);
                found.argo_helm_pin = argo_helm.clone();
                found.argo_helm_chart = argo_source_config(&serde_json::from_str(&chart)?);
                found.argo_helm_values = argo_source_config(&serde_json::from_str(&values)?);
                if !targets.iter().any(|(target, _, _)| target == &found) {
                    targets.push((found, workload_id.clone(), file.to_owned()));
                }
                continue;
            }
            let evidence = json!({
                "repository":repository_name,"file":file,
                "url":crate::server::asset_id(&repository_id).then(|| format!("/assets/{repository_id}")),
                "context":context,"namespace":namespace,"deployment":deployment,"container":container,
            });
            if !mapped_argo_helm.contains(&evidence) {
                mapped_argo_helm.push(evidence);
            }
            continue;
        }
        if let Ok(mapping) =
            serde_json::from_value::<ArgoKustomizeMapping>(repository["argo_kustomize_pin"].clone())
            && mapping.deployment == deployment
            && mapping.container == container
            && runtime["scope"] == format!("{context}/{}", mapping.namespace)
            && (current_matches || current_tag_matches)
        {
            if serde_json::from_value::<HelmMapping>(repository["helm_pin"].clone()).is_ok_and(
                |helm| {
                    helm.namespace == mapping.namespace
                        && helm.deployment == mapping.deployment
                        && helm.container == mapping.container
                },
            ) {
                for file in [mapping.file.as_str(), text(&repository["helm_pin"], "file")] {
                    conflicting_mappings.push(json!({"repository":repository_name,"file":file,
                        "context":context,"namespace":mapping.namespace,"deployment":deployment,"container":container}));
                }
                continue;
            }
            if let Some(raw) = argo_source {
                let source: Value = serde_json::from_str(&raw)?;
                let mut found = target(&mapping.namespace, &mapping.file, None, None);
                found.argo_source = argo_source_config(&source);
                found.argo_kustomize_pin = Some(mapping);
                if !targets.iter().any(|(target, _, _)| target == &found) {
                    let file = found.file.clone();
                    targets.push((found, workload_id.clone(), file));
                }
            } else {
                let evidence = json!({
                    "repository":repository_name,"file":mapping.file,
                    "url":crate::server::asset_id(&repository_id).then(|| format!("/assets/{repository_id}")),
                    "context":context,"namespace":mapping.namespace,"deployment":deployment,"container":container
                });
                if !unavailable_argo.contains(&evidence) {
                    unavailable_argo.push(evidence);
                }
            }
            // A configured Application owns this scope, even when its source is unavailable.
            continue;
        }
        if !current_matches {
            continue;
        }
        if let Ok(mapping) = serde_json::from_value::<HelmMapping>(repository["helm_pin"].clone())
            && mapping.deployment == deployment
            && mapping.container == container
            && runtime["scope"] == format!("{context}/{}", mapping.namespace)
        {
            if !active_mapping {
                continue;
            }
            let found = target(
                &mapping.namespace,
                &mapping.file,
                None,
                Some(mapping.clone()),
            );
            if !targets.iter().any(|(target, _, _)| target == &found) {
                let file = found.file.clone();
                targets.push((found, workload_id, file));
            }
            continue;
        }
        for resource in repository["infra_report"]["resources"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let namespace = text(resource, "namespace");
            let file = text(resource, "path");
            if resource["observed"] != workload_id
                || resource["kind"] != "Deployment"
                || resource["name"] != deployment
                || !dns_label(namespace)
                || !valid_path(file)
                || scope.is_some_and(|scope| {
                    !file
                        .strip_prefix(scope)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                })
                || runtime["scope"] != format!("{context}/{namespace}")
            {
                continue;
            }
            let mut kustomize = None;
            if let Some(overlays) = resource["kustomize_overlays"].as_array()
                && !overlays.is_empty()
            {
                if let [overlay] = overlays.as_slice()
                    && let Some(overlay) = overlay
                        .as_str()
                        .filter(|path| valid_kustomization_path(path))
                    && scope.is_none_or(|scope| {
                        overlay
                            .strip_prefix(scope)
                            .is_some_and(|suffix| suffix.starts_with('/'))
                    })
                    && let Some(image) =
                        matching_override(&repository["infra_report"], overlay, &observed)
                {
                    kustomize = Some((overlay, image));
                }
                if kustomize.is_none() {
                    let paths: BTreeSet<_> = overlays
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|path| valid_kustomization_path(path))
                        .collect();
                    let evidence = json!({
                        "repository":repository_name,
                        "url":crate::server::asset_id(&repository_id).then(|| format!("/assets/{repository_id}")),
                        "file":file, "context":context, "namespace":namespace,
                        "deployment":deployment, "container":container, "overlays":paths,
                        "directory":scope, "revision":revision,
                        "branch":crate::remote_git::configured_branch(&repository),
                    });
                    if !transformed.contains(&evidence) {
                        transformed.push(evidence);
                    }
                    continue;
                }
            }
            if kustomize.is_none() && !resource["namespace_from"].is_null() {
                continue;
            }
            let found = target(
                namespace,
                kustomize.map_or(file, |(overlay, _)| overlay),
                kustomize.map(|(_, image)| image.to_owned()),
                None,
            );
            if !targets.iter().any(|(target, _, _)| target == &found) {
                targets.push((found, workload_id.clone(), file.to_owned()));
            }
        }
    }
    if transformed.is_empty()
        && conflicting_mappings.is_empty()
        && unavailable_argo.is_empty()
        && mapped_argo_helm.is_empty()
        && targets.len() <= 1
    {
        return Ok(TargetAssessment {
            target: targets.pop().map(|(target, _, _)| target),
            ..TargetAssessment::default()
        });
    }
    Ok(TargetAssessment {
        target: None,
        transformed,
        unavailable_argo,
        mapped_argo_helm,
        conflicts: targets
            .into_iter()
            .map(|(target, workload, declaration)| json!({
                "repository":target.repository_name,
                "url":crate::server::asset_id(&target.repository_id).then(|| format!("/assets/{}", target.repository_id)),
                "link_repository":crate::server::asset_id(&target.repository_id).then_some(&target.repository_id),
                "link_asset":crate::server::asset_id(&workload).then_some(&workload),
                "file":target.file, "context":target.context, "namespace":target.namespace,
                "deployment":target.deployment, "container":target.container,
                "directory":target.scope, "revision":target.revision, "branch":target.branch,
                "declaration":declaration,
            }))
            .chain(conflicting_mappings)
            .collect(),
    })
}

fn matching_override<'a>(report: &'a Value, file: &str, observed: &ImageRef) -> Option<&'a str> {
    let mut entries = report["kustomize_images"]
        .as_array()?
        .iter()
        .filter_map(|entry| {
            if entry["path"] != file {
                return None;
            }
            let name = text(entry, "name");
            let replacement = text(entry, "new_name");
            let effective = if replacement.is_empty() {
                name
            } else {
                replacement
            };
            let reference = format!("{effective}@{}", text(entry, "digest"));
            let pin = image_ref(&reference, false)?;
            (pin.repository == observed.repository && !name.is_empty())
                .then_some((name, pin.digest))
        });
    let (name, digest) = entries.next()?;
    (digest == observed.digest && entries.next().is_none()).then_some(name)
}

pub(crate) fn yaml_documents(raw: &str) -> Result<Vec<Yaml>, &'static str> {
    const MALFORMED: &str = "The committed manifest is not a supported static YAML document.";
    let mut parser = Parser::new_from_str(raw);
    let mut depth = 0;
    for _ in 0..100_000 {
        match parser.next_token().map_err(|_| MALFORMED)?.0 {
            Event::StreamEnd => return YamlLoader::load_from_str(raw).map_err(|_| MALFORMED),
            Event::Alias(_)
            | Event::Scalar(_, _, 1.., _)
            | Event::Scalar(_, _, _, Some(_))
            | Event::MappingStart(1.., _)
            | Event::MappingStart(_, Some(_))
            | Event::SequenceStart(1.., _)
            | Event::SequenceStart(_, Some(_)) => return Err(MALFORMED),
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                depth += 1;
                if depth > 64 {
                    return Err(MALFORMED);
                }
            }
            Event::MappingEnd | Event::SequenceEnd => depth -= 1,
            _ => {}
        }
    }
    Err(MALFORMED)
}

/// Reparse the result and compare it to the original document tree with only the
/// exact Deployment container image changed. Comments and the rest of the file
/// are retained byte-for-byte, including other documents in the manifest stream.
pub fn edit_manifest(raw: &str, target: &Target, fixed: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_MANIFEST || raw.contains('\0') || raw.contains("{{") || raw.contains("}}") {
        return Err("The committed file is not a supported static Deployment manifest.");
    }
    let current = image_ref(&target.current, false)
        .ok_or("The traced Deployment has no immutable current image pin.")?;
    let next = image_ref(fixed, true)
        .ok_or("Enter a fully qualified image pinned to a SHA-256 digest.")?;
    if current.repository != next.repository || current.digest == next.digest {
        return Err("Choose a different digest from the same upstream image repository.");
    }
    let mut expected = yaml_documents(raw)?;
    let mut matches = expected.iter_mut().filter(|doc| {
        doc["apiVersion"].as_str() == Some("apps/v1")
            && doc["kind"].as_str() == Some("Deployment")
            && doc["metadata"]["name"].as_str() == Some(&target.deployment)
            && doc["metadata"]["namespace"].as_str() == Some(&target.namespace)
    });
    let Some(doc) = matches.next() else {
        return Err("Expected one committed Deployment with the traced name and namespace.");
    };
    if matches.next().is_some() {
        return Err("Expected one committed Deployment with the traced name and namespace.");
    }
    let containers = &doc["spec"]["template"]["spec"]["containers"];
    let mut containers = containers
        .as_vec()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, container)| container["name"].as_str() == Some(&target.container));
    let Some((index, container)) = containers.next() else {
        return Err("Expected one Deployment container with the traced name.");
    };
    if containers.next().is_some() {
        return Err("Expected one Deployment container with the traced name.");
    }
    let old = container["image"]
        .as_str()
        .ok_or("The committed container has no static image pin.")?
        .to_owned();
    if image_ref(&old, false).is_none_or(|image| {
        image.repository != current.repository || image.digest != current.digest
    }) || old != target.current
    {
        return Err(
            "The committed container image differs from the traced Deployment. Refresh inventory first.",
        );
    }
    doc["spec"]["template"]["spec"]["containers"][index]["image"] = Yaml::String(fixed.into());
    let mut offset = 0;
    let mut sites = Vec::new();
    for line in raw.split_inclusive('\n') {
        if let Some(position) = static_image_offset(line, &old) {
            sites.push(offset + position);
            if sites.len() > 16 {
                return Err("The committed file contains too many identical image declarations.");
            }
        }
        offset += line.len();
    }
    for start in sites {
        let mut edited = String::with_capacity(raw.len() + fixed.len());
        edited.push_str(&raw[..start]);
        edited.push_str(fixed);
        edited.push_str(&raw[start + old.len()..]);
        if yaml_documents(&edited).is_ok_and(|parsed| parsed == expected) {
            return Ok(edited);
        }
    }
    Err("The traced image declaration must be a static, single-line YAML scalar.")
}

fn static_image_offset(line: &str, old: &str) -> Option<usize> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let trimmed = trimmed
        .strip_prefix('-')
        .filter(|rest| rest.starts_with([' ', '\t']))
        .map_or(trimmed, |rest| rest.trim_start_matches([' ', '\t']));
    let value = trimmed
        .strip_prefix("image:")?
        .trim_start_matches([' ', '\t']);
    let (quote, value) = if value.starts_with(['"', '\'']) {
        (value.get(..1)?, value.get(1..)?)
    } else {
        ("", value)
    };
    let suffix = value.strip_prefix(old)?.strip_prefix(quote)?;
    let cleaned = suffix.trim_start_matches([' ', '\t']);
    (cleaned.trim_end_matches(['\r', '\n']).is_empty()
        || cleaned.starts_with('#') && cleaned.len() < suffix.len())
    .then_some(line.len() - value.len())
}

struct Candidate {
    target: Target,
    prior: Option<Proof>,
}

struct Assessment {
    patch: String,
    argo_render: Option<Value>,
    branch: Option<String>,
    artifact: Value,
    prior: Option<Proof>,
}

#[derive(Debug)]
struct ArgoPatch {
    patch: String,
    render: Value,
}

pub(crate) fn replacement_pin(current: &str, fixed: &str) -> Option<String> {
    let current = image_ref(current, false)?;
    let replacement = image_ref(fixed, true)?;
    if current.repository != replacement.repository || current.digest == replacement.digest {
        return None;
    }
    Some(format!("{}@{}", replacement.repository, replacement.digest))
}

pub(crate) fn commit_tag(reference: &str) -> Option<(&str, &str)> {
    let (repository, tag) = reference.rsplit_once(':')?;
    if repository.contains('@') || !crate::committed::revision_id(tag) {
        return None;
    }
    let pin = format!("{repository}@sha256:{}", "0".repeat(64));
    crate::registry_scan::validate(&pin, "linux/amd64").ok()?;
    Some((repository, tag))
}

fn replacement_reference(target: &Target, fixed: &str) -> Option<String> {
    if target.argo_helm_pin.is_object() {
        let (repository, baseline) = commit_tag(&target.current)?;
        let (candidate, replacement) = commit_tag(fixed)?;
        return (repository == candidate && baseline != replacement).then(|| fixed.to_owned());
    }
    let baseline = if target.argo_kustomize_pin.is_some() && commit_tag(&target.current).is_some() {
        &target.observed_image
    } else {
        &target.current
    };
    let reference = replacement_pin(baseline, fixed)?;
    crate::registry_scan::validate(&reference, &target.platform).ok()?;
    Some(reference)
}

fn assess(
    candidate: Candidate,
    fixed: &str,
    checkout: Option<&crate::remote_git::Checkout>,
    argo_patch: Option<ArgoPatch>,
    scan: impl FnOnce(&Target, &str, &str) -> Result<Value, &'static str>,
) -> Result<Assessment, &'static str> {
    let target = candidate.target;
    let path = checkout.map_or_else(|| Path::new(&target.repository), |checkout| checkout.path());
    let (patch, argo_render) = match argo_patch {
        Some(ArgoPatch { patch, render }) => (patch, Some(render)),
        None => (committed_patch_at(&target, fixed, path)?, None),
    };
    let artifact = if let Some(proof) = &candidate.prior {
        proof.artifact.clone()
    } else {
        let reference = replacement_reference(&target, fixed)
            .ok_or("Choose a different digest from the same upstream image repository.")?;
        scan(&target, &reference, fixed)?
    };
    if target.argo_kustomize_pin.is_some()
        && commit_tag(&target.current).is_some()
        && image_ref(text(&artifact, "image"), false) == image_ref(&target.observed_image, false)
    {
        return Err("The replacement resolved to the platform digest already running.");
    }
    Ok(Assessment {
        patch,
        argo_render,
        branch: committed_branch(&target, path),
        artifact,
        prior: candidate.prior,
    })
}

fn assessment_fields(data: &mut Value, assessment: Assessment) -> Value {
    let Assessment {
        patch,
        argo_render,
        branch,
        artifact,
        prior,
    } = assessment;
    data["patch_sha256"] = json!(format!("{:x}", Sha256::digest(patch.as_bytes())));
    if let Some(render) = argo_render {
        data["argo_render"] = render;
        data["argo_render_patch_sha256"] = data["patch_sha256"].clone();
    }
    if let Some(branch) = branch {
        data["base_branch"] = json!(branch);
    }
    data["patch"] = json!(patch);
    data["candidate_image"] = artifact["image"].clone();
    data["image_verification"] = artifact;
    let advisory = &data["finding"]["advisory"];
    let image = &data["candidate_image"];
    let mut check = json!({"label":"Upstream image rescan","passed":true,"round":0,
        "image":image,"advisory":advisory,"log":"Observed the pinned upstream digest and platform with the selected advisory absent."});
    if let Some(proof) = prior {
        check["reused_from"] = json!(proof.change);
        check["evidence_id"] = json!(proof.check);
        check["log"] = json!(
            "Loaded the matching recorded upstream scan for this immutable digest and platform."
        );
    }
    check
}

pub(crate) fn argo_render_label(data: &Value) -> Option<&'static str> {
    if data["plan"]["argo_helm_pin"].is_object() {
        Some("Rendered Argo Helm image pin")
    } else if data["plan"]["argo_kustomize_pin"].is_object() {
        Some("Rendered Argo Kustomize image pin")
    } else {
        None
    }
}

fn pin_check(data: &Value) -> Value {
    let label = argo_render_label(data).unwrap_or_else(|| {
        if data["plan"]["helm_pin"].is_object() {
            "Rendered Helm image pin"
        } else if data["plan"]["kustomize_image"].is_string() {
            "Rendered Kustomize image pin"
        } else {
            "Committed Deployment image pin"
        }
    });
    let mut check = json!({"label":label,"passed":true,"round":0});
    let render = &data["argo_render"];
    if render.is_object() {
        check["argo_render"] = render.clone();
        check["patch_sha256"] = data["argo_render_patch_sha256"].clone();
        check["log"] = if data["plan"]["argo_helm_pin"].is_object() {
            json!(format!(
                "Rendered chart {} at {} with values {} and {}. Application {} at {} changed {} to {}.",
                text(render, "chart_path"),
                text(render, "chart_revision"),
                text(render, "values_revision"),
                text(render, "candidate_values_revision"),
                text(render, "application_file"),
                text(render, "deployment_revision"),
                text(render, "baseline_image"),
                text(render, "replacement_image"),
            ))
        } else {
            json!(format!(
                "Rendered {} at {} from {}. Application {} at {} changed {} to {}. Baseline runtime reported {}.",
                text(render, "source_overlay"),
                text(render, "source_revision"),
                text(render, "source_repository"),
                text(render, "application_file"),
                text(render, "deployment_revision"),
                text(render, "baseline_image"),
                text(render, "replacement_image"),
                text(render, "observed_image"),
            ))
        };
    }
    check
}

#[derive(Debug, Eq, PartialEq)]
struct Proof {
    change: String,
    check: String,
    artifact: Value,
}

fn upstream_proof(db: &Connection, target: &Target, fixed: &str) -> Result<Option<Proof>, Error> {
    let advisory = text(&target.finding, "advisory");
    let ecosystem = text(&target.finding, "type");
    let package = text(&target.finding, "package");
    let mut statement = db.prepare("SELECT c.id, c.data, a.id, a.data FROM changes c
        JOIN audit a ON a.id=(SELECT check_row.id FROM audit check_row
            WHERE check_row.change_id=c.id AND check_row.kind='check'
              AND json_extract(check_row.data,'$.label')='Upstream image rescan'
            ORDER BY check_row.id DESC LIMIT 1)
        WHERE c.strategy='iac-image' AND c.status IN ('awaiting_approval','approved','monitoring','deployed')
          AND json_extract(c.data,'$.plan.fixed')=?1 AND json_extract(c.data,'$.plan.platform')=?2
          AND json_extract(c.data,'$.finding.advisory')=?3 AND json_extract(c.data,'$.finding.type')=?4
          AND json_extract(c.data,'$.finding.package')=?5 ORDER BY a.id DESC")?;
    let records = statement
        .query_map(
            params![fixed, target.platform, advisory, ecosystem, package],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?
        .map(|row| row.map_err(Into::into));
    proof_from_records(target, fixed, records)
}

type ScanProof = (String, String, String, String);

fn proof_from_records(
    target: &Target,
    fixed: &str,
    records: impl IntoIterator<Item = Result<ScanProof, Error>>,
) -> Result<Option<Proof>, Error> {
    if replacement_reference(target, fixed).is_none() {
        return Ok(None);
    }
    let Some(replacement) = image_ref(fixed, true) else {
        return Ok(None);
    };
    let advisory = text(&target.finding, "advisory");
    let mut proof: Option<Proof> = None;
    for row in records {
        let (change, candidate, evidence, check) = row?;
        let candidate: Value = serde_json::from_str(&candidate)?;
        let check: Value = serde_json::from_str(&check)?;
        if check["passed"] != true {
            return Ok(None);
        }
        if !check["reused_from"].is_null() {
            continue;
        }
        let artifact = &candidate["image_verification"];
        let image = text(artifact, "image");
        let Some(image_ref) = image_ref(image, true) else {
            continue;
        };
        let Some(digests) = artifact["digests"].as_array() else {
            continue;
        };
        let valid_digests = matches!(digests.len(), 1 | 2)
            && (digests.len() == 1 || digests[0] != digests[1])
            && digests[0] == replacement.digest
            && digests.iter().all(|digest| {
                digest
                    .as_str()
                    .and_then(|digest| digest.strip_prefix("sha256:"))
                    .is_some_and(|digest| hex_id(digest, 64))
            })
            && digests.iter().any(|digest| digest == &image_ref.digest);
        if !valid_digests
            || artifact["tag"] != fixed
            || image_ref.repository != replacement.repository
            || candidate["candidate_image"] != image
            || !artifact["advisories"]
                .as_array()
                .is_some_and(|advisories| advisories.iter().any(|item| item == advisory))
            || !(check["image"] == image && check["advisory"] == advisory
                || check["log"] == format!("{image} · {advisory} absent"))
        {
            continue;
        }
        // Multiple successful records for one immutable manifest must agree on its platform digest.
        if let Some(previous) = &proof {
            if previous.artifact["image"] != artifact["image"]
                || previous.artifact["digests"] != artifact["digests"]
            {
                return Ok(None);
            }
            continue;
        }
        let artifact = json!({"image":image,"tag":fixed,"digests":digests,"advisories":[advisory]});
        proof = Some(Proof {
            change,
            check: evidence,
            artifact,
        });
    }
    Ok(proof)
}

pub fn replacements(db: &Connection, target: &Target) -> Result<Vec<String>, Error> {
    let mut statement = db.prepare("SELECT DISTINCT json_extract(data,'$.plan.fixed') AS image FROM changes
        WHERE strategy='iac-image' AND json_type(data,'$.plan.fixed')='text' AND json_extract(data,'$.plan.platform')=?1
          AND json_extract(data,'$.finding.type')=?2 AND json_extract(data,'$.finding.advisory')=?3
          AND json_extract(data,'$.finding.package')=?4 ORDER BY image")?;
    let mut rows = statement.query(params![
        target.platform,
        text(&target.finding, "type"),
        text(&target.finding, "advisory"),
        text(&target.finding, "package")
    ])?;
    let mut found = Vec::new();
    while found.len() < 50
        && let Some(row) = rows.next()?
    {
        let candidate: String = row.get(0)?;
        if upstream_proof(db, target, &candidate)?.is_some() {
            found.push(candidate);
        }
    }
    Ok(found)
}

fn preparation_data(target: &Target, fixed: &str, proof: Option<&Proof>) -> Value {
    let mut data = json!({
        "native_iac_preparation":true,"editable":[],"demo":false,"repository":target.repository,"revision":target.revision,
        "source_url":target.source_url,"observed_image":target.observed_image,"finding":target.finding,
        "plan":{"context":target.context,"namespace":target.namespace,"deployment":target.deployment,"container":target.container,
            "file":target.file,"files":[target.file],"current":target.current,"fixed":fixed,"platform":target.platform},
        "upstream_proof":proof.map(|proof|json!({"change":proof.change,"check":proof.check,"artifact":proof.artifact})),
    });
    if let Some(image) = &target.kustomize_image {
        data["plan"]["kustomize_image"] = json!(image);
    }
    if let Some(mapping) = &target.helm_pin {
        data["plan"]["helm_pin"] = json!(mapping);
    }
    if let Some(mapping) = &target.argo_kustomize_pin {
        data["plan"]["argo_kustomize_pin"] = json!(mapping);
        data["plan"]["argo_source_sha256"] = json!(argo_source_sha256(&target.argo_source));
    }
    if target.argo_helm_pin.is_object() {
        data["plan"]["argo_helm_pin"] = target.argo_helm_pin.clone();
        data["plan"]["argo_helm_chart_sha256"] = json!(argo_source_sha256(&target.argo_helm_chart));
        data["plan"]["argo_helm_values_sha256"] =
            json!(argo_source_sha256(&target.argo_helm_values));
    }
    data
}

pub fn enqueue(
    tx: &Transaction<'_>,
    finding: &str,
    fixed: &str,
    actor: &str,
) -> Result<Option<String>, Error> {
    let Some(target) = plan(tx, finding)? else {
        return Ok(None);
    };
    if replacement_reference(&target, fixed).is_none() {
        return Ok(None);
    }
    let proof = upstream_proof(tx, &target, fixed)?;
    let data = preparation_data(&target, fixed, proof.as_ref());
    let existing: Option<String> = tx.query_row("SELECT id FROM changes WHERE finding_id=?1 AND asset_id=?2
        AND strategy='iac-image' AND status IN ('queued','patching','verifying','awaiting_approval','approved','deployed')
        AND json_extract(data,'$.native_iac_preparation')=1 AND json_extract(data,'$.revision')=?3
        AND json_extract(data,'$.plan')=json_extract(?4,'$.plan')
        AND json_extract(data,'$.finding')=json_extract(?4,'$.finding') ORDER BY created_at DESC LIMIT 1",
        params![finding,target.repository_id,target.revision,data.to_string()], |row| row.get(0)).optional()?;
    if let Some(id) = existing {
        return Ok(Some(id));
    }
    let id = random::<12>()?;
    tx.execute(
        "INSERT INTO changes (id,asset_id,finding_id,status,created_at,strategy,data)
        VALUES (?1,?2,?3,'queued',strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),'iac-image',?4)",
        params![id, target.repository_id, finding, data.to_string()],
    )?;
    let mut payload = json!({"id":id});
    let transport = place_job(
        &crate::database::read::Connection::Sqlite(tx),
        &target.repository_id,
        &data,
        &mut payload,
        false,
    )?;
    queue::enqueue(tx, &transport, "prepare-iac-image", &payload, now()?)?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Infrastructure image pin queued.","actor":actor}),
    )?;
    Ok(Some(id))
}

fn snapshot(
    db: &Connection,
    finding: &str,
    fixed: &str,
    expected: &Value,
) -> Result<Option<Candidate>, Error> {
    let Some(target) = plan(db, finding)? else {
        return Ok(None);
    };
    let prior = if expected["upstream_proof"].is_null() {
        None
    } else {
        let Some(proof) = upstream_proof(db, &target, fixed)? else {
            return Ok(None);
        };
        Some(proof)
    };
    Ok(
        matches_preparation(&target, fixed, prior.as_ref(), expected)
            .then_some(Candidate { target, prior }),
    )
}

fn matches_preparation(
    target: &Target,
    fixed: &str,
    proof: Option<&Proof>,
    expected: &Value,
) -> bool {
    if replacement_reference(target, fixed).is_none() {
        return false;
    }
    let mut expected = expected.clone();
    if let Some(fields) = expected.as_object_mut() {
        fields.remove("retry_of");
    }
    preparation_data(target, fixed, proof) == expected
}

pub(crate) fn retry_data(
    db: &Connection,
    finding: &str,
    asset: &str,
    previous: &Value,
) -> Result<Option<Value>, Error> {
    let fixed = text(&previous["plan"], "fixed");
    let Some(candidate) = snapshot(db, finding, fixed, previous)? else {
        return Ok(None);
    };
    Ok((candidate.target.repository_id == asset)
        .then(|| preparation_data(&candidate.target, fixed, candidate.prior.as_ref())))
}

pub fn process(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let Some(id) = job.payload["id"].as_str().filter(|id| hex_id(id, 24)) else {
        return Ok(
            if job.fail(db, now()?, "Invalid infrastructure patch job.")? {
                "failed"
            } else {
                "lease_lost"
            },
        );
    };
    let start = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let candidate = start
        .query_row(
            "SELECT finding_id,status,data,asset_id FROM changes WHERE id=?1 AND strategy='iac-image'
        AND json_extract(data,'$.native_iac_preparation')=1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((finding, status, stored, repository)) = candidate else {
        let completed = job.complete(&start, now()?)?;
        start.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    };
    if !matches!(status.as_str(), "queued" | "patching" | "verifying") {
        let completed = job.complete(&start, now()?)?;
        start.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    }
    if !job.renew(&start, now()?, 3600)? {
        return Ok("lease_lost");
    }
    if status == "queued" {
        transition(
            &start,
            id,
            "patching",
            "Checking the committed Deployment and the pinned upstream image.",
        )?;
    }
    let mut data: Value = serde_json::from_str(&stored)?;
    let fixed = text(&data["plan"], "fixed").to_owned();
    let candidate = snapshot(&start, &finding, &fixed, &data)?;
    let placed = job_placement_matches(
        &crate::database::read::Connection::Sqlite(&start),
        &repository,
        &data,
        &job.payload,
        job.transport(),
    )?;
    start.commit()?;
    let output = if !placed {
        Err(WORKER_CHANGED)
    } else {
        candidate
        .ok_or(
            "The deployment trace or upstream scan evidence changed. Refresh inventory and retry.",
        )
        .and_then(|candidate| {
            let checkout = checkout(db, &candidate.target)?;
            let argo_patch = argo_patch_sqlite(db, &candidate.target, &fixed, checkout.as_ref())?;
            assess(
                candidate,
                &fixed,
                checkout.as_ref(),
                argo_patch,
                |target, reference, pin| scan_candidate(db, target, reference, pin),
            )
        })
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unchanged: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND status IN ('patching','verifying') AND data=?2)",
        params![id,stored], |row|row.get(0))?;
    if !unchanged {
        let completed = job.complete(&tx, now()?)?;
        tx.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    }
    match output {
        Ok(assessment) if snapshot(&tx, &finding, &fixed, &data)?.is_some() => {
            if !job.complete(&tx, now()?)? {
                return Ok("lease_lost");
            }
            transition(
                &tx,
                id,
                "verifying",
                "The candidate changes only the traced container image pin.",
            )?;
            let check = assessment_fields(&mut data, assessment);
            tx.execute(
                "UPDATE changes SET data=?2 WHERE id=?1",
                params![id, data.to_string()],
            )?;
            event(&tx, id, "check", pin_check(&data))?;
            event(&tx, id, "check", check)?;
            transition(
                &tx,
                id,
                "awaiting_approval",
                "Committed image pin and upstream scan verified. Review the infrastructure patch.",
            )?;
            tx.commit()?;
            Ok("completed")
        }
        result => {
            let reason = result.err().unwrap_or("The deployment trace or upstream scan evidence changed. Refresh inventory and retry.");
            if !job.fail(&tx, now()?, reason)? {
                return Ok("lease_lost");
            }
            transition(&tx, id, "failed", reason)?;
            tx.commit()?;
            Ok("failed")
        }
    }
}

pub(crate) fn independent_target(
    db: &Connection,
    finding: &str,
    asset: &str,
    data: &Value,
) -> Result<Option<Target>, Error> {
    Ok(plan(db, finding)?.filter(|target| matches_independent_trace(target, asset, data)))
}

pub(crate) fn independent_scan(
    db: &Connection,
    target: &Target,
    data: &Value,
) -> Result<(), &'static str> {
    rescan_candidate(target, data, |target, reference, fixed| {
        scan_candidate(db, target, reference, fixed)
    })
}

fn scan_candidate(
    db: &Connection,
    target: &Target,
    reference: &str,
    fixed: &str,
) -> Result<Value, &'static str> {
    if target.argo_helm_pin.is_object() {
        crate::registry_scan::assess_commit_tags(
            db,
            &target.observed_image,
            &target.current,
            fixed,
            &target.platform,
            &target.finding,
        )
    } else {
        crate::registry_scan::assess_upstream(
            db,
            reference,
            fixed,
            &target.platform,
            &target.finding,
        )
    }
}

fn matches_independent_trace(target: &Target, asset: &str, data: &Value) -> bool {
    let fixed = text(&data["plan"], "fixed");
    if target.repository_id != asset || replacement_reference(target, fixed).is_none() {
        return false;
    }
    let expected = preparation_data(target, fixed, None);
    [
        "native_iac_preparation",
        "repository",
        "revision",
        "source_url",
        "observed_image",
        "finding",
        "plan",
    ]
    .iter()
    .all(|key| data[key] == expected[key])
}

pub(crate) fn reconstruct_candidate(
    db: &Connection,
    target: &Target,
    data: &Value,
) -> Result<(), &'static str> {
    let checkout = checkout(db, target)?;
    let argo_patch =
        argo_patch_sqlite(db, target, text(&data["plan"], "fixed"), checkout.as_ref())?;
    reconstruct_at(target, data, checkout.as_ref(), argo_patch)
}

fn reconstruct_at(
    target: &Target,
    data: &Value,
    checkout: Option<&crate::remote_git::Checkout>,
    argo_patch: Option<ArgoPatch>,
) -> Result<(), &'static str> {
    let fixed = text(&data["plan"], "fixed");
    let path = checkout.map_or_else(|| Path::new(&target.repository), |checkout| checkout.path());
    let patch = match argo_patch {
        Some(ArgoPatch { patch, render }) => {
            if !data["argo_render"].is_null() && data["argo_render"] != render {
                return Err(
                    "The reconstructed Argo render differs from the recorded source evidence.",
                );
            }
            patch
        }
        None => committed_patch_at(target, fixed, path)?,
    };
    if data["patch"] != patch
        || data["patch_sha256"] != format!("{:x}", Sha256::digest(patch.as_bytes()))
    {
        return Err("The reconstructed manifest patch does not match the recorded candidate.");
    }
    Ok(())
}

fn rescan_candidate(
    target: &Target,
    data: &Value,
    scan: impl FnOnce(&Target, &str, &str) -> Result<Value, &'static str>,
) -> Result<(), &'static str> {
    let fixed = text(&data["plan"], "fixed");
    let reference = replacement_reference(target, fixed)
        .ok_or("Choose a different digest from the same upstream image repository.")?;
    let artifact = scan(target, &reference, fixed)?;
    if artifact != data["image_verification"] || artifact["image"] != data["candidate_image"] {
        return Err(
            "The independently scanned upstream digest and platform do not match the patch evidence.",
        );
    }
    Ok(())
}

fn argo_source_config(source: &Value) -> Value {
    json!({"target":source["target"], "canonical_url":source["canonical_url"],
           "subdirectory":source["subdirectory"], "credential":source["credential"]})
}

pub(crate) fn argo_source_sha256(source: &Value) -> String {
    format!(
        "{:x}",
        Sha256::digest(argo_source_config(source).to_string().as_bytes())
    )
}

fn argo_patch_sqlite(
    db: &Connection,
    target: &Target,
    fixed: &str,
    checkout: Option<&crate::remote_git::Checkout>,
) -> Result<Option<ArgoPatch>, &'static str> {
    let resolve = |reference: &str| crate::secrets::bundle(db, reference);
    if target.argo_helm_pin.is_object() {
        argo_helm_patch(target, fixed, checkout, resolve, |baseline| {
            crate::kubernetes::observe_argo_chart_baseline(db, baseline)
        })
        .map(Some)
    } else {
        argo_patch(target, fixed, checkout, resolve)
    }
}

fn argo_patch(
    target: &Target,
    fixed: &str,
    checkout: Option<&crate::remote_git::Checkout>,
    resolve: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Option<ArgoPatch>, &'static str> {
    let Some(mapping) = &target.argo_kustomize_pin else {
        return Ok(None);
    };
    let deployment =
        checkout.map_or_else(|| Path::new(&target.repository), |checkout| checkout.path());
    let raw = committed_manifest(deployment, &target.revision, &target.file)?;
    let (repository, revision, overlay) = crate::render_comparison::kustomize::application_source(&raw)
        .map_err(|_| "The committed Application needs one supported Kustomize source pinned to a full commit.")?;
    if commit_tag(&target.current).is_some_and(|(_, tag)| tag != revision) {
        return Err(
            "The observed image tag differs from the Application's pinned source commit. Refresh the deployment and its inventory before preparing a patch.",
        );
    }
    let source = &target.argo_source;
    let location = text(source, "target");
    let identity = crate::kubernetes::discovery::trace::identity;
    let canonical = if Path::new(location).is_absolute() {
        text(source, "canonical_url")
    } else {
        location
    };
    let source_identity = identity(canonical);
    if source_identity.is_none() || source_identity != identity(&repository) {
        return Err(
            "The committed Application points to a different source repository. Review the saved source mapping and canonical URL.",
        );
    }
    let scope = text(source, "subdirectory");
    if !scope.is_empty()
        && overlay != scope
        && !overlay
            .strip_prefix(scope)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return Err(
            "The committed Application overlay is outside the configured source directory.",
        );
    }
    let managed = if Path::new(location).is_absolute() {
        None
    } else {
        Some(crate::remote_git::checkout_commit(
            location,
            text(source, "credential"),
            &revision,
            true,
            resolve,
        )?)
    };
    let source_path = managed
        .as_ref()
        .map_or_else(|| Path::new(location), |checkout| checkout.path());
    use crate::render_comparison::{ArgoKustomizePin, prepare_application_pin};
    prepare_application_pin(&ArgoKustomizePin {
        deployment_repository: deployment, application_file: &mapping.file,
        deployment_revision: &target.revision, source_repository: source_path,
        namespace: &target.namespace, deployment: &target.deployment, container: &target.container,
        before: &target.current, after: fixed,
    }).map(|patch| Some(ArgoPatch {
        patch,
        render: json!({"application_file":mapping.file,"deployment_revision":target.revision,
            "source_repository":source_identity,"source_revision":revision,"source_overlay":overlay,
            "baseline_image":target.current,"observed_image":target.observed_image,"replacement_image":fixed}),
    })).map_err(|_| "Could not verify the Argo Kustomize image patch. Check the pinned source commit, renderer, and exact Deployment container.")
}

fn argo_helm_patch(
    target: &Target,
    fixed: &str,
    checkout: Option<&crate::remote_git::Checkout>,
    mut resolve: impl FnMut(&str) -> Result<Value, crate::secrets::Error>,
    mut observe: impl FnMut(
        &crate::kubernetes::ArgoChartBaseline<'_>,
    ) -> Result<crate::kubernetes::ArgoChartEvidence, &'static str>,
) -> Result<ArgoPatch, &'static str> {
    use crate::render_comparison::{
        ArgoHelmManagedSources, ArgoHelmPin, inspect_argo_helm_sources,
        prepare_argo_helm_pin_with_managed_sources, prepare_argo_helm_pin_with_resolved_chart,
    };
    let deployment =
        checkout.map_or_else(|| Path::new(&target.repository), |checkout| checkout.path());
    let sources = inspect_argo_helm_sources(deployment, &target.revision, &target.file, &target.namespace)
        .map_err(|_| "The committed Application needs a supported Git Helm chart and ordered values pinned to a full commit.")?;
    let application = scoped_argo_application(&sources.application);
    let baseline_request = crate::kubernetes::ArgoChartBaseline {
        context: &target.context,
        namespace: &target.namespace,
        deployment: &target.deployment,
        container: &target.container,
        application: &application,
        chart_index: sources.chart_index,
    };
    let chart_baseline = sources
        .chart_branch
        .as_ref()
        .map(|_| observe(&baseline_request))
        .transpose()?;
    let chart_revision = chart_baseline
        .as_ref()
        .map_or(sources.chart_revision.as_str(), |baseline| {
            baseline.chart_revision.as_str()
        });
    let (_, candidate_revision) =
        commit_tag(fixed).ok_or("Supply a full commit-tagged replacement image.")?;
    let (_, baseline_revision) = commit_tag(&target.current)
        .ok_or("The running image declaration needs a full commit tag.")?;
    let advance_values = sources.values_revision == baseline_revision;
    let mut prepare_source = |source: &Value,
                              origin: &str,
                              revision: &str|
     -> Result<Option<crate::remote_git::Checkout>, &'static str> {
        let location = text(source, "target");
        let local = Path::new(location).is_absolute();
        let canonical = if local {
            text(source, "canonical_url")
        } else {
            location
        };
        if crate::remote_git::origin(canonical) != Some(origin) {
            return Err(
                "The committed Helm source differs from its saved repository. Review the repository mapping.",
            );
        }
        if local {
            Ok(None)
        } else {
            crate::remote_git::checkout_commit(
                location,
                text(source, "credential"),
                revision,
                true,
                &mut resolve,
            )
            .map(Some)
        }
    };
    let in_scope = |source: &Value, path: &str| {
        let scope = text(source, "subdirectory");
        scope.is_empty()
            || path == scope
            || path
                .strip_prefix(scope)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if !in_scope(&target.argo_helm_chart, &sources.chart_path)
        || !sources
            .values_files
            .iter()
            .all(|file| in_scope(&target.argo_helm_values, file))
    {
        return Err("The chart or values file is outside its saved repository directory.");
    }
    let chart = prepare_source(
        &target.argo_helm_chart,
        &sources.chart_origin,
        chart_revision,
    )?;
    let values = prepare_source(
        &target.argo_helm_values,
        &sources.values_origin,
        &sources.values_revision,
    )?;
    let candidate_values = if advance_values {
        prepare_source(
            &target.argo_helm_values,
            &sources.values_origin,
            candidate_revision,
        )?
    } else {
        None
    };
    let chart_path = chart.as_ref().map_or_else(
        || Path::new(text(&target.argo_helm_chart, "target")),
        |checkout| checkout.path(),
    );
    let values_path = values.as_ref().map_or_else(
        || Path::new(text(&target.argo_helm_values, "target")),
        |checkout| checkout.path(),
    );
    let pin = ArgoHelmPin {
        deployment_repository: deployment,
        deployment_revision: &target.revision,
        application_file: &target.file,
        chart_repository: chart_path,
        values_repository: values_path,
        namespace: &target.namespace,
        deployment: &target.deployment,
        container: &target.container,
        before: &target.current,
        after: fixed,
        advance_values,
    };
    let managed = ArgoHelmManagedSources {
        chart: chart.as_ref(),
        values: values.as_ref(),
        candidate_values: candidate_values.as_ref(),
    };
    let patch = if chart_baseline.is_some() {
        prepare_argo_helm_pin_with_resolved_chart(&pin, managed, chart_revision)
    } else {
        prepare_argo_helm_pin_with_managed_sources(&pin, managed)
    }.map_err(|_| "The Argo Helm render did not prove the exact proposed image change. Check the chart commit, values, and workload.")?;
    let mut render = json!({
            "application_file":target.file,"deployment_revision":target.revision,
            "chart_repository":sources.chart_origin,"chart_revision":chart_revision,"chart_path":sources.chart_path,
            "values_repository":sources.values_origin,"values_revision":sources.values_revision,
            "candidate_values_revision":if advance_values { candidate_revision } else { &sources.values_revision },
            "values_files":sources.values_files,"baseline_image":target.current,"observed_image":target.observed_image,
            "replacement_image":fixed,
    });
    if let Some(baseline) = &chart_baseline {
        if &observe(&baseline_request)? != baseline {
            return Err(
                "The live Argo Helm chart or Application changed during preparation. Refresh the deployment and retry.",
            );
        }
        let mut after = application.clone();
        after["spec"]["sources"][sources.chart_index]["targetRevision"] = json!(chart_revision);
        after["spec"]["sources"][sources.chart_index]["helm"]["parameters"][0]["value"] =
            json!(candidate_revision);
        if advance_values {
            after["spec"]["sources"][1 - sources.chart_index]["targetRevision"] =
                json!(candidate_revision);
        }
        render["chart_target_revision_before"] = json!(sources.chart_revision);
        render["chart_source_index"] = json!(sources.chart_index);
        render["chart_baseline"] = json!(baseline);
        render["chart_application_before"] = application;
        render["chart_application_after"] = after;
    }
    Ok(ArgoPatch { patch, render })
}

fn scoped_argo_application(app: &Value) -> Value {
    json!({
        "kind":app["kind"],"apiVersion":app["apiVersion"],
        "metadata":{"name":app["metadata"]["name"],"namespace":app["metadata"]["namespace"]},
        "spec":{"sources":app["spec"]["sources"],"destination":app["spec"]["destination"]},
    })
}

pub(crate) fn recheck_argo_helm_chart(
    data: &Value,
    observe: impl FnOnce(
        &crate::kubernetes::ArgoChartBaseline<'_>,
    ) -> Result<crate::kubernetes::ArgoChartEvidence, &'static str>,
) -> Result<(), &'static str> {
    let plan = &data["plan"];
    let render = &data["argo_render"];
    let request = &render["chart_application_before"];
    let baseline = &render["chart_baseline"];
    if baseline.is_null() && request.is_null() && render["chart_target_revision_before"].is_null() {
        return Ok(());
    }
    let index = render["chart_source_index"]
        .as_u64()
        .and_then(|index| usize::try_from(index).ok())
        .filter(|index| *index < 2)
        .ok_or("The approved Argo Helm patch lacks the chart source position. Prepare it again.")?;
    let current = observe(&crate::kubernetes::ArgoChartBaseline {
        context: text(plan, "context"),
        namespace: text(plan, "namespace"),
        deployment: text(plan, "deployment"),
        container: text(plan, "container"),
        application: request,
        chart_index: index,
    })?;
    if json!(current) != *baseline {
        return Err(
            "The live Argo Helm chart, Application, or cluster connection changed after preparation. Prepare and approve the patch again.",
        );
    }
    Ok(())
}

fn committed_patch_at(target: &Target, fixed: &str, path: &Path) -> Result<String, &'static str> {
    if let Some(mapping) = &target.helm_pin {
        use crate::render_comparison::{HelmChart, HelmPin, prepare_helm_pin};
        return prepare_helm_pin(&HelmPin {
            chart: HelmChart::Committed(&mapping.chart), chart_sha256: &mapping.digest,
            release: &mapping.release, namespace: &target.namespace, repository: path,
            revision: &target.revision, values_file: &mapping.values, pin_file: &target.file,
            value_path: &mapping.key, deployment: &target.deployment, container: &target.container,
            before: &target.current, after: fixed,
        }).map_err(|_| "Could not verify the committed Helm image pin. Check the chart digest, values mapping, and exact rendered workload change.");
    }
    if let Some(image) = &target.kustomize_image {
        return crate::render_comparison::kustomize::prepare_image_pin(
            path,
            &target.revision,
            &target.file,
            image,
            &target.current,
            fixed,
            |comparison| {
                comparison.verify_deployment_pin(
                    &target.namespace,
                    &target.deployment,
                    &target.container,
                    &target.current,
                    fixed,
                )
            },
        );
    }
    let raw = committed_manifest(path, &target.revision, &target.file)?;
    let edited = edit_manifest(&raw, target, fixed)?;
    crate::committed::single_line_patch(&target.file, &raw, &edited)
}

fn committed_branch(target: &Target, path: &Path) -> Option<String> {
    if target.source_url.is_empty() {
        return None;
    }
    let branch =
        String::from_utf8(git_bytes(path, &["symbolic-ref", "--quiet", "HEAD"], 256).ok()?).ok()?;
    let branch = branch
        .trim_end()
        .strip_prefix("refs/heads/")
        .filter(|branch| crate::remote_git::valid_base(branch))?;
    let revision =
        String::from_utf8(git_bytes(path, &["rev-parse", "--verify", "HEAD^{commit}"], 256).ok()?)
            .ok()?;
    (revision.trim_end() == target.revision).then(|| branch.to_owned())
}

const CHECKOUT_SETTINGS: &str = "The managed deployment repository needs one matching discovered connection. Review the repository scope in Settings.";
const CHECKOUT_CHANGED: &str = "The managed deployment branch advanced since the scan. Scan it again before preparing the patch.";

fn checkout(
    db: &Connection,
    target: &Target,
) -> Result<Option<crate::remote_git::Checkout>, &'static str> {
    if !target.repository.is_empty() {
        return Ok(None);
    }
    let mut statement = db
        .prepare(
            "SELECT data FROM inventory_connections WHERE kind='repository'
         AND json_extract(data,'$.last_discovery.asset_id')=?1 AND json_extract(data,'$.target')=?2
         AND coalesce(json_extract(data,'$.subdirectory'),'')=coalesce(?3,'')
         AND coalesce(json_extract(data,'$.branch'),'')=coalesce(?4,'') LIMIT 2",
        )
        .map_err(|_| CHECKOUT_SETTINGS)?;
    let rows = statement
        .query_map(
            params![
                target.repository_id,
                target.source_url,
                target.scope,
                target.branch
            ],
            |row| row.get::<_, String>(0),
        )
        .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
        .map_err(|_| CHECKOUT_SETTINGS)?;
    checked_checkout(target, &rows, |settings| {
        crate::remote_git::checkout(db, settings)
    })
}

fn checked_checkout(
    target: &Target,
    rows: &[String],
    fetch: impl FnOnce(&Value) -> Result<crate::remote_git::Checkout, &'static str>,
) -> Result<Option<crate::remote_git::Checkout>, &'static str> {
    let [raw] = rows else {
        return Err(CHECKOUT_SETTINGS);
    };
    let settings: Value = serde_json::from_str(raw).map_err(|_| CHECKOUT_SETTINGS)?;
    if !settings["credential"]
        .as_str()
        .is_some_and(crate::secrets::valid_reference)
    {
        return Err(
            "Choose a managed credential for the HTTPS repository before preparing a deployment patch.",
        );
    }
    let checkout = fetch(&settings)?;
    if checkout.revision() != target.revision {
        return Err(CHECKOUT_CHANGED);
    }
    Ok(Some(checkout))
}

pub(crate) fn committed_manifest(
    repo: &Path,
    revision: &str,
    file: &str,
) -> Result<String, &'static str> {
    if !valid_path(file) {
        return Err("Supply a committed YAML file.");
    }
    crate::committed::text(repo, revision, file)
}

fn now() -> Result<i64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

fn random<const N: usize>() -> Result<String, Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    let mut encoded = String::with_capacity(N * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}")?;
    }
    Ok(encoded)
}

fn transition(db: &Connection, id: &str, to: &str, note: &str) -> Result<(), Error> {
    db.execute("UPDATE changes SET status=?2 WHERE id=?1", params![id, to])?;
    event(db, id, "transition", json!({"to":to,"note":note}))
}

fn event(db: &Connection, id: &str, kind: &str, data: Value) -> Result<(), Error> {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros();
    let audit_id = format!("{timestamp:020}-{}", random::<6>()?);
    db.execute(
        "INSERT INTO audit (id,change_id,kind,created_at,data)
        VALUES (?1,?2,?3,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?4)",
        params![audit_id, id, kind, data.to_string()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Write,
        process::{Command, Stdio},
    };

    use super::*;

    fn reference(digit: &str) -> String {
        format!(
            "harbor.example.test/patchrocket/image@sha256:{}",
            digit.repeat(64)
        )
    }

    fn manifest(current: &str) -> String {
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n  namespace: production\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: \"{current}\" # preserve the pin comment\n        - name: other\n          image: \"{current}\" # leave the sidecar alone\n"
        )
    }

    fn git(repo: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn fixture() -> (tempfile::TempDir, Connection, String, String) {
        let repo = tempfile::tempdir().unwrap();
        git(repo.path(), &["init", "--template="]);
        let current = reference("a");
        let replacement = reference("b");
        let raw = manifest(&current);
        fs::create_dir(repo.path().join("manifests")).unwrap();
        fs::write(repo.path().join("manifests/app.yaml"), raw).unwrap();
        git(repo.path(), &["add", "--", "manifests/app.yaml"]);
        git(
            repo.path(),
            &[
                "-c",
                "user.name=PatchRocket Tests",
                "-c",
                "user.email=tests@example.test",
                "commit",
                "-m",
                "Record static Deployment",
            ],
        );
        let revision = git(repo.path(), &["rev-parse", "HEAD"]);
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let data = json!({"role":"infrastructure","infra_context":"cluster","revision":revision.trim(),"path":repo.path(),
            "infra_report":{"resources":[{"observed":"workload","kind":"Deployment","name":"app","namespace":"production","path":"manifests/app.yaml"}]}});
        for (id, kind, name, data) in [
            ("repo", "repository", "Tracked repo", data),
            ("workload", "workload", "app", json!({})),
            ("pod", "pod", "pod", json!({})),
            (
                "container",
                "container",
                "app",
                json!({"running":true,"reference":current,"scope":"cluster/production"}),
            ),
            (
                "image",
                "image",
                "affected image",
                json!({"digest":current,"platform":"linux/amd64"}),
            ),
        ] {
            db.execute(
                "INSERT INTO assets VALUES (?1,?2,?3,'2026-01-01',?4)",
                params![id, kind, name, data.to_string()],
            )
            .unwrap();
        }
        for (source, target, kind) in [
            ("container", "image", "RUNS"),
            ("pod", "container", "HOSTS"),
            ("workload", "pod", "HOSTS"),
            ("workload", "repo", "DEPLOYED_FROM"),
        ] {
            db.execute(
                "INSERT INTO asset_links VALUES (?1,?2,?3,'2026-01-01','fixture')",
                params![source, target, kind],
            )
            .unwrap();
        }
        let finding = json!({"advisory":"CVE-fixture","type":"alpine","package":"example"});
        db.execute(
            "INSERT INTO findings VALUES ('finding','image','Trivy','2026-01-01',1,?1)",
            [finding.to_string()],
        )
        .unwrap();
        let digest = replacement.split_once('@').unwrap().1;
        let evidence = json!({"plan":{"fixed":replacement,"platform":"linux/amd64"},"candidate_image":replacement,
            "image_verification":{"image":replacement,"tag":replacement,"advisories":["CVE-fixture"],"digests":[digest]},
            "finding":finding});
        db.execute("INSERT INTO changes VALUES ('proven','repo','old-finding','approved','2026-01-01','iac-image',?1)",[evidence.to_string()]).unwrap();
        let audit = json!({"label":"Upstream image rescan","passed":true,"round":0,"log":format!("{replacement} · CVE-fixture absent")});
        db.execute(
            "INSERT INTO audit VALUES ('trace','proven','2026-01-02','check',?1)",
            [audit.to_string()],
        )
        .unwrap();
        (repo, db, current, replacement)
    }

    #[test]
    fn resolves_a_helm_pin_only_for_the_active_discovered_mapping() {
        let (_repo, db, _, fixed) = fixture();
        let mapping = json!({"chart":"chart.tgz","digest":format!("sha256:{}", "a".repeat(64)),
            "release":"app","namespace":"production","deployment":"app","container":"app",
            "values":"generated.yaml","file":"pin.yaml","key":"pins/app"});
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.helm_pin',json(?1),'$.infra_report',json('{}')) WHERE id='repo'",
            [mapping.to_string()],
        ).unwrap();
        assert!(plan(&db, "finding").unwrap().is_none());
        db.execute(
            "INSERT INTO inventory_connections VALUES ('helm','repository','Helm',?1)",
            [json!({"helm_pin":mapping,"last_discovery":{"asset_id":"repo"}}).to_string()],
        )
        .unwrap();
        let target = plan(&db, "finding").unwrap().unwrap();
        assert_eq!(target.file, "pin.yaml");
        let data = preparation_data(&target, &fixed, None);
        assert_eq!(data["plan"]["helm_pin"], mapping);
        assert!(matches_independent_trace(&target, "repo", &data));
        db.execute("DELETE FROM inventory_connections WHERE id='helm'", [])
            .unwrap();
        assert!(plan(&db, "finding").unwrap().is_none());
    }

    fn helm_fixture() -> (tempfile::TempDir, Connection, String) {
        let (repo, db, current, fixed) = fixture();
        let chart = tempfile::tempdir().unwrap();
        fs::create_dir(chart.path().join("templates")).unwrap();
        fs::write(
            chart.path().join("Chart.yaml"),
            "apiVersion: v2\nname: fixture\nversion: 1.0.0\n",
        )
        .unwrap();
        fs::write(
            chart.path().join("templates/deployment.yaml"),
            manifest(&current).replacen(
                &format!("\"{current}\""),
                "{{ .Values.pins.app | quote }}",
                1,
            ),
        )
        .unwrap();
        assert!(
            std::process::Command::new("helm")
                .arg("package")
                .arg(chart.path())
                .arg("--destination")
                .arg(repo.path())
                .output()
                .unwrap()
                .status
                .success()
        );
        fs::write(repo.path().join("generated.yaml"), "{}\n").unwrap();
        fs::write(
            repo.path().join("pin.yaml"),
            format!("pins:\n  app: {current}\n"),
        )
        .unwrap();
        let package = fs::read(repo.path().join("fixture-1.0.0.tgz")).unwrap();
        let digest = format!("sha256:{:x}", Sha256::digest(package));
        git(repo.path(), &["add", "."]);
        git(
            repo.path(),
            &[
                "-c",
                "user.name=Tests",
                "-c",
                "user.email=tests@example.test",
                "commit",
                "-m",
                "Record chart and values",
            ],
        );
        let revision = git(repo.path(), &["rev-parse", "HEAD"]);
        let mapping = json!({"chart":"fixture-1.0.0.tgz","digest":digest,"release":"app",
            "namespace":"production","deployment":"app","container":"app",
            "values":"generated.yaml","file":"pin.yaml","key":"pins/app"});
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.helm_pin',json(?1),'$.revision',?2,'$.infra_report',json('{}')) WHERE id='repo'",
            params![mapping.to_string(),revision.trim()],
        ).unwrap();
        db.execute(
            "INSERT INTO inventory_connections VALUES ('helm','repository','Helm',?1)",
            [json!({"helm_pin":mapping,"last_discovery":{"asset_id":"repo"}}).to_string()],
        )
        .unwrap();
        (repo, db, fixed)
    }

    fn argo_fixture() -> (tempfile::TempDir, tempfile::TempDir, Connection, String) {
        let (repo, db, current, fixed) = fixture();
        let source = tempfile::tempdir().unwrap();
        git(source.path(), &["init"]);
        fs::write(
            source.path().join("kustomization.yaml"),
            "resources: [deployment.yaml]\n",
        )
        .unwrap();
        fs::write(
            source.path().join("deployment.yaml"),
            manifest(&current).replace(
                &format!("image: \"{current}\" # leave the sidecar alone"),
                "image: registry.example.test/sidecar:1 # leave the sidecar alone",
            ),
        )
        .unwrap();
        let commit = |path: &Path| {
            git(path, &["add", "."]);
            git(
                path,
                &[
                    "-c",
                    "user.name=Tests",
                    "-c",
                    "user.email=tests@example.test",
                    "commit",
                    "-m",
                    "Record Argo inputs",
                ],
            );
            git(path, &["rev-parse", "HEAD"]).trim().to_owned()
        };
        let source_revision = commit(source.path());
        let tagged = format!("{}:{source_revision}", current.split_once('@').unwrap().0);
        let source_url = "https://git.example.test/team/source.git";
        fs::write(repo.path().join("app.yaml"), format!(
            "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: app\n  namespace: argocd\nspec:\n  destination:\n    namespace: production\n  source:\n    repoURL: {source_url}\n    targetRevision: {source_revision}\n    path: .\n    kustomize:\n      images:\n      - {tagged}\n"
        )).unwrap();
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.declared_image',?1,'$.image',?2,'$.discovery_state','observed') WHERE id='container'",
            params![tagged,current],
        ).unwrap();
        let revision = commit(repo.path());
        let mapping = json!({"file":"app.yaml","namespace":"production","deployment":"app","container":"app","source_connection":"source"});
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.argo_kustomize_pin',json(?1),'$.revision',?2) WHERE id='repo'",
            params![mapping.to_string(),revision],
        ).unwrap();
        db.execute(
            "INSERT INTO inventory_connections VALUES ('deploy','repository','Deployment',?1)",
            [
                json!({"argo_kustomize_pin":mapping,"last_discovery":{"asset_id":"repo"}})
                    .to_string(),
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO inventory_connections VALUES ('source','repository','Source',?1)",
            [json!({"target":source.path(),"canonical_url":source_url}).to_string()],
        )
        .unwrap();
        (repo, source, db, fixed)
    }

    #[test]
    fn multi_repository_placement_rejects_conflicting_workers() {
        let (_repo, _source, db, fixed) = argo_fixture();
        let target = plan(&db, "finding").unwrap().unwrap();
        let data = preparation_data(&target, &fixed, None);
        let worker = "a".repeat(32);
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.inventory_worker',?1) WHERE id='source'", [&worker],
        ).unwrap();
        let read = crate::database::read::Connection::Sqlite(&db);
        let mut payload = json!({});
        let transport = place_job(&read, "repo", &data, &mut payload, false).unwrap();
        assert_eq!(transport, queue::installation_queue(&worker));
        assert_eq!(payload["argo_source_connection_id"], "source");
        assert!(job_placement_matches(&read, "repo", &data, &payload, &transport).unwrap());
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.target',?1,'$.inventory_worker',?2) WHERE id='deploy'",
            params![target.repository, "b".repeat(32)],
        ).unwrap();
        assert!(!job_placement_matches(&read, "repo", &data, &payload, &transport).unwrap());
        let mut blocked = json!({});
        assert_eq!(
            place_job(&read, "repo", &data, &mut blocked, false).unwrap(),
            "jobs"
        );
        assert_eq!(blocked["placement_conflict"], true);
        assert!(!job_placement_matches(&read, "repo", &data, &blocked, "jobs").unwrap());
    }

    #[test]
    #[ignore = "requires Kustomize and kubectl on the worker PATH"]
    fn prepares_and_reconstructs_a_split_argo_kustomize_pin() {
        let (_repo, source, mut db, fixed) = argo_fixture();
        let source_url = "https://git.example.test/team/source.git";
        let save_source = |db: &Connection, url: &str| {
            db.execute("INSERT OR REPLACE INTO inventory_connections VALUES ('source','repository','Source',?1)",
                [json!({"target":source.path(),"canonical_url":url}).to_string()]).unwrap();
        };
        save_source(&db, "https://git.example.test/team/other.git");
        let target = plan(&db, "finding").unwrap().unwrap();
        assert!(
            argo_patch(&target, &fixed, None, |_| unreachable!())
                .unwrap_err()
                .contains("different source repository")
        );
        save_source(&db, source_url);
        let worker = "a".repeat(32);
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.inventory_worker',?1) WHERE id='source'",
            [&worker],
        ).unwrap();
        let tx = db.transaction().unwrap();
        let id = enqueue(&tx, "finding", &fixed, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        assert!(
            queue::claim(&mut db, "jobs", now().unwrap(), 60)
                .unwrap()
                .is_none()
        );
        let job = queue::claim(
            &mut db,
            &queue::installation_queue(&worker),
            now().unwrap(),
            60,
        )
        .unwrap()
        .unwrap();
        assert_eq!(process(&mut db, &job).unwrap(), "completed");
        let raw: String = db
            .query_row(
                "SELECT data FROM changes WHERE id=?1 AND status='awaiting_approval'",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        let data: Value = serde_json::from_str(&raw).unwrap();
        assert!(data["patch"].as_str().unwrap().contains(&fixed));
        assert_eq!(data["argo_render"]["source_overlay"], ".");
        assert_eq!(data["argo_render"]["application_file"], "app.yaml");
        assert_eq!(
            data["argo_render"]["observed_image"],
            data["observed_image"]
        );
        let render_check: String = db.query_row(
            "SELECT data FROM audit WHERE change_id=?1 AND kind='check' AND json_extract(data,'$.label')='Rendered Argo Kustomize image pin'",
            [&id], |row| row.get(0),
        ).unwrap();
        let render_check: Value = serde_json::from_str(&render_check).unwrap();
        assert_eq!(render_check["argo_render"], data["argo_render"]);
        assert_eq!(render_check["patch_sha256"], data["patch_sha256"]);
        assert!(text(&render_check, "log").contains(text(&data["argo_render"], "source_revision")));
        assert!(
            data["plan"]["current"]
                .as_str()
                .and_then(commit_tag)
                .is_some()
        );
        let target = independent_target(&db, "finding", "repo", &data)
            .unwrap()
            .unwrap();
        reconstruct_candidate(&db, &target, &data).unwrap();
        let mut tampered = data.clone();
        tampered["argo_render"]["source_revision"] = json!("f".repeat(40));
        assert!(
            reconstruct_candidate(&db, &target, &tampered)
                .unwrap_err()
                .contains("recorded source evidence")
        );
        let mut legacy = data.clone();
        legacy.as_object_mut().unwrap().remove("argo_render");
        reconstruct_candidate(&db, &target, &legacy).unwrap();
        let mut edited = data.clone();
        edited["patch"] = json!("different patch");
        db.execute(
            "UPDATE changes SET data=?2 WHERE id=?1",
            params![id, edited.to_string()],
        )
        .unwrap();
        assert!(matches!(
            crate::approval::approve(db.transaction().unwrap(), &id, "reviewer").unwrap(),
            crate::approval::Outcome::Held(reason) if reason.contains("recorded Argo render check")
        ));
        db.execute("UPDATE changes SET data=?2 WHERE id=?1", params![id, raw])
            .unwrap();
        assert!(replacement_reference(&target, &target.observed_image).is_none());
        let mut stale = target.clone();
        let (repository, _) = commit_tag(&target.current).unwrap();
        stale.current = format!("{repository}:{}", "0".repeat(40));
        assert!(
            argo_patch(&stale, &fixed, None, |_| unreachable!())
                .unwrap_err()
                .contains("tag differs")
        );
        let patch = argo_patch(&target, &fixed, None, |_| unreachable!()).unwrap();
        let observed = target.observed_image.clone();
        assert_eq!(
            assess(
                Candidate {
                    target,
                    prior: None
                },
                &fixed,
                None,
                patch,
                |_, _, _| Ok(json!({"image":observed}))
            )
            .err(),
            Some("The replacement resolved to the platform digest already running.")
        );
        save_source(&db, "https://git.example.test/team/other.git");
        assert!(matches!(
            crate::approval::approve(db.transaction().unwrap(), &id, "reviewer").unwrap(),
            crate::approval::Outcome::Held(reason) if reason.contains("source connection")
        ));
        save_source(&db, source_url);
        assert!(matches!(
            crate::approval::approve(db.transaction().unwrap(), &id, "reviewer").unwrap(),
            crate::approval::Outcome::Approved { .. }
        ));
        save_source(&db, "https://git.example.test/team/other.git");
        assert!(
            independent_target(&db, "finding", "repo", &data)
                .unwrap()
                .is_none()
        );
        db.execute(
            "INSERT INTO assets SELECT 'other-repo',kind,'Other repo',observed_at,json_remove(data,'$.argo_kustomize_pin')
             FROM assets WHERE id='repo'",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO asset_links VALUES ('workload','other-repo','DEPLOYED_FROM','2026-01-01','fixture')",
            [],
        ).unwrap();
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.declared_image',json_extract(data,'$.image')) WHERE id='container'",
            [],
        ).unwrap();
        db.execute("DELETE FROM inventory_connections WHERE id='source'", [])
            .unwrap();
        let held = assess_target(&db, "finding").unwrap();
        assert!(held.target.is_none());
        let evidence = held.blocker().unwrap();
        assert_eq!(evidence["unavailable_argo"][0]["file"], "app.yaml");
        assert_eq!(evidence["conflicts"][0]["repository"], "Other repo");
    }

    #[test]
    #[ignore = "requires Helm on the worker PATH"]
    fn prepares_and_reconstructs_a_committed_helm_pin() {
        let (_repo, mut db, fixed) = helm_fixture();
        let tx = db.transaction().unwrap();
        let id = enqueue(&tx, "finding", &fixed, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(process(&mut db, &job).unwrap(), "completed");
        let (status, data): (String, String) = db
            .query_row(
                "SELECT status,data FROM changes WHERE id=?1",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(status, "awaiting_approval");
        let data = serde_json::from_str::<Value>(&data).unwrap();
        assert!(data["patch"].as_str().unwrap().contains(&fixed));
        let target = independent_target(&db, "finding", "repo", &data)
            .unwrap()
            .unwrap();
        reconstruct_candidate(&db, &target, &data).unwrap();
    }

    fn copy_postgres_fixture(fixture: &Connection) -> ::postgres::Client {
        let dsn_file = std::env::var("PATCHROCKET_TEST_POSTGRES_DSN_FILE").unwrap();
        let dsn = fs::read_to_string(dsn_file).unwrap();
        let mut db = crate::database::postgresql::connect(dsn.trim()).unwrap();
        db.batch_execute(
            &include_str!("schema.sql")
                .replace("CREATE TABLE", "CREATE TEMP TABLE")
                .replace(" INTEGER ", " BIGINT "),
        )
        .unwrap();
        db.batch_execute(
            &queue::SCHEMA
                .replace("CREATE TABLE", "CREATE TEMP TABLE")
                .replace(
                    "INTEGER PRIMARY KEY AUTOINCREMENT",
                    "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
                )
                .replace(" INTEGER", " BIGINT")
                .replace(" CHECK (json_valid(payload))", ""),
        )
        .unwrap();
        for (read, insert) in [
            (
                "SELECT json_array(id,kind,name,observed_at,data) FROM assets",
                "INSERT INTO assets VALUES ($1,$2,$3,$4,$5)",
            ),
            (
                "SELECT json_array(source_id,target_id,kind,observed_at,discovery) FROM asset_links",
                "INSERT INTO asset_links VALUES ($1,$2,$3,$4,$5)",
            ),
            (
                "SELECT json_array(id,asset_id,source,last_seen,CAST(active AS TEXT),data) FROM findings",
                "INSERT INTO findings VALUES ($1,$2,$3,$4,$5::text::bigint,$6)",
            ),
            (
                "SELECT json_array(id,asset_id,finding_id,status,created_at,strategy,data) FROM changes",
                "INSERT INTO changes VALUES ($1,$2,$3,$4,$5,$6,$7)",
            ),
            (
                "SELECT json_array(id,change_id,created_at,kind,data) FROM audit",
                "INSERT INTO audit VALUES ($1,$2,$3,$4,$5)",
            ),
            (
                "SELECT json_array(id,kind,name,data) FROM inventory_connections",
                "INSERT INTO inventory_connections VALUES ($1,$2,$3,$4)",
            ),
        ] {
            let mut query = fixture.prepare(read).unwrap();
            for row in query.query_map([], |row| row.get::<_, String>(0)).unwrap() {
                let values: Vec<String> = serde_json::from_str(&row.unwrap()).unwrap();
                let params: Vec<&(dyn ::postgres::types::ToSql + Sync)> =
                    values.iter().map(|value| value as _).collect();
                db.execute(insert, &params).unwrap();
            }
        }
        db
    }

    #[test]
    #[ignore = "requires Kustomize, kubectl and PATCHROCKET_TEST_POSTGRES_DSN_FILE"]
    fn postgres_prepares_argo_pin_and_holds_publication_when_source_changes() {
        let (_repo, _source, fixture, fixed) = argo_fixture();
        let worker = "a".repeat(32);
        fixture.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.inventory_worker',?1) WHERE id='source'",
            [&worker],
        ).unwrap();
        let mut db = copy_postgres_fixture(&fixture);
        let mut tx = db.transaction().unwrap();
        let id = postgres::enqueue(&mut tx, "finding", &fixed, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        assert!(
            crate::postgres_worker::claim(&mut db, "jobs", now().unwrap(), None)
                .unwrap()
                .is_none()
        );
        let job = crate::postgres_worker::claim(
            &mut db,
            &queue::installation_queue(&worker),
            now().unwrap(),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(postgres::process(&mut db, &job).unwrap(), "complete");
        let row = db
            .query_one("SELECT status,data FROM changes WHERE id=$1", &[&id])
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), "awaiting_approval");
        let data: Value = serde_json::from_str(row.get::<_, &str>(1)).unwrap();
        let target = postgres::independent_target(&mut db, "finding", "repo", &data)
            .unwrap()
            .unwrap();
        postgres::reconstruct_candidate(&mut db, &target, &data).unwrap();
        db.execute("DELETE FROM inventory_connections WHERE id='source'", &[])
            .unwrap();
        assert!(matches!(
            crate::approval::approve_postgres(db.transaction().unwrap(), &id, "reviewer", None).unwrap(),
            crate::approval::Outcome::Held(reason) if reason.contains("source connection")
        ));
        assert!(
            postgres::independent_target(&mut db, "finding", "repo", &data)
                .unwrap()
                .is_none()
        );
        db.execute("UPDATE changes SET status='approved' WHERE id=$1", &[&id])
            .unwrap();
        let error =
            crate::publication::postgres::publish(&mut db, &id, "deploy", "main", "operator")
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Argo Kustomize mapping or its source connection changed")
        );
    }

    #[test]
    #[ignore = "requires Helm and PATCHROCKET_TEST_POSTGRES_DSN_FILE"]
    fn postgres_prepares_helm_pin_and_rejects_stale_mapping() {
        let (_repo, fixture, fixed) = helm_fixture();
        let mut db = copy_postgres_fixture(&fixture);
        let mut tx = db.transaction().unwrap();
        let id = postgres::enqueue(&mut tx, "finding", &fixed, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        let job = crate::postgres_worker::claim(&mut db, "jobs", now().unwrap(), None)
            .unwrap()
            .unwrap();
        assert_eq!(postgres::process(&mut db, &job).unwrap(), "complete");
        let row = db
            .query_one("SELECT status,data FROM changes WHERE id=$1", &[&id])
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), "awaiting_approval");
        let data = serde_json::from_str::<Value>(row.get::<_, &str>(1)).unwrap();
        assert!(data["patch"].as_str().unwrap().contains(&fixed));
        let target = postgres::independent_target(&mut db, "finding", "repo", &data)
            .unwrap()
            .unwrap();
        postgres::reconstruct_candidate(&mut db, &target, &data).unwrap();

        db.execute("UPDATE changes SET status='failed' WHERE id=$1", &[&id])
            .unwrap();
        let mut tx = db.transaction().unwrap();
        let stale = postgres::enqueue(&mut tx, "finding", &fixed, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        assert_ne!(id, stale);
        db.execute("DELETE FROM inventory_connections WHERE id='helm'", &[])
            .unwrap();
        let job = crate::postgres_worker::claim(&mut db, "jobs", now().unwrap(), None)
            .unwrap()
            .unwrap();
        assert_eq!(postgres::process(&mut db, &job).unwrap(), "failed");
        assert!(
            postgres::independent_target(&mut db, "finding", "repo", &data)
                .unwrap()
                .is_none()
        );
        db.execute("UPDATE changes SET status='approved' WHERE id=$1", &[&id])
            .unwrap();
        let error = crate::publication::postgres::publish(&mut db, &id, "helm", "main", "operator")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("discovered Helm mapping changed")
        );
        let error = crate::publication::postgres::merge(&mut db, &id, "helm", false, "operator")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("discovered Helm mapping changed")
        );
    }

    #[test]
    fn transformed_deployment_base_is_not_a_static_patch_target() {
        let (_repo, db, _, _) = fixture();
        assert!(plan(&db, "finding").unwrap().is_some());
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.infra_report.resources[0].kustomize_overlays',
                json('[\"overlays/prod/kustomization.yaml\"]')) WHERE id='repo'",
            [],
        )
        .unwrap();
        let assessment = assess_target(&db, "finding").unwrap();
        assert_eq!(assessment.transformed.len(), 1);
        assert_eq!(
            assessment.transformed[0]["overlays"],
            json!(["overlays/prod/kustomization.yaml"])
        );
        assert_eq!(assessment.transformed[0]["file"], "manifests/app.yaml");
        assert!(assessment.target.is_none());
    }

    #[test]
    #[ignore = "requires kubectl kustomize on the worker PATH"]
    fn prepares_and_reconstructs_a_committed_kustomize_pin_and_rejects_a_shared_override() {
        let (repo, mut db, current, replacement) = fixture();
        let (image, digest) = current.split_once('@').unwrap();
        let path = "manifests/kustomization.yaml";
        fs::write(repo.path().join(path), format!(
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [app.yaml]\nimages:\n- name: {image}\n  digest: {digest} # keep the pin comment\n"
        )).unwrap();
        let commit = |db: &Connection, raw: &str| {
            fs::write(repo.path().join("manifests/app.yaml"), raw).unwrap();
            git(repo.path(), &["add", "--", "manifests"]);
            git(
                repo.path(),
                &[
                    "-c",
                    "user.name=PatchRocket Tests",
                    "-c",
                    "user.email=tests@example.test",
                    "commit",
                    "-m",
                    "Record Kustomize fixture",
                ],
            );
            let revision = git(repo.path(), &["rev-parse", "HEAD"]);
            db.execute("UPDATE assets SET data=json_set(data,'$.revision',?1,
                '$.infra_report.resources[0].kustomize_overlays',json(?2),'$.infra_report.kustomize_images',json(?3))
                WHERE id='repo'",
                params![revision.trim(), json!([path]).to_string(), json!([{"path":path,"name":image,"digest":digest}]).to_string()]).unwrap();
        };
        commit(
            &db,
            &manifest(&current).replace(
                &format!("image: \"{current}\" # leave the sidecar alone"),
                "image: registry.example.test/sidecar:1 # leave the sidecar alone",
            ),
        );
        let tx = db.transaction().unwrap();
        let change = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(process(&mut db, &job).unwrap(), "completed");
        let data: String = db
            .query_row(
                "SELECT data FROM changes WHERE id=?1 AND status='awaiting_approval'",
                [&change],
                |row| row.get(0),
            )
            .unwrap();
        let data: Value = serde_json::from_str(&data).unwrap();
        assert!(
            data["patch"]
                .as_str()
                .unwrap()
                .contains("+++ b/manifests/kustomization.yaml")
        );
        assert!(
            data["patch"]
                .as_str()
                .unwrap()
                .contains("# keep the pin comment")
        );
        let target = independent_target(&db, "finding", "repo", &data)
            .unwrap()
            .unwrap();
        reconstruct_candidate(&db, &target, &data).unwrap();

        commit(&db, &manifest(&current));
        let target = plan(&db, "finding").unwrap().unwrap();
        assert_eq!(
            committed_patch_at(&target, &replacement, repo.path()),
            Err("The rendered candidate must change exactly one container image.")
        );
    }

    #[test]
    fn scoped_repository_only_prepares_traced_files_within_its_directory() {
        let (_repo, db, _, replacement) = fixture();
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.subdirectory','manifests') WHERE id='repo'",
            [],
        )
        .unwrap();
        let target = plan(&db, "finding").unwrap().unwrap();
        assert_eq!(target.file, "manifests/app.yaml");
        let patch =
            committed_patch_at(&target, &replacement, Path::new(&target.repository)).unwrap();
        assert!(patch.contains("+++ b/manifests/app.yaml"));
        assert!(patch.contains(&replacement));
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.subdirectory','manifest') WHERE id='repo'",
            [],
        )
        .unwrap();
        assert!(plan(&db, "finding").unwrap().is_none());
    }

    #[test]
    fn traces_the_pod_pin_when_container_status_reports_a_config_id() {
        let (_repo, db, current, _) = fixture();
        let config_id = format!("sha256:{}", "a".repeat(64));
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.declared_image',?1,'$.reference',?2) WHERE id='container'",
            params![current, config_id],
        ).unwrap();
        assert_eq!(plan(&db, "finding").unwrap().unwrap().current, current);
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.declared_image','registry.example/team/app:latest','$.reference',?1) WHERE id='container'",
            [&current],
        ).unwrap();
        assert!(plan(&db, "finding").unwrap().is_none());
    }

    #[test]
    fn managed_deployment_preparation_requires_one_discovered_connection() {
        let (repo, db, _, replacement) = fixture();
        let origin = "https://github.com/example/deployment.git";
        db.execute(
            "UPDATE assets SET data=json_set(json_remove(data,'$.path'),'$.source_url',?1,'$.subdirectory','manifests') WHERE id='repo'",
            [origin],
        ).unwrap();
        let target = plan(&db, "finding").unwrap().unwrap();
        assert_eq!(target.source_url, origin);
        assert!(target.repository.is_empty());
        assert!(replacement_reference(&target, &replacement).is_some());
        git(repo.path(), &["branch", "-M", "release-fixture"]);
        let bare = tempfile::tempdir().unwrap();
        git(
            bare.path(),
            &["clone", "--bare", repo.path().to_str().unwrap(), "."],
        );
        assert_eq!(
            committed_branch(&target, bare.path()).as_deref(),
            Some("release-fixture")
        );
        assert!(
            committed_patch_at(&target, &replacement, bare.path())
                .unwrap()
                .contains(&replacement)
        );
        let error = || checkout(&db, &target).err().unwrap();
        assert_eq!(error(), CHECKOUT_SETTINGS);
        for (id, scope) in [
            ("unrelated", "elsewhere"),
            ("tracked", "manifests"),
            ("duplicate", "manifests"),
        ] {
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,'repository',?1,?2)",
                params![id, json!({"target":origin,"subdirectory":scope,"last_discovery":{"asset_id":"repo"}}).to_string()],
            ).unwrap();
            if id == "tracked" {
                assert!(error().contains("managed credential"));
            } else {
                assert_eq!(error(), CHECKOUT_SETTINGS);
            }
        }
    }

    #[test]
    fn branch_chart_recheck_holds_a_changed_attestation_and_leaves_pinned_attempts_compatible() {
        let revision = "a".repeat(40);
        let chart = || crate::kubernetes::ArgoChartEvidence {
            cluster_connection: "cluster".into(),
            cluster_scope_sha256: "scope".into(),
            application_uid: "app-uid".into(),
            chart_revision: revision.clone(),
            source_revisions: vec![revision.clone(), "b".repeat(40)],
            sources_sha256: "sources".into(),
        };
        let data = json!({
            "plan":{"context":"context","namespace":"production","deployment":"app","container":"web"},
            "argo_render":{"chart_source_index":0,"chart_target_revision_before":"main","chart_baseline":chart(),
                "chart_application_before":{"metadata":{"name":"app","namespace":"argocd"}}}
        });
        assert!(
            recheck_argo_helm_chart(&data, |request| {
                assert_eq!(request.context, "context");
                assert_eq!(request.namespace, "production");
                assert_eq!(request.chart_index, 0);
                assert_eq!(request.application["metadata"]["namespace"], "argocd");
                Ok(chart())
            })
            .is_ok()
        );
        let error = recheck_argo_helm_chart(&data, |_| {
            let mut observed = chart();
            observed.chart_revision = "c".repeat(40);
            Ok(observed)
        })
        .unwrap_err();
        assert!(error.contains("changed after preparation"));
        assert!(
            recheck_argo_helm_chart(&json!({"argo_render":{"chart_revision":revision}}), |_| {
                panic!("Already pinned charts do not need a live branch attestation.")
            })
            .is_ok()
        );
    }

    #[test]
    fn mapped_argo_helm_holds_preparation_instead_of_using_another_declaration() {
        let (_repo, db, _, _) = fixture();
        db.execute_batch(
            r#"INSERT INTO assets SELECT 'other-repo',kind,'Other deployment repo',observed_at,data
             FROM assets WHERE id='repo';
             INSERT INTO asset_links VALUES ('workload','other-repo','DEPLOYED_FROM','2026-01-01','fixture');
             UPDATE assets SET data=json_set(data,'$.argo_helm_pin',json(
                 '{"application_file":"apps/shop.yaml","namespace":"production","deployment":"app","container":"app"}'
             )) WHERE id='repo';"#,
        )
        .unwrap();
        let assessment = assess_target(&db, "finding").unwrap();
        assert!(assessment.target.is_none());
        let evidence = assessment.blocker().unwrap();
        assert_eq!(evidence["mapped_argo_helm"][0]["file"], "apps/shop.yaml");
        assert_eq!(
            evidence["conflicts"][0]["repository"],
            "Other deployment repo"
        );

        db.execute(
            "UPDATE assets SET data=json_set(data,'$.argo_helm_pin.namespace','acceptance') WHERE id='repo'",
            [],
        )
        .unwrap();
        let evidence = assess_target(&db, "finding").unwrap().blocker().unwrap();
        assert!(evidence["mapped_argo_helm"].is_null());
        assert_eq!(evidence["conflicts"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn reports_all_competing_deployment_repositories_without_selecting_a_patch_target() {
        let (_repo, db, _, _) = fixture();
        assert!(plan(&db, "finding").unwrap().is_some());
        db.execute_batch(
            "INSERT INTO assets SELECT 'other-repo',kind,'Other deployment repo',observed_at,data
             FROM assets WHERE id='repo';
             INSERT INTO assets SELECT 'third-repo',kind,'Third deployment repo',observed_at,data
             FROM assets WHERE id='repo';
             INSERT INTO asset_links VALUES ('workload','other-repo','DEPLOYED_FROM','2026-01-01','fixture'),
                 ('workload','third-repo','DEPLOYED_FROM','2026-01-01','fixture');",
        ).unwrap();
        let assessment = assess_target(&db, "finding").unwrap();
        assert_eq!(assessment.conflicts.len(), 3);
        assert!(
            assessment
                .conflicts
                .iter()
                .any(|target| target["repository"] == "Third deployment repo")
        );
        assert!(assessment.target.is_none());
        assert!(plan(&db, "finding").unwrap().is_none());
    }

    #[test]
    fn exact_single_line_edit_preserves_other_documents_and_sidecars() {
        let (_repo, db, current, replacement) = fixture();
        let target = plan(&db, "finding").unwrap().unwrap();
        let before = format!(
            "{}---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: irrelevant\n",
            manifest(&current)
        );
        let edited = edit_manifest(&before, &target, &replacement).unwrap();
        assert_eq!(edited, before.replacen(&current, &replacement, 1));
        assert!(
            edit_manifest(
                &before.replace("namespace: production", "namespace: elsewhere"),
                &target,
                &replacement
            )
            .is_err()
        );
        assert!(
            edit_manifest(
                &before.replace("image: \"", "image: &pin \""),
                &target,
                &replacement
            )
            .is_err()
        );
        assert!(
            edit_manifest(
                &format!("{before}---\n{}", manifest(&current)),
                &target,
                &replacement
            )
            .is_err()
        );
        assert!(
            edit_manifest(
                &before,
                &target,
                &replacement.replace("harbor.example.test", "other.example.test")
            )
            .is_err()
        );
    }

    #[test]
    fn retries_static_preparation_with_the_exact_recorded_proof() {
        let (_repo, mut db, _, replacement) = fixture();
        let tx = db.transaction().unwrap();
        let failed = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        tx.execute("DELETE FROM rust_jobs", []).unwrap();
        tx.execute("UPDATE changes SET status='failed' WHERE id=?1", [&failed])
            .unwrap();
        let next = crate::retry::enqueue(&tx, &failed, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, "prepare-iac-image");
        assert_eq!(process(&mut db, &job).unwrap(), "completed");
        let (status, previous): (String, String) = db
            .query_row(
                "SELECT status,json_extract(data,'$.retry_of') FROM changes WHERE id=?1",
                [&next],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((status, previous), ("awaiting_approval".to_owned(), failed));
    }

    #[test]
    fn queues_new_pinned_image_without_a_prior_assessment() {
        let (_repo, mut db, _, _) = fixture();
        let replacement = reference("c");
        let tx = db.transaction().unwrap();
        let id = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        let stored: String = tx
            .query_row("SELECT data FROM changes WHERE id=?1", [&id], |row| {
                row.get(0)
            })
            .unwrap();
        let stored: Value = serde_json::from_str(&stored).unwrap();
        assert!(stored["upstream_proof"].is_null());
        let candidate = snapshot(&tx, "finding", &replacement, &stored)
            .unwrap()
            .unwrap();
        let assessed = assess(
            candidate,
            &replacement,
            None,
            None,
            |target, reference, fixed| {
                assert_eq!(target.platform, "linux/amd64");
                assert_eq!(reference, replacement);
                assert_eq!(fixed, replacement);
                Err("The pinned upstream image still reports the selected advisory.")
            },
        );
        assert!(assessed.is_err());
    }

    #[test]
    fn reuses_verified_upstream_evidence_for_the_matching_pin() {
        let (repo, mut db, _, replacement) = fixture();
        let target = plan(&db, "finding").unwrap().unwrap();
        assert_eq!(
            replacements(&db, &target).unwrap(),
            std::slice::from_ref(&replacement)
        );
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert!(
            enqueue(
                &tx,
                "finding",
                &reference("c").replace("/patchrocket/image", "/other/image"),
                "operator"
            )
            .unwrap()
            .is_none()
        );
        let id = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        assert_eq!(
            enqueue(&tx, "finding", &replacement, "operator").unwrap(),
            Some(id.clone())
        );
        tx.commit().unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, "prepare-iac-image");
        assert_eq!(process(&mut db, &job).unwrap(), "completed");
        let (status, raw) = db
            .query_row(
                "SELECT status,data FROM changes WHERE id=?1",
                [&id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(status, "awaiting_approval");
        let data: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(data["candidate_image"], replacement);
        assert!(data["deployed_at"].is_null());
        let patch = data["patch"].as_str().unwrap();
        let mut apply = Command::new("git")
            .current_dir(repo.path())
            .args(["apply", "--check", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        apply
            .stdin
            .take()
            .unwrap()
            .write_all(patch.as_bytes())
            .unwrap();
        assert!(apply.wait().unwrap().success());
        let reused: String = db
            .query_row(
                "SELECT json_extract(data,'$.reused_from') FROM audit WHERE change_id=?1
            AND json_extract(data,'$.label')='Upstream image rescan'",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reused, "proven");
    }

    #[test]
    fn late_inventory_or_proof_changes_fail_instead_of_approving_stale_evidence() {
        let (_repo, mut db, _, replacement) = fixture();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let id = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        db.execute(
            "UPDATE audit SET data=json_set(data,'$.passed',json('false')) WHERE id='trace'",
            [],
        )
        .unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(process(&mut db, &job).unwrap(), "failed");
        let state: String = db
            .query_row("SELECT status FROM changes WHERE id=?1", [&id], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(state, "failed");
        assert!(
            replacements(&db, &plan(&db, "finding").unwrap().unwrap())
                .unwrap()
                .is_empty()
        );
    }
}
