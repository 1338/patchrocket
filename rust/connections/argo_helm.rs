use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::database::read::{Connection, Result as ReadResult};

pub(crate) const INVALID: &str = "invalid-argo-helm-pin";
pub(crate) const HELP: &str = "Choose distinct saved chart and values repositories, a Kubernetes context, a workload, and an Application file in scope.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    application_file: String,
    chart_connection: String,
    values_connection: String,
    namespace: String,
    deployment: String,
    container: String,
}

pub(crate) fn setting(
    submitted: Option<&str>,
    saved: &Value,
    infrastructure: bool,
    scope: &str,
    context: &str,
    connection: &str,
) -> Result<Value, &'static str> {
    if submitted == Some("") || !infrastructure && submitted.is_none() {
        return Ok(Value::Null);
    }
    let raw = match submitted {
        Some(raw) => serde_json::from_str(raw).map_err(|_| INVALID)?,
        None => saved.clone(),
    };
    if raw.is_null() {
        return Ok(raw);
    }
    let mapping: Mapping = serde_json::from_value(raw.clone()).map_err(|_| INVALID)?;
    let source_id = |id: &str| {
        id != connection
            && id.len() == 32
            && id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    if !infrastructure
        || context.is_empty()
        || !source_id(&mapping.chart_connection)
        || !source_id(&mapping.values_connection)
        || mapping.chart_connection == mapping.values_connection
        || !crate::iac_preparation::valid_path(&mapping.application_file)
        || !scope.is_empty()
            && !mapping
                .application_file
                .strip_prefix(scope)
                .is_some_and(|rest| rest.starts_with('/'))
        || !crate::kubernetes::dns_label(&mapping.namespace)
        || !crate::release_infrastructure::valid_name(&mapping.deployment)
        || !crate::kubernetes::dns_label(&mapping.container)
    {
        return Err(INVALID);
    }
    Ok(raw)
}

pub(crate) fn valid_sources(db: &Connection<'_>, mapping: &Value) -> ReadResult<bool> {
    let (Some(chart), Some(values)) = (
        mapping["chart_connection"].as_str(),
        mapping["values_connection"].as_str(),
    ) else {
        return Ok(mapping.is_null());
    };
    let records = db.query(
        "SELECT data FROM inventory_connections WHERE kind='repository' AND id IN (?1,?2)",
        &[&chart, &values],
        |row| {
            let raw: String = row.get(0)?;
            let data: Value = serde_json::from_str(&raw)?;
            let target = data["target"].as_str().unwrap_or_default();
            Ok(Path::new(target).is_absolute()
                || crate::remote_git::origin(target).is_some()
                    && data["credential"]
                        .as_str()
                        .is_some_and(crate::secrets::valid_reference))
        },
    )?;
    Ok(records.len() == 2 && records.into_iter().all(|valid| valid))
}
