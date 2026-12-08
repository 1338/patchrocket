use super::*;

const RESOURCES: [(&str, &str); 7] = [
    ("pods", "Pod"),
    ("deployments.apps", "Deployment"),
    ("statefulsets.apps", "StatefulSet"),
    ("daemonsets.apps", "DaemonSet"),
    ("replicasets.apps", "ReplicaSet"),
    ("jobs.batch", "Job"),
    ("cronjobs.batch", "CronJob"),
];
const CONTAINERS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];
const STATUSES: [&str; 3] = [
    "containerStatuses",
    "initContainerStatuses",
    "ephemeralContainerStatuses",
];
const INVALID: &str = "Kubernetes returned incomplete workload or rollback evidence.";

pub(crate) fn references(
    db: &mut postgres::Client,
    settings: &Value,
) -> Result<BTreeSet<String>, &'static str> {
    references_with(settings, |reference| {
        crate::secrets::bundle_postgres(db, reference)
    })
}

pub(crate) fn references_with(
    settings: &Value,
    bundle: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<BTreeSet<String>, &'static str> {
    let (context, auth) = connection_auth(settings)?;
    let scopes = settings_namespaces(settings)?;
    let config = super::super::scoped_config_with(context, &auth, bundle)?;
    let reader = Reader::new(context, config.path());
    let namespaces: Vec<_> = match &scopes {
        Some(scopes) => scopes.iter().map(|name| Some(name.as_str())).collect(),
        None => vec![None],
    };
    let mut references = BTreeSet::new();
    for namespace in namespaces {
        for (resource, kind) in RESOURCES {
            for object in reader.list(namespace, resource, resource)? {
                if object["kind"] != kind
                    || !object["metadata"]["namespace"]
                        .as_str()
                        .is_some_and(|actual| {
                            dns_label(actual) && namespace.is_none_or(|expected| actual == expected)
                        })
                {
                    return Err(INVALID);
                }
                references.extend(images(&object, kind)?);
            }
        }
    }
    Ok(references)
}

fn images(object: &Value, kind: &str) -> Result<Vec<String>, &'static str> {
    let spec = match kind {
        "Pod" => &object["spec"],
        "CronJob" => object
            .pointer("/spec/jobTemplate/spec/template/spec")
            .ok_or(INVALID)?,
        _ => object.pointer("/spec/template/spec").ok_or(INVALID)?,
    };
    let mut references = Vec::new();
    for key in CONTAINERS {
        for container in entries(&spec[key], key == "containers")? {
            references.push(reference(&container["image"])?.to_owned());
        }
    }
    if kind == "Pod" {
        for key in STATUSES {
            for container in entries(&object["status"][key], false)? {
                if !container["state"]["running"].is_null() {
                    let image = reference(&container["imageID"])?;
                    references.push(
                        image
                            .split_once("://")
                            .map_or(image, |(_, value)| value)
                            .to_owned(),
                    );
                }
            }
        }
    }
    Ok(references)
}

fn entries(value: &Value, required: bool) -> Result<&[Value], &'static str> {
    if !required && value.is_null() {
        return Ok(&[]);
    }
    value
        .as_array()
        .filter(|entries| !required || !entries.is_empty())
        .map(Vec::as_slice)
        .ok_or(INVALID)
}

fn reference(value: &Value) -> Result<&str, &'static str> {
    value
        .as_str()
        .filter(|image| {
            !image.is_empty()
                && image.len() <= 2048
                && !image
                    .chars()
                    .any(|character| character.is_whitespace() || character.is_control())
        })
        .ok_or(INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn includes_init_ephemeral_running_and_retained_workload_references() {
        let pod = json!({"spec":{"containers":[{"image":"main"}],"initContainers":[{"image":"init"}],
            "ephemeralContainers":[{"image":"debug"}]},"status":{"containerStatuses":[
            {"state":{"running":{}},"imageID":"docker-pullable://registry.test/main@sha256:example"},
            {"state":{"terminated":{}},"imageID":"old"}]}});
        assert_eq!(
            images(&pod, "Pod").unwrap(),
            ["main", "init", "debug", "registry.test/main@sha256:example"]
        );
        let template = json!({"spec":{"template":{"spec":{"containers":[{"image":"retained"}]}}}});
        assert_eq!(images(&template, "ReplicaSet").unwrap(), ["retained"]);
        assert_eq!(
            images(&json!({"spec":{"jobTemplate":template}}), "CronJob").unwrap(),
            ["retained"]
        );
        assert!(images(&json!({"spec":{"containers":[{}]}}), "Pod").is_err());
    }
}
