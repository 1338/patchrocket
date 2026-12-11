use super::*;

pub(super) fn observe(
    store: &mut Store,
    apply: &str,
    path: &str,
    address: &str,
    asset: &str,
) -> Result<Value, Error> {
    if !server::asset_id(apply)
        || !server::asset_id(asset)
        || address.is_empty()
        || address.len() > 1024
        || address.chars().any(char::is_control)
    {
        return Err(
            "Supply the apply audit ID, a Docker resource address, and a container asset ID."
                .into(),
        );
    }
    let bytes = read_plan_json(path)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let (repository, revision) = store
        .read()
        .one(
            "SELECT json_extract(data, '$.repository'), json_extract(data, '$.revision')
         FROM operational_audit WHERE id=? AND kind='infrastructure_plan_apply'
           AND json_extract(data, '$.outcome')='succeeded' AND json_extract(data, '$.digest')=?",
            &[&apply, &digest],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?
        .ok_or("The plan JSON does not match a successful apply report.")?;
    let plan: Value =
        serde_json::from_slice(&bytes).map_err(|_| "Could not read the reviewed plan JSON.")?;
    let (name, expected) = planned_container(&plan, address)?;
    let (context, container) = store.read().one(
        "SELECT json_extract(data, '$.context'), json_extract(data, '$.container') FROM assets
         WHERE id=? AND kind='container' AND name=? AND json_extract(data, '$.scope') IS NULL
           AND json_extract(data, '$.context') IS NOT NULL AND json_extract(data, '$.container') IS NOT NULL",
        &[&asset, &name],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
    )?.ok_or("Choose a recorded standalone Docker container with the name from the plan.")?;
    let runtime = match expected {
        Expected::Running {
            image,
            ports,
            health_test,
        } => deployment::observe_plan_container(
            &context,
            &container,
            name,
            image,
            &ports,
            health_test,
        ),
        Expected::Removed(id) if id == container => {
            deployment::observe_plan_removal(&context, id, name)
        }
        Expected::Removed(_) => {
            return Err(
                "Choose the Docker asset whose container ID matches the delete plan.".into(),
            );
        }
    };
    let mut data = json!({"repository":repository,"revision":revision,"digest":digest,"apply":apply,
        "resource":address,"asset":asset,"context":context,"observed_at_ms":worker::now_millis()});
    match &runtime {
        Ok(evidence) => {
            data["outcome"] = json!("verified");
            data["runtime"] = evidence.clone();
        }
        Err(reason) => {
            data["outcome"] = json!("unverified");
            data["reason"] = json!(reason);
        }
    }
    let id = crate::auth::random_hex::<16>()?;
    let record = data.to_string();
    let at = worker::now();
    match store {
        Store::Sqlite(db) => {
            db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,'infrastructure_docker_observation','Local CLI',?2,?3)",
                rusqlite::params![id, at, record],
            )?;
        }
        Store::Postgres(db) => {
            db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,'infrastructure_docker_observation','Local CLI',$2,$3)",
                &[&id, &at, &record],
            )?;
        }
    };
    if let Err(reason) = runtime {
        return Err(format!("{reason} Observation audit ID {id}.").into());
    }
    Ok(json!({"audit_id":id,"observation":data}))
}

#[derive(Debug, PartialEq)]
enum Expected<'a> {
    Running {
        image: &'a str,
        ports: Vec<deployment::PlannedDockerPort<'a>>,
        health_test: Option<&'a Value>,
    },
    Removed(&'a str),
}

fn planned_container<'a>(plan: &'a Value, address: &str) -> Result<(&'a str, Expected<'a>), Error> {
    let mut changes = plan["resource_changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|change| change["address"] == address && change["deposed"].is_null());
    let change = changes
        .next()
        .ok_or("The plan has no current resource at that exact address.")?;
    if changes.next().is_some()
        || change["mode"] != "managed"
        || change["type"] != "docker_container"
        || !matches!(
            change["provider_name"].as_str(),
            Some(
                "registry.opentofu.org/kreuzwerker/docker"
                    | "registry.terraform.io/kreuzwerker/docker"
            )
        )
    {
        return Err("Choose one managed Docker container from the reviewed plan.".into());
    }
    let actions = change["change"]["actions"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if matches!(actions, [action] if action == "delete") && change["change"]["after"].is_null() {
        let before = &change["change"]["before"];
        let name = before["name"]
            .as_str()
            .ok_or("The delete plan must specify the original container name.")?;
        let id = before["id"]
            .as_str()
            .filter(|id| deployment::digest(id))
            .ok_or("The delete plan must specify the full original Docker container ID.")?;
        return Ok((name, Expected::Removed(id)));
    }
    if !matches!(actions, [action] if action == "create" || action == "update")
        && !matches!(actions, [first, second] if (first == "create" && second == "delete") || (first == "delete" && second == "create"))
    {
        return Err(
            "Choose a planned Docker container create, update, replacement, or deletion.".into(),
        );
    }
    let after = &change["change"]["after"];
    let name = after["name"]
        .as_str()
        .ok_or("The plan must specify the container name.")?;
    let image = after["image"]
        .as_str()
        .filter(|image| deployment::image_id(image))
        .ok_or("The plan must specify an immutable Docker image ID.")?;
    let ports = if after["ports"].is_null() {
        if change["change"]["after_unknown"]["ports"] == true {
            return Err("The plan does not resolve its Docker port bindings.".into());
        }
        Vec::new()
    } else {
        after["ports"]
            .as_array()
            .ok_or("The planned Docker ports must be a list.")?
            .iter()
            .map(planned_port)
            .collect::<Result<Vec<_>, _>>()?
    };
    let health_test = planned_health_test(
        &after["healthcheck"],
        &change["change"]["after_unknown"]["healthcheck"],
    )?;
    Ok((
        name,
        Expected::Running {
            image,
            ports,
            health_test,
        },
    ))
}

fn planned_health_test<'a>(
    configuration: &'a Value,
    unknown: &Value,
) -> Result<Option<&'a Value>, Error> {
    if unknown == true || unknown[0]["test"] == true {
        return Err("The plan does not resolve its Docker health check.".into());
    }
    if configuration.is_null() || configuration.as_array().is_some_and(Vec::is_empty) {
        return Ok(None);
    }
    let Some([check]) = configuration.as_array().map(Vec::as_slice) else {
        return Err("The plan must specify one Docker health check.".into());
    };
    let test = &check["test"];
    if test.is_null() || test.as_array().is_some_and(Vec::is_empty) {
        return Ok(None);
    }
    let Some(tokens) = test.as_array() else {
        return Err("The plan must specify the Docker health check command.".into());
    };
    let known = match tokens.as_slice() {
        [mode] if mode == "NONE" => true,
        [mode, command] if mode == "CMD-SHELL" => command.as_str().is_some_and(|s| !s.is_empty()),
        [mode, command, arguments @ ..] if mode == "CMD" => {
            command.as_str().is_some_and(|s| !s.is_empty())
                && arguments.iter().all(Value::is_string)
        }
        _ => false,
    };
    if !known {
        return Err("The plan must specify a resolved Docker health check command.".into());
    }
    Ok(Some(test))
}

fn planned_port(port: &Value) -> Result<deployment::PlannedDockerPort<'_>, Error> {
    let number = |value: &Value| value.as_u64().and_then(|value| u16::try_from(value).ok());
    let internal = number(&port["internal"])
        .filter(|value| *value != 0)
        .ok_or("The plan must specify the container port.")?;
    let external = if port["external"].is_null() {
        None
    } else {
        let value = number(&port["external"]).ok_or("The planned host port is invalid.")?;
        (value != 0).then_some(value)
    };
    let setting = |key, default| {
        if port[key].is_null() {
            Ok(default)
        } else {
            port[key]
                .as_str()
                .ok_or("The planned Docker port settings are invalid.")
        }
    };
    let ip = setting("ip", "0.0.0.0")?
        .parse()
        .map_err(|_| "The plan must specify a valid Docker host IP.")?;
    let protocol = setting("protocol", "tcp")?;
    if !matches!(protocol, "tcp" | "udp" | "sctp") {
        return Err("The planned Docker port protocol is unsupported.".into());
    }
    Ok(deployment::PlannedDockerPort {
        internal,
        external,
        ip,
        protocol,
    })
}

#[cfg(test)]
#[test]
fn docker_plan_distinguishes_an_inherited_probe_from_an_unresolved_probe() {
    let inherited = json!([{"interval":"1s","test":[]}]);
    assert_eq!(planned_health_test(&inherited, &Value::Null).unwrap(), None);
    assert!(planned_health_test(&inherited, &json!([{"test":true}])).is_err());
}

#[cfg(test)]
#[test]
fn docker_delete_requires_the_original_container_identity() {
    let address = "docker_container.fixture";
    let id = "a".repeat(64);
    let mut plan = json!({"resource_changes":[{
        "address":address,"mode":"managed","type":"docker_container",
        "provider_name":"registry.opentofu.org/kreuzwerker/docker",
        "change":{"actions":["delete"],"before":{"name":"fixture","id":id},"after":null}
    }]});
    assert_eq!(
        planned_container(&plan, address).unwrap(),
        ("fixture", Expected::Removed(&id))
    );
    plan["resource_changes"][0]["change"]["before"]["id"] = json!("short-id");
    assert!(planned_container(&plan, address).is_err());
}
