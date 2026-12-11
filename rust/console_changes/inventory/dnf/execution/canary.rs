use super::*;

pub(super) fn arrange(
    db: &ReadConnection<'_>,
    approvals: &mut [Value],
    connection: Option<&str>,
) -> Result<Option<Value>, Error> {
    let Some(connection) = connection else {
        return Ok(None);
    };
    let index = approvals
        .iter()
        .position(|approval| approval["connection"] == connection)
        .ok_or("Choose a canary from the selected hosts.")?;
    let reference = &approvals[index];
    let fields = [
        "package",
        "installed",
        "candidate",
        "artifact_sha256",
        "distribution",
        "release",
    ];
    if fields.iter().any(|field| !reference[field].is_string())
        || approvals.iter().any(|approval| {
            fields
                .iter()
                .any(|field| approval[field] != reference[field])
                || approval["rollback_of"].is_string() != reference["rollback_of"].is_string()
        })
    {
        return Err("A canary batch requires the same Linux release, package transaction, and RPM across all selected hosts. Refresh inventory and review each transaction if needed.".into());
    }
    let host = read_host(db, connection, "")?.ok_or("Choose a saved canary host.")?;
    if !host["service_unit"].is_string() && !host["health_url"].is_string() {
        return Err("Configure a service or HTTP health check for the canary host.".into());
    }
    approvals.swap(0, index);
    Ok(Some(json!({
        "connection":connection, "execution":crate::auth::random_hex::<16>()?,
        "service_unit":host["service_unit"], "health_url":host["health_url"]
    })))
}

pub(super) fn execution_id(canary: Option<&Value>, approval: &Value) -> Result<String, Error> {
    if let Some(execution) = canary
        .filter(|canary| canary["connection"] == approval["connection"])
        .and_then(|canary| canary["execution"].as_str())
    {
        return Ok(execution.to_owned());
    }
    Ok(crate::auth::random_hex::<16>()?)
}

pub(super) enum Hold {
    Waiting(&'static str),
    Stopped(&'static str),
}

impl Hold {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Waiting(reason) | Self::Stopped(reason) => reason,
        }
    }
}

pub(super) fn readiness(
    db: &ReadConnection<'_>,
    execution: &str,
    claim: &Value,
) -> Result<Result<Option<Value>, Hold>, Error> {
    let canary = &claim["canary"];
    if canary.is_null() || canary["execution"] == execution {
        return Ok(Ok(None));
    }
    let Some((id, connection)) = canary["execution"]
        .as_str()
        .zip(canary["connection"].as_str())
    else {
        return Ok(Err(Hold::Stopped("The canary record is incomplete.")));
    };
    dependency(db, id, connection, &claim["batch"])
}

pub(super) fn dependency(
    db: &ReadConnection<'_>,
    id: &str,
    connection: &str,
    batch: &Value,
) -> Result<Result<Option<Value>, Hold>, Error> {
    let Some((_, raw, _)) = latest_claim(db, connection)?.filter(|(latest, _, _)| latest == id)
    else {
        return Ok(Err(Hold::Stopped(
            "The earlier execution has been superseded. Review this batch before proceeding.",
        )));
    };
    let reference: Value = serde_json::from_str(&raw)?;
    if reference["batch"] != *batch {
        return Ok(Err(Hold::Stopped(
            "The earlier execution belongs to a different batch.",
        )));
    }
    let verification = event_for(db, id, VERIFY)?;
    if verification
        .as_ref()
        .is_some_and(|event| event["outcome"] == "unchanged")
        || event_for(db, id, RESULT)?.is_some_and(|event| {
            !matches!(event["outcome"].as_str(), Some("installed" | "unknown"))
        })
    {
        return Ok(Err(Hold::Stopped(
            "The earlier execution ended without installing the approved version. Review this batch before proceeding.",
        )));
    }
    let Some(verified_at) = verification
        .filter(|event| event["outcome"] == "verified")
        .and_then(|event| event["observed_at_ms"].as_i64())
    else {
        return Ok(Err(Hold::Waiting(
            "Verify the earlier host’s installed DNF version to continue.",
        )));
    };
    let Some(host) = read_host(db, connection, "")?
        .filter(|host| reference["settings_binding"] == authorization::binding(host))
    else {
        return Ok(Err(Hold::Stopped(
            "The earlier host’s configuration changed. Review this batch before proceeding.",
        )));
    };
    let observed = &host["boot_observation"];
    if host["last_discovery"]["status"] != "complete"
        || observed["started_at"]
            .as_i64()
            .is_none_or(|at| at <= verified_at)
        || observed["asset_id"] != reference["asset"]
        || observed["machine_hash"] != reference["machine"]
        || observed["dnf_ssh_identity"]["pin"] != reference["known_hosts_sha256"]
        || observed["dnf_ssh_identity"]["port"] != reference["port"]
        || observed["distribution"] != reference["distribution"]
        || observed["release"] != reference["release"]
    {
        return Ok(Err(Hold::Waiting(
            "Collect fresh inventory on the earlier host after verifying its installed version.",
        )));
    }
    if host["service_unit"].is_string()
        && (observed["service"]["unit"] != host["service_unit"]
            || observed["service"]["state"] != "active")
    {
        return Ok(Err(Hold::Waiting(
            "The earlier host’s configured service is not active.",
        )));
    }
    if host["health_url"].is_string()
        && (observed["health"]["url"] != host["health_url"]
            || !observed["health"]["status"]
                .as_u64()
                .is_some_and(|status| (200..300).contains(&status)))
    {
        return Ok(Err(Hold::Waiting(
            "The earlier host’s configured HTTP check is not healthy.",
        )));
    }
    Ok(Ok(Some(json!({
        "execution":id, "connection":connection, "verified_at_ms":verified_at,
        "inventory_started_at":observed["started_at"], "inventory_at":observed["finished_at"],
        "service":observed["service"], "health":observed["health"]
    }))))
}
