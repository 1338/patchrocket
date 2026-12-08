use serde_json::{Value, json};

use crate::{
    database::read::{Connection, Result},
    registry_scan, release_infrastructure, release_poll, release_settings, secrets,
};

pub(crate) fn decorate(
    db: &Connection<'_>,
    id: &str,
    change: &Value,
    admin: bool,
    eligible: bool,
    release: &mut Value,
) -> Result<()> {
    if release.is_null() && !eligible {
        return Ok(());
    }
    let raw = db.one(
        "SELECT data FROM release_tracking WHERE id=?1",
        &[&id],
        |row| row.get::<_, String>(0),
    )?;
    let tracker: Value = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null);
    let settings = &tracker["settings"];
    let result = &tracker["result"];
    if release.is_null()
        && let Some(source) = change["source_url"].as_str()
        && let Some(export) = db.one(
            "SELECT data FROM audit WHERE change_id=?1 AND kind='export' ORDER BY id DESC LIMIT 1",
            &[&id],
            |row| row.get::<_, String>(0),
        )?
    {
        let export: Value = serde_json::from_str(&export)?;
        if let Some(url) = export["url"].as_str()
            && let Some((_, number)) = release_poll::publication(source, url)
        {
            *release = json!({"url":url,"number":number});
        }
    }
    if release.is_null() {
        return Ok(());
    }
    let polling = format!("/settings/release-polling?edit={id}");
    if admin && release["url"].is_string() {
        release["polling_settings_url"] = json!(polling);
    }
    let postgres = !matches!(db, Connection::Sqlite(_));
    if eligible
        && change["source_url"]
            .as_str()
            .zip(release["url"].as_str())
            .is_some_and(|(source, url)| release_poll::publication(source, url).is_some())
        && !matches!(result["status"].as_str(), Some("verified" | "closed"))
    {
        editor(db, id, change, settings, release)?;
    }
    if raw.is_none() {
        return Ok(());
    }
    release["jenkins"] = jenkins(db, settings, admin, postgres)?;
    match result["stage"].as_str() {
        Some("Harbor") => {
            if let Some(host) = registry_host(change) {
                let override_configured = configured(&settings["registry_credential"]);
                let key = registry_scan::credential_key(host);
                let reference = db
                    .one(
                        "SELECT data FROM operator_settings WHERE id=?1",
                        &[&key],
                        |row| row.get::<_, String>(0),
                    )?
                    .map(|raw| serde_json::from_str::<Value>(&raw))
                    .transpose()?;
                let configured = override_configured
                    || reference.is_some_and(|record| configured(&record["reference"]));
                let url = admin.then(|| {
                    if override_configured {
                        polling.clone()
                    } else {
                        settings_url(
                            "/settings/registry-images",
                            "host",
                            host,
                            "#registry-host-credentials",
                        )
                    }
                });
                release["registry"] =
                    json!({"host":host,"configured":configured,"settings_url":url});
            }
        }
        Some("infra repository" | "Argo CD and Kubernetes") => {
            release["delivery"] = delivery(db, settings, result, admin)?;
        }
        _ => {}
    }
    Ok(())
}

fn editor(
    db: &Connection<'_>,
    id: &str,
    change: &Value,
    settings: &Value,
    release: &mut Value,
) -> Result<()> {
    let mut fields = serde_json::Map::new();
    for key in [
        "infra_connection",
        "infra_branch",
        "infra_file",
        "application",
        "namespace",
        "cluster_connection",
        "deployment",
        "container",
    ] {
        fields.insert(key.into(), json!(settings[key].as_str()));
    }
    for key in [
        "bitbucket_credential",
        "jenkins_credential",
        "registry_credential",
    ] {
        fields.insert(
            key.into(),
            json!(
                settings[key]
                    .as_str()
                    .filter(|reference| secrets::valid_reference(reference))
            ),
        );
    }
    fields.insert(
        "jenkins_job".into(),
        json!(
            settings["jenkins_job"]
                .as_str()
                .and_then(release_poll::jenkins_job)
        ),
    );
    let read = |kind: &str| {
        db.query(
            "SELECT id,name,data FROM inventory_connections WHERE kind=?1 ORDER BY lower(name),id",
            &[&kind],
            |row| {
                let raw: String = row.get(2)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    serde_json::from_str::<Value>(&raw)?,
                ))
            },
        )
    };
    let repositories = read("repository")?;
    let clusters = read("cluster")?;
    if settings.is_null() {
        let suggested = super::suggestions::suggest(db, id, change, &repositories, &clusters)?;
        release["suggested_settings"] = json!(!suggested.is_empty());
        fields.extend(suggested);
    }
    release["repositories"] = json!(
        repositories
            .into_iter()
            .filter_map(
                |(id, name, data)| release_infrastructure::connection_value(&data)
                    .map(|_| json!({"id":id,"name":name}))
            )
            .collect::<Vec<_>>()
    );
    release["clusters"] = json!(
        clusters
            .into_iter()
            .map(|(id, name, _)| json!({"id":id,"name":name}))
            .collect::<Vec<_>>()
    );
    release["settings"] = Value::Object(fields);
    release["settings_version"] = json!(release_settings::version(settings));
    Ok(())
}

fn jenkins(db: &Connection<'_>, settings: &Value, admin: bool, postgres: bool) -> Result<Value> {
    let Some(job) = settings["jenkins_job"]
        .as_str()
        .and_then(release_poll::jenkins_job)
    else {
        return Ok(json!({"source":"job_required"}));
    };
    if configured(&settings["jenkins_credential"]) {
        return Ok(json!({"source":"override"}));
    }
    let records = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'jenkins:%' ORDER BY id",
        &[],
        |row| row.get::<_, String>(0),
    )?;
    let (source, server) = match release_poll::jenkins_connection(records, &job)? {
        Some((server, _)) => ("saved_server", server),
        None => (
            "server_required",
            job.split_once("/job/")
                .map_or(job.as_str(), |(server, _)| server)
                .to_owned(),
        ),
    };
    let url = admin.then(|| {
        settings_url(
            if postgres {
                "/settings/delivery-discovery"
            } else {
                "/settings/release-polling"
            },
            "jenkins",
            &server,
            "#jenkins-credentials",
        )
    });
    Ok(json!({"source":source,"server":server,"settings_url":url}))
}

fn registry_host(change: &Value) -> Option<&str> {
    let observed = change["observed_image"].as_str()?;
    registry_scan::validate(observed, "linux/amd64").ok()?;
    observed
        .split_once('/')
        .map(|(host, _)| host)
        .filter(|host| registry_scan::credential_host(host))
}

fn delivery(db: &Connection<'_>, settings: &Value, result: &Value, admin: bool) -> Result<Value> {
    let infrastructure = result["stage"] == "infra repository";
    let (kind, key, path) = if infrastructure {
        ("repository", "infra_connection", "/settings/connections")
    } else {
        ("cluster", "cluster_connection", "/app/clusters")
    };
    let connection = match settings[key].as_str().filter(|value| !value.is_empty()) {
        Some(id) => db.one(
            "SELECT id,name,data FROM inventory_connections WHERE id=?1 AND kind=?2",
            &[&id, &kind],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )?,
        None => None,
    };
    let link = admin.then(|| match &connection {
        Some((id, _, _)) => settings_url(path, "edit", id, ""),
        None => path.to_owned(),
    });
    let public = connection
        .as_ref()
        .map(|(id, name, _)| json!({"id":id,"name":name}));
    if infrastructure {
        let field = if connection
            .as_ref()
            .and_then(|(_, _, raw)| release_infrastructure::connection(raw))
            .is_none()
        {
            Some(key)
        } else {
            [
                "infra_file",
                "application",
                "namespace",
                "deployment",
                "container",
            ]
            .into_iter()
            .find(|field| settings[field].as_str().is_none_or(str::is_empty))
        };
        return Ok(
            json!({"stage":"repository","connection":public,"field":field,"connection_url":link}),
        );
    }
    let Some((id, _, raw)) = connection else {
        return Ok(json!({"stage":"argo","connection":null,"field":key,"connection_url":link}));
    };
    let data: Value = serde_json::from_str(&raw)?;
    let (access, workload_access, workload_scope) =
        crate::kubernetes::release_auth_status(&data, settings["namespace"].as_str());
    Ok(json!({
        "stage":"argo","connection":public,"connection_url":link,
        "argo_url":admin.then(||settings_url(path,"edit",&id,"#cluster-argo-settings")),
        "configured_namespace":data["argo_namespace"].as_str(),"checked_namespace":result["argo_application_namespace"].as_str(),
        "argo_access":access,"workload_access_required":workload_access,"workload_scope_mismatch":workload_scope,
    }))
}

fn configured(reference: &Value) -> bool {
    reference.as_str().is_some_and(secrets::valid_reference)
}

fn settings_url(path: &str, key: &str, value: &str, anchor: &str) -> String {
    let query = serde_urlencoded::to_string([(key, value)]).expect("serializable settings link");
    format!("{path}?{query}{anchor}")
}
