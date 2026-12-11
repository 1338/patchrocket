use super::*;

pub(crate) const AUTHORIZE: &str = "ssh_archive_authorize";
pub(crate) const ROLLBACK_AUTHORIZE: &str = "ssh_archive_rollback_authorize";
pub(crate) const REVOKE: &str = "ssh_archive_revoke";
pub(crate) const REVIEW_ERROR: &str = "The ZIP review no longer matches the host or its current authorization. Reopen the host editor to review the current staging records.";

pub(crate) const EXECUTE: &str = "ssh_archive_execute";
pub(crate) const RESTORE: &str = "ssh_archive_restore";
pub(crate) const OBSERVE: &str = "ssh_archive_verify";
pub(crate) const CANCEL_UPLOAD: &str = "ssh_archive_cancel_upload";

pub(crate) fn dashboard_operation(value: &str) -> bool {
    matches!(value, EXECUTE | RESTORE | OBSERVE | CANCEL_UPLOAD)
}

pub(crate) fn action(value: &str) -> bool {
    matches!(value, AUTHORIZE | ROLLBACK_AUTHORIZE | REVOKE)
}

pub(crate) const DEFAULT_HEALTH_HEADER: &str = "x-release-sha256";

pub(crate) fn valid_health_header(header: &str) -> bool {
    (1..=64).contains(&header.len())
        && header
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub(crate) fn health_header(host: &Value) -> &str {
    host["release_archive_health_header"]
        .as_str()
        .filter(|header| valid_health_header(header))
        .unwrap_or(DEFAULT_HEALTH_HEADER)
}

pub(crate) fn ftps_url(value: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(value).ok()?;
    (value.starts_with("ftp://")
        && value.len() <= 512
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.port() != Some(0)
        && !value.contains('@')
        && url.path().ends_with('/')
        && url
            .path()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte)))
    .then_some(url)
}

pub(crate) fn ftps_credentials(bundle: &Value) -> Result<(&str, &str), &'static str> {
    let username = bundle["username"]
        .as_str()
        .filter(|value| !value.is_empty() && !value.contains(':'));
    let password = bundle["password"]
        .as_str()
        .filter(|value| !value.is_empty());
    let credentials = match (username, password) {
        (Some(user), Some(password))
            if !user.chars().chain(password.chars()).any(char::is_control) =>
        {
            Ok((user, password))
        }
        _ => Err("Supply a valid username and password in the managed FTPS credential."),
    }?;
    if let Some(value) = bundle
        .get("ca_certificate")
        .filter(|value| !value.is_null())
    {
        let error = "Supply a PEM-encoded CA certificate or CA bundle for FTPS.";
        let pem = value.as_str().ok_or(error)?;
        let certificates =
            reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|_| error)?;
        if certificates.is_empty() {
            return Err(error);
        }
        let mut verifier = reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false);
        for certificate in certificates {
            verifier = verifier.add_root_certificate(certificate);
        }
        verifier.build().map_err(|_| error)?;
    }
    Ok(credentials)
}

pub(crate) fn ftps_inbox(value: &str) -> bool {
    !value.ends_with('/') && super::valid_release_archive_path(&format!("{value}/archive.zip"))
}

pub(super) fn configure_ftps(form: &Form, data: &mut Value) -> Result<(), Error> {
    for (field, value) in [
        ("archive_ftps_url", &form.archive_ftps_url),
        ("archive_ftps_inbox", &form.archive_ftps_inbox),
        ("archive_ftps_credential", &form.archive_ftps_credential),
    ] {
        if let Some(value) = value.as_deref().map(str::trim) {
            data[field] = json!((!value.is_empty()).then_some(value));
        }
    }
    let url = data["archive_ftps_url"].as_str();
    let inbox = data["archive_ftps_inbox"].as_str();
    let credential = data["archive_ftps_credential"].as_str();
    if url.is_none() && inbox.is_none() && credential.is_none() {
        return Ok(());
    }
    if url.and_then(ftps_url).is_none() {
        return Err("Enter a valid explicit-FTPS directory URL ending in a slash.".into());
    }
    if !inbox.is_some_and(ftps_inbox) {
        return Err("Enter a valid absolute Linux inbox path without a trailing slash.".into());
    }
    if !credential.is_some_and(secrets::valid_reference) {
        return Err("Enter a managed FTPS credential reference in manager:secret format.".into());
    }
    Ok(())
}

pub(crate) fn pin_digest(known_hosts: &str) -> String {
    format!("{:x}", Sha256::digest(known_hosts.trim_end().as_bytes()))
}

pub(crate) fn binding(host: &Value) -> String {
    let mut details = json!([
        host["target"],
        host["port"],
        host["credential"],
        host["release_archive_path"],
        host["service_unit"],
        host["health_url"],
        host["archive_settings_revision"],
    ]);
    let header = health_header(host);
    if header != DEFAULT_HEALTH_HEADER {
        details
            .as_array_mut()
            .expect("settings array")
            .push(json!(header));
    }
    format!("{:x}", Sha256::digest(details.to_string()))
}

pub(crate) fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

struct Authorization {
    id: String,
    stage: String,
    baseline: String,
    rollback_of: Option<String>,
    digest: String,
    window: Value,
}

fn authorization(
    db: &ReadConnection<'_>,
    connection: &str,
) -> Result<Option<Authorization>, Error> {
    db.one(
        "SELECT a.id,json_extract(a.data, '$.stage'),json_extract(a.data, '$.baseline_sha256'),json_extract(a.data, '$.rollback_of'),json_extract(a.data, '$.digest'),a.data
         FROM operational_audit a
         WHERE a.kind IN ('ssh_archive_authorize','ssh_archive_rollback_authorize') AND json_extract(a.data, '$.connection')=?
         AND NOT EXISTS (SELECT 1 FROM operational_audit r
             WHERE json_extract(r.data, '$.authorization')=a.id
             AND (r.kind='ssh_archive_revoke' OR
                 (r.kind='ssh_archive_activate' AND json_extract(r.data, '$.outcome')='activated')))
         ORDER BY a.created_at DESC,a.id DESC LIMIT 1",
        &[&connection],
        |row| {
            Ok(Authorization {
                id: row.get(0)?,
                stage: row.get(1)?,
                baseline: row.get(2)?,
                rollback_of: row.get(3)?,
                digest: row.get(4)?,
                window: serde_json::from_str::<Value>(&row.get::<_, String>(5)?)?["window"].clone(),
            })
        },
    )
}

pub(crate) struct ReleaseReceipt {
    pub(crate) id: String,
    pub(crate) event: Value,
    pub(crate) sequence: i64,
}

pub(crate) fn release_head(
    db: &ReadConnection<'_>,
    connection: &str,
) -> Result<Option<ReleaseReceipt>, Error> {
    let events = db.query(
        "SELECT id,data,created_at,
            CAST(COALESCE(json_extract(data, '$.release_sequence'), '0') AS BIGINT) AS sequence
         FROM operational_audit WHERE kind='ssh_archive_activate'
         AND json_extract(data, '$.connection')=? AND json_extract(data, '$.outcome')='activated'
         ORDER BY sequence DESC,created_at DESC,id DESC LIMIT 2",
        &[&connection],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    )?;
    let Some((id, raw, at, sequence)) = events.first() else {
        return Ok(None);
    };
    if events.get(1).is_some_and(|(_, _, older, previous)| {
        sequence == previous && (*sequence > 0 || at == older)
    }) {
        return Err("The latest SSH archive receipt is ambiguous.".into());
    }
    Ok(Some(ReleaseReceipt {
        id: id.clone(),
        event: serde_json::from_str(raw)?,
        sequence: *sequence,
    }))
}

pub(crate) fn rollback_event(
    current: Option<&ReleaseReceipt>,
    activation: &str,
    stage: &str,
    host: &Value,
) -> Result<Value, Error> {
    let current = current
        .filter(|receipt| {
            receipt.id == activation
                && receipt.event["rollback_of"].is_null()
                && receipt.event["stage"] == stage
        })
        .ok_or("Only the latest forward activation for this host can be rolled back.")?;
    let original = &current.event;
    if original["settings_binding"] != binding(host)
        || original["active_path"] != host["release_archive_path"]
    {
        return Err("Host settings changed since the activation.".into());
    }
    let path = original["active_path"]
        .as_str()
        .filter(|path| super::valid_release_archive_path(path))
        .ok_or("The activation has no valid live ZIP path.")?;
    let authorization = original["authorization"]
        .as_str()
        .filter(|id| id.len() == 32 && crate::onboarding::allowed_id(id))
        .ok_or("The original activation has no valid authorization reference.")?;
    let digest = |field: &str| {
        original[field]
            .as_str()
            .filter(|hash| valid_digest(hash))
            .ok_or("The activation has an invalid ZIP checksum.")
    };
    let before = digest("digest")?;
    let restore = digest("baseline_sha256")?;
    let (parent, _) = path.rsplit_once('/').expect("validated archive path");
    let source_file = format!(".backup-{authorization}.zip");
    let source_path = format!("{parent}/.patchrocket-staging/{source_file}");
    if original["backup_path"] != source_path || before == restore {
        return Err("The activation has no valid rollback copy.".into());
    }
    Ok(json!({
        "connection":original["connection"],"stage":stage,"rollback_of":activation,
        "baseline_sha256":before,"digest":restore,"settings_binding":original["settings_binding"],
        "known_hosts_sha256":original["known_hosts_sha256"],"target":host["target"],
        "port":original["port"],"active_path":path,"staged_path":source_path,"source_file":source_file,
    }))
}

fn activation(db: &ReadConnection<'_>, stage: &str) -> Result<Option<String>, Error> {
    db.one(
        "SELECT id FROM operational_audit WHERE kind='ssh_archive_activate'
         AND json_extract(data, '$.stage')=? AND json_extract(data, '$.outcome')='activated'
         AND json_extract(data, '$.rollback_of') IS NULL LIMIT 1",
        &[&stage],
        |row| row.get::<_, String>(0),
    )
}

fn observation(db: &ReadConnection<'_>, activation: &str) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT data, id FROM operational_audit WHERE kind='ssh_archive_observe'
         AND json_extract(data, '$.activation')=?
         ORDER BY created_at DESC, json_extract(data, '$.order') DESC, id DESC LIMIT 1",
        &[&activation],
        |row| {
            let evidence: Value = serde_json::from_str(&row.get::<_, String>(0)?)?;
            Ok(
                json!({"outcome":evidence["outcome"],"reason":evidence["reason"],
                "observed_at":evidence["observed_at"],"audit_id":row.get::<_, String>(1)?}),
            )
        },
    )
}

fn observed_baseline<'a>(stage: &Value, host: &'a Value) -> Option<&'a str> {
    let evidence = &host["boot_observation"]["release_archive"];
    let checksum = evidence["sha256"]
        .as_str()
        .filter(|digest| valid_digest(digest))?;
    (stage["settings_binding"] == binding(host)
        && stage["known_hosts_sha256"].is_string()
        && evidence["known_hosts_sha256"] == stage["known_hosts_sha256"]
        && evidence["port"] == stage["port"]
        && evidence["path"] == host["release_archive_path"]
        && stage["digest"].as_str().is_some_and(valid_digest))
    .then_some(checksum)
}

fn baseline<'a>(stage: &Value, host: &'a Value) -> Option<&'a str> {
    observed_baseline(stage, host).filter(|checksum| stage["digest"] != *checksum)
}

pub(super) fn recent(
    db: &ReadConnection<'_>,
    connection: &str,
    host: &Value,
) -> Result<Value, Error> {
    let health_configured = host["health_url"].as_str().is_some_and(valid_health_url);
    let active = authorization(db, connection)?;
    let active_stage = active.as_ref().map_or("", |value| value.stage.as_str());
    let latest = release_head(db, connection)?;
    let latest_stage = latest
        .as_ref()
        .and_then(|value| value.event["stage"].as_str())
        .unwrap_or_default();
    let stages = db.query(
        "SELECT id,data,created_at FROM operational_audit
         WHERE kind='ssh_archive_stage' AND json_extract(data, '$.connection')=?
           AND json_extract(data, '$.outcome')='staged'
         ORDER BY (id=?) DESC,(id=?) DESC,created_at DESC,id DESC LIMIT 5",
        &[&connection, &active_stage, &latest_stage],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    let mut reviews = Vec::new();
    for (id, raw, at) in stages {
        let stage: Value = serde_json::from_str(&raw)?;
        let observed_baseline = observed_baseline(&stage, host);
        let current_baseline = observed_baseline.filter(|checksum| stage["digest"] != *checksum);
        let stage_authorization = active.as_ref().filter(|value| value.stage == id);
        let activation = activation(db, &id)?;
        let observed = match &activation {
            Some(id) => observation(db, id)?,
            None => None,
        };
        let restore = activation
            .as_ref()
            .and_then(|receipt| rollback_event(latest.as_ref(), receipt, &id, host).ok());
        let rollback = latest.as_ref().filter(|value| {
            value.event["stage"] == id
                && activation.as_deref() == value.event["rollback_of"].as_str()
                && activation.is_some()
        });
        let rollback_observation = match rollback {
            Some(receipt) => observation(db, &receipt.id)?,
            None => None,
        };
        let verification_job = if latest_stage == id {
            let receipt = rollback
                .map(|value| value.id.as_str())
                .or(activation.as_deref());
            match receipt {
                Some(receipt) => crate::console_changes::inventory::archive::observe::status(
                    db, connection, receipt,
                )?,
                None => None,
            }
        } else {
            None
        };
        let rollback_approved =
            stage_authorization.is_some_and(|value| value.rollback_of.is_some());
        let activation_job = match stage_authorization {
            Some(authorization) => crate::console_changes::inventory::archive::activate::status(
                db,
                connection,
                &authorization.id,
            )?,
            None => None,
        };
        let window = stage_authorization
            .map(|value| &value.window)
            .unwrap_or(&Value::Null);
        let window_state = crate::maintenance_window::state(window, crate::worker::now());
        reviews.push(json!({
            "id": id, "digest": stage["digest"], "created_at": at, "transport":stage["transport"],
            "authorization": stage_authorization.map(|value| &value.id), "activation_job":activation_job,
            "authorization_window": window, "window_occurrence": window_state.occurrence(),
            "window_hold":match window_state {
                crate::maintenance_window::State::Waiting(_) => Some("ZIP activation waits for the maintenance window to open."),
                crate::maintenance_window::State::Closed => Some("The final maintenance window closed. Revoke and authorize again to choose a new window."),
                crate::maintenance_window::State::Invalid => Some("The maintenance schedule is unavailable."),
                _ => None,
            },
            "authorization_current": stage_authorization.is_some_and(|value| if rollback_approved {
                restore.is_some()
            } else {
                current_baseline == Some(&value.baseline)
            }),
            "rollback_approved": rollback_approved, "can_approve_rollback": active.is_none() && restore.is_some(),
            "restore_digest":restore.as_ref().map(|value| &value["digest"]),
            "rollback":rollback.map(|value| &value.id), "rollback_observation":rollback_observation,
            "current_release":latest_stage == id, "verification_job":verification_job,
            "baseline": current_baseline, "activation": activation, "observation": observed,
            "baseline_already_live": observed_baseline.is_some_and(|checksum| stage["digest"] == checksum),
            "can_authorize": health_configured && activation.is_none() && current_baseline.is_some() && active.is_none(),
            "settings_match": stage["settings_binding"] == binding(host),
        }));
    }
    Ok(json!(reviews))
}

pub(super) fn prepare(
    db: &ReadConnection<'_>,
    form: &Form,
    host: &Value,
) -> Result<Option<Value>, Error> {
    if form.actor.is_none()
        || form.archive_stage.len() != 32
        || !crate::onboarding::allowed_id(&form.archive_stage)
    {
        return Err("Choose a staged archive to review.".into());
    }
    let raw = db
        .one(
            "SELECT data FROM operational_audit WHERE id=? AND kind='ssh_archive_stage'
           AND json_extract(data, '$.connection')=? AND json_extract(data, '$.outcome')='staged'",
            &[&form.archive_stage, &form.id],
            |row| row.get::<_, String>(0),
        )?
        .ok_or("The staged ZIP does not belong to this Linux host.")?;
    let stage: Value = serde_json::from_str(&raw)?;
    let active = authorization(db, &form.id)?;
    if form.action == REVOKE {
        let id = active
            .filter(|value| {
                value.id == form.archive_authorization && value.stage == form.archive_stage
            })
            .ok_or("The authorization changed. Refresh the host before revoking it.")?;
        return Ok(Some(
            json!({"connection":form.id,"stage":form.archive_stage,
            "authorization":id.id,"digest":id.digest,
            "rollback_of":id.rollback_of}),
        ));
    }
    let window = json!(crate::maintenance_schedules::select(
        db,
        form,
        crate::worker::now()
    )?);
    if let Some(active) = active {
        let requested_rollback =
            (form.action == ROLLBACK_AUTHORIZE).then_some(form.archive_activation.as_str());
        if active.stage == form.archive_stage
            && active.rollback_of.as_deref() == requested_rollback
            && active.window == window
        {
            return Ok(None);
        }
        return Err(
            "Revoke the existing ZIP authorization before approving another staged ZIP.".into(),
        );
    }
    if form.action == ROLLBACK_AUTHORIZE {
        let latest = release_head(db, &form.id)?;
        let mut rollback = rollback_event(
            latest.as_ref(),
            &form.archive_activation,
            &form.archive_stage,
            host,
        )?;
        if !window.is_null() {
            rollback["window"] = window;
        }
        return Ok(Some(rollback));
    }
    if activation(db, &form.archive_stage)?.is_some() {
        return Err("This staging record already activated a ZIP.".into());
    }
    if !host["health_url"].as_str().is_some_and(valid_health_url) {
        return Err(
            "Configure a loopback HTTP health URL before staging and authorizing the ZIP.".into(),
        );
    }
    let baseline = baseline(&stage, host)
        .filter(|sum| *sum == form.archive_baseline)
        .ok_or("Collect the current ZIP checksum and review the staging record again.")?;
    Ok(Some(json!({
        "connection":form.id, "stage":form.archive_stage, "digest":stage["digest"],
        "baseline_sha256":baseline, "baseline_observed_at":host["boot_observation"]["finished_at"],
        "settings_binding":stage["settings_binding"], "known_hosts_sha256":stage["known_hosts_sha256"],
        "target":host["target"], "port":stage["port"], "active_path":host["release_archive_path"],
        "staged_path":stage["path"],"window":window,
    })))
}

#[test]
fn approval_baseline_rejects_host_settings_and_key_drift() {
    let old = "a".repeat(64);
    let mut host = json!({
        "target":"user@server.test","port":"2222","credential":"vault:ssh",
        "release_archive_path":"/srv/app/current.zip","archive_settings_revision":"first",
        "boot_observation":{"release_archive":{
            "path":"/srv/app/current.zip","sha256":old,
            "known_hosts_sha256":"b".repeat(64),"port":2222
        }}
    });
    let stage = json!({"settings_binding":binding(&host),"digest":"c".repeat(64),
        "known_hosts_sha256":"b".repeat(64),"port":2222});
    assert_eq!(baseline(&stage, &host), Some(old.as_str()));
    let mut same = stage.clone();
    same["digest"] = json!(old);
    assert_eq!(observed_baseline(&same, &host), Some(old.as_str()));
    assert_eq!(baseline(&same, &host), None);
    host["boot_observation"]["release_archive"]["known_hosts_sha256"] = json!("d".repeat(64));
    assert_eq!(baseline(&stage, &host), None);
    host["boot_observation"]["release_archive"]["known_hosts_sha256"] = json!("b".repeat(64));
    host["archive_settings_revision"] = json!("second");
    assert_eq!(baseline(&stage, &host), None);
}

#[test]
fn ftps_credentials_reject_pem_wrappers_without_a_certificate() {
    let mut bundle = json!({"username":"fixture","password":"fixture-password"});
    assert!(ftps_credentials(&bundle).is_ok());
    bundle["ca_certificate"] =
        json!("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----");
    assert_eq!(
        ftps_credentials(&bundle).unwrap_err(),
        "Supply a PEM-encoded CA certificate or CA bundle for FTPS."
    );
}

#[cfg(test)]
#[test]
fn ftps_directory_rejects_embedded_credentials_and_ambiguous_paths() {
    assert!(ftps_url("ftp://files.example.test:2121/releases/").is_some());
    for value in [
        "https://files.example.test/releases/",
        "ftp://user:password@files.example.test/releases/",
        "ftp://files.example.test/releases",
        "ftp://files.example.test/releases/%0a/",
        "ftp://files.example.test/releases/?option=value",
    ] {
        assert!(ftps_url(value).is_none(), "{value}");
    }
    assert!(ftps_inbox("/srv/releases/incoming"));
    assert!(!ftps_inbox("/srv/releases/.patchrocket-staging"));
    assert!(!ftps_inbox("../incoming"));
}
