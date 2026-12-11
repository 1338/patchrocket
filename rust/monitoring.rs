use std::fmt::Write as _;

use axum::{
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::database::read::{Connection, Result};

pub(crate) const PATH: &str = "/settings/monitoring";
pub(crate) const GRAFANA_PATH: &str = "/settings/monitoring/grafana.json";
const GRAFANA_DASHBOARD: &str = include_str!("../resources/monitoring/grafana-operations.json");
pub(crate) const PURPOSE: &str = "settings-monitoring";
const KEY: &str = "monitoring-scrape";

#[derive(Deserialize)]
pub(crate) struct Form {
    pub(crate) _token: String,
    action: String,
    #[serde(default)]
    token: String,
}

fn valid_token(token: &str) -> bool {
    (32..=128).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn digest(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

fn setting(db: &Connection<'_>) -> Result<Option<String>> {
    db.one(
        "SELECT data FROM operator_settings WHERE id=?",
        &[&KEY],
        |row| {
            let data: Value = serde_json::from_str(&row.get::<_, String>(0)?)?;
            Ok(data["digest"].as_str().map(str::to_owned))
        },
    )
    .map(Option::flatten)
}

pub(crate) fn settings(db: &Connection<'_>) -> Result<Value> {
    Ok(
        json!({"enabled":setting(db)?.is_some(),"endpoint":"/metrics","grafana_url":GRAFANA_PATH,
        "grafana_provisioning_url":format!("{GRAFANA_PATH}?format=tar")}),
    )
}

pub(crate) fn replacement(form: &Form) -> Result<Value> {
    match form.action.as_str() {
        "save" if valid_token(&form.token) => Ok(json!({"digest":digest(&form.token)})),
        "revoke" => Ok(json!({})),
        _ => Err("Use a randomly generated token of 32 to 128 URL-safe characters.".into()),
    }
}

pub(crate) fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    value: &Value,
    actor: &str,
) -> Result<()> {
    let changed = tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
        rusqlite::params![KEY,value.to_string()],
    )?;
    if changed != 0 {
        tx.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data)
            VALUES (?1,'monitoring_access_changed',?2,?3,?4)",
            rusqlite::params![
                crate::auth::random_hex::<16>()?,
                actor,
                crate::worker::now(),
                json!({"enabled":value["digest"].is_string()}).to_string()
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn save_postgres(
    tx: &mut postgres::Transaction<'_>,
    value: &Value,
    actor: &str,
) -> Result<()> {
    let changed = tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,$2)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
        &[&KEY,&value.to_string()],
    )?;
    if changed != 0 {
        tx.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data)
            VALUES ($1,'monitoring_access_changed',$2,$3,$4)",
            &[
                &crate::auth::random_hex::<16>()?,
                &actor,
                &crate::worker::now(),
                &json!({"enabled":value["digest"].is_string()}).to_string(),
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn grafana_download() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=patchrocket-operations.json",
            ),
        ],
        GRAFANA_DASHBOARD,
    )
        .into_response()
}

pub(crate) fn grafana_provisioning_download() -> Result<Response> {
    let mut dashboard: Value =
        serde_json::from_str(&GRAFANA_DASHBOARD.replace("${DS_PROMETHEUS}", "${prometheus}"))?;
    let dashboard_object = dashboard
        .as_object_mut()
        .ok_or("Invalid Grafana dashboard.")?;
    dashboard_object.remove("__inputs");
    dashboard_object
        .get_mut("templating")
        .and_then(|templating| templating["list"].as_array_mut())
        .ok_or("Missing Grafana dashboard variables.")?
        .insert(
            0,
            json!({
                "name":"prometheus","label":"Prometheus","type":"datasource",
                "query":"prometheus","refresh":1,"options":[],"current":{}
            }),
        );
    let model = serde_json::to_vec_pretty(&dashboard)?;
    let provider = b"apiVersion: 1\nproviders:\n  - name: PatchRocket\n    type: file\n    disableDeletion: true\n    options:\n      path: /var/lib/grafana/patchrocket\n";
    let readme = b"Copy provisioning/dashboards/patchrocket.yaml into Grafana's provisioning/dashboards directory.\nCopy dashboards/patchrocket-operations.json to /var/lib/grafana/patchrocket/ on the Grafana server,\nor set options.path in the provider file to the directory containing the dashboard.\nRestart Grafana and open PatchRocket Operations. Select the existing Prometheus data source\nthat scrapes PatchRocket, then choose the target. Configure the scrape credential in Prometheus.\n";
    let mut archive = tar::Builder::new(Vec::new());
    for (path, contents) in [
        ("README.txt", readme.as_slice()),
        (
            "provisioning/dashboards/patchrocket.yaml",
            provider.as_slice(),
        ),
        ("dashboards/patchrocket-operations.json", model.as_slice()),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        archive.append_data(&mut header, path, contents)?;
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-tar"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=patchrocket-grafana.tar",
            ),
        ],
        archive.into_inner()?,
    )
        .into_response())
}

pub(crate) fn scrape(db: &Connection<'_>, headers: &HeaderMap) -> Result<Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, token)| scheme.eq_ignore_ascii_case("Bearer") && valid_token(token))
        .map(|(_, token)| token);
    let allowed = match (token, setting(db)?) {
        (Some(token), Some(expected)) => {
            bool::from(digest(token).as_bytes().ct_eq(expected.as_bytes()))
        }
        _ => false,
    };
    if !allowed {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [
                (header::WWW_AUTHENTICATE, "Bearer"),
                (header::CACHE_CONTROL, "no-store"),
            ],
        )
            .into_response());
    }
    let body = metrics(db, crate::worker::now())?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response())
}

fn metrics(db: &Connection<'_>, now: i64) -> Result<String> {
    let jobs = db
        .query(
            "SELECT state, COUNT(*), MIN(eligible_at) FROM (
            SELECT CASE WHEN finished_at IS NOT NULL AND failure IN (?2, ?3, ?4) THEN 'canceled'
                        WHEN finished_at IS NOT NULL AND failure IS NOT NULL THEN 'failed'
                        WHEN finished_at IS NOT NULL THEN 'completed'
                        WHEN lease_until > ?1 THEN 'running'
                        WHEN available_at > ?1 THEN 'delayed'
                        WHEN lease_until IS NOT NULL THEN 'redeliverable'
                        ELSE 'ready' END AS state,
                   CASE WHEN lease_until > available_at THEN lease_until ELSE available_at END AS eligible_at
            FROM rust_jobs
         ) jobs GROUP BY state",
            &[&now, &crate::deployment::placed_observation::CANCELED, &crate::release_poll::CANCELED,
                &crate::console_changes::inventory::archive::staging::CANCELED],
            |row| Ok((row.get::<_, String>(0)?, (row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))),
        )?
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    let seen = db.json_text("data", &["seen"]);
    let stopped = db.json_text("data", &["stopped"]);
    let recent = now - crate::queue::dashboard::RECENT_SECONDS + 1;
    let workers = db
        .one(
            &format!(
                "SELECT COUNT(*) FROM operator_settings WHERE id LIKE 'worker-presence:%'
          AND COALESCE(CAST({stopped} AS TEXT),'false') NOT IN ('1','true')
          AND CAST({seen} AS BIGINT) >= ?"
            ),
            &[&recent],
            |row| row.get::<_, i64>(0),
        )?
        .unwrap_or_default();
    let installation = db.json_text("data", &["installation_id"]);
    let transports = db.json_array_rows("data", Some("transports"));
    let offline_assigned_jobs = db
        .one(
            &format!(
                "SELECT COUNT(*) FROM rust_jobs j
                 WHERE j.finished_at IS NULL AND j.available_at <= ?1
                   AND (j.lease_until IS NULL OR j.lease_until <= ?1)
                   AND (j.queue_name LIKE 'worker-installation:%' OR j.queue_name LIKE 'docker-requests:%')
                   AND NOT EXISTS (
                       SELECT 1 FROM operator_settings WHERE id LIKE 'worker-presence:%'
                         AND COALESCE(CAST({stopped} AS TEXT),'false') NOT IN ('1','true')
                         AND CAST({seen} AS BIGINT) >= ?2
                         AND (j.queue_name = 'worker-installation:' || CAST({installation} AS TEXT)
                              OR (j.queue_name = 'docker-requests:' || CAST({installation} AS TEXT)
                                  AND EXISTS (SELECT 1 FROM {transports} WHERE value = 'docker-requests')))
                   )"
            ),
            &[&now, &recent],
            |row| row.get::<_, i64>(0),
        )?
        .unwrap_or_default();
    let offline_pool_jobs = crate::worker_pools::offline_runnable_jobs(db, now)?;
    let mut output = String::from(
        "# HELP patchrocket_jobs Recorded native jobs by state.\n# TYPE patchrocket_jobs gauge\n",
    );
    for state in [
        "ready",
        "delayed",
        "running",
        "redeliverable",
        "completed",
        "canceled",
        "failed",
    ] {
        writeln!(
            output,
            "patchrocket_jobs{{state=\"{state}\"}} {}",
            jobs.get(state).map_or(0, |&(count, _)| count)
        )
        .expect("formatting into a string cannot fail");
    }
    output.push_str("# HELP patchrocket_oldest_runnable_job_seconds Time the oldest runnable job has been eligible for delivery or redelivery.\n# TYPE patchrocket_oldest_runnable_job_seconds gauge\n");
    for state in ["ready", "redeliverable"] {
        let age = jobs
            .get(state)
            .map_or(0, |&(_, eligible_at)| now.saturating_sub(eligible_at));
        writeln!(
            output,
            "patchrocket_oldest_runnable_job_seconds{{state=\"{state}\"}} {age}"
        )?;
    }
    output.push_str("# HELP patchrocket_active_workers Workers with a recent heartbeat.\n# TYPE patchrocket_active_workers gauge\n");
    writeln!(output, "patchrocket_active_workers {workers}")
        .expect("formatting into a string cannot fail");
    output.push_str("# HELP patchrocket_runnable_jobs_without_assigned_worker Runnable jobs assigned to an installation with no recent worker heartbeat.\n# TYPE patchrocket_runnable_jobs_without_assigned_worker gauge\n");
    writeln!(
        output,
        "patchrocket_runnable_jobs_without_assigned_worker {offline_assigned_jobs}"
    )?;
    output.push_str("# HELP patchrocket_runnable_jobs_without_pool_worker Runnable pool jobs without a recent heartbeat from an enrolled pool-capable worker.\n# TYPE patchrocket_runnable_jobs_without_pool_worker gauge\n");
    writeln!(
        output,
        "patchrocket_runnable_jobs_without_pool_worker {offline_pool_jobs}"
    )?;
    write_exposure(db, &mut output)?;
    write_outcomes(db, &mut output)?;
    write_release_metrics(db, &mut output)?;
    write_zip_release_metrics(db, &mut output)?;
    write_rollout_lead_time(db, &mut output)?;
    write_approval_backlog(db, &mut output, now)?;
    Ok(output)
}

fn write_exposure(db: &Connection<'_>, output: &mut String) -> Result<()> {
    let severity = format!("UPPER({})", db.json_text("data", &["severity"]));
    for (metric, label, description, expression, source, values, fallback) in [
        (
            "patchrocket_inventory_assets",
            "kind",
            "Discovered inventory assets by kind.",
            "kind",
            "assets",
            &[
                "repository",
                "cluster",
                "namespace",
                "workload",
                "image",
                "container",
                "linux",
                "docker",
                "service",
                "binary",
            ][..],
            "other",
        ),
        (
            "patchrocket_active_findings",
            "severity",
            "Active vulnerability findings by severity.",
            severity.as_str(),
            "findings WHERE active = 1",
            &["CRITICAL", "HIGH", "MEDIUM", "LOW"][..],
            "UNKNOWN",
        ),
    ] {
        let allowed = values
            .iter()
            .map(|value| format!("'{value}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT CASE WHEN {expression} IN ({allowed}) THEN {expression} ELSE '{fallback}' END AS bucket,
                    COUNT(*) FROM {source} GROUP BY bucket"
        );
        let counts: std::collections::BTreeMap<_, _> = db
            .query(&sql, &[], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .into_iter()
            .collect();
        writeln!(
            output,
            "# HELP {metric} {description}\n# TYPE {metric} gauge"
        )?;
        for value in values.iter().copied().chain([fallback]) {
            writeln!(
                output,
                "{metric}{{{label}=\"{value}\"}} {}",
                counts.get(value).copied().unwrap_or_default()
            )?;
        }
    }
    Ok(())
}

fn write_outcomes(db: &Connection<'_>, output: &mut String) -> Result<()> {
    let outcome = db.json_text("data", &["outcome"]);
    let scans = db
        .query(
            &format!(
                "SELECT kind,{outcome},COUNT(*),MAX(created_at) FROM operational_audit
                  WHERE kind IN ('on_demand_asset_scan','scheduled_asset_scan')
                    AND {outcome} IN ('complete','failed','superseded')
                  GROUP BY kind,{outcome}"
            ),
            &[],
            |row| {
                Ok((
                    (row.get::<_, String>(0)?, row.get::<_, String>(1)?),
                    (row.get::<_, i64>(2)?, row.get::<_, i64>(3)?),
                ))
            },
        )?
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    let origin = db.json_text("data", &["rollback_of"]);
    let verification = db
        .query(
            &format!(
                "SELECT manager,operation,outcome,COUNT(*) FROM (
            SELECT 'apt' AS manager, CASE WHEN {origin} IS NULL THEN 'upgrade' ELSE 'rollback' END AS operation,
                CASE WHEN kind = 'vm_package.verified' THEN 'verified' ELSE 'unverified' END AS outcome
            FROM audit WHERE kind IN ('vm_package.verified','vm_package.unverified')
            UNION ALL
            SELECT 'dnf', CASE WHEN {origin} IS NULL THEN 'upgrade' ELSE 'rollback' END, {outcome}
            FROM operational_audit WHERE kind='linux_dnf_verify' AND {outcome} IN ('verified','unverified')
         ) events GROUP BY manager,operation,outcome"
            ),
            &[],
            |row| {
                Ok((
                    (row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?),
                    row.get::<_, i64>(3)?,
                ))
            },
        )?
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    let scans_by_trigger = [
        ("manual", "on_demand_asset_scan"),
        ("scheduled", "scheduled_asset_scan"),
    ];
    output.push_str("# HELP patchrocket_scan_records Retained asset scan result records.\n# TYPE patchrocket_scan_records gauge\n");
    for (trigger, kind) in scans_by_trigger {
        for outcome in ["complete", "failed", "superseded"] {
            let count = scans
                .get(&(kind.to_owned(), outcome.to_owned()))
                .map_or(0, |(count, _)| *count);
            writeln!(
                output,
                "patchrocket_scan_records{{trigger=\"{trigger}\",outcome=\"{outcome}\"}} {count}"
            )
            .expect("formatting into a string cannot fail");
        }
    }
    output.push_str("# HELP patchrocket_last_successful_scan_timestamp_seconds Last recorded successful asset scan by trigger, or zero.\n# TYPE patchrocket_last_successful_scan_timestamp_seconds gauge\n");
    for (trigger, kind) in scans_by_trigger {
        let timestamp = scans
            .get(&(kind.to_owned(), "complete".to_owned()))
            .map_or(0, |(_, at)| *at);
        writeln!(output,"patchrocket_last_successful_scan_timestamp_seconds{{trigger=\"{trigger}\"}} {timestamp}")
            .expect("formatting into a string cannot fail");
    }
    for (manager, label) in [("apt", "APT"), ("dnf", "DNF")] {
        writeln!(
            output,
            "# HELP patchrocket_{manager}_verification_records Retained {label} verification result records.\n# TYPE patchrocket_{manager}_verification_records gauge"
        ).expect("formatting into a string cannot fail");
        for operation in ["upgrade", "rollback"] {
            for outcome in ["verified", "unverified"] {
                let count = verification
                    .get(&(manager.to_owned(), operation.to_owned(), outcome.to_owned()))
                    .copied()
                    .unwrap_or_default();
                writeln!(output,"patchrocket_{manager}_verification_records{{operation=\"{operation}\",outcome=\"{outcome}\"}} {count}")
                    .expect("formatting into a string cannot fail");
            }
        }
    }
    Ok(())
}

fn write_release_metrics(db: &Connection<'_>, output: &mut String) -> Result<()> {
    let status = db.json_text("data", &["result", "status"]);
    let tracker_states = db
        .query(
            &format!(
                "SELECT state, COUNT(*) FROM (
            SELECT CASE WHEN {status} IN ('waiting','blocked','verified','closed') THEN {status}
                        WHEN {status} IS NULL OR {status}='' THEN 'pending'
                        ELSE 'unknown' END AS state FROM release_tracking
            ) tracked GROUP BY state"
            ),
            &[],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )?
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    output.push_str("# HELP patchrocket_release_trackers Current release trackers by recorded result.\n# TYPE patchrocket_release_trackers gauge\n");
    for state in [
        "pending", "waiting", "blocked", "verified", "closed", "unknown",
    ] {
        let count = tracker_states.get(state).copied().unwrap_or_default();
        writeln!(
            output,
            "patchrocket_release_trackers{{state=\"{state}\"}} {count}"
        )
        .expect("formatting into a string cannot fail");
    }

    let label = db.json_text("a.data", &["label"]);
    let passed = db.json_text("a.data", &["passed"]);
    let checks = db
        .query(
            &format!(
                "SELECT check_type,outcome,COUNT(*) FROM (
            SELECT CASE
                WHEN a.kind IN ('rollout_scope_rejected','rollout_unavailable')
                THEN CASE WHEN c.strategy = 'iac-image' THEN 'iac' ELSE 'kubernetes' END
                ELSE CASE {label}
                WHEN 'Running Docker image' THEN 'docker'
                WHEN 'Rollback Docker image' THEN 'docker_rollback'
                WHEN 'Kubernetes running image' THEN 'kubernetes'
                WHEN 'IaC rollout digest' THEN 'iac'
                END
            END AS check_type,
            CASE WHEN a.kind = 'rollout_scope_rejected' THEN 'held'
                 WHEN a.kind = 'rollout_unavailable' THEN 'unavailable'
                 WHEN CAST({passed} AS TEXT) IN ('1','true') THEN 'passed'
                 WHEN CAST({passed} AS TEXT) IN ('0','false') THEN 'failed' END AS outcome
            FROM audit a LEFT JOIN changes c ON c.id = a.change_id
            WHERE a.kind IN ('rollout_scope_rejected','rollout_unavailable')
              OR (a.kind IN ('check','rollout_check')
                AND {label} IN ('Running Docker image','Rollback Docker image',
                            'Kubernetes running image','IaC rollout digest'))
        ) observed WHERE outcome IS NOT NULL GROUP BY check_type,outcome"
            ),
            &[],
            |row| {
                Ok((
                    (row.get::<_, String>(0)?, row.get::<_, String>(1)?),
                    row.get::<_, i64>(2)?,
                ))
            },
        )?
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    output.push_str("# HELP patchrocket_runtime_check_records Retained runtime verification check records.\n# TYPE patchrocket_runtime_check_records gauge\n");
    let observation_outcomes = ["passed", "failed"];
    let kubernetes_outcomes = ["passed", "failed", "held", "unavailable"];
    for (check_type, outcomes) in [
        ("docker", observation_outcomes.as_slice()),
        ("docker_rollback", observation_outcomes.as_slice()),
        ("kubernetes", kubernetes_outcomes.as_slice()),
        ("iac", kubernetes_outcomes.as_slice()),
    ] {
        for &outcome in outcomes {
            let count = checks
                .get(&(check_type.to_owned(), outcome.to_owned()))
                .copied()
                .unwrap_or_default();
            writeln!(output,"patchrocket_runtime_check_records{{runtime=\"{check_type}\",outcome=\"{outcome}\"}} {count}")
                .expect("formatting into a string cannot fail");
        }
    }
    Ok(())
}

fn write_zip_release_metrics(db: &Connection<'_>, output: &mut String) -> Result<()> {
    let outcome = db.json_text("data", &["outcome"]);
    let rollback = db.json_text("data", &["rollback_of"]);
    let counts = db.query(
        &format!(
            "SELECT operation, outcome, COUNT(*) FROM (
                SELECT CASE kind
                    WHEN 'ssh_archive_stage' THEN 'staging'
                    WHEN 'ssh_archive_activate' THEN
                        CASE WHEN {rollback} IS NULL THEN 'activation' ELSE 'rollback' END
                    WHEN 'ssh_archive_observe' THEN
                        CASE WHEN {rollback} IS NULL THEN 'verification' ELSE 'rollback_verification' END
                END AS operation, {outcome} AS outcome
                FROM operational_audit
                WHERE kind IN ('ssh_archive_stage','ssh_archive_activate','ssh_archive_observe')
            ) zip WHERE outcome IS NOT NULL GROUP BY operation, outcome"
        ),
        &[],
        |row| Ok(((row.get::<_, String>(0)?, row.get::<_, String>(1)?), row.get::<_, i64>(2)?)),
    )?.into_iter().collect::<std::collections::BTreeMap<_, _>>();
    output.push_str("# HELP patchrocket_zip_release_records Retained ZIP release outcome records.\n# TYPE patchrocket_zip_release_records gauge\n");
    let swaps = ["activated", "held", "unconfirmed"];
    let observations = ["verified", "unverified"];
    for (operation, outcomes) in [
        ("staging", ["staged", "failed"].as_slice()),
        ("activation", swaps.as_slice()),
        ("rollback", swaps.as_slice()),
        ("verification", observations.as_slice()),
        ("rollback_verification", observations.as_slice()),
    ] {
        for &outcome in outcomes {
            let count = counts
                .get(&(operation.to_owned(), outcome.to_owned()))
                .copied()
                .unwrap_or_default();
            writeln!(output, "patchrocket_zip_release_records{{operation=\"{operation}\",outcome=\"{outcome}\"}} {count}")
                .expect("formatting into a string cannot fail");
        }
    }
    Ok(())
}

fn write_rollout_lead_time(db: &Connection<'_>, output: &mut String) -> Result<()> {
    let mut durations: Vec<i64> = crate::read_api::verified_runtime_observations(db)?
        .into_values()
        .flatten()
        .collect();
    durations.sort_unstable();
    output.push_str("# HELP patchrocket_verified_rollout_lead_time_samples Changes with a recorded successful runtime observation and valid timestamps.\n# TYPE patchrocket_verified_rollout_lead_time_samples gauge\n");
    writeln!(
        output,
        "patchrocket_verified_rollout_lead_time_samples {}",
        durations.len()
    )
    .expect("formatting into a string cannot fail");
    output.push_str("# HELP patchrocket_verified_rollout_lead_time_seconds Seconds from change creation to its first successful runtime observation.\n# TYPE patchrocket_verified_rollout_lead_time_seconds gauge\n");
    let count = durations.len();
    if count > 0 {
        let median = (durations[(count - 1) / 2] as f64 + durations[count / 2] as f64) / 2.0;
        let p90 = durations[(count * 9).div_ceil(10) - 1];
        writeln!(
            output,
            "patchrocket_verified_rollout_lead_time_seconds{{stat=\"median\"}} {median}"
        )
        .expect("formatting into a string cannot fail");
        writeln!(
            output,
            "patchrocket_verified_rollout_lead_time_seconds{{stat=\"p90\"}} {p90}"
        )
        .expect("formatting into a string cannot fail");
    }
    Ok(())
}

fn write_approval_backlog(db: &Connection<'_>, output: &mut String, now: i64) -> Result<()> {
    let latest = crate::approval::pending_wait_starts(db, now)?;
    let ages = latest
        .values()
        .filter_map(|entered| entered.map(|entered| now - entered));
    let (dated, oldest) = ages.fold((0, None::<i64>), |(count, oldest), age| {
        (count + 1, oldest.max(Some(age)))
    });
    output.push_str("# HELP patchrocket_pending_remediation_approvals Current remediation attempts awaiting approval by availability of a recorded wait start.\n# TYPE patchrocket_pending_remediation_approvals gauge\n");
    writeln!(
        output,
        "patchrocket_pending_remediation_approvals{{wait_start=\"recorded\"}} {dated}"
    )?;
    writeln!(
        output,
        "patchrocket_pending_remediation_approvals{{wait_start=\"unknown\"}} {}",
        latest.len() - dated
    )?;
    output.push_str("# HELP patchrocket_unassigned_remediation_approvals Current remediation attempts awaiting approval without an owner.\n# TYPE patchrocket_unassigned_remediation_approvals gauge\n");
    writeln!(
        output,
        "patchrocket_unassigned_remediation_approvals {}",
        crate::approval::unassigned_pending_count(db)?
    )?;
    output.push_str("# HELP patchrocket_oldest_remediation_approval_wait_seconds Age of the oldest current approval wait with a recorded start.\n# TYPE patchrocket_oldest_remediation_approval_wait_seconds gauge\n");
    if let Some(oldest) = oldest {
        writeln!(
            output,
            "patchrocket_oldest_remediation_approval_wait_seconds {oldest}"
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn queue_age_starts_at_eligibility_and_ignores_finished_or_waiting_jobs() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    db.execute_batch(
        "INSERT INTO rust_jobs (queue_name,kind,payload,available_at,lease_until,finished_at) VALUES
         ('jobs','ready','{}',70,NULL,NULL),
         ('jobs','newer','{}',90,NULL,NULL),
         ('jobs','expired','{}',30,75,NULL),
         ('jobs','rescheduled','{}',85,40,NULL),
         ('jobs','running','{}',1,120,NULL),
         ('jobs','delayed','{}',150,10,NULL),
         ('jobs','finished','{}',1,NULL,20);",
    )
    .unwrap();
    db.execute(
        "INSERT INTO rust_jobs (queue_name,kind,payload,available_at,finished_at,failure) VALUES
         ('docker-requests','stage','{}',1,21,?1), ('release-checks','poll-release','{}',1,21,?2),
         ('worker-installation:zip','stage-zip-release','{}',1,21,?3),
         ('jobs','scan','{}',1,21,'scan failed')",
        [
            crate::deployment::placed_observation::CANCELED,
            crate::release_poll::CANCELED,
            crate::console_changes::inventory::archive::staging::CANCELED,
        ],
    )
    .unwrap();
    let output = metrics(&Connection::Sqlite(&db), 100).unwrap();
    for sample in [
        r#"patchrocket_oldest_runnable_job_seconds{state="ready"} 30"#,
        r#"patchrocket_oldest_runnable_job_seconds{state="redeliverable"} 25"#,
        r#"patchrocket_jobs{state="canceled"} 3"#,
        r#"patchrocket_jobs{state="completed"} 1"#,
        r#"patchrocket_jobs{state="failed"} 1"#,
    ] {
        assert!(output.lines().any(|line| line == sample), "{output}");
    }
}

#[cfg(test)]
#[test]
fn counts_runnable_assigned_work_without_a_recent_matching_worker() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    db.execute_batch(
        "INSERT INTO rust_jobs (queue_name,kind,payload,available_at,lease_until,finished_at) VALUES
         ('worker-installation:online','fixture','{}',70,NULL,NULL),
         ('worker-installation:stopped','fixture','{}',30,75,NULL),
         ('worker-installation:stale','fixture','{}',80,NULL,NULL),
         ('worker-installation:missing','fixture','{}',85,NULL,NULL),
         ('worker-installation:missing','fixture','{}',150,NULL,NULL),
         ('worker-installation:missing','fixture','{}',1,120,NULL),
         ('worker-installation:missing','fixture','{}',1,NULL,20),
         ('docker-requests:older','fixture','{}',70,NULL,NULL),
         ('docker-requests:current','fixture','{}',70,NULL,NULL),
         ('jobs','fixture','{}',70,NULL,NULL),
         ('worker-pool:private','fixture','{}',70,NULL,NULL),
         ('worker-pool:private','fixture','{}',60,80,NULL),
         ('worker-pool:private','fixture','{}',150,NULL,NULL),
         ('worker-pool:private','fixture','{}',60,120,NULL),
         ('worker-pool:public','fixture','{}',70,NULL,NULL);
         INSERT INTO operator_settings (id,data) VALUES
         ('worker-presence:online','{\"installation_id\":\"online\",\"seen\":56}'),
         ('worker-presence:stopped','{\"installation_id\":\"stopped\",\"seen\":100,\"stopped\":true}'),
         ('worker-presence:stale','{\"installation_id\":\"stale\",\"seen\":55}'),
         ('worker-presence:older','{\"installation_id\":\"older\",\"seen\":100,\"transports\":[\"jobs\"]}'),
         ('worker-presence:current','{\"installation_id\":\"current\",\"seen\":100,\"transports\":[\"jobs\",\"docker-requests\"]}'),
         ('worker-presence:pool','{\"installation_id\":\"pool\",\"seen\":100,\"transports\":[\"jobs\",\"worker-pools\"]}'),
         ('worker-pools','{\"pools\":{\"private\":{\"name\":\"Private\",\"members\":[\"older\"]},\"public\":{\"name\":\"Public\",\"members\":[\"pool\"]}}}');",
    )
    .unwrap();
    let output = metrics(&Connection::Sqlite(&db), 100).unwrap();
    assert!(
        output
            .lines()
            .any(|line| line == "patchrocket_runnable_jobs_without_assigned_worker 4"),
        "{output}"
    );
    assert!(
        output
            .lines()
            .any(|line| line == "patchrocket_runnable_jobs_without_pool_worker 2"),
        "{output}"
    );
}

#[cfg(test)]
#[test]
fn exposure_counts_only_active_findings_with_bounded_labels() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    db.execute_batch(
        "INSERT INTO assets (id,kind,name,observed_at,data) VALUES
         ('r','repository','private repository','now','{}'),
         ('o','unrecognized','private asset','now','{}');
         INSERT INTO findings VALUES
         ('present','r','scanner','now',1,'{\"severity\":\"high\"}'),
         ('closed','r','scanner','now',0,'{\"severity\":\"CRITICAL\"}'),
         ('other','r','scanner','now',1,'{\"severity\":\"custom severity\"}'),
         ('legacy','r','scanner','now',1,'{}');",
    )
    .unwrap();
    let mut output = String::new();
    write_exposure(&Connection::Sqlite(&db), &mut output).unwrap();
    for sample in [
        r#"patchrocket_inventory_assets{kind="repository"} 1"#,
        r#"patchrocket_inventory_assets{kind="other"} 1"#,
        r#"patchrocket_active_findings{severity="CRITICAL"} 0"#,
        r#"patchrocket_active_findings{severity="HIGH"} 1"#,
        r#"patchrocket_active_findings{severity="UNKNOWN"} 2"#,
    ] {
        assert!(output.lines().any(|line| line == sample), "{output}");
    }
    for private in [
        "private repository",
        "private asset",
        "unrecognized",
        "custom severity",
    ] {
        assert!(!output.contains(private), "{output}");
    }
}

#[cfg(test)]
#[test]
fn outcomes_use_recorded_results_and_keep_unrelated_events_out() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    for (id, kind, at, outcome) in [
        ("a", "on_demand_asset_scan", 100, "queued"),
        ("b", "on_demand_asset_scan", 120, "complete"),
        ("c", "on_demand_asset_scan", 150, "complete"),
        ("d", "on_demand_asset_scan", 170, "failed"),
        ("e", "scheduled_asset_scan", 130, "superseded"),
    ] {
        db.execute(
            "INSERT INTO operational_audit VALUES (?1,?2,'worker',?3,?4)",
            rusqlite::params![
                id,
                kind,
                at,
                json!({"outcome":outcome,"asset":"internal-host"}).to_string()
            ],
        )
        .unwrap();
    }
    for (id, kind, origin) in [
        ("a", "vm_package.verified", None),
        ("b", "vm_package.unverified", None),
        ("c", "vm_package.verified", Some("internal-attempt")),
        ("d", "vm_package.reboot_observed", None),
    ] {
        db.execute(
            "INSERT INTO audit (id,change_id,kind,created_at,data) VALUES (?1,'attempt',?2,'now',?3)",
            rusqlite::params![id,kind,json!({"rollback_of":origin}).to_string()],
        ).unwrap();
    }
    for (id, result) in [
        ("pending-private", json!({})),
        ("waiting-private", json!({"status":"waiting"})),
        ("blocked-private", json!({"status":"blocked"})),
        ("verified-private", json!({"status":"verified"})),
    ] {
        db.execute(
            "INSERT INTO release_tracking(id,next_at,lease_until,data) VALUES (?1,0,0,?2)",
            rusqlite::params![id, json!({"result":result}).to_string()],
        )
        .unwrap();
    }
    for (id, kind, label, passed) in [
        ("docker", "check", "Running Docker image", Some(true)),
        ("rollback", "check", "Rollback Docker image", Some(true)),
        ("kube", "check", "Kubernetes running image", Some(false)),
        ("iac", "rollout_check", "IaC rollout digest", Some(true)),
        ("unrelated", "check", "Unit test", Some(true)),
        ("malformed", "check", "Running Docker image", None),
    ] {
        db.execute("INSERT INTO audit (id,change_id,kind,created_at,data) VALUES (?1,'attempt',?2,'now',?3)",
            rusqlite::params![id,kind,json!({"label":label,"passed":passed}).to_string()]).unwrap();
    }
    db.execute(
        "INSERT INTO changes (id,asset_id,finding_id,status,created_at,strategy,data)
         VALUES ('attempt','host','finding','approved','now','iac-image','{}'),
                ('staged','host','finding','approved','now','docker-base','{}')",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO audit (id,change_id,kind,created_at,data)
         VALUES ('scope','attempt','rollout_scope_rejected','now',?1),
                ('unavailable','staged','rollout_unavailable','now',?1)",
        [json!({"context":"private-context","connection":"private-connection","actor":"private-user"}).to_string()],
    ).unwrap();
    let output = metrics(&Connection::Sqlite(&db), 180).unwrap();
    for entry in [
        r#"patchrocket_scan_records{trigger="manual",outcome="complete"} 2"#,
        r#"patchrocket_scan_records{trigger="manual",outcome="failed"} 1"#,
        r#"patchrocket_scan_records{trigger="scheduled",outcome="superseded"} 1"#,
        r#"patchrocket_last_successful_scan_timestamp_seconds{trigger="manual"} 150"#,
        r#"patchrocket_last_successful_scan_timestamp_seconds{trigger="scheduled"} 0"#,
        r#"patchrocket_apt_verification_records{operation="upgrade",outcome="verified"} 1"#,
        r#"patchrocket_apt_verification_records{operation="upgrade",outcome="unverified"} 1"#,
        r#"patchrocket_apt_verification_records{operation="rollback",outcome="verified"} 1"#,
        r#"patchrocket_release_trackers{state="pending"} 1"#,
        r#"patchrocket_release_trackers{state="waiting"} 1"#,
        r#"patchrocket_release_trackers{state="blocked"} 1"#,
        r#"patchrocket_release_trackers{state="verified"} 1"#,
        r#"patchrocket_runtime_check_records{runtime="docker",outcome="passed"} 1"#,
        r#"patchrocket_runtime_check_records{runtime="docker",outcome="failed"} 0"#,
        r#"patchrocket_runtime_check_records{runtime="docker_rollback",outcome="passed"} 1"#,
        r#"patchrocket_runtime_check_records{runtime="kubernetes",outcome="failed"} 1"#,
        r#"patchrocket_runtime_check_records{runtime="iac",outcome="passed"} 1"#,
        r#"patchrocket_runtime_check_records{runtime="iac",outcome="failed"} 0"#,
        r#"patchrocket_runtime_check_records{runtime="iac",outcome="held"} 1"#,
        r#"patchrocket_runtime_check_records{runtime="kubernetes",outcome="unavailable"} 1"#,
    ] {
        assert!(output.lines().any(|line| line == entry), "{entry}");
    }
    assert!(!output.contains("internal-host"));
    assert!(!output.contains("internal-attempt"));
    assert!(!output.contains("private"));
}

#[cfg(test)]
#[test]
fn lead_time_requires_runtime_evidence_and_counts_only_the_first_observation() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    for change in [
        "docker",
        "kube",
        "release",
        "state-only",
        "rollback-only",
        "bad-clock",
    ] {
        db.execute(
            "INSERT INTO changes (id,asset_id,finding_id,status,created_at,strategy,data)
             VALUES (?1,'host','finding','deployed','2026-01-01 10:00:00','fixture','{}')",
            [change],
        )
        .unwrap();
    }
    for (id, change, at, kind, evidence) in [
        (
            "1",
            "docker",
            "2026-01-01T10:01:00+00:00",
            "check",
            json!({"label":"Running Docker image","passed":true,"observed_image":"sha256:example"}),
        ),
        (
            "2",
            "docker",
            "2026-01-01T11:03:00+01:00",
            "check",
            json!({"label":"Running Docker image","passed":true,"observed_image":"sha256:example"}),
        ),
        (
            "3",
            "kube",
            "2026-01-01T10:02:00Z",
            "check",
            json!({"label":"Kubernetes running image","passed":true,"deployment_uid":"fixture"}),
        ),
        (
            "4",
            "release",
            "2026-01-01T10:05:00Z",
            "release_tracking",
            json!({"status":"verified"}),
        ),
        (
            "5",
            "state-only",
            "2026-01-01T10:00:01Z",
            "transition",
            json!({"to":"deployed"}),
        ),
        (
            "6",
            "state-only",
            "2026-01-01T10:00:01Z",
            "check",
            json!({"label":"Running Docker image","passed":true}),
        ),
        (
            "7",
            "rollback-only",
            "2026-01-01T10:00:01Z",
            "check",
            json!({"label":"Rollback Docker image","passed":true,"observed_image":"sha256:example"}),
        ),
        (
            "8",
            "bad-clock",
            "2026-01-01T09:00:00Z",
            "check",
            json!({"label":"Running Docker image","passed":true,"observed_image":"sha256:example"}),
        ),
    ] {
        db.execute(
            "INSERT INTO audit (id,change_id,kind,created_at,data) VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![id, change, kind, at, evidence.to_string()],
        )
        .unwrap();
    }
    let output = metrics(&Connection::Sqlite(&db), 180).unwrap();
    assert!(
        output
            .lines()
            .any(|line| line == "patchrocket_verified_rollout_lead_time_samples 3")
    );
    assert!(
        output
            .lines()
            .any(|line| line
                == r#"patchrocket_verified_rollout_lead_time_seconds{stat="median"} 120"#)
    );
    assert!(output.lines().any(|line| line == r#"patchrocket_verified_rollout_lead_time_seconds{stat="p90"} 300"#));

    let (_, fleet) =
        crate::read_api::fleet_read(&Connection::Sqlite(&db), &Default::default()).unwrap();
    assert_eq!(fleet["history"]["deployed"], 4);
    assert_eq!(fleet["history"]["months"]["2026-01"]["deployed"], 4);
    assert_eq!(fleet["history"]["runtime_duration_samples"], 3);
    assert_eq!(fleet["history"]["median_seconds_to_running"], 120.0);
}

#[test]
fn approval_backlog_uses_latest_entry_and_reports_unknown_starts() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    db.execute_batch(
        "INSERT INTO changes VALUES
         ('retried','r','f','awaiting_approval','unknown','composer','{}'),
         ('waiting','r','f','awaiting_approval','unknown','composer','{}'),
         ('legacy','r','f','awaiting_approval','unknown','composer','{}'),
         ('clock','r','f','awaiting_approval','unknown','composer','{}'),
         ('finished','r','f','approved','unknown','composer','{}');
         INSERT INTO audit VALUES
         ('1','retried','2026-01-01T10:00:00Z','transition','{\"to\":\"awaiting_approval\"}'),
         ('2','retried','2026-01-01T11:45:00+01:00','transition','{\"to\":\"awaiting_approval\"}'),
         ('3','waiting','2026-01-01 10:30:00','transition','{\"to\":\"awaiting_approval\"}'),
         ('4','clock','2026-01-01T11:05:00Z','transition','{\"to\":\"awaiting_approval\"}'),
         ('5','finished','2026-01-01T09:00:00Z','transition','{\"to\":\"awaiting_approval\"}'),
         ('6','legacy','2026-01-01T10:20:00Z','check','{\"to\":\"awaiting_approval\"}'),
         ('7','waiting','2026-01-01T10:30:00Z','remediation_assignment','{\"owner\":\"operator\"}'),
         ('8','legacy','2026-01-01T10:40:00Z','remediation_assignment','{\"owner\":\"operator\"}'),
         ('9','legacy','2026-01-01T10:50:00Z','remediation_assignment','{\"owner\":null}');",
    )
    .unwrap();
    let now = crate::read_api::timestamp("2026-01-01T11:00:00Z").unwrap();
    let mut output = String::new();
    write_approval_backlog(&Connection::Sqlite(&db), &mut output, now).unwrap();
    for sample in [
        r#"patchrocket_pending_remediation_approvals{wait_start="recorded"} 2"#,
        r#"patchrocket_pending_remediation_approvals{wait_start="unknown"} 2"#,
        "patchrocket_unassigned_remediation_approvals 3",
        "patchrocket_oldest_remediation_approval_wait_seconds 1800",
    ] {
        assert!(output.lines().any(|line| line == sample), "{output}");
    }
}
