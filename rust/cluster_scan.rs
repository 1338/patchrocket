use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::{asset_schedules, cluster_settings::Form, database::read::Error, registry_scan};

pub(crate) const KIND: &str = "scan-kubernetes-images";

pub(crate) struct Policy {
    registries: BTreeSet<String>,
    platform: String,
}

fn registries(raw: &str) -> Result<BTreeSet<String>, &'static str> {
    let hosts = raw
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|host| !host.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<BTreeSet<_>>();
    if raw.len() > 2000
        || hosts
            .iter()
            .any(|host| !registry_scan::credential_host(host))
    {
        return Err("Supply registry hostnames with TLS, separated by commas.");
    }
    Ok(hosts)
}

fn platform(data: &Value) -> &str {
    data["platform"]
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or("linux/amd64")
}

pub(crate) fn policy(data: &Value) -> Result<Policy, &'static str> {
    let registries = registries(data["registries"].as_str().unwrap_or_default())?;
    if registries.is_empty() {
        return Err("Configure at least one registry hostname for Kubernetes image scans.");
    }
    let platform = platform(data);
    if registry_scan::platform_parts(platform).is_none() {
        return Err("Choose a supported Linux image platform.");
    }
    Ok(Policy {
        registries,
        platform: platform.into(),
    })
}

pub(crate) fn configure(data: &mut Value, form: &Form) -> Result<bool, Error> {
    let old = [
        data["registries"].clone(),
        data["platform"].clone(),
        data["interval"].clone(),
        data["native_scan_schedule"].clone(),
    ];
    if let Some(raw) = &form.registries {
        data["registries"] = json!(registries(raw)?.into_iter().collect::<Vec<_>>().join(","));
    }
    if let Some(platform) = &form.platform {
        let platform = platform.trim();
        if registry_scan::platform_parts(platform).is_none() {
            return Err("Choose a supported Linux image platform.".into());
        }
        data["platform"] = json!(platform);
    }
    let interval = form
        .interval
        .as_deref()
        .map(str::parse::<i64>)
        .transpose()
        .map_err(|_| "Enter a scan interval from 0 to 43,200 minutes.")?
        .or_else(|| {
            data["interval"]
                .as_i64()
                .or_else(|| data["interval"].as_str()?.parse().ok())
        })
        .unwrap_or_default();
    if !(0..=43_200).contains(&interval) {
        return Err("Enter a scan interval from 0 to 43,200 minutes.".into());
    }
    if interval > 0 {
        policy(data)?;
    }
    data["interval"] = json!(interval);
    // Older schedulers select only native_scan_schedule=true.
    data["native_scan_schedule"] =
        json!(interval > 0 && !data["scheduled_worker_pool"].is_string());
    let next = [
        data["registries"].clone(),
        data["platform"].clone(),
        data["interval"].clone(),
        data["native_scan_schedule"].clone(),
    ];
    if old != next {
        data["next_at"] = json!(if interval > 0 {
            crate::worker::now()
        } else {
            0
        });
    }
    Ok(old != next)
}

pub(crate) fn queue_sqlite(
    tx: &rusqlite::Transaction<'_>,
    scopes: &[String],
    settings: &Value,
    origin: (&str, i64),
) -> Result<usize, Error> {
    let policy = policy(settings)?;
    let rows = {
        let mut query = tx.prepare(
            "SELECT a.id,a.data FROM assets a WHERE a.kind='image' AND EXISTS(
              SELECT 1 FROM asset_links l JOIN assets c ON c.id=l.source_id AND c.kind='container'
              WHERE l.target_id=a.id AND l.kind='RUNS' AND json_extract(c.data,'$.running') IN (1,'true')
                AND json_extract(c.data,'$.scope') IN (SELECT value FROM json_each(?1)))
              ORDER BY a.id",
        )?;
        query
            .query_map([json!(scopes).to_string()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    queue(rows, &policy, origin, |id, request| {
        asset_schedules::queue_once(tx, id, request, "Cluster discovery worker")
    })
}

pub(crate) fn queue_postgres(
    tx: &mut postgres::Transaction<'_>,
    scopes: &[String],
    settings: &Value,
    origin: (&str, i64),
) -> Result<usize, Error> {
    let policy = policy(settings)?;
    let rows = tx
        .query(
            "SELECT a.id,a.data FROM assets a WHERE a.kind='image' AND EXISTS(
          SELECT 1 FROM asset_links l JOIN assets c ON c.id=l.source_id AND c.kind='container'
          WHERE l.target_id=a.id AND l.kind='RUNS' AND c.data::jsonb->>'running' IN ('1','true')
            AND c.data::jsonb->>'scope'=ANY($1)) ORDER BY a.id",
            &[&scopes],
        )?
        .into_iter()
        .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
        .collect::<Result<Vec<_>, postgres::Error>>()?;
    queue(rows, &policy, origin, |id, request| {
        asset_schedules::postgres::queue_once(tx, id, request, "Cluster discovery worker")
    })
}

fn queue(
    rows: Vec<(String, String)>,
    policy: &Policy,
    (connection, job): (&str, i64),
    mut enqueue: impl FnMut(&str, &Value) -> Result<Option<i64>, Error>,
) -> Result<usize, Error> {
    let mut queued = 0;
    for (id, raw) in rows {
        let image: Value = serde_json::from_str(&raw)?;
        if image["scan_source"]
            .as_str()
            .is_some_and(|source| !source.is_empty())
            && image["scan_outcome"] != "failed"
            && platform(&image) == policy.platform
        {
            continue;
        }
        let Some(reference) = asset_schedules::registry_reference(&image) else {
            continue;
        };
        if !reference
            .split_once('/')
            .is_some_and(|(host, _)| policy.registries.contains(host))
            || registry_scan::validate(&reference, &policy.platform).is_err()
        {
            continue;
        }
        if enqueue(
            &id,
            &json!({"reference":reference,"platform":policy.platform,
                "cluster_connection":connection,"cluster_job":job}),
        )?
        .is_some()
        {
            queued += 1;
        }
    }
    Ok(queued)
}
