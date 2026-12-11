use std::collections::BTreeMap;

use super::*;

pub(super) fn data(db: &ReadConnection<'_>, admin: bool) -> ReadResult<Value> {
    let groups = read_rows(db, &format!("SELECT a.kind, {} AS scan_state, COUNT(*) AS total
        FROM assets a LEFT JOIN scan_schedules s ON s.id = a.id GROUP BY a.kind, scan_state ORDER BY a.kind", assets::scan_state()), &[])?;
    let mut asset_counts = BTreeMap::<String, i64>::new();
    let mut coverage = BTreeMap::from([("recorded", 0), ("failed", 0), ("unscanned", 0)]);
    for row in groups {
        let total = row["total"].as_i64().unwrap_or_default();
        *asset_counts
            .entry(row["kind"].as_str().unwrap_or_default().into())
            .or_default() += total;
        if let Some(count) = coverage.get_mut(row["scan_state"].as_str().unwrap_or_default()) {
            *count += total;
        }
    }
    let total_assets = asset_counts.values().sum::<i64>();
    let asset_counts = asset_counts
        .into_iter()
        .map(|(kind, total)| json!({"kind":kind,"total":total}))
        .collect::<Vec<_>>();
    let counts = counts(
        db,
        &format!(
            "SELECT {} AS label, COUNT(*) AS total FROM changes c
        LEFT JOIN release_tracking r ON r.id = c.id GROUP BY label",
            remediations::display_status(db)
        ),
    )?;
    let sum = |group: &[&str]| {
        group
            .iter()
            .filter_map(|status| counts.get(*status))
            .sum::<i64>()
    };
    let severity = self::counts(
        db,
        "SELECT json_extract(data, '$.severity') AS label, COUNT(*) AS total
        FROM findings WHERE active = 1 GROUP BY label",
    )?;
    let fixable: i64 = db.one(
        "SELECT COUNT(*) FROM findings WHERE active = 1 AND json_extract(data, '$.fixed') <> ''",
        &[],
        |row| row.get(0),
    )?.unwrap_or_default();
    let findings = findings::priority(db)?;
    let mut recent = read_rows(
        db,
        &format!(
            "{} ORDER BY c.created_at DESC, c.id DESC LIMIT 5",
            remediations::review_query_with(remediations::display_status(db))
        ),
        &[],
    )?;
    remediations::read_holds(db, &mut recent)?;
    let work = work(db)?;
    let inventory_setup = if admin && total_assets == 0 {
        Some(inventory_setup(db)?)
    } else if admin
        && coverage["unscanned"] + coverage["failed"] > 0
        && !crate::onboarding::first_scan_complete(db)?
    {
        Some(json!({
            "scan_pending": true,
            "url": "/settings/getting-started",
        }))
    } else {
        None
    };
    let (due_assets, oldest_assets): (i64, Option<i64>) = db.one("SELECT COUNT(*), MIN(next_at) FROM scan_schedules s
        JOIN assets a ON a.id = s.id WHERE s.next_at <= unixepoch() AND s.lease_until <= unixepoch()", &[], |row| Ok((row.get(0)?, row.get(1)?)))?.unwrap_or_default();
    let (due_connections, oldest_connections): (i64, Option<i64>) = db.one("SELECT COUNT(*), MIN(CAST(json_extract(data, '$.next_at') AS BIGINT))
        FROM inventory_connections WHERE CAST(json_extract(data, '$.interval') AS BIGINT) > 0
            AND CAST(json_extract(data, '$.next_at') AS BIGINT) <= unixepoch()
            AND NOT (COALESCE(json_extract(data, '$.status'), '') IN ('queued', 'running')
                AND COALESCE(CAST(json_extract(data, '$.queued_at') AS BIGINT), 0) > unixepoch() - 3600)", &[], |row| Ok((row.get(0)?, row.get(1)?)))?.unwrap_or_default();
    Ok(json!({
        "assets":asset_counts,"findings":findings,"severity":severity,"total_assets":total_assets,"scan_coverage":coverage,
        "inventory_setup":inventory_setup,"scans_due":{"assets":due_assets,"connections":due_connections},
        "scan_oldest_due":{"assets":oldest_assets,"connections":oldest_connections},"total_findings":severity.values().sum::<i64>(),
        "fixable":fixable,"pending":sum(&["awaiting_approval"]),"running":sum(remediations::ACTIVE),"verified":sum(remediations::VERIFIED),
        "failed":sum(&["failed"]),"deployed":sum(remediations::DEPLOYED),"recent":recent,"work":work
    }))
}

fn work(db: &ReadConnection<'_>) -> ReadResult<Value> {
    let failed_assets = read_rows(
        db,
        &format!(
            "SELECT a.id, a.name, a.kind, {} AS failed_at,
        CASE WHEN json_extract(s.data, '$.outcome') = 'failed'
          AND json_extract(s.data, '$.attempted_at') = ({}) THEN 1 ELSE 0 END AS failed_schedule
        FROM assets a LEFT JOIN scan_schedules s ON s.id = a.id
        WHERE ({}) = 'failed' ORDER BY failed_at DESC NULLS LAST, a.id LIMIT 4",
            assets::FAILED_AT,
            assets::FAILED_AT,
            assets::scan_state()
        ),
        &[],
    )?;
    let failed_connections = read_rows(
        db,
        "SELECT id, name FROM inventory_connections
        WHERE json_extract(data, '$.operation') = 'scan'
          AND json_extract(data, '$.status') = 'failed'
        ORDER BY CAST(json_extract(data, '$.finished_at') AS BIGINT) DESC NULLS LAST, id LIMIT 4",
        &[],
    )?;
    let review = remediations::review_query_with(remediations::display_status(db));
    let attempts = |condition: &str| {
        read_rows(
            db,
            &format!(
                "SELECT id, title, asset_name, review_section, created_at, status, {} AS owner
             FROM ({review}) work WHERE {condition} ORDER BY created_at, id LIMIT 4",
                crate::assignment::owner_sql("work.id")
            ),
            &[],
        )
    };
    let (waits, encoded) = remediations::approval_wait_rows(db)?;
    let mut approval = read_rows(
        db,
        &format!(
            "SELECT work.id, title, asset_name, review_section, created_at, status,
            approval_wait_started_at, {} AS owner
            FROM ({review}) work LEFT JOIN ({waits}) waits ON waits.attempt=work.id
            WHERE display_status='awaiting_approval' ORDER BY {} LIMIT 4",
            crate::assignment::owner_sql("work.id"),
            remediations::APPROVAL_WAIT_ORDER
        ),
        &[encoded],
    )?;
    remediations::read_holds(db, &mut approval)?;
    let unassigned_approvals = crate::approval::unassigned_pending_count(db)?;
    let runtime = attempts(remediations::RUNTIME_PENDING)?;
    Ok(
        json!({"failed_assets":failed_assets,"failed_connections":failed_connections,
        "approval":approval,"unassigned_approvals":unassigned_approvals,"runtime":runtime}),
    )
}

fn counts(db: &ReadConnection<'_>, sql: &str) -> ReadResult<BTreeMap<String, i64>> {
    Ok(db
        .query(sql, &[], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                row.get(1)?,
            ))
        })?
        .into_iter()
        .collect())
}

fn inventory_setup(db: &ReadConnection<'_>) -> ReadResult<Value> {
    let connections = read_rows(
        db,
        "SELECT id, kind, data FROM inventory_connections ORDER BY id",
        &[],
    )?;
    let now = crate::worker::now();
    let mut active = false;
    let mut candidate = None;
    let mut attention = None::<(bool, i64, &str, &str)>;
    for connection in &connections {
        let data = serde_json::from_str::<Value>(connection["data"].as_str().unwrap_or_default())
            .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
        let id = connection["id"].as_str().expect("connection ID is text");
        let credential_required = match connection["kind"].as_str().unwrap_or_default() {
            "vm" => true,
            "cluster" => data["credential_mode"] != "worker",
            "repository" => data["target"]
                .as_str()
                .is_some_and(|target| target.starts_with("https://")),
            _ => false,
        };
        if !credential_required || data["credential"].as_str().is_some_and(valid_reference) {
            candidate.get_or_insert(id);
        }
        let queued_at = data["queued_at"]
            .as_i64()
            .or_else(|| {
                data["queued_at"]
                    .as_str()
                    .and_then(|value| value.parse().ok())
            })
            .unwrap_or_default();
        let working = matches!(data["status"].as_str(), Some("queued" | "running"));
        let discovery = data["operation"] == "discover";
        let overdue = working && queued_at <= now - 3600;
        active |= discovery && working && !overdue;
        let failed = if data["last_discovery"].is_null() {
            discovery && data["status"] == "failed"
        } else {
            data["last_discovery"]["status"] == "failed"
        };
        let state = if discovery && overdue {
            "overdue"
        } else if (!working || overdue) && failed {
            "failed"
        } else {
            continue;
        };
        let key = (state != "overdue", queued_at.saturating_neg(), id, state);
        if attention.is_none_or(|current| key < current) {
            attention = Some(key);
        }
    }
    let has_connections = !connections.is_empty();
    let candidate = if active { None } else { candidate };
    let needs_credentials = has_connections && !active && candidate.is_none();
    let attention = candidate.and(attention);
    let selected = attention.map(|(_, _, id, _)| id).or(candidate).or_else(|| {
        if connections.len() == 1 {
            connections[0]["id"].as_str()
        } else {
            None
        }
    });
    let query = if let Some(id) = selected {
        let encoded = serde_urlencoded::to_string([("connection", id)])
            .expect("serializing a pair of strings succeeds");
        format!("?{encoded}")
    } else if needs_credentials {
        "?discovery_credentials=1".to_owned()
    } else {
        String::new()
    };
    let section = if has_connections {
        "getting-started-discovery"
    } else {
        "getting-started-inventory"
    };
    let attention = if needs_credentials {
        Some("credential_required")
    } else {
        attention.map(|(_, _, _, state)| state)
    };
    Ok(
        json!({"has_connections":has_connections,"discovery_active":active,"discovery_attention":attention,
        "url":format!("/settings/getting-started{query}#{section}")}),
    )
}

fn valid_reference(value: &str) -> bool {
    let Some((manager, reference)) = value.split_once(':') else {
        return false;
    };
    let is_id = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    manager.len() <= 32
        && manager.bytes().next().is_some_and(is_id)
        && manager.bytes().all(|byte| is_id(byte) || byte == b'-')
        && !reference.starts_with('-')
        && !reference.is_empty()
        && reference.len() <= 1024
        && reference.bytes().all(|byte| byte > 31)
}
