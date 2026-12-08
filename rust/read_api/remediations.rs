use super::*;
use crate::policy::ApprovalPolicy;

pub(super) const ACTIVE: &[&str] = &["queued", "patching", "verifying", "adapting"];
pub(super) const VERIFIED: &[&str] = &[
    "awaiting_approval",
    "approved",
    "monitoring",
    "deployed",
    "release_verified",
    "binary_approved",
    "binary_deployed",
];
pub(super) const DEPLOYED: &[&str] = &["deployed", "release_verified", "binary_deployed"];
pub(super) use crate::release::DISPLAY_STATUS;

pub(super) fn display_status(db: &ReadConnection<'_>) -> &'static str {
    if matches!(db, ReadConnection::Sqlite(_)) {
        DISPLAY_STATUS
    } else {
        crate::release::postgres::DISPLAY_STATUS
    }
}

pub(super) fn review_query_with(display_status: &str) -> String {
    format!("SELECT c.id, c.status, c.strategy, c.created_at,
        COALESCE(CAST(json_extract(c.data, '$.title') AS TEXT), CAST(json_extract(c.data, '$.finding.advisory') AS TEXT), SUBSTR(c.id, 1, 8)) AS title,
        CAST(json_extract(c.data, '$.finding.advisory') AS TEXT) AS advisory, a.name AS asset_name, previous.id AS retry_of,
        CAST(json_extract(c.data, '$.plan.binary') AS TEXT) AS executable_id,
        CASE WHEN c.status = 'failed' THEN 'execution-timeline'
            WHEN c.status = 'awaiting_approval' THEN 'approval'
            WHEN r.id IS NOT NULL THEN 'release-tracking'
            WHEN c.strategy = 'standalone-binary' AND c.status IN ('approved', 'deployed') THEN 'binary-installation'
            WHEN c.strategy = 'iac-image' AND c.status IN ('approved', 'deployed') THEN 'runtime-verification' END AS review_section,
        {display_status} AS display_status
        FROM changes c LEFT JOIN release_tracking r ON r.id = c.id LEFT JOIN assets a ON a.id = c.asset_id
        LEFT JOIN changes previous ON previous.id = CAST(json_extract(c.data, '$.retry_of') AS TEXT) AND previous.id <> c.id
            AND previous.status = 'failed' AND previous.asset_id = c.asset_id AND previous.strategy = c.strategy")
}

pub(super) fn read_holds(db: &ReadConnection<'_>, changes: &mut [Value]) -> ReadResult<()> {
    for change in changes
        .iter_mut()
        .filter(|row| row["status"] == "awaiting_approval")
    {
        let details = db.one("SELECT p.data, c.data, (SELECT a.data FROM audit a WHERE a.change_id = c.id AND a.kind = 'independent' ORDER BY a.id DESC LIMIT 1)
            FROM changes c JOIN approval_policies p ON p.id = c.asset_id WHERE c.id = ?",
            &[&change["id"].as_str().expect("change ID is text")],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<String>>(2)?)))?;
        let Some((policy, data, proof)) = details else {
            continue;
        };
        let policy: ApprovalPolicy = serde_json::from_str(&policy)?;
        let data: Value = serde_json::from_str(&data)?;
        let hold = policy.hold(
            change["strategy"].as_str().unwrap_or_default(),
            data.get("patch_sha256"),
            || crate::approval::proof_for(&data, proof.as_deref()),
        )?;
        if let Some(hold) = hold {
            change["approval_hold"] = json!(hold.reason);
        }
    }
    Ok(())
}

pub(super) fn list(db: &Connection, query: &Query) -> Result<Output> {
    read_list(&ReadConnection::Sqlite(db), query).map_err(read_error)
}

pub(super) fn read_list(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Output> {
    let status = param(query, "status");
    let strategy = param(query, "strategy");
    let search = param(query, "q").trim();
    let attempt = id_param(query, "attempt", 24);
    let executable = id_param(query, "executable", 64);
    let executable_from = context(param(query, "executable_from"), &["/binaries"], |section| {
        section == "executable-results"
            || section
                .strip_prefix("executable-result-")
                .is_some_and(|id| hex_id(id, 64))
    });
    let fleet_from = context(
        param(query, "fleet_from"),
        &["/app/fleet", "/fleet"],
        |_| true,
    );
    let month = param(query, "month");
    let month = if month.split_once('-').is_some_and(|(year, month)| {
        year.len() == 4
            && year.bytes().all(|b| b.is_ascii_digit())
            && month.len() == 2
            && month.bytes().all(|b| b.is_ascii_digit())
            && month
                .parse::<u8>()
                .is_ok_and(|month| (1..=12).contains(&month))
    }) {
        month
    } else {
        ""
    };
    let page = page(query);
    let mut filters = Vec::new();
    let mut params = Vec::new();
    if !status.is_empty() {
        let group = match status {
            "active" => ACTIVE,
            "verified" => VERIFIED,
            "deployment_verified" => DEPLOYED,
            _ => &[status],
        };
        filters.push(format!(
            "display_status IN ({})",
            vec!["?"; group.len()].join(", ")
        ));
        params.extend(group.iter().map(|value| (*value).to_owned()));
    }
    filter(&mut filters, &mut params, "strategy", strategy);
    filter(&mut filters, &mut params, "id", &attempt);
    let executable_scope = "strategy = 'standalone-binary' AND executable_id = ?";
    if !executable.is_empty() {
        filters.push(executable_scope.into());
        params.push(executable.clone());
    }
    if !search.is_empty() {
        filters.push("(LOWER(title) LIKE LOWER(?) ESCAPE '!' OR LOWER(id) LIKE LOWER(?) ESCAPE '!'
            OR LOWER(advisory) LIKE LOWER(?) ESCAPE '!' OR LOWER(asset_name) LIKE LOWER(?) ESCAPE '!')".into());
        params.extend(vec![pattern(search); 4]);
    }
    filter(&mut filters, &mut params, "SUBSTR(created_at, 1, 7)", month);
    let display_status = display_status(db);
    let review = review_query_with(display_status);
    let columns = "id, status, strategy, created_at, title, display_status, advisory, asset_name, retry_of, review_section";
    let source = format!(" FROM ({review}) remediations{}", where_clause(&filters));
    let order = "created_at DESC, id DESC";
    let mut changes = read_rows(
        db,
        &format!("SELECT {columns}{source} ORDER BY {order}{}", window(page)),
        &params,
    )?;
    let next = changes.len() > SIZE as usize;
    changes.truncate(SIZE as usize);
    let id = selected(query, 24, &changes);
    let mut selection = Vec::new();
    if let Some(id) = id {
        let mut selection_params = vec![id.to_owned()];
        let scope = if executable.is_empty() {
            String::new()
        } else {
            selection_params.push(executable.clone());
            format!(" AND {executable_scope}")
        };
        selection = read_rows(
            db,
            &format!("SELECT {columns} FROM ({review}) remediations WHERE id = ?{scope}"),
            &selection_params,
        )?;
        read_holds(db, &mut selection)?;
    }
    read_holds(db, &mut changes)?;
    let selected_page = read_selected_page(
        db,
        &format!("SELECT id, ROW_NUMBER() OVER (ORDER BY {order}) AS result_position{source}"),
        &params,
        id,
    )?;
    let executable = if executable.is_empty() {
        None
    } else {
        let name: Option<String> = db.one(
            "SELECT name FROM assets WHERE id = ? AND kind = 'binary'",
            &[&executable],
            |row| row.get(0),
        )?;
        Some(json!({"id":executable,"name":name.as_deref().unwrap_or(&executable)}))
    };
    Ok((
        200,
        json!({
            "changes":changes,"selected_change":selection.pop(),
            "statuses":db.query(&format!("SELECT DISTINCT {display_status} AS display_status FROM changes c LEFT JOIN release_tracking r ON r.id = c.id ORDER BY display_status"),&[],|row|row.get::<_,String>(0))?,
            "status_groups":["active","verified","deployment_verified"],"status":status,
            "strategies":db.query("SELECT DISTINCT strategy FROM changes ORDER BY strategy",&[],|row|row.get::<_,String>(0))?,"strategy":strategy,
            "month":month,"fleet_from":fleet_from,"executable_from":executable_from,"executable":executable,
            "search":search,"attempt":attempt,"page":page,"selectedPage":selected_page,"next":next
        }),
    ))
}
