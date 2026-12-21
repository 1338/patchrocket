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
    "bundle_approved",
    "binary_deployed",
];
pub(super) const DEPLOYED: &[&str] = &["deployed", "release_verified", "binary_deployed"];
pub(super) const RUNTIME_PENDING: &str = "(display_status IN ('monitoring', 'binary_approved')
    OR (display_status = 'approved' AND review_section IN ('runtime-verification', 'release-tracking')))";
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
        CASE WHEN a.kind = 'repository' THEN a.id END AS repository_id,
        CAST(json_extract(c.data, '$.plan.binary') AS TEXT) AS executable_id,
        CASE WHEN c.status = 'failed' THEN 'execution-timeline'
            WHEN c.status = 'awaiting_approval' THEN 'approval'
            WHEN r.id IS NOT NULL THEN 'release-tracking'
            WHEN c.status = 'monitoring' AND c.strategy IN ('composer', 'npm', 'gomod', 'docker-base') THEN 'docker-deployment'
            WHEN c.strategy='standalone-binary' AND c.status='approved' AND json_extract(c.data, '$.plan.profile.delivery')='bundle' THEN 'binary-bundle'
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
        if let Some((Some(hold), _)) = approval_requirements(db, change)? {
            change["approval_hold"] = json!(hold);
        }
    }
    Ok(())
}

pub(super) fn approval_requirements(
    db: &ReadConnection<'_>,
    change: &Value,
) -> ReadResult<Option<(Option<&'static str>, Value)>> {
    if change["status"] != "awaiting_approval" {
        return Ok(None);
    }
    let details = db.one("SELECT p.data, c.data, (SELECT a.data FROM audit a WHERE a.change_id = c.id AND a.kind = 'independent' ORDER BY a.id DESC LIMIT 1),
        (SELECT CASE WHEN h.data=p.data THEN h.revision END FROM approval_policy_history h
         WHERE h.repository_id=p.id ORDER BY h.revision DESC LIMIT 1)
        FROM changes c JOIN approval_policies p ON p.id = c.asset_id WHERE c.id = ?",
        &[&change["id"].as_str().expect("change ID is text")],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<String>>(2)?, row.get::<_, Option<i64>>(3)?)))?;
    let Some((policy, data, proof, revision)) = details else {
        return Ok(None);
    };
    let version = crate::approval::policy_version(Some(&policy), revision);
    let policy: ApprovalPolicy = serde_json::from_str(&policy)?;
    let data: Value = serde_json::from_str(&data)?;
    let hold = policy.hold(
        change["strategy"].as_str().unwrap_or_default(),
        data.get("patch_sha256"),
        || crate::approval::proof_for(&data, proof.as_deref()),
    )?;
    Ok(Some((
        hold.map(|hold| hold.reason),
        json!({"revision":revision,"independent":policy.requires_independent_verification(),"version":version}),
    )))
}

pub(super) fn list(db: &Connection, query: &Query) -> Result<Output> {
    read_list(&ReadConnection::Sqlite(db), query).map_err(read_error)
}

pub(super) const APPROVAL_WAIT_ORDER: &str =
    "approval_wait_started_at ASC NULLS LAST, created_at ASC, id ASC";

pub(super) fn approval_wait_rows(db: &ReadConnection<'_>) -> ReadResult<(String, String)> {
    let starts = crate::approval::pending_wait_starts(db, crate::worker::now())?;
    let timed = starts
        .into_iter()
        .filter_map(|(id, entered)| entered.map(|entered| json!({"attempt":id,"started":entered})))
        .collect::<Vec<_>>();
    let rows = db.json_array_rows("?", None);
    Ok((
        format!(
            "SELECT json_extract(value, '$.attempt') AS attempt,
        CAST(json_extract(value, '$.started') AS BIGINT) AS approval_wait_started_at
        FROM {rows} AS approval_times"
        ),
        serde_json::to_string(&timed)?,
    ))
}

pub(super) fn read_list(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Output> {
    let status = param(query, "status");
    let strategy = param(query, "strategy");
    let sort = match param(query, "sort") {
        "oldest" => "oldest",
        "approval-wait" if status == "awaiting_approval" => "approval-wait",
        _ => "",
    };
    let search = param(query, "q").trim();
    let ownership = match param(query, "ownership") {
        value @ ("assigned" | "unassigned") => value,
        _ => "",
    };
    let owner = if ownership == "unassigned" {
        ""
    } else {
        param(query, "owner").trim()
    };
    let attempt = id_param(query, "attempt", 24);
    let executable = id_param(query, "executable", 64);
    let repository = id_param(query, "repository", 64);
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
    if status == "runtime_pending" {
        filters.push(RUNTIME_PENDING.into());
    } else if status == "runtime_observed" {
        filters.push(format!(
            "EXISTS (SELECT 1 FROM audit a WHERE a.change_id = remediations.id AND {})",
            runtime_observation_predicate(db),
        ));
    } else if !status.is_empty() {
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
    match ownership {
        "assigned" => filters.push("owner IS NOT NULL".into()),
        "unassigned" => filters.push("owner IS NULL".into()),
        _ => {}
    }
    if !owner.is_empty() {
        filters.push("LOWER(owner) = LOWER(?)".into());
        params.push(owner.to_owned());
    }
    filter(&mut filters, &mut params, "id", &attempt);
    filter(&mut filters, &mut params, "repository_id", &repository);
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
    let review = format!(
        "SELECT review.*, {} AS owner FROM ({}) review",
        crate::assignment::owner_sql("review.id"),
        review_query_with(display_status)
    );
    let mut columns = "id, status, strategy, created_at, title, display_status, advisory, asset_name, retry_of, review_section, owner".to_owned();
    let mut wait_parameter = None;
    let review = if sort == "approval-wait" {
        let (waits, encoded) = approval_wait_rows(db)?;
        params.insert(0, encoded.clone());
        wait_parameter = Some(encoded);
        columns.push_str(", approval_wait_started_at");
        format!(
            "SELECT work.*, waits.approval_wait_started_at
            FROM ({review}) work LEFT JOIN ({waits}) waits ON waits.attempt=work.id"
        )
    } else {
        review
    };
    let source = format!(" FROM ({review}) remediations{}", where_clause(&filters));
    let order = match sort {
        "approval-wait" => APPROVAL_WAIT_ORDER,
        "oldest" => "created_at ASC, id ASC",
        _ => "created_at DESC, id DESC",
    };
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
        let mut selection_params: Vec<_> = wait_parameter.into_iter().collect();
        selection_params.push(id.to_owned());
        let mut scope = String::new();
        if !repository.is_empty() {
            selection_params.push(repository.clone());
            scope.push_str(" AND repository_id = ?");
        }
        if !executable.is_empty() {
            selection_params.push(executable.clone());
            scope.push_str(" AND ");
            scope.push_str(executable_scope);
        }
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
    let repository = if repository.is_empty() {
        None
    } else {
        let name: Option<String> = db.one(
            "SELECT name FROM assets WHERE id = ? AND kind = 'repository'",
            &[&repository],
            |row| row.get(0),
        )?;
        Some(json!({"id":repository,"name":name.as_deref().unwrap_or(&repository)}))
    };
    Ok((
        200,
        json!({
            "changes":changes,"selected_change":selection.pop(),
            "statuses":db.query(&format!("SELECT DISTINCT {display_status} AS display_status FROM changes c LEFT JOIN release_tracking r ON r.id = c.id ORDER BY display_status"),&[],|row|row.get::<_,String>(0))?,
            "status_groups":["active","verified","runtime_pending","deployment_verified","runtime_observed"],"status":status,
            "strategies":db.query("SELECT DISTINCT strategy FROM changes ORDER BY strategy",&[],|row|row.get::<_,String>(0))?,"strategy":strategy,
            "month":month,"fleet_from":fleet_from,"executable_from":executable_from,"executable":executable,"repository":repository,
            "search":search,"attempt":attempt,"ownership":ownership,"owner":owner,"sort":sort,
            "page":page,"selectedPage":selected_page,"next":next
        }),
    ))
}
