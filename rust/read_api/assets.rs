use super::*;

const IDENTIFIERS: &[(&str, &[(&str, &str)])] = &[
    (
        "image",
        &[("digest", "Image digest"), ("platform", "Platform")],
    ),
    (
        "linux",
        &[("ssh_alias", "SSH target"), ("hostname", "Hostname")],
    ),
    (
        "repository",
        &[
            ("subdirectory", "Repository scope"),
            ("revision", "Scanned commit"),
        ],
    ),
    (
        "binary",
        &[("path", "Installed path"), ("digest", "Installed SHA-256")],
    ),
    ("workload", &[("scope", "Discovery scope")]),
    (
        "docker",
        &[
            ("context", "Docker context"),
            ("daemon_id", "Docker daemon ID"),
        ],
    ),
    (
        "container",
        &[("scope", "Discovery scope"), ("context", "Docker context")],
    ),
    ("namespace", &[("context", "Cluster context")]),
];

pub(super) const FAILED_AT: &str = "CASE WHEN json_extract(s.data, '$.outcome') = 'failed' AND
    (COALESCE(json_extract(a.data, '$.scan_outcome'), '') <> 'failed' OR json_extract(a.data, '$.scan_attempted_at') IS NULL
    OR json_extract(s.data, '$.attempted_at') >= json_extract(a.data, '$.scan_attempted_at'))
    THEN json_extract(s.data, '$.attempted_at')
    WHEN json_extract(a.data, '$.scan_outcome') = 'failed' THEN json_extract(a.data, '$.scan_attempted_at') END";

pub(super) fn scan_state() -> String {
    format!("CASE
        WHEN ({FAILED_AT}) IS NOT NULL AND (json_extract(a.data, '$.scanned_at') IS NULL OR ({FAILED_AT}) >= json_extract(a.data, '$.scanned_at')) THEN 'failed'
        WHEN json_extract(a.data, '$.scan_outcome') = 'failed' AND ({FAILED_AT}) IS NULL THEN 'failed'
        WHEN NULLIF(json_extract(a.data, '$.scanned_at'), '') IS NOT NULL OR NULLIF(json_extract(a.data, '$.scan_source'), '') IS NOT NULL THEN 'recorded'
        WHEN EXISTS(SELECT 1 FROM findings evidence WHERE evidence.asset_id = a.id) THEN 'recorded'
        WHEN a.kind IN ('image', 'linux', 'repository') THEN 'unscanned' ELSE '' END")
}

pub(super) const SCHEDULE_STATE: &str =
    "CASE WHEN s.id IS NULL THEN 'unscheduled' WHEN s.lease_until > unixepoch() THEN 'running'
    WHEN s.next_at <= unixepoch() THEN 'due' ELSE 'scheduled' END";

fn identity(position: usize) -> String {
    let clauses = IDENTIFIERS
        .iter()
        .filter_map(|(kind, fields)| {
            fields.get(position).map(|(field, _)| {
                format!("WHEN '{kind}' THEN CAST(json_extract(a.data, '$.{field}') AS TEXT)")
            })
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!("CASE a.kind {clauses} END")
}

fn category(input: &str, choices: &[&str]) -> String {
    choices
        .iter()
        .copied()
        .find(|&choice| choice == input)
        .unwrap_or_default()
        .into()
}

pub(super) fn registry_digest(value: &str) -> bool {
    let Some((repo, digest)) = value
        .to_ascii_lowercase()
        .split_once("@sha256:")
        .map(|(repo, hash)| (repo.to_owned(), hash.to_owned()))
    else {
        return false;
    };
    hex_id(&digest, 64)
        && repo
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'[')
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/[]-".contains(&b))
}

fn normalize_search(search: &str) -> &str {
    let Some((scheme, value)) = search.split_once("://") else {
        return search;
    };
    let locator = value.to_ascii_lowercase();
    let has_digest_prefix = locator.starts_with("sha256:")
        || locator.split_once('@').is_some_and(|(image, digest)| {
            !image.is_empty()
                && !image.chars().any(char::is_whitespace)
                && digest.starts_with("sha256:")
        });
    if matches!(
        scheme.to_ascii_lowercase().as_str(),
        "docker-pullable" | "docker" | "containerd" | "cri-o"
    ) && has_digest_prefix
    {
        value
    } else {
        search
    }
}

fn checklist(from: &str) -> Option<&str> {
    context(from, &["/settings/getting-started"], |section| {
        section == "getting-started-discovery"
    })
}

fn queue_return(from: &str) -> Option<&str> {
    context(from, &["/app/queue"], |section| {
        if matches!(section, "scheduled-scans" | "inventory-jobs") {
            return true;
        }
        let Some((section, item)) = section.split_once('/') else {
            return false;
        };
        match section {
            "scheduled-scans" => {
                item.strip_prefix("asset/").is_some_and(|id| hex_id(id, 64))
                    || item
                        .strip_prefix("connection/")
                        .is_some_and(|id| hex_id(id, 32) || hex_id(id, 64))
            }
            "inventory-jobs" => hex_id(item, 32) || hex_id(item, 64),
            _ => false,
        }
    })
}

fn scoped_return(from: &str, admin: bool) -> Option<Value> {
    let (path, query, fragment) = return_path(from)?;
    if !matches!(path, "/assets" | "/app/assets" | "/app")
        || !fragment
            .strip_prefix("asset-result-")
            .is_some_and(|id| hex_id(id, 64))
    {
        return None;
    }
    let query = serde_urlencoded::from_str::<Query>(query).ok()?;
    let mut label = None;
    for (name, length, scope_label) in [
        ("failed_connection", 32, "Failed scan images"),
        ("running_image", 64, "Running containers"),
        ("scope", 64, "Scoped assets"),
    ] {
        let id = param(&query, name);
        if id.is_empty() {
            continue;
        }
        let valid = if name == "failed_connection" {
            admin && hex_id(id, length)
        } else {
            hex_id(&id.to_ascii_lowercase(), length)
        };
        if !valid {
            return None;
        }
        label.get_or_insert(scope_label);
    }
    label.map(|label| json!({"url":from,"label":label}))
}

pub(super) fn list(db: &Connection, query: &Query, admin: bool) -> Result<Output> {
    read_list(&ReadConnection::Sqlite(db), query, admin).map_err(read_error)
}

pub(super) fn read_list(db: &ReadConnection<'_>, query: &Query, admin: bool) -> ReadResult<Output> {
    let mut kind = param(query, "kind");
    let asset_id = id_param(query, "asset_id", 64);
    let search = param(query, "q").trim();
    let scan = category(param(query, "scan"), &["recorded", "failed", "unscanned"]);
    let schedule = category(
        param(query, "schedule"),
        &["due", "running", "scheduled", "unscheduled"],
    );
    let sort = category(
        param(query, "sort"),
        &["newest", "oldest", "next-due", "scan-failures"],
    );
    let from = param(query, "from");
    let page = page(query);
    let scope = param(query, "scope").to_ascii_lowercase();
    let running = param(query, "running_image").to_ascii_lowercase();
    let connection = param(query, "failed_connection");
    let mut filters = Vec::new();
    let mut params = Vec::new();
    let mut scope_params = Vec::new();
    let mut asset_scope = Value::Null;
    let mut failed_connection = Value::Null;
    let mut runtime_scope = Value::Null;
    let mut cte = "";
    if !scope.is_empty() {
        if !hex_id(&scope, 64) {
            return Ok(error(400, "Choose a valid asset scope."));
        }
        let asset = db.one(
            "SELECT name, kind FROM assets WHERE id = ?",
            &[&scope],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        let path = format!("/assets/{scope}");
        asset_scope = json!({"id":scope,"name":asset.as_ref().map(|(name, _)| name),"return":context(from, &[&path], |section| section == "asset-vulnerabilities")});
        if admin
            && asset.is_some_and(|(_, kind)| kind == "docker")
            && let Some(url) = checklist(from)
        {
            asset_scope["checklistReturn"] = json!(url);
        }
        cte = "WITH RECURSIVE scope(id) AS (SELECT id FROM assets WHERE id = ? UNION SELECT l.target_id FROM asset_links l JOIN scope s ON l.source_id = s.id WHERE l.kind IN ('HOSTS', 'RUNS')) ";
        scope_params.push(scope);
        filters.push("a.id IN (SELECT id FROM scope)".into());
    }
    if !connection.is_empty() {
        if !admin {
            return Ok(error(
                403,
                "Administrator access is required to view connection scan details.",
            ));
        }
        if !hex_id(connection, 32) {
            return Ok(error(400, "Choose a Kubernetes connection."));
        }
        let row = db.one("SELECT name, json_extract(data, '$.last_scan.failed_images') FROM inventory_connections WHERE id = ? AND kind = 'cluster' AND json_extract(data, '$.last_scan.status') = 'failed'", &[&connection], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)))?;
        let name: Option<String> = db.one(
            "SELECT name FROM inventory_connections WHERE id = ? AND kind = 'cluster'",
            &[&connection],
            |row| row.get(0),
        )?;
        let images = row
            .and_then(|(_, images)| images)
            .unwrap_or_else(|| "[]".into());
        let has_images =
            serde_json::from_str::<Vec<Value>>(&images).is_ok_and(|images| !images.is_empty());
        failed_connection = json!({"id":connection,"name":name,"hasImages":has_images,"queueReturn":queue_return(from),"checklistReturn":checklist(from)});
        let values = db.json_array_rows("?", None);
        filters.push(format!(
            "a.id IN (SELECT value FROM {values} AS scanned_image)"
        ));
        params.push(images);
        kind = "image";
    }
    if !running.is_empty() {
        if !hex_id(&running, 64) {
            return Ok(error(400, "Choose a valid image."));
        }
        let image = db.one("SELECT name, CAST(json_extract(data, '$.digest') AS TEXT) FROM assets WHERE id = ? AND kind = 'image'", &[&running], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)))?;
        let digest = image.as_ref().and_then(|(_, digest)| digest.as_deref());
        let mut back = None;
        if let Some((path, _, "finding-runtime")) = return_path(from)
            && let Some(id) = path.strip_prefix("/findings/").filter(|id| hex_id(id, 64))
            && db
                .one(
                    "SELECT 1 FROM findings WHERE id = ? AND asset_id = ?",
                    &[&id, &running],
                    |_| Ok(()),
                )?
                .is_some()
        {
            back = Some(from);
        }
        runtime_scope = json!({"id":running,"name":image.as_ref().map(|(name, _)| name),"digest":digest,"return":back});
        let digest =
            serde_json::to_string(&digest).expect("serializing a nullable string succeeds");
        filters.push("a.id IN (SELECT container.id FROM asset_links link JOIN assets image ON image.id = link.target_id JOIN assets container ON container.id = link.source_id
            WHERE link.kind = 'RUNS' AND image.kind = 'image' AND container.kind = 'container' AND CAST(json_extract(container.data, '$.running') AS TEXT) IN ('1', 'true')
                AND (image.id = ? OR CAST(json_extract(image.data, '$.digest') AS TEXT) = json_extract(?, '$')))".into());
        params.extend([running, digest]);
        kind = "container";
    }
    filter(&mut filters, &mut params, "a.kind", kind);
    filter(&mut filters, &mut params, "a.id", &asset_id);
    let primary = identity(0);
    let secondary = identity(1);
    let mut registry = "NULL".to_owned();
    let mut select_params = Vec::new();
    if !search.is_empty() {
        let lookup = pattern(normalize_search(search));
        let mut matches = format!(
            "LOWER(a.name) LIKE LOWER(?) ESCAPE '!' OR LOWER({primary}) LIKE LOWER(?) ESCAPE '!' OR LOWER({secondary}) LIKE LOWER(?) ESCAPE '!'"
        );
        params.extend([lookup.clone(), lookup.clone(), lookup.clone()]);
        if kind.is_empty() || kind == "image" {
            let suffix = "_".repeat(64);
            let references = db.json_array_rows("a.data", Some("repo_digests"));
            registry = format!(
                "CASE WHEN a.kind = 'image' THEN (SELECT ref.value FROM {references} ref
                WHERE ref.type = 'text'  AND LOWER(ref.value) LIKE '%@sha256:{suffix}'
                AND LOWER(ref.value) LIKE LOWER(?) ESCAPE '!' ORDER BY ref.value LIMIT 1) END"
            );
            matches.push_str(&format!(" OR ({registry}) IS NOT NULL"));
            params.push(lookup.clone());
            select_params.push(lookup);
        }
        let id = search.to_ascii_lowercase();
        if hex_id(&id, 64) {
            matches.push_str(" OR a.id = ?");
            params.push(id);
        }
        filters.push(format!("({matches})"));
    }
    let scan_state = scan_state();
    filter(&mut filters, &mut params, &format!("({scan_state})"), &scan);
    filter(
        &mut filters,
        &mut params,
        &format!("({SCHEDULE_STATE})"),
        &schedule,
    );
    let order = match sort.as_str() {
        "newest" => "a.observed_at DESC, ".to_owned(),
        "oldest" => "a.observed_at ASC, ".to_owned(),
        "next-due" => format!(
            "CASE WHEN ({SCHEDULE_STATE}) IN ('due', 'scheduled') THEN 0 ELSE 1 END,
             CASE WHEN ({SCHEDULE_STATE}) IN ('due', 'scheduled') THEN s.next_at END ASC, "
        ),
        "scan-failures" => format!(
            "CASE WHEN ({scan_state}) = 'failed' THEN 0 ELSE 1 END,
             CASE WHEN ({scan_state}) = 'failed' THEN COALESCE({FAILED_AT}, '') ELSE '' END DESC, "
        ),
        _ => String::new(),
    };
    let order = format!("{order}a.kind, a.name, a.id");
    let source = format!(
        " FROM assets a LEFT JOIN scan_schedules s ON s.id = a.id{}",
        where_clause(&filters)
    );
    let sql = format!("{cte}SELECT a.id, a.kind, a.name, a.observed_at, CAST(json_extract(a.data, '$.scan_outcome') AS TEXT) AS scan_outcome,
        CAST(json_extract(a.data, '$.scan_source') AS TEXT) AS scan_source, CAST(json_extract(a.data, '$.scanned_at') AS TEXT) AS scanned_at,
        COALESCE({FAILED_AT}, CAST(json_extract(a.data, '$.scan_attempted_at') AS TEXT)) AS scan_attempted_at,
        {scan_state} AS scan_state, {SCHEDULE_STATE} AS schedule_state, s.next_at AS schedule_next_at,
        {primary} AS identity_primary, {secondary} AS identity_secondary, {registry} AS matched_registry_digest
        {source} ORDER BY {order}{}", window(page));
    let select = [
        scope_params.as_slice(),
        select_params.as_slice(),
        params.as_slice(),
    ]
    .concat();
    let mut visible = read_rows(db, &sql, &select)?;
    let next = visible.len() > SIZE as usize;
    visible.truncate(SIZE as usize);
    let selected_page = read_selected_page(
        db,
        &format!(
            "{cte}SELECT a.id, ROW_NUMBER() OVER (ORDER BY {order}) AS result_position{source}"
        ),
        &[scope_params, params].concat(),
        selected(query, 64, &visible),
    )?;
    for asset in &mut visible {
        let fields = IDENTIFIERS
            .iter()
            .find(|(kind, _)| asset["kind"] == *kind)
            .map(|(_, fields)| *fields)
            .unwrap_or_default();
        let mut identifiers = Vec::new();
        let object = asset.as_object_mut().expect("query results are objects");
        for (index, key) in ["identity_primary", "identity_secondary"]
            .iter()
            .enumerate()
        {
            if let Some(Value::String(value)) = object.remove(*key)
                && !value.is_empty()
                && object["name"] != value
                && let Some((_, label)) = fields.get(index)
            {
                identifiers.push(json!({"label":label,"value":value}));
            }
        }
        if let Some(Value::String(value)) = object.remove("matched_registry_digest")
            && registry_digest(&value)
            && object["name"] != value
            && !identifiers.iter().any(|entry| entry["value"] == value)
        {
            identifiers.push(json!({"label":"Registry digest","value":value}));
        }
        asset["identifiers"] = json!(identifiers);
    }
    let scoped = if failed_connection.is_null() && asset_scope.is_null() && runtime_scope.is_null()
    {
        scoped_return(from, admin)
    } else {
        None
    };
    let overview = context(param(query, "overview_from"), &["/"], |section| {
        matches!(
            section,
            "overview-scan-recorded"
                | "overview-scan-failed"
                | "overview-scan-unscanned"
                | "overview-scan-assets-due"
                | "overview-scan-connections-due"
        )
    });
    Ok((
        200,
        json!({
            "assets":visible,"kinds":db.query("SELECT DISTINCT kind FROM assets ORDER BY kind",&[],|row|row.get::<_,String>(0))?,
            "kind":kind,"assetId":asset_id,"search":search,"scan":scan,"schedule":schedule,"sort":sort,
            "failedConnection":failed_connection,"assetScope":asset_scope,"runtimeScope":runtime_scope,
            "scopedInventoryReturn":scoped,"overviewScanReturn":overview,"page":page,"selectedPage":selected_page,"next":next
        }),
    ))
}
