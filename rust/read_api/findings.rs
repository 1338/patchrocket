use sha2::{Digest, Sha256};

use super::*;

const ADVISORY: &str = "json_extract(f.data, '$.advisory')";
const SEVERITY: &str = "json_extract(f.data, '$.severity')";
const RANK: &str = "CASE json_extract(f.data, '$.severity') WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END";
const FIX: &str = "CASE WHEN json_extract(f.data, '$.fixed') <> '' THEN 1 ELSE 0 END";
const FROM: &str = " FROM findings f JOIN assets a ON a.id = f.asset_id";
const INDIVIDUAL: &str =
    "f.id, f.asset_id, f.source, f.last_seen, f.active, f.data, a.name AS asset_name";

fn on(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "on"
    )
}

fn sha256(value: &Value) -> String {
    format!("{:x}", Sha256::digest(value.as_str().unwrap_or_default()))
}

fn finding_rows(items: &mut [Value]) -> Result<()> {
    for row in items {
        let data = serde_json::from_str::<Value>(row["data"].as_str().unwrap_or_default())
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    5,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
        let mut details = serde_json::Map::new();
        for key in [
            "advisory", "severity", "package", "version", "fixed", "target",
        ] {
            let item = &data[key];
            if item.is_string() || item.is_number() || item.is_boolean() {
                details.insert(key.to_owned(), item.clone());
            }
        }
        let row = row.as_object_mut().expect("query results are objects");
        row.remove("data");
        row.insert("details".to_owned(), Value::Object(details));
    }
    Ok(())
}

pub(super) fn priority(db: &ReadConnection<'_>) -> ReadResult<Vec<Value>> {
    let order = order("findings");
    let mut items = read_rows(
        db,
        &format!("SELECT {INDIVIDUAL}{FROM} WHERE f.active = 1 ORDER BY {order} LIMIT 6"),
        &[],
    )?;
    finding_rows(&mut items)?;
    Ok(items)
}

fn order(view: &str) -> String {
    match view {
        "advisories" => "active DESC, severity_rank, asset_count DESC, advisory".to_owned(),
        "assets" => "active DESC, severity_rank, asset_name, asset_id".to_owned(),
        _ => format!("f.active DESC, {RANK}, {FIX} DESC, f.last_seen DESC, f.id"),
    }
}

struct Listing<'a> {
    query: &'a Query,
    display: Value,
    scope: &'static str,
    from: String,
    params: Vec<String>,
    columns: String,
    group: String,
    order: String,
    view: &'a str,
    asset: &'a str,
    page: i64,
}

impl<'a> Listing<'a> {
    fn new(query: &'a Query) -> Self {
        let severity = param(query, "severity");
        let finding_id = id_param(query, "finding_id", 64);
        let observation = match param(query, "observation") {
            observation @ ("detected" | "absent" | "all") => observation,
            _ if on(param(query, "history")) => "all",
            _ => "detected",
        };
        let asset = param(query, "asset");
        let exact = !asset.is_empty() && on(param(query, "asset_exact"));
        let asset_name = param(query, "asset_name").trim();
        let fix = on(param(query, "fix"));
        let page = param(query, "page")
            .parse::<i64>()
            .unwrap_or(1)
            .clamp(1, i64::MAX / SIZE);
        let advisory = param(query, "advisory").trim().to_ascii_uppercase();
        let package = param(query, "package").trim();
        let ecosystem = param(query, "ecosystem").trim();
        let target = param(query, "target").trim();
        let runtime = match param(query, "runtime") {
            runtime @ ("running" | "registry-only") => runtime,
            _ => "",
        };
        let view = match param(query, "view") {
            "advisories" if finding_id.is_empty() => "advisories",
            "assets" if finding_id.is_empty() && !advisory.is_empty() => "assets",
            _ => "findings",
        };
        let mut filters = Vec::new();
        let mut params = Vec::new();
        let mut scope = "";
        if exact {
            filter(&mut filters, &mut params, "f.asset_id", asset);
        } else if !asset.is_empty() {
            scope = "WITH RECURSIVE scope(id) AS (SELECT id FROM assets WHERE id = ? UNION SELECT l.target_id FROM asset_links l JOIN scope s
                ON l.source_id = s.id WHERE l.kind IN ('HOSTS', 'RUNS')) ";
            params.push(asset.to_owned());
            filters.push("f.asset_id IN (SELECT id FROM scope)".to_owned());
        }
        match observation {
            "detected" => filters.push("f.active = 1".to_owned()),
            "absent" => filters.push("f.active = 0".to_owned()),
            _ => {}
        }
        filter(&mut filters, &mut params, "f.id", &finding_id);
        for (field, search) in [
            ("a.name", asset_name),
            ("json_extract(f.data, '$.target')", target),
        ] {
            if !search.is_empty() {
                filters.push(format!("LOWER({field}) LIKE LOWER(?) ESCAPE '!'"));
                params.push(pattern(search));
            }
        }
        filter(
            &mut filters,
            &mut params,
            &format!("UPPER({ADVISORY})"),
            &advisory,
        );
        filter(
            &mut filters,
            &mut params,
            SEVERITY,
            &severity.to_ascii_uppercase(),
        );
        for (field, value) in [("package", package), ("type", ecosystem)] {
            if !value.is_empty() {
                filters.push(format!(
                    "LOWER(json_extract(f.data, '$.{field}')) = LOWER(?)"
                ));
                params.push(value.to_owned());
            }
        }
        if fix {
            filters.push("json_extract(f.data, '$.fixed') <> ''".to_owned());
        }
        if !runtime.is_empty() {
            let running = runtime == "running";
            let observed_running = if running {
                " AND CAST(json_extract(container.data, '$.running') AS TEXT) IN ('1', 'true')"
            } else {
                ""
            };
            let matches = "(image.id IN (SELECT image_id FROM observed)
                OR COALESCE(CAST(json_extract(image.data, '$.digest') AS TEXT) IN (SELECT digest FROM observed WHERE digest IS NOT NULL), FALSE))";
            let mode = if running {
                matches.to_owned()
            } else {
                format!("json_extract(image.data, '$.origin') = 'registry' AND NOT {matches}")
            };
            filters.push(format!("f.asset_id IN (WITH observed AS (SELECT DISTINCT image.id AS image_id, CAST(json_extract(image.data, '$.digest') AS TEXT) AS digest
                FROM asset_links link JOIN assets image ON image.id = link.target_id JOIN assets container ON container.id = link.source_id
                WHERE link.kind = 'RUNS' AND image.kind = 'image' AND container.kind = 'container'{observed_running})
                SELECT image.id FROM assets image WHERE image.kind = 'image' AND {mode})"));
        }
        let (columns, group) = match view {
            "advisories" => (format!("{ADVISORY} AS advisory, MIN({RANK}) AS severity_rank, COUNT(DISTINCT f.asset_id) AS asset_count,
                COUNT(*) AS finding_count, CAST(SUM(f.active) AS BIGINT) AS detected_count, SUM({FIX}) AS fix_count, MAX(f.active) AS active"), format!(" GROUP BY {ADVISORY}")),
            "assets" => (format!("a.id AS asset_id, a.name AS asset_name, a.kind AS asset_kind, MIN({RANK}) AS severity_rank,
                COUNT(*) AS finding_count, CAST(SUM(f.active) AS BIGINT) AS detected_count, SUM({FIX}) AS fix_count, MAX(f.active) AS active,
                CASE WHEN EXISTS(SELECT 1 FROM asset_links l WHERE l.source_id = a.id AND l.kind = 'BUILD_SOURCE') THEN 1 ELSE 0 END AS has_build_source"),
                " GROUP BY a.id, a.name, a.kind".to_owned()),
            _ => (INDIVIDUAL.to_owned(), String::new()),
        };
        let display = json!({"severity":severity,"observation":observation,"asset":asset,"exactAsset":exact,"assetName":asset_name,
            "fix":fix,"page":page,"advisory":advisory,"package":package,"ecosystem":ecosystem,"scanTarget":target,
            "runtime":runtime,"view":view,"findingId":finding_id});
        Self {
            query,
            display,
            scope,
            from: format!("{FROM}{}", where_clause(&filters)),
            params,
            columns,
            group,
            order: order(view),
            view,
            asset,
            page,
        }
    }

    fn result_page(&self, db: &ReadConnection<'_>, id: &str) -> ReadResult<Option<i64>> {
        let Self {
            scope,
            from,
            columns,
            group,
            order,
            params,
            view,
            ..
        } = self;
        if *view == "findings" {
            let ranked = format!(
                "{scope}SELECT f.id, ROW_NUMBER() OVER (ORDER BY {order}) AS result_position{from}"
            );
            return read_selected_page(db, &ranked, params, Some(id));
        }
        let sql = format!("{scope} SELECT {columns}{from}{group} ORDER BY {order}");
        let results = db.query(&sql, &read_parameters(params), |row| {
            row.get::<_, Option<String>>(0)
        })?;
        for (position, group_value) in results.into_iter().enumerate() {
            let group_value = group_value.unwrap_or_default();
            let matches = if *view == "advisories" {
                format!("{:x}", Sha256::digest(group_value)) == id
            } else {
                group_value == id
            };
            if matches {
                return Ok(Some(position as i64 / SIZE + 1));
            }
        }
        Ok(None)
    }
}

pub(super) fn group_page(db: &Connection, query: &Query) -> Result<Output> {
    read_group_page(&ReadConnection::Sqlite(db), query).map_err(read_error)
}

pub(super) fn read_group_page(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Output> {
    let listing = Listing::new(query);
    let prefix = match listing.view {
        "advisories" => "advisory-result-",
        "assets" => "affected-asset-result-",
        _ => return Ok(error(400, "Choose an advisory or affected asset group.")),
    };
    let Some(id) = param(query, "group")
        .strip_prefix(prefix)
        .filter(|id| hex_id(id, 64))
    else {
        return Ok(error(400, "Choose an advisory or affected asset group."));
    };
    Ok((200, json!({"page":listing.result_page(db, id)?})))
}

pub(super) fn redirect(db: &Connection, query: &Query) -> Result<Option<String>> {
    read_redirect(&ReadConnection::Sqlite(db), query).map_err(read_error)
}

pub(super) fn read_redirect(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Option<String>> {
    let Some(id) = query.get("locate_finding").filter(|id| hex_id(id, 64)) else {
        return Ok(None);
    };
    let listing = Listing::new(query);
    if listing.view != "findings" {
        return Ok(None);
    }
    let mut redirect = query.clone();
    redirect.remove("locate_finding");
    redirect.remove("page");
    match listing.result_page(db, id)? {
        None => {
            redirect.retain(|key, _| {
                matches!(key.as_str(), "fleet_from" | "finding_from" | "group_from")
            });
            redirect.insert("finding_id".into(), id.clone());
            redirect.insert("observation".into(), "all".into());
        }
        Some(page) if page > 1 => {
            redirect.insert("page".into(), page.to_string());
        }
        _ => {}
    }
    let encoded =
        serde_urlencoded::to_string(redirect).expect("serializing a map of strings succeeds");
    let query = if encoded.is_empty() {
        String::new()
    } else {
        format!("?{encoded}")
    };
    Ok(Some(format!("/findings{query}#finding-result-{id}")))
}

pub(super) fn data(db: &Connection, query: &Query) -> Result<Value> {
    read_data(&ReadConnection::Sqlite(db), query).map_err(read_error)
}

pub(super) fn read_data(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Value> {
    let listing = Listing::new(query);
    let Listing {
        scope,
        from,
        columns,
        group,
        order,
        params,
        view,
        asset,
        page,
        mut display,
        query,
    } = listing;
    let offset = (page - 1) * SIZE;
    let count_sql = format!("{scope} SELECT COUNT(*) FROM (SELECT 1{from}{group}) AS matching");
    let count: i64 = db
        .one(&count_sql, &read_parameters(&params), |row| row.get(0))?
        .unwrap_or_default();
    let mut items = read_rows(
        db,
        &format!(
            "{scope} SELECT {columns}{from}{group} ORDER BY {order} LIMIT {SIZE} OFFSET {offset}"
        ),
        &params,
    )?;
    if view == "findings" {
        finding_rows(&mut items)?;
    } else if view == "advisories" {
        for item in &mut items {
            item["group_id"] = json!(sha256(&item["advisory"]));
        }
    }
    let restricted_asset = if asset.is_empty() {
        None
    } else {
        db.one("SELECT name FROM assets WHERE id = ?", &[&asset], |row| {
            row.get::<_, String>(0)
        })?
        .map(|name| json!({"name":name}))
    };
    let asset_return = (!asset.is_empty())
        .then(|| {
            let value = param(query, "from");
            let (path, _, section) = return_path(value)?;
            (section == "asset-vulnerabilities"
                && path
                    .strip_prefix("/assets/")
                    .is_some_and(|id| hex_id(id, 64)))
            .then_some(value)
        })
        .flatten();
    let fleet_return = context(
        param(query, "fleet_from"),
        &["/fleet", "/app/fleet"],
        |_| true,
    );
    let finding_return = param(query, "finding_from");
    let finding_return = return_path(finding_return)
        .filter(|(path, _, section)| {
            *section == "finding-advisory"
                && path
                    .strip_prefix("/findings/")
                    .is_some_and(|id| hex_id(id, 64))
        })
        .map(|_| finding_return);
    let group_return = param(query, "group_from");
    let group_return = return_path(group_return).and_then(|(path, search, section)| {
        if path != "/findings" {
            return None;
        }
        let query = serde_urlencoded::from_str::<Query>(search).ok()?;
        let view = param(&query, "view");
        let label = match view {
            "advisories"
                if section
                    .strip_prefix("advisory-result-")
                    .is_some_and(|id| hex_id(id, 64)) =>
            {
                "Advisory groups"
            }
            "assets"
                if section
                    .strip_prefix("affected-asset-result-")
                    .is_some_and(|id| hex_id(id, 64)) =>
            {
                "Affected assets"
            }
            _ => return None,
        };
        Some(json!({"url":group_return,"view":view,"label":label}))
    });
    let extra = json!({"findings":items,"assetReturn":asset_return,"fleetReturn":fleet_return,"findingReturn":finding_return,
        "groupReturn":group_return,"lastPage":(count - 1).max(0) / SIZE + 1,"offset":offset,"matchCount":count,"restrictedAsset":restricted_asset});
    display
        .as_object_mut()
        .expect("display data is an object")
        .extend(extra.as_object().expect("extra data is an object").clone());
    Ok(display)
}
