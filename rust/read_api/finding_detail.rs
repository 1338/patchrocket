use sha2::{Digest, Sha256};

use super::asset_detail::{
    asset_link, build_sources, decode, fields, link, provisioning_file_issue,
};
use super::*;

const RUNTIME_OBSERVATIONS: &str = "SELECT container.id, image.id AS image_id,
    CAST(json_extract(image.data, '$.digest') AS TEXT) AS digest,
    CASE WHEN CAST(json_extract(container.data, '$.running') AS TEXT) IN ('1', 'true') THEN 1 ELSE 0 END AS running
    FROM asset_links relation JOIN assets image ON image.id = relation.target_id JOIN assets container ON container.id = relation.source_id
    WHERE relation.kind = 'RUNS' AND image.kind = 'image' AND container.kind = 'container'";

struct Record {
    row: Value,
    details: Value,
    asset: Value,
}

impl Record {
    fn lookup(db: &ReadConnection<'_>, id: &str) -> ReadResult<Option<Self>> {
        if !hex_id(id, 64) {
            return Ok(None);
        }
        let scan_state = assets::scan_state();
        let failed_at = assets::FAILED_AT;
        let result = read_rows(db, &format!("SELECT f.*, a.kind AS asset_kind, a.name AS asset_name, a.data AS asset_data,
            {scan_state} AS scan_state, {failed_at} AS failed_at FROM findings f JOIN assets a ON a.id = f.asset_id
            LEFT JOIN scan_schedules s ON s.id = a.id WHERE f.id = ?"), &[id.to_owned()])?.pop();
        result
            .map(|row| {
                Ok(Self {
                    details: decode(&row["data"])?,
                    asset: decode(&row["asset_data"])?,
                    row,
                })
            })
            .transpose()
    }
}

fn return_context(value: &str) -> Option<(&str, &'static str)> {
    let (path, _, fragment) = return_path(value)?;
    let label = match path {
        "/" => "Overview",
        "/findings" => "Vulnerabilities",
        _ if path
            .strip_prefix("/assets/")
            .is_some_and(|id| hex_id(id, 64))
            && fragment
                .strip_prefix("asset-finding-")
                .is_some_and(|id| hex_id(id, 64)) =>
        {
            "Asset vulnerabilities"
        }
        _ if path
            .strip_prefix("/findings/")
            .is_some_and(|id| hex_id(id, 64)) =>
        {
            match fragment.split('/').next()? {
                "build-source" => "Build source",
                "deployment-source" => "Deployment source",
                "related-source" => "Related source",
                _ => return None,
            }
        }
        _ if path
            .strip_prefix("/remediations/")
            .is_some_and(|id| hex_id(id, 24))
            && fragment == "remediation-original-finding" =>
        {
            "Remediation plan"
        }
        _ => return None,
    };
    Some((value, label))
}

pub(super) fn data(db: &Connection, id: &str, query: &Query) -> Result<Option<Value>> {
    read_data(&ReadConnection::Sqlite(db), id, query).map_err(read_error)
}

pub(super) fn read_data(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
) -> ReadResult<Option<Value>> {
    let Some(record) = Record::lookup(db, id)? else {
        return Ok(None);
    };
    let Record {
        row,
        details,
        asset,
    } = &record;
    let asset_id = row["asset_id"].as_str().expect("asset ID is text");
    let base = format!("/findings/{id}");
    let from = return_context(param(query, "from"));
    let params = from.map_or_else(Vec::new, |(from, _)| vec![("from", from)]);
    let detail_url = link(&base, &params, "#finding-details");
    let asset_url = link(
        &format!("/assets/{asset_id}"),
        &[("from", &detail_url)],
        "#asset-title",
    );
    let mut finding = fields(row, &["id", "source", "asset_name", "last_seen"]);
    finding["asset_url"] = json!(asset_url);
    finding["active"] = json!(row["active"] == 1);
    finding["details"] = fields(
        details,
        &[
            "advisory", "severity", "package", "version", "fixed", "target", "title", "cvss",
        ],
    );
    finding["url"] = json!(base);
    finding["advisory_url"] = json!(super::change_detail::safe_external(&details["url"]));
    let runtime = if row["asset_kind"] == "image" {
        let (observed, running): (i64, i64) = db
            .one(
                &format!(
                    "SELECT COUNT(DISTINCT id), COUNT(DISTINCT CASE WHEN running = 1 THEN id END)
            FROM ({RUNTIME_OBSERVATIONS}) AS observed WHERE image_id = ? OR digest = ?"
                ),
                &[&asset_id, &asset["digest"].as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?
            .unwrap_or_default();
        Some(
            json!({"observed":observed,"running":running,"registry":asset["origin"] == "registry"}),
        )
    } else {
        None
    };
    let runtime_url = runtime
        .as_ref()
        .filter(|runtime| runtime["running"].as_i64().unwrap_or_default() > 0)
        .map(|_| {
            let origin = link(&base, &params, "#finding-runtime");
            link(
                "/assets",
                &[("running_image", asset_id), ("from", &origin)],
                "#asset-results",
            )
        });
    let mut scan = fields(asset, &["scan_source", "scanned_at"]);
    scan["scan_state"] = row["scan_state"].clone();
    scan["scan_attempted_at"] = row["failed_at"].clone();
    let advisory = details["advisory"].as_str().unwrap_or_default();
    let advisory_from = link(&base, &params, "#finding-advisory");
    let mut advisory_params = vec![
        ("advisory", advisory),
        ("view", "assets"),
        ("finding_from", &advisory_from),
    ];
    if row["active"] != 1 {
        advisory_params.push(("observation", "all"));
    }
    let (back, back_label) = from.unwrap_or(("/findings", "Vulnerabilities"));
    let mut repositories = Vec::new();
    let mut source_findings = std::collections::BTreeMap::new();
    let linked = read_rows(db,"SELECT l.*, a.id, a.name, a.kind AS asset_kind,
            NULL AS workload, NULL AS workload_scope, p.path AS provisioning_file, NULLIF(p.revision, '') AS provisioning_revision,
            CASE WHEN p.path IS NOT NULL THEN a.data END AS provisioning_repository FROM asset_links l
        JOIN assets a ON a.id = CASE WHEN l.source_id = ?1 THEN l.target_id ELSE l.source_id END
        LEFT JOIN provisioning_link_files p ON l.kind='PROVISIONED_FROM' AND p.asset_id=l.source_id AND p.repository_id=l.target_id
        WHERE (l.source_id = ?1 OR l.target_id = ?1) AND a.kind = 'repository'
        UNION
        SELECT l.*, a.id, a.name, a.kind AS asset_kind, workload.name AS workload,
            json_extract(workload.data, '$.scope') AS workload_scope, NULL, NULL, NULL
        FROM asset_links running
        JOIN assets image ON image.id = running.target_id AND image.kind = 'image'
        JOIN assets container ON container.id = running.source_id AND container.kind = 'container'
        JOIN asset_links pod_host ON pod_host.target_id = container.id AND pod_host.kind = 'HOSTS'
        JOIN assets pod ON pod.id = pod_host.source_id AND pod.kind = 'pod'
        JOIN asset_links workload_host ON workload_host.target_id = pod.id AND workload_host.kind = 'HOSTS'
        JOIN assets workload ON workload.id = workload_host.source_id AND workload.kind = 'workload'
        JOIN asset_links l ON l.source_id = workload.id AND l.kind = 'DEPLOYED_FROM'
        JOIN assets a ON a.id = l.target_id AND a.kind = 'repository'
        WHERE image.id = ?1 AND running.kind = 'RUNS'
            AND CAST(json_extract(container.data, '$.running') AS TEXT) IN ('1', 'true')
        ORDER BY kind,name,id,source_id",&[asset_id.to_owned()])?;
    for item in linked {
        let repository = item["id"].as_str().expect("asset ID is text");
        if matches!(
            item["kind"].as_str(),
            Some(
                "BUILT_FROM"
                    | "BUILD_SOURCE"
                    | "ASSOCIATED_SOURCE"
                    | "DEPLOYED_FROM"
                    | "PROVISIONED_FROM"
            )
        ) {
            let hash = format!(
                "{:x}",
                Sha256::digest(
                    json!(["asset", item["source_id"], item["kind"], item["target_id"]])
                        .to_string()
                )
            );
            let anchor = format!("related-source/{hash}");
            let origin = link(&base, &params, &format!("#{anchor}"));
            let mut repository_item = fields(
                &item,
                &[
                    "name",
                    "asset_kind",
                    "kind",
                    "discovery",
                    "observed_at",
                    "workload",
                    "workload_scope",
                ],
            );
            let file_issue = provisioning_file_issue(&item)?;
            repository_item["provisioning_file"] = item["provisioning_file"].clone();
            repository_item["provisioning_revision"] = item["provisioning_revision"].clone();
            repository_item["provisioning_file_issue"] = json!(file_issue);
            repository_item["url"] = json!(asset_link(&item["id"]).map(|url| {
                if file_issue.is_none()
                    && let Some(file) = item["provisioning_file"].as_str()
                {
                    link(
                        &url,
                        &[
                            ("from", &origin),
                            ("infra_path", file),
                            ("infra_exact", "1"),
                        ],
                        "#infrastructure-declarations",
                    )
                } else {
                    link(&url, &[("from", &origin)], "")
                }
            }));
            repository_item["anchor"] = json!(anchor);
            repositories.push(repository_item);
        }
        if matches!(item["kind"].as_str(), Some("BUILT_FROM" | "BUILD_SOURCE")) {
            for source in read_rows(
                db,
                "SELECT id,data FROM findings WHERE asset_id = ? AND active = 1",
                &[repository.to_owned()],
            )? {
                let source_details = decode(&source["data"])?;
                if fields(&source_details, &["advisory", "package", "version"])
                    != fields(details, &["advisory", "package", "version"])
                {
                    continue;
                }
                let source_id = source["id"].as_str().expect("finding ID is text");
                let hash = format!(
                    "{:x}",
                    Sha256::digest(json!(["finding", source_id]).to_string())
                );
                let anchor = format!("related-source/{hash}");
                let origin = link(&base, &params, &format!("#{anchor}"));
                let url = link(
                    &format!("/findings/{source_id}"),
                    &[("from", &origin)],
                    "#finding-details",
                );
                source_findings.insert(
                    source_id.to_owned(),
                    json!({"url":url,"name":item["name"],"anchor":anchor}),
                );
            }
        }
    }
    let history = history_data(db, id, query, &record)?;
    Ok(Some(json!({
        "title":advisory,"finding":finding,"review":null,"runtime":runtime,"cleanup_url":null,"package_update_url":null,"scan":scan,
        "urls":{"back":back,"back_label":back_label,"advisory":link("/findings",&advisory_params,"#vulnerability-results"),
            "history":link(&base,&params,"#remediation-history"),"history_api":format!("/api/findings/{id}/history"),
            "runtime":runtime_url,"asset_scan":(scan["scan_state"] == "failed").then(||link(&format!("/assets/{asset_id}"),&[("from",&detail_url)],"#scan-failure"))},
        "repositories":repositories,"source_findings":source_findings.into_values().collect::<Vec<_>>(),
        "build_sources":build_sources(asset),"delivery_sources":[],"preparation":null,"history":history
    })))
}

fn history_data(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
    record: &Record,
) -> ReadResult<Value> {
    let search = param(query, "history_q").trim();
    let attempt = param(query, "attempt");
    let attempt = if hex_id(attempt, 24) { attempt } else { "" };
    let size = 25_i64;
    let page = param(query, "history_page")
        .parse::<i64>()
        .unwrap_or(1)
        .clamp(1, 100000);
    let offset = (page - 1) * size;
    let mut scope = "c.finding_id = ?".to_owned();
    let mut params = vec![id.to_owned()];
    if record.row["asset_kind"] == "image"
        && let Some(digest) = record.asset["digest"]
            .as_str()
            .filter(|digest| !digest.is_empty())
    {
        let advisories = db.json_array_rows("c.data", Some("plan.advisories"));
        scope.push_str(&format!(" OR (c.strategy = 'docker-base' AND json_extract(c.data, '$.observed_image') = ?
            AND json_extract(c.data, '$.finding.package') = json_extract(?, '$') AND json_extract(c.data, '$.finding.type') = json_extract(?, '$')
            AND EXISTS (SELECT 1 FROM {advisories} advisory WHERE advisory.type='text' AND advisory.value=json_extract(?, '$')))"));
        params.extend([
            digest.to_owned(),
            record.details["package"].to_string(),
            record.details["type"].to_string(),
            record.details["advisory"].to_string(),
        ]);
    }
    let filter = if search.is_empty() {
        ""
    } else {
        params.extend(vec![pattern(search); 2]);
        "WHERE LOWER(title) LIKE LOWER(?) ESCAPE '!' OR LOWER(id) LIKE LOWER(?) ESCAPE '!'"
    };
    params.push(attempt.to_owned());
    let display = remediations::display_status(db);
    let result = read_rows(db,&format!("WITH scoped AS (SELECT c.id,c.strategy,c.created_at,
        COALESCE(CAST(json_extract(c.data, '$.title') AS TEXT),json_extract(c.data, '$.finding.advisory'),SUBSTR(c.id,1,8)) AS title,
        {display} AS display_status FROM changes c LEFT JOIN release_tracking r ON r.id = c.id WHERE {scope}),
        ranked AS (SELECT scoped.*,ROW_NUMBER() OVER (ORDER BY created_at DESC,id DESC) AS position FROM scoped {filter}),
        summary AS (SELECT COUNT(*) AS total,MAX(CASE WHEN id = ? THEN position END) AS selected_position FROM ranked),
        window_start AS (SELECT summary.*,COALESCE(((selected_position - 1) / {size}) * {size},{offset}) AS row_offset FROM summary)
        SELECT ranked.id,ranked.strategy,ranked.created_at,ranked.title,ranked.display_status,
        window_start.total,window_start.selected_position,window_start.row_offset FROM window_start
        LEFT JOIN ranked ON ranked.position > window_start.row_offset AND ranked.position <= window_start.row_offset + {size}
        ORDER BY ranked.position"),&params)?;
    let summary = &result[0];
    let total = summary["total"].as_i64().unwrap_or_default();
    let offset = summary["row_offset"].as_i64().unwrap_or_default();
    let page = offset / size + 1;
    let selected = (!summary["selected_position"].is_null()).then_some(attempt);
    let mut context = return_context(param(query, "from"))
        .map_or_else(Vec::new, |(from, _)| vec![("from", from)]);
    if !search.is_empty() {
        context.push(("history_q", search));
    }
    let page_string = page.to_string();
    if page > 1 {
        context.push(("history_page", &page_string));
    }
    let origin = link(&format!("/findings/{id}"), &context, "#remediation-history");
    let rows = result
        .into_iter()
        .filter(|row| !row["id"].is_null())
        .map(|row| {
            let mut item = fields(
                &row,
                &["id", "strategy", "created_at", "title", "display_status"],
            );
            item["url"] = json!(link(
                &format!(
                    "/remediations/{}",
                    row["id"].as_str().expect("attempt ID is text")
                ),
                &[("from", &origin)],
                ""
            ));
            item
        })
        .collect::<Vec<_>>();
    Ok(
        json!({"rows":rows,"search":search,"page":page,"lastPage":(total-1).max(0)/size+1,"total":total,"offset":offset,"attempt":attempt,"selected":selected}),
    )
}

pub(super) fn history(db: &Connection, id: &str, query: &Query) -> Result<Option<Value>> {
    read_history(&ReadConnection::Sqlite(db), id, query).map_err(read_error)
}

pub(super) fn read_history(
    db: &ReadConnection<'_>,
    id: &str,
    query: &Query,
) -> ReadResult<Option<Value>> {
    Record::lookup(db, id)?
        .map(|record| history_data(db, id, query, &record))
        .transpose()
}
