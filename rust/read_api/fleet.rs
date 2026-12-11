use std::collections::{BTreeMap, BTreeSet};

use super::*;

const LIMIT: i64 = 100;
const PREVIEW: i64 = 20;
type Names = BTreeMap<String, String>;
type Shared = BTreeMap<String, BTreeMap<String, Vec<Value>>>;

#[derive(Default)]
struct Exposure {
    advisory: String,
    package: String,
    ecosystem: String,
    rank: u8,
    fixed: bool,
    running: Names,
    workloads: Names,
    repositories: Names,
}

impl Exposure {
    fn priority(&self) -> usize {
        usize::from(self.rank) * 100 + self.running.len().min(49) * 2 + usize::from(self.fixed)
    }

    fn preview(&self) -> Value {
        let preview = |items: &Names| {
            json!(
                items
                    .iter()
                    .take(PREVIEW as usize)
                    .collect::<BTreeMap<_, _>>()
            )
        };
        json!({
            "advisory":self.advisory,"package":self.package,"type":self.ecosystem,
            "rank":self.rank,"priority":self.priority(),"fix_available":self.fixed,
            "running":preview(&self.running),"workloads":preview(&self.workloads),"repositories":preview(&self.repositories),
            "running_count":self.running.len(),"workload_count":self.workloads.len(),"repository_count":self.repositories.len()
        })
    }
}

fn exposure(db: &ReadConnection<'_>) -> ReadResult<(BTreeMap<String, Value>, Vec<Exposure>)> {
    let assets = read_rows(db,"SELECT id,kind,name,data,CAST(json_extract(data, '$.digest') AS TEXT) AS digest FROM assets",&[])?
        .into_iter().map(|asset|(string(&asset,"id").to_owned(),asset)).collect::<BTreeMap<_,_>>();
    let mut hosts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut sources: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in read_rows(
        db,
        "SELECT kind,source_id,target_id FROM asset_links WHERE kind IN ('HOSTS','BUILT_FROM','ASSOCIATED_SOURCE')",
        &[],
    )? {
        let source = string(&row, "source_id").to_owned();
        let target = string(&row, "target_id").to_owned();
        if row["kind"] == "HOSTS" {
            hosts.entry(target).or_default().push(source);
        } else {
            sources.entry(source).or_default().push(target);
        }
    }
    let mut by_image: BTreeMap<String, Names> = BTreeMap::new();
    let mut by_digest: BTreeMap<String, Names> = BTreeMap::new();
    let observations = read_rows(db,"SELECT container.id,container.name,image.id AS image_id,CAST(json_extract(image.data, '$.digest') AS TEXT) AS digest
        FROM asset_links link JOIN assets image ON image.id = link.target_id JOIN assets container ON container.id = link.source_id
        WHERE link.kind = 'RUNS' AND image.kind = 'image' AND container.kind = 'container'
            AND CAST(json_extract(container.data, '$.running') AS TEXT) IN ('1','true')",&[])?;
    for item in observations {
        let id = string(&item, "id");
        let name = string(&item, "name");
        by_image
            .entry(string(&item, "image_id").to_owned())
            .or_default()
            .insert(id.to_owned(), name.to_owned());
        if let Some(digest) = item["digest"].as_str() {
            by_digest
                .entry(digest.to_owned())
                .or_default()
                .insert(id.to_owned(), name.to_owned());
        }
    }
    let mut groups = BTreeMap::new();
    for finding in read_rows(
        db,
        "SELECT asset_id,data FROM findings WHERE active = 1",
        &[],
    )? {
        let id = string(&finding, "asset_id");
        let details = super::asset_detail::decode(&finding["data"])?;
        let advisory = string(&details, "advisory");
        let ecosystem = string(&details, "type");
        let package = if matches!(ecosystem, "ubuntu" | "debian") {
            format!("{ecosystem} packages")
        } else {
            string(&details, "package").to_owned()
        };
        let group = groups
            .entry((advisory.to_owned(), ecosystem.to_owned(), package.clone()))
            .or_insert_with(|| Exposure {
                advisory: advisory.into(),
                ecosystem: ecosystem.into(),
                package,
                ..Default::default()
            });
        group.rank = group.rank.max(match string(&details, "severity") {
            "CRITICAL" => 4,
            "HIGH" => 3,
            "MEDIUM" => 2,
            "LOW" => 1,
            _ => 0,
        });
        group.fixed |= details["fixed"]
            .as_str()
            .is_some_and(|version| !version.trim().is_empty());
        let asset = assets.get(id);
        let matching_digest = asset
            .filter(|asset| asset["kind"] == "image")
            .and_then(|asset| asset["digest"].as_str())
            .and_then(|digest| by_digest.get(digest));
        for (container, name) in by_image
            .get(id)
            .into_iter()
            .flatten()
            .chain(matching_digest.into_iter().flatten())
        {
            if group
                .running
                .insert(container.clone(), name.clone())
                .is_some()
            {
                continue;
            }
            for workload in hosts
                .get(container)
                .into_iter()
                .flatten()
                .flat_map(|parent| hosts.get(parent).into_iter().flatten())
            {
                if let Some(asset) = assets
                    .get(workload)
                    .filter(|asset| asset["kind"] == "workload")
                {
                    group
                        .workloads
                        .insert(workload.clone(), string(asset, "name").to_owned());
                }
            }
        }
        let repositories = if asset.is_some_and(|asset| asset["kind"] == "repository") {
            vec![id.to_owned()]
        } else {
            sources.get(id).cloned().unwrap_or_default()
        };
        for repository in repositories {
            if let Some(asset) = assets
                .get(&repository)
                .filter(|asset| asset["kind"] == "repository")
            {
                group
                    .repositories
                    .insert(repository, string(asset, "name").to_owned());
            }
        }
    }
    let mut groups = groups.into_values().collect::<Vec<_>>();
    groups.sort_by(|a, b| {
        b.priority()
            .cmp(&a.priority())
            .then_with(|| a.advisory.cmp(&b.advisory))
    });
    Ok((assets, groups))
}

fn shared_packages(assets: &BTreeMap<String, Value>) -> ReadResult<Shared> {
    let mut shared: Shared = BTreeMap::new();
    for (id, asset) in assets {
        let data = super::asset_detail::decode(&asset["data"])?;
        for component in data["sbom"]["components"].as_array().into_iter().flatten() {
            let purl = match component["purl"].as_str() {
                Some(purl) if purl.starts_with("pkg:") => purl.to_owned(),
                _ if data["scan_source"] == "Demo advisories" => {
                    format!("pkg:composer/{}", string(component, "name"))
                }
                _ => continue,
            };
            let package = purl
                .split(['@', '?', '#'])
                .next()
                .expect("split contains first segment");
            let version = match &component["version"] {
                Value::Null => json!("Unknown"),
                Value::String(value)
                    if value
                        .parse::<i64>()
                        .is_ok_and(|number| number.to_string() == *value) =>
                {
                    json!(value.parse::<i64>().expect("checked integer"))
                }
                version => version.clone(),
            };
            let versions = shared
                .entry(package.to_owned())
                .or_default()
                .entry(id.clone())
                .or_default();
            if !versions.contains(&version) {
                versions.push(version);
            }
        }
    }
    shared.retain(|_, observations| observations.len() > 1);
    Ok(shared)
}

fn string<'a>(item: &'a Value, key: &str) -> &'a str {
    item[key].as_str().unwrap_or_default()
}

fn page_for(query: &Query, key: &str, size: i64) -> (i64, usize) {
    let page = param(query, key)
        .parse::<i64>()
        .unwrap_or(1)
        .clamp(1, 100000);
    (page, ((page - 1) * size) as usize)
}

fn history(db: &ReadConnection<'_>, offset: usize) -> ReadResult<(Value, usize)> {
    let runtime_observations = verified_runtime_observations(db)?;
    let rows = read_rows(
        db,
        "SELECT id,SUBSTR(created_at,1,7) AS month,status,
        json_extract(data, '$.patch_sha256') IS NOT NULL AS verified FROM changes",
        &[],
    )?;
    let mut months = BTreeMap::<String, [i64; 5]>::new();
    let mut attempts = 0;
    let mut verified = 0;
    let mut deployed = 0;
    let mut failed = 0;
    let mut rollbacks = 0;
    let mut durations = Vec::new();
    for row in rows {
        let period = months.entry(string(&row, "month").to_owned()).or_default();
        attempts += 1;
        period[0] += 1;
        if row["verified"] == 1 {
            verified += 1;
            period[1] += 1;
        }
        if let Some(duration) = runtime_observations.get(string(&row, "id")) {
            deployed += 1;
            period[2] += 1;
            durations.extend(*duration);
        }
        match string(&row, "status") {
            "failed" => {
                failed += 1;
                period[3] += 1;
            }
            "rolled_back" => {
                rollbacks += 1;
                period[4] += 1;
            }
            _ => {}
        }
    }
    durations.sort_unstable();
    let median = (!durations.is_empty()).then(|| {
        let mid = durations.len() / 2;
        (durations[mid] as f64 + durations[(durations.len() - 1) / 2] as f64) / 2.0
    });
    let count = months.len();
    let months = months.into_iter().rev().skip(offset).take(LIMIT as usize).map(|(month,[attempts,verified,deployed,failed,rollbacks])|
        (month,json!({"attempts":attempts,"verified":verified,"deployed":deployed,"failed":failed,"rollbacks":rollbacks}))).collect::<BTreeMap<_,_>>();
    Ok((
        json!({"attempts":attempts,"verified_patches":verified,"deployed":deployed,"failed":failed,"rollbacks":rollbacks,
        "median_seconds_to_running":median,"runtime_duration_samples":durations.len(),"months":months}),
        count,
    ))
}

fn impact_asset_view(query: &Query, groups: &[Exposure]) -> Option<Value> {
    let selection = param(query, "impact_assets");
    let [advisory, package, ecosystem, kind] =
        serde_json::from_str::<[String; 4]>(selection).ok()?;
    let group = groups.iter().find(|group| {
        group.advisory == advisory && group.package == package && group.ecosystem == ecosystem
    });
    let observations = match kind.as_str() {
        "container" => group.map(|group| &group.running),
        "workload" => group.map(|group| &group.workloads),
        "repository" => group.map(|group| &group.repositories),
        _ => return None,
    };
    let search = param(query, "impact_asset_q").trim();
    let needle = search.to_ascii_lowercase();
    let (page, offset) = page_for(query, "impact_asset_page", PREVIEW);
    let mut matches = observations
        .into_iter()
        .flatten()
        .filter(|(id, name)| {
            name.to_ascii_lowercase().contains(&needle) || id.to_ascii_lowercase().contains(&needle)
        })
        .collect::<Vec<_>>();
    matches.sort_by(|(ai, an), (bi, bn)| {
        an.to_ascii_lowercase()
            .cmp(&bn.to_ascii_lowercase())
            .then_with(|| ai.cmp(bi))
    });
    let count = matches.len();
    let assets = matches
        .into_iter()
        .skip(offset)
        .take(PREVIEW as usize)
        .collect::<BTreeMap<_, _>>();
    Some(
        json!({"selection":selection,"advisory":advisory,"package":package,"ecosystem":ecosystem,"kind":kind,"search":search,"page":page,
        "assets":assets,"asset_count":observations.map_or(0,Names::len),"match_count":count,"last_page":count.div_ceil(PREVIEW as usize).max(1),
        "next":offset+(PREVIEW as usize) <count,"first_result":offset+1}),
    )
}

fn dependency_view(
    query: &Query,
    shared: &Shared,
    assets: &BTreeMap<String, Value>,
) -> Option<Value> {
    let package = param(query, "dependency").trim();
    if package.is_empty() {
        return None;
    }
    let search = param(query, "dependency_q").trim();
    let needle = search.to_ascii_lowercase();
    let version = param(query, "dependency_version").trim();
    let (page, offset) = page_for(query, "dependency_page", PREVIEW);
    let observations = shared.get(package);
    let mut matches = observations
        .into_iter()
        .flatten()
        .filter_map(|(id, versions)| {
            let name = assets
                .get(id)
                .map(|asset| string(asset, "name"))
                .unwrap_or("");
            let matches_version = version.is_empty()
                || versions.iter().any(|observed| {
                    version
                        == observed
                            .as_str()
                            .map_or_else(|| observed.to_string(), str::to_owned)
                });
            (matches_version
                && (name.to_ascii_lowercase().contains(&needle)
                    || id.to_ascii_lowercase().contains(&needle)))
            .then_some((id, name, versions))
        })
        .collect::<Vec<_>>();
    matches.sort_by(|(ai, an, _), (bi, bn, _)| {
        an.to_ascii_lowercase()
            .cmp(&bn.to_ascii_lowercase())
            .then_with(|| ai.cmp(bi))
    });
    let count = matches.len();
    let assets = matches
        .into_iter()
        .skip(offset)
        .take(PREVIEW as usize)
        .map(|(id, name, versions)| {
            let version = versions
                .iter()
                .map(|item| {
                    item.as_str()
                        .map_or_else(|| item.to_string(), str::to_owned)
                })
                .collect::<Vec<_>>();
            let name = if name.is_empty() {
                id.get(..12).unwrap_or(id)
            } else {
                name
            };
            json!({"id":id,"name":name,"versions":version})
        })
        .collect::<Vec<_>>();
    Some(
        json!({"package":package,"search":search,"version":version,"page":page,"assets":assets,"available":observations.is_some(),
        "asset_count":observations.map_or(0,BTreeMap::len),"match_count":count,"next":offset+(PREVIEW as usize) <count}),
    )
}

fn exposure_filters(query: &Query) -> (&str, bool) {
    let impact_search = param(query, "impact_q").trim();
    let impact_running = matches!(
        param(query, "impact_running").to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    );
    (impact_search, impact_running)
}

fn matching_exposure<'a>(
    groups: &'a [Exposure],
    impact_search: &str,
    impact_running: bool,
) -> impl Iterator<Item = &'a Exposure> {
    let terms = impact_search
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    groups.iter().filter(move |group| {
        let text = format!("{} {} {}", group.advisory, group.package, group.ecosystem)
            .to_ascii_lowercase();
        (!impact_running || !group.running.is_empty())
            && terms.iter().all(|term| text.contains(term))
    })
}

pub(super) fn exposure_csv(db: &ReadConnection<'_>, query: &Query) -> ReadResult<String> {
    let (_, groups) = exposure(db)?;
    let (search, running) = exposure_filters(query);
    let mut body = String::from(
        "advisory,package,ecosystem,severity,running_containers,workloads,repositories,fix_available\r\n",
    );
    for group in matching_exposure(&groups, search, running) {
        let fields: [&str; 8] = [
            &group.advisory,
            &group.package,
            &group.ecosystem,
            ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"][usize::from(group.rank)],
            &group.running.len().to_string(),
            &group.workloads.len().to_string(),
            &group.repositories.len().to_string(),
            if group.fixed { "yes" } else { "no" },
        ];
        body.push_str(&fields.map(crate::operational_audit::csv_cell).join(","));
        body.push_str("\r\n");
    }
    Ok(body)
}

pub(super) fn data(db: &ReadConnection<'_>, query: &Query) -> ReadResult<Output> {
    let (assets, groups) = exposure(db)?;
    let shared = shared_packages(&assets)?;
    let (impact_search, impact_running) = exposure_filters(query);
    let (impact_page, impact_offset) = page_for(query, "impact_page", LIMIT);
    let exposure = matching_exposure(&groups, impact_search, impact_running).collect::<Vec<_>>();
    let exposure_count = exposure.len();
    let exposure = exposure
        .into_iter()
        .skip(impact_offset)
        .take(LIMIT as usize)
        .map(Exposure::preview)
        .collect::<Vec<_>>();
    let package_search = param(query, "package_q").trim();
    let needle = package_search.to_ascii_lowercase();
    let (package_page, package_offset) = page_for(query, "package_page", LIMIT);
    let mut package_matches = shared
        .iter()
        .filter(|(package, _)| package.to_ascii_lowercase().contains(&needle))
        .collect::<Vec<_>>();
    package_matches.sort_by(|(ak, av), (bk, bv)| bv.len().cmp(&av.len()).then_with(|| ak.cmp(bk)));
    let shared_count = package_matches.len();
    let dependency = dependency_view(query, &shared, &assets);
    let mut names = BTreeSet::new();
    let previews = if dependency.is_some() {
        BTreeMap::new()
    } else {
        package_matches
            .into_iter()
            .skip(package_offset)
            .take(LIMIT as usize)
            .map(|(package, assets)| {
                let participant_assets = assets
                    .iter()
                    .take(PREVIEW as usize)
                    .map(|(id, versions)| {
                        names.insert(id);
                        (
                            id,
                            versions.iter().take(PREVIEW as usize).collect::<Vec<_>>(),
                        )
                    })
                    .collect::<BTreeMap<_, _>>();
                (
                    package,
                    json!({"asset_count":assets.len(),"assets":participant_assets}),
                )
            })
            .collect()
    };
    let shared_assets = names
        .into_iter()
        .filter_map(|id| assets.get(id).map(|asset| (id, string(asset, "name"))))
        .collect::<BTreeMap<_, _>>();
    let impact_assets = impact_asset_view(query, &groups);
    let (month_page, month_offset) = page_for(query, "month_page", LIMIT);
    let (history, month_count) = history(db, month_offset)?;
    Ok((
        200,
        json!({"exposure":exposure,"history":history,"shared":previews,"shared_asset_names":shared_assets,
        "dependency":dependency,"impact_assets":impact_assets,"exposure_count":exposure_count,"impact_search":impact_search,
        "impact_running":impact_running,"impact_page":impact_page,"impact_next":impact_offset+(LIMIT as usize) <exposure_count,
        "shared_count":shared_count,"package_search":package_search,"package_page":package_page,"package_next":package_offset+(LIMIT as usize) <shared_count,
        "month_count":month_count,"month_page":month_page,"month_next":month_offset+(LIMIT as usize) <month_count}),
    ))
}
