use std::collections::{BTreeMap, HashSet};

use serde_json::{Value, json};

use super::*;

const USAGE: &str = "usage: patchrocket fleet [--postgres DSN_FILE | --sqlite DATABASE_PATH] report [--impact-page N] [--package-page N] [--month-page N] | campaigns [PAGE] | campaign REQUEST.json | plan ADVISORY --repository ID [--repository ID ...] [--current IMAGE --fixed IMAGE --base BRANCH [--context PATH]] [--enqueue]";
const UNSUPPORTED: &str = "Current source and finding evidence do not support this preparation.";

pub(super) fn run(
    store: &mut Store,
    action: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<(), Error> {
    let result = match (action, args) {
        ("campaigns", []) => crate::campaigns::list(&store.read(), true, 1)?,
        ("campaigns", [page]) => {
            crate::campaigns::list(&store.read(), true, page.parse::<u32>()?.max(1))?
        }
        ("campaign", [file]) => {
            let request: crate::campaigns::Request = serde_json::from_slice(&std::fs::read(file)?)?;
            match store {
                Store::Sqlite(db) => crate::campaigns::sqlite(db, &request, ACTOR)?,
                Store::Postgres(db) => crate::campaigns::postgres(db, &request, ACTOR)?,
            }
        }
        ("report", flags) => {
            let pages = ["impact-page", "package-page", "month-page"];
            let values = named_options(
                flags,
                ["--impact-page", "--package-page", "--month-page"],
                USAGE,
            )?;
            let mut query = read_api::Query::new();
            for (name, value) in pages.into_iter().zip(values) {
                if value.is_empty() {
                    continue;
                }
                let page: i64 = value.parse().map_err(|_| USAGE)?;
                if !(1..=100_000).contains(&page) {
                    return Err(USAGE.into());
                }
                query.insert(name.replace('-', "_"), value.into());
            }
            read_api::fleet_read(&store.read(), &query)?.1
        }
        ("plan", [advisory, flags @ ..]) => {
            let (repositories, preparation, enqueue) = parse_plan(advisory, flags)?;
            plan_batch(store, advisory, repositories, preparation, enqueue)?
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(output, "{result}")?;
    Ok(())
}

fn parse_plan<'a>(
    advisory: &str,
    flags: &'a [String],
) -> Result<(Vec<&'a str>, QueueOptions, bool), Error> {
    if !(2..=80).contains(&advisory.len())
        || !advisory.as_bytes()[0].is_ascii_alphanumeric()
        || !advisory
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
    {
        return Err("Choose a valid advisory identifier.".into());
    }
    let mut repositories = Vec::new();
    let mut seen = HashSet::new();
    let mut count = 0;
    let mut enqueue = false;
    let mut preparation = QueueOptions::default();
    for (name, value) in options(flags)? {
        let field = match (name, value) {
            ("--repository", Some(id)) if server::asset_id(id) => {
                count += 1;
                if count > 50 {
                    return Err("Choose at most 50 registered repositories.".into());
                }
                if seen.insert(id) {
                    repositories.push(id);
                }
                continue;
            }
            ("--enqueue", None) if !enqueue => {
                enqueue = true;
                continue;
            }
            ("--current", Some(_)) => &mut preparation.current,
            ("--fixed", Some(_)) => &mut preparation.fixed,
            ("--base", Some(_)) => &mut preparation.branch,
            ("--context", Some(_)) => &mut preparation.context,
            _ => return Err(USAGE.into()),
        };
        let value = value.filter(|value| !value.is_empty()).ok_or(USAGE)?;
        if !field.is_empty() {
            return Err(USAGE.into());
        }
        field.push_str(value);
    }
    if repositories.is_empty() {
        return Err("Choose at least one registered repository.".into());
    }
    if !preparation.current.is_empty()
        || !preparation.fixed.is_empty()
        || !preparation.branch.is_empty()
        || !preparation.context.is_empty()
    {
        if preparation.current.is_empty()
            || preparation.fixed.is_empty()
            || !crate::remote_git::valid_base(&preparation.branch)
        {
            return Err(
                "Choose both base images and the verified source branch for a fleet base update."
                    .into(),
            );
        }
        preparation.strategy = "docker-base".into();
    }
    Ok((repositories, preparation, enqueue))
}

fn plan_batch(
    store: &mut Store,
    advisory: &str,
    repositories: Vec<&str>,
    mut options: QueueOptions,
    enqueue: bool,
) -> Result<Value, Error> {
    let base_update = options.strategy == "docker-base";
    let targets = {
        let db = store.read();
        let mut targets = Vec::new();
        for repository in repositories {
            let name: String = db
                .one(
                    "SELECT name FROM assets WHERE id=? AND kind='repository'",
                    &[&repository],
                    |row| row.get(0),
                )?
                .ok_or_else(|| format!("Unknown repository ID: {repository}"))?;
            let sql = if base_update {
                "SELECT f.id FROM findings f JOIN assets a ON a.id=f.asset_id
                 WHERE a.kind='image' AND f.active=1 AND json_extract(f.data, '$.advisory')=?
                 AND EXISTS(SELECT 1 FROM asset_links link WHERE link.source_id=a.id AND link.target_id=? AND link.kind='BUILT_FROM')
                 ORDER BY f.id LIMIT 2"
            } else {
                "SELECT f.id FROM findings f
                 WHERE f.active=1 AND json_extract(f.data, '$.advisory')=? AND f.asset_id=?
                 AND json_extract(f.data, '$.type') IN ('composer','npm','gomod') ORDER BY f.id LIMIT 2"
            };
            let findings: Vec<String> =
                db.query(sql, &[&advisory, &repository], |row| row.get(0))?;
            targets.push((repository, name, findings));
        }
        targets
    };

    let mut result = BTreeMap::new();
    for (repository, name, findings) in targets {
        let [finding] = findings.as_slice() else {
            let reason = if findings.is_empty() {
                "No matching active finding."
            } else {
                "Multiple findings; choose an exact finding individually."
            };
            result.insert(repository, json!({"repository":name,"reason":reason}));
            continue;
        };
        let Some((strategy, plan)) = preview(store, repository, finding, &options, base_update)?
        else {
            let reason = UNSUPPORTED;
            result.insert(repository, json!({"repository":name,"reason":reason}));
            continue;
        };
        let mut entry =
            json!({"repository":name,"finding":finding,"strategy":strategy,"plan":plan});
        if enqueue {
            options.strategy = strategy.into();
            options.repository = repository.into();
            let id = queue(
                store,
                finding,
                &options,
                Some((advisory, &entry["plan"])),
                ACTOR,
            )?;
            entry["change"] = json!(id);
        }
        result.insert(repository, entry);
    }
    Ok(json!(result))
}

fn preview(
    store: &mut Store,
    repository: &str,
    finding: &str,
    options: &QueueOptions,
    base_update: bool,
) -> Result<Option<(&'static str, Value)>, Error> {
    if base_update {
        let target = match store {
            Store::Sqlite(db) => docker_base::sqlite::plan(db, finding)?,
            Store::Postgres(db) => docker_base::postgres::plan(db.as_mut(), finding)?,
        };
        let plan = target
            .filter(|target| target.source.repository == repository)
            .and_then(|target| options.docker_form().snapshot(&target));
        return Ok(plan.map(|mut snapshot| ("docker-base", snapshot["plan"].take())));
    }

    let plan = match store {
        Store::Sqlite(db) => preparation::plan(db, finding)?,
        Store::Postgres(db) => preparation::postgres::plan(db.as_mut(), finding)?,
    };
    Ok(plan.map(|plan| {
        (
            plan.strategy(),
            preparation::preparation_data(&plan)["plan"].take(),
        )
    }))
}
