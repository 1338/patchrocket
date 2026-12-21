//! Fleet operations coordinate ordinary changes. A campaign never grants approval,
//! records its own health checks, or infers deployment from a publication.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    database::read::{Connection as Read, Result},
    deployment::placed_observation,
    preparation, worker,
};
mod waves;

const CONFIG: &str = "fleet:settings";
const PREFIX: &str = "fleet:campaign:";
const MAX: usize = 100;
const STALE: &str = "The selection or its evidence changed. Review the current plan again.";

#[derive(Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Request {
    pub action: String,
    pub id: String,
    mode: String,
    package: String,
    repositories: Vec<String>,
    targets: Vec<Target>,
    pub connection: String,
    settings: Option<Settings>,
    pub review: String,
    pub _token: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    change: String,
    #[serde(default)]
    connection: String,
    #[serde(default)]
    previous: String,
    #[serde(default)]
    replacement: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    enabled: bool,
    package: String,
    repositories: BTreeSet<String>,
    interval_hours: i64,
    canaries: usize,
    batch_size: usize,
    max_failures: usize,
    go_image: String,
    groups: Vec<NamespaceGroup>,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct NamespaceGroup {
    name: String,
    repository: String,
    context: String,
    namespaces: BTreeSet<String>,
}

impl Settings {
    fn group(&self, repo: &str, plan: &Value) -> Option<&NamespaceGroup> {
        self.groups.iter().find(|g| {
            g.repository == repo
                && g.context == plan["context"]
                && g.namespaces.contains(field(plan, "namespace"))
        })
    }

    fn validate_groups(&self, db: &Read<'_>) -> Result<()> {
        let mut assigned = BTreeSet::new();
        let mut names = BTreeSet::new();
        if self.groups.len() > MAX {
            return Err("Choose up to 100 namespace groups.".into());
        }
        for g in &self.groups {
            if g.name.trim().is_empty() || g.name.len()>100 || g.name.chars().any(char::is_control)
            || g.context.trim().is_empty() || g.context.len()>255 || g.context.chars().any(char::is_control)
            || g.namespaces.is_empty() || g.namespaces.len()>MAX || !names.insert(&g.name)
            || db.one("SELECT id FROM assets WHERE id=? AND kind='repository' AND json_extract(data, '$.role')='infrastructure'", &[&g.repository],|r|r.get::<_,String>(0))?.is_none(){
                return Err("Choose distinct group names, a deployment repository, cluster context and exact namespaces.".into())
            }
            for ns in &g.namespaces {
                if ns.is_empty()
                    || ns.len() > 63
                    || ns.starts_with('-')
                    || ns.ends_with('-')
                    || !ns
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    || !assigned.insert((&g.repository, &g.context, ns))
                {
                    return Err("Choose valid namespaces and assign each namespace to one group per repository and cluster.".into());
                }
            }
        }
        Ok(())
    }
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            package: String::new(),
            repositories: BTreeSet::new(),
            interval_hours: 24,
            canaries: 1,
            batch_size: 5,
            max_failures: 0,
            go_image: String::new(),
            groups: vec![],
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Campaign {
    id: String,
    mode: String,
    created: i64,
    actor: String,
    members: Vec<Value>,
    history: Vec<Value>,
    canaries: usize,
    batch_size: usize,
    max_failures: usize,
    dispatched: usize,
    #[serde(default)]
    publication: Value,
}

pub(crate) enum Tx<'a, 'b> {
    Sql(&'a rusqlite::Transaction<'b>),
    Pg(&'a mut postgres::Transaction<'b>),
}
impl Tx<'_, '_> {
    pub(crate) fn read(&mut self) -> Read<'_> {
        match self {
            Self::Sql(tx) => Read::Sqlite(tx),
            Self::Pg(tx) => Read::borrowed_generic(*tx),
        }
    }
    fn put(&mut self, key: &str, value: &Value) -> Result<()> {
        let raw = value.to_string();
        match self {
            Self::Sql(db) => {
                db.execute("INSERT INTO operator_settings(id,data) VALUES (?1,?2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",[key,&raw])?;
            }
            Self::Pg(db) => {
                db.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO UPDATE SET data=excluded.data",&[&key,&raw])?;
            }
        }
        Ok(())
    }
    fn record(&mut self, actor: &str, event: &Value) -> Result<()> {
        let raw = event.to_string();
        let id = crate::connections::random_id()?;
        let at = worker::now();
        match self {
            Self::Sql(db) => {
                db.execute("INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES (?1,'fleet_campaign',?2,?3,?4)",rusqlite::params![id,actor,at,raw])?;
            }
            Self::Pg(db) => {
                db.execute("INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES ($1,'fleet_campaign',$2,$3,$4)",&[&id,&actor,&at,&raw])?;
            }
        }
        Ok(())
    }
    fn save(
        &mut self,
        c: &mut Campaign,
        actor: &str,
        action: &str,
        changes: &[String],
    ) -> Result<Value> {
        let entry = json!({
            "at":worker::now(),"actor":actor,"action":action,"campaign":c.id,
            "changes":changes,"publication":c.publication,
        });
        self.record(actor, &entry)?;
        for change in changes {
            match self {
                Tx::Sql(tx) => preparation::event(tx, change, "fleet_campaign", entry.clone())?,
                Tx::Pg(tx) => {
                    preparation::postgres::event(tx, change, "fleet_campaign", entry.clone())?
                }
            }
        }
        c.history.push(entry);
        self.put(&format!("{PREFIX}{}", c.id), &json!(c))?;
        report(&self.read(), c)
    }
}

fn stored(db: &Read<'_>, key: &str) -> Result<Option<Value>> {
    db.one(
        "SELECT data FROM operator_settings WHERE id=?",
        &[&key],
        |r| Ok(serde_json::from_str(&r.get::<_, String>(0)?)?),
    )
}
fn config(db: &Read<'_>) -> Result<(Settings, i64)> {
    let Some(raw) = stored(db, CONFIG)? else {
        return Ok((Settings::default(), 0));
    };
    Ok((
        serde_json::from_value(raw["settings"].clone())?,
        raw["next"].as_i64().unwrap_or_default(),
    ))
}
pub(crate) fn worker_image(db: &Read<'_>, settings: &mut Value) -> Result<()> {
    let image = config(db)?.0.go_image;
    if !image.is_empty() {
        settings["go_image"] = json!(image);
    }
    Ok(())
}
fn fingerprint(value: &Value) -> String {
    format!("{:x}", Sha256::digest(value.to_string()))
}
fn field<'a>(item: &'a Value, key: &str) -> &'a str {
    item[key].as_str().unwrap_or_default()
}

fn dependency(db: &Read<'_>, pkg: &str, ids: &[String], scheduled: bool) -> Result<Vec<Value>> {
    if pkg.is_empty() || pkg.len() > 512 || ids.is_empty() || ids.len() > MAX {
        return Err("Select a package and up to 100 repositories.".into());
    }
    let mut members = vec![];
    for id in ids.iter().collect::<BTreeSet<_>>() {
        let rows = db.query(
            "SELECT f.id,a.name FROM findings f JOIN assets a ON a.id=f.asset_id
             WHERE f.asset_id=? AND f.active=1 AND a.kind='repository'
               AND json_extract(f.data, '$.package')=?
               AND json_extract(f.data, '$.type') IN ('npm','composer','gomod') ORDER BY f.id",
            &[id, &pkg],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )?;
        let mut seen = BTreeSet::new();
        for (finding, name) in rows {
            let Some(plan) = preparation::read_plan(db, &finding)? else {
                continue;
            };
            let data = preparation::preparation_data(&plan);
            if data["demo"] == true
                || !seen.insert(fingerprint(&json!([
                    data["source"],
                    plan.strategy(),
                    data["plan"]
                ])))
            {
                continue;
            }
            members.push(json!({"repository":id,"name":name,"finding":finding,"revision":data["revision"],"strategy":plan.strategy(),"plan":data["plan"],"scope":data["subdirectory"],"evidence":fingerprint(&data)}));
        }
        if seen.is_empty() && !scheduled {
            return Err(
                "A selected repository has no eligible active fix for that package.".into(),
            );
        }
    }
    Ok(members)
}

fn candidates(db: &Read<'_>, settings: &Settings) -> Result<Value> {
    let packages=db.query(
        "SELECT DISTINCT a.id,a.name,json_extract(f.data, '$.package') AS package,
             json_extract(f.data, '$.type') AS strategy,json_extract(a.data, '$.subdirectory') AS scope
         FROM assets a JOIN findings f ON a.id=f.asset_id
         WHERE a.kind='repository' AND f.active=1
           AND json_extract(f.data, '$.type') IN ('npm','composer','gomod')
           AND COALESCE(json_extract(f.data, '$.fixed'),'')<>''
           AND COALESCE(CAST(json_extract(a.data, '$.demo') AS TEXT),'false') NOT IN ('1','true')
           AND COALESCE(json_extract(a.data, '$.role'),'')<>'infrastructure'
         ORDER BY package,a.name,a.id",&[],|r|r.object()
    )?;
    let mut targets = db.query(
        "SELECT c.id,c.asset_id,c.status,a.name,c.strategy,
            json_extract(c.data, '$.candidate_image') AS image,
            json_extract(c.data, '$.base_branch') AS branch,
            json_extract(c.data, '$.revision') AS revision,
            json_extract(c.data, '$.plan.file') AS file,
            json_extract(c.data, '$.plan.context') AS context,
            json_extract(c.data, '$.plan.namespace') AS namespace,
            json_extract(c.data, '$.plan.deployment') AS deployment
        FROM changes c JOIN assets a ON c.asset_id=a.id
        WHERE ((c.status='approved' AND c.strategy='iac-image')
            OR (c.status='monitoring' AND c.strategy NOT IN ('iac-image','standalone-binary')
                AND json_extract(c.data, '$.staged_kubernetes_target') IS NULL))
          AND json_extract(c.data, '$.candidate_image') IS NOT NULL
          AND COALESCE(CAST(json_extract(c.data, '$.demo') AS TEXT),'false') NOT IN ('1','true')
        ORDER BY a.name,c.id",
        &[],
        |r| r.object(),
    )?;
    for target in &mut targets {
        if target["strategy"] == "iac-image" {
            let group = settings.group(field(target, "asset_id"), target);
            let name = group
                .map(|g| g.name.clone())
                .unwrap_or_else(|| field(target, "namespace").to_owned());
            target["approval_scope"] = json!(fingerprint(&json!([
                target["asset_id"],
                target["context"],
                target["revision"],
                target["branch"],
                group.is_some(),
                name
            ])));
            target["group"] = json!(name);
        }
    }
    let hosts = placed_observation::targets(db, None, false)?
        .into_iter()
        .filter(|(t, _)| t.worker.is_some())
        .map(|(t, name)| (t.connection, name))
        .collect::<BTreeMap<_, _>>();
    let connections = db.query(
        "SELECT id,name FROM inventory_connections WHERE kind='repository' ORDER BY name,id",
        &[],
        |r| r.object(),
    )?;
    let infrastructure=db.query("SELECT id,name FROM assets WHERE kind='repository' AND json_extract(data, '$.role')='infrastructure' ORDER BY name,id",&[],|r|r.object())?;
    Ok(
        json!({"packages":packages,"targets":targets,"hosts":hosts,"connections":connections,"infrastructure":infrastructure}),
    )
}

fn load(db: &Read<'_>, id: &str) -> Result<Campaign> {
    Ok(serde_json::from_value(
        stored(db, &format!("{PREFIX}{id}"))?.ok_or("Unknown campaign.")?,
    )?)
}
pub(crate) fn list(db: &Read<'_>, admin: bool, page: u32) -> Result<Value> {
    let (settings, next) = config(db)?;
    let offset = i64::from(page.saturating_sub(1)) * 50;
    let raw = db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'fleet:campaign:%'
       ORDER BY CAST(json_extract(data, '$.created') AS BIGINT) DESC,id LIMIT 51 OFFSET ?",
        &[&offset],
        |row| row.get::<_, String>(0),
    )?;
    let has_more = raw.len() > 50;
    let mut campaigns = vec![];
    for entry in raw.into_iter().take(50) {
        campaigns.push(report(db, &serde_json::from_str(&entry)?)?)
    }
    let mut result = json!({"campaigns":campaigns,"admin":admin,"page":page,"has_more":has_more});
    if admin {
        result["settings"] = json!(settings);
        result["settings_review"] = json!(fingerprint(&json!(settings)));
        result["next"] = json!(next);
        result["options"] = candidates(db, &settings)?;
    }
    Ok(result)
}

fn report(db: &Read<'_>, c: &Campaign) -> Result<Value> {
    let mut view = json!(c);
    let mut verified = 0;
    let ids = c
        .members
        .iter()
        .map(|m| field(m, "change"))
        .collect::<Vec<_>>();
    let args = ids
        .iter()
        .map(|id| id as &dyn rusqlite::ToSql)
        .collect::<Vec<_>>();
    let params = vec!["?"; ids.len()].join(",");
    // Load only the fields needed for the report. Large patches, credentials,
    // execution logs and raw discovery records stay on the change.
    let rows = db.query(
        &format!(
            "SELECT c.id,c.status,s.status AS schedule,
        json_extract(c.data, '$.candidate_image') AS image,
        json_extract(c.data, '$.patch_sha256') AS patch_sha256,
        json_extract(c.data, '$.deployed_at') AS deployed_at,
        json_extract(s.data, '$.placement.connection') AS connection,
        json_extract(s.data, '$.target.daemon_id') AS daemon,
        json_extract(s.data, '$.target.replacement') AS replacement
        FROM changes c LEFT JOIN rollout_schedules s ON c.id=s.id WHERE c.id IN ({params})"
        ),
        &args,
        |r| Ok((r.get::<_, String>(0)?, r.object()?)),
    )?;
    let mut rows = rows.into_iter().collect::<BTreeMap<_, _>>();
    let events=db.query(&format!("SELECT change_id,kind,created_at,data FROM audit WHERE change_id IN ({params}) AND kind IN ('check','rollout_check','transition','independent','export') ORDER BY id"),
        &args,|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,serde_json::from_str::<Value>(&r.get::<_,String>(3)?)?)))?;
    for (id, kind, at, event) in events {
        let Some(row) = rows.get_mut(&id) else {
            continue;
        };
        match kind.as_str() {
            "transition" if event["to"] == "approved" => {
                row["approval"] = json!({"at":at,"actor":event["actor"],"policy":event["policy"],"patch_sha256":event["patch_sha256"]})
            }
            "independent" => {
                row["independent"] =
                    json!({"at":at,"passed":event["passed"],"patch_sha256":event["patch_sha256"]})
            }
            "export" => row["pull_request"] = event["url"].clone(),
            "check" | "rollout_check" => {
                let label = field(&event, "label");
                if matches!(
                    label,
                    "Running Docker image"
                        | "Kubernetes running image"
                        | "IaC rollout digest"
                        | "Rollback Docker image"
                ) {
                    let key = if label == "Rollback Docker image" {
                        "rollback"
                    } else {
                        "runtime"
                    };
                    row[key] = json!({
                        "at":at,"passed":event["passed"],"image":event.get("observed_image").unwrap_or(&event["image"]),
                        "health":event["health"],"ready":event["ready"],"expected":event["expected"],
                        "deployment":event["deployment"],"namespace":event["namespace"],
                        "container":event["container"],"context":event["context"],
                        "container_id":event["container_id"],"daemon":event["docker_daemon_id"]
                    });
                } else if !label.is_empty() {
                    row["checks"][label] = json!({"at":at,"passed":event["passed"]});
                }
            }
            _ => {}
        }
    }
    for m in view["members"].as_array_mut().unwrap() {
        let Some(mut data) = rows.remove(field(m, "change")) else {
            m["status"] = json!("missing");
            continue;
        };
        let runtime = &data["runtime"];
        let target_matches = match c.mode.as_str() {
            "gitops" => {
                ["context", "namespace", "deployment", "container"]
                    .iter()
                    .all(|key| runtime[*key] == m["plan"][*key])
                    && runtime["ready"].as_u64().is_some_and(|n| n > 0)
                    && runtime["ready"] == runtime["expected"]
            }
            "rollout" => {
                data["schedule"] == "deployed"
                    && m["job"].is_number()
                    && runtime["health"] == "healthy"
                    && data["connection"] == m["target"]["connection"]
                    && runtime["container_id"].is_string()
                    && runtime["container_id"] == data["replacement"]
                    && runtime["daemon"].is_string()
                    && runtime["daemon"] == data["daemon"]
            }
            _ => true,
        };
        let success = data["status"] == "deployed"
            && target_matches
            && runtime["passed"] == true
            && runtime["image"].is_string()
            && runtime["image"] == data["image"]
            && (m["image"].is_null() || m["image"] == data["image"])
            && !field(&data, "deployed_at").is_empty()
            && field(runtime, "at") >= field(&data, "deployed_at");
        if success {
            verified += 1;
        }
        if let Some(job) = m["job"].as_i64() {
            data["target_failed"]=json!(db.one("SELECT id FROM rust_jobs WHERE id=? AND finished_at IS NOT NULL AND failure IS NOT NULL",&[&job],|r|r.get::<_,i64>(0))?.is_some());
        }
        m["verified"] = json!(success);
        for key in [
            "approval",
            "checks",
            "independent",
            "pull_request",
            "runtime",
            "rollback",
            "status",
            "schedule",
            "target_failed",
            "patch_sha256",
            "image",
        ] {
            m[key] = data[key].take();
        }
    }
    if c.mode == "gitops" && c.publication.is_null() {
        view["publication_task"]=db.one(
            "SELECT id,finished_at,failure FROM rust_jobs WHERE kind=? AND json_extract(payload, '$.id')=?
                ORDER BY id DESC LIMIT 1",
            &[&crate::publication::grouped::KIND,&c.id],|r|r.object()
        )?.unwrap_or(Value::Null);
    }
    view["verified"] = json!(verified);
    view["review"] = json!(fingerprint(&json!([c.id, c.history.len()])));
    Ok(view)
}

fn create(
    tx: &mut Tx<'_, '_>,
    req: &Request,
    actor: &str,
    settings: &Settings,
    scheduled: bool,
) -> Result<Value> {
    let mut members = match req.mode.as_str() {
        "dependency" => dependency(&tx.read(), &req.package, &req.repositories, scheduled)?,
        "gitops" | "rollout" => waves::members(&tx.read(), req)?,
        _ => return Err("Choose a campaign type.".into()),
    };
    if members.is_empty() && scheduled {
        return Ok(json!({"status":"no_matches"}));
    }
    if !(1..=MAX).contains(&members.len()) {
        return Err("Choose between 1 and 100 changes.".into());
    }
    let limits = if req.mode == "rollout" {
        (
            settings.canaries,
            settings.batch_size,
            settings.max_failures,
        )
    } else {
        (0, 0, 0)
    };
    let review = fingerprint(&json!([req.mode, members, limits]));
    let id = &review[..24];
    if req.action == "preview" {
        return Ok(
            json!({"review":review,"members":members,"id":id,"mode":req.mode,"canaries":limits.0,"batch_size":limits.1,"max_failures":limits.2}),
        );
    }
    if !scheduled && review != req.review {
        return Err(STALE.into());
    }
    if stored(&tx.read(), &format!("{PREFIX}{id}"))?.is_some() {
        let existing = load(&tx.read(), id)?;
        return report(&tx.read(), &existing);
    }
    if req.mode == "dependency" {
        for m in &mut members {
            let finding = field(m, "finding");
            let change = match tx {
                Tx::Sql(t) => preparation::enqueue(t, finding, actor)?,
                Tx::Pg(t) => preparation::postgres::enqueue(t, finding, actor)?,
            }
            .ok_or(STALE)?;
            let data = tx
                .read()
                .one("SELECT data FROM changes WHERE id=?", &[&change], |r| {
                    Ok(serde_json::from_str::<Value>(&r.get::<_, String>(0)?)?)
                })?
                .ok_or(STALE)?;
            if data["plan"] != m["plan"]
                || data["revision"] != m["revision"]
                || data["subdirectory"] != m["scope"]
            {
                return Err(STALE.into());
            }
            m["change"] = json!(change);
        }
    }
    let changes = members
        .iter()
        .map(|m| field(m, "change").to_owned())
        .collect::<Vec<_>>();
    let mut c = Campaign {
        id: id.into(),
        mode: req.mode.clone(),
        created: worker::now(),
        actor: actor.into(),
        members,
        history: vec![],
        canaries: limits.0,
        batch_size: limits.1,
        max_failures: limits.2,
        dispatched: 0,
        publication: Value::Null,
    };
    tx.save(
        &mut c,
        actor,
        if scheduled { "scheduled" } else { "created" },
        &changes,
    )
}

fn execute(tx: &mut Tx<'_, '_>, req: &Request, actor: &str) -> Result<Value> {
    let (settings, next) = config(&tx.read())?;
    match req.action.as_str() {
        "preview" | "create" => create(tx, req, actor, &settings, false),
        "settings" => {
            let s = req.settings.as_ref().ok_or("Missing fleet settings.")?;
            if !req.review.is_empty() && req.review != fingerprint(&json!(settings)) {
                return Err(STALE.into());
            }
            if !(1..=720).contains(&s.interval_hours)
                || !(1..=MAX).contains(&s.batch_size)
                || s.canaries > MAX
                || s.max_failures >= s.batch_size
                || s.repositories.len() > MAX
                || s.package.len() > 512
                || (!s.go_image.is_empty() && !preparation::valid_worker(&s.go_image, "none"))
                || (s.enabled && (s.package.is_empty() || s.repositories.is_empty()))
            {
                return Err(
                    "Check the package, repository scope, image, interval and rollout limits."
                        .into(),
                );
            }
            s.validate_groups(&tx.read())?;
            for repo in &s.repositories {
                if tx
                    .read()
                    .one(
                        "SELECT id FROM assets WHERE id=? AND kind='repository'",
                        &[repo],
                        |r| r.get::<_, String>(0),
                    )?
                    .is_none()
                {
                    return Err("Unknown repository.".into());
                }
            }
            let value = json!({"settings":s,"next":if s.enabled{worker::now()+s.interval_hours*3600}else{0}});
            tx.put(CONFIG, &value)?;
            tx.record(
                actor,
                &json!({"action":"settings","campaign":"fleet","before":settings,"after":s}),
            )?;
            Ok(value)
        }
        "due" => {
            let now = worker::now();
            if !settings.enabled || next > now {
                return Ok(Value::Null);
            }
            let input = Request {
                mode: "dependency".into(),
                package: settings.package.clone(),
                repositories: settings.repositories.iter().cloned().collect(),
                ..Default::default()
            };
            let result = create(tx, &input, "fleet-scheduler", &settings, true)?;
            tx.put(
                CONFIG,
                &json!({"settings":settings,"next":now+settings.interval_hours*3600}),
            )?;
            Ok(result)
        }
        "retry" => {
            let mut c = load(&tx.read(), &req.id)?;
            if c.mode != "dependency" {
                return Err("Choose a dependency campaign.".into());
            }
            let mut changes = vec![];
            for m in &mut c.members {
                let old = field(m, "change").to_owned();
                if tx
                    .read()
                    .one(
                        "SELECT id FROM changes WHERE id=? AND status='failed'",
                        &[&old],
                        |r| r.get::<_, String>(0),
                    )?
                    .is_none()
                {
                    continue;
                }
                let retry = match tx {
                    Tx::Sql(t) => crate::retry::enqueue(t, &old, actor)?,
                    Tx::Pg(t) => crate::retry::postgres::enqueue(t, &old, actor)?,
                };
                if let Some(new) = retry {
                    changes.extend([old, new.clone()]);
                    m["change"] = json!(new);
                }
            }
            if changes.is_empty() {
                return Err("No failed preparation still matches the reviewed evidence.".into());
            }
            tx.save(&mut c, actor, "retry", &changes)
        }
        "publish" => {
            let mut c = load(&tx.read(), &req.id)?;
            let members = publication_members(&tx.read(), req)?;
            let ids = members
                .iter()
                .map(|m| field(m, "change").to_owned())
                .collect::<Vec<_>>();
            let next_review = fingerprint(&json!([c.id, c.history.len() + 1]));
            let job = crate::publication::grouped::enqueue(tx, req, &members, actor, &next_review)?;
            let mut result = tx.save(&mut c, actor, "publication_queued", &ids)?;
            result["publication_job"] = json!(job);
            Ok(result)
        }
        "advance" | "rollback" | "retry_targets" => waves::dispatch(tx, req, actor),
        _ => Err("Unknown campaign action.".into()),
    }
}

pub(crate) fn sqlite(db: &mut rusqlite::Connection, req: &Request, actor: &str) -> Result<Value> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let result = execute(&mut Tx::Sql(&tx), req, actor)?;
    tx.commit()?;
    Ok(result)
}
pub(crate) fn postgres(db: &mut postgres::Client, req: &Request, actor: &str) -> Result<Value> {
    let mut tx = db
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::Serializable)
        .start()?;
    let result = execute(&mut Tx::Pg(&mut tx), req, actor)?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn due(db: &Read<'_>) -> Result<Option<Request>> {
    let (s, next) = config(db)?;
    Ok((s.enabled && next <= worker::now()).then(|| Request {
        action: "due".into(),
        ..Default::default()
    }))
}

pub(crate) fn publication_members(db: &Read<'_>, req: &Request) -> Result<Vec<Value>> {
    let c = load(db, &req.id)?;
    if c.mode != "gitops"
        || !c.publication.is_null()
        || req.review != fingerprint(&json!([c.id, c.history.len()]))
    {
        return Err(STALE.into());
    }
    let mut input = Request {
        mode: "gitops".into(),
        ..Default::default()
    };
    for m in &c.members {
        input.targets.push(Target {
            change: field(m, "change").into(),
            connection: String::new(),
            previous: String::new(),
            replacement: String::new(),
        });
    }
    if waves::members(db, &input)? != c.members {
        return Err(STALE.into());
    }
    Ok(c.members)
}

pub(crate) fn published(
    tx: &mut Tx<'_, '_>,
    req: &Request,
    actor: &str,
    receipt: Value,
) -> Result<Value> {
    let members = publication_members(&tx.read(), req)?;
    let changes = members
        .iter()
        .map(|m| field(m, "change").to_owned())
        .collect::<Vec<_>>();
    let mut c = load(&tx.read(), &req.id)?;
    c.publication = receipt;
    tx.save(&mut c, actor, "published", &changes)
}

#[cfg(test)]
mod tests;
