use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Error = Box<dyn std::error::Error + Send + Sync>;
pub(crate) const AUDIT_EVENT: &str = "release_polling_settings_saved";

#[derive(Deserialize)]
pub struct Form {
    pub change: String,
    pub bitbucket_credential: String,
    pub jenkins_job: String,
    #[serde(default)]
    pub jenkins_credential: String,
    #[serde(default)]
    pub registry_credential: String,
    pub infra_connection: Option<String>,
    pub infra_branch: Option<String>,
    pub infra_file: Option<String>,
    pub application: Option<String>,
    pub namespace: Option<String>,
    pub cluster_connection: Option<String>,
    pub deployment: Option<String>,
    pub container: Option<String>,
    #[serde(default)]
    pub scheduled: bool,
    #[serde(default, rename = "_settings_version")]
    pub settings_version: Option<String>,
    #[serde(skip)]
    pub preserve_schedule: bool,
    pub _token: String,
}

#[derive(Debug)]
pub(crate) struct SettingsConflict;

impl std::fmt::Display for SettingsConflict {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Tracking settings changed in another session. Refresh the saved settings before trying again.")
    }
}

impl std::error::Error for SettingsConflict {}

pub(crate) fn version(settings: &Value) -> String {
    format!("{:x}", Sha256::digest(settings.to_string()))
}

const SELECT:&str="SELECT c.id,coalesce(json_extract(c.data,'$.title'),json_extract(c.data,'$.finding.advisory'),c.id),
    json_extract(c.data,'$.source_url'),r.data,r.lease_until,r.next_at,
    (SELECT json_extract(a.data,'$.url') FROM audit a WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1)
    FROM changes c LEFT JOIN release_tracking r ON r.id=c.id
    WHERE c.status='approved' AND c.strategy IN ('docker-base','composer','npm','gomod')
      AND json_type(c.data,'$.image_verification')='object'";

pub fn data(db: &Connection, edit: Option<&str>) -> Result<Value, Error> {
    let mut statement = db.prepare(&format!(
        "{SELECT} ORDER BY c.created_at DESC,c.id LIMIT 250"
    ))?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, Option<i64>>(5)?,
            row.get::<_, Option<String>>(6)?,
        ))
    })?;
    let rows = rows
        .map(|row| row.map_err(Into::into))
        .collect::<Result<Vec<_>, Error>>()?;
    let mut statement = db.prepare("SELECT id,name,data FROM inventory_connections WHERE kind='repository' ORDER BY lower(name),id")?;
    let repositories = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut statement = db.prepare(
        "SELECT id,name FROM inventory_connections WHERE kind='cluster' ORDER BY lower(name),id",
    )?;
    let clusters = statement
        .query_map([], |row| {
            Ok(json!({"id":row.get::<_,String>(0)?,"name":row.get::<_,String>(1)?}))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    tracker_data(rows, repositories, clusters, edit)
}

type TrackerRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
);

fn tracker_data(
    rows: Vec<TrackerRow>,
    connections: Vec<(String, String, String)>,
    clusters: Vec<Value>,
    edit: Option<&str>,
) -> Result<Value, Error> {
    let mut entries = Vec::new();
    for row in rows {
        let (id, title, source, tracking, next_at, export) = row;
        let (Some(source), Some(export)) = (source, export) else {
            continue;
        };
        if crate::release_poll::publication(&source, &export).is_none() {
            continue;
        }
        let record: Value = tracking
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or(Value::Null);
        let settings = &record["settings"];
        entries.push(json!({"id":id,"title":title,"configured":tracking.is_some(),"scheduled":next_at.is_none_or(|next|next>0),"status":record["result"]["status"],"settings_version":version(settings),
            "bitbucket_credential":settings["bitbucket_credential"],"jenkins_job":settings["jenkins_job"],"jenkins_credential":settings["jenkins_credential"],
            "registry_credential":settings["registry_credential"],"infra_connection":settings["infra_connection"],
            "infra_branch":settings["infra_branch"],"infra_file":settings["infra_file"],"application":settings["application"],"namespace":settings["namespace"],
            "cluster_connection":settings["cluster_connection"],"deployment":settings["deployment"],"container":settings["container"]}));
    }
    let editing = edit.and_then(|id| entries.iter().find(|row| row["id"] == id));
    let repositories = connections
        .into_iter()
        .filter_map(|(id, name, raw)| {
            crate::release_infrastructure::connection(&raw).map(|_| json!({"id":id,"name":name}))
        })
        .collect::<Vec<_>>();
    Ok(json!({"rows":entries,"editing":editing,"repositories":repositories,"clusters":clusters}))
}

pub fn save(db: &mut Connection, form: &Form, actor: &str) -> Result<(), Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    save_sqlite(&tx, form, actor)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn save_sqlite(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<bool, Error> {
    let row = tx
        .query_row(&format!("{SELECT} AND c.id=?1"), [&form.change], |row| {
            Ok((
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<String>>(6)?,
            ))
        })
        .optional()?;
    let now = tx.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    if let Some((next_at, mut record)) = configuration(form, row, now, |kind, id| {
        Ok(tx
            .query_row(
                "SELECT data FROM inventory_connections WHERE kind=?1 AND id=?2",
                [kind, id],
                |row| row.get(0),
            )
            .optional()?)
    })? {
        let canceled_jobs = if next_at == 0 {
            crate::release_poll::cancel_unclaimed(tx, &form.change)?
        } else {
            Vec::new()
        };
        if next_at == 0
            && let Some(result) = crate::release_poll::cancel_request(&mut record, actor)
        {
            crate::preparation::event(tx, &form.change, "release_tracking", result)?;
        }
        tx.execute("INSERT INTO release_tracking(id,next_at,lease_until,data) VALUES (?1,?2,0,?3)
            ON CONFLICT(id) DO UPDATE SET next_at=excluded.next_at,lease_until=0,data=excluded.data",params![form.change,next_at,record.to_string()])?;
        crate::preparation::event(
            tx,
            &form.change,
            AUDIT_EVENT,
            json!({"actor":actor,"scheduled":next_at > 0,"canceled_jobs":canceled_jobs}),
        )?;
        return Ok(true);
    }
    Ok(false)
}

type TrackerConfig = (
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

fn configuration(
    form: &Form,
    row: Option<TrackerConfig>,
    now: i64,
    mut lookup: impl FnMut(&str, &str) -> Result<Option<String>, Error>,
) -> Result<Option<(i64, Value)>, Error> {
    let bitbucket = form.bitbucket_credential.trim();
    let jenkins = form.jenkins_credential.trim();
    let registry = form.registry_credential.trim();
    let job = crate::release_poll::jenkins_job(form.jenkins_job.trim())
        .ok_or("Enter a valid Jenkins job URL.")?;
    if !crate::secrets::valid_reference(bitbucket)
        || !jenkins.is_empty() && !crate::secrets::valid_reference(jenkins)
        || !registry.is_empty() && !crate::secrets::valid_reference(registry)
    {
        return Err("Supply managed credential references.".into());
    }
    let Some((Some(source), raw, lease, existing_next, Some(export))) = row else {
        return Err("Choose a published image remediation.".into());
    };
    if crate::release_poll::publication(&source, &export).is_none() {
        return Err("The Bitbucket publication is unavailable.".into());
    }
    if lease.is_some_and(|lease| lease > now) {
        return Err("Wait for the current release check to finish.".into());
    }
    let mut record: Value = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_else(|| json!({}));
    if form
        .settings_version
        .as_ref()
        .is_some_and(|expected| *expected != version(&record["settings"]))
    {
        return Err(SettingsConflict.into());
    }
    let scheduled = if form.preserve_schedule {
        existing_next.is_none_or(|next| next > 0)
    } else {
        form.scheduled
    };
    if matches!(
        record["result"]["status"].as_str(),
        Some("verified" | "closed")
    ) {
        return Err("The release tracker is complete.".into());
    }
    if !record["settings"].is_object() {
        record["settings"] = json!({});
    }
    let mut infrastructure_changed = false;
    for (key, value) in [
        ("infra_connection", &form.infra_connection),
        ("infra_branch", &form.infra_branch),
        ("infra_file", &form.infra_file),
        ("application", &form.application),
        ("namespace", &form.namespace),
        ("cluster_connection", &form.cluster_connection),
        ("deployment", &form.deployment),
        ("container", &form.container),
    ] {
        if let Some(value) = value {
            let value = value.trim();
            infrastructure_changed |= record["settings"][key].as_str().unwrap_or_default() != value;
            record["settings"][key] = json!(value);
        }
    }
    let read = |key| record["settings"][key].as_str().unwrap_or_default();
    if infrastructure_changed
        && !read("cluster_connection").is_empty()
        && (lookup("cluster", read("cluster_connection"))?.is_none()
            || !crate::release_infrastructure::valid_name(read("deployment"))
            || !crate::release_infrastructure::valid_name(read("container")))
    {
        return Err(
            "Choose a saved Kubernetes connection and enter a Deployment and container name."
                .into(),
        );
    }
    if infrastructure_changed && !read("infra_connection").is_empty() {
        let raw = lookup("repository", read("infra_connection"))?;
        if raw
            .as_deref()
            .and_then(crate::release_infrastructure::connection)
            .is_none()
            || !crate::remote_git::valid_base(read("infra_branch"))
            || !crate::iac_preparation::valid_path(read("infra_file"))
            || !crate::release_infrastructure::valid_name(read("application"))
            || !crate::release_infrastructure::valid_name(read("namespace"))
        {
            return Err("Choose a managed infrastructure repository and enter a branch, YAML file, Application, and destination namespace.".into());
        }
    }
    let changed = record["settings"]["bitbucket_credential"] != bitbucket
        || record["settings"]["jenkins_job"] != job
        || record["settings"]["jenkins_credential"]
            .as_str()
            .unwrap_or_default()
            != jenkins;
    let registry_changed = record["settings"]["registry_credential"]
        .as_str()
        .unwrap_or_default()
        != registry;
    if changed
        || infrastructure_changed
        || registry_changed
        || record["native"] != true
        || scheduled != existing_next.is_some_and(|next| next > 0)
    {
        record.as_object_mut().unwrap().remove("poll_hold");
        record["native"] = json!(true);
        record["settings"]["bitbucket_credential"] = json!(bitbucket);
        record["settings"]["jenkins_job"] = json!(job);
        record["settings"]["jenkins_credential"] = json!(jenkins);
        record["settings"]["registry_credential"] = json!(registry);
        if changed || raw.is_none() {
            record["result"] = json!({"status":"waiting","note":"Waiting for a release check with the saved settings.","checks":{}});
        } else if infrastructure_changed {
            if let Some(checks) = record["result"]["checks"].as_object_mut() {
                for key in ["Infrastructure pin", "Argo CD sync", "Kubernetes rollout"] {
                    checks.remove(key);
                }
            }
            if let Some(result) = record["result"].as_object_mut() {
                result.remove("argo_application_namespace");
            }
        }
        let next_at = if scheduled {
            existing_next
                .filter(|next| {
                    *next > 0 && !changed && !registry_changed && !infrastructure_changed
                })
                .unwrap_or(now)
        } else {
            0
        };
        return Ok(Some((next_at, record)));
    }
    Ok(None)
}

const POSTGRES_SELECT:&str="SELECT c.id,coalesce(c.data::jsonb->>'title',c.data::jsonb#>>'{finding,advisory}',c.id),
    c.data::jsonb->>'source_url',r.data,r.lease_until,r.next_at,
    (SELECT a.data::jsonb->>'url' FROM audit a WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1)
    FROM changes c LEFT JOIN release_tracking r ON r.id=c.id
    WHERE c.status='approved' AND c.strategy IN ('docker-base','composer','npm','gomod')
      AND jsonb_typeof(c.data::jsonb->'image_verification')='object'";

pub(crate) fn data_postgres(db: &mut postgres::Client, edit: Option<&str>) -> Result<Value, Error> {
    let rows = db
        .query(
            &format!("{POSTGRES_SELECT} ORDER BY c.created_at DESC,c.id LIMIT 250"),
            &[],
        )?
        .into_iter()
        .map(|r| {
            Ok((
                r.try_get(0)?,
                r.try_get(1)?,
                r.try_get(2)?,
                r.try_get(3)?,
                r.try_get(5)?,
                r.try_get(6)?,
            ))
        })
        .collect::<Result<Vec<_>, postgres::Error>>()?;
    let repositories=db.query("SELECT id,name,data FROM inventory_connections WHERE kind='repository' ORDER BY lower(name),id",&[])?.into_iter()
        .map(|r|Ok((r.try_get(0)?,r.try_get(1)?,r.try_get(2)?))).collect::<Result<Vec<_>,postgres::Error>>()?;
    let clusters=db.query("SELECT id,name FROM inventory_connections WHERE kind='cluster' ORDER BY lower(name),id",&[])?.into_iter()
        .map(|r|Ok(json!({"id":r.try_get::<_,String>(0)?,"name":r.try_get::<_,String>(1)?}))).collect::<Result<Vec<_>,postgres::Error>>()?;
    let mut data = tracker_data(rows, repositories, clusters, edit)?;
    data["queue_available"] = json!(false);
    Ok(data)
}

pub(crate) fn save_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> Result<bool, Error> {
    tx.query_opt(
        "SELECT id FROM changes WHERE id=$1 FOR UPDATE",
        &[&form.change],
    )?;
    tx.query_opt(
        "SELECT id FROM release_tracking WHERE id=$1 FOR UPDATE",
        &[&form.change],
    )?;
    let row = tx
        .query_opt(&format!("{POSTGRES_SELECT} AND c.id=$1"), &[&form.change])?
        .map(|r| {
            Ok::<_, postgres::Error>((
                r.try_get(2)?,
                r.try_get(3)?,
                r.try_get(4)?,
                r.try_get(5)?,
                r.try_get(6)?,
            ))
        })
        .transpose()?;
    if let Some((next_at, mut record)) =
        configuration(form, row, crate::worker::now(), |kind, id| {
            Ok(tx
                .query_opt(
                    "SELECT data FROM inventory_connections WHERE kind=$1 AND id=$2",
                    &[&kind, &id],
                )?
                .map(|row| row.try_get(0))
                .transpose()?)
        })?
    {
        let canceled_jobs = if next_at == 0 {
            crate::release_poll::postgres::cancel_unclaimed(tx, &form.change)?
        } else {
            Vec::new()
        };
        if next_at == 0
            && let Some(result) = crate::release_poll::cancel_request(&mut record, actor)
        {
            crate::preparation::postgres::event(tx, &form.change, "release_tracking", result)?;
        }
        tx.execute("INSERT INTO release_tracking(id,next_at,lease_until,data) VALUES ($1,$2,0,$3)
            ON CONFLICT(id) DO UPDATE SET next_at=excluded.next_at,lease_until=0,data=excluded.data",&[&form.change,&next_at,&record.to_string()])?;
        crate::preparation::postgres::event(
            tx,
            &form.change,
            AUDIT_EVENT,
            json!({"actor":actor,"scheduled":next_at > 0,"canceled_jobs":canceled_jobs}),
        )?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_only_the_native_polling_inputs_and_keeps_a_paused_tracker_paused() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let change = "a".repeat(24);
        db.execute("INSERT INTO changes VALUES (?1,'repo','finding','approved','time','docker-base',?2)",
            params![change,json!({"source_url":"https://bitbucket.org/team/source.git","image_verification":{"digest":"sha256:example"}}).to_string()]).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('export',?1,'time','export',?2)",
            params![
                change,
                json!({"url":"https://bitbucket.org/team/source/pull-requests/123"}).to_string()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO release_tracking VALUES (?1,0,0,?2)",
            params![
                change,
                json!({"settings":{"infra_branch":"stable","namespace":"prod"},
            "result":{"status":"waiting","checks":{}}})
                .to_string()
            ],
        )
        .unwrap();
        let form = Form {
            change: change.clone(),
            bitbucket_credential: "vault:bb".into(),
            jenkins_job: "https://ci.example.org/job/Release".into(),
            jenkins_credential: "vault:ci".into(),
            registry_credential: "vault:registry".into(),
            infra_connection: None,
            infra_branch: None,
            infra_file: None,
            application: None,
            namespace: None,
            cluster_connection: None,
            deployment: None,
            container: None,
            scheduled: false,
            settings_version: None,
            preserve_schedule: false,
            _token: String::new(),
        };
        save(&mut db, &form, "fixture-admin").unwrap();
        let (next, raw): (i64, String) = db
            .query_row(
                "SELECT next_at,data FROM release_tracking WHERE id=?1",
                [&change],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(next, 0);
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["settings"]["namespace"], "prod");
        assert_eq!(value["settings"]["jenkins_credential"], "vault:ci");
        assert_eq!(value["settings"]["registry_credential"], "vault:registry");
        assert_eq!(value["native"], true);
        assert_eq!(data(&db, Some(&change)).unwrap()["editing"]["id"], change);
        db.execute(
            "INSERT INTO inventory_connections VALUES ('infra','repository','Infrastructure',?1)",
            [
                json!({"target":"https://git.example/team/infra.git","credential":"vault:infra"})
                    .to_string(),
            ],
        )
        .unwrap();
        db.execute("UPDATE release_tracking SET data=json_set(data,'$.result.artifact.image','pinned','$.result.checks.\"Infrastructure pin\".detail','old')", []).unwrap();
        let form = Form {
            infra_connection: Some("infra".into()),
            infra_branch: Some("stable".into()),
            infra_file: Some("apps/app.yaml".into()),
            application: Some("app".into()),
            namespace: Some("prod".into()),
            ..form
        };
        save(&mut db, &form, "fixture-admin").unwrap();
        let settings = data(&db, Some(&change)).unwrap();
        assert_eq!(settings["editing"]["infra_connection"], "infra");
        assert_eq!(settings["editing"]["infra_file"], "apps/app.yaml");
        assert_eq!(settings["repositories"][0]["id"], "infra");
        let raw: String = db
            .query_row(
                "SELECT data FROM release_tracking WHERE id=?1",
                [&change],
                |row| row.get(0),
            )
            .unwrap();
        let result: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(result["result"]["artifact"]["image"], "pinned");
        assert!(result["result"]["checks"]["Infrastructure pin"].is_null());
    }
}
