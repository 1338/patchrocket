//! A group has one deterministic branch and a receipt per member. It cannot
//! be merged with an individual change's merge authorization.
use super::*;
use crate::{
    campaigns::{self, Request, Tx},
    database::read::Connection as Read,
};

enum Store<'a> {
    Sql(&'a mut Connection, &'a crate::queue::ClaimedJob),
    Pg(&'a mut ::postgres::Client, &'a crate::postgres_worker::Job),
}

#[derive(PartialEq)]
struct Group {
    dest: Destination,
    base: String,
    revision: String,
    patch: String,
    body: String,
}

fn single_file(patch: &str, file: &str) -> bool {
    crate::committed::relative_path(file)
        && patch.starts_with(&format!(
            "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ "
        ))
        && patch.ends_with('\n')
        && !patch.contains("\ndiff --git ")
        && patch.lines().filter(|l| l.starts_with("--- ")).count() == 1
        && patch.lines().filter(|l| l.starts_with("+++ ")).count() == 1
}

impl Store<'_> {
    fn read(&mut self) -> Read<'_> {
        match self {
            Self::Sql(db, _) => Read::Sqlite(db),
            Self::Pg(db, _) => Read::borrowed_postgres(db),
        }
    }
    fn group(&mut self, req: &Request, recheck: bool) -> Result<Group, Error> {
        let members = campaigns::publication_members(&self.read(), req)?;
        let (transport, signature) = route(&self.read(), req, &members)?;
        let (recorded, queue) = match self {
            Self::Sql(_, job) => (&job.payload, job.transport()),
            Self::Pg(_, job) => (&job.payload, job.transport()),
        };
        if recorded["signature"] != signature || queue != transport {
            return Err("The publication route changed.".into());
        }
        let dest = match self {
            Self::Sql(db, _) => destination(db, &req.connection)?,
            Self::Pg(db, _) => postgres::destination(*db, &req.connection)?,
        }
        .ok_or("Choose a managed GitHub or Bitbucket connection for the verified source.")?;
        let mut patch = String::new();
        let mut body = format!("PatchRocket campaign `{}`\n\n", req.id);
        let mut base = String::new();
        let mut revision = String::new();
        for m in members {
            let id = m["change"].as_str().ok_or("Missing change.")?;
            let file = m["plan"]["file"].as_str().ok_or("Missing file.")?;
            let candidate = match self {
                Self::Sql(db, _) => candidate(db, id)?,
                Self::Pg(db, _) => postgres::candidate(*db, id)?,
            }
            .filter(|c| {
                c.strategy == "iac-image"
                    && dest.allowed(c)
                    && c.fingerprint == m["patch_sha256"]
                    && single_file(&c.patch, file)
            })
            .ok_or(
                "The group requires verified, single-file patches from the selected repository.",
            )?;
            let db = self.read();
            let approved=db.one("SELECT json_extract(data, '$.patch_sha256') FROM audit WHERE change_id=? AND kind='transition' AND json_extract(data, '$.to')='approved' ORDER BY id DESC LIMIT 1",&[&id],|row|row.get::<_,Option<String>>(0))?.flatten();
            if approved.as_deref() != Some(&candidate.fingerprint) {
                return Err("The group requires recorded approval of every exact patch.".into());
            }
            drop(db);
            match self {
                Self::Sql(db, _) => {
                    require_merge_policy(db, id, &candidate)?;
                    if recheck {
                        recheck_argo_helm_tag(&candidate, |tag, platform, artifact, data| {
                            recheck_argo_helm_sqlite(db, tag, platform, artifact, data)
                        })?;
                    }
                }
                Self::Pg(db, _) => {
                    postgres::require_policy(*db, id, &candidate)?;
                    if recheck {
                        recheck_argo_helm_tag(&candidate, |tag, platform, artifact, data| {
                            postgres::recheck_argo_helm_postgres(db, tag, platform, artifact, data)
                        })?;
                    }
                }
            }
            base = candidate.base;
            revision = candidate.revision;
            patch.push_str(&candidate.patch);
            body.push_str(&format!("\n### `{file}`\n\n{}", candidate.body));
            if patch.len() > 2_000_000 || body.len() > 60_000 {
                return Err("The group is too large for one pull request.".into());
            }
        }
        Ok(Group {
            dest,
            base,
            revision,
            patch,
            body,
        })
    }

    fn publish(&mut self, req: &Request, actor: &str) -> Result<Value, Error> {
        let group = self.group(req, false)?;
        let dest = &group.dest;
        let bundle = match self {
            Self::Sql(db, _) => repository_bundle(db, dest)?,
            Self::Pg(db, _) => {
                checked_bundle(dest, secrets::bundle_postgres(*db, &dest.credential))?
            }
        };
        let mut before_write = || -> Result<(), Error> {
            if self.group(req, true)? != group {
                return Err("The group changed. Review the current evidence.".into());
            }
            let at = crate::worker::now();
            let lease = match self {
                Self::Sql(db, job) => job.renew(db, at, crate::worker::LEASE_SECONDS)?,
                Self::Pg(db, job) => {
                    let mut tx = db.transaction()?;
                    let renewed = job.renew(&mut tx, at)?;
                    tx.commit()?;
                    renewed
                }
            };
            placed::require_lease(lease)
        };
        let head = remote_git::publish_branch_checked(
            &dest.remote,
            &bundle,
            &group.base,
            &req.id,
            &group.revision,
            &group.patch,
            &mut before_write,
        )?;
        let url = provider_publish(
            dest,
            bundle["token"].as_str().ok_or("Missing credential.")?,
            (&group.base, &group.revision),
            &format!("patchrocket/{}", req.id),
            &head,
            &group.body,
            before_write,
        )?;
        let receipt = json!({"url":url,"head":head,"base":group.base,"base_revision":group.revision,"repository":dest.repository,"provider":dest.provider,"patch_sha256":format!("{:x}",Sha256::digest(&group.patch))});
        match self {
            Self::Sql(db, job) => {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                placed::require_lease(job.complete(&tx, crate::worker::now())?)?;
                let result = campaigns::published(&mut Tx::Sql(&tx), req, actor, receipt)?;
                tx.commit()?;
                Ok(result)
            }
            Self::Pg(db, job) => {
                let mut tx = db
                    .build_transaction()
                    .isolation_level(::postgres::IsolationLevel::Serializable)
                    .start()?;
                placed::require_lease(job.finish(&mut tx, crate::worker::now(), None)?)?;
                let result = campaigns::published(&mut Tx::Pg(&mut tx), req, actor, receipt)?;
                tx.commit()?;
                Ok(result)
            }
        }
    }
}

pub(crate) const KIND: &str = "publish-fleet-pull-request";
const FAILURE: &str = "Grouped publication held. Review all approvals, checks, mappings, worker assignments and the provider branch before retrying.";

fn route(db: &Read<'_>, req: &Request, members: &[Value]) -> Result<(String, String), Error> {
    let dest = db
        .one(
            "SELECT data FROM inventory_connections WHERE kind='repository' AND id=?",
            &[&req.connection],
            |row| row.get::<_, String>(0),
        )?
        .and_then(|raw| Destination::from_connection(&raw))
        .ok_or("Choose a managed GitHub or Bitbucket connection.")?;
    let mut assignment = None;
    for member in members {
        let id = member["change"].as_str().ok_or(FAILURE)?;
        let raw = db
            .one(
                "SELECT data FROM changes WHERE id=? AND status='approved'",
                &[&id],
                |row| row.get::<_, String>(0),
            )?
            .ok_or(FAILURE)?;
        let data: Value = serde_json::from_str(&raw)?;
        let cluster = data["argo_render"]["chart_baseline"]["cluster_connection"].as_str();
        let worker = placed::worker(db, &req.connection, cluster, false)?;
        if *assignment.get_or_insert(worker.clone()) != worker {
            return Err("Group changes assigned to the same worker.".into());
        }
        if data["source_url"] != dest.remote
            || dest
                .branch
                .as_ref()
                .is_some_and(|b| data["base_branch"] != *b)
        {
            return Err("Choose the verified deployment repository and branch.".into());
        }
    }
    let route = crate::queue::repository_queue(assignment.flatten().as_deref());
    let signature = format!(
        "{:x}",
        Sha256::digest(
            json!([dest.remote, dest.branch, dest.credential, route, members]).to_string()
        )
    );
    Ok((route, signature))
}

pub(crate) fn enqueue(
    tx: &mut Tx<'_, '_>,
    req: &Request,
    members: &[Value],
    actor: &str,
    review: &str,
) -> Result<i64, Error> {
    let (route, signature) = route(&tx.read(), req, members)?;
    let payload = json!({"id":req.id,"connection_id":req.connection,"actor":actor,"signature":signature,"review":review});
    if tx.read().one("SELECT id FROM rust_jobs WHERE kind=? AND finished_at IS NULL AND json_extract(payload, '$.id')=?",&[&KIND,&req.id],|r|r.get::<_,i64>(0))?.is_some(){
        return Err("The group already has a pending publication.".into())
    }
    let now = crate::worker::now();
    Ok(match tx {
        Tx::Sql(t) => crate::queue::enqueue(t, &route, KIND, &payload, now)?,
        Tx::Pg(t) => crate::queue::enqueue_postgres(t, &route, KIND, &payload.to_string(), now)?,
    })
}

fn process(store: &mut Store<'_>, job: &Value) -> Result<Value, Error> {
    let req: Request = serde_json::from_value(
        json!({"id":job["id"],"connection":job["connection_id"],"review":job["review"]}),
    )?;
    store.publish(&req, job["actor"].as_str().ok_or(FAILURE)?)
}
pub(crate) fn sqlite(
    db: &mut Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    match process(&mut Store::Sql(db, job), &job.payload) {
        Ok(_) => Ok("complete"),
        Err(_) => Ok(crate::worker::fail_job(db, job, FAILURE)?),
    }
}
pub(crate) fn postgres(
    db: &mut ::postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    match process(&mut Store::Pg(db, job), &job.payload) {
        Ok(_) => Ok("complete"),
        Err(_) => {
            let mut tx = db.transaction()?;
            let done = job.finish(&mut tx, crate::worker::now(), Some(FAILURE))?;
            tx.commit()?;
            Ok(if done { "failed" } else { "lease_lost" })
        }
    }
}

#[test]
fn rejects_an_extra_path_in_an_approved_patch() {
    let patch = "diff --git a/web.yaml b/web.yaml\n--- a/web.yaml\n+++ b/web.yaml\n@@ -1 +1 @@\n-old\n+new\n";
    assert!(single_file(patch, "web.yaml"));
    assert!(!single_file(patch, "api.yaml"));
    assert!(!single_file(&patch.repeat(2), "web.yaml"));
}

#[test]
fn one_assigned_job_combines_verified_files_and_rechecks_every_approval() -> Result<(), Error> {
    use rusqlite::params;
    let mut db = Connection::open_in_memory()?;
    db.execute_batch(include_str!("../schema.sql"))?;
    db.execute_batch(crate::queue::SCHEMA)?;
    let source = "https://bitbucket.org/example/deploy.git";
    let worker = "c".repeat(32);
    db.execute(
        "INSERT INTO assets VALUES ('repo','repository','Deployment','today',?1)",
        [json!({"role":"infrastructure"}).to_string()],
    )?;
    db.execute(
        "INSERT INTO inventory_connections VALUES ('remote','repository','Git',?1)",
        [
            json!({"target":source,"credential":"fixture:repo","inventory_worker":worker})
                .to_string(),
        ],
    )?;
    let mut targets = vec![];
    let directory = tempfile::tempdir()?;
    for (name, namespace) in [("web", "web-test"), ("api", "api-test")] {
        let file = format!("{name}.yaml");
        std::fs::write(directory.path().join(&file), "image: old\n")?;
        let patch = format!(
            "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -1,1 +1,1 @@\n-image: old\n+image: new\n"
        );
        let hash = format!("{:x}", Sha256::digest(patch.as_bytes()));
        let data = json!({"native_iac_preparation":true,"source_url":source,"base_branch":"main","revision":"a".repeat(40),
            "candidate_image":"image:latest","patch":patch,"patch_sha256":hash,"image_verification":{"image":"image:latest"},
            "plan":{"file":file,"deployment":name,"namespace":namespace,"context":"shared","container":"service","fixed":"new"}});
        db.execute(
            "INSERT INTO changes VALUES (?1,'repo','finding','approved','today','iac-image',?2)",
            params![name, data.to_string()],
        )?;
        db.execute(
            "INSERT INTO audit VALUES (?1,?2,'today','check',?3)",
            params![
                format!("01{name}"),
                name,
                json!({"label":"Upstream image rescan","passed":true}).to_string()
            ],
        )?;
        db.execute(
            "INSERT INTO audit VALUES (?1,?2,'today','transition',?3)",
            params![
                format!("02{name}"),
                name,
                json!({"to":"approved","patch_sha256":hash}).to_string()
            ],
        )?;
        targets.push(json!({"change":name}));
    }
    let mut req: Request =
        serde_json::from_value(json!({"mode":"gitops","action":"preview","targets":targets}))?;
    assert!(campaigns::sqlite(&mut db, &req, "operator").is_err());
    let policy: Request = serde_json::from_value(
        json!({"action":"settings","settings":{"groups":[{
        "name":"Test","repository":"repo","context":"shared","namespaces":["web-test","api-test"]}]}}),
    )?;
    campaigns::sqlite(&mut db, &policy, "admin")?;
    req.review = campaigns::sqlite(&mut db, &req, "operator")?["review"]
        .as_str()
        .unwrap()
        .into();
    req.action = "create".into();
    let campaign = campaigns::sqlite(&mut db, &req, "operator")?;
    req.id = campaign["id"].as_str().unwrap().into();
    req.review = campaign["review"].as_str().unwrap().into();
    req.connection = "remote".into();
    req.action = "publish".into();
    let queued = campaigns::sqlite(&mut db, &req, "operator")?;
    req.review = queued["review"].as_str().unwrap().into();
    assert!(campaigns::sqlite(&mut db, &req, "operator").is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM rust_jobs", [], |row| row
            .get::<_, i64>(0))?,
        1
    );
    let route = crate::queue::repository_queue(Some(&worker));
    let job = crate::queue::claim(&mut db, &route, crate::worker::now(), 3600)?.unwrap();
    let group = Store::Sql(&mut db, &job).group(&req, true)?;
    assert_eq!(group.patch.matches("diff --git").count(), 2);
    assert!(group.body.contains("web.yaml") && group.body.contains("api.yaml"));
    std::fs::write(directory.path().join("group.patch"), group.patch)?;
    assert!(
        std::process::Command::new("git")
            .current_dir(directory.path())
            .args(["apply", "--check", "group.patch"])
            .status()?
            .success()
    );
    db.execute("UPDATE audit SET data='{}' WHERE id='02web'", [])?;
    assert!(Store::Sql(&mut db, &job).group(&req, true).is_err());
    assert_eq!(sqlite(&mut db, &job)?, "failed");
    assert_eq!(
        db.query_row("SELECT count(*) FROM audit WHERE kind='export'", [], |r| {
            r.get::<_, i64>(0)
        })?,
        0
    );
    Ok(())
}
