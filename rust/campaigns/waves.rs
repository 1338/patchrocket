use super::*;
use crate::{
    deployment::placed_rollback,
    rollout_schedule::{Mutation, placed},
};

pub(super) fn members(db: &Read<'_>, req: &Request) -> Result<Vec<Value>> {
    let (settings, _) = config(db)?;
    let mut changes = BTreeSet::new();
    let mut containers = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut boundary = None;
    let mut members = vec![];
    if req.targets.len() > MAX {
        return Err("Select at most 100 targets.".into());
    }
    for target in &req.targets {
        let id = &target.change;
        if !changes.insert(id) {
            return Err("Select each change once.".into());
        }
        let (repo,name,status,strategy,data,policy)=db.one("SELECT c.asset_id,a.name,c.status,c.strategy,c.data,p.data FROM changes c JOIN assets a ON c.asset_id=a.id LEFT JOIN approval_policies p ON c.asset_id=p.id WHERE c.id=?", &[id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,serde_json::from_str::<Value>(&r.get::<_,String>(4)?)?,r.get::<_,Option<String>>(5)?)))?.ok_or(STALE)?;
        if data["demo"] == true || field(&data, "candidate_image").is_empty() {
            return Err(STALE.into());
        }
        let mut m = json!({"name":name,"repository":repo,"strategy":strategy,"change":id,"revision":data["revision"],"image":data["candidate_image"],"evidence":fingerprint(&json!([data,policy]))});
        if req.mode == "gitops" {
            let plan = &data["plan"];
            if strategy != "iac-image"
                || status != "approved"
                || data["native_iac_preparation"] != true
                || ["context", "namespace", "deployment", "file"]
                    .iter()
                    .any(|k| field(plan, k).is_empty())
                || ["source_url", "base_branch", "revision", "patch_sha256"]
                    .iter()
                    .any(|k| field(&data, k).is_empty())
            {
                return Err("Select approved, verified GitOps image changes.".into());
            }
            let group = settings.group(&repo, plan);
            let scope = match group {
                Some(g) => {
                    m["group"] = json!(g.name);
                    json!({"group":g})
                }
                None => json!({"namespace":plan["namespace"]}),
            };
            m["boundary"] = json!(fingerprint(&scope));
            let current = json!([
                repo,
                data["source_url"],
                data["base_branch"],
                data["revision"],
                plan["context"],
                scope,
                policy
            ]);
            if boundary.get_or_insert(current.clone()) != &current
                || !files.insert(field(plan, "file").to_owned())
            {
                return Err("Group distinct files in one repository, branch, revision, cluster and namespace approval group.".into());
            }
            m["plan"] = json!({"context":plan["context"],"namespace":plan["namespace"],"deployment":plan["deployment"],"file":plan["file"],"container":plan["container"],"fixed":plan["fixed"]});
            m["branch"] = data["base_branch"].clone();
            m["patch_sha256"] = data["patch_sha256"].clone();
        } else {
            if status != "monitoring"
                || !data["staged_kubernetes_target"].is_null()
                || matches!(strategy.as_str(), "standalone-binary" | "iac-image")
            {
                return Err("Select staged Docker changes.".into());
            }
            let host = placed_observation::target(db, &target.connection, false)?
                .filter(|t| t.worker.is_some())
                .ok_or("Select a discovered Docker host with a worker.")?;
            for name in [&target.previous, &target.replacement] {
                if !crate::deployment::container_name(name)
                    || !containers.insert((host.daemon.clone(), name.clone()))
                {
                    return Err(
                        "Select distinct current and replacement containers on each host.".into(),
                    );
                }
            }
            m["target"] = json!(target);
            m["host"] = json!(host.context);
            m["placement"] = json!(fingerprint(&json!(host)));
        }
        members.push(m);
    }
    if req.mode == "gitops" {
        members.sort_by_key(|m| field(m, "change").to_owned());
    }
    Ok(members)
}

fn next(c: &Campaign, report: &Value) -> Result<std::ops::Range<usize>> {
    if c.history.iter().any(|e| e["action"] == "rollback") {
        return Err("The campaign is paused after a rollback request.".into());
    }
    if c.dispatched >= c.members.len() {
        return Err("All batches have been dispatched.".into());
    }
    let mut failures = 0;
    for i in 0..c.dispatched {
        let m = &report["members"][i];
        if m["verified"] == true && m["runtime"]["health"] == "healthy" {
            continue;
        }
        if i >= c.canaries
            && (m["schedule"] == "failed" || m["status"] == "failed" || m["target_failed"] == true)
        {
            failures += 1;
            continue;
        }
        return Err("Waiting for observed healthy replacements. A pending, canceled or rolled back target holds the next batch.".into());
    }
    if failures > c.max_failures {
        return Err("The campaign failure limit was exceeded.".into());
    }
    let count = if c.dispatched == 0 && c.canaries > 0 {
        c.canaries
    } else {
        c.batch_size
    };
    Ok(c.dispatched..(c.dispatched + count).min(c.members.len()))
}

pub(super) fn dispatch(tx: &mut Tx<'_, '_>, req: &Request, actor: &str) -> Result<Value> {
    let mut c = load(&tx.read(), &req.id)?;
    if c.mode != "rollout" {
        return Err("Select a rollout campaign.".into());
    }
    if req.review != fingerprint(&json!([c.id, c.history.len()])) {
        return Err(STALE.into());
    }
    let view = report(&tx.read(), &c)?;
    let mut changes = vec![];
    let rollback = req.action == "rollback";
    let retry = req.action == "retry_targets";
    if retry && c.history.iter().any(|e| e["action"] == "rollback") {
        return Err("The campaign is paused after a rollback request.".into());
    }
    let range = if rollback || retry {
        0..c.dispatched
    } else {
        next(&c, &view)?
    };
    for i in range {
        let m = &c.members[i];
        let t: Target = serde_json::from_value(m["target"].clone())?;
        let id = &t.change;
        if retry
            && (view["members"][i]["target_failed"] != true
                || view["members"][i]["status"] != "monitoring")
        {
            continue;
        }
        if rollback && view["members"][i]["verified"] != true {
            continue;
        }
        let host = placed_observation::target(&tx.read(), &t.connection, false)?.ok_or(STALE)?;
        if m["placement"] != fingerprint(&json!(host)) {
            return Err(STALE.into());
        }
        let job = if rollback {
            match tx {
                Tx::Sql(db) => placed_rollback::rollback_sqlite(db, id, &t.connection, actor)?,
                Tx::Pg(db) => placed_rollback::rollback_postgres(db, id, &t.connection, actor)?,
            }
            .map_err(crate::database::read::Error::from)?
        } else {
            let fresh = members(
                &tx.read(),
                &Request {
                    mode: "rollout".into(),
                    targets: vec![serde_json::from_value(m["target"].clone())?],
                    ..Default::default()
                },
            )?;
            let mut original = m.clone();
            original.as_object_mut().unwrap().remove("job");
            if fresh[0] != original {
                return Err(STALE.into());
            }
            let input =
                placed::Request::immediate(id, &t.connection, [&t.previous, &t.replacement], actor);
            let outcome = match tx {
                Tx::Sql(db) => placed::target_sqlite(db, &input)?,
                Tx::Pg(db) => placed::target_postgres(db, &input)?,
            };
            match outcome {
                Mutation::TargetCheckQueued { job } => job,
                Mutation::Held { reason } => return Err(reason.into()),
                _ => return Err(STALE.into()),
            }
        };
        c.members[i][if rollback { "rollback_job" } else { "job" }] = json!(job);
        changes.push(id.clone());
    }
    if changes.is_empty() {
        return Err("There are no matching targets for this action.".into());
    }
    if !rollback && !retry {
        c.dispatched += changes.len();
    }
    tx.save(&mut c, actor, &req.action, &changes)
}

#[test]
fn canary_failures_are_never_tolerated_and_batch_failures_are_cumulative() {
    let mut c = Campaign {
        id: String::new(),
        mode: "rollout".into(),
        created: 0,
        actor: String::new(),
        members: vec![Value::Null; 6],
        history: vec![],
        canaries: 1,
        batch_size: 2,
        max_failures: 1,
        dispatched: 3,
        publication: Value::Null,
    };
    let healthy = json!({"verified":true,"runtime":{"health":"healthy"}});
    let failed = json!({"schedule":"failed"});
    let mut report = json!({"members":[failed,healthy,healthy,healthy,healthy]});
    assert!(next(&c, &report).is_err());
    report["members"][0] = healthy;
    report["members"][1] = failed.clone();
    assert_eq!(next(&c, &report).unwrap(), 3..5);
    c.dispatched = 5;
    report["members"][4] = failed;
    assert!(next(&c, &report).is_err());
}
