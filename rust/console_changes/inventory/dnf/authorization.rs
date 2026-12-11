use super::*;

pub(crate) const APPROVE: &str = "linux_dnf_approve";
pub(crate) const REVOKE: &str = "linux_dnf_revoke";

pub(super) fn binding(host: &Value) -> String {
    let details = json!([
        host["target"],
        host["port"],
        host["credential"],
        host["dnf_candidates"],
        host["dnf_approvals"],
        host["dnf_settings_revision"],
        host["service_unit"],
        host["health_url"],
    ]);
    format!("{:x}", Sha256::digest(details.to_string()))
}

pub(super) fn eligible(host: &Value, simulation: &Value) -> bool {
    let observed = &host["boot_observation"];
    host["dnf_approvals"] == true
        && host["dnf_candidates"] == true
        && simulation["outcome"] == "single_package"
        && simulation["artifact_sha256"]
            .as_str()
            .is_some_and(server::asset_id)
        && simulation["settings_binding"] == binding(host)
        && simulation["asset"].as_str().is_some_and(server::asset_id)
        && simulation["machine"].as_str().is_some_and(server::asset_id)
        && simulation["asset"] == observed["asset_id"]
        && simulation["machine"] == observed["machine_hash"]
        && simulation["inventory_at"] == observed["finished_at"]
        && simulation["inventory_started_at"] == observed["started_at"]
        && simulation["known_hosts_sha256"]
            .as_str()
            .is_some_and(server::asset_id)
        && simulation["port"]
            .as_u64()
            .is_some_and(|port| (1..=65535).contains(&port))
        && (simulation["rollback_of"]
            .as_str()
            .is_some_and(valid_connection)
            || (matches!(
                observed["dnf_candidates"]["status"].as_str(),
                Some("complete" | "truncated")
            ) && observed["dnf_candidates"]["entries"]
                .as_array()
                .is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry["name"] == simulation["package"]
                            && entry["candidate"] == simulation["candidate"]
                            && entry["repository"] == simulation["repository"]
                            && entry["installed"] == simulation["installed"]
                    })
                })))
}

pub(super) fn active(db: &ReadConnection<'_>, connection: &str) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT a.data FROM operational_audit a
         WHERE a.kind='linux_dnf_approve' AND json_extract(a.data, '$.connection')=?
         AND NOT EXISTS (SELECT 1 FROM operational_audit r
             WHERE r.kind IN ('linux_dnf_revoke','linux_dnf_apply') AND json_extract(r.data, '$.approval')=a.id)
         ORDER BY a.created_at DESC,a.id DESC LIMIT 1",
        &[&connection],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )
}

pub(super) fn reviewable(
    db: &ReadConnection<'_>,
    connection: &str,
    host: &Value,
    simulation: &Value,
) -> Result<bool, Error> {
    if !eligible(host, simulation) {
        return Ok(false);
    }
    let Some(origin) = simulation["rollback_of"].as_str() else {
        return Ok(true);
    };
    Ok(
        execution::rollback_source(db, connection, origin)?.is_some_and(|source| {
            simulation["asset"] == source["asset"]
                && simulation["machine"] == source["machine"]
                && simulation["target"] == source["target"]
                && simulation["port"] == source["port"]
                && simulation["known_hosts_sha256"] == source["known_hosts_sha256"]
                && simulation["package"] == source["package"]
                && simulation["installed"] == source["candidate"]
                && simulation["candidate"] == source["installed"]
                && simulation["repository"] == source["repository"]
        }),
    )
}

pub(super) fn current(
    db: &ReadConnection<'_>,
    connection: &str,
    host: &Value,
    approval: Option<&Value>,
    simulation: Option<&Value>,
) -> Result<bool, Error> {
    let Some((approval, simulation)) = approval.zip(simulation) else {
        return Ok(false);
    };
    Ok(approval["simulation"] == simulation["audit_id"]
        && reviewable(db, connection, host, simulation)?)
}

pub(super) fn run(
    store: &mut Store,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<Value, Error> {
    if !valid_connection(&form.id)
        || !crate::onboarding::allowed_id(&form.dnf_review)
        || form.dnf_review.len() != 32
    {
        return Err("Choose a recorded DNF simulation or approval.".into());
    }
    let id = crate::auth::random_hex::<16>()?;
    let at = worker::now();
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let event = prepare(&ReadConnection::Sqlite(&tx), form, &id, at, "")?;
            if let Some(event) = event {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                    rusqlite::params![id, form.action, actor, at, event.to_string()],
                )?;
            }
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let event = prepare(
                &ReadConnection::borrowed_generic(&mut tx),
                form,
                &id,
                at,
                " FOR UPDATE",
            )?;
            if let Some(event) = event {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&id,&form.action,&actor,&at,&event.to_string()],
                )?;
            }
            tx.commit()?;
        }
    }
    Ok(json!({"redirect":format!("{}?edit={}#dnf-candidates", linux_hosts::PATH, form.id)}))
}

fn prepare(
    db: &ReadConnection<'_>,
    form: &linux_hosts::Form,
    id: &str,
    at: i64,
    lock: &str,
) -> Result<Option<Value>, Error> {
    let raw = db
        .one(
            &format!("SELECT data FROM inventory_connections WHERE id=? AND kind='vm'{lock}"),
            &[&form.id],
            |row| row.get::<_, String>(0),
        )?
        .ok_or("Choose a saved Linux host.")?;
    let host: Value = serde_json::from_str(&raw)?;
    let approval = active(db, &form.id)?;
    if form.action == REVOKE {
        let approval = approval
            .filter(|approval| approval["approval"] == form.dnf_review)
            .ok_or("The DNF approval changed. Reopen the host to review the current approval.")?;
        return Ok(Some(
            json!({"approval":form.dnf_review,"simulation":approval["simulation"],
            "connection":form.id,"asset":approval["asset"],"package":approval["package"],"rollback_of":approval["rollback_of"],
            "installed":approval["installed"],"candidate":approval["candidate"],
            "repository":approval["repository"]}),
        ));
    }
    if execution::pending(db, &form.id)? {
        return Err("Verify the previous DNF execution before approving another package.".into());
    }
    let stale = "Only the latest single-package simulation for the current host inventory can be approved. Enable DNF approvals and simulate the change again.";
    let mut simulation = latest(db, &form.id)?
        .filter(|simulation| simulation["audit_id"] == form.dnf_review)
        .ok_or(stale)?;
    if !reviewable(db, &form.id, &host, &simulation)? {
        return Err(stale.into());
    }
    if let Some(approval) = approval {
        if approval["simulation"] == form.dnf_review {
            return Ok(None);
        }
        return Err("Revoke the current DNF approval before approving another simulation.".into());
    }
    simulation["simulation"] = json!(form.dnf_review);
    simulation["approval"] = json!(id);
    simulation["approved_at"] = json!(at);
    Ok(Some(simulation))
}

#[test]
fn eligibility_requires_the_same_inventory_host_and_settings() {
    let candidate = json!({"name":"bash.x86_64", "installed":"0:1-1", "candidate":"0:1-2", "repository":"baseos"});
    let mut host = json!({"dnf_approvals":true,"dnf_candidates":true,"target":"user@server.test",
        "dnf_settings_revision":"first","boot_observation":{"asset_id":"b".repeat(64),"machine_hash":"c".repeat(64),
        "started_at":10,"finished_at":"observed","dnf_candidates":{"status":"complete","entries":[candidate]}}});
    let simulation = json!({"outcome":"single_package","settings_binding":binding(&host),
        "asset":"b".repeat(64),"machine":"c".repeat(64),"inventory_started_at":10,"inventory_at":"observed",
        "known_hosts_sha256":"a".repeat(64),"artifact_sha256":"d".repeat(64),"port":22,
        "package":"bash.x86_64","installed":"0:1-1","candidate":"0:1-2","repository":"baseos"});
    assert!(eligible(&host, &simulation));
    host["boot_observation"]["started_at"] = json!(11);
    assert!(!eligible(&host, &simulation));
    host["boot_observation"]["started_at"] = json!(10);
    host["dnf_settings_revision"] = json!("second");
    assert!(!eligible(&host, &simulation));
    host["dnf_settings_revision"] = json!("first");
    host["dnf_approvals"] = json!(false);
    assert!(!eligible(&host, &simulation));
}
