use super::*;

mod cancellation;
pub(crate) mod history;
pub(in crate::console_changes::inventory::dnf) mod recovery;

pub(crate) const CONTROL: &str = "linux_dnf_batch_control";

fn batch(db: &ReadConnection<'_>, id: &str, lock: &str) -> Result<Option<Value>, Error> {
    db.one(
        &format!("SELECT data FROM operational_audit WHERE id=? AND kind='linux_dnf_batch'{lock}"),
        &[&id],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )
}

fn control_state(db: &ReadConnection<'_>, id: &str) -> Result<Value, Error> {
    Ok(db.one(
        "SELECT data FROM operational_audit WHERE kind='linux_dnf_batch_control'
         AND json_extract(data, '$.batch')=? ORDER BY created_at DESC, json_extract(data, '$.order') DESC,id DESC LIMIT 1",
        &[&id],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?.unwrap_or(Value::Null))
}

pub(super) fn paused(db: &ReadConnection<'_>, id: &Value) -> Result<bool, Error> {
    let Some(id) = id.as_str() else {
        return Ok(false);
    };
    Ok(control_state(db, id)?["paused"] == true)
}

pub(super) fn parallel(raw: &str) -> Result<usize, Error> {
    if raw.is_empty() {
        return Ok(1);
    }
    raw.parse::<usize>()
        .ok()
        .filter(|value| (1..=linux_hosts::MAX_HEALTH_REFRESH).contains(value))
        .ok_or_else(|| "Enter between 1 and 25 simultaneous DNF installs.".into())
}

pub(super) enum DispatchGate {
    Ready,
    Waiting,
    Missing,
    Cancelled,
}

pub(super) fn dispatch_gate(
    db: &ReadConnection<'_>,
    id: &Value,
    lock: &str,
) -> Result<DispatchGate, Error> {
    let Some(batch_id) = id.as_str() else {
        return Ok(DispatchGate::Ready);
    };
    let Some(manifest) = batch(db, batch_id, lock)? else {
        return Ok(DispatchGate::Missing);
    };
    let state = control_state(db, batch_id)?;
    if state["cancelled"] == true {
        return Ok(DispatchGate::Cancelled);
    }
    if state["paused"] == true {
        return Ok(DispatchGate::Waiting);
    }
    if let Some(limit) = manifest["parallel"].as_u64()
        && in_flight(db, batch_id)? >= limit
    {
        return Ok(DispatchGate::Waiting);
    }
    Ok(DispatchGate::Ready)
}

fn in_flight(db: &ReadConnection<'_>, batch: &str) -> Result<u64, Error> {
    // An unconfirmed install keeps its slot until an independent check resolves it.
    let count = db.one(
        "SELECT COUNT(*) FROM operational_audit s
         WHERE s.kind='linux_dnf_worker_started' AND json_extract(s.data, '$.batch')=?
         AND NOT EXISTS (
             SELECT 1 FROM operational_audit r
             WHERE json_extract(r.data, '$.execution')=json_extract(s.data, '$.execution')
             AND ((r.kind='linux_dnf_apply_result' AND json_extract(r.data, '$.outcome')<>'unknown')
                 OR (r.kind='linux_dnf_verify' AND json_extract(r.data, '$.outcome') IN ('verified','unchanged')))
         )",
        &[&batch],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(count.unwrap_or(0) as u64)
}

pub(crate) fn report(db: &ReadConnection<'_>, id: &str) -> Result<Option<Value>, Error> {
    if !valid_id(id) {
        return Ok(None);
    }
    let Some(mut manifest) = batch(db, id, "")? else {
        return Ok(None);
    };
    let mut waiting = 0;
    let mut unresolved = false;
    for job in manifest["jobs"]
        .as_array_mut()
        .ok_or("The DNF batch has no host records.")?
    {
        let execution = job["execution"]
            .as_str()
            .ok_or("The DNF execution is unavailable.")?;
        let claim = db.one(
            "SELECT data,created_at FROM operational_audit WHERE id=? AND kind='linux_dnf_apply'",
            &[&execution],
            |row| {
                Ok((
                    serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?,
                    row.get::<_, i64>(1)?,
                ))
            },
        )?;
        if let Some((claim, at)) = claim {
            let view = execution_view(db, execution, &claim, at)?;
            waiting += usize::from(view["outcome"] == "queued");
            unresolved |= requires_verification(Some(&view));
            if claim["rollback_of"].is_null() {
                let mut plan = recovery::latest(db, execution)?.unwrap_or(Value::Null);
                let connection = claim["connection"].as_str().unwrap_or_default();
                let source_current = view["outcome"] == "verified"
                    && rollback_source(db, connection, execution)?.is_some();
                if source_current && plan["outcome"] == "single_package" {
                    let simulation = super::super::latest(db, connection)?
                        .filter(|latest| latest["audit_id"] == plan["simulation"]);
                    let host = read_host(db, connection, "")?;
                    let usable = match (simulation, host) {
                        (Some(simulation), Some(host)) => {
                            authorization::reviewable(db, connection, &host, &simulation)?
                        }
                        _ => false,
                    };
                    if usable {
                        if let Some(approval) = authorization::active(db, connection)?
                            .filter(|approval| approval["simulation"] == plan["simulation"])
                        {
                            plan["approval"] = approval["approval"].clone();
                        }
                    } else {
                        plan["outcome"] = json!("stale");
                    }
                }
                let eligible = source_current
                    && !matches!(plan["outcome"].as_str(), Some("queued" | "single_package"));
                job["rollback_plan"] = plan;
                job["can_prepare_rollback"] = json!(eligible);
            }
            job["status"] = view;
        }
    }
    manifest["id"] = json!(id);
    let state = control_state(db, id)?;
    manifest["paused"] = json!(state["paused"] == true);
    manifest["cancelled"] = json!(state["cancelled"] == true);
    manifest["waiting"] = json!(waiting);
    manifest["window_occurrence"] =
        json!(schedule::state(&manifest["batch_window"], worker::now()).occurrence());
    manifest["can_prepare_rollback"] = json!(!unresolved);
    manifest["in_flight"] = json!(in_flight(db, id)?);
    manifest["recovery_batches"] = json!(db.query(
        "SELECT id FROM operational_audit WHERE kind='linux_dnf_batch'
         AND json_extract(data, '$.source_batch')=? ORDER BY created_at DESC,id DESC",
        &[&id],
        |row| row.get::<_, String>(0),
    )?);
    Ok(Some(manifest))
}

pub(crate) fn control(
    store: &mut Store,
    form: &linux_hosts::Form,
    actor: &str,
) -> Result<Value, Error> {
    let id = form.batch_id.as_str();
    if !valid_id(id) {
        return Err("Choose a recorded DNF batch.".into());
    }
    if form.batch_state == "cancelled" {
        cancellation::run(store, id, actor)?;
        return Ok(json!({"redirect":format!("{}?dnf_batch={id}", linux_hosts::PATH)}));
    }
    let pause = match form.batch_state.as_str() {
        "paused" => true,
        "active" => false,
        _ => return Err("Choose whether to pause, resume, or cancel this DNF batch.".into()),
    };
    let event = || -> Result<String, Error> {
        Ok(json!({"batch":id,"paused":pause,"order":order()?}).to_string())
    };
    let audit = crate::auth::random_hex::<16>()?;
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let read = ReadConnection::Sqlite(&tx);
            if change_needed(&read, id, pause, "")? {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                    rusqlite::params![audit, CONTROL, actor, worker::now(), event()?],
                )?;
            }
            tx.commit()?;
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            if change_needed(
                &ReadConnection::borrowed_generic(&mut tx),
                id,
                pause,
                " FOR UPDATE",
            )? {
                tx.execute(
                    "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&audit, &CONTROL, &actor, &worker::now(), &event()?],
                )?;
            }
            tx.commit()?;
        }
    }
    Ok(json!({"redirect":format!("{}?dnf_batch={id}", linux_hosts::PATH)}))
}

fn change_needed(
    db: &ReadConnection<'_>,
    id: &str,
    pause: bool,
    lock: &str,
) -> Result<bool, Error> {
    if batch(db, id, lock)?.is_none() {
        return Err("Choose a recorded DNF batch.".into());
    }
    let state = control_state(db, id)?;
    if state["cancelled"] == true {
        return Err(
            "This DNF batch was cancelled. Review and approve a new batch to continue.".into(),
        );
    }
    Ok((state["paused"] == true) != pause)
}

#[test]
fn holds_slots_until_install_finishes_or_uncertainty_is_resolved() {
    let sqlite = rusqlite::Connection::open_in_memory().unwrap();
    sqlite
        .execute_batch(include_str!("../../../../schema.sql"))
        .unwrap();
    let db = ReadConnection::Sqlite(&sqlite);
    let insert = |id, kind, event: Value| {
        sqlite.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data) VALUES (?1,?2,'test',1,?3)",
            rusqlite::params![id, kind, event.to_string()],
        ).unwrap();
    };
    insert("batch", BATCH, json!({"parallel":1}));
    insert("older", BATCH, json!({}));
    insert(
        "start",
        STARTED,
        json!({"batch":"batch","execution":"first"}),
    );
    insert(
        "other",
        STARTED,
        json!({"batch":"older","execution":"different"}),
    );
    let full = || {
        matches!(
            dispatch_gate(&db, &json!("batch"), "").unwrap(),
            DispatchGate::Waiting
        )
    };
    assert_eq!(in_flight(&db, "batch").unwrap(), 1);
    assert!(full());
    assert!(matches!(
        dispatch_gate(&db, &json!("older"), "").unwrap(),
        DispatchGate::Ready
    ));
    insert(
        "result",
        RESULT,
        json!({"batch":"batch","execution":"first","outcome":"unknown"}),
    );
    insert(
        "attempt",
        VERIFY,
        json!({"batch":"batch","execution":"first","outcome":"unverified"}),
    );
    assert!(full());
    insert(
        "resolved",
        VERIFY,
        json!({"batch":"batch","execution":"first","outcome":"verified"}),
    );
    assert!(!full());
    insert(
        "later",
        STARTED,
        json!({"batch":"batch","execution":"second"}),
    );
    assert!(full());
    insert(
        "installed",
        RESULT,
        json!({"batch":"batch","execution":"second","outcome":"installed"}),
    );
    assert_eq!(in_flight(&db, "batch").unwrap(), 0);
    assert!(!full());
}
