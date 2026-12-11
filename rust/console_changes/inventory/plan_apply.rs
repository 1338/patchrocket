use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use super::*;
use crate::{auth::plan_review, database::read::Connection};

pub(super) const STARTED: &str = "infrastructure_plan_apply_started";

pub(super) struct Inputs<'a> {
    pub repository: &'a str,
    pub checkout: &'a str,
    pub binary: &'a str,
    pub target: &'a str,
    pub run: &'a str,
    pub engine: &'a str,
    pub rollback_of: &'a str,
}

pub(super) fn run(store: &mut Store, inputs: Inputs<'_>) -> Result<Value, Error> {
    let Inputs {
        repository,
        checkout,
        binary,
        target,
        run,
        engine,
        rollback_of,
    } = inputs;
    if !server::asset_id(repository)
        || !crate::auth::plan_review::valid_target(run)
        || !crate::auth::plan_review::valid_target(target)
    {
        return Err("Supply an infrastructure repository ID, pipeline target, and repository-unique run ID.".into());
    }
    if !rollback_of.is_empty() {
        validate_rollback(store, repository, target, rollback_of)?;
    }
    let engine = match engine {
        "" | "tofu" => "tofu",
        "terraform" => "terraform",
        _ => return Err("Choose tofu or terraform for the apply engine.".into()),
    };
    let checkout = Path::new(checkout).canonicalize()?;
    let scope = store
        .read()
        .one(
            "SELECT COALESCE(json_extract(data, '$.subdirectory'), '') FROM assets
         WHERE id=? AND kind='repository' AND json_extract(data, '$.role')='infrastructure'",
            &[&repository],
            |row| row.get::<_, String>(0),
        )?
        .ok_or("Choose a recorded infrastructure repository.")?;
    let git_prefix = crate::worker::git_bytes(&checkout, &["rev-parse", "--show-prefix"], 4096)?;
    let prefix = std::str::from_utf8(&git_prefix)?
        .trim_end_matches(['\n', '\r'])
        .trim_end_matches('/');
    if prefix != scope {
        return Err("Run apply from the registered repository scope.".into());
    }
    let git_head =
        crate::worker::git_bytes(&checkout, &["rev-parse", "--verify", "HEAD^{commit}"], 4096)?;
    let revision = std::str::from_utf8(&git_head)?.trim();
    let mut snapshot = tempfile::NamedTempFile::new()?;
    snapshot.write_all(&read_plan_json(binary)?)?;
    let snapshot = snapshot.into_temp_path();
    let binary = snapshot
        .to_str()
        .ok_or("The saved plan snapshot path is not representable.")?;
    let mut show = engine_command(engine, &checkout);
    let rendered = crate::preparation::run(
        show.args(["show", "-json", binary]),
        Duration::from_secs(60),
    )
    .map_err(|_| "Could not read the saved plan through the selected engine.")?;
    let mut json = tempfile::NamedTempFile::new()?;
    json.write_all(&rendered)?;
    let json = json.into_temp_path();
    let plan_json = json
        .to_str()
        .ok_or("The plan JSON snapshot path is not representable.")?;
    let gate = check_plan_gate(
        store,
        repository,
        revision,
        plan_json,
        Some((binary, target)),
    )?;
    let authorization = gate["audit_id"]
        .as_str()
        .ok_or("The authorization has no audit ID.")?;
    let apply_report = plan_apply_event_id("infrastructure_plan_apply", repository, run);
    let mut start_data = json!({"repository":repository,"revision":revision,"target":target,"run":run,
        "engine":engine,"authorization":authorization,"apply_report":apply_report});
    if !rollback_of.is_empty() {
        start_data["rollback_of"] = json!(rollback_of);
    }
    let start = reserve_run(
        store,
        repository,
        run,
        &apply_report,
        authorization,
        revision,
        &start_data.to_string(),
    )?;
    let status = engine_command(engine, &checkout)
        .args(["apply", "-input=false", "-no-color", binary])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let failure = match status {
        Ok(status) if status.success() => None,
        Ok(status) => Some(status.code().map_or_else(
            || "The apply engine terminated without an exit code.".to_owned(),
            |code| format!("The apply engine exited with code {code}."),
        )),
        Err(error) => Some(
            match error.kind() {
                std::io::ErrorKind::NotFound => "The apply engine executable could not be found.",
                std::io::ErrorKind::PermissionDenied => {
                    "Permission denied when starting the apply engine."
                }
                _ => "The apply engine could not be started.",
            }
            .to_owned(),
        ),
    };
    let outcome = if failure.is_none() {
        "succeeded"
    } else {
        "failed"
    };
    let report = record_plan_apply(store, authorization, plan_json, run, outcome, failure.as_deref()).map_err(|error| {
        format!("The engine returned {outcome}, but the apply report could not be saved. Apply start audit ID {start}. {error}")
    })?;
    if let Some(failure) = failure {
        return Err(format!(
            "The saved plan apply failed. {failure} Apply audit ID {}.",
            report["audit_id"].as_str().unwrap_or_default()
        )
        .into());
    }
    Ok(json!({"started_audit_id":start,"result":report}))
}

fn engine_command(engine: &str, checkout: &Path) -> Command {
    let mut command = Command::new(engine);
    command
        .current_dir(checkout)
        .env_remove("TF_CLI_ARGS")
        .env_remove("TF_CLI_ARGS_show")
        .env_remove("TF_CLI_ARGS_apply");
    command
}

fn reserve_run(
    store: &mut Store,
    repository: &str,
    run: &str,
    report: &str,
    authorization: &str,
    revision: &str,
    data: &str,
) -> Result<String, Error> {
    let started = plan_apply_event_id(STARTED, repository, run);
    let inserted = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            confirm_start(
                &Connection::Sqlite(&tx),
                repository,
                revision,
                authorization,
                "",
            )?;
            let inserted = tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             SELECT ?1,'infrastructure_plan_apply_started','Local CLI',?2,?3
             WHERE NOT EXISTS (SELECT 1 FROM operational_audit WHERE id=?4) ON CONFLICT(id) DO NOTHING",
            rusqlite::params![started,worker::now(),data,report],
            )? > 0;
            tx.commit()?;
            inserted
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            plan_review::lock_apply_scope(&mut tx, repository)?;
            confirm_start(
                &Connection::borrowed_generic(&mut tx),
                repository,
                revision,
                authorization,
                " FOR SHARE",
            )?;
            let inserted = tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             SELECT $1,'infrastructure_plan_apply_started','Local CLI',$2,$3
             WHERE NOT EXISTS (SELECT 1 FROM operational_audit WHERE id=$4) ON CONFLICT(id) DO NOTHING",
            &[&started,&worker::now(),&data,&report],
            )? > 0;
            tx.commit()?;
            inserted
        }
    };
    if !inserted {
        return Err("This pipeline run already started or has an apply report. Review its audit history before retrying.".into());
    }
    Ok(started)
}

fn confirm_start(
    db: &Connection<'_>,
    repository: &str,
    revision: &str,
    authorization: &str,
    lock_clause: &str,
) -> Result<(), Error> {
    if plan_review::existing_revocation(db, authorization)?.is_some() {
        return Err(
            "The infrastructure apply authorization was revoked before the run started.".into(),
        );
    }
    if db
        .one(
            &format!(
                "SELECT id FROM assets WHERE id=? AND kind='repository'
         AND json_extract(data, '$.role')='infrastructure'
         AND json_extract(data, '$.infra_report.revision')=?{lock_clause}"
            ),
            &[&repository, &revision],
            |row| row.get::<_, String>(0),
        )?
        .is_none()
    {
        return Err("The infrastructure scan changed before the run started.".into());
    }
    Ok(())
}

fn validate_rollback(
    store: &mut Store,
    repository: &str,
    target: &str,
    apply: &str,
) -> Result<(), Error> {
    if !server::asset_id(apply) {
        return Err("Supply a valid original apply audit ID for the rollback.".into());
    }
    if store
        .read()
        .one(
            "SELECT id FROM operational_audit WHERE id=? AND kind='infrastructure_plan_apply'
           AND json_extract(data, '$.repository')=? AND json_extract(data, '$.target')=?",
            &[&apply, &repository, &target],
            |row| row.get::<_, String>(0),
        )?
        .is_none()
    {
        return Err("Choose an original apply report for the same infrastructure repository and pipeline target.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(store: &mut Store, sql: &str) {
        match store {
            Store::Sqlite(db) => db.execute_batch(sql).unwrap(),
            Store::Postgres(db) => db.batch_execute(sql).unwrap(),
        }
    }

    fn assert_apply_start_gate(mut store: Store) {
        let repository = "a".repeat(64);
        let revision = "b".repeat(40);
        let authorization = "c".repeat(32);
        let mut plan = tempfile::NamedTempFile::new().unwrap();
        plan.write_all(b"{}").unwrap();
        let plan_path = plan.path().to_str().unwrap();
        let approved = json!({
            "repository":repository,"revision":revision,"digest":plan_json_digest(plan_path).unwrap(),
            "binary_digest":"d".repeat(64),"target":"lab/test","authorized_at_ms":1000,
        });
        let asset = json!({"role":"infrastructure","infra_report":{"revision":revision}});
        setup(&mut store, &format!(
            "INSERT INTO assets VALUES ('{repository}','repository','Fixture','2026-01-01','{asset}');
             INSERT INTO operational_audit VALUES ('{authorization}','infrastructure_plan_authorization','Fixture',1,'{approved}');"
        ));
        let report_for = |run| plan_apply_event_id("infrastructure_plan_apply", &repository, run);
        let start =
            json!({"repository":repository,"revision":revision,"authorization":authorization});
        let start = start.to_string();
        let err = reserve_run(
            &mut store,
            &repository,
            "stale",
            &report_for("stale"),
            &authorization,
            "other",
            &start,
        )
        .unwrap_err();
        assert!(err.to_string().contains("scan changed"));
        let started = reserve_run(
            &mut store,
            &repository,
            "started",
            &report_for("started"),
            &authorization,
            &revision,
            &start,
        )
        .unwrap();
        let mut revoked = approved;
        revoked["revoked_at_ms"] = json!(worker::now_millis());
        setup(
            &mut store,
            &format!(
                "INSERT INTO operational_audit VALUES ('revoke','infrastructure_plan_revoked','Fixture',2,'{revoked}');"
            ),
        );
        let err = reserve_run(
            &mut store,
            &repository,
            "revoked",
            &report_for("revoked"),
            &authorization,
            &revision,
            &start,
        )
        .unwrap_err();
        assert!(err.to_string().contains("revoked before the run started"));
        let count = store.read().one(
            "SELECT count(*) FROM operational_audit WHERE kind='infrastructure_plan_apply_started'",
            &[], |row| row.get::<_, i64>(0),
        ).unwrap();
        assert_eq!(count, Some(1));
        let result = record_plan_apply(
            &mut store,
            &authorization,
            plan_path,
            "started",
            "failed",
            Some("The apply engine exited with code 1."),
        )
        .unwrap();
        assert_eq!(result["apply"]["started"], started);
        let replay = record_plan_apply(
            &mut store,
            &authorization,
            plan_path,
            "started",
            "failed",
            None,
        )
        .unwrap();
        assert_eq!(replay["recorded"], false);
        assert_eq!(replay["audit_id"], result["audit_id"]);
        assert_eq!(
            replay["apply"]["engine_failure"],
            "The apply engine exited with code 1."
        );
        assert!(
            record_plan_apply(
                &mut store,
                &authorization,
                plan_path,
                "started",
                "succeeded",
                None
            )
            .is_err()
        );
    }

    #[test]
    fn sqlite_apply_start_checks_current_authorization() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../../schema.sql")).unwrap();
        assert_apply_start_gate(Store::Sqlite(db));
    }

    #[test]
    #[ignore = "requires PATCHROCKET_TEST_POSTGRES_DSN_FILE"]
    fn postgres_apply_start_checks_current_authorization() {
        let path = std::env::var("PATCHROCKET_TEST_POSTGRES_DSN_FILE").unwrap();
        let dsn = std::fs::read_to_string(path).unwrap();
        let mut db = crate::database::postgresql::connect(dsn.trim()).unwrap();
        db.batch_execute(
            &include_str!("../../schema.sql")
                .replace("CREATE TABLE", "CREATE TEMP TABLE")
                .replace(" INTEGER ", " BIGINT "),
        )
        .unwrap();
        assert_apply_start_gate(Store::Postgres(Box::new(db)));
    }
}
