use std::{
    path::Path,
    process::{Command, Output},
};

use rusqlite::Connection;
use serde_json::Value;

fn cli(directory: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_patchrocket"))
        .current_dir(directory)
        .args(args)
        .output()
        .unwrap()
}

fn run(directory: &Path, args: &[&str]) {
    let output = cli(directory, args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn first_start_prints_setup_url_and_code_once() {
    let fixture = tempfile::tempdir().unwrap();
    let args = ["bootstrap", "--if-needed", "127.0.0.1:18089"];
    let output = cli(fixture.path(), &args);
    assert!(output.status.success());
    let output = String::from_utf8(output.stdout).unwrap();
    let mut lines = output.lines();
    assert_eq!(
        lines.next(),
        Some("Setup URL: http://127.0.0.1:18089/setup")
    );
    let code = lines
        .next()
        .unwrap()
        .strip_prefix("One-time administrator setup code: ")
        .unwrap();
    assert_eq!(code.len(), 40);
    assert!(code.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(lines.next().is_none());
    let repeated = cli(fixture.path(), &args);
    assert!(repeated.status.success());
    assert!(repeated.stdout.is_empty());
}

#[test]
fn custom_database_bootstrap_creates_and_preserves_credential_key() {
    let fixture = tempfile::tempdir().unwrap();
    let bootstrap = || {
        Command::new(env!("CARGO_BIN_EXE_patchrocket"))
            .current_dir(fixture.path())
            .env_remove("APP_SECRET")
            .args(["bootstrap", "inventory.db"])
            .output()
            .unwrap()
    };
    assert!(bootstrap().status.success());
    let key_path = fixture.path().join("var/app-secret");
    let original = std::fs::read_to_string(&key_path).unwrap();
    assert_eq!(original.trim().len(), 64);
    assert!(original.trim().bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(bootstrap().status.success());
    assert!(original == std::fs::read_to_string(&key_path).unwrap());
}

#[test]
fn sqlite_workers_with_separate_identity_files_keep_their_own_assignments() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path();
    let primary = ["worker", "inventory.db"];
    let additional = [
        "worker",
        "inventory.db",
        "--identity-file",
        "workers/additional-id",
    ];
    run(path, &primary);
    run(path, &additional);

    let primary_file = path.join("inventory.db.worker-id");
    let additional_file = path.join("workers/additional-id");
    let primary_id = std::fs::read_to_string(&primary_file).unwrap();
    let additional_id = std::fs::read_to_string(&additional_file).unwrap();
    assert_ne!(primary_id, additional_id);

    let db = Connection::open(path.join("inventory.db")).unwrap();
    let transport = format!("worker-installation:{}", additional_id.trim());
    db.execute(
        "INSERT INTO rust_jobs(queue_name,kind,payload,available_at)
         VALUES (?1,'fixture','{}',0)",
        [&transport],
    )
    .unwrap();
    let job = db.last_insert_rowid();

    let attempts = || {
        db.query_row("SELECT attempts FROM rust_jobs WHERE id=?1", [job], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    run(path, &primary);
    assert_eq!(attempts(), 0);
    run(path, &additional);
    assert_eq!(attempts(), 1);
    assert_eq!(std::fs::read_to_string(primary_file).unwrap(), primary_id);
    assert_eq!(
        std::fs::read_to_string(additional_file).unwrap(),
        additional_id
    );

    let invalid = cli(
        path,
        &["worker", "inventory.db", "--identity-file", "--watch"],
    );
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--identity-file PATH"));
}

#[test]
fn legacy_sqlite_cutover_preserves_evidence_and_dispatches_only_adopted_schedules() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path();
    let db = Connection::open(path.join("inventory.db")).unwrap();
    db.execute_batch(include_str!("../rust/schema.sql"))
        .unwrap();
    db.execute_batch(r#"
        UPDATE operator_settings SET data='{"initialized":true}' WHERE id='auth:bootstrap';
        INSERT INTO operator_settings VALUES ('auth:local:admin','{"username":"admin","role":"admin","version":"fixture"}');
        INSERT INTO assets VALUES ('legacy','repository','Existing source','before','{}'),
            ('native','image','Native image','before','{}'), ('unsupported','vm','Unsupported','before','{}');
        INSERT INTO changes VALUES ('old-change','legacy','old-finding','approved','before','composer','{"patch":"original"}');
        INSERT INTO scan_schedules VALUES
            ('legacy',1,9999999999,600,'{"job_id":11,"outcome":"passed"}'),
            ('native',9999999999,9999999999,900,'{"native":true,"job_id":42}'),
            ('unsupported',1,9999999999,1200,'{}');
        INSERT INTO inventory_connections VALUES
            ('cluster','cluster','Existing cluster','{"target":"fixture","namespace":"default","registries":"registry.example.test","interval":"10","next_at":"1","status":"running","token":"old"}'),
            ('invalid','cluster','Invalid cluster','{"target":"fixture","namespace":"default","interval":"10","next_at":"1"}');
        CREATE TABLE messenger_messages (id INTEGER PRIMARY KEY, body TEXT);
        INSERT INTO messenger_messages VALUES (11,'legacy payload');
    "#).unwrap();

    run(path, &["migrate", "inventory.db"]);
    let legacy: (i64, i64, i64, String) = db.query_row(
        "SELECT next_at,lease_until,interval_seconds,data FROM scan_schedules WHERE id='legacy'",
        [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).unwrap();
    assert_eq!((legacy.0, legacy.1, legacy.2), (1, 0, 600));
    let meta: Value = serde_json::from_str(&legacy.3).unwrap();
    assert_eq!(meta["native"], true);
    assert_eq!(meta["outcome"], "passed");
    assert!(meta.get("job_id").is_none());
    let cluster: String = db
        .query_row(
            "SELECT data FROM inventory_connections WHERE id='cluster'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let cluster: Value = serde_json::from_str(&cluster).unwrap();
    assert_eq!(cluster["native_scan_schedule"], true);
    assert_eq!(cluster["next_at"], 1);
    assert_eq!(cluster["interval"], 10);
    assert!(cluster["status"].is_null());
    assert!(cluster["token"].is_null());

    run(
        path,
        &["scan-schedule", "--sqlite", "inventory.db", "run-due"],
    );
    run(path, &["migrate", "inventory.db"]);
    run(
        path,
        &["scan-schedule", "--sqlite", "inventory.db", "run-due"],
    );
    let mut jobs = db.prepare("SELECT kind, coalesce(json_extract(payload,'$.id'),json_extract(payload,'$.connection_id')) FROM rust_jobs ORDER BY kind").unwrap();
    let jobs = jobs
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        jobs,
        [
            ("scan-asset".into(), "legacy".into()),
            ("scan-kubernetes-images".into(), "cluster".into())
        ]
    );
    assert_eq!(
        db.query_row(
            "SELECT json_extract(data,'$.job_id') FROM scan_schedules WHERE id='native'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        42
    );
    assert_eq!(
        db.query_row(
            "SELECT json_extract(data,'$.patch') FROM changes WHERE id='old-change'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "original"
    );
    assert_eq!(db.query_row("SELECT json_extract(data,'$.version') FROM operator_settings WHERE id='auth:local:admin'", [], |row| row.get::<_, String>(0)).unwrap(), "fixture");
    assert_eq!(
        db.query_row(
            "SELECT body FROM messenger_messages WHERE id=11",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "legacy payload"
    );
}

#[test]
fn cutover_does_not_create_a_database_or_initialize_an_administrator() {
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path();
    assert!(!cli(path, &["migrate", "inventory.db"]).status.success());
    assert!(!path.join("inventory.db").exists());

    let db = Connection::open(path.join("inventory.db")).unwrap();
    db.execute_batch(include_str!("../rust/schema.sql"))
        .unwrap();
    assert!(!cli(path, &["migrate", "inventory.db"]).status.success());
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name='rust_jobs'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn cli_worker_settings_validate_and_audit_the_dashboard_setting() {
    let fixture = tempfile::tempdir().unwrap();
    let dir = fixture.path();
    run(dir, &["bootstrap"]);
    let args = ["inventory", "worker-settings", "node:24", "resolver"];
    run(dir, &args);
    run(dir, &args);
    assert!(
        !cli(
            dir,
            &["inventory", "worker-settings", "node:24", "--invalid"]
        )
        .status
        .success()
    );
    let db = Connection::open(dir.join("var/patchrocket.db")).unwrap();
    let saved = patchrocket::preparation::worker_settings(&db).unwrap();
    assert_eq!(
        saved,
        serde_json::json!({"image":"node:24","network":"resolver"})
    );
    let count: i64 = db.query_row("SELECT count(*) FROM operational_audit WHERE kind='runtime_setting_saved' AND actor='Local CLI'",[],|row|row.get(0)).unwrap();
    assert_eq!(count, 1);
}
