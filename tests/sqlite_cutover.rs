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
