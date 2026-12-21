use super::*;
use rusqlite::{Connection, params};

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("../schema.sql")).unwrap();
    db.execute_batch(crate::queue::SCHEMA).unwrap();
    db.execute(
        "INSERT INTO assets VALUES ('repo','repository','App','2026',?1)",
        [json!({"path":"/fixture","revision":"a".repeat(40)}).to_string()],
    )
    .unwrap();
    for (id, fixed) in [("A", "1.1.0"), ("B", "1.2.0"), ("C", "1.2.1")] {
        let data = json!({"type":"gomod","package":"example.org/db","version":"v1.0.0","advisory":id,"fixed":fixed,"target":if id=="C"{"other/go.mod"}else{"go.mod"}});
        db.execute(
            "INSERT INTO findings VALUES (?1,'repo','Trivy','2026',1,?2)",
            params![id, data.to_string()],
        )
        .unwrap();
    }
    db
}

fn run(db: &mut Connection, value: Value) -> Result<Value> {
    sqlite(db, &serde_json::from_value(value)?, "tester")
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn shared_plan_is_idempotent_scoped_and_rejects_stale_review() {
    let mut db = fixture();
    let mut input = json!({"action":"preview","mode":"dependency","repositories":["repo","repo"],"package":"example.org/db"});
    let planned = run(&mut db, input.clone()).unwrap();
    assert_eq!(planned["members"].as_array().unwrap().len(), 1);
    let plan = &planned["members"][0]["plan"];
    assert_eq!(plan["fixed"], "1.2.0");
    assert_eq!(plan["advisories"], json!(["A", "B"]));
    assert_eq!(count(&db, "SELECT count(*) FROM rust_jobs"), 0);
    input["action"] = json!("create");
    input["review"] = planned["review"].clone();
    db.execute("UPDATE findings SET active=0 WHERE id='B'", [])
        .unwrap();
    assert!(run(&mut db, input.clone()).is_err());
    assert_eq!(count(&db, "SELECT count(*) FROM changes"), 0);
    db.execute("UPDATE findings SET active=1 WHERE id='B'", [])
        .unwrap();
    let campaign = run(&mut db, input.clone()).unwrap();
    assert_eq!(campaign, run(&mut db, input).unwrap());
    let tx = db.transaction().unwrap();
    assert_eq!(
        preparation::enqueue(&tx, "B", "other").unwrap().unwrap(),
        campaign["members"][0]["change"]
    );
    tx.commit().unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM rust_jobs"), 1);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM operational_audit WHERE kind='fleet_campaign'"
        ),
        1
    );
    db.execute("UPDATE changes SET status='failed'", [])
        .unwrap();
    let retry = json!({"action":"retry","id":campaign["id"]});
    let retried = run(&mut db, retry.clone()).unwrap();
    assert_ne!(
        retried["members"][0]["change"],
        campaign["members"][0]["change"]
    );
    assert_eq!(
        retried["history"][1]["changes"][0],
        campaign["members"][0]["change"]
    );
    assert!(run(&mut db, retry).is_err());
    assert_eq!(count(&db, "SELECT count(*) FROM rust_jobs"), 2);
}

#[test]
fn recurring_work_is_explicit_scoped_and_preparation_only() {
    let mut db = fixture();
    assert!(due(&Read::Sqlite(&db)).unwrap().is_none());
    let mut policy = json!({"action":"settings","settings":{"enabled":true,"package":"example.org/db","go_image":"golang:1.26","interval_hours":1}});
    assert!(run(&mut db, policy.clone()).is_err());
    policy["settings"]["repositories"] = json!(["repo"]);
    run(&mut db, policy).unwrap();
    assert!(due(&Read::Sqlite(&db)).unwrap().is_none());
    assert_eq!(
        preparation::worker_settings(&db).unwrap()["go_image"],
        "golang:1.26"
    );
    db.execute(
        "UPDATE operator_settings SET data=json_set(data,'$.next',0) WHERE id='fleet:settings'",
        [],
    )
    .unwrap();
    let request = due(&Read::Sqlite(&db)).unwrap().unwrap();
    let created = sqlite(&mut db, &request, "scheduler").unwrap();
    assert_eq!(created["members"][0]["status"], "queued");
    assert_eq!(created["actor"], "fleet-scheduler");
    assert!(sqlite(&mut db, &request, "scheduler").unwrap().is_null());
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM rust_jobs WHERE kind='prepare-dependency'"
        ),
        1
    );
}

fn staged(db: &Connection, id: &str, image: &str) {
    let data =
        json!({"candidate_image":image,"patch_sha256":"a".repeat(64),"revision":"b".repeat(40)});
    db.execute(
        "INSERT INTO changes VALUES (?1,'repo','A','monitoring','2026','gomod',?2)",
        params![id, data.to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO audit VALUES (?1,?2,'2026','transition','{\"to\":\"approved\"}')",
        params![format!("01{id}"), id],
    )
    .unwrap();
    let scan = json!({"label":"Rebuilt image scan","image":image,"passed":true});
    db.execute(
        "INSERT INTO audit VALUES (?1,?2,'2026','check',?3)",
        params![format!("02{id}"), id, scan.to_string()],
    )
    .unwrap();
}

#[test]
fn rollout_gates_on_healthy_replacement_at_the_reviewed_daemon_and_digest() {
    let mut db = fixture();
    let host = json!({"daemon_id":"daemon-1","context":"local"});
    db.execute(
        "INSERT INTO assets VALUES ('host','docker','Host','2026',?1)",
        [host.to_string()],
    )
    .unwrap();
    let placement = json!({"last_discovery":{"asset_id":"host"},"inventory_worker":"c".repeat(32)});
    db.execute(
        "INSERT INTO inventory_connections VALUES ('conn','docker','Target',?1)",
        [placement.to_string()],
    )
    .unwrap();
    let image = format!("sha256:{}", "d".repeat(64));
    let ids = ["a".repeat(24), "b".repeat(24)];
    let targets=ids.iter().enumerate().map(|(i,id)|{
        staged(&db,id,&image);
        json!({"change":id,"connection":"conn","previous":format!("old{i}"),"replacement":format!("new{i}")})
    }).collect::<Vec<_>>();
    let mut input = json!({"action":"preview","mode":"rollout","targets":targets});
    input["review"] = run(&mut db, input.clone()).unwrap()["review"].clone();
    input["action"] = json!("create");
    let created = run(&mut db, input).unwrap();
    let mut advance = json!({"action":"advance","id":created["id"],"review":created["review"]});
    let canary = run(&mut db, advance.clone()).unwrap();
    assert_eq!(canary["dispatched"], 1);
    assert_eq!(count(&db, "SELECT count(*) FROM rust_jobs"), 1);
    assert!(run(&mut db, advance.clone()).is_err());
    advance["review"] = canary["review"].clone();
    let id = &ids[0];
    db.execute("UPDATE changes SET status='deployed',data=json_set(data,'$.deployed_at','2026') WHERE id=?1",[id]).unwrap();
    let schedule = json!({"placement":{"connection":"conn"},"target":{"daemon_id":"daemon-1","replacement":"new0-id"}});
    db.execute(
        "INSERT INTO rollout_schedules VALUES (?1,0,0,'deployed',?2)",
        params![id, schedule.to_string()],
    )
    .unwrap();
    assert!(run(&mut db, advance.clone()).is_err());
    let mut evidence = json!({"label":"Running Docker image","health":"healthy","passed":true,"observed_image":image,"container_id":"new0-id","docker_daemon_id":"another-host"});
    db.execute(
        "INSERT INTO audit VALUES ('03',?1,'2026','check',?2)",
        params![id, evidence.to_string()],
    )
    .unwrap();
    assert!(run(&mut db, advance.clone()).is_err());
    evidence["docker_daemon_id"] = json!("daemon-1");
    db.execute(
        "INSERT INTO audit VALUES ('04',?1,'2026','check',?2)",
        params![id, evidence.to_string()],
    )
    .unwrap();
    let next = run(&mut db, advance).unwrap();
    assert_eq!(next["dispatched"], 2);
    assert_eq!(next["verified"], 1);
    assert_eq!(count(&db, "SELECT count(*) FROM rust_jobs"), 2);
}
