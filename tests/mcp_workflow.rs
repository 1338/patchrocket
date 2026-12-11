use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn run_cli(directory: &Path, args: &[&str], input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_patchrocket"))
        .current_dir(directory)
        .env("APP_SECRET", "isolated-mcp-fixture")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn mcp(directory: &Path, write: bool, calls: &[(&str, Value)]) -> Vec<Value> {
    let mut messages = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    ];
    messages.extend(calls.iter().enumerate().map(|(index, (name, arguments))|
        json!({"jsonrpc":"2.0","id":index+3,"method":"tools/call","params":{"name":name,"arguments":arguments}})));
    let input = messages
        .iter()
        .map(|message| format!("{message}\n"))
        .collect::<String>();
    let mut command = vec!["mcp", "inventory.db"];
    if write {
        command.push("--write");
    }
    let output = run_cli(directory, &command, &input);
    let replies: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), messages.len() - 1);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "PatchRocket");
    replies
}

#[test]
fn registry_configuration_records_the_mcp_actor_without_the_reference() {
    let scratch = tempfile::tempdir().unwrap();
    let directory = scratch.path();
    run_cli(directory, &["bootstrap", "inventory.db"], "");
    let settings = json!({"host":"registry.example.invalid","credential":"fixture:registry-pull"});
    let replies = mcp(
        directory,
        true,
        &[
            ("registry_configure", settings.clone()),
            ("registry_configure", settings),
        ],
    );
    for reply in &replies[2..] {
        assert_eq!(
            reply["result"]["structuredContent"]["status"], "saved",
            "{reply}"
        );
    }
    let db = rusqlite::Connection::open(directory.join("inventory.db")).unwrap();
    let (count, actor, data): (i64, String, String) = db
        .query_row(
            "SELECT count(*), min(actor), min(data) FROM operational_audit
         WHERE kind='registry_host_credential_changed'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(actor, "local-mcp-operator");
    assert_eq!(
        serde_json::from_str::<Value>(&data).unwrap(),
        json!({"host":"registry.example.invalid","action":"saved"})
    );
}

#[test]
fn rust_stdio_shares_inventory_checks_and_remediation_with_the_worker() {
    let scratch = tempfile::tempdir().unwrap();
    let directory = scratch.path();
    let repository = directory.join("checkout");
    std::fs::create_dir(&repository).unwrap();
    std::fs::write(
        repository.join("composer.json"),
        r#"{"require":{"fixture/module":"1.0.0"}}"#,
    )
    .unwrap();
    for args in [
        &["init", "-q"][..],
        &["add", "composer.json"],
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Fixture",
        ],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&repository)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let output = Command::new("git")
        .current_dir(&repository)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let revision = String::from_utf8(output.stdout).unwrap();
    let revision = revision.trim();

    run_cli(directory, &["bootstrap", "inventory.db"], "");
    let db = rusqlite::Connection::open(directory.join("inventory.db")).unwrap();
    let asset = "a".repeat(64);
    let finding = "b".repeat(64);
    db.execute(
        "INSERT INTO assets VALUES (?1,'repository','checkout','2026-01-01',?2)",
        [
            &asset,
            &json!({"path":repository,"revision":revision}).to_string(),
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO findings VALUES (?1,?2,'Synthetic fixture','2026-01-01',1,?3)",
        [
            &finding,
            &asset,
            &json!({"advisory":"PR-MCP-FIXTURE","package":"fixture/module","version":"1.0.0",
            "fixed":"1.0.1","severity":"HIGH","type":"composer","target":"composer.lock"})
            .to_string(),
        ],
    )
    .unwrap();

    let readonly = mcp(
        directory,
        false,
        &[
            ("findings_list", json!({"severity":"HIGH"})),
            ("patch_prepare", json!({"finding_id":finding})),
        ],
    );
    assert_eq!(
        readonly[2]["result"]["structuredContent"]["findings"][0]["finding_id"],
        finding
    );
    assert_eq!(readonly[3]["error"]["code"], -32602);
    assert!(
        readonly[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| tool["name"] != "patch_prepare")
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM changes", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );

    let settings = json!({"name":"Fixture SCM","target":repository});
    let setup = mcp(
        directory,
        true,
        &[
            (
                "connection_save",
                json!({"kind":"repository","settings":settings}),
            ),
            (
                "connection_test",
                json!({"kind":"repository","target":repository}),
            ),
        ],
    );
    assert_eq!(setup[2]["result"]["isError"], true);
    let check = setup[3]["result"]["structuredContent"]["check_id"]
        .as_str()
        .expect("queued check");
    run_cli(directory, &["worker", "inventory.db"], "");

    let writes = mcp(
        directory,
        true,
        &[
            ("connection_check", json!({"check_id":check})),
            (
                "connection_save",
                json!({"kind":"repository","check_id":check,"settings":settings}),
            ),
            ("patch_prepare", json!({"finding_id":finding})),
            ("patch_prepare", json!({"finding_id":finding})),
            ("remediations_list", json!({"finding_id":finding})),
        ],
    );
    assert_eq!(
        writes[2]["result"]["structuredContent"]["revision"],
        revision
    );
    assert_eq!(
        writes[3]["result"]["structuredContent"]["name"],
        "Fixture SCM"
    );
    assert!(
        writes[3]["result"]["structuredContent"]
            .get("credential")
            .is_none()
    );
    let change = &writes[4]["result"]["structuredContent"];
    assert_eq!(change["status"], "queued", "{change}");
    assert_eq!(change["strategy"], "composer");
    assert_eq!(change, &writes[5]["result"]["structuredContent"]);
    let listed = writes[6]["result"]["structuredContent"]["remediations"]
        .as_array()
        .unwrap();
    assert_eq!(listed.len(), 1);
    for field in ["change_id", "finding_id", "strategy", "status"] {
        assert_eq!(listed[0][field], change[field]);
    }

    let id = change["change_id"].as_str().unwrap();
    let review = mcp(
        directory,
        true,
        &[
            ("remediation_get", json!({"change_id":id})),
            ("remediation_approve", json!({"change_id":id})),
            (
                "remediation_approve",
                json!({"change_id":id,"confirm":false}),
            ),
            (
                "remediation_approve",
                json!({"change_id":id,"confirm":true}),
            ),
            (
                "deployment_observe",
                json!({"change_id":id,"container":"fixture"}),
            ),
        ],
    );
    assert_eq!(
        review[2]["result"]["structuredContent"]["timeline"][0]["to"],
        "queued"
    );
    assert_eq!(review[3]["error"]["code"], -32602);
    assert!(
        review[4]["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("explicit operator authorization")
    );
    assert!(
        review[5]["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("pass verification")
    );
    assert_eq!(review[6]["result"]["isError"], true);
    assert_eq!(
        db.query_row("SELECT status FROM changes WHERE id=?1", [id], |row| row
            .get::<_, String>(
            0
        ))
        .unwrap(),
        "queued"
    );
}
