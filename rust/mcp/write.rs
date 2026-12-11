mod config;

use rusqlite::TransactionBehavior;

use super::*;
use crate::{
    approval,
    console_changes::{QueueOptions, Store, queue},
    database, deployment, independent, kubernetes, publication, release_poll, retry, worker,
};

const ACTOR: &str = "mcp";

#[derive(Clone, Copy)]
pub(super) enum Backend<'a> {
    Sqlite(&'a Path),
    Postgres(&'a str),
}

impl Backend<'_> {
    fn open(self) -> Result<Store, Failure> {
        match self {
            Self::Sqlite(path) => Ok(Store::Sqlite(database::open(path)?)),
            Self::Postgres(dsn) => {
                let mut db = database::postgresql::connect(dsn)?;
                db.batch_execute("SET lock_timeout='10s'; SET statement_timeout='30s'")?;
                Ok(Store::Postgres(Box::new(db)))
            }
        }
    }
}

pub(super) fn definitions() -> Vec<Value> {
    let identifier = |length| json!({"type":"string","minLength":length,"maxLength":length,"pattern":format!("^[a-f0-9]{{{length}}}$")});
    let text = |maximum| json!({"type":"string","minLength":1,"maxLength":maximum});
    let change = identifier(24);
    let connection = identifier(32);
    let confirm = json!({"type":"boolean","description":"Confirm only after explicit operator authorization."});
    let tool = |name, description, properties, required: &[&str], destructive| {
        let mut result = definition(name, description, properties, required);
        result["annotations"] = json!({"readOnlyHint":false,"destructiveHint":destructive});
        result
    };
    let mut tools = vec![
        tool(
            "connection_run",
            "Queue inventory discovery, a scan or delivery discovery for a saved connection.",
            json!({"connection_id":connection,"operation":{"type":"string","enum":["discover","scan","argo","delivery","docker"]}}),
            &["connection_id", "operation"],
            false,
        ),
        tool(
            "patch_prepare",
            "Queue a checked patch for a recorded finding.",
            json!({"finding_id":identifier(64),"base":text(101),"current":text(512),"fixed":text(512)}),
            &["finding_id"],
            false,
        ),
        tool(
            "remediation_retry",
            "Queue a retry using the remediation’s recorded source evidence.",
            json!({"change_id":change}),
            &["change_id"],
            false,
        ),
        tool(
            "remediation_verify",
            "Request independent verification for a candidate awaiting approval.",
            json!({"change_id":change}),
            &["change_id"],
            false,
        ),
        tool(
            "remediation_approve",
            "Approve a verified candidate subject to the repository approval policy.",
            json!({"change_id":change,"confirm":confirm}),
            &["change_id", "confirm"],
            true,
        ),
        tool(
            "pull_request_publish",
            "Publish a verified patch using the selected repository connection.",
            json!({"change_id":change,"connection_id":connection,"base":text(101)}),
            &["change_id", "connection_id", "base"],
            true,
        ),
        tool(
            "pull_request_check",
            "Check the selected provider for merge evidence.",
            json!({"change_id":change,"connection_id":connection}),
            &["change_id", "connection_id"],
            false,
        ),
        tool(
            "pull_request_merge",
            "Merge the recorded pull request after checking approval and evidence.",
            json!({"change_id":change,"connection_id":connection,"confirm":confirm}),
            &["change_id", "connection_id", "confirm"],
            true,
        ),
        tool(
            "deployment_tracking_check",
            "Poll the configured release tracker for observed rollout evidence.",
            json!({"change_id":change}),
            &["change_id"],
            false,
        ),
        tool(
            "deployment_tracking_schedule",
            "Enable or pause polling for the configured release tracker.",
            json!({"change_id":change,"enabled":{"type":"boolean"}}),
            &["change_id", "enabled"],
            false,
        ),
        tool(
            "deployment_verify",
            "Verify the observed Kubernetes deployment against the approved infrastructure change.",
            json!({"change_id":change,"connection_id":connection}),
            &["change_id", "connection_id"],
            false,
        ),
        tool(
            "deployment_stage",
            "Scan the rebuilt image and record its digest for the approved candidate. Set connection_id to queue on a saved Docker host.",
            json!({"change_id":change,"image":text(512),"connection_id":connection}),
            &["change_id", "image"],
            false,
        ),
        tool(
            "deployment_observe",
            "Check a running Docker container against the staged digest and health evidence. Set connection_id to queue on a saved Docker host.",
            json!({"change_id":change,"container":text(255),"connection_id":connection}),
            &["change_id", "container"],
            false,
        ),
        tool(
            "deployment_rollout",
            "Deploy a staged Docker replacement using the recorded digest and health checks. Set connection_id to queue on a saved Docker host.",
            json!({"change_id":change,"previous":text(255),"replacement":text(255),"confirm":confirm,"connection_id":connection}),
            &["change_id", "previous", "replacement", "confirm"],
            true,
        ),
        tool(
            "deployment_rollback",
            "Restore the recorded Docker predecessor after verifying its health. Set connection_id to queue on the saved Docker host.",
            json!({"change_id":change,"confirm":confirm,"connection_id":connection}),
            &["change_id", "confirm"],
            true,
        ),
    ];
    tools.extend(config::definitions());
    tools
}

pub(super) fn execute(
    read: &Connection<'_>,
    backend: Backend<'_>,
    name: &str,
    args: &Value,
) -> ToolResult {
    if matches!(
        name,
        "remediation_approve" | "pull_request_merge" | "deployment_rollout" | "deployment_rollback"
    ) && args["confirm"] != true
    {
        return Err(ToolError("Confirm the action after explicit operator authorization.").into());
    }
    let store = &mut backend.open()?;
    let id = arg(args, "change_id");
    let connection = arg(args, "connection_id");
    match name {
        "connection_run" => {
            let result = crate::console_changes::inventory::queue_connection(
                store,
                connection,
                arg(args, "operation"),
                crate::kubernetes::discovery::check::MCP_ACTOR,
            )
            .map_err(|_| {
                ToolError(
                    "The saved connection does not support this operation or could not queue it.",
                )
            })?;
            Ok(
                json!({"connection_id":connection,"queued":result["status"] != "pending","operation":result["operation"],"status":result["status"]}),
            )
        }
        "patch_prepare" => {
            let change = prepare(store, args).map_err(|_| {
                ToolError("The finding and options do not support native patch preparation.")
            })?;
            remediation(read, &change)
        }
        "remediation_retry" => {
            let change = match store {
                Store::Sqlite(db) => {
                    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let change = retry::enqueue(&tx, id, ACTOR)?;
                    tx.commit()?;
                    change
                }
                Store::Postgres(db) => {
                    let mut tx = db.transaction()?;
                    let change = retry::postgres::enqueue(&mut tx, id, ACTOR)?;
                    tx.commit()?;
                    change
                }
            }
            .ok_or(ToolError(
                "This remediation cannot be retried with its current source evidence.",
            ))?;
            remediation(read, &change)
        }
        "remediation_approve" => {
            let result = match store {
                Store::Sqlite(db) => approval::approve(
                    db.transaction_with_behavior(TransactionBehavior::Immediate)?,
                    id,
                    ACTOR,
                )?,
                Store::Postgres(db) => approval::approve_postgres(
                    db.build_transaction()
                        .isolation_level(postgres::IsolationLevel::Serializable)
                        .start()?,
                    id,
                    ACTOR,
                    None,
                )?,
            };
            match result {
                approval::Outcome::Approved { .. } => remediation(read, id),
                approval::Outcome::Missing => {
                    Err(ToolError("The remediation does not exist.").into())
                }
                approval::Outcome::Held(reason) => Err(ToolError(reason).into()),
            }
        }
        "remediation_verify" => verify(store, read, id),
        "pull_request_publish" => {
            let base = arg(args, "base");
            let url = match store {
                Store::Sqlite(db) => publication::publish(db, id, connection, base, ACTOR)?,
                Store::Postgres(db) => {
                    publication::postgres::publish(db, id, connection, base, ACTOR)?
                }
            };
            Ok(url.response())
        }
        "pull_request_check" | "pull_request_merge" => {
            let check = name == "pull_request_check";
            match store {
                Store::Sqlite(db) => publication::merge(db, id, connection, check, ACTOR)?,
                Store::Postgres(db) => {
                    publication::postgres::merge(db, id, connection, check, ACTOR)?
                }
            }
            let mut result = remediation(read, id)?;
            if check {
                let worker = publication::placed::view(read, id, publication::placed::CHECK_KIND)?;
                if worker.is_object() {
                    result["worker_merge_check"] = worker;
                }
            }
            Ok(result)
        }
        "deployment_tracking_check" => {
            let result = match store {
                Store::Sqlite(db) => release_poll::check(db, id, false)?,
                Store::Postgres(db) => release_poll::postgres::check(db, id, false)?,
            };
            Ok(json!({"tracking":result}))
        }
        "deployment_tracking_schedule" => tracking_schedule(store, id, args["enabled"] == true),
        "deployment_verify" => {
            let outcome = match store {
                Store::Sqlite(db) => kubernetes::verify_iac_as(db, id, connection, ACTOR)?,
                Store::Postgres(db) => kubernetes::postgres::verify(db, id, connection, ACTOR)?,
            };
            Ok(
                json!({"runtime_verified":outcome == kubernetes::Outcome::Verified,"outcome":outcome}),
            )
        }
        "deployment_stage"
        | "deployment_observe"
        | "deployment_rollout"
        | "deployment_rollback" => docker_action(store, id, name, args),
        _ => config::execute(read, store, name, args),
    }
}

fn prepare(store: &mut Store, args: &Value) -> Result<String, Failure> {
    let current = arg(args, "current");
    let fixed = arg(args, "fixed");
    let base = args["base"].as_str().unwrap_or("main");
    let strategy = match (current.is_empty(), fixed.is_empty()) {
        (true, true) => "",
        (true, false) => "iac-image",
        (false, false) => "docker-base",
        (false, true) => {
            return Err(ToolError("A Docker base update requires both image references.").into());
        }
    };
    queue(
        store,
        arg(args, "finding_id"),
        &QueueOptions {
            strategy: strategy.into(),
            current: current.into(),
            fixed: fixed.into(),
            branch: base.into(),
            ..Default::default()
        },
        None,
        ACTOR,
    )
}

fn verify(store: &mut Store, read: &Connection<'_>, id: &str) -> ToolResult {
    let status = match store {
        Store::Sqlite(db) => {
            let patch: Option<String> = read
                .one(
                    "SELECT json_extract(data, '$.patch_sha256') FROM changes WHERE id=?",
                    &[&id],
                    |row| row.get::<_, Option<String>>(0),
                )?
                .flatten();
            let patch = patch.ok_or(ToolError("No verified patch is available."))?;
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut placement = json!({});
            let transport = independent::verification_placement(
                &Connection::Sqlite(&tx),
                id,
                &mut placement,
                false,
            )?;
            if placement["placement_conflict"] == true {
                return Err(ToolError(independent::WORKER_CHANGED).into());
            }
            if transport != "jobs" {
                independent::enqueue_sqlite(&tx, id, &patch, ACTOR)?;
                tx.commit()?;
                return Ok(json!({"change_id":id,"independent_verification":"queued"}));
            }
            tx.commit()?;
            match independent::verify(
                db,
                id,
                &patch,
                independent::VerificationAudit {
                    actor: ACTOR,
                    job: None,
                },
            )? {
                independent::Outcome::Passed => "passed",
                independent::Outcome::Unavailable(reason)
                | independent::Outcome::Rejected(reason) => return Err(ToolError(reason).into()),
                _ => {
                    return Err(ToolError(
                        "Independent verification did not pass. Review the change timeline.",
                    )
                    .into());
                }
            }
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            if !independent::postgres::enqueue(&mut tx, id, ACTOR)? {
                return Err(ToolError("Choose a supported candidate awaiting approval.").into());
            }
            tx.commit()?;
            "queued"
        }
    };
    Ok(json!({"change_id":id,"independent_verification":status}))
}

fn tracking_schedule(store: &mut Store, id: &str, enabled: bool) -> ToolResult {
    let at = if enabled { worker::now() } else { 0 };
    let saved = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let saved = release_poll::set_schedule(&tx, id, at, ACTOR)?;
            tx.commit()?;
            saved
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let saved = release_poll::postgres::set_schedule(&mut tx, id, at, ACTOR)?;
            tx.commit()?;
            saved
        }
    };
    if !saved {
        return Err(
            ToolError("The tracker is unavailable, closed, or already being checked.").into(),
        );
    }
    Ok(json!({"change_id":id,"polling_enabled":enabled}))
}

fn docker_action(store: &mut Store, id: &str, name: &str, args: &Value) -> ToolResult {
    use deployment::{
        Outcome, StageOutcome,
        rollout::{self, ResultState},
    };
    let connection = arg(args, "connection_id");
    if name == "deployment_rollout" && !connection.is_empty() {
        use crate::rollout_schedule::{Mutation, placed};
        let request = placed::Request::immediate(
            id,
            connection,
            [arg(args, "previous"), arg(args, "replacement")],
            ACTOR,
        );
        let outcome = match store {
            Store::Sqlite(db) => placed::enqueue_sqlite(db, &request)?,
            Store::Postgres(db) => placed::enqueue_postgres(db, &request)?,
        };
        return match outcome {
            Mutation::TargetCheckQueued { job } => {
                Ok(json!({"change_id":id,"status":"target_check_queued","job":job}))
            }
            Mutation::Held { reason } => Err(ToolError(reason).into()),
            _ => Err(ToolError("The Docker rollout was not queued.").into()),
        };
    }
    if !connection.is_empty() {
        let queued = match (name, store) {
            ("deployment_stage", Store::Sqlite(db)) => deployment::placed_staging::enqueue_sqlite(
                db,
                id,
                connection,
                arg(args, "image"),
                &crate::auth::docker_access::Request::local(ACTOR),
            )?,
            ("deployment_stage", Store::Postgres(db)) => {
                deployment::placed_staging::enqueue_postgres(
                    db,
                    id,
                    connection,
                    arg(args, "image"),
                    &crate::auth::docker_access::Request::local(ACTOR),
                )?
            }
            ("deployment_observe", Store::Sqlite(db)) => {
                deployment::placed_observation::enqueue_sqlite(
                    db,
                    id,
                    connection,
                    arg(args, "container"),
                    &crate::auth::docker_access::Request::local(ACTOR),
                )?
            }
            ("deployment_observe", Store::Postgres(db)) => {
                deployment::placed_observation::enqueue_postgres(
                    db,
                    id,
                    connection,
                    arg(args, "container"),
                    &crate::auth::docker_access::Request::local(ACTOR),
                )?
            }
            ("deployment_rollback", Store::Sqlite(db)) => {
                deployment::placed_rollback::enqueue_sqlite(db, id, connection, ACTOR)?
            }
            ("deployment_rollback", Store::Postgres(db)) => {
                deployment::placed_rollback::enqueue_postgres(db, id, connection, ACTOR)?
            }
            _ => return Err(ToolError("This Docker action does not accept a saved host.").into()),
        };
        let job = queued.map_err(ToolError)?;
        return Ok(json!({"change_id":id,"status":"queued","job":job}));
    }
    match name {
        "deployment_stage" => {
            let image = arg(args, "image");
            let result = match store {
                Store::Sqlite(db) => deployment::stage(db, id, image)?,
                Store::Postgres(db) => deployment::postgres::stage(db, id, image)?,
            };
            match result {
                StageOutcome::Staged { image } => Ok(json!({"change_id":id,"staged_image":image})),
                StageOutcome::Held { reason } => Err(ToolError(reason).into()),
                StageOutcome::Missing => Err(ToolError("The remediation does not exist.").into()),
            }
        }
        "deployment_observe" => {
            let container = arg(args, "container");
            let result = match store {
                Store::Sqlite(db) => deployment::observe(db, id, container)?,
                Store::Postgres(db) => deployment::postgres::observe(db, id, container)?,
            };
            match result {
                Outcome::Verified => Ok(json!({"change_id":id,"runtime_verified":true})),
                Outcome::Unmatched => Ok(json!({"change_id":id,"runtime_verified":false})),
                Outcome::Held { reason } | Outcome::InspectionFailed { reason } => {
                    Err(ToolError(reason).into())
                }
                Outcome::Missing => Err(ToolError("The remediation does not exist.").into()),
            }
        }
        "deployment_rollout" | "deployment_rollback" => {
            let previous = arg(args, "previous");
            let replacement = arg(args, "replacement");
            let rollback = name == "deployment_rollback";
            let result = match (store, rollback) {
                (Store::Sqlite(db), false) => rollout::deploy(db, id, previous, replacement)?,
                (Store::Postgres(db), false) => rollout::postgres::deploy(
                    db,
                    id,
                    [previous, replacement],
                    None,
                    |_| true,
                    |_| Ok(true),
                )?,
                (Store::Sqlite(db), true) => rollout::rollback_as(db, id, ACTOR)?,
                (Store::Postgres(db), true) => rollout::postgres::rollback_as(db, id, ACTOR)?,
            };
            match result {
                ResultState::Deployed => Ok(json!({"change_id":id,"runtime_verified":true})),
                ResultState::RolledBack => Ok(json!({"change_id":id,"rollback_verified":true})),
                ResultState::Held { reason } => Err(ToolError(reason).into()),
                ResultState::Missing => Err(ToolError("The remediation does not exist.").into()),
            }
        }
        _ => Err(ToolError("Unknown tool.").into()),
    }
}
