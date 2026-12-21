mod fleet;
pub(crate) mod inventory;

use std::{io::Write, path::Path};

use postgres::{Client, IsolationLevel};
use rusqlite::{Connection, TransactionBehavior};

use crate::{
    approval::{self, Error},
    database,
    database::read::Connection as ReadConnection,
    deployment, docker_base, iac_preparation, independent, postgres_worker, preparation, read_api,
    retry, server, settings, worker,
};

const ACTOR: &str = "console";
const CHANGE_USAGE: &str = "usage: patchrocket change [--postgres DSN_FILE | --sqlite DATABASE_PATH] queue|retry|approve|patch|stage|observe|show ID [OPTIONS]. Docker stage and observe accept RESOURCE [--connection DOCKER_HOST_ID]";
const POLICY_USAGE: &str = "usage: patchrocket policy [--postgres DSN_FILE | --sqlite DATABASE_PATH] configure REPOSITORY_ID [--allow STRATEGY]... [--independent] [--require-plan-authorization | --allow-plan-review-only] | verify CHANGE_ID";

pub(crate) enum Store {
    Sqlite(Connection),
    Postgres(Box<Client>),
}

enum Action {
    Queue(QueueOptions),
    Retry,
    Approve,
    Patch,
    Stage(String, Option<String>),
    Observe(String, Option<String>),
    Show,
    Verify,
    Configure(String),
}

#[derive(Default)]
pub(crate) struct QueueOptions {
    pub(crate) strategy: String,
    pub(crate) repository: String,
    pub(crate) current: String,
    pub(crate) fixed: String,
    pub(crate) branch: String,
    pub(crate) context: String,
    pub(crate) overlay: bool,
}

pub fn sqlite(
    command: &str,
    action: &str,
    args: &[String],
    database: &Path,
    output: &mut impl Write,
) -> Result<(), Error> {
    if !matches!(command, "release" | "scan-schedule" | "fleet" | "inventory") {
        let (id, action) = parse(command, action, args)?;
        return execute(
            &mut Store::Sqlite(database::open(database)?),
            id,
            action,
            output,
        );
    }
    let mut store = Store::Sqlite(database::open(database)?);
    dispatch(&mut store, command, action, args, output)
}

pub fn postgres(
    command: &str,
    action: &str,
    args: &[String],
    dsn: &str,
    output: &mut impl Write,
) -> Result<(), Error> {
    let mut db = database::postgresql::connect(dsn)?;
    db.batch_execute("SET lock_timeout='10s'; SET statement_timeout='30s'")?;
    let mut store = Store::Postgres(Box::new(db));
    dispatch(&mut store, command, action, args, output)
}

fn dispatch(
    store: &mut Store,
    command: &str,
    action: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<(), Error> {
    match command {
        "inventory" => inventory::run(store, action, args, output),
        "fleet" => fleet::run(store, action, args, output),
        "release" => release(store, action, args, output),
        "scan-schedule" => scan_schedule(store, action, args, output),
        _ => {
            let (id, action) = parse(command, action, args)?;
            execute(store, id, action, output)
        }
    }
}

fn scan_schedule(
    store: &mut Store,
    action: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<(), Error> {
    use crate::asset_schedules;

    const USAGE: &str = "usage: patchrocket scan-schedule [--postgres DSN_FILE | --sqlite DATABASE_PATH] add ASSET_ID [--minutes N] | remove ASSET_ID | list [--page N] | run-due [--limit N]";

    fn number(flags: &[String], name: &str, default: i64, max: i64) -> Result<i64, Error> {
        let [value] = named_options(flags, [name], USAGE)?;
        if value.is_empty() {
            return Ok(default);
        }
        let value: i64 = value.parse().map_err(|_| USAGE)?;
        if !(1..=max).contains(&value) {
            return Err(USAGE.into());
        }
        Ok(value)
    }

    let result = match (action, args) {
        ("add", [id, flags @ ..]) if server::asset_id(id) => {
            let minutes = number(flags, "--minutes", 60, 43_200)?;
            if minutes < 5 {
                return Err("Choose an interval between 5 minutes and 30 days.".into());
            }
            update_scan_schedule(store, id, "save", minutes)?
        }
        ("remove", [id]) if server::asset_id(id) => update_scan_schedule(store, id, "remove", 0)?,
        ("list", flags) => {
            let page = number(flags, "--page", 1, 100_000)?;
            match store {
                Store::Sqlite(db) => asset_schedules::data(db, "", page)?,
                Store::Postgres(db) => asset_schedules::postgres::data(db, "", page)?,
            }
        }
        ("run-due", flags) => {
            let limit = Some(number(flags, "--limit", 5, 50)?);
            match store {
                Store::Sqlite(db) => worker::scan_schedules(db, limit)?,
                Store::Postgres(db) => postgres_worker::scan_schedules(db, limit)?,
            }
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(output, "{result}")?;
    Ok(())
}

fn update_scan_schedule(
    store: &mut Store,
    id: &str,
    action: &str,
    minutes: i64,
) -> Result<serde_json::Value, Error> {
    use crate::asset_schedules;

    let form = asset_schedules::Form {
        asset: id.into(),
        action: action.into(),
        minutes,
        _token: String::new(),
    };
    let changed = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let changed = asset_schedules::save_audited(&tx, &form, "Local CLI")?;
            tx.commit()?;
            changed
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let changed = asset_schedules::postgres::save(&mut tx, &form, "Local CLI")?;
            tx.commit()?;
            changed
        }
    };
    if !changed {
        return Err("Choose an eligible, idle asset scan schedule.".into());
    }
    Ok(
        serde_json::json!({"id": id, "status": if action == "save" { "scheduled" } else { "removed" }}),
    )
}

fn release(
    store: &mut Store,
    action: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<(), Error> {
    use crate::{deployment::rollout, kubernetes, publication, release_poll, rollout_schedule};

    const USAGE: &str = "usage: patchrocket release [--postgres DSN_FILE | --sqlite DATABASE_PATH] pr CHANGE_ID --connection ID --base BRANCH | track CHANGE_ID | track-due | manifest CHANGE_ID --manifest FILE --container NAME --image IMAGE | observe-kubernetes CHANGE_ID --connection ID --namespace NAME --deployment NAME --container NAME --image IMAGE | deploy CHANGE_ID PREVIOUS REPLACEMENT [--connection DOCKER_HOST_ID] | rollback CHANGE_ID [--connection DOCKER_HOST_ID] | schedule CHANGE_ID --previous NAME --replacement NAME --not-before TIMESTAMP [--canary CHANGE_ID] [--connection DOCKER_HOST_ID] | schedules | run-rollouts | cancel-rollout CHANGE_ID";
    let result = match (action, args) {
        ("pr", [id, flags @ ..]) => {
            let [connection, base] = required_options(flags, ["--connection", "--base"], USAGE)?;
            let url = match store {
                Store::Sqlite(db) => publication::publish(db, id, connection, base, "Local CLI")?,
                Store::Postgres(db) => {
                    publication::postgres::publish(db, id, connection, base, "Local CLI")?
                }
            };
            match url {
                publication::placed::Outcome::Published(url) => writeln!(output, "{url}")?,
                publication::placed::Outcome::Queued(job) => writeln!(
                    output,
                    "{}",
                    serde_json::json!({"status":"queued","job":job})
                )?,
            }
            return Ok(());
        }
        ("manifest", [id, flags @ ..]) => {
            let [source, container, image] =
                required_options(flags, ["--manifest", "--container", "--image"], USAGE)?;
            let source = Path::new(source);
            let manifest = match store {
                Store::Sqlite(db) => kubernetes::export_manifest(db, id, source, container, image)?,
                Store::Postgres(db) => {
                    kubernetes::postgres::export_manifest(db, id, source, container, image)?
                }
            };
            writeln!(output, "{manifest}")?;
            return Ok(());
        }
        ("observe-kubernetes", [id, flags @ ..]) => {
            let [connection, namespace, deployment, container, image] = required_options(
                flags,
                [
                    "--connection",
                    "--namespace",
                    "--deployment",
                    "--container",
                    "--image",
                ],
                USAGE,
            )?;
            let outcome = match store {
                Store::Sqlite(db) => kubernetes::verify_staged(
                    db, id, connection, namespace, deployment, container, image,
                )?,
                Store::Postgres(db) => kubernetes::postgres::verify_staged(
                    db,
                    id,
                    connection,
                    [namespace, deployment, container, image],
                )?,
            };
            serde_json::to_value(outcome)?
        }
        ("track", [id]) if !id.starts_with("--") => {
            let outcome = match store {
                Store::Sqlite(db) => release_poll::check(db, id, false)?,
                Store::Postgres(db) => release_poll::postgres::check(db, id, false)?,
            };
            serde_json::to_value(outcome)?
        }
        ("track-due", []) => {
            let ids = match store {
                Store::Sqlite(db) => release_poll::scheduled_ids(db, worker::now(), 5, true)?,
                Store::Postgres(db) => release_poll::postgres::due_ids(db, 5)?,
            };
            let mut results = std::collections::BTreeMap::new();
            for id in ids {
                let outcome = match store {
                    Store::Sqlite(db) => release_poll::check(db, &id, true)?,
                    Store::Postgres(db) => release_poll::postgres::check(db, &id, true)?,
                };
                results.insert(id, outcome);
            }
            serde_json::to_value(results)?
        }
        ("deploy", [id, previous, replacement]) => {
            let outcome = match store {
                Store::Sqlite(db) => rollout::deploy(db, id, previous, replacement)?,
                Store::Postgres(db) => rollout::postgres::deploy(
                    db,
                    id,
                    [previous, replacement],
                    None,
                    |_| true,
                    |_| Ok(true),
                )?,
            };
            serde_json::to_value(outcome)?
        }
        ("deploy", [id, previous, replacement, flags @ ..]) => {
            let [connection] = required_options(flags, ["--connection"], USAGE)?;
            let request = rollout_schedule::placed::Request::immediate(
                id,
                connection,
                [previous, replacement],
                "Local CLI",
            );
            let outcome = match store {
                Store::Sqlite(db) => rollout_schedule::placed::enqueue_sqlite(db, &request)?,
                Store::Postgres(db) => rollout_schedule::placed::enqueue_postgres(db, &request)?,
            };
            serde_json::to_value(outcome)?
        }
        ("rollback", [id]) => {
            let outcome = match store {
                Store::Sqlite(db) => rollout::rollback(db, id)?,
                Store::Postgres(db) => rollout::postgres::rollback(db, id)?,
            };
            serde_json::to_value(outcome)?
        }
        ("rollback", [id, flags @ ..]) => {
            let [connection] = required_options(flags, ["--connection"], USAGE)?;
            let result = match store {
                Store::Sqlite(db) => {
                    deployment::placed_rollback::enqueue_sqlite(db, id, connection, "Local CLI")?
                }
                Store::Postgres(db) => {
                    deployment::placed_rollback::enqueue_postgres(db, id, connection, "Local CLI")?
                }
            };
            match result {
                Ok(job) => serde_json::json!({"status":"rollback_queued","job":job}),
                Err(reason) => serde_json::json!({"status":"held","reason":reason}),
            }
        }
        ("schedule", [id, flags @ ..]) => {
            let [previous, replacement, timestamp, canary, connection] = named_options(
                flags,
                [
                    "--previous",
                    "--replacement",
                    "--not-before",
                    "--canary",
                    "--connection",
                ],
                USAGE,
            )?;
            if [previous, replacement, timestamp].contains(&"") {
                return Err(USAGE.into());
            }
            let at = match store {
                Store::Sqlite(db) => rollout_schedule::parse_timestamp(db, timestamp)?,
                Store::Postgres(db) => rollout_schedule::postgres::parse_timestamp(db, timestamp)?,
            }
            .ok_or("Supply an RFC 3339 rollout timestamp with a time zone.")?;
            let canary = (!canary.is_empty()).then_some(canary);
            let outcome = if connection.is_empty() {
                match store {
                    Store::Sqlite(db) => {
                        rollout_schedule::add(db, id, previous, replacement, at, canary)?
                    }
                    Store::Postgres(db) => {
                        rollout_schedule::postgres::add(db, id, previous, replacement, at, canary)?
                    }
                }
            } else {
                let request = rollout_schedule::placed::Request {
                    change_id: id.to_owned(),
                    connection_id: connection.to_owned(),
                    containers: [previous.to_owned(), replacement.to_owned()],
                    not_before: at,
                    canary: canary.map(str::to_owned),
                    window: serde_json::Value::Null,
                    requested_by: "Local CLI".to_owned(),
                };
                match store {
                    Store::Sqlite(db) => rollout_schedule::placed::enqueue_sqlite(db, &request)?,
                    Store::Postgres(db) => {
                        rollout_schedule::placed::enqueue_postgres(db, &request)?
                    }
                }
            };
            serde_json::to_value(outcome)?
        }
        ("schedules", []) => match store {
            Store::Sqlite(db) => rollout_schedule::snapshot(db)?,
            Store::Postgres(db) => rollout_schedule::postgres::snapshot(db)?,
        },
        ("run-rollouts", []) => match store {
            Store::Sqlite(db) => serde_json::to_value(rollout_schedule::run_due(db)?)?,
            Store::Postgres(db) => rollout_schedule::postgres::run_due(db)?,
        },
        ("cancel-rollout", [id]) => {
            let outcome = match store {
                Store::Sqlite(db) => rollout_schedule::cancel(db, id)?,
                Store::Postgres(db) => rollout_schedule::postgres::cancel(db, id)?,
            };
            serde_json::to_value(outcome)?
        }
        _ => return Err(USAGE.into()),
    };
    writeln!(output, "{result}")?;
    Ok(())
}

fn required_options<'a, const N: usize>(
    flags: &'a [String],
    names: [&str; N],
    usage: &'static str,
) -> Result<[&'a str; N], Error> {
    let values = named_options(flags, names, usage)?;
    if values.contains(&"") {
        return Err(usage.into());
    }
    Ok(values)
}

fn named_options<'a, const N: usize>(
    flags: &'a [String],
    names: [&str; N],
    usage: &'static str,
) -> Result<[&'a str; N], Error> {
    let mut values = [""; N];
    for (name, value) in options(flags)? {
        let index = names
            .iter()
            .position(|expected| *expected == name)
            .ok_or(usage)?;
        if !values[index].is_empty() {
            return Err(usage.into());
        }
        values[index] = value.filter(|value| !value.is_empty()).ok_or(usage)?;
    }
    Ok(values)
}

fn parse<'a>(command: &str, action: &str, args: &'a [String]) -> Result<(&'a str, Action), Error> {
    let usage = if command == "change" {
        CHANGE_USAGE
    } else {
        POLICY_USAGE
    };
    let (id, arguments) = args.split_first().ok_or(usage)?;
    let valid_id = if matches!(
        (command, action),
        ("change", "queue") | ("policy", "configure")
    ) {
        server::asset_id(id)
    } else {
        server::change_id(id)
    };
    if !valid_id {
        return Err(
            "Supply a valid finding, repository, or remediation ID for this action.".into(),
        );
    }
    let parsed = match (command, action, arguments) {
        ("change", "queue", arguments) => Action::Queue(queue_options(arguments)?),
        ("change", "retry", []) => Action::Retry,
        ("change", "approve", []) => Action::Approve,
        ("change", "patch", []) => Action::Patch,
        ("change", "stage" | "observe", [resource, flags @ ..]) => {
            let [connection] = named_options(flags, ["--connection"], usage)?;
            let connection = (!connection.is_empty()).then(|| connection.to_owned());
            if action == "stage" {
                Action::Stage(resource.clone(), connection)
            } else {
                Action::Observe(resource.clone(), connection)
            }
        }
        ("change", "show", []) => Action::Show,
        ("policy", "verify", []) => Action::Verify,
        ("policy", "configure", arguments) => {
            let mut independent = false;
            let mut allowed = Vec::new();
            let mut require_plan_authorization = None;
            for (option, value) in options(arguments)? {
                match (option, value) {
                    ("--allow", Some(strategy)) => allowed.push(strategy.to_owned()),
                    ("--independent", None) if !independent => independent = true,
                    ("--require-plan-authorization", None)
                        if require_plan_authorization.is_none() =>
                    {
                        require_plan_authorization = Some(true)
                    }
                    ("--allow-plan-review-only", None) if require_plan_authorization.is_none() => {
                        require_plan_authorization = Some(false)
                    }
                    _ => return Err(POLICY_USAGE.into()),
                }
            }
            Action::Configure(
                settings::policy_data(&allowed, independent, require_plan_authorization)
                    .ok_or("Choose a supported strategy.")?,
            )
        }
        _ => return Err(usage.into()),
    };
    Ok((id, parsed))
}

fn options(arguments: &[String]) -> Result<Vec<(&str, Option<&str>)>, Error> {
    let mut arguments = arguments.iter().map(String::as_str).peekable();
    let mut parsed = Vec::new();
    while let Some(argument) = arguments.next() {
        if !argument.starts_with("--") {
            return Err(
                "Pass command options after the ID using --name VALUE or --name=VALUE.".into(),
            );
        }
        let (option, value) = match argument.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => {
                let value = arguments.next_if(|next| !next.starts_with("--"));
                (argument, value)
            }
        };
        parsed.push((option, value));
    }
    Ok(parsed)
}

fn queue_options(arguments: &[String]) -> Result<QueueOptions, Error> {
    let mut result = QueueOptions::default();
    for (option, value) in options(arguments)? {
        let field = match (option, value) {
            ("--nginx-overlay", None) if !result.overlay => {
                result.overlay = true;
                continue;
            }
            ("--strategy", Some(_)) => &mut result.strategy,
            ("--repository", Some(_)) => &mut result.repository,
            ("--current", Some(_)) => &mut result.current,
            ("--fixed", Some(_)) => &mut result.fixed,
            ("--base", Some(_)) => &mut result.branch,
            ("--context", Some(_)) => &mut result.context,
            _ => return Err(CHANGE_USAGE.into()),
        };
        if !field.is_empty() || value == Some("") {
            return Err("Supply each preparation option once with a nonempty value.".into());
        }
        field.push_str(value.ok_or(CHANGE_USAGE)?);
    }
    let docker = result.strategy == "docker-base";
    if !matches!(
        result.strategy.as_str(),
        "" | "composer" | "npm" | "gomod" | "docker-base" | "iac-image"
    ) || (!docker
        && (result.overlay
            || !result.current.is_empty()
            || !result.branch.is_empty()
            || !result.context.is_empty()))
        || (matches!(result.strategy.as_str(), "docker-base" | "iac-image")
            == result.fixed.is_empty())
        || (!result.repository.is_empty() && !server::asset_id(&result.repository))
    {
        return Err(
            "Choose a supported strategy with the required replacement and scope options.".into(),
        );
    }
    Ok(result)
}

fn execute(
    store: &mut Store,
    id: &str,
    action: Action,
    output: &mut impl Write,
) -> Result<(), Error> {
    match action {
        Action::Queue(options) => writeln!(output, "{}", queue(store, id, &options, None, ACTOR)?)?,
        Action::Retry => {
            let result = match store {
                Store::Sqlite(db) => {
                    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let result = retry::enqueue(&tx, id, ACTOR)?;
                    tx.commit()?;
                    result
                }
                Store::Postgres(db) => {
                    let mut tx = db.transaction()?;
                    let result = retry::postgres::enqueue(&mut tx, id, ACTOR)?;
                    tx.commit()?;
                    result
                }
            };
            writeln!(
                output,
                "{}",
                result.ok_or(
                    "This remediation cannot be retried with its current source evidence."
                )?
            )?;
        }
        Action::Approve => {
            let outcome = match store {
                Store::Sqlite(db) => approval::approve(
                    db.transaction_with_behavior(TransactionBehavior::Immediate)?,
                    id,
                    ACTOR,
                )?,
                Store::Postgres(db) => approval::approve_postgres(
                    db.build_transaction()
                        .isolation_level(IsolationLevel::Serializable)
                        .start()?,
                    id,
                    ACTOR,
                    None,
                )?,
            };
            match outcome {
                approval::Outcome::Approved { .. } => writeln!(output, "Approved.")?,
                approval::Outcome::Missing => return Err("Unknown remediation ID.".into()),
                approval::Outcome::Held(reason) => return Err(reason.into()),
            }
        }
        Action::Show => {
            let read = store.read();
            let status = read.one("SELECT status FROM changes WHERE id=?", &[&id], |row| {
                row.get::<_, String>(0)
            })?;
            writeln!(output, "{}", status.ok_or("Unknown remediation ID.")?)?;
        }
        Action::Patch => {
            let read = store.read();
            let patch = read_api::remediation_patch_read(&read, id)?
                .ok_or("No verified patch is available.")?;
            output.write_all(patch.as_bytes())?;
        }
        Action::Stage(image, Some(connection)) => {
            let result = match store {
                Store::Sqlite(db) => deployment::placed_staging::enqueue_sqlite(
                    db,
                    id,
                    &connection,
                    &image,
                    &crate::auth::docker_access::Request::local("Local CLI"),
                )?,
                Store::Postgres(db) => deployment::placed_staging::enqueue_postgres(
                    db,
                    id,
                    &connection,
                    &image,
                    &crate::auth::docker_access::Request::local("Local CLI"),
                )?,
            };
            let job = result.map_err(Error::from)?;
            writeln!(
                output,
                "{}",
                serde_json::json!({"status":"staging_queued","job":job})
            )?;
        }
        Action::Stage(image, None) => {
            let outcome = match store {
                Store::Sqlite(db) => deployment::stage(db, id, &image)?,
                Store::Postgres(db) => deployment::postgres::stage(db, id, &image)?,
            };
            match outcome {
                deployment::StageOutcome::Staged { image } => writeln!(output, "{image}")?,
                deployment::StageOutcome::Missing => return Err("Unknown remediation ID.".into()),
                deployment::StageOutcome::Held { reason } => return Err(reason.into()),
            }
        }
        Action::Observe(container, Some(connection)) => {
            let result = match store {
                Store::Sqlite(db) => deployment::placed_observation::enqueue_sqlite(
                    db,
                    id,
                    &connection,
                    &container,
                    &crate::auth::docker_access::Request::local("Local CLI"),
                )?,
                Store::Postgres(db) => deployment::placed_observation::enqueue_postgres(
                    db,
                    id,
                    &connection,
                    &container,
                    &crate::auth::docker_access::Request::local("Local CLI"),
                )?,
            };
            let job = result.map_err(Error::from)?;
            writeln!(
                output,
                "{}",
                serde_json::json!({"status":"verification_queued","job":job})
            )?;
        }
        Action::Observe(container, None) => {
            let outcome = match store {
                Store::Sqlite(db) => deployment::observe(db, id, &container)?,
                Store::Postgres(db) => deployment::postgres::observe(db, id, &container)?,
            };
            match outcome {
                deployment::Outcome::Verified => writeln!(output, "Observed the verified digest.")?,
                deployment::Outcome::Missing => return Err("Unknown remediation ID.".into()),
                deployment::Outcome::Held { reason }
                | deployment::Outcome::InspectionFailed { reason } => return Err(reason.into()),
                deployment::Outcome::Unmatched => return Err(
                    "The container has not provided matching running-image and health evidence."
                        .into(),
                ),
            }
        }
        Action::Configure(data) => {
            let saved = match store {
                Store::Sqlite(db) => {
                    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let saved = settings::store_policy(&tx, id, &data, None)?;
                    tx.commit()?;
                    saved
                }
                Store::Postgres(db) => {
                    let mut tx = db.transaction()?;
                    let saved = settings::store_policy_postgres(&mut tx, id, &data, None)?;
                    tx.commit()?;
                    saved
                }
            };
            if !saved {
                return Err("Choose a registered repository.".into());
            }
        }
        Action::Verify => {
            if verify(store, id)? {
                writeln!(output, "Independent verification passed.")?;
            } else {
                writeln!(
                    output,
                    "Independent verification queued for the assigned worker."
                )?;
            }
        }
    }
    Ok(())
}

impl Store {
    fn read(&mut self) -> ReadConnection<'_> {
        match self {
            Self::Sqlite(db) => ReadConnection::Sqlite(db),
            Self::Postgres(db) => ReadConnection::borrowed_postgres(db),
        }
    }
}

pub(crate) fn queue(
    store: &mut Store,
    finding: &str,
    options: &QueueOptions,
    expected: Option<(&str, &serde_json::Value)>,
    actor: &str,
) -> Result<String, Error> {
    let unavailable = "Current source and finding evidence do not support this preparation.";
    match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = match options.strategy.as_str() {
                "docker-base" => {
                    docker_base::sqlite::enqueue(&tx, finding, &options.docker_form(), actor)?
                }
                "iac-image" => iac_preparation::enqueue(&tx, finding, &options.fixed, actor)?,
                _ => preparation::enqueue(&tx, finding, actor)?,
            }
            .ok_or(unavailable)?;
            let (strategy, repository, data) = tx.query_row(
                "SELECT strategy,asset_id,data FROM changes WHERE id=?1",
                [&id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )?;
            check_scope(options, &strategy, &repository)?;
            check_review(&data, expected)?;
            tx.commit()?;
            Ok(id)
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let id = match options.strategy.as_str() {
                "docker-base" => {
                    docker_base::postgres::enqueue(&mut tx, finding, &options.docker_form(), actor)?
                }
                "iac-image" => {
                    iac_preparation::postgres::enqueue(&mut tx, finding, &options.fixed, actor)?
                }
                _ => preparation::postgres::enqueue(&mut tx, finding, actor)?,
            }
            .ok_or(unavailable)?;
            let row = tx.query_one(
                "SELECT strategy,asset_id,data FROM changes WHERE id=$1",
                &[&id],
            )?;
            check_scope(options, row.try_get(0)?, row.try_get(1)?)?;
            check_review(row.try_get(2)?, expected)?;
            tx.commit()?;
            Ok(id)
        }
    }
}

impl QueueOptions {
    fn docker_form(&self) -> docker_base::postgres::Form {
        docker_base::postgres::Form {
            token: String::new(),
            current: self.current.clone(),
            fixed: self.fixed.clone(),
            branch: self.branch.clone(),
            context: self.context.clone(),
            mode: if self.overlay {
                "nginx-overlay"
            } else {
                "static"
            }
            .into(),
        }
    }
}

fn check_review(raw: &str, expected: Option<(&str, &serde_json::Value)>) -> Result<(), Error> {
    if let Some((advisory, plan)) = expected {
        let data: serde_json::Value = serde_json::from_str(raw)?;
        if (data["finding"]["advisory"] != advisory
            && !data["plan"]["advisories"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == advisory)))
            || data["plan"] != *plan
        {
            return Err("The finding or preparation plan changed. Review the batch again.".into());
        }
    }
    Ok(())
}

fn check_scope(options: &QueueOptions, strategy: &str, repository: &str) -> Result<(), Error> {
    if !options.strategy.is_empty() && options.strategy != strategy {
        return Err("The requested strategy does not match the recorded finding.".into());
    }
    if !options.repository.is_empty() && options.repository != repository {
        return Err("The requested repository does not match the recorded source.".into());
    }
    Ok(())
}

fn verify(store: &mut Store, id: &str) -> Result<bool, Error> {
    match store {
        Store::Sqlite(db) => {
            let digest: Option<String> = ReadConnection::Sqlite(db)
                .one(
                    "SELECT json_extract(data,'$.patch_sha256') FROM changes WHERE id=?",
                    &[&id],
                    |row| row.get::<_, Option<String>>(0),
                )?
                .flatten();
            let digest = digest.ok_or("No verified patch is available.")?;
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut placement = serde_json::json!({});
            let transport = independent::verification_placement(
                &ReadConnection::Sqlite(&tx),
                id,
                &mut placement,
                false,
            )?;
            if placement["placement_conflict"] == true {
                return Err(independent::WORKER_CHANGED.into());
            }
            if transport != "jobs" {
                independent::enqueue_sqlite(&tx, id, &digest, "Local CLI")?;
                tx.commit()?;
                return Ok(false);
            }
            tx.commit()?;
            match independent::verify(
                db,
                id,
                &digest,
                independent::VerificationAudit {
                    actor: "Local CLI",
                    job: None,
                },
            )? {
                independent::Outcome::Passed => Ok(true),
                independent::Outcome::Rejected(reason)
                | independent::Outcome::Unavailable(reason) => Err(reason.into()),
                _ => Err("Independent verification failed. Review the change timeline.".into()),
            }
        }
        Store::Postgres(db) => verify_postgres(db, id),
    }
}

fn verify_postgres(db: &mut Client, id: &str) -> Result<bool, Error> {
    let mut tx = db.transaction()?;
    if !independent::postgres::enqueue(&mut tx, id, "Local CLI")? {
        return Err(
            "Independent verification requires a supported candidate awaiting approval.".into(),
        );
    }
    let row = tx.query_one(
        "SELECT j.id,j.queue_name FROM rust_jobs j JOIN changes c ON c.id=$1
         WHERE j.kind='verify-dependency' AND j.finished_at IS NULL
           AND j.payload::jsonb->>'id'=c.id
           AND j.payload::jsonb->>'patch_sha256'=c.data::jsonb->>'patch_sha256'
         ORDER BY j.id DESC LIMIT 1",
        &[&id],
    )?;
    let job_id: i64 = row.try_get(0)?;
    let transport: &str = row.try_get(1)?;
    tx.commit()?;
    if transport != "jobs" {
        return Ok(false);
    }
    if let Some(job) = postgres_worker::claim(db, "jobs", worker::now(), Some(job_id))? {
        independent::postgres::process(db, &job)?;
    }
    let row = db.query_one(
        "SELECT finished_at,failure FROM rust_jobs WHERE id=$1",
        &[&job_id],
    )?;
    if let Some(reason) = row.try_get::<_, Option<String>>(1)? {
        return Err(reason.into());
    }
    if row.try_get::<_, Option<i64>>(0)?.is_none() {
        return Err(
            "Independent verification is already running. Review its result in Queue.".into(),
        );
    }
    Ok(true)
}
