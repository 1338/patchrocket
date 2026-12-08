use std::{
    env,
    error::Error,
    io,
    io::{Read, Write},
    path::PathBuf,
};

use patchrocket::{
    auth, database, deployment, kubernetes, mcp, postgres_import, release_poll, rollout_schedule,
    server, worker,
};

fn initialize_local_secret() -> Result<(), Box<dyn Error + Send + Sync>> {
    let path = std::path::Path::new("var/app-secret");
    if path.exists() || env::var_os("APP_SECRET").is_some_and(|secret| !secret.is_empty()) {
        return Ok(());
    }
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    std::fs::create_dir_all("var")?;
    let mut secret = tempfile::NamedTempFile::new_in("var")?;
    for byte in random {
        write!(secret, "{byte:02x}")?;
    }
    writeln!(secret)?;
    secret.as_file().sync_all()?;
    match secret.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error.error.into()),
    }
}

fn postgres_dsn(input: impl Read) -> Result<String, Box<dyn Error + Send + Sync>> {
    let mut dsn = String::new();
    input.take(16_385).read_to_string(&mut dsn)?;
    if dsn.is_empty() || dsn.len() > 16_384 {
        return Err("Supply a PostgreSQL connection configuration of at most 16 KiB.".into());
    }
    dsn.truncate(dsn.trim_end_matches(['\r', '\n']).len());
    Ok(dsn)
}

fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut args = env::args().skip(1);
    let command = args.next();

    match (command.as_deref(), args.next()) {
        (
            Some(
                command @ ("change" | "policy" | "release" | "scan-schedule" | "fleet"
                | "inventory"),
            ),
            Some(first),
        ) => {
            let mut output = io::stdout().lock();
            match first.as_str() {
                "--postgres" => {
                    let file = args.next().ok_or("Supply the PostgreSQL DSN file.")?;
                    let action = args.next().ok_or("Supply an action.")?;
                    let dsn = postgres_dsn(std::fs::File::open(file)?)?;
                    patchrocket::console_changes::postgres(
                        command,
                        &action,
                        &args.collect::<Vec<_>>(),
                        &dsn,
                        &mut output,
                    )?;
                }
                "--sqlite" => {
                    let path = args.next().ok_or("Supply the SQLite database path.")?;
                    let action = args.next().ok_or("Supply an action.")?;
                    patchrocket::console_changes::sqlite(
                        command,
                        &action,
                        &args.collect::<Vec<_>>(),
                        std::path::Path::new(&path),
                        &mut output,
                    )?;
                }
                _ => patchrocket::console_changes::sqlite(
                    command,
                    &first,
                    &args.collect::<Vec<_>>(),
                    std::path::Path::new("var/patchrocket.db"),
                    &mut output,
                )?,
            }
        }
        (Some("demo"), Some(action)) => {
            let change = args.next();
            if args.next().is_some() {
                return Err(
                    "usage: patchrocket demo setup | queue | stage CHANGE_ID | rollout CHANGE_ID"
                        .into(),
                );
            }
            patchrocket::demo::cli(&action, change.as_deref(), &mut io::stdout().lock())?;
        }
        (Some("codex-smoke"), model) => {
            if args.next().is_some() {
                return Err("usage: patchrocket codex-smoke [MODEL]".into());
            }
            patchrocket::codex_fixture::smoke(model.as_deref().unwrap_or("gpt-6.2-sol"))?;
            writeln!(io::stdout().lock(), "Codex CLI smoke test passed.")?;
        }
        (Some("serve"), Some(option)) if option == "--postgres" => {
            let dsn_file = args.next().ok_or(
                "usage: patchrocket serve --postgres DSN_FILE [ADDRESS] [PUBLIC_DIRECTORY]",
            )?;
            let address = args.next().as_deref().unwrap_or("127.0.0.1:8080").parse()?;
            let public = args.next().unwrap_or_else(|| "public".to_owned()).into();
            if args.next().is_some() {
                return Err(
                    "usage: patchrocket serve --postgres DSN_FILE [ADDRESS] [PUBLIC_DIRECTORY]"
                        .into(),
                );
            }
            let dsn = postgres_dsn(std::fs::File::open(dsn_file)?)?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(server::serve_postgres(address, public, dsn))?;
        }
        (Some("serve"), address) => {
            let address = address.as_deref().unwrap_or("127.0.0.1:8080").parse()?;
            let public = args.next().unwrap_or_else(|| "public".to_owned()).into();
            let database = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            if args.next().is_some() {
                return Err(
                    "usage: patchrocket serve [ADDRESS] [PUBLIC_DIRECTORY] [DATABASE_PATH]".into(),
                );
            }
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(server::serve(address, public, database))?;
        }
        (Some("bootstrap"), Some(option)) if option == "--postgres" => {
            let dsn_file = args
                .next()
                .ok_or("usage: patchrocket bootstrap --postgres DSN_FILE")?;
            if args.next().is_some() {
                return Err("usage: patchrocket bootstrap --postgres DSN_FILE".into());
            }
            let dsn = postgres_dsn(std::fs::File::open(dsn_file)?)?;
            let code = database::bootstrap_postgres(&dsn)?;
            initialize_local_secret()?;
            writeln!(io::stdout().lock(), "{code}")?;
        }
        (Some("migrate"), Some(option)) if option == "--postgres" => {
            let dsn_file = args
                .next()
                .ok_or("usage: patchrocket migrate --postgres DSN_FILE")?;
            if args.next().is_some() {
                return Err("usage: patchrocket migrate --postgres DSN_FILE".into());
            }
            let dsn = postgres_dsn(std::fs::File::open(dsn_file)?)?;
            database::migrate_postgres(&dsn)?;
            writeln!(io::stdout().lock(), "PostgreSQL schema is ready.")?;
        }
        (Some("migrate"), database) => {
            if args.next().is_some()
                || database
                    .as_deref()
                    .is_some_and(|path| path.starts_with('-'))
            {
                return Err(
                    "usage: patchrocket migrate [DATABASE_PATH] | --postgres DSN_FILE".into(),
                );
            }
            let database = database
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            database::migrate_sqlite(&database)?;
            writeln!(io::stdout().lock(), "SQLite schema is ready.")?;
        }
        (Some("bootstrap"), database) => {
            if args.next().is_some() {
                return Err("usage: patchrocket bootstrap [DATABASE_PATH]".into());
            }
            let database = database
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            let mut connection = database::initialize(&database)?;
            if database == std::path::Path::new("var/patchrocket.db") {
                initialize_local_secret()?;
            }
            writeln!(
                io::stdout().lock(),
                "{}",
                auth::issue_bootstrap(&mut connection)?
            )?;
        }
        #[cfg(debug_assertions)]
        (Some("seed-preview"), Some(scenario)) => {
            let usage =
                "usage: patchrocket seed-preview SCENARIO DATABASE_PATH | --postgres DSN_FILE";
            let store = args.next().ok_or(usage)?;
            let (path, dsn) = if store == "--postgres" {
                let file = PathBuf::from(args.next().ok_or(usage)?);
                let dsn = postgres_dsn(std::fs::File::open(&file)?)?;
                (file, Some(dsn))
            } else {
                (PathBuf::from(store), None)
            };
            if args.next().is_some() {
                return Err(usage.into());
            }
            let mut input = String::new();
            io::stdin().take(512).read_to_string(&mut input)?;
            let (code, password) = input
                .split_once('\n')
                .ok_or("Missing fixture setup credentials.")?;
            patchrocket::preview_fixture::seed(&path, dsn.as_deref(), &scenario, code, password)?;
        }
        (Some("worker"), Some(option)) if option == "--postgres" => {
            let dsn_file = args
                .next()
                .ok_or("usage: patchrocket worker --postgres DSN_FILE [--watch]")?;
            let watch = match (args.next().as_deref(), args.next()) {
                (Some("--watch"), None) => true,
                (None, None) => false,
                _ => return Err("usage: patchrocket worker --postgres DSN_FILE [--watch]".into()),
            };
            let dsn = postgres_dsn(std::fs::File::open(dsn_file)?)?;
            patchrocket::postgres_worker::run(&dsn, watch)?;
        }
        (Some("worker"), database) => {
            use std::sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            };
            let watch = match (args.next().as_deref(), args.next()) {
                (Some("--watch"), None) => true,
                (None, None) => false,
                _ => return Err("usage: patchrocket worker [DATABASE_PATH] [--watch]".into()),
            };
            let database = database
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            let mut connection = database::initialize(&database)?;
            if watch {
                let stop = Arc::new(AtomicBool::new(false));
                let stop_signal = Arc::clone(&stop);
                ctrlc::set_handler(move || stop_signal.store(true, Ordering::Relaxed))?;
                worker::run_forever(&mut connection, &stop)?;
            } else {
                serde_json::to_writer(io::stdout().lock(), &worker::run_once(&mut connection)?)?;
                writeln!(io::stdout().lock())?;
            }
        }
        (Some(action @ ("stage-deployment" | "observe-deployment")), Some(id)) => {
            let resource = args.next().ok_or("usage: patchrocket stage-deployment CHANGE_ID IMAGE [DATABASE_PATH] or observe-deployment CHANGE_ID CONTAINER [DATABASE_PATH]")?;
            let database = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            if args.next().is_some() {
                return Err(
                    "Supply a change ID, image or container, and optional SQLite path.".into(),
                );
            }
            let mut connection = database::initialize(&database)?;
            let output = io::stdout().lock();
            if action == "stage-deployment" {
                serde_json::to_writer(
                    output,
                    &deployment::stage(&mut connection, &id, &resource)?,
                )?;
            } else {
                serde_json::to_writer(
                    output,
                    &deployment::observe(&mut connection, &id, &resource)?,
                )?;
            }
            writeln!(io::stdout().lock())?;
        }
        (Some(action @ ("rollout" | "rollback")), Some(id)) => {
            let pair = if action == "rollout" {
                Some((
                    args.next().ok_or("Supply the previous container.")?,
                    args.next().ok_or("Supply the replacement container.")?,
                ))
            } else {
                None
            };
            let database = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            if args.next().is_some() {
                return Err(
                    "Supply a change ID, rollout targets if required, and optional SQLite path."
                        .into(),
                );
            }
            let mut connection = database::initialize(&database)?;
            let result = match pair {
                Some((previous, replacement)) => {
                    deployment::rollout::deploy(&mut connection, &id, &previous, &replacement)?
                }
                None => deployment::rollout::rollback(&mut connection, &id)?,
            };
            serde_json::to_writer(io::stdout().lock(), &result)?;
            writeln!(io::stdout().lock())?;
        }
        (Some("observe-kubernetes"), Some(id)) => {
            let usage = "usage: patchrocket observe-kubernetes CHANGE_ID CONNECTION_ID NAMESPACE DEPLOYMENT CONTAINER IMAGE [DATABASE_PATH]";
            let connection_id = args.next().ok_or(usage)?;
            let namespace = args.next().ok_or(usage)?;
            let deployment = args.next().ok_or(usage)?;
            let container = args.next().ok_or(usage)?;
            let image = args.next().ok_or(usage)?;
            let database = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            if args.next().is_some() {
                return Err(usage.into());
            }
            let mut connection = database::initialize(&database)?;
            serde_json::to_writer(
                io::stdout().lock(),
                &kubernetes::verify_staged(
                    &mut connection,
                    &id,
                    &connection_id,
                    &namespace,
                    &deployment,
                    &container,
                    &image,
                )?,
            )?;
            writeln!(io::stdout().lock())?;
        }
        (Some("verify-iac"), Some(id)) => {
            let connection_id = args
                .next()
                .ok_or("Supply the saved Kubernetes connection ID.")?;
            let database = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            if args.next().is_some() {
                return Err(
                    "usage: patchrocket verify-iac CHANGE_ID CONNECTION_ID [DATABASE_PATH]".into(),
                );
            }
            let mut connection = database::initialize(&database)?;
            serde_json::to_writer(
                io::stdout().lock(),
                &kubernetes::verify_iac(&mut connection, &id, &connection_id)?,
            )?;
            writeln!(io::stdout().lock())?;
        }
        (Some("poll-releases"), database) => {
            if args.next().is_some() {
                return Err("usage: patchrocket poll-releases [DATABASE_PATH]".into());
            }
            let database = database
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            let mut connection = database::initialize(&database)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            let ids = release_poll::due_ids(&connection, now, 5)?;
            let mut outcomes = std::collections::BTreeMap::new();
            for id in ids {
                let outcome = release_poll::check(&mut connection, &id, true)?;
                outcomes.insert(id, outcome);
            }
            serde_json::to_writer(io::stdout().lock(), &outcomes)?;
            writeln!(io::stdout().lock())?;
        }
        (Some("run-rollouts"), database) => {
            if args.next().is_some() {
                return Err("usage: patchrocket run-rollouts [DATABASE_PATH]".into());
            }
            let database = database
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            let mut connection = database::initialize(&database)?;
            serde_json::to_writer(
                io::stdout().lock(),
                &rollout_schedule::run_due(&mut connection)?,
            )?;
            writeln!(io::stdout().lock())?;
        }
        (Some("import-postgres"), database) => {
            if args.next().is_some() {
                return Err("usage: patchrocket import-postgres [DATABASE_PATH] < DSN_FILE".into());
            }
            let database = database
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            let dsn = postgres_dsn(io::stdin().lock())?;
            let report = postgres_import::import(&dsn, &database)?;
            serde_json::to_writer(io::stdout().lock(), &report)?;
            writeln!(io::stdout().lock())?;
        }
        (Some("mcp"), first) => {
            let usage = "usage: patchrocket mcp [--postgres DSN_FILE | DATABASE_PATH] [--write]";
            let mut arguments = first.into_iter().chain(args).collect::<Vec<_>>();
            let write = arguments
                .last()
                .is_some_and(|argument| argument == "--write");
            if write {
                arguments.pop();
            }
            match arguments.as_slice() {
                [mode, file] if mode == "--postgres" => {
                    let dsn = postgres_dsn(std::fs::File::open(file)?)?;
                    mcp::serve_postgres(&dsn, write)?;
                }
                [database] if !database.starts_with("--") => {
                    mcp::serve(std::path::Path::new(database), write)?;
                }
                [] => mcp::serve(std::path::Path::new("var/patchrocket.db"), write)?,
                _ => return Err(usage.into()),
            }
        }
        _ => {
            return Err(
                "usage: patchrocket serve | bootstrap | migrate | worker | mcp | import-postgres | stage-deployment | observe-deployment | rollout | rollback | run-rollouts | poll-releases | verify-iac | observe-kubernetes | change | policy | release | scan-schedule | fleet | inventory | demo | codex-smoke"
                    .into(),
            );
        }
    }
    Ok(())
}
