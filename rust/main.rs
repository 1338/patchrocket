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
        (Some("--version"), None) => {
            writeln!(
                io::stdout().lock(),
                "PatchRocket {}",
                env!("CARGO_PKG_VERSION")
            )?;
        }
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
        (Some("compare-image-render"), Some(before)) => {
            let usage = "usage: patchrocket compare-image-render (BASELINE_YAML CANDIDATE_YAML | --kustomize REPOSITORY OVERLAY BASELINE_COMMIT CANDIDATE_COMMIT | --argo-kustomize DEPLOY_REPOSITORY APPLICATION_FILE BASELINE_COMMIT CANDIDATE_COMMIT SOURCE_REPOSITORY | --helm CHART_TGZ RELEASE NAMESPACE VALUES BASELINE_PIN CANDIDATE_PIN [--expect-chart-sha256 sha256:DIGEST]) [--expect-deployment-pin|--expect-deployment-tag NAMESPACE DEPLOYMENT CONTAINER BEFORE_IMAGE AFTER_IMAGE]";
            let after = args.next().ok_or(usage)?;
            let kustomize = if before == "--kustomize" {
                Some((
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                ))
            } else {
                None
            };
            let argo = if before == "--argo-kustomize" {
                Some((
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                ))
            } else {
                None
            };
            let helm = if before == "--helm" {
                Some((
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                    args.next().ok_or(usage)?,
                ))
            } else {
                None
            };
            let expectation: Vec<_> = args.by_ref().collect();
            let (expected_chart, expectation) = match expectation.as_slice() {
                [flag, digest, rest @ ..] if helm.is_some() && flag == "--expect-chart-sha256" => {
                    (Some(digest.as_str()), rest)
                }
                rest => (None, rest),
            };
            let expected = match expectation {
                [] => None,
                [flag, namespace, deployment, container, before, after]
                    if matches!(
                        flag.as_str(),
                        "--expect-deployment-pin" | "--expect-deployment-tag"
                    ) =>
                {
                    Some((flag, namespace, deployment, container, before, after))
                }
                _ => return Err(usage.into()),
            };
            let report = if let Some((file, baseline, candidate, source)) = argo {
                patchrocket::render_comparison::compare_application_commits(
                    std::path::Path::new(&after),
                    &file,
                    &baseline,
                    &candidate,
                    std::path::Path::new(&source),
                )?
            } else if let Some((overlay, baseline, candidate)) = kustomize {
                patchrocket::render_comparison::compare_commits(
                    std::path::Path::new(&after),
                    std::path::Path::new(&overlay),
                    &baseline,
                    &candidate,
                )?
            } else if let Some((release, namespace, values, baseline, candidate)) = helm {
                patchrocket::render_comparison::compare_helm_values(
                    std::path::Path::new(&after),
                    &release,
                    &namespace,
                    std::path::Path::new(&values),
                    std::path::Path::new(&baseline),
                    std::path::Path::new(&candidate),
                    expected_chart,
                )?
            } else {
                patchrocket::render_comparison::compare_files(
                    std::path::Path::new(&before),
                    std::path::Path::new(&after),
                )?
            };
            serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
            writeln!(io::stdout().lock())?;
            if let Some((flag, namespace, deployment, container, before, after)) = expected {
                if flag == "--expect-deployment-tag" {
                    report
                        .verify_deployment_tag(namespace, deployment, container, before, after)?;
                } else {
                    report
                        .verify_deployment_pin(namespace, deployment, container, before, after)?;
                }
            }
        }
        (Some("prepare-argo-kustomize-pin"), Some(repository)) => {
            use std::path::Path;
            let fields: Vec<_> = args.collect();
            let [
                revision,
                file,
                source,
                namespace,
                deployment,
                container,
                before,
                after,
            ] = fields.as_slice()
            else {
                return Err("usage: patchrocket prepare-argo-kustomize-pin DEPLOY_REPOSITORY COMMIT APPLICATION_FILE SOURCE_REPOSITORY NAMESPACE DEPLOYMENT CONTAINER BEFORE_PIN AFTER_PIN".into());
            };
            let patch = patchrocket::render_comparison::prepare_application_pin(
                &patchrocket::render_comparison::ArgoKustomizePin {
                    deployment_repository: Path::new(&repository),
                    application_file: file,
                    deployment_revision: revision,
                    source_repository: Path::new(source),
                    namespace,
                    deployment,
                    container,
                    before,
                    after,
                },
            )?;
            io::stdout().lock().write_all(patch.as_bytes())?;
        }
        (Some("prepare-argo-helm-pin"), Some(repository)) => {
            let fields: Vec<_> = args.collect();
            let (fields, advance_values) = match fields.as_slice() {
                [fields @ .., flag] if flag == "--advance-values" => (fields, true),
                fields => (fields, false),
            };
            let [
                revision,
                application,
                chart,
                values,
                namespace,
                deployment,
                container,
                before,
                after,
            ] = fields
            else {
                return Err("usage: patchrocket prepare-argo-helm-pin DEPLOY_REPOSITORY COMMIT APPLICATION_FILE CHART_REPOSITORY VALUES_REPOSITORY NAMESPACE DEPLOYMENT CONTAINER BEFORE_IMAGE AFTER_IMAGE [--advance-values]".into());
            };
            let patch = patchrocket::render_comparison::prepare_argo_helm_pin(
                &patchrocket::render_comparison::ArgoHelmPin {
                    deployment_repository: std::path::Path::new(&repository),
                    deployment_revision: revision,
                    application_file: application,
                    chart_repository: std::path::Path::new(chart),
                    values_repository: std::path::Path::new(values),
                    namespace,
                    deployment,
                    container,
                    before,
                    after,
                    advance_values,
                },
            )?;
            io::stdout().lock().write_all(patch.as_bytes())?;
        }
        (Some("prepare-helm-pin"), Some(chart)) => {
            use std::path::Path;

            let committed = chart == "--committed-chart";
            let chart = if committed {
                args.next().ok_or("Supply the committed chart path.")?
            } else {
                chart
            };
            let fields: Vec<_> = args.collect();
            let [
                chart_sha256,
                release,
                namespace,
                repository,
                revision,
                values_file,
                pin_file,
                value_path,
                deployment,
                container,
                before,
                after,
            ] = fields.as_slice()
            else {
                return Err("usage: patchrocket prepare-helm-pin [--committed-chart] CHART_TGZ CHART_SHA256 RELEASE NAMESPACE REPOSITORY COMMIT VALUES_FILE PIN_FILE VALUE_PATH DEPLOYMENT CONTAINER BEFORE_PIN AFTER_PIN".into());
            };
            use patchrocket::render_comparison::HelmChart;
            let patch = patchrocket::render_comparison::prepare_helm_pin(
                &patchrocket::render_comparison::HelmPin {
                    chart: if committed {
                        HelmChart::Committed(&chart)
                    } else {
                        HelmChart::Local(Path::new(&chart))
                    },
                    chart_sha256,
                    release,
                    namespace,
                    repository: Path::new(repository),
                    revision,
                    values_file,
                    pin_file,
                    value_path,
                    deployment,
                    container,
                    before,
                    after,
                },
            )?;
            io::stdout().lock().write_all(patch.as_bytes())?;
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
        (Some("bootstrap"), Some(option)) if option == "--if-needed" => {
            let address: std::net::SocketAddr =
                args.next().as_deref().unwrap_or("127.0.0.1:8080").parse()?;
            if args.next().is_some() || !address.ip().is_loopback() || address.port() == 0 {
                return Err("usage: patchrocket bootstrap --if-needed [LOOPBACK_ADDRESS]".into());
            }
            let mut connection = database::initialize(std::path::Path::new("var/patchrocket.db"))?;
            initialize_local_secret()?;
            if let Some(code) = auth::issue_initial_bootstrap(&mut connection)? {
                writeln!(
                    io::stdout().lock(),
                    "Setup URL: http://{address}/setup\nOne-time administrator setup code: {code}"
                )?;
            }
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
            initialize_local_secret()?;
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
            const USAGE: &str =
                "usage: patchrocket worker [DATABASE_PATH] [--watch] [--identity-file PATH]";
            let (database, first_option) = match database {
                Some(option) if option.starts_with("--") => (None, Some(option)),
                database => (database, None),
            };
            let mut options = first_option.into_iter().chain(args);
            let mut watch = false;
            let mut identity_file = None;
            while let Some(option) = options.next() {
                match option.as_str() {
                    "--watch" if !watch => watch = true,
                    "--identity-file" if identity_file.is_none() => {
                        let path = options
                            .next()
                            .filter(|path| !path.is_empty() && !path.starts_with("--"))
                            .ok_or(USAGE)?;
                        identity_file = Some(PathBuf::from(path));
                    }
                    _ => return Err(USAGE.into()),
                }
            }
            let database = database
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("var/patchrocket.db"));
            let mut connection = database::initialize(&database)?;
            if watch {
                let stop = Arc::new(AtomicBool::new(false));
                let stop_signal = Arc::clone(&stop);
                ctrlc::set_handler(move || stop_signal.store(true, Ordering::Relaxed))?;
                worker::run_forever_with_identity(
                    &mut connection,
                    &stop,
                    identity_file.as_deref(),
                )?;
            } else {
                let result =
                    worker::run_once_with_identity(&mut connection, identity_file.as_deref())?;
                serde_json::to_writer(io::stdout().lock(), &result)?;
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
                "usage: patchrocket --version | serve | bootstrap | migrate | worker | mcp | import-postgres | stage-deployment | observe-deployment | rollout | rollback | run-rollouts | poll-releases | verify-iac | observe-kubernetes | compare-image-render | prepare-argo-kustomize-pin | prepare-argo-helm-pin | prepare-helm-pin | change | policy | release | scan-schedule | fleet | inventory | demo | codex-smoke"
                    .into(),
            );
        }
    }
    Ok(())
}
