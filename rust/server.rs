use crate::secrets::reference_check;
use std::{collections::HashMap, io, net::SocketAddr, path::PathBuf, sync::Arc};

use axum::{
    Json, Router,
    extract::{FromRequest, Multipart, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use tower_http::services::{ServeDir, ServeFile};

use crate::{
    approval, auth, connections, dashboard, database, preparation, queue, read_api, settings,
};

#[derive(Clone)]
struct Workspace {
    database: PathBuf,
    template: PathBuf,
}

pub async fn serve(address: SocketAddr, public: PathBuf, database: PathBuf) -> io::Result<()> {
    let listener = local_listener(address).await?;
    database::initialize(&database).map_err(io::Error::other)?;
    axum::serve(listener, router(public, database)).await
}

pub async fn serve_postgres(address: SocketAddr, public: PathBuf, dsn: String) -> io::Result<()> {
    let listener = local_listener(address).await?;
    let dsn: Arc<str> = dsn.into();
    let check = Arc::clone(&dsn);
    tokio::task::spawn_blocking(move || {
        let mut db = database::postgresql::connect(&check).map_err(io::Error::other)?;
        let native_schema: bool = db
            .query_one("SELECT to_regclass('rust_jobs') IS NOT NULL", &[])
            .map_err(io::Error::other)?
            .get(0);
        if !native_schema {
            return Err(io::Error::other(
                "Run patchrocket migrate --postgres DSN_FILE for an existing installation or patchrocket bootstrap --postgres DSN_FILE for a new database.",
            ));
        }
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(io::Error::other)??;
    let framed = fixture_frame(&public);
    let origin_backend = auth::Backend::Postgres(Arc::clone(&dsn));
    let routes = static_routes(&public)
        .merge(auth::postgres_router(dsn, public.join("ui/index.html")))
        .layer(middleware::from_fn(move |request, next| {
            auth::origin::accept(request, next, origin_backend.clone())
        }))
        .layer(middleware::from_fn(move |request, next| {
            security_headers(request, next, framed)
        }));
    axum::serve(listener, routes).await
}

async fn local_listener(address: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the Rust dashboard must bind to a loopback address",
        ));
    }
    tokio::net::TcpListener::bind(address).await
}

fn static_routes<S: Clone + Send + Sync + 'static>(public: &std::path::Path) -> Router<S> {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route_service("/favicon.ico", ServeFile::new(public.join("favicon.ico")))
        .nest_service(
            "/ui",
            ServeDir::new(public.join("ui")).append_index_html_on_directories(false),
        )
}

fn router(public: PathBuf, database: PathBuf) -> Router {
    let template = public.join("ui/index.html");
    let framed = fixture_frame(&public);
    let origin_backend = auth::Backend::Sqlite(database.clone());
    static_routes(&public)
        .route(crate::compatibility::PATH, get(application))
        .route("/api/settings/operations/policy", post(save_policy))
        .route("/remediations/{id}/approve", post(approve))
        .route(
            "/settings/connections",
            get(application).post(save_connection),
        )
        .route("/api/repositories/test", post(test_repository))
        .route("/api/kubernetes/{action}", post(kubernetes_lookup))
        .route("/api/kubernetes/checks/{id}", get(connection_check_status))
        .route(
            "/settings/kubernetes/worker/check",
            post(check_saved_cluster),
        )
        .route("/binaries/build", post(build_executable))
        .route("/remediations/{id}/binary", get(download_executable))
        .route("/remediations/{id}/verify-binary", post(verify_executable))
        .route("/binaries/save", post(save_executable))
        .route("/assets/{id}/package-update", post(save_vm_package))
        .route("/api/assets/{id}/package-update", get(application))
        .route("/findings/{id}/prepare", post(prepare))
        .route(
            "/remediations/{id}/independent-verification",
            post(queue_verification),
        )
        .route("/api/settings/operations/rollout", post(schedule_rollout))
        .route("/settings/rollout-cancel", post(cancel_rollout))
        .route(
            crate::linux_hosts::PATH,
            get(application).post(save_linux_hosts),
        )
        .route(
            "/api/settings/linux-hosts/ansible-inventory",
            post(import_ansible_inventory).layer(axum::extract::DefaultBodyLimit::max(
                crate::ansible_inventory::MAX_BYTES + 16 * 1024,
            )),
        )
        .route(
            crate::delivery_discovery::PATH,
            get(application).post(save_delivery_adoption),
        )
        .route(
            "/settings/delivery-discovery/cloud",
            post(save_cloud_discovery),
        )
        .route("/settings/secrets/manager", post(save_manager))
        .route(
            crate::docker_inventory::PATH,
            get(application).post(save_docker_hosts),
        )
        .route("/api/settings/secrets/bundle", post(store_secret_bundle))
        .route(
            reference_check::PATH,
            get(application).post(test_credential),
        )
        .route(
            "/settings/registry-cleanup/{action}",
            post(registry_cleanup),
        )
        .route("/settings/kubernetes/worker", post(save_cluster))
        .route("/remediations/{id}/verify-iac", post(verify_iac))
        .route("/remediations/{id}/pull-request", post(pull_request_action))
        .route(
            "/remediations/{id}/docker-deployment/{operation}",
            post(docker_deployment),
        )
        .route("/settings/secrets/ansible", post(import_ansible_vault))
        .route("/remediations/{id}/tracking", post(release_tracking))
        .route(
            "/settings/registry-images",
            get(application).post(save_registry_image),
        )
        .route(
            "/settings/registry-images/credential",
            post(save_registry_credential),
        )
        .route(
            "/settings/release-polling",
            get(application).post(save_release_polling),
        )
        .route(
            "/settings/release-polling/jenkins",
            post(save_release_jenkins),
        )
        .route(
            "/remediations/{id}/retry-preparation",
            post(retry_preparation),
        )
        .route("/settings/link", post(save_repository_link))
        .route("/settings/onboarding-discover", post(onboarding_action))
        .route("/settings/onboarding-scan", post(onboarding_action))
        .route(
            "/settings/scanning",
            get(application).post(save_asset_schedule),
        )
        .fallback(application)
        .with_state(Workspace {
            database: database.clone(),
            template: template.clone(),
        })
        .merge(auth::router(database, template))
        .layer(middleware::from_fn(move |request, next| {
            auth::origin::accept(request, next, origin_backend.clone())
        }))
        .layer(middleware::from_fn(move |request, next| {
            security_headers(request, next, framed)
        }))
}

fn fixture_frame(public: &std::path::Path) -> bool {
    cfg!(debug_assertions)
        && std::env::var_os("PATCHROCKET_PREVIEW_FRAME").is_some_and(|value| value == "1")
        && public.join("ui/fixture-viewport.html").is_file()
}

async fn security_headers(request: axum::extract::Request, next: Next, framed: bool) -> Response {
    let mut response = next.run(request).await;
    if framed
        && let Some(policy) = response
            .headers_mut()
            .get_mut(header::CONTENT_SECURITY_POLICY)
        && let Ok(value) = policy.to_str()
        && let Ok(policy_for_fixture) = HeaderValue::from_str(
            &value.replace("frame-ancestors 'none'", "frame-ancestors 'self'"),
        )
    {
        *policy = policy_for_fixture;
    }
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !response.headers().contains_key(header::CACHE_CONTROL) {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

async fn save_policy(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    form: Multipart,
) -> Response {
    settings::save_policy(workspace.database, headers, form).await
}

async fn schedule_rollout(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let mut fields = HashMap::new();
    loop {
        let field = match form.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => return api_error(StatusCode::BAD_REQUEST, "Invalid form."),
        };
        let key = field.name().unwrap_or_default().to_owned();
        match field.text().await {
            Ok(value) => {
                fields.insert(key, value);
            }
            Err(_) => return api_error(StatusCode::BAD_REQUEST, "Invalid form."),
        }
    }
    mutate_rollout(workspace, headers, fields, false).await
}

async fn cancel_rollout(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(fields): axum::Form<HashMap<String, String>>,
) -> Response {
    mutate_rollout(workspace, headers, fields, true).await
}

async fn mutate_rollout(
    workspace: Workspace,
    headers: HeaderMap,
    fields: HashMap<String, String>,
    cancel: bool,
) -> Response {
    use crate::rollout_schedule::{self, Mutation};
    let result=tokio::task::spawn_blocking(move || -> Result<Response,approval::Error> {
        let mut db=database::open(&workspace.database)?;
        let Some(principal)=auth::principal(&db,&headers)? else {return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));};
        if principal.role!="admin" {return Ok(api_error(StatusCode::FORBIDDEN,"Administrator access required."));}
        let field=|key|fields.get(key).map_or("",String::as_str);
        let purpose=if cancel {"settings-rollout-cancel"} else {"settings-rollout"};
        if !auth::valid_form_token(&headers,purpose,field("_token")) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your settings session expired. Reload the page and try again.","code":"csrf_expired"}))).into_response());
        }
        let outcome=if cancel {rollout_schedule::cancel(&mut db,field("change"))?}
        else {
            let Some(after)=rollout_schedule::parse_timestamp(&db,field("not_before"))? else {
                return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"Choose an earliest time with an explicit UTC offset."));
            };
            let canary=field("canary");
            rollout_schedule::add(&mut db,field("change"),field("previous"),field("replacement"),after,(!canary.is_empty()).then_some(canary))?
        };
        Ok(match outcome {
            Mutation::Scheduled=>Json(json!({"redirect":"/settings/policy#rollout-schedules"})).into_response(),
            Mutation::Canceled=>Redirect::to("/settings/policy#rollout-schedules").into_response(),
            Mutation::Held { reason }=>api_error(StatusCode::UNPROCESSABLE_ENTITY,reason),
        })
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Rollout scheduling unavailable.",
        ),
    }
}

async fn import_ansible_vault(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::secrets::ansible::Form>,
) -> Response {
    let result=tokio::task::spawn_blocking(move || -> Result<Response,approval::Error> {
        let mut db=database::open(&workspace.database)?;
        let Some(principal)=auth::principal(&db,&headers)? else {return Ok(Redirect::to("/login").into_response());};
        if principal.role!="admin" || !auth::valid_form_token(&headers,"settings-ansible-vault",&form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        Ok(match crate::secrets::ansible::import(&mut db,&form) {
            Ok(())=>Redirect::to("/settings/secrets").into_response(),
            Err(_)=>(StatusCode::UNPROCESSABLE_ENTITY,"The vault could not be imported. Check the encrypted file, password reference and field mapping.").into_response()
        })
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn test_credential(
    State(state): State<Workspace>,
    headers: HeaderMap,
    fields: axum::extract::Multipart,
) -> Response {
    let form = match reference_check::Form::read(fields).await {
        Ok(form) => form,
        Err(error) => return error.into_response(),
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let db = database::open(&state.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        Ok(reference_check::response(
            &headers,
            principal.role == "admin",
            form,
            |reference| crate::secrets::bundle(&db, reference),
        ))
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The secrets manager connection is unavailable.",
        ),
    }
}

async fn store_secret_bundle(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<HashMap<String, String>>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        let field = |key| form.get(key).map_or("", String::as_str);
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        if !auth::valid_form_token(&headers, crate::secrets::STORE_PURPOSE, field("_token")) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your settings session expired. Try again.",
                    "code":"csrf_expired",
                })),
            )
                .into_response());
        }
        Ok(
            match crate::secrets::store_bundle(&db, field("name"), field("bundle")) {
                Ok(reference) => Json(json!({"reference":reference})).into_response(),
                Err(_) => api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "The vault could not create the requested credential.",
                ),
            },
        )
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The vault connection is unavailable.",
        ),
    }
}

async fn save_release_polling(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::release_settings::Form>,
) -> Response {
    let result=tokio::task::spawn_blocking(move || -> Result<Response,approval::Error>{
        let mut db=database::open(&workspace.database)?;
        let Some(principal)=auth::principal(&db,&headers)? else{return Ok(Redirect::to("/login").into_response());};
        if principal.role!="admin"||!auth::valid_form_token(&headers,"settings-release-polling",&form._token){
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        Ok(match crate::release_settings::save(&mut db,&form) {
            Ok(())=>Redirect::to("/settings/release-polling").into_response(),
            Err(_)=>(StatusCode::UNPROCESSABLE_ENTITY,"The polling settings could not be saved. Check the credentials and Jenkins job, or wait for the in-progress check.").into_response(),
        })
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn onboarding_action(
    State(workspace): State<Workspace>,
    uri: Uri,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::onboarding::Form>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        Ok(onboarding_submit(
            crate::console_changes::Store::Sqlite(db),
            &uri,
            &headers,
            &form,
            principal.role == "admin",
        ))
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Inventory queue unavailable.",
        ),
    }
}

pub(crate) fn onboarding_submit(
    mut store: crate::console_changes::Store,
    uri: &Uri,
    headers: &HeaderMap,
    form: &crate::onboarding::Form,
    admin: bool,
) -> Response {
    let (purpose, operation) = if uri.path() == "/settings/onboarding-scan" {
        ("onboarding-scan", "scan")
    } else {
        ("onboarding-discover", "discover")
    };
    if !admin || !auth::valid_form_token(headers, purpose, &form._token) {
        return api_error(
            StatusCode::FORBIDDEN,
            "Administrator access and a current form token are required.",
        );
    }
    if !crate::onboarding::allowed_id(&form.id)
        || crate::console_changes::inventory::queue_connection(&mut store, &form.id, operation)
            .is_err()
    {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The connection is unavailable, its worker job is active, or it does not support this operation.",
        );
    }
    Redirect::to(&form.destination()).into_response()
}

async fn save_release_jenkins(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::jenkins_settings::Form>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !auth::valid_form_token(&headers, "settings-release-jenkins", &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        Ok(match crate::jenkins_settings::save(&db, &form) {
            Ok(()) => Redirect::to("/settings/release-polling#jenkins-credentials").into_response(),
            Err(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Enter a valid Jenkins base URL and a managed credential reference.",
            )
                .into_response(),
        })
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn build_executable(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    fields: Multipart,
) -> Response {
    use crate::executables::{
        Invalid,
        workflow::{BuildForm, sqlite},
    };
    let Ok(form) = BuildForm::read(fields).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid executable build form.");
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access required.",
            ));
        }
        if !auth::valid_form_token(&headers, "binary-build", &form.token) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your build form expired. Reload and retry.","code":"csrf_expired"
                })),
            )
                .into_response());
        }
        let destination = match sqlite::enqueue(&tx, &form, &principal.actor()) {
            Ok(destination) => destination,
            Err(error) => {
                if let Some(problem) = error.downcast_ref::<Invalid>() {
                    return Ok((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"error":problem.message,"field":problem.field})),
                    )
                        .into_response());
                }
                return Err(error);
            }
        };
        tx.commit()?;
        Ok(
            if headers
                .get(header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|accept| accept.contains("application/json"))
            {
                Json(json!({"redirect":destination})).into_response()
            } else {
                Redirect::to(&destination).into_response()
            },
        )
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Executable build queue unavailable.",
        ),
    }
}

async fn download_executable(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access required.",
            ));
        }
        let Some((name, bytes)) = crate::executables::workflow::sqlite::download(&db, &id)? else {
            return Ok(api_error(
                StatusCode::NOT_FOUND,
                "Approve a verified executable before downloading it.",
            ));
        };
        let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))?;
        Ok((
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (header::CONTENT_DISPOSITION, disposition),
            ],
            bytes,
        )
            .into_response())
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Executable download unavailable.",
        ),
    }
}

async fn verify_executable(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut fields: Multipart,
) -> Response {
    use crate::executables::workflow::{Installation, sqlite};
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(token) = multipart_token(&mut fields).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access required.",
            ));
        }
        if !auth::valid_form_token(&headers, &format!("verify-binary-{id}"), &token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({
                "error":"Your verification form expired. Reload and retry.","code":"csrf_expired"
            }))).into_response());
        }
        Ok(match sqlite::verify_installation(&mut db, &id)? {
            Installation::Recorded => {
                Json(json!({"redirect":format!("/remediations/{id}#binary-installation")}))
                    .into_response()
            }
            Installation::Held(reason) => api_error(StatusCode::UNPROCESSABLE_ENTITY, reason),
            Installation::Missing => {
                api_error(StatusCode::NOT_FOUND, "Executable remediation not found.")
            }
        })
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Installation verification unavailable.",
        ),
    }
}

async fn save_executable(State(workspace): State<Workspace>, request: Request) -> Response {
    use crate::executables::{Form, Invalid};
    let headers = request.headers().clone();
    let multipart = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("multipart/form-data"));
    let form = if multipart {
        match Multipart::from_request(request, &workspace).await {
            Ok(fields) => Form::multipart(fields).await.ok(),
            Err(_) => None,
        }
    } else {
        axum::Form::<Form>::from_request(request, &workspace)
            .await
            .ok()
            .map(|form| form.0)
    };
    let Some(form) = form else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Invalid executable registration form.",
        );
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(actor) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if actor.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        if !auth::valid_form_token(&headers, "binary-save", &form._token) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your settings session expired. Try again.",
                    "code":"csrf_expired",
                })),
            )
                .into_response());
        }
        let wants_json = headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|accept| accept.contains("application/json"));
        match crate::executables::save_sqlite(&mut db, &form) {
            Ok(destination) if wants_json => {
                Ok(Json(json!({"redirect":destination})).into_response())
            }
            Ok(destination) => Ok(Redirect::to(&destination).into_response()),
            Err(error) => {
                if let Some(problem) = error.downcast_ref::<Invalid>() {
                    return Ok((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"error":problem.message,"field":problem.field})),
                    )
                        .into_response());
                }
                Err(error)
            }
        }
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Executable registration is unavailable.",
        ),
    }
}

async fn save_vm_package(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    request: Request,
) -> Response {
    use crate::vm_packages::Form;
    if !asset_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Linux host not found.");
    }
    let multipart = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("multipart/form-data"));
    let form = if multipart {
        match Multipart::from_request(request, &workspace).await {
            Ok(fields) => Form::multipart(fields).await.ok(),
            Err(_) => None,
        }
    } else {
        axum::Form::<Form>::from_request(request, &workspace)
            .await
            .ok()
            .map(|form| form.0)
    };
    let Some(form) = form else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid package update form.");
    };
    let query: read_api::Query =
        serde_urlencoded::from_str(uri.query().unwrap_or_default()).unwrap_or_default();
    let finding = query
        .get("finding")
        .filter(|finding| asset_id(finding))
        .map_or_else(String::new, |finding| format!("?finding={finding}"));
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(actor) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if actor.role != "admin"
            || !auth::valid_form_token(&headers, &format!("vm-package-{id}"), &form._token)
        {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access and a current form token are required.",
            ));
        }
        if let Err(error) = crate::vm_packages::mutate_sqlite(&mut db, &id, &form, &actor.username)
        {
            if error.is::<rusqlite::Error>() || error.is::<serde_json::Error>() {
                return Err(error);
            }
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                &error.to_string(),
            ));
        }
        let destination = format!("/assets/{id}{finding}#package-updates");
        let json_requested = headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|accept| accept.contains("application/json"));
        Ok(if json_requested {
            Json(json!({"redirect":destination})).into_response()
        } else {
            Redirect::to(&destination).into_response()
        })
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Package update operation unavailable.",
        ),
    }
}

async fn save_asset_schedule(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::asset_schedules::Form>,
) -> Response {
    let result=tokio::task::spawn_blocking(move || -> Result<Response,approval::Error>{
        let mut db=database::open(&workspace.database)?;
        let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal)=auth::principal(&tx,&headers)? else{return Ok(Redirect::to("/login").into_response());};
        if principal.role!="admin" || !auth::valid_form_token(&headers,"settings-asset-schedule",&form._token){
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        if !asset_id(&form.asset)||!crate::asset_schedules::save(&tx,&form)?{
            return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"Choose an image or repository and an interval between 5 minutes and 30 days. Active scans must finish before editing."));
        }
        tx.commit()?;
        Ok(Redirect::to("/settings/scanning#saved-scan-schedules").into_response())
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The asset scan schedule could not be saved.",
        ),
    }
}

async fn import_ansible_inventory(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    use crate::ansible_inventory::{Inventory, Upload};
    let upload = match Upload::multipart(multipart).await {
        Ok(upload) => upload,
        Err((status, message)) => return api_error(status, message),
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        let token = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !auth::valid_form_token(&headers, "settings-ansible-inventory", token) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your settings session expired. Reload the page and try again.",
                    "code":"csrf_expired",
                })),
            )
                .into_response());
        }
        let inventory = match Inventory::read(&upload) {
            Ok(inventory) => inventory,
            Err(message) => return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, message)),
        };
        Ok(Json(inventory.save_sqlite(&mut db)?).into_response())
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not save the inventory. Try again.",
        ),
    }
}

async fn save_cloud_discovery(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::delivery_discovery::cloud::Form>,
) -> Response {
    save_delivery_settings(
        workspace, headers, form._token.clone(), "settings-cloud-discovery",
        "/settings/delivery-discovery#cloud-discovery",
        "Enter a valid AWS account and region, Azure subscription, or Google Cloud project, and select a credential source.",
        move |tx| crate::delivery_discovery::cloud::save_sqlite(tx, &form),
    ).await
}

async fn save_delivery_adoption(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::delivery_discovery::adoption::Form>,
) -> Response {
    save_delivery_settings(
        workspace,
        headers,
        form._token.clone(),
        "settings-delivery-adoption",
        crate::delivery_discovery::PATH,
        "Choose a current delivery observation and enter valid connection settings.",
        move |tx| crate::delivery_discovery::adoption::save_sqlite(tx, &form),
    )
    .await
}

async fn save_delivery_settings(
    workspace: Workspace,
    headers: HeaderMap,
    token: String,
    purpose: &'static str,
    destination: &'static str,
    invalid: &'static str,
    save: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<(), approval::Error> + Send + 'static,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin" || !auth::valid_form_token(&headers, purpose, &token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if save(&tx).is_err() {
            return Ok((StatusCode::UNPROCESSABLE_ENTITY, invalid).into_response());
        }
        tx.commit()?;
        Ok(Redirect::to(destination).into_response())
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn save_linux_hosts(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::linux_hosts::Form>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin" || !auth::valid_form_token(&headers, "settings-linux-hosts", &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Err(error) = crate::linux_hosts::save_sqlite(&tx, &form, "discover") {
            if error.downcast_ref::<rusqlite::Error>().is_some() {
                return Err(error);
            }
            return Ok((StatusCode::UNPROCESSABLE_ENTITY,
                "Check the SSH destination, port, managed credential reference, and scan interval. Collect Linux inventory before requesting Docker inventory.").into_response());
        }
        tx.commit()?;
        Ok(Redirect::to(crate::linux_hosts::PATH).into_response())
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn save_docker_hosts(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::docker_inventory::Form>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin" || !auth::valid_form_token(&headers, "settings-docker-hosts", &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if crate::docker_inventory::save_sqlite(&tx, &form).is_err() {
            return Ok((StatusCode::UNPROCESSABLE_ENTITY,
                "Check the Docker context, label, and source repository. Wait for any active discovery before editing.").into_response());
        }
        tx.commit()?;
        Ok(Redirect::to(crate::docker_inventory::PATH).into_response())
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn registry_cleanup(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    Path(action): Path<String>,
    axum::Form(form): axum::Form<crate::registry_cleanup::Form>,
) -> Response {
    tokio::task::spawn_blocking(move || -> Result<Response, crate::secrets::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin" || !auth::valid_form_token(&headers, "settings-registry-cleanup", &form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let destination = match action.as_str() {
            "propose" | "approve" | "cancel" => {
                let Ok(id) = crate::registry_cleanup::sqlite::mutate(&tx, &action, &form, &principal.username) else {
                    return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, "The cleanup request could not be updated. Check its current state, registry settings, and runtime observations."));
                };
                format!("/settings/registry-cleanup?request={id}#cleanup-request")
            }
            "configure" | "disconnect" => {
                if crate::registry_cleanup::sqlite::configure(&tx, &form, action == "disconnect").is_err() {
                    return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, "Enter a registry host, supported API, and managed cleanup credential."));
                }
                "/settings/registry-cleanup#cleanup-credentials".to_owned()
            }
            _ => return Ok(StatusCode::NOT_FOUND.into_response()),
        };
        tx.commit()?;
        Ok(Redirect::to(&destination).into_response())
    }).await.ok().and_then(Result::ok)
        .unwrap_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "Could not update registry cleanup."))
}

async fn save_registry_image(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::registry_settings::Form>,
) -> Response {
    let result=tokio::task::spawn_blocking(move || -> Result<Response,approval::Error> {
        let mut db=database::open(&workspace.database)?;
        let Some(principal)=auth::principal(&db,&headers)? else{return Ok(Redirect::to("/login").into_response());};
        if principal.role!="admin" || !auth::valid_form_token(&headers,"settings-registry-image",&form._token) {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        Ok(match crate::registry_settings::save(&mut db,&form) {
            Ok(())=>Redirect::to("/settings/registry-images").into_response(),
            Err(_)=>(StatusCode::UNPROCESSABLE_ENTITY,"The image could not be saved or queued. Check its digest, platform, credential reference, and interval.").into_response()
        })
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn save_registry_credential(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::registry_settings::CredentialForm>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !auth::valid_form_token(&headers, "settings-registry-credential", &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        Ok(
            match crate::registry_settings::save_credential_sqlite(&db, &form) {
                Ok(()) => Redirect::to("/settings/registry-images#registry-host-credentials")
                    .into_response(),
                Err(_) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Enter a TLS registry host and a managed credential reference.",
                )
                    .into_response(),
            },
        )
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn save_cluster(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::cluster_settings::Form>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !auth::valid_form_token(&headers, "settings-cluster-worker", &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        Ok(match crate::cluster_settings::save(&mut db, &form) {
            Ok(_) => Redirect::to("/app/clusters").into_response(),
            Err(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "The connection could not be saved. Check its context and namespace selection.",
            )
                .into_response(),
        })
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn save_manager(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::secrets::ManagerInput>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !auth::valid_form_token(&headers, "settings-secret-manager", &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        Ok(match crate::secrets::configure(&mut db, &form) {
            Ok(()) => Redirect::to("/settings/secrets").into_response(),
            Err(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "The secrets manager could not be saved. Check its name, scope, URL and token.",
            )
                .into_response(),
        })
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn save_repository_link(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<crate::repository_links::Form>,
) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !auth::valid_form_token(&headers, "settings-link", &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        if !asset_id(&form.asset) || !asset_id(&form.repository) {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose valid inventory asset IDs.",
            ));
        }
        let Some(destination) = crate::repository_links::save(&tx, &form)? else {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose an eligible asset and a registered source repository.",
            ));
        };
        tx.commit()?;
        Ok(Redirect::to(&destination).into_response())
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The repository link could not be saved.",
        ),
    }
}

async fn test_repository(
    state: State<Workspace>,
    headers: HeaderMap,
    form: Json<crate::kubernetes::discovery::check::Lookup>,
) -> Response {
    kubernetes_lookup(state, Path("repository".into()), headers, form).await
}

async fn kubernetes_lookup(
    State(workspace): State<Workspace>,
    Path(action): Path<String>,
    headers: HeaderMap,
    Json(form): Json<crate::kubernetes::discovery::check::Lookup>,
) -> Response {
    use crate::kubernetes::discovery::check;
    tokio::task::spawn_blocking(move || -> Result<Response, crate::kubernetes::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        let token = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let valid = if action == "repository" {
            connections::valid_token(&headers, token)
        } else {
            auth::valid_form_token(&headers, "settings-cluster-worker", token)
        };
        if principal.role != "admin" || !valid {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access and a current form token are required.",
            ));
        }
        let selection = match form.selection(&action) {
            Ok(selection) => selection,
            Err(error) => {
                return Ok(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &error.to_string(),
                ));
            }
        };
        let id = check::enqueue_sqlite(&tx, &action, selection, &principal.actor())?;
        tx.commit()?;
        Ok(check::pending_response(&id, &json!("queued")))
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not queue the connection check.",
        )
    })
}

async fn connection_check_status(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    use crate::kubernetes::discovery::check;
    tokio::task::spawn_blocking(move || -> Result<Response, crate::kubernetes::Error> {
        let db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in to continue."));
        };
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access is required.",
            ));
        }
        Ok(check::status_response(
            &id,
            check::sqlite_status(&db, &id, &principal.actor())?,
        ))
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not read the connection check.",
        )
    })
}

#[derive(serde::Deserialize)]
struct ClusterCheckForm {
    id: String,
    _token: String,
}

async fn check_saved_cluster(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<ClusterCheckForm>,
) -> Response {
    tokio::task::spawn_blocking(move || -> Result<Response, crate::kubernetes::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {
            return Ok(Redirect::to("/login").into_response());
        };
        if principal.role != "admin"
            || !auth::valid_form_token(&headers, "settings-cluster-worker", &form._token)
        {
            return Ok(StatusCode::FORBIDDEN.into_response());
        }
        let Ok(id) = crate::kubernetes::discovery::check::enqueue_sqlite_cluster(&tx, &form.id, &principal.actor()) else {
            return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY, "Choose a saved Kubernetes connection with a valid context and namespace selection."));
        };
        tx.commit()?;
        Ok(Redirect::to(&format!("/app/queue?check_id={id}#connection-checks/{id}")).into_response())
    }).await.ok().and_then(Result::ok)
        .unwrap_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "Could not queue the cluster check."))
}

async fn save_connection(
    State(workspace): State<Workspace>,
    headers: HeaderMap,
    form: Multipart,
) -> Response {
    connections::submit(workspace.database, headers, form).await
}

async fn release_tracking(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Release tracking unavailable.");
    }
    let Ok(fields) = tracking_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result=tokio::task::spawn_blocking(move || -> Result<Response,approval::Error>{
        let operation = fields["operation"].as_str().unwrap_or_default();
        let token = fields["_token"].as_str().unwrap_or_default();
        let mut db=database::open(&workspace.database)?;
        let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal)=auth::principal(&tx,&headers)? else{return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));};
        if !matches!(principal.role.as_str(),"admin"|"operator") || operation=="pause"&&principal.role!="admin" {
            return Ok(api_error(StatusCode::FORBIDDEN,"This dashboard role cannot change release polling."));
        }
        if !auth::valid_form_token(&headers,&format!("release-tracking-{id}"),token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your remediation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        if operation=="save" {
            let Ok(form)=tracking_save_form(&id,fields) else {
                return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"Supply the tracker settings and their current settings version."));
            };
            return Ok(match crate::release_settings::save_sqlite(&tx,&form) {
                Ok(_) => { tx.commit()?; tracking_saved() },
                Err(error) => tracking_save_error(error.as_ref()),
            });
        }
        let (deadline,message)=match operation{
            "check"=>(tx.query_row("SELECT unixepoch()",[],|row|row.get::<_,i64>(0))?,"Release check queued for the next poll."),
            "pause"=>(0,"Release polling paused."),
            _=>return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"Choose a supported polling action.")),
        };
        if !crate::release_poll::set_schedule(&tx, &id, deadline)? {
            return Ok(api_error(StatusCode::CONFLICT,"This tracker is unavailable, complete, or already being checked."));
        }
        tx.commit()?;
        Ok(Json(json!({"message":message})).into_response())
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Release polling is unavailable.",
        ),
    }
}

pub(crate) async fn tracking_fields(
    form: &mut Multipart,
) -> Result<Value, axum::extract::multipart::MultipartError> {
    let mut fields = serde_json::Map::new();
    while let Some(field) = form.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        if matches!(
            name.as_str(),
            "_token"
                | "operation"
                | "_settings_version"
                | "bitbucket_credential"
                | "jenkins_job"
                | "jenkins_credential"
                | "registry_credential"
                | "infra_connection"
                | "infra_branch"
                | "infra_file"
                | "application"
                | "namespace"
                | "cluster_connection"
                | "deployment"
                | "container"
        ) {
            fields.insert(name, json!(field.text().await?));
        }
    }
    Ok(Value::Object(fields))
}

pub(crate) fn tracking_save_form(
    id: &str,
    mut fields: Value,
) -> Result<crate::release_settings::Form, ()> {
    if !fields["_settings_version"].as_str().is_some_and(asset_id) {
        return Err(());
    }
    fields["change"] = json!(id);
    let mut form: crate::release_settings::Form = serde_json::from_value(fields).map_err(|_| ())?;
    form.preserve_schedule = true;
    Ok(form)
}

pub(crate) fn tracking_saved() -> Response {
    Json(json!({"message":"Tracking settings saved."})).into_response()
}

pub(crate) fn tracking_save_error(error: &(dyn std::error::Error + 'static)) -> Response {
    if error.is::<crate::release_settings::SettingsConflict>() {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error":error.to_string(),"code":"release_tracking_settings_conflict"})),
        )
            .into_response();
    }
    api_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "The tracker could not be saved. Check its settings or wait for the in-progress release check.",
    )
}

async fn pull_request_action(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(fields) = pull_request_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access required.",
            ));
        }
        let field = |name| fields.get(name).map_or("", String::as_str);
        if !auth::valid_form_token(&headers, &format!("pull-request-{id}"), field("_token")) {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Your remediation form expired. Reload the page and try again.",
            ));
        }
        let operation = field("operation");
        let outcome = match operation {
            "publish" => {
                crate::publication::publish(&mut db, &id, field("connection"), field("base"))
                    .map(|_| ())
            }
            "merge" | "check_merge" => crate::publication::merge(
                &mut db,
                &id,
                field("connection"),
                operation == "check_merge",
            ),
            _ => {
                return Ok(api_error(
                    StatusCode::BAD_REQUEST,
                    "Choose a pull request action.",
                ));
            }
        };
        Ok(match outcome {
            Ok(_) => {
                Json(json!({"redirect":format!("/remediations/{id}#pull-request")})).into_response()
            }
            Err(error) if error.is::<rusqlite::Error>() || error.is::<serde_json::Error>() => {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The pull request action is unavailable.",
                )
            }
            Err(error) => api_error(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string()),
        })
    })
    .await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The pull request action is unavailable.",
        ),
    }
}

pub(crate) async fn pull_request_fields(
    form: &mut Multipart,
) -> Result<HashMap<String, String>, axum::extract::multipart::MultipartError> {
    let mut fields = HashMap::new();
    while let Some(field) = form.next_field().await? {
        let name = field.name().unwrap_or_default().to_owned();
        if matches!(
            name.as_str(),
            "_token" | "operation" | "connection" | "base"
        ) {
            fields.insert(name, field.text().await?);
        }
    }
    Ok(fields)
}

async fn docker_deployment(
    State(workspace): State<Workspace>,
    Path((id, operation)): Path<(String, String)>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::deployment::{self, Outcome, StageOutcome};
    if !change_id(&id) || !matches!(operation.as_str(), "stage" | "observe" | "rollback") {
        return api_error(StatusCode::NOT_FOUND, "Deployment action not found.");
    }
    let Ok((token, resource)) = docker_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, deployment::Error> {
        let mut db = database::open(&workspace.database)?;
        let Some(principal) = auth::principal(&db, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(StatusCode::FORBIDDEN, "Operator access required."));
        }
        if operation == "rollback" && principal.role != "admin" {
            return Ok(api_error(StatusCode::FORBIDDEN, "Administrator access required."));
        }
        if !auth::valid_form_token(&headers, &format!("docker-{operation}-{id}"), &token) {
            return Ok(api_error(StatusCode::FORBIDDEN, "Your remediation form expired. Reload the page and try again."));
        }
        let redirect = || Json(json!({"redirect":format!("/remediations/{id}#docker-deployment")})).into_response();
        Ok(if operation == "stage" {
            match deployment::stage(&mut db, &id, resource.trim())? {
                StageOutcome::Missing => api_error(StatusCode::NOT_FOUND, "Remediation not found."),
                StageOutcome::Held { reason } => api_error(StatusCode::UNPROCESSABLE_ENTITY, reason),
                StageOutcome::Staged { .. } => redirect(),
            }
        } else if operation == "rollback" {
            use deployment::rollout::ResultState;
            match deployment::rollout::rollback(&mut db, &id)? {
                ResultState::Missing => api_error(StatusCode::NOT_FOUND, "Remediation not found."),
                ResultState::Held { reason } => api_error(StatusCode::UNPROCESSABLE_ENTITY, reason),
                ResultState::RolledBack => redirect(),
                ResultState::Deployed => api_error(StatusCode::INTERNAL_SERVER_ERROR, "The rollback result is unavailable."),
            }
        } else {
            match deployment::observe(&mut db, &id, resource.trim())? {
                Outcome::Missing => api_error(StatusCode::NOT_FOUND, "Remediation not found."),
                Outcome::Held { reason } | Outcome::InspectionFailed { reason } =>
                    api_error(StatusCode::UNPROCESSABLE_ENTITY, reason),
                Outcome::Unmatched => api_error(StatusCode::UNPROCESSABLE_ENTITY, "The container has not reached the expected running image. The observation was recorded."),
                Outcome::Verified => redirect(),
            }
        })
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The Docker deployment action is unavailable.",
        ),
    }
}

pub(crate) async fn docker_fields(
    form: &mut Multipart,
) -> Result<(String, String), axum::extract::multipart::MultipartError> {
    let (mut token, mut resource) = (String::new(), String::new());
    while let Some(field) = form.next_field().await? {
        match field.name() {
            Some("_token") => token = field.text().await?,
            Some("resource") => resource = field.text().await?,
            _ => {}
        }
    }
    Ok((token, resource))
}

async fn verify_iac(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok((token, connection)) = rollout_fields(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result=tokio::task::spawn_blocking(move || -> Result<Response,approval::Error> {
        let mut db=database::open(&workspace.database)?;
        let Some(principal)=auth::principal(&db,&headers)? else {return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));};
        if !matches!(principal.role.as_str(),"admin"|"operator") {return Ok(api_error(StatusCode::FORBIDDEN,"Operator access required."));}
        if !auth::valid_form_token(&headers,&format!("verify-iac-{id}"),&token) {
            return Ok((StatusCode::FORBIDDEN,Json(json!({"error":"Your remediation form expired. Try again.","code":"csrf_expired"}))).into_response());
        }
        Ok(rollout_response(&id, crate::kubernetes::verify_iac(&mut db,&id,&connection)?))
    }).await;
    match result {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The runtime check is unavailable.",
        ),
    }
}

pub(crate) async fn rollout_fields(
    form: &mut Multipart,
) -> Result<(String, String), axum::extract::multipart::MultipartError> {
    let (mut token, mut connection) = (String::new(), String::new());
    while let Some(field) = form.next_field().await? {
        match field.name() {
            Some("_token") => token = field.text().await?,
            Some("connection") => connection = field.text().await?,
            _ => {}
        }
    }
    Ok((token, connection))
}

pub(crate) fn rollout_response(id: &str, outcome: crate::kubernetes::Outcome) -> Response {
    use crate::kubernetes::Outcome::*;
    match outcome {
        Missing => api_error(StatusCode::NOT_FOUND, "Remediation not found."),
        Held { reason } => api_error(StatusCode::UNPROCESSABLE_ENTITY, reason),
        Verified | Unmatched | Unavailable { .. } => {
            Json(json!({"redirect":format!("/remediations/{id}#runtime-verification")}))
                .into_response()
        }
    }
}

async fn prepare(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    if !asset_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Finding not found.");
    }
    let Ok(form) = crate::docker_base::postgres::Form::read(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("application/json"));
    let response = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if !matches!(principal.role.as_str(), "admin" | "operator") {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Operator access required.",
            ));
        }
        if !auth::valid_form_token(&headers, &format!("prepare-{id}"), &form.token) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error":"Your preparation form expired. Try again.","code":"csrf_expired"
                })),
            )
                .into_response());
        }
        let docker = form.docker_base();
        let candidate = if docker {
            crate::docker_base::sqlite::enqueue(&tx, &id, &form, &principal.actor())?
        } else if !form.fixed.is_empty() {
            crate::iac_preparation::enqueue(&tx, &id, &form.fixed, &principal.actor())?
        } else {
            preparation::enqueue(&tx, &id, &principal.actor())?
        };
        let Some(change) = candidate else {
            return Ok(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                form.invalid_selection(),
            ));
        };
        tx.commit()?;
        preparation_response(&id, &change, wants_json)
    })
    .await;
    match response {
        Ok(Ok(response)) => response,
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Preparation unavailable.",
        ),
    }
}

pub(crate) fn preparation_response(
    finding: &str,
    change: &str,
    wants_json: bool,
) -> Result<Response, approval::Error> {
    let source = format!("/findings/{finding}");
    let query = serde_urlencoded::to_string([("from", source)])?;
    let destination = format!("/remediations/{change}?{query}#execution-timeline");
    Ok(if wants_json {
        Json(json!({"redirect":destination})).into_response()
    } else {
        Redirect::to(&destination).into_response()
    })
}

pub(crate) async fn multipart_token(
    form: &mut Multipart,
) -> Result<String, axum::extract::multipart::MultipartError> {
    let mut token = String::new();
    while let Some(field) = form.next_field().await? {
        if field.name() == Some("_token") {
            token = field.text().await?;
        }
    }
    Ok(token)
}

async fn retry_preparation(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(token) = multipart_token(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required."));};
        if !matches!(principal.role.as_str(), "operator" | "admin") { return Ok(api_error(StatusCode::FORBIDDEN, "Operator access required.")); }
        if !auth::valid_form_token(&headers, &format!("retry-preparation-{id}"), &token) {
            return Ok(expired_remediation_form());
        }
        let Some(next) = crate::retry::enqueue(&tx, &id, &principal.actor())? else {
            return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"The recorded preparation inputs are no longer available. Review the current finding before preparing another candidate."));
        };
        tx.commit()?;
        Ok(Json(json!({"redirect":format!("/remediations/{next}#execution-timeline")})).into_response())
    }).await;
    result.ok().and_then(Result::ok).unwrap_or_else(|| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Preparation retry unavailable.",
        )
    })
}

async fn queue_verification(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(token) = multipart_token(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        use rusqlite::OptionalExtension;
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else { return Ok(api_error(StatusCode::UNAUTHORIZED,"Sign in required.")); };
        if principal.role != "admin" { return Ok(api_error(StatusCode::FORBIDDEN,"Administrator access required.")); }
        if !auth::valid_form_token(&headers, &format!("independent-verification-{id}"), &token) {
            return Ok(expired_remediation_form());
        }
        let digest:Option<String>=tx.query_row("SELECT json_extract(data,'$.patch_sha256') FROM changes
           WHERE id=?1 AND status='awaiting_approval'
             AND (strategy IN ('npm','composer') OR (strategy='iac-image' AND json_extract(data,'$.native_iac_preparation')=1)
                  OR (strategy='standalone-binary' AND json_extract(data,'$.native_executable')=1)
                  OR (strategy='docker-base' AND json_extract(data,'$.native_docker_base')=1))
             AND json_type(data,'$.patch')='text' AND json_type(data,'$.patch_sha256')='text'",[&id],|row|row.get(0)).optional()?;
        let Some(digest)=digest else {return Ok(api_error(StatusCode::UNPROCESSABLE_ENTITY,"The candidate is unavailable for native independent verification."));};
        let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM rust_jobs WHERE kind='verify-dependency'
            AND finished_at IS NULL AND json_extract(payload,'$.id')=?1 AND json_extract(payload,'$.patch_sha256')=?2)",
            rusqlite::params![id,digest],|row|row.get(0))?;
        if !active {queue::enqueue(&tx,"jobs","verify-dependency",&json!({"id":id,"patch_sha256":digest}),crate::worker::now())?;}
        tx.commit()?;
        Ok(Json(json!({"redirect":format!("/remediations/{id}#approval")})).into_response())
    }).await;
    result.ok().and_then(Result::ok).unwrap_or_else(|| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Verification unavailable.",
        )
    })
}

async fn approve(
    State(workspace): State<Workspace>,
    Path(id): Path<String>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    if !change_id(&id) {
        return api_error(StatusCode::NOT_FOUND, "Remediation not found.");
    }
    let Ok(token) = multipart_token(&mut form).await else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid form.");
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Response, approval::Error> {
        let mut db = database::open(&workspace.database)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(principal) = auth::principal(&tx, &headers)? else {
            return Ok(api_error(StatusCode::UNAUTHORIZED, "Sign in required."));
        };
        if principal.role != "admin" {
            return Ok(api_error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        if !auth::valid_form_token(&headers, &format!("approve-{id}"), &token) {
            return Ok(expired_remediation_form());
        }
        Ok(approval_response(
            &id,
            approval::approve(tx, &id, &principal.actor())?,
        ))
    })
    .await;
    result
        .ok()
        .and_then(Result::ok)
        .unwrap_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "Approval unavailable."))
}

fn expired_remediation_form() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error":"Your remediation form expired. Try again.","code":"csrf_expired"})),
    )
        .into_response()
}

pub(crate) fn approval_response(id: &str, outcome: approval::Outcome) -> Response {
    match outcome {
        approval::Outcome::Approved { section } => {
            Json(json!({"redirect":format!("/remediations/{id}#{section}")})).into_response()
        }
        approval::Outcome::Missing => api_error(StatusCode::NOT_FOUND, "Remediation not found."),
        approval::Outcome::Held(reason) => api_error(StatusCode::UNPROCESSABLE_ENTITY, reason),
    }
}

pub(crate) fn asset_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn change_id(id: &str) -> bool {
    id.len() == 24
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

async fn application(
    State(workspace): State<Workspace>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let api = uri.path().starts_with("/api/");
    let workspace_for_query = workspace.clone();
    match tokio::task::spawn_blocking(move || {
        application_response(&workspace_for_query, &method, &uri, &headers, api)
    })
    .await
    {
        Ok(Ok(response)) => response,
        _ if api => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Dashboard data unavailable.",
        ),
        _ => page(
            &workspace,
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"view":"error","data":{"status":500}}),
        ),
    }
}

fn application_response(
    workspace: &Workspace,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    api: bool,
) -> Result<Response, Box<dyn std::error::Error + Send + Sync>> {
    let db = database::open(&workspace.database)?;
    let Some(principal) = auth::principal(&db, headers)? else {
        let initialized = auth::initialized(&db)?;
        return Ok(if api {
            (StatusCode::UNAUTHORIZED, Json(json!({
                "error":"Sign in to continue.", "login":if initialized {"/login"} else {"/setup"}
            }))).into_response()
        } else if initialized {
            let query = serde_urlencoded::to_string([("return", uri.to_string())])?;
            Redirect::to(&format!("/login?{query}")).into_response()
        } else {
            Redirect::to("/setup").into_response()
        });
    };
    let admin = principal.role == "admin";
    if api {
        if method != Method::GET {
            return Ok(api_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "Method not allowed.",
            ));
        }
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/assets/")
            .and_then(|path| path.strip_suffix("/package-update"))
        {
            if !admin {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Administrator access required.",
                ));
            }
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            let read = crate::database::read::Connection::Sqlite(&db);
            let Some(mut data) = crate::vm_packages::panel(&read, id, &query)? else {
                return Ok(api_error(
                    StatusCode::NOT_FOUND,
                    "Package updates unavailable.",
                ));
            };
            data["csrf"] = json!(auth::form_token(headers, &format!("vm-package-{id}")));
            return Ok(Json(data).into_response());
        }
        if uri.path() == "/api/binaries/build-token" {
            return Ok(if matches!(principal.role.as_str(), "admin" | "operator") {
                Json(json!({"binary-build":auth::form_token(headers,"binary-build")}))
                    .into_response()
            } else {
                api_error(StatusCode::FORBIDDEN, "Operator access required.")
            });
        }
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/remediations/")
            .and_then(|path| path.strip_suffix("/verify-binary-token"))
        {
            if !matches!(principal.role.as_str(), "admin" | "operator") {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Operator access required.",
                ));
            }
            if !change_id(id) || !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND strategy='standalone-binary'
                 AND status='approved' AND json_extract(data,'$.native_executable')=1)",
                [id], |row|row.get::<_,bool>(0),
            )? {
                return Ok(api_error(StatusCode::NOT_FOUND,"Approved executable remediation not found."));
            }
            let purpose = format!("verify-binary-{id}");
            return Ok(
                Json(json!({(purpose.clone()):auth::form_token(headers,&purpose)})).into_response(),
            );
        }
        if uri.path() == "/api/binaries/save-token" {
            return Ok(if admin {
                Json(json!({"binary-save":auth::form_token(headers,"binary-save")})).into_response()
            } else {
                api_error(StatusCode::FORBIDDEN, "Administrator access required.")
            });
        }
        if uri.path() == reference_check::PATH {
            return Ok(reference_check::token_response(headers, admin));
        }
        if uri.path() == "/api/settings/getting-started" {
            if !admin {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Administrator access required.",
                ));
            }
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            return Ok(Json(crate::onboarding::snapshot(
                &crate::database::read::Connection::Sqlite(&db),
                &query,
                headers,
            )?)
            .into_response());
        }
        if matches!(
            uri.path(),
            "/api/settings/inventory-picker" | "/api/settings/repository-link-assets"
        ) {
            if !admin {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Administrator access required.",
                ));
            }
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            let value = |key| query.get(key).map_or("", String::as_str);
            return Ok(
                match crate::repository_links::picker(
                    &db,
                    value("scope"),
                    value("q"),
                    value("page").parse().unwrap_or(1),
                )? {
                    Some(data) => Json(data).into_response(),
                    None => api_error(
                        StatusCode::BAD_REQUEST,
                        "Choose an inventory asset type or repository relationship.",
                    ),
                },
            );
        }
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/remediations/")
            .and_then(|path| path.strip_suffix("/retry-preparation-token"))
            .filter(|id| change_id(id))
        {
            if !matches!(principal.role.as_str(), "admin" | "operator") {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Operator access required.",
                ));
            }
            if !crate::retry::available(&db, id)? {
                return Ok(api_error(
                    StatusCode::NOT_FOUND,
                    "Preparation retry unavailable.",
                ));
            }
            let purpose = format!("retry-preparation-{id}");
            return Ok(
                Json(json!({purpose.clone():auth::form_token(headers,&purpose)})).into_response(),
            );
        }
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/remediations/")
            .and_then(|path| path.strip_suffix("/tracking-token"))
            .filter(|id| change_id(id))
        {
            if !matches!(principal.role.as_str(), "admin" | "operator") {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Operator access required.",
                ));
            }
            let valid: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM release_tracking WHERE id=?1)",
                [id],
                |row| row.get(0),
            )?;
            if !valid {
                return Ok(api_error(
                    StatusCode::NOT_FOUND,
                    "Release tracking unavailable.",
                ));
            }
            let purpose = format!("release-tracking-{id}");
            return Ok(
                Json(json!({purpose.clone():auth::form_token(headers,&purpose)})).into_response(),
            );
        }
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/remediations/")
            .and_then(|path| path.strip_suffix("/verify-iac-token"))
            .filter(|id| change_id(id))
        {
            if !matches!(principal.role.as_str(), "admin" | "operator") {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Operator access required.",
                ));
            }
            let valid: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND strategy='iac-image')",
                [id],
                |row| row.get(0),
            )?;
            if !valid {
                return Ok(api_error(StatusCode::NOT_FOUND, "Remediation not found."));
            }
            let purpose = format!("verify-iac-{id}");
            return Ok(
                Json(json!({purpose.clone():auth::form_token(headers,&purpose)})).into_response(),
            );
        }
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/findings/")
            .and_then(|path| path.strip_suffix("/prepare-token"))
            .filter(|id| asset_id(id))
        {
            if !matches!(principal.role.as_str(), "admin" | "operator") {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Operator access required.",
                ));
            }
            if preparation::plan(&db, id)?.is_none()
                && crate::iac_preparation::plan(&db, id)?.is_none()
                && crate::docker_base::sqlite::plan(&db, id)?.is_none()
            {
                return Ok(api_error(
                    StatusCode::NOT_FOUND,
                    "Finding preparation unavailable.",
                ));
            }
            let purpose = format!("prepare-{id}");
            return Ok(
                Json(json!({purpose.clone():auth::form_token(headers,&purpose)})).into_response(),
            );
        }
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/remediations/")
            .and_then(|path| path.strip_suffix("/approval-tokens"))
            .filter(|id| change_id(id))
        {
            if !admin {
                return Ok(api_error(
                    StatusCode::FORBIDDEN,
                    "Administrator access required.",
                ));
            }
            let exists: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM changes WHERE id = ?1)",
                [id],
                |row| row.get(0),
            )?;
            if !exists {
                return Ok(api_error(StatusCode::NOT_FOUND, "Remediation not found."));
            }
            let approve = format!("approve-{id}");
            let independent = format!("independent-verification-{id}");
            return Ok(
                Json(json!({approve.clone():auth::form_token(headers,&approve),
                independent.clone():auth::form_token(headers,&independent)}))
                .into_response(),
            );
        }
        let query =
            serde_urlencoded::from_str::<HashMap<String, String>>(uri.query().unwrap_or_default())?;
        if let Some(id) = uri
            .path()
            .strip_prefix("/api/remediations/")
            .filter(|id| change_id(id))
        {
            return Ok(
                match remediation(&db, id, &query, &principal.role, headers)? {
                    Some((data, csrf)) => {
                        let known = query.get("known").map(String::as_str);
                        if known.is_some() && known == data["progress"]["version"].as_str() {
                            Json(json!({"unchanged":true})).into_response()
                        } else {
                            Json(json!({"data":data,"csrf":csrf})).into_response()
                        }
                    }
                    None => api_error(StatusCode::NOT_FOUND, "Remediation not found."),
                },
            );
        }
        if uri.path() == "/api/queue" {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            let data = queue::dashboard::snapshot(
                &db,
                &query.into_iter().collect(),
                now,
                admin.then_some(principal.username.as_str()),
            )?;
            return Ok(Json(data).into_response());
        }
        return Ok(match read_api::handle(&db, uri.path(), &query, admin)? {
            Some((status, data)) => (
                StatusCode::from_u16(status)?,
                [(header::CACHE_CONTROL, "no-store")],
                Json(data),
            )
                .into_response(),
            None => api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "This API is unavailable in the Rust server.",
            ),
        });
    }
    if method != Method::GET && method != Method::HEAD {
        return Ok(page(
            workspace,
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"view":"error","data":{"status":405}}),
        ));
    }
    if let Some(id) = uri
        .path()
        .strip_prefix("/assets/")
        .and_then(|path| path.strip_suffix("/sbom"))
        .filter(|id| asset_id(id))
    {
        return Ok(match read_api::asset_sbom(&db, id)? {
            Some(sbom) => sbom_download(sbom),
            None => page(
                workspace,
                StatusCode::NOT_FOUND,
                json!({"view":"error","data":{"status":404}}),
            ),
        });
    }
    if let Some(id) = uri
        .path()
        .strip_prefix("/remediations/")
        .and_then(|path| path.strip_suffix("/patch"))
        .filter(|id| change_id(id))
    {
        if principal.role == "viewer" {
            return Ok(page(
                workspace,
                StatusCode::FORBIDDEN,
                json!({"view":"error","data":{"status":403}}),
            ));
        }
        return Ok(match read_api::remediation_patch(&db, id)? {
            Some(patch) => patch_download(id, patch),
            None => page(
                workspace,
                StatusCode::NOT_FOUND,
                json!({"view":"error","data":{"status":404}}),
            ),
        });
    }
    let mut data = json!({});
    let mut csrf = json!({});
    let view = match uri.path() {
        "/" => {
            data = read_api::overview(&db, admin)?;
            "overview"
        }
        "/findings" => {
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            if let Some(destination) = read_api::finding_redirect(&db, &query)? {
                return Ok(Redirect::to(&destination).into_response());
            }
            data = read_api::findings(&db, &query)?;
            "findings"
        }
        path if path.strip_prefix("/findings/").is_some_and(asset_id) => {
            let id = path.trim_start_matches("/findings/");
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            let Some(mut finding) = read_api::finding(&db, id, &query)? else {
                return Ok(page(
                    workspace,
                    StatusCode::NOT_FOUND,
                    json!({"view":"error","data":{"status":404}}),
                ));
            };
            if matches!(principal.role.as_str(), "admin" | "operator")
                && let Some(plan) = preparation::plan(&db, id)?
            {
                let purpose = format!("prepare-{id}");
                finding["preparation"] = json!({"strategy":plan.strategy(), "action":format!("/findings/{id}/prepare"),
                    "token_scope":purpose,"token_url":format!("/api/findings/{id}/prepare-token")});
                csrf = json!({"prepare":auth::form_token(headers,&purpose)});
            }
            if finding["preparation"].is_null()
                && matches!(principal.role.as_str(), "admin" | "operator")
                && let Some(target) = crate::docker_base::sqlite::plan(&db, id)?
            {
                let purpose = format!("prepare-{id}");
                let context = crate::docker_base::postgres::default_context(&target.source);
                let overlay = crate::docker_base::postgres::overlay_available(&target);
                let overlay_base = crate::docker_base::sqlite::verified_overlay_base(&db, &target)?;
                finding["preparation"] = json!({"strategy":"docker-base","native_docker_base":true,"overlay_available":overlay,"overlay_base":overlay_base,
                    "action":format!("/findings/{id}/prepare"),"token_scope":purpose,"token_url":format!("/api/findings/{id}/prepare-token"),
                    "source":target.source,"default_context":context,
                    "repository":{"name":target.name,"url":format!("/assets/{}",target.source.repository)}});
                csrf = json!({"prepare":auth::form_token(headers,&purpose)});
            }
            if finding["preparation"].is_null()
                && matches!(principal.role.as_str(), "admin" | "operator")
                && let Some(target) = crate::iac_preparation::plan(&db, id)?
            {
                let replacements = crate::iac_preparation::replacements(&db, &target)?;
                let purpose = format!("prepare-{id}");
                finding["preparation"] = json!({"strategy":"iac-image","action":format!("/findings/{id}/prepare"),
                    "token_scope":purpose,"token_url":format!("/api/findings/{id}/prepare-token"),
                    "source":target,"repository":{"name":target.repository_name,"url":format!("/assets/{}",target.repository_id)},
                    "recorded_replacements":replacements});
                csrf = json!({"prepare":auth::form_token(headers,&purpose)});
            }
            if admin {
                use rusqlite::OptionalExtension;
                let image: Option<String> = db.query_row(
                    "SELECT a.id FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.id=?1 AND a.kind='image'",
                    [id], |row| row.get(0),
                ).optional()?;
                if let Some(asset) = image {
                    let from = format!("/findings/{id}");
                    let context =
                        serde_urlencoded::to_string([("asset", &asset), ("from", &from)])?;
                    finding["cleanup_url"] = json!(format!(
                        "/settings/registry-cleanup?{context}#cleanup-artifact"
                    ));
                }
                finding["package_update_url"] = json!(crate::vm_packages::finding_url(
                    &crate::database::read::Connection::Sqlite(&db),
                    id,
                )?);
            }
            data = finding;
            "finding"
        }
        path @ ("/binaries" | "/settings/executables") => {
            let settings = path == "/settings/executables";
            if settings && !admin {
                return Ok(page(
                    workspace,
                    StatusCode::FORBIDDEN,
                    json!({"view":"error","data":{"status":403}}),
                ));
            }
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            match crate::executables::page_sqlite(&db, &query, settings, admin)? {
                crate::executables::Page::Data(payload) => {
                    data = payload;
                    if settings {
                        csrf["save"] = json!(auth::form_token(headers, "binary-save"));
                        "settings-executables"
                    } else {
                        if matches!(principal.role.as_str(), "admin" | "operator") {
                            data["build_action"] = json!("/binaries/build");
                            data["build_token_url"] = json!("/api/binaries/build-token");
                            csrf["build"] = json!(auth::form_token(headers, "binary-build"));
                        }
                        "binaries"
                    }
                }
                crate::executables::Page::Redirect(path) => {
                    return Ok(Redirect::to(&path).into_response());
                }
            }
        }
        "/assets" | "/app/assets" => "assets",
        path if path.starts_with("/assets/") && path.ends_with("/package-updates") => {
            if !admin {
                return Ok(page(
                    workspace,
                    StatusCode::FORBIDDEN,
                    json!({"view":"error","data":{"status":403}}),
                ));
            }
            let id = path
                .trim_start_matches("/assets/")
                .trim_end_matches("/package-updates");
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            let read = crate::database::read::Connection::Sqlite(&db);
            let Some(history) = crate::vm_packages::history(&read, id, &query)? else {
                return Ok(page(
                    workspace,
                    StatusCode::NOT_FOUND,
                    json!({"view":"error","data":{"status":404}}),
                ));
            };
            data = history;
            "vm-package-history"
        }
        path if path.strip_prefix("/assets/").is_some_and(asset_id) => {
            let id = path.trim_start_matches("/assets/");
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            let Some(mut asset) = read_api::asset(&db, id, &query, admin)? else {
                return Ok(page(
                    workspace,
                    StatusCode::NOT_FOUND,
                    json!({"view":"error","data":{"status":404}}),
                ));
            };
            if admin {
                let read = crate::database::read::Connection::Sqlite(&db);
                if let Some(panel) = crate::vm_packages::panel(&read, id, &query)? {
                    asset["package_updates"] = panel;
                    csrf["vm-package"] =
                        json!(auth::form_token(headers, &format!("vm-package-{id}")));
                }
            }
            if admin && asset["asset"]["kind"] == "binary" {
                asset["urls"]["manage"] = json!(crate::executables::manage(id));
            }
            auth::asset_scan_action(
                &mut asset,
                id,
                query.get("scan_request").map(String::as_str),
                &principal.role,
                headers,
                &mut csrf,
            );
            data = asset;
            "asset"
        }
        path if path.strip_prefix("/remediations/").is_some_and(change_id) => {
            let id = path.trim_start_matches("/remediations/");
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            let Some((payload, tokens)) = remediation(&db, id, &query, &principal.role, headers)?
            else {
                return Ok(page(
                    workspace,
                    StatusCode::NOT_FOUND,
                    json!({"view":"error","data":{"status":404}}),
                ));
            };
            data = payload;
            csrf = tokens;
            "change"
        }
        "/remediations" | "/app/remediations" => "remediations",
        "/app/profile" | "/account" => "profile",
        "/app/queue" => "queue",
        "/fleet" | "/app/fleet" => "fleet",
        "/settings" if admin => "settings",
        "/settings/getting-started" if admin => {
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            data = crate::onboarding::snapshot(
                &crate::database::read::Connection::Sqlite(&db),
                &query,
                headers,
            )?;
            "settings-getting-started"
        }
        "/settings/connections" if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = connections::data(
                &db,
                query.get("edit").map(String::as_str),
                query.get("result").map(String::as_str),
            )?;
            let value = |key| query.get(key).map_or("", String::as_str);
            data["repository_link"] = crate::repository_links::form_data(
                &db,
                value("link_asset"),
                value("link_repository"),
                value("relationship"),
            )?;
            data["repository_picker"] = json!("/api/settings/inventory-picker");
            data["connection_filters"] = json!({});
            csrf = json!({"connections":connections::token(headers),"link":auth::form_token(headers,"settings-link")});
            csrf["manager-test"] = json!(auth::form_token(headers, reference_check::PURPOSE));
            "settings-local-repositories"
        }
        crate::compatibility::PATH if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            let saved =
                crate::compatibility::load(&crate::database::read::Connection::Sqlite(&db))?;
            data = crate::compatibility::dashboard(&saved, query.get("result").map(String::as_str));
            csrf = json!({"compatibility":auth::form_token(headers,"settings-compatibility")});
            "settings-compatibility"
        }
        "/settings/release-polling" if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = crate::release_settings::data(&db, query.get("edit").map(String::as_str))?;
            data["jenkins"] = json!(crate::jenkins_settings::dashboard(
                &crate::database::read::Connection::Sqlite(&db)
            )?);
            crate::jenkins_settings::editor(&mut data, query.get("jenkins").map(String::as_str));
            csrf = json!({"release":auth::form_token(headers,"settings-release-polling"),
                "jenkins":auth::form_token(headers,"settings-release-jenkins")});
            "release-polling"
        }
        "/settings/scanning" if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = crate::asset_schedules::data(
                &db,
                query.get("asset").map_or("", String::as_str),
                query
                    .get("page")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(1),
            )?;
            csrf = json!({"schedule":auth::form_token(headers,"settings-asset-schedule")});
            "asset-schedules"
        }
        crate::delivery_discovery::PATH if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = crate::delivery_discovery::settings_sqlite(&db)?;
            crate::jenkins_settings::editor(&mut data, query.get("jenkins").map(String::as_str));
            csrf["adoption"] = json!(auth::form_token(headers, "settings-delivery-adoption"));
            csrf["cloud"] = json!(auth::form_token(headers, "settings-cloud-discovery"));
            "native-delivery-discovery"
        }
        crate::linux_hosts::PATH if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = crate::linux_hosts::settings(
                &crate::database::read::Connection::Sqlite(&db),
                query.get("edit").map(String::as_str),
            )?;
            let count = |key| {
                query
                    .get(key)
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|value| *value <= 1000)
            };
            if let (Some(added), Some(existing), Some(skipped)) =
                (count("added"), count("existing"), count("skipped"))
            {
                data["import"] = json!({"added":added,"existing":existing,"skipped":skipped});
            }
            csrf["ansible_inventory"] =
                json!(auth::form_token(headers, "settings-ansible-inventory"));
            csrf["host"] = json!(auth::form_token(headers, "settings-linux-hosts"));
            csrf["manager-test"] = json!(auth::form_token(headers, reference_check::PURPOSE));
            "linux-hosts"
        }
        crate::docker_inventory::PATH if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = crate::docker_inventory::settings(
                &crate::database::read::Connection::Sqlite(&db),
                query.get("edit").map(String::as_str),
            )?;
            csrf["docker"] = json!(auth::form_token(headers, "settings-docker-hosts"));
            "docker-hosts"
        }
        "/settings/registry-cleanup" if admin => {
            data = crate::registry_cleanup::sqlite::dashboard(
                &db,
                &serde_urlencoded::from_str(uri.query().unwrap_or_default())?,
            )?;
            csrf = json!({"cleanup":auth::form_token(headers,"settings-registry-cleanup")});
            "settings-registry_cleanup"
        }
        "/settings/registry-images" if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = crate::registry_settings::data(&db, query.get("edit").map(String::as_str))?;
            crate::registry_settings::edit_credential(
                &mut data,
                query.get("host").map(String::as_str),
            );
            csrf = json!({"registry":auth::form_token(headers,"settings-registry-image"),
                "credential":auth::form_token(headers,"settings-registry-credential")});
            csrf["manager-test"] = json!(auth::form_token(headers, reference_check::PURPOSE));
            "registry-images"
        }
        "/app/clusters" if admin => {
            let query = serde_urlencoded::from_str::<HashMap<String, String>>(
                uri.query().unwrap_or_default(),
            )?;
            data = crate::cluster_settings::data(&db, query.get("edit").map(String::as_str))?;
            csrf = json!({"cluster":auth::form_token(headers,"settings-cluster-worker")});
            csrf["manager-test"] = json!(auth::form_token(headers, reference_check::PURPOSE));
            "worker-clusters"
        }
        "/settings/secrets" if admin => {
            data = crate::secrets::settings(&db)?;
            csrf = json!({"manager":auth::form_token(headers,"settings-secret-manager"),"bundle":auth::form_token(headers,crate::secrets::STORE_PURPOSE),"ansible":auth::form_token(headers,"settings-ansible-vault")});
            csrf["manager-test"] = json!(auth::form_token(headers, reference_check::PURPOSE));
            "settings-native-secrets"
        }
        "/settings/access" if admin => {
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            (data, csrf) = auth::provider_settings(&db, headers, &query)?;
            "settings-access"
        }
        "/settings/policy" if admin => {
            let query = serde_urlencoded::from_str(uri.query().unwrap_or_default())?;
            data = settings::policies(&db, &query)?;
            let snapshot = crate::rollout_schedule::snapshot(&db)?;
            if let (Some(data), Some(snapshot)) = (data.as_object_mut(), snapshot.as_object()) {
                data.extend(snapshot.clone());
            }
            data["rollout_change"] = json!(query.get("rollout_change").filter(|id| change_id(id)));
            csrf = json!({"policy":settings::policy_token(headers),"rollout":auth::form_token(headers,"settings-rollout"),
                "rollout-cancel":auth::form_token(headers,"settings-rollout-cancel")});
            "settings-policy"
        }
        "/app/users" if admin => "users",
        "/app/users"
        | "/settings"
        | "/settings/policy"
        | "/settings/connections"
        | "/settings/getting-started"
        | "/settings/access"
        | "/settings/secrets"
        | "/app/clusters"
        | "/settings/scanning"
        | "/settings/registry-images"
        | "/settings/registry-cleanup"
        | crate::docker_inventory::PATH
        | crate::linux_hosts::PATH
        | crate::delivery_discovery::PATH
        | "/settings/release-polling"
        | crate::compatibility::PATH => {
            return Ok(page(
                workspace,
                StatusCode::FORBIDDEN,
                json!({"view":"error","data":{"status":403}}),
            ));
        }
        _ => {
            return Ok(page(
                workspace,
                StatusCode::NOT_FOUND,
                json!({"view":"error","data":{"status":404}}),
            ));
        }
    };
    if admin && crate::secrets::vault_editor(view) {
        data["vault_destinations"] = json!(crate::secrets::write_destinations(
            &crate::database::read::Connection::Sqlite(&db)
        )?);
        csrf["native-vault-store"] =
            json!(auth::form_token(headers, crate::secrets::STORE_PURPOSE));
    }
    let links = [
        ("/", "Overview", "◫", "overview"),
        ("/findings", "Vulnerabilities", "◇", "findings"),
        ("/binaries", "Standalone executables", "▣", "binaries"),
        ("/assets", "Asset inventory", "▤", "assets"),
        ("/app/queue", "Queue", "≡", "queue"),
        ("/app/fleet", "Fleet", "▦", "fleet"),
        ("/app/remediations", "Remediations", "↻", "remediations"),
    ]
    .map(
        |(url, label, icon, key)| json!({"url":url,"label":label,"icon":icon,"active":view == key || (view == "asset" && key == "assets") || (view == "change" && key == "remediations") || (view == "finding" && key == "findings")}),
    );
    let settings = if admin {
        vec![
            json!({"key":"getting-started","url":"/settings/getting-started","label":"Getting started","active":view == "settings-getting-started"}),
            json!({"key":"connections","url":"/settings/connections","label":"Connections","active":view == "settings-local-repositories"}),
            json!({"key":"policy","url":"/settings/policy","label":"Policy and rollout","active":view == "settings-policy"}),
            json!({"key":"integrations","url":"/settings/release-polling","label":"Release polling","active":view == "release-polling"}),
            json!({"key":"compatibility","url":crate::compatibility::PATH,"label":"Compatibility repair","active":view == "settings-compatibility"}),
            json!({"key":"scanning","url":"/settings/scanning","label":"Asset scan schedules","active":view == "asset-schedules"}),
            json!({"key":"discovery","url":crate::delivery_discovery::PATH,"label":"Delivery discovery","active":view == "native-delivery-discovery"}),
            json!({"key":"linux-hosts","url":crate::linux_hosts::PATH,"label":"Linux hosts","active":view == "linux-hosts"}),
            json!({"key":"executables","url":"/settings/executables","label":"Standalone executables","active":view == "settings-executables"}),
            json!({"key":"docker-hosts","url":crate::docker_inventory::PATH,"label":"Docker hosts","active":view == "docker-hosts"}),
            json!({"key":"registry-cleanup","url":"/settings/registry-cleanup","label":"Registry cleanup","active":view == "settings-registry_cleanup"}),
            json!({"key":"registry-images","url":"/settings/registry-images","label":"Registry images","active":view == "registry-images"}),
            json!({"key":"clusters","url":"/app/clusters","label":"Kubernetes clusters","active":view == "worker-clusters"}),
            json!({"key":"secrets","url":"/settings/secrets","label":"Secrets managers","active":view == "settings-native-secrets"}),
            json!({"key":"access","url":"/settings/access","label":"Access control","active":view == "settings-access"}),
            json!({"key":"users","url":"/app/users","label":"Users","active":view == "users"}),
        ]
    } else {
        Vec::new()
    };
    Ok(page(
        workspace,
        StatusCode::OK,
        json!({
            "view":view,"data":data,"csrf":csrf,"notices":{},
            "menu":{"workspace":links,"settings":settings,"settingsActive":view == "settings"},
            "account":{"label":principal.username,"role":principal.role,"logout":principal.logout_token}
        }),
    ))
}

fn remediation(
    db: &rusqlite::Connection,
    id: &str,
    query: &read_api::Query,
    role: &str,
    headers: &HeaderMap,
) -> Result<Option<(Value, Value)>, approval::Error> {
    let Some(mut data) = read_api::remediation(db, id, query, role)? else {
        return Ok(None);
    };
    let mut csrf = json!({});
    if matches!(role, "admin" | "operator") && data["change"]["native_executable"] == true {
        if matches!(
            data["change"]["status"].as_str(),
            Some("approved" | "deployed")
        ) {
            data["urls"]["binary_download"] = json!(format!("/remediations/{id}/binary"));
        }
        if data["change"]["status"] == "approved" {
            data["actions"]["binary_verify"] = json!(format!("/remediations/{id}/verify-binary"));
            data["urls"]["binary_verify_token"] =
                json!(format!("/api/remediations/{id}/verify-binary-token"));
            csrf["binary_verify"] =
                json!(auth::form_token(headers, &format!("verify-binary-{id}")));
        }
    }

    if let Some(publication) = crate::publication::panel(
        db,
        id,
        matches!(role, "admin" | "operator"),
        role == "admin",
    )? {
        if ["publish_repositories", "merge_repositories"]
            .iter()
            .any(|key| {
                publication[*key]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())
            })
        {
            data["actions"]["pull_request"] = json!(format!("/remediations/{id}/pull-request"));
            csrf["pull_request"] = json!(auth::form_token(headers, &format!("pull-request-{id}")));
        }
        data["pull_request"] = publication;
        if data["pull_request"]["merge_evidence"]["confirmed"] == true {
            if data["release"].is_object() {
                data["pull_request"]["runtime_url"] = json!("#release-tracking");
            } else if data["rollout"].is_object() {
                data["pull_request"]["runtime_url"] = json!("#runtime-verification");
            }
        }
    }
    if matches!(
        data["change"]["strategy"].as_str(),
        Some("composer" | "npm" | "docker-base")
    ) {
        let status = data["change"]["status"].as_str().unwrap_or_default();
        let rollback = match status {
            "deployed" | "rolling_back" | "rolled_back" => {
                crate::deployment::rollout::rollback_summary(db, id)?
            }
            _ => None,
        };
        let operation = match status {
            "approved" if matches!(role, "admin" | "operator") => Some("stage"),
            "monitoring" if matches!(role, "admin" | "operator") => Some("observe"),
            "deployed" | "rolling_back" if role == "admin" && rollback.is_some() => {
                Some("rollback")
            }
            _ => None,
        };
        if let Some(operation) = operation {
            data["docker_deployment"] = json!({
                "operation":operation,"action":format!("/remediations/{id}/docker-deployment/{operation}"),
            });
            csrf["docker_deployment"] = json!(auth::form_token(
                headers,
                &format!("docker-{operation}-{id}")
            ));
        }
        if let Some(rollback) = rollback {
            data["docker_rollback"] = rollback;
        }
    }
    if role == "admin" && data["approval"].is_object() {
        data["urls"]["approval_tokens"] = json!(format!("/api/remediations/{id}/approval-tokens"));
        if data["approval"]["hold"].is_null() {
            data["actions"]["approve"] = json!(format!("/remediations/{id}/approve"));
            csrf["approve"] = json!(auth::form_token(headers, &format!("approve-{id}")));
        } else if matches!(
            data["change"]["strategy"].as_str(),
            Some("composer" | "npm" | "iac-image" | "standalone-binary" | "docker-base")
        ) && data["patch"].is_string()
        {
            use rusqlite::OptionalExtension;
            let latest:Option<(Option<i64>,Option<i64>,Option<String>)>=db.query_row(
                "SELECT claimed_at,finished_at,failure FROM rust_jobs WHERE kind='verify-dependency'
                    AND json_extract(payload,'$.id')=?1 AND json_extract(payload,'$.patch_sha256')=(
                    SELECT json_extract(data,'$.patch_sha256') FROM changes WHERE id=?1)
                    ORDER BY id DESC LIMIT 1",[id],
                |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))
            ).optional()?;
            let active = matches!(latest, Some((_, None, _)));
            if let Some((claimed, finished, failure)) = latest {
                let state = if finished.is_none() {
                    if claimed.is_some() {
                        "running"
                    } else {
                        "queued"
                    }
                } else if failure.is_some() {
                    "failed"
                } else {
                    "passed"
                };
                data["approval"]["verification"] = json!({"state":state,"note":failure});
                data["progress"]["active"] =
                    json!(active || data["progress"]["active"].as_bool().unwrap_or_default());
                use sha2::{Digest, Sha256};
                data["progress"]["version"] =
                    json!(format!("{:x}", Sha256::digest(data.to_string())));
            }
            if !active {
                data["actions"]["independent_verification"] =
                    json!(format!("/remediations/{id}/independent-verification"));
                csrf["independent_verification"] = json!(auth::form_token(
                    headers,
                    &format!("independent-verification-{id}")
                ));
            }
        }
    }
    if data["rollout"].is_object() && !data["rollout"]["verified"].as_bool().unwrap_or_default() {
        let clusters = crate::kubernetes::connections_for_iac(db, id)?;
        data["rollout"]["clusters"] = json!(clusters);
        data["rollout"]["native_connections"] = json!(true);
        if role == "admin" {
            data["rollout"]["settings_url"] = json!("/app/clusters");
        }
        if !clusters.is_empty() && matches!(role, "admin" | "operator") {
            data["actions"]["verify_iac"] = json!(format!("/remediations/{id}/verify-iac"));
            data["urls"]["verify_iac_token"] =
                json!(format!("/api/remediations/{id}/verify-iac-token"));
            csrf["verify_iac"] = json!(auth::form_token(headers, &format!("verify-iac-{id}")));
        }
    }
    if data["release"]["url"].is_string()
        && matches!(role, "admin" | "operator")
        && data["change"]["status"] == "approved"
        && data["release"]["tracking"]["invalid_terminal"] != true
        && !matches!(
            data["release"]["tracking"]["status"].as_str(),
            Some("verified" | "closed")
        )
    {
        data["actions"]["release_tracking"] = json!(format!("/remediations/{id}/tracking"));
        data["urls"]["release_tracking_token"] =
            json!(format!("/api/remediations/{id}/tracking-token"));
        csrf["release_tracking"] =
            json!(auth::form_token(headers, &format!("release-tracking-{id}")));
        data["release"]["can_pause"] = json!(role == "admin");
    }
    if matches!(role, "admin" | "operator") && crate::retry::available(db, id)? {
        data["actions"]["retry_preparation"] =
            json!(format!("/remediations/{id}/retry-preparation"));
        data["urls"]["retry_preparation_token"] =
            json!(format!("/api/remediations/{id}/retry-preparation-token"));
        csrf["retry_preparation"] = json!(auth::form_token(
            headers,
            &format!("retry-preparation-{id}")
        ));
    }
    Ok(Some((data, csrf)))
}

pub(crate) fn api_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error":message})),
    )
        .into_response()
}

pub(crate) fn patch_download(id: &str, patch: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=patchrocket-{id}.diff"),
            ),
        ],
        patch,
    )
        .into_response()
}

pub(crate) fn sbom_download(sbom: Value) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/vnd.cyclonedx+json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"patchrocket-sbom.json\"",
            ),
        ],
        sbom.to_string(),
    )
        .into_response()
}

fn page(workspace: &Workspace, status: StatusCode, payload: Value) -> Response {
    let shell = std::fs::read_to_string(&workspace.template)
        .ok()
        .and_then(|template| dashboard::render(&template, &payload));
    match shell {
        Some(shell) => (
            status,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
                (
                    header::CONTENT_SECURITY_POLICY,
                    shell.content_security_policy,
                ),
                (header::CACHE_CONTROL, "no-store".to_owned()),
            ],
            shell.html,
        )
            .into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, "no-store")],
            "Build the dashboard with npm ci and npm run build.",
        )
            .into_response(),
    }
}
