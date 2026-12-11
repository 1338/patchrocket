use crate::auth::docker_access;
use ::postgres::{Client, GenericClient};
use axum::extract::State;

use super::super::{LocalDatabase, LocalState, postgres};
use super::*;

pub(in crate::auth) fn routes() -> Router<LocalState> {
    Router::new()
        .route("/api/profile", get(profile))
        .route("/api/profile/token", get(token))
        .route("/api/profile/{action}", post(update))
        .route("/api/admin/users", get(users))
        .route("/api/admin/users/{username}", put(save_user))
        .route(
            "/api/admin/users/{username}/revoke-sessions",
            post(revoke_user),
        )
}

async fn profile(State(state): State<LocalState>, headers: HeaderMap) -> Response {
    run_auth(headers, move |headers| {
        let mut db = open_postgres(&state)?;
        let Some(user) = postgres::principal(&mut db, &headers)? else {
            return Ok(sign_in());
        };
        let session = cookie(&headers, SESSION).expect("a principal requires a session");
        let account = user.local_account();
        let provider = user.external.as_ref().map(|external| &external.provider);
        let subject = user.external.as_ref().map(|external| &external.subject);
        let providers = if account.is_some() { super::super::oauth::link::providers(&mut db)? } else { Vec::new() };
        let methods = if let Some(account) = account {
            methods(&mut db, account)?
        } else {
            vec![json!({"id":provider,"type":"provider","label":provider,"provider":provider,"subject":subject})]
        };
        let remaining = (user.verified_at + 900 - now()).clamp(0, 900);
        Ok(Json(json!({
            "user":{"role":user.role,"label":user.username,"account":account,"provider":provider,"subject":subject},
            "methods":methods,"providers":providers,"csrf":csrf("profile",session),"logoutCsrf":user.logout_token,
            "recent":remaining>0,"confirmation_remaining":remaining,"notices":{}
        })).into_response())
    }).await
}

async fn token(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Query(query): Query<ProfileQuery>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = open_postgres(&state)?;
        let Some(user) = postgres::principal(&mut db, &headers)? else {
            return Ok(sign_in());
        };
        if user.local_account() != Some(&query.account) {
            return Ok(error(StatusCode::CONFLICT, ACCOUNT_CHANGED));
        }
        let session = cookie(&headers, SESSION).expect("a principal requires a session");
        Ok(Json(json!({"profile":csrf("profile",session)})).into_response())
    })
    .await
}

async fn update(
    State(state): State<LocalState>,
    Path(action): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    run_auth(headers, move |headers| {
        if !matches!(action.as_str(), "password" | "unlink" | "revoke-sessions" | "reauthenticate") {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let mut db = open_postgres(&state)?;
        let Some(user) = postgres::principal(&mut db, &headers)? else {
            return Ok(sign_in());
        };
        let session = cookie(&headers, SESSION).expect("a principal requires a session");
        if !check_csrf("profile", session, &headers) {
            return Ok(expired_csrf("Your profile session expired. Reload and try again."));
        }
        let Some(username) = user.local_account() else {
            return Ok(error(StatusCode::FORBIDDEN, "Sign in with a managed PatchRocket account to change credentials."));
        };
        if !payload.is_object() {
            return Ok(error(StatusCode::BAD_REQUEST,"Send a JSON object."));
        }
        if payload.get("account").is_some_and(|value| value.as_str() != Some(username)) {
            return Ok(error(StatusCode::CONFLICT, ACCOUNT_CHANGED));
        }

        let key = format!("auth:local:{username}");
        let password_action = matches!(action.as_str(), "password" | "reauthenticate");
        let mut password = None;
        if password_action {
            if !postgres::rate_limit(&mut db)? {
                return Ok(error(StatusCode::TOO_MANY_REQUESTS, "Too many attempts. Try again in five minutes."));
            }
            let account = postgres::read_setting(&mut db,&key)?.unwrap_or_default();
            let field = if action == "password" { "currentPassword" } else { "password" };
            let current = payload[field].as_str().unwrap_or_default();
            if current.len() > 72 || current.contains('\0')
                || super::super::verified_version(&account,current) != Some(&user.version)
            {
                return Ok(unprocessable("Enter the current account password."));
            }
            if action == "password" {
                let proposed = payload["password"].as_str().unwrap_or_default();
                if !valid_password(proposed) {
                    return Ok(unprocessable("Enter a password between 12 and 72 bytes."));
                }
                password = Some(password_hash(proposed)?);
            }
        }

        let mut tx = db.transaction()?;
        let Some(mut account) = locked_record(&mut tx,&key)? else {return Ok(sign_in());};
        let Some(current) = postgres::principal(&mut tx,&headers)? else {return Ok(sign_in());};
        if current.local_account() != Some(username) || current.version != user.version || account["version"] != user.version {
            return Ok(error(StatusCode::CONFLICT, ACCOUNT_CHANGED));
        }
        let signed_out = matches!(action.as_str(),"unlink" | "revoke-sessions");
        if signed_out && current.verified_at + 900 <= now() {
            return Ok((StatusCode::FORBIDDEN,Json(json!({
                "error":"Confirm your current account password before continuing.","code":"profile_confirmation_required"
            }))).into_response());
        }
        let session_id = digest(session);
        let mut next = None;
        match action.as_str() {
            "reauthenticate" => {
                let updated = if current.external.is_some() {
                    tx.execute("UPDATE rust_oidc_sessions SET data=jsonb_set(data::jsonb,'{verified_at}',to_jsonb($1::bigint))::text WHERE id=$2",&[&now(),&session_id])?
                } else {
                    tx.execute("UPDATE rust_dashboard_sessions SET verified_at=$1 WHERE id=$2",&[&now(),&session_id])?
                };
                if updated != 1 { return Ok(sign_in()); }
            }
            "password" => {
                let version = random_hex::<16>()?;
                account["password"] = json!(password);
                account["version"] = json!(version);
                write(&mut tx,&key,&account)?;
                audit(&mut tx,"password.changed",json!({"actor":username,"account":username}))?;
                tx.execute("DELETE FROM rust_dashboard_sessions WHERE id=$1",&[&session_id])?;
                tx.execute("DELETE FROM rust_oidc_sessions WHERE id=$1",&[&session_id])?;
                next = Some(postgres::start_session(&mut tx,username,&version)?);
            }
            "unlink" => {
                let id = payload["id"].as_str().filter(|id| crate::server::asset_id(id)).unwrap_or_default();
                let link_key = format!("auth:link:{id}");
                let Some(mut link) = locked_record(&mut tx,&link_key)?.filter(|link| link["account"]==username && link["enabled"]==true)
                    else { return Ok(unprocessable("Choose a linked provider sign-in method.")); };
                link["enabled"] = json!(false);
                write(&mut tx,&link_key,&link)?;
                rotate(&mut tx,&key,username,username,&mut account)?;
                audit(&mut tx,"identity.unlinked",json!({"actor":username,"account":username,"provider":link["provider"]}))?;
            }
            "revoke-sessions" => rotate(&mut tx,&key,username,username,&mut account)?,
            _ => unreachable!(),
        }
        if signed_out {
            tx.execute("DELETE FROM rust_dashboard_sessions WHERE id=$1",&[&session_id])?;
            tx.execute("DELETE FROM rust_oidc_sessions WHERE id=$1",&[&session_id])?;
        }
        tx.commit()?;
        let mut response = Json(json!({"ok":true,"signedOut":signed_out})).into_response();
        if signed_out {
            set_cookie(&mut response,SESSION,"",0)?;
        } else if let Some(token) = next {
            set_cookie(&mut response,SESSION,&token,43200)?;
        }
        Ok(response)
    }).await
}

async fn users(
    State(state): State<LocalState>,
    headers: HeaderMap,
    Query(query): Query<UserQuery>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = open_postgres(&state)?;
        let (_, session) = match administrator(&mut db,&headers,false)? {
            Ok(admin) => admin,
            Err(response) => return Ok(response),
        };
        let paginated = query.page.is_some();
        let page = query.page.as_deref().and_then(|page| page.parse::<i64>().ok()).unwrap_or(1).clamp(1,100_000);
        let search = if paginated { query.q.trim() } else { "" };
        let role = if paginated { query.role.as_str() } else { "" };
        let state = if paginated { query.state.as_str() } else { "" };
        let exact = matches!(query.exact.as_str(),"1" | "true" | "on" | "yes");
        let limit = paginated.then_some(26_i64);
        let offset = (page - 1) * 25;
        let mut tx = db.build_transaction().read_only(true).isolation_level(::postgres::IsolationLevel::RepeatableRead).start()?;
        let rows = tx.query(
            "SELECT data FROM operator_settings WHERE id LIKE 'auth:local:%'
              AND ($1 = '' OR CASE WHEN $2 THEN id = 'auth:local:' || lower($1)
                   ELSE strpos(lower(data::jsonb->>'username'),lower($1)) > 0 END)
              AND ($3 NOT IN ('admin','operator','viewer') OR data::jsonb->>'role'=$3)
              AND ($4 NOT IN ('enabled','disabled') OR
                   coalesce(data::jsonb->>'disabled','false') = CASE WHEN $4='disabled' THEN 'true' ELSE 'false' END)
              ORDER BY id LIMIT $5 OFFSET $6",
            &[&search,&exact,&role,&state,&limit,&offset],
        )?;
        let next = paginated && rows.len() > 25;
        let visible = if paginated {25} else {rows.len()};
        let mut accounts = Vec::new();
        for row in rows.into_iter().take(visible) {
            accounts.push(account_view(&mut tx,serde_json::from_str(row.try_get(0)?)?)?);
        }
        let mut data = json!({"accounts":accounts,"roles":{"viewer":"Viewer","operator":"Operator","admin":"Administrator"},
            "csrf":csrf("users",session)});
        if paginated {
            let mut selected = postgres::read_setting(&mut tx,&format!("auth:local:{}",query.edit))?
                .map(|record| account_view(&mut tx,record)).transpose()?;
            if let Some(record) = selected.as_mut() {
                record["audit_repository_labels"] = json!(audit_repository_labels(
                    &crate::database::read::Connection::borrowed_transaction(&mut tx), record,
                )?);
                record["docker_scope_labels"] = json!(docker_access::labeled_grants(&crate::database::read::Connection::borrowed_transaction(&mut tx), record)?);
            }
            data["docker_host_options"] = json!(docker_access::host_options(&crate::database::read::Connection::borrowed_transaction(&mut tx))?);
            data["page"] = json!(page);
            data["next"] = json!(next);
            data["selected"] = json!(selected);
        }
        tx.commit()?;
        Ok(Json(data).into_response())
    }).await
}

async fn save_user(
    State(state): State<LocalState>,
    Path(username): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = open_postgres(&state)?;
        let (actor,_) = match administrator(&mut db,&headers,true)? {
            Ok(admin) => admin,
            Err(response) => return Ok(response),
        };
        let username = username.to_ascii_lowercase();
        if !valid_username(&username) { return Ok(StatusCode::NOT_FOUND.into_response()); }
        if !payload.is_object() {
            return Ok(error(StatusCode::BAD_REQUEST,"Send a JSON object."));
        }
        let role = payload["role"].as_str().unwrap_or_default();
        let mode = payload["mode"].as_str().unwrap_or_default();
        if !payload["mode"].is_null() && !matches!(mode,"create" | "edit") {
            return Ok(unprocessable("Choose whether to create or edit the user."));
        }
        if !payload["disabled"].is_null() && !payload["disabled"].is_boolean() {
            return Ok(unprocessable("Choose whether account access is enabled."));
        }
        if !payload["audit_read"].is_null() && !payload["audit_read"].is_boolean() {
            return Ok(unprocessable("Choose whether the user can read operational audit."));
        }
        if !payload["expected_audit_read"].is_null() && !payload["expected_audit_read"].is_boolean() {
            return Ok(unprocessable("Reload this user before changing audit access."));
        }
        if payload["audit_read"] == true && role != "viewer" {
            return Ok(unprocessable("Read-only audit access can be granted to a Viewer."));
        }
        if !payload["password"].is_null() && !payload["password"].is_string() {
            return Ok(unprocessable("Enter valid text for password."));
        }
        let entered = payload["password"].as_str().unwrap_or_default();
        let password = if !entered.is_empty() || mode == "create" {
            if !valid_password(entered) { return Ok(unprocessable("Enter a password between 12 and 72 bytes.")); }
            Some(password_hash(entered)?)
        } else {
            None
        };
        let mut tx = db.transaction()?;
        if let Some(response) = guard_admin_write(&mut tx,&headers,&actor)? { return Ok(response); }
        let key = format!("auth:local:{username}");
        let existing = locked_record(&mut tx,&key)?;
        if mode == "create" && existing.is_some() {
            return Ok(unprocessable("A user with this username already exists. Choose another username or edit that user."));
        }
        if mode == "edit" && existing.is_none() {
            return Ok(unprocessable("This user is no longer available. Return to Users and choose an account."));
        }
        let mut account = existing.clone().unwrap_or_else(||json!({}));
        let bootstrap = account["bootstrap"] == true;
        let was_disabled = account["disabled"] == true;
        let disabled = payload["disabled"].as_bool().unwrap_or(was_disabled);
        if !matches!(role,"admin" | "operator" | "viewer") || bootstrap && (role!="admin" || disabled) {
            return Ok(unprocessable("Choose a valid role. The first administrator retains administrative access."));
        }
        let previous_grant = AuditGrant::from_account(&account);
        let grant = match resolve_audit_grant(&crate::database::read::Connection::borrowed_transaction(&mut tx), &payload, &account, role)? {
            Ok(grant) => grant,
            Err(response) => return Ok(response),
        };
        let previous_scope = docker_access::scope(&account);
        let docker_scope = match docker_access::resolve(&crate::database::read::Connection::borrowed_transaction(&mut tx), &payload, &account, role)? {
            Ok(scope) => scope,
            Err(response) => return Ok(response),
        };
        if let Some(response) = stale_user_edit(&payload, &account) {
            return Ok(response);
        }
        if password.is_none() && account["role"] == role && disabled == was_disabled && grant == previous_grant && docker_scope == previous_scope {
            return Ok(Json(json!({"ok":true})).into_response());
        }
        if let Some(hash) = &password {
            account["password"] = json!(hash);
        }
        if !account["password"].is_string() {
            return Ok(unprocessable("Enter a password between 12 and 72 bytes."));
        }
        account["username"] = json!(username);
        account["role"] = json!(role);
        account["disabled"] = json!(disabled);
        account["bootstrap"] = json!(bootstrap);
        account["audit_read"] = json!(grant.all);
        account["audit_repositories"] = json!(grant.repositories);
        account["audit_independent_verification"] = json!(grant.independent_verification);
        account["docker_scope"] = json!(docker_scope);
        account["version"] = json!(random_hex::<16>()?);
        if existing.is_some() {
            write(&mut tx,&key,&account)?;
        } else {
            let inserted = tx.execute("INSERT INTO operator_settings(id,data) VALUES ($1,$2) ON CONFLICT(id) DO NOTHING",
                &[&key,&account.to_string()])?;
            if inserted != 1 { return Ok(unprocessable("A user with this username already exists.")); }
        }
        audit(&mut tx,if existing.is_some() {"account.updated"} else {"account.created"},json!({
            "actor":actor.actor(),"account":username,"role":role,"disabled":disabled,"password_changed":password.is_some(),"audit_read":grant.all,"audit_repositories":grant.repositories,"audit_independent_verification":grant.independent_verification,"audit_read_changed":grant != previous_grant,"docker_scope_changed":docker_scope != previous_scope,"docker_scope":docker_scope,"previous_docker_scope":previous_scope
        }))?;
        tx.commit()?;
        Ok(Json(json!({"ok":true})).into_response())
    }).await
}

async fn revoke_user(
    State(state): State<LocalState>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Response {
    run_auth(headers, move |headers| {
        let mut db = open_postgres(&state)?;
        let (actor, session) = match administrator(&mut db, &headers, true)? {
            Ok(admin) => admin,
            Err(response) => return Ok(response),
        };
        if !valid_username(&username) || username != username.to_ascii_lowercase() {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        let mut tx = db.transaction()?;
        if let Some(response) = guard_admin_write(&mut tx, &headers, &actor)? {
            return Ok(response);
        }
        let key = format!("auth:local:{username}");
        let Some(mut account) = locked_record(&mut tx, &key)? else {
            return Ok(unprocessable("The account changed. Sign in and try again."));
        };
        rotate(&mut tx, &key, &actor.actor(), &username, &mut account)?;
        let signed_out = actor.local_account() == Some(username.as_str());
        if signed_out {
            let id = digest(session);
            tx.execute("DELETE FROM rust_dashboard_sessions WHERE id=$1", &[&id])?;
            tx.execute("DELETE FROM rust_oidc_sessions WHERE id=$1", &[&id])?;
        }
        tx.commit()?;
        let mut response = Json(json!({"ok":true,"signedOut":signed_out})).into_response();
        if signed_out {
            set_cookie(&mut response, SESSION, "", 0)?;
        }
        Ok(response)
    })
    .await
}

fn administrator<'a>(
    db: &mut Client,
    headers: &'a HeaderMap,
    write: bool,
) -> Result<Result<(Principal, &'a str), Response>, AuthError> {
    let Some(user) = postgres::principal(db, headers)? else {
        return Ok(Err(sign_in()));
    };
    if user.role != "admin" {
        return Ok(Err(forbidden_role()));
    }
    let session = cookie(headers, SESSION).expect("a principal requires a session");
    if write && !check_csrf("users", session, headers) {
        return Ok(Err(expired_csrf(
            "Your settings session expired. Reload and try again.",
        )));
    }
    Ok(Ok((user, session)))
}

fn guard_admin_write(
    tx: &mut ::postgres::Transaction<'_>,
    headers: &HeaderMap,
    user: &Principal,
) -> Result<Option<Response>, AuthError> {
    // Admin actions can change each other's access. Lock that workflow before locking account rows.
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtext('patchrocket:auth:admin-users'))",
        &[],
    )?;
    if let Some(account) = user.local_account() {
        locked_record(tx, &format!("auth:local:{account}"))?;
    }
    let Some(current) = postgres::principal(tx, headers)? else {
        return Ok(Some(sign_in()));
    };
    if current.role != "admin" {
        return Ok(Some(forbidden_role()));
    }
    if current.actor() != user.actor() || current.version != user.version {
        return Ok(Some(error(StatusCode::CONFLICT, ACCOUNT_CHANGED)));
    }
    Ok(None)
}

fn account_view(db: &mut impl GenericClient, account: Value) -> Result<Value, AuthError> {
    let username = account["username"].as_str().unwrap_or_default();
    Ok(
        json!({"username":username,"role":account["role"],"bootstrap":account["bootstrap"]==true,
        "disabled":account["disabled"]==true,"audit_read":account["audit_read"]==true,"audit_independent_verification":account["audit_independent_verification"]==true,"audit_repositories":AuditGrant::from_account(&account).repositories,"docker_scope":docker_access::scope(&account),"methods":methods(db,username)?,
        "edit_revision":edit_revision(&account)}),
    )
}

fn methods(db: &mut impl GenericClient, username: &str) -> Result<Vec<Value>, AuthError> {
    let mut methods = vec![json!({"id":"password","type":"password","label":"Password"})];
    for row in db.query(
        "SELECT data FROM operator_settings WHERE id LIKE 'auth:link:%'
         AND data::jsonb->>'account'=$1 AND data::jsonb->>'enabled'='true' ORDER BY id",
        &[&username],
    )? {
        let mut link: Value = serde_json::from_str(row.try_get(0)?)?;
        if let Some(fields) = link.as_object_mut() {
            fields.remove("account");
            fields.remove("enabled");
            methods.push(link);
        }
    }
    Ok(methods)
}

fn open_postgres(state: &LocalState) -> Result<Client, AuthError> {
    match state.backend.open()? {
        LocalDatabase::Postgres(db) => Ok(*db),
        _ => Err(AuthError("PostgreSQL store unavailable.".into())),
    }
}

fn locked_record(db: &mut impl GenericClient, key: &str) -> Result<Option<Value>, AuthError> {
    db.query_opt(
        "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
        &[&key],
    )?
    .map(|row| Ok(serde_json::from_str(row.try_get(0)?)?))
    .transpose()
}

fn write(db: &mut impl GenericClient, key: &str, data: &Value) -> Result<(), AuthError> {
    db.execute(
        "UPDATE operator_settings SET data=$2 WHERE id=$1",
        &[&key, &data.to_string()],
    )?;
    Ok(())
}

fn rotate(
    db: &mut impl GenericClient,
    key: &str,
    actor: &str,
    username: &str,
    account: &mut Value,
) -> Result<(), AuthError> {
    account["version"] = json!(random_hex::<16>()?);
    write(db, key, account)?;
    audit(
        db,
        "sessions.revoked",
        json!({"actor":actor,"account":username}),
    )
}

pub(in crate::auth) fn audit(
    db: &mut impl GenericClient,
    kind: &str,
    data: Value,
) -> Result<(), AuthError> {
    let id = format!("{:020}-{}", now(), random_hex::<12>()?);
    db.execute("INSERT INTO audit(id,change_id,kind,created_at,data)
        VALUES ($1,'auth',$2,to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00',$3)",
        &[&id,&kind,&data.to_string()])?;
    Ok(())
}

fn sign_in() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error":"Sign in to continue.","login":"/login"})),
    )
        .into_response()
}
