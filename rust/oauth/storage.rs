use super::*;

pub(super) fn postgres_provider(
    db: &mut impl ::postgres::GenericClient,
    alias: &str,
) -> Result<Option<Provider>, AuthError> {
    provider_from_setting(alias, |id| crate::auth::postgres::read_setting(db, id))
}

pub(in crate::auth) fn postgres_principal(
    db: &mut impl ::postgres::GenericClient,
    token: &str,
) -> Result<Option<Principal>, AuthError> {
    let id = digest(token);
    let at = now();
    let Some(row) = db.query_opt(
        "SELECT data,active_at FROM rust_oidc_sessions WHERE id=$1 AND created_at>$2 AND active_at>$3",
        &[&id, &(at-43200), &(at-3600)],
    )? else { return Ok(None); };
    let stored: Value = serde_json::from_str(row.try_get(0)?)?;
    let verified_at = stored["verified_at"].as_i64().unwrap_or_default().min(at);
    let session: Session = serde_json::from_value(stored)?;
    let Some(provider) = postgres_provider(db, &session.identity.alias)?.filter(Provider::usable)
    else {
        return Ok(None);
    };
    if provider.version != session.identity.version {
        return Ok(None);
    }
    let mut principal = resolve_session(&session, &provider, token, |id| {
        crate::auth::postgres::read_setting(db, id)
    })?;
    if principal.is_some() && at - row.try_get::<_, i64>(1)? >= 60 {
        db.execute(
            "UPDATE rust_oidc_sessions SET active_at=$1 WHERE id=$2 AND active_at<$1",
            &[&at, &id],
        )?;
    }
    if let Some(user) = principal
        .as_mut()
        .filter(|user| user.local_account().is_some())
    {
        user.verified_at = verified_at;
    }
    Ok(principal)
}

impl LocalDatabase {
    pub(in crate::auth) fn provider_choices(
        &mut self,
        target: Option<&str>,
    ) -> Result<Vec<Value>, AuthError> {
        match self {
            Self::Sqlite(db) => choices(db, target),
            Self::Postgres(db) => choices_from_records(postgres_records(db)?, target),
        }
    }

    pub(super) fn provider(&mut self, alias: &str) -> Result<Option<Provider>, AuthError> {
        match self {
            Self::Sqlite(db) => get_provider(db, alias),
            Self::Postgres(db) => postgres_provider(db.as_mut(), alias),
        }
    }

    pub(super) fn store_flow(
        &mut self,
        alias: &str,
        state: &str,
        browser: &str,
        flow: &Flow,
    ) -> Result<(), AuthError> {
        let at = now();
        let data = serde_json::to_string(flow)?;
        match self {
            Self::Sqlite(db) => {
                db.execute("DELETE FROM rust_oidc_flows WHERE expires_at<=?1", [at])?;
                db.execute(
                    "INSERT INTO rust_oidc_flows(id,alias,browser,expires_at,data) VALUES (?1,?2,?3,?4,?5)",
                    params![digest(state), alias, digest(browser), at+600, data],
                )?;
            }
            Self::Postgres(db) => {
                db.execute("DELETE FROM rust_oidc_flows WHERE expires_at<=$1", &[&at])?;
                db.execute(
                    "INSERT INTO rust_oidc_flows(id,alias,browser,expires_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&digest(state), &alias, &digest(browser), &(at+600), &data],
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn consume_flow(
        &mut self,
        alias: &str,
        state: &str,
        browser: &str,
    ) -> Result<Option<Flow>, AuthError> {
        match self {
            Self::Sqlite(db) => consume_flow(db, alias, state, browser),
            Self::Postgres(db) => {
                let row = db.query_opt(
                    "DELETE FROM rust_oidc_flows WHERE id=$1 AND alias=$2 AND browser=$3 AND expires_at>$4 RETURNING data",
                    &[&digest(state), &alias, &digest(browser), &now()],
                )?;
                row.map(|row| Ok(serde_json::from_str(row.try_get(0)?)?))
                    .transpose()
            }
        }
    }

    pub(super) fn create_external_session(
        &mut self,
        alias: &str,
        identity: Identity,
        old: Option<&str>,
    ) -> Result<Option<String>, AuthError> {
        let token = random_hex::<32>()?;
        let timestamp = now();
        let hash = digest(&token);
        match self {
            Self::Sqlite(db) => {
                let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let Some(current) = get_provider(&tx, alias)?
                    .filter(|provider| provider.usable() && provider.version == identity.version)
                else {
                    return Ok(None);
                };
                let Some(session) =
                    approved_session(&current, identity, |id| read_setting(&tx, id))?
                else {
                    return Ok(None);
                };
                tx.execute(
                    "DELETE FROM rust_oidc_sessions WHERE created_at<=?1 OR active_at<=?2",
                    params![timestamp - 43200, timestamp - 3600],
                )?;
                if let Some(old) = old {
                    tx.execute(
                        "DELETE FROM rust_dashboard_sessions WHERE id=?1",
                        [digest(old)],
                    )?;
                    revoke(&tx, old)?;
                }
                tx.execute("INSERT INTO rust_oidc_sessions(id,data,created_at,active_at) VALUES (?1,?2,?3,?3)",
                    params![hash, serde_json::to_string(&session)?, timestamp])?;
                tx.commit()?;
            }
            Self::Postgres(db) => {
                let mut tx = db.transaction()?;
                lock_provider(&mut tx, alias)?;
                let Some(current) = postgres_provider(&mut tx, alias)?
                    .filter(|provider| provider.usable() && provider.version == identity.version)
                else {
                    return Ok(None);
                };
                let Some(session) = approved_session(&current, identity, |id| {
                    crate::auth::postgres::read_setting(&mut tx, id)
                })?
                else {
                    return Ok(None);
                };
                tx.execute(
                    "DELETE FROM rust_oidc_sessions WHERE created_at<=$1 OR active_at<=$2",
                    &[&(timestamp - 43200), &(timestamp - 3600)],
                )?;
                if let Some(old) = old {
                    let old = digest(old);
                    tx.execute("DELETE FROM rust_dashboard_sessions WHERE id=$1", &[&old])?;
                    tx.execute("DELETE FROM rust_oidc_sessions WHERE id=$1", &[&old])?;
                }
                tx.execute("INSERT INTO rust_oidc_sessions(id,data,created_at,active_at) VALUES ($1,$2,$3,$3)",
                    &[&hash, &serde_json::to_string(&session)?, &timestamp])?;
                tx.commit()?;
            }
        }
        Ok(Some(token))
    }
}

pub(super) fn lock_provider(
    tx: &mut ::postgres::Transaction<'_>,
    alias: &str,
) -> Result<(), AuthError> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[&format!("auth:idp:{alias}")],
    )?;
    Ok(())
}
