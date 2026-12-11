use super::*;
use crate::kubernetes::discovery::settings_namespaces;

pub(super) fn discover(
    store: &mut Store,
    action: &str,
    context: &str,
    flags: &[String],
) -> Result<Value, Error> {
    let [namespace, credential, repository] = named_options(
        flags,
        ["--namespace", "--credential", "--repository"],
        USAGE,
    )?;
    let all = action == "kubernetes-all";
    if all && (!namespace.is_empty() || !repository.is_empty()) {
        return Err(USAGE.into());
    }
    let namespace = if namespace.is_empty() {
        "default"
    } else {
        namespace
    };
    let form = scope_form(context, namespace, credential, repository, all);
    queue_scope(store, form)
}

fn scope_form(
    context: &str,
    namespace: &str,
    credential: &str,
    repository: &str,
    all: bool,
) -> cluster_settings::Form {
    let (context, namespace, credential, repository) = (
        context.trim(),
        namespace.trim(),
        credential.trim(),
        repository.trim(),
    );
    let name = if all {
        context.to_owned()
    } else {
        format!("{context}/{namespace}")
    };
    cluster_settings::Form {
        action: "save".into(),
        name: name.chars().take(120).collect(),
        target: context.into(),
        namespaces: if all { String::new() } else { namespace.into() },
        mode: if all { "all" } else { "selected" }.into(),
        credential_mode: if credential.is_empty() {
            "worker"
        } else {
            "managed"
        }
        .into(),
        credential: credential.into(),
        repository: (!repository.is_empty()).then(|| repository.into()),
        ..Default::default()
    }
}

fn covers(data: &Value, namespace: &str) -> bool {
    settings_namespaces(data).is_ok_and(|scope| scope.is_none_or(|names| names.contains(namespace)))
}

fn matching(
    rows: impl IntoIterator<Item = (String, String)>,
    form: &cluster_settings::Form,
) -> Result<Option<String>, Error> {
    let names = form
        .namespaces
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|value| !value.is_empty())
        .collect::<std::collections::BTreeSet<_>>();
    let requested = settings_namespaces(&json!({"namespace_mode":form.mode,"namespaces":names}))?;
    for (id, raw) in rows {
        let data: Value = serde_json::from_str(&raw)?;
        let saved_credential = data["credential"].as_str().unwrap_or_default();
        let credential_mode =
            data["credential_mode"]
                .as_str()
                .unwrap_or(if saved_credential.is_empty() {
                    "worker"
                } else {
                    "managed"
                });
        if credential_mode != form.credential_mode
            || saved_credential != form.credential
            || data["repository"].as_str().unwrap_or_default()
                != form.repository.as_deref().unwrap_or_default()
        {
            continue;
        }
        if settings_namespaces(&data).is_ok_and(|saved| saved == requested) {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn queue_scope(store: &mut Store, mut form: cluster_settings::Form) -> Result<Value, Error> {
    let id = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let rows = {
                let mut statement = tx.prepare(
                    "SELECT id,data FROM inventory_connections
                    WHERE kind='cluster' AND json_extract(data,'$.target')=?1 ORDER BY id",
                )?;
                statement
                    .query_map([&form.target], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            form.id = match matching(rows, &form)? {
                Some(id) => id,
                None => cluster_settings::save_sqlite(&tx, &form)?,
            };
            form.action = "discover".into();
            let id = cluster_settings::save_sqlite(&tx, &form)?;
            tx.commit()?;
            id
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let key = format!("cluster-registration:{}", form.target);
            tx.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                &[&key],
            )?;
            let rows = tx.query("SELECT id,data FROM inventory_connections WHERE kind='cluster' AND data::jsonb->>'target'=$1 ORDER BY id",&[&form.target])?
                .into_iter().map(|row| Ok((row.try_get(0)?,row.try_get(1)?))).collect::<Result<Vec<_>,postgres::Error>>()?;
            form.id = match matching(rows, &form)? {
                Some(id) => id,
                None => cluster_settings::save_postgres(&mut tx, &form)?,
            };
            form.action = "discover".into();
            let id = cluster_settings::save_postgres(&mut tx, &form)?;
            tx.commit()?;
            id
        }
    };
    Ok(json!({"id":id,"kind":"cluster","operation":"discover","status":"queued"}))
}

pub(super) fn refresh(store: &mut Store) -> Result<Value, Error> {
    let db = store.read();
    let saved: Vec<(String, Value)> = db.query(
        "SELECT id,data FROM inventory_connections WHERE kind='cluster' ORDER BY id",
        &[],
        |row| {
            Ok((
                row.get(0)?,
                serde_json::from_str(&row.get::<_, String>(1)?)?,
            ))
        },
    )?;
    let legacy: Vec<Value> = db.query(
        "SELECT data FROM assets WHERE kind='namespace' ORDER BY id",
        &[],
        |row| Ok(serde_json::from_str(&row.get::<_, String>(0)?)?),
    )?;
    let mut results = Vec::new();
    for (id, _) in &saved {
        results.push(queue_connection(store, id, "discover", "Local CLI")?);
    }
    for observation in legacy {
        let (Some(context), Some(namespace)) = (
            observation["context"].as_str(),
            observation["namespace"].as_str(),
        ) else {
            continue;
        };
        if observation["managed"] == true
            || observation["managed"] == "1"
            || saved
                .iter()
                .any(|(_, data)| data["target"] == context && covers(data, namespace))
        {
            continue;
        }
        let repository = observation["repository"].as_str().unwrap_or_default();
        results.push(queue_scope(
            store,
            scope_form(context, namespace, "", repository, false),
        )?);
    }
    Ok(json!(results))
}
