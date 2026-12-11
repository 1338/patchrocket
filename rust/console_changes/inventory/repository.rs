use super::*;

const REGISTER: &str = "usage: patchrocket inventory repository PATH_OR_HTTPS_URL [--name NAME] [--subdirectory PATH] [--branch BRANCH] [--credential REF] [--editable FILE ...] [--interval MINUTES] [--role application|infrastructure] [--infra-context CONTEXT] [--canonical-url URL]";

pub(super) fn register(store: &mut Store, target: &str, flags: &[String]) -> Result<Value, Error> {
    let target = target.trim();
    let remote = crate::remote_git::origin(target).is_some();
    let canonical_path;
    let target = if !remote && !target.starts_with('/') && !target.contains("://") {
        canonical_path = std::fs::canonicalize(target)?;
        canonical_path
            .to_str()
            .ok_or("Choose a UTF-8 repository path.")?
    } else {
        target
    };
    let mut fields = [""; 8];
    let names = [
        "--name",
        "--subdirectory",
        "--credential",
        "--interval",
        "--role",
        "--infra-context",
        "--canonical-url",
        "--branch",
    ];
    let mut editable = Vec::new();
    for (name, value) in options(flags)? {
        let value = value
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(REGISTER)?;
        if name == "--editable" && crate::compatibility::editable_path(value) {
            editable.push(value);
            continue;
        }
        let index = names
            .iter()
            .position(|candidate| *candidate == name)
            .ok_or(REGISTER)?;
        if !fields[index].is_empty() {
            return Err(REGISTER.into());
        }
        fields[index] = value;
    }
    let [
        name,
        subdirectory,
        credential,
        interval,
        role,
        context,
        canonical,
        branch,
    ] = fields;
    if !branch.is_empty() && (!remote || !crate::remote_git::valid_tracking_branch(branch)) {
        return Err("Choose a valid branch for an HTTPS repository.".into());
    }
    let explicit_name = (!name.is_empty()).then_some(name);
    let interval = if interval.is_empty() { "0" } else { interval };
    let minutes: i64 = interval
        .parse()
        .map_err(|_| "Enter a scan interval from 0 to 43,200 minutes.")?;
    if !(0..=43_200).contains(&minutes) {
        return Err("Enter a scan interval from 0 to 43,200 minutes.".into());
    }
    if (!matches!(role, "" | "application" | "infrastructure"))
        || (!context.is_empty() && role != "infrastructure")
    {
        return Err("Choose an application or infrastructure role. Kubernetes context applies to infrastructure repositories.".into());
    }
    let role = if role.is_empty() { "application" } else { role };
    if target.starts_with('/') && !credential.is_empty() {
        return Err("A managed Git credential applies to an HTTPS repository.".into());
    }
    let default_name = target
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    let name = if name.is_empty() {
        if default_name.is_empty() {
            "Repository"
        } else {
            default_name
        }
    } else {
        name
    };
    let editable = (!editable.is_empty()).then(|| editable.join("\n"));
    if remote && !canonical.is_empty() && canonical != target {
        return Err("The HTTPS checkout URL is already the canonical repository URL.".into());
    }
    let form = postgres_worker::Form {
        action: "save".into(),
        name: name.into(),
        path: target.into(),
        credential: credential.into(),
        subdirectory: subdirectory.into(),
        role: Some(role.into()),
        infra_context: Some(context.into()),
        canonical_url: Some(if remote { target } else { canonical }.into()),
        branch: Some(branch.into()),
        editable,
        interval: minutes.to_string(),
        ..Default::default()
    };
    let (status, id) = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let records = {
                let mut statement = tx.prepare(
                    "SELECT id,name,data FROM inventory_connections WHERE kind='repository' AND json_extract(data,'$.target')=?1 ORDER BY id",
                )?;
                statement
                    .query_map([target], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let existing = matching(records, &form, minutes, explicit_name)?;
            let result = connections::save_repository(
                &tx,
                connections::Input {
                    action: if existing.is_some() {
                        "discover"
                    } else {
                        "save"
                    }
                    .into(),
                    id: existing.unwrap_or_default(),
                    name: form.name,
                    path: form.path,
                    credential: Some(form.credential),
                    subdirectory: Some(form.subdirectory),
                    role: form.role,
                    infra_context: form.infra_context,
                    canonical_url: form.canonical_url,
                    branch: form.branch,
                    interval: Some(form.interval),
                    editable: form.editable,
                    ..Default::default()
                },
                "Local CLI",
            )?;
            tx.commit()?;
            result
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let key = format!("repository-registration:{target}");
            tx.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                &[&key],
            )?;
            let records = tx.query(
                "SELECT id,name,data FROM inventory_connections WHERE kind='repository' AND data::jsonb->>'target'=$1 ORDER BY id",
                &[&target],
            )?.into_iter().map(|row| Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))).collect::<Result<Vec<_>, postgres::Error>>()?;
            let mut form = form;
            if let Some(id) = matching(records, &form, minutes, explicit_name)? {
                form.id = id;
                form.action = "discover".into();
            }
            let result = postgres_worker::save_setting(&mut tx, &form, "Local CLI")?;
            tx.commit()?;
            result
        }
    };
    let id = id.ok_or(match status {
        "invalid-editable" => "Choose up to 32 PHP source files below src/.",
        "invalid-infrastructure" => "Choose a valid Kubernetes context and canonical HTTPS URL.",
        "invalid-scope" => "Enter a safe repository-relative subdirectory.",
        _ => "Enter an absolute checkout path or managed HTTPS repository with valid settings.",
    })?;
    Ok(json!({"id":id, "kind":"repository", "operation":"discover", "status":status}))
}

fn matching(
    records: impl IntoIterator<Item = (String, String, String)>,
    form: &postgres_worker::Form,
    minutes: i64,
    name: Option<&str>,
) -> Result<Option<String>, Error> {
    for (id, saved_name, raw) in records {
        let data: Value = serde_json::from_str(&raw)?;
        let string = |key| data[key].as_str().unwrap_or_default();
        let stored_canonical = data["canonical_url"].as_str().unwrap_or_else(|| {
            if string("target").starts_with("https://") {
                string("target")
            } else {
                ""
            }
        });
        if name.is_none_or(|name| saved_name == name)
            && string("credential") == form.credential
            && string("subdirectory") == form.subdirectory
            && string("branch") == form.branch.as_deref().unwrap_or_default()
            && data["role"].as_str().unwrap_or("application")
                == form.role.as_deref().unwrap_or("application")
            && string("infra_context") == form.infra_context.as_deref().unwrap_or_default()
            && stored_canonical == form.canonical_url.as_deref().unwrap_or_default()
            && form
                .editable
                .as_deref()
                .is_none_or(|value| string("editable") == value)
            && data["interval"].as_i64().unwrap_or_default() == minutes
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}
