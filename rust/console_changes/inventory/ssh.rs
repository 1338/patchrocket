use super::*;

pub(super) fn run(
    store: &mut Store,
    action: &str,
    target: &str,
    flags: &[String],
) -> Result<Value, Error> {
    let [credential, port] = named_options(flags, ["--credential", "--port"], USAGE)?;
    if !linux_hosts::valid_target(target) {
        return Err("Enter an SSH destination as user@host.".into());
    }
    let operation = match action {
        "scan-linux-ssh" => "scan",
        "docker-ssh" => "docker",
        _ => "discover",
    };
    let id = match store {
        Store::Sqlite(db) => {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let rows = {
                let mut query = tx.prepare(
                    "SELECT id,data FROM inventory_connections WHERE kind='vm'
                     AND json_extract(data,'$.target')=?1 ORDER BY id",
                )?;
                query
                    .query_map([target], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let form = host_form(rows, target, credential, port, operation)?;
            let id = linux_hosts::save_sqlite(&tx, &form, operation)?;
            tx.commit()?;
            id
        }
        Store::Postgres(db) => {
            let mut tx = db.transaction()?;
            let key = format!("linux-host-registration:{target}");
            tx.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                &[&key],
            )?;
            let rows = tx.query(
                "SELECT id,data FROM inventory_connections WHERE kind='vm' AND data::jsonb->>'target'=$1 ORDER BY id",
                &[&target],
            )?.into_iter().map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
                .collect::<Result<Vec<_>, postgres::Error>>()?;
            let form = host_form(rows, target, credential, port, operation)?;
            let id = linux_hosts::save_for_operation(&mut tx, &form, operation)?;
            tx.commit()?;
            id
        }
    };
    Ok(json!({"id":id,"kind":"vm","operation":operation,"status":"accepted"}))
}

fn host_form(
    rows: Vec<(String, String)>,
    target: &str,
    credential: &str,
    port: &str,
    operation: &str,
) -> Result<linux_hosts::Form, Error> {
    let mut candidates = Vec::new();
    for (id, raw) in rows {
        let data: Value = serde_json::from_str(&raw)?;
        let saved_port = data["port"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| data["port"].as_u64().map(|value| value.to_string()))
            .unwrap_or_default();
        if (port.is_empty() || saved_port == port)
            && (credential.is_empty() || data["credential"] == credential)
        {
            candidates.push(id);
        }
    }
    match candidates.as_slice() {
        [id] => Ok(linux_hosts::Form {
            id: id.into(),
            action: operation.into(),
            ..Default::default()
        }),
        [] if operation != "docker" && !credential.is_empty() => Ok(linux_hosts::Form {
            action: "save".into(),
            name: target.into(),
            target: target.into(),
            credential: credential.into(),
            port: port.into(),
            ..Default::default()
        }),
        [] if operation == "docker" => {
            Err("Save the Linux host and enable Docker inventory in Settings first.".into())
        }
        [] => Err("Supply a managed SSH credential or choose a saved Linux host.".into()),
        _ => Err("Multiple saved Linux hosts match. Specify the saved port and credential.".into()),
    }
}
