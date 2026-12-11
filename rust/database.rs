pub(crate) mod postgresql;
pub(crate) mod read;

use std::{fs::OpenOptions, io::ErrorKind, path::Path, time::Duration};

use rusqlite::{Connection, OpenFlags};

pub fn bootstrap_postgres(dsn: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    postgresql::bootstrap(dsn)
}

pub fn migrate_postgres(dsn: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    postgresql::migrate(dsn)
}

pub fn migrate_sqlite(path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut db = open(path)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    install_sqlite(&tx)?;
    if !crate::auth::initialized(&tx)? {
        return Err("The initial administrator has not been configured. Use patchrocket bootstrap DATABASE_PATH for a new installation.".into());
    }
    tx.execute(
        "UPDATE scan_schedules
         SET lease_until=0, data=json_set(json_remove(data,'$.job_id'),'$.native',json('true'))
         WHERE json_type(data)='object' AND json_extract(data,'$.native') IS NULL
           AND EXISTS(SELECT 1 FROM assets WHERE assets.id=scan_schedules.id AND kind IN ('image','repository'))",
        [],
    )?;
    {
        let mut query = tx.prepare(
            "SELECT id,data FROM inventory_connections WHERE kind='cluster'
             AND json_extract(data,'$.native_scan_schedule') IS NULL",
        )?;
        let rows = query
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let now = crate::worker::now();
        for (id, raw) in rows {
            let mut data = serde_json::from_str(&raw)?;
            if adopt_cluster_schedule(&mut data, now) {
                tx.execute(
                    "UPDATE inventory_connections SET data=?2 WHERE id=?1",
                    [id, data.to_string()],
                )?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

fn adopt_cluster_schedule(data: &mut serde_json::Value, now: i64) -> bool {
    use serde_json::{Value, json};
    let read_number = |key: &str| {
        data[key]
            .as_i64()
            .or_else(|| data[key].as_str()?.parse().ok())
    };
    let Some(interval) = read_number("interval").filter(|interval| (1..=43200).contains(interval))
    else {
        return false;
    };
    if crate::cluster_scan::policy(data).is_err()
        || crate::kubernetes::discovery::settings_namespaces(data).is_err()
    {
        return false;
    }
    let due = read_number("next_at").filter(|due| *due > 0).unwrap_or(now);
    data["interval"] = json!(interval);
    data["native_scan_schedule"] = json!(true);
    data["next_at"] = json!(due);
    if matches!(data["status"].as_str(), Some("queued" | "running")) {
        data["status"] = Value::Null;
        data["token"] = Value::Null;
    }
    true
}

pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(db)
}

pub fn initialize(path: &Path) -> Result<Connection, Box<dyn std::error::Error + Send + Sync>> {
    if path == Path::new("var/patchrocket.db") {
        std::fs::create_dir_all("var")?;
    }
    let mut file = OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        file.mode(0o600);
    }
    if let Err(error) = file.open(path)
        && error.kind() != ErrorKind::AlreadyExists
    {
        return Err(error.into());
    }
    let mut db = open(path)?;
    let journal_mode: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if journal_mode != "wal" {
        db.pragma_update(None, "journal_mode", "WAL")?;
    }
    let transaction = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    install_sqlite(&transaction)?;
    transaction.commit()?;
    Ok(db)
}

fn install_sqlite(db: &Connection) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    db.execute_batch(include_str!("schema.sql"))?;
    let has_revision: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('provisioning_link_files') WHERE name='revision')",
        [],
        |row| row.get(0),
    )?;
    if !has_revision {
        db.execute_batch(
            "ALTER TABLE provisioning_link_files ADD COLUMN revision TEXT NOT NULL DEFAULT ''",
        )?;
    }
    crate::auth::install(db)?;
    db.execute_batch(crate::queue::SCHEMA)?;
    db.execute_batch(crate::console_changes::inventory::archive::staging::SCHEMA)?;
    db.execute_batch(crate::executables::workflow::sqlite::ARTIFACT_SCHEMA)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    #[test]
    fn initialization_waits_for_an_active_writer() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("concurrent.db");
        let mut writer = super::initialize(&path).unwrap();
        let lock = writer
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let (ready, waiting) = std::sync::mpsc::channel();
        let initializer = std::thread::spawn(move || {
            ready.send(()).unwrap();
            super::initialize(&path).map(|_| ())
        });
        waiting.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!initializer.is_finished());
        lock.commit().unwrap();
        initializer.join().unwrap().unwrap();
    }

    #[test]
    fn schema_preserves_existing_data_when_reapplied() {
        let db = Connection::open_in_memory().unwrap();
        let schema = include_str!("schema.sql");
        db.execute_batch(schema).unwrap();
        db.execute(
            "UPDATE operator_settings SET data = 'existing' WHERE id = 'auth:bootstrap'",
            [],
        )
        .unwrap();
        db.execute_batch(schema).unwrap();
        let data: String = db
            .query_row(
                "SELECT data FROM operator_settings WHERE id = 'auth:bootstrap'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(data, "existing");
    }
}
