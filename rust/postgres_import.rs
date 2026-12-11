use std::{fmt, path::Path};

use postgres::{IsolationLevel, fallible_iterator::FallibleIterator};
use rusqlite::{
    Connection, OptionalExtension, Statement, TransactionBehavior, params_from_iter, types::Value,
};
use serde::Serialize;

#[derive(Debug)]
pub enum ImportError {
    SourceConfiguration,
    SourceTlsRequired,
    SourceConnection,
    SourceSnapshot,
    SourceMissing(&'static str),
    SourceRead(&'static str),
    DestinationOpen,
    DestinationTransaction,
    DestinationWrite(&'static str),
    Conflict(&'static str),
}

impl fmt::Display for ImportError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceConfiguration => out.write_str("Invalid PostgreSQL connection configuration."),
            Self::SourceTlsRequired => out.write_str("PostgreSQL import requires TLS for network connections outside loopback."),
            Self::SourceConnection => out.write_str("Could not connect to the PostgreSQL source. Check the connection settings and certificate."),
            Self::SourceSnapshot => out.write_str("Could not read a consistent PostgreSQL source snapshot."),
            Self::SourceMissing(table) => write!(out, "The PostgreSQL source is missing the required {table} table."),
            Self::SourceRead(table) => write!(out, "Could not read compatible records from PostgreSQL table {table}."),
            Self::DestinationOpen => out.write_str("Could not initialize the SQLite destination."),
            Self::DestinationTransaction => out.write_str("Could not complete the SQLite import transaction."),
            Self::DestinationWrite(table) => write!(out, "Could not write imported records to SQLite table {table}."),
            Self::Conflict(table) => write!(out, "Existing data differs in SQLite table {table}. The import was rolled back."),
        }
    }
}

impl std::error::Error for ImportError {}

#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub tables: Vec<TableReport>,
    pub absent_optional_tables: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct TableReport {
    pub table: &'static str,
    pub imported: usize,
    pub already_present: usize,
}

#[derive(Clone, Copy)]
enum Column {
    Text(&'static str),
    TextWithLegacyDefault(&'static str),
    Integer(&'static str),
    Blob(&'static str),
}

impl Column {
    fn name(self) -> &'static str {
        match self {
            Self::Text(name)
            | Self::TextWithLegacyDefault(name)
            | Self::Integer(name)
            | Self::Blob(name) => name,
        }
    }

    fn pg_expression(self) -> String {
        match self {
            Self::Text(name) => format!("CAST({name} AS TEXT)"),
            Self::TextWithLegacyDefault(name) => {
                format!("COALESCE(to_jsonb(source_row)->>'{name}', '')")
            }
            Self::Integer(name) => format!("CAST({name} AS BIGINT)"),
            Self::Blob(name) => format!("CAST({name} AS BYTEA)"),
        }
    }

    fn read(self, row: &postgres::Row, index: usize) -> Result<Value, postgres::Error> {
        match self {
            Self::Text(_) | Self::TextWithLegacyDefault(_) => row.try_get(index).map(Value::Text),
            Self::Integer(_) => row.try_get(index).map(Value::Integer),
            Self::Blob(_) => row.try_get(index).map(Value::Blob),
        }
    }
}

struct Table {
    name: &'static str,
    columns: &'static [Column],
    keys: usize,
    required: bool,
}

impl Table {
    const fn new(
        name: &'static str,
        columns: &'static [Column],
        keys: usize,
        required: bool,
    ) -> Self {
        Self {
            name,
            columns,
            keys,
            required,
        }
    }

    fn select(&self) -> String {
        let expressions = self
            .columns
            .iter()
            .map(|column| column.pg_expression())
            .collect::<Vec<_>>()
            .join(", ");
        format!("SELECT {expressions} FROM {} AS source_row", self.name)
    }
}

use Column::{Integer as I, Text as T};

const TABLES: &[Table] = &[
    Table::new(
        "assets",
        &[T("id"), T("kind"), T("name"), T("observed_at"), T("data")],
        1,
        true,
    ),
    Table::new(
        "asset_links",
        &[
            T("source_id"),
            T("target_id"),
            T("kind"),
            T("observed_at"),
            T("discovery"),
        ],
        3,
        true,
    ),
    Table::new(
        "provisioning_link_files",
        &[
            T("asset_id"),
            T("repository_id"),
            T("path"),
            Column::TextWithLegacyDefault("revision"),
        ],
        2,
        false,
    ),
    Table::new(
        "findings",
        &[
            T("id"),
            T("asset_id"),
            T("source"),
            T("last_seen"),
            I("active"),
            T("data"),
        ],
        1,
        true,
    ),
    Table::new(
        "changes",
        &[
            T("id"),
            T("asset_id"),
            T("finding_id"),
            T("status"),
            T("created_at"),
            T("strategy"),
            T("data"),
        ],
        1,
        true,
    ),
    Table::new(
        "rust_executable_artifacts",
        &[T("change_id"), T("digest"), Column::Blob("content")],
        1,
        false,
    ),
    Table::new(
        "audit",
        &[
            T("id"),
            T("change_id"),
            T("created_at"),
            T("kind"),
            T("data"),
        ],
        1,
        true,
    ),
    Table::new(
        "scan_schedules",
        &[
            T("id"),
            I("next_at"),
            I("lease_until"),
            I("interval_seconds"),
            T("data"),
        ],
        1,
        false,
    ),
    Table::new("approval_policies", &[T("id"), T("data")], 1, false),
    Table::new(
        "approval_policy_history",
        &[
            T("repository_id"),
            I("revision"),
            I("saved_at"),
            T("actor"),
            T("data"),
        ],
        2,
        false,
    ),
    Table::new(
        "operational_audit",
        &[T("id"), T("kind"), T("actor"), I("created_at"), T("data")],
        1,
        false,
    ),
    Table::new(
        "rollout_schedules",
        &[
            T("id"),
            I("not_before"),
            I("lease_until"),
            T("status"),
            T("data"),
        ],
        1,
        false,
    ),
    Table::new(
        "release_tracking",
        &[T("id"), I("next_at"), I("lease_until"), T("data")],
        1,
        false,
    ),
    Table::new("operator_settings", &[T("id"), T("data")], 1, true),
    Table::new(
        "inventory_connections",
        &[T("id"), T("kind"), T("name"), T("data")],
        1,
        false,
    ),
    Table::new(
        "dashboard_auth_attempts",
        &[T("id"), I("attempts"), I("expires_at")],
        1,
        false,
    ),
];

pub fn import(source_dsn: &str, destination: &Path) -> Result<ImportReport, ImportError> {
    let mut source = connect(source_dsn)?;
    let mut snapshot = source
        .build_transaction()
        .read_only(true)
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .map_err(|_| ImportError::SourceSnapshot)?;
    let mut destination =
        crate::database::initialize(destination).map_err(|_| ImportError::DestinationOpen)?;
    let output = destination
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ImportError::DestinationTransaction)?;
    let mut report = ImportReport::default();
    for table in TABLES {
        let exists: bool = snapshot
            .query_one(
                "SELECT pg_catalog.to_regclass($1) IS NOT NULL",
                &[&table.name],
            )
            .and_then(|row| row.try_get(0))
            .map_err(|_| ImportError::SourceRead(table.name))?;
        if !exists {
            if table.required {
                return Err(ImportError::SourceMissing(table.name));
            }
            report.absent_optional_tables.push(table.name);
            continue;
        }
        let query = table.select();
        let mut rows = snapshot
            .query_raw(
                &query,
                std::iter::empty::<&(dyn postgres::types::ToSql + Sync)>(),
            )
            .map_err(|_| ImportError::SourceRead(table.name))?;
        let mut writer = Writer::new(&output, table)?;
        while let Some(row) = rows
            .next()
            .map_err(|_| ImportError::SourceRead(table.name))?
        {
            let values = table
                .columns
                .iter()
                .enumerate()
                .map(|(index, column)| column.read(&row, index))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| ImportError::SourceRead(table.name))?;
            writer.copy(&values)?;
        }
        report.tables.push(writer.report);
    }
    snapshot.commit().map_err(|_| ImportError::SourceSnapshot)?;
    output
        .commit()
        .map_err(|_| ImportError::DestinationTransaction)?;
    Ok(report)
}

fn connect(source_dsn: &str) -> Result<postgres::Client, ImportError> {
    use crate::database::postgresql::{self, ConnectError};
    postgresql::connect(source_dsn).map_err(|error| match error {
        ConnectError::Configuration => ImportError::SourceConfiguration,
        ConnectError::TlsRequired => ImportError::SourceTlsRequired,
        ConnectError::Connection => ImportError::SourceConnection,
    })
}

struct Writer<'a> {
    db: &'a Connection,
    table: &'a Table,
    insert: Statement<'a>,
    select: Statement<'a>,
    report: TableReport,
}

const BOOTSTRAP: &str = "auth:bootstrap";
const PRISTINE_BOOTSTRAP: &str = r#"{"initialized":false,"expires":0}"#;

impl<'a> Writer<'a> {
    fn new(db: &'a Connection, table: &'a Table) -> Result<Self, ImportError> {
        let Table {
            name,
            columns,
            keys,
            ..
        } = table;
        let names = columns
            .iter()
            .map(|column| column.name())
            .collect::<Vec<_>>();
        let names_sql = names.join(", ");
        let primary = names[..*keys].join(", ");
        let args = (1..=columns.len())
            .map(|index| format!("?{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let where_primary = names[..*keys]
            .iter()
            .enumerate()
            .map(|(index, key)| format!("{key} = ?{}", index + 1))
            .collect::<Vec<_>>()
            .join(" AND ");
        let insert = db.prepare(&format!("INSERT INTO {name} ({names_sql}) VALUES ({args}) ON CONFLICT ({primary}) DO NOTHING"))
            .map_err(|_| ImportError::DestinationWrite(name))?;
        let select = db
            .prepare(&format!(
                "SELECT {names_sql} FROM {name} WHERE {where_primary}"
            ))
            .map_err(|_| ImportError::DestinationWrite(name))?;
        Ok(Self {
            db,
            table,
            insert,
            select,
            report: TableReport {
                table: name,
                imported: 0,
                already_present: 0,
            },
        })
    }

    fn copy(&mut self, values: &[Value]) -> Result<(), ImportError> {
        let error = ImportError::DestinationWrite(self.table.name);
        if self
            .insert
            .execute(params_from_iter(values))
            .map_err(|_| ImportError::DestinationWrite(self.table.name))?
            == 1
        {
            self.report.imported += 1;
            return Ok(());
        }
        let existing = self
            .select
            .query_row(params_from_iter(&values[..self.table.keys]), |row| {
                (0..values.len())
                    .map(|index| row.get::<_, Value>(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .optional()
            .map_err(|_| ImportError::DestinationWrite(self.table.name))?
            .ok_or(error)?;
        if existing == values {
            self.report.already_present += 1;
            return Ok(());
        }
        if self.table.name == "operator_settings"
            && let [Value::Text(key), Value::Text(source)] = values
            && let [Value::Text(_), Value::Text(current)] = existing.as_slice()
            && key == BOOTSTRAP && current == PRISTINE_BOOTSTRAP
            && self.db.execute("UPDATE operator_settings SET data = ?1 WHERE id = 'auth:bootstrap' AND data = ?2", [source, current])
                .map_err(|_| ImportError::DestinationWrite(self.table.name))? == 1
        {
            self.report.imported += 1;
            return Ok(());
        }
        Err(ImportError::Conflict(self.table.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(values: &[&str]) -> Vec<Value> {
        values
            .iter()
            .map(|value| Value::Text((*value).to_owned()))
            .collect()
    }

    fn sqlite() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(include_str!("schema.sql"))
            .unwrap();
        connection
    }

    #[test]
    fn executable_artifact_import_preserves_binary_bytes_and_detects_conflicts() {
        let db = sqlite();
        db.execute_batch(crate::executables::workflow::sqlite::ARTIFACT_SCHEMA)
            .unwrap();
        db.execute_batch(
            "INSERT INTO changes VALUES ('change','binary','','approved','now','native-binary','{}')",
        )
        .unwrap();
        let table = TABLES
            .iter()
            .find(|table| table.name == "rust_executable_artifacts")
            .unwrap();
        let mut writer = Writer::new(&db, table).unwrap();
        let mut artifact = row(&["change", "digest"]);
        artifact.push(Value::Blob(vec![0, 0xff, 0x7f]));
        writer.copy(&artifact).unwrap();
        writer.copy(&artifact).unwrap();
        assert_eq!(writer.report.imported, 1);
        assert_eq!(writer.report.already_present, 1);
        artifact[2] = Value::Blob(vec![0]);
        assert!(matches!(
            writer.copy(&artifact),
            Err(ImportError::Conflict("rust_executable_artifacts"))
        ));
    }

    #[test]
    fn exact_reimports_skip_rows_regardless_of_composite_primary_key() {
        let db = sqlite();
        let table = TABLES
            .iter()
            .find(|table| table.name == "asset_links")
            .unwrap();
        let mut writer = Writer::new(&db, table).unwrap();
        let observed = row(&["source", "target", "RUNS", "2026-01-01", "observation"]);
        writer.copy(&observed).unwrap();
        writer.copy(&observed).unwrap();
        writer
            .copy(&row(&[
                "source",
                "target",
                "HOSTS",
                "2026-01-01",
                "observation",
            ]))
            .unwrap();
        let divergent = row(&["source", "target", "RUNS", "2026-01-02", "observation"]);
        assert!(matches!(
            writer.copy(&divergent),
            Err(ImportError::Conflict("asset_links"))
        ));
        assert_eq!(writer.report.imported, 2);
        assert_eq!(writer.report.already_present, 1);
    }

    #[test]
    fn existing_bootstrap_setting_can_only_replace_the_pristine_seed() {
        let mut db = sqlite();
        let table = TABLES
            .iter()
            .find(|table| table.name == "operator_settings")
            .unwrap();
        let source = row(&[BOOTSTRAP, r#"{"initialized":true}"#]);
        {
            let tx = db.transaction().unwrap();
            let mut writer = Writer::new(&tx, table).unwrap();
            writer.copy(&source).unwrap();
            writer
                .copy(&row(&["auth:local:test", r#"{"username":"test"}"#]))
                .unwrap();
            drop(writer);
            tx.commit().unwrap();
        }
        let mut writer = Writer::new(&db, table).unwrap();
        writer.copy(&source).unwrap();
        assert!(matches!(
            writer.copy(&row(&[
                BOOTSTRAP,
                r#"{"initialized":false,"expires":12345}"#
            ])),
            Err(ImportError::Conflict("operator_settings"))
        ));
    }

    #[test]
    fn a_conflict_rolls_back_rows_already_copied_in_the_same_transaction() {
        let mut db = sqlite();
        let table = TABLES.iter().find(|table| table.name == "assets").unwrap();
        Writer::new(&db, table)
            .unwrap()
            .copy(&row(&["x", "repository", "existing", "when", "{}"]))
            .unwrap();
        {
            let tx = db.transaction().unwrap();
            let mut writer = Writer::new(&tx, table).unwrap();
            writer
                .copy(&row(&["y", "repository", "copied", "when", "{}"]))
                .unwrap();
            assert!(matches!(
                writer.copy(&row(&["x", "repository", "changed", "when", "{}"])),
                Err(ImportError::Conflict("assets"))
            ));
        }
        let count = db
            .query_row("SELECT COUNT(*) FROM assets", [], |row| {
                row.get::<_, usize>(0)
            })
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn rejects_plaintext_remote_connections_before_connecting() {
        let error = connect("host=203.0.113.1 user=fixture dbname=fixture sslmode=disable");
        assert!(matches!(error, Err(ImportError::SourceTlsRequired)));
        let bypass = connect(
            "host=localhost hostaddr=203.0.113.1 user=fixture dbname=fixture sslmode=disable",
        );
        assert!(matches!(bypass, Err(ImportError::SourceTlsRequired)));
    }
}
