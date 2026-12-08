use postgres::{Client, Transaction};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use super::{
    CHANGED, Connection, ENABLE, Error, KIND, connections, host_target, linux_hosts, runner,
};
use crate::queue;

pub(super) enum Backend<'a> {
    Postgres(&'a mut Client),
    Sqlite(&'a mut rusqlite::Connection),
}

pub(super) enum Write<'a> {
    Postgres(Transaction<'a>),
    Sqlite(rusqlite::Transaction<'a>),
}

pub(super) enum Lease<'a> {
    Postgres(&'a crate::postgres_worker::Job),
    Sqlite(&'a queue::ClaimedJob),
}

impl Backend<'_> {
    pub(super) fn begin(&mut self) -> Result<Write<'_>, Error> {
        Ok(match self {
            Self::Postgres(db) => Write::Postgres(db.transaction()?),
            Self::Sqlite(db) => {
                Write::Sqlite(db.transaction_with_behavior(TransactionBehavior::Immediate)?)
            }
        })
    }

    pub(super) fn enabled(&mut self, id: &str, job: Option<&Value>) -> Result<Connection, Error> {
        match self {
            Self::Postgres(db) => super::enabled(*db, id, job, false),
            Self::Sqlite(db) => check_enabled(connection_sqlite(db, id)?, id, job),
        }
    }

    pub(super) fn run(
        &mut self,
        connection: &Value,
        job: &Value,
        operation: &str,
    ) -> Result<Value, &'static str> {
        runner::run(
            |reference| match self {
                Self::Postgres(db) => crate::secrets::bundle_postgres(*db, reference),
                Self::Sqlite(db) => crate::secrets::bundle(db, reference),
            },
            connection,
            job,
            operation,
        )
    }
}

fn check_enabled(
    connection: Option<Connection>,
    id: &str,
    job: Option<&Value>,
) -> Result<Connection, Error> {
    let connection = connection.filter(|value| value.enabled(id)).ok_or(ENABLE)?;
    if job.is_some_and(|job| job["connection"] != connection.binding()) {
        return Err(CHANGED.into());
    }
    Ok(connection)
}

fn connection_sqlite(db: &rusqlite::Connection, id: &str) -> Result<Option<Connection>, Error> {
    let raw: Option<String> = db
        .query_row(
            "SELECT data FROM assets WHERE id=?1 AND kind='linux'",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let host = serde_json::from_str(&raw)?;
    let Some(target) = host_target(id, &host) else {
        return Ok(None);
    };
    let mut query = db.prepare(
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND json_extract(data,'$.target')=?1 ORDER BY id LIMIT 2",
    )?;
    let rows = query
        .query_map([target], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [(id, raw)] = rows.as_slice() else {
        return Ok(None);
    };
    Ok(Some(Connection {
        id: id.clone(),
        data: serde_json::from_str(raw)?,
    }))
}

impl Write<'_> {
    pub(super) fn reserve(&mut self, key: &str) -> Result<(), Error> {
        match self {
            Self::Postgres(tx) => tx.execute("INSERT INTO operator_settings(id,data) VALUES ($1,'{}') ON CONFLICT(id) DO NOTHING", &[&key])?,
            Self::Sqlite(tx) => tx.execute("INSERT INTO operator_settings(id,data) VALUES (?1,'{}') ON CONFLICT(id) DO NOTHING", [key])? as u64,
        };
        Ok(())
    }

    pub(super) fn current(&mut self, key: &str) -> Result<Option<Value>, Error> {
        match self {
            Self::Postgres(tx) => super::current(tx, key, true),
            Self::Sqlite(tx) => {
                let raw: Option<String> = tx
                    .query_row(
                        "SELECT data FROM operator_settings WHERE id=?1",
                        [key],
                        |row| row.get(0),
                    )
                    .optional()?;
                Ok(raw.as_deref().map(serde_json::from_str).transpose()?)
            }
        }
    }

    pub(super) fn connection(&mut self, id: &str) -> Result<Option<Connection>, Error> {
        match self {
            Self::Postgres(tx) => {
                let Some((_, host)) = super::asset(tx, id)? else {
                    return Ok(None);
                };
                super::connection(tx, id, &host, true)
            }
            Self::Sqlite(tx) => connection_sqlite(tx, id),
        }
    }

    pub(super) fn enabled(&mut self, id: &str, job: Option<&Value>) -> Result<Connection, Error> {
        check_enabled(self.connection(id)?, id, job)
    }

    pub(super) fn persist(&mut self, key: &str, job: &Value, actor: &str) -> Result<(), Error> {
        let mut event = job.clone();
        event["actor"] = json!(actor);
        let status = job["status"]
            .as_str()
            .ok_or("Invalid package update status.")?;
        let kind = format!("vm_package.{status}");
        let attempt = job["id"].as_str().ok_or("Invalid package attempt ID.")?;
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let event_id = format!("{:020}-{}", stamp.as_micros(), connections::random_id()?);
        let at = chrono::DateTime::from_timestamp(stamp.as_secs().try_into()?, 0)
            .ok_or("Invalid package update timestamp.")?
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
        match self {
            Self::Postgres(tx) => {
                tx.execute(
                    "UPDATE operator_settings SET data=$2 WHERE id=$1",
                    &[&key, &job.to_string()],
                )?;
                tx.execute(
                    "INSERT INTO audit(id,change_id,kind,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&event_id, &attempt, &kind, &at, &event.to_string()],
                )?;
            }
            Self::Sqlite(tx) => {
                tx.execute(
                    "UPDATE operator_settings SET data=?2 WHERE id=?1",
                    params![key, job.to_string()],
                )?;
                tx.execute(
                    "INSERT INTO audit(id,change_id,kind,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                    params![event_id, attempt, kind, at, event.to_string()],
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn enqueue(&mut self, payload: &Value, at: i64) -> Result<(), Error> {
        match self {
            Self::Postgres(tx) => {
                tx.execute("INSERT INTO rust_jobs(queue_name,kind,payload,available_at) VALUES ('jobs',$1,$2,$3)", &[&KIND, &payload.to_string(), &at])?;
            }
            Self::Sqlite(tx) => {
                queue::enqueue(tx, "jobs", KIND, payload, at)?;
            }
        }
        Ok(())
    }

    pub(super) fn enqueue_scan(
        &mut self,
        mut connection: Connection,
        job: &Value,
        at: i64,
    ) -> Result<(), Error> {
        let id = &connection.id;
        match self {
            Self::Postgres(tx) => {
                crate::postgres_worker::enqueue(
                    tx,
                    id,
                    linux_hosts::SCAN,
                    &mut connection.data,
                    at,
                )?;
                connection.data["package_scan"] =
                    json!({"attempt":job["id"],"token":connection.data["token"],"status":"queued"});
                tx.execute(
                    "UPDATE inventory_connections SET data=$2 WHERE id=$1",
                    &[id, &connection.data.to_string()],
                )?;
            }
            Self::Sqlite(tx) => {
                connections::enqueue_connection_job(tx, id, linux_hosts::SCAN, "scan", at, None)?;
                tx.execute(
                    "UPDATE inventory_connections SET data=json_set(data,'$.package_scan',
                     json_object('attempt',?2,'token',json_extract(data,'$.token'),'status','queued')) WHERE id=?1",
                    params![id, job["id"].as_str()],
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn commit(self) -> Result<(), Error> {
        match self {
            Self::Postgres(tx) => tx.commit()?,
            Self::Sqlite(tx) => tx.commit()?,
        }
        Ok(())
    }
}

impl Lease<'_> {
    pub(super) fn payload(&self) -> &Value {
        match self {
            Self::Postgres(row) => &row.payload,
            Self::Sqlite(row) => &row.payload,
        }
    }

    pub(super) fn renew(&self, tx: &mut Write<'_>, at: i64) -> Result<bool, Error> {
        match (self, tx) {
            (Self::Postgres(row), Write::Postgres(tx)) => row.renew(tx, at),
            (Self::Sqlite(row), Write::Sqlite(tx)) => Ok(row.renew(tx, at, 3600)?),
            _ => Err("Invalid package job store.".into()),
        }
    }

    pub(super) fn finish(
        &self,
        tx: &mut Write<'_>,
        at: i64,
        reason: Option<&str>,
    ) -> Result<bool, Error> {
        match (self, tx) {
            (Self::Postgres(row), Write::Postgres(tx)) => row.finish(tx, at, reason),
            (Self::Sqlite(row), Write::Sqlite(tx)) => Ok(match reason {
                Some(reason) => row.fail(tx, at, reason)?,
                None => row.complete(tx, at)?,
            }),
            _ => Err("Invalid package job store.".into()),
        }
    }
}
