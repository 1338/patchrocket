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

    pub(super) fn batch_hold(&mut self, job: &Value) -> Result<Option<&'static str>, Error> {
        use crate::database::read::Connection as Read;
        match self {
            Self::Postgres(db) => super::read_batch_hold(&Read::borrowed_postgres(db), job),
            Self::Sqlite(db) => super::read_batch_hold(&Read::Sqlite(db), job),
        }
    }

    pub(super) fn canary_gate(
        &mut self,
        asset: &str,
        job: &Value,
    ) -> Result<super::CanaryGate, Error> {
        use crate::database::read::Connection as Read;
        match self {
            Self::Postgres(db) => super::read_canary_gate(&Read::borrowed_postgres(db), asset, job),
            Self::Sqlite(db) => super::read_canary_gate(&Read::Sqlite(db), asset, job),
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
        "SELECT id,data FROM inventory_connections WHERE kind='vm' AND json_extract(data,'$.target')=?1 AND json_extract(data,'$.last_discovery.asset_id')=?2 ORDER BY id LIMIT 2",
    )?;
    let rows = query
        .query_map([target, id], |row| {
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

    pub(super) fn last_verified(&mut self, asset: &str) -> Result<Value, Error> {
        let raw: Option<String> = match self {
            Self::Postgres(tx) => tx.query_opt(
                "SELECT data FROM audit WHERE kind='vm_package.verified' AND data::jsonb->>'asset'=$1 ORDER BY id DESC LIMIT 1",
                &[&asset],
            )?.map(|row| row.get(0)),
            Self::Sqlite(tx) => tx.query_row(
                "SELECT data FROM audit WHERE kind='vm_package.verified' AND json_extract(data,'$.asset')=?1 ORDER BY id DESC LIMIT 1",
                [asset], |row| row.get(0),
            ).optional()?,
        };
        Ok(raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or(Value::Null))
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

    pub(super) fn host_name(&mut self, id: &str) -> Result<String, Error> {
        Ok(match self {
            Self::Postgres(tx) => tx
                .query_one("SELECT name FROM inventory_connections WHERE id=$1", &[&id])?
                .try_get(0)?,
            Self::Sqlite(tx) => tx.query_row(
                "SELECT name FROM inventory_connections WHERE id=?1",
                [id],
                |row| row.get(0),
            )?,
        })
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

    pub(super) fn enqueue(
        &mut self,
        transport: &str,
        payload: &Value,
        at: i64,
    ) -> Result<(), Error> {
        match self {
            Self::Postgres(tx) => {
                crate::queue::enqueue_postgres(tx, transport, KIND, &payload.to_string(), at)?;
            }
            Self::Sqlite(tx) => {
                queue::enqueue(tx, transport, KIND, payload, at)?;
            }
        }
        Ok(())
    }

    pub(super) fn enqueue_inventory(
        &mut self,
        mut connection: Connection,
        at: i64,
    ) -> Result<(), Error> {
        match self {
            Self::Postgres(tx) => {
                crate::postgres_worker::enqueue(
                    tx,
                    &connection.id,
                    linux_hosts::KIND,
                    &mut connection.data,
                    at,
                )?;
            }
            Self::Sqlite(tx) => {
                connections::enqueue_connection_job(
                    tx,
                    &connection.id,
                    linux_hosts::KIND,
                    "discover",
                    at,
                    None,
                )?;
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

    pub(super) fn batch_approval_hold(
        &mut self,
        job: &Value,
    ) -> Result<Option<&'static str>, Error> {
        use crate::database::read::Connection as Read;
        if let Some(batch) = job["batch"]
            .as_str()
            .filter(|batch| super::valid_batch_id(batch))
        {
            let key = super::batch_key(batch);
            self.reserve(&key)?;
            // The same row serializes all approval decisions and pause changes for this batch.
            self.current(&key)?;
        }
        match self {
            Self::Postgres(tx) => super::read_batch_approval_hold(&Read::borrowed_generic(tx), job),
            Self::Sqlite(tx) => super::read_batch_approval_hold(&Read::Sqlite(tx), job),
        }
    }

    pub(super) fn canary_gate(
        &mut self,
        asset: &str,
        job: &Value,
    ) -> Result<super::CanaryGate, Error> {
        use crate::database::read::Connection as Read;
        match self {
            Self::Postgres(tx) => super::read_canary_gate(&Read::borrowed_generic(tx), asset, job),
            Self::Sqlite(tx) => super::read_canary_gate(&Read::Sqlite(tx), asset, job),
        }
    }

    pub(super) fn batch_plan_assets(
        &mut self,
        form: &linux_hosts::Form,
    ) -> Result<linux_hosts::BatchTargets, Error> {
        use crate::database::read::Connection as Read;
        match self {
            Self::Postgres(tx) => linux_hosts::batch_plan_assets(&Read::borrowed_generic(tx), form),
            Self::Sqlite(tx) => linux_hosts::batch_plan_assets(&Read::Sqlite(tx), form),
        }
    }

    pub(super) fn maintenance_schedule(
        &mut self,
        form: &linux_hosts::Form,
    ) -> Result<Option<crate::maintenance_window::Window>, Error> {
        use crate::database::read::Connection as Read;
        let at = crate::worker::now();
        match self {
            Self::Postgres(tx) => {
                crate::maintenance_schedules::select(&Read::borrowed_generic(tx), form, at)
            }
            Self::Sqlite(tx) => crate::maintenance_schedules::select(&Read::Sqlite(tx), form, at),
        }
    }

    pub(super) fn batch_report(&mut self, batch: &str) -> Result<Option<Value>, Error> {
        use crate::database::read::Connection as Read;
        match self {
            Self::Postgres(tx) => super::batch_report(&Read::borrowed_generic(tx), batch),
            Self::Sqlite(tx) => super::batch_report(&Read::Sqlite(tx), batch),
        }
    }

    pub(super) fn batch_in_flight(&mut self, batch: &str) -> Result<i64, Error> {
        use crate::database::read::Connection as Read;
        match self {
            Self::Postgres(tx) => super::read_batch_in_flight(&Read::borrowed_generic(tx), batch),
            Self::Sqlite(tx) => super::read_batch_in_flight(&Read::Sqlite(tx), batch),
        }
    }

    pub(super) fn set_batch_pause(
        &mut self,
        batch: &str,
        paused: bool,
        actor: &str,
    ) -> Result<(), Error> {
        let exists = match self {
            Self::Postgres(tx) => tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM operational_audit WHERE id=$1 AND kind=$2)",
                    &[&batch, &linux_hosts::BATCH_PLAN],
                )?
                .try_get(0)?,
            Self::Sqlite(tx) => tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM operational_audit WHERE id=?1 AND kind=?2)",
                params![batch, linux_hosts::BATCH_PLAN],
                |row| row.get::<_, bool>(0),
            )?,
        };
        if !exists {
            return Err("Choose a recorded package batch.".into());
        }
        let key = super::batch_key(batch);
        self.reserve(&key)?;
        if self
            .current(&key)?
            .is_some_and(|state| state["paused"] == true)
            == paused
        {
            return Ok(());
        }
        let state = json!({"paused":paused}).to_string();
        let event = json!({"batch":batch,"paused":paused}).to_string();
        let event_id = connections::random_id()?;
        let at = crate::worker::now();
        match self {
            Self::Postgres(tx) => {
                tx.execute(
                    "UPDATE operator_settings SET data=$2 WHERE id=$1",
                    &[&key, &state],
                )?;
                tx.execute("INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                    &[&event_id,&linux_hosts::BATCH_CONTROL,&actor,&at,&event])?;
            }
            Self::Sqlite(tx) => {
                tx.execute(
                    "UPDATE operator_settings SET data=?2 WHERE id=?1",
                    params![key, state],
                )?;
                tx.execute("INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                    params![event_id,linux_hosts::BATCH_CONTROL,actor,at,event])?;
            }
        }
        Ok(())
    }

    pub(super) fn audit_batch_plan(
        &mut self,
        batch: &super::BatchPlan<'_>,
        package: &str,
        assets: &[String],
        actor: &str,
        at: i64,
    ) -> Result<(), Error> {
        let id = batch.id;
        let raw = json!({"package":package,"assets":assets,"queued":assets.len(),"canary":batch.canary,"parallel":batch.limit,"waves":batch.waves,"window":batch.window,"source_batch":batch.source_batch})
            .to_string();
        let kind = linux_hosts::BATCH_PLAN;
        match self {
            Self::Postgres(tx) => tx.execute(
                "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&id,&kind,&actor,&at,&raw],
            )?,
            Self::Sqlite(tx) => tx.execute(
                "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                params![id,kind,actor,at,raw],
            )? as u64,
        };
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
    pub(super) fn matches_connection(&self, connection: &Connection) -> bool {
        let transport = match self {
            Self::Postgres(row) => row.transport(),
            Self::Sqlite(row) => row.transport(),
        };
        let payload = self.payload();
        transport == connection.transport()
            && (payload["connection_id"] == connection.id
                || (payload["connection_id"].is_null() && transport == "jobs"))
    }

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
