use std::collections::BTreeMap;

use postgres::Transaction;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use super::{
    Error, Form, ReadConnection, ansible_scope_targets, busy, group_scan_asset, scheduled_interval,
};

pub(crate) const GROUP_SCHEDULE: &str = "linux_group_scan_schedule";
pub(crate) const ERROR: &str = "Select up to 25 idle hosts from this Ansible group or import, then enter an interval between 0 and 43200 minutes. Enabling a scan schedule requires supported inventory and a managed SSH credential on every selected host. Reload if an existing schedule changed.";
const HOST_EVENT: &str = "linux_scan_schedule_changed";

struct Request<'a> {
    ids: std::collections::BTreeSet<&'a str>,
    previous: BTreeMap<String, i64>,
    group: &'a str,
    import: &'a str,
    minutes: i64,
    actor: &'a str,
    id: String,
    at: i64,
    hosts: Vec<Value>,
}

impl<'a> Request<'a> {
    fn new(db: &ReadConnection<'_>, form: &'a Form) -> Result<Self, Error> {
        let ids = ansible_scope_targets(db, form, ERROR)?;
        let previous: BTreeMap<String, i64> =
            serde_json::from_str(&form.previous_scan_intervals).map_err(|_| ERROR)?;
        let minutes = form
            .interval
            .parse::<i64>()
            .ok()
            .filter(|value| (0..=43200).contains(value))
            .ok_or(ERROR)?;
        if previous.len() != ids.len() || ids.iter().any(|id| !previous.contains_key(*id)) {
            return Err(ERROR.into());
        }
        Ok(Self {
            ids,
            previous,
            group: &form.refresh_group,
            import: &form.refresh_import,
            minutes,
            actor: form.actor.as_deref().ok_or("Administrator required.")?,
            id: form.audit_request_id()?,
            at: crate::worker::now(),
            hosts: Vec::new(),
        })
    }

    fn change(
        &mut self,
        id: &str,
        name: &str,
        raw: &str,
        read_asset: impl FnOnce(&str) -> Result<Option<String>, Error>,
    ) -> Result<Option<(String, String)>, Error> {
        let mut data: Value = serde_json::from_str(raw)?;
        let previous = scheduled_interval(&data);
        if busy(&data, self.at)
            || self.previous.get(id) != Some(&previous)
            || (!self.group.is_empty()
                && !data["ansible_groups"]
                    .as_array()
                    .is_some_and(|groups| groups.iter().any(|group| group == self.group)))
        {
            return Err(ERROR.into());
        }
        if self.minutes > 0 {
            if !data["credential"]
                .as_str()
                .is_some_and(crate::secrets::valid_reference)
            {
                return Err(ERROR.into());
            }
            group_scan_asset(&data, read_asset)?;
        }
        if previous == self.minutes {
            return Ok(None);
        }
        super::set_scan_interval(&mut data, self.minutes, self.at);
        self.hosts
            .push(json!({"connection":id,"name":name,"previous_minutes":previous}));
        let event = json!({
            "connection":id,"previous_minutes":previous,"minutes":self.minutes,
            "action":GROUP_SCHEDULE,"group_request":self.id,
        });
        Ok(Some((data.to_string(), event.to_string())))
    }

    fn receipt(&self) -> String {
        let mut receipt = json!({"minutes":self.minutes,"hosts":self.hosts});
        if self.import.is_empty() {
            receipt["group"] = json!(self.group);
        } else {
            receipt["import"] = json!(self.import);
        }
        receipt.to_string()
    }
}

pub(super) fn save_sqlite(tx: &rusqlite::Transaction<'_>, form: &Form) -> Result<(), Error> {
    let mut request = Request::new(&ReadConnection::Sqlite(tx), form)?;
    for id in std::mem::take(&mut request.ids) {
        let (name, raw): (String, String) = tx
            .query_row(
                "SELECT name,data FROM inventory_connections WHERE id=?1 AND kind='vm'",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(ERROR)?;
        if let Some((updated, event)) = request.change(id, &name, &raw, |asset| {
            Ok(tx
                .query_row(
                    "SELECT data FROM assets WHERE id=?1 AND kind='linux'",
                    [asset],
                    |row| row.get(0),
                )
                .optional()?)
        })? {
            tx.execute(
                "UPDATE inventory_connections SET data=?2 WHERE id=?1",
                params![id, updated],
            )?;
            tx.execute(
                "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
                params![crate::auth::random_hex::<16>()?, HOST_EVENT, request.actor, request.at, event],
            )?;
        }
    }
    if !request.hosts.is_empty() {
        tx.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES (?1,?2,?3,?4,?5)",
            params![
                request.id,
                GROUP_SCHEDULE,
                request.actor,
                request.at,
                request.receipt()
            ],
        )?;
    }
    Ok(())
}

pub(super) fn save_postgres(tx: &mut Transaction<'_>, form: &Form) -> Result<(), Error> {
    let mut request = Request::new(&ReadConnection::borrowed_generic(tx), form)?;
    for id in std::mem::take(&mut request.ids) {
        let row = tx
            .query_opt(
                "SELECT name,data FROM inventory_connections WHERE id=$1 AND kind='vm' FOR UPDATE",
                &[&id],
            )?
            .ok_or(ERROR)?;
        if let Some((updated, event)) =
            request.change(id, row.try_get(0)?, row.try_get(1)?, |asset| {
                Ok(tx
                    .query_opt(
                        "SELECT data FROM assets WHERE id=$1 AND kind='linux'",
                        &[&asset],
                    )?
                    .map(|row| row.try_get(0))
                    .transpose()?)
            })?
        {
            tx.execute(
                "UPDATE inventory_connections SET data=$2 WHERE id=$1",
                &[&id, &updated],
            )?;
            tx.execute(
                "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
                &[&crate::auth::random_hex::<16>()?, &HOST_EVENT, &request.actor, &request.at, &event],
            )?;
        }
    }
    if !request.hosts.is_empty() {
        tx.execute(
            "INSERT INTO operational_audit(id,kind,actor,created_at,data) VALUES ($1,$2,$3,$4,$5)",
            &[
                &request.id,
                &GROUP_SCHEDULE,
                &request.actor,
                &request.at,
                &request.receipt(),
            ],
        )?;
    }
    Ok(())
}
