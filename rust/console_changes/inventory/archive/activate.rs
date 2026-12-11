use super::*;

const ACTIVATE: &str = r#"
set -eu
umask 077
active=$1
before=$2
after=$3
authorization=$4
parent=${active%/*}
directory="$parent/.patchrocket-staging"
stage="$directory/$5"
backup="$directory/.backup-$authorization.zip"
check() {
    [ ! -L "$1" ] && [ -f "$1" ] &&
        checksum=$(sha256sum -- "$1") && [ "${checksum%% *}" = "$2" ]
}
hold() {
    printf '%s\n' "$1"
    exit 1
}
[ ! -L "$directory" ] && [ "$(stat -c '%u:%a' -- "$directory")" = "$(id -u):700" ] ||
    hold staging_directory
exec 9>"$directory/.activation.lock"
flock -n 9 || hold busy
if check "$active" "$after"; then
    check "$backup" "$before" || hold baseline
    printf '%s\n' recovered
    exit 0
fi
check "$active" "$before" || hold baseline
check "$stage" "$after" || hold staged
backup_temp=$(mktemp "$directory/.backup.XXXXXXXX")
replacement=''
trap 'rm -f -- "$backup_temp"; if [ -n "$replacement" ]; then rm -f -- "$replacement"; fi' EXIT
trap 'exit 1' HUP INT TERM
cp -pT -- "$active" "$backup_temp"
check "$backup_temp" "$before" || hold baseline
if ! ln -T -- "$backup_temp" "$backup" 2>/dev/null; then
    check "$backup" "$before" || hold backup
fi
replacement=$(mktemp "$parent/.patchrocket-release.XXXXXXXX")
cp -pT -- "$active" "$replacement"
cat -- "$stage" > "$replacement"
check "$replacement" "$after" || hold staged
check "$active" "$before" || hold baseline
mv -fT -- "$replacement" "$active"
check "$active" "$after" || hold observation
printf '%s\n' activated
"#;

pub(crate) const KIND: &str = "activate-zip-release";
const UNAVAILABLE: &str = "The queued ZIP authorization or its worker is no longer available. Review the current release.";

struct Request<'a> {
    connection: &'a str,
    authorization: &'a str,
    rollback: bool,
    actor: &'a str,
    audit: &'a str,
}

impl Request<'_> {
    fn prepare(&self, db: &ReadConnection<'_>, lock: &str) -> Result<Prepared, Error> {
        if !valid_connection(self.connection)
            || !valid_connection(self.authorization)
            || !valid_connection(self.audit)
            || self.actor.is_empty()
        {
            return Err("Supply a Linux host connection ID and a ZIP authorization ID.".into());
        }
        prepare(db, self.connection, self.authorization, self.rollback, lock)
    }

    fn payload(&self) -> Value {
        json!({"connection_id":self.connection,"authorization":self.authorization,"rollback":self.rollback,
            "requested_by":self.actor,"audit_id":self.audit})
    }

    fn existing(&self, db: &ReadConnection<'_>) -> Result<Option<i64>, Error> {
        db.one(
            "SELECT id FROM rust_jobs WHERE kind=? AND finished_at IS NULL
             AND json_extract(payload, '$.connection_id')=? AND json_extract(payload, '$.authorization')=?
             ORDER BY id LIMIT 1",
            &[&KIND, &self.connection, &self.authorization],
            |row| row.get::<_, i64>(0),
        )
    }

    fn execute(
        &self,
        prepared: Prepared,
        job: Option<i64>,
        secret: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
    ) -> Result<Value, Error> {
        let worker = prepared.host["inventory_worker"].clone();
        let mut event = execute(prepared, self.authorization, secret)?;
        if let Some(job) = job {
            event["worker_installation"] = worker;
            event["queue_job"] = json!(job);
        }
        Ok(event)
    }
}

pub(in crate::console_changes::inventory) fn run(
    store: &mut Store,
    connection: &str,
    authorization: &str,
    rollback: bool,
    actor: &str,
) -> Result<Value, Error> {
    let audit = crate::auth::random_hex::<16>()?;
    let request = Request {
        connection,
        authorization,
        rollback,
        actor,
        audit: &audit,
    };
    match store {
        Store::Sqlite(db) => run_sqlite(db, request, None),
        Store::Postgres(db) => run_postgres(db, request, None),
    }
}

fn placement(prepared: &Prepared) -> Option<String> {
    prepared.host["inventory_worker"]
        .as_str()
        .map(crate::queue::installation_queue)
}

fn run_sqlite(
    db: &mut rusqlite::Connection,
    request: Request<'_>,
    lease: Option<&crate::queue::ClaimedJob>,
) -> Result<Value, Error> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let read = ReadConnection::Sqlite(&tx);
    let prepared = request.prepare(&read, "")?;
    let route = placement(&prepared);
    if lease.is_none()
        && let Some(route) = &route
    {
        let job = match request.existing(&read)? {
            Some(job) => job,
            None => crate::queue::enqueue(&tx, route, KIND, &request.payload(), worker::now())?,
        };
        tx.commit()?;
        return Ok(json!({"outcome":"queued","job":job}));
    }
    if let Some(job) = lease {
        if route.as_deref() != Some(job.transport()) {
            return Err(UNAVAILABLE.into());
        }
        if !job.renew(&tx, worker::now(), worker::LEASE_SECONDS)? {
            return Ok(json!({"outcome":"lease_lost"}));
        }
    }
    let mut event = request.execute(prepared, lease.map(|job| job.id), |reference| {
        crate::secrets::bundle(&tx, reference)
    })?;
    let now = worker::now();
    if let Some(job) = lease
        && !job.complete(&tx, now)?
    {
        return Ok(json!({"outcome":"lease_lost"}));
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         VALUES (?1,'ssh_archive_activate',?2,?3,?4)",
        rusqlite::params![request.audit, request.actor, now, event.to_string()],
    )?;
    tx.commit()?;
    event["audit_id"] = json!(request.audit);
    Ok(event)
}

fn run_postgres(
    db: &mut postgres::Client,
    request: Request<'_>,
    lease: Option<&crate::postgres_worker::Job>,
) -> Result<Value, Error> {
    let mut tx = db.transaction()?;
    let read = ReadConnection::borrowed_generic(&mut tx);
    let prepared = request.prepare(&read, " FOR UPDATE")?;
    let route = placement(&prepared);
    if lease.is_none()
        && let Some(route) = &route
    {
        let job = match request.existing(&read)? {
            Some(job) => job,
            None => crate::queue::enqueue_postgres(
                &mut tx,
                route,
                KIND,
                &request.payload().to_string(),
                worker::now(),
            )?,
        };
        tx.commit()?;
        return Ok(json!({"outcome":"queued","job":job}));
    }
    if let Some(job) = lease {
        if route.as_deref() != Some(job.transport()) {
            return Err(UNAVAILABLE.into());
        }
        if !job.renew(&mut tx, worker::now())? {
            return Ok(json!({"outcome":"lease_lost"}));
        }
    }
    let mut event = request.execute(prepared, lease.map(|job| job.id), |reference| {
        crate::secrets::bundle_postgres(&mut tx, reference)
    })?;
    let now = worker::now();
    if let Some(job) = lease
        && !job.finish(&mut tx, now, None)?
    {
        return Ok(json!({"outcome":"lease_lost"}));
    }
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         VALUES ($1,'ssh_archive_activate',$2,$3,$4)",
        &[&request.audit, &request.actor, &now, &event.to_string()],
    )?;
    tx.commit()?;
    event["audit_id"] = json!(request.audit);
    Ok(event)
}

fn queued_request(payload: &Value) -> Request<'_> {
    Request {
        connection: payload["connection_id"].as_str().unwrap_or_default(),
        authorization: payload["authorization"].as_str().unwrap_or_default(),
        rollback: payload["rollback"] == true,
        actor: payload["requested_by"].as_str().unwrap_or_default(),
        audit: payload["audit_id"].as_str().unwrap_or_default(),
    }
}

fn outcome(event: &Value) -> &'static str {
    match event["outcome"].as_str() {
        Some("lease_lost") => "lease_lost",
        Some("held") => "held",
        Some("unconfirmed") => "unconfirmed",
        _ => "complete",
    }
}

pub(crate) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    match run_sqlite(db, queued_request(&job.payload), Some(job)) {
        Ok(event) => Ok(outcome(&event)),
        Err(error) if error.is::<rusqlite::Error>() => Err(error),
        Err(_) => Ok(if job.fail(db, worker::now(), UNAVAILABLE)? {
            "failed"
        } else {
            "lease_lost"
        }),
    }
}

pub(crate) fn postgres(
    db: &mut postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    match run_postgres(db, queued_request(&job.payload), Some(job)) {
        Ok(event) => Ok(outcome(&event)),
        Err(error) if error.is::<postgres::Error>() => Err(error),
        Err(_) => {
            let mut tx = db.transaction()?;
            let finished = job.finish(&mut tx, worker::now(), Some(UNAVAILABLE))?;
            tx.commit()?;
            Ok(if finished { "failed" } else { "lease_lost" })
        }
    }
}

pub(crate) fn status(
    db: &ReadConnection<'_>,
    connection: &str,
    authorization: &str,
) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT j.id,j.finished_at,j.failure,a.id,a.data FROM rust_jobs j
         LEFT JOIN operational_audit a ON a.id=json_extract(j.payload, '$.audit_id') AND a.kind='ssh_archive_activate'
         WHERE j.kind=? AND json_extract(j.payload, '$.connection_id')=?
           AND json_extract(j.payload, '$.authorization')=? ORDER BY j.id DESC LIMIT 1",
        &[&KIND, &connection, &authorization],
        |row| {
            let finished: Option<i64> = row.get(1)?;
            let failure: Option<String> = row.get(2)?;
            let audit: Option<String> = row.get(3)?;
            let event: Option<String> = row.get(4)?;
            let event: Value = event.as_deref().map(serde_json::from_str).transpose()?.unwrap_or(Value::Null);
            Ok(json!({"job":row.get::<_, i64>(0)?,"pending":finished.is_none(),
                "error":event["reason"].as_str().or(failure.as_ref().map(|_| UNAVAILABLE)), "audit_id":audit}))
        },
    )
}

struct Prepared {
    host: Value,
    event: Value,
}

fn prepare(
    db: &ReadConnection<'_>,
    connection: &str,
    authorization: &str,
    rollback: bool,
    lock_clause: &str,
) -> Result<Prepared, Error> {
    let host = db
        .one(
            &format!(
                "SELECT data FROM inventory_connections WHERE id=? AND kind='vm'{lock_clause}"
            ),
            &[&connection],
            |row| row.get::<_, String>(0),
        )?
        .ok_or("Choose a configured Linux host.")?;
    let host: Value = serde_json::from_str(&host)?;
    let kind = if rollback {
        linux_hosts::archives::ROLLBACK_AUTHORIZE
    } else {
        linux_hosts::archives::AUTHORIZE
    };
    let raw = db
        .one(
            "SELECT a.data FROM operational_audit a
         WHERE a.id=? AND a.kind=? AND json_extract(a.data, '$.connection')=?
         AND NOT EXISTS (SELECT 1 FROM operational_audit e
             WHERE e.kind IN ('ssh_archive_revoke','ssh_archive_activate')
             AND json_extract(e.data, '$.authorization')=a.id
             AND (e.kind='ssh_archive_revoke' OR json_extract(e.data, '$.outcome')='activated'))",
            &[&authorization, &kind, &connection],
            |row| row.get::<_, String>(0),
        )?
        .ok_or("Choose an unused ZIP authorization for this host.")?;
    let mut event: Value = serde_json::from_str(&raw)?;
    if event["settings_binding"] != linux_hosts::archives::binding(&host)
        || event["active_path"] != host["release_archive_path"]
    {
        event["authorization"] = json!(authorization);
        return Ok(Prepared {
            host,
            event: held(
                event,
                "Host settings changed. Stage and authorize the ZIP again.",
            ),
        });
    }
    let latest = linux_hosts::archives::release_head(db, connection)?;
    if rollback {
        let activation = event["rollback_of"]
            .as_str()
            .ok_or("The rollback has no source activation.")?;
        let stage = event["stage"]
            .as_str()
            .ok_or("The rollback has no staging reference.")?;
        let mut expected =
            linux_hosts::archives::rollback_event(latest.as_ref(), activation, stage, &host)?;
        if let Some(window) = event.get("window") {
            expected["window"] = window.clone();
        }
        if expected != event {
            event["authorization"] = json!(authorization);
            return Ok(Prepared {
                host,
                event: held(
                    event,
                    "The rollback approval no longer matches the original activation.",
                ),
            });
        }
    }
    let previous = latest.map_or(0, |receipt| receipt.sequence);
    event["release_sequence"] = json!(
        previous
            .checked_add(1)
            .ok_or("The ZIP release sequence is exhausted.")?
    );
    event["authorization"] = json!(authorization);
    Ok(Prepared { host, event })
}

fn dispatch_window(event: &mut Value, now: i64) -> bool {
    use crate::maintenance_window::{self as schedule, State};
    let reason = match schedule::state(&event["window"], now) {
        State::Unscheduled => return true,
        State::Open(occurrence) => {
            event["dispatch_window"] = json!(occurrence);
            return true;
        }
        State::Waiting(_) => "The ZIP maintenance window has not opened.",
        State::Closed => {
            "The final ZIP maintenance window closed. Revoke and authorize again to choose a new window."
        }
        State::Invalid => "The ZIP maintenance schedule is unavailable.",
    };
    event["dispatch_window"] = Value::Null;
    event["outcome"] = json!("held");
    event["reason"] = json!(reason);
    false
}

fn held(mut event: Value, reason: &'static str) -> Value {
    event["outcome"] = json!("held");
    event["reason"] = json!(reason);
    event
}

fn execute(
    Prepared { host, mut event }: Prepared,
    authorization: &str,
    secret: impl FnOnce(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Value, Error> {
    if event["outcome"] == "held" || !dispatch_window(&mut event, worker::now()) {
        return Ok(event);
    }
    let active = event["active_path"]
        .as_str()
        .filter(|path| linux_hosts::valid_release_archive_path(path))
        .ok_or("The authorization has an invalid release ZIP path.")?;
    let digest = |field: &str| {
        event[field]
            .as_str()
            .filter(|text| linux_hosts::archives::valid_digest(text))
            .ok_or("The authorization has an invalid archive digest.")
    };
    let before = digest("baseline_sha256")?;
    let after = digest("digest")?;
    let (parent, _) = active.rsplit_once('/').expect("validated archive path");
    let backup = format!("{parent}/.patchrocket-staging/.backup-{authorization}.zip");
    let (target, bundle) = match linux_hosts::credentials_with(&host, secret) {
        Ok(credentials) => credentials,
        Err(reason) => return Ok(held(event, reason)),
    };
    let (_, known_hosts, port) = match linux_hosts::ssh_settings(&bundle, &host["port"]) {
        Ok(settings) => settings,
        Err(reason) => return Ok(held(event, reason)),
    };
    if event["known_hosts_sha256"] != linux_hosts::archives::pin_digest(known_hosts)
        || event["port"] != port
    {
        return Ok(held(
            event,
            "The SSH credential's pinned host keys or port changed. Stage and authorize the ZIP again.",
        ));
    }
    let staged_file = format!("{after}.zip");
    let source_file = event["source_file"].as_str().unwrap_or(&staged_file);
    let command = shell_command(
        ACTIVATE,
        &[active, before, after, authorization, source_file],
    );
    if !dispatch_window(&mut event, worker::now()) {
        return Ok(event);
    }
    let attempt = linux_hosts::run_ssh(
        target,
        &host["port"],
        &bundle,
        b"",
        &[&command],
        256,
        Duration::from_secs(25),
    );
    let (state, reason) = match attempt {
        Ok((true, reply)) if reply == "activated\n" => ("activated", None),
        Ok((true, reply)) if reply == "recovered\n" => ("activated", None),
        Ok((false, reply)) => match reply.trim() {
            "baseline" => (
                "held",
                Some("The live ZIP does not match the reviewed baseline."),
            ),
            "staged" => (
                "held",
                Some("The staged ZIP does not match the authorized digest."),
            ),
            "backup" => (
                "held",
                Some("The existing rollback copy differs from the reviewed baseline."),
            ),
            "busy" => (
                "held",
                Some("Another ZIP activation is running in this release directory."),
            ),
            "staging_directory" => (
                "held",
                Some(
                    "The host staging directory is missing or its ownership or permissions changed.",
                ),
            ),
            _ => (
                "unconfirmed",
                Some(
                    "The host could not confirm ZIP activation. Retry this authorization to reconcile the archive state.",
                ),
            ),
        },
        _ => (
            "unconfirmed",
            Some(
                "SSH did not confirm ZIP activation. Retry this authorization to reconcile the archive state.",
            ),
        ),
    };
    event["outcome"] = json!(state);
    event["reason"] = json!(reason);
    if state == "activated" {
        event["backup_path"] = json!(backup);
    }
    Ok(event)
}

#[test]
fn activation_checks_both_files_and_reconciles_a_lost_receipt() {
    use std::{fs, process::Command};

    let root = tempfile::tempdir().unwrap();
    let active = root.path().join("current.zip");
    let directory = root.path().join(".patchrocket-staging");
    fs::create_dir(&directory).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let before = format!("{:x}", Sha256::digest(b"before"));
    let after = format!("{:x}", Sha256::digest(b"after"));
    let staged = directory.join(format!("{after}.zip"));
    let authorization = "a".repeat(32);
    let backup = directory.join(format!(".backup-{authorization}.zip"));
    let command = shell_command(
        ACTIVATE,
        &[
            active.to_str().unwrap(),
            &before,
            &after,
            &authorization,
            &format!("{after}.zip"),
        ],
    );
    let activate = || {
        let output = Command::new("sh").args(["-c", &command]).output().unwrap();
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    fs::write(&active, b"before").unwrap();
    fs::set_permissions(&active, fs::Permissions::from_mode(0o640)).unwrap();
    fs::write(&staged, b"bad").unwrap();
    assert_eq!(activate(), (false, "staged\n".into()));
    assert!(!backup.exists());
    fs::write(&staged, b"after").unwrap();
    fs::write(&active, b"unexpected").unwrap();
    assert_eq!(activate(), (false, "baseline\n".into()));
    assert!(!backup.exists());
    fs::write(&active, b"before").unwrap();
    assert_eq!(activate(), (true, "activated\n".into()));
    assert_eq!(fs::read(&active).unwrap(), b"after");
    assert_eq!(fs::read(&backup).unwrap(), b"before");
    assert_eq!(
        fs::metadata(&active).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(activate(), (true, "recovered\n".into()));
}
