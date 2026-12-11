use super::*;

const PROBE: &str = r#"
set -eu
export LC_ALL=C
active=$1
url=$2
header=$3
unit=$4
checksum() {
    [ ! -L "$active" ] && [ -f "$active" ] &&
        sum=$(timeout 8 sha256sum -- "$active" 2>/dev/null) &&
        printf '%s' "${sum%% *}"
}
before=$(checksum) || before=''
headers=$(curl --disable --silent --noproxy '*' --proto '=http' --connect-timeout 2 --max-time 4 --dump-header - --output /dev/null -- "$url") || headers=''
health=$(printf '%s\n' "$headers" | awk -v header="$header" '
    { sub(/\r$/, "") }
    /^HTTP\/[0-9.]+ [0-9][0-9][0-9] / { status=$2; count=0; digest=""; headers=1; next }
    /^HTTP\/[0-9.]+ [0-9][0-9][0-9]$/ { status=$2; count=0; digest=""; headers=1; next }
    /^$/ { headers=0; next }
    headers {
        colon=index($0, ":")
        if (colon && tolower(substr($0, 1, colon-1)) == header) {
            count++
            digest=substr($0, colon+1)
            sub(/^[ \t]+/, "", digest)
            sub(/[ \t]+$/, "", digest)
            sub(/^sha256:/, "", digest)
        }
    }
    END {
        if (count != 1 || length(digest) != 64 || digest !~ /^[0-9a-f]+$/) digest=""
        printf "%s\t%s", status, digest
    }
')
service=''
if [ -n "$unit" ]; then
    service=$(systemctl is-active -- "$unit" 2>/dev/null) || :
    case "$service" in active|inactive|failed|activating|deactivating|reloading) ;; *) service='' ;; esac
fi
after=$(checksum) || after=''
printf 'PATCHROCKET-ZIP\t1\n%s\n%s\n%s\n%s\n' "$before" "$after" "$health" "$service"
"#;

pub(crate) const KIND: &str = "zip-runtime-verification";
const FAILED: &str =
    "ZIP verification could not read current release evidence. Check the host settings and retry.";

enum Backend<'a> {
    Sqlite(&'a mut rusqlite::Connection),
    Postgres(&'a mut postgres::Client),
}

impl Backend<'_> {
    fn read(&mut self) -> ReadConnection<'_> {
        match self {
            Self::Sqlite(db) => ReadConnection::Sqlite(db),
            Self::Postgres(db) => ReadConnection::borrowed_postgres(db),
        }
    }
}

enum Lease<'a> {
    Sqlite(&'a crate::queue::ClaimedJob),
    Postgres(&'a crate::postgres_worker::Job),
}

impl Lease<'_> {
    fn payload(&self) -> &Value {
        match self {
            Self::Sqlite(job) => &job.payload,
            Self::Postgres(job) => &job.payload,
        }
    }

    fn transport(&self) -> &str {
        match self {
            Self::Sqlite(job) => job.transport(),
            Self::Postgres(job) => job.transport(),
        }
    }
}

fn target(
    db: &ReadConnection<'_>,
    connection: &str,
    activation: &str,
) -> Result<(Value, Value), Error> {
    if !valid_connection(connection) || !valid_connection(activation) {
        return Err("Supply a Linux host connection ID and an activation audit ID.".into());
    }
    let raw = db
        .one(
            "SELECT a.data,c.data FROM operational_audit a JOIN inventory_connections c
         ON c.id=json_extract(a.data, '$.connection') AND c.kind='vm'
         WHERE a.id=? AND c.id=? AND a.kind='ssh_archive_activate'
         AND json_extract(a.data, '$.outcome')='activated'",
            &[&activation, &connection],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?
        .ok_or("Choose a successful ZIP activation for this host.")?;
    let receipt: Value = serde_json::from_str(&raw.0)?;
    let host: Value = serde_json::from_str(&raw.1)?;
    if receipt["settings_binding"] != linux_hosts::archives::binding(&host)
        || receipt["active_path"] != host["release_archive_path"]
    {
        return Err("Host settings changed since activation. The original observation settings are required.".into());
    }
    require_current_release(db, connection, activation)?;
    Ok((receipt, host))
}

pub(in crate::console_changes::inventory) fn run(
    store: &mut Store,
    connection: &str,
    activation: &str,
    actor: &str,
) -> Result<Value, Error> {
    let (receipt, host) = target(&store.read(), connection, activation)?;
    let mut backend = match store {
        Store::Sqlite(db) => Backend::Sqlite(db),
        Store::Postgres(db) => Backend::Postgres(db),
    };
    if host["inventory_worker"].is_string() {
        return enqueue(&mut backend, connection, activation, actor);
    }
    probe(
        &mut backend,
        connection,
        activation,
        actor,
        receipt,
        host,
        None,
    )
}

fn probe(
    backend: &mut Backend<'_>,
    connection: &str,
    activation: &str,
    actor: &str,
    receipt: Value,
    host: Value,
    lease: Option<&Lease<'_>>,
) -> Result<Value, Error> {
    let archive = receipt["active_path"]
        .as_str()
        .filter(|path| linux_hosts::valid_release_archive_path(path))
        .ok_or("The activation has an invalid release ZIP path.")?;
    let digest = receipt["digest"]
        .as_str()
        .filter(|hash| linux_hosts::archives::valid_digest(hash))
        .ok_or("The activation has an invalid ZIP checksum.")?;
    let url = host["health_url"]
        .as_str()
        .filter(|url| linux_hosts::valid_health_url(url))
        .ok_or("Configure a loopback HTTP health URL before staging and authorizing the ZIP.")?;
    let header = linux_hosts::archives::health_header(&host);
    let unit = host["service_unit"]
        .as_str()
        .filter(|unit| linux_hosts::valid_service_unit(unit))
        .unwrap_or_default();
    let (target, bundle) = linux_hosts::credentials_with(&host, |reference| match backend {
        Backend::Sqlite(db) => crate::secrets::bundle(db, reference),
        Backend::Postgres(db) => crate::secrets::bundle_postgres(*db, reference),
    })?;
    let (_, known_hosts, port) = linux_hosts::ssh_settings(&bundle, &host["port"])?;
    if receipt["known_hosts_sha256"] != linux_hosts::archives::pin_digest(known_hosts)
        || receipt["port"] != port
    {
        return Err("The pinned SSH host keys or effective port changed since activation.".into());
    }
    let command = shell_command(PROBE, &[archive, url, header, unit]);
    let response = linux_hosts::run_ssh(
        target,
        &host["port"],
        &bundle,
        b"",
        &[&command],
        512,
        Duration::from_secs(30),
    );
    let evidence = response
        .as_ref()
        .ok()
        .and_then(|(ok, output)| ok.then(|| parse(output)).flatten());
    let reason = match &evidence {
        Some(evidence) => evidence.failure(digest, !unit.is_empty()),
        None => Some("SSH did not return a complete release health observation."),
    };
    let id = crate::auth::random_hex::<16>()?;
    let at = worker::now();
    let order = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros()
        .to_string();
    let mut event = json!({
        "activation":activation, "connection":connection, "stage":receipt["stage"], "rollback_of":receipt["rollback_of"],
        "authorization":receipt["authorization"], "digest":digest, "observed_at":at, "order":order,
        "disk_sha256":evidence.as_ref().and_then(|value| value.after),
        "runtime_sha256":evidence.as_ref().and_then(|value| value.runtime),
        "http_status":evidence.as_ref().and_then(|value| value.status),
        "service_state":evidence.as_ref().and_then(|value| value.service),
        "worker_installation":host["inventory_worker"],
        "outcome":if reason.is_none() {"verified"} else {"unverified"},
        "reason":reason,
    });
    let record = event.to_string();
    match backend {
        Backend::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            confirm_observation_target(
                &ReadConnection::Sqlite(&tx),
                connection,
                activation,
                &receipt["settings_binding"],
                "",
            )?;
            if let Some(Lease::Sqlite(job)) = lease
                && !job.complete(&tx, worker::now())?
            {
                return Ok(json!({"outcome":"lease_lost"}));
            }
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,'ssh_archive_observe',?2,?3,?4)",
                rusqlite::params![id, actor, at, record],
            )?;
            tx.commit()?;
        }
        Backend::Postgres(db) => {
            let mut tx = db.transaction()?;
            confirm_observation_target(
                &ReadConnection::borrowed_generic(&mut tx),
                connection,
                activation,
                &receipt["settings_binding"],
                " FOR UPDATE",
            )?;
            if let Some(Lease::Postgres(job)) = lease
                && !job.finish(&mut tx, worker::now(), None)?
            {
                return Ok(json!({"outcome":"lease_lost"}));
            }
            tx.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,'ssh_archive_observe',$2,$3,$4)",
                &[&id, &actor, &at, &record],
            )?;
            tx.commit()?;
        }
    }
    event["audit_id"] = json!(id);
    Ok(event)
}

pub(crate) fn status(
    db: &ReadConnection<'_>,
    connection: &str,
    activation: &str,
) -> Result<Option<Value>, Error> {
    db.one(
        "SELECT id,finished_at,failure FROM rust_jobs WHERE kind=?
         AND json_extract(payload, '$.connection_id')=? AND json_extract(payload, '$.activation')=?
         ORDER BY id DESC LIMIT 1",
        &[&KIND, &connection, &activation],
        |row| {
            let finished: Option<i64> = row.get(1)?;
            let failure: Option<String> = row.get(2)?;
            Ok(
                json!({"job":row.get::<_, i64>(0)?,"pending":finished.is_none(),
                "error":failure.map(|_| FAILED)}),
            )
        },
    )
}

fn pending(
    db: &ReadConnection<'_>,
    connection: &str,
    activation: &str,
) -> Result<Option<i64>, Error> {
    db.one(
        "SELECT id FROM rust_jobs WHERE kind=? AND finished_at IS NULL
         AND json_extract(payload, '$.connection_id')=? AND json_extract(payload, '$.activation')=?
         ORDER BY id LIMIT 1",
        &[&KIND, &connection, &activation],
        |row| row.get::<_, i64>(0),
    )
}

fn placement(
    db: &ReadConnection<'_>,
    connection: &str,
    activation: &str,
    lock: &str,
) -> Result<(String, Option<i64>), Error> {
    db.one(
        &format!("SELECT id FROM inventory_connections WHERE id=? AND kind='vm'{lock}"),
        &[&connection],
        |row| row.get::<_, String>(0),
    )?
    .ok_or("Choose a saved Linux host.")?;
    let (_, host) = target(db, connection, activation)?;
    let worker = host["inventory_worker"]
        .as_str()
        .ok_or("The assigned Linux worker changed. Retry verification.")?;
    Ok((
        crate::queue::installation_queue(worker),
        pending(db, connection, activation)?,
    ))
}

fn enqueue(
    backend: &mut Backend<'_>,
    connection: &str,
    activation: &str,
    actor: &str,
) -> Result<Value, Error> {
    let payload = json!({"connection_id":connection,"activation":activation,"requested_by":actor});
    let at = worker::now();
    let job = match backend {
        Backend::Sqlite(db) => {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let (transport, previous) =
                placement(&ReadConnection::Sqlite(&tx), connection, activation, "")?;
            let job = match previous {
                Some(job) => job,
                None => crate::queue::enqueue(&tx, &transport, KIND, &payload, at)?,
            };
            tx.commit()?;
            job
        }
        Backend::Postgres(db) => {
            let mut tx = db.transaction()?;
            let (transport, previous) = placement(
                &ReadConnection::borrowed_generic(&mut tx),
                connection,
                activation,
                " FOR UPDATE",
            )?;
            let job = match previous {
                Some(job) => job,
                None => crate::queue::enqueue_postgres(
                    &mut tx,
                    &transport,
                    KIND,
                    &payload.to_string(),
                    at,
                )?,
            };
            tx.commit()?;
            job
        }
    };
    Ok(json!({"outcome":"queued","job":job}))
}

fn process(backend: &mut Backend<'_>, lease: Lease<'_>) -> Result<&'static str, Error> {
    let payload = lease.payload();
    let connection = payload["connection_id"].as_str().unwrap_or_default();
    let activation = payload["activation"].as_str().unwrap_or_default();
    let actor = payload["requested_by"].as_str().unwrap_or_default();
    let result = target(&backend.read(), connection, activation).and_then(|(receipt, host)| {
        if actor.is_empty()
            || host["inventory_worker"]
                .as_str()
                .is_none_or(|worker| crate::queue::installation_queue(worker) != lease.transport())
        {
            return Err("The assigned worker changed.".into());
        }
        probe(
            backend,
            connection,
            activation,
            actor,
            receipt,
            host,
            Some(&lease),
        )
    });
    if let Ok(event) = result {
        return Ok(if event["outcome"] == "lease_lost" {
            "lease_lost"
        } else {
            "complete"
        });
    }
    let at = worker::now();
    let finished = match (backend, lease) {
        (Backend::Sqlite(db), Lease::Sqlite(job)) => job.fail(db, at, FAILED)?,
        (Backend::Postgres(db), Lease::Postgres(job)) => {
            let mut tx = db.transaction()?;
            let finished = job.finish(&mut tx, at, Some(FAILED))?;
            tx.commit()?;
            finished
        }
        _ => false,
    };
    Ok(if finished { "failed" } else { "lease_lost" })
}

pub(crate) fn sqlite(
    db: &mut rusqlite::Connection,
    job: &crate::queue::ClaimedJob,
) -> Result<&'static str, Error> {
    process(&mut Backend::Sqlite(db), Lease::Sqlite(job))
}

pub(crate) fn postgres(
    db: &mut postgres::Client,
    job: &crate::postgres_worker::Job,
) -> Result<&'static str, Error> {
    process(&mut Backend::Postgres(db), Lease::Postgres(job))
}

fn confirm_observation_target(
    db: &ReadConnection<'_>,
    connection: &str,
    activation: &str,
    binding: &Value,
    lock_clause: &str,
) -> Result<(), Error> {
    let raw = db.one(
        &format!("SELECT data FROM inventory_connections WHERE id=? AND kind='vm'{lock_clause}"),
        &[&connection],
        |row| row.get::<_, String>(0),
    )?;
    let host: Value = serde_json::from_str(
        raw.as_deref()
            .ok_or("The Linux host connection was removed during verification.")?,
    )?;
    if linux_hosts::archives::binding(&host) != *binding {
        return Err("Host settings changed during ZIP verification.".into());
    }
    require_current_release(db, connection, activation)
}

fn require_current_release(
    db: &ReadConnection<'_>,
    connection: &str,
    activation: &str,
) -> Result<(), Error> {
    if linux_hosts::archives::release_head(db, connection)?
        .is_some_and(|head| head.id == activation)
    {
        return Ok(());
    }
    Err("A newer ZIP release superseded this receipt. Verify the current release.".into())
}

struct Evidence<'a> {
    before: Option<&'a str>,
    after: Option<&'a str>,
    status: Option<u16>,
    runtime: Option<&'a str>,
    service: Option<&'a str>,
}

impl Evidence<'_> {
    fn failure(&self, digest: &str, check_service: bool) -> Option<&'static str> {
        if self.before != Some(digest) || self.after != Some(digest) {
            Some("The live ZIP checksum differed from the activation during the health check.")
        } else if !self.status.is_some_and(|code| (200..300).contains(&code)) {
            Some("The application did not return a successful HTTP health status.")
        } else if self.runtime != Some(digest) {
            Some("The running application did not report the activated ZIP checksum.")
        } else if check_service && self.service != Some("active") {
            Some("The configured systemd service was not active.")
        } else {
            None
        }
    }
}

fn parse(output: &str) -> Option<Evidence<'_>> {
    let mut lines = output.split('\n');
    if lines.next()? != "PATCHROCKET-ZIP\t1" {
        return None;
    }
    let before = lines.next()?;
    let after = lines.next()?;
    let (status, runtime) = lines.next()?.split_once('\t')?;
    let service = lines.next()?;
    if lines.next() != Some("") || lines.next().is_some() {
        return None;
    }
    fn digest(text: &str) -> Option<&str> {
        linux_hosts::archives::valid_digest(text).then_some(text)
    }
    Some(Evidence {
        before: digest(before),
        after: digest(after),
        status: status
            .parse::<u16>()
            .ok()
            .filter(|code| (100..=599).contains(code)),
        runtime: digest(runtime),
        service: Some(service).filter(|state| {
            matches!(
                *state,
                "active" | "inactive" | "failed" | "activating" | "deactivating" | "reloading"
            )
        }),
    })
}
