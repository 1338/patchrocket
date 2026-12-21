use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::queue::{self, ClaimedJob};

use super::*;

pub(crate) const ARTIFACT_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS rust_executable_artifacts (
    change_id TEXT PRIMARY KEY REFERENCES changes(id) ON DELETE CASCADE,
    digest TEXT NOT NULL,
    content BLOB NOT NULL CHECK(typeof(content)='blob' AND length(content) BETWEEN 1 AND 134217728)
);";

fn open(db: &Connection, id: &str) -> Result<Registration, Error> {
    let (name, raw): (String, String) = db
        .query_row(
            "SELECT name,data FROM assets WHERE id=?1 AND kind='binary'",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(invalid("binary", "Choose a registered executable."))?;
    let profile = Registration::profile(&raw)?;
    let mut store = RegistrationDb::Sqlite(db);
    let source = store.source(text(&profile, "repository"))?;
    let host = store.location_host(text(&profile, "host"))?;
    Ok(Registration {
        name,
        id: id.into(),
        raw,
        profile,
        source,
        host,
    })
}

fn registration(db: &Connection, asset: &str, data: &Value) -> Result<Option<Registration>, Error> {
    let id = text(&data["plan"], "binary");
    let candidate = text(&data["plan"], "candidate");
    if !asset_id(id) || !committed::revision_id(candidate) || data["native_executable"] != true {
        return Ok(None);
    }
    let record = match open(db, id) {
        Ok(record) => record,
        Err(error) if error.is::<Invalid>() => return Ok(None),
        Err(error) => return Err(error),
    };
    let expected = record.data(candidate);
    Ok((text(&record.profile, "repository") == asset
        && expected
            .as_object()
            .is_some_and(|fields| fields.iter().all(|(key, value)| data[key] == *value)))
    .then_some(record))
}

pub(crate) fn retry_data(
    tx: &Transaction<'_>,
    asset: &str,
    data: &Value,
) -> Result<Option<Value>, Error> {
    Ok(registration(tx, asset, data)?.map(|record| record.data(text(&data["plan"], "candidate"))))
}

fn unchanged(db: &Connection, registered: &Registration) -> Result<bool, Error> {
    for (id, kind, config) in [
        (registered.id.as_str(), "binary", &registered.raw),
        (
            text(&registered.profile, "repository"),
            "repository",
            &registered.source.raw,
        ),
    ] {
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?1 AND kind=?2 AND data=?3)",
            params![id, kind, config],
            |row| row.get::<_, bool>(0),
        )? {
            return Ok(false);
        }
    }
    for (id, kind, config) in registered
        .host
        .as_ref()
        .map(|host| (text(&registered.profile, "host"), "vm", &host.raw))
        .into_iter()
        .chain(
            registered
                .source
                .remote
                .as_ref()
                .map(|(id, host)| (id.as_str(), "repository", &host.raw)),
        )
    {
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM inventory_connections WHERE id=?1 AND kind=?2 AND data=?3)",
            params![id,kind,config], |row| row.get::<_,bool>(0))? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn enqueue(
    tx: &Transaction<'_>,
    form: &BuildForm,
    actor: &str,
) -> Result<String, Error> {
    let candidate = form.candidate.trim();
    if !committed::revision_id(candidate) {
        return Err(invalid("candidate", "Enter the full Git SHA of the fixing commit.").into());
    }
    if !asset_id(&form.binary) {
        return Err(invalid("binary", "Choose a registered executable.").into());
    }
    let registered = open(tx, &form.binary)?;
    if registered.profile["revision"] == candidate {
        return Err(invalid(
            "candidate",
            "The fixing commit must differ from the source baseline.",
        )
        .into());
    }
    let record = registered.data(candidate);
    let mut query = tx.prepare(
        "SELECT id,data FROM changes WHERE strategy='standalone-binary' AND status IN ('queued','patching','verifying','awaiting_approval','approved')
         AND json_extract(data,'$.native_executable')=1 AND json_extract(data,'$.plan.binary')=?1
         AND json_extract(data,'$.plan.candidate')=?2 AND json_extract(data,'$.source_binding')=?3 ORDER BY created_at DESC,id",
    )?;
    let mut matches = query.query(params![
        form.binary,
        candidate,
        text(&record, "source_binding")
    ])?;
    while let Some(row) = matches.next()? {
        let data: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        if data["plan"] == record["plan"] {
            return Ok(destination(&row.get::<_, String>(0)?, form));
        }
    }
    let attempt = connections::random_id()?[..24].to_owned();
    tx.execute(
        "INSERT INTO changes(id,asset_id,finding_id,status,created_at,strategy,data)
         VALUES (?1,?2,'','queued',strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?3,?4)",
        params![
            attempt,
            text(&registered.profile, "repository"),
            STRATEGY,
            record.to_string()
        ],
    )?;
    let mut payload = json!({"id":attempt});
    let transport = crate::asset_schedules::place_repository_job(
        &crate::database::read::Connection::Sqlite(tx),
        text(&registered.profile, "repository"),
        &mut payload,
        false,
    )?;
    queue::enqueue(tx, &transport, KIND, &payload, now())?;
    event(
        tx,
        &attempt,
        "transition",
        json!({"to":"queued","note":"Standalone executable build queued.","actor":actor}),
    )?;
    Ok(destination(&attempt, form))
}

fn destination(attempt: &str, form: &BuildForm) -> String {
    url(
        &format!("/remediations/{attempt}"),
        &[("from", safe_return(&form.from))],
        "execution-timeline",
    )
}

fn event(tx: &Transaction<'_>, id: &str, kind: &str, data: Value) -> Result<(), Error> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros();
    let audit = format!("{stamp:020}-{}", connections::random_id()?);
    tx.execute(
        "INSERT INTO audit(id,change_id,kind,created_at,data) VALUES (?1,?2,?3,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?4)",
        params![audit,id,kind,data.to_string()],
    )?;
    Ok(())
}

fn transition(tx: &Transaction<'_>, id: &str, status: &str, note: &str) -> Result<(), Error> {
    tx.execute(
        "UPDATE changes SET status=?2 WHERE id=?1",
        params![id, status],
    )?;
    event(tx, id, "transition", json!({"to":status,"note":note}))
}

pub(crate) fn process(db: &mut Connection, job: &ClaimedJob) -> Result<&'static str, Error> {
    let id = text(&job.payload, "id");
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row: Option<(String, String)> = tx.query_row(
        "SELECT asset_id,data FROM changes WHERE id=?1 AND strategy='standalone-binary'
         AND status IN ('queued','patching','verifying') AND json_extract(data,'$.native_executable')=1",
        [id], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional()?;
    let Some((asset, raw)) = row else {
        return superseded(tx, job);
    };
    if !job.renew(&tx, now(), 3600)? {
        return Ok("lease_lost");
    }
    let mut data = serde_json::from_str(&raw)?;
    let inputs = registration(&tx, &asset, &data)?;
    let placed = crate::asset_schedules::repository_job_matches(
        &crate::database::read::Connection::Sqlite(&tx),
        &asset,
        &job.payload,
        job.transport(),
    )?;
    transition(
        &tx,
        id,
        "patching",
        "Building and testing the fixing commit in an isolated workspace.",
    )?;
    tx.commit()?;

    let output = inputs.as_ref().filter(|_| placed).map_or_else(
        || {
            Err((
                SOURCE_CHECK.into(),
                if placed { CHANGED } else { WORKER_CHANGED },
            ))
        },
        |registered| {
            if !registered.is_bundle() {
            let hash = registered
                .observe_with(|reference| crate::secrets::bundle(db, reference))
                .map_err(|error| (HOST_CHECK.into(), error.message))?;
            if registered.profile["digest"] != hash {
                return Err((
                    HOST_CHECK.into(),
                    "The installed digest changed. Confirm its source revision before building.",
                ));
            }
            }
            build_with(
                &mut RegistrationDb::Sqlite(db),
                registered,
                text(&data["plan"], "candidate"),
            )
        },
    );
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unchanged_change: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND status='patching' AND data=?2)",
        params![id, raw],
        |row| row.get(0),
    )?;
    if !unchanged_change {
        return superseded(tx, job);
    }
    let output = match (output, inputs.as_ref()) {
        (Ok(_), Some(record)) if !unchanged(&tx, record)? => Err((SOURCE_CHECK.into(), CHANGED)),
        (output, _) => output,
    };
    let status = match output {
        Ok(candidate) => {
            if !job.complete(&tx, now())? {
                return Ok("lease_lost");
            }
            tx.execute_batch(ARTIFACT_SCHEMA)?;
            tx.execute(
                "INSERT INTO rust_executable_artifacts(change_id,digest,content) VALUES (?1,?2,?3)",
                params![id, candidate.proof, candidate.file],
            )?;
            transition(
                &tx,
                id,
                "verifying",
                "The sandboxed build and tests produced a verified executable.",
            )?;
            data["patch_sha256"] =
                json!(format!("{:x}", Sha256::digest(candidate.patch.as_bytes())));
            data["patch"] = json!(candidate.patch);
            data["binary_sha256"] = json!(candidate.proof);
            if candidate.files.is_array() {
                data["binary_files"] = candidate.files;
            }
            tx.execute(
                "UPDATE changes SET data=?2 WHERE id=?1",
                params![id, data.to_string()],
            )?;
            for label in candidate.checks {
                event(
                    &tx,
                    id,
                    "check",
                    json!({"label":label,"passed":true,"round":0}),
                )?;
            }
            transition(
                &tx,
                id,
                "awaiting_approval",
                "Review the source patch and verified executable before approval.",
            )?;
            "complete"
        }
        Err((label, reason)) => {
            if !job.fail(&tx, now(), reason)? {
                return Ok("lease_lost");
            }
            event(
                &tx,
                id,
                "check",
                json!({"label":label,"passed":false,"log":reason,"round":0}),
            )?;
            transition(&tx, id, "failed", reason)?;
            "failed"
        }
    };
    tx.commit()?;
    Ok(status)
}

fn superseded(tx: Transaction<'_>, job: &ClaimedJob) -> Result<&'static str, Error> {
    let finished = job.complete(&tx, now())?;
    tx.commit()?;
    Ok(if finished { "superseded" } else { "lease_lost" })
}

pub(crate) fn approval_ready(
    tx: &Transaction<'_>,
    id: &str,
    asset: &str,
    data: &Value,
) -> Result<bool, Error> {
    let Some(record) = registration(tx, asset, data)? else {
        return Ok(false);
    };
    if !unchanged(tx, &record)? {
        return Ok(false);
    }
    let hash = text(data, "binary_sha256");
    let patch = text(data, "patch");
    if !digest(hash)
        || patch.is_empty()
        || patch.len() > 300_000
        || format!("{:x}", Sha256::digest(patch.as_bytes())) != text(data, "patch_sha256")
    {
        return Ok(false);
    }
    Ok(artifact(tx, id, hash)?.is_some())
}

fn artifact(db: &Connection, id: &str, hash: &str) -> Result<Option<Vec<u8>>, Error> {
    let content: Option<Vec<u8>> = db.query_row(
        "SELECT content FROM rust_executable_artifacts WHERE change_id=?1 AND digest=?2 AND length(content) BETWEEN 1 AND 134217728",
        params![id,hash], |row| row.get(0),
    ).optional()?;
    Ok(content.filter(|file| format!("{:x}", Sha256::digest(file)) == hash))
}

pub(crate) fn download(
    db: &Connection,
    id: &str,
    index: Option<usize>,
) -> Result<Option<(String, Vec<u8>)>, Error> {
    if !change_id(id) {
        return Ok(None);
    }
    let tx = db.unchecked_transaction()?;
    let raw: Option<String> = tx.query_row(
        "SELECT data FROM changes WHERE id=?1 AND strategy='standalone-binary' AND status IN ('approved','deployed') AND json_extract(data,'$.native_executable')=1
        AND (COALESCE(json_extract(data,'$.plan.profile.delivery'),'')<>'bundle'
            OR EXISTS (SELECT 1 FROM audit a WHERE a.change_id=changes.id AND a.kind='transition'
                AND json_extract(a.data,'$.to')='approved' AND json_extract(a.data,'$.binary_sha256')=json_extract(changes.data,'$.binary_sha256')))",
        [id], |row|row.get(0),
    ).optional()?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let data: Value = serde_json::from_str(&raw)?;
    let expected = text(&data, "binary_sha256");
    if !digest(expected) {
        return Ok(None);
    }
    let file = artifact(&tx, id, expected)?;
    tx.commit()?;
    Ok(file.and_then(|file| bundle::download(&data, file, index)))
}

pub(crate) fn verify_installation(
    db: &mut Connection,
    id: &str,
    actor: &str,
) -> Result<Installation, Error> {
    let row: Option<(String, String, String)> = db
        .query_row(
            "SELECT asset_id,status,data FROM changes WHERE id=?1 AND strategy='standalone-binary'
         AND json_extract(data,'$.native_executable')=1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((asset, status, raw)) = row else {
        return Ok(Installation::Missing);
    };
    if status != "approved" {
        return Ok(Installation::Held(
            "Approve the executable before verifying its installation.",
        ));
    }
    let mut data = serde_json::from_str(&raw)?;
    let Some(registered) = registration(db, &asset, &data)? else {
        return Ok(Installation::Held(CHANGED));
    };
    if registered.is_bundle() {
        return Ok(Installation::Held(
            "A deployment bundle has no registered installation to verify.",
        ));
    }
    let actual = registered.observe_with(|reference| crate::secrets::bundle(db, reference));
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND status='approved' AND data=?2)",
        params![id, raw],
        |row| row.get(0),
    )?;
    if !current || !unchanged(&tx, &registered)? {
        return Ok(Installation::Held(CHANGED));
    }
    let actual = match actual {
        Ok(actual) => actual,
        Err(problem) => {
            event(
                &tx,
                id,
                "binary_installation_unavailable",
                json!({"note":problem.message,"actor":actor}),
            )?;
            tx.commit()?;
            return Ok(Installation::Held(problem.message));
        }
    };
    let matches = data["binary_sha256"] == actual;
    event(
        &tx,
        id,
        "check",
        json!({"label":HOST_CHECK,"passed":matches,"round":0,"log":actual,
            "phase":"binary_installation","actor":actor}),
    )?;
    if !matches {
        tx.commit()?;
        return Ok(Installation::Held(
            "The installed executable digest differs from the approved artifact.",
        ));
    }
    let at = chrono::DateTime::from_timestamp(now(), 0)
        .ok_or("Invalid observation time.")?
        .to_rfc3339();
    let mut profile = registered.profile;
    profile["revision"] = data["plan"]["candidate"].clone();
    profile["digest"] = json!(actual);
    data["deployed_at"] = json!(at);
    tx.execute(
        "UPDATE assets SET data=?2,observed_at=?3 WHERE id=?1 AND kind='binary'",
        params![registered.id, profile.to_string(), at],
    )?;
    tx.execute(
        "UPDATE changes SET data=?2 WHERE id=?1",
        params![id, data.to_string()],
    )?;
    transition(
        &tx,
        id,
        "deployed",
        "The installed executable matches the approved artifact.",
    )?;
    tx.commit()?;
    Ok(Installation::Recorded)
}

pub(crate) fn verify_independent(
    db: &mut Connection,
    id: &str,
    asset: &str,
    raw: &str,
    data: &Value,
    audit: crate::independent::VerificationAudit<'_>,
) -> Result<crate::independent::Outcome, Error> {
    use crate::independent::Outcome;
    let Some(registered) = registration(db, asset, data)? else {
        return Ok(Outcome::Rejected(CHANGED));
    };
    let result = build_with(&mut RegistrationDb::Sqlite(db), &registered, text(&data["plan"], "candidate"))
        .map_err(|(_, reason)| reason)
        .and_then(|candidate| {
            if data["binary_sha256"] == candidate.proof && data["patch"] == candidate.patch && data["binary_files"] == candidate.files {
                Ok(())
            } else {
                Err("The independent build did not reproduce both the executable digest and source patch.")
            }
        });
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND status='awaiting_approval' AND data=?2)",
        params![id,raw], |row| row.get(0),
    )?;
    if !current || !unchanged(&tx, &registered)? {
        return Ok(Outcome::Rejected(CHANGED));
    }
    let passed = result.is_ok();
    event(
        &tx,
        id,
        "check",
        json!({"label":"Independent · Executable rebuild and tests","passed":passed,"round":0,"log":result.err()}),
    )?;
    let mut proof = audit.annotate(json!({"passed":passed,"patch_sha256":data["patch_sha256"],"binary_sha256":data["binary_sha256"]}));
    if registered.is_bundle() {
        proof["delivery"] = json!("bundle");
    }
    event(&tx, id, "independent", proof)?;
    tx.commit()?;
    Ok(if passed {
        Outcome::Passed
    } else {
        Outcome::Failed
    })
}
