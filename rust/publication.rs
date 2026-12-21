use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use reqwest::{Method, blocking::Client, redirect::Policy};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{remote_git, secrets};

pub(crate) mod grouped;
pub(crate) mod placed;
pub(crate) mod postgres;
pub(crate) mod scheduled;

type Error = Box<dyn std::error::Error + Send + Sync>;
const TITLE: &str = "Apply verified PatchRocket remediation";

#[derive(Debug)]
struct PreDispatchHold(Error);

impl std::fmt::Display for PreDispatchHold {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::error::Error for PreDispatchHold {}

#[derive(Debug)]
enum ProviderIssue {
    Unreachable,
    Http {
        status: reqwest::StatusCode,
        retry_at: Option<i64>,
    },
    StillOpen,
}

impl std::fmt::Display for ProviderIssue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable => {
                formatter.write_str("The pull request provider could not be reached.")
            }
            Self::Http { status, .. } => write!(
                formatter,
                "The pull request provider returned HTTP {}.",
                status.as_u16()
            ),
            Self::StillOpen => {
                formatter.write_str("The provider reports that the pull request is still open.")
            }
        }
    }
}

impl std::error::Error for ProviderIssue {}

#[derive(PartialEq)]
struct Candidate {
    raw: String,
    revision: String,
    patch: String,
    fingerprint: String,
    body: String,
    source: String,
    base: String,
    strategy: String,
    image_evidence: bool,
    dependency_evidence: bool,
}

#[derive(PartialEq)]
struct Destination {
    remote: String,
    repository: String,
    provider: &'static str,
    credential: String,
    branch: Option<String>,
}

const MERGE_WINDOW_HELD: &str = "The repository maintenance window is closed. Check merge status at any time, or request the merge during an open window.";

fn repository_remote(data: &Value) -> Option<&str> {
    data["canonical_url"]
        .as_str()
        .filter(|url| !url.is_empty())
        .or_else(|| data["target"].as_str())
}

fn same_merge_repository(left: &str, right: &str) -> bool {
    left.trim_end_matches('/')
        .trim_end_matches(".git")
        .eq_ignore_ascii_case(right.trim_end_matches('/').trim_end_matches(".git"))
}

fn repository_merge_windows<'a>(
    records: impl Iterator<Item = &'a Value>,
    remote: &str,
) -> Vec<Value> {
    records
        .filter(|data| {
            repository_remote(data).is_some_and(|url| same_merge_repository(url, remote))
        })
        .map(|data| &data["merge_window"])
        .filter(|window| !window.is_null())
        .cloned()
        .collect()
}

fn merge_windows(
    db: &crate::database::read::Connection<'_>,
    dest: &Destination,
) -> Result<Vec<Value>, Error> {
    let rows = db.query(
        "SELECT data FROM inventory_connections WHERE kind='repository' AND json_extract(data, '$.merge_window') IS NOT NULL ORDER BY id",
        &[],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    Ok(repository_merge_windows(rows.iter(), &dest.remote))
}

fn dispatch_windows(windows: &[Value], now: i64) -> Result<Value, Error> {
    use crate::maintenance_window::{self as schedule, State};
    let mut dispatched = Vec::new();
    for window in windows {
        let State::Open(occurrence) = schedule::state(window, now) else {
            let next = schedule::overlap(windows, now)
                .and_then(|next| chrono::DateTime::from_timestamp(next.starts_at, 0));
            return Err(next.map_or_else(
                || format!("{MERGE_WINDOW_HELD} The configured schedules have no remaining common window."),
                |next| format!("{MERGE_WINDOW_HELD} Next common window opens {} UTC.", next.format("%Y-%m-%d %H:%M")),
            ).into());
        };
        dispatched.push(json!({"window":window,"occurrence":occurrence}));
    }
    Ok(json!(dispatched))
}

fn hold_evidence(recorded: &Published, actor: &str, windows: &[Value], now: i64) -> Value {
    json!({"actor":actor,"url":recorded.url,"head":recorded.head,"windows":windows,
        "next_window":crate::maintenance_window::overlap(windows, now)})
}

fn enforce_merge_windows(
    db: &Connection,
    id: &str,
    recorded: &Published,
    dest: &Destination,
    actor: &str,
) -> Result<Value, Error> {
    let now = crate::worker::now();
    let windows = merge_windows(&crate::database::read::Connection::Sqlite(db), dest)?;
    let result = dispatch_windows(&windows, now);
    if result.is_err() {
        audit(
            db,
            id,
            "merge_window_held",
            &hold_evidence(recorded, actor, &windows, now),
        )?;
    }
    result
}

impl Destination {
    fn from_connection(raw: &str) -> Option<Self> {
        let data: Value = serde_json::from_str(raw).ok()?;
        let remote = repository_remote(&data)?;
        let credential = data["credential"]
            .as_str()
            .filter(|value| secrets::valid_reference(value))?;
        let (host, repository) = remote
            .strip_prefix("https://")?
            .strip_suffix(".git")?
            .split_once('/')?;
        let provider = match host {
            "github.com" => "github",
            "bitbucket.org" => "bitbucket",
            _ => return None,
        };
        let (owner, name) = repository.split_once('/')?;
        let starts_alnum = |part: &str| {
            part.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
        };
        if !starts_alnum(owner)
            || !starts_alnum(name)
            || owner.len() > 39
            || name.len() > 100
            || !owner
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return None;
        }
        Some(Self {
            remote: remote.into(),
            repository: repository.into(),
            provider,
            credential: credential.into(),
            branch: remote_git::configured_branch(&data).map(str::to_owned),
        })
    }

    fn traced(&self, candidate: &Candidate) -> bool {
        self.provider == "bitbucket"
            || candidate.strategy == "iac-image"
            || (candidate.dependency_evidence && !candidate.source.is_empty())
    }

    fn allowed(&self, candidate: &Candidate) -> bool {
        !self.traced(candidate)
            || (candidate.source == self.remote
                && remote_git::valid_base(&candidate.base)
                && self
                    .branch
                    .as_ref()
                    .is_none_or(|branch| branch == &candidate.base)
                && (candidate.image_evidence || candidate.dependency_evidence))
    }

    fn endpoint(&self) -> String {
        if self.provider == "github" {
            format!("https://api.github.com/repos/{}/pulls", self.repository)
        } else {
            format!(
                "https://api.bitbucket.org/2.0/repositories/{}/pullrequests",
                self.repository
            )
        }
    }

    fn confirms_publication_base(&self, row: &Value, revision: &str) -> bool {
        if self.provider == "github" {
            row["base"]["sha"] == revision
        } else {
            row["destination"]["commit"]["hash"]
                .as_str()
                .is_some_and(|hash| hash.len() >= 12 && revision.starts_with(hash))
        }
    }

    fn pr_url(&self, row: &Value, base: &str, branch: &str, head: &str) -> Option<String> {
        let github = self.provider == "github";
        let (number, url, matches_refs) = if github {
            (
                &row["number"],
                &row["html_url"],
                row["head"]["ref"] == branch
                    && row["base"]["ref"] == base
                    && row["head"]["sha"] == head
                    && row["head"]["repo"]["full_name"]
                        .as_str()?
                        .eq_ignore_ascii_case(&self.repository)
                    && row["base"]["repo"]["full_name"]
                        .as_str()?
                        .eq_ignore_ascii_case(&self.repository),
            )
        } else {
            (
                &row["id"],
                &row["links"]["html"]["href"],
                row["source"]["branch"]["name"] == branch
                    && row["destination"]["branch"]["name"] == base
                    && row["source"]["commit"]["hash"]
                        .as_str()
                        .is_some_and(|hash| hash.len() >= 12 && head.starts_with(hash))
                    && row["source"]["repository"]["full_name"] == self.repository
                    && row["destination"]["repository"]["full_name"] == self.repository,
            )
        };
        let number = number.as_u64().filter(|number| *number > 0)?;
        let expected = if github {
            format!("https://github.com/{}/pull/{number}", self.repository)
        } else {
            format!(
                "https://bitbucket.org/{}/pull-requests/{number}",
                self.repository
            )
        };
        (matches_refs && url.as_str()?.eq_ignore_ascii_case(&expected)).then_some(expected)
    }
}

fn candidate(db: &Connection, id: &str) -> Result<Option<Candidate>, Error> {
    let Some((raw, strategy)) = db.query_row(
        "SELECT data,strategy FROM changes WHERE id=?1 AND status IN ('awaiting_approval','approved','monitoring','deployed') AND strategy<>'standalone-binary'",
        [id],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?)),
    ).optional()? else {return Ok(None)};
    let mut statement =
        db.prepare("SELECT data FROM audit WHERE change_id=?1 AND kind='check' ORDER BY id")?;
    let events = statement.query_map([id], |row| row.get::<_, String>(0))?;
    candidate_from_records(id, raw, strategy, events.map(|row| row.map_err(Into::into)))
}

fn candidate_from_records(
    id: &str,
    raw: String,
    strategy: String,
    events: impl IntoIterator<Item = Result<String, Error>>,
) -> Result<Option<Candidate>, Error> {
    let data: Value = serde_json::from_str(&raw)?;
    let text = |name| data[name].as_str().unwrap_or_default();
    let (revision, patch, fingerprint) = (text("revision"), text("patch"), text("patch_sha256"));
    if data["demo"] == true
        || patch.is_empty()
        || patch.len() > 2_000_000
        || !matches!(revision.len(), 40 | 64)
        || !revision
            .bytes()
            .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
        || format!("{:x}", Sha256::digest(patch.as_bytes())) != fingerprint
    {
        return Ok(None);
    }
    let mut checks = BTreeMap::new();
    for event in events {
        let event: Value = serde_json::from_str(&event?)?;
        if let Some(label) = event["label"].as_str() {
            checks.insert(label.replace(['\r', '\n'], " "), event["passed"] == true);
        }
    }
    if checks.is_empty() || !checks.values().all(|passed| *passed) {
        return Ok(None);
    }
    let mut body = format!(
        "PatchRocket remediation evidence\n\nChange: `{id}`\nSource commit: `{revision}`\nPatch SHA-256: `{fingerprint}`\n\n"
    );
    for label in checks.keys() {
        body.push_str(&format!("- Passed: {label}\n"));
    }
    body.push_str(
        "\nMerge requires approval. Deployment verification requires observed runtime evidence.\n",
    );
    Ok(Some(Candidate {
        revision: revision.into(),
        patch: patch.into(),
        fingerprint: fingerprint.into(),
        body,
        source: text("source_url").into(),
        base: text("base_branch").into(),
        dependency_evidence: matches!(strategy.as_str(), "gomod" | "composer" | "npm")
            && data["native_preparation"] == true
            && checks.get("Dependency rescan") == Some(&true)
            && data["lock_sha256"]
                .as_str()
                .is_some_and(crate::linux_hosts::archives::valid_digest),
        image_evidence: data["image_verification"]
            .as_object()
            .is_some_and(|v| !v.is_empty()),
        raw,
        strategy,
    }))
}

pub(crate) fn panel(
    db: &Connection,
    id: &str,
    operator: bool,
    admin: bool,
) -> Result<Option<Value>, Error> {
    let saved = saved_publication(db, id)?;
    let candidate = if operator { candidate(db, id)? } else { None };
    let merge_evidence = merge_evidence(db, id, &saved)?;
    let status: String = db.query_row("SELECT status FROM changes WHERE id=?1", [id], |row| {
        row.get(0)
    })?;
    let mut stmt = db.prepare(
        "SELECT id,name,data FROM inventory_connections WHERE kind='repository' ORDER BY name,id",
    )?;
    let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    let scheduled = scheduled::view(&crate::database::read::Connection::Sqlite(db), id, &saved)?;
    let merge_allowed = operator
        && merge_status(status.as_str())
        && (merge_evidence["confirmed"] != true
            || scheduled
                .as_ref()
                .is_some_and(|row| row["can_recover"] == true));
    let mut panel = publication_panel(
        &saved,
        candidate,
        status.as_str(),
        merge_evidence,
        merge_allowed,
        admin,
        rows.map(|row| row.map_err(Into::into)),
    )?;
    if let Some(panel) = &mut panel {
        panel["scheduled_merge"] = json!(scheduled);
        if operator {
            panel["worker_publication"] = placed::view(
                &crate::database::read::Connection::Sqlite(db),
                id,
                placed::KIND,
            )?;
            panel["worker_merge_check"] = placed::view(
                &crate::database::read::Connection::Sqlite(db),
                id,
                placed::CHECK_KIND,
            )?;
        }
    }
    Ok(panel)
}

fn publication_panel(
    saved: &Value,
    candidate: Option<Candidate>,
    status: &str,
    merge_evidence: Value,
    merge_allowed: bool,
    admin: bool,
    rows: impl IntoIterator<Item = Result<(String, String, String), Error>>,
) -> Result<Option<Value>, Error> {
    let url = saved["url"].as_str().filter(|url| {
        let Ok(url) = reqwest::Url::parse(url) else {
            return false;
        };
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && matches!(url.host_str(), Some("github.com" | "bitbucket.org"))
    });
    if candidate.is_none() && url.is_none() {
        return Ok(None);
    }
    let publication_base_changed = candidate
        .as_ref()
        .is_some_and(|candidate| Published::base_changed(saved, candidate));
    let record = candidate
        .as_ref()
        .and_then(|candidate| Published::from_audit(saved, candidate));
    let mut options = Vec::new();
    let mut merge_options = Vec::new();
    if let Some(candidate) = &candidate {
        let rows = rows.into_iter().collect::<Result<Vec<_>, _>>()?;
        let decoded = rows
            .iter()
            .filter_map(|(_, _, raw)| serde_json::from_str::<Value>(raw).ok())
            .collect::<Vec<_>>();
        for (id, name, raw) in rows {
            if let Some(destination) =
                Destination::from_connection(&raw).filter(|dest| dest.allowed(candidate))
            {
                let option = json!({"id":id,"name":name,"repository":destination.repository,"provider":destination.provider,
                    "fixed_base":destination.traced(candidate).then_some(&candidate.base)});
                if merge_allowed
                    && record
                        .as_ref()
                        .is_some_and(|record| record.matches(&destination))
                {
                    let mut merge_option = option.clone();
                    let windows = repository_merge_windows(decoded.iter(), &destination.remote);
                    let now = crate::worker::now();
                    let next = crate::maintenance_window::overlap(&windows, now);
                    merge_option["maintenance_windows"] = json!(windows);
                    merge_option["next_merge_window"] = json!(next);
                    merge_option["merge_window_open"] =
                        json!(next.is_some_and(|window| window.starts_at <= now));
                    merge_options.push(merge_option);
                }
                options.push(option);
            }
        }
    }
    let publish_evidence = candidate.as_ref().filter(|_| !options.is_empty()).map(|candidate| {
        json!({"source_revision":candidate.revision,"patch_sha256":candidate.fingerprint})
    });
    let verified_publication = url.and_then(|_| {
        let revision = saved["base_revision"]
            .as_str()
            .filter(|value| commit_id(value))?;
        let head = saved["head"].as_str().filter(|value| commit_id(value))?;
        let branch = saved["base"]
            .as_str()
            .filter(|value| remote_git::valid_base(value))?;
        Some(json!({"base_revision":revision,"head":head,"base_branch":branch}))
    });
    Ok(Some(
        json!({"url":url,"base":candidate.as_ref().map(|candidate|candidate.base.as_str()).filter(|base| !base.is_empty()).unwrap_or("main"),
        "publish_repositories":options,"publish_evidence":publish_evidence,"settings_url":(admin && candidate.is_some()).then_some("/settings/connections"),
        "merge_repositories":merge_options,"merge_target":record.map(|record|json!({"repository":record.repository,"provider":record.provider})),
        "merge_evidence":merge_evidence,"verified_publication":verified_publication,"publication_base_changed":publication_base_changed,"awaiting_approval":status=="awaiting_approval",
        "runtime_verified":status=="deployed"}),
    ))
}

pub(crate) fn publish(
    db: &mut Connection,
    id: &str,
    connection: &str,
    base: &str,
    actor: &str,
) -> Result<placed::Outcome, Error> {
    publish_inner(db, id, connection, base, actor, None)
}

fn publish_inner(
    db: &mut Connection,
    id: &str,
    connection: &str,
    base: &str,
    actor: &str,
    job: Option<&crate::queue::ClaimedJob>,
) -> Result<placed::Outcome, Error> {
    if !remote_git::valid_base(base) {
        return Err("Enter a valid base branch.".into());
    }
    let candidate = candidate(db, id)?
        .ok_or("Publication requires a verified patch and passing recorded checks.")?;
    require_pin_mapping(
        &crate::database::read::Connection::Sqlite(db),
        id,
        &candidate,
    )?;
    let dest = destination(db, connection)?
        .filter(|dest| dest.allowed(&candidate))
        .ok_or("Choose a supported repository with the required source and managed credentials.")?;
    if dest.traced(&candidate) && base != candidate.base {
        return Err("Publish to the branch recorded in verification evidence.".into());
    }
    let request = |db: &Connection| {
        placed::payload(
            &crate::database::read::Connection::Sqlite(db),
            id,
            connection,
            base,
            actor,
            &candidate,
            (&dest, false),
        )
    };
    if let Some(job) = job {
        placed::validate(request(db)?.as_ref(), &job.payload, job.transport())?;
    } else {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(payload) = request(&tx)? {
            if self::candidate(&tx, id)?.as_ref() != Some(&candidate)
                || destination(&tx, connection)?.as_ref() != Some(&dest)
            {
                return Err(
                    "The remediation or repository changed. Refresh before publishing.".into(),
                );
            }
            let route = placed::transport(&payload)?;
            let id = match placed::pending(
                &crate::database::read::Connection::Sqlite(&tx),
                placed::KIND,
                &payload,
                &route,
            )? {
                Some(id) => id,
                None => crate::queue::enqueue(
                    &tx,
                    &route,
                    placed::KIND,
                    &payload,
                    crate::worker::now(),
                )?,
            };
            tx.commit()?;
            return Ok(placed::Outcome::Queued(id));
        }
        tx.commit()?;
    }
    let bundle = repository_bundle(db, &dest)?;
    let token = bundle["token"].as_str().expect("validated bundle");
    let before_write = || -> Result<(), Error> {
        let current = request(db)?;
        if let Some(job) = job {
            placed::validate(current.as_ref(), &job.payload, job.transport())?;
            placed::require_lease(job.renew(
                db,
                crate::worker::now(),
                crate::worker::LEASE_SECONDS,
            )?)?;
        } else if current.is_some() {
            return Err(
                "The repository now requires an assigned worker. Submit publication again.".into(),
            );
        }
        if self::candidate(db, id)?.as_ref() != Some(&candidate)
            || destination(db, connection)?.as_ref() != Some(&dest)
        {
            return Err("The remediation or repository changed. Refresh before publishing.".into());
        }
        recheck_argo_helm_tag(&candidate, |tag, platform, recorded, data| {
            recheck_argo_helm_sqlite(db, tag, platform, recorded, data)
        })?;
        require_pin_mapping(
            &crate::database::read::Connection::Sqlite(db),
            id,
            &candidate,
        )?;
        Ok(())
    };
    let head = remote_git::publish_branch_checked(
        &dest.remote,
        &bundle,
        base,
        id,
        &candidate.revision,
        &candidate.patch,
        before_write,
    )?;
    require_pin_mapping(
        &crate::database::read::Connection::Sqlite(db),
        id,
        &candidate,
    )?;
    let branch = format!("patchrocket/{id}");
    let publication = provider_publish(
        &dest,
        token,
        (base, &candidate.revision),
        &branch,
        &head,
        &candidate.body,
        before_write,
    );
    if let Err(error) = &publication
        && let Some(hold) =
            publication_base_hold(error, &dest, base, &candidate.revision, &head, actor)
    {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(job) = job {
            placed::require_lease(job.renew(
                &tx,
                crate::worker::now(),
                crate::worker::LEASE_SECONDS,
            )?)?;
        }
        audit(&tx, id, PUBLICATION_BASE_HOLD_KIND, &hold)?;
        tx.commit()?;
    }
    let url = publication?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if self::candidate(&tx, id)?.as_ref() != Some(&candidate)
        || destination(&tx, connection)?.as_ref() != Some(&dest)
    {
        return Err("The change or connection advanced during publication. Review the provider pull request before retrying.".into());
    }
    require_pin_mapping(
        &crate::database::read::Connection::Sqlite(&tx),
        id,
        &candidate,
    )?;
    let event = json!({"url":url,"provider":dest.provider,"repository":dest.repository,"base":base,"base_revision":candidate.revision,"head":head,"patch_sha256":candidate.fingerprint});
    if let Some(job) = job {
        placed::validate(request(&tx)?.as_ref(), &job.payload, job.transport())?;
        placed::require_lease(job.complete(&tx, crate::worker::now())?)?;
    }
    record_publication(&tx, id, event, actor)?;
    tx.commit()?;
    Ok(placed::Outcome::Published(url))
}

fn recheck_argo_helm_tag(
    candidate: &Candidate,
    verify: impl FnOnce(&str, &str, &Value, &Value) -> Result<(), &'static str>,
) -> Result<bool, Error> {
    if candidate.strategy != "iac-image" {
        return Ok(false);
    }
    let data: Value = serde_json::from_str(&candidate.raw)?;
    let plan = &data["plan"];
    if !plan["argo_helm_pin"].is_object() {
        return Ok(false);
    }
    let artifact = &data["image_verification"];
    let (Some(tag), Some(platform)) = (plan["fixed"].as_str(), plan["platform"].as_str()) else {
        return Err(PreDispatchHold("The verified Argo Helm patch lacks the tag or platform evidence. Prepare the patch again.".into()).into());
    };
    if artifact["tag"] != tag || data["candidate_image"] != artifact["image"] {
        return Err(PreDispatchHold("The verified Argo Helm patch does not match the recorded artifact. Prepare the patch again.".into()).into());
    }
    verify(tag, platform, artifact, &data).map_err(|message| PreDispatchHold(message.into()))?;
    Ok(true)
}

fn recheck_argo_helm_sqlite(
    db: &Connection,
    tag: &str,
    platform: &str,
    artifact: &Value,
    data: &Value,
) -> Result<(), &'static str> {
    crate::registry_scan::recheck_commit_tag(db, tag, platform, artifact)?;
    crate::iac_preparation::recheck_argo_helm_chart(data, |baseline| {
        crate::kubernetes::observe_argo_chart_baseline(db, baseline)
    })
}

fn record_publication(
    tx: &Connection,
    id: &str,
    mut event: Value,
    actor: &str,
) -> Result<(), Error> {
    let raw = event.to_string();
    let seen: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM audit WHERE change_id=?1 AND kind='export' AND (json_remove(data,'$.actor')=?2
         OR json_type(data,'$.base_revision') IS NULL AND json_remove(data,'$.actor')=json_remove(?2,'$.base_revision')))",
        params![id, raw],
        |row| row.get(0),
    )?;
    if !seen {
        event["actor"] = json!(actor);
        audit(tx, id, "export", &event)?;
    }
    Ok(())
}

#[derive(PartialEq)]
struct Published {
    url: String,
    provider: String,
    repository: String,
    base: String,
    head: String,
    number: u64,
}

impl Published {
    fn base_changed(row: &Value, candidate: &Candidate) -> bool {
        row.get("base_revision")
            .is_some_and(|revision| revision != &candidate.revision)
    }

    fn from_audit(row: &Value, candidate: &Candidate) -> Option<Self> {
        if Self::base_changed(row, candidate) {
            return None;
        }
        let provider = row["provider"].as_str()?;
        let repository = row["repository"].as_str()?;
        let base = row["base"]
            .as_str()
            .filter(|base| remote_git::valid_base(base))?;
        let head = row["head"].as_str().filter(|head| commit_id(head))?;
        let url = row["url"].as_str()?;
        let (host, path) = match provider {
            "github" => ("github.com", "pull"),
            "bitbucket" => ("bitbucket.org", "pull-requests"),
            _ => return None,
        };
        let number = url
            .strip_prefix(&format!("https://{host}/{repository}/{path}/"))?
            .parse::<u64>()
            .ok()
            .filter(|number| *number > 0)?;
        (row["patch_sha256"] == candidate.fingerprint).then(|| Self {
            url: url.into(),
            provider: provider.into(),
            repository: repository.into(),
            base: base.into(),
            head: head.into(),
            number,
        })
    }

    fn matches(&self, destination: &Destination) -> bool {
        self.provider == destination.provider && self.repository == destination.repository
    }
}

fn saved_publication(db: &Connection, id: &str) -> Result<Value, Error> {
    let saved: Option<String> = db
        .query_row(
            "SELECT data FROM audit WHERE change_id=?1 AND kind='export' ORDER BY id DESC LIMIT 1",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(saved
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null))
}

#[test]
fn merge_requires_every_window_on_the_canonical_repository() {
    let records = [
        json!({"target":"https://github.com/Team/service.git","merge_window":{"starts_at":100,"ends_at":200,"schedule":{"name":"Platform","revision":2}}}),
        json!({"target":"/workspace/deploy","canonical_url":"https://github.com/team/service","merge_window":{"starts_at":150,"ends_at":250,"schedule":{"name":"Service","revision":1}}}),
        json!({"target":"https://github.com/team/other.git","merge_window":{"starts_at":500,"ends_at":600}}),
        json!({"target":"https://github.com/team/service.git"}),
    ];
    let windows = repository_merge_windows(records.iter(), "https://github.com/team/service.git");
    assert_eq!(windows.len(), 2);
    assert!(dispatch_windows(&windows, 149).is_err());
    let dispatch = dispatch_windows(&windows, 150).unwrap();
    assert_eq!(dispatch[0]["window"]["schedule"]["revision"], 2);
    assert_eq!(dispatch[1]["occurrence"]["starts_at"], 150);
    assert!(dispatch_windows(&windows, 200).is_err());
}

fn merge_status(status: &str) -> bool {
    matches!(status, "approved" | "monitoring" | "deployed")
}

fn merge_evidence(db: &Connection, id: &str, publication: &Value) -> Result<Value, Error> {
    let (Some(url), Some(head)) = (publication["url"].as_str(), publication["head"].as_str())
    else {
        return Ok(Value::Null);
    };
    let event: Option<(String, String, String)> = db
        .query_row(
            "SELECT id,created_at,data FROM audit WHERE change_id=?1 AND kind='merge'
            AND json_extract(data,'$.url')=?2 AND json_extract(data,'$.head')=?3
            AND (json_extract(data,'$.base') IS NULL OR json_extract(data,'$.base')=?4)
            AND (json_extract(data,'$.base_revision') IS NULL OR json_extract(data,'$.base_revision')=?5)
            AND (json_extract(data,'$.patch_sha256') IS NULL OR json_extract(data,'$.patch_sha256')=?6)
          ORDER BY COALESCE(json_extract(data,'$.confirmed'),0) DESC,id DESC LIMIT 1",
            params![id, url, head, publication["base"].as_str(), publication["base_revision"].as_str(), publication["patch_sha256"].as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((event_id, created, raw)) = event else {
        return Ok(Value::Null);
    };
    let event: Value = serde_json::from_str(&raw)?;
    Ok(
        json!({"confirmed":event["confirmed"]==true,"created_at":created,"commit":event["merge_commit"],"merge_request_sent":event["merge_request_sent"],"maintenance":event["maintenance"],
        "url":format!("/remediations/{id}#execution-event-{event_id}")}),
    )
}

fn require_pin_mapping(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    candidate: &Candidate,
) -> Result<(), Error> {
    let data: Value = serde_json::from_str(&candidate.raw)?;
    let plan = &data["plan"];
    let key = if plan["argo_helm_pin"].is_object() {
        "argo_helm_pin"
    } else if plan["argo_kustomize_pin"].is_object() {
        "argo_kustomize_pin"
    } else {
        "helm_pin"
    };
    let mapping = &plan[key];
    if !mapping.is_object() {
        return Ok(());
    }
    let records = db.query(
        "SELECT ic.data FROM inventory_connections ic JOIN changes c
           ON json_extract(ic.data, '$.last_discovery.asset_id') = c.asset_id
         WHERE c.id = ?1 AND ic.kind = 'repository'",
        &[&id],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    if records.iter().any(|record| {
        record["role"] == "infrastructure"
            && record["infra_context"] == plan["context"]
            && &record[key] == mapping
    }) {
        if key == "helm_pin" {
            return Ok(());
        }
        let sources: &[_] = if key == "argo_helm_pin" {
            &[
                ("chart_connection", "argo_helm_chart_sha256"),
                ("values_connection", "argo_helm_values_sha256"),
            ]
        } else {
            &[("source_connection", "argo_source_sha256")]
        };
        let mut current = true;
        for (field, hash) in sources {
            let Some(source) = mapping[*field].as_str() else {
                current = false;
                break;
            };
            let config = db.one(
                "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
                &[&source],
                |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
            )?;
            if !config.is_some_and(|config| {
                plan[*hash] == crate::iac_preparation::argo_source_sha256(&config)
            }) {
                current = false;
                break;
            }
        }
        if current {
            return Ok(());
        }
    }
    if key == "argo_helm_pin" {
        return Err("The discovered Argo Helm mapping or its chart or values connection changed. Rediscover the repository and prepare a new patch before publishing or merging.".into());
    }
    if key == "argo_kustomize_pin" {
        return Err("The discovered Argo Kustomize mapping or its source connection changed. Rediscover the repository and prepare a new patch before publishing or merging.".into());
    }
    Err("The discovered Helm mapping changed. Rediscover the repository and prepare a new patch before publishing or merging.".into())
}

fn require_merge_policy(db: &Connection, id: &str, candidate: &Candidate) -> Result<(), Error> {
    require_pin_mapping(
        &crate::database::read::Connection::Sqlite(db),
        id,
        candidate,
    )?;
    let (status, policy): (String, Option<String>) = db.query_row(
        "SELECT c.status,p.data FROM changes c LEFT JOIN approval_policies p ON c.asset_id=p.id WHERE c.id=?1",
        [id], |row| Ok((row.get(0)?,row.get(1)?)),
    )?;
    if !merge_status(&status) {
        return Err("Approve the verified patch before merging.".into());
    }
    if let Some(policy) = policy
        && let Some(reason) = crate::approval::policy_hold(
            db,
            id,
            &candidate.strategy,
            &serde_json::from_str::<Value>(&candidate.raw)?,
            &policy,
        )?
    {
        return Err(reason.into());
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
enum MergeState {
    Open,
    Pending,
    Confirmed(String),
}

pub(crate) fn commit_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
}

fn merge_state(
    dest: &Destination,
    recorded: &Published,
    branch: &str,
    row: &Value,
) -> Result<MergeState, Error> {
    if dest
        .pr_url(row, &recorded.base, branch, &recorded.head)
        .as_deref()
        != Some(&recorded.url)
        || row["draft"] == true
    {
        return Err(
            "The provider pull request differs from the verified publication or is still a draft."
                .into(),
        );
    }
    let github = dest.provider == "github";
    if (github && row["merged"] == true) || (!github && row["state"] == "MERGED") {
        let commit = if github {
            &row["merge_commit_sha"]
        } else {
            &row["merge_commit"]["hash"]
        };
        let commit = commit
            .as_str()
            .filter(|hash| {
                (7..=64).contains(&hash.len())
                    && hash.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
            })
            .ok_or("The provider has yet to confirm the merged revision.")?;
        return Ok(MergeState::Confirmed(commit.into()));
    }
    if row["state"] != if github { "open" } else { "OPEN" } {
        return Err("The pull request is closed without a confirmed merge.".into());
    }
    Ok(if row["queued"] == true {
        MergeState::Pending
    } else {
        MergeState::Open
    })
}

pub(crate) fn merge(
    db: &mut Connection,
    id: &str,
    connection: &str,
    check_only: bool,
    actor: &str,
) -> Result<(), Error> {
    merge_with_request(db, id, connection, check_only, actor, None)
}

fn merge_with_request(
    db: &mut Connection,
    id: &str,
    connection: &str,
    check_only: bool,
    actor: &str,
    request: Option<&Value>,
) -> Result<(), Error> {
    merge_inner(db, id, connection, check_only, actor, request, None)
}

fn merge_inner(
    db: &mut Connection,
    id: &str,
    connection: &str,
    check_only: bool,
    actor: &str,
    request: Option<&Value>,
    job: Option<&crate::queue::ClaimedJob>,
) -> Result<(), Error> {
    let saved = saved_publication(db, id)?;
    if !check_only {
        scheduled::validate_publication(&saved, request)?;
    }
    let candidate = candidate(db, id)?
        .ok_or("Merging requires an intact verified patch and passing checks.")?;
    if !check_only {
        require_merge_policy(db, id, &candidate)?;
    }
    let recorded = Published::from_audit(&saved, &candidate)
        .ok_or("Publish this verified patch through PatchRocket before merging.")?;
    let dest = destination(db, connection)?
        .filter(|dest| recorded.matches(dest) && dest.allowed(&candidate))
        .ok_or("Choose a managed connection for the published repository.")?;
    if check_only && let Some(request) = request {
        scheduled::validate_observation(&saved, &candidate, &dest, request)?;
    }
    if merge_evidence(db, id, &saved)?["confirmed"] == true {
        if check_only && request.is_none() {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if saved_publication(&tx, id)? == saved {
                scheduled::recover_sqlite(&tx, id, &saved, actor)?;
            }
            if let Some(job) = job {
                placed::require_lease(job.complete(&tx, crate::worker::now())?)?;
            }
            tx.commit()?;
        }
        return Ok(());
    }

    if check_only && request.is_none() {
        let read = |db: &Connection| {
            placed::check_payload(
                &crate::database::read::Connection::Sqlite(db),
                id,
                connection,
                actor,
                &saved,
                &dest,
                false,
            )
        };
        if let Some(job) = job {
            placed::validate_check(read(db)?.as_ref(), &job.payload, job.transport())?;
        } else {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(payload) = read(&tx)? {
                if saved_publication(&tx, id)? != saved
                    || destination(&tx, connection)?.as_ref() != Some(&dest)
                {
                    return Err(
                        "The publication or repository changed. Refresh before checking again."
                            .into(),
                    );
                }
                let route = placed::transport(&payload)?;
                if placed::pending(
                    &crate::database::read::Connection::Sqlite(&tx),
                    placed::CHECK_KIND,
                    &payload,
                    &route,
                )?
                .is_none()
                {
                    crate::queue::enqueue(
                        &tx,
                        &route,
                        placed::CHECK_KIND,
                        &payload,
                        crate::worker::now(),
                    )?;
                }
                tx.commit()?;
                return Ok(());
            }
            tx.commit()?;
        }
    }

    if !check_only {
        scheduled::validate_dispatch(
            &crate::database::read::Connection::Sqlite(db),
            id,
            request,
            &saved,
            &candidate,
            &dest,
        )?;
    }
    if !check_only {
        enforce_merge_windows(db, id, &recorded, &dest, actor)?;
        if request.is_none() && scheduled::queue_sqlite_mode(db, id, connection, actor, true)? {
            return Ok(());
        }
    }
    let mut maintenance = Value::Null;
    let bundle = repository_bundle(db, &dest).map_err(PreDispatchHold)?;
    let token = bundle["token"].as_str().expect("validated bundle");
    let merged = provider_merge(&dest, &recorded, id, &candidate, token, check_only, || {
        recheck_argo_helm_tag(&candidate, |tag, platform, recorded, data| {
            recheck_argo_helm_sqlite(db, tag, platform, recorded, data)
        })?;
        if self::candidate(db, id)?.as_ref() != Some(&candidate)
            || saved_publication(db, id)? != saved
            || destination(db, connection)?.as_ref() != Some(&dest)
        {
            return Err(
                "The change, connection, or publication advanced. Refresh before merging.".into(),
            );
        }
        require_merge_policy(db, id, &candidate)?;
        scheduled::validate_dispatch(
            &crate::database::read::Connection::Sqlite(db),
            id,
            request,
            &saved,
            &candidate,
            &dest,
        )?;
        maintenance = enforce_merge_windows(db, id, &recorded, &dest, actor)?;
        Ok(())
    });
    let merged = placed::check_result(merged, job.is_some())?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if self::candidate(&tx, id)?.as_ref() != Some(&candidate)
        || saved_publication(&tx, id)? != saved
    {
        return Err(
            "The change or publication advanced. Refresh and check the provider result.".into(),
        );
    }
    if let Some(job) = job {
        if destination(&tx, connection)?.as_ref() != Some(&dest) {
            return Err("The repository changed during provider confirmation.".into());
        }
        let read = crate::database::read::Connection::Sqlite(&tx);
        let payload = placed::check_payload(&read, id, connection, actor, &saved, &dest, false)?;
        placed::validate_check(payload.as_ref(), &job.payload, job.transport())?;
        placed::require_lease(job.complete(&tx, crate::worker::now())?)?;
    }
    if !check_only && let Some(request) = request {
        scheduled::validate_lease(
            &crate::database::read::Connection::Sqlite(&tx),
            request,
            false,
        )?;
    }
    let evidence = merge_evidence(&tx, id, &saved)?;
    if maintenance.is_null() {
        maintenance = evidence["maintenance"].clone();
    }
    if evidence.is_null() || (evidence["confirmed"] != true && merged.commit.is_some()) {
        audit(
            &tx,
            id,
            "merge",
            &merged.evidence(&recorded, &saved, actor, maintenance),
        )?;
    }
    if check_only && request.is_none() && (merged.commit.is_some() || evidence["confirmed"] == true)
    {
        scheduled::recover_sqlite(&tx, id, &saved, actor)?;
    }
    tx.commit()?;
    Ok(())
}

#[derive(Debug)]
struct ProviderMerge {
    commit: Option<String>,
    request_sent: bool,
}

impl ProviderMerge {
    fn evidence(
        &self,
        recorded: &Published,
        saved: &Value,
        actor: &str,
        maintenance: Value,
    ) -> Value {
        let note = match (self.commit.is_some(), self.request_sent) {
            (true, _) => "Pull request merge confirmed by the provider.",
            (false, true) => "Merge requested. Awaiting provider confirmation.",
            (false, false) => "Provider reports a pending merge.",
        };
        json!({"url":recorded.url,"head":recorded.head,"base":recorded.base,
            "base_revision":saved["base_revision"],"patch_sha256":saved["patch_sha256"],
            "confirmed":self.commit.is_some(),"merge_commit":self.commit,"merge_request_sent":self.request_sent,
            "actor":actor,"maintenance":maintenance,"note":note})
    }
}

fn provider_merge(
    dest: &Destination,
    recorded: &Published,
    id: &str,
    candidate: &Candidate,
    token: &str,
    check_only: bool,
    before_merge: impl FnOnce() -> Result<(), Error>,
) -> Result<ProviderMerge, Error> {
    let endpoint = format!("{}/{}", dest.endpoint(), recorded.number);
    provider_merge_at(
        dest,
        recorded,
        id,
        &candidate.revision,
        (token, &endpoint),
        check_only,
        before_merge,
    )
}

fn provider_merge_at(
    dest: &Destination,
    recorded: &Published,
    id: &str,
    verified_revision: &str,
    provider: (&str, &str),
    check_only: bool,
    before_merge: impl FnOnce() -> Result<(), Error>,
) -> Result<ProviderMerge, Error> {
    let (token, endpoint) = provider;
    let client = provider_client().map_err(PreDispatchHold)?;
    let branch = format!("patchrocket/{id}");
    let get = || provider_json(client.get(endpoint).bearer_auth(token));
    let observe = |row: &Value| -> Result<MergeState, Error> {
        let state = merge_state(dest, recorded, &branch, row)?;
        if dest.provider == "bitbucket" {
            let head = row["source"]["commit"]["hash"].as_str().unwrap_or_default();
            if full_revision(&client, dest, token, head)? != recorded.head {
                return Err(
                    "The provider source commit differs from the verified publication.".into(),
                );
            }
        }
        Ok(state)
    };
    let row = get().map_err(PreDispatchHold)?;
    let mut state = observe(&row).map_err(PreDispatchHold)?;
    let request_sent = state == MergeState::Open;
    if request_sent {
        if check_only {
            return Err(ProviderIssue::StillOpen.into());
        }
        let github = dest.provider == "github";
        let revision = if github {
            &row["base"]["sha"]
        } else {
            &row["destination"]["commit"]["hash"]
        };
        let revision = revision.as_str().ok_or_else(|| {
            PreDispatchHold("The provider did not identify the base commit.".into())
        })?;
        let revision = full_revision(&client, dest, token, revision).map_err(PreDispatchHold)?;
        if revision != verified_revision {
            return Err(PreDispatchHold(
                "The base branch changed. Reverify the patch before merging.".into(),
            )
            .into());
        }
        before_merge().map_err(PreDispatchHold)?;
        let merge_endpoint = format!("{endpoint}/merge");
        let request = if github {
            client
                .put(&merge_endpoint)
                .json(&json!({"sha":recorded.head}))
        } else {
            client
                .post(&merge_endpoint)
                .json(&json!({"type":"pullrequest","close_source_branch":true}))
        };
        let reply = provider_response(request.bearer_auth(token), true)?;
        if github && reply.as_ref().is_some_and(|value| value["merged"] != true) {
            return Err("GitHub did not accept the merge request.".into());
        }
        state = if reply.is_none() {
            MergeState::Pending
        } else {
            match observe(&get()?)? {
                MergeState::Open => MergeState::Pending,
                observed => observed,
            }
        };
    }

    let commit = match state {
        MergeState::Confirmed(revision) => Some(full_revision(&client, dest, token, &revision)?),
        _ => None,
    };
    Ok(ProviderMerge {
        commit,
        request_sent,
    })
}

fn full_revision(
    client: &Client,
    dest: &Destination,
    token: &str,
    revision: &str,
) -> Result<String, Error> {
    if commit_id(revision) {
        return Ok(revision.into());
    }
    if dest.provider == "bitbucket"
        && (7..40).contains(&revision.len())
        && revision
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
    {
        let endpoint = format!(
            "https://api.bitbucket.org/2.0/repositories/{}/commit/{revision}",
            dest.repository
        );
        let row = provider_json(client.get(endpoint).bearer_auth(token))?;
        if let Some(full) = row["hash"]
            .as_str()
            .filter(|full| commit_id(full) && full.starts_with(revision))
        {
            return Ok(full.into());
        }
    }
    Err("The provider did not confirm a full commit ID.".into())
}

fn audit(db: &Connection, id: &str, kind: &str, event: &Value) -> Result<(), Error> {
    let micros = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros();
    let mut random = [0u8; 6];
    getrandom::fill(&mut random).map_err(std::io::Error::other)?;
    let suffix: String = random.iter().map(|value| format!("{value:02x}")).collect();
    db.execute("INSERT INTO audit (id,change_id,kind,created_at,data) VALUES (?1,?2,?3,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?4)",
        params![format!("{micros:020}-{suffix}"),id,kind,event.to_string()])?;
    Ok(())
}

fn provider_client() -> Result<Client, Error> {
    Ok(Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .no_proxy()
        .user_agent("PatchRocket")
        .build()?)
}

fn destination(db: &Connection, id: &str) -> Result<Option<Destination>, Error> {
    let raw: Option<String> = db
        .query_row(
            "SELECT data FROM inventory_connections WHERE id=?1 AND kind='repository'",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(raw.as_deref().and_then(Destination::from_connection))
}

fn repository_bundle(db: &Connection, dest: &Destination) -> Result<Value, Error> {
    checked_bundle(dest, secrets::bundle(db, &dest.credential))
}

fn checked_bundle(
    dest: &Destination,
    bundle: Result<Value, secrets::Error>,
) -> Result<Value, Error> {
    let mut bundle = bundle.map_err(|_| "The managed repository credential is unavailable.")?;
    if bundle["repository"] != dest.remote
        || !bundle["token"].as_str().is_some_and(|token| {
            (1..=4096).contains(&token.len()) && !token.chars().any(char::is_control)
        })
    {
        return Err(
            "The managed credential must identify this exact repository and contain a token."
                .into(),
        );
    }
    if dest.provider == "github" && bundle["username"].is_null() {
        bundle["username"] = json!("x-access-token");
    }
    if dest.provider == "bitbucket" && bundle["username"] != "x-token-auth" {
        return Err("Bitbucket requires a repository access token.".into());
    }
    Ok(bundle)
}

const PUBLICATION_BASE_CHANGED: &str = "The provider did not confirm the verified base commit. Check the pull request and prepare the patch against the current base before retrying.";

const PUBLICATION_BASE_HOLD_KIND: &str = "publication_base_held";

#[derive(Debug)]
struct PublicationBaseMismatch;

impl std::fmt::Display for PublicationBaseMismatch {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(PUBLICATION_BASE_CHANGED)
    }
}

impl std::error::Error for PublicationBaseMismatch {}

fn publication_base_hold(
    error: &Error,
    destination: &Destination,
    base: &str,
    revision: &str,
    head: &str,
    actor: &str,
) -> Option<Value> {
    error.is::<PublicationBaseMismatch>().then(|| {
        json!({
            "provider":destination.provider,"repository":destination.repository,
            "base":base,"base_revision":revision,"head":head,"actor":actor,
        })
    })
}

fn provider_publish(
    dest: &Destination,
    token: &str,
    base_revision: (&str, &str),
    branch: &str,
    head: &str,
    body: &str,
    before_create: impl FnOnce() -> Result<(), Error>,
) -> Result<String, Error> {
    publish_at(
        dest,
        token,
        base_revision,
        branch,
        head,
        body,
        (&dest.endpoint(), before_create),
    )
}

fn publish_at(
    dest: &Destination,
    token: &str,
    base_revision: (&str, &str),
    branch: &str,
    head: &str,
    body: &str,
    provider: (&str, impl FnOnce() -> Result<(), Error>),
) -> Result<String, Error> {
    let (base, revision) = base_revision;
    let (endpoint, before_create) = provider;
    let client = provider_client()?;
    let request = |method| {
        client
            .request(method, endpoint)
            .bearer_auth(token)
            .header("Accept", "application/json")
    };
    let github = dest.provider == "github";
    let list = || {
        if github {
            let owner = dest
                .repository
                .split_once('/')
                .expect("validated repository")
                .0;
            request(Method::GET).query(&[
                ("state", "open"),
                ("base", base),
                ("head", &format!("{owner}:{branch}")),
                ("per_page", "50"),
            ])
        } else {
            request(Method::GET).query(&[
                ("state", "OPEN"),
                ("pagelen", "50"),
                (
                    "q",
                    &format!(
                        "source.branch.name = \"{branch}\" AND destination.branch.name = \"{base}\""
                    ),
                ),
            ])
        }
    };
    if let Some(url) =
        matching_pull_request(dest, &provider_json(list())?, base_revision, branch, head)?
    {
        return Ok(url);
    }
    let open = if github { "open" } else { "OPEN" };
    let fields = if github {
        json!({"title":TITLE,"body":body,"head":branch,"base":base,"draft":false})
    } else {
        json!({"title":TITLE,"description":body,"draft":false,"close_source_branch":true,
            "source":{"branch":{"name":branch}},"destination":{"branch":{"name":base}}})
    };
    before_create()?;
    let published = provider_json(request(Method::POST).json(&fields)).and_then(|row| {
        let url = dest
            .pr_url(&row, base, branch, head)
            .filter(|_| row["state"] == open)
            .ok_or("The provider did not confirm the expected pull request and commit.")?;
        if !dest.confirms_publication_base(&row, revision) {
            return Err(PublicationBaseMismatch.into());
        }
        Ok(url)
    });
    match published {
        Ok(url) => Ok(url),
        Err(error) => match provider_json(list()) {
            Ok(list) => {
                matching_pull_request(dest, &list, base_revision, branch, head)?.ok_or(error)
            }
            Err(_) => Err(error),
        },
    }
}

fn matching_pull_request(
    dest: &Destination,
    list: &Value,
    base_revision: (&str, &str),
    branch: &str,
    head: &str,
) -> Result<Option<String>, Error> {
    let (base, revision) = base_revision;
    let github = dest.provider == "github";
    let rows = if github {
        list.as_array()
    } else {
        list["values"].as_array()
    }
    .ok_or("The provider returned an invalid pull request list.")?;
    let open = if github { "open" } else { "OPEN" };
    if let [row] = rows.as_slice()
        && list["next"].is_null()
        && let Some(url) = dest
            .pr_url(row, base, branch, head)
            .filter(|_| row["state"] == open)
    {
        if !dest.confirms_publication_base(row, revision) {
            return Err(PublicationBaseMismatch.into());
        }
        return Ok(Some(url));
    }
    if !rows.is_empty() || !list["next"].is_null() {
        return Err(
            "The provider has a conflicting pull request. Review the remediation branch.".into(),
        );
    }
    Ok(None)
}

fn provider_json(request: reqwest::blocking::RequestBuilder) -> Result<Value, Error> {
    provider_response(request, false)?
        .ok_or_else(|| "The provider returned no pull request data.".into())
}

fn provider_retry_at(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    now: i64,
) -> Option<i64> {
    let parse_retry = || {
        let header = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
        header
            .parse::<u64>()
            .ok()
            .and_then(|seconds| now.checked_add(i64::try_from(seconds).ok()?))
            .or_else(|| {
                chrono::DateTime::parse_from_rfc2822(header)
                    .ok()
                    .map(|date| date.timestamp())
            })
    };
    let retry_at = match status.as_u16() {
        429 | 503 => parse_retry(),
        403 => parse_retry().or_else(|| {
            if headers.get("x-ratelimit-remaining")?.to_str().ok()? != "0" {
                return None;
            }
            headers
                .get("x-ratelimit-reset")?
                .to_str()
                .ok()?
                .parse()
                .ok()
        }),
        _ => None,
    }?;
    (retry_at > now && chrono::DateTime::from_timestamp(retry_at, 0).is_some()).then_some(retry_at)
}

fn provider_response(
    request: reqwest::blocking::RequestBuilder,
    allow_pending: bool,
) -> Result<Option<Value>, Error> {
    let response = request.send().map_err(|_| ProviderIssue::Unreachable)?;
    if !response.status().is_success() {
        let status = response.status();
        let retry_at = provider_retry_at(status, response.headers(), crate::worker::now());
        return Err(ProviderIssue::Http { status, retry_at }.into());
    }
    if allow_pending && response.status() == reqwest::StatusCode::ACCEPTED {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    response
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read the pull request response.")?;
    if bytes.len() > 1_048_576 {
        return Err("The pull request response exceeded the size limit.".into());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| "The pull request provider returned invalid JSON.".into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn argo_helm_publication_requires_its_mapping_and_both_source_configs() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let patch = "fixture patch";
        let mapping = json!({
            "application_file":"apps/app.yaml","chart_connection":"chart","values_connection":"values",
            "namespace":"production","deployment":"app","container":"web"
        });
        let chart =
            json!({"target":"https://git.example/team/chart.git","credential":"vault:chart"});
        let values =
            json!({"target":"https://git.example/team/values.git","credential":"vault:values"});
        let data = json!({
            "revision":"a".repeat(40),"patch":patch,"patch_sha256":format!("{:x}",Sha256::digest(patch)),
            "plan":{"argo_helm_pin":mapping,"context":"production",
                "argo_helm_chart_sha256":crate::iac_preparation::argo_source_sha256(&chart),
                "argo_helm_values_sha256":crate::iac_preparation::argo_source_sha256(&values)}
        });
        db.execute(
            "INSERT INTO changes VALUES ('change','repo','finding','approved','2026-12-09','iac-image',?1)",
            [data.to_string()],
        ).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('check','change','2026-12-09','check',?1)",
            [json!({"label":"Upstream image rescan","passed":true}).to_string()],
        )
        .unwrap();
        for (id, config) in [
            (
                "conn",
                json!({"role":"infrastructure","infra_context":"production","argo_helm_pin":mapping,
                "last_discovery":{"asset_id":"repo"}}),
            ),
            ("chart", chart.clone()),
            ("values", values.clone()),
        ] {
            db.execute(
                "INSERT INTO inventory_connections VALUES (?1,'repository',?1,?2)",
                params![id, config.to_string()],
            )
            .unwrap();
        }
        let verified = candidate(&db, "change").unwrap().unwrap();
        assert!(require_merge_policy(&db, "change", &verified).is_ok());
        for (id, config) in [("chart", chart), ("values", values)] {
            db.execute(
                "UPDATE inventory_connections SET data=json_set(data,'$.credential','vault:changed') WHERE id=?1", [id],
            ).unwrap();
            let error = require_merge_policy(&db, "change", &verified).unwrap_err();
            assert!(error.to_string().contains("Argo Helm mapping"));
            db.execute(
                "UPDATE inventory_connections SET data=?2 WHERE id=?1",
                params![id, config.to_string()],
            )
            .unwrap();
        }
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.argo_helm_pin.application_file','other.yaml') WHERE id='conn'",
            [],
        ).unwrap();
        let error = publish(&mut { db }, "change", "conn", "main", "operator").unwrap_err();
        assert!(error.to_string().contains("Argo Helm mapping"));
    }

    #[test]
    fn helm_publication_requires_its_discovered_mapping() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let patch = "fixture patch";
        let mapping = json!({"file":"pin.yaml","digest":"fixture"});
        let data = json!({
            "revision":"a".repeat(40),"patch":patch,"patch_sha256":format!("{:x}",Sha256::digest(patch)),
            "plan":{"helm_pin":mapping,"context":"production"}
        });
        db.execute(
            "INSERT INTO changes VALUES ('change','repo','finding','approved','2026-12-09','iac-image',?1)",
            [data.to_string()],
        ).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('check','change','2026-12-09','check',?1)",
            [json!({"label":"Upstream image rescan","passed":true}).to_string()],
        )
        .unwrap();
        let verified = candidate(&db, "change").unwrap().unwrap();
        assert!(require_merge_policy(&db, "change", &verified).is_err());
        db.execute(
            "INSERT INTO inventory_connections VALUES ('conn','repository','Deployment',?1)",
            [
                json!({"role":"infrastructure","infra_context":"production","helm_pin":mapping,
                "last_discovery":{"asset_id":"repo"}})
                .to_string(),
            ],
        )
        .unwrap();
        assert!(require_merge_policy(&db, "change", &verified).is_ok());
        db.execute(
            "UPDATE inventory_connections SET data=json_set(data,'$.helm_pin.digest','changed')",
            [],
        )
        .unwrap();
        let error = publish(&mut { db }, "change", "conn", "main", "operator").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("discovered Helm mapping changed")
        );
    }

    use super::*;

    #[test]
    fn publication_retries_preserve_the_original_actor() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let mut event = json!({"url":"https://example.test/demo/pull/42","head":"first"});
        audit(&db, "legacy", "export", &event).unwrap();
        let base_revision = "a".repeat(40);
        event["base_revision"] = json!(base_revision);
        record_publication(&db, "legacy", event.clone(), "operator").unwrap();
        record_publication(&db, "new", event.clone(), "publisher").unwrap();
        record_publication(&db, "new", event, "other-operator").unwrap();
        let report = crate::operational_audit::report(
            &crate::database::read::Connection::Sqlite(&db),
            &[("kind".into(), "source_publication".into())].into(),
        )
        .unwrap();
        let events = report["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .any(|event| event["target"] == "legacy" && event["actor"] == "Unknown")
        );
        assert!(events.iter().any(|event| event["target"] == "new"
            && event["actor"] == "publisher"
            && event["outcome"] == format!("Published · Verified base {base_revision}")));
    }

    #[test]
    fn recovers_a_github_pull_request_when_the_creation_response_is_lost() {
        let head = "b".repeat(40);
        let revision = "a".repeat(40);
        let url = "https://github.com/acme/demo/pull/42";
        let branch = "patchrocket/example";
        assert_publication_recovery(
            "github.com",
            url,
            &head,
            json!([]),
            json!([{
                "number":42,"html_url":url,"state":"open",
                "head":{"ref":branch,"sha":head,"repo":{"full_name":"acme/demo"}},
                "base":{"ref":"main","sha":revision,"repo":{"full_name":"acme/demo"}},
            }]),
        );
    }

    #[test]
    fn recovers_a_bitbucket_pull_request_when_the_creation_response_is_lost() {
        let head = "b".repeat(40);
        let revision = "a".repeat(40);
        let url = "https://bitbucket.org/acme/demo/pull-requests/42";
        assert_publication_recovery(
            "bitbucket.org",
            url,
            &head,
            json!({"values":[]}),
            json!({"values":[{
                "id":42,"links":{"html":{"href":url}},"state":"OPEN",
                "source":{"branch":{"name":"patchrocket/example"},"commit":{"hash":&head[..12]},
                    "repository":{"full_name":"acme/demo"}},
                "destination":{"branch":{"name":"main"},"commit":{"hash":&revision[..12]},"repository":{"full_name":"acme/demo"}},
            }]}),
        );
    }

    fn assert_publication_recovery(
        host: &str,
        url: &str,
        head: &str,
        empty_list: Value,
        pull_request: Value,
    ) {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };

        let destination = Destination::from_connection(
            &json!({"target":format!("https://{host}/acme/demo.git"),"credential":"vault:demo"})
                .to_string(),
        )
        .unwrap();
        let branch = "patchrocket/example";
        let github = destination.provider == "github";
        let empty_list = empty_list.to_string();
        let pull_request = pull_request.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/pulls", listener.local_addr().unwrap());
        let provider = std::thread::spawn(move || {
            for (method, response) in [
                ("GET", Some(empty_list.as_str())),
                ("POST", None),
                ("GET", Some(pull_request.as_str())),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = BufReader::new(&mut stream);
                let mut line = String::new();
                request.read_line(&mut line).unwrap();
                assert!(line.starts_with(&format!("{method} /pulls")));
                let mut length = 0;
                loop {
                    line.clear();
                    assert_ne!(request.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("content-length: ") {
                        length = value.trim().parse().unwrap();
                    }
                }
                if method == "POST" {
                    let mut body = vec![0; length];
                    request.read_exact(&mut body).unwrap();
                    let fields: Value = serde_json::from_slice(&body).unwrap();
                    if github {
                        assert_eq!(fields["head"], branch);
                        assert_eq!(fields["base"], "main");
                    } else {
                        assert_eq!(fields["source"]["branch"]["name"], branch);
                        assert_eq!(fields["destination"]["branch"]["name"], "main");
                    }
                }
                if let Some(response) = response {
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
                }
            }
        });
        assert_eq!(
            publish_at(
                &destination,
                "fixture-token",
                ("main", &"a".repeat(40)),
                branch,
                head,
                "fixture",
                (&endpoint, || Ok(()))
            )
            .unwrap(),
            url
        );
        provider.join().unwrap();
    }

    #[test]
    fn publication_recovery_requires_one_matching_open_pull_request() {
        let dest = Destination::from_connection(
            &json!({"target":"https://github.com/acme/demo.git","credential":"vault:demo"})
                .to_string(),
        )
        .unwrap();
        let head = "b".repeat(40);
        let revision = "a".repeat(40);
        let branch = "patchrocket/example";
        let mut row = json!({"number":42,"html_url":"https://github.com/acme/demo/pull/42","state":"open",
            "head":{"ref":branch,"sha":head,"repo":{"full_name":"acme/demo"}},
            "base":{"ref":"main","sha":revision,"repo":{"full_name":"acme/demo"}}});
        assert_eq!(
            matching_pull_request(&dest, &json!([row]), ("main", &revision), branch, &head)
                .unwrap()
                .as_deref(),
            Some("https://github.com/acme/demo/pull/42")
        );
        assert!(
            matching_pull_request(
                &dest,
                &json!([row, row]),
                ("main", &revision),
                branch,
                &head
            )
            .is_err()
        );
        row["base"]["sha"] = json!("d".repeat(40));
        let error = matching_pull_request(&dest, &json!([row]), ("main", &revision), branch, &head)
            .unwrap_err();
        assert_eq!(error.to_string(), PUBLICATION_BASE_CHANGED);
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let evidence =
            publication_base_hold(&error, &dest, "main", &revision, &head, "operator").unwrap();
        audit(&db, "fixture-change", PUBLICATION_BASE_HOLD_KIND, &evidence).unwrap();
        let report = crate::operational_audit::report(
            &crate::database::read::Connection::Sqlite(&db),
            &[
                ("kind".into(), "source_publication".into()),
                ("target".into(), revision.clone()),
            ]
            .into(),
        )
        .unwrap();
        let events = report["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "Pull request publication held");
        assert_eq!(events[0]["actor"], "operator");
        assert!(events[0]["outcome"].as_str().unwrap().ends_with(&revision));
        row["base"]["sha"] = json!(revision);
        row["head"]["sha"] = json!("c".repeat(40));
        assert!(
            matching_pull_request(&dest, &json!([row]), ("main", &revision), branch, &head)
                .is_err()
        );
        assert_eq!(
            matching_pull_request(&dest, &json!([]), ("main", &revision), branch, &head).unwrap(),
            None
        );
    }

    #[test]
    fn a_failed_artifact_recheck_holds_pr_creation_and_allows_existing_pr_recovery() {
        use std::{
            cell::Cell,
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };

        let dest = Destination::from_connection(
            &json!({"target":"https://github.com/acme/demo.git","credential":"vault:demo"})
                .to_string(),
        )
        .unwrap();
        let tag_error = "The approved Argo Helm tag changed digest.";
        let revision = "a".repeat(40);
        let head = "b".repeat(40);
        let branch = "patchrocket/example";
        let url = "https://github.com/acme/demo/pull/42";
        let row = json!({
            "number":42,"html_url":url,"state":"open",
            "head":{"ref":branch,"sha":head,"repo":{"full_name":"acme/demo"}},
            "base":{"ref":"main","sha":revision,"repo":{"full_name":"acme/demo"}},
        });
        for existing in [false, true] {
            let list = if existing { json!([row]) } else { json!([]) }.to_string();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}/pulls", listener.local_addr().unwrap());
            let provider = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with("GET /pulls?"));
                while line != "\r\n" {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list}", list.len()).unwrap();
            });
            let checked = Cell::new(false);
            let result = publish_at(
                &dest,
                "fixture-token",
                ("main", &revision),
                branch,
                &head,
                "fixture",
                (&endpoint, || {
                    checked.set(true);
                    Err(tag_error.into())
                }),
            );
            provider.join().unwrap();
            if existing {
                assert_eq!(result.unwrap(), url);
                assert!(!checked.get());
            } else {
                assert_eq!(result.unwrap_err().to_string(), tag_error);
                assert!(checked.get());
            }
        }
    }

    #[test]
    fn provider_retry_times_accept_delay_date_and_primary_rate_limit_reset() {
        use reqwest::{
            StatusCode,
            header::{HeaderMap, HeaderValue, RETRY_AFTER},
        };
        let mut headers = HeaderMap::new();
        let now = 784_111_700;
        headers.insert(RETRY_AFTER, HeaderValue::from_static("90"));
        assert_eq!(
            provider_retry_at(StatusCode::TOO_MANY_REQUESTS, &headers, now),
            Some(now + 90)
        );
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT"),
        );
        assert_eq!(
            provider_retry_at(StatusCode::SERVICE_UNAVAILABLE, &headers, now),
            Some(784_111_777)
        );
        headers.insert(RETRY_AFTER, HeaderValue::from_static("invalid"));
        headers.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
        headers.insert("x-ratelimit-reset", HeaderValue::from_static("784111900"));
        assert_eq!(
            provider_retry_at(StatusCode::FORBIDDEN, &headers, now),
            Some(784_111_900)
        );
        assert_eq!(
            provider_retry_at(StatusCode::FORBIDDEN, &headers, 784_111_901),
            None
        );
        assert_eq!(
            provider_retry_at(StatusCode::UNAUTHORIZED, &headers, now),
            None
        );
    }

    #[test]
    fn provider_base_or_artifact_drift_holds_merge_before_dispatch() {
        use std::{cell::Cell, io::Write, net::TcpListener};

        let dest = Destination::from_connection(
            &json!({"target":"https://github.com/acme/demo.git","credential":"vault:demo"})
                .to_string(),
        )
        .unwrap();
        let change = "c".repeat(24);
        let head = "b".repeat(40);
        let verified_revision = "a".repeat(40);
        let recorded = Published {
            url: "https://github.com/acme/demo/pull/42".into(),
            provider: "github".into(),
            repository: "acme/demo".into(),
            number: 42,
            base: "main".into(),
            head: head.clone(),
        };
        let open = json!({"number":42,"html_url":recorded.url,"state":"open",
            "head":{"ref":format!("patchrocket/{change}"),"sha":head,"repo":{"full_name":"acme/demo"}},
            "base":{"ref":"main","sha":verified_revision,"repo":{"full_name":"acme/demo"}}});
        for (stale_base, already_pending, request_lost) in [
            (true, false, false),
            (false, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let mut row = open.clone();
            if stale_base {
                row["base"]["sha"] = json!("d".repeat(40));
            }
            row["queued"] = json!(already_pending);
            let row = row.to_string();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}/pulls/42", listener.local_addr().unwrap());
            let provider = std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with("GET /pulls/42 "));
                while line != "\r\n" {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{row}", row.len()).unwrap();
                drop(stream);
                if request_lost {
                    let (stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut line = String::new();
                    BufReader::new(stream).read_line(&mut line).unwrap();
                    assert!(line.starts_with("PUT /pulls/42/merge "));
                }
            });
            let tag_error = "The approved Argo Helm tag changed digest.";
            let checked = Cell::new(false);
            let result = provider_merge_at(
                &dest,
                &recorded,
                &change,
                &verified_revision,
                ("fixture-token", &endpoint),
                already_pending,
                || {
                    checked.set(true);
                    if request_lost {
                        Ok(())
                    } else {
                        Err(tag_error.into())
                    }
                },
            );
            provider.join().unwrap();
            if already_pending {
                let observed = result.unwrap();
                assert!(!checked.get());
                assert_eq!(
                    observed.evidence(&recorded, &Value::Null, "fixture-observer", Value::Null)["merge_request_sent"],
                    false
                );
                assert!(observed.commit.is_none());
                continue;
            }
            let error = result.unwrap_err();
            assert_eq!(error.is::<PreDispatchHold>(), !request_lost);
            if request_lost {
                assert!(checked.get());
            } else if stale_base {
                assert_eq!(
                    error.to_string(),
                    "The base branch changed. Reverify the patch before merging."
                );
                assert!(!checked.get());
            } else {
                assert_eq!(error.to_string(), tag_error);
                assert!(checked.get());
            }
        }
    }

    #[test]
    fn merge_evidence_requires_the_published_head_and_provider_confirmation() {
        let dest = Destination::from_connection(
            &json!({"target":"https://github.com/acme/demo.git","credential":"vault:demo"})
                .to_string(),
        )
        .unwrap();
        let head = "b".repeat(40);
        let commit = "d".repeat(40);
        let recorded = Published {
            url: "https://github.com/acme/demo/pull/42".into(),
            provider: "github".into(),
            repository: "acme/demo".into(),
            number: 42,
            base: "main".into(),
            head: head.clone(),
        };
        let branch = "patchrocket/example";
        let mut row = json!({"number":42,"html_url":recorded.url,"state":"open",
            "head":{"ref":branch,"sha":head,"repo":{"full_name":"acme/demo"}},
            "base":{"ref":"main","repo":{"full_name":"acme/demo"}}});
        assert_eq!(
            merge_state(&dest, &recorded, branch, &row).unwrap(),
            MergeState::Open
        );
        row["state"] = json!("closed");
        assert!(merge_state(&dest, &recorded, branch, &row).is_err());
        row["merged"] = json!(true);
        assert!(merge_state(&dest, &recorded, branch, &row).is_err());
        row["merge_commit_sha"] = json!(commit);
        assert_eq!(
            merge_state(&dest, &recorded, branch, &row).unwrap(),
            MergeState::Confirmed(commit)
        );
        row["head"]["sha"] = json!("c".repeat(40));
        assert!(merge_state(&dest, &recorded, branch, &row).is_err());
    }

    #[test]
    fn gitops_publication_only_offers_the_verified_deployment_repository_and_branch() {
        let id = "c".repeat(24);
        let patch = "verified image pin";
        let source = "https://github.com/acme/deployment.git";
        let data = json!({
            "revision":"a".repeat(40),
            "patch":patch,
            "patch_sha256":format!("{:x}", Sha256::digest(patch)),
            "source_url":source,
            "base_branch":"production",
            "image_verification":{"image":"fixture"}
        });
        let candidate = candidate_from_records(
            &id,
            data.to_string(),
            "iac-image".into(),
            [Ok(
                json!({"label":"Upstream image rescan","passed":true}).to_string()
            )],
        )
        .unwrap();
        let verified = candidate.as_ref().unwrap();
        let mut receipt = json!({
            "provider":"github","repository":"acme/deployment",
            "url":"https://github.com/acme/deployment/pull/42","base":"production",
            "head":"b".repeat(40),"patch_sha256":verified.fingerprint,
        });
        assert!(Published::from_audit(&receipt, verified).is_some());
        receipt["base_revision"] = json!(verified.revision);
        assert!(Published::from_audit(&receipt, verified).is_some());
        receipt["base_revision"] = json!("d".repeat(40));
        assert!(Published::from_audit(&receipt, verified).is_none());
        let connections = [
            (
                "application",
                "https://github.com/acme/application.git",
                "production",
            ),
            ("other-environment", source, "staging"),
            ("deployment", source, "production"),
        ]
        .map(|(id, url, branch)| {
            Ok((
                id.into(),
                id.into(),
                json!({"target":url,"credential":"vault:repo","branch":branch}).to_string(),
            ))
        });
        let panel = publication_panel(
            &receipt,
            candidate,
            "awaiting_approval",
            Value::Null,
            true,
            true,
            connections,
        )
        .unwrap()
        .unwrap();
        assert_eq!(panel["publish_repositories"].as_array().unwrap().len(), 1);
        assert_eq!(panel["publish_repositories"][0]["id"], "deployment");
        assert_eq!(panel["publish_repositories"][0]["fixed_base"], "production");
        assert_eq!(panel["publication_base_changed"], true);
        assert!(panel["merge_repositories"].as_array().unwrap().is_empty());
    }

    #[test]
    fn publication_requires_intact_patch_and_latest_passing_checks() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let id = "e".repeat(24);
        let patch = "fixture patch";
        let data = json!({"revision":"a".repeat(40),"patch":patch,"patch_sha256":format!("{:x}",Sha256::digest(patch))});
        db.execute(
            "INSERT INTO changes VALUES (?1,'repo','finding','awaiting_approval','time','npm',?2)",
            params![id, data.to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO inventory_connections VALUES ('github','repository','Fixture',?1)",
            [
                json!({"target":"https://github.com/acme/demo.git","credential":"vault:demo"})
                    .to_string(),
            ],
        )
        .unwrap();
        for (event, passed, expected) in
            [("1", false, false), ("2", true, true), ("3", false, false)]
        {
            db.execute(
                "INSERT INTO audit VALUES (?1,?2,'time','check',?3)",
                params![
                    event,
                    id,
                    json!({"label":"Tests","passed":passed}).to_string()
                ],
            )
            .unwrap();
            assert_eq!(candidate(&db, &id).unwrap().is_some(), expected);
            assert_eq!(panel(&db, &id, true, true).unwrap().is_some(), expected);
        }
        db.execute("DELETE FROM audit WHERE id='3'", []).unwrap();
        assert_eq!(
            panel(&db, &id, true, true).unwrap().unwrap()["publish_repositories"][0]["id"],
            "github"
        );
        assert!(panel(&db, &id, false, false).unwrap().is_none());
        let verified = candidate(&db, &id).unwrap().unwrap();
        assert!(require_merge_policy(&db, &id, &verified).is_err());
        db.execute("UPDATE changes SET status='approved'", [])
            .unwrap();
        assert!(require_merge_policy(&db, &id, &verified).is_ok());
        db.execute("INSERT INTO approval_policies VALUES ('repo','{\"strategies\":[\"npm\"],\"independent\":true}')", []).unwrap();
        assert!(require_merge_policy(&db, &id, &verified).is_err());
        db.execute(
            "UPDATE changes SET data=json_set(data,'$.patch','unexpected')",
            [],
        )
        .unwrap();
        assert!(candidate(&db, &id).unwrap().is_none());
    }

    #[test]
    fn assigned_publication_holds_a_changed_candidate_before_credentials() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(crate::queue::SCHEMA).unwrap();
        let patch = "fixture patch";
        let data = json!({"revision":"a".repeat(40),"patch":patch,"patch_sha256":format!("{:x}",Sha256::digest(patch))});
        db.execute("INSERT INTO changes VALUES ('change','repo','finding','awaiting_approval','time','npm',?1)", [data.to_string()]).unwrap();
        let installation = "a".repeat(32);
        db.execute("INSERT INTO inventory_connections VALUES ('github','repository','Fixture',?1)",
            [json!({"target":"https://github.com/acme/demo.git","credential":"vault:demo","inventory_worker":installation}).to_string()]).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('check','change','time','check',?1)",
            [json!({"label":"Tests","passed":true}).to_string()],
        )
        .unwrap();
        let placed::Outcome::Queued(id) =
            publish(&mut db, "change", "github", "main", "operator").unwrap()
        else {
            panic!("Expected placed publication");
        };
        assert!(
            crate::queue::claim(&mut db, "jobs", crate::worker::now(), 300)
                .unwrap()
                .is_none()
        );
        let job = crate::queue::claim(
            &mut db,
            &crate::queue::installation_queue(&installation),
            crate::worker::now(),
            300,
        )
        .unwrap()
        .unwrap();
        assert_eq!(job.id, id);
        db.execute(
            "UPDATE changes SET data=json_set(data,'$.revision',?1)",
            ["b".repeat(40)],
        )
        .unwrap();
        assert_eq!(placed::sqlite(&mut db, &job).unwrap(), "failed");
        let view = placed::view(
            &crate::database::read::Connection::Sqlite(&db),
            "change",
            placed::KIND,
        )
        .unwrap();
        assert_eq!(
            view["failure"],
            "The candidate or repository assignment changed after queuing. Review the current remediation and publish again."
        );
        assert!(saved_publication(&db, "change").unwrap()["url"].is_null());
    }

    #[test]
    fn provider_response_must_match_branch_repository_and_commit() {
        let dest = Destination::from_connection(
            &json!({"target":"https://github.com/acme/demo.git","credential":"vault:demo"})
                .to_string(),
        )
        .unwrap();
        let mut row = json!({"number":42,"html_url":"https://github.com/acme/demo/pull/42","state":"open",
            "head":{"ref":"patchrocket/example","sha":"expected","repo":{"full_name":"Acme/Demo"}},
            "base":{"ref":"main","repo":{"full_name":"Acme/Demo"}}});
        assert!(
            dest.pr_url(&row, "main", "patchrocket/example", "expected")
                .is_some()
        );
        assert!(
            dest.pr_url(&row, "main", "patchrocket/example", "different")
                .is_none()
        );
        row["head"]["repo"]["full_name"] = json!("fork/demo");
        assert!(
            dest.pr_url(&row, "main", "patchrocket/example", "expected")
                .is_none()
        );
        let dest = Destination::from_connection(
            &json!({"target":"https://bitbucket.org/acme/demo.git","credential":"vault:demo"})
                .to_string(),
        )
        .unwrap();
        let head = "a".repeat(40);
        let mut row = json!({"id":4,"links":{"html":{"href":"https://bitbucket.org/acme/demo/pull-requests/4"}},"state":"OPEN",
            "source":{"branch":{"name":"patchrocket/example"},"commit":{"hash":"a".repeat(12)},"repository":{"full_name":"acme/demo"}},
            "destination":{"branch":{"name":"main"},"repository":{"full_name":"acme/demo"}}});
        assert!(
            dest.pr_url(&row, "main", "patchrocket/example", &head)
                .is_some()
        );
        row["links"]["html"]["href"] = json!("https://example.test/acme/demo/pull-requests/4");
        assert!(
            dest.pr_url(&row, "main", "patchrocket/example", &head)
                .is_none()
        );
    }
}

#[test]
fn bitbucket_dependency_publication_is_bound_to_the_rescanned_source_branch() {
    let source = "https://bitbucket.org/example/service.git";
    let dest = Destination::from_connection(
        &json!({"target":source,"credential":"fixture:repo","branch":"main"}).to_string(),
    )
    .unwrap();
    let data = json!({"revision":"a".repeat(40),"source_url":source,"base_branch":"main",
        "patch":"verified","patch_sha256":format!("{:x}",Sha256::digest("verified")),
        "native_preparation":true,"lock_sha256":"a".repeat(64)});
    let candidate = |snapshot: &Value, label: &str| {
        candidate_from_records(
            "change",
            snapshot.to_string(),
            "gomod".into(),
            [Ok(json!({"label":label,"passed":true}).to_string())],
        )
        .unwrap()
        .unwrap()
    };
    assert!(dest.allowed(&candidate(&data, "Dependency rescan")));
    assert!(!dest.allowed(&candidate(&data, "Go tests")));
    for (field, other) in [
        ("base_branch", "production"),
        ("source_url", "https://bitbucket.org/example/deploy.git"),
        ("lock_sha256", ""),
    ] {
        let mut changed = data.clone();
        changed[field] = json!(other);
        assert!(!dest.allowed(&candidate(&changed, "Dependency rescan")));
    }
}
