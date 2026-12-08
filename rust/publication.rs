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

pub(crate) mod postgres;

type Error = Box<dyn std::error::Error + Send + Sync>;
const TITLE: &str = "Apply verified PatchRocket remediation";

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
}

#[derive(PartialEq)]
struct Destination {
    remote: String,
    repository: String,
    provider: &'static str,
    credential: String,
}

impl Destination {
    fn from_connection(raw: &str) -> Option<Self> {
        let data: Value = serde_json::from_str(raw).ok()?;
        let remote = data["canonical_url"]
            .as_str()
            .filter(|url| !url.is_empty())
            .or_else(|| data["target"].as_str())?;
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
        })
    }

    fn traced(&self, candidate: &Candidate) -> bool {
        self.provider == "bitbucket" || candidate.strategy == "iac-image"
    }

    fn allowed(&self, candidate: &Candidate) -> bool {
        !self.traced(candidate)
            || (candidate.source == self.remote
                && remote_git::valid_base(&candidate.base)
                && candidate.image_evidence)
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
    publication_panel(
        &saved,
        candidate,
        status.as_str(),
        merge_evidence,
        operator,
        admin,
        rows.map(|row| row.map_err(Into::into)),
    )
}

fn publication_panel(
    saved: &Value,
    candidate: Option<Candidate>,
    status: &str,
    merge_evidence: Value,
    operator: bool,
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
    let record = candidate
        .as_ref()
        .and_then(|candidate| Published::from_audit(saved, candidate));
    let merge_allowed = operator && merge_status(status) && merge_evidence["confirmed"] != true;
    let mut options = Vec::new();
    let mut merge_options = Vec::new();
    if let Some(candidate) = &candidate {
        for row in rows {
            let (id, name, raw) = row?;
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
                    merge_options.push(option.clone());
                }
                options.push(option);
            }
        }
    }
    Ok(Some(
        json!({"url":url,"base":candidate.as_ref().map(|candidate|candidate.base.as_str()).filter(|base| !base.is_empty()).unwrap_or("main"),
        "publish_repositories":options,"settings_url":(admin && candidate.is_some()).then_some("/settings/connections"),
        "merge_repositories":merge_options,"merge_target":record.map(|record|json!({"repository":record.repository,"provider":record.provider})),
        "merge_evidence":merge_evidence,"awaiting_approval":status=="awaiting_approval",
        "runtime_verified":status=="deployed"}),
    ))
}

pub(crate) fn publish(
    db: &mut Connection,
    id: &str,
    connection: &str,
    base: &str,
) -> Result<String, Error> {
    if !remote_git::valid_base(base) {
        return Err("Enter a valid base branch.".into());
    }
    let candidate = candidate(db, id)?
        .ok_or("Publication requires a verified patch and passing recorded checks.")?;
    let dest = destination(db, connection)?
        .filter(|dest| dest.allowed(&candidate))
        .ok_or("Choose a supported repository with the required source and managed credentials.")?;
    if dest.traced(&candidate) && base != candidate.base {
        return Err("Publish to the branch recorded in verification evidence.".into());
    }
    let bundle = repository_bundle(db, &dest)?;
    let token = bundle["token"].as_str().expect("validated bundle");
    let head = remote_git::publish_branch(
        &dest.remote,
        &bundle,
        base,
        id,
        &candidate.revision,
        &candidate.patch,
    )?;
    let branch = format!("patchrocket/{id}");
    let url = provider_publish(&dest, token, base, &branch, &head, &candidate.body)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if self::candidate(&tx, id)?.as_ref() != Some(&candidate) {
        return Err("The change advanced during publication. Review the provider pull request before retrying.".into());
    }
    let event = json!({"url":url,"provider":dest.provider,"repository":dest.repository,"base":base,"head":head,"patch_sha256":candidate.fingerprint});
    let raw = event.to_string();
    let seen: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM audit WHERE change_id=?1 AND kind='export' AND data=?2)",
        params![id, raw],
        |row| row.get(0),
    )?;
    if !seen {
        audit(&tx, id, "export", &event)?;
    }
    tx.commit()?;
    Ok(url)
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
    fn from_audit(row: &Value, candidate: &Candidate) -> Option<Self> {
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
          ORDER BY COALESCE(json_extract(data,'$.confirmed'),0) DESC,id DESC LIMIT 1",
            params![id, url, head],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((event_id, created, raw)) = event else {
        return Ok(Value::Null);
    };
    let event: Value = serde_json::from_str(&raw)?;
    Ok(
        json!({"confirmed":event["confirmed"]==true,"created_at":created,"commit":event["merge_commit"],
        "url":format!("/remediations/{id}#execution-event-{event_id}")}),
    )
}

fn require_merge_policy(db: &Connection, id: &str, candidate: &Candidate) -> Result<(), Error> {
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

fn commit_id(value: &str) -> bool {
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
) -> Result<(), Error> {
    let candidate = candidate(db, id)?
        .ok_or("Merging requires an intact verified patch and passing checks.")?;
    require_merge_policy(db, id, &candidate)?;
    let saved = saved_publication(db, id)?;
    let recorded = Published::from_audit(&saved, &candidate)
        .ok_or("Publish this verified patch through PatchRocket before merging.")?;
    let dest = destination(db, connection)?
        .filter(|dest| recorded.matches(dest) && dest.allowed(&candidate))
        .ok_or("Choose a managed connection for the published repository.")?;
    if merge_evidence(db, id, &saved)?["confirmed"] == true {
        return Ok(());
    }

    let bundle = repository_bundle(db, &dest)?;
    let token = bundle["token"].as_str().expect("validated bundle");
    let merged = provider_merge(&dest, &recorded, id, &candidate, token, check_only, || {
        if self::candidate(db, id)?.as_ref() != Some(&candidate)
            || saved_publication(db, id)? != saved
        {
            return Err("The change or publication advanced. Refresh before merging.".into());
        }
        require_merge_policy(db, id, &candidate)?;
        Ok(())
    })?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if self::candidate(&tx, id)?.as_ref() != Some(&candidate)
        || saved_publication(&tx, id)? != saved
    {
        return Err(
            "The change or publication advanced. Refresh and check the provider result.".into(),
        );
    }
    let evidence = merge_evidence(&tx, id, &saved)?;
    if evidence.is_null() || (evidence["confirmed"] != true && merged.is_some()) {
        audit(
            &tx,
            id,
            "merge",
            &json!({
                "url":recorded.url,"head":recorded.head,"confirmed":merged.is_some(),"merge_commit":merged,
                "note":if merged.is_some() {"Pull request merge confirmed by the provider."} else {"Merge requested. Awaiting provider confirmation."}
            }),
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn provider_merge(
    dest: &Destination,
    recorded: &Published,
    id: &str,
    candidate: &Candidate,
    token: &str,
    check_only: bool,
    before_merge: impl FnOnce() -> Result<(), Error>,
) -> Result<Option<String>, Error> {
    let client = provider_client()?;
    let endpoint = format!("{}/{}", dest.endpoint(), recorded.number);
    let branch = format!("patchrocket/{id}");
    let get = || provider_json(client.get(&endpoint).bearer_auth(token));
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
    let row = get()?;
    let mut state = observe(&row)?;
    if state == MergeState::Open {
        if check_only {
            return Err("The provider reports that the pull request is still open.".into());
        }
        let github = dest.provider == "github";
        let revision = if github {
            &row["base"]["sha"]
        } else {
            &row["destination"]["commit"]["hash"]
        };
        let revision = revision
            .as_str()
            .ok_or("The provider did not identify the base commit.")?;
        let revision = full_revision(&client, dest, token, revision)?;
        if revision != candidate.revision {
            return Err("The base branch changed. Reverify the patch before merging.".into());
        }
        before_merge()?;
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

    let merged = match state {
        MergeState::Confirmed(revision) => Some(full_revision(&client, dest, token, &revision)?),
        _ => None,
    };
    Ok(merged)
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

fn provider_publish(
    dest: &Destination,
    token: &str,
    base: &str,
    branch: &str,
    head: &str,
    body: &str,
) -> Result<String, Error> {
    let client = provider_client()?;
    let endpoint = dest.endpoint();
    let request = |method| {
        client
            .request(method, &endpoint)
            .bearer_auth(token)
            .header("Accept", "application/json")
    };
    let github = dest.provider == "github";
    let list = if github {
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
    };
    let list = provider_json(list)?;
    let rows = if github {
        list.as_array()
    } else {
        list["values"].as_array()
    }
    .ok_or("The provider returned an invalid pull request list.")?;
    let open = if github { "open" } else { "OPEN" };
    for row in rows {
        if let Some(url) = dest
            .pr_url(row, base, branch, head)
            .filter(|_| row["state"] == open)
        {
            return Ok(url);
        }
    }
    if !rows.is_empty() || !list["next"].is_null() {
        return Err(
            "The provider has a conflicting pull request. Review the remediation branch.".into(),
        );
    }
    let fields = if github {
        json!({"title":TITLE,"body":body,"head":branch,"base":base,"draft":false})
    } else {
        json!({"title":TITLE,"description":body,"draft":false,"close_source_branch":true,
            "source":{"branch":{"name":branch}},"destination":{"branch":{"name":base}}})
    };
    let row = provider_json(request(Method::POST).json(&fields))?;
    dest.pr_url(&row, base, branch, head)
        .filter(|_| row["state"] == open)
        .ok_or_else(|| "The provider did not confirm the expected pull request and commit.".into())
}

fn provider_json(request: reqwest::blocking::RequestBuilder) -> Result<Value, Error> {
    provider_response(request, false)?
        .ok_or_else(|| "The provider returned no pull request data.".into())
}

fn provider_response(
    request: reqwest::blocking::RequestBuilder,
    allow_pending: bool,
) -> Result<Option<Value>, Error> {
    let response = request
        .send()
        .map_err(|_| "The pull request provider could not be reached.")?;
    if !response.status().is_success() {
        return Err(format!(
            "The pull request provider returned HTTP {}.",
            response.status().as_u16()
        )
        .into());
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
    use super::*;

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
    fn publication_requires_intact_patch_and_latest_passing_checks() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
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
