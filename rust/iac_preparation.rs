use std::{
    fmt::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use yaml_rust2::{
    Yaml, YamlLoader,
    parser::{Event, Parser},
};

use crate::{queue, worker::git_bytes};

pub(crate) mod postgres;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
const MAX_MANIFEST: usize = 1_048_576;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Target {
    pub repository_id: String,
    pub repository_name: String,
    pub context: String,
    pub namespace: String,
    pub deployment: String,
    pub container: String,
    pub file: String,
    pub current: String,
    pub platform: String,
    #[serde(skip)]
    repository: String,
    #[serde(skip)]
    revision: String,
    #[serde(skip)]
    source_url: String,
    #[serde(skip)]
    finding: Value,
    #[serde(skip)]
    observed_image: String,
}

struct ImageRef {
    repository: String,
    digest: String,
}

fn image_ref(input: &str, qualified: bool) -> Option<ImageRef> {
    if input.len() > 512 {
        return None;
    }
    let (locator, digest) = input.split_once('@')?;
    let hex = digest.strip_prefix("sha256:")?;
    if !hex_id(hex, 64) {
        return None;
    }
    let last = locator.rfind('/').map_or(0, |index| index + 1);
    let bare = match locator[last..].split_once(':') {
        Some((_, tag)) => {
            if tag.is_empty()
                || tag.len() > 128
                || !tag.as_bytes()[0].is_ascii_alphanumeric() && tag.as_bytes()[0] != b'_'
                || !tag
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            {
                return None;
            }
            &locator[..last + locator[last..].find(':')?]
        }
        None => locator,
    };
    let (host, path) = bare.split_once('/').unwrap_or(("", bare));
    let hostname =
        !host.is_empty() && (host.contains('.') || host.contains(':') || host == "localhost");
    if qualified && !hostname {
        return None;
    }
    let (host, path) = if hostname {
        (host, path.to_owned())
    } else if host.is_empty() {
        ("docker.io", format!("library/{bare}"))
    } else {
        ("docker.io", bare.to_owned())
    };
    let (name, port) = host
        .split_once(':')
        .map_or((host, None), |(host, port)| (host, Some(port)));
    if !name.split('.').all(dns_label)
        || port.is_some_and(|port| {
            !port.bytes().all(|byte| byte.is_ascii_digit())
                || port.parse::<u16>().map_or(true, |port| port == 0)
        })
        || !path.split('/').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                && segment.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
                })
        })
    {
        return None;
    }
    let host = if host == "index.docker.io" {
        "docker.io"
    } else {
        host
    };
    let repository = if host == "docker.io" && !path.contains('/') {
        format!("{host}/library/{path}")
    } else {
        format!("{host}/{path}")
    };
    Some(ImageRef {
        repository,
        digest: digest.into(),
    })
}

fn valid_platform(platform: &str) -> bool {
    let Some(arch) = platform.strip_prefix("linux/") else {
        return false;
    };
    let (arch, variant) = arch
        .split_once('/')
        .map_or((arch, None), |(arch, variant)| (arch, Some(variant)));
    !arch.is_empty()
        && arch
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && variant.is_none_or(|variant| {
            variant.strip_prefix('v').is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
}

fn dns_label(value: &str) -> bool {
    let alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    value.len() <= 63
        && value.as_bytes().first().is_some_and(alnum)
        && value.as_bytes().last().is_some_and(alnum)
        && value
            .as_bytes()
            .iter()
            .all(|byte| alnum(byte) || *byte == b'-')
}

pub(crate) fn valid_path(path: &str) -> bool {
    path.len() <= 512
        && (path.ends_with(".yml") || path.ends_with(".yaml"))
        && path.split('/').all(|part| {
            part.as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                && !part.ends_with('.')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        })
}

fn hex_id(id: &str, length: usize) -> bool {
    id.len() == length
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn text<'a>(data: &'a Value, key: &str) -> &'a str {
    data[key].as_str().unwrap_or_default()
}

pub fn plan(db: &Connection, finding: &str) -> Result<Option<Target>, Error> {
    let Some((image_id, image, finding)) = db
        .query_row(
            "SELECT a.id,a.data,f.data FROM findings f
        JOIN assets a ON a.id=f.asset_id WHERE f.id=?1 AND f.active=1 AND a.kind='image'",
            [finding],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let mut statement = db.prepare(&trace_sql("?1"))?;
    let records = statement
        .query_map([image_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })?
        .map(|row| row.map_err(Into::into));
    target_from_records(&image, &finding, records)
}

fn trace_sql(parameter: &str) -> String {
    format!(
        "SELECT r.id,r.name,r.data,w.id,w.name,c.name,c.data FROM asset_links runs
        JOIN assets c ON c.id=runs.source_id AND c.kind='container'
        JOIN asset_links child ON child.target_id=c.id AND child.kind='HOSTS'
        JOIN assets p ON p.id=child.source_id AND p.kind='pod'
        JOIN asset_links parent ON parent.target_id=p.id AND parent.kind='HOSTS'
        JOIN assets w ON w.id=parent.source_id AND w.kind='workload'
        JOIN asset_links source ON source.source_id=w.id AND source.kind='DEPLOYED_FROM'
        JOIN assets r ON r.id=source.target_id AND r.kind='repository'
        WHERE runs.target_id={parameter} AND runs.kind='RUNS'"
    )
}

type Trace = (String, String, String, String, String, String, String);

fn target_from_records(
    image: &str,
    finding: &str,
    records: impl IntoIterator<Item = Result<Trace, Error>>,
) -> Result<Option<Target>, Error> {
    let image: Value = serde_json::from_str(image)?;
    let finding: Value = serde_json::from_str(finding)?;
    let observed_image = text(&image, "digest");
    let Some(observed) = image_ref(observed_image, false) else {
        return Ok(None);
    };
    let platform = text(&image, "platform");
    if !valid_platform(platform)
        || ["advisory", "type", "package"]
            .iter()
            .any(|key| text(&finding, key).is_empty())
    {
        return Ok(None);
    }
    let mut target = None;
    for row in records {
        let (
            repository_id,
            repository_name,
            repository,
            workload_id,
            deployment,
            container,
            runtime,
        ) = row?;
        let repository: Value = serde_json::from_str(&repository)?;
        let runtime: Value = serde_json::from_str(&runtime)?;
        let context = text(&repository, "infra_context");
        let revision = text(&repository, "revision");
        let path = text(&repository, "path");
        let current = text(&runtime, "reference");
        let current_matches = image_ref(current, false).is_some_and(|pin| {
            pin.repository == observed.repository && pin.digest == observed.digest
        });
        if repository["role"] != "infrastructure"
            || !repository["subdirectory"].is_null()
            || !Path::new(path).is_absolute()
            || !(hex_id(revision, 40) || hex_id(revision, 64))
            || context.is_empty()
            || context.len() > 253
            || context.trim() != context
            || context.chars().any(char::is_control)
            || deployment.len() > 253
            || !deployment.split('.').all(dns_label)
            || !dns_label(&container)
            || !(runtime["running"] == true || runtime["running"] == 1)
            || !current_matches
        {
            continue;
        }
        let source_url = text(&repository, "canonical_url");
        let source_url = if source_url.is_empty() {
            text(&repository, "source_url")
        } else {
            source_url
        };
        for resource in repository["infra_report"]["resources"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let namespace = text(resource, "namespace");
            let file = text(resource, "path");
            if resource["observed"] != workload_id
                || resource["kind"] != "Deployment"
                || resource["name"] != deployment
                || !resource["namespace_from"].is_null()
                || !dns_label(namespace)
                || !valid_path(file)
                || runtime["scope"] != format!("{context}/{namespace}")
            {
                continue;
            }
            let found = Target {
                repository_id: repository_id.clone(),
                repository_name: repository_name.clone(),
                context: context.into(),
                namespace: namespace.into(),
                deployment: deployment.clone(),
                container: container.clone(),
                file: file.into(),
                current: current.into(),
                platform: platform.into(),
                repository: path.into(),
                revision: revision.into(),
                source_url: source_url.into(),
                finding: finding.clone(),
                observed_image: observed_image.into(),
            };
            if target.as_ref().is_some_and(|previous| previous != &found) {
                return Ok(None);
            }
            target = Some(found);
        }
    }
    Ok(target)
}

pub(crate) fn yaml_documents(raw: &str) -> Result<Vec<Yaml>, &'static str> {
    const MALFORMED: &str = "The committed manifest is not a supported static YAML document.";
    let mut parser = Parser::new_from_str(raw);
    let mut depth = 0;
    for _ in 0..100_000 {
        match parser.next_token().map_err(|_| MALFORMED)?.0 {
            Event::StreamEnd => return YamlLoader::load_from_str(raw).map_err(|_| MALFORMED),
            Event::Alias(_)
            | Event::Scalar(_, _, 1.., _)
            | Event::Scalar(_, _, _, Some(_))
            | Event::MappingStart(1.., _)
            | Event::MappingStart(_, Some(_))
            | Event::SequenceStart(1.., _)
            | Event::SequenceStart(_, Some(_)) => return Err(MALFORMED),
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                depth += 1;
                if depth > 64 {
                    return Err(MALFORMED);
                }
            }
            Event::MappingEnd | Event::SequenceEnd => depth -= 1,
            _ => {}
        }
    }
    Err(MALFORMED)
}

/// Reparse the result and compare it to the original document tree with only the
/// exact Deployment container image changed. Comments and the rest of the file
/// are retained byte-for-byte, including other documents in the manifest stream.
pub fn edit_manifest(raw: &str, target: &Target, fixed: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_MANIFEST || raw.contains('\0') || raw.contains("{{") || raw.contains("}}") {
        return Err("The committed file is not a supported static Deployment manifest.");
    }
    let current = image_ref(&target.current, false)
        .ok_or("The traced Deployment has no immutable current image pin.")?;
    let next = image_ref(fixed, true)
        .ok_or("Enter a fully qualified image pinned to a SHA-256 digest.")?;
    if current.repository != next.repository || current.digest == next.digest {
        return Err("Choose a different digest from the same upstream image repository.");
    }
    let mut expected = yaml_documents(raw)?;
    let mut matches = expected.iter_mut().filter(|doc| {
        doc["apiVersion"].as_str() == Some("apps/v1")
            && doc["kind"].as_str() == Some("Deployment")
            && doc["metadata"]["name"].as_str() == Some(&target.deployment)
            && doc["metadata"]["namespace"].as_str() == Some(&target.namespace)
    });
    let Some(doc) = matches.next() else {
        return Err("Expected one committed Deployment with the traced name and namespace.");
    };
    if matches.next().is_some() {
        return Err("Expected one committed Deployment with the traced name and namespace.");
    }
    let containers = &doc["spec"]["template"]["spec"]["containers"];
    let mut containers = containers
        .as_vec()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, container)| container["name"].as_str() == Some(&target.container));
    let Some((index, container)) = containers.next() else {
        return Err("Expected one Deployment container with the traced name.");
    };
    if containers.next().is_some() {
        return Err("Expected one Deployment container with the traced name.");
    }
    let old = container["image"]
        .as_str()
        .ok_or("The committed container has no static image pin.")?
        .to_owned();
    if image_ref(&old, false).is_none_or(|image| {
        image.repository != current.repository || image.digest != current.digest
    }) || old != target.current
    {
        return Err(
            "The committed container image differs from the traced Deployment. Refresh inventory first.",
        );
    }
    doc["spec"]["template"]["spec"]["containers"][index]["image"] = Yaml::String(fixed.into());
    let mut offset = 0;
    let mut sites = Vec::new();
    for line in raw.split_inclusive('\n') {
        if let Some(position) = static_image_offset(line, &old) {
            sites.push(offset + position);
            if sites.len() > 16 {
                return Err("The committed file contains too many identical image declarations.");
            }
        }
        offset += line.len();
    }
    for start in sites {
        let mut edited = String::with_capacity(raw.len() + fixed.len());
        edited.push_str(&raw[..start]);
        edited.push_str(fixed);
        edited.push_str(&raw[start + old.len()..]);
        if yaml_documents(&edited).is_ok_and(|parsed| parsed == expected) {
            return Ok(edited);
        }
    }
    Err("The traced image declaration must be a static, single-line YAML scalar.")
}

fn static_image_offset(line: &str, old: &str) -> Option<usize> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let trimmed = trimmed
        .strip_prefix('-')
        .filter(|rest| rest.starts_with([' ', '\t']))
        .map_or(trimmed, |rest| rest.trim_start_matches([' ', '\t']));
    let value = trimmed
        .strip_prefix("image:")?
        .trim_start_matches([' ', '\t']);
    let (quote, value) = if value.starts_with(['"', '\'']) {
        (value.get(..1)?, value.get(1..)?)
    } else {
        ("", value)
    };
    let suffix = value.strip_prefix(old)?.strip_prefix(quote)?;
    let cleaned = suffix.trim_start_matches([' ', '\t']);
    (cleaned.trim_end_matches(['\r', '\n']).is_empty()
        || cleaned.starts_with('#') && cleaned.len() < suffix.len())
    .then_some(line.len() - value.len())
}

struct Candidate {
    target: Target,
    prior: Option<Proof>,
}

struct Assessment {
    patch: String,
    branch: Option<String>,
    artifact: Value,
    prior: Option<Proof>,
}

fn replacement_reference(target: &Target, fixed: &str) -> Option<String> {
    let current = image_ref(&target.current, false)?;
    let replacement = image_ref(fixed, true)?;
    if current.repository != replacement.repository || current.digest == replacement.digest {
        return None;
    }
    let reference = format!("{}@{}", replacement.repository, replacement.digest);
    crate::registry_scan::validate(&reference, &target.platform).ok()?;
    Some(reference)
}

fn assess(
    candidate: Candidate,
    fixed: &str,
    scan: impl FnOnce(&Target, &str, &str) -> Result<Value, &'static str>,
) -> Result<Assessment, &'static str> {
    let target = candidate.target;
    let patch = committed_patch(&target, fixed)?;
    let artifact = if let Some(proof) = &candidate.prior {
        proof.artifact.clone()
    } else {
        let reference = replacement_reference(&target, fixed)
            .ok_or("Choose a different digest from the same upstream image repository.")?;
        scan(&target, &reference, fixed)?
    };
    Ok(Assessment {
        patch,
        branch: committed_branch(&target),
        artifact,
        prior: candidate.prior,
    })
}

fn assessment_fields(data: &mut Value, assessment: Assessment) -> Value {
    let Assessment {
        patch,
        branch,
        artifact,
        prior,
    } = assessment;
    if let Some(branch) = branch {
        data["base_branch"] = json!(branch);
    }
    data["patch_sha256"] = json!(format!("{:x}", Sha256::digest(patch.as_bytes())));
    data["patch"] = json!(patch);
    data["candidate_image"] = artifact["image"].clone();
    data["image_verification"] = artifact;
    let advisory = &data["finding"]["advisory"];
    let image = &data["candidate_image"];
    let mut check = json!({"label":"Upstream image rescan","passed":true,"round":0,
        "image":image,"advisory":advisory,"log":"Observed the pinned upstream digest and platform with the selected advisory absent."});
    if let Some(proof) = prior {
        check["reused_from"] = json!(proof.change);
        check["evidence_id"] = json!(proof.check);
        check["log"] = json!(
            "Loaded the matching recorded upstream scan for this immutable digest and platform."
        );
    }
    check
}

#[derive(Debug, Eq, PartialEq)]
struct Proof {
    change: String,
    check: String,
    artifact: Value,
}

fn upstream_proof(db: &Connection, target: &Target, fixed: &str) -> Result<Option<Proof>, Error> {
    let advisory = text(&target.finding, "advisory");
    let ecosystem = text(&target.finding, "type");
    let package = text(&target.finding, "package");
    let mut statement = db.prepare("SELECT c.id, c.data, a.id, a.data FROM changes c
        JOIN audit a ON a.id=(SELECT check_row.id FROM audit check_row
            WHERE check_row.change_id=c.id AND check_row.kind='check'
              AND json_extract(check_row.data,'$.label')='Upstream image rescan'
            ORDER BY check_row.id DESC LIMIT 1)
        WHERE c.strategy='iac-image' AND c.status IN ('awaiting_approval','approved','monitoring','deployed')
          AND json_extract(c.data,'$.plan.fixed')=?1 AND json_extract(c.data,'$.plan.platform')=?2
          AND json_extract(c.data,'$.finding.advisory')=?3 AND json_extract(c.data,'$.finding.type')=?4
          AND json_extract(c.data,'$.finding.package')=?5 ORDER BY a.id DESC")?;
    let records = statement
        .query_map(
            params![fixed, target.platform, advisory, ecosystem, package],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?
        .map(|row| row.map_err(Into::into));
    proof_from_records(target, fixed, records)
}

type ScanProof = (String, String, String, String);

fn proof_from_records(
    target: &Target,
    fixed: &str,
    records: impl IntoIterator<Item = Result<ScanProof, Error>>,
) -> Result<Option<Proof>, Error> {
    let Some(current) = image_ref(&target.current, false) else {
        return Ok(None);
    };
    let Some(replacement) = image_ref(fixed, true) else {
        return Ok(None);
    };
    if current.repository != replacement.repository || current.digest == replacement.digest {
        return Ok(None);
    }
    let advisory = text(&target.finding, "advisory");
    let mut proof: Option<Proof> = None;
    for row in records {
        let (change, candidate, evidence, check) = row?;
        let candidate: Value = serde_json::from_str(&candidate)?;
        let check: Value = serde_json::from_str(&check)?;
        if check["passed"] != true {
            return Ok(None);
        }
        if !check["reused_from"].is_null() {
            continue;
        }
        let artifact = &candidate["image_verification"];
        let image = text(artifact, "image");
        let Some(image_ref) = image_ref(image, true) else {
            continue;
        };
        let Some(digests) = artifact["digests"].as_array() else {
            continue;
        };
        let valid_digests = matches!(digests.len(), 1 | 2)
            && (digests.len() == 1 || digests[0] != digests[1])
            && digests[0] == replacement.digest
            && digests.iter().all(|digest| {
                digest
                    .as_str()
                    .and_then(|digest| digest.strip_prefix("sha256:"))
                    .is_some_and(|digest| hex_id(digest, 64))
            })
            && digests.iter().any(|digest| digest == &image_ref.digest);
        if !valid_digests
            || artifact["tag"] != fixed
            || image_ref.repository != replacement.repository
            || candidate["candidate_image"] != image
            || !artifact["advisories"]
                .as_array()
                .is_some_and(|advisories| advisories.iter().any(|item| item == advisory))
            || !(check["image"] == image && check["advisory"] == advisory
                || check["log"] == format!("{image} · {advisory} absent"))
        {
            continue;
        }
        // Multiple successful records for one immutable manifest must agree on its platform digest.
        if let Some(previous) = &proof {
            if previous.artifact["image"] != artifact["image"]
                || previous.artifact["digests"] != artifact["digests"]
            {
                return Ok(None);
            }
            continue;
        }
        let artifact = json!({"image":image,"tag":fixed,"digests":digests,"advisories":[advisory]});
        proof = Some(Proof {
            change,
            check: evidence,
            artifact,
        });
    }
    Ok(proof)
}

pub fn replacements(db: &Connection, target: &Target) -> Result<Vec<String>, Error> {
    let mut statement = db.prepare("SELECT DISTINCT json_extract(data,'$.plan.fixed') AS image FROM changes
        WHERE strategy='iac-image' AND json_type(data,'$.plan.fixed')='text' AND json_extract(data,'$.plan.platform')=?1
          AND json_extract(data,'$.finding.type')=?2 AND json_extract(data,'$.finding.advisory')=?3
          AND json_extract(data,'$.finding.package')=?4 ORDER BY image")?;
    let mut rows = statement.query(params![
        target.platform,
        text(&target.finding, "type"),
        text(&target.finding, "advisory"),
        text(&target.finding, "package")
    ])?;
    let mut found = Vec::new();
    while found.len() < 50
        && let Some(row) = rows.next()?
    {
        let candidate: String = row.get(0)?;
        if upstream_proof(db, target, &candidate)?.is_some() {
            found.push(candidate);
        }
    }
    Ok(found)
}

fn preparation_data(target: &Target, fixed: &str, proof: Option<&Proof>) -> Value {
    json!({
        "native_iac_preparation":true,"editable":[],"demo":false,"repository":target.repository,"revision":target.revision,
        "source_url":target.source_url,"observed_image":target.observed_image,"finding":target.finding,
        "plan":{"context":target.context,"namespace":target.namespace,"deployment":target.deployment,"container":target.container,
            "file":target.file,"files":[target.file],"current":target.current,"fixed":fixed,"platform":target.platform},
        "upstream_proof":proof.map(|proof|json!({"change":proof.change,"check":proof.check,"artifact":proof.artifact})),
    })
}

pub fn enqueue(
    tx: &Transaction<'_>,
    finding: &str,
    fixed: &str,
    actor: &str,
) -> Result<Option<String>, Error> {
    let Some(target) = plan(tx, finding)? else {
        return Ok(None);
    };
    if replacement_reference(&target, fixed).is_none() {
        return Ok(None);
    }
    let proof = upstream_proof(tx, &target, fixed)?;
    let data = preparation_data(&target, fixed, proof.as_ref());
    let existing: Option<String> = tx.query_row("SELECT id FROM changes WHERE finding_id=?1 AND asset_id=?2
        AND strategy='iac-image' AND status IN ('queued','patching','verifying','awaiting_approval','approved','deployed')
        AND json_extract(data,'$.native_iac_preparation')=1 AND json_extract(data,'$.revision')=?3
        AND json_extract(data,'$.plan')=json_extract(?4,'$.plan')
        AND json_extract(data,'$.finding')=json_extract(?4,'$.finding') ORDER BY created_at DESC LIMIT 1",
        params![finding,target.repository_id,target.revision,data.to_string()], |row| row.get(0)).optional()?;
    if let Some(id) = existing {
        return Ok(Some(id));
    }
    let id = random::<12>()?;
    tx.execute(
        "INSERT INTO changes (id,asset_id,finding_id,status,created_at,strategy,data)
        VALUES (?1,?2,?3,'queued',strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),'iac-image',?4)",
        params![id, target.repository_id, finding, data.to_string()],
    )?;
    queue::enqueue(tx, "jobs", "prepare-iac-image", &json!({"id":id}), now()?)?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Static Deployment image pin queued.","actor":actor}),
    )?;
    Ok(Some(id))
}

fn snapshot(
    db: &Connection,
    finding: &str,
    fixed: &str,
    expected: &Value,
) -> Result<Option<Candidate>, Error> {
    let Some(target) = plan(db, finding)? else {
        return Ok(None);
    };
    let prior = if expected["upstream_proof"].is_null() {
        None
    } else {
        let Some(proof) = upstream_proof(db, &target, fixed)? else {
            return Ok(None);
        };
        Some(proof)
    };
    Ok(
        matches_preparation(&target, fixed, prior.as_ref(), expected)
            .then_some(Candidate { target, prior }),
    )
}

fn matches_preparation(
    target: &Target,
    fixed: &str,
    proof: Option<&Proof>,
    expected: &Value,
) -> bool {
    if replacement_reference(target, fixed).is_none() {
        return false;
    }
    let mut expected = expected.clone();
    if let Some(fields) = expected.as_object_mut() {
        fields.remove("retry_of");
    }
    preparation_data(target, fixed, proof) == expected
}

pub(crate) fn retry_data(
    db: &Connection,
    finding: &str,
    asset: &str,
    previous: &Value,
) -> Result<Option<Value>, Error> {
    let fixed = text(&previous["plan"], "fixed");
    let Some(candidate) = snapshot(db, finding, fixed, previous)? else {
        return Ok(None);
    };
    Ok((candidate.target.repository_id == asset)
        .then(|| preparation_data(&candidate.target, fixed, candidate.prior.as_ref())))
}

pub fn process(db: &mut Connection, job: &queue::ClaimedJob) -> Result<&'static str, Error> {
    let Some(id) = job.payload["id"].as_str().filter(|id| hex_id(id, 24)) else {
        return Ok(
            if job.fail(db, now()?, "Invalid infrastructure patch job.")? {
                "failed"
            } else {
                "lease_lost"
            },
        );
    };
    let start = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let candidate = start
        .query_row(
            "SELECT finding_id,status,data FROM changes WHERE id=?1 AND strategy='iac-image'
        AND json_extract(data,'$.native_iac_preparation')=1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((finding, status, stored)) = candidate else {
        let completed = job.complete(&start, now()?)?;
        start.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    };
    if !matches!(status.as_str(), "queued" | "patching" | "verifying") {
        let completed = job.complete(&start, now()?)?;
        start.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    }
    if !job.renew(&start, now()?, 3600)? {
        return Ok("lease_lost");
    }
    if status == "queued" {
        transition(
            &start,
            id,
            "patching",
            "Checking the committed Deployment and the pinned upstream image.",
        )?;
    }
    let mut data: Value = serde_json::from_str(&stored)?;
    let fixed = text(&data["plan"], "fixed").to_owned();
    let candidate = snapshot(&start, &finding, &fixed, &data)?;
    start.commit()?;
    let output = candidate
        .ok_or(
            "The deployment trace or upstream scan evidence changed. Refresh inventory and retry.",
        )
        .and_then(|candidate| {
            assess(candidate, &fixed, |target, reference, pin| {
                crate::registry_scan::assess_upstream(
                    db,
                    reference,
                    pin,
                    &target.platform,
                    &target.finding,
                )
            })
        });
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unchanged: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM changes WHERE id=?1 AND status IN ('patching','verifying') AND data=?2)",
        params![id,stored], |row|row.get(0))?;
    if !unchanged {
        let completed = job.complete(&tx, now()?)?;
        tx.commit()?;
        return Ok(if completed {
            "superseded"
        } else {
            "lease_lost"
        });
    }
    match output {
        Ok(assessment) if snapshot(&tx, &finding, &fixed, &data)?.is_some() => {
            if !job.complete(&tx, now()?)? {
                return Ok("lease_lost");
            }
            transition(
                &tx,
                id,
                "verifying",
                "The committed Deployment changes only the traced container image pin.",
            )?;
            let check = assessment_fields(&mut data, assessment);
            tx.execute(
                "UPDATE changes SET data=?2 WHERE id=?1",
                params![id, data.to_string()],
            )?;
            event(
                &tx,
                id,
                "check",
                json!({"label":"Committed Deployment image pin","passed":true,"round":0}),
            )?;
            event(&tx, id, "check", check)?;
            transition(
                &tx,
                id,
                "awaiting_approval",
                "Committed image pin and upstream scan verified. Review the infrastructure patch.",
            )?;
            tx.commit()?;
            Ok("completed")
        }
        result => {
            let reason = result.err().unwrap_or("The deployment trace or upstream scan evidence changed. Refresh inventory and retry.");
            if !job.fail(&tx, now()?, reason)? {
                return Ok("lease_lost");
            }
            transition(&tx, id, "failed", reason)?;
            tx.commit()?;
            Ok("failed")
        }
    }
}

pub(crate) fn independent_target(
    db: &Connection,
    finding: &str,
    asset: &str,
    data: &Value,
) -> Result<Option<Target>, Error> {
    Ok(plan(db, finding)?.filter(|target| matches_independent_trace(target, asset, data)))
}

pub(crate) fn independent_scan(
    db: &Connection,
    target: &Target,
    data: &Value,
) -> Result<(), &'static str> {
    rescan_candidate(target, data, |target, reference, fixed| {
        crate::registry_scan::assess_upstream(
            db,
            reference,
            fixed,
            &target.platform,
            &target.finding,
        )
    })
}

fn matches_independent_trace(target: &Target, asset: &str, data: &Value) -> bool {
    let fixed = text(&data["plan"], "fixed");
    if target.repository_id != asset || replacement_reference(target, fixed).is_none() {
        return false;
    }
    let expected = preparation_data(target, fixed, None);
    [
        "native_iac_preparation",
        "repository",
        "revision",
        "source_url",
        "observed_image",
        "finding",
        "plan",
    ]
    .iter()
    .all(|key| data[key] == expected[key])
}

pub(crate) fn reconstruct_candidate(target: &Target, data: &Value) -> Result<(), &'static str> {
    let fixed = text(&data["plan"], "fixed");
    let patch = committed_patch(target, fixed)?;
    if data["patch"] != patch
        || data["patch_sha256"] != format!("{:x}", Sha256::digest(patch.as_bytes()))
    {
        return Err("The reconstructed manifest patch does not match the recorded candidate.");
    }
    Ok(())
}

fn rescan_candidate(
    target: &Target,
    data: &Value,
    scan: impl FnOnce(&Target, &str, &str) -> Result<Value, &'static str>,
) -> Result<(), &'static str> {
    let fixed = text(&data["plan"], "fixed");
    let reference = replacement_reference(target, fixed)
        .ok_or("Choose a different digest from the same upstream image repository.")?;
    let artifact = scan(target, &reference, fixed)?;
    if artifact != data["image_verification"] || artifact["image"] != data["candidate_image"] {
        return Err(
            "The independently scanned upstream digest and platform do not match the patch evidence.",
        );
    }
    Ok(())
}

fn committed_patch(target: &Target, fixed: &str) -> Result<String, &'static str> {
    let raw = committed_manifest(
        Path::new(&target.repository),
        &target.revision,
        &target.file,
    )?;
    let edited = edit_manifest(&raw, target, fixed)?;
    crate::committed::single_line_patch(&target.file, &raw, &edited)
}

fn committed_branch(target: &Target) -> Option<String> {
    if target.source_url.is_empty() {
        return None;
    }
    let path = Path::new(&target.repository);
    let branch =
        String::from_utf8(git_bytes(path, &["symbolic-ref", "--quiet", "HEAD"], 256).ok()?).ok()?;
    let branch = branch
        .trim_end()
        .strip_prefix("refs/heads/")
        .filter(|branch| crate::remote_git::valid_base(branch))?;
    let revision =
        String::from_utf8(git_bytes(path, &["rev-parse", "--verify", "HEAD^{commit}"], 256).ok()?)
            .ok()?;
    (revision.trim_end() == target.revision).then(|| branch.to_owned())
}

pub(crate) fn committed_manifest(
    repo: &Path,
    revision: &str,
    file: &str,
) -> Result<String, &'static str> {
    if !valid_path(file) {
        return Err("Supply a committed YAML file.");
    }
    crate::committed::text(repo, revision, file)
}

fn now() -> Result<i64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

fn random<const N: usize>() -> Result<String, Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    let mut encoded = String::with_capacity(N * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}")?;
    }
    Ok(encoded)
}

fn transition(db: &Connection, id: &str, to: &str, note: &str) -> Result<(), Error> {
    db.execute("UPDATE changes SET status=?2 WHERE id=?1", params![id, to])?;
    event(db, id, "transition", json!({"to":to,"note":note}))
}

fn event(db: &Connection, id: &str, kind: &str, data: Value) -> Result<(), Error> {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros();
    let audit_id = format!("{timestamp:020}-{}", random::<6>()?);
    db.execute(
        "INSERT INTO audit (id,change_id,kind,created_at,data)
        VALUES (?1,?2,?3,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),?4)",
        params![audit_id, id, kind, data.to_string()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Write,
        process::{Command, Stdio},
    };

    use super::*;

    fn reference(digit: &str) -> String {
        format!(
            "harbor.example.test/patchrocket/image@sha256:{}",
            digit.repeat(64)
        )
    }

    fn manifest(current: &str) -> String {
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n  namespace: production\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: \"{current}\" # preserve the pin comment\n        - name: other\n          image: \"{current}\" # leave the sidecar alone\n"
        )
    }

    fn git(repo: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn fixture() -> (tempfile::TempDir, Connection, String, String) {
        let repo = tempfile::tempdir().unwrap();
        git(repo.path(), &["init", "--template="]);
        let current = reference("a");
        let replacement = reference("b");
        let raw = manifest(&current);
        fs::create_dir(repo.path().join("manifests")).unwrap();
        fs::write(repo.path().join("manifests/app.yaml"), raw).unwrap();
        git(repo.path(), &["add", "--", "manifests/app.yaml"]);
        git(
            repo.path(),
            &[
                "-c",
                "user.name=PatchRocket Tests",
                "-c",
                "user.email=tests@example.test",
                "commit",
                "-m",
                "Record static Deployment",
            ],
        );
        let revision = git(repo.path(), &["rev-parse", "HEAD"]);
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(queue::SCHEMA).unwrap();
        let data = json!({"role":"infrastructure","infra_context":"cluster","revision":revision.trim(),"path":repo.path(),
            "infra_report":{"resources":[{"observed":"workload","kind":"Deployment","name":"app","namespace":"production","path":"manifests/app.yaml"}]}});
        for (id, kind, name, data) in [
            ("repo", "repository", "Tracked repo", data),
            ("workload", "workload", "app", json!({})),
            ("pod", "pod", "pod", json!({})),
            (
                "container",
                "container",
                "app",
                json!({"running":true,"reference":current,"scope":"cluster/production"}),
            ),
            (
                "image",
                "image",
                "affected image",
                json!({"digest":current,"platform":"linux/amd64"}),
            ),
        ] {
            db.execute(
                "INSERT INTO assets VALUES (?1,?2,?3,'2026-01-01',?4)",
                params![id, kind, name, data.to_string()],
            )
            .unwrap();
        }
        for (source, target, kind) in [
            ("container", "image", "RUNS"),
            ("pod", "container", "HOSTS"),
            ("workload", "pod", "HOSTS"),
            ("workload", "repo", "DEPLOYED_FROM"),
        ] {
            db.execute(
                "INSERT INTO asset_links VALUES (?1,?2,?3,'2026-01-01','fixture')",
                params![source, target, kind],
            )
            .unwrap();
        }
        let finding = json!({"advisory":"CVE-fixture","type":"alpine","package":"example"});
        db.execute(
            "INSERT INTO findings VALUES ('finding','image','Trivy','2026-01-01',1,?1)",
            [finding.to_string()],
        )
        .unwrap();
        let digest = replacement.split_once('@').unwrap().1;
        let evidence = json!({"plan":{"fixed":replacement,"platform":"linux/amd64"},"candidate_image":replacement,
            "image_verification":{"image":replacement,"tag":replacement,"advisories":["CVE-fixture"],"digests":[digest]},
            "finding":finding});
        db.execute("INSERT INTO changes VALUES ('proven','repo','old-finding','approved','2026-01-01','iac-image',?1)",[evidence.to_string()]).unwrap();
        let audit = json!({"label":"Upstream image rescan","passed":true,"round":0,"log":format!("{replacement} · CVE-fixture absent")});
        db.execute(
            "INSERT INTO audit VALUES ('trace','proven','2026-01-02','check',?1)",
            [audit.to_string()],
        )
        .unwrap();
        (repo, db, current, replacement)
    }

    #[test]
    fn exact_single_line_edit_preserves_other_documents_and_sidecars() {
        let (_repo, db, current, replacement) = fixture();
        let target = plan(&db, "finding").unwrap().unwrap();
        let before = format!(
            "{}---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: irrelevant\n",
            manifest(&current)
        );
        let edited = edit_manifest(&before, &target, &replacement).unwrap();
        assert_eq!(edited, before.replacen(&current, &replacement, 1));
        assert!(
            edit_manifest(
                &before.replace("namespace: production", "namespace: elsewhere"),
                &target,
                &replacement
            )
            .is_err()
        );
        assert!(
            edit_manifest(
                &before.replace("image: \"", "image: &pin \""),
                &target,
                &replacement
            )
            .is_err()
        );
        assert!(
            edit_manifest(
                &format!("{before}---\n{}", manifest(&current)),
                &target,
                &replacement
            )
            .is_err()
        );
        assert!(
            edit_manifest(
                &before,
                &target,
                &replacement.replace("harbor.example.test", "other.example.test")
            )
            .is_err()
        );
    }

    #[test]
    fn retries_static_preparation_with_the_exact_recorded_proof() {
        let (_repo, mut db, _, replacement) = fixture();
        let tx = db.transaction().unwrap();
        let failed = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        tx.execute("DELETE FROM rust_jobs", []).unwrap();
        tx.execute("UPDATE changes SET status='failed' WHERE id=?1", [&failed])
            .unwrap();
        let next = crate::retry::enqueue(&tx, &failed, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, "prepare-iac-image");
        assert_eq!(process(&mut db, &job).unwrap(), "completed");
        let (status, previous): (String, String) = db
            .query_row(
                "SELECT status,json_extract(data,'$.retry_of') FROM changes WHERE id=?1",
                [&next],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((status, previous), ("awaiting_approval".to_owned(), failed));
    }

    #[test]
    fn queues_new_pinned_image_without_a_prior_assessment() {
        let (_repo, mut db, _, _) = fixture();
        let replacement = reference("c");
        let tx = db.transaction().unwrap();
        let id = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        let stored: String = tx
            .query_row("SELECT data FROM changes WHERE id=?1", [&id], |row| {
                row.get(0)
            })
            .unwrap();
        let stored: Value = serde_json::from_str(&stored).unwrap();
        assert!(stored["upstream_proof"].is_null());
        let candidate = snapshot(&tx, "finding", &replacement, &stored)
            .unwrap()
            .unwrap();
        let assessed = assess(candidate, &replacement, |target, reference, fixed| {
            assert_eq!(target.platform, "linux/amd64");
            assert_eq!(reference, replacement);
            assert_eq!(fixed, replacement);
            Err("The pinned upstream image still reports the selected advisory.")
        });
        assert!(assessed.is_err());
    }

    #[test]
    fn reuses_verified_upstream_evidence_for_the_matching_pin() {
        let (repo, mut db, _, replacement) = fixture();
        let target = plan(&db, "finding").unwrap().unwrap();
        assert_eq!(
            replacements(&db, &target).unwrap(),
            std::slice::from_ref(&replacement)
        );
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert!(
            enqueue(
                &tx,
                "finding",
                &reference("c").replace("/patchrocket/image", "/other/image"),
                "operator"
            )
            .unwrap()
            .is_none()
        );
        let id = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        assert_eq!(
            enqueue(&tx, "finding", &replacement, "operator").unwrap(),
            Some(id.clone())
        );
        tx.commit().unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(job.kind, "prepare-iac-image");
        assert_eq!(process(&mut db, &job).unwrap(), "completed");
        let (status, raw) = db
            .query_row(
                "SELECT status,data FROM changes WHERE id=?1",
                [&id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(status, "awaiting_approval");
        let data: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(data["candidate_image"], replacement);
        assert!(data["deployed_at"].is_null());
        let patch = data["patch"].as_str().unwrap();
        let mut apply = Command::new("git")
            .current_dir(repo.path())
            .args(["apply", "--check", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        apply
            .stdin
            .take()
            .unwrap()
            .write_all(patch.as_bytes())
            .unwrap();
        assert!(apply.wait().unwrap().success());
        let reused: String = db
            .query_row(
                "SELECT json_extract(data,'$.reused_from') FROM audit WHERE change_id=?1
            AND json_extract(data,'$.label')='Upstream image rescan'",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reused, "proven");
    }

    #[test]
    fn late_inventory_or_proof_changes_fail_instead_of_approving_stale_evidence() {
        let (_repo, mut db, _, replacement) = fixture();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let id = enqueue(&tx, "finding", &replacement, "operator")
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        db.execute(
            "UPDATE audit SET data=json_set(data,'$.passed',json('false')) WHERE id='trace'",
            [],
        )
        .unwrap();
        let job = queue::claim(&mut db, "jobs", now().unwrap(), 60)
            .unwrap()
            .unwrap();
        assert_eq!(process(&mut db, &job).unwrap(), "failed");
        let state: String = db
            .query_row("SELECT status FROM changes WHERE id=?1", [&id], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(state, "failed");
        assert!(
            replacements(&db, &plan(&db, "finding").unwrap().unwrap())
                .unwrap()
                .is_empty()
        );
    }
}
