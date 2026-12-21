pub(crate) mod guidance;
mod suggestions;
use rusqlite::{Connection, OptionalExtension, types::Type};
use serde_json::{Value, json};

pub(crate) mod postgres;

// Historical PHP trackers saved the observed checks. A terminal status alone
// cannot establish their evidence chain.
macro_rules! complete_evidence {
    () => {
        r#"EXISTS (
    WITH evidence AS (
        SELECT json_extract(r.data, '$.result.checks."Bitbucket merge".detail') AS merge,
            json_extract(r.data, '$.result.checks."Bitbucket merge".url') AS pull_request,
            json_extract(r.data, '$.result.checks."Pinned source commit".detail') AS pinned_source,
            json_extract(r.data, '$.result.checks."Jenkins build".detail') AS build,
            json_extract(r.data, '$.result.checks."Jenkins build".url') AS build_url,
            json_extract(r.data, '$.result.checks."Harbor image and rescan".detail') AS scan_image,
            json_extract(r.data, '$.result.checks."Infrastructure pin".detail') AS infra_pin,
            json_extract(r.data, '$.result.checks."Argo CD sync".detail') AS argo_sync,
            json_extract(r.data, '$.result.artifact.image') AS artifact_image,
            json_extract(r.data, '$.result.artifact.tag') AS artifact_tag,
            json_extract(c.data, '$.source_url') AS source,
            json_extract(c.data, '$.observed_image') AS observed_image,
            rtrim(json_extract(r.data, '$.settings.jenkins_job'), '/') AS job,
            json_extract(r.data, '$.settings.infra_file') AS infra_file,
            json_extract(r.data, '$.settings.application') AS application,
            (SELECT json_extract(a.data, '$.url') FROM audit a WHERE a.change_id = c.id
                AND a.kind = 'export' ORDER BY a.id DESC LIMIT 1) AS recorded_export
    ), identifiers AS (
        SELECT *, substr(source, 23, length(source) - 26) AS repository,
            substr(observed_image, 1, instr(observed_image, '@') - 1) AS image_repo,
            substr(artifact_image, instr(artifact_image, '@') + 1) AS digest,
            substr(build, 2, length(build) - 11) AS build_number,
            substr(infra_pin, length(infra_file) + 5) AS infra_revision,
            COALESCE(substr(pinned_source, 1, 40), merge) AS revision
        FROM evidence
    ), identity_keys AS (
        SELECT *, 'https://bitbucket.org/' || repository || '/pull-requests/' AS pull_prefix
        FROM identifiers
    )
    SELECT 1 FROM identity_keys WHERE
        c.strategy NOT IN ('iac-image', 'standalone-binary') AND c.status = 'approved'
        AND json_type(c.data, '$.image_verification.advisories') = 'array'
        AND json_array_length(c.data, '$.image_verification.advisories') > 0
        AND length(json_extract(c.data, '$.finding.package')) > 0
        AND length(json_extract(c.data, '$.finding.type')) > 0
        AND json_extract(r.data, '$.result.stage') = 'Argo CD and Kubernetes'
        AND unixepoch(json_extract(r.data, '$.result.checked_at')) IS NOT NULL
        AND lower(substr(source, 1, 22)) = 'https://bitbucket.org/'
        AND lower(substr(source, -4)) = '.git'
        AND instr(repository, '/') > 1 AND substr(repository, -1) <> '/'
        AND length(repository) - length(replace(repository, '/', '')) = 1
        AND repository NOT GLOB '*[^a-zA-Z0-9._/-]*'
        AND pull_request = recorded_export
        AND substr(pull_request, 1, length(pull_prefix)) = pull_prefix
        AND length(substr(pull_request, length(pull_prefix) + 1)) BETWEEN 1 AND 9
        AND substr(pull_request, length(pull_prefix) + 1, 1) BETWEEN '1' AND '9'
        AND substr(pull_request, length(pull_prefix) + 1) NOT GLOB '*[^0-9]*'
        AND length(merge) = 40 AND merge NOT GLOB '*[^0-9a-f]*'
        AND length(revision) = 40 AND revision NOT GLOB '*[^0-9a-f]*'
        AND (pinned_source IS NULL OR (revision <> merge AND pinned_source = revision || ' descends from the merge commit'))
        AND length(job) > 0 AND build_number <> '' AND build_number NOT GLOB '*[^0-9]*'
        AND substr(build_number, 1, 1) BETWEEN '1' AND '9'
        AND build = '#' || build_number || ' succeeded' AND build_url = job || '/' || build_number || '/'
        AND instr(image_repo, '/') > 1 AND image_repo NOT GLOB '*[^a-z0-9.:_/-]*'
        AND artifact_tag = image_repo || ':' || revision
        AND artifact_image = image_repo || '@' || digest
        AND scan_image = artifact_image
        AND json_type(r.data, '$.result.artifact.digests') = 'array'
        AND json_array_length(r.data, '$.result.artifact.digests') BETWEEN 1 AND 2
        AND EXISTS (SELECT 1 FROM json_each(r.data, '$.result.artifact.digests') WHERE value = digest)
        AND NOT EXISTS (SELECT 1 FROM json_each(r.data, '$.result.artifact.digests')
                WHERE type <> 'text' OR length(value) <> 71 OR substr(value, 1, 7) <> 'sha256:'
                    OR substr(value, 8) GLOB '*[^0-9a-f]*')
        AND length(infra_file) > 0 AND infra_pin = infra_file || ' at ' || infra_revision
        AND length(infra_revision) IN (40, 64) AND infra_revision NOT GLOB '*[^0-9a-f]*'
        AND length(application) > 0 AND argo_sync = application || ' is synced and healthy'
        AND length(json_extract(r.data, '$.result.argo_application_namespace')) > 0
        AND length(json_extract(r.data, '$.settings.namespace')) > 0
        AND length(json_extract(r.data, '$.settings.deployment')) > 0
        AND length(json_extract(r.data, '$.settings.container')) > 0
        AND NOT EXISTS (
            SELECT 1 FROM json_each(r.data, '$.result.checks') AS evidence_check
            WHERE evidence_check.key IN ('Bitbucket merge', 'Pinned source commit', 'Jenkins build',
                'Harbor image and rescan', 'Infrastructure pin', 'Argo CD sync')
              AND CASE WHEN evidence_check.type = 'object'
                THEN json_type(evidence_check.value, '$.passed') <> 'true' ELSE TRUE END
        )
        AND json_type(r.data, '$.result.checks."Kubernetes rollout".passed') = 'true'
        AND json_type(r.data, '$.result.checks."Kubernetes rollout".expected') = 'integer'
        AND json_extract(r.data, '$.result.checks."Kubernetes rollout".expected') > 0
        AND json_type(r.data, '$.result.checks."Kubernetes rollout".ready') = 'integer'
        AND json_extract(r.data, '$.result.checks."Kubernetes rollout".ready') =
            json_extract(r.data, '$.result.checks."Kubernetes rollout".expected')
        AND json_type(r.data, '$.result.checks."Kubernetes rollout".unexpected') = 'integer'
        AND json_extract(r.data, '$.result.checks."Kubernetes rollout".unexpected') = 0
        AND json_type(r.data, '$.result.checks."Kubernetes rollout".issues') = 'array'
        AND json_array_length(r.data, '$.result.checks."Kubernetes rollout".issues') = 0
)"#
    };
}

/// SQLite projection for queries joining changes c and release_tracking r.
pub const DISPLAY_STATUS: &str = concat!(
    "CASE WHEN c.strategy='standalone-binary' AND c.status='approved' AND json_extract(c.data, '$.plan.profile.delivery')='bundle' THEN 'bundle_approved'
          WHEN c.strategy = 'standalone-binary' AND c.status IN ('approved', 'deployed') THEN 'binary_' || c.status
          WHEN c.status = 'approved' AND json_extract(r.data, '$.result.status') = 'verified' AND ",
    complete_evidence!(),
    " THEN 'release_verified' ELSE c.status END"
);

/// Terminal status is only presented as verified when the recorded evidence agrees.
pub const TRACKER_STATUS: &str = concat!(
    "CASE WHEN json_extract(r.data, '$.result.status') = 'verified' AND NOT ",
    complete_evidence!(),
    " THEN 'blocked' ELSE json_extract(r.data, '$.result.status') END"
);

pub const INCOMPLETE_NOTE: &str =
    "The stored release record does not contain matching evidence for every verification stage.";

const CHECKS: &[&str] = &[
    "Bitbucket merge",
    "Pinned source commit",
    "Jenkins build",
    "Harbor image and rescan",
    "Infrastructure pin",
    "Argo CD sync",
    "Kubernetes rollout",
];

/// Read an existing release snapshot without collecting any new external evidence.
pub fn get(db: &Connection, id: &str) -> rusqlite::Result<Option<Value>> {
    use crate::release_poll::{NATIVE, POLLABLE};
    let active = format!("({POLLABLE} AND {NATIVE})");
    let candidate = db.query_row(&format!("SELECT r.data, {TRACKER_STATUS},
        CASE WHEN {active} THEN r.next_at ELSE 0 END, CASE WHEN {active} THEN r.lease_until ELSE 0 END, unixepoch(),
        CASE WHEN {active} AND r.next_at > 0 THEN strftime('%Y-%m-%dT%H:%M:%S+00:00', r.next_at, 'unixepoch') END,
        json_extract(c.data, '$.source_url'),
        (SELECT json_extract(a.data, '$.url') FROM audit a WHERE a.change_id = c.id AND a.kind = 'export' ORDER BY a.id DESC LIMIT 1)
        FROM release_tracking r JOIN changes c ON c.id = r.id WHERE r.id = ?1"), [id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?,
            row.get::<_, i64>(2)?,row.get::<_, i64>(3)?, row.get::<_, i64>(4)?,
            row.get::<_, Option<String>>(5)?, row.get::<_, Option<String>>(6)?, row.get::<_, Option<String>>(7)?))
    }).optional()?;
    snapshot(candidate)
}

type Snapshot = (
    String,
    Option<String>,
    i64,
    i64,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn snapshot(candidate: Option<Snapshot>) -> rusqlite::Result<Option<Value>> {
    let Some((raw, status, next, lease, now, next_date, source, export)) = candidate else {
        return Ok(None);
    };
    let data: Value = serde_json::from_str(&raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error))
    })?;
    let result = &data["result"];
    let mismatched = result["status"] == "verified" && status.as_deref() != Some("verified");
    let checks = CHECKS
        .iter()
        .filter_map(|&label| {
            let evidence = result["checks"].get(label)?.as_object()?;
            let detail = evidence.get("detail").and_then(Value::as_str);
            let passed = evidence.get("passed").and_then(Value::as_bool);
            let url = evidence
                .get("url")
                .and_then(Value::as_str)
                .and_then(web_url);
            let issues = evidence
                .get("issues")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let mut item = json!({"label":label,"url":url,"issues":issues});
            if let Some(detail) = detail {
                item["detail"] = json!(detail);
            }
            if let Some(passed) = passed {
                item["passed"] = json!(passed);
            }
            if let Some(revisions) = evidence
                .get("argo_source_revisions")
                .and_then(Value::as_array)
            {
                item["argo_source_revisions"] = json!(revisions);
            }
            Some(item)
        })
        .collect::<Vec<_>>();
    let note = if mismatched {
        Some(INCOMPLETE_NOTE)
    } else {
        result["note"].as_str()
    };
    let tracking = json!({
        "status":status,"note":note,"stage":result["stage"].as_str(),"checked_at":result["checked_at"].as_str(),
        "next_at":next_date,"due":next > 0 && next <= now,"checking":lease > now,"checks":checks,"invalid_terminal":mismatched,
        "poll_hold": data["poll_hold"].as_str()
    });
    let publication = source
        .as_deref()
        .zip(export.as_deref())
        .and_then(|(source, export)| bitbucket_publication(source, export));
    let mut release = json!({"url":publication.map(|(url,_)|url),"tracking":tracking});
    if let Some((_, number)) = publication {
        release["number"] = json!(number);
    }
    Ok(Some(release))
}

fn bitbucket_publication<'a>(source: &str, export: &'a str) -> Option<(&'a str, u32)> {
    let (scheme, path) = source.split_once("://")?;
    let (host, repository) = path.split_once('/')?;
    if !scheme.eq_ignore_ascii_case("https") || !host.eq_ignore_ascii_case("bitbucket.org") {
        return None;
    }
    let base = repository.get(..repository.len().checked_sub(4)?)?;
    if !repository.get(base.len()..)?.eq_ignore_ascii_case(".git") {
        return None;
    }
    let (team, repo) = base.split_once('/')?;
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    };
    if !valid_segment(team) || !valid_segment(repo) {
        return None;
    }
    let expected = format!("https://bitbucket.org/{base}/pull-requests/");
    let number = export.strip_prefix(&expected)?;
    if number.is_empty()
        || number.len() > 9
        || number.starts_with('0')
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((export, number.parse().ok()?))
}

fn web_url(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    (matches!(scheme, "http" | "https")
        && !host.is_empty()
        && !host.contains('@')
        && !url
            .bytes()
            .any(|byte| byte <= b' ' || matches!(byte, 127 | b'\\')))
    .then_some(url)
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::*;

    fn fixture() -> (Connection, Value) {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let pr = "https://bitbucket.org/team/source/pull-requests/8";
        let repository = "harbor.example.test/team/image";
        let merge = "a".repeat(40);
        let revision = "b".repeat(40);
        let manifest = format!("sha256:{}", "c".repeat(64));
        let platform_digest = format!("sha256:{}", "d".repeat(64));
        let tracked_image = format!("{repository}@{platform_digest}");
        let image_tag = format!("{repository}:{revision}");
        let change = json!({
            "source_url":"https://bitbucket.org/team/source.git",
            "image_verification":{"advisories":["CVE-fixture"]},
            "finding":{"package":"fixture","type":"alpine"},
            "observed_image":format!("{repository}@sha256:{}","e".repeat(64)),
        });
        db.execute("INSERT INTO changes VALUES ('change','asset','finding','approved','2026-01-01','docker-base',?1)", [change.to_string()]).unwrap();
        db.execute(
            "INSERT INTO audit VALUES ('export','change','2026-01-02','export',?1)",
            [json!({"url":pr}).to_string()],
        )
        .unwrap();
        let tracker = json!({
            "settings":{"jenkins_job":"https://jenkins.example.test/job/candidate","infra_file":"deployment.yaml",
                "application":"application","namespace":"workloads","deployment":"deployment","container":"container",
                "jenkins_credential":"test:do-not-expose"},
            "result":{"status":"verified","stage":"Argo CD and Kubernetes","checked_at":"2026-01-03T00:00:00+00:00",
                "argo_application_namespace":"argocd","note":"Verified the release running in every ready replica.",
                "artifact":{"image":tracked_image,"tag":image_tag,"digests":[manifest,platform_digest]},
                "checks":{
                    "Bitbucket merge":{"detail":merge,"url":pr},
                    "Pinned source commit":{"detail":format!("{revision} descends from the merge commit")},
                    "Jenkins build":{"detail":"#108 succeeded","url":"https://jenkins.example.test/job/candidate/108/"},
                    "Harbor image and rescan":{"detail":tracked_image},
                    "Infrastructure pin":{"detail":format!("deployment.yaml at {}","e".repeat(40))},
                    "Argo CD sync":{"detail":"application is synced and healthy"},
                    "Kubernetes rollout":{"detail":"2 of 2 replicas ready on the Harbor digest","passed":true,
                        "expected":2,"ready":2,"unexpected":0,"issues":[]}
            }}
        });
        db.execute(
            "INSERT INTO release_tracking VALUES ('change',0,0,?1)",
            [tracker.to_string()],
        )
        .unwrap();
        (db, tracker)
    }

    fn statuses(db: &Connection) -> (String, String) {
        db.query_row(&format!("SELECT {DISPLAY_STATUS}, {TRACKER_STATUS} FROM release_tracking r JOIN changes c ON c.id = r.id"),
            [], |row| Ok((row.get(0)?,row.get(1)?))).unwrap()
    }

    #[test]
    fn recognized_legacy_chain_projects_verified_without_accessing_integrations() {
        let (db, _) = fixture();
        assert_eq!(
            statuses(&db),
            ("release_verified".into(), "verified".into())
        );
        let report = get(&db, "change").unwrap().unwrap();
        assert_eq!(report["number"], 8);
        assert_eq!(report["tracking"]["checks"].as_array().unwrap().len(), 7);
        assert_eq!(
            report["tracking"]["checks"][6]["label"],
            "Kubernetes rollout"
        );
        assert!(!report.to_string().contains("do-not-expose"));
    }

    #[test]
    fn unpinned_builds_require_the_exact_merge_commit_tag() {
        let (db, mut tracker) = fixture();
        let checks = tracker["result"]["checks"].as_object_mut().unwrap();
        checks.remove("Pinned source commit");
        let merge = checks["Bitbucket merge"]["detail"].as_str().unwrap();
        tracker["result"]["artifact"]["tag"] =
            json!(format!("harbor.example.test/team/image:{merge}"));
        db.execute(
            "UPDATE release_tracking SET data = ?1",
            [tracker.to_string()],
        )
        .unwrap();
        assert_eq!(
            statuses(&db),
            ("release_verified".into(), "verified".into())
        );
    }

    #[test]
    fn never_promotes_a_status_without_every_recorded_gate() {
        let (db, tracker) = fixture();
        for label in CHECKS
            .iter()
            .filter(|label| **label != "Pinned source commit")
        {
            let mut changed = tracker.clone();
            changed["result"]["checks"]
                .as_object_mut()
                .unwrap()
                .remove(*label);
            db.execute(
                "UPDATE release_tracking SET data = ?1",
                [changed.to_string()],
            )
            .unwrap();
            assert_eq!(
                statuses(&db),
                ("approved".into(), "blocked".into()),
                "{label}"
            );
        }
        let report = get(&db, "change").unwrap().unwrap();
        assert_eq!(report["tracking"]["note"], INCOMPLETE_NOTE);
        let stored: String = db
            .query_row(
                "SELECT json_extract(data, '$.result.status') FROM release_tracking",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, "verified");
    }

    #[test]
    fn inconsistent_digests_replica_counts_and_pull_requests_fail_closed() {
        let (db, tracker) = fixture();
        let mut wrong_registry = tracker.clone();
        wrong_registry["result"]["artifact"]["tag"] =
            json!("harbor.example.test/team/image:latest");
        let mut stale_build = tracker.clone();
        stale_build["result"]["checks"]["Jenkins build"]["url"] =
            json!("https://jenkins.example.test/job/candidate/107/");
        let mut wrong_rollout = tracker.clone();
        wrong_rollout["result"]["checks"]["Kubernetes rollout"]["ready"] = json!(1);
        let mut zero_rollout = tracker.clone();
        zero_rollout["result"]["checks"]["Kubernetes rollout"]["ready"] = json!(0);
        zero_rollout["result"]["checks"]["Kubernetes rollout"]["expected"] = json!(0);
        for changed in [wrong_registry, stale_build, wrong_rollout, zero_rollout] {
            db.execute(
                "UPDATE release_tracking SET data = ?1",
                [changed.to_string()],
            )
            .unwrap();
            assert_eq!(statuses(&db), ("approved".into(), "blocked".into()));
        }
        db.execute(
            "UPDATE release_tracking SET data = ?1",
            [tracker.to_string()],
        )
        .unwrap();
        db.execute(
            "UPDATE audit SET data = ?1 WHERE kind = 'export'",
            params![json!({"url":"https://bitbucket.org/team/other/pull-requests/8"}).to_string()],
        )
        .unwrap();
        assert_eq!(statuses(&db), ("approved".into(), "blocked".into()));
        assert!(get(&db, "change").unwrap().unwrap()["url"].is_null());
    }
}
