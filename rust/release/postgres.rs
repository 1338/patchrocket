use crate::database::read::{Connection, Result};
use serde_json::Value;

macro_rules! complete_evidence {
    () => {
        r#"EXISTS (
        WITH raw AS (
            SELECT CAST(r.data AS jsonb) AS tracker, CAST(c.data AS jsonb) AS change
        ), evidence AS (
            SELECT tracker->'settings' AS settings, tracker->'result' AS result, change,
                   tracker#>'{result,checks}' AS checks, tracker#>'{result,artifact}' AS artifact,
                   change->>'source_url' AS source, split_part(change->>'observed_image','@',1) AS image_repo,
                   (SELECT CAST(a.data AS jsonb)->>'url' FROM audit a WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1) AS published
            FROM raw
        ), keys AS (
            SELECT *, checks#>>'{Bitbucket merge,detail}' AS merge_commit,
                checks#>>'{Pinned source commit,detail}' AS pinned,
                checks#>>'{Bitbucket merge,url}' AS pull_request,
                checks#>>'{Jenkins build,detail}' AS build,
                split_part(artifact->>'image','@',2) AS digest,
                checks->'Kubernetes rollout' AS rollout,
                settings->>'infra_file' AS infra_file
            FROM evidence
        ), release_identity AS (
            SELECT *, COALESCE(left(pinned,40),merge_commit) AS revision,
                'https://bitbucket.org/' || substring(source from 23 for length(source)-26) || '/pull-requests/' AS pull_prefix
            FROM keys
        )
        SELECT 1 FROM release_identity
        WHERE c.status='approved' AND c.strategy NOT IN ('iac-image','standalone-binary')
          AND CASE WHEN jsonb_typeof(change#>'{image_verification,advisories}')='array'
                   THEN jsonb_array_length(change#>'{image_verification,advisories}')>0 ELSE false END
          AND length(change#>>'{finding,package}')>0 AND length(change#>>'{finding,type}')>0
          AND result->>'stage'='Argo CD and Kubernetes'
          AND result->>'checked_at' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-([0-2][0-9]|3[01])[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$'
          AND source ~* '^https://bitbucket[.]org/[a-z0-9._-]+/[a-z0-9._-]+[.]git$'
          AND pull_request=published AND left(pull_request,length(pull_prefix))=pull_prefix
          AND substr(pull_request,length(pull_prefix)+1) ~ '^[1-9][0-9]{0,8}$'
          AND merge_commit ~ '^[0-9a-f]{40}$' AND revision ~ '^[0-9a-f]{40}$'
          AND (pinned IS NULL OR (revision<>merge_commit AND pinned=revision || ' descends from the merge commit'))
          AND build ~ '^#[1-9][0-9]* succeeded$' AND length(rtrim(settings->>'jenkins_job','/'))>0
          AND checks#>>'{Jenkins build,url}'=rtrim(settings->>'jenkins_job','/') || '/' || substring(build from 2 for length(build)-11) || '/'
          AND image_repo ~ '^[a-z0-9.:_-]+/[a-z0-9.:_/-]+$' AND strpos(change->>'observed_image','@')>0
          AND artifact->>'tag'=image_repo || ':' || revision
          AND artifact->>'image'=image_repo || '@' || digest
          AND checks#>>'{Harbor image and rescan,detail}'=artifact->>'image'
          AND CASE WHEN jsonb_typeof(artifact->'digests')='array' THEN
              jsonb_array_length(artifact->'digests') BETWEEN 1 AND 2
              AND jsonb_exists(artifact->'digests',digest)
              AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(artifact->'digests') AS elem(value)
                  WHERE jsonb_typeof(value)<>'string' OR value#>>'{}' !~ '^sha256:[0-9a-f]{64}$')
              ELSE false END
          AND length(infra_file)>0 AND left(checks#>>'{Infrastructure pin,detail}',length(infra_file)+4)=infra_file || ' at '
          AND substr(checks#>>'{Infrastructure pin,detail}',length(infra_file)+5) ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
          AND length(settings->>'application')>0 AND checks#>>'{Argo CD sync,detail}'=(settings->>'application') || ' is synced and healthy'
          AND length(result->>'argo_application_namespace')>0 AND length(settings->>'namespace')>0
          AND length(settings->>'deployment')>0 AND length(settings->>'container')>0
          AND NOT EXISTS (SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(checks)='object' THEN checks ELSE '{}'::jsonb END) AS e(key,value)
              WHERE key IN ('Bitbucket merge','Pinned source commit','Jenkins build','Harbor image and rescan','Infrastructure pin','Argo CD sync')
              AND (jsonb_typeof(value)<>'object' OR (jsonb_exists(value,'passed') AND value->'passed'<>'true'::jsonb)))
          AND rollout->'passed'='true'::jsonb
          AND jsonb_typeof(rollout->'expected')='number' AND rollout->>'expected' ~ '^[1-9][0-9]*$'
          AND jsonb_typeof(rollout->'ready')='number' AND rollout->>'ready'=rollout->>'expected'
          AND rollout->'unexpected'='0'::jsonb AND rollout->>'unexpected'='0'
          AND rollout->'issues'='[]'::jsonb
    )"#
    };
}

pub(crate) const DISPLAY_STATUS:&str=concat!(
    "CASE WHEN c.strategy='standalone-binary' AND c.status='approved' AND c.data::jsonb#>>'{plan,profile,delivery}'='bundle' THEN 'bundle_approved'
          WHEN c.strategy='standalone-binary' AND c.status IN ('approved','deployed') THEN 'binary_' || c.status
     WHEN c.status='approved' AND CAST(r.data AS jsonb)#>>'{result,status}'='verified' AND ",
    complete_evidence!(),
    " THEN 'release_verified' ELSE c.status END"
);

pub(crate) const TRACKER_STATUS: &str = concat!(
    "CASE WHEN CAST(r.data AS jsonb)#>>'{result,status}'='verified' AND NOT ",
    complete_evidence!(),
    " THEN 'blocked' ELSE CAST(r.data AS jsonb)#>>'{result,status}' END"
);

pub(crate) fn get(db: &Connection<'_>, id: &str) -> Result<Option<Value>> {
    use crate::release_poll::postgres::{NATIVE, POLLABLE};
    let active = format!("({POLLABLE} AND {NATIVE})");
    let candidate = db.one(&format!("SELECT r.data, {TRACKER_STATUS},
        CASE WHEN {active} THEN r.next_at ELSE 0 END, CASE WHEN {active} THEN r.lease_until ELSE 0 END, unixepoch(),
        CASE WHEN {active} AND r.next_at>0 THEN to_char(to_timestamp(r.next_at) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00' END,
        CAST(c.data AS jsonb)->>'source_url',
        (SELECT CAST(a.data AS jsonb)->>'url' FROM audit a WHERE a.change_id=c.id AND a.kind='export' ORDER BY a.id DESC LIMIT 1)
        FROM release_tracking r JOIN changes c ON c.id=r.id WHERE r.id=?1"),&[&id],|row|Ok((
        row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?
    )))?;
    Ok(super::snapshot(candidate)?)
}
