use super::*;

const REMEDIATIONS: &str = "
    SELECT c.id,coalesce(c.data::jsonb->>'title',c.data::jsonb#>>'{finding,advisory}',left(c.id,8)) AS title,
           c.strategy,'prepare' AS work,c.status AS stage,
           CASE WHEN c.status IN ('queued','failed') THEN c.status ELSE 'running' END AS state,
           coalesce((SELECT a.created_at FROM audit a WHERE a.change_id=c.id ORDER BY a.id DESC LIMIT 1),c.created_at) AS updated_at,
           (SELECT j.payload::jsonb->>'worker_installation' FROM rust_jobs j
            WHERE j.kind IN ('prepare-dependency','prepare-docker-base','prepare-executable','prepare-iac-image') AND j.payload::jsonb->>'id'=c.id
              ORDER BY j.id DESC LIMIT 1) AS worker_installation
    FROM changes c WHERE c.status IN ('queued','patching','verifying','adapting','failed')
    UNION ALL
    SELECT c.id,coalesce(c.data::jsonb->>'title',c.data::jsonb#>>'{finding,advisory}',left(c.id,8)),
           c.strategy,'independent',NULL,
           CASE WHEN n.finished_at IS NOT NULL THEN 'failed' WHEN n.claimed_at IS NULL THEN 'queued'
                WHEN n.lease_until<=$1::bigint THEN 'interrupted' ELSE 'running' END,
           to_char(to_timestamp(coalesce(n.finished_at,n.claimed_at,n.available_at)) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00', n.worker_installation
    FROM changes c JOIN LATERAL (
        SELECT finished_at,failure,claimed_at,lease_until,available_at,
               payload::jsonb->>'worker_installation' AS worker_installation FROM rust_jobs
        WHERE kind='verify-dependency' AND payload::jsonb->>'id'=c.id
          AND payload::jsonb->>'patch_sha256'=c.data::jsonb->>'patch_sha256'
        ORDER BY id DESC LIMIT 1
    ) n ON true WHERE c.status='awaiting_approval' AND (n.finished_at IS NULL OR n.failure IS NOT NULL)
";

pub(super) fn remediation(
    tx: &mut Transaction<'_>,
    query: &Query,
    now: i64,
) -> Result<Value, Error> {
    let state = choice(
        query,
        "job_state",
        &["queued", "running", "failed", "interrupted"],
    );
    let work = choice(query, "job_work", &["prepare", "independent"]);
    let attempt = value(query, "job_attempt").trim().to_ascii_lowercase();
    let attempt = if hex_id(&attempt, &[24]) {
        attempt.as_str()
    } else {
        ""
    };
    let page = page(query, "job_page");
    let (jobs,next)=rows(tx,&format!("
        SELECT row_to_json(job)::text FROM (
            SELECT * FROM ({REMEDIATIONS}) candidates
            WHERE ($2='' OR state=$2) AND ($3='' OR work=$3) AND ($4='' OR id=$4)
            ORDER BY CASE state WHEN 'interrupted' THEN 0 WHEN 'running' THEN 1 WHEN 'queued' THEN 2 ELSE 3 END,
              CASE WHEN state='queued' THEN updated_at END ASC NULLS LAST,updated_at DESC NULLS LAST,id,work
            LIMIT 51 OFFSET $5
        ) job"), &[&now,&state,&work,&attempt,&offset(page)])?;
    let selection = value(query, "job_selection");
    let follow_up = if let Some((work, id)) = selection.split_once('/')
        && matches!(work, "prepare" | "independent")
        && hex_id(id, &[24])
        && !jobs
            .iter()
            .any(|job| job["id"] == id && job["work"] == work)
    {
        tx.query_opt(&format!("
            SELECT coalesce(c.data::jsonb->>'title',c.data::jsonb#>>'{{finding,advisory}}',left(c.id,8)),
                   CASE WHEN $3='independent' THEN (SELECT max(id) FROM audit WHERE change_id=c.id AND kind='independent') END
            FROM changes c WHERE c.id=$2 AND NOT EXISTS (
                SELECT 1 FROM ({REMEDIATIONS}) jobs WHERE jobs.id=c.id AND jobs.work=$3
            )"), &[&now,&id,&work])?.map(|row|{
                Ok::<_,Error>(json!({"selection":selection,"title":row.try_get::<_,String>(0)?,"eventId":row.try_get::<_,Option<String>>(1)?}))
            }).transpose()?
    } else {
        None
    };
    Ok(
        json!({"rows":jobs,"state":state,"work":work,"attempt":attempt,"page":page,"next":next,"followUp":follow_up}),
    )
}

pub(super) fn releases(tx: &mut Transaction<'_>, query: &Query, now: i64) -> Result<Value, Error> {
    use crate::release_poll::postgres::{NATIVE, POLLABLE};
    let state = choice(query, "release_state", RELEASE_STATES);
    let search = value(query, "release_q").trim();
    let needle = search.to_ascii_lowercase();
    let exact = if hex_id(&needle, &[24]) {
        needle.as_str()
    } else {
        ""
    };
    let prefix = if (8..24).contains(&needle.len()) && hex_id(&needle, &[needle.len()]) {
        needle.as_str()
    } else {
        ""
    };
    let page = page(query, "release_page");
    let status = crate::release::postgres::TRACKER_STATUS;
    let (trackers,next)=rows(tx,&format!("
        WITH evidence AS (
            SELECT r.id,coalesce(c.data::jsonb->>'title',c.data::jsonb#>>'{{finding,advisory}}',
                                 f.data::jsonb->>'advisory',left(c.id,8)) AS title,
                   coalesce(c.data::jsonb#>>'{{finding,advisory}}',f.data::jsonb->>'advisory') AS advisory,
                   r.next_at,{status} AS last_status,
                   (SELECT j.payload::jsonb->>'worker_installation' FROM rust_jobs j
                    WHERE j.kind='poll-release' AND j.finished_at IS NULL AND j.payload::jsonb->>'id'=r.id
                    ORDER BY j.id DESC LIMIT 1) AS worker_installation,
                   r.data::jsonb#>>'{{result,stage}}' AS stage,r.data::jsonb#>>'{{result,checked_at}}' AS checked_at,
                   CASE WHEN r.data::jsonb#>>'{{result,status}}'='verified' AND {status}='blocked' THEN $7
                        WHEN {status} IN ('blocked','waiting','closed') THEN r.data::jsonb#>>'{{result,note}}' END AS note,
                   CASE WHEN {status} IN ('closed','verified') THEN 'complete'
                        WHEN NOT ({POLLABLE} AND {NATIVE}) THEN 'paused'
                        WHEN r.lease_until>$1::bigint THEN 'running' WHEN r.next_at>0 AND r.next_at<=$1::bigint THEN 'due'
                        WHEN r.next_at>0 THEN 'scheduled'
                        ELSE 'paused' END AS poll_state
            FROM release_tracking r JOIN changes c ON c.id=r.id LEFT JOIN findings f ON f.id=c.finding_id
        ) SELECT row_to_json(tracker)::text FROM (
            SELECT * FROM evidence
            WHERE ($2='' OR ($2='blocked' AND last_status='blocked') OR poll_state=$2)
              AND CASE WHEN $3='' THEN true WHEN $4<>'' THEN id=$4 ELSE
                  strpos(lower(title),lower($3))>0 OR strpos(lower(advisory),lower($3))>0
                    OR strpos(lower(stage),lower($3))>0 OR ($5<>'' AND left(id,length($5))=$5) END
            ORDER BY CASE WHEN poll_state='due' THEN 0 WHEN last_status='blocked' THEN 1
                          WHEN poll_state='running' THEN 2 WHEN poll_state='scheduled' THEN 3 ELSE 4 END,
                     CASE WHEN poll_state IN ('due','scheduled') THEN next_at END ASC NULLS LAST,checked_at DESC NULLS LAST,id
            LIMIT 51 OFFSET $6
        ) tracker"),
        &[&now,&state,&search,&exact,&prefix,&offset(page),&crate::release::INCOMPLETE_NOTE])?;
    let poller = crate::release_poll::postgres::scheduler_summary(tx, now)?;
    Ok(
        json!({"rows":trackers,"state":state,"states":RELEASE_STATES,"search":search,"page":page,"next":next,"poller":poller}),
    )
}

const CONNECTION_SCANS: &str = "
    WITH scheduled AS (
        SELECT id,name,kind,data::jsonb AS info FROM inventory_connections
        WHERE kind IN ('repository','registry','vm','cluster')
          AND (data::jsonb->>'native_scan_schedule'='true'
            OR (kind IN ('repository','registry','cluster') AND data::jsonb->>'scheduled_worker_pool' IS NOT NULL))
          AND CASE WHEN data::jsonb->>'interval' ~ '^[0-9]{1,5}$'
              THEN (data::jsonb->>'interval')::bigint BETWEEN 1 AND 43200 ELSE false END
          AND data::jsonb->>'next_at' ~ '^[0-9]{1,18}$'
    ), scans AS (
        SELECT id,name,kind,info,(info->>'next_at')::bigint AS next_at,
               CASE WHEN info->>'queued_at' ~ '^[0-9]{1,18}$' THEN (info->>'queued_at')::bigint END AS queued
        FROM scheduled
    ), connection_scans AS (
        SELECT id,name,kind,next_at,info->>'operation' AS operation,
               info#>>'{last_scan,status}' AS outcome,info#>>'{last_scan,finished_at}' AS checked_at,
               CASE WHEN info->>'status' IN ('queued','running') AND queued>$1::bigint-3600 THEN queued END AS queued_at,
               CASE WHEN info->>'status' IN ('queued','running') AND queued>$1::bigint-3600
                    THEN info->>'status' WHEN next_at<=$1::bigint THEN 'due' ELSE 'scheduled' END AS state,
               info#>>'{last_scan,failure_reason}' AS failure_reason,
               info->>'scheduled_worker_pool' AS schedule_worker_pool,
               info#>>'{last_scan,worker_pool}' AS retry_worker_pool,
               CASE WHEN info->>'status' IN ('queued','running') AND queued>$1::bigint-3600 THEN (
                   SELECT job.payload::jsonb->>'worker_pool' FROM rust_jobs job
                   WHERE job.finished_at IS NULL AND job.queue_name LIKE 'worker-pool:%'
                     AND job.payload::jsonb->>'connection_id'=scans.id
                     AND job.payload::jsonb->>'token'=scans.info->>'token'
                   ORDER BY job.id DESC LIMIT 1
               ) END AS worker_pool
        FROM scans
    )
";

pub(super) fn scans(
    tx: &mut Transaction<'_>,
    query: &Query,
    now: i64,
    admin: bool,
) -> Result<(Value, Value, Value), Error> {
    let state = choice(
        query,
        "scan_state",
        &["due", "running", "queued", "scheduled", "inactive"],
    );
    let target = choice(query, "scan_target", &["asset", "connection"]);
    let result = choice(
        query,
        "scan_result",
        &["failed", "successful", "unrecorded"],
    );
    let search = value(query, "scan_q").trim();
    let id = search.to_ascii_lowercase();
    let exact = hex_id(&id, &[32, 64]).then_some(id);
    let page = page(query, "scan_page");
    let (schedules,next)=rows(tx,&format!("{CONNECTION_SCANS}
        SELECT row_to_json(schedule)::text FROM (
            SELECT * FROM (
                SELECT s.id,a.name,a.kind,s.next_at,NULL AS operation,
                       s.data::jsonb->>'outcome' AS outcome,s.data::jsonb->>'attempted_at' AS checked_at,
                       CASE WHEN $2 THEN s.data::jsonb->>'failure_reason' END AS failure_reason,
                       (job.payload::jsonb->>'queued_at')::bigint AS queued_at,
                       CASE WHEN job.lease_until>$1::bigint THEN 'running' WHEN job.id IS NOT NULL THEN 'queued'
                            WHEN s.lease_until>$1::bigint THEN 'running'
                            WHEN a.kind NOT IN ('image','repository') OR s.data::jsonb->>'native' IS DISTINCT FROM 'true' THEN 'inactive'
                            WHEN s.next_at<=$1::bigint THEN 'due' ELSE 'scheduled' END AS state,
                       'asset' AS target_type,s.data::jsonb->>'native'='true' AS native_retry,
                       NULL::text AS schedule_worker_pool,NULL::text AS retry_worker_pool,job.payload::jsonb->>'worker_pool' AS worker_pool
                FROM scan_schedules s JOIN assets a ON a.id=s.id LEFT JOIN rust_jobs job
                   ON job.id=(SELECT id FROM rust_jobs WHERE kind='scan-asset' AND finished_at IS NULL
                       AND payload::jsonb->>'id'=s.id ORDER BY id DESC LIMIT 1)
                UNION ALL
                SELECT id,name,kind,next_at,operation,outcome,checked_at,CASE WHEN $2 THEN failure_reason END,
                       queued_at,state,'connection',true,schedule_worker_pool,retry_worker_pool,worker_pool FROM connection_scans
            ) targets
            WHERE ($3='' OR state=$3) AND ($4='' OR target_type=$4)
              AND CASE $5 WHEN 'failed' THEN outcome='failed' WHEN 'successful' THEN outcome IN ('complete','passed')
                   WHEN 'unrecorded' THEN outcome IS NULL ELSE true END
              AND CASE WHEN $6::text IS NOT NULL THEN id=$6 ELSE $7='' OR strpos(lower(name),lower($7))>0 END
            ORDER BY CASE state WHEN 'due' THEN 0 WHEN 'running' THEN 1 WHEN 'queued' THEN 2 ELSE 3 END,
                     next_at NULLS LAST,id,target_type LIMIT 51 OFFSET $8
        ) schedule"), &[&now,&admin,&state,&target,&result,&exact,&search,&offset(page)])?;
    let scheduler = crate::asset_schedules::postgres::scheduler_summary(tx, now)?;
    let connections=tx.query_one(&format!("{CONNECTION_SCANS}
        SELECT count(*),count(*) FILTER(WHERE state='due'),min(next_at) FILTER(WHERE state='due') FROM connection_scans"),
        &[&now])?;
    Ok((
        json!({"rows":schedules,"state":state,"target":target,"result":result,"search":search,
        "searchId":exact,"page":page,"next":next,"nativeRetry":true}),
        scheduler,
        json!({"total":connections.try_get::<_,i64>(0)?,"due_count":connections.try_get::<_,i64>(1)?,
            "oldest_due":connections.try_get::<_,Option<i64>>(2)?}),
    ))
}

pub(super) fn packages(tx: &mut Transaction<'_>, query: &Query, now: i64) -> Result<Value, Error> {
    let state = choice(
        query,
        "vm_state",
        &[
            "open",
            "approval",
            "verification",
            "worker",
            "closed",
            "all",
        ],
    );
    let state = if state.is_empty() { "open" } else { state };
    let asset = value(query, "vm_asset");
    let asset = if hex_id(asset, &[64]) { asset } else { "" };
    let page = if asset.is_empty() {
        page(query, "vm_page")
    } else {
        1
    };
    let (jobs,next)=rows(tx,"
        WITH packages AS (
            SELECT a.id AS asset_id,a.name,p.data::jsonb AS info
            FROM operator_settings p JOIN assets a ON a.id=p.data::jsonb->>'asset' AND a.kind='linux'
            WHERE p.id LIKE 'vm-package:%'
        ), jobs AS (
            SELECT asset_id,name,info->>'target' AS target,info->>'package' AS package,
                   info->>'status' AS status,info->>'result' AS result,
                   CASE WHEN info->>'updated_at' ~ '^[0-9]{1,18}$' THEN (info->>'updated_at')::bigint END AS updated_at,
                   CASE WHEN info->>'expires_at' ~ '^[0-9]{1,18}$' THEN (info->>'expires_at')::bigint END AS expires_at
            FROM packages
        )
        SELECT row_to_json(job)::text FROM (
            SELECT *,status='awaiting_approval' AND coalesce(expires_at,0)<=$1::bigint AS approval_expired
            FROM jobs WHERE CASE WHEN $2<>'' THEN asset_id=$2 ELSE CASE $3
                WHEN 'open' THEN status IN ('plan_queued','planning','awaiting_approval','apply_queued','applying','verify_queued','verifying','unverified','failed')
                WHEN 'approval' THEN status='awaiting_approval'
                WHEN 'verification' THEN status='unverified'
                WHEN 'worker' THEN status IN ('plan_queued','planning','apply_queued','applying','verify_queued','verifying')
                WHEN 'closed' THEN status IN ('verified','closed_unverified','cancelled')
                ELSE true END END
            ORDER BY CASE status WHEN 'unverified' THEN 0 WHEN 'awaiting_approval' THEN 1 WHEN 'failed' THEN 2 ELSE 3 END,
                     updated_at DESC NULLS LAST,asset_id LIMIT 51 OFFSET $4
        ) job",
        &[&now,&asset,&state,&offset(page)])?;
    Ok(json!({"rows":jobs,"page":page,"next":next,"state":state,"asset":asset}))
}
