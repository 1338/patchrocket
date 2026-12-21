use std::collections::HashMap;

use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use crate::database::read::{Connection, Result};

pub(crate) const PATH: &str = "/settings/audit";
pub(crate) const KUBERNETES_ROLLOUT: &str = "kubernetes_rollout";
pub(crate) const ARGO_SYNC: &str = "argo_sync_observed";
pub(crate) const HELM_MAPPING: &str = "helm_pin_mapping_changed";
pub(crate) const ARGO_KUSTOMIZE_MAPPING: &str = "argo_kustomize_pin_mapping_changed";
pub(crate) const ARGO_HELM_MAPPING: &str = "argo_helm_pin_mapping_changed";
pub(crate) const ARGO_KUSTOMIZE_RENDER: &str = "argo_kustomize_render";
pub(crate) const ARGO_HELM_RENDER: &str = "argo_helm_render";

fn describe_schedule(window: &Value) -> String {
    window["schedule"]["name"]
        .as_str()
        .map_or_else(String::new, |name| {
            let revision = window["schedule"]["revision"].as_u64().unwrap_or_default();
            format!(" · Schedule {name} · Revision {revision}")
        })
}

fn describe_dnf_window(data: &Value) -> String {
    let describe = |window: &Value| {
        let start = chrono::DateTime::from_timestamp(window["starts_at"].as_i64()?, 0)?;
        let end = chrono::DateTime::from_timestamp(window["ends_at"].as_i64()?, 0)?;
        Some(format!(
            "{} to {} UTC",
            start.format("%Y-%m-%d %H:%M"),
            end.format("%Y-%m-%d %H:%M")
        ))
    };
    let Some(bounds) = describe(&data["batch_window"]) else {
        return String::new();
    };
    let repeats = data["batch_window"]["repeat_weeks"]
        .as_i64()
        .unwrap_or_default();
    if repeats == 0 {
        return format!(
            " · Maintenance window {bounds}{}",
            describe_schedule(&data["batch_window"])
        );
    }
    let mut description =
        format!(" · Maintenance window {bounds} · {repeats} additional weekly windows");
    if let Some(occurrence) = describe(&data["dispatch_window"]) {
        description.push_str(&format!(" · Dispatch window {occurrence}"));
    }
    description.push_str(&describe_schedule(&data["batch_window"]));
    description
}

pub(crate) fn scan_history_link(db: &Connection<'_>, asset: &str) -> Result<Option<String>> {
    let has_history = db
        .one(
            "SELECT EXISTS(SELECT 1 FROM operational_audit
         WHERE kind IN ('on_demand_asset_scan','scheduled_asset_scan')
           AND json_extract(data, '$.asset') = ?1)",
            &[&asset],
            |row| row.get::<_, bool>(0),
        )?
        .unwrap_or_default();
    Ok(has_history.then(|| format!("{PATH}?kind=asset_scan_runs&target={asset}")))
}

const KINDS: &[(&str, &str)] = &[
    ("remediation_approved", "Remediation approved"),
    (crate::assignment::KIND, "Remediation assignment"),
    ("approval_policy_saved", "Approval policy saved"),
    ("account_access", "Account access"),
    ("fleet_campaign", "Fleet campaign"),
    ("runtime_setting_saved", "Scanner and worker settings"),
    ("monitoring_access_changed", "Monitoring access"),
    ("asset_scan_schedule_changed", "Asset scan schedules"),
    (ARGO_SYNC, "Argo CD sync observations"),
    (HELM_MAPPING, "Helm pin mapping changes"),
    (ARGO_KUSTOMIZE_MAPPING, "Argo Kustomize mapping changes"),
    (ARGO_HELM_MAPPING, "Argo Helm mapping changes"),
    (ARGO_KUSTOMIZE_RENDER, "Argo Kustomize render checks"),
    (ARGO_HELM_RENDER, "Argo Helm render checks"),
    (
        crate::linux_hosts::INVENTORY_AUDIT,
        "Linux inventory collection",
    ),
    (
        "linux_scan_schedule_changed",
        "Linux package scan schedules",
    ),
    ("linux_host_configuration", "Linux host configuration"),
    (
        crate::linux_hosts::offline::AUDIT,
        "Offline Linux inventory imported",
    ),
    (
        crate::linux_hosts::GROUP_CREDENTIAL,
        "Ansible group SSH credential assignment",
    ),
    ("ssh_archive_release", "ZIP release activity"),
    ("ssh_archive_stage", "Archive staging"),
    ("linux_dnf_simulate", "DNF transaction simulations"),
    ("linux_dnf_approve", "DNF update approvals"),
    ("linux_dnf_revoke", "DNF approval revocations"),
    (
        crate::maintenance_schedules::SAVE,
        "Maintenance schedule saved",
    ),
    (
        crate::maintenance_schedules::ARCHIVE,
        "Maintenance schedule archived",
    ),
    ("linux_dnf_batch", "DNF fleet submissions"),
    ("linux_dnf_batch_control", "DNF fleet controls"),
    ("linux_dnf_batch_rollback", "DNF fleet rollback requests"),
    (
        "linux_dnf_batch_rollback_result",
        "DNF fleet rollback simulations",
    ),
    ("linux_dnf_apply", "DNF execution requests"),
    ("linux_dnf_worker_started", "DNF worker starts"),
    ("linux_dnf_apply_result", "DNF execution results"),
    ("linux_dnf_verify", "DNF installed-version verification"),
    ("ssh_archive_authorize", "SSH archive approvals"),
    (
        "ssh_archive_rollback_authorize",
        "SSH archive rollback approvals",
    ),
    ("ssh_archive_revoke", "SSH archive approval revocations"),
    ("ssh_archive_activate", "SSH archive activations"),
    ("ssh_archive_observe", "SSH archive runtime verification"),
    ("scheduled_asset_scan", "Scheduled asset scan jobs"),
    ("on_demand_asset_scan", "On-demand asset scan jobs"),
    (
        crate::delivery_discovery::cloud::AUDIT,
        "Cloud delivery discovery jobs",
    ),
    ("asset_scan_runs", "All asset scan jobs"),
    ("independent_verification", "Independent verification"),
    ("rollout", "Rollout and release tracking"),
    ("rollout_schedule", "Docker rollout schedules"),
    (
        crate::release_poll::REQUEST_EVENT,
        "Release polling requests",
    ),
    (
        crate::release_settings::AUDIT_EVENT,
        "Release polling settings",
    ),
    (KUBERNETES_ROLLOUT, "Kubernetes rollout checks"),
    (
        "repository_merge_window",
        "Repository merge schedule changes",
    ),
    (
        "repository_inventory_worker",
        "Repository inventory worker changes",
    ),
    ("registry_inventory_worker", "Registry scan worker changes"),
    (
        crate::registry_settings::POOL_SCAN_AUDIT,
        "Pooled registry scans",
    ),
    (
        crate::cluster_settings::POOL_AUDIT,
        "Pooled Kubernetes inventory",
    ),
    (
        crate::registry_settings::POOL_CHANGE_AUDIT,
        "Registry scan pool changes",
    ),
    (
        crate::cluster_settings::POOL_CHANGE_AUDIT,
        "Kubernetes inventory pool changes",
    ),
    (
        crate::cluster_settings::ROLLOUT_POOL_AUDIT,
        "Kubernetes verification pool changes",
    ),
    ("linux_inventory_worker", "Linux inventory worker changes"),
    ("docker_inventory_worker", "Docker inventory worker changes"),
    (
        "cluster_inventory_worker",
        "Kubernetes inventory worker changes",
    ),
    (
        "repository_inventory_canceled",
        "Repository inventory cancellations",
    ),
    ("source_publication", "Pull request publication and merge"),
    ("registry_cleanup", "Registry cleanup"),
    ("registry_cleanup_worker", "Registry cleanup worker changes"),
    ("vm_package_update", "VM package updates"),
    ("binary_installation", "Executable installation checks"),
    ("ansible_inventory_import", "Ansible inventory imported"),
    ("worker_pool_changed", "Worker pool changed"),
    (
        "worker_pool_import_canceled",
        "Ansible inventory request canceled",
    ),
    (
        "repository_scan_pool_changed",
        "Repository scan pool changed",
    ),
    (
        "worker_pool_access_check",
        "Worker pool repository access checked",
    ),
    (
        crate::kubernetes::discovery::check::POOL_CLUSTER_AUDIT,
        "Worker pool Kubernetes access checks",
    ),
    (
        crate::linux_hosts::scan_schedules::GROUP_SCHEDULE,
        "Ansible group scan schedule",
    ),
    (crate::linux_hosts::HEALTH_REFRESH, "Linux health refresh"),
    (
        crate::linux_hosts::GROUP_REFRESH,
        "Ansible group inventory refresh",
    ),
    (crate::linux_hosts::GROUP_SCAN, "Ansible group package scan"),
    (
        crate::linux_hosts::BATCH_PLAN,
        "Linux package batch preparation",
    ),
    ("jenkins_credential_changed", "Jenkins credential changes"),
    (
        "registry_host_credential_changed",
        "Registry host credential changed",
    ),
    ("repository_link_created", "Repository link added"),
    ("repository_link_removed", "Repository link removed"),
    ("repository_link_scope_changed", "Provisioning file changed"),
    ("repository_links", "All repository link changes"),
    ("infrastructure_plan_review", "Infrastructure plan reviews"),
    (
        crate::auth::plan_review::AUTHORIZATION,
        "Infrastructure apply authorizations",
    ),
    (
        "infrastructure_plan_revoked",
        "Infrastructure apply revocations",
    ),
    ("infrastructure_plan_apply", "Infrastructure apply reports"),
    (
        "infrastructure_plan_apply_started",
        "Infrastructure apply starts",
    ),
    (
        "infrastructure_docker_observation",
        "Infrastructure Docker observations",
    ),
];

const PAGE_SIZE: i64 = 100;
const EXPORT_LIMIT: i64 = 10_000;

const REVIEW_KINDS: &[(&str, &str)] = &[
    ("remediation_approved", "Remediation approvals"),
    ("independent_verification", "Independent verification"),
    ("source_publication", "Pull request publication and merge"),
    ("linux_inventory_collection", "Linux inventory"),
    ("asset_scan_runs", "Vulnerability scan jobs"),
    ("vm_package_update", "Linux package changes"),
    ("kubernetes_rollout", "Kubernetes rollout"),
    (ARGO_SYNC, "Argo CD sync observations"),
    ("rollout", "Rollout and release tracking"),
    ("ssh_archive_release", "ZIP releases"),
    (
        "infrastructure_activity",
        "Infrastructure plans and runtime evidence",
    ),
];

const REPOSITORY_REVIEW_KINDS: &[(&str, &str)] = &[
    ("remediation_approved", "Remediation approvals"),
    ("asset_scan_runs", "Vulnerability scan jobs"),
];

pub(crate) struct RepositoryScope<'a> {
    pub repositories: &'a [String],
    pub independent_verification: bool,
}

pub(crate) fn for_principal(
    db: &Connection<'_>,
    query: &HashMap<String, String>,
    admin: bool,
    scope: Option<RepositoryScope<'_>>,
) -> Result<Value> {
    if admin {
        report(db, query)
    } else {
        report_with_scope(db, query, true, scope)
    }
}

pub(crate) fn report(db: &Connection<'_>, query: &HashMap<String, String>) -> Result<Value> {
    report_with_scope(db, query, false, None)
}

fn report_with_scope(
    db: &Connection<'_>,
    query: &HashMap<String, String>,
    review_only: bool,
    scope: Option<RepositoryScope<'_>>,
) -> Result<Value> {
    let scoped_verification = scope
        .as_ref()
        .is_some_and(|scope| scope.independent_verification);
    let mut scoped_kinds = REPOSITORY_REVIEW_KINDS.to_vec();
    if scoped_verification {
        scoped_kinds.push(("independent_verification", "Independent verification"));
    }
    let kinds = if scope.is_some() {
        &scoped_kinds
    } else if review_only {
        REVIEW_KINDS
    } else {
        KINDS
    };
    let can_view_independent_verification = kinds
        .iter()
        .any(|(kind, _)| *kind == "independent_verification");
    let repositories_json = serde_json::to_string(&scope.as_ref().map(|scope| scope.repositories))?;
    let approved_repositories = db.json_array_rows("?18", None);

    let kind = query.get("kind").map_or("", String::as_str);
    let page = query
        .get("page")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(1)
        .clamp(1, i64::MAX / PAGE_SIZE);
    let from = query.get("from").map_or("", String::as_str);
    let through = query.get("through").map_or("", String::as_str);
    let actor_filter = query.get("actor").map_or("", |value| value.trim());
    let target_filter = query.get("target").map_or("", |value| value.trim());
    let repository_scope = query
        .get("repository_scope")
        .map_or("", |value| value.trim());
    let patch_filter = query.get("patch_sha256").map_or("", |value| value.trim());
    let patch_filter_set = !patch_filter.is_empty();
    let patch_filter = patch_filter.strip_prefix("sha256:").unwrap_or(patch_filter);
    let file_filter = query.get("provisioning_file").map_or("", String::as_str);
    let zip_outcome = query.get("zip_outcome").map_or("", String::as_str);
    let argo_asset = query.get("argo_asset").map_or("", |value| value.trim());
    let scan_outcome = query.get("scan_outcome").map_or("", String::as_str);
    let scan_cluster = query.get("scan_cluster").map_or("", String::as_str);
    let scan_daemon = query.get("scan_daemon").map_or("", String::as_str);
    let asset_scan_kind = matches!(
        kind,
        "asset_scan_runs" | "on_demand_asset_scan" | "scheduled_asset_scan"
    );
    let review_target = if review_only { target_filter } else { "" };
    let review_sha256 = review_target
        .strip_prefix("sha256:")
        .unwrap_or(review_target);
    let review_sha256 = if crate::linux_hosts::archives::valid_digest(review_sha256) {
        review_sha256
    } else {
        ""
    };
    let admin_target = if review_only { "" } else { target_filter };
    let filter_error = if review_only
        && ((!kind.is_empty() && !kinds.iter().any(|entry| entry.0 == kind))
            || (!review_target.is_empty()
                && !review_id(review_target)
                && !crate::publication::commit_id(review_target)
                && review_sha256.is_empty())
            || [
                file_filter,
                zip_outcome,
                scan_outcome,
                scan_cluster,
                scan_daemon,
            ]
            .iter()
            .any(|value| !value.is_empty()))
    {
        Some(
            "Choose an available event type and enter an exact target ID, Git revision, or SHA-256 digest.",
        )
    } else if !repository_scope.is_empty() && !crate::server::asset_id(repository_scope) {
        Some("Enter an exact repository asset ID.")
    } else if patch_filter_set
        && (kind != "independent_verification"
            || !crate::server::change_id(target_filter)
            || !crate::linux_hosts::archives::valid_digest(patch_filter))
    {
        Some("Enter an independent verification attempt ID and an exact patch SHA-256.")
    } else if !valid_date(from) || !valid_date(through) || (!through.is_empty() && from > through) {
        Some("Enter a valid UTC date range with the start on or before the end.")
    } else if !file_filter.is_empty()
        && (file_filter.len() > 512 || !crate::committed::relative_path(file_filter))
    {
        Some("Enter a repository-relative Terraform file path.")
    } else if !zip_outcome.is_empty()
        && (kind != "ssh_archive_release"
            || !matches!(
                zip_outcome,
                "attention" | "held" | "unconfirmed" | "unverified" | "failed"
            ))
    {
        Some("Choose a supported outcome for ZIP release activity.")
    } else if !argo_asset.is_empty() && !crate::server::asset_id(argo_asset) {
        Some("Enter a valid Argo CD Application asset ID.")
    } else if !argo_asset.is_empty()
        && kind == "rollout"
        && !crate::publication::commit_id(target_filter)
    {
        Some("Enter the Git revision in Target to scope release verification to this Application.")
    } else if !argo_asset.is_empty() && !matches!(kind, ARGO_SYNC | "rollout") {
        Some("Choose Argo CD syncs or release tracking to filter by Application.")
    } else if !scan_outcome.is_empty()
        && (!asset_scan_kind
            || !matches!(
                scan_outcome,
                "queued" | "complete" | "failed" | "superseded"
            ))
    {
        Some("Choose a supported outcome for asset scan activity.")
    } else if !scan_cluster.is_empty()
        && (kind != "on_demand_asset_scan" || !crate::onboarding::allowed_id(scan_cluster))
    {
        Some("Choose a valid Kubernetes connection ID for on-demand scan activity.")
    } else if !scan_daemon.is_empty()
        && (!asset_scan_kind || !crate::deployment::valid_docker_daemon_id(scan_daemon))
    {
        Some("Enter a valid Docker daemon ID for asset scan activity.")
    } else {
        None
    };
    if let Some(error) = filter_error {
        return Ok(json!({
            "events":[],"kind":kind,"kinds":kinds,"page":1,"has_next":false,"repository_audit_only":scope.is_some(),"scoped_independent_verification":scoped_verification,
            "from":from,"through":through,"actor_filter":actor_filter,"target_filter":target_filter,"repository_scope":repository_scope,"review_only":review_only,"patch_filter":patch_filter,
            "provisioning_file_filter":file_filter,"zip_outcome":zip_outcome,"argo_asset":argo_asset,"scan_outcome":scan_outcome,"scan_cluster":scan_cluster,"scan_daemon":scan_daemon,"filter_error":error
        }));
    }
    let lower = if from.is_empty() {
        String::new()
    } else {
        format!("{from}T00:00:00")
    };
    let upper = if through.is_empty() {
        String::new()
    } else {
        format!("{through}T23:59:59")
    };
    let csv = query.get("format").is_some_and(|format| format == "csv");
    let full_export = csv && query.get("scope").is_some_and(|scope| scope == "all");
    let (offset, limit) = if full_export {
        (0, EXPORT_LIMIT + 1)
    } else {
        ((page - 1) * PAGE_SIZE, PAGE_SIZE + 1)
    };
    let epoch_to_sort_time = match db {
        Connection::Sqlite(_) => "strftime('%Y-%m-%dT%H:%M:%S', {epoch}, 'unixepoch')",
        _ => "to_char(to_timestamp({epoch}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS')",
    };
    let operational_time = epoch_to_sort_time.replace("{epoch}", "created_at");
    let policy_time = epoch_to_sort_time.replace("{epoch}", "p.saved_at");
    let revocation_scope = crate::auth::plan_review::REVOCATION_SCOPE;
    let imported_hosts = db.json_array_rows("data", Some("added_hosts"));
    let updated_import_hosts = db.json_array_rows("data", Some("group_updates"));
    let docker_cancel = crate::deployment::placed_observation::CANCEL_CHECK;
    let ready_pods = db.json_array_rows("audit.data", Some("ready_pod_uids"));
    let group_jobs = db.json_array_rows("parent.data", Some("jobs"));
    let audit_group_jobs = db.json_array_rows("audit.data", Some("jobs"));
    let sync_revisions = db.json_array_rows("audit.data", Some("operation.revisions"));
    let release_source_revisions = db.json_array_rows("audit.data", Some("argo_source_revisions"));
    let review_image = "CASE
        WHEN kind='release_tracking' AND json_extract(data, '$.status')='verified'
          OR kind='rollout_check'
          OR kind='check' AND json_extract(data, '$.label')='Kubernetes running image'
        THEN json_extract(data, '$.image')
        WHEN kind='check' AND json_extract(data, '$.label') IN
            ('Running Docker image','Rollback Docker image','Docker target health','Restore previous Docker state')
        THEN json_extract(data, '$.observed_image')
        END";
    let mut events = db.query(
        &format!(
            "SELECT id, kind, actor, epoch, data, change_id, timestamp, repository, revision, repository_name,
                    CASE WHEN kind='infrastructure_plan_authorization' THEN (
                        SELECT revoked.id FROM operational_audit revoked
                        WHERE {revocation_scope}
                          AND CAST(json_extract(revoked.data, '$.revoked_at_ms') AS BIGINT) >=
                              COALESCE(CAST(json_extract(audit.data, '$.authorized_at_ms') AS BIGINT), audit.epoch*1000)
                        ORDER BY CAST(json_extract(revoked.data, '$.revoked_at_ms') AS BIGINT), revoked.id LIMIT 1
                    ) END AS authorization_revocation,
                    CASE WHEN substr(kind, 1, 12) = 'ssh_archive_' OR kind = 'linux_inventory_collection' THEN (
                        SELECT host.name FROM inventory_connections host
                        WHERE host.id=json_extract(audit.data, '$.connection') AND host.kind='vm'
                    ) END AS linux_host,
                    CASE WHEN kind = 'on_demand_asset_scan' AND json_extract(audit.data, '$.cluster_job') IS NOT NULL THEN (
                        SELECT cluster.id FROM inventory_connections cluster
                        WHERE cluster.id = json_extract(audit.data, '$.cluster_connection') AND cluster.kind = 'cluster'
                    ) END AS scan_cluster FROM (
             SELECT id, kind, actor, created_at AS epoch, data, NULL AS change_id,
                    NULL AS timestamp, {operational_time} AS sort_time, 0 AS source,
                    NULL AS repository, CAST(NULL AS BIGINT) AS revision, NULL AS repository_name
             FROM operational_audit
             WHERE kind IN ('ansible_inventory_import', 'linux_offline_inventory_import', 'registry_host_credential_changed', 'jenkins_credential_changed', 'argo_sync_observed', 'helm_pin_mapping_changed', 'argo_kustomize_pin_mapping_changed', 'argo_helm_pin_mapping_changed', 'linux_group_inventory_refresh', 'linux_group_package_scan',
                            'repository_link_created', 'repository_link_removed', 'repository_link_scope_changed', 'fleet_campaign', 'runtime_setting_saved', 'asset_scan_schedule_changed', 'linux_inventory_collection', 'cloud_delivery_discovery',
                            'repository_merge_window', 'repository_inventory_worker', 'repository_scan_pool_changed', 'cluster_inventory_worker', 'registry_inventory_worker', 'registry_pool_scan', 'kubernetes_pool_inventory', 'kubernetes_inventory_pool_changed', 'kubernetes_rollout_pool_changed', 'registry_scan_pool_changed', 'linux_inventory_worker', 'docker_inventory_worker', 'registry_cleanup_worker', 'repository_inventory_canceled', 'linux_group_assign_credential', 'linux_group_scan_schedule', 'linux_host_configuration', 'linux_scan_schedule_changed', 'linux_dnf_simulate', 'linux_dnf_approve', 'linux_dnf_revoke', 'linux_maintenance_schedule_save', 'linux_maintenance_schedule_archive', 'linux_dnf_batch', 'linux_dnf_batch_control', 'linux_dnf_batch_rollback', 'linux_dnf_batch_rollback_result', 'linux_dnf_apply', 'linux_dnf_worker_started', 'linux_dnf_apply_result', 'linux_dnf_verify', 'ssh_archive_stage', 'ssh_archive_authorize', 'ssh_archive_rollback_authorize', 'ssh_archive_revoke', 'ssh_archive_activate', 'ssh_archive_observe', 'scheduled_asset_scan', 'on_demand_asset_scan', 'linux_health_refresh', 'linux_package_batch_plan', 'linux_package_batch_control', 'monitoring_access_changed', 'worker_pool_changed', 'worker_pool_access_check', 'worker_pool_cluster_access_check', 'worker_pool_import_canceled', 'infrastructure_plan_review', 'infrastructure_plan_authorization', 'infrastructure_plan_revoked', 'infrastructure_plan_apply', 'infrastructure_plan_apply_started', 'infrastructure_docker_observation')
               AND (?1 = '' OR kind = ?1 OR (?1 = 'repository_links'
                    AND kind IN ('repository_link_created', 'repository_link_removed', 'repository_link_scope_changed'))
                    OR (?1 = 'linux_package_batch_plan' AND kind = 'linux_package_batch_control')
                    OR (?1 = 'asset_scan_runs' AND kind IN ('scheduled_asset_scan', 'on_demand_asset_scan'))
                    OR (?14 <> 0 AND ?1 = 'vm_package_update' AND kind IN ('linux_dnf_approve','linux_dnf_verify','linux_dnf_apply_result'))
                    OR (?14 <> 0 AND ?1 = 'infrastructure_activity' AND kind IN
                        ('infrastructure_plan_review','infrastructure_plan_authorization','infrastructure_plan_revoked',
                         'infrastructure_plan_apply_started','infrastructure_plan_apply','infrastructure_docker_observation'))
                    OR (?1 = 'ssh_archive_release' AND substr(kind, 1, 12) = 'ssh_archive_'))
             UNION ALL
             SELECT id, CASE WHEN kind='check' AND json_extract(data, '$.label')='Rendered Argo Kustomize image pin'
                        THEN '{ARGO_KUSTOMIZE_RENDER}'
                        WHEN kind='check' AND json_extract(data, '$.label')='Rendered Argo Helm image pin'
                        THEN '{ARGO_HELM_RENDER}' ELSE kind END, NULL, NULL, data, change_id, created_at,
                    CASE WHEN substr(created_at, 5, 1) = '-' AND substr(created_at, 8, 1) = '-'
                         THEN replace(substr(created_at, 1, 19), ' ', 'T') ELSE '' END, 1, NULL, NULL, NULL
             FROM audit
             WHERE ((?1='' OR ?1='remediation_approved')
                    AND kind='transition' AND json_extract(data, '$.to')='approved')
                OR (?1 IN ('','{ARGO_KUSTOMIZE_RENDER}') AND kind='check'
                    AND json_extract(data, '$.label')='Rendered Argo Kustomize image pin'
                    AND json_extract(data, '$.argo_render.source_revision') IS NOT NULL)
                OR (?1 IN ('','{ARGO_HELM_RENDER}') AND kind='check'
                    AND json_extract(data, '$.label')='Rendered Argo Helm image pin'
                    AND json_extract(data, '$.argo_render.chart_revision') IS NOT NULL)
                OR ((?1='' OR ?1='remediation_assignment') AND kind='remediation_assignment')
                OR ((?1='' OR ?1='independent_verification') AND kind IN ('independent','independent_unavailable','independent_queued'))
                OR ((?1='' OR ?1='source_publication') AND kind IN ('export','publication_base_held','merge','merge_window_held','merge_scheduled','merge_schedule_started','merge_schedule_finished','merge_schedule_cancelled','merge_schedule_recovered','merge_confirmation_resumed','merge_confirmation_stopped','merge_confirmation_waiting','merge_confirmation_finished')
                    AND (kind='publication_base_held' OR COALESCE(json_extract(data, '$.url'), json_extract(data, '$.binding.url')) <> ''))
                OR ((?1='' OR ?1='registry_cleanup') AND kind IN (
                    'registry_cleanup.awaiting_approval','registry_cleanup.queued',
                    'registry_cleanup.verified','registry_cleanup.failed','registry_cleanup.cancelled'
                ))
                OR ((?1='' OR ?1='binary_installation') AND (
                    kind='binary_installation_unavailable'
                    OR (kind='check' AND json_extract(data, '$.phase')='binary_installation')
                ))
                OR ((?1='' OR ?1='vm_package_update') AND kind IN (
                    'vm_package.apply_queued','vm_package.verified','vm_package.unverified','vm_package.reboot_observed','vm_package.reboot_recovered',
                    'vm_package.closed_unverified','vm_package.failed','vm_package.cancelled'
                ))
                OR ((?1='' OR ?1='vm_package_update') AND kind='vm_package.plan_queued'
                    AND (json_extract(data, '$.health_clearance.attempt') IS NOT NULL OR json_extract(data, '$.rollback_of') IS NOT NULL))
                OR ((?1='' OR ?1='vm_package_update') AND kind='vm_package.awaiting_approval'
                    AND COALESCE(json_extract(data, '$.result'), '') <> '')
                OR ((?1='' OR ?1='account_access') AND change_id='auth'
                    AND kind IN ('account.created','account.updated','sessions.revoked','password.changed',
                                 'identity.linked','identity.unlinked','provider.saved','provider.removed','setup.claimed','public_origin.changed'))
                OR (?1 IN ('','rollout','{KUBERNETES_ROLLOUT}') AND (
                    kind IN ('rollout_check','rollout_unavailable','rollout_scope_rejected','staged_kubernetes_target_authorized','staged_kubernetes_target_revoked') OR
                    (kind='check' AND json_extract(data, '$.label')='Kubernetes running image')
                ))
                OR ((?1='' OR ?1='rollout') AND (
                    kind='release_tracking' OR
                    (kind='check' AND json_extract(data, '$.label') IN
                     ('Rebuilt image scan','Running Docker image','Rollback Docker image','Docker target health','Restore previous Docker state','{docker_cancel}')) OR
                    (kind='transition' AND json_extract(data, '$.to') IN
                     ('monitoring','rolling_out','deployed','rolling_back','rolled_back'))
                ))
                OR (?1 IN ('','rollout','release_polling_requested') AND kind='release_polling_requested')
                OR (?1 IN ('','rollout','release_polling_settings_saved') AND kind='release_polling_settings_saved')
                OR (?1 IN ('','rollout','rollout_schedule') AND kind='rollout_schedule')
             UNION ALL
             SELECT 'policy:' || p.repository_id || ':' || CAST(p.revision AS TEXT),
                    'approval_policy_saved', p.actor, p.saved_at, p.data, NULL, NULL,
                    {policy_time}, 2, p.repository_id, p.revision, a.name
             FROM approval_policy_history p LEFT JOIN assets a ON a.id = p.repository_id
             WHERE ?1 = '' OR ?1 = 'approval_policy_saved'
         ) AS audit
         WHERE (?14 = 0 OR (
               kind IN ('linux_inventory_collection','on_demand_asset_scan','scheduled_asset_scan',
                        'export','publication_base_held','merge',
                        'argo_sync_observed',
                        'independent','independent_queued','independent_unavailable',
                        'rollout_check','rollout_unavailable','rollout_scope_rejected','release_tracking',
                        'ssh_archive_stage','ssh_archive_authorize','ssh_archive_rollback_authorize',
                        'ssh_archive_revoke','ssh_archive_activate','ssh_archive_observe',
                        'vm_package.apply_queued','vm_package.verified','vm_package.unverified','vm_package.failed',
                        'vm_package.closed_unverified','vm_package.cancelled',
                        'infrastructure_plan_review','infrastructure_plan_authorization','infrastructure_plan_revoked',
                        'infrastructure_plan_apply_started','infrastructure_plan_apply','infrastructure_docker_observation',
                        'linux_dnf_approve','linux_dnf_verify','linux_dnf_apply_result')
                 OR (kind='transition' AND json_extract(data, '$.to')='approved')
                 OR (kind='check' AND json_extract(data, '$.label') IN
                     ('Kubernetes running image','Running Docker image','Rollback Docker image',
                      'Docker target health','Restore previous Docker state'))
             ))
           AND (?18 = 'null' OR EXISTS (
               SELECT 1 FROM assets repository_asset
               WHERE repository_asset.kind='repository'
                 AND repository_asset.id IN (SELECT value FROM {approved_repositories} AS granted)
                 AND repository_asset.id = CASE
                     WHEN (audit.kind='transition' AND json_extract(audit.data, '$.to')='approved')
                       OR (?19 = 1 AND audit.kind IN ('independent','independent_queued','independent_unavailable')) THEN (
                         SELECT c.asset_id FROM changes c WHERE c.id=audit.change_id
                     )
                     WHEN audit.kind IN ('on_demand_asset_scan','scheduled_asset_scan') THEN json_extract(audit.data, '$.asset')
                 END
           ))
           AND (?15 = '' OR id = ?15 OR
                COALESCE(NULLIF(change_id, ''), NULLIF(json_extract(data, '$.asset'), ''),
                         NULLIF(json_extract(data, '$.connection'), ''), id) = ?15
                OR (?18 <> 'null' AND ((kind='transition' AND json_extract(data, '$.to')='approved')
                    OR (?19 = 1 AND kind IN ('independent','independent_queued','independent_unavailable')))
                    AND EXISTS (SELECT 1 FROM changes c WHERE c.id=audit.change_id AND c.asset_id=?15))
                OR (kind IN ('linux_dnf_verify','linux_dnf_apply_result') AND
                    length(?15) IN (24,32,64) AND json_extract(data, '$.approval') = ?15)
                OR (substr(kind, 1, 12) = 'ssh_archive_' AND length(?15) IN (24,32,64)
                    AND ?15 IN (json_extract(data, '$.stage'), json_extract(data, '$.authorization'),
                                json_extract(data, '$.activation'), json_extract(data, '$.rollback_of')))
                OR (substr(kind, 1, 15) = 'infrastructure_' AND (
                    (length(?15) IN (24,32,64) AND ?15 IN (json_extract(data, '$.repository'),
                        json_extract(data, '$.review'), json_extract(data, '$.authorization'),
                        json_extract(data, '$.started'), json_extract(data, '$.apply_report'),
                        json_extract(data, '$.apply'), json_extract(data, '$.rollback_of')))
                    OR (length(?15) IN (40,64) AND lower(?15) = ?15 AND json_extract(data, '$.revision') = ?15)
                    OR (?16 <> '' AND ?16 IN (json_extract(data, '$.digest'), json_extract(data, '$.binary_digest')))
                ))
                OR (kind='release_tracking' AND json_extract(data, '$.status')='verified'
                    AND length(?15) IN (40,64) AND lower(?15) = ?15
                    AND (?15 IN (json_extract(data, '$.build_revision'), json_extract(data, '$.infrastructure_revision'))
                        OR EXISTS (SELECT 1 FROM {release_source_revisions} AS source
                            WHERE json_extract(source.value, '$.revision') = ?15)))
                OR (length(?15) IN (40,64) AND lower(?15) = ?15 AND (
                    (kind IN ('export','publication_base_held','merge') AND json_extract(data, '$.head') = ?15)
                    OR (kind IN ('export','publication_base_held') AND json_extract(data, '$.base_revision') = ?15)
                    OR (kind='merge' AND CAST(json_extract(data, '$.confirmed') AS TEXT) IN ('1','true')
                        AND json_extract(data, '$.merge_commit') = ?15)
                    OR (kind='argo_sync_observed' AND EXISTS (
                        SELECT 1 FROM {sync_revisions} AS revision WHERE revision.type = 'text' AND revision.value = ?15
                    ))
                ))
                OR (?16 <> '' AND (
                    ({review_image}) = 'sha256:' || ?16
                    OR substr(({review_image}), length(({review_image})) - 71) = '@sha256:' || ?16
                    OR (kind IN ('export','independent','transition') AND json_extract(data, '$.patch_sha256') = ?16)
                    OR (kind IN ('independent','transition') AND json_extract(data, '$.binary_sha256') = ?16)
                    OR (substr(kind, 1, 12) = 'ssh_archive_' AND
                        ?16 IN (json_extract(data, '$.digest'), json_extract(data, '$.runtime_sha256')))
                )))
           AND (?4 = '' OR sort_time >= ?4)
           AND (?5 = '' OR (sort_time <> '' AND sort_time <= ?5))
           AND (?6 = '' OR COALESCE(NULLIF(actor, ''), NULLIF(json_extract(data, '$.actor'), ''), 'Unknown') = ?6)
           AND (?7 = '' OR change_id = ?7 AND change_id NOT IN ('auth','registry-cleanup')
                OR kind = '{ARGO_KUSTOMIZE_RENDER}' AND
                    ?7 IN (id, json_extract(data, '$.argo_render.source_revision'), json_extract(data, '$.argo_render.deployment_revision'))
                OR kind = '{ARGO_HELM_RENDER}' AND
                    ?7 IN (id, json_extract(data, '$.argo_render.chart_revision'), json_extract(data, '$.argo_render.values_revision'),
                        json_extract(data, '$.argo_render.candidate_values_revision'), json_extract(data, '$.argo_render.deployment_revision'))
                OR repository = ?7 OR repository_name = ?7
                OR kind IN ('independent','transition') AND (?7 = json_extract(data, '$.binary_sha256')
                    OR ?7 = 'sha256:' || json_extract(data, '$.binary_sha256'))
                OR kind = 'approval_policy_saved' AND id = ?7
                OR kind = 'transition' AND json_extract(data, '$.to') = 'approved'
                   AND EXISTS (SELECT 1 FROM changes c WHERE c.id = audit.change_id
                        AND ('policy:' || c.asset_id || ':' || CAST(json_extract(audit.data, '$.policy.revision') AS TEXT) = ?7
                            OR c.asset_id = ?7 AND EXISTS (
                                SELECT 1 FROM assets a WHERE a.id = c.asset_id AND a.kind = 'repository'
                            )))
                OR kind IN ('repository_merge_window', 'repository_inventory_worker', 'repository_scan_pool_changed', 'cluster_inventory_worker', 'registry_inventory_worker', 'linux_inventory_worker', 'docker_inventory_worker', 'repository_inventory_canceled','helm_pin_mapping_changed', 'argo_kustomize_pin_mapping_changed', 'argo_helm_pin_mapping_changed') AND json_extract(data, '$.connection') = ?7
                OR kind IN ('asset_scan_schedule_changed','argo_sync_observed') AND json_extract(data, '$.asset') = ?7
                OR kind = 'linux_offline_inventory_import' AND (id = ?7 OR json_extract(data, '$.asset') = ?7)
                OR kind = 'argo_sync_observed' AND EXISTS (
                    SELECT 1 FROM {sync_revisions} AS revision WHERE revision.type = 'text' AND revision.value = ?7
                )
                OR kind IN ('linux_inventory_collection','cloud_delivery_discovery') AND (json_extract(data, '$.connection') = ?7 OR CAST(json_extract(data, '$.job') AS TEXT) = ?7)
                OR kind IN ('release_polling_requested','release_tracking') AND json_extract(data, '$.request') = ?7
                OR kind = 'release_tracking' AND id = ?7
                OR kind = 'release_tracking' AND json_extract(data, '$.status') = 'verified'
                   AND (json_extract(data, '$.build_revision') = ?7 OR json_extract(data, '$.image') = ?7
                        OR json_extract(data, '$.infrastructure_revision') = ?7
                        OR (length(?7) IN (40,64) AND lower(?7) = ?7
                            AND EXISTS (SELECT 1 FROM {release_source_revisions} AS source
                                WHERE json_extract(source.value, '$.revision') = ?7))
                        OR json_extract(data, '$.connection') = ?7 OR json_extract(data, '$.deployment_uid') = ?7)
                OR kind IN ('linux_host_configuration', 'linux_scan_schedule_changed', 'linux_dnf_simulate', 'linux_dnf_approve', 'linux_dnf_revoke', 'linux_dnf_apply', 'linux_dnf_worker_started', 'linux_dnf_apply_result', 'linux_dnf_verify', 'ssh_archive_stage', 'ssh_archive_authorize', 'ssh_archive_rollback_authorize', 'ssh_archive_revoke', 'ssh_archive_activate', 'ssh_archive_observe') AND json_extract(data, '$.connection') = ?7
                OR kind IN ('linux_dnf_simulate','linux_dnf_approve','linux_dnf_revoke','linux_dnf_batch', 'linux_dnf_batch_control', 'linux_dnf_batch_rollback', 'linux_dnf_batch_rollback_result','linux_dnf_apply','linux_dnf_worker_started','linux_dnf_apply_result','linux_dnf_verify')
                   AND (id = ?7 OR json_extract(data, '$.asset') = ?7
                        OR json_extract(data, '$.batch') = ?7 OR json_extract(data, '$.source_batch') = ?7
                       OR json_extract(data, '$.simulation') = ?7 OR json_extract(data, '$.approval') = ?7 OR json_extract(data, '$.execution') = ?7 OR json_extract(data, '$.rollback_of') = ?7)
                OR kind IN ('ssh_archive_stage', 'ssh_archive_authorize', 'ssh_archive_rollback_authorize', 'ssh_archive_revoke', 'ssh_archive_activate', 'ssh_archive_observe')
                   AND (id = ?7 OR json_extract(data, '$.stage') = ?7 OR json_extract(data, '$.authorization') = ?7 OR json_extract(data, '$.activation') = ?7 OR json_extract(data, '$.rollback_of') = ?7)
                OR (kind IN ('rollout_check','rollout_unavailable','rollout_scope_rejected','staged_kubernetes_target_authorized','staged_kubernetes_target_revoked') OR
                    kind='check' AND json_extract(data, '$.label')='Kubernetes running image')
                   AND (id = ?7 OR json_extract(data, '$.connection') = ?7 OR json_extract(data, '$.image') = ?7
                        OR json_extract(data, '$.worker_pool') = ?7 OR json_extract(data, '$.worker_installation') = ?7
                        OR json_extract(data, '$.deployment_uid') = ?7
                        OR EXISTS (SELECT 1 FROM {ready_pods} AS pod WHERE pod.type = 'text' AND pod.value = ?7))
                OR kind IN ('scheduled_asset_scan','on_demand_asset_scan')
                   AND (json_extract(data, '$.asset') = ?7 OR json_extract(data, '$.cluster_connection') = ?7
                        OR CAST(json_extract(data, '$.cluster_job') AS TEXT) = ?7
                        OR json_extract(data, '$.image_reference') = ?7)
                OR kind='check' AND json_extract(data, '$.label')='{docker_cancel}'
                   AND CAST(json_extract(data, '$.job') AS TEXT) = ?7
                OR kind IN ('scheduled_asset_scan','on_demand_asset_scan','independent','independent_unavailable','independent_queued')
                   AND CAST(json_extract(data, '$.job') AS TEXT) = ?7
                OR (kind IN ('merge_scheduled','merge_schedule_started','merge_schedule_finished','merge_schedule_cancelled','merge_schedule_recovered','merge_confirmation_resumed','merge_confirmation_stopped','merge_confirmation_waiting','merge_confirmation_finished')
                    AND (json_extract(data, '$.connection') = ?7
                        OR CAST(json_extract(data, '$.job') AS TEXT) = ?7
                        OR CAST(json_extract(data, '$.confirmation_job') AS TEXT) = ?7
                        OR (length(?7) IN (40,64) AND json_extract(data, '$.merge_commit') = ?7)))
                OR kind = 'public_origin.changed' AND (?7 = 'public_origin' OR json_extract(data, '$.origin') = ?7)
                OR kind = 'linux_package_batch_control' AND json_extract(data, '$.batch') = ?7
                OR kind = 'linux_package_batch_plan' AND (id = ?7 OR json_extract(data, '$.package') = ?7)
                OR kind = 'fleet_campaign' AND json_extract(data, '$.campaign') = ?7
                OR kind = 'runtime_setting_saved' AND json_extract(data, '$.setting') = ?7
                OR kind IN ('export','publication_base_held') AND (json_extract(data, '$.repository') = ?7 OR json_extract(data, '$.base_revision') = ?7)
                OR kind IN ('export','publication_base_held','merge') AND json_extract(data, '$.head') = ?7
                OR kind = 'merge' AND CAST(json_extract(data, '$.confirmed') AS TEXT) IN ('1','true')
                   AND json_extract(data, '$.merge_commit') = ?7
                OR kind = 'registry_cleanup_worker' AND json_extract(data, '$.host') = ?7
                OR substr(kind,1,17) = 'registry_cleanup.'
                   AND (json_extract(data, '$.id') = ?7 OR json_extract(data, '$.host') = ?7
                        OR json_extract(data, '$.repository') = ?7 OR json_extract(data, '$.digest') = ?7)
                OR substr(kind,1,11) = 'vm_package.'
                   AND (json_extract(data, '$.asset') = ?7 OR json_extract(data, '$.package') = ?7)
                OR kind IN ('account.created','account.updated','sessions.revoked','password.changed','identity.linked','identity.unlinked','setup.claimed')
                   AND json_extract(data, '$.account') = ?7
                OR kind IN ('provider.saved','provider.removed','identity.linked','identity.unlinked')
                   AND json_extract(data, '$.provider') = ?7
                OR kind = 'jenkins_credential_changed' AND json_extract(data, '$.server') = ?7
                OR kind = 'registry_host_credential_changed' AND json_extract(data, '$.host') = ?7
                OR kind IN ('worker_pool_changed','worker_pool_access_check','worker_pool_cluster_access_check','worker_pool_import_canceled') AND (json_extract(data, '$.pool') = ?7
                    OR json_extract(data, '$.connection') = ?7
                    OR json_extract(data, '$.check') = ?7
                    OR json_extract(data, '$.worker_installation') = ?7)
                OR kind IN ('registry_scan_pool_changed','kubernetes_inventory_pool_changed','kubernetes_rollout_pool_changed') AND ?7 IN (json_extract(data, '$.connection'),
                    json_extract(data, '$.before'), json_extract(data, '$.after'))
                OR kind = 'repository_scan_pool_changed'
                   AND ?7 IN (json_extract(data, '$.before'), json_extract(data, '$.after'))
                OR kind IN ('registry_pool_scan','kubernetes_pool_inventory') AND ?7 IN (json_extract(data, '$.connection'),
                    json_extract(data, '$.worker_pool'), json_extract(data, '$.worker_installation'), CAST(json_extract(data, '$.job') AS TEXT))
                OR kind = 'repository_inventory_canceled'
                   AND ?7 IN (json_extract(data, '$.worker_pool'), json_extract(data, '$.worker'), CAST(json_extract(data, '$.job') AS TEXT))
                OR kind IN ('linux_group_inventory_refresh','linux_group_package_scan','linux_inventory_collection','on_demand_asset_scan','scheduled_asset_scan')
                   AND (json_extract(data, '$.worker_pool') = ?7 OR json_extract(data, '$.worker_installation') = ?7)
                OR kind = 'ansible_inventory_import' AND (id = ?7 OR json_extract(data, '$.group') = ?7
                    OR ?7 IN (json_extract(data, '$.source.worker_pool'), json_extract(data, '$.source.worker_installation'))
                    OR json_extract(data, '$.source.connection') = ?7
                    OR EXISTS (SELECT 1 FROM {imported_hosts} AS imported
                        WHERE json_extract(imported.value, '$.id') = ?7)
                    OR EXISTS (SELECT 1 FROM {updated_import_hosts} AS updated
                        WHERE json_extract(updated.value, '$.id') = ?7))
                OR kind IN ('linux_host_configuration','linux_scan_schedule_changed') AND json_extract(data, '$.group_request') = ?7
                OR kind IN ('linux_group_inventory_refresh','linux_group_package_scan')
                   AND (id = ?7 OR json_extract(data, '$.group') = ?7 OR json_extract(data, '$.import') = ?7)
                OR kind IN ('linux_inventory_collection','on_demand_asset_scan') AND EXISTS (
                    SELECT 1 FROM operational_audit parent WHERE parent.id = ?7
                      AND ((parent.kind = 'linux_group_inventory_refresh' AND audit.kind = 'linux_inventory_collection')
                        OR (parent.kind = 'linux_group_package_scan' AND audit.kind = 'on_demand_asset_scan'))
                      AND EXISTS (SELECT 1 FROM {group_jobs} AS child
                        WHERE CAST(json_extract(child.value, '$.job') AS TEXT) = CAST(json_extract(audit.data, '$.job') AS TEXT))
                )
                OR kind IN ('linux_group_assign_credential','linux_group_scan_schedule') AND (id = ?7 OR json_extract(data, '$.group') = ?7 OR json_extract(data, '$.import') = ?7)
                OR kind IN ('repository_link_created','repository_link_removed','repository_link_scope_changed')
                   AND (json_extract(data, '$.asset') = ?7 OR json_extract(data, '$.repository') = ?7)
                OR kind IN ('infrastructure_plan_review', 'infrastructure_plan_authorization', 'infrastructure_plan_revoked', 'infrastructure_plan_apply', 'infrastructure_plan_apply_started', 'infrastructure_docker_observation')
                   AND (id = ?7 OR json_extract(data, '$.repository') = ?7)
                OR kind = 'infrastructure_plan_apply' AND json_extract(data, '$.review') = ?7
                OR kind = 'infrastructure_docker_observation' AND json_extract(data, '$.apply') = ?7)
           AND (?8 = '' OR kind IN ('repository_link_created','repository_link_removed','repository_link_scope_changed')
                AND json_extract(data, '$.provisioning_file') = ?8)
           AND (?9 = '' OR json_extract(data, '$.outcome') = ?9
                OR (?9 = 'attention' AND json_extract(data, '$.outcome') IN ('held','unconfirmed','unverified','failed')))
           AND (?10 = '' OR (kind = 'argo_sync_observed' AND json_extract(data, '$.asset') = ?10)
                OR (kind = 'release_tracking' AND json_extract(data, '$.status') = 'verified'
                    AND (json_extract(data, '$.infrastructure_revision') = COALESCE(NULLIF(?15,''), ?7)
                        OR EXISTS (SELECT 1 FROM {release_source_revisions} AS source
                            WHERE json_extract(source.value, '$.revision') = COALESCE(NULLIF(?15,''), ?7)))
                    AND EXISTS (
                        SELECT 1 FROM operational_audit sync
                        WHERE sync.kind = 'argo_sync_observed' AND json_extract(sync.data, '$.asset') = ?10
                          AND json_extract(sync.data, '$.context') = json_extract(audit.data, '$.context')
                          AND json_extract(sync.data, '$.namespace') = json_extract(audit.data, '$.application_namespace')
                          AND json_extract(sync.data, '$.application') = json_extract(audit.data, '$.application')
                    )))
           AND (?11 = '' OR (kind IN ('on_demand_asset_scan','scheduled_asset_scan') AND json_extract(data, '$.outcome') = ?11))
           AND (?12 = '' OR (kind = 'on_demand_asset_scan' AND json_extract(data, '$.cluster_connection') = ?12))
           AND (?13 = '' OR (kind IN ('on_demand_asset_scan','scheduled_asset_scan') AND json_extract(data, '$.docker_target.daemon') = ?13))
           AND (?17 = '' OR (kind = 'independent' AND change_id = COALESCE(NULLIF(?15,''), ?7)
                              AND json_extract(data, '$.patch_sha256') = ?17))
           AND (?20 = '' OR EXISTS (
               SELECT 1 FROM assets scoped_repository WHERE scoped_repository.id = ?20
                  AND scoped_repository.kind = 'repository'
                  AND (scoped_repository.id = audit.repository
                       OR EXISTS (SELECT 1 FROM changes c WHERE c.id = audit.change_id
                                   AND c.asset_id = scoped_repository.id)
                       OR (audit.kind IN ('on_demand_asset_scan','scheduled_asset_scan','asset_scan_schedule_changed')
                           AND json_extract(audit.data, '$.asset') = scoped_repository.id)
                       OR (audit.kind IN ('infrastructure_plan_review','infrastructure_plan_authorization',
                                          'infrastructure_plan_revoked','infrastructure_plan_apply',
                                          'infrastructure_plan_apply_started','infrastructure_docker_observation',
                                          'repository_link_created','repository_link_removed','repository_link_scope_changed')
                           AND json_extract(audit.data, '$.repository') = scoped_repository.id))
           ))
         ORDER BY sort_time DESC NULLS LAST, revision DESC NULLS LAST,
                  CASE WHEN kind IN ('linux_group_inventory_refresh','linux_group_package_scan') THEN (
                      SELECT MAX(CAST(json_extract(job.value, '$.job') AS BIGINT))
                      FROM {audit_group_jobs} AS job
                  ) END DESC NULLS LAST,
                  id DESC, source DESC LIMIT ?2 OFFSET ?3"
        ),
        &[&kind, &limit, &offset, &lower, &upper, &actor_filter, &admin_target, &file_filter, &zip_outcome, &argo_asset, &scan_outcome, &scan_cluster, &scan_daemon, &review_only, &review_target, &review_sha256, &patch_filter, &repositories_json, &scoped_verification, &repository_scope],
        |row| {
            let id: String = row.get(0)?;
            let kind: String = row.get(1)?;
            let stored_actor: Option<String> = row.get(2)?;
            let epoch: Option<i64> = row.get(3)?;
            let raw: String = row.get(4)?;
            let data: Value = serde_json::from_str(&raw)?;
            let change: Option<String> = row.get(5)?;
            let change = change.filter(|id| !matches!(id.as_str(), "auth" | "registry-cleanup"));
            let timestamp: Option<String> = row.get(6)?;
            let repository: Option<String> = row.get(7)?;
            let revision: Option<i64> = row.get(8)?;
            let repository_name: Option<String> = row.get(9)?;
            let authorization_revocation: Option<String> = row.get(10)?;
            let linux_host: Option<String> = row.get(11)?;
            let scan_cluster: Option<String> = row.get(12)?;
            let actor = stored_actor
                .as_deref()
                .filter(|actor| !actor.is_empty())
                .or_else(|| data["actor"].as_str().filter(|actor| !actor.is_empty()))
                .unwrap_or("Unknown");
            let created_at = epoch.or_else(|| {
                timestamp
                    .as_deref()
                    .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                    .map(|time| time.timestamp())
            });
            if review_only {
                return Ok(review_entry(
                    &id,
                    &kind,
                    &data,
                    change.as_deref(),
                    actor,
                    created_at,
                    can_view_independent_verification,
                ));
            }
            let field = |key| data[key].as_str().unwrap_or("");
            let vm_package = kind.starts_with("vm_package.");
            let asset = vm_package.then(|| field("asset")).filter(|id| crate::server::asset_id(id));
            let package = vm_package.then(|| field("package"));
            let cleanup = kind.starts_with("registry_cleanup.").then(|| field("id"));
            let repository_link = matches!(kind.as_str(), "repository_link_created" | "repository_link_removed" | "repository_link_scope_changed");

            let target = match kind.as_str() {
                "registry_cleanup_worker" => field("host").to_owned(),
                "repository_merge_window" | "repository_inventory_worker" | "repository_scan_pool_changed" | "cluster_inventory_worker" | "registry_inventory_worker" | "linux_inventory_worker" | "docker_inventory_worker" | "repository_inventory_canceled" | HELM_MAPPING | ARGO_KUSTOMIZE_MAPPING | ARGO_HELM_MAPPING => field("connection").to_owned(),
                crate::maintenance_schedules::SAVE | crate::maintenance_schedules::ARCHIVE => field("name").to_owned(),
                "linux_dnf_batch" => id.clone(),
                "linux_dnf_batch_control" | "linux_dnf_batch_rollback" | "linux_dnf_batch_rollback_result" => field("batch").to_owned(),
                crate::linux_hosts::BATCH_PLAN => field("package").to_owned(),
                crate::linux_hosts::BATCH_CONTROL => field("batch").to_owned(),
                crate::linux_hosts::HEALTH_REFRESH => data["hosts"].as_array().into_iter().flatten()
                    .filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
                _ if cleanup.is_some() => cleanup.unwrap_or_default().to_owned(),
                "approval_policy_saved" => repository.clone().unwrap_or_default(),
                "infrastructure_plan_review" | "infrastructure_plan_authorization" | "infrastructure_plan_revoked" | "infrastructure_plan_apply" | "infrastructure_plan_apply_started" | "infrastructure_docker_observation" => field("repository").to_owned(),
                "fleet_campaign" => field("campaign").to_owned(),
                "runtime_setting_saved" => field("setting").to_owned(),
                "asset_scan_schedule_changed" | "scheduled_asset_scan" | "on_demand_asset_scan" | ARGO_SYNC | crate::linux_hosts::offline::AUDIT => field("asset").to_owned(),
                crate::linux_hosts::INVENTORY_AUDIT | crate::delivery_discovery::cloud::AUDIT | crate::registry_settings::POOL_SCAN_AUDIT | crate::registry_settings::POOL_CHANGE_AUDIT | crate::cluster_settings::POOL_AUDIT | crate::cluster_settings::POOL_CHANGE_AUDIT | crate::cluster_settings::ROLLOUT_POOL_AUDIT => field("connection").to_owned(),
                "linux_host_configuration" | "linux_scan_schedule_changed" | "linux_dnf_simulate" | "linux_dnf_approve" | "linux_dnf_revoke" | "linux_dnf_apply" | "linux_dnf_worker_started" | "linux_dnf_apply_result" | "linux_dnf_verify" | "ssh_archive_stage" | "ssh_archive_authorize" | "ssh_archive_rollback_authorize" | "ssh_archive_revoke" | "ssh_archive_activate" | "ssh_archive_observe" => field("connection").to_owned(),
                "worker_pool_changed" | "worker_pool_access_check" | "worker_pool_import_canceled" | crate::kubernetes::discovery::check::POOL_CLUSTER_AUDIT => field("pool").to_owned(),
                "provider.saved" | "provider.removed" => field("provider").to_owned(),
                "public_origin.changed" => "public_origin".to_owned(),
                "setup.claimed" | "password.changed" | "identity.linked" | "identity.unlinked"
                | "account.created" | "account.updated" | "sessions.revoked" => field("account").to_owned(),
                crate::linux_hosts::GROUP_CREDENTIAL | crate::linux_hosts::GROUP_REFRESH | crate::linux_hosts::GROUP_SCAN | crate::linux_hosts::scan_schedules::GROUP_SCHEDULE
                    if data["import"].is_string() => field("import").to_owned(),
                "ansible_inventory_import" | crate::linux_hosts::GROUP_REFRESH | crate::linux_hosts::GROUP_SCAN | crate::linux_hosts::GROUP_CREDENTIAL | crate::linux_hosts::scan_schedules::GROUP_SCHEDULE => field("group").to_owned(),
                "jenkins_credential_changed" => field("server").to_owned(),
                "registry_host_credential_changed" => field("host").to_owned(),
                "repository_link_created" | "repository_link_removed" | "repository_link_scope_changed" => format!(
                    "{} · {} · {}{}{}",
                    field("asset"),
                    field("relationship"),
                    field("repository"),
                    data["provisioning_file"].as_str().filter(|file| !file.is_empty())
                        .map_or_else(String::new, |file| format!(" · {file}")),
                    data["provisioning_revision"].as_str()
                        .map_or_else(String::new, |revision| format!(" · {revision}"))
                ),
                _ => change.clone().unwrap_or_default(),
            };
            let (event, mut outcome) = event_summary(&kind, &data);
            add_executable_digest(&mut outcome, &kind, &data);
            if matches!(kind.as_str(), "scheduled_asset_scan" | "on_demand_asset_scan")
                && let (Some(context), Some(daemon)) = (data["docker_target"]["context"].as_str(), data["docker_target"]["daemon"].as_str())
            {
                outcome.push_str(&format!(" · Docker context {context} · Expected daemon {daemon}"));
            }
            if matches!(kind.as_str(), "on_demand_asset_scan" | "scheduled_asset_scan" | "linux_inventory_collection" | crate::registry_settings::POOL_SCAN_AUDIT | crate::cluster_settings::POOL_AUDIT) && !field("worker_installation").is_empty() {
                outcome.push_str(&format!(" · Worker installation {}", field("worker_installation")));
            }
            if matches!(kind.as_str(), "on_demand_asset_scan" | "scheduled_asset_scan" | "linux_inventory_collection" | "linux_group_inventory_refresh" | "linux_group_package_scan" | crate::registry_settings::POOL_SCAN_AUDIT | crate::cluster_settings::POOL_AUDIT) && !field("worker_pool").is_empty() {
                outcome.push_str(&format!(" · Worker pool {}", field("worker_pool")));
            }
            let retry_of = scan_retry_of(&kind, &data);
            if let Some(original) = retry_of {
                outcome.push_str(&format!(" · Retry of scan job {original}"));
            }
            if kind == "on_demand_asset_scan" && data["cluster_job"].is_number() && !field("image_reference").is_empty() {
                outcome.push_str(&format!(" · Image {}", field("image_reference")));
                if !field("platform").is_empty() {
                    outcome.push_str(&format!(" · Platform {}", field("platform")));
                }
                if crate::onboarding::allowed_id(field("cluster_connection")) {
                    outcome.push_str(&format!(" · Cluster connection {}", field("cluster_connection")));
                }
            }
            if kind == "release_tracking" && data["status"] == "verified" {
                if ["context", "namespace", "deployment", "container"].iter().all(|key| !field(key).is_empty()) {
                    outcome.push_str(&format!(" · {}/{}/{}/{}", field("context"), field("namespace"), field("deployment"), field("container")));
                }
                if !field("application_namespace").is_empty() && !field("application").is_empty() {
                    outcome.push_str(&format!(" · Argo CD Application {}/{}", field("application_namespace"), field("application")));
                }
                if let Some(number) = data["build_number"].as_u64() {
                    outcome.push_str(&format!(" · Jenkins build #{number}"));
                }
                for (key, label) in [("build_revision", "Build revision"), ("image", "Verified image")] {
                    if let Some(value) = data[key].as_str() {
                        outcome.push_str(&format!(" · {label} {value}"));
                    }
                }
                if let Some(revision) = data["infrastructure_revision"].as_str() {
                    if let Some(manifest) = data["infrastructure_manifest"].as_str() {
                        outcome.push_str(&format!(" · Infrastructure pin {manifest} at {revision}"));
                    } else {
                        outcome.push_str(&format!(" · Infrastructure revision {revision}"));
                    }
                }
                for source in data["argo_source_revisions"].as_array().into_iter().flatten() {
                    if let (Some(position), Some(revision)) = (source["position"].as_u64(), source["revision"].as_str()) {
                        outcome.push_str(&format!(" · Argo CD source {position} revision {revision}"));
                    }
                }
                if let (Some(ready), Some(expected)) = (data["ready"].as_u64(), data["expected"].as_u64()) {
                    outcome.push_str(&format!(" · {ready}/{expected} replicas ready"));
                }
                if !field("deployment_uid").is_empty() {
                    outcome.push_str(&format!(" · Deployment UID {}", field("deployment_uid")));
                }
            }
            if kind == "transition" && data["to"] == "approved"
                && let Some(independent) = data["policy"]["independent"].as_bool()
            {
                if let Some(revision) = data["policy"]["revision"].as_i64() {
                    outcome.push_str(&format!(" · Policy revision {revision}"));
                } else {
                    outcome.push_str(" · Repository policy");
                }
                outcome.push_str(if independent {
                    " · Independent verification required"
                } else {
                    " · Independent verification optional"
                });
            }
            if matches!(kind.as_str(), "scheduled_asset_scan" | "on_demand_asset_scan")
                && data["outcome"] == "failed"
                && let Some(reason) = data["failure_reason"].as_str()
            {
                outcome.push_str(" · ");
                outcome.push_str(reason);
            }
            if matches!(kind.as_str(), "export" | "publication_base_held")
                && let Some(base_revision) = data["base_revision"].as_str()
            {
                outcome.push_str(if kind == "export" { " · Verified base " } else { " · Expected base " });
                outcome.push_str(base_revision);
            }
            if matches!(kind.as_str(), "export" | "merge")
                && let Some(head) = data["head"].as_str().filter(|head| crate::publication::commit_id(head))
            {
                outcome.push_str(&format!(" · Published head {head}"));
            }
            if kind == "merge" && data["confirmed"] == true
                && let Some(commit) = data["merge_commit"].as_str().filter(|commit| crate::publication::commit_id(commit))
            {
                outcome.push_str(&format!(" · Merge commit {commit}"));
            }
            if kind == crate::linux_hosts::GROUP_CREDENTIAL {
                let count = data["hosts"].as_array().map_or(0, Vec::len);
                let action = if data["rotation"] == true { "Rotated SSH credential on" } else { "Assigned SSH credential to" };
                outcome = format!("{action} {count} {}", if count == 1 { "host" } else { "hosts" });
            }
            if kind == "linux_host_configuration" {
                let changed = data["changed_settings"].as_array().into_iter().flatten()
                    .filter_map(Value::as_str).collect::<Vec<_>>();
                if !changed.is_empty() {
                    outcome.push_str(" · ");
                    outcome.push_str(&changed.join(", "));
                }
                if let (Some(previous), Some(current)) = (data["previous_groups"].as_array(), data["groups"].as_array()) {
                    let group_list = |groups: &[Value]| {
                        let names = groups.iter().filter_map(Value::as_str).collect::<Vec<_>>();
                        if names.is_empty() { "none".to_owned() } else { names.join(", ") }
                    };
                    outcome.push_str(&format!(" · {} → {}", group_list(previous), group_list(current)));
                }
            }
            if kind == "rollout_schedule"
                && let Some(at) = data["details"]["not_before"].as_i64().and_then(|at| chrono::DateTime::from_timestamp(at, 0))
            {
                outcome.push_str(&format!(" · Earliest {}", at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)));
            }
            if kind == "rollout_schedule" {
                if let Some(worker) = data["details"]["worker_installation"].as_str().filter(|id| crate::queue::valid_installation(id)) {
                    outcome.push_str(&format!(" · Worker installation {worker}"));
                }
                if let Some(daemon) = data["details"]["docker_daemon_id"].as_str().filter(|id| crate::deployment::valid_docker_daemon_id(id)) {
                    outcome.push_str(&format!(" · Docker daemon {daemon}"));
                }
            }
            if kind == "check" && data["label"] == "Rebuilt image scan" && !field("docker_daemon_id").is_empty() {
                outcome.push_str(&format!(" · Docker daemon {}", field("docker_daemon_id")));
            }
            if kind == "check" && data["label"] == docker_cancel
                && let Some(job) = data["job"].as_i64()
            {
                outcome.push_str(&format!(" · Job {job}"));
            }
            if kind == "check" && is_docker_rollout_check(&data) {
                for (key, label) in [("container_id", "Container"), ("docker_daemon_id", "Docker daemon"), ("observed_image", "Image"), ("health", "Health")] {
                    if !field(key).is_empty() {
                        outcome.push_str(&format!(" · {label} {}", field(key)));
                    }
                }
            }
            let kubernetes_rollout = matches!(kind.as_str(), "rollout_check" | "rollout_unavailable" | crate::kubernetes::SCOPE_REJECTED | crate::kubernetes::STAGED_TARGET_AUTHORIZED | crate::kubernetes::STAGED_TARGET_REVOKED)
                || kind == "check" && data["label"] == "Kubernetes running image";
            if kubernetes_rollout && ["context", "namespace", "deployment", "container"]
                .iter().all(|key| !field(key).is_empty())
            {
                outcome = format!("{outcome} · {}/{}/{}/{}", field("context"), field("namespace"), field("deployment"), field("container"));
            }
            if kubernetes_rollout {
                if let Some(revision) = data["argo_chart"]["chart_revision"].as_str().filter(|value| crate::committed::revision_id(value)) {
                    outcome.push_str(&format!(" · Reconciled chart commit {revision}"));
                }
                if let Some(image) = data["image"].as_str().filter(|image| !image.is_empty()) {
                    outcome.push_str(&format!(" · Expected image {image}"));
                }
                if let (Some(ready), Some(expected)) = (data["ready"].as_u64(), data["expected"].as_u64()) {
                    outcome.push_str(&format!(" · {ready}/{expected} replicas ready at expected digest"));
                }
                if let Some(generation) = data["generation"].as_u64() {
                    outcome.push_str(&format!(" · Deployment generation {generation}"));
                }
                for (key, label) in [("deployment_uid", "Deployment UID"), ("resource_version", "Resource version")] {
                    if let Some(value) = data[key].as_str().filter(|value| !value.is_empty()) {
                        outcome.push_str(&format!(" · {label} {value}"));
                    }
                }
                if let Some(pods) = data["ready_pod_uids"].as_array() {
                    let uids = pods.iter().filter_map(Value::as_str).filter(|uid| !uid.is_empty()).collect::<Vec<_>>();
                    if !uids.is_empty() {
                        outcome.push_str(&format!(" · Ready Pod UIDs {}", uids.join(", ")));
                    }
                }
            }
            let health_evidence = match kind.as_str() {
                "vm_package.reboot_observed" | "vm_package.reboot_recovered" => Some(&data),
                "vm_package.plan_queued" => Some(&data["health_clearance"]),
                _ => None,
            };
            if let Some(evidence) = health_evidence {
                if let (Some(unit), Some(state)) = (evidence["service"]["unit"].as_str(), evidence["service"]["state"].as_str()) {
                    outcome = format!("{outcome} · {unit} {state}");
                }
                if let Some(url) = evidence["health"]["url"].as_str() {
                    let result = evidence["health"]["status"].as_u64().map_or_else(
                        || "No HTTP response".to_owned(), |status| format!("HTTP {status}"),
                    );
                    outcome = format!("{outcome} · {url} {result}");
                }
            }
            let canary = match kind.as_str() {
                "vm_package.apply_queued" => &data["approval_canary"],
                "vm_package.verified" | "vm_package.unverified" => &data["execution_canary"],
                _ => &Value::Null,
            };
            if let (Some(attempt), Some(observed)) = (canary["attempt"].as_str(), canary["observed_at"].as_str()) {
                outcome = format!("{outcome} · Canary {attempt}, health observed {observed}");
            }
            if vm_package && let Some(dispatch) = data["dispatch_window"]["starts_at"].as_i64()
                && let Some(dispatch) = chrono::DateTime::from_timestamp(dispatch, 0)
            {
                outcome.push_str(&format!(" · Dispatch window opened {}", dispatch.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)));
            }
            if let Some(origin) = data["rollback_of"].as_str() {
                outcome = format!("{outcome} · Rollback of {origin}");
            }
            if kind == "merge" {
                for entry in data["maintenance"].as_array().into_iter().flatten() {
                    outcome.push_str(&describe_schedule(&entry["window"]));
                    if let Some(start) = entry["occurrence"]["starts_at"].as_i64().and_then(|at| chrono::DateTime::from_timestamp(at, 0)) {
                        outcome.push_str(&format!(" · Dispatch window opened {}", start.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)));
                    }
                }
            }
            if let Some(revision) = revision {
                outcome = format!("Revision {revision} · {outcome}");
            }
            add_host_worker_evidence(&mut outcome, &kind, &data);
            if matches!(kind.as_str(), crate::release_poll::REQUEST_EVENT | crate::release_settings::AUDIT_EVENT)
                && let Some(jobs) = data["canceled_jobs"].as_array()
            {
                let jobs = jobs.iter().filter_map(Value::as_i64).filter(|id| *id > 0)
                    .map(|id| id.to_string()).collect::<Vec<_>>();
                if !jobs.is_empty() {
                    outcome.push_str(&format!(" · Canceled before worker claim: {}", jobs.join(", ")));
                }
            }
            let credential_request = (kind == "linux_host_configuration")
                .then(|| data["group_request"].as_str()).flatten();
            let mut entry = json!({"id":id, "event":event, "actor":actor, "created_at":created_at,
                "target":target, "change":change, "outcome":outcome,"kubernetes_rollout":kubernetes_rollout,
                "docker_rollout_schedule":kind=="rollout_schedule",
                "remediation_approval":kind=="transition" && data["to"]=="approved",
                "approval_policy_revision":(kind=="approval_policy_saved").then_some(revision).flatten(),
                "repository":repository, "repository_name":repository_name,
                "repository_link":repository_link.then(|| json!({
                    "asset":field("asset"),"repository":field("repository"),"relationship":field("relationship"),
                    "provisioning_file":data["provisioning_file"],"provisioning_revision":data["provisioning_revision"]
                })),
                "vm_asset":asset,"package":package,
                "dnf_batch":match kind.as_str() {
                    "linux_dnf_batch" => Some(id.as_str()),
                    "linux_dnf_batch_control" | "linux_dnf_batch_rollback" | "linux_dnf_batch_rollback_result" => Some(field("batch")),
                    _ => None,
                },
                "linux_package_batch":match kind.as_str() {
                    crate::linux_hosts::BATCH_PLAN => Some(id.as_str()),
                    crate::linux_hosts::BATCH_CONTROL => Some(field("batch")),
                    _ => None,
                },
                "scan_asset":matches!(kind.as_str(), "scheduled_asset_scan" | "on_demand_asset_scan" | "asset_scan_schedule_changed"),
                "argo_application":(kind == ARGO_SYNC).then(|| field("application")),
                "ansible_import":match kind.as_str() {
                    "ansible_inventory_import" => Some(id.as_str()),
                    crate::linux_hosts::GROUP_CREDENTIAL | crate::linux_hosts::GROUP_REFRESH | crate::linux_hosts::GROUP_SCAN | crate::linux_hosts::scan_schedules::GROUP_SCHEDULE => data["import"].as_str(),
                    _ => None,
                },
                "linux_group_credential_request":credential_request,
                "request_id": match kind.as_str() {
                    crate::linux_hosts::GROUP_CREDENTIAL | crate::linux_hosts::scan_schedules::GROUP_SCHEDULE => Some(id.as_str()),
                    crate::linux_hosts::GROUP_REFRESH | crate::linux_hosts::GROUP_SCAN => Some(id.as_str()),
                    "linux_host_configuration" | "linux_scan_schedule_changed" => data["group_request"].as_str(),
                    _ => None,
                },
                "linux_group_credential_hosts": (kind == crate::linux_hosts::GROUP_CREDENTIAL).then(|| {
                    data["hosts"].as_array().into_iter().flatten().filter_map(|entry| {
                        let connection = entry["connection"].as_str().or_else(|| entry.as_str())?;
                        let name = entry["name"].as_str().unwrap_or(connection);
                        Some(json!({"connection":connection,"name":name}))
                    }).collect::<Vec<_>>()
                }),
                "linux_group_scan": kind == crate::linux_hosts::GROUP_SCAN,
                "linux_group_jobs": matches!(kind.as_str(), crate::linux_hosts::GROUP_REFRESH | crate::linux_hosts::GROUP_SCAN).then(|| {
                    data["jobs"].as_array().into_iter().flatten().filter_map(|entry| {
                        let job = entry["job"].as_i64().filter(|id| *id > 0)?;
                        let name = entry["name"].as_str()?;
                        Some(json!({"job":job,"name":name}))
                    }).collect::<Vec<_>>()
                }),
                "cloud_discovery":kind == crate::delivery_discovery::cloud::AUDIT,
                "infrastructure_plan_review":matches!(kind.as_str(), "infrastructure_plan_review" | "infrastructure_plan_authorization" | "infrastructure_plan_revoked" | "infrastructure_plan_apply" | "infrastructure_plan_apply_started" | "infrastructure_docker_observation"),
                "infrastructure_review_ref":(kind == "infrastructure_plan_apply").then(|| field("review")),
                "infrastructure_handoff":(target_filter == id && matches!(kind.as_str(),
                    "infrastructure_plan_review" | crate::auth::plan_review::AUTHORIZATION)).then(|| json!({
                        "kind":kind,
                        "revision":data["revision"],
                        "pipeline_target":data["target"],
                    })),
                "infrastructure_started_report":(kind == "infrastructure_plan_apply_started").then(|| field("apply_report")),
                "infrastructure_start_ref":(kind == "infrastructure_plan_apply").then(|| field("started")).filter(|id| !id.is_empty()),
                "infrastructure_rollback_of":matches!(kind.as_str(), "infrastructure_plan_apply" | "infrastructure_plan_apply_started")
                    .then(|| field("rollback_of")).filter(|id| !id.is_empty()),
                "can_revoke_plan":kind == "infrastructure_plan_authorization" && authorization_revocation.is_none(),
                "authorization_revocation":authorization_revocation,
                "revoked_authorization":(kind == "infrastructure_plan_revoked").then(|| field("authorization")),
                "infrastructure_authorization":data["authorization"] == true,
                "infrastructure_apply_ref":(kind == "infrastructure_docker_observation").then(|| field("apply")),
                "job":match kind.as_str() {
                    "repository_inventory_canceled" | crate::registry_settings::POOL_SCAN_AUDIT | crate::cluster_settings::POOL_AUDIT => data["job"].as_i64(),
                    crate::linux_hosts::INVENTORY_AUDIT | crate::delivery_discovery::cloud::AUDIT => data["job"].as_i64(),
                    "scheduled_asset_scan" | "on_demand_asset_scan" | "independent" | "independent_unavailable" | "independent_queued"
                    | "merge_scheduled" | "merge_schedule_started" | "merge_schedule_finished" | "merge_schedule_cancelled" | "merge_schedule_recovered" => data["job"].as_i64(),
                    "merge_confirmation_resumed" | "merge_confirmation_stopped" | "merge_confirmation_waiting" | "merge_confirmation_finished" => data["confirmation_job"].as_i64(),
                    _ => None,
                },
                "cluster_job":data["cluster_job"].as_i64(),
                "cleanup_artifact":cleanup.map(|_| format!("{}/{}@{}", field("host"), field("repository"), field("digest")))});
            if let Some(original) = retry_of {
                entry["retry_of"] = json!(original);
            }
            if kind == ARGO_SYNC {
                entry["argo_git_revisions"] = json!(argo_git_revisions(&data));
            }
            if matches!(kind.as_str(), ARGO_KUSTOMIZE_RENDER | ARGO_HELM_RENDER) {
                entry[kind.as_str()] = json!(true);
            }
            if matches!(kind.as_str(), "export" | "merge") {
                entry["publication_event"] = json!(true);
            }
            if kind == "release_tracking" {
                entry["release_tracking_event"] = json!(true);
            }
            if let Some(host) = linux_host {
                if kind == crate::linux_hosts::INVENTORY_AUDIT {
                    entry["inventory_host"] = json!(host);
                } else {
                    entry["zip_host"] = json!(host);
                }
            }
            if let Some(cluster) = scan_cluster.filter(|id| crate::onboarding::allowed_id(id)) {
                entry["cluster_setup_url"] = json!(crate::onboarding::connection_url(&cluster));
            }
            if kind == "linux_scan_schedule_changed" {
                entry["linux_group_schedule_request"] = data["group_request"].clone();
            }
            if kind == crate::linux_hosts::scan_schedules::GROUP_SCHEDULE {
                entry["linux_group_schedule_hosts"] = data["hosts"].clone();
            }
            Ok(entry)
        },
    )?;
    if full_export && events.len() as i64 > EXPORT_LIMIT {
        return Ok(json!({"export_error":format!(
            "Export exceeds {EXPORT_LIMIT} events. Narrow the date range or event type and try again."
        )}));
    }
    let has_next = !full_export && events.len() as i64 > PAGE_SIZE;
    if !full_export {
        events.truncate(PAGE_SIZE as usize);
    }
    if !csv && !review_only {
        add_inventory_queue_links(db, &mut events)?;
    }
    Ok(
        json!({"events":events,"kind":kind,"kinds":kinds,"page":page,"has_next":has_next,"repository_audit_only":scope.is_some(),"scoped_independent_verification":scoped_verification,
        "from":from,"through":through,"actor_filter":actor_filter,"target_filter":target_filter,"repository_scope":repository_scope,"review_only":review_only,"patch_filter":patch_filter,
        "provisioning_file_filter":file_filter,"zip_outcome":zip_outcome,"argo_asset":argo_asset,"scan_outcome":scan_outcome,"scan_cluster":scan_cluster,"scan_daemon":scan_daemon}),
    )
}

fn review_id(value: &str) -> bool {
    matches!(value.len(), 24 | 32 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn argo_git_revisions(data: &Value) -> std::collections::BTreeSet<&str> {
    data["operation"]["revisions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|revision| crate::publication::commit_id(revision))
        .collect()
}

fn review_entry(
    id: &str,
    kind: &str,
    data: &Value,
    change: Option<&str>,
    actor: &str,
    created_at: Option<i64>,
    can_view_independent_verification: bool,
) -> Value {
    let event = match kind {
        "transition" => "Remediation approved",
        "independent" | "independent_queued" | "independent_unavailable" => {
            "Independent verification"
        }
        "export" | "publication_base_held" => "Pull request publication",
        "merge" => "Pull request merge",
        ARGO_SYNC => "Argo CD sync observed",
        "infrastructure_plan_review" => "Infrastructure plan review",
        "infrastructure_plan_authorization" => "Infrastructure apply authorized",
        "infrastructure_plan_revoked" => "Infrastructure apply authorization revoked",
        "infrastructure_plan_apply_started" => "Infrastructure apply started",
        "infrastructure_plan_apply" => "Infrastructure apply reported",
        "infrastructure_docker_observation" => "Infrastructure Docker observation",
        "linux_inventory_collection" => "Linux inventory collected",
        "on_demand_asset_scan" => "On-demand asset scan",
        "scheduled_asset_scan" => "Scheduled asset scan",
        "rollout_check" | "rollout_unavailable" | "rollout_scope_rejected" => {
            "Kubernetes rollout check"
        }
        "release_tracking" => "Release tracking",
        "check" => "Runtime observation",
        "ssh_archive_stage" if data["outcome"] == "canceled" => "ZIP staging canceled",
        "ssh_archive_stage" => match data["transport"].as_str() {
            Some("ssh") => "SSH ZIP staging",
            Some("ftps") => "FTPS ZIP staging",
            _ => "ZIP staging",
        },
        "ssh_archive_authorize" => "ZIP activation authorized",
        "ssh_archive_rollback_authorize" => "ZIP rollback authorized",
        "ssh_archive_revoke" => "ZIP authorization revoked",
        "ssh_archive_activate" if data["rollback_of"].is_string() => "ZIP rollback activation",
        "ssh_archive_activate" => "ZIP activation",
        "ssh_archive_observe" if data["rollback_of"].is_string() => {
            "ZIP rollback runtime observation"
        }
        "ssh_archive_observe" => "ZIP runtime observation",
        "vm_package.apply_queued" if data["rollback_of"].is_string() => "APT rollback approved",
        "vm_package.apply_queued" => "APT update approved",
        "linux_dnf_approve" if data["rollback_of"].is_string() => "DNF rollback approved",
        "linux_dnf_approve" => "DNF update approved",
        "linux_dnf_apply_result" => "DNF package apply",
        _ => "Linux package verification",
    };
    let outcome = match kind {
        "transition"
        | "ssh_archive_authorize"
        | "ssh_archive_rollback_authorize"
        | "vm_package.apply_queued"
        | "linux_dnf_approve" => "Approved",
        "ssh_archive_revoke" => "Revoked",
        "export" => "Published",
        "independent_queued" => "Queued",
        "independent_unavailable" => "No proof produced",
        "infrastructure_plan_review" => "Reviewed",
        "infrastructure_plan_authorization" => "Authorized",
        "infrastructure_plan_revoked" => "Revoked",
        "infrastructure_plan_apply_started" => "Started",
        "infrastructure_plan_apply" => match data["outcome"].as_str() {
            Some("succeeded") => "Pipeline reported success",
            Some("failed") => "Pipeline reported failure",
            _ => "Pipeline outcome unknown",
        },
        "infrastructure_docker_observation" => match data["outcome"].as_str() {
            Some("verified") if data["runtime"]["removed"] == true => "Removal verified",
            Some("verified") => "Runtime verified",
            Some("unverified") => "Runtime unverified",
            _ => "Runtime outcome unknown",
        },
        "publication_base_held" => "Held",
        "merge" => match data["confirmed"].as_bool() {
            Some(true) => "Confirmed",
            Some(false) if data["merge_request_sent"] == false => {
                "Provider reports a pending merge"
            }
            Some(false) => "Awaiting provider confirmation",
            None => "Confirmation unknown",
        },
        ARGO_SYNC => match data["operation"]["phase"].as_str() {
            Some("Succeeded") => "Succeeded",
            Some("Failed") => "Failed",
            Some("Error") => "Error",
            Some("Running") => "Running",
            Some("Terminating") => "Terminating",
            _ => "Unknown",
        },
        "vm_package.verified" => "Verified",
        "vm_package.unverified" | "vm_package.closed_unverified" => "Unverified",
        "vm_package.failed" => "Failed",
        "vm_package.cancelled" => "Cancelled",
        "rollout_unavailable" => "Unavailable",
        "rollout_scope_rejected" => "Held",
        _ => match data["outcome"].as_str().or(data["status"].as_str()) {
            Some("queued") => "Queued",
            Some("complete" | "completed") => "Completed",
            Some("staged") => "Staged",
            Some("activated") => "Activated",
            Some("installed") => "Installed",
            Some("verified") => "Verified",
            Some("waiting" | "pending") => "Pending",
            Some("held") => "Held",
            Some("canceled") => "Canceled",
            Some("failed") => "Failed",
            Some("unconfirmed") => "Unconfirmed",
            Some("unavailable") => "Unavailable",
            Some("unverified") => "Unverified",
            Some("unchanged") => "Unchanged",
            Some("superseded") => "Superseded",
            _ => match data["passed"].as_bool() {
                Some(true) => "Passed",
                Some(false) => "Failed",
                None => "Unknown",
            },
        },
    };
    let target = if kind.starts_with("infrastructure_") {
        data["repository"].as_str()
    } else {
        change
            .or(data["asset"].as_str())
            .or(data["connection"].as_str())
    }
    .filter(|value| review_id(value))
    .unwrap_or(id);
    let request_id = match kind {
        "linux_dnf_verify" | "linux_dnf_apply_result" => data["approval"].as_str(),
        _ => data["request"].as_str(),
    }
    .filter(|value| review_id(value));
    let mut outcome = review_artifact_evidence(kind, data, outcome);
    if kind == "transition"
        && let Some(independent) = data["policy"]["independent"].as_bool()
    {
        if let Some(revision) = data["policy"]["revision"].as_i64() {
            outcome.push_str(&format!(" · Policy revision {revision}"));
        }
        outcome.push_str(if independent {
            " · Independent verification required"
        } else {
            " · Independent verification optional"
        });
    }
    if matches!(kind, "transition" | "independent")
        && let Some(digest) = data["patch_sha256"]
            .as_str()
            .filter(|value| crate::linux_hosts::archives::valid_digest(value))
    {
        outcome.push_str(&format!(" · Patch SHA-256 {digest}"));
    }
    add_executable_digest(&mut outcome, kind, data);
    add_review_publication_evidence(&mut outcome, kind, data);
    add_review_package_evidence(&mut outcome, kind, data);
    add_host_worker_evidence(&mut outcome, kind, data);
    if kind.starts_with("infrastructure_") {
        add_review_infrastructure_evidence(&mut outcome, data);
    }
    let retry_of = scan_retry_of(kind, data);
    if let Some(original) = retry_of {
        outcome.push_str(&format!(" · Retry of scan job {original}"));
    }
    let mut entry = json!({"id":id,"event":event,"target":target,"outcome":outcome,"actor":actor,"created_at":created_at,
        "retry_of":retry_of,
        "job":data["job"].as_i64().or(data["cluster_job"].as_i64()).or(data["queue_job"].as_i64()).or(data["details"]["target_check_job"].as_i64()),
        "request_id":request_id});
    if kind == "transition" && change.is_some_and(review_id) && can_view_independent_verification {
        entry["review_verification"] = json!(true);
        entry["review_patch_sha256"] = json!(
            data["patch_sha256"]
                .as_str()
                .filter(|value| crate::linux_hosts::archives::valid_digest(value))
        );
    }
    if kind.starts_with("ssh_archive_") {
        let stage = if kind == "ssh_archive_stage" {
            Some(id)
        } else {
            data["stage"].as_str()
        };
        entry["review_zip_stage"] = json!(stage.filter(|value| review_id(value)));
    }
    if kind.starts_with("infrastructure_") {
        let receipt = if kind == "infrastructure_docker_observation" {
            data["apply"].as_str()
        } else {
            Some(id)
        };
        entry["review_infrastructure_receipt"] = json!(receipt.filter(|value| review_id(value)));
        entry["review_infrastructure_authorization"] = json!(
            data["review"]
                .as_str()
                .or(data["authorization"].as_str())
                .filter(|value| review_id(value))
        );
    }
    if kind == ARGO_SYNC {
        let revisions = argo_git_revisions(data);
        for revision in &revisions {
            outcome.push_str(&format!(" · Git revision {revision}"));
        }
        entry["outcome"] = json!(outcome);
        entry["argo_git_revisions"] = json!(revisions);
        entry["review_argo_scope"] =
            json!(crate::server::asset_id(target) && data["asset"] == target);
    }
    entry
}

fn scan_retry_of(kind: &str, data: &Value) -> Option<i64> {
    matches!(kind, "on_demand_asset_scan" | "scheduled_asset_scan")
        .then(|| data["retry_of"].as_i64())
        .flatten()
        .filter(|id| *id > 0)
}

fn add_host_worker_evidence(evidence: &mut String, kind: &str, data: &Value) {
    let kubernetes = matches!(kind, "rollout_check" | "rollout_unavailable")
        || kind == "check" && data["label"] == "Kubernetes running image";
    if kubernetes
        && let Some(pool) = data["worker_pool"]
            .as_str()
            .filter(|id| crate::queue::valid_installation(id))
    {
        evidence.push_str(&format!(" · Worker pool {pool}"));
    }
    if (kubernetes
        || kind.starts_with("vm_package.")
        || kind.starts_with("linux_dnf_")
        || kind == "check"
            && matches!(
                data["label"].as_str(),
                Some("Running Docker image" | "Rebuilt image scan" | "Rollback Docker image")
            )
        || matches!(
            kind,
            "ssh_archive_observe" | "ssh_archive_activate" | "ssh_archive_stage"
        ))
        && let Some(worker) = data["worker_installation"]
            .as_str()
            .filter(|id| crate::queue::valid_installation(id))
    {
        evidence.push_str(&format!(" · Worker installation {worker}"));
    }
}

fn add_review_infrastructure_evidence(evidence: &mut String, data: &Value) {
    if let Some(revision) = data["revision"]
        .as_str()
        .filter(|value| crate::publication::commit_id(value))
    {
        evidence.push_str(&format!(" · Git revision {revision}"));
    }
    for (field, label) in [
        ("digest", "Plan JSON SHA-256"),
        ("binary_digest", "Saved plan SHA-256"),
    ] {
        if let Some(digest) = data[field]
            .as_str()
            .filter(|value| crate::linux_hosts::archives::valid_digest(value))
        {
            evidence.push_str(&format!(" · {label} {digest}"));
        }
    }
    for (field, label) in [
        ("review", "Review or authorization receipt"),
        ("authorization", "Authorization receipt"),
        ("started", "Apply start receipt"),
        ("apply_report", "Apply report receipt"),
        ("apply", "Apply report receipt"),
        ("rollback_of", "Rollback of"),
    ] {
        if let Some(receipt) = data[field].as_str().filter(|value| review_id(value)) {
            evidence.push_str(&format!(" · {label} {receipt}"));
        }
    }
    if data["outcome"] == "verified"
        && let Some(digest) = data["runtime"]["image"]
            .as_str()
            .and_then(|image| image.strip_prefix("sha256:"))
            .filter(|value| crate::linux_hosts::archives::valid_digest(value))
    {
        evidence.push_str(&format!(" · Observed image digest sha256:{digest}"));
    }
}

fn add_executable_digest(outcome: &mut String, kind: &str, data: &Value) {
    if data["delivery"] == "bundle"
        && matches!(kind, "transition" | "independent")
        && let Some(digest) = data["binary_sha256"]
            .as_str()
            .filter(|value| crate::linux_hosts::archives::valid_digest(value))
    {
        outcome.push_str(&format!(" · Bundle SHA-256 {digest}"));
    }
}

fn add_review_publication_evidence(evidence: &mut String, kind: &str, data: &Value) {
    let fields = match kind {
        "export" => &[
            ("base_revision", "Verified base"),
            ("head", "Published head"),
        ][..],
        "publication_base_held" => &[
            ("base_revision", "Expected base"),
            ("head", "Candidate head"),
        ][..],
        "merge" if data["confirmed"] == true => {
            &[("head", "Published head"), ("merge_commit", "Merge commit")][..]
        }
        "merge" => &[("head", "Published head")][..],
        _ => return,
    };
    for (field, label) in fields {
        if let Some(commit) = data[*field]
            .as_str()
            .filter(|value| crate::publication::commit_id(value))
        {
            evidence.push_str(&format!(" · {label} {commit}"));
        }
    }
    if kind == "export"
        && let Some(digest) = data["patch_sha256"]
            .as_str()
            .filter(|value| crate::linux_hosts::archives::valid_digest(value))
    {
        evidence.push_str(&format!(" · Patch SHA-256 {digest}"));
    }
}

fn add_review_package_evidence(evidence: &mut String, kind: &str, data: &Value) {
    let dnf_token = crate::console_changes::inventory::dnf::token;
    let (package_validator, version_validator, previous, expected, observed) =
        if kind.starts_with("vm_package.") {
            (
                crate::vm_packages::valid_apt_package as fn(&str) -> bool,
                crate::vm_packages::valid_apt_version as fn(&str) -> bool,
                &data["plan"]["previous"],
                &data["plan"]["version"],
                &data["observed"]["version"],
            )
        } else if matches!(
            kind,
            "linux_dnf_approve" | "linux_dnf_verify" | "linux_dnf_apply_result"
        ) {
            (
                dnf_token as fn(&str) -> bool,
                dnf_token as fn(&str) -> bool,
                &data["installed"],
                &data["candidate"],
                &data["observed_version"],
            )
        } else {
            return;
        };
    if let Some(package) = data["package"]
        .as_str()
        .filter(|package| package_validator(package))
    {
        evidence.push_str(&format!(" · Package {package}"));
    }
    let target_label = if matches!(kind, "vm_package.apply_queued" | "linux_dnf_approve") {
        "Approved version"
    } else {
        "Target version"
    };
    for (field, label) in [
        (previous, "Previous version"),
        (expected, target_label),
        (observed, "Observed version"),
    ] {
        if let Some(version) = field.as_str().filter(|version| version_validator(version)) {
            evidence.push_str(&format!(" · {label} {version}"));
        }
    }
}

fn review_artifact_evidence(kind: &str, data: &Value, outcome: &str) -> String {
    let mut evidence = outcome.to_owned();
    let image = match kind {
        "release_tracking" if data["status"] == "verified" => {
            Some(("Verified image digest", "image"))
        }
        "rollout_check" => Some(("Expected image digest", "image")),
        "check" if data["label"] == "Kubernetes running image" => {
            Some(("Expected image digest", "image"))
        }
        "check" if is_docker_rollout_check(data) => {
            Some(("Observed image digest", "observed_image"))
        }
        _ => None,
    };
    if let Some((label, field)) = image
        && let Some(image) = data[field].as_str()
    {
        let reference = image.rsplit_once('@').map_or(image, |(_, digest)| digest);
        if let Some(digest) = reference.strip_prefix("sha256:")
            && crate::linux_hosts::archives::valid_digest(digest)
        {
            evidence.push_str(&format!(" · {label} sha256:{digest}"));
        }
    }
    if kind == "release_tracking" && data["status"] == "verified" {
        for (field, label) in [
            ("build_revision", "Build revision"),
            ("infrastructure_revision", "Infrastructure revision"),
        ] {
            if let Some(commit) = data[field]
                .as_str()
                .filter(|value| crate::publication::commit_id(value))
            {
                evidence.push_str(&format!(" · {label} {commit}"));
            }
        }
        for source in data["argo_source_revisions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let (Some(position), Some(revision)) = (
                source["position"].as_u64(),
                source["revision"]
                    .as_str()
                    .filter(|value| crate::publication::commit_id(value)),
            ) {
                evidence.push_str(&format!(" · Argo CD source {position} commit {revision}"));
            }
        }
    }
    if (kind == "rollout_check"
        || kind == "check" && data["label"] == "Kubernetes running image"
        || kind == "release_tracking" && data["status"] == "verified")
        && let (Some(ready), Some(expected)) = (data["ready"].as_u64(), data["expected"].as_u64())
    {
        evidence.push_str(&format!(
            " · {ready}/{expected} replicas ready at the recorded digest"
        ));
    }
    if kind.starts_with("ssh_archive_") {
        for (field, label) in [
            ("digest", "ZIP SHA-256"),
            ("runtime_sha256", "Runtime ZIP SHA-256"),
        ] {
            if let Some(digest) = data[field]
                .as_str()
                .filter(|value| crate::linux_hosts::archives::valid_digest(value))
            {
                evidence.push_str(&format!(" · {label} {digest}"));
            }
        }
        for (field, label) in [
            ("stage", "Staging receipt"),
            ("authorization", "Authorization"),
            ("activation", "Activation receipt"),
            ("rollback_of", "Rollback of"),
        ] {
            if let Some(receipt) = data[field].as_str().filter(|value| review_id(value)) {
                evidence.push_str(&format!(" · {label} {receipt}"));
            }
        }
    }
    evidence
}

fn add_inventory_queue_links(db: &Connection<'_>, events: &mut [Value]) -> Result<()> {
    let inventory_job = |event: &Value| {
        event["job"].as_i64().filter(|id| {
            (event["scan_asset"] == true || event["cloud_discovery"] == true) && *id > 0
        })
    };
    let mut ids: Vec<_> = events.iter().filter_map(inventory_job).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(());
    }
    let params: Vec<&dyn rusqlite::ToSql> =
        ids.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
    let placeholders = std::iter::repeat_n("?", ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let current_jobs: HashMap<_, _> = db
        .query(
            &format!(
                "SELECT j.id, c.id FROM rust_jobs j JOIN inventory_connections c
           ON c.id = json_extract(j.payload, '$.connection_id')
         WHERE j.id IN ({placeholders})
           AND (json_extract(c.data, '$.operation') = 'scan'
                OR c.kind = 'cloud' AND json_extract(c.data, '$.operation') = 'delivery')
           AND json_extract(c.data, '$.status') IN ('queued','running','complete','failed')
           AND json_extract(c.data, '$.token') = json_extract(j.payload, '$.token')"
            ),
            &params,
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )?
        .into_iter()
        .collect();
    for event in events {
        if let Some(job) = inventory_job(event)
            && let Some(connection) = current_jobs.get(&job)
            && crate::onboarding::allowed_id(connection)
        {
            let parameter = if event["cloud_discovery"] == true {
                "inventory_cloud_job"
            } else {
                "inventory_scan_job"
            };
            event["job_queue"] = json!(format!(
                "/app/queue?inventory_connection={connection}&{parameter}={job}#inventory-jobs/{connection}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn save_runtime_sqlite(
    tx: &rusqlite::Transaction<'_>,
    setting: &str,
    value: &Value,
    actor: &str,
) -> Result<()> {
    let count = tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES (?1,?2)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
        rusqlite::params![setting, value.to_string()],
    )?;
    if count > 0 {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,'runtime_setting_saved',?2,?3,?4)",
            rusqlite::params![
                crate::auth::random_hex::<16>()?,
                actor,
                crate::worker::now(),
                json!({"setting":setting,"value":value}).to_string()
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn save_runtime_postgres(
    tx: &mut postgres::Transaction<'_>,
    setting: &str,
    value: &Value,
    actor: &str,
) -> Result<()> {
    let count = tx.execute(
        "INSERT INTO operator_settings(id,data) VALUES ($1,$2)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE operator_settings.data <> excluded.data",
        &[&setting, &value.to_string()],
    )?;
    if count > 0 {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,'runtime_setting_saved',$2,$3,$4)",
            &[
                &crate::auth::random_hex::<16>()?,
                &actor,
                &crate::worker::now(),
                &json!({"setting":setting,"value":value}).to_string(),
            ],
        )?;
    }
    Ok(())
}

fn valid_date(value: &str) -> bool {
    value.is_empty()
        || (value.len() == 10
            && !value.starts_with("0000")
            && chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d")
                .is_ok_and(|date| date.format("%Y-%m-%d").to_string() == value))
}

fn event_summary(kind: &str, data: &Value) -> (&'static str, String) {
    if matches!(kind, ARGO_KUSTOMIZE_RENDER | ARGO_HELM_RENDER) {
        let render = &data["argo_render"];
        let mut outcome = if data["passed"] == true {
            "Passed".to_owned()
        } else {
            "Failed".to_owned()
        };
        for (field, label) in [
            ("application_file", "Application"),
            ("deployment_revision", "Deployment commit"),
            ("source_repository", "Source repository"),
            ("source_revision", "Source commit"),
            ("source_overlay", "Overlay"),
            ("chart_repository", "Chart repository"),
            ("chart_target_revision_before", "Chart branch before update"),
            ("chart_revision", "Chart commit"),
            ("chart_path", "Chart path"),
            ("values_repository", "Values repository"),
            ("values_revision", "Baseline values commit"),
            ("candidate_values_revision", "Candidate values commit"),
            ("baseline_image", "Baseline declaration"),
            ("observed_image", "Observed image"),
            (
                "replacement_image",
                if kind == ARGO_HELM_RENDER {
                    "Proposed tag"
                } else {
                    "Proposed digest"
                },
            ),
        ] {
            if let Some(value) = render[field].as_str() {
                outcome.push_str(&format!(" · {label} {value}"));
            }
        }
        return (
            if kind == ARGO_HELM_RENDER {
                "Argo Helm render checked"
            } else {
                "Argo Kustomize render checked"
            },
            outcome,
        );
    }
    if matches!(
        kind,
        HELM_MAPPING | ARGO_KUSTOMIZE_MAPPING | ARGO_HELM_MAPPING
    ) {
        let describe = |mapping: &Value| {
            [
                "context",
                "namespace",
                "deployment",
                "container",
                "source_connection",
                "chart_connection",
                "values_connection",
                "application_file",
                "release",
                "chart",
                "digest",
                "values",
                "file",
                "key",
            ]
            .into_iter()
            .filter_map(|field| mapping[field].as_str())
            .collect::<Vec<_>>()
            .join(" · ")
        };
        let before = describe(&data["before"]);
        let after = describe(&data["after"]);
        return (
            match kind {
                HELM_MAPPING => "Helm pin mapping changed",
                ARGO_KUSTOMIZE_MAPPING => "Argo Kustomize mapping changed",
                _ => "Argo Helm mapping changed",
            },
            match (before.is_empty(), after.is_empty()) {
                (true, _) => format!("Added {after}"),
                (_, true) => format!("Removed {before}"),
                _ => format!("Previous {before} · Saved {after}"),
            },
        );
    }
    if kind == ARGO_SYNC {
        let operation = &data["operation"];
        let evidence = [
            data["context"].as_str(),
            data["namespace"].as_str(),
            data["application"].as_str(),
            operation["phase"].as_str(),
            operation["finished_at"].as_str(),
        ]
        .into_iter()
        .flatten()
        .chain(
            operation["revisions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
        .collect::<Vec<_>>()
        .join(" · ");
        return ("Argo CD sync observed", evidence);
    }
    if kind == crate::linux_hosts::BATCH_CONTROL {
        let outcome = if data["paused"] == true {
            "Paused"
        } else {
            "Resumed"
        };
        return ("Linux package batch control", outcome.into());
    }
    if matches!(
        kind,
        crate::registry_settings::POOL_CHANGE_AUDIT
            | crate::cluster_settings::POOL_CHANGE_AUDIT
            | crate::cluster_settings::ROLLOUT_POOL_AUDIT
    ) {
        return (
            match kind {
                crate::cluster_settings::POOL_CHANGE_AUDIT => "Kubernetes inventory pool changed",
                crate::cluster_settings::ROLLOUT_POOL_AUDIT => {
                    "Kubernetes verification pool changed"
                }
                _ => "Registry scan pool changed",
            },
            format!(
                "{} → {}",
                data["before"].as_str().unwrap_or("Saved worker"),
                data["after"].as_str().unwrap_or("Saved worker"),
            ),
        );
    }
    if matches!(
        kind,
        crate::registry_settings::POOL_SCAN_AUDIT | crate::cluster_settings::POOL_AUDIT
    ) {
        let label = if kind == crate::cluster_settings::POOL_AUDIT {
            "Pooled Kubernetes inventory"
        } else {
            "Pooled registry scan"
        };
        let status = match data["outcome"].as_str() {
            Some("queued") => "Queued",
            Some("complete") => "Completed",
            Some("failed") => "Failed",
            Some("superseded") => "Superseded",
            _ => "Unknown",
        };
        let operation = match data["job_kind"].as_str() {
            Some("discover-kubernetes") => "Workload discovery",
            Some(crate::cluster_scan::KIND) => "Image inventory",
            Some(crate::delivery_discovery::CLUSTER) => "Delivery discovery",
            _ => "",
        };
        return (
            label,
            if operation.is_empty() {
                status.into()
            } else {
                format!("{status} · {operation}")
            },
        );
    }
    if kind == "repository_inventory_canceled" {
        let jobs = data["jobs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_i64)
            .map(|job| job.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let mut outcome = format!("Canceled queued jobs {jobs}");
        if let Some(pool) = data["worker_pool"].as_str() {
            outcome.push_str(&format!(" · Worker pool {pool}"));
        }
        if let Some(worker) = data["worker"].as_str() {
            outcome.push_str(&format!(" · Assigned worker {worker}"));
        }
        return ("Repository inventory canceled", outcome);
    }
    if matches!(
        kind,
        "repository_inventory_worker"
            | "cluster_inventory_worker"
            | "registry_inventory_worker"
            | "linux_inventory_worker"
            | "docker_inventory_worker"
            | "registry_cleanup_worker"
    ) {
        let installation = |key| data[key].as_str().unwrap_or("Any inventory worker");
        return (
            match kind {
                "cluster_inventory_worker" => "Kubernetes inventory worker changed",
                "registry_inventory_worker" => "Registry scan worker changed",
                "docker_inventory_worker" => "Docker inventory worker changed",
                "linux_inventory_worker" => "Linux inventory worker changed",
                "registry_cleanup_worker" => "Registry cleanup worker changed",
                _ => "Repository inventory worker changed",
            },
            format!("{} → {}", installation("before"), installation("after")),
        );
    }
    if kind == "repository_merge_window" {
        return (
            "Repository merge schedule changed",
            if data["window"].is_null() {
                "Schedule removed".into()
            } else {
                format!("Merge window{}", describe_schedule(&data["window"]))
            },
        );
    }
    if matches!(
        kind,
        "merge_scheduled"
            | "merge_schedule_started"
            | "merge_schedule_finished"
            | "merge_schedule_cancelled"
            | "merge_schedule_recovered"
            | "merge_confirmation_resumed"
            | "merge_confirmation_stopped"
            | "merge_confirmation_waiting"
            | "merge_confirmation_finished"
    ) {
        let title = match kind {
            "merge_scheduled" => "Pull request merge queued",
            "merge_schedule_started" if data["immediate"] == true => "Pull request merge started",
            "merge_schedule_cancelled" if data["immediate"] == true => {
                "Queued pull request merge cancelled"
            }
            "merge_schedule_recovered" if data["immediate"] == true => {
                "Queued merge confirmed by manual check"
            }
            "merge_schedule_finished" if data["immediate"] == true => {
                "Queued pull request merge result"
            }
            "merge_schedule_started" => "Scheduled pull request merge started",
            "merge_schedule_cancelled" => "Scheduled pull request merge cancelled",
            "merge_schedule_recovered" => "Scheduled merge confirmed by manual check",
            "merge_confirmation_resumed" => "Provider merge confirmation resumed",
            "merge_confirmation_stopped" => "Provider merge confirmation stopped",
            "merge_confirmation_waiting" => "Provider merge confirmation pending",
            "merge_confirmation_finished" => "Provider merge confirmation result",
            _ => "Scheduled pull request merge result",
        };
        let details = data["note"]
            .as_str()
            .or(data["status"].as_str())
            .unwrap_or_default();
        let mut outcome = data["merge_commit"]
            .as_str()
            .filter(|commit| crate::publication::commit_id(commit))
            .map_or_else(
                || details.to_owned(),
                |commit| format!("{details} · Merge commit {commit}"),
            );
        if let Some(result) = data["confirmation_result"].as_str() {
            outcome.push_str(" · ");
            outcome.push_str(result);
        }
        return (title, outcome);
    }
    if kind == "merge_window_held" {
        let next = data["next_window"]["starts_at"]
            .as_i64()
            .and_then(|at| chrono::DateTime::from_timestamp(at, 0));
        return (
            "Pull request merge held",
            next.map_or_else(
                || "Repository maintenance window closed · No remaining common window".into(),
                |next| {
                    format!(
                        "Repository maintenance window closed · Next common window {} UTC",
                        next.format("%Y-%m-%d %H:%M")
                    )
                },
            ),
        );
    }

    if matches!(
        kind,
        crate::maintenance_schedules::SAVE | crate::maintenance_schedules::ARCHIVE
    ) {
        let title = if kind == crate::maintenance_schedules::SAVE {
            "Maintenance schedule saved"
        } else {
            "Maintenance schedule archived"
        };
        return (
            title,
            format!("Revision {}", data["revision"].as_u64().unwrap_or_default()),
        );
    }
    if kind == crate::linux_hosts::BATCH_PLAN {
        let count = data["queued"].as_u64().unwrap_or_default();
        let noun = if count == 1 { "host" } else { "hosts" };
        let mut outcome = format!("Queued APT simulations for {count} {noun}");
        if let Some(source) = data["source_batch"].as_str() {
            outcome = format!(
                "Queued APT rollback simulations for {count} {noun} · Source batch {source}"
            );
        }
        if let Some(limit) = data["parallel"].as_u64() {
            outcome = format!("{outcome} · Concurrent install limit {limit}");
        }
        let utc = |field: &str| {
            data["window"][field]
                .as_i64()
                .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
                .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        };
        if let (Some(starts), Some(ends)) = (utc("starts_at"), utc("ends_at")) {
            outcome = format!("{outcome} · Maintenance window {starts} to {ends}");
            if let Some(repeats) = data["window"]["repeat_weeks"]
                .as_i64()
                .filter(|repeats| *repeats > 0)
            {
                outcome.push_str(&format!(" · {repeats} additional weekly windows"));
            }
        }
        outcome.push_str(&describe_schedule(&data["window"]));
        return ("Linux package batch preparation", outcome);
    }
    if kind == crate::linux_hosts::GROUP_SCAN {
        let count = data["queued"].as_u64().unwrap_or_default();
        let noun = if count == 1 { "host" } else { "hosts" };
        return (
            if data["import"].is_string() {
                "Ansible import package scan"
            } else {
                "Ansible group package scan"
            },
            format!("Queued package scans for {count} {noun}"),
        );
    }
    if matches!(
        kind,
        crate::linux_hosts::HEALTH_REFRESH | crate::linux_hosts::GROUP_REFRESH
    ) {
        let count = data["queued"].as_u64().unwrap_or_default();
        let noun = if count == 1 { "host" } else { "hosts" };
        return (
            if kind == crate::linux_hosts::GROUP_REFRESH && data["import"].is_string() {
                "Ansible import inventory refresh"
            } else if kind == crate::linux_hosts::GROUP_REFRESH {
                "Ansible group inventory refresh"
            } else {
                "Linux health refresh"
            },
            format!("Queued inventory for {count} {noun}"),
        );
    }
    let (label, outcome) = match kind {
        "monitoring_access_changed" => (
            "Monitoring access",
            if data["enabled"] == true {
                "Scrape token saved"
            } else {
                "Scrape access revoked"
            },
        ),
        "independent_queued" => ("Independent verification", "Queued"),
        "independent_unavailable" => ("Independent verification", "No proof produced"),
        "independent" => (
            "Independent verification",
            match data["passed"].as_bool() {
                Some(true) => "Passed",
                Some(false) => "Failed",
                None => "Unknown",
            },
        ),
        crate::release_poll::REQUEST_EVENT => match data["action"].as_str() {
            Some("check") => ("Release check requested", "Queued for the next poll"),
            Some("pause") => ("Release polling paused", "Paused"),
            _ => ("Release polling request", "Unknown"),
        },
        crate::release_settings::AUDIT_EVENT => (
            "Release polling settings saved",
            match data["scheduled"].as_bool() {
                Some(true) => "Scheduled polling enabled",
                Some(false) => "Polling paused",
                None => "Unknown",
            },
        ),
        "release_tracking" => (
            "Release tracking",
            match data["status"].as_str() {
                Some("waiting") => "Waiting",
                Some("blocked") => "Blocked",
                Some("held") => "Held",
                Some("superseded") => "Superseded",
                Some("verified") => "Verified",
                Some("closed") => "Closed",
                _ => "Unknown",
            },
        ),
        "transition" => match data["to"].as_str() {
            Some("monitoring") => ("Rollout", "Monitoring"),
            Some("rolling_out") => ("Rollout", "In progress"),
            Some("deployed") => ("Rollout", "Deployed"),
            Some("rolling_back") => ("Rollback", "In progress"),
            Some("rolled_back") => ("Rollback", "Restored"),
            _ => ("Remediation approved", "Approved"),
        },
        "repository_scan_pool_changed" => {
            return (
                "Repository scan pool changed",
                format!(
                    "{} · {} → {}",
                    data["name"].as_str().unwrap_or_default(),
                    data["before"].as_str().unwrap_or("Saved worker"),
                    data["after"].as_str().unwrap_or("Saved worker"),
                ),
            );
        }
        "worker_pool_import_canceled" => {
            let name = data["name"].as_str().unwrap_or_default();
            return (
                "Ansible inventory request canceled",
                format!("Canceled before execution · {name}"),
            );
        }
        "worker_pool_access_check" | crate::kubernetes::discovery::check::POOL_CLUSTER_AUDIT => {
            let name = data["name"].as_str().unwrap_or_default();
            let state = if data["canceled"] == true {
                "Canceled before execution"
            } else if data["passed"] == true {
                "Passed"
            } else {
                "Failed"
            };
            let mut outcome = format!("{state} · {name}");
            if let Some(worker) = data["worker_installation"].as_str() {
                outcome.push_str(&format!(" · Worker installation {worker}"));
            }
            if let Some(revision) = data["revision"].as_str() {
                outcome.push_str(&format!(" · Git revision {revision}"));
            }
            if kind == crate::kubernetes::discovery::check::POOL_CLUSTER_AUDIT {
                if let Some(permissions) = data["permissions"].as_array() {
                    let allowed = permissions
                        .iter()
                        .filter(|entry| entry["allowed"] == true)
                        .count();
                    outcome.push_str(&format!(
                        " · {allowed}/{} permissions confirmed",
                        permissions.len()
                    ));
                }
                return ("Worker pool Kubernetes access checked", outcome);
            }
            return ("Worker pool repository access checked", outcome);
        }
        "worker_pool_changed" => {
            let name = data["name"].as_str().unwrap_or_default();
            let action = match data["action"].as_str() {
                Some("create") => "Created",
                Some("rename") => "Renamed",
                Some("enroll") => "Enrolled worker in",
                Some("remove-member") => "Removed worker from",
                Some("delete") => "Deleted",
                _ => "Updated",
            };
            let mut outcome = format!("{action} {name}");
            if let Some(worker) = data["worker_installation"].as_str() {
                outcome.push_str(&format!(" · Worker installation {worker}"));
            }
            return ("Worker pool changed", outcome);
        }
        "ansible_inventory_import" => {
            let duplicates = data["duplicates"].as_u64().unwrap_or_default();
            let mut suffix = if duplicates > 0 {
                format!(", {duplicates} duplicates in upload")
            } else {
                String::new()
            };
            if let Some(updated) = data["group_updates_count"]
                .as_u64()
                .filter(|count| *count > 0)
            {
                let noun = if updated == 1 { "host" } else { "hosts" };
                suffix.push_str(&format!(", groups updated on {updated} saved {noun}"));
            }
            if let (Some(file), Some(revision)) = (
                data["source"]["file"].as_str(),
                data["source"]["revision"].as_str(),
            ) {
                suffix.push_str(&format!(" · {file} at {revision}"));
            }
            if let Some(worker) = data["source"]["worker_installation"].as_str() {
                suffix.push_str(&format!(" · Worker installation {worker}"));
            }
            if let Some(pool) = data["source"]["worker_pool"].as_str() {
                suffix.push_str(&format!(" · Worker pool {pool}"));
            }
            return (
                "Ansible inventory imported",
                format!(
                    "{} added, {} existing, {} skipped{suffix}",
                    data["added"].as_u64().unwrap_or_default(),
                    data["existing"]
                        .as_u64()
                        .unwrap_or_default()
                        .saturating_sub(duplicates),
                    data["skipped"].as_u64().unwrap_or_default(),
                ),
            );
        }
        "account.created" | "account.updated" => {
            let label = if kind == "account.created" {
                "Account created"
            } else {
                "Account updated"
            };
            let role = match data["role"].as_str() {
                Some("admin") => "Administrator",
                Some("operator") => "Operator",
                Some("viewer") => "Viewer",
                _ => "Role unknown",
            };
            let access = match data["disabled"].as_bool() {
                Some(true) => "Disabled",
                Some(false) => "Enabled",
                None => "Access unknown",
            };
            let password = if kind == "account.updated" && data["password_changed"] == true {
                " · Password changed"
            } else {
                ""
            };
            let repositories = data["audit_repositories"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|id| crate::server::asset_id(id))
                .collect::<Vec<_>>();
            let audit = match data["audit_read"].as_bool() {
                Some(true) => " · Read-only audit enabled".to_owned(),
                Some(false) if !repositories.is_empty() => {
                    format!(
                        " · Read-only audit for repositories {} · Independent verification {}",
                        repositories.join(", "),
                        if data["audit_independent_verification"] == true {
                            "included"
                        } else {
                            "excluded"
                        }
                    )
                }
                Some(false) if data["audit_read_changed"] == true => {
                    " · Read-only audit disabled".to_owned()
                }
                _ => String::new(),
            };
            let docker = crate::auth::docker_access::audit_summary(data);
            return (label, format!("{role} · {access}{password}{audit}{docker}"));
        }
        "setup.claimed" => ("First administrator claimed", "Setup completed"),
        "password.changed" => ("Password changed", "Changed"),
        "identity.linked" => ("Sign-in identity linked", "Linked"),
        "identity.unlinked" => ("Sign-in identity unlinked", "Unlinked"),
        "provider.saved" => ("Identity provider saved", "Saved"),
        "infrastructure_plan_review" => {
            return (
                "Infrastructure plan review",
                format!(
                    "Operator attestation · Commit {} · Plan JSON SHA-256 {}",
                    data["revision"].as_str().unwrap_or_default(),
                    data["digest"].as_str().unwrap_or_default()
                ),
            );
        }
        "infrastructure_plan_authorization" => {
            return (
                "Infrastructure apply authorized",
                format!(
                    "Target {} · Commit {} · Plan JSON SHA-256 {} · Saved plan SHA-256 {}",
                    data["target"].as_str().unwrap_or_default(),
                    data["revision"].as_str().unwrap_or_default(),
                    data["digest"].as_str().unwrap_or_default(),
                    data["binary_digest"].as_str().unwrap_or_default(),
                ),
            );
        }
        "infrastructure_plan_revoked" => {
            return (
                "Infrastructure apply authorization revoked",
                format!(
                    "Target {} · Commit {} · Plan JSON SHA-256 {} · Saved plan SHA-256 {}",
                    data["target"].as_str().unwrap_or_default(),
                    data["revision"].as_str().unwrap_or_default(),
                    data["digest"].as_str().unwrap_or_default(),
                    data["binary_digest"].as_str().unwrap_or_default(),
                ),
            );
        }
        "infrastructure_plan_apply_started" => {
            return (
                "Infrastructure apply started",
                format!(
                    "Run {} · Target {} · Commit {} · Engine {}",
                    data["run"].as_str().unwrap_or_default(),
                    data["target"].as_str().unwrap_or_default(),
                    data["revision"].as_str().unwrap_or_default(),
                    data["engine"].as_str().unwrap_or_default(),
                ),
            );
        }
        "infrastructure_plan_apply" => {
            let mut outcome = format!(
                "Pipeline reported {} · Run {} · Review {} · Commit {} · Plan JSON SHA-256 {}",
                data["outcome"].as_str().unwrap_or_default(),
                data["run"].as_str().unwrap_or_default(),
                data["review"].as_str().unwrap_or_default(),
                data["revision"].as_str().unwrap_or_default(),
                data["digest"].as_str().unwrap_or_default(),
            );
            if let Some(failure) = data["engine_failure"].as_str() {
                outcome.push_str(" · ");
                outcome.push_str(failure);
            }
            return ("Infrastructure apply reported", outcome);
        }
        "infrastructure_docker_observation" => {
            if data["outcome"] == "unverified" {
                return (
                    "Infrastructure Docker verification unconfirmed",
                    format!(
                        "{} · Context {} · {}",
                        data["resource"].as_str().unwrap_or_default(),
                        data["context"].as_str().unwrap_or_default(),
                        data["reason"]
                            .as_str()
                            .unwrap_or("Runtime verification failed."),
                    ),
                );
            }
            if data["runtime"]["removed"] == true {
                return (
                    "Infrastructure Docker removal observed",
                    format!(
                        "Removed · {} · {} · Context {} · Container {}",
                        data["resource"].as_str().unwrap_or_default(),
                        data["runtime"]["name"].as_str().unwrap_or_default(),
                        data["context"].as_str().unwrap_or_default(),
                        data["runtime"]["container_id"].as_str().unwrap_or_default(),
                    ),
                );
            }
            let ports = data["runtime"]["ports"]
                .as_array()
                .map(|ports| {
                    ports
                        .iter()
                        .filter_map(|binding| {
                            Some(format!(
                                "{}:{} → {}/{}",
                                binding["ip"]
                                    .as_str()?
                                    .parse::<std::net::IpAddr>()
                                    .ok()
                                    .map(|ip| match ip {
                                        std::net::IpAddr::V4(_) => ip.to_string(),
                                        std::net::IpAddr::V6(_) => format!("[{ip}]"),
                                    })?,
                                binding["external"].as_u64()?,
                                binding["internal"].as_u64()?,
                                binding["protocol"].as_str()?,
                            ))
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|ports| !ports.is_empty());
            return (
                "Infrastructure Docker runtime observed",
                format!(
                    "Running · {} · {} · Context {} · Image {} · {}{}",
                    data["resource"].as_str().unwrap_or_default(),
                    data["runtime"]["name"].as_str().unwrap_or_default(),
                    data["context"].as_str().unwrap_or_default(),
                    data["runtime"]["image"].as_str().unwrap_or_default(),
                    if data["runtime"]["health"] == "healthy"
                        && data["runtime"]["planned_healthcheck_matched"] == true
                    {
                        "Planned health check healthy"
                    } else if data["runtime"]["health"] == "healthy" {
                        "Healthy"
                    } else if data["runtime"]["planned_healthcheck_matched"] == true {
                        "Planned health check disabled"
                    } else {
                        "No Docker health check"
                    },
                    ports.map_or_else(String::new, |ports| format!(" · Ports {ports}")),
                ),
            );
        }
        "provider.removed" => ("Identity provider removed", "Removed"),
        "public_origin.changed" => {
            return (
                "Public origin changed",
                data["origin"]
                    .as_str()
                    .map_or_else(|| "Cleared".into(), |origin| format!("Set to {origin}")),
            );
        }
        "sessions.revoked" => ("Sessions revoked", "Revoked"),
        "rollout_check" | "check"
            if kind == "rollout_check" || data["label"] == "Kubernetes running image" =>
        {
            (
                "Kubernetes rollout check",
                match data["passed"].as_bool() {
                    Some(true) => "Expected digest verified",
                    Some(false) => "Rollout pending",
                    None => "Unknown",
                },
            )
        }
        "rollout_schedule" => (
            "Docker rollout schedule",
            match data["status"].as_str() {
                Some("scheduled") => "Scheduled",
                Some("canceled") => "Canceled",
                Some("retry") => "Retry pending",
                Some("deployed") => "Deployed",
                Some("failed") => "Failed",
                Some("obsolete") => "Obsolete",
                _ => "Updated",
            },
        ),
        "rollout_unavailable" => ("Kubernetes rollout check", "Observation unavailable"),
        crate::kubernetes::STAGED_TARGET_AUTHORIZED => {
            ("Kubernetes target authorization", "Authorized")
        }
        crate::kubernetes::STAGED_TARGET_REVOKED => ("Kubernetes target authorization", "Revoked"),
        crate::kubernetes::SCOPE_REJECTED => {
            ("Kubernetes rollout check", "Connection scope rejected")
        }
        "check" if data["label"] == "Restore previous Docker state" => (
            "Docker swap recovery",
            if data["passed"] == true {
                "Serving container restored"
            } else {
                "Restoration unconfirmed"
            },
        ),
        "check" if data["label"] == "Rebuilt image scan" => (
            "Docker image staging",
            if data["passed"] == true {
                "Staged"
            } else {
                "Failed"
            },
        ),
        "check" if data["label"] == crate::deployment::placed_observation::CANCEL_CHECK => {
            ("Docker request canceled", "Canceled before worker claim")
        }
        "check" if is_docker_rollout_check(data) => (
            "Docker rollout check",
            if data["passed"] == true {
                "Passed"
            } else {
                "Failed"
            },
        ),
        "check" => (
            "Executable installation check",
            match data["passed"].as_bool() {
                Some(true) => "Installed artifact verified",
                Some(false) => "Installed artifact mismatch",
                None => "Unknown",
            },
        ),
        "binary_installation_unavailable" => {
            ("Executable installation check", "Observation unavailable")
        }
        "export" => ("Pull request publication", "Published"),
        "publication_base_held" => (
            "Pull request publication held",
            "Provider did not confirm the verified base",
        ),
        "merge" => (
            "Pull request merge",
            match data["confirmed"].as_bool() {
                Some(true) => "Provider confirmed",
                Some(false) if data["merge_request_sent"] == false => {
                    "Provider reports a pending merge"
                }
                Some(false) => "Awaiting provider confirmation",
                None => "Confirmation unknown",
            },
        ),
        "scheduled_asset_scan" | "on_demand_asset_scan" => (
            if kind == "scheduled_asset_scan" {
                "Scheduled asset scan"
            } else {
                "On-demand asset scan"
            },
            match data["outcome"].as_str() {
                Some("queued") => "Queued",
                Some("complete") => "Completed",
                Some("failed") => "Failed",
                Some("superseded") => "Superseded",
                _ => "Unknown",
            },
        ),
        "ssh_archive_authorize" | "ssh_archive_rollback_authorize" | "ssh_archive_revoke" => {
            let (title, label, reference) = if kind == "ssh_archive_authorize" {
                (
                    "ZIP activation authorized",
                    "Current SHA-256",
                    &data["baseline_sha256"],
                )
            } else if kind == "ssh_archive_rollback_authorize" {
                (
                    "ZIP rollback authorized",
                    "Original activation",
                    &data["rollback_of"],
                )
            } else {
                (
                    "ZIP activation authorization revoked",
                    "Authorization",
                    &data["authorization"],
                )
            };
            return (
                title,
                format!(
                    "Staging record {} · SHA-256 {} · {label} {}{}",
                    data["stage"].as_str().unwrap_or_default(),
                    data["digest"].as_str().unwrap_or_default(),
                    reference.as_str().unwrap_or_default(),
                    describe_schedule(&data["window"])
                ),
            );
        }
        "ssh_archive_observe" => {
            return (
                "SSH archive runtime observation",
                format!(
                    "{} · Activation {} · Runtime SHA-256 {}{}",
                    data["outcome"].as_str().unwrap_or_default(),
                    data["activation"].as_str().unwrap_or_default(),
                    data["runtime_sha256"].as_str().unwrap_or("unavailable"),
                    data["reason"]
                        .as_str()
                        .map_or_else(String::new, |reason| format!(" · {reason}")),
                ),
            );
        }
        "ssh_archive_activate" => {
            return (
                if data["rollback_of"].is_string() {
                    "SSH archive rollback"
                } else {
                    "SSH archive activation"
                },
                format!(
                    "{} · Authorization {} · SHA-256 {}{}{}",
                    data["outcome"].as_str().unwrap_or_default(),
                    data["authorization"].as_str().unwrap_or_default(),
                    data["digest"].as_str().unwrap_or_default(),
                    data["reason"]
                        .as_str()
                        .map_or_else(String::new, |reason| format!(" · {reason}")),
                    describe_schedule(&data["window"]),
                ),
            );
        }
        "linux_dnf_batch_rollback" | "linux_dnf_batch_rollback_result" => {
            return (
                if kind == "linux_dnf_batch_rollback" {
                    "DNF rollback simulation queued"
                } else {
                    "DNF fleet rollback simulated"
                },
                format!(
                    "Execution {} · {}",
                    data["execution"].as_str().unwrap_or_default(),
                    data["outcome"].as_str().unwrap_or("queued")
                ),
            );
        }
        "linux_dnf_batch_control" if data["cancelled"] == true => {
            return (
                "DNF fleet batch cancelled",
                format!(
                    "{} queued changes cancelled",
                    data["count"].as_u64().unwrap_or_default()
                ),
            );
        }
        "linux_dnf_batch_control" => {
            return (
                if data["paused"] == true {
                    "DNF fleet batch paused"
                } else {
                    "DNF fleet batch resumed"
                },
                format!("Batch {}", data["batch"].as_str().unwrap_or_default()),
            );
        }
        "linux_dnf_batch" => {
            let count = data["jobs"].as_array().map_or(0, Vec::len);
            let window = describe_dnf_window(data);
            let waves = data["jobs"]
                .as_array()
                .and_then(|jobs| jobs.last())
                .and_then(|job| job["wave"].as_u64())
                .map_or_else(String::new, |count| format!(" · {count} waves"));
            let parallel = data["parallel"].as_u64().map_or_else(String::new, |limit| {
                format!(" · Simultaneous install limit {limit}")
            });
            let source = data["source_batch"].as_str();
            let source_summary =
                source.map_or_else(String::new, |id| format!(" · Source batch {id}"));
            return (
                if source.is_some() {
                    "DNF recovery batch queued"
                } else {
                    "DNF fleet changes queued"
                },
                format!(
                    "{count} individually approved Linux hosts{}{waves}{parallel}{window}{}{source_summary}",
                    data["canary"]["connection"]
                        .as_str()
                        .map_or_else(String::new, |id| format!(" · Canary {id}")),
                    if data["auto_verify"] == true {
                        " · Automatic installed-version verification"
                    } else {
                        ""
                    },
                ),
            );
        }
        "linux_dnf_apply"
        | "linux_dnf_worker_started"
        | "linux_dnf_apply_result"
        | "linux_dnf_verify" => {
            let (title, state) = match kind {
                "linux_dnf_apply"
                    if data["queue_job"].is_number() && data["rollback_of"].is_string() =>
                {
                    ("DNF rollback queued", "queued")
                }
                "linux_dnf_apply" if data["queue_job"].is_number() => {
                    ("DNF execution queued", "queued")
                }
                "linux_dnf_worker_started" if data["rollback_of"].is_string() => {
                    ("DNF rollback started", "running")
                }
                "linux_dnf_worker_started" => ("DNF execution started", "running"),
                "linux_dnf_apply" if data["rollback_of"].is_string() => {
                    ("DNF rollback started", "claimed")
                }
                "linux_dnf_apply" => ("DNF execution started", "claimed"),
                "linux_dnf_verify" => (
                    "DNF installed version observed",
                    data["outcome"].as_str().unwrap_or_default(),
                ),
                _ => (
                    "DNF execution recorded",
                    data["outcome"].as_str().unwrap_or_default(),
                ),
            };
            return (
                title,
                format!(
                    "{state} · {} · expected {} · Approval {}{}{}{}{}{}",
                    data["package"].as_str().unwrap_or_default(),
                    data["candidate"].as_str().unwrap_or_default(),
                    data["approval"].as_str().unwrap_or_default(),
                    describe_dnf_window(data),
                    data["wave"].as_u64().map_or_else(String::new, |wave| {
                        let mut summary = format!(" · Wave {wave}");
                        if let Some(evidence) = data["wave_evidence"].as_array() {
                            for host in evidence {
                                let id = host["execution"].as_str().unwrap_or_default();
                                let observed = host["inventory_at"].as_str().unwrap_or_default();
                                summary.push_str(&format!(
                                    " · Earlier wave execution {id}, inventory {observed}"
                                ));
                            }
                        }
                        summary
                    }),
                    if data["automatic"] == true {
                        " · Automatic verification"
                    } else {
                        ""
                    },
                    match data["follow_up_inventory"]["status"].as_str() {
                        Some("queued") => " · Post-verification inventory queued",
                        Some("host_busy") =>
                            " · Post-verification inventory skipped while the host was busy",
                        Some("configuration_changed") =>
                            " · Host configuration changed during verification",
                        _ => "",
                    },
                    data["canary_evidence"]["inventory_at"]
                        .as_str()
                        .map_or_else(String::new, |at| {
                            format!(
                                " · Canary health observed {at} · Execution {}",
                                data["canary_evidence"]["execution"]
                                    .as_str()
                                    .unwrap_or_default()
                            )
                        })
                ),
            );
        }
        "linux_dnf_approve" | "linux_dnf_revoke" => {
            return (
                if kind == "linux_dnf_approve" && data["rollback_of"].is_string() {
                    "DNF rollback approved"
                } else if kind == "linux_dnf_approve" {
                    "DNF update approved"
                } else {
                    "DNF update approval revoked"
                },
                format!(
                    "{} · {} → {} · {} · Simulation {}",
                    data["package"].as_str().unwrap_or_default(),
                    data["installed"].as_str().unwrap_or_default(),
                    data["candidate"].as_str().unwrap_or_default(),
                    data["repository"].as_str().unwrap_or_default(),
                    data["simulation"].as_str().unwrap_or_default(),
                ),
            );
        }
        "linux_dnf_simulate" => {
            return (
                if data["rollback_of"].is_string() {
                    "DNF rollback simulated"
                } else {
                    "DNF transaction simulated"
                },
                format!(
                    "{} · {} · {} → {} · {} · {} incoming, {} outgoing",
                    data["outcome"].as_str().unwrap_or_default(),
                    data["package"].as_str().unwrap_or_default(),
                    data["installed"].as_str().unwrap_or_default(),
                    data["candidate"].as_str().unwrap_or_default(),
                    data["repository"].as_str().unwrap_or_default(),
                    data["install_count"].as_u64().unwrap_or_default(),
                    data["remove_count"].as_u64().unwrap_or_default(),
                ),
            );
        }
        "ssh_archive_stage" => {
            if data["outcome"] == "canceled" {
                return (
                    "ZIP staging canceled",
                    format!(
                        "Canceled before worker claim · Job {} · SHA-256 {}",
                        data["queue_job"].as_i64().unwrap_or_default(),
                        data["digest"].as_str().unwrap_or_default(),
                    ),
                );
            }
            return (
                if data["transport"] == "ftps" {
                    "FTPS archive staging"
                } else {
                    "SSH archive staging"
                },
                format!(
                    "{} · {} · SHA-256 {}{}{}{}",
                    data["outcome"].as_str().unwrap_or_default(),
                    data["host"].as_str().unwrap_or_default(),
                    data["digest"].as_str().unwrap_or_default(),
                    if data["recovered"] == true {
                        " · Recovered from staged checksum"
                    } else if data["recovered_inbox"] == true {
                        " · Recovered from FTPS inbox checksum"
                    } else {
                        ""
                    },
                    data["inbox_file"]
                        .as_str()
                        .filter(|file| {
                            file.strip_prefix("patchrocket-")
                                .and_then(|id| id.strip_suffix(".upload"))
                                .is_some_and(|id| id.len() == 32 && review_id(id))
                        })
                        .map_or_else(String::new, |file| format!(" · FTPS inbox file {file}")),
                    data["reason"]
                        .as_str()
                        .map_or_else(String::new, |reason| format!(" · {reason}")),
                ),
            );
        }
        crate::linux_hosts::INVENTORY_AUDIT => (
            "Linux inventory collection",
            match data["outcome"].as_str() {
                Some("queued") => "Queued",
                Some("complete") => "Completed",
                Some("superseded") => "Superseded by changed or removed host settings",
                Some("failed") => data["note"].as_str().unwrap_or("Failed"),
                _ => "Unknown",
            },
        ),
        crate::delivery_discovery::cloud::AUDIT => (
            "Cloud delivery discovery",
            match data["outcome"].as_str() {
                Some("queued") => "Queued",
                Some("complete") => data["note"].as_str().unwrap_or("Completed"),
                Some("superseded") => "Superseded by changed or removed cloud settings",
                Some("failed") => data["note"].as_str().unwrap_or("Failed"),
                _ => "Unknown",
            },
        ),
        crate::linux_hosts::GROUP_CREDENTIAL => (
            if data["import"].is_string() {
                "Ansible import SSH credential assignment"
            } else {
                "Ansible group SSH credential assignment"
            },
            "Completed",
        ),
        crate::linux_hosts::offline::AUDIT => {
            let outcome = data["captured_at"]
                .as_str()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                .map_or_else(
                    || "Imported · Capture time unavailable".to_owned(),
                    |at| {
                        format!(
                            "Imported · Captured {}",
                            at.with_timezone(&chrono::Utc)
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                        )
                    },
                );
            return ("Offline Linux inventory imported", outcome);
        }

        "linux_host_configuration" => (
            "Linux host configuration",
            match data["outcome"].as_str() {
                Some("Added") => "Added",
                Some("Updated") => "Updated",
                Some("Removed") => "Removed",
                _ => "Unknown",
            },
        ),
        crate::linux_hosts::scan_schedules::GROUP_SCHEDULE => {
            let count = data["hosts"].as_array().map_or(0, Vec::len);
            let minutes = data["minutes"].as_i64().unwrap_or_default();
            let hosts = if count == 1 { "host" } else { "hosts" };
            let outcome = if minutes == 0 {
                format!("Disabled recurring scans on {count} {hosts}")
            } else {
                let unit = if minutes == 1 { "minute" } else { "minutes" };
                format!("Scheduled scans every {minutes} {unit} on {count} {hosts}")
            };
            return (
                if data["import"].is_string() {
                    "Ansible import scan schedule changed"
                } else {
                    "Ansible group scan schedule changed"
                },
                outcome,
            );
        }
        "linux_scan_schedule_changed" => {
            let cadence = |minutes: i64| {
                if minutes == 0 {
                    "Manual".to_owned()
                } else if minutes == 1 {
                    "Every minute".to_owned()
                } else {
                    format!("Every {minutes} minutes")
                }
            };
            let current = if data["action"] == "remove" {
                "Host removed".to_owned()
            } else {
                cadence(data["minutes"].as_i64().unwrap_or_default())
            };
            return (
                "Linux package scan schedule changed",
                format!(
                    "{} → {}",
                    cadence(data["previous_minutes"].as_i64().unwrap_or_default()),
                    current
                ),
            );
        }
        "asset_scan_schedule_changed" => match data["minutes"].as_i64() {
            Some(minutes) => {
                return (
                    if data["action"] == "adopt" {
                        "Asset scan schedule adopted"
                    } else {
                        "Asset scan schedule saved"
                    },
                    format!("Every {minutes} minutes"),
                );
            }
            None => ("Asset scan schedule removed", "Removed"),
        },
        crate::assignment::KIND => {
            return (
                "Remediation assignment",
                data["owner"].as_str().map_or_else(
                    || "Unassigned".into(),
                    |owner| format!("Assigned to {owner}"),
                ),
            );
        }
        "fleet_campaign" => {
            let count = data["changes"].as_array().map_or(0, Vec::len);
            let label = match data["action"].as_str() {
                Some("settings") => {
                    let s = &data["after"];
                    let enabled = if s["enabled"] == true {
                        "enabled"
                    } else {
                        "disabled"
                    };
                    return (
                        "Fleet policy saved",
                        format!(
                            "Recurring preparation {enabled} · {} canaries · Batch size {} · Allowed failures {} · {} GitOps groups",
                            s["canaries"],
                            s["batch_size"],
                            s["max_failures"],
                            s["groups"].as_array().map_or(0, Vec::len)
                        ),
                    );
                }
                Some("scheduled") => "Scheduled preparation",
                Some("created") => "Campaign created",
                Some("published") => "Grouped pull request published",
                Some("publication_queued") => "Grouped publication queued",
                Some("advance") => "Rollout batch dispatched",
                Some("retry") => "Preparation retried",
                Some("retry_targets") => "Target checks retried",
                Some("rollback") => "Rollback requested",
                _ => "Fleet campaign",
            };
            let mut outcome = format!("{count} linked changes");
            if let Some(head) = data["publication"]["head"].as_str() {
                outcome.push_str(&format!(" · Head {head}"));
            }
            return (label, outcome);
        }
        "runtime_setting_saved" => {
            if let Some(timeout) = data["value"]["timeout"].as_u64() {
                return (
                    "Scanner settings saved",
                    format!("Trivy timeout {timeout} seconds"),
                );
            }
            return (
                "Worker sandbox settings saved",
                format!(
                    "Image {} · Network {}",
                    data["value"]["image"].as_str().unwrap_or_default(),
                    data["value"]["network"].as_str().unwrap_or_default()
                ),
            );
        }
        "registry_cleanup.awaiting_approval" => ("Registry cleanup", "Awaiting approval"),
        "registry_cleanup.queued" => ("Registry cleanup", "Approved and queued"),
        "registry_cleanup.verified" => ("Registry cleanup", "Deletion verified"),
        "registry_cleanup.failed" => ("Registry cleanup", "Failed"),
        "registry_cleanup.cancelled" => ("Registry cleanup", "Cancelled"),
        "vm_package.awaiting_approval" => (
            "VM package update",
            data["result"].as_str().unwrap_or("Approval required"),
        ),
        "vm_package.plan_queued" if data["rollback_of"].is_string() => {
            ("VM package update", "Rollback plan queued")
        }
        "vm_package.plan_queued" => (
            "VM package update",
            "Plan queued after health checks passed",
        ),
        "vm_package.apply_queued" => ("VM package update", "Approved and queued"),
        "vm_package.reboot_recovered" => ("VM package update", "Health checks passed after reboot"),
        "vm_package.reboot_observed" => ("VM package update", "Reboot observed in host inventory"),
        "vm_package.verified" => ("VM package update", "Installed version verified"),
        "vm_package.unverified" => ("VM package update", "Update outcome unverified"),
        "vm_package.closed_unverified" => ("VM package update", "Closed without verification"),
        "vm_package.failed" => ("VM package update", "Failed"),
        "vm_package.cancelled" => ("VM package update", "Cancelled"),
        "approval_policy_saved" => {
            let mut outcome = match data["independent"].as_bool() {
                Some(true) => "Independent verification required",
                Some(false) => "Independent verification optional",
                None => "Saved",
            }
            .to_owned();
            if let Some(required) = data["require_plan_authorization"].as_bool() {
                outcome.push_str(if required {
                    " · Infrastructure apply authorization required"
                } else {
                    " · Infrastructure apply authorization optional"
                });
            }
            let strategies = match &data["strategies"] {
                Value::Array(values) => {
                    Some(values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                }
                Value::Object(values) => Some(values.values().filter_map(Value::as_str).collect()),
                _ => None,
            };
            if let Some(strategies) = strategies {
                outcome.push_str(" · Allowed strategies ");
                if strategies.is_empty() {
                    outcome.push_str("none");
                } else {
                    outcome.push_str(&strategies.join(", "));
                }
            }
            return ("Approval policy saved", outcome);
        }
        "jenkins_credential_changed" => (
            "Jenkins server credential",
            if data["action"] == "removed" {
                "Removed"
            } else {
                "Saved"
            },
        ),
        "registry_host_credential_changed" => (
            "Registry host credential changed",
            if data["action"] == "removed" {
                "Removed"
            } else {
                "Saved"
            },
        ),
        "repository_link_created" => ("Repository link added", "Saved"),
        "repository_link_removed" => ("Repository link removed", "Removed"),
        "repository_link_scope_changed" => ("Provisioning file changed", "Saved"),
        _ => ("Unknown", "Unknown"),
    };
    (label, outcome.into())
}

pub(crate) fn csv(report: &Value) -> Response {
    if let Some(message) = report["filter_error"].as_str() {
        return (StatusCode::BAD_REQUEST, message.to_owned()).into_response();
    }
    if let Some(message) = report["export_error"].as_str() {
        return (StatusCode::UNPROCESSABLE_ENTITY, message.to_owned()).into_response();
    }
    let mut body =
        String::from("id,created_at_unix,actor,event,target,outcome,job_id,request_id\r\n");
    if let Some(events) = report["events"].as_array() {
        for event in events {
            let epoch = event["created_at"]
                .as_i64()
                .map(|epoch| epoch.to_string())
                .unwrap_or_default();
            let job = event["job"]
                .as_i64()
                .map(|id| id.to_string())
                .unwrap_or_default();
            let fields = [
                event["id"].as_str().unwrap_or_default(),
                &epoch,
                event["actor"].as_str().unwrap_or_default(),
                event["event"].as_str().unwrap_or_default(),
                event["target"].as_str().unwrap_or_default(),
                event["outcome"].as_str().unwrap_or_default(),
                &job,
                event["request_id"].as_str().unwrap_or_default(),
            ];
            body.push_str(&fields.map(csv_cell).join(","));
            body.push_str("\r\n");
        }
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=patchrocket-audit.csv",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

pub(crate) fn csv_cell(value: &str) -> String {
    let prefix = if value.trim_start().starts_with(['=', '+', '-', '@'])
        || value.starts_with(['\t', '\r', '\n'])
    {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", value.replace('"', "\"\""))
}

pub(crate) fn is_docker_rollout_check(data: &Value) -> bool {
    matches!(
        data["label"].as_str(),
        Some(
            "Running Docker image"
                | "Rollback Docker image"
                | "Docker target health"
                | "Restore previous Docker state"
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewer_correlates_infrastructure_runtime_with_the_apply_receipt() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let apply = "a".repeat(64);
        let review = "b".repeat(32);
        let repository = "c".repeat(64);
        let digest = "d".repeat(64);
        let observed = "e".repeat(32);
        for (id, kind, data) in [
            (
                &apply,
                "infrastructure_plan_apply",
                json!({
                    "repository":repository,"review":review,"digest":digest,"outcome":"succeeded","run":"private/pipeline"
                }),
            ),
            (
                &observed,
                "infrastructure_docker_observation",
                json!({
                    "repository":repository,"apply":apply,"digest":digest,"outcome":"verified",
                    "runtime":{"image":format!("sha256:{digest}"),"name":"private-host"},
                }),
            ),
        ] {
            db.execute(
                "INSERT INTO operational_audit VALUES (?1,?2,'worker',1,?3)",
                rusqlite::params![id, kind, data.to_string()],
            )
            .unwrap();
        }
        let read = Connection::Sqlite(&db);
        let report = for_principal(
            &read,
            &HashMap::from([
                ("kind".into(), "infrastructure_activity".into()),
                ("target".into(), apply),
            ]),
            false,
            None,
        )
        .unwrap();
        let events = report["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|event| {
            event["event"] == "Infrastructure apply reported"
                && event["outcome"]
                    .as_str()
                    .unwrap()
                    .starts_with("Pipeline reported success")
        }));
        assert!(events.iter().any(|event| {
            event["event"] == "Infrastructure Docker observation"
                && event["outcome"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("Observed image digest sha256:{digest}"))
        }));
        assert!(!report.to_string().contains("private"));
    }

    #[test]
    fn reviewer_proof_requires_the_attempt_and_approved_patch_digest() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let attempt = "a".repeat(24);
        let other_attempt = "b".repeat(24);
        let digest = "c".repeat(64);
        let old_digest = "d".repeat(64);
        for (id, change, kind, patch) in [
            ("approved-proof", &attempt, "independent", &digest),
            ("older-proof", &attempt, "independent", &old_digest),
            ("different-attempt", &other_attempt, "independent", &digest),
            ("request", &attempt, "independent_queued", &digest),
        ] {
            db.execute(
                "INSERT INTO audit (id,change_id,created_at,kind,data)
                 VALUES (?1,?2,'2026-01-03T00:00:00+00:00',?3,?4)",
                rusqlite::params![
                    id,
                    change,
                    kind,
                    json!({"passed":true,"patch_sha256":patch}).to_string()
                ],
            )
            .unwrap();
        }
        let db = Connection::Sqlite(&db);
        let query = HashMap::from([
            ("kind".into(), "independent_verification".into()),
            ("target".into(), attempt),
            ("patch_sha256".into(), digest),
        ]);
        let report = for_principal(&db, &query, false, None).unwrap();
        assert_eq!(report["events"].as_array().unwrap().len(), 1);
        assert_eq!(report["events"][0]["id"], "approved-proof");
    }

    #[test]
    fn reviewer_merge_lookup_requires_provider_confirmation() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let head = "b".repeat(40);
        let commit = "c".repeat(40);
        let change = "d".repeat(24);
        for (id, kind, payload) in [
            (
                "pending",
                "merge",
                json!({"url":"https://private.example/pr/42",
                "head":head,"merge_commit":commit,"confirmed":false}),
            ),
            (
                "confirmed",
                "merge",
                json!({"url":"https://private.example/pr/42",
                "head":head,"merge_commit":commit,"confirmed":true}),
            ),
            ("patch-only", "export", json!({"head":head})),
        ] {
            db.execute(
                "INSERT INTO audit (id,change_id,created_at,kind,data)
                 VALUES (?1,?2,'2026-01-03T00:00:00+00:00',?3,?4)",
                rusqlite::params![id, change, kind, payload.to_string()],
            )
            .unwrap();
        }
        let db = Connection::Sqlite(&db);
        let mut query = HashMap::from([
            ("kind".into(), "source_publication".into()),
            ("target".into(), commit),
        ]);
        let verified = for_principal(&db, &query, false, None).unwrap();
        assert_eq!(verified["events"].as_array().unwrap().len(), 1);
        assert_eq!(verified["events"][0]["id"], "confirmed");
        query.insert("target".into(), head);
        let all_for_head = for_principal(&db, &query, false, None).unwrap();
        let rows = all_for_head["events"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|row| {
            row["id"] == "pending"
                && row["outcome"]
                    .as_str()
                    .unwrap()
                    .starts_with("Awaiting provider confirmation")
        }));
        assert!(!all_for_head.to_string().contains("private.example"));
    }

    #[test]
    fn reviewer_filters_before_pagination_and_projects_only_allowed_evidence() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let host_id = "a".repeat(32);
        for index in 0..105 {
            db.execute(
                "INSERT INTO operational_audit VALUES (?1,'monitoring_access_changed','admin',?2,?3)",
                rusqlite::params![format!("{index:032x}"), 100 + index,
                    json!({"note":"private pipeline handoff", "connection":host_id}).to_string()],
            ).unwrap();
        }
        let receipt = "b".repeat(32);
        db.execute(
            "INSERT INTO operational_audit VALUES (?1,'ssh_archive_observe','worker',2,?2)",
            rusqlite::params![
                receipt,
                json!({"connection":host_id, "outcome":"verified",
                "reason":"private observation detail", "runtime_sha256":"e".repeat(64),
                "digest":"e".repeat(64), "job":42, "request":"c".repeat(32)})
                .to_string()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO operational_audit VALUES (?1,'linux_inventory_collection','worker',1,?2)",
            rusqlite::params![
                "d".repeat(32),
                json!({"connection":host_id, "outcome":"failed",
                "result":"private SSH diagnostic", "job":41})
                .to_string()
            ],
        )
        .unwrap();
        let read = Connection::Sqlite(&db);
        let query = HashMap::from([("target".into(), host_id)]);
        let review = for_principal(&read, &query, false, None).unwrap();
        assert_eq!(review["events"].as_array().unwrap().len(), 2);
        assert_eq!(review["has_next"], false);
        assert_eq!(review["events"][0]["id"], receipt);
        assert_eq!(
            review["events"][0]["outcome"],
            format!(
                "Verified · ZIP SHA-256 {digest} · Runtime ZIP SHA-256 {digest}",
                digest = "e".repeat(64)
            )
        );
        assert_eq!(review["events"][0]["request_id"], "c".repeat(32));
        assert_eq!(review["events"][1]["job"], 41);
        assert!(!review.to_string().contains("private"));
        assert!(!review.to_string().contains("can_revoke_plan"));
        for digest in ["e".repeat(64), format!("sha256:{}", "e".repeat(64))] {
            let zip = for_principal(
                &read,
                &HashMap::from([("target".into(), digest)]),
                false,
                None,
            )
            .unwrap();
            assert_eq!(zip["events"].as_array().unwrap().len(), 1);
            assert_eq!(zip["events"][0]["id"], receipt);
        }
        let denied = for_principal(
            &read,
            &HashMap::from([
                ("kind".into(), "infrastructure_plan_authorization".into()),
                ("format".into(), "csv".into()),
                ("scope".into(), "all".into()),
            ]),
            false,
            None,
        )
        .unwrap();
        assert_eq!(csv(&denied).status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn reviewer_package_evidence_does_not_infer_observed_versions() {
        let approval = review_entry(
            "approval",
            "linux_dnf_approve",
            &json!({
                "package":"bash.x86_64", "installed":"0:5.1.8-9.el9", "candidate":"0:5.1.8-10.el9",
                "repository":"private.repo", "observed_version":"not a version",
            }),
            None,
            "admin",
            Some(1),
            true,
        );
        assert_eq!(
            approval["outcome"],
            "Approved · Package bash.x86_64 · Previous version 0:5.1.8-9.el9 · Approved version 0:5.1.8-10.el9"
        );
        let observation = review_entry(
            "receipt",
            "vm_package.unverified",
            &json!({
                "package":"example", "plan":{"previous":"1.0","version":"2:1.2~rc1"},
                "observed":{"version":"1.1","machine":"private machine"},
            }),
            Some(&"a".repeat(32)),
            "worker",
            Some(2),
            true,
        );
        assert_eq!(
            observation["outcome"],
            "Unverified · Package example · Previous version 1.0 · Target version 2:1.2~rc1 · Observed version 1.1"
        );
    }

    #[test]
    fn reviewer_runtime_evidence_uses_recorded_digests_without_registry_paths() {
        let hash = "1".repeat(64);
        let payload = json!({"passed":false,"image":format!("private.registry/fleet@sha256:{hash}"),
            "ready":1,"expected":2, "note":"private issue"});
        assert_eq!(
            review_artifact_evidence("rollout_check", &payload, "Failed"),
            format!(
                "Failed · Expected image digest sha256:{hash} · 1/2 replicas ready at the recorded digest"
            )
        );
        assert_eq!(
            review_artifact_evidence(
                "release_tracking",
                &json!({"status":"waiting","image":payload["image"]}),
                "Pending"
            ),
            "Pending"
        );
        assert_eq!(
            review_artifact_evidence(
                "check",
                &json!({"label":"Running Docker image","observed_image":"private.registry/fleet:latest"}),
                "Failed"
            ),
            "Failed"
        );
    }

    #[test]
    fn merge_confirmation_is_correlated_to_dispatch_and_observation_jobs() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute(
            "INSERT INTO audit (id,change_id,created_at,kind,data)
             VALUES ('finished','change','2026-01-03T00:00:00+00:00','merge_confirmation_finished',?1)",
            [json!({"job":14,"confirmation_job":19,"connection":"repo",
                    "actor":"worker","status":"confirmed","binding":{"url":"https://example.test/pr/1"}}).to_string()],
        ).unwrap();
        let db = Connection::Sqlite(&db);
        for target in ["14", "19", "repo"] {
            let history = report(
                &db,
                &[
                    ("kind".into(), "source_publication".into()),
                    ("target".into(), target.into()),
                ]
                .into(),
            )
            .unwrap();
            assert_eq!(history["events"].as_array().unwrap().len(), 1);
            assert_eq!(history["events"][0]["job"], 19);
            assert_eq!(history["events"][0]["actor"], "worker");
        }
    }

    #[test]
    fn scan_history_filters_shared_images_by_recorded_cluster() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let first_cluster = "a".repeat(32);
        let second_cluster = "b".repeat(32);
        let shared_image = format!("registry.example.test/app@sha256:{}", "1".repeat(64));
        let other_image = format!("registry.example.test/app@sha256:{}", "2".repeat(64));
        for (id, cluster, image) in [
            ("shared-first", &first_cluster, &shared_image),
            ("shared-second", &second_cluster, &shared_image),
            ("other-first", &first_cluster, &other_image),
        ] {
            db.execute(
                "INSERT INTO operational_audit VALUES (?1,'on_demand_asset_scan','worker',0,?2)",
                rusqlite::params![
                    id,
                    json!({"cluster_connection":cluster,"cluster_job":42,"image_reference":image,
                           "outcome":"failed"})
                    .to_string()
                ],
            )
            .unwrap();
        }
        let db = Connection::Sqlite(&db);
        let mut filters = HashMap::from([
            ("kind".into(), "on_demand_asset_scan".into()),
            ("target".into(), shared_image),
            ("scan_outcome".into(), "failed".into()),
        ]);
        let shared = report(&db, &filters).unwrap();
        assert_eq!(shared["events"].as_array().unwrap().len(), 2);

        for (cluster, id) in [
            (first_cluster, "shared-first"),
            (second_cluster, "shared-second"),
        ] {
            filters.insert("scan_cluster".into(), cluster.clone());
            let history = report(&db, &filters).unwrap();
            let events = history["events"].as_array().unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["id"], id);
            assert!(events[0]["outcome"].as_str().unwrap().contains(&cluster));
        }
    }

    #[test]
    fn sorts_same_second_group_requests_by_dispatch_order() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        for (id, jobs) in [("z-earlier", [9, 10]), ("a-later", [11, 12])] {
            let evidence = json!({
                "group":"fleet",
                "jobs":jobs.map(|job| json!({"job":job,"name":"host"}))
            });
            db.execute(
                "INSERT INTO operational_audit VALUES (?1,'linux_group_inventory_refresh','admin',100,?2)",
                rusqlite::params![id, evidence.to_string()],
            )
            .unwrap();
        }
        let history = report(
            &Connection::Sqlite(&db),
            &[
                ("kind".into(), "linux_group_inventory_refresh".into()),
                ("target".into(), "fleet".into()),
            ]
            .into(),
        )
        .unwrap();
        assert_eq!(history["events"][0]["id"], "a-later");
        assert_eq!(history["events"][1]["id"], "z-earlier");
    }

    #[test]
    fn pages_the_combined_history_and_preserves_filters() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        for index in 0..100 {
            db.execute(
                "INSERT INTO operational_audit VALUES (?1,'registry_host_credential_changed',
                 'admin',unixepoch('2026-01-02') + ?2,'{}')",
                rusqlite::params![format!("registry-{index:03}"), index],
            )
            .unwrap();
        }
        db.execute_batch(
            "INSERT INTO audit VALUES ('approval-new','change','2026-01-03T00:00:00+00:00',
               'transition','{\"to\":\"approved\"}'),
             ('approval-old','change','2026-01-01T00:00:00+00:00','transition','{\"to\":\"approved\"}');",
        ).unwrap();
        let db = Connection::Sqlite(&db);
        let first = report(&db, &HashMap::new()).unwrap();
        assert_eq!(first["events"].as_array().unwrap().len(), 100);
        assert_eq!(first["events"][0]["id"], "approval-new");
        assert_eq!(first["has_next"], true);
        let second = report(&db, &[("page".into(), "2".into())].into()).unwrap();
        assert_eq!(second["events"].as_array().unwrap().len(), 2);
        assert_eq!(second["events"][0]["id"], "registry-000");
        assert_eq!(second["events"][1]["id"], "approval-old");
        assert_eq!(second["has_next"], false);
        let export = report(
            &db,
            &[
                ("page".into(), "2".into()),
                ("format".into(), "csv".into()),
                ("scope".into(), "all".into()),
            ]
            .into(),
        )
        .unwrap();
        assert_eq!(export["events"].as_array().unwrap().len(), 102);
        assert_eq!(export["events"][0]["id"], "approval-new");
        assert_eq!(export["events"][101]["id"], "approval-old");

        let filtered = report(
            &db,
            &[("kind".into(), "registry_host_credential_changed".into())].into(),
        )
        .unwrap();
        assert_eq!(filtered["events"].as_array().unwrap().len(), 100);
        assert_eq!(filtered["has_next"], false);
        let one_day = report(
            &db,
            &[
                ("from".into(), "2026-01-02".into()),
                ("through".into(), "2026-01-02".into()),
            ]
            .into(),
        )
        .unwrap();
        assert_eq!(one_day["events"].as_array().unwrap().len(), 100);
        assert!(
            one_day["events"]
                .as_array()
                .unwrap()
                .iter()
                .all(|event| event["id"].as_str().unwrap().starts_with("registry-"))
        );
        assert_eq!(one_day["has_next"], false);
    }
}
