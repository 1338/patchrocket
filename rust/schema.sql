CREATE TABLE IF NOT EXISTS assets (
    id TEXT NOT NULL PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
    observed_at TEXT NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS asset_links (
    source_id TEXT NOT NULL, target_id TEXT NOT NULL, kind TEXT NOT NULL,
    observed_at TEXT NOT NULL, discovery TEXT NOT NULL,
    PRIMARY KEY (source_id, target_id, kind)
);
CREATE TABLE IF NOT EXISTS provisioning_link_files (
    asset_id TEXT NOT NULL, repository_id TEXT NOT NULL, path TEXT NOT NULL,
    revision TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, repository_id)
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT NOT NULL PRIMARY KEY, asset_id TEXT NOT NULL, source TEXT NOT NULL,
    last_seen TEXT NOT NULL, active INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS rust_findings_asset_source_active ON findings (asset_id, source, active);
CREATE TABLE IF NOT EXISTS changes (
    id TEXT NOT NULL PRIMARY KEY, asset_id TEXT NOT NULL, finding_id TEXT NOT NULL,
    status TEXT NOT NULL, created_at TEXT NOT NULL, strategy TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS rust_changes_finding_created ON changes (finding_id, created_at);
CREATE TABLE IF NOT EXISTS audit (
    id TEXT NOT NULL PRIMARY KEY, change_id TEXT NOT NULL,
    created_at TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS rust_audit_change_id ON audit (change_id, id);
CREATE TABLE IF NOT EXISTS scan_schedules (
    id TEXT NOT NULL PRIMARY KEY, next_at INTEGER NOT NULL, lease_until INTEGER NOT NULL,
    interval_seconds INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS rust_scan_schedules_due ON scan_schedules (next_at, lease_until);
CREATE TABLE IF NOT EXISTS approval_policies (id TEXT NOT NULL PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approval_policy_history (
    repository_id TEXT NOT NULL, revision INTEGER NOT NULL,
    saved_at INTEGER NOT NULL, actor TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (repository_id, revision)
);
CREATE TABLE IF NOT EXISTS operational_audit (
    id TEXT NOT NULL PRIMARY KEY, kind TEXT NOT NULL,
    actor TEXT NOT NULL, created_at INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS operational_audit_history ON operational_audit (kind, created_at, id);
CREATE TABLE IF NOT EXISTS rollout_schedules (
    id TEXT NOT NULL PRIMARY KEY, not_before INTEGER NOT NULL, lease_until INTEGER NOT NULL,
    status TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS rust_rollout_schedules_due ON rollout_schedules (status, not_before);
CREATE TABLE IF NOT EXISTS release_tracking (
    id TEXT NOT NULL PRIMARY KEY, next_at INTEGER NOT NULL, lease_until INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS rust_release_tracking_due ON release_tracking (next_at, lease_until);
CREATE TABLE IF NOT EXISTS operator_settings (id TEXT NOT NULL PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS inventory_connections (
    id TEXT NOT NULL PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dashboard_auth_attempts (
    id TEXT NOT NULL PRIMARY KEY, attempts INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rust_auth_attempts_expiration ON dashboard_auth_attempts (expires_at);
INSERT INTO operator_settings (id, data)
VALUES ('auth:bootstrap', '{"initialized":false,"expires":0}')
ON CONFLICT (id) DO NOTHING;
