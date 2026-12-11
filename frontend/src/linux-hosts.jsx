import { ArchiveScheduleFields, MaintenanceSchedules, ScheduleFields, maintenanceSchedulesUrl } from './maintenance-schedules.jsx';
import { MaintenanceWindow } from './maintenance-window.jsx';
import { useEffect, useLayoutEffect, useState } from 'preact/hooks';
import { api } from './api.js';
import { Credential, UtcTime } from './settings.jsx';
import { vmPackageStatus } from './vm-packages.jsx';
import { filteredListUrl, gettingStartedChoicePrefix, gettingStartedDiscoverySection, replaceQueryParameter } from './navigation.js';

const path = '/settings/linux-hosts';
function ansibleDiscoveryUrl({ id, group }, credentials = false) {
    return filteredListUrl('/settings/getting-started', {
        discovery_group: group, discovery_import: group ? '' : id, discovery_credentials: credentials ? '1' : '',
    }, '#' + gettingStartedDiscoverySection);
}

function ansibleCredentialReviewUrl(receipt) {
    return receipt.group
        ? filteredListUrl(path, { host_group: receipt.group, host_credentials: '1' }, '#saved-linux-hosts')
        : ansibleDiscoveryUrl(receipt, true);
}

const inventoryFailed = row => row.last_inventory_collection?.status === 'failed'
    || (row.operation === 'discover' && row.status === 'failed');
const updateStates = {
    ready: 'Ready to plan',
    held: 'On health hold',
    in_progress: 'Update in progress',
    inventory_required: 'Inventory required',
    unsupported: 'APT updates unsupported',
    disabled: 'APT updates disabled',
};

function PackageBatch({ batch, token }) {
    const [selected, setSelected] = useState([]);
    const [rollback, setRollback] = useState({});
    const canRollback = Boolean(batch && !batch.source_batch && batch.hosts.some(host => host.rollback_attempt));
    async function prepareRollback(event) {
        event.preventDefault();
        if (rollback.pending) return;
        const body = new URLSearchParams(new FormData(event.currentTarget));
        body.set('action', 'linux_package_batch_rollback');
        setRollback({ pending: true });
        try {
            const result = await api(path, { method: 'POST', body, preserveDraft: true });
            location.assign(result.redirect);
        } catch (error) {
            setRollback({ error: error.message });
        }
    }

    return <section class="panel" aria-labelledby="package-batch-heading">
        <header><div><h2 id="package-batch-heading">{batch?.source_batch ? 'Package rollback batch' : 'Package batch'}</h2>
            {batch && <p><code>{batch.package}</code> · {batch.actor} · <UtcTime value={batch.created_at}/></p>}
            <MaintenanceWindow schedule={batch?.window} occurrence={batch?.window_occurrence}/>
            {batch?.parallel && <p>{batch.in_flight} of {batch.parallel} install slots in use</p>}
        </div><div class="actions">
            <a href={path + '#saved-linux-hosts'}>All Linux hosts</a>
            {batch?.source_batch && <a href={path + '?batch=' + encodeURIComponent(batch.source_batch)}>Source batch</a>}
            {batch?.recovery_batches?.map(id => <a key={id} href={path + '?batch=' + encodeURIComponent(id)}>
                Rollback batch {id.slice(0, 8)}
            </a>)}
            {batch && <a href={location.pathname + location.search}>Refresh batch</a>}
            {batch && <a href={'/settings/audit?' + new URLSearchParams({ kind: 'linux_package_batch_plan', target: batch.id })}>Batch audit</a>}
        </div></header>
        {batch && <form method="post" action={path} class="settings-content actions">
            <input type="hidden" name="_token" value={token}/>
            <input type="hidden" name="batch_id" value={batch.id}/>
            <input type="hidden" name="batch_state" value={batch.paused ? 'active' : 'paused'}/>
            <button class="button secondary" name="action" value="linux_package_batch_control">
                {batch.paused ? 'Resume batch' : 'Pause batch'}
            </button>
            {batch.paused && <p role="status">Batch paused. Resume it before approving more updates.</p>}
        </form>}
        {canRollback && <form method="post" action={path} class="settings-content actions" onSubmit={prepareRollback}>
            <input type="hidden" name="_token" value={token}/>
            <input type="hidden" name="batch_id" value={batch.id}/>
            <input type="hidden" name="refresh_hosts" value={selected.join(',')}/>
            <button class="button secondary" name="action" value="linux_package_batch_rollback"
                disabled={!selected.length || batch.in_flight !== 0 || rollback.pending}>
                Prepare rollback for {selected.length} {selected.length === 1 ? 'host' : 'hosts'}
            </button>
            <small>Preparation pauses the source batch. Each rollback requires separate approval.</small>
            {rollback.error && <p class="notice warning" role="alert">{rollback.error}</p>}
        </form>}
        {batch ? batch.hosts.map(host => <div key={host.id} class="asset-row">
            <span>{canRollback && host.rollback_attempt && <label class="check-filter">
                <input type="checkbox" checked={selected.includes(host.id)} onChange={event => {
                    const checked = event.currentTarget.checked;
                    setSelected(current => checked ? [...current, host.id] : current.filter(id => id !== host.id));
                }}/> Select {host.name ?? host.id} for rollback
            </label>}<strong>{host.name ?? host.id}</strong>
                <small>{host.wave && <>Wave {host.wave} · </>}{host.is_canary && 'Canary · '}{vmPackageStatus(host.status)}{host.version && <> · <code>{host.version}</code></>}</small>
                {host.hold && <small>{host.hold}</small>}
            </span>
            <div class="actions">
                {host.package_url && <a href={host.package_url}>Open package updates</a>}
                {host.history_url && <a href={host.history_url}>View attempt evidence</a>}
            </div>
        </div>) : <p class="empty">Package batch unavailable.</p>}
    </section>;
}

const dnfBatchHistoryUrl = path + '?dnf_batches=1';

const batchProgressLabels = {
    queued: 'queued',
    running: 'running',
    needs_verification: 'awaiting verification',
    verified: 'verified',
    ended: 'closed without verification',
};

function DnfBatchHistory({ history }) {
    return <section class="panel" aria-labelledby="dnf-batch-history-heading">
        <header>
            <h2 id="dnf-batch-history-heading">DNF batch history</h2>
            <a href={path + '#saved-linux-hosts'}>All Linux hosts</a>
        </header>
        {history.rows.length === 0 && <p class="empty">No DNF batches on this page.</p>}
        {history.rows.map(batch => <div key={batch.id} class="asset-row">
            <span>
                <a href={filteredListUrl(path, { dnf_batch: batch.id })}>
                    {batch.source_batch ? 'Recovery batch' : 'Fleet batch'} {batch.id.slice(0, 8)}
                </a>
                <small><UtcTime value={batch.created_at}/> · {batch.actor}</small>
                <small>{batch.packages.join(', ')}{batch.other_packages > 0 && ` and ${batch.other_packages} more`}</small>
            </span>
            <span>
                <small>{batch.total} {batch.total === 1 ? 'host' : 'hosts'}</small>
                <small>{Object.entries(batchProgressLabels).filter(([status]) => batch.counts[status] > 0)
                    .map(([status, label]) => `${batch.counts[status]} ${label}`).join(' · ')}</small>
                {batch.paused && <small>Paused</small>}
                {batch.cancelled && <small>Remaining work cancelled</small>}
            </span>
        </div>)}
        {(history.next || history.has_cursor) && <nav class="settings-content actions" aria-label="DNF batch history pages">
            {history.has_cursor && <a href={dnfBatchHistoryUrl}>Newest batches</a>}
            {history.next && <a href={filteredListUrl(path, { dnf_batches: '1', before: history.next })}>Older batches</a>}
        </nav>}
    </section>;
}

function DnfBatch({ batch, token }) {
    const [submission, setSubmission] = useState({});
    const [confirmCancel, setConfirmCancel] = useState(false);
    const [recoveryHosts, setRecoveryHosts] = useState([]);
    const [approvedRollbacks, setApprovedRollbacks] = useState([]);
    const selectedRollbacks = batch?.jobs.filter(job => approvedRollbacks.includes(job.execution) && job.rollback_plan?.approval) ?? [];
    const batchUrl = batch && filteredListUrl(path, { dnf_batch: batch.id });

    async function submit(event, action, fields) {
        event.preventDefault();
        if (submission.pending) return;
        setSubmission({ pending: true });
        const body = new URLSearchParams({ action, _token: token, batch_id: batch.id, ...fields });
        try {
            const result = await api(batchUrl, { method: 'POST', body, preserveDraft: true });
            if (action === 'linux_dnf_batch_rollback_apply') location.assign(result.redirect);
            else location.reload();
        } catch (error) {
            setSubmission({ error: error.message });
        }
    }

    return <section class="panel" aria-labelledby="dnf-batch-heading">
        <header><div>
            <h2 id="dnf-batch-heading">{batch?.source_batch ? 'DNF recovery batch' : 'DNF fleet batch'}</h2>
            {batch?.parallel && <p>{batch.in_flight} of {batch.parallel} install slots in use</p>}
            {batch?.auto_verify && <p>Automatic installed-version verification enabled</p>}
            <MaintenanceWindow schedule={batch?.batch_window} occurrence={batch?.window_occurrence}/>
        </div><div class="actions">
            <a href={path + '#saved-linux-hosts'}>All Linux hosts</a>
            <a href={dnfBatchHistoryUrl}>DNF batch history</a>
            {batch && <a href={batchUrl}>Refresh batch</a>}
            {batch?.source_batch && <a href={filteredListUrl(path, { dnf_batch: batch.source_batch })}>Source DNF batch</a>}
            {batch?.recovery_batches?.map(id => <a key={id} href={filteredListUrl(path, { dnf_batch: id })}>
                DNF recovery batch {id.slice(0, 8)}
            </a>)}
            {batch && <a href={filteredListUrl('/settings/audit', { target: batch.id })}>Batch audit</a>}
        </div></header>
        {batch ? <>
            <div class="settings-content">
                <p role="status">{batch.waiting} of {batch.jobs.length} hosts waiting to start{batch.cancelled ? ' · Remaining changes cancelled' : batch.paused && ' · Paused'}</p>
                {batch.waiting > 0 && batch.parallel && batch.in_flight >= batch.parallel &&
                    <p>Waiting for an install slot. An install with an unconfirmed outcome keeps its slot until verification resolves it.</p>}
                {batch.waiting > 0 && <form onSubmit={event => submit(event, 'linux_dnf_batch_control', { batch_state: event.submitter.value })}>
                    <div class="actions">
                        <button class="button secondary" value={batch.paused ? 'active' : 'paused'} disabled={submission.pending}>
                            {batch.paused ? 'Resume DNF batch' : 'Pause DNF batch'}
                        </button>
                        {!confirmCancel && <button class="button secondary" type="button" disabled={submission.pending}
                            onClick={() => setConfirmCancel(true)}>Cancel queued changes</button>}
                    </div>
                    {confirmCancel ? <div>
                        <p>Cancel changes that have yet to start? Each cancelled change requires a fresh approval before it can run again.</p>
                        <div class="actions">
                            <button class="button secondary" value="cancelled" disabled={submission.pending}>Confirm cancellation</button>
                            <button class="button secondary" type="button" disabled={submission.pending}
                                onClick={() => setConfirmCancel(false)}>Keep queued changes</button>
                        </div>
                    </div> : <small>Changes already started can finish while the batch is paused or after queued changes are cancelled.</small>}
                </form>}
                {batch.can_prepare_rollback && batch.jobs.some(job => job.can_prepare_rollback) && <form
                    onSubmit={event => submit(event, 'linux_dnf_batch_rollback', { refresh_hosts: recoveryHosts.join(',') })}>
                    <button class="button secondary" disabled={submission.pending || recoveryHosts.length === 0}>
                        Prepare DNF rollback for {recoveryHosts.length} {recoveryHosts.length === 1 ? 'host' : 'hosts'}
                    </button>
                    <small>Select hosts below. Review and approve each rollback before applying it.</small>
                </form>}
                {batch.jobs.some(job => job.rollback_plan?.approval) && <form onSubmit={event => submit(event, 'linux_dnf_batch_rollback_apply', {
                    dnf_batch_reviews: selectedRollbacks.map(job => job.connection + ':' + job.rollback_plan.approval).join(','),
                    dnf_auto_verify: event.currentTarget.elements.dnf_auto_verify.checked ? '1' : '0',
                })}>
                    <label class="check-filter"><input type="checkbox" name="dnf_auto_verify" defaultChecked disabled={submission.pending}/>
                        Verify restored versions automatically
                    </label>
                    <button class="button secondary" disabled={submission.pending || selectedRollbacks.length === 0}>
                        Queue {selectedRollbacks.length} approved DNF {selectedRollbacks.length === 1 ? 'rollback' : 'rollbacks'}
                    </button>
                    <small>Recovery installs run one host at a time. Each host must pass verification and inventory before the next starts.</small>
                </form>}
                {submission.error && <p class="notice warning" role="alert">{submission.error}</p>}
            </div>
            {batch.jobs.map(job => <div key={job.execution} class="asset-row">
                <span>
                    {batch.can_prepare_rollback && job.can_prepare_rollback && <label class="check-filter">
                        <input type="checkbox" checked={recoveryHosts.includes(job.execution)} disabled={submission.pending}
                            onChange={event => {
                                const checked = event.currentTarget.checked;
                                setRecoveryHosts(current => checked ? [...current, job.execution] : current.filter(id => id !== job.execution));
                            }}/>
                        Select {job.target} for DNF rollback
                    </label>}
                    {job.rollback_plan?.approval && <label class="check-filter">
                        <input type="checkbox" checked={approvedRollbacks.includes(job.execution)} disabled={submission.pending}
                            onChange={event => {
                                const checked = event.currentTarget.checked;
                                setApprovedRollbacks(current => checked ? [...current, job.execution] : current.filter(id => id !== job.execution));
                            }}/>
                        Select approved DNF rollback for {job.target}
                    </label>}
                    <strong>{job.target}</strong>
                    <small>{job.wave && <>Wave {job.wave} · </>}{job.canary && 'Canary · '}{job.package} · <code>{job.candidate}</code></small>
                    <small>{job.status ? dnfStatus(job.status) : 'Execution unavailable'}</small>
                    {job.status?.wave_hold && <small>{job.status.wave_hold.reason}</small>}
                    {job.status?.canary_hold && <small>{job.status.canary_hold}</small>}
                    {job.rollback_plan && <small>{job.rollback_plan.outcome === 'queued' ? 'Rollback simulation queued'
                        : job.rollback_plan.outcome === 'single_package' ? 'Rollback simulation ready for review'
                        : 'Rollback simulation requires attention'}</small>}
                </span>
                <div class="actions">
                    <a href={filteredListUrl(path, { edit: job.connection }, '#dnf-candidates')}>Open Linux host</a>
                    <a href={filteredListUrl('/settings/audit', { target: job.execution })}>Execution audit</a>
                </div>
            </div>)}
        </> : <p class="empty">DNF batch unavailable.</p>}
    </section>;
}

function OfflineInventoryImport({ csrf }) {
    const [state, setState] = useState({});
    const [pending, setPending] = useState(false);

    async function upload(event) {
        event.preventDefault();
        if (pending) return;
        const form = event.currentTarget;
        setPending(true);
        setState({});
        try {
            const result = await api('/api/settings/linux-hosts/offline-inventory', {
                method: 'POST', csrf, body: new FormData(form), preserveDraft: true,
            });
            setState({ result });
            form.reset();
        } catch (error) {
            setState({ error: error.message });
        } finally {
            setPending(false);
        }
    }

    return <section class="panel" id="offline-linux-inventory" tabIndex={-1} aria-labelledby="offline-linux-title">
        <header><h2 id="offline-linux-title">Import an offline host snapshot</h2></header>
        <form class="settings-content settings-form" onSubmit={upload}>
            <p><a href="/downloads/host-inventory" download>Download the host collector</a> and run <code>sh host-inventory &gt; host.tsv</code> on the Linux host. Reuse the same host ID when importing another snapshot from that host.</p>
            <label>Stable host ID<input name="host" required maxLength={128}/></label>
            <label>Host inventory snapshot<input type="file" name="snapshot" required accept=".tsv,text/tab-separated-values"/></label>
            {state.error && <p class="notice warning" role="alert">{state.error}</p>}
            {state.result && <p role="status">Imported {state.result.name}.{' '}
                <a href={'/assets/' + encodeURIComponent(state.result.asset)}>View imported host</a>{' · '}
                <a href={filteredListUrl('/settings/audit', { kind: 'linux_offline_inventory_import', target: state.result.receipt })}>View import receipt</a>
            </p>}
            <button type="submit" class="button" disabled={pending}>{pending ? 'Importing snapshot…' : 'Import snapshot'}</button>
        </form>
    </section>;
}

export function LinuxHosts({ data, csrf }) {
    useLayoutEffect(() => {
        if (!/^#linux-host-[a-f0-9]{32}$/i.test(location.hash)) return;
        const host = document.getElementById(location.hash.slice(1));
        host?.focus({ preventScroll: true });
        host?.scrollIntoView({ block: 'start' });
    }, []);
    if (data.maintenance_schedule_editor) return <MaintenanceSchedules records={data.maintenance_schedule_editor} token={csrf.host}/>;
    if (data.dnf_batch_history) return <DnfBatchHistory history={data.dnf_batch_history}/>;
    if (data.dnf_batch_requested) return <DnfBatch batch={data.dnf_batch} token={csrf.host}/>;
    if (data.batch_requested) return <PackageBatch batch={data.package_batch} token={csrf.host}/>;
    return <LinuxHostSettings data={data} csrf={csrf}/>;
}

function openHostReview(redirect) {
    const destination = new URL(redirect, location.origin);
    if (destination.pathname === location.pathname && destination.search === location.search) {
        history.replaceState(null, '', destination);
        location.reload();
    } else {
        location.assign(destination);
    }
}

function ArchiveUpload({ host, token }) {
    const [upload, setUpload] = useState({});
    const [transport, setTransport] = useState('ssh');
    const stageJob = host.archive_staging_job;
    const unavailable = host.archive_staging_unavailable?.[transport] || (host.needs_credential
        && 'Save a managed SSH credential for this host before staging.');
    async function submit(event) {
        event.preventDefault();
        if (upload.pending || stageJob?.pending || unavailable) return;
        const fields = new FormData(event.currentTarget);
        const file = fields.get('archive');
        if (file.size > 128 * 1024 * 1024) {
            setUpload({ error: 'The ZIP archive exceeds 128 MiB.' });
            return;
        }
        const query = new URLSearchParams({
            digest: fields.get('digest').trim().toLowerCase(),
            transport: fields.get('transport'),
        });
        const body = new FormData();
        body.set('archive', file);
        setUpload({ pending: true });
        try {
            const result = await api('/api/settings/linux-hosts/' + encodeURIComponent(host.id) + '/archive-stage?' + query, {
                method: 'POST', csrf: token, body, preserveDraft: true,
            });
            openHostReview(result.redirect);
        } catch (error) {
            setUpload({
                error: error.status === 413 ? 'The server rejected this upload as too large. Choose a smaller ZIP or check the server upload limit.' : error.message,
                auditId: error.auditId,
            });
        }
    }

    async function cancelUpload(event) {
        event.preventDefault();
        if (upload.pending || !stageJob?.can_cancel) return;
        const body = new URLSearchParams(new FormData(event.currentTarget));
        setUpload({ pending: 'cancel' });
        try {
            const result = await api(path, { method: 'POST', body, preserveDraft: true });
            openHostReview(result.redirect);
        } catch (error) {
            setUpload({ error: error.message });
        }
    }

    return <section class="panel" id="archive-upload" tabIndex={-1} aria-labelledby="archive-upload-title">
        <header><h2 id="archive-upload-title">Stage a release ZIP</h2></header>
        <div class="settings-content">
            {!host.health_url && <p>Set an <a href="#linux-host-editor">HTTP health URL</a> before staging a ZIP you intend to activate.</p>}
            {host.release_archive?.sha256 ? <p class="anywhere">Current ZIP SHA-256 <code>{host.release_archive.sha256}</code>
                {host.checks_observed_at && <> · <UtcTime value={host.checks_observed_at}/></>}</p>
                : !host.needs_credential && <form method="post" class="actions"
                    action={filteredListUrl(path, { archive_upload: '1' })}>
                    <input type="hidden" name="_token" value={token}/>
                    <input type="hidden" name="id" value={host.id}/>
                    <button class="button secondary" name="action" value="discover"
                        disabled={host.inventory_busy}>Collect current ZIP checksum</button>
                    {host.inventory_busy && <button class="button secondary" type="button" onClick={() => location.reload()}>
                        Refresh inventory result
                    </button>}
                </form>}
            {stageJob?.pending && <div>
                <p role="status">{stageJob.pending_state === 'claimed' ? 'The assigned worker claimed the ZIP upload.'
                    : stageJob.pending_state === 'interrupted' ? 'ZIP staging was interrupted. The assigned worker can reclaim it.'
                    : 'Waiting for the assigned worker to stage the ZIP.'}</p>
                <div class="actions">
                    {stageJob.worker_installation && <a href={filteredListUrl('/app/queue', {
                        worker_installation: stageJob.worker_installation,
                    }, '#workers')}>Inspect ZIP staging worker</a>}
                    <button type="button" class="button secondary" onClick={() => location.reload()}>Refresh ZIP staging</button>
                </div>
            </div>}
            {stageJob?.can_cancel && <form method="post" action={path} class="actions" onSubmit={cancelUpload}>
                <input type="hidden" name="_token" value={token}/>
                <input type="hidden" name="id" value={host.id}/>
                <input type="hidden" name="archive_upload_job" value={stageJob.job}/>
                <input type="hidden" name="action" value="ssh_archive_cancel_upload"/>
                <button type="submit" class="button secondary" disabled={upload.pending}>Cancel queued ZIP upload</button>
            </form>}
            {stageJob?.canceled && <p role="status">The queued ZIP upload was canceled.{' '}
                <a href={filteredListUrl('/settings/audit', {
                    kind: 'ssh_archive_stage', target: stageJob.audit_id,
                })}>View ZIP cancellation in Audit</a>
            </p>}
        </div>
        <form class="settings-content settings-form" onSubmit={submit}>
            <label>ZIP file<input type="file" name="archive" accept=".zip" required/>
                <small>Maximum 128 MiB. Staging leaves the live release in place.</small>
            </label>
            <label>Expected SHA-256<input name="digest" required pattern="[A-Fa-f0-9]{64}" maxLength={64}
                autoComplete="off" spellCheck={false}/><small>Use the checksum from the build that produced the ZIP.</small></label>
            <label>Transfer method<select name="transport" value={transport}
                onChange={event => { setTransport(event.currentTarget.value); setUpload({}); }} disabled={upload.pending}>
                <option value="ssh">SSH</option>
                {host.archive_ftps_url && <option value="ftps">FTPS</option>}
            </select></label>
            {unavailable && <p class="notice warning" role="status">{unavailable}</p>}
            {upload.pending && <p role="status">{upload.pending === 'cancel'
                ? 'Canceling queued ZIP upload…' : 'Uploading and checking the ZIP…'}</p>}
            {!upload.pending && !upload.error && stageJob?.error && <p class="notice warning" role="alert">{stageJob.error}{' '}
                <a href={filteredListUrl('/settings/audit', {
                    kind: 'ssh_archive_stage', target: stageJob.audit_id,
                })}>View staging audit record</a>
            </p>}
            {upload.error && <p class="notice warning" role="alert">{upload.error}
                {upload.auditId && <> <a href={filteredListUrl('/settings/audit', {
                    kind: 'ssh_archive_stage', target: upload.auditId,
                })}>View staging audit record</a></>}
            </p>}
            <div class="actions"><button class="button secondary" disabled={upload.pending || stageJob?.pending || Boolean(unavailable)}>Stage ZIP</button></div>
        </form>
    </section>;
}

function ArchiveObservation({ observation, rollback = false }) {
    const status = observation.outcome === 'verified' ? 'verified' : 'unverified';
    return <small role={observation.reason ? 'alert' : undefined}>
        {rollback ? 'Rollback runtime' : 'Runtime'} {status} · <UtcTime value={observation.observed_at}/>
        {observation.reason && <> · {observation.reason}</>}
        {observation.audit_id && <> · <a href={filteredListUrl('/settings/audit', {
            kind: 'ssh_archive_observe', target: observation.audit_id,
        })}>{rollback ? 'View rollback verification audit record' : 'View runtime verification audit record'}</a></>}
    </small>;
}

function ArchiveOperation({ action, host, token, operation, reference, pending, submit, children }) {
    return <form method="post" action={action} onSubmit={submit}>
        <input type="hidden" name="_token" value={token}/>
        <input type="hidden" name="id" value={host}/>
        <input type="hidden" name="action" value={operation}/>
        <input type="hidden" name={operation === 'ssh_archive_verify' ? 'archive_activation' : 'archive_authorization'} value={reference}/>
        <button class="button secondary" disabled={pending}>{children}</button>
    </form>;
}

const dnfOutcome = {
    single_package: 'Single-package upgrade',
    additional_changes: 'Additional package changes',
    conflict: 'DNF could not resolve the transaction',
    installed_changed: 'The installed version changed. Collect inventory again.',
    candidate_changed: 'The candidate changed. Collect inventory again.',
    identity_changed: 'The SSH host identity changed. Collect inventory again.',
    unsupported: 'This host no longer reports a supported DNF distribution.',
    unavailable: 'The DNF simulation was unavailable. Check the host cache and Python DNF package.',
};

const dnfExecutionOutcome = {
    queued: 'Waiting for a DNF worker',
    paused: 'Waiting for the DNF batch to resume',
    batch_missing: 'The DNF batch is unavailable',
    cancelled: 'Cancelled before installation',
    running: 'DNF execution started',
    installed: 'DNF reported installation. Verify the installed version.',
    verified: 'Installed version verified',
    unchanged: 'The previous package version is still installed',
    held: 'DNF held the update because the approved transaction changed',
    configuration_changed: 'The managed SSH connection changed',
    window_closed: 'The DNF maintenance window closed before installation',
    window_invalid: 'The DNF maintenance window is unavailable',
    window_pending: 'The DNF maintenance window has not opened',
    wave_stopped: 'An earlier DNF wave blocked this change',
    canary_stopped: 'The DNF canary blocked this change',
    stale_approval: 'The worker held the DNF job because the approval is stale',
    signature_rejected: 'The RPM signature was rejected',
    checksum_changed: 'The RPM checksum changed',
    busy: 'Another PatchRocket DNF operation is running on this host',
    unknown: 'DNF did not confirm installation. Verify the installed version.',
};

function dnfStatus(execution) {
    if (execution.can_verify && execution.verification_job && !execution.verification) return 'Waiting for automatic DNF verification';
    if (execution.rollback_of && execution.outcome === 'verified') return 'Restored DNF version verified';
    const status = execution.paused ? 'paused' : execution.window_pending ? 'window_pending' : execution.outcome;
    return dnfExecutionOutcome[status];
}

function DnfCandidates({ host, token, action }) {
    const [request, setRequest] = useState({});
    const candidates = host.dnf_candidates;
    const simulationJob = host.dnf_review?.simulation_job;
    const result = request.result ?? (!simulationJob?.pending && !simulationJob?.error ? host.dnf_review?.simulation : null);
    const approval = host.dnf_review?.approval;
    const execution = host.dnf_review?.execution;

    async function simulate(entry) {
        if (request.pending) return;
        setRequest({ pending: true, message: `Resolving ${entry.name} with the host's DNF cache…`, result });
        const body = new URLSearchParams({
            action: 'linux_dnf_simulate', _token: token, id: host.id,
            dnf_package: entry.name, dnf_installed: entry.installed,
            dnf_version: entry.candidate, dnf_repository: entry.repository,
        });
        try {
            const response = await api(action, { method: 'POST', body, preserveDraft: true });
            if (response.redirect) openHostReview(response.redirect);
            else setRequest({ result: response });
        } catch (error) {
            setRequest({ error: error.message, result });
        }
    }

    async function review(operation, id) {
        if (request.pending) return;
        setRequest({ pending: true, message: operation === 'linux_dnf_apply' ? 'Queueing the approved DNF change…' : 'Recording the DNF review…', result });
        const body = new URLSearchParams({ action: operation, id: host.id, dnf_review: id, _token: token });
        try {
            const response = await api(action, { method: 'POST', body, preserveDraft: true });
            if (operation === 'linux_dnf_rollback_simulate' && !response.redirect) {
                setRequest({ result: response });
            } else {
                openHostReview(response.redirect);
            }
        } catch (error) {
            setRequest({ error: error.message, result });
        }
    }

    return <section class="panel" id="dnf-candidates" tabIndex={-1}>
        <header><h2>DNF update candidates</h2></header>
        <div class="settings-content">
            {!candidates && <p>Collect inventory to check the host's cached repositories.</p>}
            {candidates?.status === 'unsupported' && <p>This candidate check supports Rocky Linux 9, AlmaLinux 9 and RHEL 9.</p>}
            {candidates?.status === 'unavailable' && <p>Could not query the DNF cache. Check the host's enabled repositories and cached metadata.</p>}
            {candidates?.status === 'truncated' && <p>Showing candidates from the first 100 cached results.</p>}
            {candidates?.status === 'complete' && candidates.entries.length === 0 && <p>No matching installed packages have a candidate in the current cache.</p>}
            {candidates?.entries.length > 0 && <div class="table-wrap">
                <table><thead><tr><th>Package</th><th>Installed</th><th>Candidate</th><th>Repository</th><th>Action</th></tr></thead>
                    <tbody>{candidates.entries.map(entry => <tr key={JSON.stringify([entry.name, entry.candidate, entry.repository])}>
                        <th scope="row">{entry.name}</th><td><code>{entry.installed}</code></td>
                        <td><code>{entry.candidate}</code></td><td>{entry.repository}</td>
                        <td>{entry.installed.includes(',') ? 'Multiple installed versions'
                            : <button class="button secondary" type="button" disabled={Boolean(request.pending || simulationJob?.pending)}
                                aria-label={'Simulate ' + entry.name} onClick={() => simulate(entry)}>Simulate</button>}</td>
                    </tr>)}</tbody></table>
            </div>}
            {candidates && <p>Last inventory <UtcTime value={host.checks_observed_at}/></p>}
            {simulationJob?.pending && <p role="status">Waiting for the assigned DNF worker to simulate the change.{' '}
                <button class="button secondary" type="button" onClick={() => location.reload()}>Refresh DNF simulation</button>
            </p>}
            {simulationJob?.error && !request.result && <p class="notice warning" role="alert">{simulationJob.error}</p>}
            {request.pending && <p role="status">{request.message}</p>}
            {request.error && <p class="notice warning" role="alert">{request.error}</p>}
            {result && <section aria-label="DNF simulation result">
                <h3>{result.rollback_of && result.outcome === 'single_package' ? 'Single-package rollback' : dnfOutcome[result.outcome]}</h3>
                <p>{result.package} · <code>{result.installed}</code> → <code>{result.candidate}</code> · {result.repository} · <UtcTime value={result.observed_at}/></p>
                {result.artifact_sha256 && <p class="anywhere">RPM SHA-256 <code>{result.artifact_sha256}</code></p>}
                {result.outcome === 'single_package' && !result.artifact_sha256 && <p>The repository supplied no SHA-256 for this RPM. Approval requires a pinned checksum.</p>}
                {[['install', 'Would install'], ['remove', 'Would remove']].map(([key, label]) => result[key]?.length > 0 &&
                    <div key={key}><h4>{label} ({result[key + '_count']})</h4>
                        <ul>{result[key].map(item => <li key={JSON.stringify(item)}>{item.name} · <code>{item.version}</code> · {item.repository}</li>)}</ul>
                    </div>)}
                <p><a href={filteredListUrl('/settings/audit', { kind: 'linux_dnf_simulate', target: result.audit_id })}>View simulation in Audit</a></p>
                {result.can_approve && <button class="button secondary" type="button" disabled={request.pending}
                    onClick={() => review('linux_dnf_approve', result.audit_id)}>{result.rollback_of ? 'Approve DNF rollback' : 'Approve single-package DNF update'}</button>}
            </section>}
            {approval && <section aria-label="DNF approval">
                <h3>{approval.current && approval.simulation === result?.audit_id ? 'DNF update approved' : 'DNF approval needs review'}</h3>
                <p>{approval.package} · <code>{approval.candidate}</code> · <UtcTime value={approval.approved_at}/></p>
                <div class="actions">
                    <button class="button secondary" type="button" disabled={request.pending}
                        onClick={() => review('linux_dnf_revoke', approval.id)}>Revoke DNF approval</button>
                    {approval.current && approval.simulation === result?.audit_id && <button class="button" type="button" disabled={request.pending}
                        onClick={() => review('linux_dnf_apply', approval.id)}>{approval.rollback_of ? 'Apply approved DNF rollback' : 'Apply approved DNF update'}</button>}
                    <a href={filteredListUrl('/settings/audit', { target: approval.id })}>View approval history</a>
                </div>
            </section>}
            {execution && <section aria-label="DNF execution">
                <h3>{dnfStatus(execution)}</h3>
                <p>{execution.package} · <code>{execution.candidate}</code> · <UtcTime value={execution.started_at ?? execution.queued_at}/></p>
                {execution.worker_installation && <p><a href={filteredListUrl('/app/queue', {
                    worker_installation: execution.worker_installation,
                }, '#workers')}>Assigned DNF worker</a></p>}
                {execution.wave && <p>Wave {execution.wave}{execution.canary?.execution === execution.id && ' · Canary'}</p>}
                {execution.wave_hold && <p role="status">{execution.wave_hold.reason} {execution.wave_hold.connection && <a
                    href={filteredListUrl(path, { edit: execution.wave_hold.connection }, '#dnf-candidates')}>{execution.wave_hold.description}</a>}</p>}
                <MaintenanceWindow schedule={execution.batch_window} occurrence={execution.window_occurrence} dispatched={execution.outcome !== 'queued'}/>
                {execution.canary_hold && <p role="status">{execution.canary_hold} <a
                    href={filteredListUrl(path, { edit: execution.canary.connection }, '#dnf-candidates')}>Open canary host</a></p>}
                {execution.verification?.follow_up_inventory?.status === 'queued' &&
                    <p>Post-verification inventory was queued. <a href="#saved-linux-hosts">View host inventory</a></p>}
                {execution.verification?.follow_up_inventory?.status === 'host_busy' &&
                    <p>Another host operation was in progress. <a href="#saved-linux-hosts">Collect inventory</a> after it finishes.</p>}
                {execution.verification?.follow_up_inventory?.status === 'configuration_changed' &&
                    <p>The host configuration changed during verification. Review the batch before continuing.</p>}
                {(execution.wave || execution.canary?.execution === execution.id) && execution.outcome === 'verified'
                    && !execution.verification?.follow_up_inventory?.status &&
                    <p>Collect inventory on this host after verification so later waves can check runtime health.</p>}
                {execution.verification?.outcome === 'unverified' && <p role="alert">Could not verify the approved version.
                    {execution.verification.observed_version && <> Observed <code>{execution.verification.observed_version}</code>.</>}</p>}
                <div class="actions">
                    {['queued', 'running'].includes(execution.outcome) && <button class="button secondary" type="button"
                        onClick={() => location.reload()}>Refresh DNF status</button>}
                    {execution.verification_pending && <button class="button secondary" type="button"
                        onClick={() => location.reload()}>Refresh DNF verification</button>}
                    {execution.verification_pending && <p role="status">Waiting for the DNF worker to verify the installed version.</p>}
                    {execution.can_verify && !execution.verification_pending && <button class="button secondary" type="button" disabled={request.pending}
                        onClick={() => review('linux_dnf_verify', execution.id)}>Verify installed DNF version</button>}
                    {execution.outcome === 'verified' && !execution.rollback_of && host.dnf_candidates_enabled &&
                        <button class="button secondary" type="button" disabled={request.pending || simulationJob?.pending}
                            onClick={() => review('linux_dnf_rollback_simulate', execution.id)}>Simulate DNF rollback</button>}
                    <a href={filteredListUrl('/settings/audit', { target: execution.id })}>View DNF execution history</a>
                    {execution.batch && <a href={filteredListUrl(path, { dnf_batch: execution.batch })}>Open DNF batch</a>}
                </div>
            </section>}
        </div>
    </section>;
}

function DnfFleet({ hosts, action, token, limit, schedules }) {
    const [selected, setSelected] = useState([]);
    const [canary, setCanary] = useState('');
    const [submission, setSubmission] = useState({});
    const [queued, setQueued] = useState([]);
    const approvals = hosts.filter(host => host.dnf_fleet_approval && !queued.includes(host.id));
    const selectedHosts = approvals.filter(host => selected.includes(host.id));
    const canaryHosts = selectedHosts.filter(host => host.dnf_health_configured);
    const missingCanary = canary && !canaryHosts.some(host => host.id === canary);
    if (approvals.length === 0 && !submission.result) return null;

    async function queue(event) {
        event.preventDefault();
        if (submission.pending || missingCanary || selectedHosts.length < 2 || selectedHosts.length > limit) return;
        const windowFields = new FormData(event.currentTarget);
        const body = new URLSearchParams({
            action: 'linux_dnf_batch', _token: token, dnf_batch_canary: canary,
            dnf_wave_width: event.currentTarget.elements.dnf_wave_width.value,
            dnf_parallel: event.currentTarget.elements.dnf_parallel.value,
            window_repeats: windowFields.get('window_repeats') ?? '',
            window_template: windowFields.get('window_template') ?? '',
            schedule_revision: windowFields.get('schedule_revision') ?? '0',
            dnf_auto_verify: event.currentTarget.elements.dnf_auto_verify.checked ? '1' : '0',
            window_start: windowFields.get('window_start') ?? '',
            window_end: windowFields.get('window_end') ?? '',
            dnf_batch_reviews: selectedHosts.map(host => host.id + ':' + host.dnf_fleet_approval.id).join(','),
        });
        setSubmission({ pending: true, result: submission.result });
        try {
            const result = await api(action, { method: 'POST', body, preserveDraft: true });
            setQueued(current => [...current, ...result.jobs.map(job => job.connection)]);
            setSelected([]);
            setCanary('');
            setSubmission({ result });
        } catch (error) {
            setSubmission({ error: error.message, result: submission.result });
        }
    }

    return <section class="panel" id="dnf-fleet" tabIndex={-1}>
        <header><h2>DNF fleet changes</h2></header>
        <div class="settings-content">
            {approvals.length > 0 && <form onSubmit={queue}>
                <p>Select 2 to {limit} visible hosts whose changes are already approved.</p>
                <ul>
                    {approvals.map(host => {
                        const approval = host.dnf_fleet_approval;
                        return <li key={host.id}><label class="check-filter">
                            <input type="checkbox" checked={selected.includes(host.id)} disabled={submission.pending}
                                onChange={event => {
                                    const checked = event.currentTarget.checked;
                                    setSelected(current => checked ? [...current, host.id] : current.filter(id => id !== host.id));
                                }}/>
                            {host.name} · {approval.package} · <code>{approval.installed}</code> → <code>{approval.candidate}</code>
                            {approval.rollback_of && ' · Rollback'}
                        </label></li>;
                    })}
                </ul>
                {(canaryHosts.length > 0 || canary) && <label>
                    Canary host
                    <select value={canary} disabled={submission.pending} onChange={event => setCanary(event.currentTarget.value)}>
                        <option value="">No canary</option>
                        {missingCanary && <option value={canary}>Canary outside selection</option>}
                        {canaryHosts.map(host => <option key={host.id} value={host.id}>{host.name}</option>)}
                    </select>
                    <small>Peers wait for the canary’s installed version and fresh inventory health.</small>
                </label>}
                <div>
                    <label>Hosts per wave<input name="dnf_wave_width" type="number" min="1" max={limit} step="1"
                        aria-describedby="dnf-wave-help" disabled={submission.pending}/></label>
                    <small id="dnf-wave-help">Optional. Hosts are grouped by SSH destination, with any canary in its own first wave. Later waves wait for verified versions and fresh inventory from all earlier hosts.</small>
                </div>
                <label>Simultaneous DNF installs<input name="dnf_parallel" type="number" min="1" max={limit} step="1"
                    defaultValue="1" disabled={submission.pending}/></label>
                <label class="check-filter">
                    <input type="checkbox" name="dnf_auto_verify" disabled={submission.pending}/>
                    Verify installed versions automatically
                </label>
                <fieldset>
                    <legend>Maintenance window (optional)</legend>
                    <ScheduleFields schedules={schedules} disabled={submission.pending}/>
                    <small>Workers start changes during the selected UTC windows. Queued work can wait for the next repeat. Running changes can finish after a window closes.</small>
                </fieldset>
                <button class="button secondary" disabled={submission.pending || missingCanary || selectedHosts.length < 2 || selectedHosts.length > limit}>
                    Queue {selectedHosts.length || ''} approved DNF changes
                </button>
            </form>}
            {submission.error && <p class="notice warning" role="alert">{submission.error}</p>}
            {submission.result && <div>
                <p role="status">Queued {submission.result.jobs.length} approved DNF changes.</p>
                <MaintenanceWindow schedule={submission.result.batch_window}/>
                <ul>{submission.result.jobs.map(job => <li key={job.execution}>
                    <a href={filteredListUrl(path, { edit: job.connection }, '#dnf-candidates')}>
                        {hosts.find(host => host.id === job.connection)?.name ?? job.target}
                    </a> · {job.package} · <code>{job.candidate}</code>{job.wave && <> · Wave {job.wave}</>}{job.canary && ' · Canary'}
                </li>)}</ul>
                <div class="actions">
                    <a href={filteredListUrl(path, { dnf_batch: submission.result.batch })}>Open DNF batch</a>
                    <a href={filteredListUrl('/settings/audit', { target: submission.result.batch })}>View DNF batch in Audit</a>
                </div>
            </div>}
        </div>
    </section>;
}

function LinuxHostSettings({ data, csrf }) {
    const { rows, editing, import: imported, package_updates_available, delivery_available, health_refresh_limit: refreshLimit, recent_imports: recentImports } = data;
    const groupReceipt = data.group_request;
    const hostImport = data.host_import;
    const groupReceiptMessages = {
        linux_group_package_scan: 'Queued package scans for',
        linux_group_inventory_refresh: 'Queued inventory collection for',
        linux_group_assign_credential: groupReceipt?.rotation ? 'Rotated SSH credentials for' : 'Assigned SSH credentials to',
        linux_group_scan_schedule: 'Saved package scan schedules for',
    };
    const groupRequestQueued = ['linux_group_package_scan', 'linux_group_inventory_refresh'].includes(groupReceipt?.kind);
    const params = new URLSearchParams(location.search);
    const requestedRepository = params.get('inventory_repository');
    const requestedPool = params.get('inventory_pool');
    const [inventoryPool, setInventoryPool] = useState(() =>
        data.worker_pools?.some(pool => pool.id === requestedPool) ? requestedPool : '');
    const [inventoryRepository, setInventoryRepository] = useState(() =>
        data.ansible_repositories?.some(repository => repository.id === requestedRepository) ? requestedRepository : '');
    const [inventoryPath, setInventoryPath] = useState(() =>
        inventoryRepository ? (params.get('inventory_path') ?? '').slice(0, 512) : '');
    const inventoryGroup = inventoryRepository && requestedRepository === inventoryRepository
        ? (params.get('inventory_group') ?? '').slice(0, 120) : '';
    const [inventoryWorker, setInventoryWorker] = useState(editing?.inventory_worker ?? '');
    const [port, setPort] = useState(String(editing?.port ?? ''));
    const [sshDestination, setSshDestination] = useState(editing?.target ?? '');
    const [ftpsUrl, setFtpsUrl] = useState(editing?.archive_ftps_url ?? '');
    const [ftpsInbox, setFtpsInbox] = useState(editing?.archive_ftps_inbox ?? '');
    const [dockerInventory, setDockerInventory] = useState(editing?.docker_inventory ? '1' : '0');
    const [dockerSudo, setDockerSudo] = useState(editing?.docker_sudo ? '1' : '0');
    const [dnfCandidates, setDnfCandidates] = useState(editing?.dnf_candidates_enabled ? '1' : '0');
    const [dnfApprovals, setDnfApprovals] = useState(editing?.dnf_approvals_enabled ? '1' : '0');
    const [upload, setUpload] = useState(() => {
        const id = params.get('inventory_request');
        return /^[a-f0-9]{32}$/.test(id ?? '') ? { pending: true, request: id } : {};
    });
    const [archiveRun, setArchiveRun] = useState({});
    const archiveNeedsInventory = editing?.staged_archives?.some(stage =>
        stage.settings_match && !stage.activation && !stage.baseline && !stage.baseline_already_live);
    const guidedEdit = editing && params.get('setup') === '1';
    const setupReturn = params.get('from') ?? '';
    const guidedAdd = !editing && setupReturn.split(/[?#]/, 1)[0] === '/settings/getting-started'
        && setupReturn.endsWith('#' + gettingStartedChoicePrefix + 'vm');
    const discoveryGroup = params.get('discovery_group');
    const discoveryImport = params.get('discovery_import');
    const [group, setGroup] = useState(() => params.get('host_group') ?? '');
    const [query, setQuery] = useState(() => params.get('host_q') ?? '');
    const [needsCredential, setNeedsCredential] = useState(() => params.get('host_credentials') === '1');
    const [failedInventoryOnly, setFailedInventoryOnly] = useState(() => params.get('host_inventory_failed') === '1');
    const [failedPackageScanOnly, setFailedPackageScanOnly] = useState(() => params.get('host_scan_failed') === '1');
    const [updateState, setUpdateState] = useState(() => {
        const requested = params.get('host_updates');
        return Object.hasOwn(updateStates, requested) ? requested : '';
    });
    const [manager, setManager] = useState(() => {
        const requested = params.get('host_manager');
        return ['APT', 'DNF', 'APK', 'unrecorded'].includes(requested) ? requested : '';
    });
    const filters = {
        host_group: group, host_q: query, host_credentials: needsCredential ? '1' : '',
        host_import: hostImport?.id,
        host_updates: updateState, host_manager: manager, host_inventory_failed: failedInventoryOnly ? '1' : '',
        host_scan_failed: failedPackageScanOnly ? '1' : '',
    };
    const filteredPath = filteredListUrl(path, filters);
    const groups = [...new Set(rows.flatMap(row => row.ansible_groups ?? []))].sort();
    const search = query.trim().toLowerCase();
    const importedHosts = hostImport && new Set(hostImport.hosts);
    const visibleHosts = rows.filter(row => (!importedHosts || importedHosts.has(row.id)) && (!group || row.ansible_groups?.includes(group))
        && (!needsCredential || row.needs_credential)
        && (!failedInventoryOnly || inventoryFailed(row))
        && (!failedPackageScanOnly || row.last_package_scan?.status === 'failed')
        && (!updateState || row.update_readiness?.state === updateState)
        && (!manager || (manager === 'unrecorded' ? !row.package_manager : row.package_manager === manager))
        && (!search || row.name.toLowerCase().includes(search) || row.target?.toLowerCase().includes(search)));
    const refreshHosts = updateState === 'held' ? visibleHosts.filter(row => !row.needs_credential && !row.inventory_busy).slice(0, refreshLimit) : [];
    const [selectedHosts, setSelectedHosts] = useState(() => {
        const ids = params.get('inventory_hosts')?.split(',') ?? [];
        return ids.length <= refreshLimit ? ids : [];
    });
    const groupInventory = Boolean((hostImport || group) && !updateState && !needsCredential);
    const eligibleInventoryHosts = groupInventory
        ? visibleHosts.filter(row => !row.needs_credential && !row.inventory_busy)
        : [];
    const inventoryHosts = eligibleInventoryHosts.filter(row => selectedHosts.includes(row.id));
    const scanReadyHosts = inventoryHosts.filter(row => row.group_scan_ready);
    const busySelectedHosts = groupInventory
        ? visibleHosts.filter(row => row.inventory_busy && selectedHosts.includes(row.id)).length : 0;
    const sharedCredential = inventoryHosts[0]?.credential;
    const canRotateCredential = inventoryHosts.length > 0 && inventoryHosts.every(row => row.credential === sharedCredential);
    const canScanGroup = inventoryHosts.length > 0 && scanReadyHosts.length === inventoryHosts.length;
    const groupCredential = Boolean((hostImport || group) && needsCredential && !updateState);
    const credentialHosts = groupCredential ? visibleHosts.filter(row => !row.inventory_busy) : [];
    const selectedCredentialHosts = credentialHosts.filter(row => selectedHosts.includes(row.id));
    const sshCredentialTargets = hosts => JSON.stringify(hosts.map(host => [host.target, String(host.port ?? '')]));
    const selectableGroupHosts = groupCredential ? credentialHosts : eligibleInventoryHosts;
    const firstEligibleIds = selectableGroupHosts.slice(0, refreshLimit).map(row => row.id);
    const [batch, setBatch] = useState({});
    const [groupRequest, setGroupRequest] = useState({});
    const planHosts = updateState === 'ready'
        ? visibleHosts.filter(row => selectedHosts.includes(row.id)).map(row => row.id) : [];
    function selectPlanHost(id, selected) {
        setSelectedHosts(current => selected ? [...current, id] : current.filter(value => value !== id));
    }
    async function queueGroupRequest(event, scope) {
        event.preventDefault();
        if (groupRequest.pending || !event.submitter) return;
        const body = new URLSearchParams(new FormData(event.currentTarget, event.submitter));
        setGroupRequest({ pending: true });
        try {
            const result = await api(filteredPath, { method: 'POST', body, preserveDraft: true });
            const destination = new URL(result.redirect, location.href);
            if (destination.href === location.href) location.reload();
            else location.assign(destination.href);
        } catch (error) {
            setGroupRequest({ error: error.message, review: error.status === 422, scope });
        }
    }
    function groupRequestFeedback(scope) {
        if (groupRequest.scope !== scope || !groupRequest.error) return null;
        return <p class="notice warning" role="alert">{groupRequest.error}{groupRequest.review && <> <a
            href={filteredListUrl(path, { ...filters, inventory_hosts: selectedHosts.join(',') }, '#saved-linux-hosts')}
            onClick={event => {
                if (event.currentTarget.href === location.href) {
                    event.preventDefault();
                    location.reload();
                }
            }}>{hostImport ? 'Refresh import selection' : 'Refresh group selection'}</a></>}</p>;
    }
    async function prepareBatch(event) {
        event.preventDefault();
        if (batch.pending) return;
        const body = new URLSearchParams(new FormData(event.currentTarget));
        body.set('action', 'linux_package_batch_plan');
        setBatch({ pending: true });
        try {
            const result = await api(filteredPath, { method: 'POST', body, preserveDraft: true });
            location.assign(result.redirect);
        } catch (error) {
            setBatch({ error: error.message });
        }
    }

    async function runArchive(event) {
        event.preventDefault();
        if (archiveRun.pending) return;
        const body = new URLSearchParams(new FormData(event.currentTarget));
        setArchiveRun({ pending: true });
        try {
            const result = await api(filteredPath, { method: 'POST', body, preserveDraft: true });
            openHostReview(result.redirect);
        } catch (error) {
            setArchiveRun({ error: error.message, auditId: error.auditId });
        }
    }

    function importInventory(event) {
        event.preventDefault();
        if (upload.pending || upload.stale || upload.request) return;
        const confirming = Boolean(upload.preview);
        const body = confirming ? upload.body : new FormData(event.currentTarget);
        return submitInventory(body, confirming);
    }

    function refreshPreview(group = upload.requestedGroup ?? upload.preview?.group ?? upload.body.get('group') ?? '') {
        const body = new FormData();
        for (const [name, value] of upload.body) body.append(name, value);
        body.set('group', group);
        return submitInventory(body, false, group);
    }

    function applyInventoryResult(result, body, confirming) {
        if (!confirming) {
            body.delete('preview');
            body.set('expected_preview', result.fingerprint);
            setUpload({ preview: result, body });
            return;
        }
        const query = new URLSearchParams({ import: result.import_id });
        window.location.assign(path + '?' + query + '#ansible-inventory');
    }

    useEffect(() => {
        if (!upload.request || !upload.pending) return;
        const controller = new AbortController();
        let timer;
        const check = async () => {
            try {
                const state = await api('/api/settings/linux-hosts/ansible-inventory/' + upload.request, {
                    signal: controller.signal, preserveDraft: true,
                });
                if (controller.signal.aborted) return;
                if (state.pending) {
                    setUpload(current => ({ ...current, worker: state.worker_installation, pool: state.worker_pool, job: state.job }));
                    timer = window.setTimeout(check, 2500);
                    return;
                }
                const body = new FormData();
                for (const [name, value] of Object.entries(state.draft)) body.set(name, value);
                setInventoryRepository(state.draft.repository);
                setInventoryPool(state.draft.repository_pool ?? '');
                setInventoryPath(state.draft.inventory_path);
                if (state.error) {
                    replaceQueryParameter('inventory_request', '');
                    setUpload({ preview: upload.preview, body, error: state.error, stale: true });
                    return;
                }
                applyInventoryResult(state.result, body, state.confirming);
            } catch (error) {
                if (controller.signal.aborted) return;
                if (error.status === 404) {
                    replaceQueryParameter('inventory_request', '');
                    setUpload({ error: error.message });
                } else {
                    setUpload({ ...upload, pending: false, error: error.message });
                }
            }
        };
        check();
        return () => {
            controller.abort();
            window.clearTimeout(timer);
        };
    }, [upload.request, upload.pending]);

    async function submitInventory(body, confirming, requestedGroup) {
        if (!confirming) body.set('preview', '1');
        setUpload({ ...upload, pending: true, error: undefined, requestedGroup });
        try {
            const result = await api('/api/settings/linux-hosts/ansible-inventory', {
                method: 'POST', csrf: csrf.ansible_inventory, body, preserveDraft: true,
            });
            if (result.request_id) {
                replaceQueryParameter('inventory_request', result.request_id);
                setUpload({ ...upload, request: result.request_id, worker: result.worker_installation, pool: result.worker_pool, pending: true, error: undefined });
                return;
            }
            applyInventoryResult(result, body, confirming);
        } catch (error) {
            setUpload({
                ...upload,
                pending: false,
                error: error.message,
                requestedGroup,
                stale: upload.stale || requestedGroup !== undefined || (confirming && error.status === 409),
            });
        }
    }

    return <>
        <section class="panel" id="linux-host-editor" tabIndex={-1}>
            <header><h2>{editing ? 'Edit Linux host' : 'Add Linux host'}</h2>
                {editing
                    ? <a href={filteredListUrl('/settings/audit', { target: editing.id })}>View host audit</a>
                    : <div class="actions">
                        <a href="#ansible-inventory">Import a fleet from Ansible</a>
                        <a href="#offline-linux-inventory">Import an offline snapshot</a>
                    </div>}
            </header>
            <form method="post" action={guidedAdd || guidedEdit ? filteredListUrl(path, {
                ...filters, setup: '1', discovery_group: discoveryGroup, discovery_import: discoveryImport,
            }) : filteredPath}
                class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.host}/>
                {editing && <input type="hidden" name="id" value={editing.id}/>}
                <label>Name<input name="name" required maxLength={120} defaultValue={editing?.name}/></label>
                <label>SSH destination<input name="target" required maxLength={318} placeholder="user@host" defaultValue={editing?.target}
                    onInput={event => setSshDestination(event.currentTarget.value)}/></label>
                <label>SSH port<input type="number" name="port" min="1" max="65535" value={port} onInput={event => setPort(event.currentTarget.value)}
                    placeholder="Credential port or 22"/></label>
                <Credential data={data} csrf={csrf} name="credential" label="Managed SSH credential reference"
                    value={editing?.credential} kind="ssh" testTarget={port} testDestination={sshDestination} testToken={csrf['manager-test']} required/>
                <p>Supply a private key and pinned known_hosts entry in the <a href="/settings/secrets">managed credential</a>.</p>
                {(data.check_workers?.length > 0 || editing?.inventory_worker || inventoryWorker) && <label>Linux inventory worker
                    <select name="inventory_worker" value={inventoryWorker} onChange={event => setInventoryWorker(event.currentTarget.value)}>
                        <option value="">Any inventory worker</option>
                        {inventoryWorker && !data.check_workers?.some(worker => worker.id === inventoryWorker) &&
                            <option value={inventoryWorker}>{inventoryWorker.slice(0, 8)} (offline)</option>}
                        {data.check_workers?.map(worker => <option key={worker.id} value={worker.id}>
                            {worker.host ?? 'Worker'} ({worker.id.slice(0, 8)})
                        </option>)}
                    </select>
                    <small>Choose the installation that can reach this host for inventory, package scans, service discovery, and queued APT and DNF updates.</small>
                </label>}
                <details open={!guidedAdd}>
                    <summary>Package scans, health checks and delivery</summary>
                    <div class="settings-form">
                        <label>Package scan interval in minutes<input type="number" name="interval" min="0" max="43200"
                            defaultValue={editing?.interval ?? 0}/><small>Use 0 for manual scans.</small></label>
                        {editing && <a href={filteredListUrl('/settings/audit', {
                            kind: 'linux_scan_schedule_changed', target: editing.id,
                        })}>View scan schedule history</a>}
                        {package_updates_available && <label class="check-filter"><input type="checkbox" name="package_updates" value="1"
                            defaultChecked={editing?.package_updates}/> Enable approved APT package updates</label>}
                        <label>DNF update candidates<select name="dnf_candidates" value={dnfCandidates} onChange={event => setDnfCandidates(event.currentTarget.value)}>
                            <option value="0">Disabled</option><option value="1">Collect from cached repositories</option>
                            </select>
                            <small>Optional for Rocky Linux 9, AlmaLinux 9 and RHEL 9. Reads the host's DNF cache during inventory without installing packages.</small>
                        </label>
                        <label>DNF update approvals<select name="dnf_approvals" value={dnfApprovals} onChange={event => setDnfApprovals(event.currentTarget.value)}>
                            <option value="0">Disabled</option><option value="1">Allow single-package approvals</option>
                        </select>
                            <small>Records approval for a simulated update that changes exactly one package.</small>
                        </label>
                        <label>Systemd service to check<input name="service_unit" maxLength={128}
                            placeholder="nginx.service" defaultValue={editing?.service_unit}/>
                            <small>Optional. Collect inventory to check this service over SSH.</small>
                        </label>
                        <label>HTTP health URL<input name="health_url" maxLength={256}
                            placeholder="http://127.0.0.1:8080/health" defaultValue={editing?.health_url}/>
                            <small>Optional. The worker checks this endpoint from the managed host using curl. Use a local endpoint that returns HTTP 2xx when healthy.</small>
                        </label>
                        <small>When either health check is configured, its result controls whether another APT update can be prepared after the previous one is verified.</small>
                        <label>Release ZIP path<input name="release_archive_path" maxLength={512}
                            placeholder="/srv/app/releases/current.zip" defaultValue={editing?.release_archive_path}/>
                            <small>Optional. Collect inventory to read the ZIP's SHA-256 checksum over SSH. The SSH user needs read access and the host needs timeout and sha256sum.</small>
                        </label>
                        <label>Release checksum HTTP header<input name="release_archive_health_header" maxLength={64}
                            placeholder="X-Release-SHA256" defaultValue={editing?.release_archive_health_header}/>
                            <small>The application returns the running ZIP's SHA-256 in this header at the health URL. Leave blank for X-Release-SHA256.</small>
                        </label>
                        <details>
                            <summary>FTPS archive staging</summary>
                            <p>Optional. Map an FTP directory with explicit TLS to an inbox on this Linux host. Keep the inbox separate from the live release directory.</p>
                            <label>FTPS directory URL<input name="archive_ftps_url" maxLength={512}
                                placeholder="ftp://files.example.test/incoming/" defaultValue={editing?.archive_ftps_url}
                                onInput={event => setFtpsUrl(event.currentTarget.value)}/></label>
                            <label>Linux inbox path<input name="archive_ftps_inbox" maxLength={500}
                                placeholder="/srv/releases/incoming" defaultValue={editing?.archive_ftps_inbox}
                                onInput={event => setFtpsInbox(event.currentTarget.value)}/></label>
                            <Credential data={data} csrf={csrf} name="archive_ftps_credential" label="Managed FTPS credential reference"
                                value={editing?.archive_ftps_credential} kind="ftps"
                                placeholder="vault:release-ftps" testToken={csrf['manager-test']}
                                testTarget={ftpsUrl} testDestination={ftpsInbox}/>
                        </details>
                        {editing?.release_archive_path && <a href={filteredListUrl('/settings/audit', {
                            kind: 'ssh_archive_stage', target: editing.id,
                        })}>View archive staging history</a>}
                        <label>{delivery_available ? 'Docker inventory and delivery discovery' : 'Docker inventory'}<select name="docker_inventory" value={dockerInventory}
                            onChange={event => setDockerInventory(event.currentTarget.value)}>
                            <option value="0">Disabled</option><option value="1">Inspect containers</option>
                        </select></label>
                        <label>Docker access<select name="docker_sudo" value={dockerSudo} onChange={event => setDockerSudo(event.currentTarget.value)}>
                            <option value="0">SSH user</option><option value="1">Noninteractive sudo</option>
                        </select></label>
                    </div>
                </details>
                <div class="actions">
                    <button class="button" name="action" value="save">{guidedAdd || guidedEdit ? 'Save and continue setup' : 'Save host'}</button>
                    {guidedEdit ? <a href={filteredListUrl('/settings/getting-started', {
                        connection: editing.id, discovery_group: discoveryGroup, discovery_import: discoveryImport,
                    }, '#selected-setup-connection')}>
                        Return to Getting started
                    </a> : editing && <a href={filteredPath + '#saved-linux-hosts'}>Cancel edit</a>}
                </div>
            </form>
        </section>
        {editing && !guidedEdit && <section class="panel" aria-labelledby="linux-host-groups-title">
            <header><h2 id="linux-host-groups-title">Ansible groups for {editing.name}</h2></header>
            <form method="post" action={filteredPath} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.host}/>
                <input type="hidden" name="id" value={editing.id}/>
                <input type="hidden" name="previous_ansible_groups" value={JSON.stringify(editing.ansible_groups ?? [])}/>
                <label>Ansible groups<textarea name="ansible_groups" rows="3"
                    defaultValue={editing.ansible_groups?.join('\n')}/>
                    <small>Enter one group per line. Leave empty to remove this host from all groups.</small>
                </label>
                <div class="actions">
                    <button class="button secondary" name="action" value="edit_ansible_groups">Save groups</button>
                    <a href={filteredListUrl('/settings/audit', { kind: 'linux_host_configuration', target: editing.id })}>
                        View host configuration history
                    </a>
                </div>
            </form>
        </section>}
        {(editing?.dnf_candidates_enabled || editing?.dnf_review?.approval || editing?.dnf_review?.execution) && <DnfCandidates host={editing} token={csrf.host} action={filteredPath}/>}
        {editing?.release_archive_path && <ArchiveUpload host={editing} token={csrf.host}/>}
        {editing?.staged_archives?.length > 0 && <section class="panel" id="archive-review" tabIndex={-1}>
            <header><h2>Review staged release ZIPs</h2>
                <a href={filteredListUrl('/settings/audit', { kind: 'ssh_archive_release', target: editing.id })}>View host ZIP activity</a>
            </header>
            <div class="settings-content">
                <p>{editing.name} · <code>{editing.target}</code> · <code>{editing.release_archive_path}</code></p>
                <p>Review the staged checksum against your CI release.</p>
                {!editing.health_url && <p class="notice warning">Configure an HTTP health URL and stage the ZIP again to authorize activation.</p>}
                {archiveNeedsInventory && <form method="post" action={filteredListUrl(path, { archive_review: '1' })}>
                    <input type="hidden" name="_token" value={csrf.host}/>
                    <input type="hidden" name="id" value={editing.id}/>
                    <p>Collect inventory to confirm the current ZIP checksum for this host before approving a replacement.</p>
                    <div class="actions">
                        <button class="button secondary" name="action" value="discover"
                            disabled={editing.needs_credential || editing.inventory_busy}>Collect current ZIP checksum</button>
                        {editing.inventory_busy && <button type="button" class="button secondary"
                            onClick={() => location.reload()}>Refresh inventory result</button>}
                    </div>
                </form>}
                {archiveRun.pending && <p role="status">Waiting for the Linux host…</p>}
                {archiveRun.error && <p class="notice warning" role="alert">{archiveRun.error}
                    {archiveRun.auditId && <> <a href={filteredListUrl('/settings/audit', {
                        kind: 'ssh_archive_activate', target: archiveRun.auditId,
                    })}>View activation audit record</a></>}
                </p>}
                {editing.staged_archives.map(stage => <div class="asset-row" key={stage.id}>
                    <span class="anywhere">
                        <small>Staged SHA-256 <code>{stage.digest}</code>{stage.transport === 'ftps' && ' · FTPS'} · <UtcTime value={stage.created_at}/></small>
                        {stage.baseline && <small>Current SHA-256 <code>{stage.baseline}</code></small>}
                        {stage.baseline_already_live && !stage.activation && <small>This checksum already matches the ZIP on disk.</small>}
                        {!stage.settings_match && <small>Host settings changed. Stage this release again.</small>}
                        {stage.activation && <small>ZIP activated</small>}
                        {stage.rollback && <small>Backup ZIP restored</small>}
                        {stage.restore_digest && <small>Rollback ZIP SHA-256 <code>{stage.restore_digest}</code></small>}
                        {stage.current_release && stage.rollback && stage.settings_match && editing.health_url && <small>Verify rollback from CI <code>patchrocket inventory observe-ssh-archive {editing.id} {stage.rollback}</code></small>}
                        {stage.rollback_observation && <ArchiveObservation observation={stage.rollback_observation} rollback/>}
                        {stage.activation && !stage.current_release && <small>Superseded by a newer release</small>}
                        {stage.current_release && stage.activation && !stage.rollback && stage.settings_match && editing.health_url && <small>Verify from CI <code>patchrocket inventory observe-ssh-archive {editing.id} {stage.activation}</code></small>}
                        {stage.observation && <ArchiveObservation observation={stage.observation}/>}
                        {stage.verification_job?.pending && <small role="status">Waiting for the assigned Linux worker to verify the release.{' '}
                            <button type="button" class="button secondary" onClick={() => location.reload()}>Refresh ZIP verification</button>
                        </small>}
                        {stage.verification_job?.error && <small role="alert">{stage.verification_job.error}</small>}
                        <MaintenanceWindow schedule={stage.authorization_window} occurrence={stage.window_occurrence}/>
                        {stage.window_hold && <small>{stage.window_hold}</small>}
                        {stage.activation_job?.pending && <small role="status">Waiting for the assigned Linux worker to run the approved ZIP change.{' '}
                            <button type="button" class="button secondary" onClick={() => location.reload()}>Refresh ZIP execution</button>
                        </small>}
                        {stage.activation_job?.error && <small role="alert">{stage.activation_job.error}
                            {stage.activation_job.audit_id && <> <a href={filteredListUrl('/settings/audit', {
                                kind: 'ssh_archive_activate', target: stage.activation_job.audit_id,
                            })}>View activation audit record</a></>}
                        </small>}
                        {stage.authorization && <small>{stage.authorization_current ? 'Authorization recorded' : 'Authorization needs a new review'} · <code>{stage.authorization}</code></small>}
                        {stage.authorization_current && <small>Pipeline command <code>patchrocket inventory {stage.rollback_approved ? 'rollback-ssh-archive' : 'activate-ssh-archive'} {editing.id} {stage.authorization}</code></small>}
                        <small><a href={filteredListUrl('/settings/audit', { target: stage.id })}>View staging and approval history</a></small>
                    </span>
                    {stage.authorization_current && <ArchiveOperation action={filteredPath} host={editing.id} token={csrf.host}
                        operation={stage.rollback_approved ? 'ssh_archive_restore' : 'ssh_archive_execute'}
                        reference={stage.authorization} pending={archiveRun.pending || stage.activation_job?.pending} submit={runArchive}>
                        {stage.rollback_approved ? 'Run approved rollback' : 'Activate approved ZIP'}
                    </ArchiveOperation>}
                    {stage.current_release && (stage.rollback || stage.activation) && stage.settings_match && editing.health_url && <ArchiveOperation
                        action={filteredPath} host={editing.id} token={csrf.host} operation="ssh_archive_verify"
                        reference={stage.rollback || stage.activation} pending={archiveRun.pending || stage.verification_job?.pending} submit={runArchive}>
                        {stage.rollback ? 'Verify restored release' : 'Verify running release'}
                    </ArchiveOperation>}
                    {(stage.authorization || stage.can_authorize || stage.can_approve_rollback) && <form method="post" action={filteredPath}>
                        <input type="hidden" name="_token" value={csrf.host}/>
                        <input type="hidden" name="id" value={editing.id}/>
                        <input type="hidden" name="archive_stage" value={stage.id}/>
                        <input type="hidden" name="archive_activation" value={stage.activation ?? ''}/>
                        <input type="hidden" name="archive_baseline" value={stage.baseline ?? ''}/>
                        <input type="hidden" name="archive_authorization" value={stage.authorization ?? ''}/>
                        {!stage.authorization && <ArchiveScheduleFields schedules={data.maintenance_schedules ?? []} disabled={archiveRun.pending}/>}
                        <button class="button secondary" disabled={archiveRun.pending} name="action" value={stage.authorization ? 'ssh_archive_revoke' : stage.can_approve_rollback ? 'ssh_archive_rollback_authorize' : 'ssh_archive_authorize'}>
                            {stage.authorization ? 'Revoke ZIP authorization' : stage.can_approve_rollback ? 'Authorize ZIP rollback' : 'Authorize ZIP activation'}
                        </button>
                    </form>}
                </div>)}
            </div>
        </section>}

        <OfflineInventoryImport csrf={csrf.offline_inventory}/>
        <section class="panel" id="ansible-inventory" tabIndex={-1}>
            <header><h2>Import Ansible inventory</h2><a href="#linux-host-editor">Add a single SSH host</a></header>
            {imported && <div class="settings-content">
                <p class="notice success" role="status">Imported {imported.added} Linux {imported.added === 1 ? 'host' : 'hosts'}. {imported.existing - (imported.duplicates ?? 0)} already existed and {imported.skipped} had unsupported or incomplete SSH settings.
                    {imported.group_updates_count > 0 && ` Added group memberships to ${imported.group_updates_count} saved ${imported.group_updates_count === 1 ? 'host' : 'hosts'}.`}
                    {imported.duplicates > 0 && ` ${imported.duplicates} duplicate ${imported.duplicates === 1 ? 'entry was' : 'entries were'} skipped.`}</p>
                {imported.source && <p class="anywhere">
                    Committed inventory <code>{imported.source.file}</code> at <code>{imported.source.revision}</code>
                    {imported.source.relative_path && data.ansible_repositories?.some(repository => repository.id === imported.source.connection) &&
                        <> · <a href={filteredListUrl(path, {
                            inventory_repository: imported.source.connection, inventory_path: imported.source.relative_path,
                            inventory_group: imported.group, inventory_pool: imported.source.worker_pool,
                        }, '#ansible-inventory')}>Import again from this repository</a></>}
                </p>}
                {(imported.added > 0 || imported.group_updates_count > 0) && <div class="actions">
                    {imported.needs_credential > 0
                        ? <a class="button secondary" href={ansibleCredentialReviewUrl(imported)}>
                            Review hosts missing SSH credentials ({imported.needs_credential})
                        </a>
                        : imported.group && <a class="button secondary" href={filteredListUrl(path, {
                            host_group: imported.group,
                        }, '#saved-linux-hosts')}>Review hosts and credentials</a>}
                    <a href={ansibleDiscoveryUrl(imported)}>Open discovery checklist</a>
                    <a href={filteredListUrl('/settings/audit', { kind: 'ansible_inventory_import', target: imported.id })}>View import audit</a>
                </div>}
                {imported.added_hosts?.length > 0 && <details>
                    <summary>Hosts added by this import</summary>
                    <ul>{imported.added_hosts.map(host => <li key={host.id}>
                        <a href={filteredListUrl(path, { edit: host.id }, '#linux-host-editor')}>{host.name}</a>
                        {' · '}<a href={filteredListUrl('/settings/audit', { target: host.id })}>Host audit</a>
                    </li>)}</ul>
                </details>}
                {imported.group_updates?.length > 0 && <details>
                    <summary>Updated group memberships</summary>
                    <ul>{imported.group_updates.map(host => <li key={host.id}>
                        <a href={filteredListUrl(path, { edit: host.id }, '#linux-host-editor')}>{host.name}</a>
                        {' · '}{host.previous_groups.join(', ') || 'No groups'} → {host.groups.join(', ')}
                        {' · '}<a href={filteredListUrl('/settings/audit', { kind: 'ansible_inventory_import', target: host.id })}>
                            View host import history
                        </a>
                    </li>)}</ul>
                </details>}
                {imported.skipped > 0 && <p class="form-hint">Review the skipped hosts for an SSH destination and user, then upload the corrected inventory. Existing host connections are kept.</p>}
            </div>}
            <div class="settings-content">
                <p>Preview and import your hosts, then use the discovery checklist to collect inventory over SSH and scan installed packages.</p>
                <p class="form-hint">The worker needs SSH and Trivy. Each host needs a managed SSH credential with a private key and pinned host identity.</p>
            </div>
            <form method="post" encType="multipart/form-data" onSubmit={importInventory} class="settings-content settings-form">
                <fieldset disabled={upload.pending || Boolean(upload.preview)} class="settings-form">
                    <legend>Inventory upload</legend>
                    {data.ansible_repositories?.length > 0 && <label>Inventory source<select name="repository"
                        value={inventoryRepository} onChange={event => {
                            setInventoryRepository(event.currentTarget.value);
                            setInventoryPool('');
                            setInventoryPath('');
                        }}>
                        <option value="">Upload a file</option>
                        {data.ansible_repositories.map(repository => <option key={repository.id} value={repository.id}>{repository.name}</option>)}
                    </select></label>}
                    {inventoryRepository ? <label>Committed inventory path<input name="inventory_path" required maxLength={512}
                        value={inventoryPath} onInput={event => setInventoryPath(event.currentTarget.value)}
                        placeholder="inventory/hosts.yaml"/><small>Enter a path relative to the saved repository scope. If the repository has an assigned worker, it reads the file for preview and confirmation.</small></label>
                        : <label>Ansible inventory file<input type="file" name="inventory" accept=".yaml,.yml,.json" required/></label>}
                    {inventoryRepository && data.worker_pools?.length > 0 && <label>Pool for this inventory import
                        <select name="repository_pool" value={inventoryPool} onChange={event => setInventoryPool(event.currentTarget.value)}>
                            <option value="">Use the repository's saved worker assignment</option>
                            {data.worker_pools.map(pool => <option key={pool.id} value={pool.id}>{pool.name}</option>)}
                        </select>
                        <small>Preview and confirmation both use this pool.</small>
                    </label>}
                    <small>Use static YAML or a JSON export up to 512 KiB. For INI or dynamic inventory, export it with <code>ansible-inventory -i inventory --list &gt; inventory.json</code>.</small>
                    <label>Inventory group<input name="group" maxLength={120} placeholder="All groups" defaultValue={inventoryGroup}/></label>
                    <label>Default SSH user<input name="ssh_user" maxLength={64}/></label>
                    <label class="check-filter"><input type="checkbox" name="add_groups" value="1"/>
                        Add groups to matching saved hosts</label>
                    <small>Matches require the same host name, SSH user, address, and port.</small>
                    <Credential data={data} csrf={csrf} name="credential" label="Default managed SSH credential" kind="ssh"/>
                    <small>Set a default for this import or use <code>patchrocket_credential</code> on individual hosts. You can also add missing references in the discovery checklist.</small>
                </fieldset>
                {upload.preview && <section aria-label="Inventory import preview">
                    <p>Import scope: <strong>{upload.preview.group ?? 'All groups'}</strong></p>
                    {upload.preview.source && <p class="anywhere">Committed inventory <code>{upload.preview.source.file}</code> at <code>{upload.preview.source.revision}</code></p>}
                    {upload.preview.groups.length > 0 && <label>Preview inventory group<select
                        disabled={upload.pending} value={upload.requestedGroup ?? upload.preview.group ?? ''} onChange={event => refreshPreview(event.currentTarget.value)}>
                        <option value="">All groups</option>
                        {upload.preview.groups.map(name => <option key={name} value={name}>{name}</option>)}
                    </select></label>}
                    <p role="status">{upload.preview.added} new, {upload.preview.existing - (upload.preview.duplicates ?? 0)} already recorded, {upload.preview.skipped} unsupported or incomplete.
                        {upload.preview.group_updates_count > 0 && ` Add group memberships to ${upload.preview.group_updates_count} saved ${upload.preview.group_updates_count === 1 ? 'host' : 'hosts'}.`}
                        {upload.preview.duplicates > 0 && ` ${upload.preview.duplicates} duplicate ${upload.preview.duplicates === 1 ? 'entry' : 'entries'} in this upload.`}</p>
                    {upload.preview.group_updates?.length > 0 && <ul aria-label="Proposed group memberships">
                        {upload.preview.group_updates.map(host => <li key={host.id}>
                            <strong>{host.name}</strong> · {host.previous_groups.join(', ') || 'No groups'} → {host.groups.join(', ')}
                        </li>)}
                    </ul>}
                    {upload.preview.group_updates_count > upload.preview.group_updates?.length &&
                        <p>Showing the first {upload.preview.group_updates.length} group changes.</p>}
                    {upload.preview.needs_credential > 0 && <p>
                        {upload.preview.needs_credential} {upload.preview.needs_credential === 1 ? 'new host needs' : 'new hosts need'} an SSH credential reference.
                    </p>}
                    <ul>{upload.preview.hosts.map(host => <li key={host.name}>
                        <strong>{host.name}</strong> · {host.target}{host.port && <> (port {host.port})</>}
                        {host.groups.length > 0 && <> · Groups {host.groups.join(', ')}</>}
                        {host.needs_credential && <> · SSH credential needed</>}
                    </li>)}</ul>
                    {upload.preview.added > upload.preview.hosts.length && <p>Showing the first {upload.preview.hosts.length} new hosts.</p>}
                    {upload.preview.existing_hosts?.length > 0 && <details>
                        <summary>Why hosts were already recorded</summary>
                        <ul>{upload.preview.existing_hosts.map(host => <li key={host.name} class="anywhere">
                            <strong>{host.name}</strong> · {host.target}{host.port && <> (port {host.port})</>}
                            {' · '}{host.name_exists && host.target_exists ? 'Host name and SSH destination already in use'
                                : host.name_exists ? 'Host name already in use' : 'SSH destination already in use'}
                            {host.saved_name_match && <> · <a target="_blank" rel="noopener"
                                href={filteredListUrl(path, { edit: host.saved_name_match }, '#linux-host-editor')}>
                                Review {host.saved_name_match === host.saved_target_match ? 'matching host' : 'host with this name'} (opens in new tab)
                            </a></>}
                            {host.saved_target_match && host.saved_target_match !== host.saved_name_match
                                && <> · <a target="_blank" rel="noopener"
                                    href={filteredListUrl(path, { edit: host.saved_target_match }, '#linux-host-editor')}>
                                    Review host at this destination (opens in new tab)
                                </a></>}
                        </li>)}</ul>
                        {upload.preview.existing - (upload.preview.duplicates ?? 0) > upload.preview.existing_hosts.length &&
                            <p>Showing the first {upload.preview.existing_hosts.length} matches.</p>}
                    </details>}
                    {upload.preview.duplicate_hosts?.length > 0 && <details>
                        <summary>Duplicate entries in this upload</summary>
                        <ul>{upload.preview.duplicate_hosts.map(host => <li key={host.name} class="anywhere">
                            <strong>{host.name}</strong> · {host.target}{host.port && <> (port {host.port})</>}
                            {' · '}{host.target_exists ? 'SSH destination already listed in this upload' : 'Host name already listed in this upload'}
                        </li>)}</ul>
                        {upload.preview.duplicates > upload.preview.duplicate_hosts.length &&
                            <p>Showing the first {upload.preview.duplicate_hosts.length} duplicates.</p>}
                    </details>}
                    {upload.preview.skipped_hosts?.length > 0 && <details open={upload.preview.added === 0}>
                        <summary>Why hosts were skipped</summary>
                        <ul>{upload.preview.skipped_hosts.map((host, index) => <li key={index} class="anywhere">
                            <strong>{host.name || 'Invalid host name'}</strong> · {host.reason}
                        </li>)}</ul>
                        {upload.preview.skipped > upload.preview.skipped_hosts.length &&
                            <p>Showing the first {upload.preview.skipped_hosts.length} skipped hosts.</p>}
                    </details>}
                    {upload.pending && !upload.request && <p role="status">{upload.requestedGroup === undefined ? 'Importing inventory…' : 'Refreshing preview…'}</p>}
                    {upload.stale && <button class="button secondary" type="button" disabled={upload.pending} onClick={() => refreshPreview()}>Refresh preview</button>}
                    <button class="button secondary" type="button" disabled={upload.pending} onClick={event => {
                        event.currentTarget.form.elements.group.value = upload.requestedGroup ?? upload.preview.group ?? '';
                        replaceQueryParameter('inventory_request', '');
                        setUpload({});
                    }}>Edit upload</button>
                </section>}
                {upload.request && <p role="status">{
                    ({
                        worker_offline: upload.pool ? 'Waiting for a worker in the selected pool to come online.'
                            : 'Waiting for the assigned repository worker to come online.',
                        queued: upload.pool ? 'Queued for the selected worker pool.' : 'Queued for the assigned repository worker.',
                        running: 'The assigned worker is reading the committed inventory.',
                        finishing: 'Loading the inventory result.',
                    })[upload.job?.state] ?? 'Waiting for the assigned repository worker.'
                }
                    {upload.pool && <> <a href={'/settings/worker-pools#worker-pool-' + encodeURIComponent(upload.pool)}>Inspect worker pool</a></>}
                    {upload.worker && <> <a href={'/app/queue?worker_installation=' + encodeURIComponent(upload.worker) + '#workers'}>Inspect assigned worker</a></>}
                </p>}
                {upload.request && !upload.pending && <button class="button secondary" type="button"
                    onClick={() => setUpload({ ...upload, pending: true, error: undefined })}>Refresh request status</button>}
                {upload.error && <p class="notice warning" role="alert">{upload.error}</p>}
                {upload.stale && !upload.preview && <button class="button secondary" type="button" disabled={upload.pending}
                    onClick={() => refreshPreview()}>Refresh preview</button>}
                <button class="button" disabled={upload.pending || upload.stale || upload.request || (upload.preview?.added === 0 && !upload.preview.group_updates_count)}>
                    {upload.preview ? 'Import inventory' : 'Preview inventory'}
                </button>
            </form>
        </section>
        {recentImports?.length > 0 && <section class="panel" aria-labelledby="recent-ansible-imports">
            <header><h2 id="recent-ansible-imports">Recent Ansible imports</h2></header>
            <ul class="settings-content">
                {recentImports.map(record => {
                    const time = new Date(record.created_at * 1000);
                    return <li key={record.id}>
                        <time dateTime={time.toISOString()}>{time.toLocaleString()}</time>
                        {' · '}{record.actor}{' · '}{record.added} added, {record.existing - (record.duplicates ?? 0)} already recorded, {record.skipped} skipped
                        {record.group_updates_count > 0 && <> · Groups updated on {record.group_updates_count} saved {record.group_updates_count === 1 ? 'host' : 'hosts'}</>}
                        {record.duplicates > 0 && <> · {record.duplicates} duplicate {record.duplicates === 1 ? 'entry' : 'entries'} in upload</>}
                        {record.needs_credential > 0 && <> · {record.needs_credential} without an SSH credential reference at import</>}
                        {record.group && <> · Group {record.group}</>}
                        {record.needs_credential > 0 && <> · <a href={ansibleCredentialReviewUrl(record)}>
                            {record.group ? 'Review group hosts missing SSH credentials' : 'Review hosts missing SSH credentials'}</a></>}
                        {(record.added > 0 || record.group_updates_count > 0) && <> · <a href={ansibleDiscoveryUrl(record)}>Resume discovery</a></>}
                        {(record.added > 0 || record.group_updates_count > 0) && <> · <a href={filteredListUrl(path, { import: record.id }, '#ansible-inventory')}>View import receipt</a></>}
                        {' · '}<a href={filteredListUrl('/settings/audit', { kind: 'ansible_inventory_import', target: record.id })}>View import audit</a>
                    </li>;
                })}
            </ul>
        </section>}
        <section class="panel" id="saved-linux-hosts" tabIndex={-1}>
            <header><h2>Saved Linux hosts</h2><div class="actions">
                {rows.length > 0 && !hostImport && <a href={filteredListUrl(path, { format: 'ansible', host_group: group })}>
                    {group ? 'Export Ansible group' : 'Export all hosts for Ansible'}
                </a>}
                {group && <a href={filteredListUrl('/settings/getting-started', {
                    discovery_group: group,
                }, '#' + gettingStartedDiscoverySection)}>Open group in discovery checklist</a>}
                <a href={dnfBatchHistoryUrl}>DNF batch history</a>
                <a href={maintenanceSchedulesUrl}>Maintenance schedules</a>
                {delivery_available && <a href="/settings/delivery-discovery">Delivery discovery results</a>}
            </div></header>
            {hostImport && <p class="form-hint">Showing hosts from this Ansible import.{' '}
                <a href={ansibleDiscoveryUrl(hostImport)}>Return to discovery for this import</a>
            </p>}
            {groupReceipt && groupReceipt.scope === (hostImport?.id ?? group) && <p class="notice" role="status">
                {groupReceiptMessages[groupReceipt.kind]} {groupReceipt.count} {groupReceipt.count === 1 ? 'host' : 'hosts'}.{' '}
                <a href={filteredListUrl('/settings/audit', {
                    target: groupReceipt.id,
                    linux_hosts_return: filteredListUrl(path, {
                        ...filters, inventory_hosts: selectedHosts.join(','), group_request: groupReceipt.id,
                    }, '#saved-linux-hosts'),
                })}>
                    {hostImport ? (groupRequestQueued ? 'View queued import request'
                        : groupReceipt.kind === 'linux_group_scan_schedule' ? 'View import scan schedule'
                            : groupReceipt.rotation ? 'View credential rotation' : 'View credential assignment')
                        : groupRequestQueued ? 'View queued group request' : 'View saved group request'}
                </a>
            </p>}
            {rows.length > 0 && <div role="search" aria-label="Filter saved Linux hosts" class="settings-content actions">
                <label class="filter-field">Find Linux host<input type="search" maxLength={256} value={query} onInput={event => {
                    setQuery(event.currentTarget.value);
                    replaceQueryParameter('host_q', event.currentTarget.value);
                }}/></label>
                {(groups.length > 0 || group) && <label class="filter-field">Ansible group<select value={group} onChange={event => {
                    setGroup(event.currentTarget.value);
                    setSelectedHosts([]);
                    setGroupRequest({});
                    replaceQueryParameter('inventory_hosts', '');
                    replaceQueryParameter('host_group', event.currentTarget.value);
                }}>
                    <option value="">All groups</option>
                    {group && !groups.includes(group) && <option value={group}>{group}</option>}
                    {groups.map(name => <option key={name} value={name}>{name}</option>)}
                </select></label>}
                <label class="filter-field">Package manager<select value={manager} onChange={event => {
                    setManager(event.currentTarget.value);
                    replaceQueryParameter('host_manager', event.currentTarget.value);
                }}>
                    <option value="">All package managers</option>
                    <option value="APT">APT</option>
                    <option value="DNF">DNF</option>
                    <option value="APK">APK</option>
                    <option value="unrecorded">No package manager recorded</option>
                </select></label>
                <label class="filter-field">Package update readiness<select value={updateState} onChange={event => {
                    setUpdateState(event.currentTarget.value);
                    replaceQueryParameter('host_updates', event.currentTarget.value);
                }}>
                    <option value="">All states</option>
                    {Object.entries(updateStates).map(([state, label]) => <option key={state} value={state}>{label}</option>)}
                </select></label>
                <label class="check-filter"><input type="checkbox" checked={needsCredential}
                    onChange={event => {
                        setNeedsCredential(event.currentTarget.checked);
                        replaceQueryParameter('host_credentials', event.currentTarget.checked ? '1' : '');
                    }}/> Needs SSH credential</label>
                <label class="check-filter"><input type="checkbox" checked={failedInventoryOnly}
                    onChange={event => {
                        setFailedInventoryOnly(event.currentTarget.checked);
                        replaceQueryParameter('host_inventory_failed', event.currentTarget.checked ? '1' : '');
                    }}/> Failed inventory collection</label>
                <label class="check-filter"><input type="checkbox" checked={failedPackageScanOnly}
                    onChange={event => {
                        setFailedPackageScanOnly(event.currentTarget.checked);
                        replaceQueryParameter('host_scan_failed', event.currentTarget.checked ? '1' : '');
                    }}/> Failed package scan</label>
            </div>}
            {refreshHosts.length > 0 && <form method="post" action={filteredPath} class="settings-content actions">
                <input type="hidden" name="_token" value={csrf.host}/>
                <input type="hidden" name="refresh_hosts" value={refreshHosts.map(row => row.id).join(',')}/>
                <button class="button secondary" name="action" value="linux_health_refresh">
                    Refresh health for {refreshHosts.length} {refreshHosts.length === 1 ? 'host' : 'hosts'}
                </button>
            </form>}
            {(firstEligibleIds.length > 0 || busySelectedHosts > 0) && <div class="settings-content actions">
                {firstEligibleIds.length > 0 && <button class="button secondary" type="button" onClick={() => setSelectedHosts(firstEligibleIds)}>
                    Select {selectableGroupHosts.length > refreshLimit ? 'first ' : ''}{firstEligibleIds.length} eligible {firstEligibleIds.length === 1 ? 'host' : 'hosts'}
                </button>}
                <button class="button secondary" type="button" disabled={!selectedHosts.length}
                    onClick={() => {
                        setSelectedHosts([]);
                        replaceQueryParameter('inventory_hosts', '');
                    }}>Clear selection</button>
            </div>}
            {groupInventory && <form method="post" action={filteredPath} class="settings-content actions"
                aria-label={hostImport ? 'Collect inventory for the Ansible import' : 'Collect inventory for the Ansible group'}
                onSubmit={event => queueGroupRequest(event, 'inventory')}>
                <input type="hidden" name="_token" value={csrf.host}/>
                {hostImport
                    ? <input type="hidden" name="refresh_import" value={hostImport.id}/>
                    : <input type="hidden" name="refresh_group" value={group}/>}
                <input type="hidden" name="refresh_hosts" value={inventoryHosts.map(row => row.id).join(',')}/>
                {data.worker_pools?.length > 0 && <label>Pool for this fleet request
                    <select name="refresh_pool">
                        <option value="">Use saved Linux host workers</option>
                        {data.worker_pools.map(pool => <option key={pool.id} value={pool.id}>{pool.name}</option>)}
                    </select>
                </label>}
                <button class="button secondary" name="action" value="linux_group_inventory_refresh"
                    disabled={groupRequest.pending || inventoryHosts.length === 0 || inventoryHosts.length > refreshLimit}>
                    Collect inventory for {inventoryHosts.length} {inventoryHosts.length === 1 ? 'host' : 'hosts'}
                </button>
                <button class="button secondary" name="action" value="linux_group_package_scan"
                    disabled={groupRequest.pending || !canScanGroup || inventoryHosts.length > refreshLimit}>
                    Scan packages on {inventoryHosts.length} {inventoryHosts.length === 1 ? 'host' : 'hosts'}
                </button>
                {inventoryHosts.length > 0 && !canScanGroup && <>
                    <small>{inventoryHosts.length - scanReadyHosts.length} of {inventoryHosts.length} selected hosts lack supported inventory for package scanning.</small>
                    {scanReadyHosts.length > 0 && <button class="button secondary" type="button" disabled={groupRequest.pending}
                        onClick={() => setSelectedHosts(scanReadyHosts.map(row => row.id))}>
                        Keep {scanReadyHosts.length} scan-ready {scanReadyHosts.length === 1 ? 'host' : 'hosts'} selected
                    </button>}
                </>}
                {busySelectedHosts > 0 && <small role="status">
                    {busySelectedHosts} selected {busySelectedHosts === 1 ? 'host has' : 'hosts have'} work in progress. Refresh when the jobs finish.
                </small>}
                {groupRequestFeedback('inventory')}
                <small>Select up to {refreshLimit} hosts with SSH credentials.</small>
                <a href={filteredListUrl('/settings/audit', { kind: 'linux_group_inventory_refresh', target: hostImport?.id ?? group })}>
                    {hostImport ? 'Import inventory audit' : 'Group inventory audit'}
                </a>
                <a href={filteredListUrl('/settings/audit', { kind: 'linux_group_package_scan', target: hostImport?.id ?? group })}>
                    {hostImport ? 'Import package scan audit' : 'Group package scan audit'}
                </a>
                <a href={filteredListUrl('/settings/audit', { kind: 'linux_group_assign_credential', target: hostImport?.id ?? group })}>
                    {hostImport ? 'Import credential audit' : 'Group credential audit'}
                </a>
                <a href={filteredListUrl('/settings/audit', { kind: 'linux_group_scan_schedule', target: hostImport?.id ?? group })}>
                    {hostImport ? 'Import scan schedule audit' : 'Group scan schedule audit'}
                </a>
            </form>}
            {credentialHosts.length > 0 && <form method="post" action={filteredPath} class="settings-content settings-form"
                aria-label="Assign SSH credentials to Ansible hosts" onSubmit={event => queueGroupRequest(event, 'assignment')}>
                <input type="hidden" name="_token" value={csrf.host}/>
                {hostImport
                    ? <input type="hidden" name="refresh_import" value={hostImport.id}/>
                    : <input type="hidden" name="refresh_group" value={group}/>}
                <input type="hidden" name="refresh_hosts" value={selectedCredentialHosts.map(row => row.id).join(',')}/>
                <Credential data={data} csrf={csrf} name="credential" label="SSH credential for selected hosts" kind="ssh-group" required
                    testToken={csrf['manager-test']} testTarget={sshCredentialTargets(selectedCredentialHosts)}/>
                <small>Select up to {refreshLimit} hosts. You can collect inventory after saving the credential.</small>
                {groupRequestFeedback('assignment')}
                <button class="button secondary" name="action" value="linux_group_assign_credential"
                    disabled={groupRequest.pending || !selectedCredentialHosts.length || selectedCredentialHosts.length > refreshLimit}>
                    Assign SSH credential to {selectedCredentialHosts.length} {selectedCredentialHosts.length === 1 ? 'host' : 'hosts'}
                </button>
            </form>}
            {groupInventory && inventoryHosts.length > 0 && <details class="settings-content">
                <summary>Schedule package scans for selected hosts</summary>
                <form method="post" action={filteredPath} class="settings-form" aria-label="Schedule package scans for selected hosts"
                    onSubmit={event => queueGroupRequest(event, 'schedule')}>
                    <input type="hidden" name="_token" value={csrf.host}/>
                    {hostImport
                        ? <input type="hidden" name="refresh_import" value={hostImport.id}/>
                        : <input type="hidden" name="refresh_group" value={group}/>}
                    <input type="hidden" name="refresh_hosts" value={inventoryHosts.map(row => row.id).join(',')}/>
                    <input type="hidden" name="previous_scan_intervals"
                        value={JSON.stringify(Object.fromEntries(inventoryHosts.map(row => [row.id, row.scheduled_minutes])))}/>
                    <label>{hostImport ? 'Import' : 'Group'} package scan interval in minutes<input type="number" name="interval" min="0" max="43200" required/>
                        <small>Use 0 for manual scans. A recurring schedule requires supported inventory on every selected host.</small>
                    </label>
                    {groupRequestFeedback('schedule')}
                    <button class="button secondary" name="action" value="linux_group_scan_schedule"
                        disabled={groupRequest.pending || inventoryHosts.length > refreshLimit}>Save scan schedule for {inventoryHosts.length} {inventoryHosts.length === 1 ? 'host' : 'hosts'}</button>
                </form>
            </details>}
            {groupInventory && inventoryHosts.length > 0 && <details class="settings-content">
                <summary>Rotate SSH credentials for selected hosts</summary>
                {canRotateCredential ? <form method="post" action={filteredPath} class="settings-form"
                    aria-label="Rotate SSH credentials for selected hosts" onSubmit={event => queueGroupRequest(event, 'rotation')}>
                    <input type="hidden" name="_token" value={csrf.host}/>
                    {hostImport
                        ? <input type="hidden" name="refresh_import" value={hostImport.id}/>
                        : <input type="hidden" name="refresh_group" value={group}/>}
                    <input type="hidden" name="refresh_hosts" value={inventoryHosts.map(row => row.id).join(',')}/>
                    <input type="hidden" name="previous_credential" value={sharedCredential}/>
                    <p>Replace <code>{sharedCredential}</code> on {inventoryHosts.length} selected {inventoryHosts.length === 1 ? 'host' : 'hosts'}. Collect inventory after rotation before scanning packages.</p>
                    <Credential data={data} csrf={csrf} name="credential" label="Replacement SSH credential" kind="ssh-group" required
                        testToken={csrf['manager-test']} testTarget={sshCredentialTargets(inventoryHosts)}/>
                    {groupRequestFeedback('rotation')}
                    <button class="button secondary" name="action" value="linux_group_assign_credential"
                        disabled={groupRequest.pending || inventoryHosts.length > refreshLimit}>Rotate SSH credential</button>
                </form> : <p>Select idle hosts that share the same current SSH credential reference.</p>}
            </details>}
            {updateState === 'ready' && visibleHosts.length > 0 && <form method="post" action={filteredPath}
                class="settings-content settings-form" aria-label="Prepare a package update batch" onSubmit={prepareBatch}>
                <input type="hidden" name="_token" value={csrf.host}/>
                <input type="hidden" name="refresh_hosts" value={planHosts.join(',')}/>
                <label>Installed APT package for selected hosts<input name="package" required maxLength={161} placeholder="openssl"/></label>
                <small>Select up to {refreshLimit} hosts. Each host runs a simulation and requires separate approval.</small>
                <label>Concurrent install limit<input name="batch_parallel" type="number" min="1" max={refreshLimit}
                    required defaultValue="1"/></label>
                <ScheduleFields schedules={data.maintenance_schedules ?? []} disabled={batch.pending}/>
                <small>Optional. Approvals and installs start inside the selected UTC windows. Expired plans can be refreshed for a later weekly window.</small>
                {planHosts.length > 1 && <label>Hosts per wave<input name="wave_size" type="number" min="1" max={refreshLimit}/>
                    <small>Optional. Group selected hosts by name. Each earlier wave must pass health checks. A canary runs in its own first wave.</small>
                </label>}
                {planHosts.length > 1 && <label>Canary host<select name="canary_host">
                    <option value="">No canary</option>
                    {visibleHosts.filter(row => planHosts.includes(row.id) && (row.service_unit || row.health_url))
                        .map(row => <option key={row.id} value={row.id}>{row.name}</option>)}
                </select><small>Choose a selected host with a health check to verify first.</small></label>}
                {batch.error && <p class="notice warning" role="alert">{batch.error}</p>}
                <div class="actions"><button class="button secondary" name="action" value="linux_package_batch_plan"
                    disabled={batch.pending || planHosts.length === 0 || planHosts.length > refreshLimit}>Prepare update for {planHosts.length} {planHosts.length === 1 ? 'host' : 'hosts'}</button></div>
            </form>}
            <DnfFleet hosts={visibleHosts} action={filteredPath} token={csrf.host} limit={refreshLimit} schedules={data.maintenance_schedules ?? []}/>
            {visibleHosts.map(row => <div key={row.id} class="asset-row" id={'linux-host-' + row.id} tabIndex={-1}>
                <span>{(updateState === 'ready' || groupInventory && !row.needs_credential && !row.inventory_busy || groupCredential && !row.inventory_busy) && <label class="check-filter">
                    <input type="checkbox" checked={selectedHosts.includes(row.id)}
                        onChange={event => selectPlanHost(row.id, event.currentTarget.checked)}/> Select {row.name}
                </label>}<strong>{row.name}</strong><small>{row.target}</small>
                    {row.inventory_worker && <small>Inventory worker{' '}
                        <a href={'/app/queue?worker_installation=' + encodeURIComponent(row.inventory_worker) + '#workers'}>
                            {data.check_workers?.find(worker => worker.id === row.inventory_worker)?.host ?? row.inventory_worker.slice(0, 8)}
                        </a>
                    </small>}

                    {row.port && <small>SSH port {row.port}</small>}
                    {row.observed_os && <small>{row.observed_os}{row.package_manager && ' · ' + row.package_manager}</small>}
                    {row.update_readiness && row.update_readiness.state !== 'disabled' && <small>
                        {updateStates[row.update_readiness.state]}
                        {row.update_readiness.package && <> · <code>{row.update_readiness.package}</code></>}
                        {row.update_readiness.reason && <> · {row.update_readiness.reason}</>}
                    </small>}
                    {row.dnf_candidates_enabled && <small><a href={filteredListUrl(path, { ...filters, edit: row.id }, '#dnf-candidates')}>View DNF update candidates</a></small>}
                    {row.package_scan_unavailable && <small>{row.package_scan_unavailable}</small>}
                    {row.ansible_groups?.length > 0 && <small>Groups {row.ansible_groups.join(', ')}</small>}
                    {row.needs_credential && <small>Managed SSH credential required</small>}
                    {row.status && <small>{row.operation === 'scan' ? 'Package scan' : row.operation === 'delivery' ? 'Delivery discovery' : row.operation === 'docker-inventory' ? 'Docker inventory' : 'Inventory'} · {row.status} {row.result}</small>}
                    {row.operation !== 'discover' && row.last_inventory_collection?.status === 'failed' && <small>
                        Last inventory collection failed
                        {row.last_inventory_collection.finished_at && <> · <UtcTime value={row.last_inventory_collection.finished_at}/></>}
                        {row.last_inventory_collection.result && <> · {row.last_inventory_collection.result}</>}
                    </small>}
                    {row.service_unit && <small><code>{row.service_unit}</code> · {row.service?.state ?? 'Collect inventory to check'}
                        {row.service && <> · <UtcTime value={row.checks_observed_at}/></>}</small>}
                    {row.health_url && <small><code>{row.health_url}</code> · {row.health_status ? `HTTP ${row.health_status}`
                        : row.health_checked ? 'No HTTP response' : 'Collect inventory to check'}
                        {row.health_checked && <> · <UtcTime value={row.checks_observed_at}/></>}</small>}
                    {row.release_archive_path && <small class="anywhere">Release ZIP <code>{row.release_archive_path}</code> · {
                        row.release_archive?.sha256 ? <>SHA-256 <code>{row.release_archive.sha256}</code></>
                            : row.release_archive ? 'Checksum unavailable' : 'Collect inventory to check'}
                        {row.release_archive && <> · <UtcTime value={row.checks_observed_at}/></>}</small>}
                    {row.last_package_scan?.finished_at && <small>
                        Last package scan · <UtcTime value={row.last_package_scan.finished_at}/>
                        {(row.operation !== 'scan' || ['queued', 'running'].includes(row.status)) && <>
                            {' · '}{row.last_package_scan.status} {row.last_package_scan.result}
                        </>}
                    </small>}
                    {row.last_package_scan?.status !== 'complete' && row.last_successful_package_scan_at && <small>
                        Last successful package scan · <UtcTime value={row.last_successful_package_scan_at}/>
                    </small>}
                    {row.next_package_scan && !row.needs_credential && <small>
                        <a href={filteredListUrl('/app/queue', { scan_target: 'connection', scan_q: row.id },
                            '#scheduled-scans/connection/' + row.id)}
                            aria-label={'View package scan schedule for ' + row.name}>Scheduled every {row.interval} {row.interval === 1 ? 'minute' : 'minutes'}</a>
                        {!(row.operation === 'scan' && ['queued', 'running'].includes(row.status)) && <>
                            {' · Next due '}<UtcTime value={row.next_package_scan}/>
                        </>}
                    </small>}
                </span>
                <div class="actions">
                    {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View inventory</a>}
                    {(row.asset || row.status) && <a href={filteredListUrl('/settings/audit', {
                        kind: 'linux_inventory_collection', target: row.id,
                    })}>View inventory history</a>}
                    {row.asset && (row.last_package_scan?.status === 'complete' || row.last_successful_package_scan_at) &&
                        <a href={'/assets/' + encodeURIComponent(row.asset) + '#asset-vulnerabilities'}>
                            {row.last_package_scan?.status === 'complete' ? 'Review vulnerabilities' : 'Review last successful scan'}
                        </a>}
                    {row.asset && row.package_updates && row.update_readiness?.state !== 'unsupported' &&
                        <a href={'/assets/' + encodeURIComponent(row.asset) + '#package-updates'}>View package updates</a>}
                    {row.asset && row.last_package_scan && <a href={filteredListUrl('/settings/audit', {
                        kind: 'asset_scan_runs', target: row.asset,
                    })}>View package scan history</a>}
                    {row.asset && row.last_package_scan?.job_id && <a href={filteredListUrl('/settings/audit', {
                        kind: 'asset_scan_runs', target: row.last_package_scan.job_id,
                    })}>Audit latest package scan</a>}
                    {row.docker_asset && <a href={'/assets/' + encodeURIComponent(row.docker_asset)}>View Docker inventory</a>}
                    <a href={filteredListUrl(path, { ...filters, edit: row.id }, '#linux-host-editor')}>
                        {row.needs_credential ? 'Configure SSH credential' : 'Edit'}
                    </a>
                    <form method="post" action={filteredPath}>
                        <input type="hidden" name="_token" value={csrf.host}/>
                        <input type="hidden" name="id" value={row.id}/>
                        <button class="button secondary" name="action" value="discover" disabled={row.needs_credential || row.inventory_busy}>
                            {inventoryFailed(row) ? 'Retry inventory collection' : 'Collect inventory'}
                        </button>
                        {row.docker_inventory && <button class="button secondary" name="action" value="docker" disabled={row.needs_credential || !row.asset}>Collect Docker inventory</button>}
                        {delivery_available && <button class="button secondary" name="action" value="delivery" disabled={row.needs_credential}>Discover delivery services</button>}
                        <button class="button secondary" name="action" value="scan"
                            disabled={row.needs_credential || row.inventory_busy || Boolean(row.package_scan_unavailable)}>
                            {row.last_package_scan?.status === 'failed' ? 'Retry package scan' : 'Scan package vulnerabilities'}
                        </button>
                        <button class="button secondary" name="action" value="remove">Remove</button>
                    </form>
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No Linux hosts configured.</p>}
            {rows.length > 0 && visibleHosts.length === 0 && <p class="empty" role="status">No Linux hosts match these filters.</p>}
        </section>
    </>;
}
