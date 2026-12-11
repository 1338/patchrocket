import { MaintenanceWindow } from './maintenance-window.jsx';
import { maintenanceSchedulesUrl } from './maintenance-schedules.jsx';
import { useEffect, useRef, useState } from 'preact/hooks';
import { connectionCheck } from './api.js';
import { RepositoryReadRevision } from './evidence-labels.jsx';
import { Credential, RepositoryLinks } from './settings.jsx';
import { filteredListUrl, gettingStartedChoicePrefix, isGettingStartedChoice, replaceQueryParameter } from './navigation.js';

const repositoryRoles = {
    application: 'Application dependencies',
    infrastructure: 'Infrastructure declarations',
};

function overlap(left, right) {
    if (left.id === right.id || left.role !== 'infrastructure' || right.role !== 'infrastructure'
        || !left.infra_context || left.infra_context !== right.infra_context) return false;
    const sameRepository = left.path === right.path
        || Boolean(left.canonical_url && left.canonical_url === right.canonical_url);
    if (!sameRepository || (left.branch && right.branch && left.branch !== right.branch)) return false;
    const leftDirectory = left.subdirectory ?? '';
    const rightDirectory = right.subdirectory ?? '';
    return !leftDirectory || !rightDirectory || leftDirectory === rightDirectory
        || leftDirectory.startsWith(rightDirectory + '/') || rightDirectory.startsWith(leftDirectory + '/');
}

export function LocalRepositories({ data, csrf }) {
    const { rows, editing, feedback, scannerTimeout, worker } = data;
    const action = '/settings/connections';
    const encoding = data.form_encoding === 'urlencoded' ? undefined : 'multipart/form-data';
    const [remote, setRemote] = useState(Boolean(editing?.path.startsWith('https://')));
    const [target, setTarget] = useState(editing?.path ?? '');
    const params = new URLSearchParams(location.search);
    const from = params.get('from');
    const scannerSetupReturn = from?.split(/[?#]/, 1)[0] === '/settings/getting-started' ? from : null;
    const guided = from?.split(/[?#]/, 1)[0] === '/settings/getting-started' && isGettingStartedChoice(from);
    const infrastructureSetup = guided && from.endsWith('#' + gettingStartedChoicePrefix + 'infrastructure');
    const [role, setRole] = useState(editing?.role ?? (infrastructureSetup && data.infrastructure_available ? 'infrastructure' : 'application'));
    const [mergeScheduleId, setMergeScheduleId] = useState('keep');
    const [argoSource, setArgoSource] = useState(editing?.argo_kustomize_pin?.source_connection ?? '');
    const [helmSources, setHelmSources] = useState(() => ({
        chart_connection: editing?.argo_helm_pin?.chart_connection ?? '',
        values_connection: editing?.argo_helm_pin?.values_connection ?? '',
    }));
    const schedules = data.maintenance_schedules ?? [];
    const mergeSchedule = schedules.find(schedule => schedule.id === mergeScheduleId);
    const [listRole, setListRole] = useState(() => params.get('repository_role') ?? '');
    const [listScope, setListScope] = useState(() => params.get('repository_scope') ?? '');
    const [check, setCheck] = useState({});
    const [checkWorker, setCheckWorker] = useState('');
    const [checkPool, setCheckPool] = useState('');
    const [inventoryWorker, setInventoryWorker] = useState(editing?.inventory_worker ?? '');
    const checkInstallation = checkWorker || inventoryWorker;
    const controller = useRef();
    const contexts = [...new Set(rows.filter(row => row.role === 'infrastructure')
        .flatMap(row => row.infra_context ? [row.infra_context] : []))].sort();
    const visibleRows = rows.filter(row => {
        const rowRole = row.role === 'infrastructure' ? 'infrastructure' : 'application';
        const scope = row.infra_context ? 'context:' + row.infra_context : 'unscoped';
        return (!listRole || rowRole === listRole)
            && (!listScope || (rowRole === 'infrastructure' && scope === listScope));
    });
    const filters = { repository_role: listRole, repository_scope: listScope };

    function clearCheck() {
        controller.current?.abort();
        setCheck({});
    }

    useEffect(() => () => controller.current?.abort(), []);

    async function testAccess(event) {
        const fields = new FormData(event.currentTarget.form);
        controller.current?.abort();
        const request = new AbortController();
        controller.current = request;
        setCheck({ pending: true, url: check.resumeUrl });
        try {
            const result = await connectionCheck('/api/repositories/test', {
                resumeUrl: check.resumeUrl, method: 'POST', csrf: csrf.connections, signal: request.signal,
                body: checkPool ? { connection: editing.id, worker_pool: checkPool } : {
                    target: fields.get('path'),
                    credential: fields.get('credential') ?? '',
                    subdirectory: fields.get('subdirectory') ?? '',
                    branch: fields.get('branch') ?? '',
                    ...(checkInstallation ? { worker_installation: checkInstallation } : {}),
                },
            }, (status, url) => {
                if (!request.signal.aborted) setCheck({ pending: true, status, url });
            });
            if (!request.signal.aborted) setCheck(previous => ({ message: result.message, revision: result.revision, url: previous.url }));
        } catch (error) {
            if (!request.signal.aborted) setCheck(previous => ({ error: error.message, url: error.resumeUrl ?? previous.url, resumeUrl: error.resumeUrl }));
        }
    }

    const checkId = check.url?.split('/').pop();
    const queueUrl = checkId ? '/app/queue?check_id=' + encodeURIComponent(checkId) + '#connection-checks/' + encodeURIComponent(checkId) : null;

    return <>
        {feedback && <p class="notice" role="status">{feedback}</p>}
        <section class="panel">
            <header><h2>{editing ? 'Edit repository' : 'Add repository'}</h2></header>
            <form class="settings-content settings-form" method="post" action={action} encType={encoding} onInput={clearCheck}
                onSubmit={event => {
                    const form = event.currentTarget;
                    for (const [input, attribute] of [
                        ['helm_pin', 'data-helm-field'],
                        ['argo_kustomize_pin', 'data-argo-field'],
                        ['argo_helm_pin', 'data-argo-helm-field'],
                    ]) {
                        const fields = [...form.querySelectorAll('[' + attribute + ']')];
                        form.elements[input].value = fields.some(field => field.value.trim())
                            ? JSON.stringify(Object.fromEntries(fields.map(field => [field.getAttribute(attribute), field.value.trim()]))) : '';
                    }
                }}>
                <input type="hidden" name="helm_pin"/>
                <input type="hidden" name="argo_kustomize_pin"/>
                <input type="hidden" name="argo_helm_pin"/>
                <input type="hidden" name="_token" value={csrf.connections}/>
                <input type="hidden" name="action" value={guided ? 'save-only' : 'save'}/>
                {editing && <input type="hidden" name="id" value={editing.id}/>}
                <label>Name<input name="name" required maxLength={120} defaultValue={editing?.name}/></label>
                <label>Source type<select value={remote ? 'remote' : 'local'} onChange={event => {
                    setRemote(event.currentTarget.value === 'remote');
                    setTarget(editing?.path ?? '');
                    clearCheck();
                }}>
                    <option value="local">Local checkout</option><option value="remote">Remote HTTPS repository</option>
                </select></label>
                <label>{remote ? 'HTTPS repository URL' : 'Absolute checkout path'}<input key={remote ? 'remote' : 'local'}
                    name="path" type={remote ? 'url' : 'text'} required maxLength={4096} defaultValue={editing?.path} onInput={event => setTarget(event.currentTarget.value)}
                    aria-describedby={remote ? undefined : 'repository-checkout-path-help'}/></label>
                {!remote && <small id="repository-checkout-path-help">Enter the path the worker can read. If the worker runs in a container, use the path inside that container.</small>}
                {remote && <Credential data={data} csrf={csrf} name="credential" label="Managed Git credential"
                    value={editing?.credential} kind="git" targetField="path" testTarget={target} testToken={csrf['manager-test']} onValueChange={clearCheck}/>}
                {remote && <small>Leave the credential blank for a public repository. Private repository access and pull request publication require a managed credential.</small>}
                {remote && <label>Git branch<input name="branch" maxLength={101}
                    defaultValue={editing?.branch ?? ''} placeholder="Repository default"/></label>}
                {data.infrastructure_available && <>
                    <label>Repository role<select name="role" value={role} onChange={event => setRole(event.currentTarget.value)}>
                        <option value="application">Application dependencies</option>
                        <option value="infrastructure">Infrastructure declarations</option>
                    </select></label>
                    <small>{role === 'infrastructure'
                        ? 'Choose this role for deployment manifests or infrastructure-as-code. Use separate connections when those files live in different repositories or directories.'
                        : 'Choose this role for the source that builds the application and contains its dependency files.'}</small>
                    {!remote && <label>Canonical HTTPS Git URL<input name="canonical_url" type="url" maxLength={512}
                        defaultValue={editing?.canonical_url ?? ''} placeholder="Optional"/></label>}
                    {role === 'infrastructure' && <label>Kubernetes context<input name="infra_context" maxLength={253}
                        defaultValue={editing?.infra_context ?? ''} list="repository-kubernetes-contexts"
                        aria-describedby="repository-kubernetes-context-help"/></label>}
                    {role === 'infrastructure' && <>
                        <datalist id="repository-kubernetes-contexts">
                            {data.kubernetes_contexts?.map(context => <option key={context} value={context}/>)}
                        </datalist>
                        <small id="repository-kubernetes-context-help">Choose or enter a context to match in-cluster workloads. Leave it empty for infrastructure outside Kubernetes.</small>
                    </>}
                </>}
                {(editing?.merge_window || schedules.length > 0) && <div>
                    <label>Pull request merge schedule
                        <select name="merge_schedule" value={mergeScheduleId}
                            onChange={event => setMergeScheduleId(event.currentTarget.value)}>
                            <option value="keep">{editing?.merge_window ? 'Keep current schedule revision' : 'No maintenance schedule'}</option>
                            {editing?.merge_window && <option value="">Remove merge schedule</option>}
                            {schedules.map(schedule => <option key={schedule.id} value={schedule.id}>{schedule.name}</option>)}
                        </select>
                    </label>
                    {mergeSchedule && <input type="hidden" name="schedule_revision" value={mergeSchedule.revision}/>}
                    <MaintenanceWindow schedule={mergeSchedule?.window ?? (mergeScheduleId === 'keep' ? editing?.merge_window : null)}
                        occurrence={mergeSchedule?.occurrence}/>
                    <small>PatchRocket checks this schedule before requesting merges for the canonical repository.</small>
                </div>}
                <a href={maintenanceSchedulesUrl}>Maintenance schedules</a>
                <label>Repository subdirectory<input name="subdirectory" maxLength={500}
                    defaultValue={editing?.subdirectory ?? ''} placeholder="Optional"/></label>
                {role === 'infrastructure' && <details open={Boolean(editing?.helm_pin)}>
                    <summary>Helm image-pin preparation</summary>
                    <p>Map one Deployment container to committed Helm inputs. Leave all fields blank to disable preparation.</p>
                    {Object.entries({
                        chart: 'Chart archive path', digest: 'Chart SHA-256', release: 'Helm release',
                        namespace: 'Namespace', deployment: 'Deployment', container: 'Container',
                        values: 'Shared values path', file: 'Environment pin file path', key: 'Pin key path',
                    }).map(([key, label]) => <label key={key}>{label}<input data-helm-field={key}
                        maxLength={512} defaultValue={editing?.helm_pin?.[key] ?? ''}
                        placeholder={key === 'digest' ? 'sha256:…' : key === 'key' ? 'pins/shop' : undefined}/></label>)}
                </details>}
                {role === 'infrastructure' && <details open={Boolean(editing?.argo_helm_pin)}>
                    <summary>Argo Helm target mapping</summary>
                    <p>Map an Application to its chart repository, external values repository, and Deployment container. Leave all fields blank to remove the mapping.</p>
                    {Object.entries({
                        chart_connection: 'Helm chart repository',
                        values_connection: 'Helm values repository',
                    }).map(([key, label]) => {
                        const current = editing?.argo_helm_pin?.[key];
                        return <label key={key}>{label}<select data-argo-helm-field={key} value={helmSources[key]}
                            onChange={event => {
                                const value = event.currentTarget.value;
                                setHelmSources(sources => ({ ...sources, [key]: value }));
                            }}>
                            <option value="">Select a saved repository</option>
                            {current && !rows.some(row => row.id === current) &&
                                <option value={current}>Unavailable repository</option>}
                            {rows.filter(row => row.id !== editing?.id).map(row =>
                                <option key={row.id} value={row.id}>{row.name}</option>)}
                        </select></label>;
                    })}
                    {Object.entries({
                        application_file: 'Helm Application file', namespace: 'Helm target namespace',
                        deployment: 'Helm target Deployment', container: 'Helm target container',
                    }).map(([key, label]) => <label key={key}>{label}<input data-argo-helm-field={key}
                        maxLength={512} defaultValue={editing?.argo_helm_pin?.[key] ?? ''}/></label>)}
                </details>}
                {role === 'infrastructure' && <details open={Boolean(editing?.argo_kustomize_pin)}>
                    <summary>Argo Kustomize target mapping</summary>
                    <p>Record the Application and container that own this image override. Leave all fields blank to remove the mapping.</p>
                    <label>Argo source repository <select data-argo-field="source_connection"
                        value={argoSource} onChange={event => setArgoSource(event.currentTarget.value)}>
                        <option value="">Select a saved repository</option>
                        {editing?.argo_kustomize_pin?.source_connection
                            && !rows.some(row => row.id === editing.argo_kustomize_pin.source_connection)
                            && <option value={editing.argo_kustomize_pin.source_connection}>Unavailable repository</option>}
                        {rows.filter(row => row.id !== editing?.id).map(row =>
                            <option key={row.id} value={row.id}>{row.name}</option>)}
                    </select></label>
                    {Object.entries({
                        file: 'Argo Application file', namespace: 'Argo target namespace',
                        deployment: 'Argo target Deployment', container: 'Argo target container',
                    }).map(([key, label]) => <label key={key}>{label}<input data-argo-field={key}
                        maxLength={512} defaultValue={editing?.argo_kustomize_pin?.[key] ?? ''}/></label>)}
                </details>}
                {!remote && role !== 'infrastructure' && <label>PHP files allowed for compatibility repair
                    <textarea name="editable" rows={3} maxLength={7712}
                        defaultValue={Array.isArray(editing?.editable) ? editing.editable.join('\n') : editing?.editable ?? ''}
                        placeholder="src/Example.php"/>
                    <small>Enter one source path per line. Leave empty to disable proposals for this repository.</small>
                </label>}
                <label>Scan interval in minutes (0 for manual)<input name="interval" type="number" min={0} max={43200}
                    defaultValue={editing?.interval ?? 0} required/></label>
                {(data.worker_pools?.length > 0 || editing?.scheduled_worker_pool) && <label>Scheduled scans worker pool
                    <select name="scheduled_worker_pool" defaultValue={editing?.scheduled_worker_pool ?? ''}>
                        <option value="">Use the saved discovery and scan worker</option>
                        {data.worker_pools?.map(pool => <option value={pool.id} key={pool.id}>{pool.name}</option>)}
                    </select>
                    <small>Applies to the repository scan interval.</small>
                </label>}
                {(data.check_workers?.length > 0 || editing?.inventory_worker || inventoryWorker) && <label>Discovery and scan worker
                    <select name="inventory_worker" value={inventoryWorker} onChange={event => {
                        setInventoryWorker(event.currentTarget.value);
                        clearCheck();
                    }}>
                        <option value="">Any inventory worker</option>
                        {inventoryWorker && !data.check_workers?.some(worker => worker.id === inventoryWorker) &&
                            <option value={inventoryWorker}>Saved worker · {inventoryWorker.slice(0, 8)}</option>}
                        {data.check_workers?.map(worker =>
                            <option key={worker.id} value={worker.id}>{worker.host} · {worker.id.slice(0, 8)}</option>)}
                    </select>
                    <small>Queued remediation, pull request publication, and scheduled merges also use this assignment.</small>
                </label>}
                {!checkPool && data.repository_test_available && data.check_workers?.length > 0 && <label>Worker for this access check
                    <select value={checkWorker} onChange={event => { setCheckWorker(event.currentTarget.value); clearCheck(); }}>
                        <option value="">Same as discovery and scans</option>
                        {data.check_workers.map(worker =>
                            <option key={worker.id} value={worker.id}>{worker.host} · {worker.id.slice(0, 8)}</option>)}
                    </select>
                </label>}
                {editing && data.worker_pools?.length > 0 && <label>Pool for saved repository access check
                    <select value={checkPool} onChange={event => { setCheckPool(event.currentTarget.value); clearCheck(); }}>
                        <option value="">Use the selected installation</option>
                        {data.worker_pools.map(pool => <option value={pool.id} key={pool.id}>{pool.name}</option>)}
                    </select>
                    <small>A pool checks the saved repository settings.</small>
                </label>}
                {check.pending && <small role="status">{check.status === 'running' ? 'Testing repository access…'
                    : checkPool ? 'Waiting for an eligible worker in the selected pool…'
                    : checkInstallation ? 'Waiting for the selected worker…' : 'Waiting for the Rust worker…'}</small>}
                {check.message && <div class="notice success" role="status">
                    <div>{check.message}</div>
                    <RepositoryReadRevision revision={check.revision}/>
                    {remote && <div><small>Publishing and merging pull requests require provider write permissions.</small></div>}
                </div>}
                {check.error && <p class="notice warning" role="alert">{check.error}</p>}
                {queueUrl && <a href={queueUrl}>View check in Queue</a>}
                <div class="actions">
                    <button class="button">{guided ? 'Save and continue setup' : 'Save and discover'}</button>
                    {data.repository_test_available && <button class="button secondary" type="button" disabled={check.pending}
                        onClick={testAccess}>{check.resumeUrl ? 'Resume repository access check' : 'Test repository access'}</button>}
                    {editing && <a href={guided ? from : filteredListUrl(action, filters, '#source-repositories')}>Cancel edit</a>}
                </div>
            </form>
        </section>
        <section class="panel" id="source-repositories">
            <header><h2>Source repositories</h2>{data.queue_available !== false && <a href="/app/queue#inventory-jobs">Inventory jobs</a>}</header>
            {rows.length > 0 && <div role="search" aria-label="Filter source repositories" class="settings-content actions">
                <label class="filter-field">Filter repository role<select value={listRole} onChange={event => {
                    setListRole(event.currentTarget.value);
                    replaceQueryParameter('repository_role', event.currentTarget.value);
                    if (event.currentTarget.value === 'application') {
                        setListScope('');
                        replaceQueryParameter('repository_scope', '');
                    }
                }}>
                    <option value="">All roles</option>
                    {Object.entries(repositoryRoles).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
                </select></label>
                <label class="filter-field">Filter infrastructure scope<select value={listScope} disabled={listRole === 'application'}
                    onChange={event => {
                        setListScope(event.currentTarget.value);
                        replaceQueryParameter('repository_scope', event.currentTarget.value);
                    }}>
                    <option value="">All scopes</option>
                    <option value="unscoped">No Kubernetes context configured</option>
                    {contexts.map(context => <option key={context} value={'context:' + context}>{context}</option>)}
                </select></label>
            </div>}
            {visibleRows.map(row => {
                const overlappingRows = rows.filter(other => overlap(row, other));
                return <div class="asset-row" key={row.id}>
                    <span><strong>{row.name}</strong><small class="anywhere">{row.path}</small>
                        <small>{row.role === 'infrastructure' ? 'Infrastructure declarations' : 'Application dependencies'}
                            {row.role === 'infrastructure' && row.infra_context && <> · Kubernetes context {row.infra_context}</>}
                            {row.role === 'infrastructure' && !row.infra_context && <> · No Kubernetes context configured</>}
                        </small>
                        {row.branch && <small class="anywhere">Branch {row.branch}</small>}
                        <small class="anywhere">{row.subdirectory ? <>Directory {row.subdirectory}</> : 'Repository root'}</small>
                        {row.canonical_url && row.canonical_url !== row.path && <small class="anywhere">{row.canonical_url}</small>}
                        {row.status && <small>{row.status}</small>}
                        {row.scheduled_worker_pool && <small><a href={'/settings/worker-pools#worker-pool-' + encodeURIComponent(row.scheduled_worker_pool)}>
                            Scheduled scan pool
                        </a></small>}
                        {row.inventory_worker && <small>Inventory worker{' '}
                            <a href={'/app/queue?worker_transport=jobs&worker_installation=' + encodeURIComponent(row.inventory_worker) + '#workers'}>
                                {data.check_workers?.find(worker => worker.id === row.inventory_worker)?.host ?? row.inventory_worker.slice(0, 8)}
                            </a>
                        </small>}
                        {row.error && <small>{row.error}</small>}
                        {overlappingRows.length > 0 && <small>Overlapping deployment scope. Review{' '}
                            {overlappingRows.map((other, index) => <span key={other.id}>
                                {index > 0 && ', '}
                                <a href={filteredListUrl(action, { ...filters, edit: other.id })}>{other.name}</a>
                            </span>)}.
                        </small>}
                    </span>
                    <div class="actions">
                        {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View asset</a>}
                        {row.role === 'infrastructure' && <a href={filteredListUrl('/settings/linux-hosts', {
                            inventory_repository: row.id,
                        }, '#ansible-inventory')}>Import Ansible inventory</a>}
                        {row.helm_pin && <a href={filteredListUrl('/settings/audit', {
                            kind: 'helm_pin_mapping_changed', target: row.id,
                        })}>Helm mapping audit</a>}
                        {row.argo_kustomize_pin && <a href={filteredListUrl('/settings/audit', {
                            kind: 'argo_kustomize_pin_mapping_changed', target: row.id,
                        })}>Argo Kustomize mapping audit</a>}
                        {row.argo_helm_pin && <a href={filteredListUrl('/settings/audit', {
                            kind: 'argo_helm_pin_mapping_changed', target: row.id,
                        })}>Argo Helm mapping audit</a>}
                        <a href={filteredListUrl(action, { ...filters, edit: row.id })}>Edit</a>
                        <form method="post" action={action} encType={encoding}>
                            <input type="hidden" name="_token" value={csrf.connections}/>
                            <input type="hidden" name="id" value={row.id}/>
                            {data.worker_pools?.length > 0 && <label>Pool for this inventory request
                                <select name="worker_pool">
                                    <option value="">Use saved routing</option>
                                    {data.worker_pools.map(pool => <option key={pool.id} value={pool.id}>{pool.name}</option>)}
                                </select>
                            </label>}
                            <button class="button secondary" name="action" value="discover">Discover</button>
                            {row.asset && <button class="button secondary" name="action" value="scan">Scan now</button>}
                            {row.status === 'queued' && row.inventory_token && <>
                                <input type="hidden" name="inventory_token" value={row.inventory_token}/>
                                <button class="button secondary" name="action" value="cancel-inventory">Cancel queued work</button>
                            </>}
                            <button class="button secondary" name="action" value="remove">Remove</button>
                        </form>
                    </div>
                </div>;
            })}
            {rows.length === 0 && <p class="empty">No source repositories configured.</p>}
            {rows.length > 0 && visibleRows.length === 0 && <p class="empty" role="status">No repositories match these filters.</p>}
        </section>
        {data.repository_links_available !== false && <RepositoryLinks data={data} csrf={csrf}/>}
        <section class="panel" id="scanner">
            <header><h2>Repository scanner</h2></header>
            <form class="settings-content settings-form" method="post" action={action} encType={encoding}>
                <input type="hidden" name="_token" value={csrf.connections}/>
                <input type="hidden" name="action" value="scanner"/>
                {scannerSetupReturn && <input type="hidden" name="from" value={scannerSetupReturn}/>}
                <label>Trivy timeout in seconds<input name="timeout" type="number" min={30} max={900} required defaultValue={scannerTimeout}/></label>
                <small>The worker needs Trivy on its path. Scans read supported dependency lockfiles from the committed checkout.</small>
                <div class="actions">
                    <button class="button">Save scanner settings</button>
                    {scannerSetupReturn && <a href={scannerSetupReturn}>Back to connection setup</a>}
                </div>
            </form>
        </section>
        {data.worker_settings_available !== false && <section class="panel" id="worker-sandbox">
            <header><h2>Remediation worker sandbox</h2></header>
            <form class="settings-content settings-form" method="post" action={action} encType={encoding}>
                <input type="hidden" name="_token" value={csrf.connections}/>
                <input type="hidden" name="action" value="worker"/>
                <label>Local Docker worker image<input name="image" required maxLength={251} defaultValue={worker.image}/></label>
                <label>Resolver bridge network<input name="network" required maxLength={128} defaultValue={worker.network}/></label>
                <small>Use a dedicated bridge network for dependency resolution, or enter none. Tests run without network access.</small>
                <div><button class="button">Save worker settings</button></div>
            </form>
        </section>}
    </>;
}
