import { useEffect, useRef, useState } from 'preact/hooks';
import { connectionCheck } from './api.js';
import { Credential } from './settings.jsx';

export function WorkerClusters({ data, csrf }) {
    const { rows, editing } = data;
    const [mode, setMode] = useState(editing?.mode ?? 'selected');
    const [credentialMode, setCredentialMode] = useState(editing?.credential_mode ?? 'worker');
    const [context, setContext] = useState(editing?.target ?? '');
    const [namespaces, setNamespaces] = useState(editing?.namespaces.join(', ') ?? 'default');
    const [buildTrace, setBuildTrace] = useState(editing?.build_trace === 'static' ? 'static' : editing?.build_trace ? '1' : '0');
    const [lookup, setLookup] = useState({});
    const controller = useRef();

    function resetLookup() {
        controller.current?.abort();
        setLookup({});
    }

    useEffect(() => () => controller.current?.abort(), []);

    async function discover(action, event) {
        const form = event.currentTarget.form;
        const fields = new FormData(form);
        controller.current?.abort();
        const request = new AbortController();
        controller.current = request;
        setLookup({ action, pending: true });
        try {
            const result = await connectionCheck('/api/kubernetes/' + action, {
                method: 'POST', csrf: csrf.cluster, signal: request.signal,
                body: {
                    target: fields.get('target'),
                    credential_mode: fields.get('credential_mode'),
                    credential: fields.get('credential') ?? '',
                },
            }, (status, url) => setLookup({ action, pending: true, status, url }));
            if (!request.signal.aborted) setLookup({ action, result });
        } catch (error) {
            if (!request.signal.aborted) setLookup({ action, error: error.message, url: error.resumeUrl });
        }
    }

    const checkId = lookup.url?.split('/').pop();
    const queueUrl = checkId ? '/app/queue?check_id=' + encodeURIComponent(checkId) + '#connection-checks/' + encodeURIComponent(checkId) : null;

    return <>
        <section class="panel">
            <header><h2>{editing ? 'Edit Kubernetes connection' : 'Add Kubernetes connection'}</h2></header>
            <form method="post" action="/settings/kubernetes/worker" class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.cluster}/>
                {editing && <input type="hidden" name="id" value={editing.id}/>}
                <label>Name<input name="name" required maxLength={120} defaultValue={editing?.name}/></label>
                <label>Kubeconfig context<input name="target" required maxLength={256} value={context} onInput={event => {
                    setContext(event.currentTarget.value);
                    resetLookup();
                }}/></label>
                <label>Credential source<select name="credential_mode" value={credentialMode} onChange={event => {
                    setCredentialMode(event.currentTarget.value);
                    resetLookup();
                }}>
                    <option value="worker">Worker kubeconfig</option>
                    <option value="managed">Managed Kubernetes credential</option>
                </select></label>
                {credentialMode === 'managed' && <>
                    <Credential data={data} csrf={csrf} name="credential" label="Credential reference" value={editing?.credential}
                        kind="kubeconfig" testTarget={context} testToken={csrf['manager-test']} onValueChange={resetLookup} required/>
                    <small>Use an inline kubeconfig or EKS credentials. For EKS, enter a context name manually.</small>
                </>}
                <label>Namespace scope<select name="mode" value={mode} onChange={event => setMode(event.currentTarget.value)}>
                    <option value="selected">Selected namespaces</option>
                    <option value="all">All namespaces</option>
                </select></label>
                {mode === 'selected' && <label>Namespaces<input name="namespaces" required value={namespaces} onInput={event => setNamespaces(event.currentTarget.value)}/></label>}
                <label>Repository asset ID for discovered images<input name="repository" maxLength={64}
                    pattern="[a-f0-9]{64}" defaultValue={editing?.repository ?? ''}/></label>
                <label>Hosting Linux asset ID<input name="host_asset" maxLength={64}
                    pattern="[a-f0-9]{64}" defaultValue={editing?.host_asset ?? ''}/></label>
                <label>Registry hosts to scan<input name="registries" maxLength={2000}
                    defaultValue={editing?.registries ?? ''} placeholder="registry.example.com"/></label>
                <label>Image platform<input name="platform" required maxLength={64}
                    defaultValue={editing?.platform || 'linux/amd64'}/></label>
                <label>Image scan interval in minutes<input name="interval" type="number" min={0} max={43200}
                    defaultValue={editing?.interval ?? 0}/><small>Use 0 for manual scans.</small></label>
                {data.connection_check_available && <>
                    <div class="actions">
                        <button class="button secondary" type="button" disabled={lookup.pending}
                            onClick={event => discover('contexts', event)}>List kubeconfig contexts</button>
                        {mode === 'selected' && <button class="button secondary" type="button" disabled={lookup.pending || !context.trim()}
                            onClick={event => discover('namespaces', event)}>List namespaces</button>}
                    </div>
                    {lookup.pending && <small role="status">{lookup.status === 'running' ? 'Querying Kubernetes…' : 'Waiting for the Rust worker…'}</small>}
                    {lookup.error && <p class="notice warning" role="alert">{lookup.error}</p>}
                    {queueUrl && <a href={queueUrl}>View lookup in Queue</a>}
                    {lookup.result?.contexts && <label>Discovered context<select value=""
                        onChange={event => {
                            setContext(event.currentTarget.value);
                            resetLookup();
                        }}>
                        <option value="">{lookup.result.contexts.length ? 'Select a context' : 'No contexts found'}</option>
                        {lookup.result.contexts.map(name => <option key={name} value={name}>
                            {name}{name === lookup.result.currentContext ? ' (current)' : ''}
                        </option>)}
                    </select></label>}
                    {mode === 'selected' && lookup.result?.namespaces && <label>Add a discovered namespace<select value=""
                        onChange={event => {
                            const name = event.currentTarget.value;
                            if (!name) return;
                            setNamespaces([...new Set([...namespaces.split(/[\s,]+/).filter(Boolean), name])].join(', '));
                            event.currentTarget.value = '';
                        }}>
                        <option value="">{lookup.result.namespaces.length ? 'Select a namespace' : 'No namespaces found'}</option>
                        {lookup.result.namespaces.map(name => <option key={name}>{name}</option>)}
                    </select></label>}
                </>}
                <label id="cluster-argo-settings">Argo CD Application namespace<input name="argo_namespace" maxLength={63} defaultValue={editing?.argo_namespace ?? ''}/></label>
                <Credential data={data} csrf={csrf} name="argo_credential" label="Managed Argo CD credential reference"
                    value={editing?.argo_credential} kind="kubeconfig" testTarget={context} testToken={csrf['manager-test']}
                    placeholder="Use the connection credential when empty"/>
                {data.build_trace_available && <label>Docker build tracing<select name="build_trace" value={buildTrace}
                    onChange={event => setBuildTrace(event.currentTarget.value)}>
                    <option value="0">Disabled</option><option value="1">Use live Argo CD and committed declarations</option>
                    <option value="static">Use committed Argo CD declarations</option>
                </select></label>}
                <div class="actions"><button class="button">Save connection</button>
                    {editing && <a href="/app/clusters">Cancel edit</a>}
                </div>
            </form>
        </section>
        <section class="panel">
            <header><h2>Saved Kubernetes connections</h2></header>
            {rows.map(row => <div key={row.id} class="asset-row">
                <span><strong>{row.name}</strong><small>{row.target} · {row.mode === 'all' ? 'All namespaces' : row.namespaces.join(', ')}</small>{row.status && <small>{row.status} {row.result}</small>}
                    {row.connection_check && <small>
                        <a href={'/app/queue?check_id=' + encodeURIComponent(row.connection_check.id) + '#connection-checks/' + encodeURIComponent(row.connection_check.id)}>Connection check</a>
                        {' · '}{row.connection_check.passed === true ? 'Passed' : row.connection_check.passed === false ? 'Failed' : row.connection_check.status}
                        {row.connection_check.message && ` · ${row.connection_check.message}`}
                    </small>}
                    {row.connection_check?.permissions?.some(entry => entry.allowed !== true) && <details>
                        <summary>Permissions that could not be confirmed</summary>
                        <ul>{row.connection_check.permissions.filter(entry => entry.allowed !== true).map(entry =>
                            <li key={JSON.stringify([entry.resource, entry.namespace])}>
                                {entry.resource} · {entry.namespace ?? 'All namespaces'} · {entry.allowed === false ? 'Denied' : 'Unavailable'}
                            </li>)}</ul>
                    </details>}
                </span>
                <div class="actions">
                    {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View inventory</a>}
                    <a href={'/app/clusters?edit=' + encodeURIComponent(row.id)}>Edit</a>
                    <form method="post" action="/settings/kubernetes/worker">
                        <input type="hidden" name="_token" value={csrf.cluster}/>
                        <input type="hidden" name="id" value={row.id}/>
                        {data.connection_check_available && <button class="button secondary" formAction="/settings/kubernetes/worker/check">Test connection</button>}
                        <button class="button secondary" name="action" value="discover">Discover</button>
                        {row.registries && <button class="button secondary" name="action" value="scan">Discover and queue image scans</button>}
                        <button class="button secondary" name="action" value="delivery">Discover delivery services</button>
                        <button class="button secondary" name="action" value="remove">Remove</button>
                    </form>
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No Kubernetes connections configured.</p>}
        </section>
    </>;
}
