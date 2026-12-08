import { useEffect, useRef, useState } from 'preact/hooks';
import { connectionCheck } from './api.js';
import { Credential, RepositoryLinks } from './settings.jsx';

export function LocalRepositories({ data, csrf }) {
    const { rows, editing, feedback, scannerTimeout, worker } = data;
    const action = '/settings/connections';
    const encoding = data.form_encoding === 'urlencoded' ? undefined : 'multipart/form-data';
    const [remote, setRemote] = useState(Boolean(editing?.path.startsWith('https://')));
    const [target, setTarget] = useState(editing?.path ?? '');
    const [role, setRole] = useState(editing?.role ?? 'application');
    const [check, setCheck] = useState({});
    const controller = useRef();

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
        setCheck({ pending: true });
        try {
            const result = await connectionCheck('/api/repositories/test', {
                method: 'POST', csrf: csrf.connections, signal: request.signal,
                body: {
                    target: fields.get('path'),
                    credential: fields.get('credential') ?? '',
                    subdirectory: fields.get('subdirectory') ?? '',
                },
            }, (status, url) => {
                if (!request.signal.aborted) setCheck({ pending: true, status, url });
            });
            if (!request.signal.aborted) setCheck({ message: result.message });
        } catch (error) {
            if (!request.signal.aborted) setCheck({ error: error.message, url: error.resumeUrl });
        }
    }

    const checkId = check.url?.split('/').pop();
    const queueUrl = checkId ? '/app/queue?check_id=' + encodeURIComponent(checkId) + '#connection-checks/' + encodeURIComponent(checkId) : null;

    return <>
        {feedback && <p class="notice" role="status">{feedback}</p>}
        <section class="panel">
            <header><h2>{editing ? 'Edit repository' : 'Add repository'}</h2></header>
            <form class="settings-content settings-form" method="post" action={action} encType={encoding} onInput={clearCheck}>
                <input type="hidden" name="_token" value={csrf.connections}/>
                <input type="hidden" name="action" value="save"/>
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
                    name="path" type={remote ? 'url' : 'text'} required maxLength={4096} defaultValue={editing?.path} onInput={event => setTarget(event.currentTarget.value)}/></label>
                {remote && <Credential data={data} csrf={csrf} name="credential" label="Managed Git credential"
                    value={editing?.credential} kind="git" targetField="path" testTarget={target} testToken={csrf['manager-test']} onValueChange={clearCheck} required/>}
                {data.infrastructure_available && <>
                    <label>Repository role<select name="role" value={role} onChange={event => setRole(event.currentTarget.value)}>
                        <option value="application">Application dependencies</option>
                        <option value="infrastructure">Infrastructure declarations</option>
                    </select></label>
                    {!remote && <label>Canonical HTTPS Git URL<input name="canonical_url" type="url" maxLength={512}
                        defaultValue={editing?.canonical_url ?? ''} placeholder="Optional"/></label>}
                    {role === 'infrastructure' && <label>Kubernetes context<input name="infra_context" maxLength={253}
                        defaultValue={editing?.infra_context ?? ''} placeholder="Optional context for matching observed workloads"/></label>}
                </>}
                <label>Repository subdirectory<input name="subdirectory" maxLength={500}
                    defaultValue={editing?.subdirectory ?? ''} placeholder="Optional"/></label>
                {!remote && role !== 'infrastructure' && <label>PHP files allowed for compatibility repair
                    <textarea name="editable" rows={3} maxLength={7712}
                        defaultValue={Array.isArray(editing?.editable) ? editing.editable.join('\n') : editing?.editable ?? ''}
                        placeholder="src/Example.php"/>
                    <small>Enter one source path per line. Leave empty to disable proposals for this repository.</small>
                </label>}
                <label>Scan interval in minutes (0 for manual)<input name="interval" type="number" min={0} max={43200}
                    defaultValue={editing?.interval ?? 0} required/></label>
                {check.pending && <small role="status">{check.status === 'running' ? 'Testing repository access…' : 'Waiting for the Rust worker…'}</small>}
                {check.message && <p class="notice success" role="status">{check.message}</p>}
                {check.error && <p class="notice warning" role="alert">{check.error}</p>}
                {queueUrl && <a href={queueUrl}>View check in Queue</a>}
                <div class="actions">
                    <button class="button">Save and discover</button>
                    {data.repository_test_available && <button class="button secondary" type="button" disabled={check.pending}
                        onClick={testAccess}>Test repository access</button>}
                    {editing && <a href={action}>Cancel edit</a>}
                </div>
            </form>
        </section>
        <section class="panel">
            <header><h2>Source repositories</h2>{data.queue_available !== false && <a href="/app/queue#inventory-jobs">Inventory jobs</a>}</header>
            {rows.map(row => <div class="asset-row" key={row.id}>
                <span><strong>{row.name}</strong><small>{row.path}</small>
                    {row.status && <small>{row.status}</small>}
                    {row.error && <small>{row.error}</small>}
                </span>
                <div class="actions">
                    {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View asset</a>}
                    <a href={action + '?edit=' + encodeURIComponent(row.id)}>Edit</a>
                    <form method="post" action={action} encType={encoding}>
                        <input type="hidden" name="_token" value={csrf.connections}/>
                        <input type="hidden" name="id" value={row.id}/>
                        <button class="button secondary" name="action" value="discover">Discover</button>
                        {row.asset && <button class="button secondary" name="action" value="scan">Scan now</button>}
                        <button class="button secondary" name="action" value="remove">Remove</button>
                    </form>
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No source repositories configured.</p>}
        </section>
        {data.repository_links_available !== false && <RepositoryLinks data={data} csrf={csrf}/>}
        <section class="panel" id="scanner">
            <header><h2>Repository scanner</h2></header>
            <form class="settings-content settings-form" method="post" action={action} encType={encoding}>
                <input type="hidden" name="_token" value={csrf.connections}/>
                <input type="hidden" name="action" value="scanner"/>
                <label>Trivy timeout in seconds<input name="timeout" type="number" min={30} max={900} required defaultValue={scannerTimeout}/></label>
                <small>The worker needs Trivy on its path. Scans read supported dependency lockfiles from the committed checkout.</small>
                <div><button class="button">Save scanner settings</button></div>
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
