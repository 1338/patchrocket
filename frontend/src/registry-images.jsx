import { useState } from 'preact/hooks';
import { Credential, registryImageHost, UtcTime } from './settings.jsx';
import { SourceRepositoryPicker } from './inventory-picker.jsx';
import { gettingStartedChoicePrefix, gettingStartedDiscoverySection, inventoryJobUrl } from './navigation.js';

export function RegistryImages({ data, csrf }) {
    const { rows, editing, registry_credentials: credentials, credential_editor: credentialEditor } = data;
    const [host, setHost] = useState(credentialEditor?.host ?? '');
    const [inventoryWorker, setInventoryWorker] = useState(editing?.inventory_worker ?? '');
    const [reference, setReference] = useState(editing?.target ?? '');
    const [submission, setSubmission] = useState(null);
    const from = new URLSearchParams(location.search).get('from');
    const guided = from?.split(/[?#]/, 1)[0] === '/settings/getting-started'
        && from.split('#')[1] === gettingStartedChoicePrefix + 'registry';
    const guidedReturn = editing ? '/settings/getting-started?' + new URLSearchParams({ connection: editing.id })
        + '#' + gettingStartedDiscoverySection + '/' + editing.id : from;
    const action = '/settings/registry-images';
    const credentialAction = action + '/credential';
    const submitImage = async (event, key) => {
        event.preventDefault();
        if (submission?.pending) return;
        const body = new URLSearchParams(new FormData(event.currentTarget, event.submitter ?? undefined));
        setSubmission({ key, pending: true });
        const fallback = 'Could not update the registry image. Try again.';
        try {
            const response = await fetch(action, { method: 'POST', headers: { Accept: 'application/json' }, body });
            if (response.ok) {
                const { redirect } = await response.json();
                if (redirect) {
                    location.assign(redirect);
                    return;
                }
            }
            const error = response.status === 422 ? await response.text() : fallback;
            setSubmission({ key, error: error || fallback });
        } catch {
            setSubmission({ key, error: fallback });
        }
    };
    return <>
        <section class="panel" aria-labelledby="registry-image-editor">
            <header><h2 id="registry-image-editor">{editing ? 'Edit registry image' : 'Add registry image'}</h2></header>
            <form method="post" action={action} class="settings-content settings-form" onSubmit={event => submitImage(event, 'editor')}>
                <input type="hidden" name="_token" value={csrf.registry}/>
                {guided && <input type="hidden" name="return_to_setup" value="1"/>}
                {editing && <input type="hidden" name="id" value={editing.id}/>}
                <label>Name<input name="name" required maxLength={120} defaultValue={editing?.name}/></label>
                <label>Immutable registry reference<input name="target" required maxLength={1024} value={reference}
                    onInput={event => setReference(event.currentTarget.value)}
                    placeholder="registry.example/image@sha256:…"/></label>
                <label>Linux platform<input name="platform" maxLength={43} required
                    defaultValue={editing?.platform ?? 'linux/amd64'} placeholder="linux/amd64"/></label>
                <Credential data={data} csrf={csrf} name="credential" label="Managed registry credential"
                    value={editing?.credential} kind="registry" targetField="target" testTarget={registryImageHost(reference)}
                    testToken={csrf['manager-test']}/>
                <small>Leave the credential blank to use the saved host credential or scan anonymously. Testing a reference checks the bundle and its registry host. The scan checks registry access.</small>
                {(data.check_workers?.length > 0 || editing?.inventory_worker || inventoryWorker) && <label>Registry scan worker
                    <select name="inventory_worker" value={inventoryWorker} onChange={event => setInventoryWorker(event.currentTarget.value)}>
                        <option value="">Any inventory worker</option>
                        {inventoryWorker && !data.check_workers?.some(worker => worker.id === inventoryWorker) &&
                            <option value={inventoryWorker}>{inventoryWorker.slice(0, 8)} (offline)</option>}
                        {data.check_workers?.map(worker => <option key={worker.id} value={worker.id}>
                            {worker.host ?? 'Worker'} ({worker.id.slice(0, 8)})
                        </option>)}
                    </select>
                    <small>Choose the installation that can reach this registry and run the scanner.</small>
                </label>}
                <SourceRepositoryPicker data={data}/>
                <label>Scan interval in minutes (0 for manual)<input name="interval" type="number" min={0} max={43200}
                    defaultValue={editing?.interval ?? 0} required/></label>
                {data.worker_pools?.length > 0 && <label>Registry scan pool
                    <select name="scheduled_worker_pool" defaultValue={editing?.scheduled_worker_pool ?? ''}>
                        <option value="">Use the saved scan worker</option>
                        {data.worker_pools.map(pool => <option key={pool.id} value={pool.id}>{pool.name}</option>)}
                    </select>
                    <small>Use this pool for saved-image scans, recurring scans, and asset scans that match this digest and platform.</small>
                </label>}
                {submission?.key === 'editor' && submission.error && <p class="notice" role="alert">{submission.error}</p>}
                <div class="actions"><button class="button" disabled={submission?.pending}>Save and scan</button>
                    {guided ? <a href={guidedReturn}>Return to Getting started</a> : editing && <a href={action}>Cancel edit</a>}
                </div>
            </form>
        </section>
        <section class="panel">
            <header><h2>Saved registry images</h2></header>
            {rows.map(row => <div key={row.id} class="asset-row">
                <span><strong>{row.name}</strong><small>{row.target}</small>{row.result && <small>{row.result}</small>}
                    {row.scheduled_worker_pool && <small>Scan pool{' '}
                        <a href={'/settings/worker-pools#worker-pool-' + encodeURIComponent(row.scheduled_worker_pool)}>
                            {data.worker_pools?.find(pool => pool.id === row.scheduled_worker_pool)?.name ?? row.scheduled_worker_pool}
                        </a>
                    </small>}
                    {row.inventory_worker && <small>Scan worker{' '}
                        <a href={'/app/queue?worker_installation=' + encodeURIComponent(row.inventory_worker) + '#workers'}>
                            {data.check_workers?.find(worker => worker.id === row.inventory_worker)?.host ?? row.inventory_worker.slice(0, 8)}
                        </a>
                    </small>}
                </span>
                <div class="actions">
                    {row.asset && <a href={'/assets/' + encodeURIComponent(row.asset)}>View asset</a>}
                    <a href={action + '?edit=' + encodeURIComponent(row.id)}>Edit</a>
                    {['queued', 'running'].includes(row.status) &&
                        <a href={inventoryJobUrl(row.id)}>View scan in Queue</a>}

                    <form method="post" action={action} onSubmit={event => submitImage(event, row.id)}>
                        <input type="hidden" name="_token" value={csrf.registry}/>
                        <input type="hidden" name="id" value={row.id}/>
                        {data.worker_pools?.length > 0 && <label>Pool for this scan
                            <select name="worker_pool">
                                <option value="">Use saved routing</option>
                                {data.worker_pools.map(pool => <option key={pool.id} value={pool.id}>{pool.name}</option>)}
                            </select>
                        </label>}
                        <button class="button secondary" name="action" value="scan" disabled={submission?.pending}>Scan</button>
                        <button class="button secondary" name="action" value="remove" disabled={submission?.pending}>Remove</button>
                        {submission?.key === row.id && submission.error && <p class="notice" role="alert">{submission.error}</p>}
                    </form>
                </div>
            </div>)}
            {rows.length === 0 && <p class="empty">No registry images configured.</p>}
        </section>
        {credentials && <section class="panel" id="registry-host-credentials">
            <header><h2>Registry host credentials</h2></header>
            <form method="post" action={credentialAction} class="settings-content settings-form">
                <input type="hidden" name="_token" value={csrf.credential}/>
                <label>Registry host<input name="host" required maxLength={259} value={host} onInput={event => setHost(event.currentTarget.value)} placeholder="registry.example"/></label>
                <Credential data={data} csrf={csrf} name="reference" label="Managed credential"
                    value={credentialEditor?.reference} kind="registry" testTarget={host} testToken={csrf['manager-test']} required/>
                <div class="actions"><button class="button">Save host credential</button></div>
            </form>
            {credentials.map(record => <div key={record.host} class="asset-row">
                <span><strong>{record.host}</strong><small>{record.reference}</small></span>
                <form method="post" action={credentialAction}>
                    <input type="hidden" name="_token" value={csrf.credential}/>
                    <input type="hidden" name="host" value={record.host}/>
                    <button class="button secondary" name="action" value="remove">Remove</button>
                </form>
            </div>)}
            {data.registry_credential_history?.length > 0 && <section class="settings-content" aria-labelledby="registry-host-credential-history">
                <h3 id="registry-host-credential-history">Recent host credential changes</h3>
                <ul>{data.registry_credential_history.map(event => <li key={event.id} class="anywhere">
                    <UtcTime value={event.created_at}/> · {event.actor} {event.action} the credential for {event.host}.
                </li>)}</ul>
            </section>}
        </section>}
    </>;
}
