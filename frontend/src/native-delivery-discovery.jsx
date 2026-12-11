import { useState } from 'preact/hooks';
import { Credential } from './settings.jsx';
import { inventoryJobUrl } from './navigation.js';

const types = {
    jenkins: 'Jenkins', harbor: 'Harbor', argocd: 'Argo CD', registry: 'Registry',
    vm: 'Linux host', cluster: 'Kubernetes cluster', gitlab: 'GitLab', flux: 'Flux',
    'github-runner': 'GitHub Actions runner',
};

const path = '/settings/delivery-discovery';

function registryHost(endpoint) {
    try {
        return new URL(endpoint.includes('://') ? endpoint : `https://${endpoint}`).host;
    } catch {
        return '';
    }
}

const connectionSettings = {
    vm: '/settings/linux-hosts',
    cluster: '/app/clusters',
    argocd: '/app/clusters',
    registry: '/settings/registry-images',
    harbor: '/settings/registry-images',
    jenkins: '#jenkins-credentials',
};

function Adoption({ item, report, csrf, data }) {
    const registry = ['registry', 'harbor'].includes(item.kind);
    const argo = item.kind === 'argocd';
    const vm = item.kind === 'vm';
    const cluster = item.kind === 'cluster';
    const endpoint = registry ? registryHost(item.endpoint) :
        item.endpoint?.includes('://') ? item.endpoint : `https://${item.endpoint}`;
    const [credentialTarget, setCredentialTarget] = useState(endpoint);
    if (item.retained || !connectionSettings[item.kind]) return null;
    return <details>
        <summary>{item.binding ? 'Configure another connection' : 'Configure connection'}</summary>
        <form class="settings-form" method="post" action={path}>
            <input type="hidden" name="_token" value={csrf.adoption}/>
            <input type="hidden" name="action" value="adopt"/>
            <input type="hidden" name="candidate" value={item.id}/>
            <input type="hidden" name="connection" value={report.connection_id ?? ''}/>
            {argo ? <>
                <label>Kubernetes connection<select name="cluster" required defaultValue={item.binding?.connection_id ?? item.connection_id ?? ''}>
                    <option value="">Select a saved connection</option>
                    {data.clusters.map(cluster => <option key={cluster.id} value={cluster.id}>
                        {cluster.name}{cluster.argo_namespace ? ` · ${cluster.argo_namespace}` : ''}
                    </option>)}
                </select></label>
                <label>Argo CD Application namespace<input name="namespace" defaultValue={item.namespace ?? ''} required/></label>
            </> : vm ? <>
                <label>SSH destination<input name="endpoint" placeholder={`user@${item.endpoint}`} required/></label>
                <label>SSH port<input type="number" name="port" min="1" max="65535" placeholder="22"/></label>
            </> : cluster ? <>
                <label>Kubeconfig context<input name="endpoint" required/></label>
                <label>Namespace<input name="namespace" defaultValue="default" required/></label>
            </> : <label>{registry ? 'Registry host' : 'Jenkins base URL'}
                <input name="endpoint" type={registry ? 'text' : 'url'} defaultValue={endpoint} required onInput={event => setCredentialTarget(event.currentTarget.value)}/>
            </label>}
            <Credential data={data} csrf={csrf} name="reference" targetField="endpoint"
                label={argo ? 'Managed Argo CD credential (optional)' : cluster ? 'Managed Kubernetes credential (optional)' : 'Managed credential reference'}
                testToken={item.kind === 'jenkins' ? csrf['manager-test'] : undefined} testTarget={credentialTarget}
                kind={registry ? 'registry' : vm ? 'ssh' : cluster || argo ? 'kubeconfig' : 'jenkins'} required={!argo && !cluster}/>
            {cluster && <p>Leave the credential blank to use the worker kubeconfig.</p>}
            {vm && <p>The managed credential must include the SSH private key and pinned host key.</p>}
            <button type="submit" class="button secondary">Save connection</button>
        </form>
    </details>;
}

function bindingUrl(item) {
    const path = connectionSettings[item.kind];
    return path && item.binding.connection_id ? `${path}?edit=${encodeURIComponent(item.binding.connection_id)}` : path;
}

function JenkinsCredentials({ records, editing, token, action, data, csrf }) {
    const [server, setServer] = useState(editing?.server ?? '');
    return <section class="panel" id="jenkins-credentials">
        <header><h2>Jenkins credentials</h2><div class="actions">
            <a href={'/settings/audit?kind=jenkins_credential_changed' + (editing?.server ? '&target=' + encodeURIComponent(editing.server) : '')}>Credential audit history</a>
            <a href="/settings/secrets">Secrets managers</a>
        </div></header>
        {records.map(entry => <div class="asset-row" key={entry.server}>
            <span>{entry.server}<small>{entry.reference}</small></span>
            <a href={path + '?jenkins=' + encodeURIComponent(entry.server) + '#jenkins-credentials'}>Edit credential</a>
            <form method="post" action={action}>
                <input type="hidden" name="_token" value={token}/>
                <input type="hidden" name="endpoint" value={entry.server}/>
                <button class="button secondary" name="action" value="remove-jenkins">Remove</button>
            </form>
        </div>)}
        <form class="settings-content settings-form" method="post" action={action}>
            <input type="hidden" name="_token" value={token}/>
            <label>Jenkins base URL<input name="endpoint" type="url" required defaultValue={editing?.server} onInput={event => setServer(event.currentTarget.value)} placeholder="https://ci.example.com/jenkins"/></label>
            <Credential data={data} csrf={csrf} name="reference" label="Managed credential reference" value={editing?.reference}
                kind="jenkins" targetField="endpoint" testToken={csrf['manager-test']} testTarget={server} required/>
            <button class="button" name="action" value="save-jenkins">Save Jenkins credential</button>
        </form>
    </section>;
}

const cloudProviders = {
    aws: { label: 'AWS', scope: 'AWS account ID', tool: 'aws' },
    azure: { label: 'Azure', scope: 'Azure subscription ID', tool: 'az' },
    gcp: { label: 'Google Cloud', scope: 'Google Cloud project ID', tool: 'gcloud' },
};

function CloudDiscovery({ records, csrf, data }) {
    const [requested] = useState(() => new URLSearchParams(location.search).get('edit'));
    const savedScope = records.find(entry => entry.id === requested);
    const [provider, setProvider] = useState(savedScope?.provider ?? 'aws');
    const [workerIdentity, setWorkerIdentity] = useState(Boolean(savedScope && !savedScope.credential));
    const [editing, setEditing] = useState(savedScope);
    const tool = provider === 'azure' && !workerIdentity ? null : cloudProviders[provider].tool;
    const availability = data.cloud_tools?.[tool ?? 'az'];
    const toolStatus = {
        no_workers: 'Start an inventory worker to run this discovery.',
        missing: 'Recent inventory workers could not find this command on PATH.',
        mixed: 'Some inventory workers lack this command. Any inventory worker can claim the job.',
        unreported: 'Some inventory workers have yet to report this command.',
        available: 'Recent inventory workers report this command on PATH.',
    }[availability];
    return <section class="panel" id="cloud-discovery">
        <header><h2>Cloud delivery discovery</h2><a href="/settings/secrets">Secrets managers</a></header>
        {records.map(entry => <div class="asset-row" key={entry.label}>
            <span>{entry.label}<small>{entry.overdue ? 'Job overdue' : entry.status}{entry.result && ` · ${entry.result}`}</small></span>
            <div class="actions">
                <a href={'/settings/audit?' + new URLSearchParams({ kind: 'cloud_delivery_discovery', target: entry.id })}>View discovery audit</a>
                {entry.status && <a href={inventoryJobUrl(entry.id)}>View discovery job</a>}
                <button type="button" class="button secondary" onClick={() => {
                    setEditing(entry);
                    setProvider(entry.provider);
                    setWorkerIdentity(!entry.credential);
                }}>Configure refresh</button>
            </div>
        </div>)}
        <form key={editing?.id ?? 'new'} id="cloud-discovery-editor" class="settings-content settings-form" method="post" action={path + '/cloud'}
            aria-labelledby="cloud-discovery-editor-heading">
            <h3 id="cloud-discovery-editor-heading">{editing ? 'Refresh ' + editing.label : 'Discover a cloud environment'}</h3>
            {requested && !savedScope && !editing && <p class="notice warning">The saved cloud scope is unavailable. Choose a scope to discover.</p>}
            {editing?.overdue && <p class="notice warning">The previous job is overdue. Queue discovery again after reviewing the worker and credential settings.</p>}
            <input type="hidden" name="_token" value={csrf.cloud}/>
            <label>Cloud provider<select name="provider" value={provider} onChange={event => setProvider(event.currentTarget.value)}>
                {Object.entries(cloudProviders).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}
            </select></label>
            <p class="form-hint" role="status">{tool
                ? <>Requires <code>{tool}</code> on the inventory worker.</>
                : 'Managed Azure credentials use Azure Resource Manager over HTTPS.'}
                {(tool || availability === 'no_workers') && toolStatus && <> {toolStatus}</>}
                {((tool && availability !== 'available') || availability === 'no_workers')
                    && <> <a href="/app/queue?worker_transport=jobs#workers">Inspect inventory workers</a></>}
            </p>
            <label>{cloudProviders[provider].scope}<input name="scope" defaultValue={editing?.scope ?? ''} required/></label>
            {provider === 'aws' && <label>AWS region<input name="region" defaultValue={editing?.region ?? ''} required placeholder="eu-west-1"/></label>}
            <label class="check-filter"><input type="checkbox" name="worker_identity" value="1" checked={workerIdentity}
                onChange={event => setWorkerIdentity(event.currentTarget.checked)}/> Use the worker’s cloud identity</label>
            {!workerIdentity && <Credential data={data} csrf={csrf} name="credential" label="Managed credential reference"
                value={editing?.credential} kind="json" required/>}
            <button type="submit" class="button">Queue cloud discovery</button>
        </form>
    </section>;
}

export function NativeDeliveryDiscovery({ data, csrf }) {
    return <><CloudDiscovery records={data.cloud} csrf={csrf} data={data}/><section class="panel" id="discovered-candidates">
        <header><h2>Delivery service observations</h2><div><a href="/settings/linux-hosts">Linux hosts</a> · <a href="/app/clusters">Kubernetes clusters</a></div></header>
        {data.reports.length === 0 && <p class="empty">Run delivery discovery from a saved Linux host or Kubernetes cluster.</p>}
        {data.reports.map(report => <section key={`${report.connection_id ?? ''}:${report.source}`} class="settings-content">
            <h3>{report.source}</h3>
            {report.observed_at && <p>Last observed <time dateTime={report.observed_at}>{report.observed_at}</time></p>}
            {report.warnings?.map(warning => <p class="notice warning" key={warning}>{warning}</p>)}
            {report.candidates?.length ? <ul>
                {report.candidates.map(item => <li key={item.id}>
                    <strong>{types[item.kind] ?? item.kind}</strong> · {item.label} · <code>{item.endpoint}</code>
                    <small>{item.namespace && `${item.namespace} · `}{item.evidence}{item.retained && ' · Previous observation'}</small>
                    {item.binding && <small>Saved connection · <a href={bindingUrl(item)}>{item.binding.target}</a></small>}
                    <Adoption item={item} report={report} csrf={csrf} data={data}/>
                </li>)}
            </ul> : <p>No delivery services observed.</p>}
        </section>)}
    </section>
        <JenkinsCredentials records={data.jenkins} editing={data.jenkins_editor} token={csrf.adoption} action={path} data={data} csrf={csrf}/>
    </>;
}
