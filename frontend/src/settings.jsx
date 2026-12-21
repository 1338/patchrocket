import { Campaigns } from './campaigns.jsx';
import { MaintenanceWindow } from './maintenance-window.jsx';
import { maintenanceSchedulesUrl } from './maintenance-schedules.jsx';
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { connectionCheck, connectionEditorApi, useResource } from './api.js';
import { approvalPolicyEditorSection, clearSettingsCatalogOrigin, connectionEditUrl, editUrl, failedScanAssetsUrl, filteredListUrl, gettingStartedChoicePrefix, gettingStartedDiscoverySection as discoverySection,
    inventoryJobUrl, isGettingStartedChoice, isInventoryJobPath,
    rememberSettingsCatalogOrigin, scanSchedulerSection, settingsCatalogSection, withReturnPath, workerInstallationChecks } from './navigation.js';
import { ActiveFilters, Pager, Table } from './inventory.jsx';
import { remediationStrategy, RepositoryReadRevision, schedulerRunStatuses } from './evidence-labels.jsx';
import { CopyCommand, CopyValue } from './copy-link.jsx';
import { InventoryPicker } from './inventory-picker.jsx';
import { ConnectionEditorError } from './form-errors.jsx';
import { followsLink, SectionAnchor, SectionNavigation } from './section-navigation.jsx';

const settingsUrl = '/settings';
const connectionsAnchor = '#infrastructure-connections';
const connectionSetupAnchor = '#add-infrastructure-connection';
const ansibleInventoryAnchor = '#ansible-inventory';
const repositoryLinksAnchor = '#repository-links';
const repositoryLinkLabels = {
    ASSOCIATED_SOURCE: 'associated source',
    BUILT_FROM: 'build source',
    DEPLOYED_FROM: 'deployment configuration',
    PROVISIONED_FROM: 'provisioning configuration',
};
const ansibleVaultAnchor = '#ansible-vault';
const operationsApi = '/api/settings/operations';
const workerStartupSection = transport => workerInstallationChecks[transport] + '-startup';

function capitalize(value) {
    return value.charAt(0).toUpperCase() + value.slice(1);
}

function Form({ csrf, action, path = settingsUrl + '/' + action, fields = {}, returnPath, formRef, children, ...props }) {
    return <form ref={formRef} method="post" action={path} {...props}>
        <input type="hidden" name="_token" value={csrf[action]}/>
        {returnPath && <input type="hidden" name="from" value={returnPath}/>}
        {Object.entries(fields).map(([name, value]) => <input key={name} type="hidden" name={name} value={value}/>)}
        {children}
    </form>;
}

function Action({ label, ...props }) {
    return <Form {...props}><button class="button secondary">{label}</button></Form>;
}

function Input({ label, children, ...props }) {
    return <label>{label}<input {...props}/>{children}</label>;
}

function Check({ label, ...props }) {
    return <label class="check-filter"><input type="checkbox" value="1" {...props}/> {label}</label>;
}

function Select({ label, options, defaultValue, fieldClass, ...props }) {
    return <label class={fieldClass}>{label}<select {...props}>
        {Object.entries(options).map(([value, title]) => <option key={value} value={value} selected={defaultValue === value}>{title}</option>)}
    </select></label>;
}

const credentialInputs = {
    git: { username: 'Username', token: 'Access token', ca_certificate: 'CA certificate (optional)' },
    jenkins: { username: 'Username', token: 'Access token' },
    'jenkins-job': { username: 'Username', token: 'Access token' },
    registry: { username: 'Username', token: 'Pull token or password', ca_certificate: 'CA certificate (optional)' },
    ftps: { username: 'Username', password: 'Password', ca_certificate: 'CA certificate (optional)' },
    ssh: { private_key: 'SSH private key', known_hosts: 'Pinned known_hosts entry' },
    'ssh-group': { private_key: 'SSH private key', known_hosts: 'Pinned known_hosts entries' },
    kubeconfig: { kubeconfig: 'Inline kubeconfig' },
    eks: {
        region: 'AWS region', cluster_name: 'EKS cluster name', server: 'Kubernetes API endpoint',
        ca_data: 'Base64 certificate authority data', access_key_id: 'AWS access key ID',
        secret_access_key: 'AWS secret access key', session_token: 'AWS session token (optional)',
    },
    openai: { api_key: 'API key' },
    oauth: { client_secret: 'Client secret' },
    ansible: { password: 'Ansible Vault password' },
    json: { json: 'JSON credential bundle' },
};
const textAreas = { private_key: 4, known_hosts: 2, kubeconfig: 5, ca_data: 3, ca_certificate: 5, json: 5 };

export function registryImageHost(reference) {
    const [host, path] = reference.trim().split('/', 2);
    return path ? host.toLowerCase() : '';
}

function gitTokenUsername(target) {
    const host = /^https:\/\/(github\.com|bitbucket\.org)\//i.exec(target?.trim() ?? '')?.[1].toLowerCase();
    if (host === 'github.com') return 'x-access-token';
    if (host === 'bitbucket.org') return 'x-token-auth';
}

function credentialBundle(kind, fields, form, targetField) {
    if (kind === 'json') return fields[0].value;
    const values = {};
    for (const field of fields) {
        if (!field.value.trim() && (kind === 'eks' && field.dataset.bundleKey === 'session_token'
            || (kind === 'ftps' || kind === 'git' || kind === 'registry') && field.dataset.bundleKey === 'ca_certificate')) continue;
        if (!field.value.trim()) {
            field.focus();
            throw new Error('Fill in all credential fields.');
        }
        const key = field.dataset.bundleKey;
        values[key] = key === 'username' ? field.value.trim() : field.value;
    }

    const setting = name => form?.elements.namedItem(name)?.value.trim() ?? '';
    if (kind === 'jenkins-job') {
        const job = setting('jenkins_job');
        if (!/^https:\/\//i.test(job)) throw new Error('Enter the Jenkins HTTPS job URL.');
        values.job = job;
    } else if (kind === 'jenkins' || kind === 'git') {
        const target = setting(targetField ?? (kind === 'jenkins' ? 'server' : 'target'));
        const canonical = kind === 'git' && !target.startsWith('https://');
        const url = canonical ? setting('canonical_url') : target;
        if (!/^https:\/\/[a-z0-9.\-]+(?::\d+)?(?:\/[a-z0-9._/%-]*)?$/i.test(url)) {
            throw new Error(kind === 'jenkins' ? 'Enter the Jenkins HTTPS base URL.' : 'Enter the HTTPS repository URL.');
        }
        if (kind === 'jenkins') values.server = url.replace(/\/+$/, '');
        else values.repository = canonical ? url.replace(/^https:\/\/[^/]+/, host => host.toLowerCase()).replace(/\/+$/, '') : url;
    } else if (kind === 'registry') {
        const target = setting(targetField ?? 'host');
        values.host = targetField === 'target' ? registryImageHost(target) : target.toLowerCase();
        if (!/^[a-z0-9][a-z0-9.-]*(?::\d+)?$/.test(values.host)) throw new Error('Enter the registry hostname.');
    } else if (kind === 'openai') {
        values.provider = 'openai';
    }

    return JSON.stringify(values);
}

export function CredentialReferenceTest({ reference, token, kind = '', target = '', destination }) {
    const value = reference.trim();
    const selection = target.trim();
    const request = useRef(null);
    const [feedback, setFeedback] = useState(null);
    useLayoutEffect(() => {
        setFeedback(null);
        return () => {
            request.current?.abort();
            request.current = null;
        };
    }, [value, kind, selection, destination]);

    async function test() {
        if (!value || request.current) return;
        const controller = new AbortController();
        const timeout = AbortSignal.timeout(30000);
        request.current = controller;
        const body = new FormData();
        body.set('_token', token);
        body.set('reference', value);
        body.set('credential_kind', kind);
        body.set('target', selection);
        if (destination !== undefined) body.set('destination', destination);
        setFeedback({ pending: true, message: 'Testing credential reference…' });
        try {
            const { message } = await connectionEditorApi('/api/settings/secrets/manager-test', {
                method: 'POST', body, draftToken: 'manager-test', tokenRefreshUrl: '/api/settings/secrets/manager-test', signal: AbortSignal.any([controller.signal, timeout]),
            });
            if (typeof message !== 'string' || !message) throw new Error('PatchRocket did not confirm the credential reference test.');
            if (request.current === controller) setFeedback({ message });
        } catch (error) {
            if (request.current === controller) {
                setFeedback({ error: timeout.aborted ? new Error('The credential reference test timed out. Try again.') : error });
            }
        } finally {
            if (request.current === controller) request.current = null;
        }
    }

    if (!token) return null;
    return <div class="actions">
        <button type="button" class="button secondary" disabled={!value || feedback?.pending} onClick={test}>Test reference</button>
        {feedback && <small role={feedback.error ? 'alert' : 'status'}>{feedback.error
            ? <ConnectionEditorError error={feedback.error}/> : feedback.message}</small>}
    </div>;
}

export function JenkinsJobCredentialFields({ settings, label, placeholder, data, csrf }) {
    const [job, setJob] = useState(settings.jenkins_job ?? '');
    return <>
        <label>Jenkins job URL<input name="jenkins_job" type="url" required maxLength={512}
            defaultValue={settings.jenkins_job ?? ''} placeholder="https://jenkins.example/job/module/"
            onInput={event => setJob(event.currentTarget.value)}/></label>
        <Credential data={data} csrf={csrf} name="jenkins_credential" label={label}
            value={settings.jenkins_credential} kind="jenkins-job" placeholder={placeholder}
            testToken={csrf['manager-test']} testTarget={job}/>
    </>;
}

export function Credential({ name, label, value, kind, data, csrf, required, onValueChange, testToken, testTarget, testDestination, targetField, placeholder = 'manager:secret' }) {
    const managers = data.vault_destinations ?? [];
    const draftToken = 'native-vault-store';
    const [eks, setEks] = useState(false);
    const bundleKind = kind === 'kubeconfig' && eks ? 'eks' : kind;
    const tokenUsername = kind === 'git' ? gitTokenUsername(testTarget) : undefined;
    const reference = useRef(null);
    const panel = useRef(null);
    const manager = useRef(null);
    const request = useRef(null);
    const statusRegion = useRef(null);
    const [status, setStatus] = useState(null);
    const [busy, setBusy] = useState(false);
    const [referenceValue, setReferenceValue] = useState(value ?? '');

    useEffect(() => () => request.current?.abort(), []);
    useEffect(() => {
        if (status?.error?.code === 'sign_in_required') statusRegion.current?.focus();
    }, [status]);

    function updateReference(next) {
        if (testToken) setReferenceValue(next);
        onValueChange?.(next);
    }

    async function store() {
        if (request.current) return;
        const form = reference.current.form;
        const fields = [...panel.current.querySelectorAll('[data-bundle-key]')];
        const controller = new AbortController();
        request.current = controller;
        try {
            if (!manager.current.value) {
                manager.current.focus();
                throw new Error('Choose a Vault KV manager.');
            }
            const body = new URLSearchParams();
            body.set('_token', csrf[draftToken]);
            body.set('name', manager.current.value);
            body.set('bundle', credentialBundle(bundleKind, fields, form, targetField));
            setBusy(true);
            setStatus({ message: 'Storing credential…' });
            const { reference: stored } = await connectionEditorApi(
                '/api/settings/secrets/bundle', {
                    method: 'POST', body, draftToken, signal: controller.signal,
                    tokenRefreshUrl: '/api/settings/secrets/manager-test',
                },
            );
            if (controller.signal.aborted) return;
            if (typeof stored !== 'string' || !stored) throw new Error('PatchRocket did not confirm the credential was stored.');
            reference.current.value = stored;
            updateReference(stored);
            for (const field of fields) field.value = '';
            panel.current.open = false;
            setStatus({ message: form ? 'Stored in Vault KV. Save these settings to use it.' : 'Credential stored in Vault KV.' });
        } catch (error) {
            if (!controller.signal.aborted) setStatus({ error });
        } finally {
            request.current = null;
            if (!controller.signal.aborted) setBusy(false);
        }
    }

    return <div class="credential-editor">
        <label>{label}<input ref={reference} name={name} defaultValue={value ?? ''} placeholder={placeholder} maxLength={1057} required={required}
            readOnly={!name} onInput={event => updateReference(event.currentTarget.value)}/></label>
        {testToken && <CredentialReferenceTest reference={referenceValue} token={testToken} kind={kind} target={testTarget} destination={testDestination}/>}
        {csrf[draftToken] && managers.length > 0 && <>
            <details ref={panel}>
                <summary>{name ? 'Store new credential in Vault KV' : 'Enter credential'}</summary>
                <fieldset class="credential-fields" disabled={busy}>
                    <label>Vault KV manager<select ref={manager}>
                        {managers.length > 1 && <option value="">Choose a manager</option>}
                        {managers.map(alias => <option key={alias} value={alias}>{alias}</option>)}
                    </select></label>
                    {kind === 'kubeconfig' && <label>Credential bundle type<select value={bundleKind}
                        onChange={event => setEks(event.currentTarget.value === 'eks')}>
                        <option value="kubeconfig">Inline kubeconfig</option>
                        <option value="eks">Amazon EKS</option>
                    </select></label>}
                    {Object.entries(credentialInputs[bundleKind]).map(([field, title]) => <label key={field}>{title}
                        {textAreas[field]
                            ? <textarea data-bundle-key={field} rows={textAreas[field]} spellcheck={false} autocomplete="off"/>
                            : <input data-bundle-key={field} type={['username', 'region', 'cluster_name', 'server'].includes(field) ? 'text' : 'password'}
                                autocomplete={field === 'username' ? 'off' : 'new-password'}/>}
                    </label>)}
                    {tokenUsername && <div>
                        <button type="button" class="button secondary" onClick={() => {
                            const username = panel.current.querySelector('[data-bundle-key="username"]');
                            username.value = tokenUsername;
                            username.focus();
                        }}>Use {tokenUsername} for the repository token</button>
                    </div>}
                    {bundleKind === 'kubeconfig' && <small>Include the context and inline TLS and authentication data.</small>}
                    <div><button type="button" class="button secondary" disabled={busy} onClick={store}>Store in Vault KV</button></div>
                </fieldset>
            </details>
            <small data-credential-status ref={statusRegion} tabIndex={-1} role={status?.error ? 'alert' : 'status'}>
                {status?.error ? <ConnectionEditorError error={status.error}/> : status?.message}
            </small>
        </>}
    </div>;
}

const descriptions = {
    'getting-started': 'Check workers, connect a source or target, and see what has appeared in inventory.',
    connections: 'Add VMs, clusters, Docker hosts, registry images, and source repositories. Link assets to repositories.',
    'docker-hosts': 'Collect containers and image digests from Docker contexts.',
    'linux-hosts': 'Connect Linux hosts over SSH or import offline inventory snapshots.',
    'worker-pools': 'Group worker installations and review membership changes.',
    executables: 'Register installed executables or build deployment bundles for hosts and base images.',
    discovery: 'Find delivery services, hosts, and clusters and connect them to PatchRocket.',
    integrations: 'Configure Jenkins, Harbor, and Argo CD for release tracking and scans.',
    registry_cleanup: 'Configure registry credentials and review artifact cleanup requests.',
    secrets: 'Connect secrets managers and test credential references.',
    compatibility: 'Configure model-assisted Composer compatibility repair.',
    providers: 'Choose a provider, discover models, and set reasoning effort.',
    scanning: 'Configure the scanner and worker, and schedule recurring scans.',
    policy: 'Set approval policies and manage rollout schedules.',
    access: 'Manage local users, sign-in providers, and role mappings.',
    clusters: 'Connect Kubernetes clusters and verify kubeconfig access and namespaces.',
    repositories: 'Connect local Git checkouts and HTTPS source repositories.',
    users: 'Create accounts, change roles, reset passwords, and revoke sessions.',
};

const searchTerms = {
    connections: 'ssh ansible infrastructure',
    'linux-hosts': 'ssh ansible offline inventory host collector package',
    executables: 'binary binaries installed path build script test script sha256 linux host deployment bundle base image Dockerfile',
    secrets: 'vault secrets credentials tokens passwords credential storage',
    registry_cleanup: 'harbor oci deletion artifact digest retention registry',
    compatibility: 'ollama openai ai composer source repair',
    providers: 'ollama openai codex llm',
    scanning: 'trivy frequency interval vulnerability schedule',
    policy: 'canary independent verification approval rules',
    access: 'sso oidc oauth entra github google facebook microsoft authentication',
};

const settingPanels = {
    'getting-started': [
        [discoverySection, 'Inventory discovery', 'first scan credentials retry worker status'],
        [workerStartupSection('jobs'), 'Inventory worker startup', 'heartbeat jobs command'],
    ],
    connections: [
        [connectionSetupAnchor.slice(1), 'Add a connection', 'connect vm ssh docker host registry image source repository kubeconfig'],
        [ansibleInventoryAnchor.slice(1), 'Import Ansible inventory', 'upload hosts groups yaml ini'],
        [repositoryLinksAnchor.slice(1), 'Repository links', 'associate asset repository mapping source code'],
    ],
    'linux-hosts': [
        ['offline-linux-inventory', 'Import an offline host snapshot', 'upload linux collector tsv air gap'],
    ],
    executables: [['executable-registration', 'Register executable', 'binary source commit build script install path sha256']],
    discovery: [
        ['cloud-inventories', 'Cloud inventories', 'cloud discovery providers'],
        ['delivery-sources', 'SSH and Kubernetes', 'delivery discovery sources worker kubeconfig'],
    ],
    integrations: [
        ['jenkins', 'Jenkins', 'build server credential release tracking'],
        ['harbor', 'Harbor and other registries', 'registry scans project poll release credential'],
        ['argocd', 'Argo CD', 'argocd gitops application synchronization release tracking'],
    ],
    registry_cleanup: [['cleanup-credentials', 'Registry cleanup credentials', 'artifact deletion registry credential']],
    secrets: [
        ['secrets-manager', 'Secrets manager configuration', 'vault kv credential reference test token'],
        [ansibleVaultAnchor.slice(1), 'Import Ansible Vault', 'credential bundle password import'],
    ],
    providers: [['provider-configuration', 'Provider configuration', 'openai ollama codex model reasoning effort']],
    scanning: [
        [scanSchedulerSection, 'Scan scheduler', 'due scans scheduler run backlog'],
        ['recurring-scans', 'Recurring scans', 'scan frequency interval schedule target image asset'],
    ],
    policy: [
        ['approval-policies', 'Approval policies', 'manual approval independent verification rules'],
        ['fleet-policy', 'Fleet policy', 'campaigns recurring preparation go worker image batch failure limit'],
        ['rollout-schedules', 'Docker rollout schedules', 'canary prerequisite deployment schedule not before'],
    ],
    access: [
        ['identity-providers', 'Identity providers', 'single sign on sso oidc oauth claim subject role mappings entra github google facebook microsoft'],
        ['public-origin', 'Public dashboard origin', 'https reverse proxy tls host callback'],
    ],
    users: [['local-users', 'Local accounts', 'create user passwords revoke sessions administrator operator viewer roles']],
};

function matchesSettings(terms, ...fields) {
    const index = fields.join(' ').toLowerCase();
    return terms.every(term => index.includes(term));
}

function Overview({ settingsSections }) {
    const [query, setQuery] = useState(() => new URLSearchParams(location.search).get('q') ?? '');
    const [selectedKey, setSelectedKey] = useState(() => location.hash.slice(1));
    const input = useRef(null);
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const matches = settingsSections.filter(({ key, label }) => matchesSettings(terms, label, descriptions[key], searchTerms[key]));
    const panelMatches = terms.length ? settingsSections.flatMap(({ key, label, url }) => (settingPanels[key] ?? [])
        .filter(([, title, keywords]) => matchesSettings(terms, title, keywords))
        .map(([target, title]) => ({ key, label, url, target, title, id: key + '/' + target }))) : [];
    const matchCount = matches.length + panelMatches.length;

    useEffect(() => {
        const readSelection = () => setSelectedKey(location.hash.slice(1));
        window.addEventListener('hashchange', readSelection);
        window.addEventListener('pageshow', readSelection);
        return () => {
            window.removeEventListener('hashchange', readSelection);
            window.removeEventListener('pageshow', readSelection);
        };
    }, []);

    useEffect(() => {
        if (!settingsSections.some(item => item.key === settingsCatalogSection('#' + selectedKey))) return;
        const target = document.getElementById(selectedKey) ?? input.current;
        target?.focus({ preventScroll: true });
        target?.scrollIntoView({ block: 'nearest' });
    }, [selectedKey, settingsSections]);

    function search(value) {
        setQuery(value);
        clearSettingsCatalogOrigin();
        const url = new URL(location.href);
        if (value.trim()) url.searchParams.set('q', value);
        else url.searchParams.delete('q');
        if (settingsSections.some(item => settingsCatalogSection(url.hash) === item.key)) {
            url.hash = '';
            setSelectedKey('');
        }
        history.replaceState(history.state, '', url);
    }

    function rememberResult(event, key, target) {
        if (event.defaultPrevented || !followsLink(event)) return;
        rememberSettingsCatalogOrigin(key, query.trim() ? query : '', target);
        const url = new URL(location.href);
        url.hash = event.currentTarget.id;
        history.replaceState(history.state, '', url);
        setSelectedKey(event.currentTarget.id);
    }

    return <>
        <div class="filters filter-bar settings-search" role="search" aria-label="Settings">
            <label class="filter-field">Search settings
                <input ref={input} type="search" value={query} onInput={event => search(event.currentTarget.value)}/>
            </label>
            {query && <button class="button secondary" type="button" onClick={() => { search(''); input.current.focus(); }}>Clear search</button>}
        </div>
        {terms.length > 0 && <p class="settings-search-results" role="status">
            {matchCount === 0 ? 'No settings match your search.' : `${matchCount} ${matchCount === 1 ? 'match' : 'matches'}`}
        </p>}
        {panelMatches.length > 0 && <nav class="settings-search-panels" aria-labelledby="settings-search-panels-title">
            <h2 id="settings-search-panels-title">Matching settings</h2>
            <div class="settings-grid">
                {panelMatches.map(({ id, key, url, target, title, label }) => <a key={id} id={id} class="settings-card" href={url + '#' + target}
                    aria-current={id === selectedKey ? 'location' : undefined} onClick={event => rememberResult(event, key, target)}>
                    <strong>{title}</strong><small>{label}</small>
                </a>)}
            </div>
        </nav>}
        {matches.length > 0 && <nav class="settings-grid" aria-label="Settings overview">
            {matches.map(({ key, label, url }) => <a key={key} class="settings-card" id={key} href={url}
                aria-current={key === selectedKey ? 'location' : undefined} onClick={event => rememberResult(event, key)}>
                <h2>{label}</h2><p>{descriptions[key]}</p>
            </a>)}
        </nav>}
    </>;
}

const connectionKinds = { repository: 'Source repository', vm: 'Linux host over SSH', cluster: 'Kubernetes cluster', docker: 'Docker host', registry: 'Registry image' };
const discoveryOperation = { discover: 'Discovery', scan: 'Vulnerability scan', argo: 'Argo CD discovery', delivery: 'Delivery discovery' };
const setupInstallationSection = 'getting-started-installation';
const setupInstallationHeading = 'getting-started-checks';
const setupConnectionsSection = 'getting-started-inventory';
const setupTargetsDisclosure = 'getting-started-target-types';
const setupSourcesAnchor = 'getting-started-manage-sources';
const setupTargetsAnchor = 'getting-started-manage-targets';
const setupPolicyAnchor = 'getting-started-policy';
const setupScanResultSection = 'getting-started-scan-result';
const setupSampleSection = 'getting-started-sample';
const setupSections = {
    [setupInstallationSection]: 'Installation checks',
    [setupConnectionsSection]: 'Connections and inventory',
    [discoverySection]: 'Inventory discovery',
    [setupSampleSection]: 'Sample remediation',
};
const setupConnectionLinks = [setupSourcesAnchor, setupTargetsAnchor, setupPolicyAnchor];

function DiscoveryConnection({ entry, selected, credentialsNeeded, urls, csrf, filters, queueReturn, connectionReturn, setupUrl, findUrl }) {
    const { id, name, kind, busy, needs_credential, has_job, job, discovery, scan, scan_blocker, can_discover, can_scan, edit_url } = entry;
    const latestJobUrl = isInventoryJobPath(queueReturn, id)
        ? inventoryJobUrl(id, queueReturn)
        : withReturnPath(inventoryJobUrl(id), connectionReturn);
    const expired = !busy && ['queued', 'running'].includes(job.status);
    const activeJob = busy || expired;
    const retry = discovery?.status === 'failed' || (job.operation === 'discover' && expired);
    const discovered = discovery?.status === 'complete';
    const scanReady = (can_scan ?? discovered) && !needs_credential && !scan_blocker;
    const retryScan = scan?.status === 'failed' || (job.operation === 'scan' && expired);
    const scanLabel = entry.infrastructure_repository
        ? (retryScan ? 'Retry infrastructure scan' : 'Scan infrastructure declarations')
        : (retryScan ? 'Retry vulnerability scan' : 'Run vulnerability scan');
    const rowId = discoverySection + '/' + id;
    const evidence = <>
        {discovery ? <>
            {activeJob && <small>Last discovery</small>}
            <span class={'status ' + discovery.status}>{capitalize(discovery.status)}</span>
            {discovery.finished_at && <small><UtcTime value={discovery.finished_at}/></small>}
            {discovery.result && <small class="anywhere">{discovery.result}</small>}
        </> : (!activeJob || job.operation !== 'discover') && 'No discovery recorded'}
        {scan && <>
            <small><span class={'status ' + scan.status}>Last scan {scan.status}</span>
                {scan.finished_at && <> · <UtcTime value={scan.finished_at}/></>}</small>
            {scan.failure_reason && <small class="anywhere">{scan.failure_reason}</small>}
            {scan.has_failed_images && <small><a href={withReturnPath(failedScanAssetsUrl(id), connectionReturn)} data-table-focus-control="scan-failures"
                aria-label={'View failed images for ' + name}>View failed images</a></small>}
            {scan.status === 'complete' && discovery?.asset_id && <small><a
                href={withReturnPath('/assets/' + discovery.asset_id + '#asset-vulnerabilities', connectionReturn)}
                data-table-focus-control="asset-vulnerabilities"
                aria-label={'View asset vulnerabilities for ' + name}>View asset vulnerabilities</a></small>}
        </>}
        {scanReady && !scan && !(activeJob && job.operation === 'scan') && <small>No connection scan recorded</small>}
        {discovered && scan_blocker && <small>{scan_blocker}</small>}
        {needs_credential && <small><span class="status awaiting_approval">Credential reference needed</span></small>}
        {activeJob && <div class="actions">
            <small>{discoveryOperation[job.operation] ?? 'Inventory job'}</small>
            <span class={'status ' + (expired ? 'awaiting_approval' : job.status)}>{expired ? 'Job overdue' : capitalize(job.status)}</span>
        </div>}
    </>;
    const actions = <div class="actions">
        {has_job && <a href={latestJobUrl} data-table-focus-control="latest-job"
            aria-label={'View latest job for ' + name}>View latest job</a>}
        {discovery?.asset_id && <a href={withReturnPath('/assets/' + discovery.asset_id, connectionReturn)} data-table-focus-control="asset"
            aria-label={'Open discovered asset for ' + name}>Open discovered asset</a>}
        {kind === 'docker' && discovered && discovery.asset_id && <a href={filteredListUrl(urls.inventory,
            { scope: discovery.asset_id, kind: 'image', from: connectionReturn }, '#asset-results')}
            data-table-focus-control="docker-images" aria-label={'View Docker images for ' + name}>View Docker images</a>}
        {edit_url !== null && <a href={withReturnPath(edit_url ?? connectionEditUrl(entry), connectionReturn)} data-table-focus-control="edit"
            aria-label={(needs_credential ? 'Configure credentials for ' : 'Edit ') + name}>
            {needs_credential ? 'Configure credentials' : 'Edit'}
        </a>}
        {can_discover !== false && !busy && !needs_credential && <Form csrf={csrf} action="onboarding-discover" returnPath={queueReturn} fields={{ id, ...filters }}>
            <button class="button secondary" data-table-focus-control="discover" aria-label={(retry ? 'Retry discovery for ' : 'Discover ') + name}>
                {retry ? 'Retry discovery' : 'Discover'}
            </button>
        </Form>}
        {scanReady && !busy && <Form csrf={csrf} action="onboarding-scan"
            returnPath={queueReturn} fields={{ id, ...filters }}>
            <button class="button secondary" data-table-focus-control="scan" aria-label={scanLabel + ' for ' + name}>{scanLabel}</button>
        </Form>}
        {findUrl && <a href={findUrl}>Find this connection</a>}
    </div>;

    if (findUrl) {
        const excludedByCredentials = credentialsNeeded && !needs_credential;
        return <section class="settings-content discovery-selection" id={rowId} tabIndex={-1} data-table-focus-item=""
            aria-label="Selected discovery connection">
            <div><small>Selected connection</small><h3 class="anywhere">{name}</h3><small>{connectionKinds[kind]}</small></div>
            <p class="form-hint">{excludedByCredentials ? 'The credential filter only shows connections that need a reference.'
                : 'This connection is outside the current results.'}</p>
            <div class="discovery-selection-evidence" aria-live="polite">{evidence}</div>
            {actions}
        </section>;
    }

    return <tr id={rowId} tabIndex={-1} data-table-focus-item="" aria-current={selected ? 'location' : undefined}>
        <td><strong class="anywhere">{setupUrl
            ? <a href={setupUrl} aria-label={'Set up ' + name} data-table-focus-control="setup">{name}</a>
            : name}</strong><small>{connectionKinds[kind]}</small></td>
        <td aria-live="polite">{evidence}</td>
        <td>{actions}</td>
    </tr>;
}

function DiscoveryChecklist({ rows, total, search, result, jobState, credentialsNeeded, group, groups, importId, page, next, urls, csrf, notices, returnPath,
    queueReturn, inventoryWorker, selected, selectedEntry, focusAnchor,
}) {
    const section = discoverySection;
    const anchor = '#' + section;
    const outsideView = selected && !rows.some(row => row.id === selected);
    const selection = outsideView && selectedEntry?.id === selected ? selectedEntry : null;
    const waitingForWorker = !inventoryWorker && [...rows, selection].some(row => row?.busy && row.job.status === 'queued');
    const statusFilter = result || jobState || credentialsNeeded || group || importId;
    const criteria = {
        ...(search && { discovery_q: search }), ...(result && { discovery_result: result }), ...(jobState && { discovery_job: jobState }),
        ...(credentialsNeeded && { discovery_credentials: 1 }),
        ...(group && { discovery_group: group }),
        ...(importId && { discovery_import: importId }),
    };
    const filters = { ...criteria, ...(page > 1 && { discovery_page: page }) };
    const link = query => filteredListUrl(location.pathname, { ...query, from: queueReturn }, anchor);
    const outOfRange = page > 1 && rows.length === 0;
    const empty = outOfRange ? <>No connections on this page. <a href={link(criteria)}>First page</a></>
        : statusFilter ? 'No connections match these filters.'
            : search ? 'No connections match this search.' : 'Connect a source repository or infrastructure target to start discovery.';
    const renderConnection = (entry, findUrl) => <DiscoveryConnection key={entry.id} entry={entry} selected={entry.id === selected}
        credentialsNeeded={credentialsNeeded} urls={urls} csrf={csrf} filters={filters} queueReturn={queueReturn}
        connectionReturn={link({ connection: entry.id, ...filters })}
        setupUrl={entry.edit_url && entry.scan?.status !== 'complete'
            ? filteredListUrl(location.pathname, { connection: entry.id, ...filters, from: queueReturn }, '#selected-setup-connection')
            : null}
        findUrl={findUrl}/>;
    return <>
        <Table id={section} tabIndex={-1} aria-labelledby={section + '-heading'} preserveFocusIn={section}
            header={<><header>
                <div><h2 id={section + '-heading'}>Inventory discovery</h2>
                    {!search && !statusFilter && rows.length < total && <small>Showing {rows.length} of {total} connections.</small>}{notices}
                    {importId && <small>Showing hosts from this Ansible import.{' '}
                        <a href={filteredListUrl('/settings/linux-hosts', { import: importId }, '#ansible-inventory')}>View import receipt</a>
                    </small>}
                    {outsideView && !selection && <p class="notice warning" role="status">The selected connection is unavailable.</p>}
                    {waitingForWorker && <p class="form-hint">Work is queued. No recent inventory worker heartbeat.{' '}
                        <SectionAnchor href={'#' + workerStartupSection('jobs')} focusAnchor={focusAnchor}>Review inventory worker setup</SectionAnchor>{' · '}
                        <a href={withReturnPath(urls.inventory_workers, returnPath)}>View inventory workers in Queue</a></p>}
                </div>
                <div class="actions">
                    {(total > 0 || search || statusFilter) && <form method="get" action={location.pathname + anchor} class="actions" aria-label="Filter discovery connections"
                        onSubmit={event => {
                            event.preventDefault();
                            location.assign(link(Object.fromEntries(new FormData(event.currentTarget))));
                        }}>
                        {queueReturn && <input type="hidden" name="from" value={queueReturn}/>}
                        {importId && <input type="hidden" name="discovery_import" value={importId}/>}
                        <label class="filter-field">Find a discovery connection
                            <input type="search" name="discovery_q" defaultValue={search} placeholder="Name or full ID"/>
                        </label>
                        <Select label="Last discovery result" name="discovery_result" defaultValue={result}
                            options={{ '': 'All results', failed: 'Failed', complete: 'Successful', unrecorded: 'No result recorded' }}/>
                        <Select label="Current inventory job" name="discovery_job" defaultValue={jobState}
                            options={{ '': 'All connections', queued: 'Queued', running: 'Running', overdue: 'Overdue' }}/>
                        {(groups.length > 0 || group) && <Select label="Ansible group" fieldClass="filter-field"
                            name="discovery_group" defaultValue={group}
                            options={Object.fromEntries([['', 'All groups'],
                                ...[...new Set([...groups, group].filter(Boolean))].map(name => [name, name])])}/>}
                        <Check label="Needs a credential reference" name="discovery_credentials" defaultChecked={credentialsNeeded}/>
                        <button class="button secondary">Search connections</button>
                        {(search || statusFilter) && <a href={link({})}>
                            {statusFilter ? 'Clear discovery filters' : 'Clear discovery search'}</a>}
                    </form>}
                    {group && rows.some(entry => entry.kind === 'vm' && entry.needs_credential && !entry.busy) &&
                        <a href={filteredListUrl('/settings/linux-hosts', {
                            host_group: group, host_credentials: '1',
                        }, '#saved-linux-hosts')}>Assign SSH credentials to group hosts</a>}
                    {importId && rows.some(entry => entry.kind === 'vm' && entry.needs_credential && !entry.busy) &&
                        <a href={filteredListUrl('/settings/linux-hosts', {
                            host_import: importId, host_credentials: '1',
                        }, '#saved-linux-hosts')}>Assign SSH credentials to imported hosts</a>}
                    {!importId && rows.length < total && <a href={withReturnPath(urls.targets, returnPath)}>View all connections</a>}
                    <a href={withReturnPath(urls.inventory_jobs, returnPath)}>View inventory jobs in Queue</a>
                </div>
            </header>
                {selection && renderConnection(selection, link({ connection: selected, discovery_q: selected }))}
            </>}
            columns={['Connection', 'Discovery and scan', 'Actions']}
            empty={empty}>
            {rows.map(entry => renderConnection(entry))}
        </Table>
        {!outOfRange && <Pager page={page} next={next} label="Discovery connection pages"
            parameter="discovery_page" anchor={anchor} clear={['connection']}/>}
    </>;
}

function isGettingStartedSnapshot(snapshot) {
    const isEntry = row => row?.job && typeof row.busy === 'boolean';
    return [snapshot.assets, snapshot.sources, snapshot.targets, snapshot.credential_managers, snapshot.checked_at].every(Number.isInteger)
        && typeof snapshot.first_scan_complete === 'boolean'
        && (snapshot.first_scan_candidate === null || (
            typeof snapshot.first_scan_candidate?.id === 'string'
            && typeof snapshot.first_scan_candidate.name === 'string'))
        && Array.isArray(snapshot.transports) && Array.isArray(snapshot.discovery)
        && typeof snapshot.discovery_q === 'string' && Number.isInteger(snapshot.discovery_page) && typeof snapshot.discovery_next === 'boolean'
        && typeof snapshot.discovery_result === 'string' && typeof snapshot.discovery_job === 'string' && typeof snapshot.discovery_busy === 'boolean'
        && typeof snapshot.discovery_credentials === 'boolean'
        && typeof snapshot.discovery_group === 'string' && Array.isArray(snapshot.discovery_groups)
        && Array.isArray(snapshot.missing_worker_tools)
        && ['onboarding-discover', 'onboarding-scan'].every(action => typeof snapshot.csrf?.[action] === 'string' && snapshot.csrf[action].length > 0)
        && snapshot.discovery.every(isEntry)
        && (snapshot.discovery_selection == null || isEntry(snapshot.discovery_selection));
}

function WorkerSetupCommand({ command, label }) {
    return <div class="actions">
        <code class="anywhere">{command}</code>
        <CopyCommand command={command} label={label}/>
    </div>;
}

function SetupWorkerCheck({ label, description, healthy, url, path, transport, returnToWorkers, selectedInstallation, inspectLabel, startupOpen, onStartupToggle, command, sqlite, children }) {
    const id = workerInstallationChecks[transport];
    const inspect = new URL(url, location.origin);
    inspect.searchParams.set('worker_from', path + '#' + id);

    return <li id={id} tabIndex={returnToWorkers ? -1 : undefined} aria-labelledby={id + '-label'}>
        <div><strong id={id + '-label'}>{label}</strong><p>{description}</p></div>
        <div class="actions">
            <span class={'status ' + (healthy ? 'passed' : 'awaiting_approval')} role="status" aria-label={label + ' heartbeat'}>
                {healthy ? 'Recent heartbeat' : 'No recent heartbeat'}
            </span>
            {returnToWorkers ? <a href={returnToWorkers}>Return to Workers in Queue</a>
                : <a href={inspect.pathname + inspect.search + inspect.hash}>{inspectLabel}</a>}
        </div>
        <details class="worker-startup" id={workerStartupSection(transport)} open={startupOpen}
            onToggle={event => onStartupToggle(transport, event.currentTarget.open)}>
            <summary>Start or recover the worker</summary>
            {selectedInstallation && <p>Run the command on the host for worker installation <code>{selectedInstallation}</code>. Reuse its existing state directory or volume to keep the assignment.</p>}
            {sqlite ? <>
                <p><strong>Compose quickstart</strong></p>
                <p>Run this in the installation directory to start the worker.</p>
                <WorkerSetupCommand command="docker compose -f patchrocket-compose.yaml up -d worker" label="Copy Compose start command"/>
                <p>If the worker still has no recent heartbeat, check its logs.</p>
                <WorkerSetupCommand command="docker compose -f patchrocket-compose.yaml logs --tail=50 worker" label="Copy Compose logs command"/>
                <p><strong>Compose from a source checkout</strong></p>
                <p>Run these from the checkout used to install PatchRocket.</p>
                <WorkerSetupCommand command="docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml up -d worker" label="Copy checkout worker start command"/>
                <WorkerSetupCommand command="docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml logs --tail=50 worker" label="Copy checkout worker logs command"/>
                <p>If you updated the checkout and initialization reports a command usage error, rebuild the checkout image and restart the services.</p>
                <WorkerSetupCommand command="docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml up --build --pull never -d" label="Copy checkout rebuild command"/>
            </> : <>
                <p><strong>Packaged PostgreSQL worker</strong></p>
                <p>Run on the Docker host. Use your container name if it differs from <code>patchrocket-worker</code>.</p>
                <WorkerSetupCommand command="docker start patchrocket-worker" label="Copy Docker start command"/>
                <WorkerSetupCommand command="docker logs --tail=50 patchrocket-worker" label="Copy Docker logs command"/>
            </>}
            <p><strong>Standalone worker</strong></p>
            <p>Run from the worker environment with access to this installation’s database and the systems it uses.</p>
            <WorkerSetupCommand command={command} label="Copy standalone worker command"/>
            {sqlite && <details>
                <summary>Start another SQLite worker</summary>
                <p>Use the same database and a different persistent identity file for each additional worker. Reuse its identity file when restarting it. After its first heartbeat, select the new installation in the connection settings.</p>
                <WorkerSetupCommand command={command + ' --identity-file var/worker-secondary-id'}
                    label="Copy additional SQLite worker command"/>
            </details>}
            {children}
        </details>
    </li>;
}

function SetupRepositoryAccess({ id, token, savedCheck, repairUrl, onChecked }) {
    const [result, setResult] = useState(null);
    const pending = useRef(null);
    useEffect(() => () => pending.current?.abort(), []);
    async function check() {
        const request = new AbortController();
        pending.current = request;
        let statusUrl = current?.resumeUrl;
        setResult({ pending: true, url: statusUrl });
        try {
            const response = await connectionCheck('/api/repositories/test', {
                resumeUrl: statusUrl, method: 'POST', csrf: token, body: { connection: id }, signal: request.signal,
            }, (_status, url) => {
                if (statusUrl !== url && !request.signal.aborted) setResult({ pending: true, url });
                statusUrl = url;
            });
            if (!request.signal.aborted) {
                setResult({ message: response.message, revision: response.revision, url: statusUrl });
            }
        } catch (error) {
            if (!request.signal.aborted) {
                setResult({ error: { message: error.message, code: error.code }, url: statusUrl ?? error.resumeUrl, resumeUrl: error.resumeUrl });
            }
        } finally {
            if (!request.signal.aborted) onChecked();
        }
    }
    const job = result?.url?.split('/').pop() ?? savedCheck?.id;
    const savedPending = ['queued', 'running'].includes(savedCheck?.status);
    const savedResult = result?.resumeUrl && job === savedCheck?.id && typeof savedCheck.passed === 'boolean';
    const current = savedResult ? null : result;
    const message = current ? current.message : savedCheck?.passed === true ? savedCheck.message : null;
    const failed = current ? current.error : savedCheck?.passed === false ? { message: savedCheck.message } : null;
    const waiting = current ? current.pending : savedPending;
    return <div class="actions">
        <button type="button" class="button secondary" onClick={check} disabled={waiting}>
            {current?.resumeUrl ? 'Resume repository access check' : 'Check saved repository access'}
        </button>
        {waiting && <small role="status">Waiting for the inventory worker…</small>}
        {message && <div role="status">
            <div><small>{message}</small></div>
            <RepositoryReadRevision revision={current ? current.revision : savedCheck?.revision}/>
        </div>}
        {failed && <small role="alert"><ConnectionEditorError error={failed}/></small>}
        {failed && repairUrl && <a href={repairUrl}>Edit repository settings</a>}
        {job && <a href={'/app/queue?check_id=' + encodeURIComponent(job) + '#connection-checks/' + encodeURIComponent(job)}>View check in Queue</a>}
    </div>;
}

function SetupClusterAccess({ id, token, savedCheck, repairUrl, pool }) {
    const pending = ['queued', 'running'].includes(savedCheck?.status);
    return <div class="actions">
        <Form action="cluster-test" path="/settings/kubernetes/worker/check"
            csrf={{ 'cluster-test': token }} fields={{ id, return_to_setup: '1' }}>
            <button type="submit" class="button secondary" disabled={pending}>Check saved Kubernetes access</button>
        </Form>
        {pending && <small role="status">{pool ? 'Kubernetes access check queued in ' + pool.name : 'Waiting for the inventory worker…'}</small>}
        {savedCheck?.message && <small role={savedCheck.passed ? 'status' : 'alert'}>{savedCheck.message}</small>}
        {savedCheck?.passed === false && <a href={repairUrl}>Edit Kubernetes settings</a>}
        {savedCheck?.id && <a href={'/app/queue?check_id=' + encodeURIComponent(savedCheck.id) + '#connection-checks/' + encodeURIComponent(savedCheck.id)}>View check in Queue</a>}
    </div>;
}

function SetupConnectionStep({ entry, workerReady, missingWorkerTools, mixedWorkerTools, workerUrl, returnPath, focusAnchor, repositoryToken, clusterToken, csrf, discoveryFilters, refreshChecklist }) {
    const jobFields = { ...discoveryFilters, id: entry.id };
    const rowAnchor = '#' + discoverySection + '/' + entry.id;
    const editor = entry.edit_url && (entry.kind === 'vm'
        ? filteredListUrl(entry.edit_url.split('?')[0], {
            edit: entry.id, setup: '1', discovery_group: discoveryFilters.discovery_group, discovery_import: discoveryFilters.discovery_import,
        }, '#linux-host-editor')
        : withReturnPath(entry.edit_url, returnPath));
    const registryEditor = entry.kind === 'registry' && withReturnPath(entry.edit_url,
        returnPath.split('#')[0] + '#' + gettingStartedChoicePrefix + 'registry');
    const clusterEditor = entry.kind === 'cluster' && withReturnPath(entry.edit_url,
        returnPath.split('#')[0] + '#' + gettingStartedChoicePrefix + 'cluster');
    const tools = { repository: ['git'], cluster: ['kubectl'], vm: ['ssh'], docker: ['docker'] }[entry.kind] ?? [];
    if (entry.can_scan && !entry.infrastructure_repository) tools.push('trivy');
    const assigned = entry.assigned_worker;
    const pool = entry.busy ? entry.pending_pool : (entry.can_scan || entry.kind === 'cluster') ? entry.scan_pool : null;
    const missing = tools.filter(tool => assigned?.tool === tool ? assigned.missing_tool : missingWorkerTools.includes(tool));
    const mixed = tools.filter(tool => assigned?.tool === tool ? assigned.mixed_tool : mixedWorkerTools.includes(tool));
    const workerSetupLink = assigned
        ? <a href={withReturnPath(workerUrl, returnPath)}>Inspect assigned worker</a>
        : <SectionAnchor href={'#' + workerStartupSection('jobs')} focusAnchor={focusAnchor}>Open worker setup</SectionAnchor>;
    let message;
    let action;
    if (entry.busy) {
        const scan = entry.job.operation === 'scan';
        message = scan ? 'A scan is queued or running.'
            : entry.kind === 'vm' ? 'Inventory collection is queued or running.' : 'Discovery is queued or running.';
        action = <>
            <p><a href={withReturnPath(inventoryJobUrl(entry.id), returnPath)}>
                View {scan ? 'scan' : 'discovery'} job in Queue
            </a></p>
            {!pool && !workerReady && <p role="status">{assigned ? 'The assigned worker has no recent heartbeat.' : 'No inventory worker has a recent heartbeat.'}{' '}
                {workerSetupLink}
            </p>}
        </>;
    } else if (entry.needs_credential) {
        message = entry.kind === 'vm'
            ? 'Set an SSH credential with a key and pinned host identity before collecting inventory.'
            : 'Configure a credential before checking this connection.';
        action = <a href={editor}>{entry.kind === 'vm' ? 'Configure SSH credential' : 'Configure connection credentials'}</a>;
    } else if (!workerReady && !pool) {
        message = assigned ? 'Start the assigned worker to continue.' : 'Start an inventory worker to continue.';
        action = workerSetupLink;
    } else if (entry.kind === 'cluster' && entry.discovery == null) {
        if (entry.access_check?.passed === true) {
            message = 'Kubernetes access verified. Run discovery to register the workloads.';
            action = <Form csrf={csrf} action="onboarding-discover" fields={jobFields}>
                <button class="button">Discover Kubernetes workloads</button>
            </Form>;
        } else if (entry.access_check?.passed === false) {
            message = 'Resolve the access check before discovery.';
        } else {
            message = 'Check that the inventory worker can list workloads in the selected namespaces.';
        }
    } else if (entry.guided_repository && entry.discovery == null) {
        if (entry.access_check?.passed === true) {
            message = 'Repository access verified. Run discovery to register the source.';
            action = <Form csrf={csrf} action="onboarding-discover" fields={jobFields}>
                <button class="button">Discover repository</button>
            </Form>;
        } else {
            message = 'Check that the inventory worker can read the saved repository.';
        }
    } else if (entry.discovery?.status === 'failed') {
        message = entry.discovery.result || (entry.kind === 'vm' ? 'Host inventory collection failed.' : 'Discovery failed.');
        action = <div class="actions">
            {entry.can_discover && <Form csrf={csrf} action="onboarding-discover" fields={jobFields}>
                <button class="button">{entry.kind === 'vm' ? 'Retry host inventory' : 'Retry discovery'}</button>
            </Form>}
            {editor && <a href={editor}>{entry.kind === 'vm' ? 'Review SSH host settings' : 'Review connection settings'}</a>}
            {entry.job.operation === 'discover' && <a href={withReturnPath(inventoryJobUrl(entry.id), returnPath)}>View discovery job in Queue</a>}
        </div>;
    } else if (entry.kind === 'repository' && entry.can_scan && entry.scan?.status !== 'failed') {
        message = entry.infrastructure_repository
            ? 'Discovery complete. Scan the committed infrastructure declarations.'
            : 'Discovery complete. Scan the repository for vulnerabilities.';
        action = <Form csrf={csrf} action="onboarding-scan" fields={jobFields}>
            <button class="button">{entry.infrastructure_repository ? 'Scan infrastructure declarations' : 'Scan repository'}</button>
        </Form>;
    } else if (entry.scan_blocker) {
        message = entry.scan_blocker;
        action = <a href={clusterEditor || editor}>{clusterEditor ? 'Configure registry hosts to scan' : 'Review connection settings'}</a>;
    } else if (entry.scan?.status === 'failed') {
        message = entry.scan.failure_reason || 'The scan failed. Open the job to review its result.';
        action = <div class="actions">
            {entry.scan.scanner_recovery === 'worker_tools' &&
                <a href={withReturnPath(workerUrl, returnPath)}>Inspect inventory worker tools</a>}
            {entry.scan.scanner_recovery === 'timeout' &&
                <a href={withReturnPath('/settings/connections#scanner', returnPath)}>Review Trivy timeout</a>}
            {entry.can_scan && <Form csrf={csrf} action="onboarding-scan" fields={jobFields}>
                <button class="button">{entry.infrastructure_repository ? 'Retry infrastructure scan' : 'Retry vulnerability scan'}</button>
            </Form>}
            {registryEditor && <a href={registryEditor}>Review registry image and credential</a>}
            {entry.job.operation === 'scan' && <a href={withReturnPath(inventoryJobUrl(entry.id), returnPath)}>View scan job in Queue</a>}
        </div>;
    } else if (entry.kind === 'cluster' && entry.scan?.status === 'complete') {
        message = entry.scan.result || 'Kubernetes image scan request complete.';
        action = <div class="actions">
            {entry.scan.asset_id && <a href={withReturnPath('/assets/' + entry.scan.asset_id + '#asset-vulnerabilities', returnPath)}>View cluster findings</a>}
            <a href={'/settings/audit?' + new URLSearchParams({ kind: 'on_demand_asset_scan', target: entry.id })}>View cluster image scan audit</a>
            <a href={withReturnPath(inventoryJobUrl(entry.id), returnPath)}>View cluster job in Queue</a>
            {entry.can_scan && <Form csrf={csrf} action="onboarding-scan" fields={jobFields}>
                <button class="button secondary">Retry Kubernetes image scans</button>
            </Form>}
        </div>;
    } else if (entry.kind === 'cluster' && entry.can_scan) {
        message = 'Workloads discovered. Queue scans for running images from the configured registries.';
        action = <Form csrf={csrf} action="onboarding-scan" fields={jobFields}>
            <button class="button">Queue Kubernetes image scans</button>
        </Form>;
    } else if (entry.kind === 'vm') {
        message = entry.can_scan
            ? 'Inventory collected. Scan installed packages for vulnerabilities.'
            : 'Collect the host inventory over SSH.';
        action = <Form csrf={csrf} action={entry.can_scan ? 'onboarding-scan' : 'onboarding-discover'} fields={jobFields}>
            <button class="button">{entry.can_scan ? 'Scan installed packages' : 'Collect host inventory'}</button>
        </Form>;
    } else if (entry.kind === 'registry') {
        message = 'Scan the saved image digest for vulnerabilities.';
        action = <Form csrf={csrf} action="onboarding-scan" fields={jobFields}>
            <button class="button">Scan registry image</button>
        </Form>;
    } else {
        message = entry.can_discover && entry.discovery?.status !== 'complete'
            ? 'Run discovery to see what the worker can reach.'
            : 'Review the discovered inventory to choose an asset to scan.';
        action = <SectionAnchor href={rowAnchor} focusAnchor={focusAnchor}>Open discovery controls</SectionAnchor>;
    }
    return <section class="panel" aria-labelledby="selected-setup-connection">
        <header><h2 id="selected-setup-connection">Set up {entry.name}</h2></header>
        <div class="settings-content">
            <p role="status">{message}</p>
            {pool && <p role="status">
                {entry.busy ? 'Worker pool' : entry.kind === 'cluster' ? 'Inventory pool' : 'Scan worker pool'} · <a href={'/settings/worker-pools#worker-pool-' + encodeURIComponent(pool.id)}>{pool.name}</a>
                {!pool.online && ' · No eligible worker online'}
            </p>}
            {!pool && missing.length > 0 && <p class="notice warning" role="status">
                Recent inventory workers could not find {missing.map((tool, index) => <span key={tool}>
                    {index > 0 && ', '}<code>{tool}</code>
                </span>)} on PATH. <a href={withReturnPath(workerUrl, returnPath)}>Inspect inventory workers</a>
            </p>}
            {!pool && mixed.length > 0 && <p class="notice warning" role="status">
                {assigned && mixed.includes(assigned.tool) ? 'Some processes on the assigned worker are missing' : 'Some inventory workers are missing'} {mixed.join(', ')} on PATH.{' '}
                <a href={withReturnPath(workerUrl, returnPath)}>Inspect inventory workers</a>
            </p>}
            {entry.image_scans && <p role="status">
                Image scans · {entry.image_scans.pending} in progress · {entry.image_scans.completed} completed · {entry.image_scans.failed} failed
                {entry.image_scans.unavailable > 0 && <> · {entry.image_scans.unavailable} without a result</>}
                {entry.scan?.job_id && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'on_demand_asset_scan', target: entry.scan.job_id, setup_return: returnPath,
                })}>View latest image scan request in Audit</a></>}
            </p>}
            {entry.image_scan_pools?.length > 0 && <ul aria-label="Kubernetes image scan worker pools">
                {entry.image_scan_pools.map(pool => <li key={pool.id}>
                    {pool.pending} {pool.pending === 1 ? 'image scan' : 'image scans'} pending ·{' '}
                    <a href={'/settings/worker-pools#worker-pool-' + encodeURIComponent(pool.id)}>{pool.name}</a>
                    {!pool.online && ' · No eligible worker online'}
                </li>)}
            </ul>}
            {entry.image_scans?.failures?.length > 0 && <ul aria-label="Failed Kubernetes image scans">
                {entry.image_scans.failures.map(scan => <li key={scan.job} class="anywhere">
                    <code>{scan.reference}</code> · {scan.reason}{' '}
                    <a href={filteredListUrl('/settings/audit', { kind: 'on_demand_asset_scan', target: scan.job, setup_return: returnPath })}
                        aria-label={'View image scan job ' + scan.job + ' in Audit'}>View job {scan.job} in Audit</a>
                    {' · '}<a href={filteredListUrl('/settings/audit', {
                        kind: 'on_demand_asset_scan', target: scan.reference, scan_cluster: entry.id, setup_return: returnPath,
                    })}>
                        View scan history for this image
                    </a>
                    {' · '}{scan.scanner_recovery === 'worker_tools'
                        ? <a href={withReturnPath(filteredListUrl('/app/queue', { worker_transport: 'jobs' }, '#workers'), returnPath)}>Inspect inventory worker tools</a>
                        : scan.scanner_recovery === 'timeout'
                            ? <a href={withReturnPath('/settings/connections#scanner', returnPath)}>Review Trivy timeout</a>
                            : <a href={'/settings/registry-images?' + new URLSearchParams({ host: scan.reference.split('/')[0] }) + '#registry-host-credentials'}
                        target="_blank" rel="noopener"
                        aria-label={'Manage registry credentials for image scan job ' + scan.job + ' (opens a new tab)'}>Manage registry credentials</a>}
                </li>)}
            </ul>}
            {action}
            {entry.kind === 'cluster' && entry.can_scan && <p class="form-hint">
                Private registry images need a managed pull credential.{' '}
                <a href="/settings/registry-images#registry-host-credentials" target="_blank" rel="noopener">Manage registry host credentials (opens a new tab)</a>
            </p>}
            {entry.kind === 'repository' && workerReady && !entry.needs_credential && repositoryToken &&
                <SetupRepositoryAccess key={entry.id} id={entry.id} token={repositoryToken} savedCheck={entry.access_check}
                    repairUrl={entry.guided_repository && entry.discovery == null
                        ? withReturnPath(entry.edit_url, returnPath.split('#')[0] + '#' + gettingStartedChoicePrefix + (entry.infrastructure_repository ? 'infrastructure' : 'source')) : null}
                    onChecked={refreshChecklist}/>}
            {entry.kind === 'cluster' && (workerReady || entry.scan_pool) && !entry.needs_credential && clusterToken &&
                <SetupClusterAccess id={entry.id} token={clusterToken} savedCheck={entry.access_check}
                    repairUrl={clusterEditor} pool={entry.scan_pool}/>}
        </div>
    </section>;
}

function SetupSample() {
    return <section class="panel" id={setupSampleSection} aria-labelledby="setup-sample-heading">
        <header><div>
            <h2 id="setup-sample-heading">Explore a sample remediation</h2>
            <p class="form-hint">Follow a recorded Composer update and see what PatchRocket checks before and after deployment.</p>
        </div></header>
        <div class="settings-content">
            <details>
                <summary>Try the sample</summary>
                <p class="form-hint">This offline walkthrough uses a synthetic finding and a recorded proposal. It adds no inventory or jobs to your instance.</p>
                <ol class="setup-checks">
                    <li><div><strong>Find and attribute the dependency</strong>
                        <p>The scan reports synthetic advisory <code>PP-DEMO-001</code> for <code>demo/slugger</code>. The Composer lockfile identifies the affected application.</p>
                    </div></li>
                    <li><div><strong>Check the proposed update</strong>
                        <p>Updating to <code>2.0.0</code> changes the slugger API. The application still calls <code>Slugger::slug</code>, so the compatibility check fails.</p>
                    </div><span class="status failed">Failed</span></li>
                    <li><div><strong>Apply the recorded proposal and repeat checks</strong>
                        <p>The proposal updates <code>src/Title.php</code> to use <code>Slugger::normalize</code>. The dependency rescan and the application checks pass.</p>
                    </div><span class="status passed">Passed</span></li>
                    <li><div><strong>Approve and deliver the tested artifact</strong>
                        <p>A reviewer approves the checked change. Delivery records the expected image digest for runtime verification.</p>
                    </div></li>
                    <li><div><strong>Observe the running artifact</strong>
                        <p>While the old digest is still running, verification stays pending. A healthy observation of the expected digest completes verification.</p>
                    </div><span class="status passed">Verified</span></li>
                </ol>
            </details>
        </div>
    </section>;
}

function GettingStarted({ data, csrf, notices }) {
    const { urls, workerSetupReturn } = data;
    const [activeSection, setActiveSection] = useState(setupInstallationSection);
    const [openWorkerSetups, setOpenWorkerSetups] = useState(() => workerSetupReturn ? [workerSetupReturn.transport] : []);
    const activeWorkerSetup = openWorkerSetups.at(-1);
    const [targetChoicesInitiallyOpen] = useState(() => data.targets === 0
        || /^#getting-started-connect-(?:vm|docker|registry|cluster)$/.test(location.hash));
    const updates = useResource(urls.status, {
        initialData: data, refreshInterval: 10000, validate: isGettingStartedSnapshot,
        preserveDraftOnRefresh: true, refreshOnReconnect: true,
    });
    const { assets, first_scan_complete: firstScanComplete, first_scan_candidate: scanCandidate, latest_scan: latestScan,
        sources, targets, transports, discovery, credential_managers: managers,
        discovery_selection: selectedEntry, resume_connection: resumeConnection, focus_connection: focusConnection,
        discovery_q: search, discovery_result: result, discovery_job: jobState, discovery_credentials: credentialsNeeded,
        discovery_group: group = '', discovery_groups: groups = [], discovery_import: importId = '',
        discovery_import_count: importCount,
        missing_worker_tools: missingWorkerTools = [],
        mixed_worker_tools: mixedWorkerTools = [],
        active_inventory_workers: activeInventoryWorkers = 0,
        different_worker_builds: differentWorkerBuilds = 0, unreported_worker_builds: unreportedWorkerBuilds = 0,
        discovery_page: page, discovery_next: next, checked_at: checkedAt, csrf: discoveryCsrf = csrf } = updates.data ?? data;
    const displayedScan = focusConnection ? focusConnection.scan_evidence : latestScan;
    const path = location.pathname + location.search;
    const returnPath = path + '#' + discoverySection;
    const discoveryParams = new URLSearchParams(location.search);
    const connection = discoveryParams.get('connection') ?? '';
    discoveryParams.delete('connection');
    const discoveryFilters = {
        ...(search && { discovery_q: search }), ...(result && { discovery_result: result }),
        ...(jobState && { discovery_job: jobState }), ...(credentialsNeeded && { discovery_credentials: '1' }),
        ...(group && { discovery_group: group }), ...(importId && { discovery_import: importId }), ...(page > 1 && { discovery_page: page }),
        ...(discoveryParams.has('from') && { from: discoveryParams.get('from') }),
    };
    const discoveryListUrl = filteredListUrl(location.pathname, discoveryFilters, '#' + discoverySection);
    const selected = /^(?:[a-f0-9]{32}|[a-f0-9]{64})$/.test(connection) ? connection : null;
    const connectLink = (url, kind) => ({
        id: gettingStartedChoicePrefix + kind,
        href: withReturnPath(url, path + '#' + gettingStartedChoicePrefix + kind),
    });
    const manageLink = (url, id) => ({ id, href: withReturnPath(url, path + '#' + id) });
    const inventoryWorker = transports.includes('jobs');
    const returnToWorkers = transport => workerSetupReturn?.transport === transport ? workerSetupReturn.url : null;
    function onStartupToggle(transport, open) {
        setOpenWorkerSetups(previous => {
            if (previous.includes(transport) === open) return previous;
            return open ? [...previous, transport] : previous.filter(queue => queue !== transport);
        });
    }

    function focusAnchor(hash) {
        if (!hash) {
            setActiveSection(setupInstallationSection);
            return;
        }
        const id = hash.slice(1);
        const transport = Object.keys(workerInstallationChecks).find(queue => id === workerInstallationChecks[queue] || id === workerStartupSection(queue));
        let section = id;
        let target = document.getElementById(id);
        let scrollTarget = target;
        if (transport) {
            section = setupInstallationSection;
            if (id === workerStartupSection(transport)) {
                setOpenWorkerSetups(previous => previous.at(-1) === transport ? previous : [...previous.filter(queue => queue !== transport), transport]);
                target = target?.querySelector('summary');
                scrollTarget = target;
            } else if (workerSetupReturn?.transport !== transport) {
                target = target?.querySelector('a');
            }
        } else if (id === setupInstallationHeading) {
            section = setupInstallationSection;
            target = document.getElementById(section);
            scrollTarget = target;
        } else if (id === setupSampleSection) {
            const walkthrough = target?.querySelector('details');
            if (walkthrough) walkthrough.open = true;
            target = walkthrough?.querySelector('summary');
        } else if (id === setupScanResultSection && displayedScan) {
            section = discoverySection;
        } else if (selected && (id === discoverySection || id === discoverySection + '/' + selected)) {
            section = discoverySection;
            target = focusConnection?.scan?.status === 'complete' && !focusConnection.busy && displayedScan
                ? document.getElementById(setupScanResultSection)
                : document.getElementById(discoverySection + '/' + selected) ?? document.getElementById(discoverySection);
            scrollTarget = target;
        } else if (id === setupTargetsDisclosure) {
            section = setupConnectionsSection;
            target = target?.querySelector('summary');
            scrollTarget = target?.closest('.setup-checks > li');
        } else if (setupConnectionLinks.includes(id) || id.startsWith(gettingStartedChoicePrefix)) {
            section = setupConnectionsSection;
            target = target ?? document.getElementById(section);
            const choices = target?.closest('details');
            if (choices) choices.open = true;
            scrollTarget = target?.closest('.setup-checks > li') ?? target;
        }
        if (!Object.hasOwn(setupSections, section)) return;
        setActiveSection(section);
        target?.focus({ preventScroll: true });
        scrollTarget?.scrollIntoView({ block: 'start' });
    }

    useEffect(() => {
        const focusSection = () => focusAnchor(location.hash);
        focusSection();
        window.addEventListener('hashchange', focusSection);
        return () => window.removeEventListener('hashchange', focusSection);
    }, [selected, workerSetupReturn?.transport]);

    const refresh = <>
        <button class="button secondary" type="button" aria-disabled={updates.pending}
            onClick={() => { if (!updates.pending) updates.reload(); }}>Refresh checklist</button>
        <small>{updates.pending ? 'Refreshing… Last checked ' : 'Last checked '}<UtcTime value={checkedAt}/></small>
    </>;
    const refreshWarning = updates.error && <p class="notice warning" role="alert">Refresh failed. Showing the last checklist update.{' '}
            <ConnectionEditorError error={{ message: updates.error, code: updates.errorCode }}/>
        </p>;
    const workerRefresh = <div class="worker-startup-refresh"><div class="actions">{refresh}</div>{refreshWarning}</div>;

    return <>
        {selected && <div class="actions">
            <a href={discoveryListUrl}>Back to discovery checklist</a>
        </div>}
        {focusConnection && (focusConnection.kind === 'cluster' || focusConnection.scan?.status !== 'complete') &&
            <SetupConnectionStep entry={focusConnection} workerReady={focusConnection.assigned_worker?.ready ?? inventoryWorker}
                missingWorkerTools={missingWorkerTools} mixedWorkerTools={mixedWorkerTools} workerUrl={focusConnection.inventory_worker
                    ? filteredListUrl('/app/queue', { worker_installation: focusConnection.inventory_worker }, '#workers')
                    : urls.inventory_workers}
                returnPath={path + '#' + discoverySection + '/' + focusConnection.id} focusAnchor={focusAnchor}
                repositoryToken={discoveryCsrf['repository-test']} clusterToken={discoveryCsrf['cluster-test']}
                csrf={discoveryCsrf} discoveryFilters={discoveryFilters} refreshChecklist={updates.reload}/>}
        {!firstScanComplete && !focusConnection && <section class="panel" aria-labelledby="first-inventory-title">
            <header><div>
                <h2 id="first-inventory-title">Run your first inventory scan</h2>
                <p class="form-hint">{sources + targets === 0
                    ? 'Start with committed application dependencies or discover the software running in your environment.'
                    : 'Review discovery for your connection, then scan a supported asset for vulnerabilities.'}</p>
            </div></header>
            <div class="settings-content actions">
                {resumeConnection && <a class="button secondary" href={resumeConnection.url}>
                    Resume setup for {resumeConnection.name}
                </a>}
                {scanCandidate && inventoryWorker && <Form csrf={discoveryCsrf} action="onboarding-scan" fields={{ id: scanCandidate.id }}>
                    <button class="button">Scan {scanCandidate.name}</button>
                </Form>}
                {sources + targets === 0 ? <>
                    <a class="button" href={connectLink(editUrl(urls.sources, 'edit', 'new'), 'source').href}>Start with a repository</a>
                    <a class="button secondary" {...connectLink(editUrl(urls.sources, 'edit', 'new'), 'infrastructure')}>Start with a GitOps or IaC repository</a>
                    {data.target_urls?.vm && <a class="button secondary" href={data.target_urls.vm + ansibleInventoryAnchor}>Start with Ansible inventory</a>}
                    <SectionAnchor class="button secondary" href={'#' + setupTargetsDisclosure}
                        focusAnchor={focusAnchor}>Start with infrastructure</SectionAnchor>
                </> : <SectionAnchor class={scanCandidate && inventoryWorker ? 'button secondary' : 'button'} href={'#' + discoverySection}
                    focusAnchor={focusAnchor}>{assets > 0 ? 'Review discovery and scan' : 'Review discovery'}</SectionAnchor>}
                {!inventoryWorker && <SectionAnchor href={'#' + workerStartupSection('jobs')}
                    focusAnchor={focusAnchor}>Start a worker before discovery</SectionAnchor>}
            </div>
        </section>}
        {displayedScan && <section class="panel" id={setupScanResultSection} tabIndex={-1} aria-labelledby="latest-inventory-scan">
            <header><h2 id="latest-inventory-scan">{focusConnection && (focusConnection.scan?.status !== 'complete' || focusConnection.busy)
                ? 'Last successful inventory scan' : 'Inventory scan complete'}</h2></header>
            <div class="settings-content actions">
                <a class="button" href={withReturnPath(displayedScan.url, path + '#' + setupScanResultSection)}>{displayedScan.infrastructure ? 'View infrastructure declarations for ' : 'View scan findings for '}{displayedScan.name}</a>
                {displayedScan.audit_url && <a href={displayedScan.audit_url + '&' + new URLSearchParams({
                    setup_return: path + '#' + setupScanResultSection,
                })}>View scan audit history</a>}
                <small>Last successful scan <UtcTime value={displayedScan.scanned_at}/></small>
            </div>
        </section>}
        <SetupSample/>
        <div class="actions">
            <a class="button secondary" href={urls.overview}>Open overview</a>
            {!activeWorkerSetup && refresh}
        </div>
        {!activeWorkerSetup && refreshWarning}
        <SectionNavigation label="Getting started sections" sections={setupSections} current={activeSection} focusAnchor={focusAnchor}/>
        <section class="panel" id={setupInstallationSection} tabIndex={-1} aria-labelledby={setupInstallationHeading}>
            <header><h2 id={setupInstallationHeading}>Installation checks</h2></header>
            <ul class="setup-checks">
                <li>
                    <div><strong>Database</strong><p>PatchRocket can read its settings and inventory.</p></div>
                    <span class="status passed">Reachable</span>
                </li>
                <SetupWorkerCheck label="Inventory worker" description={activeInventoryWorkers > 1
                    ? `${activeInventoryWorkers} workers are online. Give each worker access to the targets and tools its jobs use.`
                    : 'Processes inventory, scans and remediation.'}
                    healthy={inventoryWorker} url={urls.inventory_workers} path={path} transport="jobs" returnToWorkers={returnToWorkers('jobs')}
                    selectedInstallation={workerSetupReturn?.installation}
                    inspectLabel="Inspect inventory workers" startupOpen={openWorkerSetups.includes('jobs')} onStartupToggle={onStartupToggle}
                    command={data.worker_command} sqlite={data.database_backend === 'sqlite'}>
                    {activeWorkerSetup === 'jobs' && workerRefresh}
                </SetupWorkerCheck>
            </ul>
            {differentWorkerBuilds > 0 || unreportedWorkerBuilds > 0 ?
                <div class="settings-content notice warning" role="status" aria-label="Worker build check">
                    {differentWorkerBuilds > 0 && <p>{differentWorkerBuilds === 1
                        ? 'One recent inventory worker reports a different PatchRocket build from the dashboard.'
                        : `${differentWorkerBuilds} recent inventory workers report a different PatchRocket build from the dashboard.`}</p>}
                    {unreportedWorkerBuilds > 0 && <p>{unreportedWorkerBuilds === 1
                        ? 'One recent inventory worker has incomplete build information.'
                        : `${unreportedWorkerBuilds} recent inventory workers have incomplete build information.`}</p>}
                    <a href={withReturnPath(urls.queue, path + '#' + setupInstallationSection)}>Review inventory worker builds</a>
                    <details>
                        <summary>Finish a coordinated upgrade</summary>
                        <ol>
                            <li>Pause scheduled PatchRocket commands and let active runs finish.</li>
                            <li>Stop the old dashboard, workers, and any standalone MCP servers. Check the service status on each host.</li>
                            <li>Start the matching builds with their existing state. Run a read-only access check for each routed connection before resuming scheduled work.</li>
                        </ol>
                    </details>
                </div> : <div class="settings-content">
                    <a href={withReturnPath(urls.queue, returnPath)}>Inspect worker heartbeats in Queue</a>
                </div>}
        </section>
        <section class="panel" id={setupConnectionsSection} tabIndex={-1} aria-labelledby={setupConnectionsSection + '-heading'}>
            <header><h2 id={setupConnectionsSection + '-heading'}>Connections and inventory</h2></header>
            <ul class="setup-checks">
                <li>
                    <div><strong>Source repositories</strong><p>Choose a worker checkout or an HTTPS repository.</p></div>
                    <div class="actions">
                        {sources > 0 && <a {...manageLink(urls.sources, setupSourcesAnchor)}>Manage sources ({sources} saved)</a>}
                        <a {...connectLink(editUrl(urls.sources, 'edit', 'new'), 'source')}>
                            {sources ? 'Add source repository' : 'Connect a source repository'}</a>
                    </div>
                </li>
                <li>
                    <div><strong>Infrastructure targets</strong><p>Connect a target, import an Ansible fleet, or upload an offline Linux inventory snapshot.</p></div>
                    <div class="setup-target-actions">
                        {targets > 0 && <a {...manageLink(urls.targets + connectionsAnchor, setupTargetsAnchor)}>Manage targets ({targets} saved)</a>}
                        <details id={setupTargetsDisclosure} open={targetChoicesInitiallyOpen}>
                            <summary>Add an infrastructure target</summary>
                            <div class="actions" role="group" aria-label="Add an infrastructure target">
                                {Object.entries(data.target_urls ?? {}).map(([kind, url]) =>
                                    <a key={kind} {...connectLink(url, kind)}>{connectionKinds[kind]}</a>)}
                                {data.target_urls?.vm && <>
                                    <a href={data.target_urls.vm + ansibleInventoryAnchor}>Import Ansible inventory</a>
                                    <a href={data.target_urls.vm + '#offline-linux-inventory'}>Import an offline snapshot</a>
                                </>}
                            </div>
                        </details>
                    </div>
                </li>
                <li>
                    <div><strong>Secrets managers</strong><p>{managers ? `${managers} ${managers === 1 ? 'manager' : 'managers'} configured.`
                        : 'Configure a secrets manager if your connection uses a managed credential.'}</p></div>
                    <a href={withReturnPath(urls.secrets, returnPath)}>{managers ? 'Manage credential references' : 'Set up a secrets manager'}</a>
                </li>
                <li>
                    <div><strong>Asset inventory</strong><p>{assets ? `${assets} ${assets === 1 ? 'asset' : 'assets'} recorded.`
                        : 'Assets appear after inventory discovery runs.'}</p></div>
                    {assets > 0 && <a href={urls.inventory}>View inventory</a>}
                </li>
            </ul>
            <div class="settings-content actions">
                <a id={setupPolicyAnchor} href={withReturnPath(urls.policy + policiesAnchor, path + '#' + setupPolicyAnchor)}>Review approval and rollout</a>
            </div>
        </section>
        <DiscoveryChecklist rows={discovery} total={importCount ?? sources + targets} search={search} result={result} jobState={jobState}
            credentialsNeeded={credentialsNeeded} group={group} groups={groups} importId={importId} page={page} next={next} urls={urls} csrf={discoveryCsrf}
            notices={notices} returnPath={returnPath} queueReturn={data.queueReturn} inventoryWorker={inventoryWorker}
            selected={selected} selectedEntry={selectedEntry} focusAnchor={focusAnchor}/>
    </>;
}

function ProvisioningFilePicker({ url, repository, saved, savedRevision }) {
    const [file, setFile] = useState(saved ? { id: saved, name: saved, kind: 'terraform-file', revision: savedRevision } : null);
    return <>
        <InventoryPicker url={url} scope={'terraform-files/' + repository} name="provisioning_file"
            label="Terraform source file" selected={file} onSelect={setFile} optional items="Terraform files"
            searchPlaceholder="Repository-relative path"/>
        {file && <input type="hidden" name="provisioning_revision" value={file.revision ?? ''}/>}
        {file?.revision && <small class="anywhere">Selected scan revision <code>{file.revision}</code></small>}
    </>;
}

export function RepositoryLinks({ data, csrf, notices, returnPath }) {
    const link = data.repository_link;
    const query = new URLSearchParams(location.search);
    const from = query.get('return_finding') ?? '';
    const finding = /^[a-f0-9]{64}$/.test(from) ? from : '';
    const [relationship, setRelationship] = useState(link.relationship);
    const [asset, setAsset] = useState(link.asset);
    const [repository, setRepository] = useState(link.repository);
    const relationshipUrl = asset?.id === link.asset?.id && repository?.id === link.repository?.id
        && relationship === link.relationship ? link.view : null;
    const requestedFile = query.get('provisioning_file');
    const requestedRevision = query.get('provisioning_revision');
    const preselected = relationship === 'provisioning' && repository?.id === link.repository?.id
        && requestedFile && requestedFile.length <= 512 && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(requestedRevision ?? '');

    return <section class="panel" id={repositoryLinksAnchor.slice(1)} tabIndex={-1} aria-labelledby="repository-links-title">
        <header><h2 id="repository-links-title">Repository links</h2>
            {finding ? <a href={'/findings/' + finding + '#prepare-patch'}>Return to patch preparation</a>
                : link.return && <a href={link.return}>Return to related assets</a>}
        </header>
        {notices?.length > 0 && <div class="settings-content">{notices}</div>}
        {query.get('link_scan_changed') === '1' && <p class="notice warning" role="alert">
            The infrastructure scan changed. Choose the Terraform file from the latest scan and save again.
        </p>}
        <Form csrf={csrf} action="link" returnPath={link.return ?? returnPath}
            fields={{ ...data.connection_filters, ...(finding && { return_finding: finding }) }} class="settings-content settings-form">
            <Select label="Relationship" name="relationship" defaultValue={relationship}
                onChange={event => {
                    const next = event.currentTarget.value;
                    setRelationship(next);
                    if (asset && !link.asset_kinds[next].includes(asset.kind)) setAsset(null);
                    if (next === 'provisioning') setRepository(null);
                }} options={{ source: 'Associated source', 'built-from': 'Built from',
                    deployment: 'Deployment configuration', provisioning: 'Provisioning configuration' }}/>
            <small>{relationship === 'deployment' ? 'Link deployment configuration to an image, workload, or container.'
                : relationship === 'provisioning' ? 'Associate a discovered Linux host with the repository that provisions it.'
                : 'Link a source repository to an image.'}</small>
            <InventoryPicker key={relationship} url={data.repository_picker} scope={relationship} name="asset" label="Affected asset"
                selected={asset} onSelect={setAsset}/>
            <InventoryPicker key={relationship === 'provisioning' ? 'infra' : 'repository'} url={data.repository_picker}
                scope={relationship === 'provisioning' ? 'infrastructure-repository' : 'repository'} name="repository" label="Repository"
                selected={repository} onSelect={setRepository}/>
            {relationship === 'provisioning' && repository && <ProvisioningFilePicker key={(preselected ? requestedFile : asset?.id) + '/' + repository.id}
                url={data.repository_picker} repository={repository.id}
                saved={preselected ? requestedFile : relationshipUrl ? link.provisioning_file : null}
                savedRevision={preselected ? requestedRevision : relationshipUrl ? link.provisioning_revision : null}/>}
            <div class="actions"><button class="button" disabled={!asset || !repository}>Link repository</button>
                {relationshipUrl && <a href={relationshipUrl}>View recorded relationship</a>}
                {relationshipUrl && link.removable && <button class="button secondary" name="action" value="remove">Remove manual link</button>}
            </div>
        </Form>
        {data.repository_link_changes?.length > 0 && <section class="settings-content" aria-labelledby="repository-link-changes-title">
            <h3 id="repository-link-changes-title">Recent repository link changes</h3>
            <a href={'/settings/audit?' + new URLSearchParams({
                kind: 'repository_links', ...(asset?.id && { target: asset.id }),
            })}>{asset ? 'View link audit for affected asset' : 'View repository link audit'}</a>
            <ul>{data.repository_link_changes.map(record => <li key={record.id} class="anywhere">
                <UtcTime value={record.created_at}/> · {record.actor} {({
                    repository_link_created: 'added', repository_link_scope_changed: 'updated', repository_link_removed: 'removed',
                })[record.kind]}{' '}
                {repositoryLinkLabels[record.relationship] ?? record.relationship}
                {' between '}{record.asset_name ?? record.asset} and {record.repository_name ?? record.repository}.
                {record.provisioning_file && <> <code>{record.provisioning_file}</code></>}
            </li>)}</ul>
        </section>}
    </section>;
}

export function SettingsActionForm({ action, csrf, path, returnPath, fields, formRef, encType, pendingMessage, children, draftToken = action,
    apiPath = '/api/settings/secrets', destination, className = 'settings-form' }) {
    const [pending, setPending] = useState(false);
    const [feedback, setFeedback] = useState(null);
    const request = useRef(null);
    const alert = useRef(null);

    useEffect(() => () => request.current?.abort(), []);
    useEffect(() => {
        if (feedback?.error) alert.current?.focus();
    }, [feedback]);

    async function submit(event) {
        event.preventDefault();
        if (request.current) return;
        const body = new FormData(event.currentTarget);
        const controller = new AbortController();
        request.current = controller;
        setPending(true);
        setFeedback(null);
        try {
            const result = await connectionEditorApi(apiPath + '/' + action, {
                method: 'POST', body, signal: controller.signal, draftToken,
            });
            if (destination) {
                const expected = new URL(destination, location.origin);
                const redirect = typeof result.redirect === 'string' && new URL(result.redirect, location.origin);
                if (!redirect || redirect.origin !== location.origin || redirect.pathname !== expected.pathname || redirect.hash !== expected.hash) {
                    throw new Error('PatchRocket did not confirm the save. Refresh Settings before trying again.');
                }
                if (redirect.pathname === location.pathname && redirect.search === location.search) {
                    history.replaceState(history.state, '', redirect);
                    location.reload();
                } else {
                    location.replace(redirect);
                }
                return;
            }
            if (typeof result.message !== 'string' || !result.message) throw new Error('PatchRocket did not confirm the reference test.');
            setFeedback({ message: result.message });
        } catch (error) {
            if (!controller.signal.aborted) setFeedback({ error });
        }
        if (!controller.signal.aborted) {
            request.current = null;
            setPending(false);
        }
    }

    return <Form csrf={csrf} action={action} path={path} returnPath={returnPath} fields={fields} formRef={formRef} encType={encType} class={className} onSubmit={submit}>
        <fieldset class="settings-form settings-action-fields" disabled={pending}>{children}</fieldset>
        {pending && <p class="settings-action-progress" role="status">{pendingMessage}</p>}
        {feedback?.error && <p ref={alert} tabIndex={-1} class="notice" role="alert"><ConnectionEditorError error={feedback.error}/></p>}
        {feedback?.message && <p class="notice success" role="status">{feedback.message}</p>}
    </Form>;
}

const scanClock = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });

function useSettingsSectionFocus(anchors) {
    const [currentAnchor, setCurrentAnchor] = useState(() => location.hash);

    function focusAnchor(hash) {
        setCurrentAnchor(hash);
        if (!anchors.includes(hash)) return;
        const section = document.getElementById(hash.slice(1));
        section?.focus({ preventScroll: true });
        section?.scrollIntoView();
    }

    useEffect(() => {
        const focusSection = () => focusAnchor(location.hash);
        focusSection();
        window.addEventListener('hashchange', focusSection);
        return () => window.removeEventListener('hashchange', focusSection);
    }, [anchors]);

    return [focusAnchor, currentAnchor];
}

export function UtcTime({ value }) {
    const time = new Date(typeof value === 'number' ? value * 1000 : value);
    return Number.isNaN(time.getTime()) ? '—' : <time dateTime={time.toISOString()}>{scanClock.format(time)} UTC</time>;
}

const strategies = {
    composer: 'Composer', npm: 'npm', gomod: 'Go modules', 'docker-base': 'Docker base',
    'iac-image': 'Infrastructure image', 'standalone-binary': 'Standalone executable',
};
const policiesUrl = '/settings/policy';
const policiesAnchor = '#approval-policies';
const policyEditorAnchor = '#' + approvalPolicyEditorSection;
const policyResultPrefix = 'policy-result-';
const rolloutsAnchor = '#rollout-schedules';
const rolloutRowPrefix = 'rollout-schedule-';
const policySettingsAnchors = [policiesAnchor, policyEditorAnchor, rolloutsAnchor, '#fleet-policy'];

function ApprovalPolicies({ data, csrf, notices, focusAnchor, currentAnchor }) {
    const { policy_filters, policy_results, policy_return, policy_history = [], selected_repository: repository, rollout_change } = data;
    const { policy_q: search, policy_scope: scope, policy_page: page } = policy_filters;
    const filters = Object.fromEntries(Object.entries({ policy_q: search, policy_scope: scope, policy_page: page > 1 && page })
        .filter(([, value]) => value));
    const returnPath = policy_return?.url;
    const context = { from: returnPath, rollout_change };
    const selected = /^#policy-result-([a-f0-9]{64})$/.exec(currentAnchor)?.[1];
    const selectionAnchor = selected ? currentAnchor : policiesAnchor;
    const outsideResults = selected && !policy_results.rows.some(entry => entry.id === selected);
    const exactSearch = selected && search.toLowerCase() === selected && !scope && page === 1;
    const section = useRef(null);
    const missingResult = useRef(null);
    const sectionLinks = <div class="actions">
        {policy_return && <a href={returnPath}>{policy_return.label}</a>}
        {data.rollout_available !== false && <SectionAnchor href={rolloutsAnchor} focusAnchor={focusAnchor}>Docker rollout schedules</SectionAnchor>}
        {repository && <>
            <a href={filteredListUrl('/remediations', {
                repository: repository.id, status: 'awaiting_approval', sort: 'approval-wait',
            }, '#remediation-results')}>Pending approvals for this repository</a>
            <a href={filteredListUrl('/settings/audit', {
                kind: 'remediation_approved', target: repository.id,
            })}>Approval history for this repository</a>
            <a href={filteredListUrl('/settings/audit', { repository_scope: repository.id })}>Repository activity report</a>
        </>}
    </div>;

    useEffect(() => {
        const target = selected ? document.getElementById(currentAnchor.slice(1)) ?? missingResult.current
            : currentAnchor === policyEditorAnchor && !repository ? section.current : null;
        target?.focus({ preventScroll: true });
        target?.scrollIntoView();
    }, [currentAnchor, repository, selected]);

    return <section class="panel" id="approval-policies" ref={section} tabIndex={-1} aria-labelledby="approval-policies-title">
        <header><h2 id="approval-policies-title">Approval policies</h2>
            {!repository && sectionLinks}
        </header>
        {!repository && notices?.length > 0 && <div class="settings-content">{notices}</div>}
        {repository && <section class="settings-content" id={approvalPolicyEditorSection} tabIndex={-1} aria-labelledby="approval-policy-editor-title">
            <h3 class="anywhere" id="approval-policy-editor-title">{repository.custom ? 'Edit approval policy for ' : 'Configure approval policy for '}{repository.name}</h3>
            {sectionLinks}
            {notices}
            <SettingsActionForm csrf={csrf} action="policy" returnPath={returnPath} fields={{ repository: repository.id, policy_version: repository.version, rollout_change, ...filters }}
                apiPath={operationsApi} destination={policiesUrl + policyEditorAnchor} pendingMessage="Saving approval policy…">
                <fieldset><legend>Allowed strategies</legend>
                    {Object.entries(strategies).map(([value, label]) => <Check key={value} label={label} name="strategies[]" value={value}
                        defaultChecked={!repository.custom || Object.values(repository.strategies).includes(value)}/>)}
                    <div><Check label="Require independent verification" name="independent" defaultChecked={repository.independent}/></div>
                    {repository.infrastructure && <div>
                        <input type="hidden" name="require_plan_authorization" value="no"/>
                        <Check label="Require infrastructure apply authorization" name="require_plan_authorization"
                            value="yes" defaultChecked={repository.require_plan_authorization}/>
                        <small>Require authorization for pipeline plan checks and new apply reports.</small>
                    </div>}
                </fieldset>
                <div class="actions"><button class="button">Save policy</button>
                    <a href={filteredListUrl(policiesUrl, { ...filters, ...context }, '#' + policyResultPrefix + repository.id)}>Close editor</a>
                </div>
            </SettingsActionForm>
            <section aria-labelledby="approval-policy-history-title">
                <h4 id="approval-policy-history-title">Recent policy changes</h4>
                {policy_history.length ? <ul>
                    {policy_history.map(entry => <li key={entry.revision}>
                        <div><a href={filteredListUrl('/settings/audit', {
                            kind: 'remediation_approved', target: 'policy:' + repository.id + ':' + entry.revision,
                        })}>Approvals under revision {entry.revision}</a></div>
                        <strong class="anywhere">{entry.actor ?? 'Local CLI (actor unavailable)'}</strong>
                        {' · '}<UtcTime value={entry.saved_at}/>
                        <div>Allowed strategies {entry.strategies.map(value => strategies[value]).filter(Boolean).join(', ') || 'None'}</div>
                        <div>{entry.independent ? 'Independent verification required' : 'Independent verification optional'}</div>
                        {entry.require_plan_authorization != null && <div>{entry.require_plan_authorization
                            ? 'Infrastructure apply authorization required' : 'Infrastructure apply authorization optional'}</div>}
                    </li>)}
                </ul> : <p class="empty">No policy changes recorded.</p>}
                {policy_history.length > 0 && <a href={'/settings/audit?' + new URLSearchParams({
                    kind: 'approval_policy_saved', target: repository.id,
                })}>View repository audit history</a>}
            </section>
        </section>}
        <div class="settings-content">
            <form method="get" action={policiesUrl + selectionAnchor} class="actions settings-search-form">
                {returnPath && <input type="hidden" name="from" value={returnPath}/>}
                {rollout_change && <input type="hidden" name="rollout_change" value={rollout_change}/>}
                <label class="filter-field">Find a repository
                    <input type="search" name="policy_q" defaultValue={search} placeholder="Name or full ID"/>
                </label>
                <label class="filter-field">Policy type
                    <select name="policy_scope" value={scope}>
                        <option value="">All repositories</option>
                        <option value="custom">Custom policy</option>
                        <option value="default">Default policy</option>
                    </select>
                </label>
                <button class="button secondary">Filter repositories</button>
                {(search || scope) && <a href={filteredListUrl(policiesUrl, context, selectionAnchor)}>Clear filters</a>}
            </form>
        </div>
        {outsideResults && <div class="settings-content">
            <p class="notice warning" tabIndex={-1} ref={missingResult} role="status">
                {exactSearch ? 'The selected repository is unavailable.' : <>
                    The selected repository is outside these results.{' '}
                    <a href={filteredListUrl(policiesUrl, { ...context, policy_q: selected }, selectionAnchor)}>Find this repository</a>
                </>}
            </p>
        </div>}
        {policy_results.rows.length ? policy_results.rows.map(entry => <div class="asset-row" key={entry.id}>
            <span class="anywhere"><strong>{entry.name}</strong>
                <small><span class="mono" id={'policy-repository-' + entry.id} title={entry.id}>{entry.id.slice(0, 7)}</span> · {entry.custom
                    ? Object.values(entry.strategies).map(strategy => strategies[strategy] ?? strategy).join(', ') || 'All strategies held'
                    : 'Default policy'}
                    {entry.independent && ' · Independent verification required'}</small>
            </span>
            <a id={policyResultPrefix + entry.id} aria-current={entry.id === selected ? 'location' : undefined}
                href={filteredListUrl(policiesUrl, { ...filters, ...context, repository: entry.id }, policyEditorAnchor)}
                aria-describedby={'policy-repository-' + entry.id}
                aria-label={(entry.custom ? 'Edit' : 'Configure') + ' approval policy for ' + entry.name}>{entry.custom ? 'Edit policy' : 'Configure policy'}</a>
        </div>) : <p class="empty">{page > 1 ? 'No repositories on this page.'
            : search || scope ? 'No repositories match these filters.'
                : <>Discover a repository before configuring its policy. <a href="/app/repositories">Manage sources</a></>}</p>}
        {(page > 1 || policy_results.next) && <div class="settings-content">
            <Pager page={page} next={policy_results.next} label="Approval policy repository pages" parameter="policy_page"
                anchor={selectionAnchor} empty={policy_results.rows.length === 0}/>
        </div>}
    </section>;
}

function rolloutChangeLabel(change) {
    return [change.title, change.asset_name, remediationStrategy(change.strategy), change.id.slice(0, 8)].filter(Boolean).join(' · ');
}

function RolloutSchedules({ data, csrf, notices, focusAnchor, currentAnchor }) {
    const { staged, canaries, rollouts, policy_return, selected_repository: repository, rollout_draft: draft, rollout_change: selected } = data;
    const [scheduleId, setScheduleId] = useState('');
    const schedules = data.maintenance_schedules ?? [];
    const selectedSchedule = schedules.find(schedule => schedule.id === scheduleId);
    const { policy_q, policy_scope, policy_page } = data.policy_filters;
    const fields = Object.fromEntries(Object.entries({ repository: repository?.id, policy_q, policy_scope, policy_page: policy_page > 1 && policy_page })
        .filter(([, value]) => value));
    const returnPath = policy_return?.url;
    const now = Date.now() / 1000;
    const linkedSchedule = /^#rollout-schedule-([a-f0-9]{24})$/.exec(currentAnchor)?.[1];
    const missingSchedule = linkedSchedule && !rollouts.some(rollout => rollout.id === linkedSchedule);

    useEffect(() => {
        if (!linkedSchedule) return;
        const target = document.getElementById(rolloutRowPrefix + linkedSchedule) ?? document.getElementById('rollout-schedules');
        target?.focus({ preventScroll: true });
        target?.scrollIntoView();
    }, [linkedSchedule]);

    return <section class="panel" id="rollout-schedules" tabIndex={-1} aria-labelledby="rollout-schedules-title">
        <header><h2 id="rollout-schedules-title">Docker rollout schedules</h2>
            <div class="actions">
                <SectionAnchor href={policiesAnchor} focusAnchor={focusAnchor}>Approval policies</SectionAnchor>
                <a href={maintenanceSchedulesUrl}>Maintenance schedules</a>
                <a href="/settings/audit?kind=rollout_schedule">Docker schedule audit</a>
                {policy_return && <a href={returnPath}>{policy_return.label}</a>}
            </div>
        </header>
        {data.rollout_scheduler && <div class="settings-content">
            <small>Last scheduler run {data.rollout_scheduler.status} · <UtcTime value={data.rollout_scheduler.finished_at ?? data.rollout_scheduler.started_at}/></small>
            {data.rollout_scheduler.note && <p class="notice warning">{data.rollout_scheduler.note}</p>}
        </div>}
        {missingSchedule && <p class="notice warning" role="status">The linked rollout schedule is unavailable.</p>}
        {(notices?.length > 0 || staged.length > 0) &&
            <div class="settings-content">
                {notices}
                {staged.length > 0 && <SettingsActionForm csrf={csrf} action="rollout" fields={fields} returnPath={returnPath}
                    apiPath={operationsApi} destination={policiesUrl + rolloutsAnchor} pendingMessage="Scheduling rollout…">
                    <Select label="Staged change" name="change" required defaultValue={staged.some(row => row.id === selected) ? selected : ''}
                        options={{ '': 'Select a staged change', ...Object.fromEntries(staged.map(row => [row.id, rolloutChangeLabel(row)])) }}/>
                    <Select label="Canary" name="canary" defaultValue={draft?.canary ?? ''}
                        options={{ '': 'None', ...Object.fromEntries(canaries.map(row => [row.id,
                            rolloutChangeLabel(row) + (row.status === 'deployed' ? ' · Runtime verified' : ' · Scheduled')])) }}/>
                    {data.rollout_placement?.targets.length > 0 && <Select label="Docker host" name="docker_connection"
                        options={{ '': 'Dashboard Docker context', ...Object.fromEntries(data.rollout_placement.targets.map(host =>
                            [host.id, host.name + ' · ' + host.context])) }}/>}
                    <Input label="Previous Docker container" name="previous" required defaultValue={draft?.previous} placeholder="Name or ID"/>
                    <Input label="Replacement Docker container" name="replacement" required defaultValue={draft?.replacement} placeholder="Name or ID"/>
                    {schedules.length > 0 && <label>Saved maintenance schedule<select name="window_template" value={scheduleId}
                        onChange={event => setScheduleId(event.currentTarget.value)}>
                        <option value="">Use an earliest time</option>
                        {schedules.map(schedule => <option key={schedule.id} value={schedule.id}>{schedule.name}</option>)}
                    </select></label>}
                    {selectedSchedule ? <>
                        <input type="hidden" name="schedule_revision" value={selectedSchedule.revision}/>
                        <MaintenanceWindow schedule={selectedSchedule.window} occurrence={selectedSchedule.occurrence}/>
                    </> : <Input label="Earliest time with UTC offset" name="not_before" required defaultValue={draft?.not_before} placeholder="2026-12-01T09:30:00+01:00"/>}
                    <div><button class="button">Schedule rollout</button></div>
                </SettingsActionForm>}
            </div>}
        {data.rollout_placement?.checks.map(check => <div key={check.job} class="asset-row">
            <span>
                <span role="status">{check.error ?? 'Waiting for the Docker worker to check the container pair.'}</span>{' '}
                <a href={'/app/queue?worker_installation=' + encodeURIComponent(check.worker) + '#workers'}>Inspect assigned worker</a>{' · '}
                <a href={policiesUrl + '?rollout_change=' + encodeURIComponent(check.change) + rolloutsAnchor}>Refresh rollout status</a>
            </span>
            {check.pending && <Form csrf={csrf} action="rollout-cancel" returnPath={returnPath} fields={{ change: check.change, ...fields }}>
                <button class="button secondary">Cancel target check</button>
            </Form>}
        </div>)}
        {staged.length === 0 && <p class="empty">No staged Docker changes are available to schedule.</p>}
        {rollouts.map(rollout => {
            const name = rollout.title ?? rollout.id;
            const rowId = rolloutRowPrefix + rollout.id;
            const rowPath = location.pathname + location.search + '#' + rowId;
            const claimed = rollout.status === 'scheduled' && Number(rollout.lease_until) !== 0;
            const waitingForCanary = rollout.status === 'scheduled' && rollout.canary_status !== 'deployed';
            const state = claimed ? (rollout.lease_until > now ? 'Claimed by scheduler' : 'Awaiting scheduler retry') : capitalize(rollout.status);
            return <div class="asset-row" key={rollout.id} id={rowId} tabIndex={-1}
                aria-current={rollout.id === linkedSchedule ? 'location' : undefined}>
                <span class="anywhere">
                    <a href={withReturnPath('/remediations/' + encodeURIComponent(rollout.id) + '#execution-timeline', rowPath)}
                        aria-current={!linkedSchedule && rollout.id === selected ? 'true' : undefined}>{name}</a>
                    <small>{state}{!rollout.window && <> · Earliest <UtcTime value={Number(rollout.not_before)}/></>}</small>
                    <MaintenanceWindow schedule={rollout.window} occurrence={rollout.window_occurrence} dispatched={rollout.status !== 'scheduled'}/>
                    {(rollout.service || rollout.context) && <small>{[rollout.service, rollout.context].filter(Boolean).join(' · ')}</small>}
                    {rollout.docker_daemon_id && <small>Docker daemon <code>{rollout.docker_daemon_id}</code></small>}
                    {rollout.worker_installation && <small><a href={'/app/queue?worker_installation='
                        + encodeURIComponent(rollout.worker_installation) + '#workers'}>Inspect assigned worker</a></small>}
                    {rollout.canary && <small>Canary <a href={withReturnPath('/remediations/' + encodeURIComponent(rollout.canary) + '#execution-timeline', rowPath)}>
                        {rollout.canary_title ?? rollout.canary}</a>
                        {waitingForCanary && (['failed', 'canceled'].includes(rollout.canary_schedule_status)
                            ? ' · Canary schedule ' + rollout.canary_schedule_status : ' · Waiting for runtime verification')}</small>}
                    {rollout.status === 'scheduled' && rollout.retry_at && <small>Retry after <UtcTime value={rollout.retry_at}/></small>}
                    {rollout.last_error && <small>{rollout.last_error}</small>}
                    <small><a href={filteredListUrl('/settings/audit', { kind: 'rollout_schedule', target: rollout.id })}>View schedule history</a></small>
                </span>
                {rollout.can_cancel && <Form csrf={csrf} action="rollout-cancel" returnPath={returnPath} fields={{ change: rollout.id, ...fields }}>
                    <button class="button secondary" aria-label={'Cancel rollout for ' + name}>
                        {rollout.status === 'failed' ? 'Cancel failed schedule' : 'Cancel rollout'}
                    </button>
                </Form>}
            </div>;
        })}
        {rollouts.length === 0 && <p class="empty">No rollouts scheduled.</p>}
    </section>;
}

function Policy({ data, csrf, notices }) {
    const [entryAnchor] = useState(() => location.hash);
    const [focusAnchor, currentAnchor] = useSettingsSectionFocus(policySettingsAnchors);
    return <>
        <ApprovalPolicies data={data} csrf={csrf} notices={[policiesAnchor, policyEditorAnchor].includes(entryAnchor) ? notices : null}
            focusAnchor={focusAnchor} currentAnchor={currentAnchor}/>
        <Campaigns settings/>
        {data.rollout_available !== false && <RolloutSchedules data={data} csrf={csrf} notices={entryAnchor === rolloutsAnchor ? notices : null}
            focusAnchor={focusAnchor} currentAnchor={currentAnchor}/>}
    </>;
}

function AuditTarget({ event }) {
    if (event.inventory_host && /^[a-f0-9]{32}$/i.test(event.target)) {
        return <a href={'/settings/linux-hosts#linux-host-' + event.target}>{event.inventory_host} · View Linux host</a>;
    }
    if (event.zip_host && /^[a-f0-9]{32}$/i.test(event.target)) {
        return <a href={'/settings/linux-hosts?edit=' + encodeURIComponent(event.target) + '#archive-review'}>{event.zip_host} · Review ZIP releases</a>;
    }
    if (event.argo_application) {
        return <a href={'/assets/' + encodeURIComponent(event.target) + '#gitops'}>{event.argo_application}</a>;
    }
    if (event.infrastructure_plan_review) {
        return <a href={'/assets/' + encodeURIComponent(event.target) + '#infrastructure-declarations'}>{event.target}</a>;
    }
    if (event.dnf_batch) {
        return <a href={'/settings/linux-hosts?dnf_batch=' + encodeURIComponent(event.dnf_batch)}>{event.target}</a>;
    }
    if (event.linux_package_batch) {
        return <a href={'/settings/linux-hosts?batch=' + encodeURIComponent(event.linux_package_batch)}>{event.target}</a>;
    }
    if (event.repository_link) {
        const { asset, repository, relationship } = event.repository_link;
        const assetUrl = id => '/assets/' + encodeURIComponent(id) + '#related-assets';
        return <><a href={assetUrl(asset)}>{asset}</a> · {repositoryLinkLabels[relationship] ?? relationship} · <a href={assetUrl(repository)}>{repository}</a>
            {event.repository_link.provisioning_file && <> · <code>{event.repository_link.provisioning_file}</code></>}
            {event.repository_link.provisioning_revision && <> · <code>{event.repository_link.provisioning_revision}</code></>}</>;
    }
    if (event.scan_asset) {
        return <a href={'/assets/' + encodeURIComponent(event.target)}>{event.target}</a>;
    }
    if (event.cleanup_artifact) {
        return <a href={'/settings/registry-cleanup?request=' + encodeURIComponent(event.target) + '#cleanup-request'}>
            {event.cleanup_artifact}
        </a>;
    }
    if (event.package != null) {
        return event.vm_asset ? <a href={'/assets/' + encodeURIComponent(event.vm_asset) + '/package-updates?attempt='
            + encodeURIComponent(event.target) + '#recorded-package-events'}>{event.package || event.target}</a> : event.target;
    }
    if (event.change) {
        const anchor = event.kubernetes_rollout || event.docker_rollout_schedule || event.remediation_approval || event.publication_event || event.release_tracking_event || event.argo_kustomize_render || event.argo_helm_render
            ? '#execution-event-' + encodeURIComponent(event.id) : '';
        return <a href={'/remediations/' + encodeURIComponent(event.change) + anchor}>{event.target}</a>;
    }
    if (event.repository) {
        return <a href={filteredListUrl(policiesUrl, { repository: event.repository }, policyEditorAnchor)}>
            {event.repository_name ?? event.target}
        </a>;
    }
    return event.target;
}

function InfrastructureHandoff({ event }) {
    const { kind, revision, pipeline_target: target } = event.infrastructure_handoff;
    const command = target
        ? ['check-plan-authorization', event.target, revision, 'PLAN_JSON', 'SAVED_PLAN', target]
        : ['check-plan-review', event.target, revision, 'PLAN_JSON'];
    const historyUrl = '/settings/audit?' + new URLSearchParams({ kind, target: event.target });
    return <details>
        <summary>Pipeline handoff</summary>
        <p>Audit receipt <code>{event.id}</code></p>
        {!event.authorization_revocation && <>
            <p>Use the files your pipeline generated at the recorded commit.</p>
            <p class="anywhere"><code>patchrocket inventory {command.join(' ')}</code></p>
        </>}
        <a href={historyUrl}>View repository {target ? 'authorizations' : 'plan reviews'}</a>
    </details>;
}

function AuditHistory({ data, csrf }) {
    const [kind, setKind] = useState(data.kind);
    const [zipOutcome, setZipOutcome] = useState(data.zip_outcome ?? '');
    const [scanOutcome, setScanOutcome] = useState(data.scan_outcome ?? '');
    const [filtersEdited, setFiltersEdited] = useState(false);
    const [exportPending, setExportPending] = useState(false);
    const [exportError, setExportError] = useState('');
    const navigation = new URLSearchParams(location.search);
    const origin = navigation.get('setup_return');
    const scanResultReturn = /^\/settings\/getting-started(?:\?[^#]*)?#getting-started-scan-result$/.test(origin ?? '');
    const connectionReturn = /^\/settings\/getting-started\?[^#]*#getting-started-discovery\/(?:[a-f0-9]{32}|[a-f0-9]{64})$/.test(origin ?? '');
    const assetReturn = navigation.get('asset_return');
    const linuxHostsReturn = navigation.get('linux_hosts_return') ?? '';
    const validLinuxHostsReturn = linuxHostsReturn.length <= 4096
        && /^\/settings\/linux-hosts\?[^#\s]*#saved-linux-hosts$/.test(linuxHostsReturn);
    const returnLink = data.review_only ? null : scanResultReturn || connectionReturn
        ? { name: 'setup_return', href: origin, label: scanResultReturn ? 'Getting started scan result' : 'Connection setup' }
        : validLinuxHostsReturn
            ? { name: 'linux_hosts_return', href: linuxHostsReturn, label: 'Linux host selection' }
            : /^\/assets\/[a-f0-9]{64}(?:\?[^#]*)?#asset-(?:details|vulnerabilities)$/.test(assetReturn ?? '')
                ? { name: 'asset_return', href: assetReturn, label: assetReturn.endsWith('#asset-details') ? 'Image details' : 'Image vulnerabilities' }
                : null;
    const queryForPage = page => new URLSearchParams({
        kind: data.kind, ...(data.from && { from: data.from }),
        ...(data.through && { through: data.through }), ...(data.actor_filter && { actor: data.actor_filter }),
        ...(data.target_filter && { target: data.target_filter }),
        ...(data.repository_scope && { repository_scope: data.repository_scope }),
        ...(data.patch_filter && { patch_sha256: data.patch_filter }),
        ...(data.provisioning_file_filter && { provisioning_file: data.provisioning_file_filter }),
        ...(data.zip_outcome && { zip_outcome: data.zip_outcome }),
        ...(data.scan_outcome && { scan_outcome: data.scan_outcome }),
        ...(data.scan_cluster && { scan_cluster: data.scan_cluster }),
        ...(data.scan_daemon && { scan_daemon: data.scan_daemon }),
        ...(data.argo_asset && { argo_asset: data.argo_asset }),
        ...(page > 1 && { page }),
    });
    const download = queryForPage(data.page);
    download.set('format', 'csv');
    const fullDownload = queryForPage(1);
    fullDownload.set('format', 'csv');
    fullDownload.set('scope', 'all');
    const auditPageUrl = (page, actor) => {
        const query = queryForPage(page);
        if (actor) query.set('actor', actor);
        if (returnLink) query.set(returnLink.name, returnLink.href);
        return '/settings/audit?' + query;
    };
    async function downloadAudit(event) {
        if (!followsLink(event)) return;
        event.preventDefault();
        if (exportPending) return;
        const url = event.currentTarget.href;
        setExportPending(true);
        setExportError('');
        try {
            const response = await fetch(url);
            if (response.status === 422) {
                setExportError(await response.text());
                return;
            }
            if (!response.ok || !response.headers.get('content-type')?.startsWith('text/csv')) {
                throw new Error('Audit download did not return CSV');
            }
            const objectUrl = URL.createObjectURL(await response.blob());
            const link = document.createElement('a');
            link.href = objectUrl;
            link.download = 'patchrocket-audit.csv';
            document.body.append(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
        } catch {
            setExportError('Could not download the audit CSV. Try again.');
        } finally {
            setExportPending(false);
        }
    }
    return <section class="panel">
        <header><h2>Operational events</h2></header>
        <div class="settings-content">
            {data.repository_audit_only && <p>Showing approvals{data.scoped_independent_verification ? ', direct scans, and independent verification' : ' and direct scans'} for the repositories in your audit grant.</p>}
            {returnLink && <p><a href={returnLink.href}>← {returnLink.label}</a></p>}
            <form method="get" action="/settings/audit" class="actions" onInput={() => setFiltersEdited(true)}>
                {returnLink && <input type="hidden" name={returnLink.name} value={returnLink.href}/>}
                <label>Event type <select name="kind" value={kind} onChange={event => setKind(event.currentTarget.value)}>
                    <option value="">All events</option>
                    {data.kinds.map(([kind, label]) => <option key={kind} value={kind}>{label}</option>)}
                </select></label>
                {!data.review_only && kind === 'ssh_archive_release' && <label>ZIP outcome<select name="zip_outcome" value={zipOutcome} onChange={event => setZipOutcome(event.currentTarget.value)}>
                    <option value="">All ZIP outcomes</option>
                    <option value="attention">Needs attention</option>
                    <option value="held">Activation held</option>
                    <option value="unconfirmed">Activation unconfirmed</option>
                    <option value="unverified">Runtime unverified</option>
                    <option value="failed">Staging failed</option>
                </select></label>}
                {!data.review_only && ['asset_scan_runs', 'on_demand_asset_scan', 'scheduled_asset_scan'].includes(kind) &&
                    <label>Scan outcome<select name="scan_outcome" value={scanOutcome} onChange={event => setScanOutcome(event.currentTarget.value)}>
                        <option value="">All outcomes</option>
                        <option value="failed">Failed</option>
                        <option value="complete">Completed</option>
                        <option value="queued">Queued</option>
                        <option value="superseded">Superseded</option>
                    </select></label>}
                <label>From (UTC)<input type="date" name="from" defaultValue={data.from}/></label>
                <label>Through (UTC)<input type="date" name="through" defaultValue={data.through}/></label>
                <label>Actor<input name="actor" defaultValue={data.actor_filter}/></label>
                <label>Repository asset ID<input name="repository_scope" maxLength={64} defaultValue={data.repository_scope}/></label>
                <label>Target<input name="target" defaultValue={data.target_filter}
                    placeholder={data.review_only ? 'Exact ID, Git revision, or SHA-256 digest' : kind === 'rollout' ? 'Exact ID, Git revision, or image'
                        : ['remediation_approved', 'independent_verification'].includes(kind) ? 'Attempt ID or artifact SHA-256'
                        : kind === 'kubernetes_rollout' ? 'Exact ID, Kubernetes UID, or image'
                        : kind === 'on_demand_asset_scan' ? 'Exact asset ID, job ID, or image' : 'Exact ID, account, or host'}/></label>
                {kind === 'independent_verification' && <label>Patch SHA-256
                    <input name="patch_sha256" defaultValue={data.patch_filter} maxLength={71}
                        placeholder="Optional, with an attempt ID in Target"/>
                </label>}
                {['argo_sync_observed', 'rollout'].includes(kind) && <label>Argo CD Application asset ID
                    <input name="argo_asset" defaultValue={data.argo_asset} maxLength={64}
                        aria-describedby={kind === 'rollout' ? 'audit-argo-release-scope' : undefined}/>
                </label>}
                {kind === 'rollout' && <p id="audit-argo-release-scope" class="muted">
                    To filter by Application, enter the full Git commit for the deployment pin, chart, or values in Target.
                </p>}
                {!data.review_only && kind === 'on_demand_asset_scan' && <label>Kubernetes connection ID
                    <input name="scan_cluster" defaultValue={data.scan_cluster} maxLength={64}/>
                </label>}
                {!data.review_only && ['asset_scan_runs', 'on_demand_asset_scan', 'scheduled_asset_scan'].includes(kind) &&
                    <label>Docker daemon ID<input name="scan_daemon" defaultValue={data.scan_daemon} maxLength={120}/></label>}
                {!data.review_only && (kind === 'repository_links' || (kind === data.kind && data.provisioning_file_filter)) &&
                    <label>Provisioning file<input name="provisioning_file" maxLength={512} defaultValue={data.provisioning_file_filter}
                        placeholder="Repository-relative path"/></label>}
                <button class="button secondary">Filter</button>
                {filtersEdited ? <small role="status">Apply your filter changes to update the CSV export.</small> : !data.filter_error && <>
                    <a href={'/settings/audit?' + fullDownload} onClick={downloadAudit} aria-disabled={exportPending}>Download filtered CSV</a>
                    {(data.page > 1 || data.has_next) && <a href={'/settings/audit?' + download} onClick={downloadAudit}
                        aria-disabled={exportPending}>Download page as CSV</a>}
                </>}
            </form>
            {exportError && <p role="alert" class="notice warning">{exportError}</p>}

            {data.filter_error ? <p role="alert" class="notice warning">{data.filter_error}</p> : data.events.length ? <ul>{data.events.map(event => <li key={event.id} class="anywhere">
                <strong>{event.event}</strong> · {event.outcome}{event.target && <> · <AuditTarget event={event}/></>}
                {event.argo_git_revisions?.map(revision => <span key={revision}> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'source_publication', target: revision,
                })} aria-label={'Find source publication for ' + revision}>
                    Find source publication for <code>{revision.slice(0, 12)}</code>
                </a>{(event.argo_application || event.review_argo_scope) && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'rollout', target: revision, argo_asset: event.target,
                })} aria-label={'Find verified releases for ' + revision}>Find verified releases for <code>{revision.slice(0, 12)}</code></a></>}</span>)}
                {event.approval_policy_revision != null && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'remediation_approved', target: event.id, repository_scope: data.repository_scope,
                })}>Approvals under revision {event.approval_policy_revision}</a></>}
                {event.review_verification && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'independent_verification', target: event.target,
                    patch_sha256: event.review_patch_sha256, repository_scope: data.repository_scope,
                })}>View independent verification</a></>}
                {event.review_zip_stage && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'ssh_archive_release', target: event.review_zip_stage,
                })}>View ZIP release history</a></>}
                {event.review_infrastructure_receipt && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'infrastructure_activity', target: event.review_infrastructure_receipt, repository_scope: data.repository_scope,
                })}>View infrastructure receipt history</a></>}
                {event.review_infrastructure_authorization && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'infrastructure_activity', target: event.review_infrastructure_authorization, repository_scope: data.repository_scope,
                })}>View review or authorization</a></>}
                {event.ansible_import && <a href={filteredListUrl('/settings/linux-hosts', { import: event.ansible_import }, ansibleInventoryAnchor)}>View import receipt</a>}
                {event.linux_group_credential_request && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'linux_group_assign_credential', target: event.linux_group_credential_request,
                })}>View group credential request</a></>}
                {event.linux_group_schedule_request && <> · <a href={filteredListUrl('/settings/audit', {
                    kind: 'linux_group_scan_schedule', target: event.linux_group_schedule_request,
                })}>View group scan schedule request</a></>}
                {event.linux_group_schedule_hosts?.length > 0 && <ul aria-label="Hosts with updated scan schedules">
                    {event.linux_group_schedule_hosts.map(host => <li key={host.connection}>
                        <a href={filteredListUrl('/settings/audit', {
                            kind: 'linux_scan_schedule_changed', target: host.connection,
                        })}>View scan schedule history for {host.name}</a>
                    </li>)}
                </ul>}
                {event.linux_group_credential_hosts?.length > 0 && <> · <a href={filteredListUrl('/settings/audit', {
                    target: event.id, format: 'csv',
                })}>Download credential request CSV</a></>}
                {event.linux_group_credential_hosts?.length > 0 && <ul aria-label="Hosts assigned an SSH credential">
                    {event.linux_group_credential_hosts.map(host => <li key={host.connection}>
                        <a href={filteredListUrl('/settings/audit', { kind: 'linux_host_configuration', target: host.connection })}>
                            View configuration history for {host.name}
                        </a>
                    </li>)}
                </ul>}
                {event.linux_group_jobs?.length > 0 && <> · <a href={filteredListUrl('/settings/audit', { target: event.id })}>
                    View {event.ansible_import ? 'import' : 'group'} {event.linux_group_scan ? 'package scan' : 'inventory'} request
                </a> · <a href={filteredListUrl('/settings/audit', { target: event.id, format: 'csv' })}>
                    Download {event.ansible_import ? 'import' : 'group'} {event.linux_group_scan ? 'package scan' : 'inventory'} CSV
                </a>{!event.linux_group_scan && event.target && <> · <a href={filteredListUrl('/settings/linux-hosts', {
                    [event.ansible_import ? 'host_import' : 'host_group']: event.target, host_inventory_failed: '1',
                }, '#saved-linux-hosts')}>Current inventory failures in {event.ansible_import ? 'import' : 'group'}</a></>}
                <ul aria-label={event.linux_group_scan ? 'Host package scan jobs' : 'Host inventory jobs'}>
                    {event.linux_group_jobs.map(job => <li key={job.job}>
                        <a href={'/settings/audit?' + new URLSearchParams({ kind: event.linux_group_scan ? 'on_demand_asset_scan' : 'linux_inventory_collection', target: job.job })}>
                            View {event.linux_group_scan ? 'package scan' : 'inventory'} history for {job.name}
                        </a>
                    </li>)}
                </ul></>}
                {event.infrastructure_handoff && <InfrastructureHandoff event={event}/>}
                {event.infrastructure_apply_ref && <> · <a href={'/settings/audit?' + new URLSearchParams({
                    kind: 'infrastructure_plan_apply', target: event.infrastructure_apply_ref,
                })}>View apply report</a></>}
                {event.infrastructure_started_report && <> · <a href={'/settings/audit?' + new URLSearchParams({
                    kind: 'infrastructure_plan_apply', target: event.infrastructure_started_report,
                })}>Find apply report</a></>}
                {event.infrastructure_start_ref && <> · <a href={'/settings/audit?' + new URLSearchParams({
                    kind: 'infrastructure_plan_apply_started', target: event.infrastructure_start_ref,
                })}>View apply start</a></>}
                {event.infrastructure_rollback_of && <> · <a href={'/settings/audit?' + new URLSearchParams({
                    kind: 'infrastructure_plan_apply', target: event.infrastructure_rollback_of,
                })}>View original apply</a></>}
                {event.revoked_authorization && <> · <a href={'/settings/audit?' + new URLSearchParams({
                    kind: 'infrastructure_plan_authorization', target: event.revoked_authorization,
                })}>View revoked authorization</a></>}
                {event.authorization_revocation && <> · <a href={'/settings/audit?' + new URLSearchParams({
                    kind: 'infrastructure_plan_revoked', target: event.authorization_revocation,
                })}>View revocation</a></>}
                {event.infrastructure_plan_review && !event.infrastructure_apply_ref && !event.revoked_authorization && !event.infrastructure_started_report && (event.infrastructure_review_ref
                    ? <> · <a href={'/settings/audit?' + new URLSearchParams({
                        kind: event.infrastructure_authorization ? 'infrastructure_plan_authorization' : 'infrastructure_plan_review',
                        target: event.infrastructure_review_ref,
                    })}>{event.infrastructure_authorization ? 'View authorization' : 'View recorded review'}</a> · <a href={'/settings/audit?' + new URLSearchParams({
                        kind: 'infrastructure_docker_observation', target: event.id,
                    })}>View Docker observations</a></>
                    : <> · <a href={'/settings/audit?' + new URLSearchParams({
                        kind: 'infrastructure_plan_apply', target: event.id,
                    })}>View applies for this review</a></>)}
                {event.can_revoke_plan && csrf['plan-revoke'] && <details>
                    <summary>Revoke authorization</summary>
                    <form method="post" action="/settings/audit/revoke-plan-authorization">
                        <input type="hidden" name="_token" value={csrf['plan-revoke']}/>
                        <input type="hidden" name="authorization" value={event.id}/>
                        <p>This blocks existing authorizations for the same repository, commit, files, and target.</p>
                        <button class="button secondary">Revoke matching authorizations</button>
                    </form>
                </details>}
                {event.job != null && <> · {event.job_queue ? <a href={event.job_queue}>Job {event.job} in Queue</a> : 'Job ' + event.job}</>}
                {event.retry_of != null && <> · <a href={filteredListUrl('/settings/audit', { kind: 'asset_scan_runs', target: event.retry_of })}>
                    View original scan attempt
                </a></>}
                {event.cluster_job != null && <> · <a href={'/settings/audit?' + new URLSearchParams({ kind: 'on_demand_asset_scan', target: event.cluster_job })}>Cluster job {event.cluster_job}</a></>}
                {event.cluster_setup_url && <> · <a href={event.cluster_setup_url}>Open cluster setup</a></>}
                {data.review_only && <> · Event <code>{event.id}</code>{event.request_id && <> · Request <code>{event.request_id}</code></>}</>}
                <br/>{event.created_at == null ? 'Time unknown' : <UtcTime value={event.created_at}/>} · {' '}
                {event.actor && event.actor !== data.actor_filter ? <a href={auditPageUrl(1, event.actor)}
                    aria-label={'Filter audit by actor ' + event.actor}>{event.actor}</a> : event.actor}
            </li>)}</ul> : <p class="empty">No matching audit events.</p>}
            {(data.page > 1 || data.has_next) && <nav aria-label="Audit history pages" class="actions">
                {data.page > 1 && <a href={auditPageUrl(data.page - 1)}>Newer events</a>}
                <span>Page {data.page}</span>
                {data.has_next && <a href={auditPageUrl(data.page + 1)}>Older events</a>}
            </nav>}
        </div>
    </section>;
}

function Monitoring({ data, csrf }) {
    const [token, setToken] = useState('');

    function generateToken() {
        const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
        setToken(Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join(''));
    }

    return <section class="panel" aria-labelledby="monitoring-heading">
        <header><div><h2 id="monitoring-heading">Prometheus scrape access</h2>
            <p><code>{data.endpoint}</code> · {data.enabled ? 'Enabled' : 'Disabled'}</p>
        </div><div class="actions">
            {data.grafana_url && <a href={data.grafana_url}>Download Grafana dashboard</a>}
            {data.grafana_provisioning_url && <a href={data.grafana_provisioning_url}>Download Grafana provisioning bundle</a>}
            <a href="/settings/audit?kind=monitoring_access_changed">Access history</a>
        </div></header>
        <form class="settings-content settings-form" method="post" action="/settings/monitoring">
            <input type="hidden" name="_token" value={csrf.monitoring}/>
            <label>Scrape bearer token<input name="token" type="password" autoComplete="new-password" minLength={32}
                maxLength={128} required value={token} onInput={event => setToken(event.currentTarget.value)}/>
                <small>Generate a token or enter one with 32 to 128 URL-safe characters. Copy it before saving and use it in your scraper’s Authorization header.</small>
            </label>
            <div class="actions">
                <button type="button" class="button secondary" onClick={generateToken}>Generate token</button>
                {/^[A-Za-z0-9_-]{32,128}$/.test(token) &&
                    <CopyValue value={token} label="Copy token" subject="Token"/>}
            </div>
            {data.invalid && <p class="notice warning" role="alert">Use 32 to 128 URL-safe characters.</p>}
            <button class="button" name="action" value="save">{data.enabled ? 'Replace scrape token' : 'Enable scrape access'}</button>
        </form>
        {data.enabled && <form class="settings-content actions" method="post" action="/settings/monitoring">
            <input type="hidden" name="_token" value={csrf.monitoring}/>
            <button class="button secondary" name="action" value="revoke">Revoke scrape access</button>
        </form>}
    </section>;
}

function WorkerPools({ data, csrf }) {
    const path = '/settings/worker-pools';
    const pools = Object.entries(data.pools).sort(([, left], [, right]) => left.name.localeCompare(right.name));
    const labels = new Map(data.workers.map(worker => [worker.id, worker.host]));
    const outcomes = {
        saved: 'Worker pool settings saved.',
        canceled: 'Queued request canceled.',
        name: 'Enter a pool name of up to 80 bytes.',
        duplicate: 'That worker pool name is already in use.',
        pool: 'This worker pool has been removed.',
        worker: 'This installation has no recent worker record. Start it and try again.',
        assigned: 'Remove this installation from its current pool before enrolling it here.',
        members: 'Remove the worker installations before deleting this pool.',
        busy: 'Wait for the pool’s queued or running work before changing this setting.',
        'check-unavailable': 'This request has already started or is no longer queued.',
        invalid: 'Choose a supported worker pool action.',
    };
    const poolFields = id => <>
        <input type="hidden" name="_token" value={csrf.worker_pools}/>
        {id && <input type="hidden" name="pool" value={id}/>}
    </>;
    const workerLabel = id => (labels.get(id) ?? 'Worker') + ' (' + id.slice(0, 8) + ')';
    const workerLink = id => <a href={'/app/queue?worker_installation=' + encodeURIComponent(id) + '#workers'}>
        {workerLabel(id)}
    </a>;
    return <>
        <section class="panel" aria-labelledby="create-worker-pool">
            <header><h2 id="create-worker-pool">Create a worker pool</h2>
                <div class="actions">
                    <a href={path}>Refresh pool status</a>
                    <a href="/settings/audit?kind=worker_pool_changed">Worker pool audit</a>
                </div>
            </header>
            <form method="post" action={path} class="settings-content settings-form">
                {poolFields()}
                <label>Pool name<input name="name" required maxLength={80}/></label>
                {outcomes[data.result] && <p class={'notice' + (['saved', 'canceled'].includes(data.result) ? '' : ' warning')}
                    role={['saved', 'canceled'].includes(data.result) ? 'status' : 'alert'}>{outcomes[data.result]}</p>}
                <button class="button" name="action" value="create">Create pool</button>
            </form>
            <p class="settings-content">Enroll workers that can reach the same targets, then select the pool in the connection or request. Supported operations include repository access, discovery, scans, Ansible fleet inventory, and Kubernetes rollout verification.</p>
        </section>
        <section class="panel" aria-labelledby="default-worker-pool">
            <header><h2 id="default-worker-pool">Default</h2></header>
            <div class="settings-content">
                {data.default_workers.length ? <ul>
                    {data.default_workers.map(worker => <li key={worker.id}>{workerLink(worker.id)}</li>)}
                </ul> : <p>No recently seen workers are available for enrollment.</p>}
            </div>
        </section>
        {pools.map(([id, pool]) => <section key={id} class="panel" aria-labelledby={'worker-pool-' + id}>
            <header><h2 id={'worker-pool-' + id}>{pool.name}</h2></header>
            <p class="settings-content" role="status">
                {data.activity[id].recent_workers === 0 ? 'No eligible worker online'
                    : data.activity[id].recent_workers + (data.activity[id].recent_workers === 1 ? ' eligible worker online' : ' eligible workers online')}
                {' · '}{data.activity[id].runnable} ready · {data.activity[id].running} running
            </p>
            <div class="settings-content actions">
                <a href={filteredListUrl('/settings/audit', { target: id })}>View pool activity in Audit</a>
                <a href={filteredListUrl('/settings/audit', { target: id, format: 'csv' })}>Download pool activity CSV</a>
                {data.activity[id].recent_workers === 0 && data.activity[id].runnable > 0 &&
                    <a href={'/settings/getting-started#' + workerStartupSection('jobs')}>Open worker startup instructions</a>}
            </div>
            <form method="post" action={path} class="settings-content settings-form">
                {poolFields(id)}
                <label>Pool name<input name="name" defaultValue={pool.name} required maxLength={80}/></label>
                <button class="button secondary" name="action" value="rename">Rename pool</button>
            </form>
            {pool.members.length > 0 && <ul class="settings-content">
                {pool.members.map(member => <li key={member}><form class="actions" method="post" action={path}>
                    {poolFields(id)}
                    <input type="hidden" name="worker" value={member}/>
                    {workerLink(member)}
                    <button class="button secondary" name="action" value="remove-member"
                        aria-label={'Remove ' + workerLabel(member)}>Remove worker</button>
                </form></li>)}
            </ul>}
            {data.default_workers.length > 0 && <form method="post" action={path} class="settings-content settings-form">
                {poolFields(id)}
                <label>Worker installation<select name="worker" required>
                    <option value="">Select a worker</option>
                    {data.default_workers.map(worker => <option key={worker.id} value={worker.id}>
                        {workerLabel(worker.id)}
                    </option>)}
                </select></label>
                <button class="button secondary" name="action" value="enroll">Enroll worker</button>
            </form>}
            {data.checks[id]?.length > 0 && <div class="settings-content">
                <h3>Queued requests</h3>
                <ul>{data.checks[id].map(check => <li key={check.id}>
                    <form class="actions" method="post" action={path}>
                        {poolFields(id)}
                        <input type="hidden" name="check" value={check.id}/>
                        {check.kind === 'access-check'
                            ? <a href={'/app/queue?check_id=' + encodeURIComponent(check.id) + '#connection-checks/' + encodeURIComponent(check.id)}>
                                {check.name || 'Saved repository access check'}
                            </a>
                            : <span>{check.name || 'Saved repository'} · {check.kind === 'import-preview' ? 'Ansible inventory preview' : 'Ansible import confirmation'}</span>}
                        <button class="button secondary" name="action" value={check.kind === 'access-check' ? 'cancel-check' : 'cancel-import'}>
                            {check.kind === 'access-check' ? 'Cancel queued check' : 'Cancel inventory request'}
                        </button>
                    </form>
                </li>)}</ul>
            </div>}
            {pool.members.length === 0 && <form method="post" action={path} class="settings-content actions">
                {poolFields(id)}
                <button class="button secondary" name="action" value="delete">Delete empty pool</button>
            </form>}
        </section>)}
    </>;
}

const views = {
    'settings-audit': AuditHistory,
    'audit-review': AuditHistory,
    'settings-monitoring': Monitoring,
    'settings-worker-pools': WorkerPools,
    settings: Overview,
    'settings-getting-started': GettingStarted,
    'settings-policy': Policy,
};

export function Settings({ data, csrf, view, settingsSections, notices }) {
    useEffect(() => {
        if (view === 'settings-getting-started') return;
        const anchor = document.getElementById(window.location.hash.slice(1));
        anchor?.scrollIntoView();
    }, [view]);

    const View = views[view];
    return <View data={data} csrf={csrf} settingsSections={settingsSections} notices={notices}/>;
}
