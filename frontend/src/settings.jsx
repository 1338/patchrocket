import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { connectionEditorApi, useResource } from './api.js';
import { approvalPolicyEditorSection, clearSettingsCatalogOrigin, connectionEditUrl, editUrl, failedScanAssetsUrl, filteredListUrl, gettingStartedChoicePrefix, gettingStartedDiscoverySection as discoverySection,
    inventoryJobUrl, isGettingStartedChoice, isInventoryJobPath,
    rememberSettingsCatalogOrigin, scanSchedulerSection, settingsCatalogSection, withReturnPath, workerInstallationChecks } from './navigation.js';
import { ActiveFilters, Pager, Table } from './inventory.jsx';
import { remediationStrategy, schedulerRunStatuses } from './evidence-labels.jsx';
import { InventoryPicker } from './inventory-picker.jsx';
import { ConnectionEditorError } from './form-errors.jsx';
import { followsLink, SectionAnchor, SectionNavigation } from './section-navigation.jsx';

const settingsUrl = '/settings';
const connectionsAnchor = '#infrastructure-connections';
const connectionSetupAnchor = '#add-infrastructure-connection';
const ansibleInventoryAnchor = '#ansible-inventory';
const repositoryLinksAnchor = '#repository-links';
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
    git: { username: 'Username', token: 'Access token' },
    jenkins: { username: 'Username', token: 'Access token' },
    registry: { username: 'Username', token: 'Pull token or password' },
    ssh: { private_key: 'SSH private key', known_hosts: 'Pinned known_hosts entry' },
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
const textAreas = { private_key: 4, known_hosts: 2, kubeconfig: 5, ca_data: 3, json: 5 };

function credentialBundle(kind, fields, form, targetField) {
    if (kind === 'json') return fields[0].value;
    const values = {};
    for (const field of fields) {
        if (kind === 'eks' && field.dataset.bundleKey === 'session_token' && !field.value.trim()) continue;
        if (!field.value.trim()) {
            field.focus();
            throw new Error('Fill in all credential fields.');
        }
        const key = field.dataset.bundleKey;
        values[key] = key === 'username' ? field.value.trim() : field.value;
    }

    const setting = name => form?.elements.namedItem(name)?.value.trim() ?? '';
    if (kind === 'jenkins' || kind === 'git') {
        const target = setting(targetField ?? (kind === 'jenkins' ? 'server' : 'target'));
        const canonical = kind === 'git' && !target.startsWith('https://');
        const url = canonical ? setting('canonical_url') : target;
        if (!/^https:\/\/[a-z0-9.\-]+(?::\d+)?(?:\/[a-z0-9._/%-]*)?$/i.test(url)) {
            throw new Error(kind === 'jenkins' ? 'Enter the Jenkins HTTPS base URL.' : 'Enter the HTTPS repository URL.');
        }
        if (kind === 'jenkins') values.server = url.replace(/\/+$/, '');
        else values.repository = canonical ? url.replace(/^https:\/\/[^/]+/, host => host.toLowerCase()).replace(/\/+$/, '') : url;
    } else if (kind === 'registry') {
        values.host = setting(targetField ?? 'host').toLowerCase();
        if (!/^[a-z0-9][a-z0-9.-]*(?::\d+)?$/.test(values.host)) throw new Error('Enter the registry hostname.');
    } else if (kind === 'openai') {
        values.provider = 'openai';
    }

    return JSON.stringify(values);
}

export function CredentialReferenceTest({ reference, token, kind = '', target = '' }) {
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
    }, [value, kind, selection]);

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

export function Credential({ name, label, value, kind, data, csrf, required, onValueChange, testToken, testTarget, targetField, placeholder = 'manager:secret' }) {
    const managers = data.vault_destinations ?? [];
    const draftToken = 'native-vault-store';
    const [eks, setEks] = useState(false);
    const bundleKind = kind === 'kubeconfig' && eks ? 'eks' : kind;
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
        {testToken && <CredentialReferenceTest reference={referenceValue} token={testToken} kind={kind} target={testTarget}/>}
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
    executables: 'Register installed executables with their source commit and build settings.',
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
    executables: 'binary installed path build script test script sha256 linux host',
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

const discoveryKind = { repository: 'Source repository', vm: 'VM over SSH', cluster: 'Kubernetes cluster', docker: 'Docker host', registry: 'Registry image' };
const discoveryOperation = { discover: 'Discovery', scan: 'Vulnerability scan', argo: 'Argo CD discovery', delivery: 'Delivery discovery' };
const setupInstallationSection = 'getting-started-installation';
const setupInstallationHeading = 'getting-started-checks';
const setupConnectionsSection = 'getting-started-inventory';
const setupTargetsDisclosure = 'getting-started-target-types';
const setupSourcesAnchor = 'getting-started-manage-sources';
const setupTargetsAnchor = 'getting-started-manage-targets';
const setupPolicyAnchor = 'getting-started-policy';
const setupSections = {
    [setupInstallationSection]: 'Installation checks',
    [setupConnectionsSection]: 'Connections and inventory',
    [discoverySection]: 'Inventory discovery',
};
const setupConnectionLinks = [setupSourcesAnchor, setupTargetsAnchor, setupPolicyAnchor];

function DiscoveryConnection({ entry, selected, credentialsNeeded, urls, csrf, filters, queueReturn, connectionReturn, findUrl }) {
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
    const scanLabel = retryScan ? 'Retry vulnerability scan' : 'Run vulnerability scan';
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
            <div><small>Selected connection</small><h3 class="anywhere">{name}</h3><small>{discoveryKind[kind]}</small></div>
            <p class="form-hint">{excludedByCredentials ? 'The credential filter only shows connections that need a reference.'
                : 'This connection is outside the current results.'}</p>
            <div class="discovery-selection-evidence" aria-live="polite">{evidence}</div>
            {actions}
        </section>;
    }

    return <tr id={rowId} tabIndex={-1} data-table-focus-item="" aria-current={selected ? 'location' : undefined}>
        <td><strong class="anywhere">{name}</strong><small>{discoveryKind[kind]}</small></td>
        <td aria-live="polite">{evidence}</td>
        <td>{actions}</td>
    </tr>;
}

function DiscoveryChecklist({ rows, total, search, result, jobState, credentialsNeeded, page, next, urls, csrf, notices, returnPath,
    queueReturn, inventoryWorker, selected, selectedEntry, focusAnchor,
}) {
    const section = discoverySection;
    const anchor = '#' + section;
    const outsideView = selected && !rows.some(row => row.id === selected);
    const selection = outsideView && selectedEntry?.id === selected ? selectedEntry : null;
    const waitingForWorker = !inventoryWorker && [...rows, selection].some(row => row?.busy && row.job.status === 'queued');
    const statusFilter = result || jobState || credentialsNeeded;
    const criteria = {
        ...(search && { discovery_q: search }), ...(result && { discovery_result: result }), ...(jobState && { discovery_job: jobState }),
        ...(credentialsNeeded && { discovery_credentials: 1 }),
    };
    const filters = { ...criteria, ...(page > 1 && { discovery_page: page }) };
    const link = query => filteredListUrl(location.pathname, { ...query, from: queueReturn }, anchor);
    const outOfRange = page > 1 && rows.length === 0;
    const empty = outOfRange ? <>No connections on this page. <a href={link(criteria)}>First page</a></>
        : statusFilter ? 'No connections match these filters.'
            : search ? 'No connections match this search.' : 'Connect a source repository or infrastructure target to start discovery.';
    const renderConnection = (entry, findUrl) => <DiscoveryConnection key={entry.id} entry={entry} selected={entry.id === selected}
        credentialsNeeded={credentialsNeeded} urls={urls} csrf={csrf} filters={filters} queueReturn={queueReturn}
        connectionReturn={link({ connection: entry.id, ...filters })} findUrl={findUrl}/>;
    return <>
        <Table id={section} tabIndex={-1} aria-labelledby={section + '-heading'} preserveFocusIn={section}
            header={<><header>
                <div><h2 id={section + '-heading'}>Inventory discovery</h2>
                    {!search && !statusFilter && rows.length < total && <small>Showing {rows.length} of {total} connections.</small>}{notices}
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
                        <label class="filter-field">Find a discovery connection
                            <input type="search" name="discovery_q" defaultValue={search} placeholder="Name or full ID"/>
                        </label>
                        <Select label="Last discovery result" name="discovery_result" defaultValue={result}
                            options={{ '': 'All results', failed: 'Failed', complete: 'Successful', unrecorded: 'No result recorded' }}/>
                        <Select label="Current inventory job" name="discovery_job" defaultValue={jobState}
                            options={{ '': 'All connections', queued: 'Queued', running: 'Running', overdue: 'Overdue' }}/>
                        <Check label="Needs a credential reference" name="discovery_credentials" defaultChecked={credentialsNeeded}/>
                        <button class="button secondary">Search connections</button>
                        {(search || statusFilter) && <a href={link({})}>
                            {statusFilter ? 'Clear discovery filters' : 'Clear discovery search'}</a>}
                    </form>}
                    {rows.length < total && <a href={withReturnPath(urls.targets, returnPath)}>View all connections</a>}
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
        && Array.isArray(snapshot.transports) && Array.isArray(snapshot.discovery)
        && typeof snapshot.discovery_q === 'string' && Number.isInteger(snapshot.discovery_page) && typeof snapshot.discovery_next === 'boolean'
        && typeof snapshot.discovery_result === 'string' && typeof snapshot.discovery_job === 'string' && typeof snapshot.discovery_busy === 'boolean'
        && typeof snapshot.discovery_credentials === 'boolean'
        && ['onboarding-discover', 'onboarding-scan'].every(action => typeof snapshot.csrf?.[action] === 'string' && snapshot.csrf[action].length > 0)
        && snapshot.discovery.every(isEntry)
        && (snapshot.discovery_selection == null || isEntry(snapshot.discovery_selection));
}

function SetupWorkerCheck({ label, description, healthy, url, path, transport, returnToWorkers, inspectLabel, startupOpen, onStartupToggle, command, children }) {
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
            <summary>Worker startup command</summary>
            <p>Run from your PatchRocket worker environment with access to this installation’s database and the systems this worker uses.</p>
            <code class="anywhere">{command}</code>
            {children}
        </details>
    </li>;
}

function GettingStarted({ data, csrf, notices }) {
    const { urls, workerSetupReturn } = data;
    const [activeSection, setActiveSection] = useState(setupInstallationSection);
    const [openWorkerSetups, setOpenWorkerSetups] = useState(() => workerSetupReturn ? [workerSetupReturn.transport] : []);
    const activeWorkerSetup = openWorkerSetups.at(-1);
    const watchWorkerHeartbeat = openWorkerSetups.length > 0;
    const refreshWhile = useCallback(snapshot => watchWorkerHeartbeat || snapshot?.discovery_busy, [watchWorkerHeartbeat]);
    const [targetChoicesInitiallyOpen] = useState(() => data.targets === 0
        || /^#getting-started-connect-(?:vm|docker|registry|cluster)$/.test(location.hash));
    const updates = useResource(urls.status, {
        initialData: data, refreshInterval: 10000, validate: isGettingStartedSnapshot, refreshWhile,
        preserveDraftOnRefresh: true,
    });
    const { assets, sources, targets, transports, discovery, credential_managers: managers,
        discovery_selection: selectedEntry,
        discovery_q: search, discovery_result: result, discovery_job: jobState, discovery_credentials: credentialsNeeded,
        discovery_page: page, discovery_next: next, checked_at: checkedAt, csrf: discoveryCsrf = csrf } = updates.data ?? data;
    const path = location.pathname + location.search;
    const returnPath = path + '#' + discoverySection;
    const connection = new URLSearchParams(location.search).get('connection') ?? '';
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
        } else if (id === discoverySection && selected) {
            target = document.getElementById(discoverySection + '/' + selected) ?? target;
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
                <SetupWorkerCheck label="Inventory worker" description="Processes inventory, scans and remediation."
                    healthy={inventoryWorker} url={urls.inventory_workers} path={path} transport="jobs" returnToWorkers={returnToWorkers('jobs')}
                    inspectLabel="Inspect inventory workers" startupOpen={openWorkerSetups.includes('jobs')} onStartupToggle={onStartupToggle} command={data.worker_command}>
                    {activeWorkerSetup === 'jobs' && workerRefresh}
                </SetupWorkerCheck>
            </ul>
            <div class="settings-content"><a href={withReturnPath(urls.queue, returnPath)}>Inspect worker heartbeats in Queue</a></div>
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
                    <div><strong>Infrastructure targets</strong><p>Discover a host, cluster, Docker context, or registry image.</p></div>
                    <div class="setup-target-actions">
                        {targets > 0 && <a {...manageLink(urls.targets + connectionsAnchor, setupTargetsAnchor)}>Manage targets ({targets} saved)</a>}
                        <details id={setupTargetsDisclosure} open={targetChoicesInitiallyOpen}>
                            <summary>Add an infrastructure target</summary>
                            <div class="actions" role="group" aria-label="Add an infrastructure target">
                                {Object.entries(data.target_urls ?? {}).map(([kind, url]) =>
                                    <a key={kind} {...connectLink(url, kind)}>{connectionKinds[kind]}</a>)}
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
        <DiscoveryChecklist rows={discovery} total={sources + targets} search={search} result={result} jobState={jobState}
            credentialsNeeded={credentialsNeeded} page={page} next={next} urls={urls} csrf={discoveryCsrf}
            notices={notices} returnPath={returnPath} queueReturn={data.queueReturn} inventoryWorker={inventoryWorker}
            selected={selected} selectedEntry={selectedEntry} focusAnchor={focusAnchor}/>
    </>;
}

const connectionKinds = {
    vm: 'VM over SSH', docker: 'Docker host', registry: 'Registry image', cluster: 'Kubernetes cluster', repository: 'Source repository',
};
export function RepositoryLinks({ data, csrf, notices, returnPath }) {
    const link = data.repository_link;
    const [relationship, setRelationship] = useState(link.relationship);
    const [asset, setAsset] = useState(link.asset);
    const [repository, setRepository] = useState(link.repository);
    const relationshipUrl = asset?.id === link.asset?.id && repository?.id === link.repository?.id
        && relationship === link.relationship ? link.view : null;
    return <section class="panel" id={repositoryLinksAnchor.slice(1)} tabIndex={-1} aria-labelledby="repository-links-title">
        <header><h2 id="repository-links-title">Repository links</h2>
            {link.return && <a href={link.return}>Return to related assets</a>}
        </header>
        {notices?.length > 0 && <div class="settings-content">{notices}</div>}
        <Form csrf={csrf} action="link" returnPath={link.return ?? returnPath} fields={data.connection_filters} class="settings-content settings-form">
            <Select label="Relationship" name="relationship" defaultValue={relationship}
                onChange={event => {
                    const next = event.currentTarget.value;
                    setRelationship(next);
                    if (asset && !link.asset_kinds[next].includes(asset.kind)) setAsset(null);
                }} options={{ source: 'Associated source', 'built-from': 'Built from', deployment: 'Deployment configuration' }}/>
            <small>{relationship === 'deployment' ? 'Link deployment configuration to an image, workload, or container.'
                : 'Link a source repository to an image.'}</small>
            <InventoryPicker key={relationship} url={data.repository_picker} scope={relationship} name="asset" label="Affected asset"
                selected={asset} onSelect={setAsset}/>
            <InventoryPicker url={data.repository_picker} scope="repository" name="repository" label="Repository"
                selected={repository} onSelect={setRepository}/>
            <div class="actions"><button class="button" disabled={!asset || !repository}>Link repository</button>
                {relationshipUrl && <a href={relationshipUrl}>View recorded relationship</a>}</div>
        </Form>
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

function UtcTime({ value }) {
    const time = new Date(typeof value === 'number' ? value * 1000 : value);
    return Number.isNaN(time.getTime()) ? '—' : <time dateTime={time.toISOString()}>{scanClock.format(time)} UTC</time>;
}

const strategies = {
    composer: 'Composer', npm: 'npm', 'docker-base': 'Docker base',
    'iac-image': 'Infrastructure image', 'standalone-binary': 'Standalone executable',
};
const policiesUrl = '/settings/policy';
const policiesAnchor = '#approval-policies';
const policyEditorAnchor = '#' + approvalPolicyEditorSection;
const policyResultPrefix = 'policy-result-';
const rolloutsAnchor = '#rollout-schedules';
const rolloutRowPrefix = 'rollout-schedule-';
const policySettingsAnchors = [policiesAnchor, policyEditorAnchor, rolloutsAnchor];

function ApprovalPolicies({ data, csrf, notices, focusAnchor, currentAnchor }) {
    const { policy_filters, policy_results, policy_return, selected_repository: repository, rollout_change } = data;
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
            <SettingsActionForm csrf={csrf} action="policy" returnPath={returnPath} fields={{ repository: repository.id, rollout_change, ...filters }}
                apiPath={operationsApi} destination={policiesUrl + policyEditorAnchor} pendingMessage="Saving approval policy…">
                <fieldset><legend>Allowed strategies</legend>
                    {Object.entries(strategies).map(([value, label]) => <Check key={value} label={label} name="strategies[]" value={value}
                        defaultChecked={!repository.custom || Object.values(repository.strategies).includes(value)}/>)}
                    <div><Check label="Require independent verification" name="independent" defaultChecked={repository.independent}/></div>
                </fieldset>
                <div class="actions"><button class="button">Save policy</button>
                    <a href={filteredListUrl(policiesUrl, { ...filters, ...context }, '#' + policyResultPrefix + repository.id)}>Close editor</a>
                </div>
            </SettingsActionForm>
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
                    <Input label="Previous Docker container" name="previous" required defaultValue={draft?.previous} placeholder="Name or ID"/>
                    <Input label="Replacement Docker container" name="replacement" required defaultValue={draft?.replacement} placeholder="Name or ID"/>
                    <Input label="Earliest time with UTC offset" name="not_before" required defaultValue={draft?.not_before} placeholder="2026-12-01T09:30:00+01:00"/>
                    <div><button class="button">Schedule rollout</button></div>
                </SettingsActionForm>}
            </div>}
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
                    <small>{state} · Earliest <UtcTime value={Number(rollout.not_before)}/></small>
                    {(rollout.service || rollout.context) && <small>{[rollout.service, rollout.context].filter(Boolean).join(' · ')}</small>}
                    {rollout.canary && <small>Canary <a href={withReturnPath('/remediations/' + encodeURIComponent(rollout.canary) + '#execution-timeline', rowPath)}>
                        {rollout.canary_title ?? rollout.canary}</a>
                        {waitingForCanary && (['failed', 'canceled'].includes(rollout.canary_schedule_status)
                            ? ' · Canary schedule ' + rollout.canary_schedule_status : ' · Waiting for runtime verification')}</small>}
                    {rollout.status === 'scheduled' && rollout.retry_at && <small>Retry after <UtcTime value={rollout.retry_at}/></small>}
                    {rollout.last_error && <small>{rollout.last_error}</small>}
                </span>
                {rollout.status === 'scheduled' && !claimed && rollout.can_cancel !== false &&
                    <Form csrf={csrf} action="rollout-cancel" returnPath={returnPath} fields={{ change: rollout.id, ...fields }}>
                        <button class="button secondary" aria-label={'Cancel rollout for ' + name}>Cancel rollout</button>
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
        {data.rollout_available !== false && <RolloutSchedules data={data} csrf={csrf} notices={entryAnchor === rolloutsAnchor ? notices : null}
            focusAnchor={focusAnchor} currentAnchor={currentAnchor}/>}
    </>;
}

const views = {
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
