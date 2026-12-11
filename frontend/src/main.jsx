import { render } from 'preact';
import { showFormNavigationProgress } from './form-navigation.js';
import { useEffect, useErrorBoundary, useState } from 'preact/hooks';
import '../../public/dashboard.css';
import { Sidebar } from './sidebar.jsx';
import { approvalPolicyEditorSection, clearSettingsCatalogOrigin, gettingStartedDiscoverySection, replaceQueryParameter,
    settingsCatalogReturnUrl, settingsCatalogSection } from './navigation.js';

const loadCompatibility = () => import('./compatibility.jsx');
const loadReleasePolling = () => import('./release-polling.jsx');
const loadAssetSchedules = () => import('./asset-schedules.jsx');
const loadRegistryImages = () => import('./registry-images.jsx');
const loadRegistryCleanup = () => import('./registry-cleanup.jsx');
const loadAccounts = () => import('./accounts.jsx');
const loadInventory = () => import('./inventory.jsx');
const loadWorkerClusters = () => import('./worker-clusters.jsx');
const loadNativeDeliveryDiscovery = () => import('./native-delivery-discovery.jsx');
const loadLinuxHosts = () => import('./linux-hosts.jsx');
const loadDockerHosts = () => import('./docker-hosts.jsx');
const loadQueue = () => import('./queue.jsx');
const loadLocalRepositories = () => import('./local-repositories.jsx');
const loadAccess = () => import('./access.jsx');
const loadWorkspace = () => import('./workspace.jsx');
const loadDetails = () => import('./details.jsx');
const loadSecretManagers = () => import('./secret-managers.jsx');
const loadSettings = () => import('./settings.jsx');
const loadVmPackages = () => import('./vm-packages.jsx');

const views = {
    overview: ['Overview', loadWorkspace, 'Overview', false],
    findings: ['Vulnerabilities', loadWorkspace, 'Findings', false],
    assets: ['Asset inventory', loadInventory, 'Assets', false],
    remediations: ['Remediations', loadInventory, 'Remediations', false],
    fleet: ['Fleet', loadInventory, 'Fleet', false],
    profile: ['Profile', loadAccounts, 'Profile'],
    users: ['Users', loadAccounts, 'Users'],
    'worker-clusters': ['Kubernetes clusters', loadWorkerClusters, 'WorkerClusters'],
    'native-delivery-discovery': ['Delivery discovery', loadNativeDeliveryDiscovery, 'NativeDeliveryDiscovery'],
    'linux-hosts': ['Linux hosts', loadLinuxHosts, 'LinuxHosts'],
    'docker-hosts': ['Docker hosts', loadDockerHosts, 'DockerHosts'],
    queue: ['Queue', loadQueue, 'Queue'],
    'settings-access': ['Access', loadAccess, 'Access'],
    asset: ['Asset', loadDetails, 'AssetDetail', false],
    'vm-package-history': ['VM package update history', loadVmPackages, 'VmPackageHistory', false],
    finding: ['Finding', loadDetails, 'FindingDetail', false],
    change: ['Remediation', loadDetails, 'RemediationDetail', false],
    binaries: ['Standalone executables', loadDetails, 'Binaries', false],
    'settings-executables': ['Standalone executables', loadDetails, 'Binaries'],
    settings: ['Settings', loadSettings, 'Settings'],
    'settings-audit': ['Audit history', loadSettings, 'Settings'],
    'audit-review': ['Audit history', loadSettings, 'Settings'],
    'settings-monitoring': ['Monitoring', loadSettings, 'Settings'],
    'settings-worker-pools': ['Worker pools', loadSettings, 'Settings'],
    'settings-getting-started': ['Getting started', loadSettings, 'Settings'],
    'settings-local-repositories': ['Connections', loadLocalRepositories, 'LocalRepositories'],
    'settings-registry_cleanup': ['Registry cleanup', loadRegistryCleanup, 'RegistryCleanup'],
    'settings-native-secrets': ['Secrets managers', loadSecretManagers, 'SecretManagers'],
    'settings-compatibility': ['Compatibility repair', loadCompatibility, 'Compatibility'],
    'release-polling': ['Release polling', loadReleasePolling, 'ReleasePolling'],
    'asset-schedules': ['Asset scan schedules', loadAssetSchedules, 'AssetSchedules'],
    'registry-images': ['Registry images', loadRegistryImages, 'RegistryImages'],
    'settings-policy': ['Policy and rollout', loadSettings, 'Settings'],
};

function ErrorView({ data }) {
    const { status = 500, edgeDenied, retry, clientError } = data;
    const messages = {
        400: ['Bad request', 'Check the address and try again.'],
        401: ['Sign-in required', 'Return to the dashboard to sign in.'],
        403: edgeDenied
            ? ['Local access only', 'Open PatchRocket through its configured dashboard address.']
            : ['Access denied', 'Contact a PatchRocket administrator if you need access.'],
        404: ['Page not found', 'Check the address or return to the dashboard.'],
        405: ['Action unavailable', 'Return to the dashboard and start the action again.'],
        429: ['Too many requests', 'Wait a moment before trying again.'],
        503: ['Service unavailable', 'Try again in a moment.'],
    };
    const [heading, message] = clientError
        ? ['Dashboard page could not open', 'Try opening this page again, or return to the dashboard.']
        : messages[status] ?? ['Something went wrong', retry ? 'Try opening this page again.' : 'Return to the dashboard and try again.'];
    document.title = heading + ' · PatchRocket';
    return <main class="error-screen">
        <section class="panel error-card">
            <div class="brand" aria-label="PatchRocket"><span class="brand-icon" aria-hidden="true">⌁</span>Patch<span>Rocket</span></div>
            {!clientError && <p class="kicker">HTTP {status}</p>}<h1>{heading}</h1><p class="error-message">{message}</p>
            {!edgeDenied && <div class="actions">
                {retry && <a class="button" href={location.href} data-dashboard-retry>Try again</a>}
                <a class={'button' + (retry ? ' secondary' : '')} href="/">Return to dashboard</a>
            </div>}
        </section>
    </main>;
}

function App({ view, data = {}, csrf = {}, menu, account, notices = {}, View }) {
    const [connectionReturn, setConnectionReturn] = useState(data.connectionReturn);
    const settingsSection = menu?.settings?.find(item => item.active);
    useEffect(() => {
        const returningToResult = view === 'settings' && menu.settings.some(item => settingsCatalogSection(location.hash) === item.key);
        if (!settingsSection && !returningToResult) clearSettingsCatalogOrigin();
    }, [view, settingsSection, menu]);

    function selectSavedConnection(id) {
        if (connectionReturn?.kind !== 'getting-started') return;
        const url = new URL(connectionReturn.url, location.origin);
        url.searchParams.set('connection', id);
        url.hash = gettingStartedDiscoverySection;
        const path = url.pathname + url.search + url.hash;
        replaceQueryParameter('from', path);
        setConnectionReturn({ ...connectionReturn, url: path });
    }

    if (view === 'login' || view === 'setup') {
        document.title = (view === 'setup' ? 'Set up dashboard access' : 'Sign in') + ' · PatchRocket';
        return <View view={view} data={data} csrf={csrf} notices={notices}/>;
    }
    if (view === 'error' || !views[view]) return <ErrorView data={data}/>;
    const [title, , , showHeading = true] = views[view];
    const settingsHref = settingsSection ? settingsCatalogReturnUrl(settingsSection.key) : '/settings';
    const showNoticesInView = ['queue', 'binaries', 'settings-executables', 'settings-registry_cleanup'].includes(view)
        || (view === 'settings-access' && location.hash === '#identity-providers')
        || (view === 'settings-policy' && ['#approval-policies', '#' + approvalPolicyEditorSection, '#rollout-schedules'].includes(location.hash))
        || (view === 'asset' && (location.hash === '#scan-failure' || (location.hash === '#package-updates' && data.package_updates)))
        || (view === 'change' && ['#approval', '#execution-timeline'].includes(location.hash))
        || (view === 'change' && location.hash === '#pull-request' && data.pull_request)
        || (view === 'change' && location.hash === '#runtime-verification' && data.rollout)
        || (view === 'change' && location.hash === '#binary-installation' && data.change?.strategy === 'standalone-binary')
        || (view === 'settings-getting-started' && location.hash === '#' + gettingStartedDiscoverySection);
    const messages = Object.entries(notices).flatMap(([type, entries]) => entries.map((message, index) =>
        <p key={type + index} class={'notice ' + type} role={type === 'error' ? 'alert' : 'status'}>{message}</p>
    ));
    document.title = (data.title || title) + ' · PatchRocket';

    return <>
        <a class="skip" href="#main">Skip to content</a>
        <div class="shell">
            <Sidebar menu={menu} account={account} view={view} settingsHref={settingsHref}/>
            <main id="main" tabIndex={-1}>
                {!showNoticesInView && messages}
                {showHeading && <header class="page-head"><div>
                    {connectionReturn ? <a class="settings-back" href={connectionReturn.url}>← {connectionReturn.label}</a>
                        : data.queueReturn ? <a class="settings-back" href={data.queueReturn}>← Queue</a>
                        : settingsSection && <a class="settings-back" href={settingsHref}>← Settings</a>}
                    <h1>{title}</h1>
                </div></header>}
                <View data={connectionReturn ? { ...data, connectionReturn } : data} csrf={csrf} view={view} settingsSections={menu.settings}
                    onConnectionSaved={selectSavedConnection} notices={showNoticesInView ? messages : undefined}
                    canManageSettings={menu.settings.length > 0} account={account}/>
            </main>
        </div>
    </>;
}

function DashboardBoundary({ page, View }) {
    const [error] = useErrorBoundary(error => console.error('Could not render the PatchRocket dashboard.', error));
    return error ? <ErrorView data={{ clientError: true, retry: true }}/> : <App {...page} View={View}/>;
}

function readPage() {
    const node = document.getElementById('dashboard-data');
    if (!node) return { view: 'error', data: { status: 503, retry: true } };

    try {
        const data = JSON.parse(node.textContent);
        if (typeof data?.view === 'string') return data;
    } catch {
        console.error('PatchRocket received malformed dashboard data.');
    } finally {
        node.remove();
    }

    return { view: 'error', data: { clientError: true, retry: true } };
}

async function startDashboard() {
    const loading = document.getElementById('dashboard-loading');
    if (loading) loading.dataset.routeLoading = 'true';
    const page = readPage();
    let View;
    try {
        if (page.view === 'login' || page.view === 'setup') {
            ({ SignIn: View } = await import('./sign-in.jsx'));
        } else if (Object.hasOwn(views, page.view)) {
            const [, load, name] = views[page.view];
            View = (await load())[name];
        }
        render(<DashboardBoundary page={page} View={View}/>, document.getElementById('app'));
    } catch (error) {
        console.error('Could not load the PatchRocket dashboard screen.', error);
        render(<ErrorView data={{ clientError: true, retry: true }}/>, document.getElementById('app'));
    }
    loading?.remove();
    showFormNavigationProgress();
}

void startDashboard();
