import { createHash } from 'node:crypto';
import { test, expect } from './native-fixture.js';

const adminPassword = 'browser-fixture-admin-password';
const viewerPassword = 'browser-fixture-viewer-password';

async function bootstrap(page, native) {
    await page.goto(native.origin);
    await expect(page.getByRole('heading', { name: 'Set up dashboard access' })).toBeVisible();
    await page.getByLabel('One-time setup code').fill(native.setupCode);
    await page.getByLabel('Username').fill('browser-admin');
    await page.getByLabel('Password', { exact: true }).fill(adminPassword);
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await expect(page).toHaveURL(native.origin + '/');
    await expect(page.getByRole('heading', { name: 'Scan coverage' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Priority findings' })).toBeVisible();
}

test('bootstrap, manage users, and revoke dashboard sessions', async ({ native, page, browser }) => {
    await bootstrap(page, native);
    expect((await page.request.get(native.origin + '/index.php')).status()).toBe(404);
    await page.getByRole('link', { name: 'Settings', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible();
    await page.getByRole('navigation', { name: 'Settings overview' }).getByRole('link', { name: /^Compatibility repair\b/ }).click();
    await page.getByRole('combobox', { name: 'Provider', exact: true }).selectOption('ollama');
    const catalog = await native.startOllamaCatalog();
    await page.getByLabel('Ollama endpoint').fill(catalog.endpoint);
    const discoveryUrl = native.origin + '/api/settings/providers/models';
    const invalid = await page.request.post(discoveryUrl, { data: { provider: 'ollama', endpoint: catalog.endpoint } });
    expect(invalid.status()).toBe(403);
    expect(catalog.requests).toHaveLength(0);
    await page.getByRole('button', { name: 'Discover models', exact: true }).click();
    const available = page.getByRole('combobox', { name: 'Discovered models' });
    await expect(available.locator('option')).toHaveText(['Choose a model', 'fixture-model', 'fixture-other']);
    await available.selectOption('fixture-model');
    await page.getByRole('button', { name: 'Check reasoning options' }).click();
    const effort = page.getByRole('combobox', { name: 'Reasoning effort', exact: true });
    await expect(effort.locator('option')).toHaveText(['Provider default', 'low', 'medium', 'high']);
    await effort.selectOption('high');
    expect(catalog.requests.map(({ method, path }) => [method, path])).toEqual([
        ['GET', '/ollama/api/tags'], ['POST', '/ollama/api/show'],
    ]);
    await page.getByRole('button', { name: 'Save compatibility settings' }).click();
    await expect(page.getByText('Compatibility settings saved.', { exact: true })).toBeVisible();
    await expect(page.getByLabel('Model', { exact: true })).toHaveValue('fixture-model');
    await expect(effort).toHaveValue('high');
    await page.getByRole('link', { name: 'Settings', exact: true }).click();
    await page.getByRole('navigation', { name: 'Settings overview' }).getByRole('link', { name: /^Users\b/ }).click();
    await page.getByRole('link', { name: 'Add user' }).click();
    await page.getByLabel('Username').fill('browser-viewer');
    await page.getByRole('combobox').selectOption('viewer');
    await page.getByLabel('Password', { exact: true }).fill(viewerPassword);
    await page.getByRole('button', { name: 'Create user' }).click();
    await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
    await page.getByRole('link', { name: 'Back to users' }).click();
    await expect(page.getByRole('link', { name: 'Edit browser-viewer' })).toBeVisible();

    const viewer = await browser.newContext();
    try {
        const viewerPage = await viewer.newPage();
        await viewerPage.goto(native.origin + '/login');
        await viewerPage.getByLabel('Username').fill('browser-viewer');
        await viewerPage.getByLabel('Password', { exact: true }).fill(viewerPassword);
        await viewerPage.getByRole('button', { name: 'Sign in' }).click();
        await expect(viewerPage).toHaveURL(native.origin + '/');
        expect((await viewerPage.goto(native.origin + '/app/users')).status()).toBe(403);
        expect((await viewerPage.request.post(discoveryUrl, { data: { provider: 'ollama', endpoint: catalog.endpoint } })).status()).toBe(403);
        const checkUrl = native.origin + '/api/settings/secrets/manager-test';
        expect((await viewerPage.request.get(checkUrl)).status()).toBe(403);
        expect((await viewerPage.request.post(checkUrl, { multipart: { reference: 'fixture:git' } })).status()).toBe(403);
        expect((await viewerPage.request.post(native.origin + '/api/settings/secrets/bundle', {
            form: { name: 'fixture', bundle: '{}' },
        })).status()).toBe(403);
        expect(catalog.requests).toHaveLength(2);

        await page.getByRole('link', { name: 'Edit browser-viewer' }).click();
        await page.getByRole('button', { name: 'Revoke sessions' }).click();
        await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
        await viewerPage.goto(native.origin + '/app/profile');
        await expect(viewerPage.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    } finally {
        await viewer.close();
    }

    await page.goto(native.origin + '/app/profile');
    await expect(page.getByRole('heading', { name: 'Sign-in methods' })).toBeVisible();
    await page.getByRole('button', { name: 'Sign out of all sessions' }).click();
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
});

test('serves the configured HTTPS host and uses it for OAuth callback and secure cookies', async ({ native, page, request }) => {
    await bootstrap(page, native);
    const host = 'patchrocket.example.test';
    const origin = 'https://' + host;
    const upstream = { headers: { Host: host }, maxRedirects: 0 };
    const login = native.origin + '/login';
    expect((await request.get(login, upstream)).status()).toBe(403);
    expect((await request.get(login, {
        ...upstream, headers: { ...upstream.headers, 'PatchRocket-Verified-Origin': origin },
    })).status()).toBe(403);

    await page.goto(native.origin + '/settings/access');
    const settings = native.origin + '/settings/access/public-origin';
    expect((await page.request.post(settings, { form: { origin, _token: 'invalid' } })).status()).toBe(403);
    const token = await page.locator('form[action="/settings/access/public-origin"] input[name="_token"]').inputValue();
    for (const invalid of ['http://' + host, origin + '/not-an-origin', 'https://localhost', 'https://user@' + host]) {
        expect((await page.request.post(settings, { form: { origin: invalid, _token: token } })).status()).toBe(422);
    }
    await page.getByLabel('HTTPS origin').fill(origin);
    await page.getByRole('button', { name: 'Save public origin' }).click();
    await expect(page).toHaveURL(native.origin + '/settings/access#public-origin');
    await expect(page.getByLabel('HTTPS origin')).toHaveValue(origin);
    const setup = await request.get(login, upstream);
    expect(setup.status()).toBe(200);
    expect(setup.headers()['set-cookie']).toMatch(/patchrocket_form=.*; Secure/i);
    const cookie = setup.headers()['set-cookie'].split(';')[0];
    const signedIn = await request.post(login, {
        ...upstream, headers: { ...upstream.headers, Cookie: cookie },
        form: { username: 'browser-admin', password: adminPassword, _token: cookie.split('=')[1] },
    });
    expect(signedIn.status()).toBe(303);
    expect(signedIn.headers()['set-cookie']).toMatch(/patchrocket_session=.*; Secure/i);
    const session = signedIn.headers()['set-cookie'].match(/patchrocket_session=[^;\s]+/)[0];
    const overview = await request.get(native.origin + '/', {
        ...upstream, headers: { ...upstream.headers, Cookie: session },
    });
    expect(overview.status()).toBe(200);
    expect(await overview.text()).toContain('browser-admin');
    expect((await request.get(login, {
        ...upstream, headers: { ...upstream.headers, 'X-Forwarded-Proto': 'https' },
    })).status()).toBe(403);

    await page.goto(native.origin + '/settings/access?add=provider&type=github');
    await page.getByLabel('Provider alias').fill('proxy-github');
    await expect(page.getByLabel('Callback URL')).toHaveValue(origin + '/login/proxy-github/callback');
    await page.getByLabel('Client ID').fill('fixture-client');
    await page.getByLabel(/encrypted local client secret|^Client secret$/i).fill('fixture-client-secret');
    await page.getByRole('button', { name: 'Add provider', exact: true }).click();
    await expect(page).toHaveURL(native.origin + '/settings/access#identity-providers');
    const flow = await request.get(native.origin + '/login/proxy-github/start', upstream);
    expect(flow.status()).toBe(303);
    expect(new URL(flow.headers().location).searchParams.get('redirect_uri')).toBe(origin + '/login/proxy-github/callback');
    expect(flow.headers()['set-cookie']).toMatch(/; Secure/i);

    await page.getByLabel('HTTPS origin').fill('');
    await page.getByRole('button', { name: 'Save public origin' }).click();
    await expect(page.getByLabel('HTTPS origin')).toHaveValue('');
    expect((await request.get(login, upstream)).status()).toBe(403);
});

test('saves the scanner timeout and worker sandbox from native Settings', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/scanning');
    await page.getByRole('link', { name: 'Configure the scanner and worker' }).click();
    const timeout = page.getByLabel('Trivy timeout in seconds');
    await timeout.fill('240');
    await page.getByRole('button', { name: 'Save scanner settings' }).click();
    await expect(page.getByText('Scanner settings saved.', { exact: true })).toBeVisible();
    await expect(timeout).toHaveValue('240');
    const image = page.getByLabel('Local Docker worker image');
    await image.fill('fixture-worker:settings');
    await page.getByRole('button', { name: 'Save worker settings' }).click();
    await expect(page.getByText('Worker sandbox settings saved.', { exact: true })).toBeVisible();
    await expect(image).toHaveValue('fixture-worker:settings');
    await expect(timeout).toHaveValue('240');
});

async function configureVault(page, native, vault) {
    await page.goto(native.origin + '/settings/secrets');
    await page.getByLabel('Name', { exact: true }).first().fill('fixture');
    await page.getByLabel('KV mount').fill('secret');
    await page.getByLabel('Vault address').fill(vault.endpoint);
    await page.getByLabel('Vault read token').fill(vault.readToken);
    if (vault.writeToken) await page.getByLabel('Vault write token').fill(vault.writeToken);
    await page.getByRole('button', { name: 'Save manager' }).click();
    await expect(page.getByRole('strong').filter({ hasText: /^fixture$/ })).toBeVisible();
}

test('validate a managed credential reference without returning secret data', async ({ native, page, request }) => {
    await bootstrap(page, native);
    const repository = 'https://git.example.test/team/project.git';
    const token = 'fixture-git-secret';
    const vault = await native.startVaultBundle({ repository, username: 'fixture-git-user', token });
    const checkUrl = native.origin + '/api/settings/secrets/manager-test';
    expect((await request.get(checkUrl)).status()).toBe(401);
    expect((await request.post(checkUrl, { multipart: { reference: 'fixture:git' } })).status()).toBe(401);
    expect(vault.requests).toHaveLength(0);

    await configureVault(page, native, vault);

    const expired = await page.request.post(checkUrl, { multipart: { _token: 'expired', reference: 'fixture:git' } });
    expect(expired.status()).toBe(403);
    expect((await expired.json()).code).toBe('csrf_expired');
    expect(vault.requests).toHaveLength(0);
    await page.getByLabel('Managed credential reference', { exact: true }).fill('fixture:git');
    await page.getByRole('button', { name: 'Test reference' }).click();
    await expect(page.getByText('The secrets manager returned a credential bundle.')).toBeVisible();

    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Source type').selectOption('remote');
    const target = page.getByLabel('HTTPS repository URL');
    await target.fill(repository);
    await page.getByLabel('Managed Git credential').fill('fixture:git');
    await page.getByRole('button', { name: 'Test reference' }).click();
    await expect(page.getByText('The credential bundle passed validation.')).toBeVisible();
    await target.fill('https://git.example.test/team/other.git');
    const result = page.waitForResponse(response => response.url() === checkUrl && response.request().method() === 'POST');
    await page.getByRole('button', { name: 'Test reference' }).click();
    const mismatch = await result;
    expect(mismatch.status()).toBe(422);
    const error = await mismatch.json();
    expect(error).toEqual({ error: 'The managed Git credential must identify this exact repository and contain a username and token.' });
    await expect(page.getByRole('alert')).toHaveText(error.error);
    expect(vault.requests).toEqual(Array(3).fill('/v1/secret/data/git'));
});

test('store a Vault credential inline and keep the repository draft', async ({ native, page }) => {
    await bootstrap(page, native);
    const vault = await native.startVaultBundle({}, 'unused', true);
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Source type').selectOption('remote');
    const target = 'https://git.example.test/team/project.git';
    await page.getByLabel('Name', { exact: true }).fill('Vault fixture repository');
    await page.getByLabel('HTTPS repository URL').fill(target);
    const editor = page.locator('.credential-editor');
    await editor.getByText('Store new credential in Vault KV', { exact: true }).click();
    await editor.getByLabel('Username', { exact: true }).fill('fixture-user');
    await editor.getByLabel('Access token', { exact: true }).fill('fixture-access-token');

    const storePath = native.origin + '/api/settings/secrets/bundle';
    const refreshPath = native.origin + '/api/settings/secrets/manager-test';
    await page.route(storePath, async route => {
        const expired = new URLSearchParams(route.request().postData());
        expired.set('_token', 'expired');
        await route.continue({ postData: expired.toString() });
    }, { times: 1 });
    const refresh = page.waitForResponse(response => response.url() === refreshPath && response.request().method() === 'GET');
    await editor.getByRole('button', { name: 'Store in Vault KV' }).click();
    expect((await refresh).status()).toBe(200);
    await expect(editor.getByRole('status')).toHaveText('Stored in Vault KV. Save these settings to use it.');
    const reference = await page.getByLabel('Managed Git credential').inputValue();
    expect(reference).toMatch(/^fixture:patchrocket\/dashboard\/[a-f0-9]{32}$/);
    expect(vault.stored.size).toBe(1);
    expect(JSON.parse(vault.stored.get(reference.split(':')[1]))).toEqual({
        repository: target, username: 'fixture-user', token: 'fixture-access-token',
    });
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Vault fixture repository');
    await expect(page.getByLabel('HTTPS repository URL')).toHaveValue(target);

    await editor.getByRole('button', { name: 'Test reference' }).click();
    await expect(editor.getByText('The credential bundle passed validation.')).toBeVisible();
    const settings = page.waitForRequest(request => request.url() === native.origin + '/settings/connections' && request.method() === 'POST');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const submitted = (await settings).postData();
    expect(submitted).not.toContain('fixture-access-token');
    await expect(page.getByText('Vault fixture repository', { exact: true })).toBeVisible();
    await page.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Managed Git credential')).toHaveValue(reference);
});

test.describe('cloud delivery discovery', () => {
    test.use({ fixtureEnv: { AWS_PROFILE: 'ambient-fixture' } });

    test('discovers AWS infrastructure, adopts connections, and reconciles partial results', async ({ native, page }) => {
        await bootstrap(page, native);
        const aws = await native.stubAwsDiscovery();
        const vault = await native.startVaultBundle({
            access_key_id: 'fixture-access', secret_access_key: 'fixture-secret',
        }, 'aws');
        await configureVault(page, native, vault);
        await page.goto(native.origin + '/settings/delivery-discovery');
        const cloud = page.locator('#cloud-discovery');
        await cloud.getByLabel('AWS account ID').fill('123456789012');
        await cloud.getByLabel('AWS region').fill('eu-west-1');
        await cloud.getByLabel('Managed credential reference').fill('fixture:aws');
        await cloud.getByRole('button', { name: 'Queue cloud discovery' }).click();
        await expect(cloud).toContainText('queued');

        native.startWorker();
        const report = page.locator('#discovered-candidates');
        const observe = async message => {
            await expect.poll(async () => {
                await page.reload();
                return cloud.textContent();
            }, { timeout: 15_000 }).toContain(message);
        };
        await observe('3 delivery candidates observed.');
        await expect(report).toContainText('123456789012.dkr.ecr.eu-west-1.amazonaws.com');
        const vm = report.locator('li').filter({ hasText: 'fixture-vm' });
        await vm.getByText('Configure connection', { exact: true }).click();
        await vm.getByLabel('SSH destination').fill('fixture@vm.example.test');
        await vm.getByLabel('SSH port', { exact: true }).fill('2222');
        await vm.getByLabel('Managed credential reference').fill('fixture:vm-ssh');
        await vm.getByRole('button', { name: 'Save connection' }).click();
        const vmLink = vm.getByRole('link', { name: 'fixture@vm.example.test' });
        await expect(vmLink).toHaveAttribute('href', /^\/settings\/linux-hosts\?edit=/);
        const vmPath = await vmLink.getAttribute('href');
        await vm.getByText('Configure another connection', { exact: true }).click();
        await vm.getByLabel('SSH destination').fill('fixture@vm.example.test');
        await vm.getByLabel('SSH port', { exact: true }).fill('2222');
        await vm.getByLabel('Managed credential reference').fill('fixture:vm-ssh');
        await vm.getByRole('button', { name: 'Save connection' }).click();
        await expect(vmLink).toHaveAttribute('href', vmPath);

        const cluster = report.locator('li').filter({ hasText: 'fixture-eks' });
        await cluster.getByText('Configure connection', { exact: true }).click();
        await cluster.getByLabel('Kubeconfig context').fill('fixture-eks-context');
        await cluster.getByLabel('Namespace', { exact: true }).fill('delivery-fixture');
        await cluster.getByLabel('Managed Kubernetes credential (optional)', { exact: true }).fill('fixture:cluster');
        await cluster.getByRole('button', { name: 'Save connection' }).click();
        await expect(cluster.getByRole('link', { name: 'fixture-eks-context' })).toHaveAttribute('href', /^\/app\/clusters\?edit=/);

        async function refresh(mode) {
            await aws.setClusterProbe(mode);
            await cloud.getByRole('button', { name: 'Configure refresh' }).click();
            await expect(cloud.getByLabel('AWS account ID')).toHaveValue('123456789012');
            await expect(cloud.getByLabel('Managed credential reference')).toHaveValue('fixture:aws');
            await cloud.getByRole('button', { name: 'Queue cloud discovery' }).click();
        }
        await refresh('unavailable');
        await observe('Could not list cloud clusters.');
        await expect(cluster).toContainText('Previous observation');
        await expect(cluster.getByText('Configure another connection')).toHaveCount(0);
        await refresh('empty');
        await observe('2 delivery candidates observed.');
        await expect(cluster).toHaveCount(0);
        await expect(vmLink).toHaveAttribute('href', vmPath);
    });
});

test.describe('managed EKS credentials', () => {
    test.use({ fixtureEnv: { AWS_PROFILE: 'ambient-fixture' } });

    test('use a managed EKS bundle for Kubernetes namespace and delivery discovery', async ({ native, page }) => {
        await bootstrap(page, native);
        const vault = await native.startVaultBundle({
            region: 'eu-west-1', cluster_name: 'fixture-eks', server: 'https://eks.example.test',
            ca_data: 'Zml4dHVyZQ==', access_key_id: 'fixture-access',
            secret_access_key: 'fixture-secret', session_token: 'fixture-session',
        }, 'eks');
        await configureVault(page, native, vault);
        await page.goto(native.origin + '/app/clusters');
        await native.stubEks();
        native.startWorker();
        await page.getByRole('button', { name: 'List kubeconfig contexts' }).click();
        await page.getByLabel('Discovered context').selectOption('registered-fixture');
        await page.getByLabel('Credential source').selectOption('managed');
        await page.getByLabel('Credential reference', { exact: true }).fill('fixture:eks');
        await page.getByRole('button', { name: 'Test reference' }).first().click();
        await expect(page.getByText('The credential bundle passed validation.')).toBeVisible();

        await page.getByRole('button', { name: 'List namespaces' }).click();
        const namespaces = page.getByLabel('Add a discovered namespace');
        await expect(namespaces.locator('option')).toHaveText(['Select a namespace', 'fixture-namespace']);
        await page.getByLabel('Docker build tracing').selectOption('static');
        await page.getByLabel('Name', { exact: true }).fill('EKS delivery fixture');
        await page.getByRole('button', { name: 'Save connection', exact: true }).click();
        await page.getByRole('button', { name: 'Test connection', exact: true }).click();
        await expect(page).toHaveURL(/\/app\/queue\?check_id=/);
        await expect.poll(async () => {
            await page.reload();
            await expect(page.getByRole('region', { name: 'Connection checks' })).toBeVisible();
            return page.getByRole('region', { name: 'Connection checks' }).getByRole('cell', { name: 'Passed', exact: true }).count();
        }, { timeout: 15_000 }).toBe(1);
        await page.goto(native.origin + '/app/clusters');
        await expect(page.getByText('The Kubernetes identity has the required inventory permissions.', { exact: false })).toBeVisible();
        await page.getByRole('link', { name: 'Edit', exact: true }).click();
        await expect(page.getByLabel('Docker build tracing')).toHaveValue('static');
        await page.getByRole('button', { name: 'Discover delivery services' }).click();
        await page.goto(native.origin + '/settings/delivery-discovery');
        await expect.poll(async () => {
            await page.reload();
            return page.locator('#discovered-candidates').textContent();
        }, { timeout: 15_000 }).toContain('jenkins.default.svc');
    });
});

test('register an installed executable and link its observed digest to its source', async ({ native, page }) => {
    await bootstrap(page, native);
    const repository = await native.createRepository();
    const executable = await native.createInstalledExecutable(repository);
    native.startWorker();
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Executable source fixture');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const source = page.locator('.asset-row').filter({ hasText: 'Executable source fixture' });
    await expect.poll(async () => {
        await page.reload();
        return source.getByRole('link', { name: 'View asset' }).count();
    }, { timeout: 15000 }).toBe(1);

    await page.goto(native.origin + '/settings/executables');
    const registration = page.getByRole('region', { name: 'Register an executable' });
    await registration.getByLabel('Installed executable path').fill(executable.path);
    await registration.getByLabel('Application repository').selectOption({ label: 'source' });
    await registration.getByLabel('Installed source commit').fill(executable.revision);
    await registration.getByLabel('Local builder image ID or digest').fill(executable.builder ?? 'sha256:' + 'a'.repeat(64));
    await registration.getByLabel('Output path').fill('dist/executable');
    await registration.getByLabel('Committed build script').fill('missing.sh');
    await registration.getByLabel('Committed test script').fill('test.sh');
    await registration.getByRole('button', { name: 'Save executable' }).click();
    await expect(registration.getByRole('alert')).toContainText('Choose a regular committed script');
    await registration.getByLabel('Committed build script').fill('build.sh');
    await registration.getByRole('button', { name: 'Save executable' }).click();
    await expect(page.getByRole('region', { name: 'Edit executable' })).toBeVisible();

    await page.goto(native.origin + '/binaries?q=%25');
    await expect(page.getByText('No executables match your search.')).toBeVisible();
    await page.getByLabel('Find an executable').fill(executable.digest);
    await page.getByRole('button', { name: 'Apply filters' }).click();
    const result = page.getByRole('link', { name: /^fixture-executable · / });
    await expect(result).toHaveCount(1);
    await expect(page.getByText(executable.digest, { exact: true })).toBeVisible();
    await result.click();
    await expect(page.getByRole('heading', { name: /^fixture-executable · / })).toBeVisible();
    const related = page.getByRole('region', { name: 'Related assets' });
    await expect(related.getByText('Built from', { exact: true })).toBeVisible();
    await expect(related.getByText('Hosted by', { exact: true })).toBeVisible();
    if (!executable.builder) return;

    await page.goto(native.origin + '/binaries');
    await page.locator('summary').getByText('Queue verified build', { exact: true }).click();
    await page.getByLabel('Fixing commit').fill(executable.fixing);
    await page.getByRole('button', { name: 'Queue verified build', exact: true }).click();
    await page.waitForURL('**/remediations/**');
    await expect.poll(async () => {
        await page.reload();
        return await page.getByRole('button', { name: 'Approve executable' }).count();
    }, { timeout: 25000 }).toBe(1);
    const remediation = new URL(page.url()).pathname;
    expect((await page.request.get(native.origin + remediation + '/binary')).status()).toBe(404);

    const tokens = await page.request.get(native.origin + '/api' + remediation + '/approval-tokens');
    const scope = 'independent-verification-' + remediation.split('/').pop();
    const verification = await page.request.post(native.origin + remediation + '/independent-verification', {
        multipart: { _token: (await tokens.json())[scope] },
    });
    expect(verification.ok()).toBe(true);
    await expect.poll(async () => {
        await page.reload();
        return page.locator('#execution-timeline').textContent();
    }, { timeout: 20000 }).toContain('Independent · Executable rebuild and tests');

    await page.getByRole('button', { name: 'Approve executable' }).click();
    const installation = page.getByRole('region', { name: 'Installation verification' });
    const download = installation.getByRole('link', { name: 'Download approved executable' });
    await expect(download).toBeVisible();
    const response = await page.request.get(native.origin + await download.getAttribute('href'));
    expect(await response.text()).toBe(executable.fixed);
    await installation.getByRole('button', { name: 'Verify installation' }).click();
    await expect(installation.getByRole('alert')).toContainText('differs from the approved artifact');
    await executable.install();
    await installation.getByRole('button', { name: 'Verify installation' }).click();
    await expect(installation).toContainText('Matches approved executable');

});

test('discover a repository through the Rust worker and follow its Queue result', async ({ native, page }) => {
    const repository = await native.createRepository();
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Browser fixture repository');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('textbox', { name: /^PHP files allowed/ }).fill('src/Example.php');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await page.goto(native.origin + '/app/queue#inventory-jobs');
    await expect(page.getByRole('heading', { name: 'Remediation jobs', exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Release trackers', exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Scheduled vulnerability scans', exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'VM package updates', exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Connection checks', exact: true })).toBeVisible();
    const job = page.locator('#inventory-jobs').getByRole('row', { name: /^Browser fixture repository/ });
    await expect(job.locator('.status')).toHaveText('Queued');

    native.startWorker();
    await expect.poll(async () => {
        await page.getByRole('button', { name: 'Refresh', exact: true }).click();
        return await job.locator('.status').textContent();
    }, { timeout: 15_000 }).toBe('Complete');
    await expect(page.locator('#workers').getByText('Recently seen', { exact: true })).toBeVisible();
    await page.goto(native.origin + '/settings/connections');
    await page.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByRole('textbox', { name: /^PHP files allowed/ })).toHaveValue('src/Example.php');
    await page.getByRole('link', { name: 'View asset' }).click();
    await expect(page).toHaveURL(/\/assets\/[a-f0-9]{64}$/);
    await expect(page.getByRole('heading', { name: 'source', exact: true })).toBeVisible();

    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Scan queued.' })).toBeVisible();
    await expect.poll(async () => {
        await page.reload();
        return await page.getByText('Last successful scan', { exact: true }).count();
    }, { timeout: 15_000 }).toBe(1);

    const repositoryId = page.url().match(/\/assets\/([a-f0-9]{64})/)[1];
    await page.goto(native.origin + '/app/clusters');
    await page.getByLabel('Name', { exact: true }).fill('Scoped fixture cluster');
    await page.getByLabel('Kubeconfig context').fill('fixture');
    await page.getByLabel('Namespaces', { exact: true }).fill('production');
    await page.getByLabel('Registry hosts to scan').fill('registry.example.test');
    await page.getByLabel('Image platform').fill('linux/arm64');
    await page.getByLabel('Repository asset ID for discovered images').fill(repositoryId);
    await page.getByRole('button', { name: 'Save connection', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Discover and queue image scans' })).toBeVisible();
    await page.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Registry hosts to scan')).toHaveValue('registry.example.test');
    await expect(page.getByLabel('Image platform')).toHaveValue('linux/arm64');
    await expect(page.getByLabel('Image scan interval in minutes')).toHaveValue('0');
    await expect(page.getByLabel('Repository asset ID for discovered images')).toHaveValue(repositoryId);

    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Unsaved check');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Test repository access' }).click();
    await expect(page.getByText('The worker could read the repository and selected committed directory.')).toBeVisible();
    await page.getByLabel('Repository subdirectory').fill('does-not-exist');
    await page.getByRole('button', { name: 'Test repository access' }).click();
    await expect(page.getByRole('alert')).toContainText('committed directory');
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Unsaved check');
    await expect(page.getByText('Unsaved check', { exact: true })).toHaveCount(0);
    await page.goto(native.origin + '/app/queue#connection-checks');
    const checks = page.locator('#connection-checks');
    await expect(checks.locator('.status.passed')).toBeVisible();
    await expect(checks.locator('.status.failed')).toBeVisible();
});

test('scan committed infrastructure through the repository settings and asset page', async ({ native, page }) => {
    const repository = await native.createRepository({
        'workloads.yaml': 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: fixture-workload\n  namespace: production\n',
    });
    await bootstrap(page, native);
    native.startWorker();
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Fixture infrastructure');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByLabel('Repository role').selectOption('infrastructure');
    await page.getByLabel('Canonical HTTPS Git URL').fill('https://git.example.test/team/infrastructure.git');
    await page.getByLabel('Kubernetes context').fill('fixture-context');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const row = page.locator('.asset-row').filter({ hasText: 'Fixture infrastructure' });
    await expect.poll(async () => {
        await page.reload();
        return await row.getByRole('link', { name: 'View asset' }).count();
    }, { timeout: 15_000 }).toBe(1);
    await row.getByRole('button', { name: 'Scan now' }).click();
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Repository role')).toHaveValue('infrastructure');
    await expect(page.getByLabel('Kubernetes context')).toHaveValue('fixture-context');
    await expect(page.getByLabel('Canonical HTTPS Git URL')).toHaveValue('https://git.example.test/team/infrastructure.git');
    await row.getByRole('link', { name: 'View asset' }).click();
    const report = page.getByRole('region', { name: 'Infrastructure declarations' });
    await expect.poll(async () => {
        await page.reload();
        return await report.getByText('Deployment · fixture-workload').count();
    }, { timeout: 15_000 }).toBe(1);
    await expect(report.getByText('Declared only')).toBeVisible();

    await native.commitRepositoryFile(repository, 'workloads.yaml',
        'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: updated-workload\n  namespace: production\n');
    await page.getByRole('button', { name: 'Scan now' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Scan queued.' })).toBeVisible();
    await expect.poll(async () => {
        await page.reload();
        return await report.getByText('Deployment · updated-workload').count();
    }, { timeout: 15_000 }).toBe(1);
    await expect(report.getByText('Deployment · fixture-workload')).toHaveCount(0);

});

test('collect Linux packages and Docker inventory through managed SSH', async ({ native, page }) => {
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only',
    }, 'ssh');
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/linux-hosts');
    await page.getByLabel('Name', { exact: true }).fill('SSH fixture scope');
    await page.getByLabel('SSH destination').fill('fixture@vm.example.test');
    await page.getByLabel('SSH port', { exact: true }).fill('2222');
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    await page.getByLabel(/^Docker inventory/).selectOption('1');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    const host = page.locator('.asset-row').filter({ hasText: 'SSH fixture scope' });
    await expect(host).toContainText('queued');

    native.startWorker();
    const waitForResult = async message => {
        await expect.poll(async () => {
            await page.reload();
            return await host.textContent();
        }, { timeout: 15_000 }).toContain(message);
    };
    await waitForResult('Linux package inventory collected.');
    const inventory = await host.getByRole('link', { name: 'View inventory', exact: true }).getAttribute('href');
    await host.getByRole('button', { name: 'Scan APT packages', exact: true }).click();
    await waitForResult('0 findings from the APT package scan.');
    await host.getByRole('button', { name: 'Collect Docker inventory', exact: true }).click();
    await waitForResult('1 Docker container inventoried.');
    const dockerInventory = await host.getByRole('link', { name: 'View Docker inventory', exact: true }).getAttribute('href');
    await page.goto(native.origin + '/app/queue?inventory_q=SSH+fixture+scope#inventory-jobs');
    const job = page.getByRole('row').filter({ hasText: 'SSH fixture scope' });
    await expect(job).toContainText('1 Docker container inventoried.');
    await page.goto(native.origin + inventory);
    await expect(page.getByRole('heading', { name: 'fixture@vm.example.test', exact: true })).toBeVisible();
    const sbom = await page.getByRole('link', { name: 'Download SBOM' }).getAttribute('href');
    const report = await page.request.get(native.origin + sbom);
    expect(report.ok()).toBe(true);
    expect((await report.json()).components).toContainEqual({ name: 'bash', version: '5.2', purl: 'pkg:deb/debian/bash@5.2' });
    await page.goto(native.origin + dockerInventory);
    await expect(page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: 'ssh-fixture-container' })).toBeVisible();

    await page.goto(native.origin + '/settings/linux-hosts');
    await host.getByRole('button', { name: 'Discover delivery services', exact: true }).click();
    await waitForResult('2 delivery candidates observed.');
    await page.getByRole('link', { name: 'Delivery discovery results' }).click();
    const registry = page.locator('#discovered-candidates li').filter({ hasText: 'vm.example.test:5000' });
    await expect(registry).toContainText('Running Docker container');
    const registryForm = await registry.locator('form').evaluate(form => Object.fromEntries(new FormData(form)));
    const jenkins = page.locator('#discovered-candidates li').filter({ hasText: 'jenkins.service' });
    await jenkins.getByText('Configure connection', { exact: true }).click();
    await jenkins.getByLabel('Managed credential reference').fill('fixture:jenkins');
    await jenkins.getByRole('button', { name: 'Save connection' }).click();
    await expect(jenkins).toContainText('Saved connection');
    await expect(page.locator('#jenkins-credentials')).toContainText('fixture:jenkins');

    await ssh.disableDockerProbe();
    await page.goto(native.origin + '/settings/linux-hosts');
    await host.getByRole('button', { name: 'Discover delivery services', exact: true }).click();
    await waitForResult('1 delivery candidates observed. Docker metadata was unavailable.');
    await page.getByRole('link', { name: 'Delivery discovery results' }).click();
    await expect(registry).toContainText('Previous observation');
    await expect(registry.getByText('Configure connection')).toHaveCount(0);
    const stale = await page.request.post(native.origin + '/settings/delivery-discovery', {
        form: { ...registryForm, reference: 'fixture:registry' },
    });
    expect(stale.status()).toBe(422);
});

test('approve an APT package update and recover independent SSH verification', async ({ native, page }) => {
    await bootstrap(page, native);
    await native.stubLinuxSsh();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only',
    }, 'ssh');
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/linux-hosts');
    await page.getByLabel('Name', { exact: true }).fill('Package update fixture');
    await page.getByLabel('SSH destination').fill('fixture@vm.example.test');
    await page.getByLabel('SSH port', { exact: true }).fill('2222');
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    await page.getByLabel('Enable approved APT package updates').check();
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    native.startWorker();
    const host = page.locator('.asset-row').filter({ hasText: 'Package update fixture' });
    await expect.poll(async () => {
        await page.reload();
        return host.textContent();
    }, { timeout: 15_000 }).toContain('Linux package inventory collected.');
    await host.getByRole('link', { name: 'View inventory', exact: true }).click();
    const updates = page.locator('#package-updates');
    await updates.getByLabel('Installed package').fill('bash');
    await updates.getByRole('button', { name: 'Prepare update' }).click();
    const version = updates.getByLabel('Confirm target version');
    await expect(version).toBeVisible({ timeout: 15000 });
    await version.fill('5.4');
    await updates.getByLabel(/I reviewed the package change/).check();
    await updates.getByRole('button', { name: 'Approve and update' }).click();
    await expect(updates.getByRole('alert')).toContainText('Confirm the exact target version');
    await version.fill('5.3');
    await updates.getByRole('button', { name: 'Approve and update' }).click();
    const verify = updates.getByRole('button', { name: 'Verify installed version' });
    await expect(verify).toBeVisible({ timeout: 15000 });
    await verify.click();
    await expect(updates).toContainText('A fresh SSH check confirmed the approved package version.', { timeout: 15000 });
    await expect(updates).toContainText('Observed after update');
    await updates.getByRole('button', { name: 'Scan host vulnerabilities' }).click();
    await expect(updates.getByText('Host vulnerability scan complete', { exact: true })).toBeVisible({ timeout: 15000 });
    await updates.getByRole('link', { name: 'Update history' }).click();
    await page.getByRole('link', { name: 'bash', exact: true }).click();
    const events = page.locator('#recorded-package-events');
    await expect(events).toContainText('Approved and queued');
    await expect(events).toContainText('A fresh SSH check confirmed the approved package version.');
    await expect(events).toContainText('browser-admin');
    await expect(events).toContainText('worker');
});

test('import Ansible inventory without replacing existing SSH connections', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/linux-hosts');

    const upload = async (name, buffer) => {
        await page.getByLabel('Ansible inventory file').setInputFiles({
            name, mimeType: 'text/plain', buffer: Buffer.from(buffer),
        });
        await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    };

    await upload('aliased.yaml', 'all: &group {hosts: {alpha: null}}\nweb: *group\n');
    await expect(page.getByRole('alert')).toContainText('Upload static Ansible YAML or a JSON export');
    await page.getByLabel('Inventory group').fill('web');
    await page.getByLabel('Default SSH user').fill('fixture');
    await page.getByLabel('Default managed SSH credential').fill('vault:default-ssh');
    await upload('inventory.yaml', `
all:
  vars:
    ansible_port: 2222
  children:
    web:
      children:
        frontend:
          hosts:
            alpha:
              ansible_host: web-1.example.invalid
              patchrocket_credential: vault:alpha-ssh
            local:
              ansible_connection: local
    backend:
      hosts:
        excluded:
          ansible_host: backend.example.invalid
`);
    await expect(page.getByText('Imported 1 Linux host. 0 already existed and 1 had unsupported or incomplete SSH settings.')).toBeVisible();
    const alpha = page.locator('.asset-row').filter({ hasText: 'alpha' });
    await expect(alpha).toContainText('fixture@web-1.example.invalid');
    await expect(alpha).toContainText('Groups frontend, web');
    await expect(page.getByText('excluded', { exact: true })).toHaveCount(0);

    await upload('inventory.json', JSON.stringify({
        _meta: { hostvars: {
            alias: { ansible_host: 'WEB-1.example.invalid', ansible_user: 'fixture', ansible_port: 2400 },
            beta: { ansible_host: 'web-2.example.invalid', ansible_user: 'fixture' },
        } },
        all: { children: ['web'] },
        web: { hosts: ['alias', 'beta'] },
    }));
    await expect(page.getByText('Imported 1 Linux host. 1 already existed and 0 had unsupported or incomplete SSH settings.')).toBeVisible();
    const beta = page.locator('.asset-row').filter({ hasText: 'beta' });
    await expect(beta).toContainText('Managed SSH credential required');
    await expect(beta.getByRole('button', { name: 'Collect inventory' })).toBeDisabled();
    await expect(page.getByText('alias', { exact: true })).toHaveCount(0);

    await alpha.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('SSH port', { exact: true })).toHaveValue('2222');
    await expect(page.getByLabel('Managed SSH credential reference', { exact: true })).toHaveValue('vault:alpha-ssh');
});

test('discover a labeled standalone Docker container and its immutable image', async ({ native, page }, testInfo) => {
    if (testInfo.project.metadata.database === 'sqlite') {
        test.skip(!(await native.hasDockerInventoryImage()), 'Docker discovery needs Docker and the fixture image.');
    }
    const container = await native.startDockerInventory();
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/docker-hosts');
    await page.getByLabel('Name', { exact: true }).fill('Docker fixture scope');
    await page.getByLabel('Container label filter').fill(container.label);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const settings = page.locator('.asset-row').filter({ hasText: 'Docker fixture scope' });
    await expect(settings).toContainText('queued');

    native.startWorker();
    await expect.poll(async () => {
        await page.reload();
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain('1 Docker container inventoried.');

    const inventory = await settings.getByRole('link', { name: 'View inventory' }).getAttribute('href');
    await page.goto(native.origin + '/app/queue?inventory_q=Docker+fixture+scope#inventory-jobs');
    const job = page.getByRole('row').filter({ hasText: 'Docker fixture scope' });
    await expect(job).toContainText('Complete');
    await expect(job).toContainText('1 Docker container inventoried.');
    await page.goto(native.origin + inventory);
    await page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: container.name }).click();
    await expect(page.getByRole('heading', { name: container.name, exact: true })).toBeVisible();
    await expect(page.getByText(container.digest, { exact: true }).first()).toBeVisible();
    await page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: 'postgres:16-alpine' }).click();
    await expect(page.getByRole('heading', { name: 'postgres:16-alpine', exact: true })).toBeVisible();

    await page.goto(native.origin + '/settings/docker-hosts');
    await settings.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Container label filter')).toHaveValue(container.label);
    await page.getByLabel('Docker context').fill('patchrocket-missing-context-' + container.name);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        await page.reload();
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain('failed');
    await expect(settings.getByRole('link', { name: 'View inventory' })).toHaveCount(0);
    await page.goto(native.origin + inventory);
    await expect(page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: container.name })).toBeVisible();

    await page.goto(native.origin + '/app/queue?inventory_q=Docker+fixture+scope#inventory-jobs');
    await expect(job).toContainText('Failed');
    await job.getByRole('link', { name: 'Review discovery for Docker fixture scope' }).click();
    await expect(page.getByRole('link', { name: 'Edit Docker fixture scope' })).toHaveAttribute('href', /^\/settings\/docker-hosts\?edit=/);
    await page.getByRole('link', { name: 'Edit Docker fixture scope' }).click();
    await page.getByLabel('Docker context').clear();
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        await page.reload();
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain('1 Docker container inventoried.');
    await expect(settings.getByRole('link', { name: 'View inventory' })).toHaveAttribute('href', inventory);
    await page.goto(native.origin + inventory);
    await expect(page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: container.name })).toBeVisible();
});

test.describe('seeded remediation preview', () => {
    test.use({ fixtureScenario: 'remediation-timeline' });

    test('signs in with a fixture account and opens the seeded remediation', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + 'a'.repeat(24) + '#execution-timeline');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.getByRole('heading', { name: 'Execution timeline' })).toBeVisible();
        await expect(page.getByText('Fixture failed check', { exact: true })).toBeVisible();
    });
});

test.describe('seeded queue transports', () => {
    test.use({ fixtureScenario: 'queue-transports' });

    test('shows a worker heartbeat and queued work from Rust records', async ({ native, page }) => {
        await page.goto(native.origin + '/app/queue#transports');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.getByRole('rowheader', { name: /^fixture-inventory-worker / })).toBeVisible();
        const queues = page.getByRole('region', { name: 'Queues', exact: true });
        await expect(queues.getByText('1 recently seen', { exact: true })).toBeVisible();
        await expect(queues.getByText('1 ready · 1 delayed · 0 claimed', { exact: true })).toBeVisible();
        await expect(queues.getByText('1 eligible for redelivery', { exact: true })).toBeVisible();
    });
});

test.describe('seeded registry cleanup history', () => {
    test.use({ fixtureScenario: 'registry-cleanup-history' });

    test('shows the oldest request on the final history page', async ({ native, page }) => {
        await page.goto(native.origin + '/settings/registry-cleanup?cleanup_page=5#cleanup-requests');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.locator('#cleanup-requests')).toContainText('fixture/review_app');
    });

    test('requires exact cleanup approval and fails when the credential is unavailable', async ({ native, page }) => {
        await page.goto(native.origin + '/settings/registry-cleanup');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await page.getByLabel('Registry host', { exact: true }).fill('registry-cleanup.example.invalid');
        await page.getByLabel('Registry API').selectOption('oci');
        await page.getByLabel('Managed cleanup credential').fill('fixture:missing');
        await page.getByRole('button', { name: 'Save registry cleanup settings' }).click();
        await expect(page.getByRole('button', { name: 'Disable cleanup' })).toBeVisible();

        const asset = createHash('sha256').update('image/cleanup-candidate').digest('hex');
        await page.goto(native.origin + '/settings/registry-cleanup?asset=' + asset + '#cleanup-artifact');
        await page.getByRole('button', { name: 'Request cleanup', exact: true }).click();
        const request = page.getByRole('region', { name: 'Cleanup request', exact: true });
        await expect(request).toContainText('Awaiting approval');
        const id = new URL(page.url()).searchParams.get('request');
        const approvalForm = request.locator('form[action$="/approve"]');
        const token = await approvalForm.locator('[name="_token"]').inputValue();
        const rejected = await page.request.post(native.origin + '/settings/registry-cleanup/approve', {
            form: { _token: token, id, digest: 'sha256:' + 'b'.repeat(64), reviewed: '1' },
        });
        expect(rejected.status()).toBe(422);
        await request.getByLabel('Confirm digest').fill('sha256:' + 'a'.repeat(64));
        await request.getByRole('checkbox').check();
        await request.getByRole('button', { name: 'Approve artifact deletion' }).click();
        await expect(request).toContainText('Queued');

        native.startWorker();
        await expect.poll(async () => {
            await page.reload();
            await expect(request).toBeVisible();
            return request.textContent();
        }, { timeout: 15_000 }).toContain('Could not load the managed registry cleanup credential.');
        await expect(request).toContainText('Failed');
    });

});

test.describe('seeded delivery discovery', () => {
    test.use({ fixtureScenario: 'delivery-discovery' });

    test('shows provider and fleet observations in Settings', async ({ native, page }) => {
        await page.goto(native.origin + '/settings/delivery-discovery#discovered-candidates');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const observations = page.locator('#discovered-candidates');
        await expect(observations.getByRole('heading', { name: 'Fixture West Fleet' })).toBeVisible();
        await expect(observations.getByText('known-eks', { exact: true })).toBeVisible();
    });
});

test.describe('seeded release rollout', () => {
    test.use({ fixtureScenario: 'release-rollout' });

    test('separates a waiting Kubernetes rollout from verified release evidence', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + '9'.repeat(24) + '#release-tracking');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await expect(release).toContainText('Waiting for Kubernetes rollout verification.');
        await expect(release).toContainText('Kubernetes has yet to observe the current Deployment generation.');

        await page.goto(native.origin + '/remediations/' + 'e'.repeat(24) + '#release-tracking');
        await expect(release).toContainText('Verified the release running in every ready replica.');
    });
});

test.describe('seeded finding targets', () => {
    test.use({ fixtureScenario: 'finding-targets' });

    test('lists distinct lockfiles for the same package and advisory', async ({ native, page }) => {
        await page.goto(native.origin + '/findings?advisory=PP-TARGET-FIXTURE&observation=all#vulnerability-results');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const results = page.locator('#vulnerability-results');
        await expect(results).toContainText('services/paymentsX100%/composer.lock');
        await expect(results).toContainText('services/payments_100X/composer.lock');
        await expect(results).toContainText('services/payments_100%/composer.lock');
    });
});

test.describe('seeded release queue', () => {
    test.use({ fixtureScenario: 'release-queue' });

    test('finds the tracked release with literal percent and underscore characters', async ({ native, page }) => {
        await page.goto(native.origin + '/app/queue?release_state=blocked&release_q=Payments_100%25#release-trackers');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const results = page.locator('#release-trackers');
        await expect(results).toContainText('Payments_100% release');
        await expect(results).toContainText('The Harbor rescan did not clear all selected advisories.');
        await expect(results).not.toContainText('PaymentsX100Y');
    });
});

test.describe('seeded pull request connection', () => {
    test.use({ fixtureScenario: 'pull-request-connection' });

    test('shows the recorded pull request and directs operators to repository settings', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + 'e'.repeat(24) + '#pull-request');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const publication = page.locator('#pull-request');
        await expect(publication.getByRole('link', { name: 'Manage repository connections' })).toBeVisible();
        await expect(publication).toContainText('to check merge status or merge this pull request');
    });
});

for (const [scenario, route, visible, postgresOnly] of [
    ['finding-sources', '/findings/' + createFixtureFindingId(), 'Fixture patch source', false],
    ['finding-history', '/findings/' + fixtureId('/fixture/retry', 'PP-RETRY-FIXTURE', 'fixture/retry', 'composer.lock') + '#remediation-history', 'Fixture retryable preparation', false],
    ['executables', '/binaries?q=logshipper&page=2#executable-results', 'Log shipper · Fixture host 022', false],
    ['executable-builds', '/binaries?q=fixture-runner&page=2#executable-results', 'Fixture runner', false],
    ['vm-package-history', '/app/queue?vm_state=closed#vm-package-jobs', 'Package queue fixture verified', false],
    ['docker-rollout', '/settings/policy#rollout-schedules', 'Fixture scheduled canary', false],
]) {
    test.describe('seeded ' + scenario, () => {
        test.use({ fixtureScenario: scenario });
        test('renders the fixture in the dashboard', async ({ native, page }, testInfo) => {
            test.skip(postgresOnly && testInfo.project.metadata.database !== 'postgres', 'This dashboard view uses PostgreSQL.');
            await page.goto(native.origin + route);
            await page.getByLabel('Username').fill('fixture-admin');
            await page.getByLabel('Password', { exact: true }).fill(native.password);
            await page.getByRole('button', { name: 'Sign in' }).click();
            await expect(page.getByText(visible, { exact: true }).first()).toBeVisible();
            if (scenario === 'executable-builds') {
                await page.getByRole('link', { name: 'Build attempts for Fixture runner' }).click();
                await expect(page.getByRole('link', { name: 'Matching installation build', exact: true })).toBeVisible();
            } else if (scenario === 'vm-package-history') {
                await page.getByRole('link', { name: visible, exact: true }).click();
                await page.getByRole('link', { name: 'Update history' }).click();
                await expect(page.getByRole('region', { name: 'Package update attempts' })).toContainText('Installed version verified');
            }
        });
    });
}

function createFixtureFindingId() {
    const reference = 'registry.example/fixture/patch@sha256:' + 'a'.repeat(64);
    return fixtureId(reference, 'PP-PREPARE-FIXTURE', 'fixture-package', 'Dockerfile', 'image');
}

function fixtureId(key, advisory, pkg, target, kind = 'repository') {
    const asset = createHash('sha256').update(kind + '/' + key).digest('hex');
    return createHash('sha256').update(JSON.stringify([asset, 'Browser test fixture', advisory, pkg, target])).digest('hex');
}

test.describe('release registry guidance', () => {
    test.use({ fixtureScenario: 'release-registry' });

    test('opens the exact registry host and updates the saved credential', async ({ native, page, browser }) => {
        const route = '/remediations/' + '9'.repeat(24) + '#release-tracking';
        await page.goto(native.origin + route);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await expect(release).toContainText('Managed pull credential required for registry.example:5443');
        await release.getByRole('link', { name: 'Configure registry credential' }).click();
        const editor = page.locator('#registry-host-credentials');
        await expect(editor.getByLabel('Registry host')).toHaveValue('registry.example:5443');
        await expect(editor.getByLabel('Managed credential', { exact: true })).toHaveValue('');
        await editor.getByLabel('Managed credential', { exact: true }).fill('fixture:exact-registry');
        await editor.getByRole('button', { name: 'Save host credential' }).click();
        await expect(editor.getByText('fixture:exact-registry', { exact: true })).toBeVisible();

        await page.goto(native.origin + route);
        await expect(release).toContainText('Managed pull credential configured for registry.example:5443');
        const detail = await page.request.get(native.origin + route.replace('#release-tracking', '').replace('/remediations/', '/api/remediations/'));
        expect(await detail.text()).not.toContain('fixture:exact-registry');

        const viewer = await browser.newContext();
        try {
            const tab = await viewer.newPage();
            await tab.goto(native.origin + route);
            await tab.getByLabel('Username').fill('fixture-viewer');
            await tab.getByLabel('Password', { exact: true }).fill(native.password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            await expect(tab.getByRole('region', { name: 'Release tracking', exact: true })).toBeVisible();
            await expect(tab.getByText('Managed pull credential configured for', { exact: false })).toHaveCount(0);
        } finally {
            await viewer.close();
        }
    });
});

test.describe('release delivery guidance', () => {
    test.use({ fixtureScenario: 'release-delivery' });

    test('links the checked Application namespace to the saved cluster settings', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + 'e'.repeat(24) + '#release-tracking');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await expect(release).toContainText('Configured Application namespace argocd-old');
        await expect(release).toContainText('The checked manifest declares Application namespace argocd-release');
        await release.getByRole('link', { name: 'Open Argo CD settings for this cluster' }).click();
        await expect(page.getByLabel('Argo CD Application namespace')).toHaveValue('argocd-old');
    });
});

test.describe('release Jenkins guidance', () => {
    test.use({ fixtureScenario: 'release-rollout' });

    test('opens and removes the matching Jenkins server credential', async ({ native, page }) => {
        const route = '/remediations/' + '9'.repeat(24) + '#release-tracking';
        await page.goto(native.origin + route);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await release.getByRole('link', { name: 'Configure Jenkins server' }).click();
        const editor = page.locator('#jenkins-credentials');
        await expect(editor.getByLabel('Jenkins base URL')).toHaveValue('https://jenkins.example');
        await editor.getByLabel('Managed credential reference').fill('fixture:jenkins-server');
        await editor.getByRole('button', { name: 'Save Jenkins credential' }).click();
        await expect(editor.getByText('fixture:jenkins-server', { exact: true })).toBeVisible();

        await page.goto(native.origin + route);
        await expect(release).toContainText('Jenkins uses the credential for https://jenkins.example');
        await release.getByRole('link', { name: 'Edit matching Jenkins server' }).click();
        await expect(editor.getByLabel('Managed credential reference')).toHaveValue('fixture:jenkins-server');
        await editor.getByRole('button', { name: 'Remove', exact: true }).click();
        await expect(editor.getByText('fixture:jenkins-server', { exact: true })).toHaveCount(0);
        await page.goto(native.origin + route);
        await expect(release.getByRole('link', { name: 'Configure Jenkins server' })).toBeVisible();
    });
});

test.describe('inline release tracker settings', () => {
    test.use({ fixtureScenario: 'release-queue' });

    test('configures a published release and rejects a stale settings edit', async ({ native, page }) => {
        const path = '/remediations/' + '6'.repeat(24);
        await page.goto(native.origin + path + '#release-tracking');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await release.getByLabel('Bitbucket credential reference').fill('fixture:bitbucket-read');
        await release.getByLabel('Jenkins job URL').fill('https://jenkins.example/job/new-release');
        await release.getByLabel('Registry pull credential override').fill('fixture:pull-original');
        const stale = await release.locator('form').evaluate(form => Object.fromEntries(new FormData(form)));
        await release.getByRole('button', { name: 'Save tracking settings' }).click();
        await expect(release.getByText('Tracking settings saved.', { exact: true })).toBeVisible();
        await expect(release.getByText('Waiting for a release check with the saved settings.', { exact: false })).toBeVisible();

        const result = await page.request.post(native.origin + path + '/tracking', {
            multipart: { ...stale, operation: 'save', registry_credential: 'fixture:stale-pull' },
        });
        expect(result.status()).toBe(409);
        expect((await result.json()).code).toBe('release_tracking_settings_conflict');

        await release.getByRole('button', { name: 'Pause', exact: true }).click();
        await expect(release.getByText('Polling paused.', { exact: true })).toBeVisible();
        const summary = release.getByText('Tracking settings', { exact: true });
        if (!(await release.getByLabel('Registry pull credential override').isVisible())) await summary.click();
        await expect(release.getByLabel('Registry pull credential override')).toHaveValue('fixture:pull-original');
        await release.getByLabel('Registry pull credential override').fill('fixture:pull-current');
        await release.getByRole('button', { name: 'Save tracking settings' }).click();
        await expect(release.getByText('Tracking settings saved.', { exact: true })).toBeVisible();
        await expect(release.getByText('Polling paused.', { exact: true })).toBeVisible();
        await page.reload();
        await release.getByText('Tracking settings', { exact: true }).click();
        await expect(release.getByLabel('Registry pull credential override')).toHaveValue('fixture:pull-current');
    });
});

test.describe('release workload suggestions', () => {
    test.use({ fixtureScenario: 'release-delivery' });

    test('prefills one observed workload and leaves an ambiguous workload unset', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + '6'.repeat(24) + '#release-tracking');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await expect(release).toContainText('Review the suggested settings');
        await expect(release.getByLabel('Bitbucket credential reference')).toHaveValue('fixture:repository');
        await expect(release.getByLabel('Jenkins job URL')).toHaveValue('https://jenkins.example/ci/job/web-service');
        await expect(release.getByLabel('Argo CD file in the infra repo')).toHaveValue('argocd/web.yaml');
        await expect(release.getByLabel('Kubernetes connection').locator('option:checked')).toHaveText('Fixture exact release workload scope');
        await expect(release.getByLabel('Workload namespace')).toHaveValue('web-apps');
        await expect(release.getByLabel('Deployment', { exact: true })).toHaveValue('web-service');
        await expect(release.getByLabel('Container', { exact: true })).toHaveValue('web');
        await expect(release.getByText('Waiting for a release check with the saved settings.', { exact: false })).toHaveCount(0);

        await page.goto(native.origin + '/remediations/' + '5'.repeat(24) + '#release-tracking');
        await expect(release.getByLabel('Bitbucket credential reference')).toHaveValue('fixture:repository');
        await expect(release.getByLabel('Kubernetes connection')).toHaveValue('');
        await expect(release.getByLabel('Container', { exact: true })).toHaveValue('');
    });
});

test.describe('release history suggestions', () => {
    test.use({ fixtureScenario: 'release-rollout' });

    test('reuses verified tracker inputs for the same source and image repository', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + '6'.repeat(24) + '#release-tracking');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await expect(release.getByLabel('Bitbucket credential reference')).toHaveValue('fixture:repository');
        await expect(release.getByLabel('Jenkins job URL')).toHaveValue('https://jenkins.example/job/fixture');
        await expect(release.getByLabel('Argo CD Application', { exact: true })).toHaveValue('web');
        await expect(release.getByLabel('Workload namespace')).toHaveValue('fixture');
    });
});

test.describe('native inventory onboarding', () => {
    test.use({ fixtureScenario: 'first-discovery-failure' });

    test('retries discovery from the checklist and follows a recovered repository into inventory', async ({ native, page, browser }) => {
        await page.goto(native.origin);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await page.getByRole('link', { name: 'Resolve inventory discovery' }).click();
        const checklist = page.getByRole('region', { name: 'Inventory discovery' });
        const source = checklist.getByRole('row').filter({ hasText: 'First source checkout' });
        const retry = source.getByRole('button', { name: 'Retry discovery for First source checkout' });
        await expect(source).toContainText('Repository path does not exist.');
        await source.getByRole('link', { name: 'View latest job for First source checkout' }).click();
        await page.getByRole('link', { name: 'Review discovery for First source checkout' }).click();
        await expect(retry).toBeVisible();
        expect(await page.request.post(native.origin + '/settings/onboarding-discover', {
            form: { id: new URL(page.url()).searchParams.get('connection'), _token: 'invalid' },
        }).then(response => response.status())).toBe(403);
        await retry.click();
        await expect(source.getByText('Queued', { exact: true })).toBeVisible();

        native.startWorker();
        const statusUrl = native.origin + '/api/settings/getting-started';
        await expect.poll(async () => {
            const response = await page.request.get(statusUrl);
            return (await response.json()).discovery.find(row => row.name === 'First source checkout')?.job?.status;
        }, { timeout: 15_000 }).toBe('failed');
        await page.getByRole('button', { name: 'Refresh checklist' }).click();
        await expect(retry).toBeVisible();

        const repo = await native.createRepository();
        await source.getByRole('link', { name: 'Edit First source checkout' }).click();
        await page.getByLabel('Absolute checkout path').fill(repo);
        await page.getByRole('button', { name: 'Save and discover' }).click();
        await expect.poll(async () => {
            const response = await page.request.get(statusUrl);
            return (await response.json()).discovery.find(row => row.name === 'First source checkout')?.discovery?.status;
        }, { timeout: 15_000 }).toBe('complete');
        await page.goto(native.origin + '/settings/getting-started?discovery_result=complete#getting-started-discovery');
        await source.getByRole('link', { name: 'Open discovered asset for First source checkout' }).click();
        await expect(page.getByRole('heading', { name: 'source', exact: true })).toBeVisible();

        const viewer = await browser.newContext();
        try {
            const tab = await viewer.newPage();
            await tab.goto(native.origin + '/login');
            await tab.getByLabel('Username').fill('fixture-viewer');
            await tab.getByLabel('Password', { exact: true }).fill(native.password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            expect((await tab.request.get(statusUrl)).status()).toBe(403);
        } finally {
            await viewer.close();
        }
    });
});

test.describe('traced Docker base preparation', () => {
    test.use({ fixtureScenario: 'docker-base-preparation' });

    test('queues a traced Docker base candidate from the finding and records a missing checkout', async ({ native, page }) => {
        const image = createHash('sha256').update('image/docker-base-image').digest('hex');
        const finding = createHash('sha256')
            .update(JSON.stringify([image, 'Trivy', 'PATCHROCKET-FIXTURE', 'sample', 'fixture']))
            .digest('hex');
        await page.goto(native.origin + '/findings/' + finding);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.getByLabel('Source branch')).toHaveValue('main');
        await page.getByLabel('Current base image').fill('debian:12');
        await page.getByLabel('Replacement image with digest').fill('docker.io/library/debian:12@sha256:' + 'c'.repeat(64));
        await page.getByRole('button', { name: 'Queue patch', exact: true }).click();
        await expect(page).toHaveURL(/\/remediations\/[0-9a-f]{24}\?.*#execution-timeline$/);
        native.startWorker();
        await expect.poll(async () => {
            await page.reload();
            return page.locator('#execution-timeline').innerText();
        }, { timeout: 15_000 }).toContain('The chosen branch is unavailable in the configured checkout.');
        const original = new URL(page.url()).pathname;
        await page.getByRole('button', { name: 'Retry preparation' }).click();
        await expect(page).toHaveURL(url => url.pathname !== original && url.pathname.startsWith('/remediations/'));
    });
});
