import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { access, mkdir, readFile, symlink, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test, expect } from './native-fixture.js';

const adminPassword = 'browser-fixture-admin-password';
const viewerPassword = 'browser-fixture-viewer-password';

async function waitForWorkerInstallation(page, settings, directory, sqlite) {
    const identityPath = join(directory, sqlite ? 'worker-id' : 'var/worker-id');
    const readIdentity = () => readFile(identityPath, 'utf8').then(value => value.trim(), () => '');
    await expect.poll(readIdentity, { timeout: 15_000 }).toMatch(/^[a-f0-9]{32}$/);
    const installation = await readIdentity();
    const available = page.getByRole('region', { name: 'Default', exact: true })
        .locator('a[href*="worker_installation=' + installation + '"]');
    await expect.poll(async () => {
        await page.goto(settings);
        return available.count();
    }, { timeout: 15_000 }).toBe(1);
    return installation;
}

async function reloadDashboard(page) {
    const url = page.url();
    try {
        await page.reload();
    } catch (error) {
        // Chromium can detach during navigation or interrupt it when the lab changes a Docker network.
        if (page.isClosed() || !/Page.reload\): Not attached to an active page|net::ERR_NETWORK_CHANGED/.test(error.message)) throw error;
        await page.goto(url);
    }
    await page.locator('#dashboard-loading').waitFor({ state: 'detached' });
}

async function openFixturePage(page, url) {
    for (let attempt = 0; ; attempt += 1) {
        try {
            await page.goto(url);
            return;
        } catch (error) {
            // A network change can leave Chromium committing its own error page.
            const interrupted = error.message.includes('net::ERR_NETWORK_CHANGED')
                || (attempt > 0 && error.message.includes('interrupted by another navigation to "chrome-error://chromewebdata/"'));
            if (!interrupted || attempt === 2) throw error;
            await new Promise(resolve => setTimeout(resolve, 250));
        }
    }
}

async function bootstrap(page, native) {
    await openFixturePage(page, native.origin);
    await expect(page.getByRole('heading', { name: 'Set up dashboard access' })).toBeVisible();
    const expiry = page.getByText('The setup code expires at', { exact: false }).locator('time');
    const expiryTime = Date.parse(await expiry.getAttribute('datetime'));
    expect(expiryTime).toBeGreaterThan(Date.now());
    expect(expiryTime).toBeLessThanOrEqual(Date.now() + 30 * 60_000);
    await page.getByLabel('One-time setup code').fill(native.setupCode);
    await page.getByLabel('Username').fill('browser-admin');
    await page.getByLabel('Password', { exact: true }).fill(adminPassword);
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await expect(page).toHaveURL(native.origin + '/settings/getting-started');
    await expect(page.getByRole('heading', { name: 'Installation checks' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Start with a repository' })).toBeVisible();
    await page.getByRole('link', { name: 'Open overview' }).click();
    await expect(page).toHaveURL(native.origin + '/');
    await expect(page.getByRole('heading', { name: 'Scan coverage' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Priority findings' })).toBeVisible();
}

async function withAuditReviewer(page, native, filters, verify) {
    await page.goto(native.origin + '/app/users?add=1');
    await page.getByLabel('Username').fill('audit-review-fixture');
    await page.getByLabel('Password', { exact: true }).fill(viewerPassword);
    await page.getByRole('checkbox', { name: 'View and export operational audit' }).check();
    await page.getByRole('button', { name: 'Create user' }).click();
    await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
    const reviewer = await page.context().browser().newPage();
    try {
        await reviewer.goto(native.origin + '/login');
        await reviewer.getByLabel('Username').fill('audit-review-fixture');
        await reviewer.getByLabel('Password', { exact: true }).fill(viewerPassword);
        await reviewer.getByRole('button', { name: 'Sign in' }).click();
        await expect(reviewer).toHaveURL(native.origin + '/');
        await reviewer.goto(native.origin + '/settings/audit?' + new URLSearchParams(filters));
        const exportPath = await reviewer.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const csv = await (await reviewer.request.get(native.origin + exportPath)).text();
        await verify(reviewer, csv);
    } finally {
        await reviewer.close();
    }
}

test.describe('Argo CD sync history', () => {
    test.use({ fixtureScenario: 'argo-sync-history' });

    test('links the application observation and scoped audit in both directions', async ({ native, page }) => {
        const asset = createHash('sha256').update('argo-application/fixture-production').digest('hex');
        const path = '/assets/' + asset + '#gitops';
        await page.goto(native.origin + path);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const observation = page.getByRole('region', { name: 'GitOps' });
        await expect(observation).toContainText('Sync OutOfSync');
        await expect(observation).toContainText('Latest sync operation · Succeeded');
        await expect(observation.getByRole('link', { name: /production\/pin.yaml/ })).toHaveAttribute(
            'href', 'https://github.com/fixture/keystone-deploy/blob/' + 'b'.repeat(40) + '/production/pin.yaml'
        );
        await expect(observation).toContainText('Values source could not be resolved');
        await expect(observation.getByRole('row', { name: /charts\.example\.test/ }))
            .toContainText('Application Helm parameter image.tag candidate');
        await expect(observation.getByRole('row', { name: /bitbucket\.org/ }))
            .toContainText('Application Kustomize image override shop=registry.example.test/team/shop:next');
        await expect(observation).toContainText('fixture-release-operator');
        await observation.getByRole('link', { name: 'View sync audit' }).click();
        await expect(page).toHaveURL(native.origin + '/settings/audit?kind=argo_sync_observed&target=' + asset);
        const event = page.getByRole('listitem').filter({ hasText: 'Argo CD sync observed' });
        await expect(event).toContainText('fixture-release-operator');
        await expect(event).toContainText('a'.repeat(40));
        await event.getByRole('link', { name: 'Fixture production' }).click();
        await expect(page).toHaveURL(native.origin + path);
        await expect(observation).toBeVisible();
    });
});

test('records an Argo Kustomize target mapping in repository Settings and Audit', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/connections');
    const form = page.locator('form').filter({ has: page.getByRole('button', { name: 'Save and discover', exact: true }) });
    await form.getByLabel('Name', { exact: true }).fill('Argo source fixture');
    await form.getByLabel('Absolute checkout path').fill('/fixture/argo-source');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect(page.locator('.asset-row').filter({ hasText: 'Argo source fixture' })).toBeVisible();
    await page.goto(native.origin + '/settings/connections');
    await form.getByLabel('Name', { exact: true }).fill('Argo deployment fixture');
    await form.getByLabel('Absolute checkout path').fill('/fixture/argo-deploy');
    await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await form.getByLabel('Kubernetes context').fill('fixture-production');
    await form.getByLabel('Repository subdirectory').fill('cluster');
    await page.getByText('Argo Kustomize target mapping', { exact: true }).click();
    await form.getByLabel('Argo source repository').selectOption({ label: 'Argo source fixture' });
    const fields = {
        'Argo Application file': 'cluster/apps/shop.yaml', 'Argo target namespace': 'production',
        'Argo target Deployment': 'shop', 'Argo target container': 'app',
    };
    for (const [label, value] of Object.entries(fields)) await form.getByLabel(label).fill(value);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const row = page.locator('.asset-row').filter({ hasText: 'Argo deployment fixture' });
    const auditPath = await row.getByRole('link', { name: 'Argo Kustomize mapping audit' }).getAttribute('href');
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(form.getByLabel('Argo source repository').locator('option:checked')).toHaveText('Argo source fixture');
    for (const [label, value] of Object.entries(fields)) await expect(form.getByLabel(label)).toHaveValue(value);
    await form.getByLabel('Argo Application file').fill('other/shop.yaml');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Application file in scope' })).toBeVisible();
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(form.getByLabel('Argo Application file')).toHaveValue(fields['Argo Application file']);
    await form.getByLabel('Argo source repository').selectOption('');
    for (const label of Object.keys(fields)) await form.getByLabel(label).fill('');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect(row.getByRole('link', { name: 'Argo Kustomize mapping audit' })).toHaveCount(0);
    await page.goto(native.origin + auditPath);
    const events = page.getByRole('listitem').filter({ hasText: 'Argo Kustomize mapping changed' });
    await expect(events).toHaveCount(2);
    await expect(events.filter({ hasText: 'Added fixture-production' })).toContainText('cluster/apps/shop.yaml');
    await expect(events.filter({ hasText: 'Removed fixture-production' })).toContainText('cluster/apps/shop.yaml');
});

test('records an Argo Helm target mapping in repository Settings and Audit', async ({ native, page }) => {
    await bootstrap(page, native);
    const connections = native.origin + '/settings/connections';
    const save = page.getByRole('button', { name: 'Save and discover', exact: true });
    const form = page.locator('form').filter({ has: save });
    for (const [name, path] of [['Chart fixture', '/fixture/helm-chart'], ['Values fixture', '/fixture/helm-values']]) {
        await page.goto(connections);
        await form.getByLabel('Name', { exact: true }).fill(name);
        await form.getByLabel('Absolute checkout path').fill(path);
        await save.click();
        await expect(page.locator('.asset-row').filter({ hasText: name })).toBeVisible();
    }
    await page.goto(connections);
    await form.getByLabel('Name', { exact: true }).fill('Argo Helm deployment fixture');
    await form.getByLabel('Absolute checkout path').fill('/fixture/helm-deploy');
    await form.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await form.getByLabel('Kubernetes context').fill('fixture-production');
    await form.getByLabel('Repository subdirectory').fill('cluster');
    await form.getByText('Argo Helm target mapping', { exact: true }).click();
    const chart = form.getByLabel('Helm chart repository');
    const values = form.getByLabel('Helm values repository');
    const fields = {
        'Helm Application file': 'cluster/apps/shop.yaml', 'Helm target namespace': 'production',
        'Helm target Deployment': 'shop', 'Helm target container': 'app',
    };
    await chart.selectOption({ label: 'Chart fixture' });
    await values.selectOption({ label: 'Values fixture' });
    for (const [label, value] of Object.entries(fields)) await form.getByLabel(label, { exact: true }).fill(value);
    await save.click();
    const row = page.locator('.asset-row').filter({ hasText: 'Argo Helm deployment fixture' });
    const mappingAudit = row.getByRole('link', { name: 'Argo Helm mapping audit' });
    const auditPath = await mappingAudit.getAttribute('href');
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(chart.locator('option:checked')).toHaveText('Chart fixture');
    await expect(values.locator('option:checked')).toHaveText('Values fixture');
    for (const [label, value] of Object.entries(fields)) await expect(form.getByLabel(label, { exact: true })).toHaveValue(value);

    await values.selectOption({ label: 'Chart fixture' });
    await save.click();
    await expect(page.getByRole('status').filter({ hasText: /distinct|different/i })).toBeVisible();
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(values.locator('option:checked')).toHaveText('Values fixture');
    await form.getByLabel('Helm Application file', { exact: true }).fill('outside/shop.yaml');
    await save.click();
    await expect(page.getByRole('status').filter({ hasText: /Application file in scope/i })).toBeVisible();
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(form.getByLabel('Helm Application file', { exact: true })).toHaveValue(fields['Helm Application file']);

    await chart.selectOption('');
    await values.selectOption('');
    for (const label of Object.keys(fields)) await form.getByLabel(label, { exact: true }).fill('');
    await save.click();
    await expect(mappingAudit).toHaveCount(0);
    await page.goto(native.origin + auditPath);
    const events = page.getByRole('listitem').filter({ hasText: 'Argo Helm mapping changed' });
    await expect(events).toHaveCount(2);
    await expect(events.filter({ hasText: 'Added fixture-production' })).toContainText('cluster/apps/shop.yaml');
    await expect(events.filter({ hasText: 'Removed fixture-production' })).toContainText('cluster/apps/shop.yaml');
});

test('saves and reopens a Helm pin mapping in repository Settings', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Helm deployment fixture');
    await page.getByLabel('Absolute checkout path').fill('/fixture/deploy');
    await page.getByLabel('Repository role').selectOption('infrastructure');
    await page.getByLabel('Kubernetes context').fill('fixture-production');
    await page.getByText('Helm image-pin preparation', { exact: true }).click();
    const fields = {
        'Chart archive path': 'chart.tgz', 'Chart SHA-256': 'sha256:' + 'a'.repeat(64),
        'Helm release': 'shop', 'Namespace': 'production', 'Deployment': 'shop', 'Container': 'app',
        'Shared values path': 'generated.yaml', 'Environment pin file path': 'production.yaml', 'Pin key path': 'pins/shop',
    };
    for (const [label, value] of Object.entries(fields)) await page.getByLabel(label, { exact: true }).fill(value);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const repository = page.locator('.asset-row').filter({ hasText: 'Helm deployment fixture' });
    await repository.getByRole('link', { name: 'Edit', exact: true }).click();
    for (const [label, value] of Object.entries(fields)) {
        await expect(page.getByLabel(label, { exact: true })).toHaveValue(value);
    }
    await page.getByLabel('Chart SHA-256', { exact: true }).fill('sha256:' + 'b'.repeat(64));
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const auditLink = repository.getByRole('link', { name: 'Helm mapping audit' });
    const auditPath = await auditLink.getAttribute('href');
    await auditLink.click();
    const audit = page.getByRole('listitem').filter({ hasText: 'Helm pin mapping changed' });
    await expect(audit.filter({ hasText: 'Previous fixture-production' })).toContainText('sha256:' + 'a'.repeat(64));
    await expect(audit.filter({ hasText: 'Saved fixture-production' })).toContainText('sha256:' + 'b'.repeat(64));
    await page.goto(native.origin + '/settings/connections');
    await repository.getByRole('button', { name: 'Remove', exact: true }).click();
    await expect(repository).toHaveCount(0);
    await page.goto(native.origin + auditPath);
    await expect(audit.filter({ hasText: 'Removed fixture-production' })).toContainText('browser-admin');
    await expect(audit).toHaveCount(3);
});

test('loads dashboard screens on demand and can retry a failed screen download', async ({ native, page }) => {
    const queueChunk = /\/ui\/assets\/queue-[^/]+\.js$/;
    let queueDownloads = 0;
    page.on('request', request => {
        if (queueChunk.test(request.url())) queueDownloads++;
    });
    await bootstrap(page, native);
    expect(queueDownloads).toBe(0);
    await page.route(queueChunk, route => route.abort());
    await page.goto(native.origin + '/app/queue#workers');
    await expect(page.getByRole('heading', { name: 'Dashboard page could not open' })).toBeVisible();
    const retry = page.getByRole('link', { name: 'Try again', exact: true });
    await expect(retry).toHaveAttribute('href', native.origin + '/app/queue#workers');
    await page.unroute(queueChunk);
    await retry.click();
    await expect(page).toHaveURL(native.origin + '/app/queue#workers');
    await expect(page.getByRole('heading', { name: 'Workers', exact: true })).toBeVisible();
    expect(queueDownloads).toBe(2);
});

test('navigates Getting started and the compact menu by keyboard', async ({ native, page }) => {
    await page.setViewportSize({ width: 360, height: 640 });
    await bootstrap(page, native);
    await page.getByRole('heading', { name: 'Scan coverage' }).waitFor();
    await page.keyboard.press('Tab');
    const skip = page.getByRole('link', { name: 'Skip to content' });
    await expect(skip).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('main')).toBeFocused();

    const menu = page.getByRole('button', { name: 'Menu', exact: true });
    await menu.focus();
    await page.keyboard.press('Enter');
    await expect(menu).toHaveAttribute('aria-expanded', 'true');
    await page.keyboard.press('Tab');
    await expect(page.getByRole('button', { name: 'Workspace', exact: true })).toBeFocused();
    await page.keyboard.press('Tab');
    const settings = page.getByRole('button', { name: 'Settings sections' });
    await expect(settings).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(settings).toHaveAttribute('aria-pressed', 'true');
    await page.keyboard.press('Escape');
    await expect(menu).toHaveAttribute('aria-expanded', 'false');
    await expect(menu).toBeFocused();

    await page.keyboard.press('Enter');
    await settings.focus();
    await page.keyboard.press('Enter');
    await page.keyboard.press('Tab');
    const settingsMenu = page.getByRole('navigation', { name: 'Settings', exact: true });
    // Some browsers give the scrollable menu an additional native tab stop.
    if (await page.locator('.sidebar-menu-scroll:focus').count()) await page.keyboard.press('Tab');
    await expect(settingsMenu.getByRole('link', { name: 'Settings', exact: true })).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(settingsMenu.getByRole('link', { name: 'Getting started', exact: true })).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(native.origin + '/settings/getting-started');
    const sample = page.getByRole('region', { name: 'Explore a sample remediation' });
    const openSample = sample.getByText('Try the sample', { exact: true });
    await openSample.focus();
    await page.keyboard.press('Enter');
    await expect(sample.getByText('PP-DEMO-001', { exact: true })).toBeVisible();
    const setupNavigation = page.getByRole('navigation', { name: 'Getting started sections' });
    await setupNavigation.getByRole('button', { name: /Getting started sections/ }).click();
    const sampleLink = setupNavigation.getByRole('link', { name: 'Sample remediation' });
    await sampleLink.click();
    await expect(page).toHaveURL(/#getting-started-sample$/);
    await page.reload();
    await expect(openSample).toBeFocused();
    await expect(sample.getByText('PP-DEMO-001', { exact: true })).toBeVisible();
    const hasHorizontalOverflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    expect(hasHorizontalOverflow).toBe(false);
    await page.getByRole('link', { name: 'Start with infrastructure', exact: true }).click();
    await expect(page.getByText('Add an infrastructure target', { exact: true })).toBeFocused();
    const linuxHost = page.getByRole('link', { name: 'Linux host over SSH', exact: true });
    await linuxHost.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { name: 'Add Linux host', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Import a fleet from Ansible', exact: true })).toBeVisible();
    await expect(page.getByLabel('SSH destination', { exact: true })).toBeVisible();
    const optional = page.getByText('Package scans, health checks and delivery', { exact: true });
    await expect(page.getByLabel('Package scan interval in minutes')).toBeHidden();
    await optional.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByLabel('Package scan interval in minutes')).toBeVisible();
});

test('authenticate, rotate and revoke Prometheus scrape access', async ({ native, page, request }, testInfo) => {
    const metrics = native.origin + '/metrics';
    const scrape = token => request.get(metrics, { headers: { Authorization: 'Bearer ' + token } });
    expect((await request.get(metrics)).status()).toBe(401);
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/monitoring');
    await expect(page.getByRole('heading', { name: 'Prometheus scrape access' })).toBeVisible();
    const dashboard = await page.getByRole('link', { name: 'Download Grafana dashboard' }).getAttribute('href');
    expect((await request.get(native.origin + dashboard)).status()).toBe(401);
    const download = await page.request.get(native.origin + dashboard);
    expect(download.headers()['content-disposition']).toContain('patchrocket-operations.json');
    const config = await download.json();
    expect(config.version).toBe(11);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_pending_remediation_approvals'))).toBe(true);
    expect(config.panels.some(panel => panel.targets.some(target => target.expr.includes('patchrocket_unassigned_remediation_approvals')))).toBe(true);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_oldest_remediation_approval_wait_seconds'))).toBe(true);
    expect(config.panels.some(panel => panel.targets.some(target => target.expr.includes('patchrocket_dnf_verification_records')))).toBe(true);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_zip_release_records'))).toBe(true);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_active_workers'))).toBe(true);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_inventory_assets'))).toBe(true);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_active_findings'))).toBe(true);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_oldest_runnable_job_seconds'))).toBe(true);
    expect(config.panels.some(panel => panel.targets[0].expr.includes('patchrocket_runnable_jobs_without_assigned_worker'))).toBe(true);
    expect(config.panels.some(panel => panel.targets.some(target => target.expr.includes('patchrocket_runnable_jobs_without_pool_worker')))).toBe(true);
    const provisioning = await page.getByRole('link', { name: 'Download Grafana provisioning bundle' }).getAttribute('href');
    expect((await request.get(native.origin + provisioning)).status()).toBe(401);
    const bundle = await page.request.get(native.origin + provisioning);
    expect(bundle.status()).toBe(200);
    expect(bundle.headers()['content-disposition']).toContain('patchrocket-grafana.tar');
    const archive = testInfo.outputPath('patchrocket-grafana.tar');
    await mkdir(testInfo.outputDir, { recursive: true });
    await writeFile(archive, await bundle.body());
    const extract = path => execFileSync('tar', ['-xOf', archive, path], { encoding: 'utf8' });
    expect(extract('provisioning/dashboards/patchrocket.yaml')).toContain('path: /var/lib/grafana/patchrocket');
    const provisioned = JSON.parse(extract('dashboards/patchrocket-operations.json'));
    expect(provisioned.uid).toBe(config.uid);
    expect(provisioned.version).toBe(config.version);
    expect(provisioned.templating.list[0]).toMatchObject({ name: 'prometheus', type: 'datasource', query: 'prometheus' });
    expect(provisioned.panels[0].datasource.uid).toBe('${prometheus}');
    expect(provisioned.panels.map(panel => panel.targets.map(target => target.expr)))
        .toEqual(config.panels.map(panel => panel.targets.map(target => target.expr)));
    const second = randomBytes(32).toString('base64url');
    const bearerField = page.getByLabel('Scrape bearer token');
    await page.getByRole('button', { name: 'Generate token', exact: true }).click();
    const discarded = await bearerField.inputValue();
    await page.getByRole('button', { name: 'Generate token', exact: true }).click();
    const first = await bearerField.inputValue();
    expect(first).toMatch(/^[a-f0-9]{64}$/);
    expect(first).not.toBe(discarded);
    expect((await scrape(first)).status()).toBe(401);
    await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    });
    await page.getByRole('button', { name: 'Copy token', exact: true }).click();
    await expect(page.getByLabel('Token to copy', { exact: true })).toBeFocused();
    await expect(page.getByLabel('Token to copy', { exact: true })).toHaveValue(first);
    await page.getByRole('button', { name: 'Enable scrape access' }).click();
    await expect(page.getByRole('button', { name: 'Replace scrape token' })).toBeVisible();
    await expect(bearerField).toHaveValue('');
    expect((await page.request.get(metrics)).status()).toBe(401);
    expect((await request.get(metrics + '?token=' + first)).status()).toBe(401);
    const worker = native.startWorker();
    await expect.poll(async () => {
        const response = await scrape(first);
        expect(response.status()).toBe(200);
        expect(response.headers()['content-type']).toContain('version=0.0.4');
        expect(response.headers()['cache-control']).toBe('no-store');
        return await response.text();
    }, { timeout: 15_000 }).toContain('patchrocket_active_workers 1');
    const initial = await (await scrape(first)).text();
    expect(initial).toContain('patchrocket_jobs{state="ready"} 0');
    expect(initial).toContain('patchrocket_runnable_jobs_without_assigned_worker 0');
    expect(initial).toContain('patchrocket_runnable_jobs_without_pool_worker 0');
    expect(initial).toContain('patchrocket_oldest_runnable_job_seconds{state="ready"} 0');
    expect(initial).toContain('patchrocket_oldest_runnable_job_seconds{state="redeliverable"} 0');
    expect(initial).toContain('patchrocket_inventory_assets{kind="repository"} 0');
    expect(initial).toContain('patchrocket_active_findings{severity="CRITICAL"} 0');
    expect(initial).toContain('patchrocket_scan_records{trigger="manual",outcome="complete"} 0');
    expect(initial).toContain('patchrocket_last_successful_scan_timestamp_seconds{trigger="scheduled"} 0');
    expect(initial).toContain('patchrocket_apt_verification_records{operation="rollback",outcome="verified"} 0');
    expect(initial).toContain('patchrocket_release_trackers{state="verified"} 0');
    expect(initial).toContain('patchrocket_verified_rollout_lead_time_samples 0');
    expect(initial).not.toContain('patchrocket_verified_rollout_lead_time_seconds{stat=');
    expect(initial).toContain('patchrocket_pending_remediation_approvals{wait_start="recorded"} 0');
    expect(initial).toContain('patchrocket_pending_remediation_approvals{wait_start="unknown"} 0');
    expect(initial).toContain('patchrocket_unassigned_remediation_approvals 0');
    expect(initial).not.toMatch(/^patchrocket_oldest_remediation_approval_wait_seconds /m);

    expect(initial).toContain('patchrocket_runtime_check_records{runtime="kubernetes",outcome="passed"} 0');
    expect(initial).toContain('patchrocket_runtime_check_records{runtime="iac",outcome="held"} 0');
    expect(initial).toContain('patchrocket_runtime_check_records{runtime="kubernetes",outcome="unavailable"} 0');


    expect(initial).not.toContain(first);
    await worker.stop();
    const repository = await native.createRepository();
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Monitoring queue fixture');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByLabel('Discovery and scan worker').selectOption({ index: 1 });
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        const samples = await (await scrape(first)).text();
        return samples.includes('patchrocket_jobs{state="ready"} 1')
            && samples.includes('patchrocket_runnable_jobs_without_assigned_worker 1')
            && /^patchrocket_oldest_runnable_job_seconds\{state="ready"\} [1-9]\d*$/m.test(samples);
    }, { timeout: 15_000 }).toBe(true);
    const replacementWorker = native.startWorker();
    await expect.poll(async () => {
        const samples = await (await scrape(first)).text();
        return samples.includes('patchrocket_inventory_assets{kind="repository"} 1')
            && samples.includes('patchrocket_jobs{state="ready"} 0')
            && samples.includes('patchrocket_runnable_jobs_without_assigned_worker 0')
            && samples.includes('patchrocket_oldest_runnable_job_seconds{state="ready"} 0');
    }, { timeout: 15_000 }).toBe(true);
    await page.goto(native.origin + '/settings/monitoring');
    await page.getByLabel('Scrape bearer token').fill(second);
    await page.getByRole('button', { name: 'Replace scrape token' }).click();
    await expect(page.getByLabel('Scrape bearer token')).toHaveValue('');
    expect((await scrape(first)).status()).toBe(401);
    expect((await scrape(second)).status()).toBe(200);
    await page.getByRole('button', { name: 'Revoke scrape access' }).click();
    await expect(page.getByRole('button', { name: 'Enable scrape access' })).toBeVisible();
    expect((await scrape(second)).status()).toBe(401);
    await page.getByRole('link', { name: 'Access history' }).click();
    await expect(page.getByText('Scrape access revoked', { exact: false })).toBeVisible();
    await expect(page.getByText('Scrape token saved', { exact: false })).toHaveCount(2);
    expect(await page.content()).not.toContain(first);
    expect(await page.content()).not.toContain(second);
    await replacementWorker.stop();
});

test('claims setup with a password measured in UTF-8 bytes', async ({ native, page }) => {
    await page.goto(native.origin + '/setup');
    await page.getByLabel('One-time setup code').fill(native.setupCode);
    const password = page.getByLabel('Password', { exact: true });
    await password.fill('é'.repeat(37));
    await expect(password).toHaveJSProperty('validationMessage', 'Enter a password between 12 and 72 bytes.');
    await password.fill('é'.repeat(6));
    await expect(password).toHaveJSProperty('validationMessage', '');
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await expect(page).toHaveURL(native.origin + '/settings/getting-started');
});

test('copies setup and recovery commands for the installation', async ({ native, page }, testInfo) => {
    await page.addInitScript(() => {
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: { writeText: value => {
                document.documentElement.dataset.copiedCommand = value;
                return Promise.resolve();
            } },
        });
    });
    await page.goto(native.origin + '/setup');
    const recovery = page.locator('details').filter({ hasText: 'I lost the setup code' });
    await recovery.getByText('I lost the setup code', { exact: true }).click();
    const command = await recovery.locator('code').filter({ hasText: /patchrocket bootstrap/ }).last().textContent();
    await recovery.getByRole('button', { name: 'Copy standalone recovery command' }).click();
    await expect(recovery.getByText('Command copied.', { exact: true })).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('data-copied-command', command);
    if (testInfo.project.metadata.database === 'sqlite') {
        await recovery.getByText('I installed from a source checkout', { exact: true }).click();
        await recovery.getByRole('button', { name: 'Copy checkout recovery command' }).click();
        await expect(page.locator('html')).toHaveAttribute('data-copied-command',
            'docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml run --rm --no-deps initialize bootstrap');
        const findCode = page.locator('details').filter({ hasText: 'Where do I find the setup code?' });
        await findCode.getByText('Where do I find the setup code?', { exact: true }).click();
        await findCode.getByText('I installed from a source checkout', { exact: true }).click();
        await findCode.getByRole('button', { name: 'Copy checkout initializer log command' }).click();
        await expect(page.locator('html')).toHaveAttribute('data-copied-command',
            'docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml logs initialize');
    }
    await page.evaluate(() => {
        navigator.clipboard.writeText = () => Promise.reject(new Error('Clipboard unavailable'));
    });
    await recovery.getByRole('button', { name: 'Copy standalone recovery command' }).click();
    const fallback = recovery.getByRole('textbox', { name: 'Command to copy' });
    await expect(fallback).toBeFocused();
    await expect(fallback).toHaveValue(command);
});

test('opens the offline sample without adding inventory or jobs', async ({ native, page }, testInfo) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/getting-started');
    const sample = page.getByRole('region', { name: 'Explore a sample remediation' });
    await expect(sample.getByText('PP-DEMO-001', { exact: true })).toBeHidden();

    const writes = [];
    page.on('request', request => {
        if (request.method() !== 'GET') writes.push(request.method());
    });
    await sample.getByText('Try the sample', { exact: true }).click();
    await expect(sample.getByText('PP-DEMO-001', { exact: true })).toBeVisible();
    await expect(sample.getByText('Failed', { exact: true })).toBeVisible();
    await expect(sample.getByText('Verified', { exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Start with a repository' })).toBeVisible();
    expect(writes).toEqual([]);

    await expect(page.getByRole('status', { name: 'Inventory worker heartbeat' })).toHaveText('No recent heartbeat');
    await page.addInitScript(() => {
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: { writeText: value => {
                document.documentElement.dataset.workerCommand = value;
                return Promise.resolve();
            } },
        });
    });
    const filteredWorkers = '/app/queue?worker_transport=jobs&inventory_state=failed&inventory_q=Linux+lab#workers';
    await page.goto(native.origin + filteredWorkers);
    await page.getByRole('link', { name: 'Review worker setup' }).click();
    const returnToWorkers = page.getByRole('link', { name: 'Return to Workers in Queue' });
    await expect(returnToWorkers).toHaveAttribute('href', filteredWorkers);
    await expect(page.locator('#getting-started-inventory-worker-startup')).toHaveAttribute('open', '');
    await returnToWorkers.click();
    await expect(page).toHaveURL(native.origin + filteredWorkers);
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Start a worker before discovery' }).click();
    const startup = page.locator('#getting-started-inventory-worker-startup');
    const sqlite = testInfo.project.metadata.database === 'sqlite';
    await expect(startup.getByText('docker compose -f patchrocket-compose.yaml up -d worker', { exact: true }))
        .toHaveCount(sqlite ? 1 : 0);
    await expect(startup.getByText(sqlite ? 'patchrocket worker DATABASE_PATH --watch' :
        'patchrocket worker --postgres DSN_FILE --watch', { exact: true })).toBeVisible();
    await expect(startup.getByText('docker start patchrocket-worker', { exact: true })).toHaveCount(sqlite ? 0 : 1);
    await startup.getByRole('button', { name: sqlite ? 'Copy Compose start command' : 'Copy Docker start command' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-worker-command', sqlite
        ? 'docker compose -f patchrocket-compose.yaml up -d worker' : 'docker start patchrocket-worker');
    await startup.getByRole('button', { name: sqlite ? 'Copy Compose logs command' : 'Copy Docker logs command' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-worker-command', sqlite
        ? 'docker compose -f patchrocket-compose.yaml logs --tail=50 worker' : 'docker logs --tail=50 patchrocket-worker');
    if (sqlite) {
        await startup.getByRole('button', { name: 'Copy checkout worker start command' }).click();
        await expect(page.locator('html')).toHaveAttribute('data-worker-command',
            'docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml up -d worker');
        await startup.getByRole('button', { name: 'Copy checkout worker logs command' }).click();
        await expect(page.locator('html')).toHaveAttribute('data-worker-command',
            'docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml logs --tail=50 worker');
        await startup.getByRole('button', { name: 'Copy checkout rebuild command' }).click();
        await expect(page.locator('html')).toHaveAttribute('data-worker-command',
            'docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml up --build --pull never -d');
        await startup.getByText('Start another SQLite worker', { exact: true }).click();
        await startup.getByRole('button', { name: 'Copy additional SQLite worker command' }).click();
        await expect(page.locator('html')).toHaveAttribute('data-worker-command',
            'patchrocket worker DATABASE_PATH --watch --identity-file var/worker-secondary-id');
    } else {
        await expect(startup.getByText('Start another SQLite worker', { exact: true })).toHaveCount(0);
    }
    const worker = native.startWorker();
    await expect.poll(async () => {
        await startup.getByRole('button', { name: 'Refresh checklist' }).click();
        return page.getByRole('status', { name: 'Inventory worker heartbeat' }).textContent();
    }, { timeout: 15_000 }).toBe('Recent heartbeat');
    await worker.stop();
});

test('manages worker pool membership and records administrator audit', async ({ native, page, browser }) => {
    await bootstrap(page, native);
    const worker = native.startWorker();
    const settings = native.origin + '/settings/worker-pools';
    const create = page.getByRole('region', { name: 'Create a worker pool' });
    const defaultPool = page.getByRole('region', { name: 'Default', exact: true });
    await expect.poll(async () => {
        await page.goto(settings);
        return defaultPool.getByRole('link').count();
    }, { timeout: 15_000 }).toBe(1);
    const member = defaultPool.getByRole('link');
    const workerId = new URL(await member.getAttribute('href'), native.origin).searchParams.get('worker_installation');
    await create.getByLabel('Pool name').fill('Default');
    await create.getByRole('button', { name: 'Create pool' }).click();
    await expect(create.getByRole('alert')).toHaveText('That worker pool name is already in use.');
    await create.getByLabel('Pool name').fill('Private Git');
    await create.getByRole('button', { name: 'Create pool' }).click();
    const original = page.getByRole('region', { name: 'Private Git', exact: true });
    const id = await original.locator('input[name=pool]').first().inputValue();
    const token = await original.locator('input[name=_token]').first().inputValue();
    const duplicate = await page.request.post(settings, {
        form: { action: 'create', pool: id, name: 'PRIVATE GIT', _token: token },
        maxRedirects: 0,
    });
    expect(duplicate.headers().location).toBe('/settings/worker-pools?result=duplicate');
    await original.getByLabel('Worker installation').selectOption(workerId);
    await original.getByRole('button', { name: 'Enroll worker' }).click();
    await expect(original.locator('a[href*="worker_installation="]')).toHaveAttribute('href', new RegExp(workerId));
    await expect(defaultPool.getByRole('link')).toHaveCount(0);
    const denied = await page.request.post(settings, { form: { action: 'delete', pool: id, _token: 'invalid' } });
    expect(denied.status()).toBe(403);
    await original.getByLabel('Pool name').fill('Private repositories');
    await original.getByRole('button', { name: 'Rename pool' }).click();
    const renamed = page.getByRole('region', { name: 'Private repositories', exact: true });
    await expect(renamed.locator('input[name=pool]').first()).toHaveValue(id);
    await renamed.getByRole('button', { name: /^Remove / }).click();
    await expect(defaultPool.getByRole('link')).toHaveAttribute('href', new RegExp(workerId));
    await renamed.getByRole('button', { name: 'Delete empty pool' }).click();
    await expect(renamed).toHaveCount(0);
    await create.getByRole('link', { name: 'Worker pool audit' }).click();
    const audit = page.getByRole('listitem').filter({ hasText: 'Worker pool changed' });
    await expect(audit).toHaveCount(5);
    await expect(audit.filter({ hasText: 'Enrolled worker in Private Git' })).toContainText(workerId);
    await expect(audit.filter({ hasText: 'Removed worker from Private repositories' })).toContainText('browser-admin');
    const csv = await page.request.get(native.origin + '/settings/audit?format=csv&kind=worker_pool_changed&target=' + id);
    expect(await csv.text()).toContain('Worker installation ' + workerId);
    await page.goto(native.origin + '/app/users');
    await page.getByRole('link', { name: 'Add user' }).click();
    await page.getByLabel('Username').fill('pool-viewer');
    await page.getByRole('region', { name: 'Add user' }).getByRole('combobox', { name: 'Role', exact: true }).selectOption('viewer');
    await page.getByLabel('Password', { exact: true }).fill(viewerPassword);
    await page.getByRole('button', { name: 'Create user' }).click();
    await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
    const viewer = await browser.newPage();
    try {
        await viewer.goto(native.origin + '/login');
        await viewer.getByLabel('Username').fill('pool-viewer');
        await viewer.getByLabel('Password', { exact: true }).fill(viewerPassword);
        await viewer.getByRole('button', { name: 'Sign in' }).click();
        await expect(viewer).toHaveURL(native.origin + '/');
        expect((await viewer.request.get(settings)).status()).toBe(403);
        expect((await viewer.request.post(settings, {
            form: { action: 'create', name: 'Unauthorized', _token: token },
        })).status()).toBe(403);
    } finally {
        await viewer.close();
    }
    await worker.stop();
});

test('runs a saved repository access check on either eligible pool worker', async ({ native, page }, testInfo) => {
    test.setTimeout(90_000);
    await bootstrap(page, native);
    const repository = await native.createRepository({
        'main.tf.json': '{"resource":{"terraform_data":{"pool_fixture":{"input":"worker pool"}}}}',
        'hosts.yaml': 'servers:\n  vars: { ansible_user: fixture }\n  hosts:\n    pooled.example.invalid: null\n',
    });
    const revision = execFileSync('git', ['-C', repository, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const settings = native.origin + '/settings/worker-pools';
    const defaultPool = page.getByRole('region', { name: 'Default', exact: true });
    const enrolled = [];
    async function openWorker(name) {
        const directory = testInfo.outputPath(name);
        await mkdir(directory, { recursive: true });
        const options = testInfo.project.metadata.database === 'sqlite' ? ['--identity-file', 'worker-id'] : [];
        return native.startWorker({}, directory, options);
    }
    const names = ['eligible-one', 'eligible-two', 'other-worker'];
    for (const [index, name] of names.entries()) {
        const worker = await openWorker(name);
        await expect.poll(async () => {
            await page.goto(settings);
            return defaultPool.getByRole('link').count();
        }, { timeout: 15_000 }).toBe(index + 1);
        const links = await defaultPool.getByRole('link').evaluateAll(elements => elements.map(element => element.href));
        enrolled.push(new URL(links.find(link => !enrolled.some(id => link.includes(id)))).searchParams.get('worker_installation'));
        if (index < 2) await worker.stop();
    }
    const create = page.getByRole('region', { name: 'Create a worker pool' });
    await create.getByLabel('Pool name').fill('Git network');
    await create.getByRole('button', { name: 'Create pool' }).click();
    const pool = page.getByRole('region', { name: 'Git network', exact: true });
    for (const id of enrolled.slice(0, 2)) {
        await pool.getByLabel('Worker installation').selectOption(id);
        await pool.getByRole('button', { name: 'Enroll worker' }).click();
    }
    const poolId = await pool.locator('input[name=pool]').first().inputValue();
    await expect(defaultPool.getByRole('link')).toHaveAttribute('href', new RegExp(enrolled[2]));
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Pooled source');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const row = page.locator('.asset-row').filter({ hasText: 'Pooled source' });
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    for (const [index, name] of names.slice(0, 2).entries()) {
        await page.getByLabel('Pool for saved repository access check').selectOption(poolId);
        await page.getByRole('button', { name: 'Test repository access' }).click();
        await expect(page.getByText('Waiting for an eligible worker in the selected pool…')).toBeVisible();
        const queueLink = page.getByRole('link', { name: 'View check in Queue' });
        const queue = await page.context().newPage();
        await queue.goto(native.origin + await queueLink.getAttribute('href'));
        const check = queue.locator('#connection-checks');
        await expect(check.getByText('Queued', { exact: true })).toBeVisible();
        const poolLink = check.getByRole('link', { name: 'Git network' });
        await expect(poolLink).toHaveAttribute('href', '/settings/worker-pools#worker-pool-' + poolId);
        await expect(check.getByText('No eligible worker online', { exact: false })).toBeVisible();
        const health = await page.context().newPage();
        await health.goto(native.origin + await poolLink.getAttribute('href'));
        const poolStatus = health.getByRole('region', { name: 'Git network', exact: true }).getByRole('status');
        await expect(poolStatus).toHaveText('No eligible worker online · 1 ready · 0 running');
        const worker = await openWorker(name);
        await expect(page.getByText('Read commit ' + revision, { exact: true })).toBeVisible();
        await queue.reload();
        await expect(check.getByRole('link', { name: 'Inspect selected worker' })).toHaveAttribute('href', new RegExp(enrolled[index]));
        await expect(check.getByText('No eligible worker online', { exact: false })).toHaveCount(0);
        await health.reload();
        await expect(poolStatus).toHaveText('1 eligible worker online · 0 ready · 0 running');
        await health.close();
        await queue.close();
        await worker.stop();
    }
    await page.getByLabel('Pool for saved repository access check').selectOption(poolId);
    await page.getByRole('button', { name: 'Test repository access' }).click();
    await expect(page.getByText('Waiting for an eligible worker in the selected pool…')).toBeVisible();
    const queuedLink = page.getByRole('link', { name: 'View check in Queue' });
    const checkUrl = native.origin + await queuedLink.getAttribute('href');
    await page.goto(settings);
    const pending = pool.locator('li').filter({ hasText: 'Pooled source' });
    await expect(pending.getByRole('link')).toHaveAttribute('href', checkUrl.slice(native.origin.length));
    await pending.getByRole('button', { name: 'Cancel queued check' }).click();
    await expect(pending).toHaveCount(0);
    const resumed = await openWorker(names[0]);
    await page.goto(checkUrl);
    const canceled = page.locator('#connection-checks');
    await expect(canceled.getByText('Canceled', { exact: true })).toBeVisible();
    await expect(canceled.getByText('An administrator canceled this check before it ran.')).toBeVisible();
    await expect(canceled.getByRole('link', { name: 'Inspect selected worker' })).toHaveCount(0);
    await resumed.stop();
    await page.goto(native.origin + '/settings/audit?kind=worker_pool_access_check&target=' + poolId);
    const audit = page.getByRole('listitem').filter({ hasText: 'Worker pool repository access checked' });
    await expect(audit).toHaveCount(3);
    await expect(audit.filter({ hasText: 'Canceled before execution' })).toContainText('browser-admin');
    for (const id of enrolled.slice(0, 2)) {
        await expect(audit.filter({ hasText: id })).toContainText(revision);
    }
    await expect(audit.filter({ hasText: enrolled[2] })).toHaveCount(0);

    await page.goto(native.origin + '/settings/connections');
    const connection = await row.getByRole('link', { name: 'Edit', exact: true }).getAttribute('href');
    const repositoryId = new URL(connection, native.origin).searchParams.get('edit');
    for (const [index, command] of ['Discover', 'Scan now'].entries()) {
        if (command === 'Discover') {
            await row.getByLabel('Pool for this inventory request').selectOption(poolId);
        } else {
            await row.getByRole('link', { name: 'Edit', exact: true }).click();
            await page.getByLabel('Scan interval in minutes (0 for manual)').fill('10');
            await page.getByLabel('Scheduled scans worker pool').selectOption(poolId);
            await page.getByRole('button', { name: 'Save and discover' }).click();
            await expect(row.getByRole('link', { name: 'Scheduled scan pool' })).toHaveAttribute(
                'href', '/settings/worker-pools#worker-pool-' + poolId,
            );
            await expect.poll(async () => {
                await page.reload();
                return row.getByText('complete', { exact: true })
                    .waitFor({ state: 'visible', timeout: 1_000 }).then(() => true, () => false);
            }, { timeout: 15_000 }).toBe(true);
        }
        const setupUrl = native.origin + '/settings/getting-started?connection=' + repositoryId + '#selected-setup-connection';
        const setup = await page.context().newPage();
        const step = setup.getByRole('region', { name: 'Set up Pooled source' });
        if (command === 'Discover') {
            await row.getByRole('button', { name: command, exact: true }).click();
            await expect(row.getByText('queued', { exact: true })).toBeVisible();
            await setup.goto(setupUrl);
        } else {
            await setup.goto(setupUrl);
            await expect(step.getByText(/Scan worker pool.*Git network.*No eligible worker online/)).toBeVisible();
            await step.getByRole('button', { name: 'Scan infrastructure declarations', exact: true }).click();
            await expect(step.getByRole('link', { name: 'View scan job in Queue' })).toBeVisible();
        }
        const queue = await page.context().newPage();
        await queue.goto(native.origin + '/app/queue?inventory_connection=' + repositoryId + '#inventory-jobs');
        const inventoryJob = queue.locator('#inventory-jobs').getByRole('row').filter({ hasText: 'Pooled source' });
        await expect(inventoryJob.getByRole('link', { name: 'Git network', exact: true })).toHaveAttribute('href', '/settings/worker-pools#worker-pool-' + poolId);
        await expect(inventoryJob.getByText('No eligible worker online', { exact: false })).toBeVisible();
        await expect(step.getByText('No eligible worker online', { exact: false })).toBeVisible();
        await expect(step.getByRole('link', { name: 'Git network', exact: true })).toHaveAttribute('href', '/settings/worker-pools#worker-pool-' + poolId);
        await setup.close();
        const worker = await openWorker(names[index]);
        const workerLink = queue.locator('#inventory-jobs').getByRole('link', { name: 'Inspect selected worker' });
        await expect.poll(async () => {
            await queue.reload();
            return workerLink.waitFor({ state: 'visible', timeout: 1_000 }).then(() => true, () => false);
        }, { timeout: 15_000 }).toBe(true);
        await expect(workerLink).toHaveAttribute('href', new RegExp(enrolled[index]));
        await expect(inventoryJob.getByText('No eligible worker online', { exact: false })).toHaveCount(0);
        await expect.poll(async () => {
            await page.reload();
            return row.getByText('complete', { exact: true })
                .waitFor({ state: 'visible', timeout: 1_000 }).then(() => true, () => false);
        }, { timeout: 15_000 }).toBe(true);
        await worker.stop();
        await queue.close();
    }
    await page.goto(native.origin + '/settings/audit?kind=on_demand_asset_scan');
    const scan = page.getByRole('listitem').filter({ hasText: 'Worker pool ' + poolId });
    await expect(scan.filter({ hasText: 'Worker installation ' + enrolled[1] })).toHaveCount(1);

    await page.goto(native.origin + '/settings/connections');
    await row.getByRole('button', { name: 'Scan now', exact: true }).click();
    await expect(row.getByText('queued', { exact: true })).toBeVisible();
    await row.getByRole('button', { name: 'Cancel queued work' }).click();
    await expect(page.getByText('Queued repository work canceled.', { exact: true })).toBeVisible();
    const canceledScan = await page.context().newPage();
    await canceledScan.goto(native.origin + '/settings/audit?kind=repository_inventory_canceled&target=' + poolId);
    const canceledEvent = canceledScan.getByRole('listitem').filter({ hasText: 'Repository inventory canceled' });
    await expect(canceledEvent).toContainText('Worker pool ' + poolId);
    await expect(canceledEvent).toContainText('browser-admin');
    await expect(canceledEvent).not.toContainText('Assigned worker');
    const canceledJob = /Canceled queued jobs (\d+)/.exec(await canceledEvent.textContent())[1];
    const csvUrl = await canceledScan.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    const csv = await canceledScan.request.get(native.origin + csvUrl);
    expect(csv.ok()).toBeTruthy();
    expect((await csv.text()).trimEnd()).toContain(',"' + canceledJob + '",""');
    await canceledScan.close();
    const canceledQueue = await page.context().newPage();
    await canceledQueue.goto(native.origin + '/app/queue?inventory_state=canceled&inventory_connection=' + repositoryId + '#inventory-jobs');
    const canceledRow = canceledQueue.locator('#inventory-jobs').getByRole('row').filter({ hasText: 'Pooled source' });
    await expect(canceledRow.getByText('Canceled', { exact: true })).toBeVisible();
    await expect(canceledRow.getByRole('link', { name: 'Git network', exact: true })).toBeVisible();
    await expect(canceledRow.getByText('No eligible worker online', { exact: false })).toHaveCount(0);
    await expect(canceledRow.getByRole('link', { name: 'Inspect selected worker' })).toHaveCount(0);
    const auditLink = canceledRow.getByRole('link', { name: 'View cancellation in Audit' });
    await expect(auditLink).toHaveAttribute('href', '/settings/audit?kind=repository_inventory_canceled&target=' + canceledJob);
    await row.getByRole('link', { name: 'Import Ansible inventory', exact: true }).click();
    await page.getByLabel('Committed inventory path').fill('hosts.yaml');
    await page.getByLabel('Pool for this inventory import').selectOption(poolId);
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await expect(page.getByText('Waiting for a worker in the selected pool to come online.')).toBeVisible();
    await page.reload();
    await expect(page.getByRole('link', { name: 'Inspect worker pool' })).toHaveAttribute(
        'href', '/settings/worker-pools#worker-pool-' + poolId,
    );
    const previewWorker = await openWorker(names[0]);
    const preview = page.getByRole('region', { name: 'Inventory import preview' });
    await expect(preview).toContainText('hosts.yaml at ' + revision);
    await expect(preview).toContainText('pooled.example.invalid');
    await canceledQueue.reload();
    await expect(canceledRow.getByText('Canceled', { exact: true })).toBeVisible();
    await expect(canceledRow.getByRole('link', { name: 'Inspect selected worker' })).toHaveCount(0);
    await canceledQueue.close();
    await previewWorker.stop();
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByText('Waiting for a worker in the selected pool to come online.')).toBeVisible();
    const cancellation = await page.context().newPage();
    await cancellation.goto(settings);
    const queuedImport = cancellation.getByRole('region', { name: 'Git network', exact: true })
        .locator('li').filter({ hasText: 'Ansible import confirmation' });
    await expect(queuedImport).toContainText('Pooled source');
    await queuedImport.getByRole('button', { name: 'Cancel inventory request' }).click();
    await expect(cancellation.getByText('Queued request canceled.', { exact: true })).toBeVisible();
    await expect(queuedImport).toHaveCount(0);
    await expect(page.getByRole('alert')).toContainText('An administrator canceled this inventory request before it ran.');
    await expect(page.getByRole('status').filter({ hasText: 'Imported 1 Linux host.' })).toHaveCount(0);
    await cancellation.goto(native.origin + '/settings/audit?kind=worker_pool_import_canceled&target=' + poolId);
    await expect(cancellation.getByRole('listitem').filter({ hasText: 'Ansible inventory request canceled' })).toContainText('browser-admin');
    await cancellation.close();

    const freshPreviewWorker = await openWorker(names[0]);
    await page.getByRole('button', { name: 'Refresh preview' }).click();
    await expect(page.getByRole('button', { name: 'Import inventory', exact: true })).toBeEnabled();
    await freshPreviewWorker.stop();
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByText('Waiting for a worker in the selected pool to come online.')).toBeVisible();
    const confirmationWorker = await openWorker(names[1]);
    await expect(page.getByRole('status').filter({ hasText: 'Imported 1 Linux host.' })).toBeVisible();
    await page.goto(native.origin + '/settings/audit?kind=ansible_inventory_import&target=' + repositoryId);
    const importAudit = page.getByRole('listitem').filter({ hasText: 'Ansible inventory imported' });
    await expect(importAudit).toHaveCount(1);
    await expect(importAudit).toContainText('hosts.yaml at ' + revision);
    await expect(importAudit).toContainText('Worker installation ' + enrolled[1]);
    await expect(importAudit).toContainText('Worker pool ' + poolId);
    await confirmationWorker.stop();
});

test('refreshes first-scan guidance when the worker heartbeat expires', async ({ native, page }) => {
    await bootstrap(page, native);
    const worker = native.startWorker();
    const statusUrl = native.origin + '/api/settings/getting-started';
    await expect.poll(async () => {
        const status = await page.request.get(statusUrl);
        return (await status.json()).transports;
    }, { timeout: 15_000 }).toContain('jobs');
    let expired = false;
    let mixed = false;
    await page.route(statusUrl + '**', async route => {
        const response = await route.fetch();
        const snapshot = await response.json();
        snapshot.first_scan_complete = !expired;
        if (expired) snapshot.transports = snapshot.transports.filter(transport => transport !== 'jobs');
        if (mixed) snapshot.different_worker_builds = 1;
        await route.fulfill({ response, json: snapshot });
    });
    await Promise.all([
        page.waitForResponse(response => response.url().startsWith(statusUrl) && response.ok()),
        page.goto(native.origin + '/settings/getting-started'),
    ]);
    const heartbeat = page.getByRole('status', { name: 'Inventory worker heartbeat' });
    await expect(heartbeat).toHaveText('Recent heartbeat');
    const buildCheck = page.getByRole('status', { name: 'Worker build check' });
    await expect(buildCheck).toHaveCount(0);
    mixed = true;
    await expect(buildCheck).toBeVisible({ timeout: 15_000 });
    await page.setViewportSize({ width: 360, height: 640 });
    await buildCheck.getByText('Finish a coordinated upgrade', { exact: true }).click();
    await expect(buildCheck.getByText('Stop the old dashboard, workers, and any standalone MCP servers.', { exact: false })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
    await expect(page.getByRole('link', { name: 'Start a worker before discovery' })).toHaveCount(0);
    await worker.stop();
    // Simulate the server's expired-heartbeat snapshot without waiting for the real lease to expire.
    await page.context().setOffline(true);
    expired = true;
    mixed = false;
    await expect(heartbeat).toHaveText('Recent heartbeat');
    await page.context().setOffline(false);
    await expect(heartbeat).toHaveText('No recent heartbeat', { timeout: 4000 });
    await expect(buildCheck).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Start a worker before discovery' })).toBeVisible();
});

test('allows only one concurrent first-administrator claim', async ({ native, browser }) => {
    const contexts = await Promise.all([browser.newContext(), browser.newContext()]);
    try {
        const pages = await Promise.all(contexts.map(context => context.newPage()));
        const setup = native.origin + '/setup';
        const tokens = [];
        for (const page of pages) {
            await openFixturePage(page, setup);
            await expect(page.getByRole('button', { name: /Create administrator/ })).toBeVisible();
            tokens.push(await page.locator('form input[name="_token"]').inputValue());
        }
        const results = await Promise.all(pages.map((page, index) => page.request.post(setup, {
            form: { _token: tokens[index], code: native.setupCode, username: 'claim-' + index, password: adminPassword },
            maxRedirects: 0,
        })));
        expect(results.filter(result => result.status() === 303)).toHaveLength(1);
        const winner = results.findIndex(result => result.status() === 303);
        expect(results[winner].headers().location).toBe('/settings/getting-started');
        expect([307, 422]).toContain(results[1 - winner].status());
        await pages[winner].goto(native.origin + '/app/users');
        await expect(pages[winner].getByText('claim-' + winner, { exact: true })).toBeVisible();
        await expect(pages[winner].getByText('claim-' + (1 - winner), { exact: true })).toHaveCount(0);
        await pages[1 - winner].goto(setup);
        await expect(pages[1 - winner]).toHaveURL(native.origin + '/login');
        await pages[winner].goto(native.origin + '/settings/audit?kind=account_access');
        const claim = pages[winner].getByRole('listitem').filter({ hasText: 'First administrator claimed' });
        await expect(claim).toHaveCount(1);
        await expect(claim).toContainText('Setup completed · claim-' + winner);
        const csv = await pages[winner].request.get(native.origin + '/settings/audit?kind=account_access&target=claim-' + winner + '&format=csv');
        const exported = await csv.text();
        expect(exported).toContain('"claim-' + winner + '","First administrator claimed","claim-' + winner + '","Setup completed"');
        expect(exported).not.toContain(native.setupCode);
        expect(exported).not.toContain(adminPassword);
    } finally {
        await Promise.all(contexts.map(context => context.close()));
    }
});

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

        await viewerPage.goto(native.origin + '/app/queue#transports');
        await expect(viewerPage.getByRole('region', { name: 'Queues', exact: true })).toBeVisible();
        await viewer.setOffline(true);
        await expect(viewerPage.getByRole('status').filter({ hasText: 'Browser offline.' })).toBeVisible();
        await page.getByRole('link', { name: 'Edit browser-viewer' }).click();
        await page.getByRole('button', { name: 'Revoke sessions' }).click();
        await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
        const rejectedRefresh = viewerPage.waitForResponse(response =>
            new URL(response.url()).pathname === '/api/queue' && response.status() === 401, { timeout: 4000 });
        await viewer.setOffline(false);
        await rejectedRefresh;
        await expect(viewerPage.getByRole('link', { name: 'Sign in (new tab)' })).toBeVisible();
        await viewerPage.goto(native.origin + '/app/profile');
        await expect(viewerPage.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    } finally {
        await viewer.close();
    }

    const staleEditor = await page.context().newPage();
    try {
        await staleEditor.goto(native.origin + '/app/users?edit=browser-viewer');
        await expect(staleEditor.getByLabel('Disabled')).not.toBeChecked();
        await expect(staleEditor.getByLabel('Role')).toHaveValue('viewer');
        await page.getByLabel('Role').selectOption('operator');
        await page.getByLabel('Disabled').check();
        await page.getByRole('button', { name: 'Save user' }).click();
        await expect(page.getByText('Saved.', { exact: true })).toBeVisible();

        await staleEditor.getByLabel('Reset password').fill('unsaved-replacement-password');
        const conflict = staleEditor.waitForResponse(response =>
            response.request().method() === 'PUT' && response.url() === native.origin + '/api/admin/users/browser-viewer');
        await staleEditor.getByRole('button', { name: 'Save user' }).click();
        expect((await conflict).status()).toBe(409);
        await expect(staleEditor.getByRole('alert')).toContainText('This user changed while you were editing.');
        await staleEditor.getByRole('button', { name: 'Reload user' }).click();
        await expect(staleEditor.getByLabel('Role')).toHaveValue('operator');
        await expect(staleEditor.getByLabel('Disabled')).toBeChecked();
        await expect(staleEditor.getByLabel('Reset password')).toBeEmpty();
    } finally {
        await staleEditor.close();
    }

    await page.goto(native.origin + '/settings/audit?kind=account_access');
    await expect(page.getByRole('listitem').filter({ hasText: 'Account updated' }))
        .toContainText('Operator · Disabled · browser-viewer');
    const created = page.getByRole('listitem').filter({ hasText: 'Account created' });
    await expect(created).toContainText('Viewer · Enabled · browser-viewer');
    await expect(created).toContainText('browser-admin');
    await expect(page.getByRole('listitem').filter({ hasText: 'Sessions revoked' })).toContainText('browser-viewer');
    const accountCsv = await page.request.get(native.origin + '/settings/audit?kind=account_access&format=csv&scope=all');
    expect(await accountCsv.text()).toContain('"browser-admin","Account created","browser-viewer","Viewer · Enabled"');
    expect(await accountCsv.text()).not.toContain('Password changed');
    expect(await accountCsv.text()).not.toContain(viewerPassword);
    await page.getByLabel('Actor', { exact: true }).fill('browser-admin');
    await page.getByLabel('Target', { exact: true }).fill('browser-viewer');
    await page.getByRole('button', { name: 'Filter' }).click();
    await expect(page.getByRole('listitem').filter({ hasText: 'Sessions revoked' })).toContainText('browser-viewer');
    await expect(page.getByRole('link', { name: 'Download filtered CSV' })).toHaveAttribute('href',
        '/settings/audit?kind=account_access&actor=browser-admin&target=browser-viewer&format=csv&scope=all');
    await page.goto(native.origin + '/settings/audit?kind=account_access&target=browser-viewer');
    await created.getByRole('link', { name: 'Filter audit by actor browser-admin' }).click();
    await expect(page.getByLabel('Actor', { exact: true })).toHaveValue('browser-admin');
    await expect(page.getByLabel('Target', { exact: true })).toHaveValue('browser-viewer');
    await expect(page.getByRole('link', { name: 'Download filtered CSV' })).toHaveAttribute('href',
        '/settings/audit?kind=account_access&actor=browser-admin&target=browser-viewer&format=csv&scope=all');
    await page.goto(native.origin + '/settings/audit?kind=account_access&actor=browser-viewer&target=browser-viewer');
    await expect(page.getByText('No matching audit events.')).toBeVisible();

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
    const savedOrigin = page.getByRole('link', { name: 'Open saved HTTPS address (new tab)', exact: true });
    await expect(savedOrigin).toHaveCount(0);
    await page.getByText('Reverse proxy requirements', { exact: true }).click();
    await expect(page.locator('#public-origin')).toContainText('preserve the public Host header');
    expect((await page.request.post(settings, { form: { origin, _token: 'invalid' } })).status()).toBe(403);
    const token = await page.locator('form[action="/settings/access/public-origin"] input[name="_token"]').inputValue();
    for (const invalid of ['http://' + host, origin + '/not-an-origin', 'https://localhost', 'https://user@' + host]) {
        expect((await page.request.post(settings, { form: { origin: invalid, _token: token } })).status()).toBe(422);
    }
    await page.getByLabel('HTTPS origin').fill(origin);
    await page.getByRole('button', { name: 'Save public origin' }).click();
    await expect(page).toHaveURL(native.origin + '/settings/access#public-origin');
    await expect(page.getByLabel('HTTPS origin')).toHaveValue(origin);
    await expect(savedOrigin).toHaveAttribute('href', origin);
    await expect(savedOrigin).toHaveAttribute('target', '_blank');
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
    const provider = page.locator('#identity-providers .asset-row').filter({ hasText: 'proxy-github' });
    await provider.getByText('Test sign-in', { exact: true }).click();
    const testUrl = new URL(await provider.getByLabel('Sign-in test URL').inputValue());
    expect(testUrl.href).toBe(origin + '/login/proxy-github/start');
    const flow = await request.get(native.origin + '/login/proxy-github/start', upstream);
    expect(flow.status()).toBe(303);
    expect(new URL(flow.headers().location).searchParams.get('redirect_uri')).toBe(origin + '/login/proxy-github/callback');
    expect(flow.headers()['set-cookie']).toMatch(/; Secure/i);

    await page.getByLabel('HTTPS origin').fill('');
    await page.getByRole('button', { name: 'Save public origin' }).click();
    await expect(page.getByLabel('HTTPS origin')).toHaveValue('');
    expect((await request.get(login, upstream)).status()).toBe(403);
    await provider.getByText('Test sign-in', { exact: true }).click();
    await expect(provider.getByLabel('Sign-in test URL')).toHaveValue(native.origin + '/login/proxy-github/start');
    const originAudit = await page.getByRole('link', { name: 'View origin changes' }).getAttribute('href');
    const providerAudit = await provider.getByRole('link', { name: 'View audit history for proxy-github' }).getAttribute('href');
    await provider.getByRole('button', { name: 'Remove', exact: true }).click();
    await expect(provider).toHaveCount(0);
    await page.goto(native.origin + providerAudit);
    await expect(page.getByRole('listitem').filter({ hasText: 'Identity provider saved' })).toContainText('browser-admin');
    await expect(page.getByRole('listitem').filter({ hasText: 'Identity provider removed' })).toContainText('browser-admin');
    const csv = await page.request.get(native.origin + providerAudit + '&format=csv');
    const exported = await csv.text();
    expect(exported).toContain('"browser-admin","Identity provider saved","proxy-github","Saved"');
    expect(exported).not.toContain('fixture-client');
    await page.goto(native.origin + originAudit);
    const origins = page.getByRole('listitem').filter({ hasText: 'Public origin changed' });
    await expect(origins).toHaveCount(2);
    await expect(origins.filter({ hasText: 'Set to ' + origin })).toContainText('browser-admin');
    await expect(origins.filter({ hasText: 'Cleared' })).toContainText('browser-admin');
    const originCsv = await page.request.get(native.origin + '/settings/audit?kind=account_access&target=public_origin&format=csv');
    expect(await originCsv.text()).toContain('"browser-admin","Public origin changed","public_origin","Set to ' + origin + '"');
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
    await page.getByRole('button', { name: 'Save worker settings' }).click();
    await expect(page.getByText('Worker sandbox settings saved.', { exact: true })).toBeVisible();

    await page.goto(native.origin + '/settings/audit?kind=runtime_setting_saved');
    const scanner = page.getByRole('listitem').filter({ hasText: 'Scanner settings saved' });
    await expect(scanner).toContainText('Trivy timeout 240 seconds');
    await expect(scanner).toContainText('browser-admin');
    const sandbox = page.getByRole('listitem').filter({ hasText: 'Worker sandbox settings saved' });
    await expect(sandbox).toHaveCount(1);
    await expect(sandbox).toContainText('fixture-worker:settings');
    const csv = await page.request.get(native.origin + '/settings/audit?kind=runtime_setting_saved&target=scanner&format=csv');
    expect(await csv.text()).toContain('"browser-admin","Scanner settings saved","scanner","Trivy timeout 240 seconds"');
    expect(await csv.text()).not.toContain('fixture-worker:settings');
});

function auditCsvJobId(row) {
    return row?.match(/,"([1-9][0-9]*)","[^"]*"$/)?.[1];
}

async function configureVault(page, native, vault, name = 'fixture') {
    await page.goto(native.origin + '/settings/secrets');
    await page.getByLabel('Name', { exact: true }).first().fill(name);
    await page.getByLabel('KV mount').fill('secret');
    await page.getByLabel('Vault address').fill(vault.endpoint);
    await page.getByLabel('Vault read token').fill(vault.readToken);
    if (vault.writeToken) await page.getByLabel('Vault write token').fill(vault.writeToken);
    await page.getByRole('button', { name: 'Save manager' }).click();
    await expect(page.getByRole('strong').and(page.getByText(name, { exact: true }))).toBeVisible();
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

test('resume a standalone registry scan after correcting its managed credential', async ({ native, page }, testInfo) => {
    test.setTimeout(120_000);
    await bootstrap(page, native);
    const vault = await native.startVaultBundle({
        host: 'different.example.test', username: 'fixture-user', token: 'fixture-pull-token',
    }, 'wrong-registry', true);
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Start with infrastructure' }).click();
    await page.getByRole('link', { name: 'Registry image', exact: true }).click();
    const reference = 'registry.example.test/team/app@sha256:' + 'b'.repeat(64);
    const imageName = 'First fixture registry scan';
    const form = page.getByRole('region', { name: 'Add registry image', exact: true });
    const assigned = native.startWorker();
    const picker = form.getByLabel('Registry scan worker');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
            .then(() => picker.locator('option').count(), () => 0);
    }, { timeout: 15_000 }).toBe(2);
    const workerId = await picker.locator('option').nth(1).getAttribute('value');
    await picker.selectOption(workerId);
    await assigned.stop();
    await form.getByLabel('Name', { exact: true }).fill(imageName);
    await form.getByLabel('Immutable registry reference').fill(reference);
    await form.getByLabel('Managed registry credential').fill('fixture:wrong-registry');
    await form.getByRole('button', { name: 'Test reference' }).click();
    await expect(form.getByRole('alert')).toContainText('must identify this exact host');
    await form.getByRole('button', { name: 'Save and scan' }).click();
    await expect(page).toHaveURL(/\/settings\/getting-started\?connection=[a-f0-9]{32}#getting-started-discovery\/[a-f0-9]{32}$/);
    const setupUrl = page.url();
    const setup = page.getByRole('region', { name: 'Set up ' + imageName, exact: true });
    await expect(setup.getByText('A scan is queued or running.')).toBeVisible();
    await expect(setup.getByRole('link', { name: 'View scan job in Queue' })).toBeVisible();
    await expect(setup.getByText('The assigned worker has no recent heartbeat.')).toBeVisible();
    await setup.getByRole('link', { name: 'View scan job in Queue' }).click();
    const scanRow = page.locator('#inventory-jobs').getByRole('row').filter({ hasText: imageName });
    await scanRow.getByRole('link', { name: 'Inspect selected worker', exact: true }).click();
    await expect(page).toHaveURL(new RegExp('worker_installation=' + workerId + '.*#workers$'));
    await expect(page.getByRole('list', { name: 'Assigned work backlog' })).toContainText('1 ready');
    await page.goto(setupUrl);
    const assignedQueue = await page.context().newPage();
    await assignedQueue.goto(native.origin + '/app/queue#workers');
    await assignedQueue.getByText('Installations with pending assigned work', { exact: true }).click();
    await assignedQueue.getByRole('link', { name: workerId + ' · 1 pending' }).click();
    await expect(assignedQueue.getByRole('list', { name: 'Assigned work backlog' })).toContainText('1 ready');
    await assignedQueue.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    });
    await assignedQueue.getByRole('button', { name: 'Copy worker installation link' }).click();
    await expect(assignedQueue.getByLabel('Link to copy', { exact: true })).toHaveValue(
        native.origin + '/app/queue?worker_installation=' + workerId + '#workers');
    const assignedQueueUrl = assignedQueue.url();
    await assignedQueue.getByRole('link', { name: 'Review worker setup' }).click();
    const startup = assignedQueue.locator('#getting-started-inventory-worker-startup');
    await expect(startup).toHaveAttribute('open', '');
    await expect(startup.getByText(workerId, { exact: true })).toBeVisible();
    await assignedQueue.getByRole('link', { name: 'Return to Workers in Queue' }).click();
    await expect(assignedQueue).toHaveURL(assignedQueueUrl);
    await assignedQueue.getByLabel('Worker installation ID', { exact: true }).fill('0'.repeat(32));
    await assignedQueue.getByRole('button', { name: 'Filter workers', exact: true }).click();
    await expect(assignedQueue.getByRole('list', { name: 'Assigned work backlog' })).toContainText('0 ready');
    await assignedQueue.close();
    if (testInfo.project.name === 'postgres') {
        const directory = testInfo.outputPath('wrong-registry-worker');
        await mkdir(directory, { recursive: true });
        const wrong = native.startWorker({}, directory);
        const queue = await page.context().newPage();
        await expect.poll(async () => {
            await queue.goto(native.origin + '/app/queue#workers');
            return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
        }, { timeout: 15_000 }).toBe(1);
        await reloadDashboard(page);
        await expect(setup.getByText('A scan is queued or running.')).toBeVisible();
        await expect(setup.getByText('The assigned worker has no recent heartbeat.')).toBeVisible();
        await wrong.stop();
        await queue.close();
    }
    const scanWorker = native.startWorker();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await setup.textContent();
    }, { timeout: 15_000 }).toContain('must identify this exact host');
    await setup.getByRole('link', { name: 'Review registry image and credential' }).click();
    const editor = page.getByRole('region', { name: 'Edit registry image', exact: true });
    await expect(editor.getByLabel('Registry scan worker')).toHaveValue(workerId);
    await expect(editor.getByLabel('Immutable registry reference')).toHaveValue(reference);
    await editor.getByText('Store new credential in Vault KV', { exact: true }).click();
    await editor.getByLabel('Username', { exact: true }).fill('fixture-user');
    await editor.getByLabel('Pull token or password').fill('fixture-pull-token');
    const certificate = execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-days', '1', '-subj', '/CN=Registry fixture CA', '-keyout', '/dev/null'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    await editor.getByLabel('CA certificate (optional)', { exact: true }).fill(certificate);
    await editor.getByRole('button', { name: 'Store in Vault KV' }).click();
    await expect(editor.getByText('Stored in Vault KV. Save these settings to use it.')).toBeVisible();
    expect(JSON.parse([...vault.stored.values()][0])).toEqual({
        host: 'registry.example.test', username: 'fixture-user', token: 'fixture-pull-token', ca_certificate: certificate,
    });
    await editor.getByRole('button', { name: 'Test reference' }).click();
    await expect(editor.getByText('The credential bundle passed validation.')).toBeVisible();
    await editor.getByRole('button', { name: 'Save and scan' }).click();
    await expect(page).toHaveURL(setupUrl);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await page.getByRole('heading', { name: 'Inventory scan complete', exact: true }).count();
    }, { timeout: 15_000 }).toBe(1);
    const audit = await page.request.get(native.origin + '/settings/audit?format=csv&kind=registry_inventory_worker');
    expect(audit.ok()).toBe(true);
    const csv = await audit.text();
    expect(csv).toContain('Registry scan worker changed');
    expect(csv).toContain(workerId);
    expect(csv).not.toContain('wrong-registry');
    await page.getByRole('link', { name: 'View scan findings for ' + reference, exact: true }).click();
    await expect(page.getByText('CVE-FIXTURE-KUBE', { exact: true })).toBeVisible();
    await scanWorker.stop();
    await page.goto(native.origin + '/settings/registry-images');
    await page.locator('.asset-row').filter({ hasText: imageName }).getByRole('link', { name: 'View asset' }).click();
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await page.getByRole('link', { name: 'View scan audit history' }).click();
    const queuedScan = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Queued' });
    await expect(queuedScan).toContainText(workerId);
    await expect(queuedScan).not.toContainText('fixture:');
    native.startWorker();
    const completedScan = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return completedScan.count();
    }, { timeout: 15_000 }).toBe(1);
    await expect(completedScan).toContainText(workerId);
    const settings = native.origin + '/settings/worker-pools';
    const directory = testInfo.outputPath('registry-pool-worker');
    await mkdir(directory, { recursive: true });
    const sqlite = testInfo.project.metadata.database === 'sqlite';
    const flags = sqlite ? ['--identity-file', 'worker-id'] : [];
    const poolWorker = native.startWorker({}, directory, flags);
    const poolMember = await waitForWorkerInstallation(page, settings, directory, sqlite);
    const create = page.getByRole('region', { name: 'Create a worker pool' });
    await create.getByLabel('Pool name').fill('Private registry');
    await create.getByRole('button', { name: 'Create pool' }).click();
    const pool = page.getByRole('region', { name: 'Private registry', exact: true });
    const poolId = await pool.locator('input[name=pool]').first().inputValue();
    await pool.getByLabel('Worker installation').selectOption(poolMember);
    await pool.getByRole('button', { name: 'Enroll worker' }).click();
    await expect(pool.locator('a[href*="worker_installation="]')).toHaveAttribute('href', new RegExp(poolMember));
    await poolWorker.stop();
    await page.goto(native.origin + '/settings/registry-images');
    const savedImage = page.locator('.asset-row').filter({ hasText: imageName });
    await savedImage.getByLabel('Pool for this scan').selectOption(poolId);
    await savedImage.getByRole('button', { name: 'Scan', exact: true }).click();
    await savedImage.getByRole('link', { name: 'View scan in Queue' }).click();
    await expect(scanRow.getByText('No eligible worker online', { exact: false })).toBeVisible({ timeout: 15_000 });
    await expect(scanRow.getByRole('link', { name: 'Private registry', exact: true })).toBeVisible();
    const queuedScanUrl = page.url();
    await scanRow.getByRole('link', { name: 'Private registry', exact: true }).click();
    await pool.getByRole('link', { name: 'Open worker startup instructions' }).click();
    await expect(page.locator('#getting-started-inventory-worker-startup')).toHaveAttribute('open', '');
    await page.goto(queuedScanUrl);
    const resumedPoolWorker = native.startWorker({}, directory, flags);
    const selectedPoolWorker = scanRow.getByRole('link', { name: 'Inspect selected worker' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return selectedPoolWorker.getAttribute('href', { timeout: 1_500 }).catch(() => '');
    }, { timeout: 25_000 }).toContain(poolMember);
    await page.goto(native.origin + '/settings/audit?kind=registry_pool_scan&target=' + poolId);
    const auditRows = page.getByRole('listitem').filter({ hasText: 'Pooled registry scan' });
    await expect(auditRows.filter({ hasText: /Queued.*browser-admin/s })).toContainText(poolId);
    await expect(auditRows.filter({ hasText: /Completed.*worker/s })).toContainText(poolMember);
    await expect(auditRows).toHaveCount(2);
    await resumedPoolWorker.stop();
    await page.goto(native.origin + '/settings/registry-images');
    await savedImage.getByRole('link', { name: 'Edit', exact: true }).click();
    await editor.getByLabel('Registry scan pool').selectOption(poolId);
    await editor.getByLabel('Scan interval in minutes (0 for manual)').fill('10');
    await editor.getByRole('button', { name: 'Save and scan' }).click();
    await expect(savedImage.getByRole('link', { name: 'Private registry', exact: true })).toBeVisible();
    await savedImage.getByRole('link', { name: 'View scan in Queue' }).click();
    await expect(scanRow.getByText('No eligible worker online', { exact: false })).toBeVisible({ timeout: 15_000 });
    await page.goto(native.origin + '/settings/audit?kind=registry_scan_pool_changed&target=' + poolId);
    await expect(page.getByRole('listitem').filter({ hasText: 'Registry scan pool changed' })).toContainText('browser-admin');
    await page.goto(native.origin + '/app/queue?scan_target=connection#scheduled-scans');
    const scheduledRegistry = page.locator('#scheduled-scans').getByRole('row', { name: /^First fixture registry scan/ });
    await expect(scheduledRegistry.getByText('Current job pool · Private registry · No eligible worker online')).toBeVisible();
    const scheduledPoolWorker = native.startWorker({}, directory, flags);
    await expect(scheduledRegistry.getByText('Scheduled scan pool · Private registry')).toBeVisible({ timeout: 20_000 });
    await scheduledPoolWorker.stop();
    await page.goto(native.origin + '/settings/registry-images');
    const assetLink = savedImage.getByRole('link', { name: 'View asset' });
    const asset = decodeURIComponent(new URL(await assetLink.getAttribute('href'), native.origin).pathname.split('/').pop());
    await assetLink.click();
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await page.getByRole('link', { name: 'View scan audit history' }).click();
    const pooledAssetScan = page.getByRole('listitem').filter({ hasText: 'Worker pool ' + poolId });
    const assetQueued = pooledAssetScan.filter({ hasText: 'On-demand asset scan · Queued' });
    await expect(assetQueued).toHaveCount(1);
    await expect(assetQueued).not.toContainText('Worker installation ');
    const assetAuditUrl = page.url();
    await page.goto(native.origin + '/settings/registry-images');
    await savedImage.getByRole('link', { name: 'Edit', exact: true }).click();
    await editor.getByLabel('Registry scan pool').selectOption('');
    await editor.getByLabel('Scan interval in minutes (0 for manual)').fill('27');
    await editor.getByRole('button', { name: 'Save and scan' }).click();
    await expect(editor.getByRole('alert')).toHaveText('Wait for queued or running registry scans before changing the scan pool.');
    await expect(editor.getByLabel('Scan interval in minutes (0 for manual)')).toHaveValue('27');
    await expect(editor.getByLabel('Registry scan pool')).toHaveValue('');
    await page.goto(native.origin + '/settings/registry-images');
    await savedImage.getByRole('button', { name: 'Remove', exact: true }).click();
    await expect(savedImage.getByRole('alert')).toHaveText('Wait for queued or running registry scans before changing the scan pool.');
    await page.goto(assetAuditUrl);
    const assetWorker = native.startWorker({}, directory, flags);
    const assetComplete = pooledAssetScan.filter({ hasText: 'On-demand asset scan · Completed' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return assetComplete.count();
    }, { timeout: 20_000 }).toBe(1);
    await expect(assetComplete).toContainText(poolMember);
    await assetWorker.stop();

    await page.goto(native.origin + '/settings/scanning?asset=' + encodeURIComponent(asset));
    await page.getByLabel('Interval in minutes').fill('90');
    await page.getByRole('button', { name: 'Save scan schedule' }).click();
    const scheduledAudit = native.origin + '/settings/audit?kind=scheduled_asset_scan&target=' + encodeURIComponent(asset);
    await page.goto(scheduledAudit);
    const scheduled = page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Queued' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return scheduled.count();
    }, { timeout: 20_000 }).toBe(1);
    await expect(scheduled).toContainText('Worker pool ' + poolId);
    await expect(scheduled).toContainText('Scheduler');
    const completed = page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Completed' });
    await expect(completed).toHaveCount(0);

    await page.goto(native.origin + '/app/queue?scan_target=asset&scan_q=' + encodeURIComponent(asset) + '#scheduled-scans');
    const queuedAsset = page.locator('#scheduled-scans').getByRole('row').filter({ hasText: 'Current job pool' });
    await expect(queuedAsset).toContainText('Current job pool · Private registry · No eligible worker online');
    await expect(queuedAsset).toContainText('Queued at');
    await page.goto(scheduledAudit);
    native.startWorker({}, directory, flags);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return completed.count();
    }, { timeout: 20_000 }).toBe(1);
    await expect(completed).toContainText(poolMember);
    await expect(scheduled).toHaveCount(1);
});

test('store a Vault credential inline and keep the repository draft', async ({ native, page }) => {
    await bootstrap(page, native);
    const vault = await native.startVaultBundle({}, 'unused', true);
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Source type').selectOption('remote');
    const target = 'https://bitbucket.org/fixture-workspace/project.git';
    await page.getByLabel('Name', { exact: true }).fill('Vault fixture repository');
    await page.getByLabel('Git branch').fill('deploy/production');
    await page.getByLabel('HTTPS repository URL').fill(target);
    const editor = page.locator('.credential-editor');
    await editor.getByText('Store new credential in Vault KV', { exact: true }).click();
    const repositoryUrl = page.getByLabel('HTTPS repository URL');
    const gitUsername = editor.getByLabel('Username', { exact: true });
    const bitbucketPreset = editor.getByRole('button', { name: 'Use x-token-auth for the repository token' });
    await repositoryUrl.fill('https://bitbucket.org.fixture.test/team/project.git');
    await expect(bitbucketPreset).toHaveCount(0);
    await repositoryUrl.fill('https://github.com/fixture-workspace/project.git');
    await editor.getByRole('button', { name: 'Use x-access-token for the repository token' }).click();
    await expect(gitUsername).toHaveValue('x-access-token');
    await repositoryUrl.fill(target);
    await expect(gitUsername).toHaveValue('x-access-token');
    await bitbucketPreset.click();
    await expect(gitUsername).toHaveValue('x-token-auth');
    await editor.getByLabel('Access token', { exact: true }).fill('fixture-access-token');
    const certificate = execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-days', '1', '-subj', '/CN=Git fixture CA', '-keyout', '/dev/null'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    await editor.getByLabel('CA certificate (optional)', { exact: true }).fill(certificate);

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
        repository: target, username: 'x-token-auth', token: 'fixture-access-token', ca_certificate: certificate,
    });
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Vault fixture repository');
    await expect(page.getByLabel('HTTPS repository URL')).toHaveValue(target);
    await expect(page.getByLabel('Git branch')).toHaveValue('deploy/production');

    await editor.getByRole('button', { name: 'Test reference' }).click();
    await expect(editor.getByText('The credential bundle passed validation.')).toBeVisible();
    const settings = page.waitForRequest(request => request.url() === native.origin + '/settings/connections' && request.method() === 'POST');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const submitted = (await settings).postData();
    expect(submitted).not.toContain('fixture-access-token');
    await expect(page.getByText('Vault fixture repository', { exact: true })).toBeVisible();
    await page.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Managed Git credential')).toHaveValue(reference);
    await expect(page.getByLabel('Git branch')).toHaveValue('deploy/production');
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
        await expect(cloud).toContainText('Start an inventory worker to run this discovery.');
        const missingCli = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return await cloud.textContent();
        }).toContain('Recent inventory workers could not find this command on PATH.');
        await cloud.getByLabel('Cloud provider').selectOption('azure');
        await expect(cloud).toContainText('Managed Azure credentials use Azure Resource Manager over HTTPS.');
        await cloud.getByLabel('Use the worker’s cloud identity').check();
        await expect(cloud).toContainText('Requires az on the inventory worker.');
        await cloud.getByLabel('Use the worker’s cloud identity').uncheck();
        await cloud.getByLabel('Cloud provider').selectOption('gcp');
        await expect(cloud).toContainText('Requires gcloud on the inventory worker.');
        await cloud.getByLabel('Cloud provider').selectOption('aws');
        await missingCli.stop();
        await cloud.getByLabel('AWS account ID').fill('123456789012');
        await cloud.getByLabel('AWS region').fill('eu-west-1');
        await cloud.getByLabel('Managed credential reference').fill('fixture:aws');
        await cloud.getByRole('button', { name: 'Queue cloud discovery' }).click();
        await expect(cloud).toContainText('queued');

        native.startWorker();
        const report = page.locator('#discovered-candidates');
        const observe = async message => {
            await expect.poll(async () => {
                await reloadDashboard(page);
                return cloud.textContent();
            }, { timeout: 15_000 }).toContain(message);
        };
        await observe('3 delivery candidates observed.');
        await expect(cloud).toContainText('Recent inventory workers report this command on PATH.');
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
        await expect.poll(async () => {
            await reloadDashboard(page);
            const [status, candidate] = await Promise.all([cloud.textContent(), cluster.textContent()]);
            return status.includes('Could not list cloud clusters.') && candidate.includes('Previous observation');
        }, { timeout: 15_000 }).toBe(true);
        await expect(cluster.getByText('Configure another connection')).toHaveCount(0);
        await refresh('empty');
        await observe('2 delivery candidates observed.');
        await expect(cluster).toHaveCount(0);
        await expect(vmLink).toHaveAttribute('href', vmPath);
        await cloud.getByRole('link', { name: 'View discovery job', exact: true }).click();
        const cloudRow = page.getByRole('row').filter({ hasText: 'AWS · 123456789012' });
        await expect(cloudRow).toContainText('2 delivery candidates observed.');
        await cloudRow.getByRole('link', { name: 'View discovery job audit' }).click();
        const jobEvents = page.getByRole('listitem').filter({ hasText: 'Cloud delivery discovery' });
        await expect(jobEvents).toHaveCount(2);
        const bookmark = await jobEvents.first().getByRole('link', { name: /Job \d+ in Queue/ }).getAttribute('href');
        expect(bookmark).toContain('inventory_cloud_job=');
        await page.goto(native.origin + bookmark);
        await cloudRow.getByRole('link', { name: 'Open cloud discovery settings' }).click();
        await expect(page).toHaveURL(/\/settings\/delivery-discovery\?edit=[a-f0-9]{64}#cloud-discovery-editor$/);
        const editor = cloud.getByRole('form', { name: 'Refresh AWS · 123456789012 / eu-west-1' });
        await expect(editor.getByLabel('AWS account ID')).toHaveValue('123456789012');
        await expect(editor.getByLabel('AWS region')).toHaveValue('eu-west-1');
        await expect(editor.getByLabel('Managed credential reference')).toHaveValue('fixture:aws');
        await aws.setClusterProbe('wrong-account');
        await editor.getByRole('button', { name: 'Queue cloud discovery' }).click();
        await observe('The AWS identity does not match the selected account.');
        await page.goto(native.origin + bookmark);
        await expect(page.getByRole('status').filter({ hasText: 'Queue no longer shows cloud discovery job' })).toBeVisible();
        await page.getByRole('link', { name: 'View its audit history' }).click();
        await expect(jobEvents).toHaveCount(2);
        await expect(jobEvents.filter({ hasText: '2 delivery candidates observed.' })).toBeVisible();
        await page.goto(native.origin + '/settings/delivery-discovery#cloud-discovery');
        await cloud.getByRole('link', { name: 'View discovery audit' }).click();
        await expect(page.getByRole('listitem').filter({ hasText: 'Cloud delivery discovery' })).toHaveCount(8);
        const exportUrl = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const history = await (await page.request.get(native.origin + exportUrl)).text();
        const events = history.trim().split('\r\n').slice(1);
        const queued = events.filter(row => row.includes('"browser-admin","Cloud delivery discovery"') && row.includes('"Queued"'));
        const results = events.filter(row => row.includes('"worker","Cloud delivery discovery"'));
        const jobIds = rows => rows.map(auditCsvJobId).sort();
        expect(queued).toHaveLength(4);
        expect(results).toHaveLength(4);
        expect(jobIds(queued).every(Boolean)).toBe(true);
        expect(jobIds(results)).toEqual(jobIds(queued));
        expect(history).toContain('Could not list cloud clusters.');
        expect(history).toContain('The AWS identity does not match the selected account.');
        expect(history).not.toContain('fixture:aws');
        expect(history).not.toContain('fixture-secret');
        await page.goto(native.origin + '/settings/delivery-discovery#cloud-discovery');
        await cloud.getByRole('link', { name: 'View discovery job', exact: true }).click();
        await expect(cloudRow).toContainText('The AWS identity does not match the selected account.');
        await cloudRow.getByRole('link', { name: 'Open cloud discovery settings' }).click();
        await expect(editor.getByLabel('AWS account ID')).toHaveValue('123456789012');
        await aws.setClusterProbe('empty');
        await editor.getByRole('button', { name: 'Queue cloud discovery' }).click();
        await observe('2 delivery candidates observed.');
    });
});

test.describe('missing worker tools during setup', () => {
    test.use({ fixtureEnv: { PATH: '/patchrocket-fixture-without-tools' } });

    test('shows the missing Kubernetes tool from the live worker heartbeat', async ({ native, page }, testInfo) => {
        await bootstrap(page, native);
        await page.goto(native.origin + '/settings/getting-started');
        await page.getByRole('link', { name: 'Start with infrastructure' }).click();
        await page.getByRole('link', { name: 'Kubernetes cluster', exact: true }).click();
        await page.getByLabel('Name', { exact: true }).fill('Setup cluster with missing tools');
        await page.getByLabel('Kubeconfig context').fill('fixture-context');
        await page.getByLabel('Namespaces', { exact: true }).fill('default');
        await page.getByRole('button', { name: 'Save and continue setup', exact: true }).click();
        const setup = page.getByRole('region', { name: 'Set up Setup cluster with missing tools' });
        await expect(setup).toContainText('Start an inventory worker to continue.');
        const missingWorker = native.startWorker();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return await setup.getByText('Recent inventory workers could not find kubectl on PATH.', { exact: false }).count();
        }).toBe(1);
        await setup.getByRole('button', { name: 'Check saved Kubernetes access' }).click();
        await expect(setup.getByRole('alert')).toContainText('kubectl could not be found.', { timeout: 15_000 });
        await setup.getByRole('link', { name: 'View check in Queue' }).click();
        await expect(page.locator('#connection-checks')).toContainText('kubectl could not be found.');
        await page.goBack();
        await setup.getByRole('link', { name: 'Inspect inventory workers' }).click();
        await expect(page).toHaveURL(/\/app\/queue\?.*#workers$/);
        const workers = page.locator('#workers');
        await expect(workers.getByText(/^Missing on PATH: .*kubectl/)).toBeVisible();
        await workers.getByText('Worker tools on PATH', { exact: true }).click();
        await expect(workers.getByRole('listitem').filter({ hasText: /^kubectl · Missing$/ })).toBeVisible();
        await page.goBack();
        const tools = testInfo.outputPath('worker-tools');
        await mkdir(tools, { recursive: true });
        await symlink('/bin/true', join(tools, 'kubectl'));
        const otherWorker = native.startWorker({ PATH: tools });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return await setup.textContent();
        }).toContain('Some inventory workers are missing kubectl on PATH.');
        await expect(setup).not.toContainText('Recent inventory workers could not find kubectl on PATH.');
        const sharedQueue = page.getByText('2 workers are online.', { exact: false });
        await expect(sharedQueue).toBeVisible();
        await setup.getByRole('link', { name: 'Inspect inventory workers' }).click();
        for (const [worker, found] of [[missingWorker, false], [otherWorker, true]]) {
            const row = workers.getByRole('row').filter({ hasText: new RegExp('PID ' + worker.pid + '(?![0-9])') });
            await expect(row.getByText(/^Missing on PATH: .*kubectl/)).toHaveCount(found ? 0 : 1);
            await row.getByText('Worker tools on PATH', { exact: true }).click();
            await expect(row.getByRole('listitem').filter({ hasText: found ? /^kubectl · Found$/ : /^kubectl · Missing$/ })).toBeVisible();
        }
        await workers.getByRole('link', { name: 'View installation heartbeats' }).first().click();
        await expect(page).toHaveURL(/worker_installation=[a-f0-9]{32}/);
        const installationStatus = workers.getByRole('status', { name: 'Selected installation heartbeat' });
        await expect(installationStatus).toContainText('2 processes recently seen for this installation');
        for (const worker of [missingWorker, otherWorker]) {
            await expect(workers.getByRole('row').filter({ hasText: new RegExp('PID ' + worker.pid + '(?![0-9])') })).toBeVisible();
        }
        const unmatchedInstallation = new URL(page.url());
        unmatchedInstallation.searchParams.set('worker_installation', '0'.repeat(32));
        await page.goto(unmatchedInstallation.href);
        await expect(installationStatus).toContainText('No recent heartbeat for this installation');
        await page.goBack();
        await page.goBack();
        await missingWorker.stop();
        await page.goBack();
        await reloadDashboard(page);
        await expect(sharedQueue).toHaveCount(0);
        await expect(page.getByRole('status', { name: 'Inventory worker heartbeat' })).toHaveText('Recent heartbeat');
    });
});

test.describe('managed EKS credentials', () => {
    test.use({ fixtureEnv: { AWS_PROFILE: 'ambient-fixture' } });

    test('use a managed EKS bundle for Kubernetes namespace and delivery discovery', async ({ native, page }, testInfo) => {
        test.setTimeout(150_000);
        await bootstrap(page, native);
        const vault = await native.startVaultBundle({
            region: 'eu-west-1', cluster_name: 'fixture-eks', server: 'https://eks.example.test',
            ca_data: 'Zml4dHVyZQ==', access_key_id: 'fixture-access',
            secret_access_key: 'fixture-secret', session_token: 'fixture-session',
        }, 'eks');
        await configureVault(page, native, vault);
        await native.stubEks();
        let worker = native.startWorker();
        await page.goto(native.origin + '/settings/getting-started');
        await page.getByRole('link', { name: 'Kubernetes cluster', exact: true }).click();
        const workerPicker = page.getByLabel('Discovery and scan worker');
        await expect.poll(async () => {
            await reloadDashboard(page);
            return workerPicker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
                .then(() => workerPicker.locator('option').count(), () => 0);
        }, { timeout: 15_000 }).toBe(2);
        const installation = await workerPicker.locator('option').nth(1).getAttribute('value');
        await workerPicker.selectOption(installation);
        const statusPath = /\/api\/kubernetes\/checks\/[a-f0-9]{32}$/;
        const lookups = [];
        page.on('request', request => {
            if (request.method() === 'POST' && /\/api\/kubernetes\/(contexts|namespaces)$/.test(request.url())) {
                lookups.push(new URL(request.url()).pathname);
            }
        });
        const interruptLookup = () => page.route(statusPath, route => route.fulfill({ status: 503, json: { error: 'Worker status temporarily unavailable.' } }), { times: 1 });
        await interruptLookup();
        await page.getByRole('button', { name: 'List kubeconfig contexts' }).click();
        await page.getByRole('button', { name: 'Resume context lookup' }).click();
        await page.getByLabel('Discovered context').selectOption('registered-fixture');
        await page.getByLabel('Credential source').selectOption('managed');
        await page.getByLabel('Credential reference', { exact: true }).fill('fixture:eks');
        await page.getByRole('button', { name: 'Test reference' }).first().click();
        await expect(page.getByText('The credential bundle passed validation.')).toBeVisible();

        await interruptLookup();
        await page.getByRole('button', { name: 'List namespaces' }).click();
        const lookupLink = page.getByRole('link', { name: 'View lookup in Queue' });
        await expect(lookupLink).toHaveAttribute('href', /check_id=[a-f0-9]{32}/);
        const lookupUrl = await lookupLink.getAttribute('href');
        await page.getByRole('button', { name: 'Resume namespace lookup' }).click();
        const namespaces = page.getByLabel('Add a discovered namespace');
        await expect(namespaces.locator('option')).toHaveText(['Select a namespace', 'fixture-namespace']);
        await expect(lookupLink).toHaveAttribute('href', lookupUrl);
        expect(lookups).toEqual(['/api/kubernetes/contexts', '/api/kubernetes/namespaces']);
        await page.getByLabel('Docker build tracing').selectOption('static');
        await page.getByLabel('Name', { exact: true }).fill('EKS delivery fixture');
        await page.getByLabel('Namespaces', { exact: true }).fill('wrong-namespace');
        await page.getByRole('button', { name: 'Save and continue setup', exact: true }).click();
        await expect(page).toHaveURL(/\/settings\/getting-started\?connection=[a-f0-9]{32}#getting-started-discovery\//);
        const setupUrl = page.url();
        const setup = page.getByRole('region', { name: 'Set up EKS delivery fixture' });
        if (testInfo.project.name === 'postgres') {
            await worker.stop();
            const directory = testInfo.outputPath('separate-cluster-worker-state');
            await mkdir(directory, { recursive: true });
            const otherWorker = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' }, directory);
            await expect.poll(async () => {
                await reloadDashboard(page);
                return setup.textContent();
            }).toContain('Start the assigned worker to continue.');
            await expect(setup.getByRole('button', { name: 'Check saved Kubernetes access' })).toHaveCount(0);
            worker = native.startWorker();
            await expect.poll(async () => {
                await reloadDashboard(page);
                return setup.getByRole('button', { name: 'Check saved Kubernetes access' }).count();
            }).toBe(1);
            await otherWorker.stop();
        }
        await setup.getByRole('button', { name: 'Check saved Kubernetes access' }).click();
        await expect(setup.getByRole('alert')).toHaveText('The worker could not confirm all required Kubernetes list permissions.', { timeout: 15000 });
        await expect(setup.getByRole('button', { name: 'Discover Kubernetes workloads' })).toHaveCount(0);
        await expect(setup.getByRole('link', { name: 'View check in Queue' })).toBeVisible();
        await reloadDashboard(page);
        await setup.getByRole('link', { name: 'Edit Kubernetes settings' }).click();
        await expect(workerPicker).toHaveValue(installation);
        await expect(page.getByLabel('Namespaces', { exact: true })).toHaveValue('wrong-namespace');
        await page.getByLabel('Namespaces', { exact: true }).fill('default');
        await page.getByRole('button', { name: 'Save and continue setup', exact: true }).click();
        await expect(page).toHaveURL(setupUrl);
        await expect(setup.getByRole('alert')).toHaveCount(0);
        await setup.getByRole('button', { name: 'Check saved Kubernetes access' }).click();
        await expect(setup.getByText('The Kubernetes identity has the required inventory permissions.')).toBeVisible({ timeout: 15000 });
        await reloadDashboard(page);
        await expect(setup.getByText('The Kubernetes identity has the required inventory permissions.')).toBeVisible();
        await expect(setup.getByRole('button', { name: 'Discover Kubernetes workloads' })).toBeVisible();
        await setup.getByRole('link', { name: 'View check in Queue' }).click();
        await expect(page).toHaveURL(/\/app\/queue\?check_id=/);
        await expect.poll(async () => {
            await reloadDashboard(page);
            await expect(page.getByRole('region', { name: 'Connection checks' })).toBeVisible();
            return page.getByRole('region', { name: 'Connection checks' }).getByText('Passed', { exact: true }).count();
        }, { timeout: 15_000 }).toBe(1);
        await expect(page.getByRole('region', { name: 'Connection checks' }).getByRole('link', { name: 'Inspect selected worker' }))
            .toHaveAttribute('href', new RegExp('worker_installation=' + installation));
        await page.goto(setupUrl);
        await setup.getByRole('button', { name: 'Discover Kubernetes workloads' }).click();
        const registrySettings = setup.getByRole('link', { name: 'Configure registry hosts to scan' });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return registrySettings.count();
        }, { timeout: 15000 }).toBe(1);
        await registrySettings.click();
        await page.getByLabel('Registry hosts to scan').fill('registry.example.test');
        await page.getByRole('button', { name: 'Save and continue setup' }).click();
        await expect(page).toHaveURL(setupUrl);
        await native.hideTrivy();
        await setup.getByRole('button', { name: 'Queue Kubernetes image scans' }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return setup.textContent();
        }, { timeout: 15000 }).toContain('1 image scans queued.');
        await expect.poll(async () => {
            await reloadDashboard(page);
            return setup.textContent();
        }, { timeout: 15000 }).toContain('Image scans · 0 in progress · 0 completed · 1 failed');
        const failedImages = setup.getByRole('list', { name: 'Failed Kubernetes image scans' });
        await expect(failedImages).toContainText('Trivy could not be found on the worker.');
        const workerTools = failedImages.getByRole('link', { name: 'Inspect inventory worker tools' });
        await workerTools.click();
        await expect(page).toHaveURL(url => url.searchParams.get('worker_transport') === 'jobs' && url.hash === '#workers');
        await page.goto(setupUrl);
        await native.showTrivy();
        await native.failVulnerabilityScans();
        await setup.getByRole('button', { name: 'Retry Kubernetes image scans' }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return setup.textContent();
        }, { timeout: 15000 }).toContain('Trivy could not scan and verify the configured registry digest and platform.');
        const scanReference = await failedImages.locator('code').textContent();
        await expect(failedImages).toContainText('registry.example.test/team/app@sha256:');
        await expect(failedImages).toContainText('Trivy could not scan and verify the configured registry digest and platform.');
        const failedImageAudit = failedImages.getByRole('link', { name: /View image scan job/ });
        await expect(failedImageAudit).toHaveAttribute('href', /kind=on_demand_asset_scan&target=[0-9]+&setup_return=/);
        await failedImages.getByRole('link', { name: 'View scan history for this image' }).click();
        const scanCluster = new URL(setupUrl).searchParams.get('connection');
        await expect(page).toHaveURL(url => url.searchParams.get('target') === scanReference
            && url.searchParams.get('scan_cluster') === scanCluster);
        const scanFailureReason = 'Trivy could not scan and verify the configured registry digest and platform.';
        const failedScanRecord = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Failed' })
            .filter({ hasText: scanFailureReason });
        await expect(failedScanRecord).toContainText(scanReference);
        await expect(failedScanRecord).toContainText(scanFailureReason);
        const clusterExport = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        expect(await (await page.request.get(native.origin + clusterExport)).text()).toContain('Cluster connection ' + scanCluster);
        await page.getByLabel('Kubernetes connection ID').fill('0'.repeat(32));
        await page.getByRole('button', { name: 'Filter', exact: true }).click();
        await expect(page.getByText('No matching audit events.')).toBeVisible();
        await page.getByRole('link', { name: '← Connection setup' }).click();
        await expect(failedImages).toBeVisible();
        const [credentialsTab] = await Promise.all([
            page.waitForEvent('popup'),
            failedImages.getByRole('link', { name: /Manage registry credentials for image scan job/ }).click(),
        ]);
        await expect(credentialsTab.getByRole('heading', { name: 'Registry host credentials' })).toBeVisible();
        await expect(credentialsTab.getByLabel('Registry host', { exact: true })).toHaveValue('registry.example.test');
        await credentialsTab.close();
        await native.restoreVulnerabilityScans();
        const poolSettings = native.origin + '/settings/worker-pools';
        const registryDirectory = testInfo.outputPath('kubernetes-registry-worker');
        await mkdir(registryDirectory, { recursive: true });
        const sqlite = testInfo.project.metadata.database === 'sqlite';
        const registryFlags = sqlite ? ['--identity-file', 'worker-id'] : [];
        const registryWorker = native.startWorker({}, registryDirectory, registryFlags);
        const registryWorkerId = await waitForWorkerInstallation(page, poolSettings, registryDirectory, sqlite);
        const create = page.getByRole('region', { name: 'Create a worker pool' });
        await create.getByLabel('Pool name').fill('Registry network');
        await create.getByRole('button', { name: 'Create pool' }).click();
        const registryPool = page.getByRole('region', { name: 'Registry network', exact: true });
        const poolId = await registryPool.locator('input[name=pool]').first().inputValue();
        await registryPool.getByLabel('Worker installation').selectOption(registryWorkerId);
        await registryPool.getByRole('button', { name: 'Enroll worker' }).click();
        await expect(registryPool.locator('a[href*="worker_installation="]')).toHaveAttribute('href', new RegExp(registryWorkerId));
        await registryWorker.stop();
        await page.goto(native.origin + '/settings/registry-images');
        const image = page.getByRole('region', { name: 'Add registry image', exact: true });
        await image.getByLabel('Name', { exact: true }).fill('Matching Kubernetes image');
        await image.getByLabel('Immutable registry reference').fill(scanReference);
        await image.getByLabel('Registry scan pool').selectOption(poolId);
        await image.getByRole('button', { name: 'Save and scan' }).click();
        await expect(page.locator('.asset-row').filter({ hasText: 'Matching Kubernetes image' })).toContainText('Registry network');
        await page.goto(poolSettings);
        await create.getByLabel('Pool name').fill('Cluster network');
        await create.getByRole('button', { name: 'Create pool' }).click();
        const clusterPool = page.getByRole('region', { name: 'Cluster network', exact: true });
        const clusterPoolId = await clusterPool.locator('input[name=pool]').first().inputValue();
        await clusterPool.getByLabel('Worker installation').selectOption(installation);
        await clusterPool.getByRole('button', { name: 'Enroll worker' }).click();
        await expect(clusterPool.locator('a[href*="worker_installation="]')).toHaveAttribute('href', new RegExp(installation));
        await page.goto(native.origin + '/app/clusters');
        const clusterRow = page.locator('.asset-row').filter({ hasText: 'EKS delivery fixture' });
        await clusterRow.getByLabel('Pool for this Kubernetes request').selectOption(clusterPoolId);
        await clusterRow.getByRole('button', { name: 'Discover', exact: true }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return clusterRow.textContent({ timeout: 1_500 }).catch(() => '');
        }, { timeout: 15_000 }).toContain('complete');
        await clusterRow.getByRole('link', { name: 'Edit', exact: true }).click();
        await page.getByRole('combobox', { name: 'Kubernetes inventory pool', exact: true }).selectOption(clusterPoolId);
        await page.getByRole('button', { name: 'Save connection', exact: true }).click();
        await expect(clusterRow.getByRole('link', { name: 'Cluster network', exact: true })).toBeVisible();
        const poolChanges = await page.context().newPage();
        await poolChanges.goto(native.origin + '/settings/audit?kind=kubernetes_inventory_pool_changed&target=' + clusterPoolId);
        await expect(poolChanges.getByRole('listitem').filter({ hasText: 'Kubernetes inventory pool changed' })).toContainText('browser-admin');
        await poolChanges.close();
        await worker.stop();
        const otherDirectory = testInfo.outputPath('unassigned-kubernetes-check-worker');
        await mkdir(otherDirectory, { recursive: true });
        const otherWorker = native.startWorker({}, otherDirectory, registryFlags);
        await page.goto(setupUrl);
        await setup.getByRole('button', { name: 'Check saved Kubernetes access' }).click();
        await expect(setup.getByText('Kubernetes access check queued in Cluster network')).toBeVisible();
        const checkQueue = await page.context().newPage();
        const checkLink = await setup.getByRole('link', { name: 'View check in Queue' }).getAttribute('href');
        await checkQueue.goto(native.origin + checkLink);
        const poolCheck = checkQueue.locator('#connection-checks');
        await expect(poolCheck.getByText('No eligible worker online', { exact: false })).toBeVisible();
        await expect(poolCheck.getByRole('link', { name: 'Cluster network', exact: true })).toBeVisible();
        worker = native.startWorker();
        await expect(setup.getByText('The Kubernetes identity has the required inventory permissions.')).toBeVisible({ timeout: 20_000 });
        await checkQueue.reload();
        await expect(poolCheck.getByRole('link', { name: 'Inspect selected worker' })).toHaveAttribute('href', new RegExp(installation));
        await checkQueue.goto(native.origin + '/settings/audit?kind=worker_pool_cluster_access_check&target=' + clusterPoolId);
        const checked = checkQueue.getByRole('listitem').filter({ hasText: 'Worker pool Kubernetes access checked' });
        await expect(checked).toContainText('Passed');
        await expect(checked).toContainText('Worker installation ' + installation);
        await expect(checked).toContainText(/\d+\/\d+ permissions confirmed/);
        await checkQueue.close();
        await otherWorker.stop();
        await page.goto(native.origin + '/app/clusters');
        await clusterRow.getByRole('button', { name: 'Discover and queue image scans' }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return clusterRow.textContent({ timeout: 1_500 }).catch(() => '');
        }, { timeout: 15_000 }).toContain('1 image scans queued.');
        await page.goto(setupUrl);
        const waitingPools = setup.getByRole('list', { name: 'Kubernetes image scan worker pools' });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return waitingPools.textContent({ timeout: 1_500 }).catch(() => '');
        }, { timeout: 15_000 }).toContain('1 image scan pending · Registry network · No eligible worker online');
        await expect(waitingPools.getByRole('link', { name: 'Registry network' })).toHaveAttribute(
            'href', '/settings/worker-pools#worker-pool-' + poolId);
        native.startWorker({}, registryDirectory, registryFlags);
        await expect.poll(async () => {
            await reloadDashboard(page);
            return setup.textContent();
        }, { timeout: 15000 }).toContain('Image scans · 0 in progress · 1 completed · 0 failed');
        const findings = setup.getByRole('link', { name: 'View cluster findings' });
        await expect(findings).toHaveAttribute('href', /^\/assets\/[a-f0-9]{64}.*#asset-vulnerabilities$/);
        await findings.click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return page.locator('#asset-vulnerabilities').getByText('CVE-FIXTURE-KUBE', { exact: true }).count();
        }, { timeout: 15000 }).toBeGreaterThan(0);
        await page.goto(setupUrl);
        await setup.getByRole('link', { name: 'View latest image scan request in Audit' }).click();
        await expect(page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Queued' })).toHaveCount(1);
        await expect(page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' })).toHaveCount(1);
        await expect(page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Failed' })).toHaveCount(0);
        await page.getByRole('link', { name: '← Connection setup' }).click();
        await expect(setup).toBeVisible();
        await setup.getByRole('link', { name: 'View cluster image scan audit' }).click();
        const childQueued = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Queued' });
        const childDone = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' });
        await expect(childQueued).toHaveCount(3);
        await expect(page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Failed' })).toHaveCount(2);
        const clusterAudit = page.url();
        await childDone.getByRole('link', { name: /^[a-f0-9]{64}$/ }).click();
        await page.getByRole('region', { name: 'Asset vulnerabilities' })
            .getByRole('link', { name: 'View scan audit for this image' }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('target') === scanReference);
        await expect(childQueued).toHaveCount(3);
        await page.getByLabel('Scan outcome').selectOption('failed');
        await page.getByRole('button', { name: 'Filter', exact: true }).click();
        await expect(failedScanRecord).toHaveCount(1);
        await expect(childQueued).toHaveCount(0);
        await expect(childDone).toHaveCount(0);
        const failuresExport = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const failureRecords = (await (await page.request.get(native.origin + failuresExport)).text()).trim().split('\r\n');
        expect(failureRecords).toHaveLength(3);
        expect(failureRecords.slice(1).some(record => record.includes(scanFailureReason))).toBe(true);
        await page.getByRole('link', { name: '← Image vulnerabilities' }).click();
        await expect(page.getByRole('region', { name: 'Asset vulnerabilities' })).toBeFocused();
        await page.goto(clusterAudit);
        const exactImageAudit = await page.request.get(native.origin + '/settings/audit?' + new URLSearchParams({
            kind: 'on_demand_asset_scan', target: scanReference, format: 'csv',
        }));
        const imageRecords = (await exactImageAudit.text()).trim().split('\r\n').slice(1);
        expect(imageRecords).toHaveLength(6);
        for (const record of imageRecords) {
            expect(record).toContain('Image ' + scanReference);
            expect(record).toContain('Platform linux/');
        }
        expect(imageRecords.filter(record => record.includes(scanFailureReason))).toHaveLength(1);
        const origin = childDone.getByRole('link', { name: /^Cluster job / });
        const originLabel = await origin.textContent();
        await expect(childQueued.filter({ hasText: originLabel })).toContainText('Cluster discovery worker');
        await expect(childQueued.filter({ hasText: originLabel })).toContainText('Worker pool ' + poolId);
        await expect(childDone).toContainText('Worker installation ' + registryWorkerId);
        const inventoryAudit = await page.context().newPage();
        await inventoryAudit.goto(native.origin + '/settings/audit?kind=kubernetes_pool_inventory&target=' + clusterPoolId);
        const requests = inventoryAudit.getByRole('listitem').filter({ hasText: 'Pooled Kubernetes inventory' });
        await expect(requests.filter({ hasText: /Queued.*browser-admin/s })).toHaveCount(2);
        const completedRequests = requests.filter({ hasText: 'Worker installation ' + installation });
        await expect(completedRequests).toHaveCount(2);
        await inventoryAudit.close();
        await origin.click();
        await expect(childQueued).toHaveCount(1);
        await expect(childDone).toHaveCount(1);
        await childDone.getByRole('link', { name: 'Open cluster setup' }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('connection') === new URL(setupUrl).searchParams.get('connection'));
        await expect(setup).toBeVisible();
        await expect(setup.getByRole('link', { name: /Manage registry host credentials/ })).toBeVisible();
        await setup.getByRole('button', { name: 'Retry Kubernetes image scans' }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return setup.textContent();
        }, { timeout: 15000 }).toContain('0 image scans queued.');
        await page.goto(native.origin + '/app/clusters');
        await page.getByRole('link', { name: 'Edit', exact: true }).click();
        await expect(page.getByLabel('Docker build tracing')).toHaveValue('static');
        await page.getByRole('button', { name: 'Discover delivery services' }).click();
        await page.goto(native.origin + '/settings/delivery-discovery');
        await expect.poll(async () => {
            await reloadDashboard(page);
            return page.locator('#discovered-candidates').textContent();
        }, { timeout: 15_000 }).toContain('jenkins.default.svc');
    });
});

test('build a deployment bundle for hosts and base images without an installed copy', async ({ native, page }, testInfo) => {
    test.setTimeout(90_000);
    let builder;
    try {
        builder = execFileSync('docker', ['image', 'inspect', '--format', '{{.Id}}', 'postgres:16-alpine'], { encoding: 'utf8' }).trim();
    } catch {
        test.skip(true, 'Needs the offline builder image.');
    }
    await bootstrap(page, native);
    const repository = await native.createRepository({
        'build.sh': 'set -eu\ntest -n "$SOURCE_DATE_EPOCH"\ntest "$(uname -n)" = patchrocket-build\nmkdir dist\ncp cli.sh "$1"\ncp service.sh "$2"\nchmod 755 "$1" "$2"\n',
        'test.sh': 'set -eu\ntest "$("$1")" = fixed\ntest "$("$2")" = service\n',
        'cli.sh': '#!/bin/sh\necho old\n',
        'service.sh': '#!/bin/sh\necho service\n',
    });
    const revision = () => execFileSync('git', ['-C', repository, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const baseline = revision();
    await native.commitRepositoryFile(repository, 'cli.sh', '#!/bin/sh\necho fixed\n');
    const fixing = revision();
    native.startWorker();
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Bundle source fixture');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const source = page.locator('.asset-row').filter({ hasText: 'Bundle source fixture' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return source.getByRole('link', { name: 'View asset' }).count();
    }, { timeout: 15_000 }).toBe(1);

    await page.goto(native.origin + '/settings/executables');
    const form = page.getByRole('region', { name: 'Register an executable' });
    await form.getByLabel('Delivery').selectOption('bundle');
    await expect(form.locator('[name=host]')).toHaveCount(0);
    await form.getByLabel('Bundle name').fill('runtime-linux');
    await form.getByLabel('Destination path').fill('/usr/local/bin/cli');
    await form.getByLabel('Application repository').selectOption({ label: 'source' });
    await form.getByLabel('Baseline source commit').fill(baseline);
    await form.getByLabel('Local builder image ID or digest').fill(builder);
    await form.getByLabel('Output path').fill('dist/cli');
    await form.getByLabel('Additional executables').fill('dist/service /usr/local/bin/cli');
    await form.getByLabel('Committed build script').fill('build.sh');
    await form.getByLabel('Committed test script').fill('test.sh');
    await form.getByRole('button', { name: 'Save executable' }).click();
    await expect(form.getByRole('alert')).toContainText('non-overlapping');
    const extra = 'dist/service /usr/local/sbin/service';
    await form.getByLabel('Additional executables').fill(extra);
    await form.getByRole('button', { name: 'Save executable' }).click();
    await expect(page.getByRole('region', { name: 'Edit executable' }).getByLabel('Additional executables')).toHaveValue(extra);
    await page.goto(native.origin + '/binaries');
    await page.getByRole('link', { name: 'runtime-linux · Deployment bundle', exact: true }).click();
    await expect(page.getByText('Built from', { exact: true })).toBeVisible();
    await expect(page.getByText('Hosted by', { exact: true })).toHaveCount(0);
    await page.goto(native.origin + '/binaries');
    await page.locator('summary').getByText('Queue verified build', { exact: true }).click();
    await page.getByLabel('Fixing commit').fill(fixing);
    await page.getByRole('button', { name: 'Queue verified build', exact: true }).click();
    await page.waitForURL('**/remediations/**');
    const remediation = new URL(page.url()).pathname;
    const approve = page.getByRole('button', { name: 'Approve bundle' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return approve.count();
    }, { timeout: 25_000 }).toBe(1);
    expect((await page.request.get(native.origin + remediation + '/binary')).status()).toBe(404);
    expect((await page.request.get(native.origin + remediation + '/binary?file=0')).status()).toBe(404);
    await expect(page.locator('#remediation-plan')).toContainText('dist/service → /usr/local/sbin/service');
    const tokenScope = 'independent-verification-' + remediation.split('/').pop();
    const tokens = await page.request.get(native.origin + '/api' + remediation + '/approval-tokens');
    const verification = await page.request.post(native.origin + remediation + '/independent-verification', {
        multipart: { _token: (await tokens.json())[tokenScope] },
    });
    expect(verification.status()).toBe(200);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.locator('#execution-timeline').textContent();
    }, { timeout: 25_000 }).toContain('Independent · Executable rebuild and tests');
    await expect(page.locator('#execution-timeline')).not.toContainText('Failed');
    await approve.click();
    const download = page.getByRole('link', { name: 'Download approved bundle' });
    await expect(download).toBeVisible();
    await expect(page.getByRole('button', { name: 'Verify installation' })).toHaveCount(0);
    const response = await page.request.get(native.origin + await download.getAttribute('href'));
    expect(response.status()).toBe(200);
    const archive = await response.body();
    const hash = createHash('sha256').update(archive).digest('hex');
    expect(response.headers()['content-disposition']).toContain('runtime-linux-' + hash.slice(0, 16) + '.tar');
    await expect(page.locator('#remediation-plan')).toContainText(hash);
    const cwd = testInfo.outputPath('bundle');
    await mkdir(cwd);
    execFileSync('tar', ['-xf', '-'], { cwd, input: archive });
    execFileSync('sha256sum', ['-c', 'SHA256SUMS'], { cwd });
    const manifest = JSON.parse(await readFile(join(cwd, 'manifest.json'), 'utf8'));
    expect(manifest).toMatchObject({ baseline, commit: fixing, builder_id: builder });
    expect(manifest.files.map(item => item.path)).toEqual(['/usr/local/bin/cli', '/usr/local/sbin/service']);
    expect(execFileSync(join(cwd, 'rootfs/usr/local/bin/cli'), { encoding: 'utf8' }).trim()).toBe('fixed');
    expect(execFileSync(join(cwd, 'rootfs/usr/local/sbin/service'), { encoding: 'utf8' }).trim()).toBe('service');
    expect(await readFile(join(cwd, 'Dockerfile'), 'utf8')).toContain('COPY rootfs/ /');
    expect((await page.request.get(native.origin + '/api' + remediation + '/verify-binary-token')).status()).toBe(404);
    const single = page.getByRole('link', { name: 'Download service' });
    const service = await page.request.get(native.origin + await single.getAttribute('href'));
    expect(service.status()).toBe(200);
    expect(createHash('sha256').update(await service.body()).digest('hex')).toBe(manifest.files[1].sha256);
    expect((await page.request.get(native.origin + remediation + '/binary?file=2')).status()).toBe(404);
    await page.goto(native.origin + '/settings/audit?kind=remediation_approved&target=' + hash);
    await expect(page.getByRole('listitem').filter({ hasText: 'Remediation approved' })).toContainText(hash);
    const auditCsv = await page.request.get(native.origin + await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href'));
    expect(await auditCsv.text()).toContain(hash);
    await page.goto(native.origin + '/remediations');
    await expect(page.getByRole('link', { name: 'Review bundle' })).toHaveAttribute('href', /#binary-bundle$/);
    await expect(page.getByRole('region', { name: 'Remediation results' }).getByText('Bundle approved', { exact: true })).toBeVisible();
});

test('register an installed executable and link its observed digest to its source', async ({ native, page }, testInfo) => {
    test.setTimeout(75_000);
    await bootstrap(page, native);
    const repository = await native.createRepository();
    const executable = await native.createInstalledExecutable(repository);
    let worker = native.startWorker();
    const picker = page.getByLabel('Discovery and scan worker');
    await expect.poll(async () => {
        await page.goto(native.origin + '/settings/connections');
        return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
            .then(() => picker.locator('option').count(), () => 0);
    }, { timeout: 15_000 }).toBe(2);
    const assignedWorker = await picker.locator('option').nth(1).getAttribute('value');
    await picker.selectOption(assignedWorker);
    await page.getByLabel('Name', { exact: true }).fill('Executable source fixture');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const source = page.locator('.asset-row').filter({ hasText: 'Executable source fixture' });
    await expect.poll(async () => {
        await reloadDashboard(page);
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

    await worker.stop();
    let otherWorker;
    if (testInfo.project.name === 'postgres') {
        const directory = testInfo.outputPath('executable-other-worker');
        await mkdir(directory, { recursive: true });
        otherWorker = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' }, directory);
    }
    await page.goto(native.origin + '/binaries');
    await page.locator('summary').getByText('Queue verified build', { exact: true }).click();
    await page.getByLabel('Fixing commit').fill(executable.fixing);
    await page.getByRole('button', { name: 'Queue verified build', exact: true }).click();
    await page.waitForURL('**/remediations/**');
    const remediation = new URL(page.url()).pathname;
    const attempt = remediation.split('/').pop();
    await page.goto(native.origin + '/app/queue?job_attempt=' + attempt + '#remediation-jobs');
    const jobs = page.locator('#remediation-jobs');
    if (otherWorker) {
        await expect.poll(async () => {
            await reloadDashboard(page);
            return page.locator('#workers').getByRole('row').filter({ hasText: 'PID ' + otherWorker.pid })
                .textContent({ timeout: 1_000 }).catch(() => '');
        }, { timeout: 15_000 }).toContain('Recently seen');
    }
    await expect(jobs.getByRole('row').getByText('Queued', { exact: true })).toBeVisible();
    await expect(jobs.getByRole('link', { name: 'Inspect selected worker' })).toHaveAttribute('href', new RegExp('worker_installation=' + assignedWorker));
    worker = native.startWorker();
    await page.goto(native.origin + remediation);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await page.getByRole('button', { name: 'Approve executable' }).count();
    }, { timeout: 25000 }).toBe(1);
    expect((await page.request.get(native.origin + remediation + '/binary')).status()).toBe(404);

    const tokens = await page.request.get(native.origin + '/api' + remediation + '/approval-tokens');
    const scope = 'independent-verification-' + remediation.split('/').pop();
    const token = (await tokens.json())[scope];
    await worker.stop();
    const requestVerification = () => page.request.post(native.origin + remediation + '/independent-verification', {
        multipart: { _token: token },
    });
    const requests = await Promise.all([requestVerification(), requestVerification()]);
    expect(requests.map(response => response.status())).toEqual([200, 200]);
    await page.goto(native.origin + '/settings/audit?kind=independent_verification&target=' + remediation.split('/').pop());
    await expect(page.getByRole('listitem').filter({ hasText: 'Independent verification · Queued' })).toHaveCount(1);
    await page.goto(native.origin + '/app/queue?job_attempt=' + attempt + '#remediation-jobs');
    await expect(jobs.getByRole('link', { name: 'Inspect selected worker' })).toHaveAttribute('href', new RegExp('worker_installation=' + assignedWorker));
    native.startWorker();
    await otherWorker?.stop();
    await page.goto(native.origin + remediation);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.locator('#execution-timeline').textContent();
    }, { timeout: 20000 }).toContain('Independent · Executable rebuild and tests');

    const verificationAudit = page.getByRole('link', { name: 'View verification audit history' });
    await expect(verificationAudit).toHaveAttribute('href', /\/settings\/audit\?kind=independent_verification&target=\d+/);
    const verificationAuditPath = await verificationAudit.getAttribute('href');
    await verificationAudit.click();
    await expect(page.getByRole('listitem').filter({ hasText: 'Independent verification · Passed' })).toContainText('browser-admin');
    await page.goto(native.origin + remediation);
    await page.getByRole('button', { name: 'Approve executable' }).click();
    const attemptSummary = page.getByRole('region', { name: 'Attempt summary' });
    await expect(attemptSummary).toContainText('Recorded approval by browser-admin');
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
    await expect(attemptSummary.getByRole('link', { name: 'Passing observation' })).toBeVisible();
    await page.getByRole('region', { name: 'Execution timeline' })
        .getByRole('link', { name: 'View audit history' }).click();
    await expect(page).toHaveURL(native.origin + '/settings/audit?target=' + remediation.split('/').pop());
    await expect(page.getByLabel('Target', { exact: true })).toHaveValue(remediation.split('/').pop());
    await expect(page.getByRole('listitem').filter({ hasText: 'Remediation approved' })).toContainText('browser-admin');
    await page.goto(native.origin + '/settings/audit?kind=remediation_approved');
    const approvalLink = page.getByRole('link', { name: remediation.split('/').pop(), exact: true });
    await expect(approvalLink).toHaveAttribute('href', new RegExp('^' + remediation + '#execution-event-[a-z0-9-]+$'));
    await expect(page.getByRole('listitem').filter({ has: approvalLink })).toContainText('browser-admin');
    const approvalCsv = await page.request.get(native.origin + '/settings/audit?kind=remediation_approved&format=csv');
    expect(await approvalCsv.text()).toContain('"browser-admin","Remediation approved","' + remediation.split('/').pop() + '","Approved"');
    await page.goto(native.origin + '/settings/audit?kind=independent_verification');
    const proof = page.getByRole('listitem').filter({ has: approvalLink, hasText: 'Independent verification · Passed' });
    await expect(proof).toContainText('Independent verification · Passed');
    await expect(proof).toContainText('browser-admin');
    const verificationJob = (await proof.textContent()).match(/Job (\d+)/)[1];
    expect(verificationAuditPath).toBe('/settings/audit?kind=independent_verification&target=' + verificationJob);
    await page.goto(native.origin + '/settings/audit?kind=independent_verification&target=' + verificationJob);
    await expect(proof).toContainText('Job ' + verificationJob);
    const request = page.getByRole('listitem').filter({ hasText: 'Independent verification · Queued' });
    await expect(request).toContainText('Job ' + verificationJob);
    await expect(request).toContainText('browser-admin');
    const proofCsv = await page.request.get(native.origin + '/settings/audit?kind=independent_verification&target=' + verificationJob + '&format=csv');
    expect(await proofCsv.text()).toContain('"Independent verification","' + remediation.split('/').pop() + '","Passed","' + verificationJob + '"');
    expect(await proofCsv.text()).not.toContain('Remediation approved');
    await page.goto(native.origin + '/settings/audit?kind=binary_installation&target=' + remediation.split('/').pop());
    const installationChecks = page.getByRole('listitem').filter({ hasText: 'Executable installation check' });
    await expect(installationChecks).toHaveCount(2);
    await expect(installationChecks.filter({ hasText: 'Installed artifact mismatch' })).toContainText('browser-admin');
    await expect(installationChecks.filter({ hasText: 'Installed artifact verified' })).toContainText('browser-admin');
    const installationCsv = await page.request.get(native.origin + '/settings/audit?kind=binary_installation&format=csv');
    expect(await installationCsv.text()).toContain('"browser-admin","Executable installation check","'
        + remediation.split('/').pop() + '","Installed artifact verified"');

    const changeId = remediation.split('/').pop();
    await withAuditReviewer(page, native, { kind: 'remediation_approved', target: changeId }, async (reviewer, exportCsv) => {
        const approved = reviewer.getByRole('listitem').filter({ hasText: 'Remediation approved' });
        await expect(approved).toContainText('Patch SHA-256');
        const hash = (await approved.textContent()).match(/Patch SHA-256 ([a-f0-9]{64})/)[1];
        expect(exportCsv).toContain('Patch SHA-256 ' + hash);
        await approved.getByRole('link', { name: 'View independent verification' }).click();
        await expect(reviewer).toHaveURL(url => url.searchParams.get('target') === changeId
            && url.searchParams.get('patch_sha256') === hash);
        await expect(reviewer.getByLabel('Patch SHA-256')).toHaveValue(hash);
        const evidence = reviewer.getByRole('listitem').filter({ hasText: 'Independent verification · Passed' });
        await expect(evidence).toContainText('Patch SHA-256 ' + hash);
        await expect(evidence).toContainText('Job ' + verificationJob);
        const proofExport = await reviewer.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        expect(new URL(proofExport, native.origin).searchParams.get('patch_sha256')).toBe(hash);
        expect(await (await reviewer.request.get(native.origin + proofExport)).text())
            .toContain('"Independent verification","' + changeId + '","Passed · Patch SHA-256 ' + hash + '"');
        await reviewer.getByLabel('Patch SHA-256').fill(hash[0] === 'a' ? 'b'.repeat(64) : 'a'.repeat(64));
        await reviewer.getByRole('button', { name: 'Filter', exact: true }).click();
        await expect(reviewer.getByText('No matching audit events.')).toBeVisible();
    });
});

test('reports a missing Trivy executable on the failed repository scan', async ({ native, page }, testInfo) => {
    test.setTimeout(90_000);
    const repository = await native.createRepository();
    const tools = testInfo.outputPath('worker-tools');
    await mkdir(tools, { recursive: true });
    const git = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
    await symlink(git, join(tools, 'git'));
    await bootstrap(page, native);
    const limitedWorker = native.startWorker({ PATH: tools });
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Repository without Trivy');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const connection = page.locator('.asset-row').filter({ hasText: 'Repository without Trivy' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await connection.getByRole('button', { name: 'Scan now' }).count();
    }).toBe(1);
    const pools = native.origin + '/settings/worker-pools';
    await page.goto(pools);
    const defaultPool = page.getByRole('region', { name: 'Default', exact: true });
    const workerLink = await defaultPool.getByRole('link').getAttribute('href');
    const workerId = new URL(workerLink, native.origin).searchParams.get('worker_installation');
    const create = page.getByRole('region', { name: 'Create a worker pool' });
    async function createPool(name) {
        await create.getByLabel('Pool name').fill(name);
        await create.getByRole('button', { name: 'Create pool' }).click();
        const section = page.getByRole('region', { name, exact: true });
        return { section, id: await section.locator('input[name=pool]').first().inputValue() };
    }
    const original = await createPool('Original scan pool');
    await original.section.getByLabel('Worker installation').selectOption(workerId);
    await original.section.getByRole('button', { name: 'Enroll worker' }).click();
    const saved = await createPool('Saved recurring pool');
    await page.goto(native.origin + '/settings/connections');
    await connection.getByRole('link', { name: 'Edit', exact: true }).click();
    await page.getByLabel('Scan interval in minutes (0 for manual)').fill('10');
    await page.getByLabel('Scheduled scans worker pool').selectOption(saved.id);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await connection.getByText('complete', { exact: true }).count();
    }).toBe(1);
    await connection.getByLabel('Pool for this inventory request').selectOption(original.id);
    await connection.getByRole('button', { name: 'Scan now' }).click();
    await expect(page.getByText('Scan queued.', { exact: true })).toBeVisible();
    await page.goto(native.origin + '/app/queue#inventory-jobs');
    const job = page.locator('#inventory-jobs').getByRole('row', { name: /^Repository without Trivy/ });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await job.textContent();
    }).toContain('Trivy could not be found on the worker. Install Trivy and check the worker PATH.');
    const failedAudit = await job.getByRole('link', { name: 'View scan audit for Repository without Trivy' }).getAttribute('href');
    const failedJob = new URL(failedAudit, native.origin).searchParams.get('target');
    expect(failedJob).toMatch(/^[1-9]\d*$/);
    await page.goto(native.origin + '/settings/getting-started');
    const setupLink = page.getByRole('link', { name: 'Set up Repository without Trivy', exact: true });
    const setupUrl = new URL(await setupLink.getAttribute('href'), page.url());
    await setupLink.click();
    const setup = page.getByRole('region', { name: 'Set up Repository without Trivy' });
    await expect(setup).toContainText('Trivy could not be found on the worker. Install Trivy and check the worker PATH.');
    await setup.getByRole('link', { name: 'Inspect inventory worker tools' }).click();
    await expect(page).toHaveURL(url => {
        const from = new URL(url.searchParams.get('from') || '/', native.origin);
        const connectionId = setupUrl.searchParams.get('connection');
        return url.pathname === '/app/queue' && url.hash === '#workers'
            && from.pathname === setupUrl.pathname && from.searchParams.get('connection') === connectionId
            && from.hash === '#getting-started-discovery/' + connectionId;
    });
    await expect(page.locator('#workers').getByText(/Missing on PATH:.*trivy/).first()).toBeVisible();
    await page.goBack();
    await setup.getByRole('link', { name: 'View scan job in Queue' }).click();
    await expect(job).toContainText('Trivy could not be found on the worker.');
    await limitedWorker.stop();
    await page.goto(native.origin + '/app/queue?scan_target=connection#scheduled-scans');
    const schedule = page.locator('#scheduled-scans').getByRole('row', { name: /^Repository without Trivy/ });
    await expect(schedule.getByText('Scheduled scan pool · Saved recurring pool')).toBeVisible();
    await expect(schedule.getByText('Retry pool · Original scan pool')).toBeVisible();
    await schedule.getByRole('button', { name: 'Retry scan for Repository without Trivy' }).click();
    await expect(page).toHaveURL(url => url.hash.startsWith('#scheduled-scans/connection/'));
    await expect(schedule.getByText('Current job pool · Original scan pool · No eligible worker online')).toBeVisible();
    await page.goto(native.origin + '/app/queue#inventory-jobs');
    await expect(job.getByText('No eligible worker online', { exact: false })).toBeVisible();
    await expect(job.getByRole('link', { name: 'Original scan pool', exact: true })).toBeVisible();
    await expect(job.getByRole('link', { name: 'Saved recurring pool', exact: true })).toHaveCount(0);
    native.startWorker();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await job.locator('.status').textContent();
    }).toBe('Complete');
    await job.getByRole('link', { name: 'View scan audit for Repository without Trivy' }).click();
    const completed = page.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Completed/ });
    await expect(completed).toContainText('Retry of scan job ' + failedJob);
    const exportUrl = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    expect(await (await page.request.get(native.origin + exportUrl)).text()).toContain('Retry of scan job ' + failedJob);
    await completed.getByRole('link', { name: 'View original scan attempt' }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('target') === failedJob);
    await expect(page.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Failed/ })).toHaveCount(1);
});

test('opens scanner Settings after the first repository scan times out', async ({ native, page }, testInfo) => {
    test.setTimeout(90_000);
    const repository = await native.createRepository();
    const tools = testInfo.outputPath('stalled-scanner');
    await mkdir(tools, { recursive: true });
    await writeFile(join(tools, 'trivy'), '#!/bin/sh\nexec /bin/sleep 50\n', { mode: 0o700 });
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/connections#scanner');
    await page.getByLabel('Trivy timeout in seconds').fill('30');
    await page.getByRole('button', { name: 'Save scanner settings' }).click();
    await expect(page.getByText('Scanner settings saved.', { exact: true })).toBeVisible();
    const stalledWorker = native.startWorker({ PATH: tools + ':' + process.env.PATH });
    await page.getByLabel('Name', { exact: true }).fill('Repository with stalled Trivy');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Set up Repository with stalled Trivy', exact: true }).click();
    const setup = page.getByRole('region', { name: 'Set up Repository with stalled Trivy' });
    await setup.getByRole('button', { name: 'Scan repository', exact: true }).click({ timeout: 15_000 });
    const review = setup.getByRole('link', { name: 'Review Trivy timeout' });
    await expect(review).toBeVisible({ timeout: 60_000 });
    await expect(setup).toContainText('Trivy exceeded the configured scan timeout.');
    await review.click();
    await expect(page).toHaveURL(url => url.pathname === '/settings/connections' && url.hash === '#scanner');
    const timeout = page.getByLabel('Trivy timeout in seconds');
    await expect(timeout).toHaveValue('30');
    await timeout.fill('60');
    await page.getByRole('button', { name: 'Save scanner settings' }).click();
    await expect(page.getByText('Scanner settings saved.', { exact: true })).toBeVisible();
    await expect(timeout).toHaveValue('60');
    await page.getByRole('link', { name: 'Back to connection setup', exact: true }).click();
    await expect(setup).toContainText('Trivy exceeded the configured scan timeout.');
    await stalledWorker.stop();
    const heartbeat = page.getByRole('status', { name: 'Inventory worker heartbeat' });
    const refresh = page.getByRole('button', { name: 'Refresh checklist', exact: true });
    await expect.poll(async () => {
        await refresh.click();
        return heartbeat.textContent();
    }).toBe('No recent heartbeat');
    native.startWorker();
    await expect.poll(async () => {
        await refresh.click();
        return heartbeat.textContent();
    }, { timeout: 15_000 }).toBe('Recent heartbeat');
    await setup.getByRole('button', { name: 'Retry vulnerability scan' }).click();
    await expect(page.getByRole('region', { name: 'Inventory scan complete' })).toBeVisible({ timeout: 15_000 });
});

test('records worker heartbeats while a repository scan is blocked', async ({ native, page }, testInfo) => {
    const repository = await native.createRepository();
    const tools = testInfo.outputPath('blocking-scanner');
    const started = join(tools, 'started');
    const release = join(tools, 'release');
    await mkdir(tools, { recursive: true });
    await writeFile(join(tools, 'trivy'), `#!/bin/sh
if [ "$3" = convert ]; then
    printf '%s' '{"bomFormat":"CycloneDX","components":[]}'
    exit 0
fi
touch "${started}"
while [ ! -f "${release}" ]; do sleep 0.1; done
printf '%s' '{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Type":"npm","Packages":[]}]}'
`, { mode: 0o700 });
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Heartbeat repository');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await page.goto(native.origin + '/app/queue#inventory-jobs');
    const discovery = page.locator('#inventory-jobs').getByRole('row', { name: /^Heartbeat repository/ });
    await expect(discovery.locator('.status')).toHaveText('Queued');
    const worker = native.startWorker({ PATH: tools + ':' + process.env.PATH });
    try {
        await expect.poll(async () => {
            await page.getByRole('button', { name: 'Refresh', exact: true }).click();
            return await discovery.locator('.status').textContent();
        }, { timeout: 15_000 }).toBe('Complete');
        await page.goto(native.origin + '/settings/connections');
        await page.getByRole('link', { name: 'Edit', exact: true }).click();
        await page.getByRole('link', { name: 'View asset' }).click();
        await expect(page).toHaveURL(/\/assets\/[a-f0-9]{64}$/);
        const asset = page.url();
        await page.getByRole('button', { name: 'Scan now', exact: true }).click();
        await expect.poll(() => access(started).then(() => true, () => false)).toBe(true);
        await page.goto(native.origin + '/app/queue#workers');
        const row = page.locator('#workers').getByRole('row').filter({ hasText: 'PID ' + worker.pid });
        const time = row.locator('time');
        const firstHeartbeat = await time.getAttribute('datetime');
        await expect.poll(async () => {
            await page.getByRole('button', { name: 'Refresh', exact: true }).click();
            return await time.getAttribute('datetime');
        }, { timeout: 25_000 }).not.toBe(firstHeartbeat);
        await expect(row.getByText('Recently seen', { exact: true })).toBeVisible();
        await writeFile(release, '');
        await expect.poll(async () => {
            await page.goto(asset);
            await page.getByRole('heading', { name: 'source', exact: true }).waitFor();
            return page.getByText('Last successful scan', { exact: true }).count();
        }, { timeout: 15_000 }).toBe(1);
    } finally {
        await writeFile(release, '');
        await worker.stop();
    }
    await page.goto(native.origin + '/app/queue#workers');
    await expect(page.locator('#workers').getByText('Stopped', { exact: true })).toBeVisible();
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
    const workers = page.locator('#workers');
    await expect(workers.getByText(/^PatchRocket \d+\.\d+\.\d+/)).toBeVisible();
    const revision = process.env.PATCHROCKET_BUILD_REVISION;
    if (revision) {
        await expect(workers.getByText(revision.slice(0, 12), { exact: true })).toHaveAttribute('title', revision);
    }
    await workers.getByText('Worker tools on PATH', { exact: true }).click();
    await expect(workers.getByRole('listitem').filter({ hasText: /^git · Found$/ })).toBeVisible();
    await expect(workers.getByRole('listitem').filter({ hasText: /^trivy · Found$/ })).toBeVisible();
    await page.goto(native.origin + '/settings/connections');
    await page.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByRole('textbox', { name: /^PHP files allowed/ })).toHaveValue('src/Example.php');
    await page.getByRole('link', { name: 'View asset' }).click();
    await expect(page).toHaveURL(/\/assets\/[a-f0-9]{64}$/);
    await expect(page.getByRole('heading', { name: 'source', exact: true })).toBeVisible();

    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Scan queued.' })).toBeVisible();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await page.getByText('Last successful scan', { exact: true }).count();
    }, { timeout: 15_000 }).toBe(1);

    const assetPage = new URL(page.url());
    const requestedJob = assetPage.searchParams.get('scan_job');
    expect(requestedJob).toMatch(/^\d+$/);
    const auditLink = page.getByRole('link', { name: 'View scan audit history' });
    await expect(auditLink).toHaveAttribute('href', '/settings/audit?kind=on_demand_asset_scan&target=' + requestedJob);
    await auditLink.click();
    await expect(page.getByLabel('Target', { exact: true })).toHaveValue(requestedJob);
    const queuedScan = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Queued' });
    await expect(queuedScan).toContainText('browser-admin');
    const scanJob = (await queuedScan.textContent()).match(/Job (\d+)/)[1];
    expect(scanJob).toBe(requestedJob);
    const completedScan = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' });
    await expect(completedScan).toContainText('Job ' + scanJob);
    await expect(completedScan).toContainText('worker');

    await page.goto(native.origin + '/app/clusters');
    await page.getByLabel('Name', { exact: true }).fill('Scoped fixture cluster');
    await page.getByLabel('Kubeconfig context').fill('fixture');
    await page.getByLabel('Namespaces', { exact: true }).fill('production');
    await page.getByLabel('Registry hosts to scan').fill('registry.example.test');
    await page.getByLabel('Image platform').fill('linux/arm64');
    const repositoryPicker = page.getByRole('group', { name: 'Source repository' });
    await repositoryPicker.getByRole('button', { name: 'Choose source repository' }).click();
    await repositoryPicker.getByRole('button', { name: /^source repository/ }).click();
    await page.getByRole('button', { name: 'Save connection', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Discover and queue image scans' })).toBeVisible();
    await page.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Registry hosts to scan')).toHaveValue('registry.example.test');
    await expect(page.getByLabel('Image platform')).toHaveValue('linux/arm64');
    await expect(page.getByLabel('Image scan interval in minutes')).toHaveValue('0');
    await expect(repositoryPicker.getByText('source', { exact: true })).toBeVisible();

    await page.goto(native.origin + '/settings/registry-images');
    await repositoryPicker.getByRole('button', { name: 'Choose source repository' }).click();
    await repositoryPicker.getByRole('button', { name: /^source repository/ }).click();
    await expect(repositoryPicker.getByText('source', { exact: true })).toBeVisible();
    await repositoryPicker.getByRole('button', { name: 'Clear source repository' }).click();
    await expect(repositoryPicker.getByRole('button', { name: 'Choose source repository' })).toBeVisible();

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

test('onboards a repository for infrastructure outside Kubernetes', async ({ native, page }) => {
    const repository = await native.createRepository({
        'main.tf.json': JSON.stringify({ resource: { terraform_data: { fixture: { input: 'onboarding' } } } }),
        'apps/shop.yaml': [
            'apiVersion: argoproj.io/v1alpha1', 'kind: Application', 'metadata:',
            '  name: shop', '  namespace: argocd', 'spec:', '  source:',
            '    repoURL: https://bitbucket.org/fixture/shop.git', '    path: overlays/demo',
            '    kustomize:', '      images:', '        - shop=registry.example.test/shop:next', '',
        ].join('\n'),
    });
    await bootstrap(page, native);
    native.startWorker();
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Start with a GitOps or IaC repository' }).click();
    await expect(page.getByLabel('Repository role')).toHaveValue('infrastructure');
    await expect(page.getByLabel('Kubernetes context')).toHaveValue('');
    await page.getByLabel('Name', { exact: true }).fill('Outside the cluster');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and continue setup' }).click();
    const setup = page.getByRole('region', { name: 'Set up Outside the cluster' });
    await setup.getByRole('button', { name: 'Check saved repository access' }).click();
    await setup.getByRole('button', { name: 'Discover repository' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return setup.getByRole('button', { name: 'Scan infrastructure declarations', exact: true }).count();
    }, { timeout: 15000 }).toBe(1);
    await setup.getByRole('button', { name: 'Scan infrastructure declarations', exact: true }).click();
    const result = page.getByRole('link', { name: /^View infrastructure declarations for / });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return result.count();
    }, { timeout: 15000 }).toBe(1);
    await result.click();
    const report = page.getByRole('region', { name: 'Infrastructure declarations' });
    await expect(report).toContainText('terraform_data');
    await report.getByText('Argo CD sources for shop', { exact: true }).click();
    await expect(report.getByText('Application Kustomize image override shop=registry.example.test/shop:next')).toBeVisible();
});

test('onboards a public HTTPS repository without a managed credential', async ({ native, page }, testInfo) => {
    const repository = await native.createRepository({
        'main.tf.json': JSON.stringify({ resource: { terraform_data: { public_fixture: {} } } }),
    });
    const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
    const tools = testInfo.outputPath('public-git');
    await mkdir(tools, { recursive: true });
    await writeFile(join(tools, 'git'), `#!/bin/bash
set -euo pipefail
args=("$@")
if [[ "\${1:-}" == clone ]]; then
    for key in "\${!GIT_CONFIG_KEY_@}"; do
        [[ "\${!key}" != *extraHeader ]]
    done
    for i in "\${!args[@]}"; do
        if [[ "\${args[i]}" == https://git.example.test/open/project.git ]]; then
            args[i]=$PATCHROCKET_TEST_GIT_SOURCE
        fi
    done
    export GIT_ALLOW_PROTOCOL=file
fi
exec "$PATCHROCKET_TEST_REAL_GIT" "\${args[@]}"
`, { mode: 0o700 });
    await bootstrap(page, native);
    native.startWorker({
        PATH: tools + ':' + process.env.PATH,
        PATCHROCKET_TEST_GIT_SOURCE: repository,
        PATCHROCKET_TEST_REAL_GIT: realGit,
    });
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Start with a GitOps or IaC repository' }).click();
    await page.getByLabel('Source type').selectOption('remote');
    await page.getByLabel('Name', { exact: true }).fill('Public GitOps checkout');
    await page.getByLabel('HTTPS repository URL').fill('https://git.example.test/open/project.git');
    await expect(page.getByLabel('Managed Git credential')).toHaveValue('');
    await page.getByRole('button', { name: 'Save and continue setup' }).click();
    const setup = page.getByRole('region', { name: 'Set up Public GitOps checkout' });
    await setup.getByRole('button', { name: 'Check saved repository access' }).click();
    await expect(setup.getByText('The worker could read the repository and selected committed directory.'))
        .toBeVisible({ timeout: 15_000 });
    await setup.getByRole('button', { name: 'Discover repository' }).click();
    await setup.getByRole('button', { name: 'Scan infrastructure declarations' }).click({ timeout: 15_000 });
    await page.getByRole('link', { name: /^View infrastructure declarations for / }).click({ timeout: 15_000 });
    await expect(page.getByRole('region', { name: 'Infrastructure declarations' })).toContainText('public_fixture');
});

test('scan committed infrastructure through the repository settings and asset page', async ({ native, page }) => {
    const repository = await native.createRepository({
        'base/workloads.yaml': 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: fixture-workload\n  namespace: production\nspec:\n  template:\n    spec:\n      containers:\n      - name: web\n        image: nginx:1.28\n',
        'base/kustomization.yaml': 'resources: [workloads.yaml, worker.yaml]\n',
        'base/worker.yaml': 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: fixture-worker\n  namespace: production\nspec:\n  template:\n    spec:\n      initContainers:\n      - name: migrate\n        image: fixture/migrations:1\n      containers:\n      - name: worker\n        image: fixture/worker:2\n',
        'isolated/outside.yaml': 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: unrelated-workload\n  namespace: other\n',
        'overlays/production/kustomization.yaml': 'resources: [../../base]\nimages:\n- name: nginx\n  newName: registry.example.test/nginx\n  digest: sha256:' + 'b'.repeat(64) + '\n',
        'overlays/patch-only/kustomization.yaml': 'resources: [../../base]\npatches:\n- target:\n    kind: Deployment\n    name: fixture-workload\n  patch: |-\n    - op: add\n      path: /metadata/labels\n      value: {owner: fixture}\n',
        'alternate/kustomization.yaml': 'resources: [../base]\ncomponents: [../components/pin]\n',
        'components/pin/kustomization.yaml': 'apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\nimages:\n- name: nginx\n  newTag: alternate\n',
    });
    await bootstrap(page, native);
    await page.goto(native.origin + '/app/clusters');
    await page.getByLabel('Name', { exact: true }).fill('Infrastructure fixture cluster');
    await page.getByLabel('Kubeconfig context').fill('fixture-context');
    await page.getByRole('button', { name: 'Save connection', exact: true }).click();
    await expect(page.getByText('Infrastructure fixture cluster', { exact: true })).toBeVisible();
    native.startWorker();
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Fixture infrastructure');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await expect(page.locator('#repository-kubernetes-contexts option')).toHaveAttribute('value', 'fixture-context');
    await page.getByLabel('Canonical HTTPS Git URL').fill('https://git.example.test/team/infrastructure.git');
    await page.getByRole('combobox', { name: 'Kubernetes context', exact: true }).fill('fixture-context');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const row = page.locator('.asset-row').filter({ hasText: 'Fixture infrastructure' });
    await expect(row).toContainText('Infrastructure declarations · Kubernetes context fixture-context');
    await expect(row).toContainText('Repository root');
    await expect(row).toContainText('https://git.example.test/team/infrastructure.git');
    const filters = page.getByRole('search', { name: 'Filter source repositories' });
    await filters.getByLabel('Filter repository role').selectOption('application');
    await expect(row).toHaveCount(0);
    await filters.getByLabel('Filter repository role').selectOption('infrastructure');
    await filters.getByLabel('Filter infrastructure scope').selectOption('unscoped');
    await expect(row).toHaveCount(0);
    await filters.getByLabel('Filter infrastructure scope').selectOption('context:fixture-context');
    await reloadDashboard(page);
    await expect(filters.getByLabel('Filter infrastructure scope')).toHaveValue('context:fixture-context');
    await expect(row).toBeVisible();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await row.getByRole('link', { name: 'View asset' }).count();
    }, { timeout: 15_000 }).toBe(1);
    const settingsUrl = page.url();
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('button', { name: 'Scan infrastructure declarations for Fixture infrastructure' }).click();
    await page.goto(settingsUrl);
    await row.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByRole('combobox', { name: 'Repository role', exact: true })).toHaveValue('infrastructure');
    await expect(page.getByRole('combobox', { name: 'Kubernetes context', exact: true })).toHaveValue('fixture-context');
    await expect(page.getByLabel('Canonical HTTPS Git URL')).toHaveValue('https://git.example.test/team/infrastructure.git');
    await row.getByRole('link', { name: 'View asset' }).click();
    const report = page.getByRole('region', { name: 'Infrastructure declarations' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await report.getByText('Deployment · fixture-workload').count();
    }, { timeout: 15_000 }).toBe(1);
    await expect(report.getByText('Declared only').first()).toBeVisible();
    await page.goto(native.origin + '/settings/getting-started');
    const scanResult = page.getByRole('link', { name: /^View infrastructure declarations for / });
    await expect(scanResult).toHaveAttribute('href', /#infrastructure-declarations$/);
    await scanResult.click();
    await expect(report).toBeVisible();
    const deployment = report.getByRole('row').filter({ hasText: 'Deployment · fixture-workload' });
    await expect(deployment.getByRole('link', { name: 'components/pin/kustomization.yaml' })).toBeVisible();
    await expect(deployment.getByRole('link', { name: 'overlays/production/kustomization.yaml' })).toBeVisible();
    await report.getByText('Kustomize image declarations', { exact: true }).click();
    const pinnedImage = report.getByRole('row').filter({ hasText: 'registry.example.test/nginx' });
    await expect(pinnedImage).toContainText('overlays/production/kustomization.yaml');
    await expect(pinnedImage).toContainText('sha256:' + 'b'.repeat(64));
    await expect(report.getByRole('row').filter({ hasText: 'components/pin/kustomization.yaml' }).filter({ hasText: 'alternate' }))
        .toHaveCount(1);
    const sourceFile = new URL(page.url());
    sourceFile.searchParams.set('infra_path', 'base/workloads.yaml');
    sourceFile.searchParams.set('infra_exact', '1');
    sourceFile.hash = 'infrastructure-declarations';
    await page.goto(sourceFile.href);
    const results = report.getByLabel('Declaration results');
    await expect(results).not.toContainText('fixture-worker');
    await deployment.getByRole('link', { name: 'overlays/production/kustomization.yaml' }).click();
    await expect(page).toHaveURL(/infra_overlay=overlays%2Fproduction%2Fkustomization\.yaml#infrastructure-overrides$/);
    await expect(pinnedImage).toBeVisible();
    await expect(report.getByRole('row').filter({ hasText: 'alternate' })).toHaveCount(0);
    await report.getByRole('link', { name: 'View 2 declarations in overlay scope' }).click();
    await expect(page).toHaveURL(/infra_scope=1#infrastructure-declarations$/);
    await expect(results).toContainText('Deployment · fixture-workload');
    await expect(results).toContainText('Deployment · fixture-worker');
    await expect(results.getByRole('row').filter({ hasText: 'Deployment · fixture-workload' })).toContainText('web · nginx:1.28');
    const workerEvidence = results.getByRole('row').filter({ hasText: 'Deployment · fixture-worker' });
    await expect(workerEvidence).toContainText('worker · fixture/worker:2');
    await expect(workerEvidence).toContainText('Init · migrate · fixture/migrations:1');
    await expect(results).not.toContainText('unrelated-workload');
    await reloadDashboard(page);
    await expect(results).not.toContainText('unrelated-workload');
    await report.getByRole('link', { name: 'Clear overlay scope' }).click();
    await expect(results).toContainText('Deployment · unrelated-workload');
    await report.getByRole('link', { name: 'View all image declarations' }).click();
    await expect(report.getByRole('row').filter({ hasText: 'alternate' })).toBeVisible();
    await deployment.getByRole('link', { name: 'overlays/patch-only/kustomization.yaml' }).click();
    await expect(report.getByText('This file has no scanned Kustomize image declarations.')).toBeVisible();
    await expect(pinnedImage).toHaveCount(0);

    await native.commitRepositoryFile(repository, 'base/workloads.yaml',
        'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: updated-workload\n  namespace: production\n');
    await page.getByRole('button', { name: 'Scan now' }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Scan queued.' })).toBeVisible();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await report.getByText('Deployment · updated-workload').count();
    }, { timeout: 15_000 }).toBe(1);
    await expect(report.getByText('Deployment · fixture-workload')).toHaveCount(0);

    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Scoped infrastructure');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await page.getByRole('combobox', { name: 'Kubernetes context', exact: true }).fill('fixture-context');
    await page.getByLabel('Repository subdirectory').fill('base');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const scoped = page.locator('.asset-row').filter({ has: page.locator('strong', { hasText: 'Scoped infrastructure' }) });
    await expect(scoped).toContainText('Overlapping deployment scope');
    await scoped.getByRole('link', { name: 'Fixture infrastructure', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Edit repository' })).toBeVisible();
    await expect(page.getByLabel('Repository subdirectory')).toBeEmpty();
});

for (const layout of ['split', 'single checkout']) {
    test('discovers and scans Keystone-style scopes independently in a ' + layout + ' layout', async ({ native, page }, testInfo) => {
        const repositories = [
            { name: 'keystone', files: {
                'package.json': '{"name":"keystone","version":"1.0.0"}',
                'package-lock.json': '{"name":"keystone","version":"1.0.0","lockfileVersion":3,"packages":{}}',
            }, directory: 'app', role: 'application' },
            { name: 'keystone-deploy', directory: 'deploy', role: 'infrastructure', context: 'fixture-production',
                files: { 'workload.yaml': 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: keystone\n  namespace: production\n' } },
            { name: 'keystone-infra', directory: 'infra', role: 'infrastructure',
                files: {
                    'external.tf.json': JSON.stringify({
                        resource: { terraform_data: { external: {} } },
                        module: { edge: { source: 'git::https://fixture-user:fixture-password@git.example.test/team/infra.git?ref=fixture-private-ref' } },
                    }),
                    'hosts.tf': 'resource "terraform_data" "linux_host" {\n  input = "fixture-private-value"\n}\n'
                        + 'data "terraform_remote_state" "network" {\n  backend = "local"\n}\n'
                        + 'module "subnet" {\n  source = "./modules/subnet"\n}\n',
                    'broken.tf': 'resource "broken" "example" {',
                    'modules/subnet/main.tf': 'resource "terraform_data" "subnet_fixture" { input = "subnet" }\n',
                } },
        ];
        const sharedCheckout = layout === 'single checkout' ? await native.createRepository(Object.fromEntries(
            repositories.flatMap(repository => Object.entries(repository.files)
                .map(([file, contents]) => [repository.directory + '/' + file, contents])),
        ), 'single-checkout') : null;
        await bootstrap(page, native);
        native.startWorker();
        const settings = native.origin + '/settings/connections';
        const rows = new Map();
        let infraCheckout;
        for (const repository of repositories) {
            const checkout = sharedCheckout ?? await native.createRepository(repository.files, repository.name);
            if (repository.name === 'keystone-infra') infraCheckout = checkout;
            await page.goto(settings);
            await page.getByLabel('Name', { exact: true }).fill(repository.name);
            await page.getByLabel('Absolute checkout path').fill(checkout);
            if (sharedCheckout) await page.getByLabel('Repository subdirectory').fill(repository.directory);
            await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption(repository.role);
            if (repository.context) {
                await page.getByRole('combobox', { name: 'Kubernetes context', exact: true }).fill(repository.context);
            }
            await page.getByRole('button', { name: 'Save and discover' }).click();
            rows.set(repository.name, page.locator('.asset-row').filter({
                has: page.getByText(repository.name, { exact: true }),
            }));
        }
        await expect.poll(async () => {
            await reloadDashboard(page);
            return Promise.all([...rows.values()].map(row => row.getByRole('link', { name: 'View asset' }).count()));
        }, { timeout: 15_000 }).toEqual([1, 1, 1]);
        const assets = await Promise.all([...rows.values()].map(row => row.getByRole('link', { name: 'View asset' }).getAttribute('href')));
        expect(new Set(assets).size).toBe(3);
        await expect(rows.get('keystone')).toContainText('Application dependencies');
        await expect(rows.get('keystone-deploy')).toContainText('Kubernetes context fixture-production');
        await expect(rows.get('keystone-infra')).toContainText('No Kubernetes context configured');

        await rows.get('keystone').getByRole('button', { name: 'Scan now' }).click();
        await page.goto(native.origin + assets[0]);
        await expect.poll(async () => {
            await reloadDashboard(page);
            return page.getByText('Last successful scan', { exact: true }).count();
        }, { timeout: 15_000 }).toBe(1);
        await expect(page.getByRole('link', { name: 'Download SBOM' })).toBeVisible();
        await expect(page.getByRole('region', { name: 'Infrastructure declarations' })).toHaveCount(0);

        await page.goto(settings);
        await rows.get('keystone-deploy').getByRole('button', { name: 'Scan now' }).click();
        await page.goto(native.origin + assets[1]);
        const deployment = page.getByRole('region', { name: 'Infrastructure declarations' });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return deployment.getByText('Deployment · keystone', { exact: true }).count();
        }, { timeout: 15_000 }).toBe(1);
        await expect(deployment.getByText('Terraform terraform_data · external')).toHaveCount(0);

        await page.goto(settings);
        await rows.get('keystone-infra').getByRole('button', { name: 'Scan now' }).click();
        await page.goto(native.origin + assets[2]);
        await expect.poll(async () => {
            await reloadDashboard(page);
            return page.getByText('Terraform terraform_data · external').count();
        }, { timeout: 15_000 }).toBe(1);
        await expect(page.getByRole('row').filter({ hasText: 'Terraform terraform_data · linux_host' })).toContainText('Declared only');
        await expect(page.getByRole('row').filter({ hasText: 'Terraform module · subnet' })).toContainText('./modules/subnet');
        await expect(page.getByRole('row').filter({ hasText: 'Terraform module · edge' })).toContainText('https://git.example.test/team/infra.git');
        await expect(page.getByText(/fixture-password|fixture-private-ref/)).toHaveCount(0);
        const external = page.getByRole('region', { name: 'External references' });
        await expect(external.getByText('terraform_remote_state.network', { exact: true })).toBeVisible();
        await expect(page.getByText('fixture-private-value', { exact: false })).toHaveCount(0);
        await expect(page.getByText(/1 templates or documents skipped/)).toBeVisible();
        await expect(page.getByText('Deployment · keystone', { exact: true })).toHaveCount(0);
        const infraReport = page.getByRole('region', { name: 'Infrastructure declarations' });
        await infraReport.getByText('Review skipped files', { exact: true }).click();
        await expect(infraReport.getByRole('row').filter({ hasText: (sharedCheckout ? 'infra/' : '') + 'broken.tf' }))
            .toContainText('Could not parse Terraform configuration');
        await infraReport.getByRole('button', { name: 'View declarations for subnet' }).click();
        await expect(infraReport.getByLabel('Source path prefix')).toHaveValue(
            (sharedCheckout ? 'infra/' : '') + 'modules/subnet/',
        );
        await expect(infraReport.getByText('Terraform terraform_data · subnet_fixture', { exact: true })).toBeVisible();
        await expect(infraReport.getByText('Terraform terraform_data · linux_host', { exact: true })).toHaveCount(0);
        await reloadDashboard(page);
        await expect(infraReport.getByText('Terraform terraform_data · subnet_fixture', { exact: true })).toBeVisible();
        await infraReport.getByRole('button', { name: 'Clear source path' }).click();
        await expect(infraReport.getByText('Terraform terraform_data · linux_host', { exact: true })).toBeVisible();
        await expect(infraReport.getByText(/^Scanned revision [a-f0-9]{40}$/)).toBeVisible();
        await infraReport.getByText('Terraform configuration files', { exact: true }).click();
        await expect(infraReport.getByRole('link', { name: /broken\.tf/ })).toHaveCount(0);
        const file = (sharedCheckout ? 'infra/' : '') + 'hosts.tf';
        await infraReport.getByRole('link', { name: file, exact: true }).click();
        await expect(infraReport.getByLabel('Source file', { exact: true })).toHaveValue(file);
        await expect(infraReport.getByText('Terraform terraform_data · linux_host', { exact: true })).toBeVisible();
        await expect(infraReport.getByText('Terraform terraform_data · subnet_fixture', { exact: true })).toHaveCount(0);
        await infraReport.getByText('Review Terraform or OpenTofu plan', { exact: true }).click();
        const planInput = infraReport.getByLabel('Plan JSON file');
        const plan = {
            format_version: '1.2',
            configuration: {},
            variables: { private_input: { value: 'fixture-plan-private' } },
            resource_changes: [
                { address: 'terraform_data.linux_host["primary"]', change: { actions: ['delete', 'create'], after: { input: 'fixture-plan-private' } } },
                { address: 'terraform_data.stable', change: { actions: ['no-op'] } },
                { address: 'module.subnet.terraform_data.subnet_fixture', change: { actions: ['update'] } },
            ],
            resource_drift: [{ address: 'terraform_data.external', change: { actions: ['update'] } }],
            output_changes: { result: { actions: ['update'], after: 'fixture-plan-private' } },
        };
        await planInput.setInputFiles({ name: 'plan.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(plan)) });
        await expect(infraReport.getByText(/^Plan JSON SHA-256 [a-f0-9]{64}$/)).toBeVisible();
        const changes = infraReport.getByRole('region', { name: 'Planned resource changes' });
        await expect(changes).toContainText('Replace (delete first)');
        const source = changes.getByRole('link', { name: 'Matching scanned declaration in ' + file + ' (new tab)', exact: true });
        await expect(source).toHaveAttribute('target', '_blank');
        const [declarations] = await Promise.all([page.waitForEvent('popup'), source.click()]);
        await expect(declarations.getByLabel('Source file', { exact: true })).toHaveValue(file);
        await declarations.close();
        await expect(changes.getByRole('row').filter({ hasText: 'module.subnet.terraform_data.subnet_fixture' }).getByRole('link')).toHaveCount(0);
        await expect(infraReport.getByRole('region', { name: 'Observed resource drift' })).toContainText('terraform_data.external');
        await expect(infraReport.getByRole('region', { name: 'Planned output changes' })).toContainText('result');
        await expect(infraReport.getByText('terraform_data.stable', { exact: true })).toHaveCount(0);
        await expect(infraReport.getByText('fixture-plan-private', { exact: false })).toHaveCount(0);
        const reviewForm = infraReport.getByRole('form', { name: 'Record infrastructure plan review' });
        await reviewForm.getByRole('checkbox').check();
        const submitted = await reviewForm.evaluate(form => Object.fromEntries(new FormData(form)));
        const endpoint = native.origin + new URL(await reviewForm.getAttribute('action'), native.origin).pathname;
        const unconfirmed = await page.request.post(endpoint, { form: { ...submitted, confirmed: 'no' } });
        expect(unconfirmed.status()).toBe(422);
        const invalidToken = await page.request.post(endpoint, { form: { ...submitted, _token: 'invalid' } });
        expect(invalidToken.status()).toBe(403);
        const stale = await page.request.post(endpoint, { form: { ...submitted, revision: 'f'.repeat(40) } });
        expect(stale.status()).toBe(409);
        const [audit] = await Promise.all([page.waitForEvent('popup'), reviewForm.getByRole('button').click()]);
        const event = audit.getByRole('listitem').filter({ hasText: 'Infrastructure plan review' });
        await expect(event).toHaveCount(1);
        await expect(event).toContainText('browser-admin');
        await expect(event).toContainText(submitted.revision);
        await expect(event).toContainText(submitted.digest);
        const reviewReceipt = new URL(audit.url()).searchParams.get('target');
        expect(reviewReceipt).toMatch(/^[a-f0-9]{32}$/);
        await event.getByText('Pipeline handoff', { exact: true }).click();
        await expect(event).toContainText('Audit receipt ' + reviewReceipt);
        await expect(event).toContainText('patchrocket inventory check-plan-review');
        const csvPath = await audit.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const csv = await (await audit.request.get(native.origin + csvPath)).text();
        expect(csv).toContain(submitted.digest);
        expect(csv).not.toContain('fixture-plan-private');
        await audit.close();
        const planPath = testInfo.outputPath('reviewed-plan.json');
        await mkdir(testInfo.outputPath(), { recursive: true });
        await writeFile(planPath, JSON.stringify(plan), { mode: 0o600 });
        const repositoryId = new URL(assets[2], native.origin).pathname.split('/').pop();
        const verifier = ['check-plan-review', repositoryId, submitted.revision, planPath];
        const checkedReview = await native.inventory(...verifier);
        expect(checkedReview).toMatchObject({
            audit_id: reviewReceipt, repository: repositoryId, scan_revision: submitted.revision, plan_json_sha256: submitted.digest, actor: 'browser-admin',
        });
        const binaryPath = testInfo.outputPath('fixture.tfplan');
        const binaryPlan = Buffer.from('synthetic saved plan fixture\0');
        await writeFile(binaryPath, binaryPlan, { mode: 0o600 });
        const authorization = ['check-plan-authorization', repositoryId, submitted.revision, planPath, binaryPath];
        await expect(native.inventory(...authorization, 'lab/standalone')).rejects.toThrow('No authorization matches');
        await reviewForm.getByText('Authorize apply for a pipeline target', { exact: true }).click();
        await reviewForm.getByLabel('Saved plan file').setInputFiles(binaryPath);
        await reviewForm.getByLabel('Pipeline target').fill('lab/standalone');
        const [authorizationAudit] = await Promise.all([
            page.waitForEvent('popup'), reviewForm.getByRole('button', { name: 'Authorize this plan (new tab)' }).click(),
        ]);
        const approvalReceipt = new URL(authorizationAudit.url()).searchParams.get('target');
        const approvedEvent = authorizationAudit.getByRole('listitem').filter({ hasText: 'Infrastructure apply authorized' });
        await expect(approvedEvent).toContainText('lab/standalone');
        await approvedEvent.getByText('Pipeline handoff', { exact: true }).click();
        await expect(approvedEvent).toContainText('patchrocket inventory check-plan-authorization ' +
            repositoryId + ' ' + submitted.revision + ' PLAN_JSON SAVED_PLAN lab/standalone');
        await authorizationAudit.close();
        const authorized = await native.inventory(...authorization, 'lab/standalone');
        expect(authorized).toMatchObject({
            audit_id: approvalReceipt, actor: 'browser-admin', plan_json_sha256: submitted.digest, target: 'lab/standalone',
            saved_plan_sha256: createHash('sha256').update(binaryPlan).digest('hex'),
        });
        await expect(native.inventory(...authorization, 'lab/different')).rejects.toThrow('No authorization matches');
        await writeFile(binaryPath, Buffer.concat([binaryPlan, Buffer.from('changed')]));
        await expect(native.inventory(...authorization, 'lab/standalone')).rejects.toThrow('No authorization matches');
        await writeFile(binaryPath, binaryPlan);
        await expect(native.inventory('record-plan-apply', authorized.audit_id, planPath, 'fixture/authorized-run', 'succeeded'))
            .resolves.toMatchObject({ apply: { authorization: true, target: 'lab/standalone' } });
        const apply = ['record-plan-apply', checkedReview.audit_id, planPath, 'fixture/pipeline-42'];
        await writeFile(planPath, JSON.stringify(plan) + '\n');
        await expect(native.inventory(...verifier)).rejects.toThrow('No recorded review matches');
        await expect(native.inventory(...apply, 'succeeded')).rejects.toThrow('The plan JSON does not match');
        await writeFile(planPath, JSON.stringify(plan));
        const receipt = await native.inventory(...apply, 'succeeded');
        expect(receipt).toMatchObject({ recorded: true, apply: { review: checkedReview.audit_id, digest: submitted.digest } });
        await expect(native.inventory(...apply, 'succeeded')).resolves.toMatchObject({ recorded: false, audit_id: receipt.audit_id });
        await expect(native.inventory(...apply, 'failed')).rejects.toThrow('already has a different apply report');
        const applyUrl = await infraReport.getByRole('link', { name: 'View reported applies' }).getAttribute('href');
        const report = await page.context().newPage();
        await report.goto(native.origin + applyUrl);
        const applyEvent = report.getByRole('listitem').filter({ hasText: 'fixture/pipeline-42' });
        await expect(applyEvent).toHaveCount(1);
        await expect(applyEvent).toContainText('Pipeline reported succeeded · Run fixture/pipeline-42');
        await expect(applyEvent).toContainText(checkedReview.audit_id);
        await applyEvent.getByRole('link', { name: 'View recorded review', exact: true }).click();
        const linkedReview = report.getByRole('listitem').filter({ hasText: 'Infrastructure plan review' });
        await expect(linkedReview).toHaveCount(1);
        await expect(linkedReview).toContainText(submitted.digest);
        await linkedReview.getByRole('link', { name: 'View applies for this review' }).click();
        await expect(applyEvent).toHaveCount(1);
        await expect(applyEvent).toContainText('fixture/pipeline-42');
        const authorizationsUrl = await infraReport.getByRole('link', { name: 'View apply authorizations' }).getAttribute('href');
        await report.goto(native.origin + authorizationsUrl);
        const authorizationEvent = report.getByRole('listitem').filter({ hasText: 'Infrastructure apply authorized' });
        await authorizationEvent.getByText('Revoke authorization', { exact: true }).click();
        const staleRevocation = await authorizationEvent.locator('form').evaluate(form => Object.fromEntries(new FormData(form)));
        const [secondAuthorization] = await Promise.all([
            page.waitForEvent('popup'), reviewForm.getByRole('button', { name: 'Authorize this plan (new tab)' }).click(),
        ]);
        await report.goto(secondAuthorization.url());
        await secondAuthorization.close();
        await authorizationEvent.getByText('Revoke authorization', { exact: true }).click();
        await authorizationEvent.getByRole('button', { name: 'Revoke matching authorizations' }).click();
        const revoked = report.getByRole('listitem').filter({ hasText: 'Infrastructure apply authorization revoked' });
        await expect(revoked).toContainText('lab/standalone');
        await expect(revoked).toContainText('browser-admin');
        const revocationReceipt = new URL(report.url()).searchParams.get('target');
        expect(revocationReceipt).toMatch(/^[a-f0-9]{64}$/);
        await revoked.getByRole('link', { name: 'View revoked authorization' }).click();
        await expect(authorizationEvent.getByRole('link', { name: 'View revocation' })).toHaveAttribute('href',
            '/settings/audit?kind=infrastructure_plan_revoked&target=' + revocationReceipt);
        await expect(authorizationEvent.getByText('Revoke authorization', { exact: true })).toHaveCount(0);
        await authorizationEvent.getByText('Pipeline handoff', { exact: true }).click();
        await expect(authorizationEvent.getByText(/patchrocket inventory check-plan-authorization/)).toHaveCount(0);
        await expect(native.inventory(...authorization, 'lab/standalone')).rejects.toThrow('No authorization matches');
        await expect(native.inventory(...verifier)).resolves.toMatchObject({ audit_id: checkedReview.audit_id });
        await report.goto(native.origin + applyUrl);
        await expect(report.getByRole('listitem').filter({ hasText: 'fixture/authorized-run' })).toBeVisible();
        const [reauthorizedAudit] = await Promise.all([
            page.waitForEvent('popup'), reviewForm.getByRole('button', { name: 'Authorize this plan (new tab)' }).click(),
        ]);
        const newReceipt = new URL(reauthorizedAudit.url()).searchParams.get('target');
        expect(newReceipt).not.toBe(approvalReceipt);
        const newApproval = reauthorizedAudit.getByRole('listitem').filter({ hasText: 'Infrastructure apply authorized' });
        await expect(newApproval).toHaveCount(1);
        await newApproval.getByText('Pipeline handoff', { exact: true }).click();
        await newApproval.getByRole('link', { name: 'View repository authorizations' }).click();
        await expect(newApproval).toHaveCount(3);
        await expect(newApproval.getByText('Revoke authorization', { exact: true })).toHaveCount(1);
        await reauthorizedAudit.close();
        const reauthorized = await native.inventory(...authorization, 'lab/standalone');
        expect(reauthorized.audit_id).toBe(newReceipt);
        const replay = await report.request.post(native.origin + '/settings/audit/revoke-plan-authorization', {
            form: staleRevocation, maxRedirects: 0,
        });
        expect(replay.status()).toBe(303);
        expect(replay.headers().location).toBe('/settings/audit?kind=infrastructure_plan_revoked&target=' + revocationReceipt);
        await expect(native.inventory(...authorization, 'lab/standalone')).resolves.toMatchObject({ audit_id: newReceipt });
        const policy = native.origin + '/settings/policy?repository=' + repositoryId + '#approval-policy-editor';
        await report.goto(policy);
        const requireAuthorization = report.getByRole('checkbox', { name: 'Require infrastructure apply authorization' });
        await requireAuthorization.check();
        await report.getByRole('button', { name: 'Save policy', exact: true }).click();
        await expect(report.getByText('Infrastructure apply authorization required', { exact: true })).toBeVisible();
        await expect(native.inventory(...verifier)).rejects.toThrow('No recorded review matches');
        await expect(native.inventory('record-plan-apply', checkedReview.audit_id, planPath, 'fixture/review-only', 'succeeded'))
            .rejects.toThrow('This repository requires an apply authorization');
        await expect(native.inventory(...apply, 'succeeded')).resolves.toMatchObject({ recorded: false, audit_id: receipt.audit_id });
        await expect(native.inventory(...authorization, 'lab/standalone')).resolves.toMatchObject({ audit_id: reauthorized.audit_id });
        await report.goto(native.origin + assets[2] + '#infrastructure-apply-runs');
        const runs = report.getByRole('region', { name: 'Recent infrastructure applies' });
        const authorizedRun = runs.getByRole('row').filter({ hasText: 'fixture/authorized-run' });
        await expect(authorizedRun).toContainText('lab/standalone');
        await expect(authorizedRun).toContainText('Apply reported successful');
        await expect(runs.getByRole('row')).toHaveCount(3);
        await runs.getByRole('link', { name: 'View Docker runtime checks' }).click();
        await expect(report).toHaveURL(native.origin + '/settings/audit?kind=infrastructure_docker_observation&target=' + repositoryId);
        await report.goBack();
        await runs.getByRole('row').filter({ hasText: 'fixture/pipeline-42' })
            .getByRole('link', { name: 'View apply report', exact: true }).click();
        await expect(report.getByRole('listitem').filter({ hasText: 'fixture/pipeline-42' })).toHaveCount(1);
        await expect(report.getByRole('listitem').filter({ hasText: 'fixture/authorized-run' })).toHaveCount(0);
        await report.close();
        await planInput.setInputFiles({ name: 'state.json', mimeType: 'application/json',
            buffer: Buffer.from(JSON.stringify({ format_version: '1.0', values: {} })) });
        await expect(infraReport.getByRole('alert')).toContainText('Choose a Terraform or OpenTofu plan');
        await expect(infraReport.getByRole('region', { name: 'Planned resource changes' })).toHaveCount(0);
        await native.commitRepositoryFile(infraCheckout, 'new-revision.txt', 'New fixture revision\n');
        await page.getByRole('button', { name: 'Scan now', exact: true }).click();
        await expect(page.getByRole('status').filter({ hasText: 'Scan queued.' })).toBeVisible();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return infraReport.getByText(/^Scanned revision [a-f0-9]{40}$/).textContent();
        }, { timeout: 15_000 }).not.toContain(submitted.revision);
        await expect(native.inventory(...verifier)).rejects.toThrow('No recorded review matches');
        await expect(native.inventory(...authorization, 'lab/standalone')).rejects.toThrow('No authorization matches');
        await withAuditReviewer(page, native, { kind: 'infrastructure_activity', target: receipt.audit_id },
            async (reviewer, exportCsv) => {
                const applied = reviewer.getByRole('listitem').filter({ hasText: 'Infrastructure apply reported · Pipeline reported success' });
                await expect(applied).toContainText('Plan JSON SHA-256 ' + submitted.digest);
                await expect(applied).toContainText('Review or authorization receipt ' + checkedReview.audit_id);
                expect(exportCsv).toContain(submitted.revision);
                expect(exportCsv).not.toContain('fixture/pipeline-42');
                expect(exportCsv).not.toContain('lab/standalone');
                await applied.getByRole('link', { name: 'View review or authorization' }).click();
                await expect(reviewer).toHaveURL(url => url.searchParams.get('target') === checkedReview.audit_id);
                await expect(reviewer.getByRole('listitem').filter({ hasText: 'Infrastructure plan review · Reviewed' })).toHaveCount(1);
                await expect(applied).toHaveCount(1);
                await reviewer.goto(native.origin + '/settings/audit?kind=infrastructure_activity&target=' + newReceipt);
                await expect(reviewer.getByRole('listitem').filter({ hasText: 'Infrastructure apply authorized' })).toHaveCount(1);
                await expect(reviewer.getByText('Pipeline handoff', { exact: true })).toHaveCount(0);
                await expect(reviewer.getByText('Revoke authorization', { exact: true })).toHaveCount(0);
            });
    });
}

test.describe('missing dashboard tools for ZIP staging', () => {
    test.use({
        fixtureEnv: async ({}, use, testInfo) => {
            const tools = testInfo.outputPath('dashboard-tools');
            await mkdir(tools, { recursive: true });
            await use({ PATH: tools });
        },
    });

    test('checks the dashboard PATH before accepting an archive upload', async ({ native, page }, testInfo) => {
        await bootstrap(page, native);
        await page.goto(native.origin + '/settings/linux-hosts');
        await page.getByLabel('Name', { exact: true }).fill('Archive without tools');
        await page.getByLabel('SSH destination').fill('deploy@vm.example.test');
        await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
        await page.getByLabel('Release ZIP path').fill('/srv/app/live.zip');
        await page.getByText('FTPS archive staging', { exact: true }).click();
        await page.getByLabel('FTPS directory URL').fill('ftp://files.example.test/incoming/');
        await page.getByLabel('Linux inbox path').fill('/srv/incoming');
        await page.getByLabel('Managed FTPS credential reference').fill('fixture:ftps');
        await page.getByRole('button', { name: 'Save host', exact: true }).click();
        await page.locator('.asset-row').filter({ hasText: 'Archive without tools' })
            .getByRole('link', { name: 'Edit', exact: true }).click();
        const stage = page.getByRole('region', { name: 'Stage a release ZIP' });
        const submit = stage.getByRole('button', { name: 'Stage ZIP', exact: true });
        const transfer = stage.getByLabel('Transfer method');
        await expect(submit).toBeDisabled();
        await expect(stage.getByRole('status')).toContainText('SSH client on the dashboard server');
        const sshPath = execFileSync('sh', ['-c', 'command -v ssh'], { encoding: 'utf8' }).trim();
        await symlink(sshPath, testInfo.outputPath('dashboard-tools', 'ssh'));
        await reloadDashboard(page);
        await expect(submit).toBeEnabled();
        await transfer.selectOption('ftps');
        await expect(submit).toBeDisabled();
        await expect(stage.getByRole('status')).toContainText('curl with FTP and TLS support');
        const csrf = await page.locator('#linux-host-editor input[name="_token"]').inputValue();
        const id = new URL(page.url()).searchParams.get('edit');
        const response = await page.request.post(native.origin + '/api/settings/linux-hosts/' + id
            + '/archive-stage?transport=ftps&digest=' + 'a'.repeat(64), {
            headers: { 'X-CSRF-Token': csrf },
        });
        expect(response.status()).toBe(422);
        expect(await response.text()).toContain('curl with FTP and TLS support');
        const unknownHost = await page.request.post(native.origin + '/api/settings/linux-hosts/' + '0'.repeat(32)
            + '/archive-stage?transport=ssh&digest=' + 'a'.repeat(64), {
            headers: { 'X-CSRF-Token': csrf },
        });
        expect(unknownHost.status()).toBe(422);
        expect(await unknownHost.text()).toContain('Choose a configured Linux host connection.');
        await transfer.selectOption('ssh');
        await expect(submit).toBeEnabled();
    });
});

test('authorize and revoke a staged ZIP for a Linux host', async ({ native, page }, testInfo) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/app/users?add=1');
    await page.getByLabel('Username').fill('zip-operator');
    await page.getByRole('region', { name: 'Add user' }).getByRole('combobox', { name: 'Role', exact: true }).selectOption('operator');
    await page.getByLabel('Password', { exact: true }).fill(viewerPassword);
    await page.getByRole('button', { name: 'Create user' }).click();
    await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
    const ssh = await native.stubLinuxSsh();
    await ssh.omitArchiveInventory();
    await mkdir(testInfo.outputDir, { recursive: true });
    const hostKey = testInfo.outputPath('zip-host-key');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', hostKey]);
    const publicKey = (await readFile(hostKey + '.pub', 'utf8')).trim();
    const privateKey = await readFile(hostKey, 'utf8');
    await unlink(hostKey);
    const protectedKey = testInfo.outputPath('zip-protected-key');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', 'fixture-passphrase', '-f', protectedKey]);
    const encryptedKey = await readFile(protectedKey, 'utf8');
    await unlink(protectedKey);
    const sshBundle = { private_key: privateKey, known_hosts: '[vm.example.test]:2222 ' + publicKey, port: 2222 };
    const vault = await native.startVaultBundle(sshBundle, 'ssh', true);
    await configureVault(page, native, vault);
    let archiveWorker = native.startWorker();
    const settings = native.origin + '/settings/linux-hosts';
    const dateField = offset => new Date(Date.now() + offset * 60_000).toISOString().slice(0, 16);
    await saveMaintenanceSchedule(page, settings, 'ZIP future window', dateField(30), dateField(60), 0);
    await saveMaintenanceSchedule(page, settings, 'ZIP open window', dateField(-5), dateField(30), 1);
    await page.goto(native.origin + '/settings/linux-hosts');
    const picker = page.getByLabel('Linux inventory worker');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return picker.locator('option').count();
    }, { timeout: 15_000 }).toBe(2);
    const workerId = await picker.locator('option').nth(1).getAttribute('value');
    await picker.selectOption(workerId);
    await page.getByLabel('Name', { exact: true }).fill('Archive lab');
    await page.getByLabel('SSH destination').fill('fixture@vm.example.test');
    await page.getByLabel('SSH port', { exact: true }).fill('2222');
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    const sshCredential = page.locator('.credential-editor').filter({ has: page.getByLabel('Managed SSH credential reference') });
    const testSsh = sshCredential.getByRole('button', { name: 'Test reference' });
    await testSsh.click();
    await expect(sshCredential.getByText('The SSH private key is readable and the bundle pins this destination', { exact: false })).toBeVisible();
    vault.stored.set('ssh', JSON.stringify({ ...sshBundle, private_key: encryptedKey }));
    await testSsh.click();
    await expect(sshCredential.getByRole('alert')).toContainText('readable private key that does not require a passphrase');
    vault.stored.delete('ssh');
    await page.getByLabel('SSH destination').fill('fixture@peer.example.test');
    await testSsh.click();
    await expect(sshCredential.getByRole('alert')).toContainText('no matching known_hosts key');
    await page.getByLabel('SSH destination').fill('fixture@vm.example.test');
    await page.getByLabel('SSH port', { exact: true }).fill('2223');
    await testSsh.click();
    await expect(sshCredential.getByRole('alert')).toContainText('no matching known_hosts key');
    await page.getByLabel('SSH port', { exact: true }).fill('');
    await testSsh.click();
    await expect(sshCredential.getByText('The SSH private key is readable and the bundle pins this destination', { exact: false })).toBeVisible();
    await page.getByLabel('SSH port', { exact: true }).fill('2222');

    await page.getByLabel('Release ZIP path').fill('/srv/app/current.zip');
    await page.getByLabel('HTTP health URL').fill('http://127.0.0.1:8080/health');
    await page.getByLabel('Release checksum HTTP header').fill('X-Fixture-Release');
    await page.getByText('FTPS archive staging', { exact: true }).click();
    await page.getByLabel('FTPS directory URL').fill('ftp://files.example.test/incoming/');
    await page.getByLabel('Linux inbox path').fill('/srv/incoming');
    const ftpsReference = page.getByLabel('Managed FTPS credential reference');
    const ftpsEditor = page.locator('.credential-editor').filter({ has: ftpsReference });
    await ftpsEditor.getByText('Store new credential in Vault KV', { exact: true }).click();
    await ftpsEditor.getByLabel('Username', { exact: true }).fill('ftps-fixture');
    await ftpsEditor.getByLabel('Password', { exact: true }).fill('ftps-fixture-secret');
    await ftpsEditor.getByRole('button', { name: 'Store in Vault KV', exact: true }).click();
    await expect(ftpsReference).toHaveValue(/^fixture:patchrocket\/dashboard\/[a-f0-9]{32}$/);
    const savedFtps = await ftpsReference.inputValue();
    expect([...vault.stored.values()].map(value => JSON.parse(value))).toEqual([
        { username: 'ftps-fixture', password: 'ftps-fixture-secret' },
    ]);
    const ftpsTest = ftpsEditor.getByRole('button', { name: 'Test reference' });
    await ftpsTest.click();
    await expect(ftpsEditor.getByText('The FTPS credential bundle passed validation.', { exact: false })).toBeVisible();
    await page.getByLabel('FTPS directory URL').fill('https://files.example.test/incoming/');
    await ftpsTest.click();
    await expect(ftpsEditor.getByRole('alert')).toContainText('valid explicit-FTPS directory URL');
    await page.getByLabel('FTPS directory URL').fill('ftp://files.example.test/incoming/');
    await page.getByLabel('Linux inbox path').fill('../incoming');
    await ftpsTest.click();
    await expect(ftpsEditor.getByRole('alert')).toContainText('valid absolute Linux inbox path');
    await page.getByLabel('Linux inbox path').fill('/srv/incoming');
    const [ftpsKey, ftpsBundle] = [...vault.stored.entries()][0];
    vault.stored.set(ftpsKey, JSON.stringify({
        ...JSON.parse(ftpsBundle), ca_certificate: 'invalid CA fixture data',
    }));
    await ftpsTest.click();
    await expect(ftpsEditor.getByRole('alert')).toContainText('PEM-encoded CA certificate');
    await expect(ftpsEditor.getByRole('alert')).not.toContainText('invalid CA fixture data');
    await expect(ftpsReference).toHaveValue(savedFtps);
    vault.stored.set(ftpsKey, ftpsBundle);
    await ftpsTest.click();
    await expect(ftpsEditor.getByText('The FTPS credential bundle passed validation.', { exact: false })).toBeVisible();
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    const host = page.locator('.asset-row').filter({ hasText: 'Archive lab' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await host.textContent();
    }).toContain('Inventory · complete');
    const connection = (await native.inventory('connections')).find(row => row.name === 'Archive lab');
    const archive = Buffer.from('504b030466697874757265', 'hex');
    const archiveDigest = createHash('sha256').update(archive).digest('hex');
    await page.goto(native.origin + '/settings/linux-hosts?edit=' + connection.id);
    await page.getByText('FTPS archive staging', { exact: true }).click();
    await expect(page.getByLabel('FTPS directory URL')).toHaveValue('ftp://files.example.test/incoming/');
    await expect(page.getByLabel('Linux inbox path')).toHaveValue('/srv/incoming');
    await expect(page.getByLabel('Managed FTPS credential reference')).toHaveValue(savedFtps);
    const review = page.locator('#archive-review');
    const stage = page.locator('#archive-upload');
    const submitZipAction = button => Promise.all([
        page.waitForNavigation(),
        button.click(),
    ]);
    const pollZipReview = read => expect.poll(async () => {
        const reviewUrl = page.url();
        try {
            await reloadDashboard(page);
        } catch (error) {
            const duplicateNavigation = error.message.includes(
                'is interrupted by another navigation to "' + reviewUrl + '"',
            );
            const interruptedReload = /net::ERR_ABORTED|NS_BINDING_ABORTED/.test(error.message);
            if (page.isClosed() || page.url() !== reviewUrl
                || (!duplicateNavigation && !interruptedReload)) throw error;
            await page.waitForLoadState('domcontentloaded');
            return undefined;
        }
        return read();
    }, { timeout: 15_000 });
    const untrusted = await page.request.post(native.origin + '/api/settings/linux-hosts/' + connection.id
        + '/archive-stage?transport=ssh&digest=' + archiveDigest, {
        multipart: { archive: { name: 'release.zip', mimeType: 'application/zip', buffer: archive } },
    });
    expect(untrusted.status()).toBe(403);
    await expect(stage.getByRole('option', { name: 'FTPS' })).toHaveCount(1);
    await submitZipAction(stage.getByRole('button', { name: 'Collect current ZIP checksum' }));
    await expect(page).toHaveURL(settings + '?edit=' + connection.id + '#archive-upload');
    await pollZipReview(() => stage.getByRole('button', { name: 'Collect current ZIP checksum' }).isEnabled()).toBe(true);
    await stage.getByLabel('ZIP file').setInputFiles({ name: 'release.zip', mimeType: 'application/zip', buffer: archive });
    await stage.getByLabel('Expected SHA-256').fill('e'.repeat(64));
    await stage.getByRole('button', { name: 'Stage ZIP', exact: true }).click();
    await expect(stage.getByRole('alert')).toContainText('differs from the expected digest');
    await expect(review).toHaveCount(0);
    await stage.getByLabel('Expected SHA-256').fill(archiveDigest);
    await page.route('**/archive-stage?*', route => route.fulfill({ status: 413, body: 'Request Entity Too Large' }), { times: 1 });
    await stage.getByRole('button', { name: 'Stage ZIP', exact: true }).click();
    await expect(stage.getByRole('alert')).toContainText('server rejected this upload as too large');
    await expect(stage.getByLabel('Expected SHA-256')).toHaveValue(archiveDigest);
    await expect(stage.getByLabel('ZIP file')).toHaveValue(/release\.zip$/);
    await archiveWorker.stop();
    await ssh.rejectHostKey();
    await submitZipAction(stage.getByRole('button', { name: 'Stage ZIP', exact: true }));
    await expect(stage).toContainText('Waiting for the assigned worker to stage the ZIP.');
    await expect(stage.getByRole('link', { name: 'Inspect ZIP staging worker' }))
        .toHaveAttribute('href', '/app/queue?worker_installation=' + workerId + '#workers');
    await expect(review).toHaveCount(0);
    const cancelZip = stage.getByRole('button', { name: 'Cancel queued ZIP upload', exact: true });
    const cancelFields = await cancelZip.evaluate(button => Object.fromEntries(new FormData(button.form)));
    const operator = await page.context().browser().newPage();
    try {
        await operator.goto(native.origin + '/login');
        await operator.getByLabel('Username').fill('zip-operator');
        await operator.getByLabel('Password', { exact: true }).fill(viewerPassword);
        await operator.getByRole('button', { name: 'Sign in' }).click();
        await expect(operator).toHaveURL(native.origin + '/');
        const session = (await operator.context().cookies(native.origin)).find(cookie => cookie.name === 'patchrocket_session');
        expect(session).toBeDefined();
        const token = createHash('sha256').update('form:settings-linux-hosts:' + session.value).digest('hex');
        expect((await operator.request.post(settings, { form: { ...cancelFields, _token: token } })).status()).toBe(403);
    } finally {
        await operator.close();
    }
    expect((await page.request.post(settings, { form: { ...cancelFields, _token: 'invalid' } })).status()).toBe(403);
    expect((await page.request.post(settings, { form: { ...cancelFields, id: 'a'.repeat(32) } })).status()).toBe(409);
    await submitZipAction(cancelZip);
    await expect(stage.getByRole('status')).toContainText('The queued ZIP upload was canceled.');
    const canceledAudit = await stage.getByRole('link', { name: 'View ZIP cancellation in Audit' }).getAttribute('href');
    const cancellation = await (await page.request.get(native.origin + canceledAudit + '&format=csv')).text();
    expect(cancellation).toContain('"browser-admin","ZIP staging canceled"');
    expect(cancellation).toContain('Canceled before worker claim · Job ' + cancelFields.archive_upload_job);
    expect(cancellation).toContain(archiveDigest);
    await stage.getByLabel('ZIP file').setInputFiles({ name: 'release.zip', mimeType: 'application/zip', buffer: archive });
    await stage.getByLabel('Expected SHA-256').fill(archiveDigest);
    await submitZipAction(stage.getByRole('button', { name: 'Stage ZIP', exact: true }));
    const replacementJob = await cancelZip.evaluate(button => new FormData(button.form).get('archive_upload_job'));
    expect(replacementJob).not.toBe(cancelFields.archive_upload_job);
    expect((await page.request.post(settings, { form: cancelFields })).status()).toBe(409);
    await expect(stage).toContainText('Waiting for the assigned worker to stage the ZIP.');
    archiveWorker = native.startWorker();
    await pollZipReview(() => stage.getByRole('link', { name: 'View staging audit record' }).count()).toBe(1);
    const stageFailure = stage.getByRole('link', { name: 'View staging audit record' });
    await expect(stageFailure).toHaveAttribute('href', /^\/settings\/audit\?kind=ssh_archive_stage&target=[a-f0-9]{32}$/);
    const failedStaging = await page.request.get(native.origin + await stageFailure.getAttribute('href') + '&format=csv');
    const stagingRecord = await failedStaging.text();
    expect(stagingRecord).toContain('"browser-admin","SSH archive staging"');
    expect(stagingRecord).toContain(archiveDigest);
    expect(stagingRecord).not.toContain('Fixture private stderr marker');
    expect(stagingRecord).toContain('Worker installation ' + workerId);
    await ssh.acceptHostKey();
    await stage.getByLabel('ZIP file').setInputFiles({ name: 'release.zip', mimeType: 'application/zip', buffer: archive });
    await stage.getByLabel('Expected SHA-256').fill(archiveDigest);
    await submitZipAction(stage.getByRole('button', { name: 'Stage ZIP', exact: true }));
    const waitForZip = text => pollZipReview(async () => (await review.allTextContents()).join(' ')).toContain(text);
    await waitForZip(archiveDigest);
    const stageAuditUrl = await review.getByRole('link', { name: 'View staging and approval history' }).getAttribute('href');
    const stagedId = new URL(stageAuditUrl, native.origin).searchParams.get('target');
    await expect(review).toContainText(archiveDigest);
    await expect(review.getByRole('button', { name: 'Authorize ZIP activation' })).toHaveCount(0);
    await ssh.restoreArchiveInventory();
    await submitZipAction(review.getByRole('button', { name: 'Collect current ZIP checksum' }));
    await expect(page).toHaveURL(settings + '?edit=' + connection.id + '#archive-review');
    await waitForZip('Current SHA-256 ' + 'd'.repeat(64));
    await expect(review).toContainText('Current SHA-256 ' + 'd'.repeat(64));
    await expect(stage).toContainText('Current ZIP SHA-256 ' + 'd'.repeat(64));
    const form = await review.locator('form').evaluate(element => Object.fromEntries(new FormData(element)));
    const stale = await page.request.post(native.origin + '/settings/linux-hosts', {
        form: { ...form, action: 'ssh_archive_authorize', archive_baseline: 'e'.repeat(64) },
    });
    expect(stale.status()).toBe(422);
    const chooseWindow = async name => {
        await review.getByText('Maintenance window (optional)', { exact: true }).click();
        await review.getByLabel('Saved maintenance schedule').selectOption({ label: name });
    };
    await chooseWindow('ZIP future window');
    await submitZipAction(review.getByRole('button', { name: 'Authorize ZIP activation' }));
    await expect(review.getByText('Authorization recorded', { exact: false })).toBeVisible();
    await submitZipAction(review.getByRole('button', { name: 'Activate approved ZIP' }));
    await waitForZip('maintenance window has not opened');
    await expect(review.getByRole('alert')).toContainText('maintenance window has not opened');
    await expect(review.getByText('ZIP activated', { exact: true })).toHaveCount(0);
    expect(await ssh.archiveActivationCalls()).toBe(0);
    await submitZipAction(review.getByRole('button', { name: 'Revoke ZIP authorization' }));
    await expect(review.getByRole('button', { name: 'Authorize ZIP activation' })).toBeVisible();
    const audit = await page.request.get(native.origin + '/settings/audit?target=' + stagedId + '&format=csv');
    const auditCsv = await audit.text();
    expect(auditCsv).toContain('"browser-admin","SSH archive staging"');
    expect(auditCsv).toContain('ZIP activation authorized');
    expect(auditCsv).toContain('ZIP activation authorization revoked');
    expect(auditCsv).toContain('Schedule ZIP future window · Revision 1');
    await chooseWindow('ZIP open window');
    await submitZipAction(review.getByRole('button', { name: 'Authorize ZIP activation' }));
    const activate = review.getByRole('button', { name: 'Activate approved ZIP' });
    const approvedForm = await review.locator('form').filter({ has: page.getByRole('button', { name: 'Activate approved ZIP' }) })
        .evaluate(element => Object.fromEntries(new FormData(element)));
    const forbidden = await page.request.post(native.origin + '/settings/linux-hosts', {
        form: { ...approvedForm, _token: 'invalid' },
    });
    expect(forbidden.status()).toBe(403);
    vault.stored.set('ssh', JSON.stringify({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\ncredential-marker',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 rotated-host-key-marker',
    }));
    await submitZipAction(activate);
    await waitForZip('pinned host keys or port changed');
    await expect(review.getByRole('alert')).toContainText('pinned host keys or port changed');
    const heldRecord = review.getByRole('link', { name: 'View activation audit record' });
    await expect(heldRecord).toHaveAttribute('href', /^\/settings\/audit\?kind=ssh_archive_activate&target=[a-f0-9]{32}$/);
    const heldAuditUrl = new URL(await heldRecord.getAttribute('href'), page.url());
    const heldAudit = await page.request.get(heldAuditUrl.href);
    expect(heldAudit.ok()).toBe(true);
    expect(await heldAudit.text()).toContain('pinned host keys or port changed');
    expect(await ssh.archiveActivationCalls()).toBe(0);
    const preflight = await page.request.get(native.origin + '/settings/audit?kind=ssh_archive_activate&target=' + stagedId + '&format=csv');
    const preflightCsv = await preflight.text();
    expect(preflightCsv).toContain('"browser-admin","SSH archive activation"');
    expect(preflightCsv).toContain('held · Authorization ' + approvedForm.archive_authorization + ' · SHA-256 ' + archiveDigest);
    expect(preflightCsv).toContain('pinned host keys or port changed');
    expect(preflightCsv).toContain('Worker installation ' + workerId);
    expect(preflightCsv).not.toContain('credential-marker');
    expect(preflightCsv).not.toContain('rotated-host-key-marker');
    vault.stored.delete('ssh');
    await archiveWorker.stop();
    await submitZipAction(activate);
    await expect(review).toContainText('Waiting for the assigned Linux worker to run the approved ZIP change.');
    const queuedActivation = await native.inventory('activate-ssh-archive', connection.id, approvedForm.archive_authorization);
    expect(queuedActivation).toMatchObject({ outcome: 'queued', job: expect.any(Number) });
    expect(await native.inventory('activate-ssh-archive', connection.id, approvedForm.archive_authorization)).toEqual(queuedActivation);
    expect(await ssh.archiveActivationCalls()).toBe(0);
    archiveWorker = native.startWorker();
    await waitForZip('ZIP activated');
    await expect(review.getByText('ZIP activated', { exact: true })).toBeVisible();
    expect(await ssh.archiveActivationCalls()).toBe(1);
    await expect(native.inventory('activate-ssh-archive', connection.id, approvedForm.archive_authorization))
        .rejects.toThrow('Choose an unused ZIP authorization');
    const verify = review.getByRole('button', { name: 'Verify running release' });
    const activation = await review.locator('form').filter({ has: page.getByRole('button', { name: 'Verify running release' }) })
        .locator('input[name=archive_activation]').inputValue();
    await archiveWorker.stop();
    await ssh.reportHealth(503);
    await submitZipAction(verify);
    await expect(review).toContainText('Waiting for the assigned Linux worker to verify the release.');
    const queuedCheck = await native.inventory('observe-ssh-archive', connection.id, activation);
    expect(queuedCheck).toMatchObject({ outcome: 'queued', job: expect.any(Number) });
    expect(await native.inventory('observe-ssh-archive', connection.id, activation)).toEqual(queuedCheck);
    archiveWorker = native.startWorker();
    await waitForZip('Runtime unverified');
    await expect(review.getByRole('alert')).toContainText('successful HTTP health status');
    await expect(review.getByText('Runtime unverified', { exact: false })).toBeVisible();
    const verificationRecord = review.getByRole('link', { name: 'View runtime verification audit record' });
    await expect(verificationRecord).toHaveAttribute('href', /^\/settings\/audit\?kind=ssh_archive_observe&target=[a-f0-9]{32}$/);
    const failedVerificationUrl = await verificationRecord.getAttribute('href');
    const verificationAudit = await page.request.get(native.origin + failedVerificationUrl + '&format=csv');
    const verificationCsv = await verificationAudit.text();
    expect(verificationCsv).toContain(activation);
    expect(verificationCsv).toContain('successful HTTP health status');
    expect(verificationCsv).toContain('Worker installation ' + workerId);
    await ssh.reportHealth(200);
    await submitZipAction(verify);
    await waitForZip('Runtime verified');
    await expect(review.getByText('Runtime verified', { exact: false })).toBeVisible();
    await expect(verificationRecord).not.toHaveAttribute('href', failedVerificationUrl);
    await expect(review.getByRole('button', { name: 'Authorize ZIP activation' })).toHaveCount(0);
    await expect(review).toContainText('Rollback ZIP SHA-256 ' + 'd'.repeat(64));
    await submitZipAction(review.getByRole('button', { name: 'Authorize ZIP rollback' }));
    const restore = review.getByRole('button', { name: 'Run approved rollback' });
    const rollbackApproval = await review.locator('form').filter({ has: page.getByRole('button', { name: 'Run approved rollback' }) })
        .locator('input[name=archive_authorization]').inputValue();
    await expect(native.inventory('activate-ssh-archive', connection.id, rollbackApproval))
        .rejects.toThrow('Choose an unused ZIP authorization');
    await archiveWorker.stop();
    await submitZipAction(restore);
    await expect(review).toContainText('Waiting for the assigned Linux worker to run the approved ZIP change.');
    await submitZipAction(review.getByRole('button', { name: 'Revoke ZIP authorization' }));
    await expect(native.inventory('rollback-ssh-archive', connection.id, rollbackApproval))
        .rejects.toThrow('Choose an unused ZIP authorization');
    native.startWorker();
    await chooseWindow('ZIP open window');
    await submitZipAction(review.getByRole('button', { name: 'Authorize ZIP rollback' }));
    await submitZipAction(restore);
    await waitForZip('Backup ZIP restored');
    expect(await ssh.archiveActivationCalls()).toBe(2);
    await expect(review.getByText('Backup ZIP restored', { exact: true })).toBeVisible();
    await ssh.reportArchiveDigest('d'.repeat(64));
    await submitZipAction(review.getByRole('button', { name: 'Verify restored release' }));
    await waitForZip('Rollback runtime verified');
    await expect(review.getByText('Rollback runtime verified', { exact: false })).toBeVisible();
    const rollbackVerification = review.getByRole('link', { name: 'View rollback verification audit record' });
    await expect(rollbackVerification).toHaveAttribute('href', /^\/settings\/audit\?kind=ssh_archive_observe&target=[a-f0-9]{32}$/);
    await expect(rollbackVerification).not.toHaveAttribute('href', await verificationRecord.getAttribute('href'));
    await expect(review.getByText('Runtime verified', { exact: false }).filter({ hasNotText: 'Rollback' })).toBeVisible();
    await expect(verify).toHaveCount(0);
    await expect(native.inventory('observe-ssh-archive', connection.id, activation))
        .rejects.toThrow('A newer ZIP release superseded this receipt');
    await expect(review.getByRole('button', { name: 'Authorize ZIP rollback' })).toHaveCount(0);

    await review.getByRole('link', { name: 'View host ZIP activity' }).click();
    await expect(page.getByLabel('Event type')).toHaveValue('ssh_archive_release');
    await expect(page.getByLabel('Target', { exact: true })).toHaveValue(connection.id);
    const zipEvents = page.getByRole('listitem').filter({ has: page.getByRole('link', { name: 'Archive lab · Review ZIP releases' }) });
    for (const event of ['SSH archive staging', 'ZIP activation authorized', 'SSH archive activation',
        'SSH archive rollback', 'SSH archive runtime observation']) {
        await expect(zipEvents.filter({ hasText: event }).first()).toBeVisible();
    }
    const activityCsv = await page.request.get(page.url() + '&format=csv');
    const activity = await activityCsv.text();
    expect(activity).toContain('SSH archive staging');
    expect(activity).toContain('SSH archive runtime observation');
    expect(activity).not.toContain('Linux host configuration');
    await page.getByLabel('ZIP outcome').selectOption('attention');
    await page.getByRole('button', { name: 'Filter', exact: true }).click();
    await expect(page.getByLabel('ZIP outcome')).toHaveValue('attention');
    await expect(zipEvents.filter({ hasText: 'pinned host keys or port changed' })).toBeVisible();
    await expect(zipEvents.filter({ hasText: 'successful HTTP health status' })).toBeVisible();
    await expect(zipEvents.filter({ hasText: 'ZIP activation authorized' })).toHaveCount(0);
    const filteredCsv = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    expect(new URL(filteredCsv, native.origin).searchParams.get('zip_outcome')).toBe('attention');
    const filtered = await page.request.get(native.origin + filteredCsv);
    expect(await filtered.text()).not.toContain(',"verified · Activation');
    await page.getByLabel('ZIP outcome').selectOption('held');
    await page.getByRole('button', { name: 'Filter', exact: true }).click();
    await expect(zipEvents.filter({ hasText: 'pinned host keys or port changed' })).toBeVisible();
    await expect(zipEvents.filter({ hasText: 'SSH archive runtime observation' })).toHaveCount(0);
    await zipEvents.first().getByRole('link', { name: 'Archive lab · Review ZIP releases' }).click();
    await expect(review.getByText('Rollback runtime verified', { exact: false })).toBeVisible();
    const rollbackAudit = await page.request.get(native.origin + '/settings/audit?target=' + activation + '&actor=browser-admin&format=csv');
    const rollbackCsv = await rollbackAudit.text();
    expect(rollbackCsv).toContain('ZIP rollback authorized');
    expect(rollbackCsv).toContain('SSH archive rollback');
    expect(rollbackCsv).toContain('"browser-admin","SSH archive runtime observation"');
    expect(rollbackCsv).toContain('"browser-admin","SSH archive activation"');
    expect(rollbackCsv).toContain('"browser-admin","SSH archive rollback"');
    const archiveSettingsUrl = page.url();
    await withAuditReviewer(page, native, { kind: 'ssh_archive_release', target: activation }, async (reviewer, exportCsv) => {
        const rollback = reviewer.getByRole('listitem').filter({ hasText: 'ZIP rollback runtime observation · Verified' });
        await expect(rollback).toContainText('Runtime ZIP SHA-256 ' + 'd'.repeat(64));
        expect(exportCsv).toContain('Rollback of ' + activation);
        expect(exportCsv).not.toContain('fixture@vm.example.test');
        expect(exportCsv).not.toContain('successful HTTP health status');
        await rollback.getByRole('link', { name: 'View ZIP release history' }).click();
        await expect(reviewer).toHaveURL(url => url.searchParams.get('target') === stagedId);
        await expect(reviewer.getByRole('listitem').filter({ hasText: 'SSH ZIP staging · Staged' })).toHaveCount(1);
        await expect(reviewer.getByRole('listitem').filter({ hasText: 'SSH ZIP staging · Failed' })).toHaveCount(0);
        await expect(reviewer.getByRole('listitem').filter({ hasText: 'ZIP runtime observation · Verified' }))
            .toContainText('Runtime ZIP SHA-256 ' + archiveDigest);
        await expect(rollback).toContainText('Staging receipt ' + stagedId);
    });
    await page.goto(archiveSettingsUrl);
    await page.getByLabel('Systemd service to check').fill('nginx.service');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    await page.goto(native.origin + '/settings/linux-hosts?edit=' + connection.id);
    await expect(review).toContainText('Host settings changed. Stage this release again.');
    await expect(review.getByRole('button', { name: 'Authorize ZIP activation' })).toHaveCount(0);
    await page.goto(native.origin + '/settings/monitoring');
    const scrapeToken = randomBytes(32).toString('base64url');
    await page.getByLabel('Scrape bearer token').fill(scrapeToken);
    await page.getByRole('button', { name: 'Enable scrape access' }).click();
    await expect(page.getByRole('button', { name: 'Replace scrape token' })).toBeVisible();
    const response = await page.request.get(native.origin + '/metrics', { headers: { Authorization: 'Bearer ' + scrapeToken } });
    expect(response.ok()).toBe(true);
    const metrics = await response.text();
    for (const [operation, outcome] of [
        ['staging', 'staged'], ['staging', 'failed'], ['activation', 'activated'],
        ['rollback', 'activated'], ['verification', 'verified'], ['verification', 'unverified'],
        ['rollback_verification', 'verified'],
    ]) {
        expect(metrics).toContain(`patchrocket_zip_release_records{operation="${operation}",outcome="${outcome}"} 1\n`);
    }
    expect(metrics).toMatch(/patchrocket_zip_release_records\{operation="activation",outcome="held"\} [1-9]/);
    expect(metrics).not.toContain(connection.id);
    expect(metrics).not.toContain(archiveDigest);
});

test('review current DNF cache candidates for a Rocky Linux host', async ({ native, page }) => {
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    await ssh.reportRpm('rocky');
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only',
    }, 'ssh');
    await configureVault(page, native, vault);
    let dnfWorker = native.startWorker();
    await page.goto(native.origin + '/settings/linux-hosts');
    const picker = page.getByLabel('Linux inventory worker');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return picker.locator('option').count();
    }, { timeout: 15_000 }).toBe(2);
    await picker.selectOption(await picker.locator('option').nth(1).getAttribute('value'));
    await page.getByLabel('Name', { exact: true }).fill('Rocky candidate host');
    await page.getByLabel('SSH destination').fill('fixture@vm.example.test');
    await page.getByLabel('SSH port', { exact: true }).fill('2222');
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    await page.getByLabel('DNF update candidates').selectOption('1');
    await page.getByLabel('DNF update approvals').selectOption('1');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    const host = page.locator('.asset-row').filter({ hasText: 'Rocky candidate host' });
    await host.getByRole('link', { name: 'View DNF update candidates' }).click();
    const report = page.locator('#dnf-candidates');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await report.getByRole('row').filter({ hasText: 'bash.x86_64' }).count();
    }).toBe(1);
    const candidate = report.getByRole('row').filter({ hasText: 'bash.x86_64' });
    const submitAndWait = control => Promise.all([page.waitForEvent('load'), control.click()]);
    const simulateCandidate = () => submitAndWait(candidate.getByRole('button', { name: 'Simulate bash.x86_64' }));

    await expect(candidate).toContainText('0:5.1.8-9.el9');
    await expect(candidate).toContainText('0:5.1.8-10.el9');
    await expect(candidate).toContainText('baseos');
    await dnfWorker.stop();
    await simulateCandidate();
    await expect(report).toContainText('Waiting for the assigned DNF worker to simulate the change.');
    dnfWorker = native.startWorker();
    const simulation = report.getByRole('region', { name: 'DNF simulation result' });
    const waitForSimulation = async text => expect.poll(async () => {
        await reloadDashboard(page);
        return (await simulation.allTextContents()).join(' ');
    }, { timeout: 15_000 }).toContain(text);
    const waitForInstalledVersion = async text => expect.poll(async () => {
        await reloadDashboard(page);
        return execution.textContent();
    }, { timeout: 15_000 }).toContain(text);
    await waitForSimulation('Single-package upgrade');
    await expect(simulation).toContainText('Would install (1)');
    await simulation.getByRole('button', { name: 'Approve single-package DNF update' }).click();
    const approval = report.getByRole('region', { name: 'DNF approval', exact: true });
    await expect(approval).toContainText('DNF update approved');
    const approvalLink = await approval.getByRole('link', { name: 'View approval history' }).getAttribute('href');
    await reloadDashboard(page);
    await expect(approval).toContainText('0:5.1.8-10.el9');
    await ssh.expandRpmPlan();
    await simulateCandidate();
    await waitForSimulation('Additional package changes');
    await expect(simulation).toContainText('lab-helper.x86_64');
    await expect(approval).toContainText('DNF approval needs review');
    await reloadDashboard(page);
    await expect(approval).toContainText('DNF approval needs review');
    await approval.getByRole('button', { name: 'Revoke DNF approval' }).click();
    await expect(approval).toHaveCount(0);
    await expect(simulation.getByRole('button', { name: 'Approve single-package DNF update' })).toHaveCount(0);
    const approvalAudit = await page.request.get(native.origin + approvalLink + '&format=csv');
    const history = await approvalAudit.text();
    expect(history).toContain('"browser-admin","DNF update approved"');
    expect(history).toContain('"browser-admin","DNF update approval revoked"');
    const auditLink = await simulation.getByRole('link', { name: 'View simulation in Audit' }).getAttribute('href');
    const reviewId = new URL(auditLink, native.origin).searchParams.get('target');
    const hostForm = page.locator('#linux-host-editor form');
    const denied = await page.request.post(native.origin + '/settings/linux-hosts', {
        headers: { Accept: 'application/json' },
        form: {
            action: 'linux_dnf_approve',
            id: await hostForm.locator('input[name=id]').inputValue(),
            _token: await hostForm.locator('input[name=_token]').inputValue(),
            dnf_review: reviewId,
        },
    });
    expect(denied.status()).toBe(422);
    const audit = await page.request.get(native.origin + auditLink + '&format=csv');
    const csv = await audit.text();
    expect(csv).toContain('"browser-admin","DNF transaction simulated"');
    expect(csv).toContain('2 incoming, 1 outgoing');
    await ssh.restoreRpmPlan();
    await simulateCandidate();
    await waitForSimulation('Single-package upgrade');
    await simulation.getByRole('button', { name: 'Approve single-package DNF update' }).click();
    await dnfWorker.stop();
    await approval.getByRole('button', { name: 'Apply approved DNF update' }).click();
    const execution = report.getByRole('region', { name: 'DNF execution', exact: true });
    await expect(execution).toContainText('Waiting for a DNF worker');
    await reloadDashboard(page);
    await expect(execution).toContainText('Waiting for a DNF worker');
    await expect(execution.getByRole('button', { name: 'Verify installed DNF version' })).toHaveCount(0);
    const queuedHost = page.url();
    await page.getByLabel('Systemd service to check').fill('nginx.service');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    await page.goto(queuedHost);
    native.startWorker();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return execution.textContent();
    }, { timeout: 15_000 }).toContain('The worker held the DNF job because the approval is stale');
    const executionHistory = execution.getByRole('link', { name: 'View DNF execution history' });
    const staleExecution = await executionHistory.getAttribute('href');
    await simulateCandidate();
    await waitForSimulation('Single-package upgrade');
    await simulation.getByRole('button', { name: 'Approve single-package DNF update' }).click();
    await approval.getByRole('button', { name: 'Apply approved DNF update' }).click();
    await expect(executionHistory).not.toHaveAttribute('href', staleExecution);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return execution.textContent();
    }, { timeout: 15_000 }).toContain('DNF reported installation');
    await expect(approval).toHaveCount(0);
    await submitAndWait(execution.getByRole('button', { name: 'Verify installed DNF version' }));
    await waitForInstalledVersion('Installed version verified');
    const executionAudit = await execution.getByRole('link', { name: 'View DNF execution history' }).getAttribute('href');
    const executionCsv = await (await page.request.get(native.origin + executionAudit + '&format=csv')).text();
    expect(executionCsv).toContain('"browser-admin","DNF execution queued"');
    expect(executionCsv).toContain('"worker","DNF execution started"');
    expect(executionCsv).toContain('"browser-admin","DNF installed version observed"');
    await submitAndWait(execution.getByRole('button', { name: 'Simulate DNF rollback' }));
    await waitForSimulation('Single-package rollback');
    await expect(simulation).toContainText('0:5.1.8-10.el9 → 0:5.1.8-9.el9');
    await simulation.getByRole('button', { name: 'Approve DNF rollback' }).click();
    const rollbackApprovalPath = await approval.getByRole('link', { name: 'View approval history' }).getAttribute('href');
    const rollbackApproval = new URL(rollbackApprovalPath, native.origin).searchParams.get('target');
    await Promise.all([
        page.waitForEvent('load'),
        approval.getByRole('button', { name: 'Apply approved DNF rollback' }).click(),
    ]);
    await expect(execution).toContainText('0:5.1.8-9.el9');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return execution.textContent();
    }, { timeout: 15_000 }).toContain('DNF reported installation');
    await submitAndWait(execution.getByRole('button', { name: 'Verify installed DNF version' }));
    await waitForInstalledVersion('Restored DNF version verified');
    await expect(execution.getByRole('button', { name: 'Simulate DNF rollback' })).toHaveCount(0);
    const rollbackHistory = (await page.getByRole('link', { name: 'View DNF execution history' }).getAttribute('href')) + '&format=csv';
    const rollbackCsv = await (await page.request.get(native.origin + rollbackHistory)).text();
    expect(rollbackCsv).toContain('"browser-admin","DNF rollback queued"');
    expect(rollbackCsv).toContain('"worker","DNF rollback started"');
    const originalHistory = await (await page.request.get(native.origin + executionAudit + '&format=csv')).text();
    expect(originalHistory).toContain('"browser-admin","DNF rollback approved"');
    expect(originalHistory).toContain('"worker","DNF rollback started"');
    const dnfHostUrl = page.url();
    await withAuditReviewer(page, native, { kind: 'vm_package_update', target: rollbackApproval }, async (reviewer, exportCsv) => {
        await expect(reviewer.getByRole('listitem').filter({ hasText: 'DNF rollback approved' })).toContainText('Package bash.x86_64 · Previous version 0:5.1.8-10.el9 · Approved version 0:5.1.8-9.el9');
        const verification = reviewer.getByRole('listitem').filter({ hasText: 'Linux package verification · Verified' });
        await expect(verification).toContainText('Target version 0:5.1.8-9.el9 · Observed version 0:5.1.8-9.el9');
        await expect(verification).toContainText('Request ' + rollbackApproval);
        expect(exportCsv).toContain('Observed version 0:5.1.8-9.el9');
        expect(exportCsv).not.toContain('baseos');
    });
    await page.goto(dnfHostUrl);
    await ssh.omitRpmCandidates();
    const reportUrl = page.url();
    await host.getByRole('button', { name: 'Collect inventory', exact: true }).click();
    await page.goto(reportUrl);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return report.textContent();
    }, { timeout: 15_000 }).toContain('Could not query the DNF cache');
    await expect(report.getByRole('table')).toHaveCount(0);
    await page.goto(native.origin + '/settings/monitoring');
    const scrapeToken = randomBytes(32).toString('base64url');
    await page.getByLabel('Scrape bearer token').fill(scrapeToken);
    await page.getByRole('button', { name: 'Enable scrape access' }).click();
    await expect(page.getByRole('button', { name: 'Replace scrape token' })).toBeVisible();
    const scrape = await page.request.get(native.origin + '/metrics', { headers: { Authorization: 'Bearer ' + scrapeToken } });
    expect(scrape.ok()).toBe(true);
    const metrics = await scrape.text();
    expect(metrics).toContain('patchrocket_dnf_verification_records{operation="upgrade",outcome="verified"} 1');
    expect(metrics).toContain('patchrocket_dnf_verification_records{operation="rollback",outcome="verified"} 1');
    expect(metrics).toContain('patchrocket_apt_verification_records{operation="upgrade",outcome="verified"} 0');
});

async function saveMaintenanceSchedule(page, settings, name, starts, ends, repeats) {
    await page.goto(settings);
    await page.getByRole('link', { name: 'Maintenance schedules', exact: true }).click();
    await page.getByLabel('Schedule name').fill(name);
    await page.getByLabel('Window starts (UTC)', { exact: true }).fill(starts);
    await page.getByLabel('Window ends (UTC)', { exact: true }).fill(ends);
    await page.getByLabel('Additional weekly windows').fill(String(repeats));
    await page.getByRole('button', { name: 'Save schedule', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Edit ' + name })).toBeVisible();
}

test('queue a reviewed DNF batch atomically across Linux hosts', async ({ native, page, context }, testInfo) => {
    test.setTimeout(120_000);
    const hosts = [['Rocky batch A', 'vm'], ['Rocky batch B', 'peer'], ['Rocky batch C', 'second']];
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    await ssh.reportRpm('rocky');
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only\n[peer.example.test]:2222 ssh-ed25519 fixture-peer\n[second.example.test]:2222 ssh-ed25519 fixture-second',
    }, 'ssh');
    await configureVault(page, native, vault);
    const worker = native.startWorker();
    const settings = native.origin + '/settings/linux-hosts';
    const reviews = [];
    const dateField = offset => new Date(Date.now() + offset * 60_000).toISOString().slice(0, 16);
    await saveMaintenanceSchedule(page, settings, 'Rocky maintenance', dateField(-1), dateField(10), 2);
    await page.goto(settings);
    const picker = page.getByLabel('Linux inventory worker');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return picker.locator('option').count();
    }, { timeout: 15_000 }).toBe(2);
    const workerId = await picker.locator('option').nth(1).getAttribute('value');
    for (const [name, destination] of hosts) {
        await page.goto(settings);
        if (destination !== 'peer') await picker.selectOption(workerId);
        await page.getByLabel('Name', { exact: true }).fill(name);
        await page.getByLabel('SSH destination').fill('fixture@' + destination + '.example.test');
        await page.getByLabel('SSH port', { exact: true }).fill('2222');
        await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
        if (destination !== 'second') await page.getByLabel('HTTP health URL').fill('http://127.0.0.1:8080/health');
        await page.getByLabel('DNF update candidates').selectOption('1');
        await page.getByLabel('DNF update approvals').selectOption('1');
        await page.getByRole('button', { name: 'Save host', exact: true }).click();
        const host = page.locator('.asset-row').filter({ hasText: name });
        await host.getByRole('link', { name: 'View DNF update candidates' }).click();
        const simulate = page.getByRole('button', { name: 'Simulate bash.x86_64' });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return simulate.count();
        }, { timeout: 15_000 }).toBe(1);
        if (destination !== 'peer') {
            await Promise.all([page.waitForEvent('load'), simulate.click()]);
            await expect.poll(async () => {
                await reloadDashboard(page);
                return page.getByRole('button', { name: 'Approve single-package DNF update' }).count();
            }, { timeout: 15_000 }).toBe(1);
        } else {
            await simulate.click();
        }
        await page.getByRole('button', { name: 'Approve single-package DNF update' }).click();
        await expect(page.getByText('DNF update approved', { exact: true })).toBeVisible();
        reviews.push(page.url());
    }

    await worker.stop();
    await page.goto(settings);
    const fleet = page.locator('#dnf-fleet');
    await page.getByRole('searchbox', { name: 'Find Linux host' }).fill('Rocky batch A');
    await expect(fleet.locator('ul').getByRole('checkbox')).toHaveCount(1);
    await expect(fleet.getByRole('button', { name: /Queue.*approved DNF/ })).toBeDisabled();
    await page.getByRole('searchbox', { name: 'Find Linux host' }).clear();
    await expect(fleet.locator('ul').getByRole('checkbox')).toHaveCount(3);
    for (const checkbox of await fleet.locator('ul').getByRole('checkbox').all()) await checkbox.check();

    const peer = await context.newPage();
    await peer.goto(reviews[1]);
    await peer.getByRole('button', { name: 'Revoke DNF approval' }).click();
    await expect(peer.getByRole('region', { name: 'DNF approval', exact: true })).toHaveCount(0);
    await fleet.getByRole('button', { name: 'Queue 3 approved DNF changes' }).click();
    await expect(fleet.getByRole('alert')).toContainText('Choose an unused DNF approval');
    await peer.goto(reviews[0]);
    await expect(peer.getByText('DNF update approved', { exact: true })).toBeVisible();
    await expect(peer.getByRole('region', { name: 'DNF execution', exact: true })).toHaveCount(0);
    await peer.goto(reviews[1]);
    await peer.getByRole('button', { name: 'Approve single-package DNF update' }).click();
    await expect(peer.getByText('DNF update approved', { exact: true })).toBeVisible();
    await peer.close();

    await reloadDashboard(page);
    for (const checkbox of await fleet.locator('ul').getByRole('checkbox').all()) await checkbox.check();
    await fleet.getByLabel('Canary host').selectOption({ label: 'Rocky batch A' });
    await fleet.getByLabel('Hosts per wave').fill('1');
    await expect(fleet.getByLabel('Simultaneous DNF installs')).toHaveValue('1');
    await fleet.getByLabel('Verify installed versions automatically').check();
    const queueBatch = fleet.getByRole('button', { name: 'Queue 3 approved DNF changes' });
    await fleet.getByLabel('Window starts (UTC)').fill(dateField(-1));
    await queueBatch.click();
    await expect(fleet.getByRole('alert')).toContainText('Enter both UTC maintenance window dates');
    await fleet.getByLabel('Saved maintenance schedule').selectOption({ label: 'Rocky maintenance' });
    await queueBatch.click();
    await expect(fleet.getByRole('status')).toContainText('Queued 3 approved DNF changes');
    const audit = await fleet.getByRole('link', { name: 'View DNF batch in Audit' }).getAttribute('href');
    const queuedAudit = await page.request.get(native.origin + audit + '&format=csv');
    const queuedCsv = await queuedAudit.text();
    expect(queuedCsv).toContain('"browser-admin","DNF fleet changes queued"');
    expect(queuedCsv.match(/DNF execution queued/g)).toHaveLength(3);
    expect(queuedCsv).toContain('Maintenance window');
    expect(queuedCsv).toContain('2 additional weekly windows');
    expect(queuedCsv).toContain('Schedule Rocky maintenance · Revision 1');
    expect(queuedCsv).toContain('3 waves');
    expect(queuedCsv).toContain('Simultaneous install limit 1');
    await expect(fleet.getByText('Wave 1 · Canary', { exact: false })).toBeVisible();
    for (const review of reviews) {
        await page.goto(review);
        await expect(page.getByText('Waiting for a DNF worker', { exact: true })).toBeVisible();
    }

    await ssh.reportHealth(503);
    await ssh.failThirdRpmVerification();
    if (testInfo.project.name === 'postgres') {
        const directory = testInfo.outputPath('wrong-dnf-worker');
        await mkdir(directory, { recursive: true });
        const wrong = native.startWorker({}, directory);
        const queue = await context.newPage();
        await expect.poll(async () => {
            await queue.goto(native.origin + '/app/queue#workers');
            return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
        }, { timeout: 15_000 }).toBe(1);
        await page.goto(reviews[0]);
        const pending = page.getByRole('region', { name: 'DNF execution', exact: true });
        await expect(pending).toContainText('Waiting for a DNF worker');
        await expect(pending.getByRole('link', { name: 'Assigned DNF worker' }))
            .toHaveAttribute('href', '/app/queue?worker_installation=' + workerId + '#workers');
        await wrong.stop();
        await queue.close();
    }
    const rolloutWorker = native.startWorker();
    const execution = page.getByRole('region', { name: 'DNF execution', exact: true });
    const waitForExecution = async text => expect.poll(async () => {
        await reloadDashboard(page);
        return execution.textContent();
    }, { timeout: 20_000 }).toContain(text);
    const refreshHost = async (name, healthStatus) => {
        await page.goto(settings);
        const host = page.locator('.asset-row').filter({ hasText: name });
        await host.getByRole('button', { name: 'Collect inventory', exact: true }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return host.textContent();
        }, { timeout: 15_000 }).toContain('HTTP ' + healthStatus);
    };

    await page.goto(reviews[0]);
    await waitForExecution('Installed version verified');
    await expect(execution).toContainText('Post-verification inventory was queued');
    await page.goto(reviews[1]);
    await waitForExecution('configured HTTP check is not healthy');
    await expect(execution).toContainText('Waiting for a DNF worker');

    await execution.getByRole('link', { name: 'Open DNF batch' }).click();
    const batchPage = page.url();
    await expect(page.getByRole('heading', { name: 'DNF fleet batch' })).toBeVisible();
    await expect(page.getByText('0 of 1 install slots in use')).toBeVisible();
    await expect(page.getByText('Current or next window', { exact: false })).toBeVisible();
    await expect(page.getByRole('region', { name: 'DNF fleet batch' }).getByRole('status')).toContainText('2 of 3 hosts waiting to start');
    await page.getByRole('button', { name: 'Pause DNF batch' }).click();
    await expect(page.getByRole('button', { name: 'Resume DNF batch' })).toBeVisible();

    await ssh.reportHealth(200);
    await refreshHost('Rocky batch A', 200);
    await page.goto(reviews[1]);
    await expect(execution).toContainText('Waiting for the DNF batch to resume');
    await page.goto(batchPage);
    await expect(page.getByText('Installed version verified', { exact: true })).toBeVisible();
    await expect(page.getByText('Waiting for the DNF batch to resume', { exact: true })).toHaveCount(2);
    await page.getByRole('button', { name: 'Resume DNF batch' }).click();
    await expect(page.getByRole('button', { name: 'Resume DNF batch' })).toHaveCount(0);
    await page.goto(reviews[1]);
    await waitForExecution('Installed version verified');
    await page.goto(reviews[2]);
    await expect(execution).toContainText('Wave 3');
    await waitForExecution('Could not verify the approved version');
    await rolloutWorker.stop();
    await ssh.restoreThirdRpmVerification();
    await execution.getByRole('button', { name: 'Verify installed DNF version' }).click();
    await expect(execution).toContainText('Waiting for the DNF worker to verify the installed version.');
    await expect(execution.getByRole('button', { name: 'Verify installed DNF version' })).toHaveCount(0);
    native.startWorker();
    await waitForExecution('Installed version verified');
    const completedAudit = await page.request.get(native.origin + audit + '&format=csv');
    const completedCsv = await completedAudit.text();
    expect(completedCsv.match(/DNF installed version observed/g)).toHaveLength(4);
    expect(completedCsv).toContain('"browser-admin","DNF installed version observed"');
    expect(completedCsv).toContain('Earlier wave execution');
    expect(completedCsv).toContain('Dispatch window');
    expect(completedCsv.match(/Automatic verification/g)).toHaveLength(3);
    expect(completedCsv.match(/Post-verification inventory queued/g)).toHaveLength(3);
    expect(completedCsv).toContain('"browser-admin","DNF fleet batch paused"');
    expect(completedCsv).toContain('"browser-admin","DNF fleet batch resumed"');

    await page.goto(batchPage);
    await page.getByLabel('Select fixture@vm.example.test for DNF rollback').check();
    await page.getByLabel('Select fixture@peer.example.test for DNF rollback').check();
    await Promise.all([
        page.waitForEvent('load'),
        page.getByRole('button', { name: 'Prepare DNF rollback for 2 hosts' }).click(),
    ]);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByText('Rollback simulation ready for review', { exact: true }).count();
    }, { timeout: 15_000 }).toBe(2);
    const recoveryCsv = await (await page.request.get(native.origin + audit + '&format=csv')).text();
    expect(recoveryCsv.match(/DNF rollback simulation queued/g)).toHaveLength(2);
    expect(recoveryCsv.match(/DNF fleet rollback simulated/g)).toHaveLength(2);
    for (const review of reviews.slice(0, 2)) {
        await page.goto(review);
        await page.getByRole('button', { name: 'Approve DNF rollback', exact: true }).click();
        await expect(page.getByRole('button', { name: 'Apply approved DNF rollback', exact: true })).toBeVisible();
    }

    await page.goto(batchPage);
    await page.getByLabel('Select approved DNF rollback for fixture@vm.example.test').check();
    await page.getByLabel('Select approved DNF rollback for fixture@peer.example.test').check();
    const stale = await context.newPage();
    await stale.goto(reviews[1]);
    await stale.getByRole('button', { name: 'Revoke DNF approval' }).click();
    await expect(stale.getByRole('button', { name: 'Approve DNF rollback', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Queue 2 approved DNF rollbacks' }).click();
    await expect(page.getByRole('alert')).toContainText('Choose an unused DNF approval');
    await stale.getByRole('button', { name: 'Approve DNF rollback', exact: true }).click();
    await expect(stale.getByRole('button', { name: 'Apply approved DNF rollback', exact: true })).toBeVisible();
    await stale.close();

    await reloadDashboard(page);
    await page.getByLabel('Select approved DNF rollback for fixture@vm.example.test').check();
    await page.getByLabel('Select approved DNF rollback for fixture@peer.example.test').check();
    await page.getByRole('button', { name: 'Queue 2 approved DNF rollbacks' }).click();
    await expect(page.getByRole('heading', { name: 'DNF recovery batch', exact: true })).toBeVisible();
    const recoveryPage = page.url();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByText('Restored DNF version verified', { exact: true }).count();
    }, { timeout: 25_000 }).toBe(2);
    await page.getByRole('link', { name: 'Source DNF batch' }).click();
    await expect(page.getByRole('heading', { name: 'DNF fleet batch' })).toBeVisible();
    await expect(page.getByRole('link', { name: /^DNF recovery batch/ })).toHaveAttribute('href', new URL(recoveryPage).pathname + new URL(recoveryPage).search);
    const finalCsv = await (await page.request.get(native.origin + audit + '&format=csv')).text();
    expect(finalCsv.match(/DNF recovery batch queued/g)).toHaveLength(1);
    expect(finalCsv.match(/DNF rollback queued/g)).toHaveLength(2);

    await page.goto(settings);
    await page.getByRole('link', { name: 'DNF batch history' }).click();
    await expect(page.getByRole('heading', { name: 'DNF batch history' })).toBeVisible();
    const recoveryLink = page.getByRole('link', { name: /^Recovery batch/ });
    await expect(recoveryLink).toHaveAttribute('href', new URL(recoveryPage).pathname + new URL(recoveryPage).search);
    await expect(page.locator('.asset-row').filter({ has: recoveryLink })).toContainText('2 verified');
    await expect(page.locator('.asset-row').filter({ has: page.getByRole('link', { name: /^Fleet batch/ }) })).toContainText('3 verified');
    await recoveryLink.click();
    await expect(page.getByRole('heading', { name: 'DNF recovery batch', exact: true })).toBeVisible();
});

for (const cancel of [false, true]) {
    test(cancel ? 'cancel queued DNF changes while a worker is installing' : 'enforce DNF batch install slots across workers', async ({ native, page }) => {
        test.setTimeout(75_000);
        await bootstrap(page, native);
        const ssh = await native.stubLinuxSsh();
        await ssh.reportRpm('rocky');
        const vault = await native.startVaultBundle({
            private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
            known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only\n[peer.example.test]:2222 ssh-ed25519 fixture-peer',
        }, 'ssh');
        await configureVault(page, native, vault);
        const setupWorker = native.startWorker();
        const settings = native.origin + '/settings/linux-hosts';
        for (const destination of ['vm', 'peer']) {
            await page.goto(settings);
            await page.getByLabel('Name', { exact: true }).fill('Rocky slot ' + destination);
            await page.getByLabel('SSH destination').fill('fixture@' + destination + '.example.test');
            await page.getByLabel('SSH port', { exact: true }).fill('2222');
            await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
            await page.getByLabel('DNF update candidates').selectOption('1');
            await page.getByLabel('DNF update approvals').selectOption('1');
            await page.getByRole('button', { name: 'Save host', exact: true }).click();
            await page.locator('.asset-row').filter({ hasText: 'Rocky slot ' + destination })
                .getByRole('link', { name: 'View DNF update candidates' }).click();
            const simulate = page.getByRole('button', { name: 'Simulate bash.x86_64' });
            await expect.poll(async () => { await reloadDashboard(page); return simulate.count(); }, { timeout: 15_000 }).toBe(1);
            await simulate.click();
            await page.getByRole('button', { name: 'Approve single-package DNF update' }).click();
            await expect(page.getByText('DNF update approved', { exact: true })).toBeVisible();
        }

        await setupWorker.stop();
        await ssh.holdRpmInstall();
        await page.goto(settings);
        const fleet = page.locator('#dnf-fleet');
        const approvedHosts = fleet.locator('ul').getByRole('checkbox');
        await expect(approvedHosts).toHaveCount(2);
        for (const checkbox of await approvedHosts.all()) await checkbox.check();
        await fleet.getByRole('button', { name: 'Queue 2 approved DNF changes' }).click();
        await fleet.getByRole('link', { name: 'Open DNF batch' }).click();
        native.startWorker();
        native.startWorker();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return page.getByText('1 of 1 install slots in use', { exact: true }).count();
        }, { timeout: 8_000 }).toBe(1);
        // Give the second worker time to claim a peer while the first SSH run remains open.
        for (let check = 0; check < 3; check++) {
            await new Promise(resolve => setTimeout(resolve, 750));
            await reloadDashboard(page);
            await expect(page.getByText('1 of 1 install slots in use', { exact: true })).toBeVisible();
            await expect(page.getByText('1 of 2 hosts waiting to start', { exact: true })).toBeVisible();
        }
        if (cancel) {
            await page.getByRole('button', { name: 'Cancel queued changes' }).click();
            await page.getByRole('button', { name: 'Confirm cancellation' }).click();
            await expect(page.getByText('Cancelled before installation', { exact: true })).toBeVisible();
            await expect(page.getByText('1 of 1 install slots in use', { exact: true })).toBeVisible();
            await expect(page.getByRole('button', { name: 'Resume DNF batch' })).toHaveCount(0);
        }
        await ssh.releaseRpmInstall();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return page.getByText('DNF reported installation. Verify the installed version.', { exact: true }).count();
        }, { timeout: 20_000 }).toBe(cancel ? 1 : 2);
        if (cancel) {
            const auditUrl = await page.getByRole('link', { name: 'Batch audit' }).getAttribute('href');
            const csv = await (await page.request.get(native.origin + auditUrl + '&format=csv')).text();
            expect(csv.match(/DNF execution started/g)).toHaveLength(1);
            expect(csv).toContain('"browser-admin","DNF fleet batch cancelled"');
            const peer = page.locator('.asset-row').filter({ hasText: 'Cancelled before installation' });
            await peer.getByRole('link', { name: 'Open Linux host' }).click();
            await expect(page.getByRole('button', { name: 'Approve single-package DNF update' })).toBeVisible();
        }
    });
}

test('collect Linux packages and Docker inventory through managed SSH', async ({ native, page }, testInfo) => {
    test.setTimeout(150_000);
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only',
    }, 'ssh');
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Start with infrastructure', exact: true }).click();
    await page.getByRole('link', { name: 'Linux host over SSH', exact: true }).click();
    const assigned = native.startWorker();
    const picker = page.getByLabel('Linux inventory worker');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
            .then(() => picker.locator('option').count(), () => 0);
    }, { timeout: 15_000 }).toBe(2);
    const workerId = await picker.locator('option').nth(1).getAttribute('value');
    await picker.selectOption(workerId);
    await assigned.stop();
    await page.getByLabel('Name', { exact: true }).fill('SSH fixture scope');
    await page.getByLabel('SSH destination').fill('fixture@vm.example.test');
    await page.getByLabel('SSH port', { exact: true }).fill('2222');
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    await page.getByText('Package scans, health checks and delivery', { exact: true }).click();
    await page.getByLabel(/^Docker inventory/).selectOption('1');
    await page.getByLabel(/^Package scan interval/).fill('120');
    await page.getByLabel('Release ZIP path').fill('/srv/app/current.zip');
    await page.getByRole('button', { name: 'Save and continue setup', exact: true }).click();
    await expect(page).toHaveURL(/\/settings\/getting-started\?connection=[a-f0-9]{32}#getting-started-discovery\/[a-f0-9]{32}$/);
    const setup = page.getByRole('region', { name: 'Set up SSH fixture scope', exact: true });
    await expect(setup.getByText('The assigned worker has no recent heartbeat.')).toBeVisible();
    await page.goto(native.origin + '/settings/linux-hosts');
    const host = page.locator('.asset-row').filter({ hasText: 'SSH fixture scope' });
    await expect(host).toContainText('queued');
    const connectionEditor = await host.getByRole('link', { name: 'Edit', exact: true }).getAttribute('href');
    await page.goto(native.origin + connectionEditor);
    await expect(picker).toHaveValue(workerId);
    await picker.selectOption('');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    await expect(page.getByText('Wait for queued or running Linux host work before changing its worker.')).toBeVisible();
    await page.goto(native.origin + '/settings/linux-hosts');
    if (testInfo.project.name === 'postgres') {
        const directory = testInfo.outputPath('wrong-linux-inventory-worker');
        await mkdir(directory, { recursive: true });
        const wrong = native.startWorker({}, directory);
        const queue = await page.context().newPage();
        await expect.poll(async () => {
            await queue.goto(native.origin + '/app/queue#workers');
            return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
        }, { timeout: 15_000 }).toBe(1);
        await reloadDashboard(page);
        await expect(host).toContainText('queued');
        await wrong.stop();
        await queue.close();
    }
    for (const port of ['2223', '2222']) {
        await host.getByRole('link', { name: 'Edit', exact: true }).click();
        await expect(page.getByLabel(/^Docker inventory/)).toHaveValue('1');
        await page.getByLabel('SSH port', { exact: true }).fill(port);
        await page.getByRole('button', { name: 'Save host', exact: true }).click();
        await expect(host).toContainText('queued');
    }

    const limitedWorker = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' });
    const waitForResult = async message => {
        await expect.poll(async () => {
            await reloadDashboard(page);
            return await host.textContent();
        }, { timeout: 15_000 }).toContain(message);
    };
    await waitForResult('The SSH client could not be found.');
    await page.goto(native.origin + '/app/queue?inventory_q=SSH+fixture+scope#inventory-jobs');
    await expect(page.locator('#inventory-jobs')).toContainText('The SSH client could not be found.');
    await page.goBack();
    await limitedWorker.stop();
    const worker = native.startWorker();
    await ssh.rejectHostKey();
    await host.getByRole('button', { name: 'Retry inventory collection', exact: true }).click();
    await waitForResult('SSH could not verify the pinned host key.');
    await page.goto(native.origin + '/app/queue?inventory_q=SSH+fixture+scope#inventory-jobs');
    const inventoryJobs = page.locator('#inventory-jobs');
    await expect(inventoryJobs).toContainText('SSH could not verify the pinned host key.');
    await expect(inventoryJobs).not.toContainText('Fixture private stderr marker');
    await inventoryJobs.getByRole('link', { name: 'View inventory audit for SSH fixture scope' }).click();
    const auditUrl = page.url();
    const failed = page.getByRole('listitem').filter({ hasText: 'SSH could not verify the pinned host key.' });
    await expect(failed).toContainText('worker');
    const failedJob = (await failed.textContent()).match(/Job (\d+)/)[1];
    const queuedInventory = page.getByRole('listitem').filter({ hasText: 'Queued' }).filter({ hasText: new RegExp('Job ' + failedJob + '(?!\\d)') });
    await expect(queuedInventory).toContainText('browser-admin');
    await page.goBack();
    await page.goBack();
    await host.getByRole('link', { name: 'View inventory history', exact: true }).click();
    await expect(page).toHaveURL(auditUrl);
    await expect(failed).toContainText('worker');
    await failed.getByRole('link', { name: 'SSH fixture scope · View Linux host' }).click();
    await expect(page).toHaveURL(/\/settings\/linux-hosts#linux-host-[a-f0-9]{32}$/);
    await expect(host).toBeInViewport();
    await expect(host).toBeFocused();
    await ssh.acceptHostKey();
    await host.getByRole('button', { name: 'Retry inventory collection', exact: true }).click();
    await waitForResult('Linux package inventory collected.');
    const auditReport = await page.request.get(auditUrl + '&format=csv');
    const history = await auditReport.text();
    expect(history).toContain('"worker","Linux inventory collection"');
    expect(history).toContain('SSH could not verify the pinned host key.');
    expect(history).toContain('"Completed"');
    expect(history.match(/Superseded by changed or removed host settings/g)).toHaveLength(2);
    const placementAudit = await page.request.get(native.origin + '/settings/audit?format=csv&kind=linux_inventory_worker');
    expect(placementAudit.ok()).toBe(true);
    const placementCsv = await placementAudit.text();
    expect(placementCsv).toContain('Linux inventory worker changed');
    expect(placementCsv).toContain(workerId);
    expect(placementCsv).not.toContain('fixture:ssh');
    expect(history).not.toContain('Fixture private stderr marker');
    await expect(host).toContainText('SHA-256 ' + 'd'.repeat(64));
    await expect(host).toContainText('Scheduled every 120 minutes · Next due');
    await host.getByRole('link', { name: 'View package scan schedule for SSH fixture scope' }).click();
    const selectedSchedule = page.locator('#scheduled-scans tr[aria-current="location"]');
    await expect(selectedSchedule).toContainText('SSH fixture scope');
    await selectedSchedule.getByRole('link', { name: 'SSH fixture scope', exact: true }).click();
    await expect(page).toHaveURL(/\/settings\/linux-hosts\?.*#linux-host-editor$/);
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('SSH fixture scope');
    const inventory = await host.getByRole('link', { name: 'View inventory', exact: true }).getAttribute('href');
    await ssh.rejectHostKey();
    await host.getByRole('button', { name: 'Scan package vulnerabilities', exact: true }).click();
    await waitForResult('SSH could not verify the pinned host key.');
    await expect(host.getByRole('link', { name: 'View package scan history' })).toBeVisible();
    await expect(host.getByRole('link', { name: 'Review last successful scan' })).toHaveCount(0);
    const hostSettingsUrl = page.url();
    const scanQueueUrl = '/app/queue?inventory_q=SSH+fixture+scope&scan_target=connection&scan_q=SSH+fixture+scope';
    await page.goto(native.origin + scanQueueUrl + '#inventory-jobs');
    const failedLinuxScans = '/settings/linux-hosts?host_scan_failed=1#saved-linux-hosts';
    for (const section of ['#inventory-jobs', '#scheduled-scans']) {
        await page.locator(section).getByRole('link', { name: 'Review failed Linux package scans' }).click();
        await expect(page).toHaveURL(native.origin + failedLinuxScans);
        await expect(page.getByRole('checkbox', { name: 'Failed package scan', exact: true })).toBeChecked();
        await expect(host.getByRole('button', { name: 'Retry package scan', exact: true })).toBeEnabled();
        await page.goBack();
    }
    await page.goto(hostSettingsUrl);
    await ssh.acceptHostKey();
    await host.getByRole('button', { name: 'Retry package scan', exact: true }).click();
    await waitForResult('0 findings from the Linux package scan.');
    await ssh.rejectHostKey();
    await host.getByRole('button', { name: 'Collect inventory', exact: true }).click();
    await waitForResult('Inventory · failed SSH could not verify the pinned host key.');
    await ssh.acceptHostKey();
    await host.getByRole('button', { name: 'Collect Docker inventory', exact: true }).click();
    await waitForResult('1 Docker container inventoried.');
    await expect(host.getByText(/^Last inventory collection failed/)).toContainText('SSH could not verify the pinned host key.');
    await expect(host.getByRole('button', { name: 'Retry inventory collection' })).toBeEnabled();
    const failedInventoryOnly = page.getByRole('checkbox', { name: 'Failed inventory collection' });
    await failedInventoryOnly.check();
    await reloadDashboard(page);
    await expect(failedInventoryOnly).toBeChecked();
    await expect(host).toBeVisible();
    await failedInventoryOnly.uncheck();
    await expect(host.getByText(/^Last package scan/)).toContainText('0 findings from the Linux package scan.');
    await expect(host).toContainText('SHA-256 ' + 'd'.repeat(64));
    const dockerInventory = await host.getByRole('link', { name: 'View Docker inventory', exact: true }).getAttribute('href');
    await page.goto(native.origin + '/app/queue?inventory_q=SSH+fixture+scope#inventory-jobs');
    const job = page.locator('#inventory-jobs').getByRole('row').filter({ hasText: 'SSH fixture scope' });
    await expect(job).toContainText('1 Docker container inventoried.');
    await page.goto(native.origin + inventory);
    await expect(page.getByRole('heading', { name: 'fixture@vm.example.test', exact: true })).toBeVisible();
    const sbom = await page.getByRole('link', { name: 'Download SBOM' }).getAttribute('href');
    const report = await page.request.get(native.origin + sbom);
    expect(report.ok()).toBe(true);
    expect((await report.json()).components).toContainEqual({ name: 'bash', version: '5.2', purl: 'pkg:deb/debian/bash@5.2' });
    const checkout = await native.createRepository({ 'host.tf.json': '{"resource":{"terraform_data":{"host":{}}}}' }, 'linux-infra');
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Linux infrastructure');
    await page.getByLabel('Absolute checkout path').fill(checkout);
    await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const repository = page.locator('.asset-row').filter({ hasText: 'Linux infrastructure' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return repository.getByRole('link', { name: 'View asset' }).count();
    }).toBe(1);
    const repositoryAsset = await repository.getByRole('link', { name: 'View asset' }).getAttribute('href');
    await repository.getByRole('button', { name: 'Scan now' }).click();
    await page.goto(native.origin + repositoryAsset);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByText('Terraform terraform_data · host', { exact: true }).count();
    }).toBe(1);
    await page.goto(native.origin + inventory);
    await page.getByRole('link', { name: 'Link a repository' }).click();
    await expect(page.getByRole('combobox', { name: 'Relationship', exact: true })).toHaveValue('provisioning');
    await page.getByRole('button', { name: 'Choose repository', exact: true }).click();
    await page.getByRole('button', { name: /^linux-infra repository/ }).click();
    const filePicker = page.getByRole('group', { name: 'Terraform source file' });
    await filePicker.getByRole('button', { name: 'Choose terraform source file', exact: true }).click();
    await filePicker.getByRole('button', { name: 'host.tf.json', exact: true }).click();
    await page.getByRole('button', { name: 'Link repository', exact: true }).click();
    const related = page.getByRole('region', { name: 'Related assets' });
    await expect(related).toContainText('Provisioned from');
    await related.getByRole('link', { name: /linux-infra.*host.tf.json/ }).click();
    await expect(page.getByLabel('Source file', { exact: true })).toHaveValue('host.tf.json');
    const exactFileUrl = page.url();
    await page.getByRole('link', { name: 'Link a Linux host to this source file' }).click();
    await expect(filePicker.getByText('host.tf.json', { exact: true })).toBeVisible();
    await expect(page.locator('input[name=provisioning_revision]')).toHaveValue(/^[a-f0-9]{40}$/);
    await expect(page.getByRole('button', { name: 'Link repository', exact: true })).toBeDisabled();
    const provisioningHostPicker = page.getByRole('group', { name: 'Affected asset' });
    await provisioningHostPicker.getByRole('button', { name: /^Choose / }).click();
    await provisioningHostPicker.getByRole('button', { name: /^fixture@vm.example.test / }).click();
    await expect(filePicker.getByText('host.tf.json', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Link repository', exact: true }).click();
    await expect(page.getByRole('region', { name: 'Related assets' })).toContainText('Provisioned from');
    await page.goto(exactFileUrl);
    const linkedHosts = page.getByRole('region', { name: 'Linux hosts linked to this source file' });
    const linkedHost = linkedHosts.getByRole('link');
    await expect(linkedHost).toHaveCount(1);
    expect(new URL(await linkedHost.getAttribute('href'), native.origin).pathname).toBe(inventory);
    await linkedHost.click();
    await expect(page).toHaveURL(new RegExp(inventory + '\\?'));
    await page.goto(native.origin + repositoryAsset);
    await expect(page.getByRole('region', { name: 'Related assets' })).toContainText('Provisioned host');
    await native.commitRepositoryFile(checkout, 'host.tf.json', '{');
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await expect.poll(async () => {
        await page.goto(native.origin + inventory);
        return related.getByText('Terraform file skipped by the latest scan').count();
    }).toBe(1);
    await expect(related.getByText('Terraform file missing from the latest scan')).toHaveCount(0);
    await page.goto(exactFileUrl);
    await expect(linkedHosts).toHaveCount(0);
    await page.goto(native.origin + inventory);
    await expect(related.getByRole('link', { name: 'Review provisioning file', exact: true })).toBeVisible();
    await native.commitRepositoryFile(checkout, 'host.tf.json', '{"resource":{"terraform_data":{"host":{}}}}');
    const renamedRevision = await native.renameRepositoryFile(checkout, 'host.tf.json', 'renamed.tf.json');
    await page.goto(native.origin + repositoryAsset);
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await expect.poll(async () => {
        await page.goto(native.origin + inventory);
        return related.getByText('Terraform file missing from the latest scan').count();
    }).toBe(1);
    await related.getByRole('link', { name: 'Review provisioning file', exact: true }).click();
    await expect(filePicker.getByText('host.tf.json', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Link repository', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('The infrastructure scan changed.');
    await expect(filePicker.getByText('host.tf.json', { exact: true })).toBeVisible();
    await filePicker.getByRole('button', { name: 'Change terraform source file', exact: true }).click();
    await filePicker.getByRole('button', { name: 'renamed.tf.json', exact: true }).click();
    await page.getByRole('button', { name: 'Link repository', exact: true }).click();
    await expect(related.getByText('Terraform file missing from the latest scan')).toHaveCount(0);
    await expect(related).toContainText('renamed.tf.json');
    await expect(related).toContainText('Revision when linked ' + renamedRevision);
    await page.goto(native.origin + '/settings/connections#repository-links');
    await expect(page.getByRole('region', { name: 'Recent repository link changes' })).toContainText('browser-admin added provisioning configuration');
    const mapping = new URLSearchParams({
        link_asset: inventory.split('/').pop(),
        link_repository: repositoryAsset.split('/').pop(),
        relationship: 'provisioning',
    });
    await page.goto(native.origin + '/settings/connections?' + mapping + '#repository-links');
    await expect(filePicker.getByText('renamed.tf.json', { exact: true })).toBeVisible();
    const auditLink = await page.getByRole('link', { name: 'View link audit for affected asset' }).getAttribute('href');
    await page.getByRole('button', { name: 'Remove manual link', exact: true }).click();
    await page.goto(native.origin + auditLink);
    await expect(page.getByRole('strong').filter({ hasText: 'Repository link added' })).toBeVisible();
    await expect(page.getByRole('strong').filter({ hasText: 'Repository link removed' })).toBeVisible();
    await expect(page.getByRole('strong').filter({ hasText: 'Provisioning file changed' })).toBeVisible();
    await expect(page.locator('a[href="' + repositoryAsset + '#related-assets"]')).toHaveCount(3);
    const exportUrl = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    const auditExport = await page.request.get(native.origin + exportUrl);
    const auditCsv = await auditExport.text();
    const removal = auditCsv.split('\n').find(line => line.includes('Repository link removed'));
    expect(removal).toContain('renamed.tf.json · ' + renamedRevision);
    expect(auditCsv).toContain('host.tf.json');
    expect(auditCsv).toContain('renamed.tf.json · ' + renamedRevision);
    await page.goto(native.origin + repositoryAsset + '?infra_path=renamed.tf.json&infra_exact=1#infrastructure-declarations');
    await page.getByRole('link', { name: 'View provisioning file audit' }).click();
    await expect(page.getByLabel('Provisioning file', { exact: true })).toHaveValue('renamed.tf.json');
    await expect(page.getByRole('strong').filter({ hasText: 'Provisioning file changed' })).toBeVisible();
    await expect(page.getByRole('strong').filter({ hasText: 'Repository link removed' })).toBeVisible();
    await expect(page.getByRole('strong').filter({ hasText: 'Repository link added' })).toHaveCount(0);
    const fileExport = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    expect(new URL(fileExport, native.origin).searchParams.get('provisioning_file')).toBe('renamed.tf.json');
    const fileCsv = await (await page.request.get(native.origin + fileExport)).text();
    expect(fileCsv).toContain('renamed.tf.json · ' + renamedRevision);
    expect(fileCsv).not.toContain('Repository link added');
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

    await page.goto(native.origin + '/app/clusters');
    await page.getByLabel('Name', { exact: true }).fill('Cluster on SSH fixture');
    await page.getByLabel('Kubeconfig context').fill('fixture');
    const hostPicker = page.getByRole('group', { name: 'Hosting Linux server' });
    await hostPicker.getByRole('button', { name: 'Choose hosting Linux server' }).click();
    await hostPicker.getByRole('button', { name: /^fixture@vm.example.test linux/ }).click();
    await page.getByRole('button', { name: 'Save connection', exact: true }).click();
    await page.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(hostPicker.getByText('fixture@vm.example.test', { exact: true })).toBeVisible();
    await ssh.reportAlpine();
    await page.goto(native.origin + '/settings/linux-hosts');
    await failedInventoryOnly.check();
    await host.getByRole('button', { name: 'Retry inventory collection', exact: true }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('host_inventory_failed') === '1');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return host.count();
    }, { timeout: 15_000 }).toBe(0);
    await failedInventoryOnly.uncheck();
    await waitForResult('Alpine Linux · APK');
    await expect(host.getByText(/^Last inventory collection failed/)).toHaveCount(0);
    const manager = page.getByRole('combobox', { name: 'Package manager', exact: true });
    await manager.selectOption('DNF');
    await expect(host).toHaveCount(0);
    await manager.selectOption('APK');
    await expect(host).toContainText('Alpine Linux · APK');
    await reloadDashboard(page);
    await expect(manager).toHaveValue('APK');
    await host.getByRole('button', { name: 'Scan package vulnerabilities', exact: true }).click();
    await waitForResult('1 findings from the Linux package scan.');
    await expect(manager).toHaveValue('APK');
    await host.getByRole('link', { name: 'View inventory', exact: true }).click();
    const alpineSbom = await page.getByRole('link', { name: 'Download SBOM' }).getAttribute('href');
    const alpineReport = await page.request.get(native.origin + alpineSbom);
    expect((await alpineReport.json()).components).toContainEqual({
        name: 'busybox', version: '1.37.0', purl: 'pkg:apk/alpine/busybox@1.37.0',
    });
    await page.getByRole('link', { name: 'Scan schedule', exact: true }).click();
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('SSH fixture scope');
    await expect(page.getByLabel(/^Package scan interval/)).toHaveValue('120');
    const scheduleAudit = await page.getByRole('link', { name: 'View scan schedule history' }).getAttribute('href');
    await ssh.omitScannedPackages();
    const scanButton = host.getByRole('button', { name: 'Scan package vulnerabilities', exact: true });
    await scanButton.click();
    await waitForResult('Trivy returned no analyzed packages for the expected Linux distribution.');
    await manager.selectOption('APK');
    const failedPackageScanOnly = page.getByRole('checkbox', { name: 'Failed package scan', exact: true });
    await failedPackageScanOnly.check();
    await reloadDashboard(page);
    await expect(failedPackageScanOnly).toBeChecked();
    await expect(host).toBeVisible();
    const failedPackageScans = page.url();
    await expect(host.getByText(/^Last successful package scan/).locator('time')).toBeVisible();
    await host.getByRole('link', { name: 'Review last successful scan' }).click();
    await expect(page).toHaveURL(native.origin + inventory + '#asset-vulnerabilities');
    const scanFailure = page.getByRole('complementary', { name: 'Scan failure' });
    await expect(scanFailure).toContainText('Trivy returned no analyzed packages for the expected Linux distribution.');
    await expect(scanFailure).toContainText('Last successful scan');
    await expect(page.getByRole('link', { name: 'Download SBOM' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'APK-FIXTURE-1', exact: true })).toBeVisible();
    await ssh.restoreScannedPackages();
    await scanFailure.getByRole('button', { name: 'Retry package scan', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Package scan requested' })).toBeVisible();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return scanFailure.count();
    }).toBe(0);
    await page.getByRole('link', { name: 'View scan audit history', exact: true }).click();
    const scanEvents = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan' });
    const failedScans = scanEvents.filter({ hasText: /Failed.*worker/s });
    await expect(failedScans).toHaveCount(2);
    await expect(failedScans.filter({ hasText: 'SSH could not verify the pinned host key.' })).toHaveCount(1);
    await expect(failedScans.filter({ hasText: 'Trivy returned no analyzed packages' })).toHaveCount(1);
    const scanCsv = await page.request.get(page.url() + '&format=csv');
    expect(await scanCsv.text()).toContain('SSH could not verify the pinned host key.');
    const queued = await scanEvents.filter({ hasText: /Queued.*browser-admin/s }).allTextContents();
    const completed = await scanEvents.filter({ hasText: /Completed.*worker/s }).allTextContents();
    expect(queued.length).toBeGreaterThan(0);
    const jobNumber = event => Number(/Job (\d+)/.exec(event)?.[1]);
    expect(completed.map(jobNumber)).toContain(Math.max(...queued.map(jobNumber)));
    await page.goto(failedPackageScans);
    await expect(failedPackageScanOnly).toBeChecked();
    await expect(manager).toHaveValue('APK');
    await expect(host).toHaveCount(0);
    await expect(page.getByText('No Linux hosts match these filters.')).toBeVisible();
    await page.goto(native.origin + '/settings/connections?' + mapping + '#repository-links');
    await filePicker.getByRole('button', { name: 'Choose terraform source file', exact: true }).click();
    await filePicker.getByRole('button', { name: 'renamed.tf.json', exact: true }).click();
    await page.getByRole('button', { name: 'Link repository', exact: true }).click();
    await page.getByRole('link', { name: 'APK-FIXTURE-1', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'APK-FIXTURE-1', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Review package update', exact: true })).toHaveCount(0);
    const provenance = page.getByRole('region', { name: 'Related source' });
    await expect(provenance).toContainText('Provisioning repository');
    await expect(provenance).toContainText('Operator association');
    await expect(provenance).toContainText('renamed.tf.json');
    await provenance.getByRole('link', { name: 'linux-infra', exact: true }).click();
    await expect(page.getByLabel('Source file', { exact: true })).toHaveValue('renamed.tf.json');
    await page.goto(native.origin + '/settings/linux-hosts?edit=' + scheduleAudit.split('target=')[1]);
    await page.getByLabel(/^Package scan interval/).fill('1');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    await expect(host).toContainText('Scheduled every 1 minute');
    await host.getByRole('link', { name: 'View package scan history', exact: true }).click();
    await expect(page.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Completed.*worker/s }).first()).toBeVisible();
    const scheduledEvents = page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return scheduledEvents.filter({ hasText: /Completed.*worker/s }).count();
    }, { timeout: 80_000, intervals: [1_000] }).toBe(1);
    const scheduledJob = jobNumber(await scheduledEvents.filter({ hasText: /Queued.*scheduler/s }).textContent());
    expect(jobNumber(await scheduledEvents.filter({ hasText: /Completed.*worker/s }).textContent())).toBe(scheduledJob);
    await ssh.reportRpm('rocky');
    await ssh.omitRpmPython();
    await page.goto(native.origin + '/settings/linux-hosts');
    await host.getByRole('button', { name: 'Collect inventory', exact: true }).click();
    await waitForResult('RPM scans require Python 3 with sqlite3 on the host.');
    await expect(scanButton).toBeDisabled();
    await ssh.restoreRpmPython();
    for (const [distribution, label] of [['rocky', 'Rocky Linux'], ['almalinux', 'AlmaLinux'], ['rhel', 'Red Hat Enterprise Linux']]) {
        await ssh.reportRpm(distribution);
        await page.goto(native.origin + '/settings/linux-hosts');
        await host.getByRole('button', { name: 'Collect inventory', exact: true }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return (await host.textContent()).includes(label + ' · DNF') && await scanButton.isEnabled();
        }).toBe(true);
        await scanButton.click();
        await waitForResult('Package scan · complete 0 findings from the Linux package scan.');
        await host.getByRole('link', { name: 'View inventory', exact: true }).click();
        const rpmSbom = await page.getByRole('link', { name: 'Download SBOM' }).getAttribute('href');
        expect((await (await page.request.get(native.origin + rpmSbom)).json()).components)
            .toContainEqual({ name: 'bash', version: '5.1.8-9.el9', purl: 'pkg:rpm/' + distribution + '/bash@5.1.8-9.el9' });
    }
    await worker.stop();
    await page.goto(native.origin + '/settings/linux-hosts');
    await scanButton.click();
    await expect(host).toContainText('queued');
    await host.getByRole('button', { name: 'Remove', exact: true }).click();
    await expect(host).toHaveCount(0);
    native.startWorker();
    await page.goto(native.origin + '/settings/audit?kind=on_demand_asset_scan&target=' + mapping.get('link_asset'));
    await expect.poll(async () => {
        await reloadDashboard(page);
        return scanEvents.filter({ hasText: /Superseded.*worker/s }).count();
    }, { timeout: 15_000 }).toBe(1);
    await page.goto(native.origin + scheduleAudit);
    const scheduleChanges = page.getByRole('listitem').filter({ hasText: 'Linux package scan schedule changed' });
    await expect(scheduleChanges).toHaveCount(3);
    await expect(scheduleChanges.filter({ hasText: 'Manual → Every 120 minutes' })).toContainText('browser-admin');
    await expect(scheduleChanges.filter({ hasText: 'Every 120 minutes → Every minute' })).toContainText('browser-admin');
    await expect(scheduleChanges.filter({ hasText: 'Every minute → Host removed' })).toContainText('browser-admin');
});

test('approve an APT package update and recover independent SSH verification', async ({ native, page }, testInfo) => {
    test.setTimeout(150_000);
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only',
    }, 'ssh');
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/linux-hosts');
    const assigned = native.startWorker();
    const picker = page.getByLabel('Linux inventory worker');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return picker.locator('option').count();
    }, { timeout: 15_000 }).toBe(2);
    const workerId = await picker.locator('option').nth(1).getAttribute('value');
    await picker.selectOption(workerId);
    await page.getByLabel('Name', { exact: true }).fill('Package update fixture');
    await page.getByLabel('SSH destination').fill('fixture@vm.example.test');
    await page.getByLabel('SSH port', { exact: true }).fill('2222');
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    await page.getByLabel('Enable approved APT package updates').check();
    await page.getByLabel('Systemd service to check').fill('nginx.service');
    await page.getByLabel('HTTP health URL').fill('http://127.0.0.1:8080/health');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    const host = page.locator('.asset-row').filter({ hasText: 'Package update fixture' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return host.textContent();
    }, { timeout: 15_000 }).toContain('Linux package inventory collected.');
    await host.getByRole('link', { name: 'View inventory', exact: true }).click();
    const updates = page.locator('#package-updates');
    await assigned.stop();
    await updates.getByLabel('Installed package').fill('bash');
    await updates.getByRole('button', { name: 'Prepare update' }).click();
    await expect(updates.getByRole('link', { name: 'Assigned package worker' }))
        .toHaveAttribute('href', '/app/queue?worker_installation=' + workerId + '#workers');
    if (testInfo.project.name === 'postgres') {
        const directory = testInfo.outputPath('wrong-apt-worker');
        await mkdir(directory, { recursive: true });
        const wrong = native.startWorker({}, directory);
        await expect.poll(async () => {
            const response = await page.request.get(native.origin + '/api/queue');
            return (await response.json()).workers.some(entry => entry.pid === wrong.pid);
        }, { timeout: 15_000 }).toBe(true);
        await reloadDashboard(page);
        await expect(updates.getByLabel('Confirm target version')).toHaveCount(0);
        await wrong.stop();
    }
    const version = updates.getByLabel('Confirm target version');
    const packageStatus = native.origin + '/api' + new URL(page.url()).pathname + '/package-update';
    await page.context().setOffline(true);
    native.startWorker();
    await expect.poll(async () => {
        const response = await page.request.get(packageStatus);
        return (await response.json()).job?.status;
    }, { timeout: 15_000 }).toBe('awaiting_approval');
    await expect(version).toHaveCount(0);
    await page.context().setOffline(false);
    await expect(version).toBeVisible({ timeout: 4000 });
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
    await expect(updates).toContainText('Host reports a reboot is required');
    await updates.getByRole('button', { name: 'Scan host vulnerabilities' }).click();
    await expect(updates.getByText('Host vulnerability scan complete', { exact: true })).toBeVisible({ timeout: 15000 });
    await updates.getByRole('link', { name: 'Update history' }).click();
    await page.getByRole('link', { name: 'bash', exact: true }).click();
    const events = page.locator('#recorded-package-events');
    await expect(events).toContainText('Approved and queued');
    await expect(events).toContainText('A fresh SSH check confirmed the approved package version.');
    await expect(events).toContainText('Host reports a reboot is required');
    await expect(events).toContainText('browser-admin');
    await expect(events).toContainText('worker');
    const attemptPage = new URL(page.url());
    const attempt = attemptPage.searchParams.get('attempt');
    await page.goto(native.origin + '/settings/audit?kind=vm_package_update&target=bash');
    const verified = page.getByRole('listitem').filter({ hasText: 'Installed version verified' });
    await expect(verified).toContainText('worker');
    await expect(verified.getByRole('link', { name: 'bash', exact: true })).toHaveAttribute('href',
        attemptPage.pathname + '?attempt=' + attempt + '#recorded-package-events');
    await expect(page.getByRole('listitem').filter({ hasText: 'Approved and queued' })).toContainText('browser-admin');
    const csv = await page.request.get(native.origin + '/settings/audit?kind=vm_package_update&target=bash&format=csv');
    expect(await csv.text()).toContain('"worker","VM package update","' + attempt + '","Installed version verified · Worker installation ' + workerId + '"');
    await withAuditReviewer(page, native, { kind: 'vm_package_update', target: attempt }, async (reviewer, exportCsv) => {
        await expect(reviewer.getByRole('listitem').filter({ hasText: 'APT update approved' })).toContainText('Package bash · Previous version 5.2 · Approved version 5.3');
        await expect(reviewer.getByRole('listitem').filter({ hasText: 'Linux package verification · Verified' })).toContainText('Target version 5.3 · Observed version 5.3');
        expect(exportCsv).toContain('"worker","Linux package verification","' + attempt + '","Verified · Package bash');
        expect(exportCsv).toContain('Target version 5.3 · Observed version 5.3');
        expect(exportCsv).toContain('Worker installation ' + workerId);
        expect(exportCsv).not.toContain('fixture@vm.example.test');
    });
    await ssh.reportReboot();
    await ssh.reportService('failed');
    await ssh.reportHealth(503);
    await page.goto(native.origin + '/settings/linux-hosts');
    await host.getByRole('button', { name: 'Collect inventory', exact: true }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return host.textContent();
    }, { timeout: 15_000 }).toContain('Linux package inventory collected.');
    await host.getByRole('link', { name: 'View inventory', exact: true }).click();
    await expect(updates).toContainText('Reboot observed in host inventory');
    await expect(updates).toContainText('The configured systemd service must be active');
    await expect(updates.getByRole('button', { name: 'Prepare update' })).toHaveCount(0);
    const assetPath = new URL(page.url()).pathname;
    const snapshot = await (await page.request.get(native.origin + '/api' + assetPath + '/package-update')).json();
    const held = await page.request.post(native.origin + snapshot.action, {
        headers: { Accept: 'application/json' },
        form: { _token: snapshot.csrf, action: 'plan', package: 'bash' },
    });
    expect(held.status()).toBe(422);
    expect(await held.text()).toContain('The configured systemd service must be active');
    await page.goto(native.origin + '/settings/linux-hosts?host_updates=held');
    await expect(page.getByLabel('Package update readiness')).toHaveValue('held');
    await expect(host).toContainText('On health hold');
    await expect(host).toContainText('The configured systemd service must be active');
    await page.getByLabel('Package update readiness').selectOption('ready');
    await expect(host).toHaveCount(0);
    await page.getByLabel('Package update readiness').selectOption('held');
    await page.getByRole('button', { name: 'Refresh health for 1 host', exact: true }).click();
    await expect(page.getByLabel('Package update readiness')).toHaveValue('held');
    const refreshAudit = await page.request.get(native.origin + '/settings/audit?kind=linux_health_refresh&format=csv');
    const refreshCsv = await refreshAudit.text();
    expect(refreshCsv).toContain('"browser-admin","Linux health refresh"');
    expect(refreshCsv).toContain('Queued inventory for 1 host');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return host.textContent();
    }, { timeout: 15_000 }).toContain('The configured systemd service must be active');

    await host.getByRole('link', { name: 'View package updates', exact: true }).click();

    await ssh.reportService('active');
    await ssh.reportHealth(200);
    await updates.getByRole('button', { name: 'Collect inventory and check health' }).click();
    await expect(updates.getByRole('button', { name: 'Prepare update' })).toBeVisible({ timeout: 15_000 });
    await page.goto(native.origin + '/settings/linux-hosts');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return host.textContent();
    }, { timeout: 15_000 }).toContain('Linux package inventory collected.');
    await expect(host).toContainText('Ready to plan');
    await expect(host).toContainText('nginx.service · active');
    await expect(host).toContainText('http://127.0.0.1:8080/health · HTTP 200');
    await page.goto(attemptPage.href);
    const reboot = events.getByRole('row').filter({ hasText: 'Reboot observed in host inventory' });
    await expect(reboot).toHaveCount(1);
    await expect(reboot).toContainText('worker');
    await expect(reboot).toContainText('nginx.service · failed');
    await expect(reboot).toContainText('http://127.0.0.1:8080/health · HTTP 503');
    const recovered = events.getByRole('row').filter({ hasText: 'Health checks passed after reboot' });
    await expect(recovered).toHaveCount(1);
    await expect(recovered).toContainText('nginx.service · active');
    await expect(recovered).toContainText('http://127.0.0.1:8080/health · HTTP 200');
    await expect(events).toContainText('Host reports a reboot is required');
    const rebootAudit = await page.request.get(native.origin + '/settings/audit?kind=vm_package_update&target=bash&format=csv');
    const rebootCsv = await rebootAudit.text();
    expect(rebootCsv).toContain('"worker","VM package update","' + attempt + '","Reboot observed in host inventory · nginx.service failed · http://127.0.0.1:8080/health HTTP 503"');
    expect(rebootCsv).toContain('"worker","VM package update","' + attempt + '","Health checks passed after reboot · nginx.service active · http://127.0.0.1:8080/health HTTP 200"');
    await page.goto(native.origin + '/settings/linux-hosts?host_updates=ready');
    await host.getByLabel('Select Package update fixture').check();
    await page.getByLabel('Installed APT package for selected hosts').fill('bash');
    await page.getByRole('button', { name: 'Prepare update for 1 host', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Package batch', exact: true })).toBeVisible();
    await host.getByRole('link', { name: 'Open package updates', exact: true }).click();
    await expect(updates.getByText('Health checks cleared before planning')).toBeVisible();
    await expect(updates).toContainText('http://127.0.0.1:8080/health · HTTP 200');
    await updates.getByRole('link', { name: 'Update history' }).click();
    await page.getByRole('link', { name: 'bash', exact: true }).first().click();
    await expect(page.getByRole('region', { name: 'Recorded package update' })).toContainText('Health checks cleared before planning');
    await expect(page.getByRole('link', { name: 'Previous attempt' })).toHaveAttribute('href',
        attemptPage.pathname + '?attempt=' + attempt + '#recorded-package-events');
    await expect(page.getByRole('link', { name: 'View package batch', exact: true })).toHaveAttribute('href', /\?batch=[a-f0-9]{32}$/);
    const batchLink = page.getByRole('link', { name: 'View batch preparation audit' });
    const batchUrl = await batchLink.getAttribute('href');
    const batchAudit = await page.request.get(native.origin + batchUrl + '&format=csv');
    const batchCsv = await batchAudit.text();
    expect(batchCsv).toContain('"browser-admin","Linux package batch preparation"');
    expect(batchCsv).toContain('Queued APT simulations for 1 host');
    const clearanceAudit = await page.request.get(native.origin + '/settings/audit?kind=vm_package_update&target=bash&format=csv');
    expect(await clearanceAudit.text()).toContain('Plan queued after health checks passed · nginx.service active · http://127.0.0.1:8080/health HTTP 200');
    await page.goto(native.origin + assetPath);
    await expect(updates.getByLabel('Confirm target version')).toBeVisible({ timeout: 15_000 });
    await ssh.reportHealth(503);
    await updates.getByRole('button', { name: 'Collect inventory and check health' }).click();
    await expect(updates).toContainText('The configured HTTP health endpoint must return 2xx', { timeout: 15_000 });
    const plannedAgain = await (await page.request.get(native.origin + '/api' + assetPath + '/package-update')).json();
    const blockedApproval = await page.request.post(native.origin + plannedAgain.action, {
        headers: { Accept: 'application/json' },
        form: { _token: plannedAgain.csrf, action: 'approve', job: plannedAgain.job.id, reviewed: '1', version: '5.3' },
    });
    expect(blockedApproval.status()).toBe(422);
    expect(await blockedApproval.text()).toContain('The configured HTTP health endpoint must return 2xx');
    await updates.getByRole('button', { name: 'Cancel update' }).click();
    await expect(updates.getByRole('button', { name: 'Prepare update' })).toHaveCount(0);
    await ssh.reportHealth(200);
    await updates.getByRole('button', { name: 'Collect inventory and check health' }).click();
    await expect(updates.getByRole('button', { name: 'Prepare update' })).toBeVisible({ timeout: 15_000 });




});

test('hold a staged APT batch on canary verification and health', async ({ native, page }) => {
    test.setTimeout(90_000);
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only\n[peer.example.test]:2222 ssh-ed25519 fixture-only',
    }, 'ssh');
    await configureVault(page, native, vault);
    const settings = native.origin + '/settings/linux-hosts';
    const worker = native.startWorker();
    const windowTime = offset => new Date(Date.now() + offset * 60_000).toISOString().slice(0, 16);
    await saveMaintenanceSchedule(page, settings, 'APT recurring', windowTime(-5), windowTime(30), 2);
    for (const [name, target] of [['APT canary', 'vm.example.test'], ['APT peer', 'peer.example.test']]) {
        await page.goto(settings);
        await page.getByLabel('Name', { exact: true }).fill(name);
        await page.getByLabel('SSH destination').fill('fixture@' + target);
        await page.getByLabel('SSH port', { exact: true }).fill('2222');
        await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
        await page.getByLabel('Enable approved APT package updates').check();
        await page.getByLabel('HTTP health URL').fill('http://127.0.0.1:8080/health');
        await page.getByRole('button', { name: 'Save host', exact: true }).click();
    }
    const canary = page.locator('.asset-row').filter({ hasText: 'APT canary' });
    const peer = page.locator('.asset-row').filter({ hasText: 'APT peer' });
    await page.goto(settings + '?host_updates=ready');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await page.getByRole('checkbox', { name: /^Select APT/ }).count();
    }, { timeout: 15_000 }).toBe(2);
    await canary.getByRole('checkbox', { name: 'Select APT canary' }).check();
    await peer.getByRole('checkbox', { name: 'Select APT peer' }).check();
    await page.getByLabel('Canary host').selectOption({ label: 'APT canary' });
    await page.getByLabel('Hosts per wave').fill('1');
    await page.getByLabel('Saved maintenance schedule').selectOption({ label: 'APT recurring' });

    await page.getByLabel('Installed APT package for selected hosts').fill('bash');
    await page.getByRole('button', { name: 'Prepare update for 2 hosts' }).click();
    await expect(page.getByRole('heading', { name: 'Package batch', exact: true })).toBeVisible();
    await expect(page.getByText('0 of 1 install slots in use')).toBeVisible();
    await expect(page.getByText('First maintenance window', { exact: false })).toContainText('UTC');
    await expect(page.getByText('Current or next window', { exact: false })).toBeVisible();
    await expect(canary).toContainText('Wave 1 · Canary');
    await expect(peer).toContainText('Wave 2');
    const batchPage = page.url();
    await page.goto(settings + '?maintenance_schedules=1');
    await page.getByRole('button', { name: 'Archive APT recurring' }).click();
    await expect(page.getByText('Archived', { exact: true })).toBeVisible();
    await page.goto(batchPage);
    await expect(page.getByText('Schedule APT recurring · Revision 1', { exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Pause batch', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Resume batch', exact: true })).toBeVisible();
    await canary.getByRole('link', { name: 'Open package updates' }).click();
    const canaryPath = new URL(page.url()).pathname;
    const queuedPlan = await (await page.request.get(native.origin + '/api' + canaryPath + '/package-update')).json();
    await expect(page.locator('#package-updates')).toContainText('This package batch is paused.', { timeout: 15_000 });
    const pauseApproval = await page.request.post(native.origin + queuedPlan.action, {
        headers: { Accept: 'application/json' },
        form: { _token: queuedPlan.csrf, action: 'approve', job: queuedPlan.job.id, reviewed: '1', version: '5.3' },
    });
    expect(pauseApproval.status()).toBe(422);
    expect(await pauseApproval.text()).toContain('This package batch is paused.');
    await page.goto(batchPage);
    await page.getByRole('button', { name: 'Resume batch', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Pause batch', exact: true })).toBeVisible();
    const batchAuditUrl = await page.getByRole('link', { name: 'Batch audit' }).getAttribute('href');
    const controlCsv = await (await page.request.get(native.origin + batchAuditUrl + '&format=csv')).text();
    expect(controlCsv).toMatch(/"browser-admin","Linux package batch control","[a-f0-9]{32}","Paused"/);
    expect(controlCsv).toMatch(/"browser-admin","Linux package batch control","[a-f0-9]{32}","Resumed"/);
    expect(controlCsv).toContain('Maintenance window ' + windowTime(-5).slice(0, 10));
    expect(controlCsv).toContain('2 additional weekly windows');
    expect(controlCsv).toContain('Schedule APT recurring · Revision 1');

    await peer.getByRole('link', { name: 'Open package updates' }).click();
    const updates = page.locator('#package-updates');
    await expect(updates).toContainText('Wait for the canary’s package update to be verified.', { timeout: 15_000 });
    const peerPage = page.url();
    const peerPath = new URL(peerPage).pathname;
    const plan = await (await page.request.get(native.origin + '/api' + peerPath + '/package-update')).json();
    const denied = await page.request.post(native.origin + plan.action, {
        headers: { Accept: 'application/json' },
        form: { _token: plan.csrf, action: 'approve', job: plan.job.id, reviewed: '1', version: '5.3' },
    });
    expect(denied.status()).toBe(422);
    expect(await denied.text()).toContain('Wait for the earlier waves');
    await updates.getByRole('link', { name: 'View canary host' }).click();
    await updates.getByLabel('Confirm target version').fill('5.3');
    await updates.getByLabel(/I reviewed the package change/).check();
    await worker.stop();
    await updates.getByRole('button', { name: 'Approve and update' }).click();
    await expect(updates.getByRole('status').filter({ hasText: 'Update queued' })).toBeVisible();
    await page.goto(batchPage);
    await expect(page.getByText('1 of 1 install slots in use')).toBeVisible();
    await expect(peer).toContainText('Wait for the earlier waves');
    const limitDenied = await page.request.post(native.origin + plan.action, {
        headers: { Accept: 'application/json' },
        form: { _token: plan.csrf, action: 'approve', job: plan.job.id, reviewed: '1', version: '5.3' },
    });
    expect(limitDenied.status()).toBe(422);
    expect(await limitDenied.text()).toContain('Wait for the earlier waves');
    await canary.getByRole('link', { name: 'Open package updates' }).click();
    native.startWorker();

    await updates.getByRole('button', { name: 'Verify installed version' }).click({ timeout: 15_000 });
    await expect(updates).toContainText('A fresh SSH check confirmed the approved package version.', { timeout: 15_000 });
    const canaryPage = page.url();
    await page.goto(peerPage);
    await expect(updates).toContainText('Wait for the canary’s post-update inventory and health checks to pass.');
    await ssh.reportReboot();
    await ssh.reportHealth(503);
    await page.goto(canaryPage);
    await updates.getByRole('button', { name: 'Collect inventory and check health' }).click();
    await expect(updates).toContainText('The configured HTTP health endpoint must return 2xx', { timeout: 15_000 });
    await page.goto(peerPage);
    await expect(updates.getByRole('button', { name: 'Approve and update' })).toHaveCount(0);
    await updates.getByRole('link', { name: 'View package batch', exact: true }).click();
    await expect(peer).toContainText('Wait for the earlier waves');
    await expect(canary).toContainText('The configured HTTP health endpoint must return 2xx');

    await ssh.reportHealth(200);
    await page.goto(canaryPage);
    await updates.getByRole('button', { name: 'Collect inventory and check health' }).click();
    await expect(updates.getByRole('button', { name: 'Prepare update' })).toBeVisible({ timeout: 15_000 });
    await page.goto(peerPage);
    await expect(updates.getByRole('button', { name: 'Approve and update' })).toBeVisible();
    await updates.getByLabel('Confirm target version').fill('5.3');
    await updates.getByLabel(/I reviewed the package change/).check();
    await updates.getByRole('button', { name: 'Approve and update' }).click();
    await updates.getByRole('button', { name: 'Verify installed version' }).click({ timeout: 15_000 });
    await expect(updates).toContainText('A fresh SSH check confirmed the approved package version.', { timeout: 15_000 });
    await expect(updates).toContainText('Canary evidence at approval');
    await expect(updates).toContainText('Canary evidence before APT ran');
    const canaryLinks = updates.getByRole('link', { name: 'Canary attempt', exact: true });
    await expect(canaryLinks).toHaveCount(2);
    const canaryAttemptUrl = new URL(await canaryLinks.first().getAttribute('href'), native.origin);
    expect(canaryAttemptUrl.pathname).toBe(new URL(canaryPage).pathname + '/package-updates');
    await expect(canaryLinks.last()).toHaveAttribute('href', canaryAttemptUrl.pathname + canaryAttemptUrl.search + canaryAttemptUrl.hash);
    const peerAttempt = await (await page.request.get(native.origin + '/api' + peerPath + '/package-update')).json();
    expect(peerAttempt.job.execution_canary.health.status).toBe(200);
    expect(peerAttempt.job.execution_canary.attempt).toBe(canaryAttemptUrl.searchParams.get('attempt'));
    const audit = await page.request.get(native.origin + '/settings/audit?kind=vm_package_update&target=' + peerAttempt.job.id + '&format=csv');
    const csv = await audit.text();
    expect(csv).toContain('Approved and queued · Canary ' + peerAttempt.job.approval_canary.attempt);
    expect(csv).toContain('Installed version verified · Canary ' + peerAttempt.job.execution_canary.attempt);
    await page.goto(batchPage);
    await peer.getByRole('checkbox', { name: 'Select APT peer for rollback' }).check();
    await page.getByRole('button', { name: 'Prepare rollback for 1 host' }).click();
    await expect(page.getByRole('heading', { name: 'Package rollback batch' })).toBeVisible();
    await expect(canary).toHaveCount(0);
    const recoveryPage = page.url();
    await page.getByRole('link', { name: 'Source batch' }).click();
    await expect(page.getByRole('button', { name: 'Resume batch' })).toBeVisible();
    await expect(page.getByRole('link', { name: /^Rollback batch / })).toBeVisible();
    await page.goto(recoveryPage);
    await peer.getByRole('link', { name: 'Open package updates' }).click();

    await expect(updates.getByLabel('Confirm target version')).toBeVisible({ timeout: 15_000 });
    await expect(updates).toContainText('Package rollback');
    await expect(updates.getByRole('link', { name: 'Original update' })).toHaveAttribute('href',
        peerPath + '/package-updates?attempt=' + peerAttempt.job.id + '#recorded-package-update');
    await updates.getByLabel('Confirm target version').fill('5.2');
    await updates.getByLabel(/I reviewed the package change/).check();
    await updates.getByRole('button', { name: 'Approve rollback' }).click();
    await expect(updates).toContainText('A fresh SSH check confirmed the approved package version.', { timeout: 15_000 });
    const rollback = await (await page.request.get(native.origin + '/api' + peerPath + '/package-update')).json();
    expect(rollback.job.status).toBe('verified');
    expect(rollback.job.observed.version).toBe('5.2');
    expect(rollback.job.rollback_of).toBe(peerAttempt.job.id);
    const rollbackAudit = await page.request.get(native.origin + '/settings/audit?kind=vm_package_update&target=' + rollback.job.id + '&format=csv');
    expect(await rollbackAudit.text()).toContain('Installed version verified · Rollback of ' + peerAttempt.job.id);



});

test('shows how to recover an Ansible preview with no importable hosts', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
    const file = {
        name: 'inventory.yaml',
        mimeType: 'text/plain',
        buffer: Buffer.from('web:\n  hosts:\n    node.example.invalid: null\nworker:\n  hosts:\n    worker.example.invalid: { ansible_user: worker }\n'),
    };
    const preview = page.getByRole('region', { name: 'Inventory import preview' });
    await page.getByLabel('Ansible inventory file').setInputFiles(file);
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await expect(preview).toContainText('Import scope: All groups');
    await page.route('**/api/settings/linux-hosts/ansible-inventory', route => route.abort(), { times: 1 });
    await preview.getByLabel('Preview inventory group').selectOption('web');
    await expect(page.getByRole('button', { name: 'Refresh preview', exact: true })).toBeVisible();
    await expect(preview).toContainText('Import scope: All groups');
    await expect(preview.getByLabel('Preview inventory group')).toHaveValue('web');
    await expect(page.getByRole('button', { name: 'Import inventory', exact: true })).toBeDisabled();
    await page.getByRole('button', { name: 'Refresh preview', exact: true }).click();
    await expect(preview).toContainText('Import scope: web');
    await expect(preview.getByText(/node.example.invalid.*set a default SSH user/)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Import inventory', exact: true })).toBeDisabled();

    await preview.getByRole('button', { name: 'Edit upload' }).click();
    await expect(page.getByLabel('Inventory group', { exact: true })).toHaveValue('web');
    await page.getByLabel('Default SSH user', { exact: true }).fill('operator');
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await expect(preview).toContainText('operator@node.example.invalid');
    await expect(preview.getByText('worker@worker.example.invalid', { exact: false })).toHaveCount(0);
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByText('Imported 1 Linux host.', { exact: false })).toBeVisible();
});

test('imports an offline Linux inventory snapshot and opens its audit receipt', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Start with infrastructure' }).click();
    await page.getByRole('link', { name: 'Import an offline snapshot' }).click();
    await expect(page).toHaveURL(/\/settings\/linux-hosts#offline-linux-inventory$/);
    await page.goto(native.origin + '/settings');
    await page.getByRole('searchbox', { name: 'Search settings' }).fill('offline host snapshot');
    await page.getByRole('link', { name: /Import an offline host snapshot/ }).click();
    await expect(page).toHaveURL(/\/settings\/linux-hosts#offline-linux-inventory$/);
    const panel = page.getByRole('region', { name: 'Import an offline host snapshot' });
    const download = page.waitForEvent('download');
    await panel.getByRole('link', { name: 'Download the host collector' }).click();
    const collector = await download;
    expect(collector.suggestedFilename()).toBe('host-inventory');
    expect(await readFile(await collector.path(), 'utf8')).toContain('PATCHROCKET-HOST');
    await panel.getByLabel('Stable host ID').fill('offline-lab');
    const file = panel.getByLabel('Host inventory snapshot');
    await file.setInputFiles({ name: 'invalid.tsv', mimeType: 'text/tab-separated-values', buffer: Buffer.from('invalid') });
    const submit = panel.getByRole('button', { name: 'Import snapshot' });
    await submit.click();
    await expect(panel.getByRole('alert')).toContainText('complete version 1 package snapshot');
    const snapshot = [
        'PATCHROCKET-HOST\t1', 'hostname\toffline-fixture', 'collected_at\t2026-01-03T04:05:06Z',
        'kernel\t6.12.0', 'ID\talpine', 'VERSION_ID\t3.20.10', 'manager\tAPK',
        'package\tbusybox\t1.36.1-r1', 'END', '',
    ].join('\n');
    await file.setInputFiles({ name: 'host.tsv', mimeType: 'text/tab-separated-values', buffer: Buffer.from(snapshot) });
    await submit.click();
    await expect(panel.getByRole('status')).toContainText('Imported offline-fixture.');
    const asset = panel.getByRole('link', { name: 'View imported host' });
    await expect(asset).toHaveAttribute('href', /^\/assets\/[a-f0-9]{64}$/);
    const assetUrl = await asset.getAttribute('href');
    await panel.getByRole('link', { name: 'View import receipt' }).click();
    const receipt = page.getByRole('listitem').filter({ hasText: 'Offline Linux inventory imported' });
    await expect(receipt).toContainText('browser-admin');
    await expect(receipt).toContainText(assetUrl.split('/').at(-1));
    await expect(receipt).toContainText('Captured 2026-01-03T04:05:06Z');
    const exported = await page.request.get(page.url() + '&format=csv');
    expect(exported.ok()).toBe(true);
    expect(await exported.text()).toContain('Captured 2026-01-03T04:05:06Z');
    await page.goto(native.origin + assetUrl);
    await expect(page.getByRole('heading', { name: 'offline-fixture', exact: true })).toBeVisible();
});

test('audits Linux host registration, edits, and removal', async ({ native, page }) => {
    await bootstrap(page, native);
    const settings = native.origin + '/settings/linux-hosts';
    await page.goto(settings);
    await page.getByLabel('Name', { exact: true }).fill('Audit fixture');
    await page.getByLabel('SSH destination').fill('operator@node.example.invalid');
    await page.getByLabel('Managed SSH credential reference').fill('vault:audit-ssh');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    const host = page.locator('.asset-row').filter({ hasText: 'Audit fixture' });
    await host.getByRole('link', { name: 'Edit', exact: true }).click();
    const audit = await page.getByRole('link', { name: 'View host audit' }).getAttribute('href');
    await page.getByLabel('SSH port', { exact: true }).fill('2222');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    await expect(host).toContainText('2222');
    await host.getByRole('button', { name: 'Remove', exact: true }).click();
    await expect(host).toHaveCount(0);
    await page.setViewportSize({ width: 360, height: 640 });
    await page.goto(native.origin + audit);
    const events = page.getByRole('listitem').filter({ hasText: 'Linux host configuration' });
    await expect(events).toHaveCount(3);
    for (const outcome of ['Added', 'Updated', 'Removed']) {
        await expect(events.filter({ hasText: outcome })).toContainText('browser-admin');
    }
    await expect(events.filter({ hasText: 'Updated' })).toContainText('Updated · SSH port');
    await page.getByLabel('Actor', { exact: true }).fill('browser-admin');
    await expect(page.getByText('Apply your filter changes to update the CSV export.')).toBeVisible();
    await expect(page.getByRole('link', { name: 'Download filtered CSV' })).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
    await page.getByRole('button', { name: 'Filter', exact: true }).click();
    await expect(page).toHaveURL(/[?&]actor=browser-admin(?:&|$)/);
    const exportLink = page.getByRole('link', { name: 'Download filtered CSV' });
    const exportUrl = new URL(await exportLink.getAttribute('href'), native.origin).href;
    const reportUrl = page.url();
    const tooManyEvents = 'Export exceeds 10000 events. Narrow the date range or event type and try again.';
    await page.route(exportUrl, route => route.fulfill({ status: 422, body: tooManyEvents }), { times: 1 });
    await exportLink.click();
    await expect(page.getByRole('alert')).toHaveText(tooManyEvents);
    await expect(page).toHaveURL(reportUrl);
    const downloaded = page.waitForEvent('download');
    await exportLink.click();
    const csv = await downloaded;
    expect(csv.suggestedFilename()).toBe('patchrocket-audit.csv');
    const exported = await readFile(await csv.path(), 'utf8');
    await expect(page.getByRole('alert')).toHaveCount(0);
    expect(exported).toContain('Updated · SSH port');
    expect(exported).not.toContain('vault:audit-ssh');
});

test('imports distinct SSH usernames and detects hostname aliases', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
    const inventory = Buffer.from(`
all:
  hosts:
    primary: { ansible_host: node.example.invalid, ansible_user: Operator }
    lower: { ansible_host: NODE.example.invalid, ansible_user: operator }
    upper-alias: { ansible_host: NODE.example.invalid, ansible_user: Operator }
`);
    const preview = page.getByRole('region', { name: 'Inventory import preview' });
    async function upload() {
        await page.getByLabel('Ansible inventory file').setInputFiles({ name: 'inventory.yaml', mimeType: 'text/plain', buffer: inventory });
        await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    }
    await upload();
    await expect(preview).toContainText('2 new, 0 already recorded');
    await expect(preview).toContainText('1 duplicate entry in this upload.');
    await preview.getByText('Duplicate entries in this upload', { exact: true }).click();
    await expect(preview.getByRole('listitem').filter({ hasText: 'SSH destination already listed in this upload' })).toContainText('upper-alias');
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    const receipt = page.getByText('Imported 2 Linux hosts.', { exact: false });
    await expect(receipt).toContainText('0 already existed');
    await expect(receipt).toContainText('1 duplicate entry was skipped.');
    const receiptUrl = new URL(page.url());
    expect(receiptUrl.searchParams.get('import')).toMatch(/^[a-f0-9]{32}$/);
    receiptUrl.searchParams.set('added', '900');
    await page.goto(receiptUrl.href);
    await expect(receipt).toBeVisible();
    await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
    await page.getByRole('region', { name: 'Recent Ansible imports' }).getByRole('link', { name: 'View import receipt' }).click();
    await expect(receipt).toBeVisible();
    const addedHosts = page.locator('details').filter({ has: page.getByText('Hosts added by this import', { exact: true }) });
    await addedHosts.locator('summary').click();
    await expect(addedHosts.getByRole('link').filter({ hasNotText: 'Host audit' })).toHaveText(['lower', 'primary']);
    await expect(addedHosts.getByRole('link', { name: 'primary' })).toHaveAttribute('href', /edit=[a-f0-9]{64}#linux-host-editor$/);
    await addedHosts.getByRole('listitem').filter({ hasText: 'primary' }).getByRole('link', { name: 'Host audit' }).click();
    const imported = page.getByRole('listitem').filter({ hasText: 'Ansible inventory imported' });
    await expect(imported).toHaveCount(1);
    const auditUrl = page.url();
    const csvUrl = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    const csv = await page.request.get(native.origin + csvUrl);
    expect(csv.ok()).toBeTruthy();
    expect(await csv.text()).toContain('2 added, 0 existing, 0 skipped, 1 duplicates in upload');
    await imported.getByRole('link', { name: 'View import receipt' }).click();
    await expect(receipt).toBeVisible();
    await expect(page.getByRole('region', { name: 'Recent Ansible imports' })).toContainText('1 duplicate entry in upload');
    await expect(page.locator('.asset-row').filter({ hasText: 'primary' })).toContainText('Operator@node.example.invalid');
    await expect(page.locator('.asset-row').filter({ hasText: 'lower' })).toContainText('operator@NODE.example.invalid');
    await page.locator('.asset-row').filter({ hasText: 'primary' }).getByRole('link', { name: 'Configure SSH credential' }).click();
    await expect(page.getByRole('heading', { name: 'Edit Linux host' })).toBeVisible();
    await page.getByRole('link', { name: 'View host audit' }).click();
    await expect(page).toHaveURL(auditUrl);
    await expect(imported).toHaveCount(1);
    await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
    await upload();
    await expect(preview).toContainText('0 new, 3 already recorded');
});

test('assigns a shared SSH credential to selected Ansible hosts', async ({ native, page, browser }, testInfo) => {
    await bootstrap(page, native);
    await native.stubLinuxSsh();
    await mkdir(testInfo.outputDir, { recursive: true });
    const keyPath = testInfo.outputPath('fleet-ssh-key');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', keyPath]);
    const publicKey = (await readFile(keyPath + '.pub', 'utf8')).trim();
    const privateKey = await readFile(keyPath, 'utf8');
    await unlink(keyPath);
    const pins = ['vm.example.test', 'peer.example.test'].map(host => '[' + host + ']:2222 ' + publicKey).join('\n');
    const vault = await native.startVaultBundle({
        private_key: privateKey,
        known_hosts: pins,
        port: 2222,
    }, 'fleet-ssh');
    await configureVault(page, native, vault);
    const settings = native.origin + '/settings/linux-hosts';
    await page.goto(settings + '#ansible-inventory');
    await page.getByLabel('Ansible inventory file').setInputFiles({
        name: 'fleet.yaml', mimeType: 'text/plain',
        buffer: Buffer.from('web:\n  vars: { ansible_user: fixture }\n  hosts:\n    alpha: { ansible_host: vm.example.test, ansible_port: 2222 }\n    beta: { ansible_host: peer.example.test }\n    gamma: null\n'),
    });
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await page.getByLabel('Preview inventory group').selectOption('web');
    await expect(page.getByRole('region', { name: 'Inventory import preview' })).toContainText('Import scope: web');
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await page.getByRole('link', { name: 'Open discovery checklist' }).click();
    await page.getByRole('link', { name: 'Assign SSH credentials to group hosts' }).click();
    await expect(page.getByRole('combobox', { name: 'Ansible group', exact: true })).toHaveValue('web');
    await expect(page.getByLabel('Needs SSH credential')).toBeChecked();
    const assignment = page.getByRole('form', { name: 'Assign SSH credentials to Ansible hosts' });
    await page.getByLabel('Select gamma', { exact: true }).check();
    const fields = await assignment.evaluate(form => Object.fromEntries(new FormData(form)));
    const adminUsers = await page.context().newPage();
    await adminUsers.goto(native.origin + '/app/users');
    await adminUsers.getByRole('link', { name: 'Add user' }).click();
    await adminUsers.getByLabel('Username').fill('fleet-operator');
    await adminUsers.getByRole('combobox').selectOption('operator');
    await adminUsers.getByLabel('Password', { exact: true }).fill(viewerPassword);
    await adminUsers.getByRole('button', { name: 'Create user' }).click();
    await expect(adminUsers.getByText('Saved.', { exact: true })).toBeVisible();
    await adminUsers.close();

    const operator = await browser.newContext();
    try {
        const operatorPage = await operator.newPage();
        await operatorPage.goto(native.origin + '/login');
        await operatorPage.getByLabel('Username').fill('fleet-operator');
        await operatorPage.getByLabel('Password', { exact: true }).fill(viewerPassword);
        await operatorPage.getByRole('button', { name: 'Sign in' }).click();
        await expect(operatorPage).toHaveURL(native.origin + '/');
        expect((await operatorPage.goto(page.url())).status()).toBe(403);
        const session = (await operator.cookies(native.origin)).find(cookie => cookie.name === 'patchrocket_session');
        expect(session).toBeDefined();
        const token = createHash('sha256').update('form:settings-linux-hosts:' + session.value).digest('hex');
        const denied = await operatorPage.request.post(page.url(), { form: {
            ...fields, _token: token, action: 'linux_group_assign_credential', credential: 'fixture:fleet-ssh',
        } });
        expect(denied.status()).toBe(403);
    } finally {
        await operator.close();
    }
    const stale = await page.request.post(page.url(), { form: {
        ...fields, action: 'linux_group_assign_credential',
        refresh_hosts: fields.refresh_hosts + ',zz-removed-host', credential: 'vault:other-ssh',
    } });
    expect(stale.status()).toBe(422);
    await reloadDashboard(page);
    const gamma = page.locator('.asset-row').filter({ hasText: 'gamma' });
    await expect(gamma).toContainText('Managed SSH credential required');

    await assignment.getByLabel('SSH credential for selected hosts').fill('fixture:fleet-ssh');
    await page.getByRole('button', { name: 'Select 3 eligible hosts' }).click();
    await expect(page.getByLabel('Select gamma', { exact: true })).toBeChecked();
    await page.getByRole('button', { name: 'Clear selection' }).click();
    await expect(page.getByLabel('Select alpha', { exact: true })).not.toBeChecked();
    await page.getByRole('button', { name: 'Select 3 eligible hosts' }).click();
    const testGroup = assignment.getByRole('button', { name: 'Test reference' });
    await testGroup.click();
    await expect(assignment.getByRole('alert')).toContainText('SSH credential check failed for 1 of 3 selected hosts');
    await expect(assignment.getByRole('alert')).toContainText('fixture@gamma');
    await page.getByLabel('Select gamma', { exact: true }).uncheck();
    await expect(assignment.getByRole('alert')).toHaveCount(0);
    await testGroup.click();
    await expect(assignment.getByRole('status')).toContainText('pins every selected destination and port');
    await expect(gamma).toContainText('Managed SSH credential required');
    const assignedHosts = await assignment.locator('[name=refresh_hosts]').inputValue();
    await assignment.locator('[name=refresh_hosts]').evaluate(input => { input.value += ',zz-removed-host'; });
    await assignment.getByRole('button', { name: 'Assign SSH credential to 2 hosts' }).click();
    await expect(assignment.getByRole('alert')).toContainText('Reload and review the selection');
    await expect(assignment.getByLabel('SSH credential for selected hosts')).toHaveValue('fixture:fleet-ssh');
    await expect(page.getByLabel('Select alpha', { exact: true })).toBeChecked();
    await assignment.locator('[name=refresh_hosts]').evaluate((input, hosts) => { input.value = hosts; }, assignedHosts);
    await assignment.getByRole('button', { name: 'Assign SSH credential to 2 hosts' }).click();
    await expect(page.getByRole('combobox', { name: 'Ansible group', exact: true })).toHaveValue('web');
    await expect(page.getByLabel('Needs SSH credential')).not.toBeChecked();
    await expect(page.getByLabel('Select alpha', { exact: true })).toBeChecked();
    await expect(page.getByLabel('Select beta', { exact: true })).toBeChecked();
    await expect(page.getByRole('form', { name: 'Collect inventory for the Ansible group' })
        .getByRole('button', { name: 'Collect inventory for 2 hosts' })).toBeEnabled();
    await expect(gamma).toContainText('Managed SSH credential required');
    const groupAudit = await page.context().newPage();
    const assignedReceipt = new URL(page.url()).searchParams.get('group_request');
    expect(assignedReceipt).toMatch(/^[a-f0-9]{32}$/);
    const groupAuditHref = await page.getByRole('link', { name: 'View saved group request', exact: true }).getAttribute('href');
    expect(new URL(groupAuditHref, native.origin).searchParams.get('target')).toBe(assignedReceipt);
    await groupAudit.goto(native.origin + groupAuditHref);
    const assignmentEvent = groupAudit.getByRole('listitem').filter({ hasText: 'Ansible group SSH credential assignment' });
    await expect(assignmentEvent).toHaveCount(1);
    await expect(assignmentEvent).toContainText('Assigned SSH credential to 2 hosts');
    await expect(assignmentEvent).toContainText('browser-admin');
    await expect(assignmentEvent.getByRole('link', { name: 'View configuration history for beta' })).toBeVisible();
    await assignmentEvent.getByRole('link', { name: 'View configuration history for alpha' }).click();
    await expect(groupAudit.getByRole('listitem').filter({ hasText: 'Updated · SSH credential' })).toContainText('browser-admin');
    await groupAudit.getByRole('link', { name: 'View group credential request' }).click();
    await expect(assignmentEvent).toHaveCount(1);
    await expect(assignmentEvent.getByRole('link', { name: 'View configuration history for beta' })).toBeVisible();
    const requestId = new URL(groupAudit.url()).searchParams.get('target');
    expect(requestId).toMatch(/^[a-f0-9]{32}$/);
    const exportHref = await assignmentEvent.getByRole('link', { name: 'Download credential request CSV' }).getAttribute('href');
    const exported = await groupAudit.request.get(native.origin + exportHref);
    expect(exported.ok()).toBeTruthy();
    const [header, ...records] = (await exported.text()).trimEnd().split('\r\n');
    expect(header).toMatch(/job_id,request_id$/);
    expect(records).toHaveLength(3);
    expect(records.filter(record => record.includes('Updated · SSH credential'))).toHaveLength(2);
    for (const record of records) expect(record.endsWith(`,"${requestId}"`)).toBeTruthy();
    await groupAudit.close();
    const discoveryHref = await page.getByRole('link', { name: 'Open group in discovery checklist' }).getAttribute('href');
    expect(discoveryHref).toBe('/settings/getting-started?discovery_group=web#getting-started-discovery');
    const discoveryPage = await page.context().newPage();
    await discoveryPage.goto(native.origin + discoveryHref);
    const discovery = discoveryPage.getByRole('region', { name: 'Inventory discovery' });
    await expect(discovery.getByText('alpha', { exact: true })).toBeVisible();
    await expect(discovery.getByText('gamma', { exact: true })).toBeVisible();
    await discoveryPage.close();
    const groupUrl = page.url();
    const alpha = page.locator('.asset-row').filter({ hasText: 'alpha' });
    await expect(alpha.getByRole('button', { name: 'Collect inventory', exact: true })).toBeEnabled();
    await alpha.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Managed SSH credential reference')).toHaveValue('fixture:fleet-ssh');
    await page.getByRole('link', { name: 'View host audit' }).click();
    await expect(page.getByRole('listitem').filter({ hasText: 'Updated · SSH credential' })).toContainText('browser-admin');
    await page.goto(groupUrl);
    const groupInventory = page.getByRole('form', { name: 'Collect inventory for the Ansible group' });
    await Promise.all([
        page.waitForEvent('framenavigated'),
        groupInventory.getByRole('button', { name: 'Collect inventory for 2 hosts' }).click(),
    ]);
    await page.getByRole('link', { name: 'Group inventory audit' }).click();
    await expect(page.getByRole('listitem').filter({ hasText: 'Queued inventory for 2 hosts' })).toBeVisible();
    native.startWorker();
    await page.goto(native.origin + '/settings/audit?kind=linux_inventory_collection');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByRole('listitem').filter({ hasText: /Linux inventory collection.*Completed.*worker/s }).count();
    }, { timeout: 15_000 }).toBe(2);
    const replacementVault = await native.startVaultBundle({
        private_key: privateKey,
        known_hosts: pins,
        port: 2222,
    }, 'fleet-ssh');
    await configureVault(page, native, replacementVault, 'replacement');
    await page.goto(groupUrl);
    await page.getByText('Rotate SSH credentials for selected hosts', { exact: true }).click();
    const rotation = page.getByRole('form', { name: 'Rotate SSH credentials for selected hosts' });
    await expect(rotation).toContainText('Replace fixture:fleet-ssh on 2 selected hosts.');
    await rotation.getByLabel('Replacement SSH credential').fill('replacement:fleet-ssh');
    await rotation.getByRole('button', { name: 'Test reference' }).click();
    await expect(rotation.getByRole('status')).toContainText('pins every selected destination and port');
    const previous = rotation.locator('[name=previous_credential]');
    const currentReference = await previous.inputValue();
    await previous.evaluate(input => { input.value = 'fixture:obsolete'; });
    await rotation.getByRole('button', { name: 'Rotate SSH credential' }).click();
    await expect(rotation.getByRole('alert')).toContainText('Reload and review the selection');
    await expect(rotation.getByLabel('Replacement SSH credential')).toHaveValue('replacement:fleet-ssh');
    await previous.evaluate((input, reference) => { input.value = reference; }, currentReference);
    await Promise.all([
        page.waitForEvent('framenavigated'),
        rotation.getByRole('button', { name: 'Rotate SSH credential' }).click(),
    ]);
    const rotationReceipt = new URL(page.url()).searchParams.get('group_request');
    expect(rotationReceipt).toMatch(/^[a-f0-9]{32}$/);
    expect(rotationReceipt).not.toBe(assignedReceipt);
    await expect(page.getByRole('status').filter({ hasText: 'Rotated SSH credentials for 2 hosts.' })
        .getByRole('link', { name: 'View saved group request' })).toHaveAttribute('href', new RegExp('^/settings/audit\\?target=' + rotationReceipt + '&'));
    await expect(groupInventory.getByRole('button', { name: 'Scan packages on 2 hosts' })).toBeDisabled();
    const exportUrl = await page.getByRole('link', { name: 'Export Ansible group' }).getAttribute('href');
    const exportHosts = async () => (await (await page.request.get(native.origin + exportUrl)).json()).all.hosts;
    expect((await exportHosts()).alpha.ansible_port).toBe(2222);
    expect((await exportHosts()).beta).not.toHaveProperty('ansible_port');
    await page.getByRole('link', { name: 'Group credential audit' }).click();
    const rotationEvent = page.getByRole('listitem').filter({ hasText: 'Rotated SSH credential on 2 hosts' });
    await expect(rotationEvent).toContainText('browser-admin');
    await expect(rotationEvent).not.toContainText('replacement:fleet-ssh');
    await page.goto(groupUrl);
    for (const name of ['alpha', 'beta']) {
        await page.locator('.asset-row').filter({ hasText: name }).getByRole('link', { name: 'Edit', exact: true }).click();
        await expect(page.getByLabel('Managed SSH credential reference')).toHaveValue('replacement:fleet-ssh');
        await page.goto(groupUrl);
    }
    await Promise.all([
        page.waitForEvent('framenavigated'),
        groupInventory.getByRole('button', { name: 'Collect inventory for 2 hosts' }).click(),
    ]);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.locator('.asset-row').filter({ hasText: 'Linux package inventory collected.' }).count();
    }, { timeout: 15_000 }).toBe(2);
    await page.getByRole('button', { name: 'Select 2 eligible hosts' }).click();
    await expect(groupInventory.getByRole('button', { name: 'Scan packages on 2 hosts' })).toBeEnabled();
    expect((await exportHosts()).beta.ansible_port).toBe(2222);
    expect(replacementVault.requests.filter(url => url === '/v1/secret/data/fleet-ssh')).toHaveLength(3);
});

test('caps the Ansible bulk selection at 25 eligible hosts', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
    await page.getByLabel('Ansible inventory file').setInputFiles({
        name: 'fleet.yaml', mimeType: 'text/plain',
        buffer: Buffer.from('web:\n  vars: { ansible_user: operator }\n  hosts:\n    "node[01:26]": null\n'),
    });
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await page.getByLabel('Preview inventory group').selectOption('web');
    await expect(page.getByRole('region', { name: 'Inventory import preview' })).toContainText('Import scope: web');
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await page.getByRole('link', { name: 'Review hosts missing SSH credentials (26)' }).click();
    await page.getByRole('button', { name: 'Select first 25 eligible hosts' }).click();
    await expect(page.getByRole('checkbox', { name: /^Select node/, checked: true })).toHaveCount(25);
    await expect(page.getByLabel('Select node26', { exact: true })).not.toBeChecked();
    await page.getByLabel('Select node26', { exact: true }).check();
    await expect(page.getByRole('button', { name: 'Assign SSH credential to 26 hosts' })).toBeDisabled();
    const assignment = page.getByRole('form', { name: 'Assign SSH credentials to Ansible hosts' });
    const fields = await assignment.evaluate(form => Object.fromEntries(new FormData(form)));
    const rejected = await page.request.post(page.url(), { form: {
        ...fields, action: 'linux_group_assign_credential', credential: 'fixture:fleet-ssh',
    } });
    expect(rejected.status()).toBe(422);
    expect(await rejected.text()).toContain('Select 1 to 25 idle hosts');
    await page.getByRole('button', { name: 'Clear selection' }).click();
    await expect(page.getByRole('checkbox', { name: /^Select node/, checked: true })).toHaveCount(0);
    await reloadDashboard(page);
    await expect(page.getByRole('checkbox', { name: /^Select node/ })).toHaveCount(26);
});

test('collects inventory for selected Ansible hosts and audits the group request', async ({ native, page }) => {
    test.setTimeout(90_000);
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    await ssh.reportAlpineForPeer();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only\n[peer.example.test]:2222 ssh-ed25519 fixture-peer',
    }, 'ssh');
    await configureVault(page, native, vault);
    const path = '/settings/linux-hosts';
    await page.goto(native.origin + path + '#ansible-inventory');
    await page.getByLabel('Ansible inventory file').setInputFiles({
        name: 'inventory.yaml', mimeType: 'text/plain', buffer: Buffer.from(`
all:
  vars: { ansible_user: fixture, ansible_port: 2222 }
  children:
    fleet:
      hosts:
        primary: { ansible_host: vm.example.test, patchrocket_credential: "fixture:ssh" }
        peer: { ansible_host: peer.example.test, patchrocket_credential: "fixture:ssh" }
        pending: null
    separate:
      hosts:
        outside: { patchrocket_credential: "fixture:ssh" }
`),
    });
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByText('Imported 4 Linux hosts.', { exact: false })).toBeVisible();
    const group = path + '?host_group=fleet#saved-linux-hosts';
    await page.goto(native.origin + group);
    await page.getByRole('button', { name: 'Select 2 eligible hosts' }).click();
    await expect(page.getByLabel('Select primary', { exact: true })).toBeChecked();
    await expect(page.getByLabel('Select peer', { exact: true })).toBeChecked();
    await expect(page.getByLabel('Select pending', { exact: true })).toHaveCount(0);
    await expect(page.getByLabel('Select outside', { exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Scan packages on 2 hosts' })).toBeDisabled();
    const inventoryForm = page.getByRole('form', { name: 'Collect inventory for the Ansible group' });
    const refreshFields = await inventoryForm.evaluate(form => Object.fromEntries(new FormData(form)));
    await inventoryForm.locator('[name=refresh_hosts]').evaluate(input => { input.value += ',zz-removed-host'; });
    await inventoryForm.getByRole('button', { name: 'Collect inventory for 2 hosts' }).click();
    const refreshError = inventoryForm.getByRole('alert');
    await expect(refreshError).toContainText('Refresh Settings before retrying a changed selection.');
    await expect(page.getByLabel('Select primary', { exact: true })).toBeChecked();
    await refreshError.getByRole('link', { name: 'Refresh group selection' }).click();
    await expect(refreshError).toHaveCount(0);
    await expect(page.getByLabel('Select primary', { exact: true })).toBeChecked();
    await expect(page.getByLabel('Select peer', { exact: true })).toBeChecked();
    await page.getByRole('button', { name: 'Collect inventory for 2 hosts' }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('host_group') === 'fleet'
        && url.searchParams.get('inventory_hosts')?.split(',').length === 2
        && /^[a-f0-9]{32}$/.test(url.searchParams.get('group_request') ?? ''));
    const queuedGroup = page.url();
    const inventoryReceipt = new URL(queuedGroup).searchParams.get('group_request');
    expect(inventoryReceipt).toMatch(/^[a-f0-9]{32}$/);
    await expect(page.getByRole('link', { name: 'View queued group request', exact: true })).toHaveAttribute('href',
        new RegExp('^/settings/audit\\?target=' + inventoryReceipt + '&'));
    await expect(page.getByRole('form', { name: 'Collect inventory for the Ansible group' }))
        .toContainText('2 selected hosts have work in progress.');
    await expect(page.getByRole('button', { name: 'Clear selection' })).toBeEnabled();
    const duplicateRefresh = await page.request.post(page.url(), { form: {
        ...refreshFields, action: 'linux_group_inventory_refresh',
    } });
    expect(duplicateRefresh.status()).toBe(422);
    const auditLink = page.getByRole('link', { name: 'Group inventory audit' });
    await auditLink.click();
    const refresh = page.getByRole('listitem').filter({ hasText: 'Ansible group inventory refresh' });
    await expect(refresh).toContainText('browser-admin');
    await expect(refresh).toContainText('Queued inventory for 2 hosts');
    const primaryHistory = refresh.getByRole('link', { name: 'View inventory history for primary' });
    await expect(refresh.getByRole('link', { name: 'View inventory history for peer' })).toBeVisible();
    await primaryHistory.click();
    const primaryEvents = page.getByRole('listitem').filter({ hasText: 'Linux inventory collection' });
    await expect(primaryEvents).toHaveCount(1);
    await expect(primaryEvents).toContainText('browser-admin');
    native.startWorker();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return primaryEvents.filter({ hasText: 'Completed' }).count();
    }, { timeout: 15_000 }).toBe(1);
    await page.goto(native.origin + '/settings/audit?kind=linux_inventory_collection');
    const events = page.getByRole('listitem').filter({ hasText: 'Linux inventory collection' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return events.filter({ hasText: 'Completed' }).count();
    }, { timeout: 15_000 }).toBe(2);
    await expect(events.filter({ hasText: 'browser-admin' })).toHaveCount(2);
    await page.goto(queuedGroup);
    await auditLink.click();
    await refresh.getByRole('link', { name: 'View group inventory request' }).click();
    await expect(refresh).toHaveCount(1);
    await expect(events.filter({ hasText: /Completed.*worker/s })).toHaveCount(2);
    const inventoryCsvUrl = await refresh.getByRole('link', { name: 'Download group inventory CSV' }).getAttribute('href');
    const inventoryCsv = await page.request.get(native.origin + inventoryCsvUrl);
    expect(inventoryCsv.ok()).toBe(true);
    expect((await inventoryCsv.text()).match(/"Linux inventory collection"/g)).toHaveLength(4);
    await page.goto(queuedGroup);
    await expect(page.locator('.asset-row').filter({ hasText: 'primary' })).toContainText('APT');
    await expect(page.locator('.asset-row').filter({ hasText: 'peer' })).toContainText('APK');
    await expect(page.getByLabel('Select primary', { exact: true })).toBeChecked();
    await expect(page.getByLabel('Select peer', { exact: true })).toBeChecked();
    const groupForm = page.getByRole('form', { name: 'Collect inventory for the Ansible group' });
    const fields = await groupForm.evaluate(form => Object.fromEntries(new FormData(form)));
    const stale = await page.request.post(page.url(), { form: {
        ...fields, action: 'linux_group_package_scan', refresh_hosts: fields.refresh_hosts + ',zz-removed-host',
    } });
    expect(stale.status()).toBe(422);
    await Promise.all([
        page.waitForEvent('framenavigated'),
        groupForm.getByRole('button', { name: 'Scan packages on 2 hosts' }).click(),
    ]);
    await page.getByRole('link', { name: 'Group package scan audit' }).click();
    const scans = page.getByRole('listitem').filter({ hasText: 'Ansible group package scan' });
    await expect(scans).toHaveCount(1);
    await expect(scans).toContainText('Queued package scans for 2 hosts');
    await expect(scans).toContainText('browser-admin');
    for (const host of ['primary', 'peer']) {
        const job = await scans.getByRole('link', { name: 'View package scan history for ' + host }).getAttribute('href');
        const scanPage = await page.context().newPage();
        await scanPage.goto(native.origin + job);
        await expect.poll(async () => {
            await reloadDashboard(scanPage);
            return scanPage.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Completed.*worker/s }).count();
        }, { timeout: 15_000 }).toBe(1);
        await expect(scanPage.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Queued.*browser-admin/s })).toHaveCount(1);
        await scanPage.close();
    }
    await scans.getByRole('link', { name: 'View group package scan request' }).click();
    await expect(scans).toHaveCount(1);
    await expect(page.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Completed.*worker/s })).toHaveCount(2);
    const scanCsvUrl = await scans.getByRole('link', { name: 'Download group package scan CSV' }).getAttribute('href');
    const scanCsv = await page.request.get(native.origin + scanCsvUrl);
    expect(scanCsv.ok()).toBe(true);
    const exportedScans = await scanCsv.text();
    expect(exportedScans.match(/"On-demand asset scan"/g)).toHaveLength(4);
    expect(exportedScans).not.toContain('Linux inventory collection');
    await page.goto(native.origin + group);
    const primary = page.locator('.asset-row').filter({ hasText: 'primary' });
    await primary.getByRole('link', { name: 'Audit latest package scan' }).click();
    const latestScan = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan' });
    await expect(latestScan).toHaveCount(2);
    await expect(latestScan.filter({ hasText: /Queued.*browser-admin/s })).toHaveCount(1);
    await expect(latestScan.filter({ hasText: /Completed.*worker/s })).toHaveCount(1);
    await page.goto(native.origin + group);
    await page.getByRole('button', { name: 'Select 2 eligible hosts' }).click();
    const scheduleToggle = page.getByText('Schedule package scans for selected hosts', { exact: true });
    await scheduleToggle.click();
    const schedule = page.getByRole('form', { name: 'Schedule package scans for selected hosts' });
    const minutes = schedule.getByLabel('Group package scan interval in minutes');
    await minutes.fill('120');
    const previousIntervals = schedule.locator('[name=previous_scan_intervals]');
    const staleIntervals = await previousIntervals.inputValue();
    await schedule.getByRole('button', { name: 'Save scan schedule for 2 hosts' }).click();
    await expect(primary).toContainText('Scheduled every 120 minutes');
    const scheduleReceipt = new URL(page.url()).searchParams.get('group_request');
    expect(scheduleReceipt).toMatch(/^[a-f0-9]{32}$/);
    await expect(page.getByRole('link', { name: 'View saved group request' })).toHaveAttribute('href',
        new RegExp('^/settings/audit\\?target=' + scheduleReceipt + '&'));
    const peer = page.locator('.asset-row').filter({ hasText: 'peer' });
    await expect(peer).toContainText('Scheduled every 120 minutes');
    await scheduleToggle.click();
    await minutes.fill('0');
    await previousIntervals.evaluate((input, stale) => { input.value = stale; }, staleIntervals);
    await schedule.getByRole('button', { name: 'Save scan schedule for 2 hosts' }).click();
    await expect(schedule.getByRole('alert')).toContainText('Reload');
    await expect(minutes).toHaveValue('0');
    await expect(primary).toContainText('Scheduled every 120 minutes');
    await expect(peer).toContainText('Scheduled every 120 minutes');
    await page.getByRole('link', { name: 'View saved group request', exact: true }).click();
    const scheduled = page.getByRole('listitem').filter({ hasText: 'Scheduled scans every 120 minutes on 2 hosts' });
    await expect(scheduled).toContainText('browser-admin');
    await scheduled.getByRole('link', { name: 'View scan schedule history for primary' }).click();
    await expect(page.getByRole('listitem').filter({ hasText: 'Linux package scan schedule changed' })).toContainText('Manual → Every 120 minutes');
    await page.getByRole('link', { name: 'View group scan schedule request' }).click();
    await expect(scheduled).toHaveCount(1);
    await page.goto(native.origin + group);
    await page.getByRole('button', { name: 'Select 2 eligible hosts' }).click();
    await scheduleToggle.click();
    await minutes.fill('0');
    await Promise.all([
        page.waitForEvent('framenavigated'),
        schedule.getByRole('button', { name: 'Save scan schedule for 2 hosts' }).click(),
    ]);
    await expect(primary).not.toContainText('Scheduled every 120 minutes');
    await expect(peer).not.toContainText('Scheduled every 120 minutes');
    await primary.getByRole('link', { name: 'Review vulnerabilities' }).click();
    await expect(page).toHaveURL(/#asset-vulnerabilities$/);
    await expect(page.getByRole('region', { name: 'Asset vulnerabilities' })).toBeVisible();

    await ssh.rejectPeerHostKey();
    await page.goto(native.origin + group);
    await page.getByRole('button', { name: 'Select 2 eligible hosts' }).click();
    await Promise.all([
        page.waitForEvent('framenavigated'),
        groupForm.getByRole('button', { name: 'Collect inventory for 2 hosts' }).click(),
    ]);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return Promise.all([primary.textContent(), peer.textContent()]);
    }, { timeout: 15_000 }).toEqual([
        expect.stringContaining('Inventory · complete Linux package inventory collected.'),
        expect.stringContaining('Inventory · failed SSH could not verify the pinned host key.'),
    ]);
    await auditLink.click();
    await page.getByRole('link', { name: 'Current inventory failures in group' }).first().click();
    await expect(page.getByRole('checkbox', { name: 'Failed inventory collection' })).toBeChecked();
    await expect(page.getByRole('combobox', { name: 'Ansible group' })).toHaveValue('fleet');
    await expect(primary).toHaveCount(0);
    await expect(peer).toBeVisible();
    await page.getByRole('button', { name: 'Select 1 eligible host', exact: true }).click();
    const peerId = (await peer.getAttribute('id')).slice('linux-host-'.length);
    await expect(groupForm.locator('[name="refresh_hosts"]')).toHaveValue(peerId);
    await ssh.acceptPeerHostKey();
    await groupForm.getByRole('button', { name: 'Collect inventory for 1 host', exact: true }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('host_group') === 'fleet'
        && url.searchParams.get('host_inventory_failed') === '1'
        && url.searchParams.get('inventory_hosts') === peerId);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return peer.count();
    }, { timeout: 15_000 }).toBe(0);

    await page.goto(native.origin + group);
    const pending = page.locator('.asset-row').filter({ hasText: 'pending' });
    await pending.getByRole('link', { name: 'Configure SSH credential', exact: true }).click();
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    await page.goto(native.origin + group);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByLabel('Select pending', { exact: true }).count();
    }, { timeout: 15_000 }).toBe(1);
    await page.getByLabel('Select primary', { exact: true }).check();
    await page.getByLabel('Select pending', { exact: true }).check();
    await expect(groupForm.getByRole('button', { name: 'Scan packages on 2 hosts' })).toBeDisabled();
    await expect(groupForm).toContainText('1 of 2 selected hosts lack supported inventory');
    await groupForm.getByRole('button', { name: 'Keep 1 scan-ready host selected' }).click();
    await expect(page.getByLabel('Select primary', { exact: true })).toBeChecked();
    await expect(page.getByLabel('Select pending', { exact: true })).not.toBeChecked();
    await Promise.all([
        page.waitForEvent('framenavigated'),
        groupForm.getByRole('button', { name: 'Scan packages on 1 host', exact: true }).click(),
    ]);
    const subsetReceipt = new URL(page.url()).searchParams.get('group_request');
    expect(subsetReceipt).toMatch(/^[a-f0-9]{32}$/);
    expect(subsetReceipt).not.toBe(inventoryReceipt);
    await page.getByRole('link', { name: 'View queued group request', exact: true }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('target') === subsetReceipt);
    const subset = scans.filter({ hasText: 'Queued package scans for 1 host' });
    await expect(subset).toHaveCount(1);
    await expect(subset.getByRole('link', { name: 'View package scan history for primary', exact: true })).toBeVisible();
    await expect(subset.getByRole('link', { name: 'View package scan history for pending', exact: true })).toHaveCount(0);
    const subsetOutcomes = page.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Completed.*worker/s });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return subsetOutcomes.count();
    }, { timeout: 15_000 }).toBe(1);
    const subsetExport = await subset.getByRole('link', { name: 'Download group package scan CSV' }).getAttribute('href');
    const subsetCsv = await page.request.get(native.origin + subsetExport);
    expect(subsetCsv.ok()).toBe(true);
    expect((await subsetCsv.text()).match(/"On-demand asset scan"/g)).toHaveLength(2);
    await page.getByRole('link', { name: '← Linux host selection', exact: true }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('host_group') === 'fleet'
        && url.searchParams.get('group_request') === subsetReceipt && url.hash === '#saved-linux-hosts');
    await expect(page.getByLabel('Select primary', { exact: true })).toBeChecked();
    await expect(page.getByLabel('Select pending', { exact: true })).not.toBeChecked();
});

test('imports Ansible inventory from an exact scoped Git revision', async ({ native, page }) => {
    const repository = await native.createRepository({
        'ops/inventory/hosts.yaml': 'servers:\n  vars: { ansible_user: fixture }\n  hosts:\n    committed.example.invalid: null\nother:\n  vars: { ansible_user: fixture }\n  hosts:\n    excluded.example.invalid: null\n',
        'outside.yaml': 'servers:\n  hosts:\n    outside.example.invalid: null\n',
    });
    const git = (...args) => execFileSync('git', ['-C', repository, ...args], { encoding: 'utf8' }).trim();
    const original = git('rev-parse', 'HEAD');
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Outside cluster infrastructure');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByLabel('Repository subdirectory').fill('ops');
    await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const repositoryRow = page.locator('.asset-row').filter({ hasText: 'Outside cluster infrastructure' });
    await repositoryRow.getByRole('link', { name: 'Import Ansible inventory', exact: true }).click();
    const source = page.getByRole('combobox', { name: 'Inventory source' });
    await expect(source.locator('option:checked')).toHaveText('Outside cluster infrastructure');
    const id = await source.inputValue();
    const file = page.getByLabel('Committed inventory path');
    const group = page.getByRole('textbox', { name: 'Inventory group', exact: true });
    await group.fill('servers');
    await file.fill('../outside.yaml');
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('Enter a path relative to the saved repository scope.');
    await file.fill('inventory/hosts.yaml');
    await writeFile(join(repository, 'ops/inventory/hosts.yaml'), 'servers:\n  hosts:\n    uncommitted.example.invalid: null\n');
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    const preview = page.getByRole('region', { name: 'Inventory import preview' });
    await expect(preview).toContainText('ops/inventory/hosts.yaml at ' + original);
    await expect(preview).toContainText('committed.example.invalid');
    await expect(preview).not.toContainText('excluded.example.invalid');
    await expect(preview).not.toContainText('uncommitted.example.invalid');
    git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', '-c', 'commit.gpgsign=false',
        'commit', '--allow-empty', '-qm', 'Advance source revision');
    const updated = git('rev-parse', 'HEAD');
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Refresh preview' })).toBeVisible();
    await page.getByRole('button', { name: 'Refresh preview' }).click();
    await expect(preview).toContainText('ops/inventory/hosts.yaml at ' + updated);
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Imported 1 Linux host.' })).toBeVisible();
    await page.getByRole('link', { name: 'Import again from this repository' }).click();
    await expect(source).toHaveValue(id);
    await expect(file).toHaveValue('inventory/hosts.yaml');
    await expect(group).toHaveValue('servers');
    await expect(preview).toHaveCount(0);
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await expect(preview).toContainText('Import scope: servers');
    await expect(preview).toContainText('0 new, 1 already recorded');
    await page.goto(native.origin + '/settings/audit?kind=ansible_inventory_import&target=' + id);
    const recorded = page.getByRole('listitem').filter({ hasText: 'Ansible inventory imported' });
    await expect(recorded).toHaveCount(1);
    await expect(recorded).toContainText('ops/inventory/hosts.yaml at ' + updated);
});

test('routes committed Ansible previews and confirmation through the repository worker', async ({ native, page }, testInfo) => {
    test.setTimeout(60_000);
    const repository = await native.createRepository({ 'inventory.yaml': 'servers:\n  vars: { ansible_user: fixture }\n  hosts:\n    assigned.example.invalid: null\n' });
    const git = (...args) => execFileSync('git', ['-C', repository, ...args], { encoding: 'utf8' }).trim();
    await bootstrap(page, native);
    const assigned = native.startWorker();
    await expect.poll(async () => {
        await page.goto(native.origin + '/settings/connections');
        const option = page.getByLabel('Discovery and scan worker').locator('option').nth(1);
        return option.waitFor({ state: 'attached', timeout: 1_500 }).then(() => true, () => false);
    }, { timeout: 15_000 }).toBe(true);
    const placement = await page.getByLabel('Discovery and scan worker').locator('option').nth(1).getAttribute('value');
    await assigned.stop();
    await page.getByLabel('Name', { exact: true }).fill('Assigned infrastructure');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByLabel('Discovery and scan worker').selectOption(placement);
    await page.getByRole('combobox', { name: 'Repository role', exact: true }).selectOption('infrastructure');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await page.locator('.asset-row').filter({ hasText: 'Assigned infrastructure' })
        .getByRole('link', { name: 'Import Ansible inventory', exact: true }).click();
    await page.getByLabel('Committed inventory path').fill('inventory.yaml');
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    await expect(page.getByText('Waiting for the assigned repository worker', { exact: false })).toBeVisible();
    await expect(page).toHaveURL(/inventory_request=[a-f0-9]{32}/);
    const directory = testInfo.outputPath('unassigned-worker');
    await mkdir(directory, { recursive: true });
    const workerOptions = testInfo.project.metadata.database === 'sqlite' ? ['--identity-file', 'worker-id'] : [];
    const other = native.startWorker({}, directory, workerOptions);
    const queue = await page.context().newPage();
    await expect.poll(async () => {
        await queue.goto(native.origin + '/app/queue#workers');
        return queue.locator('#workers').getByRole('row').filter({ hasText: 'PID ' + other.pid }).count();
    }, { timeout: 15_000 }).toBe(1);
    await queue.close();
    await page.reload();
    await expect(page.getByText('Waiting for the assigned repository worker to come online.')).toBeVisible();
    await expect(page.getByRole('link', { name: 'Inspect assigned worker' })).toHaveAttribute(
        'href', '/app/queue?worker_installation=' + placement + '#workers',
    );
    const statusPath = new URL(page.url()).searchParams.get('inventory_request');
    const statusUrl = native.origin + '/api/settings/linux-hosts/ansible-inventory/' + statusPath;
    await expect.poll(async () => (await (await page.request.get(statusUrl)).json()).job).toMatchObject({
        state: 'worker_offline', attempts: 0,
    });
    await other.stop();
    const worker = native.startWorker();
    const preview = page.getByRole('region', { name: 'Inventory import preview' });
    await expect(preview).toContainText('inventory.yaml at ' + git('rev-parse', 'HEAD'));
    git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', '-c', 'commit.gpgsign=false',
        'commit', '--allow-empty', '-qm', 'Advance assigned source');
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Refresh preview' })).toBeVisible();
    await page.getByRole('button', { name: 'Refresh preview' }).click();
    await expect(preview).toContainText('inventory.yaml at ' + git('rev-parse', 'HEAD'));
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Imported 1 Linux host.' })).toBeVisible();
    await expect(page.locator('.asset-row').filter({ hasText: 'fixture@assigned.example.invalid' })).toBeVisible();
    await page.goto(native.origin + '/settings/audit?kind=ansible_inventory_import');
    const audit = page.getByRole('listitem').filter({ hasText: 'Ansible inventory imported' });
    await expect(audit).toHaveCount(1);
    await expect(audit).toContainText('inventory.yaml at ' + git('rev-parse', 'HEAD'));
    await expect(audit).toContainText('Worker installation ' + placement);
    await worker.stop();
});

test('previews bounded Ansible host ranges and edits saved host groups', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
    const inventory = page.getByLabel('Ansible inventory file');
    const load = async hosts => {
        await inventory.setInputFiles({ name: 'ranges.yaml', mimeType: 'text/plain', buffer: Buffer.from(
            'web:\n  vars: { ansible_user: fixture, ansible_port: 2222 }\n  hosts:\n    "' + hosts + '": null\n',
        ) });
        await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    };
    await load('web[00:99]-[00:99].example.invalid');
    await expect(page.getByRole('alert')).toContainText('up to 1,000 hosts');
    await load('web[01:03:2]-[a:b].example.invalid:2223');
    const preview = page.getByRole('region', { name: 'Inventory import preview' });
    await expect(preview).toContainText('4 new');
    for (const host of ['web01-a', 'web01-b', 'web03-a', 'web03-b']) {
        await expect(preview.getByRole('listitem').filter({ hasText: host + '.example.invalid' })).toContainText(
            'fixture@' + host + '.example.invalid (port 2223)',
        );
    }
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Imported 4 Linux hosts.' })).toBeVisible();
    await page.getByRole('link', { name: 'Review hosts missing SSH credentials (4)', exact: true }).click();
    const credentialReview = page.getByRole('region', { name: 'Inventory discovery', exact: true });
    await expect(credentialReview.getByLabel('Needs a credential reference')).toBeChecked();
    await expect(credentialReview.getByRole('link', { name: /^Set up web/ })).toHaveCount(4);
    expect(new URL(page.url()).searchParams.get('discovery_import')).toMatch(/^[a-f0-9]{32}$/);
    await credentialReview.getByRole('link', { name: 'View import receipt', exact: true }).click();
    const host = page.locator('.asset-row').filter({ hasText: 'web01-a' });
    await host.getByRole('link', { name: 'Configure SSH credential' }).click();
    const editor = page.getByRole('region', { name: 'Ansible groups for web01-a' });
    const hostEditorUrl = page.url();
    const groups = editor.getByRole('textbox', { name: 'Ansible groups' });
    await expect(groups).toHaveValue('web');
    const oldForm = await editor.locator('form').evaluate(form => ({
        action: new URL(form.getAttribute('action'), location.origin).href,
        fields: Object.fromEntries(new FormData(form)),
    }));
    const audit = await editor.getByRole('link', { name: 'View host configuration history' }).getAttribute('href');
    await groups.fill('edge\nproduction');
    await editor.getByRole('button', { name: 'Save groups' }).click();
    await expect(host).toContainText('Groups edge, production');
    await expect(host).toContainText('SSH port 2223');
    await expect(host).toContainText('Managed SSH credential required');
    const stale = await page.request.post(oldForm.action, { form: {
        ...oldForm.fields, action: 'edit_ansible_groups', ansible_groups: 'obsolete',
    } });
    expect(stale.status()).toBe(422);
    await page.goto(native.origin + '/settings/linux-hosts?host_group=edge#saved-linux-hosts');
    await expect(host).toBeVisible();
    await expect(page.locator('.asset-row').filter({ hasText: 'web01-b' })).toHaveCount(0);
    const exportUrl = await page.getByRole('link', { name: 'Export Ansible group' }).getAttribute('href');
    const exported = await page.request.get(native.origin + exportUrl);
    expect(exported.headers()['content-disposition']).toContain('patchrocket-inventory.yaml');
    expect(await exported.json()).toEqual({ all: {
        hosts: { 'web01-a.example.invalid': { ansible_host: 'web01-a.example.invalid', ansible_user: 'fixture', ansible_port: 2223 } },
        children: { edge: { hosts: { 'web01-a.example.invalid': null } } },
    } });
    const missingGroup = await page.request.get(native.origin + '/settings/linux-hosts?format=ansible&host_group=unknown');
    expect(missingGroup.status()).toBe(404);
    await page.goto(native.origin + audit);
    const event = page.getByRole('listitem').filter({ hasText: 'Ansible groups · web → edge, production' });
    await expect(event).toHaveCount(1);
    await expect(event).toContainText('browser-admin');

    await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
    await inventory.setInputFiles({ name: 'maintenance.yaml', mimeType: 'text/plain', buffer: Buffer.from(
        'maintenance:\n  vars: { ansible_user: fixture }\n  hosts:\n    "web01-a.example.invalid:2223": null\n    "web01-b.example.invalid:2224": null\n',
    ) });
    await page.getByRole('checkbox', { name: 'Add groups to matching saved hosts' }).check();
    await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
    const proposed = preview.getByRole('list', { name: 'Proposed group memberships' });
    await expect(proposed.getByRole('listitem')).toHaveCount(1);
    await expect(proposed).toContainText('web01-a.example.invalid · edge, production → edge, maintenance, production');
    const edit = await page.context().newPage();
    await edit.goto(hostEditorUrl);
    await edit.getByRole('textbox', { name: 'Ansible groups' }).fill('edge\nproduction\nemergency');
    await edit.getByRole('button', { name: 'Save groups' }).click();
    await expect(edit.locator('.asset-row').filter({ hasText: 'web01-a' })).toContainText('Groups edge, emergency, production');
    await edit.close();
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Refresh preview' })).toBeVisible();
    await page.getByRole('button', { name: 'Refresh preview' }).click();
    await expect(proposed).toContainText('edge, emergency, production → edge, emergency, maintenance, production');
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Added group memberships to 1 saved host.' })).toBeVisible();
    await expect(host).toContainText('SSH port 2223');
    await expect(host).toContainText('Managed SSH credential required');
    await page.getByText('Updated group memberships', { exact: true }).click();
    await page.getByRole('link', { name: 'View host import history' }).click();
    const hostImports = page.getByRole('listitem').filter({ hasText: 'Ansible inventory imported' });
    await expect(hostImports).toHaveCount(2);
    const groupsImport = hostImports.filter({ hasText: 'groups updated on 1 saved host' });
    await expect(groupsImport).toHaveCount(1);
    const hostCsv = await page.request.get(page.url() + '&format=csv');
    expect(await hostCsv.text()).toContain('groups updated on 1 saved host');
    await groupsImport.getByRole('link', { name: 'View import receipt' }).click();
    await page.getByText('Updated group memberships', { exact: true }).click();
    await expect(page.getByText('edge, emergency, production → edge, emergency, maintenance, production')).toBeVisible();
    await page.getByRole('link', { name: 'Open discovery checklist', exact: true }).click();
    const receiptUrl = page.url();
    expect(new URL(receiptUrl).searchParams.get('discovery_import')).toMatch(/^[a-f0-9]{32}$/);
    const checklist = page.getByRole('region', { name: 'Inventory discovery', exact: true });
    await expect(checklist.getByRole('link', { name: 'Set up web01-a.example.invalid', exact: true })).toBeVisible();
    await expect(checklist.getByText('web01-b.example.invalid', { exact: true })).toHaveCount(0);
    await expect(checklist.getByText('web03-a.example.invalid', { exact: true })).toHaveCount(0);
    await checklist.getByRole('button', { name: 'Search connections' }).click();
    await expect(page).toHaveURL(receiptUrl);
    await checklist.getByRole('link', { name: 'Set up web01-a.example.invalid', exact: true }).click();
    const setup = page.getByRole('region', { name: 'Set up web01-a.example.invalid', exact: true });
    await setup.getByRole('link', { name: 'Configure SSH credential', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Edit Linux host' })).toBeVisible();
    expect(new URL(page.url()).searchParams.get('discovery_import')).toBe(new URL(receiptUrl).searchParams.get('discovery_import'));
    await page.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
    await page.getByRole('button', { name: 'Save and continue setup', exact: true }).click();
    await expect(setup).toContainText('Inventory collection is queued or running.');
    expect(new URL(page.url()).searchParams.get('discovery_import')).toBe(new URL(receiptUrl).searchParams.get('discovery_import'));
    await page.getByRole('link', { name: 'Back to discovery checklist', exact: true }).click();
    await expect(page).toHaveURL(receiptUrl);
});

test('assigns credentials and scans hosts from one Ansible import', async ({ native, page }, testInfo) => {
    test.setTimeout(90_000);
    await bootstrap(page, native);
    const ssh = await native.stubLinuxSsh();
    await ssh.reportAlpineForPeer();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only\n[peer.example.test]:2222 ssh-ed25519 fixture-peer',
    }, 'shared-ssh');
    await configureVault(page, native, vault);
    async function importHosts(...hosts) {
        await page.goto(native.origin + '/settings/linux-hosts#ansible-inventory');
        await page.getByLabel('Ansible inventory file').setInputFiles({
            name: 'hosts.yaml', mimeType: 'text/plain',
            buffer: Buffer.from('all:\n  vars: { ansible_user: fixture, ansible_port: 2222 }\n  hosts:\n'
                + hosts.map(host => '    ' + host + ': null\n').join('')),
        });
        await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
        await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
        await expect(page.getByRole('status').filter({ hasText: /Imported \d Linux hosts?\./ })).toBeVisible();
    }

    await importHosts('other.example.invalid');
    const other = page.locator('.asset-row').filter({ hasText: 'other.example.invalid' });
    const edit = await other.getByRole('link', { name: 'Configure SSH credential' }).getAttribute('href');
    const unrelatedId = new URL(edit, native.origin).searchParams.get('edit');
    await importHosts('vm.example.test', 'peer.example.test');
    const receipt = new URL(page.url()).searchParams.get('import');
    await page.getByRole('link', { name: 'Review hosts missing SSH credentials (2)', exact: true }).click();
    await page.getByRole('link', { name: 'Assign SSH credentials to imported hosts', exact: true }).click();
    await expect(other).toHaveCount(0);
    const assignment = page.getByRole('form', { name: 'Assign SSH credentials to Ansible hosts' });
    await page.getByRole('button', { name: 'Select 2 eligible hosts', exact: true }).click();
    await assignment.getByLabel('SSH credential for selected hosts').fill('fixture:shared-ssh');
    const fields = await assignment.evaluate(form => Object.fromEntries(new FormData(form)));
    expect(fields.refresh_import).toBe(receipt);
    const rejected = await page.request.post(page.url(), { form: {
        ...fields, action: 'linux_group_assign_credential', refresh_hosts: fields.refresh_hosts + ',' + unrelatedId,
    } });
    expect(rejected.status()).toBe(422);
    await assignment.getByRole('button', { name: 'Assign SSH credential to 2 hosts', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Assigned SSH credentials to 2 hosts.' })).toBeVisible();
    expect(new URL(page.url()).searchParams.get('host_import')).toBe(receipt);
    await expect(page.getByLabel('Needs SSH credential')).not.toBeChecked();
    const assignedUrl = page.url();
    await page.getByRole('link', { name: 'View credential assignment', exact: true }).click();
    const event = page.getByRole('listitem').filter({ hasText: 'Ansible import SSH credential assignment' });
    await expect(event).toContainText('browser-admin');
    await expect(event).toContainText('Assigned SSH credential to 2 hosts');
    await expect(event.getByRole('link', { name: 'View import receipt', exact: true })).toHaveAttribute('href', new RegExp('import=' + receipt));
    await expect(event).not.toContainText('fixture:shared-ssh');
    await page.goto(native.origin + edit);
    await expect(page.getByLabel('Managed SSH credential reference')).toHaveValue('');
    const worker = native.startWorker();
    const settings = native.origin + '/settings/worker-pools';
    const defaultPool = page.getByRole('region', { name: 'Default', exact: true });
    await expect.poll(async () => {
        await page.goto(settings);
        return defaultPool.getByRole('link').count();
    }, { timeout: 15_000 }).toBe(1);
    const workerLink = await defaultPool.getByRole('link').getAttribute('href');
    const workerId = new URL(workerLink, native.origin).searchParams.get('worker_installation');
    const create = page.getByRole('region', { name: 'Create a worker pool' });
    await create.getByLabel('Pool name').fill('Private Linux fleet');
    await create.getByRole('button', { name: 'Create pool' }).click();
    const pool = page.getByRole('region', { name: 'Private Linux fleet', exact: true });
    const poolId = await pool.locator('input[name=pool]').first().inputValue();
    await pool.getByLabel('Worker installation').selectOption(workerId);
    await pool.getByRole('button', { name: 'Enroll worker' }).click();
    await expect(pool.locator('a[href*="worker_installation="]')).toHaveAttribute('href', new RegExp(workerId));
    await worker.stop();
    const otherDirectory = testInfo.outputPath('unassigned-worker');
    await mkdir(otherDirectory, { recursive: true });
    const options = testInfo.project.metadata.database === 'sqlite' ? ['--identity-file', 'worker-id'] : [];
    native.startWorker({}, otherDirectory, options);
    await expect.poll(async () => {
        await page.goto(settings);
        return defaultPool.getByRole('link').count();
    }, { timeout: 15_000 }).toBe(1);
    await page.goto(assignedUrl);
    const inventory = page.getByRole('form', { name: 'Collect inventory for the Ansible import', exact: true });
    const collect = inventory.getByRole('button', { name: 'Collect inventory for 2 hosts', exact: true });
    const scan = inventory.getByRole('button', { name: 'Scan packages on 2 hosts', exact: true });
    const selected = await inventory.evaluate(form => Object.fromEntries(new FormData(form)));
    expect(selected.refresh_import).toBe(receipt);
    expect((await page.request.post(page.url(), { form: {
        ...selected, action: 'linux_group_inventory_refresh', refresh_hosts: selected.refresh_hosts + ',' + unrelatedId,
    } })).status()).toBe(422);
    await inventory.getByLabel('Pool for this fleet request').selectOption(poolId);
    await collect.click();
    await expect(page.getByRole('status').filter({ hasText: 'Queued inventory collection for 2 hosts.' })).toBeVisible();
    expect(new URL(page.url()).searchParams.get('host_import')).toBe(receipt);
    const inventoryUrl = page.url();
    await page.getByRole('link', { name: 'View queued import request', exact: true }).click();
    const inventoryEvent = page.getByRole('listitem').filter({ hasText: 'Ansible import inventory refresh' });
    await expect(inventoryEvent).toContainText('browser-admin');
    await expect(inventoryEvent).toContainText('Worker pool ' + poolId);
    await expect(inventoryEvent.getByRole('link', { name: 'View import receipt', exact: true })).toBeVisible();
    await page.goto(settings);
    await expect(pool.getByRole('status')).toHaveText('No eligible worker online · 2 ready · 0 running');
    const fleetQueue = await page.context().newPage();
    await fleetQueue.goto(native.origin + '/app/queue#inventory-jobs');
    const waiting = fleetQueue.locator('#inventory-jobs').getByRole('row').filter({ hasText: 'Private Linux fleet' });
    await expect(waiting.getByText('No eligible worker online', { exact: false })).toHaveCount(2);
    await fleetQueue.close();
    await page.goto(inventoryUrl);
    native.startWorker();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return (await scan.count()) === 1 && await scan.isEnabled();
    }, { timeout: 15_000 }).toBe(true);
    const collectionAudit = await page.context().newPage();
    await collectionAudit.goto(native.origin + '/settings/audit?kind=linux_inventory_collection');
    const collected = collectionAudit.getByRole('listitem').filter({ hasText: /Linux inventory collection.*Completed.*worker/s });
    await expect(collected).toHaveCount(2);
    for (const event of await collected.all()) {
        await expect(event).toContainText('Worker pool ' + poolId);
        await expect(event).toContainText('Worker installation ' + workerId);
    }
    await collectionAudit.close();
    await inventory.getByLabel('Pool for this fleet request').selectOption(poolId);
    await scan.click();
    await expect(page.getByRole('status').filter({ hasText: 'Queued package scans for 2 hosts.' })).toBeVisible();
    const scanUrl = page.url();
    await page.getByRole('link', { name: 'Import package scan audit', exact: true }).click();
    const scanEvent = page.getByRole('listitem').filter({ hasText: 'Ansible import package scan' });
    await expect(scanEvent).toContainText('browser-admin');
    await expect(scanEvent).toContainText('Worker pool ' + poolId);
    await expect(scanEvent.getByRole('link', { name: 'View import receipt', exact: true })).toBeVisible();
    for (const host of ['vm.example.test', 'peer.example.test']) {
        const job = await scanEvent.getByRole('link', { name: 'View package scan history for ' + host, exact: true }).getAttribute('href');
        const scanPage = await page.context().newPage();
        await scanPage.goto(native.origin + job);
        await expect.poll(async () => {
            await reloadDashboard(scanPage);
            return scanPage.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Completed.*worker/s }).count();
        }, { timeout: 15_000 }).toBe(1);
        const completed = scanPage.getByRole('listitem').filter({ hasText: /On-demand asset scan.*Completed.*worker/s });
        await expect(completed).toContainText('Worker pool ' + poolId);
        await expect(completed).toContainText('Worker installation ' + workerId);
        await scanPage.close();
    }
    await page.goto(settings);
    const poolHistory = await pool.getByRole('link', { name: 'View pool activity in Audit' }).getAttribute('href');
    const download = await pool.getByRole('link', { name: 'Download pool activity CSV' }).getAttribute('href');
    const report = await page.request.get(native.origin + download);
    expect(report.ok()).toBeTruthy();
    const records = (await report.text()).trimEnd().split('\r\n');
    const routed = records.filter(record => record.includes('Worker pool ' + poolId));
    expect(routed.filter(record => record.includes('Queued inventory for 2 hosts')
        || record.includes('Queued package scans for 2 hosts'))).toHaveLength(2);
    expect(routed.filter(record => record.includes('Queued · Worker pool'))).toHaveLength(4);
    expect(routed.filter(record => record.includes('Completed · Worker installation ' + workerId))).toHaveLength(4);
    await page.goto(native.origin + poolHistory);
    await expect(page.getByRole('listitem').filter({ hasText: 'Ansible import package scan' })).toHaveCount(1);
    await expect(page.getByRole('listitem').filter({ hasText: 'Ansible import SSH credential assignment' })).toHaveCount(0);
    await page.goto(scanUrl);
    await page.getByText('Schedule package scans for selected hosts', { exact: true }).click();
    const schedule = page.getByRole('form', { name: 'Schedule package scans for selected hosts', exact: true });
    await schedule.getByLabel('Import package scan interval in minutes').fill('120');
    const scheduleFields = await schedule.evaluate(form => Object.fromEntries(new FormData(form)));
    const intervals = JSON.parse(scheduleFields.previous_scan_intervals);
    expect(Object.values(intervals)).toEqual([0, 0]);
    expect((await page.request.post(page.url(), { form: {
        ...scheduleFields, action: 'linux_group_scan_schedule', refresh_hosts: scheduleFields.refresh_hosts + ',' + unrelatedId,
        previous_scan_intervals: JSON.stringify({ ...intervals, [unrelatedId]: 0 }),
    } })).status()).toBe(422);
    await schedule.getByRole('button', { name: 'Save scan schedule for 2 hosts', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Saved package scan schedules for 2 hosts.' })).toBeVisible();
    await expect(page.getByText('Scheduled every 120 minutes', { exact: false })).toHaveCount(2);
    const scheduledUrl = page.url();
    await page.getByRole('link', { name: 'View import scan schedule', exact: true }).click();
    const scheduleEvent = page.getByRole('listitem').filter({ hasText: 'Ansible import scan schedule changed' });
    await expect(scheduleEvent).toContainText('Scheduled scans every 120 minutes on 2 hosts');
    await expect(scheduleEvent.getByRole('link', { name: 'View import receipt', exact: true })).toBeVisible();
    await page.goto(scheduledUrl);
    await page.getByText('Rotate SSH credentials for selected hosts', { exact: true }).click();
    const rotation = page.getByRole('form', { name: 'Rotate SSH credentials for selected hosts', exact: true });
    await rotation.getByLabel('Replacement SSH credential').fill('fixture:rotated-ssh');
    const rotationFields = await rotation.evaluate(form => Object.fromEntries(new FormData(form)));
    expect(rotationFields.refresh_import).toBe(receipt);
    expect((await page.request.post(page.url(), { form: {
        ...rotationFields, action: 'linux_group_assign_credential', previous_credential: 'fixture:stale-ssh',
    } })).status()).toBe(422);
    await rotation.getByRole('button', { name: 'Rotate SSH credential', exact: true }).click();
    await expect(page.getByRole('status').filter({ hasText: 'Rotated SSH credentials for 2 hosts.' })).toBeVisible();
    await expect(page.getByText('Scheduled every 120 minutes', { exact: false })).toHaveCount(2);
    await page.getByRole('link', { name: 'View credential rotation', exact: true }).click();
    const rotationEvent = page.getByRole('listitem').filter({ hasText: 'Rotated SSH credential on 2 hosts' });
    await expect(rotationEvent).toContainText('browser-admin');
    await expect(rotationEvent.getByRole('link', { name: 'View import receipt', exact: true })).toBeVisible();
    await expect(rotationEvent).not.toContainText('fixture:rotated-ssh');
    await rotationEvent.getByRole('link', { name: 'View configuration history for vm.example.test', exact: true }).click();
    await expect(page.getByRole('listitem').filter({ hasText: 'Updated · SSH credential' }).first()).toContainText('browser-admin');
});

test('import Ansible inventory without replacing existing SSH connections', async ({ native, page }) => {
    await bootstrap(page, native);
    await page.goto(native.origin + '/settings/getting-started');
    const firstScan = page.getByRole('region', { name: 'Run your first inventory scan' });
    await firstScan.getByRole('link', { name: 'Start with Ansible inventory', exact: true }).click();
    await expect(page).toHaveURL(native.origin + '/settings/linux-hosts#ansible-inventory');
    await expect(page.getByText('The worker needs SSH and Trivy.', { exact: false })).toBeVisible();

    const upload = async (name, buffer) => {
        await page.getByLabel('Ansible inventory file').setInputFiles({
            name, mimeType: 'text/plain', buffer: Buffer.from(buffer),
        });
        await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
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
      vars: { ansible_user: parent-user, ansible_port: 2200 }
      hosts:
        alpha: null
      children:
        frontend:
          vars: { ansible_user: fixture, ansible_port: 2222 }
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
    const preview = page.getByRole('region', { name: 'Inventory import preview' });
    await expect(preview).toContainText('1 new, 0 already recorded, 1 unsupported or incomplete.');
    await expect(preview).toContainText('fixture@web-1.example.invalid');
    await expect(preview.getByRole('listitem').filter({ hasText: 'alpha' })).toContainText('port 2222');
    await preview.getByText('Why hosts were skipped', { exact: true }).click();
    await expect(preview.getByRole('listitem').filter({ hasText: /transport other than SSH/ })).toContainText('local');
    await expect(page.locator('.asset-row').filter({ hasText: 'alpha' })).toHaveCount(0);
    const importHistory = page.getByRole('region', { name: 'Recent Ansible imports' });
    await expect(importHistory).toHaveCount(0);
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByText('Imported 1 Linux host. 0 already existed and 1 had unsupported or incomplete SSH settings.')).toBeVisible();
    await expect(importHistory).toContainText('browser-admin · 1 added, 0 already recorded, 1 skipped');
    await expect(page.getByRole('link', { name: 'Open discovery checklist' })).toHaveAttribute('href',
        '/settings/getting-started?discovery_group=web#getting-started-discovery');
    const alpha = page.locator('.asset-row').filter({ hasText: 'alpha' });
    await expect(alpha).toContainText('fixture@web-1.example.invalid');
    await expect(alpha).toContainText('Groups frontend, web');
    await expect(page.getByText('excluded', { exact: true })).toHaveCount(0);

    await upload('inventory.json', JSON.stringify({
        _meta: { hostvars: {
            alias: { ansible_host: 'WEB-1.example.invalid', ansible_user: 'fixture', ansible_port: 2222 },
            beta: { ansible_host: 'vm.example.test', ansible_user: 'fixture', ansible_port: 2222 },
            gamma: { ansible_host: 'backend-2.example.invalid', ansible_user: 'fixture' },
        } },
        all: { children: ['web', 'backend'] },
        web: { hosts: ['alias', 'beta'] },
        backend: { hosts: ['gamma'] },
    }));
    await expect(preview).toContainText('2 new, 1 already recorded, 0 unsupported or incomplete.');
    await preview.getByLabel('Preview inventory group').selectOption('web');
    await expect(preview).toContainText('1 new, 1 already recorded, 0 unsupported or incomplete.');
    await expect(preview).toContainText('1 new host needs an SSH credential reference.');
    await preview.getByText('Why hosts were already recorded', { exact: true }).click();
    const alias = preview.getByRole('listitem').filter({ hasText: 'SSH destination already in use' });
    await expect(alias).toContainText('alias');
    await expect(alias).toContainText('port 2222');
    const [savedHost] = await Promise.all([
        page.waitForEvent('popup'),
        alias.getByRole('link', { name: /Review host at this destination/ }).click(),
    ]);
    await expect(savedHost.getByLabel('Name', { exact: true })).toHaveValue('alpha');
    await savedHost.close();
    await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
    await expect(page.getByText('Imported 1 Linux host. 1 already existed and 0 had unsupported or incomplete SSH settings.')).toBeVisible();
    await expect(importHistory.getByRole('listitem')).toHaveCount(2);
    await expect(importHistory).toContainText('1 without an SSH credential reference at import');
    const secondImport = importHistory.getByRole('listitem').filter({ hasText: '1 added, 1 already recorded' });
    const auditHref = await secondImport.getByRole('link', { name: 'View import audit' }).getAttribute('href');
    const auditPage = await page.context().newPage();
    await auditPage.goto(native.origin + auditHref);
    await expect(auditPage.getByRole('listitem').filter({ hasText: 'Ansible inventory imported' })).toHaveCount(1);
    await expect(auditPage.getByRole('listitem').filter({ hasText: 'Ansible inventory imported' })).toContainText('1 added, 1 existing, 0 skipped');
    const csvHref = await auditPage.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    const csv = await auditPage.request.get(native.origin + csvHref);
    expect(csv.ok()).toBeTruthy();
    const csvText = await csv.text();
    expect(csvText).toContain('1 added, 1 existing, 0 skipped');
    expect(csvText).not.toContain('1 added, 0 existing, 1 skipped');
    await auditPage.close();
    const checklist = await page.getByRole('link', { name: 'Open discovery checklist' }).getAttribute('href');
    expect(checklist).toBe('/settings/getting-started?discovery_group=web#getting-started-discovery');
    const discoveryPage = await page.context().newPage();
    await discoveryPage.goto(native.origin + checklist);
    const discovery = discoveryPage.getByRole('region', { name: 'Inventory discovery' });
    await expect(discovery.getByText('alpha', { exact: true })).toBeVisible();
    await expect(discovery.getByText('beta', { exact: true })).toBeVisible();
    await discoveryPage.close();
    await expect(page.getByRole('link', { name: 'Review hosts missing SSH credentials (1)' })).toBeVisible();
    await reloadDashboard(page);
    const resumeDiscovery = await secondImport.getByRole('link', { name: 'Resume discovery' }).getAttribute('href');
    expect(resumeDiscovery).toBe('/settings/getting-started?discovery_group=web#getting-started-discovery');
    await secondImport.getByRole('link', { name: 'Review group hosts missing SSH credentials' }).click();
    const beta = page.locator('.asset-row').filter({ hasText: 'beta' });
    await expect(beta).toContainText('Managed SSH credential required');
    await expect(beta.getByRole('button', { name: 'Collect inventory' })).toBeDisabled();
    await expect(beta.getByRole('link', { name: 'Configure SSH credential' })).toBeVisible();
    const hostFilters = page.getByRole('search', { name: 'Filter saved Linux hosts' });
    await expect(hostFilters.getByLabel('Needs SSH credential')).toBeChecked();
    await expect(hostFilters.getByLabel('Ansible group')).toHaveValue('web');
    await expect(alpha).toHaveCount(0);
    await hostFilters.getByLabel('Needs SSH credential').uncheck();
    await hostFilters.getByLabel('Ansible group').selectOption('frontend');
    await expect(alpha).toBeVisible();
    await expect(beta).toHaveCount(0);
    await hostFilters.getByLabel('Needs SSH credential').check();
    await expect(page.getByText('No Linux hosts match these filters.')).toBeVisible();
    await hostFilters.getByLabel('Ansible group').selectOption('web');
    await expect(beta).toBeVisible();
    await expect(alpha).toHaveCount(0);
    await hostFilters.getByLabel('Find Linux host').fill('web-1.example.invalid');
    await expect(page.getByText('No Linux hosts match these filters.')).toBeVisible();
    await hostFilters.getByLabel('Needs SSH credential').uncheck();
    await expect(alpha).toBeVisible();
    await reloadDashboard(page);
    await expect(hostFilters.getByLabel('Ansible group')).toHaveValue('web');
    await expect(hostFilters.getByLabel('Find Linux host')).toHaveValue('web-1.example.invalid');
    await expect(page.getByText('alias', { exact: true })).toHaveCount(0);

    await alpha.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('SSH port', { exact: true })).toHaveValue('2222');
    await expect(page.getByLabel('Managed SSH credential reference', { exact: true })).toHaveValue('vault:alpha-ssh');
    await page.getByRole('button', { name: 'Save host', exact: true }).click();
    await expect(hostFilters.getByLabel('Ansible group')).toHaveValue('web');
    await expect(hostFilters.getByLabel('Find Linux host')).toHaveValue('web-1.example.invalid');
    await expect(beta).toHaveCount(0);

    await native.stubLinuxSsh();
    const vault = await native.startVaultBundle({
        private_key: '-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-only',
        known_hosts: '[vm.example.test]:2222 ssh-ed25519 fixture-only',
    }, 'ssh');
    await configureVault(page, native, vault);
    native.startWorker();
    await page.goto(native.origin + checklist);
    const discoveryFilters = page.getByRole('form', { name: 'Filter discovery connections' });
    await expect(discoveryFilters.getByLabel('Ansible group')).toHaveValue('web');
    await discoveryFilters.getByLabel('Ansible group').selectOption('frontend');
    await discoveryFilters.getByLabel('Needs a credential reference').uncheck();
    await discoveryFilters.getByRole('button', { name: 'Search connections' }).click();
    await expect(page.getByRole('link', { name: 'Set up alpha', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Set up beta', exact: true })).toHaveCount(0);
    await page.goto(native.origin + resumeDiscovery);
    await expect(discoveryFilters.getByLabel('Needs a credential reference')).not.toBeChecked();
    await expect(page.getByRole('link', { name: 'Set up alpha', exact: true })).toBeVisible();
    await page.getByRole('link', { name: 'Set up beta', exact: true }).click();
    const betaId = new URL(page.url()).searchParams.get('connection');
    expect(betaId).toMatch(/^[a-f0-9]{64}$/);
    const setup = page.getByRole('region', { name: 'Set up beta' });
    await setup.getByRole('link', { name: 'Configure SSH credential' }).click();
    await expect(page.getByLabel('SSH destination')).toHaveValue('fixture@vm.example.test');
    await expect(page.getByLabel('SSH port', { exact: true })).toHaveValue('2222');
    await page.getByLabel('Managed SSH credential reference', { exact: true }).fill('missing:ssh');
    await page.getByRole('button', { name: 'Save and continue setup', exact: true }).click();
    const repair = setup.getByRole('link', { name: 'Review SSH host settings' });
    await expect(repair).toBeVisible({ timeout: 15000 });
    await expect(setup.getByRole('link', { name: 'View discovery job in Queue' })).toBeVisible();
    await repair.click();
    await expect(page.getByLabel('Managed SSH credential reference', { exact: true })).toHaveValue('missing:ssh');
    await page.getByLabel('Managed SSH credential reference', { exact: true }).fill('fixture:ssh');
    await page.getByRole('button', { name: 'Save and continue setup', exact: true }).click();
    await expect(page).toHaveURL(native.origin + '/settings/getting-started?connection=' + betaId + '&discovery_group=web#getting-started-discovery/' + betaId);
    await expect.poll(async () => {
        await reloadDashboard(page);
        return setup.getByRole('button', { name: 'Scan installed packages', exact: true }).count();
    }, { timeout: 15000 }).toBe(1);
    await setup.getByRole('button', { name: 'Scan installed packages', exact: true }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByRole('link', { name: 'View scan findings for fixture@vm.example.test' }).count();
    }, { timeout: 15000 }).toBe(1);
    const findings = await page.getByRole('link', { name: 'View scan findings for fixture@vm.example.test' }).getAttribute('href');
    const asset = new URL(findings, native.origin).pathname.split('/').pop();
    await page.getByRole('link', { name: 'Back to discovery checklist' }).click();
    await expect(page).toHaveURL(native.origin + resumeDiscovery);
    await expect(discoveryFilters.getByLabel('Ansible group')).toHaveValue('web');
    await expect(page.getByRole('link', { name: 'Set up alpha', exact: true })).toBeVisible();
    await page.goto(native.origin + '/settings/audit?kind=on_demand_asset_scan&target=' + asset);
    const queued = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Queued' });
    const completed = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' });
    await expect(queued).toHaveCount(1);
    await expect(queued).toContainText('browser-admin');
    const job = (await queued.textContent()).match(/Job (\d+)/)[1];
    await expect(completed).toHaveCount(1);
    await expect(completed).toContainText('Job ' + job);
    await expect(completed).toContainText('worker');

    await page.goto(native.origin + checklist);
    const filters = page.getByRole('form', { name: 'Filter discovery connections' });
    await filters.getByLabel('Needs a credential reference').uncheck();
    await filters.getByRole('button', { name: 'Search connections' }).click();
    await page.getByRole('link', { name: 'Set up alpha', exact: true }).click();
    await expect(page.getByRole('region', { name: 'Set up alpha' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'View scan findings for fixture@vm.example.test' })).toHaveCount(0);
    await page.goto(native.origin + '/settings/getting-started?connection=' + betaId + '#getting-started-discovery/' + betaId);
    await expect(page.getByRole('link', { name: 'View scan findings for fixture@vm.example.test' })).toHaveAttribute('href', new RegExp('^/assets/' + asset + '\\?'));
});

test('rejects a stale Ansible preview when the matching saved host changes', async ({ native, page }) => {
    await bootstrap(page, native);
    const url = native.origin + '/settings/linux-hosts';
    const settings = await page.context().newPage();
    try {
        for (const [name, destination] of [['Original match', 'first'], ['Replacement match', 'second']]) {
            await settings.goto(url);
            await settings.getByLabel('Name', { exact: true }).fill(name);
            await settings.getByLabel('SSH destination').fill('operator@' + destination + '.example.invalid');
            await settings.getByLabel('Managed SSH credential reference').fill('fixture:ssh');
            await settings.getByRole('button', { name: 'Save host', exact: true }).click();
            await expect(settings.locator('.asset-row').filter({ hasText: name })).toBeVisible();
        }
        await page.goto(url + '#ansible-inventory');
        await page.getByLabel('Ansible inventory file').setInputFiles({ name: 'inventory.yaml', mimeType: 'text/plain', buffer: Buffer.from(`
all:
  vars: { ansible_user: operator }
  hosts:
    alias: { ansible_host: first.example.invalid }
    fresh: { ansible_host: fresh.example.invalid }
`) });
        await page.getByRole('button', { name: 'Preview inventory', exact: true }).click();
        const preview = page.getByRole('region', { name: 'Inventory import preview' });
        await expect(preview).toContainText('1 new, 1 already recorded');
        await preview.getByText('Why hosts were already recorded', { exact: true }).click();
        const review = preview.getByRole('link', { name: /Review host at this destination/ });
        const original = await review.getAttribute('href');
        for (const [name, destination] of [['Original match', 'third'], ['Replacement match', 'first']]) {
            await settings.locator('.asset-row').filter({ hasText: name }).getByRole('link', { name: 'Edit', exact: true }).click();
            await expect(settings.getByLabel('Name', { exact: true })).toHaveValue(name);
            await settings.getByLabel('SSH destination').fill('operator@' + destination + '.example.invalid');
            await settings.getByRole('button', { name: 'Save host', exact: true }).click();
            await expect(settings.locator('.asset-row').filter({ hasText: name })).toContainText(destination + '.example.invalid');
        }
        await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
        await expect(page.getByRole('alert')).toContainText('The saved host inventory changed.');
        await settings.reload();
        await expect(settings.getByRole('heading', { name: 'Saved Linux hosts' })).toBeVisible();
        await expect(settings.locator('.asset-row').filter({ hasText: 'fresh.example.invalid' })).toHaveCount(0);
        await page.getByRole('button', { name: 'Refresh preview', exact: true }).click();
        await expect(preview).toContainText('1 new, 1 already recorded');
        if (!(await review.isVisible())) await preview.getByText('Why hosts were already recorded', { exact: true }).click();
        await expect(review).not.toHaveAttribute('href', original);
        await page.getByRole('button', { name: 'Import inventory', exact: true }).click();
        await expect(page.getByText(/^Imported 1 Linux host/)).toBeVisible();
    } finally {
        await settings.close();
    }
});

test('refreshes a stale Ansible preview without uploading the file again', async ({ native, page }) => {
    await bootstrap(page, native);
    const url = native.origin + '/settings/linux-hosts#ansible-inventory';
    const upload = { name: 'fleet.yaml', mimeType: 'text/plain',
        buffer: Buffer.from('all:\n  hosts:\n    server.example.invalid:\n      ansible_user: fixture\n') };
    const preview = async tab => {
        await tab.goto(url);
        await tab.getByLabel('Ansible inventory file').setInputFiles(upload);
        await tab.getByRole('button', { name: 'Preview inventory', exact: true }).click();
        await expect(tab.getByRole('region', { name: 'Inventory import preview' })).toContainText('1 new');
    };
    await preview(page);
    const other = await page.context().newPage();
    try {
        await preview(other);
        await other.getByRole('button', { name: 'Import inventory', exact: true }).click();
        await expect(other.getByText(/^Imported 1 Linux host/)).toBeVisible();
    } finally {
        await other.close();
    }
    const confirm = page.getByRole('button', { name: 'Import inventory', exact: true });
    await confirm.click();
    await expect(page.getByRole('alert')).toContainText('The saved host inventory changed.');
    await expect(confirm).toBeDisabled();
    await page.getByRole('button', { name: 'Refresh preview', exact: true }).click();
    await expect(page.getByRole('region', { name: 'Inventory import preview' })).toContainText('0 new, 1 already recorded');
    await expect(confirm).toBeDisabled();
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

    const workerWithoutDocker = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain("Docker CLI could not be found in the worker's PATH.");
    await expect(settings.getByRole('button', { name: 'Retry discovery', exact: true })).toBeEnabled();
    await settings.getByRole('link', { name: 'View discovery job for Docker fixture scope' }).click();
    await expect(page).toHaveURL(url => Boolean(url.searchParams.get('inventory_connection')));
    await expect(page.locator('#inventory-jobs')).toContainText("Docker CLI could not be found in the worker's PATH.");
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Set up Docker fixture scope', exact: true }).click();
    const setup = page.getByRole('region', { name: 'Set up Docker fixture scope' });
    await expect(setup).toContainText("Docker CLI could not be found in the worker's PATH.");
    await setup.getByRole('link', { name: 'View discovery job in Queue' }).click();
    await expect(page.locator('#inventory-jobs')).toContainText("Docker CLI could not be found in the worker's PATH.");
    await page.goBack();
    await workerWithoutDocker.stop();

    const dockerConfig = testInfo.outputPath('docker-config');
    await mkdir(dockerConfig, { recursive: true });
    execFileSync('docker', ['--config', dockerConfig, 'context', 'create', 'fixture-offline',
        '--docker', 'host=unix:///tmp/patchrocket-offline-' + randomBytes(8).toString('hex') + '.sock']);
    const worker = native.startWorker({ DOCKER_CONFIG: dockerConfig });
    const retryDiscovery = setup.getByRole('button', { name: 'Retry discovery', exact: true });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return retryDiscovery.count();
    }, { timeout: 15_000 }).toBe(1);
    await retryDiscovery.click();
    await page.goto(native.origin + '/settings/docker-hosts');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain('1 Docker container inventoried.');

    const inventory = await settings.getByRole('link', { name: 'View inventory' }).getAttribute('href');
    await page.goto(native.origin + '/app/queue?inventory_q=Docker+fixture+scope#inventory-jobs');
    const job = page.getByRole('row').filter({ hasText: 'Docker fixture scope' });
    await expect(job).toContainText('Complete');
    await expect(job).toContainText('1 Docker container inventoried.');
    const daemon = execFileSync('docker', ['--context', 'default', 'info', '--format', '{{.ID}}'], { encoding: 'utf8' }).trim();
    await page.goto(native.origin + '/assets?' + new URLSearchParams({ kind: 'docker', q: daemon }));
    const daemonRow = page.getByRole('row').filter({ hasText: daemon });
    await expect(daemonRow).toContainText('Docker daemon ID');
    await daemonRow.getByRole('link', { name: 'default', exact: true }).click();
    await expect(page).toHaveURL(url => url.pathname === inventory);
    await expect(page.getByRole('region', { name: 'Asset details' })).toContainText(daemon);
    await page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: container.name }).click();
    await expect(page.getByRole('heading', { name: container.name, exact: true })).toBeVisible();
    await expect(page.getByText(container.digest, { exact: true }).first()).toBeVisible();
    await page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: 'postgres:16-alpine' }).click();
    await expect(page.getByRole('heading', { name: 'postgres:16-alpine', exact: true })).toBeVisible();
    await expect(page.getByRole('region', { name: 'Asset details' })).toContainText(daemon);
    const imageAssetUrl = page.url();

    await page.goto(native.origin + '/settings/docker-hosts');
    await settings.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Container label filter')).toHaveValue(container.label);
    await page.getByLabel('Docker context').fill('patchrocket-missing-context-' + container.name);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain('The worker could not read the Docker context.');
    await expect(settings.getByRole('link', { name: 'View inventory' })).toHaveCount(0);
    await page.goto(native.origin + inventory);
    await expect(page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: container.name })).toBeVisible();

    await page.goto(native.origin + '/app/queue?inventory_q=Docker+fixture+scope#inventory-jobs');
    await expect(job).toContainText('Failed');
    await job.getByRole('link', { name: 'Review discovery for Docker fixture scope' }).click();
    await expect(page.getByRole('link', { name: 'Edit Docker fixture scope' })).toHaveAttribute('href', /^\/settings\/docker-hosts\?edit=/);
    await page.getByRole('link', { name: 'Edit Docker fixture scope' }).click();
    await page.getByLabel('Docker context').fill('fixture-offline');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain('The worker could not list containers in the Docker context.');
    await settings.getByRole('link', { name: 'Edit', exact: true }).click();
    await page.getByLabel('Docker context').clear();
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await settings.textContent();
    }, { timeout: 15_000 }).toContain('1 Docker container inventoried.');
    await expect(settings.getByRole('link', { name: 'View inventory' })).toHaveAttribute('href', inventory);
    await page.goto(native.origin + inventory);
    await expect(page.getByRole('region', { name: 'Related assets' }).getByRole('link', { name: container.name })).toBeVisible();

    await worker.stop();
    const overriddenWorker = native.startWorker({ DOCKER_HOST: 'unix:///tmp/patchrocket-missing-daemon.sock' });
    await page.goto(native.origin + '/settings/docker-hosts');
    await settings.getByRole('button', { name: 'Discover', exact: true }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return settings.textContent();
    }, { timeout: 15_000 }).toContain('The worker has a DOCKER_HOST override. Select an explicit Docker context');
    await settings.getByRole('link', { name: 'Edit', exact: true }).click();
    await page.getByLabel('Docker context').fill('default');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return settings.textContent();
    }, { timeout: 15_000 }).toContain('1 Docker container inventoried.');
    await overriddenWorker.stop();
    const tools = testInfo.outputPath('docker-tools');
    await mkdir(tools, { recursive: true });
    await writeFile(join(tools, 'docker'), `#!/bin/sh
if [ "$3" = container ] && [ "$4" = ls ]; then
    awk 'BEGIN { for (i=1; i<=2050; i++) printf "%064x\\n", i }'
    exit
fi
if [ "$1" = --host ] && [ "$3" = info ]; then
    printf '%s\\n' fixture-different-daemon
    exit
fi
exec "$FIXTURE_REAL_DOCKER" "$@"
`, { mode: 0o700 });
    const differentDaemonWorker = native.startWorker({
        PATH: tools + ':' + process.env.PATH,
        FIXTURE_REAL_DOCKER: execFileSync('which', ['docker'], { encoding: 'utf8' }).trim(),
    });
    await page.goto(native.origin + '/settings/docker-hosts');
    await settings.getByRole('button', { name: 'Discover', exact: true }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return settings.textContent();
    }, { timeout: 15_000 }).toContain('Use a narrower label filter to discover up to 2,048 containers at a time.');
    await page.goto(imageAssetUrl);
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    const daemonMismatch = 'The worker’s Docker daemon differs from the recorded image observation.';
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.locator('main').textContent();
    }, { timeout: 15_000 }).toContain(daemonMismatch);
    await page.getByRole('link', { name: 'View scan audit history', exact: true }).click();
    await expect(page.getByRole('listitem').filter({ hasText: daemonMismatch })).toHaveCount(1);
    await differentDaemonWorker.stop();
    const scanWorker = native.startWorker();
    await page.goto(imageAssetUrl);
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByRole('link', { name: 'Download SBOM', exact: true }).count();
    }, { timeout: 15_000 }).toBe(1);
    await expect(page.getByText(daemonMismatch, { exact: true })).toHaveCount(0);
    const imageAssetId = new URL(imageAssetUrl).pathname.split('/').at(-1);
    await page.getByRole('link', { name: 'Audit scans for this daemon' }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('target') === imageAssetId
        && url.searchParams.get('scan_daemon') === daemon);
    await expect(page.getByRole('listitem').filter({ hasText: daemonMismatch })).toHaveCount(1);
    const expectedTarget = 'Docker context default · Expected daemon ' + daemon;
    await expect(page.getByRole('listitem').filter({ hasText: expectedTarget })).toHaveCount(4);
    await page.getByLabel('Docker daemon ID').fill(daemon);
    await page.getByRole('button', { name: 'Filter', exact: true }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('scan_daemon') === daemon);
    await expect(page.getByRole('listitem').filter({ hasText: expectedTarget })).toHaveCount(4);
    const auditCsv = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
    expect(new URL(auditCsv, native.origin).searchParams.get('scan_daemon')).toBe(daemon);
    const exported = await page.request.get(new URL(auditCsv, native.origin).href);
    const exportedScans = await exported.text();
    expect(exportedScans).toContain(daemonMismatch);
    expect(exportedScans).toContain(expectedTarget);
    await page.getByRole('link', { name: '← Image details', exact: true }).click();
    await expect(page).toHaveURL(new URL('/assets/' + imageAssetId + '#asset-details', native.origin).href);
    await page.goBack();
    await page.getByLabel('Docker daemon ID').fill('fixture-different-daemon');
    await page.getByRole('button', { name: 'Filter', exact: true }).click();
    await expect(page.getByText('No matching audit events.')).toBeVisible();

    const unlabeled = 'patchrocket-inventory-test:unlabeled-' + randomBytes(8).toString('hex');
    execFileSync('docker', ['image', 'import', '-', unlabeled], { input: Buffer.alloc(1024), timeout: 15_000 });
    try {
        const scan = await native.inventory('scan-image', unlabeled, '--context', 'default');
        expect(scan).toMatchObject({ status: 'queued', job: expect.any(Number) });
        await page.goto(native.origin + '/settings/audit?kind=on_demand_asset_scan&target=' + scan.job);
        const localScans = page.getByRole('listitem').filter({ hasText: expectedTarget });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return localScans.filter({ hasText: 'Completed' }).count();
        }).toBe(1);
        await expect(localScans.filter({ hasText: /Queued.*Local CLI/s })).toHaveCount(1);
    } finally {
        execFileSync('docker', ['image', 'rm', unlabeled], { timeout: 15_000 });
    }

    await scanWorker.stop();
    const dockerOnly = testInfo.outputPath('docker-only');
    await mkdir(dockerOnly, { recursive: true });
    await symlink(execFileSync('which', ['docker'], { encoding: 'utf8' }).trim(), join(dockerOnly, 'docker'));
    const workerWithoutTrivy = native.startWorker({ PATH: dockerOnly });
    await page.goto(imageAssetUrl);
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.locator('main').textContent();
    }, { timeout: 15_000 }).toContain('Trivy could not be found on the worker. Install Trivy and check the worker PATH.');
    await page.getByRole('link', { name: 'Inspect inventory worker tools' }).click();
    await expect(page).toHaveURL(/\/app\/queue\?worker_transport=jobs#workers$/);
    await expect(page.locator('#workers').getByText(/Missing on PATH:.*trivy/).first()).toBeVisible();
    await workerWithoutTrivy.stop();
    const assigned = native.startWorker({ DOCKER_CONFIG: dockerConfig });
    await page.goto(native.origin + '/settings/docker-hosts');
    await settings.getByRole('link', { name: 'Edit', exact: true }).click();
    const picker = page.getByLabel('Docker inventory worker');
    await expect.poll(async () => {
        await reloadDashboard(page);
        return picker.locator('option').count();
    }, { timeout: 15_000 }).toBe(2);
    const workerId = await picker.locator('option').nth(1).getAttribute('value');
    await picker.selectOption(workerId);
    await assigned.stop();
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect(settings).toContainText('queued');
    await expect(settings.getByRole('link', { name: 'Assigned Docker worker' }))
        .toHaveAttribute('href', '/app/queue?worker_installation=' + workerId + '#workers');
    if (testInfo.project.metadata.database === 'postgres') {
        const directory = testInfo.outputPath('wrong-docker-worker');
        await mkdir(directory, { recursive: true });
        const wrong = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' }, directory);
        const queue = await page.context().newPage();
        await expect.poll(async () => {
            await queue.goto(native.origin + '/app/queue#workers');
            return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
        }, { timeout: 15_000 }).toBe(1);
        await reloadDashboard(page);
        await expect(settings).toContainText('queued');
        await wrong.stop();
        await queue.close();
    }
    const placementAudit = await page.request.get(native.origin + '/settings/audit?kind=docker_inventory_worker&format=csv');
    const placementCsv = await placementAudit.text();
    expect(placementCsv).toContain('"browser-admin","Docker inventory worker changed"');
    expect(placementCsv).toContain(workerId);
    const placed = native.startWorker({ DOCKER_CONFIG: dockerConfig });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return settings.textContent();
    }, { timeout: 15_000 }).toContain('1 Docker container inventoried.');
    await expect(settings.getByRole('link', { name: 'View inventory' })).toHaveAttribute('href', inventory);
    await placed.stop();
    await page.goto(imageAssetUrl);
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    await page.getByRole('link', { name: 'View scan audit history', exact: true }).click();
    const assignedScans = page.getByRole('listitem').filter({ hasText: 'Worker installation ' + workerId });
    await expect(assignedScans.filter({ hasText: 'Queued' })).toHaveCount(1);
    await expect(assignedScans.filter({ hasText: 'Completed' })).toHaveCount(0);
    native.startWorker({ DOCKER_CONFIG: dockerConfig });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return assignedScans.filter({ hasText: 'Completed' }).count();
    }, { timeout: 15_000 }).toBe(1);
    await expect(assignedScans.filter({ hasText: 'Completed' })).toContainText(expectedTarget);


});

test.describe('seeded remediation preview', () => {
    test.use({ fixtureScenario: 'remediation-timeline' });

    test('shows and searches Argo render evidence in the execution timeline', async ({ native, page }) => {
        const path = '/remediations/' + 'ac'.repeat(12) + '#execution-timeline';
        await page.goto(native.origin + path);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const timeline = page.getByRole('region', { name: 'Execution timeline' });
        const evidence = timeline.getByLabel('Argo Kustomize render evidence');
        await expect(evidence).toContainText('apps/shop.yaml');
        await expect(evidence).toContainText('c'.repeat(40));
        await expect(evidence).toContainText('overlays/production');
        await expect(evidence).toContainText('Proposed digest');
        const detail = await page.request.get(native.origin + '/api/remediations/' + 'ac'.repeat(12));
        expect(detail.ok()).toBe(true);
        expect(await detail.text()).not.toContain('fixture-internal-render-data');
        await timeline.getByLabel('Search execution events').fill('c'.repeat(40));
        await timeline.getByRole('button', { name: 'Search', exact: true }).click();
        await expect(evidence).toBeVisible();
        await timeline.getByRole('link', { name: 'Audit renders for this source commit' }).click();
        await expect(page).toHaveURL(native.origin + '/settings/audit?kind=argo_kustomize_render&target=' + 'c'.repeat(40));
        const event = page.getByRole('listitem').filter({ hasText: 'Argo Kustomize render checked' });
        await expect(event).toContainText('apps/shop.yaml');
        await expect(event).toContainText('overlays/production');
        await expect(event.getByRole('link', { name: 'ac'.repeat(12) }))
            .toHaveAttribute('href', /\/remediations\/ac(?:ac){11}#execution-event-/);
        const csv = await page.request.get(page.url() + '&format=csv');
        expect(csv.ok()).toBe(true);
        const exported = await csv.text();
        expect(exported).toContain('Source commit ' + 'c'.repeat(40));
        expect(exported).toContain('Proposed digest registry.example/team/shop@sha256:' + 'b'.repeat(64));
        expect(exported).not.toContain('fixture-internal-render-data');
    });

    test('signs in with a fixture account and opens the seeded remediation', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + 'a'.repeat(24) + '#execution-timeline');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.getByRole('heading', { name: 'Execution timeline' })).toBeVisible();
        await expect(page.getByText('Fixture failed check', { exact: true })).toBeVisible();
    });

    test('shows the unavailable rollout scope to operators and hides it from viewers', async ({ native, browser }) => {
        const path = '/remediations/' + 'b'.repeat(24) + '#execution-timeline';
        for (const role of ['operator', 'viewer']) {
            const context = await browser.newContext();
            try {
                const page = await context.newPage();
                await page.goto(native.origin + path);
                await page.getByLabel('Username').fill('fixture-' + role);
                await page.getByLabel('Password', { exact: true }).fill(native.password);
                await page.getByRole('button', { name: 'Sign in' }).click();
                const timeline = page.getByRole('region', { name: 'Execution timeline' });
                await expect(timeline).toContainText('Kubernetes unavailable.');
                const summary = page.getByRole('region', { name: 'Attempt summary' });
                await summary.getByRole('link', { name: 'Check unavailable' }).click();
                await expect(page).toHaveURL(/#execution-event-/);
                const target = page.locator(new URL(page.url()).hash)
                    .getByText(/Intended deployment.*fixture-app.*production.*fixture-east.*web/);
                await expect(timeline).toContainText('Other active pods that did not satisfy the check: 1.');
                const snapshot = timeline.getByText('Observed Deployment snapshot', { exact: true });
                const runtime = page.getByRole('region', { name: 'Runtime verification' });
                if (role === 'operator') {
                    await expect(runtime).toContainText('Approved Kubernetes target');
                    await expect(timeline).toContainText('Attempted with East Kubernetes');
                    await expect(timeline).toContainText('Requested by fixture-operator');
                    await expect(target).toBeVisible();
                    await snapshot.click();
                    await expect(timeline.getByText('registry.example/team/app:baseline', { exact: true })).toBeVisible();
                    await expect(timeline.getByText('Expected image at this check', { exact: true })).toBeVisible();
                    await expect(timeline.getByText('registry.example/team/app@sha256:' + 'a'.repeat(64), { exact: true })).toBeVisible();
                    await expect(timeline.getByText('fixture-deployment-uid', { exact: true })).toBeVisible();
                    await expect(timeline.getByText('fixture-ready-pod-uid', { exact: true })).toBeVisible();
                    await expect(timeline.getByRole('link', { name: /Audit checks for .* UID/ })).toHaveCount(0);
                } else {
                    await expect(runtime).not.toContainText('Approved Kubernetes target');
                    await expect(timeline).not.toContainText('East Kubernetes');
                    await expect(timeline).not.toContainText('Requested by fixture-operator');
                    await expect(target).toHaveCount(0);
                    await expect(snapshot).toHaveCount(0);
                    await expect(timeline).not.toContainText('fixture-ready-pod-uid');
                }
                await expect(page.getByRole('link', { name: 'View rollout audit' })).toHaveCount(0);
                await expect(page.getByRole('link', { name: 'View checks for this image' })).toHaveCount(0);
            } finally {
                await context.close();
            }
        }
    });

    const testWithoutClusterTools = test.extend({
        fixtureEnv: { PATH: '/patchrocket-fixture-without-tools' },
    });

    testWithoutClusterTools('authorizes the target for a staged Kubernetes image and records the actor', async ({ native, page }) => {
        const change = '8'.repeat(24);
        await page.goto(native.origin + '/remediations/' + change + '#runtime-verification');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const detail = await page.request.get(native.origin + '/api/remediations/' + change);
        const dockerToken = (await detail.json()).csrf.docker_deployment;
        expect(dockerToken).toBeTruthy();
        const runtime = page.getByRole('region', { name: 'Runtime verification' });
        const review = runtime.getByRole('group', { name: 'Authorize Kubernetes target' });
        await expect(review.getByRole('button', { name: 'Authorize Kubernetes target' })).toBeDisabled();
        await review.getByRole('link', { name: 'Open Docker rollout schedule' }).click();
        await expect(page).toHaveURL(native.origin + '/settings/policy#rollout-schedule-' + change);
        const schedule = page.locator('#rollout-schedule-' + change);
        await schedule.getByRole('button', { name: /Cancel rollout for/ }).click();
        await expect(schedule).toContainText('Canceled');
        await schedule.getByRole('link', { name: 'View schedule history' }).click();
        const cancellation = page.getByRole('listitem').filter({ hasText: /Docker rollout schedule.*Canceled/ });
        await expect(cancellation).toContainText('fixture-admin');
        const scheduleCsv = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const exportResponse = await page.request.get(native.origin + scheduleCsv);
        expect(await exportResponse.text()).toContain('"fixture-admin","Docker rollout schedule","' + change + '","Canceled"');
        await cancellation.getByRole('link', { name: change, exact: true }).click();
        await expect(page).toHaveURL(/#execution-event-/);
        const canceledEvent = page.locator(new URL(page.url()).hash);
        await expect(canceledEvent).toContainText('Docker rollout canceled');
        await expect(canceledEvent).toContainText('Recorded by fixture-admin');
        await page.goto(native.origin + '/remediations/' + change + '#runtime-verification');
        await expect(review.getByRole('link', { name: 'Open Docker rollout schedule' })).toHaveCount(0);
        await review.getByLabel('Kubernetes connection').selectOption({ label: 'Fixture rollout target' });
        await review.getByLabel('Namespace').fill('production');
        await review.getByLabel('Deployment').fill('fixture-app');
        await review.getByLabel('Container').fill('web');
        await review.getByLabel('Staged image').selectOption('registry.example/team/candidate@sha256:' + '8'.repeat(64));
        await review.getByRole('button', { name: 'Authorize Kubernetes target' }).click();
        await expect(runtime).toContainText('fixture-east/production/fixture-app/web');
        await runtime.getByText('Verify from CI', { exact: true }).click();
        await expect(runtime.getByText('patchrocket release observe-kubernetes', { exact: false })).toBeVisible();
        const verify = runtime.getByRole('button', { name: 'Verify rollout' });
        const verificationFields = await verify.evaluate(button => Object.fromEntries(new FormData(button.form)));
        const wrongTarget = await page.request.post(native.origin + '/remediations/' + change + '/authorize-kubernetes', {
            multipart: { ...verificationFields, deployment: 'another-workload' },
        });
        expect(wrongTarget.status()).toBe(422);
        const verification = page.waitForResponse(response =>
            response.request().method() === 'POST'
            && response.url() === native.origin + '/remediations/' + change + '/authorize-kubernetes');
        await verify.click();
        expect((await verification).status()).toBe(200);
        await expect(runtime).toContainText('Rollout check unavailable.');
        await expect(runtime).toContainText('kubectl could not be found.');
        await expect(runtime).toContainText('Requested by fixture-admin');
        const docker = page.getByRole('region', { name: 'Docker deployment' });
        await expect(docker).toHaveCount(0);
        const alternate = await page.request.post(native.origin + '/remediations/' + change + '/docker-deployment/observe', {
            multipart: { _token: dockerToken, resource: 'fixture-container' },
        });
        expect(alternate.status()).toBe(422);
        expect(await alternate.text()).toContain('authorized for Kubernetes');
        await runtime.getByRole('link', { name: 'View rollout audit' }).click();
        const row = page.getByRole('listitem').filter({ hasText: 'Kubernetes target authorization' });
        await expect(row).toContainText('fixture-admin');
        await expect(row).toContainText('fixture-east/production/fixture-app/web');
        await page.goBack();
        await review.getByRole('button', { name: 'Revoke Kubernetes authorization' }).click();
        await expect(docker.getByRole('button', { name: 'Verify running container' })).toBeVisible();
        await expect(verify).toHaveCount(0);
        const revoked = await page.request.post(native.origin + '/remediations/' + change + '/authorize-kubernetes', {
            multipart: verificationFields,
        });
        expect(revoked.status()).toBe(422);
        await runtime.getByRole('link', { name: 'View rollout audit' }).click();
        await expect(page.getByRole('listitem').filter({ hasText: /Kubernetes target authorization.*Revoked/ })).toContainText('fixture-admin');
        await page.goto(native.origin + '/settings/policy#rollout-schedules');
        await expect(page.getByLabel('Staged change').locator('option[value="' + change + '"]'))
            .toContainText('Fixture staged image target');
    });

    test('shows recorded Kubernetes verification for a staged image deployment', async ({ native, page }) => {
        const change = '9'.repeat(24);
        await page.goto(native.origin + '/remediations/' + change + '#runtime-verification');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const runtime = page.getByRole('region', { name: 'Runtime verification' });
        await expect(runtime).toContainText('Verified digest observed');
        await expect(runtime).toContainText('Requested by fixture-operator');
        await expect(runtime).toContainText('1 of 1 requested replicas ready at the expected digest.');
        await expect(runtime.getByRole('button', { name: 'Verify rollout' })).toHaveCount(0);
        await runtime.getByRole('link', { name: 'View observation in audit' }).click();
        const audit = page.getByRole('listitem').filter({ hasText: 'Expected digest verified' });
        await expect(audit).toContainText('Deployment generation 3');
        await expect(audit).toContainText('fixture-operator');
    });

    test('filters Kubernetes rollout audit by actor and connection and opens the recorded check', async ({ native, page }) => {
        const change = 'b'.repeat(24);
        await page.goto(native.origin + '/remediations/' + change + '#runtime-verification');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const runtime = page.getByRole('region', { name: 'Runtime verification' });
        await runtime.getByRole('link', { name: 'View failed check in audit' }).click();
        const exactEvent = page.getByRole('listitem').filter({ hasText: 'Kubernetes rollout check' });
        await expect(exactEvent).toHaveCount(1);
        await expect(exactEvent).toContainText('Observation unavailable');
        await expect(exactEvent).toContainText('fixture-operator');
        await page.goBack();
        await runtime.getByRole('link', { name: 'View observation in audit' }).click();
        const observation = page.getByRole('listitem').filter({ hasText: 'Kubernetes rollout check' });
        await expect(observation).toHaveCount(1);
        await expect(observation).toContainText('Rollout pending');
        const expectedImage = 'registry.example/team/app@sha256:' + 'a'.repeat(64);
        await expect(observation).toContainText('Expected image ' + expectedImage);
        await expect(observation).toContainText('1/2 replicas ready at expected digest');
        await page.goBack();
        await runtime.getByRole('link', { name: 'View checks for this image' }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('kind') === 'kubernetes_rollout'
            && url.searchParams.get('target') === expectedImage);
        await expect(observation).toHaveCount(1);
        await expect(observation).toContainText('Expected image ' + expectedImage);
        const observationExport = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const observationCsv = await page.request.get(native.origin + observationExport);
        expect(observationCsv.ok()).toBe(true);
        const exportedObservation = await observationCsv.text();
        expect(exportedObservation).toContain(expectedImage);
        expect(exportedObservation).toContain('Deployment generation 2');
        expect(exportedObservation).toContain('Deployment UID fixture-deployment-uid');
        expect(exportedObservation).toContain('Resource version 100');
        expect(exportedObservation).toContain('Ready Pod UIDs fixture-ready-pod-uid');
        for (const [label, uid] of [['Deployment', 'fixture-deployment-uid'], ['ready Pod', 'fixture-ready-pod-uid']]) {
            await page.goto(native.origin + '/remediations/' + change + '#runtime-verification');
            await runtime.getByText('Observed Deployment snapshot', { exact: true }).click();
            await runtime.getByRole('link', { name: 'Audit checks for ' + label + ' UID ' + uid }).click();
            await expect(page).toHaveURL(url => url.searchParams.get('kind') === 'kubernetes_rollout'
                && url.searchParams.get('target') === uid);
            await expect(observation).toHaveCount(1);
            await expect(observation).toContainText('Ready Pod UIDs fixture-ready-pod-uid');
        }
        await page.goto(native.origin + '/remediations/' + change + '#runtime-verification');
        await page.getByRole('link', { name: 'View rollout audit' }).click();
        await expect(page).toHaveURL(native.origin + '/settings/audit?kind=kubernetes_rollout&target=' + change);
        const held = page.getByRole('listitem').filter({ hasText: 'Connection scope rejected' });
        await expect(held).toContainText('fixture-admin');
        await held.getByRole('link', { name: change }).click();
        await expect(page.getByRole('region', { name: 'Execution timeline' })).toContainText('Rollout check held');
        await page.goBack();
        await page.getByLabel('Actor', { exact: true }).fill('fixture-operator');
        await page.getByLabel('Target', { exact: true }).fill('fixture-east');
        await page.getByRole('button', { name: 'Filter', exact: true }).click();
        const event = page.getByRole('listitem').filter({ hasText: 'Kubernetes rollout check' });
        await expect(event).toContainText('Observation unavailable · fixture-east/production/fixture-app/web');
        const csvPath = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const csv = await page.request.get(native.origin + csvPath);
        expect(csv.ok()).toBe(true);
        expect(await csv.text()).toContain('fixture-operator');
        await event.getByRole('link', { name: change }).click();
        await expect(page).toHaveURL(/#execution-event-/);
        await expect(page.getByRole('region', { name: 'Execution timeline' })).toContainText('Kubernetes unavailable.');
    });

    test('refreshes rollout evidence when the selected connection changes scope', async ({ native, page }) => {
        const change = 'b'.repeat(24);
        const path = '/remediations/' + change;
        await page.goto(native.origin + path + '#runtime-verification');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const runtime = page.getByRole('region', { name: 'Runtime verification' });
        await expect(runtime).toContainText('Approved Kubernetes target');
        await expect(runtime).toContainText('fixture-east/production/fixture-app/web');
        const connection = await runtime.getByRole('combobox', { name: 'Kubernetes connection', exact: true }).inputValue();
        expect(connection).toMatch(/^[a-f0-9]{32}$/);
        const editor = await page.context().newPage();
        try {
            await editor.goto(native.origin + '/app/clusters?edit=' + connection);
            await editor.getByLabel('Kubeconfig context').fill('fixture-west');
            await editor.getByRole('button', { name: 'Save connection', exact: true }).click();
            await expect(editor.locator('.asset-row').filter({ hasText: 'Fixture rollout target' }))
                .toContainText('fixture-west');
        } finally {
            await editor.close();
        }
        const response = page.waitForResponse(item => item.url() === native.origin + path + '/verify-iac');
        await runtime.getByRole('button', { name: 'Verify rollout', exact: true }).click();
        expect((await response).status()).toBe(422);
        await expect(runtime).toContainText('Rollout check held.');
        await expect(runtime).toContainText('Attempted with Fixture rollout target');
        await expect(runtime).toContainText('Previous observation');
        await expect(page).toHaveURL(native.origin + path + '#runtime-verification');
        await runtime.getByRole('link', { name: 'View failed check in audit' }).click();
        const held = page.getByRole('listitem').filter({ hasText: 'Connection scope rejected' });
        await expect(held).toContainText('Expected image registry.example/team/app@sha256:' + 'a'.repeat(64));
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

    test('refreshes Queue worker evidence when the browser reconnects', async ({ native, page }) => {
        await page.goto(native.origin + '/app/queue#workers');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const workers = page.getByRole('region', { name: 'Workers', exact: true });
        await expect(workers.getByRole('rowheader', { name: /^fixture-inventory-worker / })).toBeVisible();
        await page.context().setOffline(true);
        const offline = page.getByRole('status').filter({ hasText: 'Browser offline. Showing the last successful Queue update.' });
        await expect(offline).toBeVisible();
        const worker = native.startWorker();
        await expect.poll(async () => {
            const response = await page.request.get(native.origin + '/api/queue');
            return (await response.json()).workers.some(entry => entry.pid === worker.pid);
        }).toBe(true);
        const heartbeat = workers.getByText(new RegExp('PID ' + worker.pid + '$'));
        await expect(heartbeat).toHaveCount(0);
        await page.context().setOffline(false);
        await expect(heartbeat).toBeVisible({ timeout: 4000 });
        await expect(offline).toHaveCount(0);
        await worker.stop();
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

    test('requires exact cleanup approval and fails when the credential is unavailable', async ({ native, page }, testInfo) => {
        test.setTimeout(60_000);
        await page.goto(native.origin + '/settings/registry-cleanup');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const assigned = native.startWorker();
        const picker = page.getByLabel('Cleanup worker');
        await expect.poll(async () => {
            await reloadDashboard(page);
            return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
                .then(() => picker.locator('option').count(), () => 0);
        }, { timeout: 15_000 }).toBe(2);
        const installation = await picker.locator('option').nth(1).getAttribute('value');
        await assigned.stop();
        await page.getByLabel('Registry host', { exact: true }).fill('registry-cleanup.example.invalid');
        await page.getByLabel('Registry API').selectOption('oci');
        await page.getByLabel('Managed cleanup credential').fill('fixture:missing');
        await picker.selectOption(installation);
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

        await expect(request.getByRole('link', { name: 'Inspect assigned worker' }))
            .toHaveAttribute('href', new RegExp('worker_installation=' + installation));
        if (testInfo.project.name === 'postgres') {
            const directory = testInfo.outputPath('wrong-cleanup-worker');
            await mkdir(directory, { recursive: true });
            const wrong = native.startWorker({}, directory);
            const queue = await page.context().newPage();
            await expect.poll(async () => {
                await queue.goto(native.origin + '/app/queue#workers');
                return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
            }, { timeout: 15_000 }).toBe(1);
            await reloadDashboard(page);
            await expect(request).toContainText('Queued');
            await wrong.stop();
            await queue.close();
        }
        native.startWorker();
        await expect.poll(async () => {
            await reloadDashboard(page);
            await expect(request).toBeVisible();
            return request.textContent();
        }, { timeout: 15_000 }).toContain('Could not load the managed registry cleanup credential.');
        await expect(request).toContainText('Failed');
        await page.goto(native.origin + '/settings/audit?kind=registry_cleanup&target=' + id);
        const approval = page.getByRole('listitem').filter({ hasText: 'Approved and queued' });
        await expect(approval).toContainText('fixture-admin');
        await expect(page.getByRole('listitem').filter({ hasText: 'Registry cleanup · Failed' })).toContainText('worker');
        await expect(approval.getByRole('link', { name: /^registry-cleanup\.example\.invalid\/fixture\/image@/ }))
            .toHaveAttribute('href', '/settings/registry-cleanup?request=' + id + '#cleanup-request');
        const csv = await page.request.get(native.origin + '/settings/audit?kind=registry_cleanup&target=' + id + '&format=csv');
        expect(await csv.text()).toContain('"worker","Registry cleanup","' + id + '","Failed"');
        expect(await csv.text()).not.toContain('fixture:missing');
        const placementAudit = await page.request.get(native.origin + '/settings/audit?kind=registry_cleanup_worker&format=csv');
        const placementCsv = await placementAudit.text();
        expect(placementCsv).toContain('Registry cleanup worker changed');
        expect(placementCsv).toContain(installation);
        expect(placementCsv).not.toContain('fixture:missing');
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
        const harbor = observations.getByRole('listitem').filter({ hasText: 'Fixture Harbor' });
        await harbor.getByText('Configure connection', { exact: true }).click();
        await harbor.getByLabel('Managed credential reference', { exact: true }).fill('fixture:adopted-harbor');
        await harbor.getByRole('button', { name: 'Save connection' }).click();
        await expect(harbor).toContainText('Saved connection');
        await page.goto(native.origin + '/settings/registry-images#registry-host-credentials');
        const history = page.getByRole('region', { name: 'Recent host credential changes' });
        await expect(history).toContainText('fixture-admin saved the credential for registry.example.invalid:5000.');
        await expect(history).not.toContainText('fixture:adopted-harbor');
    });
});

test.describe('read-only audit access', () => {
    test.use({ fixtureScenario: 'release-rollout' });

    test('grants, scopes, and revokes operational audit for a Viewer', async ({ native, page, browser }) => {
        const auditUrl = native.origin + '/settings/audit';
        async function signIn(tab, username, password) {
            await tab.goto(native.origin + '/login');
            await tab.getByLabel('Username').fill(username);
            await tab.getByLabel('Password', { exact: true }).fill(password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            await expect(tab).toHaveURL(native.origin + '/');
        }
        await signIn(page, 'fixture-admin', native.password);
        const adminExport = await page.request.get(auditUrl + '?kind=rollout&format=csv');
        expect(await adminExport.text()).toContain('fixture-production/fixture/web/app');
        async function createUser(username, role) {
            await page.goto(native.origin + '/app/users');
            await page.getByRole('link', { name: 'Add user' }).click();
            await page.getByLabel('Username').fill(username);
            await page.getByRole('region', { name: 'Add user' }).getByRole('combobox', { name: 'Role', exact: true }).selectOption(role);
            await page.getByLabel('Password', { exact: true }).fill(viewerPassword);
            await page.getByRole('button', { name: 'Create user' }).click();
            await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
        }
        await createUser('audit-viewer', 'viewer');
        await createUser('audit-operator', 'operator');
        const viewer = await browser.newPage();
        const operator = await browser.newPage();
        try {
            await signIn(viewer, 'audit-viewer', viewerPassword);
            await signIn(operator, 'audit-operator', viewerPassword);
            for (const tab of [viewer, operator]) {
                await expect(tab.getByRole('link', { name: 'Audit history', exact: true })).toHaveCount(0);
                for (const query of ['', '?format=csv', '?format=csv&scope=all']) {
                    expect((await tab.request.get(auditUrl + query)).status()).toBe(403);
                }
            }

            await page.goto(native.origin + '/app/users');
            await page.getByRole('link', { name: 'Edit audit-viewer' }).click();
            const access = page.getByRole('checkbox', { name: 'View and export operational audit' });
            await access.check();
            await page.getByRole('button', { name: 'Save user' }).click();
            await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
            await signIn(viewer, 'audit-viewer', viewerPassword);
            await viewer.getByRole('link', { name: 'Audit history', exact: true }).click();
            await expect(viewer.getByRole('heading', { name: 'Operational events' })).toBeVisible();
            await expect(viewer.getByRole('link', { name: 'Settings', exact: true })).toHaveCount(0);
            await expect(viewer.getByRole('button', { name: 'Revoke matching authorizations' })).toHaveCount(0);
            await expect(viewer.locator('body')).not.toContainText('fixture-production/fixture/web/app');
            await viewer.getByLabel('Event type').selectOption('rollout');
            await viewer.getByLabel('Target').fill('e'.repeat(24));
            await viewer.getByRole('button', { name: 'Filter', exact: true }).click();
            await expect(viewer.getByRole('listitem').filter({ hasText: 'Release tracking · Verified' })).toHaveCount(1);
            const verified = viewer.getByRole('listitem').filter({ hasText: 'Release tracking · Verified' });
            const imageDigest = 'sha256:' + '0'.repeat(63) + '1';
            await expect(verified).toContainText('Verified image digest ' + imageDigest);
            await expect(verified).toContainText('Build revision ' + 'c'.repeat(40));
            await expect(verified).toContainText('Infrastructure revision ' + 'a'.repeat(40));
            await expect(verified).toContainText('1/1 replicas ready at the recorded digest');
            for (const identifier of ['a'.repeat(40), 'c'.repeat(40), imageDigest]) {
                await viewer.getByLabel('Target').fill(identifier);
                await viewer.getByRole('button', { name: 'Filter', exact: true }).click();
                await expect(viewer).toHaveURL(url => url.searchParams.get('target') === identifier);
                await expect(verified).toHaveCount(1);
                await expect(viewer.getByRole('listitem').filter({ hasText: 'Release tracking · Pending' })).toHaveCount(0);
            }
            const exportPath = await viewer.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
            expect(new URL(exportPath, native.origin).searchParams.get('target')).toBe(imageDigest);
            for (const path of [exportPath, '/settings/audit?format=csv']) {
                const report = await viewer.request.get(native.origin + path);
                expect(report.ok()).toBe(true);
                expect(report.headers()['cache-control']).toBe('no-store');
                const body = await report.text();
                expect(body).toContain('"Release tracking","' + 'e'.repeat(24) + '","Verified · Verified image digest ' + imageDigest);
                expect(body).toContain('Infrastructure revision ' + 'a'.repeat(40));
                expect(body).not.toContain('registry.example/web');
                expect(body).not.toContain('fixture-production/fixture/web/app');
                expect(body).not.toContain('Account updated');
            }
            expect((await viewer.request.get(auditUrl + '?format=csv&scope=all&kind=account_access')).status()).toBe(400);
            await viewer.goto(auditUrl + '?kind=source_publication&target=' + 'c'.repeat(40));
            const merge = viewer.getByRole('listitem').filter({ hasText: 'Pull request merge · Confirmed' });
            await expect(merge).toHaveCount(1);
            await expect(merge).toContainText('Published head ' + 'b'.repeat(40));
            await expect(merge).toContainText('Merge commit ' + 'c'.repeat(40));
            await viewer.getByLabel('Target').fill('a'.repeat(40));
            await viewer.getByRole('button', { name: 'Filter', exact: true }).click();
            const publication = viewer.getByRole('listitem').filter({ hasText: 'Pull request publication · Published' });
            await expect(publication).toHaveCount(1);
            await expect(publication).toContainText('Verified base ' + 'a'.repeat(40));
            const checksum = (await publication.textContent()).match(/Patch SHA-256 ([a-f0-9]{64})/)[1];
            await viewer.getByLabel('Target').fill('sha256:' + checksum);
            await viewer.getByRole('button', { name: 'Filter', exact: true }).click();
            await expect(publication).toHaveCount(2);
            const publicationPath = await viewer.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
            const publicationCsv = await (await viewer.request.get(native.origin + publicationPath)).text();
            expect(publicationCsv).toContain('Patch SHA-256 ' + checksum);
            expect(publicationCsv).not.toContain('bitbucket.org');
            expect(publicationCsv).not.toContain('fixture/image');
            const pin = 'a'.repeat(40);
            await viewer.goto(auditUrl + '?kind=argo_sync_observed&target=' + pin);
            const syncs = viewer.getByRole('listitem').filter({ hasText: 'Argo CD sync observed · Succeeded' });
            await expect(syncs).toHaveCount(2);
            const syncExport = await viewer.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
            const syncCsv = await (await viewer.request.get(native.origin + syncExport)).text();
            expect(syncCsv).toContain('Git revision ' + pin);
            expect(syncCsv).not.toContain('fixture-production');
            for (const [context, count] of [['fixture-production', 1], ['fixture-acceptance', 0]]) {
                const asset = createHash('sha256').update('argo-application/' + context + '/argocd/web').digest('hex');
                const sync = syncs.filter({ hasText: asset });
                await expect(sync).toHaveCount(1);
                await sync.getByRole('link', { name: 'Find verified releases for ' + pin }).click();
                await expect(viewer).toHaveURL(url => url.searchParams.get('argo_asset') === asset);
                await expect(verified).toHaveCount(count);
                const exportPath = await viewer.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
                const body = await (await viewer.request.get(native.origin + exportPath)).text();
                expect(body.includes('Verified image digest ' + imageDigest)).toBe(Boolean(count));
                await viewer.goBack();
            }
            expect((await viewer.request.post(auditUrl + '/revoke-plan-authorization', {
                form: { authorization: 'a'.repeat(32), _token: 'invalid' },
            })).status()).toBe(403);
            expect((await viewer.request.get(native.origin + '/app/users')).status()).toBe(403);

            const staleEditor = await page.context().newPage();
            try {
                await staleEditor.goto(page.url());
                await expect(staleEditor.getByRole('checkbox', { name: 'View and export operational audit' })).toBeChecked();
                await access.uncheck();
                await page.getByRole('button', { name: 'Save user' }).click();
                await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
                await staleEditor.getByRole('button', { name: 'Save user' }).click();
                await expect(staleEditor.getByRole('alert')).toContainText('Audit access changed.');
            } finally {
                await staleEditor.close();
            }
            await viewer.goto(auditUrl);
            await expect(viewer.getByRole('heading', { name: 'Sign in' })).toBeVisible();
            await signIn(viewer, 'audit-viewer', viewerPassword);
            expect((await viewer.request.get(auditUrl + '?format=csv')).status()).toBe(403);
            await page.goto(auditUrl + '?kind=account_access&target=audit-viewer');
            await expect(page.getByRole('listitem').filter({ hasText: 'Read-only audit enabled' })).toHaveCount(1);
            await expect(page.getByRole('listitem').filter({ hasText: 'Read-only audit disabled' })).toHaveCount(1);
        } finally {
            await viewer.close();
            await operator.close();
        }
    });
});

test.describe('seeded release rollout', () => {
    test.use({ fixtureScenario: 'release-rollout' });

    test('counts only observed deployments in Fleet remediation history', async ({ native, page }) => {
        await page.goto(native.origin + '/app/fleet#remediation-history');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const outcomes = page.getByRole('region', { name: 'Remediation outcomes' });
        await expect(outcomes.locator('.metric').filter({ hasText: 'Deployments observed' }).locator('strong')).toHaveText('1');
        const history = page.getByRole('region', { name: 'Fleet remediation history' });
        const month = history.getByRole('row').filter({ hasText: '2026-11' });
        await expect(month.getByRole('cell').nth(3)).toHaveText('1');
        await expect(history.getByText(/1 timed attempt/)).toBeVisible();
        await month.getByRole('link', { name: 'View observed deployments for 2026-11' }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('month') === '2026-11'
            && url.searchParams.get('status') === 'runtime_observed');
        const results = page.locator('#remediation-results');
        await expect(results.locator('#remediation-result-' + 'e'.repeat(24))).toBeVisible();
        await expect(results.locator('#remediation-result-' + '9'.repeat(24))).toHaveCount(0);
        await page.getByRole('link', { name: '← Fleet history' }).click();
        await expect(month.getByRole('link', { name: 'View observed deployments for 2026-11' })).toBeFocused();
    });

    test('assigns a remediation, shows the owner in Overview, and audits reassignment', async ({ native, page, browser }) => {
        const id = '9'.repeat(24);
        const detail = native.origin + '/remediations/' + id;
        await page.goto(detail);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const summary = page.getByRole('region', { name: 'Attempt summary' });
        const owner = summary.getByLabel('Owner username');
        const save = summary.getByRole('button', { name: 'Save owner' });
        await expect(summary).toContainText('Unassigned');
        await owner.fill('fixture-viewer');
        await save.click();
        await expect(summary.getByRole('alert')).toContainText('enabled operator or administrator');
        await owner.fill('fixture-operator');
        await save.click();
        await expect(page).toHaveURL(detail + '#attempt-summary');
        await expect(summary.getByText('fixture-operator', { exact: true })).toBeVisible();
        await page.goto(native.origin);
        await expect(page.getByRole('region', { name: 'Work requiring attention' })).toContainText('Owner fixture-operator');
        await page.goto(native.origin + '/remediations?ownership=unassigned#remediation-results');
        const row = page.getByRole('row').filter({ has: page.locator('#remediation-result-' + id) });
        const filters = page.getByRole('search', { name: 'Filter remediations' });
        await expect(filters.getByLabel('Owner username')).toBeDisabled();
        await expect(row).toHaveCount(0);
        await filters.getByLabel('Ownership').selectOption('assigned');
        await filters.getByLabel('Owner username').fill('FIXTURE-OPERATOR');
        await filters.getByRole('button', { name: 'Filter', exact: true }).click();
        await expect(row).toContainText('Owner fixture-operator');

        const viewer = await browser.newContext();
        try {
            const tab = await viewer.newPage();
            await tab.goto(detail);
            await tab.getByLabel('Username').fill('fixture-viewer');
            await tab.getByLabel('Password', { exact: true }).fill(native.password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            const readOnly = tab.getByRole('region', { name: 'Attempt summary' });
            await expect(readOnly).toContainText('fixture-operator');
            await expect(readOnly.getByRole('button', { name: 'Save owner' })).toHaveCount(0);
            const denied = await tab.request.post(detail + '/assignment', {
                multipart: { owner: '', _token: 'invalid' },
            });
            expect(denied.status()).toBe(403);
        } finally {
            await viewer.close();
        }

        await page.goto(detail);
        await owner.clear();
        await save.click();
        await expect(summary).toContainText('Unassigned');
        await page.goto(native.origin + '/remediations?ownership=unassigned#remediation-results');
        await expect(row).toContainText('Unassigned');
        await page.goto(native.origin + '/settings/audit?kind=remediation_assignment&target=' + id);
        await expect(page.getByRole('listitem').filter({ hasText: 'Remediation assignment · Assigned to fixture-operator' }))
            .toContainText('fixture-admin');
        await expect(page.getByRole('listitem').filter({ hasText: 'Remediation assignment · Unassigned' }))
            .toContainText('fixture-admin');
    });

    test('separates a waiting Kubernetes rollout from verified release evidence', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + '9'.repeat(24) + '#release-tracking');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await expect(release).toContainText('Waiting for Kubernetes rollout verification.');
        await expect(release).toContainText('Kubernetes has yet to observe the current Deployment generation.');
        await expect(release.getByRole('link', { name: 'Audit for verified release' })).toHaveCount(0);
        await page.goto(native.origin);
        const work = page.getByRole('region', { name: 'Work requiring attention' });
        await expect(work.getByRole('heading', { name: 'Delivery or runtime evidence pending' })).toBeVisible();
        await expect(work.locator('a[href^="/remediations/' + 'e'.repeat(24) + '"]')).toHaveCount(0);
        await work.locator('a[href^="/remediations/' + '9'.repeat(24) + '"]').click();
        await expect(page).toHaveURL(/#release-tracking$/);
        await page.getByRole('link', { name: '← Overview' }).click();
        await expect(work).toBeFocused();
        const pending = await page.request.get(native.origin + '/api/remediations?status=runtime_pending');
        expect((await pending.json()).changes.map(change => change.id)).toContain('9'.repeat(24));

        await page.goto(native.origin + '/remediations/' + 'e'.repeat(24) + '#release-tracking');
        await expect(release).toContainText('Verified the release running in every ready replica.');
        const sourceRevisions = release.getByRole('list', { name: 'Argo CD source revisions' });
        await expect(sourceRevisions.getByRole('listitem').nth(0)).toContainText('Source 1 · charts/web · ' + 'd'.repeat(40));
        await expect(sourceRevisions.getByRole('listitem').nth(1)).toContainText('Source 2 · values · ' + 'c'.repeat(40));
        await release.getByRole('link', { name: 'Audit for verified release' }).click();
        await expect(page.getByRole('listitem').filter({ hasText: 'Release tracking · Verified' })).toHaveCount(1);
        await expect(page.getByRole('listitem').filter({ hasText: 'Release tracking · Waiting' })).toHaveCount(0);
        await expect(page.getByRole('link', { name: 'e'.repeat(24), exact: true })).toHaveAttribute('href', /#execution-event-/);
        await page.goto(native.origin + '/settings/audit?kind=rollout');
        for (const [id, outcome] of [['9'.repeat(24), 'Waiting'], ['e'.repeat(24), 'Verified']]) {
            const link = page.getByRole('link', { name: id, exact: true });
            await expect(link).toHaveAttribute('href', new RegExp('/remediations/' + id + '#execution-event-'));
            await expect(page.getByRole('listitem').filter({ has: link })).toContainText('Release tracking · ' + outcome);
        }
        const report = await page.request.get(native.origin + '/settings/audit?kind=rollout&format=csv');
        const verifiedCsvRow = (await report.text()).split('\r\n')
            .find(row => row.includes('"Release tracking","' + 'e'.repeat(24) + '","Verified'));
        expect(verifiedCsvRow).toContain('Jenkins build #8');
        expect(verifiedCsvRow).toContain('Argo CD Application argocd/web');
        expect(verifiedCsvRow).toContain('Deployment UID fixture-release-deployment');
        expect(verifiedCsvRow).toContain('Infrastructure pin argocd/web.yaml at ' + 'a'.repeat(40));
        expect(verifiedCsvRow).toContain('Argo CD source 1 revision ' + 'd'.repeat(40));
        await page.goto(native.origin + '/settings/audit?kind=rollout&target=' + 'c'.repeat(40));
        const verifiedLink = page.getByRole('link', { name: 'e'.repeat(24), exact: true });
        await expect(page.getByRole('link', { name: '9'.repeat(24), exact: true })).toHaveCount(0);
        const verifiedEntry = page.getByRole('listitem').filter({ has: verifiedLink });
        await expect(verifiedEntry).toContainText('1/1 replicas ready');
        await expect(verifiedEntry).toContainText('fixture-production/fixture/web/app');
        await expect(verifiedEntry).toContainText('Deployment UID fixture-release-deployment');
        await verifiedLink.click();
        await expect(page.locator(new URL(page.url()).hash)).toContainText('Build #8');
        await expect(page.locator(new URL(page.url()).hash)).toContainText('Argo CD Application argocd/web');
        await expect(page.locator(new URL(page.url()).hash).getByRole('list', { name: 'Argo CD source revisions' })).toContainText('c'.repeat(40));
        await expect(page.locator(new URL(page.url()).hash)).toContainText('Infrastructure pin argocd/web.yaml at ' + 'a'.repeat(40));
        await page.locator(new URL(page.url()).hash).getByRole('link', { name: 'Find Argo CD syncs for this pin' }).click();
        const syncs = page.getByRole('listitem').filter({ hasText: 'Argo CD sync observed' });
        await expect(syncs).toHaveCount(1);
        await expect(syncs).toContainText('fixture-production');
        const syncedExport = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const syncedCsv = await (await page.request.get(native.origin + syncedExport)).text();
        expect(syncedCsv).toContain('fixture-production');
        expect(syncedCsv).not.toContain('fixture-acceptance');
        await syncs.getByRole('link', { name: 'Find verified releases for ' + 'a'.repeat(40) }).click();
        await expect(verifiedEntry).toHaveCount(1);
        const scopedReleaseCsv = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        expect(await (await page.request.get(native.origin + scopedReleaseCsv)).text()).toContain('fixture-production/fixture/web/app');
        const acceptanceAsset = createHash('sha256').update('argo-application/fixture-acceptance/argocd/web').digest('hex');
        await page.goto(native.origin + '/settings/audit?kind=rollout');
        await page.getByLabel('Argo CD Application asset ID').fill(acceptanceAsset);
        await page.getByRole('button', { name: 'Filter' }).click();
        await expect(page.getByRole('alert')).toContainText('Enter the Git revision in Target');
        await page.getByLabel('Target').fill('a'.repeat(40));
        await expect(page.getByLabel('Argo CD Application asset ID')).toHaveValue(acceptanceAsset);
        await page.getByRole('button', { name: 'Filter' }).click();
        await expect(page.getByText('No matching audit events.')).toBeVisible();
        const acceptanceExport = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        expect(new URL(acceptanceExport, native.origin).searchParams.get('argo_asset')).toBe(acceptanceAsset);
        expect(await (await page.request.get(native.origin + acceptanceExport)).text()).not.toContain('fixture-production');
        await page.goto(native.origin + '/settings/audit?kind=rollout&target=' + 'a'.repeat(40));
        await expect(verifiedEntry).toHaveCount(1);
        const chartCommit = 'd'.repeat(40);
        await page.goto(native.origin + '/settings/audit?kind=rollout&target=' + chartCommit);
        await expect(verifiedEntry).toHaveCount(1);
        await expect(verifiedEntry).toContainText('Argo CD source 1 revision ' + chartCommit);
        const chartExport = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        expect(await (await page.request.get(native.origin + chartExport)).text()).toContain(chartCommit);
        const productionAsset = createHash('sha256').update('argo-application/fixture-production/argocd/web').digest('hex');
        await page.goto(native.origin + '/settings/audit?kind=rollout&target=' + chartCommit + '&argo_asset=' + productionAsset);
        await expect(verifiedEntry).toHaveCount(1);
        await page.goto(native.origin + '/settings/audit?kind=rollout&target=' + chartCommit + '&argo_asset=' + acceptanceAsset);
        await expect(page.getByText('No matching audit events.')).toBeVisible();
        await page.goto(native.origin + '/settings/audit?kind=rollout&target=fixture-release-deployment');
        await expect(verifiedEntry).toHaveCount(1);
        await page.goto(native.origin + '/settings/audit?kind=rollout');
        await page.getByLabel('From (UTC)').fill('2026-11-20');
        await page.getByLabel('Through (UTC)').fill('2026-11-20');
        await page.getByRole('button', { name: 'Filter' }).click();
        const download = page.getByRole('link', { name: 'Download filtered CSV' });
        await expect(download).toHaveAttribute('href', '/settings/audit?kind=rollout&from=2026-11-20&through=2026-11-20&format=csv&scope=all');
        await expect(page.getByRole('link', { name: 'e'.repeat(24), exact: true })).toBeVisible();
        await page.getByLabel('From (UTC)').fill('2026-11-21');
        await page.getByRole('button', { name: 'Filter' }).click();
        await expect(page.getByRole('alert')).toContainText('Enter a valid UTC date range');
        const invalid = await page.request.get(native.origin + '/settings/audit?format=csv&through=2026-02-30');
        expect(invalid.status()).toBe(400);
        await page.goto(native.origin + '/settings/audit?kind=rollout&from=2026-11-21');
        await expect(page.getByText('No matching audit events.')).toBeVisible();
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

    test('exports filtered Fleet advisory impact as authenticated CSV', async ({ native, page, request }) => {
        const path = '/app/fleet?impact_q=fixture%2Flockfile-package';
        await page.goto(native.origin + path);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const exportLink = page.getByRole('link', { name: 'Download advisory impact CSV' });
        await expect(exportLink).toBeVisible();
        const url = new URL(await exportLink.getAttribute('href'), native.origin);
        expect(url.searchParams.get('impact_q')).toBe('fixture/lockfile-package');
        expect((await request.get(url.href)).status()).toBe(401);
        url.searchParams.set('impact_page', '100');
        const csv = await page.request.get(url.href);
        expect(csv.status()).toBe(200);
        expect(csv.headers()['content-disposition']).toContain('patchrocket-advisory-impact.csv');
        expect(csv.headers()['cache-control']).toBe('no-store');
        const rows = (await csv.text()).trimEnd().split('\r\n');
        expect(rows).toEqual([
            'advisory,package,ecosystem,severity,running_containers,workloads,repositories,fix_available',
            '"PP-TARGET-FIXTURE","fixture/lockfile-package","composer","HIGH","0","0","1","yes"',
        ]);
        url.searchParams.set('impact_running', '1');
        expect((await (await page.request.get(url.href)).text()).trimEnd()).toBe(rows[0]);
        await page.getByRole('checkbox', { name: 'Running containers observed' }).check();
        await page.getByRole('button', { name: 'Search advisories' }).click();
        await expect(page.getByText('No advisory groups match these filters.')).toBeVisible();
        await expect(exportLink).toHaveCount(0);

        await page.context().clearCookies();
        await page.goto(native.origin + path);
        await page.getByLabel('Username').fill('fixture-viewer');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(exportLink).toBeVisible();
        const viewerUrl = new URL(await exportLink.getAttribute('href'), native.origin);
        expect(await (await page.request.get(viewerUrl.href)).text()).toBe(rows.join('\r\n') + '\r\n');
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
        await page.goto(native.origin + '/app/queue?release_q=' + '7'.repeat(24) + '#release-trackers');
        const legacyRow = results.getByRole('row', { name: /Fixture unavailable release/ });
        await expect(legacyRow).toContainText('Paused');
        await expect(legacyRow).toContainText('The tracked Bitbucket pull request is unavailable.');
        await expect(results.getByRole('link', { name: '1 tracker due', exact: true })).toHaveCount(0);
    });
});

test.describe('GitOps merge maintenance schedule', () => {
    test.use({ fixtureScenario: 'release-registry' });

    test('holds provider merge outside a repository maintenance window', async ({ native, page }) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const dateField = offset => new Date(Date.now() + offset * 60_000).toISOString().slice(0, 16);
        const starts = dateField(30);
        await saveMaintenanceSchedule(page, native.origin + '/settings/linux-hosts', 'GitOps weekly',
            starts, dateField(60), 1);

        const worker = native.startWorker();
        const workerPicker = page.getByLabel('Discovery and scan worker');
        await expect.poll(async () => {
            await page.goto(native.origin + '/settings/connections');
            return workerPicker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
                .then(() => workerPicker.locator('option').count(), () => 0);
        }, { timeout: 15_000 }).toBe(2);
        const assignedWorker = await workerPicker.locator('option').nth(1).getAttribute('value');
        await worker.stop();
        await page.locator('.asset-row').filter({ hasText: 'Fixture Bitbucket publication' }).getByRole('link', { name: 'Edit', exact: true }).click();
        await workerPicker.selectOption(assignedWorker);
        await page.getByLabel('Pull request merge schedule').selectOption({ label: 'GitOps weekly' });
        await page.getByRole('button', { name: /Save.*repository|Save and discover/ }).click();
        await page.goto(native.origin + '/remediations/' + '7'.repeat(24) + '#pull-request');
        const panel = page.getByRole('region', { name: 'Verified pull request' });
        await expect(panel.getByRole('link', { name: 'Open pull request' })).toHaveCount(0);
        const publish = panel.locator('form').filter({ has: page.getByRole('button', { name: 'Publish verified PR' }) });
        await expect(publish.getByLabel('Base branch')).toHaveValue('release/test');
        await expect(publish.getByText('Patch source commit', { exact: true })).toBeVisible();
        await expect(publish.getByText('a'.repeat(40), { exact: true })).toBeVisible();
        const checksum = createHash('sha256').update('--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n-old\n+new\n').digest('hex');
        await expect(publish.getByText('Patch SHA-256', { exact: true })).toBeVisible();
        await expect(publish.getByText(checksum, { exact: true })).toBeVisible();
        const id = 'e'.repeat(24);
        await page.goto(native.origin + '/remediations/' + id + '#pull-request');
        await expect(panel).toContainText('Schedule GitOps weekly · Revision 1');
        const nextWindow = panel.getByText(/^Next common merge window/);
        await expect(nextWindow.locator('time').first()).toHaveAttribute('datetime', starts + ':00.000Z');
        await panel.getByRole('button', { name: 'Merge verified PR' }).click();
        await expect(panel.getByRole('alert')).toContainText('repository maintenance window is closed');
        await expect(panel.getByRole('alert')).toContainText('Next common window opens');
        await expect(panel.getByRole('button', { name: 'Check merge status' })).toBeEnabled();
        const csv = await page.request.get(native.origin + '/settings/audit?format=csv&kind=source_publication&target=' + id);
        expect(await csv.text()).toContain('Next common window');

        await panel.getByRole('button', { name: 'Queue merge for next window' }).click();
        await expect(panel.getByText('Scheduled base branch release/test', { exact: true })).toBeVisible();
        await expect(panel.getByText('Merge queued for', { exact: false })).toBeVisible();
        await expect(panel.getByRole('button', { name: 'Merge verified PR' })).toHaveCount(0);
        const queuedProgress = await (await page.request.get(native.origin + '/api/remediations/' + id)).json();
        expect(queuedProgress.data.progress.active).toBe(true);
        expect(queuedProgress.data.progress.next_due_at).toBe(Date.parse(starts + ':00Z') / 1000);
        await panel.getByRole('link', { name: 'View scheduled merge in Queue' }).click();
        const queue = page.getByRole('region', { name: 'Scheduled merges' });
        const mergeRow = queue.getByRole('row').filter({ hasText: 'Fixture publication docker-base' });
        await expect(mergeRow).toContainText('Queued');
        await expect(mergeRow).toContainText('Scheduled base branch release/test');
        await expect(mergeRow).toContainText('Requested by fixture-admin');
        await expect(mergeRow.getByRole('link', { name: 'Inspect selected worker' }))
            .toHaveAttribute('href', new RegExp('worker_installation=' + assignedWorker));
        await mergeRow.getByRole('link', { name: 'Fixture publication docker-base' }).click();
        await expect(page.getByRole('link', { name: '← Scheduled merges' })).toBeVisible();

        await panel.getByRole('button', { name: 'Cancel scheduled merge' }).click();
        await expect(panel.getByRole('button', { name: 'Merge verified PR' })).toBeVisible();
        await panel.getByRole('link', { name: 'View scheduled merge in Queue' }).click();
        await expect(mergeRow).toContainText('Cancelled');
        const auditLink = mergeRow.getByRole('link', { name: 'View merge audit' });
        await expect(auditLink).toHaveAttribute('href', '/settings/audit?kind=source_publication&target=' + id);
        const scheduledAudit = await page.request.get(native.origin + '/settings/audit?format=csv&kind=source_publication&target=' + id);
        const scheduledCsv = await scheduledAudit.text();
        const queued = scheduledCsv.split('\r\n').find(row => row.includes('"fixture-admin","Pull request merge queued"'));
        const cancelled = scheduledCsv.split('\r\n').find(row => row.includes('"fixture-admin","Scheduled pull request merge cancelled"'));
        const job = auditCsvJobId(queued);
        expect(job).toBeTruthy();
        expect(auditCsvJobId(cancelled)).toBe(job);
        const jobAudit = await page.request.get(native.origin + '/settings/audit?format=csv&kind=source_publication&target=' + job);
        expect((await jobAudit.text()).split('\r\n').filter(Boolean)).toEqual(expect.arrayContaining([queued, cancelled]));
    });
});

test.describe('scheduled merge recovery', () => {
    test.use({ fixtureScenario: 'merge-confirmation-recovery' });

    test('resumes read-only confirmation checks after the retry limit', async ({ native, page }) => {
        const id = 'e'.repeat(24);
        const attempt = native.origin + '/remediations/' + id;
        await page.goto(attempt + '#pull-request');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const panel = page.getByRole('region', { name: 'Verified pull request' });
        const resume = panel.getByRole('button', { name: 'Resume automatic confirmation' });
        const form = panel.locator('form').filter({ has: page.getByRole('button', { name: 'Resume automatic confirmation' }) });
        const token = await form.locator('input[name="_token"]').inputValue();
        const connection = await form.getByLabel('Merge repository').inputValue();
        await resume.click();
        await expect(panel.getByText('Awaiting provider confirmation', { exact: true })).toBeVisible();
        const nextCheck = panel.getByText('Next check', { exact: false });
        await expect(nextCheck).toBeVisible();
        const nextTime = await nextCheck.locator('time').getAttribute('datetime');
        expect(Date.parse(nextTime) - Date.now()).toBeGreaterThan(500_000);
        await expect(resume).toHaveCount(0);
        await expect(panel.getByRole('button', { name: 'Merge verified PR' })).toHaveCount(0);

        const repeated = await page.request.post(attempt + '/pull-request', {
            multipart: { _token: token, connection, operation: 'resume_confirmation' },
        });
        expect(repeated.status()).toBe(422);
        const stopForm = panel.locator('form').filter({
            has: page.getByRole('button', { name: 'Stop automatic confirmation', exact: true }),
        });
        const stopToken = await stopForm.locator('input[name="_token"]').inputValue();
        const stoppedElsewhere = await page.request.post(attempt + '/pull-request', {
            multipart: { _token: stopToken, connection, operation: 'stop_confirmation' },
        });
        expect(stoppedElsewhere.ok()).toBe(true);
        await expect(panel).toContainText('Automatic confirmation stopped.', { timeout: 15_000 });
        await expect(nextCheck).toHaveCount(0);
        await expect(panel.getByRole('link', { name: 'Open pull request' })).toBeVisible();
        await resume.click();
        await expect(nextCheck.locator('time')).toHaveAttribute('datetime', nextTime);
        await panel.getByRole('link', { name: 'View scheduled merge in Queue' }).click();
        const row = page.getByRole('region', { name: 'Scheduled merges' }).getByRole('row')
            .filter({ hasText: 'Fixture publication docker-base' });
        await expect(row).toContainText('Awaiting provider confirmation');
        await expect(row).toContainText('Next check');
        await row.getByRole('link', { name: 'View merge audit' }).click();
        const resumed = page.getByRole('listitem').filter({ hasText: 'Provider merge confirmation resumed' });
        await expect(resumed).toHaveCount(2);
        await expect(resumed.first()).toContainText('fixture-admin');
        const stopped = page.getByRole('listitem').filter({ hasText: 'Provider merge confirmation stopped' });
        await expect(stopped).toHaveCount(1);
        await expect(stopped).toContainText('fixture-admin');
        const csv = await page.request.get(native.origin + '/settings/audit?format=csv&kind=source_publication&target=' + id);
        const rows = (await csv.text()).split('\r\n');
        const stoppedJob = auditCsvJobId(rows.find(row => row.includes('Provider merge confirmation stopped')));
        const resumedJobs = rows.filter(row => row.includes('Provider merge confirmation resumed')).map(auditCsvJobId);
        expect(stoppedJob).toBeTruthy();
        expect(resumedJobs).toContain(stoppedJob);
        expect(new Set(resumedJobs).size).toBe(2);
    });

    test('reconciles an unconfirmed queue row from recorded provider evidence', async ({ native, page }) => {
        await page.goto(native.origin + '/remediations/' + '9'.repeat(24) + '#pull-request');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const panel = page.getByRole('region', { name: 'Verified pull request' });
        await expect(panel).toContainText('The provider still has no confirmed merge');
        await expect(panel).toContainText('Confirmation checks 5');
        await expect(panel).toContainText('The provider denied access.');
        await panel.getByRole('link', { name: 'View scheduled merge in Queue' }).click();
        await expect(page.getByRole('region', { name: 'Scheduled merges' })).toContainText('The provider denied access.');
        await page.goBack();
        await panel.getByRole('button', { name: 'Check merge status' }).click();
        await expect(panel).not.toContainText('The provider still has no confirmed merge');
        await expect(panel).not.toContainText('The provider denied access.');
        await panel.getByRole('link', { name: 'View scheduled merge in Queue' }).click();
        const row = page.getByRole('region', { name: 'Scheduled merges' }).getByRole('row')
            .filter({ hasText: 'Fixture publication docker-base' });
        await expect(row).toContainText('Provider confirmed');
        const commit = 'c'.repeat(40);
        await expect(row).toContainText('Merge commit ' + commit);
        await row.getByRole('link', { name: 'View merge audit' }).click();
        const recovery = page.getByRole('listitem').filter({ hasText: 'Scheduled merge confirmed by manual check' });
        await expect(recovery).toContainText('fixture-admin');
        await expect(recovery).toContainText('Job 7');
        await expect(recovery).toContainText('Merge commit ' + commit);
        const csv = await page.request.get(native.origin + '/settings/audit?format=csv&kind=source_publication&target=' + commit);
        expect(csv.ok()).toBe(true);
        expect(await csv.text()).toContain('Scheduled merge confirmed by manual check');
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
        await expect(publication).toContainText('Provider reports a pending merge');
        const pendingAudit = await page.request.get(native.origin + '/settings/audit?format=csv&kind=source_publication&target=' + 'e'.repeat(24));
        expect(pendingAudit.ok()).toBe(true);
        expect(await pendingAudit.text()).toContain('Provider reports a pending merge');
        await expect(publication).toContainText('Verified base commit');
        await expect(publication).toContainText('release/test · ' + 'a'.repeat(40));
        await expect(publication).toContainText('Published head commit');
        await expect(publication).toContainText('b'.repeat(40));
        await publication.getByRole('link', { name: /View publication audit for base commit/ }).click();
        const baseEvent = page.getByRole('listitem').filter({ hasText: 'Pull request publication · Published' });
        await expect(baseEvent).toHaveCount(1);
        await expect(baseEvent).toContainText('Verified base ' + 'a'.repeat(40));
        const baseCsv = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        const baseExport = await page.request.get(native.origin + baseCsv);
        expect(await baseExport.text()).toContain('Verified base ' + 'a'.repeat(40));
        await page.goBack();
        await publication.getByRole('link', { name: /View publication audit for head commit/ }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('target') === 'b'.repeat(40));
        await expect(baseEvent).toHaveCount(3);
        await expect(baseEvent.first()).toContainText('Published head ' + 'b'.repeat(40));
        await page.goto(native.origin + '/remediations/' + '9'.repeat(24) + '#pull-request');
        await expect(publication.getByRole('heading', { name: 'Verified pull request' })).toBeVisible();
        await expect(publication.getByText('Verified base commit', { exact: true })).toHaveCount(0);
        await publication.getByRole('link', { name: /View publication audit for merge commit/ }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('target') === 'c'.repeat(40));
        const mergeEvent = page.getByRole('listitem').filter({ hasText: 'Pull request merge · Provider confirmed' });
        await expect(mergeEvent).toHaveCount(1);
        await expect(mergeEvent).toContainText('Merge commit ' + 'c'.repeat(40));
        const mergeCsv = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        expect(await (await page.request.get(native.origin + mergeCsv)).text()).toContain('Merge commit ' + 'c'.repeat(40));
        await page.goBack();
        await publication.getByRole('link', { name: 'Find Argo CD syncs for this commit' }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('kind') === 'argo_sync_observed'
            && url.searchParams.get('target') === 'c'.repeat(40));
        const syncEvent = page.getByRole('listitem').filter({ hasText: 'Argo CD sync observed' });
        await expect(syncEvent).toHaveCount(1);
        await expect(syncEvent).toContainText('fixture-release-operator');
        await expect(syncEvent).toContainText('c'.repeat(40));
        await expect(mergeEvent).toHaveCount(0);
        const syncCsv = await page.getByRole('link', { name: 'Download filtered CSV' }).getAttribute('href');
        expect(await (await page.request.get(native.origin + syncCsv)).text()).toContain('c'.repeat(40));
        await expect(syncEvent.getByRole('link', { name: /Find source publication/ })).toHaveCount(1);
        await syncEvent.getByRole('link', { name: 'Find source publication for ' + 'c'.repeat(40) }).click();
        await expect(mergeEvent).toHaveCount(1);
        const exactMerge = mergeEvent.getByRole('link', { name: '9'.repeat(24), exact: true });
        await expect(exactMerge).toHaveAttribute('href', /#execution-event-/);
        await exactMerge.click();
        await expect(page.locator(new URL(page.url()).hash)).toContainText('Pull request merge');
        await page.goto(native.origin + '/remediations/' + '8'.repeat(24) + '#pull-request');
        await expect(publication).toContainText('The recorded pull request was published against an earlier base.');
        await expect(publication.getByRole('button', { name: 'Merge verified PR' })).toHaveCount(0);
        const finding = await page.getByRole('link', { name: 'Original finding', exact: true }).getAttribute('href');
        const recovery = publication.getByRole('link', { name: 'Open finding to prepare a new patch' });
        await expect(recovery).toHaveAttribute('href', finding);
        const recoveryUrl = page.url();
        await publication.getByRole('link', { name: 'View publication audit', exact: true }).click();
        const scopedHold = page.getByRole('listitem').filter({ hasText: 'Pull request publication held' });
        await expect(scopedHold).toHaveCount(1);
        await expect(scopedHold).toContainText('Expected base ' + 'a'.repeat(40));
        await expect(page.getByRole('listitem').filter({ hasText: 'Pull request publication · Published' })).toHaveCount(1);
        await page.goto(recoveryUrl);
        await recovery.click();
        await expect(page).toHaveURL(new URL(finding, native.origin).href);
        await page.goto(native.origin + '/settings/audit?kind=source_publication');
        const held = page.getByRole('listitem').filter({ hasText: 'Pull request publication held' });
        await expect(held).toContainText('Expected base ' + 'a'.repeat(40));
        await expect(held).toContainText('fixture-admin');
        const pending = page.getByRole('listitem').filter({ hasText: 'Provider reports a pending merge' });
        await expect(pending.getByRole('link', { name: 'e'.repeat(24), exact: true })).toBeVisible();
        const confirmed = page.getByRole('listitem').filter({ hasText: 'Provider confirmed' });
        await expect(confirmed.getByRole('link', { name: '9'.repeat(24), exact: true })).toBeVisible();
        await expect(page.getByRole('listitem').filter({ hasText: 'Pull request publication · Published' })).toHaveCount(3);
        const csv = await page.request.get(native.origin + '/settings/audit?kind=source_publication&format=csv');
        expect(await csv.text()).toContain('"Pull request merge","' + '9'.repeat(24) + '","Provider confirmed · Published head ' + 'b'.repeat(40) + ' · Merge commit ' + 'c'.repeat(40) + '"');
    });
});

const fixtureGitopsImage = 'registry.example/fixture/gitops@sha256:' + 'b'.repeat(64);
const fixtureGitopsFinding = fixtureId(fixtureGitopsImage, 'PP-GITOPS-SOURCE-FIXTURE', 'fixture-package', fixtureGitopsImage, 'image');
test.describe('scoped Docker deployment access', () => {
    test.use({ fixtureScenario: 'docker-scoped-operator' });

    test('limits an Operator to the granted repository and host pair', async ({ native, page, browser }, testInfo) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password').fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.getByRole('button', { name: 'Sign in' })).toBeHidden();
        await page.goto(native.origin + '/app/users?add=1');
        await page.getByLabel('Username').fill('scoped-docker-operator');
        await page.getByRole('region', { name: 'Add user' }).getByRole('combobox', { name: 'Role', exact: true }).selectOption('operator');
        await page.getByLabel('Password', { exact: true }).fill(viewerPassword);
        await page.getByLabel('Restrict staging and verification to selected repository and host pairs').check();
        const host = page.getByRole('combobox', { name: 'Docker host for grant' });
        const other = await host.getByRole('option', { name: 'Fixture separate host' }).getAttribute('value');
        await host.selectOption({ label: 'Fixture authorized host' });
        const allowed = await host.inputValue();
        await page.getByRole('button', { name: 'Choose repository for Docker grant' }).click();
        await page.getByRole('button', { name: /Fixture restricted repository/ }).click();
        await page.getByRole('button', { name: 'Create user' }).click();
        await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
        const audit = await page.request.get(native.origin + '/settings/audit?format=csv&scope=all&kind=account_access');
        const grantAudit = await audit.text();
        expect(grantAudit).toMatch(/Docker grant for repository [0-9a-f]{64} on host/);
        expect(grantAudit).toContain('on host ' + allowed);
        await page.goto(native.origin + '/app/users?edit=scoped-docker-operator#local-user-scoped-docker-operator');
        await expect(page.getByRole('listitem').filter({ hasText: 'Fixture restricted repository · Fixture authorized host' }))
            .toContainText('Remove Docker grant');

        const operator = await browser.newPage();
        try {
            await operator.goto(native.origin + '/login');
            await operator.getByLabel('Username').fill('scoped-docker-operator');
            await operator.getByLabel('Password').fill(viewerPassword);
            await operator.getByRole('button', { name: 'Sign in' }).click();
            const call = async (id, operation, resource, docker_connection) => {
                const route = '/remediations/' + id;
                await operator.goto(native.origin + route + '#docker-deployment');
                const snapshot = await (await operator.request.get(native.origin + '/api' + route)).json();
                return operator.request.post(native.origin + route + '/docker-deployment/' + operation, {
                    multipart: { _token: snapshot.csrf.docker_deployment, docker_connection, resource },
                });
            };
            const approved = '46'.repeat(12);
            const staged = '4f'.repeat(12);
            const outside = '48'.repeat(12);
            expect((await call(approved, 'stage', 'fixture:latest', other)).status()).toBe(403);
            expect((await call(approved, 'stage', 'fixture:latest', '')).status()).toBe(403);
            expect((await call(outside, 'stage', 'fixture:latest', allowed)).status()).toBe(403);
            await expect(operator.getByRole('button', { name: 'Stage rebuilt image' })).toHaveCount(0);
            const adminDetail = async id => (await (await page.request.get(native.origin + '/api/remediations/' + id)).json()).data;
            const adminPlacement = async id => (await adminDetail(id)).docker_deployment.placement.status;
            expect(await adminPlacement(approved)).toBeNull();
            expect(await adminPlacement(outside)).toBeNull();
            expect((await call(approved, 'stage', 'fixture:latest', allowed)).status()).toBe(200);
            expect(await adminPlacement(approved)).toMatchObject({ connection: allowed, worker: 'a'.repeat(32), pending: true });
            const queuedStage = await adminPlacement(approved);
            await operator.reload();
            await expect(operator.getByRole('button', { name: 'Cancel queued request' })).toHaveCount(0);
            const stagePath = '/remediations/' + approved;
            const operatorSnapshot = await (await operator.request.get(native.origin + '/api' + stagePath)).json();
            const cancelPath = native.origin + stagePath + '/docker-deployment/cancel';
            const cancelJob = String(queuedStage.job);
            expect((await operator.request.post(cancelPath, {
                multipart: { _token: operatorSnapshot.csrf.docker_deployment, resource: cancelJob },
            })).status()).toBe(403);
            await page.goto(native.origin + stagePath + '#docker-deployment');
            await page.getByRole('button', { name: 'Cancel queued request' }).click();
            await expect(page.getByRole('region', { name: 'Docker deployment' }).getByRole('status')
                .filter({ hasText: 'The queued Docker request was canceled' })).toBeVisible();
            const cancellationLink = page.getByRole('link', { name: 'View cancellation in Audit' });
            await expect(cancellationLink).toHaveAttribute('href', '/settings/audit?kind=rollout&target=' + cancelJob);
            const auditUrl = new URL(await cancellationLink.getAttribute('href'), native.origin);
            auditUrl.searchParams.set('format', 'csv');
            auditUrl.searchParams.set('scope', 'all');
            const canceledAudit = await page.request.get(auditUrl.href);
            const canceledCsv = await canceledAudit.text();
            expect(canceledCsv).toContain('Docker request canceled');
            expect(canceledCsv).toContain('Canceled before worker claim · Job ' + cancelJob);
            expect(canceledCsv).toContain('fixture-admin');
            const canceledQueue = await (await page.request.get(native.origin + '/api/queue')).json();
            expect(canceledQueue.queues.failed.total).toBe(0);
            const cancellation = page.getByRole('region', { name: 'Execution timeline' });
            await expect(cancellation.getByText('Cancel queued Docker request', { exact: true })).toBeVisible();
            await expect(cancellation).toContainText('Recorded by fixture-admin');
            expect((await call(approved, 'stage', 'fixture:latest', allowed)).status()).toBe(200);
            const replacementStage = await (await page.request.get(native.origin + '/api' + stagePath)).json();
            expect(replacementStage.data.docker_deployment.placement.status.job).not.toBe(queuedStage.job);
            expect((await page.request.post(cancelPath, {
                multipart: { _token: replacementStage.csrf.docker_cancel, resource: cancelJob },
            })).status()).toBe(409);
            await page.goto(native.origin + '/app/users?edit=scoped-docker-operator#local-user-scoped-docker-operator');
            const docker = operator.getByRole('region', { name: 'Docker deployment' });
            await expect(docker.getByRole('option', { name: /Fixture authorized host/ })).toHaveCount(1);
            await expect(docker.getByRole('option', { name: /Fixture separate host|Dashboard Docker context/ })).toHaveCount(0);
            expect((await call(staged, 'observe', 'fixture', other)).status()).toBe(403);
            expect(await adminPlacement(staged)).toBeNull();
            expect((await call(staged, 'observe', 'fixture', allowed)).status()).toBe(200);
            expect(await adminPlacement(staged)).toMatchObject({ connection: allowed, worker: 'a'.repeat(32), pending: true });
            const progressResponse = response =>
                new URL(response.url()).pathname === '/api/remediations/' + staged && response.ok();
            await Promise.all([operator.waitForResponse(progressResponse), operator.reload()]);
            await expect(docker.getByRole('status')).toContainText('Update the assigned worker to process this request.');
            await operator.context().setOffline(true);
            await expect.poll(() => operator.evaluate(() => navigator.onLine)).toBe(false);
            const resumed = operator.waitForResponse(progressResponse, { timeout: 4000 });
            await operator.context().setOffline(false);
            await resumed;
            const queue = await page.context().newPage();
            try {
                await queue.goto(native.origin + '/app/queue?worker_installation=' + 'a'.repeat(32) + '#workers');
                await expect(queue.getByRole('list', { name: 'Assigned work backlog' })).toContainText('2 ready');
                await expect(queue.getByRole('status').filter({ hasText: 'Update the assigned worker' }))
                    .toContainText('process waiting Docker staging or verification requests');
            } finally {
                await queue.close();
            }

            await operator.context().setOffline(true);
            await page.getByRole('button', { name: 'Remove Docker grant for Fixture restricted repository' }).click();
            await page.getByRole('button', { name: 'Save user' }).click();
            await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
            const revoked = await page.request.get(native.origin + '/settings/audit?format=csv&scope=all&kind=account_access');
            expect(await revoked.text()).toMatch(new RegExp('Docker grant removed for repository [0-9a-f]{64} on host ' + allowed));

            const directory = testInfo.outputPath('assigned-worker');
            const sqlite = testInfo.project.metadata.database === 'sqlite';
            const identity = join(directory, sqlite ? 'worker-id' : 'var/worker-id');
            const tools = join(directory, 'tools');
            const sentinel = join(directory, 'docker-invoked');
            await mkdir(join(directory, 'var'), { recursive: true });
            await mkdir(tools);
            await writeFile(identity, 'a'.repeat(32) + '\n');
            await writeFile(join(tools, 'docker'), '#!/bin/sh\n: > "$PATCHROCKET_TEST_DOCKER_SENTINEL"\nexit 1\n', { mode: 0o700 });
            const worker = native.startWorker({
                PATH: tools, PATCHROCKET_TEST_DOCKER_SENTINEL: sentinel,
            }, directory, sqlite ? ['--identity-file', 'worker-id'] : []);
            try {
                for (const [id, status] of [[approved, 'approved'], [staged, 'monitoring']]) {
                    await expect.poll(() => adminPlacement(id), { timeout: 15_000 }).toMatchObject({
                        pending: false, error: "The requester's Docker authorization changed. Submit a new request from an authorized account.",
                    });
                    expect((await adminDetail(id)).change.status).toBe(status);
                    await page.goto(native.origin + '/remediations/' + id + '#execution-timeline');
                    const timeline = page.getByRole('region', { name: 'Execution timeline' });
                    await expect(timeline.getByText('Docker authorization check', { exact: true })).toBeVisible();
                    await expect(timeline).toContainText('Requested by scoped-docker-operator');
                }
                await expect(access(sentinel)).rejects.toMatchObject({ code: 'ENOENT' });
            } finally {
                await worker.stop();
            }
            const deniedRefresh = operator.waitForResponse(response => response.status() === 401
                && new URL(response.url()).pathname === '/api/remediations/' + staged);
            await operator.context().setOffline(false);
            await deniedRefresh;
            await expect(operator.getByRole('alert').filter({ hasText: 'Could not refresh live progress' }))
                .toContainText('Your session expired.');
            await expect(docker).toContainText('Waiting for the Docker worker to verify');
            await operator.goto(native.origin + '/remediations/' + approved);
            await expect(operator.getByRole('button', { name: 'Sign in' })).toBeVisible();
            await operator.getByLabel('Username').fill('scoped-docker-operator');
            await operator.getByLabel('Password').fill(viewerPassword);
            await operator.getByRole('button', { name: 'Sign in' }).click();
            expect((await call(approved, 'stage', 'different:latest', allowed)).status()).toBe(403);

            await page.goto(native.origin + '/app/users?edit=scoped-docker-operator#local-user-scoped-docker-operator');
            await page.getByRole('combobox', { name: 'Docker host for grant' }).selectOption(allowed);
            await page.getByRole('button', { name: 'Choose repository for Docker grant' }).click();
            await page.getByRole('button', { name: /Fixture restricted repository/ }).click();
            await page.getByRole('button', { name: 'Save user' }).click();
            await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
            await operator.goto(native.origin + '/login');
            await operator.getByLabel('Username').fill('scoped-docker-operator');
            await operator.getByLabel('Password').fill(viewerPassword);
            await operator.getByRole('button', { name: 'Sign in' }).click();
            expect((await call(staged, 'observe', 'fixture', allowed)).status()).toBe(200);
            const queuedObservation = await (await page.request.get(native.origin + '/api/remediations/' + staged)).json();
            const entered = join(directory, 'inspection-started');
            const release = join(directory, 'finish-inspection');
            const runtime = JSON.stringify({
                id: 'c'.repeat(64), name: '/fixture', image: 'sha256:' + '4'.padStart(64, '0'),
                running: true, paused: false, restarting: false, health: 'healthy',
            });
            await writeFile(join(tools, 'docker'), `#!/bin/sh
case "$1:$3:$4" in
    --context:context:inspect) printf '%s\\n' '"unix:///tmp/fixture-docker.sock"' ;;
    --host:info:*) printf '%s\\n' fixture-allowed-daemon ;;
    --host:container:inspect)
        : > "$FIXTURE_INSPECTION_STARTED"
        count=0
        until [ -f "$FIXTURE_FINISH_INSPECTION" ]; do
            count=$((count+1))
            [ "$count" -lt 100 ] || exit 1
            /bin/sleep .2
        done
        printf '%s\\n' '${runtime}' ;;
    *) exit 1 ;;
esac
`, { mode: 0o700 });
            const observing = native.startWorker({
                PATH: tools, FIXTURE_INSPECTION_STARTED: entered, FIXTURE_FINISH_INSPECTION: release,
            }, directory, sqlite ? ['--identity-file', 'worker-id'] : []);
            try {
                await expect.poll(() => access(entered).then(() => true, () => false), { timeout: 15_000 }).toBe(true);
                const observation = queuedObservation.data.docker_deployment;
                const activeCancel = await page.request.post(native.origin + observation.cancel_action, {
                    multipart: { _token: queuedObservation.csrf.docker_cancel, resource: String(observation.placement.status.job) },
                });
                expect(activeCancel.status()).toBe(409);
                await page.getByRole('button', { name: 'Remove Docker grant for Fixture restricted repository' }).click();
                await page.getByRole('button', { name: 'Save user' }).click();
                await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
                await writeFile(release, '');
                await expect.poll(() => adminPlacement(staged), { timeout: 15_000 }).toMatchObject({
                    pending: false, error: "The requester's Docker authorization changed. Submit a new request from an authorized account.",
                });
                expect((await adminDetail(staged)).change.status).toBe('monitoring');
            } finally {
                await writeFile(release, '');
                await observing.stop();
            }
        } finally {
            await operator.close();
        }
    });
});

test.describe('Docker maintenance schedule selection', () => {
    test.use({ fixtureScenario: 'docker-rollout' });

    test('shows recorded swap recovery and offers to resume the rollback', async ({ native, page }) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password').fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await page.goto(native.origin + '/remediations/' + '4a'.repeat(12));
        await page.getByRole('link', { name: 'Resume Docker rollback' }).click();
        const panel = page.getByRole('region', { name: 'Docker deployment' });
        await expect(panel.getByText('The last swap recovery restored the serving container', { exact: false })).toBeVisible();
        await expect(panel.getByRole('button', { name: 'Resume rollback' })).toBeEnabled();
        const evidence = panel.getByRole('link', { name: 'View recovery evidence' });
        const target = page.locator(await evidence.getAttribute('href'));
        await evidence.click();
        await expect(target.getByText('Recorded by fixture-admin')).toBeVisible();
        await expect(target.getByText('Health healthy')).toBeVisible();
        await expect(target.getByText('Docker daemon fixture-rollout-daemon')).toBeVisible();
        const audit = await page.request.get(native.origin + '/settings/audit?format=csv&scope=all&kind=rollout&target=' + '4a'.repeat(12));
        expect(audit.ok()).toBe(true);
        expect(await audit.text()).toContain('Docker daemon fixture-rollout-daemon');

        await page.goto(native.origin + '/remediations/' + '49'.repeat(12) + '#docker-deployment');
        await expect(panel.getByText('The last swap recovery could not confirm restoration. Inspect both containers before resuming.')).toBeVisible();
        const unconfirmed = panel.getByRole('link', { name: 'View recovery evidence' });
        const failedCheck = page.locator(await unconfirmed.getAttribute('href'));
        await unconfirmed.click();
        await expect(failedCheck.getByText('Failed', { exact: true })).toBeVisible();
        await expect(failedCheck.getByText('Health healthy')).toHaveCount(0);
    });

    test.describe('recorded Docker rollback endpoint', () => {
        test.use({
            fixtureEnv: async ({}, use, testInfo) => {
                const tools = testInfo.outputPath('rollback-tools');
                await mkdir(tools, { recursive: true });
                await writeFile(join(tools, 'docker'), `#!/bin/sh
case "$1 $2 $3" in
  '--context fixture-docker context') echo '"unix:///tmp/fixture-rollback.sock"' ;;
  '--host unix:///tmp/fixture-rollback.sock info') echo 'different-daemon' ;;
  *) exit 99 ;;
esac
`, { mode: 0o700 });
                await use({ PATH: tools });
            },
        });

        test('resolves the recorded context and refuses a different daemon', async ({ native, page }) => {
            await page.goto(native.origin + '/login');
            await page.getByLabel('Username').fill('fixture-admin');
            await page.getByLabel('Password').fill(native.password);
            await page.getByRole('button', { name: 'Sign in' }).click();
            await page.goto(native.origin + '/remediations/' + '4a'.repeat(12) + '#docker-deployment');
            const panel = page.getByRole('region', { name: 'Docker deployment' });
            await panel.getByRole('button', { name: 'Resume rollback' }).click();
            await expect(panel.getByRole('alert')).toContainText('The Docker daemon differs from the recorded rollout target.');
            await expect(panel.getByRole('button', { name: 'Resume rollback' })).toBeEnabled();
        });
    });

    test('verify a staged Docker image on its assigned worker and daemon', async ({ native, page }, testInfo) => {
        test.setTimeout(120_000);
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password').fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const tools = testInfo.outputPath('docker-verification-tools');
        await mkdir(tools, { recursive: true });
        const daemonFile = join(tools, 'daemon');
        const imageFile = join(tools, 'image');
        const inspectLog = join(tools, 'inspections');
        const provenance = join(tools, 'provenance');
        const scanLog = join(tools, 'scans');
        const candidate = 'sha256:' + '4'.padStart(64, '0');
        await writeFile(daemonFile, 'wrong-daemon');
        await writeFile(imageFile, 'sha256:' + 'f'.repeat(64));
        await writeFile(inspectLog, '');
        await writeFile(scanLog, '');
        await writeFile(provenance, JSON.stringify({ digest: candidate, labels: {} }));
        await writeFile(join(tools, 'docker'), `#!/bin/sh
case "$1:$3:\${4-}" in
  --context:context:inspect)
    if [ "$6" = '{{.Name}}' ]; then printf '%s\\n' "$2"
    else printf '%s\\n' '"unix:///tmp/fixture-docker.sock"'; fi ;;
  --context:container:ls) ;;
  --context:info:*) printf '%s\\n' observed-docker-daemon ;;
  --host:info:*) cat "$FIXTURE_DOCKER_DAEMON" ;;
  --host:image:inspect) cat "$FIXTURE_DOCKER_PROVENANCE" ;;
  --host:container:stop) : > "$FIXTURE_DOCKER_STOPPED" ;;
  --host:container:inspect)
    if [ "$8" = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ] || [ "$8" = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' ]; then
        running=true
        image='sha256:0000000000000000000000000000000000000000000000000000000000000003'
        if [ "$8" = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' ]; then
            image='sha256:0000000000000000000000000000000000000000000000000000000000000004'
            if [ -f "$FIXTURE_DOCKER_STOPPED" ]; then running=false; fi
        fi
        printf '{"id":"%s","image":"%s","service":"fixture-service","healthcheck":["CMD","true"],"running":%s,"paused":false,"restarting":false,"health":"healthy"}\n' "$8" "$image" "$running"
        exit
    fi
    printf 'inspect\\n' >> "$FIXTURE_DOCKER_INSPECTIONS"
    printf '{"id":"%s","name":"/fixture-app","image":"%s","running":true,"paused":false,"restarting":false,"health":"healthy"}\\n' 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' "$(cat "$FIXTURE_DOCKER_IMAGE")" ;;
  *) exit 1 ;;
esac
`, { mode: 0o700 });
        await writeFile(join(tools, 'trivy'), `#!/bin/sh
if [ "$3" = convert ]; then
  printf '%s' '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}'
  exit
fi
[ "$3" = image ] && [ "$7" = unix:///tmp/fixture-docker.sock ] || exit 1
for image do :; done
printf '%s\n' "$image" >> "$FIXTURE_DOCKER_SCANS"
printf '{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":"%s"},"Results":[{"Target":"alpine","Class":"os-pkgs","Type":"alpine","Packages":[{"Name":"fixture/library","Version":"2.0"}],"Vulnerabilities":[]}]}' "$image"
`, { mode: 0o700 });
        const env = {
            PATH: tools + ':' + process.env.PATH,
            FIXTURE_DOCKER_DAEMON: daemonFile,
            FIXTURE_DOCKER_STOPPED: join(tools, 'replacement-stopped'),
            FIXTURE_DOCKER_IMAGE: imageFile,
            FIXTURE_DOCKER_INSPECTIONS: inspectLog,
            FIXTURE_DOCKER_PROVENANCE: provenance,
            FIXTURE_DOCKER_SCANS: scanLog,
        };
        const worker = native.startWorker(env, tools);
        await page.goto(native.origin + '/settings/docker-hosts');
        const picker = page.getByLabel('Docker inventory worker');
        await expect.poll(async () => {
            await reloadDashboard(page);
            return picker.locator('option').count();
        }).toBe(2);
        const workerId = await picker.locator('option').nth(1).getAttribute('value');
        await page.getByLabel('Name', { exact: true }).fill('Assigned rollout host');
        await page.getByRole('textbox', { name: /^Docker context/ }).fill('fixture-rollout');
        await picker.selectOption(workerId);
        await page.getByRole('button', { name: 'Save and discover' }).click();
        const connection = page.locator('.asset-row').filter({ hasText: 'Assigned rollout host' });
        await expect.poll(async () => {
            await reloadDashboard(page);
            return connection.textContent();
        }).toContain('Docker containers inventoried.');
        await worker.stop();

        const change = '4f'.repeat(12);
        await page.goto(native.origin + '/remediations/' + change + '#docker-deployment');
        const panel = page.getByRole('region', { name: 'Docker deployment' });
        const verify = panel.getByRole('button', { name: 'Verify running container' });
        const target = panel.getByLabel('Docker host');
        await target.selectOption({ label: 'Assigned rollout host · fixture-rollout' });
        const selected = await target.inputValue();
        const requestFields = async () => {
            await panel.getByLabel('Docker container name or ID').fill('fixture-app');
            return verify.evaluate(button => Object.fromEntries(new FormData(button.form)));
        };
        const original = await requestFields();
        const endpoint = native.origin + '/remediations/' + change + '/docker-deployment/observe';
        await verify.click();
        await expect(panel).toContainText('Waiting for the Docker worker to verify');
        await expect(panel.getByRole('link', { name: 'Inspect assigned worker' }))
            .toHaveAttribute('href', '/app/queue?worker_installation=' + workerId + '#workers');
        const refreshDocker = panel.getByRole('button', { name: 'Refresh Docker status', exact: true });
        await expect(refreshDocker).toHaveAttribute('aria-disabled', 'false');
        await Promise.all([
            page.waitForResponse(response => response.request().method() === 'GET'
                && new URL(response.url()).pathname === '/api/remediations/' + change && response.ok()),
            refreshDocker.click(),
        ]);
        await expect(panel).toContainText('Waiting for the Docker worker to verify');
        expect((await page.request.post(endpoint, { multipart: original })).ok()).toBe(true);
        const different = await page.request.post(endpoint, { multipart: { ...original, resource: 'other-app' } });
        expect(different.status()).toBe(422);
        if (testInfo.project.metadata.database === 'postgres') {
            const directory = testInfo.outputPath('unassigned-docker-verification');
            await mkdir(directory, { recursive: true });
            const wrong = native.startWorker(env, directory);
            await expect.poll(async () => {
                const response = await page.request.get(native.origin + '/api/queue');
                return (await response.json()).workers.some(worker => worker.pid === wrong.pid);
            }, { timeout: 15_000 }).toBe(true);
            await reloadDashboard(page);
            await expect(panel).toContainText('Waiting for the Docker worker to verify');
            await wrong.stop();
        }
        const dockerWorker = native.startWorker(env, tools);
        await expect(panel.getByRole('alert')).toContainText('Docker daemon differs from the saved rollout target', { timeout: 15_000 });
        expect(await readFile(inspectLog, 'utf8')).toBe('');
        await writeFile(daemonFile, 'observed-docker-daemon');
        await target.selectOption(selected);
        await requestFields();
        await verify.click();
        await expect(panel.getByRole('alert')).toContainText('has not reached the expected running image', { timeout: 15_000 });
        await dockerWorker.stop();
        await writeFile(imageFile, candidate);
        await target.selectOption(selected);
        await requestFields();
        await verify.click();
        await expect(panel).toContainText('Waiting for the Docker worker to verify');
        await page.context().setOffline(true);
        const resumedWorker = native.startWorker(env, tools);
        await expect.poll(async () => {
            const response = await page.request.get(native.origin + '/api/remediations/' + change);
            return (await response.json()).data.change.status;
        }, { timeout: 15_000 }).toBe('deployed');
        await expect(panel).toContainText('Waiting for the Docker worker to verify');
        const reconciled = page.waitForResponse(response => response.ok()
            && new URL(response.url()).pathname === '/api/remediations/' + change, { timeout: 4000 });
        await page.context().setOffline(false);
        await reconciled;
        await expect(verify).toHaveCount(0);
        const runtime = page.getByRole('region', { name: 'Execution timeline' }).getByText('Docker daemon observed-docker-daemon', { exact: true });
        await expect(runtime.first()).toBeVisible();
        const audit = await page.request.get(native.origin + '/settings/audit?format=csv&scope=all&kind=rollout&target=' + change);
        const csv = await audit.text();
        expect(csv).toContain('Docker daemon observed-docker-daemon');
        expect(csv).toContain('Worker installation ' + workerId);
        expect(csv).toContain('fixture-admin');
        expect((await readFile(inspectLog, 'utf8')).trim().split('\n')).toHaveLength(2);

        await resumedWorker.stop();
        const approved = '46'.repeat(12);
        await page.goto(native.origin + '/remediations/' + approved + '#docker-deployment');
        const stage = panel.getByRole('button', { name: 'Stage rebuilt image' });
        async function submitStage() {
            await target.selectOption(selected);
            await panel.getByLabel('Local Docker image reference').fill('fixture-rebuilt:latest');
            await stage.click();
        }
        await submitStage();
        await expect(panel).toContainText('Waiting for the Docker worker to stage');
        const stagingWorker = native.startWorker(env, tools);
        await expect(panel.getByRole('alert')).toContainText('missing the approved patch SHA-256 label', { timeout: 15_000 });
        expect(await readFile(scanLog, 'utf8')).toBe('');
        await writeFile(provenance, JSON.stringify({
            digest: candidate, labels: {
                'org.patchrocket.patch-sha256': createHash('sha256').update('fixture Docker base patch').digest('hex'),
                'org.patchrocket.base': 'registry.example.test/base@sha256:' + 'e'.repeat(64),
            },
        }));
        await submitStage();
        await expect(verify).toBeVisible({ timeout: 25_000 });
        await expect(target).toHaveValue(selected);
        await expect(panel).toContainText(candidate);
        expect((await readFile(scanLog, 'utf8')).trim()).toBe(candidate);
        const stagedAudit = await page.request.get(native.origin + '/settings/audit?format=csv&scope=all&target=' + approved);
        expect(await stagedAudit.text()).toContain('Worker installation ' + workerId);

        await stagingWorker.stop();
        await page.goto(native.origin + '/settings/policy?rollout_change=' + approved + '#rollout-schedules');
        const schedules = page.locator('#rollout-schedules');
        async function submitSchedule() {
            await schedules.getByLabel('Staged change').selectOption(approved);
            await schedules.getByLabel('Docker host').selectOption(selected);
            await schedules.getByLabel('Previous Docker container').fill('a'.repeat(64));
            await schedules.getByLabel('Replacement Docker container').fill('b'.repeat(64));
            await schedules.getByLabel('Earliest time with UTC offset').fill('2035-01-01T00:00:00Z');
            await schedules.getByRole('button', { name: 'Schedule rollout' }).click();
            await expect(schedules).toContainText('Waiting for the Docker worker to check the container pair.');
        }
        await submitSchedule();
        await schedules.getByRole('button', { name: 'Cancel target check' }).click();
        await expect(schedules.getByRole('button', { name: 'Cancel target check' })).toHaveCount(0);
        const canceledAudit = await page.request.get(native.origin + '/settings/audit?format=csv&scope=all&kind=rollout_schedule&target=' + approved);
        expect(await canceledAudit.text()).toContain('Canceled');
        await submitSchedule();
        const scheduleWorker = native.startWorker(env, tools);
        const row = schedules.locator('#rollout-schedule-' + approved);
        await expect.poll(async () => {
            await reloadDashboard(page);
            return row.count();
        }).toBe(1);
        await expect(row).toContainText('Docker daemon observed-docker-daemon');
        await expect(row.getByRole('link', { name: 'Inspect assigned worker' }))
            .toHaveAttribute('href', '/app/queue?worker_installation=' + workerId + '#workers');
        await scheduleWorker.stop();

        await writeFile(daemonFile, 'different-daemon');
        await page.goto(native.origin + '/remediations/' + '49'.repeat(12) + '#docker-deployment');
        const resume = panel.getByRole('button', { name: 'Resume rollback' });
        await expect(target).toHaveValue(selected);
        await resume.click();
        await expect(panel).toContainText('Waiting for the Docker worker to roll back');
        await expect(panel.getByRole('link', { name: 'Inspect assigned worker' }))
            .toHaveAttribute('href', '/app/queue?worker_installation=' + workerId + '#workers');
        native.startWorker(env, tools);
        await expect(panel.getByRole('alert')).toContainText('The Docker daemon differs from the recorded rollout target.', { timeout: 15_000 });
        await expect(resume).toBeEnabled();
        await writeFile(daemonFile, 'observed-docker-daemon');
        await resume.click();
        await expect(panel).toContainText('Verified rollback image', { timeout: 15_000 });
        await access(env.FIXTURE_DOCKER_STOPPED);
        const rollbackAudit = await page.request.get(native.origin + '/settings/audit?format=csv&scope=all&kind=rollout&target=' + '49'.repeat(12));
        const rollbackCsv = await rollbackAudit.text();
        expect(rollbackCsv).toContain('Worker installation ' + workerId);
        expect(rollbackCsv).toContain('Docker daemon observed-docker-daemon');

    });

    test('select a saved maintenance schedule for staged Docker work', async ({ native, page }) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password').fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const now = new Date();
        const utc = ms => new Date(ms).toISOString().slice(0, 16);
        await saveMaintenanceSchedule(page, native.origin + '/settings/linux-hosts', 'Docker weekly',
            utc(now.getTime() - 60_000), utc(now.getTime() + 3_600_000), 1);
        await page.goto(native.origin + '/settings/policy#rollout-schedules');
        const panel = page.locator('#rollout-schedules');
        await expect(panel.locator('#rollout-schedule-' + '4d'.repeat(12)))
            .toContainText('Docker daemon fixture-rollout-daemon');
        await panel.getByLabel('Saved maintenance schedule').selectOption({ label: 'Docker weekly' });
        await expect(panel.getByText('First maintenance window', { exact: false })).toBeVisible();
        await expect(panel.getByText('Current or next window', { exact: false })).toBeVisible();
        await expect(panel.getByLabel('Earliest time with UTC offset')).toHaveCount(0);
        await panel.getByLabel('Saved maintenance schedule').selectOption('');
        await expect(panel.getByLabel('Earliest time with UTC offset')).toBeVisible();
        const failed = panel.locator('#rollout-schedule-' + '47'.repeat(12));
        await failed.getByRole('button', { name: 'Cancel rollout for Fixture failed Docker schedule' }).click();
        await expect(failed).toContainText('Canceled');
        await expect(panel.getByLabel('Staged change').locator('option[value="' + '47'.repeat(12) + '"]'))
            .toHaveText(/Fixture failed Docker schedule/);
    });
});

for (const [scenario, route, visible, postgresOnly] of [
    ['finding-sources', '/findings/' + createFixtureFindingId(), 'Fixture patch source', false],
    ['finding-kustomize', '/findings/' + fixtureGitopsFinding + '#prepare-patch', 'Kustomize transforms a matching deployment declaration. Review the overlay paths in the infrastructure repository before changing the image pin.', false],
    ['finding-argo-mapping-unavailable', '/findings/' + fixtureGitopsFinding + '#prepare-patch', 'The Argo Kustomize source mapping is unavailable. Check the source connection and rediscover the deployment repository before preparing a patch.', false],
    ['finding-argo-helm-mapped', '/findings/' + fixtureGitopsFinding + '#prepare-patch', 'The mapped Argo Helm Application owns this image pin. Check the saved chart and values repositories, rediscover the deployment repository, and confirm the workload declares a full commit tag.', false],
    ['finding-argo-helm-ready', '/findings/' + fixtureGitopsFinding + '#prepare-patch', 'Prepare an infrastructure image update', false],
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
            await openFixturePage(page, native.origin + route);
            await page.getByLabel('Username').fill('fixture-admin');
            await page.getByLabel('Password', { exact: true }).fill(native.password);
            await page.getByRole('button', { name: 'Sign in' }).click();
            await expect(page.getByText(visible, { exact: true }).first()).toBeVisible();
            if (scenario === 'finding-sources') {
                const repositories = page.getByRole('region', { name: 'Related source' });
                await expect(repositories.getByRole('listitem').filter({ hasText: 'Build repository' }))
                    .toContainText('Fixture patch source');
                await expect(repositories.getByRole('listitem').filter({ hasText: 'Deployment repository' }))
                    .toContainText('Fixture GitOps source for fixture-workload (fixture-cluster/fixture)');
                await expect(repositories.getByText('Second cluster deployment repository', { exact: true })).toHaveCount(0);
                const secondFinding = fixtureGitopsFinding;
                await page.goto(native.origin + '/findings/' + secondFinding);
                await expect(repositories).toContainText('Second cluster deployment repository for fixture-workload (second-cluster/fixture)');
                await expect(repositories).toContainText('Competing deployment repository');
                await expect(repositories.getByText('Fixture GitOps source', { exact: true })).toHaveCount(0);
                const preparation = page.getByRole('region', { name: 'Patch preparation' });
                await expect(preparation).toContainText('More than one deployment target matches this image.');
                await expect(preparation.getByRole('link', { name: 'Competing deployment repository', exact: true }))
                    .toHaveAttribute('href', /infra_path=deployment\.yaml&infra_exact=1#infrastructure-declarations$/);
                await expect(preparation).toContainText('Repository root · Commit');
                await expect(preparation).toContainText('deployment.yaml · second-cluster/fixture/fixture-workload/gitops');
                await preparation.getByRole('link', { name: 'Review mapping for Competing deployment repository' }).click();
                await expect(page).toHaveURL(/\/settings\/connections\?.*#repository-links$/);
                await expect(page.getByRole('link', { name: 'Return to patch preparation' }))
                    .toHaveAttribute('href', '/findings/' + secondFinding + '#prepare-patch');
                const mappingUrl = page.url();
                await page.getByRole('button', { name: 'Remove manual link', exact: true }).click();
                await expect(page).toHaveURL(native.origin + '/findings/' + secondFinding + '#prepare-patch');
                await expect(page.getByText('More than one deployment target matches this image.', { exact: false }))
                    .toHaveCount(0);
                await expect(page.getByRole('heading', { name: 'Prepare an infrastructure image update' })).toBeVisible();
                await page.goto(native.origin + '/settings/connections#repository-links');
                await expect(page.getByRole('region', { name: 'Recent repository link changes' }))
                    .toContainText('fixture-admin removed deployment configuration between fixture-workload and Competing deployment repository.');
                await page.goto(mappingUrl);
                await page.getByRole('button', { name: 'Link repository', exact: true }).click();
                await expect(page).toHaveURL(/\/assets\/.*#asset-relation-/);
                await page.goto(native.origin + '/settings/connections#repository-links');
                await expect(page.getByRole('region', { name: 'Recent repository link changes' }))
                    .toContainText('fixture-admin added deployment configuration between fixture-workload and Competing deployment repository.');
            } else if (scenario === 'finding-argo-mapping-unavailable') {
                const panel = page.getByRole('region', { name: 'Patch preparation' });
                await expect(panel.getByRole('list', { name: 'Unavailable Argo Kustomize mappings' })).toContainText('apps/shop.yaml');
                await expect(panel.getByRole('link', { name: 'Review repository connections' })).toHaveAttribute('href', '/settings/connections');
                await expect(panel.getByRole('button', { name: /prepare/i })).toHaveCount(0);
            } else if (scenario === 'finding-argo-helm-mapped') {
                const panel = page.getByRole('region', { name: 'Patch preparation' });
                await expect(panel.getByRole('list', { name: 'Mapped Argo Helm targets' })).toContainText('apps/shop.yaml');
                await expect(panel.getByRole('link', { name: 'Review Argo Helm repository mappings' })).toHaveAttribute('href', '/settings/connections');
                await expect(panel.getByRole('button', { name: /prepare/i })).toHaveCount(0);
            } else if (scenario === 'finding-argo-helm-ready') {
                const panel = page.getByRole('region', { name: 'Prepare an infrastructure image update' });
                await expect(panel).toContainText('apps/shop.yaml');
                await panel.getByLabel('Replacement image with commit tag').fill(
                    'registry.example/fixture/gitops:' + 'f'.repeat(40),
                );
                await panel.getByRole('button', { name: 'Queue patch', exact: true }).click();
                await expect(page).toHaveURL(/\/remediations\/[0-9a-f]{24}/);
            } else if (scenario === 'finding-kustomize') {
                const preparation = page.getByRole('region', { name: 'Patch preparation' });
                const targets = preparation.getByRole('list', { name: 'Matching Kustomize deployments' });
                await expect(targets.getByRole('listitem')).toHaveCount(1);
                await expect(targets).toContainText('second-cluster/fixture/fixture-workload/gitops');
                await expect(targets).toContainText('components/pin/kustomization.yaml');
                await expect(targets).toContainText('overlays/production/kustomization.yaml');
                await expect(preparation.getByRole('link', { name: 'Competing deployment repository', exact: true })).toBeVisible();
                await expect(page.getByRole('heading', { name: 'Prepare an infrastructure image update' })).toHaveCount(0);
                await targets.getByRole('link', { name: 'Second cluster deployment repository' }).click();
                await expect(page).toHaveURL(/infra_path=deployment\.yaml&infra_exact=1#infrastructure-declarations$/);
                const declaration = page.getByRole('region', { name: 'Infrastructure declarations' });
                await expect(declaration.getByRole('link', { name: 'components/pin/kustomization.yaml' })).toBeVisible();
                await page.goBack();
                await targets.getByRole('link', { name: 'overlays/production/kustomization.yaml' }).click();
                await expect(page).toHaveURL(/infra_overlay=overlays%2Fproduction%2Fkustomization\.yaml#infrastructure-overrides$/);
                await expect(declaration.getByRole('row').filter({ hasText: 'fixture/image' }))
                    .toContainText('sha256:' + 'b'.repeat(64));
                await expect(declaration.getByRole('row').filter({ hasText: 'fixture/helper' })).toHaveCount(0);
            } else if (scenario === 'executable-builds') {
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
        const history = editor.getByRole('region', { name: 'Recent host credential changes' });
        await expect(history).toContainText('fixture-admin saved the credential for registry.example:5443.');
        await expect(history).not.toContainText('fixture:exact-registry');
        await page.goto(native.origin + '/settings/registry-images?host=registry.example%3A5443#registry-host-credentials');
        await editor.getByLabel('Managed credential', { exact: true }).fill('fixture:exact-registry');
        await editor.getByRole('button', { name: 'Save host credential' }).click();
        await expect(page).toHaveURL(native.origin + '/settings/registry-images#registry-host-credentials');
        await expect(history.getByRole('listitem')).toHaveCount(1);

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
            const restricted = await tab.request.get(native.origin + '/settings/audit?format=csv');
            expect(restricted.status()).toBe(403);
        } finally {
            await viewer.close();
        }
        await page.goto(native.origin + '/settings/registry-images#registry-host-credentials');
        await editor.locator('.asset-row').filter({ hasText: 'registry.example:5443' })
            .getByRole('button', { name: 'Remove', exact: true }).click();
        await expect(history).toContainText('fixture-admin removed the credential for registry.example:5443.');
        await expect(history.getByRole('listitem')).toHaveCount(2);
        await page.goto(native.origin + '/settings/audit');
        await page.getByLabel('Event type').selectOption('registry_host_credential_changed');
        await page.getByRole('button', { name: 'Filter' }).click();
        await expect(page.getByRole('heading', { name: 'Operational events' })).toBeVisible();
        const download = page.getByRole('link', { name: 'Download filtered CSV' });
        await expect(download).toHaveAttribute('href', '/settings/audit?kind=registry_host_credential_changed&format=csv&scope=all');
        const exported = await page.request.get(native.origin + await download.getAttribute('href'));
        expect(exported.status()).toBe(200);
        expect(exported.headers()['content-type']).toContain('text/csv');
        expect(await exported.text()).toContain('"fixture-admin","Registry host credential changed","registry.example:5443","Removed"');
        expect(await exported.text()).not.toContain('fixture:exact-registry');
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

test('validates a shared Jenkins credential against the edited server', async ({ native, page }) => {
    await bootstrap(page, native);
    const server = 'https://jenkins.example/ci';
    const token = 'fixture-jenkins-token';
    const vault = await native.startVaultBundle({ server, username: 'fixture-jenkins', token }, 'jenkins');
    await configureVault(page, native, vault);
    await page.goto(native.origin + '/settings/delivery-discovery#jenkins-credentials');
    const editor = page.locator('#jenkins-credentials');
    const endpoint = editor.getByLabel('Jenkins base URL');
    await endpoint.fill(server + '/');
    await editor.getByLabel('Managed credential reference').fill('fixture:jenkins');
    const testReference = editor.getByRole('button', { name: 'Test reference' });
    await testReference.click();
    await expect(editor.getByRole('status')).toContainText('The credential bundle matches this Jenkins server.');
    await endpoint.fill('https://jenkins.example');
    await expect(editor.getByRole('status')).toHaveCount(0);
    const rejected = page.waitForResponse(response => response.url().endsWith('/manager-test') && response.status() === 422);
    await testReference.click();
    const response = await rejected;
    const body = await response.text();
    expect(body).toContain('must identify this exact server');
    expect(body).not.toContain(token);
    await expect(editor.getByRole('alert')).toContainText('must identify this exact server');
    expect(vault.requests).toEqual(Array(2).fill('/v1/secret/data/jenkins'));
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
        await expect(page).toHaveURL(/\/settings\/delivery-discovery\?jenkins=.*#jenkins-credentials$/);
        await expect(editor.getByLabel('Jenkins base URL')).toHaveValue('https://jenkins.example');
        await editor.getByLabel('Managed credential reference').fill('fixture:jenkins-server');
        await editor.getByRole('button', { name: 'Save Jenkins credential' }).click();
        await expect(editor.getByText('fixture:jenkins-server', { exact: true })).toBeVisible();
        await expect(page).toHaveURL(/\/settings\/delivery-discovery#jenkins-credentials$/);
        await editor.getByRole('link', { name: 'Edit credential' }).click();
        await expect(editor.getByLabel('Managed credential reference')).toHaveValue('fixture:jenkins-server');

        await page.goto(native.origin + '/settings/release-polling?jenkins=https%3A%2F%2Fjenkins.example#jenkins-credentials');
        await expect(editor.getByRole('button', { name: 'Save Jenkins credential' })).toHaveCount(0);
        await editor.getByRole('link', { name: 'Manage Jenkins server credentials' }).click();
        await expect(page).toHaveURL(/\/settings\/delivery-discovery\?jenkins=.*#jenkins-credentials$/);
        await expect(editor.getByLabel('Managed credential reference')).toHaveValue('fixture:jenkins-server');

        await page.goto(native.origin + route);
        await expect(release).toContainText('Jenkins uses the credential for https://jenkins.example');
        await release.getByRole('link', { name: 'Edit matching Jenkins server' }).click();
        await expect(editor.getByLabel('Managed credential reference')).toHaveValue('fixture:jenkins-server');
        await editor.getByRole('button', { name: 'Remove', exact: true }).click();
        await expect(editor.getByText('fixture:jenkins-server', { exact: true })).toHaveCount(0);
        await page.goto(native.origin + route);
        await expect(release.getByRole('link', { name: 'Configure Jenkins server' })).toBeVisible();
        await release.getByRole('link', { name: 'Configure Jenkins server' }).click();
        await editor.getByRole('link', { name: 'Credential audit history' }).click();
        const auditUrl = new URL(page.url());
        expect(auditUrl.searchParams.get('target')).toBe('https://jenkins.example');
        const changes = page.getByRole('listitem').filter({ hasText: 'Jenkins server credential' });
        await expect(changes).toHaveCount(2);
        for (const outcome of ['Saved', 'Removed']) {
            await expect(changes.filter({ hasText: outcome })).toContainText('fixture-admin');
        }
        const report = await page.request.get(auditUrl.href + '&format=csv');
        const csv = await report.text();
        expect(csv).toContain('"fixture-admin","Jenkins server credential","https://jenkins.example","Saved"');
        expect(csv).toContain('"fixture-admin","Jenkins server credential","https://jenkins.example","Removed"');
        expect(csv).not.toContain('fixture:jenkins-server');
    });
});

test.describe('inline release tracker settings', () => {
    test.use({ fixtureScenario: 'release-queue' });

    test('checks the job override against the current draft in both release editors', async ({ native, page }) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const job = 'https://jenkins.example/ci/job/release';
        const vault = await native.startVaultBundle({ job, username: 'fixture-user', token: 'fixture-job-token' }, 'jenkins-job', true);
        await configureVault(page, native, vault);
        const change = '6'.repeat(24);

        for (const [path, label] of [
            ['/settings/release-polling?edit=' + change, 'Managed Jenkins credential'],
            ['/remediations/' + change + '#release-tracking', 'Jenkins credential override'],
        ]) {
            await page.goto(native.origin + path);
            const endpoint = page.getByLabel('Jenkins job URL', { exact: true });
            await endpoint.fill(job + '/');
            const reference = page.getByLabel(label, { exact: true });
            await reference.fill('fixture:jenkins-job');
            const editor = page.locator('.credential-editor').filter({ has: reference });
            await editor.getByRole('button', { name: 'Test reference' }).click();
            await expect(editor.getByText('The credential bundle matches this Jenkins job.', { exact: false })).toBeVisible();
            await endpoint.fill(job + '-other');
            await editor.getByRole('button', { name: 'Test reference' }).click();
            await expect(editor.getByRole('alert')).toContainText('must identify this exact job or an enclosing server');
            await expect(reference).toHaveValue('fixture:jenkins-job');
        }
        expect(vault.requests).toEqual(Array(4).fill('/v1/secret/data/jenkins-job'));

        const draftJob = job + '-other';
        const reference = page.getByLabel('Jenkins credential override', { exact: true });
        const editor = page.locator('.credential-editor').filter({ has: reference });
        const registryDraft = page.getByLabel('Registry pull credential override');
        await registryDraft.fill('fixture:unsaved-registry');
        await editor.getByText('Store new credential in Vault KV', { exact: true }).click();
        await editor.getByLabel('Username', { exact: true }).fill('new-jenkins-user');
        await editor.getByLabel('Access token', { exact: true }).fill('new-jenkins-token');
        await editor.getByRole('button', { name: 'Store in Vault KV', exact: true }).click();
        await expect(editor.getByText('Stored in Vault KV. Save these settings to use it.')).toBeVisible();
        await expect(reference).toHaveValue(/^fixture:patchrocket\/dashboard\/[a-f0-9]{32}$/);
        await expect(page.getByLabel('Jenkins job URL', { exact: true })).toHaveValue(draftJob);
        await expect(registryDraft).toHaveValue('fixture:unsaved-registry');
        expect([...vault.stored.values()].map(value => JSON.parse(value))).toEqual([
            { job: draftJob, username: 'new-jenkins-user', token: 'new-jenkins-token' },
        ]);
        await editor.getByRole('button', { name: 'Test reference' }).click();
        await expect(editor.getByText('The credential bundle matches this Jenkins job.', { exact: false })).toBeVisible();
        await reloadDashboard(page);
        await expect(reference).toHaveValue('');

    });

    test('configures a published release and rejects a stale settings edit', async ({ native, page, browser }) => {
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
        await reloadDashboard(page);
        await release.getByText('Tracking settings', { exact: true }).click();
        await expect(release.getByLabel('Registry pull credential override')).toHaveValue('fixture:pull-current');
        await release.getByRole('button', { name: 'Resume on next poll' }).click();
        await expect(release).toContainText('Release check queued for the next poll.');
        const latestRequest = release.getByRole('link', { name: 'Audit for latest requested check' });
        await expect(latestRequest).toHaveAttribute('href', /^\/settings\/audit\?kind=rollout&target=[a-f0-9]{32}$/);
        const requestUrl = await latestRequest.getAttribute('href');
        await page.goto(native.origin + '/app/queue?release_state=due#release-trackers');
        const results = page.locator('#release-trackers');
        const nativeRow = results.getByRole('row', { name: /Fixture untracked publication/ });
        await expect(nativeRow.getByText('Due', { exact: true })).toBeVisible();
        await expect(results.getByRole('link', { name: '1 tracker due', exact: true })).toBeVisible();
        native.startWorker();
        await expect.poll(async () => {
            await page.getByRole('button', { name: 'Refresh', exact: true }).click();
            return await results.textContent();
        }, { timeout: 15_000 }).toContain('Last poll completed');
        await expect(results).toContainText('1 tracker selected');
        const releaseWorkerLink = page.getByRole('region', { name: 'Queues', exact: true })
            .getByRole('link', { name: 'Inspect workers for Release checks', exact: true });
        await expect(releaseWorkerLink).toHaveAttribute('href', /worker_transport=release-checks/);
        await releaseWorkerLink.click();
        await expect(page.getByRole('combobox', { name: 'Worker queue' })).toHaveValue('release-checks');
        await expect(page.getByText('Recently seen', { exact: true }).first()).toBeVisible();

        const change = '6'.repeat(24);
        await page.goto(native.origin + path + '#execution-timeline');
        await expect(latestRequest).toHaveAttribute('href', requestUrl);
        const timeline = page.locator('#execution-timeline');
        await expect(timeline.getByText('Release check requested', { exact: true })).toBeVisible();
        await expect(timeline.getByText('Release polling paused', { exact: true })).toBeVisible();
        await timeline.getByRole('link', { name: 'View request and result' }).click();
        await expect(page).toHaveURL(/kind=rollout&target=[a-f0-9]{32}$/);
        await expect(page.getByRole('listitem').filter({ hasText: 'Release check requested' })).toContainText('fixture-admin');
        await expect(page.getByRole('listitem').filter({ hasText: 'Release tracking' })).toContainText('worker');
        await expect(page.getByRole('listitem').filter({ hasText: 'Release polling paused' })).toHaveCount(0);
        const auditUrl = native.origin + '/settings/audit?kind=release_polling_requested&target=' + change + '&actor=fixture-admin';
        await page.goto(auditUrl);
        const requested = page.getByRole('listitem').filter({ hasText: 'Release check requested' });
        const paused = page.getByRole('listitem').filter({ hasText: 'Release polling paused' });
        await expect(requested).toContainText('fixture-admin');
        await expect(paused).toContainText('fixture-admin');
        expect(await (await page.request.get(auditUrl + '&format=csv')).text())
            .toContain('"fixture-admin","Release check requested","' + change + '","Queued for the next poll"');

        const settingsAuditUrl = native.origin + '/settings/audit?kind=release_polling_settings_saved&target=' + change;
        await page.goto(settingsAuditUrl);
        const settingsEvents = page.getByRole('listitem').filter({ hasText: 'Release polling settings saved' });
        await expect(settingsEvents).toHaveCount(2);
        await expect(settingsEvents.filter({ hasText: 'fixture-admin' })).toHaveCount(2);
        const settingsCsv = await (await page.request.get(settingsAuditUrl + '&format=csv')).text();
        expect(settingsCsv).toContain('"fixture-admin","Release polling settings saved","' + change + '","Polling paused"');
        expect(settingsCsv).not.toContain('fixture:pull-original');
        expect(settingsCsv).not.toContain('fixture:pull-current');

        const operator = await browser.newContext();
        try {
            const tab = await operator.newPage();
            await tab.goto(native.origin + path + '#execution-timeline');
            await tab.getByLabel('Username').fill('fixture-operator');
            await tab.getByLabel('Password', { exact: true }).fill(native.password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            await expect(tab.locator('#execution-timeline').getByText('Release check requested', { exact: true })).toBeVisible();
            await expect(tab.getByRole('link', { name: 'View request and result' })).toHaveCount(0);
            await expect(tab.getByRole('link', { name: 'Audit for latest requested check' })).toHaveCount(0);
        } finally {
            await operator.close();
        }
    });
});

test.describe('paused release placement', () => {
    test.use({ fixtureScenario: 'release-paused-placement' });

    test('disabling scheduled release checks in Settings cancels the unclaimed check', async ({ native, page }) => {
        const change = '6'.repeat(24);
        await page.goto(native.origin + '/settings/release-polling?edit=' + change);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await page.getByRole('checkbox', { name: 'Run scheduled release checks' }).uncheck();
        await page.getByRole('button', { name: 'Save polling settings' }).click();
        await expect(page).toHaveURL(native.origin + '/settings/release-polling');
        await page.goto(native.origin + '/remediations/' + change + '#execution-timeline');
        await expect(page.locator('#execution-timeline').getByText(/^Canceled before worker claim: \d+\.$/)).toBeVisible();
        await expect(page.getByRole('region', { name: 'Release tracking', exact: true })).toContainText('Previous verification evidence is retained.');
        const auditUrl = native.origin + '/settings/audit?kind=release_polling_settings_saved&target=' + change;
        await page.goto(auditUrl);
        await expect(page.getByRole('listitem').filter({ hasText: 'Release polling settings saved' }))
            .toContainText(/Canceled before worker claim: \d+/);
        expect(await (await page.request.get(auditUrl + '&format=csv')).text())
            .toMatch(/"fixture-admin","Release polling settings saved","[a-f0-9]+","Polling paused · Canceled before worker claim: \d+"/);
    });

    test('pauses an unclaimed release check and allows worker reassignment', async ({ native, page }) => {
        const path = '/remediations/' + '6'.repeat(24);
        await page.goto(native.origin + path + '#release-tracking');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const release = page.getByRole('region', { name: 'Release tracking', exact: true });
        await release.getByRole('button', { name: 'Pause', exact: true }).click();
        await expect(release.getByText('Polling paused.', { exact: true })).toBeVisible();
        await expect(release).toContainText('Previous verification evidence is retained.');
        await expect(page.locator('#execution-timeline').getByText(/^Canceled before worker claim: \d+\.$/)).toBeVisible();
        const queue = await (await page.request.get(native.origin + '/api/queue')).json();
        expect(queue.queues.failed.total).toBe(0);
        const auditUrl = native.origin + '/settings/audit?kind=release_polling_requested&target=' + '6'.repeat(24);
        expect(await (await page.request.get(auditUrl + '&format=csv')).text())
            .toMatch(/"fixture-admin","Release polling paused","[a-f0-9]+","Paused · Canceled before worker claim: \d+"/);

        await page.goto(native.origin + '/settings/connections');
        const repository = page.locator('.asset-row').filter({ hasText: 'Fixture assigned release repository' });
        await repository.getByRole('link', { name: 'Edit', exact: true }).click();
        const placement = page.getByLabel('Discovery and scan worker');
        await expect(placement).toHaveValue('a'.repeat(32));
        await placement.selectOption('');
        await expect(placement).toHaveValue('');
        await page.getByRole('button', { name: 'Save and discover' }).click();
        const worker = native.startWorker();
        await repository.getByRole('link', { name: 'Edit', exact: true }).click();
        await expect.poll(async () => {
            await reloadDashboard(page);
            return placement.inputValue({ timeout: 1000 }).catch(() => null);
        }).toBe('');
        await worker.stop();

        await page.goto(native.origin + path + '#release-tracking');
        await release.getByRole('button', { name: 'Resume on next poll' }).click();
        await expect(release).toContainText('Release check queued for the next poll.');
        const resumedWorker = native.startWorker();
        await expect(release.getByRole('status').filter({ hasText: 'Latest release check held.' }))
            .toContainText('The release has incomplete source and image verification evidence.', { timeout: 15_000 });
        await expect(release).toContainText('Previous verification evidence is retained.');
        await resumedWorker.stop();
    });
});

test.describe('offline inventory worker assignments', () => {
    test.use({ fixtureScenario: 'offline-worker-assignments' });

    test('clears offline registry and Linux assignments without a live worker', async ({ native, page }) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page).toHaveURL(native.origin + '/');
        for (const [path, title, label, save, auditKind, event] of [
            ['registry-images', 'Fixture offline registry worker', 'Registry scan worker', 'Save and scan', 'registry_inventory_worker', 'Registry scan worker changed'],
            ['linux-hosts', 'Fixture offline Linux worker', 'Linux inventory worker', 'Save host', 'linux_inventory_worker', 'Linux inventory worker changed'],
        ]) {
            await page.goto(native.origin + '/settings/' + path);
            const row = page.locator('.asset-row').filter({ hasText: title });
            await row.getByRole('link', { name: 'Edit', exact: true }).click();
            const worker = page.getByRole('combobox', { name: new RegExp('^' + label) });
            await expect(worker).toHaveValue('a'.repeat(32));
            await worker.selectOption('');
            await expect(worker).toHaveValue('');
            await page.getByRole('button', { name: save, exact: true }).click();
            await expect(page).toHaveURL(url => !url.searchParams.has('edit'));
            await row.getByRole('link', { name: 'Edit', exact: true }).click();
            await expect(worker).toHaveCount(0);
            await page.goto(native.origin + '/settings/audit?kind=' + auditKind);
            await expect(page.getByRole('listitem').filter({ hasText: event })).toContainText('fixture-admin');
        }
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

test('resumes a repository editor check after losing the status response', async ({ native, page }, testInfo) => {
    test.setTimeout(60_000);
    await bootstrap(page, native);
    const worker = native.startWorker();
    await expect.poll(async () => {
        await page.goto(native.origin + '/settings/connections');
        const picker = page.getByLabel('Worker for this access check');
        return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
            .then(() => picker.locator('option').count(), () => 0);
    }, { timeout: 15_000 }).toBe(2);
    const workerOption = await page.getByLabel('Worker for this access check').locator('option').nth(1).getAttribute('value');
    await worker.stop();
    const repository = await native.createRepository();
    const revision = execFileSync('git', ['-C', repository, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Repository draft');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByLabel('Worker for this access check').selectOption(workerOption);
    const statusPath = /\/api\/kubernetes\/checks\/[a-f0-9]{32}$/;
    let submissions = 0;
    page.on('request', request => {
        if (request.method() === 'POST' && request.url() === native.origin + '/api/repositories/test') submissions++;
    });
    await page.route(statusPath, route => route.fulfill({ status: 503, json: { error: 'Worker status temporarily unavailable.' } }), { times: 1 });
    await page.getByRole('button', { name: 'Test repository access' }).click();
    const resume = page.getByRole('button', { name: 'Resume repository access check' });
    await expect(resume).toBeVisible();
    const queueLink = page.getByRole('link', { name: 'View check in Queue' });
    await expect(queueLink).toHaveAttribute('href', /check_id=[a-f0-9]{32}/);
    const destination = await queueLink.getAttribute('href');
    let otherWorker;
    if (testInfo.project.name === 'postgres') {
        const directory = testInfo.outputPath('separate-worker-state');
        await mkdir(directory, { recursive: true });
        otherWorker = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' }, directory);
        const queue = await page.context().newPage();
        await queue.goto(native.origin + destination);
        const other = queue.locator('#workers').getByRole('row').filter({ hasText: 'PID ' + otherWorker.pid });
        await expect.poll(async () => {
            await queue.reload();
            return other.textContent({ timeout: 1000 }).catch(() => '');
        }).toContain('Recently seen');
        await expect(queue.locator('#connection-checks').getByText('Queued', { exact: true })).toBeVisible();
        await queue.close();
    }
    const restartedWorker = native.startWorker();
    await resume.click();
    await expect(page.getByText('The worker could read the repository and selected committed directory.')).toBeVisible({ timeout: 15_000 });
    await expect(queueLink).toHaveAttribute('href', destination);
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Repository draft');
    expect(submissions).toBe(1);
    await expect(page.getByText('Read commit ' + revision, { exact: true })).toBeVisible();
    await queueLink.click();
    await expect(page.locator('#connection-checks').getByText('Read commit ' + revision, { exact: true })).toBeVisible();
    await expect(page.locator('#connection-checks').getByRole('link', { name: 'Inspect selected worker' }))
        .toHaveAttribute('href', new RegExp('worker_installation=' + workerOption));
    await restartedWorker.stop();
    await page.goto(native.origin + '/settings/connections');
    await page.getByLabel('Name', { exact: true }).fill('Placed repository');
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByLabel('Discovery and scan worker').selectOption(workerOption);
    await page.getByRole('button', { name: 'Save and discover' }).click();
    const placed = page.locator('#source-repositories .asset-row').filter({ hasText: 'Placed repository' });
    await expect(placed.getByText('queued', { exact: true })).toBeVisible();
    await placed.getByRole('link', { name: 'Edit', exact: true }).click();
    await expect(page.getByLabel('Discovery and scan worker')).toHaveValue(workerOption);
    await page.getByLabel('Discovery and scan worker').selectOption('');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect(page.getByText('Wait for queued repository work to finish before changing its inventory worker.')).toBeVisible();
    const inventoryWorker = native.startWorker();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return placed.getByRole('link', { name: 'View asset' }).count();
    }).toBe(1);
    await page.goto(native.origin + '/settings/audit?kind=repository_inventory_worker');
    await expect(page.getByRole('listitem').filter({ hasText: 'Repository inventory worker changed' })).toContainText(workerOption);
    await inventoryWorker.stop();
    await page.goto(native.origin + '/settings/connections');
    const asset = await placed.getByRole('link', { name: 'View asset' }).getAttribute('href');
    await placed.getByRole('button', { name: 'Scan now' }).click();
    await placed.getByRole('button', { name: 'Cancel queued work' }).click();
    await expect(page.getByText('Queued repository work canceled.', { exact: true })).toBeVisible();
    await expect(placed.getByRole('link', { name: 'View asset' })).toHaveAttribute('href', asset);
    await expect(placed.getByRole('button', { name: 'Cancel queued work' })).toHaveCount(0);
    await page.goto(native.origin + '/settings/audit?kind=repository_inventory_canceled');
    await expect(page.getByRole('listitem').filter({ hasText: 'Repository inventory canceled' }))
        .toContainText(/Canceled queued jobs \d+/);
    await page.goto(native.origin + asset);
    await page.getByRole('button', { name: 'Scan now', exact: true }).click();
    const auditLink = page.getByRole('link', { name: 'View scan audit history' });
    await auditLink.click();
    await expect(page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Queued' })).toContainText(workerOption);
    const assetWorker = native.startWorker();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' }).count();
    }, { timeout: 15_000 }).toBe(1);
    await assetWorker.stop();
    await otherWorker?.stop();
    await page.goto(native.origin + '/settings/connections');
    await placed.getByRole('link', { name: 'Edit', exact: true }).click();
    await page.getByLabel('Discovery and scan worker').selectOption('');
    await page.getByRole('button', { name: 'Save and discover' }).click();
    await expect(page.getByText('Discovery queued.', { exact: true })).toBeVisible();
});

test('repairs and rechecks an onboarding repository before discovery', async ({ native, page }) => {
    await bootstrap(page, native);
    const repository = await native.createRepository();
    const revision = execFileSync('git', ['-C', repository, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const limitedWorker = native.startWorker({ PATH: '/patchrocket-fixture-without-tools' });
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Start with a repository' }).click();
    await page.getByLabel('Name', { exact: true }).fill('Guided source');
    const checkout = page.getByLabel('Absolute checkout path');
    await expect(checkout).toHaveAccessibleDescription(/use the path inside that container/);
    await checkout.fill(repository + '/missing-checkout');
    await page.getByRole('button', { name: 'Save and continue setup' }).click();
    await expect(page).toHaveURL(/\/settings\/getting-started\?connection=[a-f0-9]{32}#getting-started-discovery\//);
    await page.goto(native.origin + '/settings/getting-started');
    await page.getByRole('link', { name: 'Resume setup for Guided source' }).click();
    const setup = page.getByRole('region', { name: 'Set up Guided source' });
    const row = page.getByRole('region', { name: 'Inventory discovery' }).getByRole('row').filter({ hasText: 'Guided source' });
    await expect(row).toContainText('No discovery recorded');
    await expect(setup.getByRole('button', { name: 'Discover repository' })).toHaveCount(0);
    await setup.getByRole('button', { name: 'Check saved repository access' }).click();
    await expect(setup.getByRole('alert')).toHaveText('The local repository path does not exist or is inaccessible.', { timeout: 15000 });
    await expect(setup.getByRole('link', { name: 'View check in Queue' }))
        .toHaveAttribute('href', /\/app\/queue\?check_id=[a-f0-9]{32}#connection-checks\//);
    const setupUrl = page.url();
    await reloadDashboard(page);
    await expect(setup.getByRole('alert')).toHaveText('The local repository path does not exist or is inaccessible.');
    await setup.getByRole('link', { name: 'Edit repository settings' }).click();
    await page.getByLabel('Absolute checkout path').fill(repository);
    await page.getByRole('button', { name: 'Save and continue setup' }).click();
    await expect(page).toHaveURL(setupUrl);
    await expect(row).toContainText('No discovery recorded');
    await expect(setup.getByRole('alert')).toHaveCount(0);
    await expect(setup.getByRole('button', { name: 'Discover repository' })).toHaveCount(0);
    await setup.getByRole('button', { name: 'Check saved repository access' }).click();
    await expect(setup.getByRole('alert')).toContainText('Git could not be found.', { timeout: 15000 });
    await setup.getByRole('link', { name: 'View check in Queue' }).click();
    await expect(page.locator('#connection-checks')).toContainText('Git could not be found.');
    await page.goto(setupUrl);
    await limitedWorker.stop();
    native.startWorker();
    const check = setup.getByRole('button', { name: 'Check saved repository access' });
    await expect.poll(async () => {
        await reloadDashboard(page);
        return await check.isEnabled({ timeout: 1000 }).catch(() => false);
    }, { timeout: 15_000 }).toBe(true);
    let interrupted = false;
    await page.route(/\/api\/kubernetes\/checks\/[a-f0-9]{32}$/, route => {
        interrupted = true;
        return route.fulfill({ status: 503, json: { error: 'Worker status temporarily unavailable.' } });
    }, { times: 1 });
    await check.click();
    const success = setup.getByText('The worker could read the repository and selected committed directory.');
    const resume = setup.getByRole('button', { name: 'Resume repository access check' });
    await expect(success.or(resume)).toBeVisible({ timeout: 15_000 });
    if (await resume.isVisible()) await resume.click();
    await expect(success).toBeVisible({ timeout: 15_000 });
    expect(interrupted).toBe(true);
    const readCommit = setup.getByText('Read commit ' + revision, { exact: true });
    await expect(readCommit).toBeVisible();
    await reloadDashboard(page);
    await expect(readCommit).toBeVisible();
    await expect(row).toContainText('No discovery recorded');
    await setup.getByRole('button', { name: 'Discover repository' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return row.getByRole('link', { name: 'Open discovered asset for Guided source' }).count();
    }, { timeout: 15000 }).toBe(1);
    await row.getByRole('link', { name: 'View latest job for Guided source' }).click();
    const queue = page.getByRole('region', { name: 'Latest inventory jobs' });
    const scanAudit = queue.getByRole('link', { name: 'View scan audit for Guided source' });
    await expect(queue.getByRole('row').filter({ hasText: 'Guided source' })).toBeVisible();
    await expect(scanAudit).toHaveCount(0);
    await page.goBack();
    await setup.getByRole('button', { name: 'Scan repository' }).click();
    await expect.poll(async () => {
        await reloadDashboard(page);
        return page.getByRole('link', { name: 'View scan findings for source' }).count();
    }, { timeout: 15000 }).toBe(1);
    const findings = await page.getByRole('link', { name: 'View scan findings for source' }).getAttribute('href');
    const asset = new URL(findings, native.origin).pathname.split('/').pop();
    const audit = native.origin + '/settings/audit?kind=asset_scan_runs&target=' + asset;
    await page.getByRole('region', { name: 'Inventory scan complete' })
        .getByRole('link', { name: 'View scan audit history', exact: true }).click();
    await expect(page).toHaveURL(url => url.searchParams.get('kind') === 'asset_scan_runs'
        && url.searchParams.get('target') === asset && url.searchParams.has('setup_return'));
    const queued = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Queued' });
    const completed = page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' });
    await expect(queued).toHaveCount(1);
    await expect(queued).toContainText('browser-admin');
    const job = (await queued.textContent()).match(/Job (\d+)/)[1];
    await expect(completed).toHaveCount(1);
    await expect(completed).toContainText('Job ' + job);
    const exported = await (await page.request.get(audit + '&format=csv')).text();
    const firstQueueLink = await queued.getByRole('link', { name: 'Job ' + job + ' in Queue', exact: true }).getAttribute('href');
    expect(exported).toContain('"browser-admin","On-demand asset scan","' + asset + '","Queued","' + job + '"');
    expect(exported).toContain('"worker","On-demand asset scan","' + asset + '","Completed","' + job + '"');
    await completed.getByRole('link', { name: asset, exact: true }).click();
    await page.getByRole('link', { name: 'Scan audit history', exact: true }).click();
    await expect(page).toHaveURL(audit);
    await expect(completed).toContainText('Job ' + job);

    await page.goto(native.origin + '/settings/getting-started');
    await row.getByRole('link', { name: 'View latest job for Guided source' }).click();
    await expect(scanAudit).toHaveAttribute('href', '/settings/audit?kind=asset_scan_runs&target=' + job);
    await page.goBack();
    await native.failVulnerabilityScans();
    await row.getByRole('button', { name: 'Run vulnerability scan for Guided source' }).click();
    await row.getByRole('link', { name: 'View latest job for Guided source' }).click();
    await expect(scanAudit).toHaveAttribute('href', /target=\d+$/);
    const retryUrl = await scanAudit.getAttribute('href');
    const retryJob = new URL(retryUrl, native.origin).searchParams.get('target');
    expect(retryJob).not.toBe(job);
    await scanAudit.click();
    await expect(page).toHaveURL(native.origin + retryUrl);
    await expect(queued).toHaveCount(1);
    await expect(queued).toContainText('Job ' + retryJob);
    await expect(queued).not.toContainText(new RegExp('Job ' + job + '\\b'));
    await queued.getByRole('link', { name: 'Job ' + retryJob + ' in Queue', exact: true }).click();
    await expect(scanAudit).toHaveAttribute('href', retryUrl);
    await page.goto(audit);
    const previous = page.getByRole('listitem').filter({ hasText: new RegExp('Job ' + job + '(?!\\d)') });
    await expect(previous).toHaveCount(2);
    await expect(previous.getByRole('link', { name: 'Job ' + job + ' in Queue', exact: true })).toHaveCount(0);
    await page.goto(native.origin + firstQueueLink);
    await expect(queue.getByText('Queue no longer shows scan job ' + job + ' for this connection.', { exact: false })).toBeVisible();
    await expect(queue.getByRole('link', { name: 'View its audit history' }))
        .toHaveAttribute('href', '/settings/audit?kind=asset_scan_runs&target=' + job);
    await page.goto(setupUrl);
    await expect(setup.getByRole('button', { name: 'Retry vulnerability scan' })).toBeVisible({ timeout: 15000 });
    const retained = page.getByRole('region', { name: 'Last successful inventory scan' });
    await expect(retained.getByRole('link', { name: 'View scan findings for source' })).toHaveAttribute('href', findings);
    const retainedAudit = new URL(await retained.getByRole('link', { name: 'View scan audit history' }).getAttribute('href'), native.origin);
    expect(retainedAudit.searchParams.get('target')).toBe(asset);
    expect(retainedAudit.searchParams.get('setup_return')).toMatch(/#getting-started-scan-result$/);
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

        const sourceId = new URL(page.url()).searchParams.get('connection');
        await page.goto(native.origin + '/settings/getting-started');
        const resume = page.getByRole('link', { name: 'Resume setup for First source checkout' });
        await expect(resume).toHaveAttribute('href', '/settings/getting-started?connection=' + sourceId
            + '#getting-started-discovery/' + sourceId);
        await resume.click();
        const nextStep = page.getByRole('region', { name: 'Set up First source checkout' });
        await expect(nextStep).toContainText('Discovery is queued or running.');
        await expect(nextStep.getByRole('status').filter({ hasText: 'No inventory worker has a recent heartbeat.' })).toBeVisible();
        await nextStep.getByRole('link', { name: 'View discovery job in Queue' }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('inventory_connection') === sourceId);
        const queuedJob = page.getByRole('region', { name: 'Latest inventory jobs' })
            .getByRole('row').filter({ hasText: 'First source checkout' });
        await expect(queuedJob).toContainText('Queued');
        await page.getByRole('link', { name: '← Getting started' }).click();
        await expect(nextStep).toBeVisible();
        await nextStep.getByRole('link', { name: 'Open worker setup' }).click();
        await expect(page.locator('#getting-started-inventory-worker-startup')).toHaveAttribute('open', '');
        await expect(source.getByText('Queued', { exact: true })).toBeVisible();

        const worker = native.startWorker();
        const statusUrl = native.origin + '/api/settings/getting-started';
        await expect.poll(async () => {
            const response = await page.request.get(statusUrl);
            return (await response.json()).discovery.find(row => row.name === 'First source checkout')?.job?.status;
        }, { timeout: 15_000 }).toBe('failed');
        await page.getByRole('button', { name: 'Refresh checklist' }).click();
        await expect(retry).toBeVisible();
        await expect(nextStep.getByRole('button', { name: 'Retry discovery', exact: true })).toBeVisible();
        await expect(nextStep.getByRole('link', { name: 'View discovery job in Queue' }))
            .toHaveAttribute('href', new RegExp('inventory_connection=' + sourceId));

        const repo = await native.createRepository();
        await source.getByRole('link', { name: 'Edit First source checkout' }).click();
        await page.getByLabel('Absolute checkout path').fill(repo);
        await page.getByRole('button', { name: 'Save and discover' }).click();
        await expect.poll(async () => {
            const response = await page.request.get(statusUrl);
            return (await response.json()).discovery.find(row => row.name === 'First source checkout')?.discovery?.status;
        }, { timeout: 15_000 }).toBe('complete');
        await page.goto(native.origin + '/settings/getting-started?connection=' + sourceId);
        await nextStep.getByRole('button', { name: 'Check saved repository access' }).click();
        await expect(nextStep.getByText('The worker could read the repository and selected committed directory.'))
            .toBeVisible({ timeout: 15000 });
        await reloadDashboard(page);
        await expect(nextStep.getByText('The worker could read the repository and selected committed directory.')).toBeVisible();
        await expect(nextStep.getByRole('link', { name: 'View check in Queue' }))
            .toHaveAttribute('href', /\/app\/queue\?check_id=[a-f0-9]{32}#connection-checks\//);
        await page.goto(native.origin);
        await page.getByRole('link', { name: 'Resume inventory setup' }).click();
        await expect(page.getByRole('link', { name: 'Review discovery and scan' })).toBeVisible();
        await page.goto(native.origin + '/settings/getting-started?connection=' + sourceId
            + '#getting-started-discovery/' + sourceId);
        await worker.stop();
        await source.getByRole('button', { name: 'Run vulnerability scan for First source checkout' }).click();
        await expect.poll(async () => {
            const response = await page.request.get(statusUrl);
            return (await response.json()).discovery.find(row => row.name === 'First source checkout')?.job?.operation;
        }).toBe('scan');
        await nextStep.getByRole('link', { name: 'View scan job in Queue' }).click();
        await expect(queuedJob).toContainText('Queued');
        native.startWorker();
        await expect.poll(async () => {
            const response = await page.request.get(statusUrl);
            return (await response.json()).first_scan_complete;
        }, { timeout: 15000 }).toBe(true);
        await page.getByRole('link', { name: '← Getting started' }).click();
        const complete = page.getByRole('region', { name: 'Inventory scan complete' });
        await expect(complete).toBeFocused();
        await complete.getByRole('link', { name: 'View scan audit history' }).click();
        await expect(page.getByRole('listitem').filter({ hasText: 'On-demand asset scan · Completed' })).toBeVisible();
        await page.getByRole('link', { name: '← Getting started scan result' }).click();
        await expect(complete).toBeFocused();
        await complete.getByRole('link', { name: 'View scan findings for source' }).click();
        await expect(page).toHaveURL(/\/assets\/[a-f0-9]{64}.*#asset-vulnerabilities$/);
        await expect(page.locator('#asset-vulnerabilities')).toBeVisible();
        await page.getByRole('link', { name: '← Getting started' }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('connection') === sourceId
            && url.hash === '#getting-started-scan-result');
        await expect(complete).toBeFocused();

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
            await reloadDashboard(page);
            return page.locator('#execution-timeline').innerText();
        }, { timeout: 15_000 }).toContain('The chosen branch is unavailable in the configured checkout.');
        const original = new URL(page.url()).pathname;
        const summary = page.getByRole('region', { name: 'Attempt summary' });
        await expect(summary.getByRole('link', { name: 'Review and retry preparation' })).toBeVisible();
        await summary.getByRole('link', { name: 'Review and retry preparation' }).click();
        await expect(page.locator('#execution-timeline')).toBeFocused();
        await page.getByRole('button', { name: 'Retry preparation' }).click();
        await expect(page).toHaveURL(url => url.pathname !== original && url.pathname.startsWith('/remediations/'));
    });
});

test.describe('legacy asset scan schedule adoption', () => {
    test.use({ fixtureScenario: 'legacy-scan-schedule' });

    test('adopts an inactive schedule and retains its cadence and evidence', async ({ native, page }) => {
        await page.goto(native.origin + '/settings/scanning');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const row = page.locator('#saved-scan-schedules .asset-row').filter({ hasText: 'Fixture legacy repository' });
        await expect(row).toContainText('Every 90 minutes · Inactive');
        await expect(page.locator('#scan-scheduler')).toContainText('0 asset scans are ready to queue.');
        await expect(row.getByRole('button', { name: 'Adopt schedule' })).toBeVisible();
        await page.goto(native.origin + '/app/queue?scan_target=asset&scan_state=inactive#scheduled-scans');
        await page.getByRole('link', { name: 'Review inactive schedule for Fixture legacy repository' }).click();
        await expect(page.getByLabel('Interval in minutes')).toHaveValue('90');
        const selected = new URL(page.url());
        selected.searchParams.set('page', '2');
        await page.goto(selected.href);
        await expect(row).toHaveCount(0);
        await page.getByRole('button', { name: 'Adopt saved schedule' }).click();
        await expect(row).toContainText('Every 90 minutes · Due');
        await expect(row).toContainText('Retained legacy scan diagnostic');
        await expect(row.getByRole('button', { name: 'Adopt schedule' })).toHaveCount(0);
        await expect(page.locator('#scan-scheduler')).toContainText('1 asset scan is ready to queue.');

        const asset = createHash('sha256').update('repository//fixture/legacy').digest('hex');
        await page.goto(native.origin + '/settings/audit?kind=asset_scan_schedule_changed&target=' + asset);
        const adopted = page.getByRole('listitem').filter({ hasText: 'Asset scan schedule adopted' });
        await expect(adopted).toContainText('Every 90 minutes');
        await expect(adopted).toContainText('fixture-admin');
        expect(await (await page.request.get(page.url() + '&format=csv')).text())
            .toContain('"fixture-admin","Asset scan schedule adopted","' + asset + '","Every 90 minutes"');
    });
});

test.describe('asset scan schedule audit', () => {
    test.use({ fixtureScenario: 'default' });

    test('records an asset schedule save and removal', async ({ native, page }) => {
        const asset = createHash('sha256').update('repository//fixture/restricted').digest('hex');
        await page.goto(native.origin + '/settings/scanning?asset=' + asset);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await page.getByLabel('Interval in minutes').fill('90');
        await page.getByRole('button', { name: 'Save scan schedule' }).click();
        const schedule = page.locator('#saved-scan-schedules .asset-row').filter({ hasText: 'Fixture restricted repository' });
        await expect(schedule).toContainText('Every 90 minutes');
        await schedule.getByRole('button', { name: 'Remove', exact: true }).click();
        await expect(schedule).toHaveCount(0);

        await page.goto(native.origin + '/settings/audit?kind=asset_scan_schedule_changed&target=' + asset);
        await expect(page.getByRole('listitem').filter({ hasText: 'Asset scan schedule saved' })).toContainText('Every 90 minutes');
        await expect(page.getByRole('listitem').filter({ hasText: 'Asset scan schedule removed' })).toContainText('fixture-admin');
        const csv = await page.request.get(native.origin + '/settings/audit?kind=asset_scan_schedule_changed&target=' + asset + '&format=csv');
        expect(await csv.text()).toContain('"fixture-admin","Asset scan schedule saved","' + asset + '","Every 90 minutes"');

        await page.goto(native.origin + '/settings/scanning?asset=' + asset);
        await page.getByRole('button', { name: 'Save scan schedule' }).click();
        const queueUrl = native.origin + '/app/queue?scan_target=asset&scan_q=' + asset + '#scheduled-scans';
        await page.goto(queueUrl);
        await expect(page.getByRole('link', { name: '1 asset scan due', exact: true })).toBeVisible();
        await page.getByRole('link', { name: 'Review scan scheduler setup' }).click();
        const scheduler = page.locator('#scan-scheduler');
        await expect(scheduler).toContainText('No scheduler run has been recorded.');
        await expect(scheduler).toContainText('1 asset scan is ready to queue.');
        await page.getByRole('button', { name: 'Queue due scans' }).click();
        await expect(scheduler.getByRole('status')).toContainText('Queued 1 due scan.');
        await expect(scheduler).toContainText('0 asset scans are ready to queue.');
        await expect(schedule).toContainText('Running or queued');
        await page.goto(queueUrl);
        const scheduledScans = page.locator('#scheduled-scans');
        await expect(scheduledScans.getByRole('row', { name: /Fixture restricted repository/ })).toContainText('Queued');
        await expect(scheduledScans.getByRole('link', { name: '1 asset scan due', exact: true })).toHaveCount(0);
        await page.goto(native.origin + '/settings/scanning#scan-scheduler');
        await page.getByRole('button', { name: 'Queue due scans' }).click();
        await expect(page.locator('#scan-scheduler').getByRole('status')).toContainText('No scans are due.');
        await expect(schedule).toContainText('Running or queued');
        await page.goto(native.origin + '/settings/audit?kind=scheduled_asset_scan&target=' + asset);
        const queued = page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Queued' });
        await expect(queued).toHaveCount(1);
        await expect(queued).toContainText('fixture-admin');
        const job = (await queued.textContent()).match(/Job (\d+)/)[1];
        native.startWorker();
        const auditUrl = native.origin + '/settings/audit?kind=scheduled_asset_scan&target=' + job;
        await expect.poll(async () => {
            await page.goto(auditUrl);
            return page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Failed' }).count();
        }, { timeout: 15000 }).toBe(1);
        await expect(page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Failed' })).toContainText('worker');
        const jobCsv = await page.request.get(auditUrl + '&format=csv');
        expect(await jobCsv.text()).toContain('"worker","Scheduled asset scan","' + asset
            + '","Failed · The local repository path does not exist or is inaccessible.","' + job + '"');

        await page.goto(queueUrl);
        await expect(page.getByRole('link', { name: 'View scan audit history for Fixture restricted repository' }))
            .toHaveAttribute('href', '/settings/audit?kind=scheduled_asset_scan&target=' + asset);
        await page.getByRole('link', { name: 'Review scanner settings for Fixture restricted repository' }).click();
        await expect(page.getByLabel('Trivy timeout in seconds')).toBeVisible();
        await page.goBack();
        await page.getByRole('button', { name: 'Retry scan for Fixture restricted repository' }).click();
        await expect(page).toHaveURL(/\/app\/queue\?/);
        const assetAudit = native.origin + '/settings/audit?kind=scheduled_asset_scan&target=' + asset;
        const queuedJobs = page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Queued' });
        const failedJobs = page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Failed' });
        await expect.poll(async () => {
            await page.goto(assetAudit);
            return failedJobs.count();
        }, { timeout: 15000 }).toBe(2);
        await expect(queuedJobs).toHaveCount(2);
        await expect(queuedJobs.filter({ hasText: 'fixture-admin' })).toHaveCount(2);

        await page.goto(native.origin + '/settings/scanning#saved-scan-schedules');
        await expect(scheduler).toContainText('Last scheduler run completed');
        await expect(scheduler.locator('time')).toHaveAttribute('datetime', /^\d{4}-\d{2}-\d{2}T/);
        await schedule.getByRole('button', { name: 'Retry', exact: true }).click();
        await schedule.getByRole('link', { name: 'Scan audit history' }).click();
        await expect(page).toHaveURL(assetAudit);
        await expect(page.getByRole('listitem').filter({ hasText: 'Scheduled asset scan · Queued' }).first()
            .getByRole('link', { name: asset, exact: true })).toHaveAttribute('href', '/assets/' + asset);
        await expect(queuedJobs.filter({ hasText: 'fixture-admin' })).toHaveCount(3);
    });
});

test.describe('approval policy history', () => {
    test.use({ fixtureScenario: 'approval-policy' });

    test('requires a new review after a repository policy changes', async ({ native, page, browser }) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page).toHaveURL(native.origin + '/');
        const work = page.getByRole('region', { name: 'Work requiring attention' });
        await expect(work.getByText('Approval wait start unknown', { exact: true })).toBeVisible();
        await page.goto(native.origin + '/remediations/' + '7b'.repeat(12));
        const summary = page.getByRole('region', { name: 'Attempt summary' });
        await summary.getByLabel('Owner username').fill('fixture-operator');
        await summary.getByRole('button', { name: 'Save owner' }).click();
        await expect(summary.getByText('fixture-operator', { exact: true })).toBeVisible();
        const operator = await browser.newContext();
        try {
            const tab = await operator.newPage();
            await tab.goto(native.origin);
            await tab.getByLabel('Username').fill('fixture-operator');
            await tab.getByLabel('Password', { exact: true }).fill(native.password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            await tab.getByRole('link', { name: 'My approval reviews', exact: true }).click();
            const assigned = tab.getByRole('region', { name: 'Remediation results' }).locator('[id^="remediation-result-"]');
            await expect(assigned).toHaveCount(1);
            await expect(assigned.first()).toHaveAttribute('id', 'remediation-result-' + '7b'.repeat(12));
        } finally {
            await operator.close();
        }
        await page.goto(native.origin);
        await work.getByRole('link', { name: 'Unassigned approval reviews (2)', exact: true }).click();
        const unassigned = page.getByRole('region', { name: 'Remediation results' }).locator('[id^="remediation-result-"]');
        await expect(unassigned).toHaveCount(2);
        await expect(unassigned.first()).toHaveAttribute('id', 'remediation-result-' + '7a'.repeat(12));
        await expect(unassigned.last()).toHaveAttribute('id', 'remediation-result-' + '7c'.repeat(12));
        await page.goBack();
        await work.getByRole('link', { name: 'All approval reviews' }).click();
        await expect(page).toHaveURL(/status=awaiting_approval&sort=approval-wait#remediation-results$/);
        const results = page.getByRole('region', { name: 'Remediation results' });
        const attempts = results.locator('[id^="remediation-result-"]');
        await expect(attempts).toHaveCount(3);
        await expect(attempts.nth(0)).toHaveAttribute('id', 'remediation-result-' + '7b'.repeat(12));
        await expect(attempts.nth(1)).toHaveAttribute('id', 'remediation-result-' + '7a'.repeat(12));
        await expect(attempts.nth(2)).toHaveAttribute('id', 'remediation-result-' + '7c'.repeat(12));
        const requeued = results.getByRole('row').filter({ has: page.locator('#remediation-result-' + '7a'.repeat(12)) });
        await expect(requeued.locator('time[datetime="2026-11-23T09:00:00.000Z"]')).toBeVisible();
        await expect(results.getByText('Approval wait start unknown', { exact: true })).toBeVisible();
        const sorting = page.getByLabel('Sort attempts');
        await expect(sorting).toHaveValue('approval-wait');
        await sorting.selectOption('oldest');
        await page.getByRole('button', { name: 'Filter', exact: true }).click();
        await expect(attempts.first()).toHaveAttribute('id', 'remediation-result-' + '7a'.repeat(12));
        await page.goto(native.origin + '/remediations/' + '7a'.repeat(12) + '#approval');
        const approve = page.getByRole('button', { name: 'Approve verified patch', exact: true });
        await expect(approve).toBeVisible();
        const progressApi = native.origin + '/api/remediations/' + '7a'.repeat(12);
        const beforePolicy = await (await page.request.get(progressApi)).json();
        const knownVersion = beforePolicy.data.progress.version;
        expect(knownVersion).toMatch(/^[a-f0-9]{64}$/);
        const priorSnapshot = await page.request.get(progressApi + '?known=' + knownVersion);
        expect(priorSnapshot.headers()['cache-control']).toBe('no-store');
        expect(await priorSnapshot.json()).toEqual({ unchanged: true });
        const settingsContext = await browser.newContext({ storageState: await page.context().storageState() });
        const settings = await settingsContext.newPage();
        await settings.goto(native.origin + '/settings/policy');
        await settings.getByRole('link', { name: /approval policy for Fixture restricted repository/ }).click();
        const editorUrl = settings.url();
        await settings.getByRole('link', { name: 'Pending approvals for this repository', exact: true }).click();
        const repository = new URL(settings.url()).searchParams.get('repository');
        expect(repository).toMatch(/^[a-f0-9]{64}$/);
        const repositoryResults = settings.getByRole('region', { name: 'Remediation results' }).locator('[id^="remediation-result-"]');
        await expect(repositoryResults).toHaveCount(3);
        await settings.getByRole('searchbox', { name: 'Find a remediation' }).fill('Second');
        await settings.getByRole('button', { name: 'Filter', exact: true }).click();
        await expect(settings).toHaveURL(url => url.searchParams.get('repository') === repository);
        await expect(repositoryResults).toHaveCount(1);
        await expect(repositoryResults.first()).toHaveAttribute('id', 'remediation-result-' + '7b'.repeat(12));
        await settings.goto(native.origin + '/remediations?repository=' + '0'.repeat(64) + '#remediation-result-' + '7b'.repeat(12));
        await expect(settings.getByText('The selected attempt is unavailable.', { exact: true })).toBeVisible();
        await expect(repositoryResults).toHaveCount(0);
        await settings.goto(native.origin + '/assets/' + repository);
        await settings.getByRole('link', { name: 'Repository remediations', exact: true }).click();
        await expect(settings.getByRole('link', { name: 'Remove filter Repository Fixture restricted repository', exact: true })).toBeVisible();
        await expect(repositoryResults).toHaveCount(4);
        await settings.goto(editorUrl);
        const competingEditor = await settings.context().newPage();
        await competingEditor.goto(settings.url());
        await competingEditor.getByRole('checkbox', { name: 'Require independent verification' }).check();
        await page.context().setOffline(true);
        await settings.getByRole('button', { name: 'Save policy' }).click();
        await expect(settings.getByRole('link', { name: 'Approvals under revision 1' })).toBeVisible();
        const changedSnapshot = await (await page.request.get(progressApi + '?known=' + knownVersion)).json();
        expect(changedSnapshot.data.progress.version).not.toBe(knownVersion);
        expect(changedSnapshot.data.approval.policy.revision).toBe(1);
        await competingEditor.getByRole('button', { name: 'Save policy' }).click();
        await expect(competingEditor.getByRole('alert')).toContainText('This policy changed after you opened the editor.');
        await settings.reload();
        const history = settings.getByRole('region', { name: 'Recent policy changes' });
        await expect(history.getByRole('listitem')).toHaveCount(1);
        await expect(history).toContainText('Independent verification optional');
        await competingEditor.close();
        await settingsContext.close();

        const staleApproval = await page.request.post(native.origin + '/remediations/' + '7a'.repeat(12) + '/approve', {
            multipart: { _token: beforePolicy.csrf.approve, reviewed_policy: beforePolicy.data.approval.policy_version },
        });
        expect(staleApproval.status()).toBe(422);
        expect(await staleApproval.text()).toContain('The repository policy changed. Refresh and review it before approving.');
        await page.bringToFront();
        const review = page.getByRole('region', { name: 'Approval', exact: true });
        await expect(approve).toBeVisible();
        await page.context().setOffline(false);
        await expect(review).toContainText('Current policy revision 1 · Independent verification optional', { timeout: 4000 });
        await expect(approve).toHaveCount(0);
        await review.getByRole('button', { name: 'Acknowledge updated policy', exact: true }).click();
        await approve.click();
        await expect(page.getByText(/^Policy revision 1 · Independent verification optional/)).toBeVisible();
    });

    test('records repository policy saves and restricts history to administrators', async ({ native, page, browser }) => {
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page).toHaveURL(native.origin + '/');
        await page.goto(native.origin + '/settings/policy');
        await page.getByRole('link', { name: /approval policy for Fixture restricted repository/ }).click();
        const history = page.getByRole('region', { name: 'Recent policy changes' });
        await expect(history.getByText('No policy changes recorded.')).toBeVisible();

        const independent = page.getByRole('checkbox', { name: 'Require independent verification' });
        await independent.check();
        await page.getByRole('button', { name: 'Save policy' }).click();
        await expect(history.getByRole('listitem')).toHaveCount(1);
        await expect(history.getByRole('listitem').first()).toContainText('fixture-admin');
        await expect(history.getByRole('listitem').first()).toContainText('Independent verification required');

        await independent.uncheck();
        await page.getByRole('button', { name: 'Save policy' }).click();
        await expect(history.getByRole('listitem')).toHaveCount(2);
        await expect(history.getByRole('listitem').first()).toContainText('Independent verification optional');
        await expect(history.getByRole('listitem').last()).toContainText('Independent verification required');

        const operator = await browser.newContext();
        try {
            const operatorPage = await operator.newPage();
            await operatorPage.goto(native.origin + '/login');
            await operatorPage.getByLabel('Username').fill('fixture-operator');
            await operatorPage.getByLabel('Password', { exact: true }).fill(native.password);
            await operatorPage.getByRole('button', { name: 'Sign in' }).click();
            await expect(operatorPage).toHaveURL(native.origin + '/');
            expect((await operatorPage.goto(page.url())).status()).toBe(403);
            await expect(operatorPage.getByRole('region', { name: 'Recent policy changes' })).toHaveCount(0);
            await operatorPage.goto(native.origin + '/remediations/' + '7a'.repeat(12) + '#approval');
            const review = operatorPage.getByRole('region', { name: 'Approval', exact: true });
            await expect(review).toContainText('Current policy revision 2 · Independent verification optional');
            await expect(review.getByRole('link', { name: 'View repository policy' })).toHaveCount(0);
            await expect(review.getByRole('button', { name: 'Approve verified patch' })).toHaveCount(0);
        } finally {
            await operator.close();
        }

        await history.getByRole('link', { name: 'View repository audit history' }).click();
        await expect(page).toHaveURL(/\/settings\/audit\?kind=approval_policy_saved&target=.+/);
        const entries = page.getByRole('listitem').filter({ hasText: 'Approval policy saved' });
        await expect(entries).toHaveCount(2);
        await expect(entries.first()).toContainText('Revision 2 · Independent verification optional');
        await expect(entries.last()).toContainText('Revision 1 · Independent verification required');
        await expect(entries.first()).toContainText('fixture-admin');
        await expect(entries.first().getByRole('link', { name: 'Fixture restricted repository' }))
            .toHaveAttribute('href', /\/settings\/policy\?repository=.*#/);
        const csv = await page.request.get(native.origin + '/settings/audit?kind=approval_policy_saved&format=csv');
        expect(csv.ok()).toBe(true);
        expect(await csv.text()).toMatch(/"fixture-admin","Approval policy saved","[^"]+","Revision 2 · Independent verification optional · Allowed strategies [^"]*npm/);

        const change = '7a'.repeat(12);
        const policyEditor = await entries.first().getByRole('link', { name: 'Fixture restricted repository' }).getAttribute('href');
        await page.goto(native.origin + '/remediations/' + change + '#approval');
        const approval = page.getByRole('region', { name: 'Approval', exact: true });
        await expect(approval).toContainText('Current policy revision 2 · Independent verification optional');
        await expect(approval.getByRole('link', { name: 'View repository policy' })).toHaveAttribute('href', policyEditor);
        await page.getByRole('button', { name: 'Approve verified patch', exact: true }).click();
        await expect(page.getByText(/^Policy revision 2 · Independent verification optional/)).toBeVisible();
        await page.goto(native.origin + policyEditor);
        await independent.check();
        await page.getByRole('checkbox', { name: 'npm', exact: true }).uncheck();
        await page.getByRole('button', { name: 'Save policy' }).click();
        await expect(history.getByRole('listitem')).toHaveCount(3);
        const latestApprovals = await history.getByRole('link', { name: 'Approvals under revision 3' }).getAttribute('href');
        await history.getByRole('link', { name: 'Approvals under revision 2' }).click();
        const approved = page.getByRole('listitem').filter({ hasText: 'Remediation approved' });
        await expect(approved).toHaveCount(1);
        await expect(approved).toContainText('Policy revision 2 · Independent verification optional');
        const approvalsCsv = await page.request.get(page.url() + '&format=csv');
        expect(await approvalsCsv.text()).toContain('Approved · Policy revision 2 · Independent verification optional');
        await page.goto(native.origin + policyEditor);
        await page.getByRole('link', { name: 'Approval history for this repository', exact: true }).click();
        await expect(approved).toHaveCount(1);
        await expect(approved).toContainText('Policy revision 2 · Independent verification optional');
        const repositoryExport = await page.request.get(page.url() + '&format=csv&scope=all');
        expect(await repositoryExport.text()).toContain('Approved · Policy revision 2 · Independent verification optional');
        await page.goto(native.origin + policyEditor);
        await page.getByRole('link', { name: 'Repository activity report', exact: true }).click();
        await expect(page.getByLabel('Repository asset ID')).toHaveValue(new URL(policyEditor, native.origin).searchParams.get('repository'));
        await expect(approved).toHaveCount(1);
        await expect(entries).toHaveCount(3);
        const activityRepository = new URL(page.url()).searchParams.get('repository_scope');
        await entries.getByRole('link', { name: 'Approvals under revision 2', exact: true }).click();
        await expect(page).toHaveURL(url => url.searchParams.get('repository_scope') === activityRepository);
        await expect(approved).toHaveCount(1);
        await page.goto(native.origin + latestApprovals);
        await expect(approved).toHaveCount(0);
        await page.goto(native.origin + '/remediations/' + change + '#execution-timeline');
        await page.getByRole('link', { name: 'View applied policy revision' }).click();
        await expect(entries).toHaveCount(1);
        await expect(entries.first()).toContainText('Revision 2 · Independent verification optional');
        await expect(entries.first()).toContainText(/Allowed strategies .*npm/);
        await entries.first().getByRole('link', { name: 'Approvals under revision 2' }).click();
        await expect(approved).toHaveCount(1);
        await approved.getByRole('link', { name: change, exact: true }).click();
        await expect(page).toHaveURL(/#execution-event-/);
        await expect(page.getByRole('link', { name: 'View applied policy revision' })).toBeVisible();
        await withAuditReviewer(page, native, { kind: 'remediation_approved', target: change }, async (reviewer, exportCsv) => {
            const row = reviewer.getByRole('listitem').filter({ hasText: 'Remediation approved' });
            await expect(row).toContainText('Policy revision 2 · Independent verification optional');
            expect(exportCsv).toContain('Policy revision 2 · Independent verification optional');
            expect(exportCsv).not.toContain('Policy revision 3');
        });
    });
});

test.describe('repository audit access', () => {
    test.use({ fixtureScenario: 'repository-audit' });

    test('limits audit rows and exports to directly attributed repositories', async ({ native, page, browser }) => {
        const auditUrl = native.origin + '/settings/audit';
        const userEditor = native.origin + '/app/users?edit=fixture-viewer';
        const id = key => createHash('sha256').update(key).digest('hex');
        async function signIn(tab, username) {
            await tab.goto(native.origin + '/login');
            await tab.getByLabel('Username').fill(username);
            await tab.getByLabel('Password', { exact: true }).fill(native.password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            await expect(tab).toHaveURL(native.origin + '/');
        }
        await signIn(page, 'fixture-admin');
        const approvalReport = await page.request.get(auditUrl + '?' + new URLSearchParams({
            kind: 'remediation_approved', format: 'csv', scope: 'all', target: id('repository/audit-acceptance'),
        }));
        expect(approvalReport.status()).toBe(200);
        const approvals = await approvalReport.text();
        expect(approvals).toContain('acceptance-approver');
        expect(approvals).not.toContain('production-approver');
        const activity = new URLSearchParams({ format: 'csv', scope: 'all', repository_scope: id('repository/audit-acceptance') });
        const activityResponse = await page.request.get(auditUrl + '?' + activity);
        expect(activityResponse.status()).toBe(200);
        const activityCsv = await activityResponse.text();
        for (const actor of ['acceptance-approver', 'acceptance-verifier', 'acceptance-scanner',
            'acceptance-schedule-editor', 'acceptance-link-editor']) expect(activityCsv).toContain(actor);
        for (const actor of ['production-approver', 'production-verifier', 'production-scanner', 'shared-scanner']) expect(activityCsv).not.toContain(actor);
        await page.goto(userEditor);
        const accountData = await (await page.request.get(native.origin + '/api/admin/users?page=1&edit=fixture-viewer')).json();
        const invalid = await page.request.put(native.origin + '/api/admin/users/fixture-viewer', {
            headers: { 'x-csrf-token': accountData.csrf },
            data: { role: 'viewer', mode: 'edit', audit_read: false, audit_repositories: [id('image/audit-shared')],
                expected_audit_read: false, expected_audit_repositories: [] },
        });
        expect(invalid.status()).toBe(422);
        const auditEnabled = page.getByRole('checkbox', { name: 'View and export operational audit' });
        await auditEnabled.check();
        await page.getByLabel('Audit coverage').selectOption('selected');
        await page.getByRole('button', { name: 'Choose repository for audit' }).click();
        await page.getByRole('button', { name: /Audit acceptance/ }).click();
        await page.getByRole('button', { name: 'Save user' }).click();
        await expect(page.getByText('Saved.', { exact: true })).toBeVisible();

        const viewer = await browser.newPage();
        try {
            await signIn(viewer, 'fixture-viewer');
            await viewer.getByRole('link', { name: 'Audit history', exact: true }).click();
            await expect(viewer.getByText('Showing approvals and direct scans', { exact: false })).toBeVisible();
            const approval = viewer.getByRole('listitem').filter({ hasText: 'Remediation approved' });
            await expect(approval).toContainText('acceptance-approver');
            await expect(approval.getByRole('link', { name: 'View independent verification' })).toHaveCount(0);
            await expect(viewer.getByText('acceptance-scanner', { exact: false })).toBeVisible();
            await expect(viewer.locator('body')).not.toContainText('production-scanner');
            await expect(viewer.getByRole('link', { name: 'Older events' })).toHaveCount(0);
            const filteredExport = viewer.getByRole('link', { name: 'Download filtered CSV' });
            const acceptance = id('repository/audit-acceptance');
            await viewer.goto(auditUrl + '?repository_scope=' + acceptance);
            await viewer.getByRole('link', { name: 'Filter audit by actor acceptance-scanner', exact: true }).click();
            await expect(viewer.getByLabel('Actor', { exact: true })).toHaveValue('acceptance-scanner');
            await expect(filteredExport).toHaveAttribute('href', /[?&]actor=acceptance-scanner(?:&|$)/);
            await expect(filteredExport).toHaveAttribute('href', new RegExp('[?&]repository_scope=' + acceptance + '(?:&|$)'));
            const filteredReport = await viewer.request.get(new URL(await filteredExport.getAttribute('href'), auditUrl).href);
            expect(filteredReport.ok()).toBe(true);
            const filteredBody = await filteredReport.text();
            expect(filteredBody).toContain('acceptance-scanner');
            expect(filteredBody).not.toContain('acceptance-approver');
            expect(filteredBody).not.toContain('production-scanner');
            const allowedActivity = await viewer.request.get(auditUrl + '?' + activity);
            const allowedActivityCsv = await allowedActivity.text();
            expect(allowedActivityCsv).toContain('acceptance-approver');
            expect(allowedActivityCsv).not.toContain('acceptance-verifier');
            expect(allowedActivityCsv).not.toContain('acceptance-schedule-editor');
            expect(allowedActivityCsv).not.toContain('acceptance-link-editor');
            const deniedActivity = await viewer.request.get(auditUrl + '?' + new URLSearchParams({
                format: 'csv', scope: 'all', repository_scope: id('repository/audit-production'),
            }));
            expect(deniedActivity.status()).toBe(200);
            expect((await deniedActivity.text()).trim().split('\r\n')).toHaveLength(1);
            for (const suffix of ['?format=csv', '?format=csv&scope=all']) {
                const report = await viewer.request.get(auditUrl + suffix);
                expect(report.status()).toBe(200);
                const body = await report.text();
                expect(body).toContain('acceptance-approver');
                expect(body).toContain('acceptance-scanner');
                expect(body).not.toContain('production-approver');
                expect(body).not.toContain('production-scanner');
                expect(body).not.toContain('shared-scanner');
                expect(body).not.toContain('Internal approval note.');
            }
            const repositoryReport = await viewer.request.get(auditUrl + '?' + new URLSearchParams({
                format: 'csv', scope: 'all', target: id('repository/audit-acceptance'),
            }));
            expect(repositoryReport.status()).toBe(200);
            const repositoryRows = await repositoryReport.text();
            expect(repositoryRows).toContain('acceptance-approver');
            expect(repositoryRows).toContain('acceptance-scanner');
            for (const target of ['b'.repeat(24), id('repository/audit-production'), id('image/audit-shared'), id('audit-production-scan/2')]) {
                const report = await viewer.request.get(auditUrl + '?' + new URLSearchParams({ format: 'csv', scope: 'all', target }));
                expect(report.status()).toBe(200);
                expect((await report.text()).trim().split('\r\n')).toHaveLength(1);
            }
            expect((await viewer.request.get(auditUrl + '?kind=ssh_archive_release&format=csv')).status()).toBe(400);
            expect((await viewer.request.get(auditUrl + '?' + new URLSearchParams({
                kind: 'independent_verification', target: 'a'.repeat(24), format: 'csv', scope: 'all',
            }))).status()).toBe(400);
            await page.goto(userEditor);
            await page.getByRole('checkbox', { name: 'Include independent verification evidence' }).check();
            await page.getByRole('button', { name: 'Save user' }).click();
            await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
            await signIn(viewer, 'fixture-viewer');
            await viewer.goto(auditUrl);
            await approval.getByRole('link', { name: 'View independent verification' }).click();
            await expect(viewer).toHaveURL(/patch_sha256=c{64}/);
            await expect(viewer.getByText('acceptance-verifier', { exact: false })).toBeVisible();
            await expect(viewer.locator('body')).not.toContainText('older-verifier');
            const exportQuery = new URLSearchParams({
                kind: 'independent_verification', target: 'b'.repeat(24),
                patch_sha256: 'c'.repeat(64), format: 'csv', scope: 'all',
            });
            const deniedProof = await viewer.request.get(auditUrl + '?' + exportQuery);
            expect(deniedProof.status()).toBe(200);
            expect((await deniedProof.text()).trim().split('\r\n')).toHaveLength(1);
            exportQuery.set('target', 'a'.repeat(24));
            const exportedProof = await viewer.request.get(auditUrl + '?' + exportQuery);
            expect(exportedProof.status()).toBe(200);
            expect(await exportedProof.text()).toContain('acceptance-verifier');
            expect(await exportedProof.text()).not.toContain('older-verifier');
            await viewer.goto(native.origin + '/assets');
            await expect(viewer.getByRole('link', { name: /Audit production/ })).toBeVisible();

            const staleEditor = await page.context().newPage();
            try {
                await staleEditor.goto(userEditor);
                await expect(staleEditor.getByRole('button', { name: 'Remove Audit acceptance from audit grant' })).toBeVisible();
                await page.goto(userEditor);
                await auditEnabled.uncheck();
                await page.getByRole('button', { name: 'Save user' }).click();
                await expect(page.getByText('Saved.', { exact: true })).toBeVisible();
                expect((await viewer.request.get(auditUrl + '?format=csv&scope=all', { maxRedirects: 0 })).status()).not.toBe(200);
                await staleEditor.getByRole('button', { name: 'Save user' }).click();
                await expect(staleEditor.getByRole('alert')).toContainText('Audit access changed.');
            } finally {
                await staleEditor.close();
            }
            await signIn(viewer, 'fixture-viewer');
            expect((await viewer.request.get(auditUrl + '?format=csv&scope=all')).status()).toBe(403);
        } finally {
            await viewer.close();
        }
    });
});

test.describe('assigned Kubernetes rollout verification', () => {
    test.use({ fixtureScenario: 'remediation-timeline', fixtureEnv: { PATH: '/patchrocket-fixture-without-tools' } });

    for (const pooled of [false, true]) test('queues Kubernetes rollout evidence for the ' + (pooled ? 'verification pool' : 'assigned worker'), async ({ native, page }, testInfo) => {
        test.setTimeout(60_000);
        const change = 'b'.repeat(24);
        const runtimeUrl = native.origin + '/remediations/' + change + '#runtime-verification';
        await page.goto(runtimeUrl);
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const runtime = page.getByRole('region', { name: 'Runtime verification' });
        const connection = await runtime.getByRole('combobox', { name: 'Kubernetes connection', exact: true }).inputValue();
        const firstWorker = native.startWorker();
        const editorUrl = native.origin + '/app/clusters?edit=' + connection;
        const picker = page.getByLabel('Discovery and scan worker');
        await expect.poll(async () => {
            await page.goto(editorUrl);
            return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
                .then(() => picker.locator('option').count(), () => 0);
        }, { timeout: 15_000 }).toBe(2);
        const worker = await picker.locator('option').nth(1).getAttribute('value');
        let poolId;
        if (pooled) {
            await page.goto(native.origin + '/settings/worker-pools');
            const create = page.getByRole('region', { name: 'Create a worker pool' });
            await create.getByLabel('Pool name').fill('Verification network');
            await create.getByRole('button', { name: 'Create pool' }).click();
            const pool = page.getByRole('region', { name: 'Verification network', exact: true });
            poolId = await pool.locator('input[name=pool]').first().inputValue();
            await pool.getByLabel('Worker installation').selectOption(worker);
            await pool.getByRole('button', { name: 'Enroll worker' }).click();
            await expect(pool.locator('a[href*="worker_installation="]')).toHaveAttribute('href', new RegExp(worker));
            await page.goto(editorUrl);
            await page.getByRole('combobox', { name: 'Kubernetes rollout verification pool', exact: true }).selectOption(poolId);
        } else {
            await picker.selectOption(worker);
        }
        await page.getByRole('button', { name: 'Save connection', exact: true }).click();
        await expect(page).toHaveURL(native.origin + '/app/clusters');
        if (pooled) {
            const savedPool = page.locator('.asset-row').getByRole('link', { name: 'Verification network', exact: true });
            await expect(savedPool).toHaveAttribute('href', '/settings/worker-pools#worker-pool-' + poolId);
        }
        await firstWorker.stop();

        await page.goto(runtimeUrl);
        const verify = runtime.getByRole('button', { name: 'Verify rollout', exact: true });
        const fields = await verify.evaluate(button => Object.fromEntries(new FormData(button.form)));
        const read = async () => {
            const response = await page.request.get(native.origin + '/api/remediations/' + change);
            expect(response.ok()).toBe(true);
            return (await response.json()).data;
        };
        await verify.click();
        await expect(runtime).toContainText('Worker check queued.');
        const job = (await read()).rollout.worker_check;
        if (pooled) {
            expect(job.worker_pool).toBe(poolId);
            expect(job.worker).toBeNull();
            await expect(runtime.getByText('No eligible worker online', { exact: false })).toBeVisible();
        }
        const repeated = await page.request.post(native.origin + '/remediations/' + change + '/verify-iac', { multipart: fields });
        expect(repeated.ok()).toBe(true);
        expect((await read()).rollout.worker_check.id).toBe(job.id);

        if (pooled || testInfo.project.name === 'postgres') {
            const directory = testInfo.outputPath('wrong-rollout-worker');
            await mkdir(directory, { recursive: true });
            const wrong = native.startWorker({}, directory, testInfo.project.name === 'sqlite' ? ['--identity-file', 'worker-id'] : []);
            const queue = await page.context().newPage();
            await expect.poll(async () => {
                await queue.goto(native.origin + '/app/queue#workers');
                return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
            }, { timeout: 15_000 }).toBe(1);
            expect((await read()).rollout.worker_check.status).toBe('queued');
            await wrong.stop();
            await queue.close();
        }

        const tools = testInfo.outputPath('rollout-tools');
        await mkdir(tools, { recursive: true });
        const image = 'registry.example/team/app@sha256:' + 'a'.repeat(64);
        const namespace = 'production';
        const controller = (kind, uid) => [{ controller: true, kind, uid }];
        const kubeconfig = { kind: 'Config', 'current-context': 'fixture-east',
            contexts: [{ name: 'fixture-east', context: { cluster: 'fixture' } }],
            clusters: [{ name: 'fixture', cluster: { server: 'https://fixture.example.test' } }] };
        const deployment = { apiVersion: 'apps/v1', kind: 'Deployment',
            metadata: { name: 'fixture-app', namespace, uid: 'deployment', generation: 1, resourceVersion: '1' },
            spec: { replicas: 1, template: { spec: { containers: [{ name: 'web', image }] } } },
            status: { observedGeneration: 1, availableReplicas: 1 } };
        const replicaSets = { items: [{ kind: 'ReplicaSet',
            metadata: { uid: 'replica-set', namespace, ownerReferences: controller('Deployment', 'deployment') } }] };
        const pods = { items: [{ kind: 'Pod', metadata: { uid: 'ready-pod', namespace, ownerReferences: controller('ReplicaSet', 'replica-set') },
            status: { phase: 'Running', conditions: [{ type: 'Ready', status: 'True' }],
                containerStatuses: [{ name: 'web', ready: true, state: { running: {} }, imageID: 'docker-pullable://' + image }] } }] };
        await writeFile(join(tools, 'kubectl'), `#!/bin/sh
set -eu
case "$*" in
    '--context=fixture-east config view --minify --flatten --raw -o json') printf '%s' '${JSON.stringify(kubeconfig)}' ;;
    *' get deployments.apps fixture-app -o json') printf '%s' '${JSON.stringify(deployment)}' ;;
    *' get replicasets.apps --chunk-size=0 -o json') printf '%s' '${JSON.stringify(replicaSets)}' ;;
    *' get pods --chunk-size=0 -o json') printf '%s' '${JSON.stringify(pods)}' ;;
    *) exit 1 ;;
esac
`, { mode: 0o700 });
        native.startWorker({ PATH: tools });
        await expect.poll(async () => (await read()).rollout.worker_check.status, { timeout: 15_000 }).toBe('complete');
        await runtime.getByRole('button', { name: 'Refresh worker check' }).click();
        await expect(runtime).toContainText('Verified digest observed');
        await expect(runtime).toContainText('Requested by fixture-admin');
        await expect(runtime).toContainText('1 of 1 requested replicas ready at the expected digest.');
        if (pooled) {
            expect((await read()).rollout.worker_check.worker).toBe(worker);
            const auditUrl = native.origin + '/settings/audit?kind=kubernetes_rollout&target=';
            await page.goto(auditUrl + poolId);
            const observation = page.getByRole('listitem').filter({ hasText: 'Kubernetes rollout check' });
            await expect(observation).toContainText('Worker installation ' + worker);
            await expect(observation).toContainText('Worker pool ' + poolId);
            const report = await page.request.get(auditUrl + poolId + '&format=csv');
            expect(report.ok()).toBe(true);
            const exported = await report.text();
            expect(exported).toContain('fixture-admin');
            expect(exported).toContain(image);
            expect(exported).toContain('Worker installation ' + worker);
            expect(exported).toContain('Worker pool ' + poolId);
            const unrelated = await page.request.get(auditUrl + '0'.repeat(32) + '&format=csv');
            expect(unrelated.ok()).toBe(true);
            expect(await unrelated.text()).not.toContain(image);
        }
    });
});

test.describe('assigned pull-request publication', () => {
    test.use({ fixtureScenario: 'release-registry', fixtureEnv: { PATH: '/patchrocket-fixture-without-tools' } });

    test('queues publication and reports the assigned worker result', async ({ native, page }, testInfo) => {
        test.setTimeout(60_000);
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const worker = native.startWorker();
        const picker = page.getByLabel('Discovery and scan worker');
        await expect.poll(async () => {
            await page.goto(native.origin + '/settings/connections');
            return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
                .then(() => picker.locator('option').count(), () => 0);
        }, { timeout: 15_000 }).toBe(2);
        const installation = await picker.locator('option').nth(1).getAttribute('value');
        await worker.stop();
        await page.locator('.asset-row').filter({ hasText: 'Fixture Bitbucket publication' }).getByRole('link', { name: 'Edit', exact: true }).click();
        await picker.selectOption(installation);
        await page.getByRole('button', { name: /Save.*repository|Save and discover/ }).click();
        const id = '7'.repeat(24);
        await page.goto(native.origin + '/remediations/' + id + '#pull-request');
        const panel = page.getByRole('region', { name: 'Verified pull request' });
        const publish = panel.getByRole('button', { name: 'Publish verified PR' });
        const formData = await publish.evaluate(button => Object.fromEntries(new FormData(button.form, button)));
        const read = async () => {
            const response = await page.request.get(native.origin + '/api/remediations/' + id);
            expect(response.ok()).toBe(true);
            return (await response.json()).data.pull_request;
        };
        await publish.click();
        await expect(panel).toContainText('Publication queued.');
        await expect(panel.getByRole('link', { name: 'Inspect publishing worker' })).toHaveAttribute('href', new RegExp('worker_installation=' + installation));
        await expect(publish).toBeDisabled();
        const job = (await read()).worker_publication;
        const duplicate = await page.request.post(native.origin + '/remediations/' + id + '/pull-request', { multipart: formData });
        expect(duplicate.ok()).toBe(true);
        expect((await read()).worker_publication.id).toBe(job.id);
        if (testInfo.project.name === 'postgres') {
            const directory = testInfo.outputPath('wrong-publication-worker');
            await mkdir(directory, { recursive: true });
            const wrong = native.startWorker({}, directory);
            const queue = await page.context().newPage();
            await expect.poll(async () => {
                await queue.goto(native.origin + '/app/queue#workers');
                return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
            }, { timeout: 15_000 }).toBe(1);
            expect((await read()).worker_publication.status).toBe('queued');
            await wrong.stop();
            await queue.close();
        }
        native.startWorker();
        await expect.poll(async () => (await read()).worker_publication.status, { timeout: 15_000 }).toBe('failed');
        await panel.getByRole('button', { name: 'Refresh publication status' }).click();
        await expect(panel).toContainText('Publication did not complete.');
        await expect(panel.getByRole('link', { name: 'Open pull request' })).toHaveCount(0);
        await expect(publish).toBeEnabled();
    });
});

test.describe('assigned manual merge confirmation', () => {
    test.use({ fixtureScenario: 'release-registry', fixtureEnv: { PATH: '/patchrocket-fixture-without-tools' } });

    test('queues a read-only merge status check on the assigned worker', async ({ native, page }, testInfo) => {
        test.setTimeout(60_000);
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const worker = native.startWorker();
        const picker = page.getByLabel('Discovery and scan worker');
        await expect.poll(async () => {
            await page.goto(native.origin + '/settings/connections');
            return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
                .then(() => picker.locator('option').count(), () => 0);
        }, { timeout: 15_000 }).toBe(2);
        const installation = await picker.locator('option').nth(1).getAttribute('value');
        await worker.stop();
        await page.locator('.asset-row').filter({ hasText: 'Fixture Bitbucket publication' }).getByRole('link', { name: 'Edit', exact: true }).click();
        await picker.selectOption(installation);
        await page.getByRole('button', { name: /Save.*repository|Save and discover/ }).click();

        const id = 'e'.repeat(24);
        await page.goto(native.origin + '/remediations/' + id + '#pull-request');
        const panel = page.getByRole('region', { name: 'Verified pull request' });
        const check = panel.getByRole('button', { name: 'Check merge status' });
        const fields = await check.evaluate(button => Object.fromEntries(new FormData(button.form, button)));
        const read = async () => {
            const response = await page.request.get(native.origin + '/api/remediations/' + id);
            expect(response.ok()).toBe(true);
            return (await response.json()).data.pull_request;
        };
        await check.click();
        await expect(panel).toContainText('Merge status check queued.');
        await expect(check).toBeDisabled();
        await expect(panel.getByRole('link', { name: 'Inspect merge-status worker' }))
            .toHaveAttribute('href', new RegExp('worker_installation=' + installation));
        const job = (await read()).worker_merge_check;
        const duplicate = await page.request.post(native.origin + '/remediations/' + id + '/pull-request', { multipart: fields });
        expect(duplicate.ok()).toBe(true);
        expect((await read()).worker_merge_check.id).toBe(job.id);

        if (testInfo.project.name === 'postgres') {
            const directory = testInfo.outputPath('wrong-merge-check-worker');
            await mkdir(directory, { recursive: true });
            const wrong = native.startWorker({}, directory);
            const queue = await page.context().newPage();
            await expect.poll(async () => {
                await queue.goto(native.origin + '/app/queue#workers');
                return queue.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
            }, { timeout: 15_000 }).toBe(1);
            expect((await read()).worker_merge_check.status).toBe('queued');
            await wrong.stop();
            await queue.close();
        }
        native.startWorker();
        await expect.poll(async () => (await read()).worker_merge_check.status, { timeout: 15_000 }).toBe('failed');
        await panel.getByRole('button', { name: 'Refresh merge check' }).click();
        await expect(panel).toContainText('The managed repository credential is unavailable.');
        await expect(panel.getByText('Merge confirmed', { exact: true })).toHaveCount(0);
        expect((await read()).scheduled_merge).toBeNull();
        await expect(check).toBeEnabled();
    });
});

test.describe('assigned immediate pull-request merge', () => {
    test.use({ fixtureScenario: 'release-registry', fixtureEnv: { PATH: '/patchrocket-fixture-without-tools' } });

    test('queues an approved immediate merge without requiring a window', async ({ native, page }, testInfo) => {
        test.setTimeout(60_000);
        await page.goto(native.origin + '/login');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const worker = native.startWorker();
        const picker = page.getByLabel('Discovery and scan worker');
        await expect.poll(async () => {
            await page.goto(native.origin + '/settings/connections');
            return picker.locator('option').nth(1).waitFor({ state: 'attached', timeout: 1_500 })
                .then(() => picker.locator('option').count(), () => 0);
        }, { timeout: 15_000 }).toBe(2);
        const installation = await picker.locator('option').nth(1).getAttribute('value');
        await worker.stop();
        await page.locator('.asset-row').filter({ hasText: 'Fixture Bitbucket publication' }).getByRole('link', { name: 'Edit', exact: true }).click();
        await picker.selectOption(installation);
        await page.getByRole('button', { name: /Save.*repository|Save and discover/ }).click();

        const id = 'e'.repeat(24);
        const url = native.origin + '/remediations/' + id;
        await page.goto(url + '#pull-request');
        const panel = page.getByRole('region', { name: 'Verified pull request' });
        const merge = panel.getByRole('button', { name: 'Merge verified PR' });
        const read = async () => {
            const response = await page.request.get(native.origin + '/api/remediations/' + id);
            expect(response.ok()).toBe(true);
            return (await response.json()).data.pull_request;
        };
        await merge.click();
        await expect(panel).toContainText('Merge queued on assigned worker');
        await panel.getByRole('link', { name: 'View merge in Queue' }).click();
        const queue = page.getByRole('region', { name: 'Scheduled merges' });
        const row = queue.getByRole('row').filter({ hasText: 'Fixture publication docker-base' });
        await expect(row).toContainText('No window configured');
        await expect(row.getByRole('link', { name: 'Inspect selected worker' })).toHaveAttribute('href', new RegExp('worker_installation=' + installation));
        await page.goto(url + '#pull-request');
        await panel.getByRole('button', { name: 'Cancel queued merge' }).click();
        expect((await read()).scheduled_merge.status).toBe('cancelled');
        await merge.click();
        await expect(panel).toContainText('Merge queued on assigned worker');
        if (testInfo.project.name === 'postgres') {
            const directory = testInfo.outputPath('wrong-immediate-merge-worker');
            await mkdir(directory, { recursive: true });
            const wrong = native.startWorker({}, directory);
            const workers = await page.context().newPage();
            await expect.poll(async () => {
                await workers.goto(native.origin + '/app/queue#workers');
                return workers.locator('#workers').getByText(new RegExp('PID ' + wrong.pid + '$')).count();
            }, { timeout: 15_000 }).toBe(1);
            expect((await read()).scheduled_merge.status).toBe('queued');
            await wrong.stop();
            await workers.close();
        }
        native.startWorker();
        await expect.poll(async () => (await read()).scheduled_merge.status, { timeout: 15_000 }).toBe('held');
        await reloadDashboard(page);
        await expect(panel).toContainText('Held before merge dispatch. The managed repository credential is unavailable.');
        await expect(panel.getByText('Merge confirmed', { exact: true })).toHaveCount(0);
    });
});

test.describe('fleet campaigns', () => {
    test.use({ fixtureScenario: 'fleet-campaign' });

    test('reviews shared updates, tracks each change and persists fleet policy', async ({ native, page, request }) => {
        const path = native.origin + '/api/fleet/campaigns';
        expect((await request.get(path)).status()).toBe(401);
        await page.goto(native.origin + '/app/fleet');
        await page.getByLabel('Username').fill('fixture-admin');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        const campaign = page.locator('#campaigns');
        await campaign.getByText('New campaign', { exact: true }).click();
        expect((await page.request.post(path, { data: { action: 'settings' } })).status()).toBe(403);
        await campaign.getByRole('combobox', { name: 'Package', exact: true }).selectOption('example.org/db');
        await campaign.getByRole('button', { name: 'Select up to 100' }).click();
        await campaign.getByRole('button', { name: 'Review campaign' }).click();
        await expect(campaign.locator('tbody tr')).toHaveCount(2);
        await expect(campaign.getByText('PP-GO-A, PP-GO-B')).toHaveCount(2);
        await campaign.getByRole('button', { name: 'Create campaign' }).click();
        await campaign.getByText(/2 changes · 0 verified/).click();
        await expect(campaign.locator('a[href^="/remediations/"]')).toHaveCount(2);
        await expect(campaign.getByText('Unverified', { exact: true })).toHaveCount(2);
        const auditUrl = await campaign.getByRole('link', { name: 'View operational audit' }).getAttribute('href');
        const csv = await page.request.get(native.origin + auditUrl + '&format=csv');
        expect(csv.ok()).toBe(true);
        expect(await csv.text()).toContain('Campaign created');
        await campaign.getByRole('link', { name: 'Fleet policy' }).click();
        const settings = page.locator('#fleet-policy');
        await settings.getByLabel('Go worker image').fill('golang:1.26');
        await settings.getByLabel('Targets per batch').fill('7');
        await settings.getByRole('button', { name: 'Add namespace group' }).click();
        await settings.getByRole('textbox', { name: 'Name', exact: true }).fill('Acceptance');
        await settings.getByRole('combobox', { name: 'Deployment repository' }).selectOption({ label: 'Test deployment' });
        await settings.getByLabel('Cluster context').fill('cluster');
        await settings.getByLabel('Namespaces, one per line').fill('web-test\napi-test');
        await settings.getByRole('button', { name: 'Save fleet policy' }).click();
        await expect(settings.getByRole('status')).toContainText('Fleet policy saved');
        await reloadDashboard(page);
        await expect(settings.getByLabel('Targets per batch')).toHaveValue('7');
        await expect(settings.getByLabel('Go worker image')).toHaveValue('golang:1.26');
        await expect(settings.getByLabel('Namespaces, one per line')).toHaveValue('api-test\nweb-test');
        await page.goto(native.origin + '/app/fleet');
        const planner = campaign.locator('form');
        await campaign.getByText('New campaign', { exact: true }).click();
        await planner.getByRole('combobox', { name: 'Workflow' }).selectOption('gitops');
        const groups = planner.getByRole('combobox', { name: 'Approval group' });
        await groups.selectOption({ label: 'Test deployment · cluster · Acceptance · main · aaaaaaaa' });
        await planner.getByRole('button', { name: 'Select entire group' }).click();
        await planner.getByRole('button', { name: 'Review campaign' }).click();
        await expect(planner.locator('tbody tr')).toHaveCount(2);
        await expect(planner.locator('table')).toContainText('apps/web-test.yaml');
        await expect(planner.locator('table')).toContainText('apps/api-test.yaml');
        await expect(planner.locator('table')).not.toContainText('production');
    });

    test('keeps campaign audit history out of unprivileged sessions', async ({ native, page }) => {
        await page.goto(native.origin + '/app/fleet');
        await page.getByLabel('Username').fill('fixture-viewer');
        await page.getByLabel('Password', { exact: true }).fill(native.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.getByRole('heading', { name: 'Fleet', exact: true })).toBeVisible();
        const response = await page.request.get(native.origin + '/api/fleet/campaigns');
        expect(await response.json()).toEqual({ restricted: true });
        await expect(page.locator('#campaigns')).toHaveCount(0);
    });
});
