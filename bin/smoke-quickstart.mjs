import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { chromium, expect } from '@playwright/test';

const origin = new URL(process.argv[2]);
if (origin.protocol !== 'http:' || origin.hostname !== '127.0.0.1' || origin.href !== origin.origin + '/') {
    throw new Error('Supply the loopback origin of a disposable quickstart.');
}
const mode = process.argv[3] ?? 'claim';
const postgresClaim = mode === 'claim-postgres';
const freshClaim = postgresClaim || mode === 'claim';
const statePath = process.argv[4];
const workerState = process.argv[5];
const workerHost = process.argv[6];
const expectedWorkerRevision = process.env.PATCHROCKET_EXPECTED_WORKER_REVISION;
const assignedWorker = process.argv[7];
if (assignedWorker && (mode !== 'queue-upgrade-work' || !/^[a-f0-9]{32}$/.test(assignedWorker))) {
    throw new Error('Supply a worker installation ID when queueing repository discovery.');
}
if (workerHost && (workerState !== 'running' || !/^[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}$/.test(workerHost))) {
    throw new Error('Supply the expected worker hostname with the running worker check.');
}

if (workerState && (!['verify', 'verify-restored-credential'].includes(mode) || !['stopped', 'running'].includes(workerState))) {
    throw new Error('Use a verification mode with an optional worker state of stopped or running.');
}

const credentialCheck = ['save-restore-credential', 'verify-restored-credential'].includes(mode);
const verifiesExistingState = credentialCheck || ['verify', 'queue-upgrade-work', 'scan-upgrade-work', 'guided-first-scan'].includes(mode);
if (!['claim', 'claim-postgres', 'claim-upgrade', 'verify-expired'].includes(mode) && !verifiesExistingState
    || ((mode === 'claim-upgrade' || verifiesExistingState) && !statePath)) {
    throw new Error('Supply a supported smoke mode and its protected state file when required.');
}
const codes = verifiesExistingState ? [] : readFileSync(0, 'utf8').trim().split(/\r?\n/);
const [setupCode, replacedCode] = codes;
if (!verifiesExistingState && (codes.length > 2 || codes.some(code => !/^[a-f0-9]{40}$/.test(code)))) {
    throw new Error('Supply the current one-time setup code and optional replaced code through standard input.');
}
let operator = verifiesExistingState ? JSON.parse(readFileSync(statePath, 'utf8')) : {
    username: 'quickstart-smoke',
    password: randomBytes(24).toString('base64url'),
    scrapeToken: randomBytes(32).toString('base64url'),
};

const oneInfrastructureDeclaration = expect.stringMatching(/^1 infrastructure declarations(?: and external references)?\.$/);

const browser = await chromium.launch();
const started = performance.now();
try {
    let page = await browser.newPage();
    page.setDefaultTimeout(15000);
    await page.goto(new URL('/setup', origin).href);
    if (mode === 'verify-expired') {
        await expect(page.getByText('Generate a one-time setup code on the PatchRocket host, then reload this page.', { exact: false })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Create administrator' })).toHaveCount(0);
        await expect(page.getByText('The setup code expires at', { exact: false })).toHaveCount(0);
        await expect(page.getByRole('button', { name: 'Copy Compose recovery command' })).toBeVisible();
        const formToken = (await page.context().cookies(origin.href)).find(cookie => cookie.name === 'patchrocket_form')?.value;
        expect(formToken).toBeTruthy();
        const rejected = await page.request.post(new URL('/setup', origin).href, {
            form: { _token: formToken, code: setupCode, username: operator.username, password: operator.password },
            maxRedirects: 0,
        });
        expect(rejected.status()).toBe(422);
        expect(await rejected.text()).toContain('Generate a one-time setup code from the console.');
        console.log('The expired setup code was rejected and the recovery instructions were visible.');
    } else if (verifiesExistingState) {
        await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
        await page.getByLabel('Username').fill(operator.username);
        await page.getByLabel('Password', { exact: true }).fill(operator.password);
        await page.getByRole('button', { name: 'Sign in' }).click();
        await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();

        if (mode === 'guided-first-scan') {
            await page.setViewportSize({ width: 360, height: 720 });
            await page.goto(new URL('/settings/getting-started', origin).href);
            await page.getByRole('link', { name: 'Start with a GitOps or IaC repository' }).click();
            await page.getByLabel('Name', { exact: true }).fill('Quickstart infrastructure checkout');
            await page.getByLabel('Absolute checkout path').fill('/app/var/first-scan-repository');
            await page.getByLabel(/^Repository role/).selectOption('infrastructure');
            await page.getByRole('button', { name: 'Save and continue setup' }).click();
            const setup = page.getByRole('region', { name: 'Set up Quickstart infrastructure checkout' });
            await setup.getByRole('button', { name: 'Check saved repository access' }).click();
            await expect(setup.getByText('The worker could read the repository and selected committed directory.'))
                .toBeVisible({ timeout: 25000 });
            await setup.getByRole('button', { name: 'Discover repository' }).click();
            await setup.getByRole('button', { name: 'Scan infrastructure declarations' }).click({ timeout: 25000 });
            const complete = page.getByRole('region', { name: 'Inventory scan complete' });
            const report = complete.getByRole('link', { name: /View infrastructure declarations for / });
            await expect(report).toBeVisible({ timeout: 25000 });
            await report.click();
            await expect(page.getByRole('region', { name: 'Infrastructure declarations' })).toContainText('terraform_data');
            await page.goBack();
            await complete.getByRole('link', { name: 'View scan audit history' }).click();
            const events = page.getByRole('listitem');
            const queued = events.filter({ hasText: 'On-demand asset scan · Queued' });
            await expect(queued).toContainText(operator.username);
            const completed = events.filter({ hasText: 'On-demand asset scan · Completed' });
            await expect(completed).toHaveCount(1);
            const job = (await completed.textContent()).match(/\bJob (\d+)\b/)?.[1];
            expect(job).toBeTruthy();
            await expect(queued).toContainText('Job ' + job);
            operator.scanAuditJob = job;
            writeFileSync(statePath, JSON.stringify(operator), { mode: 0o600 });
            console.log('The guided first scan checked access, scanned the committed declaration, and opened its Audit receipt.');
        }

        if (credentialCheck) {
            await page.goto(new URL('/settings/secrets', origin).href);
            if (mode === 'save-restore-credential') {
                const { address, token } = JSON.parse(readFileSync(statePath + '.vault', 'utf8'));
                await page.getByLabel('Name', { exact: true }).first().fill('restore-fixture');
                await page.getByLabel('KV mount').fill('secret');
                await page.getByLabel('Vault address').fill(address);
                await page.getByLabel('Vault read token').fill(token);
                await page.getByRole('button', { name: 'Save manager' }).click();
            }
            await expect(page.getByRole('strong').and(page.getByText('restore-fixture', { exact: true }))).toBeVisible();
            await page.getByLabel('Managed credential reference', { exact: true }).fill('restore-fixture:repository');
            await page.getByRole('button', { name: 'Test reference' }).click();
            await expect(page.getByText('The secrets manager returned a credential bundle.')).toBeVisible();
            console.log(mode === 'save-restore-credential' ? 'Saved and checked the encrypted Vault token.'
                : 'The restored dashboard decrypted the saved Vault token and resolved its credential.');
        }

        const inventoryJob = async filter => {
            const url = new URL('/api/queue', origin);
            url.search = new URLSearchParams(filter);
            const response = await page.request.get(url.href);
            expect(response.status()).toBe(200);
            return (await response.json()).connections[0];
        };
        if (mode === 'queue-upgrade-work') {
            const name = 'Quickstart upgrade repository';
            await page.goto(new URL('/settings/connections?edit=new', origin).href);
            await page.getByLabel('Name', { exact: true }).fill(name);
            await page.getByLabel('Absolute checkout path').fill('/app/var/upgrade-smoke-repository');
            await page.getByLabel(/^Repository role/).selectOption('infrastructure');
            if (assignedWorker) await page.getByLabel('Discovery and scan worker').selectOption(assignedWorker);
            await page.getByRole('button', { name: 'Save and discover' }).click();
            const job = await inventoryJob({ inventory_q: name });
            expect(job).toMatchObject({ name, action: 'discover', status: 'queued' });
            if (assignedWorker) {
                await page.goto(new URL('/settings/connections?edit=' + job.id, origin).href);
                await expect(page.getByLabel('Discovery and scan worker')).toHaveValue(assignedWorker);
                await page.goto(new URL('/app/queue?inventory_connection=' + job.id + '#inventory-jobs', origin).href);
                await page.getByRole('row').filter({ hasText: name })
                    .getByRole('link', { name: 'Inspect selected worker', exact: true }).click();
                await expect(page).toHaveURL(new RegExp('[?&]worker_installation=' + assignedWorker + '(?:&|#)'));
                await expect(page.getByRole('status', { name: 'Selected installation heartbeat' }))
                    .toContainText('No recent heartbeat for this installation');
                await expect(page.getByRole('list', { name: 'Assigned work backlog' })).toContainText('1 ready');
                const offline = await page.request.get(new URL('/metrics', origin).href, {
                    headers: { Authorization: 'Bearer ' + operator.scrapeToken },
                });
                expect(offline.ok()).toBe(true);
                expect(await offline.text()).toMatch(/^patchrocket_runnable_jobs_without_assigned_worker 1$/m);
                console.log('Queue and authenticated monitoring identified the pending job while its worker was offline.');
            }
            expect(job.queued).toBeTruthy();
            operator.upgradeJob = { id: job.id, queued: job.queued, assignedWorker };
            writeFileSync(statePath, JSON.stringify(operator), { mode: 0o600 });
            console.log(assignedWorker ? 'Repository discovery was queued for the stopped worker installation.'
                : 'The baseline queued repository discovery while its worker was stopped.');
        }
        if (mode === 'scan-upgrade-work') {
            const id = operator.upgradeJob.id;
            await page.goto(new URL('/settings/connections', origin).href);
            const repository = page.locator('.asset-row').filter({ hasText: 'Quickstart upgrade repository' });
            await repository.getByRole('button', { name: 'Scan now' }).click();
            await expect.poll(async () => inventoryJob({ inventory_connection: id }), { timeout: 30000 })
                .toMatchObject({ id, action: 'scan', status: 'complete', result: oneInfrastructureDeclaration });
            const scan = await inventoryJob({ inventory_connection: id });
            expect(String(scan.audit_job)).toMatch(/^\d+$/);
            operator.scanAuditJob = String(scan.audit_job);
            operator.upgradeScan = true;
            writeFileSync(statePath, JSON.stringify(operator), { mode: 0o600 });
            console.log('The upgraded worker scanned the committed infrastructure declaration.');
        }
        if (workerState) {
            await page.goto(new URL('/settings/getting-started#getting-started-installation', origin).href);
            const heartbeat = page.getByRole('status', { name: 'Inventory worker heartbeat' });
            await expect(heartbeat).toHaveText(workerState === 'running' ? 'Recent heartbeat' : 'No recent heartbeat', { timeout: 30000 });
        }
        if (workerState === 'stopped' && operator.scanAuditJob) {
            const audit = new URL('/settings/audit', origin);
            audit.search = new URLSearchParams({ kind: 'asset_scan_runs', target: operator.scanAuditJob });
            await page.goto(audit.href);
            const events = page.getByRole('listitem');
            await expect(events.filter({ hasText: 'On-demand asset scan · Queued' })).toContainText(operator.username);
            await expect(events.filter({ hasText: 'On-demand asset scan · Completed' })).toContainText('Job ' + operator.scanAuditJob);
            const [download] = await Promise.all([
                page.waitForEvent('download'),
                page.getByRole('link', { name: 'Download filtered CSV', exact: true }).click(),
            ]);
            expect(download.suggestedFilename()).toBe('patchrocket-audit.csv');
            const csv = readFileSync(await download.path(), 'utf8');
            const asset = csv.match(/"On-demand asset scan","([a-f0-9]{64})","Queued"/)?.[1];
            expect(asset).toBeTruthy();
            expect(csv).toContain(`"${operator.username}","On-demand asset scan","${asset}","Queued","${operator.scanAuditJob}"`);
            expect(csv).toContain(`"worker","On-demand asset scan","${asset}","Completed","${operator.scanAuditJob}"`);
            console.log('The restored dashboard retained the scan Audit receipt and CSV before starting its worker.');
        }
        if (workerHost) {
            await expect.poll(async () => {
                const status = await page.request.get(new URL('/api/queue?worker_transport=jobs', origin).href);
                expect(status.status()).toBe(200);
                return (await status.json()).workers.some(worker =>
                    worker.host === workerHost && worker.state === 'Recently seen' && worker.tools?.kustomize === true
                    && (!expectedWorkerRevision || worker.revision === expectedWorkerRevision));
            }, { timeout: 30000 }).toBe(true);
            console.log('The replacement worker reported a recent heartbeat and Kustomize on PATH.');
            if (operator.upgradeJob) {
                const { id, queued, assignedWorker } = operator.upgradeJob;
                if (operator.upgradeScan) {
                    await expect.poll(async () => inventoryJob({ inventory_connection: id }), { timeout: 30000 })
                        .toMatchObject({ id, action: 'scan', status: 'complete', result: oneInfrastructureDeclaration });
                    console.log('The restored instance retained the completed infrastructure scan.');
                } else {
                    await expect.poll(async () => inventoryJob({ inventory_connection: id }), { timeout: 30000 })
                        .toMatchObject({ id, queued, action: 'discover', status: 'complete' });
                    console.log('The queued repository discovery completed with its original queue timestamp.');
                }
            }
        } else if (workerState) {
            console.log(workerState === 'running' ? 'The restored worker reported a heartbeat.' : 'The restored dashboard has no active worker.');
        }
        if (operator.scrapeToken) {
            await page.goto(new URL('/settings/monitoring', origin).href);
            await expect(page.getByRole('button', { name: 'Replace scrape token' })).toBeVisible();
            const scrape = await page.request.get(new URL('/metrics', origin).href, {
                headers: { Authorization: 'Bearer ' + operator.scrapeToken },
            });
            expect(scrape.status()).toBe(200);
            const samples = await scrape.text();
            expect(samples).toContain('patchrocket_active_workers');
            if (workerHost && operator.upgradeJob?.assignedWorker) {
                expect(samples).toMatch(/^patchrocket_runnable_jobs_without_assigned_worker 0$/m);
            }
            console.log('The saved administrator and monitoring credential still work.');
        } else {
            console.log('The saved administrator still works.');
        }
    } else {
        if (freshClaim) {
            const expiry = page.getByText('The setup code expires at', { exact: false }).locator('time');
            const deadline = Date.parse(await expiry.getAttribute('datetime'));
            expect(deadline).toBeGreaterThan(Date.now());
            expect(deadline).toBeLessThanOrEqual(Date.now() + 30 * 60_000);
        }
        await page.getByText('Where do I find the setup code?', { exact: true }).click();
        const initializerCommand = page.getByText('docker compose -f patchrocket-compose.yaml logs initialize', { exact: true });
        if (postgresClaim) {
            await expect(page.getByText(/For a standalone installation, look for the code/)).toBeVisible();
            await expect(initializerCommand).toHaveCount(0);
        } else {
            await expect(initializerCommand).toBeVisible();
        }
        await page.getByText('I lost the setup code', { exact: true }).click();
        await expect(page.getByText('Issuing a replacement invalidates the previous code.', { exact: true })).toBeVisible();
        if (postgresClaim) {
            await expect(page.getByText('patchrocket bootstrap --postgres DSN_FILE', { exact: true })).toBeVisible();
            await expect(page.getByRole('button', { name: 'Copy standalone recovery command' })).toBeVisible();
        } else {
            await expect(page.getByText('docker compose -f patchrocket-compose.yaml run --rm --no-deps initialize bootstrap', { exact: true })).toBeVisible();
            if (freshClaim) {
                await expect(page.getByRole('button', { name: 'Copy initializer log command' })).toBeVisible();
                await expect(page.getByRole('button', { name: 'Copy Compose recovery command' })).toBeVisible();
            }
        }
        const fillClaim = async (claimPage, code, claimant) => {
            await claimPage.getByLabel('One-time setup code').fill(code);
            await claimPage.getByLabel('Username').fill(claimant.username);
            await claimPage.getByLabel('Password', { exact: true }).fill(claimant.password);
        };
        const claimButton = claimPage => claimPage.getByRole('button', { name: 'Create administrator' });
        if (replacedCode) {
            await fillClaim(page, replacedCode, operator);
            await claimButton(page).click();
            await expect(page.getByRole('alert')).toContainText('The setup code is invalid or expired.');
            console.log('The replaced setup code was rejected.');
        }
        if (freshClaim) {
            const password = page.getByLabel('Password', { exact: true });
            await password.fill('é'.repeat(37));
            await expect(password).toHaveJSProperty('validationMessage', 'Enter a password between 12 and 72 bytes.');
            await password.fill('é'.repeat(6));
            await expect(password).toHaveJSProperty('validationMessage', '');
            const otherPage = await browser.newPage();
            otherPage.setDefaultTimeout(15000);
            const other = { ...operator, username: 'quickstart-contender', password: randomBytes(24).toString('base64url') };
            await otherPage.goto(new URL('/setup', origin).href);
            const claims = [[page, operator], [otherPage, other]];
            await Promise.all(claims.map(([tab, claimant]) => fillClaim(tab, setupCode, claimant)));
            const replies = await Promise.all(claims.map(([tab]) => Promise.all([
                tab.waitForResponse(response => response.request().method() === 'POST'
                    && new URL(response.url()).pathname === '/setup'),
                claimButton(tab).click(),
            ]).then(([response]) => response)));
            const winners = replies.flatMap((response, index) =>
                response.status() === 303 && response.headers().location === '/settings/getting-started' ? [index] : []);
            expect(winners).toHaveLength(1);
            const winner = winners[0];
            const loser = 1 - winner;
            const [losingPage, losingClaim] = claims[loser];
            expect([307, 422]).toContain(replies[loser].status());
            await losingPage.goto(new URL('/login', origin).href);
            await losingPage.getByLabel('Username').fill(losingClaim.username);
            await losingPage.getByLabel('Password', { exact: true }).fill(losingClaim.password);
            await losingPage.getByRole('button', { name: 'Sign in' }).click();
            await expect(losingPage.getByRole('alert')).toContainText('The username or password is incorrect.');
            await losingPage.close();
            [page, operator] = claims[winner];
            console.log('Two concurrent claims produced one administrator.');
        } else {
            await fillClaim(page, setupCode, operator);
            await claimButton(page).click();
        }
        await expect(page).toHaveURL(new URL('/settings/getting-started', origin).href, { timeout: 15000 });
        await expect.poll(async () => {
            await page.reload();
            return await page.getByRole('status', { name: 'Inventory worker heartbeat' }).textContent();
        }, { timeout: 30000 }).toBe('Recent heartbeat');

        const sample = page.getByRole('region', { name: 'Explore a sample remediation' });
        await sample.getByText('Try the sample', { exact: true }).click();
        await expect(sample.getByText('PP-DEMO-001', { exact: true })).toBeVisible();
        await expect(sample.getByText('Verified', { exact: true })).toBeVisible();

        const anonymous = await browser.newPage();
        await anonymous.goto(new URL('/setup', origin).href);
        await expect(anonymous.getByRole('button', { name: 'Sign in' })).toBeVisible();
        console.log(`Quickstart claimed, worker ready, sample opened, and setup closed in ${((performance.now() - started) / 1000).toFixed(2)} seconds.`);
        if (statePath) {
            const monitoring = await page.goto(new URL('/settings/monitoring', origin).href);
            if (mode === 'claim-upgrade' && monitoring.status() === 404) {
                delete operator.scrapeToken;
                console.log('The baseline predates Monitoring Settings.');
            } else {
                await page.getByLabel('Scrape bearer token').fill(operator.scrapeToken);
                await page.getByRole('button', { name: 'Enable scrape access' }).click();
                await expect(page.getByRole('button', { name: 'Replace scrape token' })).toBeVisible();
            }
            writeFileSync(statePath, JSON.stringify(operator), { mode: 0o600, flag: 'wx' });
        }
    }
} finally {
    await browser.close();
}
