import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { cp, mkdir, mkdtemp, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { chromium, expect } from '@playwright/test';

const manifest = process.argv[2];
const recording = process.argv[3] ? resolve(process.argv[3]) : null;
if (recording && !recording.endsWith('.webm')) throw new Error('Use a .webm path for the walkthrough recording.');
if (!manifest || process.getuid() === 0) {
    throw new Error('Supply the pulled quickstart manifest and run as a non-root Docker user.');
}

const exec = promisify(execFile);
const baseline = 'patchrocket-native-fixture-baseline';
const socket = '/var/run/docker.sock';
const socketInfo = await stat(socket);
if (!socketInfo.isSocket()) throw new Error('The live demo needs a local Docker socket.');

const docker = await realpath((await exec('sh', ['-c', 'command -v docker'])).stdout.trim());
const port = process.env.PATCHROCKET_PORT ?? '18089';
const origin = new URL('http://127.0.0.1:' + port);
const env = { ...process.env, PATCHROCKET_PORT: port };
delete env.DOCKER_CONTEXT;
delete env.DOCKER_HOST;
const dockerLocal = (...args) => exec(docker, ['--host', 'unix://' + socket, ...args], { env, timeout: 180_000 });
const { stdout: names } = await dockerLocal('container', 'ls', '-a', '--format', '{{.Names}}');
if (names.trim().split('\n').includes(baseline)) {
    throw new Error('Use a disposable Docker host without an existing PatchRocket demo container.');
}
await dockerLocal('image', 'inspect', 'patchrocket-worker:local');

const workspace = await mkdtemp(join(tmpdir(), 'patchrocket-compose-demo-'));
const overlay = join(workspace, 'demo.json');
const composeArgs = ['compose', '-p', 'patchrocket-demo-' + process.pid, '-f', resolve(manifest), '-f', overlay];
const compose = async (...args) => (await dockerLocal(...composeArgs, ...args)).stdout.trim();
const worker = (...args) => compose('run', '--rm', '--no-deps', '-T', '--workdir', workspace, 'worker', ...args);
const tool = (name, args) => ({ method: 'tools/call', params: { name, arguments: args } });
async function mcp(...requests) {
    const messages = [
        { method: 'initialize', params: { protocolVersion: '2025-06-18' } },
        ...requests,
    ].map((message, id) => JSON.stringify({ jsonrpc: '2.0', id, ...message }));
    const response = dockerLocal(...composeArgs, 'exec', '-T', 'worker', 'patchrocket', 'mcp', 'var/patchrocket.db');
    response.child.stdin.end(messages.join('\n') + '\n');
    const { stdout } = await response;
    const replies = stdout.trim().split('\n').map(line => JSON.parse(line));
    expect(replies[0].result.serverInfo.name).toBe('PatchRocket');
    expect(replies.map(reply => reply.id)).toEqual(messages.map((_, id) => id));
    return replies.slice(1).map(reply => reply.result?.structuredContent ?? reply.result ?? reply.error);
}
const fixtures = [];
let browser;
let configured = false;
try {
    await mkdir(join(workspace, 'var'));
    await mkdir(join(workspace, 'tmp'));
    await cp(new URL('../demo/', import.meta.url), join(workspace, 'demo'), { recursive: true });
    const state = {
        user: process.getuid() + ':' + process.getgid(),
        volumes: [join(workspace, 'var') + ':/app/var'],
    };
    await writeFile(overlay, JSON.stringify({
        services: {
            initialize: state,
            dashboard: state,
            worker: {
                ...state,
                group_add: [String(socketInfo.gid)],
                environment: { TMPDIR: join(workspace, 'tmp') },
                volumes: [...state.volumes, workspace + ':' + workspace, socket + ':' + socket],
            },
        },
    }));
    configured = true;
    await compose('up', '-d', '--pull', 'never');
    const { stdout: hostDaemon } = await dockerLocal('info', '--format', '{{.ID}}');
    expect(await compose('exec', '-T', 'worker', 'docker', 'info', '--format', '{{.ID}}')).toBe(hostDaemon.trim());
    await compose('exec', '-T', 'dashboard', 'test', '!', '-S', socket);
    const log = await compose('logs', '--no-log-prefix', 'initialize');
    const setup = log.match(/^One-time administrator setup code: ([a-f0-9]{40})$/m)?.[1];
    if (!setup) throw new Error('The initializer did not issue a setup code.');
    if (process.env.GITHUB_ACTIONS === 'true') console.log('::add-mask::' + setup);

    await expect.poll(async () => {
        try {
            return (await fetch(new URL('/healthz', origin), { signal: AbortSignal.timeout(1000) })).ok;
        } catch {
            return false;
        }
    }, { timeout: 20_000 }).toBe(true);
    browser = await chromium.launch();
    let page = await browser.newPage();
    page.setDefaultTimeout(15_000);
    await page.goto(new URL('/setup', origin).href);
    await page.getByLabel('One-time setup code').fill(setup);
    await page.getByLabel('Username').fill('packaged-demo-admin');
    await page.getByLabel('Password', { exact: true }).fill(randomBytes(24).toString('base64url'));
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await expect(page).toHaveURL(new URL('/settings/getting-started', origin).href);

    fixtures.push(baseline);
    await worker('demo', 'setup');
    await page.goto(new URL('/settings/monitoring', origin).href);
    await page.getByRole('button', { name: 'Generate token', exact: true }).click();
    const scrapeToken = await page.getByLabel('Scrape bearer token').inputValue();
    expect(/^[a-f0-9]{64}$/.test(scrapeToken), 'The dashboard must generate a 256-bit bearer token').toBe(true);
    await page.getByRole('button', { name: 'Enable scrape access' }).click();
    await expect(page.getByRole('button', { name: 'Replace scrape token' })).toBeVisible();
    const scrape = await page.request.get(new URL('/metrics', origin).href, {
        headers: { Authorization: 'Bearer ' + scrapeToken },
    });
    expect(scrape.status()).toBe(200);
    const metrics = await scrape.text();
    expect(metrics.includes(scrapeToken), 'The scrape response must omit the bearer credential').toBe(false);
    for (const sample of [
        'patchrocket_inventory_assets{kind="repository"} 1',
        'patchrocket_inventory_assets{kind="image"} 1',
        'patchrocket_inventory_assets{kind="container"} 1',
        'patchrocket_active_findings{severity="HIGH"} 2',
        'patchrocket_active_findings{severity="CRITICAL"} 2',
    ]) {
        expect(metrics.split('\n')).toContain(sample);
    }
    console.log('The authenticated scrape counted the three fixture assets and four active findings.');
    const queued = await worker('demo', 'queue');
    const slugger = queued.match(/^PP-DEMO-001 ([a-f0-9]{24})$/m)?.[1];
    const clock = queued.match(/^PP-DEMO-002 ([a-f0-9]{24})$/m)?.[1];
    if (!slugger || !clock) throw new Error('The worker did not queue both fixture changes.');
    fixtures.push('patchrocket-native-fixture-' + slugger, 'patchrocket-native-fixture-' + clock);
    let timeline = page.locator('#execution-timeline');
    for (const id of [clock, slugger]) {
        await page.goto(new URL('/remediations/' + id, origin).href);
        await expect.poll(async () => {
            await page.reload();
            return timeline.innerText();
        }, { timeout: 60_000 }).toContain('Awaiting approval');
        if (id === clock) await expect(timeline).not.toContainText('Recorded fixture proposal');
    }
    await expect(timeline).toContainText(/PHPUnit\s*Failed/);
    await expect(timeline).toContainText(/PHPStan\s*Failed/);
    await expect(timeline).toContainText('Recorded fixture proposal');
    await expect(timeline).toContainText(/PHPUnit\s*Passed/);
    await expect(timeline).toContainText(/PHPStan\s*Passed/);
    const change = { change_id: slugger };
    const [catalog, review, patch] = await mcp(
        { method: 'tools/list' }, tool('remediation_get', change), tool('patch_get', change),
    );
    expect(catalog.tools.some(entry => entry.name === 'remediation_get')).toBe(true);
    expect(catalog.tools.every(entry => entry.annotations.readOnlyHint)).toBe(true);
    expect(review.status).toBe('awaiting_approval');
    expect(review.timeline).toEqual(expect.arrayContaining([
        expect.objectContaining({ kind: 'check', label: 'PHPUnit', passed: false }),
        expect.objectContaining({ kind: 'proposal', provider: 'replay' }),
        expect.objectContaining({ kind: 'check', label: 'PHPStan', passed: true }),
    ]));
    expect(createHash('sha256').update(patch.patch).digest('hex')).toBe(review.patch_sha256);
    const [finding, writeAttempt] = await mcp(
        tool('findings_get', { finding_id: review.finding_id }),
        tool('remediation_approve', { ...change, confirm: true }),
    );
    expect(JSON.stringify(finding)).toContain('PP-DEMO-001');
    expect(finding.asset_kind).toBe('repository');
    expect(writeAttempt.message).toBe('Unknown tool');

    const approvalQueue = new URL('/api/remediations?status=awaiting_approval&sort=approval-wait', origin);
    const queueResponse = await page.request.get(approvalQueue.href);
    expect(queueResponse.ok()).toBe(true);
    const { changes: awaiting } = await queueResponse.json();
    expect(awaiting.map(item => item.id).sort()).toEqual([clock, slugger].sort());
    expect(awaiting.every(item => Number.isInteger(item.approval_wait_started_at))).toBe(true);
    expect(awaiting[0].approval_wait_started_at).toBeLessThanOrEqual(awaiting[1].approval_wait_started_at);
    console.log('The approval queue used the recorded wait start for both prepared patches.');

    async function verifyFleetRuntime(expectedAttempts) {
        const fleet = await page.request.get(new URL('/api/fleet', origin).href);
        expect(fleet.ok()).toBe(true);
        expect((await fleet.json()).history).toMatchObject({
            deployed: expectedAttempts.length,
            runtime_duration_samples: expectedAttempts.length,
        });
        const observed = await page.request.get(new URL('/api/remediations?status=runtime_observed', origin).href);
        expect(observed.ok()).toBe(true);
        expect((await observed.json()).changes.map(item => item.id).sort()).toEqual([...expectedAttempts].sort());
        const scrape = await page.request.get(new URL('/metrics', origin).href, {
            headers: { Authorization: 'Bearer ' + scrapeToken },
        });
        expect(scrape.ok()).toBe(true);
        expect((await scrape.text()).split('\n')).toContain(
            'patchrocket_verified_rollout_lead_time_samples ' + expectedAttempts.length,
        );
    }

    async function show(locator) {
        if (!recording) return;
        await expect(locator).toBeVisible();
        await locator.evaluate(element => element.scrollIntoView({ block: 'center', behavior: 'smooth' }));
        await new Promise(resolve => setTimeout(resolve, 2100));
    }
    if (recording) {
        const storageState = await page.context().storageState();
        await page.close();
        const context = await browser.newContext({
            storageState,
            viewport: { width: 1440, height: 900 },
            recordVideo: { dir: workspace, size: { width: 1440, height: 900 } },
        });
        page = await context.newPage();
        page.setDefaultTimeout(15_000);
        await page.goto(new URL('/remediations/' + slugger, origin).href);
        timeline = page.locator('#execution-timeline');
        const events = timeline.getByRole('listitem');
        await show(page.getByRole('region', { name: 'Attempt summary' }));
        await show(events.filter({ hasText: /PHPUnit\s*Failed/ }).first());
        await show(events.filter({ hasText: 'Recorded fixture proposal' }));
        await show(events.filter({ hasText: /PHPStan\s*Passed/ }).last());
        await show(page.getByRole('button', { name: 'Approve verified patch' }));
    }
    await page.getByRole('button', { name: 'Approve verified patch' }).click();
    await expect(timeline).toContainText('Approved by packaged-demo-admin');
    if (recording) await show(timeline.getByText('Approved by packaged-demo-admin', { exact: true }));

    await worker('demo', 'stage', slugger);
    expect(JSON.parse(await worker('observe-deployment', slugger, baseline)).status).toBe('unmatched');
    await page.reload();
    await expect(timeline).toContainText('Awaiting runtime evidence');
    await expect(timeline).toContainText(/Running Docker image\s*Failed/);
    await expect(timeline).not.toContainText('Running digest verified');
    const [pending] = await mcp(tool('remediation_get', change));
    expect(pending.status).toBe('monitoring');
    const mismatch = pending.timeline.find(event => event.label === 'Running Docker image' && event.passed === false);
    expect(mismatch.expected_image).toBe(pending.candidate_image);
    expect(mismatch.observed_image).not.toBe(mismatch.expected_image);
    await verifyFleetRuntime([]);
    if (recording) await show(timeline.getByRole('listitem').filter({ hasText: /Running Docker image\s*Failed/ }).last());

    await worker('demo', 'rollout', slugger);
    await page.reload();
    await expect(timeline).toContainText(/Running Docker image\s*Passed/);
    await expect(timeline).toContainText('Running digest verified');
    await verifyFleetRuntime([slugger]);
    console.log('Fleet and Prometheus counted the healthy replacement and excluded the earlier mismatched observation.');
    const [verified] = await mcp(tool('remediation_get', change));
    expect(verified.status).toBe('deployed');
    expect(verified.timeline).toEqual(expect.arrayContaining([
        expect.objectContaining({ kind: 'transition', to: 'approved', actor: 'packaged-demo-admin' }),
        expect.objectContaining({ kind: 'check', label: 'Running Docker image', passed: true,
            observed_image: pending.candidate_image, health: 'healthy' }),
    ]));
    console.log('Read-only MCP matched the dashboard finding, patch, approval, and runtime evidence.');
    const auditViewer = 'packaged-demo-auditor';
    const auditPassword = randomBytes(24).toString('base64url');
    const users = await page.request.get(new URL('/api/admin/users', origin).href);
    expect(users.ok()).toBe(true);
    const auditAccount = new URL('/api/admin/users/' + auditViewer, origin).href;
    const auditHeaders = { 'X-CSRF-Token': (await users.json()).csrf };
    const grant = await page.request.put(auditAccount, {
        headers: auditHeaders,
        data: { mode: 'create', role: 'viewer', password: auditPassword, audit_read: true },
    });
    expect(grant.ok()).toBe(true);
    const reviewer = await browser.newPage();
    try {
        const signInReviewer = async () => {
            await reviewer.goto(new URL('/login', origin).href);
            await reviewer.getByLabel('Username').fill(auditViewer);
            await reviewer.getByLabel('Password', { exact: true }).fill(auditPassword);
            await reviewer.getByRole('button', { name: 'Sign in' }).click();
            await expect(reviewer).toHaveURL(new URL('/', origin).href);
        };
        await signInReviewer();
        const digest = pending.candidate_image.match(/sha256:[a-f0-9]{64}$/)?.[0];
        expect(digest).toBeTruthy();
        const audit = new URL('/settings/audit?format=csv&scope=all&kind=rollout', origin);
        audit.searchParams.set('target', digest);
        const response = await reviewer.request.get(audit.href);
        expect(response.ok()).toBe(true);
        expect(await response.text()).toContain(
            '"Runtime observation","' + slugger + '","Passed · Observed image digest ' + digest + '"'
        );
        console.log('Read-only audit exported the digest independently observed in the healthy Docker replacement.');

        const scopedGrant = await page.request.put(auditAccount, {
            headers: auditHeaders,
            data: { mode: 'edit', role: 'viewer', audit_read: false, audit_repositories: [finding.asset_id],
                expected_audit_read: true, expected_audit_repositories: [] },
        });
        expect(scopedGrant.ok()).toBe(true);
        const repositoryAudit = new URL('/settings/audit?format=csv&scope=all', origin);
        repositoryAudit.searchParams.set('target', finding.asset_id);
        const revokedSession = await reviewer.request.get(repositoryAudit.href, { maxRedirects: 0 });
        expect(revokedSession.status()).not.toBe(200);
        await signInReviewer();
        const scopedResponse = await reviewer.request.get(repositoryAudit.href);
        expect(scopedResponse.ok()).toBe(true);
        const rows = await scopedResponse.text();
        expect(rows).toContain(slugger);
        expect(rows).toContain('packaged-demo-admin');
        expect(rows).not.toContain(digest);
        console.log('Repository-scoped audit exported the source approval after the reviewer signed in again.');
    } finally {
        await reviewer.close();
    }

    const clockReview = await browser.newContext({ storageState: await page.context().storageState() });
    try {
        const clockPage = await clockReview.newPage();
        await clockPage.goto(new URL('/remediations/' + clock, origin).href);
        const clockTimeline = clockPage.locator('#execution-timeline');
        await clockPage.getByRole('button', { name: 'Approve verified patch' }).click();
        await expect(clockTimeline).toContainText('Approved by packaged-demo-admin');
        await worker('demo', 'stage', clock);
        await verifyFleetRuntime([slugger]);
        await worker('demo', 'rollout', clock);
        await clockPage.reload();
        await expect(clockTimeline).toContainText(/Running Docker image\s*Passed/);
        await expect(clockTimeline).toContainText('Running digest verified');
        await verifyFleetRuntime([slugger, clock]);
        console.log('The deterministic Composer patch reached a healthy verified replacement and was included in Fleet and Prometheus.');
    } finally {
        await clockReview.close();
    }

    if (recording) {
        await show(timeline.getByRole('listitem').filter({ hasText: /Running Docker image\s*Passed/ }).last());
        await show(timeline.getByText('Running digest verified', { exact: true }));
        const video = page.video();
        await page.context().close();
        await mkdir(dirname(recording), { recursive: true });
        await video.saveAs(recording);
        console.log('Recorded the verified walkthrough to ' + recording);
    }
    console.log('Packaged Composer demo passed both update paths, dashboard approval, and observation of both healthy replacements.');
} finally {
    try {
        await browser?.close();
    } finally {
        if (configured) await compose('down', '-v').catch(error => console.error(error.message));
        for (const name of fixtures) {
            const label = await dockerLocal('container', 'inspect', '--format', '{{index .Config.Labels "org.patchrocket.fixture"}}', name)
                .then(result => result.stdout.trim(), () => null);
            if (label === 'true') await dockerLocal('container', 'rm', '--force', name);
        }
        await rm(workspace, { recursive: true, force: true });
    }
}
