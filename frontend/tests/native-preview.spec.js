import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, expect } from '@playwright/test';
import { checkout } from './native-runtime.js';

test('replays a saved viewport and keeps the fixture session through resizing', async ({ page }, testInfo) => {
    const scratch = await mkdtemp(join(tmpdir(), 'patchrocket-preview-report-'));
    let preview;
    try {
        const report = join(scratch, 'report.json');
        await writeFile(report, JSON.stringify({
            version: 1, database: testInfo.project.metadata.database, scenario: 'queue-transports',
            path: '/app/queue?inventory_state=failed#inventory-jobs', role: 'admin', viewport: '420x730',
        }));
        preview = launchPreview(['--from-report', report]);
        const { urls: [url], password } = await preview.ready([
            /^Dashboard (http:\/\/127\.0\.0\.1:\d+\/ui\/fixture-viewport\.html)$/m,
        ]);

        await page.goto(url);
        const frame = page.frameLocator('iframe');
        await expect(frame.getByRole('heading', { name: 'Sign in' })).toBeVisible();
        await expect(frame.getByLabel('Username')).toHaveValue('fixture-admin');
        await expect(page.locator('iframe')).toHaveAttribute('width', '420');
        await expect(page.locator('iframe')).toHaveAttribute('height', '730');

        await frame.getByLabel('Password', { exact: true }).fill(password);
        await frame.getByRole('button', { name: 'Sign in' }).click();
        await expect(frame.getByRole('heading', { name: 'Queue', exact: true })).toBeVisible();
        await expect(page.getByRole('link', { name: 'Open full size (new tab)' })).toHaveAttribute('href', '/app/queue?inventory_state=failed#inventory-jobs');

        await page.getByLabel('Width (px)').fill('560');
        await page.getByRole('button', { name: 'Apply size' }).click();
        await expect(page.locator('iframe')).toHaveAttribute('width', '560');
        await expect(frame.getByRole('heading', { name: 'Queue', exact: true })).toBeVisible();
        await page.getByRole('button', { name: 'Reset size' }).click();
        await expect(page.locator('iframe')).toHaveAttribute('width', '420');
    } finally {
        await preview?.close();
        await rm(scratch, { recursive: true, force: true });
    }
});

test('compares roles in separate tabs against one Rust fixture database', async ({ context }, testInfo) => {
    const preview = launchPreview(['--' + testInfo.project.metadata.database, '--scenario', 'empty', '--compare-roles', '--path', '/app/profile']);
    try {
        const roles = [
            ['Administrator', 'admin'],
            ['Operator', 'operator'],
            ['Viewer', 'viewer'],
        ];
        const { urls, password } = await preview.ready(roles.map(([label, role]) =>
            new RegExp(String.raw`^${label} \(fixture-${role}\) at (http://[^/]+/app/profile)$`, 'm')));
        const tabs = [];
        for (const [index, [, role]] of roles.entries()) {
            const tab = await context.newPage();
            tabs.push(tab);
            await tab.goto(urls[index]);
            await expect(tab.getByLabel('Username')).toHaveValue('fixture-' + role);
            await tab.getByLabel('Password', { exact: true }).fill(password);
            await tab.getByRole('button', { name: 'Sign in' }).click();
            await expect(tab.getByRole('heading', { name: 'Sign-in methods' })).toBeVisible();
        }
        const [admin, operator, viewer] = tabs;
        await admin.goto(new URL('/app/users', urls[0]).href);
        await admin.getByRole('link', { name: 'Edit fixture-viewer' }).click();
        await admin.getByRole('button', { name: 'Revoke sessions' }).click();
        await expect(admin.getByText('Saved.', { exact: true })).toBeVisible();

        await viewer.reload();
        await expect(viewer.getByRole('heading', { name: 'Sign in' })).toBeVisible();
        await operator.reload();
        await expect(operator.getByRole('heading', { name: 'Sign-in methods' })).toBeVisible();
        expect((await operator.goto(new URL('/app/users', urls[1]).href)).status()).toBe(403);
    } finally {
        await preview.close();
    }
});

function launchPreview(args) {
    const child = spawn(process.execPath, ['frontend/tests/native-preview.js', ...args], {
        cwd: checkout, env: process.env, stdio: ['ignore', 'pipe', 'pipe'],
    });
    const closed = once(child, 'close');
    let log = '';
    for (const stream of [child.stdout, child.stderr]) {
        stream.on('data', chunk => { log += chunk.toString(); });
    }
    return {
        async ready(patterns) {
            let urls;
            let password;
            await expect.poll(() => {
                if (child.exitCode !== null) throw new Error('Rust preview stopped before opening its links.');
                urls = patterns.map(pattern => pattern.exec(log)?.[1]);
                password = /^Fixture password ([a-f0-9]{36})$/m.exec(log)?.[1];
                return urls.every(Boolean) && Boolean(password);
            }, { timeout: 35_000, message: 'Rust preview printed its dashboard links and fixture login' }).toBe(true);
            return { urls, password };
        },
        async close() {
            if (child.exitCode === null && child.signalCode === null) child.kill('SIGINT');
            await closed;
        },
    };
}
