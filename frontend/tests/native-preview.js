import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs, promisify } from 'node:util';
import { build } from 'vite';
import { validatePreviewPath } from './fixture-preview-path.js';
import { fixtureAccounts } from './fixture-accounts.js';
import { fixtureScenarios } from './fixture-scenarios.js';
import { parseViewport, readPreviewReport } from './fixture-preview-report.js';
import { checkout, releaseFixture, startDashboard } from './native-runtime.js';
import { buildDiagnostic, previewUpdates, publishBuildStatus, viewportPage, waitForInitialBuild } from './preview-assets.js';

const exec = promisify(execFile);
const scenarios = Object.keys(fixtureScenarios);
const nativePaths = {
    'docker-scan-handoff': '/settings/docker-hosts',
    'delivery-discovery': '/settings/delivery-discovery#discovered-candidates',
};
const postgresScenarios = new Set(['delivery-discovery', 'registry-cleanup-history', 'vm-package-history', 'executables', 'executable-builds']);

async function preview() {
    const { values } = parseArgs({
        options: {
            help: { type: 'boolean', short: 'h' },
            postgres: { type: 'boolean' },
            sqlite: { type: 'boolean' },
            path: { type: 'string' },
            scenario: { type: 'string' },
            'from-report': { type: 'string' },
            'compare-roles': { type: 'boolean' },
            role: { type: 'string' },
            viewport: { type: 'string' },
            worker: { type: 'boolean' },
        },
    });
    if (values.help) {
        console.log('Usage: npm run dev:fixture -- [--from-report FILE] [--scenario NAME] [--postgres | --sqlite] [--path ROUTE] [--role ROLE | --compare-roles] [--viewport WIDTHxHEIGHT] [--worker]');
        for (const name of scenarios) console.log('  ' + name + '  ' + fixtureScenarios[name].description);
        return;
    }
    if (values.postgres && values.sqlite) throw new Error('Choose a single fixture database.');
    const report = values['from-report'] ? await readPreviewReport(values['from-report']) : {};
    const scenario = values.scenario ?? report.scenario ?? 'default';
    if (!scenarios.includes(scenario)) throw new Error('Unknown Rust fixture scenario ' + JSON.stringify(scenario) + '.');
    const database = values.postgres ? 'postgres' : values.sqlite ? 'sqlite'
        : report.database ?? (postgresScenarios.has(scenario) ? 'postgres' : 'sqlite');
    if (database === 'sqlite' && postgresScenarios.has(scenario)) {
        throw new Error(scenario + ' uses PostgreSQL. Pass --postgres to run this scenario.');
    }
    const compareRoles = values['compare-roles'];
    if (compareRoles && (values.role || scenario === 'first-admin')) {
        throw new Error('Use --compare-roles with a seeded scenario and without --role.');
    }
    const role = values.role ?? (compareRoles || (values.scenario && values.scenario !== report.scenario) ? undefined : report.role);
    if (role !== undefined && (!Object.hasOwn(fixtureAccounts, role) || scenario === 'first-admin')) {
        throw new Error('Choose admin, operator, or viewer for a seeded fixture.');
    }
    const dimensions = values.viewport ?? report.viewport;
    const viewport = dimensions === undefined ? null : parseViewport(dimensions);
    const savedRoute = values.scenario && values.scenario !== report.scenario ? undefined : report.path;
    const route = values.path ?? (savedRoute === fixtureScenarios[scenario].startPath ? nativePaths[scenario] : savedRoute)
        ?? nativePaths[scenario] ?? fixtureScenarios[scenario].startPath;
    if (!validatePreviewPath(route)) throw new Error('Supply a local dashboard route for --path.');

    const stop = new AbortController();
    const interrupt = () => stop.abort();
    process.once('SIGINT', interrupt);
    process.once('SIGTERM', interrupt);
    const cleanup = [];
    try {
        const scratch = await mkdtemp(join(tmpdir(), 'patchrocket-native-preview-'));
        cleanup.push(() => rm(scratch, { recursive: true, force: true }));
        await exec('cargo', ['build', '--locked'], { cwd: checkout, signal: stop.signal });

        const publicDirectory = join(scratch, 'public');
        const assets = join(publicDirectory, 'ui');
        await mkdir(assets, { recursive: true });
        if (viewport) {
            await Promise.all([
                writeFile(join(assets, 'fixture-viewport.html'), viewportPage(viewport, route)),
                ...['preview-viewport.js', 'fixture-preview-path.js'].map(name =>
                    copyFile(new URL('./' + name, import.meta.url), join(assets, name))),
            ]);
        }
        const watcher = await build({
            plugins: [previewUpdates(assets, fixtureAccounts[role]?.username, compareRoles ? fixtureAccounts : undefined)],
            build: { outDir: assets, emptyOutDir: false, watch: {} },
        });
        cleanup.push(() => watcher.close());
        watcher.on('event', async event => {
            if (event.code !== 'ERROR') return;
            try {
                await publishBuildStatus(assets, { failed: true, diagnostic: buildDiagnostic(event.error) });
            } catch (error) {
                console.error('Could not publish preview build status: ' + error.message);
            }
        });
        await waitForInitialBuild(watcher, stop.signal);
        const interrupted = new Promise(resolve => {
            if (stop.signal.aborted) resolve();
            else stop.signal.addEventListener('abort', resolve, { once: true });
        });
        if (stop.signal.aborted) return;

        const dashboard = await startDashboard({
            database,
            scratch,
            cleanup,
            env: {
                ...process.env,
                APP_SECRET: randomBytes(32).toString('hex'),
                PATCHROCKET_PREVIEW_FRAME: viewport ? '1' : '0',
                PATCHROCKET_PREVIEW_ROLES: compareRoles ? '1' : '0',
            },
            publicDirectory,
            scenario,
            onDiagnostic: (name, stderr) => console.error(name + '\n' + stderr.trim()),
        });
        const worker = values.worker ? dashboard.startWorker() : undefined;
        const path = viewport ? '/ui/fixture-viewport.html' : route;
        if (compareRoles) {
            // Cookies are scoped by hostname. Include the port in the hostname to isolate concurrent fixtures too.
            for (const [key, account] of Object.entries(fixtureAccounts)) {
                const url = new URL(path, dashboard.origin);
                url.hostname = 'patchrocket-' + key + '-' + url.port + '.localhost';
                console.log(account.label + ' (' + account.username + ') at ' + url.href);
            }
        } else {
            console.log('Dashboard ' + dashboard.origin + path);
        }
        if (dashboard.setupCode) {
            console.log('Setup code ' + dashboard.setupCode);
        } else {
            const accounts = role ? [fixtureAccounts[role]] : Object.values(fixtureAccounts);
            console.log('Fixture accounts ' + accounts.map(account => account.username).join(', '));
            console.log('Fixture password ' + dashboard.password);
        }
        console.log('Use Refresh preview to load frontend changes. Press Ctrl+C to discard the fixture.');

        const stopped = await Promise.race([
            interrupted.then(() => null),
            dashboard.closed.then(() => 'Rust dashboard'),
            ...(worker ? [worker.closed.then(() => 'Rust worker')] : []),
        ]);
        if (stopped) throw new Error(stopped + ' exited unexpectedly.');
    } catch (error) {
        if (!stop.signal.aborted || error.name !== 'AbortError') throw error;
    } finally {
        try {
            await releaseFixture(cleanup);
        } finally {
            process.off('SIGINT', interrupt);
            process.off('SIGTERM', interrupt);
        }
    }
}

preview().catch(error => {
    console.error(error.stderr?.trim() || error.message);
    process.exitCode = 1;
});
