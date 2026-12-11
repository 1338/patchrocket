import { execFile, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const exec = promisify(execFile);
export const checkout = fileURLToPath(new URL('../../', import.meta.url));
const binary = process.env.PATCHROCKET_NATIVE_BROWSER_BINARY ?? join(checkout, 'target', 'debug', 'patchrocket');

async function availablePort() {
    const listener = createServer();
    try {
        return await new Promise((resolve, reject) => {
            listener.once('error', reject);
            listener.listen(0, '127.0.0.1', () => resolve(listener.address().port));
        });
    } finally {
        if (listener.listening) await new Promise(resolve => listener.close(resolve));
    }
}

async function waitUntil(check, description, milliseconds = 15_000) {
    const deadline = Date.now() + milliseconds;
    while (Date.now() < deadline) {
        if (await check()) return;
        await delay(100);
    }
    throw new Error(description + ' did not become ready.');
}

async function postgresStore(scratch, cleanup) {
    const password = randomBytes(24).toString('hex');
    const { stdout } = await exec('docker', [
        'run', '--detach', '--rm', '--publish', '127.0.0.1::5432', '--env', 'POSTGRES_PASSWORD',
        'postgres:16-alpine',
    ], { env: { ...process.env, POSTGRES_PASSWORD: password }, timeout: 25_000 });
    const container = stdout.trim();
    cleanup.push(() => exec('docker', ['rm', '-f', container], { timeout: 10_000 }));
    const address = (await exec('docker', ['port', container, '5432/tcp'])).stdout.trim();
    const port = /^127\.0\.0\.1:(\d+)$/.exec(address)?.[1];
    if (!port) throw new Error('The PostgreSQL fixture did not publish a loopback port.');
    await waitUntil(async () => {
        try {
            await exec('docker', ['exec', container, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres'], { timeout: 2_000 });
            return true;
        } catch {
            return false;
        }
    }, 'The PostgreSQL fixture');
    const dsn = join(scratch, 'postgres-dsn');
    await writeFile(dsn, `host=127.0.0.1 port=${port} user=postgres dbname=postgres password=${password} sslmode=disable\n`, { mode: 0o600 });
    return ['--postgres', dsn];
}

export async function startDashboard({ database, scratch, cleanup, env, publicDirectory, onDiagnostic, scenario = 'first-admin' }) {
    const databasePath = join(scratch, 'patchrocket.db');
    const store = database === 'postgres' ? await postgresStore(scratch, cleanup) : [databasePath];
    const { stdout } = await exec(binary, ['bootstrap', ...store], { cwd: checkout, env, timeout: 15_000 });
    const setupCode = stdout.trim();
    if (!/^[a-f0-9]{40}$/.test(setupCode)) throw new Error('Rust bootstrap did not return a setup code.');
    const password = scenario === 'first-admin' ? null : randomBytes(18).toString('hex');
    if (password) {
        await new Promise((resolve, reject) => {
            const seed = execFile(binary, ['seed-preview', scenario, ...store], { cwd: checkout, env, timeout: 15_000 }, error => {
                if (error) reject(error);
                else resolve();
            });
            seed.stdin.on('error', reject);
            seed.stdin.end(setupCode + '\n' + password);
        });
    }
    const address = '127.0.0.1:' + await availablePort();
    const origin = 'http://' + address;
    const args = database === 'postgres' ? [...store, address, publicDirectory] : [address, publicDirectory, databasePath];
    const server = watchProcess(['serve', ...args], env, cleanup, onDiagnostic, 'Rust dashboard');
    await waitUntil(async () => {
        if (server.error()) throw server.error();
        if (server.exited()) throw new Error('The Rust dashboard exited during startup.');
        try {
            return (await fetch(origin + '/healthz', { signal: AbortSignal.timeout(1000) })).ok;
        } catch {
            return false;
        }
    }, 'The Rust dashboard');
    return {
        origin,
        setupCode: password ? null : setupCode,
        password,
        closed: server.closed,
        async inventory(...args) {
            const flags = database === 'postgres' ? store : ['--sqlite', ...store];
            const { stdout } = await exec(binary, ['inventory', ...flags, ...args], { cwd: checkout, env, timeout: 15_000 });
            return JSON.parse(stdout);
        },
        startWorker(overrides = {}, directory = checkout, options = []) {
            return watchProcess(['worker', ...store, '--watch', ...options], { ...env, ...overrides }, cleanup, onDiagnostic, 'Rust worker', 'SIGINT', directory);
        },
    };
}

function watchProcess(args, env, cleanup, onDiagnostic, description, stopSignal = 'SIGTERM', directory = checkout) {
    const child = spawn(binary, args, { cwd: directory, env, stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    let launchError;
    child.stderr.on('data', chunk => { stderr = (stderr + chunk.toString()).slice(-4000); });
    child.on('error', error => { launchError = error; });
    const closed = new Promise(resolve => child.once('close', resolve));
    const stop = async () => {
        if (child.exitCode === null && child.signalCode === null && !launchError) child.kill(stopSignal);
        await closed;
    };
    cleanup.push(async () => {
        await stop();
        if (stderr) await onDiagnostic?.(description, stderr);
    });
    return { closed, stop, pid: child.pid, error: () => launchError, exited: () => child.exitCode !== null || child.signalCode !== null };
}

export async function releaseFixture(cleanup) {
    const errors = [];
    for (const release of cleanup.reverse()) {
        try {
            await release();
        } catch (error) {
            errors.push(error);
        }
    }
    if (errors.length) throw new AggregateError(errors, 'Could not clean up the native dashboard fixture.');
}
