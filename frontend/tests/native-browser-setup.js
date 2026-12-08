import { execFileSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'vite';
import { checkout } from './native-runtime.js';

export default async function prepareDashboard() {
    execFileSync('cargo', ['build', '--locked'], { cwd: checkout, stdio: 'inherit' });
    const scratch = await mkdtemp(join(tmpdir(), 'patchrocket-browser-ui-'));
    const cleanup = async () => {
        delete process.env.PATCHROCKET_NATIVE_BROWSER_PUBLIC;
        await rm(scratch, { recursive: true, force: true });
    };
    try {
        await build({
            configFile: join(checkout, 'vite.config.js'),
            root: join(checkout, 'frontend'),
            build: { outDir: join(scratch, 'ui'), emptyOutDir: true },
        });
        process.env.PATCHROCKET_NATIVE_BROWSER_PUBLIC = scratch;
        return cleanup;
    } catch (error) {
        await cleanup();
        throw error;
    }
}
