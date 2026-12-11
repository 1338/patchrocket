import { execFileSync } from 'node:child_process';
import { constants } from 'node:fs';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'vite';
import { checkout } from './native-runtime.js';

export default async function prepareDashboard() {
    execFileSync('cargo', ['build', '--locked'], { cwd: checkout, stdio: 'inherit' });
    const scratch = await mkdtemp(join(tmpdir(), 'patchrocket-browser-ui-'));
    const cleanup = async () => {
        delete process.env.PATCHROCKET_NATIVE_BROWSER_PUBLIC;
        delete process.env.PATCHROCKET_NATIVE_BROWSER_BINARY;
        await rm(scratch, { recursive: true, force: true });
    };
    try {
        const binary = join(scratch, 'patchrocket');
        const publicDirectory = join(scratch, 'public');
        await copyFile(join(checkout, 'target', 'debug', 'patchrocket'), binary, constants.COPYFILE_FICLONE);
        await build({
            configFile: join(checkout, 'vite.config.js'),
            root: join(checkout, 'frontend'),
            build: { outDir: join(publicDirectory, 'ui'), emptyOutDir: true },
        });
        process.env.PATCHROCKET_NATIVE_BROWSER_PUBLIC = publicDirectory;
        process.env.PATCHROCKET_NATIVE_BROWSER_BINARY = binary;
        return cleanup;
    } catch (error) {
        await cleanup();
        throw error;
    }
}
