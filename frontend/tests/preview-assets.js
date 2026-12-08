import { createHash } from 'node:crypto';
import { rename, writeFile } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { stripVTControlCharacters } from 'node:util';

const checkout = fileURLToPath(new URL('../../', import.meta.url));

export function viewportPage({ width, height }, path) {
    const href = path.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
    return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'self'; base-uri 'none'; form-action 'none'">
<title>PatchRocket fixture viewport</title>
<script type="module" src="./preview-viewport.js"></script>
<style>
    :root { color-scheme: dark; font: 14px system-ui, sans-serif; }
    body { margin: 0; min-inline-size: max-content; background: #0c121c; color: #e5edf6; }
    main { display: grid; gap: .65rem; inline-size: max-content; margin: 1rem auto; padding-inline: 1rem; }
    header { display: grid; gap: .65rem; max-inline-size: min(36rem, calc(100vw - 2rem)); }
    .viewport-title, form:not([hidden]) { display: flex; flex-wrap: wrap; gap: .5rem .75rem; }
    .viewport-title { align-items: center; justify-content: space-between; }
    form { align-items: end; }
    h1 { margin: 0; font-size: 1rem; }
    a { color: #8fdfcc; }
    label { display: grid; gap: .2rem; color: #bac9d8; }
    input, button {
        box-sizing: border-box; min-block-size: 2.5rem; padding: .4rem .55rem;
        border: 1px solid #44586b; border-radius: .4rem; background: #16212f; color: #e5edf6; font: inherit;
    }
    input { inline-size: 5.75rem; }
    button { cursor: pointer; white-space: nowrap; }
    button[type="submit"] { border-color: #8fdfcc; background: #8fdfcc; color: #0c2420; }
    :is(a, input, button):focus-visible { outline: 2px solid #8fdfcc; outline-offset: 2px; }
    iframe { display: block; border: 0; outline: 1px solid #38495d; }
</style>
<main>
    <header>
        <div class="viewport-title">
            <h1>Viewport <span id="fixture-viewport-size" aria-live="polite">${width} × ${height}</span></h1>
            <a id="fixture-full-size" href="${href}" target="_blank" rel="noopener">Open full size (new tab)</a>
        </div>
        <form id="fixture-viewport-controls" aria-label="Viewport dimensions" hidden>
            <label>Width (px)<input name="width" type="number" required min="1" max="${Number.MAX_SAFE_INTEGER}" step="1" value="${width}"></label>
            <label>Height (px)<input name="height" type="number" required min="1" max="${Number.MAX_SAFE_INTEGER}" step="1" value="${height}"></label>
            <button type="submit">Apply size</button>
            <button type="reset">Reset size</button>
        </form>
    </header>
    <iframe src="${href}" width="${width}" height="${height}" title="PatchRocket dashboard"></iframe>
</main>
</html>
`;
}

export async function publishBuildStatus(assets, state) {
    const path = join(assets, 'preview-build.json');
    const pending = path + '.tmp';
    await writeFile(pending, JSON.stringify(state));
    await rename(pending, path);
}

export function buildDiagnostic(error) {
    const detail = error.errors?.[0] ?? error;
    const output = stripVTControlCharacters(detail.message ?? '').trim();
    const summary = output.split(/\r?\n/, 1)[0].replace(/^\[[^\]]+\]\s*/, '').replaceAll(checkout, '');
    // Some Rolldown errors only name the source file in the code frame header.
    const frame = output.match(/^\s*╭─\[\s+(.+?):(\d+):(\d+)\s+\]/m);
    const file = frame?.[1] ?? detail.loc?.file ?? detail.id;
    const path = file && !file.includes('\0') ? relative(checkout, resolve(checkout, file)) : '';
    const line = frame?.[2] ?? detail.loc?.line;
    const column = frame?.[3] ?? (Number.isInteger(detail.loc?.column) ? detail.loc.column + 1 : null);
    const location = path && path !== '..' && !path.startsWith('..' + sep) && !isAbsolute(path)
        ? [path, line, line && column].filter(Boolean).join(':')
        : '';
    return [summary, location].filter(Boolean).join(' · ').slice(0, 320);
}

export function previewUpdates(assets, account, roleAccounts = {}) {
    let revision;
    return {
        name: 'patchrocket-preview-updates',
        transformIndexHtml: {
            order: 'pre',
            handler: () => [
                { tag: 'script', attrs: { type: 'module', src: '/tests/preview-browser.js' }, injectTo: 'body' },
                ...(account ? [{ tag: 'meta', attrs: { name: 'patchrocket-preview-account', content: account }, injectTo: 'head' }] : []),
                ...Object.entries(roleAccounts).map(([role, fixture]) => ({
                    tag: 'meta', attrs: { name: 'patchrocket-preview-account', content: fixture.username, 'data-role': role }, injectTo: 'head',
                })),
            ],
        },
        generateBundle: {
            order: 'post',
            handler(_options, bundle) {
                const index = bundle['index.html'];
                revision = createHash('sha256').update(index.source).digest('hex');
                index.source = index.source.replace('</head>', `<meta name="patchrocket-preview-build" content="${revision}">\n</head>`);
            },
        },
        writeBundle: () => publishBuildStatus(assets, { revision }),
    };
}

export function waitForInitialBuild(watcher, signal) {
    signal.throwIfAborted();
    return new Promise((resolve, reject) => {
        let reportedError = false;

        function settle(error) {
            watcher.off('event', onBuild);
            signal.removeEventListener('abort', onAbort);
            if (error) reject(error);
            else resolve();
        }

        function onBuild(event) {
            if (event.code === 'BUNDLE_END') {
                settle();
            } else if (event.code === 'ERROR' && !reportedError) {
                reportedError = true;
                console.error('Fix the build error to start the fixture preview. The watcher is still running.');
            }
        }

        function onAbort() {
            settle(signal.reason);
        }

        watcher.on('event', onBuild);
        signal.addEventListener('abort', onAbort, { once: true });
    });
}
