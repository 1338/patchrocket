import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, expect } from '@playwright/test';
import { readPreviewReport } from './fixture-preview-report.js';
import { previewPathFromUrl, validatePreviewPath } from './fixture-preview-path.js';

test('keeps the fixture route, filters, and section in a browser replay preview', () => {
    const origin = 'http://127.0.0.1:44551';
    const path = '/app/queue?check_state=failed&q=owner%27s+job#connection-checks';
    expect(validatePreviewPath(path)).toBe(path);
    expect(previewPathFromUrl(origin + path, origin)).toBe(path);
    expect(previewPathFromUrl(origin + '/login?return=' + encodeURIComponent(path), origin)).toBe(path);
    const [route, section] = path.split('#');
    expect(previewPathFromUrl(origin + '/login?return=' + encodeURIComponent(route) + '#' + section, origin)).toBe(path);
    expect(previewPathFromUrl(origin + '/setup', origin)).toBe('/setup');

    for (const invalid of [
        'https://other.example/app/queue', '//other.example/app/queue', '/api/settings/connection-tokens',
        '/login/provider/callback?code=fixture', '/ui/index.html', '/_profiler/token', '/app/%2fqueue',
        '/\\other.example/app/queue', '/app/queue\n', '',
    ]) {
        expect(validatePreviewPath(invalid)).toBeNull();
    }
    expect(previewPathFromUrl('http://127.0.0.1:44552' + path, origin)).toBeNull();
    expect(previewPathFromUrl('about:blank', origin)).toBeNull();
    expect(previewPathFromUrl(origin + '/login?return=' + encodeURIComponent('//other.example/app/queue'), origin)).toBeNull();
});

test('rejects missing and invalid fixture preview reports before launching a fixture', async () => {
    const scratch = await mkdtemp(join(tmpdir(), 'patchrocket-preview-report-'));
    try {
        const file = join(scratch, 'preview report.json');
        await expect(readPreviewReport(file)).rejects.toThrow('Could not read a fixture preview report from ' + JSON.stringify(file));

        const valid = { version: 1, database: 'postgres', scenario: 'finding-history', path: '/findings#remediation-history' };
        for (const override of [
            { version: 2 }, { database: 'unknown' }, { scenario: 'missing' }, { path: '//elsewhere.invalid' },
            { viewport: ['320x680'] }, { role: 'unknown' },
        ]) {
            await writeFile(file, JSON.stringify({ ...valid, ...override }));
            await expect(readPreviewReport(file)).rejects.toThrow('Invalid fixture preview report in ' + JSON.stringify(file));
        }
        await writeFile(file, JSON.stringify(valid));
        await expect(readPreviewReport(file)).resolves.toEqual(valid);
        const dockerBase = { ...valid, scenario: 'docker-base-preparation' };
        await writeFile(file, JSON.stringify(dockerBase));
        await expect(readPreviewReport(file)).resolves.toEqual(dockerBase);
    } finally {
        await rm(scratch, { recursive: true, force: true });
    }
});
