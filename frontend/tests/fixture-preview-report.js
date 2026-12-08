import { readFile } from 'node:fs/promises';
import { fixtureAccounts } from './fixture-accounts.js';
import { fixtureScenarios } from './fixture-scenarios.js';
import { validatePreviewPath } from './fixture-preview-path.js';

export function parseViewport(value) {
    const match = /^([1-9]\d*)x([1-9]\d*)$/i.exec(value);
    const width = Number(match?.[1]);
    const height = Number(match?.[2]);
    if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height)) {
        throw new Error('Use a viewport size such as --viewport 320x680 with positive whole numbers.');
    }
    return { width, height };
}

export async function readPreviewReport(file) {
    let report;
    try {
        report = JSON.parse(await readFile(file, 'utf8'));
    } catch {
        throw new Error('Could not read a fixture preview report from ' + JSON.stringify(file) + '.');
    }
    if (report?.version !== 1 || !['sqlite', 'postgres'].includes(report.database)
        || typeof report.scenario !== 'string' || !Object.hasOwn(fixtureScenarios, report.scenario)
        || (report.path !== undefined && !validatePreviewPath(report.path))
        || (report.viewport !== undefined && typeof report.viewport !== 'string')
        || (report.role !== undefined && (typeof report.role !== 'string' || !Object.hasOwn(fixtureAccounts, report.role)))) {
        throw new Error('Invalid fixture preview report in ' + JSON.stringify(file) + '.');
    }
    if (report.viewport !== undefined) parseViewport(report.viewport);
    return report;
}
