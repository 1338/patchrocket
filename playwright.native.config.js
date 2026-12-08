import { defineConfig } from '@playwright/test';

const selected = process.env.PATCHROCKET_BROWSER_PROJECT;
const browserOverride = process.env.PATCHROCKET_BROWSER_OVERRIDE?.toLowerCase() || 'chromium';
const supportedBrowsers = ['chromium', 'firefox', 'webkit'];
if (browserOverride !== 'all' && !supportedBrowsers.includes(browserOverride)) {
    throw new Error('Choose chromium, firefox, webkit, or all for --browser.');
}
const browsers = browserOverride === 'all' ? supportedBrowsers : [browserOverride];
const projects = ['sqlite', 'postgres'].filter(database => !selected || database === selected)
    .flatMap(database => browsers.map(browserName => ({
        name: browsers.length === 1 ? database : database + '-' + browserName,
        metadata: { database },
        ...(database === 'sqlite' && browserName === browsers[0] ? {
            testMatch: ['native-dashboard.spec.js', 'native-preview.spec.js', 'browser-replay.spec.js', 'fixture-preview-path.spec.js'],
        } : {}),
        use: { browserName },
    })));

export default defineConfig({
    testDir: './frontend/tests',
    testMatch: ['native-dashboard.spec.js', 'native-preview.spec.js'],
    globalSetup: './frontend/tests/native-browser-setup.js',
    outputDir: 'node_modules/.cache/patchrocket-playwright/native',
    reporter: [['list'], ['./frontend/tests/fixture-reporter.js']],
    timeout: 60_000,
    projects,
    use: { actionTimeout: 10_000, trace: 'retain-on-failure', viewport: { width: 1100, height: 800 } },
});
