import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { releaseFixture, startDashboard } from './native-runtime.js';
import { previewPathFromUrl } from './fixture-preview-path.js';
import { promisify } from 'node:util';
import { test as base } from '@playwright/test';

export { expect } from '@playwright/test';

const exec = promisify(execFile);

async function startFixture(database, scratch, cleanup, testInfo, scenario, fixtureEnv) {
    const publicDirectory = process.env.PATCHROCKET_NATIVE_BROWSER_PUBLIC;
    const trivy = join(scratch, 'trivy');
    await writeFile(trivy, `#!/bin/sh
if [ "$3" = convert ]; then
    if [ -f rootfs/var/lib/dpkg/status ]; then
        printf '%s' '{"bomFormat":"CycloneDX","components":[{"name":"bash","version":"5.2","purl":"pkg:deb/debian/bash@5.2"}]}'
    else
        printf '%s' '{"bomFormat":"CycloneDX","components":[]}'
    fi
elif [ "$3" = rootfs ]; then
    test -s rootfs/etc/os-release && test -s rootfs/var/lib/dpkg/status || exit 1
    printf '%s' '{"SchemaVersion":2,"Results":[{"Target":"debian 12","Class":"os-pkgs","Type":"debian","Vulnerabilities":[]}]}'
else
    printf '%s' '{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Type":"npm","Packages":[]}]}'
fi
`, { mode: 0o700 });
    const env = {
        ...process.env, APP_SECRET: randomBytes(32).toString('hex'), PATH: scratch + delimiter + process.env.PATH,
        ...fixtureEnv,
    };
    const dashboard = await startDashboard({ database, scratch, cleanup, env, publicDirectory, scenario,
        async onDiagnostic(description, stderr) {
            if (testInfo.status !== testInfo.expectedStatus) {
                const log = testInfo.outputPath(description.toLowerCase().replaceAll(' ', '-') + '.log');
                await mkdir(testInfo.outputPath(), { recursive: true });
                await writeFile(log, stderr);
                await testInfo.attach(description + ' stderr', { path: log, contentType: 'text/plain' });
            }
        },
    });
    return {
        ...dashboard,
        async stubLinuxSsh() {
            const os = Buffer.from('ID=debian\nVERSION_ID="12"\n').toString('base64');
            const packages = Buffer.from('Package: bash\nStatus: install ok installed\nVersion: 5.2\n').toString('base64');
            const digest = 'sha256:' + 'b'.repeat(64);
            const container = JSON.stringify({
                id: 'a'.repeat(64), name: '/ssh-fixture-container', image: digest,
                reference: 'fixture.example.test/image:1', running: true,
            });
            const image = JSON.stringify({ digest, repo_digests: [], labels: {} });
            const unavailable = join(scratch, 'docker-probe-unavailable');
            const applied = join(scratch, 'package-apply-receipt');
            const machine = 'a'.repeat(64);
            await writeFile(join(scratch, 'ssh'), `#!/bin/sh
set -eu
[ "$1" = '-F' ] && [ "$2" = '/dev/null' ]
case " $* " in
    *" -p 2222 "*" StrictHostKeyChecking=yes "*" -- fixture@vm.example.test "*) ;;
    *) exit 1 ;;
esac
script=$(cat)
case "$script" in
    *"set -- 'plan' 'bash'"*)
        printf '%s\n' '${machine}	bash	amd64	5.2	5.3'
        ;;
    *"set -- 'apply' 'bash' '${machine}' 'amd64' '5.2' '5.3'"*)
        case " $* " in *" sudo -n -- /bin/sh -s ") ;; *) exit 1 ;; esac
        [ ! -f "${applied}" ]
        printf '%s' '5.3' > "${applied}"
        printf '%s' 'install_failed'
        exit 1
        ;;
    *"set -- 'observe' 'bash' '${machine}' 'amd64' '5.2' '5.3'"*)
        [ "$(cat "${applied}")" = '5.3' ]
        printf '%s\n' '${machine}	bash	amd64	5.3'
        ;;
    *'systemctl list-units'*)
        printf '%s\n' 'probe	systemd' 'service	jenkins.service'
        if [ ! -f "${unavailable}" ]; then
            printf '%s\n' 'probe	docker' 'docker	registry	registry:2	0.0.0.0:5000->5000/tcp'
        fi
        ;;
    *'docker_read()'*)
        printf '%s\n' '1' '${container}' '${image}' 'END'
        ;;
    *)
        printf '%s\n' 'PATCHROCKET-HOST	1' 'hostname	ssh-fixture' 'kernel	6.1' 'manager	APT' 'ID	debian' 'VERSION_ID	12' 'package	bash	5.2' 'END'
        case "$script" in *'dpkg/status'*) printf '%s\n' '${os}' '${packages}' ;; esac
        ;;
esac
`, { mode: 0o700 });
            return { disableDockerProbe: () => writeFile(unavailable, '') };
        },
        async stubAwsDiscovery() {
            const clusterProbe = join(scratch, 'aws-cluster-probe');
            await writeFile(clusterProbe, 'full');
            await writeFile(join(scratch, 'aws'), `#!/bin/sh
set -eu
[ "$1 $2 $3 $4 $5" = '--no-cli-pager --region eu-west-1 --output json' ]
[ "$AWS_ACCESS_KEY_ID" = 'fixture-access' ]
[ "$AWS_SECRET_ACCESS_KEY" = 'fixture-secret' ]
[ "$AWS_EC2_METADATA_DISABLED" = 'true' ]
if printenv AWS_PROFILE >/dev/null; then exit 1; fi
shift 5
case "$*" in
    'sts get-caller-identity') printf '%s' '{"Account":"123456789012"}' ;;
    'ecr describe-repositories --registry-id 123456789012') printf '%s' '{"repositories":[{"repositoryUri":"123456789012.dkr.ecr.eu-west-1.amazonaws.com/demo"}]}' ;;
    'eks list-clusters')
        case "$(cat "${clusterProbe}")" in
            full) printf '%s' '{"clusters":["fixture-eks"]}' ;;
            empty) printf '%s' '{"clusters":[]}' ;;
            *) exit 1 ;;
        esac ;;
    'ec2 describe-instances') printf '%s' '{"Reservations":[{"Instances":[{"InstanceId":"i-fixture","PublicDnsName":"vm.example.test","Tags":[{"Key":"Name","Value":"fixture-vm"}]}]}]}' ;;
    *) exit 1 ;;
esac
`, { mode: 0o700 });
            return { setClusterProbe: mode => writeFile(clusterProbe, mode) };
        },
        async stubEks() {
            await writeFile(join(scratch, 'aws'), `#!/bin/sh
set -eu
[ "$*" = '--no-cli-pager eks get-token --region=eu-west-1 --cluster-name=fixture-eks --output json' ]
[ "$AWS_ACCESS_KEY_ID" = 'fixture-access' ]
[ "$AWS_SECRET_ACCESS_KEY" = 'fixture-secret' ]
[ "$AWS_SESSION_TOKEN" = 'fixture-session' ]
[ "$AWS_EC2_METADATA_DISABLED" = 'true' ]
[ "$AWS_CONFIG_FILE" = "$PWD/config" ]
[ "$AWS_SHARED_CREDENTIALS_FILE" = "$PWD/credentials" ]
if printenv AWS_PROFILE >/dev/null; then exit 1; fi
printf '%s' '{"status":{"token":"k8s-aws-v1.fixture"}}'
`, { mode: 0o700 });
            await writeFile(join(scratch, 'kubectl'), `#!/bin/sh
set -eu
if [ "$*" = 'config view -o json' ]; then
    printf '%s' '{"kind":"Config","current-context":"registered-fixture","contexts":[{"name":"registered-fixture"}]}'
    exit 0
fi
case "$1" in --kubeconfig=*) config=$(printf '%s' "$1" | cut -d= -f2-) ;; *) exit 1 ;; esac
[ "$3" = '--context=registered-fixture' ]
[ "$(stat -c '%a' "$config")" = 600 ]
grep -Fq '"server":"https://eks.example.test"' "$config"
grep -Fq '"token":"k8s-aws-v1.fixture"' "$config"
if grep -Fq 'fixture-secret' "$config"; then exit 1; fi
case " $* " in
    *" auth whoami "*) printf '%s' '{"kind":"SelfSubjectReview","status":{"userInfo":{"username":"fixture"}}}' ;;
    *" create --raw=/apis/authorization.k8s.io/v1/selfsubjectaccessreviews "*)
        for review do :; done
        grep -Fq '"namespace":"default"' "$review"
        grep -Fq '"verb":"list"' "$review"
        printf '%s' '{"kind":"SelfSubjectAccessReview","status":{"allowed":true}}' ;;
    *" get namespaces "*) printf '%s' '{"items":[{"kind":"Namespace","metadata":{"name":"fixture-namespace"}}]}' ;;
    *" --namespace=default get services "*) printf '%s' '{"items":[{"kind":"Service","metadata":{"name":"jenkins","namespace":"default"},"spec":{"ports":[{"port":8080}]}}]}' ;;
    *" --namespace=default get "*) printf '%s' '{"items":[]}' ;;
    *) exit 1 ;;
esac
`, { mode: 0o700 });
        },
        async startVaultBundle(bundle, locator = 'git', writable = false) {
            const requests = [];
            const stored = new Map();
            const readToken = randomBytes(32).toString('hex');
            const writeToken = writable ? randomBytes(32).toString('hex') : undefined;
            const prefix = '/v1/secret/data/';
            const vault = createHttpServer(async (request, response) => {
                requests.push(request.url);
                response.setHeader('content-type', 'application/json');
                const token = request.headers['x-vault-token'];
                const key = request.url.slice(prefix.length);
                if (request.method === 'GET' && request.url.startsWith(prefix) && token === readToken
                    && (key === locator || stored.has(key))) {
                    const value = stored.get(key) ?? JSON.stringify(bundle);
                    response.end(JSON.stringify({ data: { data: { value } } }));
                    return;
                }
                if (request.method === 'POST' && writeToken && token === writeToken
                    && request.url.startsWith(prefix) && /^patchrocket\/dashboard\/[a-f0-9]{32}$/.test(key)) {
                    let body = '';
                    for await (const chunk of request) body += chunk;
                    const entry = JSON.parse(body);
                    if (entry.options?.cas === 0 && typeof entry.data?.value === 'string' && !stored.has(key)) {
                        stored.set(key, entry.data.value);
                        response.writeHead(204);
                        response.end();
                        return;
                    }
                }
                response.writeHead(404);
                response.end('{}');
            });
            await new Promise((resolve, reject) => {
                vault.once('error', reject);
                vault.listen(0, '127.0.0.1', resolve);
            });
            cleanup.push(() => new Promise(resolve => vault.close(resolve)));
            return { endpoint: `http://127.0.0.1:${vault.address().port}`, readToken, writeToken, requests, stored };
        },
        async startOllamaCatalog() {
            const requests = [];
            const catalog = createHttpServer(async (request, response) => {
                let body = '';
                for await (const chunk of request) body += chunk;
                requests.push({ path: request.url, method: request.method, body });
                response.setHeader('content-type', 'application/json');
                if (request.url === '/ollama/api/tags' && request.method === 'GET') {
                    response.end(JSON.stringify({ models: [{ name: 'fixture-other' }, { name: 'fixture-model' }, { name: 'fixture-model' }] }));
                } else if (request.url === '/ollama/api/show' && request.method === 'POST' && JSON.parse(body).model === 'fixture-model') {
                    response.end(JSON.stringify({ capabilities: ['completion', 'thinking'], details: { family: 'gptoss' } }));
                } else {
                    response.writeHead(404);
                    response.end('{}');
                }
            });
            await new Promise((resolve, reject) => {
                catalog.once('error', reject);
                catalog.listen(0, '127.0.0.1', resolve);
            });
            cleanup.push(() => new Promise(resolve => catalog.close(resolve)));
            return { endpoint: `http://127.0.0.1:${catalog.address().port}/ollama/`, requests };
        },
        async hasDockerInventoryImage() {
            try {
                await exec('docker', ['image', 'inspect', 'postgres:16-alpine'], { timeout: 5000 });
                return true;
            } catch {
                return false;
            }
        },
        async startDockerInventory() {
            const suffix = randomBytes(8).toString('hex');
            const name = 'patchrocket-inventory-' + suffix;
            const label = 'org.patchrocket.inventory-test=' + suffix;
            const { stdout } = await exec('docker', [
                'run', '--detach', '--rm', '--pull=never', '--network', 'none',
                '--label', label, '--name', name, '--entrypoint', 'sleep', 'postgres:16-alpine', '300',
            ], { timeout: 15_000 });
            const container = stdout.trim();
            cleanup.push(() => exec('docker', ['rm', '-f', container], { timeout: 10_000 }));
            const { stdout: image } = await exec('docker', ['container', 'inspect', '--format', '{{.Image}}', container]);
            return { name, label, digest: image.trim() };
        },
        async createInstalledExecutable(repository) {
            const contents = '#!/bin/sh\nprintf "fixture executable"\n';
            const path = join(scratch, 'fixture-executable');
            await writeFile(path, contents, { mode: 0o700 });
            const fixed = '#!/bin/sh\nprintf "fixed fixture executable"\n';
            await writeFile(join(repository, 'build.sh'), [
                '#!/bin/sh', 'set -eu', 'mkdir -p "$(dirname "$1")"', 'cp executable.sh "$1"', 'chmod 755 "$1"', '',
            ].join('\n'));
            await writeFile(join(repository, 'test.sh'), '#!/bin/sh\nset -eu\ntest -x "$1"\n/bin/sh "$1"\n');
            await writeFile(join(repository, 'executable.sh'), contents);
            await exec('git', ['-C', repository, 'add', 'build.sh', 'test.sh', 'executable.sh']);
            await exec('git', ['-C', repository, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Commit executable recipe']);
            const revision = (await exec('git', ['-C', repository, 'rev-parse', 'HEAD'])).stdout.trim();
            await writeFile(join(repository, 'executable.sh'), fixed);
            await exec('git', ['-C', repository, 'add', 'executable.sh']);
            await exec('git', ['-C', repository, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Build the fixing executable']);
            const fixing = (await exec('git', ['-C', repository, 'rev-parse', 'HEAD'])).stdout.trim();
            let builder;
            try {
                builder = (await exec('docker', ['image', 'inspect', '--format', '{{.Id}}', 'postgres:16-alpine'], { timeout: 5000 })).stdout.trim();
            } catch {
                // SQLite registration can run on a host without Docker.
            }
            return { path, revision, fixing, builder, fixed, digest: createHash('sha256').update(contents).digest('hex'),
                install: () => writeFile(path, fixed, { mode: 0o700 }) };
        },
        async commitRepositoryFile(repository, file, contents) {
            await writeFile(join(repository, file), contents);
            await exec('git', ['-C', repository, 'add', '--', file]);
            await exec('git', ['-C', repository, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Update fixture']);
        },
        async createRepository(files = {}) {
            const repository = join(scratch, 'source');
            await mkdir(repository);
            await writeFile(join(repository, 'package.json'), '{"name":"native-fixture","version":"1.0.0"}\n');
            await writeFile(join(repository, 'package-lock.json'), '{"name":"native-fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"native-fixture","version":"1.0.0"}}}\n');
            for (const [file, contents] of Object.entries(files)) {
                await writeFile(join(repository, file), contents);
            }
            await exec('git', ['init', '-q', repository]);
            await exec('git', ['-C', repository, 'add', '.']);
            await exec('git', ['-C', repository, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture checkout']);
            return repository;
        },
    };
}

export const test = base.extend({
    fixtureScenario: ['first-admin', { option: true }],
    fixtureEnv: [{}, { option: true }],
    previewReport: [async ({ fixtureScenario, native, page }, use, testInfo) => {
        await use();
        if (testInfo.status === testInfo.expectedStatus) return;
        const viewport = page.viewportSize();
        const report = {
            version: 1, database: testInfo.project.metadata.database, scenario: fixtureScenario,
            path: previewPathFromUrl(page.url(), native.origin) ?? undefined,
            viewport: viewport ? viewport.width + 'x' + viewport.height : undefined,
        };
        const path = testInfo.outputPath('fixture-preview.json');
        await writeFile(path, JSON.stringify(report, null, 2) + '\n');
        await testInfo.attach('Fixture preview report', { path, contentType: 'application/json' });
    }, { auto: true }],
    native: async ({ fixtureScenario, fixtureEnv }, use, testInfo) => {
        const scratch = await mkdtemp(join(tmpdir(), 'patchrocket-native-browser-'));
        const cleanup = [() => rm(scratch, { recursive: true, force: true })];
        try {
            await use(await startFixture(testInfo.project.metadata.database, scratch, cleanup, testInfo, fixtureScenario, fixtureEnv));
        } finally {
            await releaseFixture(cleanup);
        }
    },
});
