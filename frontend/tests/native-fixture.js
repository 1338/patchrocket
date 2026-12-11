import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rename, rm, unlink, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { releaseFixture, startDashboard } from './native-runtime.js';
import { previewPathFromUrl } from './fixture-preview-path.js';
import { promisify } from 'node:util';
import { test as base } from '@playwright/test';

export { expect } from '@playwright/test';

const exec = promisify(execFile);

async function startFixture(database, scratch, cleanup, testInfo, scenario, fixtureEnv) {
    const publicDirectory = process.env.PATCHROCKET_NATIVE_BROWSER_PUBLIC;
    const trivy = join(scratch, 'trivy');
    const emptyLinuxScan = join(scratch, 'empty-linux-scan');
    const scanFailure = join(scratch, 'scan-failure');
    await writeFile(trivy, `#!/bin/sh
if [ -f "${scanFailure}" ]; then
    echo "fixture scanner unavailable" >&2
    exit 1
fi
if [ "$3" = convert ]; then
    if [ -s rootfs/var/lib/rpm/rpmdb.sqlite ]; then
        family=$(awk -F '"' '/^ID=/{print $2}' rootfs/etc/os-release)
        printf '{"bomFormat":"CycloneDX","components":[{"name":"bash","version":"5.1.8-9.el9","purl":"pkg:rpm/%s/bash@5.1.8-9.el9"}]}' "$family"
    elif [ -f rootfs/var/lib/dpkg/status ]; then
        printf '%s' '{"bomFormat":"CycloneDX","components":[{"name":"bash","version":"5.2","purl":"pkg:deb/debian/bash@5.2"}]}'
    elif [ -s rootfs/lib/apk/db/installed ]; then
        printf '%s' '{"bomFormat":"CycloneDX","components":[{"name":"busybox","version":"1.37.0","purl":"pkg:apk/alpine/busybox@1.37.0"}]}'
    else
        printf '%s' '{"bomFormat":"CycloneDX","components":[]}'
    fi
elif [ "$3" = image ]; then
    if [ "$4" = --image-src ] && [ "$5" = docker ]; then
        [ "$6" = --docker-host ] && [ -S "\${7#unix://}" ] || exit 1
        for image do :; done
        case "$image" in sha256:*) ;; *) exit 1 ;; esac
        printf '{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":"%s"},"Results":[{"Target":"alpine","Type":"alpine","Vulnerabilities":[]}]}' "$image"
        exit 0
    fi
    [ "$4" = --image-src ] && [ "$5" = remote ] || exit 1
    [ "$6" = --platform ] && [ "$7" = linux/amd64 ] || exit 1
    for reference do :; done
    case "$reference" in registry.example.test/team/app@sha256:*) ;; *) exit 1 ;; esac
    printf '{"SchemaVersion":2,"ArtifactType":"container_image","ArtifactName":"%s","Metadata":{"RepoDigests":["%s"],"ImageConfig":{"os":"linux","architecture":"amd64"}},"Results":[{"Target":"alpine","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-FIXTURE-KUBE","PkgName":"fixture-web","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH"}]}]}' "$reference" "$reference"
elif [ "$3" = rootfs ]; then
    test -s rootfs/etc/os-release || exit 1
    if [ -s rootfs/var/lib/rpm/rpmdb.sqlite ]; then
        family=$(awk -F '"' '/^ID=/{print $2}' rootfs/etc/os-release)
        case "$family" in almalinux) family=alma ;; rhel) family=redhat ;; esac
        [ "$5" = "$family/9.9" ] || exit 1
        printf '{"SchemaVersion":2,"Results":[{"Target":"%s 9.9","Class":"os-pkgs","Type":"%s","Packages":[{"Name":"bash","Version":"5.1.8-9.el9"}],"Vulnerabilities":[]}]}' "$family" "$family"
        exit 0
    fi
    if [ -s rootfs/lib/apk/db/installed ]; then
        [ "$5" = alpine/3.22 ] || exit 1
        if [ -f "${emptyLinuxScan}" ]; then
            printf '%s' '{"SchemaVersion":2,"Results":[{"Target":"alpine 3.22","Class":"os-pkgs","Type":"alpine","Packages":[],"Vulnerabilities":[]}]}'
            exit 0
        fi
        printf '%s' '{"SchemaVersion":2,"Results":[{"Target":"alpine 3.22","Class":"os-pkgs","Type":"alpine","Packages":[{"Name":"busybox","Version":"1.37.0"}],"Vulnerabilities":[{"VulnerabilityID":"APK-FIXTURE-1","PkgName":"busybox","InstalledVersion":"1.37.0","FixedVersion":"1.37.0-r1","Severity":"HIGH","Title":"Fixture package advisory"}]}]}'
        exit 0
    fi
    test -s rootfs/var/lib/dpkg/status || exit 1
    printf '%s' '{"SchemaVersion":2,"Results":[{"Target":"debian 12","Class":"os-pkgs","Type":"debian","Packages":[{"Name":"bash","Version":"5.2"}],"Vulnerabilities":[]}]}'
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
        hideTrivy: () => rename(trivy, trivy + '.disabled'),
        showTrivy: () => rename(trivy + '.disabled', trivy),
        failVulnerabilityScans: () => writeFile(scanFailure, ''),
        restoreVulnerabilityScans: () => unlink(scanFailure),
        async stubLinuxSsh() {
            const os = Buffer.from('ID=debian\nVERSION_ID="12"\n').toString('base64');
            const packages = Buffer.from('Package: bash\nStatus: install ok installed\nVersion: 5.2\n').toString('base64');
            const alpineOs = Buffer.from('ID=alpine\nVERSION_ID=3.22\n').toString('base64');
            const alpinePackages = Buffer.from('P:busybox\nV:1.37.0\no:busybox\n\n').toString('base64');
            const rpmPackages = Buffer.from('SQLite format 3\0fixture').toString('base64');
            const digest = 'sha256:'  + 'b'.repeat(64);
            const container = JSON.stringify({
                id: 'a'.repeat(64), name: '/ssh-fixture-container', image: digest,
                reference: 'fixture.example.test/image:1', running: true,
            });
            const image = JSON.stringify({ digest, repo_digests: [], labels: {} });
            const unavailable = join(scratch, 'docker-probe-unavailable');
            const wrongHostKey = join(scratch, 'ssh-host-key-mismatch');
            const alpine = join(scratch, 'alpine-inventory');
            const rpm = join(scratch, 'rpm-distribution');
            const rpmPrerequisite = join(scratch, 'rpm-prerequisite');
            const rpmCandidatesMissing = join(scratch, 'rpm-candidates-missing');
            const rpmExpandedPlan = join(scratch, 'rpm-expanded-plan');
            const rpmApplied = join(scratch, 'rpm-applied');
            const rpmInstallHold = join(scratch, 'rpm-install-hold');
            const rpmVerifyUnavailable = join(scratch, 'rpm-verify-unavailable');
            const applied = join(scratch, 'package-apply-receipt');
            const machine = 'a'.repeat(64);
            const firstBoot = 'b'.repeat(64);
            const secondBoot = 'c'.repeat(64);
            const rebooted = join(scratch, 'rebooted');
            const service = join(scratch, 'systemd-state');
            const health = join(scratch, 'http-health-status');
            const stagedArchive = join(scratch, 'staged-archive-digest');
            const archiveActivationLog = join(scratch, 'archive-activation-calls');
            await writeFile(archiveActivationLog, '');
            const missingArchiveInventory = join(scratch, 'missing-archive-inventory');
            await writeFile(join(scratch, 'ssh'), `#!/bin/sh
set -eu
[ "$1" = '-F' ] && [ "$2" = '/dev/null' ]
case " $* " in
    *" -p 2222 "*" StrictHostKeyChecking=yes "*" -- fixture@vm.example.test "*) receipt="${applied}"; rpm_receipt="${rpmApplied}"; rpm_machine="${machine}" ;;
    *" -p 2222 "*" StrictHostKeyChecking=yes "*" -- fixture@peer.example.test "*) receipt="${applied}-peer"; rpm_receipt="${rpmApplied}-peer"; rpm_machine="${'e'.repeat(64)}" ;;
    *" -p 2222 "*" StrictHostKeyChecking=yes "*" -- fixture@second.example.test "*) receipt="${applied}-second"; rpm_receipt="${rpmApplied}-second"; rpm_machine="${'f'.repeat(64)}" ;;
    *) exit 1 ;;
esac
if [ -f "${wrongHostKey}" ] || { [ "$receipt" = "${applied}-peer" ] && [ -f "${wrongHostKey}-peer" ]; }; then
    printf '%s\n' 'Fixture private stderr marker: Host key verification failed.' >&2
    exit 255
fi
case "$*" in
    *"hold staging_directory"*) printf '%s\n' call >> "${archiveActivationLog}"; printf '%s\n' activated; exit ;;
    *"PATCHROCKET-ZIP"*)
        digest=$(cat "${stagedArchive}")
        status=200
        if [ -f "${health}" ]; then status=$(cat "${health}"); fi
        printf 'PATCHROCKET-ZIP\t1\n%s\n%s\n%s\t%s\n\n' "$digest" "$digest" "$status" "$digest"
        exit ;;
    *".patchrocket-staging"*) sha256sum | cut -d ' ' -f 1 | tee "${stagedArchive}"; exit ;;
esac
script=$(cat)
case "$script" in
    *"def plan(operation, name_arch"*)
        case " $* " in
            *" sudo -n -- /usr/bin/python3 -I - apply 'bash.x86_64' '0:5.1.8-9.el9' '0:5.1.8-10.el9' 'baseos' '$rpm_machine' '${'e'.repeat(64)}' "*)
                [ ! -e "$rpm_receipt" ]
                remaining=100
                while [ -f "${rpmInstallHold}" ] && [ "$remaining" -gt 0 ]; do
                    remaining=$((remaining - 1))
                    sleep 0.1
                done
                [ ! -f "${rpmInstallHold}" ]
                touch "$rpm_receipt"
                printf '%s\n' '{"status":"installed"}'
                exit ;;
            *" sudo -n -- /usr/bin/python3 -I - rollback-apply 'bash.x86_64' '0:5.1.8-10.el9' '0:5.1.8-9.el9' 'baseos' '$rpm_machine' '${'f'.repeat(64)}' "*)
                [ -f "$rpm_receipt" ]
                rm "$rpm_receipt"
                printf '%s\n' '{"status":"installed"}'
                exit ;;
            *" /usr/bin/python3 -I - rollback-plan 'bash.x86_64' '0:5.1.8-10.el9' '0:5.1.8-9.el9' 'baseos' '$rpm_machine' "*)
                [ -f "$rpm_receipt" ]
                printf '%s\n' '{"status":"resolved","artifact_sha256":"${'f'.repeat(64)}","install":[{"name":"bash.x86_64","version":"0:5.1.8-9.el9","repository":"baseos"}],"remove":[{"name":"bash.x86_64","version":"0:5.1.8-10.el9","repository":"@System"}],"install_count":1,"remove_count":1}'
                exit ;;
        esac
        case " $* " in *" /usr/bin/python3 -I - plan 'bash.x86_64' '0:5.1.8-9.el9' '0:5.1.8-10.el9' 'baseos' '$rpm_machine' "*) ;; *) exit 1 ;; esac
        extra=''
        count=1
        if [ -f "${rpmExpandedPlan}" ]; then
            extra=',{"name":"lab-helper.x86_64","version":"0:1-1.el9","repository":"baseos"}'
            count=2
        fi
        printf '{"status":"resolved","artifact_sha256":"${'e'.repeat(64)}","install":[{"name":"bash.x86_64","version":"0:5.1.8-10.el9","repository":"baseos"}%s],"remove":[{"name":"bash.x86_64","version":"0:5.1.8-9.el9","repository":"@System"}],"install_count":%s,"remove_count":1}\n' "$extra" "$count"
        ;;
    *'rpm -q --qf '*)
        if [ -f "${rpmVerifyUnavailable}" ] && [ "$rpm_receipt" = "${rpmApplied}-second" ]; then exit 1; fi
        version='0:5.1.8-9.el9'
        if [ -f "$rpm_receipt" ]; then version='0:5.1.8-10.el9'; fi
        printf 'bash.x86_64\t%s\n' "$version"
        ;;
    *"set -- 'plan' 'bash'"*)
        printf '%s\n' '${machine}	bash	amd64	5.2	5.3'
        ;;
    *"set -- 'apply' 'bash' '${machine}' 'amd64' '5.2' '5.3'"*)
        case " $* " in *" sudo -n -- /bin/sh -s ") ;; *) exit 1 ;; esac
        [ ! -f "$receipt" ]
        printf '%s' '5.3' > "$receipt"
        printf '%s' 'install_failed'
        exit 1
        ;;
    *"set -- 'rollback-plan' 'bash' '${machine}' 'amd64' '5.3' '5.2'"*)
        [ "$(cat "$receipt")" = '5.3' ]
        printf '%s\n' '${machine}	bash	amd64	5.3	5.2'
        ;;
    *"set -- 'rollback-apply' 'bash' '${machine}' 'amd64' '5.3' '5.2'"*)
        case " $* " in *" sudo -n -- /bin/sh -s ") ;; *) exit 1 ;; esac
        [ "$(cat "$receipt")" = '5.3' ]
        printf '%s' '5.2' > "$receipt"
        ;;
    *"set -- 'observe' 'bash' '${machine}' 'amd64' '5.3' '5.2'"*)
        [ "$(cat "$receipt")" = '5.2' ]
        printf '%s\n' '${machine}	bash	amd64	5.2	absent	${firstBoot}'
        ;;
    *"set -- 'observe' 'bash' '${machine}' 'amd64' '5.2' '5.3'"*)
        [ "$(cat "$receipt")" = '5.3' ]
        printf '%s\n' '${machine}	bash	amd64	5.3	present	${firstBoot}'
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
        if [ -f "${rpm}" ]; then
            distribution=$(cat "${rpm}")
            case "$distribution" in rocky) name='Rocky Linux' ;; almalinux) name='AlmaLinux' ;; rhel) name='Red Hat Enterprise Linux' ;; *) exit 1 ;; esac
            printf '%s\n' 'PATCHROCKET-HOST	1' 'hostname	ssh-fixture' 'kernel	5.14' 'manager	DNF'
            printf 'ID\t%s\nPRETTY_NAME\t%s\n' "$distribution" "$name"
            prerequisite=ready
            if [ -f "${rpmPrerequisite}" ]; then prerequisite=$(cat "${rpmPrerequisite}"); fi
            printf 'rpm_snapshot\t%s\n' "$prerequisite"
            printf '%s\n' 'VERSION_ID	9.9'
            installed='0:5.1.8-9.el9'
            if [ -f "$rpm_receipt" ]; then installed='0:5.1.8-10.el9'; fi
            printf 'package\tbash.x86_64\t%s\n' "$installed"
            printf 'machine_hash\t%s\n' "$rpm_machine"
            case "$script" in *'patchrocket_dnf_candidates=1'*)
                if [ -f "${rpmCandidatesMissing}" ]; then
                    printf 'dnf_candidates\tunavailable\n'
                else
                    printf 'dnf_candidate\tbash.x86_64\t0:5.1.8-10.el9\tbaseos\ndnf_candidates\tcomplete\n'
                fi
                ;; esac
            case "$script" in *"patchrocket_health_url='http://127.0.0.1:8080/health'"*)
                http_status=200
                if [ -f "${health}" ]; then http_status=$(cat "${health}"); fi
                printf 'health_status\t%s\n' "$http_status"
                ;; esac
            printf '%s\n' END
            case "$script" in *'PATCHROCKET_RPM_SNAPSHOT'*)
                printf 'ID="%s"\nVERSION_ID="9.9"\n' "$distribution" | base64 -w 0
                printf '\n%s\n' '${rpmPackages}'
                ;; esac
            exit 0
        fi
        if [ -f "${alpine}" ] || { [ -f "${alpine}-peer" ] && [ "$receipt" = "${applied}-peer" ]; }; then
            printf '%s\n' 'PATCHROCKET-HOST	1' 'hostname	ssh-fixture' 'kernel	6.6' 'manager	APK' 'ID	alpine' 'PRETTY_NAME	Alpine Linux' 'VERSION_ID	3.22' 'package	busybox	1.37.0' 'END'
            case "$script" in *'dpkg/status'*) printf '%s\n' '${alpineOs}' '${alpinePackages}' ;; esac
            exit 0
        fi
        printf '%s\n' 'PATCHROCKET-HOST	1' 'hostname	ssh-fixture' 'kernel	6.1' 'manager	APT' 'ID	debian' 'VERSION_ID	12' 'package	bash	5.2'
        boot='${firstBoot}'
        if [ -f "${rebooted}" ]; then boot='${secondBoot}'; fi
        case "$script" in *"patchrocket_service_unit='nginx.service'"*)
            service_state=active
            if [ -f "${service}" ]; then service_state=$(cat "${service}"); fi
            printf 'service_state\t%s\n' "$service_state"
            ;; esac
        case "$script" in *"patchrocket_health_url='http://127.0.0.1:8080/health'"*)
            http_status=200
            if [ -f "${health}" ]; then http_status=$(cat "${health}"); fi
            printf 'health_status\t%s\n' "$http_status"
            ;; esac
        case "$script" in *"patchrocket_release_archive='/srv/app/current.zip'"*)
            if [ ! -f "${missingArchiveInventory}" ]; then printf 'archive_sha256\t%s\n' '${'d'.repeat(64)}'; fi
            ;; esac
        printf 'machine_hash\t%s\nboot_hash\t%s\nEND\n' '${machine}' "$boot"
        case "$script" in *'dpkg/status'*) printf '%s\n' '${os}' '${packages}' ;; esac
        ;;
esac
`, { mode: 0o700 });
            return {
                disableDockerProbe: () => writeFile(unavailable, ''),
                rejectHostKey: () => writeFile(wrongHostKey, ''),
                acceptHostKey: () => unlink(wrongHostKey),
                rejectPeerHostKey: () => writeFile(wrongHostKey + '-peer', ''),
                acceptPeerHostKey: () => unlink(wrongHostKey + '-peer'),
                reportAlpine: () => writeFile(alpine, ''),
                reportAlpineForPeer: () => writeFile(alpine + '-peer', ''),
                holdRpmInstall: () => writeFile(rpmInstallHold, ''),
                releaseRpmInstall: () => unlink(rpmInstallHold),
                failThirdRpmVerification: () => writeFile(rpmVerifyUnavailable, ''),
                restoreThirdRpmVerification: () => unlink(rpmVerifyUnavailable),
                reportRpm: distribution => writeFile(rpm, distribution),
                omitRpmPython: () => writeFile(rpmPrerequisite, 'python'),
                restoreRpmPython: () => unlink(rpmPrerequisite),
                omitRpmCandidates: () => writeFile(rpmCandidatesMissing, ''),
                expandRpmPlan: () => writeFile(rpmExpandedPlan, ''),
                restoreRpmPlan: () => unlink(rpmExpandedPlan),
                reportReboot: () => writeFile(rebooted, ''),
                reportService: state => writeFile(service, state),
                reportHealth: status => writeFile(health, String(status)),
                archiveActivationCalls: async () => (await readFile(archiveActivationLog, 'utf8')).split('\n').filter(Boolean).length,
                reportArchiveDigest: digest => writeFile(stagedArchive, digest),
                omitArchiveInventory: () => writeFile(missingArchiveInventory, ''),
                restoreArchiveInventory: () => unlink(missingArchiveInventory),
                omitScannedPackages: () => writeFile(emptyLinuxScan, ''),
                restoreScannedPackages: () => unlink(emptyLinuxScan),
            };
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
    'sts get-caller-identity')
        if [ "$(cat "${clusterProbe}")" = 'wrong-account' ]; then account='000000000000'; else account='123456789012'; fi
        printf '{"Account":"%s"}' "$account" ;;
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
            const image = 'registry.example.test/team/app';
            const digest = 'sha256:' + 'b'.repeat(64);
            const pods = JSON.stringify({ items: [{
                kind: 'Pod', metadata: { name: 'fixture-web', uid: 'fixture-web-pod', namespace: 'default' },
                spec: { containers: [{ name: 'web', image: image + ':1' }] },
                status: { phase: 'Running', containerStatuses: [{
                    name: 'web', image: image + ':1', imageID: 'docker-pullable://' + image + '@' + digest,
                    ready: true, state: { running: {} },
                }] },
            }] });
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
    *" --namespace=default get pods "*) printf '%s' '${pods}' ;;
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
        async renameRepositoryFile(repository, from, to) {
            await exec('git', ['-C', repository, 'mv', '--', from, to]);
            await exec('git', ['-C', repository, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Rename fixture file']);
            return (await exec('git', ['-C', repository, 'rev-parse', 'HEAD'])).stdout.trim();
        },
        async createRepository(files = {}, directory = 'source') {
            const repository = join(scratch, directory);
            await mkdir(repository);
            await writeFile(join(repository, 'package.json'), '{"name":"native-fixture","version":"1.0.0"}\n');
            await writeFile(join(repository, 'package-lock.json'), '{"name":"native-fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"native-fixture","version":"1.0.0"}}}\n');
            for (const [file, contents] of Object.entries(files)) {
                const target = join(repository, file);
                await mkdir(dirname(target), { recursive: true });
                await writeFile(target, contents);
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
