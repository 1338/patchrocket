# PatchRocket

PatchRocket connects an affected container image to its source repository, proposes a dependency patch, and records the checks that ran against it. A running deployment earns its own verification state after the replacement image has been scanned and its digest has been observed.

PatchRocket provides a Preact dashboard and Rust server and worker, with SQLite or PostgreSQL storage. Docker and Trivy support the remediation workflows.

## Self-host on Linux

On a Linux host with Docker and the Compose plugin, download `patchrocket-compose.yaml` from the release's **Assets** into an installation directory. If no release has the attachment yet, follow [Build from a checkout](#build-from-a-checkout). [PatchRocket releases](https://github.com/1338/patchrocket/releases)

Run this command from the installation directory to start PatchRocket and print the setup details.

```sh
docker compose -f patchrocket-compose.yaml up -d && docker compose -f patchrocket-compose.yaml logs initialize
```

Compose starts the dashboard and worker and creates persistent SQLite storage and an encryption key. The quickstart needs no `.env` file.

1. Open the **Setup URL** from the initializer log. If Docker runs on another machine, [open the setup page through SSH](#open-the-dashboard-from-your-workstation).
2. Enter the **One-time administrator setup code** from the same log and create your administrator account. Keep the code private.
3. In **Settings → Getting started**, select **Try the sample** under **Explore a sample remediation**. The walkthrough opens finding `PP-DEMO-001` without connecting an external service. To set up real infrastructure, continue from **Getting started**.

The release manifest selects an image for x86-64 or ARM64 Linux. Older manifests may contain only an x86-64 image. Keep the installation directory when upgrading so Compose continues to use the same state volume.

If port `8080` is already in use, choose a free loopback port by prefixing the launch command with `PATCHROCKET_PORT=18080`. Use the same port for later launches and SSH forwarding.

### Recover the setup code

The code expires after 30 minutes. If it expires or you lose it before claiming the installation, run the following command and enter the replacement code at the original setup URL.

```sh
docker compose -f patchrocket-compose.yaml run --rm --no-deps initialize bootstrap
```

### Build from a checkout

```sh
docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml up --build --pull never -d
docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml logs initialize
```

If you lose the setup code before claiming the installation, copy the checkout recovery command from the setup page or run it from the checkout.

```sh
docker compose -f compose.quickstart.yaml -f compose.quickstart.build.yaml run --rm --no-deps initialize bootstrap
```

### Connect your infrastructure

The image includes Git, Trivy, OpenSSH, kubectl, Kustomize, Helm, and curl. The quickstart listens on loopback and keeps host and cluster access opt-in. See [the packaged PostgreSQL setup](#run-the-packaged-services-with-postgresql) for an installation that uses PostgreSQL.

| Target | Start in the dashboard | Access and tools |
| --- | --- | --- |
| Git repositories and GitOps | **Settings → Connections** | Use a checkout the worker can read or an HTTPS repository. Leave the managed credential blank for public inventory scans. Private repositories and pull request publication require credentials. Use the repository role and directory to scope discovery. [Compose checkout mount](#connect-a-local-git-checkout-to-the-compose-worker) · [GitOps settings](#gitops-and-infrastructure-repositories) |
| Standalone registries | **Settings → Registry images** | Trivy needs access to the exact registry host and selected platform digest. Configure a host-specific pull credential and private CA when required. Use **Pool for this scan** on a saved image to route one scan through enrolled workers that can reach the registry. Set **Registry scan pool** in the image editor to use a pool for saved-image and recurring scans. [Inventory guide](#inspect-authorized-assets) |
| Kubernetes | **Settings → Kubernetes clusters** | The worker needs a kubeconfig context or managed credential, kubectl, and read access to the selected namespaces. Configure registry access separately for image scanning. [Kubernetes settings](#configure-patchrocket-in-the-dashboard) |
| Standalone Docker | **Settings → Docker hosts** | Give the worker access to the intended daemon. The packaged worker includes the Docker CLI. [Worker setup](#connect-the-compose-worker-to-docker) · [Rollout](#docker-rollout) |
| Linux servers | **Settings → Linux hosts** | Import Ansible inventory or add a host. Managed SSH needs a key and pinned host identity. Package scanning covers APT, APK and supported RPM databases. Approved package updates use the documented APT and DNF paths. [Ansible import](#import-from-ansible) · [Package updates](#update-an-installed-vm-package) |
| ZIP releases | **Settings → Linux hosts** | SSH staging uses an authorized host and pinned SSH. Explicit FTPS also needs curl, a trusted TLS endpoint, and an inbox that SSH can verify. Configure a health check before activation. [Delivery guide](#inspect-authorized-assets) |

If Getting started reports no recent inventory worker heartbeat, open **Start or recover the worker** for the startup and log commands. The dashboard offers copyable commands for the Compose quickstart, the packaged PostgreSQL worker, and standalone worker startup. After starting the worker, select **Refresh checklist** to confirm that the dashboard sees it. In **Queue → Workers**, use the hostname and PID to distinguish worker processes, then expand **Worker tools on PATH** to see whether Git, Trivy, kubectl, SSH, and Docker were found. For a containerized worker, the PID is from inside the container. For additional standalone workers opening the same SQLite database, start each with its own persistent file, for example `patchrocket worker var/patchrocket.db --watch --identity-file var/worker-secondary-id`. Keep that file for restarts. The primary worker continues to use the identity beside the database. The dashboard lists the new installation after its heartbeat so you can select it on supported connections.

To run the sample against real local containers, follow [Run the demo](#run-the-demo).

For an existing Linux fleet, select **Import Ansible inventory** in **Getting started**. Upload static YAML or an `ansible-inventory --list` JSON export, review new connections, saved host matches, and duplicates in the upload, then confirm the import. If the saved host matches change, refresh the preview before confirming. Open the discovery checklist from the receipt. An import with a selected group opens that group. An import without a selected group opens the hosts it added or whose group memberships it changed. Select a host that needs an SSH credential. **Save and continue setup** returns to that host and queues inventory when its SSH configuration changes. Once inventory is ready, select **Scan installed packages**.

#### Connect a local Git checkout to the Compose worker

Mount an existing checkout read-only on the worker. Use an absolute host path that the packaged worker user, UID `10001`, can traverse and read. If a different user owns the checkout, add the exact container path to the worker's Git safe directories. Create these two files alongside the release manifest and replace `/srv/git/infrastructure` with your host path.

```yaml
# patchrocket-git-worker.yaml
services:
  worker:
    volumes:
      - /srv/git/infrastructure:/repos/infrastructure:ro
      - ./patchrocket-worker.gitconfig:/home/patchrocket/.gitconfig:ro
```

```ini
# patchrocket-worker.gitconfig
[safe]
    directory = /repos/infrastructure
```

Run `docker compose -f patchrocket-compose.yaml -f patchrocket-git-worker.yaml up -d worker`. For an installation built from source, keep both quickstart Compose files and add this override last. Add **Local checkout** in Settings with **Absolute checkout path** set to `/repos/infrastructure`. If only one installation has the mount, set **Discovery and scan worker** to that installation. When selecting a pool for an access check or inventory request, use one whose members all have the checkout at the same path. Run **Test repository access** to confirm the worker can read the committed revision.

#### Connect the Compose worker to Docker

The packaged worker includes the Docker CLI. For a local Linux Docker daemon, create `patchrocket-docker-worker.yaml` alongside the quickstart manifest. Replace `998` with the group ID reported by `stat -c '%g' /var/run/docker.sock`.

```yaml
services:
  worker:
    group_add: ["998"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
```

Run `docker compose -f patchrocket-compose.yaml -f patchrocket-docker-worker.yaml up -d worker`. For a checkout install, keep both quickstart Compose files and add the Docker override last. Then check **Queue → Workers** for Docker on the worker's PATH and verify the intended daemon from **Settings → Docker hosts**. The socket grants the worker the permissions of that Docker daemon.

### Open the dashboard from your workstation

On the remote Linux host, get the setup code from the initializer log for Compose or from the bootstrap command for standalone PostgreSQL. From your workstation, keep this SSH session open while you set up and use the dashboard:

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18080:127.0.0.1:8080 user@server
```

Replace `user@server` with your SSH login and open `http://127.0.0.1:18080/setup` in your workstation browser. Enter the setup code from the remote host. The first port in the forwarding rule is the workstation port. The last port is the dashboard port on the server. If you changed the server port at installation, use that port in the last position. This works with the default Compose configuration and needs no additional dashboard configuration.

### Back up and restore the SQLite quickstart

Back up the database and application encryption key together. The archive contains the key and should be stored with restricted access. Stop the dashboard and worker for the copy, then restart them. Use a new backup filename for each backup.

```sh
docker compose -f patchrocket-compose.yaml stop dashboard worker
(
  umask 077
  docker compose -f patchrocket-compose.yaml run --rm --no-deps -T --entrypoint sh initialize -ec '
    cd /app/var
    set -- patchrocket.db app-secret
    if [ -f patchrocket.db-wal ]; then set -- "$@" patchrocket.db-wal; fi
    exec tar -czf - "$@"
  ' > patchrocket-backup.tar.gz
)
docker compose -f patchrocket-compose.yaml up -d
```

For a restore drill, use a fresh Compose project and a free loopback port. Load the archive from your backup and start just the dashboard to review the restored installation. The restore command checks that the target volume has no database or application key.

```sh
docker compose -f patchrocket-compose.yaml -p patchrocket-restore run --rm --no-deps -T --entrypoint sh initialize -ec '
  cd /app/var
  test ! -e patchrocket.db
  test ! -e app-secret
  test ! -e patchrocket.db-wal
  exec tar -xzf -
' < patchrocket-backup.tar.gz
PATCHROCKET_PORT=18094 docker compose -f patchrocket-compose.yaml -p patchrocket-restore up -d --no-deps dashboard
```

Open `http://127.0.0.1:18094`, sign in with an existing administrator, and follow the [restore review and activation checklist](#review-and-activate-a-restored-installation). When ready to activate this restored project, run `PATCHROCKET_PORT=18094 docker compose -f patchrocket-compose.yaml -p patchrocket-restore up -d worker`. For checkout installs, use both quickstart Compose files in these commands.

For installations with multiple workers or separately launched PatchRocket processes, follow the [coordinated upgrade checklist](#upgrade-an-installation-with-worker-pools). It also covers installations that use worker pools or will enable them after the upgrade.

To replace the Compose services, back up the installation state, replace `patchrocket-compose.yaml` in the same project directory, and run `docker compose -f patchrocket-compose.yaml up -d`. Sign in with an existing administrator and use **Settings → Secrets managers → Check a managed credential** to confirm that the upgraded instance can still resolve a saved reference.

The Compose worker identity is stored in the project's state volume. Recreating the worker with that volume preserves its saved assignments. Restoring only the database and application key creates a new worker identity. Review the saved assignments and pool membership before activating the restored installation.

When the most recent earlier release with a quickstart bundle uses a different amd64 image, the release workflow runs SQLite Compose and standalone PostgreSQL upgrade checks. It checks that both services switch images and that the application key, existing administrator, and configured monitoring access survive.

### Run the packaged services with PostgreSQL

Use the packaged image with an existing PostgreSQL database when you want the dashboard and worker to share that store. On Linux, create a protected DSN file containing the PostgreSQL connection URI. Use the database address as seen from the Docker host. The following commands keep the dashboard on the host's loopback interface and store the DSN and application key in a named volume.

Run these from the directory containing the downloaded release Compose manifest, with your protected DSN file available as `postgres.dsn`.

```sh
image=$(docker compose -f patchrocket-compose.yaml config --images | sort -u)
docker pull "$image"
docker volume create patchrocket-postgres-state

docker run --rm -i \
  -v patchrocket-postgres-state:/app/var --entrypoint sh "$image" -ec '
    umask 077
    test ! -e /app/var/postgres.dsn
    cat > /app/var/postgres.dsn
  ' < postgres.dsn

docker run --rm --network host -v patchrocket-postgres-state:/app/var \
  "$image" bootstrap --postgres /app/var/postgres.dsn

docker run -d --name patchrocket-dashboard --network host --restart unless-stopped \
  -v patchrocket-postgres-state:/app/var \
  "$image" serve --postgres /app/var/postgres.dsn 127.0.0.1:8080

docker run -d --name patchrocket-worker --network host --restart unless-stopped \
  -v patchrocket-postgres-state:/app/var \
  "$image" worker --postgres /app/var/postgres.dsn --watch
```

Open `http://127.0.0.1:8080/setup` and use the one-time code printed by the bootstrap command. For a remote Linux host, [forward the dashboard port over SSH](#open-the-dashboard-from-your-workstation). Use the same bootstrap command to recover an expired setup code before the initial claim. See [PostgreSQL backup and restore](#back-up-and-restore-postgresql) for the application key and database backup.

#### Run the PostgreSQL worker on a separate host

For a split installation with one worker, skip the dashboard-host worker command above. If you already started that worker, stop it with `docker stop patchrocket-worker`. For several workers, give each its own state volume and provision the same application key in each volume. Keep that volume across worker upgrades so saved assignments still refer to the same installation. Work without an explicit assignment uses the shared queue. Give every worker that can claim shared work the access and tools those jobs require.

After bootstrapping the dashboard, export the application key on the dashboard host. Use the same `image` value from the PostgreSQL setup commands above.

```sh
(
  umask 077
  docker run --rm -v patchrocket-postgres-state:/app/var \
    --entrypoint cat "$image" /app/var/app-secret > patchrocket-worker.key
)
```

Transfer the key to the worker host through a protected channel. On the worker host, put the DSN in a protected `postgres.dsn` file and use the database address reachable from that host. For connections outside loopback, use `sslmode=require` and a hostname covered by the database certificate. With the release Compose manifest, DSN, and copied key in the current directory, run the following. The image's service user writes both files into a new volume. If PostgreSQL uses a private CA, follow the trust bundle steps below before starting the worker.

```sh
image=$(docker compose -f patchrocket-compose.yaml config --images | sort -u)
docker pull "$image"
docker volume create patchrocket-postgres-worker-state
docker run --rm -i -v patchrocket-postgres-worker-state:/app/var \
  --entrypoint sh "$image" -ec '
    umask 077
    test ! -e /app/var/postgres.dsn
    cat > /app/var/postgres.dsn
  ' < postgres.dsn
docker run --rm -i -v patchrocket-postgres-worker-state:/app/var \
  --entrypoint sh "$image" -ec '
    umask 077
    test ! -e /app/var/app-secret
    cat > /app/var/app-secret
  ' < patchrocket-worker.key
docker run -d --name patchrocket-worker --network host --restart unless-stopped \
  -v patchrocket-postgres-worker-state:/app/var \
  "$image" worker --postgres /app/var/postgres.dsn --watch
```

If PostgreSQL uses a private CA, build a trust bundle before running the final command. Save the database CA certificate chain as `postgres-ca.pem` on the worker host. Keep the bundle in this location across container restarts and upgrades.

```sh
docker run --rm --entrypoint cat "$image" /etc/ssl/certs/ca-certificates.crt \
  > patchrocket-postgres-ca-bundle.pem
printf '\n' >> patchrocket-postgres-ca-bundle.pem
cat postgres-ca.pem >> patchrocket-postgres-ca-bundle.pem
chmod 644 patchrocket-postgres-ca-bundle.pem
```

In the final `docker run` command, add this argument before `"$image"`.

```sh
--mount "type=bind,src=$(pwd)/patchrocket-postgres-ca-bundle.pem,dst=/etc/ssl/certs/ca-certificates.crt,readonly"
```

Confirm the worker heartbeat in **Settings → Getting started → Installation checks**, then inspect the worker's hostname, installation, and tools in **Queue → Workers**. Remove the temporary export files after provisioning and retain the application key with your restricted database backup.

For a connection that only one worker can reach, select that installation in the connection's worker field in Settings. Save the assignment before starting work. Start with a read-only discovery or access check and follow the job to its worker in Queue. The Workers panel shows recent heartbeats and the assigned work backlog for the selected installation. A heartbeat confirms that the worker reached PatchRocket's database. A successful discovery confirms that it could reach the saved target with the configured access. For actions using several connections, check each connection's assignment and confirm that the selected worker can reach the resources the action needs.

When several installations can perform the same operation, create a pool in **Settings → Worker pools** and enroll those installations. In the relevant connection editor, select its pool for the operation you want to route. Inventory, image scanning, and rollout verification can have different pools. Check the named pool in Queue before taking a worker offline. If no eligible member is online, the routed job waits for a member to return.

For Docker, set **Docker inventory worker** under **Settings → Docker hosts**. Select that discovered host when staging or verifying from the remediation page. The saved assignment covers these queued actions. For rollback, choose a saved Docker host whose context and daemon match the recorded rollout. PatchRocket queues the rollback on that host's assigned worker and checks the recorded socket and daemon before starting. **Dashboard Docker context** remains available on installations where the dashboard can reach the original socket. For a scheduled Docker swap, select the assigned **Docker host** under **Settings → Policy and rollout → Docker rollout schedules**. The assigned worker checks the container pair and records its immutable IDs before the schedule can run. At the scheduled time, that worker checks the saved daemon, maintenance window, and any canary requirement before the swap.

#### Upgrade an installation with worker pools

Use these steps when upgrading a split or multi-worker installation, including ones that assign work directly to a worker installation. A newer dashboard can queue Docker staging and verification requests that an older worker cannot claim.

Check placement for each step before scheduling work on a split installation. For example, a registry scan pool selects the workers that scan the image. A Kubernetes rollout verification pool selects the workers that inspect the running workload. For Docker staging, verification, rollback, and scheduled swaps, choose the saved Docker host and check its worker assignment. Selecting **Dashboard Docker context** requires the dashboard to reach the daemon itself. Leave these operations paused until you have checked access from the process that will run them.

An administrator can open the remediation's **Docker deployment** panel and select **Cancel queued request** for a staging or verification job that no worker has claimed. Use **View cancellation in Audit** to find that job and the administrator who canceled it. Submit a fresh request after selecting the intended Docker host.

1. Pause separately scheduled PatchRocket commands, including cron jobs, systemd timers, and Kubernetes CronJobs. Let any active runs finish and check that they have exited. Stop the dashboard and all workers. For the release Compose project, run `docker compose -f patchrocket-compose.yaml stop dashboard worker` from the existing project directory and confirm the services are stopped with `docker compose -f patchrocket-compose.yaml ps --all`. For split deployments, check the services on each host. Include standalone CLI jobs and MCP servers with access to the database.
2. Back up the database and application key. Upgrade the dashboard and workers to the same version. Reuse each worker's state volume or identity file so its existing pool membership and assignments still apply.
3. Start the dashboard and workers. Keep **Getting started → Installation checks** open as workers come online. It refreshes automatically and flags recent workers that report a different build or incomplete build information. Follow **Review inventory worker builds** when a warning appears. In **Queue → Workers**, confirm that each expected installation has a recent heartbeat and reports the intended PatchRocket version. Release builds also report their source revision. If you use worker pools, open **Settings → Worker pools** and confirm that each pool has the workers you expect.
4. Run a read-only discovery or access check for each newly routed connection and confirm in Queue that the expected worker ran it. Resume any separately scheduled commands using the updated version.

### Back up and restore PostgreSQL

For a PostgreSQL backup, save the database dump and the installation's `var/app-secret` together in restricted storage. If you use `APP_SECRET`, preserve that value with the dump. For a restore drill, restore the dump into an empty database, place the application key in the new installation, and point its protected DSN file at the restored database. Start the dashboard on its own and follow the checklist below.

#### Review and activate a restored installation

1. Sign in with an existing administrator and open **Settings → Getting started → Installation checks**. Keep the restored worker stopped during review. A recent heartbeat can remain in the restored database until it expires.
2. Review **Queue** for saved jobs and **Settings** for connections and schedules that can run when a worker starts. In **Queue → Workers**, expand **Installations with pending assigned work** when it appears. Open an installation from that list or filter by its exact ID. Use **Copy worker installation link** to share the selected backlog during handoff. Work remains assigned to its recorded installation until that worker returns or the relevant workflow lets you cancel and requeue it. For queued pool work, open the linked pool from the Queue entry and review its eligible workers in **Settings → Worker pools**. The restored database retains the pool and its previous members. A new installation must report a heartbeat before you can enroll it. Use **Settings → Secrets managers → Check a managed credential** to confirm that the restored application key can unlock a saved reference. For a restore drill, stop here unless you intend to run the saved workloads against their configured systems.
3. When you are ready to activate the restored installation, start its worker. Refresh **Installation checks**, then open **Inspect worker heartbeats in Queue** and confirm the worker for the restored installation is reporting. Review the outcomes of the saved jobs as the worker processes them.

## Rust port

The Rust server runs the Preact dashboard on SQLite or PostgreSQL. It supports local and external sign-in, managed secrets, inventory and finding views, Composer, npm and Go module remediation, static GitOps image-pin preparation, Queue reads, local and managed HTTPS Git discovery and scanning, scoped Kubernetes workload discovery, scheduled image scans and verification, remote registry scans, local Docker staging and rollout, and MCP with optional write access. The Rust worker processes the native queue.

To try the native dashboard with a fresh SQLite database:

```sh
npm ci
npm run build
cargo build --release --locked
target/release/patchrocket bootstrap
target/release/patchrocket serve
```

The root `Dockerfile` builds the Rust server and the Preact assets into one image. On Linux, use host networking for the dashboard's loopback listener and a named volume for the database and application secret:

```sh
docker build -t patchrocket-rust .
docker volume create patchrocket-state
docker run --rm -v patchrocket-state:/app/var patchrocket-rust bootstrap
docker run --rm --network host -v patchrocket-state:/app/var patchrocket-rust
```

Use the same volume for a worker running `worker var/patchrocket.db --watch`. Add the tools and mounts required by your enabled integrations to the worker image or run the worker binary on a host that already has them.

Open `http://127.0.0.1:8080`, enter the one-time setup code, and create an administrator. Add a local checkout or a managed HTTPS repository in **Settings → Connections**. Run `target/release/patchrocket worker` to process one queued job, or `target/release/patchrocket worker var/patchrocket.db --watch` to keep the worker running. Once discovery records an asset, **Scan now** scans its committed Composer, npm, or Go lockfiles. Install Trivy on the worker path and set its timeout under **Settings → Connections**. A positive scan interval enables native recurring scans while the worker is running. Use **Settings → Registry images** to configure pinned images, their Linux platforms, optional managed credentials, and scan intervals. The native MCP entry point is `target/release/patchrocket mcp`. All commands default to `var/patchrocket.db` and accept an explicit database path. The default `serve` command serves asset files from `public`.

Use **Settings → Connections → Test repository access** to check a local checkout or HTTPS repository and its committed subdirectory before saving. The check runs on the Rust worker and appears under **Queue → Connection checks**.

For dependency remediation, configure the local worker image and resolver network under **Settings → Connections**. Open a finding from a scanned repository root or a standalone npm project in a configured subdirectory and select **Prepare patch**. The worker resolves the update in Docker, runs repository tests without network access, and rescans the candidate. When a policy requires independent verification, queue it from the remediation page. The worker reconstructs the exact recorded patch in a fresh checkout before running a separate set of checks.

For Composer compatibility repair, choose Ollama or OpenAI under **Settings → Compatibility repair** and select the editable PHP files below `src/` in the local repository connection. Saving the connection queues rediscovery. Use **Discover models** to list models and **Check reasoning options** to inspect the selected model. OpenAI requires permission to send selected files and either a managed OpenAI credential or a saved API key for repair. After a successful dependency rescan, a failing PHPUnit or PHPStan check can trigger a proposal. The worker applies accepted replacements inside the isolated checkout and repeats verification before the patch enters approval.

Configure OIDC, GitHub, Facebook, Google, and Microsoft Entra under **Settings → Access control**. Bootstrap creates `var/app-secret` in the installation’s working directory for encrypted local provider credentials, including when SQLite uses a custom database path. Run bootstrap, the server, and the worker from the same directory, or supply the same `APP_SECRET` to all three. Keep the existing key when moving an installation. Native sign-in supports existing local account links and configured subject or claim mappings. Use **Settings → Secrets managers** to configure providers, create Vault KV credentials, or import Ansible Vault bundles. Identity providers and Kubernetes connections can use managed references.

On SQLite or PostgreSQL, open **Profile** from the account menu to change a managed account password, link or remove a configured identity provider, or sign out of all sessions. Linking, unlinking, and revoking sessions require recent password confirmation. Password changes replace the current session and invalidate other sessions for that account.

Administrators can use **Settings → Users** to search and filter local accounts, create accounts, change roles and access, reset passwords, and revoke sessions. Changing a role, password, or access invalidates the account's existing sessions. The bootstrap administrator retains enabled administrative access.

To give a governance reviewer audit access, edit a Viewer under **Settings → Users** and enable **View and export operational audit**. Choose **Installation-wide** for scan, approval, package change, rollout, and ZIP release summaries, or **Selected repositories** for approvals and direct scans attributed to up to 25 repositories. The user can open **Audit history** from Workspace and export the same scoped summaries as CSV. The account keeps its usual Viewer access to inventory, findings, and remediation pages. Detailed diagnostics, access configuration events, and administrative actions stay in the administrator's audit view. Changing audit access invalidates the account's existing sessions.

With selected-repository access, paste a repository asset ID into **Target** to view and export its approvals and direct scans together.

Reviewers can paste a recorded image or ZIP SHA-256 digest, build revision, or infrastructure revision into the **Target** filter in Audit history. The filtered CSV uses the same lookup. Kubernetes checks identify the expected digest and how many replicas were ready at that digest. ZIP observations report the runtime checksum separately from the release checksum when both are available.

For APT and DNF changes, the read-only report includes the package and recorded previous, approved, and independently observed versions. Use the APT attempt ID or DNF approval ID in **Target** to find related events and export their evidence.

Select **Pull request publication and merge** to follow a patch through publication and provider confirmation. Use the remediation ID, patch checksum, or recorded Git revision in **Target**. A merge commit appears only after provider confirmation.

Select **Argo CD sync observations** to look up a recorded Git revision. From a sync event, **Find verified releases** limits the search to that revision and Application. The filtered CSV reflects the same scope. A sync observation and PatchRocket runtime verification appear as separate events.

For SSH and explicit FTPS ZIP releases, **View ZIP release history** opens the events for one staging receipt, including authorization, activation, rollback and runtime verification. Use a staging, authorization, or activation receipt in **Target** to export related events.

Select **Infrastructure plans and runtime evidence** to trace a reviewed plan through apply and Docker observation. Use a review, authorization, or apply receipt in **Target** to open or export the related events. The apply outcome reflects what the pipeline reported. Runtime verification records a separate observation of the running artifact or its removal.

An approval records the patch SHA-256 and repository policy revision when available. **View independent verification** opens proof records for that attempt and checksum. Older approvals without a recorded checksum open the attempt history. The CSV follows the same filters.

The remediation page can publish an intact, verified patch through a managed GitHub or Bitbucket repository connection. Configure the repository URL ending in `.git` and its managed credential under **Settings → Connections**. When storing a credential inline, the editor can fill the token username for the exact GitHub.com or Bitbucket Cloud host. Bitbucket publication expects a repository access token with username `x-token-auth`. **Test repository access** shows the commit the worker could read. For a repository reachable from several workers, enroll them in **Settings → Worker pools** and choose the pool under **Pool for saved repository access check**. The check uses the saved repository settings and waits for an enrolled worker. Queue names the pool, shows when it has no eligible worker online, and links to the worker that ran the check. Select **Scheduled scans worker pool** alongside the repository scan interval to route recurring scans and scans without a one-time override to that pool. Publishing and merging require provider write permissions. Use **Verified pull request** to publish to the recorded source commit. PatchRocket records publication only when the provider confirms the verified base commit and the published head. Bitbucket and infrastructure changes require the traced repository and branch in the verification record. After approval, use the same panel to request a merge or check its status. PatchRocket records the provider-confirmed commit and continues to require runtime evidence for deployment verification.

The native MCP server can also read a live PostgreSQL installation. Put the PostgreSQL DSN in a protected file and run `target/release/patchrocket mcp --postgres /path/to/protected-dsn-file`. The process uses read-only transactions and can connect with a role that has SELECT access to the PatchRocket tables.

To deploy the PostgreSQL dashboard and worker as containers on Linux, provision a PostgreSQL database and write its DSN to a file readable by container UID 10001. Both containers use host networking, and the dashboard listens on loopback. Export the absolute file path as `PATCHROCKET_DSN_FILE`.

```sh
docker compose build dashboard
docker compose run --rm dashboard bootstrap --postgres /run/patchrocket/postgres-dsn
docker compose up -d
```

Open `http://127.0.0.1:8080` and enter the setup code. Set `PATCHROCKET_PORT` at installation if port 8080 is already in use. Both services run the same Rust image and share the application secret on the state volume. Keep that volume across upgrades. Add the executables and mounts required by the integrations you enable. For example, local repository connections need the checkout mounted in the worker and Trivy available on its PATH for scanning.

For an existing PostgreSQL installation, stop the Symfony dashboard and workers before cutover. Keep the existing application secret available to both Rust services and run the migration with a database role that owns the PatchRocket tables.

```sh
docker compose build dashboard
docker compose run --rm dashboard migrate --postgres /run/patchrocket/postgres-dsn
docker compose up -d
```

The migration can be rerun and keeps accounts, inventory, schedules, and remediation history in the same database. The Rust worker takes over existing image and repository scan schedules using their saved intervals. Sign in with an existing account to open a Rust dashboard session. Previously queued Symfony Messenger work is excluded from Rust processing. Requeue work you still need from the dashboard.

Existing PostgreSQL installations should run the same migration when upgrading to a build with approval-policy and Ansible import history. Administrators can review recent repository policy revisions under **Settings → Policy and rollout**. Approval events in a remediation timeline show the recorded actor to operators and administrators.

Run `target/release/patchrocket bootstrap --postgres /path/to/protected-dsn-file` to install the native schema and issue a one-time PostgreSQL setup code. Start the server with `target/release/patchrocket serve --postgres /path/to/protected-dsn-file`, then use the Preact setup page. PostgreSQL serves local setup, local and external sign-in, sign-out, the overview, inventory and vulnerability pages, and remediation lists and details. Configure OpenID Connect, Microsoft Entra ID, Google, GitHub, and Facebook providers under **Settings → Access**. Register the displayed callback URL with the provider and use an encrypted client secret or a managed credential. It supports SBOM and patch downloads and records administrator approvals against the configured policy. Configure local checkouts and managed HTTPS Git repositories under **Settings → Connections**. Configure credential providers under **Settings → Secrets managers**. Run `target/release/patchrocket worker --postgres /path/to/protected-dsn-file --watch`. The PostgreSQL worker discovers repositories and scans their committed dependency files on demand or on a saved interval. The worker host needs Git, Trivy, and access to the configured repository and credential provider. Run the server and worker with the same application secret, either through the installation’s shared `var/app-secret` or through `APP_SECRET`. For supported npm and Composer findings from scanned local repositories, the finding page can queue patch preparation. Set the Docker sandbox image and resolver network under **Settings → Connections**. If the approval policy requires independent verification, an administrator can queue a separate reconstruction, build, test, and scan from the remediation page. For traced Kubernetes Deployments, the finding page can queue a patch to the committed image pin. Enter a different digest from the same upstream repository. The Rust worker verifies the registry manifest and selected Linux platform and checks the advisory with Trivy. It can reuse a matching recorded assessment for preparation. Independent verification reconstructs the exact manifest patch and performs a fresh registry scan. The worker needs Docker Buildx and Trivy, and can use the pull credential configured for that registry host. Configure the context, namespace scope, and kubeconfig source under **Settings → Kubernetes clusters**. Use **Discover** on a saved connection to queue Kubernetes inventory collection on the PostgreSQL worker. The worker needs kubectl and read access to workloads, ReplicaSets, and pods in the selected namespaces. All-namespace discovery also requires permission to list namespaces. After approval and delivery, use **Verify rollout** on the remediation page. Select a **Kubernetes rollout verification pool** on the saved connection to let any eligible member run the check. If no pool is selected, the **Discovery and scan worker** assignment also applies to the check. If both are unset, the dashboard host needs kubectl and access to the configured Kubernetes API. Queue shows the pool and whether an eligible worker is online. PatchRocket records deployment only after observing the expected digest in all requested ready replicas.

Use **Settings → Docker hosts** on SQLite or PostgreSQL to discover standalone Docker containers and their image digests. Select a **Docker inventory worker** when only one installation can reach the context. Discovery and discovery retries wait for that worker. The host row links to its heartbeat, and Audit keeps assignment changes. The worker needs the Docker CLI and access to the named context. Leave the context blank to use the worker’s current context. If that resolves to `default` while the worker has a `DOCKER_HOST` override, discovery requires an explicit context name to identify the intended daemon. Enter an optional label filter and source repository, then choose **Save and discover**. The saved host links to its discovery job in Queue. Discovery reports an unreadable context separately from a daemon that the worker cannot list containers on. Use **Settings → Asset scan schedules** to scan the discovered images. Local image scans use the recorded Docker context when it has a Unix socket on the worker.

Discovery reads the daemon ID from `docker info` and uses it with the context name to identify the host and containers. Different daemons can use the same context name. When an image observation includes a daemon ID, local image scans retain that ID and context at dispatch and check them before invoking Trivy. Manual and scheduled local image scans use the saved worker for the matching daemon ID and context. Conflicting assignments hold the scan before Docker or Trivy runs. Audit and its CSV export record the expected target and assigned worker. If a later observation changes that target, queue a fresh scan. After upgrading from context-only discovery, the first refresh creates daemon-scoped host and container records. Historical inventory remains available under its original asset IDs.

Use **Settings → Registry cleanup** to manage Harbor and OCI Distribution cleanup credential references and review existing cleanup requests on SQLite or PostgreSQL. Administrators can open an image finding to request cleanup for its exact digest. Rust blocks requests for digests observed in running containers and records requests and cancellations in the audit history. Approve the request by confirming the digest and reviewing rollback, GitOps, other consumers, and registry references. The Rust worker resolves the manifest over HTTPS, checks saved Kubernetes scopes for live and retained references, and records verification only after the registry reports the digest absent. Each Kubernetes connection needs read access to Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, and CronJobs in its configured scope.

On a failed remediation, use **Retry preparation** in the execution timeline to create a linked attempt when the recorded source and evidence still match. The worker runs the preparation checks again before the new patch can be approved.

Select **Infrastructure declarations** as the repository role in **Settings → Connections**. Enter the Kubernetes context to link declarations to inventory and the canonical Git URL to resolve Argo CD paths in a local checkout. Use **Scan now**, a connection interval, or an asset scan schedule. Rust reads committed Kubernetes, Argo CD, Kustomize, Helm and Terraform configuration files without applying them. To use declarations for build tracing on SQLite or PostgreSQL, select **Use committed Argo CD declarations** on the Kubernetes connection. The worker matches a unique in-cluster Helm release to the observed workload and still requires the running image and committed build definition.

To discover Docker build sources, enable **Docker build tracing** for the Kubernetes connection and enter the Argo CD Application namespace. The worker needs permission to list Applications in that namespace. Register the application Git source under **Settings → Connections**. For in-cluster workloads reported by Argo CD, Rust matches running image tags that name full commits to a unique committed Jenkinsfile and Dockerfile in the registered source. It attaches that trace to the observed image and scans registered for the exact registry digest. Refresh cluster discovery to reconcile changed or removed evidence.

For a Trivy OS package finding on a Docker image with one recorded build source, open the finding and select **Prepare a Docker base patch**. Choose the branch at the traced commit, the current static `FROM` image, its digest-pinned replacement and the repository-relative build context. The Rust worker uses the registered local checkout or the repository credential saved under **Settings → Connections**. It needs Git, tar, Trivy and the local Docker context with access to the build images. The build runs with container networking disabled. PatchRocket saves a patch and retains the exact candidate image on the worker when the scan clears the selected advisories. A repository policy can require an independent reconstruction and rescan before approval.

For traced Alpine nginx findings, the Docker base patch form also offers **Replace the nginx binary and modules overlay**. It accepts a digest-pinned Docker Hub nginx unprivileged Alpine image. When the module copies generated frontend assets, Rust builds the npm workspace with the worker image and resolver network configured under **Settings → Connections**. It verifies the rebuilt Docker image by running nginx configuration and installed package checks with networking disabled, then scans the exact image before approval.

For local Docker delivery with PostgreSQL, stage an approved rebuilt image from the remediation page. Choose a saved **Docker host** to queue staging on its assigned worker. That worker needs Docker and Trivy, access to the saved daemon, and the rebuilt image present on that daemon. PatchRocket checks the patch fingerprint and strategy-specific image provenance, runs Trivy, and saves the SBOM before moving the remediation to monitoring. **Verify running container** preselects the staging host when it still matches the saved daemon. Enter the container name or ID to verify the expected image digest and confirm the container is running with no failing health check. For a single-host installation, **Dashboard Docker context** runs these actions using the dashboard's Docker access and uses its Trivy installation for staging. Schedule controlled swaps with an optional runtime-verified canary under **Settings → Policy and rollout**. The PostgreSQL worker runs due schedules using the saved Docker context and immutable container pair. Once the scheduled rollout records the replacement running healthy, administrators can use **Roll back deployment** on the remediation page to restore the previous healthy container.

PostgreSQL release details project verified status only when the stored pull request, build, image scan, Argo CD sync, and replica evidence agree. Configure tracker inputs under **Settings → Release polling**. Enable scheduled checks there or use **Check on next poll** on the remediation page. The PostgreSQL worker checks Bitbucket and Jenkins, verifies the registry artifact and committed infrastructure pin, and records the Argo CD and Kubernetes observations. Use managed credentials scoped to the corresponding repository, job, registry, and cluster. The polling worker needs Git, Docker Buildx, Trivy, and kubectl.

Release details link administrators to the Settings form for the affected registry, infrastructure repository, or Kubernetes connection. Registry host credentials can be managed on SQLite and PostgreSQL. Manage shared Jenkins server credentials under **Settings → Delivery discovery → Jenkins credentials**. Release polling links to the same editor. Use **Test reference** to check that the secrets manager returns a bundle scoped to the entered Jenkins base URL. Release polling checks job access. Both release editors can test an individual override against the job URL in the draft. The bundle can be scoped to that job or an enclosing Jenkins server. With a writable Vault KV manager configured, administrators can create a job-scoped bundle in either release editor. Save the release settings to use the new reference for polling.

Operators can create or edit **Tracking settings** from an approved Bitbucket image remediation on SQLite or PostgreSQL. A stale form asks the operator to reload the saved settings while retaining the draft. Editing a paused tracker keeps it paused. Administrators can manage trackers across remediations under **Settings → Release polling**.

A new tracker can suggest inputs from verified releases for the same source and image repository, or from a uniquely identified running Deployment and its committed Argo CD declaration. PatchRocket leaves ambiguous workload choices blank. Review the suggestions before saving to start tracking.

For PostgreSQL pull-request delivery, configure a managed GitHub or Bitbucket HTTPS repository under **Settings → Connections**. Use **Verified pull request** on the remediation page to publish an intact patch against its recorded source commit. Bitbucket and infrastructure publications require the traced source repository and branch. PatchRocket applies the repository approval policy before requesting a merge and records the provider-confirmed result.

Configure immutable registry image references and their Linux platforms under **Settings → Registry images**. Use **Registry scan worker** to route a saved image’s manual and scheduled scans to an installation with registry access and Trivy. Asset-page scans, asset schedules, and image scans generated by Kubernetes discovery use the same worker and per-image credential when the reference and platform match. Conflicting assignments or credentials for the same reference and platform hold the scan until you review the saved entries. Getting started shows when that installation is unavailable. Set a per-image managed credential or a default credential for the exact TLS registry host. The PostgreSQL worker runs immediate and recurring Trivy scans and records findings, SBOMs, and any configured source association.

Use **Settings → Asset scan schedules** to schedule scans for existing inventory images and repositories. The PostgreSQL worker records results against the selected asset. Administrators can retry failed scans after updating the source or scanner settings. Use **Settings → Connections** to add source, build, and deployment links between eligible inventory assets and repositories.

To move an existing PostgreSQL installation to native SQLite, stop source writers during cutover and pipe a standard PostgreSQL DSN to the importer through stdin. Use a protected DSN file and omit Doctrine-only URL parameters. The importer skips identical rows on reruns and rolls back copied records on a conflict. It excludes legacy Messenger data.

```sh
target/release/patchrocket import-postgres var/patchrocket.db < /path/to/protected-dsn-file
```

To schedule Docker rollouts with an optional verified canary, use **Settings → Policy and rollout**. The Rust worker runs due rollouts on the Docker context recorded in the schedule. For a local Docker deployment, use your configured build process to produce the replacement image after approval. Use the **Docker deployment** section on the remediation page to stage the rebuilt image and verify a running container. The dashboard host needs Docker context access and Trivy for these actions. Use the rollout schedule to let PatchRocket start a prepared replacement and stop its predecessor. Active rollout requires matching PatchRocket service labels, the staged image digest, and Docker health checks for both containers. After a recorded rollout, administrators can restore the previous healthy container from the same **Docker deployment** section.

In **Docker rollout schedules**, choose a saved maintenance schedule to restrict when a replacement can start. PatchRocket saves the schedule revision with the rollout, waits for the next weekly window when necessary, and lets an already started replacement finish. An outstanding canary still needs runtime verification, and the rollout expires if its last window closes before it starts.

```sh
target/release/patchrocket stage-deployment CHANGE_ID IMAGE
target/release/patchrocket observe-deployment CHANGE_ID RUNNING_CONTAINER
target/release/patchrocket rollout CHANGE_ID PREVIOUS_CONTAINER REPLACEMENT_CONTAINER
target/release/patchrocket rollback CHANGE_ID
target/release/patchrocket run-rollouts
```

Configure Kubernetes contexts and namespace scope under **Settings → Kubernetes clusters**. A connection can use the worker kubeconfig, a managed inline kubeconfig, or a managed EKS credential bundle. For EKS, enter a context name manually and make the AWS CLI available wherever PatchRocket runs the Kubernetes operation. For approved static GitOps image pins, open the remediation and select **Verify rollout** after your delivery system applies the change. Rust checks the recorded workload and all its requested ready replicas against the expected digest. The GitOps patch form accepts a new pinned digest and suggests replacements with matching recorded upstream scan evidence. Recorded release evidence is shown as verified only when the delivery and runtime checks agree. Configure Bitbucket and Jenkins references for an approved published image change under **Settings → Release polling**. Enable scheduled checks when saving a tracker in Preact Settings to have the Rust worker poll it. Checks match the exact merge and build commits. Set a managed registry pull credential in **Settings → Release polling** and install Docker Buildx and Trivy on the polling worker. Rust resolves the commit tag to the platform digest, checks the OCI revision label, and rescans the immutable image. Select a managed infrastructure repository and enter its branch, Application YAML file, Application name, and destination namespace on the same settings page. Rust reads the committed Argo CD Application and requires the tracked source revision and release image tag. For Helm, it checks the Application image tag parameter or inline value. For Kustomize, it requires a unique Application image override to the full scanned release tag on the source pinned to that commit, and compares that source with the live Application before observing the workload. Select the Kubernetes connection and enter the Deployment and container under **Settings → Release polling**. Configure the Argo CD namespace and optional dedicated kubeconfig reference under **Settings → Kubernetes clusters**. Rust marks the release verified after it observes the pinned Argo CD Application synced and healthy and every ready Deployment replica running the scanned platform digest.

Use **Settings → Linux hosts** to register an SSH destination and queue a read-only package inventory collection with the Rust worker on SQLite or PostgreSQL. Use **Linux inventory worker** to route inventory collection, package scans, and service discovery to the installation that can reach the host. The assignment also applies to scans and inventory refreshes queued from an Ansible group. APT simulation, installation, verification, and rollback use the assigned worker too. Pending APT work blocks changing the worker, and the package panel links to the worker in Queue. DNF upgrade and rollback simulations, approved installs, and installed-version verification also use the assignment. The host review shows queued simulations and verification retries. ZIP staging, activation, rollback, and runtime verification also use the assignment. The worker needs OpenSSH and access to the host. The managed credential requires `private_key` and a pinned `known_hosts` entry for the destination and port. Use **Collect inventory** to refresh a saved host. Use **Discover delivery services** on a Linux host or Kubernetes cluster to review observations under **Settings → Delivery discovery**. The Rust worker runs these probes on SQLite and PostgreSQL. Adopt current Jenkins, registry, Harbor, and Argo CD observations from that page. Enable Docker discovery on the host connection to include running containers, with optional noninteractive sudo. Partial observations retain the previous evidence for any unavailable probe. The resulting asset is linked from Settings and available in Asset inventory and Fleet. Select **Scan package vulnerabilities** or set a scan interval to collect the package database from Debian, Ubuntu, Alpine, Rocky Linux 9, AlmaLinux 9 and Red Hat Enterprise Linux 9 hosts and scan it on the worker with Trivy. For the RPM-based distributions, the SSH account needs Python 3 with sqlite3 and read access to the SQLite RPM database. Set the Trivy timeout under **Settings → Connections**. To allow package updates on SQLite or PostgreSQL, enable them on the host in **Settings → Linux hosts**. On the asset, use **Package updates** to simulate a single-package upgrade, approve its exact version, and review the result. The host needs current APT indexes and either root SSH access or noninteractive sudo for the apply operation. The Rust worker opens a separate SSH session to confirm the installed version, and the dashboard records the attempt and its evidence.

Use **Discover delivery services** on a saved connection under **Settings → Kubernetes clusters** to list Services, Ingresses, and Deployments within its saved namespace scope. If an Argo CD namespace is configured, discovery also lists its Applications using the configured credential. Review candidates and partial observation warnings under **Settings → Delivery discovery**.

Use **Test connection** on a saved cluster to queue an identity and inventory permission check. The worker uses the saved kubeconfig and namespace scope. Review the result in **Queue → Connection checks** and any denied resources on the saved connection. A check uses Kubernetes self-subject reviews and does not create workload resources.

Under **Settings → Kubernetes clusters**, configure an explicit list of registry hosts, the Linux image platform, and an image scan interval. Use 0 for manual scans. **Discover and queue image scans**, `inventory scan-connection CONNECTION_ID`, and the scheduler all refresh the saved Kubernetes scope before queueing scans of matching running image digests. The discovery job reports how many scans it queued. Check the image asset pages for individual results. Set the optional hosting Linux asset ID to record the cluster’s host association. The PostgreSQL migration adopts valid legacy cluster schedules. For existing SQLite connections, save the scope and scan settings to enable the Rust scheduler.

In the cluster editor, use **List kubeconfig contexts** and **List namespaces** to select values before saving. The Rust worker reads the configured worker kubeconfig or managed credential, and lists namespaces using the selected context. Enter namespace names manually when the Kubernetes identity lacks cluster-wide namespace listing permission.

In **Settings → Delivery discovery**, select **Configure connection** on a current Jenkins, Harbor, registry, or Argo CD observation. Review the endpoint and supply the managed credential reference. Registry credentials are available under **Settings → Registry images**. Jenkins credentials saved here are available to release polling for jobs beneath the configured base URL. For Argo CD, select a saved Kubernetes connection and the Application namespace. Use a separate cluster connection when another Application namespace is already configured.

Use **Cloud delivery discovery** on the same page to queue read-only discovery for an AWS account and region, Azure subscription, or Google Cloud project. The worker lists registries, Kubernetes clusters, and virtual machines. Use a managed credential or explicitly select the worker's cloud identity. AWS requires the AWS CLI and checks the caller account. Google Cloud requires the gcloud CLI. Azure uses Azure Resource Manager over HTTPS and needs the Azure CLI only for worker identity. The form shows the chosen provider’s CLI requirement and the latest worker reports before you queue discovery. The managed bundles use AWS access keys with an optional session token, an Azure tenant and application client ID and secret, or a Google Cloud service account key. A failed resource category retains its earlier observations, and a successful empty category clears them. Use **View discovery job** to open the latest run in Queue, or **View discovery audit** to see who queued each request and the corresponding worker result. A Queue bookmark for an older run links to that run’s audit history. **Open cloud discovery settings** on the Queue row opens the saved scope with its region and credential mode filled in for retry. The audit and CSV share the job ID and omit the credential reference.

To adopt a discovered VM, enter its SSH destination, optional port, and managed credential. To adopt a discovered cluster, enter a kubeconfig context, namespace, and optional managed kubeconfig credential. The native worker queues inventory collection for new connections. PatchRocket reuses a saved connection when its credentials and scope match.

To build once for several Linux hosts or a shared base image, choose **Deployment bundle** under **Settings → Standalone executables**. The [bundle workflow](#deployment-bundles-for-hosts-and-base-images) supports multiple outputs without requiring an installed file.

Register local or managed SSH executables under **Settings → Standalone executables** on SQLite or PostgreSQL. PatchRocket reads the installed file's SHA-256 and links the executable to its host and registered source repository. Enter the full installed commit, committed build and test paths, expected output path and immutable builder image. The **Standalone executables** workspace lists the observed digest and recorded source commit. Use **Queue verified build** to select a descendant fixing commit. The worker checks the installed digest, builds and tests the artifact with the pinned local Docker builder, and stores the result in the selected database. Local executable registrations require the worker to see the same host and installed path. Use a managed SSH host connection when the worker and dashboard run on different machines. After approval, download the verified binary and use **Verify installation** once your delivery workflow installs it. PatchRocket marks it deployed only after a fresh observation matches the approved digest.

Run `bin/check rust` to check the native components.

In **Settings → Monitoring**, select **Generate token** and **Copy token**, or enter a token from your secret manager. Save it to enable **`/metrics`** and configure Prometheus to send it as a bearer credential. Copy the token before saving because PatchRocket stores only its digest. The endpoint exposes inventory counts by kind, active findings by severity, recorded job counts by state, how long the oldest jobs have been runnable, recent worker heartbeats, runnable jobs whose assigned worker installation or pool has no recent eligible heartbeat, scan outcomes and freshness, APT and DNF upgrade and rollback verification results, release tracker states, Docker, Kubernetes, and IaC runtime verification results, and median and 90th-percentile time from change creation to the first verified rollout. Outcome counts reflect retained records. Approval panels show the current remediation backlog, how many pending attempts have no owner, and the oldest recorded wait. Attempts without a usable approval transition still count toward the backlog, with an unknown wait start. The ZIP release panel shows staging, activation, rollback and runtime verification by outcome across the selected PatchRocket instance. The metrics contain no host identities, credential references, or artifact digests. Kubernetes and IaC runtime checks expose separate `held` and `unavailable` outcomes for scope rejection and observation errors. Use **Replace scrape token** to rotate credentials or **Revoke scrape access** to disable scraping. Access changes appear in operational audit. Use **Download Grafana dashboard** on the same page. Import the JSON in Grafana, select the Prometheus data source that scrapes PatchRocket, and choose a PatchRocket target in the dashboard. For file provisioning, use **Download Grafana provisioning bundle**. It contains the dashboard, provider YAML, and installation instructions. The provisioned dashboard lets you choose an existing Prometheus data source after Grafana loads it.

Run `bin/check browser-rust` to exercise Preact against disposable Rust servers with SQLite and PostgreSQL. The checks use real setup, sign-in, user management, and session revocation routes. They also create a local Git fixture, submit discovery through Settings, and follow the Rust worker result in Queue. Install the Playwright Chromium browser before running the checks. The repository fixture requires Git, and the PostgreSQL project also requires Docker. Run `bin/check browser-rust --project sqlite` to use only the SQLite fixture.

Each `bin/check browser-rust` run prints its own results directory. Open that directory to find traces and fixture reports for that run.

To check the same SQLite and PostgreSQL flows in Firefox, install the Playwright Firefox browser with `npx playwright install firefox`, then run `bin/check browser-rust --browser firefox`. Add Playwright's `-g` filter to run a specific flow.

On PostgreSQL, **Queue** shows the Rust backlog, worker heartbeats, inventory jobs, remediation jobs, release trackers, and scheduled scans. Administrators can also review VM package updates and scan failure details. Use the filters within each section to locate a job or schedule. Administrators can retry failed native asset and connection scans from **Queue → Scheduled vulnerability scans**. PatchRocket queues one retry at a time for each schedule.

The PostgreSQL worker records scheduler activity for scans, release polling, and Docker rollouts. Queue shows scan and release poller activity, and **Settings → Policy and rollout** shows the last rollout scheduler run and any recorded retry time.

## Run the demo

The demo uses the Rust server, its SQLite store, and the Preact dashboard. It requires Rust, Node.js, Git, and a local Docker daemon accessible to a regular user. The fixture itself is a small PHP application. Its dependencies and checks run inside the worker image.

```sh
npm ci
npm run build
docker build -f tools/worker.Dockerfile -t patchrocket-worker:local .
bin/demo setup
target/release/patchrocket bootstrap
target/release/patchrocket serve
```

Open `http://127.0.0.1:8080` and create an administrator. The fixture uses two synthetic `PP-DEMO` advisories and containers with no published ports.

1. Open **Asset inventory → Container → Image**, follow a finding to its source repository, and select **Prepare patch** for **PP-DEMO-002** and **PP-DEMO-001**. Alternatively, `bin/demo queue` queues both source findings and prints their change IDs.
2. Run `target/release/patchrocket worker` once for each queued change, or start it with `worker var/patchrocket.db --watch`.
3. Review the remediation timelines. The clock update passes directly. The slugger update fails its initial PHP checks and uses the recorded source proposal before the worker repeats verification.
4. Approve a patch in the dashboard and stage the rebuilt image:

   ```sh
   bin/demo stage CHANGE_ID
   target/release/patchrocket observe-deployment CHANGE_ID patchrocket-native-fixture-baseline
   ```

   The original digest fails the observation. The staged change stays in monitoring.

5. Roll out the exact staged digest:

   ```sh
   bin/demo rollout CHANGE_ID
   ```

   PatchRocket records verification after observing the expected digest running healthy. Other findings on the image or repository remain visible.

To run the same live fixture against a packaged image, use a non-root account with Docker access on a disposable Linux host. Pull the release manifest's image, then run these commands.

```sh
npm ci
npx playwright install chromium --only-shell
docker build -f tools/worker.Dockerfile -t patchrocket-worker:local .
node bin/smoke-compose-demo.mjs patchrocket-compose.yaml
```

The check starts a temporary Compose project, claims an administrator in Chromium, and takes both updates through dashboard approval and healthy replacement. Slugger remains in monitoring while the baseline is running. Fleet and Prometheus count each deployment after PatchRocket observes the replacement. The lab mounts the local Docker socket into the worker and grants the socket's group to the worker. The worker uses the Docker CLI bundled in the image. The offline sample runs on the standard quickstart. To capture the approval and runtime evidence, pass a WebM path as the second argument, for example `node bin/smoke-compose-demo.mjs patchrocket-compose.yaml var/demo-walkthrough.webm`. Recording starts after administrator setup. The packaged check also reads the finding, verified patch, approval, and runtime observations through read-only MCP and confirms that approval is unavailable in that session.

The amd64 packaging workflow also runs `bin/smoke-packaged-postgres IMAGE`, where `IMAGE` is the candidate image already loaded in Docker. The smoke provisions a disposable PostgreSQL 16 database and checks administrator claim, worker restart, retained discovery work, scanning of a committed infrastructure declaration, and restore of the database and application key into a fresh installation. The restored dashboard also decrypts a saved Vault token and uses it to resolve a test credential.

To exercise an upgrade, run `bin/smoke-packaged-postgres IMAGE PREVIOUS_IMAGE` with both images loaded in Docker. The smoke stops both old services before migrating the database and bringing up the candidate. It checks that the worker completes the original discovery job with the same installation identity.

### Validate the release package

Run `patchrocket --version` on the installed binary, or `docker compose -f patchrocket-compose.yaml exec worker patchrocket --version` in a running Compose install. MCP reports the same package version when a client connects.

The **Package release image** workflow builds and smoke-tests the quickstart on native x86-64 and ARM64 runners. It claims the administrator in Chromium, checks the worker heartbeat, opens the offline sample, and verifies administrator and monitoring access after restart and restore. A separate guided check scans a committed infrastructure declaration and opens its Audit receipt. The x86-64 job also checks upgrade from an earlier release when available and runs the live Composer demo before attaching the manifest. Image download time is recorded separately from the five-minute setup check.

For public releases, packaging verifies an anonymous pull of the pinned GHCR image and an anonymous download of the Compose attachment. The release workflow summary lists the verified attachment SHA-256 for comparison with `sha256sum patchrocket-compose.yaml`. If the image pull fails, make the GHCR package publicly readable and rerun packaging. Maintainers can run the workflow manually from the Actions tab to exercise the quickstart without publishing.

## Connect an MCP client

Run the Rust MCP server over local stdio from the same installation as the dashboard and worker. Use the same database and application secret. An MCP client that accepts an `mcpServers` configuration can use this entry.

```json
{
  "mcpServers": {
    "patchrocket": {
      "command": "/absolute/path/to/patchrocket/target/release/patchrocket",
      "args": ["mcp", "--postgres", "/path/to/protected-dsn-file"]
    }
  }
}
```

For SQLite use `["mcp", "/absolute/path/to/patchrocket.db"]`. The server opens a read-only database connection by default. Append `--write` for a trusted local operator client that needs to queue scans and run remediation and deployment operations. Approval, merge, rollout, and rollback require an explicit confirmation argument. The same repository policy and runtime evidence gates apply. Run the Rust worker for queued operations.

1. Configure connections, Jenkins, registry credentials, Argo CD, and release tracking in **Settings** or through the Rust MCP configuration tools. Run `connection_test` and read `connection_check` before using `connection_save` for new or changed repository and Kubernetes access. Use `connections_list` for IDs and `connection_run` to queue work. Release tracker edits on either database require the `settings_version` returned by `remediation_get`. The client can discover the available tools through `tools/list`.

2. Use a dashboard finding ID with `findings_get` and `patch_prepare`. Open the returned remediation in the dashboard, or use `remediation_get` and `patch_get` to inspect the checks and diff. Approve the verified attempt through the dashboard or the MCP approval tool with explicit confirmation.
3. Use `pull_request_publish` to publish to a configured Bitbucket or GitHub destination. Use the configured provider and deployment pipeline to deliver the approved change. When supported, the release tracker records merge, build, registry, and Kubernetes evidence. `deployment_tracking_check` updates that evidence. For Docker, `deployment_stage` and `deployment_observe` record the rebuilt artifact and running digest. Set `connection_id` on either tool or on `deployment_rollback` to queue the action on the saved host’s worker and receive the job ID. A prepared pair of containers for the same service can use the controlled `deployment_rollout` and `deployment_rollback` tools with explicit confirmation. For a traced infrastructure image update, `deployment_verify` checks the ready Kubernetes replicas.

## Configure PatchRocket in the dashboard

Open **Settings → Getting started** to check the Rust worker heartbeat, review discovery outcomes, and queue supported discovery or scan jobs. The checklist links to the matching connection editor and the Queue. On an empty installation, **Resolve inventory discovery** in Overview opens the failed connection here.

Open **Settings** to add or edit SSH hosts, Kubernetes contexts, Docker contexts, registry image references, and local Git checkouts. The connection list offers **Discover** and, for supported targets, **Scan now**. Results are stored with the connection. Removing a connection keeps its existing inventory and findings.

Settings also manages the active AI provider, encrypted OpenAI and registry credentials, the worker image and bridge network, the Trivy scan timeout, recurring scans, repository links, approval rules, and canary rollout schedules. In **Settings → Connections → Repository links**, select the asset, repository, and relationship to remove a manual link. PatchRocket records who removed it. Change the repository scope or declaration and rescan to correct a link created by discovery.

Run the dashboard and worker against the same database and application secret. Start the Rust worker under the account that can access the configured infrastructure. For an existing PostgreSQL installation, follow the cutover steps above before starting the worker.

```sh
patchrocket worker var/patchrocket.db --watch
# PostgreSQL
patchrocket worker --postgres /path/to/protected-dsn-file --watch
```

Use the dashboard to set scan intervals. The Rust worker handles scan dispatch and scheduled rollouts. The `scan-schedule run-due` and `release run-rollouts` commands can also trigger a one-off pass. Keep worker bootstrap credentials, Docker context access, the database connection, and the application secret in the worker environment. Back up the application secret with the database so saved credentials can still be decrypted.

When upgrading an existing SQLite installation, stop the dashboard and workers and back up the database and application secret. Run `patchrocket migrate DATABASE_PATH`, then provide the same database and secret to both Rust services. The migration preserves existing accounts, inventory, and remediation history, and adopts saved image, repository, and valid Kubernetes image scan schedules. Previously queued Symfony Messenger work is excluded from Rust processing. The migration can be rerun.

### Dashboard access

The dashboard uses Preact and the Rust server supplies its page data, same-origin APIs, sessions, and authorization. Run `npm ci` and `npm run build` when setting up the checkout. The build writes static assets to `public/ui/`.

On a phone, **Menu** stays in reach as you scroll. It opens over the current page. Press Escape to close it and return keyboard focus to **Menu**.

Within a page, tap the current section name or **Sections** to jump to another section. The chooser stays in reach as you scroll, and Escape closes it.

If the dashboard cannot load its assets, **Try again** reloads the same page and keeps its filters and selected section.

Open **Profile** while signed in with a local account to link a configured provider. Confirm your password if prompted. The provider sign-in verifies ownership of the external identity, and the linked method uses the existing PatchRocket account's role. Administrators can add users, change roles, reset passwords, disable access, and revoke account sessions from **Users**.

New databases require a first administrator. Run `patchrocket bootstrap` against the dashboard database to issue a single-use code, valid for 30 minutes. Enter it at `/setup` and choose the administrator’s password. Running bootstrap again before setup completes replaces the previous code.

After setup, **Settings → Getting started** shows database connectivity, worker heartbeats, and saved source and target connections. While inventory is empty, **Overview** links administrators to the next setup step. Choose **Add an infrastructure target** and select its type to open the matching editor. Source and target setup remain available as your inventory grows. Connection editors and Secrets Settings link back to the selected connection. In **Secrets**, use **Test reference** to confirm that PatchRocket can retrieve a credential bundle. Use **Inventory discovery** to start discovery and review the last discovery outcome. After discovery succeeds, open the recorded asset or choose **Run vulnerability scan** on an eligible connection. The checklist shows the last connection scan alongside its discovery result and refreshes while work is active. Choose **View latest job** to track the exact job in Queue.

In **Installation checks**, open a worker’s Queue link to see its transport’s backlog and heartbeat history. **Return to installation checks** restores the same worker check and discovery filters.

In **Queue**, open **Status** and choose **Copy Queue link** to share the applied filters, page, and selected row. If clipboard access is unavailable, the panel selects the link for manual copying.
When a selected remediation job has left Queue, **Review recorded evidence** opens the attempt’s execution timeline and selects the recorded independent verification event when available. The return link restores the same Queue selection.

After a completed scan, **View asset vulnerabilities** opens the recorded asset’s findings. For Kubernetes scan failures with recorded images, **View failed images** opens the affected batch from **Getting started** or **Queue** and preserves your place on return.

After Docker discovery, **View Docker images** opens the images recorded for that host. Open an image to configure its scan schedule, then return to the selected connection in **Getting started**.

The asset’s **Vulnerabilities** panel shows scan coverage for that asset and the assets it hosts or runs. Choose a coverage count to inspect the matching assets. Administrators can set up a recurring scan from this panel for an unscanned repository or image.

After saving a recurring scan, use **Track scan in Queue** to see when the asset is due and what the scheduler last recorded. If there is no scheduler record or the last run failed, use **Scan scheduler setup** to find the command for your installation’s timer and check which work needs the jobs worker. On phones, scan timing, results, and retry actions fit beside the target. **Return to scan schedule** reopens the editor with its filters and asset context.

On phones, the Asset inventory keeps search visible and groups asset type, scan status, schedule, and sorting under **Filter options**. Changing filters or pages keeps the selected asset. If it falls outside the results, **Find this asset** looks for it in the current scan or asset scope and keeps the return link. Use **Find in all assets** if it is unavailable in that scope. The broader results link back to the original scoped list. Submitting new search text after an exact lookup replaces the exact selection and keeps the scope and other filters.

Scan evidence sits beside the asset name. On phones, type and observation time appear beneath the name so both columns fit on screen.

Finding rows show the recorded scan target and when the finding was last detected. In **Vulnerabilities**, use **Scan target** to filter by part of a file path or scanner target name. Choose **Group by advisory** to inspect affected assets and the findings counted for each asset. The return links restore the selected group, its filters, and its page.

On phones, individual findings show the advisory, package, affected asset, fixed version, and observation together. Grouped advisory and affected-asset rows show their counts and drill-down links without sideways scrolling.

When you open an advisory’s affected assets or scan history from a finding, use **Originating finding** to return to that finding, including after filtering or drilling into a group.

The results show how many findings, advisories, or affected assets match the current view. If a saved page is out of range, open the first or last available page with the same filters. When filters return no matches, clear them from the results while keeping the asset scope.

Use **Previous finding** and **Next finding** on a finding detail page to review the current results in order, including across pages. From Overview or an asset preview, the controls move through that preview. The return link opens the row you were reviewing.

Use the finding’s section links to jump between scan evidence, source context, patch preparation, and remediation history as available. Section links and the browser’s Back and Forward buttons keep your patch draft open on the same finding.

Search **Remediation history** by title or attempt ID. Searching and paging keep your patch draft open. **Finding history** returns from attempt details to the selected row, even when newer attempts move it to another page.

When you open a linked repository, deployment source, or matching source finding, use its return link to reopen the evidence and focus the link you followed. The original vulnerability filters and selected row stay attached to the finding.

Use **Copy finding link** to share the evidence for one finding. **Copy results link** preserves the filters, page, and selected row, and **Copy history link** opens the selected remediation attempt in the finding’s history. If clipboard access is unavailable, PatchRocket selects the link in a field for manual copying.

If your session expires during patch preparation, choose **Sign in (new tab)**. Retry from the original tab to continue with your current draft.

The repository and connection links in patch preparation open beside the draft. Leave the Git credential reference blank to use the repository connection’s saved credential at submission. Enter a reference only when this attempt needs a different credential.

When adding a repository connection from patch preparation, review the source details carried over from the finding. Choose how the worker should access the repository, add a managed credential for HTTPS access, and run a passing worker test before saving.

If a repository or Kubernetes editor loses contact with an already queued worker check, resume it from the open draft. If your session expired, sign in from the link in the editor first. The resume action reads the same job, and the Queue link opens its status in another tab.

Switching between HTTPS and a worker checkout keeps your edits to each access method. A passing test applies to the exact access settings tested until it expires.

On **Overview**, open a priority finding, its affected asset, or the evidence for a recent remediation. The **Overview** return link restores the selected row. If the row has left the summary, use the exact finding or attempt link to find its recorded evidence.

In **Settings → Access**, manage local accounts and identity providers. **Manage users** opens the local account directory, where you can search by username and filter by role or account access. Viewers can read the dashboard. Operators can also initiate patches, download artifacts, and run release and installation checks. Administrators can approve changes and manage settings. Leave the provider list empty for local sign-in only.

Configure Microsoft Entra with a tenant-specific issuer. Google and compatible generic OpenID Connect providers use RS256 ID tokens. GitHub and Facebook use web OAuth with stable provider account IDs. Enter the provider alias to see the callback URL before saving. Store `client_secret` in a managed credential bundle or use the encrypted local client secret field. Unmapped accounts are denied by default. Subject mappings take priority over an OIDC group or role claim. Use one mapping per line in the form `value=viewer`, `value=operator`, `value=admin`, or `value=deny`. Editing or removing an identity provider revokes its dashboard sessions.

For public HTTPS access, sign in through the loopback listener first and save the exact public HTTPS origin under **Settings → Access**. Keep the Rust listener bound to loopback. Configure your reverse proxy to terminate TLS, forward the public Host unchanged, and remove incoming `Forwarded` and `X-Forwarded-*` headers without adding them upstream. Register the HTTPS callback URL shown under **Settings → Access** with each identity provider. Loopback access remains available for recovering or changing the origin.

After saving an identity provider, expand **Test sign-in** on its row. Open the displayed URL in a private browser window, sign in with a mapped test account, and check its role in the dashboard account menu. Keep the existing administrator session available for changes to the provider or role mappings.

### Registry artifact cleanup

Under **Settings → Registry cleanup**, configure the registry host and an explicit managed credential with read and delete access. Harbor uses its artifact API. The OCI Distribution option requires a registry that permits digest deletion with Basic authentication or a supplied bearer token. The managed bundle uses `username` and `token`, or `bearer_token`. For a registry with a private CA, include its PEM certificate or bundle as `ca_certificate`. Set **Cleanup worker** to an installation that can reach the registry and all saved Kubernetes clusters. PatchRocket holds approval when the registry and cluster assignments require different workers.

On an image finding with no running containers observed, open **Review registry cleanup for this digest**. Request cleanup, review GitOps and rollback references and other consumers, then confirm the full digest to approve. The jobs worker rechecks registered Kubernetes scopes, including retained ReplicaSets and batch workloads, then records the result of deleting and verifying the exact digest. Registry storage reclamation follows the registry’s own garbage collection policy.

In **Settings → Registry cleanup**, search the request history by registry, repository, digest, or full request ID and filter by status. Returning from review restores the same page and filters. If a request moved out of the results, **Find this request** opens its current record in the list.

### Service discovery

Under **Settings → Connections → Manage Kubernetes clusters**, choose a worker kubeconfig context or a managed kubeconfig reference. A configured Vault writer can store an imported kubeconfig with inline credentials. Select named namespaces or all namespaces, then run a worker test before adding the cluster or changing its access. Keep registry scan policy and Argo CD configuration separate from the inventory connection.

After saving a Kubernetes or source repository connection, the directory keeps its search and page and focuses the saved row when it’s visible. Use **View saved connection** when that row is outside the current results.
After queuing discovery, use **View latest job in Queue** to follow the connection’s inventory job. Connections with a recorded job also show **View in Queue** in the directory. The Queue return link restores the directory search, page, and selected connection.

Each kubeconfig source keeps its own context, namespace edits, and worker results while the editor is open. A passing result applies to the exact access settings tested until it expires.

Use **Load namespaces** to browse the worker’s suggestions. When the list is incomplete, enter part of the name and choose **Search all namespaces**. Each worker lookup returns up to 500 matches. You can also enter authorized namespaces directly in **Namespace names**.

Run the Rust worker with access to the configured Kubernetes API and credential provider. Connection checks, discovery, and scans run through its native queue.

Open **Queue** to see message counts and recent heartbeats by worker transport. If a transport has messages and no recent heartbeat, check its worker. Continuous workers write heartbeats separately from job execution. Use the job’s status to check its progress. Each continuous PostgreSQL worker uses two database connections, one for work and one for heartbeats. Open **Status** beside **Refresh** to see when Queue was last checked. If a refresh fails, open **Stale** to read the reason and the timestamp of the last successful snapshot. When a selected inventory job leaves the current filters, **View latest job** reopens that connection’s job while keeping your other Queue filters.

Filtering or paging within a Queue section keeps the selected row. If the row is outside the results, Queue focuses the section and offers a link to find the selected item.

On phones, Queue shows the results with applied filters visible. Open **Filters** in a section to change them. Closing the controls keeps any edits you have yet to apply.

Queue job tables show the state beside the target. On phones, the first column stays visible as you scroll across the other columns.

Open **Review discovery** on a failed or overdue job to see the last result and retry. **← Queue** restores the Queue filters and the link back to the originating connection view. **View latest job** opens the retried job directly if its state has changed.

Select a job’s target name to edit its connection. **← Queue** returns to the selected job and keeps the Queue filters. If you queue discovery while saving the connection, **View latest job in Queue** follows the new job and keeps your other Queue filters.

If your session expires during a Queue refresh, choose **Sign in** in the Queue navigation to open a new tab. Sign back in, then choose **Refresh** in the original tab to resume live updates with your current filters.

For screen readers, Queue announces changes to the focused or selected job and reports progress and completion for manual refreshes.

For queued work, **Inspect workers** opens the matching transport’s backlog and heartbeat history. Queue flags a missing recent heartbeat alongside the link. Scheduled connection scans also show when the active job was queued. Use the return link to reopen the job with the same filters.

Queue and the filtered worker view show when the oldest ready message became available, when the next delayed message is due, and the oldest current claim update. For expired claims, they show when the oldest message became eligible for redelivery. All ages use the last successful Queue snapshot.

Open a connection check from the editor or connection list to focus its exact row in **Queue → Connection checks** in a new tab. The link stays available after a check passes while its result is shown. Filter recent checks by result. An administrator who started a check can see its failure details while the check is retained.

Under **Queue → Remediation jobs**, filter candidate preparation and independent verification by state. From a failed preparation, open the execution timeline and choose **Retry preparation** to run the recorded plan at its original source commit as a linked attempt. The retry runs through the worker’s checks and approval workflow. From a failed independent check, retry it in **Approval**.

Filter **Scheduled vulnerability scans** by target, state, or last result. Search by name or full target ID. A search by ID shows the matching target name in the active filters when one match is visible. The table is paginated and the due counts cover all schedules. Queue announces new attempts for the selected or focused scan, even when the result stays the same.

Under **Queue → Scheduled vulnerability scans**, a Kubernetes connection scan shows as failed if any selected image fails. Administrators can see the failed count, open **View failed images** to inspect the affected assets, and choose **Retry scan**. The retry scans new and previously failed running images, while successful scans stay recorded.

For a failed recurring asset scan, **Retry scan** on the asset page, in Queue, or under **Settings → Scanning** makes the existing schedule due for the next scheduler run. The scan keeps its configured interval.

Open **Settings → Service discovery** and run discovery on an SSH connection with a managed credential or a Kubernetes connection using a managed credential or the worker kubeconfig. Find a source by name, endpoint, or connection ID and filter by connection type. From the source row, open its latest job in Queue or view its recorded candidates. Source and candidate filters stay independent. Review the results by endpoint and source, then configure the instances you want PatchRocket to use. Jenkins, Harbor and other registries can use separate credential references. Argo CD instances are scoped to a cluster connection and Application namespace.

Kubernetes discovery reads Services, Ingresses, Deployments, and Argo CD Applications in the configured scopes. It reports views the current identity cannot list. SSH discovery reads running systemd units and, when Docker inventory is enabled, running containers and their published ports.

Under **Settings → Service discovery → Cloud inventories**, select an Azure subscription, AWS account and region, or Google Cloud project. Use the dashboard’s cloud CLI identity or enter a managed credential reference. Azure accepts `tenant_id`, `client_id`, and `client_secret`. AWS accepts `access_key_id`, `secret_access_key`, and optional `session_token`. Google Cloud accepts the standard service-account JSON at the bundle root or under `service_account`. Install the AWS and Google Cloud CLIs in the dashboard environment for their discovery integrations. Azure uses the REST API and needs the Azure CLI only when using the dashboard’s CLI identity.

Cloud discovery opens candidates for the requested scope and reports any resource types it could not list. A partial run keeps earlier observations for unavailable resource types and shows when they were last seen. The form keeps its scope and credentials available for retry after validation or sign-in.

For services identified by VM names or labels, an explicit `patchrocket-endpoint` or `patchrocket_endpoint` tag can supply the HTTPS endpoint. Use SSH or Kubernetes discovery for services without cloud metadata. Discovery only reads inventory. Review the address, actual Kubernetes context or SSH user, and the managed credential when saving a connection.

Use **Edit saved connection** on a bound candidate to open its current settings. Return to service discovery to resume from the same candidate and filters. Use **Change binding** to connect the candidate to a different target or replace an unavailable connection.

### GitOps and infrastructure repositories

Set **Repository role** to **GitOps / infrastructure** on a source connection. Set the observed Kubernetes context if you want PatchRocket to link declarations to an existing workload. A match requires the context, namespace, kind, and name to identify exactly one workload. The scan can infer a missing namespace from a directly listed Kustomize resource or from an in-cluster Argo CD Application with a matching repository and source directory.

The scan reads committed Kubernetes YAML, direct Argo CD and Kustomize references, Helm chart dependency repositories, and Terraform files. Terraform JSON provides declared resource and data-source names. Plain HCL is inventoried as configuration files. Templates and aliases are skipped. The scan keeps declared and observed infrastructure distinct and lists external references without fetching or applying them. Resources provisioned elsewhere can be registered separately.

The repository list flags overlapping directory scopes that share a repository and Kubernetes context, and links to the related settings. Review those connections when the same workload appears under multiple deployment mappings.

Committed Argo CD Applications show their chart, values repositories, declared image tag, and Git revisions. A unique in-cluster Helm release and namespace can link a declaration to an inventoried workload. Under **Settings → Delivery integrations**, set the cluster’s Argo CD application namespace. You can use a separate managed kubeconfig reference or share the cluster connection’s credential. Use **Read Argo CD** on the cluster connection to record Application sync status, source revisions, and workload relationships. The Kubernetes identity needs `list` access to `applications.argoproj.io` in that namespace.

From a Kubernetes connection editor, open **Argo CD connection settings (new tab)** to review the saved kubeconfig context and configure Argo CD while keeping your Kubernetes edits open.

For a local Git checkout that uses an SSH alias, set **Repository URL for Argo CD matching** on its source connection. Image build source matching uses the Argo application’s registered repositories, the observed commit-tagged image digest, and a Jenkinsfile at that commit that names the same image and Dockerfile. It inspects committed files and leaves Jenkins and Argo pipelines untouched. A matched build source provides provenance for review and carries no remediation authorization.

## Managed infrastructure credentials

In **Settings → Secrets managers**, give a backend a name. The worker runs the provider CLI with its own service identity. Install and authenticate the CLI or configure workload identity in the worker environment before testing a reference. PatchRocket stores the manager configuration and secret reference. Secret values are resolved at use time.

On the Rust dashboard, use **Test reference** under **Settings → Secrets managers** to check that the dashboard can read a bundle. The Git repository, registry host, SSH host, and managed Kubernetes connection editors also check whether the bundle meets that connection’s credential requirements. These checks return status without displaying secret values. Use the connection’s separate access check where available to verify worker connectivity.

| Backend | Worker CLI | Manager scope | Reference locator |
| --- | --- | --- | --- |
| AWS Secrets Manager | `aws` | Region | Secret name or ARN. The bundle goes in `SecretString`. |
| Azure Key Vault | `az` | — | Full HTTPS secret ID, optionally versioned |
| Google Cloud Secret Manager | `gcloud` | Project ID | Secret name |
| HashiCorp Vault KV | `vault` | Mount | Secret path. Store the JSON in the `value` field. |
| 1Password | `op` | — | `op://vault/item/field` to a field containing the JSON bundle |

Use **Test reference** with `manager:locator` to verify that the credentials can be resolved. The result shows status only.

For **HashiCorp Vault KV**, set the mount, Vault address, and a scoped Vault token in the manager form. PatchRocket encrypts the token with the application secret. Remote addresses require HTTPS. A manager without a saved address uses the worker’s Vault CLI settings.

Choose **Store new credential in Vault KV** beside a credential field in Settings, select a Vault manager, and enter the credential. PatchRocket creates it at a unique path and fills in the reference while keeping the rest of the form. Save the settings to use that reference. For other bundle formats, use **Store a credential bundle** on the Secrets managers page. The selected KV v2 token needs `create` on `<mount>/data/patchrocket/dashboard/*`, and the read token needs `read` on those paths. You can configure a separate write token while keeping the existing read token.

- **SSH VM:** Configure the exact `user@host`. Set a bundle with `private_key`, `known_hosts` and optional `port`. The known-host entry must pin the expected server key for that host and port. The SSH client uses private temporary files and an explicit identity. Settings and Queue distinguish pin verification, authentication, DNS and reachability failures. If a host key changed, confirm the new key through your infrastructure records before updating the managed credential. Enable Docker discovery and non-interactive sudo for hosts where the account has approved access to the fixed Docker inventory commands. Linux inventory also reports which Docker and Kubernetes tools it detects. A cluster hosted on a VM can be configured separately and linked to that VM.
- **Kubernetes:** Store an inline kubeconfig string in `kubeconfig`, with HTTPS and an inline token or certificate pair. Select the exact kubeconfig context. Managed kubeconfigs accept inline CA data and reject exec authentication plugins and local file references. For EKS, a bundle may instead supply `region`, `cluster_name`, `server`, base64 `ca_data`, `access_key_id`, `secret_access_key`, and optional `session_token`. The worker uses those AWS credentials to obtain a short-lived token.
- **Registry:** Under **Settings → Registry images**, bind an exact host and port to a managed bundle containing `host`, `username`, and `token`. For a private CA, include the PEM certificate or bundle as `ca_certificate`. PatchRocket adds it to the Trivy and Buildx processes it launches for the pull operation. A per-image or release credential takes precedence over the host default and carries its own CA. Kubernetes image scans use the saved host credential.
- **Git over HTTPS:** Add a repository connection with a bundle containing the exact `repository` URL, `username`, and `token`. The worker fetches the source checkout for inventory and dependency assessment. For managed pull request publication and merge, configure the GitHub.com or Bitbucket Cloud connection with its scoped credential and use **Verified pull request** on the remediation page.
- **OpenAI:** Set a managed credential reference in AI settings with a bundle containing `provider: "openai"` and `api_key`.

Existing dashboard VM and cluster connections need a managed reference before their next discovery. For manual CLI operations, pass `--credential=manager:locator` to SSH, Kubernetes inventory, or Kubernetes rollout observation, and `--sudo` to `docker-ssh` when authorized.

For a Git server with a private certificate authority, add its PEM CA certificate or bundle to the repository's managed credential under **Settings → Connections**. Use **CA certificate (optional)** when storing a new credential in Vault KV, or set `ca_certificate` in the bundle your secret manager returns. PatchRocket applies it to Git HTTPS requests for that repository. Leave the field blank to use the worker's system trust store. Test the reference, save the connection, and retry discovery.

### Import from Ansible

On the Rust dashboard, use **Settings → Linux hosts → Import Ansible inventory**. Upload static YAML or an `ansible-inventory --list` JSON export. The importer keeps existing connections, stores group membership, and adds matching hosts with manual discovery and scanning. In static YAML, a child group’s SSH defaults override its parent’s defaults, and explicit host values take precedence. The preview expands numeric and alphabetic host ranges, including strides and combined ranges, within the 1,000-host import limit. Inline SSH ports on host entries and bracketed IPv6 addresses are preserved. An explicit host `ansible_port` takes precedence over an inline port, and either takes precedence over group defaults. The SSH plugin variables `ansible_ssh_host`, `ansible_ssh_user`, and `ansible_ssh_port` take precedence over their generic counterparts when present. For conflicting defaults from unrelated groups, upload the resolved Ansible JSON export or set the values on the host. Endpoint matching preserves SSH username case and port while ignoring hostname case and equivalent IPv6 spellings. Recent imports in Linux host Settings link to the audit record and, when hosts were imported without SSH credential references, to the current list of hosts that still need one. Add any missing managed SSH credential before queuing work. In Linux host Settings, select an Ansible group and the **Needs SSH credential** filter to assign one managed SSH credential reference to up to 25 selected idle hosts in a single request. PatchRocket returns to the group with those hosts selected for inventory collection. For an import without a selected group, use **Assign SSH credentials to imported hosts** on its discovery checklist. PatchRocket checks every selected host against the saved import receipt and links the credential assignment audit to that receipt. After assignment, collect inventory and scan supported packages using that same selection. Each request checks membership against the receipt and links its audit record to the import and each host job. To rotate a shared reference for those hosts, select them and open **Rotate SSH credentials for selected hosts**. PatchRocket checks the reviewed reference on every selected host. Collect inventory again after rotation. In Linux host Settings, filter by Ansible group and select up to 25 hosts to collect inventory together. The group audit records the request and links each selected host to its queued inventory job and outcome. Once each selected host has supported Linux inventory, use **Scan packages** to queue their vulnerability scans together. The group package scan audit links to each host’s scan history. To send a group or import inventory collection or package scan through interchangeable workers, enroll them in **Settings → Worker pools** and select **Pool for this fleet request**. Queue shows the chosen pool and the worker that claims each job. The selection applies to this request only. A changed or ineligible selection leaves the whole scan request unqueued. To set a recurring scan interval for the selected group or import hosts, open **Schedule package scans for selected hosts**. Enter 0 to return those hosts to manual scanning. Group schedule audit links the request to each changed host.

Open **Why hosts were skipped** in the preview to see what to correct in the inventory. Use SSH destinations reachable from the worker.

For a committed inventory, select a saved Git repository and enter the file path relative to its configured scope. The preview records the Git revision and asks you to preview again if it advances before confirmation. If the repository is reachable only from a worker, choose that installation under **Settings → Connections → Discovery and scan worker**. Preview and confirmation use that worker, and the import page resumes the same pending request after reload. You can also choose **Pool for this inventory import**, which lets one enrolled worker preview and another confirm against the same reviewed commit. Audit records the committed path, revision, requester, and worker installation.

Use **Export Ansible group** or **Export all hosts for Ansible** in Linux host Settings to download a static inventory. It includes saved host aliases, groups, SSH destinations and configured ports. For a host without an explicit port, PatchRocket uses the port recorded by its current SSH inventory when available. Supply authentication through your own Ansible setup. Verify the file with `ansible-inventory -i patchrocket-inventory.yaml --list`.

Set `ansible_port` explicitly when several machines use the same SSH address. The importer keeps different ports as separate connections, and Linux and Docker discovery record the effective port. After upgrading from a version that keyed SSH inventory by address alone, collect inventory again to create port-specific assets. Earlier assets retain their recorded findings and update history.

In **Settings → Linux hosts → Import Ansible inventory**, upload static YAML or create an export with `ansible-inventory -i inventory --list > inventory.json`. Use the export for INI and dynamic inventories. The import keeps the host alias, SSH address and user, optional port, group names, and any explicit `patchrocket_credential` reference. You can filter by group and supply a default SSH user or credential reference. Existing connections are kept. Imported connections use manual discovery and scanning.

In **Settings → Secrets managers**, upload a whole YAML or JSON file encrypted with `ansible-vault encrypt`. Store its Vault password as `{"password":"…"}` in a separate supported secrets manager and enter that reference. A top-level mapping such as `vm-key: {private_key: …, known_hosts: …}` is available as `manager-name:vm-key`. To expose existing flat variables as `manager-name:default`, enter field mappings such as `private_key=ansible_ssh_private_key` and `known_hosts=ssh_known_hosts`, one per line. PatchRocket stores the encrypted file and resolves the password when using a credential. Install `ansible-vault` in the dashboard and worker environments. Re-import under the same manager name to update the encrypted file.

### Update an installed VM package

Select **Enable approved APT package updates** on a VM in **Settings → Linux hosts**. Set an explicit SSH user and host and a managed credential with a pinned host key. Run **Collect inventory**, then open the resulting Linux asset. The Rust worker uses OpenSSH. Ubuntu and Debian targets require either root SSH access or non-interactive sudo for the apply operation.

Under **Package updates**, prepare an upgrade for one installed package. PatchRocket reads the candidate from the VM’s existing APT indexes and simulates the transaction. It rejects held packages and upgrades that require changes to other packages. Review the exact versions and approve during a suitable maintenance window. The worker checks the host identity, current version and candidate again before applying the upgrade. A fresh SSH check must observe the approved version before PatchRocket marks it verified. Use **Verify installed version** to recover evidence after an interrupted apply. This check only reads package state.

From an active Ubuntu or Debian host finding with a recorded fix, **Review package update** opens the host’s panel with the affected package filled in. The panel refreshes while worker jobs are active. The worker reads the candidate version from the VM before offering approval.

After a verified update, **Prepare rollback** simulates downgrading that package to the previously installed version. The host's APT indexes must still make that version available from a trusted source, and the simulation must change only the selected package. Review application recovery requirements and approve the exact rollback version. The worker verifies the installed package in a separate SSH session and links the rollback attempt to the original update.

In **Queue → VM package updates**, administrators can find the latest update on each host, filter for approval or verification, and open the host’s package panel. Returning from the panel restores the Queue filters and focuses the selected row when it is still visible. If a state change moved the row out of the results, choose **Find this update**. The host panel’s **Update history** identifies each attempt by its target version and ID. Open an attempt to review recorded approvals and installed versions, or copy a link to its evidence. Returning to history focuses that attempt on its current page, including after newer attempts are added.

Package updates can restart services through maintainer scripts. This flow leaves reboot and recovery decisions with the operator. Once the installed version is verified, use **Scan host vulnerabilities** on the package panel to refresh the host’s findings. The follow-up scan reports its own result.

## Use a model

Use **Settings → Compatibility repair** to select a provider and model, set the Ollama endpoint or OpenAI credential, and review the source-sharing options. The worker applies accepted proposals inside an isolated snapshot and repeats Composer validation, tests, static analysis, and rescanning before approval.

### Test with Codex CLI

Use an existing Codex CLI login to run the synthetic smoke test through Rust.

```sh
target/release/patchrocket codex-smoke gpt-6.2-sol
```

To use Codex for the synthetic slugger repair, choose **Codex CLI for the demo** under **Settings → Compatibility repair** and prepare the fixture. The Rust worker sends a fixed synthetic prompt and uses the CLI login in a temporary working directory. The resulting patch goes through local verification. The default demo uses the recorded proposal and runs without model credentials.

To switch to Ollama, select **Ollama** and enter the endpoint. The model list loads from that endpoint. Select a model to show its available effort controls, then save. Codex uses the CLI’s cached model catalog. OpenAI lists accessible model IDs and shows documented effort options for recognized families because its model list omits that metadata. The worker uses the selected effort on subsequent attempts.

## Inspect authorized assets

Install Trivy on the Rust worker’s `PATH`. Set its timeout under **Settings → Connections**. The scanner uses the Trivy advisory database and records CycloneDX SBOMs.

Save repository, Docker, Kubernetes, and registry targets in **Settings**. The Rust inventory console uses the saved scope and credentials. Use the connection ID from `inventory connections` for discovery and scans.

```sh
target/release/patchrocket inventory linux
target/release/patchrocket inventory connections
target/release/patchrocket inventory discover CONNECTION_ID
target/release/patchrocket inventory scan-connection REPOSITORY_CONNECTION_ID
target/release/patchrocket inventory list
```

Use `inventory repository` to save a connection and queue discovery from the command line.

```sh
target/release/patchrocket inventory repository /path/to/checkout --subdirectory app-src
target/release/patchrocket inventory repository /path/to/gitops \
  --role infrastructure --infra-context production --canonical-url https://git.example.com/team/gitops.git
```

For managed HTTPS checkouts, pass the repository URL and `--credential MANAGER:REFERENCE`. Use `--interval MINUTES` for recurring scans or repeat `--editable FILE` to configure the compatibility repair allowlist. The saved repository appears under **Settings → Connections**. Use `patchrocket demo setup` to register the synthetic fixture.

Pass `--postgres DSN_FILE` or `--sqlite DATABASE_PATH` immediately after `inventory` to select the database. Linux SSH connections, Docker hosts, repositories, registry images, and Kubernetes connections are supported on both databases. Discovery and connection scans queue Rust jobs. Use **Scan now** on a repository or image page or run `patchrocket inventory scan ASSET_ID` to queue a one-off scan. Review its evidence on the asset page. To view findings from a single asset, pass its ID to `inventory list`.

Queue a scan for an image already on the worker’s local Docker daemon or for a digest-pinned registry image.

```sh
target/release/patchrocket inventory scan-image LOCAL_IMAGE_REFERENCE
target/release/patchrocket inventory --postgres DSN_FILE scan-registry \
  REGISTRY/IMAGE@sha256:DIGEST --platform linux/amd64 --repository REPOSITORY_ID
```

Local image scans resolve the reference to an immutable image ID before queueing. Set an optional Docker context with `--context`. For private registries, configure a pull credential for the registry host under **Settings → Registry images**. Registry registrations are distinct by platform. The optional repository ID records a build-source link.

Use `inventory docker --context NAME --label LABEL --repository REPOSITORY_ID` for direct Docker discovery on SQLite or PostgreSQL. All three options are optional. Saved Docker host connections in Settings work with either database.

`inventory linux-ssh user@host --credential MANAGER:REFERENCE` saves a host and queues inventory. `inventory scan-linux-ssh user@host` queues a package vulnerability scan with the saved credential. To collect containers from the same host, enable Docker inventory under **Settings → Linux hosts**, collect the Linux inventory, then choose **Collect Docker inventory** or run `inventory docker-ssh user@host`. Configure direct Docker access or non-interactive sudo for that host in Settings.

For Rocky Linux 9, AlmaLinux 9 and RHEL 9, enable **DNF update candidates** for a Linux host and collect inventory. Open **View DNF update candidates** to compare installed versions with candidates from the host's enabled, cached DNF repositories. The report shows the candidate repository and inventory time. It uses DNF's cache-only upgrade query, so refresh the repository metadata through your existing host management workflow. An unavailable cache is shown separately from an empty result. Select **Simulate** to resolve one pinned candidate against the host’s live RPM database and cached repositories. PatchRocket records incoming and outgoing packages and the operator in Audit. This uses the host’s Python DNF 4 bindings and runs without transaction hooks or package downloads. Enable **DNF update approvals** on the host to approve an exact single-package simulation. The approval records the inventory snapshot and pinned SSH configuration, and can be revoked from the same report. Approval records are available in Audit. Use **Apply approved DNF update** to queue the install. The worker rechecks the approval, re-resolves the exact transaction and installs the pinned RPM. Return to the host review for progress and use **Refresh DNF status** while it is queued or running. The host needs Python DNF 4, the repository metadata and RPM available to DNF, and root or managed noninteractive sudo. The RPM must carry a valid signature from a key already trusted by the host. PatchRocket checks the artifact SHA-256, rejects additional package changes, and consumes the approval when the install is queued. A worker that recovers an interrupted install asks for installed-version verification before another approval can proceed. Use **Verify installed DNF version** to check the RPM database in a separate SSH session and record the result. When the host’s most recent DNF execution is a verified upgrade, choose **Simulate DNF rollback**. The previous version must still be available in the original repository. Review and approve the separately resolved downgrade, apply it, then use **Verify installed DNF version**. PatchRocket links the rollback to the original execution in Audit.

Use **Settings → Linux hosts → Maintenance schedules** to save a named UTC schedule and select it when preparing APT or DNF batches. Each batch keeps the selected name, revision, and dates. Edits and archiving affect future selections. Audit records schedule changes and the revision used by each batch.

Set a **Pull request merge schedule** on a managed repository in **Settings → Connections**. PatchRocket requests a provider merge only while every configured window for that canonical repository is open. The rule applies to PatchRocket merge requests. Provider-side merge and GitOps reconciliation still follow their own controls, and PatchRocket can check merge status and runtime evidence outside the window.

ZIP activation and rollback authorization also accepts a saved schedule, including ZIPs staged over FTPS. Expand **Maintenance window** before authorizing the release. Both dashboard activation and its pipeline command check the saved revision before contacting the host. Runtime verification can run after the window closes.

APT batches also support up to eight additional weekly UTC windows. An APT plan still needs a current approval for the exact transition. Use **Refresh package plan** if a plan expired and a later occurrence remains, then review and approve the new simulation during an open window.

Use **DNF fleet changes** in Linux host Settings to queue 2 to 25 individually approved changes. The list follows the host filters, including Ansible groups. PatchRocket checks every selected approval before queuing the batch and rejects duplicate SSH registrations of the same machine. The batch links to each host's execution and verification history in Audit. Workers handle the individual jobs using their existing concurrency. [DNF command reference](https://dnf.readthedocs.io/en/latest/command_ref.html)

Open **DNF batch history** from the saved Linux hosts list or from any batch. It shows the operator, packages, and host progress for each rollout and recovery batch. Open a row for per-host evidence and controls.

For a staged rollout, choose a **Canary host** with a systemd service or HTTP health check configured in Linux host Settings. The selected hosts must share the same distribution, release, exact package transition, and signed RPM content. Verify the canary’s installed DNF version to queue a fresh inventory check. Use **Collect inventory** to retry the check if the host was busy or health has recovered. Peer jobs wait until the new inventory identifies the same machine and every configured canary check passes. The peer execution shows its hold reason, and Audit records the canary evidence that allowed the job to start.

Set **Hosts per wave** to limit the number of hosts in each ordered group. PatchRocket sorts the hosts by SSH destination and puts any canary in a wave of its own. Every later wave waits until all earlier hosts have their approved installed versions verified and fresh inventory from the same machines. Verification queues inventory for each wave host. Any configured systemd or HTTP checks must also pass. The host execution links to the earlier host that needs attention, and Audit records the earlier execution and observation used to release the wave.

**Simultaneous DNF installs** caps installation across all workers in a batch. New batches default to one install at a time and allow up to 25. An install with an unconfirmed outcome keeps its slot until independent verification resolves it. The batch page shows how many slots are in use.

Enable **Verify installed versions automatically** when submitting a batch to let the worker run a separate pinned SSH version check after installation. Automatic verification records the observed version in Audit and uses the same inventory and health checks as manual verification. If the check cannot confirm the approved version, use **Verify installed DNF version** to retry it.

Open the batch to see each host’s execution and current hold. **Pause DNF batch** holds jobs that have yet to start. **Resume DNF batch** returns those jobs to the normal approval, wave, and maintenance-window checks. Jobs that already started can finish, and Audit records the operator and time of each pause or resume.

Use **Cancel queued changes** to end the remaining work in a batch. Changes already started can finish and still need verification. Audit records who cancelled the batch and which executions were cancelled. To run a cancelled change later, obtain fresh approval and queue it again.

After the source batch’s installs have resolved, select its verified hosts and choose **Prepare DNF rollback**. Workers simulate restoration of the previous version independently on each selected host. Open each host to review and approve its rollback. Return to the source batch, select the approved rollbacks, and queue a linked recovery batch. Recovery runs one host at a time and requires independent version verification and fresh inventory with passing configured health checks before moving to the next host. Automatic verification is selected by default and can be turned off at submission.

Set an optional **Maintenance window** to restrict when workers can start DNF jobs. Enter both times in UTC and choose up to eight additional weekly windows. Work still queued after a window closes waits until the next repeat. Queued jobs expire after the final window closes, and running jobs can finish after a window ends. Batch and host views show the schedule, and Audit records the window used for dispatch.


Set the host's **Release ZIP path** under **Settings → Linux hosts**. In the host editor, choose **Stage a release ZIP**, select the file and transfer method, and enter the expected SHA-256. From CI, use the Linux host connection ID from `inventory connections`.

```sh
patchrocket inventory stage-ssh-archive CONNECTION_ID RELEASE.zip PIPELINE_SHA256
```

The SSH account needs write access to the release directory and the Linux host needs `head`, `mktemp`, `sha256sum`, `stat`, and `ln -T`. Before staging, configure the loopback **HTTP health URL** and have the application report the SHA-256 of the ZIP it actually loaded through the **Release checksum HTTP header** (default `X-Release-SHA256`).

The CLI accepts a nonempty ZIP of up to 128 MiB and checks it against the pipeline digest. With an assigned Linux worker, PatchRocket queues the upload and checks the digest again on the worker before transfer. The CLI returns the job ID. Each host can hold one queued upload of up to 128 MiB, with up to 512 MiB across the installation. PatchRocket deletes the queued bytes when staging finishes, an administrator cancels the upload before its first claim, or the host is removed.

In **Stage a release ZIP**, check whether the upload is queued, claimed, or waiting to be reclaimed after an interruption. **Inspect ZIP staging worker** opens the recorded worker in Queue. If that worker is offline and the upload is still unclaimed, an administrator can select **Cancel queued ZIP upload**, save a new worker assignment, and upload the ZIP again. The host editor links to the cancellation in Audit, which records who canceled the upload, the job ID, and the digest.

When a worker reclaims an interrupted upload, it checks the staged file over pinned SSH. For FTPS it also checks the upload's inbox file if the staged file is absent. A matching staged file is recorded in Audit. A matching inbox file is staged over SSH and recorded in Audit without another FTPS upload. If both files are absent, the worker transfers the ZIP normally. A conflicting file or an SSH check failure stops the retry. If the inbox contains an unverifiable file, follow the staging failure link to Audit and use the recorded filename to locate it in the configured inbox.

PatchRocket transfers the archive into the owner's private `.patchrocket-staging` directory beside the live ZIP, checks the remote bytes, and saves it under its digest. The host editor links to staging results in Audit. Compare the staged digest against CI and, if needed, select **Collect current ZIP checksum** to refresh the live ZIP checksum. If the checksums differ, an administrator can authorize activation. Each host can have one active authorization, which records both checksums and the reviewed settings. Choose **Activate approved ZIP** in the host editor, or use the authorization ID from CI.

```sh
patchrocket inventory activate-ssh-archive CONNECTION_ID AUTHORIZATION_ID
```

Activation requires a writable regular live ZIP, a writable parent directory, and Linux tools with `cp -pT`, `mv -fT`, and `flock`. PatchRocket checks the pinned SSH connection, compares the live and staged checksums with the authorization, saves a checked rollback copy in the staging directory, and atomically replaces the live ZIP. If SSH disconnects during activation, rerun the same authorization to reconcile the result. With an assigned Linux worker, the dashboard and CLI queue the authorization for that worker. The CLI returns the job ID, and the host review shows pending execution, a hold with its Audit link, or the activation receipt. The receipt confirms which ZIP is on disk. After the application loads the release, choose **Verify running release** in the host editor or use the activation audit ID from CI.

```sh
patchrocket inventory observe-ssh-archive CONNECTION_ID ACTIVATION_AUDIT_ID
```

For a host with an assigned Linux worker, verification waits for that worker. The CLI returns the queued job ID, and the host review shows when evidence is available. The runtime check also follows the assignment after a rollback.

This separate SSH request verifies the live ZIP, a successful HTTP response, the runtime checksum header, and the systemd service if configured. A missing or mismatched runtime checksum keeps the release unverified, even with HTTP 200. Both outcomes appear in Audit and in the host's staging review. After a newer activation or rollback, verify the current receipt. The previous observations remain in Audit.

To restore the previous release, open the active ZIP's staging review and choose **Authorize ZIP rollback**. The approval authorizes the checked backup from the most recent activation. It can be revoked until used. Choose **Run approved rollback** in the host editor or run the pipeline command shown there.

```sh
patchrocket inventory rollback-ssh-archive CONNECTION_ID AUTHORIZATION_ID
patchrocket inventory observe-ssh-archive CONNECTION_ID ROLLBACK_AUDIT_ID
```

Rollback refuses changed live bytes or a changed backup. After the application loads the restored release, choose **Verify restored release** in the host editor or pass the rollback audit ID to the pipeline observer.

Use `inventory kubernetes CONTEXT --namespace NAMESPACE` to save a scoped connection and queue discovery in one command. `inventory kubernetes-all CONTEXT` explicitly requests all namespaces. Both accept `--credential MANAGER:REFERENCE` to use managed kubeconfig credentials. `inventory kubernetes-refresh` queues saved connections and adopts previously inventoried unmanaged namespace scopes. Set the optional repository association under **Settings → Kubernetes clusters** or pass `--repository REPOSITORY_ID` for direct namespace discovery.

Kubernetes discovery uses the named context and namespace to read controllers, ReplicaSets, and Pods. Source association records the operator’s mapping from observed images to a repository. Check the scope before attaching a repository to all images returned by a Docker label or namespace.

Composer scans use the committed `HEAD` manifest and lockfile. A patch job uses that same commit and requires a PHPUnit configuration plus a PHPStan configuration. Worker containers use a read-only root filesystem, resource and time limits, no Docker socket, and a writable scratch copy during Composer dependency resolution. Verification mounts the candidate read-only and disables network access. Set `WORKER_IMAGE` to a trusted local worker image if the project requires a different PHP runtime or toolchain.

The resolver defaults to `WORKER_RESOLVER_NETWORK=none` for the offline fixture. For external packages, set it to a dedicated Docker bridge network with egress to the package sources your organization permits. Keep private service routes and credentials outside the worker environment.

For FTP-based delivery, expand **FTPS archive staging** in the Linux host editor. Set the FTP directory URL, its corresponding Linux inbox path, and a managed credential containing `username`, `password`, and optionally a PEM `ca_certificate`. The FTP account needs permission to upload and the SSH account needs permission to read and remove files in the inbox. Use a dedicated inbox. The pipeline runner needs curl with FTP and TLS support.

```sh
patchrocket inventory stage-ftps-archive CONNECTION_ID RELEASE.zip PIPELINE_SHA256
```

Use an `ftp://` directory URL ending in a slash for explicit TLS. PatchRocket requires TLS for the FTP connection and transfer and verifies the server certificate. It sends a uniquely named upload, then uses pinned SSH to check the uploaded bytes and promote the ZIP into the private staging directory. Approval, activation, rollback and health verification use the same commands as SSH staging. A failed transfer can leave a partial upload in the inbox, which never becomes eligible for activation.

Use **Test reference** before saving to validate the draft directory URL, Linux inbox path, and managed FTPS credential including any supplied PEM CA bundle. Staging checks network access and TLS trust.

Dashboard staging checks the saved host settings and looks for SSH on the dashboard server's PATH before accepting an upload. FTPS also checks for curl. A pipeline running the equivalent CLI commands needs these tools on the pipeline runner.

For a ZIP you intend to activate, save the HTTP health URL before staging. The upload form shows the last observed live ZIP checksum and when it was collected. Use **Collect current ZIP checksum** to record or refresh that baseline before uploading.

### Docker base updates

For a finding with a traced Dockerfile, use **Prepare patch** on the finding page to queue a Docker base update. Choose the source branch and an immutable replacement. The nginx overlay workflow also takes the local Node builder image ID. PatchRocket can prefill inputs from a previously verified plan with the same fix version and platform.

From the Rust CLI, queue a finding from a scanned image with a traced source, and supply its branch and immutable replacement. The example uses PostgreSQL. For SQLite, replace `--postgres DSN_FILE` with the database path in each command.

```sh
target/release/patchrocket change --postgres DSN_FILE queue FINDING_ID --strategy=docker-base \
  --repository=REPOSITORY_ID --base=BRANCH --current=EXISTING_BASE --fixed=REPLACEMENT_AT_SHA256
target/release/patchrocket worker --postgres DSN_FILE
target/release/patchrocket change --postgres DSN_FILE patch CHANGE_ID > candidate.diff
```

Review the candidate in the dashboard. Build the approved revision through your trusted build system. Record its patch SHA-256 in the image label `org.patchrocket.patch-sha256`, plus `org.patchrocket.base` for a base-image change. For a Composer upgrade also set `org.patchrocket.candidate-sha256` to the verified lockfile hash and `org.patchrocket.lock-path` to the absolute lockfile path in the image. PatchRocket treats build labels as operator attestations and scans the resulting image independently.

For a traced npm module using the nginx binary overlay, pass `--base=main --nginx-overlay` and a digest-pinned `--fixed=docker.io/nginx/nginx-unprivileged:VERSION-alpine@sha256:INDEX_DIGEST`. Configure the Node-capable worker image and the source repository’s managed Git reference under **Settings → Connections**. PatchRocket checks the traced Jenkinsfile, builds the module and image locally, and verifies the selected nginx advisories with Trivy.

To publish the approved image patch, use `target/release/patchrocket release --postgres DSN_FILE pr CHANGE_ID --connection=CONNECTION_ID --base=main`. Store a Bitbucket repository access token in an HTTPS Git credential bundle with username `x-token-auth`. PatchRocket rechecks the remote base and opens a ready pull request.

### Upstream images in infrastructure repositories

For an image that a Kubernetes Deployment pulls directly, register the GitOps or infrastructure repository and its observed cluster context, then scan the repository. When PatchRocket can trace the running container to one static Deployment YAML field, **Prepare patch** on its finding offers an infrastructure image update. Supply a replacement digest from the same upstream image repository. The worker verifies the image platform and rescans the digest for the selected advisory before generating a one-field YAML patch.

Open the image from the running container and scan that observed asset to retain its workload trace. If several deployment mappings match, the finding links administrators to those mappings for review. After approving the generated diff, commit it through your GitOps repository and use **Verify rollout** on the remediation after the reconciler applies it.

For a managed HTTPS deployment repository, configure its connection and credential in **Settings → Connections**. Set **Git branch** to track a specific ref, or leave it blank to follow the repository default. Each explicitly tracked branch has its own inventory and scan evidence. Preparation and independent verification fetch a temporary checkout and require its HEAD to match the scanned commit. If the branch advances, scan the new commit before preparing a replacement. For supported Git providers, use the traced repository and branch in the remediation’s pull request panel.

The verified patch can be reviewed and published to the traced infrastructure repo with the usual approval controls. After GitOps sync, select **Verify rollout** on the remediation with a managed Kubernetes connection for that namespace. PatchRocket verifies the image digest in all ready replicas. For one traced Deployment with a unique digest override in a local Kustomize overlay, PatchRocket can prepare the override update. The standard PatchRocket container includes `kubectl` for local rendering. If you run the standalone binary, install `kubectl` on the worker's PATH. Preparation and independent verification render the scanned commit before and after the edit, and require the expected digest change on exactly one Deployment container. Shared overrides and unsupported overlay inputs remain available for review through the finding's declaration links. For Helm pins, edit the infrastructure repository under **Settings → Connections** and map one Deployment container to a committed chart archive, its SHA-256, the shared values, and the environment pin file and key. Discover the repository after saving, and link it to the observed workload as deployment configuration if discovery does not already link it. The finding can then queue a patch using the committed chart and values. The worker checks the exact render change and upstream image evidence before review.

To review a proposed overlay change, render the baseline and candidate into local YAML files using your build pipeline, then compare them:

```sh
patchrocket compare-image-render baseline.yaml candidate.yaml
```

The JSON report lists image changes by resource, namespace, and container, along with added and removed resources and any other manifest changes. The command accepts files up to 1 MiB each and needs no cluster connection.

For CI, append `--expect-deployment-pin NAMESPACE DEPLOYMENT CONTAINER BEFORE_PIN AFTER_PIN`. Supply the exact rendered image strings with SHA-256 digests from the same upstream repository and use a fully qualified replacement. The command prints the JSON report and exits unsuccessfully if the requested Deployment container changes in any other way or if the render changes another resource, field, or image.

With `kubectl` available, compare two commits of a local Kustomize overlay directly:

```sh
patchrocket compare-image-render --kustomize /path/to/repository overlays/production BASELINE_COMMIT CANDIDATE_COMMIT
```

Use full commit IDs. PatchRocket renders each commit in a temporary directory with local resources, bases, and components and common built-in transforms such as image pins. Overlays with remote references, patches, generators, Helm, or custom transformers can use the two-file comparison with render output from their existing pipeline. The CI pin assertion works with either input form.

For a single-source Argo CD Application whose `spec.source.kustomize.images` owns the override, compare the two deployment commits against the same pinned source checkout. The PatchRocket image bundles matching standalone and kubectl Kustomize versions. Standalone installations need both tools on PATH. Queue lists the tools detected by each worker.

```sh
patchrocket compare-image-render --argo-kustomize deploy apps/shop.yaml BASELINE_COMMIT CANDIDATE_COMMIT source \
  --expect-deployment-tag production shop web registry.example/team/shop:BEFORE_COMMIT registry.example/team/shop:AFTER_COMMIT
```

Replace the commit placeholders with full Git IDs. The deployment commits must differ only in the selected Application file and one existing image override. The Application source must pin a full commit and use an explicit destination namespace. For digest references, use `--expect-deployment-pin` instead. For commit tags, registry and runtime checks still need to resolve the scanned digest and independently observe ready replicas.

To prepare a proposed digest replacement from one committed Application, run:

```sh
patchrocket prepare-argo-kustomize-pin deploy DEPLOY_COMMIT apps/shop.yaml source \
  production shop web registry.example/team/shop@sha256:BEFORE_DIGEST registry.example/team/shop@sha256:AFTER_DIGEST
```

The command also accepts a fully qualified image tag equal to the pinned source commit as its baseline. The command prints the patch after the isolated render proves the named container is the only change. Send the proposed patch through the configured registry checks, review, approval, and rollout evidence workflow.

To prepare through the dashboard, edit the GitOps repository in **Settings → Connections** and open **Argo Kustomize target mapping**. Select the saved source repository and enter the Application file and Deployment container in the configured Kubernetes context. Set the canonical HTTPS URL on a local source connection so PatchRocket can match the Application's repository. Rediscover the deployment repository and open a finding for the linked running workload. The worker checks the pinned source commit, renders the digest change, and verifies the replacement advisory evidence before sending the patch to approval. The repository connection links to the mapping's Operational Audit history.

For an Argo CD Application with one Git Helm chart and one external Git values source, prepare an edit to the Application's `image.tag` parameter:

```sh
patchrocket prepare-argo-helm-pin deploy DEPLOY_COMMIT apps/shop.yaml chart values \
  production shop web registry.example/team/shop:BEFORE_COMMIT registry.example/team/shop:AFTER_COMMIT
```

Pin the chart and values sources to full Git commits and use local checkouts whose HTTPS origins match the Application. The command renders the committed chart and ordered external values files in Helm client-side mode. It prints a patch only if the selected Deployment container makes the exact full-commit tag transition and every other rendered field stays the same. This profile supports one `image.tag` parameter, ordered files from the declared values alias, an optional Helm release name, and an in-cluster destination. Registry scanning and Kubernetes observations still supply the digest and runtime evidence.

When the image tag and external values come from the same commit, append `--advance-values`. The current tag must match the Application's values commit, and the proposed tag must be available as a commit in the values checkout. The command renders the candidate with that commit and updates both fields if the exact container image is the only rendered change.

To prepare from a finding, open **Settings → Connections**, edit the infrastructure repository, and expand **Argo Helm target mapping**. Select the saved chart and values repositories and enter the Application path, namespace, Deployment, and container. The selected Kubernetes context and repository subdirectory scope this mapping. Rediscover the deployment repository and open a finding for the linked container. Enter the replacement image with a full commit tag from the same registry repository. For a private registry, configure managed pull credentials in **Settings**. The worker checks both tags against their OCI revision labels, scans the candidate platform digest, and renders the exact Application edit. It advances the external values commit when the baseline tag and values commit match. The patch enters the normal approval workflow, with the chart and values commits available under **Operational Audit**. Runtime verification requires the approved tag and the scanned digest in every ready replica.

When the chart tracks a Git branch, the worker requires one saved Kubernetes connection covering the workload and Application namespaces. The live Application must be synced and healthy, and Argo CD must report the same ordered sources as the committed Application. The patch replaces the branch selector with the chart commit Argo CD actually compared. Publication and merge hold if that live evidence changes before dispatch. The rollout form uses the connection recorded during preparation and verifies the frozen chart commit as well as the running digest.

The PatchRocket container includes Helm, and Queue shows whether each worker can find it. For standalone installations, install Helm on PATH before comparing two environment pin files against one local chart package:

```sh
patchrocket compare-image-render --helm chart.tgz shop production generated-values.yaml baseline-pin.yaml candidate-pin.yaml
```

Use the chart package from your build or pull it by digest before running the check. The report records the SHA-256 of the compressed chart package. Add `--expect-chart-sha256 sha256:DIGEST` before `--expect-deployment-pin` to require the expected package bytes. Use the digest of the local `.tgz` or the OCI chart content layer. The OCI manifest digest identifies the enclosing manifest. PatchRocket renders both candidates from the same package and shared values, with the environment pin file applied last. The render uses Helm's client-side mode and includes CRDs. Append the same `--expect-deployment-pin` arguments to require a single exact deployment image change.

To generate a patch for a digest or digest-pinned image reference stored as a scalar in a committed values file, use `prepare-helm-pin`. This example selects the `shop` entry in the `pins` mapping:

```sh
patchrocket prepare-helm-pin chart.tgz "$CHART_SHA256" shop production ./keystone-deploy "$COMMIT" \
  generated-values.yaml production-pin.yaml pins/shop shop app "$BEFORE_PIN" "$AFTER_PIN" > candidate.patch
```

Use the `sha256:` prefix for the package digest and full image references for both pins. PatchRocket reads both values files from the specified commit and emits a patch after the local render confirms exactly the requested Deployment image change. Submit the patch through your normal review and deployment workflow.

If the chart archive is checked into the deployment repository, replace the first argument with `--committed-chart path/to/chart.tgz`. PatchRocket then reads the archive and both values files from the same commit, with the same package digest check.

### Standalone executable updates

Open **Standalone executables** in the dashboard. Register the installed executable path, the Linux host connection, the source repository, and the installed source commit. PatchRocket reads the file's SHA-256 locally or over the connection's managed SSH credential and records the source link. Use a registered repository root with both the installed commit and its descendant fixing commit available in the checkout.

Select a locally available builder image by ID or digest. The builder needs a POSIX shell, the toolchain, and the build dependencies. Configure committed build and test scripts and a repository-relative output path. Both scripts receive the output path as their first argument. The build must create an executable at that path. The test runs with a read-only workspace and both steps run offline. The fixing commit can change application code or dependencies while the configured build and test scripts stay at their reviewed versions.

Queue the fixing commit, then review the source diff and the build and test results in Remediations. Approve and download the executable for your normal deployment process. After installation, select **Verify installation** to compare the file at the registered host path with the approved SHA-256. PatchRocket records the installation evidence and advances the executable's linked source revision when the digest matches.

### Deployment bundles for hosts and base images

Use **Settings → Standalone executables → Delivery → Deployment bundle for hosts and base images**. Each profile belongs to one source repository and has a unique name within it. Create a profile for each compatible runtime, accounting for CPU architecture, libc, linked libraries, extensions and configuration. Registration only creates a source link. You can build before you have a host.

1. Choose the repository root and baseline Git commit. Set the immutable builder image ID or repository digest available on its assigned worker. That worker needs Docker and a checkout path visible to the daemon.
2. Enter the build and test script paths from the baseline commit. Both scripts receive the primary output path as `$1`, then additional outputs as `$2`, `$3` and so on. Each argument is relative to the checkout and starts with `./`. Both scripts run offline. The test receives a read-only workspace. The sandbox uses a fixed hostname and sets `SOURCE_DATE_EPOCH` to the fixing commit time.
3. Map each output to its intended absolute destination. Every output must be a newly created, regular executable. A bundle supports up to 32 files and a total archive size of 128 MiB. The optional **Base image digest** pins the generated Dockerfile to a reference such as `registry.example.com/runtime@sha256:…`. Leave it blank for host delivery or to supply `BASE_IMAGE` at image build time.
4. In **Standalone executables**, select **Queue verified build** and enter a descendant fixing commit. Review the patch, builder, destinations and checksums. The scripts must remain unchanged. An independent check rebuilds the entire archive and compares its digest and source patch. The repository approval policy applies.
5. After approval, an operator can download individual executables or the complete tar archive. **Settings → Operational audit** accepts the archive SHA-256 in **Target** and includes it in the approval and independent verification evidence and CSV.

Compare the archive SHA-256 with the approval before extracting it into an empty directory. From there run `sha256sum -c SHA256SUMS`. The archive contains only the mapped files under `rootfs/`, a Dockerfile, `manifest.json` and `SHA256SUMS`. The manifest identifies the source, builder and file digests. Executables in the archive have mode 0755. Set the executable bit when using an individual browser download.

For host delivery, pass the staged `rootfs/` tree to your rollout process. For an image, use the directory as the build context. Run `docker build -t runtime:reviewed .` for a pinned base or pass `--build-arg BASE_IMAGE=repository@sha256:…` for a pipeline-supplied base. Test the final image and publish it through your usual approval path. Consumers can share the resulting image digest. The archive digest identifies the payload. Image digests and per-target runtime observations remain separate. Downloading a bundle leaves the remediation at **Bundle approved** and does not change host inventory or verify a rollout.

#### PHP CLI and PHP-FPM example

The example [build script](resources/executables/php/build.sh) and [smoke test](resources/executables/php/test.sh) compile a minimal CLI and FPM runtime from a release archive. Adapt the configure flags, extensions and regression tests to your application before registering the baseline. The example uses a POSIX shell, GNU build tools, tar with xz, patch, sha256sum and strip. It assumes the source archive and toolchain are available offline.

Commit both scripts at the root of a recipe repository with `php.tar.xz`, its trusted hexadecimal digest in `php.sha256`, the expected PHP version in `expected-version` and an initially empty `fix.patch`. The fixing commit supplies a reviewed patch against the extracted source with `a/` and `b/` paths. Pin a builder matching the target platform. Use `dist/php` for **Output path**, `/usr/local/bin/php` for **Destination path** and the following line in **Additional executables**.

```text
dist/php-fpm /usr/local/sbin/php-fpm
```

The example checks the CLI and FPM version and executes a small CLI program. A backport can retain the original upstream version. Add a regression test that distinguishes the fixed behavior and exercise the real configuration in the destination image.

### Track a Bitbucket release

Open the published remediation and save **Release tracking** settings for the destination Deployment and container. Use a Bitbucket read credential for the PR and a managed Git read credential on the infrastructure repository connection. Configure Jenkins, Harbor, and Argo CD under **Settings → Delivery integrations**. Keep the credential bundles in a configured secrets manager.

For Jenkins, save the base URL, including a context path such as `/jenkins`, and a reference to a bundle with `server`, `username`, and `token`. Each release specifies its own job URL and can override the server credential with a bundle scoped to that exact `job`. For Kubernetes workload reads, set an AKS managed kubeconfig under **Settings → Connections**. It needs `get` on the target Deployment and `list` on ReplicaSets and Pods in the workload namespace.

Select **Check on next poll** in the release panel. The tracker can follow the merge commit or a later GitOps pin that Bitbucket confirms contains the merge. It checks that commit in Jenkins, verifies and rescans the Harbor digest, checks live Argo CD sync and health, and verifies ready pods against the Harbor digest. **Queue → Release trackers** shows the latest scheduled poll, the oldest due check, and recent tracker results. Open a tracker to review its evidence alongside the patch.

If the assigned worker is offline and you need to move the check, select **Pause** or turn off **Run scheduled release checks** in **Settings → Release polling**. PatchRocket cancels checks that are still unclaimed and records their job IDs in the release timeline, Operational Audit, and CSV export. Let any claimed work finish, update the connection's worker in Settings, then select **Resume on next poll**. The release panel shows the reason for a held check alongside the last recorded verification evidence.

For standalone automation, `target/release/patchrocket release --postgres DSN_FILE track CHANGE_ID` checks one unassigned tracker, and `target/release/patchrocket release --postgres DSN_FILE track-due` checks due unassigned trackers. Start the assigned worker for placed checks.

```sh
target/release/patchrocket change --postgres DSN_FILE stage CHANGE_ID REBUILT_IMAGE
target/release/patchrocket change --postgres DSN_FILE observe CHANGE_ID REPLACEMENT_CONTAINER
```

For Docker staging and observation from a machine without daemon access, append `--connection DOCKER_HOST_ID` to either command. The worker assigned in **Settings → Docker hosts** runs the check. The CLI returns the queue job ID and the remediation timeline shows the recorded outcome.

### Storage and scope

- Use `patchrocket bootstrap --postgres DSN_FILE` for a new PostgreSQL database or `patchrocket migrate --postgres DSN_FILE` to upgrade an existing installation.
- The dashboard binds to loopback in the quickstart and uses a local operator session with CSRF-protected actions. Keep the database, secret, and worker controls private to the operator. Run the console and worker as the same non-root user.
- By default the demo observes operator-run Docker rollouts. The fleet commands below support approved Docker transitions and read-only GitOps rollout verification. Host collection records packages and versions.

## Infrastructure expansion

Configure managed SSH credentials for Linux hosts, a kubeconfig source for Kubernetes, and registry pull credentials in **Settings**. Save the named targets before running these commands.

For a host PatchRocket cannot reach over SSH, open **Settings → Linux hosts → Import an offline snapshot**. Download the host collector, copy it to the Linux host, and run `sh host-inventory > host.tsv`. Upload that TSV with a stable host ID. Use the same ID for subsequent snapshots of that host. The confirmation links to the inventory asset and the import receipt in Audit.

```sh
target/release/patchrocket inventory --postgres DSN_FILE discover LINUX_CONNECTION_ID
target/release/patchrocket inventory discover KUBERNETES_CONNECTION_ID
target/release/patchrocket inventory scan-connection REGISTRY_CONNECTION_ID

# Export on the remote host and import on the PatchRocket host.
bin/host-inventory > host.tsv
target/release/patchrocket inventory linux-import stable-host-id --snapshot=host.tsv

target/release/patchrocket scan-schedule add ASSET_ID --minutes=60
target/release/patchrocket scan-schedule run-due
target/release/patchrocket scan-schedule list
```

The Linux collector supports APT, RPM with DNF or Zypper, APK, and Pacman. The offline collector is a single shell script and imports include the host capture time. Registry scanning uses Trivy remote mode and the operator's registry credentials. Register the platform-specific manifest digest when observing Kubernetes rollouts. The Rust worker dispatches recurring scans automatically and records scheduler activity. For a one-off dispatch, run `patchrocket scan-schedule run-due`. Pass `--postgres DSN_FILE` or `--sqlite DATABASE_PATH` immediately after `scan-schedule` to select the database. A dispatch queues scans for the Rust worker. **Queue → Scheduled vulnerability scans** shows the latest scheduler run and separate backlogs for assets and connections. Each scan uses a lease while it runs. A failed scan retains the last successful observation.

### Scan an AKS and Linux estate

Use a separate database so the synthetic demo stays out of live results. Save an authorized Kubernetes context with all namespaces or a selected namespace list in **Settings → Kubernetes clusters**. Configure the Linux host and its SSH credential in **Settings → Linux hosts**. Install the Rust worker with access to those targets.

```sh
target/release/patchrocket inventory --postgres DSN_FILE discover CLUSTER_CONNECTION_ID
target/release/patchrocket inventory --postgres DSN_FILE discover LINUX_CONNECTION_ID
target/release/patchrocket inventory --postgres DSN_FILE scan-connection LINUX_CONNECTION_ID
```

After discovery completes, queue the running-image scans.

```sh
target/release/patchrocket inventory --postgres DSN_FILE scan-running \
  --scope CONTEXT/NAMESPACE --registry registry.example.com --platform linux/amd64
```

Omit `--scope` to scan running images from the explicitly listed registries throughout the inventoried estate. Configure a scoped pull credential under **Settings → Registry images** for private registries. `patchrocket inventory scan-observed IMAGE_ASSET_ID` queues a scan against the existing runtime image asset. `scan-running` skips successful observations unless `--refresh` is set. In the dashboard, select an asset and use **All findings** to filter by severity or fix availability.

The Linux package scan reads OS release and the installed dpkg, APK, or SQLite RPM database over SSH. Trivy runs locally against a temporary snapshot with the detected distribution release. Docker inventory requires read access to the daemon through the configured account. The inventory does not elevate privileges. A host scan counts affected package/advisory pairs, so multiple installed kernel packages can contribute separate rows for the same advisory.

Register a repository or a committed application subtree with Composer, npm, or Go dependency metadata under **Settings → Connections**, then attach the appropriate relationship.

```sh
target/release/patchrocket inventory scan-connection REPOSITORY_CONNECTION_ID
target/release/patchrocket inventory link-repository IMAGE_ASSET_ID --repository REPOSITORY_ID --relationship source
target/release/patchrocket inventory link-repository WORKLOAD_ASSET_ID --repository GITOPS_REPOSITORY_ID --relationship deployment
```

Use `built-from` when build provenance is confirmed. A source association and a GitOps deployment link record distinct relationships. Subdirectory registrations support assessment and links. Repository findings describe the scanned commit and running-image findings describe the observed digest.

For Terraform and OpenTofu plan review, open the infrastructure repository asset and select **Review Terraform or OpenTofu plan** under **Infrastructure declarations**. An administrator can record the JSON fingerprint after confirming which repository and commit produced it. A pipeline with access to the PatchRocket database can check the exact reviewed JSON bytes and the current scan revision:

```sh
target/release/patchrocket inventory check-plan-review REPOSITORY_ASSET_ID GIT_COMMIT PLAN_JSON
```

Use `inventory --postgres DSN_FILE check-plan-review ...` for PostgreSQL, or `inventory --sqlite DATABASE_PATH check-plan-review ...` for a non-default SQLite database. A match returns the audit ID, actor, time, repository, commit, and JSON fingerprint. The browser opens the exact audit receipt after recording a review or authorization. Expand **Pipeline handoff** for the receipt ID and the check command with the recorded repository, commit, and target where applicable. A missing match exits unsuccessfully. Keep apply authorization and runtime verification in the deployment workflow.

To require PatchRocket authorization before apply, expand **Authorize apply for a pipeline target** during plan review. Choose the saved binary plan and enter the pipeline's target identifier, such as a workspace or environment name. Configure the pipeline to export JSON from the saved plan and require a successful authorization check immediately before applying that same file:

```sh
target/release/patchrocket inventory check-plan-authorization REPOSITORY_ASSET_ID GIT_COMMIT PLAN_JSON SAVED_PLAN PIPELINE_TARGET
```

The check matches both files, the target identifier, and the current repository scan. Pass the resulting authorization audit ID to `record-plan-apply`. The pipeline is responsible for connecting that identifier to its configured workspace and backend.

To make authorization mandatory for a repository, enable **Require infrastructure apply authorization** under **Settings → Policy and rollout**. PatchRocket then requires the authorization check for that repository and rejects new apply reports that reference only a review. Policy history records the change, and exact retries of existing apply reports retain their original audit IDs.

To withdraw an authorization before apply, open **View apply authorizations** on the infrastructure asset and select **Revoke authorization** on its audit entry. The pipeline check rejects all existing authorizations with that exact scope. A subsequent authorization can restore eligibility, and audit retains earlier reports and observations. Submitting a revoke form for an already-revoked authorization reopens the existing revocation receipt and preserves any replacement authorization.

To have PatchRocket run the apply from an initialized pipeline checkout, use:

```sh
target/release/patchrocket inventory run-plan-apply REPOSITORY_ASSET_ID WORKDIR SAVED_PLAN PIPELINE_TARGET PIPELINE_RUN_ID
```

The command defaults to OpenTofu. Pass `--engine terraform` for Terraform. Run from the registered Git scope with the pipeline's workspace, backend, and provider credentials configured. PatchRocket reads the checkout commit, copies the saved plan to a private temporary file, exports and checks its JSON, and applies that same copy. The audit start record reserves the repository and run ID. PatchRocket checks the authorization and scan revision again when reserving the run. A revocation recorded before reservation blocks the apply. A run that already reserved its start can still record its result. If the runner is interrupted, review that start record and the backend state before starting another run. A normal completion records the apply report automatically. A failed managed apply records the exit code or engine launch failure in its audit receipt. Provider output stays out of the report.

For a rollback, create a fresh plan from the desired rollback revision against the current backend state. Review and authorize it for the original pipeline target, then pass `--rollback-of ORIGINAL_APPLY_AUDIT_ID` to `run-plan-apply`. The start, result, and infrastructure asset link back to the original apply report. Run the independent observation again after the rollback.

After the configured pipeline attempts the apply, report its outcome with the audit ID returned by the pre-apply check:

```sh
target/release/patchrocket inventory record-plan-apply REVIEW_AUDIT_ID PLAN_JSON PIPELINE_RUN_ID succeeded
```

Use `failed` when the apply fails. Use a repository-unique pipeline run ID and the same plan JSON bytes. Repeating an identical report returns the original audit ID. **View reported applies** opens these pipeline reports from the infrastructure asset.

For a standalone Docker container created or changed by the plan, discover the container through **Settings → Docker hosts**. Run the independent check from a PatchRocket host with access to the recorded Docker context's Unix socket:

```sh
target/release/patchrocket inventory observe-plan-docker APPLY_AUDIT_ID PLAN_JSON RESOURCE_ADDRESS CONTAINER_ASSET_ID
```

Use the audit ID from the successful apply report, the exact reviewed plan JSON, and the full plan resource address. The plan must specify the container name and a Docker image ID in `sha256:` form. PatchRocket reads the live container by ID in its recorded context and checks that it is running the planned image and passes its configured Docker health check, if present. **View Docker observations** opens this evidence from the apply report. Each observation covers the selected container at the time of the check. A check that cannot confirm the runtime exits unsuccessfully and returns an audit receipt. The infrastructure asset shows verified and unconfirmed resources based on the latest check for each resource. The history link retains all observations.

For a pure delete, pass the container asset discovered before applying the plan. PatchRocket matches the plan’s original name and full container ID against the recorded asset, then requires successful Docker listings to confirm both the ID and name are absent. A stopped container or a replacement using the same name holds verification.

For create, update, and replacement plans with published ports, the check compares each planned container port, protocol, and host IP against the live Docker bindings. Fixed host ports must match exactly. For automatic allocation, Audit records the host ports Docker assigned.

When the reviewed plan specifies a Docker health probe command, PatchRocket checks that Docker is using that command and reports it healthy. An explicit `NONE` requires the probe to be disabled. Audit records the result without the probe command or its arguments.

### Go module remediation

Register a local application checkout with a committed root `go.mod` and `go.sum`. Select a direct dependency with a stable fix. Vendored sources, replacement directives and multi-module workspaces require a separate build process. Under **Settings → Policy and rollout**, allow **Go modules** in the repository policy and select a compatible Go worker image under **Fleet policy**. If the image field is empty, the normal worker image must contain Go. The selected image must be available locally on the worker. Use **Settings → Connections** to select the sandbox resolver network.

Queue a finding from the dashboard or use `patchrocket change queue FINDING_ID --strategy=gomod`. PatchRocket resolves the selected version, tidies the module and checks the resulting files. It downloads dependencies with the resolver network, then verifies modules and runs `go test -mod=readonly -count=1 ./...` in a network-isolated sandbox with read-only project files. It rescans the candidate before requesting approval. Independent verification reconstructs the patch against the scanned commit and repeats the checks. Review all transitive dependency changes in the diff.

For Docker staging, preserve the verified `go.sum` in the rebuilt image and supply the candidate, patch and lock path labels described below. Trivy must identify the affected module in a compiled Go binary.

### npm remediation

Use a single-package Node.js project with `package-lock.json` v2/v3, a direct affected dependency, and a real `npm test` script. For a standalone package inside a larger local repository, set **Repository subdirectory** under **Settings → Connections** to the directory containing both package files. The worker tests only the committed subtree and records repository-relative paths in the patch. Projects that rely on a parent workspace lockfile need a separate workflow.

Configure the Node worker image and resolver network under **Settings → Connections**. For initial setup or automation, the equivalent CLI operation is `patchrocket inventory worker-settings patchrocket-node-worker:local patchrocket-resolver` with an existing Docker bridge named `patchrocket-resolver`. When the worker runs inside Compose and uses the host Docker socket, bind a private writable scratch directory at the same absolute path on both sides and set the worker’s `TMPDIR` to that path so Docker can mount the candidate.

Build the Node worker image after building `patchrocket-worker:local`. Scan the repository and queue the finding.

```sh
docker build -f tools/node-worker.Dockerfile -t patchrocket-node-worker:local .
target/release/patchrocket change queue FINDING_ID --strategy=npm
target/release/patchrocket worker
```

Use `--postgres DSN_FILE` before the action to target PostgreSQL. Review the diff for companion packages released in step with the affected dependency. PatchRocket can update direct adapters in the matching npm scope when their locked versions and peer requirements track the affected version.

The worker resolves the lockfile and installs dependencies with lifecycle scripts disabled. The explicit test script runs with a read-only candidate and no network. For Vite, the test container mounts temporary caches at `node_modules/.vite` and `node_modules/.vite-temp`. The dependency rescan must observe the fixed version with the target advisory absent. npm changes use the same image labels as Composer changes, with the hash and absolute path of `package-lock.json`.

## Approval, release, and rollback

A repository can restrict strategy names and require a separate reconstruction of the candidate before approval.

In **Attempt summary**, an administrator can assign an enabled operator or administrator by username. Clear the username to unassign the attempt. The owner appears in Overview when the attempt needs attention. Use **Remediations → Filter options** to find assigned attempts, unassigned attempts, or a specific owner. **Settings → Audit** records who changed the assignment.

The remediation review updates automatically while a candidate is being prepared or independently verified. When independent verification is required, open the remediation and click **Queue independent verification** under **Approval**. A job worker reconstructs the candidate and records its checks on the execution timeline. An administrator can then review the outcome and approve the candidate if it passes.

Search the execution timeline for check names, outcomes, or verification output across all pages. **Copy timeline link** keeps the current filters and page. An event link opens its page and expands verification output by default when available. The timeline remembers which outputs you expand or collapse while paging and searching during the review.

The **Remediation plan** shows the recorded version or source changes and any available artifact digests. Open **Original finding** to review the finding that started the attempt. **Back to plan** returns to the same link with the timeline filters and the attempt’s list context intact.

```sh
target/release/patchrocket policy configure REPOSITORY_ID --allow=composer --allow=npm --allow=gomod --allow=docker-base --independent
target/release/patchrocket policy verify CHANGE_ID
target/release/patchrocket change approve CHANGE_ID
```

Remediation and policy commands use `var/patchrocket.db` by default. Pass `--sqlite DATABASE_PATH` or `--postgres DSN_FILE` before the action to select another store. **Show** prints the recorded status, **patch** writes the saved diff, and **retry** queues a linked attempt using the recorded source evidence. Independent verification applies the same checks and approval rules as the dashboard.

Run independent npm verification with the same Node-enabled worker image and resolver network. The approved candidate stays bound to its source commit and patch hash.

### GitHub and GitOps

After verification, publish a ready PR with recorded check results, source commit, and patch digest from the remediation dashboard. Select a repository connection configured under Settings and its base branch. After reviewing the evidence, approve the change and click **Merge verified PR**. Repository reviews and branch restrictions still apply, and deployment success requires separate runtime observation. Existing drafts are updated with evidence and marked ready when republished. The Rust CLI uses the same repository connection and verification evidence. The destination branch must still point to the scanned commit. A repeat invocation reuses the matching branch and open PR.

```sh
target/release/patchrocket release pr CHANGE_ID --connection=CONNECTION_ID --base=main
```

For a split installation, choose the repository’s **Discovery and scan worker** under **Settings → Connections**. Publishing from the dashboard or CLI then queues work on that installation. The CLI reports a queued status and job ID, and the remediation page shows the publication result and a link to the worker. The worker needs Git and access to the repository, its provider API, and the configured secrets manager. **Check merge status** also queues on the selected repository worker and reads the provider result. Use **Refresh merge check** in the remediation to see the outcome. **Merge verified PR** also queues on the assigned worker. The worker checks approval and any configured maintenance window before sending the merge. Open the queued merge in **Queue** to inspect its status, or cancel it from the remediation before dispatch.

For a GitOps-managed Kubernetes deployment, publish the rebuilt image and make its registry digest available in the local Docker image metadata before staging. In the remediation’s **Runtime verification** panel, authorize the saved Kubernetes connection, discovered namespace, Deployment, container and staged image reference. Existing staged rebuilds need this authorization before the CLI can verify them. Generate a pinned Deployment to review and submit through your GitOps repository. Keep the previous manifest in Git for rollback.

```sh
target/release/patchrocket release manifest CHANGE_ID --manifest deployment.yaml \
  --container app --image REGISTRY/IMAGE@sha256:DIGEST > candidate.yaml
target/release/patchrocket release observe-kubernetes CHANGE_ID \
  --connection CONNECTION_ID --namespace NAMESPACE --deployment APP \
  --container app --image REGISTRY/IMAGE@sha256:DIGEST
```

After target authorization, the input manifest must declare the authorized Deployment name and namespace. Pass the authorized container and staged image reference to the export command. The Kubernetes observation requires the authorized connection and target, the declared replacement, and all owned replicas to be ready at that digest. Reauthorize the target if the deployment scope, connection configuration or staged scan changes. The GitOps reconciler applies the reviewed manifest.

After your reconciler syncs the reviewed revision, select **Verify rollout** in **Runtime verification** or run the observation command from CI. If the Kubernetes connection has an assigned worker, either entry point queues a check there. Refresh the worker check in the panel to see the result. The assigned worker needs kubectl and read access to the target namespace. A rollout can report success while an old Pod is still terminating. PatchRocket keeps the remediation in monitoring in that case. Repeat the observation after the old replica exits. The panel shows the recorded result and links to the audit evidence.

Cancel a pending Docker rollout before authorizing a Kubernetes target. To switch a stage back to Docker before verification completes, revoke the Kubernetes authorization in **Runtime verification**. PatchRocket records the revocation in audit.

### Docker rollout

Administrators can limit an Operator’s dashboard staging and verification under **Settings → Users → Docker deployment access**. Add the permitted repository and saved Docker host pairs. The user editor shows each saved pair by name. Remove a pair and save to revoke it and require the Operator to sign in again. The remediation page requires a saved target for scoped operators. An empty set blocks Docker staging and verification for that account. The grant applies to the Docker actions on the remediation page.

Queued staging and verification from a local or linked dashboard account recheck that account before accessing Docker and before recording a result. After an account change, a held request shows its reason in Queue and the remediation timeline. Submit a new request from an authorized account. The same recovery applies to older queued requests that lack a verifiable requester.

New staging and verification jobs wait for a worker that supports these authorization checks. Update the assigned worker with the dashboard so it can process those jobs.

For PostgreSQL, pass `--postgres DSN_FILE` immediately after `release`. For a custom SQLite database, pass `--sqlite DATABASE_PATH`.

Provision two containers for the same service with `org.patchrocket.service=SERVICE` and health checks. The previous container must be healthy. The replacement must use the staged digest. Both containers must be able to run side by side without conflicts over ports or state.

```sh
target/release/patchrocket release deploy CHANGE_ID PREVIOUS_CONTAINER REPLACEMENT_CONTAINER
target/release/patchrocket release rollback CHANGE_ID
```

Append `--connection DOCKER_HOST_ID` to `release deploy` or set `connection_id` on MCP `deployment_rollout` to queue a target check on the assigned worker. The swap becomes due as soon as the worker verifies the pair. For a maintenance window or canary dependency, use a rollout schedule. The rollout waits for the new container to become healthy before stopping the previous one. Rollback starts and checks the retained previous container before stopping the replacement. Add `--connection DOCKER_HOST_ID` to queue rollback on the worker for a saved host that matches the recorded daemon and context. The command returns `rollback_queued` and the queue job ID. Use the remediation timeline to see the observed outcome. Running a container and switching traffic are separate operations. If a load balancer routes requests, provision that behavior as part of the deployment.

## Fleet planning

### Fleet campaigns

Use **Fleet → Campaigns → New campaign** to review work before dispatch. Administrators can create and run campaigns. Accounts with unrestricted audit access can inspect the records. Each campaign retains its original scope, review decisions, attempts and individual outcomes. Open a member to review its patch and evidence. **Download audit record** includes the campaign history, checks, approvals, publication receipt and observed runtime evidence as JSON.

**Dependency update** selects one package across up to 100 repositories. PatchRocket combines active, fixable advisories for the same source, ecosystem, project, installed version and package. It selects the highest of their minimum stable fixes. The worker must pass the project checks and clear every selected advisory on rescan. Existing matching changes are reused. Each distinct project revision retains its own review. A changed selection requires another preview. **Retry failed preparations** creates linked attempts only where the original evidence still matches.

To run this preparation on a schedule, open **Settings → Policy and rollout → Fleet policy**. Choose a package, explicitly select repositories, choose an interval and enable recurring preparation. The worker checks active findings from the latest scans. Configure recurring scans separately under **Settings → Scanning**. Scheduled preparation starts disabled and never approves, publishes or deploys a change.

**Grouped GitOps pull request** combines approved image pin changes to distinct files in one repository, branch, revision and cluster context. By default, each namespace is independent. In **Fleet policy**, an administrator can give a shared approval group a name, select its deployment repository and cluster context, then list the exact namespaces that can ship together. Keep environments with different rollout requirements in separate groups. A namespace may belong to one group per repository and context.

Review the selected changes, create the campaign, choose the managed repository connection and select **Publish grouped pull request**. The assigned worker rechecks every patch digest, passing checks, approval, applicable mapping and policy. All changes must use the same worker route. PatchRocket applies the combined patch against the verified base and opens one GitHub or Bitbucket pull request. The branch and history identify the campaign. The worker records the provider-confirmed head for each member. Use the repository's merge process for this grouped pull request. No individual change can authorize a grouped merge. Observe each affected Kubernetes deployment through its remediation to record runtime verification.

**Docker rollout** uses individually approved and staged images on discovered hosts with assigned workers. Select targets in order and supply each current and replacement container. Under **Fleet policy**, set the canary count, subsequent batch size and total number of allowed failures. A new campaign snapshots these limits. Dispatch the canaries, then start each successive batch after reviewing the preceding outcomes. Every canary must be healthy at the staged digest. An unfinished target or an exceeded failure limit holds further batches. Failed target checks can be retried. **Roll back deployed targets** queues rollback through the recorded host and retained container for verified deployments and stops further batches. Check the per-target history for rollback evidence.

For automation, run `patchrocket fleet campaigns [PAGE]` for status and eligible inputs. The command `patchrocket fleet campaign REQUEST.json` accepts the same actions as the dashboard. For example, preview a dependency update with this request.

```json
{
  "action": "preview",
  "mode": "dependency",
  "package": "example.org/db",
  "repositories": ["REPOSITORY_ASSET_ID"]
}
```

Check the proposed members and their revisions. To submit, set `action` to `create` and add the returned `review` value to the same request. Replaying a matching request returns the existing campaign. To retry failed preparations, send `{"action":"retry","id":"CAMPAIGN_ID"}`.

### Advisory reports and plans

Open **Fleet** or run `target/release/patchrocket fleet report`. The report groups advisories by ecosystem and package, counts running containers whose observed image matches a finding by inventory record or digest, shows associated repositories, and aggregates monthly remediation outcomes. Shared dependencies come from SBOM package identifiers. The priority order uses severity, observed running exposure, and whether a fix is available.

In **Fleet → Advisory impact**, apply your search and running-exposure filters, then select **Download advisory impact CSV**. The download includes every matching advisory group, with severity, counts of running containers, workloads and repositories, and fix availability.

In **Fleet → History**, deployment counts come from successful runtime observations retained in the attempt history, including observations recorded before a later rollback. Select a monthly deployment count to open the matching attempts. Fleet and Prometheus measure elapsed time from attempt creation to its first successful runtime observation. Attempts with unusable timestamps are excluded from the timing sample.

```sh
target/release/patchrocket fleet plan ADVISORY --repository REPO_A --repository REPO_B
target/release/patchrocket fleet plan ADVISORY --repository REPO_A --repository REPO_B \
  --current CURRENT_BASE --fixed REPLACEMENT_BASE_AT_SHA256 --base main
```

Add `--enqueue` to the reviewed plan to queue eligible changes with the Rust worker. PatchRocket reuses a matching active change. Base-image targets require PostgreSQL, an active finding on an associated image, and a matching static Dockerfile `FROM` reference. Every candidate goes through its own checks and approval. Pass `--postgres DSN_FILE` or `--sqlite DATABASE_PATH` immediately after `fleet` to select the database. Use `--impact-page`, `--package-page`, and `--month-page` to page through the report.

Schedule approved, staged Docker changes in **Settings → Policy and rollout → Docker rollout schedules**. From a staged remediation's execution timeline, **Manage Docker rollout schedule** opens Settings with that change selected. A broader rollout can wait for a canary's verified runtime state. Open either change from the schedule to see its execution timeline, then use **Schedules** to return to the same schedule row.

```sh
target/release/patchrocket release schedule CHANGE_ID --previous OLD --replacement NEW \
  --not-before 2026-11-21T12:00:00+01:00 --canary CANARY_CHANGE_ID
target/release/patchrocket release schedules
target/release/patchrocket release run-rollouts
```

Pass `--connection DOCKER_HOST_ID` to schedule on a saved Docker host with a worker assignment. The command returns `target_check_queued` and the queue job ID. Use `patchrocket release schedules` to see the target check and the resulting schedule. The assigned worker runs the swap when it is due. For schedules created from the local Docker context, use `patchrocket release run-rollouts` on a host that can reach the recorded daemon. Both paths wait for a canary's verified runtime state when configured. Use **Cancel target check** in Settings or `patchrocket release cancel-rollout CHANGE_ID` to withdraw a pending request. Once the target check creates the schedule, use **Cancel rollout** or the same CLI command before a worker claims the swap. If the schedule failed while the remediation was still in monitoring, use **Cancel failed schedule** or the same CLI command and submit a new schedule from the current staged evidence. The failed attempt stays in audit.

## Dashboard development

Use Rust, Node.js and npm for dashboard development.

```sh
npm ci
npm run dev:fixture
npm test
```

The preview starts a Rust server on loopback with a disposable SQLite database and prints the fixture accounts and their randomly generated password. The frontend rebuilds on edits. Select **Refresh preview** to load a successful build. The database and login session survive frontend rebuilds and are discarded when the preview exits.

Use `npm run dev:fixture -- --postgres` for a disposable PostgreSQL database through Docker. Pass `--worker` to process jobs with the Rust worker and `--path '/app/queue#inventory-jobs'` to print a link to a specific dashboard view. Add any tools and credentials required by the integrations you exercise in that fixture.

Use `npm run dev:fixture -- --help` to list Rust fixture scenarios. Choose `--scenario first-admin` to claim the first administrator with a one-time code, or `--scenario empty` for preconfigured accounts and an empty inventory. Seeded scenarios cover failed source discovery, Docker image scan handoff, connection and account pagination, runtime findings, the remediation timeline, and queue backlog. The delivery discovery and registry cleanup scenarios start a PostgreSQL fixture.

Use the release scenarios to inspect pull request connection selection, literal tracker searches, missing registry credentials, delivery settings, and Kubernetes rollout evidence. `--scenario finding-targets` shows current and historical findings for the same advisory across several lockfiles.

The remaining fixture scenarios cover finding provenance and remediation history, Docker rollout schedules, standalone executable inventory and build attempts, and VM package update history. The executable scenarios support both SQLite and PostgreSQL. The VM package scenario supports SQLite and PostgreSQL. The executable build scenario creates a temporary Git repository and installed runner. Its seeded builder reference illustrates the build configuration in the dashboard.

Open a supported browser failure report with `npm run dev:fixture -- --from-report FILE`. Replay uses the recorded database, scenario, and dashboard route, prefills the saved account, and restores the viewport dimensions when present. The viewport controls let you resize the dashboard or open it full size with the same session. CLI options can override the report. The native Playwright suite attaches `fixture-preview.json` when a test fails after the fixture starts.

Run `npm run dev:fixture -- --scenario remediation-timeline --compare-roles` to open administrator, operator, and viewer tabs with separate sessions and one shared fixture database. The printed links use separate `.localhost` hostnames, and each prefills its account. Sign in with the printed fixture password. You can also add `--compare-roles` when replaying a seeded scenario report.

### Local dashboard development

To develop against your own SQLite database, run `cargo run -- bootstrap var/patchrocket.db` once and keep the setup code for the first sign-in.

1. Run `npm run watch` to rebuild the frontend and shared CSS when you edit them.
2. Run `cargo run -- serve 127.0.0.1:8080 public var/patchrocket.db` in another terminal. Open `http://127.0.0.1:8080` and complete setup.
3. For background workflows, run `cargo run -- worker var/patchrocket.db --watch` with the same installation secret and database.

### Browser failure replay

Run `npx playwright install chromium --only-shell` to install the test browser. `npm test` runs the Rust and Preact browser suite against SQLite and disposable PostgreSQL. `bin/check browser` records a single database per run and uses SQLite by default. Add `--postgres` to run against PostgreSQL. The PostgreSQL fixture uses Docker and the `postgres:16-alpine` image. Use `--list` to see test names without running fixtures or building the dashboard.

```sh
bin/check browser -g 'managed credential reference'
bin/check browser --postgres -g 'managed credential reference'
bin/check browser --postgres --last-failed
bin/check browser --failure-history --search 'managed credential reference'
```

Recorded runs and replays use fresh result directories under `node_modules/.cache/patchrocket-playwright/native-records/`. **Replay failures from this run** selects that run’s exact failures. **Replay test** selects a single saved test ID. History includes traces, fixture preview reports, and available dashboard and worker logs. A fixture preview opens a fresh database with the original scenario, route, and viewport. Replay the test to recreate data it changes.

Use `--last-failed-file PATH` to select or publish a record explicitly. A record carries the database, browser override, and repeat count. `--sqlite`, `--postgres`, explicit browser and repeat options take precedence. Add `--config PATH` when replaying a record made against a custom Playwright config. Use `--replay` with a test filter to capture traces in a fresh directory, even when the test succeeds. History reads saved artifacts without running a browser or database.

## Checks

Run the Rust and Preact checks from the checkout. The default suite runs formatting, Rust tests, Clippy, and Playwright against disposable Rust servers.

```sh
bin/check
bin/check browser-rust --project=postgres
```

Run `npx playwright test` for the same Rust-backed browser suite. Playwright builds the Rust binary and compiles the dashboard into a temporary directory before the tests start.

See [the implementation plan](PLAN.md) for the full project scope.
