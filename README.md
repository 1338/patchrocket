# PatchRocket

PatchRocket connects an affected container image to its source repository, proposes a dependency patch, and records the checks that ran against it. A running deployment earns its own verification state after the replacement image has been scanned and its digest has been observed.

PatchRocket provides a Preact dashboard and Rust server and worker, with SQLite or PostgreSQL storage. Docker and Trivy support the remediation workflows.

## Rust port

The Rust server runs the Preact dashboard on SQLite or PostgreSQL. It supports local and external sign-in, managed secrets, inventory and finding views, Composer and npm remediation, static GitOps image-pin preparation, Queue reads, local and managed HTTPS Git discovery and scanning, scoped Kubernetes workload discovery, scheduled image scans and verification, remote registry scans, local Docker staging and rollout, and MCP with optional write access. The Rust worker processes the native queue.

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

Use **Settings → Connections → Test repository access** to check a local checkout or managed HTTPS repository and its committed subdirectory before saving. The check runs on the Rust worker and appears under **Queue → Connection checks**.

For dependency remediation, configure the local worker image and resolver network under **Settings → Connections**. Open a finding from a scanned repository root and select **Prepare patch**. The worker resolves the update in Docker, runs repository tests without network access, and rescans the candidate. When a policy requires independent verification, queue it from the remediation page. The worker reconstructs the exact recorded patch in a fresh checkout before running a separate set of checks.

For Composer compatibility repair, choose Ollama or OpenAI under **Settings → Compatibility repair** and select the editable PHP files below `src/` in the local repository connection. Saving the connection queues rediscovery. Use **Discover models** to list models and **Check reasoning options** to inspect the selected model. OpenAI requires permission to send selected files and either a managed OpenAI credential or a saved API key for repair. After a successful dependency rescan, a failing PHPUnit or PHPStan check can trigger a proposal. The worker applies accepted replacements inside the isolated checkout and repeats verification before the patch enters approval.

Configure OIDC, GitHub, Facebook, Google, and Microsoft Entra under **Settings → Access control**. Default bootstrap creates `var/app-secret` for encrypted local provider credentials. For an existing installation, use its existing `var/app-secret` or supply its `APP_SECRET` at server bootstrap. Keep that key when moving an existing installation. Native sign-in supports existing local account links and configured subject or claim mappings. Use **Settings → Secrets managers** to configure providers, create Vault KV credentials, or import Ansible Vault bundles. Identity providers and Kubernetes connections can use managed references.

On SQLite or PostgreSQL, open **Profile** from the account menu to change a managed account password, link or remove a configured identity provider, or sign out of all sessions. Linking, unlinking, and revoking sessions require recent password confirmation. Password changes replace the current session and invalidate other sessions for that account.

Administrators can use **Settings → Users** to search and filter local accounts, create accounts, change roles and access, reset passwords, and revoke sessions. Changing a role, password, or access invalidates the account's existing sessions. The bootstrap administrator retains enabled administrative access.

The remediation page can publish an intact, verified patch through a managed GitHub or Bitbucket repository connection. Configure the repository URL ending in `.git` and its managed credential under **Settings → Connections**. Use **Verified pull request** to publish to the recorded source commit. Bitbucket and infrastructure changes require the traced repository and branch in the verification record. After approval, use the same panel to request a merge or check its status. PatchRocket records the provider-confirmed commit and continues to require runtime evidence for deployment verification.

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

Run `target/release/patchrocket bootstrap --postgres /path/to/protected-dsn-file` to install the native schema and issue a one-time PostgreSQL setup code. Start the server with `target/release/patchrocket serve --postgres /path/to/protected-dsn-file`, then use the Preact setup page. PostgreSQL serves local setup, local and external sign-in, sign-out, the overview, inventory and vulnerability pages, and remediation lists and details. Configure OpenID Connect, Microsoft Entra ID, Google, GitHub, and Facebook providers under **Settings → Access**. Register the displayed callback URL with the provider and use an encrypted client secret or a managed credential. It supports SBOM and patch downloads and records administrator approvals against the configured policy. Configure local checkouts and managed HTTPS Git repositories under **Settings → Connections**. Configure credential providers under **Settings → Secrets managers**. Run `target/release/patchrocket worker --postgres /path/to/protected-dsn-file --watch`. The PostgreSQL worker discovers repositories and scans their committed dependency files on demand or on a saved interval. The worker host needs Git, Trivy, and access to the configured repository and credential provider. Run the server and worker with the same application secret, either through the installation’s shared `var/app-secret` or through `APP_SECRET`. For supported npm and Composer findings from scanned local repositories, the finding page can queue patch preparation. Set the Docker sandbox image and resolver network under **Settings → Connections**. If the approval policy requires independent verification, an administrator can queue a separate reconstruction, build, test, and scan from the remediation page. For traced Kubernetes Deployments, the finding page can queue a patch to the committed image pin. Enter a different digest from the same upstream repository. The Rust worker verifies the registry manifest and selected Linux platform and checks the advisory with Trivy. It can reuse a matching recorded assessment for preparation. Independent verification reconstructs the exact manifest patch and performs a fresh registry scan. The worker needs Docker Buildx and Trivy, and can use the pull credential configured for that registry host. Configure the context, namespace scope, and kubeconfig source under **Settings → Kubernetes clusters**. Use **Discover** on a saved connection to queue Kubernetes inventory collection on the PostgreSQL worker. The worker needs kubectl and read access to workloads, ReplicaSets, and pods in the selected namespaces. All-namespace discovery also requires permission to list namespaces. After approval and delivery, use **Verify rollout** on the remediation page. The dashboard host needs kubectl and access to the configured Kubernetes API. PatchRocket records deployment only after observing the expected digest in all requested ready replicas.

Use **Settings → Docker hosts** on SQLite or PostgreSQL to discover standalone Docker containers and their image digests on the worker’s named Docker contexts. Enter an optional label filter and source repository, then choose **Save and discover**. Results appear in Inventory and Queue. Use **Settings → Asset scan schedules** to scan the discovered images. Local image scans use the recorded Docker context when it has a Unix socket on the worker.

Use **Settings → Registry cleanup** to manage Harbor and OCI Distribution cleanup credential references and review existing cleanup requests on SQLite or PostgreSQL. Administrators can open an image finding to request cleanup for its exact digest. Rust blocks requests for digests observed in running containers and records requests and cancellations in the audit history. Approve the request by confirming the digest and reviewing rollback, GitOps, other consumers, and registry references. The Rust worker resolves the manifest over HTTPS, checks saved Kubernetes scopes for live and retained references, and records verification only after the registry reports the digest absent. Each Kubernetes connection needs read access to Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, and CronJobs in its configured scope.

On a failed remediation, use **Retry preparation** in the execution timeline to create a linked attempt when the recorded source and evidence still match. The worker runs the preparation checks again before the new patch can be approved.

Select **Infrastructure declarations** as the repository role in **Settings → Connections**. Enter the Kubernetes context to link declarations to inventory and the canonical Git URL to resolve Argo CD paths in a local checkout. Use **Scan now**, a connection interval, or an asset scan schedule. Rust reads committed Kubernetes, Argo CD, Kustomize, Helm and Terraform configuration files without applying them. To use declarations for build tracing on SQLite or PostgreSQL, select **Use committed Argo CD declarations** on the Kubernetes connection. The worker matches a unique in-cluster Helm release to the observed workload and still requires the running image and committed build definition.

To discover Docker build sources, enable **Docker build tracing** for the Kubernetes connection and enter the Argo CD Application namespace. The worker needs permission to list Applications in that namespace. Register the application Git source under **Settings → Connections**. For in-cluster workloads reported by Argo CD, Rust matches running image tags that name full commits to a unique committed Jenkinsfile and Dockerfile in the registered source. It attaches that trace to the observed image and scans registered for the exact registry digest. Refresh cluster discovery to reconcile changed or removed evidence.

For a Trivy OS package finding on a Docker image with one recorded build source, open the finding and select **Prepare a Docker base patch**. Choose the branch at the traced commit, the current static `FROM` image, its digest-pinned replacement and the repository-relative build context. The Rust worker uses the registered local checkout or the repository credential saved under **Settings → Connections**. It needs Git, tar, Trivy and the local Docker context with access to the build images. The build runs with container networking disabled. PatchRocket saves a patch and retains the exact candidate image on the worker when the scan clears the selected advisories. A repository policy can require an independent reconstruction and rescan before approval.

For traced Alpine nginx findings, the Docker base patch form also offers **Replace the nginx binary and modules overlay**. It accepts a digest-pinned Docker Hub nginx unprivileged Alpine image. When the module copies generated frontend assets, Rust builds the npm workspace with the worker image and resolver network configured under **Settings → Connections**. It verifies the rebuilt Docker image by running nginx configuration and installed package checks with networking disabled, then scans the exact image before approval.

For local Docker delivery with PostgreSQL, stage an approved rebuilt image from the remediation page. PatchRocket checks its patch fingerprint and strategy-specific image provenance, runs Trivy, and saves the SBOM before moving the remediation to monitoring. Use **Verify running container** to record deployment after the expected image digest is observed in a running container with no failing health check. The dashboard host needs Docker context access and Trivy. Schedule controlled swaps with an optional runtime-verified canary under **Settings → Policy and rollout**. The PostgreSQL worker runs due schedules using the saved Docker context and immutable container pair. Once the scheduled rollout records the replacement running healthy, administrators can use **Roll back deployment** on the remediation page to restore the previous healthy container.

PostgreSQL release details project verified status only when the stored pull request, build, image scan, Argo CD sync, and replica evidence agree. Configure tracker inputs under **Settings → Release polling**. Enable scheduled checks there or use **Check on next poll** on the remediation page. The PostgreSQL worker checks Bitbucket and Jenkins, verifies the registry artifact and committed infrastructure pin, and records the Argo CD and Kubernetes observations. Use managed credentials scoped to the corresponding repository, job, registry, and cluster. The polling worker needs Git, Docker Buildx, Trivy, and kubectl.

Release details link administrators to the Settings form for the affected registry, infrastructure repository, or Kubernetes connection. Registry host credentials can be managed on SQLite and PostgreSQL. Jenkins server credentials are available under **Settings → Delivery discovery** on PostgreSQL and **Settings → Release polling** on SQLite. Either database also supports a credential override for an individual release.

Operators can create or edit **Tracking settings** from an approved Bitbucket image remediation on SQLite or PostgreSQL. A stale form asks the operator to reload the saved settings while retaining the draft. Editing a paused tracker keeps it paused. Administrators can manage trackers across remediations under **Settings → Release polling**.

A new tracker can suggest inputs from verified releases for the same source and image repository, or from a uniquely identified running Deployment and its committed Argo CD declaration. PatchRocket leaves ambiguous workload choices blank. Review the suggestions before saving to start tracking.

For PostgreSQL pull-request delivery, configure a managed GitHub or Bitbucket HTTPS repository under **Settings → Connections**. Use **Verified pull request** on the remediation page to publish an intact patch against its recorded source commit. Bitbucket and infrastructure publications require the traced source repository and branch. PatchRocket applies the repository approval policy before requesting a merge and records the provider-confirmed result.

Configure immutable registry image references and their Linux platforms under **Settings → Registry images**. Set a per-image managed credential or a default credential for the exact TLS registry host. The PostgreSQL worker runs immediate and recurring Trivy scans and records findings, SBOMs, and any configured source association.

Use **Settings → Asset scan schedules** to schedule scans for existing inventory images and repositories. The PostgreSQL worker records results against the selected asset. Administrators can retry failed scans after updating the source or scanner settings. Use **Settings → Connections** to add source, build, and deployment links between eligible inventory assets and repositories.

To move an existing PostgreSQL installation to native SQLite, stop source writers during cutover and pipe a standard PostgreSQL DSN to the importer through stdin. Use a protected DSN file and omit Doctrine-only URL parameters. The importer skips identical rows on reruns and rolls back copied records on a conflict. It excludes legacy Messenger data.

```sh
target/release/patchrocket import-postgres var/patchrocket.db < /path/to/protected-dsn-file
```

To schedule Docker rollouts with an optional verified canary, use **Settings → Policy and rollout**. The Rust worker runs due rollouts on the Docker context recorded in the schedule. For a local Docker deployment, use your configured build process to produce the replacement image after approval. Use the **Docker deployment** section on the remediation page to stage the rebuilt image and verify a running container. The dashboard host needs Docker context access and Trivy for these actions. Use the rollout schedule to let PatchRocket start a prepared replacement and stop its predecessor. Active rollout requires matching PatchRocket service labels, the staged image digest, and Docker health checks for both containers. After a recorded rollout, administrators can restore the previous healthy container from the same **Docker deployment** section.

```sh
target/release/patchrocket stage-deployment CHANGE_ID IMAGE
target/release/patchrocket observe-deployment CHANGE_ID RUNNING_CONTAINER
target/release/patchrocket rollout CHANGE_ID PREVIOUS_CONTAINER REPLACEMENT_CONTAINER
target/release/patchrocket rollback CHANGE_ID
target/release/patchrocket run-rollouts
```

Configure Kubernetes contexts and namespace scope under **Settings → Kubernetes clusters**. A connection can use the worker kubeconfig, a managed inline kubeconfig, or a managed EKS credential bundle. For EKS, enter a context name manually and make the AWS CLI available wherever PatchRocket runs the Kubernetes operation. For approved static GitOps image pins, open the remediation and select **Verify rollout** after your delivery system applies the change. Rust checks the recorded workload and all its requested ready replicas against the expected digest. The GitOps patch form accepts a new pinned digest and suggests replacements with matching recorded upstream scan evidence. Recorded release evidence is shown as verified only when the delivery and runtime checks agree. Configure Bitbucket and Jenkins references for an approved published image change under **Settings → Release polling**. Enable scheduled checks when saving a tracker in Preact Settings to have the Rust worker poll it. Checks match the exact merge and build commits. Set a managed registry pull credential in **Settings → Release polling** and install Docker Buildx and Trivy on the polling worker. Rust resolves the commit tag to the platform digest, checks the OCI revision label, and rescans the immutable image. Select a managed infrastructure repository and enter its branch, Application YAML file, Application name, and destination namespace on the same settings page. Rust reads the committed Argo CD Application and records an infrastructure pin only when the source revision and effective Helm image tag both match the release commit. Select the Kubernetes connection and enter the Deployment and container under **Settings → Release polling**. Configure the Argo CD namespace and optional dedicated kubeconfig reference under **Settings → Kubernetes clusters**. Rust marks the release verified after it observes the pinned Argo CD Application synced and healthy and every ready Deployment replica running the scanned platform digest.

Use **Settings → Linux hosts** to register an SSH destination and queue a read-only package inventory collection with the Rust worker on SQLite or PostgreSQL. The worker needs OpenSSH and access to the host. The managed credential requires `private_key` and a pinned `known_hosts` entry for the destination and port. Use **Collect inventory** to refresh a saved host. Use **Discover delivery services** on a Linux host or Kubernetes cluster to review observations under **Settings → Delivery discovery**. The Rust worker runs these probes on SQLite and PostgreSQL. Adopt current Jenkins, registry, Harbor, and Argo CD observations from that page. Enable Docker discovery on the host connection to include running containers, with optional noninteractive sudo. Partial observations retain the previous evidence for any unavailable probe. The resulting asset is linked from Settings and available in Asset inventory and Fleet. Select **Scan APT packages** or set a scan interval to collect the package database from Ubuntu and Debian hosts and scan it on the worker with Trivy. Set the Trivy timeout under **Settings → Connections**. To allow package updates on SQLite or PostgreSQL, enable them on the host in **Settings → Linux hosts**. On the asset, use **Package updates** to simulate a single-package upgrade, approve its exact version, and review the result. The host needs current APT indexes and either root SSH access or noninteractive sudo for the apply operation. The Rust worker opens a separate SSH session to confirm the installed version, and the dashboard records the attempt and its evidence.

Use **Discover delivery services** on a saved connection under **Settings → Kubernetes clusters** to list Services, Ingresses, and Deployments within its saved namespace scope. If an Argo CD namespace is configured, discovery also lists its Applications using the configured credential. Review candidates and partial observation warnings under **Settings → Delivery discovery**.

Use **Test connection** on a saved cluster to queue an identity and inventory permission check. The worker uses the saved kubeconfig and namespace scope. Review the result in **Queue → Connection checks** and any denied resources on the saved connection. A check uses Kubernetes self-subject reviews and does not create workload resources.

Under **Settings → Kubernetes clusters**, configure an explicit list of registry hosts, the Linux image platform, and an image scan interval. Use 0 for manual scans. **Discover and queue image scans**, `inventory scan-connection CONNECTION_ID`, and the scheduler all refresh the saved Kubernetes scope before queueing scans of matching running image digests. The discovery job reports how many scans it queued. Check the image asset pages for individual results. Set the optional hosting Linux asset ID to record the cluster’s host association. The PostgreSQL migration adopts valid legacy cluster schedules. For existing SQLite connections, save the scope and scan settings to enable the Rust scheduler.

In the cluster editor, use **List kubeconfig contexts** and **List namespaces** to select values before saving. The Rust worker reads the configured worker kubeconfig or managed credential, and lists namespaces using the selected context. Enter namespace names manually when the Kubernetes identity lacks cluster-wide namespace listing permission.

In **Settings → Delivery discovery**, select **Configure connection** on a current Jenkins, Harbor, registry, or Argo CD observation. Review the endpoint and supply the managed credential reference. Registry credentials are available under **Settings → Registry images**. Jenkins credentials saved here are available to release polling for jobs beneath the configured base URL. For Argo CD, select a saved Kubernetes connection and the Application namespace. Use a separate cluster connection when another Application namespace is already configured.

Use **Cloud delivery discovery** on the same page to queue read-only discovery for an AWS account and region, Azure subscription, or Google Cloud project. The worker lists registries, Kubernetes clusters, and virtual machines. Use a managed credential or explicitly select the worker's cloud identity. AWS requires the AWS CLI and checks the caller account. Google Cloud requires the gcloud CLI. Azure uses Azure Resource Manager over HTTPS and needs the Azure CLI only for worker identity. The managed bundles use AWS access keys with an optional session token, an Azure tenant and application client ID and secret, or a Google Cloud service account key. A failed resource category retains its earlier observations, and a successful empty category clears them.

To adopt a discovered VM, enter its SSH destination, optional port, and managed credential. To adopt a discovered cluster, enter a kubeconfig context, namespace, and optional managed kubeconfig credential. The native worker queues inventory collection for new connections. PatchRocket reuses a saved connection when its credentials and scope match.

Register local or managed SSH executables under **Settings → Standalone executables** on SQLite or PostgreSQL. PatchRocket reads the installed file's SHA-256 and links the executable to its host and registered source repository. Enter the full installed commit, committed build and test paths, expected output path and immutable builder image. The **Standalone executables** workspace lists the observed digest and recorded source commit. Use **Queue verified build** to select a descendant fixing commit. The worker checks the installed digest, builds and tests the artifact with the pinned local Docker builder, and stores the result in the selected database. Local executable registrations require the worker to see the same host and installed path. Use a managed SSH host connection when the worker and dashboard run on different machines. After approval, download the verified binary and use **Verify installation** once your delivery workflow installs it. PatchRocket marks it deployed only after a fresh observation matches the approved digest.

Run `bin/check rust` to check the native components.

Run `bin/check browser-rust` to exercise Preact against disposable Rust servers with SQLite and PostgreSQL. The checks use real setup, sign-in, user management, and session revocation routes. They also create a local Git fixture, submit discovery through Settings, and follow the Rust worker result in Queue. Install the Playwright Chromium browser before running the checks. The repository fixture requires Git, and the PostgreSQL project also requires Docker. Run `bin/check browser-rust --project sqlite` to use only the SQLite fixture.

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

1. Open **Asset inventory → Container → Image** and follow a finding to its source repository, or use `bin/demo queue` to queue both source findings.
2. Select **Prepare patch** for **PP-DEMO-002** and **PP-DEMO-001**. Run `target/release/patchrocket worker` once for each queued change, or start it with `worker var/patchrocket.db --watch`.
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
3. Use `pull_request_publish` to publish to a configured Bitbucket or GitHub destination. Use the configured provider and deployment pipeline to deliver the approved change. When supported, the release tracker records merge, build, registry, and Kubernetes evidence. `deployment_tracking_check` updates that evidence. For Docker, `deployment_stage` and `deployment_observe` record the rebuilt artifact and running digest. A prepared pair of containers for the same service can use the controlled `deployment_rollout` and `deployment_rollback` tools with explicit confirmation. For a traced infrastructure image update, `deployment_verify` checks the ready Kubernetes replicas.

## Configure PatchRocket in the dashboard

Open **Settings → Getting started** to check the Rust worker heartbeat, review discovery outcomes, and queue supported discovery or scan jobs. The checklist links to the matching connection editor and the Queue. On an empty installation, **Resolve inventory discovery** in Overview opens the failed connection here.

Open **Settings** to add or edit SSH hosts, Kubernetes contexts, Docker contexts, registry image references, and local Git checkouts. The connection list offers **Discover** and, for supported targets, **Scan now**. Results are stored with the connection. Removing a connection keeps its existing inventory and findings.

Settings also manages the active AI provider, encrypted OpenAI and registry credentials, the worker image and bridge network, the Trivy scan timeout, recurring scans, repository links, approval rules, and canary rollout schedules.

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

### Registry artifact cleanup

Under **Settings → Registry cleanup**, configure the registry host and an explicit managed credential with read and delete access. Harbor uses its artifact API. The OCI Distribution option requires a registry that permits digest deletion with Basic authentication or a supplied bearer token. The managed bundle uses `username` and `token`, or `bearer_token`.

On an image finding with no running containers observed, open **Review registry cleanup for this digest**. Request cleanup, review GitOps and rollback references and other consumers, then confirm the full digest to approve. The jobs worker rechecks registered Kubernetes scopes, including retained ReplicaSets and batch workloads, then records the result of deleting and verifying the exact digest. Registry storage reclamation follows the registry’s own garbage collection policy.

In **Settings → Registry cleanup**, search the request history by registry, repository, digest, or full request ID and filter by status. Returning from review restores the same page and filters. If a request moved out of the results, **Find this request** opens its current record in the list.

### Service discovery

Under **Settings → Connections → Manage Kubernetes clusters**, choose a worker kubeconfig context or a managed kubeconfig reference. A configured Vault writer can store an imported kubeconfig with inline credentials. Select named namespaces or all namespaces, then run a worker test before adding the cluster or changing its access. Keep registry scan policy and Argo CD configuration separate from the inventory connection.

After saving a Kubernetes or source repository connection, the directory keeps its search and page and focuses the saved row when it’s visible. Use **View saved connection** when that row is outside the current results.
After queuing discovery, use **View latest job in Queue** to follow the connection’s inventory job. Connections with a recorded job also show **View in Queue** in the directory. The Queue return link restores the directory search, page, and selected connection.

Each kubeconfig source keeps its own context, namespace edits, and worker results while the editor is open. A passing result applies to the exact access settings tested until it expires.

Use **Load namespaces** to browse the worker’s suggestions. When the list is incomplete, enter part of the name and choose **Search all namespaces**. Each worker lookup returns up to 500 matches. You can also enter authorized namespaces directly in **Namespace names**.

Run the Rust worker with access to the configured Kubernetes API and credential provider. Connection checks, discovery, and scans run through its native queue.

Open **Queue** to see message counts and recent heartbeats by worker transport. If a transport has messages and no recent heartbeat, check its worker. Long-running jobs can delay heartbeats. Open **Status** beside **Refresh** to see when Queue was last checked. If a refresh fails, open **Stale** to read the reason and the timestamp of the last successful snapshot. When a selected inventory job leaves the current filters, **View latest job** reopens that connection’s job while keeping your other Queue filters.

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

- **SSH VM:** Configure the exact `user@host`. Set a bundle with `private_key`, `known_hosts` and optional `port`. The known-host entry must pin the expected server key for that host and port. The SSH client uses private temporary files and an explicit identity. Enable Docker discovery and non-interactive sudo for hosts where the account has approved access to the fixed Docker inventory commands. Linux inventory also reports which Docker and Kubernetes tools it detects. A cluster hosted on a VM can be configured separately and linked to that VM.
- **Kubernetes:** Store an inline kubeconfig string in `kubeconfig`, with HTTPS and an inline token or certificate pair. Select the exact kubeconfig context. Managed kubeconfigs accept inline CA data and reject exec authentication plugins and local file references. For EKS, a bundle may instead supply `region`, `cluster_name`, `server`, base64 `ca_data`, `access_key_id`, `secret_access_key`, and optional `session_token`. The worker uses those AWS credentials to obtain a short-lived token.
- **Registry:** Under **Settings → Delivery integrations**, bind an exact host to a managed JSON bundle containing `host`, `username`, and `token`. Dashboard scans use that registry credential or anonymous access.
- **GitHub, GitLab, Bitbucket:** Add an HTTPS repository connection with a bundle containing the exact `repository` URL, `username`, and `token`. The worker uses it to fetch a source checkout for inventory and dependency assessment. For a verified pull request, the Rust release command uses the selected repository connection and its scoped managed credential.
- **OpenAI:** Set a managed credential reference in AI settings with a bundle containing `provider: "openai"` and `api_key`.

Existing dashboard VM and cluster connections need a managed reference before their next discovery. For manual CLI operations, pass `--credential=manager:locator` to SSH, Kubernetes inventory, or Kubernetes rollout observation, and `--sudo` to `docker-ssh` when authorized.

### Import from Ansible

On the Rust dashboard, use **Settings → Linux hosts → Import Ansible inventory**. Upload static YAML or an `ansible-inventory --list` JSON export. The importer keeps existing connections, stores group membership, and adds matching hosts with manual discovery and scanning. Add any missing managed SSH credential before queuing work.

In **Settings → Connections**, import a static YAML inventory or the JSON from `ansible-inventory -i inventory --list`. Export INI and dynamic inventories before uploading. The import keeps the host alias, SSH address and user, optional port, group names, and any explicit `patchrocket_credential` reference. You can filter by group and supply a default SSH user or credential reference. Existing connections are kept. Imported connections use manual discovery and scanning.

In **Settings → Secrets managers**, upload a whole YAML or JSON file encrypted with `ansible-vault encrypt`. Store its Vault password as `{"password":"…"}` in a separate supported secrets manager and enter that reference. A top-level mapping such as `vm-key: {private_key: …, known_hosts: …}` is available as `manager-name:vm-key`. To expose existing flat variables as `manager-name:default`, enter field mappings such as `private_key=ansible_ssh_private_key` and `known_hosts=ssh_known_hosts`, one per line. PatchRocket stores the encrypted file and resolves the password when using a credential. Install `ansible-vault` in the dashboard and worker environments. Re-import under the same manager name to update the encrypted file.

### Update an installed VM package

Select **Enable approved APT package updates** on a VM in **Settings → Linux hosts**. Set an explicit SSH user and host and a managed credential with a pinned host key. Run **Collect inventory**, then open the resulting Linux asset. The Rust worker uses OpenSSH. Ubuntu and Debian targets require either root SSH access or non-interactive sudo for the apply operation.

Under **Package updates**, prepare an upgrade for one installed package. PatchRocket reads the candidate from the VM’s existing APT indexes and simulates the transaction. It rejects held packages and upgrades that require changes to other packages. Review the exact versions and approve during a suitable maintenance window. The worker checks the host identity, current version and candidate again before applying the upgrade. A fresh SSH check must observe the approved version before PatchRocket marks it verified. Use **Verify installed version** to recover evidence after an interrupted apply. This check only reads package state.

From an active Ubuntu or Debian host finding with a recorded fix, **Review package update** opens the host’s panel with the affected package filled in. The panel refreshes while worker jobs are active. The worker reads the candidate version from the VM before offering approval.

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
target/release/patchrocket inventory --postgres DSN_FILE repository /path/to/gitops \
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

Use `inventory docker --context NAME --label LABEL --repository REPOSITORY_ID` for direct Docker discovery on SQLite or PostgreSQL. All three options are optional. Saved Docker host connections in Preact Settings use the PostgreSQL worker.

`inventory linux-ssh user@host --credential MANAGER:REFERENCE` saves a host and queues inventory. `inventory scan-linux-ssh user@host` queues an APT scan with the saved credential. To collect containers from the same host, enable Docker inventory under **Settings → Linux hosts**, collect the Linux inventory, then choose **Collect Docker inventory** or run `inventory docker-ssh user@host`. Configure direct Docker access or non-interactive sudo for that host in Settings.

Use `inventory kubernetes CONTEXT --namespace NAMESPACE` to save a scoped connection and queue discovery in one command. `inventory kubernetes-all CONTEXT` explicitly requests all namespaces. Both accept `--credential MANAGER:REFERENCE` to use managed kubeconfig credentials. `inventory kubernetes-refresh` queues saved connections and adopts previously inventoried unmanaged namespace scopes. Set the optional repository association under **Settings → Kubernetes clusters** or pass `--repository REPOSITORY_ID` for direct namespace discovery.

Kubernetes discovery uses the named context and namespace to read controllers, ReplicaSets, and Pods. Source association records the operator’s mapping from observed images to a repository. Check the scope before attaching a repository to all images returned by a Docker label or namespace.

Composer scans use the committed `HEAD` manifest and lockfile. A patch job uses that same commit and requires a PHPUnit configuration plus a PHPStan configuration. Worker containers use a read-only root filesystem, resource and time limits, no Docker socket, and a writable scratch copy during Composer dependency resolution. Verification mounts the candidate read-only and disables network access. Set `WORKER_IMAGE` to a trusted local worker image if the project requires a different PHP runtime or toolchain.

The resolver defaults to `WORKER_RESOLVER_NETWORK=none` for the offline fixture. For external packages, set it to a dedicated Docker bridge network with egress to the package sources your organization permits. Keep private service routes and credentials outside the worker environment.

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

The verified patch can be reviewed and published to the traced infrastructure repo with the usual approval controls. After GitOps sync, select **Verify rollout** on the remediation with a managed Kubernetes connection for that namespace. PatchRocket verifies the image digest in all ready replicas. Image overrides in Helm values and Kustomize overlays require a distinct patch target.

### Standalone executable updates

Open **Standalone executables** in the dashboard. Register the installed executable path, the Linux host connection, the source repository, and the installed source commit. PatchRocket reads the file's SHA-256 locally or over the connection's managed SSH credential and records the source link. Use a registered repository root with both the installed commit and its descendant fixing commit available in the checkout.

Select a locally available builder image by ID or digest. The builder needs a POSIX shell, the toolchain, and the build dependencies. Configure committed build and test scripts and a repository-relative output path. Both scripts receive the output path as their first argument. The build must create an executable at that path. The test runs with a read-only workspace and both steps run offline. The fixing commit can change application code or dependencies while the configured build and test scripts stay at their reviewed versions.

Queue the fixing commit, then review the source diff and the build and test results in Remediations. Approve and download the executable for your normal deployment process. After installation, select **Verify installation** to compare the file at the registered host path with the approved SHA-256. PatchRocket records the installation evidence and advances the executable's linked source revision when the digest matches.

### Track a Bitbucket release

Open the published remediation and save **Release tracking** settings for the destination Deployment and container. Use a Bitbucket read credential for the PR and a managed Git read credential on the infrastructure repository connection. Configure Jenkins, Harbor, and Argo CD under **Settings → Delivery integrations**. Keep the credential bundles in a configured secrets manager.

For Jenkins, save the base URL, including a context path such as `/jenkins`, and a reference to a bundle with `server`, `username`, and `token`. Each release specifies its own job URL and can override the server credential with a bundle scoped to that exact `job`. For Kubernetes workload reads, set an AKS managed kubeconfig under **Settings → Connections**. It needs `get` on the target Deployment and `list` on ReplicaSets and Pods in the workload namespace.

Run `target/release/patchrocket release --postgres DSN_FILE track CHANGE_ID` for one check, or schedule `target/release/patchrocket release --postgres DSN_FILE track-due` with a timer. The tracker can follow the merge commit or a later GitOps pin that Bitbucket confirms contains the merge. It checks that commit in Jenkins, verifies and rescans the Harbor digest, checks live Argo CD sync and health, and verifies ready pods against the Harbor digest. **Queue → Release trackers** shows the latest scheduled poll, the oldest due check, and recent tracker results. Open a tracker to review its evidence alongside the patch.

```sh
target/release/patchrocket change --postgres DSN_FILE stage CHANGE_ID REBUILT_IMAGE
target/release/patchrocket change --postgres DSN_FILE observe CHANGE_ID REPLACEMENT_CONTAINER
```

### Storage and scope

- Use `patchrocket bootstrap --postgres DSN_FILE` for a new PostgreSQL database or `patchrocket migrate --postgres DSN_FILE` to upgrade an existing installation.
- The dashboard binds to loopback in the quickstart and uses a local operator session with CSRF-protected actions. Keep the database, secret, and worker controls private to the operator. Run the console and worker as the same non-root user.
- By default the demo observes operator-run Docker rollouts. The fleet commands below support approved Docker transitions and read-only GitOps rollout verification. Host collection records packages and versions.

## Infrastructure expansion

Configure managed SSH credentials for Linux hosts, a kubeconfig source for Kubernetes, and registry pull credentials in **Settings**. Save the named targets before running these commands.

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

The Ubuntu and Debian scan reads OS release and APT package metadata over SSH. Trivy runs locally against a temporary snapshot with the detected distribution release. Docker inventory requires read access to the daemon through the configured account. The inventory does not elevate privileges. A host scan counts affected package/advisory pairs, so multiple installed kernel packages can contribute separate rows for the same advisory.

Register a repository or a committed application subtree with Composer, npm, or Go dependency metadata under **Settings → Connections**, then attach the appropriate relationship.

```sh
target/release/patchrocket inventory scan-connection REPOSITORY_CONNECTION_ID
target/release/patchrocket inventory link-repository IMAGE_ASSET_ID --repository REPOSITORY_ID --relationship source
target/release/patchrocket inventory link-repository WORKLOAD_ASSET_ID --repository GITOPS_REPOSITORY_ID --relationship deployment
```

Use `built-from` when build provenance is confirmed. A source association and a GitOps deployment link record distinct relationships. Subdirectory registrations support assessment and links. Repository findings describe the scanned commit and running-image findings describe the observed digest.

### npm remediation

For a single-package Node.js project with `package-lock.json` v2/v3, a direct affected dependency, and a real `npm test` script:

```sh
docker build -f tools/node-worker.Dockerfile -t patchrocket-node-worker:local .
target/release/patchrocket change queue FINDING_ID --strategy=npm
target/release/patchrocket worker
```

Scan the repository and configure the Node worker image and resolver network under **Settings → Connections** before submitting the CLI commands. Use `--postgres DSN_FILE` before the action to target PostgreSQL.

The worker resolves the lockfile and installs dependencies with lifecycle scripts disabled. The explicit test script runs with a read-only candidate and no network. The dependency rescan must observe the fixed version with the target advisory absent. npm changes use the same image labels as Composer changes, with the hash and absolute path of `package-lock.json`.

## Approval, release, and rollback

A repository can restrict strategy names and require a separate reconstruction of the candidate before approval.

The remediation review updates automatically while a candidate is being prepared or independently verified. When independent verification is required, open the remediation and click **Queue independent verification** under **Approval**. A job worker reconstructs the candidate and records its checks on the execution timeline. An administrator can then review the outcome and approve the candidate if it passes.

Search the execution timeline for check names, outcomes, or verification output across all pages. **Copy timeline link** keeps the current filters and page. An event link opens its page and expands verification output by default when available. The timeline remembers which outputs you expand or collapse while paging and searching during the review.

The **Remediation plan** shows the recorded version or source changes and any available artifact digests. Open **Original finding** to review the finding that started the attempt. **Back to plan** returns to the same link with the timeline filters and the attempt’s list context intact.

```sh
target/release/patchrocket policy configure REPOSITORY_ID --allow=composer --allow=npm --allow=docker-base --independent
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

For a GitOps-managed Kubernetes deployment, publish the rebuilt image and make its registry digest available in the local Docker image metadata before staging. Generate a pinned Deployment to review and submit through your GitOps repository. Keep the previous manifest in Git for rollback.

```sh
target/release/patchrocket release manifest CHANGE_ID --manifest deployment.yaml \
  --container app --image REGISTRY/IMAGE@sha256:DIGEST > candidate.yaml
target/release/patchrocket release observe-kubernetes CHANGE_ID \
  --connection CONNECTION_ID --namespace NAMESPACE --deployment APP \
  --container app --image REGISTRY/IMAGE@sha256:DIGEST
```

The Kubernetes observation requires the declared replacement and all owned replicas to be ready at that digest. The GitOps reconciler applies the reviewed manifest.

### Docker rollout

For PostgreSQL, pass `--postgres DSN_FILE` immediately after `release`. For a custom SQLite database, pass `--sqlite DATABASE_PATH`.

Provision two containers for the same service with `org.patchrocket.service=SERVICE` and health checks. The previous container must be healthy. The replacement must use the staged digest. Both containers must be able to run side by side without conflicts over ports or state.

```sh
target/release/patchrocket release deploy CHANGE_ID PREVIOUS_CONTAINER REPLACEMENT_CONTAINER
target/release/patchrocket release rollback CHANGE_ID
```

The rollout waits for the new container to become healthy before stopping the previous one. Rollback starts and checks the retained previous container before stopping the replacement. Running a container and switching traffic are separate operations. If a load balancer routes requests, provision that behavior as part of the deployment.

## Fleet planning

Open **Fleet** or run `target/release/patchrocket fleet report`. The report groups advisories by ecosystem and package, counts running containers whose observed image matches a finding by inventory record or digest, shows associated repositories, and aggregates monthly remediation outcomes. Shared dependencies come from SBOM package identifiers. The priority order uses severity, observed running exposure, and whether a fix is available.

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

The runner uses its current Docker context, waits for the prerequisite change's verified runtime state, and stops the batch when a rollout fails. Call `patchrocket release run-rollouts` from your scheduler when you want it to execute due rollouts. Use `patchrocket release cancel-rollout CHANGE_ID` to cancel an unclaimed rollout.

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
