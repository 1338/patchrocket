# PatchRocket v0.3

The [operator guide](README.md#fleet-campaigns) covers the controls and CLI. This version coordinates existing preparation, approval, publication and deployment workflows on SQLite and PostgreSQL. It adds no required external services.

## What ships together

- A dependency campaign reuses one change for advisories with the same project, revision, scanner, package and installed version. Every selected advisory must clear the rescan.
- A GitOps campaign takes independently reviewed image pins and queues one provider pull request for distinct files sharing a repository, base commit, branch, cluster context, policy, namespace group and worker route. Each patch keeps its approval and checks. The group has a separate publication receipt and cannot use a member's merge permission.
- A [deployment bundle](README.md#deployment-bundles-for-hosts-and-base-images) packages one reviewed build for reuse on compatible hosts and in base images. Operators can retrieve the archive or individual files. The archive digest connects approval and independent verification in the audit export.
- A Docker campaign dispatches approved, staged targets in operator-controlled batches. Healthy runtime evidence for the selected replacement and daemon gates the next batch. Canaries must all succeed. The operator can retry failed target checks or request rollback of the verified targets.
- Recurrence is opt-in. The policy prepares eligible changes from current findings in a defined package and repository scope. Publication, approval, merge and rollout require their own decisions.

## Acceptance and remaining limits

The isolated Keystone mirror exercised a direct Go module upgrade from pgx v5.7.2 to v5.9.2. The worker resolved the module, verified dependencies, ran offline Go tests and rescanned the result. Independent reconstruction and verification passed. Three advisories shared one patch. The application was left awaiting approval. These checks cover source remediation only.

A disposable GitOps fixture combined two separately approved paths, checked the combined patch with Git, and held publication when one approval was removed. The browser fixture selected two namespaces in one approval group and excluded a third namespace. The rollout fixtures checked that a missing health observation or a different Docker daemon holds the next batch.

A disposable offline PHP 8.2.28 fixture used a version marker to distinguish the test binaries. The first independent rebuild caught a variation in compiler inputs. A fixed sandbox hostname and the commit timestamp in `SOURCE_DATE_EPOCH` made the archive reproducible. The approved CLI and FPM downloads matched the archive. A disposable Debian image built with its Dockerfile ran both files, returned the marker in a FastCGI response and matched both approved digests. This exercised packaging and runtime compatibility only. The fixture did not apply a CVE fix or change any customer deployment.

Live provider publication, merge, CI, Kubernetes sync and replica health for this candidate remain untested. The normal merge process for grouped GitOps changes belongs to the provider. A changed base requires fresh verification. The Go worker currently handles standalone root modules with direct requirements, without workspaces, vendoring or replacements. Docker batches require a separate staged change per target. The campaign cannot infer a deployed service from a dependency graph, a successful build or an open pull request.
