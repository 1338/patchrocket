use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{auth, database};

mod inventory;
mod releases;
mod workflows;

type Error = Box<dyn std::error::Error + Send + Sync>;

const TIME: &str = "2026-11-20T09:00:00+00:00";
const SOURCE: &str = "Browser test fixture";

enum Store<'a> {
    Sqlite(rusqlite::Transaction<'a>),
    Postgres(postgres::Transaction<'a>),
}

impl Store<'_> {
    fn insert(&mut self, sql: &str, values: &[&str]) -> Result<(), Error> {
        match self {
            Self::Sqlite(tx) => tx.execute(sql, rusqlite::params_from_iter(values))?,
            Self::Postgres(tx) => {
                let values: Vec<&(dyn postgres::types::ToSql + Sync)> = values
                    .iter()
                    .map(|value| value as &(dyn postgres::types::ToSql + Sync))
                    .collect();
                tx.execute(sql, &values)? as usize
            }
        };
        Ok(())
    }

    fn claim(&mut self, code: &str) -> Result<(), Error> {
        let query = "SELECT data FROM operator_settings WHERE id='auth:bootstrap'
                     AND NOT EXISTS (SELECT 1 FROM operator_settings WHERE id LIKE 'auth:local:%')";
        let data: String = match self {
            Self::Sqlite(tx) => tx.query_row(query, [], |row| row.get(0))?,
            Self::Postgres(tx) => tx
                .query_one(&format!("{query} FOR UPDATE"), &[])?
                .try_get(0)?,
        };
        if !auth::setup_state_matches(&serde_json::from_str(&data)?, code) {
            return Err("The preview needs a fresh fixture database and valid setup code.".into());
        }
        Ok(())
    }

    fn commit(self) -> Result<(), Error> {
        match self {
            Self::Sqlite(tx) => tx.commit()?,
            Self::Postgres(tx) => tx.commit()?,
        }
        Ok(())
    }

    fn asset(&mut self, kind: &str, key: &str, name: &str, data: Value) -> Result<String, Error> {
        let id = id(&format!("{kind}/{key}"));
        self.insert(
            "INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,$2,$3,$4,$5)",
            &[&id, kind, name, TIME, &data.to_string()],
        )?;
        Ok(id)
    }

    fn link(&mut self, source: &str, kind: &str, target: &str) -> Result<(), Error> {
        self.insert("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery) VALUES ($1,$2,$3,$4,$5)",
            &[source, target, kind, TIME, SOURCE])
    }

    fn connection(&mut self, kind: &str, name: &str, data: Value) -> Result<(), Error> {
        self.insert(
            "INSERT INTO inventory_connections(id,kind,name,data) VALUES ($1,$2,$3,$4)",
            &[
                &id(&format!("patchrocket fixture connection:{kind}:{name}"))[..32],
                kind,
                name,
                &data.to_string(),
            ],
        )
    }

    fn finding(
        &mut self,
        asset: &str,
        advisory: &str,
        package: &str,
        severity: &str,
    ) -> Result<String, Error> {
        self.observation(
            asset,
            SOURCE,
            TIME,
            true,
            json!({
                "advisory": advisory, "package": package, "severity": severity, "type": "composer",
                "target": "composer.lock", "version": "1.0.0", "fixed": "1.0.1",
            }),
        )
    }

    fn observation(
        &mut self,
        asset: &str,
        source: &str,
        at: &str,
        active: bool,
        data: Value,
    ) -> Result<String, Error> {
        let id = id(&json!([
            asset,
            source,
            data["advisory"],
            data["package"],
            data["target"]
        ])
        .to_string());
        self.insert(
            "INSERT INTO findings(id,asset_id,source,last_seen,active,data)
                      VALUES ($1,$2,$3,$4,CAST(CAST($5 AS TEXT) AS INTEGER),$6)",
            &[
                &id,
                asset,
                source,
                at,
                if active { "1" } else { "0" },
                &data.to_string(),
            ],
        )?;
        Ok(id)
    }

    fn change(
        &mut self,
        id: &str,
        asset: &str,
        finding: &str,
        status: &str,
        strategy: &str,
        data: Value,
    ) -> Result<(), Error> {
        self.insert(
            "INSERT INTO changes(id,asset_id,finding_id,status,strategy,created_at,data)
                      VALUES ($1,$2,$3,$4,$5,$6,$7)",
            &[
                id,
                asset,
                finding,
                status,
                strategy,
                TIME,
                &data.to_string(),
            ],
        )
    }

    fn event(&mut self, change: &str, kind: &str, data: Value) -> Result<(), Error> {
        let event = id(&format!("{change}/{kind}/{data}"));
        self.insert(
            "INSERT INTO audit(id,change_id,created_at,kind,data) VALUES ($1,$2,$3,$4,$5)",
            &[&event[..24], change, TIME, kind, &data.to_string()],
        )
    }

    fn setting(&mut self, key: &str, data: Value) -> Result<(), Error> {
        self.insert(
            "INSERT INTO operator_settings(id,data) VALUES ($1,$2)",
            &[key, &data.to_string()],
        )
    }
}

fn id(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

/// Populate a new dashboard fixture without installing the legacy application.
pub fn seed(
    store_path: &Path,
    postgres: Option<&str>,
    scenario: &str,
    code: &str,
    password: &str,
) -> Result<(), Error> {
    let scratch = store_path.canonicalize()?;
    let scratch = scratch
        .parent()
        .ok_or("Fixture store must have a parent directory.")?;
    match postgres {
        None => populate(
            Store::Sqlite(
                database::open(store_path)?
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?,
            ),
            scenario,
            code,
            password,
            scratch,
        ),
        Some(dsn) => populate(
            Store::Postgres(database::postgresql::connect(dsn)?.transaction()?),
            scenario,
            code,
            password,
            scratch,
        ),
    }
}

fn populate(
    mut store: Store<'_>,
    scenario: &str,
    code: &str,
    password: &str,
    scratch: &Path,
) -> Result<(), Error> {
    store.claim(code)?;
    let hash = auth::fixture_password_hash(password)?;
    let accounts = [
        ("fixture-admin", "admin"),
        ("fixture-operator", "operator"),
        ("fixture-viewer", "viewer"),
    ];
    for (name, role) in accounts {
        account(&mut store, name, role, &hash)?;
    }
    match scenario {
        "empty" => (),
        "many-users" => {
            for number in 1..=26 {
                account(
                    &mut store,
                    &format!("user-fleet-{number:03}"),
                    "viewer",
                    &hash,
                )?;
            }
        }
        "first-discovery-failure" => failure(&mut store)?,
        "docker-scan-handoff" => docker_handoff(&mut store)?,
        "registry-cleanup-history" => registry_cleanup(&mut store)?,
        "finding-runtime" => finding_runtime(&mut store)?,
        "fleet-campaign" => {
            let deployment = store.asset(
                "repository",
                "gitops",
                "Test deployment",
                json!({"role":"infrastructure","infra_context":"cluster"}),
            )?;
            for (index, namespace) in ["web-test", "api-test", "web-production"]
                .iter()
                .enumerate()
            {
                let name = namespace.split('-').next().unwrap();
                let file = format!("apps/{namespace}.yaml");
                let hash = format!("{index:064x}");
                let change = format!("{index:024x}");
                let finding = store.finding(
                    &deployment,
                    &format!("PP-IMAGE-{index}"),
                    "fixture/image",
                    "HIGH",
                )?;
                store.change(&change,&deployment,&finding,"approved","iac-image",json!({
                    "native_iac_preparation":true,"revision":"a".repeat(40),
                    "source_url":"https://github.com/test/deploy.git","base_branch":"main",
                    "candidate_image":format!("registry.example.test/{name}@sha256:{hash}"),"patch_sha256":hash,
                    "plan":{"context":"cluster","namespace":namespace,"deployment":name,"container":"service","file":file,"fixed":"replacement"}
                }))?;
            }
            for name in ["Billing", "Shipping"] {
                let repo=store.asset("repository",name,name,json!({"path":format!("/fixture/{name}"),"revision":"a".repeat(40),"scan_source":SOURCE,"scanned_at":TIME}))?;
                for (advisory, fixed) in [("PP-GO-A", "1.2.1"), ("PP-GO-B", "1.3.0")] {
                    store.observation(&repo,SOURCE,TIME,true,json!({"advisory":advisory,"package":"example.org/db","version":"v1.2.0","fixed":fixed,"target":"go.mod","type":"gomod","severity":"HIGH"}))?;
                }
            }
        }
        "finding-targets" => finding_targets(&mut store)?,
        "finding-sources" => inventory::provenance(&mut store, inventory::Provenance::Sources)?,
        "argo-sync-history" => inventory::argo_sync_history(&mut store, &"a".repeat(40))?,
        "finding-history" => inventory::provenance(&mut store, inventory::Provenance::History)?,
        "finding-kustomize" => inventory::provenance(&mut store, inventory::Provenance::Kustomize)?,
        "finding-argo-mapping-unavailable" => {
            inventory::provenance(&mut store, inventory::Provenance::ArgoMappingUnavailable)?
        }
        "finding-argo-helm-mapped" => {
            inventory::provenance(&mut store, inventory::Provenance::ArgoHelmMapped)?
        }
        "finding-argo-helm-ready" => {
            inventory::provenance(&mut store, inventory::Provenance::ArgoHelmReady)?
        }
        "legacy-scan-schedule" => inventory::legacy_scan_schedule(&mut store)?,
        "docker-base-preparation" => inventory::docker_base_preparation(&mut store, scratch)?,
        "executables" => inventory::executables(&mut store)?,
        "executable-builds" => workflows::executable_builds(&mut store, scratch)?,
        "vm-package-history" => workflows::vm_history(&mut store)?,
        "repository-audit" => repository_audit(&mut store)?,
        "docker-rollout" => inventory::docker_rollout(&mut store)?,
        "docker-scoped-operator" => inventory::docker_scoped_operator(&mut store)?,
        "queue-transports" => queue_transports(&mut store)?,
        "offline-worker-assignments" => {
            let worker = "a".repeat(32);
            store.connection(
                "registry",
                "Fixture offline registry worker",
                json!({
                    "target":format!("registry.example/fixture/image@sha256:{}", "b".repeat(64)),
                    "platform":"linux/amd64","inventory_worker":worker
                }),
            )?;
            store.connection("vm", "Fixture offline Linux worker", json!({
                "target":"fixture@vm.example.test","credential":"fixture:ssh","inventory_worker":worker
            }))?;
        }
        "delivery-discovery" => delivery_discovery(&mut store)?,
        "pull-request-connection" => {
            releases::seed(&mut store, scenario)?;
            inventory::argo_sync_history(&mut store, &"c".repeat(40))?;
        }
        "release-queue"
        | "release-paused-placement"
        | "merge-confirmation-recovery"
        | "release-registry"
        | "release-delivery"
        | "release-rollout" => releases::seed(&mut store, scenario)?,
        "many-connections" => {
            mixed(&mut store, scenario)?;
            many_connections(&mut store)?;
        }
        "default" | "remediation-timeline" | "finding-pages" | "approval-policy" => {
            mixed(&mut store, scenario)?
        }
        _ => return Err(format!("Unknown Rust fixture scenario {scenario}.").into()),
    }
    store.insert(
        "UPDATE operator_settings SET data=$1 WHERE id='auth:bootstrap'",
        &[r#"{"initialized":true}"#],
    )?;
    store.commit()
}

fn account(store: &mut Store<'_>, name: &str, role: &str, hash: &str) -> Result<(), Error> {
    store.insert("INSERT INTO operator_settings(id,data) VALUES ($1,$2)", &[
        &format!("auth:local:{name}"),
        &json!({"username":name,"role":role,"password":hash,"version":auth::random_hex::<16>()?,"bootstrap":role=="admin"}).to_string(),
    ])
}

fn repository_audit(store: &mut Store<'_>) -> Result<(), Error> {
    let remote = "https://git.example.test/fixture/shared.git";
    let first = store.asset(
        "repository",
        "audit-acceptance",
        "Audit acceptance",
        json!({
            "source_url":remote,"branch":"acceptance",
        }),
    )?;
    let second = store.asset(
        "repository",
        "audit-production",
        "Audit production",
        json!({
            "source_url":remote,"branch":"production",
        }),
    )?;
    let image = store.asset("image", "audit-shared", "Audit shared image", json!({}))?;
    store.link(&image, "BUILT_FROM", &first)?;
    store.link(&image, "BUILT_FROM", &second)?;
    let patch = "c".repeat(64);
    for (change, asset, actor) in [
        ("a".repeat(24), &first, "acceptance-approver"),
        ("b".repeat(24), &second, "production-approver"),
    ] {
        let finding = store.finding(asset, "PP-AUDIT-FIXTURE", "fixture/library", "HIGH")?;
        store.change(&change, asset, &finding, "approved", "composer", json!({}))?;
        store.event(
            &change,
            "transition",
            json!({
                "to":"approved","actor":actor,"note":"Internal approval note.","patch_sha256":patch
            }),
        )?;
    }
    for (attempt, digest, actor) in [
        ("a", patch.as_str(), "acceptance-verifier"),
        ("a", &"d".repeat(64), "older-verifier"),
        ("b", patch.as_str(), "production-verifier"),
    ] {
        store.event(
            &attempt.repeat(24),
            "independent",
            json!({"passed":true,"actor":actor,"patch_sha256":digest}),
        )?;
    }
    let scan = "INSERT INTO operational_audit (id,kind,actor,created_at,data)
        VALUES ($1,'on_demand_asset_scan',$2,CAST(CAST($3 AS TEXT) AS BIGINT),$4)";
    store.insert(
        scan,
        &[
            &id("audit-acceptance-scan"),
            "acceptance-scanner",
            "1700000000",
            &json!({"asset":first,"job":1,"outcome":"complete"}).to_string(),
        ],
    )?;
    for number in 2..=104 {
        store.insert(
            scan,
            &[
                &id(&format!("audit-production-scan/{number}")),
                "production-scanner",
                "1900000000",
                &json!({"asset":second,"job":number,"outcome":"complete"}).to_string(),
            ],
        )?;
    }
    store.insert(
        scan,
        &[
            &id("audit-shared-image-scan"),
            "shared-scanner",
            "1900000000",
            &json!({"asset":image,"job":105,"outcome":"complete"}).to_string(),
        ],
    )?;
    for (kind, actor, data) in [
        (
            "asset_scan_schedule_changed",
            "acceptance-schedule-editor",
            json!({"asset":first}),
        ),
        (
            "repository_link_created",
            "acceptance-link-editor",
            json!({"repository":first,"asset":image,"relationship":"PROVISIONED_BY"}),
        ),
    ] {
        store.insert(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,$2,$3,1700000000,$4)",
            &[&id(actor), kind, actor, &data.to_string()],
        )?;
    }
    Ok(())
}

fn failure(store: &mut Store<'_>) -> Result<(), Error> {
    let discovery = json!({
        "status":"failed","finished_at":TIME,"result":"Repository path does not exist.",
    });
    store.connection(
        "repository",
        "First source checkout",
        json!({
            "target":"/fixture/missing-checkout","status":"failed","operation":"discover",
            "queued_at":crate::worker::now()-10,"finished_at":TIME,"result":discovery["result"],
            "last_discovery":discovery,
        }),
    )?;
    store.connection("docker", "Saved Docker target", json!({"target":""}))
}

fn registry_cleanup(store: &mut Store<'_>) -> Result<(), Error> {
    store.asset("image", "cleanup-candidate", "Fixture cleanup candidate", json!({
        "digest":format!("registry-cleanup.example.invalid/fixture/image@sha256:{}", "a".repeat(64)),
    }))?;
    let host = "registry-history.example.invalid";
    for index in 1..=104 {
        let repository = match index {
            1 => "fixture/review_app",
            2 => "fixture/reviewxapp",
            _ => "fixture/build",
        };
        let digest = format!("sha256:{index:064x}");
        let key = id(&format!("{host}/{repository}@{digest}"));
        let request = &key[..32];
        let status = if index == 1 {
            "awaiting_approval"
        } else {
            "verified"
        };
        let created_at = format!("2026-11-20T08:{:02}:{:02}+00:00", index / 60, index % 60);
        store.setting(
            &format!("registry-cleanup-job:{request}"),
            json!({
                "id":request,"host":host,"repository":repository,"digest":digest,
                "actor":"fixture-admin","status":status,"created_at":created_at,
            }),
        )?;
    }
    Ok(())
}

fn finding_runtime(store: &mut Store<'_>) -> Result<(), Error> {
    let digest = format!("sha256:{}", "a".repeat(64));
    let image = store.asset(
        "image",
        "runtime-scan",
        "Fixture scanned image",
        json!({
            "digest":digest,"origin":"registry","scanned_at":TIME,
        }),
    )?;
    let alias = store.asset(
        "image",
        "runtime-alias",
        "Fixture observed image",
        json!({"digest":digest}),
    )?;
    let distinct = store.asset(
        "image",
        "runtime-other",
        "Fixture unrelated image",
        json!({"digest":format!("sha256:{}", "b".repeat(64))}),
    )?;
    let pod = store.asset("pod", "runtime-pod", "Fixture observed pod", json!({}))?;
    let workload = store.asset(
        "workload",
        "runtime-workload",
        "Fixture observed workload",
        json!({}),
    )?;
    store.link(&workload, "HOSTS", &pod)?;
    for index in 1..=52 {
        let name = format!("Fixture runtime container {index:02}");
        let scope = if index == 52 {
            "fixture-west"
        } else {
            "fixture-east"
        };
        let container = store.asset(
            "container",
            &name,
            &name,
            json!({"running":true,"scope":scope}),
        )?;
        store.link(&container, "RUNS", if index < 26 { &image } else { &alias })?;
        if index == 1 {
            store.link(&container, "RUNS", &alias)?;
        }
        if index == 52 {
            store.link(&pod, "HOSTS", &container)?;
        }
    }
    for (key, target, running) in [("stopped", &alias, false), ("unrelated", &distinct, true)] {
        let container = store.asset(
            "container",
            &format!("runtime-{key}"),
            &format!("Fixture runtime container {key}"),
            json!({"running":running}),
        )?;
        store.link(&container, "RUNS", target)?;
    }
    store.finding(&image, "PP-RUNTIME-FIXTURE", "fixture/runtime", "HIGH")?;
    Ok(())
}

fn queue_transports(store: &mut Store<'_>) -> Result<(), Error> {
    let now = crate::worker::now();
    let (queue, checks) = match store {
        Store::Sqlite(_) => ("patches", "kubernetes_checks"),
        Store::Postgres(_) => ("jobs", "jobs"),
    };
    for delay in [-60, 3600] {
        store.insert(
            "INSERT INTO rust_jobs(queue_name,kind,payload,available_at)
                      VALUES ($1,'preview-fixture','{}',CAST(CAST($2 AS TEXT) AS BIGINT))",
            &[queue, &(now + delay).to_string()],
        )?;
    }
    store.insert("INSERT INTO rust_jobs(queue_name,kind,payload,available_at,claimed_at,lease_until,attempts)
                  VALUES ($1,'preview-fixture','{}',CAST(CAST($2 AS TEXT) AS BIGINT),
                          CAST(CAST($2 AS TEXT) AS BIGINT),CAST(CAST($3 AS TEXT) AS BIGINT),1)",
        &[checks, &(now - 1800).to_string(), &(now - 60).to_string()])?;
    store.setting(
        "worker-presence:bbbbbbbbbbbbbbbbbbbbbbbb",
        json!({
            "host":"fixture-inventory-worker","transports":["jobs"],"seen":now,"stopped":false,
        }),
    )
}

fn delivery_discovery(store: &mut Store<'_>) -> Result<(), Error> {
    let west = (1..=27)
        .map(|index| {
            candidate(
                "jenkins",
                &format!("https://ci-{index:03}.example.invalid/jenkins"),
                &format!("Fixture pipeline {index:03}"),
            )
        })
        .collect::<Vec<_>>();
    let east = vec![
        candidate("flux", "flux.example.invalid", "Fixture Flux"),
        candidate("harbor", "registry.example.invalid:5000", "Fixture Harbor"),
    ];
    let cloud = vec![
        candidate("cluster", "known-eks", "Previously observed AWS cluster"),
        candidate(
            "registry",
            "removed-ecr.example.invalid",
            "Removed registry",
        ),
    ];
    for (source, candidates) in [
        ("Fixture West Fleet", west),
        ("Fixture East Fleet", east),
        ("AWS · 012345678901 / eu-west-1", cloud),
    ] {
        store.setting(
            &format!("delivery-source:{}", &id(source)[..48]),
            json!({
                "source":source,"observed_at":TIME,"candidates":candidates,"warnings":[],
            }),
        )?;
    }
    Ok(())
}

fn candidate(kind: &str, endpoint: &str, label: &str) -> Value {
    json!({"id":id(&format!("{kind}/{endpoint}/")),"kind":kind,"endpoint":endpoint,"label":label,
           "evidence":"Fixture discovery","namespace":"","connection_id":""})
}

fn docker_handoff(store: &mut Store<'_>) -> Result<(), Error> {
    let host = store.asset(
        "docker",
        "fixtures",
        "Fixture Docker host",
        json!({"context":"fixtures"}),
    )?;
    let empty = store.asset(
        "docker",
        "empty",
        "Fixture Docker empty host",
        json!({"context":"empty"}),
    )?;
    for (context, name, asset) in [
        ("fixtures", "Fixture Docker host", &host),
        ("empty", "Fixture Docker empty host", &empty),
    ] {
        store.connection("docker", name, json!({
            "target":context, "context":context, "status":"complete", "operation":"discover", "finished_at":TIME,
            "last_discovery":{"status":"complete","finished_at":TIME,"asset_id":asset},
        }))?;
    }
    let container = store.asset(
        "container",
        "fixtures/container",
        "Fixture Docker container",
        json!({"running":true}),
    )?;
    store.link(&host, "HOSTS", &container)?;
    let digest = format!("sha256:{}", "a".repeat(64));
    let image = store.asset(
        "image",
        &digest,
        "Fixture local image",
        json!({"digest":digest}),
    )?;
    store.link(&container, "RUNS", &image)?;
    let other = format!("sha256:{}", "b".repeat(64));
    store.asset(
        "image",
        &other,
        "Unrelated fixture image",
        json!({"digest":other}),
    )?;
    Ok(())
}

fn many_connections(store: &mut Store<'_>) -> Result<(), Error> {
    for number in 1..=26 {
        let mut docker = json!({"target":"fixture","context":"fixture"});
        if number == 26 {
            docker["status"] = json!("failed");
            docker["operation"] = json!("discover");
            docker["finished_at"] = json!(TIME);
            docker["result"] = json!("Fixture worker could not inspect the Docker context.");
        }
        store.connection(
            "docker",
            &format!("Connection paging fixture {number:03}"),
            docker,
        )?;
        store.connection(
            "repository",
            &format!("Repository paging fixture {number:03}"),
            json!({"target":format!("/fixture/paged-repository-{number}")}),
        )?;
        store.connection("cluster", &format!("Cluster paging fixture {number:03}"), json!({
            "target":format!("fixture-cluster-{number}"),"namespace":"fixture","credential_mode":"worker",
        }))?;
    }
    Ok(())
}

fn mixed(store: &mut Store<'_>, scenario: &str) -> Result<(), Error> {
    let image = store.asset("image", "fixture", "Fixture worker image", json!({
        "scan_source":SOURCE,"scanned_at":TIME,
        "sbom":{"components":[{"name":"shared","purl":"pkg:composer/fixture/shared@1.0.0","version":"1.0.0"}]},
    }))?;
    for index in 1..=21 {
        let container = store.asset(
            "container",
            &format!("fixture-container-{index}"),
            &format!("Fixture container {index}"),
            json!({"running":true}),
        )?;
        store.link(&container, "RUNS", &image)?;
    }
    let repository = store.asset(
        "repository",
        "/fixture/restricted",
        "Fixture restricted repository",
        json!({"path":"/fixture/restricted"}),
    )?;
    let finding = store.finding(&image, "PP-BROWSER-FIXTURE", "fixture/library", "HIGH")?;
    let change = "a".repeat(24);
    store.insert(
        "INSERT INTO changes(id,asset_id,finding_id,status,strategy,created_at,data)
                  VALUES ($1,$2,$3,'failed','composer',$4,$5)",
        &[
            &change,
            &repository,
            &finding,
            TIME,
            &json!({"title":"Fixture remediation","finding":{"advisory":"PP-BROWSER-FIXTURE"}})
                .to_string(),
        ],
    )?;
    check(store, &change, 1, "Fixture passing check", true, "")?;
    check(
        store,
        &change,
        2,
        "Fixture failed check",
        false,
        "Fixture lockfile error: conflicting version of fixture/library.",
    )?;
    if scenario == "approval-policy" {
        store.change(
            &"7a".repeat(12),
            &repository,
            &finding,
            "awaiting_approval",
            "composer",
            json!({"title":"Fixture patch awaiting approval"}),
        )?;
        store.insert(
            "INSERT INTO changes (id,asset_id,finding_id,status,strategy,created_at,data)
             VALUES ($1,$2,$3,'awaiting_approval','composer',$4,$5)",
            &[
                &"7b".repeat(12),
                &repository,
                &finding,
                "2026-11-21T09:00:00+00:00",
                &json!({"title":"Second fixture patch awaiting approval"}).to_string(),
            ],
        )?;
        store.change(
            &"7c".repeat(12),
            &repository,
            &finding,
            "awaiting_approval",
            "composer",
            json!({"title":"Fixture patch without approval wait history"}),
        )?;
        for (index, attempt, time) in [
            ("1", "7a", TIME),
            ("2", "7a", "2026-11-23T09:00:00+00:00"),
            ("3", "7b", "2026-11-22T09:00:00+00:00"),
        ] {
            store.insert(
                "INSERT INTO audit (id,change_id,kind,created_at,data)
                 VALUES ($1,$2,'transition',$3,$4)",
                &[
                    &id(&format!("approval-wait-{index}")),
                    &attempt.repeat(12),
                    time,
                    &json!({"to":"awaiting_approval"}).to_string(),
                ],
            )?;
        }
    }
    if scenario == "remediation-timeline" {
        let argo = "ac".repeat(12);
        store.change(
            &argo,
            &repository,
            &finding,
            "awaiting_approval",
            "iac-image",
            json!({"title":"Fixture Argo Kustomize image patch"}),
        )?;
        store.event(&argo, "check", json!({
            "label":"Rendered Argo Kustomize image pin","passed":true,"round":0,
            "log":"Rendered overlays/production from the committed source.",
            "argo_render":{
                "application_file":"apps/shop.yaml","deployment_revision":"d".repeat(40),
                "source_repository":"git.example.test/team/shop","source_revision":"c".repeat(40),
                "source_overlay":"overlays/production","baseline_image":format!("registry.example/team/shop:{}", "c".repeat(40)),
                "observed_image":format!("registry.example/team/shop@sha256:{}", "a".repeat(64)),
                "replacement_image":format!("registry.example/team/shop@sha256:{}", "b".repeat(64)),
                "internal_field":"fixture-internal-render-data"
            }
        }))?;
        let monitoring = "8".repeat(24);
        let digest = format!("sha256:{}", "8".repeat(64));
        let image = format!("registry.example/team/candidate@{digest}");
        store.change(&monitoring, &repository, &finding, "monitoring", "composer",
            json!({"title":"Fixture staged image target","candidate_image":digest,"candidate_registry_digests":[image]}))?;
        store.insert(
            "INSERT INTO rollout_schedules(id,not_before,lease_until,status,data) VALUES ($1,4102444800,0,$2,$3)",
            &[&monitoring, crate::rollout_schedule::PENDING,
                &json!({"native":true,"previous":"fixture-old","replacement":"fixture-new"}).to_string()],
        )?;
        for (event_id, kind, event) in [
            (
                "100888888888888888888888",
                "transition",
                json!({"to":"approved"}),
            ),
            (
                "200888888888888888888888",
                "check",
                json!({"label":"Rebuilt image scan","image":digest,"passed":true}),
            ),
        ] {
            store.insert(
                "INSERT INTO audit(id,change_id,created_at,kind,data) VALUES ($1,$2,$3,$4,$5)",
                &[event_id, &monitoring, TIME, kind, &event.to_string()],
            )?;
        }
        store.asset(
            "namespace",
            "fixture-east/production",
            "Fixture production namespace",
            json!({"context":"fixture-east","namespace":"production"}),
        )?;
        let staged = "9".repeat(24);
        let staged_image = format!("registry.example/team/staged@sha256:{}", "9".repeat(64));
        store.change(
            &staged,
            &repository,
            &finding,
            "deployed",
            "composer",
            json!({"title":"Fixture staged Kubernetes deployment"}),
        )?;
        store.event(
            &staged,
            "check",
            json!({"label":"Kubernetes running image","passed":true,"ready":1,"expected":1,
                "actor":"fixture-operator","image":staged_image,"connection_name":"Production Kubernetes",
                "context":"fixture-east","namespace":"production","deployment":"fixture-app","container":"web",
                "declared_image":staged_image,"generation":3,"resource_version":"200"}),
        )?;
        let rollout = "b".repeat(24);
        let digest = format!("sha256:{}", "a".repeat(64));
        let image = format!("registry.example/team/app@{digest}");
        let patch = "Fixture Kubernetes image update";
        store.change(
            &rollout,
            &repository,
            &finding,
            "approved",
            "iac-image",
            json!({"title":"Fixture Kubernetes rollout","patch":patch,"patch_sha256":id(patch),
                "candidate_image":image,"finding":{"advisory":"PP-BROWSER-FIXTURE"},
                "image_verification":{"image":image,"digests":[digest],"advisories":["PP-BROWSER-FIXTURE"]},
                "plan":{"context":"fixture-east","namespace":"production","deployment":"fixture-app","container":"web","fixed":image}
            }),
        )?;
        store.connection("cluster", "Fixture rollout target", json!({
            "target":"fixture-east","credential_mode":"worker","namespace_mode":"selected","namespaces":["production"],
        }))?;
        for (event_id, kind, event) in [
            (
                "100bbbbbbbbbbbbbbbbbbbbb",
                "check",
                json!({
                    "label":"Upstream image rescan","passed":true,"image":image,"advisory":"PP-BROWSER-FIXTURE",
                }),
            ),
            (
                "200bbbbbbbbbbbbbbbbbbbbb",
                "transition",
                json!({"to":"approved","actor":"fixture-admin"}),
            ),
        ] {
            store.insert(
                "INSERT INTO audit(id,change_id,created_at,kind,data) VALUES ($1,$2,$3,$4,$5)",
                &[
                    event_id,
                    &rollout,
                    "2026-11-18T10:00:00+00:00",
                    kind,
                    &event.to_string(),
                ],
            )?;
        }
        store.insert(
            "INSERT INTO audit(id,change_id,created_at,kind,data) VALUES ($1,$2,$3,'rollout_check',$4)",
            &[
                &"f".repeat(24),
                &rollout,
                "2026-11-19T10:00:00+00:00",
                &json!({
                    "label":"IaC rollout digest","passed":false,"ready":1,"expected":2,"unexpected":1,
                    "image":format!("registry.example/team/app@sha256:{}", "a".repeat(64)),
                    "declared_image":"registry.example/team/app:baseline","generation":2,"resource_version":"100",
                    "deployment_uid":"fixture-deployment-uid","ready_pod_uids":["fixture-ready-pod-uid"],
                }).to_string(),
            ],
        )?;
        store.event(&rollout, "rollout_unavailable", json!({
            "note":"Kubernetes unavailable.",
            "actor":"fixture-operator",
            "connection":"fixture-east","connection_name":"East Kubernetes",
            "context":"fixture-east","namespace":"production","deployment":"fixture-app","container":"web",
        }))?;
        store.insert(
            "INSERT INTO audit(id,change_id,created_at,kind,data) VALUES ($1,$2,$3,'rollout_scope_rejected',$4)",
            &[
                &"e".repeat(24),
                &rollout,
                "2026-11-19T13:00:00+00:00",
                &json!({
                    "note":"Choose a Kubernetes connection for the traced context and namespace.",
                    "actor":"fixture-admin","connection":"fixture-west","connection_name":"West Kubernetes",
                    "context":"fixture-east","namespace":"production","deployment":"fixture-app","container":"web",
                }).to_string(),
            ],
        )?;
        for step in 1..=50 {
            let log = if step == 50 {
                "Fixture final compatibility result."
            } else {
                "Fixture intermediate compatibility result."
            };
            check(
                store,
                &change,
                step + 2,
                &format!("Fixture compatibility check {step:02}"),
                true,
                log,
            )?;
        }
    }
    if scenario == "finding-pages" {
        let preview = store.asset(
            "image",
            "fixture-preview",
            "Fixture preview image",
            json!({"scanned_at":TIME}),
        )?;
        for index in 1..=102 {
            store.finding(
                &preview,
                &format!("PP-PREVIEW-{index:02}"),
                "fixture/preview",
                "MEDIUM",
            )?;
        }
    }
    Ok(())
}

fn check(
    store: &mut Store<'_>,
    change: &str,
    step: usize,
    label: &str,
    passed: bool,
    log: &str,
) -> Result<(), Error> {
    store.insert(
        "INSERT INTO audit(id,change_id,created_at,kind,data) VALUES ($1,$2,$3,'check',$4)",
        &[
            &format!("{step:024x}"),
            change,
            TIME,
            &json!({"label":label,"passed":passed,"log":log}).to_string(),
        ],
    )
}

fn finding_targets(store: &mut Store<'_>) -> Result<(), Error> {
    let source = "Fixture lockfile scan";
    let repository = store.asset(
        "repository",
        "fixture-multiple-lockfiles",
        "Fixture multiple lockfiles",
        json!({"scan_source":source,"scanned_at":TIME}),
    )?;
    for (folder, active) in [
        ("paymentsX100%", true),
        ("payments_100X", true),
        ("payments_100%", false),
    ] {
        store.observation(&repository, source, if active { TIME } else { "2026-11-20T08:15:00+00:00" }, active,
            json!({
                "advisory":"PP-TARGET-FIXTURE","title":"Fixture advisory in multiple lockfiles","severity":"HIGH",
                "type":"composer","package":"fixture/lockfile-package","version":"1.0.0","fixed":"1.0.1",
                "target":format!("services/{folder}/composer.lock"),
            }))?;
    }
    Ok(())
}
