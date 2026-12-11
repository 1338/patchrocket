use serde_json::json;

use super::{Error, SOURCE, Store, TIME, id};

pub(super) fn argo_sync_history(store: &mut Store<'_>, revision: &str) -> Result<(), Error> {
    let operation = json!({
        "phase":"Succeeded","actor":"fixture-release-operator","automated":false,
        "finished_at":TIME,"revisions":["1.0.0",revision]
    });
    let asset = store.asset(
        "argo-application",
        "fixture-production",
        "Fixture production",
        json!({"context":"fixture","namespace":"argocd","observation":{
            "observed_at":TIME,"sync":"OutOfSync","health":"Healthy","destination":"production",
            "sync_operation":operation,
            "sources":[
                {"repository":"https://charts.example.test","chart":"shop","revision":"1.0.0",
                    "image_tag":"candidate","image_tag_origin":"parameter",
                    "values_files":["$values/production/pin.yaml","$missing/common.yaml"]},
                {"repository":"https://github.com/fixture/keystone-deploy.git","ref":"values",
                    "revision":"main","synced_revision":"b".repeat(40)},
                {"repository":"https://bitbucket.org/fixture/keystone.git","path":"overlays/production",
                    "revision":"main","kustomize_images":["shop=registry.example.test/team/shop:next"]}
            ]
        }}),
    )?;
    let data = json!({"asset":asset,"application":"Fixture production","context":"fixture",
        "namespace":"argocd","operation":operation});
    store.insert(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         VALUES ($1,$2,'fixture-release-operator',1795165200,$3)",
        &[
            &id("fixture-production-sync"),
            crate::operational_audit::ARGO_SYNC,
            &data.to_string(),
        ],
    )
}

pub(super) enum Provenance {
    Sources,
    History,
    Kustomize,
    ArgoMappingUnavailable,
    ArgoHelmMapped,
    ArgoHelmReady,
}

pub(super) fn provenance(store: &mut Store<'_>, mode: Provenance) -> Result<(), Error> {
    let source_url = "https://git.example/fixture/patch-source.git";
    let revision = "a".repeat(40);
    let source = store.asset("repository", "/fixture/patch-source", "Fixture patch source", json!({
        "path":"/fixture/patch-source","canonical_url":source_url,"revision":revision,"editable":[],
    }))?;
    let reference = format!("registry.example/fixture/patch@sha256:{}", "a".repeat(64));
    let finding = json!({
        "advisory":"PP-PREPARE-FIXTURE","severity":"LOW","type":"alpine","package":"fixture-package",
        "target":"Dockerfile","version":"1.0.0","fixed":"1.0.1",
    });
    let application = if matches!(mode, Provenance::History) {
        None
    } else {
        let declarations = store.asset(
            "repository",
            "/fixture/worker-declarations",
            "Fixture worker declarations",
            json!({}),
        )?;
        Some(store.asset(
            "argo-application",
            "fixture-patch-application",
            "Fixture patch application",
            json!({
                "declarations":{(&source):{"file":"deployment.yaml","destination":"fixture"},
                    (&declarations):{"file":"worker.yaml","destination":"fixture"}},
            }),
        )?)
    };
    let mut build = json!({"repository":source,"revision":revision,"dockerfile":"Dockerfile"});
    if let Some(application) = &application {
        build["applications"] = json!({(application):"Fixture patch application"});
    }
    let image = store.asset(
        "image",
        &reference,
        "Fixture patch target",
        json!({
            "digest":reference,"platform":"linux/amd64","build_sources":[build],
        }),
    )?;
    store.observation(&image, SOURCE, TIME, true, finding.clone())?;
    if let Some(application) = application {
        store.connection("repository", "Fixture patch repository connection",
            json!({"target":source_url,"canonical_url":source_url,"credential":"fixture-unused:patch-source"}))?;
        store.link(&image, "BUILT_FROM", &source)?;
        store.observation(&source, SOURCE, TIME, true, finding.clone())?;
        let container = store.asset(
            "container",
            "fixture-patch-container",
            "Fixture patch container",
            json!({"image":reference,"running":true}),
        )?;
        let pod = store.asset("pod", "fixture-patch-pod", "Fixture patch pod", json!({}))?;
        let workload = store.asset(
            "workload",
            "fixture-patch-workload",
            "fixture-workload",
            json!({"scope":"fixture-cluster/fixture"}),
        )?;
        store.link(&container, "RUNS", &image)?;
        store.link(&pod, "HOSTS", &container)?;
        store.link(&workload, "HOSTS", &pod)?;
        store.link(&workload, "MANAGED_BY", &application)?;
        let gitops_reference = format!("registry.example/fixture/gitops@sha256:{}", "b".repeat(64));
        let gitops_image = store.asset(
            "image",
            &gitops_reference,
            "Fixture GitOps image",
            json!({"digest":gitops_reference,"platform":"linux/amd64"}),
        )?;
        let gitops_container = store.asset("container", "fixture-gitops-container", "gitops", json!({
            "image":gitops_reference,"reference":gitops_reference,"running":true,"scope":"second-cluster/fixture",
            "declared_image":matches!(mode, Provenance::ArgoHelmReady).then(|| format!("registry.example/fixture/gitops:{revision}")),
            "discovery_state":"observed",
        }))?;
        let gitops_source = store.asset("repository", "/fixture/gitops-source", "Fixture GitOps source", json!({
            "path":"/fixture/gitops-source","canonical_url":"https://git.example/fixture/gitops-source.git","role":"infrastructure",
            "infra_context":"fixture-cluster","infra_report":{"resources":[{"kind":"Deployment","namespace":"fixture",
                "name":"fixture-workload","path":"deployment.yaml","observed":workload}]},
        }))?;
        let second_pod =
            store.asset("pod", "second-fixture-pod", "Fixture patch pod", json!({}))?;
        let second_workload = store.asset(
            "workload",
            "second-fixture-workload",
            "fixture-workload",
            json!({"scope":"second-cluster/fixture"}),
        )?;
        let declaration = json!({"resources":[{"observed":second_workload,"kind":"Deployment",
            "name":"fixture-workload","namespace":"fixture","path":"deployment.yaml"}]});
        let mut second_declaration = declaration.clone();
        if matches!(mode, Provenance::Kustomize) {
            second_declaration["resources"][0]["kustomize_overlays"] = json!([
                "components/pin/kustomization.yaml",
                "overlays/production/kustomization.yaml",
            ]);
            second_declaration["kustomize_images"] = json!([
                {"path":"overlays/production/kustomization.yaml","name":"fixture/image",
                 "new_name":"registry.example/fixture/gitops","digest":format!("sha256:{}","b".repeat(64))},
                {"path":"components/pin/kustomization.yaml","name":"fixture/helper","tag":"alternate"},
            ]);
        }
        let mut second_repository_data = json!({"path":"/fixture/second-deploy","role":"infrastructure",
            "infra_context":"second-cluster","revision":revision,"infra_report":second_declaration});
        if matches!(mode, Provenance::ArgoMappingUnavailable) {
            second_repository_data["argo_kustomize_pin"] = json!({
                "source_connection":"fixture-missing-argo-source","file":"apps/shop.yaml",
                "namespace":"fixture","deployment":"fixture-workload","container":"gitops"
            });
        }
        if matches!(mode, Provenance::ArgoHelmMapped | Provenance::ArgoHelmReady) {
            second_repository_data["argo_helm_pin"] = json!({
                "chart_connection":"fixture-chart","values_connection":"fixture-values","application_file":"apps/shop.yaml",
                "namespace":"fixture","deployment":"fixture-workload","container":"gitops"
            });
        }
        let second_repository = store.asset(
            "repository",
            "/fixture/second-deploy",
            "Second cluster deployment repository",
            second_repository_data.clone(),
        )?;
        let competing_repository = store.asset(
            "repository", "/fixture/competing-deploy", "Competing deployment repository",
            json!({"path":"/fixture/competing-deploy","role":"infrastructure","infra_context":"second-cluster",
                "revision":revision,"infra_report":declaration}),
        )?;
        store.link(&gitops_container, "RUNS", &gitops_image)?;
        store.link(&second_pod, "HOSTS", &gitops_container)?;
        store.link(&second_workload, "HOSTS", &second_pod)?;
        store.link(&second_workload, "DEPLOYED_FROM", &second_repository)?;
        if matches!(mode, Provenance::ArgoHelmReady) {
            for (id, name, data) in [
                (
                    "fixture-chart",
                    "Chart",
                    json!({"target":"/fixture/chart","canonical_url":"https://git.example/fixture/chart.git"}),
                ),
                (
                    "fixture-values",
                    "Values",
                    json!({"target":"/fixture/values","canonical_url":"https://git.example/fixture/values.git"}),
                ),
                (
                    "fixture-argo-helm",
                    "Argo Helm",
                    json!({"target":"/fixture/second-deploy",
                    "argo_helm_pin":second_repository_data["argo_helm_pin"],"last_discovery":{"asset_id":second_repository}}),
                ),
            ] {
                store.insert(
                    "INSERT INTO inventory_connections VALUES ($1,'repository',$2,$3)",
                    &[id, name, &data.to_string()],
                )?;
            }
        } else {
            store.insert(
                "INSERT INTO asset_links VALUES ($1,$2,'DEPLOYED_FROM',$3,'Operator association')",
                &[&second_workload, &competing_repository, TIME],
            )?;
        }
        store.link(&workload, "DEPLOYED_FROM", &gitops_source)?;
        let mut gitops_finding = finding;
        gitops_finding["advisory"] = json!("PP-GITOPS-SOURCE-FIXTURE");
        gitops_finding["target"] = json!(gitops_reference);
        store.observation(&gitops_image, SOURCE, TIME, true, gitops_finding)?;
        return Ok(());
    }

    retry_history(store, &revision)?;
    let records = [
        (
            "Fixture shared image attempt",
            json!(["PP-PREPARE-FIXTURE"]),
        ),
        (
            "Fixture different advisory attempt",
            json!(["PP-OTHER-FIXTURE"]),
        ),
        ("Fixture malformed legacy attempt", json!("legacy")),
    ];
    for (title, advisories) in records {
        store.change(&id(title)[..24], &image, &"e".repeat(64), "failed", "docker-base",
            json!({"title":title,"finding":finding,"observed_image":reference,"plan":{"advisories":advisories}}))?;
    }
    for number in 1..=25 {
        let title = format!("Fixture shared image attempt {number:02}");
        store.change(&id(&title)[..24], &image, &"e".repeat(64), "failed", "docker-base",
            json!({"title":title,"finding":finding,"observed_image":reference,"plan":{"advisories":["PP-PREPARE-FIXTURE"]}}))?;
    }
    Ok(())
}

fn retry_history(store: &mut Store<'_>, revision: &str) -> Result<(), Error> {
    let asset = store.asset(
        "repository",
        "/fixture/retry",
        "Fixture retry source",
        json!({"revision":revision,"path":"/fixture/retry"}),
    )?;
    let finding = json!({
        "advisory":"PP-RETRY-FIXTURE","severity":"LOW","type":"composer","package":"fixture/retry",
        "target":"composer.lock","version":"1.0.0","fixed":"1.0.1",
    });
    let finding_id = store.observation(&asset, SOURCE, TIME, true, finding.clone())?;
    let original = json!({
        "title":"Fixture retryable preparation","finding":finding,"source":SOURCE,"repository":"/fixture/retry",
        "revision":revision,"editable":[],"demo":false,
        "plan":{"package":"fixture/retry","installed":"1.0.0","fixed":"1.0.1","files":["composer.json","composer.lock"]},
    });
    let first = "1".repeat(24);
    store.change(
        &first,
        &asset,
        &finding_id,
        "failed",
        "composer",
        original.clone(),
    )?;
    store.event(
        &first,
        "transition",
        json!({"to":"failed","note":"Fixture worker could not open the checkout."}),
    )?;
    for number in 1..=50 {
        let suffix = match number {
            1 => " service_100%",
            2 => " servicex100y",
            _ => "",
        };
        let title = format!("Fixture retryable preparation {number:02}{suffix}");
        let mut data = if number == 1 {
            original.clone()
        } else {
            json!({"finding":finding})
        };
        data["title"] = json!(title);
        let change = id(&format!("finding history attempt {number}"));
        let change = &change[..24];
        if number == 1 {
            data["revision"] = json!("c".repeat(40));
            store.event(change, "transition", json!({"to":"failed","note":"Fixture checkout for the previous scan was unavailable."}))?;
        }
        let created = format!("2026-01-01T00:00:{number:02}+00:00");
        store.insert(
            "INSERT INTO changes(id,asset_id,finding_id,status,strategy,created_at,data)
                      VALUES ($1,$2,$3,'failed','composer',$4,$5)",
            &[change, &asset, &finding_id, &created, &data.to_string()],
        )?;
    }
    Ok(())
}

pub(super) fn executables(store: &mut Store<'_>) -> Result<(), Error> {
    let source = store.asset(
        "repository",
        "/fixture/executable-source",
        "Fixture executable source",
        json!({"path":"/fixture/executable-source"}),
    )?;
    for number in 1..=23 {
        let path = format!("/opt/fixture/{number:03}/bin/logshipper");
        let binary = store.asset("binary", &format!("fixture:{path}"), &format!("Log shipper · Fixture host {number:03}"), json!({
            "path":path,"host":"","repository":source,"revision":"d".repeat(40),"digest":id(&path),
            "builder":format!("sha256:{}","e".repeat(64)),"output":"dist/logshipper","build":"tools/build.sh","test":"tools/test.sh",
        }))?;
        let observed = format!("2026-11-20T08:{:02}:00+00:00", number % 23);
        store.insert(
            "UPDATE assets SET observed_at=$1 WHERE id=$2",
            &[&observed, &binary],
        )?;
        if number == 23 {
            store.observation(&binary, "Fixture executable scan", TIME, true, json!({
                "advisory":"PP-BINARY-FIXTURE","severity":"LOW","type":"go","package":"fixture/logger",
                "target":path,"version":"1.0.0","fixed":"1.0.1",
            }))?;
        }
    }
    Ok(())
}

pub(super) fn legacy_scan_schedule(store: &mut Store<'_>) -> Result<(), Error> {
    let asset = store.asset(
        "repository",
        "/fixture/legacy",
        "Fixture legacy repository",
        json!({}),
    )?;
    store.insert(
        "INSERT INTO scan_schedules(id,next_at,lease_until,interval_seconds,data) VALUES ($1,1,0,5400,$2)",
        &[&asset, &json!({"outcome":"failed","failure_reason":"Retained legacy scan diagnostic"}).to_string()],
    )
}

pub(super) fn docker_rollout(store: &mut Store<'_>) -> Result<(), Error> {
    let asset = store.asset(
        "repository",
        "/fixture/restricted",
        "Fixture restricted repository",
        json!({}),
    )?;
    let finding = store.finding(&asset, "PP-BROWSER-FIXTURE", "fixture/library", "HIGH")?;
    for (prefix, title, status, schedule) in [
        ("4b", "Fixture staged service patch", "monitoring", None),
        ("4c", "Fixture verified canary", "deployed", None),
        (
            "4d",
            "Fixture scheduled canary",
            "monitoring",
            Some("scheduled"),
        ),
        (
            "4e",
            "Fixture canceled canary",
            "monitoring",
            Some("canceled"),
        ),
        ("4f", "Fixture unscheduled change", "monitoring", None),
        (
            "47",
            "Fixture failed Docker schedule",
            "monitoring",
            Some("failed"),
        ),
    ] {
        let change = prefix.repeat(12);
        store.change(
            &change,
            &asset,
            &finding,
            status,
            "composer",
            json!({
                "title":title,"candidate_image":format!("sha256:{:064x}",4),
            }),
        )?;
        if prefix == "4f" {
            store.insert(
                "INSERT INTO audit(id,change_id,created_at,kind,data)
                 VALUES ('00000000000000000000004f',$1,'2026-01-01T00:00:00+00:00','transition',$2),
                        ('00000000000000000000005f',$1,'2026-01-01T00:00:01+00:00','check',$3)",
                &[&change,
                    &json!({"to":"approved","actor":"fixture-admin"}).to_string(),
                    &json!({"label":"Rebuilt image scan","passed":true,"image":format!("sha256:{:064x}",4)}).to_string()],
            )?;
        }
        if let Some(schedule) = schedule {
            let at = (crate::worker::now() + 3600).to_string();
            store.insert(
                "INSERT INTO rollout_schedules(id,not_before,lease_until,status,data)
                          VALUES ($1,CAST(CAST($2 AS TEXT) AS BIGINT),0,$3,$4)",
                &[
                    &change,
                    &at,
                    schedule,
                    &json!({"service":"fixture-canary","context":"fixture-docker","native":prefix == "47",
                        "target":{"daemon_id":"fixture-rollout-daemon"}})
                    .to_string(),
                ],
            )?;
        }
    }
    let staging = "46".repeat(12);
    let patch = "fixture Docker base patch";
    store.change(
        &staging,
        &asset,
        &finding,
        "approved",
        "docker-base",
        json!({"title":"Fixture approved image for staging","patch":patch,"patch_sha256":id(patch),
            "finding":{"advisory":"PP-BROWSER-FIXTURE","package":"fixture/library"},
            "plan":{"fixed":format!("registry.example.test/base@sha256:{}","e".repeat(64))},
            "image_verification":{"digest":format!("sha256:{:064x}",4),
                "advisories":["PP-BROWSER-FIXTURE"],"ecosystem":"alpine"}}),
    )?;
    store.insert(
        "INSERT INTO audit(id,change_id,created_at,kind,data)
         VALUES ('000000000000000000000046',$1,'2026-01-01T00:00:00+00:00','transition',$2)",
        &[
            &staging,
            &json!({"to":"approved","actor":"fixture-admin"}).to_string(),
        ],
    )?;
    for (prefix, passed) in [("4a", true), ("49", false)] {
        let rollback = prefix.repeat(12);
        let candidate = format!("sha256:{:064x}", 4);
        let replacement = "b".repeat(64);
        store.change(
            &rollback,
            &asset,
            &finding,
            "rolling_back",
            "composer",
            json!({
                "title": "Fixture interrupted Docker rollback",
                "candidate_image": candidate,
                "rollout": {
                    "context": if passed {"fixture-docker"} else {"fixture-rollout"},
                    "host": if passed {"unix:///tmp/fixture-rollback.sock"} else {"unix:///tmp/fixture-docker.sock"},
                    "daemon_id": if passed {"fixture-rollout-daemon"} else {"observed-docker-daemon"},
                    "service": "fixture-service",
                    "previous": "a".repeat(64),
                    "replacement": replacement,
                    "rollback_image": format!("sha256:{:064x}", 3)
                }
            }),
        )?;
        let mut recovery = json!({
            "label": "Restore previous Docker state",
            "passed": passed,
            "actor": "fixture-admin",
            "round": 0
        });
        if passed {
            recovery["container_id"] = json!(replacement);
            recovery["observed_image"] = json!(candidate);
            recovery["health"] = json!("healthy");
            recovery["docker_daemon_id"] = json!("fixture-rollout-daemon");
        }
        store.event(&rollback, "check", recovery)?;
        if !passed {
            store.event(
                &rollback,
                "transition",
                json!({"to":"approved","actor":"fixture-admin"}),
            )?;
            store.event(
                &rollback,
                "check",
                json!({"label":"Rebuilt image scan","passed":true,"image":candidate}),
            )?;
        }
    }
    Ok(())
}

pub(super) fn docker_scoped_operator(store: &mut Store<'_>) -> Result<(), Error> {
    docker_rollout(store)?;
    let other = store.asset(
        "repository",
        "docker-ungranted",
        "Fixture ungranted repository",
        json!({}),
    )?;
    let finding = store.finding(&other, "PP-SCOPE-FIXTURE", "fixture/library", "HIGH")?;
    store.change(
        &"48".repeat(12),
        &other,
        &finding,
        "approved",
        "docker-base",
        json!({"title":"Fixture outside deployment scope"}),
    )?;
    for (name, context, worker) in [
        ("Fixture authorized host", "fixture-allowed", "a".repeat(32)),
        ("Fixture separate host", "fixture-other", "b".repeat(32)),
    ] {
        let daemon = format!("{context}-daemon");
        let asset = store.asset(
            "docker",
            context,
            name,
            json!({"context":context,"daemon_id":daemon}),
        )?;
        store.connection(
            "docker",
            name,
            json!({"target":context,"context":context,
            "inventory_worker":worker,"last_discovery":{"asset_id":asset}}),
        )?;
    }
    store.setting(
        "worker-presence:docker-scope-older-worker",
        json!({
            "host": "fixture-older-docker-worker", "transports": ["jobs"],
            "installation_id": "a".repeat(32), "seen": crate::worker::now(),
        }),
    )?;
    Ok(())
}

pub(super) fn docker_base_preparation(
    store: &mut Store<'_>,
    scratch: &std::path::Path,
) -> Result<(), Error> {
    let source = store.asset(
        "repository",
        "docker-base-source",
        "Fixture Docker source",
        json!({"path":scratch.join("missing-checkout")}),
    )?;
    let image = store.asset("image", "docker-base-image", "Fixture Docker image", json!({
        "digest":format!("registry.example.test/fixture/image@sha256:{}","b".repeat(64)),
        "platform":"linux/amd64",
        "build_sources":[{"repository":source,"dockerfile":"Dockerfile","revision":"a".repeat(40)}],
    }))?;
    store.observation(
        &image,
        "Trivy",
        TIME,
        true,
        json!({
            "type":"debian","package":"sample","version":"1.0","fixed":"1.1",
            "advisory":"PATCHROCKET-FIXTURE","severity":"HIGH","target":"fixture",
        }),
    )?;
    Ok(())
}
