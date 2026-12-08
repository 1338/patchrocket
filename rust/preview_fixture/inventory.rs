use serde_json::json;

use super::{Error, SOURCE, Store, TIME, id};

pub(super) fn provenance(store: &mut Store<'_>, history: bool) -> Result<(), Error> {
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
    let application = if history {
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
            "Fixture patch workload",
            json!({}),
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
            json!({"digest":gitops_reference}),
        )?;
        let gitops_container = store.asset("container", "fixture-gitops-container", "gitops", json!({
            "image":gitops_reference,"reference":"registry.example/fixture/gitops:current","running":true,"scope":"fixture-cluster/fixture",
        }))?;
        let gitops_source = store.asset("repository", "/fixture/gitops-source", "Fixture GitOps source", json!({
            "path":"/fixture/gitops-source","canonical_url":"https://git.example/fixture/gitops-source.git","role":"infrastructure",
            "infra_context":"fixture-cluster","infra_report":{"resources":[{"kind":"Deployment","namespace":"fixture",
                "name":"Fixture patch workload","path":"deployment.yaml","observed":workload}]},
        }))?;
        store.link(&gitops_container, "RUNS", &gitops_image)?;
        store.link(&pod, "HOSTS", &gitops_container)?;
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
        if let Some(schedule) = schedule {
            let at = (crate::worker::now() + 3600).to_string();
            store.insert(
                "INSERT INTO rollout_schedules(id,not_before,lease_until,status,data)
                          VALUES ($1,CAST(CAST($2 AS TEXT) AS BIGINT),0,$3,$4)",
                &[
                    &change,
                    &at,
                    schedule,
                    &json!({"service":"fixture-canary","context":"fixture-docker"}).to_string(),
                ],
            )?;
        }
    }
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
