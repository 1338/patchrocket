use serde_json::{Value, json};

use super::{Error, Store, TIME, id};

const REPO: &str = "https://bitbucket.org/fixture/image.git";
const PR: &str = "https://bitbucket.org/fixture/image/pull-requests/42";

pub(super) fn seed(store: &mut Store<'_>, scenario: &str) -> Result<(), Error> {
    let asset = store.asset(
        "repository",
        "/fixture/publication",
        "Fixture publication source",
        json!({"path":"/fixture/publication","source_url":REPO}),
    )?;
    let finding = store.finding(&asset, "PP-BROWSER-FIXTURE", "fixture/library", "HIGH")?;
    let canonical = if scenario == "pull-request-connection" {
        "https://git.example/fixture/archived-image.git"
    } else {
        REPO
    };
    store.connection("repository", "Fixture Bitbucket publication", json!({
        "target":REPO,"canonical_url":canonical,"role":"application","credential":"fixture:repository",
    }))?;

    let mut settings = json!({"bitbucket_credential":"fixture:repo"});
    if scenario == "release-delivery" {
        settings = delivery_settings(store)?;
    }
    if scenario == "release-registry" {
        let host = "registry.example";
        store.setting(
            &format!("registry:{}", &id(host)[..48]),
            json!({"host":host,"reference":"fixture:other-registry"}),
        )?;
    }
    let patch = "--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n-old\n+new\n";
    let checksum = id(patch);
    let digest = format!("sha256:{:064x}", 1);
    let expected = format!("registry.example/web@{digest}");
    let now = crate::worker::now();
    let suffixes: &[&str] = if scenario == "pull-request-connection" {
        &["e", "9", "8"]
    } else if scenario == "release-registry" {
        &["e", "9", "7"]
    } else {
        &["e", "9"]
    };
    for &suffix in suffixes {
        let change = suffix.repeat(24);
        let mut data = json!({
            "title":"Fixture publication docker-base","patch":patch,"patch_sha256":checksum,
            "source_url":REPO,"base_branch":"release/test","revision":"a".repeat(40),
            "image_verification":{"image":expected,"advisories":["PP-BROWSER-FIXTURE"],"digest":format!("sha256:{}", "e".repeat(64))},
            "plan":{"context":"fixture","namespace":"fixture","deployment":"web","container":"app",
                "fixed":expected,"current":"registry.example/web:current","files":["services/web/Dockerfile"]},
        });
        if scenario == "release-registry" && suffix == "9" {
            data["observed_image"] = json!(format!(
                "registry.example:5443/team/web@sha256:{}",
                "a".repeat(64)
            ));
        }
        if scenario == "release-rollout" {
            data["observed_image"] = json!(expected);
            data["finding"] = json!({"package":"fixture/library","type":"composer"});
        }
        store.change(&change, &asset, &finding, "approved", "docker-base", data)?;
        store.event(
            &change,
            "check",
            json!({"label":"Fixture package checks","passed":true}),
        )?;
        if suffix == "7" {
            continue;
        }
        let head = "b".repeat(40);
        let confirmed = suffix == "9" || matches!(scenario, "release-delivery" | "release-rollout");
        let mut publication = json!({
            "url":PR,"head":head,"provider":"bitbucket","repository":"fixture/image","base":"release/test","patch_sha256":checksum,
        });
        if matches!(scenario, "pull-request-connection" | "release-rollout")
            && matches!(suffix, "e" | "8")
        {
            publication["base_revision"] = json!(if suffix == "e" { "a" } else { "d" }.repeat(40));
        }
        store.event(&change, "export", publication)?;
        if suffix == "8" {
            store.event(
                &change,
                "publication_base_held",
                json!({
                    "actor":"fixture-admin","provider":"bitbucket","repository":"fixture/image",
                    "base":"release/test","base_revision":"a".repeat(40),"head":head,
                }),
            )?;
            continue;
        }
        let observed_pending = scenario == "pull-request-connection" && suffix == "e";
        store.event(&change, "merge", json!({
            "url":PR,"head":head,"confirmed":confirmed,
            "merge_request_sent":observed_pending.then_some(false),
            "note":if confirmed {"Pull request merged."} else if observed_pending {"Provider reports a pending merge."} else {"Merge requested. Awaiting provider confirmation."},
            "merge_commit":(confirmed && (matches!(scenario, "pull-request-connection" | "merge-confirmation-recovery") || (scenario == "release-rollout" && suffix == "e"))).then(|| "c".repeat(40)),
        }))?;
        if scenario == "merge-confirmation-recovery" && confirmed {
            store.insert(
                "INSERT INTO audit (id,change_id,kind,created_at,data) VALUES ($1,$2,'merge',$3,$4)",
                &[&"f".repeat(24), &change, TIME, &json!({
                    "url":PR,"head":head,"base":"staging","confirmed":true,"merge_commit":"b".repeat(40),
                }).to_string()],
            )?;
            store.setting(&format!("merge-queue:{change}"), json!({
                "status":"unconfirmed","job":7,"requested_by":"fixture-admin","confirmation_attempts":5,
                "confirmation_result":"The provider denied access. Check the managed repository credential.",
                "window":{"starts_at":now - 3600,"ends_at":now - 300},
                "note":"The provider still has no confirmed merge. Check provider status before retrying.",
                "binding":{"head":head,"url":PR,"fingerprint":checksum},
            }))?;
        }
        if scenario == "merge-confirmation-recovery" && !confirmed {
            store.setting(&format!("merge-queue:{change}"), json!({
                "status":"unconfirmed","job":8,"confirmation_job":23,"confirmation_attempts":5,
                "provider_retry_at":now + 600,
                "requested_by":"fixture-admin","window":{"starts_at":now - 3600,"ends_at":now - 300},
                "note":"The provider still has no confirmed merge. Check provider status before retrying.",
                "binding":{"head":head,"url":PR,"base":"release/test","revision":"a".repeat(40),
                    "remote":REPO,"fingerprint":checksum},
            }))?;
        }
        let mut release_settings = settings.clone();
        let mut result = blocked(
            "Jenkins",
            "Jenkins did not return build metadata. Check the job URL and read access.",
        );
        let mut next = now + 300;
        if scenario == "release-registry" && suffix == "9" {
            result = blocked(
                "Harbor",
                "Configure a managed pull credential for registry.example:5443 in Delivery integrations.",
            );
        }
        if scenario == "release-delivery" {
            if suffix == "e" {
                release_settings["infra_file"] = json!("argocd/web.yaml");
                result = blocked(
                    "Argo CD and Kubernetes",
                    "Configure the Application namespace and Argo CD read access in Delivery integrations.",
                );
                result["argo_application_namespace"] = json!("argocd-release");
            } else {
                result = blocked(
                    "infra repository",
                    "Configure the managed infrastructure repository and the target Argo CD Application and Deployment.",
                );
            }
        }
        if scenario == "release-rollout" {
            release_settings["jenkins_job"] = json!(if suffix == "e" {
                "https://jenkins.example/job/fixture"
            } else {
                "https://jenkins.example/job/waiting-release"
            });
            release_settings["infra_file"] = json!("argocd/web.yaml");
            release_settings["application"] = json!("web");
            release_settings["namespace"] = json!("fixture");
            release_settings["deployment"] = json!("web");
            release_settings["container"] = json!("app");
            result = rollout_result(suffix, &expected, &digest);
            if suffix == "e" {
                next = 0;
            }
        }
        let lease = if suffix == "e" && !matches!(scenario, "release-delivery" | "release-rollout")
        {
            now + 300
        } else {
            0
        };
        tracker(
            store,
            &change,
            next,
            lease,
            release_settings,
            result.clone(),
        )?;
        store.event(
            &change,
            "release_tracking",
            crate::release_poll::poll_result_audit(&result, None),
        )?;
    }
    if scenario == "release-queue" {
        untracked(store, &asset, &finding, "6", &expected, None)?;
        queue_history(store, &asset, now)?;
    }
    if scenario == "release-paused-placement" {
        untracked(store, &asset, &finding, "6", &expected, None)?;
        let change = "6".repeat(24);
        let name = "Fixture assigned release repository";
        let worker = "a".repeat(32);
        let connection = &id(&format!("patchrocket fixture connection:repository:{name}"))[..32];
        store.connection(
            "repository",
            name,
            json!({
                "target":"https://git.example/fixture/release.git","role":"infrastructure",
                "credential":"fixture:git","inventory_worker":worker
            }),
        )?;
        store.insert(
            "INSERT INTO release_tracking(id,next_at,lease_until,data)
             VALUES ($1,CAST(CAST($2 AS TEXT) AS BIGINT),0,$3)",
            &[
                &change,
                &now.to_string(),
                &json!({"native":true,"settings":{"infra_connection":connection,"infra_branch":"main",
                    "infra_file":"release.yaml","application":"release","namespace":"release",
                    "jenkins_job":"https://jenkins.example/job/release","bitbucket_credential":"fixture:bitbucket"},
                "result":{"status":"waiting","note":"Previous verification evidence is retained."}})
                .to_string(),
            ],
        )?;
        store.insert("INSERT INTO rust_jobs(queue_name,kind,payload,available_at)
            VALUES ($1,'poll-release',$2,CAST(CAST($3 AS TEXT) AS BIGINT))", &[
            &crate::queue::installation_queue(&worker),
            &json!({"id":change,"release_infra_connection_id":connection,"worker_installation":worker}).to_string(),
            &now.to_string(),
        ])?;
    }
    if scenario == "release-rollout" {
        let newer = format!("registry.example/web@sha256:{:064x}", 2);
        untracked(store, &asset, &finding, "6", &expected, Some(&newer))?;
        for context in ["fixture-production", "fixture-acceptance"] {
            let application = store.asset(
                "argo-application",
                &format!("{context}/argocd/web"),
                "web",
                json!({}),
            )?;
            let data = json!({"asset":application,"application":"web","namespace":"argocd","context":context,
                "operation":{"revisions":["a".repeat(40)],"phase":"Succeeded","finished_at":TIME}});
            store.insert(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
                 VALUES ($1,'argo_sync_observed','fixture-release-operator',1795165200,$2)",
                &[&id(&format!("{context}/release-sync")), &data.to_string()],
            )?;
        }
    }
    if scenario == "release-delivery" {
        let single = format!("registry.example/fixture/web@sha256:{}", "a".repeat(64));
        let ambiguous = format!("registry.example/fixture/web@sha256:{}", "b".repeat(64));
        observed_workloads(store, &single, &ambiguous)?;
        untracked(store, &asset, &finding, "6", &single, Some(&single))?;
        untracked(store, &asset, &finding, "5", &ambiguous, Some(&ambiguous))?;
    }
    Ok(())
}

fn untracked(
    store: &mut Store<'_>,
    asset: &str,
    finding: &str,
    prefix: &str,
    expected: &str,
    observed: Option<&str>,
) -> Result<(), Error> {
    let untracked = prefix.repeat(24);
    store.change(
        &untracked,
        asset,
        finding,
        "approved",
        "docker-base",
        json!({
            "title":"Fixture untracked publication","source_url":REPO,"observed_image":observed,
            "image_verification":{"image":expected,"advisories":["PP-BROWSER-FIXTURE"]},
        }),
    )?;
    store.event(
        &untracked,
        "export",
        json!({"url":PR,"provider":"bitbucket","repository":"fixture/image"}),
    )
}

fn observed_workloads(store: &mut Store<'_>, single: &str, ambiguous: &str) -> Result<(), Error> {
    let infra = "https://git.example/fixture/release-infra.git";
    let context = "fixture-release-cluster";
    let application_namespace = "argocd-release";
    let namespace = "web-apps";
    let repo = store.asset(
        "repository",
        infra,
        "Fixture release infrastructure",
        json!({"canonical_url":infra}),
    )?;
    store.connection(
        "cluster",
        "Fixture exact release workload scope",
        json!({
            "target":context,"namespace_mode":"selected","namespaces":[namespace],
            "credential_mode":"worker","argo_namespace":application_namespace,
        }),
    )?;
    store.connection("cluster", "Fixture all release namespaces", json!({
        "target":context,"namespace_mode":"all","credential_mode":"worker","argo_namespace":application_namespace,
    }))?;
    let ci = "https://jenkins.example/ci";
    store.setting(
        &format!("jenkins:{}", &id(ci)[..56]),
        json!({"server":ci,"reference":"fixture:ci-read"}),
    )?;
    let declaration = crate::kubernetes::discovery::trace::static_application(&json!({
        "apiVersion":"argoproj.io/v1alpha1","kind":"Application","metadata":{"name":"web-app","namespace":application_namespace},
        "spec":{"destination":{"server":"https://kubernetes.default.svc","namespace":namespace},
                "sources":[{"repoURL":REPO,"targetRevision":"release/test"},{"repoURL":infra,"targetRevision":"main"}]},
    }), "argocd/web.yaml").ok_or("Could not create fixture Argo CD declaration.")?;
    let app = store.asset(
        "argo-application",
        "fixture-release-app",
        "web-app",
        json!({
            "context":context,"namespace":application_namespace,"declarations":{(repo):declaration},
        }),
    )?;
    let scope = format!("{context}/{namespace}");
    let workload = store.asset(
        "workload",
        "fixture-release-deployment",
        "web-service",
        json!({"scope":scope,"controller":"Deployment"}),
    )?;
    let pod = store.asset(
        "pod",
        "fixture-release-pod",
        "web-service-pod",
        json!({"scope":scope}),
    )?;
    store.link(&workload, "MANAGED_BY", &app)?;
    store.link(&workload, "HOSTS", &pod)?;
    for (name, image, state) in [
        ("web", single, "observed"),
        ("previous", single, "absent"),
        ("primary", ambiguous, "observed"),
        ("sidecar", ambiguous, "observed"),
    ] {
        let container = store.asset(
            "container",
            &format!("fixture-release-{name}"),
            name,
            json!({
                "scope":scope,"running":state=="observed","discovery_state":state,"image":image,
            }),
        )?;
        store.link(&pod, "HOSTS", &container)?;
    }
    Ok(())
}

fn blocked(stage: &str, note: &str) -> Value {
    json!({"status":"blocked","stage":stage,"note":note,"checked_at":TIME,
        "checks":{"Bitbucket merge":{"detail":"b".repeat(40)}}})
}

fn rollout_result(suffix: &str, expected: &str, digest: &str) -> Value {
    let revision = "c".repeat(40);
    let mut result = json!({"stage":"Argo CD and Kubernetes","checked_at":TIME,"argo_application_namespace":"argocd",
        "native_upstream":{"build_revision":revision,"build_number":8},
        "artifact":{"image":expected,"tag":format!("registry.example/web:{revision}"),"digests":[digest]},
        "checks":{
            "Bitbucket merge":{"detail":"b".repeat(40),"url":PR,"passed":true},
            "Pinned source commit":{"detail":format!("{revision} descends from the merge commit"),"passed":true},
            "Jenkins build":{"detail":"#8 succeeded","url":"https://jenkins.example/job/fixture/8/","passed":true},
            "Harbor image and rescan":{"detail":expected,"passed":true},
            "Infrastructure pin":{"detail":format!("argocd/web.yaml at {}","a".repeat(40)),"passed":true},
            "Argo CD sync":{"detail":"web is synced and healthy","passed":true,"argo_source_revisions":[
                {"position":1,"reference":"charts/web","revision":"d".repeat(40)},
                {"position":2,"reference":"values","revision":revision},
            ]},
        }
    });
    if suffix == "e" {
        result["status"] = json!("verified");
        result["note"] = json!("Verified the release running in every ready replica.");
        result["checks"]["Kubernetes rollout"] = json!({
            "detail":"1/1 running the verified digest","ready":1,"expected":1,"unexpected":0,"passed":true,"issues":[],
            "connection":"fixture-production-connection","connection_name":"Production Kubernetes",
            "context":"fixture-production","namespace":"fixture","deployment":"web","container":"app",
            "application":"web","application_namespace":"argocd","deployment_uid":"fixture-release-deployment",
            "infrastructure_revision":"a".repeat(40),"infrastructure_manifest":"argocd/web.yaml",
        });
    } else {
        result["status"] = json!("waiting");
        result["note"] = json!("Waiting for Kubernetes rollout verification.");
        result["checks"]["Kubernetes rollout"] = json!({
            "detail":"1 of 1 replicas ready on the Harbor digest","ready":1,"expected":1,"passed":false,
            "issues":["Kubernetes has yet to observe the current Deployment generation."],
        });
    }
    result
}

fn tracker(
    store: &mut Store<'_>,
    change: &str,
    next: i64,
    lease: i64,
    settings: Value,
    result: Value,
) -> Result<(), Error> {
    store.insert(
        "INSERT INTO release_tracking(id,next_at,lease_until,data)
                  VALUES ($1,CAST(CAST($2 AS TEXT) AS BIGINT),CAST(CAST($3 AS TEXT) AS BIGINT),$4)",
        &[
            change,
            &next.to_string(),
            &lease.to_string(),
            &json!({"settings":settings,"result":result}).to_string(),
        ],
    )
}

fn delivery_settings(store: &mut Store<'_>) -> Result<Value, Error> {
    let repo = "Fixture release infrastructure";
    let cluster = "Fixture rollout worker cluster";
    store.connection("repository", repo, json!({
        "target":"https://git.example/fixture/release-infra.git","role":"infrastructure","credential":"fixture:release-infra",
    }))?;
    store.connection("cluster", cluster, json!({
        "target":"fixture-release-cluster","namespace":"web-apps","credential_mode":"worker","argo_namespace":"argocd-old",
    }))?;
    Ok(json!({
        "bitbucket_credential":"fixture:repo",
        "infra_connection":&id(&format!("patchrocket fixture connection:repository:{repo}"))[..32],
        "cluster_connection":&id(&format!("patchrocket fixture connection:cluster:{cluster}"))[..32],
        "infra_branch":"main","application":"web","namespace":"web-apps","deployment":"web","container":"app",
    }))
}

fn queue_history(store: &mut Store<'_>, asset: &str, now: i64) -> Result<(), Error> {
    let finding = store.finding(asset, "PP-QUEUE-RELEASE", "fixture/payments", "HIGH")?;
    let unavailable = "7".repeat(24);
    store.change(
        &unavailable,
        asset,
        &finding,
        "approved",
        "docker-base",
        json!({"title":"Fixture unavailable release"}),
    )?;
    tracker(
        store,
        &unavailable,
        now - 60,
        0,
        json!({"bitbucket_credential":"fixture:repo"}),
        blocked(
            "Bitbucket",
            "The tracked Bitbucket pull request is unavailable.",
        ),
    )?;
    for step in 1..=55 {
        let change = format!("ff{step:04x}{}", "5".repeat(18));
        let target = step == 55;
        let title = if target {
            "Payments_100% release".into()
        } else {
            format!("PaymentsX100Y release {step:02}")
        };
        store.change(
            &change,
            asset,
            if target { &finding } else { "" },
            "approved",
            "docker-base",
            json!({"title":title}),
        )?;
        let result = if target {
            blocked(
                "Harbor",
                "The Harbor rescan did not clear all selected advisories.",
            )
        } else {
            blocked(
                "Jenkins",
                "Jenkins did not return build metadata. Check the job URL and read access.",
            )
        };
        tracker(store, &change, now + 600 + step, 0, json!({}), result)?;
    }
    Ok(())
}
