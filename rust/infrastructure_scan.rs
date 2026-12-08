use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use postgres::Transaction;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{committed, database::read::Error, iac_preparation, kubernetes, worker::git_bytes};

pub(crate) struct Report {
    pub(crate) revision: String,
    context: String,
    data: Value,
}

impl Report {
    pub(crate) fn declaration_count(&self) -> usize {
        ["resources", "external"]
            .iter()
            .map(|key| self.data[*key].as_array().map_or(0, Vec::len))
            .sum()
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .filter(|value| value.len() <= 512 && !value.chars().any(char::is_control))
        .unwrap_or_default()
}

fn kind_document(document: &Value, path: &str, report: &mut Value, depth: usize) {
    if depth > 16 {
        return;
    }
    let kind = text(document, "kind");
    let name = text(&document["metadata"], "name");
    let namespace = text(&document["metadata"], "namespace");
    let api = text(document, "apiVersion");
    if kind == "List" {
        for entry in document["items"].as_array().into_iter().flatten() {
            kind_document(entry, path, report, depth + 1);
        }
        return;
    }
    if !kind.is_empty() && !name.is_empty() && !api.is_empty() {
        push(
            report,
            "resources",
            json!({"kind":kind,"name":name,"namespace":namespace,"path":path}),
        );
    }
    let spec = &document["spec"];
    match kind {
        "Application" if api == "argoproj.io/v1alpha1" => {
            if let Some(app) = kubernetes::discovery::trace::static_application(document, path) {
                for source in app["sources"].as_array().into_iter().flatten() {
                    external(report, "Argo CD source", text(source, "repository"), path);
                }
                external(
                    report,
                    "Argo CD destination",
                    text(&spec["destination"], "server"),
                    path,
                );
                push(report, "applications", app);
            }
        }
        "Service" if spec["type"] == "ExternalName" => {
            external(report, "External service", text(spec, "externalName"), path)
        }
        "ExternalSecret" | "ClusterExternalSecret" => external(
            report,
            "External secret store",
            text(&spec["secretStoreRef"], "name"),
            path,
        ),
        "Kustomization" => {
            for field in ["resources", "bases"] {
                for reference in document[field]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    if reference.contains("://")
                        || ["github.com/", "gitlab.com/", "bitbucket.org/"]
                            .iter()
                            .any(|prefix| reference.starts_with(prefix))
                    {
                        external(report, "Remote Kustomize source", reference, path);
                    }
                }
            }
        }
        _ => (),
    }
    if path.rsplit('/').next() == Some("Chart.yaml") {
        for dependency in document["dependencies"].as_array().into_iter().flatten() {
            external(
                report,
                "Helm chart repository",
                text(dependency, "repository"),
                path,
            );
        }
    }
}

fn external(report: &mut Value, kind: &str, target: &str, path: &str) {
    let identity = if target.contains("://") || target.contains('@') {
        crate::queue::dashboard::safe_repository_url(target)
    } else {
        target.split(['?', '#']).next().unwrap_or_default().into()
    };
    if !identity.is_empty() && identity.len() <= 512 && !identity.chars().any(char::is_control) {
        push(
            report,
            "external",
            json!({"kind":kind,"target":identity,"path":path}),
        );
    }
}

fn push(report: &mut Value, field: &str, entry: Value) {
    report[field]
        .as_array_mut()
        .expect("initialized report collection")
        .push(entry);
}

fn terraform(path: &str, raw: &str, report: &mut Value) {
    push(report, "terraform", json!(path));
    if !path.ends_with(".tf.json") {
        return;
    }
    let Ok(data) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    for (kind, labels) in data["resource"].as_object().into_iter().flatten() {
        for name in labels
            .as_object()
            .into_iter()
            .flat_map(|labels| labels.keys())
        {
            push(
                report,
                "resources",
                json!({"kind":format!("Terraform {kind}"),"name":name,"namespace":"","path":path}),
            );
        }
    }
    for (kind, labels) in data["data"].as_object().into_iter().flatten() {
        for name in labels
            .as_object()
            .into_iter()
            .flat_map(|labels| labels.keys())
        {
            external(
                report,
                "Terraform data source",
                &format!("{kind}.{name}"),
                path,
            );
        }
    }
}

fn bindings(
    document: &Value,
    path: &str,
    origin: Option<&str>,
    argo: &mut BTreeMap<String, BTreeSet<String>>,
    kustomize: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let api = text(document, "apiVersion");
    if document["kind"] == "Kustomization"
        && api.starts_with("kustomize.config.k8s.io/")
        && text(document, "namePrefix").is_empty()
        && text(document, "nameSuffix").is_empty()
    {
        let namespace = text(document, "namespace");
        let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        for value in document["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let resource = value.strip_prefix("./").unwrap_or(value);
            let resolved = if parent.is_empty() {
                resource.into()
            } else {
                format!("{parent}/{resource}")
            };
            if !namespace.is_empty() && !resource.contains('/') && config_path(resource) {
                kustomize
                    .entry(resolved)
                    .or_default()
                    .insert(namespace.into());
            }
        }
    }
    if document["kind"] != "Application" || api != "argoproj.io/v1alpha1" {
        return;
    }
    let spec = &document["spec"];
    let namespace = text(&spec["destination"], "namespace");
    if namespace.is_empty()
        || !(spec["destination"]["server"] == "https://kubernetes.default.svc"
            || spec["destination"]["server"].is_null()
                && spec["destination"]["name"] == "in-cluster")
    {
        return;
    }
    let source = spec["sources"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(&spec["source"]));
    for entry in source {
        if ["chart", "plugin", "kustomize", "helm"]
            .iter()
            .any(|key| entry.get(key).is_some())
        {
            continue;
        }
        let directory = text(entry, "path");
        let repo = kubernetes::discovery::trace::identity(text(entry, "repoURL"));
        if origin.is_some()
            && origin == repo.as_deref()
            && (directory == "." || committed::relative_path(directory.trim_end_matches('/')))
        {
            argo.entry(if directory == "." {
                String::new()
            } else {
                directory.trim_end_matches('/').into()
            })
            .or_default()
            .insert(namespace.into());
        }
    }
}

fn config_path(path: &str) -> bool {
    committed::relative_path(path)
        && [".yaml", ".yml", ".json", ".tf"]
            .iter()
            .any(|suffix| path.ends_with(suffix))
}

pub(crate) fn scan(repo: &Path, asset: &Value) -> Result<Report, &'static str> {
    let revision = git_bytes(
        repo,
        &[
            "--no-replace-objects",
            "rev-parse",
            "--verify",
            "HEAD^{commit}",
        ],
        256,
    )?;
    let revision = std::str::from_utf8(&revision)
        .map_err(|_| "Could not read the recorded Git commit.")?
        .trim();
    if !committed::revision_id(revision) {
        return Err("Could not read the recorded Git commit.");
    }
    let tree = git_bytes(
        repo,
        &[
            "--no-replace-objects",
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            revision,
        ],
        8_000_000,
    )?;
    let scope = text(asset, "subdirectory");
    let origin = kubernetes::discovery::trace::identity(text(asset, "canonical_url"))
        .or_else(|| kubernetes::discovery::trace::identity(text(asset, "source_url")));
    let mut report =
        json!({"resources":[],"applications":[],"external":[],"terraform":[],"skipped":0});
    let mut skipped = 0;
    let (mut argo, mut kustomize) = (BTreeMap::new(), BTreeMap::new());
    let prefix = format!("{scope}/");
    for (index, path) in tree
        .split(|byte| *byte == 0)
        .filter_map(|path| std::str::from_utf8(path).ok())
        .filter(|path| config_path(path) && (scope.is_empty() || path.starts_with(&prefix)))
        .enumerate()
    {
        if index >= 500 {
            return Err(
                "The repository exceeds the infrastructure scan file limit. Choose a narrower scope.",
            );
        }
        let Ok(raw) = committed::text(repo, revision, path) else {
            skipped += 1;
            continue;
        };
        if path.ends_with(".tf") || path.ends_with(".tf.json") {
            terraform(path, &raw, &mut report);
            continue;
        }
        if raw.contains("{{") {
            skipped += 1;
            continue;
        }
        let Ok(documents) = iac_preparation::yaml_documents(&raw) else {
            skipped += 1;
            continue;
        };
        for doc in documents {
            let Some(document) = kubernetes::yaml_json(&doc) else {
                skipped += 1;
                continue;
            };
            kind_document(&document, path, &mut report, 0);
            bindings(
                &document,
                path,
                origin.as_deref(),
                &mut argo,
                &mut kustomize,
            );
        }
    }
    for resource in report["resources"]
        .as_array_mut()
        .expect("resource collection")
    {
        if !text(resource, "namespace").is_empty()
            || !matches!(
                text(resource, "kind"),
                "Deployment" | "StatefulSet" | "DaemonSet" | "CronJob" | "Job"
            )
        {
            continue;
        }
        let path = text(resource, "path");
        let parent = path.rsplit_once('/').map_or("", |(dir, _)| dir);
        if let Some(candidates) = kustomize.get(path).or_else(|| argo.get(parent))
            && candidates.len() == 1
        {
            let ns = candidates.first().expect("one namespace");
            let origin = if kustomize.contains_key(path) {
                "Kustomize"
            } else {
                "Argo CD"
            };
            resource["namespace"] = json!(ns);
            resource["namespace_from"] = json!(origin);
        }
    }
    report["skipped"] = json!(skipped);
    Ok(Report {
        revision: revision.into(),
        context: text(asset, "infra_context").into(),
        data: report,
    })
}

enum RecordStore<'a, 'tx> {
    Sqlite(&'a rusqlite::Connection),
    Postgres(&'a mut Transaction<'tx>),
}

pub(crate) fn record(
    tx: &mut Transaction<'_>,
    id: &str,
    raw: &str,
    report: Report,
    at: &str,
) -> Result<usize, Error> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubernetes:build-trace',0))",
        &[],
    )?;
    record_with(RecordStore::Postgres(tx), id, raw, report, at)
}

pub(crate) fn record_sqlite(
    tx: &rusqlite::Connection,
    id: &str,
    raw: &str,
    report: Report,
    at: &str,
) -> Result<usize, Error> {
    record_with(RecordStore::Sqlite(tx), id, raw, report, at)
}

fn record_with(
    mut store: RecordStore<'_, '_>,
    id: &str,
    raw: &str,
    mut report: Report,
    at: &str,
) -> Result<usize, Error> {
    store.clear_declarations(id)?;
    if !report.context.is_empty() {
        let mut names = BTreeMap::<_, Vec<String>>::new();
        for (observed, name, scope, controller) in store.workloads(&report.context)? {
            names
                .entry((scope, controller, name))
                .or_default()
                .push(observed);
        }
        for item in report.data["resources"]
            .as_array_mut()
            .expect("resource collection")
        {
            let ns = text(item, "namespace");
            let key = (
                format!("{}/{ns}", report.context),
                text(item, "kind").into(),
                text(item, "name").into(),
            );
            if !ns.is_empty()
                && let Some([observed]) = names.get(&key).map(Vec::as_slice)
            {
                item["observed"] = json!(observed);
                store.link(observed, id, at, "GitOps declaration")?;
            }
        }
        let mut apps = BTreeMap::<String, Vec<Value>>::new();
        for app in report.data["applications"]
            .as_array()
            .expect("application collection")
        {
            let id = format!(
                "{:x}",
                Sha256::digest(format!(
                    "argo-application/{}/{}/{}",
                    report.context,
                    text(app, "namespace"),
                    text(app, "name")
                ))
            );
            apps.entry(id).or_default().push(app.clone());
        }
        for (app_id, entries) in apps {
            let [app] = entries.as_slice() else { continue };
            let mut app = app.clone();
            app["infra_revision"] = json!(report.revision);
            let name = text(&app, "name");
            let namespace = text(&app, "namespace");
            let metadata = json!({"context":report.context,"namespace":namespace,"name":name,"declarations":{id:app}});
            store.application(&app_id, name, at, &metadata, id)?;
            store.link(&app_id, id, at, "Argo CD application definition")?;
        }
    }
    let count = report.declaration_count();
    let mut asset: Value = serde_json::from_str(raw)?;
    asset["revision"] = json!(report.revision);
    asset["infra_report"] = report.data;
    asset["scan_source"] = json!("Static infrastructure scan");
    asset["scanned_at"] = json!(at);
    asset["scan_attempted_at"] = json!(at);
    asset["scan_outcome"] = json!("complete");
    match &mut store {
        RecordStore::Sqlite(db) => db.execute(
            "UPDATE assets SET data=?2 WHERE id=?1 AND kind='repository'",
            [id, &asset.to_string()],
        )? as u64,
        RecordStore::Postgres(tx) => tx.execute(
            "UPDATE assets SET data=$2 WHERE id=$1 AND kind='repository'",
            &[&id, &asset.to_string()],
        )?,
    };
    Ok(count)
}

impl RecordStore<'_, '_> {
    fn clear_declarations(&mut self, id: &str) -> Result<(), Error> {
        let delete = "DELETE FROM asset_links WHERE target_id=$1 AND kind='DEPLOYED_FROM' AND discovery IN ('GitOps declaration','Argo CD application definition')";
        match self {
            Self::Sqlite(db) => {
                db.execute(delete, [id])?;
                db.execute(
                    "UPDATE assets SET data=json_remove(data,?1)
                    WHERE kind='argo-application' AND json_type(data,?1) IS NOT NULL",
                    [format!("$.declarations.{id}")],
                )?;
            }
            Self::Postgres(tx) => {
                tx.execute(delete, &[&id])?;
                tx.execute("UPDATE assets SET data=jsonb_set(data::jsonb,'{declarations}',(data::jsonb->'declarations')-$1::text)::text
                    WHERE kind='argo-application' AND data::jsonb->'declarations' ? $1::text", &[&id])?;
            }
        }
        Ok(())
    }

    fn workloads(&mut self, context: &str) -> Result<Vec<(String, String, String, String)>, Error> {
        Ok(match self {
            Self::Sqlite(db) => {
                let mut query = db.prepare("SELECT id,name,json_extract(data,'$.scope'),json_extract(data,'$.controller') FROM assets WHERE kind='workload'
                     AND substr(json_extract(data,'$.scope'),1,length(?1)+1)=?1||'/' AND json_extract(data,'$.controller') IS NOT NULL")?;
                query.query_map([context], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?
                    .collect::<Result<Vec<_>,_>>()?
            }
            Self::Postgres(tx) => tx.query("SELECT id,name,data::jsonb->>'scope',data::jsonb->>'controller' FROM assets WHERE kind='workload'
                AND left(data::jsonb->>'scope',length($1::text)+1)=$1||'/' AND data::jsonb->>'controller' IS NOT NULL", &[&context])?
                .into_iter().map(|row| Ok((row.try_get(0)?,row.try_get(1)?,row.try_get(2)?,row.try_get(3)?))).collect::<Result<Vec<_>,postgres::Error>>()?,
        })
    }

    fn application(
        &mut self,
        app: &str,
        name: &str,
        at: &str,
        metadata: &Value,
        id: &str,
    ) -> Result<(), Error> {
        match self {
            Self::Sqlite(db) => {
                db.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES (?1,'argo-application',?2,?3,?4)
                    ON CONFLICT(id) DO UPDATE SET data=json_set(assets.data,?5,json(?6)) WHERE assets.kind='argo-application'",
                    rusqlite::params![app,name,at,metadata.to_string(),format!("$.declarations.{id}"),metadata["declarations"][id].to_string()])?;
            }
            Self::Postgres(tx) => {
                tx.execute("INSERT INTO assets(id,kind,name,observed_at,data) VALUES ($1,'argo-application',$2,$3,$4)
                    ON CONFLICT(id) DO UPDATE SET data=jsonb_set(assets.data::jsonb,'{declarations}',
                    COALESCE(assets.data::jsonb->'declarations','{}'::jsonb) || (excluded.data::jsonb->'declarations'))::text
                    WHERE assets.kind='argo-application'", &[&app,&name,&at,&metadata.to_string()])?;
            }
        }
        Ok(())
    }

    fn link(&mut self, source: &str, target: &str, at: &str, origin: &str) -> Result<(), Error> {
        let sql = "INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery)
            VALUES ($1,$2,'DEPLOYED_FROM',$3,$4) ON CONFLICT DO NOTHING";
        match self {
            Self::Sqlite(db) => db.execute(sql, [source, target, at, origin])? as u64,
            Self::Postgres(tx) => tx.execute(sql, &[&source, &target, &at, &origin])?,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_rescan_replaces_declarations_and_preserves_observed_argo_evidence() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(
            "INSERT INTO assets VALUES ('repo','repository','infra','now','{}'),
             ('workload','workload','api','now','{\"scope\":\"fixture/prod\",\"controller\":\"Deployment\"}')",
        ).unwrap();
        let mut report = Report {
            revision: "a".repeat(40),
            context: "fixture".into(),
            data: json!({"resources":[{"name":"api","kind":"Deployment","namespace":"prod"}],
                "applications":[{"name":"service","namespace":"argocd"}],"external":[]}),
        };
        assert_eq!(record_sqlite(&db, "repo", "{}", report, "now").unwrap(), 1);
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM asset_links WHERE target_id='repo'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            2
        );
        db.execute(
            "UPDATE assets SET data=json_set(data,'$.sync','Synced') WHERE kind='argo-application'",
            [],
        )
        .unwrap();
        report = Report {
            revision: "b".repeat(40),
            context: "fixture".into(),
            data: json!({"resources":[],"applications":[],"external":[]}),
        };
        assert_eq!(
            record_sqlite(&db, "repo", "{}", report, "later").unwrap(),
            0
        );
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM asset_links WHERE target_id='repo'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let data: String = db
            .query_row(
                "SELECT data FROM assets WHERE kind='argo-application'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let data: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(data["sync"], "Synced");
        assert_eq!(data["declarations"], json!({}));
    }
}
