use super::manifest::{Manifest, Registry, valid_digest};
use super::*;
use crate::{kubernetes::discovery::cleanup, postgres_worker::Job};

pub(crate) const KIND: &str = "registry-cleanup";
pub(super) const CHANGED: &str = "The artifact, configuration, or cleanup approval changed.";

pub(crate) fn process(db: &mut Client, queue: &Job) -> Result<&'static str, Error> {
    let mut tx = db.transaction()?;
    let request = queue.payload["request"]
        .as_str()
        .filter(|id| request_id(id));
    let entry = if let Some(id) = request {
        let key = format!("registry-cleanup-job:{id}");
        tx.query_opt(
            "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
            &[&key],
        )?
        .map(read_record)
        .transpose()?
        .map(|job| (key, job))
    } else {
        None
    };
    let Some((key, mut job)) = entry.filter(|(_, job)| {
        job["token"].is_string()
            && job["token"] == queue.payload["token"]
            && matches!(job["status"].as_str(), Some("queued" | "running"))
    }) else {
        queue.finish(&mut tx, crate::worker::now(), None)?;
        tx.commit()?;
        return Ok("superseded");
    };
    if job["status"] == "running" {
        return finish(
            tx,
            queue,
            &key,
            job,
            Err(
                "The previous cleanup was interrupted. Inspect the registry before requesting cleanup again.",
            ),
        );
    }
    if !queue.renew(&mut tx, crate::worker::now())? {
        return Ok("superseded");
    }
    job["status"] = json!("running");
    transition(&mut tx, &key, &job, "worker")?;
    tx.commit()?;

    let prepared = preflight(db, &job, &queue.payload, queue.transport());
    let mut tx = db.transaction()?;
    if !queue.renew(&mut tx, crate::worker::now())? {
        return Ok("superseded");
    }
    let outcome = match prepared {
        Ok((registry, checked_clusters)) => {
            tx.batch_execute("LOCK TABLE inventory_connections IN SHARE MODE")?;
            let current = read_record(tx.query_one(
                "SELECT data FROM operator_settings WHERE id=$1 FOR UPDATE",
                &[&key],
            )?)?;
            let image = candidate(&mut tx, job["asset"].as_str().unwrap_or_default())?;
            if current != job
                || !valid_approval(&job)
                || !matches_configuration(&mut tx, &job)?
                || !image.is_ok_and(|image| same_image(&image, &job))
                || clusters(&mut tx, false)? != checked_clusters
            {
                Err(CHANGED)
            } else {
                registry.delete_and_verify(job["digest"].as_str().unwrap_or_default())
            }
        }
        Err(error) => Err(error),
    };
    finish(tx, queue, &key, job, outcome)
}

fn finish(
    mut tx: Transaction<'_>,
    queue: &Job,
    key: &str,
    mut job: Value,
    outcome: Result<(), &'static str>,
) -> Result<&'static str, Error> {
    if !queue.finish(&mut tx, crate::worker::now(), outcome.err())? {
        return Ok("superseded");
    }
    let status = if outcome.is_ok() {
        "verified"
    } else {
        "failed"
    };
    job["status"] = json!(status);
    job["result"] = json!(
        outcome
            .err()
            .unwrap_or("Registry confirmed the exact artifact is absent.")
    );
    job["finished_at"] = json!(timestamp(&mut tx)?);
    transition(&mut tx, key, &job, "worker")?;
    tx.commit()?;
    Ok(if outcome.is_ok() {
        "complete"
    } else {
        "failed"
    })
}

pub(super) fn valid_approval(job: &Value) -> bool {
    job["approved_at"]
        .as_i64()
        .is_some_and(|at| (0..3600).contains(&crate::worker::now().saturating_sub(at)))
}

pub(super) fn clusters(db: &mut impl GenericClient, lock: bool) -> Result<Vec<Value>, Error> {
    let sql = format!(
        "SELECT data FROM inventory_connections WHERE kind='cluster' ORDER BY id{}",
        if lock { " FOR SHARE" } else { "" }
    );
    db.query(&sql, &[])?.into_iter().map(read_record).collect()
}

fn preflight(
    db: &mut Client,
    job: &Value,
    payload: &Value,
    transport: &str,
) -> Result<(Registry, Vec<Value>), &'static str> {
    if !valid_approval(job)
        || !candidate(db, job["asset"].as_str().unwrap_or_default())
            .map_err(|_| CHANGED)?
            .is_ok_and(|image| same_image(&image, job))
    {
        return Err(CHANGED);
    }
    let settings = checked_configuration(db, job)
        .map_err(|_| CHANGED)?
        .ok_or(CHANGED)?;
    let clusters = clusters(db, false).map_err(|_| "Could not load saved Kubernetes clusters.")?;
    if !route_matches(&settings, &clusters, job, payload, transport) {
        return Err("The cleanup worker or Kubernetes assignments changed after approval.");
    }
    let credential = settings["credential"].as_str().ok_or(CHANGED)?;
    let secret = crate::secrets::bundle_postgres(db, credential)
        .map_err(|_| "Could not load the managed registry cleanup credential.")?;
    let registry = check_registry(job, &settings, &secret, &clusters, |settings| {
        cleanup::references(db, settings)
    })?;
    Ok((registry, clusters))
}

pub(super) fn check_registry(
    job: &Value,
    settings: &Value,
    secret: &Value,
    clusters: &[Value],
    mut references: impl FnMut(&Value) -> Result<std::collections::BTreeSet<String>, &'static str>,
) -> Result<Registry, &'static str> {
    let host = job["host"].as_str().ok_or(CHANGED)?;
    let repository = job["repository"].as_str().ok_or(CHANGED)?;
    let registry = Registry::new(
        host,
        repository,
        settings["provider"].as_str().ok_or(CHANGED)?,
        secret,
    )?;
    let digest = job["digest"].as_str().ok_or(CHANGED)?;
    let manifest = registry.manifest(digest)?;
    if manifest.digest != digest {
        return Err("The registry did not confirm the exact approved digest.");
    }
    let mut checked = std::collections::BTreeSet::new();
    for settings in clusters {
        for image in references(settings)? {
            if checked.insert(image.clone()) {
                check_reference(
                    &image,
                    &format!("{host}/{repository}"),
                    &manifest,
                    |reference| registry.manifest(reference),
                )?;
            }
        }
    }
    Ok(registry)
}

fn check_reference(
    image: &str,
    repository: &str,
    target: &Manifest,
    resolve: impl FnOnce(&str) -> Result<Manifest, &'static str>,
) -> Result<(), &'static str> {
    const IN_USE: &str =
        "A Kubernetes workload, job, or retained ReplicaSet still references this artifact.";
    let digest = image
        .rsplit_once('@')
        .map(|(_, digest)| digest)
        .unwrap_or(image);
    if digest == target.digest || target.children.contains(digest) {
        return Err(IN_USE);
    }
    let Some(suffix) = image.strip_prefix(repository) else {
        return Ok(());
    };
    let reference = match suffix.as_bytes().first() {
        None => "latest",
        Some(b'@') if valid_digest(digest) => digest,
        Some(b':') => suffix[1..]
            .rsplit_once('@')
            .map_or(&suffix[1..], |(_, digest)| digest),
        _ => return Ok(()),
    };
    let found = resolve(reference)?;
    if found.digest == target.digest
        || target.children.contains(&found.digest)
        || found.children.contains(&target.digest)
        || !found.children.is_disjoint(&target.children)
    {
        return Err(IN_USE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_alias_digests_and_resolves_tags_conservatively() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let child = format!("sha256:{}", "b".repeat(64));
        let target = Manifest {
            digest: digest.clone(),
            children: [child.clone()].into(),
        };
        let repository = "registry.example.test/team/image";
        assert!(
            check_reference(
                &format!("mirror.test/team/image@{child}"),
                repository,
                &target,
                |_| unreachable!()
            )
            .is_err()
        );
        assert!(
            check_reference(
                &format!("{repository}:rollback"),
                repository,
                &target,
                |reference| {
                    assert_eq!(reference, "rollback");
                    Ok(Manifest {
                        digest: child,
                        children: Default::default(),
                    })
                }
            )
            .is_err()
        );
        assert!(
            check_reference(
                &format!("{repository}:missing"),
                repository,
                &target,
                |_| Err("Unavailable")
            )
            .is_err()
        );
        assert!(
            check_reference(
                "registry.example.test/team/other:latest",
                repository,
                &target,
                |_| unreachable!()
            )
            .is_ok()
        );
    }
}
