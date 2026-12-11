use ::postgres::{Client, GenericClient, IsolationLevel, Transaction};

use crate::{
    connections,
    database::read::{Connection as ReadConnection, Error},
    postgres_worker::Job,
    preparation::postgres::event,
    remote_git,
    worker::{git_bytes, now},
};

use super::*;

pub(crate) struct Target {
    pub(crate) source: Source,
    pub(crate) name: String,
    path: String,
    url: String,
    image: String,
    image_asset: String,
    platform: String,
    finding: Value,
    advisories: Vec<String>,
    credential: String,
}

pub(crate) fn plan(db: &mut impl GenericClient, id: &str) -> Result<Option<Target>, Error> {
    plan_with(&ReadConnection::borrowed_generic(db), id)
}

pub(super) fn plan_with(db: &ReadConnection<'_>, id: &str) -> Result<Option<Target>, Error> {
    let Some((image_asset, image, finding)) = db.one(
        "SELECT a.id,a.data,f.data FROM findings f JOIN assets a ON a.id=f.asset_id
        WHERE f.id=?1 AND f.active=1 AND f.source='Trivy' AND a.kind='image'",
        &[&id],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    )?
    else {
        return Ok(None);
    };
    let image: Value = serde_json::from_str(&image)?;
    let finding: Value = serde_json::from_str(&finding)?;
    let Some(source) = source(&image) else {
        return Ok(None);
    };
    let (version, advisory, package, ecosystem) = (
        text(&finding, "fixed"),
        text(&finding, "advisory"),
        text(&finding, "package"),
        text(&finding, "type"),
    );
    let platform = text(&image, "platform");
    let digest = text(&image, "digest");
    if version.is_empty()
        || advisory.is_empty()
        || package.is_empty()
        || ecosystem.is_empty()
        || !ecosystem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || matches!(ecosystem, "npm" | "composer")
        || !matches!(platform, "linux/amd64" | "linux/arm64")
        || !digest.rsplit_once('@').is_some_and(|(image, digest)| {
            valid_base_reference(image) && deployment::image_id(digest)
        })
    {
        return Ok(None);
    }
    let Some((name, raw)) = db.one(
        "SELECT name,data FROM assets WHERE id=?1 AND kind='repository'",
        &[&source.repository],
        |row| Ok((row.get(0)?, row.get::<_, String>(1)?)),
    )?
    else {
        return Ok(None);
    };
    let repository: Value = serde_json::from_str(&raw)?;
    if repository["demo"] == true
        || repository["role"] == "infrastructure"
        || !text(&repository, "subdirectory").is_empty()
    {
        return Ok(None);
    }
    let local = text(&repository, "path");
    let url = remote_git::origin(text(&repository, "canonical_url"))
        .or_else(|| remote_git::origin(text(&repository, "source_url")))
        .unwrap_or_default();
    if !Path::new(local).is_absolute() && url.is_empty() {
        return Ok(None);
    }
    let credential = if url.is_empty() {
        String::new()
    } else {
        db.one(
                "SELECT json_extract(data, '$.credential') FROM inventory_connections WHERE kind='repository'
                 AND json_extract(data, '$.target')=?1 AND COALESCE(json_extract(data, '$.subdirectory'),'')=''
                 AND json_extract(data, '$.last_discovery.asset_id')=?2
                 AND COALESCE(json_extract(data, '$.credential'),'')<>'' ORDER BY id LIMIT 1",
                &[&url,&source.repository], |row|row.get(0),
            )?.unwrap_or_default()
    };
    let advisories = db.query(
        "SELECT DISTINCT json_extract(data, '$.advisory') AS advisory FROM findings WHERE asset_id=?1 AND active=1
           AND source='Trivy' AND json_extract(data, '$.package')=?2 AND json_extract(data, '$.type')=?3
           AND COALESCE(json_extract(data, '$.fixed'),'')<>'' AND COALESCE(json_extract(data, '$.advisory'),'')<>''
         ORDER BY advisory LIMIT 501",
        &[&image_asset,&package,&ecosystem], |row|row.get::<_,String>(0),
    )?;
    if advisories.len() > 500 || !advisories.iter().any(|value| value == advisory) {
        return Ok(None);
    }
    Ok(Some(Target {
        source,
        name,
        path: local.into(),
        url: url.into(),
        image: digest.into(),
        image_asset,
        platform: platform.into(),
        finding,
        advisories,
        credential,
    }))
}

pub(crate) fn default_context(source: &Source) -> &str {
    source
        .dockerfile
        .rsplit_once('/')
        .map_or(".", |(parent, _)| parent)
}

pub(super) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

pub(crate) fn overlay_available(target: &Target) -> bool {
    overlay::available(&target.finding, default_context(&target.source))
}

pub(crate) fn verified_overlay_base(
    db: &mut Client,
    target: &Target,
) -> Result<Option<String>, Error> {
    verified_overlay_with(&ReadConnection::borrowed_generic(db), target)
}

pub(super) fn verified_overlay_with(
    db: &ReadConnection<'_>,
    target: &Target,
) -> Result<Option<String>, Error> {
    if !overlay_available(target) {
        return Ok(None);
    }
    let sql = "SELECT json_extract(data, '$.plan.base_image'),json_extract(data, '$.image_verification.nginx_version')
        FROM changes WHERE strategy='docker-base' AND status IN ('awaiting_approval','approved','monitoring','deployed')
        AND CAST(json_extract(data, '$.native_docker_base') AS TEXT) IN ('1','true')
        AND CAST(json_extract(data, '$.plan.nginx_overlay') AS TEXT) IN ('1','true')
        AND json_extract(data, '$.plan.package_fixed')=?1 AND json_extract(data, '$.plan.platform')=?2
        AND json_extract(data, '$.image_verification.digest') IS NOT NULL
        ORDER BY created_at DESC,id DESC LIMIT 20";
    let records = db.query(
        sql,
        &[&text(&target.finding, "fixed"), &target.platform],
        |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
            ))
        },
    )?;
    for (base, version) in records {
        if let Some(base) =
            base.filter(|base| overlay::replacement(base, &target.platform).is_some())
            && version.as_deref().is_some_and(overlay::package_version)
        {
            return Ok(Some(base));
        }
    }
    Ok(None)
}

fn data(target: &Target, inputs: &Selection<'_>) -> Option<Value> {
    let Selection {
        base_branch,
        current,
        fixed,
        context: proposed,
        overlay: is_overlay,
    } = *inputs;
    if !remote_git::valid_base(base_branch)
        || (!target.credential.is_empty() && !crate::secrets::valid_reference(&target.credential))
        || (target.credential.is_empty() && !Path::new(&target.path).is_absolute())
    {
        return None;
    }
    let module = default_context(&target.source);
    let context = context(module, proposed)?;
    let (current, replacement) = if is_overlay {
        if !overlay_available(target) || context != module {
            return None;
        }
        (
            overlay::CURRENT,
            overlay::replacement(fixed, &target.platform)?,
        )
    } else {
        if !valid_base_reference(current)
            || fixed == current
            || !valid_replacement(fixed, &target.platform)
        {
            return None;
        }
        (current, fixed.into())
    };
    let mut plan = json!({"dockerfile":target.source.dockerfile,"files":[target.source.dockerfile],"context":context,
        "current":current,"fixed":replacement,"advisories":target.advisories,"platform":target.platform,
        "ecosystem":target.finding["type"],"checks":["Dockerfile reference","Local container build","Rebuilt image scan"]});
    if is_overlay {
        plan["nginx_overlay"] = json!(true);
        plan["base_image"] = json!(fixed);
        plan["module"] = json!(module);
        plan["package_fixed"] = target.finding["fixed"].clone();
        plan["checks"] = json!([
            "Dockerfile reference",
            "Local container build",
            overlay::RUNTIME_CHECK,
            "Rebuilt image scan"
        ]);
    }
    Some(json!({
        "native_docker_base":true,"revision":target.source.revision,"source_url":target.url,
        "base_branch":base_branch,"repository":target.path,"source":"Trivy",
        "source_binding":format!("{:x}", Sha256::digest(target.credential.as_bytes())),
        "observed_image":target.image,"scanned_image_asset":target.image_asset,"finding":target.finding,"ai_attempts":0,
        "plan":plan,
    }))
}

pub(crate) struct Form {
    pub(crate) token: String,
    pub(crate) current: String,
    pub(crate) fixed: String,
    pub(crate) branch: String,
    pub(crate) context: String,
    pub(crate) mode: String,
}

impl Form {
    pub(crate) fn docker_base(&self) -> bool {
        !self.current.is_empty() || !self.context.is_empty() || !self.mode.is_empty()
    }

    pub(crate) fn invalid_selection(&self) -> &'static str {
        if self.docker_base() {
            if self.mode == "nginx-overlay" {
                "Choose the traced nginx module and a digest-pinned nginx unprivileged Alpine replacement."
            } else {
                "Choose the traced source branch, one current base image, a different digest-pinned replacement and a repository build context."
            }
        } else if self.fixed.is_empty() {
            "A supported preparation needs an active finding with a fixed version and a scanned local repository."
        } else {
            "Choose a different image from the same repository and a current deployment trace. Use a full commit tag for Argo Helm or a SHA-256 digest for other infrastructure targets."
        }
    }

    pub(crate) fn snapshot(&self, target: &Target) -> Option<Value> {
        if !matches!(self.mode.as_str(), "" | "static" | "nginx-overlay") {
            return None;
        }
        data(
            target,
            &Selection {
                base_branch: self.branch.trim(),
                current: self.current.trim(),
                fixed: self.fixed.trim(),
                context: self.context.trim(),
                overlay: self.mode == "nginx-overlay",
            },
        )
    }

    pub(crate) async fn read(
        form: &mut axum::extract::Multipart,
    ) -> Result<Self, axum::extract::multipart::MultipartError> {
        let mut result = Self {
            token: String::new(),
            current: String::new(),
            fixed: String::new(),
            branch: String::new(),
            context: String::new(),
            mode: String::new(),
        };
        while let Some(field) = form.next_field().await? {
            match field.name() {
                Some("_token") => result.token = field.text().await?,
                Some("current") => result.current = field.text().await?,
                Some("fixed") => result.fixed = field.text().await?,
                Some("base") => result.branch = field.text().await?,
                Some("context") => result.context = field.text().await?,
                Some("docker_mode") => result.mode = field.text().await?,
                _ => {}
            }
        }
        Ok(result)
    }
}

pub(crate) fn enqueue(
    tx: &mut Transaction<'_>,
    finding: &str,
    form: &Form,
    actor: &str,
) -> Result<Option<String>, Error> {
    if tx
        .query_opt(
            "SELECT id FROM findings WHERE id=$1 FOR UPDATE",
            &[&finding],
        )?
        .is_none()
    {
        return Ok(None);
    }
    let Some(target) = plan(tx, finding)? else {
        return Ok(None);
    };
    let Some(snapshot) = form.snapshot(&target) else {
        return Ok(None);
    };
    if let Some(row) = tx.query_opt(
        "SELECT id FROM changes WHERE finding_id=$1 AND asset_id=$2 AND strategy='docker-base'
         AND status IN ('queued','patching','verifying','awaiting_approval','approved','monitoring','deployed')
         AND data::jsonb->>'native_docker_base'='true'
         AND data::jsonb->>'revision'=$3 AND data::jsonb->>'base_branch'=$4
         AND data::jsonb->>'observed_image'=$5 AND data::jsonb->'plan'=$6::text::jsonb
         AND data::jsonb->'finding'=$7::text::jsonb AND data::jsonb->>'source_binding'=$8
         AND data::jsonb->>'source_url'=$9 AND data::jsonb->>'repository'=$10
         ORDER BY created_at DESC LIMIT 1",
        &[&finding,&target.source.repository,&target.source.revision,&form.branch.trim(),&target.image,
            &snapshot["plan"].to_string(),&snapshot["finding"].to_string(),&snapshot["source_binding"].as_str(),&target.url,&target.path],
    )? {
        return Ok(Some(row.try_get(0)?));
    }
    let id = connections::random_id()?[..24].to_owned();
    tx.execute(
        "INSERT INTO changes(id,asset_id,finding_id,status,created_at,strategy,data)
         VALUES ($1,$2,$3,'queued',to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00','docker-base',$4)",
        &[&id,&target.source.repository,&finding,&snapshot.to_string()],
    )?;
    let mut payload = json!({"id":id});
    let transport = crate::asset_schedules::place_repository_job(
        &ReadConnection::borrowed_generic(tx),
        &target.source.repository,
        &mut payload,
        true,
    )?;
    crate::queue::enqueue_postgres(tx, &transport, KIND, &payload.to_string(), now())?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Docker base-image replacement queued.","actor":actor}),
    )?;
    Ok(Some(id))
}

fn snapshot(
    tx: &mut impl GenericClient,
    id: &str,
    asset: &str,
    stored: &Value,
) -> Result<Option<(Target, Value)>, Error> {
    snapshot_with(plan(tx, id)?, asset, stored)
}

pub(super) fn snapshot_with(
    target: Option<Target>,
    asset: &str,
    stored: &Value,
) -> Result<Option<(Target, Value)>, Error> {
    let Some(target) = target.filter(|target| target.source.repository == asset) else {
        return Ok(None);
    };
    let plan = &stored["plan"];
    let selection = Selection {
        base_branch: text(stored, "base_branch"),
        current: text(plan, "current"),
        fixed: if plan["nginx_overlay"] == true {
            text(plan, "base_image")
        } else {
            text(plan, "fixed")
        },
        context: text(plan, "context"),
        overlay: plan["nginx_overlay"] == true,
    };
    let Some(fresh) = data(&target, &selection) else {
        return Ok(None);
    };
    let identical = fresh
        .as_object()
        .is_some_and(|fields| fields.iter().all(|(key, value)| stored[key] == *value));
    Ok(identical.then_some((target, fresh)))
}

pub(crate) fn retry_data(
    tx: &mut Transaction<'_>,
    finding: &str,
    asset: &str,
    stored: &Value,
) -> Result<Option<Value>, Error> {
    Ok(snapshot(tx, finding, asset, stored)?.map(|(_, data)| data))
}

fn build_selected(
    db: &mut Client,
    target: &Target,
    data: &Value,
) -> Result<Build, (&'static str, &'static str)> {
    let timeout = registry_scan::timeout_postgres(db).map_err(|why| ("Rebuilt image scan", why))?;
    let worker = if data["plan"]["nginx_overlay"] == true {
        preparation::postgres::settings(db).map_err(|_| {
            (
                "Frontend workspace build",
                "Could not read the npm worker settings.",
            )
        })?
    } else {
        Value::Null
    };

    build_with(target, data, timeout, &worker, |settings, branch| {
        remote_git::checkout_postgres_branch(db, settings, Some(branch))
    })
}

pub(super) fn build_with(
    target: &Target,
    data: &Value,
    timeout: std::time::Duration,
    worker: &Value,
    checkout_branch: impl FnOnce(&Value, &str) -> Result<remote_git::Checkout, &'static str>,
) -> Result<Build, (&'static str, &'static str)> {
    const SOURCE: &str = "Traced source revision";
    let branch = text(data, "base_branch");
    if target.credential.is_empty() {
        let path = Path::new(&target.path);
        let reference = format!("refs/heads/{branch}^{{commit}}");
        let commit = git_bytes(
            path,
            &["--no-replace-objects", "rev-parse", "--verify", &reference],
            256,
        )
        .map_err(|_| {
            (
                SOURCE,
                "The chosen branch is unavailable in the configured checkout.",
            )
        })?;
        if std::str::from_utf8(&commit).map(str::trim).ok() != Some(&target.source.revision) {
            return Err((
                SOURCE,
                "The branch does not match the recorded image build revision. Refresh the image source trace.",
            ));
        }
        return build(path, data, timeout, worker);
    }
    let settings = json!({"target":target.url,"credential":target.credential});
    let checkout = checkout_branch(&settings, branch).map_err(|why| (SOURCE, why))?;
    if checkout.revision() != target.source.revision {
        return Err((
            SOURCE,
            "The branch does not match the recorded image build revision. Refresh the image source trace.",
        ));
    }
    build(checkout.path(), data, timeout, worker)
}

pub(crate) fn verify_independent(
    db: &mut Client,
    finding: &str,
    asset: &str,
    stored: &Value,
) -> Result<(), &'static str> {
    let source = "The recorded Dockerfile or image trace changed. Prepare a new candidate.";
    let Some((target, inputs)) = snapshot(db, finding, asset, stored).map_err(|_| source)? else {
        return Err(source);
    };
    let build = build_selected(db, &target, &inputs).map_err(|(_, reason)| reason)?;
    if build.hash != stored["patch_sha256"] || build.patch != stored["patch"] {
        return Err("The independent build did not reproduce the approved candidate patch.");
    }
    Ok(())
}

pub(crate) fn matches_snapshot(
    db: &mut impl GenericClient,
    finding: &str,
    asset: &str,
    stored: &Value,
) -> Result<bool, Error> {
    Ok(snapshot(db, finding, asset, stored)?.is_some())
}

pub(crate) fn process(db: &mut Client, job: &Job) -> Result<&'static str, Error> {
    const STALE: (&str, &str) = (
        "Traced source revision",
        "The finding, Dockerfile trace, or source connection changed. Refresh inventory and retry.",
    );
    let id = text(&job.payload, "id");
    let mut tx = db.transaction()?;
    let row = tx.query_opt(
        "SELECT asset_id,finding_id,data FROM changes WHERE id=$1 AND strategy='docker-base'
         AND data::jsonb->>'native_docker_base'='true' AND status IN ('queued','patching','verifying') FOR UPDATE",
        &[&id],
    )?;
    let Some(row) = row else {
        return finish(tx, job, None, "superseded");
    };
    if !job.renew(&mut tx, now())? {
        return Ok("lease_lost");
    }
    let asset: String = row.try_get(0)?;
    let finding: String = row.try_get(1)?;
    let raw: String = row.try_get(2)?;
    let mut data: Value = serde_json::from_str(&raw)?;
    let inputs = snapshot(&mut tx, &finding, &asset, &data)?;
    let placed = crate::asset_schedules::repository_job_matches(
        &ReadConnection::borrowed_generic(&mut tx),
        &asset,
        &job.payload,
        job.transport(),
    )?;
    transition(
        &mut tx,
        id,
        "patching",
        "Preparing the traced Dockerfile and checking the rebuilt image.",
    )?;
    tx.commit()?;

    let output = if placed {
        inputs.map_or(Err(STALE), |(target, inputs)| {
            build_selected(db, &target, &inputs)
        })
    } else {
        Err(WORKER_CHANGED)
    };
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::Serializable)
        .start()?;
    if tx
        .query_opt(
            "SELECT id FROM changes WHERE id=$1 AND status='patching' AND data=$2 FOR UPDATE",
            &[&id, &raw],
        )?
        .is_none()
    {
        return finish(tx, job, None, "superseded");
    }
    let output = match output {
        Ok(_) if snapshot(&mut tx, &finding, &asset, &data)?.is_none() => Err(STALE),
        outcome => outcome,
    };
    match output {
        Ok(mut build) => {
            if !job.finish(&mut tx, now(), None)? {
                return Ok("lease_lost");
            }
            transition(
                &mut tx,
                id,
                "verifying",
                if build.nginx_version.is_some() {
                    "The committed Dockerfile replaces the traced nginx overlay with a pinned base."
                } else {
                    "The committed Dockerfile changed only the traced static base reference."
                },
            )?;
            let checks = record_build(&mut data, &build);
            tx.execute(
                "UPDATE changes SET data=$2 WHERE id=$1",
                &[&id, &data.to_string()],
            )?;
            for check in checks {
                event(&mut tx, id, "check", check)?;
            }
            transition(
                &mut tx,
                id,
                "awaiting_approval",
                "The exact rebuilt image was scanned. Review the patch before deployment.",
            )?;
            tx.commit()?;
            build.image.keep = true;
            Ok("complete")
        }
        Err((label, reason)) => {
            if !job.finish(&mut tx, now(), Some(reason))? {
                return Ok("lease_lost");
            }
            event(
                &mut tx,
                id,
                "check",
                json!({"label":label,"passed":false,"round":0,"log":reason}),
            )?;
            transition(&mut tx, id, "failed", reason)?;
            tx.commit()?;
            Ok("failed")
        }
    }
}

pub(super) fn record_build(data: &mut Value, build: &Build) -> Vec<Value> {
    data["image_verification"] = evidence(build, data);
    data["verification_image_id"] = json!(build.digest);
    data["patch_sha256"] = json!(build.hash);
    data["patch"] = json!(build.patch);
    let mut labels = vec!["Traced source revision", "Dockerfile reference"];
    if build.frontend_built {
        labels.extend(["Frontend dependency install", "Frontend workspace build"]);
    }
    labels.push("Local container build");
    if build.nginx_version.is_some() {
        labels.push(overlay::RUNTIME_CHECK);
    }
    labels.push("Rebuilt image scan");
    labels
        .into_iter()
        .map(|label| {
            let mut check = json!({"label":label,"passed":true,"round":0,"image":build.digest});
            if label == overlay::RUNTIME_CHECK {
                check["log"] = data["image_verification"]["runtime"].clone();
            }
            check
        })
        .collect()
}

fn transition(tx: &mut Transaction<'_>, id: &str, status: &str, note: &str) -> Result<(), Error> {
    tx.execute("UPDATE changes SET status=$2 WHERE id=$1", &[&id, &status])?;
    event(tx, id, "transition", json!({"to":status,"note":note}))
}

fn finish(
    mut tx: Transaction<'_>,
    job: &Job,
    reason: Option<&str>,
    status: &'static str,
) -> Result<&'static str, Error> {
    let finished = job.finish(&mut tx, now(), reason)?;
    tx.commit()?;
    Ok(if finished { status } else { "lease_lost" })
}
