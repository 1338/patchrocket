use super::*;
use crate::preparation::postgres::event;
use ::postgres::{Client, Transaction};

const FAILED: &str = "status='failed' AND (strategy IN ('composer','npm','gomod') OR
    (strategy='iac-image' AND data::jsonb->>'native_iac_preparation'='true') OR
    (strategy='docker-base' AND data::jsonb->>'native_docker_base'='true') OR
    (strategy='standalone-binary' AND data::jsonb->>'native_executable'='true'))";

pub(crate) fn available(db: &mut Client, id: &str) -> Result<bool, Error> {
    Ok(db
        .query_one(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM changes WHERE id=$1 AND {FAILED}
        AND jsonb_typeof(data::jsonb->'plan')='object')"
            ),
            &[&id],
        )?
        .try_get(0)?)
}

pub(crate) fn enqueue(
    tx: &mut Transaction<'_>,
    previous: &str,
    actor: &str,
) -> Result<Option<String>, Error> {
    let Some(row)=tx.query_opt(&format!("SELECT asset_id,finding_id,strategy,data FROM changes WHERE id=$1 AND {FAILED} FOR UPDATE"),
        &[&previous])? else {return Ok(None);};
    let attempt = Attempt {
        asset: row.try_get(0)?,
        finding: row.try_get(1)?,
        strategy: row.try_get(2)?,
        data: serde_json::from_str(row.try_get(3)?)?,
    };
    let id = retry_id(previous);
    if let Some(row)=tx.query_opt("SELECT asset_id=$2 AND finding_id=$3 AND strategy=$4 AND COALESCE(data::jsonb->>'retry_of'=$5,false)
         FROM changes WHERE id=$1",&[&id,&attempt.asset,&attempt.finding,&attempt.strategy,&previous])? {
        return Ok(row.try_get::<_,bool>(0)?.then_some(id));
    }
    let (fresh, job) = if attempt.strategy == "iac-image" {
        (
            iac_preparation::postgres::retry_data(
                tx,
                &attempt.finding,
                &attempt.asset,
                &attempt.data,
            )?,
            "prepare-iac-image",
        )
    } else if attempt.strategy == "docker-base" {
        (
            crate::docker_base::postgres::retry_data(
                tx,
                &attempt.finding,
                &attempt.asset,
                &attempt.data,
            )?,
            crate::docker_base::KIND,
        )
    } else if attempt.strategy == "standalone-binary" {
        (
            crate::executables::workflow::retry_data(tx, &attempt.asset, &attempt.data)?,
            crate::executables::workflow::KIND,
        )
    } else {
        (
            preparation::postgres::retry_data(
                tx,
                &attempt.finding,
                &attempt.asset,
                &attempt.strategy,
                &attempt.data,
            )?,
            "prepare-dependency",
        )
    };
    let Some(mut data) = fresh else {
        return Ok(None);
    };
    data["retry_of"] = json!(previous);
    let at = crate::worker::now();
    if tx.execute("INSERT INTO changes(id,asset_id,finding_id,status,created_at,strategy,data)
        VALUES ($1,$2,$3,'queued',to_char(to_timestamp($6::bigint) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00',$4,$5)
        ON CONFLICT(id) DO NOTHING",&[&id,&attempt.asset,&attempt.finding,&attempt.strategy,&data.to_string(),&at])?!=1 {
        return Ok(None);
    }
    let mut payload = json!({"id":id});
    let transport = if job == "prepare-iac-image" {
        iac_preparation::place_job(
            &crate::database::read::Connection::borrowed_generic(tx),
            &attempt.asset,
            &data,
            &mut payload,
            true,
        )?
    } else if matches!(
        job,
        "prepare-dependency" | crate::docker_base::KIND | crate::executables::workflow::KIND
    ) {
        crate::asset_schedules::place_repository_job(
            &crate::database::read::Connection::borrowed_generic(tx),
            &attempt.asset,
            &mut payload,
            true,
        )?
    } else {
        "jobs".to_owned()
    };
    crate::queue::enqueue_postgres(tx, &transport, job, &payload.to_string(), at)?;
    event(
        tx,
        &id,
        "transition",
        json!({"to":"queued","note":"Preparation retried from the recorded candidate inputs.","actor":actor,"retry_of":previous}),
    )?;
    Ok(Some(id))
}
