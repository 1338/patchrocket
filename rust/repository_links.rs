use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const IDENTITY: &str = "CASE kind WHEN 'image' THEN json_extract(data, '$.digest')
    WHEN 'repository' THEN json_extract(data, '$.subdirectory') WHEN 'workload' THEN json_extract(data, '$.scope')
    WHEN 'container' THEN json_extract(data, '$.context') WHEN 'linux' THEN json_extract(data, '$.ssh_alias') END";

#[derive(Deserialize)]
pub struct Form {
    pub asset: String,
    pub repository: String,
    pub relationship: String,
    pub _token: String,
}

fn relation(value: &str) -> Option<(&'static str, &'static str)> {
    match value {
        "source" => Some(("ASSOCIATED_SOURCE", "image")),
        "built-from" => Some(("BUILT_FROM", "image")),
        "deployment" => Some(("DEPLOYED_FROM", "image,workload,container")),
        _ => None,
    }
}

fn edge(asset: &str, relation: &str, repository: &str) -> String {
    let digest = format!(
        "{:x}",
        Sha256::digest(json!([asset, relation, repository]).to_string())
    );
    format!("/assets/{asset}#asset-relation-{digest}")
}

pub fn save(db: &Connection, form: &Form) -> rusqlite::Result<Option<String>> {
    let Some((kind, allowed)) = relation(&form.relationship) else {
        return Ok(None);
    };
    let inserted = db.execute(
        "INSERT INTO asset_links (source_id,target_id,kind,observed_at,discovery)
        SELECT a.id,r.id,?3,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),'Operator association'
        FROM assets a JOIN assets r ON r.id=?2 AND r.kind='repository'
        WHERE a.id=?1 AND instr(','||?4||',',','||a.kind||',')>0
        ON CONFLICT(source_id,target_id,kind) DO NOTHING",
        params![form.asset, form.repository, kind, allowed],
    )?;
    if inserted==0 && !db.query_row("SELECT EXISTS(SELECT 1 FROM asset_links l JOIN assets a ON a.id=l.source_id
        JOIN assets r ON r.id=l.target_id AND r.kind='repository'
        WHERE l.source_id=?1 AND l.target_id=?2 AND l.kind=?3 AND instr(','||?4||',',','||a.kind||',')>0)",
        params![form.asset,form.repository,kind,allowed],|row|row.get::<_,bool>(0))? {return Ok(None);}
    Ok(Some(edge(&form.asset, kind, &form.repository)))
}

pub(crate) fn save_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
) -> crate::database::read::Result<Option<String>> {
    let Some((kind, allowed)) = relation(&form.relationship) else {
        return Ok(None);
    };
    let inserted=tx.execute("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery)
        SELECT a.id,r.id,$3,to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00','Operator association'
        FROM assets a JOIN assets r ON r.id=$2 AND r.kind='repository'
        WHERE a.id=$1 AND a.kind=ANY(string_to_array($4,','))
        ON CONFLICT(source_id,target_id,kind) DO NOTHING",&[&form.asset,&form.repository,&kind,&allowed])?;
    if inserted==0 && !tx.query_one("SELECT EXISTS(SELECT 1 FROM asset_links l JOIN assets a ON a.id=l.source_id
        JOIN assets r ON r.id=l.target_id AND r.kind='repository'
        WHERE l.source_id=$1 AND l.target_id=$2 AND l.kind=$3 AND a.kind=ANY(string_to_array($4,',')))",
        &[&form.asset,&form.repository,&kind,&allowed])?.try_get::<_,bool>(0)? {
        return Ok(None);
    }
    Ok(Some(edge(&form.asset, kind, &form.repository)))
}

pub fn picker(
    db: &Connection,
    scope: &str,
    search: &str,
    page: i64,
) -> rusqlite::Result<Option<Value>> {
    picker_read(
        &crate::database::read::Connection::Sqlite(db),
        scope,
        search,
        page,
    )
    .map_err(|error| {
        error
            .downcast::<rusqlite::Error>()
            .map(|error| *error)
            .unwrap_or(rusqlite::Error::InvalidQuery)
    })
}

pub(crate) fn picker_read(
    db: &crate::database::read::Connection<'_>,
    scope: &str,
    search: &str,
    page: i64,
) -> crate::database::read::Result<Option<Value>> {
    let kinds = match scope {
        "repository" => "repository",
        "linux" => "linux",
        "scan" => "image,repository",
        other => match relation(other) {
            Some((_, kinds)) => kinds,
            None => return Ok(None),
        },
    };
    let search = search.trim();
    let exact = search.len() == 64 && search.bytes().all(|byte| byte.is_ascii_hexdigit());
    let pattern = format!(
        "%{}%",
        search
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_")
    );
    let mut rows=db.query(&format!(
        "SELECT id,kind,name,{IDENTITY} FROM assets
        WHERE ','||?1||',' LIKE '%,'||kind||',%' AND
        (CASE WHEN ?2=1 THEN id=lower(?3) WHEN ?3='' THEN TRUE ELSE lower(name) LIKE lower(?4) ESCAPE '!'
         OR lower({IDENTITY}) LIKE lower(?4) ESCAPE '!' END)
        ORDER BY lower(name),kind,id LIMIT 21 OFFSET ?5"
    ),&[&kinds,&i64::from(exact),&search,&pattern,&((page.clamp(1,100_000)-1)*20)],|row|
        Ok(json!({"id":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,"name":row.get::<_,String>(2)?,"identity":row.get::<_,Option<String>>(3)?}))
    )?;
    let next = rows.len() > 20;
    rows.truncate(20);
    Ok(Some(json!({"rows":rows,"next":next})))
}

fn choice(
    db: &crate::database::read::Connection<'_>,
    id: &str,
    kinds: &str,
) -> crate::database::read::Result<Option<Value>> {
    db.one(&format!("SELECT id,kind,name,{IDENTITY} FROM assets WHERE id=?1 AND ','||?2||',' LIKE '%,'||kind||',%'"),
        &[&id,&kinds],|row|Ok(json!({"id":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,
            "name":row.get::<_,String>(2)?,"identity":row.get::<_,Option<String>>(3)?})))
}

pub fn form_data(
    db: &Connection,
    asset: &str,
    repository: &str,
    relationship: &str,
) -> crate::database::read::Result<Value> {
    form_data_read(
        &crate::database::read::Connection::Sqlite(db),
        asset,
        repository,
        relationship,
    )
}

pub(crate) fn form_data_read(
    db: &crate::database::read::Connection<'_>,
    asset: &str,
    repository: &str,
    relationship: &str,
) -> crate::database::read::Result<Value> {
    let relationship = if relation(relationship).is_some() {
        relationship
    } else if choice(db, asset, "workload,container")?.is_some() {
        "deployment"
    } else {
        "source"
    };
    let (kind, allowed) = relation(relationship).expect("known relationship");
    let asset_choice = choice(db, asset, allowed)?;
    let repository_choice = choice(db, repository, "repository")?;
    let exists=asset_choice.is_some() && repository_choice.is_some() && db.one(
        "SELECT EXISTS(SELECT 1 FROM asset_links WHERE source_id=?1 AND target_id=?2 AND kind=?3)",
        &[&asset,&repository,&kind],|row|row.get::<_,bool>(0))?.unwrap_or_default();
    Ok(
        json!({"relationship":relationship,"asset":asset_choice,"repository":repository_choice,
        "view":exists.then(||edge(asset,kind,repository)),
        "asset_kinds":{"source":["image"],"built-from":["image"],"deployment":["image","workload","container"]}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restricts_links_and_keeps_discovery_evidence() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch("INSERT INTO assets VALUES ('image','image','Img %','time','{}'),('repo','repository','Repo','time','{}'),
          ('workload','workload','Work','time','{}'); INSERT INTO asset_links VALUES ('image','repo','BUILT_FROM','original','Discovery');").unwrap();
        let mut form = Form {
            asset: "workload".into(),
            repository: "repo".into(),
            relationship: "built-from".into(),
            _token: String::new(),
        };
        assert!(save(&db, &form).unwrap().is_none());
        form.asset = "image".into();
        assert!(
            save(&db, &form)
                .unwrap()
                .unwrap()
                .starts_with("/assets/image#asset-relation-")
        );
        assert_eq!(
            db.query_row("SELECT discovery FROM asset_links", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "Discovery"
        );
        form.relationship = "source".into();
        assert!(save(&db, &form).unwrap().is_some());
        assert_eq!(
            picker(&db, "source", "%", 1).unwrap().unwrap()["rows"][0]["id"],
            "image"
        );
        assert_eq!(
            picker(&db, "repository", "%", 1).unwrap().unwrap()["rows"],
            json!([])
        );
    }
}
