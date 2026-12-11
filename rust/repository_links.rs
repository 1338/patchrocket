use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const IDENTITY: &str = "CASE kind WHEN 'image' THEN json_extract(data, '$.digest')
    WHEN 'repository' THEN json_extract(data, '$.subdirectory') WHEN 'workload' THEN json_extract(data, '$.scope')
    WHEN 'container' THEN json_extract(data, '$.context') WHEN 'linux' THEN json_extract(data, '$.ssh_alias') ||
      COALESCE(' · port ' || CAST(json_extract(data, '$.ssh_port') AS TEXT), '') END";

#[derive(Deserialize)]
pub struct Form {
    pub asset: String,
    pub repository: String,
    pub relationship: String,
    pub _token: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub return_finding: String,
    #[serde(default)]
    pub provisioning_file: Option<String>,
    #[serde(default)]
    pub provisioning_revision: Option<String>,
}

fn relation(value: &str) -> Option<(&'static str, &'static str)> {
    match value {
        "source" => Some(("ASSOCIATED_SOURCE", "image")),
        "built-from" => Some(("BUILT_FROM", "image")),
        "deployment" => Some(("DEPLOYED_FROM", "image,workload,container")),
        "provisioning" => Some(("PROVISIONED_FROM", "linux")),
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

pub(crate) fn save(
    db: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> crate::database::read::Result<Option<String>> {
    let Some((kind, allowed)) = relation(&form.relationship) else {
        return Ok(None);
    };
    let (file, revision) = provisioning_file(&crate::database::read::Connection::Sqlite(db), form)?;
    let inserted = db.execute(
        "INSERT INTO asset_links (source_id,target_id,kind,observed_at,discovery)
        SELECT a.id,r.id,?3,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'),'Operator association'
        FROM assets a JOIN assets r ON r.id=?2 AND r.kind='repository'
        WHERE a.id=?1 AND instr(','||?4||',',','||a.kind||',')>0
          AND (?3<>'PROVISIONED_FROM' OR json_extract(r.data,'$.role')='infrastructure')
        ON CONFLICT(source_id,target_id,kind) DO NOTHING",
        params![form.asset, form.repository, kind, allowed],
    )?;
    if inserted==0 && !db.query_row("SELECT EXISTS(SELECT 1 FROM asset_links l JOIN assets a ON a.id=l.source_id
        JOIN assets r ON r.id=l.target_id AND r.kind='repository'
        WHERE l.source_id=?1 AND l.target_id=?2 AND l.kind=?3 AND instr(','||?4||',',','||a.kind||',')>0
          AND (?3<>'PROVISIONED_FROM' OR json_extract(r.data,'$.role')='infrastructure'))",
        params![form.asset,form.repository,kind,allowed],|row|row.get::<_,bool>(0))? {return Ok(None);}
    let changed = if let Some(path) = file {
        db.execute(
            "INSERT INTO provisioning_link_files(asset_id,repository_id,path,revision) VALUES (?1,?2,?3,?4)
             ON CONFLICT(asset_id,repository_id) DO UPDATE SET path=excluded.path, revision=excluded.revision
             WHERE provisioning_link_files.path<>excluded.path OR provisioning_link_files.revision<>excluded.revision",
            params![form.asset, form.repository, path, revision.as_deref().unwrap_or_default()],
        )? > 0
    } else if kind == "PROVISIONED_FROM" && form.provisioning_file.is_some() {
        db.execute(
            "DELETE FROM provisioning_link_files WHERE asset_id=?1 AND repository_id=?2",
            params![form.asset, form.repository],
        )? > 0
    } else {
        false
    };
    if inserted > 0 || changed {
        db.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES (?1,?2,?3,?4,?5)",
            params![
                crate::auth::random_hex::<16>()?,
                if inserted > 0 {
                    "repository_link_created"
                } else {
                    "repository_link_scope_changed"
                },
                actor,
                crate::worker::now(),
                link_record(form, kind, file, revision.as_deref())
            ],
        )?;
    }
    Ok(Some(edge(&form.asset, kind, &form.repository)))
}

pub(crate) fn save_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> crate::database::read::Result<Option<String>> {
    let Some((kind, allowed)) = relation(&form.relationship) else {
        return Ok(None);
    };
    let (file, revision) = provisioning_file(
        &crate::database::read::Connection::borrowed_transaction(tx),
        form,
    )?;
    let inserted=tx.execute("INSERT INTO asset_links(source_id,target_id,kind,observed_at,discovery)
        SELECT a.id,r.id,$3,to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS') || '+00:00','Operator association'
        FROM assets a JOIN assets r ON r.id=$2 AND r.kind='repository'
        WHERE a.id=$1 AND a.kind=ANY(string_to_array($4,','))
          AND ($3<>'PROVISIONED_FROM' OR r.data::jsonb->>'role'='infrastructure')
        ON CONFLICT(source_id,target_id,kind) DO NOTHING",&[&form.asset,&form.repository,&kind,&allowed])?;
    // Keep an existing association locked until the provisioning scope and audit record are saved.
    if inserted == 0 && tx.query_opt(
        "SELECT l.source_id FROM asset_links l JOIN assets a ON a.id=l.source_id
         JOIN assets r ON r.id=l.target_id AND r.kind='repository'
         WHERE l.source_id=$1 AND l.target_id=$2 AND l.kind=$3 AND a.kind=ANY(string_to_array($4,','))
           AND ($3<>'PROVISIONED_FROM' OR r.data::jsonb->>'role'='infrastructure')
         FOR UPDATE OF l",
        &[&form.asset, &form.repository, &kind, &allowed],
    )?.is_none() {
        return Ok(None);
    }
    let changed = if let Some(path) = file {
        tx.execute(
            "INSERT INTO provisioning_link_files(asset_id,repository_id,path,revision) VALUES ($1,$2,$3,$4)
             ON CONFLICT(asset_id,repository_id) DO UPDATE SET path=excluded.path, revision=excluded.revision
             WHERE provisioning_link_files.path<>excluded.path OR provisioning_link_files.revision<>excluded.revision",
            &[&form.asset, &form.repository, &path, &revision.as_deref().unwrap_or_default()],
        )? > 0
    } else if kind == "PROVISIONED_FROM" && form.provisioning_file.is_some() {
        tx.execute(
            "DELETE FROM provisioning_link_files WHERE asset_id=$1 AND repository_id=$2",
            &[&form.asset, &form.repository],
        )? > 0
    } else {
        false
    };
    if inserted > 0 || changed {
        tx.execute(
            "INSERT INTO operational_audit (id,kind,actor,created_at,data)
             VALUES ($1,$2,$3,$4,$5)",
            &[
                &crate::auth::random_hex::<16>()?,
                &if inserted > 0 {
                    "repository_link_created"
                } else {
                    "repository_link_scope_changed"
                },
                &actor,
                &crate::worker::now(),
                &link_record(form, kind, file, revision.as_deref()),
            ],
        )?;
    }
    Ok(Some(edge(&form.asset, kind, &form.repository)))
}

pub(crate) fn remove(
    tx: &rusqlite::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> crate::database::read::Result<Option<String>> {
    let Some((kind, _)) = relation(&form.relationship) else {
        return Ok(None);
    };
    if tx.execute(
        "DELETE FROM asset_links WHERE source_id=?1 AND target_id=?2 AND kind=?3
         AND discovery='Operator association'",
        params![form.asset, form.repository, kind],
    )? == 0
    {
        return Ok(None);
    }
    let file: Option<(String, Option<String>)> = if kind == "PROVISIONED_FROM" {
        use rusqlite::OptionalExtension;
        tx.query_row(
            "DELETE FROM provisioning_link_files WHERE asset_id=?1 AND repository_id=?2 RETURNING path, NULLIF(revision, '')",
            params![form.asset, form.repository],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?
    } else {
        None
    };
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         VALUES (?1,'repository_link_removed',?2,?3,?4)",
        params![
            crate::auth::random_hex::<16>()?,
            actor,
            crate::worker::now(),
            link_record(
                form,
                kind,
                file.as_ref().map(|(path, _)| path.as_str()),
                file.as_ref().and_then(|(_, revision)| revision.as_deref())
            )
        ],
    )?;
    Ok(Some(removal_destination(form)))
}

pub(crate) fn remove_postgres(
    tx: &mut postgres::Transaction<'_>,
    form: &Form,
    actor: &str,
) -> crate::database::read::Result<Option<String>> {
    let Some((kind, _)) = relation(&form.relationship) else {
        return Ok(None);
    };
    if tx.execute(
        "DELETE FROM asset_links WHERE source_id=$1 AND target_id=$2 AND kind=$3
         AND discovery='Operator association'",
        &[&form.asset, &form.repository, &kind],
    )? == 0
    {
        return Ok(None);
    }
    let file: Option<(String, Option<String>)> = if kind == "PROVISIONED_FROM" {
        tx.query_opt(
            "DELETE FROM provisioning_link_files WHERE asset_id=$1 AND repository_id=$2 RETURNING path, NULLIF(revision, '')",
            &[&form.asset, &form.repository],
        )?.map(|row| -> Result<_, postgres::Error> { Ok((row.try_get(0)?, row.try_get(1)?)) }).transpose()?
    } else {
        None
    };
    tx.execute(
        "INSERT INTO operational_audit (id,kind,actor,created_at,data)
         VALUES ($1,'repository_link_removed',$2,$3,$4)",
        &[
            &crate::auth::random_hex::<16>()?,
            &actor,
            &crate::worker::now(),
            &link_record(
                form,
                kind,
                file.as_ref().map(|(path, _)| path.as_str()),
                file.as_ref().and_then(|(_, revision)| revision.as_deref()),
            ),
        ],
    )?;
    Ok(Some(removal_destination(form)))
}

fn removal_destination(form: &Form) -> String {
    if crate::server::asset_id(&form.return_finding) {
        return format!("/findings/{}#prepare-patch", form.return_finding);
    }
    format!("/assets/{}", form.asset)
}

fn link_record(form: &Form, kind: &str, file: Option<&str>, revision: Option<&str>) -> String {
    json!({"asset":form.asset,"repository":form.repository,"relationship":kind,"provisioning_file":file,"provisioning_revision":revision}).to_string()
}

#[derive(Debug)]
pub(crate) struct InvalidProvisioningFile;

impl std::fmt::Display for InvalidProvisioningFile {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Choose a Terraform source file recorded for the infrastructure repository.")
    }
}

impl std::error::Error for InvalidProvisioningFile {}

#[derive(Debug)]
pub(crate) struct ProvisioningScanChanged;

impl std::fmt::Display for ProvisioningScanChanged {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("The infrastructure scan changed. Choose the Terraform file from the latest scan and save again.")
    }
}

impl std::error::Error for ProvisioningScanChanged {}

pub(crate) fn provisioning_review_destination(form: &Form) -> String {
    format!(
        "/settings/connections?link_asset={}&link_repository={}&relationship=provisioning&link_scan_changed=1#repository-links",
        form.asset, form.repository
    )
}

fn provisioning_file<'a>(
    db: &crate::database::read::Connection<'_>,
    form: &'a Form,
) -> crate::database::read::Result<(Option<&'a str>, Option<String>)> {
    let Some(path) = form
        .provisioning_file
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    else {
        return Ok((None, None));
    };
    if form.relationship != "provisioning" || !crate::committed::relative_path(path) {
        return Err(InvalidProvisioningFile.into());
    }
    let (files, revision) = terraform_inventory(db, &form.repository)?;
    if let Some(expected) = &form.provisioning_revision
        && expected != revision.as_deref().unwrap_or_default()
    {
        return Err(ProvisioningScanChanged.into());
    }
    if files.contains(path) {
        Ok((Some(path), revision))
    } else {
        Err(InvalidProvisioningFile.into())
    }
}

fn terraform_inventory(
    db: &crate::database::read::Connection<'_>,
    repository: &str,
) -> crate::database::read::Result<(std::collections::BTreeSet<String>, Option<String>)> {
    let raw = db.one(
        "SELECT data FROM assets WHERE id=? AND kind='repository' AND json_extract(data, '$.role')='infrastructure'",
        &[&repository],
        |row| row.get::<_, String>(0),
    )?;
    let data: Value = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or(Value::Null);
    let report = &data["infra_report"];
    let files = report["terraform"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|file| crate::committed::relative_path(file))
        .map(str::to_owned)
        .collect();
    let revision = report["revision"]
        .as_str()
        .filter(|revision| crate::committed::revision_id(revision))
        .map(str::to_owned);
    Ok((files, revision))
}

pub(crate) fn recent_changes(
    db: &crate::database::read::Connection<'_>,
) -> crate::database::read::Result<Vec<Value>> {
    db.query(
        "SELECT audit.id, audit.actor, audit.created_at, audit.data, a.name, r.name, audit.kind
         FROM operational_audit audit
         LEFT JOIN assets a ON a.id=json_extract(audit.data, '$.asset')
         LEFT JOIN assets r ON r.id=json_extract(audit.data, '$.repository')
         WHERE audit.kind IN ('repository_link_created', 'repository_link_removed', 'repository_link_scope_changed')
         ORDER BY audit.created_at DESC, audit.id DESC LIMIT 10",
        &[],
        |row| {
            let raw: String = row.get(3)?;
            let data: Value = serde_json::from_str(&raw)?;
            Ok(
                json!({"id":row.get::<_, String>(0)?, "actor":row.get::<_, String>(1)?,
                "created_at":row.get::<_, i64>(2)?, "asset_name":row.get::<_, Option<String>>(4)?,
                "repository_name":row.get::<_, Option<String>>(5)?, "asset":data["asset"],
                "repository":data["repository"],"relationship":data["relationship"],"provisioning_file":data["provisioning_file"],"kind":row.get::<_, String>(6)?}),
            )
        },
    )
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
    if let Some(repository) = scope.strip_prefix("terraform-files/") {
        if !crate::server::asset_id(repository) {
            return Ok(None);
        }
        let query = search.trim().to_ascii_lowercase();
        let offset = ((page.clamp(1, 100_000) - 1) * 20) as usize;
        let (files, revision) = terraform_inventory(db, repository)?;
        let mut rows: Vec<_> = files
            .into_iter()
            .filter(|path| path.to_ascii_lowercase().contains(&query))
            .skip(offset)
            .take(21)
            .map(|path| json!({"id":path,"name":path,"kind":"terraform-file","revision":revision}))
            .collect();
        let next = rows.len() > 20;
        rows.truncate(20);
        return Ok(Some(json!({"rows":rows,"next":next})));
    }
    let kinds = match scope {
        "repository" | "infrastructure-repository" => "repository",
        "linux" => "linux",
        "scan" => "image,repository",
        other => match relation(other) {
            Some((_, kinds)) => kinds,
            None => return Ok(None),
        },
    };
    let search = search.trim();
    let infrastructure = if scope == "infrastructure-repository" {
        "AND json_extract(data, '$.role') = 'infrastructure'"
    } else {
        ""
    };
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
        WHERE ','||?1||',' LIKE '%,'||kind||',%' {infrastructure} AND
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

pub(crate) fn populate_repository_picker(
    db: &crate::database::read::Connection<'_>,
    data: &mut Value,
) -> crate::database::read::Result<()> {
    data["selected_repository"] = saved_choice(db, &data["editing"]["repository"], "repository")?;
    data["repository_picker"] = json!("/api/settings/inventory-picker");
    Ok(())
}

pub(crate) fn saved_choice(
    db: &crate::database::read::Connection<'_>,
    saved: &Value,
    kind: &str,
) -> crate::database::read::Result<Value> {
    let Some(id) = saved.as_str().filter(|id| !id.is_empty()) else {
        return Ok(Value::Null);
    };
    Ok(choice(db, id, kind)?
        .unwrap_or_else(|| json!({"id":id,"kind":kind,"name":"Asset missing from inventory"})))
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
    } else if choice(db, asset, "linux")?.is_some() {
        "provisioning"
    } else if choice(db, asset, "workload,container")?.is_some() {
        "deployment"
    } else {
        "source"
    };
    let (kind, allowed) = relation(relationship).expect("known relationship");
    let asset_choice = choice(db, asset, allowed)?;
    let repository_choice = choice(db, repository, "repository")?;
    let discovery = if asset_choice.is_some() && repository_choice.is_some() {
        db.one(
            "SELECT discovery FROM asset_links WHERE source_id=?1 AND target_id=?2 AND kind=?3",
            &[&asset, &repository, &kind],
            |row| row.get::<_, String>(0),
        )?
    } else {
        None
    };
    let file: Option<(String, String)> = if relationship == "provisioning" && discovery.is_some() {
        db.one(
            "SELECT path,revision FROM provisioning_link_files WHERE asset_id=? AND repository_id=?",
            &[&asset, &repository],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?
    } else {
        None
    };
    Ok(
        json!({"relationship":relationship,"asset":asset_choice,"repository":repository_choice,
        "provisioning_file":file.as_ref().map(|(path, _)| path),
        "provisioning_revision":file.as_ref().map(|(_, revision)| revision),
        "view":discovery.is_some().then(||edge(asset,kind,repository)),
        "removable":discovery.as_deref() == Some("Operator association"),
        "asset_kinds":{"source":["image"],"built-from":["image"],"deployment":["image","workload","container"],"provisioning":["linux"]}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provisioning_links_require_a_linux_host_and_infrastructure_repository() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch(
            r#"INSERT INTO assets VALUES
                ('host','linux','Host','time','{}'),
                ('workload','workload','Workload','time','{}'),
                ('app','repository','App','time','{"role":"application"}'),
                ('infra','repository','Infra','time','{"role":"infrastructure","infra_report":{"terraform":["hosts.tf"]}}');"#,
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        let mut form = Form {
            asset: "host".into(),
            repository: "app".into(),
            relationship: "provisioning".into(),
            _token: String::new(),
            action: String::new(),
            return_finding: String::new(),
            provisioning_file: None,
            provisioning_revision: None,
        };
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_none());
        form.asset = "workload".into();
        form.repository = "infra".into();
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_none());
        form.asset = "host".into();
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_some());
        form.provisioning_file = Some("untracked.tf".into());
        assert!(
            save(&tx, &form, "fixture-admin")
                .unwrap_err()
                .is::<InvalidProvisioningFile>()
        );
        form.provisioning_file = Some("hosts.tf".into());
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_some());
        assert_eq!(
            form_data(&tx, "host", "infra", "provisioning").unwrap()["provisioning_file"],
            "hosts.tf"
        );
        tx.execute(
            "UPDATE assets SET data=json_set(data,'$.role','application') WHERE id='infra'",
            [],
        )
        .unwrap();
        form.provisioning_file = None;
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_none());
        assert!(remove(&tx, &form, "fixture-admin").unwrap().is_some());
        assert!(
            form_data(&tx, "host", "infra", "provisioning").unwrap()["provisioning_file"].is_null()
        );
    }

    #[test]
    fn restricts_links_and_keeps_discovery_evidence() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db.execute_batch("INSERT INTO assets VALUES ('image','image','Img %','time','{}'),('repo','repository','Repo','time','{}'),
          ('workload','workload','Work','time','{}'); INSERT INTO asset_links VALUES ('image','repo','BUILT_FROM','original','Discovery');").unwrap();
        let mut form = Form {
            asset: "workload".into(),
            repository: "repo".into(),
            relationship: "built-from".into(),
            _token: String::new(),
            action: String::new(),
            return_finding: String::new(),
            provisioning_file: None,
            provisioning_revision: None,
        };
        let tx = db.transaction().unwrap();
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_none());
        form.asset = "image".into();
        assert!(
            save(&tx, &form, "fixture-admin")
                .unwrap()
                .unwrap()
                .starts_with("/assets/image#asset-relation-")
        );
        assert_eq!(
            tx.query_row("SELECT discovery FROM asset_links", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "Discovery"
        );
        form.relationship = "source".into();
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_some());
        assert!(save(&tx, &form, "fixture-admin").unwrap().is_some());
        tx.commit().unwrap();
        assert_eq!(
            picker(&db, "source", "%", 1).unwrap().unwrap()["rows"][0]["id"],
            "image"
        );
        assert_eq!(
            picker(&db, "repository", "%", 1).unwrap().unwrap()["rows"],
            json!([])
        );
        let tx = db.transaction().unwrap();
        assert!(remove(&tx, &form, "fixture-admin").unwrap().is_some());
        form.relationship = "built-from".into();
        assert!(remove(&tx, &form, "fixture-admin").unwrap().is_none());
        tx.commit().unwrap();
        let changes = recent_changes(&crate::database::read::Connection::Sqlite(&db)).unwrap();
        assert_eq!(changes.len(), 2);
        assert!(
            changes
                .iter()
                .any(|change| change["kind"] == "repository_link_created"
                    && change["actor"] == "fixture-admin"
                    && change["relationship"] == "ASSOCIATED_SOURCE")
        );
        assert_eq!(
            db.query_row(
                "SELECT actor FROM operational_audit WHERE kind='repository_link_removed'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "fixture-admin"
        );
    }
}
