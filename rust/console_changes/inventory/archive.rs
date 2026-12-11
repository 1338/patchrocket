pub(crate) mod activate;
mod ftps;
pub(crate) mod observe;
pub(crate) mod staging;

use std::{fs::File, io::Read, time::Duration};

use super::*;

pub(super) const LIMIT: u64 = 128 * 1024 * 1024;
const CHECK_STAGED: &str = r#"
set -eu
directory=$1
digest=$2
source=${3:-}
size=$4
destination="$directory/$digest.zip"
check() {
    [ ! -L "$1" ] && [ -f "$1" ] &&
        [ "$(stat -c '%s' -- "$1")" = "$size" ] &&
        checksum=$(sha256sum -- "$1") && [ "${checksum%% *}" = "$digest" ]
}
parent=${directory%/*}
[ -d "${parent:-/}" ] && [ -x "${parent:-/}" ] || exit 1
if [ -e "$directory" ] || [ -L "$directory" ]; then
    [ ! -L "$directory" ] && [ -d "$directory" ] &&
        [ "$(stat -c '%u:%a' -- "$directory")" = "$(id -u):700" ] || exit 1
    if [ -e "$destination" ] || [ -L "$destination" ]; then
        check "$destination" || exit 1
        printf '%s\n' "$digest"
        exit 0
    fi
fi
if [ -n "$source" ]; then
    inbox=${source%/*}
    [ -d "${inbox:-/}" ] && [ -x "${inbox:-/}" ] || exit 1
    if [ -e "$source" ] || [ -L "$source" ]; then
        if check "$source"; then
            printf 'inbox\n'
        else
            printf 'inbox-conflict\n'
        fi
        exit 0
    fi
fi
printf 'absent\n'
"#;
const STAGE: &str = r#"
set -eu
umask 077
directory=$1
digest=$2
size=$3
source=${4:-}
destination="$directory/$digest.zip"
check() {
    [ ! -L "$1" ] && [ -f "$1" ] &&
        checksum=$(sha256sum -- "$1") && [ "${checksum%% *}" = "$digest" ]
}
mkdir -m 700 -- "$directory" 2>/dev/null || [ -d "$directory" ]
[ ! -L "$directory" ] && [ "$(stat -c '%u:%a' -- "$directory")" = "$(id -u):700" ] || exit 1
temporary=$(mktemp "$directory/.upload.XXXXXXXX")
trap 'rm -f -- "$temporary"; if [ -n "$source" ]; then rm -f -- "$source"; fi' EXIT
trap 'exit 1' HUP INT TERM
if [ -n "$source" ]; then
    [ ! -L "$source" ] && [ -f "$source" ]
    head -c "$((size + 1))" -- "$source" > "$temporary"
else
    head -c "$size" > "$temporary"
fi
check "$temporary"
if ! ln -T -- "$temporary" "$destination" 2>/dev/null; then
    check "$destination"
fi
printf '%s\n' "$digest"
"#;

pub(super) fn stage(
    store: &mut Store,
    connection: &str,
    file: &str,
    expected: &str,
    via_ftps: bool,
) -> Result<Value, Error> {
    if !file.ends_with(".zip") || !std::fs::metadata(file)?.is_file() {
        return Err("Supply a regular ZIP artifact file.".into());
    }
    let mut archive = Vec::new();
    File::open(file)?
        .take(LIMIT + 1)
        .read_to_end(&mut archive)?;
    stage_bytes(store, connection, &archive, expected, via_ftps, "Local CLI")
}

pub(super) fn stage_host(
    store: &mut Store,
    connection: &str,
) -> Result<Option<(String, Value)>, Error> {
    read_stage_host(&store.read(), connection, "")
}

fn read_stage_host(
    db: &ReadConnection<'_>,
    connection: &str,
    lock: &str,
) -> Result<Option<(String, Value)>, Error> {
    db.one(
        &format!("SELECT name,data FROM inventory_connections WHERE id=? AND kind='vm'{lock}"),
        &[&connection],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                serde_json::from_str(&row.get::<_, String>(1)?)?,
            ))
        },
    )
}

pub(super) fn missing_stage_setting(data: &Value, via_ftps: bool) -> Option<&'static str> {
    if !data["release_archive_path"]
        .as_str()
        .is_some_and(linux_hosts::valid_release_archive_path)
    {
        Some("Set a Release ZIP path for this host in Settings.")
    } else if !data["target"]
        .as_str()
        .is_some_and(linux_hosts::valid_target)
    {
        Some("Enter an explicit SSH user and host in Settings.")
    } else if !data["credential"]
        .as_str()
        .is_some_and(crate::secrets::valid_reference)
    {
        Some("Save a managed SSH credential for this host before staging.")
    } else if via_ftps
        && data["archive_ftps_url"]
            .as_str()
            .and_then(linux_hosts::archives::ftps_url)
            .is_none()
    {
        Some("Configure an FTPS directory in Linux host Settings.")
    } else if via_ftps
        && !data["archive_ftps_inbox"]
            .as_str()
            .is_some_and(linux_hosts::archives::ftps_inbox)
    {
        Some("Configure the Linux inbox path in Settings.")
    } else if via_ftps
        && !data["archive_ftps_credential"]
            .as_str()
            .is_some_and(crate::secrets::valid_reference)
    {
        Some("Configure a managed FTPS credential in Settings.")
    } else {
        None
    }
}

pub(super) fn stage_bytes(
    store: &mut Store,
    connection: &str,
    archive: &[u8],
    expected: &str,
    via_ftps: bool,
    actor: &str,
) -> Result<Value, Error> {
    validate_upload(connection, archive, expected)?;
    let (name, data) =
        stage_host(store, connection)?.ok_or("Choose a configured Linux host connection.")?;
    if let Some(reason) = missing_stage_setting(&data, via_ftps) {
        return Err(reason.into());
    }
    if data["inventory_worker"].is_string() {
        return staging::enqueue(store, connection, archive, expected, via_ftps, actor);
    }
    let id = crate::auth::random_hex::<16>()?;
    let request = staging::Transfer {
        connection,
        expected,
        via_ftps,
        audit: &id,
        reclaimed: false,
    };
    let mut event = transfer(&request, &name, &data, archive, |reference| match store {
        Store::Sqlite(db) => crate::secrets::bundle(db, reference),
        Store::Postgres(db) => crate::secrets::bundle_postgres(db.as_mut(), reference),
    })?;
    let at = worker::now();
    let record = event.to_string();
    match store {
        Store::Sqlite(db) => {
            db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
                VALUES (?1,'ssh_archive_stage',?2,?3,?4)",
                rusqlite::params![id, actor, at, record],
            )?;
        }
        Store::Postgres(db) => {
            db.execute(
                "INSERT INTO operational_audit (id,kind,actor,created_at,data)
                VALUES ($1,'ssh_archive_stage',$2,$3,$4)",
                &[&id, &actor, &at, &record],
            )?;
        }
    }
    event["audit_id"] = json!(id);
    Ok(event)
}

fn validate_upload(connection: &str, archive: &[u8], expected: &str) -> Result<(), Error> {
    if !valid_connection(connection) || !linux_hosts::archives::valid_digest(expected) {
        return Err("Supply a Linux host connection ID and a lowercase SHA-256 digest.".into());
    }
    if archive.len() as u64 > LIMIT || !archive.starts_with(b"PK\x03\x04") {
        return Err("Supply a nonempty ZIP artifact of at most 128 MiB.".into());
    }
    if format!("{:x}", Sha256::digest(archive)) != expected {
        return Err("The uploaded ZIP SHA-256 differs from the expected digest.".into());
    }
    Ok(())
}

fn transfer(
    request: &staging::Transfer<'_>,
    name: &str,
    data: &Value,
    archive: &[u8],
    mut secret: impl FnMut(&str) -> Result<Value, crate::secrets::Error>,
) -> Result<Value, Error> {
    let staging::Transfer {
        connection,
        expected,
        via_ftps,
        audit: id,
        reclaimed,
    } = *request;
    let active = data["release_archive_path"]
        .as_str()
        .expect("validated archive path");
    let (parent, _) = active.rsplit_once('/').expect("validated archive path");
    let directory = format!("{parent}/.patchrocket-staging");
    let (target, bundle) = linux_hosts::credentials_with(data, &mut secret)?;
    let path = format!("{directory}/{expected}.zip");
    let (_, known_hosts, port) = linux_hosts::ssh_settings(&bundle, &data["port"])?;
    let mut event = json!({
        "connection":connection, "host":name, "target":target,
        "port":port, "settings_binding":linux_hosts::archives::binding(data),
        "known_hosts_sha256":linux_hosts::archives::pin_digest(known_hosts),
        "path":path, "digest":expected, "bytes":archive.len(),
    });
    let upload_name = format!("patchrocket-{id}.upload");
    let incoming = if via_ftps {
        let inbox = data["archive_ftps_inbox"]
            .as_str()
            .expect("validated FTPS inbox");
        format!("{inbox}/{upload_name}")
    } else {
        String::new()
    };
    event["transport"] = json!(if via_ftps { "ftps" } else { "ssh" });
    let mut recovered_inbox = false;
    if reclaimed {
        let command = shell_command(
            CHECK_STAGED,
            &[&directory, expected, &incoming, &archive.len().to_string()],
        );
        let outcome = linux_hosts::run_ssh(
            target,
            &data["port"],
            &bundle,
            b"",
            &[&command],
            256,
            Duration::from_secs(30),
        );
        match outcome {
            Ok((true, reply)) if reply == format!("{expected}\n") => {
                event["outcome"] = json!("staged");
                event["recovered"] = json!(true);
                return Ok(event);
            }
            Ok((true, reply)) if via_ftps && reply == "inbox\n" => recovered_inbox = true,
            Ok((true, reply)) if via_ftps && reply == "inbox-conflict\n" => {
                event["outcome"] = json!("failed");
                event["inbox_file"] = json!(upload_name);
                event["reason"] = json!(
                    "The previous FTPS inbox file could not be verified and was left in place. Inspect the file recorded in Audit before uploading again."
                );
                return Ok(event);
            }
            Ok((true, reply)) if reply == "absent\n" => {}
            _ => {
                event["outcome"] = json!("failed");
                event["reason"] = json!(
                    "The assigned worker could not confirm the prior ZIP transfer. Check the staged artifact, transfer inbox, and SSH access before uploading again."
                );
                return Ok(event);
            }
        }
    }
    let transfer = if via_ftps && !recovered_inbox {
        let mut endpoint = data["archive_ftps_url"]
            .as_str()
            .and_then(linux_hosts::archives::ftps_url)
            .expect("validated FTPS URL");
        let reference = data["archive_ftps_credential"]
            .as_str()
            .expect("validated FTPS credential reference");
        let credentials = secret(reference)?;
        let mut path = endpoint.path().to_owned();
        path.push_str(&upload_name);
        endpoint.set_path(&path);
        ftps::upload(&endpoint, &credentials, archive)
    } else {
        Ok(())
    };
    let outcome = transfer.and_then(|()| {
        let args = remote_command(&directory, expected, archive.len(), &incoming);
        linux_hosts::run_ssh(
            target,
            &data["port"],
            &bundle,
            if via_ftps { b"" } else { archive },
            &[&args],
            256,
            Duration::from_secs(120),
        )
    });
    let error = match outcome {
        Ok((true, reply)) if reply == format!("{expected}\n") => None,
        Ok(_) => Some(
            "The host did not confirm the staged archive. Check the release directory permissions and staging tools.",
        ),
        Err(reason) => Some(reason),
    };
    event["outcome"] = json!(if error.is_none() { "staged" } else { "failed" });
    if recovered_inbox && error.is_none() {
        event["recovered_inbox"] = json!(true);
    }
    event["reason"] = json!(error);
    Ok(event)
}

fn remote_command(directory: &str, digest: &str, size: usize, incoming: &str) -> String {
    shell_command(STAGE, &[directory, digest, &size.to_string(), incoming])
}

fn shell_command(script: &str, args: &[&str]) -> String {
    // OpenSSH runs a command through the remote login shell. Quote each
    // value so the script receives its arguments without shell expansion.
    let mut command = String::from("sh -c");
    for value in std::iter::once(script)
        .chain(std::iter::once("sh"))
        .chain(args.iter().copied())
    {
        command.push_str(" '");
        command.push_str(&value.replace('\'', "'\\''"));
        command.push('\'');
    }
    command
}

#[test]
fn remote_stage_checks_bytes_and_preserves_existing_files() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    fn send(directory: &str, digest: &str, bytes: &[u8]) -> std::process::Output {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(remote_command(directory, digest, bytes.len(), ""))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    }

    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(".patchrocket-staging");
    let active = root.path().join("current.zip");
    std::fs::write(&active, b"active release").unwrap();
    let archive = b"PK\x03\x04test";
    let digest = format!("{:x}", Sha256::digest(archive));
    let path = directory.join(format!("{digest}.zip"));
    let directory = directory.to_str().unwrap();
    let check = |source: &str| {
        Command::new("sh")
            .arg("-c")
            .arg(shell_command(
                CHECK_STAGED,
                &[directory, &digest, source, &archive.len().to_string()],
            ))
            .output()
            .unwrap()
    };
    let inbox = root.path().join("incoming.upload");
    let source = inbox.to_str().unwrap();
    assert_eq!(check("").stdout, b"absent\n");
    assert_eq!(check(source).stdout, b"absent\n");
    std::fs::write(&inbox, b"partial").unwrap();
    let conflict = check(source);
    assert!(conflict.status.success());
    assert_eq!(conflict.stdout, b"inbox-conflict\n");
    assert_eq!(std::fs::read(&inbox).unwrap(), b"partial");
    std::fs::write(&inbox, archive).unwrap();
    assert_eq!(check(source).stdout, b"inbox\n");
    assert!(!path.exists());
    assert!(!send(directory, &digest, b"truncated").status.success());
    assert!(!path.exists());
    assert_eq!(check("").stdout, b"absent\n");
    for _ in 0..2 {
        let result = send(directory, &digest, archive);
        assert!(result.status.success());
        assert_eq!(result.stdout, format!("{digest}\n").as_bytes());
        assert_eq!(std::fs::read(&path).unwrap(), archive);
    }
    let found = check(source);
    assert!(found.status.success());
    assert_eq!(found.stdout, format!("{digest}\n").as_bytes());
    std::fs::write(&path, b"unexpected existing artifact").unwrap();
    assert!(!check(source).status.success());
    assert!(!send(directory, &digest, archive).status.success());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"unexpected existing artifact"
    );
    assert_eq!(std::fs::read(active).unwrap(), b"active release");
    assert_eq!(std::fs::read_dir(directory).unwrap().count(), 1);
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(root.path().join("missing"), &path).unwrap();
    assert!(!check(source).status.success());
}
