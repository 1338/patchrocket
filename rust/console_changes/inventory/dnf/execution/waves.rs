use super::*;

pub(super) fn width(raw: &str) -> Result<Option<usize>, Error> {
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse::<usize>()
        .ok()
        .filter(|value| (1..=linux_hosts::MAX_HEALTH_REFRESH).contains(value))
        .map(Some)
        .ok_or_else(|| "Enter between 1 and 25 hosts per DNF wave.".into())
}

pub(super) fn order(
    approvals: &mut [Value],
    width: Option<usize>,
    canary: bool,
) -> Result<(), Error> {
    if width.is_some() {
        if approvals.iter().any(|approval| {
            !approval["distribution"].is_string() || !approval["release"].is_string()
        }) {
            return Err(
                "Collect fresh inventory and review each DNF transaction before scheduling waves."
                    .into(),
            );
        }
        approvals[usize::from(canary)..].sort_by(|left, right| {
            left["target"]
                .as_str()
                .cmp(&right["target"].as_str())
                .then_with(|| {
                    left["connection"]
                        .as_str()
                        .cmp(&right["connection"].as_str())
                })
        });
    }
    Ok(())
}

pub(super) fn number(width: Option<usize>, canary: bool, index: usize) -> Option<usize> {
    width.map(|width| match (canary, index) {
        (true, 0) => 1,
        (true, index) => 2 + (index - 1) / width,
        (false, index) => 1 + index / width,
    })
}

pub(super) struct Hold {
    connection: Option<String>,
    pub(super) reason: canary::Hold,
    description: &'static str,
}

impl Hold {
    pub(super) fn data(self) -> Value {
        json!({"connection":self.connection,"reason":self.reason.reason(),"description":self.description})
    }
}

pub(super) fn readiness(
    db: &ReadConnection<'_>,
    claim: &Value,
) -> Result<Result<Option<Vec<Value>>, Hold>, Error> {
    let Some(wave) = claim["wave"].as_u64().filter(|wave| *wave > 1) else {
        return Ok(Ok(None));
    };
    let batch = db.one(
        "SELECT data FROM operational_audit WHERE id=? AND kind='linux_dnf_batch'",
        &[&claim["batch"].as_str()],
        |row| Ok(serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?),
    )?;
    let invalid = || Hold {
        connection: None,
        description: "Wave membership",
        reason: canary::Hold::Stopped("The earlier DNF wave records are unavailable."),
    };
    let Some(jobs) = batch.as_ref().and_then(|batch| batch["jobs"].as_array()) else {
        return Ok(Err(invalid()));
    };
    let mut verified = Vec::new();
    for job in jobs {
        let Some(previous_wave) = job["wave"].as_u64() else {
            return Ok(Err(invalid()));
        };
        if previous_wave >= wave {
            break;
        }
        let Some((execution, connection)) =
            job["execution"].as_str().zip(job["connection"].as_str())
        else {
            return Ok(Err(invalid()));
        };
        match canary::dependency(db, execution, connection, &claim["batch"])? {
            Ok(Some(evidence)) => verified.push(evidence),
            Ok(None) => return Ok(Err(invalid())),
            Err(reason) => {
                return Ok(Err(Hold {
                    connection: Some(connection.to_owned()),
                    description: if job["canary"] == true {
                        "Canary"
                    } else {
                        "Earlier wave"
                    },
                    reason,
                }));
            }
        }
    }
    if verified.is_empty() {
        return Ok(Err(invalid()));
    }
    Ok(Ok(Some(verified)))
}
