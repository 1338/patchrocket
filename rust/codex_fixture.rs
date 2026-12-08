use std::{fs::File, io::Read, process::Command, time::Duration};

use crate::preparation::{Failure, run};

pub fn smoke(model: &str) -> Result<(), Failure> {
    if !valid_model(model) {
        return Err("Enter a valid Codex model name.".into());
    }
    let output = reply(
        model,
        "",
        "Reply with exactly patchrocket-ok. Do not use tools.",
        None,
    );
    if !output.is_ok_and(|text| text.trim() == "patchrocket-ok") {
        return Err(
            "Codex CLI smoke test failed. Check the CLI login and model availability.".into(),
        );
    }
    Ok(())
}

pub(crate) fn valid_model(model: &str) -> bool {
    model.len() <= 100
        && model
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) const EFFORTS: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh", "max"];

pub(crate) fn compatibility(model: &str, effort: &str) -> Result<serde_json::Value, Failure> {
    use serde_json::json;
    let prompt = r#"A synthetic PHP fixture has a class Fixture\Title. Its static method slug(string $title): string returns Demo\Slugger::slug($title).
The dependency renamed Demo\Slugger::slug to Demo\Slugger::normalize with the same signature.
Return only a JSON object mapping "src/Title.php" to the complete corrected PHP file.
Preserve the public class, method and types. Use declare(strict_types=1). Do not use tools."#;
    let schema = json!({"type":"object","properties":{"src/Title.php":{"type":"string"}},
        "required":["src/Title.php"],"additionalProperties":false});
    let result = reply(model, effort, prompt, Some(schema))?;
    serde_json::from_str(&result).map_err(|_| "Codex returned an invalid fixture proposal.".into())
}

fn reply(
    model: &str,
    effort: &str,
    prompt: &str,
    schema: Option<serde_json::Value>,
) -> Result<String, Failure> {
    if !valid_model(model) {
        return Err("Enter a valid Codex model name.".into());
    }
    if !effort.is_empty() && !EFFORTS.contains(&effort) {
        return Err("Choose a valid Codex effort level.".into());
    }
    let scratch = tempfile::tempdir()?;
    let message = scratch.path().join("message.txt");
    let mut command = Command::new("codex");
    command
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| {
            name.to_str().is_some_and(|name| {
                matches!(
                    name,
                    "HOME"
                        | "USER"
                        | "PATH"
                        | "LANG"
                        | "LC_ALL"
                        | "CODEX_HOME"
                        | "XDG_CONFIG_HOME"
                        | "SSL_CERT_FILE"
                        | "SSL_CERT_DIR"
                )
            })
        }))
        .env("TMPDIR", scratch.path())
        .current_dir(scratch.path())
        .args([
            "exec",
            "--ephemeral",
            "--ignore-user-config",
            "--ignore-rules",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "--model",
            model,
            "--config",
            "mcp_servers={}",
            "--config",
            "web_search=\"disabled\"",
        ]);
    for feature in [
        "shell_tool",
        "unified_exec",
        "shell_snapshot",
        "apps",
        "hooks",
        "plugins",
        "computer_use",
        "in_app_browser",
        "multi_agent_v2",
    ] {
        command.args(["--disable", feature]);
    }
    if !effort.is_empty() {
        command.args(["--config", &format!("model_reasoning_effort=\"{effort}\"")]);
    }
    if let Some(schema) = schema {
        let path = scratch.path().join("schema.json");
        std::fs::write(&path, schema.to_string())?;
        command.arg("--output-schema").arg(path);
    }
    command
        .arg("--output-last-message")
        .arg(&message)
        .arg(prompt);
    let failure = || "Codex CLI could not provide a fixture response.";
    run(&mut command, Duration::from_secs(90)).map_err(|_| failure())?;
    let mut reply = String::new();
    File::open(message)
        .map_err(|_| failure())?
        .take(12_001)
        .read_to_string(&mut reply)
        .map_err(|_| failure())?;
    if reply.len() > 12_000 {
        return Err(failure().into());
    }
    Ok(reply)
}

pub(crate) fn catalog(model: &str) -> Result<serde_json::Value, Failure> {
    let directory = std::env::var_os("CODEX_HOME")
        .filter(|path| !path.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".codex"))
        })
        .ok_or("The Codex CLI model catalog is unavailable.")?;
    let mut bytes = Vec::new();
    File::open(directory.join("models_cache.json"))
        .map_err(|_| "The Codex CLI model catalog is unavailable on the dashboard host.")?
        .take(5_000_001)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 5_000_000 {
        return Err("The Codex CLI model catalog exceeds its size limit.".into());
    }
    let catalog: serde_json::Value = serde_json::from_slice(&bytes)?;
    let entries = catalog["models"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["visibility"] == "list");
    let mut models = Vec::new();
    let mut efforts = Vec::new();
    for entry in entries {
        let Some(slug) = entry["slug"].as_str().filter(|slug| valid_model(slug)) else {
            continue;
        };
        if model.is_empty() {
            models.push(slug);
        } else if slug == model {
            for effort in entry["supported_reasoning_levels"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|value| value["effort"].as_str())
            {
                if EFFORTS.contains(&effort) && !efforts.contains(&effort) {
                    efforts.push(effort);
                }
            }
        }
    }
    models.sort_unstable();
    models.dedup();
    Ok(serde_json::json!({"models":models,"efforts":efforts}))
}
