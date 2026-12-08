use super::*;

pub(crate) const PATH: &str = "/api/settings/providers/models";

#[derive(Deserialize)]
pub(crate) struct Input {
    provider: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    key: String,
    reference: Option<String>,
    #[serde(default)]
    clear_key: bool,
}

pub(crate) fn discover(
    input: &Input,
    saved: &Value,
    bundle: impl FnOnce(&str) -> Result<Value, Failure>,
) -> Result<Value, Failure> {
    let model = input.model.trim();
    if model.len() > 200 || model.chars().any(char::is_control) {
        return Err("Enter a valid model name.".into());
    }
    match (input.provider.as_str(), model.is_empty()) {
        ("ollama", true) => {
            let url = ollama_url(input.endpoint.trim(), "tags")
                .ok_or("Enter a valid Ollama endpoint.")?;
            let metadata = request(|client| client.get(url))?;
            let rows = metadata["models"]
                .as_array()
                .ok_or("Ollama returned an invalid model list.")?;
            Ok(
                json!({"models":names(rows.iter().filter_map(|row| row["name"].as_str())),"efforts":[]}),
            )
        }
        ("ollama", false) => {
            let url = ollama_url(input.endpoint.trim(), "show")
                .ok_or("Enter a valid Ollama endpoint.")?;
            let metadata = request(|client| client.post(url).json(&json!({"model":model})))?;
            let thinking = metadata["capabilities"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item == "thinking"));
            let efforts: &[&str] = if !thinking {
                &[]
            } else if metadata["details"]["family"] == "gptoss"
                || model
                    .rsplit('/')
                    .next()
                    .is_some_and(|part| part.to_ascii_lowercase().starts_with("gpt-oss:"))
            {
                &["low", "medium", "high"]
            } else {
                &["off", "on"]
            };
            Ok(json!({"models":[],"efforts":efforts}))
        }
        ("openai", true) => {
            let key = input.key.trim();
            if key.len() > 2048 || key.chars().any(char::is_control) {
                return Err("Enter a valid OpenAI API key.".into());
            }
            let key = if key.is_empty() {
                let reference = input
                    .reference
                    .as_deref()
                    .or_else(|| saved["reference"].as_str())
                    .map(str::trim);
                let credentials = if input.clear_key {
                    Value::Null
                } else {
                    saved.clone()
                };
                openai_key(&credentials, reference, bundle)?
                    .ok_or("Save or enter an OpenAI API key to list account models.")?
            } else {
                key.to_owned()
            };
            let metadata = request(|client| {
                client
                    .get("https://api.openai.com/v1/models")
                    .bearer_auth(key)
            })?;
            let rows = metadata["data"]
                .as_array()
                .ok_or("OpenAI returned an invalid model list.")?;
            let models = rows
                .iter()
                .filter_map(|row| row["id"].as_str())
                .filter(|name| text_model(name));
            Ok(json!({"models":names(models),"efforts":[]}))
        }
        ("openai", false) => Ok(json!({"models":[],"efforts":openai_efforts(model)})),
        ("codex", _) => crate::codex_fixture::catalog(model),
        _ => Err("Choose Ollama, OpenAI, or Codex to discover models.".into()),
    }
}

fn request(
    configure: impl FnOnce(&Client) -> reqwest::blocking::RequestBuilder,
) -> Result<Value, Failure> {
    let failed = || "Could not read models from this provider. Check its endpoint and credentials.";
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(10))
        .redirect(Policy::none())
        .build()
        .map_err(|_| failed())?;
    let response = configure(&client).send().map_err(|_| failed())?;
    if !response.status().is_success() {
        return Err(failed().into());
    }
    const MAX: u64 = 2_000_000;
    let mut bytes = Vec::new();
    response
        .take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| failed())?;
    if bytes.len() as u64 > MAX {
        return Err(failed().into());
    }
    serde_json::from_slice(&bytes).map_err(|_| failed().into())
}

fn names<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut names: Vec<_> = values
        .filter(|name| !name.is_empty() && name.len() <= 200 && !name.chars().any(char::is_control))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

fn text_model(name: &str) -> bool {
    ["gpt", "o1", "o3", "o4"].iter().any(|family| {
        name.strip_prefix(family)
            .is_some_and(|suffix| suffix.starts_with(['-', '.']))
    }) && ![
        "audio",
        "image",
        "realtime",
        "transcribe",
        "tts",
        "search",
        "instruct",
    ]
    .iter()
    .any(|kind| name.contains(kind))
}

fn openai_efforts(model: &str) -> &'static [&'static str] {
    const STANDARD: &[&str] = &["low", "medium", "high"];
    const EXTENDED: &[&str] = &["low", "medium", "high", "xhigh"];
    let family = |name| {
        model
            .strip_prefix(name)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('-'))
    };
    let dated = |name| {
        model.strip_prefix(name).is_some_and(|suffix| {
            suffix.is_empty()
                || suffix.strip_prefix('-').is_some_and(|rest| {
                    rest.get(..4)
                        .is_some_and(|year| year.bytes().all(|byte| byte.is_ascii_digit()))
                })
        })
    };
    let newer_gpt5 = !model.contains("pro")
        && ["gpt-5.2", "gpt-5.3", "gpt-5.4", "gpt-5.5", "gpt-5.6"]
            .into_iter()
            .any(family);
    if family("gpt-6") || model.starts_with("gpt-6.") || newer_gpt5 {
        EXTENDED
    } else if dated("gpt-5") || model.starts_with("gpt-5-mini") || model.starts_with("gpt-5-nano") {
        &["minimal", "low", "medium", "high"]
    } else if dated("o3") || dated("o4-mini") {
        STANDARD
    } else {
        &[]
    }
}
