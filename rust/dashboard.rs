use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const SLOT: &str = "<!-- dashboard-data -->";
const STARTUP: &str = r#"<script id="dashboard-startup" type="module">"#;
const CONTENT_SECURITY_POLICY: &str =
    "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

#[derive(Debug, Serialize)]
pub struct Shell {
    pub html: String,
    pub content_security_policy: String,
}

pub fn render(template: &str, payload: &Value) -> Option<Shell> {
    if !template.contains(SLOT) {
        return None;
    }

    let mut content_security_policy = CONTENT_SECURITY_POLICY.to_owned();
    if let Some((script, _)) = template
        .split_once(STARTUP)
        .and_then(|(_, rest)| rest.split_once("</script>"))
    {
        let script = script.replace("\r\n", "\n").replace('\r', "\n");
        let digest = STANDARD.encode(Sha256::digest(script.as_bytes()));
        content_security_policy.push_str(&format!("; script-src 'self' 'sha256-{digest}'"));
    }

    let data = payload
        .to_string()
        .replace('<', "\\u003C")
        .replace('>', "\\u003E");
    let script = format!(r#"<script id="dashboard-data" type="application/json">{data}</script>"#);
    Some(Shell {
        html: template.replace(SLOT, &script),
        content_security_policy,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn protects_embedded_data_and_hashes_normalized_startup() {
        let payload = json!({"view":"asset","data":{"name":"</script><script>alert(1)</script>"}});
        let template = format!("{STARTUP}first\r\nsecond\r</script>{SLOT}");
        let shell = render(&template, &payload).unwrap();
        let normalized = render(
            &template.replace("\r\n", "\n").replace('\r', "\n"),
            &payload,
        )
        .unwrap();
        assert_eq!(
            shell.content_security_policy,
            normalized.content_security_policy
        );
        assert!(
            shell
                .content_security_policy
                .contains("; script-src 'self' 'sha256-")
        );
        assert!(!shell.html.contains("</script><script>alert(1)</script>"));
        let (_, embedded) = shell
            .html
            .split_once(r#"<script id="dashboard-data" type="application/json">"#)
            .unwrap();
        let (embedded, _) = embedded.split_once("</script>").unwrap();
        assert_eq!(serde_json::from_str::<Value>(embedded).unwrap(), payload);
    }

    #[test]
    fn requires_a_payload_slot() {
        assert!(render("<html></html>", &json!({})).is_none());
    }
}
