use std::{collections::BTreeSet, io::Read, time::Duration};

use reqwest::{Method, StatusCode, Url, blocking::Client, redirect::Policy};
use serde_json::Value;

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/json";
const INVALID: &str = "The registry returned an invalid or incomplete artifact manifest.";
const MAX_BODY: u64 = 8 * 1024 * 1024;

pub(super) struct Registry {
    http: Client,
    endpoint: Url,
    harbor: bool,
    auth: Authentication,
}

enum Authentication {
    Bearer(String),
    Basic(String, String),
}

pub(super) struct Manifest {
    pub(super) digest: String,
    pub(super) children: BTreeSet<String>,
}

impl Registry {
    pub(super) fn new(
        host: &str,
        repository: &str,
        provider: &str,
        secret: &Value,
    ) -> Result<Self, &'static str> {
        let harbor = provider == "harbor";
        if !matches!(provider, "harbor" | "oci")
            || crate::registry_scan::validate(
                &format!("{host}/{repository}@sha256:{}", "0".repeat(64)),
                "linux/amd64",
            )
            .is_err()
        {
            return Err("Invalid configured registry artifact.");
        }
        let mut endpoint =
            Url::parse(&format!("https://{host}")).map_err(|_| "Invalid registry host.")?;
        {
            let mut path = endpoint
                .path_segments_mut()
                .map_err(|_| "Invalid registry URL.")?;
            path.pop_if_empty();
            if harbor {
                let (project, name) = repository
                    .split_once('/')
                    .ok_or("A Harbor artifact needs a project and repository.")?;
                path.extend([
                    "api",
                    "v2.0",
                    "projects",
                    project,
                    "repositories",
                    &name.replace('/', "%2F"),
                    "artifacts",
                ]);
            } else {
                path.push("v2")
                    .extend(repository.split('/'))
                    .push("manifests");
            }
        }
        let nonempty = |key| {
            secret[key]
                .as_str()
                .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        };
        let auth = if let Some(token) = nonempty("bearer_token").filter(|token| {
            token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._~+/=-".contains(&byte))
        }) {
            Authentication::Bearer(token.to_owned())
        } else if let (Some(user), Some(token)) = (
            nonempty("username").filter(|name| !name.contains(':')),
            nonempty("token"),
        ) {
            Authentication::Basic(user.to_owned(), token.to_owned())
        } else {
            return Err(
                "The cleanup credential needs a registry username and token or a bearer token.",
            );
        };
        let mut http = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(25));
        if let Some(pem) = crate::registry_scan::registry_ca(secret)? {
            http = http.use_rustls_tls().tls_built_in_root_certs(false);
            for certificate in reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| "Supply a PEM-encoded CA certificate or CA bundle for the registry.")?
            {
                http = http.add_root_certificate(certificate);
            }
        }
        let http = http
            .build()
            .map_err(|_| "Could not initialize the registry client.")?;
        Ok(Self {
            http,
            endpoint,
            harbor,
            auth,
        })
    }

    fn request(
        &self,
        method: Method,
        reference: &str,
    ) -> Result<reqwest::blocking::Response, &'static str> {
        if !valid_digest(reference)
            && (reference.len() > 128
                || reference.is_empty()
                || !reference
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)))
        {
            return Err("Invalid registry manifest reference.");
        }
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .map_err(|_| "Invalid registry URL.")?
            .push(reference);
        let request = self
            .http
            .request(method, url)
            .header(reqwest::header::ACCEPT, ACCEPT);
        let request = match &self.auth {
            Authentication::Bearer(token) => request.bearer_auth(token),
            Authentication::Basic(user, token) => request.basic_auth(user, Some(token)),
        };
        request.send().map_err(
            |_| "The registry request failed. Check registry access and worker connectivity.",
        )
    }

    pub(super) fn delete_and_verify(&self, digest: &str) -> Result<(), &'static str> {
        if !valid_digest(digest) {
            return Err(INVALID);
        }
        let status = self.request(Method::DELETE, digest)?.status();
        if !matches!(status.as_u16(), 200 | 202 | 204) {
            return Err("The registry rejected artifact deletion.");
        }
        let method = if self.harbor {
            Method::GET
        } else {
            Method::HEAD
        };
        for attempt in 0..3 {
            if attempt != 0 {
                std::thread::sleep(Duration::from_secs(1));
            }
            if self.request(method.clone(), digest)?.status() == StatusCode::NOT_FOUND {
                return Ok(());
            }
        }
        Err("Deletion was accepted, but the registry did not confirm the artifact is absent.")
    }

    pub(super) fn manifest(&self, reference: &str) -> Result<Manifest, &'static str> {
        let response = self.request(Method::GET, reference)?;
        if response.status() != StatusCode::OK {
            return Err("The worker could not resolve an image reference in the registry.");
        }
        let header = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let mut body = Vec::new();
        response
            .take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(|_| INVALID)?;
        if body.len() as u64 > MAX_BODY {
            return Err(INVALID);
        }
        decode_manifest(&body, self.harbor, header.as_deref())
    }
}

fn decode_manifest(
    body: &[u8],
    harbor: bool,
    header: Option<&str>,
) -> Result<Manifest, &'static str> {
    let data: Value = serde_json::from_slice(body).map_err(|_| INVALID)?;
    if !data.is_object() {
        return Err(INVALID);
    }
    let digest = if harbor {
        data["digest"].as_str()
    } else {
        header
    }
    .filter(|digest| valid_digest(digest))
    .ok_or(INVALID)?;
    let (collection, key) = if harbor {
        ("references", "child_digest")
    } else {
        ("manifests", "digest")
    };
    let children = if data[collection].is_null() {
        BTreeSet::new()
    } else {
        data[collection]
            .as_array()
            .ok_or(INVALID)?
            .iter()
            .map(|entry| {
                entry[key]
                    .as_str()
                    .filter(|digest| valid_digest(digest))
                    .map(str::to_owned)
                    .ok_or(INVALID)
            })
            .collect::<Result<_, _>>()?
    };
    Ok(Manifest {
        digest: digest.to_owned(),
        children,
    })
}

pub(super) fn valid_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_child_digests_and_rejects_malformed_manifests() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let child = format!("sha256:{}", "b".repeat(64));
        let oci = json!({"manifests":[{"digest":child}]}).to_string();
        let harbor = json!({"digest":digest,"references":[{"child_digest":child}]}).to_string();
        for (body, is_harbor) in [(oci, false), (harbor, true)] {
            let manifest = decode_manifest(body.as_bytes(), is_harbor, Some(&digest)).unwrap();
            assert_eq!(manifest.digest, digest);
            assert!(manifest.children.contains(&child));
        }
        assert!(decode_manifest(br#"{"manifests":[{}]}"#, false, Some(&digest)).is_err());
        assert!(decode_manifest(b"{}", false, None).is_err());
    }

    #[test]
    fn harbor_escapes_nested_repository_as_one_segment() {
        let registry = Registry::new(
            "registry.example.test",
            "project/group/image",
            "harbor",
            &json!({"bearer_token":"fixture"}),
        )
        .unwrap();
        assert_eq!(
            registry.endpoint.path(),
            "/api/v2.0/projects/project/repositories/group%252Fimage/artifacts"
        );
    }
}
