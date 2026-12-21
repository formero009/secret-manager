//! HTTP action executor: template expansion + reqwest client with safe defaults.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Method, Response};
use serde::{Deserialize, Serialize};

/// Default max response body bytes captured for RPC return.
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

/// Default request timeout when policy/caller omit one.
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;

/// Placeholder pattern: `{{secret:name}}` (name may contain `/`, alphanumerics, `_`, `-`, `.`).
const SECRET_PLACEHOLDER_PREFIX: &str = "{{secret:";
const SECRET_PLACEHOLDER_SUFFIX: &str = "}}";

#[derive(Debug, Clone)]
pub struct HttpSpec {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
    pub timeout_ms: u64,
    /// Max redirects to follow (0 = none).
    pub max_redirects: u32,
    pub max_body_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpOutput {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
    pub timed_out: bool,
}

/// Collect secret names referenced by `{{secret:name}}` in text.
pub fn collect_secret_refs(text: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(SECRET_PLACEHOLDER_PREFIX) {
        let after = &rest[start + SECRET_PLACEHOLDER_PREFIX.len()..];
        if let Some(end) = after.find(SECRET_PLACEHOLDER_SUFFIX) {
            let name = &after[..end];
            if !name.is_empty() && is_valid_secret_ref(name) && !refs.iter().any(|r| r == name) {
                refs.push(name.to_string());
            }
            rest = &after[end + SECRET_PLACEHOLDER_SUFFIX.len()..];
        } else {
            break;
        }
    }
    refs
}

fn is_valid_secret_ref(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '/')
}

/// Expand all `{{secret:name}}` using the provided map. Missing keys → error.
pub fn expand_templates<S: AsRef<str>>(text: &str, secrets: &HashMap<String, S>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(SECRET_PLACEHOLDER_PREFIX) {
        out.push_str(&rest[..start]);
        let after = &rest[start + SECRET_PLACEHOLDER_PREFIX.len()..];
        let Some(end) = after.find(SECRET_PLACEHOLDER_SUFFIX) else {
            return Err(anyhow!("unclosed secret placeholder in template"));
        };
        let name = &after[..end];
        if !is_valid_secret_ref(name) {
            return Err(anyhow!("invalid secret ref in template: {name}"));
        }
        let value = secrets
            .get(name)
            .ok_or_else(|| anyhow!("secret not found for template: {name}"))?;
        out.push_str(value.as_ref());
        rest = &after[end + SECRET_PLACEHOLDER_SUFFIX.len()..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Collect refs from URL, headers, and body.
pub fn collect_all_refs(
    url: &str,
    headers: &HashMap<String, String>,
    body: Option<&str>,
) -> Vec<String> {
    let mut refs = collect_secret_refs(url);
    for (k, v) in headers {
        for r in collect_secret_refs(k) {
            if !refs.contains(&r) {
                refs.push(r);
            }
        }
        for r in collect_secret_refs(v) {
            if !refs.contains(&r) {
                refs.push(r);
            }
        }
    }
    if let Some(b) = body {
        for r in collect_secret_refs(b) {
            if !refs.contains(&r) {
                refs.push(r);
            }
        }
    }
    refs
}

/// Expand templates in all request fields.
pub fn expand_request<S: AsRef<str>>(
    url: &str,
    headers: &HashMap<String, String>,
    body: Option<&str>,
    secrets: &HashMap<String, S>,
) -> Result<(String, HashMap<String, String>, Option<String>)> {
    let url = expand_templates(url, secrets)?;
    let mut hdrs = HashMap::new();
    for (k, v) in headers {
        let k2 = expand_templates(k, secrets)?;
        let v2 = expand_templates(v, secrets)?;
        hdrs.insert(k2, v2);
    }
    let body = match body {
        Some(b) => Some(expand_templates(b, secrets)?),
        None => None,
    };
    Ok((url, hdrs, body))
}

/// Validate an unexpanded HTTP URL template BEFORE secret expansion and extract its host.
///
/// Secret placeholders (`{{secret:...}}`) are strictly forbidden in the URL scheme and
/// authority (userinfo, host, port) so policy checks, error messages, and audit logs
/// never observe or leak expanded secret plaintext. Placeholders are only permitted in
/// the URL path, query, fragment, headers, and body.
pub fn validate_http_url_template(raw_url: &str) -> Result<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("url must not be empty"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(anyhow!("url must not contain control characters"));
    }
    let Some(scheme_sep) = trimmed.find("://") else {
        return Err(anyhow!("invalid url: missing scheme '://'"));
    };
    let scheme = &trimmed[..scheme_sep];
    if scheme.contains(SECRET_PLACEHOLDER_PREFIX) || scheme.contains('{') || scheme.contains('}') {
        return Err(anyhow!(
            "secret placeholders are not allowed in URL scheme or host/authority"
        ));
    }
    let scheme_l = scheme.to_ascii_lowercase();
    if !matches!(scheme_l.as_str(), "http" | "https") {
        return Err(anyhow!("unsupported url scheme: {scheme}"));
    }

    let after_scheme = &trimmed[scheme_sep + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return Err(anyhow!("url missing host"));
    }
    if authority.contains(SECRET_PLACEHOLDER_PREFIX)
        || authority.contains('{')
        || authority.contains('}')
    {
        return Err(anyhow!(
            "secret placeholders are not allowed in URL scheme or host/authority (only path, query, headers, and body)"
        ));
    }
    if authority.contains('\\') || authority.chars().any(char::is_whitespace) {
        return Err(anyhow!("invalid characters in url authority"));
    }

    let origin = format!("{scheme_l}://{authority}/");
    host_from_url(&origin)
}

/// Extract host from a URL string for policy checks.
pub fn host_from_url(url: &str) -> Result<String> {
    let u = url::Url::parse(url).map_err(|e| anyhow!("invalid url: {e}"))?;
    match u.scheme() {
        "http" | "https" => {}
        other => return Err(anyhow!("unsupported url scheme: {other}")),
    }
    let host = u
        .host_str()
        .ok_or_else(|| anyhow!("url missing host"))?
        .to_string();
    Ok(host)
}

/// Execute HTTP request with timeout and limited redirects.
pub async fn run_http(spec: HttpSpec) -> Result<HttpOutput> {
    let method = Method::from_bytes(spec.method.as_bytes())
        .map_err(|e| anyhow!("invalid http method '{}': {e}", spec.method))?;

    let redirect = if spec.max_redirects == 0 {
        RedirectPolicy::none()
    } else {
        RedirectPolicy::limited(spec.max_redirects as usize)
    };

    let client = Client::builder()
        .timeout(Duration::from_millis(spec.timeout_ms.max(1)))
        .redirect(redirect)
        .user_agent("sm-http/0.1")
        .build()
        .context("build http client")?;

    let mut builder = client.request(method, &spec.url);
    for (k, v) in &spec.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    if let Some(body) = &spec.body {
        builder = builder.body(body.clone());
    }

    let result = builder.send().await;
    match result {
        Ok(resp) => response_to_output(resp, spec.max_body_bytes).await,
        Err(e) => {
            // reqwest may surface connect/read timeouts as is_timeout(), or as
            // TimedOut io errors nested in the chain depending on stage.
            let timed = e.is_timeout()
                || e.is_connect()
                || format!("{e:#}").to_ascii_lowercase().contains("timed out");
            if timed {
                Ok(HttpOutput {
                    status: 0,
                    headers: HashMap::new(),
                    body: format!("request timed out after {}ms", spec.timeout_ms),
                    timed_out: true,
                })
            } else {
                Err(anyhow!("http request failed: {e}"))
            }
        }
    }
}

async fn response_to_output(resp: Response, max_body: usize) -> Result<HttpOutput> {
    let status = resp.status().as_u16();
    let mut headers = HashMap::new();
    for (k, v) in resp.headers().iter() {
        if let Ok(vs) = v.to_str() {
            // Flatten multi-value by comma join if already present.
            headers
                .entry(k.as_str().to_string())
                .and_modify(|e: &mut String| {
                    e.push_str(", ");
                    e.push_str(vs);
                })
                .or_insert_with(|| vs.to_string());
        }
    }
    let bytes = resp.bytes().await.context("read response body")?;
    let truncated = if bytes.len() > max_body {
        &bytes[..max_body]
    } else {
        &bytes[..]
    };
    let mut body = String::from_utf8_lossy(truncated).into_owned();
    if bytes.len() > max_body {
        body.push_str("\n...[truncated]");
    }
    Ok(HttpOutput {
        status,
        headers,
        body,
        timed_out: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn collect_and_expand() {
        let text = "Bearer {{secret:api/github}} and {{secret:api/github}}";
        let refs = collect_secret_refs(text);
        assert_eq!(refs, vec!["api/github"]);
        let mut map: HashMap<String, String> = HashMap::new();
        map.insert("api/github".into(), "tok_abc".into());
        let out = expand_templates(text, &map).unwrap();
        assert_eq!(out, "Bearer tok_abc and tok_abc");
    }

    #[test]
    fn expand_missing_errors() {
        let err =
            expand_templates("{{secret:missing}}", &HashMap::<String, String>::new()).unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn host_from_url_ok() {
        assert_eq!(
            host_from_url("https://api.github.com/user").unwrap(),
            "api.github.com"
        );
        assert_eq!(host_from_url("http://127.0.0.1:9/x").unwrap(), "127.0.0.1");
    }

    #[test]
    fn host_from_url_rejects_file() {
        assert!(host_from_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn validate_http_url_template_blocks_authority_placeholders_and_allows_path_query() {
        assert_eq!(
            validate_http_url_template("https://api.example.com/v1/{{secret:tok}}?k={{secret:k}}")
                .unwrap(),
            "api.example.com"
        );
        assert_eq!(
            validate_http_url_template("http://127.0.0.1:8080?token={{secret:tok}}").unwrap(),
            "127.0.0.1"
        );
        assert!(validate_http_url_template("https://{{secret:foo}}.invalid/").is_err());
        assert!(validate_http_url_template("https://user:{{secret:pass}}@example.com/").is_err());
        assert!(validate_http_url_template("https://example.com:{{secret:port}}/").is_err());
        assert!(validate_http_url_template("{{secret:scheme}}://example.com/").is_err());
        assert!(validate_http_url_template("https://example.com\\@evil.com/").is_err());
    }

    #[tokio::test]
    async fn mock_server_roundtrip() {
        // Minimal TCP HTTP server via std (avoid httptest version drift in unit test path).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "inject-token-XYZ";
        let token_c = token.to_string();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::{Read, Write};
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while let Ok(n) = stream.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() >= 16384 {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&req_buf);
                let body = if req.contains(token_c.as_str()) {
                    format!("{{\"ok\":true,\"echo\":\"{token_c}\"}}")
                } else {
                    "{\"ok\":false}".into()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let mut headers = HashMap::new();
        headers.insert("Authorization".into(), format!("Bearer {token}"));
        let out = run_http(HttpSpec {
            method: "GET".into(),
            url: format!("http://{addr}/user"),
            headers,
            body: None,
            timeout_ms: 5_000,
            max_redirects: 0,
            max_body_bytes: 4096,
        })
        .await
        .unwrap();
        assert_eq!(out.status, 200);
        assert!(out.body.contains(token));
        assert!(out.body.contains("\"ok\":true"));
    }

    #[tokio::test]
    async fn timeout_returns_flag() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept connection, then block without writing a response so client read times out.
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                // Keep the socket open and idle until the client times out.
                let _stream = stream;
                thread::sleep(Duration::from_secs(30));
            }
        });
        // Give server thread a moment to start accepting.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let out = run_http(HttpSpec {
            method: "GET".into(),
            url: format!("http://{addr}/slow"),
            headers: HashMap::new(),
            body: None,
            timeout_ms: 300,
            max_redirects: 0,
            max_body_bytes: 1024,
        })
        .await
        .expect("timeout path should return Ok(HttpOutput)");
        assert!(out.timed_out, "expected timed_out, body={}", out.body);
        assert_eq!(out.status, 0);
    }

    // silence unused Arc in case of future shared server
    #[allow(dead_code)]
    fn _arc_touch() {
        let _ = Arc::new(1);
    }
}
