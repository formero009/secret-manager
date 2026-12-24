//! P5: use.http — template expand, host allowlist, redaction, agent may http / no get.

#![cfg(unix)]

mod common;

use common::{sm_cmd, TestHubAndVault};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

fn rpc_call(
    sock: &Path,
    principal: &str,
    token: &str,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let mut stream = UnixStream::connect(sock).expect("connect");
    let hello = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "rpc.hello",
        "params": { "principal": principal, "token": token }
    });
    writeln!(stream, "{hello}").unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let hello_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert!(
        hello_resp.get("error").is_none(),
        "hello failed: {hello_resp}"
    );

    line.clear();
    let req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params
    });
    writeln!(stream, "{req}").unwrap();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).expect("parse response")
}

fn spawn_echo_server(expected_token: &str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    let token = expected_token.to_string();
    thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            seen_c.lock().unwrap().push(req.clone());
            let has = req.contains(&token);
            let body = if has {
                format!("{{\"login\":\"octocat\",\"token_echo\":\"{token}\",\"ok\":true}}")
            } else {
                "{\"ok\":false,\"error\":\"missing token\"}".into()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}"), seen)
}

#[test]
fn use_http_expands_template_and_redacts_response() {
    let secret = "p5-super-secret-token-ABCXYZ";
    let env = TestHubAndVault::new("p5-http", "p5-pass");
    env.set_secret("api/github", "token", secret);
    let (base, seen) = spawn_echo_server(secret);
    let url = format!("{base}/user");

    let sock = env.home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(env.home.join("runtime/human.token")).unwrap();
    let resp = rpc_call(
        &sock,
        "human",
        human_token.trim(),
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": url,
            "headers": { "Authorization": "Bearer {{secret:api/github}}" },
            "timeout_ms": 5000
        }),
    );
    assert!(resp.get("error").is_none(), "rpc error: {resp}");
    let result = resp.get("result").expect("result");
    assert_eq!(result["status"], 200);
    assert_eq!(result["redacted"], true);
    let body = result["body"].as_str().unwrap();
    assert!(
        body.contains("***REDACTED***"),
        "body should redact: {body}"
    );
    assert!(!body.contains(secret), "secret leaked in body: {body}");
    assert!(seen.lock().unwrap()[0].contains(secret));

    let audit = std::fs::read_to_string(env.home.join("vault/audit.log")).unwrap();
    assert!(audit.contains("use.http"));
    assert!(audit.contains("api/github"));
    assert!(!audit.contains(secret));
}

#[test]
fn agent_http_localhost_ok_remote_denied_and_no_get() {
    let secret = "p5-agent-token-SECRET99";
    let env = TestHubAndVault::new("p5-agent", "p5-pass");
    env.set_secret("api/github", "token", secret);
    let (base, _) = spawn_echo_server(secret);
    let url = format!("{base}/user");

    let sock = env.home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(env.home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    let resp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": url,
            "headers": { "Authorization": "Bearer {{secret:api/github}}" },
            "timeout_ms": 5000
        }),
    );
    assert!(
        resp.get("error").is_none(),
        "agent localhost http failed: {resp}"
    );
    let result = resp.get("result").unwrap();
    assert_eq!(result["status"], 200);
    assert!(!result["body"].as_str().unwrap().contains(secret));

    let denied = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": "https://api.github.com/user",
            "headers": { "Authorization": "Bearer {{secret:api/github}}" },
            "timeout_ms": 3000
        }),
    );
    assert_eq!(denied["error"]["data"]["sm_code"], "policy_denied");

    let get = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "api/github" }),
    );
    assert_eq!(get["error"]["data"]["sm_code"], "permission_denied");
}

#[test]
fn cli_http_json_roundtrip() {
    let secret = "p5-cli-token-VALUE";
    let env = TestHubAndVault::new("p5-cli", "p5-pass");
    env.set_secret("api/github", "token", secret);
    let (base, _) = spawn_echo_server(secret);
    let url = format!("{base}/cli");

    let assert = sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "http",
            &url,
            "-X",
            "GET",
            "-H",
            "Authorization: Bearer {{secret:api/github}}",
            "--json",
        ])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(out.contains("\"status\": 200") || out.contains("\"status\":200"));
    assert!(!out.contains(secret));
    assert!(out.contains("REDACTED") || out.contains("redacted"));
}

#[test]
fn human_remote_allowed_by_default_policy() {
    let env = TestHubAndVault::new("p5-remote", "p5-pass");
    env.set_secret("api/github", "token", "p5-human-remote-tok");

    let sock = env.home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(env.home.join("runtime/human.token")).unwrap();
    let resp = rpc_call(
        &sock,
        "human",
        human_token.trim(),
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": "https://example.invalid./no-such-host-p5",
            "headers": {},
            "timeout_ms": 1500
        }),
    );
    if let Some(err) = resp.get("error") {
        let code = err["data"]["sm_code"].as_str().unwrap_or("");
        assert_ne!(
            code, "policy_denied",
            "human should not be host-denied: {resp}"
        );
    }
}
