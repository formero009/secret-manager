//! P5: use.http — template expand, host allowlist, redaction, agent may http / no get.

#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn sm_cmd() -> assert_cmd::Command {
    cargo_bin_cmd!("sm")
}

fn wait_socket(sock: &Path, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if sock.exists() && UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("socket not ready: {}", sock.display());
}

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

/// Tiny HTTP server that echoes Authorization and optionally embeds token in body.
fn spawn_echo_server(expected_token: &str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    let token = expected_token.to_string();
    thread::spawn(move || {
        // Handle a few sequential requests.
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

fn setup(home: &Path, secret: &str) {
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "p5-pass")
        .arg("init")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "api/github", "--kind", "token"])
        .write_stdin(secret)
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));
}

#[test]
fn use_http_expands_template_and_redacts_response() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "p5-super-secret-token-ABCXYZ";
    setup(home, secret);

    let (base, seen) = spawn_echo_server(secret);
    let url = format!("{base}/user");

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();

    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": url,
            "headers": {
                "Authorization": format!("Bearer {{{{secret:api/github}}}}")
            },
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
    // Server must have received expanded token
    let requests = seen.lock().unwrap();
    assert!(!requests.is_empty());
    assert!(
        requests[0].contains(secret),
        "server did not receive expanded secret"
    );

    // Audit has refs, no plaintext
    let audit = std::fs::read_to_string(home.join("vault/audit.log")).unwrap();
    assert!(audit.contains("use.http"));
    assert!(audit.contains("api/github"));
    assert!(!audit.contains(secret));

    let _ = sm_cmd().env("SM_HOME", home).args(["daemon", "stop"]).ok();
}

#[test]
fn agent_http_localhost_ok_remote_denied_and_no_get() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "p5-agent-token-SECRET99";
    setup(home, secret);

    let (base, _) = spawn_echo_server(secret);
    let url = format!("{base}/user");

    let sock = home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    // Agent can use.http to localhost
    let resp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": url,
            "headers": {
                "Authorization": "Bearer {{secret:api/github}}"
            },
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

    // Agent denied remote host by default
    let denied = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": "https://api.github.com/user",
            "headers": {
                "Authorization": "Bearer {{secret:api/github}}"
            },
            "timeout_ms": 3000
        }),
    );
    let err = denied.get("error").expect("expected policy_denied");
    let code = err["data"]["sm_code"].as_str().unwrap();
    assert_eq!(code, "policy_denied");

    // Agent still cannot secret.get
    let get = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "api/github" }),
    );
    let err = get.get("error").expect("agent get must fail");
    assert_eq!(err["data"]["sm_code"], "permission_denied");

    let _ = sm_cmd().env("SM_HOME", home).args(["daemon", "stop"]).ok();
}

#[test]
fn cli_http_json_roundtrip() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "p5-cli-token-VALUE";
    setup(home, secret);

    let (base, _) = spawn_echo_server(secret);
    let url = format!("{base}/cli");

    let assert = sm_cmd()
        .env("SM_HOME", home)
        .args([
            "http",
            "--method",
            "GET",
            "--url",
            &url,
            "--header",
            "Authorization: Bearer {{secret:api/github}}",
            "--json",
        ])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(out.contains("\"status\": 200") || out.contains("\"status\":200"));
    assert!(!out.contains(secret));
    assert!(out.contains("REDACTED") || out.contains("redacted"));

    let _ = sm_cmd().env("SM_HOME", home).args(["daemon", "stop"]).ok();
}

#[test]
fn human_remote_allowed_by_default_policy() {
    // Human allow-all: policy check should not deny remote hosts (we don't actually hit network if DNS fails —
    // but policy_denied must not be returned).
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "p5-human-remote-tok";
    setup(home, secret);

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();

    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": "https://example.invalid./no-such-host-p5",
            "headers": {},
            "timeout_ms": 1500
        }),
    );
    // Should not be policy_denied; may be exec_failed due to DNS/connect.
    if let Some(err) = resp.get("error") {
        let code = err["data"]["sm_code"].as_str().unwrap_or("");
        assert_ne!(
            code, "policy_denied",
            "human should not be host-denied: {resp}"
        );
    }

    let _ = sm_cmd().env("SM_HOME", home).args(["daemon", "stop"]).ok();
}

// silence unused predicate import warning in some rustc versions
#[allow(dead_code)]
fn _pred() {
    let _ = predicate::str::contains("x");
}
