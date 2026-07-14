//! P2: use.run, redaction, agent allowlist, audit.

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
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

fn setup_vault_with_secret(home: &Path, secret_value: &str) {
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "p2-pass")
        .arg("init")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "api/github", "--kind", "token"])
        .write_stdin(secret_value)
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
fn run_injects_env_and_redacts_output() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "super-secret-token-p2-xyz";
    setup_vault_with_secret(home, secret);

    // CLI run via daemon: printenv should inject, but stdout must be redacted
    let assert = sm_cmd()
        .env("SM_HOME", home)
        .args([
            "run",
            "--with",
            "api/github=GITHUB_TOKEN",
            "--json",
            "--",
            "printenv",
            "GITHUB_TOKEN",
        ])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(!out.contains(secret), "plaintext leaked in CLI json: {out}");
    assert!(
        out.contains("***REDACTED***") || out.contains("REDACTED"),
        "expected redaction marker: {out}"
    );
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["redacted"], true);
    assert!(!v.to_string().contains(secret));

    // audit log exists and has no plaintext
    let audit = std::fs::read_to_string(home.join("vault/audit.log")).expect("audit.log");
    assert!(audit.contains("use.run"), "{audit}");
    assert!(audit.contains("api/github"), "{audit}");
    assert!(!audit.contains(secret), "audit has plaintext: {audit}");
    assert!(audit.contains("printenv"), "{audit}");

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn agent_not_on_allowlist_policy_denied() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "agent-deny-secret-value";
    setup_vault_with_secret(home, secret);

    let sock = home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    // printenv is not in default agent allowlist (gh, curl)
    let resp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.run",
        serde_json::json!({
            "with": [{ "secret": "api/github", "as_env": "GITHUB_TOKEN" }],
            "argv": ["printenv", "GITHUB_TOKEN"],
            "timeout_ms": 5000
        }),
    );
    assert!(resp.get("error").is_some(), "{resp}");
    assert_eq!(resp["error"]["data"]["sm_code"], "policy_denied");
    assert!(!resp.to_string().contains(secret));

    // audit should record policy_denied without plaintext
    let audit = std::fs::read_to_string(home.join("vault/audit.log")).unwrap_or_default();
    assert!(audit.contains("policy_denied") || audit.contains("use.run"), "{audit}");
    assert!(!audit.contains(secret));

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn agent_allowlisted_binary_runs_redacted() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "agent-ok-secret-value-99";
    setup_vault_with_secret(home, secret);

    // widen agent allowlist to include printenv for this test
    std::fs::write(
        home.join("vault/policy.json"),
        r#"{
  "version": 1,
  "run": {
    "human_allow_all": true,
    "human_allowed_binaries": [],
    "agent_allowed_binaries": ["printenv", "gh", "curl"]
  }
}
"#,
    )
    .unwrap();

    // restart daemon to be safe (policy is read per call, but restart is fine)
    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "start"])
        .assert()
        .success();
    let sock = home.join("runtime/smd.sock");
    wait_socket(&sock, Duration::from_secs(8));

    // re-unlock after daemon restart (session is in-process; restart locks)
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "p2-pass")
        .arg("unlock")
        .assert()
        .success();

    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    let resp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.run",
        serde_json::json!({
            "with": [{ "secret": "api/github", "as_env": "GITHUB_TOKEN" }],
            "argv": ["printenv", "GITHUB_TOKEN"],
            "timeout_ms": 5000
        }),
    );
    assert!(resp.get("error").is_none(), "{resp}");
    let result = &resp["result"];
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["redacted"], true);
    assert!(!result.to_string().contains(secret));
    assert!(result["stdout"].as_str().unwrap().contains("REDACTED"));

    let audit = std::fs::read_to_string(home.join("vault/audit.log")).unwrap();
    assert!(!audit.contains(secret));

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn human_cli_run_success_without_json() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let secret = "cli-plain-path-secret";
    setup_vault_with_secret(home, secret);

    // Without --json, stdout is still redacted (no plaintext).
    sm_cmd()
        .env("SM_HOME", home)
        .args([
            "run",
            "--with",
            "api/github=GITHUB_TOKEN",
            "--",
            "printenv",
            "GITHUB_TOKEN",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("REDACTED"))
        .stdout(predicate::str::contains(secret).not());

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}
