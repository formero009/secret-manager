//! P2: use.run with signed allowlist, interpreter blocklist, redaction, and audit.

#![cfg(unix)]

mod common;

use common::{compile_env_echo_helper, run_sm_in_pty, sm_cmd, TestHubAndVault};
use predicates::prelude::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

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

#[test]
fn run_injects_env_and_redacts_output() {
    let env = TestHubAndVault::new("p2-node", "p2-pass");
    let secret = "super-secret-token-p2-xyz";
    env.set_secret("api/github", "token", secret);
    let helper = compile_env_echo_helper(env._tmp.path(), "p2_env_echo");

    // Authorize safe helper via signed policy (PTY).
    let allow = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["policy", "allow-run", "p2_env_echo"],
        &[&env.root_password],
    );
    assert!(allow.status.success(), "stderr={}", allow.stderr);

    let assert = sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "--with",
            "api/github=GITHUB_TOKEN",
            "--json",
            "--",
            helper.to_str().unwrap(),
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

    let audit = std::fs::read_to_string(env.home.join("vault/audit.log")).expect("audit.log");
    assert!(audit.contains("use.run"), "{audit}");
    assert!(audit.contains("api/github"), "{audit}");
    assert!(!audit.contains(secret), "audit has plaintext: {audit}");
    assert!(audit.contains("p2_env_echo"), "{audit}");
}

#[test]
fn agent_not_on_allowlist_and_forbidden_interpreter_policy_denied() {
    let env = TestHubAndVault::new("p2-deny", "p2-pass");
    let secret = "agent-deny-secret-value";
    env.set_secret("api/github", "token", secret);
    let helper = compile_env_echo_helper(env._tmp.path(), "p2_unlisted");

    let sock = env.home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(env.home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    for bin in [helper.to_str().unwrap(), "printenv", "sh"] {
        let resp = rpc_call(
            &sock,
            "agent",
            agent_token,
            "use.run",
            serde_json::json!({
                "with": [{ "secret": "api/github", "as_env": "GITHUB_TOKEN" }],
                "argv": [bin, "GITHUB_TOKEN"],
                "timeout_ms": 5000
            }),
        );
        assert!(resp.get("error").is_some(), "{resp}");
        assert_eq!(resp["error"]["data"]["sm_code"], "policy_denied");
        assert!(!resp.to_string().contains(secret));
    }

    let audit = std::fs::read_to_string(env.home.join("vault/audit.log")).unwrap_or_default();
    assert!(audit.contains("policy_denied"), "{audit}");
    assert!(!audit.contains(secret));
}

#[test]
fn agent_allowlisted_binary_runs_redacted() {
    let env = TestHubAndVault::new("p2-agent", "p2-pass");
    let secret = "agent-ok-secret-value-99";
    env.set_secret("api/github", "token", secret);
    let helper = compile_env_echo_helper(env._tmp.path(), "p2_agent_ok");

    let allow = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["policy", "allow-run", "p2_agent_ok", "--agent"],
        &[&env.root_password],
    );
    assert!(allow.status.success(), "stderr={}", allow.stderr);

    let sock = env.home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(env.home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    let resp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.run",
        serde_json::json!({
            "with": [{ "secret": "api/github", "as_env": "GITHUB_TOKEN" }],
            "argv": [helper.to_str().unwrap(), "GITHUB_TOKEN"],
            "timeout_ms": 5000
        }),
    );
    assert!(resp.get("error").is_none(), "{resp}");
    let result = &resp["result"];
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["redacted"], true);
    assert!(!result.to_string().contains(secret));
    assert!(result["stdout"].as_str().unwrap().contains("REDACTED"));

    let audit = std::fs::read_to_string(env.home.join("vault/audit.log")).unwrap();
    assert!(!audit.contains(secret));
}

#[test]
fn human_cli_run_success_without_json() {
    let env = TestHubAndVault::new("p2-plain", "p2-pass");
    let secret = "cli-plain-path-secret";
    env.set_secret("api/github", "token", secret);
    let helper = compile_env_echo_helper(env._tmp.path(), "p2_plain_echo");

    let allow = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["policy", "allow-run", "p2_plain_echo"],
        &[&env.root_password],
    );
    assert!(allow.status.success(), "stderr={}", allow.stderr);

    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "--with",
            "api/github=GITHUB_TOKEN",
            "--",
            helper.to_str().unwrap(),
            "GITHUB_TOKEN",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("REDACTED"))
        .stdout(predicate::str::contains(secret).not());
}
