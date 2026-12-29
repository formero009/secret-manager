//! Local use.run, output redaction and audit.

#![cfg(unix)]

mod common;

use common::{compile_env_echo_helper, sm_cmd, TestHubAndVault};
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
fn run_combines_stdin_env_and_private_files() {
    let env = TestHubAndVault::new("p2-input", "p2-pass");
    let fixtures = [
        ("app/env", "fixture-env"),
        ("app/stdin", "fixture-stdin"),
        ("app/file", "fixture-file"),
    ];
    for (name, value) in fixtures {
        env.set_secret(name, "token", value);
    }
    let marker = env._tmp.path().join("input-path");
    let script = r#"
from pathlib import Path
import os, stat, sys
path = Path(os.environ['APP_PATH'])
Path(sys.argv[1]).write_text(str(path))
assert stat.S_IMODE(path.stat().st_mode) == 0o600
print(os.environ['APP_VALUE'])
print(path)
print(path.read_text(), file=sys.stderr)
sys.stdout.write(sys.stdin.read())
"#;
    let result = sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "--json",
            "-w",
            "app/env=APP_VALUE",
            "--with-file",
            "app/file=APP_PATH",
            "--stdin-secret",
            "app/stdin",
            "--",
            "python3",
            "-c",
            script,
        ])
        .arg(&marker)
        .assert()
        .success();
    let response: serde_json::Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(response["exit_code"], 0);
    assert_eq!(
        response["stdout"],
        "***REDACTED***\n***REDACTED***\n***REDACTED***"
    );
    assert_eq!(response["stderr"], "***REDACTED***\n");
    let path = std::fs::read_to_string(&marker).unwrap();
    assert!(!Path::new(&path).exists());

    let timeout = sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "--json",
            "-t",
            "1s",
            "--with-file",
            "app/file=APP_PATH",
            "--",
            "sh",
            "-c",
            r#"printf %s "$APP_PATH" > "$1"; head -c 4 "$APP_PATH"; exec sleep 30"#,
            "sh",
        ])
        .arg(&marker)
        .assert()
        .success();
    let result: serde_json::Value = serde_json::from_slice(&timeout.get_output().stdout).unwrap();
    assert_eq!(result["timed_out"], true);
    assert_eq!(result["stdout"], "***REDACTED***");
    let second = std::fs::read_to_string(&marker).unwrap();
    assert_ne!(path, second);
    assert!(!Path::new(&second).exists());

    let audit = std::fs::read_to_string(env.home.join("vault/audit.log")).unwrap();
    let run_audit = audit.lines().find(|l| l.contains("use.run")).unwrap();
    for (name, value) in fixtures {
        assert!(run_audit.contains(name));
        assert!(!audit.contains(value));
    }
    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "app/env=APP",
            "--with-file",
            "app/file=APP",
            "--",
            "true",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("duplicate as_env"));
}

#[test]
fn local_agent_can_run_interpreters_with_redacted_output() {
    let env = TestHubAndVault::new("p2-local", "p2-pass");
    let secret = "local-redaction-fixture";
    env.set_secret("api/github", "token", secret);
    let sock = env.home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(env.home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    for argv in [
        vec!["printenv", "GITHUB_TOKEN"],
        vec!["sh", "-c", r#"printf '%s' "$GITHUB_TOKEN" >&2"#],
        vec![
            "python3",
            "-c",
            "import os; print(os.environ['GITHUB_TOKEN'])",
        ],
    ] {
        let resp = rpc_call(
            &sock,
            "agent",
            agent_token,
            "use.run",
            serde_json::json!({
                "with": [{ "secret": "api/github", "as_env": "GITHUB_TOKEN" }],
                "argv": argv,
                "timeout_ms": 5000
            }),
        );
        assert!(!resp.to_string().contains(secret));
        assert_eq!(resp["result"]["exit_code"], 0);
        assert_eq!(resp["result"]["redacted"], true);
        assert!(resp["result"].to_string().contains("***REDACTED***"));
    }
    let capped = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.run",
        serde_json::json!({
            "with": [{ "secret": "api/github", "as_env": "GITHUB_TOKEN" }],
            "argv": ["python3", "-c", "import os; print('x'*(256*1024-10) + os.environ['GITHUB_TOKEN'])"]
        }),
    );
    assert_eq!(capped["result"]["redacted"], true);
    assert!(!capped.to_string().contains(&secret[..10]));
    let audit = std::fs::read_to_string(env.home.join("vault/audit.log")).unwrap();
    assert!(audit.contains("python3"));
    assert!(!audit.contains(secret));
}

#[test]
fn local_agent_binary_runs_redacted() {
    let env = TestHubAndVault::new("p2-agent", "p2-pass");
    let secret = "agent-ok-secret-value-99";
    env.set_secret("api/github", "token", secret);
    let helper = compile_env_echo_helper(env._tmp.path(), "p2_agent_ok");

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
