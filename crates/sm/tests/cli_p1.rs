//! P1: daemon RPC + principal (secret.get unconditionally disabled for both human and agent).

#![cfg(unix)]

mod common;

use common::{
    run_sm_in_pty, sm_cmd, wait_daemon_locked, wait_socket, DaemonGuard, TestHubAndVault,
};
use predicates::prelude::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;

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
fn rpc_secret_get_disabled_for_both_principals_and_tty_get_works() {
    let env = TestHubAndVault::new("p1-node", "p1-secret-pass");
    env.set_secret("ssh/prod", "password", "only-human-sees-this");

    let sock = env.home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(env.home.join("runtime/human.token")).unwrap();
    let agent_token = std::fs::read_to_string(env.home.join("runtime/agent.token")).unwrap();
    let human_token = human_token.trim();
    let agent_token = agent_token.trim();

    // agent list ok
    let list = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.list",
        serde_json::json!({}),
    );
    assert!(list.get("error").is_none(), "{list}");
    let entries = list["result"]["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["name"] == "ssh/prod"));

    // secret.get denied for BOTH agent and human over daemon RPC
    for (p, tok) in [("agent", agent_token), ("human", human_token)] {
        let resp = rpc_call(
            &sock,
            p,
            tok,
            "secret.get",
            serde_json::json!({ "name": "ssh/prod" }),
        );
        assert!(resp.get("error").is_some(), "{resp}");
        assert_eq!(resp["error"]["data"]["sm_code"], "permission_denied");
        assert!(!resp.to_string().contains("only-human-sees-this"));
    }

    // agent unlock & offline_unlock denied
    for method in ["session.unlock", "session.offline_unlock"] {
        let denied = rpc_call(
            &sock,
            "agent",
            agent_token,
            method,
            serde_json::json!({ "root_password": "p1-secret-pass", "ttl_ms": 60_000 }),
        );
        assert_eq!(denied["error"]["data"]["sm_code"], "permission_denied");
    }

    // human TTY get works
    let got = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["get", "ssh/prod"],
        &[&env.root_password],
    );
    assert!(got.status.success());
    assert_eq!(got.clean_output().trim(), "only-human-sees-this");

    // lock via human CLI clears in-memory session
    sm_cmd(&env.home, &env.keystore_dir)
        .arg("lock")
        .assert()
        .success();
    wait_daemon_locked(&env.home, &env.keystore_dir, Duration::from_secs(5));
}

#[test]
fn cli_through_daemon_roundtrip() {
    let env = TestHubAndVault::new("p1-cli", "daemon-cli-pass");
    env.set_secret("api/x", "token", "tok_daemon");

    let got = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["get", "api/x"],
        &[&env.root_password],
    );
    assert!(got.status.success());
    assert_eq!(got.clean_output().trim(), "tok_daemon");

    sm_cmd(&env.home, &env.keystore_dir)
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("api/x"));

    let pid: i32 = std::fs::read_to_string(env.home.join("runtime/smd.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    drop(env);
    // Probe only. The temporary daemon must have exited before its home is removed.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "test daemon still alive"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

#[test]
fn second_daemon_cannot_replace_live_socket() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("sm_home");
    let ks = dir.path().join("keystore");
    let sock = home.join("runtime/smd.sock");
    let _daemon = DaemonGuard::new(&home, &ks);

    sm_cmd(&home, &ks)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&sock, Duration::from_secs(8));

    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let mut stream = UnixStream::connect(&sock).unwrap();
    writeln!(
        stream,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "rpc.hello",
            "params": { "principal": "agent", "token": agent_token.trim() }
        })
    )
    .unwrap();
    let mut first_hello = String::new();
    BufReader::new(stream).read_line(&mut first_hello).unwrap();
    let first_hello: serde_json::Value = serde_json::from_str(first_hello.trim()).unwrap();
    assert_eq!(first_hello["result"]["server"], "sm-daemon-api/3");
    assert!(first_hello["result"]["build_id"]
        .as_str()
        .is_some_and(|value| value.starts_with("fnv1a64:")));

    sm_cmd(&home, &ks)
        .args(["daemon", "run"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("another sm daemon already holds"));

    let mut stream = UnixStream::connect(&sock).expect("original daemon socket remains reachable");
    writeln!(
        stream,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "rpc.hello",
            "params": { "principal": "agent", "token": agent_token.trim() }
        })
    )
    .unwrap();
    let mut second_hello = String::new();
    BufReader::new(stream).read_line(&mut second_hello).unwrap();
    let second_hello: serde_json::Value = serde_json::from_str(second_hello.trim()).unwrap();
    assert_eq!(second_hello["result"]["server"], "sm-daemon-api/3");
    assert_eq!(
        first_hello["result"]["build_id"],
        second_hello["result"]["build_id"]
    );
}
