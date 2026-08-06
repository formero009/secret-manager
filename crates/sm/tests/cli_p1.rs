//! P1: daemon RPC + principal (agent cannot get).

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
    // hello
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
fn agent_cannot_get_human_can() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let sock = home.join("runtime/smd.sock");

    // init without daemon
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "p1-secret-pass")
        .arg("init")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/prod", "--kind", "password"])
        .write_stdin("only-human-sees-this")
        .assert()
        .success();

    // start daemon (auto via daemon start)
    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&sock, Duration::from_secs(8));

    let human_token =
        std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let agent_token =
        std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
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

    // agent get denied
    let get_agent = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "ssh/prod" }),
    );
    assert!(get_agent.get("error").is_some(), "{get_agent}");
    let sm_code = get_agent["error"]["data"]["sm_code"].as_str().unwrap();
    assert_eq!(sm_code, "permission_denied");
    let body = get_agent.to_string();
    assert!(!body.contains("only-human-sees-this"));

    // human get ok
    let get_human = rpc_call(
        &sock,
        "human",
        human_token,
        "secret.get",
        serde_json::json!({ "name": "ssh/prod" }),
    );
    assert!(get_human.get("error").is_none(), "{get_human}");
    assert_eq!(get_human["result"]["value"], "only-human-sees-this");

    // agent unlock denied
    let unlock_agent = rpc_call(
        &sock,
        "agent",
        agent_token,
        "session.unlock",
        serde_json::json!({ "password": "p1-secret-pass" }),
    );
    assert_eq!(
        unlock_agent["error"]["data"]["sm_code"],
        "permission_denied"
    );

    // lock via human CLI (daemon path)
    sm_cmd()
        .env("SM_HOME", home)
        .arg("lock")
        .assert()
        .success();

    let get_locked = rpc_call(
        &sock,
        "human",
        human_token,
        "secret.get",
        serde_json::json!({ "name": "ssh/prod" }),
    );
    assert_eq!(get_locked["error"]["data"]["sm_code"], "locked");

    // cleanup
    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .assert()
        .success();
}

#[test]
fn cli_through_daemon_roundtrip() {
    let dir = tempdir().unwrap();
    let home = dir.path();

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "daemon-cli-pass")
        .arg("init")
        .assert()
        .success();

    // default path uses daemon
    sm_cmd()
        .env("SM_HOME", home)
        .args(["set", "api/x", "--kind", "token"])
        .write_stdin("tok_daemon")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["get", "api/x"])
        .assert()
        .success()
        .stdout(predicate::eq("tok_daemon"));

    sm_cmd()
        .env("SM_HOME", home)
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("api/x"));

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn second_daemon_cannot_replace_live_socket() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let sock = home.join("runtime/smd.sock");

    sm_cmd()
        .env("SM_HOME", home)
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
    BufReader::new(stream)
        .read_line(&mut first_hello)
        .unwrap();
    let first_hello: serde_json::Value = serde_json::from_str(first_hello.trim()).unwrap();
    assert_eq!(first_hello["result"]["server"], "sm-daemon-api/2");
    assert!(first_hello["result"]["build_id"]
        .as_str()
        .is_some_and(|value| value.starts_with("fnv1a64:")));

    sm_cmd()
        .env("SM_HOME", home)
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
    BufReader::new(stream)
        .read_line(&mut second_hello)
        .unwrap();
    let second_hello: serde_json::Value = serde_json::from_str(second_hello.trim()).unwrap();
    assert_eq!(second_hello["result"]["server"], "sm-daemon-api/2");
    assert_eq!(
        first_hello["result"]["build_id"],
        second_hello["result"]["build_id"]
    );

    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .assert()
        .success();
}
