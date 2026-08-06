//! Config profiles: non-sensitive packages + $secret refs; agent may get, never expands secrets.

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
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

fn setup_unlocked(home: &Path) {
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "cfg-profile-pass")
        .arg("init")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "llm/openai", "--kind", "token"])
        .write_stdin("sk-test-not-for-agents")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "cfg-profile-pass")
        .arg("unlock")
        .assert()
        .success();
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

#[test]
fn config_profile_cli_and_agent_get_refs_only() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let profile_json = home.join("llm-openai.json");
    std::fs::write(
        &profile_json,
        r#"{
  "name": "llm/openai",
  "action": "config",
  "labels": ["llm", "openai"],
  "data": {
    "base_url": "https://api.openai.com/v1",
    "model": "gpt-4o",
    "api_key": { "$secret": "llm/openai" }
  }
}
"#,
    )
    .unwrap();

    sm_cmd()
        .env("SM_HOME", home)
        .args([
            "profile",
            "set",
            "--file",
            profile_json.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("config"));

    // human show: non-sensitive fields + refs
    let show = sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "show", "llm/openai", "--json"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&show.get_output().stdout);
    assert!(out.contains("base_url"));
    assert!(out.contains("gpt-4o"));
    assert!(out.contains("$secret"));
    assert!(out.contains("llm/openai"));
    assert!(!out.contains("sk-test-not-for-agents"));

    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "list", "--action", "config"])
        .assert()
        .success()
        .stdout(predicate::str::contains("llm/openai"));

    // disk: no plaintext key
    let profiles = std::fs::read_dir(home.join("vault/profiles")).unwrap();
    let mut found = false;
    for e in profiles {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) == Some("json") {
            let raw = std::fs::read_to_string(&p).unwrap();
            if raw.contains("\"action\": \"config\"") || raw.contains("\"action\":\"config\"") {
                assert!(!raw.contains("sk-test-not-for-agents"));
                assert!(raw.contains("$secret"));
                found = true;
            }
        }
    }
    assert!(found, "expected config profile on disk");

    // agent may profile.get — still no plaintext
    let sock = home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    let getp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "profile.get",
        serde_json::json!({ "name": "llm/openai" }),
    );
    assert!(getp.get("error").is_none(), "{getp}");
    let body = getp.to_string();
    assert!(body.contains("gpt-4o"), "{getp}");
    assert!(body.contains("$secret"), "{getp}");
    assert!(!body.contains("sk-test-not-for-agents"), "{getp}");

    // agent still cannot secret.get
    let get_secret = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "llm/openai" }),
    );
    assert_eq!(get_secret["error"]["data"]["sm_code"], "permission_denied");

    // agent cannot set config profile
    let set = rpc_call(
        &sock,
        "agent",
        agent_token,
        "profile.set",
        serde_json::json!({
            "name": "evil-cfg",
            "action": "config",
            "data": { "x": 1 }
        }),
    );
    assert_eq!(set["error"]["data"]["sm_code"], "permission_denied");

    // reject plaintext-shaped $value
    let bad = home.join("bad.json");
    std::fs::write(
        &bad,
        r#"{"name":"bad","action":"config","data":{"k":{"$value":"plain"}}}"#,
    )
    .unwrap();
    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "set", "--file", bad.to_str().unwrap()])
        .assert()
        .failure();

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn config_profile_inline_data_flag() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    sm_cmd()
        .env("SM_HOME", home)
        .args([
            "profile",
            "set",
            "svc/db",
            "--action",
            "config",
            "--data",
            r#"{"host":"db.internal","port":5432,"password":{"$secret":"db/pass"}}"#,
            "--labels",
            "db,prod",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("config"));

    let show = sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "show", "svc/db", "--json"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&show.get_output().stdout);
    assert!(out.contains("db.internal"));
    assert!(out.contains("db/pass"));
    assert!(out.contains("$secret"));

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

// silence unused import warning if PathBuf not used in some rustc versions
#[allow(dead_code)]
fn _pathbuf() -> PathBuf {
    PathBuf::new()
}
