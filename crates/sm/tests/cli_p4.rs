//! P4: SSH jumps — profile set/get with jumps, use.ssh plan/exec path, no secret leak, temp cleanup, agent deny get.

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

fn setup_unlocked(home: &Path) {
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "p4-pass")
        .arg("init")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/jump", "--kind", "password"])
        .write_stdin("p4-jump-password-SECRET")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/target", "--kind", "private_key"])
        .write_stdin(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_P4_TARGET_KEY\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/jump-key", "--kind", "private_key"])
        .write_stdin(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_P4_JUMP_KEY\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/target-pw", "--kind", "password"])
        .write_stdin("p4-target-password-SECRET")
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
fn profile_with_jumps_set_get_roundtrip() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let profile_json = home.join("with-jump.json");
    std::fs::write(
        &profile_json,
        r#"{
  "name": "prod-jumper",
  "host": "target.example",
  "port": 22,
  "user": "root",
  "auth": { "type": "private_key", "secret": "ssh/target" },
  "jumps": [
    {
      "host": "jumper.example",
      "port": 22,
      "user": "jump",
      "auth": { "type": "password", "secret": "ssh/jump" }
    }
  ]
}
"#,
    )
    .unwrap();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "set", "--file", profile_json.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("prod-jumper"));

    let assert = sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "show", "prod-jumper", "--json"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(out.contains("jumper.example"));
    assert!(out.contains("ssh/jump"));
    assert!(out.contains("ssh/target"));
    assert!(!out.contains("p4-jump-password-SECRET"));
    assert!(!out.contains("FAKE_P4_TARGET_KEY"));

    // disk
    let profiles = std::fs::read_dir(home.join("vault/profiles")).unwrap();
    let mut found = false;
    for e in profiles {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) == Some("json") {
            let raw = std::fs::read_to_string(&p).unwrap();
            assert!(raw.contains("jumps"));
            assert!(raw.contains("jumper.example"));
            assert!(!raw.contains("p4-jump-password-SECRET"));
            found = true;
        }
    }
    assert!(found);

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn profile_clone_reuses_jump_topology_and_secret_refs_without_values() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let source_json = home.join("source.json");
    std::fs::write(
        &source_json,
        r#"{
  "name": "smartit_239",
  "host": "10.10.91.239",
  "port": 22,
  "user": "root",
  "auth": { "type": "password", "secret": "ssh/target-pw" },
  "jumps": [{
    "host": "127.0.0.1",
    "port": 6000,
    "user": "root",
    "auth": { "type": "password", "secret": "ssh/jump" }
  }]
}"#,
    )
    .unwrap();
    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "set", "--file", source_json.to_str().unwrap()])
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .args([
            "profile",
            "clone",
            "smartit_239",
            "smt_231",
            "--host",
            "10.10.91.231",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("smt_231"));

    let shown = sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "show", "smt_231", "--json"])
        .output()
        .unwrap();
    assert!(shown.status.success());
    let text = String::from_utf8(shown.stdout).unwrap();
    assert!(text.contains("10.10.91.231"));
    assert!(text.contains("127.0.0.1"));
    assert!(text.contains("ssh/target-pw"));
    assert!(text.contains("ssh/jump"));
    assert!(!text.contains("p4-target-password-SECRET"));
    assert!(!text.contains("p4-jump-password-SECRET"));

    let _ = sm_cmd().env("SM_HOME", home).args(["daemon", "stop"]).ok();
}

#[test]
fn use_ssh_with_jumps_executes_without_secret_in_response_or_argv_temps() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let profile_json = home.join("with-jump.json");
    std::fs::write(
        &profile_json,
        r#"{
  "name": "prod-jumper",
  "host": "127.0.0.1",
  "port": 1,
  "user": "root",
  "auth": { "type": "private_key", "secret": "ssh/target" },
  "jumps": [
    {
      "host": "127.0.0.1",
      "port": 2,
      "user": "jump",
      "auth": { "type": "password", "secret": "ssh/jump" }
    }
  ]
}
"#,
    )
    .unwrap();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "set", "--file", profile_json.to_str().unwrap()])
        .assert()
        .success();

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();

    let secrets = [
        "p4-jump-password-SECRET",
        "p4-target-password-SECRET",
        "FAKE_P4_TARGET_KEY",
        "FAKE_P4_JUMP_KEY",
    ];

    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "profile": "prod-jumper",
            "command": ["true"],
            "timeout_ms": 4000
        }),
    );
    // Must not hard-reject with "jump not implemented"
    let body = resp.to_string();
    assert!(
        !body.contains("jump not implemented"),
        "P4 should execute jumps: {body}"
    );
    for s in secrets {
        assert!(!body.contains(s), "secret leaked in RPC: {body}");
    }

    // Either result (failed connect OK) or exec_failed — both exercise path
    assert!(
        resp.get("result").is_some() || resp.get("error").is_some(),
        "{resp}"
    );
    if let Some(err) = resp.get("error") {
        // should not be invalid_params for jumps
        let code = err
            .pointer("/data/sm_code")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_ne!(code, "invalid_params", "{resp}");
        let msg = err["message"].as_str().unwrap_or("");
        assert!(!msg.contains("jump not implemented"), "{resp}");
        for s in secrets {
            assert!(!msg.contains(s));
        }
    }

    // temp cleaned
    let tmp = home.join("runtime/tmp");
    if tmp.is_dir() {
        let leftovers: Vec<_> = std::fs::read_dir(&tmp)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with("pw")
                    || n.starts_with("id")
                    || n.starts_with("askpass")
                    || n.starts_with("sshconf")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp auth files not cleaned: {:?}",
            leftovers
                .iter()
                .map(|e| e.path())
                .collect::<Vec<_>>()
        );
    }

    let audit = std::fs::read_to_string(home.join("vault/audit.log")).unwrap_or_default();
    for s in secrets {
        assert!(!audit.contains(s), "audit plaintext: {audit}");
    }
    assert!(audit.contains("use.ssh") || audit.contains("ssh/jump"), "{audit}");

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn use_ssh_adhoc_jumps_mixed_auth_and_agent_cannot_get() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();
    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    // jump private_key + target password (mixed reverse of typical)
    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "host": "127.0.0.1",
            "port": 1,
            "user": "root",
            "auth": { "type": "password", "secret": "ssh/target-pw" },
            "jumps": [
                {
                    "host": "127.0.0.1",
                    "port": 2,
                    "user": "jump",
                    "auth": { "type": "private_key", "secret": "ssh/jump-key" }
                }
            ],
            "command": ["uname", "-a"],
            "timeout_ms": 3000
        }),
    );
    let body = resp.to_string();
    assert!(!body.contains("jump not implemented"), "{body}");
    assert!(!body.contains("p4-target-password-SECRET"), "{body}");
    assert!(!body.contains("FAKE_P4_JUMP_KEY"), "{body}");

    // agent can use.ssh (may fail connect) but not secret.get
    let agent_ssh = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.ssh",
        serde_json::json!({
            "host": "127.0.0.1",
            "port": 1,
            "user": "root",
            "auth": { "type": "password", "secret": "ssh/target-pw" },
            "jumps": [
                {
                    "host": "127.0.0.1",
                    "port": 2,
                    "user": "jump",
                    "auth": { "type": "private_key", "secret": "ssh/jump-key" }
                }
            ],
            "command": ["true"],
            "timeout_ms": 2000
        }),
    );
    assert!(!agent_ssh.to_string().contains("p4-target-password-SECRET"));
    assert!(!agent_ssh.to_string().contains("jump not implemented"));

    let get_secret = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "ssh/jump" }),
    );
    assert_eq!(get_secret["error"]["data"]["sm_code"], "permission_denied");

    let get_target = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "ssh/target" }),
    );
    assert_eq!(get_target["error"]["data"]["sm_code"], "permission_denied");

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn two_jumps_profile_and_empty_command_still_invalid() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let profile_json = home.join("two-jump.json");
    std::fs::write(
        &profile_json,
        r#"{
  "name": "two-hop",
  "host": "t.example",
  "user": "root",
  "auth": { "type": "private_key", "secret": "ssh/target" },
  "jumps": [
    {
      "host": "j1.example",
      "user": "u1",
      "auth": { "type": "password", "secret": "ssh/jump" }
    },
    {
      "host": "j2.example",
      "port": 2200,
      "user": "u2",
      "auth": { "type": "private_key", "secret": "ssh/jump-key" }
    }
  ]
}
"#,
    )
    .unwrap();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "set", "--file", profile_json.to_str().unwrap()])
        .assert()
        .success();

    let show = sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "show", "two-hop"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&show.get_output().stdout);
    assert!(out.contains("jumps:      2") || out.contains("jump[0]") || out.contains("j1.example"), "{out}");

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();

    let empty = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "profile": "two-hop",
            "command": []
        }),
    );
    assert_eq!(empty["error"]["data"]["sm_code"], "invalid_params");

    // Execute two-hop (will fail connect) — must not reject jumps
    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "profile": "two-hop",
            "command": ["true"],
            "timeout_ms": 3000
        }),
    );
    assert!(!resp.to_string().contains("jump not implemented"), "{resp}");
    assert!(!resp.to_string().contains("p4-jump-password-SECRET"));

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}
