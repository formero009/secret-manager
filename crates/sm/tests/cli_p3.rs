//! P3: profile CRUD, use.ssh planning/permissions, jumps schema, temp key cleanup.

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
        .env("SM_PASSWORD", "p3-pass")
        .arg("init")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/prod", "--kind", "password"])
        .write_stdin("p3-ssh-password-secret")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/key", "--kind", "private_key"])
        .write_stdin("-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_P3_KEY\n-----END OPENSSH PRIVATE KEY-----\n")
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
fn profile_cli_crud_and_disk_no_plaintext() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    sm_cmd()
        .env("SM_HOME", home)
        .args([
            "profile",
            "set",
            "prod",
            "--host",
            "10.0.0.5",
            "--user",
            "deploy",
            "--auth-type",
            "password",
            "--secret",
            "ssh/prod",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("prod"));

    // list
    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prod"))
        .stdout(predicate::str::contains("10.0.0.5"));

    // show json has secret ref only
    let assert = sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "show", "prod", "--json"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(out.contains("ssh/prod"));
    assert!(!out.contains("p3-ssh-password-secret"));
    assert!(out.contains("\"jumps\""));

    // disk file
    let profiles = std::fs::read_dir(home.join("vault/profiles")).unwrap();
    let mut found = false;
    for e in profiles {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) == Some("json") {
            let raw = std::fs::read_to_string(&p).unwrap();
            assert!(!raw.contains("p3-ssh-password-secret"));
            assert!(raw.contains("jumps"));
            found = true;
        }
    }
    assert!(found, "expected profile json on disk");

    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "rm", "prod"])
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["profile", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("(no profiles)").or(predicate::str::contains("prod").not()));

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn agent_can_list_profile_but_not_set_or_get_secret() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    sm_cmd()
        .env("SM_HOME", home)
        .args([
            "profile",
            "set",
            "prod",
            "--host",
            "10.0.0.5",
            "--user",
            "deploy",
            "--auth-type",
            "password",
            "--secret",
            "ssh/prod",
        ])
        .assert()
        .success();

    let sock = home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    let list = rpc_call(
        &sock,
        "agent",
        agent_token,
        "profile.list",
        serde_json::json!({ "action": "ssh" }),
    );
    assert!(list.get("error").is_none(), "{list}");
    assert_eq!(list["result"]["profiles"][0]["name"], "prod");
    assert!(!list.to_string().contains("p3-ssh-password-secret"));

    let getp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "profile.get",
        serde_json::json!({ "name": "prod" }),
    );
    assert!(getp.get("error").is_none(), "{getp}");
    assert!(!getp.to_string().contains("p3-ssh-password-secret"));

    let set = rpc_call(
        &sock,
        "agent",
        agent_token,
        "profile.set",
        serde_json::json!({
            "name": "evil",
            "host": "1.2.3.4",
            "user": "x",
            "auth": { "type": "password", "secret": "ssh/prod" }
        }),
    );
    assert_eq!(set["error"]["data"]["sm_code"], "permission_denied");

    let get_secret = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "ssh/prod" }),
    );
    assert_eq!(get_secret["error"]["data"]["sm_code"], "permission_denied");

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn use_ssh_accepts_jumps_schema_and_rejects_empty_command() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let profile_json = home.join("profile-with-jump.json");
    std::fs::write(
        &profile_json,
        r#"{
  "name": "with-jump",
  "host": "target.example",
  "port": 22,
  "user": "root",
  "auth": { "type": "private_key", "secret": "ssh/key" },
  "jumps": [
    {
      "host": "jumper.example",
      "port": 22,
      "user": "jump",
      "auth": { "type": "password", "secret": "ssh/prod" }
    }
  ]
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
        .success();

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();

    // P4: jumps are executed (will fail to connect to fake hosts) — must not hard-reject.
    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "profile": "with-jump",
            "command": ["uname", "-a"],
            "timeout_ms": 3000
        }),
    );
    let body = resp.to_string();
    assert!(
        !body.contains("jump not implemented"),
        "jumps must be implemented: {resp}"
    );
    assert!(!body.contains("p3-ssh-password-secret"), "{resp}");
    assert!(!body.contains("FAKE_P3_KEY"), "{resp}");

    let empty = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "host": "10.0.0.5",
            "user": "deploy",
            "auth": { "type": "password", "secret": "ssh/prod" },
            "command": []
        }),
    );
    assert_eq!(empty["error"]["data"]["sm_code"], "invalid_params");

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn use_ssh_adhoc_invokes_ssh_without_password_in_audit() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let secret = "p3-ssh-password-secret";
    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();

    // Point at localhost with short timeout — connection may fail but path must not leak secret.
    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "host": "127.0.0.1",
            "port": 1,
            "user": "nobody",
            "auth": { "type": "password", "secret": "ssh/prod" },
            "command": ["true"],
            "timeout_ms": 3000
        }),
    );
    // Either error (exec_failed) or result with non-zero exit — both OK.
    let body = resp.to_string();
    assert!(!body.contains(secret), "secret leaked in RPC: {body}");

    // tmp cleaned
    let tmp = home.join("runtime/tmp");
    if tmp.is_dir() {
        let leftovers: Vec<_> = std::fs::read_dir(&tmp)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with("pw-") || n.starts_with("id-") || n.starts_with("askpass-")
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
    if !audit.is_empty() {
        assert!(!audit.contains(secret), "audit plaintext: {audit}");
        assert!(audit.contains("use.ssh") || audit.contains("ssh/prod"), "{audit}");
    }

    // agent can call use.ssh too (may fail connect) without get
    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();
    let agent_resp = rpc_call(
        &sock,
        "agent",
        agent_token,
        "use.ssh",
        serde_json::json!({
            "host": "127.0.0.1",
            "port": 1,
            "user": "nobody",
            "auth": { "type": "password", "secret": "ssh/prod" },
            "command": ["true"],
            "timeout_ms": 2000
        }),
    );
    assert!(!agent_resp.to_string().contains(secret));

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn use_ssh_private_key_path_no_pem_in_response() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let human_token = human_token.trim();

    let resp = rpc_call(
        &sock,
        "human",
        human_token,
        "use.ssh",
        serde_json::json!({
            "host": "127.0.0.1",
            "port": 1,
            "user": "nobody",
            "auth": { "type": "private_key", "secret": "ssh/key" },
            "command": ["true"],
            "timeout_ms": 3000
        }),
    );
    let s = resp.to_string();
    assert!(!s.contains("FAKE_P3_KEY"), "{s}");
    assert!(!s.contains("BEGIN OPENSSH"), "{s}");

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}

#[test]
fn cli_ssh_accepts_serialized_null_script() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    setup_unlocked(home);

    let sock = home.join("runtime/smd.sock");
    let human_token = std::fs::read_to_string(home.join("runtime/human.token")).unwrap();
    let response = rpc_call(
        &sock,
        "human",
        human_token.trim(),
        "use.ssh",
        serde_json::json!({
            "host": "127.0.0.1",
            "port": 1,
            "user": "nobody",
            "auth": { "type": "password", "secret": "ssh/prod" },
            "command": ["true"],
            "script": null,
            "timeout_ms": 1000
        }),
    );
    assert_ne!(response["error"]["data"]["sm_code"], "invalid_params");

    sm_cmd()
        .env("SM_HOME", home)
        .args([
            "ssh",
            "--host",
            "127.0.0.1",
            "--port",
            "1",
            "--user",
            "nobody",
            "--auth-type",
            "password",
            "--secret",
            "ssh/prod",
            "--timeout-ms",
            "1000",
            "--json",
            "--",
            "true",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("exit_code"))
        .stderr(predicate::str::contains("ssh requires a remote command").not());

    let _ = sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .ok();
}
