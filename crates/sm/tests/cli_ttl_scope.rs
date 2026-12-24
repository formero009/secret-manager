//! End-to-end integration tests for Stage 2:
//! - Secret & profile TTL expiration (`--ttl`, `--persist`) and real-time interception
//!   across `get`, `describe`, `run`, `http`, `profile show`, and `ls`
//! - Sync scope isolation (`--local`, `--sync`) between two managed machines synced
//!   through a real temporary `sm hub run` subprocess
//! - `SCOPE` and `TTL` columns in `sm ls` and `sm profile ls` tables

#![cfg(unix)]

mod common;

use std::io::{Read, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    extract_recovery_key, run_sm_in_pty, sm_bin, sm_cmd, wait_daemon_unlocked, wait_socket,
    DaemonGuard, TestHub, TestHubAndVault,
};
use tempfile::tempdir;

fn wait_hub_online(home: &Path, ks: &Path, expected_names: &[&str], timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let out = sm_cmd(home, ks)
            .args(["hub", "online", "--json"])
            .output()
            .expect("sm hub online");
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                let peers = v["peers"].as_array().cloned().unwrap_or_default();
                if v["tunnel_connected"] == true
                    && expected_names
                        .iter()
                        .all(|name| peers.iter().any(|p| p["machine_name"] == *name))
                {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for hub peers {expected_names:?}");
}

fn spawn_local_echo_http() -> (u16, std::thread::JoinHandle<()>) {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (port, handle)
}

#[test]
fn cli_ttl_expiry_blocks_get_describe_run_http_and_profile_show() {
    let env = TestHubAndVault::new("ttl-node", "ttl-test-pw");
    let home = &env.home;
    let ks = &env.keystore_dir;

    // Disable background auto-sync so `sweep_expired_locked` does not remove expired
    // entries before this test asserts the real-time `expired` error responses.
    sm_cmd(home, ks)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();

    // Authorize `echo` (non-forbidden binary) via signed policy so `sm run` reaches TTL check.
    let allow_out = run_sm_in_pty(
        home,
        ks,
        &["policy", "allow-run", "echo"],
        &[&env.root_password],
    );
    assert!(
        allow_out.status.success(),
        "policy allow-run echo failed: stdout={} stderr={}",
        allow_out.stdout,
        allow_out.stderr
    );

    // Mutually exclusive flags are rejected by CLI parser.
    sm_cmd(home, ks)
        .args(["set", "bad/ttl", "-k", "token", "--ttl", "10s", "--persist"])
        .assert()
        .failure();
    sm_cmd(home, ks)
        .args(["set", "bad/scope", "-k", "token", "--local", "--sync"])
        .assert()
        .failure();

    // Create a local permanent secret, a synced 1h secret, and a synced 1h profile to verify table output.
    sm_cmd(home, ks)
        .args(["set", "perm/key", "-k", "token", "--local"])
        .write_stdin("perm-val\n")
        .assert()
        .success();

    sm_cmd(home, ks)
        .args(["set", "live/ttl", "-k", "token", "--ttl", "1h"])
        .write_stdin("live-val\n")
        .assert()
        .success();

    sm_cmd(home, ks)
        .args([
            "profile",
            "set",
            "live-cfg",
            "-a",
            "config",
            "--data",
            r#"{"k":"v"}"#,
            "--ttl",
            "1h",
        ])
        .assert()
        .success();

    // Table shows SCOPE and TTL columns while items are still live.
    let ls_out = sm_cmd(home, ks).arg("ls").output().unwrap();
    assert!(ls_out.status.success());
    let ls_text = String::from_utf8(ls_out.stdout).unwrap();
    assert!(ls_text.contains("SCOPE"), "ls missing SCOPE: {ls_text}");
    assert!(ls_text.contains("TTL"), "ls missing TTL: {ls_text}");
    assert!(ls_text.contains("local"), "ls missing local: {ls_text}");
    assert!(ls_text.contains("sync"), "ls missing sync: {ls_text}");
    assert!(
        ls_text.contains("live/ttl"),
        "ls missing live/ttl: {ls_text}"
    );
    assert!(
        ls_text.contains("token        local"),
        "ls columns not aligned: {ls_text}"
    );

    let pls_out = sm_cmd(home, ks).args(["profile", "ls"]).output().unwrap();
    assert!(pls_out.status.success());
    let pls_text = String::from_utf8(pls_out.stdout).unwrap();
    assert!(
        pls_text.contains("SCOPE"),
        "profile ls missing SCOPE: {pls_text}"
    );
    assert!(
        pls_text.contains("TTL"),
        "profile ls missing TTL: {pls_text}"
    );
    assert!(
        pls_text.contains("live-cfg"),
        "profile ls missing live-cfg: {pls_text}"
    );

    // Create short-lived 1s TTL secret and profile to verify expiry interception.
    sm_cmd(home, ks)
        .args(["set", "temp/key", "-k", "token", "--ttl", "1s"])
        .write_stdin("temp-val\n")
        .assert()
        .success();

    sm_cmd(home, ks)
        .args([
            "profile",
            "set",
            "temp-cfg",
            "-a",
            "config",
            "--data",
            r#"{"k":"v"}"#,
            "--ttl",
            "1s",
        ])
        .assert()
        .success();

    // Wait for 1s TTL to elapse.
    std::thread::sleep(Duration::from_millis(1200));

    // `sm get` (via real PTY), `sm describe`, `sm run`, `sm http`, and `sm profile show` must fail as expired.
    let get_out = run_sm_in_pty(home, ks, &["get", "temp/key"], &[&env.root_password]);
    assert!(!get_out.status.success());
    assert!(
        get_out.stderr.contains("expired"),
        "expected expired stderr on get, got: {}",
        get_out.stderr
    );

    let desc_out = sm_cmd(home, ks)
        .args(["describe", "temp/key"])
        .output()
        .unwrap();
    assert!(!desc_out.status.success());
    assert!(
        String::from_utf8_lossy(&desc_out.stderr).contains("expired"),
        "expected expired stderr on describe, got: {}",
        String::from_utf8_lossy(&desc_out.stderr)
    );

    let run_out = sm_cmd(home, ks)
        .args(["run", "--with", "temp/key=MY_KEY", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert!(!run_out.status.success());
    assert!(
        String::from_utf8_lossy(&run_out.stderr).contains("expired"),
        "expected expired stderr on run, got: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let (port, _srv) = spawn_local_echo_http();
    let http_out = sm_cmd(home, ks)
        .args([
            "http",
            &format!("http://127.0.0.1:{port}/test"),
            "-H",
            "Authorization: Bearer {{secret:temp/key}}",
        ])
        .output()
        .unwrap();
    assert!(!http_out.status.success());
    assert!(
        String::from_utf8_lossy(&http_out.stderr).contains("expired"),
        "expected expired stderr on http, got: {}",
        String::from_utf8_lossy(&http_out.stderr)
    );

    let pshow_out = sm_cmd(home, ks)
        .args(["profile", "show", "temp-cfg"])
        .output()
        .unwrap();
    assert!(!pshow_out.status.success());
    assert!(
        String::from_utf8_lossy(&pshow_out.stderr).contains("expired"),
        "expected expired stderr on profile show, got: {}",
        String::from_utf8_lossy(&pshow_out.stderr)
    );

    // `sm ls` and `sm profile ls` filter expired items out.
    let ls_after = String::from_utf8(sm_cmd(home, ks).arg("ls").output().unwrap().stdout).unwrap();
    assert!(!ls_after.contains("temp/key"));
    assert!(ls_after.contains("perm/key"));

    let pls_after = String::from_utf8(
        sm_cmd(home, ks)
            .args(["profile", "ls"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(!pls_after.contains("temp-cfg"));

    // Setting --ttl 1h then --persist clears expiration to permanent.
    sm_cmd(home, ks)
        .args(["set", "renew/key", "-k", "token", "--ttl", "1h"])
        .write_stdin("v1\n")
        .assert()
        .success();
    let desc1: serde_json::Value = serde_json::from_slice(
        &sm_cmd(home, ks)
            .args(["describe", "renew/key", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(desc1["expires_at"].is_string());

    sm_cmd(home, ks)
        .args(["set", "renew/key", "-k", "token", "--persist"])
        .write_stdin("v2\n")
        .assert()
        .success();
    let desc2: serde_json::Value = serde_json::from_slice(
        &sm_cmd(home, ks)
            .args(["describe", "renew/key", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(desc2.get("expires_at").is_none() || desc2["expires_at"].is_null());
}

#[test]
fn cli_two_machine_local_scope_isolation_via_hub() {
    let dir = tempdir().unwrap();
    let password = "scope-isolation-pass-2026";
    let hub = TestHub::start(dir.path(), "hub", password);

    let home_a = dir.path().join("node-a");
    let ks_a = dir.path().join("ks-a");
    let home_b = dir.path().join("node-b");
    let ks_b = dir.path().join("ks-b");
    let _daemon_a = DaemonGuard::new(&home_a, &ks_a);
    let _daemon_b = DaemonGuard::new(&home_b, &ks_b);

    // Initialize node A with Hub sharded root anchor.
    let mut init_child = Command::new(sm_bin())
        .env("SM_HOME", &home_a)
        .env("SM_DEVICE_KEYSTORE_DIR", &ks_a)
        .args([
            "init",
            "--name",
            "node-a",
            "--hub",
            &hub.url,
            "--hub-token-file",
            hub.token_file.to_str().unwrap(),
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sm init");
    init_child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{password}\n").as_bytes())
        .unwrap();
    let init_out = init_child.wait_with_output().unwrap();
    assert!(
        init_out.status.success(),
        "sm init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));

    sm_cmd(&home_a, &ks_a)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_a.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(&home_a, &ks_a, Duration::from_secs(8));
    sm_cmd(&home_a, &ks_a)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();

    // Export join package (seals hub_token inside encrypted bootstrap) and onboard node B via PTY.
    let key_file = dir.path().join("join.key");
    let join_pkg = dir.path().join("join.smpkg");
    sm_cmd(&home_a, &ks_a)
        .args(["migrate", "keygen", key_file.to_str().unwrap()])
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a)
        .args([
            "machine",
            "export",
            join_pkg.to_str().unwrap(),
            "-k",
            key_file.to_str().unwrap(),
        ])
        .assert()
        .success();
    let join_out = run_sm_in_pty(
        &home_b,
        &ks_b,
        &[
            "machine",
            "join",
            "node-b",
            join_pkg.to_str().unwrap(),
            "--hub",
            "-k",
            key_file.to_str().unwrap(),
        ],
        &[password, &recovery_key],
    );
    assert!(
        join_out.status.success(),
        "machine join failed: stdout={} stderr={}",
        join_out.stdout,
        join_out.stderr
    );
    sm_cmd(&home_b, &ks_b)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(&home_b, &ks_b, Duration::from_secs(8));
    sm_cmd(&home_b, &ks_b)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();

    wait_hub_online(
        &home_a,
        &ks_a,
        &["node-a", "node-b"],
        Duration::from_secs(10),
    );
    wait_hub_online(
        &home_b,
        &ks_b,
        &["node-a", "node-b"],
        Duration::from_secs(10),
    );

    // Node A creates a local-only secret & profile, plus a synced secret.
    sm_cmd(&home_a, &ks_a)
        .args(["set", "only/a", "-k", "token", "--local"])
        .write_stdin("a-local-value\n")
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a)
        .args([
            "profile",
            "set",
            "local-prof",
            "-a",
            "config",
            "--data",
            r#"{"side":"a-local"}"#,
            "--local",
        ])
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a)
        .args(["set", "shared/sync", "-k", "token", "--sync"])
        .write_stdin("shared-sync-value\n")
        .assert()
        .success();

    // Sync A -> Hub -> B.
    sm_cmd(&home_a, &ks_a).args(["sync"]).assert().success();
    sm_cmd(&home_b, &ks_b).args(["sync"]).assert().success();

    let got_shared = run_sm_in_pty(&home_b, &ks_b, &["get", "shared/sync"], &[password]);
    assert!(
        got_shared.status.success(),
        "get shared/sync failed: {}",
        got_shared.stderr
    );
    assert_eq!(got_shared.clean_output().trim(), "shared-sync-value");
    let denied_only_a = run_sm_in_pty(&home_b, &ks_b, &["get", "only/a"], &[password]);
    assert!(!denied_only_a.status.success());
    sm_cmd(&home_b, &ks_b)
        .args(["profile", "show", "local-prof"])
        .assert()
        .failure();

    // Node B creates synced items with the SAME names, syncs to Hub -> A.
    sm_cmd(&home_b, &ks_b)
        .args(["set", "only/a", "-k", "token", "--sync"])
        .write_stdin("b-sync-overwrite\n")
        .assert()
        .success();
    sm_cmd(&home_b, &ks_b)
        .args([
            "profile",
            "set",
            "local-prof",
            "-a",
            "config",
            "--data",
            r#"{"side":"b-sync"}"#,
            "--sync",
        ])
        .assert()
        .success();
    sm_cmd(&home_b, &ks_b).args(["sync"]).assert().success();
    sm_cmd(&home_a, &ks_a).args(["sync"]).assert().success();

    // Node A's local items must NOT be overwritten.
    let got_a = run_sm_in_pty(&home_a, &ks_a, &["get", "only/a"], &[password]);
    assert!(got_a.status.success());
    assert_eq!(got_a.clean_output().trim(), "a-local-value");
    let prof_a: serde_json::Value = serde_json::from_slice(
        &sm_cmd(&home_a, &ks_a)
            .args(["profile", "show", "local-prof", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(prof_a["data"]["side"], "a-local");

    // Node B deletes both same-name synced items (emitting tombstones) and syncs to Hub -> A.
    sm_cmd(&home_b, &ks_b)
        .args(["rm", "only/a", "-y"])
        .assert()
        .success();
    sm_cmd(&home_b, &ks_b)
        .args(["profile", "rm", "local-prof", "-y"])
        .assert()
        .success();
    sm_cmd(&home_b, &ks_b).args(["sync"]).assert().success();
    sm_cmd(&home_a, &ks_a).args(["sync"]).assert().success();

    // Node A's local items must survive B's tombstones untouched.
    let got_a_after = run_sm_in_pty(&home_a, &ks_a, &["get", "only/a"], &[password]);
    assert!(got_a_after.status.success());
    assert_eq!(got_a_after.clean_output().trim(), "a-local-value");
    let prof_a_after: serde_json::Value = serde_json::from_slice(
        &sm_cmd(&home_a, &ks_a)
            .args(["profile", "show", "local-prof", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(prof_a_after["data"]["side"], "a-local");
}
