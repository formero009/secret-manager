//! Comprehensive security integration tests for Stage 3:
//! 1. Anti-copy / keystore binding (copying full `$SM_HOME` without `K_keychain` fails 100%).
//! 2. Immediate machine revocation (removes tunnel, zeroizes online master key, blocks re-fetch).
//! 3. Strict TTY root-password single-shot `sm get`, no disk `runtime/session`, Hub brute-force
//!    lockout after 5 failures, and unconditional daemon `secret.get` RPC denial.
//! 4. Anti-script exfiltration (`sm run` blocklist) & HMAC-signed `policy.json` tamper resistance.
//! 5. Three-layer disaster recovery:
//!    - Layer 1/2: Hub down -> locked -> PTY `sm offline-unlock --ttl 3s` -> auto re-lock;
//!    - Hub rebuild: wipe Hub data -> fresh `sm hub init` + `sm hub run` -> PTY `sm hub rebuild`;
//!    - Layer 3: wipe all machines + Hub -> `sm disaster-recover` with root password + RecoveryKey.

#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use common::{
    compile_env_echo_helper, run_sm_in_pty, sm_cmd, wait_daemon_locked, wait_daemon_unlocked,
    wait_socket, DaemonGuard, TestHub, TestHubAndVault,
};
use tempfile::tempdir;

fn copy_dir_recursive(src: &Path, dst: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dst).unwrap();
    let src_mode = std::fs::metadata(src).unwrap().permissions().mode() & 0o777;
    std::fs::set_permissions(dst, std::fs::Permissions::from_mode(src_mode)).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let meta = std::fs::symlink_metadata(entry.path()).unwrap();
        if meta.file_type().is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if meta.file_type().is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else if meta.file_type().is_file() {
            std::fs::copy(entry.path(), &target).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

fn rpc_call(
    sock: &Path,
    principal: &str,
    token: &str,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let mut stream = UnixStream::connect(sock).expect("connect daemon socket");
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
    serde_json::from_str(line.trim()).expect("parse rpc response")
}

#[test]
fn copied_sm_home_without_keystore_fails_all_operations() {
    let env = TestHubAndVault::new("origin-mac", "StrongRootPass#1");
    env.set_secret("db/prod", "password", "super-secret-value-copy");

    // Copy entire $SM_HOME into a fresh directory paired with an empty keystore dir.
    let thief_tmp = tempdir().unwrap();
    let thief_home = thief_tmp.path().join("sm_home");
    let thief_ks = thief_tmp.path().join("empty_keystore");
    std::fs::create_dir_all(&thief_ks).unwrap();
    copy_dir_recursive(&env.home, &thief_home);
    // Remove stale runtime artifacts from the copy.
    let _ = std::fs::remove_file(thief_home.join("runtime/smd.sock"));
    let _ = std::fs::remove_file(thief_home.join("runtime/smd.lock"));
    let _ = std::fs::remove_file(thief_home.join("runtime/smd.pid"));

    let _thief_daemon = DaemonGuard::new(&thief_home, &thief_ks);
    sm_cmd(&thief_home, &thief_ks)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&thief_home.join("runtime/smd.sock"), Duration::from_secs(8));

    // Daemon must remain locked without K_keychain.
    let status = sm_cmd(&thief_home, &thief_ks)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["unlocked"], false);

    // Even with the CORRECT root password over a real PTY, `sm get` and `sm offline-unlock` fail!
    let get_out = run_sm_in_pty(
        &thief_home,
        &thief_ks,
        &["get", "db/prod"],
        &[&env.root_password],
    );
    assert!(!get_out.status.success());
    assert!(!get_out.stdout.contains("super-secret-value-copy"));

    let off_out = run_sm_in_pty(
        &thief_home,
        &thief_ks,
        &["offline-unlock", "--ttl", "1m"],
        &[&env.root_password],
    );
    assert!(!off_out.status.success());
}

#[test]
fn revoked_machine_loses_online_key_and_cannot_refetch() {
    let env = TestHubAndVault::new("node-a", "RootPassRevoke#2");
    env.set_secret("api/shared", "token", "tok-revoke-secret");

    // Onboard node-b via single-file join package + real PTY credentials.
    let mig_key = env._tmp.path().join("join.key");
    let join_pkg = env._tmp.path().join("join.smpkg");
    sm_cmd(&env.home, &env.keystore_dir)
        .args(["migrate", "keygen", mig_key.to_str().unwrap()])
        .assert()
        .success();
    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "machine",
            "export",
            join_pkg.to_str().unwrap(),
            "--key-file",
            mig_key.to_str().unwrap(),
        ])
        .assert()
        .success();

    let home_b = env._tmp.path().join("home-b");
    let ks_b = env._tmp.path().join("ks-b");
    let join_out = run_sm_in_pty(
        &home_b,
        &ks_b,
        &[
            "machine",
            "join",
            "node-b",
            join_pkg.to_str().unwrap(),
            "--key-file",
            mig_key.to_str().unwrap(),
            "--hub",
        ],
        &[&env.root_password, &env.recovery_key],
    );
    assert!(
        join_out.status.success(),
        "join failed: stdout={} stderr={}",
        join_out.stdout,
        join_out.stderr
    );

    let _daemon_b = DaemonGuard::new(&home_b, &ks_b);
    sm_cmd(&home_b, &ks_b)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(&home_b, &ks_b, Duration::from_secs(8));

    // Confirm node-b is online on the Hub.
    let start = std::time::Instant::now();
    loop {
        let out = sm_cmd(&env.home, &env.keystore_dir)
            .args(["hub", "online", "--json"])
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if v["peers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|p| p["machine_name"] == "node-b"))
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "node-b never came online: {v}"
        );
        std::thread::sleep(Duration::from_millis(80));
    }

    // Sync node-b -> Hub -> node-a so node-a's roster knows about node-b before revoking it.
    sm_cmd(&home_b, &ks_b).arg("sync").assert().success();
    sm_cmd(&env.home, &env.keystore_dir)
        .arg("sync")
        .assert()
        .success();

    // Revoke node-b from node-a.
    sm_cmd(&env.home, &env.keystore_dir)
        .args(["machine", "rm", "node-b", "--yes"])
        .assert()
        .success();

    // node-b must immediately receive revocation, zeroize its in-memory master key, and lock!
    wait_daemon_locked(&home_b, &ks_b, Duration::from_secs(6));

    // Even attempting `sm unlock` on revoked node-b must fail.
    sm_cmd(&home_b, &ks_b).arg("unlock").assert().failure();
    // Restarting node-b daemon also stays locked because Hub blocks revoked machine_id.
    sm_cmd(&home_b, &ks_b)
        .args(["daemon", "stop"])
        .assert()
        .success();
    sm_cmd(&home_b, &ks_b)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(8));
    std::thread::sleep(Duration::from_millis(300));
    let st = sm_cmd(&home_b, &ks_b)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(v["unlocked"], false);
}

#[test]
fn tty_get_no_disk_session_rpc_secret_get_disabled_and_hub_rate_limit() {
    let env = TestHubAndVault::new("mac-tty", "CorrectRoot#3");
    let secret = "plaintext-only-via-tty-9876";
    env.set_secret("api/key", "token", secret);

    // Zero plaintext runtime/session on disk!
    assert!(!env.home.join("runtime/session").exists());

    // Non-TTY piped `sm get` MUST fail even with SM_PASSWORD set.
    let non_tty = sm_cmd(&env.home, &env.keystore_dir)
        .env("SM_PASSWORD", &env.root_password)
        .args(["get", "api/key"])
        .write_stdin(format!("{}\n", env.root_password))
        .output()
        .unwrap();
    assert!(!non_tty.status.success());
    assert!(!String::from_utf8_lossy(&non_tty.stdout).contains(secret));

    // Daemon RPC `secret.get` is unconditionally rejected for BOTH human and agent.
    let sock = env.home.join("runtime/smd.sock");
    let human_tok = std::fs::read_to_string(env.home.join("runtime/human.token"))
        .unwrap()
        .trim()
        .to_string();
    let agent_tok = std::fs::read_to_string(env.home.join("runtime/agent.token"))
        .unwrap()
        .trim()
        .to_string();
    for (p, t) in [("human", human_tok.as_str()), ("agent", agent_tok.as_str())] {
        let resp = rpc_call(
            &sock,
            p,
            t,
            "secret.get",
            serde_json::json!({ "name": "api/key" }),
        );
        assert_eq!(
            resp["error"]["data"]["sm_code"], "permission_denied",
            "{resp}"
        );
        assert!(!resp.to_string().contains(secret));
    }

    // Valid TTY root password retrieves plaintext once, leaving zero runtime/session.
    let ok_get = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["get", "api/key"],
        &[&env.root_password],
    );
    assert!(ok_get.status.success(), "stderr={}", ok_get.stderr);
    assert_eq!(ok_get.clean_output().trim(), secret);
    assert!(!env.home.join("runtime/session").exists());

    // 5 consecutive wrong root passwords trigger Hub rate-limit lockout.
    for _ in 0..5 {
        let bad = run_sm_in_pty(
            &env.home,
            &env.keystore_dir,
            &["get", "api/key"],
            &["wrong-password"],
        );
        assert!(!bad.status.success());
        assert!(!bad.stdout.contains(secret));
    }
    // 6th attempt even with CORRECT root password is rejected while locked out!
    let locked_out = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["get", "api/key"],
        &[&env.root_password],
    );
    assert!(!locked_out.status.success());
    assert!(
        locked_out.stderr.contains("locked"),
        "expected rate-limit lock message, got: {}",
        locked_out.stderr
    );
    assert!(!locked_out.stdout.contains(secret));
}

#[test]
fn run_blocks_interpreters_detects_policy_tamper_and_allows_signed_allowlist() {
    let env = TestHubAndVault::new("mac-policy", "PolicyRoot#4");
    let secret = "top-secret-run-value-555";
    env.set_secret("api/token", "token", secret);

    let helper = compile_env_echo_helper(env._tmp.path(), "safe_echo_tool");

    // 1. Default least-privilege policy denies even safe binary before authorization.
    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "api/token=API_TOK",
            "--",
            helper.to_str().unwrap(),
            "API_TOK",
        ])
        .assert()
        .failure();

    // 2. Authorize via real PTY `sm policy allow-run` (re-signs policy.sig).
    let allow_out = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["policy", "allow-run", "safe_echo_tool"],
        &[&env.root_password],
    );
    assert!(
        allow_out.status.success(),
        "policy allow-run failed: {}",
        allow_out.stderr
    );

    let run_ok = sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "api/token=API_TOK",
            "--json",
            "--",
            helper.to_str().unwrap(),
            "API_TOK",
        ])
        .output()
        .unwrap();
    assert!(run_ok.status.success());
    let run_json: serde_json::Value = serde_json::from_slice(&run_ok.stdout).unwrap();
    assert_eq!(run_json["redacted"], true);
    assert!(!run_json.to_string().contains(secret));

    // 3. Even if someone authorizes `sh` / `bash` / `python3` / `env` / `printenv` / `base64`,
    //    unbypassable blocklist rejects every single one when injecting secrets.
    for bad in ["sh", "bash", "python3", "env", "printenv", "base64"] {
        let out = run_sm_in_pty(
            &env.home,
            &env.keystore_dir,
            &["policy", "allow-run", bad],
            &[&env.root_password],
        );
        assert!(out.status.success());
        let denied = sm_cmd(&env.home, &env.keystore_dir)
            .args(["run", "-w", "api/token=API_TOK", "--", bad])
            .output()
            .unwrap();
        assert!(!denied.status.success(), "expected {bad} to be denied");
        assert!(
            String::from_utf8_lossy(&denied.stderr).contains("forbidden"),
            "expected forbidden message for {bad}, got: {}",
            String::from_utf8_lossy(&denied.stderr)
        );
    }

    // 4. Tampering policy.json directly on disk fails HMAC signature check in daemon.
    let policy_path = env.home.join("vault/policy.json");
    let raw = std::fs::read_to_string(&policy_path).unwrap();
    let tampered = raw.replace("\"human_allow_all\": false", "\"human_allow_all\": true");
    std::fs::write(&policy_path, tampered).unwrap();
    let tampered_run = sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "api/token=API_TOK",
            "--",
            helper.to_str().unwrap(),
            "API_TOK",
        ])
        .output()
        .unwrap();
    assert!(!tampered_run.status.success());
    assert!(
        String::from_utf8_lossy(&tampered_run.stderr).contains("signature"),
        "expected policy signature failure, got: {}",
        String::from_utf8_lossy(&tampered_run.stderr)
    );
}

#[test]
fn three_layer_disaster_recovery_offline_hub_rebuild_and_full_vault_restore() {
    let mut env = TestHubAndVault::new("primary-mac", "DisasterRoot#5");
    let secret = "survives-every-disaster-777";
    env.set_secret("prod/master-token", "token", secret);

    let helper = compile_env_echo_helper(env._tmp.path(), "dr_echo_tool");
    let allow_out = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["policy", "allow-run", "dr_echo_tool"],
        &[&env.root_password],
    );
    assert!(allow_out.status.success());

    // Save a raw vault/ backup directory before wiping everything later.
    let backup_dir = env._tmp.path().join("vault-backup");
    copy_dir_recursive(&env.home.join("vault"), &backup_dir);

    // --- Layer 1/2: Hub down -> restart daemon -> locked -> offline-unlock 3s -> auto re-lock ---
    env.stop_hub();
    env.restart_daemon();
    wait_daemon_locked(&env.home, &env.keystore_dir, Duration::from_secs(6));

    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "prod/master-token=TOK",
            "--",
            helper.to_str().unwrap(),
            "TOK",
        ])
        .assert()
        .failure();

    let off = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["offline-unlock", "--ttl", "3s"],
        &[&env.root_password],
    );
    assert!(
        off.status.success(),
        "offline-unlock failed: {}",
        off.stderr
    );

    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "prod/master-token=TOK",
            "--",
            helper.to_str().unwrap(),
            "TOK",
        ])
        .assert()
        .success();

    // Wait past 3s TTL -> daemon must auto-lock and zeroize memory key!
    wait_daemon_locked(&env.home, &env.keystore_dir, Duration::from_secs(6));
    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "prod/master-token=TOK",
            "--",
            helper.to_str().unwrap(),
            "TOK",
        ])
        .assert()
        .failure();

    // --- Layer 2b: Rebuild brand-new Hub -> PTY `sm hub rebuild` -> online restored ---
    let new_hub = TestHub::start(env._tmp.path(), "hub-rebuilt", &env.root_password);
    let rebuild = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &[
            "hub",
            "rebuild",
            "--hub",
            &new_hub.url,
            "--hub-token-file",
            new_hub.token_file.to_str().unwrap(),
        ],
        &[&env.root_password],
    );
    assert!(
        rebuild.status.success(),
        "hub rebuild failed: stdout={} stderr={}",
        rebuild.stdout,
        rebuild.stderr
    );
    env.restart_daemon();
    wait_daemon_unlocked(&env.home, &env.keystore_dir, Duration::from_secs(8));
    sm_cmd(&env.home, &env.keystore_dir)
        .args([
            "run",
            "-w",
            "prod/master-token=TOK",
            "--",
            helper.to_str().unwrap(),
            "TOK",
        ])
        .assert()
        .success();

    // --- Layer 3: Full apocalypse (new machine, new keystore, only vault/ backup) ---
    let fresh_tmp = tempdir().unwrap();
    let fresh_home = fresh_tmp.path().join("sm_home");
    let fresh_ks = fresh_tmp.path().join("keystore");
    let fresh_hub = TestHub::start(fresh_tmp.path(), "fresh-hub", &env.root_password);

    let dr = run_sm_in_pty(
        &fresh_home,
        &fresh_ks,
        &[
            "disaster-recover",
            "--backup",
            backup_dir.to_str().unwrap(),
            "--name",
            "phoenix-mac",
            "--hub",
            &fresh_hub.url,
            "--hub-token-file",
            fresh_hub.token_file.to_str().unwrap(),
        ],
        &[&env.root_password, &env.recovery_key],
    );
    assert!(
        dr.status.success(),
        "disaster-recover failed: stdout={} stderr={}",
        dr.stdout,
        dr.stderr
    );
    let _fresh_daemon = DaemonGuard::new(&fresh_home, &fresh_ks);
    sm_cmd(&fresh_home, &fresh_ks)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&fresh_home.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(&fresh_home, &fresh_ks, Duration::from_secs(8));

    let recovered_get = run_sm_in_pty(
        &fresh_home,
        &fresh_ks,
        &["get", "prod/master-token"],
        &[&env.root_password],
    );
    assert!(recovered_get.status.success());
    assert_eq!(recovered_get.clean_output().trim(), secret);
}
