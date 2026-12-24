//! CLI integration tests for P0 adapted to Stage 3 sharding, keystore isolation, and TTY get.

#![cfg(unix)]

mod common;

use common::{
    extract_recovery_key, run_sm_in_pty, sm_cmd, wait_daemon_locked, wait_socket, DaemonGuard,
    TestHubAndVault,
};
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

#[test]
fn full_flow_tty_get_offline_unlock_and_no_disk_session() {
    let env = TestHubAndVault::new("p0-node", "test-pass-xyz");
    assert!(!env.recovery_key.is_empty());
    assert!(!env.home.join("runtime/session").exists());

    // set via daemon + stdin
    sm_cmd(&env.home, &env.keystore_dir)
        .args(["set", "ssh/prod", "--kind", "password"])
        .write_stdin("super-secret-password\n")
        .assert()
        .success();

    sm_cmd(&env.home, &env.keystore_dir)
        .args(["set", "api/tok", "--kind", "token"])
        .write_stdin("tok_12345")
        .assert()
        .success();

    // list
    sm_cmd(&env.home, &env.keystore_dir)
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("ssh/prod"))
        .stdout(predicate::str::contains("api/tok"));

    // non-TTY get must fail
    sm_cmd(&env.home, &env.keystore_dir)
        .args(["get", "ssh/prod"])
        .assert()
        .failure();

    // real PTY get succeeds
    let get_out = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["get", "ssh/prod"],
        &[&env.root_password],
    );
    assert!(get_out.status.success(), "stderr={}", get_out.stderr);
    assert_eq!(get_out.clean_output().trim(), "super-secret-password");

    // status unlocked (in-memory only, no disk session)
    sm_cmd(&env.home, &env.keystore_dir)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("unlocked:    true"));
    assert!(!env.home.join("runtime/session").exists());

    // lock clears in-memory master key
    sm_cmd(&env.home, &env.keystore_dir)
        .arg("lock")
        .assert()
        .success();
    wait_daemon_locked(
        &env.home,
        &env.keystore_dir,
        std::time::Duration::from_secs(5),
    );

    // wrong password offline-unlock fails
    let bad = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["offline-unlock", "--ttl", "1m"],
        &["wrong-password"],
    );
    assert!(!bad.status.success());

    // correct password offline-unlock succeeds
    let ok = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["offline-unlock", "--ttl", "1m"],
        &[&env.root_password],
    );
    assert!(ok.status.success(), "stderr={}", ok.stderr);

    // get still works via TTY and removes entry cleanly
    sm_cmd(&env.home, &env.keystore_dir)
        .args(["rm", "ssh/prod", "--yes"])
        .assert()
        .success();
    let missing = run_sm_in_pty(
        &env.home,
        &env.keystore_dir,
        &["get", "ssh/prod"],
        &[&env.root_password],
    );
    assert!(!missing.status.success());
    assert!(missing.stderr.contains("not found"));

    // no plaintext on disk
    let entries = env.home.join("vault/entries");
    for ent in fs::read_dir(&entries).unwrap() {
        let data = fs::read(ent.unwrap().path()).unwrap();
        let s = String::from_utf8_lossy(&data);
        assert!(!s.contains("super-secret-password"));
        assert!(!s.contains("tok_12345"));
    }
    let manifest = fs::read_to_string(env.home.join("vault/manifest.json")).unwrap();
    assert!(!manifest.contains("super-secret-password"));
    assert!(manifest.contains("api/tok"));
}

#[test]
fn double_init_fails() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("sm_home");
    let ks = dir.path().join("keystore");
    let out = sm_cmd(&home, &ks)
        .args(["init", "--password-stdin"])
        .write_stdin("pw\n")
        .assert()
        .success();
    let _rk = extract_recovery_key(&String::from_utf8_lossy(&out.get_output().stdout));

    sm_cmd(&home, &ks)
        .args(["init", "--password-stdin"])
        .write_stdin("pw\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("already"));
}

#[test]
fn secret_not_in_argv() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("sm_home");
    let ks = dir.path().join("keystore");
    sm_cmd(&home, &ks)
        .args(["init", "--password-stdin"])
        .write_stdin("pw\n")
        .assert()
        .success();
    let _daemon = DaemonGuard::new(&home, &ks);
    sm_cmd(&home, &ks)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(
        &home.join("runtime/smd.sock"),
        std::time::Duration::from_secs(8),
    );

    sm_cmd(&home, &ks)
        .args(["set", "x", "--kind", "password", "SHOULD_NOT_BE_ACCEPTED"])
        .assert()
        .failure();
}
