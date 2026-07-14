//! CLI integration tests for P0. Always uses a temporary SM_HOME.

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::fs;
use std::process::Command;
use tempfile::tempdir;

fn sm() -> assert_cmd::Command {
    // P0 tests use local vault session without daemon for speed/isolation.
    let mut c = cargo_bin_cmd!("sm");
    c.env("SM_NO_DAEMON", "1");
    c
}

#[test]
fn full_flow_password_and_recovery() {
    let dir = tempdir().unwrap();
    let home = dir.path();

    // init
    let assert = sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "test-pass-xyz")
        .arg("init")
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(out.contains("RECOVERY KEY"));
    // extract recovery key line after header
    let recovery = out
        .lines()
        .map(str::trim)
        .find(|l| {
            !l.is_empty()
                && !l.contains("RECOVERY")
                && !l.contains("===")
                && !l.contains("Vault")
                && l.chars().all(|c| c.is_ascii_alphanumeric())
                && l.len() > 20
        })
        .expect("recovery key in output")
        .to_string();

    // set via stdin
    sm()
        .env("SM_HOME", home)
        .args(["set", "ssh/prod", "--kind", "password"])
        .write_stdin("super-secret-password\n")
        .assert()
        .success();

    sm()
        .env("SM_HOME", home)
        .args(["set", "api/tok", "--kind", "token"])
        .write_stdin("tok_12345")
        .assert()
        .success();

    // list
    sm()
        .env("SM_HOME", home)
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("ssh/prod"))
        .stdout(predicate::str::contains("api/tok"));

    // get
    sm()
        .env("SM_HOME", home)
        .args(["get", "ssh/prod"])
        .assert()
        .success()
        .stdout(predicate::eq("super-secret-password"));

    // status unlocked
    sm()
        .env("SM_HOME", home)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("unlocked:    true"));

    // lock
    sm()
        .env("SM_HOME", home)
        .arg("lock")
        .assert()
        .success();

    sm()
        .env("SM_HOME", home)
        .args(["get", "ssh/prod"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("locked"));

    // wrong password
    sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "wrong-password")
        .arg("unlock")
        .assert()
        .failure();

    // unlock with recovery
    sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", &recovery)
        .arg("unlock")
        .assert()
        .success();

    sm()
        .env("SM_HOME", home)
        .args(["get", "api/tok"])
        .assert()
        .success()
        .stdout(predicate::eq("tok_12345"));

    // lock + password unlock
    sm().env("SM_HOME", home).arg("lock").assert().success();
    sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "test-pass-xyz")
        .arg("unlock")
        .assert()
        .success();

    // rm
    sm()
        .env("SM_HOME", home)
        .args(["rm", "ssh/prod"])
        .assert()
        .success();
    sm()
        .env("SM_HOME", home)
        .args(["get", "ssh/prod"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not found"));

    // no plaintext on disk
    let entries = home.join("vault/entries");
    for ent in fs::read_dir(&entries).unwrap() {
        let data = fs::read(ent.unwrap().path()).unwrap();
        let s = String::from_utf8_lossy(&data);
        assert!(!s.contains("super-secret-password"));
        assert!(!s.contains("tok_12345"));
    }
    let manifest = fs::read_to_string(home.join("vault/manifest.json")).unwrap();
    assert!(!manifest.contains("super-secret-password"));
    assert!(manifest.contains("api/tok"));
}

#[test]
fn double_init_fails() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "pw")
        .arg("init")
        .assert()
        .success();
    sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "pw")
        .arg("init")
        .assert()
        .failure()
        .stderr(predicate::str::contains("already"));
}

#[test]
fn secret_not_in_argv() {
    // Ensure we don't accept value as positional argv after name (would show in process list).
    // clap should fail unknown args if someone tries `sm set name --kind password THESECRET`
    let dir = tempdir().unwrap();
    let home = dir.path();
    sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "pw")
        .arg("init")
        .assert()
        .success();
    // This invocation style must not silently take secret from argv:
    let output = Command::new(assert_cmd::cargo::cargo_bin!("sm"))
        .env("SM_HOME", home)
        .args(["set", "x", "--kind", "password", "SHOULD_NOT_BE_ACCEPTED"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}
