//! P6: migrate export/import, disaster-recover, passwd (v2 dual-factor), and audit.

#![cfg(unix)]

mod common;

use common::{
    extract_recovery_key, run_sm_in_pty, sm_cmd, wait_socket, DaemonGuard, TestHubAndVault,
};
use predicates::prelude::*;
use std::fs;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn export_import_and_disaster_recover_new_home() {
    let env = TestHubAndVault::new("p6-src", "p6-pass-xyz");
    env.set_secret("ssh/prod", "password", "super-secret-p6");
    env.set_secret("api/tok", "token", "tok_p6_value");

    let b_parent = tempdir().unwrap();
    let b = b_parent.path().join("home");
    let ks_b = b_parent.path().join("ks_b");
    let key = b_parent.path().join("migration.key");
    let pack = b_parent.path().join("backup.smpkg");

    sm_cmd(&env.home, &env.keystore_dir)
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .success()
        .stdout(predicate::str::contains("created"));
    let key_bytes = fs::read(&key).unwrap();
    assert!(key_bytes.starts_with(b"smk1_"));
    assert!(!String::from_utf8_lossy(&key_bytes).contains("super-secret-p6"));
    sm_cmd(&env.home, &env.keystore_dir)
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Export package v2 (excludes runtime/ and device_capsule.json).
    sm_cmd(&env.home, &env.keystore_dir)
        .args(["migrate", "export"])
        .arg(&pack)
        .args(["--key-file"])
        .arg(&key)
        .assert()
        .success()
        .stdout(predicate::str::contains("exported"));
    assert!(pack.is_file());
    assert_eq!(&fs::read(&pack).unwrap()[..8], b"SMMIGR2\0");

    // Recover onto a brand-new home + fresh keystore via real PTY disaster-recover.
    let dr = run_sm_in_pty(
        &b,
        &ks_b,
        &[
            "disaster-recover",
            "--backup",
            pack.to_str().unwrap(),
            "--name",
            "p6-dst",
            "--key-file",
            key.to_str().unwrap(),
        ],
        &[&env.root_password, &env.recovery_key],
    );
    assert!(
        dr.status.success(),
        "disaster-recover failed: stdout={} stderr={}",
        dr.stdout,
        dr.stderr
    );
    assert!(!b.join("runtime/session").exists());
    assert!(!b.join("runtime/smd.sock").exists());

    let got_ssh = run_sm_in_pty(&b, &ks_b, &["get", "ssh/prod"], &[&env.root_password]);
    assert!(got_ssh.status.success());
    assert_eq!(got_ssh.clean_output().trim(), "super-secret-p6");

    let got_tok = run_sm_in_pty(&b, &ks_b, &["get", "api/tok"], &[&env.root_password]);
    assert!(got_tok.status.success());
    assert_eq!(got_tok.clean_output().trim(), "tok_p6_value");
}

#[test]
fn failed_join_and_recovery_leave_target_ready_for_retry() {
    let source = TestHubAndVault::new("source", &format!("fixture-{}", rand::random::<u64>()));
    let dir = tempdir().unwrap();
    let key = dir.path().join("migration.key");
    let join = dir.path().join("join.smpkg");
    let backup = dir.path().join("backup.smpkg");
    let raw = source.home.join("vault");
    let source_cmd = || sm_cmd(&source.home, &source.keystore_dir);
    source_cmd()
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .success();
    for (command, file) in [("machine", &join), ("migrate", &backup)] {
        source_cmd()
            .args([command, "export"])
            .arg(file)
            .arg("-k")
            .arg(&key)
            .assert()
            .success();
    }

    let key = key.to_str().unwrap();
    let bad_input = format!("{}-incorrect", source.root_password);
    for (name, args) in [
        (
            "join",
            vec![
                "machine",
                "join",
                "laptop",
                join.to_str().unwrap(),
                "-k",
                key,
            ],
        ),
        (
            "package",
            vec![
                "disaster-recover",
                "--backup",
                backup.to_str().unwrap(),
                "--name",
                "replacement",
                "-k",
                key,
            ],
        ),
        (
            "raw",
            vec![
                "disaster-recover",
                "--backup",
                raw.to_str().unwrap(),
                "--name",
                "replacement",
            ],
        ),
    ] {
        let home = dir.path().join(name);
        let ks = dir.path().join(format!("{name}-ks"));
        let _stop = DaemonGuard::new(&home, &ks);
        let failed = run_sm_in_pty(&home, &ks, &args, &[&bad_input, &source.recovery_key]);
        assert!(!failed.status.success(), "{name}");
        assert!(!home.exists(), "partial vault after failed {name}");
        assert!(!ks.exists() || fs::read_dir(&ks).unwrap().next().is_none());
        let retry = run_sm_in_pty(
            &home,
            &ks,
            &args,
            &[&source.root_password, &source.recovery_key],
        );
        assert!(
            retry.status.success(),
            "retry {name} failed: {}",
            retry.stderr
        );
        assert!(home.join("device_capsule.json").is_file());
        assert!(home.join("vault/manifest.json").is_file());
        assert_eq!(fs::read_dir(&ks).unwrap().count(), 1);
    }
}

#[test]
fn import_rejects_bad_package_and_existing_vault() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let ks = dir.path().join("ks");
    let key = dir.path().join("migration.key");
    let bad = dir.path().join("bad.smpkg");
    fs::write(&bad, b"not-gzip").unwrap();

    sm_cmd(&home, &ks)
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .success();

    sm_cmd(&home, &ks)
        .args(["migrate", "import"])
        .arg(&bad)
        .args(["--key-file"])
        .arg(&key)
        .assert()
        .failure();

    sm_cmd(&home, &ks)
        .args(["init", "--password-stdin"])
        .write_stdin("pw\n")
        .assert()
        .success();

    let pack = dir.path().join("ok.smpkg");
    sm_cmd(&home, &ks)
        .args(["migrate", "export"])
        .arg(&pack)
        .args(["--key-file"])
        .arg(&key)
        .assert()
        .success();

    sm_cmd(&home, &ks)
        .args(["migrate", "import"])
        .arg(&pack)
        .args(["--key-file"])
        .arg(&key)
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("already initialized")
                .or(predicate::str::contains("already_initialized")),
        );
}

#[test]
fn noninteractive_migration_requires_private_key_file() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let ks = dir.path().join("ks");
    let pack = dir.path().join("backup.smpkg");

    sm_cmd(&home, &ks)
        .args(["init", "--password-stdin"])
        .write_stdin("noninteractive-pass\n")
        .assert()
        .success();

    sm_cmd(&home, &ks)
        .args(["migrate", "export"])
        .arg(&pack)
        .assert()
        .failure()
        .stderr(predicate::str::contains("migration_key_required"));
    assert!(!pack.exists());
}

#[test]
fn migration_key_file_rejects_broad_mode_and_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let ks = dir.path().join("ks");
    let key = dir.path().join("migration.key");
    let link = dir.path().join("migration-link.key");
    let broad_package = dir.path().join("broad.smpkg");
    let symlink_package = dir.path().join("symlink.smpkg");

    sm_cmd(&home, &ks)
        .args(["init", "--password-stdin"])
        .write_stdin("key-file-pass\n")
        .assert()
        .success();
    sm_cmd(&home, &ks)
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .success();

    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    sm_cmd(&home, &ks)
        .args(["migrate", "export"])
        .arg(&broad_package)
        .args(["--key-file"])
        .arg(&key)
        .assert()
        .failure()
        .stderr(predicate::str::contains("migration_key_file_insecure"));
    assert!(!broad_package.exists());

    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&key, &link).unwrap();
    sm_cmd(&home, &ks)
        .args(["migrate", "export"])
        .arg(&symlink_package)
        .args(["--key-file"])
        .arg(&link)
        .assert()
        .failure()
        .stderr(predicate::str::contains("migration_key_file_insecure"));
    assert!(!symlink_package.exists());
}

#[test]
fn passwd_v2_keeps_recovery_key_and_rotates_capsule() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let ks = dir.path().join("ks");

    let out = sm_cmd(&home, &ks)
        .args(["init", "--password-stdin"])
        .write_stdin("old-password\n")
        .assert()
        .success();
    let recovery = extract_recovery_key(&String::from_utf8_lossy(&out.get_output().stdout));

    let _daemon = DaemonGuard::new(&home, &ks);
    sm_cmd(&home, &ks)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));
    let off = run_sm_in_pty(
        &home,
        &ks,
        &["offline-unlock", "--ttl", "1m"],
        &["old-password"],
    );
    assert!(off.status.success());

    sm_cmd(&home, &ks)
        .args(["set", "n", "--kind", "password"])
        .write_stdin("v1\n")
        .assert()
        .success();

    let pw_out = run_sm_in_pty(
        &home,
        &ks,
        &["passwd"],
        &["old-password", &recovery, "new-password", "new-password"],
    );
    assert!(
        pw_out.status.success(),
        "passwd failed: stdout={} stderr={}",
        pw_out.stdout,
        pw_out.stderr
    );
    assert!(pw_out.stdout.contains("Recovery key is unchanged"));

    let old_get = run_sm_in_pty(&home, &ks, &["get", "n"], &["old-password"]);
    assert!(!old_get.status.success());

    let new_get = run_sm_in_pty(&home, &ks, &["get", "n"], &["new-password"]);
    assert!(new_get.status.success());
    assert_eq!(new_get.clean_output().trim(), "v1");
}

#[test]
fn audit_tail_no_plaintext() {
    let env = TestHubAndVault::new("p6-audit", "audit-pass");
    let secret = "this-must-not-leak-as-value-field";
    env.set_secret("ssh/prod", "password", secret);

    let audit = env.home.join("vault/audit.log");
    fs::write(
        &audit,
        r#"{"ts":"2026-01-01T00:00:00Z","principal":"human","method":"secret.set","secret_refs":["ssh/prod"],"result":"ok"}
{"ts":"2026-01-01T00:00:01Z","principal":"agent","method":"use.run","secret_refs":["api/tok"],"argv0":"mytool","exit_code":0,"result":"ok"}
"#,
    )
    .unwrap();

    let assert = sm_cmd(&env.home, &env.keystore_dir)
        .args(["audit", "-n", "10"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(out.contains("secret.set") || out.contains("use.run"));
    assert!(!out.contains(secret));
    assert!(!out.contains("\"value\""));

    sm_cmd(&env.home, &env.keystore_dir)
        .args(["audit", "--json", "-n", "1"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"method\""));
}
