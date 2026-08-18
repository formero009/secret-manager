//! P6: migrate export/import, passwd, audit.

#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

fn sm() -> assert_cmd::Command {
    let mut c = cargo_bin_cmd!("sm");
    c.env("SM_NO_DAEMON", "1");
    c
}

fn extract_recovery(stdout: &str) -> String {
    stdout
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
        .to_string()
}

#[test]
fn export_import_new_home_unlock_list_get() {
    let a = tempdir().unwrap();
    let b_parent = tempdir().unwrap();
    let b = b_parent.path().join("home");
    let key = b_parent.path().join("migration.key");
    let pack = b_parent.path().join("backup.smpkg");

    sm().env("SM_HOME", a.path())
        .env("SM_PASSWORD", "p6-pass-xyz")
        .arg("init")
        .assert()
        .success();

    sm().env("SM_HOME", a.path())
        .args(["set", "ssh/prod", "--kind", "password"])
        .write_stdin("super-secret-p6\n")
        .assert()
        .success();

    sm().env("SM_HOME", a.path())
        .args(["set", "api/tok", "--kind", "token"])
        .write_stdin("tok_p6_value")
        .assert()
        .success();

    sm().env("SM_HOME", a.path())
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .success()
        .stdout(predicate::str::contains("created"));
    let key_bytes = fs::read(&key).unwrap();
    assert!(key_bytes.starts_with(b"smk1_"));
    assert!(!String::from_utf8_lossy(&key_bytes).contains("super-secret-p6"));
    sm().env("SM_HOME", a.path())
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Create fake runtime artifacts that must not be packed.
    let runtime = a.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    fs::write(runtime.join("smd.sock"), b"socket-data").unwrap();
    fs::write(runtime.join("human.token"), b"token").unwrap();
    fs::write(
        runtime.join("session"),
        b"SMSESS01xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    )
    .unwrap();

    sm().env("SM_HOME", a.path())
        .args(["migrate", "export"])
        .arg(&pack)
        .args(["--migration-key-file"])
        .arg(&key)
        .assert()
        .success()
        .stdout(predicate::str::contains("exported"));

    assert!(pack.is_file());
    assert_eq!(&fs::read(&pack).unwrap()[..8], b"SMMIGR2\0");

    // Import into empty home.
    sm().env("SM_HOME", &b)
        .args(["migrate", "import"])
        .arg(&pack)
        .args(["--migration-key-file"])
        .arg(&key)
        .assert()
        .success()
        .stdout(predicate::str::contains("locked"));

    // Import must not carry over source session/socket.
    assert!(!b.join("runtime/session").is_file());
    assert!(!b.join("runtime/smd.sock").is_file());
    assert_ne!(fs::read(b.join("runtime/human.token")).unwrap(), b"token");
    assert!(b.join("runtime/agent.token").is_file());

    // Still locked until unlock.
    sm().env("SM_HOME", &b)
        .args(["get", "ssh/prod"])
        .assert()
        .failure();

    sm().env("SM_HOME", &b)
        .env("SM_PASSWORD", "p6-pass-xyz")
        .arg("unlock")
        .assert()
        .success();

    sm().env("SM_HOME", &b)
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("ssh/prod"))
        .stdout(predicate::str::contains("api/tok"));

    sm().env("SM_HOME", &b)
        .args(["get", "ssh/prod"])
        .assert()
        .success()
        .stdout(predicate::eq("super-secret-p6"));

    sm().env("SM_HOME", &b)
        .args(["get", "api/tok"])
        .assert()
        .success()
        .stdout(predicate::eq("tok_p6_value"));

    // Socket still absent (only session created by unlock).
    assert!(!b.join("runtime/smd.sock").is_file());
}

#[test]
fn import_rejects_bad_package_and_existing_vault() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let key = dir.path().join("migration.key");
    let bad = dir.path().join("bad.smpkg");
    fs::write(&bad, b"not-gzip").unwrap();

    sm().env("SM_HOME", &home)
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .success();

    sm().env("SM_HOME", &home)
        .args(["migrate", "import"])
        .arg(&bad)
        .args(["--migration-key-file"])
        .arg(&key)
        .assert()
        .failure();

    // Real vault cannot re-import.
    sm().env("SM_HOME", &home)
        .env("SM_PASSWORD", "pw")
        .arg("init")
        .assert()
        .success();

    let pack = dir.path().join("ok.smpkg");
    sm().env("SM_HOME", &home)
        .args(["migrate", "export"])
        .arg(&pack)
        .args(["--migration-key-file"])
        .arg(&key)
        .assert()
        .success();

    sm().env("SM_HOME", &home)
        .args(["migrate", "import"])
        .arg(&pack)
        .args(["--migration-key-file"])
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
    let pack = dir.path().join("backup.smpkg");

    sm().env("SM_HOME", &home)
        .env("SM_PASSWORD", "noninteractive-pass")
        .arg("init")
        .assert()
        .success();

    sm().env("SM_HOME", &home)
        .args(["migrate", "export"])
        .arg(&pack)
        .assert()
        .failure()
        .stderr(predicate::str::contains("migration_key_required"));
    assert!(!pack.exists());
}

#[cfg(unix)]
#[test]
fn migration_key_file_rejects_broad_mode_and_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let key = dir.path().join("migration.key");
    let link = dir.path().join("migration-link.key");
    let broad_package = dir.path().join("broad.smpkg");
    let symlink_package = dir.path().join("symlink.smpkg");

    sm().env("SM_HOME", &home)
        .env("SM_PASSWORD", "key-file-pass")
        .arg("init")
        .assert()
        .success();
    sm().env("SM_HOME", &home)
        .args(["migrate", "keygen"])
        .arg(&key)
        .assert()
        .success();

    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    sm().env("SM_HOME", &home)
        .args(["migrate", "export"])
        .arg(&broad_package)
        .args(["--migration-key-file"])
        .arg(&key)
        .assert()
        .failure()
        .stderr(predicate::str::contains("migration_key_file_insecure"));
    assert!(!broad_package.exists());

    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&key, &link).unwrap();
    sm().env("SM_HOME", &home)
        .args(["migrate", "export"])
        .arg(&symlink_package)
        .args(["--migration-key-file"])
        .arg(&link)
        .assert()
        .failure()
        .stderr(predicate::str::contains("migration_key_file_insecure"));
    assert!(!symlink_package.exists());
}

#[test]
fn passwd_keeps_recovery_key() {
    let dir = tempdir().unwrap();
    let home = dir.path();

    let assert = sm()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "old-password")
        .arg("init")
        .assert()
        .success();
    let recovery = extract_recovery(&String::from_utf8_lossy(&assert.get_output().stdout));

    sm().env("SM_HOME", home)
        .args(["set", "n", "--kind", "password"])
        .write_stdin("v1\n")
        .assert()
        .success();

    sm().env("SM_HOME", home)
        .env("SM_PASSWORD", "old-password")
        .args(["passwd", "--new-password", "new-password"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Recovery key is unchanged"));

    sm().env("SM_HOME", home).arg("lock").assert().success();

    sm().env("SM_HOME", home)
        .env("SM_PASSWORD", "old-password")
        .arg("unlock")
        .assert()
        .failure();

    sm().env("SM_HOME", home)
        .env("SM_PASSWORD", "new-password")
        .arg("unlock")
        .assert()
        .success();

    sm().env("SM_HOME", home)
        .args(["get", "n"])
        .assert()
        .success()
        .stdout(predicate::eq("v1"));

    sm().env("SM_HOME", home).arg("lock").assert().success();

    sm().env("SM_HOME", home)
        .env("SM_PASSWORD", &recovery)
        .arg("unlock")
        .assert()
        .success();

    sm().env("SM_HOME", home)
        .args(["get", "n"])
        .assert()
        .success()
        .stdout(predicate::eq("v1"));
}

#[test]
fn audit_tail_no_plaintext() {
    let dir = tempdir().unwrap();
    let home = dir.path();

    sm().env("SM_HOME", home)
        .env("SM_PASSWORD", "audit-pass")
        .arg("init")
        .assert()
        .success();

    // Seed audit.log with metadata-only lines (daemon would write these).
    let audit = home.join("vault/audit.log");
    let secret = "this-must-not-leak-as-value-field";
    fs::write(
        &audit,
        r#"{"ts":"2026-01-01T00:00:00Z","principal":"human","method":"secret.set","secret_refs":["ssh/prod"],"result":"ok"}
{"ts":"2026-01-01T00:00:01Z","principal":"agent","method":"use.run","secret_refs":["api/tok"],"argv0":"printenv","exit_code":0,"result":"ok"}
"#,
    )
    .unwrap();
    // Also store a real secret; audit command must not dump it.
    sm().env("SM_HOME", home)
        .args(["set", "ssh/prod", "--kind", "password"])
        .write_stdin(format!("{secret}\n"))
        .assert()
        .success();

    let assert = sm()
        .env("SM_HOME", home)
        .args(["audit", "-n", "10"])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(out.contains("secret.set") || out.contains("use.run"));
    assert!(!out.contains(secret));
    assert!(!out.contains("\"value\""));

    sm().env("SM_HOME", home)
        .args(["audit", "--json", "-n", "1"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"method\""));
}
