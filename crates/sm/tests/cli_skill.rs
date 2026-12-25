//! End-to-end CLI tests for `sm skill install|status|uninstall`.
//!
//! All tests use isolated temporary `HOME`, `--dir`, `SM_HOME`, and
//! `SM_DEVICE_KEYSTORE_DIR` paths — never touching the user's real home or vault.

use std::collections::HashMap;
use std::path::Path;

use assert_cmd::Command;
use serde_json::Value;
use tempfile::tempdir;

fn skill_cmd(fake_home: &Path, uninitialized_sm_home: &Path, keystore_dir: &Path) -> Command {
    let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("sm");
    cmd.env("HOME", fake_home)
        .env("USERPROFILE", fake_home)
        .env("SM_HOME", uninitialized_sm_home)
        .env("SM_DEVICE_KEYSTORE_DIR", keystore_dir);
    cmd
}

fn parse_status_map(stdout: &[u8]) -> HashMap<String, String> {
    let json: Value = serde_json::from_slice(stdout).expect("valid JSON report");
    json["results"]
        .as_array()
        .expect("results array")
        .iter()
        .map(|entry| {
            (
                entry["target"].as_str().unwrap().to_string(),
                entry["status"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn auto_detect_install_idempotency_outdated_recovery_and_no_daemon_required() {
    let tmp = tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let uninitialized_sm_home = tmp.path().join("never-created-sm-home");
    let keystore_dir = tmp.path().join("never-created-keystore");

    // Only `.claude` and `.codex` exist; `.agents` and `.gemini/config` do not.
    std::fs::create_dir_all(fake_home.join(".claude")).unwrap();
    std::fs::create_dir_all(fake_home.join(".codex")).unwrap();

    // 1) Initial status: claude/codex missing, agents/gemini skipped.
    let out = skill_cmd(&fake_home, &uninitialized_sm_home, &keystore_dir)
        .args(["skill", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["agents"], "skipped");
    assert_eq!(map["claude"], "missing");
    assert_eq!(map["codex"], "missing");
    assert_eq!(map["gemini"], "skipped");

    // 2) Auto-detect install: installs only into claude and codex.
    let out = skill_cmd(&fake_home, &uninitialized_sm_home, &keystore_dir)
        .args(["skill", "install", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["agents"], "skipped");
    assert_eq!(map["claude"], "installed");
    assert_eq!(map["codex"], "installed");
    assert_eq!(map["gemini"], "skipped");

    assert!(!fake_home.join(".agents").exists());
    assert!(!fake_home.join(".gemini").exists());

    let claude_file = fake_home.join(".claude/skills/sm/SKILL.md");
    let codex_file = fake_home.join(".codex/skills/sm/SKILL.md");
    assert!(claude_file.is_file());
    assert!(codex_file.is_file());

    let installed_text = std::fs::read_to_string(&claude_file).unwrap();
    assert_eq!(
        installed_text,
        std::fs::read_to_string(&codex_file).unwrap()
    );
    assert!(installed_text.starts_with("---\nname: sm\n"));
    assert!(installed_text.contains("use_ssh"));
    assert!(installed_text.contains("use_transfer"));
    assert!(installed_text.contains("workspace_exec"));
    assert!(installed_text.contains("sm get <name>"));
    assert!(installed_text.contains("sm offline-unlock"));
    assert!(installed_text.contains("sm skill status"));
    assert!(
        !installed_text.contains("secret_get"),
        "installed SKILL.md must not mention forbidden secret_get"
    );
    assert!(!installed_text.contains("sync config git"));
    assert!(!installed_text.contains("sync config s3"));
    assert!(!installed_text.contains("peer-rpc"));

    // 3) Status after install -> installed.
    let out = skill_cmd(&fake_home, &uninitialized_sm_home, &keystore_dir)
        .args(["skill", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["claude"], "installed");
    assert_eq!(map["codex"], "installed");

    // 4) Repeat install -> up-to-date.
    let out = skill_cmd(&fake_home, &uninitialized_sm_home, &keystore_dir)
        .args(["skill", "install", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["claude"], "up-to-date");
    assert_eq!(map["codex"], "up-to-date");

    // 5) Manual edit -> status reports outdated -> reinstall restores latest content.
    std::fs::write(&claude_file, "tampered outdated skill").unwrap();
    let out = skill_cmd(&fake_home, &uninitialized_sm_home, &keystore_dir)
        .args(["skill", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["claude"], "outdated");
    assert_eq!(map["codex"], "installed");

    let out = skill_cmd(&fake_home, &uninitialized_sm_home, &keystore_dir)
        .args(["skill", "install", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["claude"], "installed");
    assert_eq!(map["codex"], "up-to-date");
    assert_eq!(
        std::fs::read_to_string(&claude_file).unwrap(),
        installed_text
    );

    // 6) Verify zero daemon/vault side effects.
    assert!(
        !uninitialized_sm_home.exists(),
        "sm skill must not create SM_HOME or start a daemon"
    );
    assert!(
        !keystore_dir.exists(),
        "sm skill must not touch device keystore"
    );
}

#[test]
fn explicit_target_and_dir_install_and_safe_uninstall() {
    let tmp = tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let custom_dir = tmp.path().join("custom-skills-root");
    let sm_home = tmp.path().join("unused-sm-home");
    let keystore_dir = tmp.path().join("unused-keystore");
    std::fs::create_dir_all(&fake_home).unwrap();

    // Explicit --target creates parent dirs even if tool dir didn't exist yet;
    // comma-separated targets and --dir work together.
    let out = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args([
            "skill",
            "install",
            "--target",
            "agents,gemini",
            "--dir",
            custom_dir.to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map.len(), 3);
    assert_eq!(map["agents"], "installed");
    assert_eq!(map["gemini"], "installed");
    assert_eq!(map["custom"], "installed");

    let agents_file = fake_home.join(".agents/skills/sm/SKILL.md");
    let gemini_file = fake_home.join(".gemini/config/skills/sm/SKILL.md");
    let custom_file = custom_dir.join("sm/SKILL.md");
    assert!(agents_file.is_file());
    assert!(gemini_file.is_file());
    assert!(custom_file.is_file());

    // Place a user-owned extra file inside custom_dir/sm/.
    let user_extra = custom_dir.join("sm/my-local-notes.md");
    std::fs::write(&user_extra, "keep me").unwrap();

    // Uninstall from agents and custom_dir:
    // - agents sm/ is empty after removing SKILL.md -> sm/ removed.
    // - custom sm/ has user_extra -> SKILL.md removed, user_extra & sm/ preserved.
    let out = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args([
            "skill",
            "uninstall",
            "--target",
            "agents",
            "--dir",
            custom_dir.to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["agents"], "removed");
    assert_eq!(map["custom"], "removed");

    assert!(!fake_home.join(".agents/skills/sm").exists());
    assert!(!custom_file.exists());
    assert!(user_extra.is_file());
    assert_eq!(std::fs::read_to_string(&user_extra).unwrap(), "keep me");

    // Gemini was untouched.
    assert!(gemini_file.is_file());

    // Uninstalling again is idempotent (reports missing, exits 0).
    let out = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args([
            "skill",
            "uninstall",
            "--target",
            "agents",
            "--dir",
            custom_dir.to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["agents"], "missing");
    assert_eq!(map["custom"], "missing");

    assert!(!sm_home.exists());
}

#[cfg(unix)]
#[test]
fn symlink_targets_are_protected_and_force_replaces_only_the_link() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let sm_home = tmp.path().join("unused-sm-home");
    let keystore_dir = tmp.path().join("unused-keystore");

    std::fs::create_dir_all(fake_home.join(".agents")).unwrap();
    std::fs::create_dir_all(fake_home.join(".claude/skills")).unwrap();
    std::fs::create_dir_all(fake_home.join(".codex/skills")).unwrap();

    // Case 1: claude/skills/sm -> .agents/skills/sm (common shared-skills layout)
    let agents_sm = fake_home.join(".agents/skills/sm");
    let claude_sm = fake_home.join(".claude/skills/sm");
    symlink(&agents_sm, &claude_sm).unwrap();

    // Case 2: codex/skills/sm -> external custom directory
    let external_dir = tmp.path().join("external-custom-skill");
    std::fs::create_dir_all(&external_dir).unwrap();
    let external_file = external_dir.join("SKILL.md");
    std::fs::write(&external_file, "user external skill content").unwrap();
    let codex_sm = fake_home.join(".codex/skills/sm");
    symlink(&external_dir, &codex_sm).unwrap();

    // Running auto install without --force:
    // - agents installs normally
    // - claude detects symlink pointing to up-to-date agents/skills/sm -> linked
    // - codex detects unknown/outdated symlink -> conflict (non-zero exit, symlink & external file preserved)
    let assert = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args(["skill", "install", "--json"])
        .assert()
        .failure();
    let map = parse_status_map(&assert.get_output().stdout);
    assert_eq!(map["agents"], "installed");
    assert_eq!(map["claude"], "linked");
    assert_eq!(map["codex"], "conflict");
    assert_eq!(map["gemini"], "skipped");

    assert!(std::fs::symlink_metadata(&claude_sm)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(std::fs::symlink_metadata(&codex_sm)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        std::fs::read_to_string(&external_file).unwrap(),
        "user external skill content"
    );

    // Status reflects linked vs outdated accurately.
    let out = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args(["skill", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["agents"], "installed");
    assert_eq!(map["claude"], "linked");
    assert_eq!(map["codex"], "outdated");

    // Uninstall must NOT follow symlinks or delete external files.
    let out = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args(["skill", "uninstall", "--target", "codex", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["codex"], "skipped");
    assert!(external_file.is_file());

    // Re-running with --force on codex replaces ONLY the symlink with a regular directory.
    let out = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args(["skill", "install", "--target", "codex", "--force", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["codex"], "installed");

    assert!(!std::fs::symlink_metadata(&codex_sm)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(codex_sm.join("SKILL.md").is_file());
    // External directory content remains completely untouched.
    assert_eq!(
        std::fs::read_to_string(&external_file).unwrap(),
        "user external skill content"
    );
    assert!(!sm_home.exists());
}

#[test]
fn empty_home_auto_detect_skips_all_and_succeeds() {
    let tmp = tempdir().unwrap();
    let empty_home = tmp.path().join("empty-home");
    let sm_home = tmp.path().join("never-created-sm-home");
    let keystore_dir = tmp.path().join("never-created-keystore");
    std::fs::create_dir_all(&empty_home).unwrap();

    let out = skill_cmd(&empty_home, &sm_home, &keystore_dir)
        .args(["skill", "install", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["agents"], "skipped");
    assert_eq!(map["claude"], "skipped");
    assert_eq!(map["codex"], "skipped");
    assert_eq!(map["gemini"], "skipped");
    assert!(!empty_home.join(".agents").exists());
    assert!(!empty_home.join(".claude").exists());
    assert!(!empty_home.join(".codex").exists());
    assert!(!empty_home.join(".gemini").exists());
    assert!(!sm_home.exists());
}

#[cfg(unix)]
#[test]
fn file_level_skill_md_symlink_is_protected_and_force_preserves_target() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let sm_home = tmp.path().join("unused-sm-home");
    let keystore_dir = tmp.path().join("unused-keystore");
    let custom_root = tmp.path().join("skills-root");

    std::fs::create_dir_all(&fake_home).unwrap();
    std::fs::create_dir_all(custom_root.join("sm")).unwrap();

    let external_file = tmp.path().join("external-SKILL.md");
    std::fs::write(&external_file, "external skill file").unwrap();
    let skill_md = custom_root.join("sm/SKILL.md");
    symlink(&external_file, &skill_md).unwrap();

    // Without --force: fails with conflict, symlink & external file untouched.
    let assert = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args([
            "skill",
            "install",
            "--dir",
            custom_root.to_str().unwrap(),
            "--json",
        ])
        .assert()
        .failure();
    let map = parse_status_map(&assert.get_output().stdout);
    assert_eq!(map["custom"], "conflict");
    assert!(std::fs::symlink_metadata(&skill_md)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        std::fs::read_to_string(&external_file).unwrap(),
        "external skill file"
    );

    // With --force: replaces symlink atomically without modifying external target.
    let out = skill_cmd(&fake_home, &sm_home, &keystore_dir)
        .args([
            "skill",
            "install",
            "--dir",
            custom_root.to_str().unwrap(),
            "--force",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let map = parse_status_map(&out);
    assert_eq!(map["custom"], "installed");
    assert!(!std::fs::symlink_metadata(&skill_md)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        std::fs::read_to_string(&external_file).unwrap(),
        "external skill file"
    );
    assert!(!sm_home.exists());
}
