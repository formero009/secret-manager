//! Integration tests verifying the standardized CLI syntax (no legacy flag aliases).

#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn sm_cmd() -> assert_cmd::Command {
    cargo_bin_cmd!("sm")
}

fn wait_socket(sock: &Path, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if sock.exists() && std::os::unix::net::UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("socket not ready: {}", sock.display());
}

struct DaemonGuard {
    home: std::path::PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = sm_cmd()
            .env("SM_HOME", &self.home)
            .args(["daemon", "stop"])
            .ok();
    }
}

#[test]
fn legacy_cli_flags_and_old_subcommands_are_rejected() {
    let rejected_cases: &[&[&str]] = &[
        &["init", "--password", "plaintext"],
        &["unlock", "--password", "plaintext"],
        &["passwd", "--new-password", "plaintext"],
        &["set", "k", "--kind", "private_key"],
        &["run", "-w", "a", "--timeout-ms", "1000", "--", "true"],
        &["ssh", "p", "--timeout-ms", "1000", "--", "true"],
        &["http", "--url", "http://127.0.0.1:1/x"],
        &["http", "http://127.0.0.1:1/x", "--body", "{}"],
        &[
            "transfer", "put", "-p", "p", "--local", "a", "--remote", "b",
        ],
        &["machine", "init", "--name", "box-a"],
        &["machine", "export-join", "join.smpkg"],
        &["machine", "join-init", "--name", "box-a"],
        &["machine", "keygen-cluster", "k"],
        &["machine", "export-cluster-key", "k"],
        &["sync", "config", "--git-enabled", "true"],
        &["migrate", "export", "a.smpkg", "--migration-key-file", "k"],
        &["workspace", "add", "/tmp", "--overwrite"],
        &["ssh", "p", "-t", "1000", "--", "true"],
    ];

    for args in rejected_cases {
        sm_cmd()
            .args(*args)
            .assert()
            .failure()
            .stderr(predicate::str::is_empty().not());
    }
}

#[test]
fn password_stdin_secret_group_aliases_describe_and_show_commands() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("sm-home");
    let ws = dir.path().join("ws-demo");
    std::fs::create_dir_all(&ws).unwrap();

    // init / lock / unlock / passwd using --password-stdin (no argv plaintext)
    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["init", "--password-stdin"])
        .write_stdin("pass-one\n")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .arg("lock")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["unlock", "--password-stdin"])
        .write_stdin("pass-one\n")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["passwd", "--password-stdin"])
        .write_stdin("pass-one\npass-two\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("Recovery key is unchanged"));

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .arg("lock")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["unlock", "--password-stdin"])
        .write_stdin("pass-two\n")
        .assert()
        .success();

    // Symmetric `sm secret` group + `private-key` kebab-case + `ls` + `describe` + `info`
    let fake_key =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-body\n-----END OPENSSH PRIVATE KEY-----\n";
    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args([
            "secret",
            "set",
            "ssh/dev",
            "-k",
            "private-key",
            "-d",
            "dev SSH key",
        ])
        .write_stdin(fake_key)
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["secret", "ls"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ssh/dev"))
        .stdout(predicate::str::contains("dev SSH key"))
        .stdout(predicate::str::contains("fixture-body").not());

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["describe", "ssh/dev"])
        .assert()
        .success()
        .stdout(predicate::str::contains("name:        ssh/dev"))
        .stdout(predicate::str::contains("description: dev SSH key"))
        .stdout(predicate::str::contains("revision:    1"))
        .stdout(predicate::str::contains("fixture-body").not());

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["secret", "info", "ssh/dev", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"name\": \"ssh/dev\""))
        .stdout(predicate::str::contains("\"description\": \"dev SSH key\""))
        .stdout(predicate::str::contains("fixture-body").not());

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_NO_DAEMON", "1")
        .args(["secret", "get", "ssh/dev"])
        .assert()
        .success()
        .stdout(predicate::eq(fake_key));

    // Daemon-backed workspace show, machine init/set/show, sync config groups, and rm -y
    let _guard = DaemonGuard { home: home.clone() };
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));

    sm_cmd()
        .env("SM_HOME", &home)
        .args(["unlock", "--password-stdin"])
        .write_stdin("pass-two\n")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "workspace",
            "add",
            ws.to_str().unwrap(),
            "-n",
            "demo",
            "-m",
            "readonly",
            "-d",
            "ro repo",
        ])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "workspace",
            "add",
            ws.to_str().unwrap(),
            "-n",
            "demo",
            "-m",
            "workspace-dev",
            "-f",
        ])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["workspace", "show", "demo"])
        .assert()
        .success()
        .stdout(predicate::str::contains("mode:        workspace-dev"));

    sm_cmd()
        .env("SM_HOME", &home)
        .args(["machine", "init", "mac-main", "--hub", "-d", "primary"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["machine", "set", "mac-main", "--no-hub"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["machine", "show", "mac-main"])
        .assert()
        .success()
        .stdout(predicate::str::contains("hub_enabled: false"));

    // Grouped `sm sync config <subcommand>`
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success()
        .stdout(predicate::str::contains("auto_sync_on_change: false"));
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "sync",
            "config",
            "direct",
            "--enable",
            "--peers",
            "box-a,box-b",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "direct: enabled=true peers=box-a,box-b",
        ));
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["sync", "config", "direct", "--all-peers"])
        .assert()
        .success()
        .stdout(predicate::str::contains("direct: enabled=true peers=*"));
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "sync", "config", "git", "--enable", "--repo", "/tmp/r", "--remote", "origin",
            "--branch", "main",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "git:    enabled=true repo=/tmp/r remote=origin branch=main",
        ));
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "sync",
            "config",
            "s3",
            "--enable",
            "--endpoint",
            "https://s3.example",
            "--region",
            "us-east-1",
            "--bucket",
            "bkt",
            "--prefix",
            "p",
            "--access-key-secret",
            "s3/ak",
            "--secret-key-secret",
            "s3/sk",
            "--path-style",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("path_style=true"));
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "sync",
            "config",
            "hub",
            "--enable",
            "--url",
            "smhub://127.0.0.1:8443",
            "--token-secret",
            "hub/tok",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "hub:    enabled=true url=smhub://127.0.0.1:8443 token_secret=hub/tok",
        ));
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["sync", "config", "show", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"auto_sync_on_change\": false"));

    // Aliases delete / remove + -y flag
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["workspace", "delete", "-y", "demo"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["secret", "remove", "-y", "ssh/dev"])
        .assert()
        .success();
}

#[test]
fn curl_style_http_defaults_post_with_data_and_accepts_duration_timeout() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("sm-http-home");
    let _guard = DaemonGuard { home: home.clone() };

    sm_cmd()
        .env("SM_HOME", &home)
        .args(["init", "--password-stdin"])
        .write_stdin("http-pass\n")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["unlock", "--password-stdin"])
        .write_stdin("http-pass\n")
        .assert()
        .success();

    let secret = "CURL_STYLE_TOK_VALUE_42";
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["set", "api/tok", "-k", "token"])
        .write_stdin(secret)
        .assert()
        .success();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let first_line = req.lines().next().unwrap_or("").to_string();
        let has_auth = req
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {secret}").to_ascii_lowercase());
        let has_body = req.contains("{\"hello\":1}");
        let body = format!("{first_line}|auth={has_auth}|body={has_body}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let url = format!("http://{addr}/submit");
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "http",
            &url,
            "-H",
            "Authorization: Bearer {{secret:api/tok}}",
            "-H",
            "Content-Type: application/json",
            "-d",
            "{\"hello\":1}",
            "-t",
            "2s",
            "--json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "POST /submit HTTP/1.1|auth=true|body=true",
        ))
        .stdout(predicate::str::contains(secret).not());

    handle.join().unwrap();
}

#[test]
fn transfer_help_and_completions_subcommands() {
    sm_cmd()
        .args(["transfer", "put", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("<LOCAL> <REMOTE>"))
        .stdout(predicate::str::contains("--recursive"))
        .stdout(predicate::str::contains("--timeout"));

    sm_cmd()
        .args(["transfer", "get", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("<REMOTE> <LOCAL>"));

    for shell in ["bash", "zsh", "fish", "powershell"] {
        sm_cmd()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("private-key"))
            .stdout(predicate::str::contains("workspace-dev"))
            .stdout(predicate::str::contains("peer-rpc").not());
    }
}
