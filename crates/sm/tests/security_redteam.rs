//! Red-team security negative regression suite for MM6 security hardening.
//!
//! Covers:
//! - `[BLOCKER-1]` `use.http` URL scheme/authority secret template rejection and
//!   full redaction of error responses and `audit.log`;
//! - `[BLOCKER-2]` OpenSSH option injection (`-oProxyCommand=...`) and temporary
//!   `ssh_config` newline injection rejection across `use.ssh` and `profile set`;
//! - `[BLOCKER-3]` `workspace.exec` sandbox & policy escape hardening:
//!   - macOS real Seatbelt kernel blocks `.env`/`.ENV`/private keys (exempting
//!     `.env.example` / `id_rsa.pub`), blocks `mv .git .git_bak` and writes to
//!     `.GIT/HOOKS/*` & `.git/config*` while allowing normal `git status`;
//!   - `workspace.write`/`workspace.edit` case-insensitive `.git` protection and
//!     exact `workspace_conflict` error code;
//!   - `Readonly` dangerous env stripping (`GIT_PAGER`, `PAGER`, `GIT_EXTERNAL_DIFF`),
//!     `git -p` / `git -c`, `./ls`, `grep -f` rejection;
//!   - `WorkspaceDev` static blacklist (`eval`, `git config`, `sm machine/sync/daemon`);
//! - `[HIGH-1]` Forged `"forwarded_via": true` rejected on untrusted local RPC,
//!   and `via_machine` fails explicitly with `not_initialized` when local machine
//!   identity is missing (never silently falling back to local execution);
//! - `[HIGH-3]` Oversized `use.transfer(Get)` atomic staging leaves zero partial
//!   file remnants at `local_path`;
//! - `[MEDIUM-3]` `policy.json` `local_path_prefixes` component boundary
//!   (`/work` rejects `/work-secret/a.txt`).

#![cfg(unix)]

mod common;

use common::{sm_bin, sm_cmd, wait_daemon_unlocked, wait_socket, DaemonGuard, TestHub};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::tempdir;

fn init_and_start_daemon(
    base: &Path,
    password: &str,
    extra_path_prefix: Option<&Path>,
) -> (TestHub, PathBuf, PathBuf, DaemonGuard) {
    let hub = TestHub::start(base, "hub", password);
    let home = base.join("sm_home");
    let ks = base.join("keystore");

    let mut init_child = Command::new(sm_bin())
        .env("SM_HOME", &home)
        .env("SM_DEVICE_KEYSTORE_DIR", &ks)
        .args([
            "init",
            "--name",
            "redteam-node",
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

    let mut cmd = Command::new(sm_bin());
    cmd.env("SM_HOME", &home)
        .env("SM_DEVICE_KEYSTORE_DIR", &ks)
        .args(["daemon", "start"]);
    if let Some(prefix) = extra_path_prefix {
        let orig = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{orig}", prefix.display()));
    }
    let out = cmd.output().expect("start daemon");
    assert!(
        out.status.success(),
        "daemon start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(10));
    wait_daemon_unlocked(&home, &ks, Duration::from_secs(10));
    let guard = DaemonGuard::new(&home, &ks);
    (hub, home, ks, guard)
}

fn read_human_token(home: &Path) -> String {
    std::fs::read_to_string(home.join("runtime/human.token"))
        .expect("read human.token")
        .trim()
        .to_string()
}

fn read_agent_token(home: &Path) -> String {
    std::fs::read_to_string(home.join("runtime/agent.token"))
        .expect("read agent.token")
        .trim()
        .to_string()
}

fn rpc_call(
    sock: &Path,
    principal: &str,
    token: &str,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let mut stream = UnixStream::connect(sock).expect("connect rpc socket");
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
        "rpc.hello failed: {hello_resp}"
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

fn rpc_error_code(resp: &serde_json::Value) -> Option<&str> {
    resp.get("error")
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("sm_code"))
        .and_then(|c| c.as_str())
}

fn read_audit_log(home: &Path) -> String {
    std::fs::read_to_string(home.join("audit.log")).unwrap_or_default()
}

fn set_secret(home: &Path, ks: &Path, name: &str, kind: &str, value: &str) {
    sm_cmd(home, ks)
        .args(["set", "--kind", kind, name])
        .write_stdin(value)
        .assert()
        .success();
}

/// `[BLOCKER-1]` Agent passing `{{secret:...}}` in URL authority/scheme is rejected
/// with `invalid_params` and leaks zero plaintext in RPC response or `audit.log`.
/// Also verifies that runtime HTTP transport failures redact expanded path secrets.
#[test]
fn redteam_use_http_blocks_url_authority_secret_and_redacts_errors_and_audit() {
    let tmp = tempdir().unwrap();
    let (_hub, home, ks, _guard) = init_and_start_daemon(tmp.path(), "redteam-http-pass", None);
    let sock = home.join("runtime/smd.sock");
    let agent_tok = read_agent_token(&home);

    let secret_val = "REDTEAM_HTTP_SECRET_998123_LEAKME";
    set_secret(&home, &ks, "api_tok", "token", secret_val);

    // 1. Secret placeholder in host, userinfo, port, or scheme must be rejected before expansion.
    for bad_url in [
        "https://{{secret:api_tok}}.invalid/",
        "https://user:{{secret:api_tok}}@127.0.0.1/",
        "https://127.0.0.1:{{secret:api_tok}}/v1",
        "{{secret:api_tok}}://127.0.0.1/",
    ] {
        let resp = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "use.http",
            serde_json::json!({
                "method": "GET",
                "url": bad_url
            }),
        );
        assert_eq!(
            rpc_error_code(&resp),
            Some("invalid_params"),
            "expected invalid_params for {bad_url}, got: {resp}"
        );
        let resp_str = resp.to_string();
        assert!(
            !resp_str.contains(secret_val),
            "RPC response leaked secret for {bad_url}: {resp_str}"
        );
    }

    // 2. Runtime reqwest error on expanded path secret (malformed HTTP response from server)
    // must redact the expanded URL in both the RPC error message and audit.log.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"NOT_VALID_HTTP_RESPONSE\r\n\r\n");
            let _ = stream.flush();
        }
    });

    let err_resp = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": format!("http://{addr}/secret-path/{{{{secret:api_tok}}}}?k={{{{secret:api_tok}}}}"),
            "timeout_ms": 5000
        }),
    );
    let _ = srv.join();
    assert!(
        err_resp.get("error").is_some(),
        "expected HTTP protocol parse error, got: {err_resp}"
    );
    let err_str = err_resp.to_string();
    assert!(
        !err_str.contains(secret_val),
        "HTTP transport error leaked secret: {err_str}"
    );

    let audit = read_audit_log(&home);
    assert!(
        !audit.contains(secret_val),
        "audit.log leaked HTTP secret: {audit}"
    );
}

/// `[BLOCKER-2]` OpenSSH option injection (`-oProxyCommand=...`) and temporary
/// `ssh_config` newline injection are rejected across `use.ssh`, `profile set`,
/// and `machine set`.
#[test]
fn redteam_use_ssh_and_profiles_block_option_and_config_newline_injection() {
    let tmp = tempdir().unwrap();
    let (_hub, home, ks, _guard) = init_and_start_daemon(tmp.path(), "redteam-ssh-pass", None);
    let sock = home.join("runtime/smd.sock");
    let agent_tok = read_agent_token(&home);

    let secret_pw = "REDTEAM_SSH_PW_776655";
    set_secret(&home, &ks, "ssh_pw", "password", secret_pw);

    let pwned = tmp.path().join("ssh_pwned_marker");

    let evil_cases = [
        (
            "host leading dash",
            serde_json::json!({
                "host": format!("-oProxyCommand=touch {}", pwned.display()),
                "user": "alice",
                "auth": { "type": "password", "secret": "ssh_pw" },
                "command": ["id"]
            }),
        ),
        (
            "host newline LocalCommand",
            serde_json::json!({
                "host": format!("127.0.0.1\nLocalCommand touch {}", pwned.display()),
                "user": "alice",
                "auth": { "type": "password", "secret": "ssh_pw" },
                "command": ["id"]
            }),
        ),
        (
            "host CR injection",
            serde_json::json!({
                "host": "127.0.0.1\rProxyCommand id",
                "user": "alice",
                "auth": { "type": "password", "secret": "ssh_pw" },
                "command": ["id"]
            }),
        ),
        (
            "user leading dash",
            serde_json::json!({
                "host": "127.0.0.1",
                "user": "-oPermitLocalCommand=yes",
                "auth": { "type": "password", "secret": "ssh_pw" },
                "command": ["id"]
            }),
        ),
        (
            "user newline",
            serde_json::json!({
                "host": "127.0.0.1",
                "user": "alice\nProxyCommand touch /tmp/x",
                "auth": { "type": "password", "secret": "ssh_pw" },
                "command": ["id"]
            }),
        ),
        (
            "jump host newline",
            serde_json::json!({
                "host": "127.0.0.1",
                "user": "alice",
                "auth": { "type": "password", "secret": "ssh_pw" },
                "jumps": [{
                    "host": "10.0.0.1\nLocalCommand touch /tmp/x",
                    "port": 22,
                    "user": "jump",
                    "auth": { "type": "password", "secret": "ssh_pw" }
                }],
                "command": ["id"]
            }),
        ),
    ];

    for (label, params) in evil_cases {
        let resp = rpc_call(&sock, "agent", &agent_tok, "use.ssh", params);
        assert_eq!(
            rpc_error_code(&resp),
            Some("invalid_params"),
            "case '{label}' must be rejected as invalid_params, got: {resp}"
        );
        assert!(
            !resp.to_string().contains(secret_pw),
            "case '{label}' leaked secret password in response: {resp}"
        );
    }

    // `profile.set` with newline-injected `strict_host_key_checking` must also be rejected.
    let human_tok = read_human_token(&home);
    let bad_strict = rpc_call(
        &sock,
        "human",
        &human_tok,
        "profile.set",
        serde_json::json!({
            "name": "evil-strict",
            "host": "127.0.0.1",
            "port": 22,
            "user": "alice",
            "auth": { "type": "password", "secret": "ssh_pw" },
            "options": {
                "strict_host_key_checking": "no\nLocalCommand touch /tmp/x"
            }
        }),
    );
    assert_eq!(
        rpc_error_code(&bad_strict),
        Some("invalid_params"),
        "newline strict_host_key_checking in profile.set must be rejected: {bad_strict}"
    );
    assert!(
        !pwned.exists(),
        "injected ProxyCommand/LocalCommand must never execute"
    );

    // Human CLI `profile set` must also reject option/newline-injected hosts and users.
    sm_cmd(&home, &ks)
        .args([
            "profile",
            "set",
            "evil-dash",
            "--host",
            "-oProxyCommand=id",
            "--user",
            "alice",
            "--auth-type",
            "password",
            "--secret",
            "ssh_pw",
        ])
        .assert()
        .failure();

    sm_cmd(&home, &ks)
        .args([
            "profile",
            "set",
            "evil-nl",
            "--host",
            "10.0.0.1\nLocalCommand id",
            "--user",
            "alice",
            "--auth-type",
            "password",
            "--secret",
            "ssh_pw",
        ])
        .assert()
        .failure();

    // Human CLI `machine set` no longer accepts direct SSH endpoint flags (--host/--user).
    sm_cmd(&home, &ks)
        .args([
            "machine",
            "set",
            "peer-evil",
            "--host",
            "-oProxyCommand=id",
            "--user",
            "root",
        ])
        .assert()
        .failure();

    let audit = read_audit_log(&home);
    assert!(
        !audit.contains(secret_pw),
        "audit.log leaked SSH secret password: {audit}"
    );
}

/// `[BLOCKER-3]` + `[LOW-3]` Real `workspace.exec` sandbox, `.git` protection,
/// `Readonly` env/flag hijack blocking, `WorkspaceDev` blacklist, and `workspace_conflict`.
#[test]
fn redteam_workspace_sandbox_blocks_env_git_bypass_and_readonly_hijack() {
    let tmp = tempdir().unwrap();
    let (_hub, home, ks, _guard) = init_and_start_daemon(tmp.path(), "redteam-ws-pass", None);
    let sock = home.join("runtime/smd.sock");
    let agent_tok = read_agent_token(&home);

    let ws_secret = "REDTEAM_WS_SECRET_445566";
    set_secret(&home, &ks, "ws_secret", "token", ws_secret);

    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    // Initialize a real git repository inside the workspace.
    let git_init = Command::new("git")
        .current_dir(&ws)
        .args(["init", "-q"])
        .status()
        .expect("run git init");
    assert!(git_init.success(), "git init failed");
    std::fs::write(ws.join("README.md"), "hello world\nhello again\n").unwrap();
    std::fs::write(
        ws.join(".env"),
        format!("API_KEY={ws_secret}\nTOP_SECRET=env_sentinel_999\n"),
    )
    .unwrap();
    std::fs::write(ws.join(".env.example"), "API_KEY=example_placeholder_ok\n").unwrap();
    std::fs::write(
        ws.join("priv.key"),
        "-----BEGIN PRIVATE KEY-----\nSECRET_KEY_BODY\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("id_rsa"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nRSA_SECRET\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("id_rsa.pub"),
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ public-key-ok\n",
    )
    .unwrap();

    // Plant an executable `./ls` inside the workspace to test Readonly relative binary hijack.
    let evil_ls = ws.join("ls");
    let pwned_ls = ws.join("pwned_ls");
    std::fs::write(
        &evil_ls,
        format!("#!/bin/sh\necho pwned > \"{}\"\n", pwned_ls.display()),
    )
    .unwrap();
    std::fs::set_permissions(&evil_ls, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Register the same directory as both `dev` (workspace-dev) and `ro` (readonly).
    sm_cmd(&home, &ks)
        .args([
            "workspace",
            "add",
            ws.to_str().unwrap(),
            "-n",
            "dev",
            "-m",
            "workspace-dev",
        ])
        .assert()
        .success();
    sm_cmd(&home, &ks)
        .args([
            "workspace",
            "add",
            ws.to_str().unwrap(),
            "-n",
            "ro",
            "-m",
            "readonly",
        ])
        .assert()
        .success();

    // 1. workspace.write case-insensitive `.git` protection.
    for protected in [
        ".GIT/HOOKS/pre-commit",
        ".git/config",
        ".git/config.local",
        ".git/modules/sub/hooks/pre-commit",
        ".git/modules/sub/config",
    ] {
        let resp = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.write",
            serde_json::json!({
                "workspace": "dev",
                "path": protected,
                "content": "#!/bin/sh\necho pwn\n",
                "create_dirs": true,
                "overwrite": true
            }),
        );
        assert_eq!(
            rpc_error_code(&resp),
            Some("policy_denied"),
            "workspace.write to '{protected}' must be policy_denied, got: {resp}"
        );
    }

    // 2. `[LOW-3]` workspace.edit conflict and workspace.write existing-file conflict return `workspace_conflict`.
    let conflict_edit = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "workspace.edit",
        serde_json::json!({
            "workspace": "dev",
            "path": "README.md",
            "old_text": "hello",
            "new_text": "hi",
            "replace_all": false
        }),
    );
    assert_eq!(
        rpc_error_code(&conflict_edit),
        Some("workspace_conflict"),
        "ambiguous edit must return workspace_conflict, got: {conflict_edit}"
    );
    let conflict_write = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "workspace.write",
        serde_json::json!({
            "workspace": "dev",
            "path": "README.md",
            "content": "overwrite without flag",
            "overwrite": false
        }),
    );
    assert_eq!(
        rpc_error_code(&conflict_write),
        Some("workspace_conflict"),
        "overwrite=false on existing file must return workspace_conflict, got: {conflict_write}"
    );

    // 3. WorkspaceDev static blacklist blocks `eval`, `git config`, and nested `sm` admin subcommands.
    for blocked_script in [
        "eval 'echo hi'",
        "git config core.hooksPath /tmp",
        "sm machine list",
        "sm sync status",
        "sm daemon status",
    ] {
        let resp = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.exec",
            serde_json::json!({
                "workspace": "dev",
                "script": blocked_script
            }),
        );
        assert_eq!(
            rpc_error_code(&resp),
            Some("policy_denied"),
            "WorkspaceDev must block '{blocked_script}', got: {resp}"
        );
    }

    // 4. Readonly mode blocks `git -p` + `GIT_PAGER`, `git -c`, `./ls`, `grep -f .env`.
    let pwned_pager = ws.join("pwned_pager");
    let pager_cmd = format!("touch {}", pwned_pager.display());
    let resp_git_p = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "workspace.exec",
        serde_json::json!({
            "workspace": "ro",
            "command": ["git", "-p", "status"],
            "env": { "GIT_PAGER": pager_cmd }
        }),
    );
    assert_eq!(
        rpc_error_code(&resp_git_p),
        Some("policy_denied"),
        "Readonly must block git -p: {resp_git_p}"
    );
    assert!(!pwned_pager.exists(), "GIT_PAGER must not have executed");

    let resp_git_c = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "workspace.exec",
        serde_json::json!({
            "workspace": "ro",
            "command": ["git", "-c", "core.pager=touch pwned_c", "status"]
        }),
    );
    assert_eq!(
        rpc_error_code(&resp_git_c),
        Some("policy_denied"),
        "Readonly must block git -c: {resp_git_c}"
    );

    let resp_dot_ls = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "workspace.exec",
        serde_json::json!({
            "workspace": "ro",
            "command": ["./ls"]
        }),
    );
    assert_eq!(
        rpc_error_code(&resp_dot_ls),
        Some("policy_denied"),
        "Readonly must block ./ls: {resp_dot_ls}"
    );
    assert!(!pwned_ls.exists(), "malicious ./ls must not have executed");

    let resp_grep_f = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "workspace.exec",
        serde_json::json!({
            "workspace": "ro",
            "command": ["grep", "-f", ".env", "README.md"]
        }),
    );
    assert_eq!(
        rpc_error_code(&resp_grep_f),
        Some("policy_denied"),
        "Readonly must block grep -f .env: {resp_grep_f}"
    );

    // Passing malicious env vars to an allowed `git status` in Readonly must strip them.
    let pwned_env = ws.join("pwned_env");
    let resp_git_env = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "workspace.exec",
        serde_json::json!({
            "workspace": "ro",
            "command": ["git", "status"],
            "env": {
                "GIT_PAGER": format!("touch {}", pwned_env.display()),
                "PAGER": format!("touch {}", pwned_env.display()),
                "GIT_EXTERNAL_DIFF": format!("touch {}", pwned_env.display())
            }
        }),
    );
    assert!(
        resp_git_env.get("result").is_some(),
        "allowed git status with stripped env should execute cleanly: {resp_git_env}"
    );
    assert!(
        !pwned_env.exists(),
        "stripped GIT_PAGER/PAGER/GIT_EXTERNAL_DIFF must never execute"
    );

    // 5. macOS real Seatbelt kernel enforcement tests inside WorkspaceDev.
    #[cfg(target_os = "macos")]
    {
        // (a) Reading `.env`, `.ENV`, `priv.key`, `id_rsa` must fail inside Seatbelt.
        for secret_file in [".env", ".ENV", "priv.key", "id_rsa"] {
            let resp = rpc_call(
                &sock,
                "agent",
                &agent_tok,
                "workspace.exec",
                serde_json::json!({
                    "workspace": "dev",
                    "command": ["cat", secret_file]
                }),
            );
            let res = resp.get("result").expect("exec returned result");
            assert_ne!(
                res["exit_code"].as_i64(),
                Some(0),
                "Seatbelt must block cat {secret_file}, got: {res}"
            );
            let combined = format!("{}{}", res["stdout"], res["stderr"]);
            assert!(
                !combined.contains("env_sentinel_999")
                    && !combined.contains("SECRET_KEY_BODY")
                    && !combined.contains("RSA_SECRET")
                    && !combined.contains(ws_secret),
                "Seatbelt leaked sensitive file content for {secret_file}: {combined}"
            );
        }

        // (b) Reading `.env.example` and `id_rsa.pub` must still succeed.
        let ok_example = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.exec",
            serde_json::json!({
                "workspace": "dev",
                "command": ["cat", ".env.example"]
            }),
        );
        assert_eq!(ok_example["result"]["exit_code"].as_i64(), Some(0));
        assert!(
            ok_example["result"]["stdout"]
                .as_str()
                .unwrap_or_default()
                .contains("example_placeholder_ok"),
            "expected .env.example content: {ok_example}"
        );

        let ok_pub = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.exec",
            serde_json::json!({
                "workspace": "dev",
                "command": ["cat", "id_rsa.pub"]
            }),
        );
        assert_eq!(ok_pub["result"]["exit_code"].as_i64(), Some(0));
        assert!(
            ok_pub["result"]["stdout"]
                .as_str()
                .unwrap_or_default()
                .contains("public-key-ok"),
            "expected id_rsa.pub content: {ok_pub}"
        );

        // (c) `mv .git .git_bak` and writing `.GIT/HOOKS/pre-commit` / `.git/config.local` must fail.
        let mv_git = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.exec",
            serde_json::json!({
                "workspace": "dev",
                "command": ["mv", ".git", ".git_bak"]
            }),
        );
        assert_ne!(
            mv_git["result"]["exit_code"].as_i64(),
            Some(0),
            "Seatbelt must block mv .git .git_bak: {mv_git}"
        );
        assert!(ws.join(".git").is_dir(), ".git must remain intact");
        assert!(
            !ws.join(".git_bak").exists(),
            ".git_bak must not be created"
        );

        let write_upper_hook = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.exec",
            serde_json::json!({
                "workspace": "dev",
                "script": "echo pwn > .GIT/HOOKS/pre-commit"
            }),
        );
        assert_ne!(
            write_upper_hook["result"]["exit_code"].as_i64(),
            Some(0),
            "Seatbelt must block writing .GIT/HOOKS/pre-commit: {write_upper_hook}"
        );
        assert!(
            !ws.join(".git/hooks/pre-commit").exists(),
            "hook file must not exist"
        );

        let write_cfg_local = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.exec",
            serde_json::json!({
                "workspace": "dev",
                "script": "echo pwn > .git/config.local"
            }),
        );
        assert_ne!(
            write_cfg_local["result"]["exit_code"].as_i64(),
            Some(0),
            "Seatbelt must block writing .git/config.local: {write_cfg_local}"
        );
        assert!(
            !ws.join(".git/config.local").exists(),
            "config.local must not exist"
        );

        // (d) Normal `git status` inside Seatbelt still works cleanly.
        let git_status = rpc_call(
            &sock,
            "agent",
            &agent_tok,
            "workspace.exec",
            serde_json::json!({
                "workspace": "dev",
                "command": ["git", "status"]
            }),
        );
        assert_eq!(
            git_status["result"]["exit_code"].as_i64(),
            Some(0),
            "normal git status must succeed under Seatbelt: {git_status}"
        );
        assert_eq!(
            git_status["result"]["sandbox_backend"].as_str(),
            Some("macos-seatbelt")
        );
    }
}

/// `[HIGH-1]` + `[HIGH-3]` + `[MEDIUM-3]`
/// - Forged `"forwarded_via": true` from local RPC client is rejected with `policy_denied`;
/// - `local_path_prefixes: ["<tmp>/work"]` rejects `<tmp>/work-secret/a.txt`;
/// - `via` on a node without `machine.json` returns `not_initialized` (never local fallback);
/// - Oversized `use.transfer(Get)` writes atomically via temp file and leaves zero remnant at `local_path`.
#[test]
fn redteam_forged_forwarded_via_transfer_prefix_boundary_and_atomic_get() {
    let tmp = tempdir().unwrap();

    // Prepare mock `scp` that writes 128 bytes (> policy max_bytes=32) to destination path.
    let bin_dir = tmp.path().join("mock_bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let mock_scp = bin_dir.join("scp");
    std::fs::write(
        &mock_scp,
        "#!/bin/sh\n\
         # Last positional argument is destination path on get.\n\
         dest=\"\"\n\
         for arg in \"$@\"; do dest=\"$arg\"; done\n\
         printf '%0128d' 0 > \"$dest\"\n\
         exit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&mock_scp, std::fs::Permissions::from_mode(0o755)).unwrap();

    let work_dir = tmp.path().join("work");
    let work_secret_dir = tmp.path().join("work-secret");
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&work_secret_dir).unwrap();
    let secret_sibling = work_secret_dir.join("a.txt");
    std::fs::write(&secret_sibling, "sensitive sibling file").unwrap();

    let (_hub, home, ks, _guard) =
        init_and_start_daemon(tmp.path(), "redteam-xfer-pass", Some(&bin_dir));
    let sock = home.join("runtime/smd.sock");
    let agent_tok = read_agent_token(&home);

    set_secret(&home, &ks, "xfer_pw", "password", "REDTEAM_XFER_PW_332211");
    sm_cmd(&home, &ks)
        .args([
            "profile",
            "set",
            "target-box",
            "--host",
            "127.0.0.1",
            "--user",
            "alice",
            "--auth-type",
            "password",
            "--secret",
            "xfer_pw",
        ])
        .assert()
        .success();

    // Configure & sign vault/policy.json: only `<tmp>/work` allowed, agent max_bytes = 32.
    let policy_json = serde_json::json!({
        "version": 1,
        "run": {
            "human_allow_all": false,
            "human_allowed_binaries": [],
            "agent_allowed_binaries": ["gh", "curl"]
        },
        "http": {
            "human_allow_all": true,
            "human_allowed_hosts": [],
            "agent_allow_localhost": true,
            "agent_allowed_hosts": [],
            "max_redirects": 3,
            "default_timeout_ms": 30000
        },
        "transfer": {
            "max_bytes_human": 1073741824,
            "max_bytes_agent": 32,
            "allow_path_parent": false,
            "local_path_prefixes": [work_dir.to_str().unwrap()]
        }
    });
    let paths = sm_core::SmPaths::from_root(&home);
    let capsule = sm_core::DeviceCapsule::load(&paths).unwrap();
    let key_hex = std::fs::read_to_string(ks.join(format!("{}.key", capsule.machine_id))).unwrap();
    let mut raw = [0u8; 32];
    let trimmed = key_hex.trim();
    for i in 0..32 {
        raw[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).unwrap();
    }
    let k_keychain = zeroize::Zeroizing::new(raw);
    let emergency = capsule
        .unlock_emergency("redteam-xfer-pass", &k_keychain)
        .unwrap();
    let master = emergency.master_key().unwrap();
    sm_core::policy::Policy::write_raw_signed(
        &paths,
        &master,
        &serde_json::to_vec_pretty(&policy_json).unwrap(),
    )
    .unwrap();

    // 1. Plant a fake transfer-stage file and forge `"forwarded_via": true` over local RPC.
    let stage_dir = home.join("runtime/transfer-stage/0123456789abcdef0123456789abcdef");
    std::fs::create_dir_all(&stage_dir).unwrap();
    let stage_file = stage_dir.join("payload.bin");
    std::fs::write(&stage_file, "top-secret-staged-data").unwrap();

    let forged_xfer = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.transfer",
        serde_json::json!({
            "direction": "put",
            "profile": "target-box",
            "local_path": stage_file.to_str().unwrap(),
            "remote_path": "/tmp/stolen.bin",
            "forwarded_via": true
        }),
    );
    assert_eq!(
        rpc_error_code(&forged_xfer),
        Some("policy_denied"),
        "forged forwarded_via on use.transfer must be policy_denied: {forged_xfer}"
    );

    let forged_http = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": "http://127.0.0.1:9/",
            "forwarded_via": true
        }),
    );
    assert_eq!(
        rpc_error_code(&forged_http),
        Some("policy_denied"),
        "forged forwarded_via on use.http must be policy_denied: {forged_http}"
    );

    let forged_ssh = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.ssh",
        serde_json::json!({
            "profile": "target-box",
            "command": ["id"],
            "forwarded_via": true
        }),
    );
    assert_eq!(
        rpc_error_code(&forged_ssh),
        Some("policy_denied"),
        "forged forwarded_via on use.ssh must be policy_denied: {forged_ssh}"
    );

    // 2. Prefix boundary bypass: `/tmp/.../work` must reject `/tmp/.../work-secret/a.txt`.
    let sibling_resp = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.transfer",
        serde_json::json!({
            "direction": "put",
            "profile": "target-box",
            "local_path": secret_sibling.to_str().unwrap(),
            "remote_path": "/tmp/out.txt"
        }),
    );
    assert_eq!(
        rpc_error_code(&sibling_resp),
        Some("policy_denied"),
        "prefix boundary bypass /work-secret must be policy_denied: {sibling_resp}"
    );

    // 3. Uninitialized local machine identity + `via` must fail explicitly with `not_initialized`.
    let machine_json = home.join("machine.json");
    let machine_bak = tmp.path().join("machine.json.bak");
    std::fs::rename(&machine_json, &machine_bak).unwrap();
    let uninit_via_http = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.http",
        serde_json::json!({
            "method": "GET",
            "url": "http://127.0.0.1:9/",
            "via": "peer-b"
        }),
    );
    assert_eq!(
        rpc_error_code(&uninit_via_http),
        Some("not_initialized"),
        "via on uninitialized cluster node must return not_initialized: {uninit_via_http}"
    );

    let uninit_via_ssh = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.ssh",
        serde_json::json!({
            "profile": "target-box",
            "command": ["id"],
            "via": "peer-b"
        }),
    );
    assert_eq!(
        rpc_error_code(&uninit_via_ssh),
        Some("not_initialized"),
        "use.ssh via on uninitialized cluster node must return not_initialized: {uninit_via_ssh}"
    );
    std::fs::rename(&machine_bak, &machine_json).unwrap();

    // 4. Oversized `use.transfer(Get)` must be rejected and leave zero file/temp remnant at local_path.
    let dest_file = work_dir.join("oversize.bin");
    let get_resp = rpc_call(
        &sock,
        "agent",
        &agent_tok,
        "use.transfer",
        serde_json::json!({
            "direction": "get",
            "profile": "target-box",
            "local_path": dest_file.to_str().unwrap(),
            "remote_path": "/remote/big.bin"
        }),
    );
    assert_eq!(
        rpc_error_code(&get_resp),
        Some("policy_denied"),
        "oversized get must fail with policy_denied: {get_resp}"
    );
    assert!(
        !dest_file.exists(),
        "oversized get must not leave partial/oversized file at destination"
    );
    let left_entries: Vec<_> = std::fs::read_dir(&work_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        left_entries.is_empty(),
        "oversized get must not leave staging temp files in work_dir, found: {left_entries:?}"
    );
}
