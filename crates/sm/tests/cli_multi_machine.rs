//! End-to-end integration tests for multi-machine sync, cross-machine workspace sandbox,
//! metadata descriptions, MCP tools, and `via_machine` external relay.

#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn sm_cmd() -> assert_cmd::Command {
    cargo_bin_cmd!("sm")
}

fn sm_bin() -> PathBuf {
    assert_cmd::cargo::cargo_bin!("sm").to_path_buf()
}

/// Guard that stops a test daemon on drop even if assertions panic.
struct DaemonGuard {
    home: PathBuf,
}

impl DaemonGuard {
    fn new(home: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(sm_bin())
            .env("SM_HOME", &self.home)
            .args(["daemon", "stop"])
            .output();
    }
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

fn read_mcp(reader: &mut impl BufRead) -> serde_json::Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read mcp line");
    assert!(n > 0, "eof waiting for MCP response");
    serde_json::from_str(line.trim()).expect("parse mcp json")
}

fn write_mcp(writer: &mut impl Write, msg: &serde_json::Value) {
    let body = serde_json::to_vec(msg).unwrap();
    writer.write_all(&body).unwrap();
    writer.write_all(b"\n").unwrap();
    writer.flush().unwrap();
}

struct McpSession {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl McpSession {
    fn spawn(home: &Path, extra_envs: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(sm_bin());
        cmd.env("SM_HOME", home)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn sm mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut session = Self {
            child,
            stdin,
            reader: BufReader::new(stdout),
            next_id: 1,
        };
        let init = session.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "multi-machine-test", "version": "0" }
            }),
        );
        assert!(
            init.get("result").is_some(),
            "mcp initialize failed: {init}"
        );
        write_mcp(
            &mut session.stdin,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {}
            }),
        );
        session
    }

    fn request(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        let id = self.next_id;
        self.next_id += 1;
        write_mcp(
            &mut self.stdin,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params
            }),
        );
        read_mcp(&mut self.reader)
    }

    fn call_tool(&mut self, name: &str, arguments: serde_json::Value) -> serde_json::Value {
        let resp = self.request(
            "tools/call",
            serde_json::json!({ "name": name, "arguments": arguments }),
        );
        resp["result"].clone()
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn description_and_via_metadata_in_cli_and_mcp() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let _guard = DaemonGuard::new(&home);

    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_PASSWORD", "mm-desc-pass")
        .arg("init")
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
        .env("SM_PASSWORD", "mm-desc-pass")
        .arg("unlock")
        .assert()
        .success();

    // 1. Secret with description, and second update without --desc preserves description.
    let secret_val = "tok_mm_super_secret_987654";
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "set",
            "api/prod",
            "--kind",
            "token",
            "--desc",
            "Production API token for billing",
        ])
        .write_stdin(secret_val)
        .assert()
        .success();

    // Update value without passing --desc: description must be preserved and revision incremented.
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["set", "api/prod", "--kind", "token"])
        .write_stdin(secret_val)
        .assert()
        .success();

    // Accidental plaintext inside a description must be redacted when returning metadata.
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "set",
            "api/leaky-note",
            "--kind",
            "token",
            "--desc",
            &format!("oops leaked {secret_val} in note"),
        ])
        .write_stdin("another-secret-val")
        .assert()
        .success();

    // SSH profile with --desc and --via
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "profile",
            "set",
            "ext-staging",
            "--host",
            "10.88.0.12",
            "--user",
            "ops",
            "--auth-type",
            "token",
        ])
        .assert()
        .failure(); // invalid auth-type rejected

    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "profile",
            "set",
            "ext-staging",
            "--host",
            "10.88.0.12",
            "--user",
            "ops",
            "--auth-type",
            "password",
            "--secret",
            "api/prod",
            "--desc",
            "Customer staging bastion",
            "--via",
            "office-mac",
        ])
        .assert()
        .success();

    // Verify CLI list & profile show expose metadata and redact leaked plaintext.
    let list_out = sm_cmd()
        .env("SM_HOME", &home)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let prod = list_json
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "api/prod")
        .unwrap();
    assert_eq!(prod["description"], "Production API token for billing");
    assert_eq!(prod["revision"], 2);
    let leaky = list_json
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "api/leaky-note")
        .unwrap();
    assert!(!leaky["description"].as_str().unwrap().contains(secret_val));
    assert!(leaky["description"]
        .as_str()
        .unwrap()
        .contains("***REDACTED***"));

    let show_out = sm_cmd()
        .env("SM_HOME", &home)
        .args(["profile", "show", "ext-staging"])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    let show_text = String::from_utf8_lossy(&show_out.stdout);
    assert!(show_text.contains("via_machine:office-mac"), "{show_text}");
    assert!(
        show_text.contains("description:Customer staging bastion"),
        "{show_text}"
    );

    // Verify MCP sees description & via_machine and filters profile_list by both.
    let mut mcp = McpSession::spawn(&home, &[]);
    let listed = mcp.request("tools/list", serde_json::json!({}));
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"machine_list"));
    assert!(names.contains(&"workspace_list"));
    assert!(names.contains(&"workspace_exec"));
    assert!(!names.contains(&"secret_get"));
    assert!(!names.contains(&"workspace_add"));
    assert!(!names.contains(&"machine_init"));

    let desc_res = mcp.call_tool("secret_describe", serde_json::json!({ "name": "api/prod" }));
    assert_eq!(desc_res["isError"], false, "{desc_res}");
    assert_eq!(
        desc_res["structuredContent"]["description"],
        "Production API token for billing"
    );
    assert_eq!(desc_res["structuredContent"]["revision"], 2);
    assert!(!desc_res.to_string().contains(secret_val));

    let by_desc = mcp.call_tool(
        "profile_list",
        serde_json::json!({ "action": "ssh", "query": "staging bastion" }),
    );
    assert_eq!(by_desc["isError"], false);
    assert_eq!(
        by_desc["structuredContent"]["profiles"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        by_desc["structuredContent"]["profiles"][0]["via_machine"],
        "office-mac"
    );

    let by_via = mcp.call_tool("profile_list", serde_json::json!({ "query": "OFFICE-MAC" }));
    assert_eq!(
        by_via["structuredContent"]["profiles"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn local_workspace_agent_mcp_and_rpc_full_cycle() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("demo-repo");
    let outside = dir.path().join("outside.txt");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(&outside, "OUTSIDE_SENTINEL_CONTENT\n").unwrap();

    let secret_token = "WS_SECRET_TOKEN_ALPHA_999";
    std::fs::write(
        repo.join("src/main.rs"),
        format!(
            "fn main() {{\n    // marker hello-workspace\n    let _ = \"{secret_token}\";\n}}\n"
        ),
    )
    .unwrap();
    std::fs::write(repo.join(".env"), "DB_PASS=never_expose_env\n").unwrap();
    std::os::unix::fs::symlink(&outside, repo.join("escape_link")).unwrap();

    let _guard = DaemonGuard::new(&home);
    sm_cmd()
        .env("SM_HOME", &home)
        .env("SM_PASSWORD", "ws-pass")
        .arg("init")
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
        .env("SM_PASSWORD", "ws-pass")
        .arg("unlock")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["set", "app/token", "--kind", "token"])
        .write_stdin(secret_token)
        .assert()
        .success();

    // Human cannot register $SM_HOME as a workspace.
    sm_cmd()
        .env("SM_HOME", &home)
        .args(["workspace", "add", home.to_str().unwrap(), "-n", "bad-sm"])
        .assert()
        .failure();

    // Human registers demo workspace.
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "workspace",
            "add",
            repo.to_str().unwrap(),
            "-n",
            "demo",
            "-m",
            "workspace-dev",
            "-d",
            "Local test repo",
        ])
        .assert()
        .success();

    // Agent RPC must be denied on all human-only management methods.
    let sock = home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();
    for (method, params) in [
        (
            "workspace.add",
            serde_json::json!({ "name": "evil", "path": repo.to_str().unwrap() }),
        ),
        ("workspace.remove", serde_json::json!({ "name": "demo" })),
        ("machine.init", serde_json::json!({ "name": "evil-node" })),
        ("machine.set", serde_json::json!({ "name": "evil-node" })),
        (
            "machine.delete",
            serde_json::json!({ "selector": "evil-node" }),
        ),
    ] {
        let resp = rpc_call(&sock, "agent", agent_token, method, params);
        assert_eq!(
            resp["error"]["data"]["sm_code"], "permission_denied",
            "{method} must deny agent: {resp}"
        );
    }

    // Agent RPC is allowed to inspect sync status (metadata only, no secrets/config mutation).
    let sync_status = rpc_call(
        &sock,
        "agent",
        agent_token,
        "sync.status",
        serde_json::json!({}),
    );
    assert!(
        sync_status.get("error").is_none(),
        "sync.status must allow agent: {sync_status}"
    );
    assert_eq!(sync_status["result"]["auto_sync_on_change"], true);

    // Agent uses MCP for full workspace_list/ls/search/read/edit/write/exec cycle.
    let mut mcp = McpSession::spawn(&home, &[]);

    let ws_list = mcp.call_tool("workspace_list", serde_json::json!({}));
    assert_eq!(ws_list["isError"], false, "{ws_list}");
    assert_eq!(
        ws_list["structuredContent"]["workspaces"][0]["name"],
        "demo"
    );

    let ws_ls = mcp.call_tool("workspace_ls", serde_json::json!({ "workspace": "demo" }));
    assert_eq!(ws_ls["isError"], false, "{ws_ls}");
    let ls_entries = ws_ls["structuredContent"]["entries"].as_array().unwrap();
    let env_entry = ls_entries.iter().find(|e| e["path"] == ".env").unwrap();
    assert_eq!(env_entry["blocked_sensitive"], true);
    let link_entry = ls_entries
        .iter()
        .find(|e| e["path"] == "escape_link")
        .unwrap();
    assert_eq!(link_entry["blocked_sensitive"], true);

    let ws_search = mcp.call_tool(
        "workspace_search",
        serde_json::json!({ "workspace": "demo", "query": "hello-workspace" }),
    );
    assert_eq!(ws_search["isError"], false, "{ws_search}");
    assert_eq!(
        ws_search["structuredContent"]["matches"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!ws_search.to_string().contains(secret_token));

    // Read file containing known secret -> redacted.
    let ws_read = mcp.call_tool(
        "workspace_read",
        serde_json::json!({ "workspace": "demo", "path": "src/main.rs" }),
    );
    assert_eq!(ws_read["isError"], false, "{ws_read}");
    assert_eq!(ws_read["structuredContent"]["redacted"], true);
    assert!(!ws_read.to_string().contains(secret_token));
    assert!(ws_read["structuredContent"]["content"]
        .as_str()
        .unwrap()
        .contains("***REDACTED***"));

    // Sensitive file and traversal escape -> policy_denied.
    for bad_path in [".env", "../outside.txt", "escape_link"] {
        let denied = rpc_call(
            &sock,
            "agent",
            agent_token,
            "workspace.read",
            serde_json::json!({ "workspace": "demo", "path": bad_path }),
        );
        assert_eq!(
            denied["error"]["data"]["sm_code"], "policy_denied",
            "expected policy_denied for {bad_path}: {denied}"
        );
    }

    // Write + Edit + Exec cycle.
    let ws_write = mcp.call_tool(
        "workspace_write",
        serde_json::json!({
            "workspace": "demo",
            "path": "notes/hello.txt",
            "content": "line-one\nstatus=draft\n",
            "create_dirs": true
        }),
    );
    assert_eq!(ws_write["isError"], false, "{ws_write}");

    let ws_edit = mcp.call_tool(
        "workspace_edit",
        serde_json::json!({
            "workspace": "demo",
            "path": "notes/hello.txt",
            "old_text": "status=draft",
            "new_text": "status=ready"
        }),
    );
    assert_eq!(ws_edit["isError"], false, "{ws_edit}");
    assert_eq!(ws_edit["structuredContent"]["replacements"], 1);

    let ws_exec = mcp.call_tool(
        "workspace_exec",
        serde_json::json!({
            "workspace": "demo",
            "command": ["cat", "notes/hello.txt"]
        }),
    );
    assert_eq!(ws_exec["isError"], false, "{ws_exec}");
    assert!(ws_exec["structuredContent"]["stdout"]
        .as_str()
        .unwrap()
        .contains("status=ready"));

    // Static guard blocks sudo.
    let sudo_denied = rpc_call(
        &sock,
        "agent",
        agent_token,
        "workspace.exec",
        serde_json::json!({ "workspace": "demo", "command": ["sudo", "id"] }),
    );
    assert_eq!(
        sudo_denied["error"]["data"]["sm_code"], "policy_denied",
        "{sudo_denied}"
    );

    // OS sandbox blocks writes outside workspace (macOS Seatbelt).
    #[cfg(target_os = "macos")]
    {
        let escape_exec = mcp.call_tool(
            "workspace_exec",
            serde_json::json!({
                "workspace": "demo",
                "script": format!("echo pwned > {}", outside.display())
            }),
        );
        assert_eq!(escape_exec["isError"], false, "{escape_exec}");
        assert_ne!(escape_exec["structuredContent"]["exit_code"], 0);
        assert_eq!(
            escape_exec["structuredContent"]["sandbox_backend"],
            "macos-seatbelt"
        );
        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            "OUTSIDE_SENTINEL_CONTENT\n"
        );
    }

    // Audit log recorded workspace actions without leaking secret plaintext.
    let audit = std::fs::read_to_string(home.join("vault/audit.log")).unwrap();
    assert!(audit.contains("workspace.read"));
    assert!(audit.contains("workspace.edit"));
    assert!(audit.contains("workspace.exec"));
    assert!(!audit.contains(secret_token));
}
