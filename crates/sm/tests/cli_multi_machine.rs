//! End-to-end integration tests for multi-machine sync, cross-machine workspace sandbox,
//! metadata descriptions, MCP tools, and `via_machine` external relay.

#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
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

fn write_executable(path: &Path, script: &str) {
    std::fs::write(path, script).unwrap();
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(path, perms).unwrap();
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
        .args([
            "workspace",
            "add",
            home.to_str().unwrap(),
            "--name",
            "bad-sm",
        ])
        .assert()
        .failure();

    // Human registers demo workspace.
    sm_cmd()
        .env("SM_HOME", &home)
        .args([
            "workspace",
            "add",
            repo.to_str().unwrap(),
            "--name",
            "demo",
            "--mode",
            "workspace-dev",
            "--desc",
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

#[test]
fn two_nodes_direct_sync_remote_workspace_and_via_machine_end_to_end() {
    let dir = tempdir().unwrap();
    let home_a = dir.path().join("node-a-home");
    let home_b = dir.path().join("node-b-home");
    let ws_b_dir = dir.path().join("node-b-repo");
    let ext_c_root = dir.path().join("ext-c-fs");
    let ext_c_log = dir.path().join("ext-c-calls.log");
    let fake_bin = dir.path().join("fake-bin");
    std::fs::create_dir_all(&ws_b_dir).unwrap();
    std::fs::create_dir_all(ext_c_root.join("data")).unwrap();
    std::fs::create_dir_all(&fake_bin).unwrap();
    std::fs::write(
        ws_b_dir.join("app.py"),
        "VERSION = 1\nNAME = 'node-b-app'\n",
    )
    .unwrap();
    std::fs::write(
        ext_c_root.join("data/from_c.bin"),
        "REMOTE_PAYLOAD_FROM_C_42\n",
    )
    .unwrap();

    // Fake OpenSSH router:
    // - host `node-b.local` routes directly into Node B's real `sm peer-rpc` with SM_HOME=home_b.
    // - host `ext-c.example` simulates an internal external server ONLY reachable from Node B!
    let fake_ssh = fake_bin.join("fake-ssh");
    let fake_scp = fake_bin.join("fake-scp");
    let sm_exe = sm_bin();

    write_executable(
        &fake_ssh,
        &format!(
            r#"#!/bin/sh
set -eu
HOME_A="{home_a}"
HOME_B="{home_b}"
EXT_LOG="{ext_log}"
DEST=""
REMOTE_CMD=""
# Parse ssh options to extract destination and trailing remote command
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o|-p|-i|-F|-J|-l|-c|-b|-E|-I|-L|-m|-O|-Q|-R|-S|-W|-w)
      shift 2
      ;;
    -*)
      shift 1
      ;;
    *)
      if [ -z "$DEST" ]; then
        DEST="$1"
        shift 1
      else
        REMOTE_CMD="$*"
        break
      fi
      ;;
  esac
done
HOST="${{DEST#*@}}"
if [ "$HOST" = "node-b.local" ]; then
  export SM_HOME="$HOME_B"
  export SM_TEST_CALLER="node-b"
  exec /bin/sh -c "$REMOTE_CMD"
elif [ "$HOST" = "ext-c.example" ]; then
  CALLER="${{SM_TEST_CALLER:-node-a}}"
  printf '%s:%s\n' "$CALLER" "$REMOTE_CMD" >> "$EXT_LOG"
  if [ "$CALLER" != "node-b" ]; then
    echo "network unreachable: ext-c.example is only reachable via node-b" >&2
    exit 255
  fi
  printf 'EXT_C_VIA_%s:' "$CALLER"
  exec /bin/sh -c "$REMOTE_CMD"
else
  echo "fake-ssh: unknown host $HOST" >&2
  exit 255
fi
"#,
            home_a = home_a.display(),
            home_b = home_b.display(),
            ext_log = ext_c_log.display(),
        ),
    );

    write_executable(
        &fake_scp,
        &format!(
            r#"#!/bin/sh
set -eu
EXT_ROOT="{ext_root}"
EXT_LOG="{ext_log}"
REC=0
SSH_CFG=""
SRC=""
DST=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -F)
      SSH_CFG="$2"
      shift 2
      ;;
    -o|-P|-i|-J|-l|-c|-S)
      shift 2
      ;;
    -r)
      REC=1
      shift 1
      ;;
    -*)
      shift 1
      ;;
    *)
      if [ -z "$SRC" ]; then
        SRC="$1"
      else
        DST="$1"
      fi
      shift 1
      ;;
  esac
done

resolve_host() {{
  spec_host="$1"
  if [ "$spec_host" = "sm-target" ] && [ -n "$SSH_CFG" ] && [ -f "$SSH_CFG" ]; then
    awk '$1 == "HostName" {{ h = $2 }} END {{ print h }}' "$SSH_CFG"
  else
    printf '%s' "${{spec_host#*@}}"
  fi
}}

map_spec() {{
  spec="$1"
  case "$spec" in
    *:*)
      raw_host="${{spec%%:*}}"
      raw_path="${{spec#*:}}"
      host="$(resolve_host "$raw_host")"
      if [ "$host" = "node-b.local" ]; then
        printf '%s' "$raw_path"
      elif [ "$host" = "ext-c.example" ]; then
        CALLER="${{SM_TEST_CALLER:-node-a}}"
        printf 'scp:%s:%s\n' "$CALLER" "$spec" >> "$EXT_LOG"
        if [ "$CALLER" != "node-b" ]; then
          echo "scp unreachable: ext-c.example only reachable from node-b" >&2
          exit 1
        fi
        rel="${{raw_path#/}}"
        printf '%s/%s' "$EXT_ROOT" "$rel"
      else
        echo "fake-scp: unknown host $host" >&2
        exit 1
      fi
      ;;
    *)
      printf '%s' "$spec"
      ;;
  esac
}}

REAL_SRC="$(map_spec "$SRC")"
REAL_DST="$(map_spec "$DST")"
mkdir -p "$(dirname "$REAL_DST")"
if [ "$REC" -eq 1 ]; then
  cp -R "$REAL_SRC" "$REAL_DST"
else
  cp "$REAL_SRC" "$REAL_DST"
fi
"#,
            ext_root = ext_c_root.display(),
            ext_log = ext_c_log.display(),
        ),
    );

    let _guard_a = DaemonGuard::new(&home_a);
    let _guard_b = DaemonGuard::new(&home_b);

    // 1. Initialize Node A vault, secrets, profile (with via_machine=node-b), and cluster identity.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "shared-vault-pass")
        .arg("init")
        .assert()
        .success();

    let ext_c_pass = "EXT_C_SECRET_PASSWORD_333";
    let only_a_val = "ONLY_ON_A_TOKEN_111";
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_NO_DAEMON", "1")
        .args([
            "set",
            "ssh/ext-c",
            "--kind",
            "password",
            "--desc",
            "External target C password",
        ])
        .write_stdin(ext_c_pass)
        .assert()
        .success();

    // Export package v2 from Node A so Node B shares the exact same vault master key.
    let mig_key_file = dir.path().join("mig.key");
    let mig_pkg_file = dir.path().join("vault.smpkg");
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["migrate", "keygen", mig_key_file.to_str().unwrap()])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "migrate",
            "export",
            mig_pkg_file.to_str().unwrap(),
            "--migration-key-file",
            mig_key_file.to_str().unwrap(),
        ])
        .assert()
        .success();

    // Initialize cluster on Node A and export cluster key to 0600 file.
    let cluster_key_file = dir.path().join("cluster.key");
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_NO_DAEMON", "1")
        .args([
            "machine",
            "init",
            "--name",
            "node-a",
            "--desc",
            "Primary workstation A",
            "--cluster-key-out",
            cluster_key_file.to_str().unwrap(),
        ])
        .assert()
        .success();

    // Bootstrap Node B in one command using `join-init --migrate-package --cluster-key-file`.
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args([
            "machine",
            "join-init",
            "--name",
            "node-b",
            "--cluster-key-file",
            cluster_key_file.to_str().unwrap(),
            "--migrate-package",
            mig_pkg_file.to_str().unwrap(),
            "--migration-key-file",
            mig_key_file.to_str().unwrap(),
            "--host",
            "node-b.local",
            "--port",
            "22",
            "--user",
            "dev",
            "--remote-sm-bin",
            sm_exe.to_str().unwrap(),
            "--desc",
            "Intranet dev box B",
        ])
        .assert()
        .success();

    // Start both daemons with SM_SSH_BIN / SM_SCP_BIN pointing at our fake OpenSSH router.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_SSH_BIN", &fake_ssh)
        .env("SM_SCP_BIN", &fake_scp)
        .env("SM_TEST_CALLER", "node-a")
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_a.join("runtime/smd.sock"), Duration::from_secs(8));

    sm_cmd()
        .env("SM_HOME", &home_b)
        .env("SM_SSH_BIN", &fake_ssh)
        .env("SM_SCP_BIN", &fake_scp)
        .env("SM_TEST_CALLER", "node-b")
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(8));

    // Unlock both vaults independently.
    for home in [&home_a, &home_b] {
        sm_cmd()
            .env("SM_HOME", home)
            .env("SM_PASSWORD", "shared-vault-pass")
            .arg("unlock")
            .assert()
            .success();
    }

    // On Node A: create secret only-on-a, profile ext-c (via node-b), and register node-b peer endpoint.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "set",
            "secret/only-on-a",
            "--kind",
            "token",
            "--desc",
            "Created on Node A",
        ])
        .write_stdin(only_a_val)
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "profile",
            "set",
            "ext-c",
            "--host",
            "ext-c.example",
            "--user",
            "ops",
            "--auth-type",
            "password",
            "--secret",
            "ssh/ext-c",
            "--desc",
            "External server C via Node B",
            "--via",
            "node-b",
        ])
        .assert()
        .success();

    // Read Node B's machine_id so Node A registers the exact same machine_id before first sync.
    let b_list_out = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["machine", "list", "--json"])
        .output()
        .unwrap();
    let b_list_json: serde_json::Value = serde_json::from_slice(&b_list_out.stdout).unwrap();
    let node_b_id = b_list_json["local_machine_id"]
        .as_str()
        .unwrap()
        .to_string();

    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "machine",
            "set",
            "node-b",
            "--machine-id",
            &node_b_id,
            "--host",
            "node-b.local",
            "--port",
            "22",
            "--user",
            "dev",
            "--remote-sm-bin",
            sm_exe.to_str().unwrap(),
            "--desc",
            "Intranet dev box B",
        ])
        .assert()
        .success();

    // Configure sync.json on Node A via `sm sync config`.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "config", "--direct-enabled", "true", "--json"])
        .assert()
        .success();

    // On Node B: create secret only-on-b and authorize workspace `repo-b`.
    let only_b_val = "ONLY_ON_B_TOKEN_222";
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args([
            "set",
            "secret/only-on-b",
            "--kind",
            "token",
            "--desc",
            "Created on Node B",
        ])
        .write_stdin(only_b_val)
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args([
            "workspace",
            "add",
            ws_b_dir.to_str().unwrap(),
            "--name",
            "repo-b",
            "--mode",
            "workspace-dev",
            "--desc",
            "Code repo on Node B",
        ])
        .assert()
        .success();

    // === PART A: Bidirectional ciphertext sync EVEN WHILE BOTH VAULTS ARE LOCKED ===
    sm_cmd()
        .env("SM_HOME", &home_a)
        .arg("lock")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_b)
        .arg("lock")
        .assert()
        .success();

    let sync_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "--peer", "node-b", "--json"])
        .output()
        .unwrap();
    assert!(
        sync_out.status.success(),
        "locked sync failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_out.stdout),
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_json: serde_json::Value = serde_json::from_slice(&sync_out.stdout).unwrap();
    assert_eq!(sync_json["ok"], true, "{sync_json}");
    assert_eq!(sync_json["reports"][0]["local_merged"]["secrets_added"], 1);
    assert_eq!(sync_json["reports"][0]["remote_merged"]["secrets_added"], 1);
    assert_eq!(
        sync_json["reports"][0]["remote_merged"]["profiles_added"],
        1
    );

    // While Node B is still locked, relaying use.ssh to Node B MUST return `locked`!
    let sock_a = home_a.join("runtime/smd.sock");
    let agent_token_a = std::fs::read_to_string(home_a.join("runtime/agent.token")).unwrap();
    let agent_token_a = agent_token_a.trim();
    let locked_via = rpc_call(
        &sock_a,
        "agent",
        agent_token_a,
        "use.ssh",
        serde_json::json!({
            "profile": "ext-c",
            "command": ["echo", "should-fail-locked"]
        }),
    );
    assert_eq!(
        locked_via["error"]["data"]["sm_code"], "locked",
        "locked peer must return locked error: {locked_via}"
    );

    // Unlock both nodes independently and verify decrypted synced secrets match.
    for home in [&home_a, &home_b] {
        sm_cmd()
            .env("SM_HOME", home)
            .env("SM_PASSWORD", "shared-vault-pass")
            .arg("unlock")
            .assert()
            .success();
    }
    let got_on_a = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["get", "secret/only-on-b"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&got_on_a.stdout), only_b_val);

    let got_on_b = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["get", "secret/only-on-a"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&got_on_b.stdout), only_a_val);

    // Tombstone propagation: delete secret/only-on-b on A and re-sync -> deleted on B.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["rm", "secret/only-on-b"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "--json"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["get", "secret/only-on-b"])
        .assert()
        .failure();

    // === PART B: Cross-machine workspace_read / edit / exec from Node A -> Node B ===
    let mut mcp_a = McpSession::spawn(&home_a, &[]);
    let machines_res = mcp_a.call_tool("machine_list", serde_json::json!({}));
    assert_eq!(machines_res["isError"], false, "{machines_res}");
    assert!(machines_res.to_string().contains("node-b"));
    assert!(!machines_res.to_string().contains("cluster_key"));

    let remote_ws_list =
        mcp_a.call_tool("workspace_list", serde_json::json!({ "machine": "node-b" }));
    assert_eq!(remote_ws_list["isError"], false, "{remote_ws_list}");
    assert_eq!(
        remote_ws_list["structuredContent"]["workspaces"][0]["name"],
        "repo-b"
    );

    let remote_read = mcp_a.call_tool(
        "workspace_read",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "repo-b",
            "path": "app.py"
        }),
    );
    assert_eq!(remote_read["isError"], false, "{remote_read}");
    assert!(remote_read["structuredContent"]["content"]
        .as_str()
        .unwrap()
        .contains("VERSION = 1"));

    let remote_edit = mcp_a.call_tool(
        "workspace_edit",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "repo-b",
            "path": "app.py",
            "old_text": "VERSION = 1",
            "new_text": "VERSION = 2"
        }),
    );
    assert_eq!(remote_edit["isError"], false, "{remote_edit}");
    assert_eq!(remote_edit["structuredContent"]["replacements"], 1);
    assert!(std::fs::read_to_string(ws_b_dir.join("app.py"))
        .unwrap()
        .contains("VERSION = 2"));

    let remote_exec = mcp_a.call_tool(
        "workspace_exec",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "repo-b",
            "command": ["cat", "app.py"]
        }),
    );
    assert_eq!(remote_exec["isError"], false, "{remote_exec}");
    assert!(remote_exec["structuredContent"]["stdout"]
        .as_str()
        .unwrap()
        .contains("VERSION = 2"));

    // Security check: direct invocation of `sm peer-rpc` with privileged `secret.get` MUST be denied.
    let mut peer_child = Command::new(&sm_exe)
        .env("SM_HOME", &home_b)
        .arg("peer-rpc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    peer_child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"op":"peer_rpc","method":"secret.get","params":{"name":"secret/only-on-a"}}"#,
        )
        .unwrap();
    let peer_out = peer_child.wait_with_output().unwrap();
    let peer_json: serde_json::Value = serde_json::from_slice(&peer_out.stdout).unwrap();
    assert_eq!(peer_json["ok"], false, "{peer_json}");
    assert_eq!(peer_json["error"]["code"], "permission_denied");
    assert!(!peer_json.to_string().contains(only_a_val));

    // === PART C: External target C relay (`via_machine = "node-b"`) for SSH, Transfer, HTTP & Anti-Loop ===

    // C1. SSH via profile default `via_machine = "node-b"` succeeds and reaches ext-c via Node B.
    let ssh_via_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["ssh", "ext-c", "--json", "--", "echo", "hello-ext-c"])
        .output()
        .unwrap();
    assert!(
        ssh_via_out.status.success(),
        "ssh via node-b failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ssh_via_out.stdout),
        String::from_utf8_lossy(&ssh_via_out.stderr)
    );
    let ssh_via_json: serde_json::Value = serde_json::from_slice(&ssh_via_out.stdout).unwrap();
    assert_eq!(ssh_via_json["exit_code"], 0, "{ssh_via_json}");
    assert!(
        ssh_via_json["stdout"]
            .as_str()
            .unwrap()
            .contains("EXT_C_VIA_node-b:hello-ext-c"),
        "{ssh_via_json}"
    );
    assert!(!ssh_via_json.to_string().contains(ext_c_pass));

    // C2. Explicit `--via local` forces direct execution on A, which fails because ext-c is unreachable from A.
    let ssh_direct_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "ssh", "ext-c", "--via", "local", "--json", "--", "echo", "direct",
        ])
        .output()
        .unwrap();
    let ssh_direct_json: serde_json::Value =
        serde_json::from_slice(&ssh_direct_out.stdout).unwrap();
    assert_ne!(ssh_direct_json["exit_code"], 0, "{ssh_direct_json}");

    // C3. Transfer PUT via Node B -> ext-c (no file body in RPC, Node B staging dir cleaned up).
    let upload_src = dir.path().join("upload-from-a.bin");
    let upload_body = "UPLOAD_BODY_SECRET_FREE_ARTIFACT_777\n";
    std::fs::write(&upload_src, upload_body).unwrap();
    let put_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "transfer",
            "put",
            "-p",
            "ext-c",
            "--local",
            upload_src.to_str().unwrap(),
            "--remote",
            "/data/uploaded.bin",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        put_out.status.success(),
        "transfer put via node-b failed: stdout={} stderr={}",
        String::from_utf8_lossy(&put_out.stdout),
        String::from_utf8_lossy(&put_out.stderr)
    );
    let put_json: serde_json::Value = serde_json::from_slice(&put_out.stdout).unwrap();
    assert_eq!(put_json["exit_code"], 0, "{put_json}");
    assert_eq!(put_json["bytes"], upload_body.len() as u64);
    assert!(!put_json
        .to_string()
        .contains("UPLOAD_BODY_SECRET_FREE_ARTIFACT_777"));
    assert_eq!(
        std::fs::read_to_string(ext_c_root.join("data/uploaded.bin")).unwrap(),
        upload_body
    );

    // C4. Transfer GET via Node B <- ext-c.
    let download_dst = dir.path().join("downloaded-on-a.bin");
    let get_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "transfer",
            "get",
            "-p",
            "ext-c",
            "--local",
            download_dst.to_str().unwrap(),
            "--remote",
            "/data/from_c.bin",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        get_out.status.success(),
        "transfer get via node-b failed: stdout={} stderr={}",
        String::from_utf8_lossy(&get_out.stdout),
        String::from_utf8_lossy(&get_out.stderr)
    );
    let get_json: serde_json::Value = serde_json::from_slice(&get_out.stdout).unwrap();
    assert_eq!(get_json["exit_code"], 0, "{get_json}");
    assert!(!get_json.to_string().contains("REMOTE_PAYLOAD_FROM_C_42"));
    assert_eq!(
        std::fs::read_to_string(&download_dst).unwrap(),
        "REMOTE_PAYLOAD_FROM_C_42\n"
    );

    // Assert Node B's transfer-stage directory has ZERO leftover files/subdirs!
    let stage_root_b = home_b.join("runtime/transfer-stage");
    if stage_root_b.is_dir() {
        let leftovers: Vec<_> = std::fs::read_dir(&stage_root_b)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftovers.is_empty(),
            "Node B transfer-stage must be empty after relay, found: {leftovers:?}"
        );
    }

    // C5. HTTP relay via Node B: template expanded on Node B and redacted in response.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let http_server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            let auth_seen = req_text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .unwrap_or("")
                .to_string();
            let body = format!("echoed={auth_seen}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let http_via = mcp_a.call_tool(
        "use_http",
        serde_json::json!({
            "method": "GET",
            "url": format!("http://127.0.0.1:{port}/check"),
            "headers": { "Authorization": "Bearer {{secret:secret/only-on-a}}" },
            "via": "node-b"
        }),
    );
    http_server.join().unwrap();
    assert_eq!(http_via["isError"], false, "{http_via}");
    assert_eq!(http_via["structuredContent"]["status"], 200);
    assert_eq!(http_via["structuredContent"]["redacted"], true);
    assert!(!http_via.to_string().contains(only_a_val));
    assert!(http_via["structuredContent"]["body"]
        .as_str()
        .unwrap()
        .contains("***REDACTED***"));

    // C6. Anti-loop guard (max_hops = 1): a forwarded request must never re-forward to another machine.
    let sock_b = home_b.join("runtime/smd.sock");
    let agent_token_b = std::fs::read_to_string(home_b.join("runtime/agent.token")).unwrap();
    let loop_resp = rpc_call(
        &sock_b,
        "agent",
        agent_token_b.trim(),
        "use.ssh",
        serde_json::json!({
            "profile": "ext-c",
            "via": "node-a",
            "forwarded_via": true,
            "command": ["echo", "loop"]
        }),
    );
    assert_eq!(
        loop_resp["error"]["data"]["sm_code"], "policy_denied",
        "multi-hop relay must be blocked: {loop_resp}"
    );
}
