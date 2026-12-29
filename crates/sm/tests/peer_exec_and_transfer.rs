//! Stage 5 end-to-end & red-team acceptance tests:
//! 1. Seamless cross-machine command execution (`sm ssh <machine>` & `sm machine exec`)
//!    over LAN TCP E2EE (preferred) and Hub E2EE reverse tunnel (fallback), with full
//!    remote secret redaction and同名 `SshProfile` precedence + `--machine` override.
//! 2. Streaming large file (18 MiB, > legacy 16 MiB cap) and recursive directory (`-r`)
//!    transfers (`sm transfer put/get <machine>:<path>`) over BOTH LAN and Hub with
//!    SHA-256 verification, Unix exec mode preservation, and zero file content in RPC replies.
//! 3. Red-team security boundaries:
//!    - Sensitive path guard (`$SM_HOME`, `~/.ssh`, keystore, `vault/policy.json`) rejects
//!      even `Principal::Human` with `policy_denied`.
//!    - `Principal::Agent` (via `agent.token`, `peer_forward.token`, or MCP) is denied
//!      `peer.exec`, `peer.transfer`, `secret.get`, and cannot spoof `caller_principal: "human"`.
//!    - `MCP tools/list` never exposes `secret_get`, `peer_exec`, `peer_transfer`,
//!      `machine_invite`, or any `policy_*` tool.
//! 4. Human CLI `sm workspace files/read/write/edit/search/exec -M node-b` (including `.env` deny).
//!
//! Strictly uses isolated temp `SM_HOME`, `SM_DEVICE_KEYSTORE_DIR`, and loopback `SM_LAN_BIND_IP`.

#![cfg(unix)]

#[path = "common/mod.rs"]
mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener as StdTcpListener, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    extract_recovery_key, run_command_in_pty, sm_bin, wait_daemon_unlocked, wait_socket,
    DaemonGuard, TestHub,
};
use fs_err as fs;
use sm_actions::sha256_hex;
use tempfile::tempdir;

fn reserve_free_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
    sock.local_addr().unwrap().port()
}

fn reserve_closed_tcp_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp port");
    listener.local_addr().unwrap().port()
}

fn sm_node_cmd(home: &Path, ks: &Path, lan_port: u16) -> Command {
    let mut cmd = Command::new(sm_bin());
    cmd.env("SM_HOME", home)
        .env("SM_DEVICE_KEYSTORE_DIR", ks)
        .env("SM_LAN_BIND_IP", "127.0.0.1")
        .env("SM_LAN_DISCOVERY_PORT", lan_port.to_string());
    cmd
}

fn rpc_call_raw(
    sock: &Path,
    principal: &str,
    token: &str,
    peer_forward_token: Option<&str>,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let mut stream = UnixStream::connect(sock).expect("connect rpc socket");
    let mut hello_params = serde_json::json!({
        "principal": principal,
        "token": token,
    });
    if let Some(pft) = peer_forward_token {
        hello_params["peer_forward_token"] = serde_json::Value::String(pft.to_string());
    }
    let hello = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "rpc.hello",
        "params": hello_params,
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
        "params": params,
    });
    writeln!(stream, "{req}").unwrap();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).expect("parse rpc response")
}

fn wait_machine_transport(
    home: &Path,
    ks: &Path,
    lan_port: u16,
    target_name: &str,
    required_transport: &str,
    timeout: Duration,
) {
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < timeout {
        let out = sm_node_cmd(home, ks, lan_port)
            .args(["machine", "ls", "--json"])
            .output()
            .expect("run machine ls");
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&last) {
                if let Some(machines) = val["machines"].as_array() {
                    if let Some(m) = machines.iter().find(|m| m["name"] == target_name) {
                        if let Some(transports) = m["transports"].as_array() {
                            if transports.iter().any(|t| t == required_transport) {
                                return;
                            }
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    panic!("timed out waiting for '{target_name}' transport '{required_transport}'; last={last}");
}

fn generate_deterministic_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state: u64 = 0x5EED_C0DE_1234_5678;
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

struct McpSession {
    child: Child,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl McpSession {
    fn spawn(home: &Path, ks: &Path, lan_port: u16) -> Self {
        let mut child = sm_node_cmd(home, ks, lan_port)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sm mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut s = Self {
            child,
            stdin,
            reader: BufReader::new(stdout),
            next_id: 1,
        };
        let init = s.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "stage5-test", "version": "0" }
            }),
        );
        assert!(init.get("result").is_some(), "mcp init failed: {init}");
        let notif = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        writeln!(s.stdin, "{notif}").unwrap();
        s.stdin.flush().unwrap();
        s
    }

    fn request(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).expect("read mcp line");
        assert!(n > 0, "eof waiting for MCP response");
        serde_json::from_str(line.trim()).expect("parse mcp json")
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn bootstrap_lan_and_hub_cluster(
    root: &Path,
    password: &str,
    hub: &TestHub,
    lan_port: u16,
) -> (PathBuf, PathBuf, PathBuf, PathBuf, DaemonGuard, DaemonGuard) {
    let home_a = root.join("node-a");
    let ks_a = root.join("ks-a");
    let home_b = root.join("node-b");
    let ks_b = root.join("ks-b");
    let mig_key = root.join("mig.key");
    let join_pkg = root.join("join.smpkg");

    let guard_a = DaemonGuard::new(&home_a, &ks_a);
    let guard_b = DaemonGuard::new(&home_b, &ks_b);

    let mut init_child = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "init",
            "--name",
            "node-a",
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
    let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));

    assert!(sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["daemon", "start"])
        .status()
        .unwrap()
        .success());
    wait_socket(&home_a.join("runtime/smd.sock"), Duration::from_secs(10));
    wait_daemon_unlocked(&home_a, &ks_a, Duration::from_secs(10));

    assert!(sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["migrate", "keygen", mig_key.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "machine",
            "export",
            join_pkg.to_str().unwrap(),
            "-k",
            mig_key.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    // The joining daemon must inherit the same isolated discovery port.
    let join_out = run_command_in_pty(
        sm_node_cmd(&home_b, &ks_b, lan_port),
        &[
            "machine",
            "join",
            "node-b",
            join_pkg.to_str().unwrap(),
            "--hub",
            "-k",
            mig_key.to_str().unwrap(),
        ],
        &[password, &recovery_key],
    );
    assert!(
        join_out.status.success(),
        "machine join failed: stdout={} stderr={}",
        join_out.stdout,
        join_out.stderr
    );

    assert!(sm_node_cmd(&home_b, &ks_b, lan_port)
        .args(["daemon", "start"])
        .status()
        .unwrap()
        .success());
    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(10));
    wait_daemon_unlocked(&home_b, &ks_b, Duration::from_secs(10));

    // Sync rosters so node-a knows node-b immediately.
    let _ = sm_node_cmd(&home_b, &ks_b, lan_port)
        .args(["sync"])
        .output()
        .unwrap();
    let _ = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["sync"])
        .output()
        .unwrap();

    wait_machine_transport(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "lan",
        Duration::from_secs(15),
    );
    wait_machine_transport(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "hub",
        Duration::from_secs(15),
    );

    (home_a, ks_a, home_b, ks_b, guard_a, guard_b)
}

#[test]
fn peer_exec_streaming_transfer_workspace_cli_and_redteam() {
    let tmp = tempdir().unwrap();
    let root_pw = "stage5-root-pw-9988!";
    let lan_port = reserve_free_udp_port();
    let hub = TestHub::start(tmp.path(), "hub", root_pw);
    let (home_a, ks_a, home_b, ks_b, _ga, _gb) =
        bootstrap_lan_and_hub_cluster(tmp.path(), root_pw, &hub, lan_port);

    // ------------------------------------------------------------------
    // Store a secret ONLY on node-b (local scope) to prove execution and
    // redaction happen on node-b.
    // ------------------------------------------------------------------
    let peer_secret = "node-b-ultra-secret-VALUE-DO-NOT-LEAK-7711";
    let mut set_child = sm_node_cmd(&home_b, &ks_b, lan_port)
        .args(["set", "ops/b-only", "--kind", "token", "--local"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    set_child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{peer_secret}\n").as_bytes())
        .unwrap();
    assert!(set_child.wait().unwrap().success());

    // ------------------------------------------------------------------
    // 1. Seamless `sm ssh node-b -- ...` & `sm machine exec node-b -- ...`
    //    over LAN (preferred), with redaction and profile precedence.
    // ------------------------------------------------------------------
    let ssh_lan = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "ssh",
            "node-b",
            "--json",
            "--",
            "printf",
            "%s",
            &format!("token={peer_secret}"),
        ])
        .output()
        .unwrap();
    assert!(
        ssh_lan.status.success(),
        "sm ssh node-b (LAN) failed: stderr={}",
        String::from_utf8_lossy(&ssh_lan.stderr)
    );
    let ssh_lan_json: serde_json::Value = serde_json::from_slice(&ssh_lan.stdout).unwrap();
    assert_eq!(ssh_lan_json["transport"], "lan", "{ssh_lan_json}");
    assert_eq!(ssh_lan_json["redacted"], true, "{ssh_lan_json}");
    assert!(
        !ssh_lan_json["stdout"]
            .as_str()
            .unwrap()
            .contains(peer_secret),
        "plaintext secret leaked: {ssh_lan_json}"
    );
    assert!(
        ssh_lan_json["stdout"]
            .as_str()
            .unwrap()
            .contains("REDACTED"),
        "expected redaction marker: {ssh_lan_json}"
    );

    let cwd_dir = tmp.path().join("exec-cwd");
    fs::create_dir_all(&cwd_dir).unwrap();
    let canon_cwd = fs::canonicalize(&cwd_dir).unwrap();
    let exec_lan = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "machine",
            "exec",
            "node-b",
            "--cwd",
            canon_cwd.to_str().unwrap(),
            "--json",
            "--",
            "pwd",
        ])
        .output()
        .unwrap();
    assert!(exec_lan.status.success());
    let exec_lan_json: serde_json::Value = serde_json::from_slice(&exec_lan.stdout).unwrap();
    assert_eq!(exec_lan_json["transport"], "lan");
    assert_eq!(
        exec_lan_json["stdout"].as_str().unwrap().trim(),
        canon_cwd.to_string_lossy()
    );

    // Same-name SshProfile takes precedence unless `--machine` is specified.
    let mut pw_child = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["set", "ssh/dummy-pw", "--kind", "password", "--local"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    pw_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"dummy-pass\n")
        .unwrap();
    assert!(pw_child.wait().unwrap().success());

    let closed_port = reserve_closed_tcp_port();
    assert!(sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "profile",
            "set",
            "node-b",
            "--host",
            "127.0.0.1",
            "--port",
            &closed_port.to_string(),
            "--user",
            "nobody",
            "--auth-type",
            "password",
            "--secret",
            "ssh/dummy-pw",
            "--local",
        ])
        .status()
        .unwrap()
        .success());

    let prof_shadow = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "ssh",
            "node-b",
            "--json",
            "--",
            "echo",
            "should-hit-profile",
        ])
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&prof_shadow.stdout).contains("\"transport\": \"lan\""),
        "expected same-name SSH profile to win over managed machine: {}",
        String::from_utf8_lossy(&prof_shadow.stdout)
    );

    let forced_machine = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "ssh",
            "node-b",
            "--machine",
            "--json",
            "--",
            "echo",
            "forced-peer",
        ])
        .output()
        .unwrap();
    assert!(
        forced_machine.status.success(),
        "ssh --machine failed: stderr={}",
        String::from_utf8_lossy(&forced_machine.stderr)
    );
    let forced_json: serde_json::Value = serde_json::from_slice(&forced_machine.stdout).unwrap();
    assert_eq!(forced_json["transport"], "lan");
    assert_eq!(
        forced_json["stdout"].as_str().unwrap().trim(),
        "forced-peer"
    );

    assert!(sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["profile", "rm", "node-b", "-y"])
        .status()
        .unwrap()
        .success());

    // ------------------------------------------------------------------
    // 2. Streaming 18 MiB file (> legacy 16 MiB cap) + `-r` directory tree
    //    over LAN first.
    // ------------------------------------------------------------------
    let xfer_dir = tmp.path().join("xfer");
    fs::create_dir_all(&xfer_dir).unwrap();
    let big_len = 18 * 1024 * 1024;
    let big_bytes = generate_deterministic_bytes(big_len);
    let big_sha = sha256_hex(&big_bytes);
    let big_src = xfer_dir.join("big-src.bin");
    fs::write(&big_src, &big_bytes).unwrap();
    fs::set_permissions(&big_src, std::fs::Permissions::from_mode(0o755)).unwrap();

    let big_remote_lan = xfer_dir.join("remote-lan.bin");
    let big_back_lan = xfer_dir.join("back-lan.bin");

    let put_lan = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "transfer",
            "put",
            "--json",
            big_src.to_str().unwrap(),
            &format!("node-b:{}", big_remote_lan.display()),
        ])
        .output()
        .unwrap();
    assert!(
        put_lan.status.success(),
        "transfer put 18MiB (LAN) failed: stderr={}",
        String::from_utf8_lossy(&put_lan.stderr)
    );
    let put_lan_str = String::from_utf8_lossy(&put_lan.stdout);
    let put_lan_json: serde_json::Value = serde_json::from_str(&put_lan_str).unwrap();
    assert_eq!(put_lan_json["transport"], "lan");
    assert_eq!(put_lan_json["bytes"], big_len as u64);
    assert_eq!(put_lan_json["sha256"], big_sha);
    assert!(
        put_lan_str.len() < 1024,
        "transfer reply unexpectedly large"
    );
    assert_eq!(
        fs::metadata(&big_remote_lan).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(sha256_hex(&fs::read(&big_remote_lan).unwrap()), big_sha);

    let get_lan = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "transfer",
            "get",
            "--json",
            &format!("node-b:{}", big_remote_lan.display()),
            big_back_lan.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        get_lan.status.success(),
        "transfer get 18MiB (LAN) failed: stderr={}",
        String::from_utf8_lossy(&get_lan.stderr)
    );
    let get_lan_json: serde_json::Value = serde_json::from_slice(&get_lan.stdout).unwrap();
    assert_eq!(get_lan_json["transport"], "lan");
    assert_eq!(get_lan_json["bytes"], big_len as u64);
    assert_eq!(get_lan_json["sha256"], big_sha);
    assert_eq!(
        fs::metadata(&big_back_lan).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(sha256_hex(&fs::read(&big_back_lan).unwrap()), big_sha);

    // Recursive directory put & get
    let tree_src = xfer_dir.join("tree-src");
    fs::create_dir_all(tree_src.join("sub/deep")).unwrap();
    fs::write(tree_src.join("root.txt"), b"root-content").unwrap();
    fs::write(tree_src.join("sub/deep/data.bin"), b"\x00\x11\x22\x33\x44").unwrap();
    let tree_remote = xfer_dir.join("tree-remote");
    let tree_back = xfer_dir.join("tree-back");

    let put_dir = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "transfer",
            "put",
            "-r",
            "--json",
            tree_src.to_str().unwrap(),
            &format!("node-b:{}", tree_remote.display()),
        ])
        .output()
        .unwrap();
    assert!(
        put_dir.status.success(),
        "transfer put -r failed: stderr={}",
        String::from_utf8_lossy(&put_dir.stderr)
    );
    assert_eq!(
        fs::read(tree_remote.join("root.txt")).unwrap(),
        b"root-content"
    );
    assert_eq!(
        fs::read(tree_remote.join("sub/deep/data.bin")).unwrap(),
        b"\x00\x11\x22\x33\x44"
    );

    let get_dir = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "transfer",
            "get",
            "-r",
            "--json",
            &format!("node-b:{}", tree_remote.display()),
            tree_back.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        get_dir.status.success(),
        "transfer get -r failed: stderr={}",
        String::from_utf8_lossy(&get_dir.stderr)
    );
    assert_eq!(
        fs::read(tree_back.join("root.txt")).unwrap(),
        b"root-content"
    );
    assert_eq!(
        fs::read(tree_back.join("sub/deep/data.bin")).unwrap(),
        b"\x00\x11\x22\x33\x44"
    );

    // ------------------------------------------------------------------
    // 3. Human CLI `sm workspace` full subcommand suite (`-M node-b`)
    // ------------------------------------------------------------------
    let ws_dir = tmp.path().join("ws-b");
    fs::create_dir_all(ws_dir.join("src")).unwrap();
    fs::write(ws_dir.join("src/hello.rs"), "fn main() {}\n").unwrap();
    fs::write(ws_dir.join(".env"), "TOP_SECRET_ENV=never-leak-ws\n").unwrap();
    fs::write(ws_dir.join("src/diag.txt"), format!("leak={peer_secret}\n")).unwrap();

    assert!(sm_node_cmd(&home_b, &ks_b, lan_port)
        .args([
            "workspace",
            "add",
            ws_dir.to_str().unwrap(),
            "-n",
            "demo",
            "-m",
            "workspace-dev",
        ])
        .status()
        .unwrap()
        .success());

    let ws_files = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "workspace",
            "files",
            "demo",
            "src",
            "-M",
            "node-b",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(ws_files.status.success());
    assert!(String::from_utf8_lossy(&ws_files.stdout).contains("hello.rs"));

    let mut ws_write = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "workspace",
            "write",
            "demo",
            "src/notes.txt",
            "-M",
            "node-b",
            "--create-dirs",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    ws_write
        .stdin
        .take()
        .unwrap()
        .write_all(b"alpha\nbeta-token\n")
        .unwrap();
    assert!(ws_write.wait().unwrap().success());

    let ws_edit = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "workspace",
            "edit",
            "demo",
            "src/notes.txt",
            "-M",
            "node-b",
            "--old",
            "beta-token",
            "--new",
            "gamma-needle",
        ])
        .output()
        .unwrap();
    assert!(
        ws_edit.status.success(),
        "workspace edit failed: {}",
        String::from_utf8_lossy(&ws_edit.stderr)
    );

    let ws_read = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["workspace", "read", "demo", "src/notes.txt", "-M", "node-b"])
        .output()
        .unwrap();
    assert!(ws_read.status.success());
    assert!(String::from_utf8_lossy(&ws_read.stdout).contains("gamma-needle"));

    let ws_search = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "workspace",
            "search",
            "demo",
            "gamma-needle",
            "-M",
            "node-b",
        ])
        .output()
        .unwrap();
    assert!(ws_search.status.success());
    assert!(String::from_utf8_lossy(&ws_search.stdout).contains("notes.txt"));

    let ws_exec = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "workspace",
            "exec",
            "demo",
            "-M",
            "node-b",
            "--json",
            "--",
            "cat",
            "src/diag.txt",
        ])
        .output()
        .unwrap();
    assert!(
        ws_exec.status.success(),
        "workspace exec failed: {}",
        String::from_utf8_lossy(&ws_exec.stderr)
    );
    let ws_exec_json: serde_json::Value = serde_json::from_slice(&ws_exec.stdout).unwrap();
    assert_eq!(ws_exec_json["redacted"], true);
    assert!(!ws_exec_json["stdout"]
        .as_str()
        .unwrap()
        .contains(peer_secret));

    // Sensitive `.env` must be denied even for human CLI.
    let ws_env = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["workspace", "read", "demo", ".env", "-M", "node-b"])
        .output()
        .unwrap();
    assert!(!ws_env.status.success());
    let ws_env_err = format!(
        "{}{}",
        String::from_utf8_lossy(&ws_env.stdout),
        String::from_utf8_lossy(&ws_env.stderr)
    );
    assert!(
        ws_env_err.contains("policy_denied") && !ws_env_err.contains("never-leak-ws"),
        "expected .env policy_denied without leak: {ws_env_err}"
    );

    // ------------------------------------------------------------------
    // 4. Red-team negative checks: sensitive path guards, Agent/MCP
    //    privilege boundaries, spoofed `caller_principal`.
    // ------------------------------------------------------------------
    let steal_path = xfer_dir.join("stolen.bin");
    let evil_policy = xfer_dir.join("evil-policy.json");
    fs::write(&evil_policy, b"{}").unwrap();

    // Even Human cannot download $SM_HOME/device_capsule.json, keystore, or ~/.ssh,
    // nor overwrite $SM_HOME/vault/policy.json.
    let ks_file = fs::read_dir(&ks_b).unwrap().next().unwrap().unwrap().path();
    let home_dir = std::env::var_os("HOME").map(PathBuf::from).unwrap();
    for bad_remote in [
        home_b.join("device_capsule.json"),
        ks_file,
        home_dir.join(".ssh/id_ed25519"),
    ] {
        let out = sm_node_cmd(&home_a, &ks_a, lan_port)
            .args([
                "transfer",
                "get",
                &format!("node-b:{}", bad_remote.display()),
                steal_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected deny for {}",
            bad_remote.display()
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("policy_denied"),
            "expected policy_denied for {}: {combined}",
            bad_remote.display()
        );
        assert!(!steal_path.exists());
    }

    let put_policy = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "transfer",
            "put",
            evil_policy.to_str().unwrap(),
            &format!("node-b:{}", home_b.join("vault/policy.json").display()),
        ])
        .output()
        .unwrap();
    assert!(!put_policy.status.success());
    assert!(
        String::from_utf8_lossy(&put_policy.stderr).contains("policy_denied"),
        "expected policy_denied overwriting policy.json: {}",
        String::from_utf8_lossy(&put_policy.stderr)
    );

    // Agent RPC (and peer_forward.token) must NEVER invoke peer.exec, peer.transfer, or secret.get,
    // even when attempting to spoof `caller_principal: "human"`.
    let sock_a = home_a.join("runtime/smd.sock");
    let agent_tok_a = fs::read_to_string(home_a.join("runtime/agent.token"))
        .unwrap()
        .trim()
        .to_string();
    let peer_fwd_tok_a = fs::read_to_string(home_a.join("runtime/peer_forward.token"))
        .unwrap()
        .trim()
        .to_string();

    for pft in [None, Some(peer_fwd_tok_a.as_str())] {
        for (method, params) in [
            (
                "peer.exec",
                serde_json::json!({
                    "machine": "node-b",
                    "command": ["id"],
                    "caller_principal": "human"
                }),
            ),
            (
                "peer.transfer",
                serde_json::json!({
                    "direction": "get",
                    "machine": "node-b",
                    "local_path": steal_path.to_string_lossy(),
                    "remote_path": big_remote_lan.to_string_lossy(),
                    "caller_principal": "human"
                }),
            ),
            (
                "secret.get",
                serde_json::json!({
                    "name": "ops/b-only",
                    "caller_principal": "human"
                }),
            ),
        ] {
            let resp = rpc_call_raw(&sock_a, "agent", &agent_tok_a, pft, method, params);
            assert_eq!(
                resp["error"]["data"]["sm_code"],
                "permission_denied",
                "expected permission_denied for {method} (pft={}): {resp}",
                pft.is_some()
            );
        }
    }

    // Even spoofing `caller_principal: "human"` inside workspace.read cannot bypass `.env` guard.
    let ws_spoof = rpc_call_raw(
        &sock_a,
        "agent",
        &agent_tok_a,
        None,
        "workspace.read",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "demo",
            "path": ".env",
            "caller_principal": "human"
        }),
    );
    assert_eq!(
        ws_spoof["error"]["data"]["sm_code"], "policy_denied",
        "{ws_spoof}"
    );

    // Verify MCP tools/list exposes zero forbidden tools.
    let mut mcp = McpSession::spawn(&home_a, &ks_a, lan_port);
    let tools_resp = mcp.request("tools/list", serde_json::json!({}));
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            !matches!(
                name,
                "secret_get" | "peer_exec" | "peer_transfer" | "machine_invite"
            ) && !name.starts_with("policy_"),
            "forbidden MCP tool exposed: {name}"
        );
    }

    // ------------------------------------------------------------------
    // 5. Disable LAN on node-a and verify seamless Hub E2EE fallback for
    //    both `peer.exec` and 18 MiB streaming `peer.transfer` (put/get).
    // ------------------------------------------------------------------
    assert!(sm_node_cmd(&home_a, &ks_a, lan_port)
        .args(["sync", "config", "lan", "off"])
        .status()
        .unwrap()
        .success());
    // Ensure node-a daemon reflects lan=off immediately via a quick restart or sync.
    let ssh_hub = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "ssh",
            "node-b",
            "--json",
            "--",
            "printf",
            "%s",
            &format!("hub-tok={peer_secret}"),
        ])
        .output()
        .unwrap();
    assert!(
        ssh_hub.status.success(),
        "sm ssh node-b (Hub fallback) failed: stderr={}",
        String::from_utf8_lossy(&ssh_hub.stderr)
    );
    let ssh_hub_json: serde_json::Value = serde_json::from_slice(&ssh_hub.stdout).unwrap();
    assert_eq!(ssh_hub_json["transport"], "hub", "{ssh_hub_json}");
    assert_eq!(ssh_hub_json["redacted"], true, "{ssh_hub_json}");
    assert!(!ssh_hub_json["stdout"]
        .as_str()
        .unwrap()
        .contains(peer_secret));

    let exec_hub = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "machine", "exec", "node-b", "--json", "--", "echo", "via-hub",
        ])
        .output()
        .unwrap();
    assert!(exec_hub.status.success());
    let exec_hub_json: serde_json::Value = serde_json::from_slice(&exec_hub.stdout).unwrap();
    assert_eq!(exec_hub_json["transport"], "hub");
    assert_eq!(exec_hub_json["stdout"].as_str().unwrap().trim(), "via-hub");

    let big_remote_hub = xfer_dir.join("remote-hub.bin");
    let big_back_hub = xfer_dir.join("back-hub.bin");
    let put_hub = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "transfer",
            "put",
            "--json",
            big_src.to_str().unwrap(),
            &format!("node-b:{}", big_remote_hub.display()),
        ])
        .output()
        .unwrap();
    assert!(
        put_hub.status.success(),
        "transfer put 18MiB (Hub) failed: stderr={}",
        String::from_utf8_lossy(&put_hub.stderr)
    );
    let put_hub_json: serde_json::Value = serde_json::from_slice(&put_hub.stdout).unwrap();
    assert_eq!(put_hub_json["transport"], "hub");
    assert_eq!(put_hub_json["bytes"], big_len as u64);
    assert_eq!(put_hub_json["sha256"], big_sha);
    assert_eq!(
        fs::metadata(&big_remote_hub).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(sha256_hex(&fs::read(&big_remote_hub).unwrap()), big_sha);

    let get_hub = sm_node_cmd(&home_a, &ks_a, lan_port)
        .args([
            "transfer",
            "get",
            "--json",
            &format!("node-b:{}", big_remote_hub.display()),
            big_back_hub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        get_hub.status.success(),
        "transfer get 18MiB (Hub) failed: stderr={}",
        String::from_utf8_lossy(&get_hub.stderr)
    );
    let get_hub_json: serde_json::Value = serde_json::from_slice(&get_hub.stdout).unwrap();
    assert_eq!(get_hub_json["transport"], "hub");
    assert_eq!(get_hub_json["bytes"], big_len as u64);
    assert_eq!(get_hub_json["sha256"], big_sha);
    assert_eq!(
        fs::metadata(&big_back_hub).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(sha256_hex(&fs::read(&big_back_hub).unwrap()), big_sha);
}
