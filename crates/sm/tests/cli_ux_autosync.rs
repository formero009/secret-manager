//! End-to-end integration tests for:
//! 1. Single-file cluster onboarding (`sm machine export-join` + `sm machine join`),
//!    background debounced auto-sync (`auto_sync_on_change = true`), Agent MCP
//!    `sync_now` / `sync_status`, `--auto-sync false` toggle, and retired-machine
//!    remote bundle GC (`pruned_bundles`).
//! 2. Cross-lineage vault protection (`vault lineage mismatch`): a peer initialized
//!    with an independent `sm init` (distinct master key) that forcefully reuses
//!    `cluster.key` must be blocked from merging undecryptable foreign entries.
//!
//! All tests use isolated `tempfile::TempDir` roots and clean up every spawned
//! `sm daemon` and `sm hub run` subprocess via RAII guards.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::tempdir;

fn sm_cmd() -> assert_cmd::Command {
    cargo_bin_cmd!("sm")
}

fn sm_bin() -> PathBuf {
    assert_cmd::cargo::cargo_bin!("sm").to_path_buf()
}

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

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn reserve_free_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn wait_tcp_ready(addr: &str, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if StdTcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("TCP listener not ready at {addr}");
}

fn wait_hub_online(home: &Path, expected_names: &[&str], timeout: Duration) -> serde_json::Value {
    let start = Instant::now();
    let mut last = serde_json::Value::Null;
    while start.elapsed() < timeout {
        let out = sm_cmd()
            .env("SM_HOME", home)
            .args(["hub", "online", "--json"])
            .output()
            .expect("sm hub online");
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                let peers = v["peers"].as_array().cloned().unwrap_or_default();
                let all_present = expected_names
                    .iter()
                    .all(|name| peers.iter().any(|p| p["machine_name"] == *name));
                if v["tunnel_connected"] == true && all_present {
                    return v;
                }
                last = v;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for hub peers {expected_names:?}; last={last}");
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
    child: Child,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl McpSession {
    fn spawn(home: &Path) -> Self {
        let mut child = Command::new(sm_bin())
            .env("SM_HOME", home)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sm mcp");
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
                "clientInfo": { "name": "ux-autosync-test", "version": "0" }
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
fn single_file_join_auto_sync_mcp_sync_now_and_retired_gc() {
    let dir = tempdir().unwrap();
    let password = "ux-autosync-pass-2026";

    // 1. Start real `sm hub run` subprocess (v2 mutual auth + full-connection AEAD).
    let token_file = dir.path().join("hub.token");
    sm_cmd()
        .args(["hub", "keygen", token_file.to_str().unwrap()])
        .assert()
        .success();
    let hub_token = std::fs::read_to_string(&token_file)
        .unwrap()
        .trim()
        .to_string();

    let hub_port = reserve_free_port();
    let hub_addr = format!("127.0.0.1:{hub_port}");
    let hub_url = format!("smhub://{hub_addr}");
    let hub_data = dir.path().join("hub-data");
    let _hub_guard = ChildGuard::new(
        Command::new(sm_bin())
            .args([
                "hub",
                "run",
                "--listen",
                &hub_addr,
                "--data-dir",
                hub_data.to_str().unwrap(),
                "--token-file",
                token_file.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sm hub run"),
    );
    wait_tcp_ready(&hub_addr, Duration::from_secs(5));

    // 2. Initialize Node A, configure Hub sync, and export a single-file join package.
    let home_a = dir.path().join("node-a");
    let home_b = dir.path().join("node-b");
    let _guard_a = DaemonGuard::new(&home_a);
    let _guard_b = DaemonGuard::new(&home_b);

    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_PASSWORD", password)
        .arg("init")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_PASSWORD", password)
        .arg("unlock")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["machine", "init", "node-a", "--hub"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["set", "hub/token", "--kind", "token"])
        .write_stdin(hub_token.clone())
        .assert()
        .success();

    let cfg_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "sync",
            "config",
            "hub",
            "--enable",
            "--url",
            &hub_url,
            "--token-secret",
            "hub/token",
        ])
        .output()
        .unwrap();
    assert!(cfg_out.status.success());
    let cfg_stdout = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(
        cfg_stdout.contains("auto_sync_on_change: true"),
        "sync config should display auto_sync_on_change: {cfg_stdout}"
    );

    let status_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "status"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("auto_sync_on_change: true"),
        "sync status should display auto_sync_on_change: {status_stdout}"
    );

    let mig_key = dir.path().join("mig.key");
    let join_pkg = dir.path().join("join.smpkg");
    sm_cmd()
        .args(["migrate", "keygen", mig_key.to_str().unwrap()])
        .assert()
        .success();

    // Non-TTY export without --key-file must be rejected.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["machine", "export", join_pkg.to_str().unwrap()])
        .assert()
        .failure();
    assert!(!join_pkg.exists());

    // Export single-file join package with --key-file.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "machine",
            "export",
            join_pkg.to_str().unwrap(),
            "-k",
            mig_key.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert!(join_pkg.is_file());

    // 3. Node B joins with ONE command using only join.smpkg + mig.key, then unlocks.
    let join_out = sm_cmd()
        .env("SM_HOME", &home_b)
        .args([
            "machine",
            "join",
            "node-b",
            join_pkg.to_str().unwrap(),
            "--hub",
            "-d",
            "Joined via single package",
            "-k",
            mig_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        join_out.status.success(),
        "sm machine join failed: stdout={} stderr={}",
        String::from_utf8_lossy(&join_out.stdout),
        String::from_utf8_lossy(&join_out.stderr)
    );
    let join_text = String::from_utf8_lossy(&join_out.stdout);
    assert!(join_text.contains("node-b"), "{join_text}");
    assert!(join_text.contains("sm unlock"), "{join_text}");
    assert!(
        !home_b.join("vault/.cluster_join.json").exists(),
        "staging bootstrap credentials must be wiped after join"
    );

    sm_cmd()
        .env("SM_HOME", &home_b)
        .env("SM_PASSWORD", password)
        .arg("unlock")
        .assert()
        .success();

    // Both nodes connect automatically to the Hub over v2 mutual-auth AEAD tunnels.
    let online = wait_hub_online(&home_a, &["node-a", "node-b"], Duration::from_secs(8));
    let node_b_id = online["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["machine_name"] == "node-b")
        .unwrap()["machine_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Write `auto/key` on Node A WITHOUT running `sm sync` manually!
    let auto_secret_val = "AUTO_SYNCED_SECRET_VALUE_981234";
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "set",
            "auto/key",
            "--kind",
            "token",
            "--desc",
            "Pushed automatically by daemon auto-sync",
        ])
        .write_stdin(auto_secret_val)
        .assert()
        .success();

    // 5. On Node B, connect as MCP Agent: verify `sync_status`, pull via `sync_now`,
    //    and observe `auto/key` in `secret_list` (with zero plaintext exposure).
    let mut mcp_b = McpSession::spawn(&home_b);

    let mcp_status = mcp_b.call_tool("sync_status", serde_json::json!({}));
    assert_eq!(mcp_status["isError"], false, "{mcp_status}");
    assert_eq!(
        mcp_status["structuredContent"]["auto_sync_on_change"], true,
        "{mcp_status}"
    );
    assert_eq!(
        mcp_status["structuredContent"]["hub_enabled"], true,
        "{mcp_status}"
    );
    assert!(!mcp_status.to_string().contains(&hub_token));

    // Poll `sync_now` via MCP until Node A's debounced auto-sync has pushed to the Hub
    // and Node B's agent pull merges `auto/key`.
    let start = Instant::now();
    let mut synced = false;
    while start.elapsed() < Duration::from_secs(8) {
        let sync_res = mcp_b.call_tool("sync_now", serde_json::json!({}));
        assert_eq!(sync_res["isError"], false, "{sync_res}");
        assert!(
            !sync_res.to_string().contains(auto_secret_val),
            "sync_now must never leak secret plaintext"
        );
        assert!(
            !sync_res.to_string().contains(&hub_token),
            "sync_now must never leak hub token"
        );

        let list_res = mcp_b.call_tool("secret_list", serde_json::json!({}));
        assert_eq!(list_res["isError"], false, "{list_res}");
        assert!(!list_res.to_string().contains(auto_secret_val));
        let entries = list_res["structuredContent"]["entries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if entries.iter().any(|e| {
            e["name"] == "auto/key"
                && e["description"] == "Pushed automatically by daemon auto-sync"
        }) {
            synced = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    assert!(
        synced,
        "Node B MCP agent did not receive auto/key pushed by Node A's background auto-sync"
    );

    // Agent still cannot read secret plaintext.
    let denied_get = mcp_b.call_tool("secret_get", serde_json::json!({ "name": "auto/key" }));
    assert_eq!(denied_get["isError"], true);

    // Human on Node B verifies the decrypted plaintext matches exactly.
    let got_on_b = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["get", "auto/key"])
        .output()
        .unwrap();
    assert!(got_on_b.status.success());
    assert_eq!(String::from_utf8_lossy(&got_on_b.stdout), auto_secret_val);

    // 6. Verify `--auto-sync false` toggle and retired-machine remote bundle GC (`pruned_bundles`).
    // First ensure Node B's bundle is uploaded on Hub (already done by `sync_now`), then take
    // Node B offline (Hub only GC-prunes bundles for offline retired machines), disable auto-sync
    // on Node A, retire `node-b`, and run `sm sync --json` to observe `pruned_bundles`.
    drop(mcp_b);
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["daemon", "stop"])
        .assert()
        .success();

    // Wait until Hub observes `node-b` offline before retiring & pruning.
    let offline_deadline = Instant::now();
    while offline_deadline.elapsed() < Duration::from_secs(5) {
        let out = sm_cmd()
            .env("SM_HOME", &home_a)
            .args(["hub", "online", "--json"])
            .output()
            .unwrap();
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                let still_online = v["peers"]
                    .as_array()
                    .is_some_and(|peers| peers.iter().any(|p| p["machine_name"] == "node-b"));
                if !still_online {
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(80));
    }

    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();
    let status_off = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "status", "--json"])
        .output()
        .unwrap();
    assert!(status_off.status.success());
    let status_off_json: serde_json::Value = serde_json::from_slice(&status_off.stdout).unwrap();
    assert_eq!(status_off_json["auto_sync_on_change"], false);

    // Pull node-b into Node A's roster first, then retire node-b and sync to trigger Hub GC.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .arg("sync")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["machine", "rm", "node-b"])
        .assert()
        .success();

    let gc_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(gc_out.status.success());
    let gc_json: serde_json::Value = serde_json::from_slice(&gc_out.stdout).unwrap();
    assert_eq!(gc_json["ok"], true, "{gc_json}");
    let pruned = gc_json["reports"][0]["pruned_bundles"]
        .as_array()
        .expect("hub sync report should expose pruned_bundles");
    assert!(
        pruned.iter().any(|id| id == &node_b_id),
        "expected retired node-b ({node_b_id}) to be pruned on Hub: {gc_json}"
    );
}

#[test]
fn foreign_vault_lineage_mismatch_blocks_sync_pollution() {
    let dir = tempdir().unwrap();

    // Start real `sm hub run` subprocess as the shared blind store.
    let token_file = dir.path().join("hub-lineage.token");
    sm_cmd()
        .args(["hub", "keygen", token_file.to_str().unwrap()])
        .assert()
        .success();
    let hub_token = std::fs::read_to_string(&token_file)
        .unwrap()
        .trim()
        .to_string();
    let hub_port = reserve_free_port();
    let hub_addr = format!("127.0.0.1:{hub_port}");
    let hub_url = format!("smhub://{hub_addr}");
    let hub_data = dir.path().join("hub-lineage-data");
    let _hub_guard = ChildGuard::new(
        Command::new(sm_bin())
            .args([
                "hub",
                "run",
                "--listen",
                &hub_addr,
                "--data-dir",
                hub_data.to_str().unwrap(),
                "--token-file",
                token_file.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sm hub run"),
    );
    wait_tcp_ready(&hub_addr, Duration::from_secs(5));

    let home_a = dir.path().join("node-a");
    let home_c = dir.path().join("node-c-foreign");
    let _guard_a = DaemonGuard::new(&home_a);
    let _guard_c = DaemonGuard::new(&home_c);

    let cluster_key_file = dir.path().join("cluster.key");

    // Node A initializes its own vault and cluster, adds a secret, and pushes to Hub.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_PASSWORD", "node-a-pass")
        .arg("init")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_PASSWORD", "node-a-pass")
        .arg("unlock")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "machine",
            "init",
            "node-a",
            "--hub",
            "--cluster-key-out",
            cluster_key_file.to_str().unwrap(),
        ])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["set", "hub/token", "--kind", "token"])
        .write_stdin(hub_token.clone())
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["set", "prod/secret-a", "--kind", "token"])
        .write_stdin("NODE_A_MASTER_KEY_SECRET")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "sync",
            "config",
            "hub",
            "--enable",
            "--url",
            &hub_url,
            "--token-secret",
            "hub/token",
        ])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .arg("sync")
        .assert()
        .success();

    // Node C mistakenly runs an independent `sm init` (DIFFERENT master key!)
    // yet copies Node A's cluster.key and hub token to join the same cluster and attempts to sync.
    sm_cmd()
        .env("SM_HOME", &home_c)
        .env("SM_PASSWORD", "node-c-pass")
        .arg("init")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_c)
        .env("SM_PASSWORD", "node-c-pass")
        .arg("unlock")
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_c)
        .args([
            "machine",
            "join",
            "node-c",
            "--hub",
            "--cluster-key-file",
            cluster_key_file.to_str().unwrap(),
        ])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_c)
        .args(["set", "hub/token", "--kind", "token"])
        .write_stdin(hub_token)
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_c)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_c)
        .args([
            "sync",
            "config",
            "hub",
            "--enable",
            "--url",
            &hub_url,
            "--token-secret",
            "hub/token",
        ])
        .assert()
        .success();

    // Sync on Node C must fail with `vault lineage mismatch`.
    let sync_c = sm_cmd()
        .env("SM_HOME", &home_c)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(
        !sync_c.status.success(),
        "foreign vault sync must fail: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_c.stdout),
        String::from_utf8_lossy(&sync_c.stderr)
    );
    let sync_c_json: serde_json::Value = serde_json::from_slice(&sync_c.stdout).unwrap();
    assert_eq!(sync_c_json["ok"], false, "{sync_c_json}");
    let err_msg = sync_c_json["reports"][0]["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("vault lineage mismatch"),
        "expected 'vault lineage mismatch' error, got: {sync_c_json}"
    );

    // Node C's secret_list must remain clean (only its own `hub/token`, zero foreign entries imported).
    let list_c = sm_cmd()
        .env("SM_HOME", &home_c)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(list_c.status.success());
    let entries_c: serde_json::Value = serde_json::from_slice(&list_c.stdout).unwrap();
    let names_c: Vec<&str> = entries_c
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(
        names_c,
        vec!["hub/token"],
        "Node C vault must not be polluted by foreign entries: {entries_c}"
    );
}
