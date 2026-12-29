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

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    extract_recovery_key, run_sm_in_pty, sm_bin, sm_cmd, wait_daemon_unlocked, wait_socket,
    DaemonGuard, TestHub,
};
use tempfile::tempdir;

fn wait_hub_online(
    home: &Path,
    ks: &Path,
    expected_names: &[&str],
    timeout: Duration,
) -> serde_json::Value {
    let start = Instant::now();
    let mut last = serde_json::Value::Null;
    while start.elapsed() < timeout {
        let out = sm_cmd(home, ks)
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

fn init_node_with_optional_hub(
    home: &Path,
    ks: &Path,
    name: &str,
    password: &str,
    hub: Option<&TestHub>,
) -> String {
    let mut cmd = Command::new(sm_bin());
    cmd.env("SM_HOME", home)
        .env("SM_DEVICE_KEYSTORE_DIR", ks)
        .args(["init", "--name", name]);
    if let Some(h) = hub {
        cmd.args([
            "--hub",
            &h.url,
            "--hub-token-file",
            h.token_file.to_str().unwrap(),
        ]);
    }
    let mut child = cmd
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sm init");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{password}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait sm init");
    assert!(
        out.status.success(),
        "sm init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    extract_recovery_key(&String::from_utf8_lossy(&out.stdout))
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
    fn spawn(home: &Path, ks: &Path) -> Self {
        let mut child = Command::new(sm_bin())
            .env("SM_HOME", home)
            .env("SM_DEVICE_KEYSTORE_DIR", ks)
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

    // 1. Start real `sm hub init` + `sm hub run` subprocess (v2 mutual auth + full-connection AEAD).
    let hub = TestHub::start(dir.path(), "hub", password);
    let hub_token = std::fs::read_to_string(&hub.token_file)
        .unwrap()
        .trim()
        .to_string();

    // 2. Initialize Node A with Hub root anchor, and export a single-file join package.
    let home_a = dir.path().join("node-a");
    let ks_a = dir.path().join("ks-a");
    let home_b = dir.path().join("node-b");
    let ks_b = dir.path().join("ks-b");
    let _guard_a = DaemonGuard::new(&home_a, &ks_a);
    let _guard_b = DaemonGuard::new(&home_b, &ks_b);

    let recovery_key = init_node_with_optional_hub(&home_a, &ks_a, "node-a", password, Some(&hub));
    sm_cmd(&home_a, &ks_a)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_a.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(&home_a, &ks_a, Duration::from_secs(8));

    let cfg_out = sm_cmd(&home_a, &ks_a)
        .args(["sync", "config", "hub", "--enable", "--url", &hub.url])
        .output()
        .unwrap();
    assert!(cfg_out.status.success());
    let cfg_stdout = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(
        cfg_stdout.contains("auto_sync_on_change: true"),
        "sync config should display auto_sync_on_change: {cfg_stdout}"
    );

    let status_out = sm_cmd(&home_a, &ks_a)
        .args(["sync", "status"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("auto_sync_on_change: true"),
        "sync status should display auto_sync_on_change: {status_stdout}"
    );

    // Force Hub-only transport on both nodes, including the join template.
    sm_cmd(&home_a, &ks_a)
        .args(["sync", "config", "lan", "off"])
        .assert()
        .success();

    let mig_key = dir.path().join("mig.key");
    let join_pkg = dir.path().join("join.smpkg");
    sm_cmd(&home_a, &ks_a)
        .args(["migrate", "keygen", mig_key.to_str().unwrap()])
        .assert()
        .success();

    // Non-TTY export without --key-file must be rejected.
    sm_cmd(&home_a, &ks_a)
        .args(["machine", "export", join_pkg.to_str().unwrap()])
        .assert()
        .failure();
    assert!(!join_pkg.exists());

    // Export single-file join package with --key-file.
    sm_cmd(&home_a, &ks_a)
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

    // 3. Node B joins with ONE command and starts its own Hub tunnel.
    let join_out = run_sm_in_pty(
        &home_b,
        &ks_b,
        &[
            "machine",
            "join",
            "node-b",
            join_pkg.to_str().unwrap(),
            "--hub",
            "-d",
            "Joined via single package",
            "-k",
            mig_key.to_str().unwrap(),
        ],
        &[password, &recovery_key],
    );
    assert!(
        join_out.status.success(),
        "sm machine join failed: stdout={} stderr={}",
        join_out.stdout,
        join_out.stderr
    );
    let join_text = join_out.clean_output();
    assert!(join_text.contains("node-b"), "{join_text}");
    assert!(
        join_text.contains("Fresh device keystore binding created."),
        "{join_text}"
    );
    assert!(
        !home_b.join("vault/.cluster_join.json").exists(),
        "staging bootstrap credentials must be wiped after join"
    );

    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(&home_b, &ks_b, Duration::from_secs(8));

    // Both nodes connect automatically to the Hub over v2 mutual-auth AEAD tunnels.
    let online = wait_hub_online(
        &home_a,
        &ks_a,
        &["node-a", "node-b"],
        Duration::from_secs(8),
    );
    let node_b_id = online["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["machine_name"] == "node-b")
        .unwrap()["machine_id"]
        .as_str()
        .unwrap()
        .to_string();

    let a_paths = sm_core::SmPaths::from_root(&home_a);
    let b_paths = sm_core::SmPaths::from_root(&home_b);
    let roster = sm_core::MachineStore::new(a_paths.clone());
    wait_for("new node never reached the old node's roster", || {
        roster.get("node-b").is_ok()
    });
    let local_b = sm_core::LocalMachineIdentity::load(&b_paths).unwrap();
    let cluster_key = local_b.cluster_key_bytes().unwrap();
    let bundle_b = hub
        .data_dir
        .join("bundles")
        .join(sm_core::derive_cluster_id(&cluster_key))
        .join(format!("{node_b_id}.smsync"));
    let initial_b = std::fs::read(&bundle_b).unwrap();

    // 4. Write `auto/key` on Node A WITHOUT running `sm sync` manually!
    let auto_secret_val = "AUTO_SYNCED_SECRET_VALUE_981234";
    sm_cmd(&home_a, &ks_a)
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

    // 5. On Node B, observe the change by reading only.
    let mut mcp_b = McpSession::spawn(&home_b, &ks_b);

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

    assert_eq!(mcp_status["structuredContent"]["lan_enabled"], false);
    wait_for("Hub notification did not refresh Node B", || {
        let list_res = mcp_b.call_tool("secret_list", serde_json::json!({}));
        assert_eq!(list_res["isError"], false, "{list_res}");
        assert!(!list_res.to_string().contains(auto_secret_val));
        let entries = list_res["structuredContent"]["entries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        entries.iter().any(|e| {
            e["name"] == "auto/key"
                && e["description"] == "Pushed automatically by daemon auto-sync"
        })
    });
    // Pulling an update must not re-encrypt or re-publish B's snapshot.
    std::thread::sleep(Duration::from_millis(450));
    assert!(std::fs::read(&bundle_b).unwrap() == initial_b);

    let sync_res = mcp_b.call_tool("sync_now", serde_json::json!({}));
    assert_eq!(sync_res["isError"], false, "{sync_res}");
    assert!(!sync_res.to_string().contains(auto_secret_val));
    assert!(!sync_res.to_string().contains(&hub_token));

    // Agent still cannot read secret plaintext.
    let denied_get = mcp_b.call_tool("secret_get", serde_json::json!({ "name": "auto/key" }));
    assert_eq!(denied_get["isError"], true);

    // Human on Node B verifies the decrypted plaintext matches exactly via real PTY.
    let got_on_b = run_sm_in_pty(&home_b, &ks_b, &["get", "auto/key"], &[password]);
    assert!(got_on_b.status.success());
    assert_eq!(got_on_b.clean_output().trim(), auto_secret_val);

    // 6. Verify `--auto-sync false` toggle and retired-machine remote bundle GC (`pruned_bundles`).
    drop(mcp_b);
    sm_cmd(&home_b, &ks_b)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a)
        .args([
            "profile",
            "set",
            "while-paused",
            "-a",
            "config",
            "--data",
            "{}",
        ])
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a).arg("sync").assert().success();
    std::thread::sleep(Duration::from_millis(600));
    let b_profiles = sm_core::ProfileStore::new(b_paths);
    assert!(b_profiles.get("while-paused").is_err());
    let a_profiles = sm_core::ProfileStore::new(a_paths);
    sm_cmd(&home_b, &ks_b)
        .args([
            "profile",
            "set",
            "from-paused",
            "-a",
            "config",
            "--data",
            "{}",
        ])
        .assert()
        .success();
    std::thread::sleep(Duration::from_millis(600));
    assert!(a_profiles.get("from-paused").is_err());
    sm_cmd(&home_b, &ks_b)
        .args(["sync", "config", "auto", "on"])
        .assert()
        .success();
    wait_for(
        "resuming auto-sync did not reconcile both directions",
        || b_profiles.get("while-paused").is_ok() && a_profiles.get("from-paused").is_ok(),
    );

    sm_cmd(&home_b, &ks_b)
        .args(["daemon", "stop"])
        .assert()
        .success();

    // Wait until Hub observes `node-b` offline before retiring & pruning.
    let offline_deadline = Instant::now();
    while offline_deadline.elapsed() < Duration::from_secs(5) {
        let out = sm_cmd(&home_a, &ks_a)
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

    sm_cmd(&home_a, &ks_a)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();
    let status_off = sm_cmd(&home_a, &ks_a)
        .args(["sync", "status", "--json"])
        .output()
        .unwrap();
    assert!(status_off.status.success());
    let status_off_json: serde_json::Value = serde_json::from_slice(&status_off.stdout).unwrap();
    assert_eq!(status_off_json["auto_sync_on_change"], false);

    // Pull node-b into Node A's roster first, then retire node-b and sync to trigger Hub GC.
    sm_cmd(&home_a, &ks_a).arg("sync").assert().success();
    sm_cmd(&home_a, &ks_a)
        .args(["machine", "rm", "node-b"])
        .assert()
        .success();

    let gc_out = sm_cmd(&home_a, &ks_a)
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

    // Start real `sm hub init` + `sm hub run` subprocess as the shared blind store.
    let hub = TestHub::start(dir.path(), "hub-lineage", "node-a-pass");
    let hub_token = std::fs::read_to_string(&hub.token_file)
        .unwrap()
        .trim()
        .to_string();

    let home_a = dir.path().join("node-a");
    let ks_a = dir.path().join("ks-a");
    let home_c = dir.path().join("node-c-foreign");
    let ks_c = dir.path().join("ks-c");
    let _guard_a = DaemonGuard::new(&home_a, &ks_a);
    let _guard_c = DaemonGuard::new(&home_c, &ks_c);

    let cluster_key_file = dir.path().join("cluster.key");

    // Node A initializes its own vault and cluster, adds a secret, and pushes to Hub.
    let _rec_a = init_node_with_optional_hub(&home_a, &ks_a, "node-a", "node-a-pass", Some(&hub));
    sm_cmd(&home_a, &ks_a)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_a.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(&home_a, &ks_a, Duration::from_secs(8));
    sm_cmd(&home_a, &ks_a)
        .args(["machine", "export-key", cluster_key_file.to_str().unwrap()])
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a)
        .args(["set", "prod/secret-a", "--kind", "token"])
        .write_stdin("NODE_A_MASTER_KEY_SECRET")
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();
    sm_cmd(&home_a, &ks_a).arg("sync").assert().success();

    // Node C mistakenly runs an independent `sm init` (DIFFERENT master key!)
    // yet copies Node A's cluster.key and hub token into its capsule to attempt syncing.
    let _rec_c = init_node_with_optional_hub(&home_c, &ks_c, "node-c-init", "node-c-pass", None);
    {
        // Inject Hub token/url into Node C's local capsule online_slot/emergency_slot without
        // overwriting Node A's S_hub on the Hub, simulating a misconfigured foreign vault.
        // Read K_keychain directly from ks_c to avoid mutating process-wide env vars.
        let paths_c = sm_core::SmPaths::from_root(&home_c);
        let capsule_c = sm_core::DeviceCapsule::load(&paths_c).unwrap();
        let key_hex =
            std::fs::read_to_string(ks_c.join(format!("{}.key", capsule_c.machine_id))).unwrap();
        let mut raw = [0u8; 32];
        let trimmed = key_hex.trim();
        assert_eq!(trimmed.len(), 64);
        for i in 0..32 {
            raw[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).unwrap();
        }
        let k_c = zeroize::Zeroizing::new(raw);
        let (updated, _) = capsule_c
            .with_updated_hub_binding("node-c-pass", &k_c, Some(&hub.url), Some(&hub_token))
            .unwrap();
        updated.save(&paths_c).unwrap();
    }
    sm_cmd(&home_c, &ks_c)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_c.join("runtime/smd.sock"), Duration::from_secs(8));
    let unlock_c = run_sm_in_pty(
        &home_c,
        &ks_c,
        &["offline-unlock", "--ttl", "1h"],
        &["node-c-pass"],
    );
    assert!(
        unlock_c.status.success(),
        "node-c offline-unlock failed: stdout={} stderr={}",
        unlock_c.stdout,
        unlock_c.stderr
    );
    // Simulate removing Node C's standalone machine identity and forcefully joining Node A's cluster.key.
    std::fs::remove_file(home_c.join("machine.json")).unwrap();
    sm_cmd(&home_c, &ks_c)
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
    sm_cmd(&home_c, &ks_c)
        .args(["sync", "config", "auto", "off"])
        .assert()
        .success();
    sm_cmd(&home_c, &ks_c)
        .args(["sync", "config", "hub", "--enable", "--url", &hub.url])
        .assert()
        .success();

    // Sync on Node C must fail with `vault lineage mismatch`.
    let sync_c = sm_cmd(&home_c, &ks_c)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(
        !sync_c.status.success(),
        "foreign vault sync must fail: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_c.stdout),
        String::from_utf8_lossy(&sync_c.stderr)
    );
    let sync_c_json: serde_json::Value =
        serde_json::from_slice(&sync_c.stdout).unwrap_or_else(|e| {
            panic!(
                "failed to parse sync_c stdout as JSON ({e}): stdout={} stderr={}",
                String::from_utf8_lossy(&sync_c.stdout),
                String::from_utf8_lossy(&sync_c.stderr)
            )
        });
    assert_eq!(sync_c_json["ok"], false, "{sync_c_json}");
    let err_msg = sync_c_json["reports"][0]["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("vault lineage mismatch"),
        "expected 'vault lineage mismatch' error, got: {sync_c_json}"
    );

    // Node C's secret_list must remain clean (zero foreign entries imported).
    let list_c = sm_cmd(&home_c, &ks_c)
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
    assert!(
        names_c.is_empty(),
        "Node C vault must not be polluted by foreign entries: {entries_c}"
    );
}

fn wait_for(message: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "{message}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn disconnected_hub_retries_and_publishes_offline_updates_after_daemon_restart() {
    let mut node =
        common::TestHubAndVault::new("desk", &format!("fixture-{}", rand::random::<u64>()));
    sm_cmd(&node.home, &node.keystore_dir)
        .args(["sync", "config", "lan", "off"])
        .assert()
        .success();

    let paths = sm_core::SmPaths::from_root(&node.home);
    let identity = sm_core::LocalMachineIdentity::load(&paths).unwrap();
    let cluster_key = identity.cluster_key_bytes().unwrap();
    let addr = node.hub().listen_addr.clone();
    let data_dir = node.hub().data_dir.clone();
    let token_file = node.hub().token_file.clone();
    let bundle_file = data_dir
        .join("bundles")
        .join(sm_core::derive_cluster_id(&cluster_key))
        .join(format!("{}.smsync", identity.machine_id));
    wait_for("initial roster not published", || bundle_file.exists());
    node.stop_hub();

    sm_cmd(&node.home, &node.keystore_dir)
        .args(["profile", "set", "offline", "-a", "config", "--data", "{}"])
        .assert()
        .success();
    wait_for("failed sync did not retry", || {
        sm_core::audit_tail(&paths, 30)
            .unwrap_or_default()
            .iter()
            .filter_map(|line| serde_json::from_str::<sm_core::AuditEvent>(line).ok())
            .filter(|ev| ev.method == "sync.run" && ev.result.as_deref() == Some("error"))
            .count()
            >= 2
    });
    node.restart_daemon();
    let _hub = common::ChildGuard::new(
        Command::new(sm_bin())
            .args(["hub", "run", "--listen", &addr, "--data-dir"])
            .arg(data_dir)
            .arg("--token-file")
            .arg(token_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for("offline update missing after reconnect", || {
        let bytes = std::fs::read(&bundle_file).unwrap();
        let bundle = sm_core::open_sync_bundle(&bytes, &cluster_key).unwrap();
        bundle.profiles.iter().any(|p| p.name() == "offline")
    });
}
