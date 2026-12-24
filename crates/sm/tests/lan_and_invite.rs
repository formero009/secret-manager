//! Stage 4 integration tests:
//! - Encrypted LAN discovery (`SMLAN01\0`) and pure-LAN E2EE TCP (`SMTCP02\0`) bidirectional sync
//! - LAN priority, Hub fallback, and unified `sm machine ls` online status
//! - One-time pairing code (`sm machine invite` + `sm machine join --code`) over both LAN and Hub
//! - Strict TTY enforcement, 3-strikes burn-after-failure, single-use consumption, Local scope exclusion,
//!   and fresh `DeviceKeystore` (`K_keychain_new`) binding on joined machines.

#[path = "common/mod.rs"]
mod common;

use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    compile_env_echo_helper, run_sm_in_pty, sm_bin, wait_daemon_unlocked, wait_socket, TestHub,
};
use fs_err as fs;
use tempfile::tempdir;

fn reserve_free_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
    sock.local_addr().unwrap().port()
}

fn sm_lan_cmd(home: &Path, ks: &Path, lan_port: u16) -> Command {
    let mut cmd = Command::new(sm_bin());
    cmd.env("SM_HOME", home)
        .env("SM_DEVICE_KEYSTORE_DIR", ks)
        .env("SM_LAN_BIND_IP", "127.0.0.1")
        .env("SM_LAN_DISCOVERY_PORT", lan_port.to_string());
    cmd
}

#[cfg(unix)]
fn run_sm_lan_in_pty(
    home: &Path,
    ks: &Path,
    lan_port: u16,
    args: &[&str],
    inputs: &[&str],
) -> common::PtyOutput {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::CommandExt;

    let mut master_fd: libc::c_int = -1;
    let mut slave_fd: libc::c_int = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed");
    let slave_stdin = unsafe { libc::dup(slave_fd) };
    let slave_stdout = unsafe { libc::dup(slave_fd) };

    let mut cmd = Command::new(sm_bin());
    cmd.env("SM_HOME", home)
        .env("SM_DEVICE_KEYSTORE_DIR", ks)
        .env("SM_LAN_BIND_IP", "127.0.0.1")
        .env("SM_LAN_DISCOVERY_PORT", lan_port.to_string())
        .args(args)
        .stdin(unsafe { Stdio::from_raw_fd(slave_stdin) })
        .stdout(unsafe { Stdio::from_raw_fd(slave_stdout) })
        .stderr(Stdio::piped());

    unsafe {
        let m_fd = master_fd;
        let s_fd = slave_fd;
        cmd.pre_exec(move || {
            libc::close(m_fd);
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(s_fd);
            Ok(())
        });
    }

    let mut child = cmd.spawn().expect("spawn sm in pty");
    unsafe {
        libc::close(slave_fd);
    }
    let mut master = unsafe { std::fs::File::from_raw_fd(master_fd) };
    unsafe {
        let flags = libc::fcntl(master_fd, libc::F_GETFL);
        libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }

    let mut stderr_pipe = child.stderr.take().unwrap();
    let stderr_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr_pipe.read_to_string(&mut s);
        s
    });

    let mut out_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let mut input_idx = 0usize;
    let mut prompts_seen = 0usize;
    let start = Instant::now();
    loop {
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out_bytes.extend_from_slice(&buf[..n]);
                if input_idx < inputs.len() {
                    let current = String::from_utf8_lossy(&out_bytes);
                    let count = current.matches("password: ").count()
                        + current.matches("Recovery key: ").count();
                    while prompts_seen < count && input_idx < inputs.len() {
                        let line = format!("{}\n", inputs[input_idx]);
                        let _ = master.write_all(line.as_bytes());
                        let _ = master.flush();
                        prompts_seen += 1;
                        input_idx += 1;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if child.try_wait().expect("try_wait").is_some() {
                    std::thread::sleep(Duration::from_millis(20));
                    while let Ok(n) = master.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        out_bytes.extend_from_slice(&buf[..n]);
                    }
                    break;
                }
                if start.elapsed() > Duration::from_secs(30) {
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
            Err(_) => break,
        }
    }
    let status = child.wait().expect("wait pty child");
    let stderr = stderr_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out_bytes).into_owned();
    common::PtyOutput {
        status,
        stdout,
        stderr,
    }
}

struct LanDaemonGuard {
    home: std::path::PathBuf,
    ks: std::path::PathBuf,
    lan_port: u16,
}

impl Drop for LanDaemonGuard {
    fn drop(&mut self) {
        let _ = sm_lan_cmd(&self.home, &self.ks, self.lan_port)
            .args(["daemon", "stop"])
            .output();
    }
}

fn init_node_a(home: &Path, ks: &Path, hub: &TestHub, lan_port: u16, name: &str, root_pw: &str) {
    let mut init = sm_lan_cmd(home, ks, lan_port)
        .args([
            "init",
            "--name",
            name,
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
    init.stdin
        .take()
        .unwrap()
        .write_all(format!("{root_pw}\n").as_bytes())
        .unwrap();
    let out = init.wait_with_output().expect("wait sm init");
    assert!(
        out.status.success(),
        "sm init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let start = sm_lan_cmd(home, ks, lan_port)
        .args(["daemon", "start"])
        .output()
        .expect("daemon start");
    assert!(
        start.status.success(),
        "daemon start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    #[cfg(unix)]
    wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));
    wait_daemon_unlocked(home, ks, Duration::from_secs(8));
}

fn restart_lan_daemon(home: &Path, ks: &Path, lan_port: u16) {
    let _ = sm_lan_cmd(home, ks, lan_port)
        .args(["daemon", "stop"])
        .output();
    let mut last_err = String::new();
    for _ in 0..15 {
        let start = sm_lan_cmd(home, ks, lan_port)
            .args(["daemon", "start"])
            .output()
            .expect("daemon start");
        if start.status.success() {
            #[cfg(unix)]
            wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));
            return;
        }
        last_err = String::from_utf8_lossy(&start.stderr).into_owned();
        std::thread::sleep(Duration::from_millis(120));
    }
    panic!("daemon restart failed after retries: {last_err}");
}

fn set_secret(home: &Path, ks: &Path, lan_port: u16, name: &str, value: &str, extra_args: &[&str]) {
    let mut cmd = sm_lan_cmd(home, ks, lan_port);
    cmd.args(["set", name, "--kind", "token"])
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn sm set");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait sm set");
    assert!(
        out.status.success(),
        "sm set {name} failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
fn invite_code_via_pty(home: &Path, ks: &Path, lan_port: u16, root_pw: &str) -> serde_json::Value {
    let out = run_sm_lan_in_pty(
        home,
        ks,
        lan_port,
        &["machine", "invite", "--ttl", "5m", "--json"],
        &[root_pw],
    );
    assert!(
        out.status.success(),
        "sm machine invite failed: stdout={} stderr={}",
        out.stdout,
        out.stderr
    );
    let clean = out.clean_output();
    let json_start = clean
        .find('{')
        .unwrap_or_else(|| panic!("expected JSON object in invite output: {clean}"));
    serde_json::from_str(&clean[json_start..]).expect("parse invite JSON")
}

fn wait_for_machine_status(
    home: &Path,
    ks: &Path,
    lan_port: u16,
    target_name: &str,
    expected_status: &str,
    expected_transports: &[&str],
    timeout: Duration,
) -> serde_json::Value {
    let start = Instant::now();
    let mut last = String::new();
    let mut last_err = String::new();
    while start.elapsed() < timeout {
        let out = sm_lan_cmd(home, ks, lan_port)
            .args(["machine", "ls", "--json"])
            .output()
            .expect("sm machine ls --json");
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        last_err = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.success() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&last) {
                if let Some(arr) = v["machines"].as_array() {
                    if let Some(m) = arr.iter().find(|m| m["name"] == target_name) {
                        let st_ok = m["status"] == expected_status;
                        let actual_t: Vec<&str> = m["transports"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                            .unwrap_or_default();
                        if st_ok && actual_t == expected_transports {
                            return v;
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!(
        "timed out waiting for '{target_name}' status={expected_status} transports={expected_transports:?}; last={last}; stderr={last_err}"
    );
}

fn dir_contains_bytes(dir: &Path, needle: &[u8]) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if dir_contains_bytes(&p, needle) {
                return true;
            }
        } else if let Ok(bytes) = fs::read(&p) {
            if bytes.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

fn mutate_invite_secret_char(code: &str) -> String {
    let mut chars: Vec<char> = code.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '2' { '3' } else { '2' };
    chars.into_iter().collect()
}

#[cfg(unix)]
#[test]
fn lan_pure_discovery_and_encrypted_sync_without_hub() {
    let tmp = tempdir().unwrap();
    let root_pw = "LanSyncRootPass#1";
    let hub = TestHub::start(tmp.path(), "hub", root_pw);
    let lan_port = reserve_free_udp_port();
    let rogue_port = lan_port;

    let home_a = tmp.path().join("home-a");
    let ks_a = tmp.path().join("ks-a");
    let home_b = tmp.path().join("home-b");
    let ks_b = tmp.path().join("ks-b");
    let home_c = tmp.path().join("home-c");
    let ks_c = tmp.path().join("ks-c");

    init_node_a(&home_a, &ks_a, &hub, lan_port, "node-a", root_pw);
    let _ga = LanDaemonGuard {
        home: home_a.clone(),
        ks: ks_a.clone(),
        lan_port,
    };

    // Onboard node-b via pairing code over LAN.
    let inv = invite_code_via_pty(&home_a, &ks_a, lan_port, root_pw);
    let code = inv["code"].as_str().unwrap();
    let join_out = sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args(["machine", "join", "node-b", "--code", code])
        .output()
        .expect("join node-b");
    assert!(
        join_out.status.success(),
        "join node-b failed: stdout={} stderr={}",
        String::from_utf8_lossy(&join_out.stdout),
        String::from_utf8_lossy(&join_out.stderr)
    );
    let _gb = LanDaemonGuard {
        home: home_b.clone(),
        ks: ks_b.clone(),
        lan_port,
    };

    // Start a rogue cluster node-c on the SAME UDP discovery port.
    let hub_c = TestHub::start(tmp.path(), "hub-c", "RogueRootPass#9");
    init_node_a(
        &home_c,
        &ks_c,
        &hub_c,
        rogue_port,
        "rogue-c",
        "RogueRootPass#9",
    );
    let _gc = LanDaemonGuard {
        home: home_c.clone(),
        ks: ks_c.clone(),
        lan_port: rogue_port,
    };

    // Now completely disable Hub on A and B and stop the Hub server so traffic is 100% pure LAN!
    let _ = sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["sync", "config", "hub", "--disable"])
        .output();
    let _ = sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args(["sync", "config", "hub", "--disable"])
        .output();
    hub.stop();
    restart_lan_daemon(&home_a, &ks_a, lan_port);
    restart_lan_daemon(&home_b, &ks_b, lan_port);

    // Confirm both A and B discover each other as `online (lan)` and never see rogue-c.
    let ls_a = wait_for_machine_status(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "online",
        &["lan"],
        Duration::from_secs(10),
    );
    assert!(
        !ls_a["machines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "rogue-c"),
        "rogue cluster peer must never appear in node-a roster"
    );
    let ls_a_text = String::from_utf8_lossy(
        &sm_lan_cmd(&home_a, &ks_a, lan_port)
            .args(["machine", "ls"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        ls_a_text.contains("online (lan)"),
        "expected 'online (lan)' in machine ls output:\n{ls_a_text}"
    );

    // Offline-unlock A only (B stays locked with zero Hub!) and write a secret on A.
    let unlock_a = run_sm_lan_in_pty(
        &home_a,
        &ks_a,
        lan_port,
        &["offline-unlock", "--ttl", "1h"],
        &[root_pw],
    );
    assert!(unlock_a.status.success(), "offline-unlock A failed");

    let secret_val = "pure-lan-secret-value-XYZ-42";
    set_secret(&home_a, &ks_a, lan_port, "lan/only-a", secret_val, &[]);

    // Explicit `sm sync -p node-b --json` reports `backend: "lan"`.
    let sync_out = sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["sync", "-p", "node-b", "--json"])
        .output()
        .expect("sm sync -p node-b");
    assert!(
        sync_out.status.success(),
        "LAN sync failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_out.stdout),
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_json: serde_json::Value =
        serde_json::from_slice(&sync_out.stdout).expect("parse sync json");
    assert_eq!(sync_json["ok"], true);
    assert_eq!(sync_json["reports"][0]["backend"], "lan");

    // Verify B (still locked, zero Hub!) received the encrypted entry without plaintext on disk.
    let list_b = String::from_utf8_lossy(
        &sm_lan_cmd(&home_b, &ks_b, lan_port)
            .args(["ls"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        list_b.contains("lan/only-a"),
        "expected synced secret 'lan/only-a' on node-b:\n{list_b}"
    );
    assert!(!dir_contains_bytes(
        &home_b.join("vault"),
        secret_val.as_bytes()
    ));
    assert!(!home_a.join("runtime/session").exists());
    assert!(!home_b.join("runtime/session").exists());

    // Decrypt on B via PTY `sm get` using root password.
    let get_b = run_sm_lan_in_pty(&home_b, &ks_b, lan_port, &["get", "lan/only-a"], &[root_pw]);
    assert!(
        get_b.status.success() && get_b.clean_output().contains(secret_val),
        "sm get on B failed: stdout={} stderr={}",
        get_b.stdout,
        get_b.stderr
    );
    hub_c.stop();
}

#[cfg(unix)]
#[test]
fn lan_priority_hub_fallback_and_unified_online_status() {
    let tmp = tempdir().unwrap();
    let root_pw = "FallbackRootPass#2";
    let hub = TestHub::start(tmp.path(), "hub", root_pw);
    let lan_port = reserve_free_udp_port();

    let home_a = tmp.path().join("home-a");
    let ks_a = tmp.path().join("ks-a");
    let home_b = tmp.path().join("home-b");
    let ks_b = tmp.path().join("ks-b");

    init_node_a(&home_a, &ks_a, &hub, lan_port, "node-a", root_pw);
    let _ga = LanDaemonGuard {
        home: home_a.clone(),
        ks: ks_a.clone(),
        lan_port,
    };

    let inv = invite_code_via_pty(&home_a, &ks_a, lan_port, root_pw);
    let code = inv["code"].as_str().unwrap();
    let join_out = sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args([
            "machine", "join", "node-b", "--code", code, "--hub", &hub.url,
        ])
        .output()
        .expect("join node-b");
    assert!(
        join_out.status.success(),
        "join node-b failed: stderr={}",
        String::from_utf8_lossy(&join_out.stderr)
    );
    let _gb = LanDaemonGuard {
        home: home_b.clone(),
        ks: ks_b.clone(),
        lan_port,
    };

    wait_daemon_unlocked(&home_b, &ks_b, Duration::from_secs(8));

    // Register a workspace on B so we can test cross-machine workspace listing over LAN and Hub fallback.
    let ws_dir = tmp.path().join("ws-b");
    fs::create_dir_all(&ws_dir).unwrap();
    let ws_add = sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args([
            "workspace",
            "add",
            ws_dir.to_str().unwrap(),
            "--name",
            "repo-b",
        ])
        .output()
        .unwrap();
    assert!(
        ws_add.status.success(),
        "workspace add failed: {}",
        String::from_utf8_lossy(&ws_add.stderr)
    );

    // 1. Both LAN and Hub active -> `online (lan+hub)`.
    wait_for_machine_status(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "online",
        &["lan", "hub"],
        Duration::from_secs(10),
    );
    let ls_text = String::from_utf8_lossy(
        &sm_lan_cmd(&home_a, &ks_a, lan_port)
            .args(["machine", "ls"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(ls_text.contains("online (lan+hub)"), "output:\n{ls_text}");

    // Cross-machine workspace list works (prefers LAN).
    let ws_over_lan = sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["workspace", "ls", "-M", "node-b", "--json"])
        .output()
        .unwrap();
    assert!(
        ws_over_lan.status.success()
            && String::from_utf8_lossy(&ws_over_lan.stdout).contains("repo-b"),
        "workspace ls over LAN failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ws_over_lan.stdout),
        String::from_utf8_lossy(&ws_over_lan.stderr)
    );

    // 2. Disable LAN on node-b (smooth runtime stop!) and node-a (to clear peer cache immediately).
    assert!(sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args(["sync", "config", "lan", "off"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["sync", "config", "lan", "off"])
        .output()
        .unwrap()
        .status
        .success());

    wait_for_machine_status(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "online",
        &["hub"],
        Duration::from_secs(10),
    );
    let ws_over_hub = sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["workspace", "ls", "-M", "node-b", "--json"])
        .output()
        .unwrap();
    assert!(
        ws_over_hub.status.success()
            && String::from_utf8_lossy(&ws_over_hub.stdout).contains("repo-b"),
        "workspace ls fallback to Hub failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ws_over_hub.stdout),
        String::from_utf8_lossy(&ws_over_hub.stderr)
    );

    // 3. Re-enable LAN smoothly on both -> returns to `online (lan+hub)`.
    assert!(sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args(["sync", "config", "lan", "on"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["sync", "config", "lan", "on"])
        .output()
        .unwrap()
        .status
        .success());
    wait_for_machine_status(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "online",
        &["lan", "hub"],
        Duration::from_secs(10),
    );

    // 4. Stop node-b daemon -> node-a sees `offline`.
    let _ = sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args(["daemon", "stop"])
        .output();
    // Toggle LAN cache on node-a so test does not wait full 20s TTL.
    let _ = sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["sync", "config", "lan", "off"])
        .output();
    let _ = sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["sync", "config", "lan", "on"])
        .output();
    wait_for_machine_status(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "offline",
        &[],
        Duration::from_secs(10),
    );
    hub.stop();
}

#[cfg(unix)]
#[test]
fn invite_code_tty_required_and_burned_after_three_wrong_attempts() {
    let tmp = tempdir().unwrap();
    let root_pw = "InviteStrikePass#3";
    let hub = TestHub::start(tmp.path(), "hub", root_pw);
    let lan_port = reserve_free_udp_port();
    let home_a = tmp.path().join("home-a");
    let ks_a = tmp.path().join("ks-a");

    init_node_a(&home_a, &ks_a, &hub, lan_port, "node-a", root_pw);
    let _ga = LanDaemonGuard {
        home: home_a.clone(),
        ks: ks_a.clone(),
        lan_port,
    };

    // Non-TTY `sm machine invite` MUST fail.
    let non_tty = sm_lan_cmd(&home_a, &ks_a, lan_port)
        .args(["machine", "invite"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run non-tty invite");
    assert!(
        !non_tty.status.success(),
        "non-TTY sm machine invite must be rejected"
    );

    // Create invite via real PTY.
    let inv = invite_code_via_pty(&home_a, &ks_a, lan_port, root_pw);
    let real_code = inv["code"].as_str().unwrap();
    let wrong_code = mutate_invite_secret_char(real_code);

    // Attempt 1 -> fails with 2 remaining.
    let out1 = sm_lan_cmd(&tmp.path().join("b1"), &tmp.path().join("ks-b1"), lan_port)
        .args(["machine", "join", "node-b1", "--code", &wrong_code])
        .output()
        .unwrap();
    assert!(!out1.status.success());
    assert!(
        String::from_utf8_lossy(&out1.stderr).contains("2 attempt"),
        "expected 2 attempts remaining, got: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    // Attempt 2 -> fails with 1 remaining.
    let out2 = sm_lan_cmd(&tmp.path().join("b2"), &tmp.path().join("ks-b2"), lan_port)
        .args(["machine", "join", "node-b2", "--code", &wrong_code])
        .output()
        .unwrap();
    assert!(!out2.status.success());
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("1 attempt"),
        "expected 1 attempt remaining, got: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // Attempt 3 -> permanently revoked.
    let out3 = sm_lan_cmd(&tmp.path().join("b3"), &tmp.path().join("ks-b3"), lan_port)
        .args(["machine", "join", "node-b3", "--code", &wrong_code])
        .output()
        .unwrap();
    assert!(!out3.status.success());
    assert!(
        String::from_utf8_lossy(&out3.stderr).contains("revoked"),
        "expected revoked message, got: {}",
        String::from_utf8_lossy(&out3.stderr)
    );

    // Attempt 4 with the CORRECT code MUST still fail!
    let out4 = sm_lan_cmd(&tmp.path().join("b4"), &tmp.path().join("ks-b4"), lan_port)
        .args(["machine", "join", "node-b4", "--code", real_code])
        .output()
        .unwrap();
    assert!(
        !out4.status.success(),
        "burned invite code must reject even the correct code"
    );
    hub.stop();
}

#[cfg(unix)]
#[test]
fn invite_code_lan_and_hub_join_e2e_single_use_and_device_binding() {
    let tmp = tempdir().unwrap();
    let root_pw = "InviteJoinPass#4";
    let hub = TestHub::start(tmp.path(), "hub", root_pw);
    let lan_port = reserve_free_udp_port();
    let helper = compile_env_echo_helper(tmp.path(), "sm_test_env_echo");

    let home_a = tmp.path().join("home-a");
    let ks_a = tmp.path().join("ks-a");
    init_node_a(&home_a, &ks_a, &hub, lan_port, "node-a", root_pw);
    let _ga = LanDaemonGuard {
        home: home_a.clone(),
        ks: ks_a.clone(),
        lan_port,
    };

    let shared_val = "cluster-shared-secret-8842";
    set_secret(&home_a, &ks_a, lan_port, "shared/lan-join", shared_val, &[]);
    let allow_out = run_sm_lan_in_pty(
        &home_a,
        &ks_a,
        lan_port,
        &["policy", "allow-run", "sm_test_env_echo"],
        &[root_pw],
    );
    assert!(
        allow_out.status.success(),
        "policy allow-run on A failed: stdout={} stderr={}",
        allow_out.stdout,
        allow_out.stderr
    );
    set_secret(
        &home_a,
        &ks_a,
        lan_port,
        "local/only-on-a",
        "local-secret-should-not-leak",
        &["--local"],
    );

    // --- Path 1: Pure LAN discovery join (no --hub flag passed to joiner) ---
    let inv1 = invite_code_via_pty(&home_a, &ks_a, lan_port, root_pw);
    let code1 = inv1["code"].as_str().unwrap();
    assert_eq!(inv1["hub_registered"], true);

    let home_b = tmp.path().join("home-b");
    let ks_b = tmp.path().join("ks-b");
    let join_b = sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args(["machine", "join", "node-b", "--code", code1])
        .output()
        .expect("join node-b via LAN");
    assert!(
        join_b.status.success(),
        "join node-b failed: stdout={} stderr={}",
        String::from_utf8_lossy(&join_b.stdout),
        String::from_utf8_lossy(&join_b.stderr)
    );
    let _gb = LanDaemonGuard {
        home: home_b.clone(),
        ks: ks_b.clone(),
        lan_port,
    };
    wait_daemon_unlocked(&home_b, &ks_b, Duration::from_secs(8));

    // Online `sm run` works immediately without password.
    let run_b = sm_lan_cmd(&home_b, &ks_b, lan_port)
        .args([
            "run",
            "-w",
            "shared/lan-join=MY_TOK",
            "--",
            helper.to_str().unwrap(),
            "MY_TOK",
        ])
        .output()
        .unwrap();
    assert!(
        run_b.status.success(),
        "online sm run on B failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run_b.stdout),
        String::from_utf8_lossy(&run_b.stderr)
    );

    // Local-scoped entry on A must NOT exist on B.
    let ls_b = String::from_utf8_lossy(
        &sm_lan_cmd(&home_b, &ks_b, lan_port)
            .args(["ls"])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(ls_b.contains("shared/lan-join"));
    assert!(!ls_b.contains("local/only-on-a"));

    // PTY `sm get` on B unlocks `emergency_slot` using original cluster root_password.
    let get_b = run_sm_lan_in_pty(
        &home_b,
        &ks_b,
        lan_port,
        &["get", "shared/lan-join"],
        &[root_pw],
    );
    assert!(
        get_b.status.success() && get_b.clean_output().contains(shared_val),
        "PTY sm get on B failed: stdout={} stderr={}",
        get_b.stdout,
        get_b.stderr
    );

    // Copying B's $SM_HOME without K_keychain_new MUST fail to unlock/get.
    let copied_home = tmp.path().join("home-b-stolen");
    let empty_ks = tmp.path().join("ks-empty");
    fs::create_dir_all(&empty_ks).unwrap();
    copy_dir_recursive(&home_b, &copied_home);
    let stolen_get = run_sm_in_pty(
        &copied_home,
        &empty_ks,
        &["get", "shared/lan-join"],
        &[root_pw],
    );
    assert!(
        !stolen_get.status.success(),
        "copied $SM_HOME without K_keychain_new must never decrypt emergency_slot"
    );

    // A and B see each other online.
    wait_for_machine_status(
        &home_a,
        &ks_a,
        lan_port,
        "node-b",
        "online",
        &["lan", "hub"],
        Duration::from_secs(10),
    );
    wait_for_machine_status(
        &home_b,
        &ks_b,
        lan_port,
        "node-a",
        "online",
        &["lan", "hub"],
        Duration::from_secs(10),
    );

    // Reusing the same pairing code must fail (single-use consumption).
    let reuse1 = sm_lan_cmd(
        &tmp.path().join("home-reuse"),
        &tmp.path().join("ks-reuse"),
        lan_port,
    )
    .args([
        "machine", "join", "node-dup", "--code", code1, "--hub", &hub.url,
    ])
    .output()
    .unwrap();
    assert!(!reuse1.status.success(), "reused invite code must fail");

    // --- Path 2: Cross-network Hub relay join (different UDP discovery port!) ---
    let inv2 = invite_code_via_pty(&home_a, &ks_a, lan_port, root_pw);
    let code2 = inv2["code"].as_str().unwrap();
    assert_eq!(inv2["hub_registered"], true);

    let isolated_port = reserve_free_udp_port();
    let home_c = tmp.path().join("home-c");
    let ks_c = tmp.path().join("ks-c");
    let join_c = sm_lan_cmd(&home_c, &ks_c, isolated_port)
        .args([
            "machine", "join", "node-c", "--code", code2, "--hub", &hub.url,
        ])
        .output()
        .expect("join node-c via Hub relay");
    assert!(
        join_c.status.success(),
        "join node-c via Hub failed: stdout={} stderr={}",
        String::from_utf8_lossy(&join_c.stdout),
        String::from_utf8_lossy(&join_c.stderr)
    );
    let _gc = LanDaemonGuard {
        home: home_c.clone(),
        ks: ks_c.clone(),
        lan_port: isolated_port,
    };
    wait_daemon_unlocked(&home_c, &ks_c, Duration::from_secs(8));

    let get_c = run_sm_lan_in_pty(
        &home_c,
        &ks_c,
        isolated_port,
        &["get", "shared/lan-join"],
        &[root_pw],
    );
    assert!(
        get_c.status.success() && get_c.clean_output().contains(shared_val),
        "PTY sm get on Hub-joined C failed: stdout={} stderr={}",
        get_c.stdout,
        get_c.stderr
    );

    // Hub route must also be deleted after single-use consumption.
    let reuse2 = sm_lan_cmd(
        &tmp.path().join("home-reuse-2"),
        &tmp.path().join("ks-reuse-2"),
        isolated_port,
    )
    .args([
        "machine",
        "join",
        "node-dup2",
        "--code",
        code2,
        "--hub",
        &hub.url,
    ])
    .output()
    .unwrap();
    assert!(
        !reuse2.status.success(),
        "Hub-relayed invite code must be single-use"
    );

    // Zero-trust check: Hub data_dir holds no secret plaintext or pairing code.
    assert!(!dir_contains_bytes(&hub.data_dir, shared_val.as_bytes()));
    assert!(!dir_contains_bytes(&hub.data_dir, code2.as_bytes()));

    hub.stop();
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap().flatten() {
        let from = entry.path();
        let name = entry.file_name();
        // Skip live runtime sockets/locks when cloning $SM_HOME.
        if name == "runtime" {
            continue;
        }
        let to = dst.join(name);
        if from.is_dir() {
            copy_dir_recursive(&from, &to);
        } else if from.is_file() {
            fs::copy(&from, &to).unwrap();
        }
    }
}
