//! Shared integration-test harness providing:
//! - Strict `SM_DEVICE_KEYSTORE_DIR` isolation (never touches host macOS Keychain / Linux keyring).
//! - Real Unix PTY execution (`libc::openpty` + `setsid` + `ioctl(TIOCSCTTY)`) for `/dev/tty` prompts.
//! - Ephemeral `sm hub` + sharded `sm init` + `sm daemon` lifecycle guards.
//! - Safe non-forbidden test binary (`sm_test_env_echo`) compiled once per test dir.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tempfile::{tempdir, TempDir};

pub fn sm_bin() -> PathBuf {
    assert_cmd::cargo::cargo_bin!("sm").to_path_buf()
}

pub fn sm_cmd(home: &Path, keystore_dir: &Path) -> assert_cmd::Command {
    let mut c = assert_cmd::cargo::cargo_bin_cmd!("sm");
    c.env("SM_HOME", home)
        .env("SM_DEVICE_KEYSTORE_DIR", keystore_dir);
    c
}

pub fn extract_recovery_key(stdout: &str) -> String {
    stdout
        .lines()
        .map(str::trim)
        .find(|l| {
            !l.is_empty()
                && !l.contains("RECOVERY")
                && !l.contains("===")
                && !l.contains("Vault")
                && !l.contains("Machine")
                && !l.contains("Hub")
                && !l.contains("Local")
                && l.chars().all(|c| c.is_ascii_alphanumeric())
                && l.len() > 20
        })
        .expect("recovery key in sm init stdout")
        .to_string()
}

pub fn reserve_free_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

pub fn wait_tcp_ready(addr: &str, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if StdTcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("TCP listener not ready at {addr}");
}

#[cfg(unix)]
pub fn wait_socket(sock: &Path, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if sock.exists() && std::os::unix::net::UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("daemon socket not ready: {}", sock.display());
}

pub fn wait_daemon_unlocked(home: &Path, keystore_dir: &Path, timeout: Duration) {
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < timeout {
        let out = Command::new(sm_bin())
            .env("SM_HOME", home)
            .env("SM_DEVICE_KEYSTORE_DIR", keystore_dir)
            .args(["status", "--json"])
            .output()
            .expect("run sm status");
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&last) {
                if v["unlocked"] == true {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for daemon to unlock; last status={last}");
}

pub fn wait_daemon_locked(home: &Path, keystore_dir: &Path, timeout: Duration) {
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < timeout {
        let out = Command::new(sm_bin())
            .env("SM_HOME", home)
            .env("SM_DEVICE_KEYSTORE_DIR", keystore_dir)
            .args(["status", "--json"])
            .output()
            .expect("run sm status");
        last = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&last) {
                if v["unlocked"] == false {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for daemon to lock; last status={last}");
}

pub struct DaemonGuard {
    home: PathBuf,
    keystore_dir: PathBuf,
}

impl DaemonGuard {
    pub fn new(home: &Path, keystore_dir: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
            keystore_dir: keystore_dir.to_path_buf(),
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(sm_bin())
            .env("SM_HOME", &self.home)
            .env("SM_DEVICE_KEYSTORE_DIR", &self.keystore_dir)
            .args(["daemon", "stop"])
            .output();
    }
}

pub struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    pub fn new(child: Child) -> Self {
        Self { child }
    }

    pub fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

pub struct TestHub {
    pub data_dir: PathBuf,
    pub token_file: PathBuf,
    pub listen_addr: String,
    pub url: String,
    pub guard: ChildGuard,
}

impl TestHub {
    pub fn start(base: &Path, name: &str, root_password: &str) -> Self {
        let data_dir = base.join(format!("{name}-data"));
        let token_file = base.join(format!("{name}.token"));
        let mut init_child = Command::new(sm_bin())
            .args([
                "hub",
                "init",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--token-file",
                token_file.to_str().unwrap(),
                "--root-password-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sm hub init");
        init_child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{root_password}\n").as_bytes())
            .unwrap();
        let init_out = init_child.wait_with_output().expect("wait sm hub init");
        assert!(
            init_out.status.success(),
            "sm hub init failed: stdout={} stderr={}",
            String::from_utf8_lossy(&init_out.stdout),
            String::from_utf8_lossy(&init_out.stderr)
        );

        let port = reserve_free_port();
        let listen_addr = format!("127.0.0.1:{port}");
        let url = format!("smhub://{listen_addr}");
        let child = Command::new(sm_bin())
            .args([
                "hub",
                "run",
                "--listen",
                &listen_addr,
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--token-file",
                token_file.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sm hub run");
        wait_tcp_ready(&listen_addr, Duration::from_secs(5));
        Self {
            data_dir,
            token_file,
            listen_addr,
            url,
            guard: ChildGuard::new(child),
        }
    }

    pub fn stop(mut self) {
        self.guard.kill_and_wait();
    }
}

pub struct TestHubAndVault {
    // Rust drops fields in declaration order. Stop the daemon while the
    // Hub, socket, PID file and test keystore are still available.
    pub daemon: DaemonGuard,
    pub hub: Option<TestHub>,
    pub home: PathBuf,
    pub keystore_dir: PathBuf,
    pub root_password: String,
    pub recovery_key: String,
    pub _tmp: TempDir,
}

impl TestHubAndVault {
    pub fn new(machine_name: &str, root_password: &str) -> Self {
        let tmp = tempdir().unwrap();
        let hub = TestHub::start(tmp.path(), "hub", root_password);
        let home = tmp.path().join("sm_home");
        let keystore_dir = tmp.path().join("keystore");

        let mut init_child = Command::new(sm_bin())
            .env("SM_HOME", &home)
            .env("SM_DEVICE_KEYSTORE_DIR", &keystore_dir)
            .args([
                "init",
                "--name",
                machine_name,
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
            .write_all(format!("{root_password}\n").as_bytes())
            .unwrap();
        let init_out = init_child.wait_with_output().expect("wait sm init");
        assert!(
            init_out.status.success(),
            "sm init failed: stdout={} stderr={}",
            String::from_utf8_lossy(&init_out.stdout),
            String::from_utf8_lossy(&init_out.stderr)
        );
        let recovery_key = extract_recovery_key(&String::from_utf8_lossy(&init_out.stdout));

        let daemon = DaemonGuard::new(&home, &keystore_dir);
        let start_out = Command::new(sm_bin())
            .env("SM_HOME", &home)
            .env("SM_DEVICE_KEYSTORE_DIR", &keystore_dir)
            .args(["daemon", "start"])
            .output()
            .expect("spawn sm daemon start");
        assert!(
            start_out.status.success(),
            "daemon start failed: {}",
            String::from_utf8_lossy(&start_out.stderr)
        );
        #[cfg(unix)]
        wait_socket(&home.join("runtime/smd.sock"), Duration::from_secs(8));
        wait_daemon_unlocked(&home, &keystore_dir, Duration::from_secs(8));

        Self {
            _tmp: tmp,
            hub: Some(hub),
            home,
            keystore_dir,
            root_password: root_password.to_string(),
            recovery_key,
            daemon,
        }
    }

    pub fn hub(&self) -> &TestHub {
        self.hub.as_ref().expect("hub is running")
    }

    pub fn stop_hub(&mut self) {
        if let Some(h) = self.hub.take() {
            h.stop();
        }
    }

    pub fn restart_daemon(&self) {
        let _ = Command::new(sm_bin())
            .env("SM_HOME", &self.home)
            .env("SM_DEVICE_KEYSTORE_DIR", &self.keystore_dir)
            .args(["daemon", "stop"])
            .output();
        let out = Command::new(sm_bin())
            .env("SM_HOME", &self.home)
            .env("SM_DEVICE_KEYSTORE_DIR", &self.keystore_dir)
            .args(["daemon", "start"])
            .output()
            .expect("restart daemon");
        assert!(
            out.status.success(),
            "daemon restart failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        #[cfg(unix)]
        wait_socket(&self.home.join("runtime/smd.sock"), Duration::from_secs(8));
    }

    pub fn set_secret(&self, name: &str, kind: &str, value: &str) {
        let mut child = Command::new(sm_bin())
            .env("SM_HOME", &self.home)
            .env("SM_DEVICE_KEYSTORE_DIR", &self.keystore_dir)
            .args(["set", name, "--kind", kind])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sm set");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
        let out = child.wait_with_output().expect("wait sm set");
        assert!(
            out.status.success(),
            "sm set {name} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Output captured from running `sm` inside a real Unix pseudo-terminal (`/dev/tty`).
#[derive(Debug)]
pub struct PtyOutput {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

impl PtyOutput {
    /// Return stdout after removing interactive prompt lines emitted before the real output.
    pub fn clean_output(&self) -> String {
        let mut out = self.stdout.replace("\r\n", "\n");
        for prompt in [
            "Root password: \n",
            "Root password: ",
            "Current root password: \n",
            "Current root password: ",
            "New root password: \n",
            "New root password: ",
            "Confirm root password: \n",
            "Confirm root password: ",
            "Recovery key: \n",
            "Recovery key: ",
        ] {
            out = out.replace(prompt, "");
        }
        out
    }
}

/// Run `sm` inside a real Unix pseudo-terminal (`libc::openpty` + `setsid` + `TIOCSCTTY`)
/// so `isatty(STDIN_FILENO)==1`, `isatty(STDOUT_FILENO)==1`, and `/dev/tty` attaches to
/// the PTY slave. Each string in `inputs` is sent when a prompt (`: `) appears.
#[cfg(unix)]
pub fn run_sm_in_pty(
    home: &Path,
    keystore_dir: &Path,
    args: &[&str],
    inputs: &[&str],
) -> PtyOutput {
    let mut cmd = Command::new(sm_bin());
    cmd.env("SM_HOME", home)
        .env("SM_DEVICE_KEYSTORE_DIR", keystore_dir);
    run_command_in_pty(cmd, args, inputs)
}

#[cfg(unix)]
pub fn run_command_in_pty(mut cmd: Command, args: &[&str], inputs: &[&str]) -> PtyOutput {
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
    assert_eq!(rc, 0, "openpty failed: {}", std::io::Error::last_os_error());

    let slave_stdin = unsafe { libc::dup(slave_fd) };
    let slave_stdout = unsafe { libc::dup(slave_fd) };
    assert!(slave_stdin >= 0 && slave_stdout >= 0, "dup slave fd failed");

    cmd.args(args)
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
    // Put master fd in non-blocking mode so we can respond to prompts without stalling.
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
    let timeout = Duration::from_secs(30);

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
                    // Drain any remaining buffered PTY output briefly.
                    std::thread::sleep(Duration::from_millis(20));
                    while let Ok(n) = master.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        out_bytes.extend_from_slice(&buf[..n]);
                    }
                    break;
                }
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                // Linux signals slave EOF via EIO on the PTY master.
                break;
            }
            Err(_) => break,
        }
    }

    let status = child.wait().expect("wait pty child");
    let stderr = stderr_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out_bytes).into_owned();
    PtyOutput {
        status,
        stdout,
        stderr,
    }
}

/// Compile a minimal non-forbidden helper binary (`sm_test_env_echo`) that prints
/// the value of the env var passed as argv[1]. Used to test allowlisted `sm run`
/// injection and redaction without triggering the interpreter/env-dump blocklist.
pub fn compile_env_echo_helper(dir: &Path, binary_name: &str) -> PathBuf {
    let src_path = dir.join(format!("{binary_name}.rs"));
    let bin_path = dir.join(binary_name);
    if bin_path.is_file() {
        return bin_path;
    }
    let source = r#"
fn main() {
    let key = std::env::args().nth(1).expect("env key");
    match std::env::var(&key) {
        Ok(v) => {
            if std::env::args().any(|a| a == "--stderr") {
                eprintln!("{v}");
            } else {
                println!("{v}");
            }
        }
        Err(_) => std::process::exit(2),
    }
}
"#;
    std::fs::write(&src_path, source).expect("write helper source");
    let status = Command::new("rustc")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("compile helper with rustc");
    assert!(status.success(), "rustc failed compiling {binary_name}");
    bin_path
}
