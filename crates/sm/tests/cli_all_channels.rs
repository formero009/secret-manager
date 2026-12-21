//! End-to-end integration tests covering all multi-machine sync & relay channels:
//! 1. CLI-driven encrypted sync over a real local bare Git repository and a real
//!    local SigV4-verifying Mock S3 server (including locked-vault behavior,
//!    tombstone propagation, and zero-plaintext storage assertions).
//! 2. Real `sm hub keygen` + `sm hub run` subprocess with two pure-NAT managed
//!    machines (`node-a` and `node-b`) that have NO SSH endpoints configured:
//!    - auto-connect reverse tunnel on unlock (`sm hub online`, lock/unlock lifecycle);
//!    - bidirectional encrypted sync via `sm hub` (`sm sync`);
//!    - cross-machine MCP `workspace_list` / `workspace_read` / `workspace_edit` /
//!      `workspace_exec` over the Hub E2EE reverse tunnel (including `.env`
//!      `policy_denied`, OS sandbox enforcement, and secret redaction);
//!    - `use_http(via="node-b")` proving execution & secret expansion happen on
//!      `node-b` and response is redacted;
//!    - `use.transfer` (put & get) over Hub E2EE tunnel staging with SHA-256
//!      summary only, zero staging leftovers, and recursive rejection.
//!
//! All tests run in isolated `tempfile::TempDir` roots and never touch `~/.sm`.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use assert_cmd::cargo::cargo_bin_cmd;
use sm_actions::{build_canonical_query_string, hmac_sha256, sha256_hex};
use sm_core::SYNC_ENVELOPE_MAGIC;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

fn reserve_free_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn write_executable(path: &Path, script: &str) {
    std::fs::write(path, script).unwrap();
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(path, perms).unwrap();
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
                "clientInfo": { "name": "all-channels-test", "version": "0" }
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

fn collect_all_bytes_recursively(dir: &Path, out: &mut Vec<u8>) {
    if !dir.exists() {
        return;
    }
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_all_bytes_recursively(&path, out);
        } else if path.is_file() {
            out.extend_from_slice(&std::fs::read(&path).unwrap());
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn git_all_object_bytes(repo_path: &Path) -> Vec<u8> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["cat-file", "--batch-all-objects", "--batch"])
        .output()
        .expect("git cat-file");
    assert!(
        out.status.success(),
        "git cat-file failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Bootstrap two managed nodes sharing the same vault master key & cluster key
/// via `sm init`, `sm machine init`, `sm migrate`, and `sm machine join-init`.
fn bootstrap_two_cli_nodes(
    root: &Path,
    password: &str,
    hub_enabled: bool,
) -> (PathBuf, PathBuf, DaemonGuard, DaemonGuard) {
    let home_a = root.join("node-a");
    let home_b = root.join("node-b");
    let mig_key = root.join("mig.key");
    let seed_pkg = root.join("seed.smpkg");
    let cluster_key = root.join("cluster.key");

    let guard_a = DaemonGuard::new(&home_a);
    let guard_b = DaemonGuard::new(&home_b);

    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_PASSWORD", password)
        .arg("init")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["migrate", "keygen", mig_key.to_str().unwrap()])
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "migrate",
            "export",
            seed_pkg.to_str().unwrap(),
            "--migration-key-file",
            mig_key.to_str().unwrap(),
        ])
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_a.join("runtime/smd.sock"), Duration::from_secs(8));

    let mut init_args = vec![
        "machine",
        "init",
        "--name",
        "node-a",
        "--cluster-key-out",
        cluster_key.to_str().unwrap(),
    ];
    if hub_enabled {
        init_args.push("--hub-enabled");
    }
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(&init_args)
        .assert()
        .success();

    let mut join_args = vec![
        "machine",
        "join-init",
        "--name",
        "node-b",
        "--cluster-key-file",
        cluster_key.to_str().unwrap(),
        "--migrate-package",
        seed_pkg.to_str().unwrap(),
        "--migration-key-file",
        mig_key.to_str().unwrap(),
    ];
    if hub_enabled {
        join_args.push("--hub-enabled");
    }
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args(&join_args)
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(8));

    sm_cmd()
        .env("SM_HOME", &home_b)
        .env("SM_PASSWORD", password)
        .arg("unlock")
        .assert()
        .success();

    (home_a, home_b, guard_a, guard_b)
}

// ---------------------------------------------------------------------------
// Local SigV4-verifying Mock S3 server (path-style ListObjectsV2 / GET / PUT)
// ---------------------------------------------------------------------------

struct MockS3State {
    bucket: String,
    region: String,
    access_key: String,
    secret_key: String,
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    verified_requests: AtomicUsize,
    rejected_requests: AtomicUsize,
}

struct MockS3Handle {
    endpoint: String,
    state: Arc<MockS3State>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for MockS3Handle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl MockS3Handle {
    fn start(bucket: &str, region: &str, access_key: &str, secret_key: &str) -> Self {
        let state = Arc::new(MockS3State {
            bucket: bucket.to_string(),
            region: region.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            objects: Mutex::new(BTreeMap::new()),
            verified_requests: AtomicUsize::new(0),
            rejected_requests: AtomicUsize::new(0),
        });
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let st = Arc::clone(&state);

        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let _ = addr_tx.send(format!("http://{addr}"));
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { break };
                            let st_conn = Arc::clone(&st);
                            tokio::spawn(async move {
                                let _ = handle_mock_s3_conn(stream, st_conn).await;
                            });
                        }
                    }
                }
            });
        });

        let endpoint = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        Self {
            endpoint,
            state,
            shutdown_tx: Some(shutdown_tx),
            thread: Some(thread),
        }
    }
}

async fn handle_mock_s3_conn(
    mut stream: TcpStream,
    state: Arc<MockS3State>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut header_end = None;
    let mut tmp = [0u8; 4096];

    while header_end.is_none() {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
        }
    }
    let header_end = header_end.unwrap();
    let head_str = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };

    if !verify_sigv4(&state, &method, raw_path, raw_query, &headers, &body) {
        state.rejected_requests.fetch_add(1, Ordering::SeqCst);
        write_http(
            &mut stream,
            403,
            "Forbidden",
            "application/xml",
            b"<Error><Code>SignatureDoesNotMatch</Code></Error>",
        )
        .await?;
        return Ok(());
    }
    state.verified_requests.fetch_add(1, Ordering::SeqCst);

    let bucket_prefix = format!("/{}", state.bucket);
    if method == "GET" && (raw_path == bucket_prefix || raw_path == format!("{bucket_prefix}/")) {
        let qmap = parse_query(raw_query);
        let prefix = qmap.get("prefix").cloned().unwrap_or_default();
        let keys: Vec<(String, usize)> = {
            let guard = state.objects.lock().unwrap();
            guard
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.len()))
                .collect()
        };
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        );
        xml.push_str(&format!("<Name>{}</Name>", xml_escape(&state.bucket)));
        xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(&prefix)));
        xml.push_str("<IsTruncated>false</IsTruncated>");
        for (k, sz) in keys {
            xml.push_str(&format!(
                "<Contents><Key>{}</Key><Size>{sz}</Size></Contents>",
                xml_escape(&k)
            ));
        }
        xml.push_str("</ListBucketResult>");
        write_http(&mut stream, 200, "OK", "application/xml", xml.as_bytes()).await?;
        return Ok(());
    }

    let Some(encoded_key) = raw_path.strip_prefix(&format!("{bucket_prefix}/")) else {
        write_http(
            &mut stream,
            404,
            "Not Found",
            "application/xml",
            b"<Error><Code>NoSuchBucket</Code></Error>",
        )
        .await?;
        return Ok(());
    };
    let key = percent_decode(encoded_key);

    match method.as_str() {
        "GET" => {
            let obj = state.objects.lock().unwrap().get(&key).cloned();
            match obj {
                Some(data) => {
                    write_http(&mut stream, 200, "OK", "application/octet-stream", &data).await?
                }
                None => {
                    write_http(
                        &mut stream,
                        404,
                        "Not Found",
                        "application/xml",
                        b"<Error><Code>NoSuchKey</Code></Error>",
                    )
                    .await?
                }
            }
        }
        "PUT" => {
            state.objects.lock().unwrap().insert(key, body);
            write_http(&mut stream, 200, "OK", "application/octet-stream", b"").await?;
        }
        _ => {
            write_http(
                &mut stream,
                405,
                "Method Not Allowed",
                "text/plain",
                b"method not allowed",
            )
            .await?;
        }
    }
    Ok(())
}

async fn write_http(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn verify_sigv4(
    state: &MockS3State,
    method: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
        return false;
    };
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = Some(v);
        }
    }
    let (Some(credential), Some(signed_headers), Some(signature)) =
        (credential, signed_headers, signature)
    else {
        return false;
    };

    let cred_parts: Vec<&str> = credential.split('/').collect();
    if cred_parts.len() != 5 {
        return false;
    }
    let (ak, date_stamp, region, service, terminator) = (
        cred_parts[0],
        cred_parts[1],
        cred_parts[2],
        cred_parts[3],
        cred_parts[4],
    );
    if ak != state.access_key
        || region != state.region
        || service != "s3"
        || terminator != "aws4_request"
    {
        return false;
    }

    let Some(amz_date) = headers.get("x-amz-date") else {
        return false;
    };
    if !amz_date.starts_with(date_stamp) {
        return false;
    }
    let actual_payload_hash = sha256_hex(body);
    let Some(hdr_payload_hash) = headers.get("x-amz-content-sha256") else {
        return false;
    };
    if hdr_payload_hash != &actual_payload_hash {
        return false;
    }

    let qpairs: Vec<(String, String)> = parse_query(raw_query).into_iter().collect();
    let qrefs: Vec<(&str, &str)> = qpairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let canonical_query = build_canonical_query_string(&qrefs);

    let mut canonical_headers = String::new();
    for h in signed_headers.split(';') {
        let Some(v) = headers.get(h) else {
            return false;
        };
        canonical_headers.push_str(h);
        canonical_headers.push(':');
        canonical_headers.push_str(v.trim());
        canonical_headers.push('\n');
    }

    let canonical_request = format!(
        "{method}\n{raw_path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{actual_payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", state.secret_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = sm_actions::hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    expected_sig == signature
}

fn parse_query(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if raw.is_empty() {
        return map;
    }
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        map.insert(k, v);
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// ---------------------------------------------------------------------------
// Test 1: CLI-driven Bare Git + SigV4 Mock S3 dual-node encrypted sync
// ---------------------------------------------------------------------------

#[test]
fn cli_sync_git_and_mock_s3_end_to_end() {
    let dir = tempdir().unwrap();
    let password = "all-channels-git-s3-pass";
    let (home_a, home_b, _guard_a, _guard_b) = bootstrap_two_cli_nodes(dir.path(), password, false);

    // === Part 1: Bare Git encrypted sync via `sm sync` CLI ===
    let bare_repo = dir.path().join("sync-remote.git");
    std::fs::create_dir_all(&bare_repo).unwrap();
    let git_init = Command::new("git")
        .arg("-C")
        .arg(&bare_repo)
        .args(["init", "--bare"])
        .output()
        .expect("git init --bare");
    assert!(git_init.status.success());

    let repo_a = dir.path().join("git-work-a");
    let repo_b = dir.path().join("git-work-b");

    for (home, repo) in [(&home_a, &repo_a), (&home_b, &repo_b)] {
        sm_cmd()
            .env("SM_HOME", home)
            .args([
                "sync",
                "config",
                "--auto-sync",
                "false",
                "--git-enabled",
                "true",
                "--git-repo-path",
                repo.to_str().unwrap(),
                "--git-remote",
                bare_repo.to_str().unwrap(),
                "--git-branch",
                "main",
            ])
            .assert()
            .success();
    }

    let git_sec_a = "GIT_SECRET_FROM_A_994411";
    let git_sec_b = "GIT_SECRET_FROM_B_883322";
    let git_desc_a = "UniqueGitDescAlpha";
    let git_desc_b = "UniqueGitDescBeta";

    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["set", "git/from-a", "--kind", "token", "--desc", git_desc_a])
        .write_stdin(git_sec_a)
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["set", "git/from-b", "--kind", "token", "--desc", git_desc_b])
        .write_stdin(git_sec_b)
        .assert()
        .success();

    // Lock Node A to prove Git sync works even while vault is locked.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .arg("lock")
        .assert()
        .success();

    let sync_a1 = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(
        sync_a1.status.success(),
        "git sync on locked A failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_a1.stdout),
        String::from_utf8_lossy(&sync_a1.stderr)
    );
    let sync_a1_json: serde_json::Value = serde_json::from_slice(&sync_a1.stdout).unwrap();
    assert_eq!(sync_a1_json["ok"], true, "{sync_a1_json}");
    assert_eq!(sync_a1_json["reports"][0]["backend"], "git");
    assert_eq!(sync_a1_json["reports"][0]["pushed"], true);

    // Node B pulls A's bundle and pushes its own.
    let sync_b1 = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(sync_b1.status.success());
    let sync_b1_json: serde_json::Value = serde_json::from_slice(&sync_b1.stdout).unwrap();
    assert_eq!(sync_b1_json["ok"], true, "{sync_b1_json}");
    assert_eq!(sync_b1_json["reports"][0]["backend"], "git");
    assert_eq!(sync_b1_json["reports"][0]["pulled_peers"], 1);
    assert!(
        sync_b1_json["reports"][0]["local_merged"]["secrets_added"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // Node A pulls B's bundle while still locked, then unlocks and reads B's plaintext & description.
    let sync_a2 = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(sync_a2.status.success());
    let sync_a2_json: serde_json::Value = serde_json::from_slice(&sync_a2.stdout).unwrap();
    assert_eq!(sync_a2_json["ok"], true, "{sync_a2_json}");
    assert_eq!(sync_a2_json["reports"][0]["pulled_peers"], 1);

    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_PASSWORD", password)
        .arg("unlock")
        .assert()
        .success();

    let got_b_on_a = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["get", "git/from-b"])
        .output()
        .unwrap();
    assert!(got_b_on_a.status.success());
    assert_eq!(String::from_utf8_lossy(&got_b_on_a.stdout), git_sec_b);

    let got_a_on_b = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["get", "git/from-a"])
        .output()
        .unwrap();
    assert!(got_a_on_b.status.success());
    assert_eq!(String::from_utf8_lossy(&got_a_on_b.stdout), git_sec_a);

    // Verify zero plaintext leakage inside the bare Git repository object database.
    let bare_bytes = git_all_object_bytes(&bare_repo);
    for sensitive in [
        git_sec_a,
        git_sec_b,
        git_desc_a,
        git_desc_b,
        "git/from-a",
        "git/from-b",
    ] {
        assert!(
            !contains_subslice(&bare_bytes, sensitive.as_bytes()),
            "plaintext '{sensitive}' leaked into bare git repo!"
        );
    }

    // === Part 2: SigV4-verifying Mock S3 encrypted sync via `sm sync` CLI ===
    let s3_ak = "AKIAE2ETESTKEY001";
    let s3_sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYE2ESECRET";
    let mock_s3 = MockS3Handle::start("sm-sync-bucket", "us-east-1", s3_ak, s3_sk);

    for home in [&home_a, &home_b] {
        sm_cmd()
            .env("SM_HOME", home)
            .args(["set", "s3/ak", "--kind", "token"])
            .write_stdin(s3_ak)
            .assert()
            .success();
        sm_cmd()
            .env("SM_HOME", home)
            .args(["set", "s3/sk", "--kind", "password"])
            .write_stdin(s3_sk)
            .assert()
            .success();
        sm_cmd()
            .env("SM_HOME", home)
            .args([
                "sync",
                "config",
                "--git-enabled",
                "false",
                "--s3-enabled",
                "true",
                "--s3-endpoint",
                &mock_s3.endpoint,
                "--s3-region",
                "us-east-1",
                "--s3-bucket",
                "sm-sync-bucket",
                "--s3-prefix",
                "team-prod",
                "--s3-access-key-secret",
                "s3/ak",
                "--s3-secret-key-secret",
                "s3/sk",
                "--s3-path-style",
                "true",
            ])
            .assert()
            .success();

        // Confirm sync.json never stores S3 plaintext credentials.
        let sync_cfg_raw = std::fs::read_to_string(home.join("sync.json")).unwrap();
        assert!(!sync_cfg_raw.contains(s3_ak));
        assert!(!sync_cfg_raw.contains(s3_sk));
    }

    // Verify S3 sync explicitly returns `locked` when vault is locked.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .arg("lock")
        .assert()
        .success();
    let locked_s3 = sm_cmd()
        .env("SM_HOME", &home_a)
        .arg("sync")
        .output()
        .unwrap();
    assert!(!locked_s3.status.success());
    let locked_err = String::from_utf8_lossy(&locked_s3.stderr);
    assert!(
        locked_err.contains("locked"),
        "expected locked error for S3 sync while locked, got: {locked_err}"
    );
    sm_cmd()
        .env("SM_HOME", &home_a)
        .env("SM_PASSWORD", password)
        .arg("unlock")
        .assert()
        .success();

    let s3_sec_a = "S3_SECRET_ALPHA_771122";
    let s3_sec_b = "S3_SECRET_BETA_662233";
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "set",
            "s3/from-a",
            "--kind",
            "token",
            "--desc",
            "Synced via S3 from A",
        ])
        .write_stdin(s3_sec_a)
        .assert()
        .success();
    // Delete `git/from-a` on Node A to test tombstone sync through S3.
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["rm", "git/from-a"])
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home_b)
        .args([
            "set",
            "s3/from-b",
            "--kind",
            "token",
            "--desc",
            "Synced via S3 from B",
        ])
        .write_stdin(s3_sec_b)
        .assert()
        .success();

    // A -> S3 -> B -> S3 -> A
    let s3_a1 = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(
        s3_a1.status.success(),
        "s3 sync A1 failed: {}",
        String::from_utf8_lossy(&s3_a1.stderr)
    );
    let s3_a1_json: serde_json::Value = serde_json::from_slice(&s3_a1.stdout).unwrap();
    assert_eq!(s3_a1_json["ok"], true, "{s3_a1_json}");
    assert_eq!(s3_a1_json["reports"][0]["backend"], "s3");
    assert_eq!(s3_a1_json["reports"][0]["pushed"], true);
    assert!(s3_a1_json["reports"][0]["bytes_pushed"].as_u64().unwrap() > 0);

    let s3_b1 = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(s3_b1.status.success());
    let s3_b1_json: serde_json::Value = serde_json::from_slice(&s3_b1.stdout).unwrap();
    assert_eq!(s3_b1_json["ok"], true, "{s3_b1_json}");
    assert_eq!(s3_b1_json["reports"][0]["pulled_peers"], 1);

    let s3_a2 = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(s3_a2.status.success());
    let s3_a2_json: serde_json::Value = serde_json::from_slice(&s3_a2.stdout).unwrap();
    assert_eq!(s3_a2_json["ok"], true, "{s3_a2_json}");
    assert_eq!(s3_a2_json["reports"][0]["pulled_peers"], 1);

    // Verify S3 SigV4 was strictly verified and all stored objects are sealed SMSYNC1\0 blobs.
    assert!(mock_s3.state.verified_requests.load(Ordering::SeqCst) >= 6);
    assert_eq!(mock_s3.state.rejected_requests.load(Ordering::SeqCst), 0);
    {
        let objs = mock_s3.state.objects.lock().unwrap();
        assert_eq!(objs.len(), 2, "expected 2 node bundles in mock S3");
        for (k, v) in objs.iter() {
            assert!(k.starts_with("team-prod/bundles/"), "unexpected key {k}");
            assert!(v.starts_with(SYNC_ENVELOPE_MAGIC));
            for sensitive in [s3_sec_a, s3_sec_b, "s3/from-a", "s3/from-b", s3_ak, s3_sk] {
                assert!(
                    !contains_subslice(v, sensitive.as_bytes()),
                    "plaintext '{sensitive}' leaked into S3 object {k}"
                );
            }
        }
    }

    // Verify convergence + tombstone deletion on both nodes.
    let got_s3_b = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["get", "s3/from-b"])
        .output()
        .unwrap();
    assert!(got_s3_b.status.success());
    assert_eq!(String::from_utf8_lossy(&got_s3_b.stdout), s3_sec_b);

    let got_s3_a = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["get", "s3/from-a"])
        .output()
        .unwrap();
    assert!(got_s3_a.status.success());
    assert_eq!(String::from_utf8_lossy(&got_s3_a.stdout), s3_sec_a);

    let deleted_on_b = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["get", "git/from-a"])
        .output()
        .unwrap();
    assert!(
        !deleted_on_b.status.success(),
        "tombstone must keep git/from-a deleted on B"
    );

    // === Part 3: Combined Git + S3 sync reports both backends cleanly ===
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["sync", "config", "--git-enabled", "true"])
        .assert()
        .success();
    let multi_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .arg("sync")
        .output()
        .unwrap();
    assert!(multi_out.status.success());
    let multi_text = String::from_utf8_lossy(&multi_out.stdout);
    assert!(multi_text.contains("[git]"), "{multi_text}");
    assert!(multi_text.contains("[s3]"), "{multi_text}");
}

// ---------------------------------------------------------------------------
// Test 2: Zero-trust `sm hub` + dual NAT nodes (NO SSH) full E2E
// ---------------------------------------------------------------------------

#[test]
fn cli_hub_zero_trust_nat_peers_sync_workspace_and_via_relay() {
    let dir = tempdir().unwrap();
    let password = "all-channels-hub-pass";

    // 1. `sm hub keygen` creates 0600 smhub1_ token file and refuses to overwrite.
    let token_file = dir.path().join("hub.token");
    sm_cmd()
        .args(["hub", "keygen", token_file.to_str().unwrap()])
        .assert()
        .success();

    let token_mode = std::fs::metadata(&token_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(token_mode, 0o600);
    let token_text = std::fs::read_to_string(&token_file).unwrap();
    assert!(token_text.trim().starts_with("smhub1_"));

    // Second keygen on existing file must fail (no overwrite).
    sm_cmd()
        .args(["hub", "keygen", token_file.to_str().unwrap()])
        .assert()
        .failure();

    // 2. Start real `sm hub run` subprocess.
    let hub_port = reserve_free_port();
    let hub_listen = format!("127.0.0.1:{hub_port}");
    let hub_url = format!("smhub://{hub_listen}");
    let hub_data = dir.path().join("hub-data");
    let hub_child = Command::new(sm_bin())
        .args([
            "hub",
            "run",
            "--listen",
            &hub_listen,
            "--data-dir",
            hub_data.to_str().unwrap(),
            "--token-file",
            token_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sm hub run");
    let _hub_guard = ChildGuard::new(hub_child);
    wait_tcp_ready(&hub_listen, Duration::from_secs(8));

    // 3. Bootstrap two pure-NAT nodes (NO SSH endpoints) with hub_enabled=true.
    let (home_a, home_b, _guard_a, _guard_b) = bootstrap_two_cli_nodes(dir.path(), password, true);

    // Prepare mock scp ONLY for Node B to test `use.transfer(via="node-b")` over Hub tunnel.
    let ext_target_root = dir.path().join("ext-target-fs");
    std::fs::create_dir_all(ext_target_root.join("srv")).unwrap();
    std::fs::write(
        ext_target_root.join("srv/remote-from-ext.txt"),
        "REMOTE_EXT_CONTENT_VIA_HUB_8899\n",
    )
    .unwrap();
    let mock_scp = dir.path().join("mock-scp.sh");
    write_executable(
        &mock_scp,
        &format!(
            r#"#!/bin/sh
set -eu
ROOT="{}"
# Last two positional args are src and dst
prev=""
last=""
for arg in "$@"; do
  prev="$last"
  last="$arg"
done
case "$prev" in
  *:*)
    rpath="${{prev#*:}}"
    cp "$ROOT/$rpath" "$last"
    ;;
  *)
    rpath="${{last#*:}}"
    mkdir -p "$(dirname "$ROOT/$rpath")"
    cp "$prev" "$ROOT/$rpath"
    ;;
esac
"#,
            ext_target_root.display()
        ),
    );

    // Restart Node B's daemon with SM_SCP_BIN pointing to mock_scp (so Node B alone can reach ext-target).
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["daemon", "stop"])
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_b)
        .env("SM_SCP_BIN", &mock_scp)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&home_b.join("runtime/smd.sock"), Duration::from_secs(8));

    // Store hub auth token in both vaults and enable Hub backend in sync.json.
    for home in [&home_a, &home_b] {
        sm_cmd()
            .env("SM_HOME", home)
            .args(["set", "hub/token", "--kind", "token"])
            .write_stdin(token_text.trim())
            .assert()
            .success();
        sm_cmd()
            .env("SM_HOME", home)
            .args([
                "sync",
                "config",
                "--hub-enabled",
                "true",
                "--hub-url",
                &hub_url,
                "--hub-auth-token-secret",
                "hub/token",
            ])
            .assert()
            .success();
    }

    // Wait until `sm hub online --json` reports BOTH node-a and node-b connected.
    let wait_online = |home: &Path, expected_names: &[&str]| -> serde_json::Value {
        let start = Instant::now();
        let mut last = serde_json::Value::Null;
        while start.elapsed() < Duration::from_secs(10) {
            let out = sm_cmd()
                .env("SM_HOME", home)
                .args(["hub", "online", "--json"])
                .output()
                .unwrap();
            if out.status.success() {
                let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                let names: Vec<String> = v["peers"]
                    .as_array()
                    .unwrap_or(&vec![])
                    .iter()
                    .filter_map(|p| p["machine_name"].as_str().map(str::to_string))
                    .collect();
                if expected_names.iter().all(|n| names.iter().any(|x| x == n))
                    && names.len() == expected_names.len()
                {
                    return v;
                }
                last = v;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        panic!("timed out waiting for hub online {expected_names:?}; last={last}");
    };

    let online_both = wait_online(&home_a, &["node-a", "node-b"]);
    assert_eq!(online_both["hub_enabled"], true);
    assert_eq!(online_both["tunnel_connected"], true);
    assert!(!online_both.to_string().contains(token_text.trim()));

    // Verify human-readable `sm hub online` and `sm sync status` output.
    let online_text = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["hub", "online"])
        .output()
        .unwrap();
    assert!(online_text.status.success());
    let online_stdout = String::from_utf8_lossy(&online_text.stdout);
    assert!(online_stdout.contains("node-a"), "{online_stdout}");
    assert!(online_stdout.contains("node-b"), "{online_stdout}");
    assert!(!online_stdout.contains(token_text.trim()));

    // Verify agent principal can query `hub.online` metadata without getting token plaintext.
    let agent_tok_a = std::fs::read_to_string(home_a.join("runtime/agent.token")).unwrap();
    let agent_hub_online = rpc_call(
        &home_a.join("runtime/smd.sock"),
        "agent",
        agent_tok_a.trim(),
        "hub.online",
        serde_json::json!({}),
    );
    assert!(
        agent_hub_online.get("error").is_none(),
        "agent hub.online failed: {agent_hub_online}"
    );
    assert_eq!(
        agent_hub_online["result"]["peers"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(!agent_hub_online.to_string().contains(token_text.trim()));

    // Verify lock stops tunnel (node-b goes offline) and unlock auto-reconnects it!
    sm_cmd()
        .env("SM_HOME", &home_b)
        .arg("lock")
        .assert()
        .success();
    let _ = wait_online(&home_a, &["node-a"]);
    sm_cmd()
        .env("SM_HOME", &home_b)
        .env("SM_PASSWORD", password)
        .arg("unlock")
        .assert()
        .success();
    let _ = wait_online(&home_a, &["node-a", "node-b"]);

    // 4. Bidirectional encrypted sync of secrets, descriptions, and external SSH profile via Hub.
    let secret_a_val = "HUB_SECRET_ALPHA_334455";
    let secret_b_val = "HUB_SECRET_BETA_987654321";
    let ext_ssh_pass = "EXT_SSH_PASS_HUB_RELAY_777";

    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "set",
            "app/from-a",
            "--kind",
            "token",
            "--desc",
            "Token authored on node-a",
        ])
        .write_stdin(secret_a_val)
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["set", "ssh/ext-pass", "--kind", "password"])
        .write_stdin(ext_ssh_pass)
        .assert()
        .success();
    sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "profile",
            "set",
            "ext-hub-target",
            "--host",
            "10.222.0.9",
            "--user",
            "deploy",
            "--auth-type",
            "password",
            "--secret",
            "ssh/ext-pass",
            "--via",
            "node-b",
            "--desc",
            "External target reachable only from NAT node-b",
        ])
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", &home_b)
        .args([
            "set",
            "app/from-b",
            "--kind",
            "token",
            "--desc",
            "Token authored on node-b",
        ])
        .write_stdin(secret_b_val)
        .assert()
        .success();

    // Sync A -> Hub -> B -> Hub -> A.
    for home in [&home_a, &home_b, &home_a] {
        let sync_out = sm_cmd()
            .env("SM_HOME", home)
            .args(["sync", "--json"])
            .output()
            .unwrap();
        assert!(
            sync_out.status.success(),
            "hub sync failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sync_out.stdout),
            String::from_utf8_lossy(&sync_out.stderr)
        );
        let sync_json: serde_json::Value = serde_json::from_slice(&sync_out.stdout).unwrap();
        assert_eq!(sync_json["ok"], true, "{sync_json}");
        assert_eq!(sync_json["reports"][0]["backend"], "hub");
        assert_eq!(sync_json["reports"][0]["pushed"], true);
    }

    // Confirm machine roster on A knows node-b with NO SSH endpoint and hub_enabled=true.
    let mlist = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["machine", "list", "--json"])
        .output()
        .unwrap();
    assert!(mlist.status.success());
    let mlist_json: serde_json::Value = serde_json::from_slice(&mlist.stdout).unwrap();
    let node_b_rec = mlist_json["machines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "node-b")
        .expect("node-b must be synced to node-a roster");
    assert!(node_b_rec.get("ssh_host").is_none());
    assert_eq!(node_b_rec["hub_enabled"], true);

    // Confirm both nodes converged secrets & profile.
    let got_b = sm_cmd()
        .env("SM_HOME", &home_a)
        .args(["get", "app/from-b"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&got_b.stdout), secret_b_val);

    let got_a = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["get", "app/from-a"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&got_a.stdout), secret_a_val);

    let prof_on_b = sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["profile", "show", "ext-hub-target", "--json"])
        .output()
        .unwrap();
    assert!(prof_on_b.status.success());
    let prof_json: serde_json::Value = serde_json::from_slice(&prof_on_b.stdout).unwrap();
    assert_eq!(prof_json["via_machine"], "node-b");

    // Zero-trust assertion: Hub disk data contains ZERO plaintext secrets, names, or descriptions.
    let mut hub_disk = Vec::new();
    collect_all_bytes_recursively(&hub_data, &mut hub_disk);
    assert!(!hub_disk.is_empty());
    for sensitive in [
        secret_a_val,
        secret_b_val,
        ext_ssh_pass,
        "app/from-a",
        "app/from-b",
        "ext-hub-target",
        "Token authored on node-a",
        "Token authored on node-b",
    ] {
        assert!(
            !contains_subslice(&hub_disk, sensitive.as_bytes()),
            "zero-trust breach: '{sensitive}' found in hub data dir!"
        );
    }

    // 5. Authorize a code workspace on Node B, then control it from Node A via MCP over Hub E2EE tunnel.
    let ws_b = dir.path().join("workspace-on-b");
    std::fs::create_dir_all(ws_b.join("src")).unwrap();
    std::fs::write(
        ws_b.join("src/main.rs"),
        "fn main() {\n    println!(\"hello-from-b-v1\");\n}\n",
    )
    .unwrap();
    std::fs::write(ws_b.join(".env"), "DATABASE_URL=postgres://secret\n").unwrap();
    std::fs::write(
        ws_b.join("src/leaky.txt"),
        format!("diag secret={secret_b_val}\n"),
    )
    .unwrap();

    sm_cmd()
        .env("SM_HOME", &home_b)
        .args([
            "workspace",
            "add",
            ws_b.to_str().unwrap(),
            "--name",
            "repo-b",
            "--mode",
            "workspace-dev",
            "--desc",
            "Private NAT workspace on node-b",
        ])
        .assert()
        .success();

    let mut mcp_a = McpSession::spawn(&home_a);

    // 5a. workspace_list(machine="node-b")
    let ws_list = mcp_a.call_tool("workspace_list", serde_json::json!({ "machine": "node-b" }));
    assert_eq!(ws_list["isError"], false, "{ws_list}");
    assert_eq!(
        ws_list["structuredContent"]["workspaces"][0]["name"],
        "repo-b"
    );

    // 5b. workspace_read normal source file on node-b
    let ws_read = mcp_a.call_tool(
        "workspace_read",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "repo-b",
            "path": "src/main.rs"
        }),
    );
    assert_eq!(ws_read["isError"], false, "{ws_read}");
    assert!(ws_read["structuredContent"]["content"]
        .as_str()
        .unwrap()
        .contains("hello-from-b-v1"));

    // 5c. workspace_read `.env` on node-b must be blocked with `policy_denied`
    let env_read = mcp_a.call_tool(
        "workspace_read",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "repo-b",
            "path": ".env"
        }),
    );
    assert_eq!(env_read["isError"], true, "{env_read}");
    assert!(
        env_read.to_string().contains("policy_denied"),
        "expected policy_denied reading .env on node-b: {env_read}"
    );
    assert!(!env_read.to_string().contains("postgres://secret"));

    // 5d. workspace_edit on node-b modifies file cleanly over Hub tunnel
    let ws_edit = mcp_a.call_tool(
        "workspace_edit",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "repo-b",
            "path": "src/main.rs",
            "old_text": "hello-from-b-v1",
            "new_text": "hello-edited-via-hub-v2"
        }),
    );
    assert_eq!(ws_edit["isError"], false, "{ws_edit}");
    assert_eq!(ws_edit["structuredContent"]["replacements"], 1);
    assert!(std::fs::read_to_string(ws_b.join("src/main.rs"))
        .unwrap()
        .contains("hello-edited-via-hub-v2"));

    // 5e. workspace_exec on node-b runs inside OS sandbox and automatically redacts secret plaintext
    let outside_marker = dir.path().join("escaped-from-sandbox.txt");
    let ws_exec = mcp_a.call_tool(
        "workspace_exec",
        serde_json::json!({
            "machine": "node-b",
            "workspace": "repo-b",
            "script": format!("cat src/leaky.txt; touch '{}' 2>/dev/null && echo ESCAPED || echo BLOCKED_OUTSIDE", outside_marker.display())
        }),
    );
    assert_eq!(ws_exec["isError"], false, "{ws_exec}");
    let exec_stdout = ws_exec["structuredContent"]["stdout"].as_str().unwrap();
    assert_eq!(ws_exec["structuredContent"]["redacted"], true, "{ws_exec}");
    assert!(!ws_exec.to_string().contains(secret_b_val), "{ws_exec}");
    assert!(exec_stdout.contains("***REDACTED***"), "{ws_exec}");
    if cfg!(target_os = "macos") {
        assert_eq!(
            ws_exec["structuredContent"]["sandbox_backend"],
            "macos-seatbelt"
        );
        assert!(exec_stdout.contains("BLOCKED_OUTSIDE"), "{ws_exec}");
        assert!(!outside_marker.exists());
    }

    // 6. `use_http(via="node-b")` over Hub E2EE tunnel:
    // Create a secret ONLY on Node B (not synced to Node A) to prove the HTTP request
    // and secret expansion truly execute on Node B!
    let node_b_only_val = "ONLY_ON_NODE_B_INTERNAL_API_TOKEN_554433";
    sm_cmd()
        .env("SM_HOME", &home_b)
        .args(["set", "internal/node-b-only", "--kind", "token"])
        .write_stdin(node_b_only_val)
        .assert()
        .success();

    let http_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = http_listener.accept() {
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            let auth_line = req_text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .unwrap_or("")
                .trim()
                .to_string();
            let body = format!("upstream_saw={auth_line}");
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
            "url": format!("http://127.0.0.1:{http_port}/internal"),
            "headers": {
                "Authorization": "Bearer {{secret:internal/node-b-only}}"
            },
            "via": "node-b"
        }),
    );
    http_thread.join().unwrap();
    assert_eq!(http_via["isError"], false, "{http_via}");
    assert_eq!(http_via["structuredContent"]["status"], 200);
    assert_eq!(http_via["structuredContent"]["redacted"], true);
    assert!(!http_via.to_string().contains(node_b_only_val));
    assert!(
        http_via["structuredContent"]["body"]
            .as_str()
            .unwrap()
            .contains("upstream_saw=authorization: Bearer ***REDACTED***")
            || http_via["structuredContent"]["body"]
                .as_str()
                .unwrap()
                .contains("upstream_saw=Authorization: Bearer ***REDACTED***")
    );

    // 7. `use.transfer` (put & get) via pure-NAT `node-b` over Hub E2EE tunnel staging.
    let upload_file = dir.path().join("artifact-from-a.bin");
    let upload_payload = b"HUB_RELAY_TRANSFER_PAYLOAD_BINARY_OK_12345\n";
    std::fs::write(&upload_file, upload_payload).unwrap();
    let expected_put_sha = sha256_hex(upload_payload);

    let put_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "transfer",
            "put",
            "-p",
            "ext-hub-target",
            "--local",
            upload_file.to_str().unwrap(),
            "--remote",
            "srv/uploaded-via-hub.bin",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        put_out.status.success(),
        "transfer put via hub failed: stdout={} stderr={}",
        String::from_utf8_lossy(&put_out.stdout),
        String::from_utf8_lossy(&put_out.stderr)
    );
    let put_json: serde_json::Value = serde_json::from_slice(&put_out.stdout).unwrap();
    assert_eq!(put_json["exit_code"], 0, "{put_json}");
    assert_eq!(put_json["bytes"], upload_payload.len() as u64);
    assert_eq!(put_json["sha256"], expected_put_sha);
    assert!(!put_json
        .to_string()
        .contains("HUB_RELAY_TRANSFER_PAYLOAD_BINARY_OK_12345"));
    assert_eq!(
        std::fs::read(ext_target_root.join("srv/uploaded-via-hub.bin")).unwrap(),
        upload_payload
    );

    let download_file = dir.path().join("downloaded-via-hub.txt");
    let get_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "transfer",
            "get",
            "-p",
            "ext-hub-target",
            "--local",
            download_file.to_str().unwrap(),
            "--remote",
            "srv/remote-from-ext.txt",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        get_out.status.success(),
        "transfer get via hub failed: stdout={} stderr={}",
        String::from_utf8_lossy(&get_out.stdout),
        String::from_utf8_lossy(&get_out.stderr)
    );
    let get_json: serde_json::Value = serde_json::from_slice(&get_out.stdout).unwrap();
    assert_eq!(get_json["exit_code"], 0, "{get_json}");
    assert_eq!(
        get_json["sha256"],
        sha256_hex(b"REMOTE_EXT_CONTENT_VIA_HUB_8899\n")
    );
    assert!(!get_json
        .to_string()
        .contains("REMOTE_EXT_CONTENT_VIA_HUB_8899"));
    assert_eq!(
        std::fs::read_to_string(&download_file).unwrap(),
        "REMOTE_EXT_CONTENT_VIA_HUB_8899\n"
    );

    // Confirm recursive transfer via pure-NAT Hub tunnel returns policy_denied and leaves zero staging files.
    let rec_dir = dir.path().join("rec-src");
    std::fs::create_dir_all(&rec_dir).unwrap();
    std::fs::write(rec_dir.join("a.txt"), "hi").unwrap();
    let rec_out = sm_cmd()
        .env("SM_HOME", &home_a)
        .args([
            "transfer",
            "put",
            "-p",
            "ext-hub-target",
            "--local",
            rec_dir.to_str().unwrap(),
            "--remote",
            "srv/rec",
            "--recursive",
        ])
        .output()
        .unwrap();
    assert!(!rec_out.status.success());
    assert!(
        String::from_utf8_lossy(&rec_out.stderr).contains("policy_denied"),
        "expected policy_denied for recursive hub transfer: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );

    let stage_root_b = home_b.join("runtime/transfer-stage");
    if stage_root_b.is_dir() {
        let leftovers: Vec<_> = std::fs::read_dir(&stage_root_b)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftovers.is_empty(),
            "Node B transfer-stage must be empty after Hub relay, found: {leftovers:?}"
        );
    }

    // Confirm Node B's audit log recorded the relayed HTTP & workspace calls and contains zero plaintext.
    let audit_b = std::fs::read_to_string(home_b.join("vault/audit.log")).unwrap_or_default();
    assert!(audit_b.contains("use.http"), "audit_b={audit_b}");
    assert!(audit_b.contains("workspace.read"), "audit_b={audit_b}");
    assert!(audit_b.contains("workspace.edit"), "audit_b={audit_b}");
    assert!(audit_b.contains("workspace.exec"), "audit_b={audit_b}");
    assert!(!audit_b.contains(node_b_only_val));
    assert!(!audit_b.contains(secret_b_val));
    assert!(!audit_b.contains(token_text.trim()));
}
