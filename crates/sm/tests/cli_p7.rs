//! P7: agent RPC client + MCP adapter (no secret_get tool).

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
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
    let mut stream = UnixStream::connect(sock).expect("connect");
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
    serde_json::from_str(line.trim()).expect("parse response")
}

/// Read one Content-Length framed MCP message.
fn read_framed(reader: &mut impl BufRead) -> serde_json::Value {
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read header");
        assert!(n > 0, "eof waiting for MCP headers");
        headers.push_str(&line);
        if line == "\n" || line == "\r\n" {
            break;
        }
    }
    let mut len = None;
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = Some(v.trim().parse::<usize>().unwrap());
            }
        }
    }
    let len = len.expect("content-length");
    let mut buf = vec![0u8; len];
    std::io::Read::read_exact(&mut *reader, &mut buf).unwrap();
    serde_json::from_slice(&buf).expect("mcp json")
}

fn write_framed(writer: &mut impl Write, msg: &serde_json::Value) {
    let body = serde_json::to_vec(msg).unwrap();
    write!(writer, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
    writer.write_all(&body).unwrap();
    writer.flush().unwrap();
}

#[test]
fn agent_rpc_list_ok_get_denied() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let sock = home.join("runtime/smd.sock");

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "p7-secret-pass")
        .arg("init")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "ssh/prod", "--kind", "password"])
        .write_stdin("p7-only-human")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&sock, Duration::from_secs(8));

    // Unlock via human CLI (daemon path).
    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "p7-secret-pass")
        .arg("unlock")
        .assert()
        .success();

    let agent_token = std::fs::read_to_string(home.join("runtime/agent.token")).unwrap();
    let agent_token = agent_token.trim();

    let list = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.list",
        serde_json::json!({}),
    );
    assert!(list.get("error").is_none(), "{list}");
    let entries = list["result"]["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["name"] == "ssh/prod"));
    let list_body = list.to_string();
    assert!(!list_body.contains("p7-only-human"));

    let describe = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.describe",
        serde_json::json!({ "name": "ssh/prod" }),
    );
    assert!(describe.get("error").is_none(), "{describe}");
    assert_eq!(describe["result"]["name"], "ssh/prod");
    assert!(!describe.to_string().contains("p7-only-human"));

    let get_agent = rpc_call(
        &sock,
        "agent",
        agent_token,
        "secret.get",
        serde_json::json!({ "name": "ssh/prod" }),
    );
    assert!(get_agent.get("error").is_some(), "{get_agent}");
    assert_eq!(
        get_agent["error"]["data"]["sm_code"].as_str().unwrap(),
        "permission_denied"
    );
    assert!(!get_agent.to_string().contains("p7-only-human"));

    // Python example (if python3 available)
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/agent_client.py");
    let example = example.canonicalize().expect("agent_client.py");
    let py = Command::new("python3")
        .arg(&example)
        .env("SM_HOME", home)
        .output()
        .expect("run agent_client.py");
    assert!(
        py.status.success(),
        "agent_client.py failed: stdout={} stderr={}",
        String::from_utf8_lossy(&py.stdout),
        String::from_utf8_lossy(&py.stderr)
    );
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&py.stdout),
        String::from_utf8_lossy(&py.stderr)
    );
    assert!(out.contains("permission_denied") || out.contains("OK: agent list"));
    assert!(!out.contains("p7-only-human"));

    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .assert()
        .success();
}

#[test]
fn mcp_tools_list_has_no_get_and_list_works() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let sock = home.join("runtime/smd.sock");

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .env("SM_PASSWORD", "p7-mcp-pass")
        .arg("init")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_NO_DAEMON", "1")
        .args(["set", "api/tok", "--kind", "token"])
        .write_stdin("mcp-secret-value")
        .assert()
        .success();

    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "start"])
        .assert()
        .success();
    wait_socket(&sock, Duration::from_secs(8));

    sm_cmd()
        .env("SM_HOME", home)
        .env("SM_PASSWORD", "p7-mcp-pass")
        .arg("unlock")
        .assert()
        .success();

    let mut child = Command::new(sm_bin())
        .env("SM_HOME", home)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sm mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // initialize
    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "p7-test", "version": "0" }
            }
        }),
    );
    let init = read_framed(&mut reader);
    assert!(init.get("result").is_some(), "{init}");
    assert_eq!(
        init["result"]["serverInfo"]["name"].as_str().unwrap(),
        "sm-mcp"
    );

    // notifications/initialized (no response expected)
    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }),
    );

    // tools/list
    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let listed = read_framed(&mut reader);
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
        .collect();
    assert!(names.contains(&"secret_list"));
    assert!(names.contains(&"secret_describe"));
    assert!(names.contains(&"use_run"));
    assert!(names.contains(&"use_ssh"));
    assert!(names.contains(&"use_http"));
    assert!(!names.iter().any(|n| n.contains("get") && *n != "secret_describe"));
    assert!(!names.contains(&"secret_get"));
    for t in tools {
        let n = t["name"].as_str().unwrap();
        assert_ne!(n, "secret_get");
        assert_ne!(n, "secret.get");
    }

    // tools/call secret_list
    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "secret_list",
                "arguments": {}
            }
        }),
    );
    let call = read_framed(&mut reader);
    let result = &call["result"];
    assert_eq!(result["isError"], false, "{call}");
    let text = result["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("api/tok"), "{text}");
    assert!(!text.contains("mcp-secret-value"), "{text}");

    // forbidden secret_get tool
    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "secret_get",
                "arguments": { "name": "api/tok" }
            }
        }),
    );
    let denied = read_framed(&mut reader);
    let dres = &denied["result"];
    assert_eq!(dres["isError"], true, "{denied}");
    let dtext = dres["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        dtext.to_ascii_lowercase().contains("not available")
            || dtext.contains("secret_get"),
        "{dtext}"
    );
    assert!(!dtext.contains("mcp-secret-value"));

    // close stdin → mcp exits
    drop(stdin);
    let status = child.wait().unwrap();
    // allow non-zero if broken pipe; prefer success
    let _ = status;

    sm_cmd()
        .env("SM_HOME", home)
        .args(["daemon", "stop"])
        .assert()
        .success();
}

#[test]
fn mcp_help_lists_subcommand() {
    sm_cmd()
        .arg("mcp")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("MCP").or(predicate::str::contains("mcp")));
}
