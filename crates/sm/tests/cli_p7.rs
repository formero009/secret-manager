//! P7: agent RPC client + MCP adapter (no secret_get tool).

#![cfg(unix)]

mod common;

use common::{sm_bin, sm_cmd, TestHubAndVault};
use predicates::prelude::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

fn read_framed(reader: &mut impl BufRead) -> serde_json::Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read mcp line");
    assert!(n > 0, "eof waiting for MCP message");
    serde_json::from_str(line.trim()).expect("mcp json")
}

fn write_framed(writer: &mut impl Write, msg: &serde_json::Value) {
    let body = serde_json::to_vec(msg).unwrap();
    writer.write_all(&body).unwrap();
    writer.write_all(b"\n").unwrap();
    writer.flush().unwrap();
}

#[test]
fn agent_rpc_list_ok_get_denied() {
    let env = TestHubAndVault::new("p7-agent", "p7-secret-pass");
    env.set_secret("ssh/prod", "password", "p7-only-human");

    let sock = env.home.join("runtime/smd.sock");
    let agent_token = std::fs::read_to_string(env.home.join("runtime/agent.token")).unwrap();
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
    assert!(!list.to_string().contains("p7-only-human"));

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
    assert_eq!(get_agent["error"]["data"]["sm_code"], "permission_denied");
    assert!(!get_agent.to_string().contains("p7-only-human"));

    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/agent_client.py");
    let example = example.canonicalize().expect("agent_client.py");
    let py = Command::new("python3")
        .arg(&example)
        .env("SM_HOME", &env.home)
        .env("SM_DEVICE_KEYSTORE_DIR", &env.keystore_dir)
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
}

#[test]
fn mcp_tools_list_has_no_get_and_list_works() {
    let env = TestHubAndVault::new("p7-mcp", "p7-mcp-pass");
    env.set_secret("api/tok", "token", "mcp-secret-value");

    let mut child = Command::new(sm_bin())
        .env("SM_HOME", &env.home)
        .env("SM_DEVICE_KEYSTORE_DIR", &env.keystore_dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sm mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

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
    assert_eq!(init["result"]["serverInfo"]["name"], "sm-mcp");

    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }),
    );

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
    assert!(names.contains(&"profile_list"));
    assert!(names.contains(&"profile_get"));
    assert!(names.contains(&"use_run"));
    assert!(names.contains(&"use_ssh"));
    assert!(names.contains(&"use_transfer"));
    assert!(names.contains(&"use_http"));
    assert!(!names.contains(&"secret_get"));
    assert!(!names
        .iter()
        .any(|n| *n == "secret_get" || *n == "secret.get" || *n == "get_secret"));

    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "secret_list", "arguments": {} }
        }),
    );
    let call = read_framed(&mut reader);
    assert_eq!(call["result"]["isError"], false, "{call}");
    let text = call["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("api/tok"), "{text}");
    assert!(!text.contains("mcp-secret-value"), "{text}");

    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "secret_get", "arguments": { "name": "api/tok" } }
        }),
    );
    let denied = read_framed(&mut reader);
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    let dtext = denied["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        dtext.to_ascii_lowercase().contains("not available") || dtext.contains("secret_get"),
        "{dtext}"
    );
    assert!(!dtext.contains("mcp-secret-value"));

    write_framed(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "use_run", "arguments": {
                "stdin_secret": "api/tok",
                "argv": ["cat"]
            } }
        }),
    );
    let run = read_framed(&mut reader);
    assert_eq!(run["result"]["isError"], false);
    assert!(run.to_string().contains("***REDACTED***"));
    assert!(!run.to_string().contains("mcp-secret-value"));

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn mcp_help_lists_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    sm_cmd(dir.path(), &dir.path().join("ks"))
        .arg("mcp")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("MCP").or(predicate::str::contains("mcp")));
}

#[test]
fn transfer_help_lists_put_and_get() {
    let dir = tempfile::tempdir().unwrap();
    sm_cmd(dir.path(), &dir.path().join("ks"))
        .args(["transfer", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("put"))
        .stdout(predicate::str::contains("get"));
}
