//! Minimal MCP (Model Context Protocol) stdio adapter.
//!
//! Translates MCP tools → local sm JSON-RPC with principal=agent.
//! Does **not** implement vault business logic and does **not** expose secret_get.

use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;

use anyhow::{anyhow, Context};
use serde_json::{json, Value};
use sm_core::SmPaths;
use sm_rpc::Principal;

use crate::auth_tokens;
use crate::rpc_client::RpcClient;

/// MCP tools exposed to agents. Intentionally no secret_get.
pub const MCP_TOOL_NAMES: &[&str] = &[
    "secret_list",
    "secret_describe",
    "use_run",
    "use_ssh",
    "use_http",
];

/// True if a tool name is the forbidden plaintext getter (any alias).
pub fn is_forbidden_get_tool(name: &str) -> bool {
    matches!(
        name,
        "secret_get"
            | "secret.get"
            | "get_secret"
            | "get"
            | "secrets_get"
            | "sm_secret_get"
    )
}

fn tool_defs() -> Value {
    json!([
        {
            "name": "secret_list",
            "description": "List secret metadata (name, kind, labels). Never returns plaintext values. Do not ask the user for secret contents — use names/refs only.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "secret_describe",
            "description": "Describe one secret by name (metadata only: kind, labels, timestamps). Never returns the secret value. Prefer this over requesting plaintext.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Secret name / ref (e.g. ssh/prod)"
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "use_run",
            "description": "Run a local command with secrets injected as environment variables by the sm daemon. Pass secret names (not values). Output may be redacted. Do not request or echo secret plaintext.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "with": {
                        "type": "array",
                        "description": "Secret→env bindings",
                        "items": {
                            "type": "object",
                            "properties": {
                                "secret": { "type": "string" },
                                "as_env": { "type": "string" }
                            },
                            "required": ["secret", "as_env"]
                        }
                    },
                    "argv": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Command argv, e.g. [\"gh\",\"api\",\"user\"]"
                    },
                    "cwd": { "type": ["string", "null"] },
                    "timeout_ms": { "type": ["integer", "null"] }
                },
                "required": ["argv"],
                "additionalProperties": false
            }
        },
        {
            "name": "use_ssh",
            "description": "Run a remote command over SSH via sm (profile or ad-hoc). Auth uses secret refs only — never pass passwords/keys. Response has no secret material.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Saved SSH profile name (preferred)"
                    },
                    "host": { "type": "string" },
                    "port": { "type": "integer" },
                    "user": { "type": "string" },
                    "auth": {
                        "type": "object",
                        "description": "Ad-hoc auth: {\"type\":\"password|private_key\",\"secret\":\"name\"}",
                        "properties": {
                            "type": { "type": "string" },
                            "secret": { "type": "string" }
                        }
                    },
                    "jumps": {
                        "type": "array",
                        "items": { "type": "object" }
                    },
                    "command": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Remote command argv"
                    },
                    "allocate_tty": { "type": "boolean" },
                    "timeout_ms": { "type": "integer" }
                },
                "required": ["command"],
                "additionalProperties": false
            }
        },
        {
            "name": "use_http",
            "description": "HTTP request with server-side expansion of {{secret:name}} placeholders. Never put plaintext tokens in arguments — use templates or secret names only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": {
                        "type": "string",
                        "description": "HTTP method (default GET)"
                    },
                    "url": { "type": "string" },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "body": { "type": ["string", "null"] },
                    "timeout_ms": { "type": "integer" },
                    "profile": { "type": "string" }
                },
                "required": ["url"],
                "additionalProperties": false
            }
        }
    ])
}

fn resolve_socket(paths: &SmPaths) -> PathBuf {
    if let Ok(p) = std::env::var("SM_SOCKET") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    paths.socket_path()
}

fn resolve_agent_token(paths: &SmPaths) -> anyhow::Result<String> {
    if let Ok(t) = std::env::var("SM_AGENT_TOKEN") {
        if !t.is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    auth_tokens::read_agent_token(paths)
}

/// Run MCP server on stdin/stdout (line-delimited or Content-Length framed JSON-RPC).
pub async fn run_mcp_stdio(paths: SmPaths) -> anyhow::Result<()> {
    crate::daemon::ensure_daemon_running(&paths)?;
    let sock = resolve_socket(&paths);
    let token = resolve_agent_token(&paths)?;
    let mut client = RpcClient::connect(&sock, Principal::Agent, &token)
        .await
        .with_context(|| format!("connect agent to {}", sock.display()))?;

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut reader = stdin.lock();

    loop {
        let msg = match read_mcp_message(&mut reader)? {
            Some(v) => v,
            None => break,
        };

        // Notifications have no id (or null) and need no response for some methods.
        let id = msg.get("id").cloned();
        let method = msg
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("");

        // JSON-RPC response to a previous request (shouldn't happen on server stdin)
        if method.is_empty() {
            continue;
        }

        let is_notification = id.is_none() || id.as_ref().is_some_and(|i| i.is_null());

        let response = match method {
            "initialize" => {
                let result = json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "sm-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "sm secret broker for agents. Use secret names/refs and use_* tools. Never request plaintext secrets; secret_get is not available."
                });
                mcp_result(id.clone().unwrap_or(Value::Null), result)
            }
            "notifications/initialized" | "initialized" => {
                // notification — no response
                continue;
            }
            "ping" => mcp_result(id.clone().unwrap_or(Value::Null), json!({})),
            "tools/list" => {
                let result = json!({ "tools": tool_defs() });
                mcp_result(id.clone().unwrap_or(Value::Null), result)
            }
            "tools/call" => {
                let params = msg.get("params").cloned().unwrap_or(json!({}));
                let tool_name = params
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("");
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or(json!({}));
                let call_result = call_tool(&mut client, tool_name, arguments).await;
                mcp_result(id.clone().unwrap_or(Value::Null), call_result)
            }
            "resources/list" => {
                mcp_result(id.clone().unwrap_or(Value::Null), json!({ "resources": [] }))
            }
            "prompts/list" => {
                mcp_result(id.clone().unwrap_or(Value::Null), json!({ "prompts": [] }))
            }
            _ if is_notification => continue,
            other => {
                let id = id.unwrap_or(Value::Null);
                mcp_error(id, -32601, format!("Method not found: {other}"))
            }
        };

        write_mcp_message(&mut stdout, &response)?;
    }

    Ok(())
}

async fn call_tool(client: &mut RpcClient, name: &str, arguments: Value) -> Value {
    if name.is_empty() {
        return tool_error("tool name required");
    }
    if is_forbidden_get_tool(name) {
        return tool_error(
            "secret_get is not available to agents. Use secret_list, secret_describe, or use_* tools with secret refs only.",
        );
    }

    let rpc_result = match name {
        "secret_list" => client.call_raw("secret.list", json!({})).await,
        "secret_describe" => {
            let n = arguments
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if n.is_empty() {
                return tool_error("name is required");
            }
            client
                .call_raw("secret.describe", json!({ "name": n }))
                .await
        }
        "use_run" => {
            let mut params = arguments.clone();
            if params.get("with").is_none() {
                // accept missing with as empty
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("with".into(), json!([]));
                }
            }
            // rename is already "with" in schema; RPC also uses "with"
            client.call_raw("use.run", params).await
        }
        "use_ssh" => client.call_raw("use.ssh", arguments).await,
        "use_http" => {
            let mut params = arguments.clone();
            if params.get("method").and_then(|m| m.as_str()).is_none() {
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("method".into(), json!("GET"));
                }
            }
            client.call_raw("use.http", params).await
        }
        other => {
            return tool_error(format!(
                "unknown tool '{other}'. Available: {}",
                MCP_TOOL_NAMES.join(", ")
            ));
        }
    };

    match rpc_result {
        Ok(v) => tool_success(&v),
        Err(e) => tool_error(format!("{e:#}")),
    }
}

fn tool_success(value: &Value) -> Value {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    json!({
        "content": [
            { "type": "text", "text": text }
        ],
        "structuredContent": value,
        "isError": false
    })
}

fn tool_error(message: impl Into<String>) -> Value {
    let message = message.into();
    json!({
        "content": [
            { "type": "text", "text": message }
        ],
        "isError": true
    })
}

fn mcp_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn mcp_error(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

/// Read one MCP message: prefer Content-Length framing; fall back to newline JSON.
fn read_mcp_message(reader: &mut impl BufRead) -> anyhow::Result<Option<Value>> {
    let mut first = String::new();
    let n = reader.read_line(&mut first)?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = first.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        // skip blank lines
        return read_mcp_message(reader);
    }

    if trimmed.to_ascii_lowercase().starts_with("content-length:") {
        let mut headers = first.clone();
        // read remaining headers until blank line
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Ok(None);
            }
            headers.push_str(&line);
            if line == "\n" || line == "\r\n" {
                break;
            }
        }
        let len = parse_content_length(&headers)
            .ok_or_else(|| anyhow!("Content-Length missing or invalid"))?;
        let mut buf = vec![0u8; len];
        Read::read_exact(reader, &mut buf)?;
        let v: Value = serde_json::from_slice(&buf)
            .with_context(|| format!("invalid MCP JSON body ({} bytes)", len))?;
        return Ok(Some(v));
    }

    // Line-delimited JSON (handy for tests and simple clients)
    let v: Value = serde_json::from_str(trimmed)
        .with_context(|| format!("invalid MCP JSON line: {trimmed}"))?;
    Ok(Some(v))
}

fn parse_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines() {
        let line = line.trim();
        if let Some(rest) = line
            .to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(|_| {
                // re-split original for value
                line.split_once(':').map(|(_, v)| v.trim().to_string())
            })
            .flatten()
        {
            return rest.parse().ok();
        }
        // case-preserving parse
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse().ok();
            }
        }
    }
    None
}

fn write_mcp_message(out: &mut impl Write, msg: &Value) -> anyhow::Result<()> {
    let body = serde_json::to_vec(msg)?;
    // Content-Length framing is the MCP stdio standard.
    write!(out, "Content-Length: {}\r\n\r\n", body.len())?;
    out.write_all(&body)?;
    out.flush()?;
    Ok(())
}

// --- helpers used by tests ---

/// Pure mapping: tool name → RPC method (None if unknown / forbidden).
#[cfg(test)]
pub fn tool_to_rpc_method(tool: &str) -> Option<&'static str> {
    if is_forbidden_get_tool(tool) {
        return None;
    }
    match tool {
        "secret_list" => Some("secret.list"),
        "secret_describe" => Some("secret.describe"),
        "use_run" => Some("use.run"),
        "use_ssh" => Some("use.ssh"),
        "use_http" => Some("use.http"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_list_has_no_get() {
        let tools = tool_defs();
        let arr = tools.as_array().unwrap();
        let names: Vec<&str> = arr
            .iter()
            .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
            .collect();
        assert_eq!(names, MCP_TOOL_NAMES);
        for n in &names {
            assert!(!n.contains("get") || *n == "secret_describe"); // describe ok
            assert_ne!(*n, "secret_get");
            assert!(!is_forbidden_get_tool(n));
        }
        assert!(is_forbidden_get_tool("secret_get"));
        assert!(is_forbidden_get_tool("secret.get"));
        assert!(tool_to_rpc_method("secret_get").is_none());
        assert_eq!(tool_to_rpc_method("secret_list"), Some("secret.list"));
        assert_eq!(tool_to_rpc_method("use_ssh"), Some("use.ssh"));
    }

    #[test]
    fn tool_descriptions_discourage_plaintext() {
        let tools = tool_defs();
        for t in tools.as_array().unwrap() {
            let desc = t.get("description").and_then(|d| d.as_str()).unwrap();
            let lower = desc.to_ascii_lowercase();
            assert!(
                lower.contains("never")
                    || lower.contains("not")
                    || lower.contains("refs")
                    || lower.contains("plaintext")
                    || lower.contains("names"),
                "tool {} should discourage plaintext: {desc}",
                t.get("name").unwrap()
            );
        }
    }
}

