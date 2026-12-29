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
use zeroize::{Zeroize, Zeroizing};

use crate::auth_tokens;
use crate::rpc_client::RpcClient;

/// MCP tools exposed to agents. Intentionally no secret_get or human-only admin tools.
pub const MCP_TOOL_NAMES: &[&str] = &[
    "secret_list",
    "secret_describe",
    "profile_list",
    "profile_get",
    "use_run",
    "use_ssh",
    "use_transfer",
    "use_http",
    "machine_list",
    "workspace_list",
    "workspace_ls",
    "workspace_search",
    "workspace_read",
    "workspace_edit",
    "workspace_write",
    "workspace_exec",
    "sync_now",
    "sync_status",
];

/// True if a tool name is the forbidden plaintext getter (any alias).
pub fn is_forbidden_get_tool(name: &str) -> bool {
    matches!(
        name,
        "secret_get" | "secret.get" | "get_secret" | "get" | "secrets_get" | "sm_secret_get"
    )
}

fn tool_defs() -> Value {
    json!([
        {
            "name": "secret_list",
            "description": "List secret metadata (name, kind, labels, optional description, revision, scope, optional expires_at). Expired secrets are hidden. Never returns plaintext values. Do not ask the user for secret contents — use names/refs only.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "secret_describe",
            "description": "Describe one secret by name (metadata only: kind, labels, description, revision, scope, optional expires_at, timestamps). Returns expired if TTL elapsed. Never returns the secret value. Prefer this over requesting plaintext.",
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
            "name": "profile_list",
            "description": "List profile metadata only (SSH connection templates with optional via_machine/description, scope, optional expires_at, and config packages); expired profiles are hidden and secret plaintext is never returned. Use action=ssh and query (matching name, host, user, label, description, or via_machine) to locate one target before profile_get. For remote commands, then call use_ssh with that profile — do not use use_run to invoke sm or ssh.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "description": "Optional filter: ssh | config | http"
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive metadata filter: profile name, host, user, label, description, via_machine, or action. Example: \"239\"."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "profile_get",
            "description": "Get one profile by name (including optional description, via_machine, scope, and optional expires_at). Returns expired if TTL elapsed. SSH: host/user/auth secret refs. Config: full JSON data with sensitive fields as {\"$secret\":\"name\"} only — NEVER expanded. Use secret refs with use_http/use_run; do not ask for plaintext secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Profile name (e.g. llm/openai, prod-jumper)"
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "use_run",
            "description": "Run a trusted LOCAL program with credentials supplied by the daemon. No per-program authorization is required. The program can read the injected values. Pass secret names (not values). Do NOT invoke sm, ssh, or a remote command here: use use_ssh with a saved SSH profile instead. Output may be redacted; do not request or echo secret plaintext.",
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
            "description": "Preferred tool for remote commands: sm opens SSH from the saved profile and supplies referenced credentials itself. First use profile_list(action=ssh, query=...) only if the profile name is unknown; otherwise call this tool directly. Auth uses secret refs only — never pass passwords/keys. Response has no secret material.",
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
                        "description": "Remote program argv, e.g. [\"cat\", \"/path/to/file\"]. sm supplies SSH itself: do not pass a shell string such as \"ssh root@host ...\". Use script for multi-line shell text."
                    },
                    "script": {
                        "type": "string",
                        "description": "Explicit multi-line POSIX shell script sent through SSH stdin to sh -s. Use instead of command for heredocs or multi-line Python; do not provide both."
                    },
                    "allocate_tty": { "type": "boolean" },
                    "timeout_ms": { "type": "integer" },
                    "via": {
                        "type": "string",
                        "description": "Optional managed machine name or ID to relay this SSH call through (overrides profile via_machine; use \"local\" to force local execution)."
                    }
                },
                "anyOf": [
                    { "required": ["command"] },
                    { "required": ["script"] }
                ],
                "additionalProperties": false
            }
        },
        {
            "name": "use_transfer",
            "description": "Transfer a file or directory by SSH through sm. Pass a profile or secret references, and local/remote paths only; never pass file content, passwords, or private keys. The response contains only a transfer summary.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "direction": { "type": "string", "enum": ["put", "get"] },
                    "profile": { "type": "string", "description": "Saved SSH profile name (preferred)" },
                    "host": { "type": "string" },
                    "port": { "type": "integer" },
                    "user": { "type": "string" },
                    "auth": {
                        "type": "object",
                        "description": "Ad-hoc auth: {\"type\":\"password|private_key\",\"secret\":\"name\"}"
                    },
                    "jumps": { "type": "array", "items": { "type": "object" } },
                    "local_path": { "type": "string", "description": "Daemon-visible local source (put) or destination (get)" },
                    "remote_path": { "type": "string" },
                    "recursive": { "type": "boolean" },
                    "timeout_ms": { "type": "integer" },
                    "via": {
                        "type": "string",
                        "description": "Optional managed machine name or ID to relay this file transfer through (overrides profile via_machine; use \"local\" to force local execution)."
                    }
                },
                "required": ["direction", "local_path", "remote_path"],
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
                    "profile": { "type": "string" },
                    "via": {
                        "type": "string",
                        "description": "Optional managed machine name or ID to relay this HTTP request through (templates are expanded on the target machine; use \"local\" to force local execution)."
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            }
        },
        {
            "name": "machine_list",
            "description": "List managed machines registered in the sm cluster (names, IDs, platform, optional description, SSH endpoint summary). Never returns cluster keys or secret plaintext.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "workspace_list",
            "description": "List authorized code workspaces on the local or specified managed machine (name, mode, description). Never returns secret plaintext or unauthorized directories.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": {
                        "type": "string",
                        "description": "Optional managed machine name or ID (omit or pass \"local\" for the local machine)."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "workspace_ls",
            "description": "List files and directories inside an authorized code workspace (local or remote managed machine). Sensitive files are flagged and never traversed or exposed as plaintext secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": { "type": "string", "description": "Optional managed machine name or ID." },
                    "workspace": { "type": "string", "description": "Authorized workspace name." },
                    "path": { "type": "string", "description": "Optional relative subdirectory inside the workspace." },
                    "max_depth": { "type": "integer" },
                    "max_entries": { "type": "integer" }
                },
                "required": ["workspace"],
                "additionalProperties": false
            }
        },
        {
            "name": "workspace_search",
            "description": "Search UTF-8 source files inside an authorized code workspace (local or remote managed machine). Sensitive files (.env, keys, $SM_HOME) are never searched and known secrets are redacted; never request plaintext secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": { "type": "string", "description": "Optional managed machine name or ID." },
                    "workspace": { "type": "string", "description": "Authorized workspace name." },
                    "query": { "type": "string", "description": "Text or regex search query." },
                    "subpath": { "type": "string" },
                    "glob": { "type": "string" },
                    "max_results": { "type": "integer" },
                    "context_lines": { "type": "integer" }
                },
                "required": ["workspace", "query"],
                "additionalProperties": false
            }
        },
        {
            "name": "workspace_read",
            "description": "Read a bounded UTF-8 text slice from an authorized code workspace (local or remote managed machine). Binary files and sensitive secret files are denied; known secret plaintext is redacted. Do not use for binary transfers (use use_transfer).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": { "type": "string", "description": "Optional managed machine name or ID." },
                    "workspace": { "type": "string", "description": "Authorized workspace name." },
                    "path": { "type": "string", "description": "Relative file path inside the workspace." },
                    "start_line": { "type": "integer" },
                    "end_line": { "type": "integer" },
                    "max_bytes": { "type": "integer" }
                },
                "required": ["workspace", "path"],
                "additionalProperties": false
            }
        },
        {
            "name": "workspace_edit",
            "description": "Apply an exact-text replacement edit to an existing UTF-8 source file inside a writable authorized workspace. Denied in readonly mode and never allowed on sensitive secret files or .git/hooks/.git/config.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": { "type": "string", "description": "Optional managed machine name or ID." },
                    "workspace": { "type": "string", "description": "Authorized workspace name." },
                    "path": { "type": "string", "description": "Relative file path inside the workspace." },
                    "old_text": { "type": "string" },
                    "new_text": { "type": "string" },
                    "replace_all": { "type": "boolean" }
                },
                "required": ["workspace", "path", "old_text", "new_text"],
                "additionalProperties": false
            }
        },
        {
            "name": "workspace_write",
            "description": "Create or overwrite a UTF-8 source file inside a writable authorized workspace. Denied in readonly mode and never allowed on sensitive secret files or .git/hooks/.git/config; do not write secret plaintext into repositories.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": { "type": "string", "description": "Optional managed machine name or ID." },
                    "workspace": { "type": "string", "description": "Authorized workspace name." },
                    "path": { "type": "string", "description": "Relative file path inside the workspace." },
                    "content": { "type": "string" },
                    "create_dirs": { "type": "boolean" },
                    "overwrite": { "type": "boolean" }
                },
                "required": ["workspace", "path", "content"],
                "additionalProperties": false
            }
        },
        {
            "name": "workspace_exec",
            "description": "Execute a sandboxed command or shell script inside an authorized code workspace (local or remote managed machine). Subject to mode tier, static guard, OS kernel sandbox, and secret redaction; never used to extract plaintext secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": { "type": "string", "description": "Optional managed machine name or ID." },
                    "workspace": { "type": "string", "description": "Authorized workspace name." },
                    "cwd": { "type": "string", "description": "Optional relative working directory inside the workspace." },
                    "command": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Direct command argv array (mutually exclusive with script)."
                    },
                    "script": {
                        "type": "string",
                        "description": "POSIX shell script run via /bin/sh -c (mutually exclusive with command; forbidden in readonly mode)."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "timeout_ms": { "type": "integer" },
                    "max_output_bytes": { "type": "integer" }
                },
                "required": ["workspace"],
                "anyOf": [
                    { "required": ["command"] },
                    { "required": ["script"] }
                ],
                "additionalProperties": false
            }
        },
        {
            "name": "sync_now",
            "description": "Trigger encrypted vault synchronization across human-configured backends (LAN or sm hub) to pull or push ciphertext updates. Returns non-sensitive merge counts only — never returns secret plaintext and never modifies sync configuration.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "peer": {
                        "type": "string",
                        "description": "Optional managed machine name or ID to sync directly with."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "sync_status",
            "description": "Show local multi-machine sync status (lan_enabled, hub_enabled, auto_sync_on_change, peer count, and hub tunnel connectivity). Metadata only — never returns tokens, keys, or secret plaintext.",
            "inputSchema": {
                "type": "object",
                "properties": {},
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

fn resolve_agent_token(paths: &SmPaths) -> anyhow::Result<sm_actions::SecretText> {
    if let Ok(t) = std::env::var("SM_AGENT_TOKEN") {
        let t = Zeroizing::new(t);
        if !t.is_empty() {
            return Ok(sm_actions::SecretText::from(t.trim()));
        }
    }
    auth_tokens::read_agent_token(paths)
}

/// Run MCP server on stdin/stdout.
///
/// Wire format: **NDJSON** (one JSON-RPC object per line), matching the official
/// MCP SDK stdio transport and Claude Code. Content-Length requests are still accepted.
pub async fn run_mcp_stdio(paths: SmPaths) -> anyhow::Result<()> {
    crate::daemon::ensure_daemon_running(&paths)?;
    let sock = resolve_socket(&paths);
    let token = resolve_agent_token(&paths)?;
    let mut client = RpcClient::connect(&sock, Principal::Agent, token.as_str())
        .await
        .with_context(|| format!("connect agent to {}", sock.display()))?;

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut reader = stdin.lock();

    loop {
        let msg = match read_mcp_message(&mut reader)? {
            Some(v) => SensitiveValue::new(v),
            None => break,
        };

        // Notifications have no id (or null) and need no response for some methods.
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");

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
                    "instructions": "sm secret broker for agents. Use secret names/refs, profile_list/profile_get for non-sensitive config packages (config profiles keep secrets as {\"$secret\":\"name\"} only), machine_list/workspace_* for authorized code workspaces across managed machines, sync_now/sync_status for encrypted vault sync on human-configured backends, and use_* tools (with optional via relay). Never request plaintext secrets; secret_get is not available."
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
                let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
                let call_result = call_tool(&mut client, tool_name, arguments).await;
                mcp_result(id.clone().unwrap_or(Value::Null), call_result)
            }
            "resources/list" => mcp_result(
                id.clone().unwrap_or(Value::Null),
                json!({ "resources": [] }),
            ),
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
    let arguments = SensitiveValue::new(arguments);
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
            let n = arguments.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if n.is_empty() {
                return tool_error("name is required");
            }
            client
                .call_raw("secret.describe", json!({ "name": n }))
                .await
        }
        "profile_list" => {
            let action = arguments.get("action").cloned().unwrap_or(Value::Null);
            match client
                .call_raw("profile.list", json!({ "action": action }))
                .await
            {
                Ok(result) => filter_profile_list(result, arguments.get("query")),
                Err(error) => Err(error),
            }
        }
        "profile_get" => {
            let n = arguments.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if n.is_empty() {
                return tool_error("name is required");
            }
            client.call_raw("profile.get", json!({ "name": n })).await
        }
        "use_run" => {
            let mut params = arguments.0.clone();
            if params.get("with").is_none() {
                // accept missing with as empty
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("with".into(), json!([]));
                }
            }
            // rename is already "with" in schema; RPC also uses "with"
            client.call_raw("use.run", params).await
        }
        "use_ssh" => {
            if let Err(message) = validate_use_ssh_arguments(&arguments) {
                return tool_error(message);
            }
            client.call_raw("use.ssh", arguments.0.clone()).await
        }
        "use_transfer" => client.call_raw("use.transfer", arguments.0.clone()).await,
        "use_http" => {
            let mut params = arguments.0.clone();
            if params.get("method").and_then(|m| m.as_str()).is_none() {
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("method".into(), json!("GET"));
                }
            }
            client.call_raw("use.http", params).await
        }
        "machine_list" => client.call_raw("machine.list", json!({})).await,
        "workspace_list" => client.call_raw("workspace.list", arguments.0.clone()).await,
        "workspace_ls" => client.call_raw("workspace.ls", arguments.0.clone()).await,
        "workspace_search" => {
            client
                .call_raw("workspace.search", arguments.0.clone())
                .await
        }
        "workspace_read" => client.call_raw("workspace.read", arguments.0.clone()).await,
        "workspace_edit" => client.call_raw("workspace.edit", arguments.0.clone()).await,
        "workspace_write" => {
            client
                .call_raw("workspace.write", arguments.0.clone())
                .await
        }
        "workspace_exec" => {
            if let Err(message) = validate_workspace_exec_arguments(&arguments) {
                return tool_error(message);
            }
            client.call_raw("workspace.exec", arguments.0.clone()).await
        }
        "sync_now" => client.call_raw("sync.run", arguments.0.clone()).await,
        "sync_status" => client.call_raw("sync.status", json!({})).await,
        other => {
            return tool_error(format!(
                "unknown tool '{other}'. Available: {}",
                MCP_TOOL_NAMES.join(", ")
            ));
        }
    };

    match rpc_result {
        Ok(v) if name == "sync_now" && v["ok"] == false => {
            let mut response = tool_success(&v);
            response["isError"] = json!(true);
            response
        }
        Ok(v) => tool_success(&v),
        Err(e) => tool_error(format!("{e:#}")),
    }
}

/// Apply an MCP-only metadata filter after the authoritative RPC action filter.
///
/// The daemon deliberately keeps `profile.list` small and stable. Filtering at
/// the adapter avoids an RPC schema change while preventing agents from pulling
/// every profile merely to locate one known environment (for example `239`).
fn filter_profile_list(result: Value, query: Option<&Value>) -> anyhow::Result<Value> {
    let Some(query) = query
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|q| !q.is_empty())
    else {
        return Ok(result);
    };
    let needle = query.to_lowercase();
    let profiles = result
        .get("profiles")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("profile.list response is missing profiles"))?;
    let filtered: Vec<Value> = profiles
        .iter()
        .filter(|profile| profile_metadata_matches(profile, &needle))
        .cloned()
        .collect();
    Ok(json!({ "profiles": filtered }))
}

fn profile_metadata_matches(profile: &Value, needle: &str) -> bool {
    let matches_text = |key: &str| {
        profile
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|value| value.to_lowercase().contains(needle))
    };
    matches_text("name")
        || matches_text("action")
        || matches_text("host")
        || matches_text("user")
        || matches_text("description")
        || matches_text("via_machine")
        || profile
            .get("labels")
            .and_then(Value::as_array)
            .is_some_and(|labels| {
                labels.iter().any(|label| {
                    label
                        .as_str()
                        .is_some_and(|value| value.to_lowercase().contains(needle))
                })
            })
}

fn validate_use_ssh_arguments(arguments: &Value) -> Result<(), String> {
    let command = arguments.get("command");
    let script = arguments.get("script");
    if let Some(value) = command {
        let Some(items) = value.as_array() else {
            return Err("command must be a string array, for example [\"cat\", \"/path/to/file\"]. sm opens SSH from the selected profile; do not pass an ssh command string.".into());
        };
        if items.iter().any(|item| !item.is_string()) {
            return Err("command must contain only strings, for example [\"systemctl\", \"status\", \"nginx\"].".into());
        }
        if items.is_empty() {
            return Err("command must not be empty. Provide a string array or use script for multi-line shell text.".into());
        }
    }
    if let Some(value) = script {
        if !value.is_string() {
            return Err("script must be a string containing a POSIX shell script.".into());
        }
        if value.as_str().is_some_and(str::is_empty) {
            return Err("script must not be empty.".into());
        }
    }
    if command.is_some() && script.is_some() {
        return Err(
            "provide either command (string array) or script (multi-line text), not both.".into(),
        );
    }
    if command.is_none() && script.is_none() {
        return Err("command is required as a string array, for example [\"cat\", \"/path/to/file\"]. Use script only for multi-line shell text.".into());
    }
    Ok(())
}

fn validate_workspace_exec_arguments(arguments: &Value) -> Result<(), String> {
    let workspace = arguments
        .get("workspace")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if workspace.is_empty() {
        return Err("workspace is required".into());
    }
    let command = arguments.get("command").filter(|v| !v.is_null());
    let script = arguments.get("script").filter(|v| !v.is_null());
    if let Some(value) = command {
        let Some(items) = value.as_array() else {
            return Err("command must be a string array, e.g. [\"cargo\", \"test\"].".into());
        };
        if items.iter().any(|item| !item.is_string()) {
            return Err("command must contain only strings.".into());
        }
        if items.is_empty() {
            return Err("command must not be empty.".into());
        }
    }
    if let Some(value) = script {
        if !value.is_string() {
            return Err("script must be a string containing a POSIX shell script.".into());
        }
        if value.as_str().is_some_and(|s| s.trim().is_empty()) {
            return Err("script must not be empty.".into());
        }
    }
    if command.is_some() && script.is_some() {
        return Err("provide either command (string array) or script, not both.".into());
    }
    if command.is_none() && script.is_none() {
        return Err("provide either command (string array) or script.".into());
    }
    Ok(())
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

/// Read one MCP message.
///
/// Claude Code / official `@modelcontextprotocol/sdk` stdio transport uses
/// **newline-delimited JSON** (`JSON\n`). We also accept legacy Content-Length
/// framing for manual tools and older clients.
fn read_mcp_message(reader: &mut impl BufRead) -> anyhow::Result<Option<Value>> {
    let mut first = Zeroizing::new(String::new());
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
        let mut headers = Zeroizing::new(first.to_string());
        // read remaining headers until blank line
        loop {
            let mut line = Zeroizing::new(String::new());
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Ok(None);
            }
            headers.push_str(&line);
            if line.as_str() == "\n" || line.as_str() == "\r\n" {
                break;
            }
        }
        let len = parse_content_length(&headers)
            .ok_or_else(|| anyhow!("Content-Length missing or invalid"))?;
        let mut buf = Zeroizing::new(vec![0u8; len]);
        Read::read_exact(reader, &mut buf)?;
        let v: Value = serde_json::from_slice(&buf)
            .with_context(|| format!("invalid MCP JSON body ({len} bytes)"))?;
        return Ok(Some(v));
    }

    // Newline-delimited JSON (Claude Code / official MCP SDK stdio)
    let v: Value = serde_json::from_str(trimmed)
        .with_context(|| format!("invalid MCP JSON line ({n} bytes)"))?;
    Ok(Some(v))
}

fn parse_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse().ok();
            }
        }
    }
    None
}

fn write_mcp_message(out: &mut impl Write, msg: &Value) -> anyhow::Result<()> {
    // Official MCP SDK stdio transport: one JSON object per line (NDJSON).
    // Claude Code health-checks with this framing; Content-Length replies time out.
    let mut body = Zeroizing::new(serde_json::to_vec(msg)?);
    body.push(b'\n');
    out.write_all(&body)?;
    out.flush()?;
    Ok(())
}

struct SensitiveValue(Value);

impl SensitiveValue {
    fn new(value: Value) -> Self {
        Self(value)
    }
}

impl std::ops::Deref for SensitiveValue {
    type Target = Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SensitiveValue {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => {
            for value in values {
                zeroize_json_value(value);
            }
        }
        Value::Object(values) => {
            for value in values.values_mut() {
                zeroize_json_value(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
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
        "profile_list" => Some("profile.list"),
        "profile_get" => Some("profile.get"),
        "use_run" => Some("use.run"),
        "use_ssh" => Some("use.ssh"),
        "use_transfer" => Some("use.transfer"),
        "use_http" => Some("use.http"),
        "machine_list" => Some("machine.list"),
        "workspace_list" => Some("workspace.list"),
        "workspace_ls" => Some("workspace.ls"),
        "workspace_search" => Some("workspace.search"),
        "workspace_read" => Some("workspace.read"),
        "workspace_edit" => Some("workspace.edit"),
        "workspace_write" => Some("workspace.write"),
        "workspace_exec" => Some("workspace.exec"),
        "sync_now" => Some("sync.run"),
        "sync_status" => Some("sync.status"),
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
            // secret_get forbidden; profile_get is allowed (refs/meta only).
            assert_ne!(*n, "secret_get");
            assert!(!is_forbidden_get_tool(n));
        }
        assert!(names.contains(&"profile_list"));
        assert!(names.contains(&"profile_get"));
        assert!(is_forbidden_get_tool("secret_get"));
        assert!(is_forbidden_get_tool("secret.get"));
        assert!(tool_to_rpc_method("secret_get").is_none());
        assert_eq!(tool_to_rpc_method("secret_list"), Some("secret.list"));
        assert_eq!(tool_to_rpc_method("profile_get"), Some("profile.get"));
        assert_eq!(tool_to_rpc_method("use_ssh"), Some("use.ssh"));
        assert_eq!(tool_to_rpc_method("use_transfer"), Some("use.transfer"));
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

    #[test]
    fn ssh_command_validation_explains_the_expected_array() {
        let err = validate_use_ssh_arguments(&json!({ "command": "ssh root@example cat /x" }))
            .unwrap_err();
        assert!(err.contains("string array"));
        assert!(err.contains("cat"));
        assert!(validate_use_ssh_arguments(&json!({ "command": ["cat", "/x"] })).is_ok());
        assert!(validate_use_ssh_arguments(&json!({ "script": "printf ok\\n" })).is_ok());
    }

    #[test]
    fn profile_list_query_filters_metadata() {
        let result = json!({
            "profiles": [
                {"name": "smartit_239", "action": "ssh", "host": "10.10.91.239", "user": "root", "secret_ref": "private"},
                {"name": "llm/default", "action": "config", "labels": ["llm", "default"], "secret_ref": "another-private"}
            ]
        });
        let filtered = filter_profile_list(result, Some(&json!("239"))).unwrap();
        assert_eq!(filtered["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(filtered["profiles"][0]["name"], "smartit_239");

        let labels = filter_profile_list(
            json!({"profiles": [{"name": "x", "labels": ["production"]}]}),
            Some(&json!("PROD")),
        )
        .unwrap();
        assert_eq!(labels["profiles"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn tool_descriptions_direct_agents_to_use_ssh() {
        let tools = tool_defs();
        let run = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "use_run")
            .unwrap();
        let ssh = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "use_ssh")
            .unwrap();
        assert!(run["description"]
            .as_str()
            .unwrap()
            .contains("Do NOT invoke sm, ssh"));
        assert!(ssh["description"]
            .as_str()
            .unwrap()
            .contains("Preferred tool"));
    }

    #[test]
    fn malformed_input_error_does_not_echo_raw_json() {
        let sentinel = "input-secret-sentinel";
        let mut input = std::io::Cursor::new(format!("{{\"secret\":\"{sentinel}\"\n"));
        let error = read_mcp_message(&mut input).unwrap_err();
        assert!(!error.to_string().contains(sentinel));
    }

    #[test]
    fn multi_machine_tools_and_via_schemas_registered() {
        let tools = tool_defs();
        let arr = tools.as_array().unwrap();
        for expected in [
            "machine_list",
            "workspace_list",
            "workspace_ls",
            "workspace_search",
            "workspace_read",
            "workspace_edit",
            "workspace_write",
            "workspace_exec",
            "sync_now",
            "sync_status",
        ] {
            assert!(
                arr.iter().any(|t| t["name"] == expected),
                "missing MCP tool {expected}"
            );
            assert!(tool_to_rpc_method(expected).is_some(), "{expected}");
        }
        assert_eq!(tool_to_rpc_method("sync_now"), Some("sync.run"));
        assert_eq!(tool_to_rpc_method("sync_status"), Some("sync.status"));
        let sync_now_tool = arr.iter().find(|t| t["name"] == "sync_now").unwrap();
        assert!(
            sync_now_tool["inputSchema"]["properties"]
                .get("peer")
                .is_some(),
            "sync_now schema must expose optional peer property"
        );
        for forbidden in [
            "machine_init",
            "machine_set",
            "machine_delete",
            "workspace_add",
            "workspace_remove",
            "sync_config",
            "sync_run",
        ] {
            assert!(
                !arr.iter().any(|t| t["name"] == forbidden),
                "human-only tool {forbidden} must not be exposed via MCP"
            );
            assert!(tool_to_rpc_method(forbidden).is_none(), "{forbidden}");
        }

        for relay_tool in ["use_ssh", "use_transfer", "use_http"] {
            let tool = arr.iter().find(|t| t["name"] == relay_tool).unwrap();
            assert!(
                tool["inputSchema"]["properties"].get("via").is_some(),
                "{relay_tool} schema must expose optional via property"
            );
        }

        assert!(validate_workspace_exec_arguments(&json!({
            "workspace": "repo",
            "command": ["git", "status"]
        }))
        .is_ok());
        assert!(validate_workspace_exec_arguments(&json!({
            "workspace": "repo",
            "command": ["git", "status"],
            "script": "echo hi"
        }))
        .is_err());
    }

    #[test]
    fn profile_list_query_matches_description_and_via_machine() {
        let result = json!({
            "profiles": [
                {
                    "name": "client-db",
                    "action": "ssh",
                    "host": "10.20.0.5",
                    "user": "ops",
                    "description": "Customer staging database bastion",
                    "via_machine": "office-mac"
                },
                {
                    "name": "other",
                    "action": "ssh",
                    "host": "10.99.0.1",
                    "user": "root"
                }
            ]
        });
        let by_desc =
            filter_profile_list(result.clone(), Some(&json!("staging database"))).unwrap();
        assert_eq!(by_desc["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(by_desc["profiles"][0]["name"], "client-db");

        let by_via = filter_profile_list(result, Some(&json!("OFFICE-MAC"))).unwrap();
        assert_eq!(by_via["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(by_via["profiles"][0]["name"], "client-db");
    }
}
