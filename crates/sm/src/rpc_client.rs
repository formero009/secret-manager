//! Line-delimited JSON-RPC client over Unix domain socket.

use std::io::{BufRead as _, BufReader as StdBufReader, Write as _};
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, Context};
use sm_rpc::{
    AuthParams, HelloResult, JsonRpcRequest, JsonRpcResponse, Principal, RpcError, RpcErrorCode,
    DAEMON_API_ID,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::{Zeroize, Zeroizing};

use crate::platform::rpc_transport::{BlockingRpcStream, RpcStream};
use crate::platform::{
    local_rpc_transport, process_control, validate_server_identity, LocalRpcTransport,
};

#[allow(dead_code)]
pub struct RpcClient {
    stream: BufReader<RpcStream>,
    next_id: u64,
    principal: Principal,
}

struct SensitiveRequest(JsonRpcRequest);

impl Drop for SensitiveRequest {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0.params);
    }
}

fn zeroize_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(values) => {
            for value in values {
                zeroize_json_value(value);
            }
        }
        serde_json::Value::Object(values) => {
            for value in values.values_mut() {
                zeroize_json_value(value);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

impl RpcClient {
    pub async fn connect(socket: &Path, principal: Principal, token: &str) -> anyhow::Result<Self> {
        let transport = local_rpc_transport();
        let expected = process_control().current_executable_identity()?;
        let identity = transport
            .probe(socket)
            .with_context(|| format!("probe local RPC peer at {}", socket.display()))?;
        validate_server_identity(&identity, &expected)
            .with_context(|| format!("validate local RPC peer at {}", socket.display()))?;
        let stream = transport
            .connect(socket)
            .await
            .with_context(|| format!("connect to {}", socket.display()))?;
        let connected_identity = transport
            .peer_identity(&stream)
            .with_context(|| format!("inspect local RPC peer at {}", socket.display()))?;
        validate_server_identity(&connected_identity, &expected)
            .with_context(|| format!("validate connected RPC peer at {}", socket.display()))?;
        let mut client = Self {
            stream: BufReader::new(stream),
            next_id: 1,
            principal,
        };
        let hello: HelloResult = client
            .call(
                "rpc.hello",
                serde_json::to_value(AuthParams {
                    principal,
                    token: token.to_string(),
                })?,
            )
            .await?;
        if !hello.ok {
            anyhow::bail!("rpc.hello rejected");
        }
        validate_daemon_compatibility(&hello)?;
        Ok(client)
    }

    #[allow(dead_code)]
    pub fn principal(&self) -> Principal {
        self.principal
    }

    pub async fn call<T: serde::de::DeserializeOwned>(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> anyhow::Result<T> {
        let result = self.call_raw(method, params).await?;
        Ok(serde_json::from_value(result)?)
    }

    /// Call RPC and return the raw JSON result (or map error to anyhow with sm_code).
    pub async fn call_raw(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let id = self.next_id;
        self.next_id += 1;
        let req = SensitiveRequest(JsonRpcRequest::new(id, method, params));
        let mut line = Zeroizing::new(serde_json::to_string(&req.0)?);
        line.push('\n');
        self.stream
            .get_mut()
            .write_all(line.as_bytes())
            .await
            .context("write rpc request")?;
        self.stream.get_mut().flush().await?;

        let mut resp_line = Zeroizing::new(String::new());
        let n = self.stream.read_line(&mut resp_line).await?;
        if n == 0 {
            anyhow::bail!("daemon closed connection");
        }
        let resp: JsonRpcResponse =
            serde_json::from_str(resp_line.trim()).context("invalid rpc response")?;
        if let Some(err) = resp.error {
            let code = err
                .get("data")
                .and_then(|d| d.get("sm_code"))
                .and_then(|c| c.as_str())
                .and_then(RpcErrorCode::parse)
                .unwrap_or(RpcErrorCode::Internal);
            let message = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("rpc error")
                .to_string();
            return Err(anyhow!(RpcError::new(code, message)));
        }
        resp.result
            .ok_or_else(|| anyhow!("rpc response missing result"))
    }
}

/// Wait until socket exists and accepts connections (for auto-start).
#[allow(dead_code)]
pub async fn wait_socket(socket: &Path, timeout: Duration) -> anyhow::Result<()> {
    let start = std::time::Instant::now();
    loop {
        if local_rpc_transport().probe(socket).is_ok() {
            return Ok(());
        }
        if start.elapsed() > timeout {
            anyhow::bail!("timed out waiting for daemon socket {}", socket.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn socket_alive(socket: &Path) -> bool {
    local_rpc_transport().probe(socket).is_ok()
}

/// Fingerprint the executable bytes once per process.
///
/// The daemon caches this before binding its socket. After an atomic binary
/// replacement, new clients therefore reject the still-running old process
/// even when the public RPC API identifier did not change.
pub fn current_executable_fingerprint() -> anyhow::Result<String> {
    Ok(process_control().current_executable_identity()?.fingerprint)
}

fn validate_daemon_compatibility(hello: &HelloResult) -> anyhow::Result<()> {
    if hello.server.as_deref() != Some(DAEMON_API_ID) {
        anyhow::bail!(
            "incompatible sm daemon: expected {DAEMON_API_ID}, got {}. Stop the old daemon and restart with the same sm binary as the client",
            hello.server.as_deref().unwrap_or("unknown")
        );
    }
    let expected_build = current_executable_fingerprint()?;
    if hello.build_id.as_deref() != Some(expected_build.as_str()) {
        anyhow::bail!(
            "stale sm daemon build: expected {expected_build}, got {}. Restart the daemon after installing a new sm binary",
            hello.build_id.as_deref().unwrap_or("unknown")
        );
    }
    Ok(())
}

/// Synchronously probe the daemon contract before reusing an existing socket.
pub fn probe_compatible_daemon(
    socket: &Path,
    principal: Principal,
    token: &str,
) -> anyhow::Result<HelloResult> {
    let transport = local_rpc_transport();
    let expected = process_control().current_executable_identity()?;
    let identity = transport
        .probe(socket)
        .with_context(|| format!("probe local RPC peer at {}", socket.display()))?;
    validate_server_identity(&identity, &expected)
        .with_context(|| format!("validate local RPC peer at {}", socket.display()))?;
    let mut stream: BlockingRpcStream = transport
        .connect_blocking(socket)
        .with_context(|| format!("connect to {}", socket.display()))?;
    let connected_identity = transport
        .peer_identity_blocking(&stream)
        .with_context(|| format!("inspect local RPC peer at {}", socket.display()))?;
    validate_server_identity(&connected_identity, &expected)
        .with_context(|| format!("validate connected RPC peer at {}", socket.display()))?;
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let request = SensitiveRequest(JsonRpcRequest::new(
        1,
        "rpc.hello",
        serde_json::to_value(AuthParams {
            principal,
            token: token.to_string(),
        })?,
    ));
    let mut line = Zeroizing::new(serde_json::to_vec(&request.0)?);
    line.push(b'\n');
    stream.write_all(&line)?;
    stream.flush()?;

    let mut line = Zeroizing::new(String::new());
    StdBufReader::new(stream).read_line(&mut line)?;
    if line.is_empty() {
        anyhow::bail!("daemon closed connection during rpc.hello");
    }
    let response: JsonRpcResponse = serde_json::from_str(line.trim())?;
    if let Some(error) = response.error {
        anyhow::bail!("rpc.hello failed: {error}");
    }
    let hello: HelloResult = serde_json::from_value(
        response
            .result
            .ok_or_else(|| anyhow!("rpc.hello response missing result"))?,
    )?;
    validate_daemon_compatibility(&hello)?;
    Ok(hello)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn async_client_rejects_legacy_daemon_contract() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("legacy.sock");
        let transport = local_rpc_transport();
        let mut listener = transport.bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let _probe = transport.accept(&mut listener).await.unwrap();
            let stream = transport.accept(&mut listener).await.unwrap();
            let mut reader = tokio::io::BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            assert!(request.contains("rpc.hello"));
            let response = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "principal": "agent",
                    "ok": true,
                    "server": "sm-daemon/0.1.0"
                }
            });
            reader
                .get_mut()
                .write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        });

        let error = match RpcClient::connect(&socket, Principal::Agent, "test-token").await {
            Ok(_) => panic!("legacy daemon must be rejected"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("incompatible sm daemon"),
            "unexpected error: {error:#}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn async_client_rejects_stale_daemon_build() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("stale.sock");
        let transport = local_rpc_transport();
        let mut listener = transport.bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let _probe = transport.accept(&mut listener).await.unwrap();
            let stream = transport.accept(&mut listener).await.unwrap();
            let mut reader = tokio::io::BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            let response = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "principal": "agent",
                    "ok": true,
                    "server": DAEMON_API_ID,
                    "build_id": "fnv1a64:1:0000000000000000"
                }
            });
            reader
                .get_mut()
                .write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        });

        let error = match RpcClient::connect(&socket, Principal::Agent, "test-token").await {
            Ok(_) => panic!("stale daemon build must be rejected"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("stale sm daemon build"),
            "unexpected error: {error:#}"
        );
        server.await.unwrap();
    }
}
