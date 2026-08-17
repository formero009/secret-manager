//! Line-delimited JSON-RPC client over Unix domain socket.

use std::io::{BufRead as _, BufReader as StdBufReader, Read as _, Write as _};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{anyhow, Context};
use sm_rpc::{
    AuthParams, HelloResult, JsonRpcRequest, JsonRpcResponse, Principal, RpcError, RpcErrorCode,
    DAEMON_API_ID,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::platform::rpc_transport::{BlockingRpcStream, RpcStream};
use crate::platform::{local_rpc_transport, LocalRpcTransport};

#[allow(dead_code)]
pub struct RpcClient {
    stream: BufReader<RpcStream>,
    next_id: u64,
    principal: Principal,
}

impl RpcClient {
    pub async fn connect(socket: &Path, principal: Principal, token: &str) -> anyhow::Result<Self> {
        let stream = local_rpc_transport()
            .connect(socket)
            .await
            .with_context(|| format!("connect to {}", socket.display()))?;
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
        let req = JsonRpcRequest::new(id, method, params);
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        self.stream
            .get_mut()
            .write_all(line.as_bytes())
            .await
            .context("write rpc request")?;
        self.stream.get_mut().flush().await?;

        let mut resp_line = String::new();
        let n = self.stream.read_line(&mut resp_line).await?;
        if n == 0 {
            anyhow::bail!("daemon closed connection");
        }
        let resp: JsonRpcResponse = serde_json::from_str(resp_line.trim())
            .with_context(|| format!("invalid rpc response: {resp_line}"))?;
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
        if local_rpc_transport().probe(socket) {
            return Ok(());
        }
        if start.elapsed() > timeout {
            anyhow::bail!("timed out waiting for daemon socket {}", socket.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn socket_alive(socket: &Path) -> bool {
    local_rpc_transport().probe(socket)
}

/// Fingerprint the executable bytes once per process.
///
/// The daemon caches this before binding its socket. After an atomic binary
/// replacement, new clients therefore reject the still-running old process
/// even when the public RPC API identifier did not change.
pub fn current_executable_fingerprint() -> anyhow::Result<String> {
    static FINGERPRINT: OnceLock<Result<String, String>> = OnceLock::new();
    FINGERPRINT
        .get_or_init(|| {
            let path = std::env::current_exe().map_err(|e| e.to_string())?;
            fingerprint_file(&path).map_err(|e| e.to_string())
        })
        .clone()
        .map_err(|error| anyhow!(error))
}

fn fingerprint_file(path: &Path) -> std::io::Result<String> {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut file = std::fs::File::open(path)?;
    let mut buffer = [0u8; 64 * 1024];
    let mut hash = FNV_OFFSET;
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        size += read as u64;
        for byte in &buffer[..read] {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    Ok(format!("fnv1a64:{size}:{hash:016x}"))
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
    let mut stream: BlockingRpcStream = local_rpc_transport()
        .connect_blocking(socket)
        .with_context(|| format!("connect to {}", socket.display()))?;
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let request = JsonRpcRequest::new(
        1,
        "rpc.hello",
        serde_json::to_value(AuthParams {
            principal,
            token: token.to_string(),
        })?,
    );
    serde_json::to_writer(&mut stream, &request)?;
    stream.write_all(b"\n")?;
    stream.flush()?;

    let mut line = String::new();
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
