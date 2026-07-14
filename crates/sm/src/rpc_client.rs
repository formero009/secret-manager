//! Line-delimited JSON-RPC client over Unix domain socket.

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, Context};
use sm_rpc::{
    AuthParams, HelloResult, JsonRpcRequest, JsonRpcResponse, Principal, RpcError, RpcErrorCode,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[allow(dead_code)]
pub struct RpcClient {
    stream: BufReader<UnixStream>,
    next_id: u64,
    principal: Principal,
}

impl RpcClient {
    pub async fn connect(
        socket: &Path,
        principal: Principal,
        token: &str,
    ) -> anyhow::Result<Self> {
        let stream = UnixStream::connect(socket)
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
        if socket.exists() {
            if UnixStream::connect(socket).await.is_ok() {
                return Ok(());
            }
        }
        if start.elapsed() > timeout {
            anyhow::bail!("timed out waiting for daemon socket {}", socket.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn socket_alive(socket: &Path) -> bool {
    if !socket.exists() {
        return false;
    }
    // Best-effort sync check via std
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}
