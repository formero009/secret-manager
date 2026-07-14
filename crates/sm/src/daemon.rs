//! Local daemon: Unix socket JSON-RPC, principal auth, vault session.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{anyhow, Context};
use fs_err as fs;
use sm_actions::{redact_bytes, run_command, RunSpec, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
use sm_core::{audit_append, AuditEvent, Policy, SecretKind, SmPaths, Vault};
use sm_rpc::{
    allowed, AuthParams, HelloResult, JsonRpcRequest, JsonRpcResponse, Method, NameParams,
    OkResult, Principal, RpcError, SecretDescribeResult, SecretGetResult, SecretListEntry,
    SecretListResult, SecretSetParams, SecretSetResult, SessionStatusResult, UnlockParams,
    UseRunParams, UseRunResult,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::auth_tokens::{ensure_tokens, verify_token};

pub struct DaemonState {
    pub paths: SmPaths,
    pub vault: Vault,
}

impl DaemonState {
    pub fn new(paths: SmPaths) -> Self {
        let vault = Vault::new(paths.clone());
        Self { paths, vault }
    }
}

pub async fn run_foreground(paths: SmPaths) -> anyhow::Result<()> {
    ensure_tokens(&paths)?;
    fs::create_dir_all(paths.runtime_dir())?;

    let sock = paths.socket_path();
    if sock.exists() {
        // Stale socket?
        if std::os::unix::net::UnixStream::connect(&sock).is_ok() {
            anyhow::bail!(
                "daemon already running (socket {})",
                sock.display()
            );
        }
        let _ = fs::remove_file(&sock);
    }

    let listener = UnixListener::bind(&sock)
        .with_context(|| format!("bind {}", sock.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&sock)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&sock, perms)?;
    }

    // pid file
    fs::write(paths.pid_file(), format!("{}\n", std::process::id()))?;

    tracing::info!(socket = %sock.display(), "sm daemon listening");

    let state = Arc::new(Mutex::new(DaemonState::new(paths.clone())));

    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, state).await {
                tracing::debug!("connection closed: {e:#}");
            }
        });
    }
}

async fn handle_connection(
    stream: UnixStream,
    state: Arc<Mutex<DaemonState>>,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut principal: Option<Principal> = None;

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let req: JsonRpcRequest = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                let resp = JsonRpcResponse::failure(
                    serde_json::Value::Null,
                    &RpcError::invalid_params(format!("bad request: {e}")),
                );
                write_resp(reader.get_mut(), &resp).await?;
                continue;
            }
        };

        let resp = dispatch(&state, &mut principal, req).await;
        write_resp(reader.get_mut(), &resp).await?;
    }
    Ok(())
}

async fn write_resp(stream: &mut UnixStream, resp: &JsonRpcResponse) -> anyhow::Result<()> {
    let mut s = serde_json::to_string(resp)?;
    s.push('\n');
    stream.write_all(s.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn dispatch(
    state: &Arc<Mutex<DaemonState>>,
    principal: &mut Option<Principal>,
    req: JsonRpcRequest,
) -> JsonRpcResponse {
    let id = req.id.clone();
    let method_str = req.method.as_str();

    // hello establishes principal
    if method_str == "rpc.hello" {
        return match handle_hello(state, principal, &req.params).await {
            Ok(v) => JsonRpcResponse::success(id, v),
            Err(e) => JsonRpcResponse::failure(id, &e),
        };
    }

    let Some(p) = *principal else {
        return JsonRpcResponse::failure(
            id,
            &RpcError::unauthorized("call rpc.hello first"),
        );
    };

    let Some(method) = Method::parse(method_str) else {
        return JsonRpcResponse::failure(id, &RpcError::method_not_found(method_str));
    };

    if !allowed(p, method) {
        return JsonRpcResponse::failure(
            id,
            &RpcError::permission_denied(format!(
                "principal '{}' is not allowed to call '{method_str}'",
                p.as_str()
            )),
        );
    }

    match handle_method(state, p, method, req.params).await {
        Ok(v) => JsonRpcResponse::success(id, v),
        Err(e) => JsonRpcResponse::failure(id, &e),
    }
}

async fn handle_hello(
    state: &Arc<Mutex<DaemonState>>,
    principal: &mut Option<Principal>,
    params: &serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let auth: AuthParams = serde_json::from_value(params.clone())
        .map_err(|e| RpcError::invalid_params(format!("auth params: {e}")))?;
    let st = state.lock().await;
    if !verify_token(&st.paths, auth.principal, &auth.token) {
        return Err(RpcError::unauthorized("invalid token for principal"));
    }
    *principal = Some(auth.principal);
    let result = HelloResult {
        principal: auth.principal,
        ok: true,
        server: Some("sm-daemon/0.1.0".into()),
    };
    Ok(serde_json::to_value(result).unwrap())
}

async fn handle_method(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    method: Method,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    match method {
        Method::RpcHello => unreachable!(),
        Method::SessionUnlock => {
            let st = state.lock().await;
            let p: UnlockParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let secret = p
                .secret()
                .ok_or_else(|| RpcError::invalid_params("password or recovery_key required"))?;
            st.vault
                .unlock(secret)
                .map_err(|e| RpcError::from_core(&e))?;
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::SessionLock => {
            let st = state.lock().await;
            st.vault.lock().map_err(|e| RpcError::from_core(&e))?;
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::SessionStatus => {
            let st = state.lock().await;
            let vs = st.vault.status();
            let result = SessionStatusResult {
                unlocked: vs.unlocked,
                ttl_seconds: None,
                principal,
                initialized: vs.initialized,
                home: vs.home,
                entry_count: vs.entry_count,
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::SecretList => {
            let st = state.lock().await;
            let entries = st.vault.list().map_err(|e| RpcError::from_core(&e))?;
            let result = SecretListResult {
                entries: entries.iter().map(SecretListEntry::from).collect(),
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::SecretDescribe => {
            let st = state.lock().await;
            let p: NameParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let entries = st.vault.list().map_err(|e| RpcError::from_core(&e))?;
            let meta = entries
                .iter()
                .find(|e| e.name == p.name)
                .ok_or_else(|| RpcError::not_found(format!("secret not found: {}", p.name)))?;
            Ok(serde_json::to_value(SecretDescribeResult::from(meta)).unwrap())
        }
        Method::SecretGet => {
            let st = state.lock().await;
            let p: NameParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let payload = st.vault.get(&p.name).map_err(|e| RpcError::from_core(&e))?;
            let result = SecretGetResult {
                kind: payload.kind(),
                value: payload.value().to_string(),
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::SecretSet => {
            let st = state.lock().await;
            let p: SecretSetParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let meta = st
                .vault
                .set(&p.name, p.kind, p.value)
                .map_err(|e| RpcError::from_core(&e))?;
            let result = SecretSetResult {
                name: meta.name,
                kind: meta.kind,
                id: meta.id,
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::SecretDelete => {
            let st = state.lock().await;
            let p: NameParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            st.vault.rm(&p.name).map_err(|e| RpcError::from_core(&e))?;
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::UseRun => handle_use_run(state, principal, params).await,
    }
}

async fn handle_use_run(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: UseRunParams = serde_json::from_value(params)
        .map_err(|e| RpcError::invalid_params(e.to_string()))?;

    if p.argv.is_empty() {
        return Err(RpcError::invalid_params("argv must not be empty"));
    }
    for b in &p.with_secrets {
        if b.secret.is_empty() || b.as_env.is_empty() {
            return Err(RpcError::invalid_params(
                "with[].secret and with[].as_env must be non-empty",
            ));
        }
        if b.as_env.contains('=') || b.as_env.contains('\0') {
            return Err(RpcError::invalid_params("invalid as_env name"));
        }
    }

    // Resolve secrets + policy under lock, then drop lock before exec.
    let (env_map, secret_values, secret_refs, argv, cwd, timeout_ms, paths, argv0_name) = {
        let st = state.lock().await;
        if !st.vault.is_unlocked() {
            return Err(RpcError::locked());
        }

        let policy = Policy::load(&st.paths).unwrap_or_default();
        let argv0 = p.argv[0].as_str();
        let argv0_name = match policy.check_run_binary(principal.to_policy(), argv0) {
            Ok(name) => name,
            Err(msg) => {
                let _ = audit_append(
                    &st.paths,
                    &AuditEvent::new(principal.as_str(), "use.run")
                        .with_secret_refs(p.with_secrets.iter().map(|b| b.secret.clone()))
                        .with_argv0(sm_core::policy::binary_name(argv0))
                        .with_result("policy_denied")
                        .with_error_code("policy_denied"),
                );
                return Err(RpcError::policy_denied(msg));
            }
        };

        let mut env_map = HashMap::new();
        let mut secret_values = Vec::new();
        let mut secret_refs = Vec::new();
        for b in &p.with_secrets {
            let payload = st
                .vault
                .get(&b.secret)
                .map_err(|e| RpcError::from_core(&e))?;
            let val = payload.value().to_string();
            secret_values.push(val.clone());
            secret_refs.push(b.secret.clone());
            env_map.insert(b.as_env.clone(), val);
        }

        let cwd = p.cwd.as_ref().map(PathBuf::from);
        let timeout_ms = p.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        (
            env_map,
            secret_values,
            secret_refs,
            p.argv.clone(),
            cwd,
            timeout_ms,
            st.paths.clone(),
            argv0_name,
        )
    };

    let output = run_command(RunSpec {
        argv: argv.clone(),
        env: env_map,
        cwd,
        timeout_ms,
        max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
    })
    .await
    .map_err(|e| RpcError::exec_failed(e.to_string()))?;

    let (stdout, r1) = redact_bytes(&output.stdout, &secret_values);
    let (stderr, r2) = redact_bytes(&output.stderr, &secret_values);
    let redacted = r1 || r2;

    // Drop secret material from this scope ASAP (values only used for redaction above).
    drop(secret_values);

    let exit_code = output.exit_code;
    let result_tag = if output.timed_out {
        "timeout"
    } else if exit_code == Some(0) {
        "ok"
    } else {
        "error"
    };

    let _ = audit_append(
        &paths,
        &AuditEvent::new(principal.as_str(), "use.run")
            .with_secret_refs(secret_refs)
            .with_argv0(argv0_name)
            .with_exit_code(exit_code)
            .with_result(result_tag),
    );

    let result = UseRunResult {
        exit_code,
        stdout,
        stderr,
        redacted,
        timed_out: output.timed_out,
    };
    Ok(serde_json::to_value(result).unwrap())
}

/// Spawn `sm daemon run` in background if socket not alive.
pub fn ensure_daemon_running(paths: &SmPaths) -> anyhow::Result<()> {
    let sock = paths.socket_path();
    if crate::rpc_client::socket_alive(&sock) {
        return Ok(());
    }
    ensure_tokens(paths)?;
    fs::create_dir_all(paths.runtime_dir())?;

    let exe = std::env::current_exe().context("current_exe")?;
    let log = paths.runtime_dir().join("daemon.log");
    let log_file = std::fs::File::create(&log).ok();
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon")
        .arg("run")
        .env("SM_HOME", paths.root())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(match log_file {
            Some(f) => Stdio::from(f),
            None => Stdio::null(),
        });
    cmd.spawn().context("spawn sm daemon run")?;

    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(8) {
        if crate::rpc_client::socket_alive(&sock) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let log_tail = fs::read_to_string(&log).unwrap_or_default();
    Err(anyhow!(
        "daemon failed to start (no socket at {}). log:\n{log_tail}",
        sock.display()
    ))
}

pub fn daemon_status(paths: &SmPaths) -> String {
    let sock = paths.socket_path();
    let alive = crate::rpc_client::socket_alive(&sock);
    let pid = fs::read_to_string(paths.pid_file())
        .ok()
        .map(|s| s.trim().to_string());
    format!(
        "socket: {}\nalive: {}\npid: {}\nhome: {}",
        sock.display(),
        alive,
        pid.unwrap_or_else(|| "-".into()),
        paths.root().display()
    )
}

pub fn stop_daemon(paths: &SmPaths) -> anyhow::Result<()> {
    let pid_path = paths.pid_file();
    if let Ok(s) = fs::read_to_string(&pid_path) {
        if let Ok(pid) = s.trim().parse::<i32>() {
            libc_kill(pid, 15);
            // wait a bit
            for _ in 0..50 {
                if !crate::rpc_client::socket_alive(&paths.socket_path()) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            libc_kill(pid, 9);
        }
    }
    let sock = paths.socket_path();
    if sock.exists() {
        let _ = fs::remove_file(&sock);
    }
    if pid_path.exists() {
        let _ = fs::remove_file(&pid_path);
    }
    Ok(())
}

fn libc_kill(pid: i32, sig: i32) {
    unsafe {
        kill_fn(pid, sig);
    }
}

#[link(name = "c")]
extern "C" {
    #[link_name = "kill"]
    fn kill_fn(pid: i32, sig: i32) -> i32;
}

#[allow(dead_code)]
pub fn socket_path(paths: &SmPaths) -> PathBuf {
    paths.socket_path()
}

// silence unused SecretKind in some builds
#[allow(dead_code)]
fn _kind_touch(k: SecretKind) -> SecretKind {
    k
}
