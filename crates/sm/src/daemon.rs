//! Local daemon: Unix socket JSON-RPC, principal auth, vault session.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Context};
use fs_err as fs;
use sm_actions::{
    classify_ssh_failure, collect_all_refs, expand_request, hop_label, host_from_url, redact_bytes,
    redact_str, run_command, run_http, run_scp, run_ssh, HttpSpec, RunSpec, ScpDirection, ScpSpec,
    SecretText, SshAuthMaterial, SshHop, SshSpec, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TIMEOUT_MS,
};
use sm_core::platform::private_fs;
use sm_core::{
    audit_append, AuditEvent, ConfigProfileInput, Policy, ProfileAction, ProfileAuth, ProfileStore,
    SecretKind, SmPaths, SshProfileInput, Vault,
};
use sm_rpc::{
    allowed, AuthParams, HelloResult, JsonRpcRequest, JsonRpcResponse, Method, NameParams,
    OkResult, Principal, ProfileCloneParams, ProfileGetResult, ProfileListItem, ProfileListParams,
    ProfileListResult, ProfileSetParams, ProfileSetResult, RpcError, SecretDescribeResult,
    SecretGetResult, SecretListEntry, SecretListResult, SecretSetParams, SecretSetResult,
    SessionStatusResult, TransferDirection, UnlockParams, UseHttpParams, UseHttpResult,
    UseRunParams, UseRunResult, UseSshAuth, UseSshParams, UseSshResult, UseTransferParams,
    UseTransferResult, DAEMON_API_ID,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

use crate::auth_tokens::{ensure_tokens, verify_token};
use crate::platform::rpc_transport::{RpcListener, RpcStream, ServerIdentity};
use crate::platform::{
    local_rpc_transport, process_control, validate_server_identity, LocalRpcTransport,
};

pub struct DaemonState {
    pub paths: SmPaths,
    pub vault: Vault,
    pub build_id: String,
}

impl DaemonState {
    pub fn new(paths: SmPaths, build_id: String) -> Self {
        let vault = Vault::new(paths.clone());
        Self {
            paths,
            vault,
            build_id,
        }
    }
}

pub async fn run_foreground(paths: SmPaths) -> anyhow::Result<()> {
    ensure_tokens(&paths)?;
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    let _daemon_lock = process_control().acquire_singleton(&paths.daemon_lock_file())?;
    let executable = process_control().current_executable_identity()?;
    let build_id = executable.fingerprint.clone();

    let transport = local_rpc_transport();
    let sock = paths.socket_path();
    if sock.exists() {
        // Only treat a socket as an existing sm daemon after validating the
        // peer identity.  A same-user socket owned by another executable is
        // stale for this daemon and must not be trusted.
        match transport.probe(&sock) {
            Ok(identity) if validate_server_identity(&identity, &executable).is_ok() => {
                anyhow::bail!("daemon already running (socket {})", sock.display());
            }
            Ok(_) | Err(_) => {
                let _ = transport.remove(&sock);
            }
        }
    }

    let mut listener: RpcListener = transport
        .bind(&sock)
        .with_context(|| format!("bind {}", sock.display()))?;

    // pid file
    private_fs().atomic_write_private(
        &paths.pid_file(),
        format!("{}\n", std::process::id()).as_bytes(),
    )?;

    tracing::info!(socket = %sock.display(), "sm daemon listening");

    let state = Arc::new(Mutex::new(DaemonState::new(paths.clone(), build_id)));

    loop {
        let stream = transport.accept(&mut listener).await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, state).await {
                tracing::debug!("connection closed: {e:#}");
            }
        });
    }
}

async fn handle_connection(
    stream: RpcStream,
    state: Arc<Mutex<DaemonState>>,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut principal: Option<Principal> = None;

    loop {
        let mut line = Zeroizing::new(String::new());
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

async fn write_resp(stream: &mut RpcStream, resp: &JsonRpcResponse) -> anyhow::Result<()> {
    let mut s = Zeroizing::new(serde_json::to_string(resp)?);
    s.push('\n');
    stream.write_all(s.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn dispatch(
    state: &Arc<Mutex<DaemonState>>,
    principal: &mut Option<Principal>,
    mut req: JsonRpcRequest,
) -> JsonRpcResponse {
    let id = req.id.clone();

    // hello establishes principal
    if req.method == "rpc.hello" {
        let params = std::mem::take(&mut req.params);
        return match handle_hello(state, principal, params).await {
            Ok(v) => JsonRpcResponse::success(id, v),
            Err(e) => JsonRpcResponse::failure(id, &e),
        };
    }

    let method_str = req.method.as_str();

    let Some(p) = *principal else {
        return JsonRpcResponse::failure(id, &RpcError::unauthorized("call rpc.hello first"));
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

    let params = std::mem::take(&mut req.params);
    match handle_method(state, p, method, params).await {
        Ok(v) => JsonRpcResponse::success(id, v),
        Err(e) => JsonRpcResponse::failure(id, &e),
    }
}

async fn handle_hello(
    state: &Arc<Mutex<DaemonState>>,
    principal: &mut Option<Principal>,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let mut auth: AuthParams = serde_json::from_value(params)
        .map_err(|e| RpcError::invalid_params(format!("auth params: {e}")))?;
    let st = state.lock().await;
    let valid = verify_token(&st.paths, auth.principal, &auth.token);
    auth.token.zeroize();
    if !valid {
        return Err(RpcError::unauthorized("invalid token for principal"));
    }
    *principal = Some(auth.principal);
    let result = HelloResult {
        principal: auth.principal,
        ok: true,
        server: Some(DAEMON_API_ID.into()),
        build_id: Some(st.build_id.clone()),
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
            let mut p: SecretSetParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let value = std::mem::take(&mut p.value);
            let meta = st
                .vault
                .set(&p.name, p.kind, value)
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
        Method::ProfileList => {
            let st = state.lock().await;
            let p: ProfileListParams =
                serde_json::from_value(params).unwrap_or(ProfileListParams { action: None });
            let filter = match p.action.as_deref() {
                None | Some("") => None,
                Some(a) => Some(
                    ProfileAction::parse(a)
                        .ok_or_else(|| RpcError::invalid_params(format!("unknown action: {a}")))?,
                ),
            };
            let store = ProfileStore::new(st.paths.clone());
            let profiles = store.list(filter).map_err(|e| RpcError::from_core(&e))?;
            let result = ProfileListResult {
                profiles: profiles.iter().map(ProfileListItem::from).collect(),
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::ProfileGet => {
            let st = state.lock().await;
            let p: NameParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let store = ProfileStore::new(st.paths.clone());
            let profile = store.get(&p.name).map_err(|e| match e {
                sm_core::Error::NotFound(n) => RpcError::not_found(n),
                other => RpcError::from_core(&other),
            })?;
            // Never expands $secret refs — agent-safe package of non-sensitive config + refs.
            Ok(serde_json::to_value(ProfileGetResult { profile }).unwrap())
        }
        Method::ProfileSet => {
            let st = state.lock().await;
            let p: ProfileSetParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let store = ProfileStore::new(st.paths.clone());
            let action = p
                .action
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("ssh");
            let result = match action {
                "ssh" => {
                    let host = p.host.filter(|s| !s.is_empty()).ok_or_else(|| {
                        RpcError::invalid_params("host is required for ssh profile")
                    })?;
                    let user = p.user.filter(|s| !s.is_empty()).ok_or_else(|| {
                        RpcError::invalid_params("user is required for ssh profile")
                    })?;
                    let auth = p.auth.ok_or_else(|| {
                        RpcError::invalid_params("auth is required for ssh profile")
                    })?;
                    let port = p.port.unwrap_or(22);
                    let profile = store
                        .set_ssh(SshProfileInput {
                            name: p.name,
                            host,
                            port,
                            user,
                            auth,
                            jumps: p.jumps,
                            options: p.options,
                            description: None,
                            via_machine: None,
                        })
                        .map_err(|e| RpcError::from_core(&e))?;
                    ProfileSetResult {
                        name: profile.name,
                        id: profile.id,
                        action: profile.action.as_str().into(),
                    }
                }
                "config" => {
                    let data = p.data.ok_or_else(|| {
                        RpcError::invalid_params(
                            "data is required for config profile (JSON object with optional {\"$secret\":\"name\"} leaves)",
                        )
                    })?;
                    let profile = store
                        .set_config(ConfigProfileInput {
                            name: p.name,
                            data,
                            labels: p.labels,
                            description: None,
                            via_machine: None,
                        })
                        .map_err(|e| RpcError::from_core(&e))?;
                    ProfileSetResult {
                        name: profile.name,
                        id: profile.id,
                        action: profile.action.as_str().into(),
                    }
                }
                other => {
                    return Err(RpcError::invalid_params(format!(
                        "unknown profile action '{other}' (expected ssh|config)"
                    )));
                }
            };
            Ok(serde_json::to_value(result).unwrap())
        }
        Method::ProfileClone => {
            let st = state.lock().await;
            let p: ProfileCloneParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let store = ProfileStore::new(st.paths.clone());
            let source = store.get_ssh(&p.source).map_err(|e| match e {
                sm_core::Error::NotFound(n) => RpcError::not_found(n),
                other => RpcError::from_core(&other),
            })?;
            let profile = store
                .set_ssh(SshProfileInput {
                    name: p.name,
                    host: p.host.filter(|v| !v.is_empty()).unwrap_or(source.host),
                    port: p.port.unwrap_or(source.port),
                    user: p.user.filter(|v| !v.is_empty()).unwrap_or(source.user),
                    auth: source.auth,
                    jumps: source.jumps,
                    options: source.options,
                    description: source.description,
                    via_machine: source.via_machine,
                })
                .map_err(|e| RpcError::from_core(&e))?;
            Ok(serde_json::to_value(ProfileSetResult {
                name: profile.name,
                id: profile.id,
                action: profile.action.as_str().into(),
            })
            .unwrap())
        }
        Method::ProfileDelete => {
            let st = state.lock().await;
            let p: NameParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let store = ProfileStore::new(st.paths.clone());
            store.delete(&p.name).map_err(|e| match e {
                sm_core::Error::NotFound(n) => RpcError::not_found(n),
                other => RpcError::from_core(&other),
            })?;
            Ok(serde_json::to_value(OkResult { ok: true }).unwrap())
        }
        Method::UseRun => handle_use_run(state, principal, params).await,
        Method::UseSsh => handle_use_ssh(state, principal, params).await,
        Method::UseHttp => handle_use_http(state, principal, params).await,
        Method::UseTransfer => handle_use_transfer(state, principal, params).await,
    }
}

async fn handle_use_run(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: UseRunParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;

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
            let val = SecretText::from(payload.value());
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

fn profile_auth_to_use(auth: &ProfileAuth) -> UseSshAuth {
    match auth {
        ProfileAuth::Password { secret } => UseSshAuth::Password {
            secret: secret.clone(),
        },
        ProfileAuth::PrivateKey { secret } => UseSshAuth::PrivateKey {
            secret: secret.clone(),
        },
    }
}

fn resolve_auth_material(
    vault: &Vault,
    auth: &UseSshAuth,
) -> Result<(SshAuthMaterial, String, SecretText), RpcError> {
    let (secret_name, want_key) = match auth {
        UseSshAuth::Password { secret } => (secret.as_str(), false),
        UseSshAuth::PrivateKey { secret } => (secret.as_str(), true),
    };
    let payload = vault
        .get(secret_name)
        .map_err(|e| RpcError::from_core(&e))?;
    let value = SecretText::from(payload.value());
    let material = if want_key {
        SshAuthMaterial::PrivateKey { pem: value.clone() }
    } else {
        SshAuthMaterial::Password(value.clone())
    };
    Ok((material, secret_name.to_string(), value))
}

async fn handle_use_ssh(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p = parse_use_ssh_params(params)?;

    if p.allocate_tty == Some(true) {
        return Err(RpcError::invalid_params(
            "allocate_tty is not supported (remote command only)",
        ));
    }

    let (command, stdin) = match (&p.script, p.command.is_empty()) {
        (Some(script), true) if !script.is_empty() => {
            if script.len() > 1024 * 1024 {
                return Err(RpcError::invalid_params(
                    "script exceeds the 1 MiB limit; transfer a script file with use.transfer instead",
                ));
            }
            (
                vec!["sh".into(), "-s".into()],
                Some(script.as_bytes().to_vec()),
            )
        }
        (Some(_), false) => {
            return Err(RpcError::invalid_params(
                "provide either command (a string array) or script (multi-line text), not both",
            ));
        }
        (Some(_), true) => {
            return Err(RpcError::invalid_params("script must not be empty"));
        }
        (None, false) => (p.command.clone(), None),
        (None, true) => {
            return Err(RpcError::invalid_params(
                "command must be a non-empty string array, e.g. [\"cat\", \"/path/to/file\"]. Use script for multi-line shell text",
            ));
        }
    };

    let (
        target_hop,
        jump_hops,
        profile_name,
        secret_values,
        secret_refs,
        timeout_ms,
        paths,
        strict,
        environment,
        host_for_audit,
        jump_hosts_meta,
    ) = {
        let st = state.lock().await;
        if !st.vault.is_unlocked() {
            return Err(RpcError::locked());
        }

        let (host, port, user, auth, jump_auths, profile_name, strict) =
            if let Some(name) = p.profile.as_ref().filter(|s| !s.is_empty()) {
                let store = ProfileStore::new(st.paths.clone());
                let profile = store.get_ssh(name).map_err(|e| match e {
                    sm_core::Error::NotFound(n) => RpcError::not_found(n),
                    other => RpcError::from_core(&other),
                })?;
                // Merge: ad-hoc jumps (outermost) + profile jumps (inner)
                let mut jump_auths: Vec<(String, u16, String, UseSshAuth)> = Vec::new();
                for j in &p.jumps {
                    jump_auths.push((j.host.clone(), j.port, j.user.clone(), j.auth.clone()));
                }
                for j in &profile.jumps {
                    jump_auths.push((
                        j.host.clone(),
                        j.port,
                        j.user.clone(),
                        profile_auth_to_use(&j.auth),
                    ));
                }
                (
                    profile.host.clone(),
                    profile.port,
                    profile.user.clone(),
                    profile_auth_to_use(&profile.auth),
                    jump_auths,
                    Some(name.clone()),
                    profile.options.strict_host_key_checking.clone(),
                )
            } else {
                let host = p
                    .host
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RpcError::invalid_params("profile or host required"))?;
                let user = p
                    .user
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RpcError::invalid_params("user required for ad-hoc ssh"))?;
                let auth = p
                    .auth
                    .clone()
                    .ok_or_else(|| RpcError::invalid_params("auth required for ad-hoc ssh"))?;
                let jump_auths: Vec<(String, u16, String, UseSshAuth)> = p
                    .jumps
                    .iter()
                    .map(|j| (j.host.clone(), j.port, j.user.clone(), j.auth.clone()))
                    .collect();
                (
                    host,
                    p.port.unwrap_or(22),
                    user,
                    auth,
                    jump_auths,
                    None,
                    "accept-new".to_string(),
                )
            };

        let mut secret_values: Vec<SecretText> = Vec::new();
        let mut secret_refs = Vec::new();
        let mut jump_hops = Vec::with_capacity(jump_auths.len());
        let mut jump_hosts_meta = Vec::with_capacity(jump_auths.len());

        for (i, (jhost, jport, juser, jauth)) in jump_auths.into_iter().enumerate() {
            if jhost.is_empty() || juser.is_empty() {
                return Err(RpcError::invalid_params(format!(
                    "jumps[{i}] host and user are required"
                )));
            }
            let (material, secret_ref, secret_value) = resolve_auth_material(&st.vault, &jauth)
                .map_err(|e| {
                    // Annotate hop without leaking secret.
                    let mut err = RpcError::new(
                        e.code,
                        format!(
                            "failed to resolve auth for jump[{i}] ({juser}@{jhost}): {}",
                            e.message
                        ),
                    );
                    if let Some(data) = e.data {
                        err = err.with_data(data);
                    }
                    err
                })?;
            secret_values.push(secret_value);
            secret_refs.push(secret_ref);
            jump_hosts_meta.push(format!("{juser}@{jhost}:{jport}"));
            jump_hops.push(SshHop {
                host: jhost,
                port: jport,
                user: juser,
                auth: material,
            });
        }

        let (material, secret_ref, secret_value) = resolve_auth_material(&st.vault, &auth)?;
        secret_values.push(secret_value);
        secret_refs.push(secret_ref);

        let target_hop = SshHop {
            host: host.clone(),
            port,
            user,
            auth: material,
        };

        let timeout_ms = p.timeout_ms.unwrap_or(120_000);
        let tmp_dir = st.paths.runtime_dir().join("tmp");
        private_fs()
            .ensure_private_dir(&tmp_dir)
            .map_err(|e| RpcError::exec_failed(e.to_string()))?;
        let environment = sm_actions::open_ssh_environment(tmp_dir, st.paths.known_hosts_path());

        (
            target_hop,
            jump_hops,
            profile_name,
            secret_values,
            secret_refs,
            timeout_ms,
            st.paths.clone(),
            strict,
            environment,
            host,
            jump_hosts_meta,
        )
    };

    let hop_labels: Vec<String> = jump_hops
        .iter()
        .map(hop_label)
        .chain(std::iter::once(hop_label(&target_hop)))
        .collect();

    let spec = SshSpec {
        target: target_hop,
        jumps: jump_hops,
        command,
        stdin,
        timeout_ms,
        max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        environment,
        strict_host_key_checking: strict,
    };

    let output = run_ssh(spec).await.map_err(|e| {
        // Never include secret material; classify if message looks like stage info.
        let msg = e.to_string();
        let stage = classify_ssh_failure(&msg, &hop_labels);
        RpcError::exec_failed(if stage == "ssh failed" {
            msg
        } else {
            format!("{stage}: {msg}")
        })
    })?;

    let (stdout, r1) = redact_bytes(&output.stdout, &secret_values);
    let (mut stderr, r2) = redact_bytes(&output.stderr, &secret_values);
    let redacted = r1 || r2;
    drop(secret_values);

    // If failed, prefix stage hint (no secrets) for operator diagnosis.
    if output.exit_code != Some(0) && !output.timed_out {
        let stage = classify_ssh_failure(&stderr, &hop_labels);
        if !stderr.contains("ssh failed at") && stage != "ssh failed" {
            stderr = format!("{stage}\n{stderr}");
        }
    }

    let exit_code = output.exit_code;
    let result_tag = if output.timed_out {
        "timeout"
    } else if exit_code == Some(0) {
        "ok"
    } else {
        "error"
    };

    let mut ev = AuditEvent::new(principal.as_str(), "use.ssh")
        .with_secret_refs(secret_refs)
        .with_host(host_for_audit)
        .with_jumps(jump_hosts_meta)
        .with_exit_code(exit_code)
        .with_result(result_tag);
    if let Some(pn) = profile_name {
        ev = ev.with_profile(pn);
    }
    let _ = audit_append(&paths, &ev);

    let result = UseSshResult {
        exit_code,
        stdout,
        stderr,
        redacted,
        timed_out: output.timed_out,
    };
    Ok(serde_json::to_value(result).unwrap())
}

fn parse_use_ssh_params(params: serde_json::Value) -> Result<UseSshParams, RpcError> {
    if let Some(command) = params.get("command") {
        let Some(items) = command.as_array() else {
            return Err(RpcError::invalid_params(
                "command must be a string array, e.g. [\"cat\", \"/path/to/file\"]. sm opens the SSH connection itself, so do not pass an ssh command string",
            ));
        };
        if items.iter().any(|item| !item.is_string()) {
            return Err(RpcError::invalid_params(
                "command must contain only strings, e.g. [\"systemctl\", \"status\", \"nginx\"]",
            ));
        }
    }
    if params
        .get("script")
        .is_some_and(|script| !script.is_null() && !script.is_string())
    {
        return Err(RpcError::invalid_params(
            "script must be a string containing a POSIX shell script",
        ));
    }
    serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))
}

fn local_path_size(path: &Path) -> Result<u64, RpcError> {
    let meta = fs::metadata(path)
        .map_err(|e| RpcError::invalid_params(format!("local_path is not accessible: {e}")))?;
    if meta.is_file() {
        return Ok(meta.len());
    }
    if !meta.is_dir() {
        return Err(RpcError::invalid_params(
            "local_path must be a regular file or directory",
        ));
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)
            .map_err(|e| RpcError::invalid_params(format!("cannot read local_path: {e}")))?
        {
            let entry = entry
                .map_err(|e| RpcError::invalid_params(format!("cannot read local_path: {e}")))?;
            let entry_meta = entry
                .metadata()
                .map_err(|e| RpcError::invalid_params(format!("cannot stat local_path: {e}")))?;
            if entry_meta.is_dir() {
                stack.push(entry.path());
            } else if entry_meta.is_file() {
                total = total.saturating_add(entry_meta.len());
            }
        }
    }
    Ok(total)
}

async fn handle_use_transfer(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: UseTransferParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    if p.remote_path.trim().is_empty() || p.remote_path.contains('\0') {
        return Err(RpcError::invalid_params(
            "remote_path must not be empty or contain NUL",
        ));
    }

    let (
        target_hop,
        jump_hops,
        profile_name,
        secret_values,
        secret_refs,
        timeout_ms,
        paths,
        strict,
        environment,
        tmp_dir,
        host_for_audit,
        jump_hosts_meta,
        local_path,
        max_bytes,
    ) =
        {
            let st = state.lock().await;
            if !st.vault.is_unlocked() {
                return Err(RpcError::locked());
            }
            let policy = Policy::load(&st.paths).unwrap_or_default();
            let local_path = policy
                .check_transfer_local_path(&p.local_path)
                .map_err(RpcError::policy_denied)?;
            let max_bytes = policy.transfer_max_bytes(principal.to_policy());

            let (host, port, user, auth, jump_auths, profile_name, strict) =
                if let Some(name) = p.profile.as_ref().filter(|s| !s.is_empty()) {
                    let store = ProfileStore::new(st.paths.clone());
                    let profile = store.get_ssh(name).map_err(|e| match e {
                        sm_core::Error::NotFound(n) => RpcError::not_found(n),
                        other => RpcError::from_core(&other),
                    })?;
                    let mut jump_auths = Vec::new();
                    for jump in &p.jumps {
                        jump_auths.push((
                            jump.host.clone(),
                            jump.port,
                            jump.user.clone(),
                            jump.auth.clone(),
                        ));
                    }
                    for jump in &profile.jumps {
                        jump_auths.push((
                            jump.host.clone(),
                            jump.port,
                            jump.user.clone(),
                            profile_auth_to_use(&jump.auth),
                        ));
                    }
                    (
                        profile.host.clone(),
                        profile.port,
                        profile.user.clone(),
                        profile_auth_to_use(&profile.auth),
                        jump_auths,
                        Some(name.clone()),
                        profile.options.strict_host_key_checking.clone(),
                    )
                } else {
                    let host = p
                        .host
                        .clone()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| RpcError::invalid_params("profile or host required"))?;
                    let user = p.user.clone().filter(|s| !s.is_empty()).ok_or_else(|| {
                        RpcError::invalid_params("user required for ad-hoc transfer")
                    })?;
                    let auth = p.auth.clone().ok_or_else(|| {
                        RpcError::invalid_params("auth required for ad-hoc transfer")
                    })?;
                    let jumps = p
                        .jumps
                        .iter()
                        .map(|jump| {
                            (
                                jump.host.clone(),
                                jump.port,
                                jump.user.clone(),
                                jump.auth.clone(),
                            )
                        })
                        .collect();
                    (
                        host,
                        p.port.unwrap_or(22),
                        user,
                        auth,
                        jumps,
                        None,
                        "accept-new".into(),
                    )
                };

            let mut secret_values: Vec<SecretText> = Vec::new();
            let mut secret_refs = Vec::new();
            let mut jump_hops = Vec::with_capacity(jump_auths.len());
            let mut jump_hosts_meta = Vec::with_capacity(jump_auths.len());
            for (i, (host, port, user, auth)) in jump_auths.into_iter().enumerate() {
                if host.is_empty() || user.is_empty() || port == 0 {
                    return Err(RpcError::invalid_params(format!(
                        "jumps[{i}] host, user, and port are required"
                    )));
                }
                let (material, secret_ref, secret_value) = resolve_auth_material(&st.vault, &auth)?;
                secret_values.push(secret_value);
                secret_refs.push(secret_ref);
                jump_hosts_meta.push(format!("{user}@{host}:{port}"));
                jump_hops.push(SshHop {
                    host,
                    port,
                    user,
                    auth: material,
                });
            }
            let (material, secret_ref, secret_value) = resolve_auth_material(&st.vault, &auth)?;
            secret_values.push(secret_value);
            secret_refs.push(secret_ref);
            let target_hop = SshHop {
                host: host.clone(),
                port,
                user,
                auth: material,
            };
            let tmp_dir = st.paths.runtime_dir().join("tmp");
            private_fs()
                .ensure_private_dir(&tmp_dir)
                .map_err(|e| RpcError::exec_failed(e.to_string()))?;
            let environment =
                sm_actions::open_ssh_environment(tmp_dir.clone(), st.paths.known_hosts_path());
            (
                target_hop,
                jump_hops,
                profile_name,
                secret_values,
                secret_refs,
                p.timeout_ms.unwrap_or(120_000),
                st.paths.clone(),
                strict,
                environment,
                tmp_dir,
                host,
                jump_hosts_meta,
                local_path,
                max_bytes,
            )
        };

    let direction = match p.direction {
        TransferDirection::Put => ScpDirection::Put,
        TransferDirection::Get => ScpDirection::Get,
    };
    if matches!(direction, ScpDirection::Put) {
        let source_meta = fs::metadata(&local_path)
            .map_err(|e| RpcError::invalid_params(format!("local_path is not accessible: {e}")))?;
        if source_meta.is_dir() && !p.recursive {
            return Err(RpcError::invalid_params(
                "recursive=true is required when local_path is a directory",
            ));
        }
        let bytes = local_path_size(&local_path)?;
        if bytes > max_bytes {
            return Err(RpcError::policy_denied(format!(
                "transfer size {bytes} exceeds allowed maximum {max_bytes}"
            )));
        }
    } else if let Some(parent) = local_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            RpcError::invalid_params(format!("cannot create local destination: {e}"))
        })?;
    }

    let started = Instant::now();
    let output = run_scp(ScpSpec {
        target: target_hop,
        jumps: jump_hops,
        direction,
        local_path: local_path.clone(),
        remote_path: p.remote_path.clone(),
        recursive: p.recursive,
        timeout_ms,
        environment,
        strict_host_key_checking: strict,
    })
    .await
    .map_err(|e| RpcError::exec_failed(e.to_string()))?;

    let (stderr, redacted_secrets) = redact_bytes(&output.stderr, &secret_values);
    let (stderr_redacted, redacted_paths) = redact_str(&stderr, &[tmp_dir.display().to_string()]);
    drop(secret_values);

    let bytes = if local_path.exists() {
        local_path_size(&local_path)?
    } else {
        0
    };
    if matches!(direction, ScpDirection::Get) && output.exit_code == Some(0) && bytes > max_bytes {
        let ev = AuditEvent::new(principal.as_str(), "use.transfer")
            .with_secret_refs(secret_refs)
            .with_profile(profile_name.unwrap_or_default())
            .with_host(host_for_audit)
            .with_jumps(jump_hosts_meta)
            .with_direction(p.direction.as_str())
            .with_local_path(p.local_path)
            .with_remote_path(p.remote_path)
            .with_bytes(bytes)
            .with_result("policy_denied")
            .with_error_code("policy_denied");
        let _ = audit_append(&paths, &ev);
        return Err(RpcError::policy_denied(format!(
            "received transfer size {bytes} exceeds allowed maximum {max_bytes}"
        )));
    }

    let result_tag = if output.timed_out {
        "timeout"
    } else if output.exit_code == Some(0) {
        "ok"
    } else {
        "error"
    };
    let mut ev = AuditEvent::new(principal.as_str(), "use.transfer")
        .with_secret_refs(secret_refs)
        .with_host(host_for_audit)
        .with_jumps(jump_hosts_meta)
        .with_direction(p.direction.as_str())
        .with_local_path(p.local_path)
        .with_remote_path(p.remote_path)
        .with_bytes(bytes)
        .with_exit_code(output.exit_code)
        .with_result(result_tag);
    if let Some(profile) = profile_name {
        ev = ev.with_profile(profile);
    }
    let _ = audit_append(&paths, &ev);

    Ok(serde_json::to_value(UseTransferResult {
        exit_code: output.exit_code,
        bytes,
        sha256: None,
        stderr_redacted,
        duration_ms: started.elapsed().as_millis() as u64,
        timed_out: output.timed_out,
        redacted: redacted_secrets || redacted_paths,
    })
    .unwrap())
}

async fn handle_use_http(
    state: &Arc<Mutex<DaemonState>>,
    principal: Principal,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcError> {
    let p: UseHttpParams =
        serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;

    if p.url.trim().is_empty() {
        return Err(RpcError::invalid_params("url must not be empty"));
    }
    let method = if p.method.trim().is_empty() {
        "GET".to_string()
    } else {
        p.method.trim().to_ascii_uppercase()
    };

    let (
        expanded_url,
        expanded_headers,
        expanded_body,
        secret_values,
        secret_refs,
        timeout_ms,
        max_redirects,
        host_for_audit,
        paths,
    ) = {
        let st = state.lock().await;
        if !st.vault.is_unlocked() {
            return Err(RpcError::locked());
        }

        let policy = Policy::load(&st.paths).unwrap_or_default();

        // Optional profile: only used for host allowlist metadata in MVP.
        // Profiles are currently SSH-shaped; if name is set and exists, require host match profile.host
        // when profile.action is http in the future. For now accept profile host as extra allowlist.
        let mut profile_hosts: Option<Vec<String>> = None;
        let mut profile_name: Option<String> = None;
        if let Some(name) = p.profile.as_ref().filter(|s| !s.is_empty()) {
            let store = ProfileStore::new(st.paths.clone());
            match store.get(name) {
                Ok(prof) => {
                    profile_name = Some(name.clone());
                    // SSH profiles contribute host to allowlist metadata.
                    // Config profiles are readable via profile.get; use.http still uses
                    // explicit URL + global host policy.
                    if let Some(ssh) = prof.as_ssh() {
                        profile_hosts = Some(vec![ssh.host.clone()]);
                    }
                }
                Err(sm_core::Error::NotFound(_)) => {
                    return Err(RpcError::not_found(format!("profile not found: {name}")));
                }
                Err(e) => return Err(RpcError::from_core(&e)),
            }
        }
        let _ = profile_name;

        // Collect secret refs from templates BEFORE expansion (url may still contain placeholders;
        // host policy uses host after expansion, but scheme/host should not embed secrets typically).
        let refs = collect_all_refs(&p.url, &p.headers, p.body.as_deref());
        let mut secret_map: HashMap<String, SecretText> = HashMap::new();
        let mut secret_values: Vec<SecretText> = Vec::new();
        let mut secret_refs = Vec::new();
        for name in &refs {
            let payload = st.vault.get(name).map_err(|e| RpcError::from_core(&e))?;
            let val = SecretText::from(payload.value());
            secret_values.push(val.clone());
            secret_refs.push(name.clone());
            secret_map.insert(name.clone(), val);
        }

        let (expanded_url, expanded_headers, expanded_body) =
            expand_request(&p.url, &p.headers, p.body.as_deref(), &secret_map).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("not found") {
                    RpcError::not_found(msg)
                } else {
                    RpcError::invalid_params(msg)
                }
            })?;

        let host =
            host_from_url(&expanded_url).map_err(|e| RpcError::invalid_params(e.to_string()))?;

        let profile_slice = profile_hosts.as_deref();
        if let Err(msg) = policy.check_http_host(principal.to_policy(), &host, profile_slice) {
            let _ = audit_append(
                &st.paths,
                &AuditEvent::new(principal.as_str(), "use.http")
                    .with_secret_refs(secret_refs.clone())
                    .with_host(&host)
                    .with_result("policy_denied")
                    .with_error_code("policy_denied"),
            );
            return Err(RpcError::policy_denied(msg));
        }

        let timeout_ms = p
            .timeout_ms
            .unwrap_or(policy.http.default_timeout_ms)
            .max(1);
        let max_redirects = policy.http.max_redirects;

        (
            expanded_url,
            expanded_headers,
            expanded_body,
            secret_values,
            secret_refs,
            timeout_ms,
            max_redirects,
            host,
            st.paths.clone(),
        )
    };

    let output = run_http(HttpSpec {
        method,
        url: expanded_url,
        headers: expanded_headers,
        body: expanded_body,
        timeout_ms,
        max_redirects,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
    })
    .await
    .map_err(|e| RpcError::exec_failed(e.to_string()))?;

    // Redact known secrets from body and header values.
    let (body, r_body) = redact_str(&output.body, &secret_values);
    let mut headers = HashMap::new();
    let mut r_hdr = false;
    for (k, v) in output.headers {
        let (rv, did) = redact_str(&v, &secret_values);
        r_hdr |= did;
        headers.insert(k, rv);
    }
    let redacted = r_body || r_hdr;
    drop(secret_values);

    let result_tag = if output.timed_out {
        "timeout"
    } else if (200..300).contains(&output.status) {
        "ok"
    } else {
        "error"
    };

    let _ = audit_append(
        &paths,
        &AuditEvent::new(principal.as_str(), "use.http")
            .with_secret_refs(secret_refs)
            .with_host(host_for_audit)
            .with_result(result_tag)
            .with_exit_code(if output.timed_out {
                None
            } else {
                Some(output.status as i32)
            }),
    );

    let result = UseHttpResult {
        status: output.status,
        headers,
        body,
        redacted,
        timed_out: output.timed_out,
    };
    Ok(serde_json::to_value(result).unwrap())
}

/// Spawn `sm daemon run` in background if socket not alive.
pub fn ensure_daemon_running(paths: &SmPaths) -> anyhow::Result<()> {
    let sock = paths.socket_path();
    ensure_tokens(paths)?;
    private_fs().ensure_private_dir(&paths.runtime_dir())?;
    let agent_token = crate::auth_tokens::read_agent_token(paths)?;
    if sock.exists() {
        // Existing socket: attempt probing repeatedly (like the spawn loop) before giving up.
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(8) {
            match crate::rpc_client::probe_compatible_daemon(
                &sock,
                Principal::Agent,
                agent_token.as_str(),
            ) {
                Ok(_) => return Ok(()),
                Err(_error) if crate::rpc_client::socket_alive(&sock) => {
                    // Socket alive but probe failed; continue retrying.
                }
                Err(_) => {
                    // Stale socket – break to recreate.
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // If we exit the loop and the socket is still alive, we consider it unusable.
        if crate::rpc_client::socket_alive(&sock) {
            anyhow::bail!(
                "refusing to use the daemon at {}: probe failed after retries",
                sock.display()
            );
        }
        // Otherwise, stale socket – will be removed below.
    }

    let executable = process_control().current_executable_identity()?;
    let log = paths.runtime_dir().join("daemon.log");
    process_control()
        .spawn_detached(&executable, paths.root(), &log)
        .context("spawn sm daemon run")?;

    let start = std::time::Instant::now();
    let mut last_probe_error: Option<anyhow::Error> = None;
    while start.elapsed() < std::time::Duration::from_secs(8) {
        match crate::rpc_client::probe_compatible_daemon(
            &sock,
            Principal::Agent,
            agent_token.as_str(),
        ) {
            Ok(_) => return Ok(()),
            Err(error) => last_probe_error = Some(error),
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let log_tail = fs::read_to_string(&log).unwrap_or_default();
    let probe_detail = last_probe_error
        .as_ref()
        .map(|error| format!("last probe error: {error:#}\n"))
        .unwrap_or_default();
    let socket_state = if sock.exists() {
        "socket file exists".to_string()
    } else {
        "socket file missing".to_string()
    };
    Err(anyhow!(
        "daemon failed to start ({socket_state} at {}). {probe_detail}log:\n{log_tail}",
        sock.display()
    ))
}

pub fn daemon_status(paths: &SmPaths) -> String {
    let sock = paths.socket_path();
    let alive = crate::rpc_client::socket_alive(&sock);
    let hello = crate::auth_tokens::read_agent_token(paths)
        .ok()
        .and_then(|token| {
            crate::rpc_client::probe_compatible_daemon(&sock, Principal::Agent, token.as_str()).ok()
        });
    let server = hello
        .as_ref()
        .and_then(|hello| hello.server.as_deref())
        .unwrap_or("unknown/incompatible");
    let build_id = hello
        .as_ref()
        .and_then(|hello| hello.build_id.as_deref())
        .unwrap_or("unknown/incompatible");
    let pid = fs::read_to_string(paths.pid_file())
        .ok()
        .map(|s| s.trim().to_string());
    format!(
        "socket: {}\nalive: {}\nserver: {}\nbuild: {}\npid: {}\nhome: {}",
        sock.display(),
        alive,
        server,
        build_id,
        pid.unwrap_or_else(|| "-".into()),
        paths.root().display()
    )
}

pub fn stop_daemon(paths: &SmPaths) -> anyhow::Result<()> {
    let sock = paths.socket_path();
    let pid_path = paths.pid_file();
    let peer = inspect_active_daemon_peer(paths)?;

    let Some(peer) = peer else {
        return stop_without_rpc_peer(&sock, &pid_path);
    };

    let pid_text = fs::read_to_string(&pid_path)
        .map_err(|_| anyhow!("active daemon socket has no PID file; refusing cleanup"))?;
    let pid = pid_text
        .trim()
        .parse::<i32>()
        .context("invalid daemon pid file")?;
    if pid != peer.pid {
        anyhow::bail!(
            "daemon PID file does not match RPC socket peer (file {pid}, peer {})",
            peer.pid
        );
    }

    // The peer identity was validated by the RPC handshake and is the only
    // identity allowed to receive the termination signal.  ProcessControl
    // performs a final identity check immediately before each signal.
    process_control().terminate(
        peer.pid,
        &peer.executable,
        std::time::Duration::from_secs(3),
    )?;
    local_rpc_transport().remove(&sock)?;
    private_fs().remove_private(&pid_path)?;
    Ok(())
}

fn stop_without_rpc_peer(sock: &Path, pid_path: &Path) -> anyhow::Result<()> {
    let pid_text = match fs::read_to_string(pid_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if sock.exists() {
                anyhow::bail!(
                    "daemon RPC socket has no reachable peer and no PID file; refusing cleanup"
                );
            }
            // There is no daemon endpoint or bookkeeping left to clean.
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let pid = pid_text
        .trim()
        .parse::<i32>()
        .context("invalid daemon pid file")?;
    let expected = process_control().current_executable_identity()?;

    match process_control().executable_identity(pid)? {
        Some(actual) if actual == expected => {
            if process_control().is_alive(pid, &expected)? {
                anyhow::bail!(
                    "daemon PID {pid} is a live sm process but its RPC socket peer is unavailable; refusing signal and cleanup"
                );
            }
        }
        Some(_) | None => {
            // A missing PID or a PID reused by another executable is stale
            // bookkeeping.  It is safe to remove only after this identity
            // check; no signal is sent in this branch.
        }
    }

    local_rpc_transport().remove(sock)?;
    private_fs().remove_private(pid_path)?;
    Ok(())
}

fn inspect_active_daemon_peer(paths: &SmPaths) -> anyhow::Result<Option<ServerIdentity>> {
    let sock = paths.socket_path();
    if !sock.exists() {
        return Ok(None);
    }

    let transport = local_rpc_transport();
    let identity = match transport.probe(&sock) {
        Ok(identity) => identity,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None)
        }
        Err(error) => {
            return Err(anyhow!(
                "unable to inspect RPC socket peer {}: {error}",
                sock.display()
            ));
        }
    };
    let expected = process_control().current_executable_identity()?;
    validate_server_identity(&identity, &expected)
        .map_err(|error| anyhow!("RPC socket peer identity rejected: {error}"))?;

    // A same-binary process can own a Unix socket without being an sm daemon.
    // Require the daemon RPC contract before allowing stop to signal it.
    let token = crate::auth_tokens::read_token(&paths.agent_token_file())
        .context("active RPC socket has no readable agent token")?;
    crate::rpc_client::probe_compatible_daemon(&sock, Principal::Agent, token.as_str())
        .context("active RPC socket is not a compatible sm daemon")?;
    Ok(Some(identity))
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::process::Command;
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use std::time::Duration;

    #[cfg(unix)]
    #[test]
    fn stop_refuses_a_pid_reused_by_an_unrelated_process() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        private_fs()
            .atomic_write_private(&paths.pid_file(), format!("{}\n", child.id()).as_bytes())
            .unwrap();

        let result = stop_daemon(&paths);
        let alive = child.try_wait().unwrap().is_none();
        if alive {
            child.kill().unwrap();
        }
        let _ = child.wait();

        assert!(result.is_ok());
        assert!(alive, "stop_daemon terminated an unrelated process");
    }

    #[cfg(unix)]
    #[test]
    fn stop_ignores_a_stale_pid_without_signalling() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        private_fs()
            .atomic_write_private(&paths.pid_file(), b"2147483647\n")
            .unwrap();

        stop_daemon(&paths).unwrap();
        assert!(!paths.pid_file().exists());
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_active_socket_when_pid_file_is_missing() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        let (mut child, stop_file) = start_same_binary_socket_worker(dir.path(), &paths);

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.socket_path().exists());
        assert!(child.try_wait().unwrap().is_none());

        finish_same_binary_socket_worker(&mut child, &stop_file);
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_active_socket_when_pid_file_does_not_match_peer() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        let (mut child, stop_file) = start_same_binary_socket_worker(dir.path(), &paths);
        private_fs()
            .atomic_write_private(
                &paths.pid_file(),
                format!("{}\n", child.id().saturating_add(1)).as_bytes(),
            )
            .unwrap();

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.socket_path().exists());
        assert!(child.try_wait().unwrap().is_none());

        finish_same_binary_socket_worker(&mut child, &stop_file);
    }

    #[cfg(unix)]
    #[test]
    fn stop_does_not_kill_same_binary_non_daemon_socket_peer() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        crate::auth_tokens::ensure_tokens(&paths).unwrap();
        let (mut child, stop_file) = start_same_binary_socket_worker(dir.path(), &paths);
        private_fs()
            .atomic_write_private(&paths.pid_file(), format!("{}\n", child.id()).as_bytes())
            .unwrap();

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.socket_path().exists());
        assert!(child.try_wait().unwrap().is_none());

        finish_same_binary_socket_worker(&mut child, &stop_file);
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_when_running_daemon_socket_is_renamed() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        let mut child = start_running_daemon_worker(dir.path(), &paths);
        let moved_socket = dir.path().join("smd.sock.moved");
        std::fs::rename(paths.socket_path(), &moved_socket).unwrap();

        let result = stop_daemon(&paths);
        let alive = child.try_wait().unwrap().is_none();
        let pid_kept = paths.pid_file().is_file();
        let moved_kept = moved_socket.exists();
        finish_running_daemon_worker(&mut child, &paths, &moved_socket);

        assert!(result.is_err());
        assert!(
            alive,
            "stop_daemon terminated the daemon without a socket peer"
        );
        assert!(
            pid_kept,
            "stop_daemon removed PID bookkeeping without a peer"
        );
        assert!(moved_kept);
    }

    #[cfg(unix)]
    #[test]
    fn stop_refuses_when_running_daemon_socket_is_deleted() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        let mut child = start_running_daemon_worker(dir.path(), &paths);
        std::fs::remove_file(paths.socket_path()).unwrap();

        let result = stop_daemon(&paths);
        let alive = child.try_wait().unwrap().is_none();
        let pid_kept = paths.pid_file().is_file();
        finish_running_daemon_worker(&mut child, &paths, &dir.path().join("missing.sock"));

        assert!(result.is_err());
        assert!(
            alive,
            "stop_daemon terminated the daemon without a socket peer"
        );
        assert!(
            pid_kept,
            "stop_daemon removed PID bookkeeping without a peer"
        );
    }

    #[cfg(windows)]
    #[test]
    fn stop_refuses_a_live_same_binary_pid_without_named_pipe_peer() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        private_fs()
            .atomic_write_private(
                &paths.pid_file(),
                format!("{}\n", std::process::id()).as_bytes(),
            )
            .unwrap();

        let result = stop_daemon(&paths);
        assert!(result.is_err());
        assert!(paths.pid_file().is_file());
        assert!(!paths.socket_path().exists());
    }

    #[cfg(windows)]
    #[test]
    fn stop_cleans_a_dead_windows_pid_without_signalling() {
        let _test_guard = crate::platform::process::PROCESS_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path().join("home"));
        private_fs()
            .ensure_private_dir(&paths.runtime_dir())
            .unwrap();
        private_fs()
            .atomic_write_private(&paths.pid_file(), b"2147483647\n")
            .unwrap();

        stop_daemon(&paths).unwrap();
        assert!(!paths.pid_file().exists());
        assert!(!paths.socket_path().exists());
    }

    #[cfg(unix)]
    fn start_same_binary_socket_worker(
        parent: &std::path::Path,
        paths: &SmPaths,
    ) -> (std::process::Child, std::path::PathBuf) {
        let ready = parent.join(format!("ready-{}", std::process::id()));
        let stop = parent.join(format!("stop-{}", std::process::id()));
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "daemon::tests::same_binary_socket_worker",
                "--nocapture",
            ])
            .env("SM_TEST_SOCKET", paths.socket_path())
            .env("SM_TEST_SOCKET_READY", &ready)
            .env("SM_TEST_SOCKET_STOP", &stop)
            .spawn()
            .unwrap();

        for _ in 0..300 {
            if ready.exists() {
                return (child, stop);
            }
            if child.try_wait().unwrap().is_some() {
                panic!("same-binary socket worker exited before becoming ready");
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("same-binary socket worker did not become ready");
    }

    #[cfg(unix)]
    fn finish_same_binary_socket_worker(child: &mut std::process::Child, stop: &std::path::Path) {
        let _ = std::fs::write(stop, b"stop");
        for _ in 0..100 {
            if child.try_wait().unwrap().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(unix)]
    fn start_running_daemon_worker(
        parent: &std::path::Path,
        paths: &SmPaths,
    ) -> std::process::Child {
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "daemon::tests::running_daemon_worker",
                "--nocapture",
            ])
            .env("SM_TEST_DAEMON_HOME", paths.root())
            .spawn()
            .unwrap();

        for _ in 0..300 {
            if paths.socket_path().exists() && paths.pid_file().is_file() {
                return child;
            }
            if child.try_wait().unwrap().is_some() {
                panic!("running daemon worker exited before becoming ready");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "running daemon worker did not become ready under {}",
            parent.display()
        );
    }

    #[cfg(unix)]
    fn finish_running_daemon_worker(
        child: &mut std::process::Child,
        paths: &SmPaths,
        moved_socket: &std::path::Path,
    ) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(paths.socket_path());
        let _ = std::fs::remove_file(moved_socket);
        let _ = std::fs::remove_file(paths.pid_file());
    }

    #[cfg(unix)]
    #[test]
    fn same_binary_socket_worker() {
        let (Ok(socket), Ok(ready), Ok(stop)) = (
            std::env::var("SM_TEST_SOCKET"),
            std::env::var("SM_TEST_SOCKET_READY"),
            std::env::var("SM_TEST_SOCKET_STOP"),
        ) else {
            return;
        };

        let socket = std::path::PathBuf::from(socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        private_fs().set_private_endpoint(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::fs::write(ready, b"ready").unwrap();

        loop {
            if std::path::Path::new(&stop).exists() {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut first_byte = [0u8; 1];
                    let read = stream.read(&mut first_byte).unwrap_or(0);
                    if read > 0 {
                        let _ = stream.write_all(
                            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"not a daemon"}}
"#,
                        );
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(socket);
    }

    #[cfg(unix)]
    #[test]
    fn running_daemon_worker() {
        let Ok(home) = std::env::var("SM_TEST_DAEMON_HOME") else {
            return;
        };
        let paths = SmPaths::from_root(home);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            run_foreground(paths)
                .await
                .expect("running daemon worker failed");
        });
    }
}
