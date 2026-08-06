//! SSH remote-command executor via system OpenSSH client.
//!
//! Password: never in argv — `SSH_ASKPASS` + `SSH_ASKPASS_REQUIRE=force`.
//! Multi-password: askpass looks up by host/user from a 0600 map file (cleaned after).
//! Private key: temp 0600 file(s) + `ssh -i` / config IdentityFile, deleted after use.
//! Jumps: OpenSSH ProxyJump (`-J`) + multi IdentityFile; mixed auth supported.
//! Host keys: user `~/.ssh/known_hosts`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

use crate::run::{DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
use crate::RunOutput;

/// Auth material resolved by daemon (plaintext kept only in this process).
#[derive(Debug, Clone)]
pub enum SshAuthMaterial {
    Password(String),
    PrivateKey {
        /// PEM / OpenSSH private key body.
        pem: String,
    },
}

/// One hop (target or jump) for argv assembly.
#[derive(Debug, Clone)]
pub struct SshHop {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: SshAuthMaterial,
}

#[derive(Debug, Clone)]
pub struct SshSpec {
    /// Final target.
    pub target: SshHop,
    /// Jump chain (ordered: jump0 → jump1 → … → target).
    pub jumps: Vec<SshHop>,
    /// Remote command argv (required; non-interactive).
    pub command: Vec<String>,
    /// Optional bytes provided to the remote command on standard input.
    ///
    /// This is used for explicit script execution. It is never put in argv.
    pub stdin: Option<Vec<u8>>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    /// Path to `ssh` binary (default "ssh").
    pub ssh_bin: String,
    /// User known_hosts path.
    pub known_hosts: PathBuf,
    /// Directory for temporary key / askpass files (0600).
    pub tmp_dir: PathBuf,
    /// Path to askpass helper executable (e.g. sm binary with `__askpass`).
    pub askpass_helper: PathBuf,
    /// StrictHostKeyChecking value (e.g. accept-new, yes, no).
    pub strict_host_key_checking: String,
}

/// Render an argv vector as a single POSIX-shell command for OpenSSH's remote side.
///
/// OpenSSH concatenates every argument following the destination and passes the result
/// to the remote login shell. Passing raw argv therefore loses argument boundaries and
/// makes shell metacharacters active. A single-quoted command preserves each argument
/// without interpreting it as shell syntax.
pub fn render_remote_command(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if arg.is_empty() {
                "''".to_string()
            } else {
                format!("'{}'", arg.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Direction of an SCP transfer. File bytes never leave this executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScpDirection {
    Put,
    Get,
}

/// Path-level SCP request using the same SSH authentication model as `SshSpec`.
#[derive(Debug, Clone)]
pub struct ScpSpec {
    pub target: SshHop,
    pub jumps: Vec<SshHop>,
    pub direction: ScpDirection,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub recursive: bool,
    pub timeout_ms: u64,
    pub scp_bin: String,
    pub known_hosts: PathBuf,
    pub tmp_dir: PathBuf,
    pub strict_host_key_checking: String,
}

/// SCP completion metadata. It intentionally contains no file content.
#[derive(Debug, Clone)]
pub struct ScpOutput {
    pub exit_code: Option<i32>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Built ssh invocation for inspection/tests (no password values).
#[derive(Debug, Clone)]
pub struct SshArgvPlan {
    pub program: String,
    pub args: Vec<String>,
    /// Env keys we will set (values may be secret — not included here except names).
    pub env_keys: Vec<String>,
    /// Whether any temp identity file will be created.
    pub uses_identity_file: bool,
    /// Whether askpass will be used.
    pub uses_askpass: bool,
    /// Number of private-key hops (identity files).
    pub identity_count: usize,
    /// Number of password hops.
    pub password_count: usize,
    /// ProxyJump destination list (`user@host:port,...`) when jumps non-empty.
    pub proxy_jump: Option<String>,
    /// Ordered hop labels `user@host:port` for jumps then target (no secrets).
    pub hop_labels: Vec<String>,
    /// Whether a temp ssh config will be written (multi-hop or multi-key).
    pub uses_ssh_config: bool,
}

/// Planned `scp` invocation for inspection/tests. It has no secret values.
#[derive(Debug, Clone)]
pub struct ScpArgvPlan {
    pub program: String,
    pub args: Vec<String>,
    pub uses_askpass: bool,
    pub uses_identity_file: bool,
}

/// Format `user@host:port` for a hop (no secret).
pub fn hop_label(hop: &SshHop) -> String {
    format!("{}@{}:{}", hop.user, hop.host, hop.port)
}

/// Build OpenSSH ProxyJump string: `user@host:port,user2@host2:port2`.
pub fn proxy_jump_string(jumps: &[SshHop]) -> String {
    jumps
        .iter()
        .map(|j| format!("{}@{}:{}", j.user, j.host, j.port))
        .collect::<Vec<_>>()
        .join(",")
}

/// Plan argv/options without spawning. Supports empty and non-empty jumps.
pub fn plan_ssh_argv(spec: &SshSpec) -> anyhow::Result<SshArgvPlan> {
    if spec.command.is_empty() {
        anyhow::bail!("remote command must not be empty");
    }
    if spec.target.host.is_empty() || spec.target.user.is_empty() {
        anyhow::bail!("host and user are required");
    }
    for (i, j) in spec.jumps.iter().enumerate() {
        if j.host.is_empty() || j.user.is_empty() {
            anyhow::bail!("jumps[{i}] host and user are required");
        }
        if j.port == 0 {
            anyhow::bail!("jumps[{i}].port must be non-zero");
        }
    }
    if spec.target.port == 0 {
        anyhow::bail!("target port must be non-zero");
    }

    let mut hop_labels: Vec<String> = spec.jumps.iter().map(hop_label).collect();
    hop_labels.push(hop_label(&spec.target));

    let mut identity_count = 0usize;
    let mut password_count = 0usize;
    for hop in spec.jumps.iter().chain(std::iter::once(&spec.target)) {
        match &hop.auth {
            SshAuthMaterial::PrivateKey { .. } => identity_count += 1,
            SshAuthMaterial::Password(_) => password_count += 1,
        }
    }

    let uses_identity = identity_count > 0;
    let uses_askpass = password_count > 0;
    let has_jumps = !spec.jumps.is_empty();
    // Config file gives per-host IdentityFile / PreferredAuthentications for mixed multi-hop.
    let uses_ssh_config = has_jumps;

    let mut args = Vec::new();
    let kh = spec.known_hosts.display().to_string();
    args.push("-o".into());
    args.push(format!("UserKnownHostsFile={kh}"));
    args.push("-o".into());
    args.push(format!("GlobalKnownHostsFile={kh}"));
    args.push("-o".into());
    args.push(format!(
        "StrictHostKeyChecking={}",
        spec.strict_host_key_checking
    ));
    args.push("-o".into());
    args.push("ConnectTimeout=30".into());
    args.push("-o".into());
    args.push("NumberOfPasswordPrompts=1".into());

    let proxy_jump = if has_jumps {
        Some(proxy_jump_string(&spec.jumps))
    } else {
        None
    };

    if uses_ssh_config {
        // Placeholder replaced at exec with real config path.
        args.push("-F".into());
        args.push("__SSH_CONFIG__".into());
        // Destination is the Host alias in the generated config.
        args.push("sm-target".into());
    } else {
        // Direct connection (P3 path).
        args.push("-p".into());
        args.push(spec.target.port.to_string());
        args.push("-l".into());
        args.push(spec.target.user.clone());

        match &spec.target.auth {
            SshAuthMaterial::PrivateKey { .. } => {
                args.push("-i".into());
                args.push("__IDENTITY_0__".into());
                args.push("-o".into());
                args.push("IdentitiesOnly=yes".into());
                args.push("-o".into());
                args.push("BatchMode=yes".into());
                args.push("-o".into());
                args.push("PreferredAuthentications=publickey".into());
            }
            SshAuthMaterial::Password(_) => {
                args.push("-o".into());
                args.push("PreferredAuthentications=password,keyboard-interactive".into());
                args.push("-o".into());
                args.push("PubkeyAuthentication=no".into());
            }
        }
        args.push(spec.target.host.clone());
    }

    // ssh does not preserve argv after the destination. Keep this as one argument so
    // the remote shell receives a safely quoted command rather than reconstructed text.
    args.push(render_remote_command(&spec.command));

    let mut env_keys = vec![];
    if uses_askpass {
        env_keys.extend(
            [
                "SSH_ASKPASS",
                "SSH_ASKPASS_REQUIRE",
                "SM_ASKPASS_MAP",
                "DISPLAY",
            ]
            .map(String::from),
        );
        // Backward-compatible single-password env name (map preferred).
        env_keys.push("SM_ASKPASS_FILE".into());
    }

    Ok(SshArgvPlan {
        program: spec.ssh_bin.clone(),
        args,
        env_keys,
        uses_identity_file: uses_identity,
        uses_askpass,
        identity_count,
        password_count,
        proxy_jump,
        hop_labels,
        uses_ssh_config,
    })
}

fn validate_scp_spec(spec: &ScpSpec) -> anyhow::Result<()> {
    if spec.target.host.is_empty() || spec.target.user.is_empty() {
        anyhow::bail!("host and user are required");
    }
    if spec.target.port == 0 {
        anyhow::bail!("target port must be non-zero");
    }
    if spec.remote_path.trim().is_empty() {
        anyhow::bail!("remote_path must not be empty");
    }
    if spec.remote_path.contains('\0') {
        anyhow::bail!("remote_path contains NUL");
    }
    for (i, jump) in spec.jumps.iter().enumerate() {
        if jump.host.is_empty() || jump.user.is_empty() || jump.port == 0 {
            anyhow::bail!("jumps[{i}] host, user, and port are required");
        }
    }
    Ok(())
}

/// Plan an SCP call using a generated ssh config. The config placeholder is replaced only
/// after temporary credentials have been materialized, so neither paths nor secrets leak here.
pub fn plan_scp_argv(spec: &ScpSpec) -> anyhow::Result<ScpArgvPlan> {
    validate_scp_spec(spec)?;
    let uses_askpass = spec
        .jumps
        .iter()
        .chain(std::iter::once(&spec.target))
        .any(|hop| matches!(hop.auth, SshAuthMaterial::Password(_)));
    let uses_identity_file = spec
        .jumps
        .iter()
        .chain(std::iter::once(&spec.target))
        .any(|hop| matches!(hop.auth, SshAuthMaterial::PrivateKey { .. }));

    let remote = format!("sm-target:{}", spec.remote_path);
    let local = spec.local_path.display().to_string();
    let (source, destination) = match spec.direction {
        ScpDirection::Put => (local, remote),
        ScpDirection::Get => (remote, local),
    };
    let mut args = vec!["-F".into(), "__SSH_CONFIG__".into()];
    if spec.recursive {
        args.push("-r".into());
    }
    args.push("--".into());
    args.push(source);
    args.push(destination);
    Ok(ScpArgvPlan {
        program: spec.scp_bin.clone(),
        args,
        uses_askpass,
        uses_identity_file,
    })
}

/// Assert planned args never contain the given secret substrings.
pub fn assert_argv_has_no_secrets(plan: &SshArgvPlan, secrets: &[&str]) -> bool {
    let joined = plan.args.join(" ");
    !secrets.iter().any(|s| !s.is_empty() && joined.contains(s))
}

/// Build password lookup map keys used by askpass (host, user@host, user@host:port).
pub fn password_map_keys(hop: &SshHop) -> Vec<String> {
    vec![
        hop.host.clone(),
        format!("{}@{}", hop.user, hop.host),
        format!("{}@{}:{}", hop.user, hop.host, hop.port),
        hop.user.clone(),
    ]
}

/// Resolve which password an askpass prompt is asking for.
/// OpenSSH prompts look like: `user@host's password:` or `(user@host) Password:`.
pub fn lookup_password_for_prompt(prompt: &str, map: &HashMap<String, String>) -> Option<String> {
    // Direct key hit (tests / custom).
    if let Some(v) = map.get(prompt) {
        return Some(v.clone());
    }
    // Try longest keys first so user@host:port wins over host.
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
    for k in keys {
        if prompt.contains(k.as_str()) {
            return map.get(k).cloned();
        }
    }
    // Fallback: single entry map.
    if map.len() == 1 {
        return map.values().next().cloned();
    }
    None
}

struct TempPaths {
    paths: Vec<PathBuf>,
}

impl TempPaths {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }
    fn push(&mut self, p: PathBuf) {
        self.paths.push(p);
    }
}

impl Drop for TempPaths {
    fn drop(&mut self) {
        for p in self.paths.drain(..) {
            secure_remove(&p);
        }
    }
}

fn secure_remove(path: &Path) {
    if path.is_file() {
        // best-effort overwrite
        if let Ok(meta) = std::fs::metadata(path) {
            let len = meta.len() as usize;
            let _ = std::fs::write(path, vec![0u8; len.min(4096)]);
        }
        let _ = std::fs::remove_file(path);
    }
}

fn write_private_file(dir: &Path, prefix: &str, data: &[u8]) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir)?.permissions();
        perms.set_mode(0o700);
        let _ = std::fs::set_permissions(dir, perms);
    }
    let name = format!("{prefix}-{}-{}", std::process::id(), uuid_simple());
    let path = dir.join(name);
    {
        use std::io::Write;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&path, data)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&path, perms)?;
    }
    Ok(path)
}

fn uuid_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{t:x}")
}

/// Default known_hosts path: `~/.ssh/known_hosts`.
pub fn default_known_hosts() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h).join(".ssh/known_hosts");
        }
    }
    PathBuf::from(".ssh/known_hosts")
}

/// Classify OpenSSH failure stage from stderr (no secrets).
pub fn classify_ssh_failure(stderr: &str, hops: &[String]) -> String {
    let lower = stderr.to_lowercase();
    // Match hop hosts from last to first (target often mentioned on final failure).
    for (idx, label) in hops.iter().enumerate().rev() {
        // label = user@host:port
        let host = label
            .rsplit('@')
            .next()
            .unwrap_or(label)
            .split(':')
            .next()
            .unwrap_or(label);
        if stderr.contains(host) || lower.contains(&host.to_lowercase()) {
            let stage = if idx + 1 == hops.len() {
                "target".to_string()
            } else {
                format!("jump[{idx}]")
            };
            return format!("ssh failed at {stage} ({label})");
        }
    }
    if lower.contains("permission denied") {
        return "ssh authentication failed".into();
    }
    if lower.contains("connection timed out") || lower.contains("timed out") {
        return "ssh connection timed out".into();
    }
    if lower.contains("could not resolve") || lower.contains("name or service not known") {
        return "ssh host resolution failed".into();
    }
    "ssh failed".into()
}

fn auth_config_lines(hop: &SshHop, identity_placeholder: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    match &hop.auth {
        SshAuthMaterial::PrivateKey { .. } => {
            if let Some(ph) = identity_placeholder {
                lines.push(format!("  IdentityFile {ph}"));
            }
            lines.push("  IdentitiesOnly yes".into());
            lines.push("  PreferredAuthentications publickey".into());
            // BatchMode only when this hop is key-only; for multi-hop mixed, avoid global BatchMode.
            lines.push("  PubkeyAuthentication yes".into());
            lines.push("  PasswordAuthentication no".into());
        }
        SshAuthMaterial::Password(_) => {
            lines.push("  PreferredAuthentications password,keyboard-interactive".into());
            lines.push("  PubkeyAuthentication no".into());
            lines.push("  PasswordAuthentication yes".into());
            lines.push("  NumberOfPasswordPrompts 1".into());
        }
    }
    lines
}

/// Build temporary ssh_config for multi-hop (aliases sm-h0.. and sm-target).
pub fn build_ssh_config(
    jumps: &[SshHop],
    target: &SshHop,
    identity_paths: &HashMap<usize, PathBuf>,
    known_hosts: &Path,
    strict: &str,
) -> String {
    let mut out = String::new();
    out.push_str("# generated by sm — temporary, do not edit\n");
    out.push_str("Host *\n");
    out.push_str(&format!(
        "  UserKnownHostsFile {}\n",
        known_hosts.display()
    ));
    out.push_str(&format!(
        "  GlobalKnownHostsFile {}\n",
        known_hosts.display()
    ));
    out.push_str(&format!("  StrictHostKeyChecking {strict}\n"));
    out.push_str("  ConnectTimeout 30\n");
    out.push_str("  ClearAllForwardings yes\n");
    out.push('\n');

    // Assign identity index in order of key hops across jumps then target.
    let mut key_idx = 0usize;
    let mut hop_aliases: Vec<String> = Vec::new();

    for (i, j) in jumps.iter().enumerate() {
        let alias = format!("sm-h{i}");
        out.push_str(&format!("Host {alias}\n"));
        out.push_str(&format!("  HostName {}\n", j.host));
        out.push_str(&format!("  Port {}\n", j.port));
        out.push_str(&format!("  User {}\n", j.user));
        if i > 0 {
            out.push_str(&format!("  ProxyJump sm-h{}\n", i - 1));
        }
        let id_ph = match &j.auth {
            SshAuthMaterial::PrivateKey { .. } => {
                let p = identity_paths
                    .get(&key_idx)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("__IDENTITY_{key_idx}__"));
                key_idx += 1;
                Some(p)
            }
            SshAuthMaterial::Password(_) => None,
        };
        for line in auth_config_lines(j, id_ph.as_deref()) {
            out.push_str(&line);
            out.push('\n');
        }
        out.push('\n');
        hop_aliases.push(alias);
    }

    out.push_str("Host sm-target\n");
    out.push_str(&format!("  HostName {}\n", target.host));
    out.push_str(&format!("  Port {}\n", target.port));
    out.push_str(&format!("  User {}\n", target.user));
    if let Some(last) = hop_aliases.last() {
        out.push_str(&format!("  ProxyJump {last}\n"));
    }
    let id_ph = match &target.auth {
        SshAuthMaterial::PrivateKey { .. } => {
            let p = identity_paths
                .get(&key_idx)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| format!("__IDENTITY_{key_idx}__"));
            Some(p)
        }
        SshAuthMaterial::Password(_) => None,
    };
    for line in auth_config_lines(target, id_ph.as_deref()) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push('\n');
    out
}

/// Collect private key PEMs in hop order (jumps then target).
fn collect_key_pems(spec: &SshSpec) -> Vec<String> {
    let mut out = Vec::new();
    for hop in spec.jumps.iter().chain(std::iter::once(&spec.target)) {
        if let SshAuthMaterial::PrivateKey { pem } = &hop.auth {
            out.push(pem.clone());
        }
    }
    out
}

/// Collect password map for all password hops.
fn collect_password_map(spec: &SshSpec) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for hop in spec.jumps.iter().chain(std::iter::once(&spec.target)) {
        if let SshAuthMaterial::Password(pw) = &hop.auth {
            for k in password_map_keys(hop) {
                map.insert(k, pw.clone());
            }
        }
    }
    map
}

/// Shell askpass helper: reads SM_ASKPASS_MAP (JSON object) or SM_ASKPASS_FILE; matches prompt.
fn askpass_script() -> &'static str {
    r#"#!/bin/sh
# sm multi-host askpass — secrets only via SM_ASKPASS_MAP / SM_ASKPASS_FILE (0600).
PROMPT="${1-}"
if [ -n "$SM_ASKPASS_MAP" ] && [ -f "$SM_ASKPASS_MAP" ]; then
  # Prefer python3 for JSON + prompt match; fall back to single-file.
  if command -v python3 >/dev/null 2>&1; then
    exec python3 - "$PROMPT" <<'PY'
import json, os, sys
prompt = sys.argv[1] if len(sys.argv) > 1 else ""
path = os.environ.get("SM_ASKPASS_MAP", "")
try:
    with open(path, "r", encoding="utf-8") as f:
        m = json.load(f)
except Exception:
    sys.exit(1)
if not isinstance(m, dict) or not m:
    sys.exit(1)
# exact
if prompt in m:
    sys.stdout.write(str(m[prompt]))
    sys.exit(0)
# substring, longest key first
keys = sorted(m.keys(), key=len, reverse=True)
for k in keys:
    if k and k in prompt:
        sys.stdout.write(str(m[k]))
        sys.exit(0)
if len(m) == 1:
    sys.stdout.write(str(next(iter(m.values()))))
    sys.exit(0)
sys.exit(1)
PY
  fi
fi
if [ -n "$SM_ASKPASS_FILE" ] && [ -f "$SM_ASKPASS_FILE" ]; then
  cat "$SM_ASKPASS_FILE"
  exit 0
fi
exit 1
"#
}

/// Execute SSH remote command with credential injection; returns captured output.
pub async fn run_ssh(spec: SshSpec) -> anyhow::Result<RunOutput> {
    let plan = plan_ssh_argv(&spec)?;
    let mut temps = TempPaths::new();
    let hop_labels = plan.hop_labels.clone();

    // Materialize identity files (ordered: jumps then target key hops).
    let pems = collect_key_pems(&spec);
    let mut identity_paths: HashMap<usize, PathBuf> = HashMap::new();
    for (i, pem) in pems.iter().enumerate() {
        let key_path = write_private_file(&spec.tmp_dir, &format!("id{i}"), pem.as_bytes())?;
        temps.push(key_path.clone());
        identity_paths.insert(i, key_path);
    }

    let mut args = plan.args;

    if plan.uses_ssh_config {
        let conf = build_ssh_config(
            &spec.jumps,
            &spec.target,
            &identity_paths,
            &spec.known_hosts,
            &spec.strict_host_key_checking,
        );
        let conf_path = write_private_file(&spec.tmp_dir, "sshconf", conf.as_bytes())?;
        temps.push(conf_path.clone());
        for a in args.iter_mut() {
            if a == "__SSH_CONFIG__" {
                *a = conf_path.display().to_string();
            }
        }
    } else if plan.uses_identity_file {
        // Direct: single identity placeholder __IDENTITY_0__
        let key_path = identity_paths
            .get(&0)
            .ok_or_else(|| anyhow::anyhow!("internal: identity planned without key"))?;
        for a in args.iter_mut() {
            if a == "__IDENTITY_0__" {
                *a = key_path.display().to_string();
            }
        }
    }

    let mut cmd = Command::new(&plan.program);
    cmd.args(&args)
        .stdin(if spec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Clear potentially confusing inherited SSH auth env
    cmd.env_remove("SSH_AUTH_SOCK");

    if plan.uses_askpass {
        let map = collect_password_map(&spec);
        let map_json = serde_json::to_vec(&map)
            .map_err(|e| anyhow::anyhow!("encode askpass map: {e}"))?;
        let map_file = write_private_file(&spec.tmp_dir, "pwmap", &map_json)?;
        temps.push(map_file.clone());

        // Single-password compat: also write first password file if only one unique password value.
        let unique_pw: Vec<String> = {
            let mut v: Vec<String> = map.values().cloned().collect();
            v.sort();
            v.dedup();
            v
        };
        if unique_pw.len() == 1 {
            let pass_file = write_private_file(&spec.tmp_dir, "pw", unique_pw[0].as_bytes())?;
            temps.push(pass_file.clone());
            cmd.env("SM_ASKPASS_FILE", &pass_file);
        }

        let helper = write_private_file(&spec.tmp_dir, "askpass", askpass_script().as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&helper)?.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(&helper, perms)?;
        }
        temps.push(helper.clone());

        cmd.env("SSH_ASKPASS", &helper);
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env("SM_ASKPASS_MAP", &map_file);
        if std::env::var_os("DISPLAY").is_none() {
            cmd.env("DISPLAY", ":0");
        }
        let _ = &spec.askpass_helper;
    }

    let mut child = cmd.spawn()?;
    let stdin_task = if let Some(input) = spec.stdin.clone() {
        let mut stdin = child.stdin.take().expect("stdin piped when script input exists");
        Some(tokio::spawn(async move {
            stdin.write_all(&input).await?;
            stdin.shutdown().await
        }))
    } else {
        None
    };
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let max = if spec.max_output_bytes == 0 {
        DEFAULT_MAX_OUTPUT_BYTES
    } else {
        spec.max_output_bytes
    };
    let timeout_ms = if spec.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        spec.timeout_ms
    };

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stdout.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remain = max.saturating_sub(buf.len());
            if remain == 0 {
                continue;
            }
            buf.extend_from_slice(&chunk[..n.min(remain)]);
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stderr.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remain = max.saturating_sub(buf.len());
            if remain == 0 {
                continue;
            }
            buf.extend_from_slice(&chunk[..n.min(remain)]);
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    });

    let wait_fut = child.wait();
    let timed = timeout(Duration::from_millis(timeout_ms.max(1)), wait_fut).await;

    let result = match timed {
        Ok(Ok(status)) => {
            let stdout = out_task.await??;
            let stderr = err_task.await??;
            if let Some(task) = stdin_task {
                task.await??;
            }
            // Annotate non-zero with stage hint in stderr only for caller mapping if empty? Keep raw.
            let _ = (&hop_labels, status);
            Ok(RunOutput {
                exit_code: status.code(),
                stdout,
                stderr,
                timed_out: false,
            })
        }
        Ok(Err(e)) => {
            if let Some(task) = stdin_task {
                let _ = task.await;
            }
            let _ = out_task.await;
            let _ = err_task.await;
            Err(e.into())
        }
        Err(_elapsed) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(task) = stdin_task {
                let _ = task.await;
            }
            let stdout = out_task.await.ok().and_then(|r| r.ok()).unwrap_or_default();
            let stderr = err_task.await.ok().and_then(|r| r.ok()).unwrap_or_default();
            Ok(RunOutput {
                exit_code: None,
                stdout,
                stderr,
                timed_out: true,
            })
        }
    };

    // Explicit cleanup before drop (temps Drop also runs).
    drop(temps);
    result
}

/// Execute SCP while reusing the SSH executor's temporary identity files, generated ssh config,
/// and askpass map. The process receives only paths to those temporary materials.
pub async fn run_scp(spec: ScpSpec) -> anyhow::Result<ScpOutput> {
    let plan = plan_scp_argv(&spec)?;
    let mut temps = TempPaths::new();

    let ssh_spec = SshSpec {
        target: spec.target.clone(),
        jumps: spec.jumps.clone(),
        command: vec!["true".into()],
        stdin: None,
        timeout_ms: spec.timeout_ms,
        max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        ssh_bin: "ssh".into(),
        known_hosts: spec.known_hosts.clone(),
        tmp_dir: spec.tmp_dir.clone(),
        askpass_helper: PathBuf::new(),
        strict_host_key_checking: spec.strict_host_key_checking.clone(),
    };

    let pems = collect_key_pems(&ssh_spec);
    let mut identity_paths: HashMap<usize, PathBuf> = HashMap::new();
    for (i, pem) in pems.iter().enumerate() {
        let key_path = write_private_file(&spec.tmp_dir, &format!("id{i}"), pem.as_bytes())?;
        temps.push(key_path.clone());
        identity_paths.insert(i, key_path);
    }

    let config = build_ssh_config(
        &spec.jumps,
        &spec.target,
        &identity_paths,
        &spec.known_hosts,
        &spec.strict_host_key_checking,
    );
    let config_path = write_private_file(&spec.tmp_dir, "sshconf", config.as_bytes())?;
    temps.push(config_path.clone());
    let mut args = plan.args;
    for arg in &mut args {
        if arg == "__SSH_CONFIG__" {
            *arg = config_path.display().to_string();
        }
    }

    let mut cmd = Command::new(&plan.program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_remove("SSH_AUTH_SOCK");

    if plan.uses_askpass {
        let map = collect_password_map(&ssh_spec);
        let map_json = serde_json::to_vec(&map)
            .map_err(|e| anyhow::anyhow!("encode askpass map: {e}"))?;
        let map_file = write_private_file(&spec.tmp_dir, "pwmap", &map_json)?;
        temps.push(map_file.clone());

        let helper = write_private_file(&spec.tmp_dir, "askpass", askpass_script().as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&helper)?.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(&helper, perms)?;
        }
        temps.push(helper.clone());
        cmd.env("SSH_ASKPASS", &helper)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("SM_ASKPASS_MAP", &map_file);
        if std::env::var_os("DISPLAY").is_none() {
            cmd.env("DISPLAY", ":0");
        }
    }

    let mut child = cmd.spawn()?;
    let mut stderr_pipe = child.stderr.take().expect("stderr");
    let stderr_task = tokio::spawn(async move {
        let mut stderr = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stderr_pipe.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remaining = DEFAULT_MAX_OUTPUT_BYTES.saturating_sub(stderr.len());
            if remaining > 0 {
                stderr.extend_from_slice(&chunk[..n.min(remaining)]);
            }
        }
        Ok::<Vec<u8>, std::io::Error>(stderr)
    });
    let timeout_ms = if spec.timeout_ms == 0 {
        DEFAULT_TIMEOUT_MS
    } else {
        spec.timeout_ms
    };
    let timed = timeout(Duration::from_millis(timeout_ms.max(1)), child.wait()).await;
    let output = match timed {
        Ok(Ok(status)) => ScpOutput {
            exit_code: status.code(),
            stderr: stderr_task.await??,
            timed_out: false,
        },
        Ok(Err(err)) => {
            let _ = stderr_task.await;
            return Err(err.into());
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            ScpOutput {
                exit_code: None,
                stderr: stderr_task.await.ok().and_then(Result::ok).unwrap_or_default(),
                timed_out: true,
            }
        }
    };
    drop(temps);
    Ok(output)
}

/// Write a private key temp file (for unit tests of lifecycle).
pub fn write_temp_key(dir: &Path, pem: &str) -> anyhow::Result<PathBuf> {
    write_private_file(dir, "id", pem.as_bytes())
}

/// Remove a temp path securely (for tests).
pub fn cleanup_temp(path: &Path) {
    secure_remove(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn base_spec(auth: SshAuthMaterial) -> SshSpec {
        SshSpec {
            target: SshHop {
                host: "10.0.0.5".into(),
                port: 22,
                user: "deploy".into(),
                auth,
            },
            jumps: vec![],
            command: vec!["uname".into(), "-a".into()],
            stdin: None,
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            ssh_bin: "ssh".into(),
            known_hosts: PathBuf::from("/tmp/known_hosts_test"),
            tmp_dir: PathBuf::from("/tmp"),
            askpass_helper: PathBuf::from("/bin/false"),
            strict_host_key_checking: "accept-new".into(),
        }
    }

    fn base_scp_spec(direction: ScpDirection) -> ScpSpec {
        ScpSpec {
            target: SshHop {
                host: "10.0.0.5".into(),
                port: 2222,
                user: "deploy".into(),
                auth: SshAuthMaterial::PrivateKey {
                    pem: "PRIVATE-KEY-MATERIAL".into(),
                },
            },
            jumps: vec![],
            direction,
            local_path: PathBuf::from("/tmp/release.tgz"),
            remote_path: "/opt/app/release.tgz".into(),
            recursive: false,
            timeout_ms: 5_000,
            scp_bin: "scp".into(),
            known_hosts: PathBuf::from("/tmp/known_hosts_test"),
            tmp_dir: PathBuf::from("/tmp"),
            strict_host_key_checking: "accept-new".into(),
        }
    }

    #[test]
    fn scp_plan_put_uses_alias_and_has_no_key_material() {
        let plan = plan_scp_argv(&base_scp_spec(ScpDirection::Put)).unwrap();
        assert_eq!(plan.program, "scp");
        assert!(plan.uses_identity_file);
        assert!(!plan.uses_askpass);
        assert!(plan.args.contains(&"/tmp/release.tgz".into()));
        assert!(plan.args.contains(&"sm-target:/opt/app/release.tgz".into()));
        assert!(plan.args.contains(&"__SSH_CONFIG__".into()));
        assert!(!plan.args.join(" ").contains("PRIVATE-KEY-MATERIAL"));
    }

    #[test]
    fn scp_plan_get_reverses_source_and_destination() {
        let mut spec = base_scp_spec(ScpDirection::Get);
        spec.recursive = true;
        let plan = plan_scp_argv(&spec).unwrap();
        assert_eq!(plan.args[2], "-r");
        assert_eq!(plan.args[4], "sm-target:/opt/app/release.tgz");
        assert_eq!(plan.args[5], "/tmp/release.tgz");
    }

    #[tokio::test]
    async fn scp_executor_uses_temp_auth_files_and_cleans_them() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("release.tgz");
        std::fs::write(&source, b"release").unwrap();
        let scp = dir.path().join("fake-scp");
        std::fs::write(&scp, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(&scp).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&scp, perms).unwrap();

        let mut spec = base_scp_spec(ScpDirection::Put);
        spec.local_path = source;
        spec.scp_bin = scp.display().to_string();
        spec.tmp_dir = dir.path().join("runtime");
        let output = run_scp(spec.clone()).await.unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert!(!output.timed_out);
        assert!(std::fs::read_dir(&spec.tmp_dir).unwrap().next().is_none());
    }

    #[test]
    fn password_not_in_argv() {
        let secret = "s3cret-pass-word!!";
        let spec = base_spec(SshAuthMaterial::Password(secret.into()));
        let plan = plan_ssh_argv(&spec).unwrap();
        assert!(plan.uses_askpass);
        assert!(!plan.uses_identity_file);
        assert!(assert_argv_has_no_secrets(&plan, &[secret]));
        assert!(!plan.args.iter().any(|a| a.contains(secret)));
        assert!(plan.args.iter().any(|a| a.contains("UserKnownHostsFile=")));
        assert!(plan.args.iter().any(|a| a == "10.0.0.5"));
        assert!(plan.args.iter().any(|a| a == "'uname' '-a'"));
        assert_eq!(plan.password_count, 1);
        assert!(plan.proxy_jump.is_none());
    }

    #[test]
    fn private_key_uses_identity_placeholder_not_pem() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEY\n-----END OPENSSH PRIVATE KEY-----";
        let spec = base_spec(SshAuthMaterial::PrivateKey { pem: pem.into() });
        let plan = plan_ssh_argv(&spec).unwrap();
        assert!(plan.uses_identity_file);
        assert!(assert_argv_has_no_secrets(&plan, &[pem, "FAKEKEY"]));
        assert!(plan.args.iter().any(|a| a == "-i"));
        assert_eq!(plan.identity_count, 1);
    }

    #[test]
    fn jumps_proxyjump_and_mixed_auth_plan() {
        let jump_pw = "jump-secret-pw";
        let target_pem =
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTARGETKEY\n-----END OPENSSH PRIVATE KEY-----";
        let mut spec = base_spec(SshAuthMaterial::PrivateKey {
            pem: target_pem.into(),
        });
        spec.jumps.push(SshHop {
            host: "jumper.example".into(),
            port: 2222,
            user: "jump".into(),
            auth: SshAuthMaterial::Password(jump_pw.into()),
        });
        let plan = plan_ssh_argv(&spec).unwrap();
        assert!(plan.uses_ssh_config);
        assert!(plan.uses_askpass);
        assert!(plan.uses_identity_file);
        assert_eq!(plan.password_count, 1);
        assert_eq!(plan.identity_count, 1);
        assert_eq!(
            plan.proxy_jump.as_deref(),
            Some("jump@jumper.example:2222")
        );
        assert_eq!(
            plan.hop_labels,
            vec![
                "jump@jumper.example:2222".to_string(),
                "deploy@10.0.0.5:22".to_string()
            ]
        );
        assert!(plan.args.iter().any(|a| a == "-F"));
        assert!(plan.args.iter().any(|a| a == "sm-target"));
        assert!(assert_argv_has_no_secrets(&plan, &[jump_pw, target_pem, "TARGETKEY"]));
        // No password in argv
        assert!(!plan.args.join(" ").contains(jump_pw));
    }

    #[test]
    fn two_jumps_proxy_string_and_multi_identity() {
        let mut spec = base_spec(SshAuthMaterial::PrivateKey {
            pem: "KEY-TARGET".into(),
        });
        spec.jumps = vec![
            SshHop {
                host: "j1".into(),
                port: 22,
                user: "u1".into(),
                auth: SshAuthMaterial::PrivateKey {
                    pem: "KEY-J1".into(),
                },
            },
            SshHop {
                host: "j2".into(),
                port: 2200,
                user: "u2".into(),
                auth: SshAuthMaterial::Password("pw-j2".into()),
            },
        ];
        let plan = plan_ssh_argv(&spec).unwrap();
        assert_eq!(plan.proxy_jump.as_deref(), Some("u1@j1:22,u2@j2:2200"));
        assert_eq!(plan.identity_count, 2);
        assert_eq!(plan.password_count, 1);
        assert!(assert_argv_has_no_secrets(
            &plan,
            &["KEY-TARGET", "KEY-J1", "pw-j2"]
        ));

        // Config content includes ProxyJump chain and no secrets when using placeholders.
        let conf = build_ssh_config(
            &spec.jumps,
            &spec.target,
            &HashMap::new(),
            Path::new("/tmp/known_hosts_test"),
            "accept-new",
        );
        assert!(conf.contains("Host sm-h0"));
        assert!(conf.contains("Host sm-h1"));
        assert!(conf.contains("Host sm-target"));
        assert!(conf.contains("ProxyJump sm-h0"));
        assert!(conf.contains("ProxyJump sm-h1"));
        assert!(conf.contains("HostName j1"));
        assert!(conf.contains("HostName j2"));
        assert!(conf.contains("Port 2200"));
        assert!(!conf.contains("KEY-TARGET"));
        assert!(!conf.contains("pw-j2"));
        assert!(conf.contains("UserKnownHostsFile /tmp/known_hosts_test"));
    }

    #[test]
    fn multi_password_askpass_map_lookup() {
        let mut map = HashMap::new();
        map.insert("jump@jumper.example".into(), "pw-jump".into());
        map.insert("root@target.example".into(), "pw-target".into());
        map.insert("jumper.example".into(), "pw-jump".into());

        assert_eq!(
            lookup_password_for_prompt("jump@jumper.example's password:", &map)
                .as_deref(),
            Some("pw-jump")
        );
        assert_eq!(
            lookup_password_for_prompt("Password for root@target.example: ", &map)
                .as_deref(),
            Some("pw-target")
        );
        // longest key preference: user@host over host alone would both match; ensure user@host works
        assert_eq!(
            lookup_password_for_prompt("root@target.example's password:", &map)
                .as_deref(),
            Some("pw-target")
        );
    }

    #[test]
    fn classify_failure_names_stage() {
        let hops = vec![
            "jump@jumper.example:22".into(),
            "deploy@10.0.0.5:22".into(),
        ];
        let msg = classify_ssh_failure(
            "ssh: connect to host jumper.example port 22: Connection refused",
            &hops,
        );
        assert!(msg.contains("jump[0]"), "{msg}");
        assert!(!msg.contains("password"));

        let msg2 = classify_ssh_failure(
            "deploy@10.0.0.5: Permission denied (publickey).",
            &hops,
        );
        assert!(msg2.contains("target") || msg2.contains("10.0.0.5"), "{msg2}");
    }

    #[test]
    fn temp_key_0600_and_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_temp_key(dir.path(), "KEYDATA").unwrap();
        assert!(path.is_file());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode was {mode:o}");
        cleanup_temp(&path);
        assert!(!path.exists());
    }

    #[test]
    fn empty_command_rejected() {
        let mut spec = base_spec(SshAuthMaterial::Password("x".into()));
        spec.command.clear();
        assert!(plan_ssh_argv(&spec).is_err());
    }

    #[test]
    fn remote_command_preserves_shell_metacharacters_as_arguments() {
        let argv = vec![
            "sed".into(),
            "-i".into(),
            "609a\\        location = /portal-admin { return 301 /portal-admin/; }".into(),
            "/etc/nginx/nginx.conf".into(),
        ];
        assert_eq!(
            render_remote_command(&argv),
            "'sed' '-i' '609a\\        location = /portal-admin { return 301 /portal-admin/; }' '/etc/nginx/nginx.conf'"
        );
    }

    #[test]
    fn remote_command_quotes_single_quotes_and_empty_arguments() {
        assert_eq!(
            render_remote_command(&["printf".into(), "it's".into(), String::new()]),
            "'printf' 'it'\"'\"'s' ''"
        );
    }

    #[tokio::test]
    async fn remote_stdin_is_streamed_without_becoming_an_argv_argument() {
        let dir = tempfile::tempdir().unwrap();
        let fake_ssh = dir.path().join("fake-ssh");
        std::fs::write(&fake_ssh, "#!/bin/sh\ncat\n").unwrap();
        let mut perms = std::fs::metadata(&fake_ssh).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&fake_ssh, perms).unwrap();

        let mut spec = base_spec(SshAuthMaterial::Password("unused".into()));
        spec.ssh_bin = fake_ssh.display().to_string();
        spec.tmp_dir = dir.path().join("runtime");
        spec.stdin = Some(b"line one\nline two\n".to_vec());
        let output = run_ssh(spec).await.unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(output.stdout, b"line one\nline two\n");
    }

    #[test]
    fn jumps_empty_host_rejected() {
        let mut spec = base_spec(SshAuthMaterial::Password("x".into()));
        spec.jumps.push(SshHop {
            host: "".into(),
            port: 22,
            user: "u".into(),
            auth: SshAuthMaterial::Password("y".into()),
        });
        assert!(plan_ssh_argv(&spec).is_err());
    }
}
