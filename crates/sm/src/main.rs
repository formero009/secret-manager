//! `sm` CLI — vault + daemon/RPC client + use.run.

mod auth_tokens;
mod daemon;
mod mcp;
mod migration_cli;
mod platform;
mod rpc_client;

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use sm_core::{
    audit_tail, convert_legacy_v1, export_package, import_package, Error, ExportOptions, JumpHop,
    Profile, ProfileAuth, SecretKind, SmPaths, Vault,
};
use sm_rpc::{
    NameParams, OkResult, Principal, ProfileCloneParams, ProfileGetResult, ProfileListResult,
    ProfileSetParams, ProfileSetResult, SecretDescribeResult, SecretEnvBinding, SecretGetResult,
    SecretListResult, SecretSetParams, SecretSetResult, SessionStatusResult, TransferDirection,
    UnlockParams, UseHttpParams, UseHttpResult, UseRunParams, UseRunResult, UseSshAuth,
    UseSshParams, UseSshResult, UseTransferParams, UseTransferResult,
};
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "sm",
    version,
    about = "Local secret manager (broker for humans and agents)",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize a new vault under $SM_HOME or ~/.sm
    Init {
        #[arg(long, env = "SM_PASSWORD")]
        password: Option<String>,
    },
    /// Unlock vault with password or recovery key
    Unlock {
        #[arg(long, env = "SM_PASSWORD")]
        password: Option<String>,
    },
    /// Lock vault (clear session)
    Lock,
    /// Show vault status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Store or update a secret (value from stdin or prompt; never argv)
    Set {
        name: String,
        #[arg(long, value_enum)]
        kind: KindArg,
    },
    /// Get secret plaintext (human only)
    Get { name: String },
    /// List secret metadata (no values)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a secret
    Rm { name: String },
    /// Run a command with secrets injected as environment variables
    Run {
        /// Secret bindings: NAME or NAME=ENV_VAR (ENV defaults from last path segment uppercased)
        #[arg(long = "with", value_name = "NAME[=ENV]")]
        with_secrets: Vec<String>,
        /// Timeout milliseconds (default 60000)
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Working directory
        #[arg(long)]
        cwd: Option<String>,
        /// Emit JSON result
        #[arg(long)]
        json: bool,
        /// Command and args after `--`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
    /// Manage SSH/HTTP profiles (no plaintext secrets)
    Profile {
        #[command(subcommand)]
        cmd: ProfileCmd,
    },
    /// Run a remote command over SSH (profile or ad-hoc)
    Ssh {
        /// Saved profile name (positional or --profile)
        #[arg(value_name = "PROFILE")]
        profile_pos: Option<String>,
        /// Saved profile name (flag form)
        #[arg(long = "profile", short = 'p')]
        profile_flag: Option<String>,
        /// Ad-hoc host
        #[arg(long)]
        host: Option<String>,
        /// Ad-hoc port (default 22)
        #[arg(long)]
        port: Option<u16>,
        /// Ad-hoc user
        #[arg(long)]
        user: Option<String>,
        /// Auth type for ad-hoc: password | private_key
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        /// Secret name for ad-hoc auth
        #[arg(long)]
        secret: Option<String>,
        /// Timeout milliseconds (default 120000)
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Emit JSON result
        #[arg(long)]
        json: bool,
        /// Remote command after `--`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// HTTP request with server-side secret template expansion
    Http {
        /// HTTP method (default GET)
        #[arg(long, default_value = "GET")]
        method: String,
        /// Request URL (may contain {{secret:name}} placeholders)
        #[arg(long)]
        url: String,
        /// Header `Name: Value` (repeatable); value may contain {{secret:name}}
        #[arg(long = "header", value_name = "Name: Value")]
        headers: Vec<String>,
        /// Request body string
        #[arg(long)]
        body: Option<String>,
        /// Timeout milliseconds (default from policy, usually 30000)
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Optional profile name (host allowlist)
        #[arg(long, short = 'p')]
        profile: Option<String>,
        /// Emit JSON result
        #[arg(long)]
        json: bool,
    },
    /// Transfer files over SSH using a saved profile or ad-hoc authentication
    Transfer {
        /// Direction: put (local to remote) or get (remote to local)
        #[arg(value_enum)]
        direction: TransferDirectionArg,
        /// Saved SSH profile name
        #[arg(long, short = 'p')]
        profile: Option<String>,
        /// Ad-hoc host when no profile is supplied
        #[arg(long)]
        host: Option<String>,
        /// Ad-hoc SSH port (default 22)
        #[arg(long)]
        port: Option<u16>,
        /// Ad-hoc SSH user
        #[arg(long)]
        user: Option<String>,
        /// Ad-hoc auth type: password | private_key
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        /// Secret name for ad-hoc authentication
        #[arg(long)]
        secret: Option<String>,
        /// Daemon-visible local source (put) or destination (get) path
        #[arg(long)]
        local: String,
        /// Remote source (get) or destination (put) path
        #[arg(long)]
        remote: String,
        /// Copy directories recursively
        #[arg(long)]
        recursive: bool,
        /// Timeout milliseconds (default 120000)
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Emit JSON result
        #[arg(long)]
        json: bool,
    },
    /// Daemon lifecycle
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCmd,
    },
    /// Export / import vault packages (no runtime/)
    Migrate {
        #[command(subcommand)]
        cmd: MigrateCmd,
    },
    /// Change vault password (keeps recovery-key slot)
    Passwd {
        /// Current password (or SM_PASSWORD / prompt)
        #[arg(long, env = "SM_PASSWORD")]
        password: Option<String>,
        /// New password (or prompt)
        #[arg(long)]
        new_password: Option<String>,
    },
    /// Show recent audit log lines (metadata only; no secret plaintext)
    Audit {
        /// Number of trailing lines (default 50)
        #[arg(long, short = 'n', default_value_t = 50)]
        limit: usize,
        /// Emit raw JSON lines only
        #[arg(long)]
        json: bool,
    },
    /// MCP stdio server (agent principal adapter; no secret_get)
    Mcp,
}

#[derive(Subcommand, Debug)]
enum MigrateCmd {
    /// Create a package-v2 migration key file
    Keygen {
        /// Destination key file (created once, never overwritten)
        path: std::path::PathBuf,
    },
    /// Pack vault + config into an authenticated .smpkg (excludes runtime/)
    Export {
        /// Destination package path (e.g. backup.smpkg)
        path: std::path::PathBuf,
        /// Read the migration key from a private file
        #[arg(long)]
        migration_key_file: Option<std::path::PathBuf>,
        /// Include audit metadata in the encrypted payload
        #[arg(long)]
        include_audit: bool,
    },
    /// Import a package-v2 into empty $SM_HOME (then unlock)
    Import {
        /// Source package path
        path: std::path::PathBuf,
        /// Read the migration key from a private file
        #[arg(long)]
        migration_key_file: Option<std::path::PathBuf>,
    },
    /// Convert a trusted legacy v1 tar.gz into a new package-v2
    ConvertV1 {
        /// Source legacy v1 tar.gz
        source: std::path::PathBuf,
        /// Destination package-v2 path
        destination: std::path::PathBuf,
        /// Read the new migration key from a private file
        #[arg(long)]
        migration_key_file: Option<std::path::PathBuf>,
        /// Include legacy audit metadata in the encrypted payload
        #[arg(long)]
        include_audit: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ProfileCmd {
    /// List profiles
    List {
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show one profile (meta + secret refs, no plaintext)
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Create or update a profile from flags or --file JSON
    Set {
        /// Profile name (required unless present in --file)
        name: Option<String>,
        /// Profile action: ssh (default) | config
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        user: Option<String>,
        /// password | private_key
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        /// Secret ref name
        #[arg(long)]
        secret: Option<String>,
        /// JSON file with full profile input (SSH or config)
        #[arg(long)]
        file: Option<String>,
        /// Inline JSON for config profile `data` (requires --action config)
        #[arg(long)]
        data: Option<String>,
        /// Jump host: "host=H,port=P,user=U,auth-type=T,secret=S" (repeatable)
        #[arg(long = "jump")]
        jumps: Vec<String>,
        /// Comma-separated labels for config profiles
        #[arg(long)]
        labels: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Copy an SSH profile, retaining its jump topology and secret references
    Clone {
        /// Existing SSH profile name
        source: String,
        /// New SSH profile name
        name: String,
        /// Override the target host (typically required for a sibling host)
        #[arg(long)]
        host: Option<String>,
        /// Override the target port
        #[arg(long)]
        port: Option<u16>,
        /// Override the target user
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a profile
    Rm { name: String },
}

#[derive(Subcommand, Debug)]
enum DaemonCmd {
    /// Run daemon in foreground
    Run,
    /// Start daemon in background
    Start,
    /// Stop daemon
    Stop,
    /// Show daemon status
    Status,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum KindArg {
    Password,
    #[value(name = "private_key")]
    PrivateKey,
    Token,
    Blob,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TransferDirectionArg {
    Put,
    Get,
}

impl From<TransferDirectionArg> for TransferDirection {
    fn from(value: TransferDirectionArg) -> Self {
        match value {
            TransferDirectionArg::Put => Self::Put,
            TransferDirectionArg::Get => Self::Get,
        }
    }
}

impl From<KindArg> for SecretKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Password => SecretKind::Password,
            KindArg::PrivateKey => SecretKind::PrivateKey,
            KindArg::Token => SecretKind::Token,
            KindArg::Blob => SecretKind::Blob,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AuthTypeArg {
    Password,
    #[value(name = "private_key")]
    PrivateKey,
}

impl AuthTypeArg {
    fn to_use_ssh_auth(self, secret: String) -> UseSshAuth {
        match self {
            Self::Password => UseSshAuth::Password { secret },
            Self::PrivateKey => UseSshAuth::PrivateKey { secret },
        }
    }

    fn to_profile_auth(self, secret: String) -> ProfileAuth {
        match self {
            Self::Password => ProfileAuth::Password { secret },
            Self::PrivateKey => ProfileAuth::PrivateKey { secret },
        }
    }
}

/// Parse a --jump value: "host=H,port=P,user=U,auth-type=T,secret=S"
fn parse_jump(raw: &str) -> Result<JumpHop, anyhow::Error> {
    let mut host = None;
    let mut port = 22u16;
    let mut user = None;
    let mut auth_type_str = None;
    let mut secret = None;

    for part in raw.split(',') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            match k.trim() {
                "host" => host = Some(v.trim().to_string()),
                "port" => port = v.trim().parse::<u16>().unwrap_or(22),
                "user" => user = Some(v.trim().to_string()),
                "auth-type" => auth_type_str = Some(v.trim().to_string()),
                "secret" => secret = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }

    let host = host.ok_or_else(|| anyhow::anyhow!("--jump missing host="))?;
    let user = user.ok_or_else(|| anyhow::anyhow!("--jump missing user="))?;
    let secret = secret.ok_or_else(|| anyhow::anyhow!("--jump missing secret="))?;
    let auth_type = auth_type_str.ok_or_else(|| anyhow::anyhow!("--jump missing auth-type="))?;

    let auth = match auth_type.as_str() {
        "password" => ProfileAuth::Password { secret },
        "private_key" => ProfileAuth::PrivateKey { secret },
        other => {
            return Err(anyhow::anyhow!(
                "--jump invalid auth-type '{other}', expected password or private_key"
            ));
        }
    };

    Ok(JumpHop {
        host,
        port,
        user,
        auth,
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            if let Some(code) = e.downcast_ref::<Error>() {
                eprintln!("code: {}", code.code().as_str());
            }
            if let Some(rpc) = e.downcast_ref::<sm_rpc::RpcError>() {
                eprintln!("code: {}", rpc.code.as_str());
            }
            ExitCode::from(1)
        }
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let paths = SmPaths::resolve()?;

    match cli.command {
        Commands::Daemon { cmd } => return run_daemon_cmd(paths, cmd),
        Commands::Mcp => return run_mcp(paths),
        Commands::Init { password } => {
            let password = resolve_password(password, "New vault password: ", true)?;
            let vault = Vault::new(paths.clone());
            let recovery = vault.init(&password)?;
            auth_tokens::ensure_tokens(&paths)?;
            println!("Vault initialized at {}", vault.paths().root().display());
            println!();
            println!("=== RECOVERY KEY (save offline; shown only once) ===");
            println!("{recovery}");
            println!("====================================================");
            println!();
            println!("Vault is unlocked for this session.");
            return Ok(());
        }
        Commands::Migrate { cmd } => return run_migrate(paths, cmd),
        Commands::Passwd {
            password,
            new_password,
        } => return run_passwd(paths, password, new_password),
        Commands::Audit { limit, json } => return run_audit(paths, limit, json),
        _ => {}
    }

    // Prefer daemon RPC for remaining commands unless SM_NO_DAEMON=1
    if std::env::var_os("SM_NO_DAEMON").is_none() {
        return run_via_rpc(paths, cli.command);
    }
    run_local(paths, cli.command)
}

fn run_migrate(paths: SmPaths, cmd: MigrateCmd) -> anyhow::Result<()> {
    match cmd {
        MigrateCmd::Keygen { path } => {
            migration_cli::keygen(&path)?;
            println!("migration key file created at {}", path.display());
        }
        MigrateCmd::Export {
            path,
            migration_key_file,
            include_audit,
        } => {
            let (key, generated) = migration_cli::key_for_export(migration_key_file.as_deref())?;
            let summary = export_package(&paths, &path, &key, ExportOptions { include_audit })?;
            println!("exported package-v2 {}", path.display());
            println!(
                "{} bytes written; runtime/session/tokens excluded",
                summary.bytes_written
            );
            print_migration_warnings(&summary.warnings);
            if generated {
                migration_cli::display_generated_key(&key);
            }
        }
        MigrateCmd::Import {
            path,
            migration_key_file,
        } => {
            let key = migration_cli::key_for_import(migration_key_file.as_deref())?;
            let summary = import_package(&path, &paths, &key)?;
            auth_tokens::ensure_tokens(&paths)?;
            println!("imported package-v2 into {}", paths.root().display());
            println!("source platform: {}", summary.source_platform);
            print_migration_warnings(&summary.warnings);
            println!(
                "Vault is locked. Run `sm unlock` with the original password or recovery key."
            );
        }
        MigrateCmd::ConvertV1 {
            source,
            destination,
            migration_key_file,
            include_audit,
        } => {
            eprintln!(
                "warning: legacy v1 has no package-level authentication; convert only a package from a trusted source"
            );
            let credential = migration_cli::vault_credential()?;
            let (key, generated) = migration_cli::key_for_export(migration_key_file.as_deref())?;
            let summary = convert_legacy_v1(
                &source,
                &destination,
                credential.as_str(),
                &key,
                ExportOptions { include_audit },
            )?;
            println!("converted legacy v1 package to {}", destination.display());
            println!("{} bytes written", summary.bytes_written);
            print_migration_warnings(&summary.warnings);
            if generated {
                migration_cli::display_generated_key(&key);
            }
        }
    }
    Ok(())
}

fn print_migration_warnings(warnings: &[sm_core::MigrationWarning]) {
    for warning in warnings {
        match warning {
            sm_core::MigrationWarning::ReviewConfigPaths => {
                eprintln!("warning: review config profile paths on the target platform")
            }
            sm_core::MigrationWarning::ReviewPolicyPaths => {
                eprintln!("warning: review policy path allowlists on the target platform")
            }
        }
    }
}

fn run_passwd(
    paths: SmPaths,
    password: Option<String>,
    new_password: Option<String>,
) -> anyhow::Result<()> {
    let vault = Vault::new(paths);
    let current = resolve_password(password, "Current password: ", false)?;
    let new_pw = resolve_password(new_password, "New password: ", true)?;
    vault.change_password(&current, &new_pw)?;
    println!("Password updated. Recovery key is unchanged.");
    Ok(())
}

fn run_audit(paths: SmPaths, limit: usize, json: bool) -> anyhow::Result<()> {
    let lines = audit_tail(&paths, limit)?;
    if lines.is_empty() {
        if !json {
            println!("(no audit entries)");
        }
        return Ok(());
    }
    for line in lines {
        if json {
            println!("{line}");
        } else {
            // Pretty-print known fields when possible; never invent secret fields.
            match serde_json::from_str::<serde_json::Value>(&line) {
                Ok(v) => {
                    let ts = v.get("ts").and_then(|x| x.as_str()).unwrap_or("-");
                    let principal = v.get("principal").and_then(|x| x.as_str()).unwrap_or("-");
                    let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("-");
                    let result = v
                        .get("result")
                        .and_then(|x| x.as_str())
                        .or_else(|| v.get("error_code").and_then(|x| x.as_str()))
                        .unwrap_or("-");
                    let refs = v
                        .get("secret_refs")
                        .and_then(|x| x.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default();
                    if refs.is_empty() {
                        println!("{ts}  {principal:<6}  {method:<16}  {result}");
                    } else {
                        println!("{ts}  {principal:<6}  {method:<16}  {result}  refs={refs}");
                    }
                }
                Err(_) => println!("{line}"),
            }
        }
    }
    Ok(())
}

fn run_daemon_cmd(paths: SmPaths, cmd: DaemonCmd) -> anyhow::Result<()> {
    match cmd {
        DaemonCmd::Run => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::from_default_env()
                        .add_directive("sm=info".parse().unwrap()),
                )
                .with_writer(std::io::stderr)
                .init();
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(daemon::run_foreground(paths))
        }
        DaemonCmd::Start => {
            daemon::ensure_daemon_running(&paths)?;
            println!("daemon started (socket {})", paths.socket_path().display());
            Ok(())
        }
        DaemonCmd::Stop => {
            daemon::stop_daemon(&paths)?;
            println!("daemon stopped");
            Ok(())
        }
        DaemonCmd::Status => {
            print!("{}", daemon::daemon_status(&paths));
            Ok(())
        }
    }
}

fn run_mcp(paths: SmPaths) -> anyhow::Result<()> {
    // MCP speaks on stdout; keep logs on stderr only.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("sm=warn".parse().unwrap()),
        )
        .with_writer(std::io::stderr)
        .init();
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(mcp::run_mcp_stdio(paths))
}

fn parse_header_arg(spec: &str) -> anyhow::Result<(String, String)> {
    let (name, value) = spec
        .split_once(':')
        .ok_or_else(|| Error::InvalidInput("--header expects 'Name: Value'".into()))?;
    let name = name.trim();
    let value = value.trim();
    if name.is_empty() {
        anyhow::bail!(Error::InvalidInput("header name must not be empty".into()));
    }
    Ok((name.to_string(), value.to_string()))
}

fn parse_with_bindings(specs: &[String]) -> anyhow::Result<Vec<SecretEnvBinding>> {
    let mut out = Vec::new();
    for s in specs {
        if s.is_empty() {
            anyhow::bail!(Error::InvalidInput("empty --with binding".into()));
        }
        let (secret, as_env) = if let Some((name, env)) = s.split_once('=') {
            if name.is_empty() || env.is_empty() {
                anyhow::bail!(Error::InvalidInput(
                    "--with expects NAME or NAME=ENV".into()
                ));
            }
            (name.to_string(), env.to_string())
        } else {
            let env = default_env_name(s);
            (s.clone(), env)
        };
        out.push(SecretEnvBinding { secret, as_env });
    }
    Ok(out)
}

fn default_env_name(secret_name: &str) -> String {
    let last = secret_name.rsplit('/').next().unwrap_or(secret_name);
    last.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn run_via_rpc(paths: SmPaths, command: Commands) -> anyhow::Result<()> {
    daemon::ensure_daemon_running(&paths)?;
    let token = auth_tokens::read_human_token(&paths)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let mut client =
            rpc_client::RpcClient::connect(&paths.socket_path(), Principal::Human, token.as_str())
                .await?;
        match command {
            Commands::Unlock { password } => {
                let secret = resolve_password(password, "Password or recovery key: ", false)?;
                let _: OkResult = client
                    .call(
                        "session.unlock",
                        serde_json::to_value(UnlockParams {
                            password: Some(secret),
                            recovery_key: None,
                        })?,
                    )
                    .await?;
                println!("Unlocked.");
            }
            Commands::Lock => {
                let _: OkResult = client.call("session.lock", serde_json::json!({})).await?;
                println!("Locked.");
            }
            Commands::Status { json } => {
                let st: SessionStatusResult =
                    client.call("session.status", serde_json::json!({})).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("home:        {}", st.home);
                    println!("initialized: {}", st.initialized);
                    println!("unlocked:    {}", st.unlocked);
                    println!("entries:     {}", st.entry_count);
                    println!("principal:   {}", st.principal.as_str());
                }
            }
            Commands::Set { name, kind } => {
                let mut value = read_secret_value(kind.into())?;
                let res: SecretSetResult = client
                    .call(
                        "secret.set",
                        serde_json::to_value(SecretSetParams {
                            name: name.clone(),
                            kind: kind.into(),
                            value: std::mem::take(&mut *value),
                        })?,
                    )
                    .await?;
                println!("stored {} ({}) id={}", res.name, res.kind, res.id);
            }
            Commands::Get { name } => {
                let res: SecretGetResult = client
                    .call("secret.get", serde_json::to_value(NameParams { name })?)
                    .await?;
                print!("{}", res.value);
                if io::stdout().is_terminal() {
                    println!();
                }
            }
            Commands::List { json } => {
                let res: SecretListResult =
                    client.call("secret.list", serde_json::json!({})).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res.entries)?);
                } else if res.entries.is_empty() {
                    println!("(no secrets)");
                } else {
                    println!("{:<32} {:<12}", "NAME", "KIND");
                    for e in res.entries {
                        println!("{:<32} {:<12}", e.name, e.kind);
                    }
                }
            }
            Commands::Rm { name } => {
                let _: OkResult = client
                    .call(
                        "secret.delete",
                        serde_json::to_value(NameParams { name: name.clone() })?,
                    )
                    .await?;
                println!("removed {name}");
            }
            Commands::Run {
                with_secrets,
                timeout_ms,
                cwd,
                json,
                cmd,
            } => {
                // Allow `sm run --with x -- cmd` or `sm run --with x cmd` (strip leading --)
                let mut argv = cmd;
                if argv.first().map(|s| s.as_str()) == Some("--") {
                    argv.remove(0);
                }
                if argv.is_empty() {
                    anyhow::bail!(Error::InvalidInput("run requires a command".into()));
                }
                let bindings = parse_with_bindings(&with_secrets)?;
                let params = UseRunParams {
                    with_secrets: bindings,
                    argv,
                    cwd,
                    timeout_ms,
                };
                let res: UseRunResult = client
                    .call("use.run", serde_json::to_value(params)?)
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    if !res.stdout.is_empty() {
                        print!("{}", res.stdout);
                        if !res.stdout.ends_with('\n') {
                            println!();
                        }
                    }
                    if !res.stderr.is_empty() {
                        eprint!("{}", res.stderr);
                        if !res.stderr.ends_with('\n') {
                            eprintln!();
                        }
                    }
                    if res.timed_out {
                        eprintln!("(timed out)");
                    }
                    if res.redacted {
                        eprintln!("(output redacted)");
                    }
                }
                // Propagate exit code via process exit when not JSON? Keep CLI success if RPC ok.
                // User can inspect exit_code in --json.
                if !json {
                    if let Some(code) = res.exit_code {
                        if code != 0 {
                            std::process::exit(code.clamp(0, 255) as u8 as i32);
                        }
                    } else if res.timed_out {
                        std::process::exit(124);
                    }
                }
            }
            Commands::Profile { cmd } => match cmd {
                ProfileCmd::List { action, json } => {
                    let res: ProfileListResult = client
                        .call("profile.list", serde_json::json!({ "action": action }))
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res.profiles)?);
                    } else if res.profiles.is_empty() {
                        println!("(no profiles)");
                    } else {
                        println!(
                            "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} SECRET/REFS",
                            "NAME", "ACTION", "HOST", "PORT", "USER", "AUTH"
                        );
                        for p in res.profiles {
                            if p.action == "config" {
                                let refs = if p.secret_refs.is_empty() {
                                    "-".to_string()
                                } else {
                                    p.secret_refs.join(",")
                                };
                                println!(
                                    "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} {}",
                                    p.name, p.action, "-", "-", "-", "-", refs
                                );
                            } else {
                                println!(
                                    "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} {}",
                                    p.name,
                                    p.action,
                                    p.host,
                                    p.port,
                                    p.user,
                                    p.auth_type,
                                    p.secret_ref
                                );
                            }
                        }
                    }
                }
                ProfileCmd::Show { name, json } => {
                    let res: ProfileGetResult = client
                        .call("profile.get", serde_json::to_value(NameParams { name })?)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res.profile)?);
                    } else {
                        match &res.profile {
                            Profile::Ssh(p) => {
                                println!("name:       {}", p.name);
                                println!("id:         {}", p.id);
                                println!("action:     {}", p.action.as_str());
                                println!("host:       {}", p.host);
                                println!("port:       {}", p.port);
                                println!("user:       {}", p.user);
                                println!("auth.type:  {}", p.auth.auth_type());
                                println!("auth.secret:{}", p.auth.secret_ref());
                                println!("jumps:      {}", p.jumps.len());
                                for (i, j) in p.jumps.iter().enumerate() {
                                    println!(
                                        "  jump[{}]: {}@{}:{} auth={} secret={}",
                                        i,
                                        j.user,
                                        j.host,
                                        j.port,
                                        j.auth.auth_type(),
                                        j.auth.secret_ref()
                                    );
                                }
                            }
                            Profile::Config(p) => {
                                println!("name:       {}", p.name);
                                println!("id:         {}", p.id);
                                println!("action:     {}", p.action.as_str());
                                if !p.labels.is_empty() {
                                    println!("labels:     {}", p.labels.join(", "));
                                }
                                let refs = p.all_secret_refs();
                                if !refs.is_empty() {
                                    println!("secret_refs:{}", refs.join(", "));
                                }
                                println!("data:");
                                println!("{}", serde_json::to_string_pretty(&p.data)?);
                            }
                        }
                    }
                }
                ProfileCmd::Set {
                    name,
                    action,
                    host,
                    port,
                    user,
                    auth_type,
                    secret,
                    file,
                    data,
                    jumps,
                    labels,
                    json,
                } => {
                    let params = if let Some(path) = file {
                        let raw = std::fs::read_to_string(&path)?;
                        let mut v: serde_json::Value = serde_json::from_str(&raw)?;
                        // Allow file without name if CLI name provided
                        if let Some(n) = name {
                            v["name"] = serde_json::Value::String(n);
                        }
                        if let Some(a) = action {
                            v["action"] = serde_json::Value::String(a);
                        }
                        // Legacy SSH files omit action — default stays ssh via Option.
                        let p: ProfileSetParams = serde_json::from_value(v)?;
                        p
                    } else {
                        let name = name.ok_or_else(|| {
                            anyhow::anyhow!(Error::InvalidInput(
                                "profile set requires name or --file".into()
                            ))
                        })?;
                        let action_s = action.as_deref().unwrap_or("ssh");
                        let parsed_jumps: Vec<JumpHop> = jumps
                            .iter()
                            .map(|s| parse_jump(s))
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| {
                                anyhow::anyhow!(Error::InvalidInput(format!(
                                    "--jump parse error: {e}"
                                )))
                            })?;
                        if action_s == "config" {
                            let data_raw = data.ok_or_else(|| {
                                anyhow::anyhow!(Error::InvalidInput(
                                    "config profile requires --data JSON or --file".into()
                                ))
                            })?;
                            let data_val: serde_json::Value = serde_json::from_str(&data_raw)
                                .map_err(|e| {
                                    anyhow::anyhow!(Error::InvalidInput(format!(
                                        "invalid --data JSON: {e}"
                                    )))
                                })?;
                            let labels_v = labels
                                .map(|s| {
                                    s.split(',')
                                        .map(|x| x.trim().to_string())
                                        .filter(|x| !x.is_empty())
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            ProfileSetParams {
                                name,
                                action: Some("config".into()),
                                host: None,
                                port: None,
                                user: None,
                                auth: None,
                                jumps: vec![],
                                options: Default::default(),
                                data: Some(data_val),
                                labels: labels_v,
                            }
                        } else {
                            let host = host.ok_or_else(|| {
                                anyhow::anyhow!(Error::InvalidInput("--host required".into()))
                            })?;
                            let user = user.ok_or_else(|| {
                                anyhow::anyhow!(Error::InvalidInput("--user required".into()))
                            })?;
                            let auth_type = auth_type.ok_or_else(|| {
                                anyhow::anyhow!(Error::InvalidInput("--auth-type required".into()))
                            })?;
                            let secret = secret.ok_or_else(|| {
                                anyhow::anyhow!(Error::InvalidInput("--secret required".into()))
                            })?;
                            ProfileSetParams {
                                name,
                                action: Some("ssh".into()),
                                host: Some(host),
                                port: Some(port),
                                user: Some(user),
                                auth: Some(auth_type.to_profile_auth(secret)),
                                jumps: parsed_jumps,
                                options: Default::default(),
                                data: None,
                                labels: vec![],
                            }
                        }
                    };
                    let res: ProfileSetResult = client
                        .call("profile.set", serde_json::to_value(&params)?)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "profile {} stored id={} action={}",
                            res.name, res.id, res.action
                        );
                    }
                }
                ProfileCmd::Rm { name } => {
                    let _: OkResult = client
                        .call(
                            "profile.delete",
                            serde_json::to_value(NameParams { name: name.clone() })?,
                        )
                        .await?;
                    println!("removed profile {name}");
                }
                ProfileCmd::Clone {
                    source,
                    name,
                    host,
                    port,
                    user,
                    json,
                } => {
                    let res: ProfileSetResult = client
                        .call(
                            "profile.clone",
                            serde_json::to_value(ProfileCloneParams {
                                source,
                                name,
                                host,
                                port,
                                user,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "profile {} cloned id={} action={}",
                            res.name, res.id, res.action
                        );
                    }
                }
            },
            Commands::Ssh {
                profile_pos,
                profile_flag,
                host,
                port,
                user,
                auth_type,
                secret,
                timeout_ms,
                json,
                cmd,
            } => {
                let mut command = cmd;
                let profile = if let Some(profile) = profile_flag {
                    if let Some(first_command) = profile_pos {
                        command.insert(0, first_command);
                    }
                    Some(profile)
                } else if host.is_some() {
                    if let Some(first_command) = profile_pos {
                        command.insert(0, first_command);
                    }
                    None
                } else {
                    profile_pos
                };
                if command.first().map(|s| s.as_str()) == Some("--") {
                    command.remove(0);
                }
                if command.is_empty() {
                    anyhow::bail!(Error::InvalidInput("ssh requires a remote command".into()));
                }
                let params = if let Some(profile) = profile.filter(|s| !s.is_empty()) {
                    UseSshParams {
                        profile: Some(profile),
                        host: None,
                        port: None,
                        user: None,
                        auth: None,
                        jumps: vec![],
                        command,
                        script: None,
                        allocate_tty: Some(false),
                        timeout_ms,
                    }
                } else {
                    let host = host.ok_or_else(|| {
                        anyhow::anyhow!(Error::InvalidInput(
                            "ssh requires profile name or --host".into()
                        ))
                    })?;
                    let user = user.ok_or_else(|| {
                        anyhow::anyhow!(Error::InvalidInput(
                            "--user required for ad-hoc ssh".into()
                        ))
                    })?;
                    let auth_type = auth_type.ok_or_else(|| {
                        anyhow::anyhow!(Error::InvalidInput(
                            "--auth-type required for ad-hoc ssh".into()
                        ))
                    })?;
                    let secret = secret.ok_or_else(|| {
                        anyhow::anyhow!(Error::InvalidInput(
                            "--secret required for ad-hoc ssh".into()
                        ))
                    })?;
                    UseSshParams {
                        profile: None,
                        host: Some(host),
                        port,
                        user: Some(user),
                        auth: Some(auth_type.to_use_ssh_auth(secret)),
                        jumps: vec![],
                        command,
                        script: None,
                        allocate_tty: Some(false),
                        timeout_ms,
                    }
                };
                let res: UseSshResult = client
                    .call("use.ssh", serde_json::to_value(params)?)
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    if !res.stdout.is_empty() {
                        print!("{}", res.stdout);
                        if !res.stdout.ends_with('\n') {
                            println!();
                        }
                    }
                    if !res.stderr.is_empty() {
                        eprint!("{}", res.stderr);
                        if !res.stderr.ends_with('\n') {
                            eprintln!();
                        }
                    }
                    if res.timed_out {
                        eprintln!("(timed out)");
                    }
                    if res.redacted {
                        eprintln!("(output redacted)");
                    }
                    if let Some(code) = res.exit_code {
                        if code != 0 {
                            std::process::exit(code.clamp(0, 255) as u8 as i32);
                        }
                    } else if res.timed_out {
                        std::process::exit(124);
                    }
                }
            }
            Commands::Transfer {
                direction,
                profile,
                host,
                port,
                user,
                auth_type,
                secret,
                local,
                remote,
                recursive,
                timeout_ms,
                json,
            } => {
                let auth = match (auth_type, secret) {
                    (Some(kind), Some(secret)) => Some(kind.to_use_ssh_auth(secret)),
                    (None, None) => None,
                    _ => anyhow::bail!(Error::InvalidInput(
                        "--auth-type and --secret must be provided together".into()
                    )),
                };
                let params = UseTransferParams {
                    direction: direction.into(),
                    profile,
                    host,
                    port,
                    user,
                    auth,
                    jumps: vec![],
                    local_path: local,
                    remote_path: remote,
                    recursive,
                    timeout_ms,
                };
                let res: UseTransferResult = client
                    .call("use.transfer", serde_json::to_value(params)?)
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("bytes: {}", res.bytes);
                    if let Some(sha256) = res.sha256 {
                        println!("sha256: {sha256}");
                    }
                    if !res.stderr_redacted.is_empty() {
                        eprint!("{}", res.stderr_redacted);
                        if !res.stderr_redacted.ends_with('\n') {
                            eprintln!();
                        }
                    }
                    if res.timed_out {
                        eprintln!("(timed out)");
                    }
                    if res.redacted {
                        eprintln!("(output redacted)");
                    }
                }
                if !json {
                    if let Some(code) = res.exit_code {
                        if code != 0 {
                            std::process::exit(code.clamp(0, 255) as u8 as i32);
                        }
                    } else if res.timed_out {
                        std::process::exit(124);
                    }
                }
            }
            Commands::Http {
                method,
                url,
                headers,
                body,
                timeout_ms,
                profile,
                json,
            } => {
                let mut header_map = std::collections::HashMap::new();
                for h in headers {
                    let (name, value) = parse_header_arg(&h)?;
                    header_map.insert(name, value);
                }
                let params = UseHttpParams {
                    method,
                    url,
                    headers: header_map,
                    body,
                    timeout_ms,
                    profile,
                };
                let res: UseHttpResult = client
                    .call("use.http", serde_json::to_value(params)?)
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("HTTP {}", res.status);
                    if !res.headers.is_empty() {
                        let mut keys: Vec<_> = res.headers.keys().collect();
                        keys.sort();
                        for k in keys {
                            println!(
                                "{}: {}",
                                k,
                                res.headers.get(k).map(|s| s.as_str()).unwrap_or("")
                            );
                        }
                        println!();
                    }
                    if !res.body.is_empty() {
                        print!("{}", res.body);
                        if !res.body.ends_with('\n') {
                            println!();
                        }
                    }
                    if res.timed_out {
                        eprintln!("(timed out)");
                    }
                    if res.redacted {
                        eprintln!("(output redacted)");
                    }
                    if res.timed_out {
                        std::process::exit(124);
                    }
                    if !(200..300).contains(&res.status) {
                        std::process::exit(1);
                    }
                }
            }
            Commands::Init { .. }
            | Commands::Daemon { .. }
            | Commands::Mcp
            | Commands::Migrate { .. }
            | Commands::Passwd { .. }
            | Commands::Audit { .. } => unreachable!(),
        }
        Ok(())
    })
}

fn run_local(paths: SmPaths, command: Commands) -> anyhow::Result<()> {
    let vault = Vault::new(paths);
    match command {
        Commands::Unlock { password } => {
            let secret = resolve_password(password, "Password or recovery key: ", false)?;
            vault.unlock(&secret)?;
            println!("Unlocked.");
        }
        Commands::Lock => {
            vault.lock()?;
            println!("Locked.");
        }
        Commands::Status { json } => {
            let st = vault.status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("home:        {}", st.home);
                println!("initialized: {}", st.initialized);
                println!("unlocked:    {}", st.unlocked);
                println!("entries:     {}", st.entry_count);
            }
        }
        Commands::Set { name, kind } => {
            let mut value = read_secret_value(kind.into())?;
            let meta = vault.set(&name, kind.into(), std::mem::take(&mut *value))?;
            println!("stored {} ({}) id={}", meta.name, meta.kind, meta.id);
        }
        Commands::Get { name } => {
            let payload = vault.get(&name)?;
            print!("{}", payload.value());
            if io::stdout().is_terminal() {
                println!();
            }
        }
        Commands::List { json } => {
            let entries = vault.list()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else if entries.is_empty() {
                println!("(no secrets)");
            } else {
                println!("{:<32} {:<12} ID", "NAME", "KIND");
                for e in entries {
                    println!("{:<32} {:<12} {}", e.name, e.kind, e.id);
                }
            }
        }
        Commands::Rm { name } => {
            vault.rm(&name)?;
            println!("removed {name}");
        }
        Commands::Run { .. } => {
            anyhow::bail!("sm run requires the daemon; unset SM_NO_DAEMON or use default RPC path");
        }
        Commands::Profile { .. }
        | Commands::Ssh { .. }
        | Commands::Transfer { .. }
        | Commands::Http { .. } => {
            anyhow::bail!(
                "sm profile/ssh/transfer/http require the daemon; unset SM_NO_DAEMON or use default RPC path"
            );
        }
        Commands::Init { .. }
        | Commands::Daemon { .. }
        | Commands::Mcp
        | Commands::Migrate { .. }
        | Commands::Passwd { .. }
        | Commands::Audit { .. } => unreachable!(),
    }
    Ok(())
}

fn resolve_password(
    provided: Option<String>,
    prompt: &str,
    confirm: bool,
) -> anyhow::Result<String> {
    if let Some(p) = provided {
        if p.is_empty() {
            anyhow::bail!(sm_core::Error::InvalidInput(
                "password must not be empty".into()
            ));
        }
        return Ok(p);
    }
    if !io::stdin().is_terminal() {
        let mut s = String::new();
        io::stdin().read_line(&mut s)?;
        let s = s.trim_end_matches(['\r', '\n']).to_string();
        if s.is_empty() {
            anyhow::bail!(sm_core::Error::InvalidInput(
                "password required (prompt, --password, or SM_PASSWORD)".into()
            ));
        }
        return Ok(s);
    }
    let p1 = rpassword::prompt_password(prompt)?;
    if p1.is_empty() {
        anyhow::bail!(sm_core::Error::InvalidInput(
            "password must not be empty".into()
        ));
    }
    if confirm {
        let p2 = rpassword::prompt_password("Confirm password: ")?;
        if p1 != p2 {
            anyhow::bail!(sm_core::Error::InvalidInput(
                "passwords do not match".into()
            ));
        }
    }
    Ok(p1)
}

fn read_secret_value(kind: SecretKind) -> anyhow::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        eprint!("Enter secret value (input hidden): ");
        let _ = io::stderr().flush();
        let v = Zeroizing::new(rpassword::prompt_password("")?);
        return normalize_secret_value(kind, v);
    }
    let mut buf = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut buf)?;
    normalize_secret_value(kind, buf)
}

fn normalize_secret_value(
    kind: SecretKind,
    mut buf: Zeroizing<String>,
) -> anyhow::Result<Zeroizing<String>> {
    // A private key is a file-shaped secret: its final newline is part of the
    // OpenSSH encoding and removing it makes some OpenSSH versions reject the
    // key with "error in libcrypto".  Line-oriented scalar secrets retain the
    // historical single trailing-line-ending convenience.
    if kind != SecretKind::PrivateKey {
        if buf.ends_with("\r\n") {
            let len = buf.len();
            buf.truncate(len - 2);
        } else if buf.ends_with('\n') {
            buf.pop();
        }
    }
    if buf.is_empty() {
        anyhow::bail!(sm_core::Error::InvalidInput(
            "secret value empty (pipe value on stdin)".into()
        ));
    }
    Ok(buf)
}

// silence unused import in some cfgs
#[allow(dead_code)]
fn _touch_describe(_: SecretDescribeResult) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_key_input_preserves_terminal_newline() {
        let input = Zeroizing::new(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----\n"
                .to_owned(),
        );
        let output = normalize_secret_value(SecretKind::PrivateKey, input).unwrap();
        assert!(output.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
    }

    #[test]
    fn line_secret_input_removes_one_terminal_newline() {
        let input = Zeroizing::new("fixture-secret\r\n".to_owned());
        let output = normalize_secret_value(SecretKind::Token, input).unwrap();
        assert_eq!(&*output, "fixture-secret");
    }
}
