//! `sm` CLI — vault + daemon/RPC client + use.run.

mod auth_tokens;
mod daemon;
mod mcp;
mod rpc_client;

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use sm_core::{
    audit_tail, export_vault, import_vault, Error, ProfileAuth, SecretKind, SmPaths, Vault,
};
use sm_rpc::{
    NameParams, OkResult, Principal, ProfileGetResult, ProfileListResult, ProfileSetParams,
    ProfileSetResult, SecretDescribeResult, SecretEnvBinding, SecretGetResult, SecretListResult,
    SecretSetParams, SecretSetResult, SessionStatusResult, UnlockParams, UseHttpParams,
    UseHttpResult, UseRunParams, UseRunResult, UseSshAuth, UseSshParams, UseSshResult,
};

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
    Get {
        name: String,
    },
    /// List secret metadata (no values)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a secret
    Rm {
        name: String,
    },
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
    /// Pack vault + config into a .tgz (excludes runtime/)
    Export {
        /// Destination archive path (e.g. backup.tgz)
        path: std::path::PathBuf,
    },
    /// Import a migrate package into empty $SM_HOME (then unlock)
    Import {
        /// Source archive path
        path: std::path::PathBuf,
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
        /// JSON file with full profile input
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a profile
    Rm {
        name: String,
    },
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
        MigrateCmd::Export { path } => {
            export_vault(&paths, &path)?;
            println!("exported {}", path.display());
            println!("(runtime/ session, socket, tokens excluded)");
        }
        MigrateCmd::Import { path } => {
            import_vault(&paths, &path)?;
            auth_tokens::ensure_tokens(&paths)?;
            println!("imported into {}", paths.root().display());
            println!("Vault is locked. Run `sm unlock` with the original password or recovery key.");
        }
    }
    Ok(())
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
    let last = secret_name
        .rsplit('/')
        .next()
        .unwrap_or(secret_name);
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
            rpc_client::RpcClient::connect(&paths.socket_path(), Principal::Human, &token).await?;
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
                let _: OkResult = client
                    .call("session.lock", serde_json::json!({}))
                    .await?;
                println!("Locked.");
            }
            Commands::Status { json } => {
                let st: SessionStatusResult = client
                    .call("session.status", serde_json::json!({}))
                    .await?;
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
                let value = read_secret_value()?;
                let res: SecretSetResult = client
                    .call(
                        "secret.set",
                        serde_json::to_value(SecretSetParams {
                            name: name.clone(),
                            kind: kind.into(),
                            value,
                        })?,
                    )
                    .await?;
                println!("stored {} ({}) id={}", res.name, res.kind, res.id);
            }
            Commands::Get { name } => {
                let res: SecretGetResult = client
                    .call(
                        "secret.get",
                        serde_json::to_value(NameParams { name })?,
                    )
                    .await?;
                print!("{}", res.value);
                if io::stdout().is_terminal() {
                    println!();
                }
            }
            Commands::List { json } => {
                let res: SecretListResult = client
                    .call("secret.list", serde_json::json!({}))
                    .await?;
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
                        .call(
                            "profile.list",
                            serde_json::json!({ "action": action }),
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res.profiles)?);
                    } else if res.profiles.is_empty() {
                        println!("(no profiles)");
                    } else {
                        println!(
                            "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} {}",
                            "NAME", "ACTION", "HOST", "PORT", "USER", "AUTH", "SECRET"
                        );
                        for p in res.profiles {
                            println!(
                                "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} {}",
                                p.name, p.action, p.host, p.port, p.user, p.auth_type, p.secret_ref
                            );
                        }
                    }
                }
                ProfileCmd::Show { name, json } => {
                    let res: ProfileGetResult = client
                        .call(
                            "profile.get",
                            serde_json::to_value(NameParams { name })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res.profile)?);
                    } else {
                        let p = &res.profile;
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
                }
                ProfileCmd::Set {
                    name,
                    host,
                    port,
                    user,
                    auth_type,
                    secret,
                    file,
                    json,
                } => {
                    let params = if let Some(path) = file {
                        let raw = std::fs::read_to_string(&path)?;
                        let mut v: serde_json::Value = serde_json::from_str(&raw)?;
                        // Allow file without name if CLI name provided
                        if let Some(n) = name {
                            v["name"] = serde_json::Value::String(n);
                        }
                        let p: ProfileSetParams = serde_json::from_value(v)?;
                        p
                    } else {
                        let name = name.ok_or_else(|| {
                            anyhow::anyhow!(Error::InvalidInput(
                                "profile set requires name or --file".into()
                            ))
                        })?;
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
                            host,
                            port,
                            user,
                            auth: auth_type.to_profile_auth(secret),
                            jumps: vec![],
                            options: Default::default(),
                        }
                    };
                    let res: ProfileSetResult = client
                        .call("profile.set", serde_json::to_value(&params)?)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("profile {} stored id={}", res.name, res.id);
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
                let profile = profile_flag.or(profile_pos);
                let mut command = cmd;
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
                        anyhow::anyhow!(Error::InvalidInput("--user required for ad-hoc ssh".into()))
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
                            println!("{}: {}", k, res.headers.get(k).map(|s| s.as_str()).unwrap_or(""));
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
            let value = read_secret_value()?;
            let meta = vault.set(&name, kind.into(), value)?;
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
                println!("{:<32} {:<12} {}", "NAME", "KIND", "ID");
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
            anyhow::bail!(
                "sm run requires the daemon; unset SM_NO_DAEMON or use default RPC path"
            );
        }
        Commands::Profile { .. } | Commands::Ssh { .. } | Commands::Http { .. } => {
            anyhow::bail!(
                "sm profile/ssh/http require the daemon; unset SM_NO_DAEMON or use default RPC path"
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
            anyhow::bail!(sm_core::Error::InvalidInput("password must not be empty".into()));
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
        anyhow::bail!(sm_core::Error::InvalidInput("password must not be empty".into()));
    }
    if confirm {
        let p2 = rpassword::prompt_password("Confirm password: ")?;
        if p1 != p2 {
            anyhow::bail!(sm_core::Error::InvalidInput("passwords do not match".into()));
        }
    }
    Ok(p1)
}

fn read_secret_value() -> anyhow::Result<String> {
    if io::stdin().is_terminal() {
        eprint!("Enter secret value (input hidden): ");
        let _ = io::stderr().flush();
        let v = rpassword::prompt_password("")?;
        if v.is_empty() {
            anyhow::bail!(sm_core::Error::InvalidInput("secret value must not be empty".into()));
        }
        return Ok(v);
    }
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    if buf.ends_with("\r\n") {
        buf.truncate(buf.len() - 2);
    } else if buf.ends_with('\n') {
        buf.pop();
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
