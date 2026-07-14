//! `sm` CLI — vault + daemon/RPC client + use.run.

mod auth_tokens;
mod daemon;
mod rpc_client;

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use sm_core::{Error, SecretKind, SmPaths, Vault};
use sm_rpc::{
    NameParams, OkResult, Principal, SecretDescribeResult, SecretGetResult, SecretListResult,
    SecretSetParams, SecretSetResult, SessionStatusResult, UnlockParams, UseRunParams,
    UseRunResult, SecretEnvBinding,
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
    /// Daemon lifecycle
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCmd,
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
        _ => {}
    }

    // Prefer daemon RPC for remaining commands unless SM_NO_DAEMON=1
    if std::env::var_os("SM_NO_DAEMON").is_none() {
        return run_via_rpc(paths, cli.command);
    }
    run_local(paths, cli.command)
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
            Commands::Init { .. } | Commands::Daemon { .. } => unreachable!(),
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
        Commands::Init { .. } | Commands::Daemon { .. } => unreachable!(),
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
