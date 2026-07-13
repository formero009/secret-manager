//! `sm` CLI — P0: vault init / session / secret CRUD.

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use sm_core::{Error, SecretKind, SmPaths, Vault};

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
        /// Password (prefer omit and use prompt / SM_PASSWORD for tests)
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
        /// Logical name, e.g. ssh/prod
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
            ExitCode::from(1)
        }
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let paths = SmPaths::resolve()?;
    let vault = Vault::new(paths);

    match cli.command {
        Commands::Init { password } => {
            let password = resolve_password(password, "New vault password: ", true)?;
            let recovery = vault.init(&password)?;
            println!("Vault initialized at {}", vault.paths().root().display());
            println!();
            println!("=== RECOVERY KEY (save offline; shown only once) ===");
            println!("{recovery}");
            println!("====================================================");
            println!();
            println!("Vault is unlocked for this session.");
        }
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
            // Write value only to stdout (no trailing noise on same stream for scripting)
            print!("{}", payload.value());
            // Ensure newline when stdout is a TTY for readability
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
        // Non-interactive: read one line from stdin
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
        // Interactive: hidden prompt
        eprint!("Enter secret value (input hidden): ");
        let _ = io::stderr().flush();
        let v = rpassword::prompt_password("")?;
        if v.is_empty() {
            anyhow::bail!(sm_core::Error::InvalidInput("secret value must not be empty".into()));
        }
        return Ok(v);
    }
    // Pipe: read all stdin
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    // Strip a single trailing newline commonly added by echo/pipes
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
