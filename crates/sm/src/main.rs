//! `sm` CLI — vault + daemon/RPC client + use.run.

mod auth_tokens;
mod daemon;
#[allow(dead_code)]
mod hub;
mod mcp;
mod migration_cli;
mod peer;
mod platform;
mod rpc_client;

use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use sm_core::platform::private_fs;
use sm_core::{
    audit_tail, convert_legacy_v1, decode_cluster_key, export_join_package, export_package,
    generate_cluster_key, import_join_package, import_package, Error, ExportOptions, HubAuthToken,
    JumpHop, LocalMachineIdentity, MachineSshEndpoint, MachineStore, Profile, ProfileAuth,
    SecretKind, SmPaths, SyncConfig, Vault, WorkspaceMode, WorkspaceStore,
};
use sm_rpc::{
    HubOnlineResult, MachineDeleteParams, MachineInitParams, MachineInitResult, MachineListResult,
    MachineSetParams, MachineSetResult, NameParams, OkResult, Principal, ProfileCloneParams,
    ProfileGetResult, ProfileListResult, ProfileSetParams, ProfileSetResult, SecretDescribeResult,
    SecretEnvBinding, SecretGetResult, SecretListResult, SecretSetParams, SecretSetResult,
    SessionStatusResult, SyncRunParams, SyncRunResult, SyncStatusResult, TransferDirection,
    UnlockParams, UseHttpParams, UseHttpResult, UseRunParams, UseRunResult, UseSshAuth,
    UseSshParams, UseSshResult, UseTransferParams, UseTransferResult, WorkspaceAddParams,
    WorkspaceAddResult, WorkspaceListParams, WorkspaceListResult, WorkspaceRemoveParams,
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
        /// Optional non-secret description (never store plaintext credentials here)
        #[arg(long = "desc", alias = "description")]
        desc: Option<String>,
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
        /// Optional managed machine name or ID to relay this SSH command through
        #[arg(long)]
        via: Option<String>,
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
        /// Optional managed machine name or ID to relay this HTTP request through
        #[arg(long)]
        via: Option<String>,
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
        /// Optional managed machine name or ID to relay this file transfer through
        #[arg(long)]
        via: Option<String>,
        /// Emit JSON result
        #[arg(long)]
        json: bool,
    },
    /// Manage local authorized code workspaces (human only for mutations)
    Workspace {
        #[command(subcommand)]
        cmd: WorkspaceCmd,
    },
    /// Manage cluster identity and registered managed machines
    Machine {
        #[command(subcommand)]
        cmd: MachineCmd,
    },
    /// Synchronize encrypted vault state across managed machines
    Sync {
        /// Optional peer machine name or ID for direct sync
        #[arg(long)]
        peer: Option<String>,
        /// Emit JSON result
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        cmd: Option<SyncCmd>,
    },
    /// Zero-trust central Hub server and online peer inspection
    Hub {
        #[command(subcommand)]
        cmd: HubCmd,
    },
    /// Internal SSH peer-rpc bridge (invoked by remote peers over SSH)
    #[command(name = "peer-rpc", hide = true)]
    PeerRpc,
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
        /// Optional non-secret description (never store plaintext credentials here)
        #[arg(long = "desc", alias = "description")]
        desc: Option<String>,
        /// Optional default managed machine to relay requests through
        #[arg(long = "via", alias = "via-machine")]
        via: Option<String>,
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
enum WorkspaceModeArg {
    Readonly,
    #[value(name = "workspace-dev")]
    WorkspaceDev,
    Full,
}

impl From<WorkspaceModeArg> for WorkspaceMode {
    fn from(m: WorkspaceModeArg) -> Self {
        match m {
            WorkspaceModeArg::Readonly => WorkspaceMode::Readonly,
            WorkspaceModeArg::WorkspaceDev => WorkspaceMode::WorkspaceDev,
            WorkspaceModeArg::Full => WorkspaceMode::Full,
        }
    }
}

#[derive(Subcommand, Debug)]
enum WorkspaceCmd {
    /// Authorize a local directory as a code workspace
    Add {
        /// Local directory path to authorize
        path: PathBuf,
        /// Workspace alias (defaults to directory basename)
        #[arg(long)]
        name: Option<String>,
        /// Sandbox tier: readonly | workspace-dev | full
        #[arg(long, value_enum, default_value_t = WorkspaceModeArg::WorkspaceDev)]
        mode: WorkspaceModeArg,
        /// Optional non-secret description
        #[arg(long = "desc", alias = "description")]
        desc: Option<String>,
        /// Update existing workspace if name already exists
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        json: bool,
    },
    /// List authorized workspaces (local or on a remote managed machine)
    List {
        /// Optional managed machine name or ID
        #[arg(long)]
        machine: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove an authorized local workspace
    Rm { name: String },
}

#[derive(Subcommand, Debug)]
enum MachineCmd {
    /// Initialize this host as a new managed machine cluster
    Init {
        /// Human-friendly name for this machine
        #[arg(long)]
        name: String,
        /// Optional reachable SSH host for peers to contact this machine
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long = "jump")]
        jumps: Vec<String>,
        #[arg(long)]
        remote_sm_bin: Option<String>,
        #[arg(long)]
        hub_enabled: bool,
        #[arg(long = "desc", alias = "description")]
        desc: Option<String>,
        /// Optionally write the newly generated cluster key to a 0600 file
        #[arg(long)]
        cluster_key_out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Export a single-file encrypted cluster join package (.smpkg) for onboarding a new machine
    ExportJoin {
        /// Destination join package path (e.g. join.smpkg)
        dest: PathBuf,
        /// Read the migration key from a private 0600 file
        #[arg(long)]
        migration_key_file: Option<PathBuf>,
        /// Include audit metadata in the encrypted payload
        #[arg(long)]
        include_audit: bool,
    },
    /// Join an existing cluster from a single-file package created by `sm machine export-join`
    Join {
        /// Source join package path (.smpkg)
        package: PathBuf,
        /// Human-friendly name for this machine
        #[arg(long)]
        name: String,
        /// Enable zero-trust Hub connectivity on this machine
        #[arg(long)]
        hub_enabled: bool,
        /// Optional non-secret description for this machine
        #[arg(long = "desc", alias = "description")]
        desc: Option<String>,
        /// Read the migration key from a private 0600 file
        #[arg(long)]
        migration_key_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Generate a standalone 256-bit cluster key file (0600, never overwrites)
    KeygenCluster {
        /// Destination key file path
        key_file: PathBuf,
    },
    /// Export this machine's existing cluster key to a private 0600 file
    ExportClusterKey {
        /// Destination key file path
        key_file: PathBuf,
    },
    /// Join an existing cluster using a private cluster key file (never argv plaintext)
    JoinInit {
        /// Human-friendly name for this machine
        #[arg(long)]
        name: String,
        /// Private 0600 file containing the shared cluster key (or interactive hidden prompt)
        #[arg(long)]
        cluster_key_file: Option<PathBuf>,
        /// Optional package-v2 migration archive to bootstrap the vault before joining
        #[arg(long)]
        migrate_package: Option<PathBuf>,
        /// Optional migration key file for --migrate-package
        #[arg(long)]
        migration_key_file: Option<PathBuf>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long = "jump")]
        jumps: Vec<String>,
        #[arg(long)]
        remote_sm_bin: Option<String>,
        #[arg(long)]
        hub_enabled: bool,
        #[arg(long = "desc", alias = "description")]
        desc: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Create or update a managed machine record in the cluster roster
    Set {
        /// Machine name
        name: String,
        #[arg(long)]
        machine_id: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long = "jump")]
        jumps: Vec<String>,
        #[arg(long)]
        remote_sm_bin: Option<String>,
        /// Remove the SSH endpoint from the machine record
        #[arg(long)]
        clear_ssh: bool,
        #[arg(long)]
        hub_enabled: Option<bool>,
        #[arg(long = "desc", alias = "description")]
        desc: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List registered managed machines in the cluster
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a managed machine from the cluster roster (writes tombstone)
    Rm { selector: String },
}

#[derive(clap::Args, Debug)]
struct SyncConfigArgs {
    /// Automatically trigger background encrypted sync after local secret/profile/machine changes
    #[arg(long)]
    auto_sync: Option<bool>,
    #[arg(long)]
    direct_enabled: Option<bool>,
    /// Comma-separated peer names/IDs for direct sync (empty string clears filter)
    #[arg(long)]
    direct_peers: Option<String>,
    #[arg(long)]
    git_enabled: Option<bool>,
    #[arg(long)]
    git_repo_path: Option<String>,
    #[arg(long)]
    git_remote: Option<String>,
    #[arg(long)]
    git_branch: Option<String>,
    #[arg(long)]
    s3_enabled: Option<bool>,
    #[arg(long)]
    s3_endpoint: Option<String>,
    #[arg(long)]
    s3_region: Option<String>,
    #[arg(long)]
    s3_bucket: Option<String>,
    #[arg(long)]
    s3_prefix: Option<String>,
    #[arg(long)]
    s3_access_key_secret: Option<String>,
    #[arg(long)]
    s3_secret_key_secret: Option<String>,
    #[arg(long)]
    s3_path_style: Option<bool>,
    #[arg(long)]
    hub_enabled: Option<bool>,
    #[arg(long)]
    hub_url: Option<String>,
    #[arg(long)]
    hub_auth_token_secret: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum SyncCmd {
    /// Show sync backend configuration and peer summary
    Status {
        #[arg(long)]
        json: bool,
    },
    /// View or update local $SM_HOME/sync.json backend configuration
    Config(Box<SyncConfigArgs>),
}

#[derive(Subcommand, Debug)]
enum HubCmd {
    /// Generate a 0600 smhub1_ authentication token file (never overwrites)
    Keygen {
        /// Destination token file path
        token_file: PathBuf,
    },
    /// Run the zero-trust central Hub server in foreground
    Run {
        /// TCP listen address (e.g. 0.0.0.0:8443 or 127.0.0.1:8443)
        #[arg(long)]
        listen: String,
        /// Directory for opaque encrypted sync bundles
        #[arg(long)]
        data_dir: PathBuf,
        /// Path to private 0600 Hub auth token file (auto-generated if absent)
        #[arg(long)]
        token_file: PathBuf,
    },
    /// List managed machines currently connected to the configured Hub
    Online {
        #[arg(long)]
        json: bool,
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
        Commands::PeerRpc => return run_peer_rpc(paths),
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
        Commands::Machine {
            cmd:
                MachineCmd::ExportJoin {
                    dest,
                    migration_key_file,
                    include_audit,
                },
        } => {
            return run_machine_export_join(
                &paths,
                &dest,
                migration_key_file.as_deref(),
                include_audit,
            );
        }
        Commands::Machine {
            cmd:
                MachineCmd::Join {
                    package,
                    name,
                    hub_enabled,
                    desc,
                    migration_key_file,
                    json,
                },
        } => {
            return run_machine_join(
                &paths,
                &package,
                name,
                hub_enabled,
                desc,
                migration_key_file.as_deref(),
                json,
            );
        }
        Commands::Machine {
            cmd: MachineCmd::KeygenCluster { key_file },
        } => return run_machine_keygen_cluster(&key_file),
        Commands::Machine {
            cmd: MachineCmd::ExportClusterKey { key_file },
        } => return run_machine_export_cluster_key(&paths, &key_file),
        Commands::Machine {
            cmd:
                MachineCmd::JoinInit {
                    name,
                    cluster_key_file,
                    migrate_package,
                    migration_key_file,
                    host,
                    port,
                    user,
                    auth_type,
                    secret,
                    jumps,
                    remote_sm_bin,
                    hub_enabled,
                    desc,
                    json,
                },
        } => {
            let ssh = build_machine_ssh_endpoint(
                host,
                port,
                user,
                auth_type,
                secret,
                &jumps,
                remote_sm_bin,
            )?;
            return run_machine_join_init(
                &paths,
                name,
                cluster_key_file.as_deref(),
                migrate_package.as_deref(),
                migration_key_file.as_deref(),
                ssh,
                hub_enabled,
                desc,
                json,
            );
        }
        Commands::Sync {
            cmd: Some(SyncCmd::Config(args)),
            ..
        } => {
            return run_sync_config(&paths, *args);
        }
        Commands::Hub {
            cmd: HubCmd::Keygen { token_file },
        } => {
            return run_hub_keygen(&token_file);
        }
        Commands::Hub {
            cmd:
                HubCmd::Run {
                    listen,
                    data_dir,
                    token_file,
                },
        } => {
            return run_hub_run(&listen, &data_dir, &token_file);
        }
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

fn run_hub_keygen(token_file: &Path) -> anyhow::Result<()> {
    if fs_err::symlink_metadata(token_file).is_ok() {
        anyhow::bail!(Error::InvalidInput(format!(
            "hub auth token file already exists: {}",
            token_file.display()
        )));
    }
    if let Some(parent) = token_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs_err::create_dir_all(parent)?;
    }
    let token = HubAuthToken::generate();
    token.write_to_file(token_file)?;
    private_fs().validate_private_regular_file(token_file)?;
    println!("hub auth token file created at {}", token_file.display());
    Ok(())
}

fn run_hub_run(listen: &str, data_dir: &Path, token_file: &Path) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("sm=info".parse().unwrap()),
        )
        .with_writer(std::io::stderr)
        .init();
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(hub::run_hub_server(listen, data_dir, token_file))
}

/// Best-effort nudge to a running local daemon so it refreshes Hub reverse tunnel
/// state immediately after local `sync.json` or `machine.json` changes.
fn notify_running_daemon_refresh(paths: &SmPaths) {
    if std::env::var_os("SM_NO_DAEMON").is_some() {
        return;
    }
    let sock = paths.socket_path();
    if !rpc_client::socket_alive(&sock) {
        return;
    }
    let Ok(token) = auth_tokens::read_human_token(paths) else {
        return;
    };
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return;
    };
    let _ = rt.block_on(async {
        let mut client =
            rpc_client::RpcClient::connect(&sock, Principal::Human, token.as_str()).await?;
        let _: SyncStatusResult = client.call("sync.status", serde_json::json!({})).await?;
        Ok::<(), anyhow::Error>(())
    });
}

fn run_peer_rpc(paths: SmPaths) -> anyhow::Result<()> {
    // peer-rpc speaks single-frame JSON on stdout; keep logs on stderr only.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("sm=warn".parse().unwrap()),
        )
        .with_writer(std::io::stderr)
        .init();
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(peer::run_peer_rpc_stdio(paths))
}

fn build_machine_ssh_endpoint(
    host: Option<String>,
    port: u16,
    user: Option<String>,
    auth_type: Option<AuthTypeArg>,
    secret: Option<String>,
    jumps: &[String],
    remote_sm_bin: Option<String>,
) -> anyhow::Result<Option<MachineSshEndpoint>> {
    let auth = match (auth_type, secret) {
        (Some(t), Some(s)) => Some(t.to_profile_auth(s)),
        (None, None) => None,
        _ => {
            anyhow::bail!(Error::InvalidInput(
                "--auth-type and --secret must be provided together".into()
            ))
        }
    };
    let parsed_jumps: Vec<JumpHop> = jumps
        .iter()
        .map(|s| parse_jump(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!(Error::InvalidInput(format!("--jump parse error: {e}"))))?;

    let Some(host) = host.filter(|s| !s.trim().is_empty()) else {
        if user.is_some() || auth.is_some() || !parsed_jumps.is_empty() || remote_sm_bin.is_some() {
            anyhow::bail!(Error::InvalidInput(
                "--host is required when configuring machine SSH options".into()
            ));
        }
        return Ok(None);
    };
    let user = user.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        anyhow::anyhow!(Error::InvalidInput("--user is required with --host".into()))
    })?;
    let endpoint = MachineSshEndpoint {
        host,
        port,
        user,
        auth,
        jumps: parsed_jumps,
        remote_sm_bin,
    };
    endpoint.validate()?;
    Ok(Some(endpoint))
}

fn write_cluster_key_file(key_file: &Path, key: &str) -> anyhow::Result<()> {
    if fs_err::symlink_metadata(key_file).is_ok() {
        anyhow::bail!(Error::InvalidInput(format!(
            "cluster key file already exists: {}",
            key_file.display()
        )));
    }
    if let Some(parent) = key_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs_err::create_dir_all(parent)?;
    }
    let mut content = Zeroizing::new(key.trim().to_string());
    content.push('\n');
    private_fs().atomic_write_private(key_file, content.as_bytes())?;
    private_fs().validate_private_regular_file(key_file)?;
    Ok(())
}

fn load_cluster_key_for_join(key_file: Option<&Path>) -> anyhow::Result<Zeroizing<String>> {
    if let Some(path) = key_file {
        private_fs().validate_private_regular_file(path)?;
        let raw = Zeroizing::new(fs_err::read_to_string(path)?);
        let trimmed = raw.trim();
        let _ = decode_cluster_key(trimmed)?;
        return Ok(Zeroizing::new(trimmed.to_string()));
    }
    if !io::stdin().is_terminal() {
        anyhow::bail!(Error::InvalidInput(
            "join-init requires --cluster-key-file <0600-file> (or an interactive TTY prompt); never pass cluster keys in argv"
                .into()
        ));
    }
    let entered = Zeroizing::new(rpassword::prompt_password("Cluster key: ")?);
    let trimmed = entered.trim();
    let _ = decode_cluster_key(trimmed)?;
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn run_machine_export_join(
    paths: &SmPaths,
    dest: &Path,
    migration_key_file: Option<&Path>,
    include_audit: bool,
) -> anyhow::Result<()> {
    let (key, generated) = migration_cli::key_for_export(migration_key_file)?;
    let summary = export_join_package(paths, dest, &key, ExportOptions { include_audit })?;
    println!("exported cluster join package {}", dest.display());
    println!(
        "{} bytes written; runtime/session/tokens excluded",
        summary.bytes_written
    );
    print_migration_warnings(&summary.warnings);
    if generated {
        migration_cli::display_generated_key(&key);
    }
    Ok(())
}

fn run_machine_join(
    paths: &SmPaths,
    package: &Path,
    name: String,
    hub_enabled: bool,
    desc: Option<String>,
    migration_key_file: Option<&Path>,
    json: bool,
) -> anyhow::Result<()> {
    let key = migration_cli::key_for_import(migration_key_file)?;
    let (summary, record) = import_join_package(package, paths, &key, &name, hub_enabled, desc)?;
    auth_tokens::ensure_tokens(paths)?;
    notify_running_daemon_refresh(paths);
    if json {
        let res = MachineInitResult {
            machine_id: record.machine_id.clone(),
            name: record.name.clone(),
            platform: record.platform.clone(),
            joined: true,
        };
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "imported cluster join package into {}",
            paths.root().display()
        );
        println!("source platform: {}", summary.source_platform);
        print_migration_warnings(&summary.warnings);
        println!(
            "machine '{}' joined cluster (id={} platform={} hub_enabled={})",
            record.name, record.machine_id, record.platform, record.hub_enabled
        );
        println!(
            "Vault is locked. Run `sm unlock` with the original password or recovery key to start syncing and using secrets."
        );
    }
    Ok(())
}

fn run_machine_keygen_cluster(key_file: &Path) -> anyhow::Result<()> {
    let key = generate_cluster_key();
    write_cluster_key_file(key_file, &key)?;
    println!("cluster key file created at {}", key_file.display());
    Ok(())
}

fn run_machine_export_cluster_key(paths: &SmPaths, key_file: &Path) -> anyhow::Result<()> {
    let identity = LocalMachineIdentity::load(paths)?;
    write_cluster_key_file(key_file, &identity.cluster_key)?;
    println!("cluster key exported to {}", key_file.display());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_machine_join_init(
    paths: &SmPaths,
    name: String,
    cluster_key_file: Option<&Path>,
    migrate_package: Option<&Path>,
    migration_key_file: Option<&Path>,
    ssh: Option<MachineSshEndpoint>,
    hub_enabled: bool,
    desc: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let cluster_key = load_cluster_key_for_join(cluster_key_file)?;

    if let Some(pkg_path) = migrate_package {
        if paths.is_initialized() {
            anyhow::bail!(Error::AlreadyInitialized);
        }
        let mkey = migration_cli::key_for_import(migration_key_file)?;
        let summary = import_package(pkg_path, paths, &mkey)?;
        auth_tokens::ensure_tokens(paths)?;
        if !json {
            println!(
                "imported package-v2 (source platform: {}) into {}",
                summary.source_platform,
                paths.root().display()
            );
            print_migration_warnings(&summary.warnings);
        }
    }

    private_fs().ensure_private_dir(paths.root())?;
    let identity = LocalMachineIdentity::join_cluster(paths, &name, &cluster_key)?;
    let rec = identity.to_machine_record(desc, ssh, hub_enabled)?;
    MachineStore::new(paths.clone()).upsert(rec)?;
    notify_running_daemon_refresh(paths);

    let res = MachineInitResult {
        machine_id: identity.machine_id.clone(),
        name: identity.name.clone(),
        platform: identity.platform.clone(),
        joined: true,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "machine '{}' joined cluster (id={} platform={})",
            res.name, res.machine_id, res.platform
        );
    }
    Ok(())
}

fn opt_string_patch(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn run_sync_config(paths: &SmPaths, u: SyncConfigArgs) -> anyhow::Result<()> {
    let json = u.json;
    let mut cfg = SyncConfig::load(paths)?;
    let mut mutated = false;

    if let Some(v) = u.auto_sync {
        cfg.auto_sync_on_change = v;
        mutated = true;
    }
    if let Some(v) = u.direct_enabled {
        cfg.direct.enabled = v;
        mutated = true;
    }
    if let Some(peers) = u.direct_peers {
        cfg.direct.peers = peers
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        mutated = true;
    }
    if let Some(v) = u.git_enabled {
        cfg.git.enabled = v;
        mutated = true;
    }
    if let Some(v) = u.git_repo_path {
        cfg.git.repo_path = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.git_remote {
        cfg.git.remote = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.git_branch {
        cfg.git.branch = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.s3_enabled {
        cfg.s3.enabled = v;
        mutated = true;
    }
    if let Some(v) = u.s3_endpoint {
        cfg.s3.endpoint = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.s3_region {
        cfg.s3.region = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.s3_bucket {
        cfg.s3.bucket = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.s3_prefix {
        cfg.s3.prefix = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.s3_access_key_secret {
        cfg.s3.access_key_secret = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.s3_secret_key_secret {
        cfg.s3.secret_key_secret = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.s3_path_style {
        cfg.s3.path_style = v;
        mutated = true;
    }
    if let Some(v) = u.hub_enabled {
        cfg.hub.enabled = v;
        mutated = true;
    }
    if let Some(v) = u.hub_url {
        cfg.hub.url = opt_string_patch(v);
        mutated = true;
    }
    if let Some(v) = u.hub_auth_token_secret {
        cfg.hub.auth_token_secret = opt_string_patch(v);
        mutated = true;
    }

    if mutated {
        cfg.save(paths)?;
        notify_running_daemon_refresh(paths);
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&cfg)?);
    } else {
        println!("auto_sync_on_change: {}", cfg.auto_sync_on_change);
        println!(
            "direct: enabled={} peers={}",
            cfg.direct.enabled,
            if cfg.direct.peers.is_empty() {
                "*".to_string()
            } else {
                cfg.direct.peers.join(",")
            }
        );
        println!(
            "git:    enabled={} repo={}",
            cfg.git.enabled,
            cfg.git.repo_path.as_deref().unwrap_or("-")
        );
        println!(
            "s3:     enabled={} endpoint={} bucket={}",
            cfg.s3.enabled,
            cfg.s3.endpoint.as_deref().unwrap_or("-"),
            cfg.s3.bucket.as_deref().unwrap_or("-")
        );
        println!(
            "hub:    enabled={} url={}",
            cfg.hub.enabled,
            cfg.hub.url.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

fn resolve_workspace_add_path(raw: &Path) -> anyhow::Result<PathBuf> {
    if raw.is_absolute() {
        return Ok(fs_err::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf()));
    }
    let abs = std::env::current_dir()?.join(raw);
    Ok(fs_err::canonicalize(&abs).unwrap_or(abs))
}

fn default_workspace_alias(path: &Path) -> anyhow::Result<String> {
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(Error::InvalidInput(
                "unable to infer workspace name from path; pass --name".into()
            ))
        })?;
    Ok(base.to_string())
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
            Commands::Set { name, kind, desc } => {
                let mut value = read_secret_value(kind.into())?;
                let res: SecretSetResult = client
                    .call(
                        "secret.set",
                        serde_json::to_value(SecretSetParams {
                            name: name.clone(),
                            kind: kind.into(),
                            value: std::mem::take(&mut *value),
                            description: desc,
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
                    println!("{:<32} {:<12} DESCRIPTION", "NAME", "KIND");
                    for e in res.entries {
                        println!(
                            "{:<32} {:<12} {}",
                            e.name,
                            e.kind,
                            e.description.as_deref().unwrap_or("-")
                        );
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
                            "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} {:<16} {:<14} DESCRIPTION",
                            "NAME", "ACTION", "HOST", "PORT", "USER", "AUTH", "SECRET/REFS", "VIA"
                        );
                        for p in res.profiles {
                            let via = p.via_machine.as_deref().unwrap_or("-");
                            let desc = p.description.as_deref().unwrap_or("-");
                            if p.action == "config" {
                                let refs = if p.secret_refs.is_empty() {
                                    "-".to_string()
                                } else {
                                    p.secret_refs.join(",")
                                };
                                println!(
                                    "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} {:<16} {:<14} {}",
                                    p.name, p.action, "-", "-", "-", "-", refs, via, desc
                                );
                            } else {
                                println!(
                                    "{:<20} {:<8} {:<18} {:<6} {:<12} {:<12} {:<16} {:<14} {}",
                                    p.name,
                                    p.action,
                                    p.host,
                                    p.port,
                                    p.user,
                                    p.auth_type,
                                    p.secret_ref,
                                    via,
                                    desc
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
                                if let Some(via) = &p.via_machine {
                                    println!("via_machine:{via}");
                                }
                                if let Some(desc) = &p.description {
                                    println!("description:{desc}");
                                }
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
                                if let Some(via) = &p.via_machine {
                                    println!("via_machine:{via}");
                                }
                                if let Some(desc) = &p.description {
                                    println!("description:{desc}");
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
                    desc,
                    via,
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
                        if let Some(d) = desc {
                            v["description"] = serde_json::Value::String(d);
                        }
                        if let Some(vm) = via {
                            v["via_machine"] = serde_json::Value::String(vm);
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
                                description: desc,
                                via_machine: via,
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
                                description: desc,
                                via_machine: via,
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
                via,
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
                        via,
                        forwarded_via: false,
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
                        via,
                        forwarded_via: false,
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
                via,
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
                    via,
                    forwarded_via: false,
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
                via,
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
                    via,
                    forwarded_via: false,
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
            Commands::Workspace { cmd } => match cmd {
                WorkspaceCmd::Add {
                    path,
                    name,
                    mode,
                    desc,
                    overwrite,
                    json,
                } => {
                    let abs_path = resolve_workspace_add_path(&path)?;
                    let alias = match name {
                        Some(n) => n,
                        None => default_workspace_alias(&abs_path)?,
                    };
                    let res: WorkspaceAddResult = client
                        .call(
                            "workspace.add",
                            serde_json::to_value(WorkspaceAddParams {
                                name: alias,
                                path: abs_path.to_string_lossy().into_owned(),
                                mode: mode.into(),
                                description: desc,
                                overwrite,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res.workspace)?);
                    } else {
                        println!(
                            "workspace {} registered ({}) path={}",
                            res.workspace.name, res.workspace.mode, res.workspace.path
                        );
                    }
                }
                WorkspaceCmd::List { machine, json } => {
                    let res: WorkspaceListResult = client
                        .call(
                            "workspace.list",
                            serde_json::to_value(WorkspaceListParams { machine })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.workspaces.is_empty() {
                        println!("(no workspaces)");
                    } else {
                        println!("{:<20} {:<15} {:<36} DESCRIPTION", "NAME", "MODE", "PATH");
                        for w in res.workspaces {
                            println!(
                                "{:<20} {:<15} {:<36} {}",
                                w.name,
                                w.mode,
                                w.path,
                                w.description.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                WorkspaceCmd::Rm { name } => {
                    let _: OkResult = client
                        .call(
                            "workspace.remove",
                            serde_json::to_value(WorkspaceRemoveParams { name: name.clone() })?,
                        )
                        .await?;
                    println!("removed workspace {name}");
                }
            },
            Commands::Machine { cmd } => match cmd {
                MachineCmd::Init {
                    name,
                    host,
                    port,
                    user,
                    auth_type,
                    secret,
                    jumps,
                    remote_sm_bin,
                    hub_enabled,
                    desc,
                    cluster_key_out,
                    json,
                } => {
                    if let Some(ref out_file) = cluster_key_out {
                        if fs_err::symlink_metadata(out_file).is_ok() {
                            anyhow::bail!(Error::InvalidInput(format!(
                                "cluster key file already exists: {}",
                                out_file.display()
                            )));
                        }
                    }
                    let ssh = build_machine_ssh_endpoint(
                        host,
                        port,
                        user,
                        auth_type,
                        secret,
                        &jumps,
                        remote_sm_bin,
                    )?;
                    let res: MachineInitResult = client
                        .call(
                            "machine.init",
                            serde_json::to_value(MachineInitParams {
                                name,
                                cluster_key: None,
                                description: desc,
                                ssh,
                                hub_enabled,
                            })?,
                        )
                        .await?;
                    if let Some(out_file) = cluster_key_out {
                        let identity = LocalMachineIdentity::load(&paths)?;
                        write_cluster_key_file(&out_file, &identity.cluster_key)?;
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "machine '{}' initialized (id={} platform={})",
                            res.name, res.machine_id, res.platform
                        );
                    }
                }
                MachineCmd::Set {
                    name,
                    machine_id,
                    platform,
                    host,
                    port,
                    user,
                    auth_type,
                    secret,
                    jumps,
                    remote_sm_bin,
                    clear_ssh,
                    hub_enabled,
                    desc,
                    json,
                } => {
                    let ssh = build_machine_ssh_endpoint(
                        host,
                        port,
                        user,
                        auth_type,
                        secret,
                        &jumps,
                        remote_sm_bin,
                    )?;
                    let res: MachineSetResult = client
                        .call(
                            "machine.set",
                            serde_json::to_value(MachineSetParams {
                                name,
                                machine_id,
                                platform,
                                description: desc,
                                ssh,
                                clear_ssh,
                                hub_enabled,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res.machine)?);
                    } else {
                        println!(
                            "machine '{}' saved (id={} rev={})",
                            res.machine.name, res.machine.machine_id, res.machine.revision
                        );
                    }
                }
                MachineCmd::List { json } => {
                    let res: MachineListResult =
                        client.call("machine.list", serde_json::json!({})).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.machines.is_empty() {
                        println!("(no managed machines)");
                    } else {
                        println!(
                            "{:<20} {:<10} {:<6} {:<24} DESCRIPTION",
                            "NAME", "PLATFORM", "LOCAL", "SSH"
                        );
                        for m in res.machines {
                            let ssh_summary = match (&m.ssh_user, &m.ssh_host, m.ssh_port) {
                                (Some(u), Some(h), Some(p)) => format!("{u}@{h}:{p}"),
                                _ => "-".to_string(),
                            };
                            println!(
                                "{:<20} {:<10} {:<6} {:<24} {}",
                                m.name,
                                m.platform,
                                if m.is_local { "yes" } else { "no" },
                                ssh_summary,
                                m.description.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                MachineCmd::Rm { selector } => {
                    let _: OkResult = client
                        .call(
                            "machine.delete",
                            serde_json::to_value(MachineDeleteParams {
                                selector: selector.clone(),
                            })?,
                        )
                        .await?;
                    println!("removed machine {selector}");
                }
                MachineCmd::ExportJoin { .. }
                | MachineCmd::Join { .. }
                | MachineCmd::KeygenCluster { .. }
                | MachineCmd::ExportClusterKey { .. }
                | MachineCmd::JoinInit { .. } => unreachable!(),
            },
            Commands::Sync { peer, json, cmd } => match cmd {
                Some(SyncCmd::Status { json: sub_json }) => {
                    let use_json = json || sub_json;
                    let res: SyncStatusResult =
                        client.call("sync.status", serde_json::json!({})).await?;
                    if use_json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "machine:  {} ({})",
                            res.local_machine_name.as_deref().unwrap_or("-"),
                            res.local_machine_id.as_deref().unwrap_or("uninitialized")
                        );
                        println!("peers:    {}", res.peer_count);
                        println!("auto_sync_on_change: {}", res.auto_sync_on_change);
                        println!("direct:   {}", res.direct_enabled);
                        println!("git:      {}", res.git_enabled);
                        println!("s3:       {}", res.s3_enabled);
                        if res.hub_enabled {
                            println!(
                                "hub:      true (url={} tunnel_connected={})",
                                res.hub_url.as_deref().unwrap_or("-"),
                                res.hub_tunnel_connected
                            );
                        } else {
                            println!("hub:      false");
                        }
                    }
                }
                Some(SyncCmd::Config(_)) => unreachable!(),
                None => {
                    let res: SyncRunResult = client
                        .call("sync.run", serde_json::to_value(SyncRunParams { peer })?)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.reports.is_empty() {
                        println!("(no sync backends or peers configured)");
                    } else {
                        for r in &res.reports {
                            if r.ok {
                                let local_n = r
                                    .local_merged
                                    .as_ref()
                                    .map(|s| s.total_changes())
                                    .unwrap_or(0);
                                if r.backend == "direct" {
                                    let remote_n = r
                                        .remote_merged
                                        .as_ref()
                                        .map(|s| s.total_changes())
                                        .unwrap_or(0);
                                    println!(
                                        "[{}] {} ok (local_changes={} remote_changes={})",
                                        r.backend, r.target, local_n, remote_n
                                    );
                                } else {
                                    let pulled = r.pulled_peers.unwrap_or(0);
                                    let pushed = r.pushed.unwrap_or(false);
                                    let bytes = r.bytes_pushed.unwrap_or(0);
                                    if r.pruned_bundles.is_empty() {
                                        println!(
                                            "[{}] {} ok (pulled_peers={} merged_changes={} pushed={} bytes={})",
                                            r.backend, r.target, pulled, local_n, pushed, bytes
                                        );
                                    } else {
                                        println!(
                                            "[{}] {} ok (pulled_peers={} merged_changes={} pushed={} bytes={} pruned={})",
                                            r.backend,
                                            r.target,
                                            pulled,
                                            local_n,
                                            pushed,
                                            bytes,
                                            r.pruned_bundles.len()
                                        );
                                    }
                                }
                            } else {
                                eprintln!(
                                    "[{}] {} failed: {}",
                                    r.backend,
                                    r.target,
                                    r.error.as_deref().unwrap_or("unknown error")
                                );
                            }
                        }
                    }
                    if !res.ok {
                        std::process::exit(1);
                    }
                }
            },
            Commands::Hub {
                cmd: HubCmd::Online { json },
            } => {
                let res: HubOnlineResult =
                    client.call("hub.online", serde_json::json!({})).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else if !res.hub_enabled {
                    println!("(hub backend is not enabled)");
                } else if res.peers.is_empty() {
                    println!(
                        "(no online machines on hub {})",
                        res.hub_url.as_deref().unwrap_or("-")
                    );
                } else {
                    println!(
                        "{:<20} {:<36} {:<10} {:<6} CONNECTED_AT",
                        "NAME", "MACHINE_ID", "PLATFORM", "LOCAL"
                    );
                    for p in res.peers {
                        println!(
                            "{:<20} {:<36} {:<10} {:<6} {}",
                            p.machine_name,
                            p.machine_id,
                            p.platform,
                            if p.is_local { "yes" } else { "no" },
                            p.connected_at
                        );
                    }
                }
            }
            Commands::Hub {
                cmd: HubCmd::Keygen { .. } | HubCmd::Run { .. },
            } => unreachable!(),
            Commands::Init { .. }
            | Commands::Daemon { .. }
            | Commands::Mcp
            | Commands::PeerRpc
            | Commands::Migrate { .. }
            | Commands::Passwd { .. }
            | Commands::Audit { .. } => unreachable!(),
        }
        Ok(())
    })
}

fn run_local(paths: SmPaths, command: Commands) -> anyhow::Result<()> {
    let vault = Vault::new(paths.clone());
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
        Commands::Set { name, kind, desc } => {
            let mut value = read_secret_value(kind.into())?;
            let meta = vault.set_with_description(
                &name,
                kind.into(),
                std::mem::take(&mut *value),
                desc,
            )?;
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
                println!("{:<32} {:<12} {:<36} DESCRIPTION", "NAME", "KIND", "ID");
                for e in entries {
                    println!(
                        "{:<32} {:<12} {:<36} {}",
                        e.name,
                        e.kind,
                        e.id,
                        e.description.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        Commands::Rm { name } => {
            vault.rm(&name)?;
            println!("removed {name}");
        }
        Commands::Workspace { cmd } => {
            let store = WorkspaceStore::new(paths);
            match cmd {
                WorkspaceCmd::Add {
                    path,
                    name,
                    mode,
                    desc,
                    overwrite,
                    json,
                } => {
                    let abs_path = resolve_workspace_add_path(&path)?;
                    let alias = match name {
                        Some(n) => n,
                        None => default_workspace_alias(&abs_path)?,
                    };
                    let entry = if overwrite {
                        store.upsert(&alias, &abs_path, mode.into(), desc)?
                    } else {
                        store.add(&alias, &abs_path, mode.into(), desc)?
                    };
                    if json {
                        println!("{}", serde_json::to_string_pretty(&entry)?);
                    } else {
                        println!(
                            "workspace {} registered ({}) path={}",
                            entry.name, entry.mode, entry.path
                        );
                    }
                }
                WorkspaceCmd::List { machine, json } => {
                    if machine
                        .as_deref()
                        .is_some_and(|m| !m.trim().is_empty() && !m.eq_ignore_ascii_case("local"))
                    {
                        anyhow::bail!(
                            "remote workspace list requires the daemon; unset SM_NO_DAEMON"
                        );
                    }
                    let entries = store.list()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&entries)?);
                    } else if entries.is_empty() {
                        println!("(no workspaces)");
                    } else {
                        println!("{:<20} {:<15} {:<36} DESCRIPTION", "NAME", "MODE", "PATH");
                        for w in entries {
                            println!(
                                "{:<20} {:<15} {:<36} {}",
                                w.name,
                                w.mode,
                                w.path,
                                w.description.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                WorkspaceCmd::Rm { name } => {
                    store.remove(&name)?;
                    println!("removed workspace {name}");
                }
            }
        }
        Commands::Machine { cmd } => match cmd {
            MachineCmd::Init {
                name,
                host,
                port,
                user,
                auth_type,
                secret,
                jumps,
                remote_sm_bin,
                hub_enabled,
                desc,
                cluster_key_out,
                json,
            } => {
                if let Some(ref out_file) = cluster_key_out {
                    if fs_err::symlink_metadata(out_file).is_ok() {
                        anyhow::bail!(Error::InvalidInput(format!(
                            "cluster key file already exists: {}",
                            out_file.display()
                        )));
                    }
                }
                let ssh = build_machine_ssh_endpoint(
                    host,
                    port,
                    user,
                    auth_type,
                    secret,
                    &jumps,
                    remote_sm_bin,
                )?;
                let identity = LocalMachineIdentity::init_cluster(&paths, &name)?;
                let rec = identity.to_machine_record(desc, ssh, hub_enabled)?;
                MachineStore::new(paths.clone()).upsert(rec)?;
                if let Some(out_file) = cluster_key_out {
                    write_cluster_key_file(&out_file, &identity.cluster_key)?;
                }
                let res = MachineInitResult {
                    machine_id: identity.machine_id.clone(),
                    name: identity.name.clone(),
                    platform: identity.platform.clone(),
                    joined: false,
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "machine '{}' initialized (id={} platform={})",
                        res.name, res.machine_id, res.platform
                    );
                }
            }
            MachineCmd::List { json } => {
                let records = MachineStore::new(paths).list()?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&records)?);
                } else if records.is_empty() {
                    println!("(no managed machines)");
                } else {
                    for m in records {
                        println!("{} ({}) platform={}", m.name, m.machine_id, m.platform);
                    }
                }
            }
            MachineCmd::Rm { selector } => {
                MachineStore::new(paths).remove(&selector)?;
                println!("removed machine {selector}");
            }
            MachineCmd::Set { .. } => {
                anyhow::bail!("sm machine set requires the daemon; unset SM_NO_DAEMON");
            }
            MachineCmd::ExportJoin { .. }
            | MachineCmd::Join { .. }
            | MachineCmd::KeygenCluster { .. }
            | MachineCmd::ExportClusterKey { .. }
            | MachineCmd::JoinInit { .. } => unreachable!(),
        },
        Commands::Sync { .. } => {
            anyhow::bail!(
                "sm sync requires the daemon; unset SM_NO_DAEMON or use default RPC path"
            );
        }
        Commands::Hub {
            cmd: HubCmd::Online { .. },
        } => {
            anyhow::bail!(
                "sm hub online requires the daemon; unset SM_NO_DAEMON or use default RPC path"
            );
        }
        Commands::Hub {
            cmd: HubCmd::Keygen { .. } | HubCmd::Run { .. },
        } => unreachable!(),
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
        | Commands::PeerRpc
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
