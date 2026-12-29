//! `sm` CLI — vault + daemon/RPC client + use.run.

mod auth_tokens;
mod completions;
mod daemon;
#[allow(dead_code)]
mod hub;
mod lan;
mod mcp;
mod migration_cli;
mod peer;
mod peer_transfer;
mod platform;
mod rpc_client;
mod skill;
mod tty_prompt;

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use sm_core::migrate::VaultImport;
use sm_core::platform::private_fs;
use sm_core::{
    audit_tail, convert_legacy_v1, decode_base64, decode_cluster_key, derive_cluster_id,
    export_join_package_with_hub_token, export_package, format_ttl_remaining,
    format_ttl_remaining_rfc3339, generate_cluster_key, import_package,
    install_cluster_vault_from_tar_gz, parse_invite_code, split_master_key,
    validate_cluster_import_target, validate_machine_name, validate_machine_selector,
    CapsuleCreateParams, CapsulePrecomputedEmParams, DeviceCapsule, DeviceKeystore, Error,
    ExportOptions, HubAuthToken, JumpHop, LocalBackoff, LocalMachineIdentity, MachineStore,
    MasterKey, MasterWrap, Policy, Profile, ProfileAuth, RecoveryKey, SecretKind, SmPaths,
    SyncConfig, SyncScope, Vault, WorkspaceMode, WorkspaceStore,
};
use sm_rpc::{
    HubOnlineResult, MachineDeleteParams, MachineInitParams, MachineInitResult,
    MachineInviteParams, MachineInviteResult, MachineListResult, MachineSetParams,
    MachineSetResult, NameParams, OfflineUnlockParams, OkResult, PeerExecParams, PeerExecResult,
    PeerTransferParams, PeerTransferResult, Principal, ProfileCloneParams, ProfileGetResult,
    ProfileListResult, ProfileSetParams, ProfileSetResult, RpcError, RpcErrorCode,
    SecretDescribeResult, SecretEnvBinding, SecretListResult, SecretSetParams, SecretSetResult,
    SessionStatusResult, SyncRunParams, SyncRunResult, SyncStatusResult, TransferDirection,
    UseHttpParams, UseHttpResult, UseRunParams, UseRunResult, UseSshAuth, UseSshParams,
    UseSshResult, UseTransferParams, UseTransferResult, WorkspaceAddParams, WorkspaceAddResult,
    WorkspaceEditParams, WorkspaceEditResult, WorkspaceExecParams, WorkspaceExecResult,
    WorkspaceListParams, WorkspaceListResult, WorkspaceLsParams, WorkspaceLsResult,
    WorkspaceReadParams, WorkspaceReadResult, WorkspaceRemoveParams, WorkspaceSearchParams,
    WorkspaceSearchResult, WorkspaceWriteParams, WorkspaceWriteResult,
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
    /// Initialize a new sharded vault under $SM_HOME or ~/.sm
    Init {
        /// Human-friendly name for this machine (defaults to sanitized hostname)
        #[arg(long)]
        name: Option<String>,
        /// Optional zero-trust Hub URL (e.g. smhub://127.0.0.1:8443)
        #[arg(long)]
        hub: Option<String>,
        /// Path to private 0600 Hub auth token file (required when --hub is set)
        #[arg(long = "hub-token-file", short = 'k')]
        hub_token_file: Option<PathBuf>,
        /// Read root password from stdin (first line; allowed ONLY for `init`)
        #[arg(long)]
        password_stdin: bool,
    },
    /// Resume online Hub unlock (offline emergency access requires `sm offline-unlock`)
    Unlock,
    /// Temporarily unlock the daemon in memory for offline emergency access (requires TTY)
    OfflineUnlock {
        /// Duration (default 1h, max 24h; e.g. 30s, 15m, 2h)
        #[arg(
            long = "ttl",
            value_name = "DURATION",
            default_value = "1h",
            value_parser = parse_duration_ms
        )]
        ttl_ms: u64,
    },
    /// Lock vault (zeroize in-memory keys in daemon and stop Hub tunnel)
    Lock,
    /// Recover vault onto a brand-new machine using root password + RecoveryKey (requires TTY)
    DisasterRecover {
        /// Path to vault/ backup directory, $SM_HOME backup directory, or .smpkg v2 archive
        #[arg(long)]
        backup: PathBuf,
        /// Human-friendly name for this recovered machine
        #[arg(long)]
        name: String,
        /// Private 0600 migration key file (required when --backup is a .smpkg archive)
        #[arg(long = "key-file", short = 'k')]
        key_file: Option<PathBuf>,
        /// Optional new Hub URL to re-register S_hub on
        #[arg(long)]
        hub: Option<String>,
        /// Path to private 0600 Hub auth token file (required when --hub is set)
        #[arg(long = "hub-token-file")]
        hub_token_file: Option<PathBuf>,
    },
    /// Inspect or update signed vault policy (mutations require TTY root password)
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Show vault status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Manage secrets (symmetric group matching top-level set/get/list/describe/rm)
    Secret {
        #[command(subcommand)]
        cmd: SecretCmd,
    },
    /// Store or update a secret (value from stdin or prompt; never argv)
    Set(SecretSetArgs),
    /// Get secret plaintext (human only)
    Get(SecretGetArgs),
    /// List secret metadata (no values)
    #[command(visible_alias = "ls")]
    List(SecretListArgs),
    /// Describe one secret's metadata and description (no value)
    #[command(visible_alias = "info")]
    Describe(SecretDescribeArgs),
    /// Remove a secret
    #[command(visible_aliases = ["remove", "delete"])]
    Rm(RemoveNameArgs),
    /// Run a command with secrets injected as environment variables
    Run {
        /// Secret bindings: NAME or NAME=ENV_VAR (ENV defaults from last path segment uppercased)
        #[arg(short = 'w', long = "with", value_name = "NAME[=ENV]")]
        with_secrets: Vec<String>,
        /// Timeout duration (e.g. 500ms, 30s, 2m, 1h; default 60s)
        #[arg(
            short = 't',
            long = "timeout",
            value_name = "DURATION",
            value_parser = parse_duration_ms
        )]
        timeout_ms: Option<u64>,
        /// Working directory
        #[arg(short = 'C', long)]
        cwd: Option<String>,
        /// Emit JSON result
        #[arg(long)]
        json: bool,
        /// Command and args after `--`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
    /// Manage SSH/HTTP/config profiles (no plaintext secrets)
    Profile {
        #[command(subcommand)]
        cmd: ProfileCmd,
    },
    /// Run a remote command over SSH (profile or ad-hoc) or on a managed cluster machine
    Ssh {
        /// Saved profile name or managed machine name/ID (positional or -p/--profile)
        #[arg(value_name = "TARGET")]
        profile_pos: Option<String>,
        /// Saved profile name (flag form)
        #[arg(long = "profile", short = 'p')]
        profile_flag: Option<String>,
        /// Force target to be resolved as a managed cluster machine (`peer.exec`)
        #[arg(long = "machine", conflicts_with_all = ["profile_flag", "host", "via"])]
        machine: bool,
        /// Remote working directory (for managed machine `peer.exec`)
        #[arg(long)]
        cwd: Option<String>,
        /// Ad-hoc host
        #[arg(long)]
        host: Option<String>,
        /// Ad-hoc port (default 22)
        #[arg(long)]
        port: Option<u16>,
        /// Ad-hoc user
        #[arg(long)]
        user: Option<String>,
        /// Auth type for ad-hoc: password | private-key
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        /// Secret name for ad-hoc auth
        #[arg(long)]
        secret: Option<String>,
        /// Timeout duration (e.g. 500ms, 30s, 2m, 1h; default 2m)
        #[arg(
            short = 't',
            long = "timeout",
            value_name = "DURATION",
            value_parser = parse_duration_ms
        )]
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
    /// HTTP request with server-side secret template expansion (curl-style)
    Http {
        /// Request URL (may contain {{secret:name}} placeholders in path/query)
        url: String,
        /// HTTP method (default POST if -d/--data-stdin is given, otherwise GET)
        #[arg(short = 'X', long = "method")]
        method: Option<String>,
        /// Header `Name: Value` (repeatable); value may contain {{secret:name}}
        #[arg(short = 'H', long = "header", value_name = "Name: Value")]
        headers: Vec<String>,
        /// Request body string
        #[arg(short = 'd', long = "data", conflicts_with = "data_stdin")]
        data: Option<String>,
        /// Read request body from stdin
        #[arg(long = "data-stdin", conflicts_with = "data")]
        data_stdin: bool,
        /// Timeout duration (e.g. 500ms, 30s, 2m, 1h; default from policy, usually 30s)
        #[arg(
            short = 't',
            long = "timeout",
            value_name = "DURATION",
            value_parser = parse_duration_ms
        )]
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
    /// Transfer files over SSH (scp-style: source then destination)
    Transfer {
        #[command(subcommand)]
        cmd: TransferCmd,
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
        #[arg(short = 'p', long)]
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
        /// Read current password (line 1) and new password (line 2) from stdin
        #[arg(long)]
        password_stdin: bool,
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
    /// Generate shell completion scripts
    Completions {
        /// Target shell
        #[arg(value_enum)]
        shell: completions::ShellArg,
    },
    /// Install, inspect, or remove the embedded `sm` Agent Skill
    Skill {
        #[command(subcommand)]
        cmd: skill::SkillCmd,
    },
    /// MCP stdio server (agent principal adapter; no secret_get)
    Mcp,
}

#[derive(Args, Debug)]
struct SecretSetArgs {
    /// Secret name (e.g. ssh/prod, api/github)
    name: String,
    /// Secret kind: password | private-key | token | blob
    #[arg(short = 'k', long, value_enum)]
    kind: KindArg,
    /// Optional non-secret description (never store plaintext credentials here)
    #[arg(short = 'd', long = "desc", alias = "description")]
    desc: Option<String>,
    /// Optional TTL duration (e.g. 30s, 15m, 2h, 7d); mutually exclusive with --persist
    #[arg(
        long = "ttl",
        value_name = "DURATION",
        value_parser = parse_duration_ms,
        conflicts_with = "persist"
    )]
    ttl_ms: Option<u64>,
    /// Clear expiration and keep secret permanently (mutually exclusive with --ttl)
    #[arg(long, conflicts_with = "ttl_ms")]
    persist: bool,
    /// Keep secret local to this machine (never synced to cluster peers)
    #[arg(long, conflicts_with = "sync")]
    local: bool,
    /// Mark secret as cluster-synced (mutually exclusive with --local)
    #[arg(long, conflicts_with = "local")]
    sync: bool,
}

#[derive(Args, Debug)]
struct SecretGetArgs {
    /// Secret name
    name: String,
}

#[derive(Args, Debug)]
struct SecretListArgs {
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct SecretDescribeArgs {
    /// Secret name
    name: String,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct RemoveNameArgs {
    /// Item name to remove
    name: String,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    yes: bool,
}

#[derive(Args, Debug)]
struct RemoveSelectorArgs {
    /// Machine name or ID to remove
    selector: String,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    yes: bool,
}

#[derive(Subcommand, Debug)]
enum SecretCmd {
    /// Store or update a secret (value from stdin or prompt; never argv)
    Set(SecretSetArgs),
    /// Get secret plaintext (human only)
    Get(SecretGetArgs),
    /// List secret metadata (no values)
    #[command(visible_alias = "ls")]
    List(SecretListArgs),
    /// Describe one secret's metadata and description (no value)
    #[command(visible_alias = "info")]
    Describe(SecretDescribeArgs),
    /// Remove a secret
    #[command(visible_aliases = ["remove", "delete"])]
    Rm(RemoveNameArgs),
}

#[derive(Args, Debug)]
struct TransferCommonArgs {
    /// Copy directories recursively
    #[arg(short = 'r', long)]
    recursive: bool,
    /// Managed cluster machine name or ID for direct E2EE streaming transfer
    #[arg(short = 'M', long = "machine", conflicts_with_all = ["profile", "host", "via"])]
    machine: Option<String>,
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
    /// Ad-hoc auth type: password | private-key
    #[arg(long, value_enum)]
    auth_type: Option<AuthTypeArg>,
    /// Secret name for ad-hoc authentication
    #[arg(long)]
    secret: Option<String>,
    /// Timeout duration (e.g. 500ms, 30s, 2m, 1h; default 2m)
    #[arg(
        short = 't',
        long = "timeout",
        value_name = "DURATION",
        value_parser = parse_duration_ms
    )]
    timeout_ms: Option<u64>,
    /// Optional managed machine name or ID to relay this file transfer through
    #[arg(long)]
    via: Option<String>,
    /// Emit JSON result
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum TransferCmd {
    /// Upload local path to remote path (`put [OPTIONS] <LOCAL> <REMOTE>`)
    Put {
        #[command(flatten)]
        common: TransferCommonArgs,
        /// Daemon-visible local source path
        local: String,
        /// Remote destination path
        remote: String,
    },
    /// Download remote path to local path (`get [OPTIONS] <REMOTE> <LOCAL>`)
    Get {
        #[command(flatten)]
        common: TransferCommonArgs,
        /// Remote source path
        remote: String,
        /// Daemon-visible local destination path
        local: String,
    },
}

#[derive(Subcommand, Debug)]
enum MigrateCmd {
    /// Create a package-v2 migration key file
    Keygen {
        /// Destination key file (created once, never overwritten)
        path: PathBuf,
    },
    /// Pack vault + config into an authenticated .smpkg (excludes runtime/)
    Export {
        /// Destination package path (e.g. backup.smpkg)
        path: PathBuf,
        /// Read the migration key from a private 0600 file
        #[arg(short = 'k', long = "key-file")]
        key_file: Option<PathBuf>,
        /// Include audit metadata in the encrypted payload
        #[arg(long)]
        include_audit: bool,
    },
    /// Import a package-v2 into empty $SM_HOME (then unlock)
    Import {
        /// Source package path
        path: PathBuf,
        /// Read the migration key from a private 0600 file
        #[arg(short = 'k', long = "key-file")]
        key_file: Option<PathBuf>,
    },
    /// Convert a trusted legacy v1 tar.gz into a new package-v2
    ConvertV1 {
        /// Source legacy v1 tar.gz
        source: PathBuf,
        /// Destination package-v2 path
        destination: PathBuf,
        /// Read the new migration key from a private 0600 file
        #[arg(short = 'k', long = "key-file")]
        key_file: Option<PathBuf>,
        /// Include legacy audit metadata in the encrypted payload
        #[arg(long)]
        include_audit: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ProfileCmd {
    /// List profiles
    #[command(visible_alias = "ls")]
    List {
        #[arg(short = 'a', long)]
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
    /// Create or update a profile from flags or -f/--file JSON
    Set {
        /// Profile name (required unless present in -f/--file)
        name: Option<String>,
        /// Profile action: ssh (default) | config
        #[arg(short = 'a', long)]
        action: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        user: Option<String>,
        /// password | private-key
        #[arg(long, value_enum)]
        auth_type: Option<AuthTypeArg>,
        /// Secret ref name
        #[arg(long)]
        secret: Option<String>,
        /// JSON file with full profile input (SSH or config)
        #[arg(short = 'f', long)]
        file: Option<String>,
        /// Inline JSON for config profile `data` (requires -a config)
        #[arg(long)]
        data: Option<String>,
        /// Jump host: "host=H,port=P,user=U,auth-type=password|private-key,secret=S" (repeatable)
        #[arg(long = "jump")]
        jumps: Vec<String>,
        /// Comma-separated labels for config profiles
        #[arg(long)]
        labels: Option<String>,
        /// Optional non-secret description (never store plaintext credentials here)
        #[arg(short = 'd', long = "desc", alias = "description")]
        desc: Option<String>,
        /// Optional default managed machine to relay requests through
        #[arg(long = "via", alias = "via-machine")]
        via: Option<String>,
        /// Optional TTL duration (e.g. 30s, 15m, 2h, 7d); mutually exclusive with --persist
        #[arg(
            long = "ttl",
            value_name = "DURATION",
            value_parser = parse_duration_ms,
            conflicts_with = "persist"
        )]
        ttl_ms: Option<u64>,
        /// Clear expiration and keep profile permanently (mutually exclusive with --ttl)
        #[arg(long, conflicts_with = "ttl_ms")]
        persist: bool,
        /// Keep profile local to this machine (never synced to cluster peers)
        #[arg(long, conflicts_with = "sync")]
        local: bool,
        /// Mark profile as cluster-synced (mutually exclusive with --local)
        #[arg(long, conflicts_with = "local")]
        sync: bool,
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
    #[command(visible_aliases = ["remove", "delete"])]
    Rm(RemoveNameArgs),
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
        #[arg(short = 'n', long)]
        name: Option<String>,
        /// Sandbox tier: readonly | workspace-dev | full
        #[arg(short = 'm', long, value_enum, default_value_t = WorkspaceModeArg::WorkspaceDev)]
        mode: WorkspaceModeArg,
        /// Optional non-secret description
        #[arg(short = 'd', long = "desc", alias = "description")]
        desc: Option<String>,
        /// Overwrite existing workspace if name already exists
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show details of a single authorized workspace
    Show {
        /// Workspace name
        name: String,
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List authorized workspaces (local or on a remote managed machine)
    #[command(visible_alias = "ls")]
    List {
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove an authorized local workspace
    #[command(visible_aliases = ["remove", "delete"])]
    Rm(RemoveNameArgs),
    /// List files inside an authorized workspace
    Files {
        /// Workspace name
        workspace: String,
        /// Optional relative subdirectory inside the workspace
        path: Option<String>,
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        /// Maximum directory traversal depth
        #[arg(long)]
        max_depth: Option<usize>,
        /// Maximum entries returned
        #[arg(long)]
        max_entries: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Read a text file inside an authorized workspace
    Read {
        /// Workspace name
        workspace: String,
        /// Relative file path inside the workspace
        path: String,
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        /// Optional 1-indexed start line
        #[arg(long)]
        start_line: Option<usize>,
        /// Optional 1-indexed end line
        #[arg(long)]
        end_line: Option<usize>,
        /// Optional maximum bytes returned
        #[arg(long)]
        max_bytes: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Write a text file inside an authorized workspace (body read from stdin)
    Write {
        /// Workspace name
        workspace: String,
        /// Relative file path inside the workspace
        path: String,
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        /// Create missing parent directories
        #[arg(long)]
        create_dirs: bool,
        /// Refuse to overwrite an existing file
        #[arg(long)]
        no_overwrite: bool,
        #[arg(long)]
        json: bool,
    },
    /// Replace exact text inside a file in an authorized workspace
    Edit {
        /// Workspace name
        workspace: String,
        /// Relative file path inside the workspace
        path: String,
        /// Exact text to match
        #[arg(long)]
        old: String,
        /// Replacement text
        #[arg(long)]
        new: String,
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        /// Replace all occurrences instead of requiring a single match
        #[arg(long)]
        replace_all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Search text inside an authorized workspace
    Search {
        /// Workspace name
        workspace: String,
        /// Search query string
        query: String,
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        /// Optional relative subdirectory scope
        #[arg(long)]
        subpath: Option<String>,
        /// Optional glob pattern filter
        #[arg(long)]
        glob: Option<String>,
        /// Optional maximum number of matches
        #[arg(long)]
        max_results: Option<usize>,
        /// Optional context lines around each match
        #[arg(long)]
        context: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Run a sandboxed command inside an authorized workspace
    Exec {
        /// Workspace name
        workspace: String,
        /// Optional managed machine name or ID
        #[arg(short = 'M', long)]
        machine: Option<String>,
        /// Optional relative working directory inside the workspace
        #[arg(long)]
        cwd: Option<String>,
        /// Timeout duration (e.g. 500ms, 30s, 2m, 1h)
        #[arg(
            short = 't',
            long = "timeout",
            value_name = "DURATION",
            value_parser = parse_duration_ms
        )]
        timeout_ms: Option<u64>,
        #[arg(long)]
        json: bool,
        /// Command argv after `--`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum MachineCmd {
    /// Initialize this host as a new managed machine cluster
    Init {
        /// Human-friendly name for this machine
        name: String,
        /// Enable zero-trust Hub connectivity on this machine
        #[arg(long)]
        hub: bool,
        /// Optional non-secret description
        #[arg(short = 'd', long = "desc", alias = "description")]
        desc: Option<String>,
        /// Optionally write the newly generated cluster key to a 0600 file
        #[arg(long)]
        cluster_key_out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Export a single-file encrypted cluster join package (.smpkg) for onboarding a new machine
    Export {
        /// Destination join package path (e.g. join.smpkg)
        package: PathBuf,
        /// Read the migration key from a private 0600 file
        #[arg(short = 'k', long = "key-file")]
        key_file: Option<PathBuf>,
        /// Include audit metadata in the encrypted payload
        #[arg(long)]
        include_audit: bool,
    },
    /// Create a short-lived one-time pairing code (`sm1-XXXX-XXXX-XXXX`) for onboarding a new machine (TTY required)
    Invite {
        /// Pairing code lifetime (e.g. 5m, 10m, 1h; max 1h)
        #[arg(long, default_value = "5m")]
        ttl: String,
        #[arg(long)]
        json: bool,
    },
    /// Join an existing cluster via --code (one-time pairing code), a join package (.smpkg), or --cluster-key-file
    Join {
        /// Human-friendly name for this machine
        name: String,
        /// Join package (.smpkg from `sm machine export`), or seed package when using --cluster-key-file
        #[arg(conflicts_with = "code")]
        package: Option<PathBuf>,
        /// One-time pairing code (`sm1-XXXX-XXXX-XXXX` from `sm machine invite`)
        #[arg(long, conflicts_with_all = ["package", "cluster_key_file"])]
        code: Option<String>,
        /// Read the migration key for <PACKAGE> from a private 0600 file
        #[arg(short = 'k', long = "key-file")]
        key_file: Option<PathBuf>,
        /// Private 0600 file containing the shared cluster key (manual split-key join)
        #[arg(long, conflicts_with = "code")]
        cluster_key_file: Option<PathBuf>,
        /// Enable zero-trust Hub connectivity (or supply HUB_URL when joining with --code across networks)
        #[arg(
            long = "hub",
            num_args = 0..=1,
            default_missing_value = "true",
            value_name = "HUB_URL"
        )]
        hub: Option<String>,
        /// Optional non-secret description for this machine
        #[arg(short = 'd', long = "desc", alias = "description")]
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
        /// Enable Hub connectivity for this machine
        #[arg(long, conflicts_with = "no_hub")]
        hub: bool,
        /// Disable Hub connectivity for this machine
        #[arg(long = "no-hub", conflicts_with = "hub")]
        no_hub: bool,
        /// Optional non-secret description
        #[arg(short = 'd', long = "desc", alias = "description")]
        desc: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show details for a single registered managed machine
    Show {
        /// Machine name or ID
        selector: String,
        #[arg(long)]
        json: bool,
    },
    /// List registered managed machines in the cluster
    #[command(visible_alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a managed machine from the cluster roster (writes tombstone)
    #[command(visible_aliases = ["remove", "delete"])]
    Rm(RemoveSelectorArgs),
    /// Execute a command directly on a managed cluster machine (human-only, argv boundary)
    Exec {
        /// Managed machine name or ID
        machine: String,
        /// Timeout duration (e.g. 500ms, 30s, 2m, 1h; default 2m)
        #[arg(
            short = 't',
            long = "timeout",
            value_name = "DURATION",
            value_parser = parse_duration_ms
        )]
        timeout_ms: Option<u64>,
        /// Remote working directory
        #[arg(long)]
        cwd: Option<String>,
        #[arg(long)]
        json: bool,
        /// Command argv after `--`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
    /// Generate a standalone 256-bit cluster key file (0600, never overwrites)
    Keygen {
        /// Destination key file path
        key_file: PathBuf,
    },
    /// Export this machine's existing cluster key to a private 0600 file
    ExportKey {
        /// Destination key file path
        key_file: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AutoSyncState {
    On,
    Off,
}

#[derive(Subcommand, Debug)]
enum SyncConfigCmd {
    /// Display current local sync configuration
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Enable or disable background auto-sync on local changes
    Auto {
        /// Target state: on | off
        #[arg(value_enum)]
        state: AutoSyncState,
        #[arg(long)]
        json: bool,
    },
    /// Enable or disable LAN encrypted discovery and direct peer sync
    Lan {
        /// Target state: on | off
        #[arg(value_enum)]
        state: AutoSyncState,
        #[arg(long)]
        json: bool,
    },
    /// Configure zero-trust central Hub sync and reverse tunnel backend
    Hub {
        /// Enable Hub backend
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Disable Hub backend
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        /// Hub URL (e.g. smhub://hub.example.com:8443)
        #[arg(long)]
        url: Option<String>,
        /// Vault secret reference name for Hub auth token
        #[arg(long)]
        token_secret: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum SyncCmd {
    /// Show sync backend configuration and peer summary
    Status {
        #[arg(long)]
        json: bool,
    },
    /// View or update local $SM_HOME/sync.json backend configuration
    Config {
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        cmd: Option<SyncConfigCmd>,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyCmd {
    /// Display current vault policy (read-only)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Allow a binary for `sm run` (requires TTY root password and re-signs policy.sig)
    AllowRun {
        binary: String,
        #[arg(long)]
        agent: bool,
    },
    /// Remove a binary from `sm run` allowlist (requires TTY root password and re-signs policy.sig)
    DenyRun {
        binary: String,
        #[arg(long)]
        agent: bool,
    },
    /// Allow a host for `sm http` (requires TTY root password and re-signs policy.sig)
    AllowHost {
        host: String,
        #[arg(long)]
        agent: bool,
    },
    /// Remove a host from `sm http` allowlist (requires TTY root password and re-signs policy.sig)
    DenyHost {
        host: String,
        #[arg(long)]
        agent: bool,
    },
}

#[derive(Subcommand, Debug)]
enum HubCmd {
    /// Generate a 0600 smhub1_ authentication token file (never overwrites)
    Keygen {
        /// Destination token file path
        token_file: PathBuf,
    },
    /// Initialize Hub root trust anchor (hub_state.json + 0600 token file)
    Init {
        /// Directory for Hub state and opaque encrypted sync bundles
        #[arg(long)]
        data_dir: PathBuf,
        /// Optional path to private 0600 Hub auth token file (defaults to <data_dir>/hub.token)
        #[arg(short = 'k', long = "token-file")]
        token_file: Option<PathBuf>,
        /// Read root password from stdin (first line; allowed ONLY for `hub init`)
        #[arg(long)]
        root_password_stdin: bool,
    },
    /// Rebuild/bind this cluster's S_hub share on a freshly initialized Hub (requires TTY)
    Rebuild {
        /// New Hub URL (e.g. smhub://127.0.0.1:8443)
        #[arg(long)]
        hub: String,
        /// Path to private 0600 Hub auth token file for the new Hub
        #[arg(long = "hub-token-file", short = 'k')]
        hub_token_file: PathBuf,
    },
    /// Run the zero-trust central Hub server in foreground
    Run {
        /// TCP listen address (e.g. 0.0.0.0:8443 or 127.0.0.1:8443)
        #[arg(short = 'l', long)]
        listen: String,
        /// Directory for opaque encrypted sync bundles
        #[arg(long)]
        data_dir: PathBuf,
        /// Path to private 0600 Hub auth token file (auto-generated if absent)
        #[arg(short = 'k', long = "token-file")]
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

/// Parse a human-friendly duration string into milliseconds.
///
/// Accepts one or more `<positive-integer><unit>` segments with units `ms`, `s`, `m`, `h`, `d`
/// (e.g. `500ms`, `30s`, `2m`, `1h`, `7d`, `1m30s`). Rejects bare numbers, zero duration, and overflow.
fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration must not be empty (expected e.g. 500ms, 30s, 2m, 1h, 7d)".into());
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total: u64 = 0;
    let mut parsed_any = false;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(format!(
                "invalid duration '{s}': expected integer followed by unit (ms, s, m, h, d)"
            ));
        }
        let value: u64 = s[num_start..i]
            .parse()
            .map_err(|_| format!("duration value overflows u64 in '{s}'"))?;

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult: u64 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "" => {
                return Err(format!(
                    "duration '{s}' is missing a unit (use ms, s, m, h, or d; e.g. 30s, 2m, 7d)"
                ));
            }
            other => {
                return Err(format!(
                    "unknown duration unit '{other}' in '{s}' (supported: ms, s, m, h, d)"
                ));
            }
        };

        let part = value
            .checked_mul(mult)
            .ok_or_else(|| format!("duration overflows u64 in '{s}'"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| format!("duration overflows u64 in '{s}'"))?;
        parsed_any = true;
    }

    if !parsed_any || total == 0 {
        return Err(format!("duration '{s}' must be greater than zero"));
    }
    Ok(total)
}

/// Parse a --jump value: "host=H,port=P,user=U,auth-type=password|private-key,secret=S"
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
        "private-key" => ProfileAuth::PrivateKey { secret },
        other => {
            return Err(anyhow::anyhow!(
                "--jump invalid auth-type '{other}', expected password or private-key"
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

fn confirm_remove(kind_label: &str, target: &str, yes: bool) -> anyhow::Result<bool> {
    if yes || !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Ok(true);
    }
    eprint!("Remove {kind_label} '{target}'? [y/N]: ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim();
    if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
        Ok(true)
    } else {
        println!("Aborted.");
        Ok(false)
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
    match cli.command {
        Commands::Completions { shell } => {
            let cmd = Cli::command();
            let mut stdout = io::stdout().lock();
            completions::write_completions(&cmd, shell, &mut stdout)?;
            return Ok(());
        }
        Commands::Skill { cmd } => {
            return skill::run_skill_cmd(cmd);
        }
        _ => {}
    }

    let paths = SmPaths::resolve()?;

    match cli.command {
        Commands::Completions { .. } | Commands::Skill { .. } => unreachable!(),
        Commands::Daemon { cmd } => return run_daemon_cmd(paths, cmd),
        Commands::Mcp => return run_mcp(paths),
        Commands::Init {
            name,
            hub,
            hub_token_file,
            password_stdin,
        } => {
            return run_init(paths, name, hub, hub_token_file.as_deref(), password_stdin);
        }
        Commands::Get(SecretGetArgs { name })
        | Commands::Secret {
            cmd: SecretCmd::Get(SecretGetArgs { name }),
        } => {
            return run_get_interactive(&paths, &name);
        }
        Commands::OfflineUnlock { ttl_ms } => {
            return run_offline_unlock(&paths, ttl_ms);
        }
        Commands::DisasterRecover {
            backup,
            name,
            key_file,
            hub,
            hub_token_file,
        } => {
            return run_disaster_recover(
                &paths,
                &backup,
                &name,
                key_file.as_deref(),
                hub.as_deref(),
                hub_token_file.as_deref(),
            );
        }
        Commands::Policy { cmd } => {
            return run_policy_cmd(&paths, cmd);
        }
        Commands::Migrate { cmd } => return run_migrate(paths, cmd),
        Commands::Passwd { password_stdin } => return run_passwd(paths, password_stdin),
        Commands::Audit { limit, json } => return run_audit(paths, limit, json),
        Commands::Machine {
            cmd:
                MachineCmd::Export {
                    package,
                    key_file,
                    include_audit,
                },
        } => {
            return run_machine_export_join(&paths, &package, key_file.as_deref(), include_audit);
        }
        Commands::Machine {
            cmd:
                MachineCmd::Join {
                    name,
                    package,
                    code,
                    key_file,
                    cluster_key_file,
                    hub,
                    desc,
                    json,
                },
        } => {
            let (hub_enabled, hub_url_opt) = match hub.as_deref() {
                None => (false, None),
                Some("true") => (true, None),
                Some(url) => (true, Some(url.to_string())),
            };
            return run_machine_join(
                &paths,
                name,
                package.as_deref(),
                code.as_deref(),
                key_file.as_deref(),
                cluster_key_file.as_deref(),
                hub_enabled,
                hub_url_opt.as_deref(),
                desc,
                json,
            );
        }
        Commands::Machine {
            cmd: MachineCmd::Keygen { key_file },
        } => return run_machine_keygen_cluster(&key_file),
        Commands::Machine {
            cmd: MachineCmd::ExportKey { key_file },
        } => return run_machine_export_cluster_key(&paths, &key_file),
        Commands::Sync {
            cmd: Some(SyncCmd::Config { json, cmd }),
            ..
        } => {
            return run_sync_config(&paths, json, cmd);
        }
        Commands::Hub {
            cmd: HubCmd::Keygen { token_file },
        } => {
            return run_hub_keygen(&token_file);
        }
        Commands::Hub {
            cmd:
                HubCmd::Init {
                    data_dir,
                    token_file,
                    root_password_stdin,
                },
        } => {
            return run_hub_init(&data_dir, token_file.as_deref(), root_password_stdin);
        }
        Commands::Hub {
            cmd:
                HubCmd::Rebuild {
                    hub,
                    hub_token_file,
                },
        } => {
            return run_hub_rebuild(&paths, &hub, &hub_token_file);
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
            key_file,
            include_audit,
        } => {
            let (key, generated) = migration_cli::key_for_export(key_file.as_deref())?;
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
        MigrateCmd::Import { path, key_file } => {
            let key = migration_cli::key_for_import(key_file.as_deref())?;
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
            key_file,
            include_audit,
        } => {
            eprintln!(
                "warning: legacy v1 has no package-level authentication; convert only a package from a trusted source"
            );
            let credential = migration_cli::vault_credential()?;
            let (key, generated) = migration_cli::key_for_export(key_file.as_deref())?;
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

fn default_machine_name() -> String {
    let raw = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .unwrap_or_else(|| "local".into());
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim_matches(['-', '_', '.']);
    if trimmed.is_empty() {
        "local".into()
    } else {
        trimmed.to_string()
    }
}

fn run_init(
    paths: SmPaths,
    name: Option<String>,
    hub_url: Option<String>,
    hub_token_file: Option<&Path>,
    password_stdin: bool,
) -> anyhow::Result<()> {
    let machine_name = name.unwrap_or_else(default_machine_name);
    let trimmed_hub_url = hub_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let hub_token = if let Some(ref url) = trimmed_hub_url {
        let Some(token_path) = hub_token_file else {
            anyhow::bail!(Error::InvalidInput(
                "--hub-token-file <0600-path> is required when --hub is specified".into()
            ));
        };
        let _ = hub::parse_hub_addr(url)?;
        Some(HubAuthToken::read_from_file(token_path)?)
    } else {
        None
    };

    let password = Zeroizing::new(resolve_vault_password(
        password_stdin,
        "Root password: ",
        true,
    )?);

    let vault = Vault::new(paths.clone());
    if paths.has_core_files() {
        anyhow::bail!(Error::AlreadyInitialized);
    }

    let master = MasterKey::generate();
    let (s_hub, _s_device_vault) = split_master_key(&master);
    let recovery = RecoveryKey::generate();
    let identity = LocalMachineIdentity::new_cluster(&machine_name)?;

    // When binding to a Hub during init, register S_hub and verify root password BEFORE publishing local files.
    let hub_token_str =
        if let (Some(url), Some(tok)) = (trimmed_hub_url.as_deref(), hub_token.as_ref()) {
            let cluster_key = identity.cluster_key_bytes()?;
            let cluster_id = derive_cluster_id(&cluster_key);
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(hub::hub_register_cluster_share(
                url,
                tok,
                &identity.machine_id,
                &cluster_id,
                &password,
                &s_hub,
            ))?;
            Some(tok.to_token_string())
        } else {
            None
        };

    let outcome = vault.init_sharded_with_precomputed(
        master,
        *s_hub,
        recovery,
        identity,
        &password,
        trimmed_hub_url.as_deref(),
        hub_token_str.as_deref().map(String::as_str),
    )?;
    auth_tokens::ensure_tokens(&paths)?;

    println!("Vault initialized at {}", vault.paths().root().display());
    println!(
        "Machine: {} (id={})",
        outcome.machine_name, outcome.machine_id
    );
    if let Some(url) = trimmed_hub_url {
        println!("Hub trust anchor registered at {url}");
    } else {
        println!("Local mode initialized (bind to a Hub later with `sm hub rebuild`).");
    }
    println!();
    println!("=== RECOVERY KEY (save offline; shown only once) ===");
    println!("{}", outcome.recovery_key);
    println!("====================================================");
    println!();
    println!("No plaintext session file was written to disk.");
    Ok(())
}

/// Verify root password against Hub (when enabled & reachable) for authoritative
/// server-side rate-limiting; fall back to local backoff if Hub is unreachable.
/// Then decrypt `device_capsule.json -> emergency_slot` using BOTH `root_password`
/// and local keystore `K_keychain`.
fn open_emergency_capsule_verified(
    paths: &SmPaths,
    root_password: &str,
) -> anyhow::Result<(
    sm_core::EmergencySlotPayload,
    DeviceCapsule,
    Zeroizing<[u8; 32]>,
)> {
    let capsule = DeviceCapsule::load(paths)?;
    let k_keychain = DeviceKeystore::get(&capsule.machine_id)?;

    let mut verified_online = false;
    if let Ok(sync_cfg) = SyncConfig::load(paths) {
        if sync_cfg.hub.enabled {
            if let Ok(online) = capsule.unlock_online(&k_keychain) {
                let hub_url = sync_cfg
                    .hub
                    .url
                    .as_deref()
                    .or(online.hub_url.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let token_opt = online
                    .hub_token
                    .as_deref()
                    .and_then(|s| HubAuthToken::parse(s.trim()).ok());
                if let (Some(url), Some(tok)) = (hub_url, token_opt) {
                    if let Ok(identity) = LocalMachineIdentity::load(paths) {
                        if let Ok(cluster_key) = identity.cluster_key_bytes() {
                            let cluster_id = derive_cluster_id(&cluster_key);
                            let rt = tokio::runtime::Runtime::new()?;
                            match rt.block_on(hub::hub_verify_root_password(
                                url,
                                &tok,
                                &identity.machine_id,
                                &cluster_id,
                                root_password,
                            )) {
                                Ok(()) => {
                                    verified_online = true;
                                }
                                Err(err) => {
                                    if matches!(
                                        err.downcast_ref::<hub::HubClientError>(),
                                        Some(
                                            hub::HubClientError::AuthFailed(_)
                                                | hub::HubClientError::MachineRevoked(_)
                                        )
                                    ) {
                                        let _ = LocalBackoff::record_failure(paths);
                                        anyhow::bail!(err);
                                    }
                                    // Hub unreachable -> fall back to local backoff check.
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !verified_online {
        LocalBackoff::check_allowed(paths)?;
    }

    match capsule.unlock_emergency(root_password, &k_keychain) {
        Ok(em) => {
            let _ = LocalBackoff::record_success(paths);
            Ok((em, capsule, k_keychain))
        }
        Err(_) => {
            let _ = LocalBackoff::record_failure(paths);
            anyhow::bail!(Error::UnlockFailed);
        }
    }
}

fn run_get_interactive(paths: &SmPaths, name: &str) -> anyhow::Result<()> {
    // Strictly require a real interactive terminal (/dev/tty); zero env/stdin backdoors.
    let root_password = tty_prompt::prompt_root_password_tty("Root password: ")?;
    let (em, _capsule, _k_keychain) = open_emergency_capsule_verified(paths, &root_password)?;
    let master = em.master_key()?;
    let vault = Vault::new(paths.clone());
    let payload = vault.get_with_master(&master, name)?;
    print!("{}", payload.value());
    if io::stdout().is_terminal() {
        println!();
    }
    Ok(())
}

fn run_offline_unlock(paths: &SmPaths, ttl_ms: u64) -> anyhow::Result<()> {
    const MAX_OFFLINE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
    if ttl_ms == 0 || ttl_ms > MAX_OFFLINE_TTL_MS {
        anyhow::bail!(Error::InvalidInput(
            "offline unlock --ttl must be between 1ms and 24h".into()
        ));
    }
    let root_password = tty_prompt::prompt_root_password_tty("Root password: ")?;
    daemon::ensure_daemon_running(paths)?;
    let token = auth_tokens::read_human_token(paths)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let mut client =
            rpc_client::RpcClient::connect(&paths.socket_path(), Principal::Human, token.as_str())
                .await?;
        let _: OkResult = client
            .call(
                "session.offline_unlock",
                serde_json::to_value(OfflineUnlockParams {
                    root_password: root_password.to_string(),
                    ttl_ms,
                })?,
            )
            .await?;
        Ok::<(), anyhow::Error>(())
    })?;
    println!(
        "Offline emergency session unlocked in daemon memory for {}s (auto-zeroizes on expiry or `sm lock`).",
        ttl_ms.div_ceil(1000)
    );
    Ok(())
}

fn run_hub_init(
    data_dir: &Path,
    token_file: Option<&Path>,
    root_password_stdin: bool,
) -> anyhow::Result<()> {
    let resolved_token = token_file
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.join("hub.token"));
    let root_password = if root_password_stdin {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let s = read_line_trimmed(&mut lock)?.unwrap_or_default();
        if s.is_empty() {
            anyhow::bail!(Error::InvalidInput(
                "root password from stdin must not be empty".into()
            ));
        }
        Zeroizing::new(s)
    } else {
        tty_prompt::prompt_confirmed_root_password_tty("Hub root password: ")?
    };

    let created = hub::init_hub_state(data_dir, &resolved_token, &root_password)?;
    println!("Hub initialized at {}", data_dir.display());
    if created {
        println!(
            "Generated 0600 auth token file at {}",
            resolved_token.display()
        );
    } else {
        println!(
            "Reused existing auth token file at {}",
            resolved_token.display()
        );
    }
    Ok(())
}

fn run_hub_rebuild(paths: &SmPaths, hub_url: &str, hub_token_file: &Path) -> anyhow::Result<()> {
    let _ = hub::parse_hub_addr(hub_url)?;
    let new_token = HubAuthToken::read_from_file(hub_token_file)?;
    let root_password = tty_prompt::prompt_root_password_tty("Root password: ")?;
    let (em, capsule, k_keychain) = open_emergency_capsule_verified(paths, &root_password)?;
    let s_hub = em.s_hub_bytes()?;
    let cluster_key = decode_cluster_key(&em.cluster_key)?;
    let cluster_id = derive_cluster_id(&cluster_key);

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(hub::hub_register_cluster_share(
        hub_url,
        &new_token,
        &capsule.machine_id,
        &cluster_id,
        &root_password,
        &s_hub,
    ))?;

    let token_str = new_token.to_token_string();
    let (updated_capsule, _) = capsule.with_updated_hub_binding(
        &root_password,
        &k_keychain,
        Some(hub_url),
        Some(token_str.as_str()),
    )?;
    updated_capsule.save(paths)?;

    let mut sync_cfg = SyncConfig::load(paths)?;
    sync_cfg.hub.enabled = true;
    sync_cfg.hub.url = Some(hub_url.to_string());
    sync_cfg.hub.auth_token_secret = None;
    sync_cfg.save(paths)?;

    let mach_store = MachineStore::new(paths.clone());
    if let Ok(mut rec) = mach_store.get_by_id(&capsule.machine_id) {
        rec.hub_enabled = true;
        let _ = mach_store.upsert(rec);
    }

    notify_running_daemon_refresh(paths);
    println!("Hub trust anchor rebuilt and registered at {hub_url}");
    Ok(())
}

fn copy_dir_recursive_private(src: &Path, dst: &Path) -> anyhow::Result<()> {
    private_fs().ensure_private_dir(dst)?;
    for entry in fs_err::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let meta = fs_err::symlink_metadata(&from)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let to = dst.join(entry.file_name());
        if meta.file_type().is_dir() {
            copy_dir_recursive_private(&from, &to)?;
        } else if meta.file_type().is_file() {
            let bytes = fs_err::read(&from)?;
            private_fs().atomic_write_private(&to, &bytes)?;
        }
    }
    Ok(())
}

/// Persist a new device key only once the complete vault is ready. If the
/// final rename fails, roll back the key belonging to this fresh machine.
fn publish_bound_vault(
    pending: VaultImport<'_>,
    machine_id: &str,
    key: &[u8; sm_core::DEVICE_KEY_LEN],
) -> anyhow::Result<()> {
    DeviceKeystore::set(machine_id, key)?;
    if let Err(error) = pending.publish() {
        let _ = DeviceKeystore::delete(machine_id);
        return Err(error.into());
    }
    Ok(())
}

fn run_disaster_recover(
    target: &SmPaths,
    backup: &Path,
    machine_name: &str,
    key_file: Option<&Path>,
    hub_url: Option<&str>,
    hub_token_file: Option<&Path>,
) -> anyhow::Result<()> {
    validate_cluster_import_target(target)?;
    validate_machine_name(machine_name)?;
    let hub_token = if let Some(url) = hub_url {
        let _ = hub::parse_hub_addr(url)?;
        let Some(token_path) = hub_token_file else {
            anyhow::bail!(Error::InvalidInput(
                "--hub-token-file <0600-path> is required when --hub is specified".into()
            ));
        };
        Some(HubAuthToken::read_from_file(token_path)?)
    } else {
        None
    };

    let root_password = tty_prompt::prompt_root_password_tty("Root password: ")?;
    let recovery_raw = tty_prompt::prompt_recovery_key_tty("Recovery key: ")?;
    let recovery = RecoveryKey::from_base32(&recovery_raw)?;

    let is_pkg = backup.is_file()
        || backup
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("smpkg"));

    let pending = VaultImport::new(target)?;
    let paths = &pending.paths();
    if is_pkg {
        let mig_key = migration_cli::key_for_import(key_file)?;
        pending.unpack_package(backup, &mig_key)?;
    } else {
        let vault_src = if backup.join("vault").join("master.wrap").is_file() {
            backup.join("vault")
        } else if backup.join("master.wrap").is_file() {
            backup.to_path_buf()
        } else {
            anyhow::bail!(Error::InvalidInput(format!(
                "backup path '{}' does not contain master.wrap or vault/master.wrap",
                backup.display()
            )));
        };
        copy_dir_recursive_private(&vault_src, &paths.vault_dir())?;
        private_fs().ensure_private_dir(&paths.runtime_dir())?;
        let config_src = backup.join("config.toml");
        if config_src.is_file() {
            let bytes = fs_err::read(&config_src)?;
            private_fs().atomic_write_private(&paths.config_toml(), &bytes)?;
        } else {
            private_fs()
                .atomic_write_private(&paths.config_toml(), b"format_version = 2\n# sm config\n")?;
        }
        pending.validate_snapshot()?;
    }

    let wrap_bytes = fs_err::read(paths.master_wrap())?;
    let wrap: MasterWrap = serde_json::from_slice(&wrap_bytes)?;
    let disaster = wrap.unlock_disaster(&root_password, &recovery)?;
    let master = disaster.master_key()?;
    let s_hub = disaster.s_hub_bytes()?;
    let cluster_key = disaster
        .cluster_key
        .clone()
        .unwrap_or_else(|| generate_cluster_key().to_string());
    let mut s_device_vault = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        s_device_vault[i] = master.as_bytes()[i] ^ s_hub[i];
    }

    let identity = LocalMachineIdentity::for_cluster(machine_name, &cluster_key)?;

    let hub_token_str = hub_token.as_ref().map(HubAuthToken::to_token_string);
    let k_keychain = DeviceKeystore::generate_key();
    let capsule = DeviceCapsule::create(CapsuleCreateParams {
        machine_id: &identity.machine_id,
        master: &master,
        s_hub: &s_hub,
        s_device_vault: &s_device_vault,
        cluster_key: &identity.cluster_key,
        root_password: &root_password,
        k_keychain: &k_keychain,
        hub_token: hub_token_str.as_deref().map(String::as_str),
        hub_url,
    })?;
    capsule.save(paths)?;
    identity.save(paths)?;
    let hub_enabled = hub_url.is_some();
    let rec = identity.to_machine_record(Some("Disaster recovered".into()), hub_enabled)?;
    MachineStore::new(paths.clone()).upsert(rec)?;

    let mut sync_cfg = SyncConfig::default();
    if let Some(url) = hub_url {
        sync_cfg.hub.enabled = true;
        sync_cfg.hub.url = Some(url.to_string());
        sync_cfg.hub.auth_token_secret = None;
    }
    sync_cfg.save(paths)?;

    // Ensure policy.sig exists and matches the recovered master key if absent (never overwrite tampered sig).
    if !paths.policy_sig().exists() && paths.policy_json().exists() {
        let policy_bytes = fs_err::read(paths.policy_json())?;
        Policy::write_raw_signed(paths, &master, &policy_bytes)?;
    }
    Policy::load_verified(paths, &master)?;
    auth_tokens::ensure_tokens(paths)?;
    if let (Some(url), Some(tok)) = (hub_url, hub_token.as_ref()) {
        let ck_bytes = identity.cluster_key_bytes()?;
        let cluster_id = derive_cluster_id(&ck_bytes);
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(hub::hub_register_cluster_share(
            url,
            tok,
            &identity.machine_id,
            &cluster_id,
            &root_password,
            &s_hub,
        ))?;
    }
    publish_bound_vault(pending, &identity.machine_id, &k_keychain)?;
    println!(
        "Disaster recovery complete at {} (machine='{}', id={})",
        target.root().display(),
        identity.name,
        identity.machine_id
    );
    Ok(())
}

fn run_policy_cmd(paths: &SmPaths, cmd: PolicyCmd) -> anyhow::Result<()> {
    match cmd {
        PolicyCmd::List { json } => {
            let policy = Policy::load(paths)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&policy)?);
            } else {
                println!("run.human_allow_all:       {}", policy.run.human_allow_all);
                println!(
                    "run.human_allowed_binaries: {:?}",
                    policy.run.human_allowed_binaries
                );
                println!(
                    "run.agent_allowed_binaries: {:?}",
                    policy.run.agent_allowed_binaries
                );
                println!("http.human_allow_all:      {}", policy.http.human_allow_all);
                println!(
                    "http.human_allowed_hosts:  {:?}",
                    policy.http.human_allowed_hosts
                );
                println!(
                    "http.agent_allow_localhost: {}",
                    policy.http.agent_allow_localhost
                );
                println!(
                    "http.agent_allowed_hosts:  {:?}",
                    policy.http.agent_allowed_hosts
                );
            }
            Ok(())
        }
        PolicyCmd::AllowRun { binary, agent } => {
            mutate_signed_policy(paths, |policy| {
                let target = if agent {
                    &mut policy.run.agent_allowed_binaries
                } else {
                    &mut policy.run.human_allowed_binaries
                };
                if !target.iter().any(|b| b == &binary) {
                    target.push(binary.clone());
                }
            })?;
            println!(
                "Allowed '{}' for {} `sm run` and re-signed policy.sig",
                binary,
                if agent { "agent" } else { "human" }
            );
            Ok(())
        }
        PolicyCmd::DenyRun { binary, agent } => {
            mutate_signed_policy(paths, |policy| {
                let target = if agent {
                    &mut policy.run.agent_allowed_binaries
                } else {
                    &mut policy.run.human_allowed_binaries
                };
                target.retain(|b| b != &binary);
            })?;
            println!(
                "Removed '{}' from {} `sm run` allowlist and re-signed policy.sig",
                binary,
                if agent { "agent" } else { "human" }
            );
            Ok(())
        }
        PolicyCmd::AllowHost { host, agent } => {
            mutate_signed_policy(paths, |policy| {
                let target = if agent {
                    &mut policy.http.agent_allowed_hosts
                } else {
                    &mut policy.http.human_allowed_hosts
                };
                if !target.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                    target.push(host.clone());
                }
            })?;
            println!(
                "Allowed host '{}' for {} `sm http` and re-signed policy.sig",
                host,
                if agent { "agent" } else { "human" }
            );
            Ok(())
        }
        PolicyCmd::DenyHost { host, agent } => {
            mutate_signed_policy(paths, |policy| {
                let target = if agent {
                    &mut policy.http.agent_allowed_hosts
                } else {
                    &mut policy.http.human_allowed_hosts
                };
                target.retain(|h| !h.eq_ignore_ascii_case(&host));
            })?;
            println!(
                "Removed host '{}' from {} `sm http` allowlist and re-signed policy.sig",
                host,
                if agent { "agent" } else { "human" }
            );
            Ok(())
        }
    }
}

fn mutate_signed_policy<F>(paths: &SmPaths, mutate: F) -> anyhow::Result<()>
where
    F: FnOnce(&mut Policy),
{
    let root_password = tty_prompt::prompt_root_password_tty("Root password: ")?;
    let (em, _capsule, _k_keychain) = open_emergency_capsule_verified(paths, &root_password)?;
    let master = em.master_key()?;
    // Fail closed if existing policy.json was tampered with before mutation!
    let mut policy = Policy::load_verified(paths, &master)?;
    mutate(&mut policy);
    Policy::write_signed(paths, &master, &policy)?;
    Ok(())
}

fn run_passwd(paths: SmPaths, _password_stdin: bool) -> anyhow::Result<()> {
    let current = tty_prompt::prompt_root_password_tty("Current root password: ")?;
    let recovery_raw = tty_prompt::prompt_recovery_key_tty("Recovery key: ")?;
    let recovery = RecoveryKey::from_base32(&recovery_raw)?;
    let new_pw = tty_prompt::prompt_confirmed_root_password_tty("New root password: ")?;
    let vault = Vault::new(paths);
    vault.change_password_v2(&current, &recovery, &new_pw)?;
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
            "manual join requires --cluster-key-file <0600-file> (or an interactive TTY prompt); never pass cluster keys in argv"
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
    key_file: Option<&Path>,
    include_audit: bool,
) -> anyhow::Result<()> {
    let (key, generated) = migration_cli::key_for_export(key_file)?;
    // Extract hub_token from local online_slot (if present) so the encrypted join
    // package lets the new machine seal it into its own device_capsule.json.
    // Never exports device_capsule.json itself or K_keychain.
    let hub_token = DeviceCapsule::load_optional(paths)
        .ok()
        .flatten()
        .and_then(|cap| {
            let k = DeviceKeystore::get(&cap.machine_id).ok()?;
            cap.unlock_online(&k).ok()?.hub_token.clone()
        });
    let summary = export_join_package_with_hub_token(
        paths,
        dest,
        &key,
        ExportOptions { include_audit },
        hub_token,
    )?;
    println!("exported cluster join package {}", dest.display());
    println!(
        "{} bytes written; runtime/session/tokens/device_capsule excluded",
        summary.bytes_written
    );
    print_migration_warnings(&summary.warnings);
    if generated {
        migration_cli::display_generated_key(&key);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_machine_join(
    paths: &SmPaths,
    name: String,
    package: Option<&Path>,
    code: Option<&str>,
    key_file: Option<&Path>,
    cluster_key_file: Option<&Path>,
    hub_enabled: bool,
    hub_url_arg: Option<&str>,
    desc: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    if let Some(raw_code) = code {
        if package.is_some() || cluster_key_file.is_some() {
            anyhow::bail!(Error::InvalidInput(
                "--code cannot be combined with <PACKAGE> or --cluster-key-file".into()
            ));
        }
        return run_machine_join_with_code(paths, name, raw_code, hub_url_arg, desc, json);
    }

    if let Some(ck_file) = cluster_key_file {
        let cluster_key = load_cluster_key_for_join(Some(ck_file))?;
        let register = |stage: &SmPaths| -> anyhow::Result<LocalMachineIdentity> {
            private_fs().ensure_private_dir(stage.root())?;
            let identity = LocalMachineIdentity::join_cluster(stage, &name, &cluster_key)?;
            let rec = identity.to_machine_record(desc, hub_enabled)?;
            MachineStore::new(stage.clone()).upsert(rec)?;
            Ok(identity)
        };
        let identity = if let Some(pkg_path) = package {
            let mkey = migration_cli::key_for_import(key_file)?;
            let pending = VaultImport::new(paths)?;
            let summary = pending.unpack_package(pkg_path, &mkey)?;
            pending.retain_cluster_items()?;
            let stage = pending.paths();
            auth_tokens::ensure_tokens(&stage)?;
            let identity = register(&stage)?;
            pending.publish()?;
            if !json {
                println!(
                    "imported package-v2 (source platform: {}) into {}",
                    summary.source_platform,
                    paths.root().display()
                );
                print_migration_warnings(&summary.warnings);
            }
            identity
        } else {
            register(paths)?
        };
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
        return Ok(());
    }

    let Some(pkg_path) = package else {
        anyhow::bail!(Error::InvalidInput(
            "machine join requires --code <CODE>, <PACKAGE> (from `sm machine export`), or --cluster-key-file <0600-file>"
                .into()
        ));
    };
    let key = migration_cli::key_for_import(key_file)?;
    // Require real TTY credentials to unwrap disaster_slot and bind a fresh local K_keychain + device_capsule.json.
    let root_password = tty_prompt::prompt_root_password_tty("Root password: ")?;
    let recovery_raw = tty_prompt::prompt_recovery_key_tty("Recovery key: ")?;
    let recovery = RecoveryKey::from_base32(&recovery_raw)?;

    let pending = VaultImport::new(paths)?;
    let summary = pending.unpack_package(pkg_path, &key)?;
    let (record, hub_token) = pending.prepare_join(&name, hub_enabled, desc)?;
    let staged = &pending.paths();

    let wrap_bytes = fs_err::read(staged.master_wrap())?;
    let wrap: MasterWrap = serde_json::from_slice(&wrap_bytes)?;
    let disaster = wrap.unlock_disaster(&root_password, &recovery)?;
    let master = disaster.master_key()?;
    let s_hub = disaster.s_hub_bytes()?;
    let mut s_device_vault = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        s_device_vault[i] = master.as_bytes()[i] ^ s_hub[i];
    }
    let identity = LocalMachineIdentity::load(staged)?;
    let sync_cfg = SyncConfig::load(staged)?;
    let k_keychain = DeviceKeystore::generate_key();
    let capsule = DeviceCapsule::create(CapsuleCreateParams {
        machine_id: &identity.machine_id,
        master: &master,
        s_hub: &s_hub,
        s_device_vault: &s_device_vault,
        cluster_key: &identity.cluster_key,
        root_password: &root_password,
        k_keychain: &k_keychain,
        hub_token: hub_token.as_deref().map(String::as_str),
        hub_url: sync_cfg.hub.url.as_deref(),
    })?;
    capsule.save(staged)?;
    if staged.policy_sig().exists() {
        Policy::load_verified(staged, &master)?;
    }
    auth_tokens::ensure_tokens(staged)?;
    publish_bound_vault(pending, &identity.machine_id, &k_keychain)?;
    notify_running_daemon_refresh(paths);
    // A package join has no existing daemon on a fresh machine. Start it
    // after publishing the vault so the first connection announces this node.
    if sync_cfg.hub.enabled
        && sync_cfg.auto_sync_on_change
        && std::env::var_os("SM_NO_DAEMON").is_none()
        && daemon::ensure_daemon_running(paths).is_err()
    {
        eprintln!("Cluster joined. Run `sm daemon start` to resume automatic sync.");
    }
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
        println!("Fresh device keystore binding created.");
    }
    Ok(())
}

fn run_machine_join_with_code(
    paths: &SmPaths,
    name: String,
    raw_code: &str,
    hub_url_arg: Option<&str>,
    desc: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    validate_machine_name(&name)?;
    let (invite_id, secret_code) = parse_invite_code(raw_code)?;
    // Pre-validate empty target BEFORE consuming the single-use invite code.
    validate_cluster_import_target(paths)?;

    let rt = tokio::runtime::Runtime::new()?;
    let payload = rt.block_on(async {
        let lan_hit = lan::discover_invite_on_lan(&invite_id, lan::LAN_INVITE_DISCOVER_TIMEOUT)
            .await;
        if let Some(peer_addr) = lan_hit {
            match lan::join_via_lan_tcp(peer_addr, &invite_id, secret_code.as_str()).await {
                Ok(p) => return Ok(p),
                Err(lan_err) => {
                    if let Some(hub_url) = hub_url_arg {
                        tracing::debug!(
                            error = %lan_err,
                            "LAN invite join failed; falling back to Hub relay"
                        );
                        return hub::invite_exchange_via_hub(hub_url, &invite_id, secret_code.as_str())
                            .await;
                    }
                    return Err(lan_err);
                }
            }
        }
        if let Some(hub_url) = hub_url_arg {
            return hub::invite_exchange_via_hub(hub_url, &invite_id, secret_code.as_str()).await;
        }
        anyhow::bail!(
            "pairing code '{invite_id}' was not found on the local LAN; pass --hub <HUB_URL> to join across networks"
        )
    })?;
    drop(secret_code);

    let s_hub_raw =
        Zeroizing::new(decode_base64(&payload.s_hub_b64).map_err(|e| anyhow::anyhow!(e))?);
    let s_dv_raw =
        Zeroizing::new(decode_base64(&payload.s_device_vault_b64).map_err(|e| anyhow::anyhow!(e))?);
    let em_pw_raw =
        Zeroizing::new(decode_base64(&payload.argon_em_out_b64).map_err(|e| anyhow::anyhow!(e))?);
    if s_hub_raw.len() != 32 || s_dv_raw.len() != 32 || em_pw_raw.len() != 32 {
        anyhow::bail!("invalid key material length in invite payload");
    }
    let mut s_hub = Zeroizing::new([0u8; 32]);
    let mut s_device_vault = Zeroizing::new([0u8; 32]);
    let mut em_pw_key = Zeroizing::new([0u8; 32]);
    s_hub.copy_from_slice(&s_hub_raw);
    s_device_vault.copy_from_slice(&s_dv_raw);
    em_pw_key.copy_from_slice(&em_pw_raw);
    let master = sm_core::combine_master_shares(&s_hub, &s_device_vault);
    let tar_gz = decode_base64(&payload.vault_files_tar_gz_b64).map_err(|e| anyhow::anyhow!(e))?;

    let identity = LocalMachineIdentity::for_cluster(&name, &payload.cluster_key)?;
    let effective_hub_url = hub_url_arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| payload.hub_url.clone());
    let has_hub = effective_hub_url.is_some() && payload.hub_token.is_some();
    let sync_cfg = SyncConfig {
        format_version: sm_core::SYNC_CONFIG_FORMAT_VERSION,
        auto_sync_on_change: true,
        lan_enabled: payload.lan_enabled,
        hub: sm_core::HubSyncConfig {
            enabled: has_hub,
            url: effective_hub_url.clone(),
            auth_token_secret: None,
        },
    };
    let record = identity.to_machine_record(desc, has_hub)?;

    let k_keychain = DeviceKeystore::generate_and_store(&identity.machine_id)?;
    let capsule_res = DeviceCapsule::create_with_precomputed_em_kdf(CapsulePrecomputedEmParams {
        machine_id: &identity.machine_id,
        master: &master,
        s_hub: &s_hub,
        s_device_vault: &s_device_vault,
        cluster_key: &identity.cluster_key,
        em_kdf: payload.argon_em_kdf.clone(),
        em_pw_key: &em_pw_key,
        k_keychain: &k_keychain,
        hub_token: payload.hub_token.as_deref(),
        hub_url: effective_hub_url.as_deref(),
    });
    let capsule = match capsule_res {
        Ok(c) => c,
        Err(e) => {
            let _ = DeviceKeystore::delete(&identity.machine_id);
            return Err(e.into());
        }
    };
    if let Err(e) = install_cluster_vault_from_tar_gz(
        &tar_gz,
        paths,
        &identity,
        &sync_cfg,
        record.clone(),
        &capsule,
    ) {
        let _ = DeviceKeystore::delete(&identity.machine_id);
        return Err(e.into());
    }
    drop(payload);
    auth_tokens::ensure_tokens(paths)?;

    // Start/refresh local daemon and immediately sync roster so both sides see each other online.
    if std::env::var_os("SM_NO_DAEMON").is_none() {
        let _ = daemon::ensure_daemon_running(paths);
        if let Ok(token) = auth_tokens::read_human_token(paths) {
            let sock = paths.socket_path();
            let _ = rt.block_on(async {
                let mut client =
                    rpc_client::RpcClient::connect(&sock, Principal::Human, token.as_str()).await?;
                let _: SyncRunResult = client.call("sync.run", serde_json::json!({})).await?;
                Ok::<(), anyhow::Error>(())
            });
        }
    }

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
            "machine '{}' joined cluster via pairing code (id={} platform={} hub_enabled={})",
            record.name, record.machine_id, record.platform, record.hub_enabled
        );
        println!("Fresh device keystore binding created.");
    }
    Ok(())
}

fn format_machine_status(m: &sm_rpc::MachineListItem) -> String {
    if m.is_local || m.status == "local" {
        "local".to_string()
    } else if m.status == "online" && !m.transports.is_empty() {
        format!("online ({})", m.transports.join("+"))
    } else if m.status.is_empty() {
        "offline".to_string()
    } else {
        m.status.clone()
    }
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

fn opt_string_patch(raw: String) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn print_sync_config(cfg: &SyncConfig, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(cfg)?);
    } else {
        println!("auto_sync_on_change: {}", cfg.auto_sync_on_change);
        println!("lan_enabled:         {}", cfg.lan_enabled);
        println!(
            "hub:    enabled={} url={} token_secret={}",
            cfg.hub.enabled,
            cfg.hub.url.as_deref().unwrap_or("-"),
            cfg.hub.auth_token_secret.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

fn run_sync_config(
    paths: &SmPaths,
    top_json: bool,
    cmd: Option<SyncConfigCmd>,
) -> anyhow::Result<()> {
    let mut cfg = SyncConfig::load(paths)?;
    let mut mutated = false;
    let mut sub_json = false;

    if let Some(sub) = cmd {
        match sub {
            SyncConfigCmd::Show { json } => {
                sub_json = json;
            }
            SyncConfigCmd::Auto { state, json } => {
                sub_json = json;
                cfg.auto_sync_on_change = matches!(state, AutoSyncState::On);
                mutated = true;
            }
            SyncConfigCmd::Lan { state, json } => {
                sub_json = json;
                cfg.lan_enabled = matches!(state, AutoSyncState::On);
                mutated = true;
            }
            SyncConfigCmd::Hub {
                enable,
                disable,
                url,
                token_secret,
                json,
            } => {
                sub_json = json;
                if enable {
                    cfg.hub.enabled = true;
                    mutated = true;
                } else if disable {
                    cfg.hub.enabled = false;
                    mutated = true;
                }
                if let Some(v) = url {
                    cfg.hub.url = opt_string_patch(v);
                    mutated = true;
                }
                if let Some(v) = token_secret {
                    cfg.hub.auth_token_secret = opt_string_patch(v);
                    mutated = true;
                }
            }
        }
    }

    if mutated {
        cfg.save(paths)?;
        notify_running_daemon_refresh(paths);
    }

    print_sync_config(&cfg, top_json || sub_json)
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
                "unable to infer workspace name from path; pass -n/--name".into()
            ))
        })?;
    Ok(base.to_string())
}

fn parse_header_arg(spec: &str) -> anyhow::Result<(String, String)> {
    let (name, value) = spec
        .split_once(':')
        .ok_or_else(|| Error::InvalidInput("-H/--header expects 'Name: Value'".into()))?;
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
            anyhow::bail!(Error::InvalidInput("empty -w/--with binding".into()));
        }
        let (secret, as_env) = if let Some((name, env)) = s.split_once('=') {
            if name.is_empty() || env.is_empty() {
                anyhow::bail!(Error::InvalidInput(
                    "-w/--with expects NAME or NAME=ENV".into()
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

fn normalize_secret_cmd(command: Commands) -> Result<SecretCmd, Box<Commands>> {
    match command {
        Commands::Secret { cmd } => Ok(cmd),
        Commands::Set(a) => Ok(SecretCmd::Set(a)),
        Commands::Get(a) => Ok(SecretCmd::Get(a)),
        Commands::List(a) => Ok(SecretCmd::List(a)),
        Commands::Describe(a) => Ok(SecretCmd::Describe(a)),
        Commands::Rm(a) => Ok(SecretCmd::Rm(a)),
        other => Err(Box::new(other)),
    }
}

fn resolve_scope_flag(local: bool, sync: bool) -> Option<SyncScope> {
    if local {
        Some(SyncScope::Local)
    } else if sync {
        Some(SyncScope::Cluster)
    } else {
        None
    }
}

fn print_secret_describe(d: &SecretDescribeResult, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(d)?);
    } else {
        println!("name:        {}", d.name);
        println!("id:          {}", d.id);
        println!("kind:        {}", d.kind);
        println!("scope:       {}", d.scope);
        println!(
            "expires_at:  {}",
            d.expires_at.as_deref().unwrap_or("never")
        );
        println!("revision:    {}", d.revision);
        if !d.labels.is_empty() {
            println!("labels:      {}", d.labels.join(", "));
        }
        if let Some(desc) = &d.description {
            println!("description: {desc}");
        }
        println!("created_at:  {}", d.created_at);
        println!("updated_at:  {}", d.updated_at);
    }
    Ok(())
}

fn run_via_rpc(paths: SmPaths, command: Commands) -> anyhow::Result<()> {
    daemon::ensure_daemon_running(&paths)?;
    let token = auth_tokens::read_human_token(&paths)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let mut client =
            rpc_client::RpcClient::connect(&paths.socket_path(), Principal::Human, token.as_str())
                .await?;
        let command = match normalize_secret_cmd(command) {
            Ok(secret_cmd) => {
                match secret_cmd {
                    SecretCmd::Set(SecretSetArgs {
                        name,
                        kind,
                        desc,
                        ttl_ms,
                        persist,
                        local,
                        sync,
                    }) => {
                        let scope = resolve_scope_flag(local, sync);
                        let mut value = read_secret_value(kind.into())?;
                        let res: SecretSetResult = client
                            .call(
                                "secret.set",
                                serde_json::to_value(SecretSetParams {
                                    name: name.clone(),
                                    kind: kind.into(),
                                    value: std::mem::take(&mut *value),
                                    description: desc,
                                    scope,
                                    ttl_ms,
                                    persist,
                                })?,
                            )
                            .await?;
                        println!(
                            "stored {} ({}, {}) id={}",
                            res.name, res.kind, res.scope, res.id
                        );
                    }
                    SecretCmd::Get(_) => unreachable!("sm get is handled interactively via TTY"),
                    SecretCmd::List(SecretListArgs { json }) => {
                        let res: SecretListResult =
                            client.call("secret.list", serde_json::json!({})).await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res.entries)?);
                        } else if res.entries.is_empty() {
                            println!("(no secrets)");
                        } else {
                            println!(
                                "{:<32} {:<12} {:<6} {:<10} DESCRIPTION",
                                "NAME", "KIND", "SCOPE", "TTL"
                            );
                            for e in res.entries {
                                let ttl = format_ttl_remaining_rfc3339(e.expires_at.as_deref());
                                println!(
                                    "{:<32} {:<12} {:<6} {:<10} {}",
                                    e.name,
                                    e.kind.as_str(),
                                    e.scope.as_str(),
                                    ttl,
                                    e.description.as_deref().unwrap_or("-")
                                );
                            }
                        }
                    }
                    SecretCmd::Describe(SecretDescribeArgs { name, json }) => {
                        let res: SecretDescribeResult = client
                            .call(
                                "secret.describe",
                                serde_json::to_value(NameParams { name })?,
                            )
                            .await?;
                        print_secret_describe(&res, json)?;
                    }
                    SecretCmd::Rm(RemoveNameArgs { name, yes }) => {
                        if confirm_remove("secret", &name, yes)? {
                            let _: OkResult = client
                                .call(
                                    "secret.delete",
                                    serde_json::to_value(NameParams { name: name.clone() })?,
                                )
                                .await?;
                            println!("removed {name}");
                        }
                    }
                }
                return Ok(());
            }
            Err(other) => other,
        };

        match *command {
            Commands::Unlock => {
                let _: OkResult = client.call("session.unlock", serde_json::json!({})).await?;
                println!("Online unlock resumed.");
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
            Commands::Run {
                with_secrets,
                timeout_ms,
                cwd,
                json,
                cmd,
            } => {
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
                            "{:<20} {:<8} {:<6} {:<10} {:<18} {:<6} {:<12} {:<12} {:<16} {:<14} DESCRIPTION",
                            "NAME", "ACTION", "SCOPE", "TTL", "HOST", "PORT", "USER", "AUTH", "SECRET/REFS", "VIA"
                        );
                        for p in res.profiles {
                            let ttl = format_ttl_remaining_rfc3339(p.expires_at.as_deref());
                            let via = p.via_machine.as_deref().unwrap_or("-");
                            let desc = p.description.as_deref().unwrap_or("-");
                            if p.action == "config" {
                                let refs = if p.secret_refs.is_empty() {
                                    "-".to_string()
                                } else {
                                    p.secret_refs.join(",")
                                };
                                println!(
                                    "{:<20} {:<8} {:<6} {:<10} {:<18} {:<6} {:<12} {:<12} {:<16} {:<14} {}",
                                    p.name, p.action, p.scope.as_str(), ttl, "-", "-", "-", "-", refs, via, desc
                                );
                            } else {
                                println!(
                                    "{:<20} {:<8} {:<6} {:<10} {:<18} {:<6} {:<12} {:<12} {:<16} {:<14} {}",
                                    p.name,
                                    p.action,
                                    p.scope.as_str(),
                                    ttl,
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
                                println!("scope:      {}", p.scope);
                                println!(
                                    "expires_at: {}",
                                    p.expires_at
                                        .map(|t| t.to_rfc3339())
                                        .unwrap_or_else(|| "never".into())
                                );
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
                                println!("scope:      {}", p.scope);
                                println!(
                                    "expires_at: {}",
                                    p.expires_at
                                        .map(|t| t.to_rfc3339())
                                        .unwrap_or_else(|| "never".into())
                                );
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
                    ttl_ms,
                    persist,
                    local,
                    sync,
                    json,
                } => {
                    let scope = resolve_scope_flag(local, sync);
                    let params = if let Some(path) = file {
                        let raw = std::fs::read_to_string(&path)?;
                        let mut v: serde_json::Value = serde_json::from_str(&raw)?;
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
                        if let Some(s) = scope {
                            v["scope"] = serde_json::to_value(s)?;
                        }
                        if let Some(ms) = ttl_ms {
                            v["ttl_ms"] = serde_json::json!(ms);
                            v["persist"] = serde_json::Value::Bool(false);
                        } else if persist {
                            v["persist"] = serde_json::Value::Bool(true);
                            if let Some(obj) = v.as_object_mut() {
                                obj.remove("ttl_ms");
                            }
                        }
                        let p: ProfileSetParams = serde_json::from_value(v)?;
                        p
                    } else {
                        let name = name.ok_or_else(|| {
                            anyhow::anyhow!(Error::InvalidInput(
                                "profile set requires name or -f/--file".into()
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
                                    "config profile requires --data JSON or -f/--file".into()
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
                                scope,
                                ttl_ms,
                                persist,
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
                                scope,
                                ttl_ms,
                                persist,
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
                ProfileCmd::Rm(RemoveNameArgs { name, yes }) => {
                    if confirm_remove("profile", &name, yes)? {
                        let _: OkResult = client
                            .call(
                                "profile.delete",
                                serde_json::to_value(NameParams { name: name.clone() })?,
                            )
                            .await?;
                        println!("removed profile {name}");
                    }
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
                machine: force_machine,
                cwd,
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
                let explicit_profile = profile_flag.is_some();
                let target = if let Some(profile) = profile_flag {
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

                // Route to direct cluster peer.exec when `--machine` is set, or seamlessly
                // when no `--host`/`-p`/`--via` is given, no SSH profile matches <target>,
                // and a registered managed machine matches <target>.
                let route_as_peer_exec = if force_machine {
                    let target_name = target
                        .clone()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            anyhow::anyhow!(Error::InvalidInput(
                                "ssh --machine requires a managed machine name or ID".into()
                            ))
                        })?;
                    Some(target_name)
                } else if !explicit_profile && host.is_none() && via.is_none() {
                    if let Some(cand) = target.clone().filter(|s| !s.is_empty()) {
                        match client
                            .call::<ProfileGetResult>(
                                "profile.get",
                                serde_json::to_value(NameParams { name: cand.clone() })?,
                            )
                            .await
                        {
                            Ok(prof_res) if matches!(prof_res.profile, Profile::Ssh(_)) => None,
                            Ok(_) => {
                                // Non-SSH profile (e.g. config) — check managed machines.
                                let machines: MachineListResult =
                                    client.call("machine.list", serde_json::json!({})).await?;
                                if machines
                                    .machines
                                    .iter()
                                    .any(|m| m.name == cand || m.machine_id == cand)
                                {
                                    Some(cand)
                                } else {
                                    anyhow::bail!(Error::NotFound(format!(
                                        "SSH profile or managed machine '{cand}'"
                                    )));
                                }
                            }
                            Err(err)
                                if err
                                    .downcast_ref::<RpcError>()
                                    .is_some_and(|e| e.code == RpcErrorCode::NotFound) =>
                            {
                                let machines: MachineListResult =
                                    client.call("machine.list", serde_json::json!({})).await?;
                                if machines
                                    .machines
                                    .iter()
                                    .any(|m| m.name == cand || m.machine_id == cand)
                                {
                                    Some(cand)
                                } else {
                                    anyhow::bail!(Error::NotFound(format!(
                                        "SSH profile or managed machine '{cand}'"
                                    )));
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(machine_target) = route_as_peer_exec {
                    let params = PeerExecParams {
                        machine: machine_target,
                        command,
                        cwd,
                        timeout_ms,
                    };
                    let res: PeerExecResult = client
                        .call("peer.exec", serde_json::to_value(params)?)
                        .await?;
                    print_peer_exec_result(&res, json)?;
                } else {
                    let params = if let Some(profile) = target.filter(|s| !s.is_empty()) {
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
                                "ssh requires profile name, managed machine, or --host".into()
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
            }
            Commands::Transfer { cmd } => {
                let (direction, common, local, remote) = match cmd {
                    TransferCmd::Put {
                        common,
                        local,
                        remote,
                    } => (TransferDirection::Put, common, local, remote),
                    TransferCmd::Get {
                        common,
                        remote,
                        local,
                    } => (TransferDirection::Get, common, local, remote),
                };
                let TransferCommonArgs {
                    recursive,
                    machine,
                    profile,
                    host,
                    port,
                    user,
                    auth_type,
                    secret,
                    timeout_ms,
                    via,
                    json,
                } = common;

                let peer_target = if let Some(m) = machine {
                    Some((m, remote.clone()))
                } else if profile.is_none() && host.is_none() && via.is_none() {
                    parse_machine_remote_spec(&remote)
                        .map(|(m, rpath)| (m.to_string(), rpath.to_string()))
                } else {
                    None
                };

                if let Some((target_machine, remote_path)) = peer_target {
                    if auth_type.is_some() || secret.is_some() || port.is_some() || user.is_some() {
                        anyhow::bail!(Error::InvalidInput(
                            "SSH flags (--port/--user/--auth-type/--secret) cannot be combined with managed machine peer transfer".into()
                        ));
                    }
                    let params = PeerTransferParams {
                        direction,
                        machine: target_machine,
                        local_path: local,
                        remote_path,
                        recursive,
                        timeout_ms,
                    };
                    let res: PeerTransferResult = client
                        .call("peer.transfer", serde_json::to_value(params)?)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("bytes: {}", res.bytes);
                        println!("sha256: {}", res.sha256);
                        println!("duration_ms: {}", res.duration_ms);
                        println!("transport: {}", res.transport);
                    }
                } else {
                    let auth = match (auth_type, secret) {
                        (Some(kind), Some(secret)) => Some(kind.to_use_ssh_auth(secret)),
                        (None, None) => None,
                        _ => anyhow::bail!(Error::InvalidInput(
                            "--auth-type and --secret must be provided together".into()
                        )),
                    };
                    let params = UseTransferParams {
                        direction,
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
            }
            Commands::Http {
                url,
                method,
                headers,
                data,
                data_stdin,
                timeout_ms,
                profile,
                via,
                json,
            } => {
                let body = if data_stdin {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    Some(buf)
                } else {
                    data
                };
                let method = match method {
                    Some(m) => m.to_ascii_uppercase(),
                    None if body.is_some() => "POST".to_string(),
                    None => "GET".to_string(),
                };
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
                    force,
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
                                overwrite: force,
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
                WorkspaceCmd::Show {
                    name,
                    machine,
                    json,
                } => {
                    let res: WorkspaceListResult = client
                        .call(
                            "workspace.list",
                            serde_json::to_value(WorkspaceListParams { machine })?,
                        )
                        .await?;
                    let w = res
                        .workspaces
                        .into_iter()
                        .find(|item| item.name == name)
                        .ok_or_else(|| Error::NotFound(format!("workspace '{name}'")))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&w)?);
                    } else {
                        println!("name:        {}", w.name);
                        println!("mode:        {}", w.mode);
                        println!("path:        {}", w.path);
                        if let Some(desc) = &w.description {
                            println!("description: {desc}");
                        }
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
                WorkspaceCmd::Rm(RemoveNameArgs { name, yes }) => {
                    if confirm_remove("workspace", &name, yes)? {
                        let _: OkResult = client
                            .call(
                                "workspace.remove",
                                serde_json::to_value(WorkspaceRemoveParams { name: name.clone() })?,
                            )
                            .await?;
                        println!("removed workspace {name}");
                    }
                }
                WorkspaceCmd::Files {
                    workspace,
                    path,
                    machine,
                    max_depth,
                    max_entries,
                    json,
                } => {
                    let res: WorkspaceLsResult = client
                        .call(
                            "workspace.ls",
                            serde_json::to_value(WorkspaceLsParams {
                                machine,
                                workspace,
                                path,
                                max_depth,
                                max_entries,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.entries.is_empty() {
                        println!("(empty)");
                    } else {
                        for e in res.entries {
                            let tag = if e.blocked_sensitive {
                                " [blocked]"
                            } else {
                                ""
                            };
                            println!("{:<5} {:>10} {}{tag}", e.kind, e.size_bytes, e.path);
                        }
                        if res.truncated {
                            println!("(truncated)");
                        }
                    }
                }
                WorkspaceCmd::Read {
                    workspace,
                    path,
                    machine,
                    start_line,
                    end_line,
                    max_bytes,
                    json,
                } => {
                    let res: WorkspaceReadResult = client
                        .call(
                            "workspace.read",
                            serde_json::to_value(WorkspaceReadParams {
                                machine,
                                workspace,
                                path,
                                start_line,
                                end_line,
                                max_bytes,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        print!("{}", res.content);
                        if !res.content.is_empty() && !res.content.ends_with('\n') {
                            println!();
                        }
                        if res.truncated {
                            eprintln!("(truncated)");
                        }
                        if res.redacted {
                            eprintln!("(output redacted)");
                        }
                    }
                }
                WorkspaceCmd::Write {
                    workspace,
                    path,
                    machine,
                    create_dirs,
                    no_overwrite,
                    json,
                } => {
                    let mut content = String::new();
                    io::stdin().read_to_string(&mut content)?;
                    let res: WorkspaceWriteResult = client
                        .call(
                            "workspace.write",
                            serde_json::to_value(WorkspaceWriteParams {
                                machine,
                                workspace,
                                path,
                                content,
                                create_dirs,
                                overwrite: !no_overwrite,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "wrote {} ({} bytes, sha256={})",
                            res.path, res.bytes_written, res.sha256
                        );
                    }
                }
                WorkspaceCmd::Edit {
                    workspace,
                    path,
                    old,
                    new,
                    machine,
                    replace_all,
                    json,
                } => {
                    let res: WorkspaceEditResult = client
                        .call(
                            "workspace.edit",
                            serde_json::to_value(WorkspaceEditParams {
                                machine,
                                workspace,
                                path,
                                old_text: old,
                                new_text: new,
                                replace_all,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "edited {} ({} replacement(s), sha256={})",
                            res.path, res.replacements, res.sha256
                        );
                    }
                }
                WorkspaceCmd::Search {
                    workspace,
                    query,
                    machine,
                    subpath,
                    glob,
                    max_results,
                    context,
                    json,
                } => {
                    let res: WorkspaceSearchResult = client
                        .call(
                            "workspace.search",
                            serde_json::to_value(WorkspaceSearchParams {
                                machine,
                                workspace,
                                query,
                                subpath,
                                glob,
                                max_results,
                                context_lines: context,
                            })?,
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.matches.is_empty() {
                        println!("(no matches)");
                    } else {
                        for m in res.matches {
                            println!("{}:{}:{}", m.path, m.line, m.text);
                        }
                        if res.truncated {
                            println!("(truncated)");
                        }
                        if res.redacted {
                            eprintln!("(output redacted)");
                        }
                    }
                }
                WorkspaceCmd::Exec {
                    workspace,
                    machine,
                    cwd,
                    timeout_ms,
                    json,
                    mut cmd,
                } => {
                    if cmd.first().map(|s| s.as_str()) == Some("--") {
                        cmd.remove(0);
                    }
                    if cmd.is_empty() {
                        anyhow::bail!(Error::InvalidInput(
                            "workspace exec requires a command after '--'".into()
                        ));
                    }
                    let res: WorkspaceExecResult = client
                        .call(
                            "workspace.exec",
                            serde_json::to_value(WorkspaceExecParams {
                                machine,
                                workspace,
                                cwd,
                                command: cmd,
                                script: None,
                                env: std::collections::HashMap::new(),
                                timeout_ms,
                                max_output_bytes: None,
                            })?,
                        )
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
                        if res.truncated {
                            eprintln!("(output truncated)");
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
            },
            Commands::Machine { cmd } => match cmd {
                MachineCmd::Init {
                    name,
                    hub,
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
                    let res: MachineInitResult = client
                        .call(
                            "machine.init",
                            serde_json::to_value(MachineInitParams {
                                name,
                                cluster_key: None,
                                description: desc,
                                hub_enabled: hub,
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
                    hub,
                    no_hub,
                    desc,
                    json,
                } => {
                    let hub_enabled = if hub {
                        Some(true)
                    } else if no_hub {
                        Some(false)
                    } else {
                        None
                    };
                    let res: MachineSetResult = client
                        .call(
                            "machine.set",
                            serde_json::to_value(MachineSetParams {
                                name,
                                machine_id,
                                platform,
                                description: desc,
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
                MachineCmd::Invite { ttl, json } => {
                    let ttl_ms = parse_duration_ms(&ttl)
                        .map_err(|e| Error::InvalidInput(format!("invalid --ttl: {e}")))?;
                    if ttl_ms == 0 || ttl_ms > sm_core::MAX_INVITE_TTL_MS {
                        anyhow::bail!(Error::InvalidInput(
                            "invite --ttl must be between 1s and 1h".into()
                        ));
                    }
                    // Strict physical-terminal prompt: no --password-stdin or env var bypass.
                    let root_password = tty_prompt::prompt_root_password_tty("Root password: ")?;
                    let res: MachineInviteResult = client
                        .call(
                            "machine.invite",
                            serde_json::to_value(MachineInviteParams {
                                root_password: root_password.as_str().to_string(),
                                ttl_ms,
                            })?,
                        )
                        .await?;
                    drop(root_password);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        let ttl_secs = ttl_ms.div_ceil(1000);
                        println!("Pairing code: {}", res.code);
                        println!(
                            "Valid for {}s, max {} failed attempts, single-use (lan={} hub_registered={}).",
                            ttl_secs, res.max_attempts, res.lan_enabled, res.hub_registered
                        );
                        if res.hub_registered {
                            if let Some(ref hub_url) = res.hub_url {
                                println!(
                                    "On the new machine run:\n  sm machine join <name> --code {} --hub {hub_url}",
                                    res.code
                                );
                            }
                        } else {
                            println!(
                                "On the new machine (same LAN) run:\n  sm machine join <name> --code {}",
                                res.code
                            );
                        }
                    }
                }
                MachineCmd::Show { selector, json } => {
                    let res: MachineListResult =
                        client.call("machine.list", serde_json::json!({})).await?;
                    let m = res
                        .machines
                        .into_iter()
                        .find(|item| item.name == selector || item.machine_id == selector)
                        .ok_or_else(|| Error::NotFound(format!("machine '{selector}'")))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&m)?);
                    } else {
                        println!("name:        {}", m.name);
                        println!("machine_id:  {}", m.machine_id);
                        println!("platform:    {}", m.platform);
                        println!("status:      {}", format_machine_status(&m));
                        if !m.transports.is_empty() {
                            println!("transports:  {}", m.transports.join(", "));
                        }
                        if let Some(ref addr) = m.lan_addr {
                            println!("lan_addr:    {addr}");
                        }
                        println!("is_local:    {}", m.is_local);
                        println!("hub_enabled: {}", m.hub_enabled);
                        if let Some(desc) = &m.description {
                            println!("description: {desc}");
                        }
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
                            "{:<20} {:<10} {:<18} DESCRIPTION",
                            "NAME", "PLATFORM", "STATUS"
                        );
                        for m in res.machines {
                            println!(
                                "{:<20} {:<10} {:<18} {}",
                                m.name,
                                m.platform,
                                format_machine_status(&m),
                                m.description.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                MachineCmd::Rm(RemoveSelectorArgs { selector, yes }) => {
                    if confirm_remove("machine", &selector, yes)? {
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
                }
                MachineCmd::Exec {
                    machine,
                    timeout_ms,
                    cwd,
                    json,
                    mut cmd,
                } => {
                    if cmd.first().map(|s| s.as_str()) == Some("--") {
                        cmd.remove(0);
                    }
                    if cmd.is_empty() {
                        anyhow::bail!(Error::InvalidInput(
                            "machine exec requires a command after '--'".into()
                        ));
                    }
                    let params = PeerExecParams {
                        machine,
                        command: cmd,
                        cwd,
                        timeout_ms,
                    };
                    let res: PeerExecResult = client
                        .call("peer.exec", serde_json::to_value(params)?)
                        .await?;
                    print_peer_exec_result(&res, json)?;
                }
                MachineCmd::Export { .. }
                | MachineCmd::Join { .. }
                | MachineCmd::Keygen { .. }
                | MachineCmd::ExportKey { .. } => unreachable!(),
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
                        println!("lan_enabled:         {}", res.lan_enabled);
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
                Some(SyncCmd::Config { .. }) => unreachable!(),
                None => {
                    let res: SyncRunResult = client
                        .call("sync.run", serde_json::to_value(SyncRunParams { peer })?)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.status == sm_rpc::SyncRunStatus::NotConfigured {
                        eprintln!("sync skipped: no sync backend enabled");
                    } else if res.status == sm_rpc::SyncRunStatus::NoPeers {
                        eprintln!("sync skipped: no peers online");
                    } else {
                        for r in &res.reports {
                            if r.ok {
                                let local_n = r
                                    .local_merged
                                    .as_ref()
                                    .map(|s| s.total_changes())
                                    .unwrap_or(0);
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
                cmd: HubCmd::Keygen { .. } | HubCmd::Init { .. } | HubCmd::Rebuild { .. } | HubCmd::Run { .. },
            } => unreachable!(),
            Commands::Init { .. }
            | Commands::OfflineUnlock { .. }
            | Commands::DisasterRecover { .. }
            | Commands::Policy { .. }
            | Commands::Completions { .. }
            | Commands::Skill { .. }
            | Commands::Daemon { .. }
            | Commands::Mcp
            | Commands::Migrate { .. }
            | Commands::Passwd { .. }
            | Commands::Audit { .. }
            | Commands::Secret { .. }
            | Commands::Set(_)
            | Commands::Get(_)
            | Commands::List(_)
            | Commands::Describe(_)
            | Commands::Rm(_) => unreachable!(),
        }
        Ok(())
    })
}

fn run_local(paths: SmPaths, command: Commands) -> anyhow::Result<()> {
    let vault = Vault::new(paths.clone());
    let command = match normalize_secret_cmd(command) {
        Ok(secret_cmd) => {
            match secret_cmd {
                SecretCmd::Set(_) => {
                    anyhow::bail!(
                        "sm set requires the daemon in-memory session; unset SM_NO_DAEMON"
                    );
                }
                SecretCmd::Get(_) => unreachable!("sm get is handled interactively via TTY"),
                SecretCmd::List(SecretListArgs { json }) => {
                    let entries = vault.list()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&entries)?);
                    } else if entries.is_empty() {
                        println!("(no secrets)");
                    } else {
                        println!(
                            "{:<32} {:<12} {:<6} {:<10} {:<36} DESCRIPTION",
                            "NAME", "KIND", "SCOPE", "TTL", "ID"
                        );
                        for e in entries {
                            let ttl = format_ttl_remaining(e.expires_at);
                            println!(
                                "{:<32} {:<12} {:<6} {:<10} {:<36} {}",
                                e.name,
                                e.kind.as_str(),
                                e.scope.as_str(),
                                ttl,
                                e.id,
                                e.description.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                SecretCmd::Describe(SecretDescribeArgs { name, json }) => {
                    let meta = vault.describe(&name)?;
                    let res = SecretDescribeResult::from(&meta);
                    print_secret_describe(&res, json)?;
                }
                SecretCmd::Rm(_) => {
                    anyhow::bail!(
                        "sm rm requires the daemon in-memory session; unset SM_NO_DAEMON"
                    );
                }
            }
            return Ok(());
        }
        Err(other) => other,
    };

    match *command {
        Commands::Unlock => {
            anyhow::bail!(
                "Online mode unlocks automatically via Hub. For offline emergency access, run `sm offline-unlock --ttl 2h`."
            );
        }
        Commands::Lock => {
            anyhow::bail!("sm lock requires the running daemon; unset SM_NO_DAEMON");
        }
        Commands::Status { json } => {
            let st = vault.status(false);
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("home:        {}", st.home);
                println!("initialized: {}", st.initialized);
                println!("unlocked:    {}", st.unlocked);
                println!("entries:     {}", st.entry_count);
            }
        }
        Commands::Workspace { cmd } => {
            let store = WorkspaceStore::new(paths);
            match cmd {
                WorkspaceCmd::Add {
                    path,
                    name,
                    mode,
                    desc,
                    force,
                    json,
                } => {
                    let abs_path = resolve_workspace_add_path(&path)?;
                    let alias = match name {
                        Some(n) => n,
                        None => default_workspace_alias(&abs_path)?,
                    };
                    let entry = if force {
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
                WorkspaceCmd::Show {
                    name,
                    machine,
                    json,
                } => {
                    if machine
                        .as_deref()
                        .is_some_and(|m| !m.trim().is_empty() && !m.eq_ignore_ascii_case("local"))
                    {
                        anyhow::bail!(
                            "remote workspace show requires the daemon; unset SM_NO_DAEMON"
                        );
                    }
                    let w = store.get(&name)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&w)?);
                    } else {
                        println!("name:        {}", w.name);
                        println!("mode:        {}", w.mode);
                        println!("path:        {}", w.path);
                        if let Some(desc) = &w.description {
                            println!("description: {desc}");
                        }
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
                WorkspaceCmd::Rm(RemoveNameArgs { name, yes }) => {
                    if confirm_remove("workspace", &name, yes)? {
                        store.remove(&name)?;
                        println!("removed workspace {name}");
                    }
                }
                WorkspaceCmd::Files { .. }
                | WorkspaceCmd::Read { .. }
                | WorkspaceCmd::Write { .. }
                | WorkspaceCmd::Edit { .. }
                | WorkspaceCmd::Search { .. }
                | WorkspaceCmd::Exec { .. } => {
                    anyhow::bail!(
                        "sm workspace operation commands require the daemon; unset SM_NO_DAEMON"
                    );
                }
            }
        }
        Commands::Machine { cmd } => match cmd {
            MachineCmd::Init {
                name,
                hub,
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
                let identity = LocalMachineIdentity::init_cluster(&paths, &name)?;
                let rec = identity.to_machine_record(desc, hub)?;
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
            MachineCmd::Show { selector, json } => {
                let m = MachineStore::new(paths).get(&selector)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&m)?);
                } else {
                    println!("name:        {}", m.name);
                    println!("machine_id:  {}", m.machine_id);
                    println!("platform:    {}", m.platform);
                    println!("hub_enabled: {}", m.hub_enabled);
                    if let Some(desc) = &m.description {
                        println!("description: {desc}");
                    }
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
            MachineCmd::Rm(RemoveSelectorArgs { selector, yes }) => {
                if confirm_remove("machine", &selector, yes)? {
                    MachineStore::new(paths).remove(&selector)?;
                    println!("removed machine {selector}");
                }
            }
            MachineCmd::Invite { .. } => {
                anyhow::bail!("sm machine invite requires the daemon; unset SM_NO_DAEMON");
            }
            MachineCmd::Set { .. } => {
                anyhow::bail!("sm machine set requires the daemon; unset SM_NO_DAEMON");
            }
            MachineCmd::Exec { .. } => {
                anyhow::bail!("sm machine exec requires the daemon; unset SM_NO_DAEMON");
            }
            MachineCmd::Export { .. }
            | MachineCmd::Join { .. }
            | MachineCmd::Keygen { .. }
            | MachineCmd::ExportKey { .. } => unreachable!(),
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
            cmd:
                HubCmd::Keygen { .. }
                | HubCmd::Init { .. }
                | HubCmd::Rebuild { .. }
                | HubCmd::Run { .. },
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
        | Commands::OfflineUnlock { .. }
        | Commands::DisasterRecover { .. }
        | Commands::Policy { .. }
        | Commands::Completions { .. }
        | Commands::Skill { .. }
        | Commands::Daemon { .. }
        | Commands::Mcp
        | Commands::Migrate { .. }
        | Commands::Passwd { .. }
        | Commands::Audit { .. }
        | Commands::Secret { .. }
        | Commands::Set(_)
        | Commands::Get(_)
        | Commands::List(_)
        | Commands::Describe(_)
        | Commands::Rm(_) => unreachable!(),
    }
    Ok(())
}

fn print_peer_exec_result(res: &PeerExecResult, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(res)?);
        return Ok(());
    }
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
    if res.truncated {
        eprintln!("(output truncated)");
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
    Ok(())
}

/// Parse `<MACHINE>:<REMOTE_PATH>` for direct managed-machine transfer routing.
///
/// Windows drive-letter paths (single ASCII letter + `:` followed by `\` or `/`,
/// e.g. `C:\foo` or `D:/bar`) and any single-letter prefix return `None` so local
/// paths are never misclassified as managed machine selectors.
fn parse_machine_remote_spec(spec: &str) -> Option<(&str, &str)> {
    let (prefix, rest) = spec.split_once(':')?;
    if rest.is_empty() {
        return None;
    }
    if prefix.len() == 1 && prefix.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    if prefix.len() < 2 || prefix.contains('/') || prefix.contains('\\') {
        return None;
    }
    if validate_machine_selector(prefix).is_err() {
        return None;
    }
    Some((prefix, rest))
}

fn read_line_trimmed(reader: &mut impl BufRead) -> anyhow::Result<Option<String>> {
    let mut s = String::new();
    let n = reader.read_line(&mut s)?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(s.trim_end_matches(['\r', '\n']).to_string()))
}

fn resolve_vault_password(
    password_stdin: bool,
    prompt: &str,
    confirm: bool,
) -> anyhow::Result<String> {
    if password_stdin {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let s = read_line_trimmed(&mut lock)?.unwrap_or_default();
        if s.is_empty() {
            anyhow::bail!(sm_core::Error::InvalidInput(
                "password from stdin must not be empty".into()
            ));
        }
        return Ok(s);
    }
    if confirm {
        Ok(tty_prompt::prompt_confirmed_root_password_tty(prompt)?.to_string())
    } else {
        Ok(tty_prompt::prompt_root_password_tty(prompt)?.to_string())
    }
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

    #[test]
    fn parse_duration_ms_valid_and_invalid() {
        assert_eq!(parse_duration_ms("500ms").unwrap(), 500);
        assert_eq!(parse_duration_ms("30s").unwrap(), 30_000);
        assert_eq!(parse_duration_ms("2m").unwrap(), 120_000);
        assert_eq!(parse_duration_ms("1h").unwrap(), 3_600_000);
        assert_eq!(parse_duration_ms("7d").unwrap(), 7 * 86_400_000);
        assert_eq!(parse_duration_ms("1m30s").unwrap(), 90_000);
        assert_eq!(parse_duration_ms(" 1h2m3s4ms ").unwrap(), 3_723_004);

        assert!(parse_duration_ms("").is_err());
        assert!(parse_duration_ms("1000").is_err());
        assert!(parse_duration_ms("0s").is_err());
        assert!(parse_duration_ms("5w").is_err());
        assert!(parse_duration_ms("abc").is_err());
        assert!(parse_duration_ms("-5s").is_err());
        assert!(parse_duration_ms("999999999999999999h").is_err());
    }

    #[test]
    fn completions_include_standard_names_and_hide_peer_rpc() {
        let cmd = Cli::command();
        for shell in [
            completions::ShellArg::Bash,
            completions::ShellArg::Zsh,
            completions::ShellArg::Fish,
            completions::ShellArg::Powershell,
        ] {
            let mut buf = Vec::new();
            completions::write_completions(&cmd, shell, &mut buf).unwrap();
            let text = String::from_utf8(buf).unwrap();
            assert!(text.contains("secret"), "missing secret in {shell:?}");
            assert!(
                text.contains("private-key"),
                "missing private-key in {shell:?}"
            );
            assert!(
                text.contains("workspace-dev"),
                "missing workspace-dev in {shell:?}"
            );
            assert!(
                !text.contains("peer-rpc"),
                "hidden peer-rpc leaked in {shell:?}"
            );
            for expected in [
                "offline-unlock",
                "disaster-recover",
                "policy",
                "invite",
                "rebuild",
                "files",
                "read",
                "write",
                "edit",
                "search",
                "exec",
                "skill",
            ] {
                assert!(
                    text.contains(expected),
                    "missing '{expected}' in {shell:?} completions"
                );
            }
            let machine_flag = if matches!(shell, completions::ShellArg::Fish) {
                "-l machine"
            } else {
                "--machine"
            };
            assert!(
                text.contains(machine_flag),
                "missing '{machine_flag}' in {shell:?} completions"
            );
        }
    }

    #[test]
    fn parse_machine_remote_spec_handles_windows_drives_and_machines() {
        assert_eq!(
            parse_machine_remote_spec("node-b:/tmp/data.bin"),
            Some(("node-b", "/tmp/data.bin"))
        );
        assert_eq!(
            parse_machine_remote_spec("m_12345:rel/out.txt"),
            Some(("m_12345", "rel/out.txt"))
        );
        assert_eq!(
            parse_machine_remote_spec("host.01:/var/log/a.log"),
            Some(("host.01", "/var/log/a.log"))
        );
        // Windows drive letters and single-letter prefixes must stay local paths.
        assert_eq!(parse_machine_remote_spec(r"C:\foo\bar"), None);
        assert_eq!(parse_machine_remote_spec("D:/bar/baz"), None);
        assert_eq!(parse_machine_remote_spec("z:/x"), None);
        assert_eq!(parse_machine_remote_spec("a:relative"), None);
        // Invalid shapes.
        assert_eq!(parse_machine_remote_spec("node-b:"), None);
        assert_eq!(parse_machine_remote_spec(":/tmp/a"), None);
        assert_eq!(parse_machine_remote_spec("/tmp/foo:bar"), None);
        assert_eq!(parse_machine_remote_spec("plain-path.txt"), None);
    }
}
