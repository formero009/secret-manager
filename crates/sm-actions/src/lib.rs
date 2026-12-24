//! Action executors for sm (P2: use.run; P3/P4: use.ssh; P5: use.http; P11: transfer; MM2: workspace).

pub mod http;
pub mod platform_ssh;
pub mod redact;
pub mod run;
pub mod sandbox;
pub mod ssh;
pub mod workspace_fs;

pub use http::{
    collect_all_refs, collect_secret_refs, expand_request, expand_templates, host_from_url,
    run_http, validate_http_url_template, HttpOutput, HttpSpec, DEFAULT_HTTP_TIMEOUT_MS,
    DEFAULT_MAX_BODY_BYTES,
};
pub use platform_ssh::{
    default_known_hosts, open_ssh_environment, open_ssh_environment_with_tools, OpenSshEnvironment,
    PlatformOpenSshEnvironment,
};
pub use redact::{redact_bytes, redact_str, SecretText, REDACTED};
pub use run::{run_command, RunOutput, RunSpec, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
pub use sandbox::{
    build_linux_bwrap_args, build_macos_sbpl_profile, escape_sbpl_string, filter_safe_env,
    is_dangerous_env_key, validate_exec_spec, workspace_exec, SandboxExecOutput, SandboxExecSpec,
    SANDBOX_BACKEND_FULL_UNRESTRICTED, SANDBOX_BACKEND_LINUX_BWRAP, SANDBOX_BACKEND_MACOS_SEATBELT,
    SANDBOX_BACKEND_POLICY_ONLY,
};
pub use ssh::{
    assert_argv_has_no_secrets, build_ssh_config, classify_ssh_failure, cleanup_temp, hop_label,
    lookup_password_for_prompt, password_map_keys, plan_scp_argv, plan_ssh_argv, proxy_jump_string,
    render_remote_command, run_scp, run_ssh, write_temp_key, ScpArgvPlan, ScpDirection, ScpOutput,
    ScpSpec, SshArgvPlan, SshAuthMaterial, SshHop, SshSpec,
};
pub use workspace_fs::{
    canonicalize_workspace_root, collect_sensitive_dirs, is_sensitive_filename, sha256_digest,
    sha256_hex, workspace_edit, workspace_ls, workspace_read, workspace_search,
    workspace_search_fallback, workspace_write, SandboxMode, WorkspaceContext, WorkspaceEditResult,
    WorkspaceError, WorkspaceLsEntry, WorkspaceLsResult, WorkspaceReadResult, WorkspaceResult,
    WorkspaceSearchMatch, WorkspaceSearchResult, WorkspaceWriteResult, DEFAULT_LS_MAX_DEPTH,
    DEFAULT_LS_MAX_ENTRIES, DEFAULT_READ_MAX_BYTES, DEFAULT_READ_MAX_LINES,
    DEFAULT_SEARCH_MAX_RESULTS, HARD_MAX_EDIT_FILE_BYTES, HARD_MAX_LS_DEPTH, HARD_MAX_LS_ENTRIES,
    HARD_MAX_READ_BYTES, HARD_MAX_SEARCH_CONTEXT_LINES, HARD_MAX_SEARCH_MAX_RESULTS,
    HARD_MAX_TEXT_FILE_BYTES, MAX_SEARCH_FILE_BYTES,
};
