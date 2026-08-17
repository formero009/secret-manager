//! Action executors for sm (P2: use.run; P3/P4: use.ssh; P5: use.http; P11: transfer).

pub mod http;
pub mod platform_ssh;
pub mod redact;
pub mod run;
pub mod ssh;

pub use http::{
    collect_all_refs, collect_secret_refs, expand_request, expand_templates, host_from_url,
    run_http, HttpOutput, HttpSpec, DEFAULT_HTTP_TIMEOUT_MS, DEFAULT_MAX_BODY_BYTES,
};
pub use platform_ssh::{
    default_known_hosts, open_ssh_environment, open_ssh_environment_with_tools, OpenSshEnvironment,
    PlatformOpenSshEnvironment,
};
pub use redact::{redact_bytes, redact_str, SecretText, REDACTED};
pub use run::{run_command, RunOutput, RunSpec, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
pub use ssh::{
    assert_argv_has_no_secrets, build_ssh_config, classify_ssh_failure, cleanup_temp, hop_label,
    lookup_password_for_prompt, password_map_keys, plan_scp_argv, plan_ssh_argv, proxy_jump_string,
    render_remote_command, run_scp, run_ssh, write_temp_key, ScpArgvPlan, ScpDirection, ScpOutput,
    ScpSpec, SshArgvPlan, SshAuthMaterial, SshHop, SshSpec,
};
