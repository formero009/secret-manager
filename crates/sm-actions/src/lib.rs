//! Action executors for sm (P2: use.run; P3: use.ssh + redaction).

pub mod redact;
pub mod run;
pub mod ssh;

pub use redact::{redact_bytes, redact_str, REDACTED};
pub use run::{run_command, RunOutput, RunSpec, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
pub use ssh::{
    assert_argv_has_no_secrets, build_ssh_config, classify_ssh_failure, cleanup_temp,
    default_known_hosts, hop_label, lookup_password_for_prompt, password_map_keys, plan_ssh_argv,
    proxy_jump_string, run_ssh, write_temp_key, SshArgvPlan, SshAuthMaterial, SshHop, SshSpec,
};
