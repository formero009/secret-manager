//! Action executors for sm (P2: use.run; P3: use.ssh + redaction).

pub mod redact;
pub mod run;
pub mod ssh;

pub use redact::{redact_bytes, redact_str, REDACTED};
pub use run::{run_command, RunOutput, RunSpec, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
pub use ssh::{
    assert_argv_has_no_secrets, cleanup_temp, default_known_hosts, plan_ssh_argv, run_ssh,
    write_temp_key, SshArgvPlan, SshAuthMaterial, SshHop, SshSpec, JUMPS_NOT_IMPLEMENTED,
};
