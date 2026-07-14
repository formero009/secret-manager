//! Action executors for sm (P2: use.run + redaction).

pub mod redact;
pub mod run;

pub use redact::{redact_bytes, redact_str, REDACTED};
pub use run::{run_command, RunOutput, RunSpec, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS};
