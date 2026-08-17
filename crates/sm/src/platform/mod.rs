//! Platform adapters for daemon transport and process lifecycle.

pub mod process;
pub mod rpc_transport;

pub use process::process_control;
pub use rpc_transport::{local_rpc_transport, LocalRpcTransport};
