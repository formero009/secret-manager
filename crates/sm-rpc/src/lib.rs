//! Local JSON-RPC protocol for `sm` daemon (P1).
//!
//! Transport is out of scope here (Unix socket / Named Pipe). This crate defines
//! method names, request/response shapes, error codes, and the principal
//! permission matrix.

pub mod error;
pub mod methods;
pub mod permission;
pub mod types;

pub use error::{RpcError, RpcErrorCode};
pub use methods::{Method, METHOD_NAMES};
pub use permission::{allowed, Principal};
pub use types::*;
