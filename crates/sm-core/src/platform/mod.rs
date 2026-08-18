//! Platform seams shared by the vault, actions, and daemon.
//!
//! The callers in the core crate deliberately depend on these interfaces rather
//! than on Unix permission or home-directory APIs.  The Unix adapters are the
//! PM1 implementation for macOS and Linux; a later platform can replace the
//! adapter without changing vault or profile semantics.

pub mod paths;
pub mod private_fs;

pub use paths::{platform_paths, PlatformPaths};
pub use private_fs::{
    private_fs, write_private_temp, write_private_temp_with_suffix, PrivateFs, PrivateLock,
    PrivateTemp,
};
