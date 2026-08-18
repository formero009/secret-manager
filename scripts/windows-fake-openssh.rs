//! Minimal Windows-only OpenSSH fixture used by the PM2 acceptance script.
//!
//! The same binary is copied to `ssh.exe` and `scp.exe`.  It deliberately
//! ignores authentication material and never prints argv or environment
//! values.  SCP operations are mapped to a private local directory so the
//! acceptance test can verify put/get bytes without a network service.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

fn main() {
    let result = if executable_stem().eq_ignore_ascii_case("scp") {
        run_scp()
    } else {
        run_ssh()
    };
    if let Err(error) = result {
        eprintln!("fixture OpenSSH operation failed: {error}");
        std::process::exit(2);
    }
}

fn executable_stem() -> String {
    env::current_exe()
        .ok()
        .and_then(|path| {
            path.file_stem()
                .map(|value| value.to_string_lossy().into_owned())
        })
        .unwrap_or_default()
}

fn run_ssh() -> io::Result<()> {
    let output =
        env::var("SM_FAKE_SSH_STDOUT").unwrap_or_else(|_| "windows-ssh-fixture-ok\n".into());
    io::stdout().write_all(output.as_bytes())
}

fn run_scp() -> io::Result<()> {
    let remote_root =
        PathBuf::from(env::var("SM_FAKE_REMOTE_ROOT").map_err(|_| {
            io::Error::new(io::ErrorKind::NotFound, "SM_FAKE_REMOTE_ROOT is not set")
        })?);
    let operands = scp_operands(env::args().skip(1));
    if operands.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fixture scp expected one source and one destination",
        ));
    }
    let source = PathBuf::from(&operands[0]);
    let destination = PathBuf::from(&operands[1]);
    match (is_remote(&source), is_remote(&destination)) {
        (false, true) => copy_file(&source, &remote_path(&remote_root, &destination)?)?,
        (true, false) => copy_file(&remote_path(&remote_root, &source)?, &destination)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fixture scp requires exactly one remote operand",
            ));
        }
    }
    Ok(())
}

fn scp_operands<I>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut operands = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-F" | "-i" | "-o" | "-P" => {
                let _ = args.next();
            }
            "-r" => {}
            value if value.starts_with('-') => {}
            value => operands.push(value.to_owned()),
        }
    }
    operands
}

fn is_remote(path: &Path) -> bool {
    path.to_string_lossy().starts_with("sm-target:")
}

fn remote_path(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let raw = path
        .to_string_lossy()
        .strip_prefix("sm-target:")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid fixture remote path"))?
        .to_owned();
    let mut resolved = root.to_path_buf();
    for component in raw.split(['/', '\\']) {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixture remote path escapes its root",
            ));
        }
        resolved.push(component);
    }
    Ok(resolved)
}

fn copy_file(source: &Path, destination: &Path) -> io::Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination).map(|_| ())
}
