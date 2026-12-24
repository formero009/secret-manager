//! Strict physical-terminal (`/dev/tty`) secret prompt helper.
//!
//! Security contract:
//! - Never reads `SM_PASSWORD` or any other environment variable.
//! - Never accepts non-TTY piped stdin or any bypass flag/env var.
//! - On Unix, verifies both `STDIN_FILENO` and `STDOUT_FILENO` are TTYs, opens
//!   `/dev/tty` directly, disables echo via `termios` with an RAII restore guard,
//!   and reads into a `Zeroizing<String>`.

use anyhow::{bail, Context};
use zeroize::Zeroizing;

/// Prompt for the root password from the controlling physical terminal (`/dev/tty`).
pub fn prompt_root_password_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let pw = read_hidden_from_tty(prompt)?;
    if pw.is_empty() {
        bail!("root password must not be empty");
    }
    Ok(pw)
}

/// Prompt for the 256-bit Base32 recovery key from the controlling physical terminal (`/dev/tty`).
pub fn prompt_recovery_key_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let rk = read_hidden_from_tty(prompt)?;
    if rk.is_empty() {
        bail!("recovery key must not be empty");
    }
    Ok(rk)
}

/// Prompt for a confirmation secret in a physical terminal (e.g. `sm init` / `sm hub init` interactive path).
pub fn prompt_confirmed_root_password_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let p1 = prompt_root_password_tty(prompt)?;
    let p2 = prompt_root_password_tty("Confirm root password: ")?;
    if p1.as_str() != p2.as_str() {
        bail!("root passwords do not match");
    }
    Ok(p1)
}

#[cfg(unix)]
fn read_hidden_from_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    use std::fs::OpenOptions;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::io::AsRawFd;

    // Require interactive stdin AND stdout before touching /dev/tty.
    let stdin_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    let stdout_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1;
    if !stdin_tty || !stdout_tty {
        bail!("interactive TTY is required (refusing non-TTY stdin/stdout)");
    }

    let tty_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("failed to open /dev/tty; an interactive terminal is required")?;
    let fd = tty_file.as_raw_fd();

    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("tcgetattr on /dev/tty failed; an interactive terminal is required");
    }
    let original = unsafe { original.assume_init() };

    struct EchoGuard {
        fd: libc::c_int,
        original: libc::termios,
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }

    let mut no_echo = original;
    no_echo.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
        return Err(std::io::Error::last_os_error()).context("tcsetattr on /dev/tty failed");
    }
    let _guard = EchoGuard { fd, original };

    let mut write_tty = tty_file.try_clone().context("clone /dev/tty handle")?;
    write_tty.write_all(prompt.as_bytes())?;
    write_tty.flush()?;

    let mut reader = BufReader::new(tty_file);
    let mut buf = Zeroizing::new(String::new());
    let n = reader.read_line(&mut buf)?;

    // Always emit newline on the terminal after hidden input completes.
    let _ = write_tty.write_all(b"\n");
    let _ = write_tty.flush();

    if n == 0 {
        bail!("unexpected EOF reading from /dev/tty");
    }
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
    Ok(buf)
}

#[cfg(windows)]
fn read_hidden_from_tty(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("interactive TTY is required (refusing non-TTY stdin/stdout)");
    }
    let s = rpassword::prompt_password(prompt)?;
    Ok(Zeroizing::new(s))
}
