//! Platform seam for the system OpenSSH environment.

use std::path::{Path, PathBuf};

#[cfg(windows)]
use sm_core::platform::write_private_temp_with_suffix;
use sm_core::platform::{platform_paths, private_fs, write_private_temp, PrivateTemp};

/// OpenSSH runtime environment used by both SSH commands and SCP transfers.
pub trait OpenSshEnvironment: Clone + Send + Sync + 'static {
    fn ssh_program(&self) -> &Path;
    fn scp_program(&self) -> &Path;
    fn known_hosts(&self) -> &Path;
    fn temp_dir(&self) -> &Path;
    fn write_private_temp(&self, prefix: &str, bytes: &[u8]) -> anyhow::Result<PrivateTemp>;
    fn write_askpass_helper(&self) -> anyhow::Result<PrivateTemp>;
}

#[cfg(unix)]
const POSIX_ASKPASS_SCRIPT: &[u8] = br#"#!/bin/sh
# sm multi-host askpass - secrets only via SM_ASKPASS_MAP / SM_ASKPASS_FILE (0600).
PROMPT="${1-}"
if [ -n "$SM_ASKPASS_MAP" ] && [ -f "$SM_ASKPASS_MAP" ]; then
  # Prefer python3 for JSON + prompt match; fall back to single-file.
  if command -v python3 >/dev/null 2>&1; then
    exec python3 - "$PROMPT" <<'PY'
import json, os, sys
prompt = sys.argv[1] if len(sys.argv) > 1 else ""
path = os.environ.get("SM_ASKPASS_MAP", "")
try:
    with open(path, "r", encoding="utf-8") as f:
        m = json.load(f)
except Exception:
    sys.exit(1)
if not isinstance(m, dict) or not m:
    sys.exit(1)
# exact
if prompt in m:
    sys.stdout.write(str(m[prompt]))
    sys.exit(0)
# substring, longest key first
keys = sorted(m.keys(), key=len, reverse=True)
for k in keys:
    if k and k in prompt:
        sys.stdout.write(str(m[k]))
        sys.exit(0)
if len(m) == 1:
    sys.stdout.write(str(next(iter(m.values()))))
    sys.exit(0)
sys.exit(1)
PY
  fi
fi
if [ -n "$SM_ASKPASS_FILE" ] && [ -f "$SM_ASKPASS_FILE" ]; then
  cat "$SM_ASKPASS_FILE"
  exit 0
fi
exit 1
"#;

/// Windows OpenSSH invokes `SSH_ASKPASS` as a process.  Keep the launcher
/// secret-free: the prompt is passed as an argument, while all credential
/// material is read from the private map/file named by the environment.
#[cfg(windows)]
const WINDOWS_ASKPASS_SCRIPT: &[u8] = br#"@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "SM_ASKPASS_PROMPT=%~1"
powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ^
  "$p=$env:SM_ASKPASS_PROMPT; $f=$env:SM_ASKPASS_MAP; if ([string]::IsNullOrEmpty($f)) {$f=$env:SM_ASKPASS_FILE}; if ([string]::IsNullOrEmpty($f)) {exit 1}; try {$json=Get-Content -LiteralPath $f -Raw -ErrorAction Stop; $m=$json | ConvertFrom-Json; $props=@($m.PSObject.Properties); $hit=$props | Where-Object {$_.Name -eq $p} | Select-Object -First 1; if (-not $hit) {$hit=$props | Where-Object {$_.Name -and $p.Contains($_.Name)} | Sort-Object {$_.Name.Length} -Descending | Select-Object -First 1}; if (-not $hit -and $props.Count -eq 1) {$hit=$props[0]}; if ($hit) {[Console]::Out.Write([string]$hit.Value); exit 0}; exit 1} catch {exit 1}"
set "SM_ASKPASS_STATUS=%ERRORLEVEL%"
set "SM_ASKPASS_PROMPT="
endlocal & exit /b %SM_ASKPASS_STATUS%
"#;

#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UnixOpenSshEnvironment {
    ssh_program: PathBuf,
    scp_program: PathBuf,
    known_hosts: PathBuf,
    temp_dir: PathBuf,
}

#[cfg(unix)]
impl UnixOpenSshEnvironment {
    fn new(
        temp_dir: PathBuf,
        known_hosts: PathBuf,
        ssh_program: PathBuf,
        scp_program: PathBuf,
    ) -> Self {
        Self {
            ssh_program,
            scp_program,
            known_hosts,
            temp_dir,
        }
    }
}

#[cfg(unix)]
impl OpenSshEnvironment for UnixOpenSshEnvironment {
    fn ssh_program(&self) -> &Path {
        &self.ssh_program
    }

    fn scp_program(&self) -> &Path {
        &self.scp_program
    }

    fn known_hosts(&self) -> &Path {
        &self.known_hosts
    }

    fn temp_dir(&self) -> &Path {
        &self.temp_dir
    }

    fn write_private_temp(&self, prefix: &str, bytes: &[u8]) -> anyhow::Result<PrivateTemp> {
        Ok(write_private_temp(&self.temp_dir, prefix, bytes)?)
    }

    fn write_askpass_helper(&self) -> anyhow::Result<PrivateTemp> {
        let temp = self.write_private_temp("askpass", POSIX_ASKPASS_SCRIPT)?;
        private_fs().set_private_executable(temp.path())?;
        Ok(temp)
    }
}

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct WindowsOpenSshEnvironment {
    ssh_program: PathBuf,
    scp_program: PathBuf,
    known_hosts: PathBuf,
    temp_dir: PathBuf,
}

#[cfg(windows)]
impl WindowsOpenSshEnvironment {
    fn new(
        temp_dir: PathBuf,
        known_hosts: PathBuf,
        ssh_program: PathBuf,
        scp_program: PathBuf,
    ) -> Self {
        Self {
            ssh_program,
            scp_program,
            known_hosts,
            temp_dir,
        }
    }
}

#[cfg(windows)]
impl OpenSshEnvironment for WindowsOpenSshEnvironment {
    fn ssh_program(&self) -> &Path {
        &self.ssh_program
    }

    fn scp_program(&self) -> &Path {
        &self.scp_program
    }

    fn known_hosts(&self) -> &Path {
        &self.known_hosts
    }

    fn temp_dir(&self) -> &Path {
        &self.temp_dir
    }

    fn write_private_temp(&self, prefix: &str, bytes: &[u8]) -> anyhow::Result<PrivateTemp> {
        Ok(write_private_temp(&self.temp_dir, prefix, bytes)?)
    }

    fn write_askpass_helper(&self) -> anyhow::Result<PrivateTemp> {
        let temp = write_private_temp_with_suffix(
            &self.temp_dir,
            "askpass",
            ".cmd",
            WINDOWS_ASKPASS_SCRIPT,
        )?;
        private_fs().set_private_executable(temp.path())?;
        Ok(temp)
    }
}

#[cfg(not(any(unix, windows)))]
#[derive(Debug, Clone, Copy)]
pub struct UnsupportedOpenSshEnvironment;

#[cfg(not(any(unix, windows)))]
impl OpenSshEnvironment for UnsupportedOpenSshEnvironment {
    fn ssh_program(&self) -> &Path {
        Path::new("")
    }
    fn scp_program(&self) -> &Path {
        Path::new("")
    }
    fn known_hosts(&self) -> &Path {
        Path::new("")
    }
    fn temp_dir(&self) -> &Path {
        Path::new("")
    }
    fn write_private_temp(&self, _: &str, _: &[u8]) -> anyhow::Result<PrivateTemp> {
        Err(anyhow::anyhow!(
            "OpenSSH environment is not implemented on this platform"
        ))
    }
    fn write_askpass_helper(&self) -> anyhow::Result<PrivateTemp> {
        Err(anyhow::anyhow!(
            "OpenSSH environment is not implemented on this platform"
        ))
    }
}

#[cfg(unix)]
pub type PlatformOpenSshEnvironment = UnixOpenSshEnvironment;
#[cfg(windows)]
pub type PlatformOpenSshEnvironment = WindowsOpenSshEnvironment;
#[cfg(not(any(unix, windows)))]
pub type PlatformOpenSshEnvironment = UnsupportedOpenSshEnvironment;

pub fn open_ssh_environment(temp_dir: PathBuf, known_hosts: PathBuf) -> PlatformOpenSshEnvironment {
    #[cfg(windows)]
    let (ssh, scp) = (PathBuf::from("ssh.exe"), PathBuf::from("scp.exe"));
    #[cfg(not(windows))]
    let (ssh, scp) = (PathBuf::from("ssh"), PathBuf::from("scp"));
    open_ssh_environment_with_tools(temp_dir, known_hosts, ssh, scp)
}

pub fn open_ssh_environment_with_tools(
    temp_dir: PathBuf,
    known_hosts: PathBuf,
    ssh_program: PathBuf,
    scp_program: PathBuf,
) -> PlatformOpenSshEnvironment {
    #[cfg(unix)]
    {
        UnixOpenSshEnvironment::new(temp_dir, known_hosts, ssh_program, scp_program)
    }
    #[cfg(windows)]
    {
        WindowsOpenSshEnvironment::new(temp_dir, known_hosts, ssh_program, scp_program)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (temp_dir, known_hosts, ssh_program, scp_program);
        UnsupportedOpenSshEnvironment
    }
}

pub fn default_known_hosts() -> PathBuf {
    platform_paths().default_known_hosts()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn unix_environment_centralizes_tools_and_private_helper() {
        let dir = tempfile::tempdir().unwrap();
        let env = open_ssh_environment_with_tools(
            dir.path().join("tmp"),
            dir.path().join("known_hosts"),
            PathBuf::from("fake-ssh"),
            PathBuf::from("fake-scp"),
        );
        assert_eq!(env.ssh_program(), Path::new("fake-ssh"));
        assert_eq!(env.scp_program(), Path::new("fake-scp"));
        assert_eq!(env.known_hosts(), dir.path().join("known_hosts"));
        let helper = env.write_askpass_helper().unwrap();
        assert!(helper.path().is_file());
        assert!(private_fs()
            .validate_private_regular_file(helper.path())
            .is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn windows_environment_uses_exe_tools_and_cmd_helper_with_private_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let env = open_ssh_environment(dir.path().join("tmp"), dir.path().join("known_hosts"));
        assert_eq!(env.ssh_program(), Path::new("ssh.exe"));
        assert_eq!(env.scp_program(), Path::new("scp.exe"));

        let fake = open_ssh_environment_with_tools(
            dir.path().join("fake-tmp"),
            dir.path().join("known_hosts"),
            PathBuf::from("fake-ssh.exe"),
            PathBuf::from("fake-scp.exe"),
        );
        assert_eq!(fake.ssh_program(), Path::new("fake-ssh.exe"));
        assert_eq!(fake.scp_program(), Path::new("fake-scp.exe"));

        let helper = env.write_askpass_helper().unwrap();
        assert_eq!(
            helper.path().extension().and_then(|s| s.to_str()),
            Some("cmd")
        );
        let script = std::fs::read_to_string(helper.path()).unwrap();
        assert!(script.contains("powershell.exe"));
        assert!(script.contains("SM_ASKPASS_MAP"));
        assert!(private_fs()
            .validate_private_regular_file(helper.path())
            .is_ok());
        let path = helper.path().to_path_buf();
        drop(helper);
        assert!(!path.exists());
    }
}
