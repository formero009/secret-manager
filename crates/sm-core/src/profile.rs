//! SSH (and future HTTP) profile storage under `vault/profiles/`.
//! Profiles never store secret plaintext — only refs + connection params.

use chrono::{DateTime, Utc};
use fs_err as fs;
use fs_err::os::unix::fs::OpenOptionsExt;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::paths::SmPaths;

/// Profile action kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileAction {
    Ssh,
    Http,
}

impl ProfileAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Http => "http",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ssh" => Some(Self::Ssh),
            "http" => Some(Self::Http),
            _ => None,
        }
    }
}

/// Auth type referencing a vault secret by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProfileAuth {
    Password {
        /// Secret name (ref), never plaintext.
        secret: String,
    },
    PrivateKey {
        secret: String,
    },
}

impl ProfileAuth {
    pub fn auth_type(&self) -> &'static str {
        match self {
            Self::Password { .. } => "password",
            Self::PrivateKey { .. } => "private_key",
        }
    }

    pub fn secret_ref(&self) -> &str {
        match self {
            Self::Password { secret } | Self::PrivateKey { secret } => secret,
        }
    }
}

/// One hop in a ProxyJump chain (schema reserved; execution may be P4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHop {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    pub auth: ProfileAuth,
}

fn default_port() -> u16 {
    22
}

fn default_strict() -> String {
    "accept-new".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshOptions {
    #[serde(default = "default_strict")]
    pub strict_host_key_checking: String,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self {
            strict_host_key_checking: default_strict(),
        }
    }
}

/// Full SSH profile document (no secret plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_action_ssh")]
    pub action: ProfileAction,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    pub auth: ProfileAuth,
    /// Ordered jump chain (P3 may reject non-empty at exec time).
    #[serde(default)]
    pub jumps: Vec<JumpHop>,
    #[serde(default)]
    pub options: SshOptions,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

fn default_action_ssh() -> ProfileAction {
    ProfileAction::Ssh
}

/// Metadata-only view safe for list (no extra fields beyond connection meta).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileListEntry {
    pub name: String,
    pub action: ProfileAction,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth_type: String,
    pub secret_ref: String,
    pub jump_count: usize,
}

impl From<&SshProfile> for ProfileListEntry {
    fn from(p: &SshProfile) -> Self {
        Self {
            name: p.name.clone(),
            action: p.action,
            host: p.host.clone(),
            port: p.port,
            user: p.user.clone(),
            auth_type: p.auth.auth_type().to_string(),
            secret_ref: p.auth.secret_ref().to_string(),
            jump_count: p.jumps.len(),
        }
    }
}

/// Input for creating/updating a profile (id/timestamps assigned by store).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshProfileInput {
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    pub auth: ProfileAuth,
    #[serde(default)]
    pub jumps: Vec<JumpHop>,
    #[serde(default)]
    pub options: SshOptions,
}

impl SshProfile {
    pub fn validate(&self) -> Result<()> {
        validate_profile_name(&self.name)?;
        if self.host.is_empty() {
            return Err(Error::InvalidInput("host must not be empty".into()));
        }
        if self.user.is_empty() {
            return Err(Error::InvalidInput("user must not be empty".into()));
        }
        if self.port == 0 {
            return Err(Error::InvalidInput("port must be non-zero".into()));
        }
        if self.auth.secret_ref().is_empty() {
            return Err(Error::InvalidInput("auth.secret must not be empty".into()));
        }
        for (i, j) in self.jumps.iter().enumerate() {
            if j.host.is_empty() || j.user.is_empty() || j.auth.secret_ref().is_empty() {
                return Err(Error::InvalidInput(format!(
                    "jumps[{i}] host/user/auth.secret must be non-empty"
                )));
            }
            if j.port == 0 {
                return Err(Error::InvalidInput(format!("jumps[{i}].port must be non-zero")));
            }
        }
        Ok(())
    }

    /// All secret refs used by this profile (target + jumps).
    pub fn all_secret_refs(&self) -> Vec<String> {
        let mut refs = vec![self.auth.secret_ref().to_string()];
        for j in &self.jumps {
            refs.push(j.auth.secret_ref().to_string());
        }
        refs
    }
}

pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::InvalidInput("profile name must not be empty".into()));
    }
    if name.len() > 256 {
        return Err(Error::InvalidInput("profile name too long".into()));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '/')
    {
        return Err(Error::InvalidInput(
            "profile name may only contain alphanumerics, '/', '_', '-', '.'".into(),
        ));
    }
    Ok(())
}

/// Profile store bound to `SmPaths`.
pub struct ProfileStore {
    paths: SmPaths,
}

impl ProfileStore {
    pub fn new(paths: SmPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &SmPaths {
        &self.paths
    }

    fn ensure_dir(&self) -> Result<()> {
        fs::create_dir_all(self.paths.profiles_dir())?;
        #[cfg(unix)]
        {
            let mut perms = fs::metadata(self.paths.profiles_dir())?.permissions();
            perms.set_mode(0o700);
            fs::set_permissions(self.paths.profiles_dir(), perms)?;
        }
        Ok(())
    }

    fn profile_path(&self, name: &str) -> PathBufSafe {
        // Store as sanitized filename; name may contain '/'.
        let safe = name.replace('/', "__");
        PathBufSafe(self.paths.profiles_dir().join(format!("{safe}.json")))
    }

    pub fn list(&self, action_filter: Option<ProfileAction>) -> Result<Vec<SshProfile>> {
        let dir = self.paths.profiles_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for ent in fs::read_dir(&dir)? {
            let ent = ent?;
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match read_json::<SshProfile>(&path) {
                Ok(p) => {
                    if action_filter.is_none() || action_filter == Some(p.action) {
                        out.push(p);
                    }
                }
                Err(_) => continue,
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn get(&self, name: &str) -> Result<SshProfile> {
        validate_profile_name(name)?;
        let path = self.profile_path(name).0;
        if !path.is_file() {
            return Err(Error::NotFound(format!("profile not found: {name}")));
        }
        let p: SshProfile = read_json(&path)?;
        if p.name != name {
            // Allow filename mismatch recovery by name field.
        }
        Ok(p)
    }

    pub fn set(&self, input: SshProfileInput) -> Result<SshProfile> {
        validate_profile_name(&input.name)?;
        self.ensure_dir()?;
        let now = Utc::now();
        let existing = self.get(&input.name).ok();
        let profile = SshProfile {
            id: existing
                .as_ref()
                .map(|e| e.id.clone())
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: input.name,
            action: ProfileAction::Ssh,
            host: input.host,
            port: input.port,
            user: input.user,
            auth: input.auth,
            jumps: input.jumps,
            options: input.options,
            created_at: existing.map(|e| e.created_at).unwrap_or(now),
            updated_at: now,
        };
        profile.validate()?;
        // Remove any stale file if name changed encoding (not applicable for same name).
        write_json_private(&self.profile_path(&profile.name).0, &profile)?;
        Ok(profile)
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        validate_profile_name(name)?;
        let path = self.profile_path(name).0;
        if !path.is_file() {
            return Err(Error::NotFound(format!("profile not found: {name}")));
        }
        fs::remove_file(path)?;
        Ok(())
    }
}

struct PathBufSafe(std::path::PathBuf);

fn write_json_private<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_vec_pretty(value)
        .map_err(|e| Error::Internal(format!("json encode: {e}")))?;
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    let mut perms = fs::metadata(&tmp)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&tmp, perms)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let data = fs::read(path)?;
    serde_json::from_slice(&data).map_err(|e| Error::Internal(format!("json decode: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn store() -> (tempfile::TempDir, ProfileStore) {
        let dir = tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        fs::create_dir_all(paths.profiles_dir()).unwrap();
        (dir, ProfileStore::new(paths))
    }

    #[test]
    fn crud_roundtrip() {
        let (_dir, s) = store();
        let p = s
            .set(SshProfileInput {
                name: "prod".into(),
                host: "10.0.0.5".into(),
                port: 22,
                user: "deploy".into(),
                auth: ProfileAuth::Password {
                    secret: "ssh/prod".into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
            })
            .unwrap();
        assert_eq!(p.name, "prod");
        assert!(!p.id.is_empty());
        // disk has no password plaintext field value beyond secret ref name
        let raw = fs::read_to_string(s.profile_path("prod").0).unwrap();
        assert!(raw.contains("ssh/prod"));
        assert!(!raw.contains("hunter2"));

        let got = s.get("prod").unwrap();
        assert_eq!(got.host, "10.0.0.5");
        assert_eq!(got.auth.secret_ref(), "ssh/prod");

        let list = s.list(Some(ProfileAction::Ssh)).unwrap();
        assert_eq!(list.len(), 1);

        s.delete("prod").unwrap();
        assert!(matches!(s.get("prod"), Err(Error::NotFound(_))));
    }

    #[test]
    fn jumps_schema_preserved() {
        let (_dir, s) = store();
        let p = s
            .set(SshProfileInput {
                name: "with-jump".into(),
                host: "target".into(),
                port: 22,
                user: "root".into(),
                auth: ProfileAuth::PrivateKey {
                    secret: "ssh/target".into(),
                },
                jumps: vec![JumpHop {
                    host: "jumper".into(),
                    port: 22,
                    user: "jump".into(),
                    auth: ProfileAuth::Password {
                        secret: "ssh/jump".into(),
                    },
                }],
                options: SshOptions::default(),
            })
            .unwrap();
        assert_eq!(p.jumps.len(), 1);
        assert_eq!(p.all_secret_refs(), vec!["ssh/target", "ssh/jump"]);
        let got = s.get("with-jump").unwrap();
        assert_eq!(got.jumps[0].host, "jumper");
    }

    #[test]
    fn rejects_empty_host() {
        let (_dir, s) = store();
        let err = s
            .set(SshProfileInput {
                name: "bad".into(),
                host: "".into(),
                port: 22,
                user: "u".into(),
                auth: ProfileAuth::Password {
                    secret: "s".into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
            })
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
    }
}
