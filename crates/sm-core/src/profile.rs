//! Profile storage under `vault/profiles/`.
//!
//! Profiles never store secret **plaintext**. SSH/HTTP profiles hold connection
//! params + secret refs; **config** profiles hold arbitrary JSON with
//! `{"$secret":"name"}` nodes for sensitive fields (refs only, never values).

use chrono::{DateTime, Utc};
use fs_err as fs;
use fs_err::os::unix::fs::OpenOptionsExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
    /// Generic non-secret configuration package for agents (LLM, services, …).
    Config,
}

impl ProfileAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Http => "http",
            Self::Config => "config",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ssh" => Some(Self::Ssh),
            "http" => Some(Self::Http),
            "config" => Some(Self::Config),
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

/// One hop in a ProxyJump chain.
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
    /// Ordered jump chain (jump0 → … → target). Executed by use.ssh (P4).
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

fn default_action_config() -> ProfileAction {
    ProfileAction::Config
}

/// Generic configuration profile: non-sensitive fields + `$secret` refs.
///
/// Sensitive values must be referenced as pure objects:
/// `{"$secret": "vault/secret-name"}` — never plaintext tokens/passwords.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_action_config")]
    pub action: ProfileAction,
    /// Arbitrary JSON (object recommended). Secret leaves are `{"$secret":"…"}`.
    pub data: Value,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

/// Discriminated profile stored on disk / returned by profile.get.
#[derive(Debug, Clone, PartialEq)]
pub enum Profile {
    Ssh(SshProfile),
    Config(ConfigProfile),
}

impl Profile {
    pub fn name(&self) -> &str {
        match self {
            Self::Ssh(p) => &p.name,
            Self::Config(p) => &p.name,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Ssh(p) => &p.id,
            Self::Config(p) => &p.id,
        }
    }

    pub fn action(&self) -> ProfileAction {
        match self {
            Self::Ssh(p) => p.action,
            Self::Config(p) => p.action,
        }
    }

    pub fn as_ssh(&self) -> Option<&SshProfile> {
        match self {
            Self::Ssh(p) => Some(p),
            _ => None,
        }
    }

    pub fn as_config(&self) -> Option<&ConfigProfile> {
        match self {
            Self::Config(p) => Some(p),
            _ => None,
        }
    }

    /// All secret refs declared by this profile (SSH auth chain or config `$secret` nodes).
    pub fn all_secret_refs(&self) -> Vec<String> {
        match self {
            Self::Ssh(p) => p.all_secret_refs(),
            Self::Config(p) => collect_secret_refs(&p.data),
        }
    }
}

impl Serialize for Profile {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Ssh(p) => p.serialize(serializer),
            Self::Config(p) => p.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Profile {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        profile_from_value(value).map_err(serde::de::Error::custom)
    }
}

fn profile_from_value(value: Value) -> Result<Profile> {
    let action = value
        .get("action")
        .and_then(|a| a.as_str())
        .unwrap_or("ssh");
    match action {
        "ssh" => {
            let p: SshProfile = serde_json::from_value(value)
                .map_err(|e| Error::Internal(format!("ssh profile decode: {e}")))?;
            Ok(Profile::Ssh(p))
        }
        "config" => {
            let p: ConfigProfile = serde_json::from_value(value)
                .map_err(|e| Error::Internal(format!("config profile decode: {e}")))?;
            Ok(Profile::Config(p))
        }
        "http" => Err(Error::InvalidInput(
            "http profiles are not implemented as first-class storage yet; use ad-hoc use.http or config profile"
                .into(),
        )),
        other => Err(Error::InvalidInput(format!(
            "unknown profile action: {other}"
        ))),
    }
}

/// Metadata-only view safe for list (no secret values).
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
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
            secret_refs: p.all_secret_refs(),
            labels: vec![],
        }
    }
}

impl From<&ConfigProfile> for ProfileListEntry {
    fn from(p: &ConfigProfile) -> Self {
        let refs = collect_secret_refs(&p.data);
        let first = refs.first().cloned().unwrap_or_default();
        Self {
            name: p.name.clone(),
            action: ProfileAction::Config,
            host: String::new(),
            port: 0,
            user: String::new(),
            auth_type: String::new(),
            secret_ref: first,
            jump_count: 0,
            secret_refs: refs,
            labels: p.labels.clone(),
        }
    }
}

impl From<&Profile> for ProfileListEntry {
    fn from(p: &Profile) -> Self {
        match p {
            Profile::Ssh(s) => ProfileListEntry::from(s),
            Profile::Config(c) => ProfileListEntry::from(c),
        }
    }
}

/// Input for creating/updating an SSH profile (id/timestamps assigned by store).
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

/// Input for creating/updating a config profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigProfileInput {
    pub name: String,
    pub data: Value,
    #[serde(default)]
    pub labels: Vec<String>,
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

impl ConfigProfile {
    pub fn validate(&self) -> Result<()> {
        validate_profile_name(&self.name)?;
        if self.action != ProfileAction::Config {
            return Err(Error::InvalidInput(
                "config profile action must be 'config'".into(),
            ));
        }
        validate_config_data(&self.data)?;
        Ok(())
    }

    pub fn all_secret_refs(&self) -> Vec<String> {
        collect_secret_refs(&self.data)
    }
}

/// Collect all `$secret` refs from a config JSON tree (deduped, stable order).
pub fn collect_secret_refs(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    walk_secret_refs(value, &mut out);
    out.sort();
    out.dedup();
    out
}

fn walk_secret_refs(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(name)) = map.get("$secret") {
                out.push(name.clone());
                // Pure ref node: do not recurse into other keys (validated separately).
                return;
            }
            for v in map.values() {
                walk_secret_refs(v, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_secret_refs(item, out);
            }
        }
        _ => {}
    }
}

/// Validate config `data`: `$secret` nodes must be pure ref objects with valid names.
pub fn validate_config_data(value: &Value) -> Result<()> {
    validate_config_node(value, "$")
}

fn validate_config_node(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::Object(map) => {
            if map.contains_key("$secret") {
                if map.len() != 1 {
                    return Err(Error::InvalidInput(format!(
                        "{path}: secret ref object must contain only \"$secret\" (no other keys)"
                    )));
                }
                let name = map
                    .get("$secret")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        Error::InvalidInput(format!("{path}.$secret must be a string secret name"))
                    })?;
                validate_secret_ref_name(name)?;
                return Ok(());
            }
            // Reject common mistaken plaintext key dumps at top-ish level? Soft: only
            // reject objects that look like they embed `$value` / plaintext password fields
            // alongside claimed secret — keep simple: no `$value` key allowed.
            if map.contains_key("$value") {
                return Err(Error::InvalidInput(format!(
                    "{path}: \"$value\" is not allowed in config profiles; store secrets via sm set and reference with {{\"$secret\":\"name\"}}"
                )));
            }
            for (k, v) in map {
                let child = format!("{path}.{k}");
                validate_config_node(v, &child)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let child = format!("{path}[{i}]");
                validate_config_node(item, &child)?;
            }
            Ok(())
        }
        Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null => Ok(()),
    }
}

/// Secret name rules (aligned with vault entry names).
pub fn validate_secret_ref_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::InvalidInput(
            "$secret name must not be empty".into(),
        ));
    }
    if name.len() > 256 {
        return Err(Error::InvalidInput("$secret name too long".into()));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '/')
    {
        return Err(Error::InvalidInput(
            "$secret name may only contain alphanumerics, '/', '_', '-', '.'".into(),
        ));
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains("//") {
        return Err(Error::InvalidInput(
            "$secret name must not start/end with '/' or contain '//'".into(),
        ));
    }
    Ok(())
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

    pub fn list(&self, action_filter: Option<ProfileAction>) -> Result<Vec<Profile>> {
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
            match read_json_value(&path).and_then(profile_from_value) {
                Ok(p) => {
                    if action_filter.is_none() || action_filter == Some(p.action()) {
                        out.push(p);
                    }
                }
                Err(_) => continue,
            }
        }
        out.sort_by(|a, b| a.name().cmp(b.name()));
        Ok(out)
    }

    pub fn get(&self, name: &str) -> Result<Profile> {
        validate_profile_name(name)?;
        let path = self.profile_path(name).0;
        if !path.is_file() {
            return Err(Error::NotFound(format!("profile not found: {name}")));
        }
        let value = read_json_value(&path)?;
        let p = profile_from_value(value)?;
        Ok(p)
    }

    /// Convenience: load and require SSH action.
    pub fn get_ssh(&self, name: &str) -> Result<SshProfile> {
        match self.get(name)? {
            Profile::Ssh(p) => Ok(p),
            Profile::Config(_) => Err(Error::InvalidInput(format!(
                "profile '{name}' is a config profile, not ssh"
            ))),
        }
    }

    pub fn set_ssh(&self, input: SshProfileInput) -> Result<SshProfile> {
        validate_profile_name(&input.name)?;
        self.ensure_dir()?;
        let now = Utc::now();
        let existing = self.get(&input.name).ok();
        let (id, created_at) = match existing {
            Some(Profile::Ssh(e)) => (e.id, e.created_at),
            Some(Profile::Config(e)) => (e.id, e.created_at),
            None => (Uuid::new_v4().to_string(), now),
        };
        let profile = SshProfile {
            id,
            name: input.name,
            action: ProfileAction::Ssh,
            host: input.host,
            port: input.port,
            user: input.user,
            auth: input.auth,
            jumps: input.jumps,
            options: input.options,
            created_at,
            updated_at: now,
        };
        profile.validate()?;
        write_json_private(&self.profile_path(&profile.name).0, &profile)?;
        Ok(profile)
    }

    /// Backward-compatible alias for SSH set.
    pub fn set(&self, input: SshProfileInput) -> Result<SshProfile> {
        self.set_ssh(input)
    }

    pub fn set_config(&self, input: ConfigProfileInput) -> Result<ConfigProfile> {
        validate_profile_name(&input.name)?;
        self.ensure_dir()?;
        let now = Utc::now();
        let existing = self.get(&input.name).ok();
        let (id, created_at) = match existing {
            Some(Profile::Ssh(e)) => (e.id, e.created_at),
            Some(Profile::Config(e)) => (e.id, e.created_at),
            None => (Uuid::new_v4().to_string(), now),
        };
        let profile = ConfigProfile {
            id,
            name: input.name,
            action: ProfileAction::Config,
            data: input.data,
            labels: input.labels,
            created_at,
            updated_at: now,
        };
        profile.validate()?;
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

fn read_json_value(path: &Path) -> Result<Value> {
    let data = fs::read(path)?;
    serde_json::from_slice(&data).map_err(|e| Error::Internal(format!("json decode: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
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

        let got = s.get_ssh("prod").unwrap();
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
        let got = s.get_ssh("with-jump").unwrap();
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

    #[test]
    fn config_profile_roundtrip_and_refs() {
        let (_dir, s) = store();
        let data = json!({
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-4o",
            "api_key": { "$secret": "llm/openai" },
            "extra_headers": {
                "X-Org": "acme",
                "Authorization": { "$secret": "llm/openai" }
            }
        });
        let p = s
            .set_config(ConfigProfileInput {
                name: "llm/openai".into(),
                data,
                labels: vec!["llm".into(), "openai".into()],
            })
            .unwrap();
        assert_eq!(p.action, ProfileAction::Config);
        assert_eq!(p.all_secret_refs(), vec!["llm/openai".to_string()]);

        let got = s.get("llm/openai").unwrap();
        let cfg = got.as_config().unwrap();
        assert_eq!(cfg.data["model"], "gpt-4o");
        assert_eq!(cfg.data["api_key"]["$secret"], "llm/openai");
        // no plaintext key material
        let raw = fs::read_to_string(s.profile_path("llm/openai").0).unwrap();
        assert!(!raw.contains("sk-"));
        assert!(raw.contains("$secret"));

        let list = s.list(Some(ProfileAction::Config)).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name(), "llm/openai");
    }

    #[test]
    fn config_rejects_impure_secret_object_and_value_key() {
        let (_dir, s) = store();
        let err = s
            .set_config(ConfigProfileInput {
                name: "bad1".into(),
                data: json!({ "api_key": { "$secret": "a", "extra": 1 } }),
                labels: vec![],
            })
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));

        let err = s
            .set_config(ConfigProfileInput {
                name: "bad2".into(),
                data: json!({ "api_key": { "$value": "sk-plain" } }),
                labels: vec![],
            })
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
    }

    #[test]
    fn list_mixed_ssh_and_config() {
        let (_dir, s) = store();
        s.set(SshProfileInput {
            name: "ssh1".into(),
            host: "h".into(),
            port: 22,
            user: "u".into(),
            auth: ProfileAuth::Password {
                secret: "s".into(),
            },
            jumps: vec![],
            options: SshOptions::default(),
        })
        .unwrap();
        s.set_config(ConfigProfileInput {
            name: "cfg1".into(),
            data: json!({ "x": 1 }),
            labels: vec![],
        })
        .unwrap();
        assert_eq!(s.list(None).unwrap().len(), 2);
        assert_eq!(s.list(Some(ProfileAction::Ssh)).unwrap().len(), 1);
        assert_eq!(s.list(Some(ProfileAction::Config)).unwrap().len(), 1);
    }

    #[test]
    fn get_ssh_rejects_config_profile() {
        let (_dir, s) = store();
        s.set_config(ConfigProfileInput {
            name: "only-cfg".into(),
            data: json!({}),
            labels: vec![],
        })
        .unwrap();
        assert!(matches!(
            s.get_ssh("only-cfg"),
            Err(Error::InvalidInput(_))
        ));
    }
}
