//! Profile storage under `vault/profiles/`.
//!
//! Profiles never store secret **plaintext**. SSH/HTTP profiles hold connection
//! params + secret refs; **config** profiles hold arbitrary JSON with
//! `{"$secret":"name"}` nodes for sensitive fields (refs only, never values).

use chrono::{DateTime, Utc};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::machine::{current_machine_id, validate_machine_selector};
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::tombstone::{SyncItemKind, TombstoneRecord, TombstoneStore};
use crate::types::{default_revision, normalize_description, validate_description};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_machine: Option<String>,
    #[serde(default = "default_revision")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_machine: Option<String>,
    #[serde(default = "default_revision")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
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

    pub fn description(&self) -> Option<&str> {
        match self {
            Self::Ssh(p) => p.description.as_deref(),
            Self::Config(p) => p.description.as_deref(),
        }
    }

    pub fn via_machine(&self) -> Option<&str> {
        match self {
            Self::Ssh(p) => p.via_machine.as_deref(),
            Self::Config(p) => p.via_machine.as_deref(),
        }
    }

    pub fn revision(&self) -> u64 {
        match self {
            Self::Ssh(p) => p.revision,
            Self::Config(p) => p.revision,
        }
    }

    pub fn updated_at(&self) -> DateTime<Utc> {
        match self {
            Self::Ssh(p) => p.updated_at,
            Self::Config(p) => p.updated_at,
        }
    }

    pub fn updated_by(&self) -> Option<&str> {
        match self {
            Self::Ssh(p) => p.updated_by.as_deref(),
            Self::Config(p) => p.updated_by.as_deref(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Ssh(p) => p.validate(),
            Self::Config(p) => p.validate(),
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
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_machine: Option<String>,
    #[serde(default = "default_revision")]
    pub revision: u64,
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
            description: p.description.clone(),
            via_machine: p.via_machine.clone(),
            revision: p.revision,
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
            description: p.description.clone(),
            via_machine: p.via_machine.clone(),
            revision: p.revision,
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
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub via_machine: Option<String>,
}

/// Input for creating/updating a config profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigProfileInput {
    pub name: String,
    pub data: Value,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub via_machine: Option<String>,
}

impl SshProfile {
    pub fn validate(&self) -> Result<()> {
        validate_profile_name(&self.name)?;
        validate_ssh_host(&self.host)?;
        validate_ssh_user(&self.user)?;
        if self.port == 0 {
            return Err(Error::InvalidInput("port must be non-zero".into()));
        }
        validate_strict_host_key_checking(&self.options.strict_host_key_checking)?;
        if self.auth.secret_ref().is_empty() {
            return Err(Error::InvalidInput("auth.secret must not be empty".into()));
        }
        for (i, j) in self.jumps.iter().enumerate() {
            validate_ssh_host(&j.host)
                .map_err(|e| Error::InvalidInput(format!("jumps[{i}].host: {e}")))?;
            validate_ssh_user(&j.user)
                .map_err(|e| Error::InvalidInput(format!("jumps[{i}].user: {e}")))?;
            if j.auth.secret_ref().is_empty() {
                return Err(Error::InvalidInput(format!(
                    "jumps[{i}].auth.secret must be non-empty"
                )));
            }
            if j.port == 0 {
                return Err(Error::InvalidInput(format!(
                    "jumps[{i}].port must be non-zero"
                )));
            }
        }
        validate_description(self.description.as_deref())?;
        if let Some(via) = self.via_machine.as_deref() {
            validate_machine_selector(via)?;
        }
        if self.revision == 0 {
            return Err(Error::InvalidInput(
                "profile revision must be at least 1".into(),
            ));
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
        validate_description(self.description.as_deref())?;
        if let Some(via) = self.via_machine.as_deref() {
            validate_machine_selector(via)?;
        }
        if self.revision == 0 {
            return Err(Error::InvalidInput(
                "profile revision must be at least 1".into(),
            ));
        }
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
                let name = map.get("$secret").and_then(|v| v.as_str()).ok_or_else(|| {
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
        return Err(Error::InvalidInput("$secret name must not be empty".into()));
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

/// Validate an SSH hostname or IP literal to prevent OpenSSH option injection
/// and temporary `ssh_config` directive/newline injection.
pub fn validate_ssh_host(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 255 {
        return Err(Error::InvalidInput(
            "ssh host must be 1..=255 characters".into(),
        ));
    }
    if host.starts_with('-') {
        return Err(Error::InvalidInput(
            "ssh host must not start with '-'".into(),
        ));
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\'' | '"' | '`'))
    {
        return Err(Error::InvalidInput(
            "ssh host must not contain whitespace, control characters, or quotes".into(),
        ));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
    {
        return Err(Error::InvalidInput(
            "ssh host contains disallowed characters".into(),
        ));
    }
    if host.contains('[') || host.contains(']') {
        let valid_bracket = host.starts_with('[')
            && host.ends_with(']')
            && host.len() > 2
            && !host[1..host.len() - 1].contains(['[', ']']);
        if !valid_bracket {
            return Err(Error::InvalidInput(
                "ssh host has malformed IPv6 brackets".into(),
            ));
        }
    }
    Ok(())
}

/// Validate an SSH username to prevent OpenSSH option injection and `ssh_config` injection.
pub fn validate_ssh_user(user: &str) -> Result<()> {
    if user.is_empty() || user.len() > 128 {
        return Err(Error::InvalidInput(
            "ssh user must be 1..=128 characters".into(),
        ));
    }
    if user.starts_with('-') {
        return Err(Error::InvalidInput(
            "ssh user must not start with '-'".into(),
        ));
    }
    if user.chars().any(|c| {
        !c.is_ascii()
            || c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\'' | '"' | '`' | '%' | '=' | '/' | '\\' | ';' | '#' | '*' | '?' | ',' | ':'
            )
    }) {
        return Err(Error::InvalidInput(
            "ssh user contains disallowed characters".into(),
        ));
    }
    Ok(())
}

/// Validate `StrictHostKeyChecking` against the strict OpenSSH allowlist.
pub fn validate_strict_host_key_checking(value: &str) -> Result<()> {
    match value {
        "yes" | "no" | "accept-new" => Ok(()),
        _ => Err(Error::InvalidInput(
            "strict_host_key_checking must be one of 'yes', 'no', or 'accept-new'".into(),
        )),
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
        private_fs().ensure_private_dir(&self.paths.profiles_dir())
    }

    fn profile_path(&self, name: &str) -> PathBufSafe {
        PathBufSafe(profile_file_path(&self.paths, name))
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
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        self.ensure_dir()?;
        let now = Utc::now();
        let existing = self.get(&input.name).ok();
        let max_tomb_rev = TombstoneStore::max_revision_for_paths(
            &self.paths,
            SyncItemKind::Profile,
            &input.name,
        )?
        .unwrap_or(0);
        let (id, created_at, prev_rev, prev_desc, prev_via) = match existing {
            Some(Profile::Ssh(e)) => (
                e.id,
                e.created_at,
                Some(e.revision),
                e.description,
                e.via_machine,
            ),
            Some(Profile::Config(e)) => (
                e.id,
                e.created_at,
                Some(e.revision),
                e.description,
                e.via_machine,
            ),
            None => (Uuid::new_v4().to_string(), now, None, None, None),
        };
        let description = match input.description {
            Some(raw) => normalize_description(Some(raw))?,
            None => prev_desc,
        };
        let via_machine = match input.via_machine {
            Some(raw) => normalize_optional_selector(Some(raw))?,
            None => prev_via,
        };
        let revision = match prev_rev {
            Some(r) => r.max(max_tomb_rev).saturating_add(1),
            None if max_tomb_rev > 0 => max_tomb_rev.saturating_add(1),
            None => default_revision(),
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
            description,
            via_machine,
            revision,
            updated_by: current_machine_id(&self.paths),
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
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        self.ensure_dir()?;
        let now = Utc::now();
        let existing = self.get(&input.name).ok();
        let max_tomb_rev = TombstoneStore::max_revision_for_paths(
            &self.paths,
            SyncItemKind::Profile,
            &input.name,
        )?
        .unwrap_or(0);
        let (id, created_at, prev_rev, prev_desc, prev_via) = match existing {
            Some(Profile::Ssh(e)) => (
                e.id,
                e.created_at,
                Some(e.revision),
                e.description,
                e.via_machine,
            ),
            Some(Profile::Config(e)) => (
                e.id,
                e.created_at,
                Some(e.revision),
                e.description,
                e.via_machine,
            ),
            None => (Uuid::new_v4().to_string(), now, None, None, None),
        };
        let description = match input.description {
            Some(raw) => normalize_description(Some(raw))?,
            None => prev_desc,
        };
        let via_machine = match input.via_machine {
            Some(raw) => normalize_optional_selector(Some(raw))?,
            None => prev_via,
        };
        let revision = match prev_rev {
            Some(r) => r.max(max_tomb_rev).saturating_add(1),
            None if max_tomb_rev > 0 => max_tomb_rev.saturating_add(1),
            None => default_revision(),
        };
        let profile = ConfigProfile {
            id,
            name: input.name,
            action: ProfileAction::Config,
            data: input.data,
            labels: input.labels,
            description,
            via_machine,
            revision,
            updated_by: current_machine_id(&self.paths),
            created_at,
            updated_at: now,
        };
        profile.validate()?;
        write_json_private(&self.profile_path(&profile.name).0, &profile)?;
        Ok(profile)
    }

    /// Update only `description` and/or `via_machine` metadata on an existing profile.
    ///
    /// Uses tri-state semantics for each field:
    /// - `None`: keep existing value
    /// - `Some(None)`: clear value
    /// - `Some(Some(val))`: set normalized value
    pub fn update_metadata(
        &self,
        name: &str,
        description: Option<Option<String>>,
        via_machine: Option<Option<String>>,
    ) -> Result<Profile> {
        validate_profile_name(name)?;
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let mut profile = self.get(name)?;
        let max_tomb_rev =
            TombstoneStore::max_revision_for_paths(&self.paths, SyncItemKind::Profile, name)?
                .unwrap_or(0);
        let now = Utc::now();
        let actor = current_machine_id(&self.paths);

        let desc_patch = match description {
            Some(opt) => Some(normalize_description(opt)?),
            None => None,
        };
        let via_patch = match via_machine {
            Some(opt) => Some(normalize_optional_selector(opt)?),
            None => None,
        };

        match &mut profile {
            Profile::Ssh(p) => {
                if let Some(d) = desc_patch {
                    p.description = d;
                }
                if let Some(v) = via_patch {
                    p.via_machine = v;
                }
                p.revision = p.revision.max(max_tomb_rev).saturating_add(1);
                p.updated_at = now;
                p.updated_by = actor;
                p.validate()?;
            }
            Profile::Config(p) => {
                if let Some(d) = desc_patch {
                    p.description = d;
                }
                if let Some(v) = via_patch {
                    p.via_machine = v;
                }
                p.revision = p.revision.max(max_tomb_rev).saturating_add(1);
                p.updated_at = now;
                p.updated_by = actor;
                p.validate()?;
            }
        }
        Self::write_profile_locked(&self.paths, &profile)?;
        Ok(profile)
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        validate_profile_name(name)?;
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let path = self.profile_path(name).0;
        if !path.is_file() {
            return Err(Error::NotFound(format!("profile not found: {name}")));
        }
        let existing = profile_from_value(read_json_value(&path)?)?;
        private_fs().remove_private(&path)?;
        let tombstone = TombstoneRecord {
            kind: SyncItemKind::Profile,
            id: existing.id().to_string(),
            name: existing.name().to_string(),
            revision: existing.revision().saturating_add(1),
            deleted_at: Utc::now(),
            deleted_by: current_machine_id(&self.paths),
        };
        TombstoneStore::record_locked(&self.paths, tombstone)?;
        Ok(())
    }

    /// Alias for [`Self::delete`].
    pub fn remove(&self, name: &str) -> Result<()> {
        self.delete(name)
    }

    pub(crate) fn write_profile_locked(paths: &SmPaths, profile: &Profile) -> Result<()> {
        profile.validate()?;
        private_fs().ensure_private_dir(&paths.profiles_dir())?;
        write_json_private(&profile_file_path(paths, profile.name()), profile)
    }
}

pub(crate) fn profile_file_path(paths: &SmPaths, name: &str) -> std::path::PathBuf {
    // Store as sanitized filename; name may contain '/'.
    let safe = name.replace('/', "__");
    paths.profiles_dir().join(format!("{safe}.json"))
}

fn normalize_optional_selector(raw: Option<String>) -> Result<Option<String>> {
    match raw {
        None => Ok(None),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            validate_machine_selector(trimmed)?;
            Ok(Some(trimmed.to_string()))
        }
    }
}

struct PathBufSafe(std::path::PathBuf);

fn write_json_private<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)
        .map_err(|e| Error::Internal(format!("json encode: {e}")))?;
    private_fs().atomic_write_private(path, &data)
}

fn read_json_value(path: &Path) -> Result<Value> {
    private_fs().validate_private_regular_file(path)?;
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
                description: None,
                via_machine: None,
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
                description: None,
                via_machine: None,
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
                auth: ProfileAuth::Password { secret: "s".into() },
                jumps: vec![],
                options: SshOptions::default(),
                description: None,
                via_machine: None,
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
                description: None,
                via_machine: None,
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
                description: None,
                via_machine: None,
            })
            .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));

        let err = s
            .set_config(ConfigProfileInput {
                name: "bad2".into(),
                data: json!({ "api_key": { "$value": "sk-plain" } }),
                labels: vec![],
                description: None,
                via_machine: None,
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
            auth: ProfileAuth::Password { secret: "s".into() },
            jumps: vec![],
            options: SshOptions::default(),
            description: None,
            via_machine: None,
        })
        .unwrap();
        s.set_config(ConfigProfileInput {
            name: "cfg1".into(),
            data: json!({ "x": 1 }),
            labels: vec![],
            description: None,
            via_machine: None,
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
            description: None,
            via_machine: None,
        })
        .unwrap();
        assert!(matches!(s.get_ssh("only-cfg"), Err(Error::InvalidInput(_))));
    }

    #[test]
    fn profile_description_via_machine_revision_and_tombstone_recreate() {
        let (_dir, s) = store();
        let local =
            crate::machine::LocalMachineIdentity::init_cluster(s.paths(), "work-mac").unwrap();

        let ssh = s
            .set_ssh(SshProfileInput {
                name: "customer/prod".into(),
                host: "10.20.0.5".into(),
                port: 22,
                user: "ops".into(),
                auth: ProfileAuth::Password {
                    secret: "ssh/cust".into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
                description: Some("Customer production host".into()),
                via_machine: Some("office-mac".into()),
            })
            .unwrap();
        assert_eq!(ssh.description.as_deref(), Some("Customer production host"));
        assert_eq!(ssh.via_machine.as_deref(), Some("office-mac"));
        assert_eq!(ssh.revision, 1);
        assert_eq!(ssh.updated_by.as_deref(), Some(local.machine_id.as_str()));

        let list_entry = ProfileListEntry::from(&ssh);
        assert_eq!(
            list_entry.description.as_deref(),
            Some("Customer production host")
        );
        assert_eq!(list_entry.via_machine.as_deref(), Some("office-mac"));
        assert_eq!(list_entry.revision, 1);

        // Updating without description/via preserves both and bumps revision.
        let ssh2 = s
            .set_ssh(SshProfileInput {
                name: "customer/prod".into(),
                host: "10.20.0.6".into(),
                port: 2222,
                user: "ops".into(),
                auth: ProfileAuth::Password {
                    secret: "ssh/cust".into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
                description: None,
                via_machine: None,
            })
            .unwrap();
        assert_eq!(ssh2.id, ssh.id);
        assert_eq!(ssh2.revision, 2);
        assert_eq!(
            ssh2.description.as_deref(),
            Some("Customer production host")
        );
        assert_eq!(ssh2.via_machine.as_deref(), Some("office-mac"));

        // Explicit tri-state metadata update.
        let updated = s
            .update_metadata("customer/prod", Some(Some("New note".into())), Some(None))
            .unwrap();
        assert_eq!(updated.description(), Some("New note"));
        assert_eq!(updated.via_machine(), None);
        assert_eq!(updated.revision(), 3);

        // Delete records tombstone (revision = 4), recreate starts at revision = 5.
        s.delete("customer/prod").unwrap();
        let tombs = TombstoneStore::new(s.paths().clone()).list().unwrap();
        assert_eq!(tombs.len(), 1);
        assert_eq!(tombs[0].kind, SyncItemKind::Profile);
        assert_eq!(tombs[0].revision, 4);

        let recreated = s
            .set_config(ConfigProfileInput {
                name: "customer/prod".into(),
                data: json!({"endpoint": "https://api.example"}),
                labels: vec!["api".into()],
                description: Some("Rebuilt as config".into()),
                via_machine: Some("bastion-linux".into()),
            })
            .unwrap();
        assert_eq!(recreated.revision, 5);
        assert_eq!(recreated.description.as_deref(), Some("Rebuilt as config"));
        assert_eq!(recreated.via_machine.as_deref(), Some("bastion-linux"));
        let cfg_entry = ProfileListEntry::from(&recreated);
        assert_eq!(cfg_entry.description.as_deref(), Some("Rebuilt as config"));
        assert_eq!(cfg_entry.via_machine.as_deref(), Some("bastion-linux"));
    }

    #[test]
    fn legacy_profile_json_deserializes_with_defaults() {
        let legacy_ssh = r#"{
            "id": "p-1",
            "name": "old-ssh",
            "action": "ssh",
            "host": "1.2.3.4",
            "port": 22,
            "user": "root",
            "auth": {"type": "password", "secret": "s1"}
        }"#;
        let p: Profile = serde_json::from_str(legacy_ssh).unwrap();
        assert_eq!(p.description(), None);
        assert_eq!(p.via_machine(), None);
        assert_eq!(p.revision(), 1);
        assert_eq!(p.updated_by(), None);
    }
}
