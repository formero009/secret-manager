//! Local-only authorized workspace registry (`$SM_HOME/workspaces.json`).
//!
//! Workspaces are bound to local filesystem paths on this machine and are never
//! synced to other machines. Sensitive directories (`$SM_HOME`, `~/.sm`, `~/.ssh`,
//! `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.config/gcloud`, `~/.docker`, `$HOME`,
//! and filesystem root) are rejected at registration time.

use chrono::{DateTime, Utc};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::{platform_paths, private_fs};
use crate::types::{normalize_description, validate_description};

pub const WORKSPACES_FORMAT_VERSION: u32 = 1;

fn default_workspaces_format_version() -> u32 {
    WORKSPACES_FORMAT_VERSION
}

/// Sandbox execution tier for an authorized workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WorkspaceMode {
    #[serde(rename = "readonly")]
    Readonly,
    #[default]
    #[serde(rename = "workspace-dev", alias = "workspace_dev")]
    WorkspaceDev,
    #[serde(rename = "full")]
    Full,
}

impl WorkspaceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Readonly => "readonly",
            Self::WorkspaceDev => "workspace-dev",
            Self::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "readonly" | "ro" => Some(Self::Readonly),
            "workspace-dev" | "workspace_dev" | "dev" => Some(Self::WorkspaceDev),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

impl std::fmt::Display for WorkspaceMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authorized local directory entry stored in `$SM_HOME/workspaces.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEntry {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub mode: WorkspaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkspacesFile {
    #[serde(default = "default_workspaces_format_version")]
    format_version: u32,
    #[serde(default)]
    workspaces: Vec<WorkspaceEntry>,
}

impl Default for WorkspacesFile {
    fn default() -> Self {
        Self {
            format_version: WORKSPACES_FORMAT_VERSION,
            workspaces: Vec::new(),
        }
    }
}

/// Validate a workspace name (short identifier without path separators).
pub fn validate_workspace_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(Error::InvalidInput(
            "workspace name must be 1..=128 characters".into(),
        ));
    }
    if name == "." || name == ".." {
        return Err(Error::InvalidInput(
            "workspace name must not be '.' or '..'".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(Error::InvalidInput(
            "workspace name may only contain ASCII alphanumerics, '-', '_' and '.'".into(),
        ));
    }
    Ok(())
}

/// Local workspace registry bound to [`SmPaths`].
pub struct WorkspaceStore {
    paths: SmPaths,
}

impl WorkspaceStore {
    pub fn new(paths: SmPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &SmPaths {
        &self.paths
    }

    /// Register a new local workspace directory.
    ///
    /// Canonicalizes `path`, verifies it is an existing directory, rejects
    /// sensitive locations (`$SM_HOME`, `~/.sm`, `~/.ssh`, `~/.aws`, `~/.kube`,
    /// `~/.gnupg`, `~/.config/gcloud`, `~/.docker`, `$HOME`, filesystem root),
    /// and fails with [`Error::AlreadyExists`] if `name` is already registered.
    pub fn add(
        &self,
        name: &str,
        path: impl AsRef<Path>,
        mode: WorkspaceMode,
        description: Option<String>,
    ) -> Result<WorkspaceEntry> {
        self.register(name, path.as_ref(), mode, description, false)
    }

    /// Register or update a local workspace directory by name.
    pub fn upsert(
        &self,
        name: &str,
        path: impl AsRef<Path>,
        mode: WorkspaceMode,
        description: Option<String>,
    ) -> Result<WorkspaceEntry> {
        self.register(name, path.as_ref(), mode, description, true)
    }

    fn register(
        &self,
        name: &str,
        raw_path: &Path,
        mode: WorkspaceMode,
        description: Option<String>,
        allow_overwrite: bool,
    ) -> Result<WorkspaceEntry> {
        validate_workspace_name(name)?;
        let description = normalize_description(description)?;
        let canonical = validate_and_canonicalize_workspace_dir(&self.paths, raw_path)?;
        let path_str = canonical
            .to_str()
            .ok_or_else(|| Error::InvalidInput("workspace path must be valid UTF-8".into()))?
            .to_string();

        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let mut file = self.load_file()?;
        let now = Utc::now();

        let entry = if let Some(existing) = file.workspaces.iter_mut().find(|w| w.name == name) {
            if !allow_overwrite {
                return Err(Error::AlreadyExists(format!(
                    "workspace already exists: {name}"
                )));
            }
            existing.path = path_str;
            existing.mode = mode;
            if description.is_some() {
                existing.description = description;
            }
            existing.updated_at = now;
            existing.clone()
        } else {
            let entry = WorkspaceEntry {
                name: name.to_string(),
                path: path_str,
                mode,
                description,
                created_at: now,
                updated_at: now,
            };
            file.workspaces.push(entry.clone());
            entry
        };

        self.save_file_locked(&mut file)?;
        Ok(entry)
    }

    /// Remove a registered workspace by name.
    pub fn remove(&self, name: &str) -> Result<WorkspaceEntry> {
        validate_workspace_name(name)?;
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let mut file = self.load_file()?;
        let idx = file
            .workspaces
            .iter()
            .position(|w| w.name == name)
            .ok_or_else(|| Error::NotFound(format!("workspace not found: {name}")))?;
        let removed = file.workspaces.remove(idx);
        self.save_file_locked(&mut file)?;
        Ok(removed)
    }

    /// List all registered workspaces sorted by name.
    pub fn list(&self) -> Result<Vec<WorkspaceEntry>> {
        let mut file = self.load_file()?;
        file.workspaces.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(file.workspaces)
    }

    /// Fetch a registered workspace strictly by name.
    pub fn get(&self, name: &str) -> Result<WorkspaceEntry> {
        validate_workspace_name(name)?;
        self.list()?
            .into_iter()
            .find(|w| w.name == name)
            .ok_or_else(|| Error::NotFound(format!("workspace not found: {name}")))
    }

    /// Resolve a workspace by registered name or by matching directory path.
    pub fn resolve(&self, selector: &str) -> Result<WorkspaceEntry> {
        let trimmed = selector.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidInput(
                "workspace selector must not be empty".into(),
            ));
        }
        let all = self.list()?;
        if let Some(entry) = all.iter().find(|w| w.name == trimmed) {
            return Ok(entry.clone());
        }
        let canonical_selector = fs::canonicalize(trimmed).ok();
        for entry in all {
            if entry.path == trimmed {
                return Ok(entry);
            }
            if let Some(ref target) = canonical_selector {
                if Path::new(&entry.path) == target.as_path()
                    || fs::canonicalize(&entry.path).ok().as_ref() == Some(target)
                {
                    return Ok(entry);
                }
            }
        }
        Err(Error::NotFound(format!("workspace not found: {trimmed}")))
    }

    fn load_file(&self) -> Result<WorkspacesFile> {
        let path = self.paths.workspaces_file();
        if !path.exists() {
            return Ok(WorkspacesFile::default());
        }
        private_fs().validate_private_regular_file(&path)?;
        let bytes = fs::read(&path)?;
        let file: WorkspacesFile = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Internal(format!("workspaces json decode: {e}")))?;
        for w in &file.workspaces {
            validate_workspace_name(&w.name)?;
            validate_description(w.description.as_deref())?;
        }
        Ok(file)
    }

    fn save_file_locked(&self, file: &mut WorkspacesFile) -> Result<()> {
        file.format_version = WORKSPACES_FORMAT_VERSION;
        file.workspaces.sort_by(|a, b| a.name.cmp(&b.name));
        let bytes = serde_json::to_vec_pretty(file)
            .map_err(|e| Error::Internal(format!("workspaces json encode: {e}")))?;
        private_fs().atomic_write_private(&self.paths.workspaces_file(), &bytes)
    }
}

fn validate_and_canonicalize_workspace_dir(paths: &SmPaths, raw_path: &Path) -> Result<PathBuf> {
    if raw_path.as_os_str().is_empty() {
        return Err(Error::InvalidInput(
            "workspace path must not be empty".into(),
        ));
    }
    let meta = fs::metadata(raw_path).map_err(|_| {
        Error::InvalidInput(format!(
            "workspace path does not exist: {}",
            raw_path.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(Error::InvalidInput(format!(
            "workspace path is not a directory: {}",
            raw_path.display()
        )));
    }
    let canonical = fs::canonicalize(raw_path)?;

    // Reject filesystem root (`/` or drive root).
    if canonical.parent().is_none() {
        return Err(Error::InvalidInput(
            "filesystem root cannot be registered as a workspace".into(),
        ));
    }

    // Reject `$SM_HOME`, its subdirectories, or any ancestor containing `$SM_HOME`.
    let sm_home = canonicalize_best_effort(paths.root());
    if canonical.starts_with(&sm_home) || sm_home.starts_with(&canonical) {
        return Err(Error::InvalidInput(format!(
            "workspace path '{}' overlaps with SM_HOME and is forbidden",
            canonical.display()
        )));
    }

    // Reject user home directory itself and sensitive credential directories under `$HOME`.
    if let Ok(home_raw) = platform_paths().home_dir() {
        let home = canonicalize_best_effort(&home_raw);
        if canonical == home {
            return Err(Error::InvalidInput(
                "user home directory cannot be registered as a workspace".into(),
            ));
        }
        const SENSITIVE_REL: &[&str] = &[
            ".sm",
            ".ssh",
            ".aws",
            ".kube",
            ".gnupg",
            ".docker",
            ".config/gcloud",
        ];
        for rel in SENSITIVE_REL {
            let forbidden_raw = home.join(rel);
            let forbidden = canonicalize_best_effort(&forbidden_raw);
            if canonical.starts_with(&forbidden)
                || canonical.starts_with(&forbidden_raw)
                || forbidden.starts_with(&canonical)
            {
                return Err(Error::InvalidInput(format!(
                    "workspace path '{}' overlaps with sensitive directory '~/{rel}'",
                    canonical.display()
                )));
            }
        }
    }

    Ok(canonical)
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    // Canonicalize the deepest existing ancestor so symlinks like `/var` -> `/private/var`
    // match canonicalized workspace paths consistently.
    let mut missing = Vec::new();
    let mut cur = path.to_path_buf();
    while let Some(name) = cur.file_name().map(|n| n.to_os_string()) {
        if cur.exists() {
            break;
        }
        missing.push(name);
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cur = parent.to_path_buf(),
            _ => break,
        }
    }
    let mut base = fs::canonicalize(&cur).unwrap_or(cur);
    for component in missing.into_iter().rev() {
        base.push(component);
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn workspace_add_list_get_resolve_remove() {
        let base = tempdir().unwrap();
        let sm_home = base.path().join("sm_home");
        let repo_a = base.path().join("repo-a");
        let repo_b = base.path().join("repo-b");
        private_fs().ensure_private_dir(&sm_home).unwrap();
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&repo_b).unwrap();

        let store = WorkspaceStore::new(SmPaths::from_root(&sm_home));
        assert!(store.list().unwrap().is_empty());

        let added = store
            .add(
                "backend",
                &repo_a,
                WorkspaceMode::WorkspaceDev,
                Some("Main backend service".into()),
            )
            .unwrap();
        assert_eq!(added.name, "backend");
        assert_eq!(added.mode, WorkspaceMode::WorkspaceDev);
        assert_eq!(added.description.as_deref(), Some("Main backend service"));
        assert_eq!(
            PathBuf::from(&added.path),
            fs::canonicalize(&repo_a).unwrap()
        );

        // Duplicate name rejected by `add`.
        assert!(matches!(
            store.add("backend", &repo_b, WorkspaceMode::Readonly, None),
            Err(Error::AlreadyExists(_))
        ));

        // Resolve by name and by path.
        assert_eq!(store.resolve("backend").unwrap().path, added.path);
        assert_eq!(
            store.resolve(repo_a.to_str().unwrap()).unwrap().name,
            "backend"
        );

        // Mode serde compatibility (kebab-case and snake_case alias).
        assert_eq!(
            serde_json::to_string(&WorkspaceMode::WorkspaceDev).unwrap(),
            "\"workspace-dev\""
        );
        assert_eq!(
            serde_json::from_str::<WorkspaceMode>("\"workspace_dev\"").unwrap(),
            WorkspaceMode::WorkspaceDev
        );

        let removed = store.remove("backend").unwrap();
        assert_eq!(removed.name, "backend");
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn rejects_sm_home_and_sensitive_dirs_as_workspace() {
        let base = tempdir().unwrap();
        let sm_home = base.path().join("sm_home");
        let sm_vault = sm_home.join("vault");
        private_fs().ensure_private_dir(&sm_vault).unwrap();
        let store = WorkspaceStore::new(SmPaths::from_root(&sm_home));

        // Cannot register SM_HOME itself, its child, or its parent directory.
        assert!(matches!(
            store.add("self", &sm_home, WorkspaceMode::Readonly, None),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            store.add("vault", &sm_vault, WorkspaceMode::Readonly, None),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            store.add("parent", base.path(), WorkspaceMode::Readonly, None),
            Err(Error::InvalidInput(_))
        ));

        // Cannot register filesystem root or non-directory.
        let file = base.path().join("not-a-dir.txt");
        fs::write(&file, b"hi").unwrap();
        assert!(matches!(
            store.add("file", &file, WorkspaceMode::Readonly, None),
            Err(Error::InvalidInput(_))
        ));
        #[cfg(unix)]
        assert!(matches!(
            store.add("root", Path::new("/"), WorkspaceMode::Readonly, None),
            Err(Error::InvalidInput(_))
        ));

        // Cannot register ~/.ssh if it exists on the host (read-only check only).
        if let Ok(home) = platform_paths().home_dir() {
            assert!(matches!(
                store.add("home", &home, WorkspaceMode::Readonly, None),
                Err(Error::InvalidInput(_))
            ));
            let ssh_dir = home.join(".ssh");
            if ssh_dir.is_dir() {
                assert!(matches!(
                    store.add("ssh", &ssh_dir, WorkspaceMode::Readonly, None),
                    Err(Error::InvalidInput(_))
                ));
            }
        }
    }
}
