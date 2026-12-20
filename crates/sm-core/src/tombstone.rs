//! Soft-delete tombstones under `$SM_HOME/vault/tombstones.json`.
//!
//! Tombstones prevent deleted secrets, profiles, and managed machines from
//! resurrecting when stale peers later push older revisions during incremental
//! sync. Recreating an item with the same name allocates a revision strictly
//! greater than any historical tombstone for that name.

use chrono::{DateTime, Utc};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::migrate::acquire_mutation_lock;
use crate::paths::SmPaths;
use crate::platform::private_fs;
use crate::types::default_revision;

pub const TOMBSTONE_FORMAT_VERSION: u32 = 1;

fn default_tombstone_format_version() -> u32 {
    TOMBSTONE_FORMAT_VERSION
}

/// Shared vault entity category tracked by tombstones and sync merges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncItemKind {
    Secret,
    Profile,
    Machine,
}

impl SyncItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Profile => "profile",
            Self::Machine => "machine",
        }
    }
}

/// Record of a deleted shared vault item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneRecord {
    pub kind: SyncItemKind,
    pub id: String,
    pub name: String,
    #[serde(default = "default_revision")]
    pub revision: u64,
    pub deleted_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_by: Option<String>,
}

impl TombstoneRecord {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() || self.id.len() > 256 || self.id.contains('\0') {
            return Err(Error::InvalidInput(
                "tombstone id must be non-empty and valid".into(),
            ));
        }
        if self.name.trim().is_empty() || self.name.len() > 256 || self.name.contains('\0') {
            return Err(Error::InvalidInput(
                "tombstone name must be non-empty and valid".into(),
            ));
        }
        if self.revision == 0 {
            return Err(Error::InvalidInput(
                "tombstone revision must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// On-disk serialization envelope for `$SM_HOME/vault/tombstones.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneFile {
    #[serde(default = "default_tombstone_format_version")]
    pub format_version: u32,
    #[serde(default)]
    pub tombstones: Vec<TombstoneRecord>,
}

impl Default for TombstoneFile {
    fn default() -> Self {
        Self {
            format_version: TOMBSTONE_FORMAT_VERSION,
            tombstones: Vec::new(),
        }
    }
}

impl TombstoneFile {
    pub fn validate(&self) -> Result<()> {
        if self.format_version != TOMBSTONE_FORMAT_VERSION {
            return Err(Error::InvalidInput(format!(
                "unsupported tombstone format version: {}",
                self.format_version
            )));
        }
        for record in &self.tombstones {
            record.validate()?;
        }
        Ok(())
    }
}

/// Deterministic comparison key for tombstones sharing the same `(kind, id)`.
pub(crate) fn tombstone_version_key(t: &TombstoneRecord) -> (u64, DateTime<Utc>, &str, &str) {
    (
        t.revision,
        t.deleted_at,
        t.deleted_by.as_deref().unwrap_or(""),
        t.id.as_str(),
    )
}

/// Store for reading and recording tombstones under `SmPaths`.
pub struct TombstoneStore {
    paths: SmPaths,
}

impl TombstoneStore {
    pub fn new(paths: SmPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &SmPaths {
        &self.paths
    }

    /// List all tombstones sorted deterministically. Returns empty if none exist.
    pub fn list(&self) -> Result<Vec<TombstoneRecord>> {
        Self::load_all(&self.paths)
    }

    /// Highest historical tombstone revision for `(kind, name)`, if any.
    pub fn max_revision_for(&self, kind: SyncItemKind, name: &str) -> Result<Option<u64>> {
        Self::max_revision_for_paths(&self.paths, kind, name)
    }

    /// Highest historical tombstone revision for `(kind, id)`, if any.
    pub fn max_revision_for_id(&self, kind: SyncItemKind, id: &str) -> Result<Option<u64>> {
        Self::max_revision_for_id_paths(&self.paths, kind, id)
    }

    /// Record a tombstone while acquiring the cross-process mutation lock.
    pub fn record(&self, tombstone: TombstoneRecord) -> Result<()> {
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        Self::record_locked(&self.paths, tombstone)
    }

    /// Prune tombstones strictly older than `cutoff`. Returns removed count.
    pub fn prune_older_than(&self, cutoff: DateTime<Utc>) -> Result<usize> {
        let _mutation_lock = acquire_mutation_lock(&self.paths)?;
        let existing = Self::load_all(&self.paths)?;
        let before = existing.len();
        let kept: Vec<TombstoneRecord> = existing
            .into_iter()
            .filter(|t| t.deleted_at >= cutoff)
            .collect();
        let removed = before.saturating_sub(kept.len());
        if removed > 0 {
            Self::save_all_locked(&self.paths, &kept)?;
        }
        Ok(removed)
    }

    pub(crate) fn load_all(paths: &SmPaths) -> Result<Vec<TombstoneRecord>> {
        let path = paths.tombstones_file();
        if !path.exists() {
            return Ok(Vec::new());
        }
        private_fs().validate_private_regular_file(&path)?;
        let bytes = fs::read(&path)?;
        let file: TombstoneFile = serde_json::from_slice(&bytes)
            .map_err(|e| Error::Internal(format!("tombstones json decode: {e}")))?;
        file.validate()?;
        let mut records = file.tombstones;
        sort_tombstones(&mut records);
        Ok(records)
    }

    pub(crate) fn max_revision_for_paths(
        paths: &SmPaths,
        kind: SyncItemKind,
        name: &str,
    ) -> Result<Option<u64>> {
        let all = Self::load_all(paths)?;
        Ok(all
            .iter()
            .filter(|t| t.kind == kind && t.name == name)
            .map(|t| t.revision)
            .max())
    }

    pub(crate) fn max_revision_for_id_paths(
        paths: &SmPaths,
        kind: SyncItemKind,
        id: &str,
    ) -> Result<Option<u64>> {
        let all = Self::load_all(paths)?;
        Ok(all
            .iter()
            .filter(|t| t.kind == kind && t.id == id)
            .map(|t| t.revision)
            .max())
    }

    /// Record a tombstone when the caller already holds `acquire_mutation_lock`.
    pub(crate) fn record_locked(paths: &SmPaths, tombstone: TombstoneRecord) -> Result<()> {
        tombstone.validate()?;
        let existing = Self::load_all(paths)?;
        let merged = merge_tombstone_lists(&existing, std::slice::from_ref(&tombstone));
        Self::save_all_locked(paths, &merged)
    }

    /// Atomically persist normalized tombstones when the caller holds the mutation lock.
    pub(crate) fn save_all_locked(paths: &SmPaths, records: &[TombstoneRecord]) -> Result<()> {
        let mut sorted = records.to_vec();
        sort_tombstones(&mut sorted);
        let file = TombstoneFile {
            format_version: TOMBSTONE_FORMAT_VERSION,
            tombstones: sorted,
        };
        file.validate()?;
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| Error::Internal(format!("tombstones json encode: {e}")))?;
        private_fs().atomic_write_private(&paths.tombstones_file(), &bytes)
    }
}

/// Merge two tombstone slices deterministically by `(kind, id)`.
pub(crate) fn merge_tombstone_lists(
    local: &[TombstoneRecord],
    remote: &[TombstoneRecord],
) -> Vec<TombstoneRecord> {
    let mut by_key: BTreeMap<(SyncItemKind, String), TombstoneRecord> = BTreeMap::new();
    for item in local.iter().chain(remote.iter()) {
        let key = (item.kind, item.id.clone());
        match by_key.get(&key) {
            Some(current) if tombstone_version_key(current) >= tombstone_version_key(item) => {}
            _ => {
                by_key.insert(key, item.clone());
            }
        }
    }
    let mut out: Vec<TombstoneRecord> = by_key.into_values().collect();
    sort_tombstones(&mut out);
    out
}

fn sort_tombstones(records: &mut [TombstoneRecord]) {
    records.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn record_list_and_max_revision() {
        let dir = tempdir().unwrap();
        let paths = SmPaths::from_root(dir.path());
        private_fs().ensure_private_dir(&paths.vault_dir()).unwrap();
        let store = TombstoneStore::new(paths);

        assert!(store.list().unwrap().is_empty());
        assert_eq!(
            store
                .max_revision_for(SyncItemKind::Secret, "db/pw")
                .unwrap(),
            None
        );

        let t1 = TombstoneRecord {
            kind: SyncItemKind::Secret,
            id: "id-1".into(),
            name: "db/pw".into(),
            revision: 2,
            deleted_at: Utc::now(),
            deleted_by: Some("m1".into()),
        };
        store.record(t1).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
        assert_eq!(
            store
                .max_revision_for(SyncItemKind::Secret, "db/pw")
                .unwrap(),
            Some(2)
        );

        // Older tombstone for same (kind, id) does not regress revision.
        let t1_stale = TombstoneRecord {
            kind: SyncItemKind::Secret,
            id: "id-1".into(),
            name: "db/pw".into(),
            revision: 1,
            deleted_at: Utc::now(),
            deleted_by: Some("m2".into()),
        };
        store.record(t1_stale).unwrap();
        assert_eq!(
            store
                .max_revision_for(SyncItemKind::Secret, "db/pw")
                .unwrap(),
            Some(2)
        );

        // Newer deletion of recreated item with a new id raises max revision for name.
        let t2 = TombstoneRecord {
            kind: SyncItemKind::Secret,
            id: "id-2".into(),
            name: "db/pw".into(),
            revision: 4,
            deleted_at: Utc::now(),
            deleted_by: Some("m2".into()),
        };
        store.record(t2).unwrap();
        assert_eq!(store.list().unwrap().len(), 2);
        assert_eq!(
            store
                .max_revision_for(SyncItemKind::Secret, "db/pw")
                .unwrap(),
            Some(4)
        );
    }
}
