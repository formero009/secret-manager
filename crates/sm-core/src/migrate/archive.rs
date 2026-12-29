//! Snapshot creation and strict inner archive validation.

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tar::{Builder, EntryType, Header};
use uuid::Uuid;

use crate::crypto::MasterWrap;
use crate::error::{Error, Result};
use crate::machine::MachineRecord;
use crate::migrate::{ClusterJoinBootstrap, ExportOptions, MigrationWarning, VAULT_FORMAT_VERSION};
use crate::paths::SmPaths;
use crate::platform::private_fs::private_fs;
use crate::policy::Policy;
use crate::profile::Profile;
use crate::tombstone::TombstoneFile;
use crate::types::SyncScope;
use crate::vault::Manifest;

pub const CHUNK_SIZE: u64 = 1024 * 1024;
pub const MAX_HEADER_BYTES: u64 = 64 * 1024;
pub const MAX_PACKAGE_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_EXPANDED_PAYLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_SINGLE_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_ARCHIVE_ENTRIES: u64 = 100_000;

pub(crate) const CLUSTER_JOIN_FILE: &str = "vault/.cluster_join.json";
pub(crate) const MAX_CLUSTER_JOIN_BYTES: u64 = 64 * 1024;

const PAYLOAD_MANIFEST: &str = "payload/manifest.json";
const LEGACY_MARKER: &str = "sm-migrate.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveMode {
    V2,
    LegacyV1,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PayloadManifest {
    pub format_version: u32,
    pub files: Vec<PayloadFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PayloadFile {
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct GzipPayloadStats {
    pub compressed_size: u64,
    pub expanded_size: u64,
    pub entry_count: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ArchiveContents {
    pub files: Vec<PayloadFile>,
    pub entry_count: u64,
    pub expanded_size: u64,
    pub file_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PayloadLimits {
    pub compressed_size: u64,
    pub expanded_size: u64,
    pub entry_count: u64,
}

/// Copy only the explicit vault allowlist while the caller holds the mutation
/// lock. This creates a stable snapshot before compression/encryption starts.
pub(crate) fn snapshot_vault(
    paths: &SmPaths,
    snapshot: &Path,
    options: ExportOptions,
) -> Result<()> {
    private_fs().ensure_private_dir(snapshot)?;
    copy_required_file(&paths.config_toml(), snapshot, "config.toml")?;
    copy_required_file(&paths.manifest(), snapshot, "vault/manifest.json")?;
    copy_required_file(&paths.master_wrap(), snapshot, "vault/master.wrap")?;
    copy_required_file(&paths.policy_json(), snapshot, "vault/policy.json")?;
    if paths.policy_sig().exists() {
        copy_required_file(&paths.policy_sig(), snapshot, "vault/policy.sig")?;
    }
    if options.include_audit && paths.audit_log().exists() {
        copy_required_file(&paths.audit_log(), snapshot, "vault/audit.log")?;
    }
    if paths.tombstones_file().exists() {
        copy_required_file(&paths.tombstones_file(), snapshot, "vault/tombstones.json")?;
    }
    copy_required_tree(&paths.entries_dir(), snapshot, "vault/entries")?;
    if paths.profiles_dir().exists() {
        copy_required_tree(&paths.profiles_dir(), snapshot, "vault/profiles")?;
    }
    if paths.machines_dir().exists() {
        copy_required_tree(&paths.machines_dir(), snapshot, "vault/machines")?;
    }
    Ok(())
}

/// Only used on a private staging copy. Older join packages may contain
/// machine-local items, so apply the same filter before installing them.
pub(crate) fn retain_cluster_items(stage: &Path) -> Result<bool> {
    let paths = SmPaths::from_root(stage);
    let now = chrono::Utc::now();
    let mut manifest = Manifest::load_from(&paths)?;
    let mut changed = false;
    for entry in &manifest.entries {
        if entry.scope != SyncScope::Cluster || entry.is_expired_at(now) {
            Uuid::parse_str(&entry.id).map_err(|_| Error::UnsafeMigrationArchive)?;
            let path = paths.entry_path(&entry.id);
            private_fs().validate_private_regular_file(&path)?;
            private_fs().remove_private(&path)?;
            changed = true;
        }
    }
    if changed {
        manifest
            .entries
            .retain(|entry| entry.scope == SyncScope::Cluster && !entry.is_expired_at(now));
        manifest.save_to(&paths)?;
    }
    if paths.profiles_dir().is_dir() {
        for path in sorted_children(&paths.profiles_dir())? {
            let profile: Profile = read_json(&path)?;
            if profile.scope() != SyncScope::Cluster || profile.is_expired_at(now) {
                private_fs().remove_private(&path)?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

fn copy_required_file(source: &Path, snapshot: &Path, relative: &str) -> Result<()> {
    let meta = fs::symlink_metadata(source).map_err(|_| {
        Error::InvalidInput(format!(
            "migration source missing required file: {relative}"
        ))
    })?;
    ensure_export_node(&meta, source)?;
    private_fs().validate_private_regular_file(source)?;
    let destination = snapshot.join(relative);
    if let Some(parent) = destination.parent() {
        private_fs().ensure_private_dir(parent)?;
    }
    fs::copy(source, &destination)?;
    private_fs().ensure_private_file(&destination)
}

fn copy_required_tree(source: &Path, snapshot: &Path, relative: &str) -> Result<()> {
    let meta = fs::symlink_metadata(source)?;
    if !meta.file_type().is_dir() {
        return Err(Error::UnsafeMigrationArchive);
    }
    private_fs().validate_private_dir(source)?;
    let destination = snapshot.join(relative);
    private_fs().ensure_private_dir(&destination)?;
    let mut children = sorted_children(source)?;
    for child in children.drain(..) {
        let name = child
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::UnsafeMigrationArchive)?;
        let child_relative = format!("{relative}/{name}");
        let child_meta = fs::symlink_metadata(&child)?;
        ensure_export_node(&child_meta, &child)?;
        if child_meta.file_type().is_dir() {
            copy_required_tree(&child, snapshot, &child_relative)?;
        } else {
            private_fs().validate_private_regular_file(&child)?;
            let destination = snapshot.join(&child_relative);
            fs::copy(&child, &destination)?;
            private_fs().ensure_private_file(&destination)?;
        }
    }
    Ok(())
}

fn ensure_export_node(meta: &std::fs::Metadata, _path: &Path) -> Result<()> {
    if meta.file_type().is_symlink() || (!meta.file_type().is_file() && !meta.file_type().is_dir())
    {
        return Err(Error::UnsafeMigrationArchive);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.file_type().is_file() && meta.nlink() > 1 {
            return Err(Error::UnsafeMigrationArchive);
        }
    }
    if meta.file_type().is_file() && meta.len() > MAX_SINGLE_ENTRY_BYTES {
        return Err(Error::UnsafeMigrationArchive);
    }
    Ok(())
}

fn sorted_children(path: &Path) -> Result<Vec<PathBuf>> {
    let mut children = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    children.sort_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    Ok(children)
}

pub(crate) fn build_gzip_payload(snapshot: &Path, output: &Path) -> Result<GzipPayloadStats> {
    // Validate the actual snapshot, including the final set of shareable
    // entries in a join package, before creating an unusable backup.
    validate_snapshot(snapshot, SnapshotSource::Export)?;
    let payload_files = collect_payload_files(snapshot)?;
    let file_bytes = payload_files
        .iter()
        .try_fold(0u64, |total, file| total.checked_add(file.size))
        .ok_or(Error::UnsafeMigrationArchive)?;
    if file_bytes > MAX_EXPANDED_PAYLOAD_BYTES {
        return Err(Error::UnsafeMigrationArchive);
    }
    let manifest = PayloadManifest {
        format_version: 1,
        files: payload_files.clone(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|error| Error::Internal(format!("payload manifest encode: {error}")))?;

    let file = OpenOptions::new().write(true).truncate(true).open(output)?;
    let encoder = GzEncoder::new(file, Compression::default());
    let counting = CountingWriter {
        inner: encoder,
        count: 0,
    };
    let mut builder = Builder::new(counting);
    let mut entry_count = 0u64;

    append_directory(&mut builder, "payload", &mut entry_count)?;
    append_bytes(
        &mut builder,
        PAYLOAD_MANIFEST,
        &manifest_bytes,
        &mut entry_count,
    )?;
    append_directory(&mut builder, "vault", &mut entry_count)?;
    if snapshot.join("vault/entries").is_dir() {
        append_directory(&mut builder, "vault/entries", &mut entry_count)?;
    }
    if snapshot.join("vault/profiles").is_dir() {
        append_directory(&mut builder, "vault/profiles", &mut entry_count)?;
    }
    if snapshot.join("vault/machines").is_dir() {
        append_directory(&mut builder, "vault/machines", &mut entry_count)?;
    }

    let mut all_files = payload_files;
    all_files.sort_by(|a, b| a.path.cmp(&b.path));
    for file_info in &all_files {
        append_file(
            &mut builder,
            &snapshot.join(&file_info.path),
            &file_info.path,
            &mut entry_count,
        )?;
    }

    let counting = builder
        .into_inner()
        .map_err(|error| Error::Io(io::Error::other(format!("tar finish: {error}"))))?;
    // tar::Archive stops after the first of Builder's two end blocks. Keep
    // the authenticated size equal to the bytes the strict reader consumes.
    let expanded_size = counting.count.saturating_sub(512);
    let file = counting
        .inner
        .finish()
        .map_err(|error| Error::Io(io::Error::other(format!("gzip finish: {error}"))))?;
    if expanded_size > MAX_EXPANDED_PAYLOAD_BYTES || entry_count > MAX_ARCHIVE_ENTRIES {
        return Err(Error::UnsafeMigrationArchive);
    }
    file.sync_all()?;
    let compressed_size = file.metadata()?.len();
    if compressed_size > MAX_PACKAGE_BYTES {
        return Err(Error::UnsafeMigrationArchive);
    }
    Ok(GzipPayloadStats {
        compressed_size,
        expanded_size,
        entry_count,
    })
}

fn collect_payload_files(snapshot: &Path) -> Result<Vec<PayloadFile>> {
    let mut files = Vec::new();
    for relative in [
        "config.toml",
        "vault/manifest.json",
        "vault/master.wrap",
        "vault/policy.json",
        "vault/policy.sig",
        "vault/audit.log",
        "vault/tombstones.json",
        CLUSTER_JOIN_FILE,
    ] {
        let path = snapshot.join(relative);
        if path.exists() {
            let meta = fs::symlink_metadata(&path)?;
            ensure_export_node(&meta, &path)?;
            if relative == CLUSTER_JOIN_FILE && meta.len() > MAX_CLUSTER_JOIN_BYTES {
                return Err(Error::UnsafeMigrationArchive);
            }
            files.push(PayloadFile {
                path: relative.into(),
                size: meta.len(),
            });
        }
    }
    for relative in ["vault/entries", "vault/profiles", "vault/machines"] {
        let root = snapshot.join(relative);
        if root.is_dir() {
            collect_regular_files(&root, relative, &mut files)?;
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn collect_regular_files(root: &Path, relative: &str, out: &mut Vec<PayloadFile>) -> Result<()> {
    for child in sorted_children(root)? {
        let name = child
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::UnsafeMigrationArchive)?;
        let child_relative = format!("{relative}/{name}");
        let meta = fs::symlink_metadata(&child)?;
        ensure_export_node(&meta, &child)?;
        if meta.file_type().is_dir() {
            collect_regular_files(&child, &child_relative, out)?;
        } else {
            private_fs().validate_private_regular_file(&child)?;
            out.push(PayloadFile {
                path: child_relative,
                size: meta.len(),
            });
        }
    }
    Ok(())
}

fn append_directory<W: Write>(
    builder: &mut Builder<W>,
    name: &str,
    entry_count: &mut u64,
) -> Result<()> {
    count_entry(entry_count)?;
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o700);
    header.set_cksum();
    let name = format!("{name}/");
    builder
        .append_data(&mut header, name, io::empty())
        .map_err(|error| Error::Io(io::Error::other(format!("tar append directory: {error}"))))
}

fn append_bytes<W: Write>(
    builder: &mut Builder<W>,
    name: &str,
    bytes: &[u8],
    entry_count: &mut u64,
) -> Result<()> {
    count_entry(entry_count)?;
    let mut header = Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    builder
        .append_data(&mut header, name, bytes)
        .map_err(|error| Error::Io(io::Error::other(format!("tar append bytes: {error}"))))
}

fn append_file<W: Write>(
    builder: &mut Builder<W>,
    path: &Path,
    relative: &str,
    entry_count: &mut u64,
) -> Result<()> {
    count_entry(entry_count)?;
    let meta = fs::symlink_metadata(path)?;
    ensure_export_node(&meta, path)?;
    private_fs().validate_private_regular_file(path)?;
    let mut input = fs::File::open(path)?;
    let mut header = Header::new_gnu();
    header.set_size(meta.len());
    header.set_mode(0o600);
    header.set_cksum();
    builder
        .append_data(&mut header, relative, &mut input)
        .map_err(|error| Error::Io(io::Error::other(format!("tar append file: {error}"))))
}

fn count_entry(entry_count: &mut u64) -> Result<()> {
    *entry_count = entry_count
        .checked_add(1)
        .ok_or(Error::UnsafeMigrationArchive)?;
    if *entry_count > MAX_ARCHIVE_ENTRIES {
        return Err(Error::UnsafeMigrationArchive);
    }
    Ok(())
}

pub(crate) fn extract_gzip_payload(
    compressed: &Path,
    stage: &Path,
    limits: &PayloadLimits,
) -> Result<ArchiveContents> {
    let compressed_length = fs::metadata(compressed)?.len();
    if compressed_length != limits.compressed_size {
        return Err(Error::UnsafeMigrationArchive);
    }
    let input = fs::File::open(compressed)?;
    let decoder = GzDecoder::new(input);
    let reader = CappedReader::new(decoder, MAX_EXPANDED_PAYLOAD_BYTES);
    let contents = extract_archive(reader, stage, ArchiveMode::V2)?;
    if contents.expanded_size != limits.expanded_size || contents.entry_count != limits.entry_count
    {
        return Err(Error::UnsafeMigrationArchive);
    }
    Ok(contents)
}

pub(crate) fn extract_legacy_gzip(src: &Path, stage: &Path) -> Result<ArchiveContents> {
    let input = fs::File::open(src)?;
    let decoder = GzDecoder::new(input);
    let reader = CappedReader::new(decoder, MAX_EXPANDED_PAYLOAD_BYTES);
    extract_archive(reader, stage, ArchiveMode::LegacyV1)
}

fn extract_archive<R: Read>(
    reader: CappedReader<R>,
    stage: &Path,
    mode: ArchiveMode,
) -> Result<ArchiveContents> {
    let mut archive = tar::Archive::new(reader);
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    let mut entry_count = 0u64;
    let mut file_bytes = 0u64;

    for item in archive
        .entries()
        .map_err(|_| Error::UnsafeMigrationArchive)?
    {
        let mut entry = item.map_err(|_| Error::UnsafeMigrationArchive)?;
        count_entry(&mut entry_count)?;
        let raw = entry.path_bytes().to_vec();
        let is_dir = entry.header().entry_type() == EntryType::Directory;
        let relative = validate_archive_path(&raw)?;
        if !allowed_path(&relative, is_dir, mode) {
            return Err(Error::UnsafeMigrationArchive);
        }
        let key = relative.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            return Err(Error::UnsafeMigrationArchive);
        }
        if entry.header().link_name_bytes().is_some()
            || (!is_dir && entry.header().entry_type() != EntryType::Regular)
        {
            return Err(Error::UnsafeMigrationArchive);
        }
        let destination = stage.join(&relative);
        if is_dir {
            if entry.header().size()? != 0 {
                return Err(Error::UnsafeMigrationArchive);
            }
            private_fs().ensure_private_dir(&destination)?;
            continue;
        }

        let size = entry.header().size()?;
        if (relative == Path::new(CLUSTER_JOIN_FILE) && size > MAX_CLUSTER_JOIN_BYTES)
            || size > MAX_SINGLE_ENTRY_BYTES
            || (file_bytes > MAX_EXPANDED_PAYLOAD_BYTES.saturating_sub(size))
        {
            return Err(Error::UnsafeMigrationArchive);
        }
        if let Some(parent) = destination.parent() {
            private_fs().ensure_private_dir(parent)?;
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)?;
        let copied = io::copy(&mut entry, &mut output)?;
        output.sync_all()?;
        if copied != size {
            return Err(Error::UnsafeMigrationArchive);
        }
        private_fs().ensure_private_file(&destination)?;
        file_bytes = file_bytes
            .checked_add(size)
            .ok_or(Error::UnsafeMigrationArchive)?;
        files.push(PayloadFile {
            path: relative.to_string_lossy().into_owned(),
            size,
        });
    }

    let mut reader = archive.into_inner();
    let mut trailer = [0u8; 512];
    let trailer_read = reader
        .read(&mut trailer)
        .map_err(|_| Error::UnsafeMigrationArchive)?;
    if trailer_read != 0 {
        if trailer_read != trailer.len() || trailer.iter().any(|byte| *byte != 0) {
            return Err(Error::UnsafeMigrationArchive);
        }
        let mut extra = [0u8; 1];
        if reader
            .read(&mut extra)
            .map_err(|_| Error::UnsafeMigrationArchive)?
            != 0
        {
            return Err(Error::UnsafeMigrationArchive);
        }
    }
    let expanded_size = reader
        .count
        .saturating_sub(u64::from(trailer_read == trailer.len()) * 512);
    Ok(ArchiveContents {
        files,
        entry_count,
        expanded_size,
        file_bytes,
    })
}

fn allowed_path(path: &Path, is_dir: bool, mode: ArchiveMode) -> bool {
    let text = path.to_string_lossy();
    if is_dir {
        return matches!(
            text.as_ref(),
            "payload" | "vault" | "vault/entries" | "vault/profiles" | "vault/machines"
        ) && (mode == ArchiveMode::V2 || text != "payload");
    }
    if mode == ArchiveMode::LegacyV1 && text == LEGACY_MARKER {
        return true;
    }
    if mode == ArchiveMode::V2 && (text == PAYLOAD_MANIFEST || text == CLUSTER_JOIN_FILE) {
        return true;
    }
    match text.as_ref() {
        "config.toml"
        | "vault/manifest.json"
        | "vault/master.wrap"
        | "vault/policy.json"
        | "vault/policy.sig"
        | "vault/audit.log"
        | "vault/tombstones.json" => true,
        value if value.starts_with("vault/entries/") => value.ends_with(".bin"),
        value if value.starts_with("vault/profiles/") => value.ends_with(".json"),
        value if value.starts_with("vault/machines/") => value
            .strip_prefix("vault/machines/")
            .is_some_and(|rest| !rest.contains('/') && rest.ends_with(".json")),
        _ => false,
    }
}

fn validate_archive_path(raw: &[u8]) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains(&b'\\') || raw.iter().any(|byte| *byte >= 0x80) {
        return Err(Error::UnsafeMigrationArchive);
    }
    let raw = std::str::from_utf8(raw).map_err(|_| Error::UnsafeMigrationArchive)?;
    if raw.starts_with('/')
        || raw.starts_with("//")
        || raw.as_bytes().get(1) == Some(&b':')
        || raw.contains(':')
    {
        return Err(Error::UnsafeMigrationArchive);
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.ends_with('/') || trimmed.contains("//") {
        return Err(Error::UnsafeMigrationArchive);
    }
    let components: Vec<&str> = trimmed.split('/').collect();
    for component in &components {
        if *component == "."
            || *component == ".."
            || component.is_empty()
            || component.ends_with(' ')
            || component.ends_with('.')
            || is_reserved_windows_name(component)
        {
            return Err(Error::UnsafeMigrationArchive);
        }
    }
    Ok(PathBuf::from(trimmed))
}

fn is_reserved_windows_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub(crate) fn validate_v2_snapshot(
    stage: &Path,
    contents: &ArchiveContents,
    limits: &PayloadLimits,
) -> Result<()> {
    if contents.expanded_size != limits.expanded_size
        || contents.entry_count != limits.entry_count
        || contents.file_bytes > MAX_EXPANDED_PAYLOAD_BYTES
    {
        return Err(Error::UnsafeMigrationArchive);
    }
    let manifest: PayloadManifest = read_json(&stage.join(PAYLOAD_MANIFEST))?;
    if manifest.format_version != 1 {
        return Err(Error::UnsupportedPackage);
    }
    let mut expected = manifest.files.clone();
    expected.sort_by(|a, b| a.path.cmp(&b.path));
    let mut actual = contents
        .files
        .iter()
        .filter(|file| file.path != PAYLOAD_MANIFEST)
        .cloned()
        .collect::<Vec<_>>();
    actual.sort_by(|a, b| a.path.cmp(&b.path));
    if expected != actual {
        return Err(Error::UnsafeMigrationArchive);
    }
    validate_vault_snapshot(stage)
}

enum SnapshotSource {
    Export,
    Import,
}

pub(crate) fn validate_vault_snapshot(stage: &Path) -> Result<()> {
    validate_snapshot(stage, SnapshotSource::Import)
}

fn validate_snapshot(stage: &Path, source: SnapshotSource) -> Result<()> {
    let manifest: Manifest = read_json(&stage.join("vault/manifest.json"))?;
    if manifest.format_version != VAULT_FORMAT_VERSION {
        return Err(Error::UnsupportedPackage);
    }
    let wrap: MasterWrap = read_json(&stage.join("vault/master.wrap"))?;
    let valid_v1 = wrap.format_version == 1 && !wrap.slots.is_empty();
    let valid_v2 = wrap.format_version == 2 && wrap.disaster_slot.is_some();
    if !valid_v1 && !valid_v2 {
        return Err(Error::UnsafeMigrationArchive);
    }
    let mut secret_names = HashSet::new();
    let mut entry_ids = HashSet::new();
    for entry in &manifest.entries {
        validate_secret_name(&entry.name)?;
        if !entry_ids.insert(entry.id.clone()) || Uuid::parse_str(&entry.id).is_err() {
            return Err(Error::UnsafeMigrationArchive);
        }
        secret_names.insert(entry.name.clone());
    }

    let entries_dir = stage.join("vault/entries");
    if !entries_dir.is_dir() {
        return Err(Error::UnsafeMigrationArchive);
    }
    let mut actual_entry_files = HashSet::new();
    for path in sorted_children(&entries_dir)? {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::UnsafeMigrationArchive)?;
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file() || !name.ends_with(".bin") {
            return Err(Error::UnsafeMigrationArchive);
        }
        private_fs().validate_private_regular_file(&path)?;
        let id = name
            .strip_suffix(".bin")
            .ok_or(Error::UnsafeMigrationArchive)?;
        if Uuid::parse_str(id).is_err() || !actual_entry_files.insert(id.to_string()) {
            return Err(Error::UnsafeMigrationArchive);
        }
    }
    if actual_entry_files != entry_ids {
        return Err(Error::UnsafeMigrationArchive);
    }

    if let Some(policy) = optional_json::<Policy>(&stage.join("vault/policy.json"))? {
        if policy.version == 0 {
            return Err(Error::UnsafeMigrationArchive);
        }
    } else {
        return Err(Error::UnsafeMigrationArchive);
    }
    let config =
        fs::read_to_string(stage.join("config.toml")).map_err(|_| Error::UnsafeMigrationArchive)?;
    if !config.contains("format_version") {
        return Err(Error::UnsafeMigrationArchive);
    }

    let profiles_dir = stage.join("vault/profiles");
    if profiles_dir.exists() {
        if !profiles_dir.is_dir() {
            return Err(Error::UnsafeMigrationArchive);
        }
        let mut profile_names = HashSet::new();
        for path in sorted_children(&profiles_dir)? {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::UnsafeMigrationArchive)?;
            if !name.ends_with(".json") {
                return Err(Error::UnsafeMigrationArchive);
            }
            private_fs().validate_private_regular_file(&path)?;
            let profile: Profile = read_json(&path)?;
            match &profile {
                Profile::Ssh(profile) => profile.validate()?,
                Profile::Config(profile) => profile.validate()?,
            }
            let profile_name = profile.name().to_string();
            if !profile_names.insert(profile_name.clone()) {
                return Err(Error::UnsafeMigrationArchive);
            }
            let expected_filename = format!("{}.json", profile_name.replace('/', "__"));
            if expected_filename != name {
                return Err(Error::UnsafeMigrationArchive);
            }
            for reference in profile.all_secret_refs() {
                if !secret_names.contains(&reference) {
                    return Err(match source {
                        SnapshotSource::Export => Error::InvalidInput(format!(
                            "profile '{profile_name}' refers to missing secret '{reference}' in export snapshot"
                        )),
                        SnapshotSource::Import => Error::UnsafeMigrationArchive,
                    });
                }
            }
        }
    }

    if let Some(tombstones) = optional_json::<TombstoneFile>(&stage.join("vault/tombstones.json"))?
    {
        tombstones
            .validate()
            .map_err(|_| Error::UnsafeMigrationArchive)?;
    }

    let cluster_join_path = stage.join(CLUSTER_JOIN_FILE);
    if cluster_join_path.exists() {
        let meta = fs::symlink_metadata(&cluster_join_path)?;
        if !meta.file_type().is_file() || meta.len() > MAX_CLUSTER_JOIN_BYTES {
            return Err(Error::UnsafeMigrationArchive);
        }
        if let Some(bootstrap) = optional_json::<ClusterJoinBootstrap>(&cluster_join_path)? {
            bootstrap
                .validate()
                .map_err(|_| Error::UnsafeMigrationArchive)?;
        }
    }

    let machines_dir = stage.join("vault/machines");
    if machines_dir.exists() {
        if !machines_dir.is_dir() {
            return Err(Error::UnsafeMigrationArchive);
        }
        let mut machine_ids = HashSet::new();
        for path in sorted_children(&machines_dir)? {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::UnsafeMigrationArchive)?;
            if !name.ends_with(".json") {
                return Err(Error::UnsafeMigrationArchive);
            }
            private_fs().validate_private_regular_file(&path)?;
            let record: MachineRecord = read_json(&path)?;
            record
                .validate()
                .map_err(|_| Error::UnsafeMigrationArchive)?;
            let expected_filename = format!("{}.json", record.machine_id);
            if expected_filename != name || !machine_ids.insert(record.machine_id) {
                return Err(Error::UnsafeMigrationArchive);
            }
        }
    }
    Ok(())
}

fn validate_secret_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 256
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "/_-".contains(ch) || ch == '.')
    {
        return Err(Error::UnsafeMigrationArchive);
    }
    Ok(())
}

fn optional_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>> {
    if !path.exists() {
        return Ok(None);
    }
    private_fs().validate_private_regular_file(path)?;
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| Error::UnsafeMigrationArchive)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    private_fs().validate_private_regular_file(path)?;
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::UnsafeMigrationArchive)
}

pub(crate) fn migration_warnings(stage: &Path) -> Vec<MigrationWarning> {
    let mut warnings = Vec::new();
    if stage.join("config.toml").is_file() {
        warnings.push(MigrationWarning::ReviewConfigPaths);
    }
    if stage.join("vault/policy.json").is_file() {
        warnings.push(MigrationWarning::ReviewPolicyPaths);
    }
    warnings
}

struct CountingWriter<W> {
    inner: W,
    count: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.count = self
            .count
            .checked_add(written as u64)
            .ok_or_else(|| io::Error::other("archive size overflow"))?;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct CappedReader<R> {
    inner: R,
    count: u64,
    cap: u64,
}

impl<R> CappedReader<R> {
    fn new(inner: R, cap: u64) -> Self {
        Self {
            inner,
            count: 0,
            cap,
        }
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.count >= self.cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expanded migration payload exceeds limit",
            ));
        }
        let remaining = (self.cap - self.count) as usize;
        let size = buffer.len().min(remaining);
        let read = self.inner.read(&mut buffer[..size])?;
        self.count = self.count.saturating_add(read as u64);
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use std::fs::File;
    use std::io::{Result as IoResult, Write};
    use tempfile::tempdir;

    fn extract_legacy_fixture<F>(write_entries: F) -> Result<ArchiveContents>
    where
        F: FnOnce(&mut Builder<GzEncoder<File>>) -> IoResult<()>,
    {
        let archive_dir = tempdir().unwrap();
        let stage_dir = tempdir().unwrap();
        private_fs().ensure_private_dir(stage_dir.path()).unwrap();
        let archive_path = archive_dir.path().join("fixture.tgz");
        let file = File::create(&archive_path).unwrap();
        let encoder = GzEncoder::new(file, Compression::default());
        let mut builder = Builder::new(encoder);
        write_entries(&mut builder).unwrap();
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
        extract_legacy_gzip(&archive_path, stage_dir.path())
    }

    fn append_regular<W: Write>(builder: &mut Builder<W>, path: &str) -> IoResult<()> {
        let mut header = Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o600);
        header.set_cksum();
        builder.append_data(&mut header, path, b"x".as_slice())
    }

    #[test]
    fn windows_dangerous_paths_are_rejected() {
        for path in [
            b"../vault/manifest.json".as_slice(),
            b"C:/vault/manifest.json".as_slice(),
            b"vault/manifest.json:ads".as_slice(),
            b"vault/CON.txt".as_slice(),
            b"vault/a\\b".as_slice(),
            "vault/e\u{301}.json".as_bytes(),
        ] {
            assert!(validate_archive_path(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn case_collision_key_is_ascii_case_insensitive() {
        let a = validate_archive_path(b"vault/entries/A.bin").unwrap();
        let b = validate_archive_path(b"vault/entries/a.bin").unwrap();
        assert_eq!(
            a.to_string_lossy().to_ascii_lowercase(),
            b.to_string_lossy().to_ascii_lowercase()
        );
    }

    #[test]
    fn archive_rejects_duplicate_collision_and_unknown_entries() {
        assert!(extract_legacy_fixture(|builder| {
            append_regular(builder, "config.toml")?;
            append_regular(builder, "config.toml")
        })
        .is_err());
        assert!(extract_legacy_fixture(|builder| {
            append_regular(builder, "vault/entries/A.bin")?;
            append_regular(builder, "vault/entries/a.bin")
        })
        .is_err());
        assert!(extract_legacy_fixture(|builder| append_regular(builder, "readme.txt")).is_err());
    }

    #[test]
    fn archive_rejects_links_and_special_files() {
        assert!(extract_legacy_fixture(|builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_link_name("config.toml")?;
            header.set_cksum();
            builder.append(&header, io::empty())
        })
        .is_err());
        assert!(extract_legacy_fixture(|builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Link);
            header.set_size(0);
            header.set_link_name("config.toml")?;
            header.set_cksum();
            builder.append(&header, io::empty())
        })
        .is_err());
        assert!(extract_legacy_fixture(|builder| {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Fifo);
            header.set_size(0);
            header.set_cksum();
            builder.append(&header, io::empty())
        })
        .is_err());
    }

    #[test]
    fn archive_rejects_data_after_tar_end() {
        let archive_dir = tempdir().unwrap();
        let stage_dir = tempdir().unwrap();
        private_fs().ensure_private_dir(stage_dir.path()).unwrap();
        let archive_path = archive_dir.path().join("trailing.tgz");
        let mut first = Builder::new(Vec::new());
        append_regular(&mut first, "config.toml").unwrap();
        let mut raw = first.into_inner().unwrap();
        let mut trailing = Builder::new(&mut raw);
        append_regular(&mut trailing, "readme.txt").unwrap();
        trailing.into_inner().unwrap();

        let file = File::create(&archive_path).unwrap();
        let mut encoder = GzEncoder::new(file, Compression::default());
        encoder.write_all(&raw).unwrap();
        encoder.finish().unwrap();
        assert!(extract_legacy_gzip(&archive_path, stage_dir.path()).is_err());
    }

    #[test]
    fn archive_rejects_oversized_declared_entry_before_writing() {
        let archive_dir = tempdir().unwrap();
        let stage_dir = tempdir().unwrap();
        private_fs().ensure_private_dir(stage_dir.path()).unwrap();
        let archive_path = archive_dir.path().join("oversized-entry.tgz");
        let mut header = Header::new_gnu();
        header.set_size(MAX_SINGLE_ENTRY_BYTES + 1);
        header.set_mode(0o600);
        header.set_cksum();
        let mut raw = header.as_bytes().to_vec();
        raw.extend_from_slice(&[0u8; 1024]);
        let file = File::create(&archive_path).unwrap();
        let mut encoder = GzEncoder::new(file, Compression::default());
        encoder.write_all(&raw).unwrap();
        encoder.finish().unwrap();
        assert!(extract_legacy_gzip(&archive_path, stage_dir.path()).is_err());
        assert!(stage_dir.path().read_dir().unwrap().next().is_none());
    }
}
