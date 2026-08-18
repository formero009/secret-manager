//! Package-v2 authenticated envelope.

use chacha20poly1305::aead::{
    stream::{DecryptorBE32, EncryptorBE32, Nonce, StreamBE32},
    Payload,
};
use chacha20poly1305::{Key, XChaCha20Poly1305};
use data_encoding::BASE64;
use fs_err as fs;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::migrate::archive::{
    self, GzipPayloadStats, CHUNK_SIZE, MAX_HEADER_BYTES, MAX_PACKAGE_BYTES,
};
use crate::migrate::install;
use crate::migrate::{
    ExportOptions, ExportSummary, MigrationKey, PACKAGE_FORMAT_VERSION, VAULT_FORMAT_VERSION,
};
use crate::platform::private_fs::private_fs;

pub(crate) const MAGIC: &[u8; 8] = b"SMMIGR2\0";
const STREAM_NONCE_BYTES: usize = 19;
const SALT_BYTES: usize = 32;
const TAG_BYTES: u64 = 16;
const KEY_INFO: &str = "sm/migrate/package-v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EnvelopeHeader {
    pub package: String,
    pub package_format_version: u32,
    pub vault_format_version: u32,
    pub source_platform: String,
    pub created_at: String,
    pub kdf: KdfHeader,
    pub cipher: CipherHeader,
    pub compression: String,
    pub payload: PayloadHeader,
    #[serde(skip)]
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KdfHeader {
    pub name: String,
    pub salt: String,
    pub info: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CipherHeader {
    pub name: String,
    pub nonce: String,
    pub chunk_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PayloadHeader {
    pub compressed_size: u64,
    pub expanded_size: u64,
    pub entry_count: u64,
}

pub(crate) fn has_v2_magic(path: &Path) -> Result<bool> {
    let mut file = fs::File::open(path)?;
    let mut magic = [0u8; MAGIC.len()];
    let read = file.read(&mut magic)?;
    Ok(read == magic.len() && &magic == MAGIC)
}

pub(crate) fn write_v2_from_snapshot(
    snapshot: &Path,
    destination_parent: &Path,
    destination: &Path,
    key: &MigrationKey,
    _options: ExportOptions,
) -> Result<ExportSummary> {
    let payload_temp = private_fs().create_private_temp(snapshot, "sm-payload")?;
    let stats = archive::build_gzip_payload(snapshot, payload_temp.path())?;
    if stats.compressed_size > MAX_PACKAGE_BYTES {
        return Err(Error::UnsafeMigrationArchive);
    }
    let header = build_header(&stats)?;
    let header_bytes = serde_json::to_vec(&header_without_raw(&header))
        .map_err(|error| Error::Internal(format!("migration header encode: {error}")))?;
    if header_bytes.len() as u64 > MAX_HEADER_BYTES {
        return Err(Error::UnsupportedPackage);
    }

    let package_temp = private_fs().create_private_temp(destination_parent, "sm-package")?;
    write_encrypted_stream(
        payload_temp.path(),
        package_temp.path(),
        &header_bytes,
        &header,
        key,
    )?;
    let final_destination = destination_parent.join(
        destination
            .file_name()
            .ok_or_else(|| Error::InvalidInput("migration destination must be a file".into()))?,
    );
    let bytes_written = install::publish_new_file(package_temp.path(), &final_destination)?;
    Ok(ExportSummary {
        package_format_version: PACKAGE_FORMAT_VERSION,
        vault_format_version: VAULT_FORMAT_VERSION,
        bytes_written,
        warnings: Vec::new(),
    })
}

fn build_header(stats: &GzipPayloadStats) -> Result<EnvelopeHeader> {
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce = [0u8; STREAM_NONCE_BYTES];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    Ok(EnvelopeHeader {
        package: "sm-migrate".into(),
        package_format_version: PACKAGE_FORMAT_VERSION,
        vault_format_version: VAULT_FORMAT_VERSION,
        source_platform: source_platform(),
        created_at: chrono::Utc::now().to_rfc3339(),
        kdf: KdfHeader {
            name: "hkdf-sha256".into(),
            salt: BASE64.encode(&salt),
            info: KEY_INFO.into(),
        },
        cipher: CipherHeader {
            name: "xchacha20poly1305-stream-be32".into(),
            nonce: BASE64.encode(&nonce),
            chunk_size: CHUNK_SIZE,
        },
        compression: "gzip".into(),
        payload: PayloadHeader {
            compressed_size: stats.compressed_size,
            expanded_size: stats.expanded_size,
            entry_count: stats.entry_count,
        },
        raw: Vec::new(),
    })
}

fn header_without_raw(header: &EnvelopeHeader) -> EnvelopeHeader {
    let mut copy = header.clone();
    copy.raw.clear();
    copy
}

fn source_platform() -> String {
    match std::env::consts::OS {
        "macos" => "macos",
        "linux" => "linux",
        "windows" => "windows",
        other => other,
    }
    .into()
}

fn write_encrypted_stream(
    payload: &Path,
    package: &Path,
    header_bytes: &[u8],
    header: &EnvelopeHeader,
    key: &MigrationKey,
) -> Result<()> {
    let header_len = u32::try_from(header_bytes.len()).map_err(|_| Error::UnsupportedPackage)?;
    let aad = aad_bytes(header_len, header_bytes);
    let derived = derive_key(key, header)?;
    let stream_nonce = decode_nonce(header)?;
    let mut encryptor = EncryptorBE32::<XChaCha20Poly1305>::new(
        Key::from_slice(&*derived),
        Nonce::<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>::from_slice(&stream_nonce),
    );

    let mut input = fs::File::open(payload)?;
    let mut output = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(package)?;
    output.write_all(MAGIC)?;
    output.write_all(&header_len.to_be_bytes())?;
    output.write_all(header_bytes)?;

    let mut remaining = header.payload.compressed_size;
    if remaining == 0 {
        let ciphertext = encryptor
            .encrypt_last(Payload {
                msg: &[],
                aad: &aad,
            })
            .map_err(|_| Error::Internal("migration stream encryption failed".into()))?;
        output.write_all(&ciphertext)?;
    } else {
        while remaining > CHUNK_SIZE {
            let mut chunk = Zeroizing::new(vec![0u8; CHUNK_SIZE as usize]);
            input.read_exact(&mut chunk[..])?;
            let ciphertext = encryptor
                .encrypt_next(Payload {
                    msg: &chunk,
                    aad: &aad,
                })
                .map_err(|_| Error::Internal("migration stream encryption failed".into()))?;
            output.write_all(&ciphertext)?;
            remaining -= CHUNK_SIZE;
        }
        let mut chunk = Zeroizing::new(vec![0u8; remaining as usize]);
        input.read_exact(&mut chunk[..])?;
        let ciphertext = encryptor
            .encrypt_last(Payload {
                msg: &chunk,
                aad: &aad,
            })
            .map_err(|_| Error::Internal("migration stream encryption failed".into()))?;
        output.write_all(&ciphertext)?;
    }
    output.flush()?;
    output.sync_all()?;
    let size = output.metadata()?.len();
    if size > MAX_PACKAGE_BYTES {
        return Err(Error::UnsafeMigrationArchive);
    }
    Ok(())
}

pub(crate) fn decrypt_to_gzip(
    source: &Path,
    key: &MigrationKey,
    stage: &Path,
) -> Result<(EnvelopeHeader, PathBuf)> {
    let mut input = fs::File::open(source)?;
    let package_size = input.metadata()?.len();
    if package_size > MAX_PACKAGE_BYTES {
        return Err(Error::UnsupportedPackage);
    }
    let mut magic = [0u8; MAGIC.len()];
    input
        .read_exact(&mut magic)
        .map_err(|_| Error::UnsupportedPackage)?;
    if &magic != MAGIC {
        return Err(Error::UnsupportedPackage);
    }
    let mut length_bytes = [0u8; 4];
    input
        .read_exact(&mut length_bytes)
        .map_err(|_| Error::UnsupportedPackage)?;
    let header_length = u32::from_be_bytes(length_bytes) as u64;
    if header_length == 0 || header_length > MAX_HEADER_BYTES {
        return Err(Error::UnsupportedPackage);
    }
    let mut raw = vec![0u8; header_length as usize];
    input
        .read_exact(&mut raw)
        .map_err(|_| Error::UnsupportedPackage)?;
    let mut header: EnvelopeHeader =
        serde_json::from_slice(&raw).map_err(|_| Error::UnsupportedPackage)?;
    header.raw = raw.clone();
    validate_header(&header)?;

    let expected_stream_bytes = expected_ciphertext_len(header.payload.compressed_size)?;
    let stream_offset = 8u64
        .checked_add(4)
        .and_then(|value| value.checked_add(header_length))
        .ok_or(Error::UnsupportedPackage)?;
    if package_size != stream_offset.saturating_add(expected_stream_bytes) {
        return Err(Error::MigrationKeyInvalid);
    }
    let aad = aad_bytes(header_length as u32, &header.raw);
    let derived = derive_key(key, &header)?;
    let stream_nonce = decode_nonce(&header)?;
    let mut decryptor = DecryptorBE32::<XChaCha20Poly1305>::new(
        Key::from_slice(&*derived),
        Nonce::<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>::from_slice(&stream_nonce),
    );
    let compressed = private_fs().create_private_temp(stage, "sm-decrypted-payload")?;
    let mut output = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(compressed.path())?;

    let mut remaining = header.payload.compressed_size;
    if remaining == 0 {
        let ciphertext = read_chunk(&mut input, TAG_BYTES)?;
        let plaintext = decryptor
            .decrypt_last(Payload {
                msg: &ciphertext,
                aad: &aad,
            })
            .map_err(|_| Error::MigrationKeyInvalid)?;
        output.write_all(&plaintext)?;
    } else {
        while remaining > CHUNK_SIZE {
            let ciphertext = read_chunk(&mut input, CHUNK_SIZE + TAG_BYTES)?;
            let plaintext = decryptor
                .decrypt_next(Payload {
                    msg: &ciphertext,
                    aad: &aad,
                })
                .map_err(|_| Error::MigrationKeyInvalid)?;
            output.write_all(&plaintext)?;
            remaining -= CHUNK_SIZE;
        }
        let ciphertext = read_chunk(&mut input, remaining + TAG_BYTES)?;
        let plaintext = decryptor
            .decrypt_last(Payload {
                msg: &ciphertext,
                aad: &aad,
            })
            .map_err(|_| Error::MigrationKeyInvalid)?;
        output.write_all(&plaintext)?;
    }
    output.flush()?;
    output.sync_all()?;
    private_fs().ensure_private_file(compressed.path())?;
    Ok((header, compressed.into_path()))
}

fn read_chunk(input: &mut fs::File, length: u64) -> Result<Vec<u8>> {
    let mut chunk = vec![0u8; usize::try_from(length).map_err(|_| Error::MigrationKeyInvalid)?];
    input
        .read_exact(&mut chunk)
        .map_err(|_| Error::MigrationKeyInvalid)?;
    Ok(chunk)
}

fn validate_header(header: &EnvelopeHeader) -> Result<()> {
    if header.package != "sm-migrate"
        || header.package_format_version != PACKAGE_FORMAT_VERSION
        || header.vault_format_version != VAULT_FORMAT_VERSION
        || header.kdf.name != "hkdf-sha256"
        || header.kdf.info != KEY_INFO
        || header.cipher.name != "xchacha20poly1305-stream-be32"
        || header.cipher.chunk_size != CHUNK_SIZE
        || header.compression != "gzip"
    {
        return Err(Error::UnsupportedPackage);
    }
    let salt = BASE64
        .decode(header.kdf.salt.as_bytes())
        .map_err(|_| Error::UnsupportedPackage)?;
    let nonce = BASE64
        .decode(header.cipher.nonce.as_bytes())
        .map_err(|_| Error::UnsupportedPackage)?;
    if salt.len() != SALT_BYTES || nonce.len() != STREAM_NONCE_BYTES {
        return Err(Error::UnsupportedPackage);
    }
    if header.payload.compressed_size > MAX_PACKAGE_BYTES
        || header.payload.expanded_size > archive::MAX_EXPANDED_PAYLOAD_BYTES
        || header.payload.entry_count > archive::MAX_ARCHIVE_ENTRIES
    {
        return Err(Error::UnsupportedPackage);
    }
    let _ = expected_ciphertext_len(header.payload.compressed_size)?;
    Ok(())
}

fn expected_ciphertext_len(compressed_size: u64) -> Result<u64> {
    let chunks = if compressed_size == 0 {
        1
    } else {
        (compressed_size - 1) / CHUNK_SIZE + 1
    };
    compressed_size
        .checked_add(chunks.saturating_mul(TAG_BYTES))
        .ok_or(Error::UnsupportedPackage)
}

fn aad_bytes(header_length: u32, header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MAGIC.len() + 4 + header.len());
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&header_length.to_be_bytes());
    aad.extend_from_slice(header);
    aad
}

fn derive_key(key: &MigrationKey, header: &EnvelopeHeader) -> Result<Zeroizing<[u8; 32]>> {
    let salt = BASE64
        .decode(header.kdf.salt.as_bytes())
        .map_err(|_| Error::UnsupportedPackage)?;
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), key.as_bytes());
    let mut derived = Zeroizing::new([0u8; 32]);
    hkdf.expand(KEY_INFO.as_bytes(), &mut *derived)
        .map_err(|_| Error::Internal("migration key derivation failed".into()))?;
    Ok(derived)
}

fn decode_nonce(header: &EnvelopeHeader) -> Result<Vec<u8>> {
    BASE64
        .decode(header.cipher.nonce.as_bytes())
        .map_err(|_| Error::UnsupportedPackage)
}
