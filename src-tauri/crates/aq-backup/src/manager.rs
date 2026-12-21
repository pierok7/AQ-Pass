use std::fs;
use std::path::{Path, PathBuf};

use aq_crypto::Key32;
use aq_vault::inspect_header;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::atomic::{
    atomic_write_file, read_regular_capped, sha256_hex, MAX_MANIFEST_FILE_BYTES,
};
use crate::error::BackupError;
use crate::restore::validate_snapshot_filename;

type HmacSha256 = Hmac<Sha256>;

/// Default retention count for rotating encrypted backups (ADR-001).
pub const DEFAULT_MAX_SNAPSHOTS: usize = 10;

/// Manifest file written atomically alongside encrypted `.aqp` snapshots.
pub const MANIFEST_FILENAME: &str = "backup-manifest.json";

/// Schema version for `backup-manifest.json`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Configuration for the rotating encrypted backup manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupConfig {
    pub backup_dir: PathBuf,
    pub max_snapshots: usize,
}

impl BackupConfig {
    pub fn new(backup_dir: impl Into<PathBuf>) -> Self {
        Self {
            backup_dir: backup_dir.into(),
            max_snapshots: DEFAULT_MAX_SNAPSHOTS,
        }
    }

    pub fn with_max_snapshots(mut self, max_snapshots: usize) -> Self {
        self.max_snapshots = max_snapshots;
        self
    }
}

/// Metadata for a single encrypted `.aqp` backup snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSnapshotEntry {
    pub filename: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
    pub seq: u64,
}

/// Authenticated backup manifest (`backup-manifest.json`).
///
/// Never stores keyfiles, master passwords, or MFA secrets — only `.aqp` snapshot
/// inventory, SHA-256 checksums, restore verification timestamp, and HMAC-SHA256 tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub snapshots: Vec<BackupSnapshotEntry>,
    pub last_verified_restore_at: Option<DateTime<Utc>>,
    pub manifest_hmac_hex: String,
}

#[derive(Serialize)]
struct CanonicalManifestPayload<'a> {
    schema_version: u32,
    snapshots: &'a [BackupSnapshotEntry],
    last_verified_restore_at: &'a Option<DateTime<Utc>>,
}

/// Computes `HMAC-SHA256(backup_mac_key, canonical_json)` as lowercase hex.
pub fn compute_manifest_hmac(
    backup_mac_key: &Key32,
    schema_version: u32,
    snapshots: &[BackupSnapshotEntry],
    last_verified_restore_at: &Option<DateTime<Utc>>,
) -> Result<String, BackupError> {
    let canonical = CanonicalManifestPayload {
        schema_version,
        snapshots,
        last_verified_restore_at,
    };
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;

    let mut mac = HmacSha256::new_from_slice(backup_mac_key.as_bytes())
        .map_err(|_| BackupError::InvalidConfig("invalid HMAC key length"))?;
    mac.update(&bytes);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verifies `manifest.manifest_hmac_hex` in constant time using `backup_mac_key`.
pub fn verify_manifest_hmac(
    manifest: &BackupManifest,
    backup_mac_key: &Key32,
) -> Result<(), BackupError> {
    let expected_hex = compute_manifest_hmac(
        backup_mac_key,
        manifest.schema_version,
        &manifest.snapshots,
        &manifest.last_verified_restore_at,
    )?;

    let expected_bytes = expected_hex.as_bytes();
    let actual_bytes = manifest.manifest_hmac_hex.as_bytes();
    if expected_bytes.len() == actual_bytes.len()
        && bool::from(expected_bytes.ct_eq(actual_bytes))
    {
        Ok(())
    } else {
        Err(BackupError::ManifestHmacMismatch)
    }
}

/// Loads `backup-manifest.json` from `backup_dir` and verifies its HMAC-SHA256 tag.
pub fn load_and_verify_manifest(
    backup_dir: &Path,
    backup_mac_key: &Key32,
) -> Result<BackupManifest, BackupError> {
    let manifest_path = backup_dir.join(MANIFEST_FILENAME);
    match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BackupError::SymlinkNotAllowed(manifest_path));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(BackupError::ManifestNotFound(manifest_path));
        }
        Err(err) => return Err(BackupError::Io(err)),
    }
    let raw = read_regular_capped(&manifest_path, MAX_MANIFEST_FILE_BYTES)?;
    let manifest: BackupManifest = serde_json::from_slice(&raw)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;
    verify_manifest_hmac(&manifest, backup_mac_key)?;
    Ok(manifest)
}

/// Recomputes `manifest_hmac_hex` and atomically persists `backup-manifest.json`.
pub fn save_manifest(
    backup_dir: &Path,
    manifest: &mut BackupManifest,
    backup_mac_key: &Key32,
) -> Result<(), BackupError> {
    manifest.manifest_hmac_hex = compute_manifest_hmac(
        backup_mac_key,
        manifest.schema_version,
        &manifest.snapshots,
        &manifest.last_verified_restore_at,
    )?;
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;
    atomic_write_file(&backup_dir.join(MANIFEST_FILENAME), &json)
}

/// Creates a new rotating encrypted `.aqp` backup snapshot in `config.backup_dir`.
///
/// Security invariants (ADR-001):
/// - Validates that `vault_bytes` has a valid `AQVault v1` header before writing.
/// - Saves ONLY the encrypted `.aqp` file (never keyfiles or MFA secrets).
/// - Rotates oldest snapshots beyond `config.max_snapshots`.
/// - Atomically updates `backup-manifest.json` authenticated with `HMAC-SHA256(backup_mac_key, ...)`.
pub fn create_encrypted_backup(
    vault_bytes: &[u8],
    backup_mac_key: &Key32,
    config: &BackupConfig,
) -> Result<BackupSnapshotEntry, BackupError> {
    if config.max_snapshots == 0 {
        return Err(BackupError::InvalidConfig(
            "max_snapshots must be at least 1",
        ));
    }

    // Ensure only valid encrypted `.aqp` vault blobs are backed up
    let _header = inspect_header(vault_bytes)?;

    fs::create_dir_all(&config.backup_dir)?;

    let manifest_path = config.backup_dir.join(MANIFEST_FILENAME);
    let mut manifest = match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BackupError::SymlinkNotAllowed(manifest_path));
            }
            load_and_verify_manifest(&config.backup_dir, backup_mac_key)?
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Fail-closed (CERT-MED-04): refuse to silently create an empty manifest when
            // existing `aqpass-backup-*.aqp` snapshot files are already present in `backup_dir`.
            for entry_res in fs::read_dir(&config.backup_dir)? {
                let entry = entry_res?;
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with("aqpass-backup-") && name.ends_with(".aqp") {
                        return Err(BackupError::ManifestMissingWithExistingSnapshots {
                            backup_dir: config.backup_dir.clone(),
                        });
                    }
                }
            }
            BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                snapshots: Vec::new(),
                last_verified_restore_at: None,
                manifest_hmac_hex: String::new(),
            }
        }
        Err(err) => return Err(BackupError::Io(err)),
    };

    let now = Utc::now();
    let next_seq = manifest
        .snapshots
        .iter()
        .map(|s| s.seq)
        .max()
        .unwrap_or(0)
        + 1;
    let filename = format!(
        "aqpass-backup-{}-{:04}.aqp",
        now.format("%Y%m%dT%H%M%SZ"),
        next_seq
    );
    let snapshot_path = config.backup_dir.join(&filename);
    atomic_write_file(&snapshot_path, vault_bytes)?;

    let entry = BackupSnapshotEntry {
        filename,
        sha256_hex: sha256_hex(vault_bytes),
        size_bytes: vault_bytes.len() as u64,
        created_at: now,
        seq: next_seq,
    };
    manifest.snapshots.push(entry.clone());

    // Collect obsolete snapshots beyond `max_snapshots`, persist updated manifest FIRST
    // (crash-safe MED-05), and only then delete obsolete snapshot files after path & symlink checks.
    let mut obsolete = Vec::new();
    while manifest.snapshots.len() > config.max_snapshots {
        obsolete.push(manifest.snapshots.remove(0));
    }

    save_manifest(&config.backup_dir, &mut manifest, backup_mac_key)?;

    for oldest in obsolete {
        validate_snapshot_filename(&oldest.filename)?;
        let old_path = config.backup_dir.join(&oldest.filename);
        match fs::symlink_metadata(&old_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BackupError::SymlinkNotAllowed(old_path));
                }
                if let Err(err) = fs::remove_file(&old_path) {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(BackupError::Io(err));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(BackupError::Io(err)),
        }
    }

    Ok(entry)
}
