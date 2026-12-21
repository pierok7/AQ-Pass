use std::path::{Component, Path, PathBuf};

use aq_crypto::{Key32, UnlockFactors};
use aq_vault::{open_vault, SCHEMA_VERSION_V1, SCHEMA_VERSION_V2};
use chrono::{DateTime, Utc};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::atomic::{atomic_write_file, read_regular_capped, sha256_hex, MAX_VAULT_FILE_BYTES};
use crate::error::BackupError;
use crate::manager::{load_and_verify_manifest, save_manifest};

/// Result of a non-destructive in-RAM backup restore verification test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreVerificationReport {
    pub snapshot_filename: String,
    pub sha256_hex: String,
    pub vault_id: Uuid,
    pub format_version: u16,
    pub schema_version: u32,
    pub folder_count: usize,
    pub entry_count: usize,
    pub verified_at: DateTime<Utc>,
}

pub(crate) fn validate_snapshot_filename(filename: &str) -> Result<(), BackupError> {
    let path = Path::new(filename);
    let mut comps = path.components();
    let valid_single_normal = matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    );
    if !valid_single_normal || !filename.ends_with(".aqp") {
        return Err(BackupError::InvalidSnapshotFilename(filename.to_owned()));
    }
    Ok(())
}

/// If `target_vault_path` already exists, atomically copies its current bytes into
/// `pre-restore-<timestamp>.aqp.bak` in the same parent directory before overwriting (ALT-09).
pub(crate) fn create_pre_restore_backup(
    target_vault_path: &Path,
) -> Result<Option<PathBuf>, BackupError> {
    if !target_vault_path.exists() {
        return Ok(None);
    }

    let existing_bytes = read_regular_capped(target_vault_path, MAX_VAULT_FILE_BYTES)?;
    let parent = target_vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let now = Utc::now();
    let base_name = format!("pre-restore-{}.aqp.bak", now.format("%Y%m%dT%H%M%SZ"));
    let backup_path = if parent.join(&base_name).exists() {
        parent.join(format!(
            "pre-restore-{}-{}.aqp.bak",
            now.format("%Y%m%dT%H%M%SZ"),
            &Uuid::new_v4().simple().to_string()[..8]
        ))
    } else {
        parent.join(&base_name)
    };

    atomic_write_file(&backup_path, &existing_bytes)?;
    Ok(Some(backup_path))
}

fn verify_backup_restore_inner(
    backup_dir: &Path,
    snapshot_filename: &str,
    factors: &UnlockFactors,
    backup_mac_key: &Key32,
) -> Result<(RestoreVerificationReport, Vec<u8>), BackupError> {
    validate_snapshot_filename(snapshot_filename)?;

    let mut manifest = load_and_verify_manifest(backup_dir, backup_mac_key)?;
    let expected_sha256 = manifest
        .snapshots
        .iter()
        .find(|s| s.filename == snapshot_filename)
        .map(|s| s.sha256_hex.clone())
        .ok_or_else(|| BackupError::SnapshotNotFound(snapshot_filename.to_owned()))?;

    let snapshot_path = backup_dir.join(snapshot_filename);
    let snapshot_bytes = read_regular_capped(&snapshot_path, MAX_VAULT_FILE_BYTES)?;
    let actual_sha256 = sha256_hex(&snapshot_bytes);
    if expected_sha256.len() != actual_sha256.len()
        || !bool::from(expected_sha256.as_bytes().ct_eq(actual_sha256.as_bytes()))
    {
        return Err(BackupError::SnapshotChecksumMismatch {
            filename: snapshot_filename.to_owned(),
            expected: expected_sha256,
            actual: actual_sha256,
        });
    }

    // Decrypt and validate AEAD + schema purely in RAM; payload & keys zeroize on drop
    let (header, payload, _keys) = open_vault(&snapshot_bytes, factors)?;
    if payload.schema_version != SCHEMA_VERSION_V1 && payload.schema_version != SCHEMA_VERSION_V2 {
        return Err(BackupError::Vault(
            aq_vault::VaultError::UnsupportedSchemaVersion(payload.schema_version),
        ));
    }

    let verified_at = Utc::now();
    let report = RestoreVerificationReport {
        snapshot_filename: snapshot_filename.to_owned(),
        sha256_hex: actual_sha256,
        vault_id: payload.vault_id,
        format_version: header.format_version,
        schema_version: payload.schema_version,
        folder_count: payload.folders.len(),
        entry_count: payload.entries.len(),
        verified_at,
    };

    manifest.last_verified_restore_at = Some(verified_at);
    save_manifest(backup_dir, &mut manifest, backup_mac_key)?;

    Ok((report, snapshot_bytes))
}

/// Verifies an encrypted backup snapshot completely in RAM without touching the active vault:
/// 1. Validates `backup-manifest.json` HMAC-SHA256 with `backup_mac_key`.
/// 2. Checks the snapshot file's SHA-256 against the manifest entry.
/// 3. Decrypts and authenticates the `.aqp` snapshot via `aq_vault::open_vault`.
/// 4. Validates `schema_version` and counts folders/entries.
/// 5. Updates `last_verified_restore_at` in `backup-manifest.json` atomically.
pub fn verify_backup_restore(
    backup_dir: &Path,
    snapshot_filename: &str,
    factors: &UnlockFactors,
    backup_mac_key: &Key32,
) -> Result<RestoreVerificationReport, BackupError> {
    let (report, _snapshot_bytes) =
        verify_backup_restore_inner(backup_dir, snapshot_filename, factors, backup_mac_key)?;
    Ok(report)
}

/// Verifies a backup snapshot (manifest HMAC, SHA-256, and AEAD decryption) in a single disk read
/// (BAS-06), creates an automatic atomic `pre-restore-<ts>.aqp.bak` if `target_vault_path` exists
/// (ALT-09), and atomically writes the verified encrypted `.aqp` snapshot onto `target_vault_path`.
pub fn restore_backup_to_target(
    backup_dir: &Path,
    snapshot_filename: &str,
    target_vault_path: &Path,
    factors: &UnlockFactors,
    backup_mac_key: &Key32,
) -> Result<RestoreVerificationReport, BackupError> {
    let (report, snapshot_bytes) =
        verify_backup_restore_inner(backup_dir, snapshot_filename, factors, backup_mac_key)?;

    let _ = create_pre_restore_backup(target_vault_path)?;
    atomic_write_file(target_vault_path, &snapshot_bytes)?;
    Ok(report)
}
