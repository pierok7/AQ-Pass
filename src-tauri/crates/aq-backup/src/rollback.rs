use std::fs;
use std::path::{Path, PathBuf};

use aq_vault::inspect_header;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::atomic::{
    atomic_write_file, read_regular_capped, sha256_file_hex, sha256_hex, MAX_CHECKSUM_FILE_BYTES,
    MAX_VAULT_FILE_BYTES,
};
use crate::error::BackupError;
use crate::restore::create_pre_restore_backup;

/// Standard filename for release checksum verification (`SHA256SUMS.txt`).
pub const RELEASE_CHECKSUMS_FILENAME: &str = "SHA256SUMS.txt";

/// Target executable filename verified during release rollback.
pub const RELEASE_BINARY_FILENAME: &str = "aq-pass.exe";

/// Record describing an immutable pre-migration vault backup (`pre-migration-v{N}-{ts}.aqp.bak`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMigrationBackupRecord {
    pub filename: String,
    pub backup_path: PathBuf,
    pub from_format_version: u16,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
}

/// Result of verifying `SHA256SUMS.txt` against `aq-pass.exe` in a release directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseChecksumReport {
    pub binary_path: PathBuf,
    pub expected_sha256_hex: String,
    pub actual_sha256_hex: String,
}

/// Creates an immutable pre-migration backup of `vault_path` inside `backup_dir` named
/// `pre-migration-v{from_format_version}-{timestamp}.aqp.bak` alongside a `.sha256` sidecar.
pub fn create_pre_migration_backup(
    vault_path: &Path,
    from_format_version: u16,
    backup_dir: &Path,
) -> Result<PreMigrationBackupRecord, BackupError> {
    let vault_bytes = read_regular_capped(vault_path, MAX_VAULT_FILE_BYTES)?;
    fs::create_dir_all(backup_dir)?;

    let now = Utc::now();
    let base_name = format!(
        "pre-migration-v{from_format_version}-{}.aqp.bak",
        now.format("%Y%m%dT%H%M%SZ")
    );
    let filename = if backup_dir.join(&base_name).exists() {
        format!(
            "pre-migration-v{from_format_version}-{}-{}.aqp.bak",
            now.format("%Y%m%dT%H%M%SZ"),
            &Uuid::new_v4().simple().to_string()[..8]
        )
    } else {
        base_name
    };

    let backup_path = backup_dir.join(&filename);
    let digest = sha256_hex(&vault_bytes);

    atomic_write_file(&backup_path, &vault_bytes)?;

    // Write immutable sidecar checksum file for both Rust and PowerShell rollback verification
    let sidecar_path = sidecar_sha256_path(&backup_path);
    let sidecar_content = format!("{digest}  {filename}\n");
    atomic_write_file(&sidecar_path, sidecar_content.as_bytes())?;

    Ok(PreMigrationBackupRecord {
        filename,
        backup_path,
        from_format_version,
        sha256_hex: digest,
        size_bytes: vault_bytes.len() as u64,
        created_at: now,
    })
}

/// Verifies `aq-pass.exe` inside `release_dir` against `SHA256SUMS.txt`.
pub fn verify_release_checksum(release_dir: &Path) -> Result<ReleaseChecksumReport, BackupError> {
    let sums_path = release_dir.join(RELEASE_CHECKSUMS_FILENAME);
    if !sums_path.exists() {
        return Err(BackupError::ReleaseChecksumMissing(sums_path));
    }
    let binary_path = release_dir.join(RELEASE_BINARY_FILENAME);
    if !binary_path.exists() {
        return Err(BackupError::ReleaseChecksumMissing(binary_path));
    }

    let sums_bytes = read_regular_capped(&sums_path, MAX_CHECKSUM_FILE_BYTES)?;
    let sums_text = String::from_utf8(sums_bytes).map_err(|e| {
        BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            e.to_string(),
        ))
    })?;
    let expected = parse_checksum_for_target(&sums_text, RELEASE_BINARY_FILENAME)
        .ok_or_else(|| BackupError::ReleaseChecksumMissing(sums_path.clone()))?;

    let actual = sha256_file_hex(&binary_path)?;
    if expected.len() != actual.len() || !bool::from(expected.as_bytes().ct_eq(actual.as_bytes())) {
        return Err(BackupError::ReleaseChecksumMismatch { expected, actual });
    }

    Ok(ReleaseChecksumReport {
        binary_path,
        expected_sha256_hex: expected,
        actual_sha256_hex: actual,
    })
}

/// Executes a fail-closed vault rollback (ALT-09):
/// 1. Requires a valid SHA-256 expectation (either `expected_sha256_hex` or a non-empty `.sha256`
///    sidecar file) and verifies it in constant time.
/// 2. Validates the encrypted vault header via `aq_vault::inspect_header(&backup_bytes)?` before
///    touching `target_vault_path`.
/// 3. If `target_vault_path` exists, creates an automatic atomic `pre-restore-<ts>.aqp.bak`
///    snapshot before overwriting.
/// 4. Atomically writes the verified backup onto `target_vault_path`.
pub fn execute_vault_rollback(
    pre_migration_backup_path: &Path,
    expected_sha256_hex: Option<&str>,
    target_vault_path: &Path,
) -> Result<String, BackupError> {
    if !pre_migration_backup_path.exists() {
        return Err(BackupError::RollbackBackupNotFound(
            pre_migration_backup_path.to_path_buf(),
        ));
    }

    let sidecar = sidecar_sha256_path(pre_migration_backup_path);
    let expected: String = if let Some(exp) = expected_sha256_hex {
        let trimmed = exp.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return Err(BackupError::RollbackChecksumMissing(sidecar));
        }
        trimmed
    } else {
        if !sidecar.exists() {
            return Err(BackupError::RollbackChecksumMissing(sidecar));
        }
        let text_bytes = read_regular_capped(&sidecar, MAX_CHECKSUM_FILE_BYTES)?;
        let text = String::from_utf8(text_bytes).map_err(|e| {
            BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            ))
        })?;
        text.split_whitespace()
            .next()
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BackupError::RollbackChecksumMissing(sidecar.clone()))?
    };

    let backup_bytes = read_regular_capped(pre_migration_backup_path, MAX_VAULT_FILE_BYTES)?;
    let actual = sha256_hex(&backup_bytes);

    if expected.len() != actual.len()
        || !bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
    {
        return Err(BackupError::RollbackChecksumMismatch { expected, actual });
    }

    // Validate `.aqp` header integrity before touching the live vault
    let _header = inspect_header(&backup_bytes)?;

    // Preserve current live vault as `pre-restore-<ts>.aqp.bak` if present
    let _ = create_pre_restore_backup(target_vault_path)?;

    atomic_write_file(target_vault_path, &backup_bytes)?;
    Ok(actual)
}

fn sidecar_sha256_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".sha256");
    PathBuf::from(os)
}

fn parse_checksum_for_target(sums_text: &str, target_filename: &str) -> Option<String> {
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if file.eq_ignore_ascii_case(target_filename) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}
