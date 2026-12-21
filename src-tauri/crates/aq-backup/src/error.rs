use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by the encrypted backup, restore verification, and rollback engine (`aq-backup`).
#[derive(Debug, Error)]
pub enum BackupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("vault verification error: {0}")]
    Vault(#[from] aq_vault::VaultError),

    #[error("manifest serialization/deserialization error: {0}")]
    Serialization(String),

    #[error("invalid backup configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("backup manifest not found at {0}")]
    ManifestNotFound(PathBuf),

    #[error("backup manifest HMAC verification failed (possible tampering or wrong key)")]
    ManifestHmacMismatch,

    #[error("invalid snapshot filename: {0}")]
    InvalidSnapshotFilename(String),

    #[error("snapshot not found in manifest: {0}")]
    SnapshotNotFound(String),

    #[error("snapshot SHA-256 mismatch for {filename}: expected {expected}, actual {actual}")]
    SnapshotChecksumMismatch {
        filename: String,
        expected: String,
        actual: String,
    },

    #[error("release checksum file or entry missing in {0}")]
    ReleaseChecksumMissing(PathBuf),

    #[error("release binary SHA-256 mismatch: expected {expected}, actual {actual}")]
    ReleaseChecksumMismatch { expected: String, actual: String },

    #[error("pre-migration backup not found at {0}")]
    RollbackBackupNotFound(PathBuf),

    #[error("pre-migration backup SHA-256 sidecar missing or empty at {0}")]
    RollbackChecksumMissing(PathBuf),

    #[error("pre-migration backup SHA-256 mismatch: expected {expected}, actual {actual}")]
    RollbackChecksumMismatch { expected: String, actual: String },

    #[error("refusing to operate on symbolic link at {0}")]
    SymlinkNotAllowed(PathBuf),

    #[error("backup manifest missing in {backup_dir} while existing backup snapshots are present")]
    ManifestMissingWithExistingSnapshots { backup_dir: PathBuf },

    #[error("file {path} exceeds maximum allowed size of {limit} bytes")]
    FileTooLarge { path: PathBuf, limit: u64 },
}
