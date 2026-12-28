use aq_crypto::CryptoError;
use thiserror::Error;
use uuid::Uuid;

/// Error type for `aq-vault` format, serialization, and session operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("invalid vault magic header")]
    InvalidMagic,

    #[error("unsupported vault format version: {0}")]
    UnsupportedFormatVersion(u16),

    #[error("unsupported payload schema version: {0}")]
    UnsupportedSchemaVersion(u32),

    #[error("unsupported KDF algorithm id: {0}")]
    UnsupportedKdfAlgorithm(u8),

    #[error("unsupported AEAD algorithm id: {0}")]
    UnsupportedAeadAlgorithm(u8),

    #[error("truncated or malformed vault header: {0}")]
    MalformedHeader(&'static str),

    #[error("invalid padded payload structure: {0}")]
    InvalidPadding(&'static str),

    #[error("payload serialization failed: {0}")]
    Serialization(String),

    #[error("payload deserialization failed: {0}")]
    Deserialization(String),

    #[error("vault_id mismatch between header and decrypted payload")]
    VaultIdMismatch,

    #[error("vault session is locked")]
    SessionLocked,

    #[error("folder not found: {0}")]
    FolderNotFound(Uuid),

    #[error("entry not found: {0}")]
    EntryNotFound(Uuid),

    #[error("recovery code not found: {0}")]
    RecoveryCodeNotFound(Uuid),

    #[error("recovery code must not be empty")]
    EmptyRecoveryCode,

    #[error("duplicate entry id: {0}")]
    DuplicateEntry(Uuid),

    #[error("folder name must not be empty")]
    EmptyFolderName,
}
