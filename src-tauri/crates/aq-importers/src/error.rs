use aq_vault::VaultError;
use thiserror::Error;

/// Structured errors for the 4-stage import pipeline and encrypted/plaintext export.
/// Never includes secret material (passwords, TOTP seeds, or private notes) in error messages.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("input payload is empty")]
    EmptyInput,

    #[error("import payload exceeds maximum allowed size ({actual} bytes > {limit} bytes)")]
    PayloadTooLarge { actual: usize, limit: usize },

    #[error("import exceeds maximum allowed entry count ({limit})")]
    TooManyEntries { limit: usize },

    #[error("decompressed 1PUX payload exceeds maximum allowed size ({limit} bytes)")]
    DecompressedPayloadTooLarge { limit: u64 },

    #[error("group nesting depth exceeds maximum allowed limit ({limit})")]
    GroupDepthExceeded { limit: usize },

    #[error("invalid UTF-8 encoding in import payload")]
    InvalidUtf8,

    #[error("malformed CSV input: {0}")]
    MalformedCsv(String),

    #[error("missing required CSV header columns: {0}")]
    MissingCsvHeaders(String),

    #[error("malformed JSON input: {0}")]
    MalformedJson(String),

    #[error("malformed XML input: {0}")]
    MalformedXml(String),

    #[error("malformed 1PUX archive: {0}")]
    MalformedArchive(String),

    #[error("KDBX master password or keyfile is required")]
    MissingKdbxCredentials,

    #[error("failed to open KDBX database: {0}")]
    KdbxOpenFailed(String),

    #[error("failed to save KDBX database: {0}")]
    KdbxSaveFailed(String),

    #[error("vault session is locked or unavailable: {0}")]
    Vault(#[from] VaultError),

    #[error("plaintext export is disabled by default and requires master password re-authentication plus double explicit confirmation")]
    PlaintextExportDisabled,

    #[error("export serialization error: {0}")]
    ExportFailed(String),
}
