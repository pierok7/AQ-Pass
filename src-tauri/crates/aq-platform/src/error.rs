use thiserror::Error;

/// Errors returned by OS/platform security hygiene primitives (`aq-platform`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PlatformError {
    #[error("failed to open OS clipboard")]
    ClipboardOpenFailed,

    #[error("OS clipboard operation failed: {0}")]
    ClipboardOperationFailed(&'static str),

    #[error("OS clipboard auto-clear exhausted after {attempts} failed attempts")]
    ClipboardClearRetriesExhausted { attempts: u32 },

    #[error("OS clipboard contained invalid UTF-16 data")]
    InvalidUtf16,

    #[error("failed to lock memory pages (OS error code: {0})")]
    MemoryLockFailed(i32),

    #[error("invalid auto-lock policy: {0}")]
    InvalidPolicy(&'static str),

    #[error("OS session listener failed: {0}")]
    OsListenerFailed(&'static str),

    #[error("file shredding rejected: {0}")]
    ShredRejected(&'static str),

    #[error("I/O error during platform operation: {0}")]
    Io(String),
}
