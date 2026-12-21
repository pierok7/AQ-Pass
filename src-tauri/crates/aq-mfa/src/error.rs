use thiserror::Error;

/// Error type for all AQ-Pass MFA operations.
///
/// Security invariant: error messages NEVER contain OTP seeds, codes,
/// `os_mfa_pepper`, recovery codes, or raw FIDO2 secrets.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MfaError {
    #[error("invalid OTP code")]
    InvalidOtpCode,

    #[error("OTP replay detected: code or time step/counter already consumed")]
    ReplayDetected,

    #[error("invalid Base32 encoding: {0}")]
    InvalidBase32(&'static str),

    #[error("invalid otpauth URI: {0}")]
    InvalidOtpAuthUri(&'static str),

    #[error("invalid MFA configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("MFA enrollment not found for vault")]
    EnrollmentNotFound,

    #[error("remembered keyfile path not found for vault")]
    KeyfilePathNotFound,

    #[error("invalid recovery code")]
    InvalidRecoveryCode,

    #[error("no recovery codes remaining")]
    NoRecoveryCodesRemaining,

    #[error("MFA credential store error: {0}")]
    StoreError(String),

    #[error("Windows DPAPI error (Win32 code {0})")]
    DpapiError(u32),

    #[error("Windows Credential Manager error (Win32 code {0})")]
    CredentialManagerError(u32),

    #[error("FIDO2 hardware token unavailable: {0}")]
    HardwareTokenUnavailable(String),

    #[error("FIDO2 hardware operation failed: {0}")]
    HardwareOperationFailed(String),

    #[error("OS CSPRNG failure: {0}")]
    RngFailure(String),

    #[error("MFA verification failed")]
    VerificationFailed,

    #[error("MFA temporarily locked due to failed attempts (retry after {retry_after_secs}s)")]
    TemporarilyLocked { retry_after_secs: u64 },

    #[error("QR code generation error: {0}")]
    QrGenerationError(String),

    #[error("MFA record serialization error: {0}")]
    SerializationError(String),
}
