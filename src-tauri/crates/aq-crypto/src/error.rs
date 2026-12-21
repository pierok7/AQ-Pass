use thiserror::Error;

/// Error type for all cryptographic operations in `aq-crypto`.
/// Error messages never include secret material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid factor policy flags: {0}")]
    InvalidFactorPolicy(&'static str),

    #[error("missing required unlock factor: {0}")]
    MissingFactor(&'static str),

    #[error("unexpected unlock factor provided for current policy: {0}")]
    UnexpectedFactor(&'static str),

    #[error("keyfile bytes must not be empty")]
    EmptyKeyfile,

    #[error("invalid cryptographic input: {0}")]
    InvalidInput(&'static str),

    #[error("invalid KDF parameters: {0}")]
    InvalidKdfParams(&'static str),

    #[error("Argon2id key derivation failed")]
    Argon2Failure,

    #[error("HKDF key expansion failed")]
    HkdfFailure,

    #[error("AEAD encryption failed")]
    AeadEncryptFailure,

    #[error("AEAD decryption or authentication failed")]
    AeadDecryptFailure,

    #[error("OS CSPRNG failure")]
    RngFailure,
}
