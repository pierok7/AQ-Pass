use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::MfaError;

const REDACTED: &str = "[REDACTED]";
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const RECOVERY_HASH_DOMAIN: &str = "AQPASS-V1-MFA-RECOVERY-CODE";

/// Number of single-use offline recovery codes generated per enrollment (ADR-001).
pub const RECOVERY_CODE_COUNT: usize = 8;

/// Printable single-use offline recovery code (`XXXX-XXXX-XXXX-XXXX`, 80-bit entropy).
///
/// `Debug` and `Display` always emit `[REDACTED]`. Use `expose_for_display()` strictly
/// during the one-time enrollment printout flow.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryCode(Zeroizing<String>);

impl RecoveryCode {
    pub fn expose_for_display(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialEq for RecoveryCode {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for RecoveryCode {}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Normalizes a user-supplied recovery code (strips hyphens/whitespace, uppercases ASCII).
pub fn normalize_recovery_code(input: &str) -> Zeroizing<String> {
    let normalized: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    Zeroizing::new(normalized)
}

/// Computes a salted, domain-separated BLAKE3 hash of a recovery code.
pub fn hash_recovery_code(salt: &[u8; 32], code: &str) -> [u8; 32] {
    let normalized = normalize_recovery_code(code);
    let mut hasher = blake3::Hasher::new_derive_key(RECOVERY_HASH_DOMAIN);
    hasher.update(salt);
    hasher.update(normalized.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Generates 8 CSPRNG offline recovery codes (`XXXX-XXXX-XXXX-XXXX`) and their salted BLAKE3 hashes.
pub fn generate_recovery_codes(
    salt: &[u8; 32],
) -> Result<(Vec<RecoveryCode>, Vec<[u8; 32]>), MfaError> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);

    for _ in 0..RECOVERY_CODE_COUNT {
        let mut raw = Zeroizing::new([0u8; 16]);
        getrandom::getrandom(raw.as_mut()).map_err(|e| MfaError::RngFailure(e.to_string()))?;

        let mut formatted = Zeroizing::new(String::with_capacity(19));
        for (i, &byte) in raw.iter().enumerate() {
            if i > 0 && i % 4 == 0 {
                formatted.push('-');
            }
            // 32-char alphabet => modulo 32 is uniform (256 is a multiple of 32, zero bias).
            let idx = (byte & 0x1F) as usize;
            formatted.push(RECOVERY_ALPHABET[idx] as char);
        }

        let hash = hash_recovery_code(salt, &formatted);
        codes.push(RecoveryCode(formatted));
        hashes.push(hash);
    }

    Ok((codes, hashes))
}

/// Verifies `candidate` in constant time against all remaining `hashes` WITHOUT consuming it.
/// Returns the matched index on success so consumption can be deferred until after Argon2id+AEAD unlock.
pub fn verify_recovery_code_readonly(
    salt: &[u8; 32],
    hashes: &[[u8; 32]],
    candidate: &str,
) -> Result<usize, MfaError> {
    if hashes.is_empty() {
        return Err(MfaError::NoRecoveryCodesRemaining);
    }

    let normalized = normalize_recovery_code(candidate);
    if normalized.len() != 16 {
        return Err(MfaError::InvalidRecoveryCode);
    }

    let candidate_hash = Zeroizing::new(hash_recovery_code(salt, &normalized));

    let mut matched_index: Option<usize> = None;
    for (idx, stored_hash) in hashes.iter().enumerate() {
        let is_eq: bool = stored_hash.ct_eq(candidate_hash.as_ref()).into();
        if is_eq && matched_index.is_none() {
            matched_index = Some(idx);
        }
    }

    matched_index.ok_or(MfaError::InvalidRecoveryCode)
}

/// Verifies `candidate` in constant time against all remaining `hashes` and immediately removes
/// the matched hash (single-use consumption).
pub fn verify_and_consume_recovery_code(
    salt: &[u8; 32],
    hashes: &mut Vec<[u8; 32]>,
    candidate: &str,
) -> Result<(), MfaError> {
    let idx = verify_recovery_code_readonly(salt, hashes, candidate)?;
    hashes[idx].zeroize();
    hashes.remove(idx);
    Ok(())
}
