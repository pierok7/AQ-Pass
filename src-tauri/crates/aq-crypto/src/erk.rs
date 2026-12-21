use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{decrypt_aead, encrypt_aead, generate_random_bytes, NONCE_LEN, TAG_LEN};
use crate::error::CryptoError;
use crate::types::Key32;

/// Domain separation label for deriving the ERK wrapping key via BLAKE3.
pub const DOMAIN_ERK_WRAP: &str = "AQPASS-V1-ERK-WRAP";

/// AAD prefix authenticating the wrapped `os_mfa_pepper` with the target `vault_id`.
pub const AAD_ERK_PEPPER: &[u8] = b"AQPASS-V1-ERK-PEPPER";

/// Human-readable prefix for Emergency Recovery Kit keys (`AQ-ERK-v1`).
pub const ERK_PREFIX: &str = "AQ-ERK-v1-";

/// Exact byte length of an ERK-wrapped `os_mfa_pepper`:
/// 24-byte XChaCha20 nonce + 32-byte ciphertext + 16-byte Poly1305 tag = 72 bytes.
pub const ERK_WRAPPED_PEPPER_LEN: usize = NONCE_LEN + 32 + TAG_LEN;

const REDACTED: &str = "[REDACTED]";
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ERK_BASE32_LEN: usize = 52; // ceil(256 / 5) = 52 chars (13 groups of 4)

/// 256-bit Emergency Recovery Key (`AQ-ERK-v1`) used to recover `os_mfa_pepper`
/// if OS TPM/DPAPI or external TOTP state is lost (ADR-002 ALT-08).
///
/// Backed by `Key32` (heap-boxed, `VirtualLock` on Windows, zeroized on drop,
/// constant-time equality, `[REDACTED]` in `Debug` and `Display`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EmergencyRecoveryKey {
    key: Key32,
}

impl EmergencyRecoveryKey {
    /// Generates a fresh 256-bit Emergency Recovery Key from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new(generate_random_bytes::<32>()?);
        let key = Key32::from_slice(&raw);
        raw.zeroize();
        Ok(Self { key })
    }

    /// Constructs an `EmergencyRecoveryKey` from raw 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            key: Key32::new(bytes),
        }
    }

    /// Constructs an `EmergencyRecoveryKey` directly from a 32-byte reference.
    pub fn from_slice(bytes: &[u8; 32]) -> Self {
        Self {
            key: Key32::from_slice(bytes),
        }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.key.as_bytes()
    }

    pub fn is_memory_locked(&self) -> bool {
        self.key.is_memory_locked()
    }

    /// Formats the key in human-readable `AQ-ERK-v1-XXXX-XXXX-...` form (RFC 4648 Base32,
    /// 13 groups of 4 characters) wrapped in `Zeroizing<String>`.
    pub fn to_formatted_string(&self) -> Zeroizing<String> {
        let encoded = encode_base32_32bytes(self.key.as_bytes());
        // 10 (prefix) + 52 (chars) + 12 (hyphens between 13 groups) = 74 bytes
        let mut out = Zeroizing::new(String::with_capacity(ERK_PREFIX.len() + ERK_BASE32_LEN + 12));
        out.push_str(ERK_PREFIX);
        for (idx, ch) in encoded.iter().enumerate() {
            if idx > 0 && idx % 4 == 0 {
                out.push('-');
            }
            out.push(*ch as char);
        }
        out
    }

    /// Parses a formatted `AQ-ERK-v1-...` string (case-insensitive, ignoring hyphens and
    /// whitespace in the payload portion). Operates on raw bytes to avoid UTF-8 boundary
    /// panics on multi-byte input and enforces strict length bounds before allocating (`CERT-MED-02`).
    pub fn parse_formatted(input: &str) -> Result<Self, CryptoError> {
        const MAX_ERK_REST_BYTES: usize = 256;

        let bytes = input.trim().as_bytes();
        if bytes.len() < ERK_PREFIX.len() {
            return Err(CryptoError::InvalidInput(
                "ERK string shorter than required AQ-ERK-v1- prefix",
            ));
        }
        let (prefix, rest) = bytes.split_at(ERK_PREFIX.len());
        if !prefix.eq_ignore_ascii_case(ERK_PREFIX.as_bytes()) {
            return Err(CryptoError::InvalidInput(
                "ERK string must start with AQ-ERK-v1-",
            ));
        }
        if rest.len() > MAX_ERK_REST_BYTES {
            return Err(CryptoError::InvalidInput(
                "ERK input exceeds maximum allowed length",
            ));
        }

        let mut cleaned = Zeroizing::new(Vec::with_capacity(ERK_BASE32_LEN));
        for &b in rest {
            if !b.is_ascii() {
                return Err(CryptoError::InvalidInput("invalid Base32 character in ERK"));
            }
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if cleaned.len() >= ERK_BASE32_LEN {
                return Err(CryptoError::InvalidInput(
                    "ERK payload must contain exactly 52 Base32 characters",
                ));
            }
            cleaned.push(b.to_ascii_uppercase());
        }

        if cleaned.len() != ERK_BASE32_LEN {
            return Err(CryptoError::InvalidInput(
                "ERK payload must contain exactly 52 Base32 characters",
            ));
        }

        let raw = decode_base32_32bytes(&cleaned)?;
        Ok(Self::from_slice(&raw))
    }
}

impl PartialEq for EmergencyRecoveryKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl Eq for EmergencyRecoveryKey {}

impl fmt::Debug for EmergencyRecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for EmergencyRecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

fn derive_erk_wrap_key(erk: &EmergencyRecoveryKey, vault_id: &[u8; 16]) -> Key32 {
    let mut material = Zeroizing::new([0u8; 48]);
    material[..32].copy_from_slice(erk.as_bytes());
    material[32..48].copy_from_slice(vault_id);
    let derived = Zeroizing::new(blake3::derive_key(DOMAIN_ERK_WRAP, material.as_slice()));
    Key32::from_slice(&derived)
}

fn build_erk_aad(vault_id: &[u8; 16]) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[..20].copy_from_slice(AAD_ERK_PEPPER);
    aad[20..36].copy_from_slice(vault_id);
    aad
}

/// Wraps a 32-byte `os_mfa_pepper` with an `EmergencyRecoveryKey` bound to `vault_id`.
///
/// Output layout (72 bytes): `[nonce: 24B][xchacha20poly1305_ct_and_tag: 48B]`.
pub fn wrap_pepper_with_erk(
    erk: &EmergencyRecoveryKey,
    vault_id: &[u8; 16],
    os_mfa_pepper: &[u8; 32],
) -> Result<[u8; ERK_WRAPPED_PEPPER_LEN], CryptoError> {
    let wrap_key = derive_erk_wrap_key(erk, vault_id);
    let nonce = generate_random_bytes::<NONCE_LEN>()?;
    let aad = build_erk_aad(vault_id);

    let ct = encrypt_aead(&wrap_key, &nonce, &aad, os_mfa_pepper)?;
    if ct.len() != 32 + TAG_LEN {
        return Err(CryptoError::AeadEncryptFailure);
    }

    let mut out = [0u8; ERK_WRAPPED_PEPPER_LEN];
    out[..NONCE_LEN].copy_from_slice(&nonce);
    out[NONCE_LEN..].copy_from_slice(&ct);
    Ok(out)
}

/// Unwraps a 72-byte ERK-wrapped `os_mfa_pepper` bound to `vault_id`.
pub fn unwrap_pepper_with_erk(
    erk: &EmergencyRecoveryKey,
    vault_id: &[u8; 16],
    wrapped: &[u8; ERK_WRAPPED_PEPPER_LEN],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let wrap_key = derive_erk_wrap_key(erk, vault_id);
    let aad = build_erk_aad(vault_id);

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&wrapped[..NONCE_LEN]);
    let ct = &wrapped[NONCE_LEN..];

    let pt = decrypt_aead(&wrap_key, &nonce, &aad, ct)?;
    if pt.len() != 32 {
        return Err(CryptoError::AeadDecryptFailure);
    }

    let mut pepper = Zeroizing::new([0u8; 32]);
    pepper.copy_from_slice(pt.as_slice());
    Ok(pepper)
}

fn encode_base32_32bytes(bytes: &[u8; 32]) -> Zeroizing<[u8; ERK_BASE32_LEN]> {
    let mut out = Zeroizing::new([0u8; ERK_BASE32_LEN]);
    let mut bit_buf: u32 = 0;
    let mut bits_in_buf: u32 = 0;
    let mut out_idx = 0usize;

    for &b in bytes {
        bit_buf = (bit_buf << 8) | (b as u32);
        bits_in_buf += 8;
        while bits_in_buf >= 5 {
            bits_in_buf -= 5;
            let idx = ((bit_buf >> bits_in_buf) & 0x1F) as usize;
            out[out_idx] = BASE32_ALPHABET[idx];
            out_idx += 1;
        }
    }
    if bits_in_buf > 0 {
        let idx = ((bit_buf << (5 - bits_in_buf)) & 0x1F) as usize;
        out[out_idx] = BASE32_ALPHABET[idx];
        out_idx += 1;
    }
    debug_assert_eq!(out_idx, ERK_BASE32_LEN);
    out
}

fn decode_base32_char(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'2'..=b'7' => Ok(b - b'2' + 26),
        _ => Err(CryptoError::InvalidInput("invalid Base32 character in ERK")),
    }
}

fn decode_base32_32bytes(chars: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if chars.len() != ERK_BASE32_LEN {
        return Err(CryptoError::InvalidInput("invalid ERK Base32 length"));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let mut bit_buf: u32 = 0;
    let mut bits_in_buf: u32 = 0;
    let mut out_idx = 0usize;

    for &c in chars {
        let val = decode_base32_char(c)? as u32;
        bit_buf = (bit_buf << 5) | val;
        bits_in_buf += 5;
        if bits_in_buf >= 8 {
            bits_in_buf -= 8;
            if out_idx >= 32 {
                return Err(CryptoError::InvalidInput("ERK decoded byte overflow"));
            }
            out[out_idx] = ((bit_buf >> bits_in_buf) & 0xFF) as u8;
            out_idx += 1;
        }
    }

    // 52 * 5 = 260 bits -> 4 trailing padding bits MUST be zero
    if bits_in_buf != 4 || (bit_buf & 0x0F) != 0 {
        return Err(CryptoError::InvalidInput(
            "non-zero trailing padding bits in ERK",
        ));
    }
    if out_idx != 32 {
        return Err(CryptoError::InvalidInput("ERK did not decode to 32 bytes"));
    }
    Ok(out)
}
