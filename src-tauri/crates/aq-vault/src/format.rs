use std::io;

use aq_crypto::{
    decrypt_aead, derive_vault_keys, encrypt_aead, generate_random_bytes, DerivedKeys,
    FactorPolicyFlags, KdfParams, UnlockFactors, ERK_WRAPPED_PEPPER_LEN, NONCE_LEN, TAG_LEN,
};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::model::{VaultPayload, SCHEMA_VERSION_V1, SCHEMA_VERSION_V2};

/// Fixed 8-byte file magic for `AQVault` (`.aqp`).
pub const MAGIC: &[u8; 8] = b"AQPASS01";
pub const FORMAT_VERSION_V1: u16 = 1;
pub const FORMAT_VERSION_V2: u16 = 2;
pub const FORMAT_VERSION: u16 = FORMAT_VERSION_V2;
pub const KDF_ALG_ARGON2ID: u8 = 1;
pub const AEAD_ALG_XCHACHA20_POLY1305: u8 = 1;

/// V2 header extension flags byte length and known flag bits.
pub const HEADER_V2_FLAGS_LEN: usize = 1;
pub const HEADER_V2_FLAG_HAS_ERK_PEPPER: u8 = 1 << 0;

/// Base header length without optional 32-byte `hw_challenge_salt`.
/// Layout (little-endian):
/// - `magic` (8B)
/// - `format_version` (2B)
/// - `header_len` (4B)
/// - `vault_id` (16B)
/// - `kdf_alg` (1B = 1)
/// - `memory_kib` (4B)
/// - `iterations` (4B)
/// - `parallelism` (4B)
/// - `kdf_salt` (32B)
/// - `aead_alg` (1B = 1)
/// - `nonce` (24B)
/// - `factor_policy_flags` (4B)
pub const BASE_HEADER_LEN: usize = 8 + 2 + 4 + 16 + 1 + 4 + 4 + 4 + 32 + 1 + 24 + 4; // 104 bytes
pub const HW_CHALLENGE_SALT_LEN: usize = 32;
pub const HEADER_LEN_WITH_HW: usize = BASE_HEADER_LEN + HW_CHALLENGE_SALT_LEN; // 136 bytes

/// Payload block padding granularity (4 KiB = 4096 bytes).
pub const PADDING_BLOCK_SIZE: usize = 4096;

/// Authenticated clear-text binary header of an `.aqp` vault file.
/// Passed verbatim as AAD to XChaCha20-Poly1305.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub format_version: u16,
    pub vault_id: [u8; 16],
    pub kdf_alg: u8,
    pub kdf_params: KdfParams,
    pub kdf_salt: [u8; 32],
    pub aead_alg: u8,
    pub nonce: [u8; NONCE_LEN],
    pub factor_policy_flags: FactorPolicyFlags,
    pub hw_challenge_salt: Option<[u8; HW_CHALLENGE_SALT_LEN]>,
    pub erk_wrapped_pepper: Option<[u8; ERK_WRAPPED_PEPPER_LEN]>,
}

impl VaultHeader {
    /// Expected serialized header length in bytes.
    pub fn expected_len(&self) -> usize {
        let mut len = if self
            .factor_policy_flags
            .contains(FactorPolicyFlags::HW_FIDO2_HMAC)
        {
            HEADER_LEN_WITH_HW
        } else {
            BASE_HEADER_LEN
        };
        if self.format_version == FORMAT_VERSION_V2 {
            len += HEADER_V2_FLAGS_LEN;
            if self.erk_wrapped_pepper.is_some() {
                len += ERK_WRAPPED_PEPPER_LEN;
            }
        }
        len
    }

    /// Encodes the header into its deterministic little-endian binary representation.
    pub fn encode(&self) -> Result<Vec<u8>, VaultError> {
        if self.format_version != FORMAT_VERSION_V1 && self.format_version != FORMAT_VERSION_V2 {
            return Err(VaultError::UnsupportedFormatVersion(self.format_version));
        }
        if self.kdf_alg != KDF_ALG_ARGON2ID {
            return Err(VaultError::UnsupportedKdfAlgorithm(self.kdf_alg));
        }
        if self.aead_alg != AEAD_ALG_XCHACHA20_POLY1305 {
            return Err(VaultError::UnsupportedAeadAlgorithm(self.aead_alg));
        }
        self.kdf_params.validate_for_runtime()?;
        self.factor_policy_flags.validate()?;

        let has_hw = self
            .factor_policy_flags
            .contains(FactorPolicyFlags::HW_FIDO2_HMAC);
        match (has_hw, &self.hw_challenge_salt) {
            (true, None) => {
                return Err(VaultError::MalformedHeader(
                    "HW_FIDO2_HMAC active but hw_challenge_salt missing",
                ));
            }
            (false, Some(_)) => {
                return Err(VaultError::MalformedHeader(
                    "hw_challenge_salt present without HW_FIDO2_HMAC flag",
                ));
            }
            _ => {}
        }

        if self.format_version == FORMAT_VERSION_V1 && self.erk_wrapped_pepper.is_some() {
            return Err(VaultError::MalformedHeader(
                "erk_wrapped_pepper requires AQVault format_version 2",
            ));
        }
        if self.erk_wrapped_pepper.is_some() && !self.factor_policy_flags.requires_os_pepper() {
            return Err(VaultError::MalformedHeader(
                "erk_wrapped_pepper requires OS_TPM_DPAPI or EXT_TOTP_GATE policy flag",
            ));
        }

        let header_len = self.expected_len();
        let mut out = Vec::with_capacity(header_len);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.extend_from_slice(&(header_len as u32).to_le_bytes());
        out.extend_from_slice(&self.vault_id);
        out.push(self.kdf_alg);
        out.extend_from_slice(&self.kdf_params.memory_kib.to_le_bytes());
        out.extend_from_slice(&self.kdf_params.iterations.to_le_bytes());
        out.extend_from_slice(&self.kdf_params.parallelism.to_le_bytes());
        out.extend_from_slice(&self.kdf_salt);
        out.push(self.aead_alg);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.factor_policy_flags.bits().to_le_bytes());
        if let Some(hw_salt) = &self.hw_challenge_salt {
            out.extend_from_slice(hw_salt);
        }
        if self.format_version == FORMAT_VERSION_V2 {
            let v2_flags = if self.erk_wrapped_pepper.is_some() {
                HEADER_V2_FLAG_HAS_ERK_PEPPER
            } else {
                0u8
            };
            out.push(v2_flags);
            if let Some(wrapped) = &self.erk_wrapped_pepper {
                out.extend_from_slice(wrapped);
            }
        }
        debug_assert_eq!(out.len(), header_len);
        Ok(out)
    }

    /// Parses an `.aqp` file header (v1 or v2) and returns `(header, raw_header_bytes, ciphertext)`.
    pub fn decode(data: &[u8]) -> Result<(Self, &[u8], &[u8]), VaultError> {
        if data.len() < BASE_HEADER_LEN {
            return Err(VaultError::MalformedHeader("file shorter than base header"));
        }
        if &data[0..8] != MAGIC {
            return Err(VaultError::InvalidMagic);
        }

        let format_version = u16::from_le_bytes([data[8], data[9]]);
        if format_version != FORMAT_VERSION_V1 && format_version != FORMAT_VERSION_V2 {
            return Err(VaultError::UnsupportedFormatVersion(format_version));
        }

        let header_len = u32::from_le_bytes([data[10], data[11], data[12], data[13]]) as usize;
        if header_len < BASE_HEADER_LEN || header_len > data.len() {
            return Err(VaultError::MalformedHeader("invalid header_len field"));
        }

        let mut vault_id = [0u8; 16];
        vault_id.copy_from_slice(&data[14..30]);

        let kdf_alg = data[30];
        if kdf_alg != KDF_ALG_ARGON2ID {
            return Err(VaultError::UnsupportedKdfAlgorithm(kdf_alg));
        }

        let memory_kib = u32::from_le_bytes([data[31], data[32], data[33], data[34]]);
        let iterations = u32::from_le_bytes([data[35], data[36], data[37], data[38]]);
        let parallelism = u32::from_le_bytes([data[39], data[40], data[41], data[42]]);
        let kdf_params = KdfParams {
            memory_kib,
            iterations,
            parallelism,
        };
        kdf_params.validate_for_runtime()?;

        let mut kdf_salt = [0u8; 32];
        kdf_salt.copy_from_slice(&data[43..75]);

        let aead_alg = data[75];
        if aead_alg != AEAD_ALG_XCHACHA20_POLY1305 {
            return Err(VaultError::UnsupportedAeadAlgorithm(aead_alg));
        }

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&data[76..100]);

        let policy_bits = u32::from_le_bytes([data[100], data[101], data[102], data[103]]);
        let factor_policy_flags = FactorPolicyFlags::from_bits(policy_bits)?;

        let has_hw = factor_policy_flags.contains(FactorPolicyFlags::HW_FIDO2_HMAC);
        let mut cursor = BASE_HEADER_LEN;
        let hw_challenge_salt = if has_hw {
            if header_len < cursor + HW_CHALLENGE_SALT_LEN {
                return Err(VaultError::MalformedHeader(
                    "header_len too small for hw_challenge_salt",
                ));
            }
            let mut hw = [0u8; HW_CHALLENGE_SALT_LEN];
            hw.copy_from_slice(&data[cursor..cursor + HW_CHALLENGE_SALT_LEN]);
            cursor += HW_CHALLENGE_SALT_LEN;
            Some(hw)
        } else {
            None
        };

        let erk_wrapped_pepper = if format_version == FORMAT_VERSION_V2 {
            if header_len < cursor + HEADER_V2_FLAGS_LEN {
                return Err(VaultError::MalformedHeader(
                    "header_len too small for v2 extension flags",
                ));
            }
            let v2_flags = data[cursor];
            cursor += HEADER_V2_FLAGS_LEN;

            if (v2_flags & !HEADER_V2_FLAG_HAS_ERK_PEPPER) != 0 {
                return Err(VaultError::MalformedHeader(
                    "unknown v2 header extension flags",
                ));
            }
            if (v2_flags & HEADER_V2_FLAG_HAS_ERK_PEPPER) != 0 {
                if !factor_policy_flags.requires_os_pepper() {
                    return Err(VaultError::MalformedHeader(
                        "erk_wrapped_pepper present without OS_TPM_DPAPI or EXT_TOTP_GATE policy flag",
                    ));
                }
                if header_len < cursor + ERK_WRAPPED_PEPPER_LEN {
                    return Err(VaultError::MalformedHeader(
                        "header_len too small for erk_wrapped_pepper",
                    ));
                }
                let mut wrapped = [0u8; ERK_WRAPPED_PEPPER_LEN];
                wrapped.copy_from_slice(&data[cursor..cursor + ERK_WRAPPED_PEPPER_LEN]);
                cursor += ERK_WRAPPED_PEPPER_LEN;
                Some(wrapped)
            } else {
                None
            }
        } else {
            None
        };

        if header_len != cursor {
            return Err(VaultError::MalformedHeader(
                "header_len does not match declared header sections",
            ));
        }

        let header = Self {
            format_version,
            vault_id,
            kdf_alg,
            kdf_params,
            kdf_salt,
            aead_alg,
            nonce,
            factor_policy_flags,
            hw_challenge_salt,
            erk_wrapped_pepper,
        };

        let raw_header_bytes = &data[..header_len];
        let ciphertext = &data[header_len..];
        Ok((header, raw_header_bytes, ciphertext))
    }
}

/// Inspects an `.aqp` file header without decrypting the payload.
/// Useful for UI/MFA layers to learn `vault_id`, `factor_policy_flags`, and `hw_challenge_salt`.
pub fn inspect_header(data: &[u8]) -> Result<VaultHeader, VaultError> {
    let (header, _, _) = VaultHeader::decode(data)?;
    Ok(header)
}

struct CountingWriter {
    written: usize,
}

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written = self
            .written
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "serialized size overflow"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Formats a `serde_json::Error` without ever exposing payload content (ADR-002 BAS-02).
pub(crate) fn redact_json_error(e: &serde_json::Error) -> String {
    format!("{:?} at line {} col {}", e.classify(), e.line(), e.column())
}

fn compute_padded_len(json_len: usize) -> Result<(u32, usize), VaultError> {
    let len_u32 = u32::try_from(json_len)
        .map_err(|_| VaultError::InvalidPadding("payload exceeds u32::MAX bytes"))?;
    let raw_len = 4usize
        .checked_add(json_len)
        .ok_or(VaultError::InvalidPadding("payload length overflow"))?;
    let blocks = raw_len.div_ceil(PADDING_BLOCK_SIZE);
    let padded_len = blocks
        .checked_mul(PADDING_BLOCK_SIZE)
        .ok_or(VaultError::InvalidPadding("padded payload length overflow"))?;
    Ok((len_u32, padded_len))
}

/// Pads `json_bytes` to a multiple of `PADDING_BLOCK_SIZE` (4096 bytes):
/// `[plaintext_len: u32 LE][json_utf8_bytes][zero_padding...]`.
pub fn pad_payload(json_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (len_u32, padded_len) = compute_padded_len(json_bytes.len())?;

    let mut out = Zeroizing::new(vec![0u8; padded_len]);
    out[..4].copy_from_slice(&len_u32.to_le_bytes());
    out[4..4 + json_bytes.len()].copy_from_slice(json_bytes);
    Ok(out)
}

/// Removes 4 KiB block padding and validates length prefix and zero-filled trailing bytes.
pub fn unpad_payload(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if padded.len() < PADDING_BLOCK_SIZE || padded.len() % PADDING_BLOCK_SIZE != 0 {
        return Err(VaultError::InvalidPadding(
            "plaintext length is not a positive multiple of 4096 bytes",
        ));
    }
    let plaintext_len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = 4usize
        .checked_add(plaintext_len)
        .ok_or(VaultError::InvalidPadding("plaintext length overflow"))?;
    if end > padded.len() {
        return Err(VaultError::InvalidPadding(
            "declared plaintext_len exceeds padded buffer",
        ));
    }
    if padded[end..].iter().any(|&b| b != 0) {
        return Err(VaultError::InvalidPadding("non-zero padding byte detected"));
    }
    Ok(Zeroizing::new(padded[4..end].to_vec()))
}

/// Seals `payload` into the binary `AQVault` (`.aqp`) format (v1 or v2).
/// Always regenerates a fresh 24-byte CSPRNG `header.nonce` before encryption.
///
/// Memory hygiene (ADR-002 ALT-06): measures serialized JSON length with a zero-allocation
/// `CountingWriter`, allocates a single `Zeroizing<Vec<u8>>` of `padded_len` bytes, and
/// serializes in-place so no intermediate cleartext heap reallocations occur.
pub fn seal_vault(
    header: &mut VaultHeader,
    payload: &VaultPayload,
    keys: &DerivedKeys,
) -> Result<Vec<u8>, VaultError> {
    if payload.schema_version != SCHEMA_VERSION_V1 && payload.schema_version != SCHEMA_VERSION_V2 {
        return Err(VaultError::UnsupportedSchemaVersion(payload.schema_version));
    }
    if payload.vault_id.as_bytes() != &header.vault_id {
        return Err(VaultError::VaultIdMismatch);
    }

    // Mandatory fresh 192-bit CSPRNG nonce on every save
    header.nonce = generate_random_bytes::<NONCE_LEN>()?;

    let raw_header = header.encode()?;

    let mut counter = CountingWriter { written: 0 };
    serde_json::to_writer(&mut counter, payload)
        .map_err(|e| VaultError::Serialization(redact_json_error(&e)))?;
    let json_len = counter.written;
    let (len_u32, padded_len) = compute_padded_len(json_len)?;

    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    padded[..4].copy_from_slice(&len_u32.to_le_bytes());
    {
        let mut slice_writer: &mut [u8] = &mut padded[4..4 + json_len];
        serde_json::to_writer(&mut slice_writer, payload)
            .map_err(|e| VaultError::Serialization(redact_json_error(&e)))?;
        if !slice_writer.is_empty() {
            return Err(VaultError::Serialization(
                "in-place JSON serialization length mismatch".to_owned(),
            ));
        }
    }

    let ciphertext = encrypt_aead(&keys.vault_aead_key, &header.nonce, &raw_header, &padded)?;

    let mut out = Vec::with_capacity(raw_header.len() + ciphertext.len());
    out.extend_from_slice(&raw_header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens and authenticates an `.aqp` binary vault (v1 or v2) using `factors`.
pub fn open_vault(
    data: &[u8],
    factors: &UnlockFactors,
) -> Result<(VaultHeader, VaultPayload, DerivedKeys), VaultError> {
    let (header, raw_header, ciphertext) = VaultHeader::decode(data)?;

    // Anti-DoS guard (ADR-002 ALT-04): reject malformed ciphertext length BEFORE Argon2id!
    if ciphertext.len() < PADDING_BLOCK_SIZE + TAG_LEN
        || (ciphertext.len() - TAG_LEN) % PADDING_BLOCK_SIZE != 0
    {
        return Err(VaultError::InvalidPadding(
            "ciphertext length does not match 4096-byte padded block structure",
        ));
    }

    let keys = derive_vault_keys(
        &header.vault_id,
        header.factor_policy_flags,
        &header.kdf_params,
        &header.kdf_salt,
        factors,
    )?;

    let padded = decrypt_aead(&keys.vault_aead_key, &header.nonce, raw_header, ciphertext)?;
    let json_bytes = unpad_payload(&padded)?;
    let payload: VaultPayload = serde_json::from_slice(&json_bytes)
        .map_err(|e| VaultError::Deserialization(redact_json_error(&e)))?;

    if payload.schema_version != SCHEMA_VERSION_V1 && payload.schema_version != SCHEMA_VERSION_V2 {
        return Err(VaultError::UnsupportedSchemaVersion(payload.schema_version));
    }
    if payload.vault_id.as_bytes() != &header.vault_id {
        return Err(VaultError::VaultIdMismatch);
    }

    Ok((header, payload, keys))
}
