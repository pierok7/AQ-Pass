use argon2::{Algorithm, Argon2, Block, Params, Version};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

#[cfg(all(feature = "test-utils", not(any(test, debug_assertions))))]
compile_error!("feature `test-utils` cannot be enabled in release builds");

use crate::error::CryptoError;
use crate::policy::FactorPolicyFlags;
use crate::types::{DerivedKeys, Key32, UnlockFactors};

/// Domain separation labels for BLAKE3 pre-hashing (ADR-001 §4.3.C).
pub const DOMAIN_FACTOR_PASSWORD: &str = "AQPASS-V1-FACTOR-PASSWORD";
pub const DOMAIN_FACTOR_KEYFILE: &str = "AQPASS-V1-FACTOR-KEYFILE";
pub const DOMAIN_FACTOR_FIDO2_HMAC: &str = "AQPASS-V1-FACTOR-FIDO2-HMAC";
pub const DOMAIN_FACTOR_OS_TPM_PEPPER: &str = "AQPASS-V1-FACTOR-OS-TPM-PEPPER";

/// Domain separation info prefixes for HKDF-SHA256-Expand (ADR-001 §4.3.C).
pub const INFO_AEAD_VAULT_KEY: &[u8] = b"AQPASS-V1-AEAD-VAULT-KEY";
pub const INFO_BACKUP_VERIFY: &[u8] = b"AQPASS-V1-BACKUP-VERIFY";

/// Canonical factor tags in composite IKM encoding: `[tag: u8][32u8][32B digest]`.
pub const TAG_PASSWORD: u8 = 0x01;
pub const TAG_KEYFILE: u8 = 0x02;
pub const TAG_FIDO2_HMAC: u8 = 0x03;
pub const TAG_OS_TPM_PEPPER: u8 = 0x04;
const FACTOR_DIGEST_LEN: u8 = 32;

/// Argon2id parameters (RFC 9106).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub const DEFAULT_MEMORY_KIB: u32 = 65_536; // 64 MiB
    pub const DEFAULT_ITERATIONS: u32 = 3;
    pub const DEFAULT_PARALLELISM: u32 = 4;

    pub const MIN_MEMORY_KIB: u32 = 19_456; // 19 MiB (OWASP minimum)
    pub const MAX_MEMORY_KIB: u32 = 524_288; // 512 MiB Anti-DoS/OOM guard
    pub const MIN_ITERATIONS: u32 = 2;
    pub const MAX_ITERATIONS: u32 = 20;
    pub const MIN_PARALLELISM: u32 = 1;
    pub const MAX_PARALLELISM: u32 = 16;
    pub const MAX_COST_PRODUCT: u64 = 2_097_152; // memory_kib * iterations <= 2 GiB-iter

    /// Constructs and validates production-grade Argon2id parameters.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, CryptoError> {
        let params = Self {
            memory_kib,
            iterations,
            parallelism,
        };
        params.validate()?;
        Ok(params)
    }

    /// Low-cost parameters strictly for unit/integration tests.
    #[cfg(any(test, feature = "test-utils"))]
    pub const fn for_testing() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    /// Validates that parameters meet AQ-Pass minimum security thresholds,
    /// anti-DoS/OOM caps (ADR-002 ALT-04), and RFC 9106 structural constraints.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.memory_kib < Self::MIN_MEMORY_KIB {
            return Err(CryptoError::InvalidKdfParams(
                "memory_kib below minimum security threshold (19456 KiB)",
            ));
        }
        if self.memory_kib > Self::MAX_MEMORY_KIB {
            return Err(CryptoError::InvalidKdfParams(
                "memory_kib exceeds maximum allowed bound (524288 KiB)",
            ));
        }
        if self.iterations < Self::MIN_ITERATIONS {
            return Err(CryptoError::InvalidKdfParams(
                "iterations below minimum security threshold (2)",
            ));
        }
        if self.iterations > Self::MAX_ITERATIONS {
            return Err(CryptoError::InvalidKdfParams(
                "iterations exceeds maximum allowed bound (20)",
            ));
        }
        if self.parallelism < Self::MIN_PARALLELISM {
            return Err(CryptoError::InvalidKdfParams(
                "parallelism must be at least 1",
            ));
        }
        if self.parallelism > Self::MAX_PARALLELISM {
            return Err(CryptoError::InvalidKdfParams(
                "parallelism exceeds maximum allowed bound (16)",
            ));
        }
        if self.memory_kib < self.parallelism.saturating_mul(8) {
            return Err(CryptoError::InvalidKdfParams(
                "memory_kib must be at least 8 * parallelism (RFC 9106)",
            ));
        }
        let cost_product = (self.memory_kib as u64).saturating_mul(self.iterations as u64);
        if cost_product > Self::MAX_COST_PRODUCT {
            return Err(CryptoError::InvalidKdfParams(
                "memory_kib * iterations exceeds maximum cost product (2097152)",
            ));
        }
        Ok(())
    }

    /// Validates parameters for runtime KDF execution and vault header decode/encode.
    /// In production builds this is identical to `validate()`. Under `test`/`test-utils`
    /// it permits `KdfParams::for_testing()` while still enforcing all bounds on other values.
    pub fn validate_for_runtime(&self) -> Result<(), CryptoError> {
        #[cfg(any(test, feature = "test-utils"))]
        if *self == Self::for_testing() {
            return Ok(());
        }
        self.validate()
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: Self::DEFAULT_MEMORY_KIB,
            iterations: Self::DEFAULT_ITERATIONS,
            parallelism: Self::DEFAULT_PARALLELISM,
        }
    }
}

/// Stage 1 helpers: BLAKE3 `derive_key` with fixed domain-separation context strings.
pub fn derive_factor_password(master_password: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(DOMAIN_FACTOR_PASSWORD, master_password))
}

pub fn derive_factor_keyfile(keyfile_bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(DOMAIN_FACTOR_KEYFILE, keyfile_bytes))
}

pub fn derive_factor_fido2(fido2_hmac_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        DOMAIN_FACTOR_FIDO2_HMAC,
        fido2_hmac_secret,
    ))
}

pub fn derive_factor_os_pepper(os_mfa_pepper: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        DOMAIN_FACTOR_OS_TPM_PEPPER,
        os_mfa_pepper,
    ))
}

/// RFC 2104 HMAC-SHA256 with explicit zeroization of key block, `ipad`, `opad`,
/// intermediate digest, and SHA-256 internal buffer/state (`CERT-MED-08`).
fn hmac_sha256_zeroizing(key: &[u8], chunks: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let mut kh = Sha256::new();
        kh.update(key);
        let mut hashed = kh.finalize_reset();
        key_block[..32].copy_from_slice(hashed.as_slice());
        hashed.as_mut_slice().zeroize();
        // Overwrite internal SHA-256 block buffer and chaining state with non-secret data.
        kh.update([0u8; BLOCK_SIZE * 2]);
        let _ = kh.finalize();
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    for chunk in chunks {
        inner.update(chunk);
    }
    let mut inner_raw = inner.finalize_reset();
    let mut inner_digest = Zeroizing::new([0u8; 32]);
    inner_digest.copy_from_slice(inner_raw.as_slice());
    inner_raw.as_mut_slice().zeroize();
    inner.update([0u8; BLOCK_SIZE * 2]);
    let _ = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_digest.as_slice());
    let mut outer_raw = outer.finalize_reset();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(outer_raw.as_slice());
    outer_raw.as_mut_slice().zeroize();
    outer.update([0u8; BLOCK_SIZE * 2]);
    let _ = outer.finalize();

    out
}

/// RFC 5869 `HKDF-SHA256-Extract(salt, ikm) = HMAC-SHA256(salt, ikm)` with full zeroization.
fn hkdf_sha256_extract_zeroizing(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256_zeroizing(salt, &[ikm])
}

/// RFC 5869 `HKDF-SHA256-Expand(prk, info, L=32) = HMAC-SHA256(prk, info || 0x01)` with full zeroization.
fn hkdf_sha256_expand_32_zeroizing(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256_zeroizing(prk, &[info, &[0x01u8]])
}

fn append_tagged_factor(buf: &mut Vec<u8>, tag: u8, digest: &[u8; 32]) {
    buf.push(tag);
    buf.push(FACTOR_DIGEST_LEN);
    buf.extend_from_slice(digest);
}

/// Stages 1 + 2: validates unlock factors against `policy`, hashes each active factor
/// with BLAKE3 domain separation, encodes them in canonical tagged order, and runs
/// `HKDF-SHA256-Extract(salt = vault_id || factor_policy_flags_le, ikm = ...)`.
pub fn compute_composite_ikm(
    vault_id: &[u8; 16],
    policy: FactorPolicyFlags,
    factors: &UnlockFactors,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    policy.validate()?;

    if factors.master_password.is_empty() {
        return Err(CryptoError::InvalidInput(
            "master password cannot be empty",
        ));
    }

    let mut ikm = Zeroizing::new(Vec::with_capacity(4 * 34));

    // 1. PASSWORD (mandatory)
    let f_pw = derive_factor_password(factors.master_password.as_bytes());
    append_tagged_factor(&mut ikm, TAG_PASSWORD, &f_pw);

    // 2. KEYFILE (optional, strict policy match)
    match (policy.contains(FactorPolicyFlags::KEYFILE), &factors.keyfile_bytes) {
        (true, Some(bytes)) => {
            if bytes.is_empty() {
                return Err(CryptoError::EmptyKeyfile);
            }
            let f_kf = derive_factor_keyfile(bytes.as_slice());
            append_tagged_factor(&mut ikm, TAG_KEYFILE, &f_kf);
        }
        (true, None) => return Err(CryptoError::MissingFactor("KEYFILE")),
        (false, Some(_)) => return Err(CryptoError::UnexpectedFactor("KEYFILE")),
        (false, None) => {}
    }

    // 3. HW_FIDO2_HMAC (optional, strict policy match)
    match (
        policy.contains(FactorPolicyFlags::HW_FIDO2_HMAC),
        &factors.fido2_hmac_secret,
    ) {
        (true, Some(secret)) => {
            let f_hw = derive_factor_fido2(secret);
            append_tagged_factor(&mut ikm, TAG_FIDO2_HMAC, &f_hw);
        }
        (true, None) => return Err(CryptoError::MissingFactor("HW_FIDO2_HMAC")),
        (false, Some(_)) => return Err(CryptoError::UnexpectedFactor("HW_FIDO2_HMAC")),
        (false, None) => {}
    }

    // 4. OS_TPM_DPAPI / EXT_TOTP_GATE (optional, strict policy match)
    match (policy.requires_os_pepper(), &factors.os_mfa_pepper) {
        (true, Some(pepper)) => {
            let f_os = derive_factor_os_pepper(pepper);
            append_tagged_factor(&mut ikm, TAG_OS_TPM_PEPPER, &f_os);
        }
        (true, None) => return Err(CryptoError::MissingFactor("OS_TPM_DPAPI/EXT_TOTP_GATE")),
        (false, Some(_)) => {
            return Err(CryptoError::UnexpectedFactor("OS_TPM_DPAPI/EXT_TOTP_GATE"))
        }
        (false, None) => {}
    }

    let mut salt = [0u8; 20];
    salt[..16].copy_from_slice(vault_id);
    salt[16..20].copy_from_slice(&policy.bits().to_le_bytes());

    let composite_ikm = hkdf_sha256_extract_zeroizing(&salt, ikm.as_slice());
    Ok(composite_ikm)
}

/// Stage 3: Argon2id key stretching (RFC 9106) -> 32-byte stretched key.
///
/// Uses `hash_password_into_with_memory` backed by `Zeroizing<Vec<argon2::Block>>`
/// so the entire Argon2id working memory matrix is zeroized before deallocation (`CERT-ALT-05`).
pub fn stretch_key_argon2id(
    composite_ikm: &[u8; 32],
    kdf_salt: &[u8; 32],
    kdf_params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    kdf_params.validate_for_runtime()?;

    let params = Params::new(
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(32),
    )
    .map_err(|_| CryptoError::InvalidKdfParams("argon2 parameter construction failed"))?;

    let block_count = params.block_count();
    let mut memory = Zeroizing::new(vec![Block::new(); block_count]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into_with_memory(composite_ikm, kdf_salt, &mut *stretched, &mut memory)
        .map_err(|_| CryptoError::Argon2Failure)?;

    Ok(stretched)
}

/// Stage 4: HKDF-SHA256-Expand to produce domain-separated `vault_aead_key` and `backup_mac_key`.
pub fn expand_subkeys(
    stretched_key: &[u8; 32],
    vault_id: &[u8; 16],
) -> Result<DerivedKeys, CryptoError> {
    let mut info_aead = Vec::with_capacity(INFO_AEAD_VAULT_KEY.len() + 16);
    info_aead.extend_from_slice(INFO_AEAD_VAULT_KEY);
    info_aead.extend_from_slice(vault_id);

    let vault_aead_raw = hkdf_sha256_expand_32_zeroizing(stretched_key, &info_aead);

    let mut info_backup = Vec::with_capacity(INFO_BACKUP_VERIFY.len() + 16);
    info_backup.extend_from_slice(INFO_BACKUP_VERIFY);
    info_backup.extend_from_slice(vault_id);

    let backup_mac_raw = hkdf_sha256_expand_32_zeroizing(stretched_key, &info_backup);

    Ok(DerivedKeys {
        vault_aead_key: Key32::from_slice(&vault_aead_raw),
        backup_mac_key: Key32::from_slice(&backup_mac_raw),
    })
}

/// Full 4-stage ADR-001 key derivation pipeline:
/// BLAKE3 domain separation -> HKDF-SHA256-Extract -> Argon2id -> HKDF-SHA256-Expand.
pub fn derive_vault_keys(
    vault_id: &[u8; 16],
    policy: FactorPolicyFlags,
    kdf_params: &KdfParams,
    kdf_salt: &[u8; 32],
    factors: &UnlockFactors,
) -> Result<DerivedKeys, CryptoError> {
    let composite_ikm = compute_composite_ikm(vault_id, policy, factors)?;
    let stretched = stretch_key_argon2id(&composite_ikm, kdf_salt, kdf_params)?;
    expand_subkeys(&stretched, vault_id)
}
