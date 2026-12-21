#[cfg(any(test, feature = "test-utils"))]
use std::collections::HashMap;
use std::fmt;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Mutex;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::MfaError;
use crate::otp::TotpConfig;
use crate::recovery::{generate_recovery_codes, RecoveryCode};

const REDACTED: &str = "[REDACTED]";
const CRED_TARGET_PREFIX: &str = "AQPass:MFA:";
const DPAPI_ENTROPY_DOMAIN: &[u8] = b"AQPASS-V1-DPAPI-MFA:";
const KEYFILE_CRED_TARGET_PREFIX: &str = "AQPass:KeyfilePath:";
#[cfg(any(windows, test))]
const KEYFILE_DPAPI_ENTROPY_DOMAIN: &[u8] = b"AQPASS-V1-KEYFILE-PATH-DPAPI:";

/// Effective OS-level cryptographic protection backing an `MfaEnrollmentRecord` (ADR-002 `ALT-08`).
///
/// Security invariant: implementations MUST report the actual protection mechanism in use
/// and MUST NEVER claim `TpmCng` when operating via the `DpapiUser` fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaProtectionLevel {
    TpmCng,
    #[default]
    DpapiUser,
}

/// Enrollment record stored exclusively in the OS/TPM DPAPI Credential Store (never on disk as a file).
///
/// Contains:
/// - `os_mfa_pepper`: 256-bit random pepper required by `aq-crypto` KDF when `OS_TPM_DPAPI` or `EXT_TOTP_GATE` is set
/// - `totp_config`: TOTP seed + algorithm + digits + period
/// - `recovery_code_salt`: 256-bit per-vault salt for recovery code hashing
/// - `recovery_code_hashes`: remaining single-use salted BLAKE3 recovery code hashes
/// - `failed_attempts`: persisted consecutive failed unlock attempts (ADR-002 `ALT-01`)
/// - `locked_until_unix`: persisted Unix timestamp until which MFA verification is locked out
/// - `last_totp_step`: persisted highest accepted TOTP time step for cross-restart anti-replay (`MED-01`)
/// - `protection_level`: actual OS protection level backing this record (`ALT-08`)
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MfaEnrollmentRecord {
    #[serde(with = "serde_zeroizing_key32")]
    pub os_mfa_pepper: Zeroizing<[u8; 32]>,
    pub totp_config: TotpConfig,
    #[serde(with = "serde_hex_32")]
    pub recovery_code_salt: [u8; 32],
    #[serde(with = "serde_hex_vec_32")]
    pub recovery_code_hashes: Vec<[u8; 32]>,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub locked_until_unix: Option<i64>,
    #[serde(default)]
    pub last_totp_step: Option<u64>,
    #[serde(default)]
    #[zeroize(skip)]
    pub protection_level: MfaProtectionLevel,
}

impl MfaEnrollmentRecord {
    /// Creates a new MFA enrollment record with fresh CSPRNG `os_mfa_pepper`,
    /// `recovery_code_salt`, and 8 single-use offline recovery codes.
    pub fn new_enrollment(
        totp_config: TotpConfig,
    ) -> Result<(Self, Vec<RecoveryCode>), MfaError> {
        totp_config.validate()?;

        let mut pepper = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(pepper.as_mut()).map_err(|e| MfaError::RngFailure(e.to_string()))?;

        let mut recovery_code_salt = [0u8; 32];
        getrandom::getrandom(&mut recovery_code_salt)
            .map_err(|e| MfaError::RngFailure(e.to_string()))?;

        let (recovery_codes, recovery_code_hashes) = generate_recovery_codes(&recovery_code_salt)?;

        let record = Self {
            os_mfa_pepper: pepper,
            totp_config,
            recovery_code_salt,
            recovery_code_hashes,
            failed_attempts: 0,
            locked_until_unix: None,
            last_totp_step: None,
            protection_level: MfaProtectionLevel::default(),
        };
        Ok((record, recovery_codes))
    }

    pub fn remaining_recovery_codes(&self) -> usize {
        self.recovery_code_hashes.len()
    }
}

impl fmt::Debug for MfaEnrollmentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollmentRecord")
            .field("os_mfa_pepper", &REDACTED)
            .field("totp_config", &self.totp_config)
            .field("recovery_code_salt", &REDACTED)
            .field(
                "recovery_code_hashes_remaining",
                &self.recovery_code_hashes.len(),
            )
            .field("failed_attempts", &self.failed_attempts)
            .field("locked_until_unix", &self.locked_until_unix)
            .field("last_totp_step", &self.last_totp_step)
            .field("protection_level", &self.protection_level)
            .finish()
    }
}

impl fmt::Display for MfaEnrollmentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Abstract OS/TPM MFA secret store.
///
/// Security invariant (ADR-001): implementations MUST NOT create any MFA files or folders on disk.
pub trait MfaSecretStore {
    fn store_enrollment(
        &self,
        vault_id: &[u8; 16],
        record: &MfaEnrollmentRecord,
    ) -> Result<(), MfaError>;

    fn load_enrollment(&self, vault_id: &[u8; 16]) -> Result<MfaEnrollmentRecord, MfaError>;

    fn delete_enrollment(&self, vault_id: &[u8; 16]) -> Result<(), MfaError>;
}

/// Abstract OS DPAPI store for optional remembered local keyfile paths (ADR-004).
///
/// Security invariants:
/// - Implementations MUST NOT create any files or folders on disk.
/// - Target namespace `AQPass:KeyfilePath:<vault_id_hex>` and DPAPI entropy
///   `AQPASS-V1-KEYFILE-PATH-DPAPI: || vault_id` are strictly isolated from MFA records.
/// - `Debug`/`Display` MUST NEVER log remembered keyfile paths.
pub trait KeyfilePathStore {
    fn store_keyfile_path(&self, vault_id: &[u8; 16], path: &str) -> Result<(), MfaError>;

    fn load_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<Zeroizing<String>, MfaError>;

    fn has_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<bool, MfaError>;

    fn delete_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<(), MfaError>;
}

/// Deterministic in-memory `MfaSecretStore` + `KeyfilePathStore` for isolated unit and integration tests.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Default)]
pub struct InMemoryMfaStore {
    records: Mutex<HashMap<[u8; 16], MfaEnrollmentRecord>>,
    keyfile_paths: Mutex<HashMap<[u8; 16], Zeroizing<String>>>,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemoryMfaStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl fmt::Debug for InMemoryMfaStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.records.lock().map(|m| m.len()).unwrap_or(0);
        let kf_count = self.keyfile_paths.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("InMemoryMfaStore")
            .field("enrolled_vaults", &count)
            .field("remembered_keyfile_vaults", &kf_count)
            .finish()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl fmt::Display for InMemoryMfaStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl MfaSecretStore for InMemoryMfaStore {
    fn store_enrollment(
        &self,
        vault_id: &[u8; 16],
        record: &MfaEnrollmentRecord,
    ) -> Result<(), MfaError> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| MfaError::StoreError("store lock poisoned".to_owned()))?;
        guard.insert(*vault_id, record.clone());
        Ok(())
    }

    fn load_enrollment(&self, vault_id: &[u8; 16]) -> Result<MfaEnrollmentRecord, MfaError> {
        let guard = self
            .records
            .lock()
            .map_err(|_| MfaError::StoreError("store lock poisoned".to_owned()))?;
        guard
            .get(vault_id)
            .cloned()
            .ok_or(MfaError::EnrollmentNotFound)
    }

    fn delete_enrollment(&self, vault_id: &[u8; 16]) -> Result<(), MfaError> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| MfaError::StoreError("store lock poisoned".to_owned()))?;
        guard
            .remove(vault_id)
            .map(|_| ())
            .ok_or(MfaError::EnrollmentNotFound)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl KeyfilePathStore for InMemoryMfaStore {
    fn store_keyfile_path(&self, vault_id: &[u8; 16], path: &str) -> Result<(), MfaError> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(MfaError::InvalidConfig("keyfile path cannot be empty"));
        }
        let mut guard = self
            .keyfile_paths
            .lock()
            .map_err(|_| MfaError::StoreError("store lock poisoned".to_owned()))?;
        guard.insert(*vault_id, Zeroizing::new(trimmed.to_owned()));
        Ok(())
    }

    fn load_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<Zeroizing<String>, MfaError> {
        let guard = self
            .keyfile_paths
            .lock()
            .map_err(|_| MfaError::StoreError("store lock poisoned".to_owned()))?;
        guard
            .get(vault_id)
            .cloned()
            .ok_or(MfaError::KeyfilePathNotFound)
    }

    fn has_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<bool, MfaError> {
        let guard = self
            .keyfile_paths
            .lock()
            .map_err(|_| MfaError::StoreError("store lock poisoned".to_owned()))?;
        Ok(guard.contains_key(vault_id))
    }

    fn delete_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<(), MfaError> {
        let mut guard = self
            .keyfile_paths
            .lock()
            .map_err(|_| MfaError::StoreError("store lock poisoned".to_owned()))?;
        guard.remove(vault_id);
        Ok(())
    }
}

/// Formats the Windows Credential Manager target name: `AQPass:MFA:<vault_id_hex>`.
pub fn credential_target_name(vault_id: &[u8; 16]) -> String {
    format!("{CRED_TARGET_PREFIX}{}", hex::encode(vault_id))
}

/// Formats the Windows Credential Manager target name for remembered keyfile paths:
/// `AQPass:KeyfilePath:<vault_id_hex>` (strictly isolated from `AQPass:MFA:<vault_id_hex>`).
pub fn keyfile_credential_target_name(vault_id: &[u8; 16]) -> String {
    format!("{KEYFILE_CRED_TARGET_PREFIX}{}", hex::encode(vault_id))
}

fn dpapi_entropy_for_vault(vault_id: &[u8; 16]) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(DPAPI_ENTROPY_DOMAIN.len() + vault_id.len());
    entropy.extend_from_slice(DPAPI_ENTROPY_DOMAIN);
    entropy.extend_from_slice(vault_id);
    entropy
}

#[cfg(any(windows, test))]
pub(crate) fn keyfile_dpapi_entropy_for_vault(vault_id: &[u8; 16]) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(KEYFILE_DPAPI_ENTROPY_DOMAIN.len() + vault_id.len());
    entropy.extend_from_slice(KEYFILE_DPAPI_ENTROPY_DOMAIN);
    entropy.extend_from_slice(vault_id);
    entropy
}

#[cfg(windows)]
pub mod windows_dpapi {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, NCryptFreeObject, NCryptOpenStorageProvider,
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB, MS_PLATFORM_CRYPTO_PROVIDER,
        NCRYPT_PROV_HANDLE,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{
        credential_target_name, dpapi_entropy_for_vault, keyfile_credential_target_name,
        keyfile_dpapi_entropy_for_vault, KeyfilePathStore, MfaEnrollmentRecord, MfaProtectionLevel,
        MfaSecretStore,
    };
    use crate::error::MfaError;

    /// Probes whether the Windows CNG Platform Crypto Provider (`MS_PLATFORM_CRYPTO_PROVIDER`,
    /// backed by TPM 2.0) can be opened in the current user context.
    ///
    /// This probe is strictly read-only and never creates persistent keys in the TPM.
    pub fn probe_windows_tpm_cng_available() -> bool {
        let mut h_provider: NCRYPT_PROV_HANDLE = 0;
        let status = unsafe {
            NCryptOpenStorageProvider(&mut h_provider, MS_PLATFORM_CRYPTO_PROVIDER, 0)
        };
        if status == 0 && h_provider != 0 {
            unsafe {
                let _ = NCryptFreeObject(h_provider);
            }
            true
        } else {
            false
        }
    }

    /// User-scope DPAPI flags: `CRYPTPROTECT_LOCAL_MACHINE` is NOT set (0), so protection is bound
    /// to the current Windows user profile; `CRYPTPROTECT_UI_FORBIDDEN` prevents interactive prompts.
    const DPAPI_USER_SCOPE_FLAGS: u32 = CRYPTPROTECT_UI_FORBIDDEN;

    /// Encrypts `plaintext` with Windows DPAPI (`CryptProtectData`, user scope) and optional domain entropy.
    pub fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, MfaError> {
        let mut in_buf = Zeroizing::new(plaintext.to_vec());
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(in_buf.len())
                .map_err(|_| MfaError::StoreError("plaintext exceeds u32::MAX".to_owned()))?,
            pbData: in_buf.as_mut_ptr(),
        };

        let mut entropy_buf = entropy.to_vec();
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy_buf.len())
                .map_err(|_| MfaError::StoreError("entropy exceeds u32::MAX".to_owned()))?,
            pbData: entropy_buf.as_mut_ptr(),
        };
        let entropy_ptr = if entropy_buf.is_empty() {
            ptr::null()
        } else {
            &entropy_blob as *const CRYPT_INTEGER_BLOB
        };

        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                entropy_ptr,
                ptr::null(),
                ptr::null(),
                DPAPI_USER_SCOPE_FLAGS,
                &mut out_blob,
            )
        };

        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(MfaError::DpapiError(code));
        }

        let protected = if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            Vec::new()
        } else {
            let slice =
                unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
            let vec = slice.to_vec();
            unsafe {
                LocalFree(out_blob.pbData as *mut c_void);
            }
            vec
        };

        Ok(protected)
    }

    /// Decrypts a DPAPI blob (`CryptUnprotectData`, user scope) into a `Zeroizing<Vec<u8>>`
    /// and zeroizes the temporary Windows heap buffer before freeing it.
    pub fn dpapi_unprotect(
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, MfaError> {
        let mut in_buf = ciphertext.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(in_buf.len())
                .map_err(|_| MfaError::StoreError("ciphertext exceeds u32::MAX".to_owned()))?,
            pbData: in_buf.as_mut_ptr(),
        };

        let mut entropy_buf = entropy.to_vec();
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy_buf.len())
                .map_err(|_| MfaError::StoreError("entropy exceeds u32::MAX".to_owned()))?,
            pbData: entropy_buf.as_mut_ptr(),
        };
        let entropy_ptr = if entropy_buf.is_empty() {
            ptr::null()
        } else {
            &entropy_blob as *const CRYPT_INTEGER_BLOB
        };

        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                entropy_ptr,
                ptr::null(),
                ptr::null(),
                DPAPI_USER_SCOPE_FLAGS,
                &mut out_blob,
            )
        };

        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(MfaError::DpapiError(code));
        }

        let result = if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            Zeroizing::new(Vec::new())
        } else {
            let slice = unsafe {
                std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize)
            };
            let plain = Zeroizing::new(slice.to_vec());
            slice.zeroize();
            unsafe {
                LocalFree(out_blob.pbData as *mut c_void);
            }
            plain
        };

        Ok(result)
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Real Windows DPAPI + Windows Credential Manager store.
    ///
    /// - Target: `AQPass:MFA:<vault_id_hex>`
    /// - Blob: `CryptProtectData` (user scope, domain-separated entropy) over serialized `MfaEnrollmentRecord`
    /// - TPM 2.0 CNG availability can be probed via [`probe_windows_tpm_cng_available`]. Because
    ///   this store transparently uses Windows DPAPI User-Scope as its wrapping backend (avoiding
    ///   elevated/persistent TPM KSP key creation), it always stamps and reports
    ///   [`MfaProtectionLevel::DpapiUser`] — never falsely claiming `TpmCng`.
    /// - Zero files or folders created on disk.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WindowsDpapiCredentialStore;

    impl WindowsDpapiCredentialStore {
        pub const fn new() -> Self {
            Self
        }

        /// Returns `true` if the Windows CNG TPM 2.0 Platform Crypto Provider is available on this host.
        pub fn is_tpm_cng_provider_available() -> bool {
            probe_windows_tpm_cng_available()
        }

        /// Returns the actual cryptographic protection level actively used by this store.
        ///
        /// Always returns [`MfaProtectionLevel::DpapiUser`] because `WindowsDpapiCredentialStore`
        /// wraps blobs with Windows DPAPI User-Scope (`CryptProtectData`).
        pub const fn active_protection_level(&self) -> MfaProtectionLevel {
            MfaProtectionLevel::DpapiUser
        }
    }

    impl MfaSecretStore for WindowsDpapiCredentialStore {
        fn store_enrollment(
            &self,
            vault_id: &[u8; 16],
            record: &MfaEnrollmentRecord,
        ) -> Result<(), MfaError> {
            let mut record_to_store = record.clone();
            record_to_store.protection_level = self.active_protection_level();

            let json_bytes = Zeroizing::new(
                serde_json::to_vec(&record_to_store)
                    .map_err(|e| MfaError::SerializationError(e.to_string()))?,
            );
            let entropy = dpapi_entropy_for_vault(vault_id);
            let mut protected = dpapi_protect(&json_bytes, &entropy)?;

            let target = credential_target_name(vault_id);
            let mut target_w = to_wide_null(&target);
            let mut user_w = to_wide_null("AQPass");

            let blob_len = u32::try_from(protected.len())
                .map_err(|_| MfaError::StoreError("credential blob too large".to_owned()))?;

            let cred = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: target_w.as_mut_ptr(),
                Comment: ptr::null_mut(),
                LastWritten: unsafe { std::mem::zeroed() },
                CredentialBlobSize: blob_len,
                CredentialBlob: protected.as_mut_ptr(),
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount: 0,
                Attributes: ptr::null_mut(),
                TargetAlias: ptr::null_mut(),
                UserName: user_w.as_mut_ptr(),
            };

            let ok = unsafe { CredWriteW(&cred, 0) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                return Err(MfaError::CredentialManagerError(code));
            }
            Ok(())
        }

        fn load_enrollment(&self, vault_id: &[u8; 16]) -> Result<MfaEnrollmentRecord, MfaError> {
            let target = credential_target_name(vault_id);
            let target_w = to_wide_null(&target);
            let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

            let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NOT_FOUND {
                    return Err(MfaError::EnrollmentNotFound);
                }
                return Err(MfaError::CredentialManagerError(code));
            }

            let protected_blob = unsafe {
                let cred = &*cred_ptr;
                let blob = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(
                        cred.CredentialBlob,
                        cred.CredentialBlobSize as usize,
                    )
                    .to_vec()
                };
                CredFree(cred_ptr as *const c_void);
                blob
            };

            let entropy = dpapi_entropy_for_vault(vault_id);
            let plaintext = dpapi_unprotect(&protected_blob, &entropy)?;

            serde_json::from_slice(&plaintext)
                .map_err(|e| MfaError::SerializationError(e.to_string()))
        }

        fn delete_enrollment(&self, vault_id: &[u8; 16]) -> Result<(), MfaError> {
            let target = credential_target_name(vault_id);
            let target_w = to_wide_null(&target);

            let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NOT_FOUND {
                    return Err(MfaError::EnrollmentNotFound);
                }
                return Err(MfaError::CredentialManagerError(code));
            }
            Ok(())
        }
    }

    impl KeyfilePathStore for WindowsDpapiCredentialStore {
        fn store_keyfile_path(&self, vault_id: &[u8; 16], path: &str) -> Result<(), MfaError> {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                return Err(MfaError::InvalidConfig("keyfile path cannot be empty"));
            }

            let entropy = keyfile_dpapi_entropy_for_vault(vault_id);
            let mut protected = dpapi_protect(trimmed.as_bytes(), &entropy)?;

            let target = keyfile_credential_target_name(vault_id);
            let mut target_w = to_wide_null(&target);
            let mut user_w = to_wide_null("AQPass");

            let blob_len = u32::try_from(protected.len())
                .map_err(|_| MfaError::StoreError("credential blob too large".to_owned()))?;

            let cred = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: target_w.as_mut_ptr(),
                Comment: ptr::null_mut(),
                LastWritten: unsafe { std::mem::zeroed() },
                CredentialBlobSize: blob_len,
                CredentialBlob: protected.as_mut_ptr(),
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount: 0,
                Attributes: ptr::null_mut(),
                TargetAlias: ptr::null_mut(),
                UserName: user_w.as_mut_ptr(),
            };

            let ok = unsafe { CredWriteW(&cred, 0) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                return Err(MfaError::CredentialManagerError(code));
            }
            Ok(())
        }

        fn load_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<Zeroizing<String>, MfaError> {
            let target = keyfile_credential_target_name(vault_id);
            let target_w = to_wide_null(&target);
            let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

            let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NOT_FOUND {
                    return Err(MfaError::KeyfilePathNotFound);
                }
                return Err(MfaError::CredentialManagerError(code));
            }

            let protected_blob = unsafe {
                let cred = &*cred_ptr;
                let blob = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(
                        cred.CredentialBlob,
                        cred.CredentialBlobSize as usize,
                    )
                    .to_vec()
                };
                CredFree(cred_ptr as *const c_void);
                blob
            };

            let entropy = keyfile_dpapi_entropy_for_vault(vault_id);
            let plaintext = dpapi_unprotect(&protected_blob, &entropy)?;
            let path_str = String::from_utf8(plaintext.to_vec()).map_err(|e| {
                let mut bytes = e.into_bytes();
                bytes.zeroize();
                MfaError::SerializationError("invalid UTF-8 keyfile path".to_owned())
            })?;
            Ok(Zeroizing::new(path_str))
        }

        fn has_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<bool, MfaError> {
            let target = keyfile_credential_target_name(vault_id);
            let target_w = to_wide_null(&target);
            let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

            let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NOT_FOUND {
                    return Ok(false);
                }
                return Err(MfaError::CredentialManagerError(code));
            }

            unsafe {
                CredFree(cred_ptr as *const c_void);
            }
            Ok(true)
        }

        fn delete_keyfile_path(&self, vault_id: &[u8; 16]) -> Result<(), MfaError> {
            let target = keyfile_credential_target_name(vault_id);
            let target_w = to_wide_null(&target);

            let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NOT_FOUND {
                    return Ok(());
                }
                return Err(MfaError::CredentialManagerError(code));
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use windows_dpapi::{
    dpapi_protect, dpapi_unprotect, probe_windows_tpm_cng_available, WindowsDpapiCredentialStore,
};

#[cfg(not(windows))]
pub fn probe_windows_tpm_cng_available() -> bool {
    false
}

mod serde_zeroizing_key32 {
    use super::*;

    pub fn serialize<S>(val: &Zeroizing<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = Zeroizing::new(hex::encode(val.as_ref()));
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Zeroizing::new(String::deserialize(deserializer)?);
        let bytes = Zeroizing::new(hex::decode(raw.as_str()).map_err(serde::de::Error::custom)?);
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))?;
        Ok(Zeroizing::new(arr))
    }
}

mod serde_hex_32 {
    use super::*;

    pub fn serialize<S>(val: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(val))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let bytes = hex::decode(&raw).map_err(serde::de::Error::custom)?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

mod serde_hex_vec_32 {
    use super::*;

    pub fn serialize<S>(vals: &[[u8; 32]], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded: Vec<String> = vals.iter().map(hex::encode).collect();
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw_list = Vec::<String>::deserialize(deserializer)?;
        let mut out = Vec::with_capacity(raw_list.len());
        for item in raw_list {
            let bytes = hex::decode(&item).map_err(serde::de::Error::custom)?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| serde::de::Error::custom("expected 32 bytes"))?;
            out.push(arr);
        }
        Ok(out)
    }
}
