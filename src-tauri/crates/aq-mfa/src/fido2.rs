#[cfg(any(test, feature = "test-utils"))]
use std::fmt;

use zeroize::Zeroizing;
#[cfg(any(test, feature = "test-utils"))]
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::MfaError;

#[cfg(any(test, feature = "test-utils"))]
const REDACTED: &str = "[REDACTED]";
#[cfg(any(test, feature = "test-utils"))]
const DETERMINISTIC_FIDO2_DOMAIN: &str = "AQPASS-V1-FIDO2-HMAC-SECRET-TEST";

/// Provider trait for FIDO2 / CTAP2 `hmac-secret` derivation.
pub trait Fido2HmacProvider {
    /// Derives a 256-bit `fido2_hmac_secret` from the vault's 32-byte `hw_challenge_salt`,
    /// relying party ID (`rp_id`), and enrolled `credential_id`.
    fn derive_hmac_secret(
        &self,
        challenge_salt: &[u8; 32],
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, MfaError>;
}

/// Deterministic software FIDO2 `hmac-secret` provider for repeatable unit/integration tests.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeterministicFido2Provider {
    device_master_key: Zeroizing<[u8; 32]>,
}

#[cfg(any(test, feature = "test-utils"))]
impl DeterministicFido2Provider {
    pub fn new(device_master_key: [u8; 32]) -> Self {
        Self {
            device_master_key: Zeroizing::new(device_master_key),
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl fmt::Debug for DeterministicFido2Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeterministicFido2Provider")
            .field("device_master_key", &REDACTED)
            .finish()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl fmt::Display for DeterministicFido2Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Fido2HmacProvider for DeterministicFido2Provider {
    fn derive_hmac_secret(
        &self,
        challenge_salt: &[u8; 32],
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, MfaError> {
        if rp_id.trim().is_empty() {
            return Err(MfaError::InvalidConfig("FIDO2 rp_id cannot be empty"));
        }
        if credential_id.is_empty() {
            return Err(MfaError::InvalidConfig(
                "FIDO2 credential_id cannot be empty",
            ));
        }

        let mut hasher = blake3::Hasher::new_derive_key(DETERMINISTIC_FIDO2_DOMAIN);
        hasher.update(self.device_master_key.as_ref());
        hasher.update(&(rp_id.len() as u32).to_le_bytes());
        hasher.update(rp_id.as_bytes());
        hasher.update(&(credential_id.len() as u32).to_le_bytes());
        hasher.update(credential_id);
        hasher.update(challenge_salt);
        Ok(Zeroizing::new(*hasher.finalize().as_bytes()))
    }
}

/// Windows WebAuthn (`webauthn.dll`) FIDO2 / CTAP2 `hmac-secret` provider.
///
/// Probes `webauthn.dll` dynamically from System32 via Win32
/// `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` / `GetProcAddress` (`CERT-BAS-01`).
/// If no interactive HWND or physical CTAP2 token is present, fails explicitly with
/// `MfaError::HardwareTokenUnavailable` — never synthesizes or caches secrets.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsWebAuthnProvider {
    hwnd: usize,
}

impl WindowsWebAuthnProvider {
    /// Creates a provider without an interactive window handle (probes API, reports unavailable for headless calls).
    pub const fn new() -> Self {
        Self { hwnd: 0 }
    }

    /// Creates a provider bound to a Windows `HWND` for interactive CTAP2 ceremonies.
    pub const fn with_hwnd(hwnd: usize) -> Self {
        Self { hwnd }
    }

    /// Returns the `webauthn.dll` API version number if the Windows WebAuthn DLL is present.
    #[cfg(windows)]
    pub fn api_version(&self) -> Option<u32> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        let dll_name: Vec<u16> = "webauthn.dll\0".encode_utf16().collect();
        let module = unsafe {
            LoadLibraryExW(
                dll_name.as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return None;
        }

        let proc_name = b"WebAuthNGetApiVersionNumber\0";
        let proc = unsafe { GetProcAddress(module, proc_name.as_ptr()) };
        let version = proc.map(|func| {
            let f: unsafe extern "system" fn() -> u32 = unsafe { std::mem::transmute(func) };
            unsafe { f() }
        });

        unsafe {
            FreeLibrary(module);
        }
        version
    }

    #[cfg(not(windows))]
    pub fn api_version(&self) -> Option<u32> {
        None
    }

    pub fn is_api_available(&self) -> bool {
        self.api_version().is_some()
    }
}

impl Fido2HmacProvider for WindowsWebAuthnProvider {
    fn derive_hmac_secret(
        &self,
        _challenge_salt: &[u8; 32],
        rp_id: &str,
        credential_id: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, MfaError> {
        if rp_id.trim().is_empty() {
            return Err(MfaError::InvalidConfig("FIDO2 rp_id cannot be empty"));
        }
        if credential_id.is_empty() {
            return Err(MfaError::InvalidConfig(
                "FIDO2 credential_id cannot be empty",
            ));
        }

        #[cfg(not(windows))]
        {
            Err(MfaError::HardwareTokenUnavailable(
                "Windows WebAuthn API is only available on Windows".to_owned(),
            ))
        }

        #[cfg(windows)]
        {
            let Some(version) = self.api_version() else {
                return Err(MfaError::HardwareTokenUnavailable(
                    "webauthn.dll not available on this Windows installation".to_owned(),
                ));
            };

            if self.hwnd == 0 {
                return Err(MfaError::HardwareTokenUnavailable(format!(
                    "webauthn.dll v{version} detected, but no physical CTAP2 token / interactive window handle is attached"
                )));
            }

            // Interactive CTAP2 hmac-secret ceremony requires a physical security key attached
            // to the UI window (wired in Phase 5 Desktop Shell). Never return a fallback secret.
            Err(MfaError::HardwareTokenUnavailable(format!(
                "webauthn.dll v{version} ready; no physical CTAP2 hmac-secret token responded"
            )))
        }
    }
}
