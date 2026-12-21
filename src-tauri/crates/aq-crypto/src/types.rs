#[cfg(windows)]
use std::collections::HashMap;
use std::fmt;
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const REDACTED: &str = "[REDACTED]";

#[cfg(windows)]
fn os_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `SYSTEM_INFO` is a plain C struct initialized with zeroes and populated by Win32.
        let mut info: windows_sys::Win32::System::SystemInformation::SYSTEM_INFO =
            unsafe { core::mem::zeroed() };
        unsafe {
            windows_sys::Win32::System::SystemInformation::GetSystemInfo(&mut info);
        }
        let ps = info.dwPageSize as usize;
        if ps.is_power_of_two() && ps >= 4096 {
            ps
        } else {
            4096
        }
    })
}

#[cfg(windows)]
fn locked_pages_table() -> &'static Mutex<HashMap<usize, usize>> {
    static LOCKED_PAGES: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
    LOCKED_PAGES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(windows)]
fn aligned_pages_for_range(ptr: *const u8, len: usize) -> Vec<usize> {
    if len == 0 {
        return Vec::new();
    }
    let ps = os_page_size();
    let mask = !(ps - 1);
    let start = (ptr as usize) & mask;
    let end = (ptr as usize).saturating_add(len - 1) & mask;
    let mut pages = Vec::new();
    let mut addr = start;
    loop {
        pages.push(addr);
        if addr == end {
            break;
        }
        addr = addr.saturating_add(ps);
    }
    pages
}

#[cfg(windows)]
fn lock_memory_best_effort(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    let ps = os_page_size();
    let pages = aligned_pages_for_range(ptr, len);
    let mut table = locked_pages_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let mut acquired: Vec<usize> = Vec::with_capacity(pages.len());
    for page_addr in pages {
        if let Some(count) = table.get_mut(&page_addr) {
            *count = count.saturating_add(1);
            acquired.push(page_addr);
        } else {
            // SAFETY: `page_addr` is page-aligned and backs a valid live heap allocation.
            let ok = unsafe {
                windows_sys::Win32::System::Memory::VirtualLock(
                    page_addr as *const core::ffi::c_void,
                    ps,
                ) != 0
            };
            if ok {
                table.insert(page_addr, 1);
                acquired.push(page_addr);
            } else {
                // Rollback any pages incremented/locked in this call.
                for prev in acquired {
                    if let Some(c) = table.get_mut(&prev) {
                        if *c <= 1 {
                            table.remove(&prev);
                            unsafe {
                                let _ = windows_sys::Win32::System::Memory::VirtualUnlock(
                                    prev as *const core::ffi::c_void,
                                    ps,
                                );
                            }
                        } else {
                            *c -= 1;
                        }
                    }
                }
                return false;
            }
        }
    }
    true
}

#[cfg(not(windows))]
fn lock_memory_best_effort(_ptr: *const u8, _len: usize) -> bool {
    false
}

#[cfg(windows)]
fn unlock_memory_best_effort(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    let ps = os_page_size();
    let pages = aligned_pages_for_range(ptr, len);
    let mut table = locked_pages_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    for page_addr in pages {
        if let Some(count) = table.get_mut(&page_addr) {
            if *count <= 1 {
                table.remove(&page_addr);
                // SAFETY: Matches a prior `VirtualLock` on this exact page-aligned address;
                // refcount reached 0 so no other live secret resides on this page.
                unsafe {
                    let _ = windows_sys::Win32::System::Memory::VirtualUnlock(
                        page_addr as *const core::ffi::c_void,
                        ps,
                    );
                }
            } else {
                *count -= 1;
            }
        }
    }
}

#[cfg(not(windows))]
fn unlock_memory_best_effort(_ptr: *const u8, _len: usize) {}

#[cfg(all(test, windows))]
pub(crate) fn locked_page_refcount_for_ptr(ptr: *const u8) -> usize {
    let ps = os_page_size();
    let page_addr = (ptr as usize) & !(ps - 1);
    let table = locked_pages_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    table.get(&page_addr).copied().unwrap_or(0)
}

/// Variable-length secret byte buffer with guaranteed zeroization on drop,
/// best-effort OS memory locking (`VirtualLock` on Windows), and constant-time equality.
/// `Debug` and `Display` always emit `[REDACTED]`.
pub struct SecretBytes {
    bytes: Zeroizing<Box<[u8]>>,
    locked: bool,
}

impl SecretBytes {
    pub fn new(mut bytes: Vec<u8>) -> Self {
        let mut boxed = vec![0u8; bytes.len()].into_boxed_slice();
        let locked = lock_memory_best_effort(boxed.as_ptr(), boxed.len());
        boxed.copy_from_slice(&bytes);
        bytes.zeroize();
        Self {
            bytes: Zeroizing::new(boxed),
            locked,
        }
    }

    pub fn from_slice(slice: &[u8]) -> Self {
        let mut boxed = vec![0u8; slice.len()].into_boxed_slice();
        let locked = lock_memory_best_effort(boxed.as_ptr(), boxed.len());
        boxed.copy_from_slice(slice);
        Self {
            bytes: Zeroizing::new(boxed),
            locked,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns `true` if the backing heap buffer is locked in RAM via OS `VirtualLock`.
    pub fn is_memory_locked(&self) -> bool {
        self.locked
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        Self::from_slice(&self.bytes)
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock_memory_best_effort(self.bytes.as_ptr(), self.bytes.len());
            self.locked = false;
        }
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// UTF-8 secret string with guaranteed zeroization on drop and constant-time equality.
/// `Debug` and `Display` always emit `[REDACTED]`.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.expose_secret())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

/// Fixed 32-byte (256-bit) cryptographic key stored on the heap with best-effort
/// OS memory locking (`VirtualLock` on Windows), guaranteed zeroization on drop,
/// and constant-time equality. `Debug` and `Display` always emit `[REDACTED]`.
pub struct Key32 {
    bytes: Box<Zeroizing<[u8; 32]>>,
    locked: bool,
}

impl Key32 {
    pub fn new(mut bytes: [u8; 32]) -> Self {
        let mut boxed = Box::new(Zeroizing::new([0u8; 32]));
        let locked = lock_memory_best_effort(boxed.as_ptr(), boxed.len());
        boxed.copy_from_slice(&bytes);
        bytes.zeroize();
        Self {
            bytes: boxed,
            locked,
        }
    }

    /// Constructs a `Key32` directly from a 32-byte reference without copying onto the stack.
    pub fn from_slice(slice: &[u8; 32]) -> Self {
        let mut boxed = Box::new(Zeroizing::new([0u8; 32]));
        let locked = lock_memory_best_effort(boxed.as_ptr(), boxed.len());
        boxed.copy_from_slice(slice);
        Self {
            bytes: boxed,
            locked,
        }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Returns `true` if the backing heap buffer is locked in RAM via OS `VirtualLock`.
    pub fn is_memory_locked(&self) -> bool {
        self.locked
    }
}

impl Clone for Key32 {
    fn clone(&self) -> Self {
        Self::from_slice(&self.bytes)
    }
}

impl Zeroize for Key32 {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for Key32 {}

impl Drop for Key32 {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock_memory_best_effort(self.bytes.as_ptr(), self.bytes.len());
            self.locked = false;
        }
    }
}

impl From<[u8; 32]> for Key32 {
    fn from(value: [u8; 32]) -> Self {
        Self::new(value)
    }
}

impl PartialEq for Key32 {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl Eq for Key32 {}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// In-memory unlock factors supplied at runtime.
///
/// Security invariant (ADR-001): keyfile is accepted ONLY as raw in-memory bytes,
/// never as a filesystem path (`PathBuf` is forbidden by design).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnlockFactors {
    pub master_password: Zeroizing<String>,
    pub keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
    pub fido2_hmac_secret: Option<Zeroizing<[u8; 32]>>,
    pub os_mfa_pepper: Option<Zeroizing<[u8; 32]>>,
}

impl UnlockFactors {
    pub fn with_password(master_password: impl Into<String>) -> Self {
        Self {
            master_password: Zeroizing::new(master_password.into()),
            keyfile_bytes: None,
            fido2_hmac_secret: None,
            os_mfa_pepper: None,
        }
    }

    pub fn with_keyfile(mut self, bytes: Vec<u8>) -> Self {
        self.keyfile_bytes = Some(Zeroizing::new(bytes));
        self
    }

    pub fn with_fido2_hmac(mut self, secret: [u8; 32]) -> Self {
        self.fido2_hmac_secret = Some(Zeroizing::new(secret));
        self
    }

    pub fn with_os_mfa_pepper(mut self, pepper: [u8; 32]) -> Self {
        self.os_mfa_pepper = Some(Zeroizing::new(pepper));
        self
    }
}

impl fmt::Debug for UnlockFactors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockFactors")
            .field("master_password", &REDACTED)
            .field(
                "keyfile_bytes",
                &self.keyfile_bytes.as_ref().map(|_| REDACTED),
            )
            .field(
                "fido2_hmac_secret",
                &self.fido2_hmac_secret.as_ref().map(|_| REDACTED),
            )
            .field(
                "os_mfa_pepper",
                &self.os_mfa_pepper.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

impl fmt::Display for UnlockFactors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Subkeys derived from the Argon2id stretched key via HKDF-SHA256-Expand.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeys {
    pub vault_aead_key: Key32,
    pub backup_mac_key: Key32,
}

impl fmt::Debug for DerivedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedKeys")
            .field("vault_aead_key", &REDACTED)
            .field("backup_mac_key", &REDACTED)
            .finish()
    }
}

impl fmt::Display for DerivedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}
