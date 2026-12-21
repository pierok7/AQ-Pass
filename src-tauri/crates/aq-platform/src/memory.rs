use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::redaction::REDACTED;

/// Secret byte buffer with guaranteed zeroization on drop, `[REDACTED]` `Debug`/`Display`,
/// and page-refcounted OS memory page locking (`VirtualLock` / `VirtualUnlock` on Windows)
/// acquired BEFORE copying secret bytes into the buffer (CERT-ALT-04, CERT-BAS-07).
pub struct LockedSecretBuffer {
    data: Vec<u8>,
    locked: bool,
    locked_len: usize,
}

impl LockedSecretBuffer {
    /// Creates a new `LockedSecretBuffer` by allocating and page-locking the destination buffer
    /// BEFORE copying `bytes` into it, then zeroizing the caller's original `Vec<u8>`.
    pub fn new(mut bytes: Vec<u8>) -> Self {
        let buf = Self::from_slice(&bytes);
        bytes.zeroize();
        buf
    }

    /// Creates a new `LockedSecretBuffer` by allocating an empty buffer, locking its OS pages
    /// BEFORE copying `slice` into it, and recording `locked_len` for guaranteed unlock on `Drop`.
    pub fn from_slice(slice: &[u8]) -> Self {
        if slice.is_empty() {
            return Self {
                data: Vec::new(),
                locked: false,
                locked_len: 0,
            };
        }

        let mut data = vec![0u8; slice.len()];
        let locked = os_lock_memory(data.as_ptr(), data.len());
        data.copy_from_slice(slice);
        let locked_len = if locked { data.len() } else { 0 };

        Self {
            data,
            locked,
            locked_len,
        }
    }

    /// Returns a read-only view of the underlying secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Length of the secret buffer in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the buffer has zero length.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns `true` if OS memory locking (`VirtualLock` on Windows) succeeded.
    pub fn is_memory_locked(&self) -> bool {
        self.locked
    }
}

impl PartialEq for LockedSecretBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.data.as_slice().ct_eq(other.data.as_slice()).into()
    }
}

impl Eq for LockedSecretBuffer {}

impl Zeroize for LockedSecretBuffer {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl Drop for LockedSecretBuffer {
    fn drop(&mut self) {
        let ptr = self.data.as_ptr();
        let locked_len = self.locked_len;
        self.data.zeroize();
        if self.locked && locked_len > 0 {
            os_unlock_memory(ptr, locked_len);
            self.locked = false;
            self.locked_len = 0;
        }
    }
}

impl ZeroizeOnDrop for LockedSecretBuffer {}

impl fmt::Debug for LockedSecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for LockedSecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(windows)]
mod win_page_lock {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    static PAGE_REFCOUNTS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();

    fn page_size() -> usize {
        *PAGE_SIZE.get_or_init(|| {
            // SAFETY: `SYSTEM_INFO` is a plain C struct safe to zero-initialize.
            let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
            // SAFETY: `info` is a valid mutable pointer to `SYSTEM_INFO`.
            unsafe { GetSystemInfo(&mut info) };
            let ps = info.dwPageSize as usize;
            if ps.is_power_of_two() && ps >= 512 {
                ps
            } else {
                4096
            }
        })
    }

    fn registry() -> &'static Mutex<HashMap<usize, usize>> {
        PAGE_REFCOUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn pages_for_range(ptr: *const u8, len: usize, ps: usize) -> Vec<usize> {
        if len == 0 {
            return Vec::new();
        }
        let start = ptr as usize;
        let end = start.saturating_add(len - 1);
        let mask = !(ps - 1);
        let first_page = start & mask;
        let last_page = end & mask;

        let mut pages = Vec::new();
        let mut page = first_page;
        loop {
            pages.push(page);
            if page >= last_page {
                break;
            }
            match page.checked_add(ps) {
                Some(next) => page = next,
                None => break,
            }
        }
        pages
    }

    pub(super) fn lock(ptr: *const u8, len: usize) -> bool {
        let ps = page_size();
        let pages = pages_for_range(ptr, len, ps);
        if pages.is_empty() {
            return false;
        }

        let mut map = registry().lock().unwrap_or_else(|e| e.into_inner());
        let mut applied: Vec<usize> = Vec::with_capacity(pages.len());

        for page in pages {
            if let Some(count) = map.get_mut(&page) {
                *count += 1;
                applied.push(page);
            } else {
                // SAFETY: `page` is page-aligned and overlaps the live `Vec<u8>` allocation.
                let ok = unsafe { VirtualLock(page as *const core::ffi::c_void, ps) != 0 };
                if ok {
                    map.insert(page, 1);
                    applied.push(page);
                } else {
                    // Roll back any pages locked/incremented during this call.
                    for rolled_page in applied {
                        if let Some(count) = map.get_mut(&rolled_page) {
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                map.remove(&rolled_page);
                                // SAFETY: Matches the `VirtualLock` call above.
                                unsafe {
                                    let _ =
                                        VirtualUnlock(rolled_page as *const core::ffi::c_void, ps);
                                }
                            }
                        }
                    }
                    return false;
                }
            }
        }
        true
    }

    pub(super) fn unlock(ptr: *const u8, len: usize) {
        let ps = page_size();
        let pages = pages_for_range(ptr, len, ps);
        if pages.is_empty() {
            return;
        }

        let mut map = registry().lock().unwrap_or_else(|e| e.into_inner());
        for page in pages {
            if let Some(count) = map.get_mut(&page) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&page);
                    // SAFETY: Refcount reached zero; no live `LockedSecretBuffer` references `page`.
                    unsafe {
                        let _ = VirtualUnlock(page as *const core::ffi::c_void, ps);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn page_refcount_for_ptr(ptr: *const u8) -> usize {
        let ps = page_size();
        let page = (ptr as usize) & !(ps - 1);
        let map = registry().lock().unwrap_or_else(|e| e.into_inner());
        map.get(&page).copied().unwrap_or(0)
    }
}

#[cfg(windows)]
fn os_lock_memory(ptr: *const u8, len: usize) -> bool {
    win_page_lock::lock(ptr, len)
}

#[cfg(windows)]
fn os_unlock_memory(ptr: *const u8, len: usize) {
    win_page_lock::unlock(ptr, len);
}

#[cfg(all(test, windows))]
pub(crate) fn debug_page_refcount_for_ptr(ptr: *const u8) -> usize {
    win_page_lock::page_refcount_for_ptr(ptr)
}

#[cfg(not(windows))]
fn os_lock_memory(_ptr: *const u8, _len: usize) -> bool {
    false
}

#[cfg(not(windows))]
fn os_unlock_memory(_ptr: *const u8, _len: usize) {}
