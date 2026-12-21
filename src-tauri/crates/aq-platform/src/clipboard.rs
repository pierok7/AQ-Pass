use std::fmt;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::PlatformError;

/// Default clipboard auto-clear timeout (15 seconds, ADR-001).
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 15;

/// Maximum consecutive retry attempts when OS clipboard clearing fails transiently (e.g. clipboard busy).
pub const MAX_CLIPBOARD_CLEAR_RETRIES: u32 = 20;

/// Windows registered clipboard format: excludes clipboard content from monitor processing
/// and cloud sync (DWORD = 1).
pub const WIN_FMT_EXCLUDE_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";

/// Windows registered clipboard format: prevents inclusion in `Win+V` clipboard history
/// (DWORD = 0).
pub const WIN_FMT_CAN_INCLUDE_HISTORY: &str = "CanIncludeInClipboardHistory";

/// Windows registered clipboard format: prevents uploading clipboard content to Cloud Clipboard
/// (DWORD = 0).
pub const WIN_FMT_CAN_UPLOAD_CLOUD: &str = "CanUploadToCloudClipboard";

/// Abstraction over OS clipboard operations to allow deterministic testing alongside
/// the real Windows `Win+V`-safe backend.
pub trait ClipboardBackend {
    /// Writes secret UTF-8 text to the clipboard with OS history/monitor exclusion markers.
    fn write_secret_text(&mut self, text: &str) -> Result<(), PlatformError>;

    /// Reads current plain text from the clipboard, if present, wrapped in `Zeroizing`.
    fn read_text(&self) -> Result<Option<Zeroizing<String>>, PlatformError>;

    /// Clears the clipboard contents.
    fn clear(&mut self) -> Result<(), PlatformError>;
}

/// Deterministic in-memory clipboard backend for unit/integration tests only.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Default)]
pub struct InMemoryClipboardBackend {
    content: Option<Zeroizing<String>>,
    exclude_from_monitor: bool,
    can_include_in_history: bool,
    can_upload_to_cloud: bool,
    clear_count: usize,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemoryClipboardBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates an external application or user overwriting the clipboard with non-secret text.
    pub fn set_external_text(&mut self, text: impl Into<String>) {
        self.content = Some(Zeroizing::new(text.into()));
        self.exclude_from_monitor = false;
        self.can_include_in_history = true;
        self.can_upload_to_cloud = true;
    }

    pub fn excluded_from_monitor(&self) -> bool {
        self.exclude_from_monitor
    }

    pub fn can_include_in_history(&self) -> bool {
        self.can_include_in_history
    }

    pub fn can_upload_to_cloud(&self) -> bool {
        self.can_upload_to_cloud
    }

    pub fn clear_count(&self) -> usize {
        self.clear_count
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl fmt::Debug for InMemoryClipboardBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryClipboardBackend")
            .field("has_content", &self.content.is_some())
            .field("exclude_from_monitor", &self.exclude_from_monitor)
            .field("can_include_in_history", &self.can_include_in_history)
            .field("can_upload_to_cloud", &self.can_upload_to_cloud)
            .field("clear_count", &self.clear_count)
            .finish()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl ClipboardBackend for InMemoryClipboardBackend {
    fn write_secret_text(&mut self, text: &str) -> Result<(), PlatformError> {
        self.content = Some(Zeroizing::new(text.to_owned()));
        self.exclude_from_monitor = true;
        self.can_include_in_history = false;
        self.can_upload_to_cloud = false;
        Ok(())
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, PlatformError> {
        Ok(self
            .content
            .as_ref()
            .map(|s| Zeroizing::new(s.as_str().to_owned())))
    }

    fn clear(&mut self) -> Result<(), PlatformError> {
        self.content = None;
        self.exclude_from_monitor = false;
        self.can_include_in_history = false;
        self.can_upload_to_cloud = false;
        self.clear_count += 1;
        Ok(())
    }
}

/// Real Windows clipboard backend using Win32 APIs (`windows-sys`) with `Win+V` history
/// and cloud/monitor exclusion formats (`ExcludeClipboardContentFromMonitorProcessing = 1`,
/// `CanIncludeInClipboardHistory = 0`).
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsClipboardBackend;

#[cfg(windows)]
impl WindowsClipboardBackend {
    pub const CF_UNICODETEXT: u32 = 13;

    pub fn new() -> Self {
        Self
    }

    /// Registers the three Windows clipboard exclusion formats and returns their format IDs:
    /// `(exclude_monitor_fmt, can_include_history_fmt, can_upload_cloud_fmt)`.
    pub fn register_win_v_exclusion_formats() -> Result<(u32, u32, u32), PlatformError> {
        let exclude_fmt = register_clipboard_format_w(WIN_FMT_EXCLUDE_MONITOR)?;
        let history_fmt = register_clipboard_format_w(WIN_FMT_CAN_INCLUDE_HISTORY)?;
        let cloud_fmt = register_clipboard_format_w(WIN_FMT_CAN_UPLOAD_CLOUD)?;
        Ok((exclude_fmt, history_fmt, cloud_fmt))
    }
}

#[cfg(windows)]
fn register_clipboard_format_w(name: &str) -> Result<u32, PlatformError> {
    use windows_sys::Win32::System::DataExchange::RegisterClipboardFormatW;
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 string.
    let fmt_id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
    if fmt_id == 0 {
        Err(PlatformError::ClipboardOperationFailed(
            "RegisterClipboardFormatW returned 0",
        ))
    } else {
        Ok(fmt_id)
    }
}

#[cfg(windows)]
struct ClipboardGuard;

#[cfg(windows)]
impl ClipboardGuard {
    fn open() -> Result<Self, PlatformError> {
        use windows_sys::Win32::System::DataExchange::OpenClipboard;
        // SAFETY: Passing null HWND associates the open clipboard with the current task.
        let ok = unsafe { OpenClipboard(std::ptr::null_mut()) };
        if ok == 0 {
            Err(PlatformError::ClipboardOpenFailed)
        } else {
            Ok(Self)
        }
    }
}

#[cfg(windows)]
impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        // SAFETY: Only constructed after a successful `OpenClipboard`.
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

#[cfg(windows)]
fn set_clipboard_bytes(format: u32, bytes: &[u8]) -> Result<(), PlatformError> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::SetClipboardData;
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };

    // SAFETY: Allocates moveable global memory, copies `bytes`, unlocks, and transfers ownership
    // to Windows on `SetClipboardData` success (freeing on failure).
    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if hmem.is_null() {
            return Err(PlatformError::ClipboardOperationFailed(
                "GlobalAlloc failed",
            ));
        }
        let dst = GlobalLock(hmem) as *mut u8;
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            return Err(PlatformError::ClipboardOperationFailed("GlobalLock failed"));
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        let _ = GlobalUnlock(hmem);

        let res = SetClipboardData(format, hmem);
        if res.is_null() {
            let _ = GlobalFree(hmem);
            return Err(PlatformError::ClipboardOperationFailed(
                "SetClipboardData failed",
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
impl ClipboardBackend for WindowsClipboardBackend {
    fn write_secret_text(&mut self, text: &str) -> Result<(), PlatformError> {
        use windows_sys::Win32::System::DataExchange::EmptyClipboard;

        let (exclude_fmt, history_fmt, cloud_fmt) = Self::register_win_v_exclusion_formats()?;
        let wide: Zeroizing<Vec<u16>> =
            Zeroizing::new(text.encode_utf16().chain(std::iter::once(0)).collect());
        let utf16_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
            wide.iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect(),
        );

        let _guard = ClipboardGuard::open()?;
        // SAFETY: Clipboard is open via `_guard`.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(PlatformError::ClipboardOperationFailed(
                "EmptyClipboard failed",
            ));
        }

        set_clipboard_bytes(Self::CF_UNICODETEXT, &utf16_bytes)?;
        // ExcludeClipboardContentFromMonitorProcessing = DWORD(1)
        set_clipboard_bytes(exclude_fmt, &1u32.to_le_bytes())?;
        // CanIncludeInClipboardHistory = DWORD(0)
        set_clipboard_bytes(history_fmt, &0u32.to_le_bytes())?;
        // CanUploadToCloudClipboard = DWORD(0)
        set_clipboard_bytes(cloud_fmt, &0u32.to_le_bytes())?;

        Ok(())
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>, PlatformError> {
        use windows_sys::Win32::System::DataExchange::GetClipboardData;
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

        let _guard = ClipboardGuard::open()?;
        // SAFETY: Clipboard is open via `_guard`; `max_u16` bounds the NUL scan to the
        // allocated global buffer size, preventing OOB reads on malformed clipboard data.
        unsafe {
            let handle = GetClipboardData(Self::CF_UNICODETEXT);
            if handle.is_null() {
                return Ok(None);
            }
            let max_u16 = GlobalSize(handle) / std::mem::size_of::<u16>();
            let ptr = GlobalLock(handle) as *const u16;
            if ptr.is_null() {
                return Err(PlatformError::ClipboardOperationFailed(
                    "GlobalLock failed on read",
                ));
            }
            let mut len = 0usize;
            while len < max_u16 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let parsed = String::from_utf16(slice)
                .map(Zeroizing::new)
                .map_err(|_| PlatformError::InvalidUtf16);
            let _ = GlobalUnlock(handle);
            parsed.map(Some)
        }
    }

    fn clear(&mut self) -> Result<(), PlatformError> {
        use windows_sys::Win32::System::DataExchange::EmptyClipboard;

        let _guard = ClipboardGuard::open()?;
        // SAFETY: Clipboard is open via `_guard`.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(PlatformError::ClipboardOperationFailed(
                "EmptyClipboard failed",
            ));
        }
        Ok(())
    }
}

struct PendingClear {
    sha256_hash: [u8; 32],
    expires_at: Instant,
    retry_count: u32,
}

/// Manages timed auto-clearing of secret clipboard entries without storing plaintext secrets.
///
/// Only the SHA-256 digest of the copied secret is retained in memory. When the timer expires,
/// the clipboard is cleared **only if** its current SHA-256 digest still matches, preserving
/// any subsequent content copied by the user.
pub struct ClipboardAutoClear<B: ClipboardBackend> {
    backend: B,
    clear_after: Duration,
    pending: Option<PendingClear>,
}

impl<B: ClipboardBackend> ClipboardAutoClear<B> {
    pub fn new(backend: B, clear_after: Duration) -> Self {
        Self {
            backend,
            clear_after,
            pending: None,
        }
    }

    /// Creates a `ClipboardAutoClear` using the ADR-001 default 15-second timeout.
    pub fn with_default_timeout(backend: B) -> Self {
        Self::new(backend, Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS))
    }

    pub fn clear_after(&self) -> Duration {
        self.clear_after
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn has_pending_clear(&self) -> bool {
        self.has_pending()
    }

    pub fn pending_retry_count(&self) -> u32 {
        self.pending.as_ref().map_or(0, |p| p.retry_count)
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Copies `secret` into the clipboard and schedules auto-clear at `now + clear_after`.
    /// Only the SHA-256 digest of `secret` is stored.
    pub fn copy_secret(&mut self, secret: &str, now: Instant) -> Result<(), PlatformError> {
        self.backend.write_secret_text(secret)?;
        let digest = sha256_digest(secret.as_bytes());
        self.pending = Some(PendingClear {
            sha256_hash: digest,
            expires_at: now + self.clear_after,
            retry_count: 0,
        });
        Ok(())
    }

    /// Polls the auto-clear schedule at timestamp `now`.
    ///
    /// Returns `Ok(true)` if the timeout elapsed and the clipboard was cleared because its
    /// SHA-256 still matched the secret we copied; returns `Ok(false)` if not yet expired or
    /// if the user already overwrote the clipboard with different content.
    ///
    /// If the OS clipboard is temporarily busy (`Err`), `self.pending` is retained and retried
    /// up to `MAX_CLIPBOARD_CLEAR_RETRIES` (20) times before returning
    /// `PlatformError::ClipboardClearRetriesExhausted`.
    pub fn poll_clear(&mut self, now: Instant) -> Result<bool, PlatformError> {
        let Some(pending) = &self.pending else {
            return Ok(false);
        };
        if now < pending.expires_at {
            return Ok(false);
        }

        self.attempt_clear_pending()
    }

    /// Immediately clears the clipboard if a pending secret is still present and unchanged
    /// (e.g., when locking the vault). Retains `self.pending` on transient errors for retry.
    pub fn force_clear_if_matching(&mut self) -> Result<bool, PlatformError> {
        if self.pending.is_none() {
            return Ok(false);
        }
        self.attempt_clear_pending()
    }

    fn attempt_clear_pending(&mut self) -> Result<bool, PlatformError> {
        let expected_hash = match &self.pending {
            Some(p) => p.sha256_hash,
            None => return Ok(false),
        };

        match self.clear_if_hash_matches(&expected_hash) {
            Ok(cleared) => {
                self.pending = None;
                Ok(cleared)
            }
            Err(err) => {
                if let Some(pending) = &mut self.pending {
                    pending.retry_count = pending.retry_count.saturating_add(1);
                    if pending.retry_count >= MAX_CLIPBOARD_CLEAR_RETRIES {
                        self.pending = None;
                        return Err(PlatformError::ClipboardClearRetriesExhausted {
                            attempts: MAX_CLIPBOARD_CLEAR_RETRIES,
                        });
                    }
                }
                Err(err)
            }
        }
    }

    fn clear_if_hash_matches(&mut self, expected_hash: &[u8; 32]) -> Result<bool, PlatformError> {
        let current = self.backend.read_text()?;
        let Some(current_text) = current else {
            return Ok(false);
        };
        let current_hash = sha256_digest(current_text.as_bytes());
        if bool::from(current_hash.ct_eq(expected_hash)) {
            self.backend.clear()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

impl<B: ClipboardBackend> fmt::Debug for ClipboardAutoClear<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClipboardAutoClear")
            .field("clear_after", &self.clear_after)
            .field("has_pending_clear", &self.pending.is_some())
            .finish()
    }
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}
