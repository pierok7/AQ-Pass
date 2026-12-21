//! AQ-Pass OS/Platform security hygiene crate (`aq-platform`).
//!
//! Implements ADR-001 Phase 3:
//! - `Win+V`-safe clipboard backend (`WindowsClipboardBackend`) & SHA-256-guarded `ClipboardAutoClear`
//! - `LockedSecretBuffer` with `ZeroizeOnDrop`, `[REDACTED]` `Debug`/`Display`, and best-effort `VirtualLock`
//! - `AutoLockMonitor` with idle timeout and Windows `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK`/`LOGOFF`)
//! - `Redacted<T>` wrapper and `contains_any_secret` anti-leak log audit helper

#[cfg(all(feature = "test-utils", not(any(test, debug_assertions))))]
compile_error!(
    "The `test-utils` feature of `aq-platform` must not be enabled in release builds."
);

pub mod autolock;
pub mod clipboard;
pub mod error;
pub mod memory;
pub mod os_events;
pub mod redaction;
pub mod shred;

pub use autolock::{
    AutoLockMonitor, AutoLockPolicy, LockReason, OsSessionEvent, DEFAULT_IDLE_TIMEOUT_SECS,
    PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT,
    WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
};
#[cfg(any(test, feature = "test-utils"))]
pub use clipboard::InMemoryClipboardBackend;
#[cfg(windows)]
pub use clipboard::WindowsClipboardBackend;
pub use clipboard::{
    ClipboardAutoClear, ClipboardBackend, DEFAULT_CLIPBOARD_CLEAR_SECS,
    MAX_CLIPBOARD_CLEAR_RETRIES, WIN_FMT_CAN_INCLUDE_HISTORY, WIN_FMT_CAN_UPLOAD_CLOUD,
    WIN_FMT_EXCLUDE_MONITOR,
};
pub use error::PlatformError;
pub use memory::LockedSecretBuffer;
pub use os_events::{get_os_idle_seconds, start_windows_session_listener, SessionListenerHandle};
pub use redaction::{contains_any_secret, find_leaked_secrets, Redacted, REDACTED};
pub use shred::{shred_local_file, shred_local_file_with_limit, MAX_SHRED_FILE_BYTES};

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use zeroize::Zeroize;

    use super::*;

    #[test]
    fn redaction_debug_display_and_secret_leak_detection() {
        let secret_pw = "SuperSecretMaster!2026#XYZ";
        let secret_totp = "JBSWY3DPEHPK3PXP";
        let wrapped = Redacted::new(secret_pw.to_owned());

        let dbg = format!("{wrapped:?}");
        let disp = format!("{wrapped}");
        assert_eq!(dbg, REDACTED);
        assert_eq!(disp, REDACTED);
        assert_eq!(wrapped.expose(), secret_pw);

        let safe_log = format!("unlock ok wrapper={wrapped:?} display={wrapped}");
        assert!(!contains_any_secret(&safe_log, &[secret_pw, secret_totp]));
        assert!(find_leaked_secrets(&safe_log, &[secret_pw, secret_totp]).is_empty());

        let leaky_log = format!("oops leaked {secret_totp} in trace");
        assert!(contains_any_secret(&leaky_log, &[secret_pw, secret_totp]));
        assert_eq!(
            find_leaked_secrets(&leaky_log, &[secret_pw, secret_totp]),
            vec![secret_totp]
        );

        // Empty secrets must not trigger false positives
        assert!(!contains_any_secret(&safe_log, &[""]));
    }

    #[test]
    fn clipboard_auto_clear_at_timeout_and_preserves_external_edits() {
        let t0 = Instant::now();
        let backend = InMemoryClipboardBackend::new();
        let mut manager = ClipboardAutoClear::with_default_timeout(backend);
        assert_eq!(manager.clear_after(), Duration::from_secs(15));

        let secret = "VaultEntryPass!9988";
        manager.copy_secret(secret, t0).unwrap();
        assert!(manager.has_pending_clear());
        assert!(manager.backend().excluded_from_monitor());
        assert!(!manager.backend().can_include_in_history());

        // Debug representation of manager must never leak the copied secret
        let mgr_debug = format!("{manager:?}");
        assert!(!contains_any_secret(&mgr_debug, &[secret]));

        // Before 15s: clipboard is untouched
        let t1 = t0 + Duration::from_secs(14);
        assert!(!manager.poll_clear(t1).unwrap());
        assert_eq!(
            manager.backend().read_text().unwrap().as_deref().map(String::as_str),
            Some(secret)
        );

        // At 15s: hash matches -> clipboard is cleared
        let t2 = t0 + Duration::from_secs(15);
        assert!(manager.poll_clear(t2).unwrap());
        assert_eq!(manager.backend().read_text().unwrap(), None);
        assert_eq!(manager.backend().clear_count(), 1);
        assert!(!manager.has_pending());
        assert!(!manager.has_pending_clear());

        // Copy another secret, then simulate user copying something else before expiry
        let secret2 = "AnotherSecret!7766";
        let user_text = "User copied a normal URL";
        manager.copy_secret(secret2, t2).unwrap();
        manager.backend_mut().set_external_text(user_text);

        // At expiry: hash does NOT match -> user's clipboard content MUST be preserved!
        let t3 = t2 + Duration::from_secs(15);
        assert!(!manager.poll_clear(t3).unwrap());
        assert_eq!(
            manager.backend().read_text().unwrap().as_deref().map(String::as_str),
            Some(user_text)
        );
        assert_eq!(manager.backend().clear_count(), 1);
        assert!(!manager.has_pending());
    }

    #[test]
    fn clipboard_force_clear_on_vault_lock() {
        let t0 = Instant::now();
        let mut manager = ClipboardAutoClear::with_default_timeout(InMemoryClipboardBackend::new());
        manager.copy_secret("LockClearSecret!", t0).unwrap();
        assert!(manager.force_clear_if_matching().unwrap());
        assert_eq!(manager.backend().read_text().unwrap(), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_win_v_exclusion_formats_register_successfully() {
        let (exclude_fmt, history_fmt, cloud_fmt) =
            WindowsClipboardBackend::register_win_v_exclusion_formats().unwrap();
        assert_ne!(exclude_fmt, 0);
        assert_ne!(history_fmt, 0);
        assert_ne!(cloud_fmt, 0);
        assert_ne!(exclude_fmt, history_fmt);
        assert_ne!(exclude_fmt, cloud_fmt);
        assert_ne!(history_fmt, cloud_fmt);
    }

    #[test]
    fn clipboard_auto_clear_retries_on_transient_error_then_succeeds() {
        struct FlakyClipboardBackend {
            inner: InMemoryClipboardBackend,
            remaining_clear_failures: u32,
        }

        impl ClipboardBackend for FlakyClipboardBackend {
            fn write_secret_text(&mut self, text: &str) -> Result<(), PlatformError> {
                self.inner.write_secret_text(text)
            }

            fn read_text(&self) -> Result<Option<zeroize::Zeroizing<String>>, PlatformError> {
                self.inner.read_text()
            }

            fn clear(&mut self) -> Result<(), PlatformError> {
                if self.remaining_clear_failures > 0 {
                    self.remaining_clear_failures -= 1;
                    return Err(PlatformError::ClipboardOpenFailed);
                }
                self.inner.clear()
            }
        }

        let t0 = Instant::now();
        let backend = FlakyClipboardBackend {
            inner: InMemoryClipboardBackend::new(),
            remaining_clear_failures: 2,
        };
        let mut manager = ClipboardAutoClear::with_default_timeout(backend);
        manager.copy_secret("RetrySecret!42", t0).unwrap();
        let t_exp = t0 + Duration::from_secs(15);

        // Attempt 1 & 2 fail -> pending MUST be preserved
        assert_eq!(
            manager.poll_clear(t_exp),
            Err(PlatformError::ClipboardOpenFailed)
        );
        assert!(manager.has_pending());
        assert_eq!(manager.pending_retry_count(), 1);

        assert_eq!(
            manager.poll_clear(t_exp),
            Err(PlatformError::ClipboardOpenFailed)
        );
        assert!(manager.has_pending());
        assert_eq!(manager.pending_retry_count(), 2);

        // Attempt 3 succeeds -> clipboard is cleared and pending is removed
        assert_eq!(manager.poll_clear(t_exp), Ok(true));
        assert!(!manager.has_pending());
        assert_eq!(manager.backend().inner.read_text().unwrap(), None);
        assert_eq!(manager.backend().inner.clear_count(), 1);

        // Exhaustion after MAX_CLIPBOARD_CLEAR_RETRIES (20)
        let always_fail = FlakyClipboardBackend {
            inner: InMemoryClipboardBackend::new(),
            remaining_clear_failures: u32::MAX,
        };
        let mut failing_mgr = ClipboardAutoClear::with_default_timeout(always_fail);
        failing_mgr.copy_secret("StuckSecret!99", t0).unwrap();
        for _ in 0..(MAX_CLIPBOARD_CLEAR_RETRIES - 1) {
            assert_eq!(
                failing_mgr.force_clear_if_matching(),
                Err(PlatformError::ClipboardOpenFailed)
            );
            assert!(failing_mgr.has_pending());
        }
        assert_eq!(
            failing_mgr.force_clear_if_matching(),
            Err(PlatformError::ClipboardClearRetriesExhausted {
                attempts: MAX_CLIPBOARD_CLEAR_RETRIES,
            })
        );
        assert!(!failing_mgr.has_pending());
    }

    #[cfg(windows)]
    #[test]
    fn windows_os_idle_seconds_and_session_listener_lifecycle() {
        let idle = get_os_idle_seconds();
        assert!(idle.is_some());

        let handle = start_windows_session_listener(|_event| {}).unwrap();
        drop(handle);
    }

    #[test]
    fn shred_local_file_overwrites_deletes_and_rejects_dir_or_symlink() {
        let base_dir = std::env::temp_dir().join(format!(
            "aq-pass-shred-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base_dir).unwrap();

        // 1. Regular file is shredded and deleted
        let file_path = base_dir.join("secret.tmp");
        let payload = b"sensitive-plaintext-import-data-1234567890";
        std::fs::write(&file_path, payload).unwrap();

        let shredded_bytes = shred_local_file(&file_path).unwrap();
        assert_eq!(shredded_bytes, payload.len() as u64);
        assert!(!file_path.exists());

        // 2. Directory is rejected
        let sub_dir = base_dir.join("nested_dir");
        std::fs::create_dir_all(&sub_dir).unwrap();
        assert!(matches!(
            shred_local_file(&sub_dir),
            Err(PlatformError::ShredRejected(_))
        ));

        // 3. Symlink is rejected (if OS privileges allow creating a symlink in this environment)
        let target_file = base_dir.join("target.txt");
        std::fs::write(&target_file, b"keep-me").unwrap();
        let link_path = base_dir.join("link.txt");
        #[cfg(windows)]
        let symlink_created = std::os::windows::fs::symlink_file(&target_file, &link_path).is_ok();
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&target_file, &link_path).is_ok();
        if symlink_created {
            assert!(matches!(
                shred_local_file(&link_path),
                Err(PlatformError::ShredRejected(_))
            ));
            assert!(target_file.exists());
        }

        // 4. Hard link is rejected (CERT-ALT-01)
        let orig_file = base_dir.join("orig.txt");
        let hard_link = base_dir.join("hardlink.txt");
        std::fs::write(&orig_file, b"hard-linked-content").unwrap();
        if std::fs::hard_link(&orig_file, &hard_link).is_ok() {
            assert!(matches!(
                shred_local_file(&hard_link),
                Err(PlatformError::ShredRejected(_))
            ));
            assert!(orig_file.exists());
            assert!(hard_link.exists());
        }

        // 5. Oversized file is rejected by cap (CERT-ALT-01)
        let oversized = base_dir.join("oversized.tmp");
        std::fs::write(&oversized, vec![0x42u8; 64]).unwrap();
        assert!(matches!(
            shred_local_file_with_limit(&oversized, 32),
            Err(PlatformError::ShredRejected(_))
        ));
        assert!(oversized.exists());

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[cfg(windows)]
    static PAGE_LOCK_TEST_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(windows)]
    #[test]
    fn locked_secret_buffer_refcounts_pages_and_unlocks_after_explicit_zeroize() {
        let _guard = PAGE_LOCK_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let buf = LockedSecretBuffer::from_slice(b"secret-before-explicit-zeroize!!");
        assert!(buf.is_memory_locked());
        let ptr = buf.as_bytes().as_ptr();
        let before_drop = crate::memory::debug_page_refcount_for_ptr(ptr);
        assert!(before_drop >= 1);

        let mut buf = buf;
        // Explicit zeroize sets Vec::len() to 0 (CERT-BAS-07)
        buf.zeroize();
        assert_eq!(buf.len(), 0);

        // Dropping must still decrement the page refcount using saved `locked_len`
        drop(buf);
        let after_drop = crate::memory::debug_page_refcount_for_ptr(ptr);
        assert_eq!(after_drop, before_drop - 1);
    }

    #[test]
    fn locked_secret_buffer_virtual_lock_redaction_and_zeroize() {
        #[cfg(windows)]
        let _guard = PAGE_LOCK_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let raw = b"32-byte-top-secret-key-material!".to_vec();
        let mut buf = LockedSecretBuffer::new(raw.clone());
        assert_eq!(buf.as_bytes(), raw.as_slice());
        assert_eq!(buf.len(), 32);
        assert!(!buf.is_empty());

        // Debug & Display must be [REDACTED]
        assert_eq!(format!("{buf:?}"), REDACTED);
        assert_eq!(format!("{buf}"), REDACTED);

        // On Windows, VirtualLock should normally succeed for a 32-byte buffer
        #[cfg(windows)]
        assert!(buf.is_memory_locked());

        // Constant-time equality
        let buf2 = LockedSecretBuffer::from_slice(&raw);
        assert_eq!(buf, buf2);

        // Explicit zeroize wipes bytes in-place
        buf.zeroize();
        assert!(buf.as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn auto_lock_monitor_idle_timeout_and_os_session_lock() {
        let t0 = Instant::now();
        let mut monitor = AutoLockMonitor::with_default_policy(t0);
        assert_eq!(monitor.policy().idle_timeout_secs, 300);
        assert!(monitor.policy().lock_on_os_session_lock);

        // Active before 300s
        assert_eq!(monitor.should_lock(t0 + Duration::from_secs(299)), None);

        // Activity resets idle clock
        let t_act = t0 + Duration::from_secs(200);
        monitor.record_activity(t_act);
        assert_eq!(monitor.should_lock(t0 + Duration::from_secs(499)), None);

        // Idle timeout fires at +300s from last activity
        assert_eq!(
            monitor.should_lock(t_act + Duration::from_secs(300)),
            Some(LockReason::IdleTimeout)
        );

        // OS session lock (Win+L -> WM_WTSSESSION_CHANGE / WTS_SESSION_LOCK = 0x7) locks immediately
        let t_unlock = t_act + Duration::from_secs(310);
        monitor.reset_after_unlock(t_unlock);
        assert_eq!(monitor.should_lock(t_unlock), None);

        let triggered =
            monitor.handle_win32_message(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize);
        assert_eq!(triggered, Some(LockReason::OsSessionLock));
        assert_eq!(
            monitor.should_lock(t_unlock + Duration::from_secs(1)),
            Some(LockReason::OsSessionLock)
        );

        // OS session logoff (WTS_SESSION_LOGOFF = 0x6) also locks immediately
        monitor.reset_after_unlock(t_unlock + Duration::from_secs(5));
        let triggered_logoff =
            monitor.handle_win32_message(WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF as usize);
        assert_eq!(triggered_logoff, Some(LockReason::OsSessionLogoff));
        assert_eq!(
            monitor.should_lock(t_unlock + Duration::from_secs(6)),
            Some(LockReason::OsSessionLogoff)
        );

        // Unrelated Win32 message is ignored
        monitor.reset_after_unlock(t_unlock + Duration::from_secs(10));
        assert_eq!(monitor.handle_win32_message(0x000F, 0), None);
        assert_eq!(monitor.should_lock(t_unlock + Duration::from_secs(11)), None);

        // Console disconnect & system suspend also trigger immediate lock
        monitor.reset_after_unlock(t_unlock + Duration::from_secs(15));
        assert_eq!(
            monitor.handle_win32_message(WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT as usize),
            Some(LockReason::OsSessionLock)
        );
        monitor.reset_after_unlock(t_unlock + Duration::from_secs(20));
        assert_eq!(
            monitor.handle_win32_message(WM_POWERBROADCAST, PBT_APMSUSPEND as usize),
            Some(LockReason::OsSessionLock)
        );
    }
}
