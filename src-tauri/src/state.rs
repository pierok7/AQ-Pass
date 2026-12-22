//! Managed in-RAM application state (`AppState`, `CoreState`, `PendingMfaEnrollment`).
//!
//! Implements ADR-002:
//! - `CRIT-01`: Holds `SessionListenerHandle` for Windows `Win+L` / Logoff / Suspend listener.
//! - `ALT-10`: Defensive `lock_core()` handling `Mutex` `PoisonError` safely (locks & zeroizes
//!   vault on poison rather than silently ignoring).
//! - `BAS-01`: Holds 2-step `PendingMfaEnrollment` in RAM with `ZeroizeOnDrop` + redacted `Debug`.
//! - `MED-10`: Explicit platform error in `default_mfa_store()` on non-Windows targets.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use aq_crypto::FactorPolicyFlags;
use aq_mfa::{MfaEnrollmentRecord, MfaProtectionLevel, RecoveryCode, ReplayGuard};
use aq_platform::{
    AutoLockMonitor, ClipboardAutoClear, ClipboardBackend, LockReason, SessionListenerHandle,
};
use aq_vault::{RecoveryCodeUsedPolicy, VaultSession};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::dto::VaultStatusDto;
use crate::path_guard::canonical_or_normalized_path;

const REDACTED: &str = "[REDACTED]";

#[cfg(windows)]
pub type ActiveClipboardBackend = aq_platform::WindowsClipboardBackend;

#[cfg(not(windows))]
#[derive(Debug, Default)]
pub struct UnsupportedClipboardBackend;

#[cfg(not(windows))]
impl ClipboardBackend for UnsupportedClipboardBackend {
    fn write_secret_text(&mut self, _text: &str) -> Result<(), aq_platform::PlatformError> {
        Err(aq_platform::PlatformError::ClipboardOperationFailed(
            "Clipboard backend non supportato su questa piattaforma",
        ))
    }
    fn read_text(&self) -> Result<Option<zeroize::Zeroizing<String>>, aq_platform::PlatformError> {
        Err(aq_platform::PlatformError::ClipboardOperationFailed(
            "Clipboard backend non supportato su questa piattaforma",
        ))
    }
    fn clear(&mut self) -> Result<(), aq_platform::PlatformError> {
        Ok(())
    }
}

#[cfg(not(windows))]
pub type ActiveClipboardBackend = UnsupportedClipboardBackend;

#[cfg(windows)]
pub type ActiveMfaStore = aq_mfa::WindowsDpapiCredentialStore;

#[cfg(windows)]
pub fn default_mfa_store() -> Result<ActiveMfaStore, String> {
    Ok(aq_mfa::WindowsDpapiCredentialStore::new())
}

#[cfg(not(windows))]
pub struct UnsupportedMfaStore;

#[cfg(not(windows))]
impl aq_mfa::MfaSecretStore for UnsupportedMfaStore {
    fn store_enrollment(
        &self,
        _vault_id: &[u8; 16],
        _record: &MfaEnrollmentRecord,
    ) -> Result<(), aq_mfa::MfaError> {
        Err(aq_mfa::MfaError::StoreError(
            "OS MFA Credential Store non supportato su questa piattaforma".to_owned(),
        ))
    }
    fn load_enrollment(&self, _vault_id: &[u8; 16]) -> Result<MfaEnrollmentRecord, aq_mfa::MfaError> {
        Err(aq_mfa::MfaError::StoreError(
            "OS MFA Credential Store non supportato su questa piattaforma".to_owned(),
        ))
    }
    fn delete_enrollment(&self, _vault_id: &[u8; 16]) -> Result<(), aq_mfa::MfaError> {
        Err(aq_mfa::MfaError::StoreError(
            "OS MFA Credential Store non supportato su questa piattaforma".to_owned(),
        ))
    }
}

#[cfg(not(windows))]
impl aq_mfa::KeyfilePathStore for UnsupportedMfaStore {
    fn store_keyfile_path(&self, _vault_id: &[u8; 16], _path: &str) -> Result<(), aq_mfa::MfaError> {
        Err(aq_mfa::MfaError::StoreError(
            "OS DPAPI Keyfile Path Store non supportato su questa piattaforma".to_owned(),
        ))
    }

    fn load_keyfile_path(
        &self,
        _vault_id: &[u8; 16],
    ) -> Result<zeroize::Zeroizing<String>, aq_mfa::MfaError> {
        Err(aq_mfa::MfaError::StoreError(
            "OS DPAPI Keyfile Path Store non supportato su questa piattaforma".to_owned(),
        ))
    }

    fn has_keyfile_path(&self, _vault_id: &[u8; 16]) -> Result<bool, aq_mfa::MfaError> {
        Ok(false)
    }

    fn delete_keyfile_path(&self, _vault_id: &[u8; 16]) -> Result<(), aq_mfa::MfaError> {
        Ok(())
    }
}

#[cfg(not(windows))]
pub type ActiveMfaStore = UnsupportedMfaStore;

#[cfg(not(windows))]
pub fn default_mfa_store() -> Result<ActiveMfaStore, String> {
    Err("OS MFA Credential Store non supportato su questa piattaforma (richiede Windows DPAPI)"
        .to_owned())
}

pub fn format_lock_reason(reason: LockReason) -> String {
    match reason {
        LockReason::IdleTimeout => "idle_timeout".to_owned(),
        LockReason::OsSessionLock => "os_session_lock".to_owned(),
        LockReason::OsSessionLogoff => "os_session_logoff".to_owned(),
        LockReason::Manual => "manual".to_owned(),
    }
}

pub fn format_protection_level(level: MfaProtectionLevel) -> String {
    match level {
        MfaProtectionLevel::TpmCng => "tpm_cng".to_owned(),
        MfaProtectionLevel::DpapiUser => "dpapi_user".to_owned(),
    }
}

pub fn format_recovery_code_policy(policy: RecoveryCodeUsedPolicy) -> String {
    match policy {
        RecoveryCodeUsedPolicy::MarkStruckThrough => "mark_struck_through".to_owned(),
        RecoveryCodeUsedPolicy::DeletePermanently => "delete_permanently".to_owned(),
    }
}

/// Temporary in-RAM MFA enrollment state for 2-step `begin_mfa_enrollment` -> `confirm_mfa_enrollment`
/// (`BAS-01`). Never written to disk or OS Credential Store until user proves TOTP code possession.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PendingMfaEnrollment {
    #[zeroize(skip)]
    pub vault_id: [u8; 16],
    pub record: MfaEnrollmentRecord,
    pub recovery_codes: Vec<RecoveryCode>,
    #[zeroize(skip)]
    pub created_at: Instant,
}

impl fmt::Debug for PendingMfaEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingMfaEnrollment")
            .field("vault_id", &Uuid::from_bytes(self.vault_id))
            .field("record", &REDACTED)
            .field("recovery_codes_count", &self.recovery_codes.len())
            .finish()
    }
}

/// Outcome of `CoreState::lock_now` (`CERT-BAS-02`).
pub struct LockOutcome {
    pub status: VaultStatusDto,
    pub clipboard_cleared: bool,
    pub clipboard_clear_failed: bool,
}

/// Core in-RAM state managed by Tauri (generic over `ClipboardBackend` for deterministic tests).
pub struct CoreState<B: ClipboardBackend> {
    pub session: Option<VaultSession>,
    pub vault_path: Option<PathBuf>,
    pub clipboard: ClipboardAutoClear<B>,
    pub autolock: AutoLockMonitor,
    pub replay_guard: ReplayGuard,
    pub backup_replay_guard: ReplayGuard,
    pub last_lock_reason: Option<String>,
    pub mfa_protection_level: Option<MfaProtectionLevel>,
    pub pending_mfa_enrollment: Option<PendingMfaEnrollment>,
    pub pending_mfa_rotation: Option<PendingMfaEnrollment>,
    pub session_epoch: u64,
    pub payload_revision: u64,
    pub shreddable_import_files: HashSet<PathBuf>,
    pub known_backup_dirs: HashSet<PathBuf>,
    pub unlocked_via_erk: bool,
    pub last_erk_device_paired: bool,
    pub clipboard_clear_failed: bool,
}

impl<B: ClipboardBackend> CoreState<B> {
    pub fn new(clipboard_backend: B) -> Self {
        Self {
            session: None,
            vault_path: None,
            clipboard: ClipboardAutoClear::with_default_timeout(clipboard_backend),
            autolock: AutoLockMonitor::with_default_policy(Instant::now()),
            replay_guard: ReplayGuard::new(),
            backup_replay_guard: ReplayGuard::new(),
            last_lock_reason: None,
            mfa_protection_level: None,
            pending_mfa_enrollment: None,
            pending_mfa_rotation: None,
            session_epoch: 0,
            payload_revision: 0,
            shreddable_import_files: HashSet::new(),
            known_backup_dirs: HashSet::new(),
            unlocked_via_erk: false,
            last_erk_device_paired: false,
            clipboard_clear_failed: false,
        }
    }

    /// Immediately locks the active vault, increments `session_epoch`, zeroizes all in-RAM
    /// secrets & pending MFA state, clears the shreddable import allowlist, and attempts to
    /// clear the clipboard if it still matches our copied secret hash (`CERT-CRIT-02`, `CERT-BAS-02`).
    pub fn lock_now(&mut self, reason: LockReason) -> LockOutcome {
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.payload_revision = 0;
        if let Some(mut session) = self.session.take() {
            session.lock();
        }
        self.pending_mfa_enrollment = None;
        self.pending_mfa_rotation = None;
        self.mfa_protection_level = None;
        self.unlocked_via_erk = false;
        self.last_erk_device_paired = false;
        self.shreddable_import_files.clear();

        let (clipboard_cleared, clipboard_clear_failed) =
            match self.clipboard.force_clear_if_matching() {
                Ok(cleared) => (cleared, false),
                Err(_) => (false, true),
            };
        self.clipboard_clear_failed = clipboard_clear_failed;
        self.last_lock_reason = Some(format_lock_reason(reason));
        LockOutcome {
            status: self.status(),
            clipboard_cleared,
            clipboard_clear_failed,
        }
    }

    /// Registers a validated local import file in the session-scoped shred allowlist (`CERT-ALT-01`).
    /// Explicitly excludes `backup-manifest.json`, `.aqp`, `.aqbackup`, active vault, and backup dirs.
    pub fn register_shreddable_import_file(&mut self, path: &Path) -> bool {
        if self.session.is_none() {
            return false;
        }
        if is_forbidden_shred_target(path, self.vault_path.as_deref(), &self.known_backup_dirs) {
            return false;
        }
        let canon = canonical_or_normalized_path(path);
        self.shreddable_import_files.insert(canon);
        true
    }

    pub fn is_shreddable_import_file(&self, path: &Path) -> bool {
        if self.session.is_none() {
            return false;
        }
        if is_forbidden_shred_target(path, self.vault_path.as_deref(), &self.known_backup_dirs) {
            return false;
        }
        let canon = canonical_or_normalized_path(path);
        self.shreddable_import_files.contains(&canon)
    }

    pub fn remove_shreddable_import_file(&mut self, path: &Path) {
        self.shreddable_import_files.remove(path);
        let canon = canonical_or_normalized_path(path);
        self.shreddable_import_files.remove(&canon);
    }

    pub fn record_backup_dir(&mut self, dir: &Path) {
        self.known_backup_dirs
            .insert(canonical_or_normalized_path(dir));
    }

    pub fn auto_lock_remaining_secs(&self, now: Instant) -> Option<u64> {
        self.session.as_ref()?;
        let timeout = self.autolock.policy().idle_timeout_secs;
        if timeout == 0 {
            return None;
        }
        if self.autolock.should_lock(now).is_some() {
            return Some(0);
        }
        let os_idle = aq_platform::get_os_idle_seconds().unwrap_or(0);
        Some(timeout.saturating_sub(os_idle))
    }

    pub fn should_lock_including_os_idle(&self, now: Instant) -> Option<LockReason> {
        if let Some(reason) = self.autolock.should_lock(now) {
            return Some(reason);
        }
        let timeout = self.autolock.policy().idle_timeout_secs;
        if timeout > 0 {
            if let Some(os_idle) = aq_platform::get_os_idle_seconds() {
                if os_idle >= timeout {
                    return Some(LockReason::IdleTimeout);
                }
            }
        }
        None
    }

    pub fn status(&self) -> VaultStatusDto {
        let now = Instant::now();
        if let Some(ref session) = self.session {
            let (
                vault_id,
                has_keyfile_policy,
                has_totp_policy,
                factor_policy_flags,
                vault_format_version,
                has_erk_recovery,
            ) = match session.header() {
                Ok(h) => (
                    Some(Uuid::from_bytes(h.vault_id).to_string()),
                    h.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE),
                    h.factor_policy_flags.requires_os_pepper(),
                    h.factor_policy_flags.bits(),
                    Some(h.format_version),
                    h.erk_wrapped_pepper.is_some(),
                ),
                Err(_) => (None, false, false, 0, None, false),
            };
            let recovery_code_used_policy = session
                .recovery_code_used_policy()
                .map(format_recovery_code_policy)
                .unwrap_or_else(|_| "mark_struck_through".to_owned());

            VaultStatusDto {
                unlocked: session.is_unlocked(),
                vault_id,
                vault_path: self
                    .vault_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                entry_count: session.entry_count().unwrap_or(0),
                folder_count: session.list_folders().map(|f| f.len()).unwrap_or(0),
                has_keyfile_policy,
                has_totp_policy,
                idle_timeout_secs: self.autolock.policy().idle_timeout_secs,
                auto_lock_remaining_secs: self.auto_lock_remaining_secs(now),
                factor_policy_flags,
                mfa_protection_level: self.mfa_protection_level.map(format_protection_level),
                recovery_code_used_policy,
                vault_format_version,
                has_erk_recovery,
                has_mfa_pairing_bundle: session.has_mfa_pairing_bundle().unwrap_or(false),
                device_paired: self.last_erk_device_paired,
                last_lock_reason: self.last_lock_reason.clone(),
                lock_reason: None,
                clipboard_clear_failed: self.clipboard_clear_failed,
            }
        } else {
            VaultStatusDto {
                unlocked: false,
                vault_id: None,
                vault_path: self
                    .vault_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                entry_count: 0,
                folder_count: 0,
                has_keyfile_policy: false,
                has_totp_policy: false,
                idle_timeout_secs: self.autolock.policy().idle_timeout_secs,
                auto_lock_remaining_secs: None,
                factor_policy_flags: 0,
                mfa_protection_level: None,
                recovery_code_used_policy: "mark_struck_through".to_owned(),
                vault_format_version: None,
                has_erk_recovery: false,
                has_mfa_pairing_bundle: false,
                device_paired: false,
                last_lock_reason: self.last_lock_reason.clone(),
                lock_reason: self.last_lock_reason.clone(),
                clipboard_clear_failed: self.clipboard_clear_failed,
            }
        }
    }

    pub fn is_pending_enrollment_expired(&self) -> bool {
        self.pending_mfa_enrollment
            .as_ref()
            .is_some_and(|p| p.created_at.elapsed() > Duration::from_secs(600))
    }

    pub fn is_pending_rotation_expired(&self) -> bool {
        self.pending_mfa_rotation
            .as_ref()
            .is_some_and(|p| p.created_at.elapsed() > Duration::from_secs(600))
    }
}

fn is_forbidden_shred_target(
    path: &Path,
    active_vault_path: Option<&Path>,
    known_backup_dirs: &HashSet<PathBuf>,
) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.eq_ignore_ascii_case("backup-manifest.json") {
            return true;
        }
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("aqp") || ext.eq_ignore_ascii_case("aqbackup") {
            return true;
        }
    }
    let canon = canonical_or_normalized_path(path);
    if let Some(active) = active_vault_path {
        if canon == canonical_or_normalized_path(active) {
            return true;
        }
    }
    if known_backup_dirs.iter().any(|dir| canon.starts_with(dir)) {
        return true;
    }
    false
}

/// Thread-safe Tauri managed state with defensive mutex poison handling (`ALT-10`)
/// and async serialization locks (`CERT-ALT-08`, `CERT-MED-06`).
pub struct AppState {
    pub inner: Arc<Mutex<CoreState<ActiveClipboardBackend>>>,
    pub io_write_lock: Arc<tauri::async_runtime::Mutex<()>>,
    pub unlock_lock: Arc<tauri::async_runtime::Mutex<()>>,
    session_listener: Mutex<Option<SessionListenerHandle>>,
}

impl AppState {
    pub fn new() -> Self {
        #[cfg(windows)]
        let backend = aq_platform::WindowsClipboardBackend::new();
        #[cfg(not(windows))]
        let backend = UnsupportedClipboardBackend;

        Self {
            inner: Arc::new(Mutex::new(CoreState::new(backend))),
            io_write_lock: Arc::new(tauri::async_runtime::Mutex::new(())),
            unlock_lock: Arc::new(tauri::async_runtime::Mutex::new(())),
            session_listener: Mutex::new(None),
        }
    }

    /// Acquires the core state mutex defensively. If poisoned by an unexpected panic,
    /// immediately locks and zeroizes the vault session and returns an explicit error.
    pub fn lock_core(&self) -> Result<MutexGuard<'_, CoreState<ActiveClipboardBackend>>, String> {
        match self.inner.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                let mut core = poisoned.into_inner();
                let _ = core.lock_now(LockReason::Manual);
                Err(
                    "Stato interno dell'applicazione compromesso da un errore critico; il vault è stato bloccato per sicurezza."
                        .to_owned(),
                )
            }
        }
    }

    pub fn set_session_listener(&self, handle: SessionListenerHandle) {
        if let Ok(mut guard) = self.session_listener.lock() {
            *guard = Some(handle);
        }
    }
}

/// Defensive lock helper for background security hooks (`CERT-ALT-08`, `CERT-MED-09`).
/// If the mutex was poisoned by a panic, recovers the inner state, immediately locks and
/// zeroizes the vault with `LockReason::Manual`, and returns `(guard, true)`.
pub fn lock_core_or_poison_lock<B: ClipboardBackend>(
    mutex: &Mutex<CoreState<B>>,
) -> (MutexGuard<'_, CoreState<B>>, bool) {
    match mutex.lock() {
        Ok(guard) => (guard, false),
        Err(poisoned) => {
            let mut core = poisoned.into_inner();
            let _ = core.lock_now(LockReason::Manual);
            (core, true)
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}
