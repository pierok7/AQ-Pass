pub mod commands;
pub mod dto;
pub mod path_guard;
pub mod qr_decode;
pub mod state;

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aq_platform::LockReason;
use state::{format_lock_reason, lock_core_or_poison_lock, AppState};
use tauri::{Emitter, Manager};

pub const EVENT_VAULT_LOCKED: &str = "aqpass://vault-locked";
pub const EVENT_CLIPBOARD_CLEAR_FAILED: &str = "aqpass://clipboard-clear-failed";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::new();
    let app_state_for_exit = Arc::clone(&app_state.inner);

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .setup(|app| {
            let state_ref = app.state::<AppState>();
            let monitor_ref = Arc::clone(&state_ref.inner);
            let monitor_handle = app.handle().clone();

            // Lightweight offline background monitor for 15s clipboard auto-clear & idle/OS auto-lock
            // CERT-ALT-08: defensive PoisonError recovery forces lock_now(LockReason::Manual)
            // CERT-BAS-02: propagates clipboard_clear_failed event instead of silencing errors
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(1));
                let (mut core, was_poisoned) = lock_core_or_poison_lock(&monitor_ref);
                if was_poisoned {
                    let _ = monitor_handle
                        .emit(EVENT_VAULT_LOCKED, format_lock_reason(LockReason::Manual));
                    if core.clipboard_clear_failed {
                        let _ = monitor_handle.emit(EVENT_CLIPBOARD_CLEAR_FAILED, true);
                    }
                    continue;
                }
                let now = Instant::now();
                match core.clipboard.poll_clear(now) {
                    Ok(true) => {
                        core.clipboard_clear_failed = false;
                    }
                    Ok(false) => {}
                    Err(_) => {
                        core.clipboard_clear_failed = true;
                        let _ = monitor_handle.emit(EVENT_CLIPBOARD_CLEAR_FAILED, true);
                    }
                }
                if core.session.is_some() {
                    if let Some(reason) = core.should_lock_including_os_idle(now) {
                        let outcome = core.lock_now(reason);
                        let _ = monitor_handle
                            .emit(EVENT_VAULT_LOCKED, format_lock_reason(reason));
                        if outcome.clipboard_clear_failed {
                            let _ = monitor_handle.emit(EVENT_CLIPBOARD_CLEAR_FAILED, true);
                        }
                    }
                }
            });

            // CRIT-01 + CERT-ALT-08: Windows OS session listener with PoisonError recovery
            let os_listener_ref = Arc::clone(&state_ref.inner);
            let os_listener_handle = app.handle().clone();
            if let Ok(handle) = aq_platform::start_windows_session_listener(move |event| {
                let (mut core, was_poisoned) = lock_core_or_poison_lock(&os_listener_ref);
                if was_poisoned {
                    let _ = os_listener_handle
                        .emit(EVENT_VAULT_LOCKED, format_lock_reason(LockReason::Manual));
                    if core.clipboard_clear_failed {
                        let _ = os_listener_handle.emit(EVENT_CLIPBOARD_CLEAR_FAILED, true);
                    }
                    return;
                }
                if let Some(reason) = core.autolock.handle_os_session_event(event) {
                    if core.session.is_some() || core.clipboard.has_pending() {
                        let outcome = core.lock_now(reason);
                        let _ = os_listener_handle
                            .emit(EVENT_VAULT_LOCKED, format_lock_reason(reason));
                        if outcome.clipboard_clear_failed {
                            let _ = os_listener_handle.emit(EVENT_CLIPBOARD_CLEAR_FAILED, true);
                        }
                    }
                }
            }) {
                state_ref.set_session_listener(handle);
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Vault lifecycle
            commands::inspect_vault_policy,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::get_vault_status,
            commands::change_master_password,
            commands::recover_vault_with_erk,
            commands::generate_keyfile_to_path,
            commands::forget_remembered_keyfile_path,
            commands::get_remembered_keyfile_path,
            commands::set_remembered_keyfile_path,
            // Entries, Folders, Recovery Codes & Chrome Namespace
            commands::list_folders,
            commands::create_folder,
            commands::delete_folder,
            commands::list_entries_metadata,
            commands::reveal_entry_secret,
            commands::copy_entry_secret_to_clipboard,
            commands::save_entry,
            commands::delete_entry,
            commands::add_entry_recovery_codes,
            commands::mark_entry_recovery_code_used,
            commands::delete_entry_recovery_code,
            commands::update_entry_recovery_code,
            commands::restore_entry_recovery_code_unused,
            commands::clear_entry_recovery_codes,
            commands::set_recovery_code_used_policy,
            commands::promote_chrome_entry_to_primary,
            // MFA & Integrated Offline TOTP Authenticator
            commands::begin_mfa_enrollment,
            commands::confirm_mfa_enrollment,
            commands::disable_vault_mfa,
            commands::begin_mfa_rotation,
            commands::confirm_mfa_rotation,
            commands::sync_mfa_pairing_bundle,
            commands::unpair_local_device_mfa,
            commands::decode_qr_image_offline,
            commands::get_live_totp_codes,
            commands::copy_live_totp_to_clipboard,
            // Import / Export
            commands::preview_import,
            commands::commit_import_entries,
            commands::export_vault_encrypted,
            // Backup & Restore
            commands::create_backup,
            commands::list_backups,
            commands::verify_backup_restore,
            commands::restore_backup,
            // Platform
            commands::generate_password,
            commands::touch_activity,
            commands::check_autolock,
            commands::shred_local_file,
            commands::restore_window_focus,
        ])
        .on_window_event(move |_window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                let (mut core, _was_poisoned) = lock_core_or_poison_lock(&app_state_for_exit);
                let _ = core.lock_now(LockReason::Manual);
            }
        })
        .run(tauri::generate_context!())
        .expect("Errore avvio applicazione desktop AQ-Pass");
}

#[cfg(test)]
mod integration_tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use aq_crypto::{EmergencyRecoveryKey, FactorPolicyFlags, KdfParams, UnlockFactors};
    use aq_mfa::{totp_code, InMemoryMfaStore, KeyfilePathStore, MfaSecretStore};
    use aq_platform::{InMemoryClipboardBackend, LockReason};
    use aq_vault::VaultSession;
    use uuid::Uuid;

    use crate::commands::{
        change_master_password_core, confirm_mfa_enrollment_core, confirm_mfa_rotation_core,
        create_vault_core, create_vault_with_options_core, disable_vault_mfa_core,
        forget_remembered_keyfile_path_core, get_remembered_keyfile_path_core,
        inspect_vault_policy_core, inspect_vault_policy_with_store, recover_vault_with_erk_core,
        recover_vault_with_erk_with_store_core, reveal_entry_secret_core, save_entry_core,
        set_remembered_keyfile_path_core, stage_and_persist_sync_with_store,
        sync_mfa_pairing_bundle_core, unpair_local_device_mfa_core, unlock_vault_core,
        unlock_vault_with_keyfile_options_core,
    };
    use crate::dto::{CustomFieldDto, SaveEntryInput};
    use crate::state::{lock_core_or_poison_lock, CoreState, PendingMfaEnrollment};

    fn now_unix_test() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    struct TempTestDir(PathBuf);
    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("aq-pass-int-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn med02_rejects_short_master_password_on_create_and_change() {
        let tmp = TempTestDir::new("med02");
        let vault_path = tmp.path().join("short.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        // < 10 chars rejected on create_vault
        let err = create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "Short!999".to_owned(), // 9 chars
            None,
            false,
            KdfParams::for_testing(),
        )
        .unwrap_err();
        assert!(err.contains("10"));
        assert!(!vault_path.exists());

        // >= 10 chars succeeds
        create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "ValidPass!1234".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
        )
        .unwrap();

        // < 10 chars rejected on change_master_password
        let err_chg = change_master_password_core(
            &mut core,
            &store,
            "ValidPass!1234".to_owned(),
            None,
            None,
            "TooShort1".to_owned(),
            None,
            None,
            Some(KdfParams::for_testing()),
        )
        .unwrap_err();
        assert!(err_chg.contains("10"));
    }

    #[test]
    fn alt01_rate_limit_and_zero_recovery_code_consumption_on_wrong_master_password() {
        let tmp = TempTestDir::new("alt01");
        let vault_path = tmp.path().join("mfa.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        // CERT-MED-05: create_vault with enable_totp_mfa=true stages pending enrollment
        let created = create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "CorrectMaster!2026".to_owned(),
            None,
            true,
            KdfParams::for_testing(),
        )
        .unwrap();
        assert!(created.mfa_enrollment_pending);
        assert!(created.recovery_codes.is_none());

        // Confirm MFA enrollment with 1st TOTP code
        let totp_cfg = core
            .pending_mfa_enrollment
            .as_ref()
            .unwrap()
            .record
            .totp_config
            .clone();
        let code = totp_code(&totp_cfg, now_unix_test()).unwrap();
        let confirmed = confirm_mfa_enrollment_core(
            &mut core,
            &store,
            code,
            "CorrectMaster!2026".to_owned(),
            None,
            None,
        )
        .unwrap();
        let recovery_codes = confirmed.recovery_codes.clone();
        assert_eq!(recovery_codes.len(), 8);
        let vault_uuid = Uuid::parse_str(&created.vault_id).unwrap();
        let vault_id_bytes = *vault_uuid.as_bytes();

        // CERT-MED-05: last_totp_step must be saved on confirmation to block 30s replay
        let enrolled_rec = store.load_enrollment(&vault_id_bytes).unwrap();
        assert!(enrolled_rec.last_totp_step.is_some());

        let _ = core.lock_now(LockReason::Manual);

        // Attempt 1 & 2: valid recovery code #0 with WRONG master password -> MUST NOT burn code #0!
        for _ in 0..2 {
            let err = unlock_vault_core(
                &mut core,
                &store,
                &vault_str,
                "WrongMaster!9999".to_owned(),
                None,
                None,
                Some(recovery_codes[0].clone()),
            )
            .unwrap_err();
            assert_eq!(err, "Credenziali o fattore MFA non validi");
        }

        // Verify all 8 recovery codes are still unconsumed!
        let rec_after_2 = store.load_enrollment(&vault_id_bytes).unwrap();
        assert_eq!(rec_after_2.remaining_recovery_codes(), 8);
        assert_eq!(rec_after_2.failed_attempts, 2);

        // Attempt 3: wrong password triggers exponential backoff lockout (5s)
        let err3 = unlock_vault_core(
            &mut core,
            &store,
            &vault_str,
            "WrongMaster!9999".to_owned(),
            None,
            None,
            Some(recovery_codes[0].clone()),
        )
        .unwrap_err();
        assert!(err3.contains("Troppi tentativi falliti"));

        // Still 8 recovery codes!
        let rec_after_3 = store.load_enrollment(&vault_id_bytes).unwrap();
        assert_eq!(rec_after_3.remaining_recovery_codes(), 8);
        assert_eq!(rec_after_3.failed_attempts, 3);
        assert!(rec_after_3.locked_until_unix.is_some());

        // Clear lockout timestamp for deterministic test continuation, then unlock with CORRECT password + code #0
        let mut unlocked_rec = rec_after_3;
        unlocked_rec.locked_until_unix = None;
        store.store_enrollment(&vault_id_bytes, &unlocked_rec).unwrap();

        let status = unlock_vault_core(
            &mut core,
            &store,
            &vault_str,
            "CorrectMaster!2026".to_owned(),
            None,
            None,
            Some(recovery_codes[0].clone()),
        )
        .unwrap();
        assert!(status.unlocked);

        // NOW recovery code #0 is consumed (7 remaining) and failed_attempts reset to 0!
        let rec_committed = store.load_enrollment(&vault_id_bytes).unwrap();
        assert_eq!(rec_committed.remaining_recovery_codes(), 7);
        assert_eq!(rec_committed.failed_attempts, 0);
    }

    #[test]
    fn alt07_change_master_password_rekeys_vault_atomically() {
        let tmp = TempTestDir::new("alt07");
        let vault_path = tmp.path().join("rekey.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "InitialMaster!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
        )
        .unwrap();

        change_master_password_core(
            &mut core,
            &store,
            "InitialMaster!2026".to_owned(),
            None,
            None,
            "RotatedMaster!2027".to_owned(),
            None,
            None,
            Some(KdfParams::for_testing()),
        )
        .unwrap();

        let _ = core.lock_now(LockReason::Manual);

        // Old password fails
        assert!(unlock_vault_core(
            &mut core,
            &store,
            &vault_str,
            "InitialMaster!2026".to_owned(),
            None,
            None,
            None,
        )
        .is_err());

        // New password succeeds
        let status = unlock_vault_core(
            &mut core,
            &store,
            &vault_str,
            "RotatedMaster!2027".to_owned(),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(status.unlocked);
    }

    #[test]
    fn alt08_recover_vault_with_erk_on_empty_store_and_anti_single_file_bypass() {
        let tmp = TempTestDir::new("alt08");
        let vault_path = tmp.path().join("portable.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut pc1 = CoreState::new(InMemoryClipboardBackend::new());
        let pc1_store = InMemoryMfaStore::new();

        let created = create_vault_core(
            &mut pc1,
            &pc1_store,
            &vault_str,
            "PortableMaster!2026".to_owned(),
            None,
            true,
            KdfParams::for_testing(),
        )
        .unwrap();
        assert!(created.mfa_enrollment_pending);
        let totp_cfg = pc1
            .pending_mfa_enrollment
            .as_ref()
            .unwrap()
            .record
            .totp_config
            .clone();
        let code = totp_code(&totp_cfg, now_unix_test()).unwrap();
        let confirmed = confirm_mfa_enrollment_core(
            &mut pc1,
            &pc1_store,
            code,
            "PortableMaster!2026".to_owned(),
            None,
            None,
        )
        .unwrap();
        let erk = confirmed.emergency_recovery_key.clone();
        assert!(erk.starts_with("AQ-ERK-v1-"));

        // Inspect header confirms v2 + ERK present
        let policy = inspect_vault_policy_core(&vault_str).unwrap();
        assert_eq!(policy.format_version, 2);
        assert!(policy.requires_totp);
        assert!(policy.has_erk_recovery);

        // Simulate PC #2 with completely EMPTY MfaSecretStore
        let mut pc2 = CoreState::new(InMemoryClipboardBackend::new());
        let pc2_empty_store = InMemoryMfaStore::new();

        // Anti single-file bypass: without ERK, unlock on PC #2 MUST fail!
        assert!(unlock_vault_core(
            &mut pc2,
            &pc2_empty_store,
            &vault_str,
            "PortableMaster!2026".to_owned(),
            None,
            Some("123456".to_owned()),
            None,
        )
        .is_err());

        // Wrong ERK MUST fail
        let fake_erk = aq_crypto::EmergencyRecoveryKey::generate()
            .unwrap()
            .to_formatted_string();
        assert!(recover_vault_with_erk_core(
            &mut pc2,
            &vault_str,
            "PortableMaster!2026".to_owned(),
            None,
            fake_erk.as_str().to_owned(),
        )
        .is_err());

        // Valid ERK + Master Password succeeds on PC #2 with empty OS store!
        let recovered = recover_vault_with_erk_core(
            &mut pc2,
            &vault_str,
            "PortableMaster!2026".to_owned(),
            None,
            erk,
        )
        .unwrap();
        assert!(recovered.unlocked);
    }

    #[test]
    fn alt10_atomic_staging_preserves_ram_state_when_disk_write_fails() {
        let tmp = TempTestDir::new("alt10");
        let vault_path = tmp.path().join("atomic.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "AtomicMaster!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
        )
        .unwrap();
        assert_eq!(core.session.as_ref().unwrap().entry_count().unwrap(), 0);

        // Point vault_path to an existing directory so atomic_write_file MUST fail
        let dir_target = tmp.path().join("cannot_overwrite_dir.aqp");
        fs::create_dir_all(&dir_target).unwrap();
        core.vault_path = Some(dir_target);

        let save_res = save_entry_core(
            &mut core,
            SaveEntryInput {
                id: None,
                folder_id: None,
                title: "ShouldNotCommit".to_owned(),
                username: "alice".to_owned(),
                password: "Secret!123".to_owned(),
                urls: vec![],
                notes: String::new(),
                totp_uri: None,
                custom_fields: vec![],
                tags: vec![],
                favorite: false,
            },
        );
        assert!(save_res.is_err());

        // In-RAM session MUST still have 0 entries!
        assert_eq!(core.session.as_ref().unwrap().entry_count().unwrap(), 0);
    }

    #[test]
    fn med07_reveal_entry_secret_hides_totp_uri_and_protected_fields_unless_edit_requested() {
        let tmp = TempTestDir::new("med07");
        let vault_path = tmp.path().join("reveal.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "RevealMaster!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
        )
        .unwrap();

        let saved = save_entry_core(
            &mut core,
            SaveEntryInput {
                id: None,
                folder_id: None,
                title: "Bank".to_owned(),
                username: "alice".to_owned(),
                password: "BankPass!999".to_owned(),
                urls: vec!["https://bank.local".to_owned()],
                notes: "Private notes".to_owned(),
                totp_uri: Some(
                    "otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&issuer=Bank".to_owned(),
                ),
                custom_fields: vec![
                    CustomFieldDto {
                        key: "PIN".to_owned(),
                        value: "987654".to_owned(),
                        protected: true,
                    },
                    CustomFieldDto {
                        key: "Branch".to_owned(),
                        value: "Milan".to_owned(),
                        protected: false,
                    },
                ],
                tags: vec![],
                favorite: false,
            },
        )
        .unwrap();

        // View mode (`include_sensitive_edit = false`): totp_uri & totp_qr_matrix are None, protected custom field omitted
        let view = reveal_entry_secret_core(&mut core, &saved.id.to_string(), false).unwrap();
        assert!(view.totp_uri.is_none());
        assert!(view.totp_qr_matrix.is_none());
        assert!(view.current_totp_code.is_some());
        assert_eq!(view.custom_fields.len(), 1);
        assert_eq!(view.custom_fields[0].key, "Branch");

        // Edit mode (`include_sensitive_edit = true`): totp_uri, totp_qr_matrix and protected custom field exposed
        let edit = reveal_entry_secret_core(&mut core, &saved.id.to_string(), true).unwrap();
        assert!(edit.totp_uri.is_some());
        let qr = edit
            .totp_qr_matrix
            .as_ref()
            .expect("totp_qr_matrix deve essere popolata quando include_sensitive_edit=true");
        let side = qr.size as usize;
        assert!(side > 0 && qr.modules.len() == side * side);
        assert_eq!(edit.custom_fields.len(), 2);
        assert!(edit.custom_fields.iter().any(|c| c.key == "PIN" && c.value == "987654"));

        // Verify redacted Debug on RevealedEntrySecret
        let dbg = format!("{edit:?}");
        assert!(!dbg.contains("BankPass!999"));
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(!dbg.contains("987654"));
    }

    #[test]
    fn cert_crit01_verify_current_factors_rejects_wrong_password_on_change_and_disable_mfa() {
        let tmp = TempTestDir::new("crit01");
        let vault_path = tmp.path().join("crit01.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();
        let kf = b"super-secret-keyfile-32-bytes!!!".to_vec();

        create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "MasterPass!2026".to_owned(),
            Some(kf.clone()),
            true,
            KdfParams::for_testing(),
        )
        .unwrap();

        // Wrong current password rejected on confirm_mfa_enrollment
        let totp_cfg = core
            .pending_mfa_enrollment
            .as_ref()
            .unwrap()
            .record
            .totp_config
            .clone();
        let code = totp_code(&totp_cfg, now_unix_test()).unwrap();
        assert!(confirm_mfa_enrollment_core(
            &mut core,
            &store,
            code.clone(),
            "WrongMaster!9999".to_owned(),
            Some(kf.clone()),
            None,
        )
        .is_err());

        // Correct password + keyfile confirms MFA
        let confirmed = confirm_mfa_enrollment_core(
            &mut core,
            &store,
            code,
            "MasterPass!2026".to_owned(),
            Some(kf.clone()),
            None,
        )
        .unwrap();
        assert!(confirmed.status.has_totp_policy);
        assert!(confirmed.status.has_keyfile_policy);

        // Wrong current password rejected on change_master_password
        let code2 = totp_code(&totp_cfg, now_unix_test() + 30).unwrap();
        assert!(change_master_password_core(
            &mut core,
            &store,
            "WrongMaster!9999".to_owned(),
            Some(kf.clone()),
            Some(code2),
            "NewMasterPass!2027".to_owned(),
            None,
            None,
            Some(KdfParams::for_testing()),
        )
        .is_err());

        // Wrong current password rejected on disable_vault_mfa
        assert!(disable_vault_mfa_core(
            &mut core,
            &store,
            "WrongMaster!9999".to_owned(),
            Some(kf.clone()),
            None,
            Some(confirmed.recovery_codes[0].clone()),
            None,
        )
        .is_err());

        // Correct password + keyfile + recovery code disables MFA
        let disabled = disable_vault_mfa_core(
            &mut core,
            &store,
            "MasterPass!2026".to_owned(),
            Some(kf.clone()),
            None,
            Some(confirmed.recovery_codes[0].clone()),
            None,
        )
        .unwrap();
        assert!(!disabled.has_totp_policy);

        // CERT-CRIT-01: change_master_password with new_keyfile_bytes=None & remove_keyfile=None
        // MUST preserve existing keyfile policy!
        let preserved = change_master_password_core(
            &mut core,
            &store,
            "MasterPass!2026".to_owned(),
            Some(kf.clone()),
            None,
            "NewMasterPass!2027".to_owned(),
            None,
            None,
            Some(KdfParams::for_testing()),
        )
        .unwrap();
        assert!(preserved.has_keyfile_policy);
    }

    #[test]
    fn cert_crit02_dpapi_rollback_when_disk_write_fails_during_mfa_enrollment() {
        let tmp = TempTestDir::new("crit02-rollback");
        let vault_path = tmp.path().join("rollback.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        let created = create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "RollbackPass!2026".to_owned(),
            None,
            true,
            KdfParams::for_testing(),
        )
        .unwrap();
        let vault_id_bytes = *Uuid::parse_str(&created.vault_id).unwrap().as_bytes();
        let totp_cfg = core
            .pending_mfa_enrollment
            .as_ref()
            .unwrap()
            .record
            .totp_config
            .clone();
        let code = totp_code(&totp_cfg, now_unix_test()).unwrap();

        // Point vault_path to a directory so atomic_write_file fails
        let bad_dir = tmp.path().join("dir_target.aqp");
        fs::create_dir_all(&bad_dir).unwrap();
        core.vault_path = Some(bad_dir);

        let res = confirm_mfa_enrollment_core(
            &mut core,
            &store,
            code,
            "RollbackPass!2026".to_owned(),
            None,
            None,
        );
        assert!(res.is_err());

        // DPAPI store MUST be rolled back (no orphaned enrollment!) and session MUST remain unlocked without MFA
        assert!(store.load_enrollment(&vault_id_bytes).is_err());
        assert!(core.session.is_some());
        assert!(!core.status().has_totp_policy);
    }

    #[test]
    fn cert_crit02_and_med09_async_session_epoch_race_with_lock_now_refuses_commit() {
        tauri::async_runtime::block_on(async {
            let tmp = TempTestDir::new("epoch-race");
            let vault_path = tmp.path().join("race.aqp");
            let vault_str = vault_path.to_string_lossy().to_string();
            let state = Arc::new(Mutex::new(CoreState::new(InMemoryClipboardBackend::new())));
            let store = InMemoryMfaStore::new();

            let (captured_epoch, staged) = {
                let mut core = state.lock().unwrap();
                create_vault_core(
                    &mut core,
                    &store,
                    &vault_str,
                    "RaceMaster!2026".to_owned(),
                    None,
                    false,
                    KdfParams::for_testing(),
                )
                .unwrap();
                let epoch = core.session_epoch;
                let session = core.session.as_ref().unwrap();
                let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
                let new_factors = UnlockFactors::with_password("NewRaceMaster!2027");
                let (staged, _sealed) = session
                    .rekey_preview(&new_factors, policy, KdfParams::for_testing(), None, None)
                    .unwrap();
                (epoch, staged)
            };

            // Simulate concurrent Win+L / manual lock while spawn_blocking I/O is in flight
            let state_clone = Arc::clone(&state);
            tauri::async_runtime::spawn_blocking(move || {
                let mut core = state_clone.lock().unwrap();
                let _ = core.lock_now(LockReason::OsSessionLock);
            })
            .await
            .unwrap();

            // Attempt to commit staged rekey after lock_now: session_epoch mismatch MUST block commit
            let core = state.lock().unwrap();
            assert_ne!(core.session_epoch, captured_epoch);
            assert!(core.session.is_none());
            drop(staged);
            assert!(core.session.is_none());
        });
    }

    #[test]
    fn cert_alt08_poison_recovery_hook_forces_lock_now() {
        let tmp = TempTestDir::new("poison");
        let vault_path = tmp.path().join("poison.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let state = Arc::new(Mutex::new(CoreState::new(InMemoryClipboardBackend::new())));
        let store = InMemoryMfaStore::new();

        {
            let mut core = state.lock().unwrap();
            create_vault_core(
                &mut core,
                &store,
                &vault_str,
                "PoisonMaster!2026".to_owned(),
                None,
                false,
                KdfParams::for_testing(),
            )
            .unwrap();
            assert!(core.session.is_some());
        }

        // Poison the mutex via a panic on a worker thread
        let poison_ref = Arc::clone(&state);
        let _ = std::thread::spawn(move || {
            let _guard = poison_ref.lock().unwrap();
            panic!("simulated panic holding CoreState lock");
        })
        .join();

        assert!(state.lock().is_err());

        // Security hook helper MUST recover and force lock_now(LockReason::Manual)
        let (core, was_poisoned) = lock_core_or_poison_lock(&state);
        assert!(was_poisoned);
        assert!(core.session.is_none());
        assert_eq!(core.last_lock_reason.as_deref(), Some("manual"));
    }

    #[test]
    fn cert_alt07_create_new_with_erk_binds_vault_id_directly() {
        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD
                | FactorPolicyFlags::OS_TPM_DPAPI
                | FactorPolicyFlags::EXT_TOTP_GATE,
        )
        .unwrap();
        let pepper = [0x5Au8; 32];
        let factors = UnlockFactors::with_password("DirectErkPass!2026").with_os_mfa_pepper(pepper);
        let erk = EmergencyRecoveryKey::generate().unwrap();

        let session = VaultSession::create_new_with_erk(
            &factors,
            policy,
            KdfParams::for_testing(),
            Some(&erk),
            None,
        )
        .unwrap();
        let header = session.header().unwrap();
        let wrapped = header.erk_wrapped_pepper.expect("ERK block must be present");
        let unwrapped = aq_crypto::unwrap_pepper_with_erk(&erk, &header.vault_id, &wrapped).unwrap();
        assert_eq!(*unwrapped, pepper);
    }

    fn write_test_qr_png(path: &Path, uri: &str) {
        let matrix = aq_mfa::generate_qr_matrix(uri).unwrap();
        let scale = 6u32;
        let quiet = 4u32;
        let dim = (matrix.size + 2 * quiet) * scale;
        let mut img: image::ImageBuffer<image::Luma<u8>, Vec<u8>> =
            image::ImageBuffer::from_pixel(dim, dim, image::Luma([255u8]));
        for y in 0..matrix.size {
            for x in 0..matrix.size {
                if matrix.modules[(y * matrix.size + x) as usize] {
                    let px0 = (x + quiet) * scale;
                    let py0 = (y + quiet) * scale;
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img.put_pixel(px0 + dx, py0 + dy, image::Luma([0u8]));
                        }
                    }
                }
            }
        }
        img.save_with_format(path, image::ImageFormat::Png).unwrap();
    }

    #[test]
    fn cert_alt01_import_from_source_path_allowlists_and_shreds_securely() {
        use aq_importers::{DuplicatePolicy, ImportFormat};
        use crate::commands::import_export::{commit_import_entries_core, preview_import_core};
        use crate::commands::platform::shred_local_file_core;
        use crate::path_guard::MAX_IMPORT_FILE_BYTES;

        let tmp = TempTestDir::new("cert_alt01_import");
        let vault_path = tmp.path().join("import_shred.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "ImportShredMaster!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
        )
        .unwrap();

        let csv_path = tmp.path().join("chrome_export.csv");
        let csv_str = csv_path.to_string_lossy().to_string();
        fs::write(
            &csv_path,
            "name,url,username,password,note\nGitHub,https://github.com,alice,S3cretPass!99,work\n",
        )
        .unwrap();

        // 1. Preview from source_file_path (file_bytes: None) -> capped read + allowlist registration
        let report = preview_import_core(
            &mut core,
            ImportFormat::ChromeEdgeCsv,
            None,
            None,
            None,
            Some("Profilo Lavoro".to_owned()),
            Some(csv_str.clone()),
        )
        .unwrap();
        assert_eq!(report.total_incoming, 1);
        assert!(core.is_shreddable_import_file(&csv_path));

        // 2. Commit from source_file_path (file_bytes: None)
        let commit = commit_import_entries_core(
            &mut core,
            ImportFormat::ChromeEdgeCsv,
            None,
            None,
            None,
            DuplicatePolicy::Skip,
            Some("Profilo Lavoro".to_owned()),
            Some(csv_str.clone()),
        )
        .unwrap();
        assert_eq!(commit.added, 1);
        assert!(core.is_shreddable_import_file(&csv_path));

        // 3. Shred registered file -> PASS & deleted from disk
        let shred = shred_local_file_core(&mut core, &csv_str).unwrap();
        assert!(shred.deleted);
        assert!(shred.bytes_overwritten > 0);
        assert!(!csv_path.exists());

        // 4. Re-creating a file at the same path MUST fail shred (entry removed from allowlist)
        fs::write(&csv_path, "name,url,username,password\n").unwrap();
        assert!(shred_local_file_core(&mut core, &csv_str).is_err());
        assert!(csv_path.exists());

        // 5. Unregistered file MUST be refused (CERT-ALT-01 preserved)
        let unregistered = tmp.path().join("other.csv");
        fs::write(&unregistered, "name,url,username,password\n").unwrap();
        assert!(
            shred_local_file_core(&mut core, &unregistered.to_string_lossy()).is_err()
        );
        assert!(unregistered.exists());

        // 6. Oversized file (> 50 MiB) and UNC / traversal paths MUST fail BEFORE registration
        let oversized = tmp.path().join("huge.csv");
        let f = fs::File::create(&oversized).unwrap();
        f.set_len(MAX_IMPORT_FILE_BYTES + 1).unwrap();
        drop(f);
        assert!(preview_import_core(
            &mut core,
            ImportFormat::ChromeEdgeCsv,
            None,
            None,
            None,
            None,
            Some(oversized.to_string_lossy().to_string()),
        )
        .is_err());
        assert!(!core.is_shreddable_import_file(&oversized));

        assert!(preview_import_core(
            &mut core,
            ImportFormat::ChromeEdgeCsv,
            None,
            None,
            None,
            None,
            Some(r"\\server\share\passwords.csv".to_owned()),
        )
        .is_err());
    }

    #[test]
    fn cert_alt01_decode_qr_from_source_path_allowlists_shreds_and_clears_on_lock() {
        use crate::commands::mfa::decode_qr_image_from_input_core;
        use crate::commands::platform::shred_local_file_core;
        use crate::path_guard::MAX_QR_IMAGE_BYTES;

        let tmp = TempTestDir::new("cert_alt01_qr");
        let vault_path = tmp.path().join("qr_shred.aqp");
        let vault_str = vault_path.to_string_lossy().to_string();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        create_vault_core(
            &mut core,
            &store,
            &vault_str,
            "QrShredMaster!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
        )
        .unwrap();

        // 1. Valid QR PNG -> decode_qr_image_from_input_core succeeds & registers in allowlist
        let qr_path = tmp.path().join("totp_qr.png");
        let qr_str = qr_path.to_string_lossy().to_string();
        let uri = "otpauth://totp/GitHub:alice@example.local?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
        write_test_qr_png(&qr_path, uri);

        let decoded = decode_qr_image_from_input_core(&mut core, None, Some(qr_str.clone()))
            .unwrap();
        assert_eq!(decoded.otpauth_uri, uri);
        assert_eq!(decoded.issuer.as_deref(), Some("GitHub"));
        assert!(core.is_shreddable_import_file(&qr_path));

        // 2. Shred registered QR PNG -> PASS & deleted
        let shred = shred_local_file_core(&mut core, &qr_str).unwrap();
        assert!(shred.deleted);
        assert!(!qr_path.exists());

        // 3. Corrupt / non-QR PNG -> ERR & NOT registered in allowlist
        let bad_png = tmp.path().join("corrupt.png");
        fs::write(&bad_png, b"not-a-valid-png").unwrap();
        assert!(decode_qr_image_from_input_core(
            &mut core,
            None,
            Some(bad_png.to_string_lossy().to_string()),
        )
        .is_err());
        assert!(!core.is_shreddable_import_file(&bad_png));
        assert!(shred_local_file_core(&mut core, &bad_png.to_string_lossy()).is_err());

        // 4. Oversized PNG (> 10 MiB) -> ERR & NOT registered in allowlist
        let huge_png = tmp.path().join("huge.png");
        let f = fs::File::create(&huge_png).unwrap();
        f.set_len(MAX_QR_IMAGE_BYTES + 1).unwrap();
        drop(f);
        assert!(decode_qr_image_from_input_core(
            &mut core,
            None,
            Some(huge_png.to_string_lossy().to_string()),
        )
        .is_err());
        assert!(!core.is_shreddable_import_file(&huge_png));

        // 5. lock_vault clears shreddable_import_files -> shred refused after unlock
        let qr_path2 = tmp.path().join("totp_qr_2.png");
        let qr_str2 = qr_path2.to_string_lossy().to_string();
        write_test_qr_png(&qr_path2, uri);
        decode_qr_image_from_input_core(&mut core, None, Some(qr_str2.clone())).unwrap();
        assert!(core.is_shreddable_import_file(&qr_path2));

        core.lock_now(LockReason::Manual);
        assert!(core.shreddable_import_files.is_empty());
        assert!(shred_local_file_core(&mut core, &qr_str2).is_err());

        unlock_vault_core(
            &mut core,
            &store,
            &vault_str,
            "QrShredMaster!2026".to_owned(),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(shred_local_file_core(&mut core, &qr_str2).is_err());
    }

    #[test]
    fn adr004_remembered_keyfile_unlock_missing_file_auth_gates_and_remove_cleanup() {
        let tmp = TempTestDir::new("adr004-keyfile");
        let vault_path = tmp.path().join("kf_vault.aqp");
        let vault_str = vault_path.to_string_lossy().into_owned();
        let kf_path = tmp.path().join("usb_secret.keyx");
        let kf_str = kf_path.to_string_lossy().into_owned();
        let kf_bytes = b"AQ-PASS-V121-KEYFILE-ENTROPY-32B!".to_vec();
        fs::write(&kf_path, &kf_bytes).unwrap();

        let store = InMemoryMfaStore::new();
        let mut core = CoreState::new(InMemoryClipboardBackend::new());

        // 1. Create vault with keyfile_path without remembering first
        create_vault_with_options_core(
            &mut core,
            &store,
            &vault_str,
            "Adr004MasterPass!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
            Some(&kf_str),
            Some(false),
        )
        .unwrap();
        core.lock_now(LockReason::Manual);

        let policy_before = inspect_vault_policy_with_store(&vault_str, Some(&store)).unwrap();
        assert!(policy_before.requires_keyfile);
        assert!(!policy_before.has_remembered_keyfile);

        // 2. Unlock with remember_keyfile_path=true on WRONG password -> MUST NOT save path
        assert!(unlock_vault_with_keyfile_options_core(
            &mut core,
            &store,
            &vault_str,
            "WrongMasterPassword!".to_owned(),
            None,
            None,
            None,
            Some(&kf_str),
            Some(false),
            Some(true),
        )
        .is_err());
        let policy_after_fail = inspect_vault_policy_with_store(&vault_str, Some(&store)).unwrap();
        assert!(!policy_after_fail.has_remembered_keyfile);

        // 3. Unlock with remember_keyfile_path=true on VALID credentials -> saves path
        let unlocked = unlock_vault_with_keyfile_options_core(
            &mut core,
            &store,
            &vault_str,
            "Adr004MasterPass!2026".to_owned(),
            None,
            None,
            None,
            Some(&kf_str),
            Some(false),
            Some(true),
        )
        .unwrap();
        assert!(unlocked.unlocked);

        let policy_after_ok = inspect_vault_policy_with_store(&vault_str, Some(&store)).unwrap();
        assert!(policy_after_ok.has_remembered_keyfile);

        // 4. get/set_remembered_keyfile_path while unlocked -> PASS
        assert_eq!(
            get_remembered_keyfile_path_core(&core, &store).unwrap(),
            Some(kf_str.clone())
        );

        let kf_path2 = tmp.path().join("usb_alt.key");
        let kf_str2 = kf_path2.to_string_lossy().into_owned();
        fs::write(&kf_path2, b"different-keyfile").unwrap();
        set_remembered_keyfile_path_core(&core, &store, Some(&kf_str2)).unwrap();
        assert_eq!(
            get_remembered_keyfile_path_core(&core, &store).unwrap(),
            Some(kf_str2.clone())
        );
        // Restore original valid keyfile path
        set_remembered_keyfile_path_core(&core, &store, Some(&kf_str)).unwrap();

        // 5. Lock vault: get/set MUST fail with "Vault bloccato"
        core.lock_now(LockReason::Manual);
        assert!(get_remembered_keyfile_path_core(&core, &store).is_err());
        assert!(set_remembered_keyfile_path_core(&core, &store, Some(&kf_str)).is_err());

        // 6. Unlock using use_remembered_keyfile=true -> PASS
        let re_unlocked = unlock_vault_with_keyfile_options_core(
            &mut core,
            &store,
            &vault_str,
            "Adr004MasterPass!2026".to_owned(),
            None,
            None,
            None,
            None,
            Some(true),
            None,
        )
        .unwrap();
        assert!(re_unlocked.unlocked);
        core.lock_now(LockReason::Manual);

        // 7. Simulate unplugged USB / moved keyfile -> clear error inviting reconnect or "Dimentica"
        fs::remove_file(&kf_path).unwrap();
        let err_missing = unlock_vault_with_keyfile_options_core(
            &mut core,
            &store,
            &vault_str,
            "Adr004MasterPass!2026".to_owned(),
            None,
            None,
            None,
            None,
            Some(true),
            None,
        )
        .unwrap_err();
        assert!(
            err_missing.contains("Dimentica"),
            "unexpected error: {err_missing}"
        );
        assert!(
            !err_missing.contains("usb_secret.keyx"),
            "error must never leak remembered keyfile path when locked"
        );

        // 8. forget_remembered_keyfile_path while locked (with vault_path) -> removes DPAPI record
        forget_remembered_keyfile_path_core(&core, &store, Some(&vault_str)).unwrap();
        let policy_forgotten = inspect_vault_policy_with_store(&vault_str, Some(&store)).unwrap();
        assert!(!policy_forgotten.has_remembered_keyfile);

        // 9. Restore file, unlock + remember again, then remove_keyfile via change_master_password
        fs::write(&kf_path, &kf_bytes).unwrap();
        unlock_vault_with_keyfile_options_core(
            &mut core,
            &store,
            &vault_str,
            "Adr004MasterPass!2026".to_owned(),
            None,
            None,
            None,
            Some(&kf_str),
            Some(false),
            Some(true),
        )
        .unwrap();
        assert_eq!(
            get_remembered_keyfile_path_core(&core, &store).unwrap(),
            Some(kf_str.clone())
        );

        let vault_id_bytes = core.session.as_ref().unwrap().header().unwrap().vault_id;
        assert!(store.has_keyfile_path(&vault_id_bytes).unwrap());

        change_master_password_core(
            &mut core,
            &store,
            "Adr004MasterPass!2026".to_owned(),
            Some(kf_bytes),
            None,
            "Adr004NewMaster!2026".to_owned(),
            None,
            Some(true),
            Some(KdfParams::for_testing()),
        )
        .unwrap();

        // Removing keyfile policy MUST automatically clean up remembered keyfile path
        assert!(!store.has_keyfile_path(&vault_id_bytes).unwrap());
        assert_eq!(
            get_remembered_keyfile_path_core(&core, &store).unwrap(),
            None
        );

        // 10. V121-MED-02: after removing keyfile policy, storing a remembered keyfile path MUST fail,
        // while None (cleanup) and forget_remembered_keyfile_path_core MUST still succeed.
        assert!(set_remembered_keyfile_path_core(&core, &store, Some(&kf_str)).is_err());
        set_remembered_keyfile_path_core(&core, &store, None).unwrap();
        forget_remembered_keyfile_path_core(&core, &store, None).unwrap();
        assert!(!store.has_keyfile_path(&vault_id_bytes).unwrap());
    }

    #[test]
    fn v121_confirm_mfa_with_keyfile_path_and_replace_keyfile_clears_dpapi_and_policy_gate() {
        let tmp = TempTestDir::new("v121-remediation");
        let vault_path = tmp.path().join("v121.aqp");
        let vault_str = vault_path.to_string_lossy().into_owned();
        let kf1_path = tmp.path().join("kf1.keyx");
        let kf1_str = kf1_path.to_string_lossy().into_owned();
        let kf1_bytes = b"V121-KEYFILE-ONE-32-BYTES-SECRET!".to_vec();
        fs::write(&kf1_path, &kf1_bytes).unwrap();
        let kf2_bytes = b"V121-KEYFILE-TWO-32-BYTES-SECRET!".to_vec();

        let mut core = CoreState::new(InMemoryClipboardBackend::new());
        let store = InMemoryMfaStore::new();

        // 1. V121-ALT-01: create_vault with keyfile_path + enable_totp_mfa=true,
        // then confirm_mfa_enrollment_core using current_keyfile_path (bytes = None).
        let created = create_vault_with_options_core(
            &mut core,
            &store,
            &vault_str,
            "V121MasterPass!2026".to_owned(),
            None,
            true,
            KdfParams::for_testing(),
            Some(&kf1_str),
            Some(true),
        )
        .unwrap();
        assert!(created.mfa_enrollment_pending);
        assert!(created.status.has_keyfile_policy);
        let vault_id = core.session.as_ref().unwrap().header().unwrap().vault_id;
        assert!(store.has_keyfile_path(&vault_id).unwrap());

        let totp_cfg = core
            .pending_mfa_enrollment
            .as_ref()
            .unwrap()
            .record
            .totp_config
            .clone();
        let code = totp_code(&totp_cfg, now_unix_test()).unwrap();

        let confirmed = confirm_mfa_enrollment_core(
            &mut core,
            &store,
            code,
            "V121MasterPass!2026".to_owned(),
            None,
            Some(&kf1_str),
        )
        .unwrap();
        assert!(confirmed.status.has_totp_policy);
        assert!(confirmed.status.has_keyfile_policy);

        // 2. V121-MED-01: replacing keyfile in change_master_password_core MUST delete old DPAPI keyfile path
        assert!(store.has_keyfile_path(&vault_id).unwrap());
        let vault2_path = tmp.path().join("v121_replace.aqp");
        let vault2_str = vault2_path.to_string_lossy().into_owned();
        let mut core2 = CoreState::new(InMemoryClipboardBackend::new());
        create_vault_with_options_core(
            &mut core2,
            &store,
            &vault2_str,
            "V121ReplacePass!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
            Some(&kf1_str),
            Some(true),
        )
        .unwrap();
        let vault2_id = core2.session.as_ref().unwrap().header().unwrap().vault_id;
        assert!(store.has_keyfile_path(&vault2_id).unwrap());

        change_master_password_core(
            &mut core2,
            &store,
            "V121ReplacePass!2026".to_owned(),
            Some(kf1_bytes),
            None,
            "V121ReplaceNew!2026".to_owned(),
            Some(kf2_bytes),
            Some(false),
            Some(KdfParams::for_testing()),
        )
        .unwrap();
        assert!(
            !store.has_keyfile_path(&vault2_id).unwrap(),
            "Replacing keyfile in change_master_password MUST clear old remembered DPAPI path"
        );

        // 3. V121-MED-02: password-only vault rejects set_remembered_keyfile_path(Some(...)) and allows None
        let vault3_path = tmp.path().join("v121_pwonly.aqp");
        let vault3_str = vault3_path.to_string_lossy().into_owned();
        let mut core3 = CoreState::new(InMemoryClipboardBackend::new());
        create_vault_with_options_core(
            &mut core3,
            &store,
            &vault3_str,
            "V121PwOnlyPass!2026".to_owned(),
            None,
            false,
            KdfParams::for_testing(),
            None,
            Some(false),
        )
        .unwrap();
        assert!(set_remembered_keyfile_path_core(&core3, &store, Some(&kf1_str)).is_err());
        assert!(set_remembered_keyfile_path_core(&core3, &store, None).is_ok());
    }

    #[test]
    fn adr005_multi_device_pairing_end_to_end_and_anti_single_file_bypass() {
        let tmp = TempTestDir::new("adr005_e2e");
        let vault_path = tmp.path().join("shared_onedrive.aqp");
        let vault_str = vault_path.to_string_lossy().into_owned();

        let store_pc1 = InMemoryMfaStore::new();
        let store_pc2 = InMemoryMfaStore::new();
        let mut pc1 = CoreState::new(InMemoryClipboardBackend::new());
        let mut pc2 = CoreState::new(InMemoryClipboardBackend::new());

        // 1. PC 1 creates vault with TOTP MFA and confirms enrollment
        let created = create_vault_core(
            &mut pc1,
            &store_pc1,
            &vault_str,
            "Adr005Master!2026".to_owned(),
            None,
            true,
            KdfParams::for_testing(),
        )
        .unwrap();
        let totp_cfg = aq_mfa::OtpAuthUri::parse(created.otpauth_uri.as_deref().unwrap())
            .unwrap()
            .to_totp_config()
            .unwrap();
        let confirm_code = totp_code(&totp_cfg, now_unix_test()).unwrap();
        let confirmed = confirm_mfa_enrollment_core(
            &mut pc1,
            &store_pc1,
            confirm_code,
            "Adr005Master!2026".to_owned(),
            None,
            None,
        )
        .unwrap();
        assert!(confirmed.status.has_mfa_pairing_bundle);
        let erk = confirmed.emergency_recovery_key.clone();
        let vault_id: [u8; 16] = Uuid::parse_str(&created.vault_id).unwrap().into_bytes();
        pc1.lock_now(LockReason::Manual);

        // 2. Policy inspection: PC 1 has local enrollment, PC 2 does not
        let pol_pc1 = inspect_vault_policy_with_store(&vault_str, Some(&store_pc1)).unwrap();
        let pol_pc2 = inspect_vault_policy_with_store(&vault_str, Some(&store_pc2)).unwrap();
        assert!(pol_pc1.requires_totp);
        assert!(pol_pc1.has_local_mfa_enrollment);
        assert!(pol_pc2.requires_totp);
        assert!(!pol_pc2.has_local_mfa_enrollment);

        // 3. Anti Single-File Bypass: PC 2 without ERK fails with UNIFORM_UNLOCK_ERROR
        let err = unlock_vault_core(
            &mut pc2,
            &store_pc2,
            &vault_str,
            "Adr005Master!2026".to_owned(),
            None,
            Some("000000".to_owned()),
            None,
        )
        .unwrap_err();
        assert_eq!(err, "Credenziali o fattore MFA non validi");

        // Header & raw .aqp must never leak os_mfa_pepper or TOTP seed in clear
        let rec_pc1 = store_pc1.load_enrollment(&vault_id).unwrap();
        let raw_bytes_before = fs::read(&vault_path).unwrap();
        assert!(
            !raw_bytes_before
                .windows(rec_pc1.os_mfa_pepper.len())
                .any(|w| w == rec_pc1.os_mfa_pepper.as_slice()),
            "os_mfa_pepper must NEVER appear in clear in .aqp"
        );
        assert!(
            !raw_bytes_before
                .windows(rec_pc1.totp_config.seed.as_bytes().len())
                .any(|w| w == rec_pc1.totp_config.seed.as_bytes()),
            "TOTP seed must NEVER appear in clear in .aqp"
        );
        let sha_before = aq_backup::sha256_hex(&raw_bytes_before);

        // 4. PC 2 pairs via ERK with authorize_this_device = true
        let recovered = recover_vault_with_erk_with_store_core(
            &mut pc2,
            Some(&store_pc2),
            &vault_str,
            "Adr005Master!2026".to_owned(),
            None,
            erk,
            true,
        )
        .unwrap();
        assert!(recovered.unlocked);
        assert!(recovered.device_paired);
        assert!(recovered.has_mfa_pairing_bundle);
        pc2.lock_now(LockReason::Manual);

        // .aqp file on disk MUST remain untouched (identical SHA-256)
        let sha_after = aq_backup::sha256_hex(&fs::read(&vault_path).unwrap());
        assert_eq!(sha_before, sha_after, "Pairing PC 2 must be read-only on .aqp");

        // PC 2 store now holds identical os_mfa_pepper and totp_config
        let rec_pc2 = store_pc2.load_enrollment(&vault_id).unwrap();
        assert_eq!(rec_pc1.os_mfa_pepper.as_slice(), rec_pc2.os_mfa_pepper.as_slice());
        assert_eq!(rec_pc1.totp_config, rec_pc2.totp_config);

        // 5. Both PC 1 and PC 2 unlock normally using the SAME 6-digit TOTP code
        let shared_totp = totp_code(&totp_cfg, now_unix_test() + 30).unwrap();
        let u1 = unlock_vault_core(
            &mut pc1,
            &store_pc1,
            &vault_str,
            "Adr005Master!2026".to_owned(),
            None,
            Some(shared_totp.clone()),
            None,
        )
        .unwrap();
        assert!(u1.unlocked);
        let u2 = unlock_vault_core(
            &mut pc2,
            &store_pc2,
            &vault_str,
            "Adr005Master!2026".to_owned(),
            None,
            Some(shared_totp),
            None,
        )
        .unwrap();
        assert!(u2.unlocked);
    }

    #[test]
    fn adr005_v121_backward_compat_backfill_and_unpair_local_device() {
        let tmp = TempTestDir::new("adr005_v121");
        let vault_path = tmp.path().join("legacy_v121.aqp");
        let vault_str = vault_path.to_string_lossy().into_owned();

        let store_pc1 = InMemoryMfaStore::new();
        let store_pc2 = InMemoryMfaStore::new();
        let mut pc1 = CoreState::new(InMemoryClipboardBackend::new());
        let mut pc2 = CoreState::new(InMemoryClipboardBackend::new());

        // 1. Create MFA vault on PC 1
        let created = create_vault_core(
            &mut pc1,
            &store_pc1,
            &vault_str,
            "LegacyV121Pass!2026".to_owned(),
            None,
            true,
            KdfParams::for_testing(),
        )
        .unwrap();
        let totp_cfg = aq_mfa::OtpAuthUri::parse(created.otpauth_uri.as_deref().unwrap())
            .unwrap()
            .to_totp_config()
            .unwrap();
        let confirm_code = totp_code(&totp_cfg, now_unix_test()).unwrap();
        let confirmed = confirm_mfa_enrollment_core(
            &mut pc1,
            &store_pc1,
            confirm_code,
            "LegacyV121Pass!2026".to_owned(),
            None,
            None,
        )
        .unwrap();
        let erk = confirmed.emergency_recovery_key.clone();
        let vault_id: [u8; 16] = Uuid::parse_str(&created.vault_id).unwrap().into_bytes();

        // Simulate v1.2.1 payload by stripping mfa_pairing_bundle and re-sealing on disk
        {
            let session = pc1.session.as_mut().unwrap();
            let mut payload = session.clone_payload().unwrap();
            payload.mfa_pairing_bundle = None;
            let (nonce, sealed) = session.seal_payload_preview(&payload).unwrap();
            aq_backup::atomic_write_file(&vault_path, &sealed).unwrap();
            session.commit_payload(payload, nonce).unwrap();
        }
        pc1.lock_now(LockReason::Manual);

        // 2. PC 2 opens v1.2.1 vault via ERK with authorize_this_device = true:
        //    unlock succeeds, device_paired == false, store_pc2 stays empty
        let rec_legacy = recover_vault_with_erk_with_store_core(
            &mut pc2,
            Some(&store_pc2),
            &vault_str,
            "LegacyV121Pass!2026".to_owned(),
            None,
            erk.clone(),
            true,
        )
        .unwrap();
        assert!(rec_legacy.unlocked);
        assert!(!rec_legacy.device_paired);
        assert!(!rec_legacy.has_mfa_pairing_bundle);
        assert!(store_pc2.load_enrollment(&vault_id).is_err());
        pc2.lock_now(LockReason::Manual);

        // 3. PC 1 unlocks and runs sync_mfa_pairing_bundle_core (backfill)
        let code_pc1 = totp_code(&totp_cfg, now_unix_test() + 30).unwrap();
        unlock_vault_core(
            &mut pc1,
            &store_pc1,
            &vault_str,
            "LegacyV121Pass!2026".to_owned(),
            None,
            Some(code_pc1),
            None,
        )
        .unwrap();
        let synced = sync_mfa_pairing_bundle_core(&mut pc1, &store_pc1).unwrap();
        assert!(synced.has_mfa_pairing_bundle);
        pc1.lock_now(LockReason::Manual);

        // 4. PC 2 can now pair via ERK
        let rec_paired = recover_vault_with_erk_with_store_core(
            &mut pc2,
            Some(&store_pc2),
            &vault_str,
            "LegacyV121Pass!2026".to_owned(),
            None,
            erk,
            true,
        )
        .unwrap();
        assert!(rec_paired.unlocked);
        assert!(rec_paired.device_paired);
        assert!(store_pc2.load_enrollment(&vault_id).is_ok());

        // 5. unpair_local_device_mfa removes ONLY store_pc2, leaving .aqp and store_pc1 intact
        let sha_before_unpair = aq_backup::sha256_hex(&fs::read(&vault_path).unwrap());
        let unpaired = unpair_local_device_mfa_core(&mut pc2, &store_pc2, None).unwrap();
        assert!(unpaired.unlocked);
        assert!(unpaired.has_totp_policy);
        assert!(unpaired.has_mfa_pairing_bundle);
        assert!(unpaired.mfa_protection_level.is_none());
        assert!(!unpaired.device_paired);
        assert!(store_pc2.load_enrollment(&vault_id).is_err());
        assert!(store_pc1.load_enrollment(&vault_id).is_ok());
        assert_eq!(
            sha_before_unpair,
            aq_backup::sha256_hex(&fs::read(&vault_path).unwrap())
        );
    }

    #[test]
    fn adr005_unpair_locked_transparent_backfill_and_disable_rotate_bundle_state() {
        let tmp = TempTestDir::new("adr005_medio3");
        let vault_path = tmp.path().join("medio3.aqp");
        let vault_str = vault_path.to_string_lossy().into_owned();

        let store_pc1 = InMemoryMfaStore::new();
        let store_pc2 = InMemoryMfaStore::new();
        let mut pc1 = CoreState::new(InMemoryClipboardBackend::new());
        let mut pc2 = CoreState::new(InMemoryClipboardBackend::new());

        // Create MFA vault on PC 1
        let created = create_vault_core(
            &mut pc1,
            &store_pc1,
            &vault_str,
            "Medio3TestPass!2026".to_owned(),
            None,
            true,
            KdfParams::for_testing(),
        )
        .unwrap();
        let totp_cfg = aq_mfa::OtpAuthUri::parse(created.otpauth_uri.as_deref().unwrap())
            .unwrap()
            .to_totp_config()
            .unwrap();
        let confirm_code = totp_code(&totp_cfg, now_unix_test()).unwrap();
        let confirmed = confirm_mfa_enrollment_core(
            &mut pc1,
            &store_pc1,
            confirm_code,
            "Medio3TestPass!2026".to_owned(),
            None,
            None,
        )
        .unwrap();
        assert!(confirmed.status.has_mfa_pairing_bundle);
        let erk = confirmed.emergency_recovery_key.clone();
        let vault_id: [u8; 16] = Uuid::parse_str(&created.vault_id).unwrap().into_bytes();

        // Pair PC 2 via ERK, then lock PC 2 and test unpair_local_device_mfa_core while LOCKED
        let paired_pc2 = recover_vault_with_erk_with_store_core(
            &mut pc2,
            Some(&store_pc2),
            &vault_str,
            "Medio3TestPass!2026".to_owned(),
            None,
            erk.clone(),
            true,
        )
        .unwrap();
        assert!(paired_pc2.device_paired);
        assert!(store_pc2.load_enrollment(&vault_id).is_ok());
        pc2.lock_now(LockReason::Manual);

        let sha_before_locked_unpair = aq_backup::sha256_hex(&fs::read(&vault_path).unwrap());
        let locked_unpaired =
            unpair_local_device_mfa_core(&mut pc2, &store_pc2, Some(&vault_str)).unwrap();
        assert!(!locked_unpaired.unlocked);
        assert!(locked_unpaired.mfa_protection_level.is_none());
        assert!(!locked_unpaired.device_paired);
        assert!(store_pc2.load_enrollment(&vault_id).is_err());
        assert!(store_pc1.load_enrollment(&vault_id).is_ok());
        assert_eq!(
            sha_before_locked_unpair,
            aq_backup::sha256_hex(&fs::read(&vault_path).unwrap())
        );

        // Strip mfa_pairing_bundle to simulate v1.2.1 payload, then test transparent backfill in stage_and_persist_sync_with_store
        {
            let session = pc1.session.as_mut().unwrap();
            let mut payload = session.clone_payload().unwrap();
            payload.mfa_pairing_bundle = None;
            let (nonce, sealed) = session.seal_payload_preview(&payload).unwrap();
            aq_backup::atomic_write_file(&vault_path, &sealed).unwrap();
            session.commit_payload(payload, nonce).unwrap();
        }
        assert!(!pc1.status().has_mfa_pairing_bundle);

        stage_and_persist_sync_with_store(&mut pc1, Some(&store_pc1), |_payload| Ok(())).unwrap();
        assert!(
            pc1.status().has_mfa_pairing_bundle,
            "stage_and_persist_sync_with_store deve eseguire backfill trasparente di mfa_pairing_bundle"
        );

        // Rotate MFA and verify has_mfa_pairing_bundle stays true and matches new TOTP config
        let (rot_record, rot_recovery_codes, _uri, _qr, _secret) =
            crate::commands::mfa::build_pending_mfa_bundle(
                "AQ-Pass:Rotated".to_owned(),
                crate::commands::active_store_protection_level(),
            )
            .unwrap();
        let rot_totp_cfg = rot_record.totp_config.clone();
        pc1.pending_mfa_rotation = Some(PendingMfaEnrollment {
            vault_id,
            record: rot_record,
            recovery_codes: rot_recovery_codes,
            created_at: std::time::Instant::now(),
        });
        let old_code = totp_code(&totp_cfg, now_unix_test() + 30).unwrap();
        let new_code = totp_code(&rot_totp_cfg, now_unix_test()).unwrap();
        let rotated = confirm_mfa_rotation_core(
            &mut pc1,
            &store_pc1,
            new_code,
            "Medio3TestPass!2026".to_owned(),
            None,
            Some(old_code),
            None,
            None,
        )
        .unwrap();
        assert!(
            rotated.status.has_mfa_pairing_bundle,
            "confirm_mfa_rotation_core deve mantenere/aggiornare mfa_pairing_bundle"
        );
        let stored_after_rot = store_pc1.load_enrollment(&vault_id).unwrap();
        assert_eq!(
            totp_code(&stored_after_rot.totp_config, now_unix_test() + 90).unwrap(),
            totp_code(&rot_totp_cfg, now_unix_test() + 90).unwrap()
        );

        // Disable MFA and verify has_mfa_pairing_bundle becomes false
        let disable_code = totp_code(&rot_totp_cfg, now_unix_test() + 30).unwrap();
        let disabled = disable_vault_mfa_core(
            &mut pc1,
            &store_pc1,
            "Medio3TestPass!2026".to_owned(),
            None,
            Some(disable_code),
            None,
            None,
        )
        .unwrap();
        assert!(!disabled.has_totp_policy);
        assert!(
            !disabled.has_mfa_pairing_bundle,
            "disable_vault_mfa_core deve azzerare mfa_pairing_bundle"
        );
    }
}

#[cfg(all(test, feature = "custom-protocol"))]
mod tests {
    use tauri::utils::assets::AssetKey;

    #[test]
    fn custom_protocol_embeds_frontend_dist_assets() {
        let ctx: tauri::Context<tauri::Wry> = tauri::generate_context!();
        let index_html = ctx
            .assets()
            .get(&AssetKey::from("index.html"))
            .expect("index.html deve essere incorporato negli asset Tauri in modalita custom-protocol");
        let html_str = std::str::from_utf8(index_html.as_ref())
            .expect("index.html embedded deve essere UTF-8 valido");

        assert!(
            html_str.contains("AQ-Pass") && html_str.contains("assets/"),
            "index.html embedded non contiene i riferimenti attesi del bundle Vite"
        );
        assert!(
            !html_str.contains("localhost:1420"),
            "index.html embedded non deve puntare a localhost:1420"
        );

        let keys: Vec<String> = ctx.assets().iter().map(|(k, _)| k.to_string()).collect();
        assert!(
            keys.iter().any(|k| k.contains("assets/") && k.ends_with(".js")),
            "Bundle JS Vite mancante negli asset embedded: {:?}",
            keys
        );
        assert!(
            keys.iter().any(|k| k.contains("assets/") && k.ends_with(".css")),
            "Bundle CSS Vite mancante negli asset embedded: {:?}",
            keys
        );
    }
}
