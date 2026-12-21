//! Encrypted backup, manifest listing, non-destructive restore verification, and atomic restore.

use std::time::Instant;

use aq_backup::{
    create_encrypted_backup, load_and_verify_manifest, restore_backup_to_target,
    verify_backup_restore as backup_verify_restore, BackupConfig, BackupManifest,
    BackupSnapshotEntry,
};
use aq_crypto::UnlockFactors;
use aq_mfa::{MfaError, MfaUnlockGate, PendingMfaConsumption};
use aq_platform::LockReason;
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::{consume_keyfile_bytes, current_unix_secs};
use crate::dto::RestoreVerificationDto;
use crate::path_guard::{validate_local_path, PathPolicy};
use crate::state::{default_mfa_store, AppState};

const UNIFORM_BACKUP_AUTH_ERROR: &str =
    "Verifica backup fallita: credenziali o codice TOTP non validi";

fn format_backup_mfa_lockout(retry_after_secs: u64) -> String {
    format!("Troppi tentativi falliti. Riprova tra {retry_after_secs} secondi.")
}

#[tauri::command]
pub async fn create_backup(
    state: State<'_, AppState>,
    backup_dir: String,
) -> Result<BackupSnapshotEntry, String> {
    let validated_dir = validate_local_path(&backup_dir, PathPolicy::BackupDir)?;

    let (mac_key, sealed) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        core.record_backup_dir(&validated_dir);
        let session = core
            .session
            .as_mut()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let mac_key = session
            .backup_mac_key()
            .map_err(|e| format!("Chiave MAC backup non disponibile: {e}"))?
            .clone();
        let sealed = session
            .seal_to_bytes()
            .map_err(|e| format!("Errore cifratura snapshot: {e}"))?;
        (mac_key, sealed)
    };

    tauri::async_runtime::spawn_blocking(move || {
        let config = BackupConfig::new(validated_dir);
        create_encrypted_backup(&sealed, &mac_key, &config)
            .map_err(|e| format!("Errore creazione backup cifrato: {e}"))
    })
    .await
    .map_err(|e| format!("Errore task backup: {e}"))?
}

#[tauri::command]
pub async fn list_backups(
    state: State<'_, AppState>,
    backup_dir: String,
) -> Result<BackupManifest, String> {
    let validated_dir = validate_local_path(&backup_dir, PathPolicy::BackupDir)?;

    let mac_key = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        core.record_backup_dir(&validated_dir);
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        session
            .backup_mac_key()
            .map_err(|e| format!("Chiave MAC backup non disponibile: {e}"))?
            .clone()
    };

    tauri::async_runtime::spawn_blocking(move || {
        load_and_verify_manifest(&validated_dir, &mac_key)
            .map_err(|e| format!("Errore verifica manifest backup: {e}"))
    })
    .await
    .map_err(|e| format!("Errore task manifest backup: {e}"))?
}

/// Two-phase backup/restore factor preparation (`CERT-ALT-06`):
/// Verifies TOTP against the persistent `CoreState::backup_replay_guard` without mutating
/// primary unlock `last_totp_step`, enforces persisted lockout, and returns uniform anti-oracle errors.
fn prepare_backup_factors_two_phase(
    state: &AppState,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    totp_code: Option<String>,
    vault_id_bytes: &[u8; 16],
    requires_os_pepper: bool,
    now_unix: u64,
) -> Result<(UnlockFactors, Option<u64>), String> {
    let mut pw_guard = Zeroizing::new(master_password);
    let mut kf_guard = consume_keyfile_bytes(keyfile_bytes);

    let mut factors = UnlockFactors::with_password(pw_guard.as_str());
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        factors = factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }

    let mut matched_totp_step: Option<u64> = None;

    if requires_os_pepper {
        let code = totp_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "Inserire il codice TOTP corrente per verificare questo backup MFA".to_owned()
            })?;
        let store = default_mfa_store()?;
        let verify_res = {
            let core = state.lock_core()?;
            MfaUnlockGate::verify_totp_readonly(
                &store,
                &core.backup_replay_guard,
                vault_id_bytes,
                code,
                now_unix,
            )
        };
        match verify_res {
            Ok((pepper, PendingMfaConsumption::TotpStep(step))) => {
                factors = factors.with_os_mfa_pepper(*pepper);
                matched_totp_step = Some(step);
            }
            Ok((pepper, _)) => {
                factors = factors.with_os_mfa_pepper(*pepper);
            }
            Err(MfaError::TemporarilyLocked { retry_after_secs }) => {
                return Err(format_backup_mfa_lockout(retry_after_secs));
            }
            Err(_) => {
                if let Ok(Some(backoff)) =
                    MfaUnlockGate::record_mfa_failure(&store, vault_id_bytes, now_unix)
                {
                    return Err(format_backup_mfa_lockout(backoff));
                }
                return Err(UNIFORM_BACKUP_AUTH_ERROR.to_owned());
            }
        }
    }

    Ok((factors, matched_totp_step))
}

#[tauri::command]
pub async fn verify_backup_restore(
    state: State<'_, AppState>,
    backup_dir: String,
    snapshot_filename: String,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    totp_code: Option<String>,
) -> Result<RestoreVerificationDto, String> {
    let validated_dir = validate_local_path(&backup_dir, PathPolicy::BackupDir)?;
    let now_unix = current_unix_secs()?;

    let (mac_key, vault_id_bytes, requires_os_pepper) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        core.record_backup_dir(&validated_dir);
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let header = session
            .header()
            .map_err(|e| format!("Header vault non disponibile: {e}"))?;
        let mac_key = session
            .backup_mac_key()
            .map_err(|e| format!("Chiave MAC backup non disponibile: {e}"))?
            .clone();
        (
            mac_key,
            header.vault_id,
            header.factor_policy_flags.requires_os_pepper(),
        )
    };

    let (factors, matched_totp_step) = prepare_backup_factors_two_phase(
        &state,
        master_password,
        keyfile_bytes,
        totp_code,
        &vault_id_bytes,
        requires_os_pepper,
        now_unix,
    )?;

    let snap_name = snapshot_filename.trim().to_owned();
    let verify_res = tauri::async_runtime::spawn_blocking(move || {
        backup_verify_restore(&validated_dir, &snap_name, &factors, &mac_key)
    })
    .await
    .map_err(|e| format!("Errore task verifica restore: {e}"))?;

    let report = match verify_res {
        Ok(r) => r,
        Err(_) => {
            if requires_os_pepper {
                if let Ok(store) = default_mfa_store() {
                    if let Ok(Some(backoff)) =
                        MfaUnlockGate::record_mfa_failure(&store, &vault_id_bytes, now_unix)
                    {
                        return Err(format_backup_mfa_lockout(backoff));
                    }
                }
            }
            return Err(UNIFORM_BACKUP_AUTH_ERROR.to_owned());
        }
    };

    if let Some(step) = matched_totp_step {
        let mut core = state.lock_core()?;
        let _ = core
            .backup_replay_guard
            .check_and_record_totp(&vault_id_bytes, step);
    }

    Ok(RestoreVerificationDto {
        snapshot_filename: report.snapshot_filename,
        sha256_hex: report.sha256_hex,
        vault_id: report.vault_id.to_string(),
        format_version: report.format_version,
        schema_version: report.schema_version,
        folder_count: report.folder_count,
        entry_count: report.entry_count,
        verified_at: report.verified_at,
    })
}

/// Atomically restores a verified encrypted backup snapshot onto the active vault (or target `.aqp`),
/// creating an automatic `pre-restore-<ts>.aqp.bak` safety copy and locking the session afterwards.
#[tauri::command]
pub async fn restore_backup(
    state: State<'_, AppState>,
    backup_dir: String,
    snapshot_filename: String,
    target_vault_path: Option<String>,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    totp_code: Option<String>,
) -> Result<RestoreVerificationDto, String> {
    let _io_guard = state.io_write_lock.lock().await;
    let validated_dir = validate_local_path(&backup_dir, PathPolicy::BackupDir)?;
    let now_unix = current_unix_secs()?;

    let (mac_key, vault_id_bytes, requires_os_pepper, active_path) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        core.record_backup_dir(&validated_dir);
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let header = session
            .header()
            .map_err(|e| format!("Header vault non disponibile: {e}"))?;
        let mac_key = session
            .backup_mac_key()
            .map_err(|e| format!("Chiave MAC backup non disponibile: {e}"))?
            .clone();
        (
            mac_key,
            header.vault_id,
            header.factor_policy_flags.requires_os_pepper(),
            core.vault_path.clone(),
        )
    };

    let resolved_target = match target_vault_path {
        Some(raw) if !raw.trim().is_empty() => validate_local_path(&raw, PathPolicy::VaultExisting)
            .or_else(|_| validate_local_path(&raw, PathPolicy::VaultCreate))?,
        _ => active_path.ok_or_else(|| "Nessun percorso vault attivo per il ripristino".to_owned())?,
    };

    let (factors, matched_totp_step) = prepare_backup_factors_two_phase(
        &state,
        master_password,
        keyfile_bytes,
        totp_code,
        &vault_id_bytes,
        requires_os_pepper,
        now_unix,
    )?;

    let snap_name = snapshot_filename.trim().to_owned();
    let restore_res = tauri::async_runtime::spawn_blocking(move || {
        restore_backup_to_target(
            &validated_dir,
            &snap_name,
            &resolved_target,
            &factors,
            &mac_key,
        )
    })
    .await
    .map_err(|e| format!("Errore task ripristino backup: {e}"))?;

    let report = match restore_res {
        Ok(r) => r,
        Err(_) => {
            if requires_os_pepper {
                if let Ok(store) = default_mfa_store() {
                    if let Ok(Some(backoff)) =
                        MfaUnlockGate::record_mfa_failure(&store, &vault_id_bytes, now_unix)
                    {
                        return Err(format_backup_mfa_lockout(backoff));
                    }
                }
            }
            return Err(UNIFORM_BACKUP_AUTH_ERROR.to_owned());
        }
    };

    // Record TOTP step in backup replay guard and lock the in-RAM session so the user
    // cleanly unlocks the newly restored vault
    if let Ok(mut core) = state.lock_core() {
        if let Some(step) = matched_totp_step {
            let _ = core
                .backup_replay_guard
                .check_and_record_totp(&vault_id_bytes, step);
        }
        let _ = core.lock_now(LockReason::Manual);
    }

    Ok(RestoreVerificationDto {
        snapshot_filename: report.snapshot_filename,
        sha256_hex: report.sha256_hex,
        vault_id: report.vault_id.to_string(),
        format_version: report.format_version,
        schema_version: report.schema_version,
        folder_count: report.folder_count,
        entry_count: report.entry_count,
        verified_at: report.verified_at,
    })
}
