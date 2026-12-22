//! Vault MFA 2-step enrollment/disable/rotation & Integrated Offline TOTP Authenticator commands.
//!
//! Implements ADR-002 + Certificazione Super Audit Remediation #2:
//! - `CERT-CRIT-01`: All MFA mutations verify `current_master_password` + `current_keyfile_bytes`
//!   (+ current TOTP/recovery/ERK on disable/rotate) via `VaultSession::verify_current_factors`.
//! - `CERT-CRIT-02`: Eliminates `core.session.take()`; uses `rekey_preview` + atomic DPAPI backup/
//!   store/write/rollback + `session_epoch`/`payload_revision` check + `commit_rekey`.
//! - `CERT-ALT-02`: `decode_qr_image_offline` requires unlocked session.
//! - `CERT-ALT-09`: `get_live_totp_codes` does NOT reset autolock timer and borrows via
//!   `session.iter_totp_entries()` without cloning `VaultPayload`.
//! - `CERT-MED-05`: Persists `last_totp_step` on enrollment/rotation confirmation and enforces
//!   2-step MFA rotation (`begin_mfa_rotation` -> `confirm_mfa_rotation`).

use std::path::Path;
use std::time::Instant;

use aq_backup::atomic_write_file;
use aq_crypto::{
    unwrap_pepper_with_erk, wrap_pepper_with_erk, EmergencyRecoveryKey, FactorPolicyFlags,
    UnlockFactors,
};
use aq_mfa::{
    generate_qr_matrix, totp_code, verify_totp_code, MfaEnrollmentRecord, MfaError,
    MfaProtectionLevel, MfaSecretStore, MfaUnlockGate, OtpAlgorithm, OtpAuthMode, OtpAuthUri,
    PendingMfaConsumption, TotpConfig, DEFAULT_OTP_DIGITS, DEFAULT_TOTP_PERIOD,
    DEFAULT_TOTP_SKEW_STEPS,
};
use aq_platform::{ClipboardBackend, DEFAULT_CLIPBOARD_CLEAR_SECS};
use aq_vault::{inspect_header, MfaPairingBundle, VaultHeader};
use tauri::State;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::{
    consume_keyfile_bytes, current_unix_secs, stage_and_persist_async, stage_and_persist_sync,
};
use crate::dto::{
    CopyResult, DecodedQrTotpDto, LiveTotpCodeDto, MfaEnrollmentBeginResponse,
    MfaEnrollmentConfirmResponse, VaultStatusDto,
};
use crate::path_guard::{
    read_capped_file, read_header_prefix, validate_local_path, PathPolicy, MAX_KEYFILE_BYTES,
    MAX_QR_IMAGE_BYTES,
};
use crate::qr_decode::decode_qr_image_offline_core;
use crate::state::{
    default_mfa_store, format_protection_level, ActiveMfaStore, AppState, CoreState,
    PendingMfaEnrollment,
};

const UNIFORM_REAUTH_ERROR: &str = "Credenziali correnti o fattore MFA non validi";

pub(crate) fn active_store_protection_level() -> MfaProtectionLevel {
    #[cfg(windows)]
    {
        aq_mfa::WindowsDpapiCredentialStore::new().active_protection_level()
    }
    #[cfg(not(windows))]
    {
        MfaProtectionLevel::DpapiUser
    }
}

fn format_mfa_lockout(retry_after_secs: u64) -> String {
    format!("Troppi tentativi falliti. Riprova tra {retry_after_secs} secondi.")
}

/// Verifies current vault credentials (Master Password, optional Keyfile, and active MFA
/// TOTP/Recovery Code or post-ERK recovery key) against the active `VaultSession`
/// via constant-time `verify_current_factors` (`CERT-CRIT-01`).
pub(crate) fn verify_current_session_factors<B: ClipboardBackend, S: MfaSecretStore>(
    core: &mut CoreState<B>,
    mfa_store: Option<&S>,
    header: &VaultHeader,
    current_password: &str,
    current_keyfile: Option<&[u8]>,
    current_totp_code: Option<&str>,
    current_recovery_code: Option<&str>,
    current_erk: Option<&str>,
    now_unix: u64,
) -> Result<(Option<Zeroizing<[u8; 32]>>, Option<PendingMfaConsumption>), String> {
    if header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE) && current_keyfile.is_none()
    {
        return Err("Questo vault richiede il Keyfile corrente per questa operazione".to_owned());
    }

    let mut current_factors = UnlockFactors::with_password(current_password);
    if let Some(kf) = current_keyfile {
        current_factors = current_factors.with_keyfile(kf.to_vec());
    }

    let mut resolved_pepper: Option<Zeroizing<[u8; 32]>> = None;
    let mut pending_consumption: Option<PendingMfaConsumption> = None;
    let requires_mfa = header.factor_policy_flags.requires_os_pepper();

    if requires_mfa {
        let totp_trimmed = current_totp_code.map(str::trim).filter(|s| !s.is_empty());
        let rec_trimmed = current_recovery_code
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let erk_trimmed = current_erk.map(str::trim).filter(|s| !s.is_empty());

        if let Some(code) = totp_trimmed {
            let store = mfa_store
                .ok_or_else(|| "OS MFA Credential Store non disponibile".to_owned())?;
            match MfaUnlockGate::verify_totp_readonly(
                store,
                &core.replay_guard,
                &header.vault_id,
                code,
                now_unix,
            ) {
                Ok((pepper, consumption)) => {
                    current_factors = current_factors.with_os_mfa_pepper(*pepper);
                    resolved_pepper = Some(pepper);
                    pending_consumption = Some(consumption);
                }
                Err(MfaError::TemporarilyLocked { retry_after_secs }) => {
                    return Err(format_mfa_lockout(retry_after_secs));
                }
                Err(_) => {
                    if let Ok(Some(backoff)) =
                        MfaUnlockGate::record_mfa_failure(store, &header.vault_id, now_unix)
                    {
                        return Err(format_mfa_lockout(backoff));
                    }
                    return Err(UNIFORM_REAUTH_ERROR.to_owned());
                }
            }
        } else if let Some(rec) = rec_trimmed {
            let store = mfa_store
                .ok_or_else(|| "OS MFA Credential Store non disponibile".to_owned())?;
            match MfaUnlockGate::verify_recovery_code_readonly(
                store,
                &header.vault_id,
                rec,
                now_unix,
            ) {
                Ok((pepper, consumption)) => {
                    current_factors = current_factors.with_os_mfa_pepper(*pepper);
                    resolved_pepper = Some(pepper);
                    pending_consumption = Some(consumption);
                }
                Err(MfaError::TemporarilyLocked { retry_after_secs }) => {
                    return Err(format_mfa_lockout(retry_after_secs));
                }
                Err(_) => {
                    if let Ok(Some(backoff)) =
                        MfaUnlockGate::record_mfa_failure(store, &header.vault_id, now_unix)
                    {
                        return Err(format_mfa_lockout(backoff));
                    }
                    return Err(UNIFORM_REAUTH_ERROR.to_owned());
                }
            }
        } else if core.unlocked_via_erk {
            let erk_str = erk_trimmed.ok_or_else(|| {
                "Sessione ripristinata via ERK: inserire l'Emergency Recovery Key corrente"
                    .to_owned()
            })?;
            let wrapped = header.erk_wrapped_pepper.ok_or_else(|| {
                "Questo vault non contiene un blocco Emergency Recovery Kit".to_owned()
            })?;
            let erk = EmergencyRecoveryKey::parse_formatted(erk_str)
                .map_err(|_| UNIFORM_REAUTH_ERROR.to_owned())?;
            let pepper = unwrap_pepper_with_erk(&erk, &header.vault_id, &wrapped)
                .map_err(|_| UNIFORM_REAUTH_ERROR.to_owned())?;
            current_factors = current_factors.with_os_mfa_pepper(*pepper);
            resolved_pepper = Some(pepper);
        } else {
            return Err(
                "Inserire il codice TOTP corrente (o un codice di recupero) per confermare l'operazione"
                    .to_owned(),
            );
        }
    }

    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;

    if session.verify_current_factors(&current_factors).is_err() {
        if requires_mfa && !core.unlocked_via_erk {
            if let Some(store) = mfa_store {
                if let Ok(Some(backoff)) =
                    MfaUnlockGate::record_mfa_failure(store, &header.vault_id, now_unix)
                {
                    return Err(format_mfa_lockout(backoff));
                }
            }
        }
        return Err(UNIFORM_REAUTH_ERROR.to_owned());
    }

    Ok((resolved_pepper, pending_consumption))
}

pub(crate) fn build_pending_mfa_bundle(
    label: String,
    protection_level: MfaProtectionLevel,
) -> Result<
    (
        MfaEnrollmentRecord,
        Vec<aq_mfa::RecoveryCode>,
        Zeroizing<String>,
        aq_mfa::QrMatrixDto,
        Zeroizing<String>,
    ),
    String,
> {
    let totp_cfg = TotpConfig::generate_random(
        OtpAlgorithm::Sha1,
        DEFAULT_OTP_DIGITS,
        DEFAULT_TOTP_PERIOD,
    )
    .map_err(|e| format!("Errore generazione seed TOTP: {e}"))?;
    let secret_base32 = totp_cfg.seed.to_base32();
    let (mut record, codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg.clone())
        .map_err(|e| format!("Errore creazione enrollment MFA: {e}"))?;
    record.protection_level = protection_level;
    let uri = OtpAuthUri::from_totp(&totp_cfg, label, Some("AQ-Pass".to_owned()))
        .and_then(|u| u.to_uri_string())
        .map_err(|e| format!("Errore generazione URI otpauth: {e}"))?;
    let qr = generate_qr_matrix(uri.as_str())
        .map_err(|e| format!("Errore generazione QR offline: {e}"))?;
    Ok((record, codes, uri, qr, secret_base32))
}

fn pairing_bundle_from_record(record: &MfaEnrollmentRecord) -> MfaPairingBundle {
    MfaPairingBundle {
        totp_config: record.totp_config.clone(),
        recovery_code_salt: record.recovery_code_salt,
        recovery_code_hashes: record.recovery_code_hashes.clone(),
    }
}

/// Step 1 of 2-step MFA enrollment (`BAS-01`):
/// Generates a fresh TOTP seed + QR matrix + `PendingMfaEnrollment` in RAM ONLY.
/// Nothing is persisted to OS DPAPI or the `.aqp` file until `confirm_mfa_enrollment` verifies
/// a valid 6-digit code from the user's authenticator app.
#[tauri::command]
pub async fn begin_mfa_enrollment(
    state: State<'_, AppState>,
    account_label: Option<String>,
) -> Result<MfaEnrollmentBeginResponse, String> {
    let (vault_id_bytes, captured_epoch) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let header = session
            .header()
            .map_err(|e| format!("Errore lettura header vault: {e}"))?;
        (header.vault_id, core.session_epoch)
    };

    let label = account_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("AQ-Pass:Vault")
        .to_owned();
    let protection_level = active_store_protection_level();

    let (record, recovery_codes, uri_str, qr_matrix, secret_base32) =
        tauri::async_runtime::spawn_blocking(move || {
            build_pending_mfa_bundle(label, protection_level)
        })
        .await
        .map_err(|e| format!("Errore task begin_mfa_enrollment: {e}"))??;

    {
        let mut core = state.lock_core()?;
        if core.session_epoch != captured_epoch || core.session.is_none() {
            return Err("Vault bloccato durante la preparazione MFA".to_owned());
        }
        core.pending_mfa_enrollment = Some(PendingMfaEnrollment {
            vault_id: vault_id_bytes,
            record,
            recovery_codes,
            created_at: Instant::now(),
        });
    }

    Ok(MfaEnrollmentBeginResponse {
        otpauth_uri: uri_str.as_str().to_owned(),
        qr_matrix,
        secret_base32: secret_base32.as_str().to_owned(),
        protection_level: format_protection_level(protection_level),
    })
}

/// Core testable implementation of `confirm_mfa_enrollment` (`CERT-CRIT-01`, `CERT-CRIT-02`, `CERT-MED-05`).
pub fn confirm_mfa_enrollment_core<B: ClipboardBackend, S: MfaSecretStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    totp_code_input: String,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_keyfile_path: Option<&str>,
) -> Result<MfaEnrollmentConfirmResponse, String> {
    let mut pw_guard = Zeroizing::new(current_master_password);
    let mut kf_guard = if current_keyfile_bytes.is_none() {
        if let Some(raw_kf_path) = current_keyfile_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let validated_kf = validate_local_path(raw_kf_path, PathPolicy::KeyfileExisting)?;
            let bytes = read_capped_file(&validated_kf, MAX_KEYFILE_BYTES)?;
            Some(bytes)
        } else {
            None
        }
    } else {
        consume_keyfile_bytes(current_keyfile_bytes)
    };
    let now_unix = current_unix_secs()?;

    if core.is_pending_enrollment_expired() {
        core.pending_mfa_enrollment = None;
        return Err("Sessione di attivazione MFA scaduta; riavviare la procedura".to_owned());
    }

    let vault_path = core
        .vault_path
        .clone()
        .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
    let header = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?
        .header()
        .map_err(|e| format!("Header vault non disponibile: {e}"))?
        .clone();

    if header.factor_policy_flags.requires_os_pepper() {
        return Err(
            "MFA è già attiva su questo vault; usare la procedura di rotazione MFA".to_owned(),
        );
    }

    let (mut pending_record, printable_codes) = {
        let pending = core
            .pending_mfa_enrollment
            .as_ref()
            .ok_or_else(|| "Nessuna attivazione MFA in sospeso".to_owned())?;
        if pending.vault_id != header.vault_id {
            return Err("L'attivazione MFA in sospeso appartiene a un altro vault".to_owned());
        }
        let matched_step = verify_totp_code(
            &pending.record.totp_config,
            totp_code_input.trim(),
            now_unix,
            DEFAULT_TOTP_SKEW_STEPS,
        )
        .map_err(|_| {
            "Codice TOTP non valido: verificare l'app Authenticator e riprovare".to_owned()
        })?;
        let mut record = pending.record.clone();
        // CERT-MED-05: persist matched step to prevent 30s TOTP replay
        record.last_totp_step = Some(matched_step);
        let codes: Vec<String> = pending
            .recovery_codes
            .iter()
            .map(|c| c.expose_for_display().to_owned())
            .collect();
        (record, codes)
    };

    // CERT-CRIT-01: verify current credentials against active session
    verify_current_session_factors::<B, S>(
        core,
        None,
        &header,
        pw_guard.as_str(),
        kf_guard.as_ref().map(|v| v.as_slice()),
        None,
        None,
        None,
        now_unix,
    )?;

    let mut new_factors = UnlockFactors::with_password(pw_guard.as_str());
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }
    new_factors = new_factors.with_os_mfa_pepper(*pending_record.os_mfa_pepper);

    let new_policy_bits = header.factor_policy_flags.bits()
        | FactorPolicyFlags::OS_TPM_DPAPI
        | FactorPolicyFlags::EXT_TOTP_GATE;
    let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
        .map_err(|e| format!("Policy fattori non valida: {e}"))?;

    let erk = EmergencyRecoveryKey::generate()
        .map_err(|e| format!("Errore generazione Emergency Recovery Key: {e}"))?;
    let erk_formatted = erk.to_formatted_string();
    let wrapped_pepper =
        wrap_pepper_with_erk(&erk, &header.vault_id, &pending_record.os_mfa_pepper)
            .map_err(|e| format!("Errore wrapping ERK pepper: {e}"))?;

    let protection_level = pending_record.protection_level;
    pending_record.failed_attempts = 0;
    pending_record.locked_until_unix = None;

    let (staged, sealed) = {
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let mut candidate_payload = session
            .clone_payload()
            .map_err(|e| format!("Errore clonazione payload MFA: {e}"))?;
        candidate_payload.mfa_pairing_bundle = Some(pairing_bundle_from_record(&pending_record));
        session
            .rekey_preview_with_payload(
                &new_factors,
                new_policy,
                header.kdf_params,
                Some(wrapped_pepper),
                None,
                candidate_payload,
            )
            .map_err(|e| format!("Errore rekey vault con MFA: {e}"))?
    };
    drop(new_factors);

    // CERT-CRIT-02: backup old DPAPI record -> store new -> atomic write -> rollback on error
    let old_record = mfa_store.load_enrollment(&header.vault_id).ok();
    mfa_store
        .store_enrollment(&header.vault_id, &pending_record)
        .map_err(|e| format!("Errore salvataggio MFA in OS Credential Store: {e}"))?;

    if let Err(e) = atomic_write_file(&vault_path, &sealed) {
        if let Some(old) = old_record {
            let _ = mfa_store.store_enrollment(&header.vault_id, &old);
        } else {
            let _ = mfa_store.delete_enrollment(&header.vault_id);
        }
        return Err(format!("Errore scrittura atomica vault MFA: {e}"));
    }

    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit MFA".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit rekey MFA: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);
    core.pending_mfa_enrollment = None;
    core.mfa_protection_level = Some(protection_level);
    core.autolock.record_activity(Instant::now());

    Ok(MfaEnrollmentConfirmResponse {
        status: core.status(),
        recovery_codes: printable_codes,
        emergency_recovery_key: erk_formatted.as_str().to_owned(),
        protection_level: format_protection_level(protection_level),
    })
}

/// Step 2 of 2-step MFA enrollment (`CERT-CRIT-01`, `CERT-CRIT-02`, `CERT-MED-05`).
#[tauri::command]
pub async fn confirm_mfa_enrollment(
    state: State<'_, AppState>,
    totp_code_input: String,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_keyfile_path: Option<String>,
) -> Result<MfaEnrollmentConfirmResponse, String> {
    let _io_guard = state.io_write_lock.lock().await;
    let mut pw_guard = Zeroizing::new(current_master_password);
    let mut kf_guard = if current_keyfile_bytes.is_none() {
        if let Some(raw_kf_path) = current_keyfile_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let validated_kf = validate_local_path(raw_kf_path, PathPolicy::KeyfileExisting)?;
            let bytes = tauri::async_runtime::spawn_blocking(move || {
                read_capped_file(&validated_kf, MAX_KEYFILE_BYTES)
            })
            .await
            .map_err(|e| format!("Errore lettura Keyfile in background: {e}"))??;
            Some(bytes)
        } else {
            None
        }
    } else {
        consume_keyfile_bytes(current_keyfile_bytes)
    };
    let now_unix = current_unix_secs()?;

    let (
        vault_path,
        vault_id_bytes,
        captured_epoch,
        captured_rev,
        pending_record,
        printable_codes,
        erk_formatted,
        staged,
        sealed,
    ) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        if core.is_pending_enrollment_expired() {
            core.pending_mfa_enrollment = None;
            return Err("Sessione di attivazione MFA scaduta; riavviare la procedura".to_owned());
        }
        let captured_epoch = core.session_epoch;
        let captured_rev = core.payload_revision;
        let vault_path = core
            .vault_path
            .clone()
            .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
        let header = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?
            .header()
            .map_err(|e| format!("Header vault non disponibile: {e}"))?
            .clone();

        if header.factor_policy_flags.requires_os_pepper() {
            return Err(
                "MFA è già attiva su questo vault; usare la procedura di rotazione MFA".to_owned(),
            );
        }

        let (mut pending_record, printable_codes) = {
            let pending = core
                .pending_mfa_enrollment
                .as_ref()
                .ok_or_else(|| "Nessuna attivazione MFA in sospeso".to_owned())?;
            if pending.vault_id != header.vault_id {
                return Err("L'attivazione MFA in sospeso appartiene a un altro vault".to_owned());
            }
            let matched_step = verify_totp_code(
                &pending.record.totp_config,
                totp_code_input.trim(),
                now_unix,
                DEFAULT_TOTP_SKEW_STEPS,
            )
            .map_err(|_| {
                "Codice TOTP non valido: verificare l'app Authenticator e riprovare".to_owned()
            })?;
            let mut rec = pending.record.clone();
            rec.last_totp_step = Some(matched_step);
            rec.failed_attempts = 0;
            rec.locked_until_unix = None;
            let codes: Vec<String> = pending
                .recovery_codes
                .iter()
                .map(|c| c.expose_for_display().to_owned())
                .collect();
            (rec, codes)
        };

        verify_current_session_factors::<_, ActiveMfaStore>(
            &mut core,
            None,
            &header,
            pw_guard.as_str(),
            kf_guard.as_ref().map(|v| v.as_slice()),
            None,
            None,
            None,
            now_unix,
        )?;

        let mut new_factors = UnlockFactors::with_password(pw_guard.as_str());
        pw_guard.zeroize();
        if let Some(ref mut kf) = kf_guard {
            new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
            kf.zeroize();
        }
        new_factors = new_factors.with_os_mfa_pepper(*pending_record.os_mfa_pepper);

        let new_policy_bits = header.factor_policy_flags.bits()
            | FactorPolicyFlags::OS_TPM_DPAPI
            | FactorPolicyFlags::EXT_TOTP_GATE;
        let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
            .map_err(|e| format!("Policy fattori non valida: {e}"))?;

        let erk = EmergencyRecoveryKey::generate()
            .map_err(|e| format!("Errore generazione Emergency Recovery Key: {e}"))?;
        let erk_formatted = erk.to_formatted_string();
        let wrapped_pepper =
            wrap_pepper_with_erk(&erk, &header.vault_id, &pending_record.os_mfa_pepper)
                .map_err(|e| format!("Errore wrapping ERK pepper: {e}"))?;

        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let mut candidate_payload = session
            .clone_payload()
            .map_err(|e| format!("Errore clonazione payload MFA: {e}"))?;
        candidate_payload.mfa_pairing_bundle = Some(pairing_bundle_from_record(&pending_record));
        let (staged, sealed) = session
            .rekey_preview_with_payload(
                &new_factors,
                new_policy,
                header.kdf_params,
                Some(wrapped_pepper),
                None,
                candidate_payload,
            )
            .map_err(|e| format!("Errore rekey vault con MFA: {e}"))?;
        drop(new_factors);

        pending_record.protection_level = active_store_protection_level();

        (
            vault_path,
            header.vault_id,
            captured_epoch,
            captured_rev,
            pending_record,
            printable_codes,
            erk_formatted,
            staged,
            sealed,
        )
    };

    let store = default_mfa_store()?;
    let protection_level = pending_record.protection_level;
    let write_path = vault_path.clone();
    let record_for_store = pending_record.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let old_record = store.load_enrollment(&vault_id_bytes).ok();
        store
            .store_enrollment(&vault_id_bytes, &record_for_store)
            .map_err(|e| format!("Errore salvataggio MFA in OS Credential Store: {e}"))?;

        if let Err(e) = atomic_write_file(&write_path, &sealed) {
            if let Some(old) = old_record {
                let _ = store.store_enrollment(&vault_id_bytes, &old);
            } else {
                let _ = store.delete_enrollment(&vault_id_bytes);
            }
            return Err(format!("Errore scrittura atomica vault MFA: {e}"));
        }
        Ok::<_, String>(())
    })
    .await
    .map_err(|e| format!("Errore task confirm_mfa_enrollment: {e}"))??;

    let mut core = state.lock_core()?;
    if core.session_epoch != captured_epoch || core.payload_revision != captured_rev {
        drop(staged);
        return Err(
            "Sessione vault bloccata o modificata durante l'attivazione MFA; riaprire il vault"
                .to_owned(),
        );
    }
    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit MFA".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit rekey MFA: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);
    core.pending_mfa_enrollment = None;
    core.mfa_protection_level = Some(protection_level);

    Ok(MfaEnrollmentConfirmResponse {
        status: core.status(),
        recovery_codes: printable_codes,
        emergency_recovery_key: erk_formatted.as_str().to_owned(),
        protection_level: format_protection_level(protection_level),
    })
}

/// Core testable implementation of `disable_vault_mfa` (`CERT-CRIT-01`, `CERT-CRIT-02`).
pub fn disable_vault_mfa_core<B: ClipboardBackend, S: MfaSecretStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_totp_code: Option<String>,
    current_recovery_code: Option<String>,
    current_erk: Option<String>,
) -> Result<VaultStatusDto, String> {
    let mut pw_guard = Zeroizing::new(current_master_password);
    let mut kf_guard = consume_keyfile_bytes(current_keyfile_bytes);
    let now_unix = current_unix_secs()?;

    let vault_path = core
        .vault_path
        .clone()
        .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
    let header = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?
        .header()
        .map_err(|e| format!("Header vault non disponibile: {e}"))?
        .clone();

    if !header.factor_policy_flags.requires_os_pepper() {
        return Err("MFA non è attiva su questo vault".to_owned());
    }

    // CERT-CRIT-01: verify current credentials + current MFA factor (or ERK)
    let (_pepper, _consumption) = verify_current_session_factors(
        core,
        Some(mfa_store),
        &header,
        pw_guard.as_str(),
        kf_guard.as_ref().map(|v| v.as_slice()),
        current_totp_code.as_deref(),
        current_recovery_code.as_deref(),
        current_erk.as_deref(),
        now_unix,
    )?;

    let mut new_factors = UnlockFactors::with_password(pw_guard.as_str());
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }

    let new_policy_bits = header.factor_policy_flags.bits()
        & !(FactorPolicyFlags::OS_TPM_DPAPI | FactorPolicyFlags::EXT_TOTP_GATE);
    let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
        .map_err(|e| format!("Policy fattori non valida: {e}"))?;

    let (staged, sealed) = {
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let mut candidate_payload = session
            .clone_payload()
            .map_err(|e| format!("Errore clonazione payload rimozione MFA: {e}"))?;
        candidate_payload.mfa_pairing_bundle = None;
        session
            .rekey_preview_with_payload(
                &new_factors,
                new_policy,
                header.kdf_params,
                None,
                None,
                candidate_payload,
            )
            .map_err(|e| format!("Errore rekey rimozione MFA: {e}"))?
    };
    drop(new_factors);

    atomic_write_file(&vault_path, &sealed)
        .map_err(|e| format!("Errore scrittura atomica vault senza MFA: {e}"))?;
    let _ = mfa_store.delete_enrollment(&header.vault_id);

    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit rimozione MFA".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit rimozione MFA: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);
    core.mfa_protection_level = None;
    core.pending_mfa_enrollment = None;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = false;
    core.replay_guard.clear_vault(&header.vault_id);
    core.autolock.record_activity(Instant::now());

    Ok(core.status())
}

/// Disables vault-level TOTP MFA, verifying current credentials + current MFA factor (or ERK),
/// rekeying the `.aqp` vault without `OS_TPM_DPAPI | EXT_TOTP_GATE`, and removing the OS
/// Credential Store enrollment only after disk persistence succeeds (`CERT-CRIT-01`, `CERT-CRIT-02`).
#[tauri::command]
pub async fn disable_vault_mfa(
    state: State<'_, AppState>,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_totp_code: Option<String>,
    current_recovery_code: Option<String>,
    current_erk: Option<String>,
) -> Result<VaultStatusDto, String> {
    let _io_guard = state.io_write_lock.lock().await;
    let mut pw_guard = Zeroizing::new(current_master_password);
    let mut kf_guard = consume_keyfile_bytes(current_keyfile_bytes);
    let now_unix = current_unix_secs()?;

    let store = default_mfa_store()?;

    let (vault_path, vault_id_bytes, captured_epoch, captured_rev, staged, sealed) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        let captured_epoch = core.session_epoch;
        let captured_rev = core.payload_revision;
        let vault_path = core
            .vault_path
            .clone()
            .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
        let header = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?
            .header()
            .map_err(|e| format!("Header vault non disponibile: {e}"))?
            .clone();

        if !header.factor_policy_flags.requires_os_pepper() {
            return Err("MFA non è attiva su questo vault".to_owned());
        }

        verify_current_session_factors(
            &mut core,
            Some(&store),
            &header,
            pw_guard.as_str(),
            kf_guard.as_ref().map(|v| v.as_slice()),
            current_totp_code.as_deref(),
            current_recovery_code.as_deref(),
            current_erk.as_deref(),
            now_unix,
        )?;

        let mut new_factors = UnlockFactors::with_password(pw_guard.as_str());
        pw_guard.zeroize();
        if let Some(ref mut kf) = kf_guard {
            new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
            kf.zeroize();
        }

        let new_policy_bits = header.factor_policy_flags.bits()
            & !(FactorPolicyFlags::OS_TPM_DPAPI | FactorPolicyFlags::EXT_TOTP_GATE);
        let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
            .map_err(|e| format!("Policy fattori non valida: {e}"))?;

        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let mut candidate_payload = session
            .clone_payload()
            .map_err(|e| format!("Errore clonazione payload rimozione MFA: {e}"))?;
        candidate_payload.mfa_pairing_bundle = None;
        let (staged, sealed) = session
            .rekey_preview_with_payload(
                &new_factors,
                new_policy,
                header.kdf_params,
                None,
                None,
                candidate_payload,
            )
            .map_err(|e| format!("Errore rekey rimozione MFA: {e}"))?;
        drop(new_factors);

        (
            vault_path,
            header.vault_id,
            captured_epoch,
            captured_rev,
            staged,
            sealed,
        )
    };

    tauri::async_runtime::spawn_blocking(move || {
        atomic_write_file(&vault_path, &sealed)
            .map_err(|e| format!("Errore scrittura atomica vault senza MFA: {e}"))?;
        let _ = store.delete_enrollment(&vault_id_bytes);
        Ok::<_, String>(())
    })
    .await
    .map_err(|e| format!("Errore task disable_vault_mfa: {e}"))??;

    let mut core = state.lock_core()?;
    if core.session_epoch != captured_epoch || core.payload_revision != captured_rev {
        drop(staged);
        return Err(
            "Sessione vault bloccata o modificata durante la disattivazione MFA; riaprire il vault"
                .to_owned(),
        );
    }
    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit rimozione MFA".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit rimozione MFA: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);
    core.mfa_protection_level = None;
    core.pending_mfa_enrollment = None;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = false;
    core.replay_guard.clear_vault(&vault_id_bytes);

    Ok(core.status())
}

/// Step 1 of 2-step MFA rotation (`CERT-MED-05`):
/// Generates a fresh TOTP seed + QR matrix + 8 recovery codes in RAM (`pending_mfa_rotation`)
/// WITHOUT mutating OS DPAPI or the `.aqp` vault until `confirm_mfa_rotation` verifies
/// both current credentials and the 1st TOTP code of the new secret.
#[tauri::command]
pub async fn begin_mfa_rotation(
    state: State<'_, AppState>,
    account_label: Option<String>,
) -> Result<MfaEnrollmentBeginResponse, String> {
    let (vault_id_bytes, captured_epoch) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let header = session
            .header()
            .map_err(|e| format!("Errore lettura header vault: {e}"))?;
        if !header.factor_policy_flags.requires_os_pepper() {
            return Err("MFA non è attiva su questo vault; usare l'attivazione MFA".to_owned());
        }
        (header.vault_id, core.session_epoch)
    };

    let label = account_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("AQ-Pass:Vault")
        .to_owned();
    let protection_level = active_store_protection_level();

    let (record, recovery_codes, uri_str, qr_matrix, secret_base32) =
        tauri::async_runtime::spawn_blocking(move || {
            build_pending_mfa_bundle(label, protection_level)
        })
        .await
        .map_err(|e| format!("Errore task begin_mfa_rotation: {e}"))??;

    {
        let mut core = state.lock_core()?;
        if core.session_epoch != captured_epoch || core.session.is_none() {
            return Err("Vault bloccato durante la preparazione rotazione MFA".to_owned());
        }
        core.pending_mfa_rotation = Some(PendingMfaEnrollment {
            vault_id: vault_id_bytes,
            record,
            recovery_codes,
            created_at: Instant::now(),
        });
    }

    Ok(MfaEnrollmentBeginResponse {
        otpauth_uri: uri_str.as_str().to_owned(),
        qr_matrix,
        secret_base32: secret_base32.as_str().to_owned(),
        protection_level: format_protection_level(protection_level),
    })
}

/// Core testable implementation of `confirm_mfa_rotation` (`CERT-CRIT-01`, `CERT-CRIT-02`, `CERT-MED-05`).
#[allow(clippy::too_many_arguments)]
pub fn confirm_mfa_rotation_core<B: ClipboardBackend, S: MfaSecretStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    new_totp_code: String,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_totp_code: Option<String>,
    current_recovery_code: Option<String>,
    current_erk: Option<String>,
) -> Result<MfaEnrollmentConfirmResponse, String> {
    let mut pw_guard = Zeroizing::new(current_master_password);
    let mut kf_guard = consume_keyfile_bytes(current_keyfile_bytes);
    let now_unix = current_unix_secs()?;

    if core.is_pending_rotation_expired() {
        core.pending_mfa_rotation = None;
        return Err("Sessione di rotazione MFA scaduta; riavviare la procedura".to_owned());
    }

    let vault_path = core
        .vault_path
        .clone()
        .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
    let header = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?
        .header()
        .map_err(|e| format!("Header vault non disponibile: {e}"))?
        .clone();

    if !header.factor_policy_flags.requires_os_pepper() {
        return Err("MFA non è attiva su questo vault".to_owned());
    }

    // Verify 1st TOTP code against the NEW pending secret before touching DPAPI or disk
    let (mut new_record, printable_codes) = {
        let pending = core
            .pending_mfa_rotation
            .as_ref()
            .ok_or_else(|| "Nessuna rotazione MFA in sospeso".to_owned())?;
        if pending.vault_id != header.vault_id {
            return Err("La rotazione MFA in sospeso appartiene a un altro vault".to_owned());
        }
        let matched_step = verify_totp_code(
            &pending.record.totp_config,
            new_totp_code.trim(),
            now_unix,
            DEFAULT_TOTP_SKEW_STEPS,
        )
        .map_err(|_| {
            "Codice TOTP del nuovo segreto non valido: verificare l'app Authenticator e riprovare"
                .to_owned()
        })?;
        let mut rec = pending.record.clone();
        rec.last_totp_step = Some(matched_step);
        rec.failed_attempts = 0;
        rec.locked_until_unix = None;
        let codes: Vec<String> = pending
            .recovery_codes
            .iter()
            .map(|c| c.expose_for_display().to_owned())
            .collect();
        (rec, codes)
    };

    // CERT-CRIT-01: verify current credentials + current MFA factor (or ERK)
    verify_current_session_factors(
        core,
        Some(mfa_store),
        &header,
        pw_guard.as_str(),
        kf_guard.as_ref().map(|v| v.as_slice()),
        current_totp_code.as_deref(),
        current_recovery_code.as_deref(),
        current_erk.as_deref(),
        now_unix,
    )?;

    let mut new_factors = UnlockFactors::with_password(pw_guard.as_str());
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }
    new_factors = new_factors.with_os_mfa_pepper(*new_record.os_mfa_pepper);

    let new_policy_bits = header.factor_policy_flags.bits()
        | FactorPolicyFlags::OS_TPM_DPAPI
        | FactorPolicyFlags::EXT_TOTP_GATE;
    let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
        .map_err(|e| format!("Policy fattori non valida: {e}"))?;

    let erk = EmergencyRecoveryKey::generate()
        .map_err(|e| format!("Errore generazione Emergency Recovery Key: {e}"))?;
    let erk_formatted = erk.to_formatted_string();
    let wrapped_pepper = wrap_pepper_with_erk(&erk, &header.vault_id, &new_record.os_mfa_pepper)
        .map_err(|e| format!("Errore wrapping ERK pepper: {e}"))?;

    let protection_level = new_record.protection_level;
    new_record.protection_level = protection_level;

    let (staged, sealed) = {
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let mut candidate_payload = session
            .clone_payload()
            .map_err(|e| format!("Errore clonazione payload rotazione MFA: {e}"))?;
        candidate_payload.mfa_pairing_bundle = Some(pairing_bundle_from_record(&new_record));
        session
            .rekey_preview_with_payload(
                &new_factors,
                new_policy,
                header.kdf_params,
                Some(wrapped_pepper),
                None,
                candidate_payload,
            )
            .map_err(|e| format!("Errore rekey rotazione MFA: {e}"))?
    };
    drop(new_factors);

    // CERT-CRIT-02: backup old DPAPI record -> store new -> atomic write -> rollback on failure
    let old_record = mfa_store.load_enrollment(&header.vault_id).ok();
    mfa_store
        .store_enrollment(&header.vault_id, &new_record)
        .map_err(|e| format!("Errore aggiornamento OS Credential Store: {e}"))?;

    if let Err(e) = atomic_write_file(&vault_path, &sealed) {
        if let Some(old) = old_record {
            let _ = mfa_store.store_enrollment(&header.vault_id, &old);
        } else {
            let _ = mfa_store.delete_enrollment(&header.vault_id);
        }
        return Err(format!("Errore scrittura atomica vault ruotato: {e}"));
    }

    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit rotazione MFA".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit rotazione MFA: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);
    core.pending_mfa_rotation = None;
    core.mfa_protection_level = Some(protection_level);
    core.unlocked_via_erk = false;
    core.replay_guard.clear_vault(&header.vault_id);
    core.autolock.record_activity(Instant::now());

    Ok(MfaEnrollmentConfirmResponse {
        status: core.status(),
        recovery_codes: printable_codes,
        emergency_recovery_key: erk_formatted.as_str().to_owned(),
        protection_level: format_protection_level(protection_level),
    })
}

/// Step 2 of 2-step MFA rotation (`CERT-CRIT-01`, `CERT-CRIT-02`, `CERT-MED-05`).
#[tauri::command]
pub async fn confirm_mfa_rotation(
    state: State<'_, AppState>,
    new_totp_code: String,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_totp_code: Option<String>,
    current_recovery_code: Option<String>,
    current_erk: Option<String>,
) -> Result<MfaEnrollmentConfirmResponse, String> {
    let _io_guard = state.io_write_lock.lock().await;
    let mut pw_guard = Zeroizing::new(current_master_password);
    let mut kf_guard = consume_keyfile_bytes(current_keyfile_bytes);
    let now_unix = current_unix_secs()?;

    let store = default_mfa_store()?;

    let (
        vault_path,
        vault_id_bytes,
        captured_epoch,
        captured_rev,
        new_record,
        printable_codes,
        erk_formatted,
        staged,
        sealed,
    ) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        if core.is_pending_rotation_expired() {
            core.pending_mfa_rotation = None;
            return Err("Sessione di rotazione MFA scaduta; riavviare la procedura".to_owned());
        }
        let captured_epoch = core.session_epoch;
        let captured_rev = core.payload_revision;
        let vault_path = core
            .vault_path
            .clone()
            .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
        let header = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?
            .header()
            .map_err(|e| format!("Header vault non disponibile: {e}"))?
            .clone();

        if !header.factor_policy_flags.requires_os_pepper() {
            return Err("MFA non è attiva su questo vault".to_owned());
        }

        let (mut new_record, printable_codes) = {
            let pending = core
                .pending_mfa_rotation
                .as_ref()
                .ok_or_else(|| "Nessuna rotazione MFA in sospeso".to_owned())?;
            if pending.vault_id != header.vault_id {
                return Err("La rotazione MFA in sospeso appartiene a un altro vault".to_owned());
            }
            let matched_step = verify_totp_code(
                &pending.record.totp_config,
                new_totp_code.trim(),
                now_unix,
                DEFAULT_TOTP_SKEW_STEPS,
            )
            .map_err(|_| {
                "Codice TOTP del nuovo segreto non valido: verificare l'app Authenticator e riprovare"
                    .to_owned()
            })?;
            let mut rec = pending.record.clone();
            rec.last_totp_step = Some(matched_step);
            rec.failed_attempts = 0;
            rec.locked_until_unix = None;
            let codes: Vec<String> = pending
                .recovery_codes
                .iter()
                .map(|c| c.expose_for_display().to_owned())
                .collect();
            (rec, codes)
        };

        verify_current_session_factors(
            &mut core,
            Some(&store),
            &header,
            pw_guard.as_str(),
            kf_guard.as_ref().map(|v| v.as_slice()),
            current_totp_code.as_deref(),
            current_recovery_code.as_deref(),
            current_erk.as_deref(),
            now_unix,
        )?;

        let mut new_factors = UnlockFactors::with_password(pw_guard.as_str());
        pw_guard.zeroize();
        if let Some(ref mut kf) = kf_guard {
            new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
            kf.zeroize();
        }
        new_factors = new_factors.with_os_mfa_pepper(*new_record.os_mfa_pepper);

        let new_policy_bits = header.factor_policy_flags.bits()
            | FactorPolicyFlags::OS_TPM_DPAPI
            | FactorPolicyFlags::EXT_TOTP_GATE;
        let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
            .map_err(|e| format!("Policy fattori non valida: {e}"))?;

        let erk = EmergencyRecoveryKey::generate()
            .map_err(|e| format!("Errore generazione Emergency Recovery Key: {e}"))?;
        let erk_formatted = erk.to_formatted_string();
        let wrapped_pepper =
            wrap_pepper_with_erk(&erk, &header.vault_id, &new_record.os_mfa_pepper)
                .map_err(|e| format!("Errore wrapping ERK pepper: {e}"))?;

        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let mut candidate_payload = session
            .clone_payload()
            .map_err(|e| format!("Errore clonazione payload rotazione MFA: {e}"))?;
        candidate_payload.mfa_pairing_bundle = Some(pairing_bundle_from_record(&new_record));
        let (staged, sealed) = session
            .rekey_preview_with_payload(
                &new_factors,
                new_policy,
                header.kdf_params,
                Some(wrapped_pepper),
                None,
                candidate_payload,
            )
            .map_err(|e| format!("Errore rekey rotazione MFA: {e}"))?;
        drop(new_factors);

        new_record.protection_level = active_store_protection_level();

        (
            vault_path,
            header.vault_id,
            captured_epoch,
            captured_rev,
            new_record,
            printable_codes,
            erk_formatted,
            staged,
            sealed,
        )
    };

    let protection_level = new_record.protection_level;
    let write_path = vault_path.clone();
    let record_for_store = new_record.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let old_record = store.load_enrollment(&vault_id_bytes).ok();
        store
            .store_enrollment(&vault_id_bytes, &record_for_store)
            .map_err(|e| format!("Errore aggiornamento OS Credential Store: {e}"))?;

        if let Err(e) = atomic_write_file(&write_path, &sealed) {
            if let Some(old) = old_record {
                let _ = store.store_enrollment(&vault_id_bytes, &old);
            } else {
                let _ = store.delete_enrollment(&vault_id_bytes);
            }
            return Err(format!("Errore scrittura atomica vault ruotato: {e}"));
        }
        Ok::<_, String>(())
    })
    .await
    .map_err(|e| format!("Errore task confirm_mfa_rotation: {e}"))??;

    let mut core = state.lock_core()?;
    if core.session_epoch != captured_epoch || core.payload_revision != captured_rev {
        drop(staged);
        return Err(
            "Sessione vault bloccata o modificata durante la rotazione MFA; riaprire il vault"
                .to_owned(),
        );
    }
    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit rotazione MFA".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit rotazione MFA: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);
    core.pending_mfa_rotation = None;
    core.mfa_protection_level = Some(protection_level);
    core.unlocked_via_erk = false;
    core.replay_guard.clear_vault(&vault_id_bytes);

    Ok(MfaEnrollmentConfirmResponse {
        status: core.status(),
        recovery_codes: printable_codes,
        emergency_recovery_key: erk_formatted.as_str().to_owned(),
        protection_level: format_protection_level(protection_level),
    })
}

fn load_qr_image_bytes(
    image_bytes: Option<Zeroizing<Vec<u8>>>,
    validated_source: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(src_path) = validated_source {
        return read_capped_file(src_path, MAX_QR_IMAGE_BYTES);
    }
    let guarded = image_bytes.ok_or_else(|| {
        "Nessuna immagine QR fornita (specificare image_bytes o source_file_path)".to_owned()
    })?;
    if (guarded.len() as u64) > MAX_QR_IMAGE_BYTES {
        return Err(format!(
            "Immagine QR troppo grande (limite massimo {} byte)",
            MAX_QR_IMAGE_BYTES
        ));
    }
    Ok(guarded)
}

/// Decodes a QR code image (PNG/JPEG/WebP/BMP) 100% offline in RAM.
/// Requires an active unlocked vault session (`CERT-ALT-02`).
/// When `source_file_path` is provided, reads the image in Rust with strict path/size guards
/// (`PathPolicy::ImportOrShredFile`, `MAX_QR_IMAGE_BYTES`) and registers it in the session-scoped
/// `shreddable_import_files` allowlist ONLY after successful QR decoding (`CERT-ALT-01`).
#[tauri::command]
pub async fn decode_qr_image_offline(
    state: State<'_, AppState>,
    image_bytes: Option<Vec<u8>>,
    source_file_path: Option<String>,
) -> Result<DecodedQrTotpDto, String> {
    let bytes_guard = image_bytes.map(Zeroizing::new);
    if let Some(ref guarded) = bytes_guard {
        if (guarded.len() as u64) > MAX_QR_IMAGE_BYTES {
            return Err(format!(
                "Immagine QR troppo grande (limite massimo {} byte)",
                MAX_QR_IMAGE_BYTES
            ));
        }
    }

    let captured_epoch = {
        let mut core = state.lock_core()?;
        if core.session.is_none() {
            return Err("Vault bloccato".to_owned());
        }
        core.autolock.record_activity(Instant::now());
        core.session_epoch
    };

    let validated_source = match source_file_path.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            Some(validate_local_path(raw, PathPolicy::ImportOrShredFile)?)
        }
        _ => None,
    };

    if validated_source.is_none() && bytes_guard.is_none() {
        return Err(
            "Nessuna immagine QR fornita (specificare image_bytes o source_file_path)".to_owned(),
        );
    }

    let source_for_read = validated_source.clone();
    let decoded = tauri::async_runtime::spawn_blocking(move || {
        let guarded = load_qr_image_bytes(bytes_guard, source_for_read.as_deref())?;
        decode_qr_image_offline_core(guarded)
    })
    .await
    .map_err(|e| format!("Errore task decodifica QR offline: {e}"))??;

    // CERT-ALT-01: register validated QR image path in session-scoped shred allowlist
    // ONLY after successful decoding and if session_epoch has not changed.
    if let Some(src_path) = validated_source {
        if let Ok(mut core) = state.lock_core() {
            if core.session_epoch == captured_epoch && core.session.is_some() {
                core.register_shreddable_import_file(&src_path);
            }
        }
    }

    Ok(decoded)
}

#[cfg(test)]
pub(crate) fn decode_qr_image_from_input_core<B: ClipboardBackend>(
    core: &mut CoreState<B>,
    image_bytes: Option<Vec<u8>>,
    source_file_path: Option<String>,
) -> Result<DecodedQrTotpDto, String> {
    let bytes_guard = image_bytes.map(Zeroizing::new);
    if core.session.is_none() {
        return Err("Vault bloccato".to_owned());
    }
    core.autolock.record_activity(Instant::now());

    let validated_source = match source_file_path.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            Some(validate_local_path(raw, PathPolicy::ImportOrShredFile)?)
        }
        _ => None,
    };

    let guarded = load_qr_image_bytes(bytes_guard, validated_source.as_deref())?;
    let decoded = decode_qr_image_offline_core(guarded)?;

    if let Some(src_path) = validated_source {
        core.register_shreddable_import_file(&src_path);
    }

    Ok(decoded)
}

/// Computes live RFC 6238 TOTP codes for all unlocked vault entries that configure `totp_uri`.
/// Does NOT reset the auto-lock idle timer and borrows entries directly without cloning
/// `VaultPayload` (`CERT-ALT-09`).
#[tauri::command]
pub fn get_live_totp_codes(state: State<'_, AppState>) -> Result<Vec<LiveTotpCodeDto>, String> {
    let core = state.lock_core()?;
    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;

    let now = current_unix_secs()?;
    let entries = session
        .iter_totp_entries()
        .map_err(|e| format!("Errore lettura voci TOTP: {e}"))?;

    let mut out = Vec::new();
    for entry in entries {
        let Some(ref uri_secret) = entry.totp_uri else {
            continue;
        };
        let Ok(parsed) = OtpAuthUri::parse(uri_secret.expose_secret()) else {
            continue;
        };
        let OtpAuthMode::Totp { period } = parsed.mode else {
            continue;
        };
        let Ok(cfg) = parsed.to_totp_config() else {
            continue;
        };
        let Ok(code) = totp_code(&cfg, now) else {
            continue;
        };
        let remaining_secs = period - (now % period);
        out.push(LiveTotpCodeDto {
            entry_id: entry.id.to_string(),
            title: entry.title.clone(),
            username: entry.username.clone(),
            issuer: parsed.issuer.clone(),
            code,
            remaining_secs,
            period,
            digits: parsed.digits,
            algorithm: parsed.algorithm.as_uri_str().to_owned(),
        });
    }

    Ok(out)
}

/// Copies the live TOTP code for `entry_id` to the Win+V-safe clipboard with 15s auto-clear.
#[tauri::command]
pub fn copy_live_totp_to_clipboard(
    state: State<'_, AppState>,
    entry_id: String,
) -> Result<CopyResult, String> {
    let mut core = state.lock_core()?;
    let now_inst = Instant::now();
    core.autolock.record_activity(now_inst);
    let uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;

    let code_guard: Zeroizing<String> = {
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let secret = session
            .get_entry_secret_by_id(uuid)
            .map_err(|e| format!("Voce non trovata: {e}"))?;
        let uri = secret
            .totp_uri
            .as_ref()
            .ok_or_else(|| "Nessun TOTP configurato per questa voce".to_owned())?;
        let parsed = OtpAuthUri::parse(uri.expose_secret())
            .map_err(|e| format!("URI TOTP non valido: {e}"))?;
        let cfg = parsed
            .to_totp_config()
            .map_err(|e| format!("Configurazione TOTP non valida: {e}"))?;
        let now_unix = current_unix_secs()?;
        let code = totp_code(&cfg, now_unix).map_err(|e| format!("Errore calcolo TOTP: {e}"))?;
        Zeroizing::new(code)
    };

    core.clipboard
        .copy_secret(&code_guard, now_inst)
        .map_err(|e| format!("Errore copia codice TOTP: {e}"))?;

    Ok(CopyResult {
        copied: true,
        clear_after_secs: DEFAULT_CLIPBOARD_CLEAR_SECS,
        field: "totp".to_owned(),
    })
}

/// Core testable implementation of `sync_mfa_pairing_bundle` (`ADR-005`).
///
/// Backfills `VaultPayload.mfa_pairing_bundle` from the local authorized device's
/// `MfaSecretStore` for `v1.2.1` vaults without modifying `os_mfa_pepper` or `erk_wrapped_pepper`.
pub fn sync_mfa_pairing_bundle_core<B: ClipboardBackend, S: MfaSecretStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
) -> Result<VaultStatusDto, String> {
    let header = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?
        .header()
        .map_err(|e| format!("Errore lettura header vault: {e}"))?
        .clone();
    if !header.factor_policy_flags.requires_os_pepper() {
        return Err("L'autenticazione MFA (TOTP) non è attiva su questo vault".to_owned());
    }
    let record = mfa_store
        .load_enrollment(&header.vault_id)
        .map_err(|_| "Questo dispositivo non è autorizzato per la MFA del vault".to_owned())?;
    let bundle = pairing_bundle_from_record(&record);
    stage_and_persist_sync(core, |payload| {
        payload.mfa_pairing_bundle = Some(bundle);
        Ok(())
    })?;
    Ok(core.status())
}

/// Explicitly writes `mfa_pairing_bundle` into the unlocked vault payload (`ADR-005`)
/// so `v1.2.1` vaults with active MFA can be paired on secondary devices immediately.
#[tauri::command]
pub async fn sync_mfa_pairing_bundle(state: State<'_, AppState>) -> Result<VaultStatusDto, String> {
    let vault_id = {
        let core = state.lock_core()?;
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let header = session
            .header()
            .map_err(|e| format!("Errore lettura header vault: {e}"))?;
        if !header.factor_policy_flags.requires_os_pepper() {
            return Err("L'autenticazione MFA (TOTP) non è attiva su questo vault".to_owned());
        }
        header.vault_id
    };

    let bundle = tauri::async_runtime::spawn_blocking(move || {
        let store = default_mfa_store()?;
        let record = store
            .load_enrollment(&vault_id)
            .map_err(|_| "Questo dispositivo non è autorizzato per la MFA del vault".to_owned())?;
        Ok::<_, String>(pairing_bundle_from_record(&record))
    })
    .await
    .map_err(|e| format!("Errore task sync_mfa_pairing_bundle: {e}"))??;

    stage_and_persist_async(&state, move |payload| {
        if payload.vault_id.as_bytes() != &vault_id {
            return Err(
                "Vault attivo cambiato durante la sincronizzazione del pairing MFA".to_owned(),
            );
        }
        payload.mfa_pairing_bundle = Some(bundle);
        Ok(())
    })
    .await?;

    let core = state.lock_core()?;
    Ok(core.status())
}

/// Core testable implementation of `unpair_local_device_mfa` (`ADR-005`).
///
/// Deletes ONLY the local device's DPAPI `MfaEnrollmentRecord` (`AQPass:MFA:<vault_id_hex>`)
/// without touching the shared `.aqp` file or any other authorized device.
pub fn unpair_local_device_mfa_core<B: ClipboardBackend, S: MfaSecretStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    vault_path: Option<&str>,
) -> Result<VaultStatusDto, String> {
    let path_opt = vault_path.map(str::trim).filter(|s| !s.is_empty());
    let vault_id = if let Some(raw_path) = path_opt {
        let validated = validate_local_path(raw_path, PathPolicy::VaultExisting)?;
        let prefix = read_header_prefix(&validated)?;
        let header = inspect_header(&prefix).map_err(|e| format!("Header .aqp non valido: {e}"))?;
        header.vault_id
    } else {
        let session = core.session.as_ref().ok_or_else(|| {
            "Specificare il percorso del vault oppure sbloccare il vault per rimuovere l'autorizzazione locale."
                .to_owned()
        })?;
        session
            .header()
            .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?
            .vault_id
    };

    match mfa_store.delete_enrollment(&vault_id) {
        Ok(()) | Err(MfaError::EnrollmentNotFound) => {}
        Err(e) => {
            return Err(format!(
                "Errore rimozione autorizzazione MFA locale (DPAPI): {e}"
            ))
        }
    }

    if let Some(session) = core.session.as_ref() {
        if session
            .header()
            .is_ok_and(|h| h.vault_id == vault_id)
        {
            core.mfa_protection_level = None;
            core.last_erk_device_paired = false;
        }
    }

    Ok(core.status())
}

/// Removes the local Windows DPAPI MFA enrollment record for this PC (`ADR-005`)
/// without modifying the `.aqp` file or affecting other paired devices.
#[tauri::command]
pub async fn unpair_local_device_mfa(
    state: State<'_, AppState>,
    vault_path: Option<String>,
) -> Result<VaultStatusDto, String> {
    let path_opt = vault_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let vault_id = if let Some(raw_path) = path_opt {
        let validated = validate_local_path(&raw_path, PathPolicy::VaultExisting)?;
        tauri::async_runtime::spawn_blocking(move || {
            let prefix = read_header_prefix(&validated)?;
            let header =
                inspect_header(&prefix).map_err(|e| format!("Header .aqp non valido: {e}"))?;
            Ok::<_, String>(header.vault_id)
        })
        .await
        .map_err(|e| format!("Errore task lettura header vault: {e}"))??
    } else {
        let core = state.lock_core()?;
        let session = core.session.as_ref().ok_or_else(|| {
            "Specificare il percorso del vault oppure sbloccare il vault per rimuovere l'autorizzazione locale."
                .to_owned()
        })?;
        session
            .header()
            .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?
            .vault_id
    };

    tauri::async_runtime::spawn_blocking(move || {
        let store = default_mfa_store()?;
        match store.delete_enrollment(&vault_id) {
            Ok(()) | Err(MfaError::EnrollmentNotFound) => Ok::<_, String>(()),
            Err(e) => Err(format!(
                "Errore rimozione autorizzazione MFA locale (DPAPI): {e}"
            )),
        }
    })
    .await
    .map_err(|e| format!("Errore task unpair_local_device_mfa: {e}"))??;

    let mut core = state.lock_core()?;
    if let Some(session) = core.session.as_ref() {
        if session
            .header()
            .is_ok_and(|h| h.vault_id == vault_id)
        {
            core.mfa_protection_level = None;
            core.last_erk_device_paired = false;
        }
    }
    Ok(core.status())
}
