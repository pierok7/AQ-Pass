//! Vault lifecycle IPC commands: inspect, create, unlock, lock, status, rekey/change_master_password,
//! Emergency Recovery Kit (`recover_vault_with_erk`), and keyfile generation.
//!
//! Implements ADR-002 + Certificazione Super Audit Remediation #2:
//! - `CERT-CRIT-01`: `change_master_password` verifies current credentials (+ TOTP if MFA active)
//!   with `VaultSession::verify_current_factors`, enforces password policy, and preserves keyfile
//!   unless `remove_keyfile == Some(true)`.
//! - `CERT-CRIT-02`: Eliminates `core.session.take()`; uses `rekey_preview` + `session_epoch` /
//!   `payload_revision` check + `commit_rekey`.
//! - `CERT-ALT-07`: Uses `VaultSession::create_new_with_erk(factors, policy, kdf_params, erk, None)`.
//! - `CERT-MED-05`: `create_vault` with `enable_totp_mfa == true` starts a 2-step pending enrollment
//!   without activating the MFA gate until the user confirms the 1st TOTP code.
//! - `CERT-MED-06`: Serializes `unlock_vault` via `AppState::unlock_lock` and uses
//!   `PendingMfaConsumption::RecoveryCodeHash([u8; 32])`.
//! - `CERT-MED-09`: `generate_keyfile_to_path` uses `aq_backup::write_new_file_strict`.
//! - `CERT-BAS-07`: Zero `.expect()` calls in runtime command paths.

use std::time::Instant;

use aq_backup::{atomic_write_file, sha256_hex, write_new_file_strict};
use aq_crypto::{
    generate_random_bytes, unwrap_pepper_with_erk, EmergencyRecoveryKey, FactorPolicyFlags,
    KdfParams, UnlockFactors,
};
use aq_mfa::{
    generate_qr_matrix, KeyfilePathStore, MfaEnrollmentRecord, MfaError, MfaProtectionLevel,
    MfaSecretStore, MfaUnlockGate, OtpAlgorithm, OtpAuthUri, PendingMfaConsumption, TotpConfig,
    DEFAULT_OTP_DIGITS, DEFAULT_TOTP_PERIOD,
};
use aq_platform::{ClipboardBackend, LockReason};
use aq_vault::{inspect_header, VaultSession};
use tauri::State;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::mfa::{active_store_protection_level, verify_current_session_factors};
use crate::commands::{
    consume_keyfile_bytes, current_unix_secs, validate_master_password_policy,
};
use crate::dto::{
    CreateVaultResponse, KeyfileGeneratedDto, VaultPolicySummary, VaultStatusDto,
};
use crate::path_guard::{
    read_capped_file, read_header_prefix, validate_local_path, PathPolicy, MAX_KEYFILE_BYTES,
    MAX_VAULT_FILE_BYTES,
};
use crate::state::{default_mfa_store, ActiveMfaStore, AppState, CoreState, PendingMfaEnrollment};

const UNIFORM_UNLOCK_ERROR: &str = "Credenziali o fattore MFA non validi";
const MISSING_REMEMBERED_KEYFILE_ERROR: &str = "Il Keyfile memorizzato non è disponibile su disco (supporto rimovibile scollegato o file spostato). Ricollega il supporto oppure clicca \"Dimentica\" per selezionare un altro Keyfile.";

pub fn inspect_vault_policy_with_store<S: MfaSecretStore + KeyfilePathStore>(
    vault_path: &str,
    store: Option<&S>,
) -> Result<VaultPolicySummary, String> {
    let validated = validate_local_path(vault_path, PathPolicy::VaultExisting)?;
    let prefix = read_header_prefix(&validated)?;
    let header = inspect_header(&prefix).map_err(|e| format!("Header .aqp non valido: {e}"))?;
    let requires_keyfile = header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE);
    let has_remembered_keyfile = if requires_keyfile {
        store
            .and_then(|s| s.has_keyfile_path(&header.vault_id).ok())
            .unwrap_or(false)
    } else {
        false
    };
    let requires_totp = header.factor_policy_flags.requires_os_pepper();
    let has_local_mfa_enrollment = if requires_totp {
        store
            .and_then(|s| s.load_enrollment(&header.vault_id).ok())
            .is_some()
    } else {
        false
    };
    Ok(VaultPolicySummary {
        vault_id: Uuid::from_bytes(header.vault_id).to_string(),
        format_version: header.format_version,
        requires_keyfile,
        has_remembered_keyfile,
        requires_totp,
        has_local_mfa_enrollment,
        requires_fido2: header
            .factor_policy_flags
            .contains(FactorPolicyFlags::HW_FIDO2_HMAC),
        has_erk_recovery: header.erk_wrapped_pepper.is_some(),
        memory_kib: header.kdf_params.memory_kib,
        iterations: header.kdf_params.iterations,
        parallelism: header.kdf_params.parallelism,
    })
}

pub fn inspect_vault_policy_core(vault_path: &str) -> Result<VaultPolicySummary, String> {
    let store = default_mfa_store().ok();
    inspect_vault_policy_with_store(vault_path, store.as_ref())
}

#[tauri::command]
pub async fn inspect_vault_policy(vault_path: String) -> Result<VaultPolicySummary, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_vault_policy_core(&vault_path))
        .await
        .map_err(|e| format!("Errore task ispezione header vault: {e}"))?
}

/// Core testable implementation of `create_vault` with ADR-004 keyfile path & DPAPI remember options.
#[allow(clippy::too_many_arguments)]
pub fn create_vault_with_options_core<B: ClipboardBackend, S: MfaSecretStore + KeyfilePathStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    vault_path: &str,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    enable_totp_mfa: bool,
    kdf_params: KdfParams,
    keyfile_path: Option<&str>,
    remember_keyfile_path: Option<bool>,
) -> Result<CreateVaultResponse, String> {
    let validated_path = validate_local_path(vault_path, PathPolicy::VaultCreate)?;
    let mut pw_guard = Zeroizing::new(master_password);
    validate_master_password_policy(&pw_guard)?;

    let keyfile_path_opt = keyfile_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let remember_kf = remember_keyfile_path.unwrap_or(false);
    if remember_kf && keyfile_path_opt.is_none() {
        pw_guard.zeroize();
        return Err(
            "Per ricordare il percorso del Keyfile è necessario specificare un file Keyfile locale."
                .to_owned(),
        );
    }

    let mut kf_path_to_remember: Option<Zeroizing<String>> = None;
    let mut kf_guard = if let Some(raw_kf_path) = keyfile_path_opt {
        let validated_kf = validate_local_path(&raw_kf_path, PathPolicy::KeyfileExisting)?;
        let bytes = read_capped_file(&validated_kf, MAX_KEYFILE_BYTES)?;
        if bytes.is_empty() {
            pw_guard.zeroize();
            return Err("Il file Keyfile selezionato è vuoto".to_owned());
        }
        if remember_kf {
            kf_path_to_remember = Some(Zeroizing::new(validated_kf.to_string_lossy().into_owned()));
        }
        Some(bytes)
    } else {
        consume_keyfile_bytes(keyfile_bytes)
    };

    if let Some(ref kf) = kf_guard {
        if (kf.len() as u64) > MAX_KEYFILE_BYTES {
            pw_guard.zeroize();
            return Err("Keyfile supera il limite massimo consentito (10 MiB)".to_owned());
        }
    }

    let mut policy_bits = FactorPolicyFlags::PASSWORD;
    let mut factors = UnlockFactors::with_password(pw_guard.as_str());
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        policy_bits |= FactorPolicyFlags::KEYFILE;
        factors = factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }

    let policy = FactorPolicyFlags::from_bits(policy_bits)
        .map_err(|e| format!("Policy fattori non valida: {e}"))?;

    // CERT-ALT-07: use create_new_with_erk (no ERK yet until 2-step MFA confirmation completes)
    let mut session = VaultSession::create_new_with_erk(&factors, policy, kdf_params, None, None)
        .map_err(|e| format!("Errore creazione sessione vault: {e}"))?;
    drop(factors);

    let vault_id_bytes = session
        .header()
        .map_err(|e| format!("Errore lettura header vault: {e}"))?
        .vault_id;

    let sealed = session
        .seal_to_bytes()
        .map_err(|e| format!("Errore cifratura iniziale vault: {e}"))?;
    atomic_write_file(&validated_path, &sealed)
        .map_err(|e| format!("Errore scrittura atomica file .aqp: {e}"))?;

    // ADR-004: store remembered keyfile path via DPAPI ONLY AFTER vault creation succeeded.
    if let Some(path_to_remember) = kf_path_to_remember {
        mfa_store
            .store_keyfile_path(&vault_id_bytes, path_to_remember.as_str())
            .map_err(|e| format!("Errore salvataggio percorso Keyfile protetto (DPAPI): {e}"))?;
    }

    let (pending_enrollment, otpauth_uri, qr_matrix, secret_base32) = if enable_totp_mfa {
        let totp_cfg = TotpConfig::generate_random(
            OtpAlgorithm::Sha1,
            DEFAULT_OTP_DIGITS,
            DEFAULT_TOTP_PERIOD,
        )
        .map_err(|e| format!("Errore generazione seed TOTP: {e}"))?;
        let secret_b32 = totp_cfg.seed.to_base32();
        let (mut record, codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg.clone())
            .map_err(|e| format!("Errore creazione enrollment MFA: {e}"))?;
        record.protection_level = active_store_protection_level();

        let uri = OtpAuthUri::from_totp(&totp_cfg, "AQ-Pass:Vault", Some("AQ-Pass".to_owned()))
            .and_then(|u| u.to_uri_string())
            .map_err(|e| format!("Errore generazione URI otpauth: {e}"))?;
        let qr = generate_qr_matrix(uri.as_str())
            .map_err(|e| format!("Errore generazione QR offline: {e}"))?;

        let pending = PendingMfaEnrollment {
            vault_id: vault_id_bytes,
            record,
            recovery_codes: codes,
            created_at: Instant::now(),
        };
        (
            Some(pending),
            Some(uri.as_str().to_owned()),
            Some(qr),
            Some(secret_b32.as_str().to_owned()),
        )
    } else {
        (None, None, None, None)
    };

    let vault_id = Uuid::from_bytes(vault_id_bytes).to_string();
    core.session_epoch = core.session_epoch.wrapping_add(1);
    core.payload_revision = 0;
    core.session = Some(session);
    core.vault_path = Some(validated_path);
    core.autolock.reset_after_unlock(Instant::now());
    core.last_lock_reason = None;
    core.mfa_protection_level = None;
    core.pending_mfa_enrollment = pending_enrollment;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = false;
    core.last_erk_device_paired = false;
    core.clipboard_clear_failed = false;
    core.shreddable_import_files.clear();

    Ok(CreateVaultResponse {
        vault_id,
        status: core.status(),
        otpauth_uri,
        qr_matrix,
        secret_base32,
        mfa_enrollment_pending: enable_totp_mfa,
        recovery_codes: None,
        emergency_recovery_key: None,
    })
}

/// Core testable implementation of `create_vault` (`CERT-ALT-07`, `CERT-MED-05`, `MED-02`).
pub fn create_vault_core<B: ClipboardBackend, S: MfaSecretStore + KeyfilePathStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    vault_path: &str,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    enable_totp_mfa: bool,
    kdf_params: KdfParams,
) -> Result<CreateVaultResponse, String> {
    create_vault_with_options_core(
        core,
        mfa_store,
        vault_path,
        master_password,
        keyfile_bytes,
        enable_totp_mfa,
        kdf_params,
        None,
        None,
    )
}

#[tauri::command]
pub async fn create_vault(
    state: State<'_, AppState>,
    vault_path: String,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    enable_totp_mfa: bool,
    keyfile_path: Option<String>,
    remember_keyfile_path: Option<bool>,
) -> Result<CreateVaultResponse, String> {
    let validated_path = validate_local_path(&vault_path, PathPolicy::VaultCreate)?;
    let mut pw_guard = Zeroizing::new(master_password);
    validate_master_password_policy(&pw_guard)?;

    let keyfile_path_opt = keyfile_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let remember_kf = remember_keyfile_path.unwrap_or(false);
    if remember_kf && keyfile_path_opt.is_none() {
        pw_guard.zeroize();
        return Err(
            "Per ricordare il percorso del Keyfile è necessario specificare un file Keyfile locale."
                .to_owned(),
        );
    }

    if enable_totp_mfa || remember_kf {
        // Fail early on unsupported platforms before creating the vault file
        let _ = default_mfa_store()?;
    }

    let (mut kf_guard, kf_path_to_remember) = if let Some(raw_kf_path) = keyfile_path_opt {
        let validated_kf = validate_local_path(&raw_kf_path, PathPolicy::KeyfileExisting)?;
        let remember_str = if remember_kf {
            Some(Zeroizing::new(validated_kf.to_string_lossy().into_owned()))
        } else {
            None
        };
        let bytes = tauri::async_runtime::spawn_blocking(move || {
            read_capped_file(&validated_kf, MAX_KEYFILE_BYTES)
        })
        .await
        .map_err(|e| format!("Errore task lettura Keyfile: {e}"))??;
        if bytes.is_empty() {
            pw_guard.zeroize();
            return Err("Il file Keyfile selezionato è vuoto".to_owned());
        }
        (Some(bytes), remember_str)
    } else {
        (consume_keyfile_bytes(keyfile_bytes), None)
    };

    if let Some(ref kf) = kf_guard {
        if (kf.len() as u64) > MAX_KEYFILE_BYTES {
            pw_guard.zeroize();
            return Err("Keyfile supera il limite massimo consentito (10 MiB)".to_owned());
        }
    }

    let protection_level = active_store_protection_level();

    let (session, vault_id_bytes, pending_enrollment, otpauth_uri, qr_matrix, secret_base32) =
        tauri::async_runtime::spawn_blocking(move || {
            let mut policy_bits = FactorPolicyFlags::PASSWORD;
            let mut factors = UnlockFactors::with_password(pw_guard.as_str());
            pw_guard.zeroize();
            if let Some(ref mut kf) = kf_guard {
                policy_bits |= FactorPolicyFlags::KEYFILE;
                factors = factors.with_keyfile(kf.as_slice().to_vec());
                kf.zeroize();
            }

            let policy = FactorPolicyFlags::from_bits(policy_bits)
                .map_err(|e| format!("Policy fattori non valida: {e}"))?;
            let kdf_params = KdfParams::default();

            let mut session =
                VaultSession::create_new_with_erk(&factors, policy, kdf_params, None, None)
                    .map_err(|e| format!("Errore creazione sessione vault: {e}"))?;
            drop(factors);

            let vault_id_bytes = session
                .header()
                .map_err(|e| format!("Errore header vault: {e}"))?
                .vault_id;

            let sealed = session
                .seal_to_bytes()
                .map_err(|e| format!("Errore cifratura iniziale vault: {e}"))?;
            atomic_write_file(&validated_path, &sealed)
                .map_err(|e| format!("Errore scrittura atomica file .aqp: {e}"))?;

            // ADR-004: store remembered keyfile path via DPAPI ONLY AFTER vault creation succeeded.
            if let Some(path_to_remember) = kf_path_to_remember {
                let store = default_mfa_store()?;
                store
                    .store_keyfile_path(&vault_id_bytes, path_to_remember.as_str())
                    .map_err(|e| {
                        format!("Errore salvataggio percorso Keyfile protetto (DPAPI): {e}")
                    })?;
            }

            if enable_totp_mfa {
                let totp_cfg = TotpConfig::generate_random(
                    OtpAlgorithm::Sha1,
                    DEFAULT_OTP_DIGITS,
                    DEFAULT_TOTP_PERIOD,
                )
                .map_err(|e| format!("Errore generazione seed TOTP: {e}"))?;
                let secret_b32 = totp_cfg.seed.to_base32();
                let (mut record, codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg.clone())
                    .map_err(|e| format!("Errore creazione enrollment MFA: {e}"))?;
                record.protection_level = protection_level;

                let uri = OtpAuthUri::from_totp(
                    &totp_cfg,
                    "AQ-Pass:Vault",
                    Some("AQ-Pass".to_owned()),
                )
                .and_then(|u| u.to_uri_string())
                .map_err(|e| format!("Errore generazione URI otpauth: {e}"))?;
                let qr = generate_qr_matrix(uri.as_str())
                    .map_err(|e| format!("Errore generazione QR offline: {e}"))?;

                let pending = PendingMfaEnrollment {
                    vault_id: vault_id_bytes,
                    record,
                    recovery_codes: codes,
                    created_at: Instant::now(),
                };
                Ok::<_, String>((
                    session,
                    vault_id_bytes,
                    Some(pending),
                    Some(uri.as_str().to_owned()),
                    Some(qr),
                    Some(secret_b32.as_str().to_owned()),
                ))
            } else {
                Ok::<_, String>((session, vault_id_bytes, None, None, None, None))
            }
        })
        .await
        .map_err(|e| format!("Errore task create_vault: {e}"))??;

    let vault_id = Uuid::from_bytes(vault_id_bytes).to_string();
    let validated_existing = validate_local_path(&vault_path, PathPolicy::VaultExisting)?;

    let mut core = state.lock_core()?;
    core.session_epoch = core.session_epoch.wrapping_add(1);
    core.payload_revision = 0;
    core.session = Some(session);
    core.vault_path = Some(validated_existing);
    core.autolock.reset_after_unlock(Instant::now());
    core.last_lock_reason = None;
    core.mfa_protection_level = None;
    core.pending_mfa_enrollment = pending_enrollment;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = false;
    core.last_erk_device_paired = false;
    core.clipboard_clear_failed = false;
    core.shreddable_import_files.clear();

    Ok(CreateVaultResponse {
        vault_id,
        status: core.status(),
        otpauth_uri,
        qr_matrix,
        secret_base32,
        mfa_enrollment_pending: enable_totp_mfa,
        recovery_codes: None,
        emergency_recovery_key: None,
    })
}

fn format_mfa_lockout_error(retry_after_secs: u64) -> String {
    format!("Troppi tentativi falliti. Riprova tra {retry_after_secs} secondi.")
}

/// Core testable implementation of `unlock_vault` with ADR-004 keyfile path & DPAPI remember options.
#[allow(clippy::too_many_arguments)]
pub fn unlock_vault_with_keyfile_options_core<
    B: ClipboardBackend,
    S: MfaSecretStore + KeyfilePathStore,
>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    vault_path: &str,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    totp_code_input: Option<String>,
    recovery_code_input: Option<String>,
    keyfile_path: Option<&str>,
    use_remembered_keyfile: Option<bool>,
    remember_keyfile_path: Option<bool>,
) -> Result<VaultStatusDto, String> {
    let validated_path = validate_local_path(vault_path, PathPolicy::VaultExisting)?;
    let mut pw_guard = Zeroizing::new(master_password);

    let data = read_capped_file(&validated_path, MAX_VAULT_FILE_BYTES)?;
    let header = inspect_header(&data).map_err(|e| format!("File .aqp non valido: {e}"))?;

    let mut kf_path_to_remember: Option<Zeroizing<String>> = None;
    let keyfile_path_opt = keyfile_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut kf_guard = if use_remembered_keyfile.unwrap_or(false) {
        let remembered = match mfa_store.load_keyfile_path(&header.vault_id) {
            Ok(p) => p,
            Err(MfaError::KeyfilePathNotFound) => {
                pw_guard.zeroize();
                return Err(
                    "Nessun percorso Keyfile memorizzato per questo vault. Seleziona manualmente il Keyfile."
                        .to_owned(),
                );
            }
            Err(e) => {
                pw_guard.zeroize();
                return Err(format!(
                    "Impossibile leggere il percorso Keyfile memorizzato (DPAPI): {e}"
                ));
            }
        };
        let validated_kf = match validate_local_path(remembered.as_str(), PathPolicy::KeyfileExisting) {
            Ok(p) => p,
            Err(_) => {
                drop(remembered);
                pw_guard.zeroize();
                return Err(MISSING_REMEMBERED_KEYFILE_ERROR.to_owned());
            }
        };
        drop(remembered);
        let bytes = match read_capped_file(&validated_kf, MAX_KEYFILE_BYTES) {
            Ok(b) if !b.is_empty() => b,
            _ => {
                pw_guard.zeroize();
                return Err(MISSING_REMEMBERED_KEYFILE_ERROR.to_owned());
            }
        };
        Some(bytes)
    } else if let Some(raw_kf_path) = keyfile_path_opt {
        let validated_kf = validate_local_path(&raw_kf_path, PathPolicy::KeyfileExisting)?;
        let bytes = read_capped_file(&validated_kf, MAX_KEYFILE_BYTES)?;
        if bytes.is_empty() {
            pw_guard.zeroize();
            return Err("Il file Keyfile selezionato è vuoto".to_owned());
        }
        if remember_keyfile_path.unwrap_or(false) {
            kf_path_to_remember = Some(Zeroizing::new(validated_kf.to_string_lossy().into_owned()));
        }
        Some(bytes)
    } else {
        let guard = consume_keyfile_bytes(keyfile_bytes);
        if let Some(ref kf) = guard {
            if (kf.len() as u64) > MAX_KEYFILE_BYTES {
                pw_guard.zeroize();
                return Err("Keyfile supera il limite massimo consentito (10 MiB)".to_owned());
            }
        }
        guard
    };

    if header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE) && kf_guard.is_none() {
        pw_guard.zeroize();
        return Err("Questo vault richiede il Keyfile caricato in memoria.".to_owned());
    }

    let mut factors = UnlockFactors::with_password(pw_guard.as_str());
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        factors = factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }

    let now_unix = current_unix_secs()?;
    let requires_mfa = header.factor_policy_flags.requires_os_pepper();
    let mut pending_consumption: Option<PendingMfaConsumption> = None;
    let mut protection_level: Option<MfaProtectionLevel> = None;

    if requires_mfa {
        let totp_trimmed = totp_code_input
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let rec_trimmed = recovery_code_input
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mfa_result = if let Some(code) = totp_trimmed {
            MfaUnlockGate::verify_totp_readonly(
                mfa_store,
                &core.replay_guard,
                &header.vault_id,
                code,
                now_unix,
            )
        } else if let Some(rec) = rec_trimmed {
            MfaUnlockGate::verify_recovery_code_readonly(
                mfa_store,
                &header.vault_id,
                rec,
                now_unix,
            )
        } else {
            return Err(
                "Inserire il codice TOTP a 6 cifre oppure un codice di recupero.".to_owned(),
            );
        };

        match mfa_result {
            Ok((pepper, consumption)) => {
                factors = factors.with_os_mfa_pepper(*pepper);
                pending_consumption = Some(consumption);
                protection_level = mfa_store
                    .load_enrollment(&header.vault_id)
                    .ok()
                    .map(|r| r.protection_level);
            }
            Err(MfaError::TemporarilyLocked { retry_after_secs }) => {
                return Err(format_mfa_lockout_error(retry_after_secs));
            }
            Err(_) => {
                if let Ok(Some(backoff)) =
                    MfaUnlockGate::record_mfa_failure(mfa_store, &header.vault_id, now_unix)
                {
                    return Err(format_mfa_lockout_error(backoff));
                }
                return Err(UNIFORM_UNLOCK_ERROR.to_owned());
            }
        }
    }

    let session = match VaultSession::open_from_bytes(&data, &factors) {
        Ok(s) => s,
        Err(_) => {
            if requires_mfa {
                if let Ok(Some(backoff)) =
                    MfaUnlockGate::record_mfa_failure(mfa_store, &header.vault_id, now_unix)
                {
                    return Err(format_mfa_lockout_error(backoff));
                }
            }
            return Err(UNIFORM_UNLOCK_ERROR.to_owned());
        }
    };
    drop(factors);

    if let Some(consumption) = pending_consumption {
        MfaUnlockGate::commit_mfa_consumption(
            mfa_store,
            &mut core.replay_guard,
            &header.vault_id,
            consumption,
        )
        .map_err(|_| UNIFORM_UNLOCK_ERROR.to_owned())?;
    }

    // ADR-004: store remembered keyfile path via DPAPI ONLY AFTER Argon2id + AEAD + MFA unlock succeeded.
    if let Some(path_to_remember) = kf_path_to_remember {
        if header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE) {
            mfa_store
                .store_keyfile_path(&header.vault_id, path_to_remember.as_str())
                .map_err(|e| format!("Errore salvataggio percorso Keyfile protetto (DPAPI): {e}"))?;
        }
    }

    core.session_epoch = core.session_epoch.wrapping_add(1);
    core.payload_revision = 0;
    core.session = Some(session);
    core.vault_path = Some(validated_path);
    core.autolock.reset_after_unlock(Instant::now());
    core.last_lock_reason = None;
    core.mfa_protection_level = protection_level;
    core.pending_mfa_enrollment = None;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = false;
    core.last_erk_device_paired = false;
    core.clipboard_clear_failed = false;
    core.shreddable_import_files.clear();

    Ok(core.status())
}

/// Core testable implementation of `unlock_vault` (`ALT-01` + `MED-01` + `CERT-MED-06` two-phase MFA).
pub fn unlock_vault_core<B: ClipboardBackend, S: MfaSecretStore + KeyfilePathStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    vault_path: &str,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    totp_code_input: Option<String>,
    recovery_code_input: Option<String>,
) -> Result<VaultStatusDto, String> {
    unlock_vault_with_keyfile_options_core(
        core,
        mfa_store,
        vault_path,
        master_password,
        keyfile_bytes,
        totp_code_input,
        recovery_code_input,
        None,
        None,
        None,
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn unlock_vault(
    state: State<'_, AppState>,
    vault_path: String,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    totp_code: Option<String>,
    recovery_code: Option<String>,
    keyfile_path: Option<String>,
    use_remembered_keyfile: Option<bool>,
    remember_keyfile_path: Option<bool>,
) -> Result<VaultStatusDto, String> {
    // CERT-MED-06: serialize unlock attempts so concurrent calls cannot bypass MFA backoff during Argon2id
    let _unlock_guard = state.unlock_lock.lock().await;

    let validated_path = validate_local_path(&vault_path, PathPolicy::VaultExisting)?;
    let mut pw_guard = Zeroizing::new(master_password);

    let data = tauri::async_runtime::spawn_blocking({
        let p = validated_path.clone();
        move || read_capped_file(&p, MAX_VAULT_FILE_BYTES)
    })
    .await
    .map_err(|e| format!("Errore lettura file .aqp: {e}"))??;

    let header = inspect_header(&data).map_err(|e| format!("File .aqp non valido: {e}"))?;

    let mut kf_path_to_remember: Option<Zeroizing<String>> = None;
    let keyfile_path_opt = keyfile_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut kf_guard = if use_remembered_keyfile.unwrap_or(false) {
        let vault_id = header.vault_id;
        let bytes = tauri::async_runtime::spawn_blocking(move || {
            let store = default_mfa_store()?;
            let remembered = match store.load_keyfile_path(&vault_id) {
                Ok(p) => p,
                Err(MfaError::KeyfilePathNotFound) => {
                    return Err(
                        "Nessun percorso Keyfile memorizzato per questo vault. Seleziona manualmente il Keyfile."
                            .to_owned(),
                    );
                }
                Err(e) => {
                    return Err(format!(
                        "Impossibile leggere il percorso Keyfile memorizzato (DPAPI): {e}"
                    ));
                }
            };
            let validated_kf =
                match validate_local_path(remembered.as_str(), PathPolicy::KeyfileExisting) {
                    Ok(p) => p,
                    Err(_) => {
                        drop(remembered);
                        return Err(MISSING_REMEMBERED_KEYFILE_ERROR.to_owned());
                    }
                };
            drop(remembered);
            match read_capped_file(&validated_kf, MAX_KEYFILE_BYTES) {
                Ok(b) if !b.is_empty() => Ok(b),
                _ => Err(MISSING_REMEMBERED_KEYFILE_ERROR.to_owned()),
            }
        })
        .await
        .map_err(|e| format!("Errore task lettura Keyfile memorizzato: {e}"))??;
        Some(bytes)
    } else if let Some(raw_kf_path) = keyfile_path_opt {
        let validated_kf = validate_local_path(&raw_kf_path, PathPolicy::KeyfileExisting)?;
        if remember_keyfile_path.unwrap_or(false) {
            // Fail early on unsupported platforms
            let _ = default_mfa_store()?;
            kf_path_to_remember = Some(Zeroizing::new(validated_kf.to_string_lossy().into_owned()));
        }
        let bytes = tauri::async_runtime::spawn_blocking(move || {
            read_capped_file(&validated_kf, MAX_KEYFILE_BYTES)
        })
        .await
        .map_err(|e| format!("Errore task lettura Keyfile: {e}"))??;
        if bytes.is_empty() {
            pw_guard.zeroize();
            return Err("Il file Keyfile selezionato è vuoto".to_owned());
        }
        Some(bytes)
    } else {
        let guard = consume_keyfile_bytes(keyfile_bytes);
        if let Some(ref kf) = guard {
            if (kf.len() as u64) > MAX_KEYFILE_BYTES {
                pw_guard.zeroize();
                return Err("Keyfile supera il limite massimo consentito (10 MiB)".to_owned());
            }
        }
        guard
    };

    if header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE) && kf_guard.is_none() {
        pw_guard.zeroize();
        return Err("Questo vault richiede il Keyfile caricato in memoria.".to_owned());
    }

    let mut factors = UnlockFactors::with_password(pw_guard.as_str());
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        factors = factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }

    let now_unix = current_unix_secs()?;
    let requires_mfa = header.factor_policy_flags.requires_os_pepper();
    let mut pending_consumption: Option<PendingMfaConsumption> = None;
    let mut protection_level: Option<MfaProtectionLevel> = None;

    if requires_mfa {
        let store = default_mfa_store()?;
        let totp_trimmed = totp_code.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let rec_trimmed = recovery_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mfa_result = {
            let core = state.lock_core()?;
            if let Some(code) = totp_trimmed {
                MfaUnlockGate::verify_totp_readonly(
                    &store,
                    &core.replay_guard,
                    &header.vault_id,
                    code,
                    now_unix,
                )
            } else if let Some(rec) = rec_trimmed {
                MfaUnlockGate::verify_recovery_code_readonly(
                    &store,
                    &header.vault_id,
                    rec,
                    now_unix,
                )
            } else {
                return Err(
                    "Inserire il codice TOTP a 6 cifre oppure un codice di recupero.".to_owned(),
                );
            }
        };

        match mfa_result {
            Ok((pepper, consumption)) => {
                factors = factors.with_os_mfa_pepper(*pepper);
                pending_consumption = Some(consumption);
                protection_level = store
                    .load_enrollment(&header.vault_id)
                    .ok()
                    .map(|r| r.protection_level);
            }
            Err(MfaError::TemporarilyLocked { retry_after_secs }) => {
                return Err(format_mfa_lockout_error(retry_after_secs));
            }
            Err(_) => {
                if let Ok(Some(backoff)) =
                    MfaUnlockGate::record_mfa_failure(&store, &header.vault_id, now_unix)
                {
                    return Err(format_mfa_lockout_error(backoff));
                }
                return Err(UNIFORM_UNLOCK_ERROR.to_owned());
            }
        }
    }

    let open_res = tauri::async_runtime::spawn_blocking(move || {
        VaultSession::open_from_bytes(&data, &factors)
    })
    .await
    .map_err(|e| format!("Errore task unlock_vault: {e}"))?;

    let session = match open_res {
        Ok(s) => s,
        Err(_) => {
            if requires_mfa {
                if let Ok(store) = default_mfa_store() {
                    if let Ok(Some(backoff)) =
                        MfaUnlockGate::record_mfa_failure(&store, &header.vault_id, now_unix)
                    {
                        return Err(format_mfa_lockout_error(backoff));
                    }
                }
            }
            return Err(UNIFORM_UNLOCK_ERROR.to_owned());
        }
    };

    let mut core = state.lock_core()?;
    if let Some(consumption) = pending_consumption {
        let store = default_mfa_store()?;
        MfaUnlockGate::commit_mfa_consumption(
            &store,
            &mut core.replay_guard,
            &header.vault_id,
            consumption,
        )
        .map_err(|_| UNIFORM_UNLOCK_ERROR.to_owned())?;
    }

    // ADR-004: store remembered keyfile path via DPAPI ONLY AFTER Argon2id + AEAD + MFA unlock succeeded.
    if let Some(path_to_remember) = kf_path_to_remember {
        if header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE) {
            let store = default_mfa_store()?;
            store
                .store_keyfile_path(&header.vault_id, path_to_remember.as_str())
                .map_err(|e| format!("Errore salvataggio percorso Keyfile protetto (DPAPI): {e}"))?;
        }
    }

    core.session_epoch = core.session_epoch.wrapping_add(1);
    core.payload_revision = 0;
    core.session = Some(session);
    core.vault_path = Some(validated_path);
    core.autolock.reset_after_unlock(Instant::now());
    core.last_lock_reason = None;
    core.mfa_protection_level = protection_level;
    core.pending_mfa_enrollment = None;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = false;
    core.last_erk_device_paired = false;
    core.clipboard_clear_failed = false;
    core.shreddable_import_files.clear();

    Ok(core.status())
}

#[tauri::command]
pub fn lock_vault(state: State<'_, AppState>) -> Result<VaultStatusDto, String> {
    let mut core = state.lock_core()?;
    let outcome = core.lock_now(LockReason::Manual);
    Ok(outcome.status)
}

#[tauri::command]
pub fn get_vault_status(state: State<'_, AppState>) -> Result<VaultStatusDto, String> {
    let core = state.lock_core()?;
    Ok(core.status())
}

/// Core testable implementation of `change_master_password` (`CERT-CRIT-01`, `CERT-CRIT-02`).
#[allow(clippy::too_many_arguments)]
pub fn change_master_password_core<B: ClipboardBackend, S: MfaSecretStore + KeyfilePathStore>(
    core: &mut CoreState<B>,
    mfa_store: &S,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_totp_code: Option<String>,
    new_master_password: String,
    new_keyfile_bytes: Option<Vec<u8>>,
    remove_keyfile: Option<bool>,
    kdf_params_override: Option<KdfParams>,
) -> Result<VaultStatusDto, String> {
    let mut cur_pw = Zeroizing::new(current_master_password);
    let mut cur_kf = consume_keyfile_bytes(current_keyfile_bytes);
    let mut new_pw = Zeroizing::new(new_master_password);
    validate_master_password_policy(&new_pw)?;
    let mut new_kf = consume_keyfile_bytes(new_keyfile_bytes);
    let replaced_keyfile = new_kf.is_some();
    if let Some(ref kf) = new_kf {
        if (kf.len() as u64) > MAX_KEYFILE_BYTES {
            cur_pw.zeroize();
            new_pw.zeroize();
            return Err("Keyfile supera il limite massimo consentito (10 MiB)".to_owned());
        }
    }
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

    let (resolved_pepper, pending_consumption) = verify_current_session_factors(
        core,
        Some(mfa_store),
        &header,
        cur_pw.as_str(),
        cur_kf.as_ref().map(|v| v.as_slice()),
        current_totp_code.as_deref(),
        None,
        None,
        now_unix,
    )?;
    cur_pw.zeroize();

    let mut new_policy_bits = FactorPolicyFlags::PASSWORD;
    let mut new_factors = UnlockFactors::with_password(new_pw.as_str());
    new_pw.zeroize();

    let had_keyfile = header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE);
    let explicit_remove = remove_keyfile.unwrap_or(false);

    if let Some(ref mut kf) = new_kf {
        new_policy_bits |= FactorPolicyFlags::KEYFILE;
        new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    } else if had_keyfile && !explicit_remove {
        // CERT-CRIT-01: preserve current keyfile unless removal was explicitly requested
        let existing_kf = cur_kf.as_ref().ok_or_else(|| {
            "Keyfile corrente obbligatorio per preservare la policy Keyfile".to_owned()
        })?;
        new_policy_bits |= FactorPolicyFlags::KEYFILE;
        new_factors = new_factors.with_keyfile(existing_kf.as_slice().to_vec());
    }
    if let Some(ref mut kf) = cur_kf {
        kf.zeroize();
    }

    if header.factor_policy_flags.requires_os_pepper() {
        new_policy_bits |= header.factor_policy_flags.bits()
            & (FactorPolicyFlags::OS_TPM_DPAPI | FactorPolicyFlags::EXT_TOTP_GATE);
        let pepper = resolved_pepper.ok_or_else(|| {
            "Impossibile risolvere il pepper MFA corrente per il rekey".to_owned()
        })?;
        new_factors = new_factors.with_os_mfa_pepper(*pepper);
    }

    let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
        .map_err(|e| format!("Policy fattori non valida: {e}"))?;
    let kdf_params = kdf_params_override.unwrap_or(header.kdf_params);

    let (staged, sealed) = {
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        session
            .rekey_preview(
                &new_factors,
                new_policy,
                kdf_params,
                header.erk_wrapped_pepper,
                None,
            )
            .map_err(|e| format!("Errore cambio Master Password (rekey): {e}"))?
    };
    drop(new_factors);

    atomic_write_file(&vault_path, &sealed)
        .map_err(|e| format!("Errore scrittura atomica vault dopo rekey: {e}"))?;

    if let Some(consumption) = pending_consumption {
        let _ = MfaUnlockGate::commit_mfa_consumption(
            mfa_store,
            &mut core.replay_guard,
            &header.vault_id,
            consumption,
        );
    }

    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit rekey".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit cambio Master Password: {e}"))?;
    if remove_keyfile.unwrap_or(false) || replaced_keyfile {
        let _ = mfa_store.delete_keyfile_path(&header.vault_id);
    }
    core.payload_revision = core.payload_revision.wrapping_add(1);
    core.autolock.record_activity(Instant::now());
    Ok(core.status())
}

#[tauri::command]
pub async fn change_master_password(
    state: State<'_, AppState>,
    current_master_password: String,
    current_keyfile_bytes: Option<Vec<u8>>,
    current_totp_code: Option<String>,
    new_master_password: String,
    new_keyfile_bytes: Option<Vec<u8>>,
    remove_keyfile: Option<bool>,
) -> Result<VaultStatusDto, String> {
    let _io_guard = state.io_write_lock.lock().await;
    let mut cur_pw = Zeroizing::new(current_master_password);
    let mut cur_kf = consume_keyfile_bytes(current_keyfile_bytes);
    let mut new_pw = Zeroizing::new(new_master_password);
    validate_master_password_policy(&new_pw)?;
    let mut new_kf = consume_keyfile_bytes(new_keyfile_bytes);
    let replaced_keyfile = new_kf.is_some();
    if let Some(ref kf) = new_kf {
        if (kf.len() as u64) > MAX_KEYFILE_BYTES {
            cur_pw.zeroize();
            new_pw.zeroize();
            return Err("Keyfile supera il limite massimo consentito (10 MiB)".to_owned());
        }
    }
    let now_unix = current_unix_secs()?;

    let (
        vault_path,
        vault_id_bytes,
        captured_epoch,
        captured_rev,
        staged,
        sealed,
        pending_consumption,
    ) = {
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

        let requires_mfa = header.factor_policy_flags.requires_os_pepper();
        let store = if requires_mfa {
            Some(default_mfa_store()?)
        } else {
            None
        };

        let (resolved_pepper, pending_consumption) = verify_current_session_factors(
            &mut core,
            store.as_ref(),
            &header,
            cur_pw.as_str(),
            cur_kf.as_ref().map(|v| v.as_slice()),
            current_totp_code.as_deref(),
            None,
            None,
            now_unix,
        )?;
        cur_pw.zeroize();

        let mut new_policy_bits = FactorPolicyFlags::PASSWORD;
        let mut new_factors = UnlockFactors::with_password(new_pw.as_str());
        new_pw.zeroize();

        let had_keyfile = header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE);
        let explicit_remove = remove_keyfile.unwrap_or(false);

        if let Some(ref mut kf) = new_kf {
            new_policy_bits |= FactorPolicyFlags::KEYFILE;
            new_factors = new_factors.with_keyfile(kf.as_slice().to_vec());
            kf.zeroize();
        } else if had_keyfile && !explicit_remove {
            let existing_kf = cur_kf.as_ref().ok_or_else(|| {
                "Keyfile corrente obbligatorio per preservare la policy Keyfile".to_owned()
            })?;
            new_policy_bits |= FactorPolicyFlags::KEYFILE;
            new_factors = new_factors.with_keyfile(existing_kf.as_slice().to_vec());
        }
        if let Some(ref mut kf) = cur_kf {
            kf.zeroize();
        }

        if requires_mfa {
            new_policy_bits |= header.factor_policy_flags.bits()
                & (FactorPolicyFlags::OS_TPM_DPAPI | FactorPolicyFlags::EXT_TOTP_GATE);
            let pepper = resolved_pepper.ok_or_else(|| {
                "Impossibile risolvere il pepper MFA corrente per il rekey".to_owned()
            })?;
            new_factors = new_factors.with_os_mfa_pepper(*pepper);
        }

        let new_policy = FactorPolicyFlags::from_bits(new_policy_bits)
            .map_err(|e| format!("Policy non valida: {e}"))?;

        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let (staged, sealed) = session
            .rekey_preview(
                &new_factors,
                new_policy,
                header.kdf_params,
                header.erk_wrapped_pepper,
                None,
            )
            .map_err(|e| format!("Errore cambio Master Password: {e}"))?;
        drop(new_factors);

        (
            vault_path,
            header.vault_id,
            captured_epoch,
            captured_rev,
            staged,
            sealed,
            pending_consumption,
        )
    };

    tauri::async_runtime::spawn_blocking(move || {
        atomic_write_file(&vault_path, &sealed)
            .map_err(|e| format!("Errore scrittura atomica vault: {e}"))
    })
    .await
    .map_err(|e| format!("Errore task change_master_password: {e}"))??;

    let mut core = state.lock_core()?;
    if core.session_epoch != captured_epoch || core.payload_revision != captured_rev {
        drop(staged);
        return Err(
            "Sessione vault bloccata o modificata durante il cambio Master Password; riaprire il vault"
                .to_owned(),
        );
    }
    if let Some(consumption) = pending_consumption {
        if let Ok(store) = default_mfa_store() {
            let _ = MfaUnlockGate::commit_mfa_consumption(
                &store,
                &mut core.replay_guard,
                &vault_id_bytes,
                consumption,
            );
        }
    }
    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit cambio password".to_owned())?;
    session
        .commit_rekey(staged)
        .map_err(|e| format!("Errore commit cambio Master Password: {e}"))?;
    if remove_keyfile.unwrap_or(false) || replaced_keyfile {
        if let Ok(store) = default_mfa_store() {
            let _ = store.delete_keyfile_path(&vault_id_bytes);
        }
    }
    core.payload_revision = core.payload_revision.wrapping_add(1);
    Ok(core.status())
}

/// Core testable implementation of `recover_vault_with_erk` with optional
/// ADR-005 Multi-Device Pairing (`authorize_this_device`).
pub fn recover_vault_with_erk_with_store_core<B: ClipboardBackend, S: MfaSecretStore>(
    core: &mut CoreState<B>,
    mfa_store: Option<&S>,
    vault_path: &str,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    emergency_recovery_key: String,
    authorize_this_device: bool,
) -> Result<VaultStatusDto, String> {
    let validated_path = validate_local_path(vault_path, PathPolicy::VaultExisting)?;
    let mut pw_guard = Zeroizing::new(master_password);
    let mut kf_guard = consume_keyfile_bytes(keyfile_bytes);
    let erk_str = Zeroizing::new(emergency_recovery_key);

    let data = read_capped_file(&validated_path, MAX_VAULT_FILE_BYTES)?;
    let header = inspect_header(&data).map_err(|e| format!("File .aqp non valido: {e}"))?;

    let wrapped_pepper = header.erk_wrapped_pepper.ok_or_else(|| {
        "Questo vault non contiene un blocco Emergency Recovery Kit (AQVault v2)".to_owned()
    })?;

    if header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE) && kf_guard.is_none() {
        pw_guard.zeroize();
        return Err(
            "Questo vault richiede il Keyfile oltre all'Emergency Recovery Key.".to_owned(),
        );
    }

    let erk = EmergencyRecoveryKey::parse_formatted(erk_str.as_str()).map_err(|_| {
        "Emergency Recovery Key non valido (formato atteso: AQ-ERK-v1-...)".to_owned()
    })?;
    let pepper = unwrap_pepper_with_erk(&erk, &header.vault_id, &wrapped_pepper)
        .map_err(|_| UNIFORM_UNLOCK_ERROR.to_owned())?;

    let mut factors = UnlockFactors::with_password(pw_guard.as_str()).with_os_mfa_pepper(*pepper);
    pw_guard.zeroize();
    if let Some(ref mut kf) = kf_guard {
        factors = factors.with_keyfile(kf.as_slice().to_vec());
        kf.zeroize();
    }

    let session = VaultSession::open_from_bytes(&data, &factors)
        .map_err(|_| UNIFORM_UNLOCK_ERROR.to_owned())?;
    drop(factors);

    let mut device_paired = false;
    let mut paired_protection_level: Option<MfaProtectionLevel> = None;
    if authorize_this_device {
        if let Some(store) = mfa_store {
            if let Ok(Some(mut bundle)) = session.mfa_pairing_bundle() {
                let protection_level = active_store_protection_level();
                let record = MfaEnrollmentRecord {
                    os_mfa_pepper: pepper.clone(),
                    totp_config: bundle.totp_config.clone(),
                    recovery_code_salt: bundle.recovery_code_salt,
                    recovery_code_hashes: bundle.recovery_code_hashes.clone(),
                    failed_attempts: 0,
                    locked_until_unix: None,
                    last_totp_step: None,
                    protection_level,
                };
                bundle.zeroize();
                store
                    .store_enrollment(&header.vault_id, &record)
                    .map_err(|e| format!("Errore salvataggio pairing MFA locale (DPAPI): {e}"))?;
                device_paired = true;
                paired_protection_level = Some(protection_level);
            }
        }
    }

    core.session_epoch = core.session_epoch.wrapping_add(1);
    core.payload_revision = 0;
    core.session = Some(session);
    core.vault_path = Some(validated_path);
    core.autolock.reset_after_unlock(Instant::now());
    core.last_lock_reason = None;
    core.mfa_protection_level = paired_protection_level;
    core.pending_mfa_enrollment = None;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = true;
    core.last_erk_device_paired = device_paired;
    core.clipboard_clear_failed = false;
    core.shreddable_import_files.clear();

    Ok(core.status())
}

/// Core testable implementation of `recover_vault_with_erk` (`ALT-08`).
pub fn recover_vault_with_erk_core<B: ClipboardBackend>(
    core: &mut CoreState<B>,
    vault_path: &str,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    emergency_recovery_key: String,
) -> Result<VaultStatusDto, String> {
    recover_vault_with_erk_with_store_core::<B, ActiveMfaStore>(
        core,
        None,
        vault_path,
        master_password,
        keyfile_bytes,
        emergency_recovery_key,
        false,
    )
}

#[tauri::command]
pub async fn recover_vault_with_erk(
    state: State<'_, AppState>,
    vault_path: String,
    master_password: String,
    keyfile_bytes: Option<Vec<u8>>,
    emergency_recovery_key: String,
    authorize_this_device: Option<bool>,
) -> Result<VaultStatusDto, String> {
    let _unlock_guard = state.unlock_lock.lock().await;
    let do_pair = authorize_this_device.unwrap_or(false);

    let validated_path = validate_local_path(&vault_path, PathPolicy::VaultExisting)?;
    let mut pw_guard = Zeroizing::new(master_password);
    let mut kf_guard = consume_keyfile_bytes(keyfile_bytes);
    let erk_str = Zeroizing::new(emergency_recovery_key);

    let p_clone = validated_path.clone();
    let (session, device_paired, paired_protection_level) =
        tauri::async_runtime::spawn_blocking(move || {
            let data = read_capped_file(&p_clone, MAX_VAULT_FILE_BYTES)?;
            let header = inspect_header(&data).map_err(|e| format!("File .aqp non valido: {e}"))?;
            let wrapped_pepper = header.erk_wrapped_pepper.ok_or_else(|| {
                "Questo vault non contiene un blocco Emergency Recovery Kit (AQVault v2)".to_owned()
            })?;
            if header.factor_policy_flags.contains(FactorPolicyFlags::KEYFILE) && kf_guard.is_none()
            {
                pw_guard.zeroize();
                return Err(
                    "Questo vault richiede il Keyfile oltre all'Emergency Recovery Key.".to_owned(),
                );
            }
            let erk = EmergencyRecoveryKey::parse_formatted(erk_str.as_str()).map_err(|_| {
                "Emergency Recovery Key non valido (formato atteso: AQ-ERK-v1-...)".to_owned()
            })?;
            let pepper = unwrap_pepper_with_erk(&erk, &header.vault_id, &wrapped_pepper)
                .map_err(|_| UNIFORM_UNLOCK_ERROR.to_owned())?;

            let mut factors =
                UnlockFactors::with_password(pw_guard.as_str()).with_os_mfa_pepper(*pepper);
            pw_guard.zeroize();
            if let Some(ref mut kf) = kf_guard {
                factors = factors.with_keyfile(kf.as_slice().to_vec());
                kf.zeroize();
            }
            let session = VaultSession::open_from_bytes(&data, &factors)
                .map_err(|_| UNIFORM_UNLOCK_ERROR.to_owned())?;
            drop(factors);

            let mut device_paired = false;
            let mut paired_protection_level: Option<MfaProtectionLevel> = None;
            if do_pair {
                if let Ok(Some(mut bundle)) = session.mfa_pairing_bundle() {
                    let store = default_mfa_store()?;
                    let protection_level = active_store_protection_level();
                    let record = MfaEnrollmentRecord {
                        os_mfa_pepper: pepper.clone(),
                        totp_config: bundle.totp_config.clone(),
                        recovery_code_salt: bundle.recovery_code_salt,
                        recovery_code_hashes: bundle.recovery_code_hashes.clone(),
                        failed_attempts: 0,
                        locked_until_unix: None,
                        last_totp_step: None,
                        protection_level,
                    };
                    bundle.zeroize();
                    store
                        .store_enrollment(&header.vault_id, &record)
                        .map_err(|e| {
                            format!("Errore salvataggio pairing MFA locale (DPAPI): {e}")
                        })?;
                    device_paired = true;
                    paired_protection_level = Some(protection_level);
                }
            }

            Ok::<_, String>((session, device_paired, paired_protection_level))
        })
        .await
        .map_err(|e| format!("Errore task recover_vault_with_erk: {e}"))??;

    let mut core = state.lock_core()?;
    core.session_epoch = core.session_epoch.wrapping_add(1);
    core.payload_revision = 0;
    core.session = Some(session);
    core.vault_path = Some(validated_path);
    core.autolock.reset_after_unlock(Instant::now());
    core.last_lock_reason = None;
    core.mfa_protection_level = paired_protection_level;
    core.pending_mfa_enrollment = None;
    core.pending_mfa_rotation = None;
    core.unlocked_via_erk = true;
    core.last_erk_device_paired = device_paired;
    core.clipboard_clear_failed = false;
    core.shreddable_import_files.clear();

    Ok(core.status())
}

/// Generates a fresh 32-byte (256-bit) CSPRNG keyfile (`.keyx` / `.key` / `.bin`), refusing overwrite
/// via atomic `create_new(true)` + `sync_all()` (`CERT-MED-09`).
/// Never echoes the local filesystem path back over IPC; returns raw bytes so the UI can load them
/// directly into ephemeral RAM (`ZeroizeOnDrop` + redacted `Debug`).
#[tauri::command]
pub async fn generate_keyfile_to_path(target_path: String) -> Result<KeyfileGeneratedDto, String> {
    let validated = validate_local_path(&target_path, PathPolicy::KeyfileCreate)?;

    let (bytes_written, digest, keyfile_bytes) = tauri::async_runtime::spawn_blocking(move || {
        let raw = Zeroizing::new(
            generate_random_bytes::<32>().map_err(|e| format!("Errore CSPRNG keyfile: {e}"))?,
        );
        let digest = sha256_hex(raw.as_slice());
        write_new_file_strict(&validated, raw.as_slice())
            .map_err(|e| format!("Errore scrittura esclusiva keyfile: {e}"))?;
        Ok::<_, String>((raw.len(), digest, raw.as_slice().to_vec()))
    })
    .await
    .map_err(|e| format!("Errore task generazione keyfile: {e}"))??;

    Ok(KeyfileGeneratedDto {
        bytes_written,
        sha256_hex: digest,
        keyfile_bytes,
    })
}

/// Core testable implementation of `forget_remembered_keyfile_path` (ADR-004).
///
/// Works both when the vault is locked (deriving `vault_id` from the validated `.aqp` header)
/// and when unlocked (using the active session's `vault_id` when `vault_path` is `None`).
pub fn forget_remembered_keyfile_path_core<B: ClipboardBackend, S: KeyfilePathStore>(
    core: &CoreState<B>,
    keyfile_store: &S,
    vault_path: Option<&str>,
) -> Result<(), String> {
    let path_opt = vault_path.map(str::trim).filter(|s| !s.is_empty());
    let vault_id = if let Some(raw_path) = path_opt {
        let validated = validate_local_path(raw_path, PathPolicy::VaultExisting)?;
        let prefix = read_header_prefix(&validated)?;
        let header = inspect_header(&prefix).map_err(|e| format!("Header .aqp non valido: {e}"))?;
        header.vault_id
    } else {
        let session = core.session.as_ref().ok_or_else(|| {
            "Specificare il percorso del vault oppure sbloccare il vault per dimenticare il Keyfile."
                .to_owned()
        })?;
        session
            .header()
            .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?
            .vault_id
    };

    keyfile_store
        .delete_keyfile_path(&vault_id)
        .map_err(|e| format!("Errore rimozione percorso Keyfile protetto (DPAPI): {e}"))
}

#[tauri::command]
pub async fn forget_remembered_keyfile_path(
    state: State<'_, AppState>,
    vault_path: Option<String>,
) -> Result<(), String> {
    let path_opt = vault_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let vault_id = if let Some(raw_path) = path_opt {
        tauri::async_runtime::spawn_blocking(move || {
            let validated = validate_local_path(&raw_path, PathPolicy::VaultExisting)?;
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
            "Specificare il percorso del vault oppure sbloccare il vault per dimenticare il Keyfile."
                .to_owned()
        })?;
        session
            .header()
            .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?
            .vault_id
    };

    tauri::async_runtime::spawn_blocking(move || {
        let store = default_mfa_store()?;
        store
            .delete_keyfile_path(&vault_id)
            .map_err(|e| format!("Errore rimozione percorso Keyfile protetto (DPAPI): {e}"))
    })
    .await
    .map_err(|e| format!("Errore task rimozione percorso Keyfile: {e}"))?
}

/// Core testable implementation of `get_remembered_keyfile_path` (ADR-004).
///
/// Security invariant: strictly requires an unlocked session (`core.session.is_some()`).
pub fn get_remembered_keyfile_path_core<B: ClipboardBackend, S: KeyfilePathStore>(
    core: &CoreState<B>,
    keyfile_store: &S,
) -> Result<Option<String>, String> {
    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;
    let vault_id = session
        .header()
        .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?
        .vault_id;

    match keyfile_store.load_keyfile_path(&vault_id) {
        Ok(path) => Ok(Some(path.as_str().to_owned())),
        Err(MfaError::KeyfilePathNotFound) => Ok(None),
        Err(e) => Err(format!(
            "Errore lettura percorso Keyfile protetto (DPAPI): {e}"
        )),
    }
}

#[tauri::command]
pub async fn get_remembered_keyfile_path(
    state: State<'_, AppState>,
) -> Result<Option<String>, String> {
    let vault_id = {
        let core = state.lock_core()?;
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        session
            .header()
            .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?
            .vault_id
    };

    tauri::async_runtime::spawn_blocking(move || {
        let store = default_mfa_store()?;
        match store.load_keyfile_path(&vault_id) {
            Ok(path) => Ok(Some(path.as_str().to_owned())),
            Err(MfaError::KeyfilePathNotFound) => Ok(None),
            Err(e) => Err(format!(
                "Errore lettura percorso Keyfile protetto (DPAPI): {e}"
            )),
        }
    })
    .await
    .map_err(|e| format!("Errore task lettura percorso Keyfile: {e}"))?
}

/// Core testable implementation of `set_remembered_keyfile_path` (ADR-004).
///
/// Security invariant: strictly requires an unlocked session (`core.session.is_some()`).
/// Passing `None` (or empty string) removes the remembered keyfile path.
pub fn set_remembered_keyfile_path_core<B: ClipboardBackend, S: KeyfilePathStore>(
    core: &CoreState<B>,
    keyfile_store: &S,
    keyfile_path: Option<&str>,
) -> Result<(), String> {
    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;
    let header = session
        .header()
        .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?;
    let vault_id = header.vault_id;
    let has_keyfile_policy = header
        .factor_policy_flags
        .contains(FactorPolicyFlags::KEYFILE);

    match keyfile_path.map(str::trim).filter(|s| !s.is_empty()) {
        None => keyfile_store
            .delete_keyfile_path(&vault_id)
            .map_err(|e| format!("Errore rimozione percorso Keyfile protetto (DPAPI): {e}")),
        Some(raw_path) => {
            if !has_keyfile_policy {
                return Err(
                    "Questo vault non utilizza un Keyfile: impossibile memorizzare un percorso Keyfile"
                        .to_owned(),
                );
            }
            let validated = validate_local_path(raw_path, PathPolicy::KeyfileExisting)?;
            let normalized = Zeroizing::new(validated.to_string_lossy().into_owned());
            keyfile_store
                .store_keyfile_path(&vault_id, normalized.as_str())
                .map_err(|e| format!("Errore salvataggio percorso Keyfile protetto (DPAPI): {e}"))
        }
    }
}

#[tauri::command]
pub async fn set_remembered_keyfile_path(
    state: State<'_, AppState>,
    keyfile_path: Option<String>,
) -> Result<(), String> {
    let (vault_id, has_keyfile_policy) = {
        let core = state.lock_core()?;
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let header = session
            .header()
            .map_err(|e| format!("Errore lettura header vault attivo: {e}"))?;
        (
            header.vault_id,
            header
                .factor_policy_flags
                .contains(FactorPolicyFlags::KEYFILE),
        )
    };

    let path_opt = keyfile_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if path_opt.is_some() && !has_keyfile_policy {
        return Err(
            "Questo vault non utilizza un Keyfile: impossibile memorizzare un percorso Keyfile"
                .to_owned(),
        );
    }

    tauri::async_runtime::spawn_blocking(move || {
        let store = default_mfa_store()?;
        match path_opt {
            None => store
                .delete_keyfile_path(&vault_id)
                .map_err(|e| format!("Errore rimozione percorso Keyfile protetto (DPAPI): {e}")),
            Some(raw_path) => {
                let validated = validate_local_path(&raw_path, PathPolicy::KeyfileExisting)?;
                let normalized = Zeroizing::new(validated.to_string_lossy().into_owned());
                store
                    .store_keyfile_path(&vault_id, normalized.as_str())
                    .map_err(|e| {
                        format!("Errore salvataggio percorso Keyfile protetto (DPAPI): {e}")
                    })
            }
        }
    })
    .await
    .map_err(|e| format!("Errore task salvataggio percorso Keyfile: {e}"))?
}
