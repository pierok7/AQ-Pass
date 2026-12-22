//! Modular async Tauri IPC commands for AQ-Pass (ADR-002 Fase 3B).

pub mod backup;
pub mod entries;
pub mod import_export;
pub mod mfa;
pub mod platform;
pub mod vault;

use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aq_backup::atomic_write_file;
use aq_mfa::MfaSecretStore;
use aq_platform::ClipboardBackend;
use aq_vault::{MfaPairingBundle, VaultPayload, VaultSession};
use zeroize::Zeroizing;

use crate::state::{default_mfa_store, AppState, CoreState};

pub use backup::*;
pub use entries::*;
pub use import_export::*;
pub use mfa::*;
pub use platform::*;
pub use vault::*;

/// Minimum required master password length enforced server-side (`MED-02`).
pub const MIN_MASTER_PASSWORD_LEN: usize = 10;

pub(crate) fn current_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "Orologio di sistema non valido".to_owned())
}

/// Zeroizes an incoming keyfile byte vector wrapper and rejects empty buffers.
pub(crate) fn consume_keyfile_bytes(
    mut keyfile_bytes: Option<Vec<u8>>,
) -> Option<Zeroizing<Vec<u8>>> {
    let raw = keyfile_bytes.take()?;
    if raw.is_empty() {
        return None;
    }
    Some(Zeroizing::new(raw))
}

/// Validates master password minimum length (`MED-02`).
pub(crate) fn validate_master_password_policy(pw: &str) -> Result<(), String> {
    if pw.trim().is_empty() {
        return Err("La Master Password non può essere vuota".to_owned());
    }
    if pw.chars().count() < MIN_MASTER_PASSWORD_LEN {
        return Err(format!(
            "La Master Password deve contenere almeno {MIN_MASTER_PASSWORD_LEN} caratteri"
        ));
    }
    Ok(())
}

fn load_backfill_bundle<S: MfaSecretStore + ?Sized>(
    store: &S,
    vault_id: &[u8; 16],
) -> Option<MfaPairingBundle> {
    store
        .load_enrollment(vault_id)
        .ok()
        .map(|record| MfaPairingBundle {
            totp_config: record.totp_config.clone(),
            recovery_code_salt: record.recovery_code_salt,
            recovery_code_hashes: record.recovery_code_hashes.clone(),
        })
}

/// Transparently backfills `mfa_pairing_bundle` for `v1.2.1` vaults with active MFA
/// when saved from an already-authorized device (`ADR-005`).
pub(crate) fn maybe_backfill_mfa_pairing_bundle<S: MfaSecretStore + ?Sized>(
    session: &VaultSession,
    candidate: &mut VaultPayload,
    mfa_store: Option<&S>,
) {
    if candidate.mfa_pairing_bundle.is_some() {
        return;
    }
    let Some(store) = mfa_store else {
        return;
    };
    let Ok(header) = session.header() else {
        return;
    };
    if !header.factor_policy_flags.requires_os_pepper() {
        return;
    }
    if let Some(bundle) = load_backfill_bundle(store, &header.vault_id) {
        candidate.mfa_pairing_bundle = Some(bundle);
    }
}

/// Synchronous atomic staging helper with injected `MfaSecretStore` for deterministic tests (`ALT-10`).
///
/// 1. Clones `VaultPayload` from `core.session`.
/// 2. Applies `mutate(&mut candidate_payload)`.
/// 3. Transparently backfills `mfa_pairing_bundle` if `mfa_store` is provided and eligible.
/// 4. Seals `candidate_payload` with `seal_payload_preview()` (fresh nonce, without mutating `session`).
/// 5. Persists sealed bytes atomically to disk via `atomic_write_file`.
/// 6. Commits `candidate_payload` + `new_nonce` into `core.session` ONLY AFTER disk write succeeds.
pub(crate) fn stage_and_persist_sync_with_store<B, S, F, R>(
    core: &mut CoreState<B>,
    mfa_store: Option<&S>,
    mutate: F,
) -> Result<R, String>
where
    B: ClipboardBackend,
    S: MfaSecretStore + ?Sized,
    F: FnOnce(&mut VaultPayload) -> Result<R, String>,
{
    let vault_path = core
        .vault_path
        .clone()
        .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;

    let mut candidate = session
        .clone_payload()
        .map_err(|e| format!("Errore clonazione payload: {e}"))?;
    let output = mutate(&mut candidate)?;
    maybe_backfill_mfa_pairing_bundle(session, &mut candidate, mfa_store);
    let (new_nonce, sealed) = session
        .seal_payload_preview(&candidate)
        .map_err(|e| format!("Errore cifratura anteprima vault: {e}"))?;

    atomic_write_file(&vault_path, &sealed)
        .map_err(|e| format!("Errore scrittura atomica vault: {e}"))?;

    let session_mut = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato durante il commit".to_owned())?;
    session_mut
        .commit_payload(candidate, new_nonce)
        .map_err(|e| format!("Errore commit sessione vault: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);
    Ok(output)
}

/// Synchronous atomic staging helper for deterministic tests & core functions (`ALT-10`).
pub(crate) fn stage_and_persist_sync<B, F, R>(
    core: &mut CoreState<B>,
    mutate: F,
) -> Result<R, String>
where
    B: ClipboardBackend,
    F: FnOnce(&mut VaultPayload) -> Result<R, String>,
{
    let store = default_mfa_store().ok();
    stage_and_persist_sync_with_store(core, store.as_ref(), mutate)
}

/// Async non-blocking atomic staging helper (`ALT-10`, `CERT-ALT-08`):
/// - Serializes concurrent vault writes via `state.io_write_lock`
/// - Pre-reads any legacy `mfa_pairing_bundle` backfill from DPAPI outside `state.lock_core()`
/// - Captures `session_epoch` and `payload_revision` alongside payload staging under lock
/// - Releases the `Mutex` and performs `atomic_write_file` on `spawn_blocking`
/// - Re-acquires lock and commits `candidate_payload` ONLY if disk write succeeded and neither
///   `session_epoch`, `payload_revision`, nor `vault_id` changed in the meantime.
pub(crate) async fn stage_and_persist_async<F, R>(state: &AppState, mutate: F) -> Result<R, String>
where
    F: FnOnce(&mut VaultPayload) -> Result<R, String>,
{
    let _io_guard = state.io_write_lock.lock().await;

    let backfill_vault_id: Option<[u8; 16]> = {
        let core = state.lock_core()?;
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        match (session.header(), session.has_mfa_pairing_bundle()) {
            (Ok(header), Ok(false)) if header.factor_policy_flags.requires_os_pepper() => {
                Some(header.vault_id)
            }
            _ => None,
        }
    };

    let preloaded_backfill: Option<([u8; 16], MfaPairingBundle)> =
        if let Some(vid) = backfill_vault_id {
            tauri::async_runtime::spawn_blocking(move || {
                default_mfa_store()
                    .ok()
                    .and_then(|store| load_backfill_bundle(&store, &vid).map(|b| (vid, b)))
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };

    let (
        vault_path,
        expected_vault_id,
        captured_epoch,
        captured_rev,
        candidate,
        new_nonce,
        sealed,
        output,
    ): (
        PathBuf,
        uuid::Uuid,
        u64,
        u64,
        VaultPayload,
        [u8; aq_crypto::NONCE_LEN],
        Vec<u8>,
        R,
    ) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        let captured_epoch = core.session_epoch;
        let captured_rev = core.payload_revision;
        let vault_path = core
            .vault_path
            .clone()
            .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let vault_id = session
            .vault_id()
            .map_err(|e| format!("Errore lettura vault_id: {e}"))?;
        let mut candidate = session
            .clone_payload()
            .map_err(|e| format!("Errore clonazione payload: {e}"))?;
        let output = mutate(&mut candidate)?;
        if candidate.mfa_pairing_bundle.is_none() {
            if let Some((expected_vid, bundle)) = preloaded_backfill {
                if session
                    .header()
                    .is_ok_and(|h| h.factor_policy_flags.requires_os_pepper() && h.vault_id == expected_vid)
                {
                    candidate.mfa_pairing_bundle = Some(bundle);
                }
            }
        }
        let (new_nonce, sealed) = session
            .seal_payload_preview(&candidate)
            .map_err(|e| format!("Errore cifratura anteprima vault: {e}"))?;
        (
            vault_path,
            vault_id,
            captured_epoch,
            captured_rev,
            candidate,
            new_nonce,
            sealed,
            output,
        )
    };

    let write_path = vault_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        atomic_write_file(&write_path, &sealed)
            .map_err(|e| format!("Errore scrittura atomica vault: {e}"))
    })
    .await
    .map_err(|e| format!("Errore task I/O vault: {e}"))??;

    let mut core = state.lock_core()?;
    if core.session_epoch != captured_epoch || core.payload_revision != captured_rev {
        return Err("Sessione vault bloccata o modificata durante il salvataggio".to_owned());
    }
    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit su disco".to_owned())?;
    let current_id = session
        .vault_id()
        .map_err(|e| format!("Errore lettura vault_id: {e}"))?;
    if current_id != expected_vault_id {
        return Err("Sessione vault cambiata durante il salvataggio".to_owned());
    }
    session
        .commit_payload(candidate, new_nonce)
        .map_err(|e| format!("Errore commit sessione vault: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);

    Ok(output)
}
