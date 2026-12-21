//! Platform, password generator, autolock, file shredding, and window focus commands.

use std::time::Instant;

use aq_crypto::generate_random_bytes;
use tauri::State;

use crate::dto::{AutoLockCheckResult, ShredResultDto};
use crate::path_guard::{canonical_or_normalized_path, validate_local_path, PathPolicy};
use crate::state::{format_lock_reason, AppState};

pub fn generate_password_core(
    length: usize,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
) -> Result<String, String> {
    if !(8..=128).contains(&length) {
        return Err("La lunghezza password deve essere compresa tra 8 e 128 caratteri".to_owned());
    }

    let mut pools: Vec<&[u8]> = Vec::new();
    if uppercase {
        pools.push(b"ABCDEFGHJKLMNPQRSTUVWXYZ");
    }
    if lowercase {
        pools.push(b"abcdefghijkmnopqrstuvwxyz");
    }
    if digits {
        pools.push(b"23456789");
    }
    if symbols {
        pools.push(b"!@#$%^&*()-_=+[]{}");
    }
    if pools.is_empty() {
        return Err("Selezionare almeno un set di caratteri".to_owned());
    }
    if length < pools.len() {
        return Err("Lunghezza insufficiente per includere tutti i set selezionati".to_owned());
    }

    let combined: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let mut out = Vec::with_capacity(length);

    // Guarantee at least one character from each selected pool using unbiased rejection sampling
    for pool in &pools {
        out.push(pick_uniform_byte(pool)?);
    }
    while out.len() < length {
        out.push(pick_uniform_byte(&combined)?);
    }

    // Fisher-Yates shuffle with OS CSPRNG
    for i in (1..out.len()).rev() {
        let j = random_index_below(i + 1)?;
        out.swap(i, j);
    }

    String::from_utf8(out).map_err(|_| "Errore generazione password UTF-8".to_owned())
}

fn pick_uniform_byte(alphabet: &[u8]) -> Result<u8, String> {
    let idx = random_index_below(alphabet.len())?;
    Ok(alphabet[idx])
}

fn random_index_below(bound: usize) -> Result<usize, String> {
    if bound == 0 {
        return Err("Bound CSPRNG non valido".to_owned());
    }
    let bound_u64 = bound as u64;
    let limit = u64::MAX - (u64::MAX % bound_u64);
    loop {
        let bytes = generate_random_bytes::<8>()
            .map_err(|e| format!("Errore CSPRNG sistema: {e}"))?;
        let val = u64::from_le_bytes(bytes);
        if val < limit {
            return Ok((val % bound_u64) as usize);
        }
    }
}

#[tauri::command]
pub fn generate_password(
    length: usize,
    uppercase: bool,
    lowercase: bool,
    digits: bool,
    symbols: bool,
) -> Result<String, String> {
    generate_password_core(length, uppercase, lowercase, digits, symbols)
}

#[tauri::command]
pub fn touch_activity(state: State<'_, AppState>) -> Result<(), String> {
    let mut core = state.lock_core()?;
    core.autolock.record_activity(Instant::now());
    Ok(())
}

/// Checks OS idle time, monitor timeout, and clipboard auto-clear (`ALT-02`, `BAS-06`).
/// Short-circuits cleanly when the vault is already locked and no clipboard secret is pending.
#[tauri::command]
pub fn check_autolock(state: State<'_, AppState>) -> Result<AutoLockCheckResult, String> {
    let mut core = state.lock_core()?;

    // Short-circuit when locked with no pending clipboard clear (`BAS-06`)
    if core.session.is_none() && !core.clipboard.has_pending() {
        return Ok(AutoLockCheckResult {
            locked: true,
            reason: core.last_lock_reason.clone(),
            clipboard_cleared: false,
            clipboard_clear_failed: core.clipboard_clear_failed,
        });
    }

    let now = Instant::now();
    let (mut clipboard_cleared, mut clipboard_clear_failed) = match core.clipboard.poll_clear(now) {
        Ok(cleared) => {
            if cleared {
                core.clipboard_clear_failed = false;
            }
            (cleared, false)
        }
        Err(_) => {
            core.clipboard_clear_failed = true;
            (false, true)
        }
    };

    if core.session.is_some() {
        if let Some(reason) = core.should_lock_including_os_idle(now) {
            let outcome = core.lock_now(reason);
            clipboard_cleared = clipboard_cleared || outcome.clipboard_cleared;
            clipboard_clear_failed = clipboard_clear_failed || outcome.clipboard_clear_failed;
            return Ok(AutoLockCheckResult {
                locked: true,
                reason: Some(format_lock_reason(reason)),
                clipboard_cleared,
                clipboard_clear_failed,
            });
        }
    }

    Ok(AutoLockCheckResult {
        locked: core.session.is_none(),
        reason: core.last_lock_reason.clone(),
        clipboard_cleared,
        clipboard_clear_failed,
    })
}

/// Securely overwrites (CSPRNG + zeroes + sync_all) and deletes a local import file
/// ONLY when the vault is unlocked and the file was registered in the session-scoped
/// `shreddable_import_files` allowlist (`CERT-ALT-01`).
#[tauri::command]
pub async fn shred_local_file(
    state: State<'_, AppState>,
    file_path: String,
) -> Result<ShredResultDto, String> {
    let validated = validate_local_path(&file_path, PathPolicy::ImportOrShredFile)?;
    let canonical_key = canonical_or_normalized_path(&validated);

    {
        let mut core = state.lock_core()?;
        if core.session.is_none() {
            return Err("Vault bloccato".to_owned());
        }
        core.autolock.record_activity(Instant::now());
        if !core.is_shreddable_import_file(&validated) {
            return Err(
                "Eliminazione sicura rifiutata: il file non è presente nell'elenco dei file importati in questa sessione"
                    .to_owned(),
            );
        }
    }

    let shred_path = validated.clone();
    let bytes_overwritten = tauri::async_runtime::spawn_blocking(move || {
        aq_platform::shred_local_file_with_limit(&shred_path, aq_platform::MAX_SHRED_FILE_BYTES)
            .map_err(|e| format!("Errore eliminazione sicura file: {e}"))
    })
    .await
    .map_err(|e| format!("Errore task shredding: {e}"))??;

    if let Ok(mut core) = state.lock_core() {
        core.remove_shreddable_import_file(&canonical_key);
    }

    Ok(ShredResultDto {
        bytes_overwritten,
        deleted: true,
    })
}

#[cfg(test)]
pub(crate) fn shred_local_file_core<B: aq_platform::ClipboardBackend>(
    core: &mut crate::state::CoreState<B>,
    file_path: &str,
) -> Result<ShredResultDto, String> {
    let validated = validate_local_path(file_path, PathPolicy::ImportOrShredFile)?;
    let canonical_key = canonical_or_normalized_path(&validated);

    if core.session.is_none() {
        return Err("Vault bloccato".to_owned());
    }
    core.autolock.record_activity(Instant::now());
    if !core.is_shreddable_import_file(&validated) {
        return Err(
            "Eliminazione sicura rifiutata: il file non è presente nell'elenco dei file importati in questa sessione"
                .to_owned(),
        );
    }

    let bytes_overwritten =
        aq_platform::shred_local_file_with_limit(&validated, aq_platform::MAX_SHRED_FILE_BYTES)
            .map_err(|e| format!("Errore eliminazione sicura file: {e}"))?;
    core.remove_shreddable_import_file(&canonical_key);

    Ok(ShredResultDto {
        bytes_overwritten,
        deleted: true,
    })
}

/// Restores focus and visibility to the main desktop window.
#[tauri::command]
pub fn restore_window_focus(window: tauri::WebviewWindow) -> Result<(), String> {
    let _ = window.unminimize();
    let _ = window.show();
    window
        .set_focus()
        .map_err(|e| format!("Impossibile ripristinare il focus finestra: {e}"))
}
