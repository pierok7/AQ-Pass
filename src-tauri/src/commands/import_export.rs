//! Normalized import preview/commit (with Chrome Namespace Isolation) & encrypted export commands.
//!
//! Enforces ADR-002:
//! - `ALT-05`: Verifies `session.is_some()` BEFORE parsing untrusted import bytes.
//! - `ALT-10`: Async `spawn_blocking` parsing/export + atomic staging before committing to RAM.
//! - `MED-08`: Unconditional `Zeroizing` wrapping of `export_password` and `export_keyfile_bytes`.

use std::path::Path;
use std::time::Instant;

use aq_backup::atomic_write_file;
use aq_crypto::{SecretBytes, SecretString};
use aq_importers::{
    commit_import_with_namespace, dry_run_import_with_namespace, export_encrypted_aqp,
    export_payload_to_kdbx, parse_import, DuplicatePolicy, ImportCommitResult, ImportDryRunReport,
    ImportFormat, ImportOptions,
};
use aq_vault::EntrySource;
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::consume_keyfile_bytes;
use crate::dto::ExportResult;
use crate::path_guard::{
    read_capped_file, validate_export_path, validate_local_path, PathPolicy, MAX_IMPORT_FILE_BYTES,
};
use crate::state::AppState;

fn build_import_options(
    import_password: Option<String>,
    import_keyfile_bytes: Option<Vec<u8>>,
) -> ImportOptions {
    let mut opts = ImportOptions::none();
    if let Some(mut pw) = import_password {
        if !pw.is_empty() {
            opts = opts.with_master_password(pw.as_str());
        }
        pw.zeroize();
    }
    if let Some(mut kf) = consume_keyfile_bytes(import_keyfile_bytes) {
        opts = opts.with_keyfile_bytes(kf.as_slice().to_vec());
        kf.zeroize();
    }
    opts
}

fn resolve_target_namespace(chrome_profile_label: Option<String>) -> EntrySource {
    match chrome_profile_label.as_deref().map(str::trim) {
        Some(label) if !label.is_empty() => EntrySource::ChromeProfile {
            profile_label: label.to_owned(),
        },
        _ => EntrySource::Primary,
    }
}

/// Loads import bytes into a `Zeroizing<Vec<u8>>` with strict size cap (`MAX_IMPORT_FILE_BYTES`).
/// When `validated_source` is `Some`, reads directly from disk via `read_capped_file` so the
/// parsed payload always matches the file later eligible for `shred_local_file` (`CERT-ALT-01`).
fn load_import_bytes(
    file_bytes: Option<Zeroizing<Vec<u8>>>,
    validated_source: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(src_path) = validated_source {
        return read_capped_file(src_path, MAX_IMPORT_FILE_BYTES);
    }
    let bytes_guard = file_bytes.ok_or_else(|| {
        "Nessun file di importazione fornito (specificare file_bytes o source_file_path)"
            .to_owned()
    })?;
    if (bytes_guard.len() as u64) > MAX_IMPORT_FILE_BYTES {
        return Err(format!(
            "File di importazione troppo grande (limite massimo {} byte)",
            MAX_IMPORT_FILE_BYTES
        ));
    }
    Ok(bytes_guard)
}

#[tauri::command]
pub async fn preview_import(
    state: State<'_, AppState>,
    format: ImportFormat,
    file_bytes: Option<Vec<u8>>,
    import_password: Option<String>,
    import_keyfile_bytes: Option<Vec<u8>>,
    chrome_profile_label: Option<String>,
    source_file_path: Option<String>,
) -> Result<ImportDryRunReport, String> {
    let bytes_guard = file_bytes.map(Zeroizing::new);
    if let Some(ref guarded) = bytes_guard {
        if (guarded.len() as u64) > MAX_IMPORT_FILE_BYTES {
            return Err(format!(
                "File di importazione troppo grande (limite massimo {} byte)",
                MAX_IMPORT_FILE_BYTES
            ));
        }
    }

    // ALT-05: check unlocked session BEFORE probing paths or parsing untrusted bytes
    let (existing_metadata, captured_epoch) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let meta = session
            .list_metadata()
            .map_err(|e| format!("Errore lettura metadati vault: {e}"))?;
        (meta, core.session_epoch)
    };

    let validated_source = match source_file_path.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            Some(validate_local_path(raw, PathPolicy::ImportOrShredFile)?)
        }
        _ => None,
    };

    if validated_source.is_none() && bytes_guard.is_none() {
        return Err(
            "Nessun file di importazione fornito (specificare file_bytes o source_file_path)"
                .to_owned(),
        );
    }

    let target_namespace = resolve_target_namespace(chrome_profile_label);
    let source_for_read = validated_source.clone();

    let report = tauri::async_runtime::spawn_blocking(move || {
        let raw_bytes = load_import_bytes(bytes_guard, source_for_read.as_deref())?;
        let opts = build_import_options(import_password, import_keyfile_bytes);
        let parsed = parse_import(format, raw_bytes, &opts)
            .map_err(|e| format!("Errore parsing importazione: {e}"))?;
        Ok::<_, String>(dry_run_import_with_namespace(
            &parsed,
            &existing_metadata,
            &target_namespace,
        ))
    })
    .await
    .map_err(|e| format!("Errore task anteprima importazione: {e}"))??;

    // CERT-ALT-01: register validated source path in session-scoped shred allowlist
    // only after successful parsing and if session_epoch has not changed.
    if let Some(src_path) = validated_source {
        if let Ok(mut core) = state.lock_core() {
            if core.session_epoch == captured_epoch && core.session.is_some() {
                core.register_shreddable_import_file(&src_path);
            }
        }
    }

    Ok(report)
}

#[tauri::command]
pub async fn commit_import_entries(
    state: State<'_, AppState>,
    format: ImportFormat,
    file_bytes: Option<Vec<u8>>,
    import_password: Option<String>,
    import_keyfile_bytes: Option<Vec<u8>>,
    duplicate_policy: DuplicatePolicy,
    chrome_profile_label: Option<String>,
    source_file_path: Option<String>,
) -> Result<ImportCommitResult, String> {
    let bytes_guard = file_bytes.map(Zeroizing::new);
    if let Some(ref guarded) = bytes_guard {
        if (guarded.len() as u64) > MAX_IMPORT_FILE_BYTES {
            return Err(format!(
                "File di importazione troppo grande (limite massimo {} byte)",
                MAX_IMPORT_FILE_BYTES
            ));
        }
    }

    // ALT-05: verify session is unlocked BEFORE probing paths or parsing
    let (expected_vault_id, initial_epoch) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let vid = session
            .vault_id()
            .map_err(|e| format!("Errore lettura vault_id: {e}"))?;
        (vid, core.session_epoch)
    };

    let validated_source = match source_file_path.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            Some(validate_local_path(raw, PathPolicy::ImportOrShredFile)?)
        }
        _ => None,
    };

    if validated_source.is_none() && bytes_guard.is_none() {
        return Err(
            "Nessun file di importazione fornito (specificare file_bytes o source_file_path)"
                .to_owned(),
        );
    }

    let target_namespace = resolve_target_namespace(chrome_profile_label);
    let source_for_read = validated_source.clone();

    let parsed = tauri::async_runtime::spawn_blocking(move || {
        let raw_bytes = load_import_bytes(bytes_guard, source_for_read.as_deref())?;
        let opts = build_import_options(import_password, import_keyfile_bytes);
        parse_import(format, raw_bytes, &opts)
            .map_err(|e| format!("Errore parsing importazione: {e}"))
    })
    .await
    .map_err(|e| format!("Errore task parsing importazione: {e}"))??;

    // CERT-ALT-08: serialize all vault disk writes via io_write_lock
    let _io_guard = state.io_write_lock.lock().await;

    // Atomic staging (ALT-10): stage mutation, seal preview, restore live session before disk I/O,
    // write atomically on spawn_blocking, then commit ONLY after disk write succeeds.
    let (vault_path, captured_epoch, captured_rev, candidate_payload, new_nonce, sealed, result) = {
        let mut core = state.lock_core()?;
        if core.session_epoch != initial_epoch {
            return Err("Sessione vault bloccata o cambiata durante l'importazione".to_owned());
        }
        let captured_epoch = core.session_epoch;
        let captured_rev = core.payload_revision;
        let vault_path = core
            .vault_path
            .clone()
            .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
        let session = core
            .session
            .as_mut()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let current_id = session
            .vault_id()
            .map_err(|e| format!("Errore lettura vault_id: {e}"))?;
        if current_id != expected_vault_id {
            return Err("Sessione vault cambiata durante l'importazione".to_owned());
        }

        let backup_payload = session
            .clone_payload()
            .map_err(|e| format!("Errore backup payload: {e}"))?;
        let backup_nonce = session
            .header()
            .map_err(|e| format!("Errore header vault: {e}"))?
            .nonce;

        let commit_res = commit_import_with_namespace(
            session,
            parsed.entries,
            duplicate_policy,
            target_namespace,
        );

        let result = match commit_res {
            Ok(r) => r,
            Err(e) => {
                let _ = session.commit_payload(backup_payload, backup_nonce);
                return Err(format!("Errore importazione voci: {e}"));
            }
        };

        let candidate_payload = match session.clone_payload() {
            Ok(p) => p,
            Err(e) => {
                let _ = session.commit_payload(backup_payload, backup_nonce);
                return Err(format!("Errore clonazione payload importato: {e}"));
            }
        };
        let (new_nonce, sealed) = match session.seal_payload_preview(&candidate_payload) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = session.commit_payload(backup_payload, backup_nonce);
                return Err(format!("Errore cifratura vault importato: {e}"));
            }
        };

        // Restore pre-mutation payload before releasing mutex so failed disk write leaves RAM untouched
        session
            .commit_payload(backup_payload, backup_nonce)
            .map_err(|e| format!("Errore ripristino staging: {e}"))?;

        (
            vault_path,
            captured_epoch,
            captured_rev,
            candidate_payload,
            new_nonce,
            sealed,
            result,
        )
    };

    let write_path = vault_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        atomic_write_file(&write_path, &sealed)
            .map_err(|e| format!("Errore scrittura atomica vault dopo import: {e}"))
    })
    .await
    .map_err(|e| format!("Errore task I/O import: {e}"))??;

    let mut core = state.lock_core()?;
    if core.session_epoch != captured_epoch || core.payload_revision != captured_rev {
        return Err("Sessione vault bloccata o modificata prima del commit importazione".to_owned());
    }
    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato prima del commit importazione".to_owned())?;
    if session
        .vault_id()
        .map_err(|e| format!("Errore vault_id: {e}"))?
        != expected_vault_id
    {
        return Err("Sessione vault cambiata prima del commit importazione".to_owned());
    }
    session
        .commit_payload(candidate_payload, new_nonce)
        .map_err(|e| format!("Errore commit importazione: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);

    if let Some(src_path) = validated_source {
        core.register_shreddable_import_file(&src_path);
    }

    Ok(result)
}

#[tauri::command]
pub async fn export_vault_encrypted(
    state: State<'_, AppState>,
    format: String,
    target_path: String,
    export_password: Option<String>,
    export_keyfile_bytes: Option<Vec<u8>>,
) -> Result<ExportResult, String> {
    // MED-08: unconditionally wrap export secrets in Zeroizing for every format
    let pw_guard = Zeroizing::new(export_password.unwrap_or_default());
    let kf_guard = consume_keyfile_bytes(export_keyfile_bytes);

    let fmt_lower = format.trim().to_ascii_lowercase();
    if !matches!(fmt_lower.as_str(), "aqp" | "aqbackup" | "kdbx") {
        return Err(
            "Formato export non supportato (usare 'aqp', 'aqbackup' o 'kdbx')".to_owned(),
        );
    }

    let (validated_target, pre_sealed_aqp, cloned_payload_for_kdbx) = {
        let mut core = state.lock_core()?;
        core.autolock.record_activity(Instant::now());

        let validated_target = validate_export_path(&target_path, core.vault_path.as_deref())?;
        let session = core
            .session
            .as_mut()
            .ok_or_else(|| "Vault bloccato".to_owned())?;

        match fmt_lower.as_str() {
            "aqp" | "aqbackup" => {
                let bytes = export_encrypted_aqp(session)
                    .map_err(|e| format!("Errore export .aqp: {e}"))?;
                (validated_target, Some(bytes), None)
            }
            "kdbx" => {
                // CERT-ALT-08: clone payload under lock, then run KDBX4 Argon2id export
                // completely outside the global Mutex inside `spawn_blocking`.
                let payload = session
                    .clone_payload()
                    .map_err(|e| format!("Errore clonazione payload per export .kdbx: {e}"))?;
                (validated_target, None, Some(payload))
            }
            _ => unreachable!(),
        }
    };

    let display_path = validated_target.to_string_lossy().to_string();

    let bytes_len = tauri::async_runtime::spawn_blocking(move || {
        let bytes = if let Some(aqp_bytes) = pre_sealed_aqp {
            drop(pw_guard);
            drop(kf_guard);
            aqp_bytes
        } else if let Some(payload) = cloned_payload_for_kdbx {
            let pw = SecretString::from(pw_guard.as_str());
            let kf = kf_guard
                .as_ref()
                .map(|z| SecretBytes::new(z.as_slice().to_vec()));
            drop(pw_guard);
            drop(kf_guard);

            export_payload_to_kdbx(&payload, &pw, kf.as_ref())
                .map_err(|e| format!("Errore export .kdbx: {e}"))?
        } else {
            return Err("Stato export non valido".to_owned());
        };

        let len = bytes.len();
        atomic_write_file(&validated_target, &bytes)
            .map_err(|e| format!("Errore scrittura atomica export: {e}"))?;
        Ok::<_, String>(len)
    })
    .await
    .map_err(|e| format!("Errore task export: {e}"))??;

    Ok(ExportResult {
        path: display_path,
        bytes_written: bytes_len,
        format: fmt_lower,
    })
}

#[cfg(test)]
pub(crate) fn preview_import_core<B: aq_platform::ClipboardBackend>(
    core: &mut crate::state::CoreState<B>,
    format: ImportFormat,
    file_bytes: Option<Vec<u8>>,
    import_password: Option<String>,
    import_keyfile_bytes: Option<Vec<u8>>,
    chrome_profile_label: Option<String>,
    source_file_path: Option<String>,
) -> Result<ImportDryRunReport, String> {
    let bytes_guard = file_bytes.map(Zeroizing::new);
    core.autolock.record_activity(Instant::now());
    let existing_metadata = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?
        .list_metadata()
        .map_err(|e| format!("Errore lettura metadati vault: {e}"))?;

    let validated_source = match source_file_path.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            Some(validate_local_path(raw, PathPolicy::ImportOrShredFile)?)
        }
        _ => None,
    };

    let raw_bytes = load_import_bytes(bytes_guard, validated_source.as_deref())?;
    let target_namespace = resolve_target_namespace(chrome_profile_label);
    let opts = build_import_options(import_password, import_keyfile_bytes);
    let parsed = parse_import(format, raw_bytes, &opts)
        .map_err(|e| format!("Errore parsing importazione: {e}"))?;
    let report = dry_run_import_with_namespace(&parsed, &existing_metadata, &target_namespace);

    if let Some(src_path) = validated_source {
        core.register_shreddable_import_file(&src_path);
    }

    Ok(report)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_import_entries_core<B: aq_platform::ClipboardBackend>(
    core: &mut crate::state::CoreState<B>,
    format: ImportFormat,
    file_bytes: Option<Vec<u8>>,
    import_password: Option<String>,
    import_keyfile_bytes: Option<Vec<u8>>,
    duplicate_policy: DuplicatePolicy,
    chrome_profile_label: Option<String>,
    source_file_path: Option<String>,
) -> Result<ImportCommitResult, String> {
    let bytes_guard = file_bytes.map(Zeroizing::new);
    core.autolock.record_activity(Instant::now());
    let vault_path = core
        .vault_path
        .clone()
        .ok_or_else(|| "Nessun percorso vault attivo".to_owned())?;
    if core.session.is_none() {
        return Err("Vault bloccato".to_owned());
    }

    let validated_source = match source_file_path.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            Some(validate_local_path(raw, PathPolicy::ImportOrShredFile)?)
        }
        _ => None,
    };

    let raw_bytes = load_import_bytes(bytes_guard, validated_source.as_deref())?;
    let target_namespace = resolve_target_namespace(chrome_profile_label);
    let opts = build_import_options(import_password, import_keyfile_bytes);
    let parsed = parse_import(format, raw_bytes, &opts)
        .map_err(|e| format!("Errore parsing importazione: {e}"))?;

    let session = core
        .session
        .as_mut()
        .ok_or_else(|| "Vault bloccato".to_owned())?;
    let backup_payload = session
        .clone_payload()
        .map_err(|e| format!("Errore backup payload: {e}"))?;
    let backup_nonce = session
        .header()
        .map_err(|e| format!("Errore header vault: {e}"))?
        .nonce;

    let result = match commit_import_with_namespace(
        session,
        parsed.entries,
        duplicate_policy,
        target_namespace,
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = session.commit_payload(backup_payload, backup_nonce);
            return Err(format!("Errore importazione voci: {e}"));
        }
    };

    let candidate_payload = session
        .clone_payload()
        .map_err(|e| format!("Errore clonazione payload importato: {e}"))?;
    let (new_nonce, sealed) = session
        .seal_payload_preview(&candidate_payload)
        .map_err(|e| format!("Errore cifratura vault importato: {e}"))?;
    session
        .commit_payload(backup_payload, backup_nonce)
        .map_err(|e| format!("Errore ripristino staging: {e}"))?;

    atomic_write_file(&vault_path, &sealed)
        .map_err(|e| format!("Errore scrittura atomica vault dopo import: {e}"))?;

    session
        .commit_payload(candidate_payload, new_nonce)
        .map_err(|e| format!("Errore commit importazione: {e}"))?;
    core.payload_revision = core.payload_revision.wrapping_add(1);

    if let Some(src_path) = validated_source {
        core.register_shreddable_import_file(&src_path);
    }

    Ok(result)
}
