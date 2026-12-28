//! Entry, Folder, Recovery Code, and Chrome Namespace Promotion IPC commands.
//!
//! All mutating commands use atomic staging (`clone_payload` -> `seal_payload_preview`
//! -> `atomic_write_file` on `spawn_blocking` -> `commit_payload`, `ALT-10`).

use std::time::Instant;

use aq_crypto::SecretString;
use aq_mfa::{generate_qr_matrix, totp_code, OtpAuthUri};
use aq_platform::{ClipboardBackend, DEFAULT_CLIPBOARD_CLEAR_SECS};
use aq_vault::{
    AccountRecoveryCode, CustomField, EntryMetadata, EntrySource, PasswordHistoryItem,
    RecoveryCodeUsedPolicy, VaultEntry, VaultFolder, VaultPayload,
};
use chrono::Utc;
use tauri::State;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::{current_unix_secs, stage_and_persist_async, stage_and_persist_sync};
use crate::dto::{
    AccountRecoveryCodeDto, CopyResult, CustomFieldDto, RevealedEntrySecret, SaveEntryInput,
    VaultStatusDto,
};
use crate::state::{AppState, CoreState};

fn compute_totp_from_uri(uri_str: &str) -> Option<(String, u64)> {
    let parsed = OtpAuthUri::parse(uri_str).ok()?;
    let cfg = parsed.to_totp_config().ok()?;
    let now = current_unix_secs().ok()?;
    let code = totp_code(&cfg, now).ok()?;
    let remaining = cfg.period - (now % cfg.period);
    Some((code, remaining))
}

#[tauri::command]
pub fn list_folders(state: State<'_, AppState>) -> Result<Vec<VaultFolder>, String> {
    let mut core = state.lock_core()?;
    core.autolock.record_activity(Instant::now());
    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;
    session
        .list_folders()
        .map_err(|e| format!("Errore lettura cartelle: {e}"))
}

fn mutate_create_folder(
    payload: &mut VaultPayload,
    name: String,
    parent_uuid: Option<Uuid>,
) -> Result<VaultFolder, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("Il nome della cartella non può essere vuoto".to_owned());
    }
    if let Some(pid) = parent_uuid {
        if !payload.folders.iter().any(|f| f.id == pid) {
            return Err(format!("Cartella padre non trovata: {pid}"));
        }
    }
    let folder = VaultFolder {
        id: Uuid::new_v4(),
        name: trimmed.to_owned(),
        parent_id: parent_uuid,
    };
    payload.folders.push(folder.clone());
    payload.updated_at = Utc::now();
    Ok(folder)
}

#[tauri::command]
pub async fn create_folder(
    state: State<'_, AppState>,
    name: String,
    parent_id: Option<String>,
) -> Result<VaultFolder, String> {
    let parent_uuid = match parent_id {
        Some(ref s) if !s.trim().is_empty() => {
            Some(Uuid::parse_str(s.trim()).map_err(|_| "parent_id non valido".to_owned())?)
        }
        _ => None,
    };
    stage_and_persist_async(&state, move |payload| {
        mutate_create_folder(payload, name, parent_uuid)
    })
    .await
}

fn mutate_delete_folder(payload: &mut VaultPayload, uuid: Uuid) -> Result<(), String> {
    let pos = payload
        .folders
        .iter()
        .position(|f| f.id == uuid)
        .ok_or_else(|| format!("Cartella non trovata: {uuid}"))?;
    payload.folders.remove(pos);
    for folder in &mut payload.folders {
        if folder.parent_id == Some(uuid) {
            folder.parent_id = None;
        }
    }
    for entry in &mut payload.entries {
        if entry.folder_id == Some(uuid) {
            entry.folder_id = None;
        }
    }
    payload.updated_at = Utc::now();
    Ok(())
}

#[tauri::command]
pub async fn delete_folder(state: State<'_, AppState>, folder_id: String) -> Result<(), String> {
    let uuid = Uuid::parse_str(folder_id.trim()).map_err(|_| "ID cartella non valido".to_owned())?;
    stage_and_persist_async(&state, move |payload| mutate_delete_folder(payload, uuid)).await
}

#[tauri::command]
pub fn list_entries_metadata(state: State<'_, AppState>) -> Result<Vec<EntryMetadata>, String> {
    let mut core = state.lock_core()?;
    core.autolock.record_activity(Instant::now());
    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;
    session
        .list_metadata()
        .map_err(|e| format!("Errore lettura metadati voci: {e}"))
}

/// Core testable implementation of `reveal_entry_secret` (`MED-07`).
///
/// `totp_uri` and protected custom fields are returned ONLY when `include_sensitive_edit == true`.
pub fn reveal_entry_secret_core<B: ClipboardBackend>(
    core: &mut CoreState<B>,
    entry_id: &str,
    include_sensitive_edit: bool,
) -> Result<RevealedEntrySecret, String> {
    core.autolock.record_activity(Instant::now());
    let uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;
    let session = core
        .session
        .as_ref()
        .ok_or_else(|| "Vault bloccato".to_owned())?;
    let secret = session
        .get_entry_secret_by_id(uuid)
        .map_err(|e| format!("Voce non trovata: {e}"))?;

    let (current_totp_code, totp_remaining_secs) = secret
        .totp_uri
        .as_ref()
        .and_then(|u| compute_totp_from_uri(u.expose_secret()))
        .map(|(c, r)| (Some(c), Some(r)))
        .unwrap_or((None, None));

    let exposed_totp_uri = if include_sensitive_edit {
        secret
            .totp_uri
            .as_ref()
            .map(|u| u.expose_secret().to_owned())
    } else {
        None
    };

    let totp_qr_matrix = exposed_totp_uri
        .as_deref()
        .and_then(|uri| generate_qr_matrix(uri).ok());

    let custom_fields = secret
        .custom_fields
        .iter()
        .filter(|cf| include_sensitive_edit || !cf.protected)
        .map(|cf| CustomFieldDto {
            key: cf.key.clone(),
            value: cf.value.expose_secret().to_owned(),
            protected: cf.protected,
        })
        .collect();

    let mfa_recovery_codes = secret
        .mfa_recovery_codes
        .iter()
        .map(|rc| AccountRecoveryCodeDto {
            id: rc.id.to_string(),
            code: rc.code.expose_secret().to_owned(),
            used_at: rc.used_at,
        })
        .collect();

    Ok(RevealedEntrySecret {
        id: secret.id.to_string(),
        password: secret.password.expose_secret().to_owned(),
        notes: secret.notes.expose_secret().to_owned(),
        totp_uri: exposed_totp_uri,
        totp_qr_matrix,
        current_totp_code,
        totp_remaining_secs,
        custom_fields,
        password_history_count: secret.password_history.len(),
        mfa_recovery_codes,
    })
}

#[tauri::command]
pub fn reveal_entry_secret(
    state: State<'_, AppState>,
    entry_id: String,
    include_sensitive_edit: Option<bool>,
) -> Result<RevealedEntrySecret, String> {
    let mut core = state.lock_core()?;
    reveal_entry_secret_core(&mut core, &entry_id, include_sensitive_edit.unwrap_or(false))
}

#[tauri::command]
pub fn copy_entry_secret_to_clipboard(
    state: State<'_, AppState>,
    entry_id: String,
    field: String,
) -> Result<CopyResult, String> {
    let mut core = state.lock_core()?;
    let now = Instant::now();
    core.autolock.record_activity(now);
    let uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;

    let value_to_copy: Zeroizing<String> = {
        let session = core
            .session
            .as_ref()
            .ok_or_else(|| "Vault bloccato".to_owned())?;
        let meta = session
            .get_entry_metadata(uuid)
            .map_err(|e| format!("Voce non trovata: {e}"))?;
        let secret = session
            .get_entry_secret_by_id(uuid)
            .map_err(|e| format!("Voce non trovata: {e}"))?;

        match field.as_str() {
            "password" => Zeroizing::new(secret.password.expose_secret().to_owned()),
            "username" => Zeroizing::new(meta.username),
            "notes" => Zeroizing::new(secret.notes.expose_secret().to_owned()),
            "totp" => {
                let uri = secret
                    .totp_uri
                    .as_ref()
                    .ok_or_else(|| "Nessun TOTP configurato per questa voce".to_owned())?;
                let (code, _) = compute_totp_from_uri(uri.expose_secret())
                    .ok_or_else(|| "URI TOTP non valido".to_owned())?;
                Zeroizing::new(code)
            }
            other if other.starts_with("custom:") => {
                let key = &other["custom:".len()..];
                let cf = secret
                    .custom_fields
                    .iter()
                    .find(|c| c.key == key)
                    .ok_or_else(|| format!("Campo personalizzato '{key}' non trovato"))?;
                Zeroizing::new(cf.value.expose_secret().to_owned())
            }
            other if other.starts_with("recovery:") => {
                let rc_id_str = &other["recovery:".len()..];
                let rc_uuid = Uuid::parse_str(rc_id_str.trim())
                    .map_err(|_| "ID recovery code non valido".to_owned())?;
                let rc = secret
                    .mfa_recovery_codes
                    .iter()
                    .find(|c| c.id == rc_uuid)
                    .ok_or_else(|| "Codice di recupero non trovato".to_owned())?;
                Zeroizing::new(rc.code.expose_secret().to_owned())
            }
            _ => return Err(format!("Campo copia non supportato: {field}")),
        }
    };

    core.clipboard
        .copy_secret(&value_to_copy, now)
        .map_err(|e| format!("Errore copia negli appunti: {e}"))?;

    Ok(CopyResult {
        copied: true,
        clear_after_secs: DEFAULT_CLIPBOARD_CLEAR_SECS,
        field,
    })
}

fn mutate_save_entry(
    payload: &mut VaultPayload,
    input: &SaveEntryInput,
) -> Result<EntryMetadata, String> {
    if input.title.trim().is_empty() {
        return Err("Il titolo della voce è obbligatorio".to_owned());
    }

    let folder_uuid = match input.folder_id {
        Some(ref s) if !s.trim().is_empty() => {
            let fid = Uuid::parse_str(s.trim()).map_err(|_| "folder_id non valido".to_owned())?;
            if !payload.folders.iter().any(|f| f.id == fid) {
                return Err(format!("Cartella non trovata: {fid}"));
            }
            Some(fid)
        }
        _ => None,
    };

    // MED-09: validate totp_uri strictly with OtpAuthUri::parse if non-empty
    let totp_uri = match input.totp_uri.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            OtpAuthUri::parse(raw)
                .map_err(|e| format!("URI otpauth:// non valido: {e}"))?;
            Some(SecretString::from(raw.to_owned()))
        }
        _ => None,
    };

    let custom_fields: Vec<CustomField> = input
        .custom_fields
        .iter()
        .filter(|cf| !cf.key.trim().is_empty())
        .map(|cf| CustomField {
            key: cf.key.trim().to_owned(),
            value: SecretString::from(cf.value.clone()),
            protected: cf.protected,
        })
        .collect();

    let urls: Vec<String> = input
        .urls
        .iter()
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .collect();

    let tags: Vec<String> = input
        .tags
        .iter()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect();

    let now = Utc::now();

    if let Some(ref existing_id_str) = input.id {
        let existing_uuid = Uuid::parse_str(existing_id_str.trim())
            .map_err(|_| "ID voce non valido".to_owned())?;
        let existing = payload
            .entries
            .iter_mut()
            .find(|e| e.id == existing_uuid)
            .ok_or_else(|| format!("Voce non trovata: {existing_uuid}"))?;

        let new_password = SecretString::from(input.password.clone());
        let mut history = existing.password_history.clone();
        if existing.password != new_password && !existing.password.is_empty() {
            history.push(PasswordHistoryItem {
                password: existing.password.clone(),
                changed_at: now,
            });
        }

        let mut updated = VaultEntry::new(
            input.title.trim(),
            input.username.trim(),
            new_password,
        );
        updated.id = existing_uuid;
        updated.folder_id = folder_uuid;
        updated.urls = urls;
        updated.notes = SecretString::from(input.notes.clone());
        updated.totp_uri = totp_uri;
        updated.custom_fields = custom_fields;
        updated.tags = tags;
        updated.favorite = input.favorite;
        updated.created_at = existing.created_at;
        updated.updated_at = now;
        updated.password_history = history;
        updated.source_namespace = existing.source_namespace.clone();
        updated.mfa_recovery_codes = existing.mfa_recovery_codes.clone();

        let meta = updated.to_metadata();
        *existing = updated;
        payload.updated_at = now;
        Ok(meta)
    } else {
        let mut entry = VaultEntry::new(
            input.title.trim(),
            input.username.trim(),
            input.password.clone(),
        );
        entry.folder_id = folder_uuid;
        entry.urls = urls;
        entry.notes = SecretString::from(input.notes.clone());
        entry.totp_uri = totp_uri;
        entry.custom_fields = custom_fields;
        entry.tags = tags;
        entry.favorite = input.favorite;
        let meta = entry.to_metadata();
        payload.entries.push(entry);
        payload.updated_at = now;
        Ok(meta)
    }
}

/// Core testable helper for `save_entry` using atomic staging (`ALT-10`).
pub fn save_entry_core<B: ClipboardBackend>(
    core: &mut CoreState<B>,
    input: SaveEntryInput,
) -> Result<EntryMetadata, String> {
    core.autolock.record_activity(Instant::now());
    stage_and_persist_sync(core, |payload| mutate_save_entry(payload, &input))
}

#[tauri::command]
pub async fn save_entry(
    state: State<'_, AppState>,
    input: SaveEntryInput,
) -> Result<EntryMetadata, String> {
    stage_and_persist_async(&state, move |payload| mutate_save_entry(payload, &input)).await
}

fn mutate_delete_entry(payload: &mut VaultPayload, uuid: Uuid) -> Result<(), String> {
    let pos = payload
        .entries
        .iter()
        .position(|e| e.id == uuid)
        .ok_or_else(|| format!("Voce non trovata: {uuid}"))?;
    let mut removed = payload.entries.remove(pos);
    removed.zeroize();
    payload.updated_at = Utc::now();
    Ok(())
}

#[tauri::command]
pub async fn delete_entry(state: State<'_, AppState>, entry_id: String) -> Result<(), String> {
    let uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;
    stage_and_persist_async(&state, move |payload| mutate_delete_entry(payload, uuid)).await
}

#[tauri::command]
pub async fn add_entry_recovery_codes(
    state: State<'_, AppState>,
    entry_id: String,
    codes: Vec<String>,
) -> Result<Vec<String>, String> {
    let uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;
    let cleaned: Vec<SecretString> = codes
        .into_iter()
        .map(|mut s| {
            let trimmed = s.trim().to_owned();
            s.zeroize();
            trimmed
        })
        .filter(|s| !s.is_empty())
        .map(SecretString::from)
        .collect();
    if cleaned.is_empty() {
        return Err("Inserire almeno un codice di recupero valido".to_owned());
    }

    stage_and_persist_async(&state, move |payload| {
        let entry = payload
            .entries
            .iter_mut()
            .find(|e| e.id == uuid)
            .ok_or_else(|| format!("Voce non trovata: {uuid}"))?;
        let mut ids = Vec::with_capacity(cleaned.len());
        for code in cleaned {
            let item = AccountRecoveryCode::new(code);
            ids.push(item.id.to_string());
            entry.mfa_recovery_codes.push(item);
        }
        let now = Utc::now();
        entry.updated_at = now;
        payload.updated_at = now;
        Ok(ids)
    })
    .await
}

#[tauri::command]
pub async fn mark_entry_recovery_code_used(
    state: State<'_, AppState>,
    entry_id: String,
    code_id: String,
) -> Result<(), String> {
    let entry_uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;
    let code_uuid =
        Uuid::parse_str(code_id.trim()).map_err(|_| "ID codice recupero non valido".to_owned())?;

    stage_and_persist_async(&state, move |payload| {
        let policy = payload.recovery_code_used_policy;
        let entry = payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| format!("Voce non trovata: {entry_uuid}"))?;
        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_uuid)
            .ok_or_else(|| format!("Codice di recupero non trovato: {code_uuid}"))?;

        let now = Utc::now();
        match policy {
            RecoveryCodeUsedPolicy::MarkStruckThrough => {
                entry.mfa_recovery_codes[pos].used_at = Some(now);
            }
            RecoveryCodeUsedPolicy::DeletePermanently => {
                let mut removed = entry.mfa_recovery_codes.remove(pos);
                removed.zeroize();
            }
        }
        entry.updated_at = now;
        payload.updated_at = now;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn delete_entry_recovery_code(
    state: State<'_, AppState>,
    entry_id: String,
    code_id: String,
) -> Result<(), String> {
    let entry_uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;
    let code_uuid =
        Uuid::parse_str(code_id.trim()).map_err(|_| "ID codice recupero non valido".to_owned())?;

    stage_and_persist_async(&state, move |payload| {
        let entry = payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| format!("Voce non trovata: {entry_uuid}"))?;
        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_uuid)
            .ok_or_else(|| format!("Codice di recupero non trovato: {code_uuid}"))?;

        let mut removed = entry.mfa_recovery_codes.remove(pos);
        removed.code.zeroize();
        removed.zeroize();
        let now = Utc::now();
        entry.updated_at = now;
        payload.updated_at = now;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn update_entry_recovery_code(
    state: State<'_, AppState>,
    entry_id: String,
    code_id: String,
    mut new_code: String,
) -> Result<(), String> {
    let entry_uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;
    let code_uuid =
        Uuid::parse_str(code_id.trim()).map_err(|_| "ID codice recupero non valido".to_owned())?;
    let trimmed = new_code.trim().to_owned();
    new_code.zeroize();
    if trimmed.is_empty() {
        return Err("Inserire un codice di recupero valido".to_owned());
    }
    let secret_code = SecretString::from(trimmed);

    stage_and_persist_async(&state, move |payload| {
        let entry = payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| format!("Voce non trovata: {entry_uuid}"))?;
        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_uuid)
            .ok_or_else(|| format!("Codice di recupero non trovato: {code_uuid}"))?;

        let mut old = std::mem::replace(&mut entry.mfa_recovery_codes[pos].code, secret_code);
        old.zeroize();
        let now = Utc::now();
        entry.updated_at = now;
        payload.updated_at = now;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn restore_entry_recovery_code_unused(
    state: State<'_, AppState>,
    entry_id: String,
    code_id: String,
) -> Result<(), String> {
    let entry_uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;
    let code_uuid =
        Uuid::parse_str(code_id.trim()).map_err(|_| "ID codice recupero non valido".to_owned())?;

    stage_and_persist_async(&state, move |payload| {
        let entry = payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| format!("Voce non trovata: {entry_uuid}"))?;
        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_uuid)
            .ok_or_else(|| format!("Codice di recupero non trovato: {code_uuid}"))?;

        entry.mfa_recovery_codes[pos].used_at = None;
        let now = Utc::now();
        entry.updated_at = now;
        payload.updated_at = now;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn clear_entry_recovery_codes(
    state: State<'_, AppState>,
    entry_id: String,
) -> Result<usize, String> {
    let entry_uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;

    stage_and_persist_async(&state, move |payload| {
        let entry = payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| format!("Voce non trovata: {entry_uuid}"))?;

        let count = entry.mfa_recovery_codes.len();
        if count > 0 {
            for mut rc in entry.mfa_recovery_codes.drain(..) {
                rc.code.zeroize();
                rc.zeroize();
            }
            let now = Utc::now();
            entry.updated_at = now;
            payload.updated_at = now;
        }
        Ok(count)
    })
    .await
}

#[tauri::command]
pub async fn set_recovery_code_used_policy(
    state: State<'_, AppState>,
    policy: String,
) -> Result<VaultStatusDto, String> {
    let parsed = match policy.trim().to_ascii_lowercase().as_str() {
        "mark_struck_through" => RecoveryCodeUsedPolicy::MarkStruckThrough,
        "delete_permanently" => RecoveryCodeUsedPolicy::DeletePermanently,
        _ => {
            return Err(
                "Policy non valida (usare 'mark_struck_through' o 'delete_permanently')".to_owned(),
            )
        }
    };

    stage_and_persist_async(&state, move |payload| {
        payload.recovery_code_used_policy = parsed;
        payload.updated_at = Utc::now();
        Ok(())
    })
    .await?;

    let core = state.lock_core()?;
    Ok(core.status())
}

#[tauri::command]
pub async fn promote_chrome_entry_to_primary(
    state: State<'_, AppState>,
    entry_id: String,
) -> Result<EntryMetadata, String> {
    let entry_uuid = Uuid::parse_str(entry_id.trim()).map_err(|_| "ID voce non valido".to_owned())?;

    stage_and_persist_async(&state, move |payload| {
        let entry = payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| format!("Voce non trovata: {entry_uuid}"))?;
        entry.source_namespace = EntrySource::Primary;
        let now = Utc::now();
        entry.updated_at = now;
        payload.updated_at = now;
        Ok(entry.to_metadata())
    })
    .await
}
