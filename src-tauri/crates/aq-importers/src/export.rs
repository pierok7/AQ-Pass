use std::collections::{HashMap, HashSet};

use aq_crypto::{SecretBytes, SecretString};
use aq_vault::{VaultEntry, VaultFolder, VaultPayload, VaultSession};
use keepass::db::{Entry as KdbxEntry, Group as KdbxGroup, History as KdbxHistory, Value as KdbxValue};
use keepass::{Database, DatabaseKey};
use secstr::SecStr;
use serde::Serialize;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::ImportError;

/// Exports the current unlocked vault state as an AEAD-encrypted `.aqp` / `.aqbackup` byte stream
/// using `aq_vault::seal_vault` (via `VaultSession::seal_to_bytes`).
pub fn export_encrypted_aqp(session: &mut VaultSession) -> Result<Vec<u8>, ImportError> {
    Ok(session.seal_to_bytes()?)
}

/// Exports an already-cloned [`VaultPayload`] as a natively encrypted KeePass KDBX 4 (`.kdbx`) file
/// protected by `master_password` and an optional `keyfile`.
///
/// - Direct `O(n)` iteration over vault entries (no `O(n²)` secret lookups, ADR-002 MED-09)
/// - Preserves nested folder hierarchy (`parent_id`), secondary URLs (`URL_2`, `URL_3`, ...),
///   `favorite`, timestamps, and native `password_history`
/// - Marks `Notes`, `Password`, `otp`, and protected custom fields as `Value::Protected` (MED-08)
pub fn export_payload_to_kdbx(
    payload: &VaultPayload,
    master_password: &SecretString,
    keyfile: Option<&SecretBytes>,
) -> Result<Vec<u8>, ImportError> {
    if master_password.is_empty() && keyfile.is_none() {
        return Err(ImportError::MissingKdbxCredentials);
    }

    let mut db = Database::new(Default::default());
    db.root.name = "AQ-Pass".to_owned();

    // Group converted entries by `folder_id` in O(n).
    let mut entries_by_folder: HashMap<Option<Uuid>, Vec<KdbxEntry>> = HashMap::new();
    for entry in &payload.entries {
        let kdbx_entry = vault_entry_to_kdbx(entry);
        entries_by_folder
            .entry(entry.folder_id)
            .or_default()
            .push(kdbx_entry);
    }

    // Build folder hierarchy adjacency map preserving `parent_id` relationships.
    let folder_by_id: HashMap<Uuid, &VaultFolder> =
        payload.folders.iter().map(|f| (f.id, f)).collect();
    let mut children_by_parent: HashMap<Option<Uuid>, Vec<Uuid>> = HashMap::new();
    for folder in &payload.folders {
        let parent_key = folder
            .parent_id
            .filter(|pid| *pid != folder.id && folder_by_id.contains_key(pid));
        children_by_parent
            .entry(parent_key)
            .or_default()
            .push(folder.id);
    }

    let mut visited: HashSet<Uuid> = HashSet::with_capacity(payload.folders.len());
    if let Some(root_folder_ids) = children_by_parent.get(&None) {
        for &fid in root_folder_ids {
            if let Some(group) = build_kdbx_group(
                fid,
                &folder_by_id,
                &children_by_parent,
                &mut entries_by_folder,
                &mut visited,
            ) {
                db.root.groups.push(group);
            }
        }
    }

    // Attach root-level entries and any entries whose folder_id was not found in `payload.folders`.
    if let Some(root_entries) = entries_by_folder.remove(&None) {
        db.root.entries.extend(root_entries);
    }
    for (_, orphan_entries) in entries_by_folder {
        db.root.entries.extend(orphan_entries);
    }

    let mut key = DatabaseKey::new();
    if !master_password.is_empty() {
        key = key.with_password(master_password.expose_secret());
    }
    if let Some(kf) = keyfile {
        let mut cursor = std::io::Cursor::new(kf.as_bytes());
        key = key
            .with_keyfile(&mut cursor)
            .map_err(|e| ImportError::KdbxSaveFailed(e.to_string()))?;
    }

    let mut out = Vec::new();
    db.save(&mut out, key)
        .map_err(|e| ImportError::KdbxSaveFailed(e.to_string()))?;

    Ok(out)
}

/// Exports the current unlocked vault state as a natively encrypted KeePass KDBX 4 (`.kdbx`) file
/// protected by `master_password` and an optional `keyfile`.
pub fn export_encrypted_kdbx(
    session: &VaultSession,
    master_password: &SecretString,
    keyfile: Option<&SecretBytes>,
) -> Result<Vec<u8>, ImportError> {
    if master_password.is_empty() && keyfile.is_none() {
        return Err(ImportError::MissingKdbxCredentials);
    }

    // `VaultPayload` implements `Zeroize` + `Drop`, so cloned secrets are wiped on drop.
    let payload = session.clone_payload()?;
    export_payload_to_kdbx(&payload, master_password, keyfile)
}

fn vault_entry_to_kdbx(entry: &VaultEntry) -> KdbxEntry {
    let mut kdbx_entry = KdbxEntry::new();
    kdbx_entry.uuid = entry.id;
    kdbx_entry.tags = entry.tags.clone();
    kdbx_entry.times.set_creation(entry.created_at.naive_utc());
    kdbx_entry
        .times
        .set_last_modification(entry.updated_at.naive_utc());

    kdbx_entry
        .fields
        .insert("Title".to_owned(), KdbxValue::Unprotected(entry.title.clone()));
    kdbx_entry.fields.insert(
        "UserName".to_owned(),
        KdbxValue::Unprotected(entry.username.clone()),
    );
    kdbx_entry.fields.insert(
        "Password".to_owned(),
        KdbxValue::Protected(SecStr::new(entry.password.as_bytes().to_vec())),
    );

    if let Some(first_url) = entry.urls.first() {
        kdbx_entry
            .fields
            .insert("URL".to_owned(), KdbxValue::Unprotected(first_url.clone()));
    }
    for (idx, secondary_url) in entry.urls.iter().skip(1).enumerate() {
        kdbx_entry.fields.insert(
            format!("URL_{}", idx + 2),
            KdbxValue::Unprotected(secondary_url.clone()),
        );
    }

    if !entry.notes.is_empty() {
        kdbx_entry.fields.insert(
            "Notes".to_owned(),
            KdbxValue::Protected(SecStr::new(entry.notes.as_bytes().to_vec())),
        );
    }

    if let Some(ref totp) = entry.totp_uri {
        kdbx_entry.fields.insert(
            "otp".to_owned(),
            KdbxValue::Protected(SecStr::new(totp.as_bytes().to_vec())),
        );
    }

    if entry.favorite {
        kdbx_entry.fields.insert(
            "AQPass_Favorite".to_owned(),
            KdbxValue::Unprotected("true".to_owned()),
        );
    }

    for cf in &entry.custom_fields {
        if cf.protected {
            kdbx_entry.fields.insert(
                cf.key.clone(),
                KdbxValue::Protected(SecStr::new(cf.value.as_bytes().to_vec())),
            );
        } else {
            kdbx_entry.fields.insert(
                cf.key.clone(),
                KdbxValue::Unprotected(cf.value.expose_secret().to_owned()),
            );
        }
    }

    if !entry.password_history.is_empty() {
        let mut history = KdbxHistory::default();
        for item in &entry.password_history {
            let mut hist_entry = KdbxEntry::new();
            hist_entry.uuid = entry.id;
            hist_entry
                .fields
                .insert("Title".to_owned(), KdbxValue::Unprotected(entry.title.clone()));
            hist_entry.fields.insert(
                "UserName".to_owned(),
                KdbxValue::Unprotected(entry.username.clone()),
            );
            hist_entry.fields.insert(
                "Password".to_owned(),
                KdbxValue::Protected(SecStr::new(item.password.as_bytes().to_vec())),
            );
            hist_entry
                .times
                .set_last_modification(item.changed_at.naive_utc());
            history.add_entry(hist_entry);
        }
        kdbx_entry.history = Some(history);
    }

    kdbx_entry
}

fn build_kdbx_group(
    folder_id: Uuid,
    folder_by_id: &HashMap<Uuid, &VaultFolder>,
    children_by_parent: &HashMap<Option<Uuid>, Vec<Uuid>>,
    entries_by_folder: &mut HashMap<Option<Uuid>, Vec<KdbxEntry>>,
    visited: &mut HashSet<Uuid>,
) -> Option<KdbxGroup> {
    if !visited.insert(folder_id) {
        return None;
    }
    let folder = folder_by_id.get(&folder_id)?;
    let mut group = KdbxGroup::new(&folder.name);
    group.uuid = folder.id;

    if let Some(entries) = entries_by_folder.remove(&Some(folder_id)) {
        group.entries = entries;
    }

    if let Some(child_ids) = children_by_parent.get(&Some(folder_id)) {
        for &child_id in child_ids {
            if let Some(child_group) = build_kdbx_group(
                child_id,
                folder_by_id,
                children_by_parent,
                entries_by_folder,
                visited,
            ) {
                group.groups.push(child_group);
            }
        }
    }

    Some(group)
}

/// Explicit security guard required to unlock plaintext CSV/JSON export (disabled by default).
/// Fields are private: callers MUST use `PlaintextExportGuard::new(...)` which validates that
/// ALL three flags are `true`, rejecting immediately with `ImportError::PlaintextExportDisabled`
/// if any flag is `false` (ADR-002 MED-08).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlaintextExportGuard {
    reauth_master_password_verified: bool,
    explicit_first_confirm: bool,
    explicit_second_confirm: bool,
}

impl PlaintextExportGuard {
    /// Creates a validated plaintext export guard.
    /// Fails immediately with `ImportError::PlaintextExportDisabled` if any flag is `false`.
    pub fn new(
        reauth_verified: bool,
        first_confirm: bool,
        second_confirm: bool,
    ) -> Result<Self, ImportError> {
        if reauth_verified && first_confirm && second_confirm {
            Ok(Self {
                reauth_master_password_verified: true,
                explicit_first_confirm: true,
                explicit_second_confirm: true,
            })
        } else {
            Err(ImportError::PlaintextExportDisabled)
        }
    }

    /// Returns the safe default guard with all confirmations disabled.
    pub const fn disabled() -> Self {
        Self {
            reauth_master_password_verified: false,
            explicit_first_confirm: false,
            explicit_second_confirm: false,
        }
    }

    /// Validates that every required confirmation flag is explicitly set to `true`.
    pub fn validate(&self) -> Result<(), ImportError> {
        if self.reauth_master_password_verified
            && self.explicit_first_confirm
            && self.explicit_second_confirm
        {
            Ok(())
        } else {
            Err(ImportError::PlaintextExportDisabled)
        }
    }
}

/// Supported plaintext export formats (strictly gated by `PlaintextExportGuard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaintextExportFormat {
    Csv,
    Json,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct PlaintextExportRecord {
    title: String,
    username: String,
    password: String,
    urls: Vec<String>,
    notes: String,
    folder: Option<String>,
    tags: Vec<String>,
    totp_uri: Option<String>,
}

/// Sanitizes a CSV cell against spreadsheet Formula Injection (CWE-1236, ADR-002 MED-08).
/// Any cell starting (even after leading spaces) with `=`, `+`, `-`, `@`, `\t`, or `\r`
/// is prefixed with `'`. Returns a `Zeroizing<String>` so secret cells are wiped on drop.
fn sanitize_csv_cell(raw: &str) -> Zeroizing<String> {
    let trimmed_spaces = raw.trim_start_matches(' ');
    let dangerous = matches!(
        trimmed_spaces.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    ) || matches!(
        raw.trim_start().as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    );

    if dangerous {
        let mut out = String::with_capacity(raw.len() + 1);
        out.push('\'');
        out.push_str(raw);
        Zeroizing::new(out)
    } else {
        Zeroizing::new(raw.to_owned())
    }
}

/// Exports vault entries in plaintext CSV or JSON **only** when `guard.validate()` succeeds.
/// Returns a `Zeroizing<Vec<u8>>` buffer so plaintext bytes are zeroized on drop.
pub fn export_plaintext(
    session: &VaultSession,
    format: PlaintextExportFormat,
    guard: &PlaintextExportGuard,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    guard.validate()?;

    let payload = session.clone_payload()?;
    let folders: HashMap<Uuid, &str> = payload
        .folders
        .iter()
        .map(|f| (f.id, f.name.as_str()))
        .collect();

    let mut records = Vec::with_capacity(payload.entries.len());
    for entry in &payload.entries {
        let folder = entry
            .folder_id
            .and_then(|id| folders.get(&id).map(|&name| name.to_owned()));
        records.push(PlaintextExportRecord {
            title: entry.title.clone(),
            username: entry.username.clone(),
            password: entry.password.expose_secret().to_owned(),
            urls: entry.urls.clone(),
            notes: entry.notes.expose_secret().to_owned(),
            folder,
            tags: entry.tags.clone(),
            totp_uri: entry
                .totp_uri
                .as_ref()
                .map(|t| t.expose_secret().to_owned()),
        });
    }

    match format {
        PlaintextExportFormat::Json => {
            let bytes = serde_json::to_vec_pretty(&records)
                .map_err(|e| ImportError::ExportFailed(e.to_string()))?;
            Ok(Zeroizing::new(bytes))
        }
        PlaintextExportFormat::Csv => {
            let mut wtr = csv::Writer::from_writer(Vec::new());
            wtr.write_record([
                "title", "url", "username", "password", "notes", "folder", "tags", "totp_uri",
            ])
            .map_err(|e| ImportError::ExportFailed(e.to_string()))?;

            for rec in &records {
                let title = sanitize_csv_cell(&rec.title);
                let url = sanitize_csv_cell(rec.urls.first().map(String::as_str).unwrap_or(""));
                let username = sanitize_csv_cell(&rec.username);
                let password = sanitize_csv_cell(&rec.password);
                let notes = sanitize_csv_cell(&rec.notes);
                let folder = sanitize_csv_cell(rec.folder.as_deref().unwrap_or(""));
                let tags_joined = Zeroizing::new(rec.tags.join(","));
                let tags = sanitize_csv_cell(&tags_joined);
                let totp = sanitize_csv_cell(rec.totp_uri.as_deref().unwrap_or(""));

                wtr.write_record([
                    title.as_str(),
                    url.as_str(),
                    username.as_str(),
                    password.as_str(),
                    notes.as_str(),
                    folder.as_str(),
                    tags.as_str(),
                    totp.as_str(),
                ])
                .map_err(|e| ImportError::ExportFailed(e.to_string()))?;
            }

            let inner = wtr
                .into_inner()
                .map_err(|e| ImportError::ExportFailed(e.to_string()))?;
            Ok(Zeroizing::new(inner))
        }
    }
}
