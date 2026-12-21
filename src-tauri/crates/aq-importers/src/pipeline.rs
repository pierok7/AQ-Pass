use std::collections::HashMap;

use aq_vault::{EntryMetadata, EntrySource, VaultSession};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportOptions, ImportWarning, NormalizedEntry, ParsedImport};
use crate::parsers;

/// Maximum raw import payload size accepted by `parse_import` / `parse_import_slice` (50 MiB, ADR-002 ALT-05).
pub const MAX_IMPORT_BYTES: usize = 50 * 1024 * 1024;

/// Maximum decompressed `export.data` size allowed inside a `.1pux` ZIP archive (64 MiB, ADR-002 ALT-05).
pub const MAX_DECOMPRESSED_1PUX_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of credential entries allowed in a single import batch (ADR-002 ALT-05).
pub const MAX_IMPORT_ENTRIES: usize = 50_000;

/// Maximum folder/group nesting depth allowed in KeePass KDBX and XML imports (ADR-002 ALT-05).
pub const MAX_GROUP_DEPTH: usize = 64;

/// Stage 1 + Stage 2 entrypoint accepting an owned `Zeroizing<Vec<u8>>` payload.
/// Raw bytes are zeroized automatically when the buffer drops; no file path is ever persisted.
pub fn parse_import(
    format: ImportFormat,
    bytes: Zeroizing<Vec<u8>>,
    options: &ImportOptions,
) -> Result<ParsedImport, ImportError> {
    parse_import_slice(format, bytes.as_slice(), options)
}

/// Stage 1 + Stage 2 entrypoint accepting a borrowed byte slice `&[u8]`.
/// Enforces `MAX_IMPORT_BYTES` and `MAX_IMPORT_ENTRIES` anti-DoS limits (ADR-002 ALT-05);
/// never persists any path and never panics.
pub fn parse_import_slice(
    format: ImportFormat,
    bytes: &[u8],
    options: &ImportOptions,
) -> Result<ParsedImport, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::PayloadTooLarge {
            actual: bytes.len(),
            limit: MAX_IMPORT_BYTES,
        });
    }

    let parsed = match format {
        ImportFormat::GooglePasswordManagerCsv | ImportFormat::ChromeEdgeCsv => {
            parsers::google_chrome::parse_google_or_chrome_csv(bytes, format)
        }
        ImportFormat::ICloudKeychainCsv => parsers::icloud::parse_icloud_csv(bytes),
        ImportFormat::KeePassXml => parsers::keepass_xml::parse_keepass_xml(bytes),
        ImportFormat::KeePassKdbx => parsers::keepass_kdbx::parse_keepass_kdbx(bytes, options),
        ImportFormat::BitwardenJson => parsers::bitwarden::parse_bitwarden_json(bytes),
        ImportFormat::BitwardenCsv => parsers::bitwarden::parse_bitwarden_csv(bytes),
        ImportFormat::OnePassword1Pux => parsers::onepassword::parse_onepassword_1pux(bytes),
        ImportFormat::OnePasswordCsv => parsers::onepassword::parse_onepassword_csv(bytes),
        ImportFormat::DashlaneJson => parsers::dashlane::parse_dashlane_json(bytes),
        ImportFormat::DashlaneCsv => parsers::dashlane::parse_dashlane_csv(bytes),
    }?;

    if parsed.entries.len() > MAX_IMPORT_ENTRIES {
        return Err(ImportError::TooManyEntries {
            limit: MAX_IMPORT_ENTRIES,
        });
    }

    Ok(parsed)
}

/// Normalizes a URL for deterministic duplicate/collision matching:
/// - trims whitespace and lowercases scheme + authority
/// - strips default ports (`:80`, `:443`)
/// - strips leading `www.` on the host
/// - removes trailing slashes
pub fn normalize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if let Some(after) = lower.strip_prefix("https://") {
        ("https", after)
    } else if let Some(after) = lower.strip_prefix("http://") {
        ("http", after)
    } else {
        ("", lower.as_str())
    };

    let (authority, path_and_more) = match rest.find(['/', '?', '#']) {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, ""),
    };

    let host_port = authority.strip_prefix("www.").unwrap_or(authority);
    let host_clean = if scheme == "https" {
        host_port.strip_suffix(":443").unwrap_or(host_port)
    } else if scheme == "http" {
        host_port.strip_suffix(":80").unwrap_or(host_port)
    } else {
        host_port
            .strip_suffix(":443")
            .or_else(|| host_port.strip_suffix(":80"))
            .unwrap_or(host_port)
    };

    let path_clean = path_and_more.trim_end_matches('/');
    format!("{host_clean}{path_clean}")
}

/// Reason an incoming entry was flagged as a duplicate during Stage 3 dry-run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DuplicateReason {
    /// Exact match on normalized `(title, username, primary_url)` against an existing vault entry.
    ExactMatchExisting,
    /// Collision on normalized `(url, username)` against an existing vault entry (different title).
    UrlUsernameCollisionExisting,
    /// Exact match or `(url, username)` collision with an earlier entry in the same import batch.
    DuplicateWithinBatch { first_incoming_index: usize },
}

/// Metadata-only description of a detected duplicate (Zero-Secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateMatch {
    pub incoming_index: usize,
    pub incoming_title: String,
    pub incoming_username: String,
    pub existing_entry_id: Option<Uuid>,
    pub existing_title: Option<String>,
    pub reason: DuplicateReason,
}

/// Zero-Secret preview row for the UI dry-run table.
/// Never contains `password`, `totp_uri`, `notes`, or protected `custom_fields`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewEntryMetadata {
    pub incoming_index: usize,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub has_totp: bool,
    pub is_duplicate: bool,
    pub duplicate_reason: Option<DuplicateReason>,
}

/// Stage 3 dry-run preview and deduplication report (100% Zero-Secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportDryRunReport {
    pub source_format: ImportFormat,
    pub total_incoming: usize,
    pub new_count: usize,
    pub duplicate_count: usize,
    pub warning_count: usize,
    pub warnings: Vec<ImportWarning>,
    pub duplicates: Vec<DuplicateMatch>,
    pub preview: Vec<PreviewEntryMetadata>,
}

/// Shared deduplication index reused by both Stage 3 (`dry_run_import*`) and
/// Stage 4 (`commit_import*`) to eliminate duplicated indexing logic (ADR-002 BAS-07)
/// and enforce strict `EntrySource` namespace isolation.
struct DuplicateIndex {
    existing_exact: HashMap<(String, String, String), (Uuid, String)>,
    existing_url_user: HashMap<(String, String), (Uuid, String)>,
    batch_exact: HashMap<(String, String, String), (usize, Option<Uuid>)>,
    batch_url_user: HashMap<(String, String), (usize, Option<Uuid>)>,
}

enum DuplicateLookup {
    Existing {
        id: Uuid,
        title: String,
        reason: DuplicateReason,
    },
    WithinBatch {
        first_incoming_index: usize,
        committed_id: Option<Uuid>,
    },
}

impl DuplicateIndex {
    fn from_existing(existing: &[EntryMetadata], target_namespace: &EntrySource) -> Self {
        let mut index = Self {
            existing_exact: HashMap::new(),
            existing_url_user: HashMap::new(),
            batch_exact: HashMap::new(),
            batch_url_user: HashMap::new(),
        };

        for meta in existing
            .iter()
            .filter(|m| &m.source_namespace == target_namespace)
        {
            let norm_user = meta.username.trim().to_ascii_lowercase();
            let exact_key = Self::exact_key(&meta.title, &norm_user, &meta.urls);

            index
                .existing_exact
                .entry(exact_key)
                .or_insert_with(|| (meta.id, meta.title.clone()));

            for url in &meta.urls {
                let nu = normalize_url(url);
                if !nu.is_empty() {
                    index
                        .existing_url_user
                        .entry((nu, norm_user.clone()))
                        .or_insert_with(|| (meta.id, meta.title.clone()));
                }
            }
        }

        index
    }

    fn exact_key(title: &str, norm_user: &str, urls: &[String]) -> (String, String, String) {
        let norm_title = title.trim().to_ascii_lowercase();
        let primary_url = urls.first().map(|u| normalize_url(u)).unwrap_or_default();
        (norm_title, norm_user.to_owned(), primary_url)
    }

    fn find_duplicate(&self, entry: &NormalizedEntry) -> Option<DuplicateLookup> {
        let norm_user = entry.username.trim().to_ascii_lowercase();
        let exact_key = Self::exact_key(&entry.title, &norm_user, &entry.urls);

        if let Some((eid, etitle)) = self.existing_exact.get(&exact_key) {
            return Some(DuplicateLookup::Existing {
                id: *eid,
                title: etitle.clone(),
                reason: DuplicateReason::ExactMatchExisting,
            });
        }

        for url in &entry.urls {
            let nu = normalize_url(url);
            if !nu.is_empty() {
                if let Some((eid, etitle)) = self.existing_url_user.get(&(nu, norm_user.clone())) {
                    return Some(DuplicateLookup::Existing {
                        id: *eid,
                        title: etitle.clone(),
                        reason: DuplicateReason::UrlUsernameCollisionExisting,
                    });
                }
            }
        }

        if let Some(&(first_idx, committed_id)) = self.batch_exact.get(&exact_key) {
            return Some(DuplicateLookup::WithinBatch {
                first_incoming_index: first_idx,
                committed_id,
            });
        }

        for url in &entry.urls {
            let nu = normalize_url(url);
            if !nu.is_empty() {
                if let Some(&(first_idx, committed_id)) =
                    self.batch_url_user.get(&(nu, norm_user.clone()))
                {
                    return Some(DuplicateLookup::WithinBatch {
                        first_incoming_index: first_idx,
                        committed_id,
                    });
                }
            }
        }

        None
    }

    fn record_batch_seen(
        &mut self,
        entry: &NormalizedEntry,
        incoming_index: usize,
        committed_id: Option<Uuid>,
    ) {
        let norm_user = entry.username.trim().to_ascii_lowercase();
        let exact_key = Self::exact_key(&entry.title, &norm_user, &entry.urls);

        self.batch_exact
            .entry(exact_key)
            .or_insert((incoming_index, committed_id));
        for url in &entry.urls {
            let nu = normalize_url(url);
            if !nu.is_empty() {
                self.batch_url_user
                    .entry((nu, norm_user.clone()))
                    .or_insert((incoming_index, committed_id));
            }
        }
    }

    fn record_committed_existing(&mut self, entry: &NormalizedEntry, entry_id: Uuid) {
        let norm_user = entry.username.trim().to_ascii_lowercase();
        let exact_key = Self::exact_key(&entry.title, &norm_user, &entry.urls);

        self.existing_exact
            .insert(exact_key, (entry_id, entry.title.clone()));
        for url in &entry.urls {
            let nu = normalize_url(url);
            if !nu.is_empty() {
                self.existing_url_user
                    .insert((nu, norm_user.clone()), (entry_id, entry.title.clone()));
            }
        }
    }
}

/// Stage 3: compares parsed entries against existing vault metadata in `EntrySource::Primary`
/// without mutating the vault.
pub fn dry_run_import(
    incoming: &ParsedImport,
    existing: &[EntryMetadata],
) -> ImportDryRunReport {
    dry_run_import_with_namespace(incoming, existing, &EntrySource::Primary)
}

/// Stage 3 with explicit `EntrySource` namespace isolation (ADR-002 Chrome Namespace Isolation).
/// Deduplication checks ONLY existing entries matching `target_namespace`.
pub fn dry_run_import_with_namespace(
    incoming: &ParsedImport,
    existing: &[EntryMetadata],
    target_namespace: &EntrySource,
) -> ImportDryRunReport {
    let mut index = DuplicateIndex::from_existing(existing, target_namespace);

    let mut duplicates = Vec::new();
    let mut preview = Vec::with_capacity(incoming.entries.len());
    let mut new_count = 0usize;

    for (idx, entry) in incoming.entries.iter().enumerate() {
        let dup_match = index.find_duplicate(entry).map(|found| match found {
            DuplicateLookup::Existing { id, title, reason } => DuplicateMatch {
                incoming_index: idx,
                incoming_title: entry.title.clone(),
                incoming_username: entry.username.clone(),
                existing_entry_id: Some(id),
                existing_title: Some(title),
                reason,
            },
            DuplicateLookup::WithinBatch {
                first_incoming_index,
                ..
            } => DuplicateMatch {
                incoming_index: idx,
                incoming_title: entry.title.clone(),
                incoming_username: entry.username.clone(),
                existing_entry_id: None,
                existing_title: None,
                reason: DuplicateReason::DuplicateWithinBatch {
                    first_incoming_index,
                },
            },
        });

        index.record_batch_seen(entry, idx, None);

        let (is_duplicate, duplicate_reason) = match dup_match {
            Some(m) => {
                let reason = m.reason.clone();
                duplicates.push(m);
                (true, Some(reason))
            }
            None => {
                new_count += 1;
                (false, None)
            }
        };

        preview.push(PreviewEntryMetadata {
            incoming_index: idx,
            title: entry.title.clone(),
            username: entry.username.clone(),
            urls: entry.urls.clone(),
            folder: entry.folder.clone(),
            tags: entry.tags.clone(),
            has_totp: entry.totp_uri.is_some(),
            is_duplicate,
            duplicate_reason,
        });
    }

    ImportDryRunReport {
        source_format: incoming.source_format,
        total_incoming: incoming.entries.len(),
        new_count,
        duplicate_count: duplicates.len(),
        warning_count: incoming.warnings.len(),
        warnings: incoming.warnings.clone(),
        duplicates,
        preview,
    }
}

/// Convenience wrapper for Stage 3 dry-run directly against an unlocked `VaultSession`
/// in `EntrySource::Primary`.
pub fn dry_run_import_session(
    incoming: &ParsedImport,
    session: &VaultSession,
) -> Result<ImportDryRunReport, ImportError> {
    dry_run_import_session_with_namespace(incoming, session, &EntrySource::Primary)
}

/// Convenience wrapper for Stage 3 dry-run directly against an unlocked `VaultSession`
/// with explicit `EntrySource` namespace isolation.
pub fn dry_run_import_session_with_namespace(
    incoming: &ParsedImport,
    session: &VaultSession,
    target_namespace: &EntrySource,
) -> Result<ImportDryRunReport, ImportError> {
    let existing = session.list_metadata()?;
    Ok(dry_run_import_with_namespace(
        incoming,
        &existing,
        target_namespace,
    ))
}

/// Duplicate resolution policy for Stage 4 commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DuplicatePolicy {
    Skip,
    KeepBoth,
    Overwrite,
}

/// Outcome summary of Stage 4 commit (Zero-Secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCommitResult {
    pub added: usize,
    pub overwritten: usize,
    pub skipped: usize,
    pub folders_created: usize,
}

/// Stage 4: atomically commits normalized entries into an unlocked `VaultSession`
/// in `EntrySource::Primary` according to `policy`, creating missing folders only
/// when an entry is actually written and zeroizing incoming entries before returning.
pub fn commit_import(
    session: &mut VaultSession,
    incoming: Vec<NormalizedEntry>,
    policy: DuplicatePolicy,
) -> Result<ImportCommitResult, ImportError> {
    commit_import_with_namespace(session, incoming, policy, EntrySource::Primary)
}

/// Stage 4 with explicit `EntrySource` namespace isolation (ADR-002 Chrome Namespace Isolation).
/// Every imported entry receives `source_namespace = target_namespace.clone()`, and
/// deduplication checks ONLY existing entries in `target_namespace`.
pub fn commit_import_with_namespace(
    session: &mut VaultSession,
    mut incoming: Vec<NormalizedEntry>,
    policy: DuplicatePolicy,
    target_namespace: EntrySource,
) -> Result<ImportCommitResult, ImportError> {
    let existing = session.list_metadata()?;
    let existing_folders = session.list_folders()?;

    let mut index = DuplicateIndex::from_existing(&existing, &target_namespace);

    // Build folder name -> UUID map (case-insensitive on full path/name).
    let mut folder_by_name: HashMap<String, Uuid> = existing_folders
        .iter()
        .map(|f| (f.name.trim().to_ascii_lowercase(), f.id))
        .collect();

    let mut added = 0usize;
    let mut overwritten = 0usize;
    let mut skipped = 0usize;
    let mut folders_created = 0usize;

    for (idx, entry) in incoming.iter_mut().enumerate() {
        let lookup = index.find_duplicate(entry);
        let mut committed_id: Option<Uuid> = None;

        match (lookup, policy) {
            (Some(_), DuplicatePolicy::Skip) => {
                // Never create orphan folders when skipping a duplicate entry (ADR-002 MED-09).
                skipped += 1;
            }
            (
                Some(DuplicateLookup::Existing { id: target_id, .. })
                | Some(DuplicateLookup::WithinBatch {
                    committed_id: Some(target_id),
                    ..
                }),
                DuplicatePolicy::Overwrite,
            ) => {
                let folder_id = resolve_or_create_folder(
                    session,
                    entry.folder.as_deref(),
                    &mut folder_by_name,
                    &mut folders_created,
                )?;
                let mut vault_entry = entry.to_vault_entry(folder_id);
                vault_entry.id = target_id;
                vault_entry.source_namespace = target_namespace.clone();
                // CERT-MED-03: preserve existing `favorite` flag and `mfa_recovery_codes` on Overwrite
                if let Ok(existing_meta) = session.get_entry_metadata(target_id) {
                    vault_entry.favorite = existing_meta.favorite;
                }
                if vault_entry.mfa_recovery_codes.is_empty() {
                    if let Ok(existing_secret) = session.get_entry_secret_by_id(target_id) {
                        vault_entry.mfa_recovery_codes = existing_secret.mfa_recovery_codes.clone();
                    }
                }
                session.update_entry(vault_entry)?;
                index.record_committed_existing(entry, target_id);
                committed_id = Some(target_id);
                overwritten += 1;
            }
            (_, DuplicatePolicy::KeepBoth)
            | (None, _)
            | (
                Some(DuplicateLookup::WithinBatch {
                    committed_id: None, ..
                }),
                DuplicatePolicy::Overwrite,
            ) => {
                let folder_id = resolve_or_create_folder(
                    session,
                    entry.folder.as_deref(),
                    &mut folder_by_name,
                    &mut folders_created,
                )?;
                let mut vault_entry = entry.to_vault_entry(folder_id);
                vault_entry.source_namespace = target_namespace.clone();
                let new_id = session.add_entry(vault_entry)?;
                index.record_committed_existing(entry, new_id);
                committed_id = Some(new_id);
                added += 1;
            }
        }

        index.record_batch_seen(entry, idx, committed_id);

        // Explicitly zeroize each consumed NormalizedEntry immediately.
        entry.zeroize();
    }
    incoming.clear();

    Ok(ImportCommitResult {
        added,
        overwritten,
        skipped,
        folders_created,
    })
}

fn resolve_or_create_folder(
    session: &mut VaultSession,
    folder_name: Option<&str>,
    folder_by_name: &mut HashMap<String, Uuid>,
    folders_created: &mut usize,
) -> Result<Option<Uuid>, ImportError> {
    let Some(raw_name) = folder_name else {
        return Ok(None);
    };
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let key = trimmed.to_ascii_lowercase();
    if let Some(&id) = folder_by_name.get(&key) {
        return Ok(Some(id));
    }
    let created = session.create_folder(trimmed.to_owned(), None)?;
    folder_by_name.insert(key, created.id);
    *folders_created += 1;
    Ok(Some(created.id))
}

#[cfg(test)]
mod tests {
    use aq_crypto::{FactorPolicyFlags, KdfParams, SecretString, UnlockFactors};
    use aq_vault::{AccountRecoveryCode, VaultEntry, VaultSession};

    use super::*;

    #[test]
    fn commit_import_overwrite_preserves_favorite_and_mfa_recovery_codes() {
        let factors = UnlockFactors::with_password("ImporterOverwriteTest!2026");
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let kdf = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap();
        let mut session = VaultSession::create_new(&factors, policy, kdf).unwrap();

        let mut existing = VaultEntry::new("GitHub", "alice@example.local", "OldPassword!1");
        existing.urls = vec!["https://github.com/login".to_owned()];
        existing.favorite = true;
        existing.mfa_recovery_codes = vec![
            AccountRecoveryCode::new("REC-1111-AAAA"),
            AccountRecoveryCode::new("REC-2222-BBBB"),
        ];
        let entry_id = session.add_entry(existing).unwrap();

        let incoming = vec![NormalizedEntry {
            title: "GitHub".to_owned(),
            username: "alice@example.local".to_owned(),
            password: SecretString::from("NewImportedPass!2"),
            urls: vec!["https://github.com/login".to_owned()],
            notes: "Updated via import".to_owned(),
            folder: None,
            tags: vec!["dev".to_owned()],
            totp_uri: None,
            custom_fields: Vec::new(),
            created_at: None,
            updated_at: None,
        }];

        let res = commit_import(&mut session, incoming, DuplicatePolicy::Overwrite).unwrap();
        assert_eq!(res.overwritten, 1);
        assert_eq!(res.added, 0);

        let meta = session.get_entry_metadata(entry_id).unwrap();
        assert!(meta.favorite, "favorite flag must be preserved on Overwrite");
        assert_eq!(meta.recovery_codes_total, 2);

        let secret = session.get_entry_secret_by_id(entry_id).unwrap();
        assert_eq!(secret.password.expose_secret(), "NewImportedPass!2");
        assert_eq!(secret.mfa_recovery_codes.len(), 2);
        assert_eq!(
            secret.mfa_recovery_codes[0].code.expose_secret(),
            "REC-1111-AAAA"
        );
        assert_eq!(
            secret.mfa_recovery_codes[1].code.expose_secret(),
            "REC-2222-BBBB"
        );
    }
}
