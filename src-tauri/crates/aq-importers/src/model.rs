use std::fmt;

use aq_crypto::{SecretBytes, SecretString};
use aq_vault::{CustomField, VaultEntry};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

const REDACTED: &str = "[REDACTED]";

/// Supported source formats for the AQ-Pass normalized import pipeline (ADR-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ImportFormat {
    GooglePasswordManagerCsv,
    ICloudKeychainCsv,
    KeePassXml,
    KeePassKdbx,
    BitwardenJson,
    BitwardenCsv,
    OnePassword1Pux,
    OnePasswordCsv,
    DashlaneJson,
    DashlaneCsv,
    ChromeEdgeCsv,
}

/// Optional credentials/parameters needed by encrypted import formats (e.g. KDBX 3/4).
/// `Debug` always redacts secrets and memory is zeroized on drop.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct ImportOptions {
    pub master_password: Option<SecretString>,
    pub keyfile_bytes: Option<SecretBytes>,
}

impl ImportOptions {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn with_master_password(mut self, password: impl Into<SecretString>) -> Self {
        self.master_password = Some(password.into());
        self
    }

    pub fn with_keyfile_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.keyfile_bytes = Some(SecretBytes::new(bytes));
        self
    }
}

impl fmt::Debug for ImportOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportOptions")
            .field(
                "master_password",
                &self.master_password.as_ref().map(|_| REDACTED),
            )
            .field(
                "keyfile_bytes",
                &self.keyfile_bytes.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

/// Non-fatal parsing warning (e.g. skipped malformed row or ignored unsupported item type).
/// Never contains secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportWarning {
    pub record_index: usize,
    pub message: String,
}

/// Stage 2 normalized credential record produced by every importer.
///
/// `Debug` redacts `password`, `totp_uri`, `notes`, and any protected `custom_fields`.
/// Sensitive fields are zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizedEntry {
    pub title: String,
    pub username: String,
    pub password: SecretString,
    pub urls: Vec<String>,
    pub notes: String,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub totp_uri: Option<SecretString>,
    pub custom_fields: Vec<CustomField>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

impl Default for NormalizedEntry {
    fn default() -> Self {
        Self {
            title: String::new(),
            username: String::new(),
            password: SecretString::default(),
            urls: Vec::new(),
            notes: String::new(),
            folder: None,
            tags: Vec::new(),
            totp_uri: None,
            custom_fields: Vec::new(),
            created_at: None,
            updated_at: None,
        }
    }
}

impl Zeroize for NormalizedEntry {
    fn zeroize(&mut self) {
        self.title.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        for url in &mut self.urls {
            url.zeroize();
        }
        self.urls.clear();
        self.notes.zeroize();
        if let Some(ref mut folder) = self.folder {
            folder.zeroize();
        }
        self.folder = None;
        for tag in &mut self.tags {
            tag.zeroize();
        }
        self.tags.clear();
        if let Some(ref mut totp) = self.totp_uri {
            totp.zeroize();
        }
        self.totp_uri = None;
        for cf in &mut self.custom_fields {
            cf.zeroize();
        }
        self.custom_fields.clear();
        self.created_at = None;
        self.updated_at = None;
    }
}

impl Drop for NormalizedEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for NormalizedEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_custom_fields: Vec<(&str, &str, bool)> = self
            .custom_fields
            .iter()
            .map(|cf| {
                let val = if cf.protected {
                    REDACTED
                } else {
                    cf.value.expose_secret()
                };
                (cf.key.as_str(), val, cf.protected)
            })
            .collect();

        f.debug_struct("NormalizedEntry")
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("urls", &self.urls)
            .field("notes", &REDACTED)
            .field("folder", &self.folder)
            .field("tags", &self.tags)
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| REDACTED))
            .field("custom_fields", &safe_custom_fields)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl NormalizedEntry {
    /// Converts this normalized entry into a `VaultEntry` ready for `VaultSession::add_entry`.
    pub fn to_vault_entry(&self, folder_id: Option<Uuid>) -> VaultEntry {
        let mut entry = VaultEntry::new(
            self.title.clone(),
            self.username.clone(),
            self.password.clone(),
        );
        entry.folder_id = folder_id;
        entry.urls = self.urls.clone();
        entry.notes = SecretString::from(self.notes.as_str());
        entry.totp_uri = self.totp_uri.clone();
        entry.custom_fields = self.custom_fields.clone();
        entry.tags = self.tags.clone();

        if let Some(dt) = self.created_at.as_deref().and_then(parse_timestamp) {
            entry.created_at = dt;
        }
        if let Some(dt) = self.updated_at.as_deref().and_then(parse_timestamp) {
            entry.updated_at = dt;
        }
        entry
    }
}

/// Result of Stage 1 + Stage 2 parsing and normalization.
pub struct ParsedImport {
    pub source_format: ImportFormat,
    pub entries: Vec<NormalizedEntry>,
    pub warnings: Vec<ImportWarning>,
}

impl fmt::Debug for ParsedImport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedImport")
            .field("source_format", &self.source_format)
            .field("entries", &self.entries)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Parses ISO-8601 / RFC-3339 / Unix timestamp strings into `DateTime<Utc>`.
pub(crate) fn parse_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S") {
        return Some(naive.and_utc());
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S") {
        return Some(naive.and_utc());
    }
    if let Ok(secs) = trimmed.parse::<i64>() {
        return DateTime::from_timestamp(secs, 0);
    }
    None
}
