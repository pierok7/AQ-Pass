use std::fmt;

use aq_crypto::SecretString;
use aq_mfa::TotpConfig;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SCHEMA_VERSION_V1: u32 = 1;
pub const SCHEMA_VERSION_V2: u32 = 2;
pub const SCHEMA_VERSION: u32 = SCHEMA_VERSION_V2;
const REDACTED: &str = "[REDACTED]";

/// Origin namespace of a `VaultEntry` (Schema v2, ADR-002).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntrySource {
    #[default]
    Primary,
    ChromeProfile {
        profile_label: String,
    },
}

impl Zeroize for EntrySource {
    fn zeroize(&mut self) {
        if let Self::ChromeProfile { profile_label } = self {
            profile_label.zeroize();
        }
        *self = Self::Primary;
    }
}

/// Policy applied when an account's MFA recovery code is marked as used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryCodeUsedPolicy {
    #[default]
    MarkStruckThrough,
    DeletePermanently,
}

/// Single-use MFA recovery/backup code attached to a `VaultEntry` (Schema v2).
/// `Debug` always redacts `code` and memory is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AccountRecoveryCode {
    #[zeroize(skip)]
    pub id: Uuid,
    pub code: SecretString,
    #[zeroize(skip)]
    pub used_at: Option<DateTime<Utc>>,
}

impl AccountRecoveryCode {
    pub fn new(code: impl Into<SecretString>) -> Self {
        Self {
            id: Uuid::new_v4(),
            code: code.into(),
            used_at: None,
        }
    }
}

impl fmt::Debug for AccountRecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRecoveryCode")
            .field("id", &self.id)
            .field("code", &REDACTED)
            .field("used_at", &self.used_at)
            .finish()
    }
}

/// Logical folder inside a vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolder {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
}

/// Custom key-value field attached to a `VaultEntry`.
/// `Debug` always redacts `value`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub key: String,
    pub value: SecretString,
    #[zeroize(skip)]
    pub protected: bool,
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("key", &self.key)
            .field("value", &REDACTED)
            .field("protected", &self.protected)
            .finish()
    }
}

/// Non-protected custom field safe to expose in `EntryMetadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicCustomField {
    pub key: String,
    pub value: String,
}

/// Historical password entry recorded automatically when an entry's password changes.
/// `Debug` always redacts `password`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryItem {
    pub password: SecretString,
    #[zeroize(skip)]
    pub changed_at: DateTime<Utc>,
}

impl fmt::Debug for PasswordHistoryItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryItem")
            .field("password", &REDACTED)
            .field("changed_at", &self.changed_at)
            .finish()
    }
}

/// Full credential record stored inside the encrypted `VaultPayload`.
/// `Debug` redacts all secret fields (`password`, `notes`, `totp_uri`, `custom_fields`, `password_history`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntry {
    pub id: Uuid,
    pub folder_id: Option<Uuid>,
    pub title: String,
    pub username: String,
    pub password: SecretString,
    pub urls: Vec<String>,
    pub notes: SecretString,
    pub totp_uri: Option<SecretString>,
    pub custom_fields: Vec<CustomField>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub password_history: Vec<PasswordHistoryItem>,
    #[serde(default)]
    pub source_namespace: EntrySource,
    #[serde(default)]
    pub mfa_recovery_codes: Vec<AccountRecoveryCode>,
}

impl VaultEntry {
    /// Creates a new `VaultEntry` with fresh UUID v4 and UTC timestamps.
    pub fn new(
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<SecretString>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            folder_id: None,
            title: title.into(),
            username: username.into(),
            password: password.into(),
            urls: Vec::new(),
            notes: SecretString::default(),
            totp_uri: None,
            custom_fields: Vec::new(),
            tags: Vec::new(),
            favorite: false,
            created_at: now,
            updated_at: now,
            password_history: Vec::new(),
            source_namespace: EntrySource::Primary,
            mfa_recovery_codes: Vec::new(),
        }
    }

    /// Projects this entry into a Zero-Secret `EntryMetadata` safe for UI lists.
    pub fn to_metadata(&self) -> EntryMetadata {
        let public_custom_fields = self
            .custom_fields
            .iter()
            .filter(|cf| !cf.protected)
            .map(|cf| PublicCustomField {
                key: cf.key.clone(),
                value: cf.value.expose_secret().to_owned(),
            })
            .collect();

        let recovery_codes_total = self.mfa_recovery_codes.len();
        let recovery_codes_remaining = self
            .mfa_recovery_codes
            .iter()
            .filter(|c| c.used_at.is_none())
            .count();

        EntryMetadata {
            id: self.id,
            folder_id: self.folder_id,
            title: self.title.clone(),
            username: self.username.clone(),
            urls: self.urls.clone(),
            tags: self.tags.clone(),
            favorite: self.favorite,
            has_totp: self.totp_uri.is_some(),
            public_custom_fields,
            created_at: self.created_at,
            updated_at: self.updated_at,
            source_namespace: self.source_namespace.clone(),
            recovery_codes_total,
            recovery_codes_remaining,
        }
    }

    /// Extracts the on-demand secret view for a single entry.
    pub fn to_secret_view(&self) -> EntrySecretView {
        EntrySecretView {
            id: self.id,
            password: self.password.clone(),
            notes: self.notes.clone(),
            totp_uri: self.totp_uri.clone(),
            custom_fields: self.custom_fields.clone(),
            password_history: self.password_history.clone(),
            mfa_recovery_codes: self.mfa_recovery_codes.clone(),
        }
    }
}

impl Zeroize for VaultEntry {
    fn zeroize(&mut self) {
        self.title.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        for url in &mut self.urls {
            url.zeroize();
        }
        self.urls.clear();
        self.notes.zeroize();
        if let Some(ref mut totp) = self.totp_uri {
            totp.zeroize();
        }
        self.totp_uri = None;
        for cf in &mut self.custom_fields {
            cf.zeroize();
        }
        self.custom_fields.clear();
        for tag in &mut self.tags {
            tag.zeroize();
        }
        self.tags.clear();
        for item in &mut self.password_history {
            item.zeroize();
        }
        self.password_history.clear();
        self.source_namespace.zeroize();
        for rc in &mut self.mfa_recovery_codes {
            rc.zeroize();
        }
        self.mfa_recovery_codes.clear();
    }
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEntry")
            .field("id", &self.id)
            .field("folder_id", &self.folder_id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("urls", &self.urls)
            .field("notes", &REDACTED)
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| REDACTED))
            .field("custom_fields_count", &self.custom_fields.len())
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("password_history_count", &self.password_history.len())
            .field("source_namespace", &self.source_namespace)
            .field("mfa_recovery_codes_count", &self.mfa_recovery_codes.len())
            .finish()
    }
}

/// Zero-Secret projection of a `VaultEntry` for the React/TS frontend.
/// Never contains `password`, `notes`, `totp_uri`, `password_history`, or protected `custom_fields`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMetadata {
    pub id: Uuid,
    pub folder_id: Option<Uuid>,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub public_custom_fields: Vec<PublicCustomField>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub source_namespace: EntrySource,
    #[serde(default)]
    pub recovery_codes_total: usize,
    #[serde(default)]
    pub recovery_codes_remaining: usize,
}

/// On-demand secret projection returned only by `get_entry_secret_by_id`.
/// `Debug` is completely redacted and memory is zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EntrySecretView {
    #[zeroize(skip)]
    pub id: Uuid,
    pub password: SecretString,
    pub notes: SecretString,
    pub totp_uri: Option<SecretString>,
    pub custom_fields: Vec<CustomField>,
    pub password_history: Vec<PasswordHistoryItem>,
    pub mfa_recovery_codes: Vec<AccountRecoveryCode>,
}

impl fmt::Debug for EntrySecretView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntrySecretView")
            .field("id", &self.id)
            .field("password", &REDACTED)
            .field("notes", &REDACTED)
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| REDACTED))
            .field("custom_fields", &REDACTED)
            .field("password_history", &REDACTED)
            .field("mfa_recovery_codes", &REDACTED)
            .finish()
    }
}

/// Encrypted-at-rest MFA pairing bundle stored inside `VaultPayload` (ADR-005).
///
/// Enables authorized secondary devices (via `AQ-ERK-v1`) to reconstruct their local
/// DPAPI `MfaEnrollmentRecord` without modifying the shared `.aqp` file.
///
/// Security invariants:
/// - NEVER contains `os_mfa_pepper` (isolated in local DPAPI or `AQ-ERK-v1` header).
/// - Implements `Zeroize`, `ZeroizeOnDrop`, and redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MfaPairingBundle {
    pub totp_config: TotpConfig,
    pub recovery_code_salt: [u8; 32],
    pub recovery_code_hashes: Vec<[u8; 32]>,
}

impl fmt::Debug for MfaPairingBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaPairingBundle")
            .field("totp_config", &REDACTED)
            .field("recovery_code_salt", &REDACTED)
            .field("recovery_code_hashes_count", &self.recovery_code_hashes.len())
            .finish()
    }
}

/// Top-level JSON payload schema v2 (backward-compatible with schema v1).
/// `Debug` redacts all entry contents and memory is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPayload {
    pub schema_version: u32,
    pub vault_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub folders: Vec<VaultFolder>,
    pub entries: Vec<VaultEntry>,
    #[serde(default)]
    pub recovery_code_used_policy: RecoveryCodeUsedPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_pairing_bundle: Option<MfaPairingBundle>,
}

impl VaultPayload {
    pub fn new(vault_id: Uuid) -> Self {
        let now = Utc::now();
        Self {
            schema_version: SCHEMA_VERSION,
            vault_id,
            created_at: now,
            updated_at: now,
            folders: Vec::new(),
            entries: Vec::new(),
            recovery_code_used_policy: RecoveryCodeUsedPolicy::default(),
            mfa_pairing_bundle: None,
        }
    }
    /// Returns `true` if this payload uses any Schema v2-only fields
    /// (`ChromeProfile` namespace, entry MFA recovery codes, non-default used-code policy,
    /// or `mfa_pairing_bundle`).
    pub fn has_v2_fields(&self) -> bool {
        self.recovery_code_used_policy != RecoveryCodeUsedPolicy::default()
            || self.mfa_pairing_bundle.is_some()
            || self.entries.iter().any(|e| {
                !matches!(e.source_namespace, EntrySource::Primary)
                    || !e.mfa_recovery_codes.is_empty()
            })
    }
}

impl Zeroize for VaultPayload {
    fn zeroize(&mut self) {
        for folder in &mut self.folders {
            folder.name.zeroize();
        }
        self.folders.clear();
        for entry in &mut self.entries {
            entry.zeroize();
        }
        self.entries.clear();
        if let Some(ref mut bundle) = self.mfa_pairing_bundle {
            bundle.zeroize();
        }
        self.mfa_pairing_bundle = None;
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("schema_version", &self.schema_version)
            .field("vault_id", &self.vault_id)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("folders_count", &self.folders.len())
            .field("entries_count", &self.entries.len())
            .field("has_mfa_pairing_bundle", &self.mfa_pairing_bundle.is_some())
            .finish()
    }
}
