//! IPC Data Transfer Objects (DTOs) for AQ-Pass (`ALT-06`, ADR-002).
//!
//! Security hygiene:
//! - Non-secret metadata DTOs derive `Debug`.
//! - ALL secret-bearing DTOs (`CreateVaultResponse`, `CustomFieldDto`, `AccountRecoveryCodeDto`,
//!   `RevealedEntrySecret`, `SaveEntryInput`, `MfaEnrollmentBeginResponse`,
//!   `MfaEnrollmentConfirmResponse`, `DecodedQrTotpDto`, `LiveTotpCodeDto`) DO NOT derive `Debug`;
//!   instead they implement redacted `fmt::Debug` (`[REDACTED]`) and `Zeroize` / `ZeroizeOnDrop`.

use std::fmt;

use aq_mfa::QrMatrixDto;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

const REDACTED: &str = "[REDACTED]";

// ============================================================================
// Non-secret DTOs
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPolicySummary {
    pub vault_id: String,
    pub format_version: u16,
    pub requires_keyfile: bool,
    pub has_remembered_keyfile: bool,
    pub requires_totp: bool,
    pub has_local_mfa_enrollment: bool,
    pub requires_fido2: bool,
    pub has_erk_recovery: bool,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatusDto {
    pub unlocked: bool,
    pub vault_id: Option<String>,
    pub vault_path: Option<String>,
    pub entry_count: usize,
    pub folder_count: usize,
    pub has_keyfile_policy: bool,
    pub has_totp_policy: bool,
    pub idle_timeout_secs: u64,
    pub auto_lock_remaining_secs: Option<u64>,
    pub factor_policy_flags: u32,
    pub mfa_protection_level: Option<String>,
    pub recovery_code_used_policy: String,
    pub vault_format_version: Option<u16>,
    pub has_erk_recovery: bool,
    pub has_mfa_pairing_bundle: bool,
    pub device_paired: bool,
    pub last_lock_reason: Option<String>,
    pub lock_reason: Option<String>,
    pub clipboard_clear_failed: bool,
}

pub type VaultStatus = VaultStatusDto;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyResult {
    pub copied: bool,
    pub clear_after_secs: u64,
    pub field: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportResult {
    pub path: String,
    pub bytes_written: usize,
    pub format: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreVerificationDto {
    pub snapshot_filename: String,
    pub sha256_hex: String,
    pub vault_id: String,
    pub format_version: u16,
    pub schema_version: u32,
    pub folder_count: usize,
    pub entry_count: usize,
    pub verified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoLockCheckResult {
    pub locked: bool,
    pub reason: Option<String>,
    pub clipboard_cleared: bool,
    pub clipboard_clear_failed: bool,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyfileGeneratedDto {
    #[zeroize(skip)]
    pub bytes_written: usize,
    #[zeroize(skip)]
    pub sha256_hex: String,
    pub keyfile_bytes: Vec<u8>,
}

impl fmt::Debug for KeyfileGeneratedDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyfileGeneratedDto")
            .field("bytes_written", &self.bytes_written)
            .field("sha256_hex", &self.sha256_hex)
            .field("keyfile_bytes", &REDACTED)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShredResultDto {
    pub bytes_overwritten: u64,
    pub deleted: bool,
}

// ============================================================================
// Secret-bearing DTOs (Redacted Debug + ZeroizeOnDrop)
// ============================================================================

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CreateVaultResponse {
    #[zeroize(skip)]
    pub vault_id: String,
    #[zeroize(skip)]
    pub status: VaultStatusDto,
    pub otpauth_uri: Option<String>,
    #[zeroize(skip)]
    pub qr_matrix: Option<QrMatrixDto>,
    pub secret_base32: Option<String>,
    #[zeroize(skip)]
    pub mfa_enrollment_pending: bool,
    pub recovery_codes: Option<Vec<String>>,
    pub emergency_recovery_key: Option<String>,
}

impl fmt::Debug for CreateVaultResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateVaultResponse")
            .field("vault_id", &self.vault_id)
            .field("status", &self.status)
            .field("otpauth_uri", &self.otpauth_uri.as_ref().map(|_| REDACTED))
            .field("qr_matrix", &self.qr_matrix.as_ref().map(|_| REDACTED))
            .field(
                "secret_base32",
                &self.secret_base32.as_ref().map(|_| REDACTED),
            )
            .field("mfa_enrollment_pending", &self.mfa_enrollment_pending)
            .field(
                "recovery_codes_count",
                &self.recovery_codes.as_ref().map(|v| v.len()),
            )
            .field(
                "emergency_recovery_key",
                &self.emergency_recovery_key.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustomFieldDto {
    pub key: String,
    pub value: String,
    #[zeroize(skip)]
    pub protected: bool,
}

impl fmt::Debug for CustomFieldDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomFieldDto")
            .field("key", &self.key)
            .field("value", &REDACTED)
            .field("protected", &self.protected)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AccountRecoveryCodeDto {
    #[zeroize(skip)]
    pub id: String,
    pub code: String,
    #[zeroize(skip)]
    pub used_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for AccountRecoveryCodeDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRecoveryCodeDto")
            .field("id", &self.id)
            .field("code", &REDACTED)
            .field("used_at", &self.used_at)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RevealedEntrySecret {
    #[zeroize(skip)]
    pub id: String,
    pub password: String,
    pub notes: String,
    pub totp_uri: Option<String>,
    pub totp_qr_matrix: Option<QrMatrixDto>,
    pub current_totp_code: Option<String>,
    #[zeroize(skip)]
    pub totp_remaining_secs: Option<u64>,
    pub custom_fields: Vec<CustomFieldDto>,
    #[zeroize(skip)]
    pub password_history_count: usize,
    pub mfa_recovery_codes: Vec<AccountRecoveryCodeDto>,
}

impl fmt::Debug for RevealedEntrySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedEntrySecret")
            .field("id", &self.id)
            .field("password", &REDACTED)
            .field("notes", &REDACTED)
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| REDACTED))
            .field(
                "totp_qr_matrix",
                &self.totp_qr_matrix.as_ref().map(|_| REDACTED),
            )
            .field(
                "current_totp_code",
                &self.current_totp_code.as_ref().map(|_| REDACTED),
            )
            .field("totp_remaining_secs", &self.totp_remaining_secs)
            .field("custom_fields_count", &self.custom_fields.len())
            .field("password_history_count", &self.password_history_count)
            .field("mfa_recovery_codes_count", &self.mfa_recovery_codes.len())
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SaveEntryInput {
    #[zeroize(skip)]
    pub id: Option<String>,
    #[zeroize(skip)]
    pub folder_id: Option<String>,
    #[zeroize(skip)]
    pub title: String,
    #[zeroize(skip)]
    pub username: String,
    pub password: String,
    #[zeroize(skip)]
    pub urls: Vec<String>,
    pub notes: String,
    pub totp_uri: Option<String>,
    pub custom_fields: Vec<CustomFieldDto>,
    #[zeroize(skip)]
    pub tags: Vec<String>,
    #[zeroize(skip)]
    pub favorite: bool,
}

impl fmt::Debug for SaveEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveEntryInput")
            .field("id", &self.id)
            .field("folder_id", &self.folder_id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("urls_count", &self.urls.len())
            .field("notes", &REDACTED)
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| REDACTED))
            .field("custom_fields_count", &self.custom_fields.len())
            .field("tags_count", &self.tags.len())
            .field("favorite", &self.favorite)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MfaEnrollmentBeginResponse {
    pub otpauth_uri: String,
    #[zeroize(skip)]
    pub qr_matrix: QrMatrixDto,
    pub secret_base32: String,
    #[zeroize(skip)]
    pub protection_level: String,
}

impl fmt::Debug for MfaEnrollmentBeginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollmentBeginResponse")
            .field("otpauth_uri", &REDACTED)
            .field("qr_matrix", &REDACTED)
            .field("secret_base32", &REDACTED)
            .field("protection_level", &self.protection_level)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MfaEnrollmentConfirmResponse {
    #[zeroize(skip)]
    pub status: VaultStatusDto,
    pub recovery_codes: Vec<String>,
    pub emergency_recovery_key: String,
    #[zeroize(skip)]
    pub protection_level: String,
}

impl fmt::Debug for MfaEnrollmentConfirmResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollmentConfirmResponse")
            .field("status", &self.status)
            .field("recovery_codes_count", &self.recovery_codes.len())
            .field("emergency_recovery_key", &REDACTED)
            .field("protection_level", &self.protection_level)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DecodedQrTotpDto {
    pub otpauth_uri: String,
    #[zeroize(skip)]
    pub issuer: Option<String>,
    #[zeroize(skip)]
    pub account_name: String,
    #[zeroize(skip)]
    pub algorithm: String,
    #[zeroize(skip)]
    pub digits: u8,
    #[zeroize(skip)]
    pub period: u64,
}

impl fmt::Debug for DecodedQrTotpDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedQrTotpDto")
            .field("otpauth_uri", &REDACTED)
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LiveTotpCodeDto {
    #[zeroize(skip)]
    pub entry_id: String,
    #[zeroize(skip)]
    pub title: String,
    #[zeroize(skip)]
    pub username: String,
    #[zeroize(skip)]
    pub issuer: Option<String>,
    pub code: String,
    #[zeroize(skip)]
    pub remaining_secs: u64,
    #[zeroize(skip)]
    pub period: u64,
    #[zeroize(skip)]
    pub digits: u8,
    #[zeroize(skip)]
    pub algorithm: String,
}

impl fmt::Debug for LiveTotpCodeDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveTotpCodeDto")
            .field("entry_id", &self.entry_id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("issuer", &self.issuer)
            .field("code", &REDACTED)
            .field("remaining_secs", &self.remaining_secs)
            .field("period", &self.period)
            .field("digits", &self.digits)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}
