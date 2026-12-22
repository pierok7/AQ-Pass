export type EntrySource =
  | { kind: 'primary' }
  | { kind: 'chrome_profile'; profile_label: string };

export type RecoveryCodeUsedPolicy = 'mark_struck_through' | 'delete_permanently';

export type MfaProtectionLevel = 'tpm_cng' | 'dpapi_user';

export interface QrMatrixDto {
  size: number;
  modules: boolean[];
}

export interface VaultPolicySummary {
  vault_id: string;
  format_version: number;
  requires_keyfile: boolean;
  requires_totp: boolean;
  has_local_mfa_enrollment: boolean;
  requires_fido2: boolean;
  has_erk_recovery: boolean;
  memory_kib: number;
  iterations: number;
  parallelism: number;
  has_remembered_keyfile: boolean;
}

export interface VaultStatus {
  unlocked: boolean;
  vault_id: string | null;
  vault_path: string | null;
  entry_count: number;
  folder_count: number;
  has_keyfile_policy: boolean;
  has_totp_policy: boolean;
  idle_timeout_secs: number;
  auto_lock_remaining_secs: number | null;
  factor_policy_flags: number;
  mfa_protection_level: MfaProtectionLevel | string | null;
  recovery_code_used_policy: RecoveryCodeUsedPolicy | string;
  vault_format_version: number | null;
  has_erk_recovery: boolean;
  has_mfa_pairing_bundle: boolean;
  device_paired: boolean;
  last_lock_reason: string | null;
  lock_reason: string | null;
  clipboard_clear_failed: boolean;
}

export type VaultStatusDto = VaultStatus;

export interface CreateVaultResponse {
  vault_id: string;
  status: VaultStatus;
  otpauth_uri: string | null;
  qr_matrix: QrMatrixDto | null;
  secret_base32: string | null;
  mfa_enrollment_pending: boolean;
  recovery_codes: string[] | null;
  emergency_recovery_key: string | null;
}

export interface KeyfileGeneratedDto {
  bytes_written: number;
  sha256_hex: string;
  keyfile_bytes: number[];
}

export interface ShredResultDto {
  bytes_overwritten: number;
  deleted: boolean;
}

export interface VaultFolder {
  id: string;
  name: string;
  parent_id: string | null;
}

export interface PublicCustomField {
  key: string;
  value: string;
}

export interface EntryMetadata {
  id: string;
  folder_id: string | null;
  title: string;
  username: string;
  urls: string[];
  tags: string[];
  favorite: boolean;
  has_totp: boolean;
  public_custom_fields: PublicCustomField[];
  created_at: string;
  updated_at: string;
  source_namespace: EntrySource;
  recovery_codes_total: number;
  recovery_codes_remaining: number;
}

export interface CustomFieldDto {
  key: string;
  value: string;
  protected: boolean;
}

export interface AccountRecoveryCodeDto {
  id: string;
  code: string;
  used_at: string | null;
}

export interface RevealedEntrySecret {
  id: string;
  password: string;
  notes: string;
  totp_uri: string | null;
  current_totp_code: string | null;
  totp_remaining_secs: number | null;
  custom_fields: CustomFieldDto[];
  password_history_count: number;
  mfa_recovery_codes: AccountRecoveryCodeDto[];
  totp_qr_matrix?: QrMatrixDto | null;
}

export interface SaveEntryInput {
  id: string | null;
  folder_id: string | null;
  title: string;
  username: string;
  password: string;
  urls: string[];
  notes: string;
  totp_uri: string | null;
  custom_fields: CustomFieldDto[];
  tags: string[];
  favorite: boolean;
}

export interface CopyResult {
  copied: boolean;
  clear_after_secs: number;
  field: string;
}

export interface MfaEnrollmentBeginResponse {
  otpauth_uri: string;
  qr_matrix: QrMatrixDto;
  secret_base32: string;
  protection_level: MfaProtectionLevel | string;
}

export interface MfaEnrollmentConfirmResponse {
  status: VaultStatus;
  recovery_codes: string[];
  emergency_recovery_key: string;
  protection_level: MfaProtectionLevel | string;
}

export interface DecodedQrTotpDto {
  otpauth_uri: string;
  issuer: string | null;
  account_name: string;
  algorithm: string;
  digits: number;
  period: number;
}

export interface LiveTotpCodeDto {
  entry_id: string;
  title: string;
  username: string;
  issuer: string | null;
  code: string;
  remaining_secs: number;
  period: number;
  digits: number;
  algorithm: string;
}

export type ImportFormat =
  | 'GooglePasswordManagerCsv'
  | 'ICloudKeychainCsv'
  | 'KeePassXml'
  | 'KeePassKdbx'
  | 'BitwardenJson'
  | 'BitwardenCsv'
  | 'OnePassword1Pux'
  | 'OnePasswordCsv'
  | 'DashlaneJson'
  | 'DashlaneCsv'
  | 'ChromeEdgeCsv';

export type DuplicatePolicy = 'Skip' | 'KeepBoth' | 'Overwrite';

export type DuplicateReason =
  | 'ExactMatchExisting'
  | 'UrlUsernameCollisionExisting'
  | { DuplicateWithinBatch: { first_incoming_index: number } };

export interface ImportWarning {
  record_index: number;
  message: string;
}

export interface DuplicateMatch {
  incoming_index: number;
  incoming_title: string;
  incoming_username: string;
  existing_entry_id: string | null;
  existing_title: string | null;
  reason: DuplicateReason;
}

export interface PreviewEntryMetadata {
  incoming_index: number;
  title: string;
  username: string;
  urls: string[];
  folder: string | null;
  tags: string[];
  has_totp: boolean;
  is_duplicate: boolean;
  duplicate_reason: DuplicateReason | null;
}

export interface ImportDryRunReport {
  source_format: ImportFormat;
  total_incoming: number;
  new_count: number;
  duplicate_count: number;
  warning_count: number;
  warnings: ImportWarning[];
  duplicates: DuplicateMatch[];
  preview: PreviewEntryMetadata[];
}

export interface ImportCommitResult {
  added: number;
  overwritten: number;
  skipped: number;
  folders_created: number;
}

export interface ExportResult {
  path: string;
  bytes_written: number;
  format: string;
}

export interface BackupSnapshotEntry {
  filename: string;
  sha256_hex: string;
  size_bytes: number;
  created_at: string;
  seq: number;
}

export interface BackupManifest {
  schema_version: number;
  snapshots: BackupSnapshotEntry[];
  last_verified_restore_at: string | null;
  manifest_hmac_hex: string;
}

export interface RestoreVerificationDto {
  snapshot_filename: string;
  sha256_hex: string;
  vault_id: string;
  format_version: number;
  schema_version: number;
  folder_count: number;
  entry_count: number;
  verified_at: string;
}

export interface AutoLockCheckResult {
  locked: boolean;
  reason: string | null;
  clipboard_cleared: boolean;
  clipboard_clear_failed: boolean;
}
