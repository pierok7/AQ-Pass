import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { open, save } from '@tauri-apps/plugin-dialog';
import { withNativeDialogFocusRestore } from '../utils/dialog';
import type {
  AutoLockCheckResult,
  BackupManifest,
  BackupSnapshotEntry,
  CopyResult,
  CreateVaultResponse,
  DecodedQrTotpDto,
  DuplicatePolicy,
  EntryMetadata,
  ExportResult,
  ImportCommitResult,
  ImportDryRunReport,
  ImportFormat,
  KeyfileGeneratedDto,
  LiveTotpCodeDto,
  MfaEnrollmentBeginResponse,
  MfaEnrollmentConfirmResponse,
  RecoveryCodeUsedPolicy,
  RestoreVerificationDto,
  RevealedEntrySecret,
  SaveEntryInput,
  ShredResultDto,
  VaultFolder,
  VaultPolicySummary,
  VaultStatus,
} from '../types';

export const EVENT_VAULT_LOCKED = 'aqpass://vault-locked';
export const EVENT_CLIPBOARD_CLEAR_FAILED = 'aqpass://clipboard-clear-failed';

let lastActivityTouchMs = 0;
const ACTIVITY_THROTTLE_MS = 15_000;

export const api = {
  // === Vault lifecycle (11 commands) ===
  inspectVaultPolicy: (vaultPath: string) =>
    invoke<VaultPolicySummary>('inspect_vault_policy', { vaultPath }),

  createVault: (params: {
    vaultPath: string;
    masterPassword: string;
    keyfileBytes?: number[] | null;
    enableTotpMfa: boolean;
    keyfilePath?: string | null;
    rememberKeyfilePath?: boolean | null;
  }) => invoke<CreateVaultResponse>('create_vault', params),

  unlockVault: (params: {
    vaultPath: string;
    masterPassword: string;
    keyfileBytes?: number[] | null;
    totpCode?: string | null;
    recoveryCode?: string | null;
    keyfilePath?: string | null;
    useRememberedKeyfile?: boolean | null;
    rememberKeyfilePath?: boolean | null;
  }) => invoke<VaultStatus>('unlock_vault', params),

  lockVault: () => invoke<VaultStatus>('lock_vault'),

  getVaultStatus: () => invoke<VaultStatus>('get_vault_status'),

  changeMasterPassword: (params: {
    currentMasterPassword: string;
    currentKeyfileBytes?: number[] | null;
    currentTotpCode?: string | null;
    newMasterPassword: string;
    newKeyfileBytes?: number[] | null;
    removeKeyfile?: boolean | null;
  }) =>
    invoke<VaultStatus>('change_master_password', {
      currentMasterPassword: params.currentMasterPassword,
      currentKeyfileBytes: params.currentKeyfileBytes ?? null,
      currentTotpCode: params.currentTotpCode ?? null,
      newMasterPassword: params.newMasterPassword,
      newKeyfileBytes: params.newKeyfileBytes ?? null,
      removeKeyfile: params.removeKeyfile ?? null,
    }),

  recoverVaultWithErk: (params: {
    vaultPath: string;
    masterPassword: string;
    keyfileBytes: number[] | null;
    emergencyRecoveryKey: string;
    authorizeThisDevice?: boolean | null;
  }) =>
    invoke<VaultStatus>('recover_vault_with_erk', {
      vaultPath: params.vaultPath,
      masterPassword: params.masterPassword,
      keyfileBytes: params.keyfileBytes,
      emergencyRecoveryKey: params.emergencyRecoveryKey,
      authorizeThisDevice: params.authorizeThisDevice ?? null,
    }),

  generateKeyfileToPath: (targetPath: string) =>
    invoke<KeyfileGeneratedDto>('generate_keyfile_to_path', { targetPath }),

  forgetRememberedKeyfilePath: (vaultPath: string | null = null) =>
    invoke<void>('forget_remembered_keyfile_path', { vaultPath }),

  getRememberedKeyfilePath: () => invoke<string | null>('get_remembered_keyfile_path'),

  setRememberedKeyfilePath: (keyfilePath: string | null) =>
    invoke<void>('set_remembered_keyfile_path', { keyfilePath }),

  // === Entries, Folders, Recovery Codes & Chrome Namespace (12 commands) ===
  listFolders: () => invoke<VaultFolder[]>('list_folders'),

  createFolder: (name: string, parentId: string | null = null) =>
    invoke<VaultFolder>('create_folder', { name, parentId }),

  deleteFolder: (folderId: string) =>
    invoke<void>('delete_folder', { folderId }),

  listEntriesMetadata: () => invoke<EntryMetadata[]>('list_entries_metadata'),

  revealEntrySecret: (entryId: string, includeSensitiveEdit = false) =>
    invoke<RevealedEntrySecret>('reveal_entry_secret', { entryId, includeSensitiveEdit }),

  copyEntrySecretToClipboard: (entryId: string, field: string) =>
    invoke<CopyResult>('copy_entry_secret_to_clipboard', { entryId, field }),

  saveEntry: (input: SaveEntryInput) =>
    invoke<EntryMetadata>('save_entry', { input }),

  deleteEntry: (entryId: string) =>
    invoke<void>('delete_entry', { entryId }),

  addEntryRecoveryCodes: (entryId: string, codes: string[]) =>
    invoke<string[]>('add_entry_recovery_codes', { entryId, codes }),

  markEntryRecoveryCodeUsed: (entryId: string, codeId: string) =>
    invoke<void>('mark_entry_recovery_code_used', { entryId, codeId }),

  deleteEntryRecoveryCode: (entryId: string, codeId: string) =>
    invoke<void>('delete_entry_recovery_code', { entryId, codeId }),

  updateEntryRecoveryCode: (entryId: string, codeId: string, newCode: string) =>
    invoke<void>('update_entry_recovery_code', { entryId, codeId, newCode }),

  restoreEntryRecoveryCodeUnused: (entryId: string, codeId: string) =>
    invoke<void>('restore_entry_recovery_code_unused', { entryId, codeId }),

  clearEntryRecoveryCodes: (entryId: string) =>
    invoke<number>('clear_entry_recovery_codes', { entryId }),

  setRecoveryCodeUsedPolicy: (policy: RecoveryCodeUsedPolicy) =>
    invoke<VaultStatus>('set_recovery_code_used_policy', { policy }),

  promoteChromeEntryToPrimary: (entryId: string) =>
    invoke<EntryMetadata>('promote_chrome_entry_to_primary', { entryId }),

  // === MFA & Integrated Offline TOTP Authenticator (8 commands) ===
  beginMfaEnrollment: (accountLabel: string | null = null) =>
    invoke<MfaEnrollmentBeginResponse>('begin_mfa_enrollment', { accountLabel }),

  confirmMfaEnrollment: (params: {
    totpCodeInput: string;
    currentMasterPassword: string;
    currentKeyfileBytes: number[] | null;
    currentKeyfilePath?: string | null;
  }) =>
    invoke<MfaEnrollmentConfirmResponse>('confirm_mfa_enrollment', {
      totpCodeInput: params.totpCodeInput,
      currentMasterPassword: params.currentMasterPassword,
      currentKeyfileBytes: params.currentKeyfileBytes,
      currentKeyfilePath: params.currentKeyfilePath ?? null,
    }),

  disableVaultMfa: (params: {
    currentMasterPassword: string;
    currentKeyfileBytes?: number[] | null;
    currentTotpCode?: string | null;
    currentRecoveryCode?: string | null;
    currentErk?: string | null;
  }) =>
    invoke<VaultStatus>('disable_vault_mfa', {
      currentMasterPassword: params.currentMasterPassword,
      currentKeyfileBytes: params.currentKeyfileBytes ?? null,
      currentTotpCode: params.currentTotpCode ?? null,
      currentRecoveryCode: params.currentRecoveryCode ?? null,
      currentErk: params.currentErk ?? null,
    }),

  beginMfaRotation: (accountLabel: string | null = null) =>
    invoke<MfaEnrollmentBeginResponse>('begin_mfa_rotation', { accountLabel }),

  confirmMfaRotation: (params: {
    newTotpCode: string;
    currentMasterPassword: string;
    currentKeyfileBytes?: number[] | null;
    currentTotpCode?: string | null;
    currentRecoveryCode?: string | null;
    currentErk?: string | null;
  }) =>
    invoke<MfaEnrollmentConfirmResponse>('confirm_mfa_rotation', {
      newTotpCode: params.newTotpCode,
      currentMasterPassword: params.currentMasterPassword,
      currentKeyfileBytes: params.currentKeyfileBytes ?? null,
      currentTotpCode: params.currentTotpCode ?? null,
      currentRecoveryCode: params.currentRecoveryCode ?? null,
      currentErk: params.currentErk ?? null,
    }),

  decodeQrImageOffline: (params: {
    imageBytes?: number[] | null;
    sourceFilePath?: string | null;
  }) =>
    invoke<DecodedQrTotpDto>('decode_qr_image_offline', {
      imageBytes: params.imageBytes ?? null,
      sourceFilePath: params.sourceFilePath ?? null,
    }),

  getLiveTotpCodes: () => invoke<LiveTotpCodeDto[]>('get_live_totp_codes'),

  copyLiveTotpToClipboard: (entryId: string) =>
    invoke<CopyResult>('copy_live_totp_to_clipboard', { entryId }),

  syncMfaPairingBundle: () => invoke<VaultStatus>('sync_mfa_pairing_bundle'),

  unpairLocalDeviceMfa: (vaultPath: string | null = null) =>
    invoke<VaultStatus>('unpair_local_device_mfa', { vaultPath }),

  // === Import / Export (3 commands) ===
  previewImport: (params: {
    format: ImportFormat;
    fileBytes?: number[] | null;
    importPassword: string | null;
    importKeyfileBytes: number[] | null;
    chromeProfileLabel?: string | null;
    sourceFilePath?: string | null;
  }) =>
    invoke<ImportDryRunReport>('preview_import', {
      format: params.format,
      fileBytes: params.fileBytes ?? null,
      importPassword: params.importPassword,
      importKeyfileBytes: params.importKeyfileBytes,
      chromeProfileLabel: params.chromeProfileLabel ?? null,
      sourceFilePath: params.sourceFilePath ?? null,
    }),

  commitImportEntries: (params: {
    format: ImportFormat;
    fileBytes?: number[] | null;
    importPassword: string | null;
    importKeyfileBytes: number[] | null;
    duplicatePolicy: DuplicatePolicy;
    chromeProfileLabel?: string | null;
    sourceFilePath?: string | null;
  }) =>
    invoke<ImportCommitResult>('commit_import_entries', {
      format: params.format,
      fileBytes: params.fileBytes ?? null,
      importPassword: params.importPassword,
      importKeyfileBytes: params.importKeyfileBytes,
      duplicatePolicy: params.duplicatePolicy,
      chromeProfileLabel: params.chromeProfileLabel ?? null,
      sourceFilePath: params.sourceFilePath ?? null,
    }),

  exportVaultEncrypted: (params: {
    format: 'aqp' | 'kdbx' | 'aqbackup';
    targetPath: string;
    exportPassword: string | null;
    exportKeyfileBytes: number[] | null;
  }) => invoke<ExportResult>('export_vault_encrypted', params),

  // === Backup & Restore (4 commands) ===
  createBackup: (backupDir: string) =>
    invoke<BackupSnapshotEntry>('create_backup', { backupDir }),

  listBackups: (backupDir: string) =>
    invoke<BackupManifest>('list_backups', { backupDir }),

  verifyBackupRestore: (params: {
    backupDir: string;
    snapshotFilename: string;
    masterPassword: string;
    keyfileBytes: number[] | null;
    totpCode: string | null;
  }) => invoke<RestoreVerificationDto>('verify_backup_restore', params),

  restoreBackup: (params: {
    backupDir: string;
    snapshotFilename: string;
    targetVaultPath: string | null;
    masterPassword: string;
    keyfileBytes: number[] | null;
    totpCode: string | null;
  }) => invoke<RestoreVerificationDto>('restore_backup', params),

  // === Platform (5 commands) ===
  generatePassword: (params: {
    length: number;
    uppercase: boolean;
    lowercase: boolean;
    digits: boolean;
    symbols: boolean;
  }) => invoke<string>('generate_password', params),

  touchActivity: () => invoke<void>('touch_activity'),

  touchActivityThrottled: () => {
    const now = Date.now();
    if (now - lastActivityTouchMs >= ACTIVITY_THROTTLE_MS) {
      lastActivityTouchMs = now;
      return invoke<void>('touch_activity').catch(() => undefined);
    }
    return Promise.resolve();
  },

  checkAutolock: () => invoke<AutoLockCheckResult>('check_autolock'),

  shredLocalFile: (filePath: string) =>
    invoke<ShredResultDto>('shred_local_file', { filePath }),

  restoreWindowFocus: () => invoke<void>('restore_window_focus'),

  // === Events ===
  onVaultLocked: async (handler: (reason: string) => void): Promise<UnlistenFn> => {
    try {
      return await listen<string>(EVENT_VAULT_LOCKED, (event) => {
        handler(typeof event.payload === 'string' ? event.payload : 'os_session_lock');
      });
    } catch {
      return () => undefined;
    }
  },

  onClipboardClearFailed: async (handler: () => void): Promise<UnlistenFn> => {
    try {
      return await listen<boolean>(EVENT_CLIPBOARD_CLEAR_FAILED, () => {
        handler();
      });
    } catch {
      return () => undefined;
    }
  },

  // === Native Dialogs wrapped with Windows focus restore (Feature 2) ===
  pickVaultOpenPath: async (): Promise<string | null> =>
    withNativeDialogFocusRestore(async () => {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [{ name: 'AQ-Pass Vault', extensions: ['aqp'] }],
      });
      return typeof selected === 'string' ? selected : null;
    }),

  pickVaultSavePath: async (defaultExt: 'aqp' | 'kdbx' = 'aqp'): Promise<string | null> =>
    withNativeDialogFocusRestore(async () => {
      const selected = await save({
        defaultPath: defaultExt === 'aqp' ? 'vault.aqp' : 'aq-pass-export.kdbx',
        filters: [
          {
            name: defaultExt === 'aqp' ? 'AQ-Pass Vault (.aqp)' : 'KeePass KDBX (.kdbx)',
            extensions: [defaultExt],
          },
        ],
      });
      return typeof selected === 'string' ? selected : null;
    }),

  pickKeyfileSavePath: async (): Promise<string | null> =>
    withNativeDialogFocusRestore(async () => {
      const selected = await save({
        defaultPath: 'aqpass-keyfile.keyx',
        filters: [{ name: 'AQ-Pass Keyfile (.keyx)', extensions: ['keyx', 'key', 'bin'] }],
      });
      return typeof selected === 'string' ? selected : null;
    }),

  pickKeyfileOpenPath: async (): Promise<string | null> =>
    withNativeDialogFocusRestore(async () => {
      const selected = await open({
        title: 'Seleziona Keyfile (.keyx / .key / .bin)',
        multiple: false,
        directory: false,
        filters: [
          { name: 'AQ-Pass Keyfile (.keyx, .key, .bin)', extensions: ['keyx', 'key', 'bin'] },
        ],
      });
      return typeof selected === 'string' ? selected : null;
    }),

  pickImportFilePath: async (
    title = 'Seleziona file da importare',
    extensions: string[] = ['csv', 'json', 'xml', 'kdbx', '1pux'],
  ): Promise<string | null> =>
    withNativeDialogFocusRestore(async () => {
      const selected = await open({
        title,
        multiple: false,
        directory: false,
        filters: [{ name: 'File importazione', extensions }],
      });
      return typeof selected === 'string' ? selected : null;
    }),

  pickQrImageFilePath: async (): Promise<string | null> =>
    withNativeDialogFocusRestore(async () => {
      const selected = await open({
        title: 'Seleziona immagine QR TOTP (PNG/JPEG/WebP/BMP)',
        multiple: false,
        directory: false,
        filters: [
          {
            name: 'Immagine QR (PNG/JPEG/WebP/BMP)',
            extensions: ['png', 'jpg', 'jpeg', 'webp', 'bmp'],
          },
        ],
      });
      return typeof selected === 'string' ? selected : null;
    }),

  pickDirectoryPath: async (): Promise<string | null> =>
    withNativeDialogFocusRestore(async () => {
      const selected = await open({
        multiple: false,
        directory: true,
      });
      return typeof selected === 'string' ? selected : null;
    }),
};
