import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const invokeMock = vi.fn();
const listenMock = vi.fn(async (..._args: unknown[]) => () => undefined);
const openDialogMock = vi.fn();
const saveDialogMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

vi.mock('@tauri-apps/api/event', () => ({
  listen: (...args: unknown[]) => listenMock(...args),
}));

vi.mock('@tauri-apps/plugin-dialog', () => ({
  open: (...args: unknown[]) => openDialogMock(...args),
  save: (...args: unknown[]) => saveDialogMock(...args),
}));

import { App } from './App';
import type { EntryMetadata, VaultFolder, VaultStatus } from './types';

function makeStatus(overrides: Partial<VaultStatus> = {}): VaultStatus {
  return {
    unlocked: false,
    vault_id: null,
    vault_path: null,
    entry_count: 0,
    folder_count: 0,
    has_keyfile_policy: false,
    has_totp_policy: false,
    idle_timeout_secs: 300,
    auto_lock_remaining_secs: 300,
    factor_policy_flags: 1,
    mfa_protection_level: null,
    recovery_code_used_policy: 'mark_struck_through',
    vault_format_version: 2,
    has_erk_recovery: false,
    has_mfa_pairing_bundle: false,
    device_paired: false,
    last_lock_reason: null,
    lock_reason: null,
    clipboard_clear_failed: false,
    ...overrides,
  };
}

const SAMPLE_FOLDERS: VaultFolder[] = [
  { id: 'folder-1', name: 'Lavoro', parent_id: null },
];

const SAMPLE_ENTRIES: EntryMetadata[] = [
  {
    id: 'entry-primary-1',
    folder_id: 'folder-1',
    title: 'GitHub Enterprise',
    username: 'dev@azienda.local',
    urls: ['https://github.com', 'https://api.github.com'],
    tags: ['dev'],
    favorite: true,
    has_totp: true,
    public_custom_fields: [{ key: 'Org', value: 'AQ' }],
    created_at: '2026-01-01T10:00:00Z',
    updated_at: '2026-01-02T10:00:00Z',
    source_namespace: { kind: 'primary' },
    recovery_codes_total: 4,
    recovery_codes_remaining: 2,
  },
  {
    id: 'entry-chrome-1',
    folder_id: null,
    title: 'Portale HR',
    username: 'mario@gmail.com',
    urls: ['https://hr.esempio.local'],
    tags: [],
    favorite: false,
    has_totp: false,
    public_custom_fields: [],
    created_at: '2026-01-03T10:00:00Z',
    updated_at: '2026-01-03T10:00:00Z',
    source_namespace: { kind: 'chrome_profile', profile_label: 'mario@gmail.com' },
    recovery_codes_total: 0,
    recovery_codes_remaining: 0,
  },
];

describe('AQ-Pass v1.2.2 Desktop UI (KeePass 2027 + CSP Strict)', () => {
  const fetchSpy = vi.fn();

  beforeEach(() => {
    invokeMock.mockReset();
    listenMock.mockClear();
    openDialogMock.mockReset();
    saveDialogMock.mockReset();
    fetchSpy.mockReset();
    localStorage.clear();
    sessionStorage.clear();
    vi.stubGlobal('fetch', fetchSpy);
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    vi.spyOn(window, 'focus').mockImplementation(() => undefined);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('1. UnlockScreen: offline badge, Nuovo Vault + Generatore Keyfile (zero path/filename in DOM e localStorage)', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({ unlocked: false, lock_reason: 'os_session_lock' });
      }
      if (cmd === 'generate_keyfile_to_path') {
        return {
          bytes_written: 32,
          sha256_hex: 'abcd1234',
          keyfile_bytes: Array.from({ length: 32 }, (_, i) => i + 1),
        };
      }
      if (cmd === 'restore_window_focus') return undefined;
      return null;
    });
    saveDialogMock.mockResolvedValue('C:\\Secrets\\super-secret-keyfile-name.keyx');

    const { container } = render(<App />);

    expect(await screen.findByText(/100% Offline/i)).toBeInTheDocument();
    expect(await screen.findByText(/blocco sessione Windows \(Win\+L\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Nuovo Vault' }));
    expect(screen.getByLabelText(/Dove salvare il nuovo Vault/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Genera nuovo Keyfile sicuro \(256-bit\)/i }));

    expect(
      await screen.findByText('Keyfile 256-bit generato e caricato in memoria — pronto'),
    ).toBeInTheDocument();

    // Zero keyfile path/filename leak in DOM or storage
    expect(container.innerHTML).not.toContain('super-secret-keyfile-name');
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    // Focus restore called after native dialog
    expect(invokeMock).toHaveBeenCalledWith('restore_window_focus');
    // Zero inline style attributes
    expect(container.querySelectorAll('[style]').length).toBe(0);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('2. Dashboard 3 colonne Zero-Secret: copia Win+V, reveal view vs edit, multi-URL, cartella inline +, conferma form sporco', async () => {
    const folders = [...SAMPLE_FOLDERS];
    invokeMock.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-1',
          vault_path: 'C:\\Vaults\\main.aqp',
          entry_count: SAMPLE_ENTRIES.length,
          folder_count: folders.length,
          has_totp_policy: true,
          mfa_protection_level: 'dpapi_user',
        });
      }
      if (cmd === 'list_folders') return [...folders];
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'copy_entry_secret_to_clipboard') {
        return { copied: true, clear_after_secs: 15, field: args?.field };
      }
      if (cmd === 'reveal_entry_secret') {
        const includeSensitiveEdit = Boolean(args?.includeSensitiveEdit);
        return {
          id: 'entry-primary-1',
          password: 'UltraSecret!Password99',
          notes: 'Note aziendali',
          totp_uri: includeSensitiveEdit
            ? 'otpauth://totp/GitHub:dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub'
            : null,
          current_totp_code: '654321',
          totp_remaining_secs: 22,
          custom_fields: includeSensitiveEdit
            ? [
                { key: 'Org', value: 'AQ', protected: false },
                { key: 'PIN', value: '9988', protected: true },
              ]
            : [{ key: 'Org', value: 'AQ', protected: false }],
          password_history_count: 1,
          mfa_recovery_codes: [],
        };
      }
      if (cmd === 'create_folder') {
        const created = { id: 'folder-inline-2', name: String(args?.name), parent_id: null };
        folders.push(created);
        return created;
      }
      if (cmd === 'save_entry') {
        return SAMPLE_ENTRIES[0];
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    const { container } = render(<App />);

    // Honest protection badge (DPAPI Utente)
    expect(await screen.findByText('MFA: DPAPI Utente')).toBeInTheDocument();

    // Select entry (Zero-Secret initially: password NOT in DOM)
    const entryBtn = await screen.findByRole('option', { name: /GitHub Enterprise/i });
    fireEvent.click(entryBtn);
    expect(container.textContent).not.toContain('UltraSecret!Password99');

    // Copy password via Rust Win+V-safe clipboard
    fireEvent.click(screen.getByRole('button', { name: 'Copia Password' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('copy_entry_secret_to_clipboard', {
        entryId: 'entry-primary-1',
        field: 'password',
      });
    });

    // Reveal for view (MED-07: includeSensitiveEdit = false)
    fireEvent.click(screen.getByRole('button', { name: 'Mostra Segreti' }));
    expect(await screen.findByText('UltraSecret!Password99')).toBeInTheDocument();
    expect(invokeMock).toHaveBeenCalledWith('reveal_entry_secret', {
      entryId: 'entry-primary-1',
      includeSensitiveEdit: false,
    });
    // Custom field rendered in detail
    expect(screen.getByText('Org')).toBeInTheDocument();

    // Enter edit mode (MED-07: includeSensitiveEdit = true)
    fireEvent.click(screen.getByRole('button', { name: 'Modifica' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('reveal_entry_secret', {
        entryId: 'entry-primary-1',
        includeSensitiveEdit: true,
      });
    });

    // Password input is type="password" by default (MED-07)
    const pwInput = screen.getByLabelText('Password') as HTMLInputElement;
    expect(pwInput.type).toBe('password');
    expect(pwInput.getAttribute('autocomplete')).toBe('off');

    // Multi-URL preserved (ALT-10): both primary and secondary URL present
    expect((screen.getByDisplayValue('https://github.com') as HTMLInputElement).value).toBe(
      'https://github.com',
    );
    expect((screen.getByDisplayValue('https://api.github.com') as HTMLInputElement).value).toBe(
      'https://api.github.com',
    );

    // Inline '+' folder creation (Feature 7) preserves editingForm!
    const titleInput = screen.getByLabelText('Titolo *') as HTMLInputElement;
    fireEvent.change(titleInput, { target: { value: 'GitHub Enterprise Modificato' } });
    fireEvent.click(screen.getByRole('button', { name: 'Crea nuova cartella inline' }));
    const inlineInput = screen.getByPlaceholderText('Nome nuova cartella...');
    fireEvent.change(inlineInput, { target: { value: 'DevOps' } });
    fireEvent.click(screen.getByRole('button', { name: 'Crea' }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('create_folder', {
        name: 'DevOps',
        parentId: null,
      });
    });
    // Title edits were preserved and new folder selected!
    expect((screen.getByLabelText('Titolo *') as HTMLInputElement).value).toBe(
      'GitHub Enterprise Modificato',
    );

    // Dirty form discard confirmation triggered when cancelling
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValueOnce(false);
    fireEvent.click(screen.getByRole('button', { name: 'Annulla' }));
    expect(confirmSpy).toHaveBeenCalled();
    // Still in edit mode because user declined discard
    expect(screen.getByText('Modifica Voce')).toBeInTheDocument();

    expect(container.querySelectorAll('[style]').length).toBe(0);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('3. Chrome Import namespace & promozione voce nel Vault principale', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({ unlocked: true, vault_id: 'v-1', entry_count: 2 });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'promote_chrome_entry_to_primary') {
        return { ...SAMPLE_ENTRIES[1], source_namespace: { kind: 'primary' } };
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);

    // Sidebar lists Chrome profile namespace
    expect(await screen.findByText('Profili Chrome')).toBeInTheDocument();

    // Select Chrome entry and promote it to Primary
    fireEvent.click(await screen.findByRole('option', { name: /Portale HR/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Promuovi nel Vault principale' }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('promote_chrome_entry_to_primary', {
        entryId: 'entry-chrome-1',
      });
    });
  });

  it('4. 2FA / QR / Codici di recupero nella scheda voce & assenza tab Authenticator separata', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    openDialogMock.mockResolvedValueOnce('C:\\Temp\\totp-qr.png');
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({ unlocked: true, vault_id: 'v-1', entry_count: 2 });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') {
        return [
          {
            entry_id: 'entry-primary-1',
            title: 'GitHub Enterprise',
            username: 'dev@azienda.local',
            issuer: 'GitHub',
            code: '123456',
            remaining_secs: 18,
            period: 30,
            digits: 6,
            algorithm: 'SHA1',
          },
        ];
      }
      if (cmd === 'copy_live_totp_to_clipboard') {
        return { copied: true, clear_after_secs: 15, field: 'totp' };
      }
      if (cmd === 'reveal_entry_secret') {
        return {
          id: 'entry-primary-1',
          password: 'S3cur3!Password',
          notes: '',
          totp_uri: null,
          current_totp_code: '123456',
          totp_remaining_secs: 18,
          custom_fields: [],
          password_history_count: 1,
          mfa_recovery_codes: [
            { id: 'rc-1', code: 'AAAA-1111', used_at: null },
            { id: 'rc-2', code: 'BBBB-2222', used_at: '2026-12-20T10:00:00Z' },
          ],
        };
      }
      if (cmd === 'add_entry_recovery_codes') {
        return ['rc-3'];
      }
      if (cmd === 'mark_entry_recovery_code_used') {
        return null;
      }
      if (cmd === 'decode_qr_image_offline') {
        return {
          otpauth_uri: 'otpauth://totp/Cloudflare:ops@local?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare',
          issuer: 'Cloudflare',
          account_name: 'ops@local',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
        };
      }
      if (cmd === 'shred_local_file') {
        return { bytes_overwritten: 2048, deleted: true };
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    const { container } = render(<App />);

    // Sidebar must NOT contain standalone Authenticator / 2FA tab
    expect(await screen.findByRole('option', { name: /GitHub Enterprise/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Authenticator \/ 2FA/i })).not.toBeInTheDocument();

    // Select entry -> live TOTP code + low recovery code warning badge (<= 2)
    fireEvent.click(screen.getByRole('option', { name: /GitHub Enterprise/i }));
    expect(await screen.findByText('123 456')).toBeInTheDocument();
    expect(screen.getByText(/Attenzione: solo 2 codici di recupero rimasti!/i)).toBeInTheDocument();

    // 1-click copy live TOTP
    fireEvent.click(screen.getByRole('button', { name: 'Copia TOTP' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('copy_live_totp_to_clipboard', {
        entryId: 'entry-primary-1',
      });
    });

    // Reveal recovery codes on-demand & mark one as used
    fireEvent.click(screen.getByRole('button', { name: 'Mostra codici di recupero' }));
    expect(await screen.findByText('AAAA-1111')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Segna usato' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('mark_entry_recovery_code_used', {
        entryId: 'entry-primary-1',
        codeId: 'rc-1',
      });
    });

    // Open New Entry form -> decode QR via native dialog (sourceFilePath) + direct shred
    fireEvent.click(screen.getByRole('button', { name: '+ Nuova Voce' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Carica immagine QR da disco' }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('decode_qr_image_offline', {
        imageBytes: null,
        sourceFilePath: 'C:\\Temp\\totp-qr.png',
      });
    });
    expect(await screen.findByText(/QR decodificato offline: Cloudflare/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Distruggi immagine QR \(totp-qr\.png\)/i }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('shred_local_file', {
        filePath: 'C:\\Temp\\totp-qr.png',
      });
    });
    expect(openDialogMock).toHaveBeenCalledTimes(1);
    expect(container.querySelectorAll('[style]').length).toBe(0);
    confirmSpy.mockRestore();
  });

  it('5. SecurityMfaModal (enrollment 2-step QR + conferma 1° TOTP) & BackupRestoreView (Test Restore + Restore)', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-1',
          vault_path: 'C:\\Vaults\\main.aqp',
          has_totp_policy: false,
        });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'begin_mfa_enrollment') {
        return {
          otpauth_uri: 'otpauth://totp/AQ-Pass:Vault?secret=JBSWY3DPEHPK3PXP&issuer=AQ-Pass',
          qr_matrix: { size: 3, modules: [true, false, true, false, true, false, true, false, true] },
          secret_base32: 'JBSWY3DPEHPK3PXP',
          protection_level: 'dpapi_user',
        };
      }
      if (cmd === 'confirm_mfa_enrollment') {
        return {
          status: makeStatus({
            unlocked: true,
            vault_id: 'v-1',
            vault_path: 'C:\\Vaults\\main.aqp',
            has_totp_policy: true,
            has_erk_recovery: true,
            mfa_protection_level: 'dpapi_user',
          }),
          recovery_codes: ['AAAA-1111', 'BBBB-2222'],
          emergency_recovery_key: 'AQ-ERK-v1-TEST-RECOVERY-KEY',
          protection_level: 'dpapi_user',
        };
      }
      if (cmd === 'list_backups') {
        return {
          schema_version: 1,
          snapshots: [
            {
              filename: 'snapshot-001.aqp',
              sha256_hex: 'deadbeef1234567890abcdef',
              size_bytes: 2048,
              created_at: '2026-01-05T10:00:00Z',
              seq: 1,
            },
          ],
          last_verified_restore_at: null,
          manifest_hmac_hex: 'cafebabe12345678',
        };
      }
      if (cmd === 'verify_backup_restore') {
        return {
          snapshot_filename: 'snapshot-001.aqp',
          sha256_hex: 'deadbeef1234567890abcdef',
          vault_id: 'v-1',
          format_version: 2,
          schema_version: 2,
          folder_count: 1,
          entry_count: 2,
          verified_at: '2026-01-05T11:00:00Z',
        };
      }
      if (cmd === 'restore_backup') {
        return {
          snapshot_filename: 'snapshot-001.aqp',
          sha256_hex: 'deadbeef1234567890abcdef',
          vault_id: 'v-1',
          format_version: 2,
          schema_version: 2,
          folder_count: 1,
          entry_count: 2,
          verified_at: '2026-01-05T11:05:00Z',
        };
      }
      if (cmd === 'restore_window_focus') return undefined;
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });
    openDialogMock.mockResolvedValue('C:\\Backups\\aqpass');

    const { container } = render(<App />);

    // Open Security & MFA modal
    fireEvent.click(await screen.findByRole('button', { name: /Sicurezza & MFA/i }));
    const modal = screen.getByRole('dialog', { name: /Sicurezza Vault e MFA/i });

    // Step 1: Begin MFA enrollment -> renders offline QR SVG
    fireEvent.click(within(modal).getByRole('button', { name: /Avvia Attivazione MFA/i }));
    expect(await within(modal).findByRole('img', { name: /QR Code attivazione MFA/i })).toBeInTheDocument();

    // Step 2: Enter mandatory 1st TOTP + current master password -> Confirm
    fireEvent.change(within(modal).getByLabelText(/Codice TOTP a 6 cifre/i), {
      target: { value: '123456' },
    });
    fireEvent.change(within(modal).getByLabelText(/Master Password corrente/i), {
      target: { value: 'MasterPass!2026' },
    });
    fireEvent.click(within(modal).getByRole('button', { name: 'Conferma e Attiva MFA' }));

    expect(await within(modal).findByText('AQ-ERK-v1-TEST-RECOVERY-KEY')).toBeInTheDocument();
    fireEvent.click(within(modal).getByRole('button', { name: 'Chiudi modale' }));

    // Navigate to Backup & Restore view
    fireEvent.click(screen.getByRole('button', { name: /Backup & Restore/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Scegli Cartella...' }));
    expect(await screen.findByText('snapshot-001.aqp')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Master Password del Vault/i), {
      target: { value: 'MasterPass!2026' },
    });

    // Test Restore
    fireEvent.click(screen.getByRole('button', { name: /Esegui Test Restore/i }));
    expect(await screen.findByText(/Test Restore SUPERATO su snapshot-001.aqp/i)).toBeInTheDocument();

    // Restore Snapshot (authenticated + confirm)
    fireEvent.click(screen.getByRole('button', { name: 'Ripristina Vault da Snapshot' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith(
        'restore_backup',
        expect.objectContaining({
          backupDir: 'C:\\Backups\\aqpass',
          snapshotFilename: 'snapshot-001.aqp',
        }),
      );
    });

    // Zero inline style attributes and zero network calls
    expect(container.querySelectorAll('[style]').length).toBe(0);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('6. Remediation #2: create_vault 2-step MFA pending, 2-step rotation, change_master_password & clipboard_clear_failed banner', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const unlockedMfaStatus = makeStatus({
      unlocked: true,
      vault_id: 'v-rem2',
      vault_path: 'C:\\Vaults\\rem2.aqp',
      has_totp_policy: true,
      has_keyfile_policy: true,
      has_erk_recovery: true,
      mfa_protection_level: 'dpapi_user',
      clipboard_clear_failed: true,
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') return unlockedMfaStatus;
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'begin_mfa_rotation') {
        return {
          otpauth_uri: 'otpauth://totp/AQ-Pass:Vault?secret=JBSWY3DPEHPK3PXP&issuer=AQ-Pass',
          qr_matrix: { size: 3, modules: [true, false, true, false, true, false, true, false, true] },
          secret_base32: 'JBSWY3DPEHPK3PXP',
          protection_level: 'dpapi_user',
        };
      }
      if (cmd === 'confirm_mfa_rotation') {
        return {
          status: unlockedMfaStatus,
          recovery_codes: ['ROT1-ROT2-ROT3', 'ROT4-ROT5-ROT6'],
          emergency_recovery_key: 'AQ-ERK-v1-ROTATED-KEY',
          protection_level: 'dpapi_user',
        };
      }
      if (cmd === 'change_master_password') {
        return { ...unlockedMfaStatus, has_keyfile_policy: false };
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);

    // Clipboard clear failed warning banner is displayed
    expect(
      await screen.findByText(/la pulizia automatica degli appunti non è riuscita/i),
    ).toBeInTheDocument();

    // Open Security & MFA modal
    fireEvent.click(await screen.findByRole('button', { name: /Sicurezza & MFA/i }));
    const modal = screen.getByRole('dialog', { name: /Sicurezza Vault e MFA/i });

    // 2-step MFA rotation with window.confirm
    fireEvent.click(within(modal).getByRole('button', { name: /Ruota Seed TOTP, Codici e ERK/i }));
    expect(confirmSpy).toHaveBeenCalled();
    expect(await within(modal).findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();

    fireEvent.change(within(modal).getByLabelText(/Primo codice TOTP \(6 cifre\) dal nuovo QR/i), {
      target: { value: '654321' },
    });
    fireEvent.change(within(modal).getByLabelText(/Master Password corrente/i), {
      target: { value: 'OldMaster!2026' },
    });
    fireEvent.change(within(modal).getByLabelText(/Codice TOTP corrente \*/i), {
      target: { value: '123456' },
    });
    fireEvent.click(within(modal).getByRole('button', { name: 'Conferma Rotazione MFA' }));

    expect(await within(modal).findByText('AQ-ERK-v1-ROTATED-KEY')).toBeInTheDocument();
    expect(invokeMock).toHaveBeenCalledWith(
      'confirm_mfa_rotation',
      expect.objectContaining({
        newTotpCode: '654321',
        currentMasterPassword: 'OldMaster!2026',
        currentTotpCode: '123456',
      }),
    );

    // Switch to Change Master Password tab
    fireEvent.click(within(modal).getByRole('tab', { name: 'Cambia Master Password' }));
    fireEvent.change(within(modal).getByLabelText(/Master Password corrente \*/i), {
      target: { value: 'OldMaster!2026' },
    });
    fireEvent.change(within(modal).getByLabelText(/Codice TOTP corrente \(6 cifre\) \*/i), {
      target: { value: '654321' },
    });
    fireEvent.change(within(modal).getByLabelText(/Nuova Master Password \(minimo 10 caratteri\) \*/i), {
      target: { value: 'NewMasterPass!2027' },
    });
    fireEvent.change(within(modal).getByLabelText(/Conferma nuova Master Password \*/i), {
      target: { value: 'NewMasterPass!2027' },
    });
    fireEvent.click(within(modal).getByLabelText(/Rimuovi definitivamente il Keyfile dal vault/i));
    fireEvent.click(within(modal).getByRole('button', { name: 'Aggiorna Master Password' }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith(
        'change_master_password',
        expect.objectContaining({
          currentMasterPassword: 'OldMaster!2026',
          currentTotpCode: '654321',
          newMasterPassword: 'NewMasterPass!2027',
          removeKeyfile: true,
        }),
      );
    });
    confirmSpy.mockRestore();
  });

  it('7. UnlockScreen opt-in "Ricorda percorso file vault (.aqp)": default OFF, solo .aqp, Dimentica percorso', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') return makeStatus({ unlocked: false });
      if (cmd === 'inspect_vault_policy') {
        return {
          vault_id: 'v-optin',
          format_version: 2,
          requires_keyfile: false,
          requires_totp: false,
          requires_fido2: false,
          has_erk_recovery: false,
          memory_kib: 65536,
          iterations: 3,
          parallelism: 1,
        };
      }
      if (cmd === 'unlock_vault') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-optin',
          vault_path: 'C:\\Vaults\\personale.aqp',
        });
      }
      if (cmd === 'list_folders') return [];
      if (cmd === 'list_entries_metadata') return [];
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    const { unmount } = render(<App />);

    const rememberCheckbox = (await screen.findByLabelText(
      /Ricorda percorso file vault \(\.aqp\)/i,
    )) as HTMLInputElement;
    expect(rememberCheckbox.checked).toBe(false);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    // Non-.aqp extension MUST be rejected by strict validator
    const pathInput = screen.getByLabelText(/File Vault locale \(\.aqp\)/i) as HTMLInputElement;
    fireEvent.change(pathInput, { target: { value: 'C:\\Temp\\not-a-vault.txt' } });
    fireEvent.click(rememberCheckbox);
    expect(localStorage.length).toBe(0);

    // Uncheck then enter valid .aqp path and opt-in
    fireEvent.click(rememberCheckbox);
    fireEvent.change(pathInput, { target: { value: 'C:\\Vaults\\personale.aqp' } });
    fireEvent.click(rememberCheckbox);
    expect(localStorage.getItem('aqpass.last_vault_path')).toBe('C:\\Vaults\\personale.aqp');
    expect(localStorage.length).toBe(1);

    // Uncheck immediately removes from localStorage
    fireEvent.click(rememberCheckbox);
    expect(localStorage.length).toBe(0);

    // Re-check and unlock -> persists ONLY the .aqp path
    fireEvent.click(rememberCheckbox);
    fireEvent.change(screen.getByLabelText(/Master Password/i), {
      target: { value: 'StrongMaster!2027' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Sblocca Vault' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith(
        'unlock_vault',
        expect.objectContaining({ vaultPath: 'C:\\Vaults\\personale.aqp' }),
      );
    });
    expect(localStorage.getItem('aqpass.last_vault_path')).toBe('C:\\Vaults\\personale.aqp');
    expect(localStorage.length).toBe(1);

    // Re-mount locked UnlockScreen -> restores .aqp path and allows "Dimentica percorso"
    unmount();
    render(<App />);
    const restoredInput = (await screen.findByLabelText(
      /File Vault locale \(\.aqp\)/i,
    )) as HTMLInputElement;
    expect(restoredInput.value).toBe('C:\\Vaults\\personale.aqp');
    fireEvent.click(screen.getByRole('button', { name: 'Dimentica percorso' }));
    expect(localStorage.length).toBe(0);
    expect(restoredInput.value).toBe('');
  });

  it('8. Chrome Import via dialog nativo (sourceFilePath) e Shred diretto senza riselezione (CERT-ALT-01)', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    openDialogMock.mockResolvedValueOnce('C:\\Temp\\chrome-export.csv');

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({ unlocked: true, vault_id: 'v-1', entry_count: 1 });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'preview_import') {
        return {
          source_format: 'ChromeEdgeCsv',
          total_incoming: 1,
          new_count: 1,
          duplicate_count: 0,
          warning_count: 0,
          warnings: [],
          duplicates: [],
          preview: [
            {
              incoming_index: 0,
              title: 'Example',
              username: 'user@example.com',
              urls: ['https://example.com'],
              folder: null,
              tags: [],
              has_totp: false,
              is_duplicate: false,
              duplicate_reason: null,
            },
          ],
        };
      }
      if (cmd === 'commit_import_entries') {
        return { added: 1, overwritten: 0, skipped: 0, folders_created: 0 };
      }
      if (cmd === 'shred_local_file') {
        return { bytes_overwritten: 512, deleted: true };
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: 'Importa da Chrome' }));
    fireEvent.change(await screen.findByLabelText(/Profilo Chrome \/ Email \*/i), {
      target: { value: 'work@gmail.com' },
    });

    // Pick CSV via native dialog (no JS file read)
    fireEvent.click(screen.getByRole('button', { name: /Seleziona file CSV Chrome/i }));
    expect(await screen.findByText(/CSV selezionato: chrome-export\.csv/i)).toBeInTheDocument();

    // Dry-Run preview passes sourceFilePath and fileBytes: null
    fireEvent.click(screen.getByRole('button', { name: 'Anteprima Dry-Run Zero-Secret' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('preview_import', {
        format: 'ChromeEdgeCsv',
        fileBytes: null,
        importPassword: null,
        importKeyfileBytes: null,
        chromeProfileLabel: 'work@gmail.com',
        sourceFilePath: 'C:\\Temp\\chrome-export.csv',
      });
    });

    // Commit import passes sourceFilePath and fileBytes: null
    fireEvent.click(screen.getByRole('button', { name: /Importa in Chrome — work@gmail\.com/i }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('commit_import_entries', {
        format: 'ChromeEdgeCsv',
        fileBytes: null,
        importPassword: null,
        importKeyfileBytes: null,
        duplicatePolicy: 'Skip',
        chromeProfileLabel: 'work@gmail.com',
        sourceFilePath: 'C:\\Temp\\chrome-export.csv',
      });
    });

    // Direct shred uses the same sourceFilePath without opening a second dialog
    fireEvent.click(screen.getByRole('button', { name: 'Distruggi CSV sorgente (Shred)' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('shred_local_file', {
        filePath: 'C:\\Temp\\chrome-export.csv',
      });
    });
    expect(openDialogMock).toHaveBeenCalledTimes(1);
    expect(await screen.findByText(/File CSV distrutto con successo/i)).toBeInTheDocument();
    confirmSpy.mockRestore();
  });

  it('9. ADR-004 UnlockScreen: has_remembered_keyfile=true mostra badge protetto (zero path in DOM/localStorage), sblocco DPAPI e Dimentica', async () => {
    const secretKeyfilePath = 'E:\\USB-Sicura\\mio-segreto-keyfile.keyx';
    openDialogMock.mockResolvedValueOnce('C:\\Vaults\\dpapi.aqp');
    openDialogMock.mockResolvedValueOnce(secretKeyfilePath);

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') return makeStatus({ unlocked: false });
      if (cmd === 'inspect_vault_policy') {
        return {
          vault_id: 'v-dpapi-1',
          format_version: 2,
          requires_keyfile: true,
          requires_totp: false,
          requires_fido2: false,
          has_erk_recovery: false,
          memory_kib: 65536,
          iterations: 3,
          parallelism: 2,
          has_remembered_keyfile: true,
        };
      }
      if (cmd === 'unlock_vault') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-dpapi-1',
          vault_path: 'C:\\Vaults\\dpapi.aqp',
          has_keyfile_policy: true,
          entry_count: SAMPLE_ENTRIES.length,
          folder_count: SAMPLE_FOLDERS.length,
        });
      }
      if (cmd === 'forget_remembered_keyfile_path') return undefined;
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    const { unmount } = render(<App />);

    // Pick vault with remembered keyfile
    fireEvent.click(await screen.findByRole('button', { name: 'Sfoglia...' }));
    expect(await screen.findByText('Keyfile memorizzato (protetto)')).toBeInTheDocument();

    // Zero-Secret: NO keyfile path in DOM or localStorage
    expect(document.body.textContent ?? '').not.toContain(secretKeyfilePath);
    expect(JSON.stringify(localStorage)).not.toContain('keyx');

    // Submit unlock -> uses remembered keyfile via DPAPI
    fireEvent.change(screen.getByLabelText(/Master Password/i), {
      target: { value: 'CorrectHorseBattery99!' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Sblocca Vault' }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith(
        'unlock_vault',
        expect.objectContaining({
          vaultPath: 'C:\\Vaults\\dpapi.aqp',
          keyfileBytes: null,
          keyfilePath: null,
          useRememberedKeyfile: true,
          rememberKeyfilePath: false,
        }),
      );
    });

    unmount();

    // Second render: test "Dimentica" + opt-in "Ricorda percorso Keyfile (protetto)" default OFF
    openDialogMock.mockReset();
    openDialogMock.mockResolvedValueOnce('C:\\Vaults\\dpapi.aqp');
    openDialogMock.mockResolvedValueOnce(secretKeyfilePath);

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Sfoglia...' }));
    expect(await screen.findByText('Keyfile memorizzato (protetto)')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Dimentica' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('forget_remembered_keyfile_path', {
        vaultPath: 'C:\\Vaults\\dpapi.aqp',
      });
    });

    // Back to manual picker; pick keyfile from disk via native dialog
    fireEvent.click(await screen.findByRole('button', { name: 'Seleziona da disco...' }));
    const rememberKfCheckbox = (await screen.findByLabelText(
      /Ricorda percorso Keyfile \(protetto\)/i,
    )) as HTMLInputElement;
    expect(rememberKfCheckbox.checked).toBe(false);
    // Path still NEVER rendered in DOM or stored in localStorage
    expect(document.body.textContent ?? '').not.toContain(secretKeyfilePath);
    expect(JSON.stringify(localStorage)).not.toContain('keyx');
  });

  it('10. ADR-004 SecurityMfaModal (vault sbloccato): visualizza, aggiorna e dimentica percorso Keyfile DPAPI', async () => {
    const initialPath = 'D:\\Chiavi\\vault-a.keyx';
    const updatedPath = 'E:\\USB\\vault-b.keyx';
    openDialogMock.mockResolvedValueOnce(updatedPath);

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-1',
          vault_path: 'C:\\Vaults\\main.aqp',
          has_keyfile_policy: true,
          entry_count: SAMPLE_ENTRIES.length,
          folder_count: SAMPLE_FOLDERS.length,
        });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'get_remembered_keyfile_path') return initialPath;
      if (cmd === 'set_remembered_keyfile_path') return undefined;
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Sicurezza & MFA' }));
    fireEvent.click(await screen.findByRole('tab', { name: 'Percorso Keyfile' }));

    // On-demand read
    fireEvent.click(screen.getByRole('button', { name: 'Visualizza percorso memorizzato' }));
    expect(await screen.findByText(initialPath)).toBeInTheDocument();
    expect(invokeMock).toHaveBeenCalledWith('get_remembered_keyfile_path');

    // Update path
    fireEvent.click(screen.getByRole('button', { name: 'Aggiorna percorso Keyfile...' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('set_remembered_keyfile_path', {
        keyfilePath: updatedPath,
      });
    });
    expect(await screen.findByText(updatedPath)).toBeInTheDocument();

    // Forget path
    fireEvent.click(screen.getByRole('button', { name: 'Dimentica percorso' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('set_remembered_keyfile_path', {
        keyfilePath: null,
      });
    });
    expect(
      await screen.findByText(/Nessun percorso Keyfile memorizzato per questo vault/i),
    ).toBeInTheDocument();
  });

  it('11. V120-BAS-02 EntryEditorForm: reject di file.arrayBuffer() in decodeQrFromFile ripristina qrBusy', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-1',
          vault_path: 'C:\\Vaults\\main.aqp',
          entry_count: SAMPLE_ENTRIES.length,
          folder_count: SAMPLE_FOLDERS.length,
        });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: '+ Nuova Voce' }));

    const dropText = await screen.findByText(/Trascina un'immagine QR qui/i);
    const dropRegion = dropText.closest('.dropzone') as HTMLElement;
    const brokenFile = new File(['bad'], 'broken-qr.png', { type: 'image/png' });
    Object.defineProperty(brokenFile, 'arrayBuffer', {
      value: vi.fn().mockRejectedValue(new Error('Disk I/O read failure')),
    });

    fireEvent.drop(dropRegion, {
      dataTransfer: { files: [brokenFile] },
    });

    expect(await screen.findByText(/Disk I\/O read failure/i)).toBeInTheDocument();
    // qrBusy must be reset to false so the QR picker button is enabled again
    const qrPickBtn = screen.getByRole('button', { name: 'Carica immagine QR da disco' });
    expect(qrPickBtn).not.toBeDisabled();
  });

  it('12. VaultDashboard micro-addendum PMO: Mostra QR Code on-demand nella scheda voce 2FA (nascosto di default)', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-1',
          vault_path: 'C:\\Vaults\\main.aqp',
          entry_count: SAMPLE_ENTRIES.length,
          folder_count: SAMPLE_FOLDERS.length,
        });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') {
        return [
          {
            entry_id: 'entry-primary-1',
            title: 'GitHub Enterprise',
            username: 'dev@azienda.local',
            code: '654321',
            remaining_secs: 20,
            period: 30,
          },
        ];
      }
      if (cmd === 'reveal_entry_secret') {
        return {
          id: 'entry-primary-1',
          password: 'SecretPassword!2027',
          notes: '',
          totp_uri: 'otpauth://totp/GitHub:dev@azienda.local?secret=JBSWY3DPEHPK3PXP',
          current_totp_code: '654321',
          totp_remaining_secs: 20,
          custom_fields: [],
          password_history_count: 1,
          mfa_recovery_codes: [],
          totp_qr_matrix: {
            size: 3,
            modules: [true, false, true, false, true, false, true, false, true],
          },
        };
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);
    fireEvent.click(await screen.findByText(/GitHub Enterprise/i));

    // QR Code must be hidden by default (Zero-Secret)
    const showQrBtn = await screen.findByRole('button', { name: 'Mostra QR Code' });
    expect(
      screen.queryByRole('img', { name: /QR Code 2FA per GitHub Enterprise/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/Inquadra con un nuovo smartphone per trasferire il 2FA/i),
    ).not.toBeInTheDocument();

    // Click "Mostra QR Code" -> fetches reveal_entry_secret(entryId, true) and renders offline SVG
    fireEvent.click(showQrBtn);
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('reveal_entry_secret', {
        entryId: 'entry-primary-1',
        includeSensitiveEdit: true,
      });
    });
    expect(
      await screen.findByRole('img', { name: /QR Code 2FA per GitHub Enterprise/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Inquadra con un nuovo smartphone per trasferire il 2FA/i),
    ).toBeInTheDocument();

    // Click "Nascondi QR Code" -> removes QR from DOM
    fireEvent.click(screen.getByRole('button', { name: 'Nascondi QR Code' }));
    expect(
      screen.queryByRole('img', { name: /QR Code 2FA per GitHub Enterprise/i }),
    ).not.toBeInTheDocument();
  });

  it('13. V121-ALT-01 UnlockScreen: Nuovo Vault con Keyfile da disco (pickKeyfileOpenPath) + MFA TOTP passa currentKeyfilePath a confirm_mfa_enrollment', async () => {
    const pickedKfPath = 'D:\\Chiavi\\create-mfa.keyx';
    openDialogMock.mockResolvedValueOnce(pickedKfPath);

    const createdPendingStatus = makeStatus({
      unlocked: true,
      vault_id: 'v-create-mfa',
      vault_path: 'C:\\Vaults\\create-mfa.aqp',
      has_keyfile_policy: true,
      has_totp_policy: false,
    });
    const confirmedMfaStatus = makeStatus({
      unlocked: true,
      vault_id: 'v-create-mfa',
      vault_path: 'C:\\Vaults\\create-mfa.aqp',
      has_keyfile_policy: true,
      has_totp_policy: true,
      has_erk_recovery: true,
      mfa_protection_level: 'dpapi_user',
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') return makeStatus({ unlocked: false });
      if (cmd === 'create_vault') {
        return {
          status: createdPendingStatus,
          mfa_enrollment_pending: true,
          otpauth_uri: 'otpauth://totp/AQ-Pass:Vault?secret=JBSWY3DPEHPK3PXP&issuer=AQ-Pass',
          qr_matrix: { size: 3, modules: [true, false, true, false, true, false, true, false, true] },
          secret_base32: 'JBSWY3DPEHPK3PXP',
          recovery_codes: null,
          emergency_recovery_key: null,
          protection_level: 'dpapi_user',
        };
      }
      if (cmd === 'confirm_mfa_enrollment') {
        return {
          status: confirmedMfaStatus,
          recovery_codes: ['REC1-REC2-REC3'],
          emergency_recovery_key: 'AQ-ERK-v1-CREATE-MFA-KEY',
          protection_level: 'dpapi_user',
        };
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);
    fireEvent.click(await screen.findByRole('tab', { name: 'Nuovo Vault' }));

    fireEvent.change(screen.getByLabelText(/Dove salvare il nuovo Vault/i), {
      target: { value: 'C:\\Vaults\\create-mfa.aqp' },
    });
    fireEvent.change(screen.getByLabelText(/^Master Password/i), {
      target: { value: 'CreateMfaMaster!2026' },
    });
    fireEvent.change(screen.getByLabelText(/Conferma Master Password/i), {
      target: { value: 'CreateMfaMaster!2026' },
    });

    // Pick existing Keyfile from disk via native dialog
    fireEvent.click(screen.getByRole('button', { name: /Seleziona da disco/i }));
    await waitFor(() => {
      expect(openDialogMock).toHaveBeenCalledTimes(1);
    });

    // Enable MFA TOTP
    fireEvent.click(screen.getByLabelText(/Abilita MFA TOTP/i));

    // Submit Create Vault
    fireEvent.click(screen.getByRole('button', { name: /Crea e Sblocca Vault/i }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith(
        'create_vault',
        expect.objectContaining({
          vaultPath: 'C:\\Vaults\\create-mfa.aqp',
          keyfileBytes: null,
          keyfilePath: pickedKfPath,
          enableTotpMfa: true,
        }),
      );
    });

    // Step 2: confirm 1st TOTP code -> must forward currentKeyfilePath and null bytes
    const totpInput = await screen.findByLabelText(/Codice TOTP a 6 cifre/i);
    fireEvent.change(totpInput, { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: /Conferma e attiva MFA/i }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('confirm_mfa_enrollment', {
        totpCodeInput: '123456',
        currentMasterPassword: 'CreateMfaMaster!2026',
        currentKeyfileBytes: null,
        currentKeyfilePath: pickedKfPath,
      });
    });

    expect(await screen.findByText('AQ-ERK-v1-CREATE-MFA-KEY')).toBeInTheDocument();
  });

  it('14. ADR-005 UnlockScreen: has_local_mfa_enrollment=false mostra avviso, pre-seleziona pairing, invia authorizeThisDevice=true e azzera erkInput subito', async () => {
    const testErk = 'AQ-ERK-v1-ABCD-EFGH-IJKL-MNOP';
    openDialogMock.mockResolvedValueOnce('C:\\OneDrive\\Vaults\\shared.aqp');

    let currentStatus = makeStatus({ unlocked: false });
    let resolveRecover!: (value: VaultStatus) => void;
    const recoverDeferred = new Promise<VaultStatus>((resolve) => {
      resolveRecover = (next) => {
        currentStatus = next;
        resolve(next);
      };
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') return currentStatus;
      if (cmd === 'inspect_vault_policy') {
        return {
          vault_id: 'v-shared-1',
          format_version: 2,
          requires_keyfile: false,
          requires_totp: true,
          has_local_mfa_enrollment: false,
          requires_fido2: false,
          has_erk_recovery: true,
          memory_kib: 65536,
          iterations: 3,
          parallelism: 2,
          has_remembered_keyfile: false,
        };
      }
      if (cmd === 'recover_vault_with_erk') {
        return recoverDeferred;
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: 'Sfoglia...' }));

    // Clear warning badge and notice on UnlockScreen
    expect(await screen.findByText('PC non ancora autorizzato')).toBeInTheDocument();
    expect(
      screen.getByText(
        /PC non ancora autorizzato — usa la Chiave di Emergenza \(AQ-ERK-v1\) per associare questo PC/i,
      ),
    ).toBeInTheDocument();

    // Zero-Secret check while vault is locked
    expect(document.body.textContent ?? '').not.toContain('otpauth://');
    expect(document.body.textContent ?? '').not.toContain(testErk);
    expect(localStorage.length).toBe(0);

    // Switch to ERK recovery mode via guided CTA
    fireEvent.click(screen.getByRole('button', { name: /Associa questo PC con ERK/i }));

    const pairCheckbox = (await screen.findByLabelText(
      /Autorizza questo PC \(Multi-Device Pairing\)/i,
    )) as HTMLInputElement;
    expect(pairCheckbox.checked).toBe(true);

    fireEvent.change(screen.getByLabelText(/Master Password/i), {
      target: { value: 'SharedVaultMaster!2026' },
    });
    const erkInputEl = screen.getByLabelText(
      /Emergency Recovery Key \(formato AQ-ERK-v1/i,
    ) as HTMLInputElement;
    fireEvent.change(erkInputEl, { target: { value: testErk } });

    fireEvent.click(screen.getByRole('button', { name: /Ripristina e Sblocca con ERK/i }));

    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('recover_vault_with_erk', {
        vaultPath: 'C:\\OneDrive\\Vaults\\shared.aqp',
        masterPassword: 'SharedVaultMaster!2026',
        keyfileBytes: null,
        emergencyRecoveryKey: testErk,
        authorizeThisDevice: true,
      });
    });

    // erkInput must be cleared immediately right after the call (even before promise resolves)
    expect(erkInputEl.value).toBe('');
    expect(localStorage.length).toBe(0);

    resolveRecover(
      makeStatus({
        unlocked: true,
        vault_id: 'v-shared-1',
        vault_path: 'C:\\OneDrive\\Vaults\\shared.aqp',
        has_totp_policy: true,
        has_erk_recovery: true,
        has_mfa_pairing_bundle: true,
        device_paired: true,
        mfa_protection_level: 'dpapi_user',
        entry_count: SAMPLE_ENTRIES.length,
        folder_count: SAMPLE_FOLDERS.length,
      }),
    );

    expect(
      await screen.findByText(/PC autorizzato con successo \(Multi-Device Pairing\)/i),
    ).toBeInTheDocument();
  });

  it('15. ADR-005: sblocco ERK su vault v1.2.1 senza bundle, backfill da SecurityMfaModal e unpair locale', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    openDialogMock.mockResolvedValueOnce('C:\\OneDrive\\Vaults\\legacy-v121.aqp');

    let currentStatus = makeStatus({ unlocked: false });
    const legacyErkStatus = makeStatus({
      unlocked: true,
      vault_id: 'v-legacy-121',
      vault_path: 'C:\\OneDrive\\Vaults\\legacy-v121.aqp',
      has_totp_policy: true,
      has_erk_recovery: true,
      has_mfa_pairing_bundle: false,
      device_paired: false,
      mfa_protection_level: 'dpapi_user',
      entry_count: SAMPLE_ENTRIES.length,
      folder_count: SAMPLE_FOLDERS.length,
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') return currentStatus;
      if (cmd === 'inspect_vault_policy') {
        return {
          vault_id: 'v-legacy-121',
          format_version: 2,
          requires_keyfile: false,
          requires_totp: true,
          has_local_mfa_enrollment: false,
          requires_fido2: false,
          has_erk_recovery: true,
          memory_kib: 65536,
          iterations: 3,
          parallelism: 2,
          has_remembered_keyfile: false,
        };
      }
      if (cmd === 'recover_vault_with_erk') {
        currentStatus = legacyErkStatus;
        return currentStatus;
      }
      if (cmd === 'sync_mfa_pairing_bundle') {
        currentStatus = { ...legacyErkStatus, has_mfa_pairing_bundle: true };
        return currentStatus;
      }
      if (cmd === 'unpair_local_device_mfa') {
        currentStatus = { ...legacyErkStatus, has_mfa_pairing_bundle: true, mfa_protection_level: null };
        return currentStatus;
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Sfoglia...' }));
    fireEvent.click(await screen.findByRole('button', { name: /Associa questo PC con ERK/i }));

    fireEvent.change(screen.getByLabelText(/Master Password/i), {
      target: { value: 'LegacyMaster!2026' },
    });
    fireEvent.change(screen.getByLabelText(/Emergency Recovery Key/i), {
      target: { value: 'AQ-ERK-v1-LEGACY-121-KEY' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Ripristina e Sblocca con ERK/i }));

    expect(
      await screen.findByText(/Sblocco di emergenza riuscito in sola sessione ERK/i),
    ).toBeInTheDocument();

    // Open Security & MFA modal -> verify v1.2.1 pairing status and backfill button
    fireEvent.click(screen.getByRole('button', { name: /Sicurezza & MFA/i }));
    const modal = screen.getByRole('dialog', { name: /Sicurezza Vault e MFA/i });
    expect(within(modal).getByText('Multi-Device Pairing: Non preparato (v1.2.1)')).toBeInTheDocument();

    fireEvent.click(
      within(modal).getByRole('button', { name: /Prepara vault v1\.2\.1 per Multi-Device/i }),
    );
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('sync_mfa_pairing_bundle');
    });
    expect(within(modal).getByText('Multi-Device Pairing: Attivo')).toBeInTheDocument();

    // Unpair local PC only
    const unpairBtn = within(modal).getByRole('button', {
      name: /Rimuovi autorizzazione da questo PC/i,
    });
    fireEvent.click(unpairBtn);
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('unpair_local_device_mfa', { vaultPath: null });
    });
    expect(confirmSpy).toHaveBeenCalled();

    // After unpairLocalDeviceMfa: mfa_protection_level is null -> badge must NOT say "Solo Password"
    // and local unpair button must be disabled
    const protectionPill = await within(modal).findByText(
      /Protezione MFA: PC non autorizzato \(solo sessione ERK\)/i,
    );
    expect(protectionPill).toBeInTheDocument();
    expect(protectionPill).toHaveClass('pill-warn');
    expect(within(modal).queryByText(/Solo Password/i)).not.toBeInTheDocument();
    expect(unpairBtn).toBeDisabled();

    confirmSpy.mockRestore();
  });

  it('16. Audit #1 MED-01 & BAS-04: sessione ERK non associata (mfa_protection_level=null) disabilita pairing/unpair + UnlockScreen non duplica inspectPolicy né sovrascrive authorizeThisDevice', async () => {
    openDialogMock.mockResolvedValueOnce('C:\\OneDrive\\Vaults\\legacy-erk-unpaired.aqp');
    let inspectCalls = 0;

    const unpairedErkStatus = makeStatus({
      unlocked: true,
      vault_id: 'v-erk-unpaired',
      vault_path: 'C:\\OneDrive\\Vaults\\legacy-erk-unpaired.aqp',
      has_totp_policy: true,
      has_erk_recovery: true,
      has_mfa_pairing_bundle: false,
      device_paired: false,
      mfa_protection_level: null,
      entry_count: SAMPLE_ENTRIES.length,
      folder_count: SAMPLE_FOLDERS.length,
    });

    let currentStatus = makeStatus({ unlocked: false });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') return currentStatus;
      if (cmd === 'inspect_vault_policy') {
        inspectCalls += 1;
        return {
          vault_id: 'v-erk-unpaired',
          format_version: 2,
          requires_keyfile: false,
          requires_totp: true,
          has_local_mfa_enrollment: false,
          requires_fido2: false,
          has_erk_recovery: true,
          memory_kib: 65536,
          iterations: 3,
          parallelism: 2,
          has_remembered_keyfile: false,
        };
      }
      if (cmd === 'recover_vault_with_erk') {
        currentStatus = unpairedErkStatus;
        return currentStatus;
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Sfoglia...' }));
    expect(await screen.findByText('PC non ancora autorizzato')).toBeInTheDocument();
    expect(inspectCalls).toBe(1);

    // Switch to ERK recovery mode -> must NOT trigger duplicate inspect_vault_policy
    fireEvent.click(screen.getByRole('button', { name: /Associa questo PC con ERK/i }));
    const pairCheckbox = (await screen.findByLabelText(
      /Autorizza questo PC \(Multi-Device Pairing\)/i,
    )) as HTMLInputElement;
    expect(pairCheckbox.checked).toBe(true);
    expect(inspectCalls).toBe(1);

    // User manually unchecks authorizeThisDevice, blurs vault path & switches mode back and forth -> choice MUST persist
    fireEvent.click(pairCheckbox);
    expect(pairCheckbox.checked).toBe(false);
    const pathInput = screen.getByLabelText(/File Vault locale \(\.aqp\)/i);
    fireEvent.blur(pathInput);
    await waitFor(() => expect(inspectCalls).toBe(2));
    expect(pairCheckbox.checked).toBe(false);

    fireEvent.click(screen.getByRole('tab', { name: 'Apri Vault' }));
    fireEvent.click(screen.getByRole('tab', { name: /Ripristino Emergenza \(ERK\)/i }));
    const pairCheckboxAfterSwitch = screen.getByLabelText(
      /Autorizza questo PC \(Multi-Device Pairing\)/i,
    ) as HTMLInputElement;
    expect(pairCheckboxAfterSwitch.checked).toBe(false);
    expect(inspectCalls).toBe(2);

    // Unlock via ERK without pairing
    fireEvent.change(screen.getByLabelText(/Master Password/i), {
      target: { value: 'LegacyErkMaster!2026' },
    });
    fireEvent.change(screen.getByLabelText(/Emergency Recovery Key/i), {
      target: { value: 'AQ-ERK-v1-UNPAIRED-KEY' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Ripristina e Sblocca con ERK/i }));

    expect(
      await screen.findByText(/Sblocco di emergenza riuscito in sola sessione ERK/i),
    ).toBeInTheDocument();

    // Dashboard topbar pill must NOT display "Solo Password"
    const topbarPill = screen.getByText(/MFA: PC non autorizzato \(solo sessione ERK\)/i);
    expect(topbarPill).toBeInTheDocument();
    expect(topbarPill).toHaveClass('pill-warn');

    // Open Security & MFA modal -> both Multi-Device buttons must be disabled
    fireEvent.click(screen.getByRole('button', { name: /Sicurezza & MFA/i }));
    const modal = screen.getByRole('dialog', { name: /Sicurezza Vault e MFA/i });
    const modalPill = within(modal).getByText(
      /Protezione MFA: PC non autorizzato \(solo sessione ERK\)/i,
    );
    expect(modalPill).toBeInTheDocument();
    expect(modalPill).toHaveClass('pill-warn');
    expect(within(modal).queryByText(/Solo Password/i)).not.toBeInTheDocument();

    const prepareBtn = within(modal).getByRole('button', {
      name: /Prepara vault v1\.2\.1 per Multi-Device/i,
    });
    const unpairBtn = within(modal).getByRole('button', {
      name: /Rimuovi autorizzazione da questo PC/i,
    });
    expect(prepareBtn).toBeDisabled();
    expect(unpairBtn).toBeDisabled();

    fireEvent.click(prepareBtn);
    fireEvent.click(unpairBtn);
    expect(invokeMock).not.toHaveBeenCalledWith('sync_mfa_pairing_bundle');
    expect(invokeMock).not.toHaveBeenCalledWith('unpair_local_device_mfa', expect.anything());
  });

  it('17. ADR-006 Item 6.2: parser multi-colonna/numerato e anteprima live in EntryEditorForm e nel drawer rapido', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({ unlocked: true, vault_id: 'v-1', entry_count: 2 });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'reveal_entry_secret') {
        return {
          id: 'entry-primary-1',
          password: 'Synthetic!Password1',
          notes: '',
          totp_uri: null,
          current_totp_code: null,
          totp_remaining_secs: null,
          custom_fields: [],
          password_history_count: 0,
          mfa_recovery_codes: [{ id: 'rc-1', code: 'AAAA-1111', used_at: null }],
        };
      }
      if (cmd === 'add_entry_recovery_codes') {
        return ['rc-2', 'rc-3'];
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    const { container } = render(<App />);

    // 1. Anteprima live nel drawer rapido di VaultDashboard
    fireEvent.click(await screen.findByRole('option', { name: /GitHub Enterprise/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Mostra codici di recupero' }));
    const quickTextarea = await screen.findByLabelText(/Aggiungi codici di recupero/i);

    fireEvent.change(quickTextarea, { target: { value: '1. 1111 2222' } });
    expect(
      screen.getByText('Rilevato 1 codice di recupero pronto per il salvataggio'),
    ).toBeInTheDocument();
    expect(screen.getByText('1111 2222')).toBeInTheDocument();

    fireEvent.change(quickTextarea, {
      target: { value: '1. 1111 2222\t\t 6. 6666 7777' },
    });
    expect(
      screen.getByText('Rilevati 2 codici di recupero pronti per il salvataggio'),
    ).toBeInTheDocument();
    expect(screen.getByText('1111 2222')).toBeInTheDocument();
    expect(screen.getByText('6666 7777')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Aggiungi codici' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('add_entry_recovery_codes', {
        entryId: 'entry-primary-1',
        codes: ['1111 2222', '6666 7777'],
      });
    });

    // 2. Anteprima live in EntryEditorForm
    fireEvent.click(screen.getByRole('button', { name: '+ Nuova Voce' }));
    const editorTextarea = await screen.findByLabelText(/Codici di recupero 2FA da aggiungere/i);
    fireEvent.change(editorTextarea, {
      target: { value: '1) AAAA-1111    2) BBBB-2222\n- CCCC-3333' },
    });
    expect(
      screen.getByText('Rilevati 3 codici di recupero pronti per il salvataggio'),
    ).toBeInTheDocument();
    expect(screen.getByText('AAAA-1111')).toBeInTheDocument();
    expect(screen.getByText('BBBB-2222')).toBeInTheDocument();
    expect(screen.getByText('CCCC-3333')).toBeInTheDocument();
    expect(container.querySelectorAll('[style]').length).toBe(0);
  });

  it('18. ADR-006 Item 6.1: gestione completa codici di recupero nel drawer (Elimina su attivo/usato, Modifica inline, Ripristina, Svuota tutti)', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    let currentPolicy: 'mark_struck_through' | 'delete_permanently' = 'mark_struck_through';
    let mockCodes = [
      { id: 'rc-active', code: 'AAAA-1111', used_at: null as string | null },
      { id: 'rc-used', code: 'BBBB-2222', used_at: '2026-12-20T10:00:00Z' as string | null },
    ];

    invokeMock.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'get_vault_status') {
        return makeStatus({
          unlocked: true,
          vault_id: 'v-1',
          entry_count: 2,
          recovery_code_used_policy: currentPolicy,
        });
      }
      if (cmd === 'list_folders') return SAMPLE_FOLDERS;
      if (cmd === 'list_entries_metadata') return SAMPLE_ENTRIES;
      if (cmd === 'get_live_totp_codes') return [];
      if (cmd === 'reveal_entry_secret') {
        return {
          id: 'entry-primary-1',
          password: 'Synthetic!Password1',
          notes: '',
          totp_uri: null,
          current_totp_code: null,
          totp_remaining_secs: null,
          custom_fields: [],
          password_history_count: 0,
          mfa_recovery_codes: mockCodes.map((c) => ({ ...c })),
        };
      }
      if (cmd === 'update_entry_recovery_code') {
        mockCodes = mockCodes.map((c) =>
          c.id === args?.codeId ? { ...c, code: String(args?.newCode ?? '') } : c,
        );
        return null;
      }
      if (cmd === 'restore_entry_recovery_code_unused') {
        mockCodes = mockCodes.map((c) => (c.id === args?.codeId ? { ...c, used_at: null } : c));
        return null;
      }
      if (cmd === 'delete_entry_recovery_code') {
        mockCodes = mockCodes.filter((c) => c.id !== args?.codeId);
        return null;
      }
      if (cmd === 'clear_entry_recovery_codes') {
        const count = mockCodes.length;
        mockCodes = [];
        return count;
      }
      if (cmd === 'set_recovery_code_used_policy') {
        currentPolicy = (args?.policy as typeof currentPolicy) ?? currentPolicy;
        return makeStatus({
          unlocked: true,
          vault_id: 'v-1',
          entry_count: 2,
          recovery_code_used_policy: currentPolicy,
        });
      }
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    const { container } = render(<App />);

    fireEvent.click(await screen.findByRole('option', { name: /GitHub Enterprise/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Mostra codici di recupero' }));
    expect(await screen.findByText('AAAA-1111')).toBeInTheDocument();

    const drawer = container.querySelector('.recovery-drawer') as HTMLElement;
    expect(drawer).not.toBeNull();

    // Elimina visibile su entrambi (attivo e usato) anche con policy mark_struck_through
    expect(within(drawer).getAllByRole('button', { name: 'Elimina' })).toHaveLength(2);

    // Verifica indipendenza da RecoveryCodeUsedPolicy (delete_permanently)
    fireEvent.change(screen.getByLabelText(/Policy codice usato/i), {
      target: { value: 'delete_permanently' },
    });
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('set_recovery_code_used_policy', {
        policy: 'delete_permanently',
      });
    });
    expect(within(drawer).getAllByRole('button', { name: 'Elimina' })).toHaveLength(2);

    // Modifica inline sul codice attivo
    const activeRow = within(drawer).getByText('AAAA-1111').closest('li') as HTMLElement;
    fireEvent.click(within(activeRow).getByRole('button', { name: 'Modifica' }));
    const editInput = within(drawer).getByLabelText('Modifica codice di recupero') as HTMLInputElement;
    expect(editInput.value).toBe('AAAA-1111');

    // Validazione non vuoto: Salva disabilitato se input vuoto
    fireEvent.change(editInput, { target: { value: '   ' } });
    expect(within(drawer).getByRole('button', { name: 'Salva' })).toBeDisabled();

    fireEvent.change(editInput, { target: { value: '1111 2222' } });
    fireEvent.click(within(drawer).getByRole('button', { name: 'Salva' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('update_entry_recovery_code', {
        entryId: 'entry-primary-1',
        codeId: 'rc-active',
        newCode: '1111 2222',
      });
    });
    expect(await within(drawer).findByText('1111 2222')).toBeInTheDocument();

    // Ripristina sul codice già marcato Usato
    const usedRow = within(drawer).getByText('BBBB-2222').closest('li') as HTMLElement;
    expect(within(usedRow).getByRole('button', { name: 'Elimina' })).toBeInTheDocument();
    fireEvent.click(within(usedRow).getByRole('button', { name: 'Ripristina' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('restore_entry_recovery_code_unused', {
        entryId: 'entry-primary-1',
        codeId: 'rc-used',
      });
    });

    // Elimina singolo codice con conferma esplicita
    const restoredRow = within(drawer).getByText('BBBB-2222').closest('li') as HTMLElement;
    fireEvent.click(within(restoredRow).getByRole('button', { name: 'Elimina' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('delete_entry_recovery_code', {
        entryId: 'entry-primary-1',
        codeId: 'rc-used',
      });
    });
    expect(confirmSpy).toHaveBeenCalled();

    // Svuota tutti con conferma esplicita
    fireEvent.click(within(drawer).getByRole('button', { name: 'Svuota tutti' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('clear_entry_recovery_codes', {
        entryId: 'entry-primary-1',
      });
    });
    expect(
      await within(drawer).findByText(/Nessun codice di recupero salvato per questa voce\./i),
    ).toBeInTheDocument();
    expect(container.querySelectorAll('[style]').length).toBe(0);
    confirmSpy.mockRestore();
  });
});
