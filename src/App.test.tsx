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

describe('AQ-Pass v1.1.0 Desktop UI (KeePass 2027 + CSP Strict)', () => {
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

  it('4. AuthenticatorView: decode QR offline, codici live TOTP, recovery codes + badge <= 2', async () => {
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
      if (cmd === 'check_autolock') {
        return { locked: false, reason: null, clipboard_cleared: false, clipboard_clear_failed: false };
      }
      return null;
    });

    const { container } = render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: /Authenticator \/ 2FA/i }));

    // Live TOTP code + low recovery code warning badge (<= 2)
    expect(await screen.findByText('123 456')).toBeInTheDocument();
    expect(screen.getByText(/Codici recupero quasi esauriti \(2\/4\)/i)).toBeInTheDocument();

    // 1-click copy live TOTP
    fireEvent.click(screen.getByRole('button', { name: 'Copia TOTP' }));
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith('copy_live_totp_to_clipboard', {
        entryId: 'entry-primary-1',
      });
    });

    // Open Add 2FA form & decode offline QR image
    fireEvent.click(screen.getByRole('button', { name: /\+ Nuovo account 2FA/i }));
    const fileInput = container.querySelector('#qr-image-input') as HTMLInputElement;
    const fakePng = new File([new Uint8Array([137, 80, 78, 71])], 'qr.png', { type: 'image/png' });
    Object.defineProperty(fakePng, 'arrayBuffer', {
      value: async () => new Uint8Array([137, 80, 78, 71]).buffer,
    });
    fireEvent.change(fileInput, { target: { files: [fakePng] } });

    expect(await screen.findByText(/QR decodificato offline: Cloudflare/i)).toBeInTheDocument();
    expect(container.querySelectorAll('[style]').length).toBe(0);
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
});
