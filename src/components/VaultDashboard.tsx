import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api/tauri';
import logoDark from '../assets/logo-dark.svg';
import logoLight from '../assets/logo-light.svg';
import type {
  AccountRecoveryCodeDto,
  EntryMetadata,
  EntrySource,
  LiveTotpCodeDto,
  QrMatrixDto,
  RecoveryCodeUsedPolicy,
  RevealedEntrySecret,
  SaveEntryInput,
  VaultFolder,
  VaultStatus,
} from '../types';
import { BackupRestoreView } from './BackupRestoreView';
import { ChromeImportView } from './ChromeImportView';
import { EntryEditorForm } from './EntryEditorForm';
import { ImportExportView } from './ImportExportView';
import { QrCodeSvg } from './QrCodeSvg';
import { CountdownBar } from './RevealCountdown';
import { formatProtectionBadge, SecurityMfaModal } from './SecurityMfaModal';
import { RecoveryCodesPreview } from './RecoveryCodesPreview';
import { parseRecoveryCodesText } from '../utils/recoveryCodes';

type DashboardTab = 'vault' | 'chrome' | 'import_export' | 'backup';

function normalizeTotpUri(raw: string, labelTitle: string, labelUser: string): string {
  const trimmed = raw.trim();
  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    return trimmed;
  }
  const cleanSecret = trimmed.replace(/\s+/g, '').toUpperCase();
  const issuer = encodeURIComponent(labelTitle.trim() || 'Account');
  const account = encodeURIComponent(labelUser.trim() || 'user');
  return `otpauth://totp/${issuer}:${account}?secret=${cleanSecret}&issuer=${issuer}`;
}

type ScopeFilter =
  | { kind: 'all' }
  | { kind: 'favorites' }
  | { kind: 'primary' }
  | { kind: 'folder'; folderId: string }
  | { kind: 'chrome_profile'; profileLabel: string };

interface VaultDashboardProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  status: VaultStatus;
  onStatusUpdated: (next: VaultStatus) => void;
  onLocked: (next: VaultStatus) => void;
}

function emptyEntryForm(defaultFolderId: string | null): SaveEntryInput {
  return {
    id: null,
    folder_id: defaultFolderId,
    title: '',
    username: '',
    password: '',
    urls: [''],
    notes: '',
    totp_uri: null,
    custom_fields: [],
    tags: [],
    favorite: false,
  };
}

function formatOriginBadge(source: EntrySource | undefined): string {
  if (!source || source.kind === 'primary') {
    return 'Vault';
  }
  return `Chrome — ${source.profile_label}`;
}

export const VaultDashboard: React.FC<VaultDashboardProps> = ({
  theme,
  onToggleTheme,
  status,
  onStatusUpdated,
  onLocked,
}) => {
  const [activeTab, setActiveTab] = useState<DashboardTab>('vault');
  const [folders, setFolders] = useState<VaultFolder[]>([]);
  const [entries, setEntries] = useState<EntryMetadata[]>([]);
  const [scope, setScope] = useState<ScopeFilter>({ kind: 'all' });
  const [searchQuery, setSearchQuery] = useState('');

  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<RevealedEntrySecret | null>(null);
  const [showEntryQr, setShowEntryQr] = useState(false);
  const [entryQrMatrix, setEntryQrMatrix] = useState<QrMatrixDto | null>(null);
  const [editingForm, setEditingForm] = useState<SaveEntryInput | null>(null);
  const [initialFormSnapshot, setInitialFormSnapshot] = useState<string>('');
  const [pendingRecoveryCodes, setPendingRecoveryCodes] = useState<string>('');

  const [liveTotpCodes, setLiveTotpCodes] = useState<LiveTotpCodeDto[]>([]);
  const [recoveryCodesOpen, setRecoveryCodesOpen] = useState(false);
  const [entryRecoveryCodes, setEntryRecoveryCodes] = useState<AccountRecoveryCodeDto[]>([]);
  const [quickRecoveryText, setQuickRecoveryText] = useState('');
  const [editingRecoveryCodeId, setEditingRecoveryCodeId] = useState<string | null>(null);
  const [editingRecoveryCodeValue, setEditingRecoveryCodeValue] = useState('');

  const parsedQuickRecoveryCodes = useMemo(
    () => parseRecoveryCodesText(quickRecoveryText),
    [quickRecoveryText],
  );

  const [newFolderName, setNewFolderName] = useState('');
  const [showSecurityModal, setShowSecurityModal] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isDirty = useMemo(() => {
    if (!editingForm) return false;
    return (
      JSON.stringify(editingForm) !== initialFormSnapshot ||
      pendingRecoveryCodes.trim().length > 0
    );
  }, [editingForm, initialFormSnapshot, pendingRecoveryCodes]);

  const clearEntryQr = useCallback(() => {
    setShowEntryQr(false);
    setEntryQrMatrix(null);
  }, []);

  useEffect(() => {
    clearEntryQr();
    setEditingRecoveryCodeId(null);
    setEditingRecoveryCodeValue('');
  }, [selectedEntryId, activeTab, clearEntryQr]);

  useEffect(() => {
    if (!showEntryQr) return;
    const autoHideTimer = window.setTimeout(() => {
      clearEntryQr();
    }, 60_000);
    return () => window.clearTimeout(autoHideTimer);
  }, [showEntryQr, clearEntryQr]);

  const refreshData = useCallback(async () => {
    try {
      const [nextFolders, nextEntries, nextStatus] = await Promise.all([
        api.listFolders(),
        api.listEntriesMetadata(),
        api.getVaultStatus(),
      ]);
      setFolders(nextFolders);
      setEntries(nextEntries);
      onStatusUpdated(nextStatus);
    } catch (err) {
      setError(String(err));
    }
  }, [onStatusUpdated]);

  useEffect(() => {
    void refreshData();
  }, [refreshData]);

  // Throttled activity ping (CRIT-01) & periodic autolock check
  useEffect(() => {
    const onUserActivity = () => {
      void api.touchActivityThrottled();
    };
    window.addEventListener('pointerdown', onUserActivity);
    window.addEventListener('keydown', onUserActivity);

    const timer = window.setInterval(() => {
      api
        .checkAutolock()
        .then((res) => {
          if (res.locked) {
            clearEntryQr();
            setRevealedSecret(null);
            onLocked({
              ...status,
              unlocked: false,
              last_lock_reason: res.reason ?? 'idle_timeout',
              lock_reason: res.reason ?? 'idle_timeout',
              clipboard_clear_failed: res.clipboard_clear_failed || status.clipboard_clear_failed,
            });
          } else if (res.clipboard_clear_failed && !status.clipboard_clear_failed) {
            onStatusUpdated({
              ...status,
              clipboard_clear_failed: true,
            });
          }
        })
        .catch(() => undefined);
    }, 5000);

    return () => {
      window.removeEventListener('pointerdown', onUserActivity);
      window.removeEventListener('keydown', onUserActivity);
      window.clearInterval(timer);
    };
  }, [clearEntryQr, onLocked, onStatusUpdated, status]);

  const chromeProfiles = useMemo(() => {
    const counts = new Map<string, number>();
    for (const entry of entries) {
      if (entry.source_namespace && entry.source_namespace.kind === 'chrome_profile') {
        const label = entry.source_namespace.profile_label;
        counts.set(label, (counts.get(label) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [entries]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((entry) => {
      // If user is typing in global search, search across ALL namespaces & folders
      if (!q) {
        if (scope.kind === 'favorites' && !entry.favorite) return false;
        if (
          scope.kind === 'primary' &&
          entry.source_namespace &&
          entry.source_namespace.kind !== 'primary'
        ) {
          return false;
        }
        if (scope.kind === 'folder' && entry.folder_id !== scope.folderId) return false;
        if (scope.kind === 'chrome_profile') {
          if (
            !entry.source_namespace ||
            entry.source_namespace.kind !== 'chrome_profile' ||
            entry.source_namespace.profile_label !== scope.profileLabel
          ) {
            return false;
          }
        }
      } else {
        const haystack = [
          entry.title,
          entry.username,
          ...entry.urls,
          ...entry.tags,
          formatOriginBadge(entry.source_namespace),
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [entries, scope, searchQuery]);

  const selectedEntry = useMemo(
    () => entries.find((e) => e.id === selectedEntryId) ?? null,
    [entries, selectedEntryId],
  );

  const confirmDiscardIfDirty = (): boolean => {
    if (!isDirty) return true;
    return window.confirm('Ci sono modifiche non salvate nel modulo. Vuoi scartarle?');
  };

  const handleTabChange = (nextTab: DashboardTab) => {
    if (nextTab === activeTab) return;
    if (!confirmDiscardIfDirty()) return;
    // MED-07: clear in-memory editingForm & revealed secrets when switching tabs
    setEditingForm(null);
    setInitialFormSnapshot('');
    setPendingRecoveryCodes('');
    setRevealedSecret(null);
    clearEntryQr();
    setRecoveryCodesOpen(false);
    setEntryRecoveryCodes([]);
    setQuickRecoveryText('');
    setError(null);
    setActiveTab(nextTab);
  };

  const handleSelectEntry = (entryId: string) => {
    if (entryId === selectedEntryId && !editingForm) return;
    if (!confirmDiscardIfDirty()) return;
    setEditingForm(null);
    setInitialFormSnapshot('');
    setPendingRecoveryCodes('');
    setRevealedSecret(null);
    clearEntryQr();
    setRecoveryCodesOpen(false);
    setEntryRecoveryCodes([]);
    setQuickRecoveryText('');
    setSelectedEntryId(entryId);
    setError(null);
  };

  const handleNewEntry = () => {
    if (!confirmDiscardIfDirty()) return;
    const defaultFolder = scope.kind === 'folder' ? scope.folderId : null;
    const fresh = emptyEntryForm(defaultFolder);
    setActiveTab('vault');
    setRevealedSecret(null);
    clearEntryQr();
    setRecoveryCodesOpen(false);
    setEntryRecoveryCodes([]);
    setQuickRecoveryText('');
    setPendingRecoveryCodes('');
    setEditingForm(fresh);
    setInitialFormSnapshot(JSON.stringify(fresh));
    setError(null);
  };

  const handleRevealForView = async (entryId: string) => {
    setError(null);
    setBusy(true);
    try {
      // MED-07: includeSensitiveEdit = false hides totp_uri and protected custom fields
      const secret = await api.revealEntrySecret(entryId, false);
      setRevealedSecret(secret);
      setEntryRecoveryCodes(secret.mfa_recovery_codes);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStartEdit = async (entry: EntryMetadata) => {
    setError(null);
    setBusy(true);
    try {
      // MED-07: includeSensitiveEdit = true ONLY when explicitly entering edit mode
      const secret = await api.revealEntrySecret(entry.id, true);
      const form: SaveEntryInput = {
        id: entry.id,
        folder_id: entry.folder_id,
        title: entry.title,
        username: entry.username,
        password: secret.password,
        urls: entry.urls.length > 0 ? [...entry.urls] : [''],
        notes: secret.notes,
        totp_uri: secret.totp_uri,
        custom_fields: secret.custom_fields.map((cf) => ({ ...cf })),
        tags: [...entry.tags],
        favorite: entry.favorite,
      };
      setRevealedSecret(null);
      clearEntryQr();
      setRecoveryCodesOpen(false);
      setEntryRecoveryCodes([]);
      setQuickRecoveryText('');
      setPendingRecoveryCodes('');
      setEditingForm(form);
      setInitialFormSnapshot(JSON.stringify(form));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingForm) return;
    setError(null);
    setBusy(true);
    try {
      const normalizedTotp = editingForm.totp_uri?.trim()
        ? normalizeTotpUri(editingForm.totp_uri, editingForm.title, editingForm.username)
        : null;
      const cleanedInput: SaveEntryInput = {
        ...editingForm,
        urls: editingForm.urls.map((u) => u.trim()).filter(Boolean),
        totp_uri: normalizedTotp,
      };
      const saved = await api.saveEntry(cleanedInput);
      const pendingCodes = parseRecoveryCodesText(pendingRecoveryCodes);
      if (pendingCodes.length > 0) {
        await api.addEntryRecoveryCodes(saved.id, pendingCodes);
      }
      setEditingForm(null);
      setInitialFormSnapshot('');
      setPendingRecoveryCodes('');
      setRevealedSecret(null);
      clearEntryQr();
      setRecoveryCodesOpen(false);
      setEntryRecoveryCodes([]);
      setSelectedEntryId(saved.id);
      setNotice(`Voce "${saved.title}" salvata in modo atomico.`);
      await refreshData();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  // Live TOTP polling ONLY while viewing an entry that has TOTP configured (ADR-003 §2.2)
  const selectedHasTotp = Boolean(
    activeTab === 'vault' && !editingForm && selectedEntry?.has_totp,
  );
  useEffect(() => {
    if (!selectedHasTotp) {
      setLiveTotpCodes([]);
      return;
    }
    let cancelled = false;
    const poll = async () => {
      try {
        const codes = await api.getLiveTotpCodes();
        if (!cancelled) {
          setLiveTotpCodes(Array.isArray(codes) ? codes : []);
        }
      } catch {
        // Ignore transient poll errors on lock
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [selectedHasTotp, selectedEntryId]);

  const selectedLiveTotp = useMemo(() => {
    if (!selectedEntry || !Array.isArray(liveTotpCodes)) return null;
    return liveTotpCodes.find((c) => c.entry_id === selectedEntry.id) ?? null;
  }, [liveTotpCodes, selectedEntry]);

  const handleCopyLiveTotp = async (entry: EntryMetadata) => {
    setError(null);
    try {
      const res = await api.copyLiveTotpToClipboard(entry.id);
      setNotice(
        `Codice TOTP "${entry.title}" copiato (escluso da Win+V). Azzeramento automatico tra ${res.clear_after_secs}s.`,
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const reloadRecoveryDrawer = async (entryId: string) => {
    const secret = await api.revealEntrySecret(entryId, false);
    setEntryRecoveryCodes(secret.mfa_recovery_codes);
    await refreshData();
  };

  const handleToggleRecoveryCodes = async (entryId: string) => {
    if (recoveryCodesOpen) {
      setRecoveryCodesOpen(false);
      setEntryRecoveryCodes([]);
      setEditingRecoveryCodeId(null);
      setEditingRecoveryCodeValue('');
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const secret = await api.revealEntrySecret(entryId, false);
      setEntryRecoveryCodes(secret.mfa_recovery_codes);
      setRecoveryCodesOpen(true);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleAddQuickRecoveryCodes = async (entryId: string) => {
    const lines = parsedQuickRecoveryCodes;
    if (lines.length === 0) return;
    setError(null);
    setBusy(true);
    try {
      await api.addEntryRecoveryCodes(entryId, lines);
      setQuickRecoveryText('');
      await reloadRecoveryDrawer(entryId);
      setRecoveryCodesOpen(true);
      setNotice(
        lines.length === 1
          ? 'Aggiunto 1 codice di recupero alla voce.'
          : `Aggiunti ${lines.length} codici di recupero alla voce.`,
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleMarkRecoveryCodeUsed = async (entryId: string, codeId: string) => {
    const deleteMode = status.recovery_code_used_policy === 'delete_permanently';
    if (deleteMode) {
      const confirmed = window.confirm(
        'La policy attiva prevede l\'eliminazione definitiva dei codici usati. Procedere?',
      );
      if (!confirmed) return;
    }
    setError(null);
    setBusy(true);
    try {
      await api.markEntryRecoveryCodeUsed(entryId, codeId);
      if (editingRecoveryCodeId === codeId) {
        setEditingRecoveryCodeId(null);
        setEditingRecoveryCodeValue('');
      }
      await reloadRecoveryDrawer(entryId);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteRecoveryCode = async (entryId: string, codeId: string) => {
    const confirmed = window.confirm(
      'Eliminare definitivamente questo codice di recupero dalla voce?',
    );
    if (!confirmed) return;
    setError(null);
    setBusy(true);
    try {
      await api.deleteEntryRecoveryCode(entryId, codeId);
      if (editingRecoveryCodeId === codeId) {
        setEditingRecoveryCodeId(null);
        setEditingRecoveryCodeValue('');
      }
      await reloadRecoveryDrawer(entryId);
      setNotice('Codice di recupero eliminato.');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStartEditRecoveryCode = (rc: AccountRecoveryCodeDto) => {
    setError(null);
    setEditingRecoveryCodeId(rc.id);
    setEditingRecoveryCodeValue(rc.code);
  };

  const handleCancelEditRecoveryCode = () => {
    setEditingRecoveryCodeId(null);
    setEditingRecoveryCodeValue('');
  };

  const handleSaveEditRecoveryCode = async (entryId: string, codeId: string) => {
    const trimmed = editingRecoveryCodeValue.trim();
    if (!trimmed) {
      setError('Il codice di recupero non può essere vuoto.');
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await api.updateEntryRecoveryCode(entryId, codeId, trimmed);
      setEditingRecoveryCodeId(null);
      setEditingRecoveryCodeValue('');
      await reloadRecoveryDrawer(entryId);
      setNotice('Codice di recupero aggiornato.');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreRecoveryCodeUnused = async (entryId: string, codeId: string) => {
    setError(null);
    setBusy(true);
    try {
      await api.restoreEntryRecoveryCodeUnused(entryId, codeId);
      await reloadRecoveryDrawer(entryId);
      setNotice('Codice di recupero ripristinato come attivo.');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleClearRecoveryCodes = async (entryId: string) => {
    const confirmed = window.confirm(
      'Eliminare tutti i codici di recupero salvati per questa voce? L’operazione non è reversibile.',
    );
    if (!confirmed) return;
    setError(null);
    setBusy(true);
    try {
      const removedCount = await api.clearEntryRecoveryCodes(entryId);
      setEditingRecoveryCodeId(null);
      setEditingRecoveryCodeValue('');
      await reloadRecoveryDrawer(entryId);
      setNotice(
        removedCount === 1
          ? 'Rimosso 1 codice di recupero dalla voce.'
          : `Rimossi ${removedCount} codici di recupero dalla voce.`,
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRecoveryPolicyChange = async (nextPolicy: RecoveryCodeUsedPolicy) => {
    setError(null);
    setBusy(true);
    try {
      const updated = await api.setRecoveryCodeUsedPolicy(nextPolicy);
      onStatusUpdated(updated);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteEntry = async (entry: EntryMetadata) => {
    const confirmed = window.confirm(
      `Eliminare definitivamente la voce "${entry.title}" dal vault cifrato?`,
    );
    if (!confirmed) return;
    setError(null);
    setBusy(true);
    try {
      await api.deleteEntry(entry.id);
      if (selectedEntryId === entry.id) {
        setSelectedEntryId(null);
      }
      setRevealedSecret(null);
      clearEntryQr();
      setEditingForm(null);
      setNotice(`Voce "${entry.title}" eliminata.`);
      await refreshData();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyField = async (entryId: string, field: string, label: string) => {
    setError(null);
    try {
      const res = await api.copyEntrySecretToClipboard(entryId, field);
      setNotice(
        `${label} copiato negli appunti protetti (Win+V safe, auto-cancellazione in ${res.clear_after_secs}s).`,
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const handlePromoteChromeEntry = async (entry: EntryMetadata) => {
    setError(null);
    setBusy(true);
    try {
      const promoted = await api.promoteChromeEntryToPrimary(entry.id);
      setNotice(`"${promoted.title}" promossa nel Vault principale.`);
      await refreshData();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCreateSidebarFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newFolderName.trim();
    if (!trimmed) return;
    setError(null);
    setBusy(true);
    try {
      const created = await api.createFolder(trimmed, null);
      setFolders((prev) => [...prev, created]);
      setNewFolderName('');
      setNotice(`Cartella "${created.name}" creata.`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteFolder = async (folder: VaultFolder) => {
    const confirmed = window.confirm(
      `Eliminare la cartella "${folder.name}"? Le voci al suo interno resteranno nel vault senza cartella.`,
    );
    if (!confirmed) return;
    setError(null);
    setBusy(true);
    try {
      await api.deleteFolder(folder.id);
      if (scope.kind === 'folder' && scope.folderId === folder.id) {
        setScope({ kind: 'all' });
      }
      await refreshData();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleEntryQr = async (entryId: string) => {
    if (showEntryQr) {
      clearEntryQr();
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const secret = await api.revealEntrySecret(entryId, true);
      if (!secret.totp_qr_matrix) {
        setError('QR Code TOTP non disponibile per questa voce.');
        return;
      }
      setEntryQrMatrix(secret.totp_qr_matrix);
      setShowEntryQr(true);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLock = async () => {
    setEditingForm(null);
    setRevealedSecret(null);
    clearEntryQr();
    try {
      const locked = await api.lockVault();
      onLocked(locked);
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-block">
          <img
            src={theme === 'dark' ? logoDark : logoLight}
            alt="AQ-Pass"
            className="brand-logo"
          />
          <span className="offline-badge">100% Offline</span>
          <span
            className={`pill ${
              status.has_totp_policy && status.mfa_protection_level === null ? 'pill-warn' : ''
            }`}
            title="Livello protezione reale dello store MFA"
          >
            {status.has_totp_policy
              ? `MFA: ${formatProtectionBadge(status.mfa_protection_level, status.has_totp_policy)}`
              : 'MFA: Disattivata'}
          </span>
        </div>

        <div className="topbar-actions">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setShowSecurityModal(true)}
          >
            Sicurezza &amp; MFA
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onToggleTheme}>
            Tema: {theme === 'dark' ? 'Scuro' : 'Chiaro'}
          </button>
          <button type="button" className="btn btn-danger btn-sm" onClick={() => void handleLock()}>
            Blocca Vault
          </button>
        </div>
      </header>

      {(notice || error) && (
        <div className="toast-bar">
          {notice && (
            <div className="banner banner-ok" role="status">
              <span>{notice}</span>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setNotice(null)}
                aria-label="Chiudi notifica"
              >
                ×
              </button>
            </div>
          )}
          {error && (
            <div className="banner banner-error" role="alert">
              <span>{error}</span>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setError(null)}
                aria-label="Chiudi errore"
              >
                ×
              </button>
            </div>
          )}
        </div>
      )}

      <div className="workspace-layout">
        {/* Column 1: Sidebar Navigation, Folders & Chrome Profiles */}
        <aside className="sidebar" aria-label="Navigazione Vault">
          <div className="sidebar-section">
            <button type="button" className="btn btn-primary btn-block" onClick={handleNewEntry}>
              + Nuova Voce
            </button>
          </div>

          <nav className="sidebar-nav" aria-label="Sezioni principali">
            <button
              type="button"
              className={`nav-item ${activeTab === 'vault' && scope.kind === 'all' ? 'nav-item-active' : ''}`}
              onClick={() => {
                handleTabChange('vault');
                setScope({ kind: 'all' });
              }}
            >
              <span>Tutte le voci</span>
              <span className="nav-count">{entries.length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${activeTab === 'vault' && scope.kind === 'primary' ? 'nav-item-active' : ''}`}
              onClick={() => {
                handleTabChange('vault');
                setScope({ kind: 'primary' });
              }}
            >
              <span>Vault Principale</span>
              <span className="nav-count">
                {
                  entries.filter(
                    (e) => !e.source_namespace || e.source_namespace.kind === 'primary',
                  ).length
                }
              </span>
            </button>
            <button
              type="button"
              className={`nav-item ${activeTab === 'vault' && scope.kind === 'favorites' ? 'nav-item-active' : ''}`}
              onClick={() => {
                handleTabChange('vault');
                setScope({ kind: 'favorites' });
              }}
            >
              <span>Preferite</span>
              <span className="nav-count">{entries.filter((e) => e.favorite).length}</span>
            </button>
            <button
              type="button"
              className={`nav-item ${activeTab === 'chrome' ? 'nav-item-active' : ''}`}
              onClick={() => handleTabChange('chrome')}
            >
              <span>Importa da Chrome</span>
            </button>
            <button
              type="button"
              className={`nav-item ${activeTab === 'import_export' ? 'nav-item-active' : ''}`}
              onClick={() => handleTabChange('import_export')}
            >
              <span>Import / Export</span>
            </button>
            <button
              type="button"
              className={`nav-item ${activeTab === 'backup' ? 'nav-item-active' : ''}`}
              onClick={() => handleTabChange('backup')}
            >
              <span>Backup &amp; Restore</span>
            </button>
          </nav>

          <div className="sidebar-section">
            <h3 className="sidebar-heading">Cartelle</h3>
            <ul className="folder-list">
              {folders.map((folder) => (
                <li key={folder.id} className="folder-item-row">
                  <button
                    type="button"
                    className={`nav-item ${
                      activeTab === 'vault' &&
                      scope.kind === 'folder' &&
                      scope.folderId === folder.id
                        ? 'nav-item-active'
                        : ''
                    }`}
                    onClick={() => {
                      handleTabChange('vault');
                      setScope({ kind: 'folder', folderId: folder.id });
                    }}
                  >
                    <span>{folder.name}</span>
                    <span className="nav-count">
                      {entries.filter((e) => e.folder_id === folder.id).length}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-icon"
                    title={`Elimina cartella ${folder.name}`}
                    aria-label={`Elimina cartella ${folder.name}`}
                    onClick={() => void handleDeleteFolder(folder)}
                  >
                    ×
                  </button>
                </li>
              ))}
            </ul>
            <form className="folder-create-form" onSubmit={(e) => void handleCreateSidebarFolder(e)}>
              <input
                type="text"
                className="text-input text-input-sm"
                value={newFolderName}
                onChange={(e) => setNewFolderName(e.target.value)}
                placeholder="Nuova cartella..."
                autoComplete="off"
                spellCheck={false}
              />
              <button
                type="submit"
                className="btn btn-secondary btn-sm"
                disabled={busy || !newFolderName.trim()}
              >
                +
              </button>
            </form>
          </div>

          {chromeProfiles.length > 0 && (
            <div className="sidebar-section">
              <h3 className="sidebar-heading">Profili Chrome</h3>
              <ul className="folder-list">
                {chromeProfiles.map(([profileLabel, count]) => (
                  <li key={profileLabel}>
                    <button
                      type="button"
                      className={`nav-item ${
                        activeTab === 'vault' &&
                        scope.kind === 'chrome_profile' &&
                        scope.profileLabel === profileLabel
                          ? 'nav-item-active'
                          : ''
                      }`}
                      onClick={() => {
                        handleTabChange('vault');
                        setScope({ kind: 'chrome_profile', profileLabel });
                      }}
                    >
                      <span className="truncate-text">Chrome — {profileLabel}</span>
                      <span className="nav-count">{count}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </aside>

        {/* Main Content Area */}
        {activeTab === 'vault' ? (
          <div className="vault-columns">
            {/* Column 2: Instant Search & Entry List (Zero-Secret) */}
            <section className="entry-list-pane" aria-label="Elenco voci">
              <div className="search-box">
                <input
                  type="search"
                  className="text-input"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Cerca in tutto il vault (titolo, utente, URL, Chrome)..."
                  aria-label="Cerca credenziali nel vault"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>

              <div className="entry-list" role="listbox" aria-label="Credenziali filtrate">
                {filteredEntries.length === 0 ? (
                  <div className="empty-state">
                    Nessuna voce trovata. Crea una nuova credenziale o modifica il filtro.
                  </div>
                ) : (
                  filteredEntries.map((entry) => {
                    const isChrome =
                      entry.source_namespace && entry.source_namespace.kind === 'chrome_profile';
                    const isSelected = entry.id === selectedEntryId;
                    const lowCodes =
                      entry.recovery_codes_total > 0 && entry.recovery_codes_remaining <= 2;

                    return (
                      <button
                        key={entry.id}
                        type="button"
                        role="option"
                        aria-selected={isSelected}
                        className={`entry-row ${isSelected ? 'entry-row-active' : ''}`}
                        onClick={() => handleSelectEntry(entry.id)}
                      >
                        <div className="entry-row-top">
                          <strong className="entry-title">
                            {entry.favorite ? '★ ' : ''}
                            {entry.title}
                          </strong>
                          <span className={`badge ${isChrome ? 'badge-chrome' : 'badge-vault'}`}>
                            {formatOriginBadge(entry.source_namespace)}
                          </span>
                        </div>
                        <div className="entry-row-sub">
                          <span className="muted-text truncate-text">
                            {entry.username || 'Nessuno username'}
                          </span>
                          <div className="entry-row-badges">
                            {entry.has_totp && <span className="badge badge-ok">2FA</span>}
                            {lowCodes && (
                              <span className="badge badge-danger">
                                {entry.recovery_codes_remaining} cod.
                              </span>
                            )}
                          </div>
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </section>

            {/* Column 3: Detail View or Entry Editor */}
            <main className="detail-pane" aria-label="Dettaglio o modifica voce">
              {editingForm ? (
                <EntryEditorForm
                  key={editingForm.id ?? 'new'}
                  form={editingForm}
                  folders={folders}
                  busy={busy}
                  pendingRecoveryCodes={pendingRecoveryCodes}
                  onPendingRecoveryCodesChange={setPendingRecoveryCodes}
                  onChange={setEditingForm}
                  onFolderCreated={(created) => setFolders((prev) => [...prev, created])}
                  onSave={(e) => void handleSaveEntry(e)}
                  onCancel={() => {
                    if (!confirmDiscardIfDirty()) return;
                    setEditingForm(null);
                    setInitialFormSnapshot('');
                    setPendingRecoveryCodes('');
                  }}
                />
              ) : selectedEntry ? (
                <div className="detail-card stack-md">
                  <div className="detail-header">
                    <div>
                      <div className="actions-row">
                        <h2>{selectedEntry.title}</h2>
                        <span
                          className={`badge ${
                            selectedEntry.source_namespace?.kind === 'chrome_profile'
                              ? 'badge-chrome'
                              : 'badge-vault'
                          }`}
                        >
                          {formatOriginBadge(selectedEntry.source_namespace)}
                        </span>
                      </div>
                      <span className="muted-text">
                        Aggiornata il {new Date(selectedEntry.updated_at).toLocaleString('it-IT')}
                      </span>
                    </div>

                    <div className="actions-row">
                      {selectedEntry.source_namespace?.kind === 'chrome_profile' && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => void handlePromoteChromeEntry(selectedEntry)}
                          disabled={busy}
                        >
                          Promuovi nel Vault principale
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleStartEdit(selectedEntry)}
                        disabled={busy}
                      >
                        Modifica
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => void handleDeleteEntry(selectedEntry)}
                        disabled={busy}
                      >
                        Elimina
                      </button>
                    </div>
                  </div>

                  <div className="detail-field-row">
                    <div>
                      <span className="field-label">Username / Email</span>
                      <div className="detail-value">{selectedEntry.username || '—'}</div>
                    </div>
                    {selectedEntry.username && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() =>
                          void handleCopyField(selectedEntry.id, 'username', 'Username')
                        }
                      >
                        Copia Username
                      </button>
                    )}
                  </div>

                  <div className="detail-field-row">
                    <div>
                      <span className="field-label">Password</span>
                      <div className="detail-value mono-input">
                        {revealedSecret && revealedSecret.id === selectedEntry.id
                          ? revealedSecret.password || '—'
                          : '••••••••••••••••'}
                      </div>
                    </div>
                    <div className="actions-row">
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() =>
                          void handleCopyField(selectedEntry.id, 'password', 'Password')
                        }
                      >
                        Copia Password
                      </button>
                      {revealedSecret && revealedSecret.id === selectedEntry.id ? (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => {
                            setRevealedSecret(null);
                            clearEntryQr();
                          }}
                        >
                          Nascondi Segreti
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => void handleRevealForView(selectedEntry.id)}
                          disabled={busy}
                        >
                          Mostra Segreti
                        </button>
                      )}
                    </div>
                  </div>

                  <section
                    className="mfa-entry-section stack-sm"
                    aria-label="Autenticazione 2FA / MFA e Codici di recupero"
                  >
                    <div className="actions-row-between">
                      <h3>Autenticazione 2FA / MFA &amp; Codici di recupero</h3>
                      <span className="badge badge-muted">
                        Codici recupero: {selectedEntry.recovery_codes_remaining}/
                        {selectedEntry.recovery_codes_total}
                      </span>
                    </div>

                    {selectedEntry.has_totp ? (
                      <div className="totp-live-box stack-xs">
                        <div className="actions-row-between">
                          <div className="stack-xs">
                            <span className="field-label">Codice TOTP 2FA Live</span>
                            {selectedLiveTotp ? (
                              <span
                                className="totp-digits"
                                aria-label={`Codice TOTP ${selectedEntry.title}`}
                              >
                                {selectedLiveTotp.code.slice(0, 3)}{' '}
                                {selectedLiveTotp.code.slice(3)}
                              </span>
                            ) : revealedSecret &&
                              revealedSecret.id === selectedEntry.id &&
                              revealedSecret.current_totp_code ? (
                              <span
                                className="totp-digits"
                                aria-label={`Codice TOTP ${selectedEntry.title}`}
                              >
                                {revealedSecret.current_totp_code.slice(0, 3)}{' '}
                                {revealedSecret.current_totp_code.slice(3)}
                              </span>
                            ) : (
                              <span className="muted-text">Generazione codice live...</span>
                            )}
                          </div>
                          <div className="actions-row">
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleCopyLiveTotp(selectedEntry)}
                              disabled={busy}
                            >
                              Copia TOTP
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleToggleEntryQr(selectedEntry.id)}
                              disabled={busy}
                            >
                              {showEntryQr ? 'Nascondi QR Code' : 'Mostra QR Code'}
                            </button>
                          </div>
                        </div>
                        <CountdownBar
                          remaining={
                            selectedLiveTotp?.remaining_secs ??
                            revealedSecret?.totp_remaining_secs ??
                            30
                          }
                          total={selectedLiveTotp?.period ?? 30}
                          ariaLabel="Tempo residuo codice TOTP"
                        />
                        {showEntryQr && entryQrMatrix && (
                          <div className="stack-xs">
                            <QrCodeSvg
                              matrix={entryQrMatrix}
                              label={`QR Code 2FA per ${selectedEntry.title}`}
                            />
                            <p className="muted-text">
                              Inquadra con un nuovo smartphone per trasferire il 2FA
                            </p>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="muted-text">
                        Nessun TOTP configurato per questa voce. Clicca Modifica per importare un
                        QR offline o inserire il segreto Base32.
                      </p>
                    )}

                    {selectedEntry.recovery_codes_total > 0 &&
                      selectedEntry.recovery_codes_remaining <= 2 && (
                        <div className="banner banner-warn" role="status">
                          <span className="badge badge-danger" role="status">
                            Attenzione: solo {selectedEntry.recovery_codes_remaining} codici di
                            recupero rimasti!
                          </span>
                        </div>
                      )}

                    <div className="actions-row-between">
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleToggleRecoveryCodes(selectedEntry.id)}
                        disabled={busy}
                      >
                        {recoveryCodesOpen
                          ? 'Nascondi codici di recupero'
                          : 'Mostra codici di recupero'}
                      </button>

                      <div className="input-row">
                        <label htmlFor="recovery-policy-select" className="field-label">
                          Policy codice usato
                        </label>
                        <select
                          id="recovery-policy-select"
                          className="select-input"
                          value={
                            status.recovery_code_used_policy === 'delete_permanently'
                              ? 'delete_permanently'
                              : 'mark_struck_through'
                          }
                          onChange={(e) =>
                            void handleRecoveryPolicyChange(
                              e.target.value as RecoveryCodeUsedPolicy,
                            )
                          }
                          disabled={busy}
                        >
                          <option value="mark_struck_through">Segna come usato (barrato)</option>
                          <option value="delete_permanently">Elimina definitivamente</option>
                        </select>
                      </div>
                    </div>

                    {recoveryCodesOpen && (
                      <div className="recovery-drawer stack-sm">
                        {entryRecoveryCodes.length === 0 ? (
                          <p className="muted-text">
                            Nessun codice di recupero salvato per questa voce.
                          </p>
                        ) : (
                          <>
                            <div className="recovery-drawer-header">
                              <span className="field-label">
                                Codici salvati ({entryRecoveryCodes.length})
                              </span>
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                onClick={() => void handleClearRecoveryCodes(selectedEntry.id)}
                                disabled={busy}
                              >
                                Svuota tutti
                              </button>
                            </div>
                            <ul className="recovery-list">
                              {entryRecoveryCodes.map((rc) => (
                                <li
                                  key={rc.id}
                                  className={`recovery-row ${rc.used_at ? 'recovery-used' : ''}`}
                                >
                                  {editingRecoveryCodeId === rc.id ? (
                                    <div className="recovery-edit-row">
                                      <input
                                        type="text"
                                        className="text-input mono-input recovery-edit-input"
                                        aria-label="Modifica codice di recupero"
                                        value={editingRecoveryCodeValue}
                                        onChange={(e) =>
                                          setEditingRecoveryCodeValue(e.target.value)
                                        }
                                        autoComplete="off"
                                        spellCheck={false}
                                        disabled={busy}
                                      />
                                      <div className="recovery-row-actions">
                                        <button
                                          type="button"
                                          className="btn btn-primary btn-sm"
                                          onClick={() =>
                                            void handleSaveEditRecoveryCode(
                                              selectedEntry.id,
                                              rc.id,
                                            )
                                          }
                                          disabled={busy || !editingRecoveryCodeValue.trim()}
                                        >
                                          Salva
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn-ghost btn-sm"
                                          onClick={handleCancelEditRecoveryCode}
                                          disabled={busy}
                                        >
                                          Annulla
                                        </button>
                                      </div>
                                    </div>
                                  ) : (
                                    <>
                                      <div className="recovery-code-cell">
                                        <code className="mono-cell">{rc.code}</code>
                                        {rc.used_at && (
                                          <span className="badge badge-muted">Usato</span>
                                        )}
                                      </div>
                                      <div className="recovery-row-actions">
                                        {rc.used_at ? (
                                          <button
                                            type="button"
                                            className="btn btn-ghost btn-sm"
                                            onClick={() =>
                                              void handleRestoreRecoveryCodeUnused(
                                                selectedEntry.id,
                                                rc.id,
                                              )
                                            }
                                            disabled={busy}
                                          >
                                            Ripristina
                                          </button>
                                        ) : (
                                          <button
                                            type="button"
                                            className="btn btn-ghost btn-sm"
                                            onClick={() =>
                                              void handleMarkRecoveryCodeUsed(
                                                selectedEntry.id,
                                                rc.id,
                                              )
                                            }
                                            disabled={busy}
                                          >
                                            {status.recovery_code_used_policy ===
                                            'delete_permanently'
                                              ? 'Usa ed elimina'
                                              : 'Segna usato'}
                                          </button>
                                        )}
                                        <button
                                          type="button"
                                          className="btn btn-ghost btn-sm"
                                          onClick={() => handleStartEditRecoveryCode(rc)}
                                          disabled={busy}
                                        >
                                          Modifica
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn-danger btn-sm"
                                          onClick={() =>
                                            void handleDeleteRecoveryCode(
                                              selectedEntry.id,
                                              rc.id,
                                            )
                                          }
                                          disabled={busy}
                                        >
                                          Elimina
                                        </button>
                                      </div>
                                    </>
                                  )}
                                </li>
                              ))}
                            </ul>
                          </>
                        )}

                        <div className="field-group">
                          <label htmlFor="quick-recovery-codes" className="field-label">
                            Aggiungi codici di recupero (uno per riga)
                          </label>
                          <textarea
                            id="quick-recovery-codes"
                            className="textarea-input mono-input"
                            rows={2}
                            value={quickRecoveryText}
                            onChange={(e) => setQuickRecoveryText(e.target.value)}
                            placeholder="XXXX-1111&#10;YYYY-2222"
                            autoComplete="off"
                            spellCheck={false}
                            disabled={busy}
                          />
                          <RecoveryCodesPreview codes={parsedQuickRecoveryCodes} />
                          <div className="actions-row">
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleAddQuickRecoveryCodes(selectedEntry.id)}
                              disabled={busy || parsedQuickRecoveryCodes.length === 0}
                            >
                              Aggiungi codici
                            </button>
                          </div>
                        </div>
                      </div>
                    )}
                  </section>

                  {selectedEntry.urls.length > 0 && (
                    <div className="field-group">
                      <span className="field-label">Indirizzi URL</span>
                      <ul className="url-list">
                        {selectedEntry.urls.map((u, i) => (
                          <li key={`det-url-${i}`} className="mono-cell">
                            {u}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {selectedEntry.tags.length > 0 && (
                    <div className="field-group">
                      <span className="field-label">Tag</span>
                      <div className="policy-strip">
                        {selectedEntry.tags.map((tag) => (
                          <span key={tag} className="pill">
                            {tag}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {revealedSecret && revealedSecret.id === selectedEntry.id && (
                    <>
                      {revealedSecret.notes && (
                        <div className="field-group">
                          <span className="field-label">Note protette</span>
                          <pre className="notes-box">{revealedSecret.notes}</pre>
                        </div>
                      )}

                      {revealedSecret.custom_fields.length > 0 && (
                        <div className="field-group">
                          <span className="field-label">Campi personalizzati</span>
                          <ul className="custom-fields-detail">
                            {revealedSecret.custom_fields.map((cf, idx) => (
                              <li key={`det-cf-${idx}`} className="detail-field-row">
                                <div>
                                  <span className="field-label">{cf.key}</span>
                                  <div className="detail-value">{cf.value}</div>
                                </div>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() =>
                                    void handleCopyField(
                                      selectedEntry.id,
                                      `custom:${cf.key}`,
                                      cf.key,
                                    )
                                  }
                                >
                                  Copia
                                </button>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </>
                  )}
                </div>
              ) : (
                <div className="empty-state">
                  Seleziona una voce dalla lista per visualizzarne i dettagli oppure crea una nuova
                  voce.
                </div>
              )}
            </main>
          </div>
        ) : activeTab === 'chrome' ? (
          <main className="main-panel">
            <ChromeImportView onImported={refreshData} />
          </main>
        ) : activeTab === 'import_export' ? (
          <main className="main-panel">
            <ImportExportView onImported={refreshData} />
          </main>
        ) : (
          <main className="main-panel">
            <BackupRestoreView status={status} onVaultRestoredAndLocked={onLocked} />
          </main>
        )}
      </div>

      {showSecurityModal && (
        <SecurityMfaModal
          status={status}
          onStatusUpdated={onStatusUpdated}
          onClose={() => setShowSecurityModal(false)}
        />
      )}
    </div>
  );
};
