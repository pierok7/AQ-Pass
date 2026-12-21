import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api/tauri';
import logoDark from '../assets/logo-dark.svg';
import logoLight from '../assets/logo-light.svg';
import type {
  EntryMetadata,
  EntrySource,
  RevealedEntrySecret,
  SaveEntryInput,
  VaultFolder,
  VaultStatus,
} from '../types';
import { AuthenticatorView } from './AuthenticatorView';
import { BackupRestoreView } from './BackupRestoreView';
import { ChromeImportView } from './ChromeImportView';
import { EntryEditorForm } from './EntryEditorForm';
import { ImportExportView } from './ImportExportView';
import { CountdownBar } from './RevealCountdown';
import { formatProtectionBadge, SecurityMfaModal } from './SecurityMfaModal';

type DashboardTab = 'vault' | 'authenticator' | 'chrome' | 'import_export' | 'backup';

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
  const [editingForm, setEditingForm] = useState<SaveEntryInput | null>(null);
  const [initialFormSnapshot, setInitialFormSnapshot] = useState<string>('');

  const [newFolderName, setNewFolderName] = useState('');
  const [showSecurityModal, setShowSecurityModal] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isDirty = useMemo(() => {
    if (!editingForm) return false;
    return JSON.stringify(editingForm) !== initialFormSnapshot;
  }, [editingForm, initialFormSnapshot]);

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
  }, [onLocked, onStatusUpdated, status]);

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
    setRevealedSecret(null);
    setError(null);
    setActiveTab(nextTab);
  };

  const handleSelectEntry = (entryId: string) => {
    if (entryId === selectedEntryId && !editingForm) return;
    if (!confirmDiscardIfDirty()) return;
    setEditingForm(null);
    setInitialFormSnapshot('');
    setRevealedSecret(null);
    setSelectedEntryId(entryId);
    setError(null);
  };

  const handleNewEntry = () => {
    if (!confirmDiscardIfDirty()) return;
    const defaultFolder = scope.kind === 'folder' ? scope.folderId : null;
    const fresh = emptyEntryForm(defaultFolder);
    setActiveTab('vault');
    setRevealedSecret(null);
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
      const cleanedInput: SaveEntryInput = {
        ...editingForm,
        urls: editingForm.urls.map((u) => u.trim()).filter(Boolean),
      };
      const saved = await api.saveEntry(cleanedInput);
      setEditingForm(null);
      setInitialFormSnapshot('');
      setRevealedSecret(null);
      setSelectedEntryId(saved.id);
      setNotice(`Voce "${saved.title}" salvata in modo atomico.`);
      await refreshData();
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

  const handleLock = async () => {
    setEditingForm(null);
    setRevealedSecret(null);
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
          <span className="pill" title="Livello protezione reale dello store MFA">
            {status.has_totp_policy
              ? `MFA: ${formatProtectionBadge(status.mfa_protection_level)}`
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
              className={`nav-item ${activeTab === 'authenticator' ? 'nav-item-active' : ''}`}
              onClick={() => handleTabChange('authenticator')}
            >
              <span>Authenticator / 2FA</span>
              <span className="nav-count">
                {entries.filter((e) => e.has_totp || e.recovery_codes_total > 0).length}
              </span>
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
                  onChange={setEditingForm}
                  onFolderCreated={(created) => setFolders((prev) => [...prev, created])}
                  onSave={(e) => void handleSaveEntry(e)}
                  onCancel={() => {
                    if (!confirmDiscardIfDirty()) return;
                    setEditingForm(null);
                    setInitialFormSnapshot('');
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
                          onClick={() => setRevealedSecret(null)}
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

                  {selectedEntry.has_totp && (
                    <div className="detail-field-row">
                      <div className="stack-xs">
                        <span className="field-label">Codice TOTP 2FA</span>
                        {revealedSecret &&
                        revealedSecret.id === selectedEntry.id &&
                        revealedSecret.current_totp_code ? (
                          <>
                            <span className="totp-digits">
                              {revealedSecret.current_totp_code.slice(0, 3)}{' '}
                              {revealedSecret.current_totp_code.slice(3)}
                            </span>
                            <CountdownBar
                              remaining={revealedSecret.totp_remaining_secs ?? 30}
                              total={30}
                              ariaLabel="Tempo residuo codice TOTP"
                            />
                          </>
                        ) : (
                          <span className="muted-text">
                            Configurato (copia diretta o clicca Mostra Segreti)
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleCopyField(selectedEntry.id, 'totp', 'Codice TOTP')}
                      >
                        Copia TOTP
                      </button>
                    </div>
                  )}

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
        ) : activeTab === 'authenticator' ? (
          <main className="main-panel">
            <AuthenticatorView
              entries={entries}
              status={status}
              onStatusUpdated={onStatusUpdated}
              onRefreshVault={refreshData}
              onCopyNotice={(msg) => setNotice(msg)}
            />
          </main>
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
