import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../api/tauri';
import type {
  AccountRecoveryCodeDto,
  DecodedQrTotpDto,
  EntryMetadata,
  LiveTotpCodeDto,
  RecoveryCodeUsedPolicy,
  VaultStatus,
} from '../types';
import { CountdownBar } from './RevealCountdown';

const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MiB

interface AuthenticatorViewProps {
  entries: EntryMetadata[];
  status: VaultStatus;
  onStatusUpdated: (next: VaultStatus) => void;
  onRefreshVault: () => Promise<void>;
  onCopyNotice: (msg: string) => void;
}

export const AuthenticatorView: React.FC<AuthenticatorViewProps> = ({
  entries,
  status,
  onStatusUpdated,
  onRefreshVault,
  onCopyNotice,
}) => {
  const [liveCodes, setLiveCodes] = useState<LiveTotpCodeDto[]>([]);
  const [showAddForm, setShowAddForm] = useState(false);

  // Add / decode QR form state
  const [title, setTitle] = useState('');
  const [username, setUsername] = useState('');
  const [totpInput, setTotpInput] = useState('');
  const [decodedInfo, setDecodedInfo] = useState<DecodedQrTotpDto | null>(null);
  const [draggingQr, setDraggingQr] = useState(false);

  // Recovery codes drawer per entry
  const [expandedEntryId, setExpandedEntryId] = useState<string | null>(null);
  const [revealedCodes, setRevealedCodes] = useState<AccountRecoveryCodeDto[]>([]);
  const [newRecoveryCodesText, setNewRecoveryCodesText] = useState('');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [shredNotice, setShredNotice] = useState<string | null>(null);

  const authEntries = entries.filter((e) => e.has_totp || e.recovery_codes_total > 0);
  const liveByEntryId = new Map(liveCodes.map((c) => [c.entry_id, c]));

  const refreshLiveCodes = useCallback(async () => {
    try {
      const codes = await api.getLiveTotpCodes();
      setLiveCodes(codes);
    } catch {
      // Ignore transient poll errors if locked
    }
  }, []);

  useEffect(() => {
    void refreshLiveCodes();
    const timer = window.setInterval(() => {
      void refreshLiveCodes();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [refreshLiveCodes]);

  const decodeImageFile = useCallback(async (file: File) => {
    setError(null);
    setDecodedInfo(null);
    if (file.size === 0) {
      setError('Immagine QR vuota.');
      return;
    }
    if (file.size > MAX_QR_IMAGE_BYTES) {
      setError('Immagine QR troppo grande (massimo 10 MiB).');
      return;
    }
    setBusy(true);
    const raw = new Uint8Array(await file.arrayBuffer());
    const imageBytes = Array.from(raw);
    try {
      const decoded = await api.decodeQrImageOffline(imageBytes);
      setDecodedInfo(decoded);
      setTotpInput(decoded.otpauth_uri);
      if (decoded.issuer && !title.trim()) {
        setTitle(decoded.issuer);
      }
      if (decoded.account_name && !username.trim()) {
        setUsername(decoded.account_name);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      raw.fill(0);
      imageBytes.fill(0);
      setBusy(false);
    }
  }, [title, username]);

  // Ctrl+V paste support for QR code images in RAM
  useEffect(() => {
    if (!showAddForm) return;
    const onPaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i];
        if (item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            e.preventDefault();
            void decodeImageFile(file);
            break;
          }
        }
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [showAddForm, decodeImageFile]);

  const normalizeTotpUri = (raw: string, labelTitle: string, labelUser: string): string => {
    const trimmed = raw.trim();
    if (trimmed.toLowerCase().startsWith('otpauth://')) {
      return trimmed;
    }
    const cleanSecret = trimmed.replace(/\s+/g, '').toUpperCase();
    const issuer = encodeURIComponent(labelTitle.trim() || 'Account');
    const account = encodeURIComponent(labelUser.trim() || 'user');
    return `otpauth://totp/${issuer}:${account}?secret=${cleanSecret}&issuer=${issuer}`;
  };

  const handleCreateTotpAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!title.trim()) {
      setError('Inserisci il nome del servizio (es. GitHub, Google).');
      return;
    }
    if (!totpInput.trim()) {
      setError('Carica un QR code oppure inserisci un segreto Base32 o URI otpauth://.');
      return;
    }
    setBusy(true);
    try {
      const uri = normalizeTotpUri(totpInput, title, username);
      await api.saveEntry({
        id: null,
        folder_id: null,
        title: title.trim(),
        username: username.trim(),
        password: '',
        urls: [],
        notes: '',
        totp_uri: uri,
        custom_fields: [],
        tags: ['2fa'],
        favorite: false,
      });
      setTitle('');
      setUsername('');
      setTotpInput('');
      setDecodedInfo(null);
      setShowAddForm(false);
      await onRefreshVault();
      await refreshLiveCodes();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyTotp = async (entryId: string, entryTitle: string) => {
    try {
      const res = await api.copyLiveTotpToClipboard(entryId);
      onCopyNotice(
        `Codice TOTP di ${entryTitle} copiato (Win+V safe, auto-cancellazione in ${res.clear_after_secs}s).`,
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const handleShredQrImage = async () => {
    setError(null);
    setShredNotice(null);
    try {
      const picked = await api.pickLocalFileToShred(
        'Seleziona immagine QR originale da distruggere (Shred)',
        ['png', 'jpg', 'jpeg', 'webp', 'bmp'],
      );
      if (!picked) return;
      const confirmed = window.confirm(
        'Vuoi sovrascrivere ed eliminare definitivamente questa immagine QR dal disco?',
      );
      if (!confirmed) return;
      setBusy(true);
      const res = await api.shredLocalFile(picked);
      setShredNotice(
        res.deleted
          ? `Immagine QR distrutta (${res.bytes_overwritten} byte sovrascritti con CSPRNG + zeri ed eliminati).`
          : `Immagine QR sovrascritta (${res.bytes_overwritten} byte), ma la rimozione dal disco non è stata confermata.`,
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const openRecoveryPanel = async (entryId: string) => {
    if (expandedEntryId === entryId) {
      setExpandedEntryId(null);
      setRevealedCodes([]);
      return;
    }
    setError(null);
    try {
      const secret = await api.revealEntrySecret(entryId, false);
      setExpandedEntryId(entryId);
      setRevealedCodes(secret.mfa_recovery_codes);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleAddRecoveryCodes = async (entryId: string) => {
    const lines = newRecoveryCodesText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      await api.addEntryRecoveryCodes(entryId, lines);
      setNewRecoveryCodesText('');
      await onRefreshVault();
      const secret = await api.revealEntrySecret(entryId, false);
      setRevealedCodes(secret.mfa_recovery_codes);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleMarkCodeUsed = async (entryId: string, codeId: string) => {
    if (status.recovery_code_used_policy === 'delete_permanently') {
      const confirmed = window.confirm(
        'La policy attiva prevede l\'eliminazione definitiva dal vault. Confermi di voler segnare questo codice di recupero come usato ed eliminarlo permanentemente?',
      );
      if (!confirmed) return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.markEntryRecoveryCodeUsed(entryId, codeId);
      await onRefreshVault();
      const secret = await api.revealEntrySecret(entryId, false);
      setRevealedCodes(secret.mfa_recovery_codes);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePolicyChange = async (nextPolicy: RecoveryCodeUsedPolicy) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await api.setRecoveryCodeUsedPolicy(nextPolicy);
      onStatusUpdated(updated);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel-view stack-lg">
      <div className="panel-header">
        <div>
          <h2>Authenticator / 2FA (Offline)</h2>
          <p className="muted-text">
            Codici TOTP live RFC 6238, decodifica QR immagine 100% offline e codici di recupero per account.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => setShowAddForm((v) => !v)}
        >
          {showAddForm ? 'Chiudi modulo 2FA' : '+ Nuovo account 2FA'}
        </button>
      </div>

      <div className="banner banner-info">
        <strong>Best practice separazione fisica:</strong> per la massima sicurezza contro la
        compromissione di un singolo file, puoi tenere i codici TOTP in un secondo file vault .aqp
        dedicato separato dalle password principali.
      </div>

      <div className="card actions-row-between">
        <div className="field-group">
          <label htmlFor="recovery-policy-select" className="field-label">
            Comportamento codici di recupero quando segnati come usati
          </label>
          <select
            id="recovery-policy-select"
            className="select-input"
            value={status.recovery_code_used_policy}
            onChange={(e) => void handlePolicyChange(e.target.value as RecoveryCodeUsedPolicy)}
            disabled={busy}
          >
            <option value="mark_struck_through">Barra codice usato (mantieni storico)</option>
            <option value="delete_permanently">Elimina definitivamente dal vault</option>
          </select>
        </div>
        <button
          type="button"
          className="btn btn-danger btn-sm"
          onClick={() => void handleShredQrImage()}
          disabled={busy}
        >
          Distruggi immagine QR originale (Shred)
        </button>
      </div>

      {shredNotice && (
        <div className="banner banner-ok" role="status">
          {shredNotice}
        </div>
      )}

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}

      {showAddForm && (
        <form className="card stack-md" onSubmit={(e) => void handleCreateTotpAccount(e)} autoComplete="off">
          <h3>Nuovo Account 2FA — Decode QR Immagine Offline o Inserimento Manuale</h3>

          <div
            className={`dropzone ${draggingQr ? 'dropzone-active' : ''}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDraggingQr(true);
            }}
            onDragLeave={() => setDraggingQr(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDraggingQr(false);
              const file = e.dataTransfer.files?.[0];
              if (file) void decodeImageFile(file);
            }}
          >
            <div className="dropzone-empty-row">
              <span className="muted-text">
                Trascina qui uno screenshot QR (PNG/JPEG/WebP/BMP, max 10 MiB), premi Ctrl+V oppure seleziona il file:
              </span>
              <input
                id="qr-image-input"
                type="file"
                accept="image/png,image/jpeg,image/webp,image/bmp"
                className="file-input"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void decodeImageFile(file);
                  e.target.value = '';
                }}
                disabled={busy}
              />
            </div>
          </div>

          {decodedInfo && (
            <div className="banner banner-ok" role="status">
              QR decodificato offline: {decodedInfo.issuer ?? 'Account'} ({decodedInfo.account_name}) •{' '}
              {decodedInfo.algorithm} • {decodedInfo.digits} cifre / {decodedInfo.period}s
            </div>
          )}

          <div className="form-grid-2">
            <div className="field-group">
              <label htmlFor="auth-title" className="field-label">
                Servizio / Issuer *
              </label>
              <input
                id="auth-title"
                type="text"
                className="text-input"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Es. GitHub, AWS, Cloudflare"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </div>
            <div className="field-group">
              <label htmlFor="auth-user" className="field-label">
                Account / Email
              </label>
              <input
                id="auth-user"
                type="text"
                className="text-input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="utente@esempio.it"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </div>
          </div>

          <div className="field-group">
            <label htmlFor="auth-totp-secret" className="field-label">
              Segreto Base32 oppure URI TOTP (otpauth://...) *
            </label>
            <input
              id="auth-totp-secret"
              type="password"
              className="text-input mono-input"
              value={totpInput}
              onChange={(e) => setTotpInput(e.target.value)}
              placeholder="JBSWY3DPEHPK3PXP oppure otpauth://totp/..."
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
          </div>

          <div className="actions-row">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Salva Account 2FA
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => setShowAddForm(false)}
              disabled={busy}
            >
              Annulla
            </button>
          </div>
        </form>
      )}

      {authEntries.length === 0 ? (
        <div className="card empty-state">
          Nessun account 2FA configurato in questo vault. Aggiungi un account tramite QR offline o
          segreto Base32.
        </div>
      ) : (
        <div className="auth-grid">
          {authEntries.map((entry) => {
            const live = liveByEntryId.get(entry.id);
            const lowRecovery =
              entry.recovery_codes_total > 0 && entry.recovery_codes_remaining <= 2;
            const isExpanded = expandedEntryId === entry.id;

            return (
              <article key={entry.id} className="card auth-card stack-sm">
                <div className="actions-row-between">
                  <div>
                    <h3 className="auth-title">{entry.title}</h3>
                    <span className="muted-text">{entry.username || '—'}</span>
                  </div>
                  {lowRecovery && (
                    <span className="badge badge-danger" role="status">
                      Codici recupero quasi esauriti ({entry.recovery_codes_remaining}/
                      {entry.recovery_codes_total})
                    </span>
                  )}
                </div>

                {live ? (
                  <div className="totp-live-box stack-xs">
                    <div className="actions-row-between">
                      <span className="totp-digits" aria-label={`Codice TOTP ${entry.title}`}>
                        {live.code.slice(0, 3)} {live.code.slice(3)}
                      </span>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleCopyTotp(entry.id, entry.title)}
                      >
                        Copia TOTP
                      </button>
                    </div>
                    <CountdownBar
                      remaining={live.remaining_secs}
                      total={live.period}
                      ariaLabel={`Scadenza codice TOTP ${entry.title}`}
                    />
                    <span className="muted-text">
                      Scade tra {live.remaining_secs}s • {live.algorithm}
                    </span>
                  </div>
                ) : (
                  <span className="muted-text">Solo codici di recupero configurati</span>
                )}

                <div className="actions-row-between">
                  <span className="muted-text">
                    Codici di recupero: {entry.recovery_codes_remaining} residui /{' '}
                    {entry.recovery_codes_total} totali
                  </span>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => void openRecoveryPanel(entry.id)}
                  >
                    {isExpanded ? 'Nascondi codici' : 'Gestisci codici recupero'}
                  </button>
                </div>

                {isExpanded && (
                  <div className="recovery-drawer stack-sm">
                    {revealedCodes.length > 0 && (
                      <ul className="recovery-list">
                        {revealedCodes.map((rc) => (
                          <li
                            key={rc.id}
                            className={`recovery-row ${rc.used_at ? 'recovery-used' : ''}`}
                          >
                            <code>{rc.code}</code>
                            {rc.used_at ? (
                              <span className="badge badge-muted">Usato</span>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => void handleMarkCodeUsed(entry.id, rc.id)}
                                disabled={busy}
                              >
                                Segna come usato
                              </button>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}

                    <div className="field-group">
                      <label htmlFor={`add-rc-${entry.id}`} className="field-label">
                        Aggiungi codici di recupero (uno per riga)
                      </label>
                      <textarea
                        id={`add-rc-${entry.id}`}
                        className="textarea-input mono-input"
                        rows={3}
                        value={newRecoveryCodesText}
                        onChange={(e) => setNewRecoveryCodesText(e.target.value)}
                        placeholder={'ABCD-1234\nEFGH-5678'}
                        autoComplete="off"
                        spellCheck={false}
                        disabled={busy}
                      />
                    </div>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => void handleAddRecoveryCodes(entry.id)}
                      disabled={busy || !newRecoveryCodesText.trim()}
                    >
                      Salva codici di recupero
                    </button>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
};
