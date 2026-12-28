import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api/tauri';
import type {
  CustomFieldDto,
  DecodedQrTotpDto,
  SaveEntryInput,
  VaultFolder,
} from '../types';
import { parseRecoveryCodesText } from '../utils/recoveryCodes';
import { RecoveryCodesPreview } from './RecoveryCodesPreview';
import { PasswordStrengthMeter } from './RevealCountdown';

const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MiB

function fileBasename(path: string): string {
  return path.split(/[\\/]/).pop() || path;
}

export interface EntryEditorFormProps {
  form: SaveEntryInput;
  folders: VaultFolder[];
  busy: boolean;
  pendingRecoveryCodes: string;
  onPendingRecoveryCodesChange: (value: string) => void;
  onChange: (next: SaveEntryInput) => void;
  onFolderCreated: (folder: VaultFolder) => void;
  onSave: (e: React.FormEvent) => void;
  onCancel: () => void;
}

export const EntryEditorForm: React.FC<EntryEditorFormProps> = ({
  form,
  folders,
  busy,
  pendingRecoveryCodes,
  onPendingRecoveryCodesChange,
  onChange,
  onFolderCreated,
  onSave,
  onCancel,
}) => {
  const [showPassword, setShowPassword] = useState(false);
  const [showTotpUri, setShowTotpUri] = useState(false);
  const [showInlineFolder, setShowInlineFolder] = useState(false);
  const [inlineFolderName, setInlineFolderName] = useState('');
  const [inlineFolderBusy, setInlineFolderBusy] = useState(false);
  const [inlineError, setInlineError] = useState<string | null>(null);
  const [tagsText, setTagsText] = useState(form.tags.join(', '));

  const [qrSourcePath, setQrSourcePath] = useState<string | null>(null);
  const [decodedQr, setDecodedQr] = useState<DecodedQrTotpDto | null>(null);
  const [draggingQr, setDraggingQr] = useState(false);

  const parsedPendingRecoveryCodes = useMemo(
    () => parseRecoveryCodesText(pendingRecoveryCodes),
    [pendingRecoveryCodes],
  );
  const [qrBusy, setQrBusy] = useState(false);
  const [shredNotice, setShredNotice] = useState<string | null>(null);

  const urlsList = form.urls.length > 0 ? form.urls : [''];

  const applyDecodedQr = useCallback(
    (decoded: DecodedQrTotpDto) => {
      setDecodedQr(decoded);
      onChange({
        ...form,
        totp_uri: decoded.otpauth_uri,
        title: form.title.trim() ? form.title : decoded.issuer || form.title,
        username: form.username.trim() ? form.username : decoded.account_name || form.username,
      });
    },
    [form, onChange],
  );

  const handlePickQrImage = async () => {
    setInlineError(null);
    setShredNotice(null);
    try {
      const pickedPath = await api.pickQrImageFilePath();
      if (!pickedPath) return;
      setQrBusy(true);
      const decoded = await api.decodeQrImageOffline({
        imageBytes: null,
        sourceFilePath: pickedPath,
      });
      setQrSourcePath(pickedPath);
      applyDecodedQr(decoded);
    } catch (err) {
      setInlineError(String(err));
    } finally {
      setQrBusy(false);
    }
  };

  const decodeQrFromFile = useCallback(
    async (file: File) => {
      setInlineError(null);
      setShredNotice(null);
      if (file.size > MAX_QR_IMAGE_BYTES) {
        setInlineError('Immagine QR troppo grande (limite massimo 10 MiB).');
        return;
      }
      setQrBusy(true);
      let raw: Uint8Array | null = null;
      let imageBytes: number[] | null = null;
      try {
        raw = new Uint8Array(await file.arrayBuffer());
        imageBytes = Array.from(raw);
        const decoded = await api.decodeQrImageOffline({
          imageBytes,
          sourceFilePath: null,
        });
        setQrSourcePath(null);
        applyDecodedQr(decoded);
      } catch (err) {
        setInlineError(String(err));
      } finally {
        raw?.fill(0);
        imageBytes?.fill(0);
        setQrBusy(false);
      }
    },
    [applyDecodedQr],
  );

  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i];
        if (item.type.startsWith('image/')) {
          const file = item.getAsFile();
          if (file) {
            e.preventDefault();
            void decodeQrFromFile(file);
            return;
          }
        }
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [decodeQrFromFile]);

  const handleShredQrImage = async () => {
    if (!qrSourcePath) return;
    setInlineError(null);
    setShredNotice(null);
    const confirmed = window.confirm(
      'Vuoi sovrascrivere con byte casuali ed eliminare definitivamente l\'immagine QR sorgente?',
    );
    if (!confirmed) return;
    setQrBusy(true);
    try {
      const res = await api.shredLocalFile(qrSourcePath);
      setQrSourcePath(null);
      setShredNotice(
        res.deleted
          ? `Immagine QR distrutta con successo (${res.bytes_overwritten} byte sovrascritti ed eliminati).`
          : `Immagine QR sovrascritta (${res.bytes_overwritten} byte), ma la rimozione dal disco non è stata confermata.`,
      );
    } catch (err) {
      setInlineError(String(err));
    } finally {
      setQrBusy(false);
    }
  };

  const handleGeneratePassword = async () => {
    setInlineError(null);
    try {
      const generated = await api.generatePassword({
        length: 20,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
      });
      onChange({ ...form, password: generated });
    } catch (err) {
      setInlineError(String(err));
    }
  };

  const handleInlineCreateFolder = async () => {
    const trimmed = inlineFolderName.trim();
    if (!trimmed) return;
    setInlineFolderBusy(true);
    setInlineError(null);
    try {
      const created = await api.createFolder(trimmed, null);
      onFolderCreated(created);
      onChange({ ...form, folder_id: created.id });
      setInlineFolderName('');
      setShowInlineFolder(false);
    } catch (err) {
      setInlineError(String(err));
    } finally {
      setInlineFolderBusy(false);
    }
  };

  const updateUrlAt = (index: number, value: string) => {
    const nextUrls = [...urlsList];
    nextUrls[index] = value;
    onChange({ ...form, urls: nextUrls });
  };

  const addSecondaryUrl = () => {
    onChange({ ...form, urls: [...urlsList, ''] });
  };

  const removeUrlAt = (index: number) => {
    const nextUrls = urlsList.filter((_, idx) => idx !== index);
    onChange({ ...form, urls: nextUrls.length > 0 ? nextUrls : [''] });
  };

  const addCustomField = () => {
    const nextFields: CustomFieldDto[] = [
      ...form.custom_fields,
      { key: '', value: '', protected: false },
    ];
    onChange({ ...form, custom_fields: nextFields });
  };

  const updateCustomField = (index: number, patch: Partial<CustomFieldDto>) => {
    const nextFields = form.custom_fields.map((cf, idx) =>
      idx === index ? { ...cf, ...patch } : cf,
    );
    onChange({ ...form, custom_fields: nextFields });
  };

  const removeCustomField = (index: number) => {
    onChange({
      ...form,
      custom_fields: form.custom_fields.filter((_, idx) => idx !== index),
    });
  };

  return (
    <form className="editor-form stack-md" onSubmit={onSave} autoComplete="off">
      <div className="editor-header">
        <h2>{form.id ? 'Modifica Voce' : 'Nuova Voce'}</h2>
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={form.favorite}
            onChange={(e) => onChange({ ...form, favorite: e.target.checked })}
            disabled={busy}
          />
          <span>Preferita</span>
        </label>
      </div>

      {inlineError && (
        <div className="banner banner-error" role="alert">
          {inlineError}
        </div>
      )}

      <div className="form-grid-2">
        <div className="field-group">
          <label htmlFor="entry-title" className="field-label">
            Titolo *
          </label>
          <input
            id="entry-title"
            type="text"
            className="text-input"
            value={form.title}
            onChange={(e) => onChange({ ...form, title: e.target.value })}
            placeholder="Es. GitHub, Banca, Server SSH"
            autoComplete="off"
            spellCheck={false}
            required
            disabled={busy}
          />
        </div>

        <div className="field-group">
          <label htmlFor="entry-folder" className="field-label">
            Cartella
          </label>
          <div className="input-row">
            <select
              id="entry-folder"
              className="select-input"
              value={form.folder_id ?? ''}
              onChange={(e) =>
                onChange({ ...form, folder_id: e.target.value ? e.target.value : null })
              }
              disabled={busy}
            >
              <option value="">Nessuna cartella</option>
              {folders.map((folder) => (
                <option key={folder.id} value={folder.id}>
                  {folder.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              title="Crea nuova cartella inline"
              aria-label="Crea nuova cartella inline"
              onClick={() => setShowInlineFolder((v) => !v)}
              disabled={busy}
            >
              +
            </button>
          </div>
          {showInlineFolder && (
            <div className="inline-popover" role="region" aria-label="Nuova cartella inline">
              <input
                type="text"
                className="text-input"
                value={inlineFolderName}
                onChange={(e) => setInlineFolderName(e.target.value)}
                placeholder="Nome nuova cartella..."
                autoComplete="off"
                spellCheck={false}
                disabled={inlineFolderBusy}
              />
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handleInlineCreateFolder()}
                disabled={inlineFolderBusy || !inlineFolderName.trim()}
              >
                Crea
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  setShowInlineFolder(false);
                  setInlineFolderName('');
                }}
              >
                Annulla
              </button>
            </div>
          )}
        </div>
      </div>

      <div className="field-group">
        <label htmlFor="entry-username" className="field-label">
          Username / Email
        </label>
        <input
          id="entry-username"
          type="text"
          className="text-input"
          value={form.username}
          onChange={(e) => onChange({ ...form, username: e.target.value })}
          autoComplete="off"
          spellCheck={false}
          disabled={busy}
        />
      </div>

      <div className="field-group">
        <label htmlFor="entry-password" className="field-label">
          Password
        </label>
        <div className="input-row">
          <input
            id="entry-password"
            type={showPassword ? 'text' : 'password'}
            className="text-input mono-input"
            value={form.password}
            onChange={(e) => onChange({ ...form, password: e.target.value })}
            autoComplete="off"
            spellCheck={false}
            disabled={busy}
          />
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setShowPassword((v) => !v)}
            disabled={busy}
          >
            {showPassword ? 'Nascondi' : 'Mostra'}
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void handleGeneratePassword()}
            disabled={busy}
          >
            Genera (20)
          </button>
        </div>
        <PasswordStrengthMeter password={form.password} />
      </div>

      <div className="field-group">
        <div className="actions-row-between">
          <span className="field-label">Indirizzi URL (multi-URL supportato)</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={addSecondaryUrl}
            disabled={busy}
          >
            + Aggiungi URL
          </button>
        </div>
        <div className="stack-xs">
          {urlsList.map((url, idx) => (
            <div key={`url-row-${idx}`} className="input-row">
              <input
                id={idx === 0 ? 'entry-url' : `entry-url-${idx}`}
                type="text"
                className="text-input"
                value={url}
                onChange={(e) => updateUrlAt(idx, e.target.value)}
                placeholder={idx === 0 ? 'https://esempio.it' : 'URL secondario o dominio collegato'}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
              {urlsList.length > 1 && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => removeUrlAt(idx)}
                  aria-label={`Rimuovi URL ${idx + 1}`}
                  disabled={busy}
                >
                  Rimuovi
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="mfa-entry-section stack-sm">
        <div className="actions-row-between">
          <h3>Autenticazione 2FA / MFA &amp; Codici di recupero</h3>
          <span className="badge badge-muted">100% Offline</span>
        </div>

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
            if (file) {
              void decodeQrFromFile(file);
            }
          }}
        >
          <div className="actions-row-between">
            <span className="muted-text">
              Trascina un&apos;immagine QR qui, incolla con Ctrl+V oppure carica da disco (decodifica
              locale Rust).
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void handlePickQrImage()}
              disabled={busy || qrBusy}
            >
              {qrBusy ? 'Decodifica QR...' : 'Carica immagine QR da disco'}
            </button>
          </div>
        </div>

        {decodedQr && (
          <div className="banner banner-ok stack-xs" role="status">
            <div className="actions-row-between">
              <span>
                QR decodificato offline: {decodedQr.issuer ?? 'Account'} ({decodedQr.account_name}) —{' '}
                {decodedQr.algorithm}/{decodedQr.digits} cifre/{decodedQr.period}s
              </span>
              {qrSourcePath && (
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={() => void handleShredQrImage()}
                  disabled={busy || qrBusy}
                >
                  Distruggi immagine QR ({fileBasename(qrSourcePath)})
                </button>
              )}
            </div>
          </div>
        )}

        {shredNotice && (
          <div className="banner banner-ok" role="status">
            {shredNotice}
          </div>
        )}

        <div className="field-group">
          <label htmlFor="entry-totp-uri" className="field-label">
            URI TOTP (otpauth://...) o segreto Base32 manuale
          </label>
          <div className="input-row">
            <input
              id="entry-totp-uri"
              type={showTotpUri ? 'text' : 'password'}
              className="text-input mono-input"
              value={form.totp_uri ?? ''}
              onChange={(e) =>
                onChange({ ...form, totp_uri: e.target.value.trim() ? e.target.value : null })
              }
              placeholder="otpauth://totp/Servizio:utente?secret=... oppure JBSWY3DPEHPK3PXP"
              autoComplete="off"
              spellCheck={false}
              disabled={busy || qrBusy}
            />
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setShowTotpUri((v) => !v)}
              disabled={busy}
            >
              {showTotpUri ? 'Nascondi' : 'Mostra'}
            </button>
          </div>
        </div>

        <div className="field-group">
          <label htmlFor="entry-recovery-codes" className="field-label">
            Codici di recupero 2FA da aggiungere (opzionale, uno per riga)
          </label>
          <textarea
            id="entry-recovery-codes"
            className="textarea-input mono-input"
            rows={2}
            value={pendingRecoveryCodes}
            onChange={(e) => onPendingRecoveryCodesChange(e.target.value)}
            placeholder="ABCD-1234&#10;EFGH-5678"
            autoComplete="off"
            spellCheck={false}
            disabled={busy}
          />
          <RecoveryCodesPreview codes={parsedPendingRecoveryCodes} />
        </div>
      </div>

      <div className="field-group">
        <label htmlFor="entry-tags" className="field-label">
          Tag (separati da virgola)
        </label>
        <input
          id="entry-tags"
          type="text"
          className="text-input"
          value={tagsText}
          onChange={(e) => {
            setTagsText(e.target.value);
            const parsed = e.target.value
              .split(',')
              .map((t) => t.trim())
              .filter(Boolean);
            onChange({ ...form, tags: parsed });
          }}
          placeholder="lavoro, finanza, ssh"
          autoComplete="off"
          spellCheck={false}
          disabled={busy}
        />
      </div>

      <div className="field-group">
        <label htmlFor="entry-notes" className="field-label">
          Note protette
        </label>
        <textarea
          id="entry-notes"
          className="textarea-input"
          rows={3}
          value={form.notes}
          onChange={(e) => onChange({ ...form, notes: e.target.value })}
          autoComplete="off"
          spellCheck={false}
          disabled={busy}
        />
      </div>

      <div className="field-group">
        <div className="actions-row-between">
          <span className="field-label">Campi personalizzati</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={addCustomField}
            disabled={busy}
          >
            + Aggiungi campo
          </button>
        </div>
        {form.custom_fields.length > 0 && (
          <div className="stack-xs">
            {form.custom_fields.map((cf, idx) => (
              <div key={`cf-row-${idx}`} className="custom-field-row">
                <input
                  type="text"
                  className="text-input"
                  value={cf.key}
                  onChange={(e) => updateCustomField(idx, { key: e.target.value })}
                  placeholder="Nome campo"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={busy}
                />
                <input
                  type={cf.protected ? 'password' : 'text'}
                  className="text-input"
                  value={cf.value}
                  onChange={(e) => updateCustomField(idx, { value: e.target.value })}
                  placeholder="Valore"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={busy}
                />
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={cf.protected}
                    onChange={(e) => updateCustomField(idx, { protected: e.target.checked })}
                    disabled={busy}
                  />
                  <span>Protetto</span>
                </label>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => removeCustomField(idx)}
                  disabled={busy}
                >
                  ×
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="actions-row">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? 'Salvataggio atomico...' : 'Salva Voce'}
        </button>
        <button type="button" className="btn btn-ghost" onClick={onCancel} disabled={busy}>
          Annulla
        </button>
      </div>
    </form>
  );
};
