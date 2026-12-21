import React, { useState } from 'react';
import { api } from '../api/tauri';
import type { CustomFieldDto, SaveEntryInput, VaultFolder } from '../types';
import { PasswordStrengthMeter } from './RevealCountdown';

export interface EntryEditorFormProps {
  form: SaveEntryInput;
  folders: VaultFolder[];
  busy: boolean;
  onChange: (next: SaveEntryInput) => void;
  onFolderCreated: (folder: VaultFolder) => void;
  onSave: (e: React.FormEvent) => void;
  onCancel: () => void;
}

export const EntryEditorForm: React.FC<EntryEditorFormProps> = ({
  form,
  folders,
  busy,
  onChange,
  onFolderCreated,
  onSave,
  onCancel,
}) => {
  const [showPassword, setShowPassword] = useState(false);
  const [showInlineFolder, setShowInlineFolder] = useState(false);
  const [inlineFolderName, setInlineFolderName] = useState('');
  const [inlineFolderBusy, setInlineFolderBusy] = useState(false);
  const [inlineError, setInlineError] = useState<string | null>(null);
  const [tagsText, setTagsText] = useState(form.tags.join(', '));

  const urlsList = form.urls.length > 0 ? form.urls : [''];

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

      <div className="field-group">
        <label htmlFor="entry-totp-uri" className="field-label">
          URI TOTP (otpauth://...) opzionale
        </label>
        <input
          id="entry-totp-uri"
          type="password"
          className="text-input mono-input"
          value={form.totp_uri ?? ''}
          onChange={(e) =>
            onChange({ ...form, totp_uri: e.target.value.trim() ? e.target.value : null })
          }
          placeholder="otpauth://totp/Servizio:utente?secret=..."
          autoComplete="off"
          spellCheck={false}
          disabled={busy}
        />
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
