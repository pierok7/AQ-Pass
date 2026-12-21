import React, { useState } from 'react';
import { api } from '../api/tauri';
import { useEphemeralBytes } from '../hooks/useEphemeralBytes';
import type {
  DuplicatePolicy,
  ExportResult,
  ImportCommitResult,
  ImportDryRunReport,
  ImportFormat,
} from '../types';
import { KeyfileDropZone } from './KeyfileDropZone';

const IMPORT_FORMATS: {
  value: ImportFormat;
  label: string;
  extensions: string[];
  requiresPassword?: boolean;
}[] = [
  { value: 'GooglePasswordManagerCsv', label: 'Google Password Manager (CSV)', extensions: ['csv'] },
  { value: 'ICloudKeychainCsv', label: 'iCloud Keychain / Safari (CSV)', extensions: ['csv'] },
  {
    value: 'KeePassKdbx',
    label: 'KeePass 2.x / KeePassXC (.kdbx)',
    extensions: ['kdbx'],
    requiresPassword: true,
  },
  { value: 'KeePassXml', label: 'KeePass 2.x (XML)', extensions: ['xml'] },
  { value: 'BitwardenJson', label: 'Bitwarden (JSON)', extensions: ['json'] },
  { value: 'BitwardenCsv', label: 'Bitwarden (CSV)', extensions: ['csv'] },
  { value: 'OnePassword1Pux', label: '1Password (.1pux)', extensions: ['1pux'] },
  { value: 'OnePasswordCsv', label: '1Password (CSV)', extensions: ['csv'] },
  { value: 'DashlaneJson', label: 'Dashlane (JSON)', extensions: ['json'] },
  { value: 'DashlaneCsv', label: 'Dashlane (CSV)', extensions: ['csv'] },
  { value: 'ChromeEdgeCsv', label: 'Chrome / Edge (CSV)', extensions: ['csv'] },
];

function fileBasename(path: string): string {
  return path.split(/[\\/]/).pop() || path;
}

interface ImportExportViewProps {
  onImported: () => Promise<void>;
}

export const ImportExportView: React.FC<ImportExportViewProps> = ({ onImported }) => {
  const [format, setFormat] = useState<ImportFormat>('BitwardenJson');
  const [duplicatePolicy, setDuplicatePolicy] = useState<DuplicatePolicy>('Skip');
  const [importPassword, setImportPassword] = useState('');
  const [sourceFilePath, setSourceFilePath] = useState<string | null>(null);
  const [shredReady, setShredReady] = useState(false);
  const [shredNotice, setShredNotice] = useState<string | null>(null);
  const importKeyfile = useEphemeralBytes();

  const [report, setReport] = useState<ImportDryRunReport | null>(null);
  const [commitResult, setCommitResult] = useState<ImportCommitResult | null>(null);

  const [exportFormat, setExportFormat] = useState<'aqp' | 'kdbx'>('aqp');
  const [exportPassword, setExportPassword] = useState('');
  const exportKeyfile = useEphemeralBytes();
  const [exportResult, setExportResult] = useState<ExportResult | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const selectedFormatMeta = IMPORT_FORMATS.find((f) => f.value === format);

  const handlePickImportFile = async () => {
    setError(null);
    setShredNotice(null);
    try {
      const picked = await api.pickImportFilePath(
        `Seleziona file ${selectedFormatMeta?.label ?? 'da importare'}`,
        selectedFormatMeta?.extensions ?? ['csv', 'json', 'xml', 'kdbx', '1pux'],
      );
      if (!picked) return;
      setSourceFilePath(picked);
      setShredReady(false);
      setReport(null);
      setCommitResult(null);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDryRun = async () => {
    setError(null);
    setCommitResult(null);
    if (!sourceFilePath) {
      setError('Seleziona un file da importare.');
      return;
    }
    const importKfBytes = importKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const res = await api.previewImport({
        format,
        fileBytes: null,
        importPassword: importPassword || null,
        importKeyfileBytes: importKfBytes,
        sourceFilePath,
      });
      setReport(res);
      setShredReady(true);
    } catch (err) {
      setError(String(err));
    } finally {
      importKfBytes?.fill(0);
      setBusy(false);
    }
  };

  const handleCommit = async () => {
    setError(null);
    if (!sourceFilePath) {
      setError('Seleziona il file prima di confermare l\'importazione.');
      return;
    }
    const importKfBytes = importKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const res = await api.commitImportEntries({
        format,
        fileBytes: null,
        importPassword: importPassword || null,
        importKeyfileBytes: importKfBytes,
        duplicatePolicy,
        sourceFilePath,
      });
      setCommitResult(res);
      setShredReady(true);
      setImportPassword('');
      importKeyfile.clear();
      await onImported();
    } catch (err) {
      setError(String(err));
    } finally {
      importKfBytes?.fill(0);
      setBusy(false);
    }
  };

  const handleShredSourceFile = async () => {
    setError(null);
    setShredNotice(null);
    if (!sourceFilePath) return;
    try {
      const confirmed = window.confirm(
        'Vuoi sovrascrivere con dati casuali ed eliminare definitivamente il file sorgente selezionato?',
      );
      if (!confirmed) return;
      setBusy(true);
      const res = await api.shredLocalFile(sourceFilePath);
      setSourceFilePath(null);
      setShredReady(false);
      setReport(null);
      setShredNotice(
        res.deleted
          ? `File sorgente distrutto con successo (${res.bytes_overwritten} byte sovrascritti con CSPRNG + zeri ed eliminati).`
          : `File sorgente sovrascritto (${res.bytes_overwritten} byte), ma la rimozione dal disco non è stata confermata.`,
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async () => {
    setError(null);
    setExportResult(null);
    if (exportFormat === 'kdbx' && !exportPassword) {
      setError('Inserisci una password per cifrare il file KDBX esportato.');
      return;
    }
    let exportKfBytes: number[] | null = null;
    try {
      const targetPath = await api.pickVaultSavePath(exportFormat);
      if (!targetPath) return;
      exportKfBytes = exportFormat === 'kdbx' ? exportKeyfile.toArrayForIpc() : null;
      setBusy(true);
      const res = await api.exportVaultEncrypted({
        format: exportFormat,
        targetPath,
        exportPassword: exportFormat === 'kdbx' ? exportPassword : null,
        exportKeyfileBytes: exportKfBytes,
      });
      setExportResult(res);
      setExportPassword('');
      exportKeyfile.clear();
    } catch (err) {
      setError(String(err));
    } finally {
      exportKfBytes?.fill(0);
      setBusy(false);
    }
  };

  return (
    <section className="panel-view stack-lg">
      <div className="panel-header">
        <div>
          <h2>Import / Export Cifrato — 7 Gestori / 11 Formati</h2>
          <p className="muted-text">
            Pipeline normalizzata offline con anteprima Zero-Secret, deduplicazione e scrittura atomica.
          </p>
        </div>
      </div>

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}

      <div className="card stack-md">
        <h3>Importa nel Vault Principale</h3>

        <div className="form-grid-2">
          <div className="field-group">
            <label htmlFor="import-format" className="field-label">
              Formato sorgente (7 Gestori / 11 Formati)
            </label>
            <select
              id="import-format"
              className="select-input"
              value={format}
              onChange={(e) => {
                setFormat(e.target.value as ImportFormat);
                setSourceFilePath(null);
                setShredReady(false);
                setShredNotice(null);
                setReport(null);
                setCommitResult(null);
              }}
              disabled={busy}
            >
              {IMPORT_FORMATS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>

          <div className="field-group">
            <label htmlFor="import-dup-policy" className="field-label">
              Politica duplicati
            </label>
            <select
              id="import-dup-policy"
              className="select-input"
              value={duplicatePolicy}
              onChange={(e) => setDuplicatePolicy(e.target.value as DuplicatePolicy)}
              disabled={busy}
            >
              <option value="Skip">Salta duplicati</option>
              <option value="KeepBoth">Mantieni entrambi</option>
              <option value="Overwrite">Sovrascrivi esistenti</option>
            </select>
          </div>
        </div>

        <div className="field-group">
          <span className="field-label">
            File da importare (letto direttamente dal backend Rust, max 50 MiB)
          </span>
          <div className="actions-row">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => void handlePickImportFile()}
              disabled={busy}
            >
              Seleziona file da importare…
            </button>
            {sourceFilePath && (
              <span className="status-pill status-pill-ok">
                File selezionato: {fileBasename(sourceFilePath)}
              </span>
            )}
          </div>
        </div>

        {selectedFormatMeta?.requiresPassword && (
          <div className="stack-sm">
            <div className="field-group">
              <label htmlFor="kdbx-import-password" className="field-label">
                Password database KDBX
              </label>
              <input
                id="kdbx-import-password"
                type="password"
                className="text-input"
                value={importPassword}
                onChange={(e) => setImportPassword(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </div>
            <KeyfileDropZone
              hasKeyfile={importKeyfile.hasBytes}
              byteLength={importKeyfile.byteLength}
              onLoadBytes={importKeyfile.setBytes}
              onClear={importKeyfile.clear}
              disabled={busy}
              label="Keyfile KDBX opzionale (solo RAM)"
            />
          </div>
        )}

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handleDryRun()}
            disabled={busy || !sourceFilePath}
          >
            Anteprima Dry-Run
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleCommit()}
            disabled={busy || !report || !sourceFilePath}
          >
            Conferma Importazione
          </button>
          {sourceFilePath && shredReady && (
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => void handleShredSourceFile()}
              disabled={busy}
            >
              Distruggi file sorgente (Shred)
            </button>
          )}
        </div>

        {report && (
          <div className="stack-sm">
            <div className="stats-strip">
              <span className="pill">Totali: {report.total_incoming}</span>
              <span className="pill pill-ok">Nuove: {report.new_count}</span>
              <span className="pill pill-warn">Duplicati: {report.duplicate_count}</span>
              <span className="pill">Avvisi: {report.warning_count}</span>
            </div>

            {report.warnings.length > 0 && (
              <div className="banner banner-warn">
                <strong>Avvisi di importazione ({report.warnings.length}):</strong>
                <ul className="compact-list">
                  {report.warnings.map((w, idx) => (
                    <li key={`warn-${idx}`}>
                      Record #{w.record_index}: {w.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Titolo</th>
                    <th>Username</th>
                    <th>Cartella</th>
                    <th>Stato</th>
                  </tr>
                </thead>
                <tbody>
                  {report.preview.slice(0, 50).map((row) => (
                    <tr key={`imp-prev-${row.incoming_index}`}>
                      <td>{row.title}</td>
                      <td>{row.username || '—'}</td>
                      <td>{row.folder || '—'}</td>
                      <td>
                        {row.is_duplicate ? (
                          <span className="badge badge-warn">Duplicato</span>
                        ) : (
                          <span className="badge badge-ok">Nuova</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {commitResult && (
          <div className="banner banner-ok" role="status">
            Importazione completata: {commitResult.added} aggiunte, {commitResult.overwritten}{' '}
            sovrascritte, {commitResult.skipped} saltate, {commitResult.folders_created} cartelle
            create.
          </div>
        )}

        {shredNotice && (
          <div className="banner banner-ok" role="status">
            {shredNotice}
          </div>
        )}
      </div>

      <div className="card stack-md">
        <h3>Export Cifrato</h3>
        <div className="form-grid-2">
          <div className="field-group">
            <label htmlFor="export-format" className="field-label">
              Formato export cifrato
            </label>
            <select
              id="export-format"
              className="select-input"
              value={exportFormat}
              onChange={(e) => setExportFormat(e.target.value as 'aqp' | 'kdbx')}
              disabled={busy}
            >
              <option value="aqp">AQ-Pass Vault cifrato (.aqp)</option>
              <option value="kdbx">KeePass KDBX 4 cifrato (.kdbx)</option>
            </select>
          </div>

          {exportFormat === 'kdbx' && (
            <div className="field-group">
              <label htmlFor="export-kdbx-password" className="field-label">
                Password cifratura KDBX
              </label>
              <input
                id="export-kdbx-password"
                type="password"
                className="text-input"
                value={exportPassword}
                onChange={(e) => setExportPassword(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </div>
          )}
        </div>

        {exportFormat === 'kdbx' && (
          <KeyfileDropZone
            hasKeyfile={exportKeyfile.hasBytes}
            byteLength={exportKeyfile.byteLength}
            onLoadBytes={exportKeyfile.setBytes}
            onClear={exportKeyfile.clear}
            disabled={busy}
            label="Keyfile opzionale per export KDBX (solo RAM)"
          />
        )}

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleExport()}
            disabled={busy}
          >
            Esporta Vault Cifrato
          </button>
        </div>

        {exportResult && (
          <div className="banner banner-ok" role="status">
            Export {exportResult.format.toUpperCase()} completato ({exportResult.bytes_written} byte
            scritti in modo atomico).
          </div>
        )}
      </div>
    </section>
  );
};
