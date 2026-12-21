import React, { useState } from 'react';
import { api } from '../api/tauri';
import { useEphemeralBytes } from '../hooks/useEphemeralBytes';
import type { DuplicatePolicy, ImportCommitResult, ImportDryRunReport } from '../types';

const MAX_IMPORT_UI_BYTES = 50 * 1024 * 1024; // 50 MiB

interface ChromeImportViewProps {
  onImported: () => Promise<void>;
}

export const ChromeImportView: React.FC<ChromeImportViewProps> = ({ onImported }) => {
  const [profileLabel, setProfileLabel] = useState('');
  const [duplicatePolicy, setDuplicatePolicy] = useState<DuplicatePolicy>('Skip');
  const csvBuffer = useEphemeralBytes();

  const [report, setReport] = useState<ImportDryRunReport | null>(null);
  const [commitResult, setCommitResult] = useState<ImportCommitResult | null>(null);
  const [shredNotice, setShredNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setError(null);
    setReport(null);
    setCommitResult(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_IMPORT_UI_BYTES) {
      setError('Il file CSV supera il limite massimo di 50 MiB.');
      e.target.value = '';
      return;
    }
    const raw = new Uint8Array(await file.arrayBuffer());
    try {
      csvBuffer.setBytes(raw);
    } finally {
      raw.fill(0);
      e.target.value = '';
    }
  };

  const handlePreview = async () => {
    setError(null);
    setCommitResult(null);
    if (!profileLabel.trim()) {
      setError('Inserisci un profilo o email Chrome (es. nome@gmail.com) per isolare il namespace.');
      return;
    }
    const bytes = csvBuffer.toArrayForIpc();
    if (!bytes) {
      setError('Seleziona prima il file CSV esportato da Chrome.');
      return;
    }
    setBusy(true);
    try {
      const dryRun = await api.previewImport({
        format: 'ChromeEdgeCsv',
        fileBytes: bytes,
        importPassword: null,
        importKeyfileBytes: null,
        chromeProfileLabel: profileLabel.trim(),
        sourceFilePath: null,
      });
      setReport(dryRun);
    } catch (err) {
      setError(String(err));
    } finally {
      bytes.fill(0);
      setBusy(false);
    }
  };

  const handleCommit = async () => {
    setError(null);
    if (!profileLabel.trim()) {
      setError('Inserisci il profilo Chrome di destinazione.');
      return;
    }
    const bytes = csvBuffer.toArrayForIpc();
    if (!bytes) {
      setError('Ricarica il file CSV prima di confermare.');
      return;
    }
    setBusy(true);
    try {
      const res = await api.commitImportEntries({
        format: 'ChromeEdgeCsv',
        fileBytes: bytes,
        importPassword: null,
        importKeyfileBytes: null,
        duplicatePolicy,
        chromeProfileLabel: profileLabel.trim(),
        sourceFilePath: null,
      });
      setCommitResult(res);
      csvBuffer.clear();
      await onImported();
    } catch (err) {
      setError(String(err));
    } finally {
      bytes.fill(0);
      setBusy(false);
    }
  };

  const handleShredCsv = async () => {
    setError(null);
    setShredNotice(null);
    try {
      const pickedPath = await api.pickLocalFileToShred(
        'Seleziona il CSV esportato da Chrome da distruggere',
        ['csv'],
      );
      if (!pickedPath) return;
      const confirmed = window.confirm(
        'Vuoi sovrascrivere con dati casuali ed eliminare definitivamente il file CSV selezionato?',
      );
      if (!confirmed) return;
      setBusy(true);
      const res = await api.shredLocalFile(pickedPath);
      setShredNotice(
        res.deleted
          ? `File CSV distrutto con successo (${res.bytes_overwritten} byte sovrascritti con CSPRNG + zeri ed eliminati).`
          : `File CSV sovrascritto (${res.bytes_overwritten} byte), ma la rimozione dal disco non è stata confermata.`,
      );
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
          <h2>Importa da Chrome (Sezione Separata per Profilo)</h2>
          <p className="muted-text">
            Le password importate restano isolate nel namespace Chrome — {profileLabel.trim() || 'email@gmail.com'} e
            possono essere promosse nel Vault principale in qualsiasi momento.
          </p>
        </div>
      </div>

      <div className="card stack-sm">
        <h3>Guida rapida offline (Export CSV da Google Chrome)</h3>
        <ol className="guide-list">
          <li>Apri Google Chrome e vai in Impostazioni → Compilazione automatica e password → Gestore delle password di Google.</li>
          <li>Apri la scheda Impostazioni del Gestore password e clicca Esporta password → Scarica file CSV.</li>
          <li>Importa il CSV qui sotto e usa il pulsante Distruggi CSV sorgente al termine dell&apos;importazione.</li>
        </ol>
      </div>

      <div className="card stack-md">
        <div className="form-grid-2">
          <div className="field-group">
            <label htmlFor="chrome-profile-label" className="field-label">
              Profilo Chrome / Email *
            </label>
            <input
              id="chrome-profile-label"
              type="text"
              className="text-input"
              value={profileLabel}
              onChange={(e) => setProfileLabel(e.target.value)}
              placeholder="es. mario.rossi@gmail.com"
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
          </div>

          <div className="field-group">
            <label htmlFor="chrome-dup-policy" className="field-label">
              Gestione duplicati nel profilo
            </label>
            <select
              id="chrome-dup-policy"
              className="select-input"
              value={duplicatePolicy}
              onChange={(e) => setDuplicatePolicy(e.target.value as DuplicatePolicy)}
              disabled={busy}
            >
              <option value="Skip">Salta duplicati (consigliato)</option>
              <option value="KeepBoth">Mantieni entrambi</option>
              <option value="Overwrite">Sovrascrivi nel profilo</option>
            </select>
          </div>
        </div>

        <div className="field-group">
          <label htmlFor="chrome-csv-file" className="field-label">
            File CSV Chrome (caricato solo in RAM, max 50 MiB)
          </label>
          <input
            id="chrome-csv-file"
            type="file"
            accept=".csv,text/csv"
            className="file-input"
            onChange={(e) => void handleFileSelect(e)}
            disabled={busy}
          />
          {csvBuffer.hasBytes && (
            <span className="status-pill status-pill-ok">
              CSV caricato in memoria ({csvBuffer.byteLength} byte)
            </span>
          )}
        </div>

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handlePreview()}
            disabled={busy || !csvBuffer.hasBytes}
          >
            Anteprima Dry-Run Zero-Secret
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleCommit()}
            disabled={busy || !report || !csvBuffer.hasBytes}
          >
            Importa in Chrome — {profileLabel.trim() || 'Profilo'}
          </button>
        </div>

        {error && (
          <div className="banner banner-error" role="alert">
            {error}
          </div>
        )}

        {report && (
          <div className="stack-sm">
            <div className="stats-strip">
              <span className="pill">Totale lette: {report.total_incoming}</span>
              <span className="pill pill-ok">Nuove: {report.new_count}</span>
              <span className="pill pill-warn">Duplicati: {report.duplicate_count}</span>
              <span className="pill">Avvisi: {report.warning_count}</span>
            </div>

            {report.warnings.length > 0 && (
              <div className="banner banner-warn">
                <strong>Avvisi di parsing:</strong>
                <ul className="compact-list">
                  {report.warnings.map((w, idx) => (
                    <li key={`cw-${idx}`}>
                      Riga {w.record_index}: {w.message}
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
                    <th>URL</th>
                    <th>Stato</th>
                  </tr>
                </thead>
                <tbody>
                  {report.preview.slice(0, 50).map((row) => (
                    <tr key={`chrome-prev-${row.incoming_index}`}>
                      <td>{row.title}</td>
                      <td>{row.username || '—'}</td>
                      <td>{row.urls[0] || '—'}</td>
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
            Importazione Chrome completata: {commitResult.added} aggiunte, {commitResult.overwritten}{' '}
            aggiornate, {commitResult.skipped} saltate.
          </div>
        )}
      </div>

      <div className="card stack-sm">
        <div className="actions-row-between">
          <div>
            <h3>Distruggi CSV sorgente (Shred)</h3>
            <p className="muted-text">
              Sovrascrive il file CSV in chiaro con byte casuali CSPRNG + zeri e lo elimina dal disco.
              Nota tecnica: su SSD moderni con wear-leveling o TRIM la sovrascrittura logica riduce
              il rischio ma non garantisce la cancellazione fisica di blocchi rimappati dal controller.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-danger"
            onClick={() => void handleShredCsv()}
            disabled={busy}
          >
            Distruggi CSV sorgente (Shred)
          </button>
        </div>
        {shredNotice && (
          <div className="banner banner-ok" role="status">
            {shredNotice}
          </div>
        )}
      </div>
    </section>
  );
};
