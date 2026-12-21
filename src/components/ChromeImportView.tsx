import React, { useState } from 'react';
import { api } from '../api/tauri';
import type { DuplicatePolicy, ImportCommitResult, ImportDryRunReport } from '../types';

interface ChromeImportViewProps {
  onImported: () => Promise<void>;
}

function fileBasename(path: string): string {
  return path.split(/[\\/]/).pop() || path;
}

export const ChromeImportView: React.FC<ChromeImportViewProps> = ({ onImported }) => {
  const [profileLabel, setProfileLabel] = useState('');
  const [duplicatePolicy, setDuplicatePolicy] = useState<DuplicatePolicy>('Skip');
  const [sourceFilePath, setSourceFilePath] = useState<string | null>(null);
  const [shredReady, setShredReady] = useState(false);

  const [report, setReport] = useState<ImportDryRunReport | null>(null);
  const [commitResult, setCommitResult] = useState<ImportCommitResult | null>(null);
  const [shredNotice, setShredNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handlePickCsv = async () => {
    setError(null);
    setShredNotice(null);
    try {
      const picked = await api.pickImportFilePath(
        'Seleziona il file CSV esportato da Chrome',
        ['csv'],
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

  const handlePreview = async () => {
    setError(null);
    setCommitResult(null);
    if (!profileLabel.trim()) {
      setError('Inserisci un profilo o email Chrome (es. nome@gmail.com) per isolare il namespace.');
      return;
    }
    if (!sourceFilePath) {
      setError('Seleziona prima il file CSV esportato da Chrome.');
      return;
    }
    setBusy(true);
    try {
      const dryRun = await api.previewImport({
        format: 'ChromeEdgeCsv',
        fileBytes: null,
        importPassword: null,
        importKeyfileBytes: null,
        chromeProfileLabel: profileLabel.trim(),
        sourceFilePath,
      });
      setReport(dryRun);
      setShredReady(true);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCommit = async () => {
    setError(null);
    if (!profileLabel.trim()) {
      setError('Inserisci il profilo Chrome di destinazione.');
      return;
    }
    if (!sourceFilePath) {
      setError('Seleziona il file CSV prima di confermare.');
      return;
    }
    setBusy(true);
    try {
      const res = await api.commitImportEntries({
        format: 'ChromeEdgeCsv',
        fileBytes: null,
        importPassword: null,
        importKeyfileBytes: null,
        duplicatePolicy,
        chromeProfileLabel: profileLabel.trim(),
        sourceFilePath,
      });
      setCommitResult(res);
      setShredReady(true);
      await onImported();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleShredCsv = async () => {
    setError(null);
    setShredNotice(null);
    if (!sourceFilePath) {
      setError('Seleziona ed esegui prima l\'anteprima o l\'importazione del file CSV da distruggere.');
      return;
    }
    try {
      const confirmed = window.confirm(
        'Vuoi sovrascrivere con dati casuali ed eliminare definitivamente il file CSV sorgente selezionato?',
      );
      if (!confirmed) return;
      setBusy(true);
      const res = await api.shredLocalFile(sourceFilePath);
      setSourceFilePath(null);
      setShredReady(false);
      setReport(null);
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
          <span className="field-label">
            File CSV Chrome (letto direttamente dal backend Rust, max 50 MiB)
          </span>
          <div className="actions-row">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => void handlePickCsv()}
              disabled={busy}
            >
              Seleziona file CSV Chrome…
            </button>
            {sourceFilePath && (
              <span className="status-pill status-pill-ok">
                CSV selezionato: {fileBasename(sourceFilePath)}
              </span>
            )}
          </div>
        </div>

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handlePreview()}
            disabled={busy || !sourceFilePath}
          >
            Anteprima Dry-Run Zero-Secret
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleCommit()}
            disabled={busy || !report || !sourceFilePath}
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
            disabled={busy || !sourceFilePath || !shredReady}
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
