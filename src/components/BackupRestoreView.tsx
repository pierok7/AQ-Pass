import React, { useState } from 'react';
import { api } from '../api/tauri';
import { useEphemeralBytes } from '../hooks/useEphemeralBytes';
import type {
  BackupManifest,
  BackupSnapshotEntry,
  RestoreVerificationDto,
  VaultStatus,
} from '../types';
import { KeyfileDropZone } from './KeyfileDropZone';

interface BackupRestoreViewProps {
  status: VaultStatus;
  onVaultRestoredAndLocked: (nextStatus: VaultStatus) => void;
}

export const BackupRestoreView: React.FC<BackupRestoreViewProps> = ({
  status,
  onVaultRestoredAndLocked,
}) => {
  const [backupDir, setBackupDir] = useState('');
  const [manifest, setManifest] = useState<BackupManifest | null>(null);
  const [lastCreated, setLastCreated] = useState<BackupSnapshotEntry | null>(null);
  const [selectedSnapshot, setSelectedSnapshot] = useState('');

  const [verifyPassword, setVerifyPassword] = useState('');
  const [verifyTotp, setVerifyTotp] = useState('');
  const verifyKeyfile = useEphemeralBytes();

  const [verification, setVerification] = useState<RestoreVerificationDto | null>(null);
  const [restoreDone, setRestoreDone] = useState<RestoreVerificationDto | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadManifest = async (dir: string) => {
    const data = await api.listBackups(dir);
    setManifest(data);
    if (data.snapshots.length > 0 && !selectedSnapshot) {
      setSelectedSnapshot(data.snapshots[data.snapshots.length - 1].filename);
    }
  };

  const handlePickBackupDir = async () => {
    setError(null);
    try {
      const picked = await api.pickDirectoryPath();
      if (!picked) return;
      setBackupDir(picked);
      setBusy(true);
      try {
        await loadManifest(picked);
      } catch {
        setManifest(null);
      } finally {
        setBusy(false);
      }
    } catch (err) {
      setError(`Impossibile selezionare la cartella backup: ${String(err)}`);
    }
  };

  const handleCreateBackup = async () => {
    setError(null);
    setVerification(null);
    setRestoreDone(null);
    if (!backupDir.trim()) {
      setError('Seleziona prima una cartella locale per i backup cifrati.');
      return;
    }
    setBusy(true);
    try {
      const snap = await api.createBackup(backupDir.trim());
      setLastCreated(snap);
      setSelectedSnapshot(snap.filename);
      await loadManifest(backupDir.trim());
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyRestore = async () => {
    setError(null);
    setVerification(null);
    if (!backupDir.trim() || !selectedSnapshot) {
      setError('Seleziona la cartella backup e uno snapshot da verificare.');
      return;
    }
    if (!verifyPassword) {
      setError('Inserisci la Master Password per eseguire il Test Restore non distruttivo.');
      return;
    }
    const kfBytes = verifyKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const res = await api.verifyBackupRestore({
        backupDir: backupDir.trim(),
        snapshotFilename: selectedSnapshot,
        masterPassword: verifyPassword,
        keyfileBytes: kfBytes,
        totpCode: status.has_totp_policy && verifyTotp.trim() ? verifyTotp.trim() : null,
      });
      setVerification(res);
    } catch (err) {
      setError(String(err));
    } finally {
      kfBytes?.fill(0);
      setBusy(false);
    }
  };

  const handleRestoreSnapshot = async () => {
    setError(null);
    setRestoreDone(null);
    if (!backupDir.trim() || !selectedSnapshot) {
      setError('Seleziona la cartella backup e uno snapshot da ripristinare.');
      return;
    }
    if (!verifyPassword) {
      setError('Inserisci la Master Password per autenticare il ripristino dello snapshot.');
      return;
    }
    const confirmed = window.confirm(
      `Confermi il ripristino dello snapshot "${selectedSnapshot}" sul vault attivo?\n\nVerrà creata automaticamente una copia di sicurezza pre-restore-*.aqp.bak prima della sostituzione e la sessione verrà bloccata al termine.`,
    );
    if (!confirmed) return;

    const kfBytes = verifyKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const res = await api.restoreBackup({
        backupDir: backupDir.trim(),
        snapshotFilename: selectedSnapshot,
        targetVaultPath: status.vault_path,
        masterPassword: verifyPassword,
        keyfileBytes: kfBytes,
        totpCode: status.has_totp_policy && verifyTotp.trim() ? verifyTotp.trim() : null,
      });
      setRestoreDone(res);
      setVerifyPassword('');
      setVerifyTotp('');
      verifyKeyfile.clear();
      const lockedStatus = await api.getVaultStatus().catch(() => ({
        ...status,
        unlocked: false,
        lock_reason: 'manual',
      }));
      onVaultRestoredAndLocked(lockedStatus);
    } catch (err) {
      setError(String(err));
    } finally {
      kfBytes?.fill(0);
      setBusy(false);
    }
  };

  return (
    <section className="panel-view stack-lg">
      <div className="panel-header">
        <div>
          <h2>Backup Cifrato, Test Restore &amp; Ripristino Atomico</h2>
          <p className="muted-text">
            Snapshot .aqp cifrati con manifest HMAC anti-tampering e copia automatica
            pre-restore-*.aqp.bak prima di ogni ripristino.
          </p>
        </div>
      </div>

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}

      <div className="card stack-md">
        <div className="field-group">
          <label htmlFor="backup-dir-input" className="field-label">
            Cartella Backup locale
          </label>
          <div className="input-row">
            <input
              id="backup-dir-input"
              type="text"
              className="text-input"
              value={backupDir}
              onChange={(e) => setBackupDir(e.target.value)}
              placeholder="Seleziona cartella backup locale..."
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => void handlePickBackupDir()}
              disabled={busy}
            >
              Scegli Cartella...
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleCreateBackup()}
              disabled={busy || !backupDir.trim()}
            >
              Crea Backup Cifrato
            </button>
          </div>
        </div>

        {lastCreated && (
          <div className="banner banner-ok" role="status">
            Snapshot creato: {lastCreated.filename} ({lastCreated.size_bytes} byte, SHA-256:{' '}
            {lastCreated.sha256_hex.slice(0, 16)}...)
          </div>
        )}

        {manifest && (
          <div className="stack-sm">
            <div className="actions-row-between">
              <h3>Snapshot nel Manifest ({manifest.snapshots.length})</h3>
              <span className="pill pill-ok">
                HMAC verificato ({manifest.manifest_hmac_hex.slice(0, 12)}...)
              </span>
            </div>

            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Selezione</th>
                    <th>File Snapshot</th>
                    <th>Dimensione</th>
                    <th>SHA-256</th>
                    <th>Data</th>
                  </tr>
                </thead>
                <tbody>
                  {manifest.snapshots.map((snap) => (
                    <tr key={snap.filename}>
                      <td>
                        <input
                          type="radio"
                          name="selected-snapshot"
                          checked={selectedSnapshot === snap.filename}
                          onChange={() => setSelectedSnapshot(snap.filename)}
                          aria-label={`Seleziona snapshot ${snap.filename}`}
                        />
                      </td>
                      <td className="mono-cell">{snap.filename}</td>
                      <td>{snap.size_bytes} B</td>
                      <td className="mono-cell">{snap.sha256_hex.slice(0, 16)}...</td>
                      <td>{new Date(snap.created_at).toLocaleString('it-IT')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      <div className="card stack-md">
        <h3>Verifica (Test Restore) o Ripristina Vault da Snapshot</h3>
        <p className="muted-text">
          Il Test Restore decifra lo snapshot in memoria RAM senza modificare il vault attivo. Il
          Ripristino crea automaticamente un file di salvaguardia pre-restore-*.aqp.bak prima di
          sostituire il vault attivo.
        </p>

        <div className="form-grid-2">
          <div className="field-group">
            <label htmlFor="backup-verify-pw" className="field-label">
              Master Password del Vault *
            </label>
            <input
              id="backup-verify-pw"
              type="password"
              className="text-input"
              value={verifyPassword}
              onChange={(e) => setVerifyPassword(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
            />
          </div>

          {status.has_totp_policy && (
            <div className="field-group">
              <label htmlFor="backup-verify-totp" className="field-label">
                Codice TOTP corrente (6 cifre)
              </label>
              <input
                id="backup-verify-totp"
                type="text"
                inputMode="numeric"
                maxLength={8}
                className="text-input mono-input"
                value={verifyTotp}
                onChange={(e) => setVerifyTotp(e.target.value)}
                placeholder="123456"
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </div>
          )}
        </div>

        {status.has_keyfile_policy && (
          <KeyfileDropZone
            hasKeyfile={verifyKeyfile.hasBytes}
            byteLength={verifyKeyfile.byteLength}
            onLoadBytes={verifyKeyfile.setBytes}
            onClear={verifyKeyfile.clear}
            disabled={busy}
            label="Keyfile del Vault (solo RAM)"
          />
        )}

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handleVerifyRestore()}
            disabled={busy || !selectedSnapshot}
          >
            Esegui Test Restore (Non Distruttivo)
          </button>
          <button
            type="button"
            className="btn btn-danger"
            onClick={() => void handleRestoreSnapshot()}
            disabled={busy || !selectedSnapshot}
          >
            Ripristina Vault da Snapshot
          </button>
        </div>

        {verification && (
          <div className="banner banner-ok" role="status">
            Test Restore SUPERATO su {verification.snapshot_filename}: AQVault v
            {verification.format_version} • {verification.entry_count} voci •{' '}
            {verification.folder_count} cartelle verificate in RAM.
          </div>
        )}

        {restoreDone && (
          <div className="banner banner-ok" role="status">
            Ripristino completato da {restoreDone.snapshot_filename} ({restoreDone.entry_count}{' '}
            voci). Copia di sicurezza pre-restore-*.aqp.bak creata automaticamente.
          </div>
        )}
      </div>
    </section>
  );
};
