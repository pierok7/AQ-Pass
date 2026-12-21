import React, { useRef, useState } from 'react';

const MAX_KEYFILE_UI_BYTES = 10 * 1024 * 1024; // 10 MiB

interface KeyfileDropZoneProps {
  hasKeyfile: boolean;
  byteLength: number;
  hasPickedPath?: boolean;
  generatedStatusText?: string | null;
  onLoadBytes: (bytes: Uint8Array) => void;
  onPickDiskPath?: () => void;
  onClear: () => void;
  disabled?: boolean;
  label?: string;
}

/**
 * Ephemeral in-RAM keyfile picker/dropzone (`MED-07`, `BAS-03`, `ADR-004`).
 * - Enforces 10 MiB UI cap before reading into memory.
 * - Zeroizes source `Uint8Array` via parent `useEphemeralBytes` callback.
 * - NEVER renders `file.name` or `file.path` in the DOM or persists them anywhere.
 */
export const KeyfileDropZone: React.FC<KeyfileDropZoneProps> = ({
  hasKeyfile,
  byteLength,
  hasPickedPath = false,
  generatedStatusText = null,
  onLoadBytes,
  onPickDiskPath,
  onClear,
  disabled = false,
  label = 'Keyfile opzionale (caricato solo in memoria RAM)',
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const readFileToRam = async (file: File) => {
    setLocalError(null);
    if (file.size === 0) {
      setLocalError('Il file selezionato è vuoto.');
      return;
    }
    if (file.size > MAX_KEYFILE_UI_BYTES) {
      setLocalError('Keyfile troppo grande: il limite massimo è 10 MiB.');
      return;
    }
    const buffer = await file.arrayBuffer();
    const raw = new Uint8Array(buffer);
    try {
      onLoadBytes(raw);
    } finally {
      raw.fill(0);
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      await readFileToRam(file);
    }
    e.target.value = '';
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    if (disabled) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      await readFileToRam(file);
    }
  };

  return (
    <div className="field-group">
      <span className="field-label">{label}</span>
      <div
        className={`dropzone ${dragging ? 'dropzone-active' : ''} ${hasKeyfile || hasPickedPath ? 'dropzone-loaded' : ''}`}
        onDragOver={(e) => {
          e.preventDefault();
          if (!disabled) setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => void handleDrop(e)}
        role="region"
        aria-label="Area caricamento keyfile in memoria"
      >
        <input
          ref={inputRef}
          type="file"
          className="sr-only-input"
          disabled={disabled}
          autoComplete="off"
          onChange={(e) => void handleFileChange(e)}
          aria-label="Seleziona file keyfile"
        />
        {hasKeyfile || hasPickedPath ? (
          <div className="dropzone-loaded-row">
            <span className="status-pill status-pill-ok">
              {generatedStatusText ??
                (hasPickedPath && !hasKeyfile
                  ? 'Keyfile selezionato da disco (percorso protetto non mostrato)'
                  : `Keyfile caricato in memoria (${byteLength} byte — nessun percorso salvato)`)}
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setLocalError(null);
                onClear();
              }}
              disabled={disabled}
            >
              {hasPickedPath && !hasKeyfile ? 'Rimuovi selezione' : 'Rimuovi dalla RAM'}
            </button>
          </div>
        ) : (
          <div className="dropzone-empty-row">
            <span className="muted-text">
              Trascina qui il Keyfile oppure selezionalo (max 10 MiB, solo RAM)
            </span>
            <div className="actions-row">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => inputRef.current?.click()}
                disabled={disabled}
              >
                Seleziona Keyfile
              </button>
              {onPickDiskPath && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={onPickDiskPath}
                  disabled={disabled}
                >
                  Seleziona da disco...
                </button>
              )}
            </div>
          </div>
        )}
      </div>
      {localError && (
        <div className="inline-error" role="alert">
          {localError}
        </div>
      )}
    </div>
  );
};
