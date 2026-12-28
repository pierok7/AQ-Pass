import React from 'react';

interface RecoveryCodesPreviewProps {
  codes: string[];
}

export const RecoveryCodesPreview: React.FC<RecoveryCodesPreviewProps> = ({ codes }) => {
  if (codes.length === 0) {
    return null;
  }

  const label =
    codes.length === 1
      ? 'Rilevato 1 codice di recupero pronto per il salvataggio'
      : `Rilevati ${codes.length} codici di recupero pronti per il salvataggio`;

  return (
    <div className="recovery-preview" aria-live="polite">
      <div className="recovery-preview-count">{label}</div>
      <div className="recovery-preview-tags">
        {codes.map((code, idx) => (
          <span key={`preview-rc-${idx}-${code}`} className="recovery-preview-tag mono-cell">
            {code}
          </span>
        ))}
      </div>
    </div>
  );
};
