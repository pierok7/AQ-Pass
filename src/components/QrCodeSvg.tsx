import React, { useMemo } from 'react';
import type { QrMatrixDto } from '../types';

interface QrCodeSvgProps {
  matrix: QrMatrixDto;
  label?: string;
}

/**
 * 100% offline deterministic SVG renderer for `QrMatrixDto { size, modules }`.
 * Uses a single `<path>` inside `<svg viewBox="0 0 N N">` with quiet-zone margin:
 * zero inline styles, zero `dangerouslySetInnerHTML`, zero network requests.
 */
export const QrCodeSvg: React.FC<QrCodeSvgProps> = ({
  matrix,
  label = 'Codice QR TOTP offline',
}) => {
  const quietZone = 4;
  const totalSize = matrix.size + quietZone * 2;

  const pathData = useMemo(() => {
    const { size, modules } = matrix;
    if (size <= 0 || modules.length < size * size) {
      return '';
    }
    const parts: string[] = [];
    for (let y = 0; y < size; y += 1) {
      const rowOffset = y * size;
      for (let x = 0; x < size; x += 1) {
        if (modules[rowOffset + x]) {
          parts.push(`M${x + quietZone},${y + quietZone}h1v1h-1z`);
        }
      }
    }
    return parts.join('');
  }, [matrix]);

  if (!pathData) {
    return null;
  }

  return (
    <div className="qr-frame" role="img" aria-label={label}>
      <svg
        className="qr-svg"
        viewBox={`0 0 ${totalSize} ${totalSize}`}
        shapeRendering="crispEdges"
        focusable="false"
        aria-hidden="true"
      >
        <rect className="qr-bg" x="0" y="0" width={totalSize} height={totalSize} />
        <path className="qr-fg" d={pathData} />
      </svg>
    </div>
  );
};
