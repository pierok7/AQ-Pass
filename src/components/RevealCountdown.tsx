import React from 'react';

/**
 * Pure CSS progress bar (20 discrete 5% steps) — ZERO inline `style="..."` for strict CSP (`MED-06`).
 */
interface CountdownBarProps {
  remaining: number;
  total: number;
  tone?: 'accent' | 'warn' | 'danger';
  ariaLabel?: string;
}

export const CountdownBar: React.FC<CountdownBarProps> = ({
  remaining,
  total,
  tone = 'accent',
  ariaLabel = 'Tempo rimanente',
}) => {
  const safeTotal = total > 0 ? total : 30;
  const clamped = Math.max(0, Math.min(safeTotal, remaining));
  const step = Math.round((clamped / safeTotal) * 20);
  const toneClass =
    tone === 'danger' || clamped <= 5
      ? 'progress-fill-danger'
      : tone === 'warn' || clamped <= 10
        ? 'progress-fill-warn'
        : 'progress-fill-accent';

  return (
    <div
      className="progress-track"
      role="progressbar"
      aria-label={ariaLabel}
      aria-valuemin={0}
      aria-valuemax={safeTotal}
      aria-valuenow={clamped}
    >
      <div className={`progress-fill ${toneClass} progress-step-${step}`} />
    </div>
  );
};

export interface PasswordStrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  tierClass: 'strength-0' | 'strength-1' | 'strength-2' | 'strength-3' | 'strength-4';
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  if (!password) {
    return { score: 0, label: 'Vuota', tierClass: 'strength-0' };
  }
  let points = 0;
  if (password.length >= 10) points += 1;
  if (password.length >= 14) points += 1;
  const variety =
    (/[a-z]/.test(password) ? 1 : 0) +
    (/[A-Z]/.test(password) ? 1 : 0) +
    (/[0-9]/.test(password) ? 1 : 0) +
    (/[^a-zA-Z0-9]/.test(password) ? 1 : 0);
  if (variety >= 3) points += 1;
  if (variety === 4 && password.length >= 16) points += 1;

  if (points <= 1) return { score: 1, label: 'Debole', tierClass: 'strength-1' };
  if (points === 2) return { score: 2, label: 'Discreta', tierClass: 'strength-2' };
  if (points === 3) return { score: 3, label: 'Forte', tierClass: 'strength-3' };
  return { score: 4, label: 'Eccellente', tierClass: 'strength-4' };
}

interface PasswordStrengthMeterProps {
  password: string;
}

export const PasswordStrengthMeter: React.FC<PasswordStrengthMeterProps> = ({ password }) => {
  const result = evaluatePasswordStrength(password);
  return (
    <div className="strength-meter" aria-live="polite">
      <div className="strength-bars" aria-hidden="true">
        <span className={`strength-seg ${result.score >= 1 ? result.tierClass : ''}`} />
        <span className={`strength-seg ${result.score >= 2 ? result.tierClass : ''}`} />
        <span className={`strength-seg ${result.score >= 3 ? result.tierClass : ''}`} />
        <span className={`strength-seg ${result.score >= 4 ? result.tierClass : ''}`} />
      </div>
      <span className={`strength-label ${result.tierClass}`}>
        Forza: {result.label} ({password.length} caratteri)
      </span>
    </div>
  );
};
