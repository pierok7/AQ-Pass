import React, { useState } from 'react';
import { api } from '../api/tauri';
import { useEphemeralBytes } from '../hooks/useEphemeralBytes';
import type {
  MfaEnrollmentBeginResponse,
  MfaEnrollmentConfirmResponse,
  VaultStatus,
} from '../types';
import { KeyfileDropZone } from './KeyfileDropZone';
import { QrCodeSvg } from './QrCodeSvg';
import { PasswordStrengthMeter } from './RevealCountdown';

interface SecurityMfaModalProps {
  status: VaultStatus;
  onStatusUpdated: (next: VaultStatus) => void;
  onClose: () => void;
}

export function formatProtectionBadge(
  level: string | null | undefined,
  hasTotpPolicy = false,
): string {
  if (level === 'tpm_cng') return 'TPM/CNG';
  if (level === 'dpapi_user') return 'DPAPI Utente';
  if (hasTotpPolicy) return 'PC non autorizzato (solo sessione ERK)';
  return 'Solo Password';
}

export const SecurityMfaModal: React.FC<SecurityMfaModalProps> = ({
  status,
  onStatusUpdated,
  onClose,
}) => {
  const [section, setSection] = useState<'password' | 'mfa' | 'keyfile'>('mfa');

  // ADR-004: DPAPI-protected remembered keyfile path management (unlocked vault only)
  const [rememberedKeyfilePath, setRememberedKeyfilePath] = useState<string | null>(null);
  const [rememberedKeyfileLoaded, setRememberedKeyfileLoaded] = useState(false);

  // Change Master Password (ALT-07 / CERT-CRIT-01)
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [removeKeyfile, setRemoveKeyfile] = useState(false);
  const [pwCurrentTotp, setPwCurrentTotp] = useState('');
  const newKeyfile = useEphemeralBytes();

  // MFA 2-step enrollment (BAS-01) / disable / 2-step rotate
  const [currentMasterPassword, setCurrentMasterPassword] = useState('');
  const currentKeyfile = useEphemeralBytes();
  const [mfaVerifyMethod, setMfaVerifyMethod] = useState<'totp' | 'recovery' | 'erk'>('totp');
  const [currentMfaFactorInput, setCurrentMfaFactorInput] = useState('');
  const [pendingEnroll, setPendingEnroll] = useState<MfaEnrollmentBeginResponse | null>(null);
  const [verifyTotpCode, setVerifyTotpCode] = useState('');
  const [confirmedEnroll, setConfirmedEnroll] = useState<MfaEnrollmentConfirmResponse | null>(null);
  const [pendingRotation, setPendingRotation] = useState<MfaEnrollmentBeginResponse | null>(null);
  const [rotationNewTotpCode, setRotationNewTotpCode] = useState('');
  const [rotationConfirmed, setRotationConfirmed] = useState<MfaEnrollmentConfirmResponse | null>(
    null,
  );

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleLoadRememberedKeyfilePath = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const path = await api.getRememberedKeyfilePath();
      setRememberedKeyfilePath(path);
      setRememberedKeyfileLoaded(true);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateRememberedKeyfilePath = async () => {
    if (!status.has_keyfile_policy) return;
    setError(null);
    setNotice(null);
    try {
      const picked = await api.pickKeyfileOpenPath();
      if (!picked) return;
      setBusy(true);
      await api.setRememberedKeyfilePath(picked);
      setRememberedKeyfilePath(picked);
      setRememberedKeyfileLoaded(true);
      setNotice('Percorso Keyfile aggiornato e memorizzato in modo protetto (DPAPI Windows).');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveRememberedKeyfilePath = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await api.setRememberedKeyfilePath(null);
      setRememberedKeyfilePath(null);
      setRememberedKeyfileLoaded(true);
      setNotice('Percorso Keyfile memorizzato rimosso.');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSyncPairingBundle = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const updated = await api.syncMfaPairingBundle();
      onStatusUpdated(updated);
      setNotice(
        'Vault preparato per il Multi-Device Pairing: ora puoi associare altri PC usando la Emergency Recovery Key (AQ-ERK-v1).',
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUnpairLocalDevice = async () => {
    setError(null);
    setNotice(null);
    const ok = window.confirm(
      "Vuoi rimuovere l'autorizzazione MFA locale (Windows DPAPI) da questo PC? Verrà rimosso solo il record DPAPI locale senza toccare il file .aqp né gli altri PC.",
    );
    if (!ok) return;
    setBusy(true);
    try {
      const updated = await api.unpairLocalDeviceMfa();
      onStatusUpdated(updated);
      setNotice(
        'Autorizzazione MFA locale rimossa da questo PC (il file .aqp e gli altri PC non sono stati toccati).',
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const buildCurrentMfaFactorParams = () => {
    const trimmed = currentMfaFactorInput.trim();
    return {
      currentTotpCode: mfaVerifyMethod === 'totp' && trimmed ? trimmed : null,
      currentRecoveryCode: mfaVerifyMethod === 'recovery' && trimmed ? trimmed : null,
      currentErk: mfaVerifyMethod === 'erk' && trimmed ? trimmed : null,
    };
  };

  const handleChangeMasterPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!currentMasterPassword) {
      setError('Inserisci la Master Password corrente per autorizzare il cambio.');
      return;
    }
    if (status.has_totp_policy && !pwCurrentTotp.trim()) {
      setError('Inserisci il codice TOTP corrente per autorizzare il cambio Master Password.');
      return;
    }
    if (newPassword.length < 10) {
      setError('La nuova Master Password deve contenere almeno 10 caratteri.');
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setError('Le due Master Password non coincidono.');
      return;
    }
    const currentKfBytes = currentKeyfile.toArrayForIpc();
    const newKfBytes = removeKeyfile ? null : newKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const updated = await api.changeMasterPassword({
        currentMasterPassword,
        currentKeyfileBytes: currentKfBytes,
        currentTotpCode: status.has_totp_policy ? pwCurrentTotp.trim() : null,
        newMasterPassword: newPassword,
        newKeyfileBytes: newKfBytes,
        removeKeyfile: status.has_keyfile_policy ? removeKeyfile : null,
      });
      setCurrentMasterPassword('');
      setPwCurrentTotp('');
      setNewPassword('');
      setConfirmNewPassword('');
      if (removeKeyfile || newKfBytes !== null) {
        setRememberedKeyfilePath(null);
        setRememberedKeyfileLoaded(false);
      }
      setRemoveKeyfile(false);
      currentKeyfile.clear();
      newKeyfile.clear();
      onStatusUpdated(updated);
      setNotice('Master Password aggiornata con successo (rekey atomico completato).');
    } catch (err) {
      setError(String(err));
    } finally {
      currentKfBytes?.fill(0);
      newKfBytes?.fill(0);
      setBusy(false);
    }
  };

  const handleBeginMfa = async () => {
    setError(null);
    setNotice(null);
    setConfirmedEnroll(null);
    setRotationConfirmed(null);
    setBusy(true);
    try {
      const begin = await api.beginMfaEnrollment(null);
      setPendingEnroll(begin);
      setVerifyTotpCode('');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!verifyTotpCode.trim()) {
      setError('Inserisci il codice TOTP a 6 cifre generato dalla tua app Authenticator.');
      return;
    }
    if (!currentMasterPassword) {
      setError('Inserisci la Master Password corrente per confermare il rekey MFA.');
      return;
    }
    const currentKfBytes = currentKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const confirmed = await api.confirmMfaEnrollment({
        totpCodeInput: verifyTotpCode.trim(),
        currentMasterPassword,
        currentKeyfileBytes: currentKfBytes,
      });
      setPendingEnroll(null);
      setVerifyTotpCode('');
      setCurrentMasterPassword('');
      currentKeyfile.clear();
      setConfirmedEnroll(confirmed);
      onStatusUpdated(confirmed.status);
    } catch (err) {
      setError(String(err));
    } finally {
      currentKfBytes?.fill(0);
      setBusy(false);
    }
  };

  const handleDisableMfa = async () => {
    setError(null);
    setNotice(null);
    if (!currentMasterPassword) {
      setError('Inserisci la Master Password corrente per disattivare MFA.');
      return;
    }
    if (!currentMfaFactorInput.trim()) {
      setError('Inserisci il codice TOTP corrente, un codice di recupero oppure la ERK.');
      return;
    }
    const ok = window.confirm(
      'Vuoi disattivare la protezione MFA TOTP su questo vault? Il file .aqp verrà ricifrato.',
    );
    if (!ok) return;
    const currentKfBytes = currentKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const updated = await api.disableVaultMfa({
        currentMasterPassword,
        currentKeyfileBytes: currentKfBytes,
        ...buildCurrentMfaFactorParams(),
      });
      setCurrentMasterPassword('');
      setCurrentMfaFactorInput('');
      setPendingRotation(null);
      currentKeyfile.clear();
      onStatusUpdated(updated);
      setNotice('MFA TOTP disattivata e vault ricifrato in modo atomico.');
    } catch (err) {
      setError(String(err));
    } finally {
      currentKfBytes?.fill(0);
      setBusy(false);
    }
  };

  const handleBeginRotateMfa = async () => {
    setError(null);
    setNotice(null);
    setRotationConfirmed(null);
    const ok = window.confirm(
      'Vuoi avviare la rotazione del seed TOTP, dei codici di recupero e della Emergency Recovery Key (ERK)? I vecchi codici verranno invalidati dopo la conferma del nuovo codice TOTP.',
    );
    if (!ok) return;
    setBusy(true);
    try {
      const begin = await api.beginMfaRotation(null);
      setPendingRotation(begin);
      setRotationNewTotpCode('');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmRotateMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!rotationNewTotpCode.trim()) {
      setError('Inserisci il primo codice TOTP a 6 cifre generato dal nuovo QR Code.');
      return;
    }
    if (!currentMasterPassword) {
      setError('Inserisci la Master Password corrente per completare la rotazione MFA.');
      return;
    }
    if (!currentMfaFactorInput.trim()) {
      setError('Inserisci il codice TOTP corrente, un codice di recupero oppure la ERK.');
      return;
    }
    const currentKfBytes = currentKeyfile.toArrayForIpc();
    setBusy(true);
    try {
      const confirmed = await api.confirmMfaRotation({
        newTotpCode: rotationNewTotpCode.trim(),
        currentMasterPassword,
        currentKeyfileBytes: currentKfBytes,
        ...buildCurrentMfaFactorParams(),
      });
      setPendingRotation(null);
      setRotationNewTotpCode('');
      setCurrentMasterPassword('');
      setCurrentMfaFactorInput('');
      currentKeyfile.clear();
      setRotationConfirmed(confirmed);
      onStatusUpdated(confirmed.status);
      setNotice('Rotazione MFA completata con successo.');
    } catch (err) {
      setError(String(err));
    } finally {
      currentKfBytes?.fill(0);
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Sicurezza Vault e MFA">
      <div className="modal-card stack-md">
        <div className="actions-row-between">
          <div>
            <h2>Sicurezza Vault &amp; MFA</h2>
            <div className="policy-strip">
              <span
                className={`pill ${
                  status.has_totp_policy && status.mfa_protection_level === null ? 'pill-warn' : ''
                }`}
              >
                Protezione MFA:{' '}
                {formatProtectionBadge(status.mfa_protection_level, status.has_totp_policy)}
              </span>
              {status.has_totp_policy && <span className="pill pill-ok">MFA Attiva</span>}
              {status.has_erk_recovery && <span className="pill pill-accent">ERK v2 Attiva</span>}
              {status.has_totp_policy && (
                <span className={`pill ${status.has_mfa_pairing_bundle ? 'pill-ok' : 'pill-warn'}`}>
                  {status.has_mfa_pairing_bundle
                    ? 'Multi-Device Pairing: Attivo'
                    : 'Multi-Device Pairing: Non preparato (v1.2.1)'}
                </span>
              )}
            </div>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Chiudi modale">
            Chiudi
          </button>
        </div>

        <div className="mode-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={section === 'mfa'}
            className={`tab-btn ${section === 'mfa' ? 'tab-btn-active' : ''}`}
            onClick={() => {
              setSection('mfa');
              setRememberedKeyfilePath(null);
              setRememberedKeyfileLoaded(false);
              setError(null);
              setNotice(null);
            }}
          >
            MFA &amp; Recovery Kit
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={section === 'password'}
            className={`tab-btn ${section === 'password' ? 'tab-btn-active' : ''}`}
            onClick={() => {
              setSection('password');
              setRememberedKeyfilePath(null);
              setRememberedKeyfileLoaded(false);
              setError(null);
              setNotice(null);
            }}
          >
            Cambia Master Password
          </button>
          {status.unlocked && (
            <button
              type="button"
              role="tab"
              aria-selected={section === 'keyfile'}
              className={`tab-btn ${section === 'keyfile' ? 'tab-btn-active' : ''}`}
              onClick={() => {
                setSection('keyfile');
                setError(null);
                setNotice(null);
              }}
            >
              Percorso Keyfile
            </button>
          )}
        </div>

        {error && (
          <div className="banner banner-error" role="alert">
            {error}
          </div>
        )}
        {notice && (
          <div className="banner banner-ok" role="status">
            {notice}
          </div>
        )}

        {section === 'keyfile' && status.unlocked ? (
          <div className="stack-md">
            <p className="muted-text">
              Gestisci il percorso locale del Keyfile cifrato con DPAPI Windows (opt-in). Il
              contenuto del Keyfile non viene mai copiato né salvato: viene memorizzato solo il
              percorso per velocizzare lo sblocco.
            </p>

            {!status.has_keyfile_policy && (
              <div className="banner banner-info" role="note">
                Questo vault non utilizza un Keyfile: il salvataggio del percorso Keyfile è
                disabilitato. Puoi comunque rimuovere un eventuale percorso residuo.
              </div>
            )}

            {rememberedKeyfileLoaded ? (
              <div className="field-group">
                <span className="field-label">Percorso Keyfile memorizzato</span>
                {rememberedKeyfilePath ? (
                  <code className="code-block">{rememberedKeyfilePath}</code>
                ) : (
                  <span className="muted-text">
                    Nessun percorso Keyfile memorizzato per questo vault.
                  </span>
                )}
              </div>
            ) : (
              <p className="muted-text">
                Per sicurezza il percorso viene letto da DPAPI solo su richiesta esplicita.
              </p>
            )}

            <div className="actions-row">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleLoadRememberedKeyfilePath()}
                disabled={busy}
              >
                {rememberedKeyfileLoaded
                  ? 'Aggiorna visualizzazione'
                  : 'Visualizza percorso memorizzato'}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handleUpdateRememberedKeyfilePath()}
                disabled={busy || !status.has_keyfile_policy}
              >
                Aggiorna percorso Keyfile...
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => void handleRemoveRememberedKeyfilePath()}
                disabled={busy}
              >
                Dimentica percorso
              </button>
            </div>
          </div>
        ) : section === 'password' ? (
          <form className="stack-md" onSubmit={(e) => void handleChangeMasterPassword(e)} autoComplete="off">
            <div className="field-group">
              <label htmlFor="sec-cur-pw" className="field-label">
                Master Password corrente *
              </label>
              <input
                id="sec-cur-pw"
                type="password"
                className="text-input"
                value={currentMasterPassword}
                onChange={(e) => setCurrentMasterPassword(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </div>

            {status.has_keyfile_policy && (
              <KeyfileDropZone
                hasKeyfile={currentKeyfile.hasBytes}
                byteLength={currentKeyfile.byteLength}
                onLoadBytes={currentKeyfile.setBytes}
                onClear={currentKeyfile.clear}
                disabled={busy}
                label="Keyfile corrente obbligatorio (solo RAM)"
              />
            )}

            {status.has_totp_policy && (
              <div className="field-group">
                <label htmlFor="sec-cur-totp" className="field-label">
                  Codice TOTP corrente (6 cifre) *
                </label>
                <input
                  id="sec-cur-totp"
                  type="text"
                  inputMode="numeric"
                  maxLength={8}
                  className="text-input mono-input"
                  value={pwCurrentTotp}
                  onChange={(e) => setPwCurrentTotp(e.target.value)}
                  placeholder="123456"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={busy}
                />
              </div>
            )}

            <div className="field-group">
              <label htmlFor="sec-new-pw" className="field-label">
                Nuova Master Password (minimo 10 caratteri) *
              </label>
              <input
                id="sec-new-pw"
                type="password"
                className="text-input"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
              {newPassword.length > 0 && <PasswordStrengthMeter password={newPassword} />}
            </div>

            <div className="field-group">
              <label htmlFor="sec-confirm-pw" className="field-label">
                Conferma nuova Master Password *
              </label>
              <input
                id="sec-confirm-pw"
                type="password"
                className="text-input"
                value={confirmNewPassword}
                onChange={(e) => setConfirmNewPassword(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </div>

            {status.has_keyfile_policy && (
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={removeKeyfile}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setRemoveKeyfile(checked);
                    if (checked) {
                      newKeyfile.clear();
                    }
                  }}
                  disabled={busy}
                />
                <span>Rimuovi definitivamente il Keyfile dal vault</span>
              </label>
            )}

            {!removeKeyfile && (
              <KeyfileDropZone
                hasKeyfile={newKeyfile.hasBytes}
                byteLength={newKeyfile.byteLength}
                onLoadBytes={newKeyfile.setBytes}
                onClear={newKeyfile.clear}
                disabled={busy}
                label={
                  status.has_keyfile_policy
                    ? 'Nuovo Keyfile opzionale (lascia vuoto per mantenere il Keyfile corrente)'
                    : 'Nuovo Keyfile opzionale (aggiungi protezione Keyfile al vault)'
                }
              />
            )}

            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Rekey Argon2id in corso...' : 'Aggiorna Master Password'}
            </button>
          </form>
        ) : (
          <div className="stack-md">
            {confirmedEnroll && (
              <div className="mfa-enroll-box stack-sm">
                <h3>MFA Attivata — Salva Codici di Recupero ed ERK</h3>
                <span className="pill">
                  Livello protezione: {formatProtectionBadge(confirmedEnroll.protection_level)}
                </span>
                <div className="field-group">
                  <span className="field-label">Emergency Recovery Key (AQ-ERK-v1)</span>
                  <code className="code-block code-block-erk">
                    {confirmedEnroll.emergency_recovery_key}
                  </code>
                </div>
                <div className="field-group">
                  <span className="field-label">8 Codici di Recupero monouso</span>
                  <ul className="recovery-grid">
                    {confirmedEnroll.recovery_codes.map((c) => (
                      <li key={c} className="recovery-item">
                        <code>{c}</code>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {rotationConfirmed && (
              <div className="mfa-enroll-box stack-sm">
                <h3>Rotazione MFA Completata — Salva i Nuovi Codici ed ERK</h3>
                <span className="pill">
                  Livello protezione: {formatProtectionBadge(rotationConfirmed.protection_level)}
                </span>
                <div className="field-group">
                  <span className="field-label">Nuova Emergency Recovery Key (AQ-ERK-v1)</span>
                  <code className="code-block code-block-erk">
                    {rotationConfirmed.emergency_recovery_key}
                  </code>
                </div>
                <div className="field-group">
                  <span className="field-label">8 Nuovi Codici di Recupero monouso</span>
                  <ul className="recovery-grid">
                    {rotationConfirmed.recovery_codes.map((c) => (
                      <li key={c} className="recovery-item">
                        <code>{c}</code>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {!status.has_totp_policy && !pendingEnroll && (
              <div className="stack-sm">
                <p className="muted-text">
                  Attiva la verifica in due passaggi (TOTP) con conferma obbligatoria del primo
                  codice prima di scrivere il file .aqp su disco.
                </p>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void handleBeginMfa()}
                  disabled={busy}
                >
                  Avvia Attivazione MFA (Step 1)
                </button>
              </div>
            )}

            {pendingEnroll && (
              <form className="stack-md" onSubmit={(e) => void handleConfirmMfa(e)} autoComplete="off">
                <h3>Step 1: Scansiona il QR Code offline</h3>
                <div className="qr-center">
                  <QrCodeSvg matrix={pendingEnroll.qr_matrix} label="QR Code attivazione MFA" />
                </div>
                <div className="field-group">
                  <span className="field-label">URI TOTP (otpauth://)</span>
                  <code className="code-block">{pendingEnroll.otpauth_uri}</code>
                </div>

                <h3>Step 2: Verifica il primo codice TOTP (obbligatorio)</h3>
                <div className="field-group">
                  <label htmlFor="mfa-verify-totp" className="field-label">
                    Codice TOTP a 6 cifre dall&apos;app Authenticator *
                  </label>
                  <input
                    id="mfa-verify-totp"
                    type="text"
                    inputMode="numeric"
                    maxLength={8}
                    className="text-input mono-input"
                    value={verifyTotpCode}
                    onChange={(e) => setVerifyTotpCode(e.target.value)}
                    placeholder="123456"
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="mfa-confirm-pw" className="field-label">
                    Master Password corrente *
                  </label>
                  <input
                    id="mfa-confirm-pw"
                    type="password"
                    className="text-input"
                    value={currentMasterPassword}
                    onChange={(e) => setCurrentMasterPassword(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                {status.has_keyfile_policy && (
                  <KeyfileDropZone
                    hasKeyfile={currentKeyfile.hasBytes}
                    byteLength={currentKeyfile.byteLength}
                    onLoadBytes={currentKeyfile.setBytes}
                    onClear={currentKeyfile.clear}
                    disabled={busy}
                    label="Keyfile corrente obbligatorio (solo RAM)"
                  />
                )}

                <div className="actions-row">
                  <button type="submit" className="btn btn-primary" disabled={busy}>
                    Conferma e Attiva MFA
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={() => setPendingEnroll(null)}
                    disabled={busy}
                  >
                    Annulla
                  </button>
                </div>
              </form>
            )}

            {status.has_totp_policy && pendingRotation && (
              <form className="stack-md" onSubmit={(e) => void handleConfirmRotateMfa(e)} autoComplete="off">
                <h3>Rotazione MFA — Step 1: Scansiona il nuovo QR Code offline</h3>
                <div className="qr-center">
                  <QrCodeSvg matrix={pendingRotation.qr_matrix} label="Nuovo QR Code MFA ruotato" />
                </div>
                <div className="field-group">
                  <span className="field-label">Secret Base32</span>
                  <code className="code-block">{pendingRotation.secret_base32}</code>
                </div>
                <div className="field-group">
                  <span className="field-label">URI TOTP (otpauth://)</span>
                  <code className="code-block">{pendingRotation.otpauth_uri}</code>
                </div>

                <h3>Step 2: Conferma nuovo codice TOTP e credenziali correnti</h3>
                <div className="field-group">
                  <label htmlFor="mfa-rot-new-totp" className="field-label">
                    Primo codice TOTP (6 cifre) dal nuovo QR *
                  </label>
                  <input
                    id="mfa-rot-new-totp"
                    type="text"
                    inputMode="numeric"
                    maxLength={8}
                    className="text-input mono-input"
                    value={rotationNewTotpCode}
                    onChange={(e) => setRotationNewTotpCode(e.target.value)}
                    placeholder="123456"
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                <div className="field-group">
                  <label htmlFor="mfa-rot-pw" className="field-label">
                    Master Password corrente *
                  </label>
                  <input
                    id="mfa-rot-pw"
                    type="password"
                    className="text-input"
                    value={currentMasterPassword}
                    onChange={(e) => setCurrentMasterPassword(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                {status.has_keyfile_policy && (
                  <KeyfileDropZone
                    hasKeyfile={currentKeyfile.hasBytes}
                    byteLength={currentKeyfile.byteLength}
                    onLoadBytes={currentKeyfile.setBytes}
                    onClear={currentKeyfile.clear}
                    disabled={busy}
                    label="Keyfile corrente (solo RAM)"
                  />
                )}

                <div className="field-group">
                  <label htmlFor="mfa-rot-factor-method" className="field-label">
                    Verifica fattore MFA corrente *
                  </label>
                  <select
                    id="mfa-rot-factor-method"
                    className="text-input"
                    value={mfaVerifyMethod}
                    onChange={(e) => {
                      setMfaVerifyMethod(e.target.value as 'totp' | 'recovery' | 'erk');
                      setCurrentMfaFactorInput('');
                    }}
                    disabled={busy}
                  >
                    <option value="totp">Codice TOTP corrente</option>
                    <option value="recovery">Codice di recupero</option>
                    <option value="erk">Emergency Recovery Key (ERK)</option>
                  </select>
                </div>

                <div className="field-group">
                  <label htmlFor="mfa-rot-cur-factor" className="field-label">
                    {mfaVerifyMethod === 'totp'
                      ? 'Codice TOTP corrente *'
                      : mfaVerifyMethod === 'recovery'
                        ? 'Codice di recupero corrente *'
                        : 'Emergency Recovery Key (AQ-ERK-v1-...) *'}
                  </label>
                  <input
                    id="mfa-rot-cur-factor"
                    type="text"
                    className="text-input mono-input"
                    value={currentMfaFactorInput}
                    onChange={(e) => setCurrentMfaFactorInput(e.target.value)}
                    placeholder={
                      mfaVerifyMethod === 'totp'
                        ? '123456'
                        : mfaVerifyMethod === 'recovery'
                          ? 'ABCD-EFGH-IJKL'
                          : 'AQ-ERK-v1-...'
                    }
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                <div className="actions-row">
                  <button type="submit" className="btn btn-primary" disabled={busy}>
                    Conferma Rotazione MFA
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={() => {
                      setPendingRotation(null);
                      setRotationNewTotpCode('');
                    }}
                    disabled={busy}
                  >
                    Annulla
                  </button>
                </div>
              </form>
            )}

            {status.has_totp_policy && !pendingRotation && (
              <div className="stack-md">
                <div className="mfa-gate-box stack-sm">
                  <div className="actions-row-between">
                    <span className="field-label">Multi-Device Pairing (Windows DPAPI)</span>
                    <span
                      className={`pill ${status.has_mfa_pairing_bundle ? 'pill-ok' : 'pill-warn'}`}
                    >
                      {status.has_mfa_pairing_bundle ? 'Bundle presente' : 'Vault v1.2.1'}
                    </span>
                  </div>
                  <p className="muted-text">
                    {status.mfa_protection_level === null
                      ? 'Questo PC non è autorizzato localmente (sessione ERK o autorizzazione già rimossa): senza record DPAPI locale non è possibile preparare il bundle Multi-Device né rimuovere l\u2019autorizzazione locale.'
                      : status.has_mfa_pairing_bundle
                        ? 'Questo vault contiene il bundle cifrato per associare altri PC tramite AQ-ERK-v1 senza modificare il file .aqp su OneDrive.'
                        : 'Questo vault v1.2.1 non contiene ancora il bundle Multi-Device. Preparalo da questo PC autorizzato per poter associare altri PC con AQ-ERK-v1.'}
                  </p>
                  <div className="actions-row">
                    {!status.has_mfa_pairing_bundle && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={() => void handleSyncPairingBundle()}
                        disabled={busy || status.mfa_protection_level === null}
                      >
                        Prepara vault v1.2.1 per Multi-Device
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => void handleUnpairLocalDevice()}
                      disabled={busy || status.mfa_protection_level === null}
                    >
                      Rimuovi autorizzazione da questo PC
                    </button>
                  </div>
                </div>

                <div className="field-group">
                  <label htmlFor="mfa-manage-pw" className="field-label">
                    Master Password corrente (per disattivazione MFA)
                  </label>
                  <input
                    id="mfa-manage-pw"
                    type="password"
                    className="text-input"
                    value={currentMasterPassword}
                    onChange={(e) => setCurrentMasterPassword(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                {status.has_keyfile_policy && (
                  <KeyfileDropZone
                    hasKeyfile={currentKeyfile.hasBytes}
                    byteLength={currentKeyfile.byteLength}
                    onLoadBytes={currentKeyfile.setBytes}
                    onClear={currentKeyfile.clear}
                    disabled={busy}
                    label="Keyfile corrente (solo RAM)"
                  />
                )}

                <div className="field-group">
                  <label htmlFor="mfa-disable-factor-method" className="field-label">
                    Fattore MFA corrente (per disattivazione MFA)
                  </label>
                  <select
                    id="mfa-disable-factor-method"
                    className="text-input"
                    value={mfaVerifyMethod}
                    onChange={(e) => {
                      setMfaVerifyMethod(e.target.value as 'totp' | 'recovery' | 'erk');
                      setCurrentMfaFactorInput('');
                    }}
                    disabled={busy}
                  >
                    <option value="totp">Codice TOTP corrente</option>
                    <option value="recovery">Codice di recupero</option>
                    <option value="erk">Emergency Recovery Key (ERK)</option>
                  </select>
                </div>

                <div className="field-group">
                  <label htmlFor="mfa-disable-cur-factor" className="field-label">
                    {mfaVerifyMethod === 'totp'
                      ? 'Codice TOTP corrente'
                      : mfaVerifyMethod === 'recovery'
                        ? 'Codice di recupero corrente'
                        : 'Emergency Recovery Key (AQ-ERK-v1-...)'}
                  </label>
                  <input
                    id="mfa-disable-cur-factor"
                    type="text"
                    className="text-input mono-input"
                    value={currentMfaFactorInput}
                    onChange={(e) => setCurrentMfaFactorInput(e.target.value)}
                    placeholder={
                      mfaVerifyMethod === 'totp'
                        ? '123456'
                        : mfaVerifyMethod === 'recovery'
                          ? 'ABCD-EFGH-IJKL'
                          : 'AQ-ERK-v1-...'
                    }
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                <div className="actions-row">
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => void handleBeginRotateMfa()}
                    disabled={busy}
                  >
                    Ruota Seed TOTP, Codici e ERK (2-Step)
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => void handleDisableMfa()}
                    disabled={busy}
                  >
                    Disattiva MFA
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
