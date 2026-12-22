import React, { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/tauri';
import logoDark from '../assets/logo-dark.svg';
import logoLight from '../assets/logo-light.svg';
import { useEphemeralBytes } from '../hooks/useEphemeralBytes';
import type {
  CreateVaultResponse,
  MfaEnrollmentConfirmResponse,
  VaultPolicySummary,
  VaultStatus,
} from '../types';
import { KeyfileDropZone } from './KeyfileDropZone';
import { QrCodeSvg } from './QrCodeSvg';
import { PasswordStrengthMeter } from './RevealCountdown';

type UnlockMode = 'open' | 'create' | 'recover';

interface UnlockScreenProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onUnlocked: (
    status: VaultStatus,
    meta?: { fromErk?: boolean; requestedPairing?: boolean },
  ) => void;
  initialVaultPath: string | null;
  lockReason: string | null;
}

function formatLockBanner(reason: string | null): string | null {
  switch (reason) {
    case 'os_session_lock':
      return 'Vault bloccato automaticamente al blocco sessione Windows (Win+L). Chiavi azzerate dalla RAM.';
    case 'os_session_logoff':
      return 'Vault bloccato automaticamente alla disconnessione / sospensione di sistema. Chiavi azzerate dalla RAM.';
    case 'idle_timeout':
      return 'Vault bloccato automaticamente per inattività. Chiavi e appunti azzerati dalla RAM.';
    case 'manual':
      return 'Vault bloccato manualmente. Tutte le chiavi sono state azzerate dalla RAM.';
    default:
      return reason ? `Vault bloccato (${reason}).` : null;
  }
}

const LAST_VAULT_PATH_STORAGE_KEY = 'aqpass.last_vault_path';

function isValidAqpPath(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length <= 4 || trimmed.length > 512) return false;
  if (/[\x00-\x1f]/.test(trimmed)) return false;
  return /\.aqp$/i.test(trimmed);
}

function readRememberedVaultPath(): string | null {
  try {
    const stored = window.localStorage.getItem(LAST_VAULT_PATH_STORAGE_KEY);
    if (!stored) return null;
    if (!isValidAqpPath(stored)) {
      window.localStorage.removeItem(LAST_VAULT_PATH_STORAGE_KEY);
      return null;
    }
    return stored.trim();
  } catch {
    return null;
  }
}

function persistRememberedVaultPath(path: string): void {
  if (!isValidAqpPath(path)) return;
  try {
    window.localStorage.setItem(LAST_VAULT_PATH_STORAGE_KEY, path.trim());
  } catch {
    // Ignore storage quota / privacy mode errors
  }
}

function forgetRememberedVaultPath(): void {
  try {
    window.localStorage.removeItem(LAST_VAULT_PATH_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

export const UnlockScreen: React.FC<UnlockScreenProps> = ({
  theme,
  onToggleTheme,
  onUnlocked,
  initialVaultPath,
  lockReason,
}) => {
  const [mode, setMode] = useState<UnlockMode>('open');
  const [rememberVaultPath, setRememberVaultPath] = useState<boolean>(() =>
    Boolean(readRememberedVaultPath()),
  );
  const [vaultPath, setVaultPath] = useState<string>(
    () => initialVaultPath ?? readRememberedVaultPath() ?? '',
  );
  const [masterPassword, setMasterPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [showMasterPw, setShowMasterPw] = useState<boolean>(false);

  const keyfile = useEphemeralBytes();
  const [generatedKeyfileBanner, setGeneratedKeyfileBanner] = useState<string | null>(null);
  // ADR-004: ephemeral in-memory keyfile path (NEVER rendered in DOM or saved in localStorage)
  const [pickedKeyfilePath, setPickedKeyfilePath] = useState<string | null>(null);
  const [rememberKeyfilePath, setRememberKeyfilePath] = useState<boolean>(false);
  const [overrideRememberedKeyfile, setOverrideRememberedKeyfile] = useState<boolean>(false);

  const [policy, setPolicy] = useState<VaultPolicySummary | null>(null);
  const [totpCode, setTotpCode] = useState<string>('');
  const [recoveryCode, setRecoveryCode] = useState<string>('');
  const [useRecoveryCode, setUseRecoveryCode] = useState<boolean>(false);
  const [enableTotpMfa, setEnableTotpMfa] = useState<boolean>(false);
  const [erkInput, setErkInput] = useState<string>('');
  const [authorizeThisDevice, setAuthorizeThisDevice] = useState<boolean>(false);

  const [createdMfaInfo, setCreatedMfaInfo] = useState<CreateVaultResponse | null>(null);
  const [pendingCreatePassword, setPendingCreatePassword] = useState<string>('');
  const [pendingCreateKeyfilePath, setPendingCreateKeyfilePath] = useState<string | null>(null);
  const [pendingCreateTotpCode, setPendingCreateTotpCode] = useState<string>('');
  const [confirmedCreateMfa, setConfirmedCreateMfa] =
    useState<MfaEnrollmentConfirmResponse | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const lastInspectedPathRef = useRef<string | null>(null);
  const authorizeTouchedRef = useRef<boolean>(false);

  const inspectPolicy = useCallback(async (path: string) => {
    const trimmed = path.trim();
    if (!trimmed) {
      lastInspectedPathRef.current = null;
      authorizeTouchedRef.current = false;
      setPolicy(null);
      return;
    }
    try {
      const summary = await api.inspectVaultPolicy(trimmed);
      const pathChanged = lastInspectedPathRef.current !== trimmed;
      lastInspectedPathRef.current = trimmed;
      setPolicy(summary);
      if (pathChanged) {
        authorizeTouchedRef.current = false;
      }
      if (pathChanged || !authorizeTouchedRef.current) {
        setAuthorizeThisDevice(Boolean(summary.requires_totp && !summary.has_local_mfa_enrollment));
      }
      setOverrideRememberedKeyfile(false);
      setPickedKeyfilePath(null);
      setRememberKeyfilePath(false);
      setError(null);
    } catch (err) {
      setPolicy(null);
      setError(String(err));
    }
  }, []);

  // BAS-04: auto-inspect policy when returning from auto-lock or restoring opted-in .aqp path
  useEffect(() => {
    const targetPath = initialVaultPath || readRememberedVaultPath();
    if (targetPath) {
      setVaultPath(targetPath);
      void inspectPolicy(targetPath);
    }
  }, [initialVaultPath, inspectPolicy]);

  const handleToggleRememberPath = (checked: boolean) => {
    setRememberVaultPath(checked);
    if (!checked) {
      forgetRememberedVaultPath();
    } else if (isValidAqpPath(vaultPath)) {
      persistRememberedVaultPath(vaultPath);
    }
  };

  const handleForgetVaultPath = () => {
    forgetRememberedVaultPath();
    setRememberVaultPath(false);
    setVaultPath('');
    setPolicy(null);
    lastInspectedPathRef.current = null;
    authorizeTouchedRef.current = false;
    setAuthorizeThisDevice(false);
  };

  const switchMode = (next: UnlockMode) => {
    setMode(next);
    setError(null);
    setMasterPassword('');
    setConfirmPassword('');
    setTotpCode('');
    setRecoveryCode('');
    setErkInput('');
    setGeneratedKeyfileBanner(null);
    setPickedKeyfilePath(null);
    setRememberKeyfilePath(false);
    setOverrideRememberedKeyfile(false);
    setPendingCreatePassword('');
    setPendingCreateKeyfilePath(null);
    setPendingCreateTotpCode('');
    keyfile.clear();
    if (next === 'create') {
      lastInspectedPathRef.current = null;
      authorizeTouchedRef.current = false;
      setPolicy(null);
      setAuthorizeThisDevice(false);
    } else if (vaultPath.trim()) {
      const trimmed = vaultPath.trim();
      if (lastInspectedPathRef.current !== trimmed || !policy) {
        void inspectPolicy(trimmed);
      } else if (!authorizeTouchedRef.current) {
        setAuthorizeThisDevice(
          next === 'recover' && Boolean(policy.requires_totp && !policy.has_local_mfa_enrollment),
        );
      }
    } else {
      lastInspectedPathRef.current = null;
      authorizeTouchedRef.current = false;
      setAuthorizeThisDevice(false);
    }
  };

  const handleBrowseVault = async () => {
    setError(null);
    try {
      const picked =
        mode === 'create'
          ? await api.pickVaultSavePath('aqp')
          : await api.pickVaultOpenPath();
      if (picked) {
        setVaultPath(picked);
        if (mode !== 'create') {
          await inspectPolicy(picked);
        }
      }
    } catch (err) {
      setError(`Impossibile aprire il selettore file: ${String(err)}`);
    }
  };

  const handleGenerateKeyfile = async () => {
    setError(null);
    let rawBytes: Uint8Array | null = null;
    let generatedKeyfileArr: number[] | null = null;
    try {
      const targetPath = await api.pickKeyfileSavePath();
      if (!targetPath) return;
      setBusy(true);
      const generated = await api.generateKeyfileToPath(targetPath);
      generatedKeyfileArr = generated.keyfile_bytes;
      rawBytes = new Uint8Array(generated.keyfile_bytes);
      keyfile.setBytes(rawBytes);
      setPickedKeyfilePath(targetPath);
      setRememberKeyfilePath(false);
      // NEVER render or store the keyfile path anywhere in UI!
      setGeneratedKeyfileBanner('Keyfile 256-bit generato e caricato in memoria — pronto');
    } catch (err) {
      setError(String(err));
    } finally {
      rawBytes?.fill(0);
      generatedKeyfileArr?.fill(0);
      setBusy(false);
    }
  };

  const handlePickKeyfileDiskPath = async () => {
    setError(null);
    try {
      const picked = await api.pickKeyfileOpenPath();
      if (!picked) return;
      keyfile.clear();
      setGeneratedKeyfileBanner(null);
      setPickedKeyfilePath(picked);
      setRememberKeyfilePath(false);
    } catch (err) {
      setError(`Impossibile selezionare il Keyfile da disco: ${String(err)}`);
    }
  };

  const handleForgetRememberedKeyfile = async () => {
    setError(null);
    const trimmedVaultPath = vaultPath.trim();
    if (!trimmedVaultPath) return;
    setBusy(true);
    try {
      await api.forgetRememberedKeyfilePath(trimmedVaultPath);
      setPolicy((prev) => (prev ? { ...prev, has_remembered_keyfile: false } : prev));
      setOverrideRememberedKeyfile(false);
      setPickedKeyfilePath(null);
      setRememberKeyfilePath(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!vaultPath.trim()) {
      setError('Seleziona il file vault locale (.aqp).');
      return;
    }
    if (!masterPassword) {
      setError('Inserisci la Master Password.');
      return;
    }

    if (mode === 'create') {
      if (masterPassword.length < 10) {
        setError('La Master Password deve contenere almeno 10 caratteri.');
        return;
      }
      if (masterPassword !== confirmPassword) {
        setError('Le due Master Password non coincidono.');
        return;
      }
    }

    if (mode === 'recover' && !erkInput.trim().startsWith('AQ-ERK-v1-')) {
      setError('Inserisci una Emergency Recovery Key valida (formato AQ-ERK-v1-...).');
      return;
    }

    setBusy(true);
    let kfArray: number[] | null = null;
    try {
      kfArray = keyfile.toArrayForIpc();

      if (mode === 'create') {
        const res = await api.createVault({
          vaultPath: vaultPath.trim(),
          masterPassword,
          keyfileBytes: pickedKeyfilePath ? null : kfArray,
          enableTotpMfa,
          keyfilePath: pickedKeyfilePath,
          rememberKeyfilePath: pickedKeyfilePath ? rememberKeyfilePath : false,
        });
        if (rememberVaultPath) {
          persistRememberedVaultPath(vaultPath);
        } else {
          forgetRememberedVaultPath();
        }
        const createdPw = masterPassword;
        const createdKfPath = pickedKeyfilePath;
        setMasterPassword('');
        setConfirmPassword('');
        setGeneratedKeyfileBanner(null);
        setPickedKeyfilePath(null);
        setRememberKeyfilePath(false);

        if (res.mfa_enrollment_pending) {
          // Keep ephemeral master password & keyfile (bytes or path) in RAM until 1st TOTP confirmation completes
          setPendingCreatePassword(createdPw);
          setPendingCreateKeyfilePath(createdKfPath);
          setPendingCreateTotpCode('');
          setConfirmedCreateMfa(null);
          setCreatedMfaInfo(res);
        } else {
          setPendingCreateKeyfilePath(null);
          keyfile.clear();
          if (res.otpauth_uri || res.recovery_codes || res.emergency_recovery_key) {
            setCreatedMfaInfo(res);
          } else {
            onUnlocked(res.status);
          }
        }
      } else if (mode === 'recover') {
        const requestedPairing = authorizeThisDevice;
        const erkToSend = erkInput.trim();
        const recoverPromise = api.recoverVaultWithErk({
          vaultPath: vaultPath.trim(),
          masterPassword,
          keyfileBytes: kfArray,
          emergencyRecoveryKey: erkToSend,
          authorizeThisDevice: requestedPairing,
        });
        setErkInput('');
        const status = await recoverPromise;
        if (rememberVaultPath) {
          persistRememberedVaultPath(vaultPath);
        } else {
          forgetRememberedVaultPath();
        }
        setMasterPassword('');
        setErkInput('');
        keyfile.clear();
        onUnlocked(status, { fromErk: true, requestedPairing });
      } else {
        const usingRememberedKeyfile = Boolean(
          policy?.has_remembered_keyfile && !overrideRememberedKeyfile,
        );
        const status = await api.unlockVault({
          vaultPath: vaultPath.trim(),
          masterPassword,
          keyfileBytes: usingRememberedKeyfile || pickedKeyfilePath ? null : kfArray,
          totpCode: !useRecoveryCode && totpCode.trim() ? totpCode.trim() : null,
          recoveryCode: useRecoveryCode && recoveryCode.trim() ? recoveryCode.trim() : null,
          keyfilePath: usingRememberedKeyfile ? null : pickedKeyfilePath,
          useRememberedKeyfile: usingRememberedKeyfile,
          rememberKeyfilePath:
            !usingRememberedKeyfile && pickedKeyfilePath ? rememberKeyfilePath : false,
        });
        if (rememberVaultPath) {
          persistRememberedVaultPath(vaultPath);
        } else {
          forgetRememberedVaultPath();
        }
        setMasterPassword('');
        setTotpCode('');
        setRecoveryCode('');
        setPickedKeyfilePath(null);
        setRememberKeyfilePath(false);
        setOverrideRememberedKeyfile(false);
        keyfile.clear();
        onUnlocked(status);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      kfArray?.fill(0);
      setBusy(false);
    }
  };

  const handleConfirmCreateMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!pendingCreateTotpCode.trim()) {
      setError('Inserisci il codice TOTP a 6 cifre generato dalla tua app Authenticator.');
      return;
    }
    if (!pendingCreatePassword) {
      setPendingCreateKeyfilePath(null);
      setError('Credenziali di sessione mancanti; riavvia la procedura MFA dalle impostazioni.');
      return;
    }
    const kfArray = pendingCreateKeyfilePath ? null : keyfile.toArrayForIpc();
    setBusy(true);
    try {
      const confirmed = await api.confirmMfaEnrollment({
        totpCodeInput: pendingCreateTotpCode.trim(),
        currentMasterPassword: pendingCreatePassword,
        currentKeyfileBytes: kfArray,
        currentKeyfilePath: pendingCreateKeyfilePath,
      });
      setPendingCreatePassword('');
      setPendingCreateKeyfilePath(null);
      setPendingCreateTotpCode('');
      keyfile.clear();
      setConfirmedCreateMfa(confirmed);
    } catch (err) {
      const msg = String(err);
      if (
        /scaduta|nessuna attivazione|vault bloccato|altro vault/i.test(msg)
      ) {
        setPendingCreatePassword('');
        setPendingCreateKeyfilePath(null);
        setPendingCreateTotpCode('');
        keyfile.clear();
      }
      setError(msg);
    } finally {
      kfArray?.fill(0);
      setBusy(false);
    }
  };

  const lockBannerText = formatLockBanner(lockReason);

  return (
    <div className="unlock-page">
      <header className="topbar">
        <div className="brand-block">
          <img
            src={theme === 'dark' ? logoDark : logoLight}
            alt="AQ-Pass"
            className="brand-logo"
          />
          <span className="offline-badge" title="Nessuna connessione di rete attiva">
            100% Offline • Zero-Network
          </span>
        </div>
        <button type="button" className="btn btn-ghost" onClick={onToggleTheme}>
          Tema: {theme === 'dark' ? 'Scuro' : 'Chiaro'}
        </button>
      </header>

      <main className="unlock-main">
        <section className="card unlock-card">
          {createdMfaInfo ? (
            confirmedCreateMfa ? (
              <div className="mfa-enroll-box stack-md">
                <h2>MFA Attivata — Salva Codici di Recupero ed ERK!</h2>
                <p className="muted-text">
                  Conserva separatamente questi Codici di Recupero monouso e la Emergency Recovery
                  Key (ERK) per il ripristino su un nuovo PC.
                </p>

                <div className="field-group">
                  <span className="field-label">
                    Emergency Recovery Key (AQ-ERK-v1 — per ripristino su nuovo PC)
                  </span>
                  <code className="code-block code-block-erk">
                    {confirmedCreateMfa.emergency_recovery_key}
                  </code>
                </div>

                <div className="field-group">
                  <span className="field-label">8 Codici di Recupero monouso</span>
                  <ul className="recovery-grid">
                    {confirmedCreateMfa.recovery_codes.map((code) => (
                      <li key={code} className="recovery-item">
                        <code>{code}</code>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="actions-row">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      const st = confirmedCreateMfa.status;
                      setCreatedMfaInfo(null);
                      setConfirmedCreateMfa(null);
                      onUnlocked(st);
                    }}
                  >
                    Ho salvato i codici e l&apos;ERK — Entra nel Vault
                  </button>
                </div>
              </div>
            ) : createdMfaInfo.mfa_enrollment_pending ? (
              <form
                className="mfa-enroll-box stack-md"
                onSubmit={(e) => void handleConfirmCreateMfa(e)}
                autoComplete="off"
              >
                <h2>Attivazione MFA — Conferma il 1° codice TOTP</h2>
                <p className="muted-text">
                  Scansiona il QR Code offline nella tua app Authenticator esterna e inserisci il
                  primo codice a 6 cifre. La MFA verrà attivata solo dopo la conferma.
                </p>

                {error && (
                  <div className="banner banner-error" role="alert">
                    {error}
                  </div>
                )}

                {createdMfaInfo.qr_matrix && (
                  <div className="qr-center">
                    <QrCodeSvg
                      matrix={createdMfaInfo.qr_matrix}
                      label="QR Code attivazione MFA Vault AQ-Pass"
                    />
                  </div>
                )}

                {createdMfaInfo.secret_base32 && (
                  <div className="field-group">
                    <span className="field-label">Secret manuale (Base32)</span>
                    <code className="code-block">{createdMfaInfo.secret_base32}</code>
                  </div>
                )}

                {createdMfaInfo.otpauth_uri && (
                  <div className="field-group">
                    <span className="field-label">URI TOTP manuale (otpauth://)</span>
                    <code className="code-block">{createdMfaInfo.otpauth_uri}</code>
                  </div>
                )}

                <div className="field-group">
                  <label htmlFor="create-mfa-totp-code" className="field-label">
                    Codice TOTP a 6 cifre dall&apos;app Authenticator *
                  </label>
                  <input
                    id="create-mfa-totp-code"
                    type="text"
                    inputMode="numeric"
                    maxLength={8}
                    className="text-input mono-input"
                    value={pendingCreateTotpCode}
                    onChange={(e) => setPendingCreateTotpCode(e.target.value)}
                    placeholder="123456"
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                  />
                </div>

                <div className="actions-row">
                  <button type="submit" className="btn btn-primary" disabled={busy}>
                    {busy ? 'Verifica TOTP e rekey in corso...' : 'Conferma e attiva MFA'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    disabled={busy}
                    onClick={() => {
                      const st = createdMfaInfo.status;
                      setPendingCreatePassword('');
                      setPendingCreateKeyfilePath(null);
                      setPendingCreateTotpCode('');
                      keyfile.clear();
                      setCreatedMfaInfo(null);
                      onUnlocked(st);
                    }}
                  >
                    Salta per ora (MFA non attiva)
                  </button>
                </div>
              </form>
            ) : (
              <div className="mfa-enroll-box">
                <h2>Configurazione MFA &amp; Kit di Emergenza (Salva Ora!)</h2>
                <p className="muted-text">
                  Scansiona il codice QR offline nella tua app Authenticator esterna e conserva
                  separatamente i Codici di Recupero e la Emergency Recovery Key (ERK).
                </p>

                {createdMfaInfo.qr_matrix && (
                  <div className="qr-center">
                    <QrCodeSvg
                      matrix={createdMfaInfo.qr_matrix}
                      label="QR Code attivazione MFA Vault AQ-Pass"
                    />
                  </div>
                )}

                {createdMfaInfo.otpauth_uri && (
                  <div className="field-group">
                    <span className="field-label">URI TOTP manuale (otpauth://)</span>
                    <code className="code-block">{createdMfaInfo.otpauth_uri}</code>
                  </div>
                )}

                {createdMfaInfo.emergency_recovery_key && (
                  <div className="field-group">
                    <span className="field-label">
                      Emergency Recovery Key (AQ-ERK-v1 — per ripristino su nuovo PC)
                    </span>
                    <code className="code-block code-block-erk">
                      {createdMfaInfo.emergency_recovery_key}
                    </code>
                  </div>
                )}

                {createdMfaInfo.recovery_codes && (
                  <div className="field-group">
                    <span className="field-label">8 Codici di Recupero monouso</span>
                    <ul className="recovery-grid">
                      {createdMfaInfo.recovery_codes.map((code) => (
                        <li key={code} className="recovery-item">
                          <code>{code}</code>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="actions-row">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      const st = createdMfaInfo.status;
                      setCreatedMfaInfo(null);
                      onUnlocked(st);
                    }}
                  >
                    Ho salvato il QR, i codici e l&apos;ERK — Entra nel Vault
                  </button>
                </div>
              </div>
            )
          ) : (
            <>
              <div className="mode-tabs" role="tablist" aria-label="Modalità accesso vault">
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'open'}
                  className={`tab-btn ${mode === 'open' ? 'tab-btn-active' : ''}`}
                  onClick={() => switchMode('open')}
                >
                  Apri Vault
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'create'}
                  className={`tab-btn ${mode === 'create' ? 'tab-btn-active' : ''}`}
                  onClick={() => switchMode('create')}
                >
                  Nuovo Vault
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'recover'}
                  className={`tab-btn ${mode === 'recover' ? 'tab-btn-active' : ''}`}
                  onClick={() => switchMode('recover')}
                >
                  Ripristino Emergenza (ERK)
                </button>
              </div>

              {lockBannerText && (
                <div className="banner banner-info" role="status">
                  {lockBannerText}
                </div>
              )}

              <form onSubmit={(e) => void handleSubmit(e)} className="stack-md" autoComplete="off">
                <div className="field-group">
                  <label htmlFor="vault-path" className="field-label">
                    {mode === 'create'
                      ? 'Dove salvare il nuovo Vault (.aqp)'
                      : 'File Vault locale (.aqp)'}
                  </label>
                  <div className="input-row">
                    <input
                      id="vault-path"
                      type="text"
                      className="text-input"
                      value={vaultPath}
                      onChange={(e) => setVaultPath(e.target.value)}
                      onBlur={() => {
                        if (mode !== 'create' && vaultPath.trim()) {
                          void inspectPolicy(vaultPath);
                        }
                      }}
                      placeholder={
                        mode === 'create'
                          ? 'Scegli la cartella e il nome del nuovo file .aqp...'
                          : 'Seleziona il file vault.aqp...'
                      }
                      autoComplete="off"
                      spellCheck={false}
                      disabled={busy}
                    />
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => void handleBrowseVault()}
                      disabled={busy}
                    >
                      {mode === 'create' ? 'Scegli posizione di salvataggio...' : 'Sfoglia...'}
                    </button>
                  </div>
                  <div className="remember-path-row">
                    <label className="checkbox-row">
                      <input
                        id="remember-vault-path"
                        type="checkbox"
                        checked={rememberVaultPath}
                        onChange={(e) => handleToggleRememberPath(e.target.checked)}
                        disabled={busy}
                      />
                      <span>Ricorda percorso file vault (.aqp)</span>
                    </label>
                    {(rememberVaultPath || vaultPath.trim()) && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={handleForgetVaultPath}
                        disabled={busy}
                      >
                        Dimentica percorso
                      </button>
                    )}
                  </div>
                </div>

                {policy && mode !== 'create' && (
                  <div className="policy-strip">
                    <span className="pill">AQVault v{policy.format_version}</span>
                    <span className="pill">
                      Argon2id {Math.round(policy.memory_kib / 1024)} MiB × {policy.iterations}
                    </span>
                    {policy.requires_keyfile && (
                      <span className="pill pill-accent">Keyfile richiesto</span>
                    )}
                    {policy.requires_totp && (
                      <span className="pill pill-accent">MFA TOTP richiesto</span>
                    )}
                    {policy.has_erk_recovery && (
                      <span className="pill pill-ok">ERK v2 disponibile</span>
                    )}
                    {policy.requires_totp && !policy.has_local_mfa_enrollment && (
                      <span className="pill pill-warn">PC non ancora autorizzato</span>
                    )}
                  </div>
                )}

                {policy &&
                  mode !== 'create' &&
                  policy.requires_totp &&
                  !policy.has_local_mfa_enrollment && (
                    <div className="banner banner-warn stack-sm" role="status">
                      <span>
                        PC non ancora autorizzato — usa la Chiave di Emergenza (AQ-ERK-v1) per
                        associare questo PC.
                      </span>
                      {mode === 'open' && (
                        <div className="actions-row">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => switchMode('recover')}
                            disabled={busy}
                          >
                            Associa questo PC con ERK
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                <div className="field-group">
                  <label htmlFor="master-password" className="field-label">
                    Master Password {mode === 'create' ? '(minimo 10 caratteri)' : ''}
                  </label>
                  <div className="input-row">
                    <input
                      id="master-password"
                      type={showMasterPw ? 'text' : 'password'}
                      className="text-input"
                      value={masterPassword}
                      onChange={(e) => setMasterPassword(e.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                      disabled={busy}
                    />
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setShowMasterPw((v) => !v)}
                    >
                      {showMasterPw ? 'Nascondi' : 'Mostra'}
                    </button>
                  </div>
                  {mode === 'create' && masterPassword.length > 0 && (
                    <PasswordStrengthMeter password={masterPassword} />
                  )}
                </div>

                {mode === 'create' && (
                  <div className="field-group">
                    <label htmlFor="confirm-password" className="field-label">
                      Conferma Master Password
                    </label>
                    <input
                      id="confirm-password"
                      type={showMasterPw ? 'text' : 'password'}
                      className="text-input"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                      disabled={busy}
                    />
                  </div>
                )}

                <div className="stack-sm">
                  {mode === 'open' &&
                  policy?.has_remembered_keyfile &&
                  !overrideRememberedKeyfile ? (
                    <div className="field-group">
                      <span className="field-label">
                        {policy.requires_keyfile
                          ? 'Keyfile obbligatorio per questo vault'
                          : 'Keyfile memorizzato (DPAPI Windows)'}
                      </span>
                      <div className="dropzone dropzone-loaded">
                        <div className="dropzone-loaded-row">
                          <span className="status-pill status-pill-ok">
                            Keyfile memorizzato (protetto)
                          </span>
                          <div className="actions-row">
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => setOverrideRememberedKeyfile(true)}
                              disabled={busy}
                            >
                              Cambia
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => void handleForgetRememberedKeyfile()}
                              disabled={busy}
                            >
                              Dimentica
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <>
                      <KeyfileDropZone
                        hasKeyfile={keyfile.hasBytes}
                        byteLength={keyfile.byteLength}
                        hasPickedPath={Boolean(pickedKeyfilePath)}
                        generatedStatusText={generatedKeyfileBanner}
                        onLoadBytes={(bytes) => {
                          setGeneratedKeyfileBanner(null);
                          setPickedKeyfilePath(null);
                          setRememberKeyfilePath(false);
                          keyfile.setBytes(bytes);
                        }}
                        onPickDiskPath={
                          mode === 'open' || mode === 'create'
                            ? () => void handlePickKeyfileDiskPath()
                            : undefined
                        }
                        onClear={() => {
                          setGeneratedKeyfileBanner(null);
                          setPickedKeyfilePath(null);
                          setRememberKeyfilePath(false);
                          keyfile.clear();
                        }}
                        disabled={busy}
                        label={
                          policy?.requires_keyfile
                            ? 'Keyfile obbligatorio per questo vault (solo RAM)'
                            : 'Keyfile opzionale (secondo fattore crittografico, solo RAM)'
                        }
                      />

                      {(mode === 'open' || mode === 'create') && pickedKeyfilePath && (
                        <label className="checkbox-row">
                          <input
                            id="remember-keyfile-path"
                            type="checkbox"
                            checked={rememberKeyfilePath}
                            onChange={(e) => setRememberKeyfilePath(e.target.checked)}
                            disabled={busy}
                          />
                          <span>Ricorda percorso Keyfile (protetto)</span>
                        </label>
                      )}
                    </>
                  )}

                  {mode === 'create' && (
                    <div className="actions-row">
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void handleGenerateKeyfile()}
                        disabled={busy}
                      >
                        Genera nuovo Keyfile sicuro (256-bit)
                      </button>
                    </div>
                  )}
                </div>

                {mode === 'create' && (
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={enableTotpMfa}
                      onChange={(e) => setEnableTotpMfa(e.target.checked)}
                      disabled={busy}
                    />
                    <span>
                      Abilita MFA TOTP + Emergency Recovery Key (AQ-ERK-v1) sul vault
                    </span>
                  </label>
                )}

                {mode === 'open' && policy?.requires_totp && (
                  <div className="mfa-gate-box">
                    <div className="actions-row-between">
                      <span className="field-label">
                        {useRecoveryCode ? 'Codice di Recupero Monouso' : 'Codice TOTP (6 cifre)'}
                      </span>
                      <button
                        type="button"
                        className="btn btn-link"
                        onClick={() => setUseRecoveryCode((v) => !v)}
                      >
                        {useRecoveryCode ? 'Usa codice TOTP' : 'Usa codice di recupero'}
                      </button>
                    </div>
                    {useRecoveryCode ? (
                      <input
                        id="recovery-code"
                        type="text"
                        className="text-input"
                        value={recoveryCode}
                        onChange={(e) => setRecoveryCode(e.target.value)}
                        placeholder="ABCD-EFGH-IJKL"
                        autoComplete="off"
                        spellCheck={false}
                        disabled={busy}
                      />
                    ) : (
                      <input
                        id="totp-code"
                        type="text"
                        inputMode="numeric"
                        maxLength={8}
                        className="text-input"
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value)}
                        placeholder="123456"
                        autoComplete="off"
                        spellCheck={false}
                        disabled={busy}
                      />
                    )}
                  </div>
                )}

                {mode === 'recover' && (
                  <div className="stack-sm">
                    <div className="field-group">
                      <label htmlFor="erk-input" className="field-label">
                        Emergency Recovery Key (formato AQ-ERK-v1-...)
                      </label>
                      <input
                        id="erk-input"
                        type="text"
                        className="text-input mono-input"
                        value={erkInput}
                        onChange={(e) => setErkInput(e.target.value)}
                        placeholder="AQ-ERK-v1-XXXX-XXXX-XXXX-..."
                        autoComplete="off"
                        spellCheck={false}
                        disabled={busy}
                      />
                      <span className="muted-text">
                        Consente lo sblocco portatile di un vault MFA v2 su un nuovo PC privo dello
                        store DPAPI originale.
                      </span>
                    </div>

                    <label className="checkbox-row">
                      <input
                        id="authorize-this-device"
                        type="checkbox"
                        checked={authorizeThisDevice}
                        onChange={(e) => {
                          authorizeTouchedRef.current = true;
                          setAuthorizeThisDevice(e.target.checked);
                        }}
                        disabled={busy}
                      />
                      <span>Autorizza questo PC (Multi-Device Pairing)</span>
                    </label>
                    <span className="muted-text">
                      Salva l&apos;autorizzazione MFA nel Windows DPAPI locale di questo PC senza
                      modificare il file .aqp condiviso né invalidare gli altri PC.
                    </span>
                  </div>
                )}

                {error && (
                  <div className="banner banner-error" role="alert">
                    {error}
                  </div>
                )}

                <button type="submit" className="btn btn-primary btn-lg" disabled={busy}>
                  {busy
                    ? 'Derivazione Argon2id in corso...'
                    : mode === 'create'
                      ? 'Crea e Sblocca Vault'
                      : mode === 'recover'
                        ? 'Ripristina e Sblocca con ERK'
                        : 'Sblocca Vault'}
                </button>
              </form>
            </>
          )}
        </section>
      </main>
    </div>
  );
};
