import React, { useCallback, useEffect, useState } from 'react';
import { api } from './api/tauri';
import { UnlockScreen } from './components/UnlockScreen';
import { VaultDashboard } from './components/VaultDashboard';
import type { VaultStatus } from './types';

const INITIAL_LOCKED_STATUS: VaultStatus = {
  unlocked: false,
  vault_id: null,
  vault_path: null,
  entry_count: 0,
  folder_count: 0,
  has_keyfile_policy: false,
  has_totp_policy: false,
  idle_timeout_secs: 300,
  auto_lock_remaining_secs: null,
  factor_policy_flags: 0,
  mfa_protection_level: null,
  recovery_code_used_policy: 'mark_struck_through',
  vault_format_version: null,
  has_erk_recovery: false,
  has_mfa_pairing_bundle: false,
  device_paired: false,
  last_lock_reason: null,
  lock_reason: null,
  clipboard_clear_failed: false,
};

export const App: React.FC = () => {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [status, setStatus] = useState<VaultStatus>(INITIAL_LOCKED_STATUS);
  const [clipboardClearWarning, setClipboardClearWarning] = useState<boolean>(false);
  const [pairingNotice, setPairingNotice] = useState<{
    kind: 'ok' | 'warn';
    text: string;
  } | null>(null);

  const handleStatusUpdate = useCallback(
    (next: VaultStatus, meta?: { fromErk?: boolean; requestedPairing?: boolean }) => {
      setStatus(next);
      if (next.clipboard_clear_failed) {
        setClipboardClearWarning(true);
      }
      if (!next.unlocked) {
        setPairingNotice(null);
        return;
      }
      if (meta?.fromErk) {
        if (next.device_paired) {
          setPairingNotice({
            kind: 'ok',
            text: 'PC autorizzato con successo (Multi-Device Pairing): le credenziali MFA locali sono state salvate in Windows DPAPI. Dal prossimo accesso potrai sbloccare con Master Password e codice TOTP.',
          });
        } else if (next.has_totp_policy && !next.has_mfa_pairing_bundle) {
          setPairingNotice({
            kind: 'warn',
            text: 'Sblocco di emergenza riuscito in sola sessione ERK: questo vault (v1.2.1) non contiene ancora il bundle Multi-Device Pairing. Sbloccalo da PC 1 ed esegui "Prepara vault v1.2.1 per Multi-Device" in Sicurezza & MFA.',
          });
        } else {
          setPairingNotice(null);
        }
        return;
      }
      setPairingNotice((prev) => {
        if (!prev) return null;
        if (prev.kind === 'warn' && next.has_mfa_pairing_bundle) return null;
        if (prev.kind === 'ok' && !next.device_paired) return null;
        return prev;
      });
    },
    [],
  );

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    let active = true;
    api
      .getVaultStatus()
      .then((s) => {
        if (active) {
          setStatus(s);
          if (s.clipboard_clear_failed) {
            setClipboardClearWarning(true);
          }
        }
      })
      .catch(() => {
        // Fallback outside Tauri runtime (e.g., jsdom tests)
      });

    let unlistenLocked: (() => void) | null = null;
    void api.onVaultLocked((reason) => {
      if (!active) return;
      setPairingNotice(null);
      setStatus((prev) => ({
        ...prev,
        unlocked: false,
        device_paired: false,
        last_lock_reason: reason,
        lock_reason: reason,
      }));
    }).then((fn) => {
      if (active) {
        unlistenLocked = fn;
      } else {
        fn();
      }
    });

    let unlistenClipFailed: (() => void) | null = null;
    void api.onClipboardClearFailed(() => {
      if (!active) return;
      setClipboardClearWarning(true);
    }).then((fn) => {
      if (active) {
        unlistenClipFailed = fn;
      } else {
        fn();
      }
    });

    return () => {
      active = false;
      if (unlistenLocked) unlistenLocked();
      if (unlistenClipFailed) unlistenClipFailed();
    };
  }, []);

  const toggleTheme = () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'));

  const clipboardWarningBanner = clipboardClearWarning ? (
    <div className="banner banner-warn actions-row-between" role="alert">
      <span>
        Avviso sicurezza: la pulizia automatica degli appunti non è riuscita. Svuota manualmente gli
        appunti di sistema se contengono segreti.
      </span>
      <button
        type="button"
        className="btn btn-ghost btn-sm"
        onClick={() => setClipboardClearWarning(false)}
      >
        Chiudi avviso
      </button>
    </div>
  ) : null;

  if (!status.unlocked) {
    return (
      <>
        {clipboardWarningBanner}
        <UnlockScreen
          theme={theme}
          onToggleTheme={toggleTheme}
          onUnlocked={handleStatusUpdate}
          initialVaultPath={status.vault_path}
          lockReason={status.lock_reason ?? status.last_lock_reason}
        />
      </>
    );
  }

  const pairingBanner =
    status.unlocked && pairingNotice ? (
      <div
        className={`banner ${pairingNotice.kind === 'ok' ? 'banner-ok' : 'banner-warn'} actions-row-between`}
        role="status"
      >
        <span>{pairingNotice.text}</span>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={() => setPairingNotice(null)}
        >
          Chiudi avviso
        </button>
      </div>
    ) : null;

  return (
    <>
      {clipboardWarningBanner}
      {pairingBanner}
      <VaultDashboard
        theme={theme}
        onToggleTheme={toggleTheme}
        status={status}
        onStatusUpdated={handleStatusUpdate}
        onLocked={handleStatusUpdate}
      />
    </>
  );
};

export default App;
