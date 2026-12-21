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
  last_lock_reason: null,
  lock_reason: null,
  clipboard_clear_failed: false,
};

export const App: React.FC = () => {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [status, setStatus] = useState<VaultStatus>(INITIAL_LOCKED_STATUS);
  const [clipboardClearWarning, setClipboardClearWarning] = useState<boolean>(false);

  const handleStatusUpdate = useCallback((next: VaultStatus) => {
    setStatus(next);
    if (next.clipboard_clear_failed) {
      setClipboardClearWarning(true);
    }
  }, []);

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
      setStatus((prev) => ({
        ...prev,
        unlocked: false,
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

  return (
    <>
      {clipboardWarningBanner}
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
