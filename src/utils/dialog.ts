import { invoke } from '@tauri-apps/api/core';

/**
 * Wraps any native OS file/directory dialog (`open()` / `save()` from `@tauri-apps/plugin-dialog`)
 * and unconditionally restores focus to the Tauri desktop WebView window in `finally`.
 * Fixes Windows keyboard focus loss after native modal file dialogs (ADR-002 Feature 2).
 */
export async function withNativeDialogFocusRestore<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } finally {
    try {
      await invoke<void>('restore_window_focus');
    } catch {
      // Ignore outside Tauri runtime (e.g., jsdom tests)
    }
    if (typeof window !== 'undefined' && typeof window.focus === 'function') {
      window.focus();
    }
  }
}
