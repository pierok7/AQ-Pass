# Changelog

All notable changes to **AQ-Pass** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.3.0] — 2026-12-28

### Added
- **OneDrive / Windows Cloud Files Support (`ADR-006`, Item 6.3):**
  - Replaced blind `FILE_ATTRIBUTE_REPARSE_POINT` rejection with a fail-closed Windows reparse tag allowlist (`is_allowed_cloud_reparse_tag` and `is_disallowed_reparse_or_symlink` in `aq-backup`, reused across `path_guard.rs`).
  - Only Microsoft Cloud Filter tags (`IO_REPARSE_TAG_CLOUD`..`IO_REPARSE_TAG_CLOUD_F`, `0x9000_001A..=0x9000_F01A`) are allowed; symlinks (`IO_REPARSE_TAG_SYMLINK`), junctions (`IO_REPARSE_TAG_MOUNT_POINT`), and unknown reparse tags remain strictly rejected.
  - Added bounded retry with backoff (`ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`, `ERROR_ACCESS_DENIED`) in `replace_file_atomic` to tolerate transient OneDrive sync locks, and kept `aq-platform/src/shred.rs` strictly fail-closed on cloud/reparse files.
- **Full Entry Recovery Code Management (`ADR-006`, Item 6.1):**
  - Added `delete_recovery_code`, `update_recovery_code`, `restore_recovery_code_unused`, and `clear_recovery_codes` on `VaultSession` with explicit `zeroize()` on removed/replaced secrets.
  - Exposed matching Tauri IPC commands and typed TypeScript wrappers with direct drawer controls (**Elimina**, inline **Modifica**, **Ripristina**, and **Svuota tutti**) independent of `RecoveryCodeUsedPolicy`.
- **Smart Multi-Column Recovery Code Parser & Live Preview (`ADR-006`, Item 6.2):**
  - Added `src/utils/recoveryCodes.ts` (`parseRecoveryCodesText`) supporting two-column tabbed/multi-space formats, numbered prefixes (`1.`, `2)`, `#1`), bullet lists, `,`/`;` delimiters, and preserved internal single spaces.
  - Added shared `RecoveryCodesPreview` component displaying live detected counts before saving in both `EntryEditorForm` and the quick-add drawer.
- **CI & Code Signing Policy:**
  - Added `.github/workflows/build-windows.yml` for automated Windows builds, full test suites, and zero-network-crate verification on GitHub-hosted `windows-latest` runners.
  - Added `CODE_SIGNING_POLICY.md` in preparation for SignPath Foundation open-source code signing.

---

## [1.2.2] — 2026-12-22

### Added
- **Multi-Device Pairing for Shared 2FA/TOTP Vaults (`ADR-005`):**
  - Added encrypted `MfaPairingBundle` inside `VaultPayload` (`totp_config`, `recovery_code_salt`, `recovery_code_hashes`) with `Zeroize`, `ZeroizeOnDrop`, redacted `Debug`, and `#[serde(default)]` for seamless backward compatibility with `AQVault v2` (`v1.2.1`).
  - Extended `VaultPolicySummary` (`has_local_mfa_enrollment`) and `VaultStatus` (`has_mfa_pairing_bundle`, `device_paired`) so `UnlockScreen` detects unauthorized secondary PCs and guides the user to **Associa questo PC con ERK** with pre-selected *"Autorizza questo PC (Multi-Device Pairing)"* (`recoverVaultWithErk(..., authorizeThisDevice)`).
  - Secondary PCs store their local `MfaEnrollmentRecord` inside their own Windows DPAPI (`AQPass:MFA:<vault_id_hex>`) **read-only with respect to the `.aqp` file** (no OneDrive sync conflicts, PC 1 remains valid, and anti single-file bypass is preserved).
  - Added `sync_mfa_pairing_bundle` (*"Prepara vault v1.2.1 per Multi-Device"* in `SecurityMfaModal` + automatic backfill on save) and `unpair_local_device_mfa` (*"Rimuovi autorizzazione da questo PC"*) to manage multi-device authorization without touching the shared `.aqp` or other PCs.
- **Documentation & Tests:**
  - Updated `GUIDA-UTENTE.md` and `README.md` with step-by-step Multi-Device Pairing (2+ PC + OneDrive + `AQ-ERK-v1`), `v1.2.1` backfill instructions, and per-device recovery code / anti-replay semantics.
  - Added deterministic Rust multi-device integration tests and Vitest UI tests in `src/App.test.tsx`.

---

## [1.2.1] — 2026-12-21

### Added
- **DPAPI-Protected Opt-In Keyfile Path Memory (`ADR-004`):**
  - Added opt-in *"Ricorda percorso Keyfile (protetto)"* (default OFF) during vault unlock and creation, encrypting only the local keyfile path via Windows DPAPI (`AQPass:KeyfilePath:<vault_id>`, isolated from MFA secrets).
  - Locked `UnlockScreen` displays only a Zero-Secret badge (`Keyfile memorizzato (protetto)`) with **Cambia** and **Dimentica** actions — zero keyfile paths in DOM or `localStorage`.
  - Added **Percorso Keyfile** management tab in `SecurityMfaModal` (available strictly while the vault is unlocked) to inspect on-demand (`get_remembered_keyfile_path`), update (`set_remembered_keyfile_path`), or forget the stored path.
- **On-Demand Entry 2FA QR Code Transfer (`VaultDashboard`):**
  - Added **Mostra QR Code** / **Nascondi QR Code** toggle (default hidden) in the *"Autenticazione 2FA / MFA & Codici di recupero"* panel for entries with TOTP configured, rendering a 100% offline `<QrCodeSvg>` from `totp_qr_matrix` and automatically clearing it on entry/tab switch, save, lock, or auto-hide.

### Fixed
- **`V120-BAS-01` (Version Reference Alignment):** Updated remaining `v1.1.0` / `1.1.x` references to `v1.2.1` / `1.2.x` across `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `scripts/build-release.ps1`, and `src/App.test.tsx`.
- **`V120-BAS-02` (`EntryEditorForm` QR Decode Resilience):** Moved `await file.arrayBuffer()` inside `try { ... } finally { ... setQrBusy(false); }` in `decodeQrFromFile` so failed file reads never leave the QR decode state stuck busy while preserving buffer zeroization.

---

## [1.2.0] — 2026-12-21

### Fixed
- **Shredding Allowlist End-to-End (`CERT-ALT-01`):**
  - Updated `preview_import`, `commit_import_entries`, and `decode_qr_image_offline` to read files directly from the native dialog `sourceFilePath` in the Rust backend (capped `Zeroizing<Vec<u8>>`) and atomically register validated paths in `shreddable_import_files`.
  - Enabled one-click direct **Shred** in `ChromeImportView`, `ImportExportView`, and `EntryEditorForm` without re-picking files, while keeping `CERT-ALT-01` strict rejection for unregistered paths.

### Changed
- **Unified Per-Entry 2FA / MFA & Recovery Codes UX:**
  - Removed the standalone `Authenticator / 2FA` sidebar tab and `AuthenticatorView.tsx` (zero dead code).
  - Integrated offline QR decoding (native file dialog + direct shred + `Ctrl+V`/drag-and-drop), manual `otpauth://`/Base32 input, live TOTP code with 30s countdown and `Win+V`-safe copy, and per-entry recovery code management (including `<= 2` low-code alerts and policy selector) directly inside `EntryEditorForm` and the entry detail view in `VaultDashboard`.

### Added
- **Opt-In "Ricorda percorso file vault (.aqp)" (`UnlockScreen`):**
  - Added an opt-in checkbox (default OFF, `localStorage.length === 0` on fresh start) backed by `aqpass.last_vault_path` with strict `.aqp` extension validation and an explicit **"Dimentica percorso"** button. Never persists keyfiles, passwords, or secrets.

---

## [1.1.0] — 2026-12-20

### Security & Hardening (Super Audit — 29/29 Findings Closed)
- **AQVault v2 Format & Anti Single-File Bypass (`CRIT-01`):**
  - Introduced `AQVault v2` with OS/DPAPI domain separation and `AQ-ERK-v1` Emergency Recovery Key pepper bound into the authenticated header AAD.
  - Preserved backward-compatible opening of `AQVault v1` vaults (`v1 → v2`), alongside automatic `pre-restore-*.aqp.bak` creation before every restore/rollback.
- **Deterministic Portable Release & Offline Smoke-Test (`CRIT-02`):**
  - Added `scripts/build-release.ps1` building `dist/`, compiling `aq-pass.exe` with `--features custom-protocol`, running the full Rust workspace, custom-protocol, and frontend test suites, generating `SHA256SUMS.txt` + `vault_format_version.txt`, and running a standalone offline smoke-test asserting 0 TCP / 0 UDP / 0 port-1420 connections across the entire recursive descendant process tree (including `msedgewebview2.exe`).
- **Clipboard & Session Lock Hardening:**
  - Enforced Windows `ExcludeClipboardContentFromMonitorProcessing` and `CanUploadToCloudClipboard = 0` to keep secrets out of `Win+V` history and cloud sync.
  - Hardened timed clipboard clearing, idle timeout, and OS session lock (`WM_WTSSESSION_CHANGE`).
- **Rollback Script Path Containment (`MED-04`):**
  - Hardened `scripts/rollback-build.ps1` with strict version validation, canonical `ReleasesRoot` containment check, and atomic file replacement.
- **Strict CSP & Zero-Secret UI Verification:**
  - Verified `connect-src 'none'` CSP, zero network crates, redacted `[REDACTED]` `Debug` traits, and `ZeroizeOnDrop` across all secret types.

### Added ("KeePass 2027" UX Features)
- **Integrated Offline Authenticator (TOTP):** Live RFC 6238 code generation, countdown ring, and one-click secure clipboard copy.
- **Offline QR Code Scanner:** Local PNG/JPEG/WebP/BMP QR code decoding in Rust (`image` + `rqrr`) for TOTP provisioning without any network calls.
- **Account Recovery Codes Vaulting:** Per-entry recovery code storage with used/unused tracking policy.
- **Isolated Chrome / Edge CSV Import & Secure Shredding:** Import Chrome/Edge CSV exports into an isolated `ChromeProfile` namespace with secure CSV file shredding (`shred`) afterwards.
- **Offline Password & Passphrase Generator:** CSPRNG (`getrandom`) password and passphrase generation strictly inside the Rust backend.
- **Enhanced Multi-Manager Importer & Export UI:** Interactive 4-stage import wizard with Zero-Secret dry-run preview & deduplication across 7 managers / 11 formats, plus encrypted `.aqp` and `.kdbx` export.
- **Open Source GitHub Readiness (`GPL-3.0-only`):** Added `LICENSE`, `.gitignore`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

---

## [1.0.0] — 2026-12-20

### Added
- Initial local-first offline password manager architecture (Tauri v2 + 6 Rust crates + React/TypeScript Zero-Secret UI).
- `AQVault v1` binary format with Argon2id, BLAKE3 keyfile pre-hashing, HKDF-SHA256, XChaCha20-Poly1305 AEAD, header AAD, and 4 KiB block padding.
- Separated MFA store with Windows DPAPI sealing and TOTP support.
- 4-stage normalized import pipeline (Google Password Manager, iCloud Keychain, KeePass KDBX/XML, Bitwarden, 1Password, Dashlane, Chrome/Edge) and encrypted `.aqp`/`.kdbx` export.
- Atomic persistence (`temp + fsync + replace`), encrypted `.aqbackup` snapshots, and `scripts/rollback-build.ps1`.
