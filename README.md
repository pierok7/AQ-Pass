# AQ-Pass v1.3.0

**AQ-Pass** is a **100% offline, local-first desktop password manager** built with **Tauri v2**, **Rust**, and a **Zero-Secret React/TypeScript UI**. Designed with KeePass-grade cryptography, strict OS/process isolation, and zero network exposure (`network_exposure: "none"`), AQ-Pass keeps your credentials, TOTP authenticators, and recovery codes strictly on your machine — with no cloud sync, no telemetry, and no auto-updaters.

> **License:** GNU General Public License v3.0 only (`GPL-3.0-only`). See [LICENSE](LICENSE).

---

## Core Architecture & Security Highlights

- **100% Offline-Local (`network_exposure: "none"`):** Zero HTTP/TLS/network crates in `Cargo.toml`, strict Tauri CSP (`connect-src 'none'`), and embedded frontend assets (`--features custom-protocol`).
- **Zero-Secret Frontend:** All cryptographic operations, vault decryption, TOTP generation, clipboard handling, and password generation execute exclusively inside the Rust backend. The React/TS WebView receives only metadata (`EntryMetadata`) and masked/just-in-time projections, never holding decrypted bulk secrets in DOM state.
- **AQVault v2 Cryptography (`.aqp`):**
  - **KDF:** `Argon2id` (memory-hard key derivation) + optional **Keyfile** (`BLAKE3` pre-hashing, KeePass XML/binary compatible) + optional **Hardware Challenge-Response** (`HMAC-SHA1` / `FIDO2 hmac-secret` abstraction).
  - **Domain Separation & Key Derivation:** `HKDF-SHA256` deriving independent subkeys for vault AEAD, backup encryption, and MFA sealing.
  - **Authenticated Encryption:** `XChaCha20-Poly1305` with the full binary header bound as **AAD** (Additional Authenticated Data), preventing silent header tampering or downgrade attacks.
  - **4 KiB Block Padding:** Mitigates payload-size metadata leakage.
- **Separated MFA Store & Emergency Recovery (`AQ-ERK-v1`):**
  - OS-bound secret storage via **Windows DPAPI** (`CRYPTPROTECT_UI_FORBIDDEN`) with **OS/DPAPI domain separation** preventing single-file bypass.
  - Offline **Emergency Recovery Key (`AQ-ERK-v1`)** with header pepper binding (`AQVault v2`) and **Multi-Device Pairing** (`MfaPairingBundle` encrypted inside `VaultPayload`) so you can authorize 2+ Windows PCs on a shared `.aqp` (e.g. OneDrive) without storing DPAPI blobs or plaintext secrets in the `.aqp` file and without invalidating PC 1.
- **Memory & Clipboard Hygiene:**
  - `Zeroize` / `ZeroizeOnDrop` on key material and secret strings; `[REDACTED]` `Debug` implementations across all secret structs.
  - Windows clipboard copy marks entries with `ExcludeClipboardContentFromMonitorProcessing` and `CanUploadToCloudClipboard = 0` (excluding copied secrets from `Win+V` history and cloud sync) with automatic timed clearing.
  - Automatic lock on idle and OS session lock (`WM_WTSSESSION_CHANGE`).

---

## Features ("KeePass 2027" Edition — v1.3.0)

- **Multi-Manager Importer (7 Managers / 11 Formats) & Encrypted Export:**
  - Safe 4-stage pipeline (`Parse -> Normalize -> Zero-Secret Dry-Run & Deduplication -> Atomic Commit`).
  - Supported imports: **Google Password Manager** (CSV), **iCloud Keychain** (CSV), **KeePass** (KDBX 3/4 + 2.x XML), **Bitwarden** (JSON + CSV), **1Password** (1PUX + CSV), **Dashlane** (JSON + CSV), **Chrome / Edge** (CSV).
  - Encrypted export to native **`.aqp`** (AEAD) and **`.kdbx`** (KDBX 4), plus guarded plaintext export (disabled by default behind `PlaintextExportGuard`).
- **Integrated Per-Entry Offline 2FA / TOTP & Recovery Codes:**
  - Built-in RFC 6238 TOTP generator with live countdown and one-click `Win+V`-safe copy directly inside each entry's detail card.
  - **Offline QR Code Decoding** (`image` + `rqrr` in Rust) from local PNG/JPEG/WebP/BMP files (with direct post-decode file shredding) or `Ctrl+V`/drag-and-drop — zero external QR APIs.
  - **Account Recovery Codes** vaulting per entry with used/unused tracking policies and low-code (`<= 2`) alerts.
- **Isolated Chrome / Edge CSV Import & Direct Secure Shredding:**
  - Import credentials exported from Chrome/Edge CSV files into an isolated `ChromeProfile` namespace via native dialog, with direct CSPRNG + zero-pass file shredding (`shred`) of the plaintext CSV afterwards.
- **Opt-In Vault & DPAPI-Protected Keyfile Path Memory:**
  - Optional *"Ricorda percorso file vault (.aqp)"* toggle (default OFF) with strict `.aqp` validation and one-click *"Dimentica percorso"*.
  - Optional *"Ricorda percorso Keyfile (protetto)"* toggle (default OFF) storing only the local keyfile path encrypted via **Windows DPAPI** (`AQPass:KeyfilePath:<vault_id>`, isolated from MFA). On locked screen only a zero-secret badge (`Keyfile memorizzato (protetto)`) with **Cambia** / **Dimentica** is shown — never the path in DOM or `localStorage`.
  - On-demand **Mostra QR Code** button inside each entry's 2FA section (hidden by default) to transfer TOTP authenticators offline to a new smartphone.
- **Multi-Device Pairing for Shared 2FA Vaults (`ADR-005`):**
  - Authorize secondary Windows PCs on the same OneDrive/shared `.aqp` vault via one-time `AQ-ERK-v1` unlock (*"Autorizza questo PC (Multi-Device Pairing)"*), read-only on `.aqp` (zero sync conflicts, PC 1 stays valid, same smartphone TOTP code works on all paired PCs).
- **OneDrive / Cloud Files Support & Recovery Codes UX (`ADR-006`):**
  - Create, open, and save `.aqp` vaults inside Windows **OneDrive** folders via a fail-closed Cloud Filter reparse tag allowlist (`IO_REPARSE_TAG_CLOUD*`), keeping symlinks, junctions, unknown tags, and cloud file shredding strictly blocked.
  - Full per-entry recovery code management (**Elimina**, inline **Modifica**, **Ripristina**, and **Svuota tutti**) independent of `RecoveryCodeUsedPolicy`, plus smart multi-column/numbered paste parsing with live preview.
  - Transparent & explicit `v1.2.1` backfill (*"Prepara vault v1.2.1 per Multi-Device"*) and per-PC *"Rimuovi autorizzazione da questo PC"* in *Sicurezza & MFA*.
- **Safe Atomic Persistence, Snapshots & Pre-Restore Backups:**
  - Atomic write-temp + `fsync` + replace on every save, encrypted `.aqbackup` snapshots, backward-compatible `AQVault v1 → v2` opening, and automatic `pre-restore-*.aqp.bak` backups before every restore/rollback.
- **Offline Password & Passphrase Generator:**
  - CSPRNG (`getrandom`) password and passphrase generator executing strictly in Rust.

---

## Workspace Structure

```text
AQ-Pass/
├── src/                        # React 18 + TypeScript Zero-Secret Desktop UI
├── src-tauri/
│   ├── src/                    # Tauri v2 host commands, IPC, QR decode, session lock
│   └── crates/
│       ├── aq-crypto/          # Argon2id, BLAKE3, HKDF-SHA256, XChaCha20-Poly1305, CSPRNG, Zeroize
│       ├── aq-vault/           # AQVault v1/v2 binary format, AAD, 4 KiB padding, VaultSession
│       ├── aq-mfa/             # DPAPI-sealed MFA store, TOTP RFC 6238, AQ-ERK-v1 recovery
│       ├── aq-platform/        # Windows clipboard hygiene, idle/session lock, secure file shredding
│       ├── aq-backup/          # Atomic persistence, encrypted .aqbackup snapshots, pre-restore backups & rollback
│       └── aq-importers/       # 7 managers / 11 formats import pipeline, .aqp & .kdbx export
├── scripts/
│   ├── build-release.ps1       # Deterministic portable build + full test suite + SHA-256 + offline smoke-test
│   └── rollback-build.ps1      # SHA-256 verified binary & vault rollback
└── src/App.test.tsx            # Frontend Vitest suite
```

---

## Download & Quick Start (Portable — No Installation Required)

AQ-Pass is distributed as a **single standalone portable executable (`aq-pass.exe`, ~14 MB)** for Windows 10/11 (using the built-in Edge WebView2 runtime):

- **No installer & no admin rights:** download `aq-pass.exe` from [GitHub Releases](https://github.com/pierok7/AQ-Pass/releases) and double-click to run. It writes no installation registry keys, installs no background services, and has no auto-updater (`network_exposure: "none"`).
- **Optional integrity check:** `SHA256SUMS.txt` is **not** required to run the app — it is provided only if you want to verify the binary hash.
- **Code Signing Policy:** see [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) *(application pending for free Open Source code signing by [SignPath.io](https://signpath.io/) / [SignPath Foundation](https://signpath.org/))*.
- **Full End-User Guide (Italian):** see [GUIDA-UTENTE.md](GUIDA-UTENTE.md) for step-by-step instructions (creating your first vault, Keyfile, 2FA/TOTP, `AQ-ERK-v1` recovery, import/export, backups, and multi-PC considerations).

---

## Building from Source (Windows Portable)

### Prerequisites
- **Node.js** 20+ and `npm`
- **Rust** stable toolchain (`rustup`, `cargo`, MSVC build tools)
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 10/11)

### Quick Portable Build
```powershell
npm install
npm run build:portable
```
This builds `dist/` and compiles the standalone binary at `src-tauri\target\release\aq-pass.exe` with embedded frontend assets (`--features custom-protocol`).

### Deterministic Release Build & Offline Smoke-Test (Recommended)
```powershell
.\scripts\build-release.ps1 -Version v1.3.0
```
This script:
1. Builds the frontend (`npm run build`).
2. Compiles `aq-pass.exe` in release mode with `--features custom-protocol`.
3. Runs the full verification test suite (`cargo test --workspace`, `cargo test --package aq-pass --features custom-protocol`, and `npm run test`).
4. Packages `releases\v1.3.0\aq-pass.exe`, `SHA256SUMS.txt` (UTF-8 without BOM), and `vault_format_version.txt` (`2`).
5. Executes a standalone offline smoke-test verifying that port `1420` is closed, `aq-pass.exe` launches cleanly with a visible window, and **0 TCP connections / 0 UDP endpoints** are opened by the binary or its entire recursive descendant process tree (including `msedgewebview2.exe` grandchild processes).

To skip the interactive smoke-test (e.g., headless CI):
```powershell
.\scripts\build-release.ps1 -Version v1.3.0 -SkipSmokeTest
```

---

## Verifying Checksums (SHA-256)

Before running a packaged release binary, verify its integrity against `SHA256SUMS.txt`:

```powershell
Get-Content .\releases\v1.3.0\SHA256SUMS.txt
(Get-FileHash -Algorithm SHA256 .\releases\v1.3.0\aq-pass.exe).Hash.ToLowerInvariant()
```
The two SHA-256 digests must match identically.

---

## Rollback Procedure

If you need to revert to a previously packaged version (and optionally restore a vault backup such as an automatic `pre-restore-*.aqp.bak`), use the SHA-256 verified rollback script:

```powershell
# Dry-run verification (no files modified)
.\scripts\rollback-build.ps1 -Version v1.2.2 -ReleasesRoot .\releases -InstallPath .\aq-pass.exe -DryRun

# Execute binary rollback
.\scripts\rollback-build.ps1 -Version v1.2.2 -ReleasesRoot .\releases -InstallPath .\aq-pass.exe

# Execute binary + vault backup rollback
.\scripts\rollback-build.ps1 -Version v1.0.0 -ReleasesRoot .\releases -InstallPath .\aq-pass.exe `
    -PreMigrationBackupPath .\backups\pre-restore-YYYYMMDDTHHMMSSZ.aqp.bak `
    -TargetVaultPath .\vault.aqp
```

---

## Running Tests

```powershell
# Rust workspace tests (all 6 crates + Tauri host)
cargo test --manifest-path src-tauri/Cargo.toml --workspace

# Custom-protocol asset embedding test
cargo test --manifest-path src-tauri/Cargo.toml --package aq-pass --features custom-protocol custom_protocol_embeds_frontend_dist_assets

# Frontend unit & UI tests
npm test
```

---

## License

AQ-Pass is free software licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**.  
See [LICENSE](LICENSE) for the full license text.
