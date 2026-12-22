# Contributing to AQ-Pass

Thank you for your interest in contributing to **AQ-Pass**! Because AQ-Pass is a security-critical, 100% offline password manager, every pull request must adhere strictly to the architectural and security invariants below.

---

## Toolchain Requirements

- **Rust:** Stable toolchain (`edition = "2021"`, `cargo`, `rustfmt`, `clippy`)
- **Node.js:** 20+ with `npm`
- **OS (Desktop Build):** Windows 10/11 with Microsoft Edge WebView2 Runtime and MSVC Build Tools

---

## Architecture Overview

AQ-Pass is organized as a Cargo workspace (6 core crates + Tauri v2 host) paired with a Zero-Secret React/TypeScript frontend:

| Component | Responsibility |
| --- | --- |
| `src-tauri/crates/aq-crypto` | Argon2id KDF, BLAKE3 keyfile hashing, HKDF-SHA256 domain separation, XChaCha20-Poly1305 AEAD, CSPRNG (`getrandom`), `SecretString` / `ZeroizeOnDrop` |
| `src-tauri/crates/aq-vault` | `AQVault v1/v2` binary format, authenticated header AAD, 4 KiB padding, `VaultSession` CRUD, Zero-Secret metadata projections |
| `src-tauri/crates/aq-mfa` | Separated DPAPI-sealed MFA store, RFC 6238 TOTP, `AQ-ERK-v1` emergency recovery key & header pepper |
| `src-tauri/crates/aq-platform` | Windows clipboard hygiene (`Win+V` & cloud exclusion, timed clear), idle/session lock, secure file shredding |
| `src-tauri/crates/aq-backup` | Atomic temp+fsync+replace persistence, encrypted `.aqbackup` snapshots, automatic `pre-restore-*.aqp.bak` backups before restore/rollback |
| `src-tauri/crates/aq-importers` | 4-stage import pipeline (7 managers / 11 formats), encrypted `.aqp`/`.kdbx` export, guarded plaintext export |
| `src-tauri/src/` | Tauri v2 IPC commands, offline QR decoding (`image` + `rqrr`), session lifecycle |
| `src/` | React 18 + TypeScript Zero-Secret Desktop UI (no crypto, no bulk secrets in state) |

---

## Mandatory Security Rules for Pull Requests

Pull requests violating any of the following rules will be rejected:

1. **Zero Network / Telemetry Crates (`network_exposure: "none"`):**
   - Never add HTTP clients (`reqwest`, `hyper`, `ureq`, `curl`), WebSockets, telemetry, analytics, or auto-updater dependencies to `Cargo.toml` or `package.json`.
   - Never relax `src-tauri/tauri.conf.json` CSP (`connect-src 'none'`, `frame-src 'none'`, `object-src 'none'`).
2. **Memory Hygiene (`ZeroizeOnDrop` & Redacted `Debug`):**
   - All key material, master passwords, recovery keys, TOTP secrets, and decrypted credential buffers MUST implement `Zeroize` / `ZeroizeOnDrop`.
   - Never derive `Debug` on structs containing secrets; implement manual `Debug` outputting `[REDACTED]`.
   - Never log secrets, vault paths containing personal data, or decrypted payloads.
3. **Zero-Secret Frontend Boundary:**
   - Cryptographic operations, password generation, TOTP computation, and clipboard writes belong strictly in Rust.
   - Frontend IPC payloads must default to metadata-only (`EntryMetadata`) projections.
4. **No Personal Paths or Secrets in Repository:**
   - Never commit real vaults (`.aqp`, `.kdbx`, `.1pux`), plaintext exports (`.csv`), backups (`.aqbackup`, `.bak`), keyfiles (`.key`, `.keyx`), `.env*`, or machine-specific absolute home paths.
5. **Deterministic Offline Tests:**
   - Every change must include offline, deterministic unit/integration tests requiring zero network access.
   - Use synthetic fixtures (e.g., `example.local`) and never depend on wall-clock flakiness or external services.

---

## Local Verification Checklist

Before opening a pull request, run:

```powershell
# 1. Rust workspace tests
cargo test --manifest-path src-tauri/Cargo.toml --workspace

# 2. Custom-protocol embedded asset test
npm run build
cargo test --manifest-path src-tauri/Cargo.toml --package aq-pass --features custom-protocol custom_protocol_embeds_frontend_dist_assets

# 3. Frontend typecheck & Vitest suite
npm test

# 4. Portable build & offline smoke-test (Windows)
.\scripts\build-release.ps1 -Version v1.2.2
```

---

## Licensing

By contributing to AQ-Pass, you agree that your contributions will be licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**.
