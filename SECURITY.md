# Security Policy — AQ-Pass

## Threat Model & Architectural Guarantees

AQ-Pass is engineered as a **strictly offline, local-first password manager** (`network_exposure: "none"`). Its security model assumes:

1. **Zero Network Attack Surface:**
   - No HTTP/HTTPS clients, WebSockets, cloud SDKs, analytics, crash reporters, or auto-updaters are compiled into the application.
   - The Tauri v2 WebView enforces a strict Content Security Policy:
     `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';`
   - Release binaries embed all frontend assets via `--features custom-protocol` and never connect to `localhost:1420`.

2. **Cryptographic Defense-in-Depth (`AQVault v2`):**
   - **Key Derivation:** `Argon2id` (memory-hard) combined with optional Keyfile (`BLAKE3` pre-hash) and optional Hardware Challenge-Response.
   - **Domain Separation (Anti Single-File Bypass):** Subkeys are derived via `HKDF-SHA256` with explicit domain separation contexts. When MFA is enabled, OS-bound secrets (Windows DPAPI with `CRYPTPROTECT_UI_FORBIDDEN`) and the `AQ-ERK-v1` emergency recovery pepper prevent offline single-file bypass of the MFA store.
   - **Authenticated Encryption:** `XChaCha20-Poly1305` with the entire binary header authenticated as AAD (protecting version, KDF parameters, factor flags, salts, and nonces from tampering or downgrade).
   - **Padding:** 4 KiB block padding conceals exact vault payload length.

3. **Zero-Secret Frontend & IPC Boundary:**
   - Decrypted secrets reside exclusively in Rust memory (`VaultSession`).
   - Frontend views receive metadata (`EntryMetadata`) and masked projections; secrets are revealed only on explicit user action or copied directly from Rust to the OS clipboard.

4. **Memory & Clipboard Hygiene:**
   - Key material and sensitive buffers implement `Zeroize` / `ZeroizeOnDrop` and redacted `Debug` (`[REDACTED]`), preventing accidental leaks into logs or panic traces.
   - On Windows, clipboard writes set `ExcludeClipboardContentFromMonitorProcessing` and `CanUploadToCloudClipboard = 0` to keep copied passwords and TOTP codes out of Windows Clipboard History (`Win+V`) and Microsoft cloud clipboard sync.
   - Clipboard contents are automatically cleared after a configurable timeout (verifying clipboard ownership/digest before clearing).
   - Automatic vault locking triggers on inactivity and OS session lock (`WM_WTSSESSION_CHANGE`).

---

## Known Physical & OS-Level Limitations

- **SSD / Flash Wear-Leveling & File Shredding:** Modern NVMe/SATA SSDs and copy-on-write filesystems (NTFS journaling, shadow copies) perform wear-leveling and block remapping at the firmware/controller level. Overwriting a plaintext export or temporary file in-place does **not** guarantee physical erasure of previous flash blocks. For this reason:
  - Plaintext export is **disabled by default** behind `PlaintextExportGuard` and should be avoided in favor of encrypted `.aqp` or `.kdbx` exports.
  - Full-disk encryption (e.g., BitLocker / VeraCrypt) is strongly recommended on the host machine.
- **Compromised Host / Kernel Malware:** Like all local password managers, AQ-Pass cannot protect secrets once unlocked if an attacker already has privileged code execution (keylogger, memory dumper, debugger) running as the same OS user or `SYSTEM`.
- **WebView2 Process Boundary:** While AQ-Pass minimizes secret exposure in the UI layer, any secret explicitly revealed on screen passes through the WebView2 rendering process until hidden or locked.

---

## Supported Versions

| Version | Supported | Vault Format |
| ------- | --------- | ------------ |
| `1.2.x` | Yes       | `AQVault v2` (backward-compatible read of `v1`) |
| `1.0.x` | Security fixes only (upgrade to `1.2.x` recommended) | `AQVault v1` |

---

## Responsible Disclosure

If you discover a security vulnerability in AQ-Pass:

1. **Do NOT open a public GitHub Issue** with exploit details or proof-of-concept payloads.
2. **Report privately** via GitHub Security Advisories (*Security -> Advisories -> Report a vulnerability*) on the repository, or contact the maintainer privately.
3. Please include:
   - Affected component/crate (`aq-crypto`, `aq-vault`, `aq-mfa`, `aq-platform`, `aq-backup`, `aq-importers`, or Tauri host/UI).
   - Reproduction steps, affected version, and impact assessment.
   - Any suggested remediation or patch.

We aim to acknowledge reports promptly, validate the root cause, and coordinate a fix and advisory before public disclosure.
