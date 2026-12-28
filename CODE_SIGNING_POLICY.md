# Code Signing Policy

> Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

This document outlines the code signing policy for **AQ-Pass**, detailing which release artifacts are signed, how build provenance is guaranteed, and what security controls apply to comply with the SignPath Foundation open-source code signing program.

---

## 1. Current Status

- **Signing Status:** **Pending approval** by SignPath Foundation.
- Once approved, official Windows release binaries published on [GitHub Releases](https://github.com/pierok7/AQ-Pass/releases) will be signed using a certificate issued by the **SignPath Foundation**.
- Windows will display **SignPath Foundation** as the verified certificate publisher.

---

## 2. What Gets Signed

Only official release binaries built directly from the public source repository are signed under this policy:

- **Covered Artifacts:**
  - `aq-pass.exe` — standalone portable Windows x64 executable produced for official tagged releases.
- **Exclusions:**
  - Binaries compiled on individual developer machines are **never** signed.
  - Debug builds, pull request builds, and untagged test builds are **not** signed for public distribution.
  - Third-party libraries or external tools are never re-signed with the SignPath Foundation certificate.

---

## 3. Provenance and Build Pipeline

- **CI/CD System:** All signed binaries are compiled exclusively on standard **GitHub-hosted runners (`windows-latest`)** via the public workflow [`.github/workflows/build-windows.yml`](.github/workflows/build-windows.yml) invoking [`scripts/build-release.ps1`](scripts/build-release.ps1).
- **Deterministic Verification:** Every release build runs the full automated test suite (`cargo test --workspace`, `cargo test --package aq-pass --features custom-protocol`, `npm run test`, `npx tsc --noEmit`, `npm audit --omit=dev`) and verifies that zero HTTP, telemetry, or auto-updater crates are present in the dependency tree.
- **Artifact Staging & Signing:** Unsigned artifacts are uploaded via `actions/upload-artifact` and submitted to SignPath through `SignPath/github-action-submit-signing-request` so SignPath independently verifies build origin and provenance against the public GitHub repository.
- **Key Protection:** Private code signing keys are generated and stored exclusively inside SignPath Hardware Security Modules (HSMs) and are never accessible to maintainers or CI runners.

---

## 4. Team Roles and Responsibilities

All project members with signing or repository privileges enforce **Two-Factor Authentication (2FA)** on both GitHub and SignPath:

- **Committers and Reviewers:** `@pierok7`
  - Maintain source code, build workflows, and dependency updates. External contributions are accepted only through Pull Requests reviewed before merge.
- **Approvers (Signing Approvers):** `@pierok7`
  - Verify release artifacts and approve production signing requests inside the SignPath platform.

---

## 5. Privacy Statement

- **AQ-Pass** is a **100% offline, local-first** desktop password manager (`offline_local`, `network_exposure: "none"`).
- It performs **zero telemetry**, **zero analytics**, **zero external network calls**, and includes **no auto-updater**.
- Code signing does not introduce any network communication, tracking, or user data collection.

---

## 6. Verification

Once signed releases are published, users can verify the signature on Windows:

1. Right-click `aq-pass.exe` and select **Properties**.
2. Open the **Digital Signatures** tab.
3. Confirm that **SignPath Foundation** is listed as the signer and that the signature timestamp is valid.
4. *(Optional)* Verify the binary SHA-256 hash against the accompanying `SHA256SUMS.txt`.
