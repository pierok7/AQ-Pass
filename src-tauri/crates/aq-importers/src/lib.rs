//! AQ-Pass normalized importers & encrypted export crate (`aq-importers`).
//!
//! Implements ADR-001 Phase 4:
//! - 4-stage import pipeline (safe `&[u8]` / `Zeroizing<Vec<u8>>` parsing -> `NormalizedEntry`
//!   -> Zero-Secret `dry_run_import` preview & deduplication -> atomic `commit_import`)
//! - 7 normalized importers: Google Password Manager CSV, iCloud Keychain CSV,
//!   KeePass (KDBX 3/4 + 2.x XML), Bitwarden (JSON + CSV), 1Password (1PUX + CSV),
//!   Dashlane (JSON + CSV), Chrome / Edge CSV
//! - Encrypted export (`.aqp` AEAD and native `.kdbx` KDBX 4) and guarded plaintext export
//!   (disabled by default behind `PlaintextExportGuard`)

pub mod error;
pub mod export;
pub mod model;
pub mod parsers;
pub mod pipeline;

pub use error::ImportError;
pub use export::{
    export_encrypted_aqp, export_encrypted_kdbx, export_payload_to_kdbx, export_plaintext,
    PlaintextExportFormat, PlaintextExportGuard,
};
pub use model::{ImportFormat, ImportOptions, ImportWarning, NormalizedEntry, ParsedImport};
pub use pipeline::{
    commit_import, commit_import_with_namespace, dry_run_import, dry_run_import_session,
    dry_run_import_session_with_namespace, dry_run_import_with_namespace, normalize_url,
    parse_import, parse_import_slice, DuplicateMatch, DuplicatePolicy, DuplicateReason,
    ImportCommitResult, ImportDryRunReport, PreviewEntryMetadata, MAX_DECOMPRESSED_1PUX_BYTES,
    MAX_GROUP_DEPTH, MAX_IMPORT_BYTES, MAX_IMPORT_ENTRIES,
};
