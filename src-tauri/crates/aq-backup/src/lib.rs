//! AQ-Pass encrypted backup, restore verification, and rollback engine (`aq-backup`).
//!
//! Implements ADR-001 Phase 3:
//! - Atomic crash-safe file writes (`atomic_write_file` with `sync_all` + `MoveFileExW`)
//! - Rotating encrypted `.aqp` backups with HMAC-SHA256-authenticated `backup-manifest.json`
//! - Non-destructive in-RAM restore verification (`verify_backup_restore`) and atomic restore
//! - Immutable pre-migration vault backups (`pre-migration-v{N}-{ts}.aqp.bak`) and release
//!   checksum verification (`SHA256SUMS.txt`) for build rollback

pub mod atomic;
pub mod error;
pub mod manager;
pub mod restore;
pub mod rollback;

pub use atomic::{
    atomic_write_file, is_allowed_cloud_reparse_tag, is_disallowed_reparse_or_symlink,
    read_regular_capped, sha256_file_hex, sha256_hex, write_new_file_strict,
    MAX_CHECKSUM_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_VAULT_FILE_BYTES,
};
pub use error::BackupError;
pub use manager::{
    compute_manifest_hmac, create_encrypted_backup, load_and_verify_manifest, save_manifest,
    verify_manifest_hmac, BackupConfig, BackupManifest, BackupSnapshotEntry, DEFAULT_MAX_SNAPSHOTS,
    MANIFEST_FILENAME, MANIFEST_SCHEMA_VERSION,
};
pub use restore::{restore_backup_to_target, verify_backup_restore, RestoreVerificationReport};
pub use rollback::{
    create_pre_migration_backup, execute_vault_rollback, verify_release_checksum,
    PreMigrationBackupRecord, ReleaseChecksumReport, RELEASE_BINARY_FILENAME,
    RELEASE_CHECKSUMS_FILENAME,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use aq_crypto::{FactorPolicyFlags, KdfParams, Key32, UnlockFactors};
    use aq_vault::{VaultEntry, VaultSession, FORMAT_VERSION, SCHEMA_VERSION};
    use uuid::Uuid;

    use super::*;

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("aq-pass-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn e2e_create_vault_modify_rotate_backups_corrupt_primary_and_restore() {
        let tmp = TestTempDir::new("backup-e2e");
        let primary_vault_path = tmp.path().join("primary.aqp");
        let backup_dir = tmp.path().join("backups");

        let factors = UnlockFactors::with_password("BackupTestMaster!2026")
            .with_keyfile(b"runtime-keyfile-never-backed-up".to_vec());
        let policy =
            FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD | FactorPolicyFlags::KEYFILE)
                .unwrap();

        let kdf_params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap();
        let mut session = VaultSession::create_new(&factors, policy, kdf_params).unwrap();
        let folder = session.create_folder("Lavoro".to_owned(), None).unwrap();
        let mut e1 = VaultEntry::new("GitHub", "pierpaolo", "GhPass!001");
        e1.folder_id = Some(folder.id);
        session.add_entry(e1).unwrap();

        let backup_mac_key: Key32 = session.backup_mac_key().unwrap().clone();
        let config = BackupConfig::new(&backup_dir); // default max_snapshots = 10
        assert_eq!(config.max_snapshots, 10);

        // Create 12 sequential snapshots (modifying vault each time) to test rotation > 10
        let mut last_snapshot = None;
        let mut first_snapshot_filename = String::new();
        let mut last_vault_bytes = Vec::new();

        for i in 1..=12usize {
            let entry = VaultEntry::new(
                format!("Service-{i}"),
                format!("user{i}@example.local"),
                format!("SecretPass!{i:03}"),
            );
            session.add_entry(entry).unwrap();
            let sealed = session.seal_to_bytes().unwrap();
            atomic_write_file(&primary_vault_path, &sealed).unwrap();

            let snap = create_encrypted_backup(&sealed, &backup_mac_key, &config).unwrap();
            if i == 1 {
                first_snapshot_filename = snap.filename.clone();
            }
            last_snapshot = Some(snap);
            last_vault_bytes = sealed;
        }

        let latest = last_snapshot.unwrap();
        let expected_sha256 = sha256_hex(&last_vault_bytes);
        assert_eq!(latest.sha256_hex, expected_sha256);

        // Verify rotation kept exactly 10 snapshots and deleted the oldest (#1 and #2)
        let manifest = load_and_verify_manifest(&backup_dir, &backup_mac_key).unwrap();
        assert_eq!(manifest.snapshots.len(), 10);
        assert_eq!(manifest.snapshots.first().unwrap().seq, 3);
        assert_eq!(manifest.snapshots.last().unwrap().seq, 12);
        assert!(!backup_dir.join(&first_snapshot_filename).exists());

        // Verify wrong HMAC key fails manifest authentication
        let wrong_key = Key32::new([0xAAu8; 32]);
        assert!(matches!(
            load_and_verify_manifest(&backup_dir, &wrong_key),
            Err(BackupError::ManifestHmacMismatch)
        ));

        // Simulate catastrophic corruption of primary vault
        atomic_write_file(&primary_vault_path, b"CORRUPTED_VAULT_BYTES_XXXX").unwrap();
        let corrupted_bytes = fs::read(&primary_vault_path).unwrap();
        assert!(VaultSession::open_from_bytes(&corrupted_bytes, &factors).is_err());

        // Non-destructive in-RAM restore verification must succeed and update manifest timestamp
        let report =
            verify_backup_restore(&backup_dir, &latest.filename, &factors, &backup_mac_key)
                .unwrap();
        assert_eq!(report.sha256_hex, expected_sha256);
        assert_eq!(report.format_version, FORMAT_VERSION);
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert_eq!(report.folder_count, 1);
        assert_eq!(report.entry_count, 13); // 1 initial + 12 added

        let updated_manifest = load_and_verify_manifest(&backup_dir, &backup_mac_key).unwrap();
        assert!(updated_manifest.last_verified_restore_at.is_some());

        // Primary vault is still corrupted after non-destructive verify
        assert_eq!(
            fs::read(&primary_vault_path).unwrap(),
            b"CORRUPTED_VAULT_BYTES_XXXX"
        );

        // Atomic restore to primary vault path
        let restore_report = restore_backup_to_target(
            &backup_dir,
            &latest.filename,
            &primary_vault_path,
            &factors,
            &backup_mac_key,
        )
        .unwrap();
        assert_eq!(restore_report.entry_count, 13);
        assert_eq!(sha256_file_hex(&primary_vault_path).unwrap(), expected_sha256);

        // Re-opening restored primary vault recovers 100% of records
        let restored_bytes = fs::read(&primary_vault_path).unwrap();
        let reopened = VaultSession::open_from_bytes(&restored_bytes, &factors).unwrap();
        assert_eq!(reopened.list_metadata().unwrap().len(), 13);
        assert_eq!(reopened.list_folders().unwrap().len(), 1);
    }

    #[test]
    fn e2e_pre_migration_backup_and_v1_release_rollback() {
        let tmp = TestTempDir::new("rollback-e2e");
        let vault_path = tmp.path().join("vault.aqp");
        let backup_dir = tmp.path().join("migration-backups");
        let release_v1_dir = tmp.path().join("releases").join("v1.0.0");
        fs::create_dir_all(&release_v1_dir).unwrap();

        // 1. Create a real v1 vault on disk
        let factors = UnlockFactors::with_password("RollbackMaster!2026");
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let kdf_params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap();
        let mut session = VaultSession::create_new(&factors, policy, kdf_params).unwrap();
        session
            .add_entry(VaultEntry::new("Bank", "alice", "V1SecretPass!"))
            .unwrap();
        let v1_bytes = session.seal_to_bytes().unwrap();
        atomic_write_file(&vault_path, &v1_bytes).unwrap();
        let v1_sha = sha256_hex(&v1_bytes);

        // 2. Create immutable pre-migration backup before simulating v1 -> v2 migration
        let pre_mig = create_pre_migration_backup(&vault_path, 1, &backup_dir).unwrap();
        assert!(pre_mig.filename.starts_with("pre-migration-v1-"));
        assert!(pre_mig.filename.ends_with(".aqp.bak"));
        assert_eq!(pre_mig.from_format_version, 1);
        assert_eq!(pre_mig.sha256_hex, v1_sha);
        assert!(pre_mig.backup_path.exists());

        // 3. Simulate failed/incompatible v2 migration overwriting active vault
        atomic_write_file(&vault_path, b"AQPASS02_SIMULATED_V2_BROKEN_MIGRATION").unwrap();
        assert_ne!(sha256_file_hex(&vault_path).unwrap(), v1_sha);

        // 4. Stage a v1 release binary with SHA256SUMS.txt and verify checksum
        let fake_v1_exe = b"MZ_SIMULATED_AQ_PASS_V1_BINARY_PAYLOAD";
        let exe_path = release_v1_dir.join(RELEASE_BINARY_FILENAME);
        atomic_write_file(&exe_path, fake_v1_exe).unwrap();
        let exe_sha = sha256_hex(fake_v1_exe);
        let sums_content = format!("{exe_sha}  {RELEASE_BINARY_FILENAME}\n");
        atomic_write_file(
            &release_v1_dir.join(RELEASE_CHECKSUMS_FILENAME),
            sums_content.as_bytes(),
        )
        .unwrap();

        let rel_report = verify_release_checksum(&release_v1_dir).unwrap();
        assert_eq!(rel_report.actual_sha256_hex, exe_sha);

        // Tampered binary MUST fail checksum verification
        atomic_write_file(&exe_path, b"TAMPERED_BINARY").unwrap();
        assert!(matches!(
            verify_release_checksum(&release_v1_dir),
            Err(BackupError::ReleaseChecksumMismatch { .. })
        ));
        // Restore good v1 binary
        atomic_write_file(&exe_path, fake_v1_exe).unwrap();
        assert!(verify_release_checksum(&release_v1_dir).is_ok());

        // 5. Execute vault rollback using pre-migration-v1-*.aqp.bak (verifying sidecar SHA-256)
        let rolled_back_sha =
            execute_vault_rollback(&pre_mig.backup_path, None, &vault_path).unwrap();
        assert_eq!(rolled_back_sha, v1_sha);
        assert_eq!(sha256_file_hex(&vault_path).unwrap(), v1_sha);

        // 6. Verify rolled-back v1 vault opens cleanly with all data intact
        let restored_bytes = fs::read(&vault_path).unwrap();
        let reopened = VaultSession::open_from_bytes(&restored_bytes, &factors).unwrap();
        assert_eq!(reopened.list_metadata().unwrap().len(), 1);
    }

    #[test]
    fn reject_path_traversal_in_snapshot_filename() {
        let tmp = TestTempDir::new("traversal");
        let factors = UnlockFactors::with_password("pw");
        let key = Key32::new([0x11u8; 32]);
        assert!(matches!(
            verify_backup_restore(tmp.path(), "../evil.aqp", &factors, &key),
            Err(BackupError::InvalidSnapshotFilename(_))
        ));
    }

    #[test]
    fn rollback_fail_closed_on_missing_sidecar_and_corrupted_header() {
        let tmp = TestTempDir::new("rollback-fail-closed");
        let vault_path = tmp.path().join("vault.aqp");
        let backup_dir = tmp.path().join("migration-backups");

        let factors = UnlockFactors::with_password("FailClosedMaster!2026");
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let kdf_params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap();
        let mut session = VaultSession::create_new(&factors, policy, kdf_params).unwrap();
        let valid_bytes = session.seal_to_bytes().unwrap();
        atomic_write_file(&vault_path, &valid_bytes).unwrap();

        // 1. Missing .sha256 sidecar MUST fail closed
        let pre_mig = create_pre_migration_backup(&vault_path, 1, &backup_dir).unwrap();
        let sidecar = PathBuf::from(format!("{}.sha256", pre_mig.backup_path.display()));
        fs::remove_file(&sidecar).unwrap();
        assert!(matches!(
            execute_vault_rollback(&pre_mig.backup_path, None, &vault_path),
            Err(BackupError::RollbackChecksumMissing(_))
        ));

        // Empty .sha256 sidecar MUST also fail closed
        atomic_write_file(&sidecar, b"   \n").unwrap();
        assert!(matches!(
            execute_vault_rollback(&pre_mig.backup_path, None, &vault_path),
            Err(BackupError::RollbackChecksumMissing(_))
        ));

        // 2. Corrupted vault header with matching .sha256 MUST be rejected by inspect_header
        let corrupt_backup = backup_dir.join("corrupt.aqp.bak");
        let corrupt_bytes = b"NOT_AN_AQPASS_VAULT_HEADER_BYTES";
        let corrupt_sha = sha256_hex(corrupt_bytes);
        atomic_write_file(&corrupt_backup, corrupt_bytes).unwrap();
        atomic_write_file(
            &PathBuf::from(format!("{}.sha256", corrupt_backup.display())),
            format!("{corrupt_sha}  corrupt.aqp.bak\n").as_bytes(),
        )
        .unwrap();

        assert!(matches!(
            execute_vault_rollback(&corrupt_backup, None, &vault_path),
            Err(BackupError::Vault(_))
        ));
        // Live vault MUST remain untouched
        assert_eq!(fs::read(&vault_path).unwrap(), valid_bytes);
    }

    #[test]
    fn automatic_pre_restore_backup_created_in_restore_and_rollback() {
        let tmp = TestTempDir::new("pre-restore-bak");
        let vault_path = tmp.path().join("live.aqp");
        let backup_dir = tmp.path().join("backups");

        let factors = UnlockFactors::with_password("PreRestoreMaster!2026");
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let kdf_params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap();
        let mut session = VaultSession::create_new(&factors, policy, kdf_params).unwrap();
        let backup_mac_key: Key32 = session.backup_mac_key().unwrap().clone();

        let v1_bytes = session.seal_to_bytes().unwrap();
        atomic_write_file(&vault_path, &v1_bytes).unwrap();

        let config = BackupConfig::new(&backup_dir);
        let snap = create_encrypted_backup(&v1_bytes, &backup_mac_key, &config).unwrap();

        // Overwrite live vault with distinct bytes
        let live_before_restore = b"LIVE_BYTES_BEFORE_RESTORE";
        atomic_write_file(&vault_path, live_before_restore).unwrap();

        // 1. restore_backup_to_target must create pre-restore-*.aqp.bak with previous live bytes
        restore_backup_to_target(
            &backup_dir,
            &snap.filename,
            &vault_path,
            &factors,
            &backup_mac_key,
        )
        .unwrap();

        let pre_restore_files: Vec<PathBuf> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("pre-restore-") && n.ends_with(".aqp.bak"))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(pre_restore_files.len(), 1);
        assert_eq!(fs::read(&pre_restore_files[0]).unwrap(), live_before_restore);

        // 2. execute_vault_rollback must also create another pre-restore-*.aqp.bak
        let pre_mig = create_pre_migration_backup(&vault_path, 1, &backup_dir).unwrap();
        let live_before_rollback = b"LIVE_BYTES_BEFORE_ROLLBACK";
        atomic_write_file(&vault_path, live_before_rollback).unwrap();

        execute_vault_rollback(&pre_mig.backup_path, None, &vault_path).unwrap();

        let pre_restore_files_after: Vec<PathBuf> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("pre-restore-") && n.ends_with(".aqp.bak"))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(pre_restore_files_after.len(), 2);
        assert!(pre_restore_files_after
            .iter()
            .any(|p| fs::read(p).unwrap() == live_before_rollback));
    }

    #[test]
    fn crash_safe_rotation_persists_manifest_before_pruning_old_snapshots() {
        let tmp = TestTempDir::new("crash-safe-rotation");
        let backup_dir = tmp.path().join("backups");

        let factors = UnlockFactors::with_password("RotationMaster!2026");
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let kdf_params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap();
        let mut session = VaultSession::create_new(&factors, policy, kdf_params).unwrap();
        let backup_mac_key: Key32 = session.backup_mac_key().unwrap().clone();

        let config = BackupConfig::new(&backup_dir).with_max_snapshots(2);
        let mut filenames = Vec::new();
        for i in 1..=4usize {
            session
                .add_entry(VaultEntry::new(format!("Entry-{i}"), "u", "p"))
                .unwrap();
            let bytes = session.seal_to_bytes().unwrap();
            let snap = create_encrypted_backup(&bytes, &backup_mac_key, &config).unwrap();
            filenames.push(snap.filename);
        }

        let manifest = load_and_verify_manifest(&backup_dir, &backup_mac_key).unwrap();
        assert_eq!(manifest.snapshots.len(), 2);
        assert_eq!(manifest.snapshots[0].filename, filenames[2]);
        assert_eq!(manifest.snapshots[1].filename, filenames[3]);
        assert!(!backup_dir.join(&filenames[0]).exists());
        assert!(!backup_dir.join(&filenames[1]).exists());
        assert!(backup_dir.join(&filenames[2]).exists());
        assert!(backup_dir.join(&filenames[3]).exists());
    }

    #[test]
    fn create_encrypted_backup_fails_closed_when_manifest_missing_with_existing_snapshots() {
        let tmp = TestTempDir::new("missing-manifest-fail-closed");
        let backup_dir = tmp.path().join("backups");

        let factors = UnlockFactors::with_password("FailClosedManifest!2026");
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let kdf_params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap();
        let mut session = VaultSession::create_new(&factors, policy, kdf_params).unwrap();
        let backup_mac_key: Key32 = session.backup_mac_key().unwrap().clone();
        let sealed = session.seal_to_bytes().unwrap();

        let config = BackupConfig::new(&backup_dir);
        let _snap = create_encrypted_backup(&sealed, &backup_mac_key, &config).unwrap();

        // Delete manifest while snapshot remains -> must fail closed (CERT-MED-04)
        let manifest_path = backup_dir.join(MANIFEST_FILENAME);
        fs::remove_file(&manifest_path).unwrap();
        assert!(matches!(
            create_encrypted_backup(&sealed, &backup_mac_key, &config),
            Err(BackupError::ManifestMissingWithExistingSnapshots { .. })
        ));

        // Broken symlink at manifest path -> must also fail closed (SymlinkNotAllowed)
        let broken_dir = tmp.path().join("broken-symlink-backups");
        fs::create_dir_all(&broken_dir).unwrap();
        let broken_manifest = broken_dir.join(MANIFEST_FILENAME);
        let nonexistent_target = tmp.path().join("does-not-exist.json");
        #[cfg(windows)]
        let link_ok = std::os::windows::fs::symlink_file(&nonexistent_target, &broken_manifest).is_ok();
        #[cfg(unix)]
        let link_ok = std::os::unix::fs::symlink(&nonexistent_target, &broken_manifest).is_ok();
        if link_ok {
            let broken_cfg = BackupConfig::new(&broken_dir);
            assert!(matches!(
                create_encrypted_backup(&sealed, &backup_mac_key, &broken_cfg),
                Err(BackupError::SymlinkNotAllowed(_))
            ));
        }
    }

    #[test]
    fn write_new_file_strict_and_read_regular_capped_enforce_invariants() {
        let tmp = TestTempDir::new("strict-write-and-capped-read");
        let target = tmp.path().join("keyfile.bin");
        write_new_file_strict(&target, b"0123456789abcdef").unwrap();
        assert_eq!(read_regular_capped(&target, 32).unwrap(), b"0123456789abcdef");

        // Second write to same path must fail with AlreadyExists (CERT-MED-09)
        let err = write_new_file_strict(&target, b"overwrite").unwrap_err();
        assert!(matches!(
            err,
            BackupError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::AlreadyExists
        ));

        // Capped read rejects oversized file (CERT-BAS-03)
        assert!(matches!(
            read_regular_capped(&target, 8),
            Err(BackupError::FileTooLarge { limit: 8, .. })
        ));
    }
}
