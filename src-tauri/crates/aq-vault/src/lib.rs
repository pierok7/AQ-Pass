//! AQ-Pass encrypted vault engine (`aq-vault`).
//!
//! Implements ADR-001:
//! - Binary `AQVault v1` (`.aqp`) format with authenticated header as AAD
//! - 4 KiB block padding for JSON payload
//! - Zero-Secret metadata projections and redacted `Debug` implementations
//! - In-RAM `VaultSession` with CRUD, automatic password history, and explicit zeroize on `lock()`

pub mod error;
pub mod format;
pub mod model;
pub mod session;

pub use error::VaultError;
pub use format::{
    inspect_header, open_vault, pad_payload, seal_vault, unpad_payload, VaultHeader,
    AEAD_ALG_XCHACHA20_POLY1305, BASE_HEADER_LEN, FORMAT_VERSION, FORMAT_VERSION_V1,
    FORMAT_VERSION_V2, HEADER_LEN_WITH_HW, HEADER_V2_FLAGS_LEN, HEADER_V2_FLAG_HAS_ERK_PEPPER,
    HW_CHALLENGE_SALT_LEN, KDF_ALG_ARGON2ID, MAGIC, PADDING_BLOCK_SIZE,
};
pub use model::{
    AccountRecoveryCode, CustomField, EntryMetadata, EntrySecretView, EntrySource,
    MfaPairingBundle, PasswordHistoryItem, PublicCustomField, RecoveryCodeUsedPolicy, VaultEntry,
    VaultFolder, VaultPayload, SCHEMA_VERSION, SCHEMA_VERSION_V1, SCHEMA_VERSION_V2,
};
pub use session::{StagedRekey, VaultSession};

#[cfg(test)]
mod tests {
    use aq_crypto::{FactorPolicyFlags, KdfParams, SecretString, UnlockFactors, TAG_LEN};

    use super::*;

    fn sample_entry(title: &str, password: &str) -> VaultEntry {
        let mut entry = VaultEntry::new(title, "alice@example.local", password);
        entry.urls = vec!["https://bank.example.local".to_owned()];
        entry.notes = SecretString::from("Private recovery note #42");
        entry.totp_uri = Some(SecretString::from(
            "otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&issuer=Bank",
        ));
        entry.custom_fields = vec![
            CustomField {
                key: "PIN".to_owned(),
                value: SecretString::from("987654"),
                protected: true,
            },
            CustomField {
                key: "CustomerCode".to_owned(),
                value: SecretString::from("CUST-001"),
                protected: false,
            },
        ];
        entry.tags = vec!["finance".to_owned()];
        entry.favorite = true;
        entry
    }

    #[test]
    fn roundtrip_all_factor_combinations() {
        let cases: Vec<(u32, UnlockFactors)> = vec![
            (
                FactorPolicyFlags::PASSWORD,
                UnlockFactors::with_password("pw-only-secret"),
            ),
            (
                FactorPolicyFlags::PASSWORD | FactorPolicyFlags::KEYFILE,
                UnlockFactors::with_password("pw-plus-kf")
                    .with_keyfile(b"32-byte-runtime-keyfile-material".to_vec()),
            ),
            (
                FactorPolicyFlags::PASSWORD
                    | FactorPolicyFlags::OS_TPM_DPAPI
                    | FactorPolicyFlags::EXT_TOTP_GATE,
                UnlockFactors::with_password("pw-plus-os-totp").with_os_mfa_pepper([0x55u8; 32]),
            ),
            (
                FactorPolicyFlags::PASSWORD | FactorPolicyFlags::HW_FIDO2_HMAC,
                UnlockFactors::with_password("pw-plus-fido2").with_fido2_hmac([0x77u8; 32]),
            ),
            (
                FactorPolicyFlags::ALL_KNOWN_MASK,
                UnlockFactors::with_password("pw-all-factors")
                    .with_keyfile(vec![0x11u8; 64])
                    .with_fido2_hmac([0x22u8; 32])
                    .with_os_mfa_pepper([0x33u8; 32]),
            ),
        ];

        for (bits, factors) in cases {
            let policy = FactorPolicyFlags::from_bits(bits).unwrap();
            let mut session =
                VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();

            let folder = session.create_folder("Personale".to_owned(), None).unwrap();
            let mut entry = sample_entry("Banca", "InitialPass!123");
            entry.folder_id = Some(folder.id);
            let entry_id = session.add_entry(entry).unwrap();

            let sealed = session.seal_to_bytes().unwrap();

            // Verify header inspection
            let inspected = inspect_header(&sealed).unwrap();
            assert_eq!(inspected.factor_policy_flags, policy);
            assert_eq!(
                inspected.hw_challenge_salt.is_some(),
                policy.contains(FactorPolicyFlags::HW_FIDO2_HMAC)
            );

            // Verify ciphertext length is (4096 * k) + 16-byte Poly1305 tag
            let ct_len = sealed.len() - inspected.expected_len();
            assert!(ct_len >= PADDING_BLOCK_SIZE + TAG_LEN);
            assert_eq!((ct_len - TAG_LEN) % PADDING_BLOCK_SIZE, 0);

            // Re-open with the same factors
            let reopened = VaultSession::open_from_bytes(&sealed, &factors).unwrap();
            assert_eq!(reopened.entry_count().unwrap(), 1);
            assert_eq!(reopened.list_folders().unwrap().len(), 1);

            let meta = reopened.get_entry_metadata(entry_id).unwrap();
            assert_eq!(meta.title, "Banca");
            assert!(meta.has_totp);
            assert_eq!(meta.public_custom_fields.len(), 1);
            assert_eq!(meta.public_custom_fields[0].key, "CustomerCode");

            let secret = reopened.get_entry_secret_by_id(entry_id).unwrap();
            assert_eq!(secret.password.expose_secret(), "InitialPass!123");
            assert_eq!(secret.custom_fields.len(), 2);
        }
    }

    #[test]
    fn systematic_bit_flip_every_header_section_ciphertext_and_tag_fails() {
        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD
                | FactorPolicyFlags::KEYFILE
                | FactorPolicyFlags::HW_FIDO2_HMAC
                | FactorPolicyFlags::OS_TPM_DPAPI,
        )
        .unwrap();
        let factors = UnlockFactors::with_password("bitflip-master")
            .with_keyfile(vec![0xAAu8; 32])
            .with_fido2_hmac([0xBBu8; 32])
            .with_os_mfa_pepper([0xCCu8; 32]);

        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();
        session
            .add_entry(sample_entry("Test", "Secret!Pass"))
            .unwrap();
        let sealed = session.seal_to_bytes().unwrap();

        // Offsets covering every single section of the v2 header + ciphertext + Poly1305 tag:
        let ct_start = inspect_header(&sealed).unwrap().expected_len();
        let test_offsets: &[(&str, usize)] = &[
            ("magic", 0),
            ("magic_end", 7),
            ("format_version", 8),
            ("header_len", 10),
            ("vault_id", 14),
            ("kdf_alg", 30),
            ("memory_kib", 31),
            ("iterations", 35),
            ("parallelism", 39),
            ("kdf_salt", 43),
            ("aead_alg", 75),
            ("nonce", 76),
            ("factor_policy_flags", 100),
            ("hw_challenge_salt", 104),
            ("hw_challenge_salt_end", 135),
            ("v2_ext_flags", 136),
            ("ciphertext_first_byte", ct_start),
            ("ciphertext_middle", ct_start + 512),
            ("poly1305_tag_first", sealed.len() - TAG_LEN),
            ("poly1305_tag_last", sealed.len() - 1),
        ];

        for &(label, offset) in test_offsets {
            let mut tampered = sealed.clone();
            tampered[offset] ^= 0x01;
            let res = VaultSession::open_from_bytes(&tampered, &factors);
            assert!(
                res.is_err(),
                "bit-flip at section '{label}' (offset {offset}) MUST fail authentication"
            );
        }
    }

    #[test]
    fn anti_downgrade_removing_policy_flag_rejected() {
        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD | FactorPolicyFlags::KEYFILE,
        )
        .unwrap();
        let full_factors = UnlockFactors::with_password("anti-downgrade-pw")
            .with_keyfile(b"keyfile-entropy-32-bytes-here!!!".to_vec());

        let mut session =
            VaultSession::create_new(&full_factors, policy, KdfParams::for_testing()).unwrap();
        session
            .add_entry(sample_entry("VaultItem", "S3cr3t!"))
            .unwrap();
        let mut tampered = session.seal_to_bytes().unwrap();

        // Attacker edits header.factor_policy_flags at offset 100..104 to strip KEYFILE
        tampered[100..104].copy_from_slice(&FactorPolicyFlags::PASSWORD.to_le_bytes());

        // Attempt unlock with password-only factors (matching the forged header)
        let downgraded_factors = UnlockFactors::with_password("anti-downgrade-pw");
        let res = VaultSession::open_from_bytes(&tampered, &downgraded_factors);
        assert!(
            res.is_err(),
            "downgrading factor_policy_flags in header MUST fail AEAD verification"
        );
    }

    #[test]
    fn nonce_regenerated_on_every_seal_and_padding_multiple_of_4096() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("nonce-test-pw");
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();

        let bytes_1 = session.seal_to_bytes().unwrap();
        let h1 = inspect_header(&bytes_1).unwrap();

        let bytes_2 = session.seal_to_bytes().unwrap();
        let h2 = inspect_header(&bytes_2).unwrap();

        assert_ne!(h1.nonce, h2.nonce, "nonce MUST be regenerated on every save");
        assert_ne!(bytes_1, bytes_2);

        // Check 4096-byte padding even for a large payload (> 4096 bytes JSON)
        for i in 0..40 {
            session
                .add_entry(sample_entry(&format!("Entry-{i}"), &format!("Pass-{i}!")))
                .unwrap();
        }
        let bytes_large = session.seal_to_bytes().unwrap();
        let h_large = inspect_header(&bytes_large).unwrap();
        let ct_len = bytes_large.len() - h_large.expected_len();
        assert!(ct_len > PADDING_BLOCK_SIZE + TAG_LEN);
        assert_eq!((ct_len - TAG_LEN) % PADDING_BLOCK_SIZE, 0);
    }

    #[test]
    fn crud_password_history_and_session_lock() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("crud-pw");
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();

        let f1 = session.create_folder("Work".to_owned(), None).unwrap();
        let f1_renamed = session
            .rename_folder(f1.id, "Work Renamed".to_owned())
            .unwrap();
        assert_eq!(f1_renamed.name, "Work Renamed");

        let mut entry = sample_entry("GitHub", "OldPassword!1");
        entry.folder_id = Some(f1.id);
        let id = session.add_entry(entry.clone()).unwrap();

        // Update password -> must automatically record OldPassword!1 in password_history
        let mut updated = entry;
        updated.password = SecretString::from("NewPassword!2");
        session.update_entry(updated).unwrap();

        let secret = session.get_entry_secret_by_id(id).unwrap();
        assert_eq!(secret.password.expose_secret(), "NewPassword!2");
        assert_eq!(secret.password_history.len(), 1);
        assert_eq!(
            secret.password_history[0].password.expose_secret(),
            "OldPassword!1"
        );

        // Deleting folder detaches entry's folder_id rather than deleting the entry
        session.delete_folder(f1.id).unwrap();
        let meta = session.get_entry_metadata(id).unwrap();
        assert_eq!(meta.folder_id, None);

        // Lock session -> all operations must fail with SessionLocked
        session.lock();
        assert!(!session.is_unlocked());
        assert!(matches!(
            session.list_metadata(),
            Err(VaultError::SessionLocked)
        ));
        assert!(matches!(
            session.get_entry_secret_by_id(id),
            Err(VaultError::SessionLocked)
        ));
        assert!(matches!(
            session.seal_to_bytes(),
            Err(VaultError::SessionLocked)
        ));
    }

    #[test]
    fn debug_redaction_prevents_secret_leaks() {
        let entry = sample_entry("Corporate VPN", "UltraSecretPassword!999");
        let mut payload = VaultPayload::new(uuid::Uuid::new_v4());
        payload.entries.push(entry.clone());
        let secret_view = entry.to_secret_view();

        let entry_dbg = format!("{:?}", entry);
        let payload_dbg = format!("{:?}", payload);
        let view_dbg = format!("{:?}", secret_view);
        let cf_dbg = format!("{:?}", entry.custom_fields[0]);

        for secret_needle in [
            "UltraSecretPassword!999",
            "Private recovery note #42",
            "JBSWY3DPEHPK3PXP",
            "987654",
        ] {
            assert!(
                !entry_dbg.contains(secret_needle),
                "VaultEntry Debug leaked '{secret_needle}'"
            );
            assert!(
                !payload_dbg.contains(secret_needle),
                "VaultPayload Debug leaked '{secret_needle}'"
            );
            assert!(
                !view_dbg.contains(secret_needle),
                "EntrySecretView Debug leaked '{secret_needle}'"
            );
            assert!(
                !cf_dbg.contains(secret_needle),
                "CustomField Debug leaked '{secret_needle}'"
            );
        }

        // Also ensure EntryMetadata JSON serialization contains ZERO secrets
        let meta_json = serde_json::to_string(&entry.to_metadata()).unwrap();
        for secret_needle in [
            "UltraSecretPassword!999",
            "Private recovery note #42",
            "JBSWY3DPEHPK3PXP",
            "987654",
        ] {
            assert!(
                !meta_json.contains(secret_needle),
                "EntryMetadata JSON leaked '{secret_needle}'"
            );
        }
        // Non-protected custom field IS preserved in EntryMetadata
        assert!(meta_json.contains("CUST-001"));
    }

    #[test]
    fn alt04_header_decode_rejects_dos_kdf_and_malformed_ciphertext_before_argon2() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("anti-dos-pw");
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();
        let valid = session.seal_to_bytes().unwrap();

        // Patch memory_kib > 512 MiB (offset 31..35)
        let mut bad_mem = valid.clone();
        bad_mem[31..35].copy_from_slice(&524_289u32.to_le_bytes());
        assert!(VaultHeader::decode(&bad_mem).is_err());

        // Patch iterations > 20 (offset 35..39) with valid 64 MiB memory
        let mut bad_iter = valid.clone();
        bad_iter[31..35].copy_from_slice(&65_536u32.to_le_bytes());
        bad_iter[35..39].copy_from_slice(&21u32.to_le_bytes());
        assert!(VaultHeader::decode(&bad_iter).is_err());

        // Patch m*t > 2_097_152 (524_288 * 5 = 2_621_440)
        let mut bad_product = valid.clone();
        bad_product[31..35].copy_from_slice(&524_288u32.to_le_bytes());
        bad_product[35..39].copy_from_slice(&5u32.to_le_bytes());
        assert!(VaultHeader::decode(&bad_product).is_err());

        // Patch memory_kib < 19 MiB (e.g. 16_384 KiB, not for_testing())
        let mut too_low = valid.clone();
        too_low[31..35].copy_from_slice(&16_384u32.to_le_bytes());
        too_low[35..39].copy_from_slice(&3u32.to_le_bytes());
        assert!(VaultHeader::decode(&too_low).is_err());

        // Malformed ciphertext length MUST be rejected BEFORE Argon2id!
        // Use valid 512 MiB * 4 = 2 GiB header params with truncated ciphertext; if Argon2id ran,
        // it would take seconds, whereas pre-KDF rejection fails immediately with InvalidPadding.
        let mut truncated = valid.clone();
        truncated[31..35].copy_from_slice(&524_288u32.to_le_bytes());
        truncated[35..39].copy_from_slice(&4u32.to_le_bytes());
        truncated.truncate(inspect_header(&valid).unwrap().expected_len() + 32);
        let err = open_vault(&truncated, &factors).unwrap_err();
        assert!(matches!(err, VaultError::InvalidPadding(_)));
    }

    #[test]
    fn alt07_rekey_rotates_factors_and_preserves_state_on_failure() {
        let policy_v1 = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let old_factors = UnlockFactors::with_password("old-master-password");
        let mut session =
            VaultSession::create_new(&old_factors, policy_v1, KdfParams::for_testing()).unwrap();
        let entry_id = session
            .add_entry(sample_entry("Cloud", "CloudPass!1"))
            .unwrap();
        let old_salt = session.header().unwrap().kdf_salt;

        // Failing rekey (empty password) MUST NOT mutate session
        let bad_factors = UnlockFactors::with_password("");
        assert!(session
            .rekey(&bad_factors, policy_v1, KdfParams::for_testing(), None)
            .is_err());
        assert_eq!(session.header().unwrap().kdf_salt, old_salt);

        // Successful rekey with new password + KEYFILE + ERK-wrapped pepper
        let new_policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD
                | FactorPolicyFlags::KEYFILE
                | FactorPolicyFlags::OS_TPM_DPAPI,
        )
        .unwrap();
        let pepper = [0x66u8; 32];
        let new_factors = UnlockFactors::with_password("new-master-password")
            .with_keyfile(b"rotated-keyfile-material-32bytes".to_vec())
            .with_os_mfa_pepper(pepper);

        let erk = aq_crypto::EmergencyRecoveryKey::generate().unwrap();
        let vault_id = *session.vault_id().unwrap().as_bytes();
        let wrapped_pepper = aq_crypto::wrap_pepper_with_erk(&erk, &vault_id, &pepper).unwrap();

        let rekeyed_bytes = session
            .rekey(
                &new_factors,
                new_policy,
                KdfParams::for_testing(),
                Some(wrapped_pepper),
            )
            .unwrap();

        assert_ne!(session.header().unwrap().kdf_salt, old_salt);
        assert_eq!(session.header().unwrap().format_version, FORMAT_VERSION_V2);
        assert_eq!(
            session.header().unwrap().erk_wrapped_pepper,
            Some(wrapped_pepper)
        );

        // Old factors MUST be rejected
        assert!(VaultSession::open_from_bytes(&rekeyed_bytes, &old_factors).is_err());

        // New factors MUST succeed and preserve all entries
        let reopened = VaultSession::open_from_bytes(&rekeyed_bytes, &new_factors).unwrap();
        assert_eq!(reopened.entry_count().unwrap(), 1);
        assert_eq!(
            reopened
                .get_entry_secret_by_id(entry_id)
                .unwrap()
                .password
                .expose_secret(),
            "CloudPass!1"
        );
    }

    #[test]
    fn alt08_v2_erk_aad_tamper_and_v1_backward_compatibility() {
        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD | FactorPolicyFlags::OS_TPM_DPAPI,
        )
        .unwrap();
        let pepper = [0xABu8; 32];
        let factors =
            UnlockFactors::with_password("erk-compat-pw").with_os_mfa_pepper(pepper);

        // 1. V2 with erk_wrapped_pepper: round-trip + bit-flip detection via AAD
        let erk = aq_crypto::EmergencyRecoveryKey::generate().unwrap();
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();
        let vault_id = *session.vault_id().unwrap().as_bytes();
        let wrapped = aq_crypto::wrap_pepper_with_erk(&erk, &vault_id, &pepper).unwrap();
        let sealed_v2 = session
            .rekey(&factors, policy, KdfParams::for_testing(), Some(wrapped))
            .unwrap();

        let header_v2 = inspect_header(&sealed_v2).unwrap();
        assert_eq!(header_v2.format_version, FORMAT_VERSION_V2);
        assert_eq!(header_v2.erk_wrapped_pepper, Some(wrapped));
        assert_eq!(
            header_v2.expected_len(),
            BASE_HEADER_LEN + HEADER_V2_FLAGS_LEN + aq_crypto::ERK_WRAPPED_PEPPER_LEN
        );

        // Recover pepper from header using ERK
        let recovered_pepper = aq_crypto::unwrap_pepper_with_erk(
            &erk,
            &header_v2.vault_id,
            &header_v2.erk_wrapped_pepper.unwrap(),
        )
        .unwrap();
        assert_eq!(&*recovered_pepper, &pepper);

        // Bit-flip inside erk_wrapped_pepper MUST fail AEAD authentication
        let mut tampered_v2 = sealed_v2.clone();
        tampered_v2[BASE_HEADER_LEN + HEADER_V2_FLAGS_LEN + 10] ^= 0x01;
        assert!(VaultSession::open_from_bytes(&tampered_v2, &factors).is_err());

        // 2. Legacy AQVault v1 + Schema v1 JSON backward compatibility
        let v1_uuid = uuid::Uuid::new_v4();
        let v1_id = *v1_uuid.as_bytes();
        let v1_salt = [0x33u8; 32];
        let v1_policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let v1_factors = UnlockFactors::with_password("legacy-v1-pw");
        let v1_keys = aq_crypto::derive_vault_keys(
            &v1_id,
            v1_policy,
            &KdfParams::for_testing(),
            &v1_salt,
            &v1_factors,
        )
        .unwrap();

        let mut v1_header = VaultHeader {
            format_version: FORMAT_VERSION_V1,
            vault_id: v1_id,
            kdf_alg: KDF_ALG_ARGON2ID,
            kdf_params: KdfParams::for_testing(),
            kdf_salt: v1_salt,
            aead_alg: AEAD_ALG_XCHACHA20_POLY1305,
            nonce: [0x11u8; aq_crypto::NONCE_LEN],
            factor_policy_flags: v1_policy,
            hw_challenge_salt: None,
            erk_wrapped_pepper: None,
        };
        let raw_v1_header = v1_header.encode().unwrap();
        assert_eq!(raw_v1_header.len(), BASE_HEADER_LEN);

        // Hand-crafted schema_version = 1 JSON without v2 fields (source_namespace, mfa_recovery_codes, recovery_code_used_policy)
        let now_str = chrono::Utc::now().to_rfc3339();
        let entry_uuid = uuid::Uuid::new_v4();
        let legacy_json = format!(
            r#"{{"schema_version":1,"vault_id":"{v1_uuid}","created_at":"{now_str}","updated_at":"{now_str}","folders":[],"entries":[{{"id":"{entry_uuid}","folder_id":null,"title":"LegacyEntry","username":"bob","password":"LegacySecret!1","urls":[],"notes":"","totp_uri":null,"custom_fields":[],"tags":[],"favorite":false,"created_at":"{now_str}","updated_at":"{now_str}","password_history":[]}}]}}"#
        );
        let padded = pad_payload(legacy_json.as_bytes()).unwrap();
        let ct = aq_crypto::encrypt_aead(
            &v1_keys.vault_aead_key,
            &v1_header.nonce,
            &raw_v1_header,
            &padded,
        )
        .unwrap();
        let mut legacy_aqp = Vec::with_capacity(raw_v1_header.len() + ct.len());
        legacy_aqp.extend_from_slice(&raw_v1_header);
        legacy_aqp.extend_from_slice(&ct);

        // Open legacy v1 file with current engine
        let opened_v1 = VaultSession::open_from_bytes(&legacy_aqp, &v1_factors).unwrap();
        assert_eq!(opened_v1.header().unwrap().format_version, FORMAT_VERSION_V1);
        assert_eq!(opened_v1.header().unwrap().erk_wrapped_pepper, None);
        let meta = opened_v1.get_entry_metadata(entry_uuid).unwrap();
        assert_eq!(meta.title, "LegacyEntry");
        assert_eq!(meta.source_namespace, EntrySource::Primary);
        assert_eq!(meta.recovery_codes_total, 0);
        assert_eq!(meta.recovery_codes_remaining, 0);
        assert_eq!(
            opened_v1.recovery_code_used_policy().unwrap(),
            RecoveryCodeUsedPolicy::MarkStruckThrough
        );
        // Ensure sealing v1_header with v1 payload still works without error
        v1_header.nonce = [0x22u8; aq_crypto::NONCE_LEN];
        assert!(v1_header.encode().is_ok());
    }

    #[test]
    fn bas02_deserialization_error_is_redacted() {
        let secret_token = "TOP-SECRET-PASSWORD-LEAK-TEST-99999";
        let malformed_json = format!(r#"{{"schema_version": "{secret_token}"}}"#);
        let err = serde_json::from_str::<VaultPayload>(&malformed_json).unwrap_err();
        let redacted = format::redact_json_error(&err);
        assert!(
            !redacted.contains(secret_token),
            "redacted JSON error must never leak payload values"
        );
        assert!(redacted.contains("line 1"));
    }

    #[test]
    fn schema_v2_recovery_codes_promotion_and_staging_helpers() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("schema-v2-pw");
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();

        let mut entry = sample_entry("ChromeImported", "Pass!123");
        entry.source_namespace = EntrySource::ChromeProfile {
            profile_label: "Work Profile".to_owned(),
        };
        let entry_id = session.add_entry(entry).unwrap();

        let code_ids = session
            .add_recovery_codes(
                entry_id,
                vec![
                    SecretString::from("RC-1111-AAAA"),
                    SecretString::from("RC-2222-BBBB"),
                ],
            )
            .unwrap();
        assert_eq!(code_ids.len(), 2);

        // Metadata shows counts and source, NEVER raw codes
        let meta = session.get_entry_metadata(entry_id).unwrap();
        assert_eq!(meta.recovery_codes_total, 2);
        assert_eq!(meta.recovery_codes_remaining, 2);
        assert_eq!(
            meta.source_namespace,
            EntrySource::ChromeProfile {
                profile_label: "Work Profile".to_owned()
            }
        );
        let meta_json = serde_json::to_string(&meta).unwrap();
        assert!(!meta_json.contains("RC-1111-AAAA"));
        assert!(!meta_json.contains("RC-2222-BBBB"));

        // Mark first code used under MarkStruckThrough (default)
        session.mark_recovery_code_used(entry_id, code_ids[0]).unwrap();
        let meta_after_mark = session.get_entry_metadata(entry_id).unwrap();
        assert_eq!(meta_after_mark.recovery_codes_total, 2);
        assert_eq!(meta_after_mark.recovery_codes_remaining, 1);

        // Switch policy to DeletePermanently and mark second code used
        session
            .set_recovery_code_used_policy(RecoveryCodeUsedPolicy::DeletePermanently)
            .unwrap();
        session.mark_recovery_code_used(entry_id, code_ids[1]).unwrap();
        let meta_after_delete = session.get_entry_metadata(entry_id).unwrap();
        assert_eq!(meta_after_delete.recovery_codes_total, 1);
        assert_eq!(meta_after_delete.recovery_codes_remaining, 0);

        // Promote ChromeProfile -> Primary
        session.promote_entry_to_primary(entry_id).unwrap();
        assert_eq!(
            session.get_entry_metadata(entry_id).unwrap().source_namespace,
            EntrySource::Primary
        );

        // Staging helpers: clone_payload -> seal_payload_preview -> commit_payload
        let mut staged = session.clone_payload().unwrap();
        staged.entries[0].title = "StagedTitle".to_owned();
        let (preview_nonce, preview_bytes) = session.seal_payload_preview(&staged).unwrap();
        // Before commit, active session still has old title
        assert_eq!(
            session.get_entry_metadata(entry_id).unwrap().title,
            "ChromeImported"
        );
        session.commit_payload(staged, preview_nonce).unwrap();
        assert_eq!(
            session.get_entry_metadata(entry_id).unwrap().title,
            "StagedTitle"
        );
        assert_eq!(session.header().unwrap().nonce, preview_nonce);

        // Preview bytes are directly readable as a valid vault
        let reopened = VaultSession::open_from_bytes(&preview_bytes, &factors).unwrap();
        assert_eq!(
            reopened.get_entry_metadata(entry_id).unwrap().title,
            "StagedTitle"
        );
    }

    #[test]
    fn cert_crit01_verify_current_factors_constant_time() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let good = UnlockFactors::with_password("correct-master-pw");
        let wrong = UnlockFactors::with_password("wrong-master-pw");

        let mut session = VaultSession::create_new(&good, policy, KdfParams::for_testing()).unwrap();
        assert!(session.verify_current_factors(&good).is_ok());
        assert!(matches!(
            session.verify_current_factors(&wrong),
            Err(VaultError::Crypto(aq_crypto::CryptoError::AeadDecryptFailure))
        ));

        session.lock();
        assert!(matches!(
            session.verify_current_factors(&good),
            Err(VaultError::SessionLocked)
        ));
    }

    #[test]
    fn cert_crit02_rekey_preview_non_mutating_and_commit() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let old_factors = UnlockFactors::with_password("old-pw-123");
        let new_factors = UnlockFactors::with_password("new-pw-456");

        let mut session =
            VaultSession::create_new(&old_factors, policy, KdfParams::for_testing()).unwrap();
        let orig_salt = session.header().unwrap().kdf_salt;

        // Stage rekey without committing
        let (staged, sealed_new) = session
            .rekey_preview(&new_factors, policy, KdfParams::for_testing(), None, None)
            .unwrap();

        // Active session MUST remain untouched before commit_rekey
        assert_eq!(session.header().unwrap().kdf_salt, orig_salt);
        assert!(session.verify_current_factors(&old_factors).is_ok());
        assert!(session.verify_current_factors(&new_factors).is_err());

        // Dropping staged without committing leaves session untouched
        drop(staged);
        assert!(session.verify_current_factors(&old_factors).is_ok());

        // Sealed preview bytes are valid under new_factors
        let reopened_preview = VaultSession::open_from_bytes(&sealed_new, &new_factors).unwrap();
        assert_eq!(reopened_preview.vault_id().unwrap(), session.vault_id().unwrap());

        // Now stage and commit
        let (staged2, sealed_new2) = session
            .rekey_preview(&new_factors, policy, KdfParams::for_testing(), None, None)
            .unwrap();
        session.commit_rekey(staged2).unwrap();

        assert_ne!(session.header().unwrap().kdf_salt, orig_salt);
        assert!(session.verify_current_factors(&new_factors).is_ok());
        assert!(session.verify_current_factors(&old_factors).is_err());
        assert!(VaultSession::open_from_bytes(&sealed_new2, &new_factors).is_ok());
    }

    #[test]
    fn cert_alt07_create_new_with_erk_and_hw_salt_consistency() {
        use aq_crypto::{unwrap_pepper_with_erk, EmergencyRecoveryKey};

        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD
                | FactorPolicyFlags::OS_TPM_DPAPI
                | FactorPolicyFlags::HW_FIDO2_HMAC,
        )
        .unwrap();
        let pepper = [0x42u8; 32];
        let hw_salt = [0x7Au8; HW_CHALLENGE_SALT_LEN];
        let factors = UnlockFactors::with_password("vault-pw")
            .with_os_mfa_pepper(pepper)
            .with_fido2_hmac([0x99u8; 32]);
        let erk = EmergencyRecoveryKey::generate().unwrap();

        let mut session = VaultSession::create_new_with_erk(
            &factors,
            policy,
            KdfParams::for_testing(),
            Some(&erk),
            Some(hw_salt),
        )
        .unwrap();

        let header = session.header().unwrap();
        assert_eq!(header.hw_challenge_salt, Some(hw_salt));
        let wrapped = header.erk_wrapped_pepper.expect("ERK wrapped pepper must be set");
        let unwrapped = unwrap_pepper_with_erk(&erk, &header.vault_id, &wrapped).unwrap();
        assert_eq!(&*unwrapped, &pepper);

        // Rekey with explicit new hw_challenge_salt preserves caller's salt
        let new_hw_salt = [0xBBu8; HW_CHALLENGE_SALT_LEN];
        let (staged, sealed) = session
            .rekey_preview(
                &factors,
                policy,
                KdfParams::for_testing(),
                Some(wrapped),
                Some(new_hw_salt),
            )
            .unwrap();
        session.commit_rekey(staged).unwrap();
        assert_eq!(session.header().unwrap().hw_challenge_salt, Some(new_hw_salt));
        let inspected = inspect_header(&sealed).unwrap();
        assert_eq!(inspected.hw_challenge_salt, Some(new_hw_salt));
    }

    #[test]
    fn cert_alt09_iter_totp_entries_readonly_borrow() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("pw");
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();

        let e_with_totp = sample_entry("Bank", "p1");
        let e_without_totp = VaultEntry::new("Plain", "user", "p2");
        let id_totp = session.add_entry(e_with_totp).unwrap();
        session.add_entry(e_without_totp).unwrap();

        let totp_ids: Vec<uuid::Uuid> = session
            .iter_totp_entries()
            .unwrap()
            .map(|e| e.id)
            .collect();
        assert_eq!(totp_ids, vec![id_totp]);
    }

    #[test]
    fn cert_med03_update_entry_preserving_mfa_and_favorite() {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("pw");
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();

        let mut entry = VaultEntry::new("GitHub", "dev", "old-pass");
        entry.favorite = true;
        let id = session.add_entry(entry).unwrap();
        session
            .add_recovery_codes(id, vec![SecretString::from("GH-1111-2222")])
            .unwrap();

        // Simulate import update with empty mfa_recovery_codes and favorite=false
        let mut imported = VaultEntry::new("GitHub", "dev", "new-pass");
        imported.id = id;
        imported.favorite = false;
        session
            .update_entry_preserving_mfa_and_favorite(imported)
            .unwrap();

        let meta = session.get_entry_metadata(id).unwrap();
        assert!(meta.favorite);
        assert_eq!(meta.recovery_codes_total, 1);

        // Normal user edit can still explicitly clear favorite & recovery codes
        let mut user_edit = VaultEntry::new("GitHub", "dev", "new-pass-2");
        user_edit.id = id;
        user_edit.favorite = false;
        session.update_entry(user_edit).unwrap();
        let meta_after = session.get_entry_metadata(id).unwrap();
        assert!(!meta_after.favorite);
        assert_eq!(meta_after.recovery_codes_total, 0);
    }

    #[test]
    fn cert_bas04_erk_policy_guard_schema_v2_promotion_and_commit_validation() {
        let pw_only = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("pw");
        let mut session =
            VaultSession::create_new(&factors, pw_only, KdfParams::for_testing()).unwrap();

        // 1. Header encode rejects erk_wrapped_pepper without OS_TPM_DPAPI / EXT_TOTP_GATE
        let mut bad_header = session.header().unwrap().clone();
        bad_header.erk_wrapped_pepper = Some([0xAAu8; aq_crypto::ERK_WRAPPED_PEPPER_LEN]);
        assert!(matches!(
            bad_header.encode(),
            Err(VaultError::MalformedHeader(_))
        ));

        // 2. Header decode rejects erk_wrapped_pepper without OS_TPM_DPAPI / EXT_TOTP_GATE
        let valid_bytes = session.seal_to_bytes().unwrap();
        // Craft a raw v2 header with PASSWORD-only flags + HEADER_V2_FLAG_HAS_ERK_PEPPER + 72B
        let mut forged = valid_bytes[..BASE_HEADER_LEN].to_vec();
        let new_header_len = (BASE_HEADER_LEN + HEADER_V2_FLAGS_LEN + aq_crypto::ERK_WRAPPED_PEPPER_LEN) as u32;
        forged[10..14].copy_from_slice(&new_header_len.to_le_bytes());
        forged.push(HEADER_V2_FLAG_HAS_ERK_PEPPER);
        forged.extend_from_slice(&[0x55u8; aq_crypto::ERK_WRAPPED_PEPPER_LEN]);
        assert!(matches!(
            VaultHeader::decode(&forged),
            Err(VaultError::MalformedHeader(_))
        ));

        // 3. seal_to_bytes promotes schema_version v1 -> v2 when v2 fields are present
        let mut v1_payload = session.clone_payload().unwrap();
        v1_payload.schema_version = SCHEMA_VERSION_V1;
        let mut chrome_entry = VaultEntry::new("Chrome", "u", "p");
        chrome_entry.source_namespace = EntrySource::ChromeProfile {
            profile_label: "Default".to_owned(),
        };
        v1_payload.entries.push(chrome_entry);
        let (nonce, _) = session.seal_payload_preview(&v1_payload).unwrap();
        session.commit_payload(v1_payload, nonce).unwrap();
        let sealed_promoted = session.seal_to_bytes().unwrap();
        let reopened = VaultSession::open_from_bytes(&sealed_promoted, &factors).unwrap();
        assert_eq!(reopened.clone_payload().unwrap().schema_version, SCHEMA_VERSION_V2);

        // 4. commit_payload rejects invalid schema_version and mismatched vault_id
        let mut bad_schema = session.clone_payload().unwrap();
        bad_schema.schema_version = 99;
        assert!(matches!(
            session.commit_payload(bad_schema, [0u8; aq_crypto::NONCE_LEN]),
            Err(VaultError::UnsupportedSchemaVersion(99))
        ));

        let mut bad_vid = session.clone_payload().unwrap();
        bad_vid.vault_id = uuid::Uuid::new_v4();
        assert!(matches!(
            session.commit_payload(bad_vid, [0u8; aq_crypto::NONCE_LEN]),
            Err(VaultError::VaultIdMismatch)
        ));
    }

    #[test]
    fn adr005_mfa_pairing_bundle_roundtrip_zeroize_and_redacted_debug() {
        use aq_mfa::{OtpAlgorithm, OtpSeed, TotpConfig};
        use zeroize::Zeroize;

        let seed_bytes = vec![0x42u8; 20];
        let seed_hex = "42".repeat(20);
        let totp_config =
            TotpConfig::new(OtpSeed::new(seed_bytes).unwrap(), OtpAlgorithm::Sha1, 6, 30).unwrap();
        let salt = [0xABu8; 32];
        let hash1 = [0xCDu8; 32];
        let mut bundle = MfaPairingBundle {
            totp_config,
            recovery_code_salt: salt,
            recovery_code_hashes: vec![hash1],
        };

        // Redacted Debug must never expose seed hex or salt/hash bytes
        let dbg = format!("{bundle:?}");
        assert!(!dbg.contains(&seed_hex), "Debug leaked seed: {dbg}");
        assert!(!dbg.contains("171"), "Debug leaked salt: {dbg}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("recovery_code_hashes_count: 1"));

        // Round-trip inside VaultPayload
        let mut payload = VaultPayload::new(uuid::Uuid::new_v4());
        payload.mfa_pairing_bundle = Some(bundle.clone());
        let json = serde_json::to_string(&payload).unwrap();
        let decoded: VaultPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.mfa_pairing_bundle.as_ref(), Some(&bundle));

        // Backward-compat: v1.2.1 JSON without mfa_pairing_bundle deserializes as None
        let mut legacy_payload = VaultPayload::new(uuid::Uuid::new_v4());
        legacy_payload.mfa_pairing_bundle = None;
        let legacy_json = serde_json::to_string(&legacy_payload).unwrap();
        assert!(!legacy_json.contains("mfa_pairing_bundle"));
        let decoded_legacy: VaultPayload = serde_json::from_str(&legacy_json).unwrap();
        assert!(decoded_legacy.mfa_pairing_bundle.is_none());

        // Zeroize wipes bundle fields and clears VaultPayload.mfa_pairing_bundle
        bundle.zeroize();
        assert_eq!(bundle.recovery_code_salt, [0u8; 32]);
        assert!(bundle.recovery_code_hashes.is_empty());

        let mut payload_to_wipe = decoded;
        payload_to_wipe.zeroize();
        assert!(payload_to_wipe.mfa_pairing_bundle.is_none());
    }
}
