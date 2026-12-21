//! AQ-Pass cryptographic primitives (`aq-crypto`).
//!
//! Implements ADR-001:
//! - Factor policy flags (`FactorPolicyFlags`)
//! - Zeroizing & redacted secret types (`SecretBytes`, `SecretString`, `Key32`, `UnlockFactors`)
//! - 4-stage domain-separated key derivation (BLAKE3 -> HKDF-SHA256-Extract -> Argon2id -> HKDF-SHA256-Expand)
//! - XChaCha20-Poly1305 AEAD and OS CSPRNG (`getrandom`)

pub mod aead;
pub mod erk;
pub mod error;
pub mod kdf;
pub mod policy;
pub mod types;

pub use aead::{decrypt_aead, encrypt_aead, generate_random_bytes, NONCE_LEN, TAG_LEN};
pub use erk::{
    unwrap_pepper_with_erk, wrap_pepper_with_erk, EmergencyRecoveryKey, AAD_ERK_PEPPER,
    DOMAIN_ERK_WRAP, ERK_PREFIX, ERK_WRAPPED_PEPPER_LEN,
};
pub use error::CryptoError;
pub use kdf::{
    compute_composite_ikm, derive_factor_fido2, derive_factor_keyfile, derive_factor_os_pepper,
    derive_factor_password, derive_vault_keys, expand_subkeys, stretch_key_argon2id, KdfParams,
    DOMAIN_FACTOR_FIDO2_HMAC, DOMAIN_FACTOR_KEYFILE, DOMAIN_FACTOR_OS_TPM_PEPPER,
    DOMAIN_FACTOR_PASSWORD, INFO_AEAD_VAULT_KEY, INFO_BACKUP_VERIFY, TAG_FIDO2_HMAC, TAG_KEYFILE,
    TAG_OS_TPM_PEPPER, TAG_PASSWORD,
};
pub use policy::FactorPolicyFlags;
pub use types::{DerivedKeys, Key32, SecretBytes, SecretString, UnlockFactors};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factor_policy_validation_rules() {
        let pw_only = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        assert!(pw_only.contains(FactorPolicyFlags::PASSWORD));
        assert!(!pw_only.contains(FactorPolicyFlags::KEYFILE));
        assert!(!pw_only.requires_os_pepper());

        let all = FactorPolicyFlags::from_bits(FactorPolicyFlags::ALL_KNOWN_MASK).unwrap();
        assert!(all.contains(FactorPolicyFlags::HW_FIDO2_HMAC));
        assert!(all.requires_os_pepper());

        // Missing PASSWORD must fail
        assert_eq!(
            FactorPolicyFlags::from_bits(FactorPolicyFlags::KEYFILE),
            Err(CryptoError::InvalidFactorPolicy(
                "PASSWORD factor flag is mandatory"
            ))
        );

        // Unknown high bits must fail
        assert_eq!(
            FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD | (1 << 31)),
            Err(CryptoError::InvalidFactorPolicy(
                "unknown factor policy bits set"
            ))
        );
    }

    #[test]
    fn kdf_params_default_and_validation() {
        let def = KdfParams::default();
        assert_eq!(def.memory_kib, 65_536);
        assert_eq!(def.iterations, 3);
        assert_eq!(def.parallelism, 4);
        assert!(def.validate().is_ok());

        // Too little memory
        assert!(KdfParams::new(8192, 3, 4).is_err());
        // Too few iterations
        assert!(KdfParams::new(65_536, 1, 4).is_err());
        // Zero parallelism
        assert!(KdfParams::new(65_536, 3, 0).is_err());
        // for_testing() fails production validate()
        assert!(KdfParams::for_testing().validate().is_err());
    }

    #[test]
    fn blake3_domain_separation_deterministic_and_distinct() {
        let input = [0x42u8; 32];
        let d_pw = derive_factor_password(&input);
        let d_kf = derive_factor_keyfile(&input);
        let d_hw = derive_factor_fido2(&input);
        let d_os = derive_factor_os_pepper(&input);

        // Same raw bytes under different domain labels MUST produce distinct digests
        assert_ne!(&*d_pw, &*d_kf);
        assert_ne!(&*d_pw, &*d_hw);
        assert_ne!(&*d_pw, &*d_os);
        assert_ne!(&*d_kf, &*d_hw);
        assert_ne!(&*d_kf, &*d_os);
        assert_ne!(&*d_hw, &*d_os);

        // Deterministic match against direct blake3::derive_key
        assert_eq!(
            &*d_pw,
            &blake3::derive_key("AQPASS-V1-FACTOR-PASSWORD", &input)
        );
        assert_eq!(
            &*d_kf,
            &blake3::derive_key("AQPASS-V1-FACTOR-KEYFILE", &input)
        );
        assert_eq!(
            &*d_hw,
            &blake3::derive_key("AQPASS-V1-FACTOR-FIDO2-HMAC", &input)
        );
        assert_eq!(
            &*d_os,
            &blake3::derive_key("AQPASS-V1-FACTOR-OS-TPM-PEPPER", &input)
        );
    }

    #[test]
    fn hkdf_composite_ikm_and_subkey_expansion_deterministic() {
        let vault_id = [0x11u8; 16];
        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD | FactorPolicyFlags::KEYFILE,
        )
        .unwrap();
        let factors = UnlockFactors::with_password("correct horse battery staple")
            .with_keyfile(b"deterministic-keyfile-bytes-32!!".to_vec());

        let ikm1 = compute_composite_ikm(&vault_id, policy, &factors).unwrap();
        let ikm2 = compute_composite_ikm(&vault_id, policy, &factors).unwrap();
        assert_eq!(&*ikm1, &*ikm2);

        // Changing vault_id changes HKDF-Extract salt -> different composite_ikm
        let other_vault_id = [0x22u8; 16];
        let ikm_other = compute_composite_ikm(&other_vault_id, policy, &factors).unwrap();
        assert_ne!(&*ikm1, &*ikm_other);

        // Expand subkeys -> vault_aead_key != backup_mac_key and both deterministic
        let sub1 = expand_subkeys(&ikm1, &vault_id).unwrap();
        let sub2 = expand_subkeys(&ikm1, &vault_id).unwrap();
        assert_eq!(sub1.vault_aead_key, sub2.vault_aead_key);
        assert_eq!(sub1.backup_mac_key, sub2.backup_mac_key);
        assert_ne!(sub1.vault_aead_key, sub1.backup_mac_key);
    }

    #[test]
    fn factor_policy_strict_mismatch_rejected() {
        let vault_id = [0xAAu8; 16];
        let pw_only = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let pw_kf = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD | FactorPolicyFlags::KEYFILE,
        )
        .unwrap();
        let pw_hw = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD | FactorPolicyFlags::HW_FIDO2_HMAC,
        )
        .unwrap();
        let pw_os = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD | FactorPolicyFlags::OS_TPM_DPAPI,
        )
        .unwrap();

        // Flag active, factor missing
        let only_pw = UnlockFactors::with_password("pw");
        assert_eq!(
            compute_composite_ikm(&vault_id, pw_kf, &only_pw),
            Err(CryptoError::MissingFactor("KEYFILE"))
        );
        assert_eq!(
            compute_composite_ikm(&vault_id, pw_hw, &only_pw),
            Err(CryptoError::MissingFactor("HW_FIDO2_HMAC"))
        );
        assert_eq!(
            compute_composite_ikm(&vault_id, pw_os, &only_pw),
            Err(CryptoError::MissingFactor("OS_TPM_DPAPI/EXT_TOTP_GATE"))
        );

        // Flag inactive, factor unexpectedly provided
        let with_kf = UnlockFactors::with_password("pw").with_keyfile(vec![1, 2, 3]);
        assert_eq!(
            compute_composite_ikm(&vault_id, pw_only, &with_kf),
            Err(CryptoError::UnexpectedFactor("KEYFILE"))
        );

        // Empty keyfile rejected
        let empty_kf = UnlockFactors::with_password("pw").with_keyfile(vec![]);
        assert_eq!(
            compute_composite_ikm(&vault_id, pw_kf, &empty_kf),
            Err(CryptoError::EmptyKeyfile)
        );
    }

    #[test]
    fn argon2id_production_params_deterministic_vector() {
        // Verifies full 4-stage pipeline with production Argon2id parameters: 64 MiB, t=3, p=4
        let vault_id = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let kdf_salt = [0x5Au8; 32];
        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD
                | FactorPolicyFlags::KEYFILE
                | FactorPolicyFlags::OS_TPM_DPAPI,
        )
        .unwrap();
        let factors = UnlockFactors::with_password("AQ-Pass-Production-Vector-2026!")
            .with_keyfile(vec![0x77u8; 32])
            .with_os_mfa_pepper([0x33u8; 32]);

        let params = KdfParams::default();
        assert_eq!(params.memory_kib, 65_536);
        assert_eq!(params.iterations, 3);
        assert_eq!(params.parallelism, 4);

        let keys_a = derive_vault_keys(&vault_id, policy, &params, &kdf_salt, &factors).unwrap();
        let keys_b = derive_vault_keys(&vault_id, policy, &params, &kdf_salt, &factors).unwrap();
        assert_eq!(keys_a.vault_aead_key, keys_b.vault_aead_key);
        assert_eq!(keys_a.backup_mac_key, keys_b.backup_mac_key);
        assert_ne!(keys_a.vault_aead_key, keys_a.backup_mac_key);
        assert_ne!(keys_a.vault_aead_key.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn xchacha20_poly1305_aead_roundtrip_and_tamper_detection() {
        let key = Key32::new([0x99u8; 32]);
        let nonce = [0x44u8; NONCE_LEN];
        let aad = b"AQPASS01-header-aad";
        let plaintext = b"top secret vault payload";

        let ct = encrypt_aead(&key, &nonce, aad, plaintext).unwrap();
        assert_eq!(ct.len(), plaintext.len() + TAG_LEN);

        let pt = decrypt_aead(&key, &nonce, aad, &ct).unwrap();
        assert_eq!(pt.as_slice(), plaintext);

        // Tampered AAD must fail
        let mut bad_aad = aad.to_vec();
        bad_aad[0] ^= 0x01;
        assert_eq!(
            decrypt_aead(&key, &nonce, &bad_aad, &ct),
            Err(CryptoError::AeadDecryptFailure)
        );

        // Tampered ciphertext bit must fail
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x80;
        assert_eq!(
            decrypt_aead(&key, &nonce, aad, &bad_ct),
            Err(CryptoError::AeadDecryptFailure)
        );

        // Tampered tag bit must fail
        let mut bad_tag = ct.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x01;
        assert_eq!(
            decrypt_aead(&key, &nonce, aad, &bad_tag),
            Err(CryptoError::AeadDecryptFailure)
        );

        // Wrong key must fail
        let wrong_key = Key32::new([0x98u8; 32]);
        assert_eq!(
            decrypt_aead(&wrong_key, &nonce, aad, &ct),
            Err(CryptoError::AeadDecryptFailure)
        );
    }

    #[test]
    fn csprng_generates_non_zero_unique_bytes() {
        let a = generate_random_bytes::<32>().unwrap();
        let b = generate_random_bytes::<32>().unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn secret_types_redact_debug_and_display() {
        let s_str = SecretString::from("SuperSecretPassword!987");
        let s_bytes = SecretBytes::from_slice(b"SuperSecretKeyfileBytes");
        let key = Key32::new([0xABu8; 32]);
        let factors = UnlockFactors::with_password("MasterPass#2026")
            .with_keyfile(b"KeyfileRawSecret".to_vec())
            .with_fido2_hmac([0xCDu8; 32])
            .with_os_mfa_pepper([0xEFu8; 32]);
        let derived = DerivedKeys {
            vault_aead_key: Key32::new([0x12u8; 32]),
            backup_mac_key: Key32::new([0x34u8; 32]),
        };

        assert_eq!(format!("{:?}", s_str), "[REDACTED]");
        assert_eq!(format!("{}", s_str), "[REDACTED]");
        assert_eq!(format!("{:?}", s_bytes), "[REDACTED]");
        assert_eq!(format!("{}", s_bytes), "[REDACTED]");
        assert_eq!(format!("{:?}", key), "[REDACTED]");
        assert_eq!(format!("{}", key), "[REDACTED]");

        let f_dbg = format!("{:?}", factors);
        assert!(!f_dbg.contains("MasterPass#2026"));
        assert!(!f_dbg.contains("KeyfileRawSecret"));
        assert!(!f_dbg.contains("205")); // 0xCD
        assert!(!f_dbg.contains("239")); // 0xEF
        assert!(f_dbg.contains("[REDACTED]"));
        assert_eq!(format!("{}", factors), "[REDACTED]");

        let d_dbg = format!("{:?}", derived);
        assert!(!d_dbg.contains("18")); // 0x12
        assert!(!d_dbg.contains("52")); // 0x34
        assert!(d_dbg.contains("[REDACTED]"));
        assert_eq!(format!("{}", derived), "[REDACTED]");
    }

    #[test]
    fn alt04_kdf_params_anti_dos_bounds_enforced() {
        // Below OWASP minimum (19 MiB = 19_456 KiB)
        assert!(KdfParams::new(19_455, 3, 4).is_err());
        assert!(KdfParams::new(16_384, 3, 4).is_err());
        assert!(KdfParams::new(19_456, 2, 1).is_ok());

        // Above 512 MiB cap
        assert!(KdfParams::new(524_289, 2, 1).is_err());
        // Valid 512 MiB with 4 iterations -> 524_288 * 4 = 2_097_152 (exact cap)
        assert!(KdfParams::new(524_288, 4, 4).is_ok());
        // Cost product exceeded: 524_288 * 5 = 2_621_440 > 2_097_152
        assert!(KdfParams::new(524_288, 5, 4).is_err());

        // Above MAX_ITERATIONS (20)
        assert!(KdfParams::new(19_456, 21, 1).is_err());
        assert!(KdfParams::new(19_456, 20, 1).is_ok());

        // Above MAX_PARALLELISM (16)
        assert!(KdfParams::new(65_536, 3, 17).is_err());
        assert!(KdfParams::new(65_536, 3, 16).is_ok());
    }

    #[test]
    fn med02_empty_master_password_rejected() {
        let vault_id = [0x11u8; 16];
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let empty_pw = UnlockFactors::with_password("");
        assert_eq!(
            compute_composite_ikm(&vault_id, policy, &empty_pw),
            Err(CryptoError::InvalidInput("master password cannot be empty"))
        );
    }

    #[test]
    fn alt06_key32_and_secret_bytes_memory_lock_lifecycle() {
        let key = Key32::new([0x55u8; 32]);
        let cloned = key.clone();
        assert_eq!(key, cloned);

        let sb = SecretBytes::from_slice(b"locked-secret-material-32-bytes!");
        let sb_empty = SecretBytes::new(Vec::new());
        assert!(!sb_empty.is_memory_locked());

        #[cfg(windows)]
        {
            assert!(
                key.is_memory_locked(),
                "Key32 should be VirtualLocked on Windows"
            );
            assert!(
                sb.is_memory_locked(),
                "Non-empty SecretBytes should be VirtualLocked on Windows"
            );
        }
        #[cfg(not(windows))]
        {
            let _ = key.is_memory_locked();
            let _ = sb.is_memory_locked();
        }
    }

    #[test]
    fn alt08_erk_format_parse_and_pepper_wrap_unwrap() {
        let erk = EmergencyRecoveryKey::generate().unwrap();
        assert_eq!(format!("{:?}", erk), "[REDACTED]");
        assert_eq!(format!("{}", erk), "[REDACTED]");

        let formatted = erk.to_formatted_string();
        assert!(formatted.starts_with(ERK_PREFIX));
        // Round-trip exact
        let parsed = EmergencyRecoveryKey::parse_formatted(&formatted).unwrap();
        assert_eq!(erk, parsed);

        // Case-insensitive + whitespace tolerant
        let lower_spaced = format!("  {}  ", formatted.to_lowercase());
        let parsed_lower = EmergencyRecoveryKey::parse_formatted(&lower_spaced).unwrap();
        assert_eq!(erk, parsed_lower);

        // Invalid prefix / length / char rejected
        assert!(EmergencyRecoveryKey::parse_formatted("BAD-PREFIX-AAAA").is_err());
        assert!(EmergencyRecoveryKey::parse_formatted("AQ-ERK-v1-AAAA").is_err());

        // Wrap / unwrap os_mfa_pepper
        let vault_id = [0x42u8; 16];
        let pepper = [0x7Fu8; 32];
        let wrapped = wrap_pepper_with_erk(&erk, &vault_id, &pepper).unwrap();
        assert_eq!(wrapped.len(), ERK_WRAPPED_PEPPER_LEN);

        let unwrapped = unwrap_pepper_with_erk(&erk, &vault_id, &wrapped).unwrap();
        assert_eq!(&*unwrapped, &pepper);

        // Wrong vault_id fails AAD / wrap key check
        let other_vault_id = [0x43u8; 16];
        assert_eq!(
            unwrap_pepper_with_erk(&erk, &other_vault_id, &wrapped),
            Err(CryptoError::AeadDecryptFailure)
        );

        // Wrong ERK fails
        let other_erk = EmergencyRecoveryKey::generate().unwrap();
        assert_eq!(
            unwrap_pepper_with_erk(&other_erk, &vault_id, &wrapped),
            Err(CryptoError::AeadDecryptFailure)
        );

        // Bit-flip on wrapped bytes fails
        let mut tampered = wrapped;
        tampered[40] ^= 0x01;
        assert_eq!(
            unwrap_pepper_with_erk(&erk, &vault_id, &tampered),
            Err(CryptoError::AeadDecryptFailure)
        );
    }

    #[test]
    fn cert_med02_erk_multibyte_utf8_and_oversized_no_panic() {
        // Multi-byte UTF-8 en-dash (3 bytes: E2 80 93) right at byte offset 9..12 (prefix len = 10)
        assert!(EmergencyRecoveryKey::parse_formatted("AQ-ERK-v1–AAAA-BBBB").is_err());
        // Pure multi-byte UTF-8 longer than prefix
        assert!(EmergencyRecoveryKey::parse_formatted("€€€€€€€€€€€€€€€€").is_err());
        // Multi-byte UTF-8 inside payload after valid prefix
        assert!(EmergencyRecoveryKey::parse_formatted("AQ-ERK-v1-AAAA–BBBB").is_err());
        // Oversized payload rejected without unbounded growth
        let huge_payload = format!("AQ-ERK-v1-{}", "A".repeat(1024));
        assert!(EmergencyRecoveryKey::parse_formatted(&huge_payload).is_err());
        // Oversized hyphen/whitespace spam rejected
        let huge_dashes = format!("AQ-ERK-v1-{}", "-".repeat(1024));
        assert!(EmergencyRecoveryKey::parse_formatted(&huge_dashes).is_err());
    }

    #[test]
    fn cert_med08_zeroizing_hkdf_matches_rfc5869_reference() {
        use hkdf::Hkdf;
        use sha2::Sha256;

        let vault_id = [0x3Au8; 16];
        let policy = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD | FactorPolicyFlags::KEYFILE,
        )
        .unwrap();
        let factors = UnlockFactors::with_password("rfc5869-cross-check-pw")
            .with_keyfile(b"rfc5869-keyfile-material".to_vec());

        // Cross-check Stage 2 (HKDF-Extract)
        let actual_ikm = compute_composite_ikm(&vault_id, policy, &factors).unwrap();
        let mut raw_ikm = Vec::new();
        raw_ikm.push(TAG_PASSWORD);
        raw_ikm.push(32);
        raw_ikm.extend_from_slice(&*derive_factor_password(b"rfc5869-cross-check-pw"));
        raw_ikm.push(TAG_KEYFILE);
        raw_ikm.push(32);
        raw_ikm.extend_from_slice(&*derive_factor_keyfile(b"rfc5869-keyfile-material"));
        let mut salt = [0u8; 20];
        salt[..16].copy_from_slice(&vault_id);
        salt[16..20].copy_from_slice(&policy.bits().to_le_bytes());
        let (ref_prk, _) = Hkdf::<Sha256>::extract(Some(&salt), &raw_ikm);
        assert_eq!(actual_ikm.as_slice(), ref_prk.as_slice());

        // Cross-check Stage 4 (HKDF-Expand)
        let stretched = [0x99u8; 32];
        let derived = expand_subkeys(&stretched, &vault_id).unwrap();
        let ref_hk = Hkdf::<Sha256>::from_prk(&stretched).unwrap();
        let mut ref_aead = [0u8; 32];
        let mut info_aead = INFO_AEAD_VAULT_KEY.to_vec();
        info_aead.extend_from_slice(&vault_id);
        ref_hk.expand(&info_aead, &mut ref_aead).unwrap();
        let mut ref_backup = [0u8; 32];
        let mut info_backup = INFO_BACKUP_VERIFY.to_vec();
        info_backup.extend_from_slice(&vault_id);
        ref_hk.expand(&info_backup, &mut ref_backup).unwrap();

        assert_eq!(derived.vault_aead_key.as_bytes(), &ref_aead);
        assert_eq!(derived.backup_mac_key.as_bytes(), &ref_backup);
    }

    #[cfg(windows)]
    #[test]
    fn cert_alt04_windows_virtual_lock_page_refcount() {
        let k1 = Key32::from_slice(&[0x11u8; 32]);
        assert!(k1.is_memory_locked());
        let ptr1 = k1.as_bytes().as_ptr();
        let initial_rc = crate::types::locked_page_refcount_for_ptr(ptr1);
        assert!(initial_rc >= 1);

        // Allocate several temporary keys; any that land on the same 4 KiB page increment
        // the refcount and dropping them MUST NOT unlock k1's page.
        {
            let temps: Vec<Key32> = (0..16)
                .map(|i| Key32::from_slice(&[i as u8; 32]))
                .collect();
            for t in &temps {
                assert!(t.is_memory_locked());
                assert!(crate::types::locked_page_refcount_for_ptr(t.as_bytes().as_ptr()) >= 1);
            }
        }

        // k1 is still live so its page refcount MUST remain >= 1
        assert!(crate::types::locked_page_refcount_for_ptr(ptr1) >= 1);
        drop(k1);
    }
}
