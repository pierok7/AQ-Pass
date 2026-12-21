//! AQ-Pass MFA / Anti Single-File Bypass crate (`aq-mfa`).
//!
//! Implements Phase 2 of ADR-001:
//! - RFC 4226 (HOTP) & RFC 6238 (TOTP) with SHA-1 / SHA-256 / SHA-512, constant-time verification
//! - In-RAM anti-replay guard (`ReplayGuard`)
//! - RFC 4648 Base32 & `otpauth://` enrollment URI generation/parsing
//! - OS/TPM DPAPI Credential Store (`MfaSecretStore`, `WindowsDpapiCredentialStore`, `InMemoryMfaStore`)
//! - 8 single-use salted offline recovery codes (`RecoveryCode`)
//! - FIDO2 / CTAP2 `hmac-secret` provider (`Fido2HmacProvider`, `WindowsWebAuthnProvider`, `DeterministicFido2Provider`)
//! - Anti Single-File Bypass Gate (`MfaUnlockGate`)

#[cfg(all(feature = "test-utils", not(any(test, debug_assertions))))]
compile_error!("feature `test-utils` cannot be enabled in release builds");

pub mod error;
pub mod fido2;
pub mod gate;
pub mod otp;
pub mod qr;
pub mod recovery;
pub mod store;

pub use error::MfaError;
#[cfg(any(test, feature = "test-utils"))]
pub use fido2::DeterministicFido2Provider;
pub use fido2::{Fido2HmacProvider, WindowsWebAuthnProvider};
pub use gate::{backoff_seconds_for_failures, MfaUnlockGate, PendingMfaConsumption};
pub use otp::{
    base32_decode, base32_encode, hotp_code, totp_code, totp_step, verify_hotp_code,
    verify_totp_code, HotpConfig, OtpAlgorithm, OtpAuthMode, OtpAuthUri, OtpSeed, ReplayGuard,
    TotpConfig, DEFAULT_OTP_DIGITS, DEFAULT_TOTP_PERIOD, DEFAULT_TOTP_SKEW_STEPS,
};
pub use qr::{generate_qr_matrix, QrMatrixDto};
pub use recovery::{
    generate_recovery_codes, hash_recovery_code, normalize_recovery_code,
    verify_and_consume_recovery_code, verify_recovery_code_readonly, RecoveryCode,
    RECOVERY_CODE_COUNT,
};
#[cfg(any(test, feature = "test-utils"))]
pub use store::InMemoryMfaStore;
pub use store::{
    credential_target_name, keyfile_credential_target_name, probe_windows_tpm_cng_available,
    KeyfilePathStore, MfaEnrollmentRecord, MfaProtectionLevel, MfaSecretStore,
};

#[cfg(windows)]
pub use store::{dpapi_protect, dpapi_unprotect, WindowsDpapiCredentialStore};

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use aq_crypto::{FactorPolicyFlags, KdfParams, UnlockFactors};
    use aq_vault::{inspect_header, VaultEntry, VaultSession};

    use super::*;

    #[test]
    fn rfc4226_hotp_sha1_official_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];

        for (counter, exp) in expected.iter().enumerate() {
            let code = hotp_code(secret, counter as u64, OtpAlgorithm::Sha1, 6).unwrap();
            assert_eq!(code, *exp, "RFC 4226 mismatch at counter {counter}");
        }
    }

    #[test]
    fn rfc6238_totp_official_vectors_sha1_sha256_sha512() {
        let secret_sha1 = b"12345678901234567890";
        let secret_sha256 = b"12345678901234567890123456789012";
        let secret_sha512 =
            b"1234567890123456789012345678901234567890123456789012345678901234";

        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        let cfg1 = TotpConfig::new(
            OtpSeed::new(secret_sha1.to_vec()).unwrap(),
            OtpAlgorithm::Sha1,
            8,
            30,
        )
        .unwrap();
        let cfg256 = TotpConfig::new(
            OtpSeed::new(secret_sha256.to_vec()).unwrap(),
            OtpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        let cfg512 = TotpConfig::new(
            OtpSeed::new(secret_sha512.to_vec()).unwrap(),
            OtpAlgorithm::Sha512,
            8,
            30,
        )
        .unwrap();

        for &(ts, exp1, exp256, exp512) in cases {
            assert_eq!(totp_code(&cfg1, ts).unwrap(), exp1, "SHA1 ts={ts}");
            assert_eq!(totp_code(&cfg256, ts).unwrap(), exp256, "SHA256 ts={ts}");
            assert_eq!(totp_code(&cfg512, ts).unwrap(), exp512, "SHA512 ts={ts}");
        }
    }

    #[test]
    fn base32_and_otpauth_uri_roundtrip() {
        // RFC 4648 Base32 test vectors
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(&*base32_decode("mzxw6ytboi======").unwrap(), b"foobar");
        assert!(base32_decode("INVALID!1890").is_err());

        let seed = OtpSeed::new(b"12345678901234567890".to_vec()).unwrap();
        let totp_cfg = TotpConfig::new(seed.clone(), OtpAlgorithm::Sha256, 8, 30).unwrap();
        let uri_obj =
            OtpAuthUri::from_totp(&totp_cfg, "AQ-Pass:alice@local", Some("AQ-Pass".to_owned()))
                .unwrap();
        let uri_str = uri_obj.to_uri_string().unwrap();
        assert!(uri_str.starts_with("otpauth://totp/"));
        assert!(uri_str.contains("algorithm=SHA256"));
        assert!(uri_str.contains("digits=8"));
        assert!(uri_str.contains("period=30"));

        let parsed = OtpAuthUri::parse(&uri_str).unwrap();
        assert_eq!(parsed.label, "AQ-Pass:alice@local");
        assert_eq!(parsed.issuer.as_deref(), Some("AQ-Pass"));
        assert_eq!(parsed.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.seed, seed);
        assert_eq!(parsed.mode, OtpAuthMode::Totp { period: 30 });

        let hotp_cfg = HotpConfig::new(seed.clone(), OtpAlgorithm::Sha1, 6, 42).unwrap();
        let hotp_uri = OtpAuthUri::from_hotp(&hotp_cfg, "AQ-Pass:hotp", None)
            .unwrap()
            .to_uri_string()
            .unwrap();
        let parsed_hotp = OtpAuthUri::parse(&hotp_uri).unwrap();
        assert_eq!(parsed_hotp.mode, OtpAuthMode::Hotp { counter: 42 });
        assert_eq!(parsed_hotp.to_hotp_config().unwrap().counter, 42);
    }

    #[test]
    fn anti_replay_totp_and_hotp() {
        let vault_id = [0xAAu8; 16];
        let seed = OtpSeed::new(b"12345678901234567890".to_vec()).unwrap();
        let totp_cfg = TotpConfig::new(seed.clone(), OtpAlgorithm::Sha1, 6, 30).unwrap();
        let mut guard = ReplayGuard::new();

        // Step 100 (t = 3000)
        let code_step_100 = totp_code(&totp_cfg, 3000).unwrap();
        let matched = verify_totp_code(&totp_cfg, &code_step_100, 3000, 1).unwrap();
        assert_eq!(matched, 100);
        guard.check_and_record_totp(&vault_id, matched).unwrap();

        // Reusing same step 100 must fail
        assert_eq!(
            guard.check_and_record_totp(&vault_id, 100),
            Err(MfaError::ReplayDetected)
        );

        // Older step 99 (even if within ±1 skew window at t=3000) must fail
        let code_step_99 = totp_code(&totp_cfg, 2970).unwrap();
        let matched_99 = verify_totp_code(&totp_cfg, &code_step_99, 3000, 1).unwrap();
        assert_eq!(matched_99, 99);
        assert_eq!(
            guard.check_and_record_totp(&vault_id, matched_99),
            Err(MfaError::ReplayDetected)
        );

        // Newer step 101 must succeed
        let code_step_101 = totp_code(&totp_cfg, 3030).unwrap();
        let matched_101 = verify_totp_code(&totp_cfg, &code_step_101, 3030, 1).unwrap();
        assert_eq!(matched_101, 101);
        guard.check_and_record_totp(&vault_id, matched_101).unwrap();

        // HOTP anti-replay
        let hotp_cfg = HotpConfig::new(seed, OtpAlgorithm::Sha1, 6, 0).unwrap();
        let c5 = hotp_code(hotp_cfg.seed.as_bytes(), 5, OtpAlgorithm::Sha1, 6).unwrap();
        let matched_c5 = verify_hotp_code(&hotp_cfg, &c5, 10).unwrap();
        assert_eq!(matched_c5, 5);
        guard.check_and_record_hotp(&vault_id, matched_c5).unwrap();
        assert_eq!(
            guard.check_and_record_hotp(&vault_id, 5),
            Err(MfaError::ReplayDetected)
        );
        assert_eq!(
            guard.check_and_record_hotp(&vault_id, 4),
            Err(MfaError::ReplayDetected)
        );
        guard.check_and_record_hotp(&vault_id, 6).unwrap();
    }

    #[test]
    fn recovery_codes_generation_single_use_and_exhaustion() {
        let totp_cfg = TotpConfig::generate_random(OtpAlgorithm::Sha1, 6, 30).unwrap();
        let (record, codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg).unwrap();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        assert_eq!(record.remaining_recovery_codes(), RECOVERY_CODE_COUNT);

        // Ensure all 8 codes are distinct and properly formatted XXXX-XXXX-XXXX-XXXX
        let unique: HashSet<&str> = codes.iter().map(|c| c.expose_for_display()).collect();
        assert_eq!(unique.len(), RECOVERY_CODE_COUNT);
        for c in &codes {
            let s = c.expose_for_display();
            assert_eq!(s.len(), 19);
            assert_eq!(&s[4..5], "-");
            assert_eq!(&s[9..10], "-");
            assert_eq!(&s[14..15], "-");
        }

        let store = InMemoryMfaStore::new();
        let vault_id = [0x12u8; 16];
        store.store_enrollment(&vault_id, &record).unwrap();

        // Wrong code rejected
        assert_eq!(
            MfaUnlockGate::verify_recovery_code_and_release_pepper(
                &store,
                &vault_id,
                "AAAA-AAAA-AAAA-AAAA"
            ),
            Err(MfaError::InvalidRecoveryCode)
        );

        // Valid code (lowercase without hyphens) accepted and releases exact pepper
        let first_unformatted = codes[0]
            .expose_for_display()
            .replace('-', "")
            .to_ascii_lowercase();
        let released = MfaUnlockGate::verify_recovery_code_and_release_pepper(
            &store,
            &vault_id,
            &first_unformatted,
        )
        .unwrap();
        assert_eq!(&*released, &*record.os_mfa_pepper);
        assert_eq!(
            store.load_enrollment(&vault_id).unwrap().remaining_recovery_codes(),
            7
        );

        // Reuse of consumed recovery code MUST be blocked
        assert_eq!(
            MfaUnlockGate::verify_recovery_code_and_release_pepper(
                &store,
                &vault_id,
                codes[0].expose_for_display()
            ),
            Err(MfaError::InvalidRecoveryCode)
        );

        // Consume remaining 7 codes
        for code in &codes[1..] {
            let p = MfaUnlockGate::verify_recovery_code_and_release_pepper(
                &store,
                &vault_id,
                code.expose_for_display(),
            )
            .unwrap();
            assert_eq!(&*p, &*record.os_mfa_pepper);
        }

        // Exhausted -> NoRecoveryCodesRemaining
        assert_eq!(
            MfaUnlockGate::verify_recovery_code_and_release_pepper(
                &store,
                &vault_id,
                codes[7].expose_for_display()
            ),
            Err(MfaError::NoRecoveryCodesRemaining)
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_dpapi_and_credential_manager_roundtrip_no_disk_files() {
        // 1. Direct DPAPI CryptProtectData / CryptUnprotectData roundtrip
        let secret = b"AQPass-DPAPI-Phase2-Secret-Payload-32B!";
        let entropy = b"AQPASS-V1-DPAPI-UNIT-TEST";
        let protected = dpapi_protect(secret, entropy).unwrap();
        assert_ne!(protected.as_slice(), secret);

        let unprotected = dpapi_unprotect(&protected, entropy).unwrap();
        assert_eq!(unprotected.as_slice(), secret);

        // Wrong entropy must fail cryptographically
        assert!(dpapi_unprotect(&protected, b"WRONG-ENTROPY").is_err());

        // 2. Real Windows Credential Manager roundtrip (store -> load -> delete)
        let store = WindowsDpapiCredentialStore::new();
        let mut vault_id = [0u8; 16];
        getrandom::getrandom(&mut vault_id).unwrap();

        let totp_cfg = TotpConfig::generate_random(OtpAlgorithm::Sha1, 6, 30).unwrap();
        let (record, _codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg).unwrap();

        store.store_enrollment(&vault_id, &record).unwrap();
        let loaded = store.load_enrollment(&vault_id).unwrap();
        assert_eq!(&*loaded.os_mfa_pepper, &*record.os_mfa_pepper);
        assert_eq!(loaded.totp_config.seed, record.totp_config.seed);
        assert_eq!(loaded.recovery_code_salt, record.recovery_code_salt);
        assert_eq!(loaded.recovery_code_hashes, record.recovery_code_hashes);

        // Cleanup immediately so no test credential remains in Windows Credential Manager
        store.delete_enrollment(&vault_id).unwrap();
        assert_eq!(
            store.load_enrollment(&vault_id).unwrap_err(),
            MfaError::EnrollmentNotFound
        );
    }

    #[test]
    fn fido2_providers_deterministic_and_windows_webauthn_safe_error() {
        let provider = DeterministicFido2Provider::new([0x42u8; 32]);
        let salt_a = [0x11u8; 32];
        let salt_b = [0x22u8; 32];

        let s1 = provider
            .derive_hmac_secret(&salt_a, "aq-pass.local", b"cred-01")
            .unwrap();
        let s2 = provider
            .derive_hmac_secret(&salt_a, "aq-pass.local", b"cred-01")
            .unwrap();
        let s3 = provider
            .derive_hmac_secret(&salt_b, "aq-pass.local", b"cred-01")
            .unwrap();

        assert_eq!(&*s1, &*s2);
        assert_ne!(&*s1, &*s3);

        // WindowsWebAuthnProvider without physical token / HWND returns explicit HardwareTokenUnavailable
        let win_provider = WindowsWebAuthnProvider::new();
        let err = win_provider
            .derive_hmac_secret(&salt_a, "aq-pass.local", b"cred-01")
            .unwrap_err();
        assert!(matches!(err, MfaError::HardwareTokenUnavailable(_)));
    }

    #[test]
    fn e2e_anti_single_file_bypass_totp_and_all_factors() {
        let store = InMemoryMfaStore::new();
        let mut replay_guard = ReplayGuard::new();

        // --- Case A: PASSWORD | OS_TPM_DPAPI | EXT_TOTP_GATE ---
        let policy_mfa = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD
                | FactorPolicyFlags::OS_TPM_DPAPI
                | FactorPolicyFlags::EXT_TOTP_GATE,
        )
        .unwrap();

        let totp_cfg = TotpConfig::generate_random(OtpAlgorithm::Sha1, 6, 30).unwrap();
        let (enrollment, recovery_codes) =
            MfaEnrollmentRecord::new_enrollment(totp_cfg.clone()).unwrap();

        let create_factors = UnlockFactors::with_password("MasterPass!VeryStrong#2026")
            .with_os_mfa_pepper(*enrollment.os_mfa_pepper);

        let mut session =
            VaultSession::create_new(&create_factors, policy_mfa, KdfParams::for_testing())
                .unwrap();
        let vault_id = session.header().unwrap().vault_id;
        store.store_enrollment(&vault_id, &enrollment).unwrap();

        let entry = VaultEntry::new("Corporate VPN", "pierpaolo", "VpnSecret!99");
        let entry_id = session.add_entry(entry).unwrap();
        let aqp_bytes = session.seal_to_bytes().unwrap();
        session.lock();

        // ATTACK SIMULATION: attacker steals ONLY `.aqp` file and knows the Master Password,
        // but does NOT have `os_mfa_pepper` from OS/TPM DPAPI store.
        let stolen_only_pw = UnlockFactors::with_password("MasterPass!VeryStrong#2026");
        assert!(
            VaultSession::open_from_bytes(&aqp_bytes, &stolen_only_pw).is_err(),
            "Single-file bypass MUST fail without os_mfa_pepper"
        );

        // Wrong pepper also fails cryptographically
        let wrong_pepper =
            UnlockFactors::with_password("MasterPass!VeryStrong#2026").with_os_mfa_pepper([0xFF; 32]);
        assert!(VaultSession::open_from_bytes(&aqp_bytes, &wrong_pepper).is_err());

        // Wrong TOTP code MUST NOT release pepper
        let now_unix = 1_750_000_000u64;
        assert_eq!(
            MfaUnlockGate::verify_totp_and_release_pepper(
                &store,
                &mut replay_guard,
                &vault_id,
                "000000",
                now_unix,
            ),
            Err(MfaError::InvalidOtpCode)
        );

        // Valid TOTP code releases `os_mfa_pepper` -> vault unlocks cleanly!
        let valid_code = totp_code(&totp_cfg, now_unix).unwrap();
        let released_pepper = MfaUnlockGate::verify_totp_and_release_pepper(
            &store,
            &mut replay_guard,
            &vault_id,
            &valid_code,
            now_unix,
        )
        .unwrap();

        let legit_factors = UnlockFactors::with_password("MasterPass!VeryStrong#2026")
            .with_os_mfa_pepper(*released_pepper);
        let opened = VaultSession::open_from_bytes(&aqp_bytes, &legit_factors).unwrap();
        let secret_view = opened.get_entry_secret_by_id(entry_id).unwrap();
        assert_eq!(secret_view.password.expose_secret(), "VpnSecret!99");

        // Replaying the same TOTP code immediately is blocked
        assert_eq!(
            MfaUnlockGate::verify_totp_and_release_pepper(
                &store,
                &mut replay_guard,
                &vault_id,
                &valid_code,
                now_unix,
            ),
            Err(MfaError::ReplayDetected)
        );

        // Recovery code path also unlocks the vault once
        let recovery_pepper = MfaUnlockGate::verify_recovery_code_and_release_pepper(
            &store,
            &vault_id,
            recovery_codes[0].expose_for_display(),
        )
        .unwrap();
        let recovery_factors = UnlockFactors::with_password("MasterPass!VeryStrong#2026")
            .with_os_mfa_pepper(*recovery_pepper);
        assert!(VaultSession::open_from_bytes(&aqp_bytes, &recovery_factors).is_ok());

        // --- Case B: ALL_KNOWN_MASK (PASSWORD | KEYFILE | HW_FIDO2_HMAC | OS_TPM_DPAPI | EXT_TOTP_GATE) ---
        let policy_all = FactorPolicyFlags::from_bits(FactorPolicyFlags::ALL_KNOWN_MASK).unwrap();
        let fido2 = DeterministicFido2Provider::new([0x99u8; 32]);
        let keyfile_bytes = b"ephemeral-in-memory-keyfile-material-64-bytes-0123456789abcdef!".to_vec();
        let totp_all = TotpConfig::generate_random(OtpAlgorithm::Sha256, 6, 30).unwrap();
        let (enroll_all, _) = MfaEnrollmentRecord::new_enrollment(totp_all.clone()).unwrap();

        // Create vault with temporary FIDO2 secret first? No: hw_challenge_salt is generated in VaultSession::create_new.
        // In real enrollment, we derive FIDO2 HMAC from the vault's hw_challenge_salt; let's inspect
        // how `aq-vault` handles it: we can seal using `seal_vault` or create_new with deterministic salt.
        // `VaultSession::create_new` generates a random `hw_challenge_salt`, so let's verify using
        // `inspect_header` + `fido2.derive_hmac_secret` by constructing the VaultHeader or re-keying:
        // Wait: `VaultSession::create_new` derives keys using `factors.fido2_hmac_secret` directly.
        // Let's pass a salt-bound FIDO2 secret and test that missing any factor fails!
        let hw_salt_for_test = [0x77u8; 32];
        let hw_secret = fido2
            .derive_hmac_secret(&hw_salt_for_test, "aq-pass.local", b"yubikey-cred-1")
            .unwrap();

        let all_factors = UnlockFactors::with_password("AllFactorsMaster#2026")
            .with_keyfile(keyfile_bytes.clone())
            .with_fido2_hmac(*hw_secret)
            .with_os_mfa_pepper(*enroll_all.os_mfa_pepper);

        let mut all_session =
            VaultSession::create_new(&all_factors, policy_all, KdfParams::for_testing()).unwrap();
        let all_vault_id = all_session.header().unwrap().vault_id;
        store.store_enrollment(&all_vault_id, &enroll_all).unwrap();
        let all_bytes = all_session.seal_to_bytes().unwrap();

        let hdr = inspect_header(&all_bytes).unwrap();
        assert!(hdr.hw_challenge_salt.is_some());
        assert!(hdr
            .factor_policy_flags
            .contains(FactorPolicyFlags::HW_FIDO2_HMAC));

        // Missing keyfile -> fails
        let no_kf = UnlockFactors::with_password("AllFactorsMaster#2026")
            .with_fido2_hmac(*hw_secret)
            .with_os_mfa_pepper(*enroll_all.os_mfa_pepper);
        assert!(VaultSession::open_from_bytes(&all_bytes, &no_kf).is_err());

        // Missing FIDO2 -> fails
        let no_fido = UnlockFactors::with_password("AllFactorsMaster#2026")
            .with_keyfile(keyfile_bytes.clone())
            .with_os_mfa_pepper(*enroll_all.os_mfa_pepper);
        assert!(VaultSession::open_from_bytes(&all_bytes, &no_fido).is_err());

        // Missing os_mfa_pepper -> fails
        let no_pepper = UnlockFactors::with_password("AllFactorsMaster#2026")
            .with_keyfile(keyfile_bytes.clone())
            .with_fido2_hmac(*hw_secret);
        assert!(VaultSession::open_from_bytes(&all_bytes, &no_pepper).is_err());

        // With TOTP gate releasing pepper + FIDO2 + keyfile + password -> unlocks!
        let all_code = totp_code(&totp_all, now_unix + 60).unwrap();
        let all_pepper = MfaUnlockGate::verify_totp_and_release_pepper(
            &store,
            &mut replay_guard,
            &all_vault_id,
            &all_code,
            now_unix + 60,
        )
        .unwrap();
        let full_unlock = UnlockFactors::with_password("AllFactorsMaster#2026")
            .with_keyfile(keyfile_bytes)
            .with_fido2_hmac(*hw_secret)
            .with_os_mfa_pepper(*all_pepper);
        assert!(VaultSession::open_from_bytes(&all_bytes, &full_unlock).is_ok());
    }

    #[test]
    fn debug_and_display_redact_all_mfa_secrets() {
        let seed_bytes = b"SUPER_SECRET_TOTP_SEED_987654321".to_vec();
        let seed_b32 = base32_encode(&seed_bytes);
        let seed_hex = hex::encode(&seed_bytes);
        let seed = OtpSeed::new(seed_bytes).unwrap();

        let totp = TotpConfig::new(seed.clone(), OtpAlgorithm::Sha256, 6, 30).unwrap();
        let hotp = HotpConfig::new(seed.clone(), OtpAlgorithm::Sha1, 6, 1).unwrap();
        let uri = OtpAuthUri::from_totp(&totp, "AQ-Pass:user", Some("AQ-Pass".to_owned())).unwrap();
        let (record, codes) = MfaEnrollmentRecord::new_enrollment(totp.clone()).unwrap();
        let pepper_hex = hex::encode(*record.os_mfa_pepper);
        let salt_hex = hex::encode(record.recovery_code_salt);
        let fido2 = DeterministicFido2Provider::new([0xABu8; 32]);
        let store = InMemoryMfaStore::new();
        store.store_enrollment(&[0x55u8; 16], &record).unwrap();

        let formatted_outputs = vec![
            format!("{seed:?}"),
            format!("{seed}"),
            format!("{totp:?}"),
            format!("{totp}"),
            format!("{hotp:?}"),
            format!("{hotp}"),
            format!("{uri:?}"),
            format!("{uri}"),
            format!("{:?}", codes[0]),
            format!("{}", codes[0]),
            format!("{record:?}"),
            format!("{record}"),
            format!("{fido2:?}"),
            format!("{fido2}"),
            format!("{store:?}"),
            format!("{store}"),
        ];

        for out in &formatted_outputs {
            assert!(!out.contains("SUPER_SECRET"), "leaked raw seed: {out}");
            assert!(!out.contains(&seed_b32), "leaked base32 seed: {out}");
            assert!(!out.contains(&seed_hex), "leaked hex seed: {out}");
            assert!(!out.contains(&pepper_hex), "leaked pepper hex: {out}");
            assert!(!out.contains(&salt_hex), "leaked salt hex: {out}");
            assert!(
                !out.contains(codes[0].expose_for_display()),
                "leaked recovery code: {out}"
            );
            assert!(!out.contains("abababab"), "leaked fido2 key: {out}");
        }
    }

    #[test]
    fn persisted_rate_limiting_exponential_backoff_and_reset_on_commit() {
        let store = InMemoryMfaStore::new();
        let mut replay_guard = ReplayGuard::new();
        let vault_id = [0x31u8; 16];
        let totp_cfg = TotpConfig::generate_random(OtpAlgorithm::Sha1, 6, 30).unwrap();
        let (record, _) = MfaEnrollmentRecord::new_enrollment(totp_cfg.clone()).unwrap();
        store.store_enrollment(&vault_id, &record).unwrap();

        let t0 = 1_750_000_000u64;

        // Backoff schedule check
        assert_eq!(backoff_seconds_for_failures(0), 0);
        assert_eq!(backoff_seconds_for_failures(1), 0);
        assert_eq!(backoff_seconds_for_failures(2), 0);
        assert_eq!(backoff_seconds_for_failures(3), 5);
        assert_eq!(backoff_seconds_for_failures(4), 15);
        assert_eq!(backoff_seconds_for_failures(5), 60);
        assert_eq!(backoff_seconds_for_failures(6), 300);
        assert_eq!(backoff_seconds_for_failures(7), 900);
        assert_eq!(backoff_seconds_for_failures(20), 900);

        // 1st and 2nd failure: no lockout yet
        assert_eq!(
            MfaUnlockGate::record_mfa_failure(&store, &vault_id, t0).unwrap(),
            None
        );
        assert_eq!(
            MfaUnlockGate::record_mfa_failure(&store, &vault_id, t0).unwrap(),
            None
        );
        assert_eq!(store.load_enrollment(&vault_id).unwrap().failed_attempts, 2);
        assert_eq!(
            store.load_enrollment(&vault_id).unwrap().locked_until_unix,
            None
        );

        // 3rd failure: 5s lockout persisted
        assert_eq!(
            MfaUnlockGate::record_mfa_failure(&store, &vault_id, t0).unwrap(),
            Some(5)
        );
        let rec3 = store.load_enrollment(&vault_id).unwrap();
        assert_eq!(rec3.failed_attempts, 3);
        assert_eq!(rec3.locked_until_unix, Some((t0 + 5) as i64));

        // During lockout (t0 + 2), even a valid TOTP code MUST be rejected with TemporarilyLocked
        let valid_during_lock = totp_code(&totp_cfg, t0 + 2).unwrap();
        assert_eq!(
            MfaUnlockGate::verify_totp_readonly(
                &store,
                &replay_guard,
                &vault_id,
                &valid_during_lock,
                t0 + 2,
            ),
            Err(MfaError::TemporarilyLocked {
                retry_after_secs: 3
            })
        );

        // After lockout expires (t0 + 5), 4th failure triggers 15s lockout
        assert_eq!(
            MfaUnlockGate::record_mfa_failure(&store, &vault_id, t0 + 5).unwrap(),
            Some(15)
        );
        let rec4 = store.load_enrollment(&vault_id).unwrap();
        assert_eq!(rec4.failed_attempts, 4);
        assert_eq!(rec4.locked_until_unix, Some((t0 + 20) as i64));

        // Still locked at t0 + 19
        let valid_t19 = totp_code(&totp_cfg, t0 + 19).unwrap();
        assert_eq!(
            MfaUnlockGate::verify_totp_readonly(
                &store,
                &replay_guard,
                &vault_id,
                &valid_t19,
                t0 + 19,
            ),
            Err(MfaError::TemporarilyLocked {
                retry_after_secs: 1
            })
        );

        // At t0 + 20, lock expired -> valid TOTP succeeds readonly, then commit resets counters
        let valid_t20 = totp_code(&totp_cfg, t0 + 20).unwrap();
        let (pepper, pending) = MfaUnlockGate::verify_totp_readonly(
            &store,
            &replay_guard,
            &vault_id,
            &valid_t20,
            t0 + 20,
        )
        .unwrap();
        assert_eq!(&*pepper, &*record.os_mfa_pepper);

        // Before commit, failed_attempts is NOT yet cleared
        assert_eq!(store.load_enrollment(&vault_id).unwrap().failed_attempts, 4);

        // Commit resets failed_attempts = 0 and locked_until_unix = None
        MfaUnlockGate::commit_mfa_consumption(&store, &mut replay_guard, &vault_id, pending)
            .unwrap();
        let rec_after = store.load_enrollment(&vault_id).unwrap();
        assert_eq!(rec_after.failed_attempts, 0);
        assert_eq!(rec_after.locked_until_unix, None);
    }

    #[test]
    fn post_argon2id_atomic_recovery_code_consumption_not_burned_on_wrong_password() {
        let store = InMemoryMfaStore::new();
        let mut replay_guard = ReplayGuard::new();
        let policy_mfa = FactorPolicyFlags::from_bits(
            FactorPolicyFlags::PASSWORD
                | FactorPolicyFlags::OS_TPM_DPAPI
                | FactorPolicyFlags::EXT_TOTP_GATE,
        )
        .unwrap();

        let totp_cfg = TotpConfig::generate_random(OtpAlgorithm::Sha1, 6, 30).unwrap();
        let (enrollment, recovery_codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg).unwrap();

        let create_factors = UnlockFactors::with_password("CorrectMaster#2026")
            .with_os_mfa_pepper(*enrollment.os_mfa_pepper);
        let mut session =
            VaultSession::create_new(&create_factors, policy_mfa, KdfParams::for_testing())
                .unwrap();
        let vault_id = session.header().unwrap().vault_id;
        store.store_enrollment(&vault_id, &enrollment).unwrap();
        let aqp_bytes = session.seal_to_bytes().unwrap();
        session.lock();

        let now_unix = 1_750_000_000u64;
        let code0 = recovery_codes[0].expose_for_display();

        // Attempt 1: Valid recovery code, WRONG master password -> Argon2id/AEAD fails -> NO commit!
        let (pepper1, _pending1) =
            MfaUnlockGate::verify_recovery_code_readonly(&store, &vault_id, code0, now_unix)
                .unwrap();
        let wrong_pw_factors =
            UnlockFactors::with_password("WrongMaster#2026").with_os_mfa_pepper(*pepper1);
        assert!(VaultSession::open_from_bytes(&aqp_bytes, &wrong_pw_factors).is_err());

        // Record failure instead of committing consumption
        MfaUnlockGate::record_mfa_failure(&store, &vault_id, now_unix).unwrap();

        // Recovery code MUST NOT have been burned!
        assert_eq!(
            store
                .load_enrollment(&vault_id)
                .unwrap()
                .remaining_recovery_codes(),
            RECOVERY_CODE_COUNT
        );

        // Attempt 2: Same recovery code with CORRECT master password -> succeeds and commits!
        let (pepper2, pending2) =
            MfaUnlockGate::verify_recovery_code_readonly(&store, &vault_id, code0, now_unix + 1)
                .unwrap();
        let right_pw_factors =
            UnlockFactors::with_password("CorrectMaster#2026").with_os_mfa_pepper(*pepper2);
        assert!(VaultSession::open_from_bytes(&aqp_bytes, &right_pw_factors).is_ok());

        MfaUnlockGate::commit_mfa_consumption(&store, &mut replay_guard, &vault_id, pending2)
            .unwrap();

        // Now recovery code IS burned and failed_attempts is reset
        let updated = store.load_enrollment(&vault_id).unwrap();
        assert_eq!(updated.remaining_recovery_codes(), RECOVERY_CODE_COUNT - 1);
        assert_eq!(updated.failed_attempts, 0);

        // Reusing burned code returns generic VerificationFailed (zero oracle)
        assert_eq!(
            MfaUnlockGate::verify_recovery_code_readonly(&store, &vault_id, code0, now_unix + 2),
            Err(MfaError::VerificationFailed)
        );
    }

    #[test]
    fn persisted_totp_anti_replay_survives_replay_guard_restart() {
        let store = InMemoryMfaStore::new();
        let mut guard_before_restart = ReplayGuard::new();
        let vault_id = [0x44u8; 16];
        let totp_cfg = TotpConfig::generate_random(OtpAlgorithm::Sha1, 6, 30).unwrap();
        let (record, _) = MfaEnrollmentRecord::new_enrollment(totp_cfg.clone()).unwrap();
        store.store_enrollment(&vault_id, &record).unwrap();

        let t_step_100 = 3_000u64; // step 100
        let code_100 = totp_code(&totp_cfg, t_step_100).unwrap();

        // Verify & commit at step 100
        let (_pepper, pending) = MfaUnlockGate::verify_totp_readonly(
            &store,
            &guard_before_restart,
            &vault_id,
            &code_100,
            t_step_100,
        )
        .unwrap();
        assert_eq!(pending, PendingMfaConsumption::TotpStep(100));
        MfaUnlockGate::commit_mfa_consumption(
            &store,
            &mut guard_before_restart,
            &vault_id,
            pending,
        )
        .unwrap();
        assert_eq!(
            store.load_enrollment(&vault_id).unwrap().last_totp_step,
            Some(100)
        );

        // Simulate full app restart: brand new empty ReplayGuard!
        let mut fresh_guard = ReplayGuard::new();

        // Replaying step 100 MUST fail with generic VerificationFailed (zero oracle)
        assert_eq!(
            MfaUnlockGate::verify_totp_readonly(
                &store,
                &fresh_guard,
                &vault_id,
                &code_100,
                t_step_100,
            ),
            Err(MfaError::VerificationFailed)
        );

        // Replaying older step 99 (even within ±1 skew window) MUST also fail
        let code_99 = totp_code(&totp_cfg, 2_970).unwrap();
        assert_eq!(
            MfaUnlockGate::verify_totp_readonly(
                &store,
                &fresh_guard,
                &vault_id,
                &code_99,
                t_step_100,
            ),
            Err(MfaError::VerificationFailed)
        );

        // Ephemeral backup-restore guard can still verify step 100 without touching primary last_totp_step
        let mut backup_guard = ReplayGuard::new_ephemeral();
        let backup_pepper = MfaUnlockGate::verify_totp_for_backup_restore(
            &store,
            &mut backup_guard,
            &vault_id,
            &code_100,
            t_step_100,
        )
        .unwrap();
        assert_eq!(&*backup_pepper, &*record.os_mfa_pepper);
        // Replaying within the same ephemeral guard fails
        assert_eq!(
            MfaUnlockGate::verify_totp_for_backup_restore(
                &store,
                &mut backup_guard,
                &vault_id,
                &code_100,
                t_step_100,
            ),
            Err(MfaError::VerificationFailed)
        );

        // Step 101 succeeds on fresh_guard and advances persisted last_totp_step
        let t_step_101 = 3_030u64;
        let code_101 = totp_code(&totp_cfg, t_step_101).unwrap();
        let (_p101, pending_101) = MfaUnlockGate::verify_totp_readonly(
            &store,
            &fresh_guard,
            &vault_id,
            &code_101,
            t_step_101,
        )
        .unwrap();
        MfaUnlockGate::commit_mfa_consumption(&store, &mut fresh_guard, &vault_id, pending_101)
            .unwrap();
        assert_eq!(
            store.load_enrollment(&vault_id).unwrap().last_totp_step,
            Some(101)
        );
    }

    #[test]
    fn enrollment_record_backward_compatible_deserialization_and_protection_level() {
        let totp_cfg = TotpConfig::generate_random(OtpAlgorithm::Sha1, 6, 30).unwrap();
        let (record, _) = MfaEnrollmentRecord::new_enrollment(totp_cfg).unwrap();

        // Simulate legacy JSON without the 4 ADR-002 fields
        let mut value = serde_json::to_value(&record).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("failed_attempts");
        obj.remove("locked_until_unix");
        obj.remove("last_totp_step");
        obj.remove("protection_level");

        let legacy_json = serde_json::to_vec(&value).unwrap();
        let parsed: MfaEnrollmentRecord = serde_json::from_slice(&legacy_json).unwrap();
        assert_eq!(parsed.failed_attempts, 0);
        assert_eq!(parsed.locked_until_unix, None);
        assert_eq!(parsed.last_totp_step, None);
        assert_eq!(parsed.protection_level, MfaProtectionLevel::DpapiUser);

        // Protection level serde representation
        assert_eq!(
            serde_json::to_string(&MfaProtectionLevel::TpmCng).unwrap(),
            "\"tpm_cng\""
        );
        assert_eq!(
            serde_json::to_string(&MfaProtectionLevel::DpapiUser).unwrap(),
            "\"dpapi_user\""
        );

        #[cfg(windows)]
        {
            let _tpm_available = probe_windows_tpm_cng_available();
            let win_store = WindowsDpapiCredentialStore::new();
            // WindowsDpapiCredentialStore uses DPAPI User-Scope and must honestly report DpapiUser
            assert_eq!(
                win_store.active_protection_level(),
                MfaProtectionLevel::DpapiUser
            );
        }
    }

    #[test]
    fn offline_qr_matrix_generation_is_deterministic_and_redacted() {
        let uri = "otpauth://totp/AQ-Pass:alice@local?secret=JBSWY3DPEHPK3PXP&issuer=AQ-Pass&algorithm=SHA1&digits=6&period=30";
        let qr1 = generate_qr_matrix(uri).unwrap();
        let qr2 = generate_qr_matrix(uri).unwrap();

        assert_eq!(qr1, qr2);
        assert!(qr1.size >= 21, "QR version 1 minimum size is 21x21");
        assert_eq!(qr1.modules.len(), (qr1.size as usize) * (qr1.size as usize));
        assert!(qr1.modules.iter().any(|&m| m));
        assert!(qr1.modules.iter().any(|&m| !m));

        // Empty content rejected
        assert!(matches!(
            generate_qr_matrix(""),
            Err(MfaError::QrGenerationError(_))
        ));

        // Debug & Display redact modules
        let dbg = format!("{qr1:?}");
        let disp = format!("{qr1}");
        assert!(dbg.contains("[REDACTED]"));
        assert_eq!(disp, "[REDACTED]");
    }

    #[test]
    fn cert_bas02_qr_matrix_dto_zeroize() {
        use zeroize::Zeroize;

        let mut qr = generate_qr_matrix("otpauth://totp/Test:a?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert!(qr.size >= 21);
        assert!(!qr.modules.is_empty());

        qr.zeroize();
        assert_eq!(qr.size, 0);
        assert!(qr.modules.is_empty());
    }

    #[test]
    fn cert_med06_recovery_code_hash_independent_of_index_order() {
        let store = InMemoryMfaStore::new();
        let mut guard = ReplayGuard::new();
        let vault_id = [0xC6u8; 16];
        let totp_cfg = TotpConfig::new(
            OtpSeed::new(b"12345678901234567890".to_vec()).unwrap(),
            OtpAlgorithm::Sha1,
            6,
            30,
        )
        .unwrap();
        let (record, codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg).unwrap();
        let salt = record.recovery_code_salt;
        store.store_enrollment(&vault_id, &record).unwrap();

        // Phase 1: verify code at index 2 -> returns RecoveryCodeHash (not positional index)
        let (_pepper, pending) = MfaUnlockGate::verify_recovery_code_readonly(
            &store,
            &vault_id,
            codes[2].expose_for_display(),
            1_700_000_000,
        )
        .unwrap();
        let expected_hash = hash_recovery_code(&salt, codes[2].expose_for_display());
        assert_eq!(pending, PendingMfaConsumption::RecoveryCodeHash(expected_hash));

        // Mutate store ordering between Phase 1 and Phase 2 (reverse hashes + drop index 0)
        let mut mutated = store.load_enrollment(&vault_id).unwrap();
        mutated.recovery_code_hashes.remove(0);
        mutated.recovery_code_hashes.reverse();
        store.store_enrollment(&vault_id, &mutated).unwrap();

        // Phase 2: commit MUST still locate and remove the exact matched hash
        MfaUnlockGate::commit_mfa_consumption(&store, &mut guard, &vault_id, pending).unwrap();
        let after = store.load_enrollment(&vault_id).unwrap();
        assert_eq!(after.recovery_code_hashes.len(), RECOVERY_CODE_COUNT - 2);
        assert!(!after.recovery_code_hashes.contains(&expected_hash));

        // Double-commit of the same hash MUST fail
        assert!(matches!(
            MfaUnlockGate::commit_mfa_consumption(&store, &mut guard, &vault_id, pending),
            Err(MfaError::VerificationFailed)
        ));
    }

    #[test]
    fn adr004_keyfile_path_store_roundtrip_redaction_and_mfa_isolation() {
        let store = InMemoryMfaStore::new();
        let vault_id = [0xA4u8; 16];
        let secret_path = r"E:\USB-Keys\super-secret-vault.keyx";

        // Target names are strictly isolated
        let mfa_target = credential_target_name(&vault_id);
        let kf_target = keyfile_credential_target_name(&vault_id);
        assert!(mfa_target.starts_with("AQPass:MFA:"));
        assert!(kf_target.starts_with("AQPass:KeyfilePath:"));
        assert_ne!(mfa_target, kf_target);

        // Initially absent
        assert!(!store.has_keyfile_path(&vault_id).unwrap());
        assert!(matches!(
            store.load_keyfile_path(&vault_id),
            Err(MfaError::KeyfilePathNotFound)
        ));

        // Enroll MFA on the same vault_id to prove strict isolation
        let totp_cfg = TotpConfig::new(
            OtpSeed::new(b"12345678901234567890".to_vec()).unwrap(),
            OtpAlgorithm::Sha1,
            6,
            30,
        )
        .unwrap();
        let (record, _codes) = MfaEnrollmentRecord::new_enrollment(totp_cfg).unwrap();
        store.store_enrollment(&vault_id, &record).unwrap();

        // Store keyfile path -> has == true -> load matches -> Debug/Display never leak path
        store.store_keyfile_path(&vault_id, secret_path).unwrap();
        assert!(store.has_keyfile_path(&vault_id).unwrap());
        let loaded = store.load_keyfile_path(&vault_id).unwrap();
        assert_eq!(loaded.as_str(), secret_path);

        let dbg = format!("{store:?}");
        let disp = format!("{store}");
        assert!(!dbg.contains("super-secret-vault.keyx"));
        assert!(!disp.contains("super-secret-vault.keyx"));

        // Deleting keyfile path does NOT touch MFA enrollment
        store.delete_keyfile_path(&vault_id).unwrap();
        assert!(!store.has_keyfile_path(&vault_id).unwrap());
        assert!(store.load_enrollment(&vault_id).is_ok());

        // Idempotent delete
        assert!(store.delete_keyfile_path(&vault_id).is_ok());

        // Deleting MFA enrollment does NOT touch keyfile path
        store.store_keyfile_path(&vault_id, secret_path).unwrap();
        store.delete_enrollment(&vault_id).unwrap();
        assert!(store.has_keyfile_path(&vault_id).unwrap());
        assert_eq!(store.load_keyfile_path(&vault_id).unwrap().as_str(), secret_path);
    }

    #[cfg(windows)]
    #[test]
    fn adr004_windows_dpapi_keyfile_entropy_isolated_from_mfa() {
        let vault_id = [0x44u8; 16];
        let path_bytes = br"C:\Vaults\local-test.keyx";
        let kf_entropy = crate::store::keyfile_dpapi_entropy_for_vault(&vault_id);
        let mut mfa_entropy = b"AQPASS-V1-DPAPI-MFA:".to_vec();
        mfa_entropy.extend_from_slice(&vault_id);

        let protected = dpapi_protect(path_bytes, &kf_entropy).unwrap();
        let plain = dpapi_unprotect(&protected, &kf_entropy).unwrap();
        assert_eq!(plain.as_slice(), path_bytes);

        // Unprotecting with MFA entropy MUST fail
        assert!(dpapi_unprotect(&protected, &mfa_entropy).is_err());
    }
}
