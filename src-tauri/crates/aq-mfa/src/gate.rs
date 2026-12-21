use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::MfaError;
use crate::otp::{verify_totp_code, ReplayGuard, DEFAULT_TOTP_SKEW_STEPS};
use crate::recovery::{verify_and_consume_recovery_code, verify_recovery_code_readonly};
use crate::store::{MfaEnrollmentRecord, MfaSecretStore};

/// Deferred MFA consumption token returned by read-only verification (`ADR-002 ALT-01 / MED-01`).
///
/// Must be passed to [`MfaUnlockGate::commit_mfa_consumption`] ONLY AFTER `VaultSession::open_from_bytes`
/// (Argon2id + AEAD) succeeds, preventing recovery code burning or replay-step advancement on wrong
/// master passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingMfaConsumption {
    /// Matched TOTP time step to persist as `last_totp_step` and record in `ReplayGuard`.
    TotpStep(u64),
    /// Matched salted BLAKE3 recovery code hash to locate in constant time, zeroize, and remove
    /// from `recovery_code_hashes` (`CERT-MED-06`).
    RecoveryCodeHash([u8; 32]),
}

/// Computes the exponential backoff lockout duration (in seconds) for consecutive failed attempts.
///
/// Schedule (ADR-002 `ALT-01`):
/// - 1–2 failures: `0s` (no lockout)
/// - 3 failures: `5s`
/// - 4 failures: `15s`
/// - 5 failures: `60s`
/// - 6 failures: `300s`
/// - 7+ failures: `900s` (cap)
pub const fn backoff_seconds_for_failures(failed_attempts: u32) -> u64 {
    match failed_attempts {
        0..=2 => 0,
        3 => 5,
        4 => 15,
        5 => 60,
        6 => 300,
        _ => 900,
    }
}

fn check_lockout(record: &MfaEnrollmentRecord, now_unix: u64) -> Result<(), MfaError> {
    if let Some(locked_until) = record.locked_until_unix {
        let now_i64 = i64::try_from(now_unix).unwrap_or(i64::MAX);
        if now_i64 < locked_until {
            let retry_after_secs = locked_until.saturating_sub(now_i64) as u64;
            return Err(MfaError::TemporarilyLocked { retry_after_secs });
        }
    }
    Ok(())
}

/// Anti Single-File Bypass Gate (ADR-001 & ADR-002).
///
/// Guarantees that `os_mfa_pepper` (256-bit) is released ONLY after a valid TOTP code
/// (passing constant-time verification AND persisted + in-RAM anti-replay) or a valid single-use
/// offline recovery code.
///
/// For production unlock flows (ADR-002 `ALT-01` / `MED-01`), use the two-phase API:
/// 1. [`Self::verify_totp_readonly`] or [`Self::verify_recovery_code_readonly`]
/// 2. Run Argon2id + AEAD (`VaultSession::open_from_bytes`)
/// 3. On unlock success: [`Self::commit_mfa_consumption`]
/// 4. On MFA or unlock failure: [`Self::record_mfa_failure`]
pub struct MfaUnlockGate;

impl MfaUnlockGate {
    /// Phase 1 (read-only): verifies a TOTP code (default skew `±1` step) against lockout,
    /// constant-time TOTP, persisted `last_totp_step`, and in-RAM `ReplayGuard`, returning
    /// `(os_mfa_pepper, PendingMfaConsumption::TotpStep)` WITHOUT mutating the store or guard.
    ///
    /// Zero-oracle invariant: invalid code and replayed code both return
    /// [`MfaError::VerificationFailed`]; active lockout returns [`MfaError::TemporarilyLocked`].
    pub fn verify_totp_readonly<S: MfaSecretStore>(
        store: &S,
        replay_guard: &ReplayGuard,
        vault_id: &[u8; 16],
        code: &str,
        now_unix: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, PendingMfaConsumption), MfaError> {
        Self::verify_totp_with_skew_readonly(
            store,
            replay_guard,
            vault_id,
            code,
            now_unix,
            DEFAULT_TOTP_SKEW_STEPS,
        )
    }

    /// Phase 1 (read-only): verifies a TOTP code with explicit `skew_steps` without mutating
    /// the store or `ReplayGuard`.
    pub fn verify_totp_with_skew_readonly<S: MfaSecretStore>(
        store: &S,
        replay_guard: &ReplayGuard,
        vault_id: &[u8; 16],
        code: &str,
        now_unix: u64,
        skew_steps: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, PendingMfaConsumption), MfaError> {
        let record = store.load_enrollment(vault_id)?;
        check_lockout(&record, now_unix)?;

        let matched_step = verify_totp_code(&record.totp_config, code, now_unix, skew_steps)
            .map_err(|_| MfaError::VerificationFailed)?;

        if let Some(last_persisted) = record.last_totp_step {
            if matched_step <= last_persisted {
                return Err(MfaError::VerificationFailed);
            }
        }

        replay_guard
            .check_totp_readonly(vault_id, matched_step)
            .map_err(|_| MfaError::VerificationFailed)?;

        Ok((
            record.os_mfa_pepper.clone(),
            PendingMfaConsumption::TotpStep(matched_step),
        ))
    }

    /// Phase 1 (read-only): verifies a single-use recovery code in constant time against lockout
    /// and stored hashes, returning `(os_mfa_pepper, PendingMfaConsumption::RecoveryCodeHash)`
    /// WITHOUT burning the recovery code yet.
    ///
    /// Zero-oracle invariant: invalid code and exhausted codes both return
    /// [`MfaError::VerificationFailed`]; active lockout returns [`MfaError::TemporarilyLocked`].
    pub fn verify_recovery_code_readonly<S: MfaSecretStore>(
        store: &S,
        vault_id: &[u8; 16],
        recovery_code: &str,
        now_unix: u64,
    ) -> Result<(Zeroizing<[u8; 32]>, PendingMfaConsumption), MfaError> {
        let record = store.load_enrollment(vault_id)?;
        check_lockout(&record, now_unix)?;

        let matched_idx = verify_recovery_code_readonly(
            &record.recovery_code_salt,
            &record.recovery_code_hashes,
            recovery_code,
        )
        .map_err(|_| MfaError::VerificationFailed)?;

        let matched_hash = record.recovery_code_hashes[matched_idx];

        Ok((
            record.os_mfa_pepper.clone(),
            PendingMfaConsumption::RecoveryCodeHash(matched_hash),
        ))
    }

    /// Phase 2 (commit): MUST be called ONLY AFTER `VaultSession::open_from_bytes` succeeds.
    ///
    /// Atomically persists `last_totp_step` (or removes & zeroizes the consumed recovery code hash),
    /// updates `replay_guard`, and resets `failed_attempts = 0` and `locked_until_unix = None`.
    pub fn commit_mfa_consumption<S: MfaSecretStore>(
        store: &S,
        replay_guard: &mut ReplayGuard,
        vault_id: &[u8; 16],
        consumption: PendingMfaConsumption,
    ) -> Result<(), MfaError> {
        let mut record = store.load_enrollment(vault_id)?;

        match consumption {
            PendingMfaConsumption::TotpStep(step) => {
                record.last_totp_step = Some(match record.last_totp_step {
                    Some(prev) => prev.max(step),
                    None => step,
                });
                replay_guard.record_totp_step(vault_id, step);
            }
            PendingMfaConsumption::RecoveryCodeHash(target_hash) => {
                let mut matched_pos: Option<usize> = None;
                for (idx, stored_hash) in record.recovery_code_hashes.iter().enumerate() {
                    let is_eq: bool = stored_hash.ct_eq(&target_hash).into();
                    if is_eq && matched_pos.is_none() {
                        matched_pos = Some(idx);
                    }
                }
                let idx = matched_pos.ok_or(MfaError::VerificationFailed)?;
                record.recovery_code_hashes[idx].zeroize();
                record.recovery_code_hashes.remove(idx);
            }
        }

        record.failed_attempts = 0;
        record.locked_until_unix = None;
        store.store_enrollment(vault_id, &record)?;
        Ok(())
    }

    /// Records a failed MFA or vault-unlock attempt, increments `failed_attempts`, applies
    /// exponential backoff (`locked_until_unix`), and persists the updated record.
    ///
    /// Returns `Ok(Some(backoff_secs))` when a lockout window is active, or `Ok(None)` below
    /// the lockout threshold.
    pub fn record_mfa_failure<S: MfaSecretStore>(
        store: &S,
        vault_id: &[u8; 16],
        now_unix: u64,
    ) -> Result<Option<u64>, MfaError> {
        let mut record = store.load_enrollment(vault_id)?;
        record.failed_attempts = record.failed_attempts.saturating_add(1);

        let backoff_secs = backoff_seconds_for_failures(record.failed_attempts);
        if backoff_secs > 0 {
            let now_i64 = i64::try_from(now_unix).unwrap_or(i64::MAX);
            record.locked_until_unix = Some(now_i64.saturating_add(backoff_secs as i64));
        } else {
            record.locked_until_unix = None;
        }

        store.store_enrollment(vault_id, &record)?;
        Ok((backoff_secs > 0).then_some(backoff_secs))
    }

    /// Verifies a TOTP code using an isolated/ephemeral `ReplayGuard` (e.g., for
    /// `verify_backup_restore`) without mutating the primary unlock `last_totp_step`.
    /// Still enforces persisted lockout and zero-oracle error reporting.
    pub fn verify_totp_for_backup_restore<S: MfaSecretStore>(
        store: &S,
        ephemeral_guard: &mut ReplayGuard,
        vault_id: &[u8; 16],
        code: &str,
        now_unix: u64,
    ) -> Result<Zeroizing<[u8; 32]>, MfaError> {
        let record = store.load_enrollment(vault_id)?;
        check_lockout(&record, now_unix)?;

        let matched_step =
            verify_totp_code(&record.totp_config, code, now_unix, DEFAULT_TOTP_SKEW_STEPS)
                .map_err(|_| MfaError::VerificationFailed)?;

        ephemeral_guard
            .check_and_record_totp(vault_id, matched_step)
            .map_err(|_| MfaError::VerificationFailed)?;

        Ok(record.os_mfa_pepper.clone())
    }

    /// Legacy single-step convenience helper: verifies a TOTP code (default skew `±1` step)
    /// with anti-replay enforcement and releases `os_mfa_pepper` ONLY on success.
    pub fn verify_totp_and_release_pepper<S: MfaSecretStore>(
        store: &S,
        replay_guard: &mut ReplayGuard,
        vault_id: &[u8; 16],
        code: &str,
        now_unix: u64,
    ) -> Result<Zeroizing<[u8; 32]>, MfaError> {
        Self::verify_totp_with_skew_and_release_pepper(
            store,
            replay_guard,
            vault_id,
            code,
            now_unix,
            DEFAULT_TOTP_SKEW_STEPS,
        )
    }

    /// Legacy single-step convenience helper: verifies a TOTP code with explicit `skew_steps`
    /// and anti-replay enforcement (persisted + in-RAM), releasing `os_mfa_pepper` ONLY on success.
    pub fn verify_totp_with_skew_and_release_pepper<S: MfaSecretStore>(
        store: &S,
        replay_guard: &mut ReplayGuard,
        vault_id: &[u8; 16],
        code: &str,
        now_unix: u64,
        skew_steps: u64,
    ) -> Result<Zeroizing<[u8; 32]>, MfaError> {
        let mut record = store.load_enrollment(vault_id)?;
        check_lockout(&record, now_unix)?;
        let matched_step = verify_totp_code(&record.totp_config, code, now_unix, skew_steps)?;
        if let Some(last_persisted) = record.last_totp_step {
            if matched_step <= last_persisted {
                return Err(MfaError::ReplayDetected);
            }
        }
        replay_guard.check_and_record_totp(vault_id, matched_step)?;
        record.last_totp_step = Some(matched_step);
        store.store_enrollment(vault_id, &record)?;
        Ok(record.os_mfa_pepper.clone())
    }

    /// Legacy single-step convenience helper: verifies a single-use offline recovery code in
    /// constant time, immediately removes its hash from the `MfaSecretStore`, and releases
    /// `os_mfa_pepper` ONLY on success.
    pub fn verify_recovery_code_and_release_pepper<S: MfaSecretStore>(
        store: &S,
        vault_id: &[u8; 16],
        recovery_code: &str,
    ) -> Result<Zeroizing<[u8; 32]>, MfaError> {
        let mut record = store.load_enrollment(vault_id)?;
        verify_and_consume_recovery_code(
            &record.recovery_code_salt,
            &mut record.recovery_code_hashes,
            recovery_code,
        )?;
        store.store_enrollment(vault_id, &record)?;
        Ok(record.os_mfa_pepper.clone())
    }
}
