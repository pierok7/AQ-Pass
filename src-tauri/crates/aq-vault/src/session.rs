use std::fmt;

use aq_crypto::{
    derive_vault_keys, generate_random_bytes, wrap_pepper_with_erk, CryptoError, DerivedKeys,
    EmergencyRecoveryKey, FactorPolicyFlags, KdfParams, Key32, SecretString, UnlockFactors,
    ERK_WRAPPED_PEPPER_LEN, NONCE_LEN,
};
use chrono::Utc;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::VaultError;
use crate::format::{
    open_vault, seal_vault, VaultHeader, AEAD_ALG_XCHACHA20_POLY1305, FORMAT_VERSION,
    FORMAT_VERSION_V2, HW_CHALLENGE_SALT_LEN, KDF_ALG_ARGON2ID,
};
use crate::model::{
    AccountRecoveryCode, EntryMetadata, EntrySecretView, EntrySource, PasswordHistoryItem,
    RecoveryCodeUsedPolicy, VaultEntry, VaultFolder, VaultPayload, SCHEMA_VERSION,
    SCHEMA_VERSION_V1, SCHEMA_VERSION_V2,
};

struct UnlockedState {
    header: VaultHeader,
    payload: VaultPayload,
    keys: DerivedKeys,
}

impl UnlockedState {
    fn zeroize_secrets(&mut self) {
        self.keys.zeroize();
        self.payload.zeroize();
    }
}

/// Staged rekey state produced by [`VaultSession::rekey_preview`] (`CERT-CRIT-02`).
///
/// Holds the candidate header, payload, and newly derived keys without mutating the active
/// `VaultSession`. If dropped without calling [`VaultSession::commit_rekey`] (for example when
/// DPAPI or disk persistence fails), all secret material is zeroized automatically.
pub struct StagedRekey {
    header: VaultHeader,
    payload: VaultPayload,
    keys: DerivedKeys,
}

impl Drop for StagedRekey {
    fn drop(&mut self) {
        self.keys.zeroize();
        self.payload.zeroize();
    }
}

impl fmt::Debug for StagedRekey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedRekey")
            .field("vault_id", &self.payload.vault_id)
            .field("format_version", &self.header.format_version)
            .finish()
    }
}

/// In-RAM vault session holding decrypted payload and derived keys until `lock()` or `Drop`.
pub struct VaultSession {
    state: Option<UnlockedState>,
}

impl VaultSession {
    /// Creates a brand-new unlocked vault session with fresh random `vault_id`, `kdf_salt`,
    /// `nonce`, and (if `HW_FIDO2_HMAC` is set) `hw_challenge_salt`.
    pub fn create_new(
        factors: &UnlockFactors,
        policy: FactorPolicyFlags,
        kdf_params: KdfParams,
    ) -> Result<Self, VaultError> {
        Self::create_new_with_erk(factors, policy, kdf_params, None, None)
    }

    /// Creates a brand-new unlocked vault session (AQVault v2) with optional
    /// `EmergencyRecoveryKey` wrapping (computed internally against the newly generated
    /// `vault_id` so AAD and wrapping key always match the header, `CERT-ALT-07`) and optional
    /// pre-generated `hw_challenge_salt` already used to derive `factors.fido2_hmac_secret`.
    pub fn create_new_with_erk(
        factors: &UnlockFactors,
        policy: FactorPolicyFlags,
        kdf_params: KdfParams,
        erk: Option<&EmergencyRecoveryKey>,
        hw_challenge_salt: Option<[u8; HW_CHALLENGE_SALT_LEN]>,
    ) -> Result<Self, VaultError> {
        policy.validate()?;
        kdf_params.validate_for_runtime()?;

        let vault_uuid = Uuid::new_v4();
        let vault_id = *vault_uuid.as_bytes();
        let kdf_salt = generate_random_bytes::<32>()?;
        let nonce = generate_random_bytes::<NONCE_LEN>()?;

        let resolved_hw_salt = if policy.contains(FactorPolicyFlags::HW_FIDO2_HMAC) {
            match hw_challenge_salt {
                Some(salt) => Some(salt),
                None => Some(generate_random_bytes::<HW_CHALLENGE_SALT_LEN>()?),
            }
        } else if hw_challenge_salt.is_some() {
            return Err(VaultError::MalformedHeader(
                "hw_challenge_salt present without HW_FIDO2_HMAC flag",
            ));
        } else {
            None
        };

        let erk_wrapped_pepper = match erk {
            Some(erk_key) => {
                if !policy.requires_os_pepper() {
                    return Err(VaultError::MalformedHeader(
                        "erk_wrapped_pepper requires OS_TPM_DPAPI or EXT_TOTP_GATE policy flag",
                    ));
                }
                let pepper = factors
                    .os_mfa_pepper
                    .as_ref()
                    .ok_or(CryptoError::MissingFactor("OS_TPM_DPAPI/EXT_TOTP_GATE"))?;
                Some(wrap_pepper_with_erk(erk_key, &vault_id, pepper)?)
            }
            None => None,
        };

        let keys = derive_vault_keys(&vault_id, policy, &kdf_params, &kdf_salt, factors)?;

        let header = VaultHeader {
            format_version: FORMAT_VERSION,
            vault_id,
            kdf_alg: KDF_ALG_ARGON2ID,
            kdf_params,
            kdf_salt,
            aead_alg: AEAD_ALG_XCHACHA20_POLY1305,
            nonce,
            factor_policy_flags: policy,
            hw_challenge_salt: resolved_hw_salt,
            erk_wrapped_pepper,
        };
        let payload = VaultPayload::new(vault_uuid);

        Ok(Self {
            state: Some(UnlockedState {
                header,
                payload,
                keys,
            }),
        })
    }

    /// Opens an existing `.aqp` byte slice into an unlocked in-RAM `VaultSession`.
    pub fn open_from_bytes(data: &[u8], factors: &UnlockFactors) -> Result<Self, VaultError> {
        let (header, payload, keys) = open_vault(data, factors)?;
        Ok(Self {
            state: Some(UnlockedState {
                header,
                payload,
                keys,
            }),
        })
    }

    /// Re-derives keys from `self.header()` and `factors`, comparing `vault_aead_key`
    /// in constant time (`subtle::ConstantTimeEq`) against the active session key (`CERT-CRIT-01`).
    ///
    /// Returns `Ok(())` only if `factors` authenticate against the active unlocked session.
    pub fn verify_current_factors(&self, factors: &UnlockFactors) -> Result<(), VaultError> {
        let state = self.state_ref()?;
        let derived = derive_vault_keys(
            &state.header.vault_id,
            state.header.factor_policy_flags,
            &state.header.kdf_params,
            &state.header.kdf_salt,
            factors,
        )?;
        let matches: bool = derived
            .vault_aead_key
            .as_bytes()
            .ct_eq(state.keys.vault_aead_key.as_bytes())
            .into();
        if matches {
            Ok(())
        } else {
            Err(VaultError::Crypto(CryptoError::AeadDecryptFailure))
        }
    }

    /// Serializes and encrypts the current session state into `.aqp` bytes.
    /// Regenerates a fresh 24-byte CSPRNG nonce on every invocation and automatically
    /// promotes `schema_version` to `SCHEMA_VERSION_V2` when v2 fields are present (`CERT-BAS-04`).
    pub fn seal_to_bytes(&mut self) -> Result<Vec<u8>, VaultError> {
        let state = self.state_mut()?;
        if state.payload.schema_version < SCHEMA_VERSION_V2 && state.payload.has_v2_fields() {
            state.payload.schema_version = SCHEMA_VERSION_V2;
        }
        state.payload.updated_at = Utc::now();
        seal_vault(&mut state.header, &state.payload, &state.keys)
    }

    /// Non-mutating rekey preview (`CERT-CRIT-02` + `CERT-ALT-07`).
    ///
    /// Derives new keys, upgrades `format_version` to `2` and `schema_version` to
    /// `SCHEMA_VERSION`, and seals the payload WITHOUT mutating `self`. The caller MUST
    /// persist DPAPI/disk state first and then call [`Self::commit_rekey`].
    pub fn rekey_preview(
        &self,
        new_factors: &UnlockFactors,
        new_policy: FactorPolicyFlags,
        new_kdf_params: KdfParams,
        new_erk_wrapped_pepper: Option<[u8; ERK_WRAPPED_PEPPER_LEN]>,
        new_hw_challenge_salt: Option<[u8; HW_CHALLENGE_SALT_LEN]>,
    ) -> Result<(StagedRekey, Vec<u8>), VaultError> {
        let candidate_payload = self.state_ref()?.payload.clone();
        self.rekey_preview_with_payload(
            new_factors,
            new_policy,
            new_kdf_params,
            new_erk_wrapped_pepper,
            new_hw_challenge_salt,
            candidate_payload,
        )
    }

    /// Variant of [`Self::rekey_preview`] that seals an explicit `candidate_payload`
    /// (e.g., updating `mfa_pairing_bundle` atomically inside the same AEAD rekey).
    pub fn rekey_preview_with_payload(
        &self,
        new_factors: &UnlockFactors,
        new_policy: FactorPolicyFlags,
        new_kdf_params: KdfParams,
        new_erk_wrapped_pepper: Option<[u8; ERK_WRAPPED_PEPPER_LEN]>,
        new_hw_challenge_salt: Option<[u8; HW_CHALLENGE_SALT_LEN]>,
        mut candidate_payload: VaultPayload,
    ) -> Result<(StagedRekey, Vec<u8>), VaultError> {
        new_policy.validate()?;
        new_kdf_params.validate_for_runtime()?;

        if new_erk_wrapped_pepper.is_some() && !new_policy.requires_os_pepper() {
            return Err(VaultError::MalformedHeader(
                "erk_wrapped_pepper requires OS_TPM_DPAPI or EXT_TOTP_GATE policy flag",
            ));
        }

        let (vault_id, existing_hw_salt) = {
            let state = self.state_ref()?;
            (state.header.vault_id, state.header.hw_challenge_salt)
        };
        if candidate_payload.vault_id.as_bytes() != &vault_id {
            return Err(VaultError::VaultIdMismatch);
        }

        let new_kdf_salt = generate_random_bytes::<32>()?;
        let new_nonce = generate_random_bytes::<NONCE_LEN>()?;
        let resolved_hw_salt = if new_policy.contains(FactorPolicyFlags::HW_FIDO2_HMAC) {
            match new_hw_challenge_salt.or(existing_hw_salt) {
                Some(salt) => Some(salt),
                None => Some(generate_random_bytes::<HW_CHALLENGE_SALT_LEN>()?),
            }
        } else if new_hw_challenge_salt.is_some() {
            return Err(VaultError::MalformedHeader(
                "hw_challenge_salt present without HW_FIDO2_HMAC flag",
            ));
        } else {
            None
        };

        let new_keys = derive_vault_keys(
            &vault_id,
            new_policy,
            &new_kdf_params,
            &new_kdf_salt,
            new_factors,
        )?;

        let mut new_header = VaultHeader {
            format_version: FORMAT_VERSION_V2,
            vault_id,
            kdf_alg: KDF_ALG_ARGON2ID,
            kdf_params: new_kdf_params,
            kdf_salt: new_kdf_salt,
            aead_alg: AEAD_ALG_XCHACHA20_POLY1305,
            nonce: new_nonce,
            factor_policy_flags: new_policy,
            hw_challenge_salt: resolved_hw_salt,
            erk_wrapped_pepper: new_erk_wrapped_pepper,
        };

        candidate_payload.schema_version = SCHEMA_VERSION;
        candidate_payload.updated_at = Utc::now();

        let sealed = seal_vault(&mut new_header, &candidate_payload, &new_keys)?;

        let staged = StagedRekey {
            header: new_header,
            payload: candidate_payload,
            keys: new_keys,
        };

        Ok((staged, sealed))
    }

    /// Atomically commits a previously staged [`StagedRekey`] into the active session
    /// and zeroizes the replaced keys and payload (`CERT-CRIT-02`).
    pub fn commit_rekey(&mut self, mut staged: StagedRekey) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        if staged.header.vault_id != state.header.vault_id
            || staged.payload.vault_id.as_bytes() != &state.header.vault_id
        {
            return Err(VaultError::VaultIdMismatch);
        }
        std::mem::swap(&mut state.keys, &mut staged.keys);
        std::mem::swap(&mut state.payload, &mut staged.payload);
        std::mem::swap(&mut state.header, &mut staged.header);
        // `staged` now holds old keys & old payload and zeroizes them on drop.
        Ok(())
    }

    /// Convenience wrapper around [`Self::rekey_preview`] + [`Self::commit_rekey`].
    ///
    /// For production persistence flows where disk/DPAPI writes can fail, prefer
    /// `rekey_preview` -> persist -> `commit_rekey`.
    pub fn rekey(
        &mut self,
        new_factors: &UnlockFactors,
        new_policy: FactorPolicyFlags,
        new_kdf_params: KdfParams,
        new_erk_wrapped_pepper: Option<[u8; ERK_WRAPPED_PEPPER_LEN]>,
    ) -> Result<Vec<u8>, VaultError> {
        let (staged, sealed) = self.rekey_preview(
            new_factors,
            new_policy,
            new_kdf_params,
            new_erk_wrapped_pepper,
            None,
        )?;
        self.commit_rekey(staged)?;
        Ok(sealed)
    }

    /// Returns a cloned copy of the current decrypted payload for atomic staging workflows.
    pub fn clone_payload(&self) -> Result<VaultPayload, VaultError> {
        Ok(self.state_ref()?.payload.clone())
    }

    /// Returns whether the decrypted payload contains an ADR-005 `MfaPairingBundle`.
    pub fn has_mfa_pairing_bundle(&self) -> Result<bool, VaultError> {
        Ok(self.state_ref()?.payload.mfa_pairing_bundle.is_some())
    }

    /// Returns a cloned copy of the ADR-005 `MfaPairingBundle` from the decrypted payload, if present.
    pub fn mfa_pairing_bundle(&self) -> Result<Option<crate::model::MfaPairingBundle>, VaultError> {
        Ok(self.state_ref()?.payload.mfa_pairing_bundle.clone())
    }

    /// Seals `candidate_payload` with the session's current keys and a fresh nonce without
    /// mutating `self`. Returns `(new_nonce, sealed_aqp_bytes)` so the caller can persist
    /// to disk first and then call `commit_payload`.
    pub fn seal_payload_preview(
        &self,
        candidate_payload: &VaultPayload,
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), VaultError> {
        let state = self.state_ref()?;
        let mut preview_header = state.header.clone();
        let sealed = seal_vault(&mut preview_header, candidate_payload, &state.keys)?;
        Ok((preview_header.nonce, sealed))
    }

    /// Commits a previously staged payload and its sealed nonce into the active session.
    /// Validates `schema_version` (`SCHEMA_VERSION_V1 | SCHEMA_VERSION_V2`) and `vault_id`
    /// before mutating session state (`CERT-BAS-04`).
    pub fn commit_payload(
        &mut self,
        committed_payload: VaultPayload,
        new_nonce: [u8; NONCE_LEN],
    ) -> Result<(), VaultError> {
        if committed_payload.schema_version != SCHEMA_VERSION_V1
            && committed_payload.schema_version != SCHEMA_VERSION_V2
        {
            return Err(VaultError::UnsupportedSchemaVersion(
                committed_payload.schema_version,
            ));
        }
        let state = self.state_mut()?;
        if committed_payload.vault_id.as_bytes() != &state.header.vault_id {
            return Err(VaultError::VaultIdMismatch);
        }
        let mut old_payload = std::mem::replace(&mut state.payload, committed_payload);
        old_payload.zeroize();
        state.header.nonce = new_nonce;
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        self.state.is_some()
    }

    /// Explicitly locks the session and zeroizes all keys and payload secrets in RAM.
    pub fn lock(&mut self) {
        if let Some(mut state) = self.state.take() {
            state.zeroize_secrets();
        }
    }

    pub fn header(&self) -> Result<&VaultHeader, VaultError> {
        Ok(&self.state_ref()?.header)
    }

    pub fn vault_id(&self) -> Result<Uuid, VaultError> {
        Ok(self.state_ref()?.payload.vault_id)
    }

    /// Returns a reference to the domain-separated `backup_mac_key` for backup verification.
    pub fn backup_mac_key(&self) -> Result<&Key32, VaultError> {
        Ok(&self.state_ref()?.keys.backup_mac_key)
    }

    // --- Folder CRUD ---

    pub fn list_folders(&self) -> Result<Vec<VaultFolder>, VaultError> {
        Ok(self.state_ref()?.payload.folders.clone())
    }

    pub fn create_folder(
        &mut self,
        name: String,
        parent_id: Option<Uuid>,
    ) -> Result<VaultFolder, VaultError> {
        if name.trim().is_empty() {
            return Err(VaultError::EmptyFolderName);
        }
        let state = self.state_mut()?;
        if let Some(pid) = parent_id {
            if !state.payload.folders.iter().any(|f| f.id == pid) {
                return Err(VaultError::FolderNotFound(pid));
            }
        }
        let folder = VaultFolder {
            id: Uuid::new_v4(),
            name,
            parent_id,
        };
        state.payload.folders.push(folder.clone());
        state.payload.updated_at = Utc::now();
        Ok(folder)
    }

    pub fn rename_folder(
        &mut self,
        id: Uuid,
        new_name: String,
    ) -> Result<VaultFolder, VaultError> {
        if new_name.trim().is_empty() {
            return Err(VaultError::EmptyFolderName);
        }
        let state = self.state_mut()?;
        let folder = state
            .payload
            .folders
            .iter_mut()
            .find(|f| f.id == id)
            .ok_or(VaultError::FolderNotFound(id))?;
        folder.name = new_name;
        let cloned = folder.clone();
        state.payload.updated_at = Utc::now();
        Ok(cloned)
    }

    pub fn delete_folder(&mut self, id: Uuid) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        let pos = state
            .payload
            .folders
            .iter()
            .position(|f| f.id == id)
            .ok_or(VaultError::FolderNotFound(id))?;
        state.payload.folders.remove(pos);

        // Detach child folders and entries referencing the removed folder
        for folder in &mut state.payload.folders {
            if folder.parent_id == Some(id) {
                folder.parent_id = None;
            }
        }
        for entry in &mut state.payload.entries {
            if entry.folder_id == Some(id) {
                entry.folder_id = None;
            }
        }
        state.payload.updated_at = Utc::now();
        Ok(())
    }

    // --- Entry CRUD ---

    /// Returns Zero-Secret metadata projections for all entries.
    pub fn list_metadata(&self) -> Result<Vec<EntryMetadata>, VaultError> {
        let state = self.state_ref()?;
        Ok(state
            .payload
            .entries
            .iter()
            .map(VaultEntry::to_metadata)
            .collect())
    }

    /// Returns Zero-Secret metadata for a single entry by ID.
    pub fn get_entry_metadata(&self, id: Uuid) -> Result<EntryMetadata, VaultError> {
        let state = self.state_ref()?;
        state
            .payload
            .entries
            .iter()
            .find(|e| e.id == id)
            .map(VaultEntry::to_metadata)
            .ok_or(VaultError::EntryNotFound(id))
    }

    /// On-demand secret retrieval for a single entry by ID (Zero-Secret Frontend pattern).
    pub fn get_entry_secret_by_id(&self, id: Uuid) -> Result<EntrySecretView, VaultError> {
        let state = self.state_ref()?;
        state
            .payload
            .entries
            .iter()
            .find(|e| e.id == id)
            .map(VaultEntry::to_secret_view)
            .ok_or(VaultError::EntryNotFound(id))
    }

    /// Read-only iterator borrowing entries with a configured `totp_uri` without cloning
    /// `VaultPayload` or copying secret material (`CERT-ALT-09`).
    pub fn iter_totp_entries(&self) -> Result<impl Iterator<Item = &VaultEntry>, VaultError> {
        let state = self.state_ref()?;
        Ok(state
            .payload
            .entries
            .iter()
            .filter(|e| e.totp_uri.is_some()))
    }

    pub fn entry_count(&self) -> Result<usize, VaultError> {
        Ok(self.state_ref()?.payload.entries.len())
    }

    pub fn add_entry(&mut self, entry: VaultEntry) -> Result<Uuid, VaultError> {
        let state = self.state_mut()?;
        if state.payload.entries.iter().any(|e| e.id == entry.id) {
            return Err(VaultError::DuplicateEntry(entry.id));
        }
        if let Some(fid) = entry.folder_id {
            if !state.payload.folders.iter().any(|f| f.id == fid) {
                return Err(VaultError::FolderNotFound(fid));
            }
        }
        let id = entry.id;
        state.payload.entries.push(entry);
        state.payload.updated_at = Utc::now();
        Ok(id)
    }

    /// Updates an existing entry. If `password` changed, automatically appends the
    /// previous password to `password_history` with the current UTC timestamp.
    ///
    /// Replaces `mfa_recovery_codes` and `favorite` verbatim (for direct user editing).
    /// Import/merge flows should use [`Self::update_entry_preserving_mfa_and_favorite`].
    pub fn update_entry(&mut self, updated: VaultEntry) -> Result<(), VaultError> {
        self.update_entry_inner(updated, false)
    }

    /// Updates an existing entry while preserving existing `mfa_recovery_codes` (when
    /// `updated.mfa_recovery_codes` is empty) and `favorite` flag (`CERT-MED-03`).
    ///
    /// Intended for deduplication/merge import pipelines so re-importing credentials from
    /// external formats never wipes account MFA recovery codes or user favorites.
    pub fn update_entry_preserving_mfa_and_favorite(
        &mut self,
        updated: VaultEntry,
    ) -> Result<(), VaultError> {
        self.update_entry_inner(updated, true)
    }

    fn update_entry_inner(
        &mut self,
        mut updated: VaultEntry,
        preserve_mfa_and_favorite: bool,
    ) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        if let Some(fid) = updated.folder_id {
            if !state.payload.folders.iter().any(|f| f.id == fid) {
                return Err(VaultError::FolderNotFound(fid));
            }
        }

        let existing = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == updated.id)
            .ok_or(VaultError::EntryNotFound(updated.id))?;

        let now = Utc::now();
        let mut history = existing.password_history.clone();
        if existing.password != updated.password && !existing.password.is_empty() {
            history.push(PasswordHistoryItem {
                password: existing.password.clone(),
                changed_at: now,
            });
        }
        if preserve_mfa_and_favorite {
            if updated.mfa_recovery_codes.is_empty() && !existing.mfa_recovery_codes.is_empty() {
                updated.mfa_recovery_codes = existing.mfa_recovery_codes.clone();
            }
            updated.favorite = updated.favorite || existing.favorite;
        }
        updated.created_at = existing.created_at;
        updated.updated_at = now;
        updated.password_history = history;

        *existing = updated;
        state.payload.updated_at = now;
        Ok(())
    }

    pub fn delete_entry(&mut self, id: Uuid) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        let pos = state
            .payload
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or(VaultError::EntryNotFound(id))?;
        let mut removed = state.payload.entries.remove(pos);
        removed.zeroize();
        state.payload.updated_at = Utc::now();
        Ok(())
    }

    // --- Schema v2 Helpers: MFA Recovery Codes & EntrySource Promotion ---

    pub fn recovery_code_used_policy(&self) -> Result<RecoveryCodeUsedPolicy, VaultError> {
        Ok(self.state_ref()?.payload.recovery_code_used_policy)
    }

    pub fn set_recovery_code_used_policy(
        &mut self,
        policy: RecoveryCodeUsedPolicy,
    ) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        state.payload.recovery_code_used_policy = policy;
        state.payload.updated_at = Utc::now();
        Ok(())
    }

    /// Appends one or more MFA recovery codes to an entry and returns their generated UUIDs.
    pub fn add_recovery_codes(
        &mut self,
        entry_id: Uuid,
        codes: Vec<SecretString>,
    ) -> Result<Vec<Uuid>, VaultError> {
        let state = self.state_mut()?;
        let entry = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or(VaultError::EntryNotFound(entry_id))?;

        let mut ids = Vec::with_capacity(codes.len());
        for code in codes {
            let item = AccountRecoveryCode::new(code);
            ids.push(item.id);
            entry.mfa_recovery_codes.push(item);
        }
        let now = Utc::now();
        entry.updated_at = now;
        state.payload.updated_at = now;
        Ok(ids)
    }

    /// Marks an entry's MFA recovery code as used according to the vault's
    /// `RecoveryCodeUsedPolicy` (`MarkStruckThrough` sets `used_at`, `DeletePermanently`
    /// removes and zeroizes the code).
    pub fn mark_recovery_code_used(
        &mut self,
        entry_id: Uuid,
        code_id: Uuid,
    ) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        let policy = state.payload.recovery_code_used_policy;
        let entry = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or(VaultError::EntryNotFound(entry_id))?;

        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_id)
            .ok_or(VaultError::RecoveryCodeNotFound(code_id))?;

        let now = Utc::now();
        match policy {
            RecoveryCodeUsedPolicy::MarkStruckThrough => {
                entry.mfa_recovery_codes[pos].used_at = Some(now);
            }
            RecoveryCodeUsedPolicy::DeletePermanently => {
                let mut removed = entry.mfa_recovery_codes.remove(pos);
                removed.zeroize();
            }
        }
        entry.updated_at = now;
        state.payload.updated_at = now;
        Ok(())
    }

    /// Removes a single MFA recovery code from an entry (active or already used)
    /// and explicitly zeroizes the removed secret.
    pub fn delete_recovery_code(
        &mut self,
        entry_id: Uuid,
        code_id: Uuid,
    ) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        let entry = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or(VaultError::EntryNotFound(entry_id))?;

        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_id)
            .ok_or(VaultError::RecoveryCodeNotFound(code_id))?;

        let mut removed = entry.mfa_recovery_codes.remove(pos);
        removed.code.zeroize();
        removed.zeroize();
        let now = Utc::now();
        entry.updated_at = now;
        state.payload.updated_at = now;
        Ok(())
    }

    /// Updates the secret value of an existing MFA recovery code, rejecting empty/whitespace
    /// values and explicitly zeroizing both the old secret and any rejected input.
    pub fn update_recovery_code(
        &mut self,
        entry_id: Uuid,
        code_id: Uuid,
        mut new_code: SecretString,
    ) -> Result<(), VaultError> {
        let trimmed = new_code.expose_secret().trim().to_owned();
        new_code.zeroize();
        if trimmed.is_empty() {
            return Err(VaultError::EmptyRecoveryCode);
        }
        let replacement = SecretString::from(trimmed);

        let state = self.state_mut()?;
        let entry = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or(VaultError::EntryNotFound(entry_id))?;

        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_id)
            .ok_or(VaultError::RecoveryCodeNotFound(code_id))?;

        let mut old = std::mem::replace(&mut entry.mfa_recovery_codes[pos].code, replacement);
        old.zeroize();
        let now = Utc::now();
        entry.updated_at = now;
        state.payload.updated_at = now;
        Ok(())
    }

    /// Restores a previously marked-as-used MFA recovery code back to unused (`used_at = None`).
    pub fn restore_recovery_code_unused(
        &mut self,
        entry_id: Uuid,
        code_id: Uuid,
    ) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        let entry = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or(VaultError::EntryNotFound(entry_id))?;

        let pos = entry
            .mfa_recovery_codes
            .iter()
            .position(|c| c.id == code_id)
            .ok_or(VaultError::RecoveryCodeNotFound(code_id))?;

        entry.mfa_recovery_codes[pos].used_at = None;
        let now = Utc::now();
        entry.updated_at = now;
        state.payload.updated_at = now;
        Ok(())
    }

    /// Removes and explicitly zeroizes all MFA recovery codes on an entry,
    /// returning the number of codes removed.
    pub fn clear_recovery_codes(&mut self, entry_id: Uuid) -> Result<usize, VaultError> {
        let state = self.state_mut()?;
        let entry = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or(VaultError::EntryNotFound(entry_id))?;

        let count = entry.mfa_recovery_codes.len();
        if count > 0 {
            for mut rc in entry.mfa_recovery_codes.drain(..) {
                rc.code.zeroize();
                rc.zeroize();
            }
            let now = Utc::now();
            entry.updated_at = now;
            state.payload.updated_at = now;
        }
        Ok(count)
    }

    /// Promotes an entry from `EntrySource::ChromeProfile { .. }` to `EntrySource::Primary`.
    pub fn promote_entry_to_primary(&mut self, entry_id: Uuid) -> Result<(), VaultError> {
        let state = self.state_mut()?;
        let entry = state
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or(VaultError::EntryNotFound(entry_id))?;

        entry.source_namespace = EntrySource::Primary;
        let now = Utc::now();
        entry.updated_at = now;
        state.payload.updated_at = now;
        Ok(())
    }

    fn state_ref(&self) -> Result<&UnlockedState, VaultError> {
        self.state.as_ref().ok_or(VaultError::SessionLocked)
    }

    fn state_mut(&mut self) -> Result<&mut UnlockedState, VaultError> {
        self.state.as_mut().ok_or(VaultError::SessionLocked)
    }
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.lock();
    }
}

impl fmt::Debug for VaultSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSession")
            .field("unlocked", &self.is_unlocked())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_session_with_entry_and_totp() -> (VaultSession, Uuid) {
        let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
        let factors = UnlockFactors::with_password("rc-crud-test-pw");
        let mut session =
            VaultSession::create_new(&factors, policy, KdfParams::for_testing()).unwrap();
        let mut entry = VaultEntry::new("Example", "user@example.com", "Secret!1");
        entry.totp_uri = Some(SecretString::from(
            "otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        ));
        let entry_id = session.add_entry(entry).unwrap();
        (session, entry_id)
    }

    #[test]
    fn recovery_code_update_restore_delete_and_clear_preserve_totp_and_policy() {
        let (mut session, entry_id) = test_session_with_entry_and_totp();
        let expected_totp =
            "otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";

        let ids = session
            .add_recovery_codes(
                entry_id,
                vec![
                    SecretString::from("RC-1111"),
                    SecretString::from("RC-2222"),
                    SecretString::from("RC-3333"),
                ],
            )
            .unwrap();
        assert_eq!(ids.len(), 3);
        assert_eq!(
            session.recovery_code_used_policy().unwrap(),
            RecoveryCodeUsedPolicy::MarkStruckThrough
        );

        // Update trims surrounding whitespace and rejects empty/whitespace-only inputs.
        session
            .update_recovery_code(entry_id, ids[0], SecretString::from("  RC-1111-NEW  "))
            .unwrap();
        let err_empty =
            session.update_recovery_code(entry_id, ids[0], SecretString::from("   \t  "));
        assert!(matches!(err_empty, Err(VaultError::EmptyRecoveryCode)));
        let err_missing_update =
            session.update_recovery_code(entry_id, Uuid::new_v4(), SecretString::from("RC-XXXX"));
        assert!(matches!(
            err_missing_update,
            Err(VaultError::RecoveryCodeNotFound(_))
        ));
        let view = session.get_entry_secret_by_id(entry_id).unwrap();
        assert_eq!(
            view.mfa_recovery_codes
                .iter()
                .find(|c| c.id == ids[0])
                .unwrap()
                .code
                .expose_secret(),
            "RC-1111-NEW"
        );

        // Mark code used under MarkStruckThrough, then restore to unused.
        session.mark_recovery_code_used(entry_id, ids[0]).unwrap();
        let meta = session.get_entry_metadata(entry_id).unwrap();
        assert_eq!(meta.recovery_codes_total, 3);
        assert_eq!(meta.recovery_codes_remaining, 2);

        session
            .restore_recovery_code_unused(entry_id, ids[0])
            .unwrap();
        let meta = session.get_entry_metadata(entry_id).unwrap();
        assert_eq!(meta.recovery_codes_total, 3);
        assert_eq!(meta.recovery_codes_remaining, 3);
        let err_missing_restore = session.restore_recovery_code_unused(entry_id, Uuid::new_v4());
        assert!(matches!(
            err_missing_restore,
            Err(VaultError::RecoveryCodeNotFound(_))
        ));

        // Delete active code and already-used code; nonexistent returns RecoveryCodeNotFound.
        session.delete_recovery_code(entry_id, ids[1]).unwrap();
        session.mark_recovery_code_used(entry_id, ids[2]).unwrap();
        session.delete_recovery_code(entry_id, ids[2]).unwrap();
        let err_missing_delete = session.delete_recovery_code(entry_id, ids[2]);
        assert!(matches!(
            err_missing_delete,
            Err(VaultError::RecoveryCodeNotFound(_))
        ));

        let meta = session.get_entry_metadata(entry_id).unwrap();
        assert_eq!(meta.recovery_codes_total, 1);
        assert_eq!(meta.recovery_codes_remaining, 1);

        // Add more and clear all codes.
        session
            .add_recovery_codes(
                entry_id,
                vec![SecretString::from("RC-4444"), SecretString::from("RC-5555")],
            )
            .unwrap();
        let cleared = session.clear_recovery_codes(entry_id).unwrap();
        assert_eq!(cleared, 3);
        assert_eq!(session.clear_recovery_codes(entry_id).unwrap(), 0);

        let view_after = session.get_entry_secret_by_id(entry_id).unwrap();
        assert!(view_after.mfa_recovery_codes.is_empty());
        assert_eq!(
            view_after
                .totp_uri
                .as_ref()
                .map(|s| s.expose_secret()),
            Some(expected_totp)
        );
        assert_eq!(
            session.recovery_code_used_policy().unwrap(),
            RecoveryCodeUsedPolicy::MarkStruckThrough
        );
    }
}
