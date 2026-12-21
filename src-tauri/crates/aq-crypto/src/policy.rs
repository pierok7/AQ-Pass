use serde::{Deserialize, Serialize};

use crate::error::CryptoError;

/// Authenticated bitmask declaring which unlock factors are required for a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FactorPolicyFlags(u32);

impl FactorPolicyFlags {
    pub const PASSWORD: u32 = 1 << 0;
    pub const KEYFILE: u32 = 1 << 1;
    pub const HW_FIDO2_HMAC: u32 = 1 << 2;
    pub const OS_TPM_DPAPI: u32 = 1 << 3;
    pub const EXT_TOTP_GATE: u32 = 1 << 4;

    pub const ALL_KNOWN_MASK: u32 = Self::PASSWORD
        | Self::KEYFILE
        | Self::HW_FIDO2_HMAC
        | Self::OS_TPM_DPAPI
        | Self::EXT_TOTP_GATE;

    /// Constructs a validated `FactorPolicyFlags` from raw `u32` bits.
    pub fn from_bits(bits: u32) -> Result<Self, CryptoError> {
        let flags = Self(bits);
        flags.validate()?;
        Ok(flags)
    }

    /// Constructs a `FactorPolicyFlags` without running validation yet.
    /// Call `validate()` before using in cryptographic operations.
    pub const fn from_bits_raw(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(&self) -> u32 {
        self.0
    }

    pub const fn contains(&self, flag: u32) -> bool {
        (self.0 & flag) == flag
    }

    /// Returns true if either `OS_TPM_DPAPI` or `EXT_TOTP_GATE` is enabled,
    /// both of which bind the unlock to the 256-bit `os_mfa_pepper`.
    pub const fn requires_os_pepper(&self) -> bool {
        self.contains(Self::OS_TPM_DPAPI) || self.contains(Self::EXT_TOTP_GATE)
    }

    /// Validates that no unknown bits are set and that `PASSWORD` is always present.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if (self.0 & !Self::ALL_KNOWN_MASK) != 0 {
            return Err(CryptoError::InvalidFactorPolicy(
                "unknown factor policy bits set",
            ));
        }
        if !self.contains(Self::PASSWORD) {
            return Err(CryptoError::InvalidFactorPolicy(
                "PASSWORD factor flag is mandatory",
            ));
        }
        Ok(())
    }
}

impl Default for FactorPolicyFlags {
    fn default() -> Self {
        Self(Self::PASSWORD)
    }
}
