use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical redaction marker emitted by `Debug` and `Display` for secret wrappers.
pub const REDACTED: &str = "[REDACTED]";

/// Generic zeroizing wrapper whose `Debug` and `Display` always emit `[REDACTED]`.
///
/// Ensures wrapped secrets are wiped from memory on drop and never leak into logs.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Redacted<T: Zeroize>(T);

impl<T: Zeroize> Redacted<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }

    pub fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> From<T> for Redacted<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: Zeroize> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T: Zeroize> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Returns `true` if any non-empty secret in `secrets` appears verbatim in `log_output`.
///
/// Designed for anti-leak security tests and log redaction audits.
pub fn contains_any_secret(log_output: &str, secrets: &[&str]) -> bool {
    secrets
        .iter()
        .any(|secret| !secret.is_empty() && log_output.contains(secret))
}

/// Returns all non-empty secrets from `secrets` that were found verbatim in `log_output`.
pub fn find_leaked_secrets<'a>(log_output: &str, secrets: &[&'a str]) -> Vec<&'a str> {
    secrets
        .iter()
        .copied()
        .filter(|secret| !secret.is_empty() && log_output.contains(secret))
        .collect()
}
