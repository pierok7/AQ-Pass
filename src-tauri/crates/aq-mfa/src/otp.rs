use std::collections::HashMap;
use std::fmt;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::MfaError;

const REDACTED: &str = "[REDACTED]";
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub const DEFAULT_TOTP_PERIOD: u64 = 30;
pub const DEFAULT_OTP_DIGITS: u8 = 6;
pub const DEFAULT_TOTP_SKEW_STEPS: u64 = 1;

/// Supported HMAC algorithms for RFC 4226 / RFC 6238.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    pub fn as_uri_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    pub fn from_uri_str(s: &str) -> Result<Self, MfaError> {
        match s.to_ascii_uppercase().as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(MfaError::InvalidOtpAuthUri("unsupported algorithm")),
        }
    }

    pub fn recommended_seed_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }
}

/// Zeroizing, redacted OTP seed wrapper.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OtpSeed(Zeroizing<Vec<u8>>);

impl OtpSeed {
    pub fn new(bytes: Vec<u8>) -> Result<Self, MfaError> {
        if bytes.is_empty() {
            return Err(MfaError::InvalidConfig("OTP seed cannot be empty"));
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn generate_random(len: usize) -> Result<Self, MfaError> {
        if len < 16 {
            return Err(MfaError::InvalidConfig(
                "OTP seed length must be at least 16 bytes",
            ));
        }
        let mut buf = Zeroizing::new(vec![0u8; len]);
        getrandom::getrandom(&mut buf).map_err(|e| MfaError::RngFailure(e.to_string()))?;
        Ok(Self(buf))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn to_base32(&self) -> Zeroizing<String> {
        Zeroizing::new(base32_encode(self.0.as_slice()))
    }

    pub fn from_base32(encoded: &str) -> Result<Self, MfaError> {
        let decoded = base32_decode(encoded)?;
        if decoded.is_empty() {
            return Err(MfaError::InvalidBase32("decoded seed is empty"));
        }
        Ok(Self(decoded))
    }
}

impl PartialEq for OtpSeed {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl Eq for OtpSeed {}

impl fmt::Debug for OtpSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for OtpSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Serialize for OtpSeed {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = Zeroizing::new(hex::encode(self.as_bytes()));
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for OtpSeed {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Zeroizing::new(String::deserialize(deserializer)?);
        let bytes = hex::decode(raw.as_str()).map_err(serde::de::Error::custom)?;
        Self::new(bytes).map_err(serde::de::Error::custom)
    }
}

/// TOTP (RFC 6238) configuration with redacted Debug/Display and ZeroizeOnDrop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub seed: OtpSeed,
    #[zeroize(skip)]
    pub algorithm: OtpAlgorithm,
    #[zeroize(skip)]
    pub digits: u8,
    #[zeroize(skip)]
    pub period: u64,
}

impl TotpConfig {
    pub fn new(
        seed: OtpSeed,
        algorithm: OtpAlgorithm,
        digits: u8,
        period: u64,
    ) -> Result<Self, MfaError> {
        let cfg = Self {
            seed,
            algorithm,
            digits,
            period,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn generate_random(
        algorithm: OtpAlgorithm,
        digits: u8,
        period: u64,
    ) -> Result<Self, MfaError> {
        let seed = OtpSeed::generate_random(algorithm.recommended_seed_len())?;
        Self::new(seed, algorithm, digits, period)
    }

    pub fn validate(&self) -> Result<(), MfaError> {
        if self.seed.as_bytes().is_empty() {
            return Err(MfaError::InvalidConfig("TOTP seed cannot be empty"));
        }
        validate_digits(self.digits)?;
        if self.period == 0 {
            return Err(MfaError::InvalidConfig("TOTP period must be > 0"));
        }
        Ok(())
    }
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("seed", &REDACTED)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish()
    }
}

impl fmt::Display for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// HOTP (RFC 4226) configuration with redacted Debug/Display and ZeroizeOnDrop.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HotpConfig {
    pub seed: OtpSeed,
    #[zeroize(skip)]
    pub algorithm: OtpAlgorithm,
    #[zeroize(skip)]
    pub digits: u8,
    #[zeroize(skip)]
    pub counter: u64,
}

impl HotpConfig {
    pub fn new(
        seed: OtpSeed,
        algorithm: OtpAlgorithm,
        digits: u8,
        counter: u64,
    ) -> Result<Self, MfaError> {
        let cfg = Self {
            seed,
            algorithm,
            digits,
            counter,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), MfaError> {
        if self.seed.as_bytes().is_empty() {
            return Err(MfaError::InvalidConfig("HOTP seed cannot be empty"));
        }
        validate_digits(self.digits)?;
        Ok(())
    }
}

impl fmt::Debug for HotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HotpConfig")
            .field("seed", &REDACTED)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("counter", &self.counter)
            .finish()
    }
}

impl fmt::Display for HotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Mode for `otpauth://` URIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpAuthMode {
    Totp { period: u64 },
    Hotp { counter: u64 },
}

/// Parsed or buildable `otpauth://totp/...` or `otpauth://hotp/...` enrollment URI.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OtpAuthUri {
    #[zeroize(skip)]
    pub mode: OtpAuthMode,
    #[zeroize(skip)]
    pub label: String,
    #[zeroize(skip)]
    pub issuer: Option<String>,
    pub seed: OtpSeed,
    #[zeroize(skip)]
    pub algorithm: OtpAlgorithm,
    #[zeroize(skip)]
    pub digits: u8,
}

impl OtpAuthUri {
    pub fn from_totp(
        config: &TotpConfig,
        label: impl Into<String>,
        issuer: Option<String>,
    ) -> Result<Self, MfaError> {
        config.validate()?;
        let label = label.into();
        if label.trim().is_empty() {
            return Err(MfaError::InvalidOtpAuthUri("label cannot be empty"));
        }
        Ok(Self {
            mode: OtpAuthMode::Totp {
                period: config.period,
            },
            label,
            issuer,
            seed: config.seed.clone(),
            algorithm: config.algorithm,
            digits: config.digits,
        })
    }

    pub fn from_hotp(
        config: &HotpConfig,
        label: impl Into<String>,
        issuer: Option<String>,
    ) -> Result<Self, MfaError> {
        config.validate()?;
        let label = label.into();
        if label.trim().is_empty() {
            return Err(MfaError::InvalidOtpAuthUri("label cannot be empty"));
        }
        Ok(Self {
            mode: OtpAuthMode::Hotp {
                counter: config.counter,
            },
            label,
            issuer,
            seed: config.seed.clone(),
            algorithm: config.algorithm,
            digits: config.digits,
        })
    }

    /// Generates an `otpauth://` URI string wrapped in `Zeroizing<String>`.
    /// Never persist this URI into `.aqp` or logs.
    pub fn to_uri_string(&self) -> Result<Zeroizing<String>, MfaError> {
        validate_digits(self.digits)?;
        if self.label.trim().is_empty() {
            return Err(MfaError::InvalidOtpAuthUri("label cannot be empty"));
        }
        let kind = match self.mode {
            OtpAuthMode::Totp { period } => {
                if period == 0 {
                    return Err(MfaError::InvalidOtpAuthUri("period must be > 0"));
                }
                "totp"
            }
            OtpAuthMode::Hotp { .. } => "hotp",
        };

        let secret_b32 = self.seed.to_base32();
        let encoded_label = percent_encode(&self.label);
        let mut uri = Zeroizing::new(format!(
            "otpauth://{kind}/{encoded_label}?secret={}",
            secret_b32.as_str()
        ));

        if let Some(ref issuer) = self.issuer {
            if !issuer.is_empty() {
                uri.push_str("&issuer=");
                uri.push_str(&percent_encode(issuer));
            }
        }
        uri.push_str("&algorithm=");
        uri.push_str(self.algorithm.as_uri_str());
        uri.push_str(&format!("&digits={}", self.digits));

        match self.mode {
            OtpAuthMode::Totp { period } => {
                uri.push_str(&format!("&period={period}"));
            }
            OtpAuthMode::Hotp { counter } => {
                uri.push_str(&format!("&counter={counter}"));
            }
        }
        Ok(uri)
    }

    /// Parses an `otpauth://totp/...` or `otpauth://hotp/...` URI.
    pub fn parse(uri: &str) -> Result<Self, MfaError> {
        let rest = uri
            .strip_prefix("otpauth://")
            .ok_or(MfaError::InvalidOtpAuthUri("missing otpauth:// scheme"))?;

        let (path_part, query_part) = rest
            .split_once('?')
            .ok_or(MfaError::InvalidOtpAuthUri("missing query string"))?;

        let (kind, raw_label) = path_part
            .split_once('/')
            .ok_or(MfaError::InvalidOtpAuthUri("missing label path"))?;

        let label = percent_decode(raw_label)?;
        if label.trim().is_empty() {
            return Err(MfaError::InvalidOtpAuthUri("label cannot be empty"));
        }

        let mut secret: Option<OtpSeed> = None;
        let mut issuer: Option<String> = None;
        let mut algorithm = OtpAlgorithm::Sha1;
        let mut digits = DEFAULT_OTP_DIGITS;
        let mut period = DEFAULT_TOTP_PERIOD;
        let mut counter: Option<u64> = None;

        for pair in query_part.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair
                .split_once('=')
                .ok_or(MfaError::InvalidOtpAuthUri("malformed query parameter"))?;
            match k {
                "secret" => {
                    let dec_v = Zeroizing::new(percent_decode(v)?);
                    secret = Some(OtpSeed::from_base32(&dec_v)?);
                }
                "issuer" => {
                    let dec_v = percent_decode(v)?;
                    if !dec_v.is_empty() {
                        issuer = Some(dec_v);
                    }
                }
                "algorithm" => {
                    algorithm = OtpAlgorithm::from_uri_str(&percent_decode(v)?)?;
                }
                "digits" => {
                    digits = v
                        .parse::<u8>()
                        .map_err(|_| MfaError::InvalidOtpAuthUri("invalid digits value"))?;
                    validate_digits(digits)?;
                }
                "period" => {
                    period = v
                        .parse::<u64>()
                        .map_err(|_| MfaError::InvalidOtpAuthUri("invalid period value"))?;
                    if period == 0 {
                        return Err(MfaError::InvalidOtpAuthUri("period must be > 0"));
                    }
                }
                "counter" => {
                    counter = Some(
                        v.parse::<u64>()
                            .map_err(|_| MfaError::InvalidOtpAuthUri("invalid counter value"))?,
                    );
                }
                _ => {
                    // Ignore unknown optional query parameters per Key Uri Format spec.
                }
            }
        }

        let seed = secret.ok_or(MfaError::InvalidOtpAuthUri("missing secret parameter"))?;

        let mode = match kind {
            "totp" => OtpAuthMode::Totp { period },
            "hotp" => {
                let c = counter.ok_or(MfaError::InvalidOtpAuthUri(
                    "missing counter parameter for HOTP",
                ))?;
                OtpAuthMode::Hotp { counter: c }
            }
            _ => return Err(MfaError::InvalidOtpAuthUri("unsupported otpauth type")),
        };

        Ok(Self {
            mode,
            label,
            issuer,
            seed,
            algorithm,
            digits,
        })
    }

    pub fn to_totp_config(&self) -> Result<TotpConfig, MfaError> {
        match self.mode {
            OtpAuthMode::Totp { period } => {
                TotpConfig::new(self.seed.clone(), self.algorithm, self.digits, period)
            }
            OtpAuthMode::Hotp { .. } => {
                Err(MfaError::InvalidOtpAuthUri("URI is HOTP, expected TOTP"))
            }
        }
    }

    pub fn to_hotp_config(&self) -> Result<HotpConfig, MfaError> {
        match self.mode {
            OtpAuthMode::Hotp { counter } => {
                HotpConfig::new(self.seed.clone(), self.algorithm, self.digits, counter)
            }
            OtpAuthMode::Totp { .. } => {
                Err(MfaError::InvalidOtpAuthUri("URI is TOTP, expected HOTP"))
            }
        }
    }
}

impl fmt::Debug for OtpAuthUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpAuthUri")
            .field("mode", &self.mode)
            .field("label", &self.label)
            .field("issuer", &self.issuer)
            .field("seed", &REDACTED)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .finish()
    }
}

impl fmt::Display for OtpAuthUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

fn validate_digits(digits: u8) -> Result<(), MfaError> {
    if digits == 6 || digits == 8 {
        Ok(())
    } else {
        Err(MfaError::InvalidConfig("OTP digits must be 6 or 8"))
    }
}

/// Encodes bytes as unpadded uppercase RFC 4648 Base32 (standard for `otpauth://` secrets).
pub fn base32_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }

    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }

    out
}

/// Decodes RFC 4648 Base32 (case-insensitive, ignores ASCII whitespace and `=` padding).
pub fn base32_decode(input: &str) -> Result<Zeroizing<Vec<u8>>, MfaError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    let mut saw_padding = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            return Err(MfaError::InvalidBase32("data after padding"));
        }
        let val: u32 = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(b - b'2') + 26,
            _ => return Err(MfaError::InvalidBase32("invalid Base32 character")),
        };

        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    // Remaining trailing bits (if any) must be zero per RFC 4648 canonical decoding.
    if bits_left > 0 && (buffer & ((1u32 << bits_left) - 1)) != 0 {
        return Err(MfaError::InvalidBase32("non-zero trailing bits"));
    }

    Ok(out)
}

/// Computes an RFC 4226 HOTP code (6 or 8 digits) for the given counter and HMAC algorithm.
pub fn hotp_code(
    secret: &[u8],
    counter: u64,
    algorithm: OtpAlgorithm,
    digits: u8,
) -> Result<String, MfaError> {
    if secret.is_empty() {
        return Err(MfaError::InvalidConfig("OTP secret cannot be empty"));
    }
    validate_digits(digits)?;

    let counter_bytes = counter.to_be_bytes();
    let digest = Zeroizing::new(match algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret)
                .map_err(|_| MfaError::InvalidConfig("invalid HMAC-SHA1 key"))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .map_err(|_| MfaError::InvalidConfig("invalid HMAC-SHA256 key"))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret)
                .map_err(|_| MfaError::InvalidConfig("invalid HMAC-SHA512 key"))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    });

    let offset = (digest[digest.len() - 1] & 0x0F) as usize;
    let bin_code: u32 = (u32::from(digest[offset] & 0x7F) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo: u32 = match digits {
        6 => 1_000_000,
        8 => 100_000_000,
        _ => unreachable!("digits validated above"),
    };

    let code_num = bin_code % modulo;
    Ok(format!("{:0width$}", code_num, width = digits as usize))
}

/// Computes the TOTP time step `floor(unix_timestamp / period)`.
pub fn totp_step(unix_timestamp: u64, period: u64) -> Result<u64, MfaError> {
    if period == 0 {
        return Err(MfaError::InvalidConfig("TOTP period must be > 0"));
    }
    Ok(unix_timestamp / period)
}

/// Computes an RFC 6238 TOTP code at `unix_timestamp`.
pub fn totp_code(config: &TotpConfig, unix_timestamp: u64) -> Result<String, MfaError> {
    config.validate()?;
    let step = totp_step(unix_timestamp, config.period)?;
    hotp_code(config.seed.as_bytes(), step, config.algorithm, config.digits)
}

/// Verifies a TOTP code within `±skew_steps` using constant-time comparison.
/// Returns the matched `time_step` on success.
pub fn verify_totp_code(
    config: &TotpConfig,
    candidate_code: &str,
    unix_timestamp: u64,
    skew_steps: u64,
) -> Result<u64, MfaError> {
    config.validate()?;
    let trimmed = candidate_code.trim();
    if trimmed.len() != config.digits as usize || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MfaError::InvalidOtpCode);
    }

    let current_step = totp_step(unix_timestamp, config.period)?;
    let start_step = current_step.saturating_sub(skew_steps);
    let end_step = current_step.saturating_add(skew_steps);

    let mut matched_step: Option<u64> = None;
    for step in start_step..=end_step {
        let expected = Zeroizing::new(hotp_code(
            config.seed.as_bytes(),
            step,
            config.algorithm,
            config.digits,
        )?);
        let is_eq: bool = expected.as_bytes().ct_eq(trimmed.as_bytes()).into();
        if is_eq && matched_step.is_none() {
            matched_step = Some(step);
        }
    }

    matched_step.ok_or(MfaError::InvalidOtpCode)
}

/// Verifies an HOTP code within `config.counter..=config.counter + lookahead` using constant-time comparison.
/// Returns the matched `counter` on success.
pub fn verify_hotp_code(
    config: &HotpConfig,
    candidate_code: &str,
    lookahead: u64,
) -> Result<u64, MfaError> {
    config.validate()?;
    let trimmed = candidate_code.trim();
    if trimmed.len() != config.digits as usize || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MfaError::InvalidOtpCode);
    }

    let end_counter = config.counter.saturating_add(lookahead);
    let mut matched_counter: Option<u64> = None;
    for counter in config.counter..=end_counter {
        let expected = Zeroizing::new(hotp_code(
            config.seed.as_bytes(),
            counter,
            config.algorithm,
            config.digits,
        )?);
        let is_eq: bool = expected.as_bytes().ct_eq(trimmed.as_bytes()).into();
        if is_eq && matched_counter.is_none() {
            matched_counter = Some(counter);
        }
    }

    matched_counter.ok_or(MfaError::InvalidOtpCode)
}

/// In-RAM anti-replay guard tracking the last accepted TOTP `time_step` and HOTP `counter`
/// per `vault_id`. Rejects reuse of the same code or any step/counter `<=` last accepted.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    last_totp_step: HashMap<[u8; 16], u64>,
    last_hotp_counter: HashMap<[u8; 16], u64>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an isolated ephemeral `ReplayGuard` (e.g., for `verify_backup_restore` flows
    /// that must not share replay state with the primary vault unlock guard).
    pub fn new_ephemeral() -> Self {
        Self::default()
    }

    /// Checks whether `matched_step` is strictly greater than the last recorded TOTP step
    /// WITHOUT mutating the guard. Call `record_totp_step` after post-Argon2id commit.
    pub fn check_totp_readonly(
        &self,
        vault_id: &[u8; 16],
        matched_step: u64,
    ) -> Result<(), MfaError> {
        if let Some(&last_step) = self.last_totp_step.get(vault_id) {
            if matched_step <= last_step {
                return Err(MfaError::ReplayDetected);
            }
        }
        Ok(())
    }

    /// Records `matched_step` monotonically as the latest accepted TOTP step in RAM.
    pub fn record_totp_step(&mut self, vault_id: &[u8; 16], matched_step: u64) {
        match self.last_totp_step.get_mut(vault_id) {
            Some(last) => {
                if matched_step > *last {
                    *last = matched_step;
                }
            }
            None => {
                self.last_totp_step.insert(*vault_id, matched_step);
            }
        }
    }

    pub fn check_and_record_totp(
        &mut self,
        vault_id: &[u8; 16],
        matched_step: u64,
    ) -> Result<(), MfaError> {
        self.check_totp_readonly(vault_id, matched_step)?;
        self.record_totp_step(vault_id, matched_step);
        Ok(())
    }

    pub fn check_and_record_hotp(
        &mut self,
        vault_id: &[u8; 16],
        matched_counter: u64,
    ) -> Result<(), MfaError> {
        if let Some(&last_counter) = self.last_hotp_counter.get(vault_id) {
            if matched_counter <= last_counter {
                return Err(MfaError::ReplayDetected);
            }
        }
        self.last_hotp_counter.insert(*vault_id, matched_counter);
        Ok(())
    }

    pub fn last_totp_step(&self, vault_id: &[u8; 16]) -> Option<u64> {
        self.last_totp_step.get(vault_id).copied()
    }

    pub fn last_hotp_counter(&self, vault_id: &[u8; 16]) -> Option<u64> {
        self.last_hotp_counter.get(vault_id).copied()
    }

    pub fn clear_vault(&mut self, vault_id: &[u8; 16]) {
        self.last_totp_step.remove(vault_id);
        self.last_hotp_counter.remove(vault_id);
    }

    pub fn clear_all(&mut self) {
        self.last_totp_step.clear();
        self.last_hotp_counter.clear();
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, MfaError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(MfaError::InvalidOtpAuthUri("truncated percent escape"));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| MfaError::InvalidOtpAuthUri("invalid UTF-8 in URI"))
}

fn hex_nibble(b: u8) -> Result<u8, MfaError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MfaError::InvalidOtpAuthUri("invalid hex escape in URI")),
    }
}
