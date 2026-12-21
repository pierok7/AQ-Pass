use std::collections::HashMap;

use aq_crypto::SecretString;
use zeroize::Zeroizing;

use crate::error::ImportError;

pub mod bitwarden;
pub mod dashlane;
pub mod google_chrome;
pub mod icloud;
pub mod keepass_kdbx;
pub mod keepass_xml;
pub mod onepassword;

/// Enforces `MAX_IMPORT_ENTRIES` before pushing a new normalized entry (ADR-002 ALT-05).
pub(crate) fn check_entry_limit(current_count: usize) -> Result<(), ImportError> {
    if current_count >= crate::MAX_IMPORT_ENTRIES {
        return Err(ImportError::TooManyEntries {
            limit: crate::MAX_IMPORT_ENTRIES,
        });
    }
    Ok(())
}

/// Validates UTF-8 and strips an optional UTF-8 BOM (`\u{FEFF}`).
pub(crate) fn decode_utf8_strip_bom(raw: &[u8]) -> Result<&str, ImportError> {
    if raw.is_empty() {
        return Err(ImportError::EmptyInput);
    }
    let text = std::str::from_utf8(raw).map_err(|_| ImportError::InvalidUtf8)?;
    let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    if stripped.trim().is_empty() {
        return Err(ImportError::EmptyInput);
    }
    Ok(stripped)
}

/// Builds a case-insensitive, whitespace-trimmed header index map from a CSV header record.
pub(crate) fn build_header_map(headers: &csv::StringRecord) -> HashMap<String, usize> {
    let mut map = HashMap::with_capacity(headers.len());
    for (idx, col) in headers.iter().enumerate() {
        let key = col
            .trim()
            .trim_start_matches('\u{FEFF}')
            .to_ascii_lowercase();
        if !key.is_empty() {
            map.entry(key).or_insert(idx);
        }
    }
    map
}

/// Looks up the first matching column name in `aliases` and returns its trimmed or raw value.
pub(crate) fn csv_field(
    record: &csv::StringRecord,
    headers: &HashMap<String, usize>,
    aliases: &[&str],
) -> String {
    for alias in aliases {
        if let Some(&idx) = headers.get(*alias) {
            if let Some(val) = record.get(idx) {
                return val.to_owned();
            }
        }
    }
    String::new()
}

/// Looks up the first matching column name in `aliases` and returns its value wrapped in
/// `Zeroizing<String>` so sensitive CSV fields (passwords, notes, TOTP) are zeroized on drop.
pub(crate) fn csv_field_secret(
    record: &csv::StringRecord,
    headers: &HashMap<String, usize>,
    aliases: &[&str],
) -> Zeroizing<String> {
    for alias in aliases {
        if let Some(&idx) = headers.get(*alias) {
            if let Some(val) = record.get(idx) {
                return Zeroizing::new(val.to_owned());
            }
        }
    }
    Zeroizing::new(String::new())
}

/// Normalizes a TOTP value: keeps `otpauth://` URIs verbatim, or wraps a bare Base32 secret
/// into a standard `otpauth://totp/...` URI. Returns `None` if empty.
pub(crate) fn normalize_totp(raw: &str, title: &str, username: &str) -> Option<SecretString> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() >= 10 && trimmed.as_bytes()[..10].eq_ignore_ascii_case(b"otpauth://") {
        return Some(SecretString::from(trimmed));
    }
    let compact_secret: Zeroizing<String> = Zeroizing::new(
        trimmed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect(),
    );
    if compact_secret.is_empty() {
        return None;
    }
    let label_issuer = if title.trim().is_empty() {
        "AQ-Pass"
    } else {
        title.trim()
    };
    let label = if username.trim().is_empty() {
        percent_encode_label(label_issuer)
    } else {
        format!(
            "{}:{}",
            percent_encode_label(label_issuer),
            percent_encode_label(username.trim())
        )
    };
    let upper_secret = Zeroizing::new(compact_secret.to_ascii_uppercase());
    let uri = Zeroizing::new(format!(
        "otpauth://totp/{label}?secret={}&issuer={}",
        upper_secret.as_str(),
        percent_encode_label(label_issuer)
    ));
    Some(SecretString::from(uri.as_str()))
}

fn percent_encode_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Cleans and collects non-empty URLs, avoiding duplicates within the same entry.
pub(crate) fn push_unique_url(urls: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if !trimmed.is_empty() && !urls.iter().any(|u| u == trimmed) {
        urls.push(trimmed.to_owned());
    }
}

/// Normalizes a folder path (trims whitespace and leading/trailing slashes).
pub(crate) fn clean_folder(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Splits comma- or semicolon-separated tags into deduplicated non-empty strings.
pub(crate) fn split_tags(raw: &str) -> Vec<String> {
    let mut tags = Vec::new();
    for part in raw.split([',', ';']) {
        let t = part.trim();
        if !t.is_empty() && !tags.iter().any(|existing| existing == t) {
            tags.push(t.to_owned());
        }
    }
    tags
}

/// Derives a fallback title from URL or username when the source title is empty.
pub(crate) fn fallback_title(title: &str, urls: &[String], username: &str) -> String {
    let t = title.trim();
    if !t.is_empty() {
        return t.to_owned();
    }
    if let Some(first_url) = urls.first() {
        let stripped = first_url
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        if let Some(host) = stripped.split('/').next() {
            if !host.is_empty() {
                return host.to_owned();
            }
        }
    }
    if !username.trim().is_empty() {
        return username.trim().to_owned();
    }
    "Untitled".to_owned()
}
