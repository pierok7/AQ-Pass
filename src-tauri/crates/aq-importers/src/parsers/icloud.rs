use aq_crypto::SecretString;

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportWarning, NormalizedEntry, ParsedImport};
use crate::parsers::{
    build_header_map, check_entry_limit, csv_field, csv_field_secret, decode_utf8_strip_bom,
    fallback_title, normalize_totp, push_unique_url,
};

/// Parses iOS / iCloud Keychain CSV (`Title,URL,Username,Password,Notes,OTPAuth`).
pub fn parse_icloud_csv(raw: &[u8]) -> Result<ParsedImport, ImportError> {
    let text = decode_utf8_strip_bom(raw)?;

    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());

    let headers_rec = reader
        .headers()
        .map_err(|e| ImportError::MalformedCsv(e.to_string()))?;
    let headers = build_header_map(headers_rec);

    let has_title = headers.contains_key("title");
    let has_url = headers.contains_key("url");
    let has_user = headers.contains_key("username");
    let has_pass = headers.contains_key("password");
    if !(has_title && has_url && has_user && has_pass) {
        return Err(ImportError::MissingCsvHeaders(
            "expected iCloud Keychain columns: Title, URL, Username, Password[, Notes, OTPAuth]"
                .to_owned(),
        ));
    }

    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    for (idx, result) in reader.records().enumerate() {
        let record = match result {
            Ok(r) => r,
            Err(e) => {
                warnings.push(ImportWarning {
                    record_index: idx + 1,
                    message: format!("malformed CSV row skipped: {e}"),
                });
                continue;
            }
        };

        let raw_title = csv_field(&record, &headers, &["title"]);
        let raw_url = csv_field(&record, &headers, &["url"]);
        let username = csv_field(&record, &headers, &["username"]);
        let password = csv_field_secret(&record, &headers, &["password"]);
        let notes = csv_field_secret(&record, &headers, &["notes", "note"]);
        let raw_otp = csv_field_secret(&record, &headers, &["otpauth", "totp", "otp"]);

        if raw_title.trim().is_empty()
            && raw_url.trim().is_empty()
            && username.trim().is_empty()
            && password.is_empty()
        {
            warnings.push(ImportWarning {
                record_index: idx + 1,
                message: "empty CSV row skipped".to_owned(),
            });
            continue;
        }

        check_entry_limit(entries.len())?;

        let mut urls = Vec::new();
        push_unique_url(&mut urls, &raw_url);
        let title = fallback_title(&raw_title, &urls, &username);
        let totp_uri = normalize_totp(&raw_otp, &title, &username);

        entries.push(NormalizedEntry {
            title,
            username: username.trim().to_owned(),
            password: SecretString::from(password.as_str()),
            urls,
            notes: notes.as_str().to_owned(),
            folder: None,
            tags: Vec::new(),
            totp_uri,
            custom_fields: Vec::new(),
            created_at: None,
            updated_at: None,
        });
    }

    Ok(ParsedImport {
        source_format: ImportFormat::ICloudKeychainCsv,
        entries,
        warnings,
    })
}
