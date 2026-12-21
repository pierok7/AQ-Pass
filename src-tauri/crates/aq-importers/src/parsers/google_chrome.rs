use aq_crypto::SecretString;

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportWarning, NormalizedEntry, ParsedImport};
use crate::parsers::{
    build_header_map, check_entry_limit, csv_field, csv_field_secret, decode_utf8_strip_bom,
    fallback_title, push_unique_url,
};

/// Parses Google Password Manager CSV (`name,url,username,password,note`)
/// and Chrome / Edge CSV exports (including UTF-8 BOM and Edge/Chrome header variants).
pub fn parse_google_or_chrome_csv(
    raw: &[u8],
    format: ImportFormat,
) -> Result<ParsedImport, ImportError> {
    let text = decode_utf8_strip_bom(raw)?;

    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());

    let headers_rec = reader
        .headers()
        .map_err(|e| ImportError::MalformedCsv(e.to_string()))?;
    let headers = build_header_map(headers_rec);

    let has_url = headers.contains_key("url") || headers.contains_key("website");
    let has_user = headers.contains_key("username") || headers.contains_key("login");
    let has_pass = headers.contains_key("password");
    if !(has_url && has_user && has_pass) {
        return Err(ImportError::MissingCsvHeaders(
            "expected columns: name/title, url, username, password[, note]".to_owned(),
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

        let raw_title = csv_field(&record, &headers, &["name", "title"]);
        let raw_url = csv_field(&record, &headers, &["url", "website"]);
        let username = csv_field(&record, &headers, &["username", "login"]);
        let password = csv_field_secret(&record, &headers, &["password"]);
        let notes = csv_field_secret(&record, &headers, &["note", "notes"]);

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

        entries.push(NormalizedEntry {
            title,
            username: username.trim().to_owned(),
            password: SecretString::from(password.as_str()),
            urls,
            notes: notes.as_str().to_owned(),
            folder: None,
            tags: Vec::new(),
            totp_uri: None,
            custom_fields: Vec::new(),
            created_at: None,
            updated_at: None,
        });
    }

    Ok(ParsedImport {
        source_format: format,
        entries,
        warnings,
    })
}
