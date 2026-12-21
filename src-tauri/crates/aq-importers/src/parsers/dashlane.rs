use aq_crypto::SecretString;
use aq_vault::CustomField;
use serde::Deserialize;

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportWarning, NormalizedEntry, ParsedImport};
use crate::parsers::{
    build_header_map, check_entry_limit, clean_folder, csv_field, csv_field_secret,
    decode_utf8_strip_bom, fallback_title, normalize_totp, push_unique_url,
};

#[derive(Deserialize)]
struct DashlaneExport {
    #[serde(rename = "AUTHENTIFIANT", default)]
    authentifiant: Option<Vec<DashlaneItem>>,
    #[serde(default)]
    credentials: Option<Vec<DashlaneItem>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DashlaneItem {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    login: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    secondary_login: Option<String>,
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    note: Option<SecretString>,
    #[serde(default)]
    otp_secret: Option<SecretString>,
    #[serde(default)]
    otp_url: Option<SecretString>,
    #[serde(default)]
    category: Option<String>,
}

/// Parses Dashlane JSON export (`AUTHENTIFIANT` and/or `credentials` arrays).
pub fn parse_dashlane_json(raw: &[u8]) -> Result<ParsedImport, ImportError> {
    let text = decode_utf8_strip_bom(raw)?;
    let export: DashlaneExport =
        serde_json::from_str(text).map_err(|e| ImportError::MalformedJson(e.to_string()))?;

    let mut items = Vec::new();
    let mut found_array = false;
    if let Some(a) = export.authentifiant {
        found_array = true;
        items.extend(a);
    }
    if let Some(c) = export.credentials {
        found_array = true;
        items.extend(c);
    }
    if !found_array {
        return Err(ImportError::MalformedJson(
            "expected 'AUTHENTIFIANT' or 'credentials' array in Dashlane JSON".to_owned(),
        ));
    }

    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    for (idx, item) in items.into_iter().enumerate() {
        let raw_title = item.title.unwrap_or_default();
        let username = item
            .login
            .filter(|s| !s.trim().is_empty())
            .or_else(|| item.email.filter(|s| !s.trim().is_empty()))
            .or_else(|| item.secondary_login.clone().filter(|s| !s.trim().is_empty()))
            .unwrap_or_default();
        let password = item.password.unwrap_or_default();
        let notes = item.note.unwrap_or_default();
        let folder = item.category.as_deref().and_then(clean_folder);

        let mut urls = Vec::new();
        if let Some(ref u) = item.url {
            push_unique_url(&mut urls, u);
        }
        if let Some(ref d) = item.domain {
            push_unique_url(&mut urls, d);
        }

        if raw_title.trim().is_empty()
            && username.trim().is_empty()
            && password.is_empty()
            && urls.is_empty()
            && notes.expose_secret().trim().is_empty()
        {
            warnings.push(ImportWarning {
                record_index: idx + 1,
                message: "empty Dashlane JSON item skipped".to_owned(),
            });
            continue;
        }

        check_entry_limit(entries.len())?;

        let mut custom_fields = Vec::new();
        if let Some(sec) = item.secondary_login {
            let trimmed = sec.trim();
            if !trimmed.is_empty() && trimmed != username.trim() {
                custom_fields.push(CustomField {
                    key: "secondary_login".to_owned(),
                    value: SecretString::from(trimmed),
                    protected: false,
                });
            }
        }

        let raw_otp = item
            .otp_url
            .filter(|s| !s.expose_secret().trim().is_empty())
            .or(item.otp_secret)
            .unwrap_or_default();

        let title = fallback_title(&raw_title, &urls, &username);
        let totp_uri = normalize_totp(raw_otp.expose_secret(), &title, &username);

        entries.push(NormalizedEntry {
            title,
            username: username.trim().to_owned(),
            password,
            urls,
            notes: notes.expose_secret().to_owned(),
            folder,
            tags: Vec::new(),
            totp_uri,
            custom_fields,
            created_at: None,
            updated_at: None,
        });
    }

    Ok(ParsedImport {
        source_format: ImportFormat::DashlaneJson,
        entries,
        warnings,
    })
}

/// Parses Dashlane CSV export (`username,username2,username3,title,password,note,url,category,otpSecret`).
pub fn parse_dashlane_csv(raw: &[u8]) -> Result<ParsedImport, ImportError> {
    let text = decode_utf8_strip_bom(raw)?;

    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());

    let headers_rec = reader
        .headers()
        .map_err(|e| ImportError::MalformedCsv(e.to_string()))?;
    let headers = build_header_map(headers_rec);

    let has_user = headers.contains_key("username");
    let has_pass = headers.contains_key("password");
    let has_title_or_url = headers.contains_key("title") || headers.contains_key("url");
    if !(has_user && has_pass && has_title_or_url) {
        return Err(ImportError::MissingCsvHeaders(
            "expected Dashlane CSV columns: username, title/url, password".to_owned(),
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
                    message: format!("malformed Dashlane CSV row skipped: {e}"),
                });
                continue;
            }
        };

        let u1 = csv_field(&record, &headers, &["username"]);
        let u2 = csv_field(&record, &headers, &["username2"]);
        let u3 = csv_field(&record, &headers, &["username3"]);
        let username = if !u1.trim().is_empty() {
            u1
        } else if !u2.trim().is_empty() {
            u2.clone()
        } else {
            u3.clone()
        };

        let raw_title = csv_field(&record, &headers, &["title"]);
        let password = csv_field_secret(&record, &headers, &["password"]);
        let notes = csv_field_secret(&record, &headers, &["note", "notes"]);
        let raw_url = csv_field(&record, &headers, &["url", "domain"]);
        let folder = clean_folder(&csv_field(&record, &headers, &["category", "folder"]));
        let raw_otp = csv_field_secret(&record, &headers, &["otpsecret", "otpurl", "totp"]);

        if raw_title.trim().is_empty()
            && username.trim().is_empty()
            && password.is_empty()
            && raw_url.trim().is_empty()
            && notes.trim().is_empty()
        {
            warnings.push(ImportWarning {
                record_index: idx + 1,
                message: "empty Dashlane CSV row skipped".to_owned(),
            });
            continue;
        }

        check_entry_limit(entries.len())?;

        let mut urls = Vec::new();
        push_unique_url(&mut urls, &raw_url);

        let mut custom_fields = Vec::new();
        if !u2.trim().is_empty() && u2.trim() != username.trim() {
            custom_fields.push(CustomField {
                key: "username2".to_owned(),
                value: SecretString::from(u2.trim()),
                protected: false,
            });
        }
        if !u3.trim().is_empty() && u3.trim() != username.trim() {
            custom_fields.push(CustomField {
                key: "username3".to_owned(),
                value: SecretString::from(u3.trim()),
                protected: false,
            });
        }

        let title = fallback_title(&raw_title, &urls, &username);
        let totp_uri = normalize_totp(&raw_otp, &title, &username);

        entries.push(NormalizedEntry {
            title,
            username: username.trim().to_owned(),
            password: SecretString::from(password.as_str()),
            urls,
            notes: notes.as_str().to_owned(),
            folder,
            tags: Vec::new(),
            totp_uri,
            custom_fields,
            created_at: None,
            updated_at: None,
        });
    }

    Ok(ParsedImport {
        source_format: ImportFormat::DashlaneCsv,
        entries,
        warnings,
    })
}
