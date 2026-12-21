use std::collections::HashMap;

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
struct BitwardenExport {
    #[serde(default)]
    folders: Vec<BitwardenFolder>,
    #[serde(default)]
    items: Option<Vec<BitwardenItem>>,
}

#[derive(Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notes: Option<SecretString>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    login: Option<BitwardenLogin>,
    #[serde(default)]
    fields: Vec<BitwardenField>,
    #[serde(default)]
    creation_date: Option<String>,
    #[serde(default)]
    revision_date: Option<String>,
}

#[derive(Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    uris: Vec<BitwardenUri>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    totp: Option<SecretString>,
}

#[derive(Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Deserialize)]
struct BitwardenField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<SecretString>,
    /// Bitwarden field type: 0 = Text, 1 = Hidden (protected), 2 = Boolean, 3 = Linked
    #[serde(rename = "type", default)]
    field_type: u8,
}

/// Parses Bitwarden JSON export (`folders`, `items` with `login`, `fields`, `notes`).
pub fn parse_bitwarden_json(raw: &[u8]) -> Result<ParsedImport, ImportError> {
    let text = decode_utf8_strip_bom(raw)?;
    let export: BitwardenExport =
        serde_json::from_str(text).map_err(|e| ImportError::MalformedJson(e.to_string()))?;

    let items = export.items.ok_or_else(|| {
        ImportError::MalformedJson("missing 'items' array in Bitwarden JSON".to_owned())
    })?;

    let folder_map: HashMap<String, String> = export
        .folders
        .into_iter()
        .map(|f| (f.id, f.name))
        .collect();

    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    for (idx, item) in items.into_iter().enumerate() {
        let raw_title = item.name.unwrap_or_default();
        let notes = item.notes.unwrap_or_default();
        let folder = item
            .folder_id
            .as_deref()
            .and_then(|fid| folder_map.get(fid))
            .and_then(|name| clean_folder(name));

        let mut urls = Vec::new();
        let mut username = String::new();
        let mut password = SecretString::default();
        let mut raw_totp = SecretString::default();

        if let Some(login) = item.login {
            for u in login.uris {
                if let Some(uri) = u.uri {
                    push_unique_url(&mut urls, &uri);
                }
            }
            username = login.username.unwrap_or_default();
            password = login.password.unwrap_or_default();
            raw_totp = login.totp.unwrap_or_default();
        } else if raw_title.trim().is_empty() && notes.expose_secret().trim().is_empty() {
            warnings.push(ImportWarning {
                record_index: idx + 1,
                message: "Bitwarden item without login or content skipped".to_owned(),
            });
            continue;
        }

        check_entry_limit(entries.len())?;

        let custom_fields: Vec<CustomField> = item
            .fields
            .into_iter()
            .filter_map(|f| {
                let key = f.name?.trim().to_owned();
                if key.is_empty() {
                    return None;
                }
                let value = f.value.unwrap_or_default();
                Some(CustomField {
                    key,
                    value,
                    protected: f.field_type == 1,
                })
            })
            .collect();

        let title = fallback_title(&raw_title, &urls, &username);
        let totp_uri = normalize_totp(raw_totp.expose_secret(), &title, &username);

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
            created_at: item.creation_date,
            updated_at: item.revision_date,
        });
    }

    Ok(ParsedImport {
        source_format: ImportFormat::BitwardenJson,
        entries,
        warnings,
    })
}

/// Parses Bitwarden CSV export:
/// `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`.
pub fn parse_bitwarden_csv(raw: &[u8]) -> Result<ParsedImport, ImportError> {
    let text = decode_utf8_strip_bom(raw)?;

    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(text.as_bytes());

    let headers_rec = reader
        .headers()
        .map_err(|e| ImportError::MalformedCsv(e.to_string()))?;
    let headers = build_header_map(headers_rec);

    let has_name = headers.contains_key("name");
    let has_login_pw = headers.contains_key("login_password");
    let has_login_user = headers.contains_key("login_username");
    if !(has_name && has_login_pw && has_login_user) {
        return Err(ImportError::MissingCsvHeaders(
            "expected Bitwarden CSV columns: name, login_username, login_password".to_owned(),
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
                    message: format!("malformed Bitwarden CSV row skipped: {e}"),
                });
                continue;
            }
        };

        let folder = clean_folder(&csv_field(&record, &headers, &["folder"]));
        let raw_title = csv_field(&record, &headers, &["name"]);
        let notes = csv_field_secret(&record, &headers, &["notes"]);
        let raw_fields = csv_field_secret(&record, &headers, &["fields"]);
        let raw_uris = csv_field(&record, &headers, &["login_uri"]);
        let username = csv_field(&record, &headers, &["login_username"]);
        let password = csv_field_secret(&record, &headers, &["login_password"]);
        let raw_totp = csv_field_secret(&record, &headers, &["login_totp"]);

        if raw_title.trim().is_empty()
            && username.trim().is_empty()
            && password.is_empty()
            && raw_uris.trim().is_empty()
            && notes.trim().is_empty()
        {
            warnings.push(ImportWarning {
                record_index: idx + 1,
                message: "empty Bitwarden CSV row skipped".to_owned(),
            });
            continue;
        }

        check_entry_limit(entries.len())?;

        let mut urls = Vec::new();
        for part in raw_uris.split([',', '\n']) {
            push_unique_url(&mut urls, part);
        }

        let mut custom_fields = Vec::new();
        for line in raw_fields.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if !key.is_empty() {
                    custom_fields.push(CustomField {
                        key: key.to_owned(),
                        value: SecretString::from(v.trim()),
                        protected: false,
                    });
                }
            }
        }

        let title = fallback_title(&raw_title, &urls, &username);
        let totp_uri = normalize_totp(&raw_totp, &title, &username);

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
        source_format: ImportFormat::BitwardenCsv,
        entries,
        warnings,
    })
}
