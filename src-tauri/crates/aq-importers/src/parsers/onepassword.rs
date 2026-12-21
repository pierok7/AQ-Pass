use std::io::Read;

use aq_crypto::SecretString;
use aq_vault::CustomField;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportWarning, NormalizedEntry, ParsedImport};
use crate::parsers::{
    build_header_map, check_entry_limit, clean_folder, csv_field, csv_field_secret,
    decode_utf8_strip_bom, fallback_title, normalize_totp, push_unique_url, split_tags,
};

#[derive(Deserialize)]
struct OnePuxExport {
    accounts: Vec<OnePuxAccount>,
}

#[derive(Deserialize)]
struct OnePuxAccount {
    #[serde(default)]
    vaults: Vec<OnePuxVault>,
}

#[derive(Deserialize)]
struct OnePuxVault {
    #[serde(default)]
    attrs: OnePuxVaultAttrs,
    #[serde(default)]
    items: Vec<OnePuxItem>,
}

#[derive(Default, Deserialize)]
struct OnePuxVaultAttrs {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePuxItem {
    #[serde(default)]
    created_at: Option<i64>,
    #[serde(default)]
    updated_at: Option<i64>,
    #[serde(default)]
    overview: OnePuxOverview,
    #[serde(default)]
    details: OnePuxDetails,
}

#[derive(Default, Deserialize)]
struct OnePuxOverview {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    urls: Vec<OnePuxUrl>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct OnePuxUrl {
    #[serde(default)]
    url: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePuxDetails {
    #[serde(default)]
    login_fields: Vec<OnePuxLoginField>,
    #[serde(default)]
    notes_plain: Option<SecretString>,
    #[serde(default)]
    sections: Vec<OnePuxSection>,
}

#[derive(Deserialize)]
struct OnePuxLoginField {
    #[serde(default)]
    value: SecretString,
    #[serde(default)]
    name: String,
    #[serde(default)]
    designation: Option<String>,
}

#[derive(Deserialize)]
struct OnePuxSection {
    #[serde(default)]
    fields: Vec<OnePuxSectionField>,
}

#[derive(Deserialize)]
struct OnePuxSectionField {
    #[serde(default)]
    title: String,
    #[serde(default)]
    value: Option<OnePuxSectionFieldValue>,
}

/// Typed 1PUX section field value backed by `Zeroizing<String>` (`SecretString`) so concealed
/// fields and TOTP secrets are never deserialized into un-zeroized `serde_json::Value` (CERT-BAS-05).
#[derive(Default, Deserialize)]
struct OnePuxSectionFieldValue {
    #[serde(default)]
    totp: Option<SecretString>,
    #[serde(default)]
    concealed: Option<SecretString>,
    #[serde(default)]
    string: Option<SecretString>,
    #[serde(default)]
    email: Option<SecretString>,
    #[serde(default)]
    url: Option<SecretString>,
}

/// Parses a 1Password `.1pux` ZIP archive containing `export.data` JSON.
pub fn parse_onepassword_1pux(raw: &[u8]) -> Result<ParsedImport, ImportError> {
    if raw.is_empty() {
        return Err(ImportError::EmptyInput);
    }

    let cursor = std::io::Cursor::new(raw);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|e| ImportError::MalformedArchive(format!("invalid ZIP container: {e}")))?;

    let mut export_data_bytes = Zeroizing::new(Vec::new());
    {
        let entry = archive.by_name("export.data").map_err(|_| {
            ImportError::MalformedArchive("missing 'export.data' inside .1pux archive".to_owned())
        })?;
        let mut limited = entry.take(crate::MAX_DECOMPRESSED_1PUX_BYTES + 1);
        limited
            .read_to_end(&mut export_data_bytes)
            .map_err(|e| ImportError::MalformedArchive(format!("failed reading export.data: {e}")))?;
        if (export_data_bytes.len() as u64) > crate::MAX_DECOMPRESSED_1PUX_BYTES {
            return Err(ImportError::DecompressedPayloadTooLarge {
                limit: crate::MAX_DECOMPRESSED_1PUX_BYTES,
            });
        }
    }

    let text = decode_utf8_strip_bom(&export_data_bytes)?;
    let parsed: OnePuxExport =
        serde_json::from_str(text).map_err(|e| ImportError::MalformedJson(e.to_string()))?;

    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    for account in parsed.accounts {
        for vault in account.vaults {
            let folder = clean_folder(&vault.attrs.name);
            for (idx, item) in vault.items.into_iter().enumerate() {
                let mut username = String::new();
                let mut password = SecretString::default();
                let mut custom_fields = Vec::new();

                for lf in item.details.login_fields {
                    match lf.designation.as_deref() {
                        Some("username") => username = lf.value.expose_secret().to_owned(),
                        Some("password") => password = lf.value,
                        _ => {
                            if !lf.name.trim().is_empty() && !lf.value.is_empty() {
                                custom_fields.push(CustomField {
                                    key: lf.name.trim().to_owned(),
                                    value: lf.value,
                                    protected: false,
                                });
                            }
                        }
                    }
                }

                let mut raw_totp = Zeroizing::new(String::new());
                for section in item.details.sections {
                    for field in section.fields {
                        if let Some(val) = field.value {
                            if let Some(totp_val) = val.totp {
                                if raw_totp.is_empty() && !totp_val.expose_secret().trim().is_empty()
                                {
                                    raw_totp = Zeroizing::new(totp_val.expose_secret().to_owned());
                                }
                                continue;
                            }
                            if let Some(concealed) = val.concealed {
                                if !field.title.trim().is_empty() {
                                    custom_fields.push(CustomField {
                                        key: field.title.trim().to_owned(),
                                        value: concealed,
                                        protected: true,
                                    });
                                }
                                continue;
                            }
                            if let Some(s) = val.string.or(val.email).or(val.url) {
                                if !field.title.trim().is_empty() && !s.is_empty() {
                                    custom_fields.push(CustomField {
                                        key: field.title.trim().to_owned(),
                                        value: s,
                                        protected: false,
                                    });
                                }
                            }
                        }
                    }
                }

                let mut urls = Vec::new();
                if let Some(ref primary) = item.overview.url {
                    push_unique_url(&mut urls, primary);
                }
                for u in item.overview.urls {
                    push_unique_url(&mut urls, &u.url);
                }

                let notes = item.details.notes_plain.unwrap_or_default();
                if item.overview.title.trim().is_empty()
                    && username.trim().is_empty()
                    && password.is_empty()
                    && urls.is_empty()
                    && notes.expose_secret().trim().is_empty()
                {
                    warnings.push(ImportWarning {
                        record_index: idx + 1,
                        message: "empty 1PUX item skipped".to_owned(),
                    });
                    continue;
                }

                check_entry_limit(entries.len())?;

                let title = fallback_title(&item.overview.title, &urls, &username);
                let totp_uri = normalize_totp(&raw_totp, &title, &username);

                entries.push(NormalizedEntry {
                    title,
                    username: username.trim().to_owned(),
                    password,
                    urls,
                    notes: notes.expose_secret().to_owned(),
                    folder: folder.clone(),
                    tags: item.overview.tags,
                    totp_uri,
                    custom_fields,
                    created_at: item.created_at.map(|ts| ts.to_string()),
                    updated_at: item.updated_at.map(|ts| ts.to_string()),
                });
            }
        }
    }

    Ok(ParsedImport {
        source_format: ImportFormat::OnePassword1Pux,
        entries,
        warnings,
    })
}

/// Parses 1Password CSV export (`Title,Url/Website,Username,Password,OTPAuth,Tags,Notes,...`).
pub fn parse_onepassword_csv(raw: &[u8]) -> Result<ParsedImport, ImportError> {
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
    let has_user = headers.contains_key("username");
    let has_pass = headers.contains_key("password");
    if !(has_title && has_user && has_pass) {
        return Err(ImportError::MissingCsvHeaders(
            "expected 1Password CSV columns: Title, Username, Password".to_owned(),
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
                    message: format!("malformed 1Password CSV row skipped: {e}"),
                });
                continue;
            }
        };

        let raw_title = csv_field(&record, &headers, &["title"]);
        let raw_url = csv_field(&record, &headers, &["url", "website", "urls"]);
        let username = csv_field(&record, &headers, &["username"]);
        let password = csv_field_secret(&record, &headers, &["password"]);
        let raw_otp = csv_field_secret(&record, &headers, &["otpauth", "totp", "one-time password"]);
        let notes = csv_field_secret(&record, &headers, &["notes", "notesplain"]);
        let raw_tags = csv_field(&record, &headers, &["tags"]);
        let folder = clean_folder(&csv_field(&record, &headers, &["vault", "folder"]));

        if raw_title.trim().is_empty()
            && username.trim().is_empty()
            && password.is_empty()
            && raw_url.trim().is_empty()
            && notes.trim().is_empty()
        {
            warnings.push(ImportWarning {
                record_index: idx + 1,
                message: "empty 1Password CSV row skipped".to_owned(),
            });
            continue;
        }

        check_entry_limit(entries.len())?;

        let mut urls = Vec::new();
        for part in raw_url.split([';', '\n']) {
            push_unique_url(&mut urls, part);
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
            tags: split_tags(&raw_tags),
            totp_uri,
            custom_fields: Vec::new(),
            created_at: None,
            updated_at: None,
        });
    }

    Ok(ParsedImport {
        source_format: ImportFormat::OnePasswordCsv,
        entries,
        warnings,
    })
}
