use aq_crypto::SecretString;
use aq_vault::CustomField;
use keepass::db::{Entry, Group, Value};
use keepass::{Database, DatabaseKey};

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportOptions, NormalizedEntry, ParsedImport};
use crate::parsers::{
    check_entry_limit, clean_folder, fallback_title, normalize_totp, push_unique_url,
};

/// Parses a KeePass KDBX 3/4 binary database from raw bytes using master password
/// and/or optional keyfile bytes from `options`.
pub fn parse_keepass_kdbx(
    raw: &[u8],
    options: &ImportOptions,
) -> Result<ParsedImport, ImportError> {
    if raw.is_empty() {
        return Err(ImportError::EmptyInput);
    }

    if options.master_password.is_none() && options.keyfile_bytes.is_none() {
        return Err(ImportError::MissingKdbxCredentials);
    }

    let mut key = DatabaseKey::new();
    if let Some(ref pw) = options.master_password {
        key = key.with_password(pw.expose_secret());
    }
    if let Some(ref kf) = options.keyfile_bytes {
        let mut cursor = std::io::Cursor::new(kf.as_bytes());
        key = key
            .with_keyfile(&mut cursor)
            .map_err(|e| ImportError::KdbxOpenFailed(e.to_string()))?;
    }

    let mut slice = raw;
    let db = Database::open(&mut slice, key)
        .map_err(|e| ImportError::KdbxOpenFailed(e.to_string()))?;

    let mut entries = Vec::new();
    collect_groups_iterative(&db.root, &mut entries)?;

    Ok(ParsedImport {
        source_format: ImportFormat::KeePassKdbx,
        entries,
        warnings: Vec::new(),
    })
}

/// Iterative DFS traversal with explicit stack and `MAX_GROUP_DEPTH` cap (ADR-002 ALT-05).
fn collect_groups_iterative(
    root: &Group,
    out: &mut Vec<NormalizedEntry>,
) -> Result<(), ImportError> {
    // Stack item: (group, parent_path, is_root, depth)
    let mut stack: Vec<(&Group, Vec<String>, bool, usize)> = vec![(root, Vec::new(), true, 1)];

    while let Some((group, parent_path, is_root, depth)) = stack.pop() {
        if depth > crate::MAX_GROUP_DEPTH {
            return Err(ImportError::GroupDepthExceeded {
                limit: crate::MAX_GROUP_DEPTH,
            });
        }

        let mut current_path = parent_path;
        if !is_root && !group.name.trim().is_empty() {
            current_path.push(group.name.trim().to_owned());
        }

        let folder = if current_path.is_empty() {
            None
        } else {
            clean_folder(&current_path.join("/"))
        };

        for entry in &group.entries {
            if let Some(normalized) = convert_kdbx_entry(entry, folder.clone()) {
                check_entry_limit(out.len())?;
                out.push(normalized);
            }
        }

        // Push children in reverse so pop() visits them in original document order.
        for child in group.groups.iter().rev() {
            stack.push((child, current_path.clone(), false, depth + 1));
        }
    }

    Ok(())
}

fn convert_kdbx_entry(entry: &Entry, folder: Option<String>) -> Option<NormalizedEntry> {
    let raw_title = entry.get_title().unwrap_or_default();
    let username = entry.get_username().unwrap_or_default();
    let password = entry.get_password().unwrap_or_default();
    let raw_url = entry.get_url().unwrap_or_default();
    let notes = entry.get("Notes").unwrap_or_default().to_owned();

    let mut urls = Vec::new();
    push_unique_url(&mut urls, raw_url);

    let raw_otp = entry
        .get_raw_otp_value()
        .or_else(|| entry.get("TOTP"))
        .or_else(|| entry.get("TOTP Seed"))
        .or_else(|| entry.get("TimeOtp-Secret-Base32"))
        .unwrap_or_default();

    let mut custom_fields = Vec::new();
    let mut extra_urls: Vec<(usize, String)> = Vec::new();
    for (k, v) in &entry.fields {
        if matches!(
            k.as_str(),
            "Title"
                | "UserName"
                | "Password"
                | "URL"
                | "Notes"
                | "otp"
                | "TOTP"
                | "TOTP Seed"
                | "TimeOtp-Secret-Base32"
        ) {
            continue;
        }
        if let Some(suffix) = k.strip_prefix("URL_") {
            if let Ok(idx) = suffix.parse::<usize>() {
                if let Value::Unprotected(s) = v {
                    extra_urls.push((idx, s.clone()));
                    continue;
                }
            }
        }
        match v {
            Value::Protected(sec) => {
                if let Ok(s) = std::str::from_utf8(sec.unsecure()) {
                    custom_fields.push(CustomField {
                        key: k.clone(),
                        value: SecretString::from(s),
                        protected: true,
                    });
                }
            }
            Value::Unprotected(s) => {
                custom_fields.push(CustomField {
                    key: k.clone(),
                    value: SecretString::from(s.as_str()),
                    protected: false,
                });
            }
            Value::Bytes(_) => {}
        }
    }
    extra_urls.sort_by_key(|(idx, _)| *idx);
    for (_, u) in extra_urls {
        push_unique_url(&mut urls, &u);
    }
    custom_fields.sort_by(|a, b| a.key.cmp(&b.key));

    if raw_title.trim().is_empty()
        && username.trim().is_empty()
        && password.is_empty()
        && urls.is_empty()
        && notes.trim().is_empty()
    {
        return None;
    }

    let title = fallback_title(raw_title, &urls, username);
    let totp_uri = normalize_totp(raw_otp, &title, username);
    let created_at = entry
        .get_time("CreationTime")
        .map(|dt| dt.and_utc().to_rfc3339());
    let updated_at = entry
        .get_time("LastModificationTime")
        .map(|dt| dt.and_utc().to_rfc3339());

    Some(NormalizedEntry {
        title,
        username: username.trim().to_owned(),
        password: SecretString::from(password),
        urls,
        notes,
        folder,
        tags: entry.tags.clone(),
        totp_uri,
        custom_fields,
        created_at,
        updated_at,
    })
}
