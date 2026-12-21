use aq_crypto::SecretString;
use aq_vault::CustomField;
use quick_xml::events::Event;
use quick_xml::Reader;
use zeroize::{Zeroize, Zeroizing};

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportWarning, NormalizedEntry, ParsedImport};
use crate::parsers::{
    check_entry_limit, clean_folder, decode_utf8_strip_bom, fallback_title, normalize_totp,
    push_unique_url, split_tags,
};

#[derive(Default)]
struct XmlEntryBuilder {
    fields: Vec<(String, Zeroizing<String>, bool)>,
    tags: Vec<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    folder: Option<String>,
}

/// Parses KeePass 2.x XML (`<KeePassFile><Root><Group>...</Group></Root></KeePassFile>`).
///
/// - Nested `<Group>` names are joined with `/` into `folder` (excluding the top-level root group).
/// - `<History>` sub-blocks inside `<Entry>` are ignored so historical revisions do not overwrite current fields.
/// - Standard fields (`Title`, `UserName`, `Password`, `URL`, `Notes`, `otp`/`TOTP Seed`) are mapped
///   directly; all other `<String>` pairs become `CustomField` preserving `ProtectInMemory`.
pub fn parse_keepass_xml(raw: &[u8]) -> Result<ParsedImport, ImportError> {
    let text = decode_utf8_strip_bom(raw)?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);

    let mut seen_keepass_root = false;
    let mut group_stack: Vec<String> = Vec::new();
    let mut in_group_name = false;
    let mut group_depth: usize = 0;

    let mut current_entry: Option<XmlEntryBuilder> = None;
    let mut history_depth: usize = 0;
    let mut in_string = false;
    let mut in_key = false;
    let mut in_value = false;
    let mut value_protected = false;
    let mut current_key = String::new();
    let mut current_value = Zeroizing::new(String::new());

    let mut in_tags = false;
    let mut in_times = false;
    let mut in_creation_time = false;
    let mut in_mod_time = false;

    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut buf = Zeroizing::new(Vec::new());

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match name.as_str() {
                    "KeePassFile" => {
                        seen_keepass_root = true;
                    }
                    "Group" => {
                        group_depth += 1;
                        if group_depth > crate::MAX_GROUP_DEPTH {
                            return Err(ImportError::GroupDepthExceeded {
                                limit: crate::MAX_GROUP_DEPTH,
                            });
                        }
                        group_stack.push(String::new());
                    }
                    "Name" if group_depth > 0 && current_entry.is_none() => {
                        in_group_name = true;
                    }
                    "Entry" if history_depth == 0 => {
                        let folder = build_folder_path(&group_stack);
                        current_entry = Some(XmlEntryBuilder {
                            folder,
                            ..Default::default()
                        });
                    }
                    "History" if current_entry.is_some() => {
                        history_depth += 1;
                    }
                    "String" if current_entry.is_some() && history_depth == 0 => {
                        in_string = true;
                        current_key.clear();
                        current_value.zeroize();
                        current_value.clear();
                        value_protected = false;
                    }
                    "Key" if in_string => {
                        in_key = true;
                    }
                    "Value" if in_string => {
                        in_value = true;
                        value_protected = false;
                        for attr in e.attributes().flatten() {
                            let attr_key = String::from_utf8_lossy(attr.key.as_ref());
                            if attr_key.eq_ignore_ascii_case("ProtectInMemory") {
                                if let Ok(v) = attr.unescape_value() {
                                    value_protected = v.eq_ignore_ascii_case("true");
                                }
                            }
                        }
                    }
                    "Tags" if current_entry.is_some() && history_depth == 0 => {
                        in_tags = true;
                    }
                    "Times" if current_entry.is_some() && history_depth == 0 => {
                        in_times = true;
                    }
                    "CreationTime" if in_times => {
                        in_creation_time = true;
                    }
                    "LastModificationTime" if in_times => {
                        in_mod_time = true;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "KeePassFile" {
                    seen_keepass_root = true;
                }
            }
            Ok(Event::Text(ref e)) => {
                let text_val = Zeroizing::new(
                    e.unescape()
                        .map_err(|err| ImportError::MalformedXml(err.to_string()))?
                        .into_owned(),
                );
                if in_group_name {
                    if let Some(last) = group_stack.last_mut() {
                        last.push_str(&text_val);
                    }
                } else if in_key {
                    current_key.push_str(&text_val);
                } else if in_value {
                    current_value.push_str(&text_val);
                } else if in_tags {
                    if let Some(ref mut builder) = current_entry {
                        builder.tags.extend(split_tags(&text_val));
                    }
                } else if in_creation_time {
                    if let Some(ref mut builder) = current_entry {
                        let trimmed = text_val.trim();
                        if !trimmed.is_empty() {
                            builder.created_at = Some(trimmed.to_owned());
                        }
                    }
                } else if in_mod_time {
                    if let Some(ref mut builder) = current_entry {
                        let trimmed = text_val.trim();
                        if !trimmed.is_empty() {
                            builder.updated_at = Some(trimmed.to_owned());
                        }
                    }
                }
            }
            Ok(Event::CData(ref e)) => {
                let text_val = Zeroizing::new(String::from_utf8_lossy(e.as_ref()).into_owned());
                if in_key {
                    current_key.push_str(&text_val);
                } else if in_value {
                    current_value.push_str(&text_val);
                }
            }
            Ok(Event::End(ref e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match name.as_str() {
                    "Group" => {
                        group_depth = group_depth.saturating_sub(1);
                        group_stack.pop();
                    }
                    "Name" => {
                        in_group_name = false;
                    }
                    "History" if current_entry.is_some() => {
                        history_depth = history_depth.saturating_sub(1);
                    }
                    "Key" => {
                        in_key = false;
                    }
                    "Value" => {
                        in_value = false;
                    }
                    "String" if in_string => {
                        in_string = false;
                        if let Some(ref mut builder) = current_entry {
                            if !current_key.is_empty() {
                                builder.fields.push((
                                    std::mem::take(&mut current_key),
                                    std::mem::take(&mut current_value),
                                    value_protected,
                                ));
                            } else {
                                current_value.zeroize();
                            }
                        }
                    }
                    "Tags" => {
                        in_tags = false;
                    }
                    "Times" => {
                        in_times = false;
                    }
                    "CreationTime" => {
                        in_creation_time = false;
                    }
                    "LastModificationTime" => {
                        in_mod_time = false;
                    }
                    "Entry" if history_depth == 0 => {
                        if let Some(builder) = current_entry.take() {
                            match finalize_xml_entry(builder) {
                                Some(entry) => {
                                    check_entry_limit(entries.len())?;
                                    entries.push(entry);
                                }
                                None => warnings.push(ImportWarning {
                                    record_index: entries.len() + warnings.len() + 1,
                                    message: "empty KeePass XML entry skipped".to_owned(),
                                }),
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(ImportError::MalformedXml(e.to_string())),
            _ => {}
        }
        buf.zeroize();
        buf.clear();
    }

    if !seen_keepass_root {
        return Err(ImportError::MalformedXml(
            "missing <KeePassFile> root element".to_owned(),
        ));
    }

    Ok(ParsedImport {
        source_format: ImportFormat::KeePassXml,
        entries,
        warnings,
    })
}

fn build_folder_path(group_stack: &[String]) -> Option<String> {
    // Skip the outermost root group (index 0, e.g. "Root" / database name) when nested groups exist.
    let slice = if group_stack.len() > 1 {
        &group_stack[1..]
    } else {
        &[]
    };
    let parts: Vec<&str> = slice
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        clean_folder(&parts.join("/"))
    }
}

fn finalize_xml_entry(builder: XmlEntryBuilder) -> Option<NormalizedEntry> {
    let mut raw_title = String::new();
    let mut username = String::new();
    let mut password = Zeroizing::new(String::new());
    let mut urls = Vec::new();
    let mut notes = Zeroizing::new(String::new());
    let mut raw_otp = Zeroizing::new(String::new());
    let mut custom_fields = Vec::new();

    for (key, value, protected) in builder.fields {
        match key.as_str() {
            "Title" => raw_title = value.as_str().to_owned(),
            "UserName" => username = value.as_str().to_owned(),
            "Password" => password = value,
            "URL" => push_unique_url(&mut urls, &value),
            "Notes" => notes = value,
            "otp" | "TOTP" | "TOTP Seed" | "TimeOtp-Secret-Base32" => {
                if raw_otp.is_empty() && !value.trim().is_empty() {
                    raw_otp = value;
                }
            }
            _ => {
                custom_fields.push(CustomField {
                    key,
                    value: SecretString::from(value.as_str()),
                    protected,
                });
            }
        }
    }

    if raw_title.trim().is_empty()
        && username.trim().is_empty()
        && password.is_empty()
        && urls.is_empty()
        && notes.trim().is_empty()
    {
        return None;
    }

    let title = fallback_title(&raw_title, &urls, &username);
    let totp_uri = normalize_totp(&raw_otp, &title, &username);

    Some(NormalizedEntry {
        title,
        username: username.trim().to_owned(),
        password: SecretString::from(password.as_str()),
        urls,
        notes: notes.as_str().to_owned(),
        folder: builder.folder,
        tags: builder.tags,
        totp_uri,
        custom_fields,
        created_at: builder.created_at,
        updated_at: builder.updated_at,
    })
}
