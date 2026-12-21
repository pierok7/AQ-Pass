use std::io::Write;
use std::path::PathBuf;

use aq_crypto::{FactorPolicyFlags, KdfParams, SecretBytes, SecretString, UnlockFactors};
use aq_importers::{
    commit_import, commit_import_with_namespace, dry_run_import, dry_run_import_session,
    dry_run_import_session_with_namespace, export_encrypted_aqp, export_encrypted_kdbx,
    export_payload_to_kdbx, export_plaintext, normalize_url, parse_import, parse_import_slice,
    DuplicatePolicy,
    DuplicateReason, ImportError, ImportFormat, ImportOptions, NormalizedEntry,
    PlaintextExportFormat, PlaintextExportGuard, MAX_DECOMPRESSED_1PUX_BYTES, MAX_GROUP_DEPTH,
    MAX_IMPORT_BYTES,
};
use aq_vault::{CustomField, EntrySource, VaultEntry, VaultSession};
use zeroize::Zeroizing;

fn fixture_path(name: &str) -> PathBuf {
    // CARGO_MANIFEST_DIR = .../src-tauri/crates/aq-importers
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn read_fixture(name: &str) -> Zeroizing<Vec<u8>> {
    let path = fixture_path(name);
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    Zeroizing::new(bytes)
}

fn new_test_session() -> (VaultSession, UnlockFactors) {
    let factors = UnlockFactors::with_password("MasterVaultPass!2026");
    let policy = FactorPolicyFlags::from_bits(FactorPolicyFlags::PASSWORD).unwrap();
    let session =
        VaultSession::create_new(
            &factors,
            policy,
            KdfParams::new(KdfParams::MIN_MEMORY_KIB, 2, 1).unwrap(),
        )
        .unwrap();
    (session, factors)
}

fn build_test_1pux_archive() -> Zeroizing<Vec<u8>> {
    let export_data = r#"{
      "accounts": [
        {
          "vaults": [
            {
              "attrs": { "name": "Aziendale" },
              "items": [
                {
                  "createdAt": 1735689600,
                  "updatedAt": 1738368000,
                  "overview": {
                    "title": "Cloud Console ☁️",
                    "url": "https://cloud.corp.example.local",
                    "urls": [{ "url": "https://sso.corp.example.local" }],
                    "tags": ["infra", "prod"]
                  },
                  "details": {
                    "loginFields": [
                      { "value": "sre@example.local", "name": "username", "designation": "username" },
                      { "value": "1Pux!UltraSecret#88", "name": "password", "designation": "password" }
                    ],
                    "notesPlain": "Nota 1PUX\nCon accenti: città",
                    "sections": [
                      {
                        "fields": [
                          {
                            "title": "one-time password",
                            "value": { "totp": "otpauth://totp/Cloud:sre?secret=JBSWY3DPEHPK3PXP&issuer=Cloud" }
                          },
                          {
                            "title": "RecoveryCode",
                            "value": { "concealed": "REC-998877" }
                          },
                          {
                            "title": "Region",
                            "value": { "string": "eu-south-1" }
                          }
                        ]
                      }
                    ]
                  }
                }
              ]
            }
          ]
        }
      ]
    }"#;

    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut buf);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("export.data", options).unwrap();
        zip.write_all(export_data.as_bytes()).unwrap();
        zip.finish().unwrap();
    }
    Zeroizing::new(buf.into_inner())
}

#[test]
fn parse_google_password_manager_csv_fixture() {
    let parsed = parse_import(
        ImportFormat::GooglePasswordManagerCsv,
        read_fixture("google_passwords.csv"),
        &ImportOptions::none(),
    )
    .unwrap();

    assert_eq!(parsed.entries.len(), 3);
    assert_eq!(parsed.warnings.len(), 1); // empty row skipped

    let first = &parsed.entries[0];
    assert_eq!(first.title, "Banca Ética 🔐");
    assert_eq!(first.username, "mario.rossi@example.local");
    assert_eq!(first.password.expose_secret(), "S3cr3t!Banca#2026");
    assert_eq!(first.urls, vec!["https://www.banca.example.local/login"]);
    assert!(first.notes.contains("Linea 1, con virgola"));
    assert!(first.notes.contains("\"virgolette\""));
    assert!(first.notes.contains("caffè"));
}

#[test]
fn parse_icloud_keychain_csv_fixture() {
    let parsed = parse_import(
        ImportFormat::ICloudKeychainCsv,
        read_fixture("icloud_keychain.csv"),
        &ImportOptions::none(),
    )
    .unwrap();

    assert_eq!(parsed.entries.len(), 3);
    assert_eq!(parsed.entries[0].title, "Caffè Cloud ☕");
    assert_eq!(
        parsed.entries[0]
            .totp_uri
            .as_ref()
            .unwrap()
            .expose_secret(),
        "otpauth://totp/CaffeCloud:alice@example.local?secret=JBSWY3DPEHPK3PXP&issuer=CaffeCloud"
    );
    // Raw base32 secret normalized into otpauth:// URI
    let hr_totp = parsed.entries[1]
        .totp_uri
        .as_ref()
        .unwrap()
        .expose_secret();
    assert!(hr_totp.starts_with("otpauth://totp/"));
    assert!(hr_totp.contains("secret=MFRGGZDFMZTWQ2LK"));
    assert!(parsed.entries[2].totp_uri.is_none());
}

#[test]
fn parse_keepass_2x_xml_fixture() {
    let parsed = parse_import(
        ImportFormat::KeePassXml,
        read_fixture("keepass_2x.xml"),
        &ImportOptions::none(),
    )
    .unwrap();

    assert_eq!(parsed.entries.len(), 2);

    let bank = &parsed.entries[0];
    assert_eq!(bank.title, "Conto Corrente Élite 🏦");
    assert_eq!(bank.folder.as_deref(), Some("Finanza/Banche"));
    assert_eq!(bank.password.expose_secret(), "KpXml!Pass#99"); // History ignored!
    assert_eq!(bank.tags, vec!["finanza", "priorità"]);
    assert!(bank.totp_uri.is_some());
    assert_eq!(bank.custom_fields.len(), 2);
    assert!(bank
        .custom_fields
        .iter()
        .any(|cf| cf.key == "PIN" && cf.protected && cf.value.expose_secret() == "445566"));
    assert!(bank
        .custom_fields
        .iter()
        .any(|cf| cf.key == "Filiale" && !cf.protected && cf.value.expose_secret() == "Milano Centro"));

    let router = &parsed.entries[1];
    assert_eq!(router.title, "Router Locale");
    assert!(router.folder.is_none());
}

#[test]
fn parse_bitwarden_json_and_csv_fixtures() {
    let json_parsed = parse_import(
        ImportFormat::BitwardenJson,
        read_fixture("bitwarden_export.json"),
        &ImportOptions::none(),
    )
    .unwrap();
    assert_eq!(json_parsed.entries.len(), 2);
    assert_eq!(json_parsed.entries[0].title, "GitLab Aziendale 🚀");
    assert_eq!(json_parsed.entries[0].folder.as_deref(), Some("Lavoro"));
    assert_eq!(json_parsed.entries[0].urls.len(), 2);
    assert!(json_parsed.entries[0].totp_uri.is_some());
    assert!(json_parsed.entries[0]
        .custom_fields
        .iter()
        .any(|cf| cf.key == "SSH_Passphrase" && cf.protected));
    assert!(json_parsed.entries[1]
        .totp_uri
        .as_ref()
        .unwrap()
        .expose_secret()
        .contains("NB2HI4DTHIXS653XO4"));

    let csv_parsed = parse_import(
        ImportFormat::BitwardenCsv,
        read_fixture("bitwarden_export.csv"),
        &ImportOptions::none(),
    )
    .unwrap();
    assert_eq!(csv_parsed.entries.len(), 2);
    assert_eq!(csv_parsed.entries[0].title, "Jira Cloud 📊");
    assert_eq!(csv_parsed.entries[0].folder.as_deref(), Some("Lavoro"));
    assert_eq!(csv_parsed.entries[0].custom_fields.len(), 1);
    assert_eq!(csv_parsed.entries[0].custom_fields[0].key, "Tenant");
}

#[test]
fn parse_onepassword_1pux_and_csv() {
    let onepux_bytes = build_test_1pux_archive();
    let parsed_1pux = parse_import(
        ImportFormat::OnePassword1Pux,
        onepux_bytes,
        &ImportOptions::none(),
    )
    .unwrap();
    assert_eq!(parsed_1pux.entries.len(), 1);
    let e = &parsed_1pux.entries[0];
    assert_eq!(e.title, "Cloud Console ☁️");
    assert_eq!(e.folder.as_deref(), Some("Aziendale"));
    assert_eq!(e.username, "sre@example.local");
    assert_eq!(e.password.expose_secret(), "1Pux!UltraSecret#88");
    assert_eq!(e.urls.len(), 2);
    assert_eq!(e.tags, vec!["infra", "prod"]);
    assert!(e.totp_uri.is_some());
    assert!(e
        .custom_fields
        .iter()
        .any(|cf| cf.key == "RecoveryCode" && cf.protected));
    assert!(e
        .custom_fields
        .iter()
        .any(|cf| cf.key == "Region" && !cf.protected));

    let parsed_csv = parse_import(
        ImportFormat::OnePasswordCsv,
        read_fixture("onepassword_export.csv"),
        &ImportOptions::none(),
    )
    .unwrap();
    assert_eq!(parsed_csv.entries.len(), 2);
    assert_eq!(parsed_csv.entries[0].title, "AWS Console ☁️");
    assert_eq!(parsed_csv.entries[0].tags, vec!["cloud", "prod"]);
    assert!(parsed_csv.entries[0].totp_uri.is_some());
}

#[test]
fn parse_dashlane_json_and_csv_fixtures() {
    let json_parsed = parse_import(
        ImportFormat::DashlaneJson,
        read_fixture("dashlane_export.json"),
        &ImportOptions::none(),
    )
    .unwrap();
    assert_eq!(json_parsed.entries.len(), 2);
    assert_eq!(json_parsed.entries[0].title, "Assicurazione Auto 🚗");
    assert_eq!(
        json_parsed.entries[0].folder.as_deref(),
        Some("Assicurazioni")
    );
    assert!(json_parsed.entries[0].totp_uri.is_some());
    assert!(json_parsed.entries[0]
        .custom_fields
        .iter()
        .any(|cf| cf.key == "secondary_login" && cf.value.expose_secret() == "PVERDI01"));
    assert_eq!(json_parsed.entries[1].username, "paolo.energia@example.local");

    let csv_parsed = parse_import(
        ImportFormat::DashlaneCsv,
        read_fixture("dashlane_export.csv"),
        &ImportOptions::none(),
    )
    .unwrap();
    assert_eq!(csv_parsed.entries.len(), 2);
    assert_eq!(csv_parsed.entries[0].title, "Shop Online 🛒");
    assert_eq!(csv_parsed.entries[0].folder.as_deref(), Some("Shopping"));
    assert_eq!(csv_parsed.entries[1].username, "solo.u2@example.local");
}

#[test]
fn parse_chrome_edge_csv_with_utf8_bom() {
    let mut raw = vec![0xEF, 0xBB, 0xBF];
    raw.extend_from_slice(&read_fixture("chrome_edge_passwords.csv"));

    let parsed = parse_import(
        ImportFormat::ChromeEdgeCsv,
        Zeroizing::new(raw),
        &ImportOptions::none(),
    )
    .unwrap();
    assert_eq!(parsed.entries.len(), 2);
    assert_eq!(parsed.entries[0].title, "Edge Intranet 🏢");
    assert_eq!(parsed.entries[0].password.expose_secret(), "Edge!Pass#2026");
    assert!(parsed.entries[0].notes.contains("più"));
}

#[test]
fn dry_run_deduplication_and_commit_policies() {
    assert_eq!(
        normalize_url("HTTPS://www.Banca.Example.Local:443/login/"),
        "banca.example.local/login"
    );

    let parsed = parse_import(
        ImportFormat::GooglePasswordManagerCsv,
        read_fixture("google_passwords.csv"),
        &ImportOptions::none(),
    )
    .unwrap();

    // Seed vault with an existing GitHub entry
    let (mut session, _) = new_test_session();
    let mut existing = VaultEntry::new("GitHub Work", "mrossi", "OldGhPass!0000");
    existing.urls = vec!["https://github.example.local/".to_owned()];
    let existing_id = session.add_entry(existing).unwrap();

    let report = dry_run_import_session(&parsed, &session).unwrap();
    assert_eq!(report.total_incoming, 3);
    // Entry 0 (Banca Ética) -> new
    // Entry 1 (GitHub Work) -> ExactMatchExisting
    // Entry 2 (Banca Ética duplicato) -> DuplicateWithinBatch { first_incoming_index: 0 }
    assert_eq!(report.new_count, 1);
    assert_eq!(report.duplicate_count, 2);
    assert_eq!(report.warning_count, 1);

    assert!(report.duplicates.iter().any(|d| {
        d.incoming_index == 1
            && d.existing_entry_id == Some(existing_id)
            && d.reason == DuplicateReason::ExactMatchExisting
    }));
    assert!(report.duplicates.iter().any(|d| {
        d.incoming_index == 2
            && d.reason
                == DuplicateReason::DuplicateWithinBatch {
                    first_incoming_index: 0,
                }
    }));

    // Commit with Skip
    let mut s_skip = new_test_session().0;
    let mut e_skip = VaultEntry::new("GitHub Work", "mrossi", "OldGhPass!0000");
    e_skip.urls = vec!["https://github.example.local".to_owned()];
    s_skip.add_entry(e_skip).unwrap();
    let res_skip = commit_import(&mut s_skip, parsed.entries.clone(), DuplicatePolicy::Skip).unwrap();
    assert_eq!(res_skip.added, 1);
    assert_eq!(res_skip.skipped, 2);
    assert_eq!(res_skip.overwritten, 0);
    assert_eq!(s_skip.entry_count().unwrap(), 2);

    // Commit with Overwrite (preserves old password in password_history!)
    let mut s_over = new_test_session().0;
    let mut e_over = VaultEntry::new("GitHub Work", "mrossi", "OldGhPass!0000");
    e_over.urls = vec!["https://github.example.local".to_owned()];
    let over_id = s_over.add_entry(e_over).unwrap();
    let res_over =
        commit_import(&mut s_over, parsed.entries.clone(), DuplicatePolicy::Overwrite).unwrap();
    // Entry 0 (Banca) added; Entry 1 (GitHub) overwrites existing; Entry 2 (Banca dup) overwrites Entry 0.
    assert_eq!(res_over.added, 1);
    assert_eq!(res_over.overwritten, 2);
    assert_eq!(s_over.entry_count().unwrap(), 2);
    let updated_secret = s_over.get_entry_secret_by_id(over_id).unwrap();
    assert_eq!(updated_secret.password.expose_secret(), "GhPass!9988");
    assert_eq!(updated_secret.password_history.len(), 1);
    assert_eq!(
        updated_secret.password_history[0].password.expose_secret(),
        "OldGhPass!0000"
    );

    // Commit with KeepBoth
    let mut s_both = new_test_session().0;
    let mut e_both = VaultEntry::new("GitHub Work", "mrossi", "OldGhPass!0000");
    e_both.urls = vec!["https://github.example.local".to_owned()];
    s_both.add_entry(e_both).unwrap();
    let res_both = commit_import(&mut s_both, parsed.entries, DuplicatePolicy::KeepBoth).unwrap();
    assert_eq!(res_both.added, 3);
    assert_eq!(s_both.entry_count().unwrap(), 4);
}

#[test]
fn corrupted_and_malformed_inputs_never_panic() {
    let opts = ImportOptions::none();

    // Empty input across formats
    for fmt in [
        ImportFormat::GooglePasswordManagerCsv,
        ImportFormat::ICloudKeychainCsv,
        ImportFormat::KeePassXml,
        ImportFormat::KeePassKdbx,
        ImportFormat::BitwardenJson,
        ImportFormat::BitwardenCsv,
        ImportFormat::OnePassword1Pux,
        ImportFormat::OnePasswordCsv,
        ImportFormat::DashlaneJson,
        ImportFormat::DashlaneCsv,
        ImportFormat::ChromeEdgeCsv,
    ] {
        let res = parse_import_slice(fmt, b"", &opts);
        assert!(matches!(res, Err(ImportError::EmptyInput)), "format {fmt:?}");
    }

    // Invalid UTF-8 on text formats
    let bad_utf8 = &[0xFF, 0xFE, 0x80, 0x81];
    assert!(matches!(
        parse_import_slice(ImportFormat::GooglePasswordManagerCsv, bad_utf8, &opts),
        Err(ImportError::InvalidUtf8)
    ));

    // Corrupted JSON fixture
    let bad_json = read_fixture("corrupted_malformed.json");
    assert!(matches!(
        parse_import(ImportFormat::BitwardenJson, bad_json.clone(), &opts),
        Err(ImportError::MalformedJson(_))
    ));
    assert!(matches!(
        parse_import(ImportFormat::DashlaneJson, bad_json, &opts),
        Err(ImportError::MalformedJson(_))
    ));

    // Corrupted XML fixture
    let bad_xml = read_fixture("corrupted_malformed.xml");
    assert!(matches!(
        parse_import(ImportFormat::KeePassXml, bad_xml, &opts),
        Err(ImportError::MalformedXml(_))
    ));

    // Missing CSV headers
    assert!(matches!(
        parse_import_slice(
            ImportFormat::ICloudKeychainCsv,
            b"foo,bar,baz\n1,2,3\n",
            &opts
        ),
        Err(ImportError::MissingCsvHeaders(_))
    ));

    // Corrupted 1PUX ZIP
    assert!(matches!(
        parse_import_slice(ImportFormat::OnePassword1Pux, b"not-a-zip-archive", &opts),
        Err(ImportError::MalformedArchive(_))
    ));

    // KDBX without credentials & corrupted KDBX bytes
    assert!(matches!(
        parse_import_slice(ImportFormat::KeePassKdbx, b"garbage-kdbx", &opts),
        Err(ImportError::MissingKdbxCredentials)
    ));
    assert!(matches!(
        parse_import_slice(
            ImportFormat::KeePassKdbx,
            b"garbage-kdbx",
            &ImportOptions::none().with_master_password("pw")
        ),
        Err(ImportError::KdbxOpenFailed(_))
    ));
}

#[test]
fn zero_secrets_in_debug_and_dry_run_report() {
    let parsed = parse_import(
        ImportFormat::BitwardenJson,
        read_fixture("bitwarden_export.json"),
        &ImportOptions::none(),
    )
    .unwrap();

    let debug_entry = format!("{:?}", parsed.entries[0]);
    assert!(!debug_entry.contains("BwJson!Secret#1"));
    assert!(!debug_entry.contains("JBSWY3DPEHPK3PXP"));
    assert!(!debug_entry.contains("HiddenPhrase!99"));
    assert!(!debug_entry.contains("Accesso VPN richiesto"));
    assert!(debug_entry.contains("[REDACTED]"));
    // Non-protected custom field is visible in Debug
    assert!(debug_entry.contains("Platform"));

    let report = dry_run_import(&parsed, &[]);
    let report_debug = format!("{report:?}");
    let report_json = serde_json::to_string(&report).unwrap();
    for secret in [
        "BwJson!Secret#1",
        "BwJson!Secret#2",
        "JBSWY3DPEHPK3PXP",
        "NB2HI4DTHIXS653XO4",
        "HiddenPhrase!99",
        "Accesso VPN richiesto",
    ] {
        assert!(!report_debug.contains(secret));
        assert!(!report_json.contains(secret));
    }
}

#[test]
fn encrypted_aqp_and_kdbx_roundtrip_plus_plaintext_guard() {
    let (mut session, factors) = new_test_session();
    let folder = session.create_folder("Finanza".to_owned(), None).unwrap();

    let mut entry = VaultEntry::new("Banca Principale", "mario@example.local", "UltraPass!2026");
    entry.folder_id = Some(folder.id);
    entry.urls = vec!["https://banca.example.local".to_owned()];
    entry.notes = SecretString::from("Nota privata di test");
    entry.totp_uri = Some(SecretString::from(
        "otpauth://totp/Banca:mario?secret=JBSWY3DPEHPK3PXP&issuer=Banca",
    ));
    entry.tags = vec!["bank".to_owned(), "vip".to_owned()];
    entry.custom_fields = vec![
        CustomField {
            key: "PIN".to_owned(),
            value: SecretString::from("123456"),
            protected: true,
        },
        CustomField {
            key: "Branch".to_owned(),
            value: SecretString::from("Roma"),
            protected: false,
        },
    ];
    let entry_id = session.add_entry(entry).unwrap();

    // 1. Encrypted .aqp round-trip
    let aqp_bytes = export_encrypted_aqp(&mut session).unwrap();
    let reopened = VaultSession::open_from_bytes(&aqp_bytes, &factors).unwrap();
    assert_eq!(reopened.entry_count().unwrap(), 1);
    assert_eq!(
        reopened
            .get_entry_secret_by_id(entry_id)
            .unwrap()
            .password
            .expose_secret(),
        "UltraPass!2026"
    );

    // 2. Encrypted .kdbx (KDBX 4) round-trip with master password + keyfile
    let kdbx_pw = SecretString::from("KdbxExportPass!99");
    let kdbx_kf = SecretBytes::from_slice(b"32-byte-deterministic-keyfile!!!");
    let kdbx_bytes = export_encrypted_kdbx(&session, &kdbx_pw, Some(&kdbx_kf)).unwrap();

    // Wrong password must fail
    assert!(matches!(
        parse_import_slice(
            ImportFormat::KeePassKdbx,
            &kdbx_bytes,
            &ImportOptions::none()
                .with_master_password("WrongPassword")
                .with_keyfile_bytes(kdbx_kf.as_bytes().to_vec())
        ),
        Err(ImportError::KdbxOpenFailed(_))
    ));

    // Correct password + keyfile succeeds and preserves all fields
    let imported_kdbx = parse_import(
        ImportFormat::KeePassKdbx,
        Zeroizing::new(kdbx_bytes),
        &ImportOptions::none()
            .with_master_password("KdbxExportPass!99")
            .with_keyfile_bytes(kdbx_kf.as_bytes().to_vec()),
    )
    .unwrap();
    assert_eq!(imported_kdbx.entries.len(), 1);
    let ke = &imported_kdbx.entries[0];
    assert_eq!(ke.title, "Banca Principale");
    assert_eq!(ke.username, "mario@example.local");
    assert_eq!(ke.password.expose_secret(), "UltraPass!2026");
    assert_eq!(ke.folder.as_deref(), Some("Finanza"));
    assert_eq!(ke.tags, vec!["bank", "vip"]);
    assert_eq!(
        ke.totp_uri.as_ref().unwrap().expose_secret(),
        "otpauth://totp/Banca:mario?secret=JBSWY3DPEHPK3PXP&issuer=Banca"
    );
    assert!(ke
        .custom_fields
        .iter()
        .any(|cf| cf.key == "PIN" && cf.protected && cf.value.expose_secret() == "123456"));
    assert!(ke
        .custom_fields
        .iter()
        .any(|cf| cf.key == "Branch" && !cf.protected && cf.value.expose_secret() == "Roma"));

    // 3. Plaintext export blocked unless ALL 3 guard flags are true
    for r in [false, true] {
        for c1 in [false, true] {
            for c2 in [false, true] {
                if r && c1 && c2 {
                    continue;
                }
                assert!(matches!(
                    PlaintextExportGuard::new(r, c1, c2),
                    Err(ImportError::PlaintextExportDisabled)
                ));
            }
        }
    }

    // Default / disabled guard is rejected by export_plaintext
    assert!(matches!(
        export_plaintext(
            &session,
            PlaintextExportFormat::Json,
            &PlaintextExportGuard::default()
        ),
        Err(ImportError::PlaintextExportDisabled)
    ));
    assert!(matches!(
        export_plaintext(
            &session,
            PlaintextExportFormat::Csv,
            &PlaintextExportGuard::disabled()
        ),
        Err(ImportError::PlaintextExportDisabled)
    ));

    // Only when all 3 flags are explicitly true does PlaintextExportGuard::new succeed
    let unlocked_guard = PlaintextExportGuard::new(true, true, true).unwrap();
    let csv_plain =
        export_plaintext(&session, PlaintextExportFormat::Csv, &unlocked_guard).unwrap();
    let csv_str = std::str::from_utf8(&csv_plain).unwrap();
    assert!(csv_str.contains("Banca Principale"));
    assert!(csv_str.contains("UltraPass!2026"));

    let json_plain =
        export_plaintext(&session, PlaintextExportFormat::Json, &unlocked_guard).unwrap();
    let json_str = std::str::from_utf8(&json_plain).unwrap();
    assert!(json_str.contains("Banca Principale"));
    assert!(json_str.contains("UltraPass!2026"));
}

// ============================================================================
// ADR-002 Fase 3A: ALT-05, MED-08, MED-09, BAS-07 & Chrome Namespace Isolation
// ============================================================================

#[test]
fn alt05_anti_dos_limits_zip_bomb_and_group_depth() {
    let opts = ImportOptions::none();

    // 1. Raw payload > MAX_IMPORT_BYTES rejected immediately
    let oversized = vec![b'a'; MAX_IMPORT_BYTES + 1];
    assert!(matches!(
        parse_import_slice(ImportFormat::GooglePasswordManagerCsv, &oversized, &opts),
        Err(ImportError::PayloadTooLarge {
            actual,
            limit: MAX_IMPORT_BYTES
        }) if actual == MAX_IMPORT_BYTES + 1
    ));

    // 2. Simulated 1PUX ZIP bomb: export.data decompresses to MAX_DECOMPRESSED_1PUX_BYTES + 1024
    //    (highly compressible zeros -> tiny ZIP container, rejected by Read::take)
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut zip_buf);
        let zip_opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("export.data", zip_opts).unwrap();
        let chunk = vec![b' '; 1024 * 1024]; // 1 MiB chunk
        let total_chunks = (MAX_DECOMPRESSED_1PUX_BYTES / (1024 * 1024)) + 1;
        for _ in 0..total_chunks {
            zip.write_all(&chunk).unwrap();
        }
        zip.finish().unwrap();
    }
    let bomb_bytes = zip_buf.into_inner();
    assert!(
        bomb_bytes.len() < 1024 * 1024,
        "compressed ZIP bomb should be small (<1 MiB), got {} bytes",
        bomb_bytes.len()
    );
    assert!(matches!(
        parse_import_slice(ImportFormat::OnePassword1Pux, &bomb_bytes, &opts),
        Err(ImportError::DecompressedPayloadTooLarge {
            limit: MAX_DECOMPRESSED_1PUX_BYTES
        })
    ));

    // 3. KeePass XML with nesting depth > MAX_GROUP_DEPTH rejected without stack overflow
    let depth = MAX_GROUP_DEPTH + 2;
    let mut deep_xml = String::from("<KeePassFile><Root>");
    for i in 0..depth {
        deep_xml.push_str(&format!("<Group><Name>G{i}</Name>"));
    }
    for _ in 0..depth {
        deep_xml.push_str("</Group>");
    }
    deep_xml.push_str("</Root></KeePassFile>");
    assert!(matches!(
        parse_import_slice(ImportFormat::KeePassXml, deep_xml.as_bytes(), &opts),
        Err(ImportError::GroupDepthExceeded {
            limit: MAX_GROUP_DEPTH
        })
    ));

    // 4. KeePass KDBX with nesting depth > MAX_GROUP_DEPTH rejected iteratively without stack overflow
    let mut db = keepass::Database::new(Default::default());
    db.root.name = "Root".to_owned();
    let mut current = &mut db.root;
    for i in 0..=MAX_GROUP_DEPTH {
        let g = keepass::db::Group::new(&format!("Level{i}"));
        current.groups.push(g);
        current = current.groups.last_mut().unwrap();
    }
    let mut kdbx_bytes = Vec::new();
    let key = keepass::DatabaseKey::new().with_password("deep-test-pw");
    db.save(&mut kdbx_bytes, key).unwrap();

    assert!(matches!(
        parse_import_slice(
            ImportFormat::KeePassKdbx,
            &kdbx_bytes,
            &ImportOptions::none().with_master_password("deep-test-pw"),
        ),
        Err(ImportError::GroupDepthExceeded {
            limit: MAX_GROUP_DEPTH
        })
    ));
}

#[test]
fn med08_csv_formula_injection_and_protected_kdbx_notes() {
    let (mut session, _) = new_test_session();

    let mut e1 = VaultEntry::new("=CMD|' /C calc'!A0", "+1+1", "-2+3");
    e1.urls = vec!["@SUM(A1)".to_owned()];
    e1.notes = SecretString::from("  =HYPERLINK(\"http://evil\")");
    e1.tags = vec!["\t=1+1".to_owned()];
    session.add_entry(e1).unwrap();

    let mut e2 = VaultEntry::new("\r+2", "normal_user", "SafePass!1");
    e2.notes = SecretString::from("Top secret protected note");
    session.add_entry(e2).unwrap();

    // 1. Plaintext CSV export sanitizes every dangerous formula cell with leading `'`
    let guard = PlaintextExportGuard::new(true, true, true).unwrap();
    let csv_bytes = export_plaintext(&session, PlaintextExportFormat::Csv, &guard).unwrap();

    let mut rdr = csv::Reader::from_reader(csv_bytes.as_slice());
    let rows: Vec<csv::StringRecord> = rdr.records().map(|r| r.unwrap()).collect();
    assert_eq!(rows.len(), 2);

    // Row 0: title, url, username, password, notes, folder, tags, totp_uri
    assert_eq!(&rows[0][0], "'=CMD|' /C calc'!A0");
    assert_eq!(&rows[0][1], "'@SUM(A1)");
    assert_eq!(&rows[0][2], "'+1+1");
    assert_eq!(&rows[0][3], "'-2+3");
    assert_eq!(&rows[0][4], "'  =HYPERLINK(\"http://evil\")");
    assert_eq!(&rows[0][6], "'\t=1+1");

    // Row 1: \r+2 sanitized, normal fields untouched
    assert_eq!(&rows[1][0], "'\r+2");
    assert_eq!(&rows[1][2], "normal_user");
    assert_eq!(&rows[1][3], "SafePass!1");
    assert_eq!(&rows[1][4], "Top secret protected note");

    // 2. KDBX export marks Notes as Value::Protected (not Unprotected)
    let kdbx_pw = SecretString::from("KdbxNotesTest!99");
    let kdbx_bytes = export_encrypted_kdbx(&session, &kdbx_pw, None).unwrap();
    let mut slice = kdbx_bytes.as_slice();
    let key = keepass::DatabaseKey::new().with_password("KdbxNotesTest!99");
    let db = keepass::Database::open(&mut slice, key).unwrap();

    assert_eq!(db.root.entries.len(), 2);
    for entry in &db.root.entries {
        match entry.fields.get("Notes") {
            Some(keepass::db::Value::Protected(sec)) => {
                assert!(!sec.unsecure().is_empty());
            }
            other => panic!("expected Notes to be Value::Protected, got {other:?}"),
        }
    }
}

#[test]
fn med09_skip_no_orphan_folders_overwrite_no_duplication_and_kdbx_hierarchy() {
    // Part A: DuplicatePolicy::Skip must NOT create orphan folders
    let (mut session, _) = new_test_session();
    let mut existing = VaultEntry::new("GitHub", "dev@example.local", "OldPass!1");
    existing.urls = vec!["https://github.com".to_owned()];
    session.add_entry(existing).unwrap();
    assert!(session.list_folders().unwrap().is_empty());

    let mut dup_entry = NormalizedEntry::default();
    dup_entry.title = "GitHub".to_owned();
    dup_entry.username = "dev@example.local".to_owned();
    dup_entry.password = SecretString::from("NewPass!2");
    dup_entry.urls = vec!["https://github.com".to_owned()];
    dup_entry.folder = Some("OrphanFolderShouldNotExist".to_owned());
    let dup_with_folder = vec![dup_entry];
    let skip_res = commit_import(&mut session, dup_with_folder, DuplicatePolicy::Skip).unwrap();
    assert_eq!(skip_res.skipped, 1);
    assert_eq!(skip_res.added, 0);
    assert_eq!(skip_res.folders_created, 0);
    assert!(
        session.list_folders().unwrap().is_empty(),
        "DuplicatePolicy::Skip must never create orphan folders"
    );

    // Part B: DuplicatePolicy::Overwrite on within-batch (url, username) collision updates instead of duplicating
    let (mut batch_session, _) = new_test_session();
    let mut svc_v1 = NormalizedEntry::default();
    svc_v1.title = "Service v1".to_owned();
    svc_v1.username = "alice@example.local".to_owned();
    svc_v1.password = SecretString::from("PassV1!");
    svc_v1.urls = vec!["https://www.service.example.local/".to_owned()];

    let mut svc_v2 = NormalizedEntry::default();
    svc_v2.title = "Service v2".to_owned();
    svc_v2.username = "alice@example.local".to_owned();
    svc_v2.password = SecretString::from("PassV2!");
    svc_v2.urls = vec!["https://service.example.local".to_owned()];

    let within_batch_collision = vec![svc_v1, svc_v2];
    let ow_res = commit_import(
        &mut batch_session,
        within_batch_collision,
        DuplicatePolicy::Overwrite,
    )
    .unwrap();
    assert_eq!(ow_res.added, 1);
    assert_eq!(ow_res.overwritten, 1);
    assert_eq!(batch_session.entry_count().unwrap(), 1);
    let only_meta = &batch_session.list_metadata().unwrap()[0];
    assert_eq!(only_meta.title, "Service v2");
    let secret = batch_session.get_entry_secret_by_id(only_meta.id).unwrap();
    assert_eq!(secret.password.expose_secret(), "PassV2!");
    assert_eq!(secret.password_history.len(), 1);
    assert_eq!(secret.password_history[0].password.expose_secret(), "PassV1!");

    // Part C: export_encrypted_kdbx preserves nested folder hierarchy, multi-URLs, favorite, and password_history
    let (mut kdbx_session, _) = new_test_session();
    let parent = kdbx_session.create_folder("Work".to_owned(), None).unwrap();
    let child = kdbx_session
        .create_folder("Cloud".to_owned(), Some(parent.id))
        .unwrap();

    let mut entry = VaultEntry::new("AWS Console", "admin@corp.local", "FirstPass!1");
    entry.folder_id = Some(child.id);
    entry.urls = vec![
        "https://console.aws.example.local".to_owned(),
        "https://sso.aws.example.local".to_owned(),
        "https://billing.aws.example.local".to_owned(),
    ];
    entry.favorite = true;
    let eid = kdbx_session.add_entry(entry).unwrap();

    // Update password once to populate password_history
    let mut updated = VaultEntry::new("AWS Console", "admin@corp.local", "SecondPass!2");
    updated.id = eid;
    updated.folder_id = Some(child.id);
    updated.urls = vec![
        "https://console.aws.example.local".to_owned(),
        "https://sso.aws.example.local".to_owned(),
        "https://billing.aws.example.local".to_owned(),
    ];
    updated.favorite = true;
    kdbx_session.update_entry(updated).unwrap();

    let kdbx_pw = SecretString::from("HierarchyExport!99");
    let kdbx_bytes = export_encrypted_kdbx(&kdbx_session, &kdbx_pw, None).unwrap();

    // Verify raw KDBX structure (nested group + history + favorite)
    let mut raw_slice = kdbx_bytes.as_slice();
    let raw_db = keepass::Database::open(
        &mut raw_slice,
        keepass::DatabaseKey::new().with_password("HierarchyExport!99"),
    )
    .unwrap();
    assert_eq!(raw_db.root.groups.len(), 1);
    assert_eq!(raw_db.root.groups[0].name, "Work");
    assert_eq!(raw_db.root.groups[0].groups.len(), 1);
    assert_eq!(raw_db.root.groups[0].groups[0].name, "Cloud");
    let raw_entry = &raw_db.root.groups[0].groups[0].entries[0];
    assert_eq!(raw_entry.get("AQPass_Favorite"), Some("true"));
    let hist = raw_entry.history.as_ref().expect("history must be preserved");
    assert_eq!(hist.get_entries().len(), 1);
    assert_eq!(hist.get_entries()[0].get_password(), Some("FirstPass!1"));

    // Verify re-import preserves "Work/Cloud" folder path and all 3 URLs
    let reimported = parse_import_slice(
        ImportFormat::KeePassKdbx,
        &kdbx_bytes,
        &ImportOptions::none().with_master_password("HierarchyExport!99"),
    )
    .unwrap();
    assert_eq!(reimported.entries.len(), 1);
    assert_eq!(reimported.entries[0].folder.as_deref(), Some("Work/Cloud"));
    assert_eq!(
        reimported.entries[0].urls,
        vec![
            "https://console.aws.example.local",
            "https://sso.aws.example.local",
            "https://billing.aws.example.local",
        ]
    );
}

#[test]
fn chrome_namespace_isolation_prevents_cross_namespace_collisions() {
    let (mut session, _) = new_test_session();

    // Existing entry in EntrySource::Primary
    let mut primary_entry = VaultEntry::new("Gmail", "mario@gmail.com", "PrimaryPass!1");
    primary_entry.urls = vec!["https://mail.google.com".to_owned()];
    primary_entry.source_namespace = EntrySource::Primary;
    session.add_entry(primary_entry).unwrap();

    let chrome_mario = EntrySource::ChromeProfile {
        profile_label: "Chrome — mario@gmail.com".to_owned(),
    };
    let chrome_work = EntrySource::ChromeProfile {
        profile_label: "Chrome — work@corp.local".to_owned(),
    };

    let csv_payload = b"name,url,username,password,note\nGmail,https://mail.google.com,mario@gmail.com,ChromePass!2,imported from chrome\n";
    let parsed = parse_import_slice(
        ImportFormat::ChromeEdgeCsv,
        csv_payload,
        &ImportOptions::none(),
    )
    .unwrap();

    // 1. Dry-run into ChromeProfile must NOT collide with identical Primary entry
    let report = dry_run_import_session_with_namespace(&parsed, &session, &chrome_mario).unwrap();
    assert_eq!(report.new_count, 1);
    assert_eq!(report.duplicate_count, 0);

    // 2. Commit into ChromeProfile adds the entry with source_namespace = chrome_mario
    let commit1 = commit_import_with_namespace(
        &mut session,
        parsed.entries.clone(),
        DuplicatePolicy::Skip,
        chrome_mario.clone(),
    )
    .unwrap();
    assert_eq!(commit1.added, 1);
    assert_eq!(commit1.skipped, 0);
    assert_eq!(session.entry_count().unwrap(), 2);

    let all_meta = session.list_metadata().unwrap();
    assert!(all_meta
        .iter()
        .any(|m| m.source_namespace == EntrySource::Primary));
    assert!(all_meta
        .iter()
        .any(|m| m.source_namespace == chrome_mario));

    // 3. Re-importing into the SAME ChromeProfile deduplicates properly
    let report_same =
        dry_run_import_session_with_namespace(&parsed, &session, &chrome_mario).unwrap();
    assert_eq!(report_same.new_count, 0);
    assert_eq!(report_same.duplicate_count, 1);
    assert_eq!(
        report_same.duplicates[0].reason,
        DuplicateReason::ExactMatchExisting
    );

    let commit_skip = commit_import_with_namespace(
        &mut session,
        parsed.entries.clone(),
        DuplicatePolicy::Skip,
        chrome_mario.clone(),
    )
    .unwrap();
    assert_eq!(commit_skip.skipped, 1);
    assert_eq!(commit_skip.added, 0);
    assert_eq!(session.entry_count().unwrap(), 2);

    // 4. Importing into a DIFFERENT ChromeProfile does NOT collide with chrome_mario or Primary
    let report_other =
        dry_run_import_session_with_namespace(&parsed, &session, &chrome_work).unwrap();
    assert_eq!(report_other.new_count, 1);
    assert_eq!(report_other.duplicate_count, 0);
}

#[test]
fn cert2_alt01_export_payload_to_kdbx_from_cloned_session_payload_roundtrip() {
    let (mut session, _factors) = new_test_session();
    let folder = session.create_folder("Lavoro".to_owned(), None).unwrap();

    let mut entry = VaultEntry::new(
        "Portale Aziendale",
        "alice@corp.local",
        SecretString::from("CorpSecret!2026"),
    );
    entry.folder_id = Some(folder.id);
    entry.notes = SecretString::from("Note riservate export diretto");
    entry.tags = vec!["work".to_owned()];
    entry.custom_fields = vec![CustomField {
        key: "PIN".to_owned(),
        value: SecretString::from("9876"),
        protected: true,
    }];
    session.add_entry(entry).unwrap();

    // Exact flow used by `export_vault` command: clone `VaultPayload` (with its own `vault_id`)
    // under lock and export directly via `export_payload_to_kdbx` without any ephemeral session.
    let session_vault_id = session.header().unwrap().vault_id;
    let payload = session.clone_payload().unwrap();
    assert_eq!(payload.vault_id.as_bytes(), &session_vault_id);

    let export_pw = SecretString::from("DirectKdbxPass!2026");
    let kdbx_bytes = export_payload_to_kdbx(&payload, &export_pw, None).unwrap();
    assert!(!kdbx_bytes.is_empty());

    // Decrypt and verify round-trip fidelity
    let reimported = parse_import_slice(
        ImportFormat::KeePassKdbx,
        &kdbx_bytes,
        &ImportOptions::none().with_master_password("DirectKdbxPass!2026"),
    )
    .unwrap();
    assert_eq!(reimported.entries.len(), 1);
    let e = &reimported.entries[0];
    assert_eq!(e.title, "Portale Aziendale");
    assert_eq!(e.username, "alice@corp.local");
    assert_eq!(e.password.expose_secret(), "CorpSecret!2026");
    assert_eq!(e.notes.as_str(), "Note riservate export diretto");
    assert_eq!(e.folder.as_deref(), Some("Lavoro"));
    assert_eq!(e.tags, vec!["work"]);
    assert!(e
        .custom_fields
        .iter()
        .any(|cf| cf.key == "PIN" && cf.value.expose_secret() == "9876" && cf.protected));
}
