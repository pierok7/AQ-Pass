//! Local filesystem path validation & capped file reading (`ALT-03`, ADR-002).
//!
//! Enforces strict offline local-only path hygiene:
//! - Rejects empty/whitespace strings, NUL bytes, UNC paths (`\\`, `//`), Windows device paths
//!   (`\\.\`, `\\?\`), Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`,
//!   `LPT1..9` case-insensitive with or without extension), `ParentDir` (`..`) traversal,
//!   and symbolic links / Windows reparse points (`symlink_metadata`).
//! - Enforces context-specific extension allowlists and anti-overwrite rules.
//! - Provides capped file readers (`read_capped_file`, `read_header_prefix`) returning
//!   `Zeroizing<Vec<u8>>` to prevent OOM/DoS attacks.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use zeroize::Zeroizing;

pub const MAX_HEADER_READ_BYTES: u64 = 512;
pub const MAX_VAULT_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_KEYFILE_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_IMPORT_FILE_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_QR_IMAGE_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathPolicy {
    /// Existing `.aqp` vault file (must exist and be a regular file).
    VaultExisting,
    /// New `.aqp` vault file (must NOT already exist — refuses overwrite).
    VaultCreate,
    /// Backup directory (existing directory or creatable path, no symlinks/UNC).
    BackupDir,
    /// Export destination file (`.aqp`, `.aqbackup`, `.kdbx`).
    ExportFile,
    /// Import source or local file to shred (`.csv`, `.json`, `.xml`, `.1pux`, `.kdbx`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.bmp`).
    ImportOrShredFile,
    /// Keyfile creation destination (`.keyx`, `.key`, `.bin`, refuses overwrite if it already exists).
    KeyfileCreate,
    /// Existing local keyfile (`.keyx`, `.key`, `.bin`, must exist and be a regular non-symlink file).
    KeyfileExisting,
}

const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn is_windows_reserved_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed
        .split(['.', ':'])
        .next()
        .unwrap_or(trimmed)
        .trim_end();
    RESERVED_WINDOWS_NAMES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn check_no_symlinks_in_ancestors(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    for comp in path.components() {
        current.push(comp.as_os_str());
        // Skip drive prefix / root dir metadata quirks
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(
                        "Percorso rifiutato: collegamenti simbolici o reparse point non sono consentiti"
                            .to_owned(),
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Remaining tail does not exist yet
                break;
            }
            Err(e) => {
                return Err(format!("Impossibile verificare metadati percorso: {e}"));
            }
        }
    }
    Ok(())
}

fn check_extension_allowlist(path: &Path, allowed: &[&str]) -> Result<(), String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "Estensione file mancante o non valida".to_owned())?;

    if !allowed.iter().any(|a| *a == ext) {
        return Err(format!(
            "Estensione '.{ext}' non consentita per questa operazione"
        ));
    }
    Ok(())
}

/// Validates a local filesystem path according to `policy` (ADR-002 `ALT-03`).
pub fn validate_local_path(raw: &str, policy: PathPolicy) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Percorso file non specificato".to_owned());
    }
    if trimmed.contains('\0') {
        return Err("Percorso rifiutato: carattere NUL non consentito".to_owned());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(
            "Percorso rifiutato: percorsi di rete UNC o device path Windows non sono consentiti"
                .to_owned(),
        );
    }

    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(
            "Percorso rifiutato: è richiesto un percorso assoluto locale (path relativi o drive-relative non consentiti)"
                .to_owned(),
        );
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err("Percorso rifiutato: traversal '..' non consentito".to_owned());
            }
            Component::Normal(os_str) => {
                let s = os_str
                    .to_str()
                    .ok_or_else(|| "Percorso contiene caratteri Unicode non validi".to_owned())?;
                if s.contains(':') {
                    return Err(
                        "Percorso rifiutato: carattere ':' (NTFS Alternate Data Stream) non consentito"
                            .to_owned(),
                    );
                }
                if s.chars().any(|c| (c as u32) < 0x20) {
                    return Err(
                        "Percorso rifiutato: caratteri di controllo non consentiti".to_owned(),
                    );
                }
                if is_windows_reserved_name(s) {
                    return Err(format!(
                        "Percorso rifiutato: nome dispositivo Windows riservato '{s}'"
                    ));
                }
            }
            Component::Prefix(prefix) => {
                use std::path::Prefix;
                match prefix.kind() {
                    Prefix::Disk(_) => {}
                    _ => {
                        return Err(
                            "Percorso rifiutato: prefisso UNC o device non consentito".to_owned()
                        );
                    }
                }
            }
            Component::RootDir | Component::CurDir => {}
        }
    }

    check_no_symlinks_in_ancestors(&path)?;

    match policy {
        PathPolicy::VaultExisting => {
            check_extension_allowlist(&path, &["aqp"])?;
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("File vault .aqp non accessibile: {e}"))?;
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err("Il percorso del vault deve essere un file regolare".to_owned());
            }
        }
        PathPolicy::VaultCreate => {
            check_extension_allowlist(&path, &["aqp"])?;
            if fs::symlink_metadata(&path).is_ok() {
                return Err(
                    "Il file .aqp esiste già: sovrascrittura rifiutata per sicurezza".to_owned(),
                );
            }
        }
        PathPolicy::BackupDir => {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err("Il percorso di backup deve essere una cartella locale".to_owned());
                }
            }
        }
        PathPolicy::ExportFile => {
            check_extension_allowlist(&path, &["aqp", "aqbackup", "kdbx"])?;
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if is_symlink_or_reparse(&meta) || meta.file_type().is_dir() {
                    return Err(
                        "Il percorso di export deve essere un file regolare non simbolico"
                            .to_owned(),
                    );
                }
            }
        }
        PathPolicy::ImportOrShredFile => {
            check_extension_allowlist(
                &path,
                &[
                    "csv", "json", "xml", "1pux", "kdbx", "png", "jpg", "jpeg", "webp", "bmp",
                ],
            )?;
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("File non accessibile: {e}"))?;
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err("Il percorso selezionato deve essere un file regolare".to_owned());
            }
        }
        PathPolicy::KeyfileCreate => {
            check_extension_allowlist(&path, &["keyx", "key", "bin"])?;
            if fs::symlink_metadata(&path).is_ok() {
                return Err(
                    "Il file keyfile esiste già: sovrascrittura rifiutata per sicurezza".to_owned(),
                );
            }
        }
        PathPolicy::KeyfileExisting => {
            check_extension_allowlist(&path, &["keyx", "key", "bin"])?;
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("File keyfile non accessibile: {e}"))?;
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err("Il percorso del keyfile deve essere un file regolare".to_owned());
            }
        }
    }

    Ok(path)
}

/// Returns a canonicalized path if the target exists, or a normalized path fallback.
/// Used for consistent allowlist/exclusion comparisons (`CERT-ALT-01`).
pub fn canonical_or_normalized_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    #[cfg(windows)]
    {
        PathBuf::from(path.to_string_lossy().replace('/', "\\").to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn paths_refer_to_same_target(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .replace('/', "\\")
            .eq_ignore_ascii_case(&b.to_string_lossy().replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// Validates an export destination path and refuses overwriting the currently active vault file.
pub fn validate_export_path(
    raw: &str,
    active_vault_path: Option<&Path>,
) -> Result<PathBuf, String> {
    let target = validate_local_path(raw, PathPolicy::ExportFile)?;
    if let Some(active) = active_vault_path {
        if paths_refer_to_same_target(&target, active) {
            return Err(
                "Export rifiutato: impossibile sovrascrivere il file vault attivo".to_owned(),
            );
        }
    }
    Ok(target)
}

/// Reads a regular local file into a `Zeroizing<Vec<u8>>`, enforcing `max_bytes` both via
/// `symlink_metadata` and via `Read::take(max_bytes + 1)` against TOCTOU file growth.
pub fn read_capped_file(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Impossibile leggere metadati file: {e}"))?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err("Lettura rifiutata: il target non è un file regolare".to_owned());
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File troppo grande ({} byte; limite consentito {} byte)",
            meta.len(),
            max_bytes
        ));
    }

    let file = File::open(path).map_err(|e| format!("Impossibile aprire il file: {e}"))?;
    let cap_hint = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap_hint));
    let mut reader = file.take(max_bytes.saturating_add(1));
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Errore lettura file: {e}"))?;

    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File supera il limite massimo consentito ({max_bytes} byte)"
        ));
    }

    Ok(buf)
}

/// Reads at most `MAX_HEADER_READ_BYTES` (512 bytes) from the start of a regular `.aqp` file
/// for header-only policy inspection without loading the entire ciphertext into RAM.
pub fn read_header_prefix(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Impossibile leggere metadati file: {e}"))?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err("Lettura rifiutata: il target non è un file regolare".to_owned());
    }
    let file = File::open(path).map_err(|e| format!("Impossibile aprire il vault: {e}"))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_HEADER_READ_BYTES as usize));
    let mut reader = file.take(MAX_HEADER_READ_BYTES);
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Errore lettura header vault: {e}"))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("aq-pass-pg-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rejects_unc_device_paths_reserved_names_and_traversal() {
        assert!(validate_local_path("", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path("   ", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"\\server\share\vault.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path("//server/share/vault.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"\\.\PhysicalDrive0.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"\\?\C:\vault.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"C:\tmp\..\vault.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"C:\tmp\CON.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"C:\tmp\nul.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"C:\tmp\Com1.keyx", PathPolicy::KeyfileCreate).is_err());
        assert!(validate_local_path(r"C:\tmp\lpt9.csv", PathPolicy::ImportOrShredFile).is_err());
        // CERT-MED-01: NTFS ADS, reserved names with ADS, control chars, relative & drive-relative paths
        assert!(validate_local_path(r"C:\tmp\file.aqp:evil.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"C:\tmp\CON:stream.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path("C:\\tmp\\bad\x07name.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path("vault.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r".\vault.aqp", PathPolicy::VaultCreate).is_err());
        assert!(validate_local_path(r"C:vault.aqp", PathPolicy::VaultCreate).is_err());
    }

    #[test]
    fn enforces_extensions_and_overwrite_refusal() {
        let tmp = TempDir::new("ext");
        let existing_aqp = tmp.path().join("existing.aqp");
        fs::write(&existing_aqp, b"AQPASS01").unwrap();

        // Refuses disallowed extension
        let bad_ext = tmp.path().join("vault.exe");
        assert!(
            validate_local_path(&bad_ext.to_string_lossy(), PathPolicy::VaultCreate).is_err()
        );

        // VaultCreate refuses overwriting an existing file
        assert!(
            validate_local_path(&existing_aqp.to_string_lossy(), PathPolicy::VaultCreate).is_err()
        );
        // VaultExisting accepts it
        assert!(
            validate_local_path(&existing_aqp.to_string_lossy(), PathPolicy::VaultExisting).is_ok()
        );

        // KeyfileCreate refuses overwrite
        let existing_kf = tmp.path().join("secret.keyx");
        fs::write(&existing_kf, b"0123456789").unwrap();
        assert!(
            validate_local_path(&existing_kf.to_string_lossy(), PathPolicy::KeyfileCreate).is_err()
        );
        let new_kf = tmp.path().join("fresh.keyx");
        assert!(validate_local_path(&new_kf.to_string_lossy(), PathPolicy::KeyfileCreate).is_ok());

        // Export refuses overwriting active vault
        assert!(
            validate_export_path(&existing_aqp.to_string_lossy(), Some(&existing_aqp)).is_err()
        );
        let export_other = tmp.path().join("copy.aqp");
        assert!(
            validate_export_path(&export_other.to_string_lossy(), Some(&existing_aqp)).is_ok()
        );
    }

    #[test]
    fn read_capped_file_rejects_oversized_file() {
        let tmp = TempDir::new("cap");
        let file = tmp.path().join("big.csv");
        fs::write(&file, vec![b'A'; 1024]).unwrap();

        assert!(read_capped_file(&file, 1024).is_ok());
        assert!(read_capped_file(&file, 1023).is_err());
    }

    #[test]
    fn adr004_keyfile_existing_policy_enforces_extensions_regular_file_and_hygiene() {
        let tmp = TempDir::new("kf-existing");

        // Accepts existing regular .key, .keyx, .bin files
        for name in ["a.key", "b.keyx", "c.bin", "UPPER.KEYX"] {
            let p = tmp.path().join(name);
            fs::write(&p, b"keyfile-entropy-bytes").unwrap();
            assert!(
                validate_local_path(&p.to_string_lossy(), PathPolicy::KeyfileExisting).is_ok(),
                "expected {name} to be accepted"
            );
        }

        // Rejects non-existent file
        let missing = tmp.path().join("missing.keyx");
        assert!(
            validate_local_path(&missing.to_string_lossy(), PathPolicy::KeyfileExisting).is_err()
        );

        // Rejects directory even if named with .keyx extension
        let dir_kf = tmp.path().join("dir.keyx");
        fs::create_dir_all(&dir_kf).unwrap();
        assert!(
            validate_local_path(&dir_kf.to_string_lossy(), PathPolicy::KeyfileExisting).is_err()
        );

        // Rejects disallowed extension
        let bad_ext = tmp.path().join("not-a-key.txt");
        fs::write(&bad_ext, b"hello").unwrap();
        assert!(
            validate_local_path(&bad_ext.to_string_lossy(), PathPolicy::KeyfileExisting).is_err()
        );

        // Rejects traversal, UNC, and NTFS ADS
        assert!(validate_local_path(r"C:\tmp\..\secret.keyx", PathPolicy::KeyfileExisting).is_err());
        assert!(
            validate_local_path(r"\\server\share\secret.keyx", PathPolicy::KeyfileExisting)
                .is_err()
        );
        assert!(
            validate_local_path(r"C:\tmp\secret.keyx:evil.keyx", PathPolicy::KeyfileExisting)
                .is_err()
        );
    }
}
