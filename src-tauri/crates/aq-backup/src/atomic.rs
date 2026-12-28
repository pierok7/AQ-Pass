use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::BackupError;

/// Maximum vault/backup `.aqp` file size read into memory (64 MiB, CERT-BAS-03).
pub const MAX_VAULT_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum `backup-manifest.json` size read into memory (4 MiB, CERT-BAS-03).
pub const MAX_MANIFEST_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum checksum/sidecar file size read into memory (1 MiB, CERT-BAS-03).
pub const MAX_CHECKSUM_FILE_BYTES: u64 = 1024 * 1024;

/// Computes the lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Streams `path` in 64 KiB chunks and computes its lowercase hexadecimal SHA-256 digest
/// without loading the entire file into RAM (BAS-06).
pub fn sha256_file_hex(path: &Path) -> Result<String, BackupError> {
    const STREAM_CHUNK_SIZE: usize = 64 * 1024;
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Reads a regular file into memory up to `max_bytes`, refusing symbolic links / reparse points
/// and non-regular files (CERT-BAS-03).
pub fn read_regular_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, BackupError> {
    let file = open_regular_read_no_follow(path)?;
    let mut buf = Vec::new();
    let limit_plus_one = max_bytes.saturating_add(1);
    file.take(limit_plus_one).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(BackupError::FileTooLarge {
            path: path.to_path_buf(),
            limit: max_bytes,
        });
    }
    Ok(buf)
}

/// Returns `true` only for Microsoft Cloud Files filter reparse tags
/// (`IO_REPARSE_TAG_CLOUD` = `0x9000_001A` through `IO_REPARSE_TAG_CLOUD_F` = `0x9000_F01A`).
///
/// Explicitly rejects symlinks (`0xA000_000C`), mount points / junctions (`0xA000_0003`),
/// AppExecLink (`0x8000_001B`), and any other reparse point tag (fail-closed).
pub fn is_allowed_cloud_reparse_tag(tag: u32) -> bool {
    const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
    const IO_REPARSE_TAG_CLOUD_MASK: u32 = !0x0000_F000;
    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}

/// Returns `true` if `path`/`meta` represents a symlink or a disallowed reparse point.
///
/// On Windows, Microsoft Cloud Files filter reparse points (`IO_REPARSE_TAG_CLOUD`..
/// `IO_REPARSE_TAG_CLOUD_F`, such as OneDrive Files On-Demand) are allowed after inspecting
/// the real reparse tag via `FindFirstFileW` without opening or hydrating the file.
/// Any failure to inspect the tag fails closed (returns `true`).
pub fn is_disallowed_reparse_or_symlink(path: &Path, meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            FindClose, FindFirstFileW, FILE_ATTRIBUTE_REPARSE_POINT, WIN32_FIND_DATAW,
        };

        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return false;
        }

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        while wide.len() > 1
            && (wide.last() == Some(&(b'\\' as u16)) || wide.last() == Some(&(b'/' as u16)))
        {
            if wide.len() == 3 && wide[1] == (b':' as u16) {
                break;
            }
            wide.pop();
        }
        wide.push(0);

        let mut find_data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: `wide` is a valid null-terminated UTF-16 path and `find_data` is writable.
        let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut find_data) };
        if handle == INVALID_HANDLE_VALUE {
            return true;
        }
        // SAFETY: `handle` is a valid search handle returned by `FindFirstFileW`.
        unsafe {
            FindClose(handle);
        }

        if (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            // Fail closed on TOCTOU state change between metadata query and FindFirstFileW.
            return true;
        }
        return !is_allowed_cloud_reparse_tag(find_data.dwReserved0);
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

#[cfg(windows)]
fn open_regular_read_no_follow(path: &Path) -> Result<File, BackupError> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let check_reparse_tag = |file: &File| -> Result<bool, BackupError> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `file.as_raw_handle()` is a valid open Win32 handle.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
        if ok == 0 {
            return Err(BackupError::Io(std::io::Error::last_os_error()));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "target path is not a regular file",
            )));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return Ok(false);
        }
        let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: `file.as_raw_handle()` is valid and `tag_info` has the exact buffer size passed.
        let tag_ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle() as HANDLE,
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if tag_ok == 0 || !is_allowed_cloud_reparse_tag(tag_info.ReparseTag) {
            return Err(BackupError::SymlinkNotAllowed(path.to_path_buf()));
        }
        Ok(true)
    };

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(f) => f,
        Err(err) => {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if is_disallowed_reparse_or_symlink(path, &meta) {
                    return Err(BackupError::SymlinkNotAllowed(path.to_path_buf()));
                }
            }
            return Err(BackupError::Io(err));
        }
    };

    let is_allowed_cloud_reparse = check_reparse_tag(&file)?;
    if !is_allowed_cloud_reparse {
        return Ok(file);
    }

    // Close the reparse-point handle and reopen without FILE_FLAG_OPEN_REPARSE_POINT
    // so OneDrive / cldflt.sys can hydrate the file transparently, then re-verify against TOCTOU.
    drop(file);
    let hydrated = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(BackupError::Io)?;
    let _ = check_reparse_tag(&hydrated)?;
    Ok(hydrated)
}

#[cfg(unix)]
fn open_regular_read_no_follow(path: &Path) -> Result<File, BackupError> {
    use std::os::unix::fs::OpenOptionsExt;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    const O_NOFOLLOW: i32 = 0x0100;

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(err) => {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if meta.file_type().is_symlink() {
                    return Err(BackupError::SymlinkNotAllowed(path.to_path_buf()));
                }
            }
            return Err(BackupError::Io(err));
        }
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path is not a regular file",
        )));
    }
    Ok(file)
}

/// Strictly creates a brand-new file at `path` using `OpenOptions::create_new(true)` (atomic
/// `O_CREAT | O_EXCL` / `CREATE_NEW`, zero TOCTOU) and flushes via `sync_all()` (CERT-MED-09).
///
/// Fails with `BackupError::Io` (`ErrorKind::AlreadyExists`) if `path` already exists or is a symlink.
pub fn write_new_file_strict(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    let write_res = (|| -> Result<(), std::io::Error> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(BackupError::Io(err));
    }

    #[cfg(unix)]
    sync_parent_dir(path)?;

    Ok(())
}

/// Writes `data` to `path` atomically:
/// 1. Creates a unique temporary file in the same parent directory.
/// 2. Writes all bytes and flushes to durable storage via `sync_all()` (`fsync`).
/// 3. Atomically replaces `path` (using `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING |
///    MOVEFILE_WRITE_THROUGH` on Windows, or `std::fs::rename` + parent dir `sync_all()` on POSIX).
pub fn atomic_write_file(path: &Path, data: &[u8]) -> Result<(), BackupError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let tmp_name = format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path: PathBuf = parent.join(tmp_name);

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(BackupError::Io(err));
    }

    if let Err(err) = replace_file_atomic(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BackupError::Io(err));
    }

    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    Ok(())
}

#[cfg(windows)]
fn replace_file_atomic(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    use std::os::windows::ffi::OsStrExt;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_wide: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    const RETRY_DELAYS_MS: [u64; 5] = [40, 80, 120, 160, 200];

    let mut attempt = 0usize;
    loop {
        // SAFETY: Both `src_wide` and `dst_wide` are valid null-terminated UTF-16 paths.
        let ok = unsafe {
            MoveFileExW(
                src_wide.as_ptr(),
                dst_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }

        let err = std::io::Error::last_os_error();
        let win_code = err.raw_os_error().map(|c| c as u32);
        let is_transient_cloud_lock = matches!(
            win_code,
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_ACCESS_DENIED)
        );
        if is_transient_cloud_lock && attempt < RETRY_DELAYS_MS.len() {
            std::thread::sleep(Duration::from_millis(RETRY_DELAYS_MS[attempt]));
            attempt += 1;
            continue;
        }
        return Err(err);
    }
}

#[cfg(not(windows))]
fn replace_file_atomic(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    fs::rename(src, dst)?;
    #[cfg(unix)]
    sync_parent_dir(dst)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_allowed_cloud_reparse_tag;

    #[test]
    fn allowed_cloud_reparse_tags_accept_only_cloud_filter_range() {
        for nibble in 0u32..=15 {
            let tag = 0x9000_001Au32 | (nibble << 12);
            assert!(
                is_allowed_cloud_reparse_tag(tag),
                "expected cloud tag 0x{tag:08X} to be allowed"
            );
        }

        let disallowed = [
            0xA000_000Cu32, // IO_REPARSE_TAG_SYMLINK
            0xA000_0003u32, // IO_REPARSE_TAG_MOUNT_POINT
            0x8000_001Bu32, // IO_REPARSE_TAG_APPEXECLINK
            0x0000_0000u32,
            u32::MAX,
            0x9000_0019u32,
            0x9000_001Bu32,
            0x9001_001Au32,
        ];
        for tag in disallowed {
            assert!(
                !is_allowed_cloud_reparse_tag(tag),
                "expected tag 0x{tag:08X} to be rejected"
            );
        }
    }
}
