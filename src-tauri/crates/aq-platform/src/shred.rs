//! Local file shredding helper (`shred_local_file`, ADR-002, CERT-ALT-01).
//!
//! Overwrites a regular local file in-place with CSPRNG bytes (`getrandom`) + `sync_all()`,
//! then zeroes + `sync_all()`, and finally unlinks it. Opens the file with no-follow /
//! `FILE_FLAG_OPEN_REPARSE_POINT` flags and validates the already-opened handle to eliminate
//! TOCTOU windows against symlinks, directories, hard links, and oversized files.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use zeroize::{Zeroize, Zeroizing};

use crate::error::PlatformError;

const SHRED_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum regular file size accepted by `shred_local_file` (50 MiB).
pub const MAX_SHRED_FILE_BYTES: u64 = 50 * 1024 * 1024;

/// Securely overwrites a local regular file with one CSPRNG pass (`getrandom`) followed by one
/// zero pass (each flushed via `sync_all()`), then removes the file from disk.
///
/// Uses `MAX_SHRED_FILE_BYTES` (50 MiB) as the upper size cap. Returns the number of bytes
/// overwritten.
pub fn shred_local_file(path: &Path) -> Result<u64, PlatformError> {
    shred_local_file_with_limit(path, MAX_SHRED_FILE_BYTES)
}

/// Securely overwrites a local regular file up to `max_bytes` using TOCTOU-safe handle checks
/// (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` on Windows; `O_NOFOLLOW` +
/// `File::metadata` on Unix), refusing symlinks/reparse points, directories, hard links
/// (`nNumberOfLinks != 1`), and files exceeding `max_bytes`.
pub fn shred_local_file_with_limit(path: &Path, max_bytes: u64) -> Result<u64, PlatformError> {
    let (mut file, file_len) = open_and_validate_regular_file(path, max_bytes)?;

    {
        let mut buf = Zeroizing::new(vec![0u8; SHRED_CHUNK_SIZE]);

        // Pass 1: CSPRNG overwrite
        let mut remaining = file_len;
        while remaining > 0 {
            let chunk_len = usize::try_from(remaining.min(SHRED_CHUNK_SIZE as u64))
                .unwrap_or(SHRED_CHUNK_SIZE);
            getrandom::getrandom(&mut buf[..chunk_len]).map_err(|e| {
                PlatformError::Io(format!("CSPRNG failed during file shredding: {e}"))
            })?;
            file.write_all(&buf[..chunk_len])
                .map_err(|e| PlatformError::Io(e.to_string()))?;
            remaining -= chunk_len as u64;
        }
        file.sync_all()
            .map_err(|e| PlatformError::Io(e.to_string()))?;

        // Pass 2: Zero overwrite (zeroize slice in-place without shrinking Vec len)
        buf.as_mut_slice().zeroize();
        file.seek(SeekFrom::Start(0))
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        let mut remaining = file_len;
        while remaining > 0 {
            let chunk_len = usize::try_from(remaining.min(SHRED_CHUNK_SIZE as u64))
                .unwrap_or(SHRED_CHUNK_SIZE);
            file.write_all(&buf[..chunk_len])
                .map_err(|e| PlatformError::Io(e.to_string()))?;
            remaining -= chunk_len as u64;
        }
        file.sync_all()
            .map_err(|e| PlatformError::Io(e.to_string()))?;
    }

    drop(file);
    fs::remove_file(path).map_err(|e| PlatformError::Io(e.to_string()))?;
    Ok(file_len)
}

#[cfg(windows)]
fn open_and_validate_regular_file(path: &Path, max_bytes: u64) -> Result<(File, u64), PlatformError> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(f) => f,
        Err(err) => {
            // If opening failed because `path` is a symlink or directory (e.g. ERROR_ACCESS_DENIED
            // on a directory without FILE_FLAG_BACKUP_SEMANTICS), report ShredRejected clearly.
            if let Ok(meta) = fs::symlink_metadata(path) {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(PlatformError::ShredRejected(
                        "refusing to shred symbolic link",
                    ));
                }
                if !ft.is_file() {
                    return Err(PlatformError::ShredRejected(
                        "target path is not a regular file",
                    ));
                }
            }
            return Err(PlatformError::Io(err.to_string()));
        }
    };

    // Authoritative handle-level validation (TOCTOU-free)
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is a valid open Win32 file handle and `info` is valid for writes.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return Err(PlatformError::Io(
            std::io::Error::last_os_error().to_string(),
        ));
    }

    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(PlatformError::ShredRejected(
            "refusing to shred symbolic link or reparse point",
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(PlatformError::ShredRejected(
            "target path is not a regular file",
        ));
    }
    if info.nNumberOfLinks != 1 {
        return Err(PlatformError::ShredRejected(
            "refusing to shred hard-linked file",
        ));
    }

    let file_len = ((u64::from(info.nFileSizeHigh)) << 32) | u64::from(info.nFileSizeLow);
    if file_len > max_bytes {
        return Err(PlatformError::ShredRejected(
            "target file exceeds maximum shred size limit",
        ));
    }

    Ok((file, file_len))
}

#[cfg(unix)]
fn open_and_validate_regular_file(path: &Path, max_bytes: u64) -> Result<(File, u64), PlatformError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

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
        .write(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(err) => {
            if let Ok(meta) = fs::symlink_metadata(path) {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(PlatformError::ShredRejected(
                        "refusing to shred symbolic link",
                    ));
                }
                if !ft.is_file() {
                    return Err(PlatformError::ShredRejected(
                        "target path is not a regular file",
                    ));
                }
            }
            return Err(PlatformError::Io(err.to_string()));
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| PlatformError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(PlatformError::ShredRejected(
            "target path is not a regular file",
        ));
    }
    if meta.nlink() != 1 {
        return Err(PlatformError::ShredRejected(
            "refusing to shred hard-linked file",
        ));
    }
    let file_len = meta.len();
    if file_len > max_bytes {
        return Err(PlatformError::ShredRejected(
            "target file exceeds maximum shred size limit",
        ));
    }

    Ok((file, file_len))
}
