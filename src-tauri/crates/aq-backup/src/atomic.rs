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

#[cfg(windows)]
fn open_regular_read_no_follow(path: &Path) -> Result<File, BackupError> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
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

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is a valid open Win32 handle.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return Err(BackupError::Io(std::io::Error::last_os_error()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(BackupError::SymlinkNotAllowed(path.to_path_buf()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path is not a regular file",
        )));
    }
    Ok(file)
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

    // SAFETY: Both `src_wide` and `dst_wide` are valid null-terminated UTF-16 paths.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file_atomic(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    fs::rename(src, dst)?;
    #[cfg(unix)]
    sync_parent_dir(dst)?;
    Ok(())
}
