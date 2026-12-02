//! A bounded, cross-process lock beside a policy store file.
//!
//! Every read-modify-write of a store takes `<store>.lock` first, so two
//! changes, from this process or another `orceld` or CLI process, can't
//! interleave and lose one of the two. The lock is released when dropped,
//! including when the process dies. A change waits a bounded time for it and
//! then gives up as busy; it never writes without the lock.

use std::path::Path;
use std::time::{Duration, Instant};

/// Held for one read-modify-write of a store.
pub(crate) struct StoreLock {
    _file: std::fs::File,
}

/// Why a store's lock was not taken.
#[derive(Debug)]
pub(crate) enum StoreLockError {
    /// Another change held the lock for the whole wait.
    Busy,
    /// The lock file could not be made or opened.
    Io(std::io::Error),
}

/// How often a waiting change tries the lock again.
const RETRY: Duration = Duration::from_millis(10);

/// Takes the lock beside `path`, waiting at most `wait`.
pub(crate) fn lock_beside(path: &Path, wait: Duration) -> Result<StoreLock, StoreLockError> {
    let file_name = path.file_name().ok_or_else(|| {
        StoreLockError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the store path has no file name",
        ))
    })?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");
    let lock_path = path.with_file_name(lock_name);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent).map_err(StoreLockError::Io)?;
    }
    let deadline = Instant::now() + wait;
    loop {
        if let Some(file) = try_lock_file(&lock_path).map_err(StoreLockError::Io)? {
            return Ok(StoreLock { _file: file });
        }
        if Instant::now() >= deadline {
            return Err(StoreLockError::Busy);
        }
        std::thread::sleep(RETRY);
    }
}

/// Windows: an open that shares nothing, so a second open fails with a sharing violation
/// until this handle closes.
#[cfg(windows)]
fn try_lock_file(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Unix: an exclusive advisory `flock` on an owner-only lock file. Each open is its own
/// open file description, so two threads of one process exclude each other too.
#[cfg(unix)]
fn try_lock_file(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    if orcel_platform::paths::try_lock_exclusive(&file)? {
        Ok(Some(file))
    } else {
        Ok(None)
    }
}
