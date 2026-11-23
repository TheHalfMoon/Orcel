//! Replacing one file in its directory, in one step, while keeping the old
//! one under another name. The caller holds a lock file in that directory.
//!
//! Someone else may be able to write to the directory (an elevated command
//! can work in a directory of the unelevated user), so a file is worked on
//! through the handle it was opened or created with, which is opened without
//! following a link, and a name counts only while that file has it. On
//! Windows the link, the rename and every delete go through such a handle
//! and cannot leave its directory, and each handle must be in the directory
//! the lock was found in. On Unix, where no elevated command does this, names
//! are checked just before they are used. A process that writes to the
//! directory without taking the lock can still interfere; what it puts at
//! one of the names is neither copied nor linked nor deleted nor taken for
//! the new file, but it can be replaced by it in the moment between the last
//! check and the rename.

use crate::files::sync_parent_dir;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek as _, Write as _};
use std::path::{Path, PathBuf};

/// A file's path in a directory whose lock the caller holds.
#[derive(Debug)]
pub struct Place {
    path: PathBuf,
    #[cfg(windows)]
    directory: Vec<u16>,
}

/// A new file beside the place, through the handle that created it.
#[must_use]
#[derive(Debug)]
pub struct Staged {
    file: File,
    #[cfg(not(windows))]
    path: PathBuf,
}

/// The old file kept under a second name, by [`Place::keep`].
#[must_use]
#[derive(Debug)]
pub struct Kept {
    from: PathBuf,
    to: PathBuf,
    /// The file, if this is a hard link of it.
    linked: Option<Identity>,
}

/// Why [`Place::swap`] failed.
#[derive(Debug)]
pub struct SwapError {
    pub error: io::Error,
    /// The rename was made: neither the kept file nor the new one is spare.
    pub landed: bool,
}

type Identity = (u64, u64);

impl Place {
    /// `path`, whose lock file `lock` was opened at `lock_path` and is held.
    /// On Windows an error unless that is the very path the system opened
    /// the lock at: a link or junction on it (or a substituted or mapped
    /// drive) may lead elsewhere the next time.
    pub fn held(lock: &File, lock_path: &Path, path: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let (opened, expected) = (win::final_path(lock)?, win::long_path(lock_path)?);
            let lower = |path: &[u16]| String::from_utf16_lossy(path).to_lowercase();
            if lower(&opened) != lower(&expected) {
                return Err(io::Error::other(format!(
                    "its lock was opened at {}, which is not its path (a link, a junction or a \
                     substituted drive): use the real path",
                    String::from_utf16_lossy(&opened)
                )));
            }
            Ok(Self {
                path: path.to_path_buf(),
                directory: win::directory_of(lock)?,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (lock, lock_path);
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    /// The regular file at the place, or `None` when nothing is there. A link
    /// there is refused, not followed, and so is anything else. Keeping the
    /// file flushes it, which on Windows needs a handle that may write: a
    /// read-only file is refused there.
    pub fn open(&self) -> io::Result<Option<File>> {
        self.open_with(|| {})
    }

    fn open_with(&self, inspected: impl FnOnce()) -> io::Result<Option<File>> {
        let refused = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "it is a link or not a regular file; nothing was moved or opened",
            )
        };
        match std::fs::symlink_metadata(&self.path) {
            Ok(found) if found.is_file() => {}
            Ok(_) => return Err(refused()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
        inspected();
        let mut options = OpenOptions::new();
        options.read(true).write(cfg!(windows));
        not_through_a_link(&mut options);
        let file = options.open(&self.path).map_err(|error| {
            if error.kind() != io::ErrorKind::PermissionDenied {
                return error;
            }
            let remedy = if cfg!(windows) {
                "clear its read-only attribute, and check that its permissions let you write to it"
            } else {
                "check that its permissions let you read it"
            };
            io::Error::new(
                error.kind(),
                format!("it cannot be opened to flush it to disk: {error}; {remedy}"),
            )
        })?;
        if !file.metadata()?.is_file() {
            return Err(refused());
        }
        self.contains(&file)?;
        Ok(Some(file))
    }

    /// Keeps `file`, which [`Self::open`] opened, under the name `to` as well,
    /// durably, without moving it: as a hard link, or as a copy, read from
    /// `file` itself, where the filesystem has no hard links. Any other
    /// failure to link is an error. Whatever is at `to` is never replaced or
    /// followed ([`io::ErrorKind::AlreadyExists`]). On an error nothing is
    /// kept, or at most a whole copy.
    pub fn keep(&self, file: &File, to: &Path) -> io::Result<Kept> {
        self.keep_with(file, to, hard_link, File::sync_all, sync_parent_dir)
    }

    fn keep_with(
        &self,
        file: &File,
        to: &Path,
        link: impl FnOnce(&File, &Path, &Path) -> io::Result<()>,
        flush: impl FnOnce(&File) -> io::Result<()>,
        sync: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<Kept> {
        let mut kept = Kept {
            from: self.path.clone(),
            to: to.to_path_buf(),
            linked: None,
        };
        let flushed = match link(file, &self.path, to) {
            Ok(()) => {
                // Whatever it is that was linked.
                kept.linked = identity_at(to).ok();
                // The linked file's bytes may not be on disk yet.
                is_at(file, to).and_then(|()| flush(file))
            }
            Err(error) if hard_links_unsupported(&error) => {
                self.copy(file, to, || {})?;
                Ok(())
            }
            Err(error) => return Err(error),
        };
        match flushed.and_then(|()| sync(to)) {
            Ok(()) => Ok(kept),
            Err(error) => {
                kept.remove_spare();
                Err(error)
            }
        }
    }

    /// Copies all of `source` to `to`, which must not exist yet, owner-only
    /// on Unix, and flushes it. A partial copy is removed, and so is one of a
    /// file whose length changed (`read` runs when the bytes have been read).
    fn copy(&self, source: &File, to: &Path, read: impl FnOnce()) -> io::Result<()> {
        // A reparse point that is no link: its own bytes are not the file's.
        #[cfg(windows)]
        if win::is_reparse_point(&source.metadata()?) {
            return Err(io::Error::other("a reparse point is not copied"));
        }
        let mut copy = self.stage(to)?;
        let mut source = source;
        let mut fill = || {
            source.rewind()?;
            io::copy(&mut source, &mut copy.file)
        };
        let filled = fill().and_then(|bytes| {
            read();
            if bytes != source.metadata()?.len() {
                return Err(io::Error::other("the file changed while it was copied"));
            }
            copy.file.sync_all()
        });
        if filled.is_err() {
            copy.discard();
        }
        filled
    }

    /// Creates the file `to` beside the place, owner-only on Unix. Whatever
    /// is at `to` is never replaced or followed
    /// ([`io::ErrorKind::AlreadyExists`]).
    pub fn stage(&self, to: &Path) -> io::Result<Staged> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        not_through_a_link(&mut options);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        #[cfg(windows)]
        win::write_through_and_delete(&mut options);
        let staged = Staged {
            file: options.open(to)?,
            #[cfg(not(windows))]
            path: to.to_path_buf(),
        };
        match self.contains(&staged.file) {
            Ok(()) => Ok(staged),
            Err(error) => {
                staged.discard();
                Err(error)
            }
        }
    }

    /// Puts `staged` at the place with one rename: over `old`, or where there
    /// is nothing. Fails before the rename when `old` is not what is there
    /// any longer, and after it when `staged` is not. On Windows the rename
    /// is written through; on Unix the caller makes it durable with
    /// [`sync_parent_dir`].
    pub fn swap(&self, staged: &Staged, old: Option<File>) -> Result<(), SwapError> {
        self.swap_with(staged, old, || {})
    }

    fn swap_with(
        &self,
        staged: &Staged,
        old: Option<File>,
        renamed: impl FnOnce(),
    ) -> Result<(), SwapError> {
        self.rename(staged, old).map_err(|error| SwapError {
            error,
            landed: false,
        })?;
        renamed();
        is_at(&staged.file, &self.path).map_err(|error| SwapError {
            error,
            landed: true,
        })
    }

    fn rename(&self, staged: &Staged, old: Option<File>) -> io::Result<()> {
        let replace = old.is_some();
        // Closed before it is replaced, as not every filesystem replaces an
        // open file.
        if let Some(old) = old {
            is_at(&old, &self.path)?;
        }
        #[cfg(windows)]
        {
            win::rename(&staged.file, &self.path, replace)
        }
        #[cfg(not(windows))]
        {
            is_at(&staged.file, &staged.path)?;
            if replace {
                std::fs::rename(&staged.path, &self.path)
            } else {
                crate::files::rename_no_replace(&staged.path, &self.path)
            }
        }
    }

    /// An error unless `file` was opened in the directory the lock is in.
    fn contains(&self, file: &File) -> io::Result<()> {
        #[cfg(windows)]
        if win::directory_of(file)? != self.directory {
            return Err(io::Error::other("another directory took its place"));
        }
        #[cfg(not(windows))]
        let _ = file;
        Ok(())
    }
}

impl Staged {
    /// Writes `bytes` and flushes them to disk.
    pub fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)?;
        self.file.sync_all()
    }

    /// Deletes the file, and nothing that took its name.
    pub fn discard(self) {
        #[cfg(windows)]
        let _ = win::delete(&self.file);
        #[cfg(not(windows))]
        if is_at(&self.file, &self.path).is_ok() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Kept {
    /// Takes the kept name away again, unless it may be the file's only one:
    /// it stays when the file is no longer at the place, and so does a copy,
    /// which cannot be told from the only one.
    pub fn remove_spare(self) {
        let Some(file) = self.linked else { return };
        if identity_at(&self.from).ok() != Some(file) {
            return;
        }
        #[cfg(windows)]
        let _ = win::delete_if(&self.to, file);
        #[cfg(not(windows))]
        if identity_at(&self.to).ok() == Some(file) {
            let _ = std::fs::remove_file(&self.to);
        }
    }
}

/// Opens what is at the path, never what a link there leads to, and never
/// waits for a pipe's other end.
fn not_through_a_link(options: &mut OpenOptions) {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(options, libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    win::not_through_a_link(options);
    #[cfg(not(any(unix, windows)))]
    let _ = options;
}

/// Gives `file` the name `to` too. On Windows the link is made of the handle,
/// in the directory it was opened in; elsewhere of what is at `from`, which
/// the caller then compares.
fn hard_link(file: &File, from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let _ = from;
        win::link(file, to)
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        std::fs::hard_link(from, to)
    }
}

/// Whether the error says that the filesystem has no hard links, as against
/// every other reason why one was not made. `EPERM` is what Linux answers for
/// such a filesystem (and for another user's file, or from a system call
/// filter: what is copied then is the checked file all the same).
fn hard_links_unsupported(error: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    let unsupported = [libc::EPERM, libc::ENOTSUP, libc::ENOSYS];
    #[cfg(all(unix, not(target_os = "linux")))]
    let unsupported = [libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS];
    // ERROR_INVALID_FUNCTION (FAT and exFAT) and ERROR_NOT_SUPPORTED.
    #[cfg(windows)]
    let unsupported = [1, 50];
    #[cfg(not(any(unix, windows)))]
    let unsupported: [i32; 0] = [];
    error
        .raw_os_error()
        .is_some_and(|code| unsupported.contains(&code))
}

/// An error unless `file` is what has the name `path`.
fn is_at(file: &File, path: &Path) -> io::Result<()> {
    if identity(file)? == identity_at(path)? {
        Ok(())
    } else {
        Err(io::Error::other("another file took the file's place"))
    }
}

/// The volume and the file on it.
fn identity(file: &File) -> io::Result<Identity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        file.metadata().map(|found| (found.dev(), found.ino()))
    }
    #[cfg(windows)]
    {
        win::identity(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The [`identity`] of what is at `path`, a link there included.
fn identity_at(path: &Path) -> io::Result<Identity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::symlink_metadata(path).map(|found| (found.dev(), found.ino()))
    }
    #[cfg(windows)]
    {
        win::identity(&win::open_itself(path, 0)?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(windows)]
mod win {
    use super::Identity;
    use crate::files::{verbatim, windows_error};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::windows::io::AsRawHandle as _;
    use std::path::Path;
    use windows::core::PCWSTR;
    use windows::Wdk::Storage::FileSystem::{
        FileLinkInformation, FileRenameInformation, FileRenameInformationEx, NtSetInformationFile,
        FILE_INFORMATION_CLASS, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
        FILE_RENAME_REPLACE_IF_EXISTS,
    };
    use windows::Win32::Foundation::{
        RtlNtStatusToDosError, BOOLEAN, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
        ERROR_NOT_SUPPORTED, HANDLE,
    };
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        GetLongPathNameW, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_WRITE_THROUGH, FILE_GENERIC_WRITE, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
        GETFINALPATHNAMEBYHANDLE_FLAGS, VOLUME_NAME_DOS,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    /// No path is longer than this, NUL included.
    const MAX_PATH_UNITS: usize = 0x8000;

    pub(super) fn not_through_a_link(options: &mut OpenOptions) {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }

    /// For a file that is renamed or deleted through its handle.
    pub(super) fn write_through_and_delete(options: &mut OpenOptions) {
        options
            .access_mode(FILE_GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0 | DELETE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_WRITE_THROUGH.0);
    }

    pub(super) fn open_itself(path: &Path, access: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0 | access)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
    }

    pub(super) fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    }

    pub(super) fn identity(file: &File) -> io::Result<Identity> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open for the call, as `file` outlives it;
        // `info` is a valid out pointer.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .map_err(windows_error)?;
        Ok((
            u64::from(info.dwVolumeSerialNumber),
            u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
        ))
    }

    /// The `\\?\` path the system opened `file` at.
    pub(super) fn final_path(file: &File) -> io::Result<Vec<u16>> {
        let mut path = vec![0_u16; MAX_PATH_UNITS];
        // SAFETY: the handle is open for the call, as `file` outlives it.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(file.as_raw_handle()),
                &mut path,
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
            )
        } as usize;
        filled(path, length)
    }

    /// `path` as an absolute `\\?\` path with no short names. Links on it
    /// stay as they are.
    pub(super) fn long_path(path: &Path) -> io::Result<Vec<u16>> {
        let path = verbatim(path)?;
        let mut long = vec![0_u16; MAX_PATH_UNITS];
        // SAFETY: `path` is NUL-terminated and outlives the call.
        let length = unsafe { GetLongPathNameW(PCWSTR(path.as_ptr()), Some(&mut long)) } as usize;
        filled(long, length)
    }

    fn filled(mut path: Vec<u16>, length: usize) -> io::Result<Vec<u16>> {
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        path.truncate(length);
        Ok(path)
    }

    /// The directory the system opened `file` in.
    pub(super) fn directory_of(file: &File) -> io::Result<Vec<u16>> {
        let mut path = final_path(file)?;
        let end = path
            .iter()
            .rposition(|unit| *unit == u16::from(b'\\'))
            .ok_or_else(|| io::Error::other("the file's directory is not known"))?;
        path.truncate(end);
        Ok(path)
    }

    /// Renames `file` to the name of `to` in its own directory.
    pub(super) fn rename(file: &File, to: &Path, replace: bool) -> io::Result<()> {
        let replace = if replace {
            FILE_RENAME_REPLACE_IF_EXISTS
        } else {
            0
        };
        // With these semantics also while others have the file at `to` open.
        let flags = replace | FILE_RENAME_POSIX_SEMANTICS;
        match set_name(file, FileRenameInformationEx, flags, to) {
            // A filesystem without them.
            Err(error)
                if [
                    ERROR_INVALID_PARAMETER,
                    ERROR_INVALID_FUNCTION,
                    ERROR_NOT_SUPPORTED,
                ]
                .iter()
                .any(|code| error.raw_os_error() == Some(code.0 as i32)) =>
            {
                set_name(file, FileRenameInformation, replace, to)
            }
            done => done,
        }
    }

    /// Gives `file` the name of `to` in its own directory too, unless
    /// something has it.
    pub(super) fn link(file: &File, to: &Path) -> io::Result<()> {
        set_name(file, FileLinkInformation, 0, to)
    }

    /// The system call itself: unlike the Win32 one it takes a bare name as
    /// one in the file's own directory, so no path is resolved.
    /// `FILE_LINK_INFORMATION` has the layout of `FILE_RENAME_INFORMATION`.
    pub(super) fn set_name(
        file: &File,
        class: FILE_INFORMATION_CLASS,
        flags: u32,
        to: &Path,
    ) -> io::Result<()> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        let name: Vec<u16> = to.file_name().ok_or_else(invalid)?.encode_wide().collect();
        let name_at = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let size =
            (name_at + size_of_val(name.as_slice())).max(size_of::<FILE_RENAME_INFORMATION>());
        let length = u32::try_from(size).map_err(|_| invalid())?;
        // u64 elements keep the FILE_RENAME_INFORMATION aligned.
        let mut buffer = vec![0_u64; size.div_ceil(8)];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        // SAFETY: `buffer` is zeroed, aligned for FILE_RENAME_INFORMATION and
        // holds at least `size` bytes: the fields and, from `name_at`, all of
        // `name`. A zero root directory is none.
        unsafe {
            (*info).Anonymous.Flags = flags;
            (*info).FileNameLength = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                info.cast::<u8>().add(name_at).cast::<u16>(),
                name.len(),
            );
        }
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is open for the call, as `file` outlives it, and
        // synchronous; `info` points to `length` readable bytes and `status`
        // is a valid out pointer.
        let done = unsafe {
            NtSetInformationFile(
                HANDLE(file.as_raw_handle()),
                &mut status,
                info.cast(),
                length,
                class,
            )
        };
        if done.is_ok() {
            return Ok(());
        }
        // SAFETY: it only translates a number.
        let code = unsafe { RtlNtStatusToDosError(done) };
        Err(io::Error::from_raw_os_error(code as i32))
    }

    /// Deletes the name `file`, opened to be deleted, was opened at.
    pub(super) fn delete(file: &File) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO {
            DeleteFile: BOOLEAN::from(true),
        };
        // SAFETY: the handle is open for the call, as `file` outlives it, and
        // `info` is one FILE_DISPOSITION_INFO.
        unsafe {
            SetFileInformationByHandle(
                HANDLE(file.as_raw_handle()),
                FileDispositionInfo,
                std::ptr::from_ref(&info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        }
        .map_err(windows_error)
    }

    /// Deletes the name `path` if it is one of the file `wanted`.
    pub(super) fn delete_if(path: &Path, wanted: Identity) -> io::Result<()> {
        let file = open_itself(path, DELETE.0)?;
        if identity(&file)? == wanted {
            delete(&file)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "swap_tests.rs"]
mod tests;
