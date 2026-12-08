//! Replacing one file in its directory, in one step, while keeping the old
//! one under another name. The caller holds a lock file in that directory.
//!
//! Someone else may be able to write to the directory (an elevated command
//! can work in a directory of the unelevated user), so a file is worked on
//! through the handle it was opened or created with, which is opened without
//! following a link, and a name counts only while that file has it. On
//! Windows the link, the rename and every delete go through such a handle,
//! the link and the rename name the held directory itself as where the new
//! name goes, and each handle, the lock's included, must be in the directory
//! (checked again just before the rename), which is held open so that it can
//! be neither renamed nor deleted meanwhile. Nobody else can write the new
//! file's data, rename it or delete it while it is staged. What others can
//! still change (its names, attributes, extended attributes, named streams,
//! owner, group and DACL) is checked when it is made and again just before
//! the rename; each check holds when it runs, and nothing else about it
//! (its SACL, timestamps, object id) is checked. On Windows, opening a file
//! waits for another program to let go of an opportunistic lock on it, and
//! so does renaming or deleting it (the rename that puts the new file in
//! place included), and a program running as the same user can hold one
//! without ever letting it go. Nothing here limits that wait: a caller that
//! must not wait without limit calls these under
//! [`crate::deadline::bounded`], which gives up what still waits at its
//! deadline, as the audit chain does. A link is made through the old file's
//! handle: while that is open, another program can hold only a lock that
//! linking does not wait for (read, or read and handle caching, on the file
//! or its folder). On Unix, where no elevated command does this, names are
//! checked just before they are used. A process that writes to the
//! directory without taking the lock can still interfere; what it puts at
//! one of the names is neither copied nor linked nor deleted nor taken for
//! the new file, but it can be replaced by it in the moment between the last
//! check and the rename.

use crate::files::sync_parent_dir;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek as _, Write as _};
use std::path::{Path, PathBuf};

/// A file's path in a directory that is held.
#[derive(Debug)]
pub struct Place {
    path: PathBuf,
    /// Held without sharing it for deletion; where links and renames put
    /// their names.
    #[cfg(windows)]
    directory: File,
    #[cfg(windows)]
    id: Identity,
}

/// A new file beside the place, through the handle that created it.
#[must_use]
#[derive(Debug)]
pub struct Staged {
    file: File,
    path: PathBuf,
    /// How many bytes were written through `file`.
    written: u64,
    /// On Windows, what others could change without writing its data, as it
    /// was when it was made.
    #[cfg(windows)]
    born: win::Birth,
}

/// The old file kept under a second name, by [`Place::keep`].
#[must_use]
#[derive(Debug)]
pub struct Kept {
    from: PathBuf,
    to: PathBuf,
    /// The file, if this is a hard link of it.
    linked: Option<Identity>,
    /// The copy, if this is a copy of the file.
    copied: Option<Copied>,
    /// The copy, open through the handle that wrote it until this is
    /// dropped: on Windows nobody else can write to it, rename it or delete
    /// it meanwhile, and its bytes are compared before the rename.
    copy: Option<Staged>,
    /// The old file was found changed after it was copied: the copy is then
    /// the only whole one of the file as it was. Compared before any other
    /// check of a swap, so that no other refusal hides it.
    changed: std::sync::atomic::AtomicBool,
    /// For a copy, on Windows: a handle of the old file, whose bytes are
    /// locked against writing from before the copy is made until they are
    /// replaced or this is dropped. A byte lock stops neither a change of
    /// the file's length nor a program that mapped the file for writing
    /// before: either is found when the content is compared before the
    /// rename, which then refuses and says to keep the copy.
    #[cfg(windows)]
    locked: std::sync::Mutex<Option<File>>,
}

impl Drop for Kept {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(file) = self
            .locked
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = win::unlock(&file);
        }
    }
}

/// A copy [`Place::keep`] made, and what it holds.
#[derive(Debug, PartialEq, Eq)]
struct Copied {
    /// The copy itself.
    file: Identity,
    content: Content,
}

/// A file's length and the SHA-256 of its bytes.
type Content = (u64, [u8; 32]);

/// A file's length and last write.
type Stamp = (u64, Option<std::time::SystemTime>);

fn stamp(file: &File) -> io::Result<Stamp> {
    let found = file.metadata()?;
    Ok((found.len(), found.modified().ok()))
}

/// How many names (hard links) `file` has, through its handle.
fn links(file: &File) -> io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        file.metadata().map(|found| found.nlink())
    }
    #[cfg(windows)]
    {
        win::links(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// What is in `file`, read from its start through the handle, a block at a
/// time.
fn content(mut file: &File) -> io::Result<Content> {
    file.rewind()?;
    let mut hasher = Hashing {
        to: io::sink(),
        hasher: sha2::Sha256::default(),
    };
    let length = io::copy(&mut file, &mut hasher)?;
    Ok((length, sha2::Digest::finalize(hasher.hasher).into()))
}

/// What is in the regular file at `path` (never what a link there leads
/// to), opened to be read.
fn content_at(path: &Path) -> io::Result<Content> {
    content(&open_itself(OpenOptions::new().read(true), path)?)
}

/// Writes to `to` and hashes what was written.
struct Hashing<W> {
    to: W,
    hasher: sha2::Sha256,
}

impl<W: io::Write> io::Write for Hashing<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.to.write(bytes)?;
        sha2::Digest::update(&mut self.hasher, &bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

/// What an error carries when the old file, kept as a copy, was found
/// changed after it was copied, whichever step found it.
#[derive(Debug)]
struct FoundChanged(String);

impl std::fmt::Display for FoundChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FoundChanged {}

fn changed_error(kind: io::ErrorKind, message: String) -> io::Error {
    io::Error::new(kind, FoundChanged(message))
}

/// What an error carries when, after it, a file the failed step made could
/// not be taken away again: its text names the file and says it stays.
#[derive(Debug)]
struct LeftBehind(String);

impl std::fmt::Display for LeftBehind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LeftBehind {}

/// An error whose `message` names a file that the failed step made and that
/// stays: [`left_behind`] tells it.
pub fn left_error(kind: io::ErrorKind, message: String) -> io::Error {
    io::Error::new(kind, LeftBehind(message))
}

/// `error`'s own mark, also when it was given up at a deadline.
fn is_marked<T: std::error::Error + 'static>(error: &io::Error) -> bool {
    let error = crate::deadline::work_error(error).unwrap_or(error);
    error.get_ref().is_some_and(|inner| inner.is::<T>())
}

/// Whether `error` (from [`Place::keep`] or [`Place::stage`]) says that a
/// file the step made stays, named in its text, because it could not be
/// taken away again; also when the step was given up at a deadline. Told
/// by the error's type, not by its text.
pub fn left_behind(error: &io::Error) -> bool {
    is_marked::<LeftBehind>(error)
}

/// Whether `error` (from [`Place::keep`], [`Place::swap`] or
/// [`Kept::try_remove_spare`]) says that the old file, kept as a copy, was
/// found changed after it was copied: the copy is then the only whole one of
/// the file as it was; also when the step was given up at a deadline. Told
/// by the error's type, not by its text.
pub fn found_changed(error: &io::Error) -> bool {
    is_marked::<FoundChanged>(error)
}

/// Why [`Place::swap`] failed.
#[derive(Debug)]
pub struct SwapError {
    pub error: io::Error,
    /// The rename was made: neither the kept file nor the new one is spare.
    pub landed: bool,
    /// The old file was kept as a copy and found changed after it was
    /// copied: the copy is the only whole one of the file as it was, and
    /// must be kept. Whatever else failed too, this is told.
    pub changed: bool,
}

type Identity = (u64, u128);

impl Place {
    /// Holds the directory of `path`, before anything in it is opened. On
    /// Windows an error unless the system opens the directory at that very
    /// path: a link or junction on it (or a substituted or mapped drive) may
    /// lead elsewhere the next time. So is a name that Windows takes for
    /// something else than a file of that name, and a name that is not its
    /// file's own (a short 8.3 name), which a lock beside it would not share.
    pub fn hold(path: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let path = win::plain(path)?;
            let directory = path.parent().unwrap_or(&path);
            let held = win::hold_directory(directory)?;
            let (opened, expected) = (win::final_path(&held)?, win::long_path(directory)?);
            let lower = |path: &[u16]| String::from_utf16_lossy(path).to_lowercase();
            if lower(&opened) != lower(&expected) {
                return Err(io::Error::other(format!(
                    "its folder was opened at {}, which is not its path (a link, a junction or a \
                     substituted or mapped drive): use the real path",
                    String::from_utf16_lossy(&opened)
                )));
            }
            win::is_own_name(&path)?;
            let id = identity(&held)?;
            Ok(Self {
                path,
                directory: held,
                id,
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    /// The regular file at the place, or `None` when nothing is there. A link
    /// there is refused, not followed, and so is anything else. Keeping the
    /// file flushes it, which on Windows needs a handle that may write: a
    /// read-only file is refused there. On Windows the handle may also delete
    /// the file, as replacing it needs: a file that another program has open
    /// without sharing it for writing and deletion is refused, and while the
    /// handle is open no program can open it so. So is a file whose own name
    /// is not the place's (its short 8.3 name was given, say).
    pub fn open(&self) -> io::Result<Option<File>> {
        self.open_with(|| {})
    }

    fn open_with(&self, inspected: impl FnOnce()) -> io::Result<Option<File>> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(found) if found.is_file() => {}
            Ok(_) => return Err(not_a_regular_file()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
        inspected();
        let mut options = OpenOptions::new();
        options.read(true).write(cfg!(windows));
        #[cfg(windows)]
        win::to_replace(&mut options);
        let file = open_itself(&mut options, &self.path).map_err(|error| {
            #[cfg(windows)]
            if win::shared_badly(&error) {
                return io::Error::new(
                    error.kind(),
                    format!(
                        "another program has it open without sharing it for writing or \
                         deletion: {error}; close that program"
                    ),
                );
            }
            if error.kind() != io::ErrorKind::PermissionDenied {
                return error;
            }
            let read_only = std::fs::symlink_metadata(&self.path)
                .is_ok_and(|found| cfg!(windows) && found.permissions().readonly());
            let remedy = if read_only {
                "clear its read-only attribute"
            } else {
                "its permissions do not let you"
            };
            io::Error::new(
                error.kind(),
                format!("it cannot be opened to flush it to disk: {error}; {remedy}"),
            )
        })?;
        self.contains(&file)?;
        #[cfg(windows)]
        win::has_own_name(&file, &self.path)?;
        Ok(Some(file))
    }

    /// Keeps `file`, which [`Self::open`] opened, under the name `to` as well,
    /// durably, without moving it: as a hard link, or as a copy, read from
    /// `file` itself, where the filesystem has no hard links. Any other
    /// failure to link is an error. Whatever is at `to` is never replaced or
    /// followed ([`io::ErrorKind::AlreadyExists`]). On an error nothing is
    /// kept, or at most a whole copy.
    pub fn keep(&self, file: &File, to: &Path) -> io::Result<Kept> {
        let link = |file: &File, from: &Path, to: &Path| self.hard_link(file, from, to);
        self.keep_with(file, to, link, File::sync_all, sync_parent_dir)
    }

    /// Gives `file` the name `to` too. On Windows the link is made of the
    /// handle, in the held directory; elsewhere of what is at `from`, which
    /// the caller then compares.
    fn hard_link(&self, file: &File, from: &Path, to: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            let _ = from;
            win::link(file, &self.directory, to)
        }
        #[cfg(not(windows))]
        {
            let _ = file;
            std::fs::hard_link(from, to)
        }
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
            copied: None,
            copy: None,
            changed: std::sync::atomic::AtomicBool::new(false),
            #[cfg(windows)]
            locked: std::sync::Mutex::new(None),
        };
        // The file must still be in the held directory: a link of a file
        // moved elsewhere would keep nothing of the place.
        self.contains(file)?;
        let flushed = match link(file, &self.path, to) {
            Ok(()) => match (identity(file), identity_at(to)) {
                (Ok(ours), Ok(found)) if ours == found => {
                    kept.linked = Some(ours);
                    // Moved meanwhile: the link is taken away below.
                    self.contains(file).and_then(|()| {
                        // The linked file's bytes may not be on disk yet.
                        flush(file)
                    })
                }
                (Ok(_), Ok(found)) => {
                    // Linked by name (Unix): taken away below if it is a
                    // second name of what is at the place now.
                    kept.linked = Some(found);
                    Err(io::Error::other("another file took the file's place"))
                }
                (Err(error), _) | (_, Err(error)) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "{} was made as a second name of the file but cannot be checked \
                             ({error}); if it is one, it can be deleted",
                            to.display()
                        ),
                    ));
                }
            },
            Err(error) if hard_links_unsupported(&error) => {
                // No other handle may change the file from before it is
                // copied until it is replaced.
                #[cfg(windows)]
                {
                    let locked = win::lock(file)?;
                    *kept
                        .locked
                        .get_mut()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(locked);
                }
                let (copied, copy) = self.copy(file, to, || {})?;
                kept.copied = Some(copied);
                kept.copy = Some(copy);
                Ok(())
            }
            Err(error) => return Err(error),
        };
        match flushed.and_then(|()| sync(to)) {
            Ok(()) => Ok(kept),
            Err(error) => match kept.try_remove_spare() {
                Ok(()) => Err(error),
                Err(left) if found_changed(&left) => {
                    Err(changed_error(error.kind(), format!("{error}; {left}")))
                }
                Err(left) => Err(left_error(error.kind(), format!("{error}; {left}"))),
            },
        }
    }

    /// Copies all of `source` to `to`, which must not exist yet, owner-only
    /// on Unix, and flushes it. A partial copy is removed, and so is one of a
    /// file that changed (`read` runs when the bytes have been read).
    /// Returns what the copy holds, and the copy's handle.
    fn copy(&self, source: &File, to: &Path, read: impl FnOnce()) -> io::Result<(Copied, Staged)> {
        let mut copy = self.stage_as(to, "the copy")?;
        let mut source = source;
        let before = stamp(source)?;
        let mut fill = || {
            source.rewind()?;
            let mut hashing = Hashing {
                to: &mut copy.file,
                hasher: sha2::Sha256::default(),
            };
            let bytes = io::copy(&mut source, &mut hashing)?;
            Ok::<_, io::Error>((bytes, sha2::Digest::finalize(hashing.hasher).into()))
        };
        let filled = fill().and_then(|content| {
            read();
            if content.0 != before.0 || stamp(source)? != before {
                return Err(io::Error::other("the file changed while it was copied"));
            }
            copy.file.sync_all()?;
            Ok(Copied {
                file: identity(&copy.file)?,
                content,
            })
        });
        match filled {
            Ok(copied) => Ok((copied, copy)),
            Err(error) => Err(match copy.try_discard() {
                Ok(()) => error,
                Err(left) => left_error(error.kind(), format!("{error}; {left}")),
            }),
        }
    }

    /// Creates the file `to` beside the place, owner-only on Unix. Whatever
    /// is at `to` is never replaced or followed
    /// ([`io::ErrorKind::AlreadyExists`]). On Windows it is open to others
    /// for reading only: nobody else can write its data, rename it or delete
    /// it while it is staged, nor, once swapped in, until it is dropped.
    /// Others can still change its names, attributes, extended attributes,
    /// named streams, owner, group and DACL; on Windows it is refused here if
    /// it was made with odd attributes, extended attributes or a stream
    /// (inherited from its folder, say), and [`Self::swap`] refuses any change
    /// to these since.
    pub fn stage(&self, to: &Path) -> io::Result<Staged> {
        self.stage_as(to, "the new file")
    }

    /// [`Self::stage`], calling the file `what` in an error.
    fn stage_as(&self, to: &Path, what: &str) -> io::Result<Staged> {
        // Only Windows refuses a file as soon as it is made.
        #[cfg(not(windows))]
        let _ = what;
        let mut options = OpenOptions::new();
        // Read too, so that a copy made through it can be compared.
        options.read(true).write(true).create_new(true);
        itself(&mut options);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        #[cfg(windows)]
        win::write_through_and_delete(&mut options);
        let file = options.open(to)?;
        #[cfg(windows)]
        let born = match win::birth(&file) {
            Ok(born) => born,
            Err(error) => {
                // Deleted through the handle that made it.
                return Err(match win::delete(&file) {
                    Ok(()) => {
                        io::Error::new(error.kind(), format!("{what} {}: {error}", to.display()))
                    }
                    Err(left) => left_error(
                        error.kind(),
                        format!(
                            "{what} {}: {error}; it stays: it could not be deleted ({left}); it \
                             can be deleted",
                            to.display()
                        ),
                    ),
                });
            }
        };
        let staged = Staged {
            file,
            path: to.to_path_buf(),
            written: 0,
            #[cfg(windows)]
            born,
        };
        match self.contains(&staged.file) {
            Ok(()) => Ok(staged),
            Err(error) => Err(match staged.try_discard() {
                Ok(()) => error,
                Err(left) => left_error(error.kind(), format!("{error}; {left}")),
            }),
        }
    }

    /// Puts `staged` at the place with one rename: over the old file, which
    /// was kept, or where there is nothing. Fails before the rename when the
    /// old file is not what is there any longer, when the kept name no longer
    /// has it (or its copy), or when its bytes are not those copied, and
    /// after it when `staged` is not. On Windows the rename
    /// is written through; on Unix the caller makes it durable with
    /// [`sync_parent_dir`].
    pub fn swap(&self, staged: &Staged, old: Option<(File, &Kept)>) -> Result<(), SwapError> {
        self.swap_with(staged, old, || {})
    }

    fn swap_with(
        &self,
        staged: &Staged,
        old: Option<(File, &Kept)>,
        renamed: impl FnOnce(),
    ) -> Result<(), SwapError> {
        let kept = old.as_ref().map(|(_, kept)| *kept);
        self.rename(staged, old).map_err(|error| SwapError {
            error,
            landed: false,
            changed: kept.is_some_and(Kept::changed),
        })?;
        renamed();
        is_at(&staged.file, &self.path).map_err(|error| SwapError {
            error: io::Error::new(
                error.kind(),
                format!(
                    "the rename was made, but whether the new file is at the place could not be \
                     checked: {error}"
                ),
            ),
            landed: true,
            changed: false,
        })
    }

    fn rename(&self, staged: &Staged, old: Option<(File, &Kept)>) -> io::Result<()> {
        let replace = old.is_some();
        // Before anything else can refuse: whether the old file still holds
        // what was copied decides whether the copy may be called spare.
        if let Some((old, kept)) = &old {
            kept.compare(old)?;
        }
        // The new file is still where it was made, and as it was written.
        self.contains(&staged.file).map_err(|_| {
            io::Error::other("the new file is no longer in its folder; nothing was replaced")
        })?;
        if staged.file.metadata()?.len() != staged.written {
            return Err(io::Error::other(
                "the new file is not as it was written; nothing was replaced",
            ));
        }
        staged.alone().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("the new file: {error}; nothing was replaced"),
            )
        })?;
        let mut open = Vec::new();
        if let Some((old, kept)) = old {
            self.contains(&old).map_err(|_| {
                io::Error::other("the old file is no longer in its folder; nothing was replaced")
            })?;
            is_at(&old, &self.path)?;
            kept.holds(&old)?;
            #[cfg(windows)]
            open.extend(
                kept.locked
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(),
            );
            open.push(old);
        }
        #[cfg(windows)]
        {
            // The old file stays open (and, opened to be deleted, open to
            // nobody who does not share it for deletion, and, if it was
            // copied, locked) while it is replaced, where the filesystem can
            // do that.
            win::rename(&staged.file, &self.directory, &self.path, replace, open)
        }
        #[cfg(not(windows))]
        {
            // Closed before it is replaced, as not every filesystem replaces
            // an open file.
            drop(open);
            is_at(&staged.file, &staged.path)?;
            if replace {
                std::fs::rename(&staged.path, &self.path)
            } else {
                crate::files::rename_no_replace(&staged.path, &self.path)
            }
        }
    }

    /// An error unless `file` was opened in the directory that is held.
    /// Checked on Windows.
    pub fn contains(&self, file: &File) -> io::Result<()> {
        #[cfg(windows)]
        if identity(&win::directory_of(file)?)? != self.id {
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
        self.written += bytes.len() as u64;
        self.file.sync_all()
    }

    /// Deletes the file, and nothing that took its name.
    pub fn discard(self) {
        let _ = self.try_discard();
    }

    /// [`Self::discard`], with the error if the file could not be deleted, or
    /// if it had another name, which stays (where, cannot be found cheaply).
    pub fn try_discard(self) -> io::Result<()> {
        let path = self.path.display().to_string();
        let names = links(&self.file);
        #[cfg(windows)]
        let deleted = win::delete(&self.file);
        #[cfg(not(windows))]
        if let Err(error) = is_at(&self.file, &self.path) {
            // Moved away or replaced: it is not deleted, and whatever has
            // its name now is left alone.
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "{path} was not deleted: the file is no longer at that name ({error}); \
                     another program moved it, and where it is cannot be found from here"
                ),
            ));
        }
        #[cfg(not(windows))]
        let deleted = std::fs::remove_file(&self.path);
        if let Err(error) = deleted {
            return Err(io::Error::new(
                error.kind(),
                format!("{path} stays: it could not be deleted ({error}); it can be deleted"),
            ));
        }
        match names {
            Ok(0 | 1) => Ok(()),
            Ok(names) => Err(io::Error::other(format!(
                "{path} was deleted, but another program had given it {} other name(s), which \
                 stay and cannot be found from here",
                names.saturating_sub(1)
            ))),
            Err(error) => Err(io::Error::new(
                error.kind(),
                format!(
                    "{path} was deleted; whether another program had given it other names \
                     could not be read ({error})"
                ),
            )),
        }
    }

    /// An error unless the file has exactly one name and, on Windows, what
    /// others could change without writing its data is as it was when it was
    /// made: its attributes (none of read-only, hidden, system, temporary,
    /// sparse, offline, a reparse point or a cloud state at all), no
    /// extended attributes, no named stream, and its owner, group and DACL.
    /// Each holds when it is checked, not after.
    fn alone(&self) -> io::Result<()> {
        match links(&self.file)? {
            1 => {}
            0 => return Err(io::Error::other("it has no name any more")),
            names => {
                return Err(io::Error::other(format!(
                    "another program gave it {} other name(s)",
                    names.saturating_sub(1)
                )))
            }
        }
        #[cfg(windows)]
        win::still(&self.file, &self.born)?;
        Ok(())
    }
}

impl Kept {
    /// An error unless the kept name still has `old` (the file at the place),
    /// or, for a copy, the copy, and `old` holds what was copied.
    fn holds(&self, old: &File) -> io::Result<()> {
        let kept = self
            .linked
            .or(self.copied.as_ref().map(|copied| copied.file));
        if kept.is_none() || identity_at(&self.to).ok() != kept {
            return Err(io::Error::other("another file took the kept name"));
        }
        let Some(copied) = self.copied.as_ref().filter(|_| self.linked.is_none()) else {
            return Ok(());
        };
        // The copy itself is still as it was made, and holds what was
        // written to it.
        let Some(copy) = &self.copy else {
            return Err(io::Error::other(
                "the copy is not held; nothing was replaced",
            ));
        };
        copy.alone().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "the copy {}: {error}; nothing was replaced",
                    self.to.display()
                ),
            )
        })?;
        if identity(&copy.file)? != copied.file || content(&copy.file)? != copied.content {
            return Err(io::Error::other(format!(
                "the copy {} is not what was copied; nothing was replaced",
                self.to.display()
            )));
        }
        // Once more, as close to the rename as can be.
        self.compare(old)
    }

    /// For a copy: an error, which is noted, unless `old` (the file at the
    /// place) holds what was copied. Where nothing locks it (on Unix), a
    /// change while it is read shows in its length or last write.
    fn compare(&self, old: &File) -> io::Result<()> {
        let Some(copied) = self.copied.as_ref().filter(|_| self.linked.is_none()) else {
            return Ok(());
        };
        let before = stamp(old)?;
        let now = content(old)?;
        if now != copied.content || stamp(old)? != before {
            self.changed
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(changed_error(
                io::ErrorKind::Other,
                format!(
                    "another program changed the file after it was copied; nothing was \
                     replaced, and {} keeps it as it was",
                    self.to.display()
                ),
            ));
        }
        Ok(())
    }

    /// Whether the old file was found changed after it was copied.
    pub fn changed(&self) -> bool {
        self.changed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Takes the kept name away again, unless it may be the file's only one:
    /// it stays when the file is no longer at the place, and so does a copy,
    /// which cannot be told from the only one.
    pub fn remove_spare(self) {
        let _ = self.try_remove_spare();
    }

    /// [`Self::remove_spare`]. An error names the kept name when it stays:
    /// as the file's possibly only name, as a copy, or because it could not
    /// be deleted.
    pub fn try_remove_spare(self) -> io::Result<()> {
        let to = self.to.display().to_string();
        let Some(file) = self.linked else {
            let Some(copied) = &self.copied else {
                return Ok(());
            };
            // Compared again here, whatever a swap found: the file may have
            // changed since, or no swap compared it.
            let now = if self.changed() {
                None
            } else {
                Some(content_at(&self.from))
            };
            return Err(match now {
                Some(Ok(now)) if now == copied.content => io::Error::other(format!(
                    "{to} stays: it is a whole copy of the file (the filesystem has no hard \
                     links); it can be deleted once the chain verifies"
                )),
                Some(Err(error)) => io::Error::other(format!(
                    "{to} stays: it is a whole copy of the file as it was, which may be the only \
                     one (the file at {} could not be compared with it: {error}); keep it",
                    self.from.display()
                )),
                None | Some(Ok(_)) => changed_error(
                    io::ErrorKind::Other,
                    format!(
                        "{to} stays: it is the only whole copy of the file as it was before \
                         another program changed it; keep it"
                    ),
                ),
            });
        };
        if identity_at(&self.from).ok() != Some(file) {
            return Err(io::Error::other(format!(
                "{to} stays: the file is no longer at {}, so it may be the file's only name; \
                 keep it",
                self.from.display()
            )));
        }
        #[cfg(windows)]
        let deleted = win::delete_if(&self.to, file);
        #[cfg(not(windows))]
        let deleted = if identity_at(&self.to).ok() == Some(file) {
            std::fs::remove_file(&self.to)
        } else {
            Ok(())
        };
        deleted.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "{to} stays: it could not be deleted ({error}); it is a second name of the \
                     file and can be deleted"
                ),
            )
        })
    }

    /// The kept name.
    pub fn name(&self) -> &Path {
        &self.to
    }
}

fn not_a_regular_file() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "it is a link or not a regular file; nothing was moved or opened",
    )
}

/// Opens the regular file at `path` with `options`: never what a link there
/// leads to, and never waiting for a pipe's other end. On Windows any other
/// reparse point (a cloud placeholder, a deduplicated file) is refused too:
/// opened like that, its bytes need not be the file's.
pub fn open_itself(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    itself(options);
    let file = options.open(path)?;
    let found = file.metadata()?;
    if !found.is_file() {
        return Err(not_a_regular_file());
    }
    #[cfg(windows)]
    if win::is_reparse_point(&found) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "it is a reparse point (an online-only or deduplicated file, say), not a regular file",
        ));
    }
    Ok(file)
}

/// An error if the last part of `path` names an existing file whose own
/// name it is not: on Windows, a short 8.3 name, which a lock named after it
/// would not share. [`Place::hold`] refuses the same.
pub fn is_own_name(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        win::is_own_name(&std::path::absolute(path)?)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

/// An error if `file`, opened at `path`, has a name in another folder than
/// the one it has there: a lock beside one name is not beside the other.
/// More names in that folder (a name a replacement keeps, say) are no error.
/// The names are counted through the handle; only when there is more than
/// one are their folders looked at (on Windows through the handle too, on
/// Unix by finding the file among the entries of the folder of `path`).
pub fn named_only_in_its_folder(file: &File, path: &Path) -> io::Result<()> {
    let names = links(file)?;
    if names <= 1 {
        return Ok(());
    }
    #[cfg(windows)]
    let here = {
        let _ = path;
        let folder = win::index(&win::directory_of(file)?)?;
        let folders = win::folders_of_names(file)?;
        folders.iter().filter(|found| **found == folder).count() as u64
    };
    #[cfg(unix)]
    let here = {
        use std::os::unix::fs::MetadataExt as _;
        let ours = identity(file)?;
        let folder = path
            .parent()
            .filter(|folder| !folder.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut here = 0_u64;
        for entry in std::fs::read_dir(folder)? {
            let found = std::fs::symlink_metadata(entry?.path());
            if found.is_ok_and(|found| (found.dev(), u128::from(found.ino())) == ours) {
                here += 1;
            }
        }
        here
    };
    #[cfg(not(any(unix, windows)))]
    let here = {
        let _ = path;
        0_u64
    };
    if here >= names {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "it has {names} names, {} of them in another folder (a hard link; on Windows `fsutil \
         hardlink list` lists them), and a lock beside one name is not beside another: delete \
         the name in the other folder",
        names.saturating_sub(here)
    )))
}

/// For opening what is at a path itself.
fn itself(options: &mut OpenOptions) {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(options, libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    win::not_through_a_link(options);
    #[cfg(not(any(unix, windows)))]
    let _ = options;
}

/// Whether the error says that the filesystem has no hard links, as against
/// every other reason why one was not made. `EPERM` is what Linux answers for
/// such a filesystem (and for another user's file, or from a system call
/// filter: what is copied then is the checked file all the same). A network
/// filesystem answers with whatever its server does: one that has no hard
/// links and says so otherwise is refused, not copied, and one that says so
/// for another reason gets a copy.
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
        file.metadata()
            .map(|found| (found.dev(), found.ino().into()))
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
        std::fs::symlink_metadata(path).map(|found| (found.dev(), found.ino().into()))
    }
    #[cfg(windows)]
    {
        win::identity(&win::open_to_compare(path, 0)?)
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
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::windows::io::AsRawHandle as _;
    use std::path::{Component, Path, PathBuf, Prefix};
    use windows::core::PCWSTR;
    use windows::Wdk::Storage::FileSystem::{
        FileEaInformation, FileHardLinkInformation, FileLinkInformation, FileRenameInformation,
        FileRenameInformationEx, NtQueryInformationFile, NtSetInformationFile, FILE_EA_INFORMATION,
        FILE_INFORMATION_CLASS, FILE_LINKS_INFORMATION, FILE_LINK_ENTRY_INFORMATION,
        FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_INFORMATION,
        FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
    };
    use windows::Win32::Foundation::{
        RtlNtStatusToDosError, BOOLEAN, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
        ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, HANDLE,
    };
    use windows::Win32::Security::{
        GetKernelObjectSecurity, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, FileDispositionInfoEx, FileIdInfo, FileStandardInfo, FileStreamInfo,
        GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
        GetLongPathNameW, LockFileEx, SetFileInformationByHandle, UnlockFileEx,
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
        FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_WRITE_THROUGH, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
        FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_WRITE_ATTRIBUTES,
        GETFINALPATHNAMEBYHANDLE_FLAGS, LOCKFILE_FAIL_IMMEDIATELY, VOLUME_NAME_DOS,
    };
    use windows::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};

    /// No path is longer than this, NUL included.
    const MAX_PATH_UNITS: usize = 0x8000;

    pub(super) fn not_through_a_link(options: &mut OpenOptions) {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }

    /// For a file that is renamed or deleted through its handle.
    pub(super) fn write_through_and_delete(options: &mut OpenOptions) {
        options
            .access_mode(FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | DELETE.0)
            // Others may read it, not write, rename or delete it.
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_WRITE_THROUGH.0);
    }

    /// Locks all bytes of `file` against writing through any handle (its own
    /// included; reading stays open), at once or not at all. Returns a handle
    /// with which [`unlock`] lets them go.
    pub(super) fn lock(file: &File) -> io::Result<File> {
        let mut overlapped = OVERLAPPED::default();
        // SAFETY: the handle is open for the call, as `file` outlives it;
        // `overlapped` (offset 0) outlives the call, which does not wait.
        unsafe {
            LockFileEx(
                HANDLE(file.as_raw_handle()),
                LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        }
        .map_err(|error| {
            io::Error::other(format!(
                "it cannot be locked while it is copied: {}",
                windows_error(error)
            ))
        })?;
        file.try_clone()
    }

    pub(super) fn unlock(file: &File) -> io::Result<()> {
        let mut overlapped = OVERLAPPED::default();
        // SAFETY: as in `lock`.
        unsafe {
            UnlockFileEx(
                HANDLE(file.as_raw_handle()),
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        }
        .map_err(windows_error)
    }

    /// For the old file: it is read, flushed and replaced (which deletes it).
    pub(super) fn to_replace(options: &mut OpenOptions) {
        options.access_mode(FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0 | DELETE.0);
    }

    /// How many names `file` has.
    pub(super) fn links(file: &File) -> io::Result<u64> {
        let mut info = FILE_STANDARD_INFO::default();
        // SAFETY: the handle is open for the call, as `file` outlives it;
        // `info` is one FILE_STANDARD_INFO to write to.
        unsafe {
            GetFileInformationByHandleEx(
                HANDLE(file.as_raw_handle()),
                FileStandardInfo,
                std::ptr::from_mut(&mut info).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        }
        .map_err(windows_error)?;
        Ok(u64::from(info.NumberOfLinks))
    }

    /// The 64-bit file index of `file`, as the list of a file's names gives
    /// its folders.
    pub(super) fn index(file: &File) -> io::Result<u64> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open for the call, as `file` outlives it;
        // `info` is one BY_HANDLE_FILE_INFORMATION to write to.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .map_err(windows_error)?;
        Ok(u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow))
    }

    /// The folder (its 64-bit file index) of each name `file` has.
    pub(super) fn folders_of_names(file: &File) -> io::Result<Vec<u64>> {
        // STATUS_BUFFER_OVERFLOW and STATUS_BUFFER_TOO_SMALL.
        const TOO_SMALL: [u32; 2] = [0x8000_0005, 0xC000_0023];
        // 1024 names of at most 255 units each fit well in this.
        const MOST: usize = 4 << 20;
        let entries_at = std::mem::offset_of!(FILE_LINKS_INFORMATION, Entry);
        let parent_at = std::mem::offset_of!(FILE_LINK_ENTRY_INFORMATION, ParentFileId);
        let mut size = 16 * 1024_usize;
        loop {
            // u64 elements keep the FILE_LINKS_INFORMATION aligned.
            let mut buffer = vec![0_u64; size.div_ceil(8)];
            let length = size_of_val(buffer.as_slice());
            let mut status = IO_STATUS_BLOCK::default();
            // SAFETY: the handle is open for the call, as `file` outlives it;
            // `buffer` holds `length` writable bytes and `status` is a valid
            // out pointer.
            let done = unsafe {
                NtQueryInformationFile(
                    HANDLE(file.as_raw_handle()),
                    &mut status,
                    buffer.as_mut_ptr().cast(),
                    length as u32,
                    FileHardLinkInformation,
                )
            };
            let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
            let word = |at: usize| {
                bytes
                    .get(at..at + 4)
                    .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
                    .ok_or_else(|| io::Error::other("its list of names is cut short"))
            };
            if !done.is_ok() {
                let needed = word(0)? as usize;
                if TOO_SMALL.contains(&(done.0 as u32)) && needed > length && needed <= MOST {
                    size = needed;
                    continue;
                }
                // SAFETY: it only translates a number.
                let code = unsafe { RtlNtStatusToDosError(done) };
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let count = word(4)? as usize;
            let (mut folders, mut at) = (Vec::with_capacity(count), entries_at);
            while folders.len() < count {
                let parent = bytes
                    .get(at + parent_at..at + parent_at + 8)
                    .ok_or_else(|| io::Error::other("its list of names is cut short"))?;
                let mut id = [0_u8; 8];
                id.copy_from_slice(parent);
                folders.push(u64::from_le_bytes(id));
                let next = word(at)? as usize;
                if next == 0 {
                    break;
                }
                at += next;
            }
            if folders.len() != count {
                return Err(io::Error::other("its list of names is cut short"));
            }
            return Ok(folders);
        }
    }

    /// What others can change on a file without writing its data, as it
    /// was when it was made.
    #[derive(Debug)]
    pub(super) struct Birth {
        /// Its attributes but ARCHIVE, which the system sets on a write, and
        /// NORMAL, which it reports when no other attribute is set.
        attributes: u32,
        /// Its owner, group and DACL, as a self-relative descriptor.
        security: Vec<u8>,
    }

    /// READONLY, HIDDEN, SYSTEM, TEMPORARY, SPARSE_FILE, REPARSE_POINT,
    /// OFFLINE, PINNED, UNPINNED, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS: none
    /// of these is right on a new file, whoever set it.
    const ODD: u32 = 0x1
        | 0x2
        | 0x4
        | 0x100
        | 0x200
        | 0x400
        | 0x1000
        | 0x8_0000
        | 0x10_0000
        | 0x4_0000
        | 0x40_0000;
    /// ARCHIVE and NORMAL: the system sets ARCHIVE on a write, and reports
    /// NORMAL (and only it) once nothing else is set, so clearing ARCHIVE on
    /// a file with no other attribute shows as NORMAL.
    const ARCHIVE_OR_NORMAL: u32 = 0x20 | 0x80;

    /// What `file`, just made, is; an error if it has an odd attribute, an
    /// extended attribute or a named stream already (from its folder, say).
    pub(super) fn birth(file: &File) -> io::Result<Birth> {
        let born = Birth {
            attributes: file.metadata()?.file_attributes() & !ARCHIVE_OR_NORMAL,
            security: security(file)?,
        };
        plain_state(file, born.attributes)?;
        Ok(born)
    }

    /// An error unless what others could change on `file` without writing
    /// its data is as `born` says.
    pub(super) fn still(file: &File, born: &Birth) -> io::Result<()> {
        let attributes = file.metadata()?.file_attributes() & !ARCHIVE_OR_NORMAL;
        if attributes != born.attributes {
            return Err(io::Error::other(format!(
                "another program changed its attributes from 0x{:x} to 0x{attributes:x}",
                born.attributes
            )));
        }
        plain_state(file, attributes)?;
        if security(file)? != born.security {
            return Err(io::Error::other(
                "another program changed its owner, group or access control list",
            ));
        }
        Ok(())
    }

    fn plain_state(file: &File, attributes: u32) -> io::Result<()> {
        if attributes & ODD != 0 {
            return Err(io::Error::other(format!(
                "it has attributes 0x{:x}, which a new file should not have",
                attributes & ODD
            )));
        }
        if extended_attributes(file)? != 0 {
            return Err(io::Error::other("it has extended attributes"));
        }
        if streams(file)? > 1 {
            return Err(io::Error::other("it has a named stream"));
        }
        Ok(())
    }

    /// The size of `file`'s extended attributes, or 0 where the filesystem
    /// has none.
    fn extended_attributes(file: &File) -> io::Result<u32> {
        let mut info = FILE_EA_INFORMATION::default();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is open for the call, as `file` outlives it;
        // `info` is one FILE_EA_INFORMATION and `status` a valid out pointer.
        let done = unsafe {
            NtQueryInformationFile(
                HANDLE(file.as_raw_handle()),
                &mut status,
                std::ptr::from_mut(&mut info).cast(),
                size_of::<FILE_EA_INFORMATION>() as u32,
                FileEaInformation,
            )
        };
        if done.is_ok() {
            return Ok(info.EaSize);
        }
        // SAFETY: it only translates a number.
        let error = io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(done) } as i32);
        if unsupported(&error) {
            Ok(0)
        } else {
            Err(error)
        }
    }

    /// `file`'s owner, group and DACL, as a self-relative descriptor, or
    /// nothing where the filesystem has none.
    fn security(file: &File) -> io::Result<Vec<u8>> {
        let wanted = OWNER_SECURITY_INFORMATION.0
            | GROUP_SECURITY_INFORMATION.0
            | DACL_SECURITY_INFORMATION.0;
        let mut buffer = vec![0_u64; 512];
        loop {
            let size = size_of_val(buffer.as_slice()) as u32;
            let mut needed = 0_u32;
            // SAFETY: the handle is open for the call, as `file` outlives it;
            // `buffer` holds `size` writable bytes, aligned for a descriptor.
            let done = unsafe {
                GetKernelObjectSecurity(
                    HANDLE(file.as_raw_handle()),
                    wanted,
                    PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast()),
                    size,
                    &mut needed,
                )
            }
            .map_err(windows_error);
            match done {
                Ok(()) => return descriptor(&buffer, needed),
                // ERROR_INSUFFICIENT_BUFFER
                Err(error) if error.raw_os_error() == Some(122) && needed > size => {
                    buffer = vec![0_u64; (needed as usize).div_ceil(8)];
                }
                Err(error) if unsupported(&error) => return Ok(Vec::new()),
                Err(error) => return Err(error),
            }
        }
    }

    /// The first `needed` bytes of `buffer`, which a successful
    /// `GetKernelObjectSecurity` filled: an error when it reports none, or
    /// more than `buffer` holds.
    pub(super) fn descriptor(buffer: &[u64], needed: u32) -> io::Result<Vec<u8>> {
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
        match needed as usize {
            0 => Err(io::Error::other(
                "the system reported its security descriptor as empty",
            )),
            used if used > bytes.len() => Err(io::Error::other(
                "the system reported a security descriptor longer than it wrote",
            )),
            used => Ok(bytes[..used].to_vec()),
        }
    }

    /// How many data streams `file` has (more than its own when another
    /// program added a named one), or 1 where the filesystem cannot tell.
    fn streams(file: &File) -> io::Result<usize> {
        // 64 KiB, in u64 elements so that each FILE_STREAM_INFO is aligned.
        let mut buffer = vec![0_u64; 8 * 1024];
        let size = size_of_val(buffer.as_slice());
        // SAFETY: the handle is open for the call, as `file` outlives it;
        // `buffer` holds `size` writable bytes.
        let done = unsafe {
            GetFileInformationByHandleEx(
                HANDLE(file.as_raw_handle()),
                FileStreamInfo,
                buffer.as_mut_ptr().cast(),
                size as u32,
            )
        }
        .map_err(windows_error);
        match done {
            Ok(()) => {}
            Err(error) if unsupported(&error) => return Ok(1),
            // ERROR_MORE_DATA: more streams than fit.
            Err(error) if error.raw_os_error() == Some(234) => return Ok(usize::MAX),
            // ERROR_HANDLE_EOF: none at all.
            Err(error) if error.raw_os_error() == Some(38) => return Ok(0),
            Err(error) => return Err(error),
        }
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (mut count, mut at) = (0, 0_usize);
        while let Some(next) = bytes.get(at..at + 4) {
            count += 1;
            let next = u32::from_le_bytes([next[0], next[1], next[2], next[3]]) as usize;
            if next == 0 {
                break;
            }
            at += next;
        }
        Ok(count)
    }

    /// Whether another handle of the file does not share what was asked for.
    pub(super) fn shared_badly(error: &io::Error) -> bool {
        error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32)
    }

    /// An error unless the last part of `path`, if something has that name,
    /// is that file's own (long) name, letter case aside.
    pub(super) fn is_own_name(path: &Path) -> io::Result<()> {
        match long_path(path) {
            Ok(long) => same_name(&long, path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// An error unless `file` was opened at its own name, the last part of
    /// `path` (letter case aside).
    pub(super) fn has_own_name(file: &File, path: &Path) -> io::Result<()> {
        same_name(&final_path(file)?, path)
    }

    fn same_name(found: &[u16], path: &Path) -> io::Result<()> {
        let found = PathBuf::from(OsString::from_wide(found));
        let lower = |path: &Path| {
            path.file_name()
                .map(|name| name.to_string_lossy().to_lowercase())
        };
        if lower(&found).is_some() && lower(&found) == lower(path) {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "its name is not the file's own, {}: use that name",
                found
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
        ))
    }

    pub(super) fn open_to_compare(path: &Path, access: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0 | access)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
    }

    pub(super) fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    }

    pub(super) fn identity(file: &File) -> io::Result<Identity> {
        let handle = HANDLE(file.as_raw_handle());
        let mut info = FILE_ID_INFO::default();
        // SAFETY: the handle is open for the call, as `file` outlives it;
        // `info` is one FILE_ID_INFO to write to.
        let found = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                std::ptr::from_mut(&mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        match found.map_err(windows_error) {
            Ok(()) => {
                return Ok((
                    info.VolumeSerialNumber,
                    u128::from_le_bytes(info.FileId.Identifier),
                ))
            }
            Err(error) if unsupported(&error) => {}
            Err(error) => return Err(error),
        }
        // A filesystem without 128-bit ids has no more than these.
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: as above.
        unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(windows_error)?;
        Ok((
            u64::from(info.dwVolumeSerialNumber),
            u128::from(info.nFileIndexHigh) << 32 | u128::from(info.nFileIndexLow),
        ))
    }

    /// Whether the filesystem does not know the request.
    fn unsupported(error: &io::Error) -> bool {
        [
            ERROR_INVALID_PARAMETER,
            ERROR_INVALID_FUNCTION,
            ERROR_NOT_SUPPORTED,
        ]
        .iter()
        .any(|code| error.raw_os_error() == Some(code.0 as i32))
    }

    /// `path`, absolute, if its name is a file's: not one of a stream or a
    /// device, nor one that Windows shortens.
    pub(super) fn plain(path: &Path) -> io::Result<PathBuf> {
        let absolute = std::path::absolute(path)?;
        let name = path.file_name().unwrap_or_default();
        let odd = |unit: u16| unit < 0x20 || "\"*/:<>?\\|".encode_utf16().any(|it| it == unit);
        let last = name.encode_wide().last();
        if !matches!(absolute.components().next(), Some(Component::Prefix(prefix))
                if !matches!(prefix.kind(), Prefix::DeviceNS(_)))
            || name.encode_wide().any(odd)
            || matches!(last, None | Some(0x20 | 0x2e))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "its name is not a plain file name",
            ));
        }
        Ok(absolute)
    }

    /// Opens the directory itself, so that it cannot be renamed or deleted
    /// while the handle is open. (A handle that may only read attributes
    /// would not see to that.)
    pub(super) fn hold_directory(path: &Path) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options
            .access_mode(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0);
        directory(&mut options, path)
    }

    fn directory(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
        let directory = options
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)?;
        let found = directory.metadata()?;
        if !found.is_dir() || is_reparse_point(&found) {
            return Err(io::Error::other("its folder is a link or not a folder"));
        }
        Ok(directory)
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

    pub(super) fn filled(mut path: Vec<u16>, length: usize) -> io::Result<Vec<u16>> {
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        // Then it is the length that would be needed.
        if length >= path.len() {
            return Err(io::Error::other("a path is longer than any can be"));
        }
        path.truncate(length);
        Ok(path)
    }

    /// The directory the system opened `file` in.
    pub(super) fn directory_of(file: &File) -> io::Result<File> {
        let path = PathBuf::from(OsString::from_wide(&final_path(file)?));
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("the file's directory is not known"))?;
        directory(
            OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES.0),
            parent,
        )
    }

    /// Renames `file` to the name of `to` in `directory`. `open`, handles of
    /// the file at `to` if it is replaced, are closed only where the
    /// filesystem cannot replace an open file.
    pub(super) fn rename(
        file: &File,
        directory: &File,
        to: &Path,
        replace: bool,
        open: Vec<File>,
    ) -> io::Result<()> {
        let replace = if replace {
            FILE_RENAME_REPLACE_IF_EXISTS
        } else {
            0
        };
        // With these semantics also while others have the file at `to` open,
        // and also when it was made read-only meanwhile.
        let flags = replace | FILE_RENAME_POSIX_SEMANTICS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
        match set_name(file, Some(directory), FileRenameInformationEx, flags, to) {
            // A filesystem without them.
            Err(error) if unsupported(&error) => {
                drop(open);
                set_name(file, Some(directory), FileRenameInformation, replace, to)
            }
            done => done,
        }
    }

    /// Gives `file` the name of `to` in `directory` too, unless something
    /// has it.
    pub(super) fn link(file: &File, directory: &File, to: &Path) -> io::Result<()> {
        set_name(file, Some(directory), FileLinkInformation, 0, to)
    }

    /// The system call itself: unlike the Win32 one it takes a bare name, in
    /// `directory` (held open by its handle) or, without one, in the file's
    /// own directory, so no path is resolved. `FILE_LINK_INFORMATION` has the
    /// layout of `FILE_RENAME_INFORMATION`.
    pub(super) fn set_name(
        file: &File,
        directory: Option<&File>,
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
        // `name`. A zero root directory is none; `directory` outlives the call.
        unsafe {
            (*info).Anonymous.Flags = flags;
            if let Some(directory) = directory {
                (*info).RootDirectory = HANDLE(directory.as_raw_handle());
            }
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

    /// Deletes the name `file`, opened to be deleted and to write its
    /// attributes, was opened at: at once, also while others have the file
    /// open or mapped, and also when it is read-only, where the filesystem
    /// can do that.
    pub(super) fn delete(file: &File) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
                FILE_DISPOSITION_FLAG_DELETE.0
                    | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
            ),
        };
        // SAFETY: the handle is open for the call, as `file` outlives it, and
        // `info` is one FILE_DISPOSITION_INFO_EX.
        let done = unsafe {
            SetFileInformationByHandle(
                HANDLE(file.as_raw_handle()),
                FileDispositionInfoEx,
                std::ptr::from_ref(&info).cast(),
                size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        }
        .map_err(windows_error);
        match done {
            Err(error) if unsupported(&error) => delete_plainly(file),
            done => done,
        }
    }

    fn delete_plainly(file: &File) -> io::Result<()> {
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
        let file = open_to_compare(path, DELETE.0 | FILE_WRITE_ATTRIBUTES.0)?;
        if identity(&file)? == wanted {
            delete(&file)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "swap_tests.rs"]
mod tests;
