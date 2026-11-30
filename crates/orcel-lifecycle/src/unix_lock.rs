//! The lifecycle lock on Linux and macOS: an exclusive `flock` on
//! `lifecycle.lock` in the state root, with the meaning of the Windows named
//! mutex ([`crate::lifecycle::lock`]).
//!
//! - **Scope.** One lock per state root, which is per user.
//! - **Waiting.** A second command tries again for the caller's time (and at
//!   least twice) and is then refused, with the Windows text. The thread that
//!   holds the lock can take it again; another thread of the same process
//!   waits.
//! - **A holder that dies.** The kernel releases the lock. The file stays and
//!   means nothing by itself.
//! - **Child processes.** The descriptor is close-on-exec: the file is opened
//!   with `openat` and `O_CLOEXEC` set on that call (`open_at`), so no
//!   program that a command starts keeps the lock. A normal
//!   release unlocks the open file itself, so a process that forked and has
//!   not called `exec` yet does not keep it either.
//! - **The file.** It is opened without following a link and without waiting
//!   for a FIFO, and used only if it is this user's plain file with no other
//!   hard link; anything else is refused and left as it is. One that others
//!   can open is made 0600 through the open descriptor. It is never read or
//!   written.
//! - **The state root.** A root that is a link or not a folder is refused, and
//!   so is one of another user, before anything is created or the file is
//!   opened. For a root that is missing, the nearest folder above it that is
//!   there decides ([`crate::unix_lock_rules`]): for root it must be root's, so
//!   `sudo orcel` or root in a container, with a person's `HOME`, leaves
//!   nothing owned by root there; for anyone else it must be their own, or
//!   root's and not writable by others unless sticky, so `HOME=/tmp` or
//!   `XDG_STATE_HOME=/tmp/x` works as XP-01 allows it; and the owner's own
//!   folder (root's, for root) must be sticky if others (o+w) can write it.
//!   A folder only its group can also write is accepted (Fedora's umask 002
//!   makes `~/.local/state` 0775), for a person in their own folder and for
//!   root in a root-owned one alike: a member of that group can then only
//!   keep the command from running there, because each level made below it
//!   must be a folder of this user's and is never followed as a link, as
//!   with any group-writable home folder. A link above that
//!   leads nowhere is refused. The missing folders are made one level at a
//!   time, and each, whoever made it, must be a folder of this user's. The
//!   rest of the root's permissions are the commands' own checks, because an
//!   install repairs a root that is too open.
//! - **What is followed.** Links on the way to an existing root, or to the
//!   judged folder above a missing one, are followed by the kernel, as any
//!   path is; the root's own name is not. The judged folder is opened once
//!   and must be the very folder that was judged (device and inode), and is
//!   judged again on that open folder. From there on nothing goes by path:
//!   each missing level is made and opened by its name in the folder opened
//!   before it, without following a link, and the file is opened by its name
//!   in the open root, so a level swapped for a link, or a folder above
//!   renamed, after it was judged or made is never followed. On Linux these
//!   folders are opened with `O_PATH`, so a folder this user can write and
//!   search but not read (0300, or a 1733 shared one) still works; on macOS
//!   it is opened for reading, and one that cannot be opened for lack of
//!   permission fails with a message that names it and both possible causes:
//!   read permission on it, or search permission on a folder above it.
//!   A root this user cannot write (0500) and that has no lock file yet is not
//!   repaired: the command fails with the error of opening the file, where an
//!   install without this lock would have made it 0700 first.
//! - **Never deleted.** Nothing of Orcel's removes or replaces the file, and
//!   `uninstall --purge-data` leaves it: were it removed while held, a waiting
//!   command and a new one could hold two different files at once. The name
//!   is looked up again after locking, in the open root, and the root's path
//!   must still lead to that root, so a command that got the lock of a file
//!   that is no longer there starts over. A person who deletes the file while a
//!   command runs lets a second one start.
//!
//! It is taken before every other lock of a command and no command takes it
//! while it holds another, so there is no order to get wrong. It is advisory:
//! it orders Orcel's own commands, and on a network file system it is as good
//! as that file system's `flock`; one that has none makes the commands fail.

use crate::layout::Layout;
use crate::LifecycleError;
use orcel_platform::paths::try_lock_exclusive;
use std::cell::RefCell;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

/// How long a waiting command sleeps between two tries.
const POLL: Duration = Duration::from_millis(50);
/// Tries made before a refusal however short the wait: the reason given is
/// then that of a look made after the first, also on a slow machine.
const MIN_TRIES: u32 = 2;

/// Where a try is; tests change the files there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The folder above a missing root was judged; nothing is made yet.
    BeforeCreate,
    /// A missing level was just made (or found made), and is not opened yet.
    LevelMade,
    /// The root is there, the file is not opened yet.
    BeforeOpen,
    /// The file is locked, its name is not looked up again yet.
    Locked,
}

/// What came of one try.
enum Try {
    Got(File),
    /// Another command holds it.
    Busy,
    /// What went away or changed in between.
    Changed(&'static str),
}

/// The held lock, released when the last guard of the thread is dropped. Not
/// `Send`: it belongs to the thread that took it, as the Windows mutex does.
pub struct LifecycleLock {
    _held: Rc<Held>,
}

struct Held {
    file: File,
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

thread_local! {
    /// The locks this thread holds, by path: it can take one again.
    static HELD: RefCell<Vec<(PathBuf, Weak<Held>)>> = const { RefCell::new(Vec::new()) };
}

impl LifecycleLock {
    pub fn acquire(layout: &Layout, timeout: Duration) -> Result<Self, LifecycleError> {
        let uid = orcel_platform::session::effective_uid()
            .ok_or_else(|| LifecycleError::platform("the effective user id is unavailable"))?;
        Self::acquire_as(layout, timeout, uid, &mut |_| {})
    }

    fn acquire_as(
        layout: &Layout,
        timeout: Duration,
        uid: u32,
        between: &mut dyn FnMut(Step),
    ) -> Result<Self, LifecycleError> {
        let path = layout.lifecycle_lock();
        let mine = HELD.with_borrow(|held| {
            held.iter()
                .find(|(held_path, _)| *held_path == path)
                .and_then(|(_, held)| held.upgrade())
        });
        if let Some(held) = mine {
            return Ok(Self { _held: held });
        }
        let deadline = Instant::now() + timeout;
        let mut tries = 0u32;
        loop {
            let outcome = try_acquire(&layout.root, &path, uid, between)?;
            tries += 1;
            if let Try::Got(file) = outcome {
                let held = Rc::new(Held { file });
                HELD.with_borrow_mut(|all| {
                    all.retain(|(_, other)| other.strong_count() > 0);
                    all.push((path, Rc::downgrade(&held)));
                });
                return Ok(Self { _held: held });
            }
            if Instant::now() >= deadline && tries >= MIN_TRIES {
                return Err(match outcome {
                    Try::Changed(what) => LifecycleError::state(format!(
                        "the lifecycle lock {} could not be taken, so nothing was changed: {what}",
                        path.display()
                    )),
                    _ => LifecycleError::conflict(crate::lifecycle::LOCK_BUSY),
                });
            }
            std::thread::sleep(POLL);
        }
    }
}

fn try_acquire(
    root: &Path,
    path: &Path,
    uid: u32,
    between: &mut dyn FnMut(Step),
) -> Result<Try, LifecycleError> {
    let name = path
        .file_name()
        .filter(|_| path.parent() == Some(root))
        .ok_or_else(|| refuse(path, "is not a file name in the state folder"))
        .and_then(|name| c_name(name).map_err(|_| refuse(path, "has a NUL in its name")))?;
    let root_dir = open_root(root, uid, between)?;
    between(Step::BeforeOpen);
    // By name in the open root: no path component is followed any more.
    let opened = open_at(
        &root_dir,
        &name,
        libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0o600,
    );
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(Try::Changed("its folder went away"))
        }
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(refuse(path, "is a link"))
        }
        // A folder cannot be opened for writing.
        Err(error) if error.raw_os_error() == Some(libc::EISDIR) => {
            return Err(refuse(path, "is not a plain file"))
        }
        Err(error) => {
            return Err(LifecycleError::io(
                format!("open the lifecycle lock {}", path.display()),
                error,
            ))
        }
    };
    let lock_error = |error: std::io::Error| {
        LifecycleError::io(format!("take the lifecycle lock {}", path.display()), error)
    };
    let metadata = file.metadata().map_err(lock_error)?;
    check(&metadata, uid).map_err(|why| refuse(path, why))?;
    // Before the lock: while others can open it, they can also hold it.
    if metadata.mode() & 0o077 != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(lock_error)?;
    }
    if !try_lock_exclusive(&file).map_err(lock_error)? {
        return Ok(Try::Busy);
    }
    between(Step::Locked);
    if !is_named(&metadata, &root_dir, &name, root).map_err(lock_error)? {
        return Ok(Try::Changed("the file was removed or replaced"));
    }
    Ok(Try::Got(file))
}

/// The state root, open, and made owner-only when it is missing. Its own name
/// is not followed if it is a link, and nothing is created where
/// [`crate::unix_lock_rules`] says no.
fn open_root(root: &Path, uid: u32, between: &mut dyn FnMut(Step)) -> Result<File, LifecycleError> {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(DIR_HANDLE | libc::O_NOFOLLOW)
        .open(root);
    match opened {
        Ok(dir) => {
            let metadata = dir.metadata().map_err(|error| {
                LifecycleError::io(format!("inspect {}", root.display()), error)
            })?;
            check_root(root, &metadata, uid)?;
            Ok(dir)
        }
        // A dangling link at the root's own name is ELOOP, not this.
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let judged = check_above(root, uid)?;
            between(Step::BeforeCreate);
            create_below(root, &judged, uid, between)
        }
        // A link, or not a folder: named as before; anything else that was
        // there and passes is a folder that changed in between. (With
        // `O_PATH`, a link with `O_NOFOLLOW|O_DIRECTORY` is ENOTDIR.)
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ) =>
        {
            let metadata = fs::symlink_metadata(root).map_err(|error| {
                LifecycleError::io(format!("inspect {}", root.display()), error)
            })?;
            check_root(root, &metadata, uid)?;
            Err(open_error(root, error))
        }
        Err(error) => Err(open_error(root, error)),
    }
}

/// How a folder is opened to work from by name. On Linux (and Android)
/// `O_PATH` needs no read permission on the folder, and `mkdirat`, `openat`
/// and `fstatat` take such a handle (`fstat` too, since Linux 3.6), so a
/// folder this user can write and search but not read (0300, or a 1733
/// shared folder) still works. Elsewhere (macOS) the folder is opened for
/// reading, which needs read permission on it as well as search permission
/// on the folders above it; [`open_error`] names both.
#[cfg(any(target_os = "linux", target_os = "android"))]
const DIR_HANDLE: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const DIR_HANDLE: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK;

/// A folder that could not be opened; a refused permission is named.
fn open_error(folder: &Path, error: std::io::Error) -> LifecycleError {
    if error.raw_os_error() != Some(libc::EACCES) {
        return LifecycleError::io(format!("open {}", folder.display()), error);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let why = "this user lacks search permission on it or on a folder above it";
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let why = "this user lacks read permission on it, or search permission on a folder above it; the lifecycle lock needs both to open a folder here";
    LifecycleError::io(
        format!(
            "open the folder {} ({why}), so nothing was created in it",
            folder.display()
        ),
        error,
    )
}

/// The nearest existing folder above a missing root, as it was judged.
struct Judged {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

/// Makes the missing folders from below `judged` down to `root`, one level at
/// a time and 0700, and returns the root, open. The judged folder is opened
/// once (links on the way to it are followed, as when it was judged) and
/// must be that same folder and still pass; from there each level is made
/// with `mkdirat` and opened with `openat` by its name in the folder opened
/// before it, without following a link. Each one, made now or found made by
/// another program in between, must be a folder of this user's. Another
/// user's folder or a link there is refused, and nothing is made below it.
fn create_below(
    root: &Path,
    judged: &Judged,
    uid: u32,
    between: &mut dyn FnMut(Step),
) -> Result<File, LifecycleError> {
    let top = open_judged(root, judged, uid)?;
    let missing: Vec<&Path> = root
        .ancestors()
        .take_while(|ancestor| *ancestor != judged.path.as_path())
        .collect();
    let mut below: Option<File> = None;
    for folder in missing.into_iter().rev() {
        let name = folder
            .components()
            .next_back()
            .map(|component| component.as_os_str())
            .ok_or_else(|| refused_below(root, folder, "has no name".into()))
            .and_then(|name| {
                c_name(name)
                    .map_err(|_| refused_below(root, folder, "has a NUL in its name".into()))
            })?;
        let parent = below.as_ref().unwrap_or(&top);
        match mkdir_at(parent, &name, 0o700) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(LifecycleError::io(
                    format!("create {}", folder.display()),
                    error,
                ))
            }
        }
        between(Step::LevelMade);
        let level = match open_at(parent, &name, DIR_HANDLE | libc::O_NOFOLLOW, 0) {
            Ok(level) => level,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ELOOP) | Some(libc::ENOTDIR)
                ) =>
            {
                return Err(if folder == root {
                    not_a_folder(root)
                } else {
                    refused_below(root, folder, "is a link or not a folder".into())
                });
            }
            Err(error) => return Err(open_error(folder, error)),
        };
        let made = level
            .metadata()
            .map_err(|error| LifecycleError::io(format!("inspect {}", folder.display()), error))?;
        if folder == root {
            check_root(root, &made, uid)?;
        } else if made.uid() != uid {
            return Err(refused_below(
                root,
                folder,
                format!(
                    "belongs to another user (uid {}, and this command runs as uid {uid})",
                    made.uid()
                ),
            ));
        }
        below = Some(level);
    }
    // Still the folder that was judged, and still passing, now.
    let now = top
        .metadata()
        .map_err(|error| LifecycleError::io(format!("inspect {}", judged.path.display()), error))?;
    crate::unix_lock_rules::judge_above(root, &judged.path, now.uid(), now.mode() & 0o7777, uid)
        .map_err(LifecycleError::state)?;
    below.ok_or_else(|| {
        LifecycleError::state(format!(
            "the Orcel state folder {} was not made: no folder below {} is missing, so nothing was created",
            root.display(),
            judged.path.display()
        ))
    })
}

/// The judged folder, open, if it is still the one that was judged (device
/// and inode) and still passes on what the open folder says.
fn open_judged(root: &Path, judged: &Judged, uid: u32) -> Result<File, LifecycleError> {
    let top = OpenOptions::new()
        .read(true)
        .custom_flags(DIR_HANDLE)
        .open(&judged.path)
        .map_err(|error| open_error(&judged.path, error))?;
    let now = top
        .metadata()
        .map_err(|error| LifecycleError::io(format!("inspect {}", judged.path.display()), error))?;
    if now.dev() != judged.dev || now.ino() != judged.ino {
        return Err(refused_below(
            root,
            &judged.path,
            "was replaced while the folders below it were made".into(),
        ));
    }
    crate::unix_lock_rules::judge_above(root, &judged.path, now.uid(), now.mode() & 0o7777, uid)
        .map_err(LifecycleError::state)?;
    Ok(top)
}

fn refused_below(root: &Path, folder: &Path, why: String) -> LifecycleError {
    LifecycleError::state(format!(
        "the Orcel state folder {} was not made: {} above it {why}, so nothing more was created",
        root.display(),
        folder.display()
    ))
}

fn not_a_folder(root: &Path) -> LifecycleError {
    LifecycleError::state(format!(
        "the Orcel state folder {} is a link or not a folder, so nothing was changed",
        root.display()
    ))
}

/// An existing state root must be a folder of this user's, not a link.
fn check_root(root: &Path, metadata: &Metadata, uid: u32) -> Result<(), LifecycleError> {
    if !metadata.is_dir() {
        return Err(not_a_folder(root));
    }
    crate::unix_lock_rules::judge_root(root, metadata.uid(), uid).map_err(LifecycleError::state)
}

fn c_name(name: &OsStr) -> Result<CString, std::ffi::NulError> {
    CString::new(name.as_bytes())
}

/// `mkdirat(2)`: makes `name` in the open folder `dir`; never follows a link
/// in the last place.
// The libc types differ between Linux and macOS, so a cast is needed on one.
#[allow(clippy::unnecessary_cast)]
fn mkdir_at(dir: &File, name: &CStr, mode: u32) -> std::io::Result<()> {
    // SAFETY: `dir` is an open descriptor and `name` a NUL-terminated string,
    // both alive for the call.
    let made = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
    if made == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// `openat(2)` of `name` in the open folder `dir`, close-on-exec.
// The libc types differ between Linux and macOS, so a cast is needed on one.
#[allow(clippy::unnecessary_cast)]
fn open_at(dir: &File, name: &CStr, flags: libc::c_int, mode: u32) -> std::io::Result<File> {
    // SAFETY: as in `mkdir_at`; the mode is passed as an unsigned int, the
    // type a variadic `mode_t` is promoted to.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// The nearest folder above a missing root that is there must allow the root
/// to be made in it ([`crate::unix_lock_rules::judge_above`]). A link there is
/// followed, as creating the root would; one that leads nowhere is refused.
fn check_above(root: &Path, uid: u32) -> Result<Judged, LifecycleError> {
    let refused = |ancestor: &Path, why: &str| {
        LifecycleError::state(format!(
            "the Orcel state folder {} is missing and {} above it {why}, so nothing was created",
            root.display(),
            ancestor.display()
        ))
    };
    for ancestor in root.ancestors().skip(1) {
        match fs::metadata(ancestor) {
            Ok(metadata) if metadata.is_dir() => {
                crate::unix_lock_rules::judge_above(
                    root,
                    ancestor,
                    metadata.uid(),
                    metadata.mode() & 0o7777,
                    uid,
                )
                .map_err(LifecycleError::state)?;
                return Ok(Judged {
                    path: ancestor.to_path_buf(),
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                });
            }
            Ok(_) => return Err(refused(ancestor, "is not a folder")),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if fs::symlink_metadata(ancestor).is_ok() {
                    return Err(refused(ancestor, "is a link that leads nowhere"));
                }
            }
            Err(error) => {
                return Err(LifecycleError::io(
                    format!("inspect {}", ancestor.display()),
                    error,
                ))
            }
        }
    }
    Err(LifecycleError::state(format!(
        "no folder above the Orcel state folder {} exists, so nothing was changed",
        root.display()
    )))
}

/// Whether the open file can be the lock: this user's, plain, of one name.
fn check(metadata: &Metadata, uid: u32) -> Result<(), &'static str> {
    if !metadata.is_file() {
        Err("is not a plain file")
    } else if metadata.uid() != uid {
        Err("is owned by another user")
    } else if metadata.nlink() > 1 {
        Err("has another hard link")
    } else {
        Ok(())
    }
}

/// Whether `name` in the open root still names the open file, and the root's
/// path still leads to that root.
// The libc types differ between Linux and macOS, so a cast is needed on one.
#[allow(clippy::unnecessary_cast)]
fn is_named(opened: &Metadata, root_dir: &File, name: &CStr, root: &Path) -> std::io::Result<bool> {
    let mut now = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `root_dir` is open, `name` is NUL-terminated and `now` is large
    // enough for the answer, which is read only when the call succeeds.
    let looked = unsafe {
        libc::fstatat(
            root_dir.as_raw_fd(),
            name.as_ptr(),
            now.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if looked != 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(error)
        };
    }
    // SAFETY: filled in by the successful call above.
    let now = unsafe { now.assume_init() };
    if now.st_dev as u64 != opened.dev() || now.st_ino as u64 != opened.ino() {
        return Ok(false);
    }
    let held_root = root_dir.metadata()?;
    match fs::symlink_metadata(root) {
        Ok(named) => Ok(named.dev() == held_root.dev() && named.ino() == held_root.ino()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn refuse(path: &Path, why: &str) -> LifecycleError {
    LifecycleError::state(format!(
        "the lifecycle lock {} {why}, so nothing was changed; move it away while no Orcel command runs",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{release_dir, temp_dir, FakePlatform};
    use crate::ErrorKind as Kind;
    use std::os::unix::fs::symlink;
    use std::process::{Child, Command, Stdio};

    const SHORT: Duration = Duration::from_millis(200);
    const LONG: Duration = Duration::from_secs(20);
    /// Set for a child that holds the lock of this root.
    const HOLD: &str = "ORCEL_TEST_HOLD_LIFECYCLE_LOCK";

    fn layout(label: &str) -> Layout {
        let base = temp_dir(label);
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        Layout::new(base.join("Orcel"))
    }

    /// From another thread, as from another process: a thread that holds the
    /// lock can take it again.
    fn elsewhere(layout: &Layout, timeout: Duration) -> Result<(), LifecycleError> {
        let layout = layout.clone();
        std::thread::spawn(move || LifecycleLock::acquire(&layout, timeout).map(|_| ()))
            .join()
            .unwrap()
    }

    fn assert_busy(result: Result<(), LifecycleError>) {
        let error = result.unwrap_err();
        assert_eq!(error.kind, Kind::Conflict, "{}", error.message);
        assert_eq!(error.message, crate::lifecycle::LOCK_BUSY);
    }

    fn ready_file(layout: &Layout) -> PathBuf {
        layout.root.with_file_name("ready")
    }

    /// Not a test by itself: the process the other tests start. It takes the
    /// lock, starts a program as a command would, names it, and waits for it.
    #[test]
    fn hold_the_lock_for_another_test() {
        let Some(root) = std::env::var_os(HOLD) else {
            return;
        };
        let layout = Layout::new(PathBuf::from(root));
        let _lock = LifecycleLock::acquire(&layout, LONG).unwrap();
        let mut program = Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let ready = ready_file(&layout);
        let written = ready.with_extension("new");
        fs::write(&written, program.id().to_string()).unwrap();
        fs::rename(&written, &ready).unwrap();
        let _ = program.wait();
    }

    /// Another process that holds the lock, and the program it started.
    struct Holder {
        process: Child,
        program: libc::pid_t,
    }

    impl Holder {
        fn start(layout: &Layout) -> Self {
            let mut process = Command::new(std::env::current_exe().unwrap())
                .args([
                    "unix_lock::tests::hold_the_lock_for_another_test",
                    "--exact",
                    "--nocapture",
                ])
                .env(HOLD, &layout.root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + LONG;
            let program = loop {
                if let Ok(text) = fs::read_to_string(ready_file(layout)) {
                    break text.parse().unwrap();
                }
                assert!(process.try_wait().unwrap().is_none(), "the holder ended");
                let late = Instant::now() > deadline;
                if late {
                    let _ = process.kill();
                    let _ = process.wait();
                }
                assert!(!late, "the holder never took the lock");
                std::thread::sleep(Duration::from_millis(20));
            };
            Self { process, program }
        }

        /// SIGKILL, as a crash: nothing in the holder runs any more.
        fn kill(&mut self) {
            self.process.kill().unwrap();
            self.process.wait().unwrap();
        }

        fn program_runs(&self) -> bool {
            // SAFETY: signal 0 only asks whether the process exists.
            unsafe { libc::kill(self.program, 0) == 0 }
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
            // SAFETY: ends the `sleep` this test's holder started.
            unsafe { libc::kill(self.program, libc::SIGKILL) };
        }
    }

    #[test]
    fn a_second_process_waits_and_is_then_refused() {
        let layout = layout("lock-contend");
        let _holder = Holder::start(&layout);
        let started = Instant::now();
        assert_busy(LifecycleLock::acquire(&layout, SHORT).map(|_| ()));
        assert!(started.elapsed() >= SHORT, "it waits first");
        // Another root has its own lock.
        let other = self::layout("lock-other");
        LifecycleLock::acquire(&other, SHORT).unwrap();
    }

    #[test]
    fn a_waiting_thread_gets_the_lock_when_it_is_released() {
        let layout = layout("lock-wait");
        let lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
        let waiting = {
            let layout = layout.clone();
            std::thread::spawn(move || elsewhere(&layout, LONG))
        };
        std::thread::sleep(SHORT);
        assert!(!waiting.is_finished());
        drop(lock);
        waiting.join().unwrap().unwrap();
    }

    /// Also the close-on-exec proof: the program the holder started still runs
    /// and would keep the lock if it had inherited the descriptor.
    #[test]
    fn a_killed_holder_releases_the_lock_and_its_child_does_not_keep_it() {
        let layout = layout("lock-killed");
        let mut holder = Holder::start(&layout);
        assert_busy(LifecycleLock::acquire(&layout, SHORT).map(|_| ()));
        holder.kill();
        assert!(holder.program_runs(), "the program outlives the holder");
        // Less than the program's time.
        LifecycleLock::acquire(&layout, Duration::from_secs(5)).unwrap();
        assert!(holder.program_runs());
    }

    #[test]
    fn the_descriptor_is_close_on_exec() {
        use std::os::fd::AsRawFd;
        let layout = layout("lock-cloexec");
        let lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
        // SAFETY: the descriptor is open while the lock is held.
        let flags = unsafe { libc::fcntl(lock._held.file.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "{flags}");
    }

    #[test]
    fn only_the_thread_that_holds_it_can_take_it_again() {
        let layout = layout("lock-again");
        let first = LifecycleLock::acquire(&layout, SHORT).unwrap();
        let second = LifecycleLock::acquire(&layout, SHORT).unwrap();
        assert_busy(elsewhere(&layout, SHORT));
        drop(first);
        assert_busy(elsewhere(&layout, SHORT));
        drop(second);
        elsewhere(&layout, SHORT).unwrap();
        // Held again after all of it, for real.
        let _third = LifecycleLock::acquire(&layout, SHORT).unwrap();
        assert_busy(elsewhere(&layout, SHORT));
    }

    #[test]
    fn a_missing_root_and_the_file_are_made_owner_only() {
        let layout = Layout::new(layout("lock-new").root.join("deeper").join("orcel"));
        let _lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
        let mode = |path: &Path| fs::symlink_metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode(&layout.root), 0o700);
        assert_eq!(mode(&layout.lifecycle_lock()), 0o600);
    }

    #[test]
    fn a_lock_file_that_is_not_one_plain_file_is_refused_and_left_alone() {
        for case in ["link", "dangling link", "fifo", "folder", "hard link"] {
            let layout = layout("lock-refuse");
            let path = layout.lifecycle_lock();
            let outside = layout.root.with_file_name("outside");
            fs::create_dir_all(&layout.root).unwrap();
            match case {
                "link" => {
                    fs::write(&outside, b"kept").unwrap();
                    symlink(&outside, &path).unwrap();
                }
                "dangling link" => symlink(&outside, &path).unwrap(),
                "fifo" => {
                    let made = Command::new("mkfifo").arg(&path).status().unwrap();
                    assert!(made.success());
                }
                "folder" => fs::create_dir(&path).unwrap(),
                _ => {
                    fs::write(&outside, b"kept").unwrap();
                    fs::hard_link(&outside, &path).unwrap();
                }
            }
            let before = fs::symlink_metadata(&path).unwrap();
            // Returns at once, for the FIFO too.
            let started = Instant::now();
            let error = LifecycleLock::acquire(&layout, LONG)
                .map(|_| ())
                .expect_err(case);
            assert!(started.elapsed() < LONG / 2, "{case}");
            assert_ne!(error.kind, Kind::Conflict, "{case}: {}", error.message);
            if case == "folder" {
                assert_eq!(error.kind, Kind::State, "{}", error.message);
                assert!(
                    error.message.contains("is not a plain file"),
                    "{}",
                    error.message
                );
            }
            let after = fs::symlink_metadata(&path).unwrap();
            assert_eq!(before.ino(), after.ino(), "{case}");
            assert_eq!(before.mode(), after.mode(), "{case}");
            match case {
                "dangling link" => assert!(!outside.exists(), "never followed"),
                "link" | "hard link" => assert_eq!(fs::read(&outside).unwrap(), b"kept"),
                _ => {}
            }
        }
    }

    #[test]
    fn a_lock_file_others_can_open_is_made_private() {
        for mode in [0o620, 0o604, 0o666] {
            let layout = layout("lock-wide");
            let path = layout.lifecycle_lock();
            fs::create_dir(&layout.root).unwrap();
            fs::write(&path, b"kept").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let before = fs::symlink_metadata(&path).unwrap().ino();
            let _lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
            let after = fs::symlink_metadata(&path).unwrap();
            assert_eq!(after.mode() & 0o7777, 0o600, "{mode:o}");
            assert_eq!(after.ino(), before);
            assert_eq!(fs::read(&path).unwrap(), b"kept");
        }
    }

    /// As `sudo orcel` with the person's `HOME`, with the users swapped: the
    /// folders are this test's and the command claims to run as another user.
    #[test]
    fn another_users_root_is_refused_and_nothing_is_created() {
        let uid = orcel_platform::session::effective_uid().unwrap();
        let refused = |layout: &Layout| {
            let error = LifecycleLock::acquire_as(layout, LONG, uid + 1, &mut |_| {})
                .err()
                .unwrap();
            assert_eq!(error.kind, Kind::State, "{}", error.message);
            assert!(error.message.contains("another user"), "{}", error.message);
        };
        // Missing, with more than one folder missing above it. Run as root,
        // the folders are root's and nobody else can write them, which lets
        // another user make the root there.
        let here = layout("lock-sudo");
        if uid != 0 {
            let missing = Layout::new(here.root.join("state").join("orcel"));
            refused(&missing);
            assert!(!here.root.exists(), "nothing was created");
        }
        // There, without and with a lock file.
        fs::create_dir(&here.root).unwrap();
        refused(&here);
        assert_eq!(fs::read_dir(&here.root).unwrap().count(), 0);
        drop(LifecycleLock::acquire(&here, SHORT).unwrap());
        let before = fs::symlink_metadata(here.lifecycle_lock()).unwrap();
        refused(&here);
        let after = fs::symlink_metadata(here.lifecycle_lock()).unwrap();
        assert_eq!((before.ino(), before.uid()), (after.ino(), after.uid()));
    }

    /// A missing root under a link to a folder: the link is followed, and
    /// the folder it leads to decides.
    #[test]
    fn a_linked_folder_above_a_missing_root_is_judged_where_it_leads() {
        for foreign in [false, true] {
            // Run as root, the folder is root's and lets another user in.
            if foreign && uid() == 0 {
                continue;
            }
            let base = layout("lock-linked-above")
                .root
                .parent()
                .unwrap()
                .to_path_buf();
            let target = base.join("target");
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
            symlink(&target, base.join("link")).unwrap();
            let layout = Layout::new(base.join("link").join("state").join("orcel"));
            let claimed = if foreign { uid() + 1 } else { uid() };
            let result = LifecycleLock::acquire_as(&layout, SHORT, claimed, &mut |_| {});
            if foreign {
                let error = result.err().unwrap();
                assert_eq!(error.kind, Kind::State, "{}", error.message);
                assert!(error.message.contains("another user"), "{}", error.message);
                assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
            } else {
                drop(result.unwrap());
                let made = target.join("state").join("orcel");
                assert_eq!(fs::symlink_metadata(&made).unwrap().mode() & 0o777, 0o700);
                assert!(made.join("lifecycle.lock").is_file());
            }
        }
    }

    #[test]
    fn a_link_above_a_missing_root_that_leads_nowhere_is_refused() {
        let base = layout("lock-dangling-above")
            .root
            .parent()
            .unwrap()
            .to_path_buf();
        let nowhere = base.join("nowhere");
        symlink(&nowhere, base.join("link")).unwrap();
        let layout = Layout::new(base.join("link").join("orcel"));
        let error = LifecycleLock::acquire(&layout, LONG).err().unwrap();
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("leads nowhere"), "{}", error.message);
        assert!(
            fs::symlink_metadata(&nowhere).is_err(),
            "nothing was created"
        );
    }

    /// `/tmp` when it is root's and sticky and this test runs as a person;
    /// `None` otherwise. On CI (`CI` set) a missing precondition fails the
    /// test instead of letting it pass without running.
    fn sticky_tmp(test: &str) -> Option<&'static Path> {
        let tmp = Path::new("/tmp");
        let ready = fs::metadata(tmp).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o1000 != 0
        }) && uid() != 0;
        assert!(
            ready || std::env::var_os("CI").is_none(),
            "{test}: on CI this needs a non-root user and a root-owned sticky /tmp"
        );
        if ready {
            eprintln!(
                "{test}: ran under a root-owned sticky /tmp as uid {}",
                uid()
            );
            Some(tmp)
        } else {
            eprintln!("{test}: skipped, needs a non-root user and a root-owned sticky /tmp");
            None
        }
    }

    /// `HOME=/tmp` or `XDG_STATE_HOME=/tmp/x` for a person: `/tmp` is root's
    /// and sticky, as XP-01 accepts it.
    #[test]
    fn a_person_may_make_the_root_under_a_sticky_folder_of_roots() {
        let Some(tmp) = sticky_tmp("sticky-root") else {
            return;
        };
        let top = tmp.join(format!("orcel-lock-sticky-{}", crate::nonce()));
        let layout = Layout::new(top.join("x").join("orcel"));
        let result = LifecycleLock::acquire(&layout, SHORT).map(|_| ());
        let modes = [&top, &top.join("x"), &layout.root].map(|path| {
            fs::symlink_metadata(path)
                .map(|made| made.mode() & 0o777)
                .ok()
        });
        let _ = fs::remove_dir_all(&top);
        result.unwrap();
        assert_eq!(modes, [Some(0o700), Some(0o700), Some(0o700)]);
    }

    /// The sticky exception is root's folder only: another user's sticky
    /// folder is still another user's.
    #[test]
    fn another_users_sticky_folder_is_refused() {
        // Run as root, the folder is root's sticky one.
        if uid() == 0 {
            return;
        }
        let shared = layout("lock-sticky-foreign").root.with_file_name("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let layout = Layout::new(shared.join("x").join("orcel"));
        let error = LifecycleLock::acquire_as(&layout, SHORT, uid() + 1, &mut |_| {})
            .err()
            .unwrap();
        assert!(error.message.contains("another user"), "{}", error.message);
        assert_eq!(fs::read_dir(&shared).unwrap().count(), 0);
    }

    /// The root itself made by another user meanwhile: as if this command ran
    /// as another user, under a root-owned sticky `/tmp` that lets it in,
    /// while this test's user makes the folder.
    #[test]
    fn a_root_that_another_user_made_meanwhile_is_refused() {
        let Some(tmp) = sticky_tmp("root-made-meanwhile") else {
            return;
        };
        let root = tmp.join(format!("orcel-lock-race-{}", crate::nonce()));
        let layout = Layout::new(&root);
        let mut made = false;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid() + 1, &mut |step| {
            if step == Step::BeforeCreate && !made {
                made = true;
                fs::create_dir(&root).unwrap();
            }
        });
        let lock_made = layout.lifecycle_lock().exists();
        let _ = fs::remove_dir_all(&root);
        let error = result.err().unwrap();
        assert!(made);
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(
            error.message.contains("state folder") && error.message.contains("another user"),
            "{}",
            error.message
        );
        assert!(!lock_made, "no lock file in a folder of another user");
    }

    /// `XDG_STATE_HOME=/tmp/x` while another user makes `/tmp/x` between the
    /// look above it and the create: refused, and nothing is made in it.
    #[test]
    fn a_folder_on_the_way_that_another_user_made_meanwhile_is_refused() {
        let Some(tmp) = sticky_tmp("folder-made-meanwhile") else {
            return;
        };
        let top = tmp.join(format!("orcel-lock-between-{}", crate::nonce()));
        let layout = Layout::new(top.join("x").join("orcel"));
        let mut made = false;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid() + 1, &mut |step| {
            if step == Step::BeforeCreate && !made {
                made = true;
                fs::create_dir(&top).unwrap();
                fs::set_permissions(&top, fs::Permissions::from_mode(0o755)).unwrap();
            }
        });
        let inside = fs::read_dir(&top).map(|entries| entries.count()).ok();
        let _ = fs::remove_dir_all(&top);
        let error = result.err().unwrap();
        assert!(made);
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("another user"), "{}", error.message);
        assert!(
            error.message.contains("nothing more was created"),
            "{}",
            error.message
        );
        assert_eq!(
            inside,
            Some(0),
            "nothing was made in the other user's folder"
        );
    }

    /// A link put on the way between the look above it and the create is
    /// never followed: nothing is made where it leads.
    #[test]
    fn a_link_put_on_the_way_meanwhile_is_refused_and_never_followed() {
        let base = layout("lock-link-between")
            .root
            .parent()
            .unwrap()
            .to_path_buf();
        let outside = base.join("outside");
        fs::create_dir(&outside).unwrap();
        let layout = Layout::new(base.join("x").join("orcel"));
        let mut linked = false;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::BeforeCreate && !linked {
                linked = true;
                symlink(&outside, base.join("x")).unwrap();
            }
        });
        let inside = fs::read_dir(&outside).map(|entries| entries.count()).ok();
        let _ = fs::remove_dir_all(&base);
        let error = result.err().unwrap();
        assert!(linked);
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("is a link"), "{}", error.message);
        assert_eq!(inside, Some(0), "not followed");
    }

    /// A level the lock just made, swapped for a link before it is opened:
    /// the link is never followed, so nothing is made where it leads. By path,
    /// the next `mkdir` would have gone through it.
    #[test]
    fn a_level_swapped_for_a_link_after_it_was_made_is_never_followed() {
        let base = layout("lock-level-swapped")
            .root
            .parent()
            .unwrap()
            .to_path_buf();
        let outside = base.join("outside");
        fs::create_dir(&outside).unwrap();
        let first = base.join("x");
        let layout = Layout::new(first.join("y").join("orcel"));
        let mut swapped = false;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::LevelMade && !swapped {
                swapped = true;
                fs::remove_dir(&first).unwrap();
                symlink(&outside, &first).unwrap();
            }
        });
        let inside = fs::read_dir(&outside).map(|entries| entries.count()).ok();
        let _ = fs::remove_dir_all(&base);
        let error = result.err().unwrap();
        assert!(swapped);
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("is a link"), "{}", error.message);
        assert!(
            error.message.contains("nothing more was created"),
            "{}",
            error.message
        );
        assert_eq!(inside, Some(0), "nothing was made through the link");
    }

    /// The judged folder is this user's (root's, run as root) and anyone can
    /// write it, without the sticky bit: refused, with nothing made in it.
    #[test]
    fn a_judged_folder_others_can_write_that_is_not_sticky_is_refused() {
        let base = layout("lock-open-judged")
            .root
            .parent()
            .unwrap()
            .to_path_buf();
        let shared = base.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let layout = Layout::new(shared.join("x").join("orcel"));
        let result = LifecycleLock::acquire(&layout, LONG).map(|_| ());
        let inside = fs::read_dir(&shared).map(|entries| entries.count()).ok();
        let _ = fs::remove_dir_all(&base);
        let error = result.err().unwrap();
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("not sticky"), "{}", error.message);
        assert!(
            error.message.contains("nothing was created"),
            "{}",
            error.message
        );
        assert_eq!(inside, Some(0), "nothing was made in it");
    }

    /// A judged folder and an existing root this user can write and search
    /// but not read (0300): on Linux they are opened with `O_PATH` and work;
    /// on macOS opening a folder needs read permission, and the error names
    /// the folder and that permission.
    #[test]
    fn a_folder_this_user_cannot_read_works_on_linux_and_is_named_elsewhere() {
        // Root reads anywhere, so this says nothing for it.
        if uid() == 0 {
            return;
        }
        let base = layout("lock-unreadable")
            .root
            .parent()
            .unwrap()
            .to_path_buf();
        let judged = base.join("judged");
        fs::create_dir(&judged).unwrap();
        fs::set_permissions(&judged, fs::Permissions::from_mode(0o300)).unwrap();
        let missing = Layout::new(judged.join("orcel"));
        let made = LifecycleLock::acquire(&missing, LONG).map(drop);
        let existing = Layout::new(base.join("existing"));
        fs::create_dir(&existing.root).unwrap();
        fs::set_permissions(&existing.root, fs::Permissions::from_mode(0o300)).unwrap();
        let opened = LifecycleLock::acquire(&existing, LONG).map(drop);
        for folder in [&judged, &existing.root] {
            fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = fs::remove_dir_all(&base);
        if cfg!(any(target_os = "linux", target_os = "android")) {
            made.unwrap();
            opened.unwrap();
        } else {
            for (result, folder) in [(made, &judged), (opened, &existing.root)] {
                let error = result.unwrap_err();
                assert_eq!(error.kind, Kind::Io, "{}", error.message);
                assert!(
                    error.message.contains("lacks read permission")
                        && error
                            .message
                            .contains("search permission on a folder above it")
                        && error.message.contains(&folder.display().to_string()),
                    "{}",
                    error.message
                );
            }
        }
    }

    /// An existing root under a folder this user cannot search (0600): the
    /// root cannot be opened, and on every Unix the message names the root
    /// and search permission on a folder above it as a cause.
    #[test]
    fn a_root_under_a_folder_this_user_cannot_search_names_that_cause() {
        // Root searches anywhere, so this says nothing for it.
        if uid() == 0 {
            return;
        }
        let base = layout("lock-unsearchable")
            .root
            .parent()
            .unwrap()
            .to_path_buf();
        let closed = base.join("closed");
        let existing = Layout::new(closed.join("orcel"));
        fs::create_dir_all(&existing.root).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o600)).unwrap();
        let result = LifecycleLock::acquire(&existing, LONG).map(drop);
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
        let inside = fs::read_dir(&existing.root).map(|entries| entries.count());
        let _ = fs::remove_dir_all(&base);
        let error = result.unwrap_err();
        assert_eq!(error.kind, Kind::Io, "{}", error.message);
        assert!(
            error.message.contains("search permission")
                && error.message.contains("folder above it")
                && error.message.contains(&existing.root.display().to_string()),
            "{}",
            error.message
        );
        assert_eq!(inside.unwrap(), 0, "nothing was created in the root");
    }

    /// A base with a judged folder (`judged`, 0755) above a missing root
    /// two levels below it, for the tests that change the judged folder
    /// while the lock works.
    fn judged_base(label: &str) -> (PathBuf, PathBuf, Layout) {
        let base = layout(label).root.parent().unwrap().to_path_buf();
        let judged = base.join("judged");
        fs::create_dir(&judged).unwrap();
        fs::set_permissions(&judged, fs::Permissions::from_mode(0o755)).unwrap();
        let layout = Layout::new(judged.join("x").join("orcel"));
        (base, judged, layout)
    }

    /// The judged folder replaced by another folder of the same name between
    /// the judgement and its open: the open folder is not the one judged
    /// (device and inode), so the lock is refused and nothing is made in
    /// either folder.
    #[test]
    fn a_judged_folder_replaced_before_it_is_opened_is_refused() {
        let (base, judged, layout) = judged_base("lock-judged-replaced");
        let moved = base.join("judged-before");
        let mut replaced = false;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::BeforeCreate && !replaced {
                replaced = true;
                fs::rename(&judged, &moved).unwrap();
                fs::create_dir(&judged).unwrap();
                fs::set_permissions(&judged, fs::Permissions::from_mode(0o755)).unwrap();
            }
        })
        .map(drop);
        let counts = [&judged, &moved]
            .map(|folder| fs::read_dir(folder).map(|entries| entries.count()).ok());
        let _ = fs::remove_dir_all(&base);
        let error = result.unwrap_err();
        assert!(replaced);
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(
            error.message.contains("was replaced")
                && error.message.contains(&judged.display().to_string())
                && error.message.contains("nothing more was created"),
            "{}",
            error.message
        );
        assert_eq!(counts, [Some(0), Some(0)], "nothing was made in either");
    }

    /// The judged folder, still the same one, made writable by others
    /// between the judgement and its open: it is judged again on the open
    /// folder and refused, with nothing made in it.
    #[test]
    fn a_judged_folder_opened_others_can_write_is_refused() {
        let (base, judged, layout) = judged_base("lock-judged-opened");
        let mut widened = false;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::BeforeCreate && !widened {
                widened = true;
                fs::set_permissions(&judged, fs::Permissions::from_mode(0o777)).unwrap();
            }
        })
        .map(drop);
        let inside = fs::read_dir(&judged).map(|entries| entries.count()).ok();
        let _ = fs::remove_dir_all(&base);
        let error = result.unwrap_err();
        assert!(widened);
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("not sticky"), "{}", error.message);
        assert_eq!(inside, Some(0), "nothing was made in it");
    }

    /// The judged folder made writable by others while the folders below it
    /// are made: it is judged once more on the open folder after the last
    /// level, and the lock is refused before any lock file is made.
    #[test]
    fn a_judged_folder_others_can_write_after_the_levels_are_made_is_refused() {
        let (base, judged, layout) = judged_base("lock-judged-after");
        let mut widened = false;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::LevelMade && !widened {
                widened = true;
                fs::set_permissions(&judged, fs::Permissions::from_mode(0o777)).unwrap();
            }
        })
        .map(drop);
        let lock_made = fs::symlink_metadata(layout.lifecycle_lock()).is_ok();
        let _ = fs::remove_dir_all(&base);
        let error = result.unwrap_err();
        assert!(widened);
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("not sticky"), "{}", error.message);
        assert!(!lock_made, "no lock file was made");
    }

    /// The judged folder is this user's own and only its group can also write
    /// it (Fedora's umask 002): accepted.
    #[test]
    fn a_judged_folder_only_its_group_can_also_write_is_accepted() {
        let base = layout("lock-group-judged")
            .root
            .parent()
            .unwrap()
            .to_path_buf();
        let shared = base.join("state");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).unwrap();
        let layout = Layout::new(shared.join("orcel"));
        let result = LifecycleLock::acquire(&layout, LONG).map(drop);
        let mode = fs::symlink_metadata(&layout.root).map(|made| made.mode() & 0o777);
        let _ = fs::remove_dir_all(&base);
        result.unwrap();
        assert_eq!(mode.unwrap(), 0o700);
    }

    /// The mode is fixed before the lock is tried: a try that finds the lock
    /// held has already made the file private.
    #[test]
    fn a_wide_lock_file_is_made_private_before_the_lock_is_tried() {
        let layout = layout("lock-order");
        let path = layout.lifecycle_lock();
        let lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert_busy(elsewhere(&layout, SHORT));
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);
        drop(lock);
    }

    /// A root that cannot be written, and has no lock file, is not repaired.
    #[test]
    fn a_root_that_cannot_be_written_fails_and_is_left_alone() {
        // Root writes anywhere, so this says nothing for it.
        if orcel_platform::session::effective_uid().unwrap() == 0 {
            return;
        }
        let layout = layout("lock-0500");
        fs::create_dir(&layout.root).unwrap();
        let set = |mode| {
            fs::set_permissions(&layout.root, fs::Permissions::from_mode(mode)).unwrap();
        };
        set(0o500);
        let error = LifecycleLock::acquire(&layout, LONG).err().unwrap();
        assert_eq!(error.kind, Kind::Io, "{}", error.message);
        let mode = fs::symlink_metadata(&layout.root).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o500);
        set(0o700);
        LifecycleLock::acquire(&layout, SHORT).unwrap();
    }

    #[test]
    fn another_users_lock_file_is_refused() {
        let layout = layout("lock-foreign");
        let _lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
        let metadata = fs::symlink_metadata(layout.lifecycle_lock()).unwrap();
        check(&metadata, metadata.uid()).unwrap();
        assert!(check(&metadata, metadata.uid() + 1).is_err());
    }

    #[test]
    fn a_linked_root_is_refused_and_never_followed() {
        let layout = layout("lock-root");
        let target = layout.root.with_file_name("target");
        fs::create_dir(&target).unwrap();
        symlink(&target, &layout.root).unwrap();
        let error = LifecycleLock::acquire(&layout, SHORT).err().unwrap();
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }

    fn uid() -> u32 {
        orcel_platform::session::effective_uid().unwrap()
    }

    /// A command that locked a file which is no longer the one under the name
    /// starts over, and holds the one that is.
    #[test]
    fn a_file_that_was_replaced_is_tried_again() {
        for remove_only in [true, false] {
            let layout = layout("lock-replaced");
            let path = layout.lifecycle_lock();
            let mut locked = 0;
            let lock = LifecycleLock::acquire_as(&layout, LONG, uid(), &mut |step| {
                if step != Step::Locked {
                    return;
                }
                locked += 1;
                if locked == 1 {
                    // The try still has it open, so its number stays in use.
                    fs::remove_file(&path).unwrap();
                    if !remove_only {
                        fs::write(&path, b"").unwrap();
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                    }
                }
            })
            .unwrap();
            assert_eq!(locked, 2);
            let held = lock._held.file.metadata().unwrap().ino();
            assert_eq!(held, fs::symlink_metadata(&path).unwrap().ino());
            assert_busy(elsewhere(&layout, SHORT));
            drop(lock);
            elsewhere(&layout, SHORT).unwrap();
        }
    }

    /// Something that keeps changing is not another command that runs.
    #[test]
    fn what_keeps_changing_is_named_and_is_not_called_busy() {
        let layout = layout("lock-changing");
        let path = layout.lifecycle_lock();
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::Locked {
                fs::remove_file(&path).unwrap();
            }
        });
        let error = result.err().unwrap();
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(
            error.message.contains("removed or replaced"),
            "{}",
            error.message
        );

        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::BeforeOpen {
                fs::remove_dir_all(&layout.root).unwrap();
            }
        });
        let error = result.err().unwrap();
        assert_eq!(error.kind, Kind::State, "{}", error.message);
        assert!(error.message.contains("went away"), "{}", error.message);

        // The last reason counts: after a change, a command that holds it.
        let mut other = None;
        let result = LifecycleLock::acquire_as(&layout, SHORT, uid(), &mut |step| {
            if step == Step::Locked && other.is_none() {
                fs::remove_file(&path).unwrap();
                let taken = try_acquire(&layout.root, &path, uid(), &mut |_| {}).unwrap();
                assert!(matches!(taken, Try::Got(_)));
                other = Some(taken);
            }
        });
        assert_busy(result.map(|_| ()));
        drop(other);
    }

    /// A process that forked and has not called `exec` yet has a copy of the
    /// descriptor; a normal release does not wait for it.
    #[test]
    fn a_release_counts_while_a_copy_of_the_descriptor_is_open() {
        let layout = layout("lock-copy");
        let lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
        let copy = lock._held.file.try_clone().unwrap();
        assert_busy(elsewhere(&layout, SHORT));
        drop(lock);
        elsewhere(&layout, SHORT).unwrap();
        drop(copy);
    }

    /// Uninstall, with and without the data, while a command holds the lock
    /// (it is the uninstall itself): the file stays, and stays the lock.
    #[test]
    fn uninstall_and_purge_never_remove_the_held_lock() {
        use crate::install::{InstallOptions, Installer, UninstallOptions};
        for purge_data in [false, true] {
            let layout = layout("lock-purge");
            let platform = FakePlatform::default();
            let installer = Installer::new(layout.clone(), &platform);
            let path = layout.lifecycle_lock();
            let lock = LifecycleLock::acquire(&layout, SHORT).unwrap();
            installer
                .install(
                    &release_dir("0.2.0"),
                    &InstallOptions {
                        node: Some(PathBuf::from("/fake/node")),
                        add_to_path: false,
                    },
                )
                .unwrap();
            let before = fs::symlink_metadata(&path).unwrap().ino();
            let report = installer
                .uninstall(&UninstallOptions { purge_data })
                .unwrap();
            assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), before);
            assert!(report.residual.is_empty(), "{:?}", report.residual);
            assert!(report.retained.contains(&path), "{:?}", report.retained);
            assert!(!report.purged.contains(&path), "{:?}", report.purged);
            assert_busy(elsewhere(&layout, SHORT));
            if purge_data {
                let left: Vec<PathBuf> = fs::read_dir(&layout.root)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .collect();
                assert_eq!(left, std::slice::from_ref(&path), "only the lock is left");
                // What isn't Orcel's is still reported.
                let other = layout.root.join("somebody-elses.txt");
                fs::write(&other, b"keep").unwrap();
                let report = installer
                    .uninstall(&UninstallOptions { purge_data })
                    .unwrap();
                assert!(report.residual.contains(&other), "{:?}", report.residual);
                assert!(report.residual.contains(&layout.root));
                assert!(!report.residual.contains(&path));
            }
            drop(lock);
            elsewhere(&layout, SHORT).unwrap();
        }
    }
}
