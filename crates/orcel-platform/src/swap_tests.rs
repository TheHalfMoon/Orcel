//! Tests of `swap` (`cargo test -p orcel-platform swap`).

use super::*;
use crate::deadline::{given_up, waited_too_long};

/// A directory with the file `name` ("one").
struct Dir {
    dir: PathBuf,
}

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "orcel-platform-swap-{label}-{}",
            crate::files::unique_token()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("name"), b"one").expect("name");
        Self { dir }
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn place(&self) -> Place {
        Place::hold(&self.at("name")).expect("place")
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(&self.dir)
            .expect("dir")
            .map(|entry| entry.expect("entry").file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.at(name)).expect(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.at(name), bytes).expect(name);
    }

    /// Moves what is at `name` away and puts another file there.
    fn take(&self, name: &str) {
        let away = self.at(&format!("{name}-away"));
        std::fs::rename(self.at(name), away).expect("away");
        self.write(name, b"taken");
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn old(place: &Place) -> File {
    place.open().expect("open").expect("a file")
}

/// What a filesystem without hard links answers.
fn no_hard_links(_: &File, _: &Path, _: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let code = libc::ENOTSUP;
    #[cfg(not(unix))]
    let code = 1;
    Err(io::Error::from_raw_os_error(code))
}

fn keep_copy(place: &Place, file: &File, to: &Path) -> io::Result<Kept> {
    place.keep_with(file, to, no_hard_links, File::sync_all, sync_parent_dir)
}

type Keep = fn(&Place, &File, &Path) -> io::Result<Kept>;

/// Lets go of the lock that keeps others from writing to a copied file, as
/// nothing but a test does, so that a change can reach it.
fn let_go(kept: &Kept) {
    #[cfg(windows)]
    if let Some(file) = kept
        .locked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
    {
        super::win::unlock(&file).expect("unlocked");
    }
    #[cfg(not(windows))]
    let _ = kept;
}

/// Both ways to keep a file: a hard link, and the copy a filesystem without
/// hard links gets.
const KEEPERS: [Keep; 2] = [Place::keep, keep_copy];

#[test]
fn a_file_is_kept_whole_and_where_it_is() {
    for (index, keep) in KEEPERS.iter().enumerate() {
        let dir = Dir::new("keep");
        let place = dir.place();
        let file = old(&place);
        io::copy(&mut &file, &mut io::sink()).expect("read to its end");
        let kept = keep(&place, &file, &dir.at("kept")).expect("keep");
        assert_eq!(kept.linked.is_none(), index == 1);
        assert_eq!(dir.read("name"), b"one");
        assert_eq!(dir.read("kept"), b"one");
        assert_eq!(dir.names(), ["kept", "name"]);
        #[cfg(unix)]
        if index == 1 {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.at("kept"))
                .expect("meta")
                .permissions();
            assert_eq!(mode.mode() & 0o777, 0o600);
        }
        // Where the file is still in place, a link can be taken away.
        kept.remove_spare();
        assert_eq!(dir.at("kept").exists(), index == 1);
        assert_eq!(dir.read("name"), b"one");
        // Where it is replaced or gone, the kept one stays.
        let kept = keep(&place, &file, &dir.at("only")).expect("keep");
        dir.write("new", b"new");
        std::fs::rename(dir.at("new"), dir.at("name")).expect("replaced");
        kept.remove_spare();
        assert_eq!(dir.read("only"), b"one");
        let file = old(&place);
        let kept = keep(&place, &file, &dir.at("gone")).expect("keep");
        std::fs::remove_file(dir.at("name")).expect("gone");
        kept.remove_spare();
        assert_eq!(dir.read("gone"), b"new");
        // Another file that took the kept name is not deleted.
        dir.write("name", b"two");
        let file = old(&place);
        let mut kept = keep(&place, &file, &dir.at("swapped")).expect("keep");
        // A copy is held open until it is dropped; let it go so that
        // another file can take its name.
        kept.copy = None;
        dir.take("swapped");
        kept.remove_spare();
        assert_eq!(dir.read("swapped"), b"taken");
    }
}

#[test]
fn keeping_a_file_never_replaces_or_follows_what_is_there() {
    for (index, keep) in KEEPERS.iter().enumerate() {
        let dir = Dir::new("keep-taken");
        let place = dir.place();
        let file = old(&place);
        dir.write("to", b"kept");
        std::fs::create_dir(dir.at("folder")).expect("folder");
        let mut targets = vec!["to"];
        // A directory refuses a copy with another error on Windows.
        if index == 0 || cfg!(unix) {
            targets.push("folder");
        }
        #[cfg(unix)]
        for (name, leads_to) in [("link", "to"), ("dangling", "nowhere")] {
            std::os::unix::fs::symlink(dir.at(leads_to), dir.at(name)).expect("link");
            targets.push(name);
        }
        for target in targets {
            let error = keep(&place, &file, &dir.at(target)).expect_err("taken");
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "keep {index}");
        }
        assert_eq!(dir.read("to"), b"kept");
        assert!(!dir.at("nowhere").exists());
        assert_eq!(dir.read("name"), b"one");
    }
}

/// Only a filesystem that has no hard links leads to a copy; any other
/// failure to link keeps nothing.
#[test]
fn only_unsupported_hard_links_lead_to_a_copy() {
    let dir = Dir::new("keep-link-error");
    let place = dir.place();
    let file = old(&place);
    // Access denied, not found, disk full, too many links, I/O error.
    #[cfg(windows)]
    let others = [5, 2, 112, 1142, 1117];
    #[cfg(unix)]
    let others = [
        libc::EACCES,
        libc::ENOENT,
        libc::ENOSPC,
        libc::EMLINK,
        libc::EIO,
    ];
    let others = others.map(io::Error::from_raw_os_error);
    let unnumbered = [io::ErrorKind::Unsupported, io::ErrorKind::Other].map(io::Error::from);
    for error in others.into_iter().chain(unnumbered) {
        let expected = error.to_string();
        let failed = place
            .keep_with(
                &file,
                &dir.at("to"),
                |_, _, _| Err(error),
                File::sync_all,
                |_| Ok(()),
            )
            .expect_err("the error");
        assert_eq!(failed.to_string(), expected);
        assert_eq!(dir.names(), ["name"], "{expected}");
    }
    #[cfg(windows)]
    let unsupported = [1, 50];
    #[cfg(target_os = "linux")]
    let unsupported = [libc::EPERM, libc::ENOTSUP, libc::ENOSYS];
    #[cfg(all(unix, not(target_os = "linux")))]
    let unsupported = [libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS];
    for (index, code) in unsupported.into_iter().enumerate() {
        let name = format!("copy-{index}");
        let no_link = |_: &File, _: &Path, _: &Path| Err(io::Error::from_raw_os_error(code));
        let kept = place
            .keep_with(&file, &dir.at(&name), no_link, File::sync_all, |_| Ok(()))
            .expect("a copy");
        assert!(kept.linked.is_none());
        assert_eq!(dir.read(&name), b"one", "{code}");
    }
}

/// Another file that took the checked file's place is neither kept under the
/// name nor copied.
#[test]
fn a_file_that_took_the_place_is_never_kept_or_copied() {
    for (index, keep) in KEEPERS.iter().enumerate() {
        let dir = Dir::new("keep-swapped");
        let place = dir.place();
        let file = old(&place);
        dir.take("name");
        match keep(&place, &file, &dir.at("to")) {
            Ok(_) => assert_eq!(dir.read("to"), b"one", "keep {index}"),
            Err(_) => assert!(!dir.at("to").exists(), "keep {index}"),
        }
        // Linking by name, as Unix does, is found out.
        let by_name = |_: &File, from: &Path, to: &Path| std::fs::hard_link(from, to);
        place
            .keep_with(&file, &dir.at("to-2"), by_name, File::sync_all, |_| Ok(()))
            .expect_err("another file");
        assert!(!dir.at("to-2").exists());
        assert_eq!(dir.read("name"), b"taken");
    }
}

/// A copy or a new file is made where the lock is, not in a directory that
/// took the place of that one.
#[cfg(windows)]
#[test]
fn nothing_is_made_in_or_opened_from_another_directory() {
    let dir = Dir::new("directory");
    let place = dir.place();
    let other = Dir::new("directory-other");
    let file = old(&place);
    assert!(keep_copy(&place, &file, &other.at("to")).is_err());
    assert!(place.stage(&other.at("to")).is_err());
    assert!(place
        .contains(&File::open(other.at("name")).expect("open"))
        .is_err());
    place.contains(&file).expect("the same directory");
    let mut elsewhere = place;
    elsewhere.path = other.at("name");
    assert!(elsewhere.open().is_err());
    assert_eq!(other.names(), ["name"]);
    // And while it is held, nothing open in it, the directory, and what it is
    // in, keep their names.
    drop(file);
    assert!(std::fs::rename(&dir.dir, dir.dir.with_extension("moved")).is_err());
    let inner = dir.at("inner");
    std::fs::create_dir(&inner).expect("inner");
    let place = Place::hold(&inner.join("name")).expect("place");
    drop(elsewhere);
    assert!(std::fs::rename(&dir.dir, dir.dir.with_extension("moved")).is_err());
    assert!(std::fs::remove_dir(&inner).is_err());
    drop(place);
    std::fs::remove_dir(&inner).expect("no longer held");
}

/// The lock must have been opened at its very path.
#[cfg(windows)]
#[test]
fn a_place_behind_a_junction_is_refused() {
    let dir = Dir::new("junction");
    let link = dir.dir.with_extension("link");
    junction(&dir.dir, &link);
    let error = Place::hold(&link.join("name")).expect_err("a junction");
    assert!(
        error.to_string().contains("link or not a folder"),
        "{error}"
    );
    // Also further up.
    std::fs::create_dir(dir.at("inner")).expect("inner");
    let error = Place::hold(&link.join("inner").join("name")).expect_err("a junction");
    assert!(error.to_string().contains("real path"), "{error}");
    let _ = std::fs::remove_dir(link);
    // The way a path is written makes no difference.
    let odd = PathBuf::from(dir.at("name").to_string_lossy().to_uppercase());
    Place::hold(&odd).expect("another case");
    Place::hold(&dir.at(".").join("name")).expect("not normalized");
}

/// A name that Windows takes for a stream, a device or another name is none
/// of a file to replace.
#[cfg(windows)]
#[test]
fn only_a_plain_name_is_held() {
    let dir = Dir::new("plain");
    for name in [
        "name:stream",
        "name::$DATA",
        "name.",
        "name ",
        "na?me",
        "na\u{1}me",
        "..",
        "NUL",
    ] {
        let error = Place::hold(&dir.at(name)).expect_err(name);
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}: {error}");
    }
    // Neither where the path is taken as it is.
    let mut verbatim = std::ffi::OsString::from(r"\\?\");
    verbatim.push(dir.at("name."));
    for path in [Path::new(&verbatim), Path::new(r"\\.\pipe\name")] {
        let error = Place::hold(path).expect_err("not plain");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    }
    assert_eq!(dir.names(), ["name"]);
}

/// A longer path than there is room for is an error, not a piece of memory.
#[cfg(windows)]
#[test]
fn a_path_that_does_not_fit_is_an_error() {
    assert!(win::filled(vec![7; 4], 4).is_err());
    assert!(win::filled(vec![7; 4], 5).is_err());
    assert_eq!(win::filled(vec![7; 4], 3).expect("fits"), [7; 3]);
}

/// A file with a reparse point that is no link is not opened: its own bytes
/// need not be the file's.
#[cfg(windows)]
#[test]
fn a_reparse_point_that_is_no_link_is_refused() {
    use std::os::windows::io::AsRawHandle as _;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::IO::DeviceIoControl;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    let dir = Dir::new("reparse");
    let place = dir.place();
    let file = OpenOptions::new()
        .write(true)
        .open(dir.at("name"))
        .expect("open");
    // A REPARSE_GUID_DATA_BUFFER of a tag nobody owns: tag, length, reserved,
    // GUID, four bytes of data.
    let mut buffer = Vec::new();
    buffer.extend_from_slice(&0x0000_7ABC_u32.to_le_bytes());
    buffer.extend_from_slice(&4_u32.to_le_bytes());
    buffer.extend_from_slice(&[0x5A; 16]);
    buffer.extend_from_slice(b"data");
    let mut returned = 0;
    // SAFETY: the handle is open for the call, and `buffer` holds as many
    // bytes as are named.
    unsafe {
        DeviceIoControl(
            HANDLE(file.as_raw_handle()),
            FSCTL_SET_REPARSE_POINT,
            Some(buffer.as_ptr().cast()),
            buffer.len() as u32,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
    .expect("a reparse point");
    drop(file);
    assert!(std::fs::symlink_metadata(dir.at("name"))
        .expect("there")
        .is_file());
    let error = place.open().expect_err("a reparse point");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("reparse point"), "{error}");
}

/// The lock, too, is opened itself, and is a regular file.
#[test]
fn only_a_regular_file_is_opened_as_itself() {
    let dir = Dir::new("itself");
    let open = |name: &str| {
        let mut options = OpenOptions::new();
        open_itself(options.read(true).append(true).create(true), &dir.at(name))
    };
    open("name").expect("a file");
    open("new").expect("a new file");
    std::fs::create_dir(dir.at("folder")).expect("folder");
    assert!(open("folder").is_err());
    #[cfg(unix)]
    for target in ["name", "nowhere"] {
        let link = format!("link-to-{target}");
        std::os::unix::fs::symlink(dir.at(target), dir.at(&link)).expect("link");
        assert!(open(&link).is_err());
        assert!(!dir.at("nowhere").exists());
    }
    #[cfg(windows)]
    for target in ["folder", "nowhere"] {
        let link = format!("link-to-{target}");
        junction(&dir.at(target), &dir.at(&link));
        assert!(open(&link).is_err());
        assert!(!dir.at("nowhere").exists());
    }
}

/// A copy is of the file that is replaced: one that changed since is not.
#[test]
fn a_file_that_changed_since_it_was_copied_is_not_replaced() {
    let dir = Dir::new("swap-copied");
    let place = dir.place();
    for (round, changes) in [true, false].into_iter().enumerate() {
        let file = old(&place);
        let kept = keep_copy(&place, &file, &dir.at(&format!("kept-{round}"))).expect("keep");
        // So that the file can be changed at all.
        let_go(&kept);
        let staged = staged(&dir, &place);
        if changes {
            let modified = file.metadata().expect("meta").modified().expect("modified");
            dir.write("name", b"two");
            let now = OpenOptions::new()
                .write(true)
                .open(dir.at("name"))
                .expect("open");
            now.set_modified(modified + std::time::Duration::from_secs(9))
                .expect("modified");
            let error = place
                .swap(&staged, Some((file, &kept)))
                .expect_err("changed");
            assert!(!error.landed);
            assert!(error.error.to_string().contains("after it was copied"));
            assert_eq!(dir.read("name"), b"two");
            staged.discard();
        } else {
            place.swap(&staged, Some((file, &kept))).expect("swap");
            assert_eq!(dir.read("name"), b"new");
            assert_eq!(dir.read("kept-1"), b"two");
        }
    }
}

/// A link is never opened, whether it leads anywhere or not, nor is a
/// directory; only a missing file is none.
#[test]
fn only_a_regular_file_is_opened() {
    let dir = Dir::new("open");
    let at = |name: &str| {
        let mut place = dir.place();
        place.path = dir.at(name);
        place
    };
    assert!(at("missing").open().expect("none").is_none());
    std::fs::create_dir(dir.at("folder")).expect("folder");
    let mut refused = vec!["folder".to_owned()];
    for target in ["name", "nowhere"] {
        let link = format!("link-to-{target}");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.at(target), dir.at(&link)).expect("link");
        // Without the privilege to make one there is nothing to test.
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file(dir.at(target), dir.at(&link)).is_err() {
            continue;
        }
        refused.push(link);
    }
    // Windows lets everyone make a junction. One that leads nowhere is there
    // all the same.
    #[cfg(windows)]
    for target in ["folder", "nowhere"] {
        let link = format!("junction-to-{target}");
        junction(&dir.at(target), &dir.at(&link));
        refused.push(link);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let pipe = dir.at("pipe");
        let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).expect("name");
        // SAFETY: the path is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        refused.push("pipe".to_owned());
        // A path that cannot be inspected is not a missing file.
        assert!(at("name/chain").open().is_err());
    }
    for name in refused {
        let error = at(&name).open().expect_err(&name);
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}: {error}");
        assert!(error.to_string().contains("not a regular file"), "{error}");
    }
}

/// Nor when it takes the place of a regular file in the last moment.
#[test]
fn a_link_that_takes_the_place_is_not_followed() {
    let dir = Dir::new("open-late");
    dir.write("secret", b"secret");
    let opened = dir.place().open_with(|| {
        std::fs::rename(dir.at("name"), dir.at("away")).expect("away");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.at("secret"), dir.at("name")).expect("link");
        // Without the privilege to make one, a junction has to do.
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file(dir.at("secret"), dir.at("name")).is_err() {
            junction(&dir.dir, &dir.at("name"));
        }
    });
    assert!(opened.is_err());
    #[cfg(unix)]
    {
        std::fs::remove_file(dir.at("name")).expect("link");
        dir.write("name", b"one");
        let opened = dir.place().open_with(|| {
            use std::os::unix::ffi::OsStrExt as _;
            std::fs::remove_file(dir.at("name")).expect("gone");
            let name = std::ffi::CString::new(dir.at("name").as_os_str().as_bytes()).expect("name");
            // SAFETY: the path is NUL-terminated and outlives the call.
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        });
        let error = opened.expect_err("a pipe, without waiting for it");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[cfg(windows)]
fn junction(target: &Path, link: &Path) {
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .args([link, target])
        .stdout(std::process::Stdio::null())
        .status()
        .expect("mklink");
    assert!(status.success());
    assert!(std::fs::symlink_metadata(link).is_ok());
}

/// Why a read-only file is not kept, and what to do about it.
#[cfg(windows)]
#[test]
fn a_read_only_file_is_refused_with_its_remedy() {
    let dir = Dir::new("read-only");
    let place = dir.place();
    let writable = std::fs::metadata(dir.at("name"))
        .expect("meta")
        .permissions();
    let mut permissions = writable.clone();
    permissions.set_readonly(true);
    std::fs::set_permissions(dir.at("name"), permissions).expect("read-only");
    let error = place.open().expect_err("read-only");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    for part in ["flush it to disk", "clear its read-only attribute"] {
        assert!(error.to_string().contains(part), "{error}");
    }
    std::fs::set_permissions(dir.at("name"), writable).expect("writable");
    old(&place);
    // Another cause gets no such advice.
    let icacls = |args: &[&str]| {
        std::process::Command::new("icacls")
            .arg(dir.at("name"))
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    };
    /// Takes the deny rule away again, also when an assertion fails.
    struct Undeny<F: Fn(&[&str]) -> bool>(F);
    impl<F: Fn(&[&str]) -> bool> Drop for Undeny<F> {
        fn drop(&mut self) {
            (self.0)(&["/remove:d", "*S-1-1-0"]);
        }
    }
    assert!(icacls(&["/deny", "*S-1-1-0:(WD)"]));
    let _undeny = Undeny(icacls);
    let error = place.open().expect_err("denied");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!error.to_string().contains("attribute"), "{error}");
    assert!(error.to_string().contains("permissions"), "{error}");
}

/// A kept file's bytes are on disk before its new name is.
#[test]
fn a_kept_file_is_flushed_before_its_name() {
    let dir = Dir::new("order");
    let place = dir.place();
    let file = old(&place);
    let to = dir.at("to");
    let steps = std::cell::RefCell::new(Vec::new());
    let keep = |flushes: bool, syncs: bool| {
        steps.take();
        let done = |step, ok: bool| {
            steps.borrow_mut().push(step);
            assert!(to.exists(), "{step} comes after the link");
            if ok {
                Ok(())
            } else {
                Err(io::Error::other(step))
            }
        };
        place.keep_with(
            &file,
            &to,
            |file: &File, from: &Path, to: &Path| place.hard_link(file, from, to),
            |_| done("flush", flushes),
            |synced| {
                assert_eq!(synced, to);
                done("sync", syncs)
            },
        )
    };
    for (flushes, syncs, failed) in [(false, true, "flush"), (true, false, "sync")] {
        let error = keep(flushes, syncs).expect_err("injected");
        assert_eq!(error.to_string(), failed);
        assert!(std::fs::symlink_metadata(&to).is_err(), "{failed}");
    }
    keep(true, true).expect("kept").remove_spare();
    assert_eq!(steps.take(), ["flush", "sync"]);
}

/// A copy of a file that grew or shrank meanwhile is not the file.
#[test]
fn a_copy_of_a_file_that_changed_meanwhile_is_removed() {
    let dir = Dir::new("changed");
    let place = dir.place();
    for now in ["one and more", "o"] {
        dir.write("name", b"one");
        let file = old(&place);
        let error = place
            .copy(&file, &dir.at("to"), || dir.write("name", now.as_bytes()))
            .expect_err("changed");
        assert!(error.to_string().contains("changed"), "{error}");
        assert!(!dir.at("to").exists(), "{now}");
        let (_, copy) = place
            .copy(&file, &dir.at("to"), || {})
            .expect("the next try");
        drop(copy);
        assert_eq!(dir.read("to"), now.as_bytes());
        std::fs::remove_file(dir.at("to")).expect("to");
    }
}

fn staged(dir: &Dir, place: &Place) -> Staged {
    let mut staged = place.stage(&dir.at("staged")).expect("stage");
    staged.write(b"new").expect("write");
    staged
}

#[test]
fn a_swap_replaces_the_old_file_also_while_it_is_open() {
    for open in [false, true] {
        let dir = Dir::new("swap");
        let place = dir.place();
        let reader = open.then(|| File::open(dir.at("name")).expect("reader"));
        let staged = staged(&dir, &place);
        assert_eq!(dir.read("staged"), b"new");
        let file = old(&place);
        let kept = place.keep(&file, &dir.at("kept")).expect("keep");
        place.swap(&staged, Some((file, &kept))).expect("swap");
        assert_eq!(dir.read("name"), b"new");
        assert_eq!(dir.read("kept"), b"one");
        assert_eq!(dir.names(), ["kept", "name"]);
        if let Some(mut reader) = reader {
            use std::io::Read as _;
            let mut read = Vec::new();
            reader.read_to_end(&mut read).expect("read on");
            assert_eq!(read, b"one");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.at("name"))
                .expect("meta")
                .permissions();
            assert_eq!(mode.mode() & 0o777, 0o600);
        }
    }
}

#[test]
fn a_swap_without_an_old_file_replaces_nothing() {
    let dir = Dir::new("swap-fresh");
    let place = dir.place();
    let new = staged(&dir, &place);
    let error = place.swap(&new, None).expect_err("taken");
    assert!(!error.landed);
    assert_eq!(error.error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(dir.read("name"), b"one");
    std::fs::remove_file(dir.at("name")).expect("gone");
    place.swap(&new, None).expect("swap");
    assert_eq!(dir.read("name"), b"new");
    assert_eq!(dir.names(), ["name"]);
}

/// The file that is replaced is the one that was kept.
#[test]
fn a_swap_replaces_no_other_file() {
    let dir = Dir::new("swap-other");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let staged = staged(&dir, &place);
    dir.take("name");
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("another file");
    assert!(!error.landed);
    assert_eq!(dir.read("name"), b"taken");
    staged.discard();
    assert_eq!(dir.names(), ["kept", "name", "name-away"]);
}

/// What took the staged name is not put in place, and not deleted. (On
/// Windows nothing can take it: see the test below.)
#[cfg(not(windows))]
#[test]
fn a_swap_puts_no_other_file_in_place() {
    let dir = Dir::new("swap-staged");
    let place = dir.place();
    let new = staged(&dir, &place);
    dir.take("staged");
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    match place.swap(&new, Some((file, &kept))) {
        Ok(()) => assert_eq!(dir.read("name"), b"new"),
        Err(error) => {
            assert!(!error.landed);
            assert_eq!(dir.read("name"), b"one");
        }
    }
    assert_eq!(dir.read("staged"), b"taken");
    let dir = Dir::new("discard-staged");
    let place = dir.place();
    let new = staged(&dir, &place);
    dir.take("staged");
    new.discard();
    assert_eq!(dir.read("staged"), b"taken");
}

/// On Windows nothing can take the staged file's name from it, and the swap
/// puts it in place.
#[cfg(windows)]
#[test]
fn a_staged_name_cannot_be_taken() {
    let dir = Dir::new("swap-staged");
    let place = dir.place();
    let new = staged(&dir, &place);
    assert!(std::fs::rename(dir.at("staged"), dir.at("staged-away")).is_err());
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    place.swap(&new, Some((file, &kept))).expect("swap");
    assert_eq!(dir.read("name"), b"new");
    assert_eq!(dir.names(), ["kept", "name"]);
    let dir = Dir::new("discard-staged");
    let place = dir.place();
    let new = staged(&dir, &place);
    assert!(std::fs::rename(dir.at("staged"), dir.at("staged-away")).is_err());
    new.discard();
    assert_eq!(dir.names(), ["name"]);
}

/// What took the place right after the rename is not taken for the new file.
/// (On Windows nothing can take it while the staged handle is open.)
#[cfg(not(windows))]
#[test]
fn a_swap_is_checked_once_it_is_made() {
    let dir = Dir::new("swap-landed");
    let place = dir.place();
    let staged = staged(&dir, &place);
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let error = place
        .swap_with(&staged, Some((file, &kept)), || dir.take("name"))
        .expect_err("another file");
    assert!(error.landed);
    assert_eq!(dir.read("name"), b"taken");
}

/// On Windows the new file's name cannot be taken right after the rename.
#[cfg(windows)]
#[test]
fn a_swapped_file_keeps_its_name_while_it_is_held() {
    let dir = Dir::new("swap-landed");
    let place = dir.place();
    let staged = staged(&dir, &place);
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let taken = std::cell::Cell::new(None);
    place
        .swap_with(&staged, Some((file, &kept)), || {
            taken.set(Some(
                std::fs::rename(dir.at("name"), dir.at("name-away")).is_ok(),
            ));
        })
        .expect("swap");
    assert_eq!(taken.get(), Some(false));
    assert_eq!(dir.read("name"), b"new");
}

/// The handle-based calls on Windows take names longer than MAX_PATH, and
/// stay in the file's directory whatever the current one is.
#[cfg(windows)]
#[test]
fn a_long_path_is_kept_and_swapped() {
    let top = Dir::new("long");
    let mut deep = top.dir.clone();
    while deep.as_os_str().len() < 300 {
        deep.push("d".repeat(50));
    }
    std::fs::create_dir_all(&deep).expect("deep");
    let dir = Dir { dir: deep };
    dir.write("name", b"one");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let staged = staged(&dir, &place);
    place.swap(&staged, Some((file, &kept))).expect("swap");
    kept.remove_spare();
    assert_eq!(dir.read("name"), b"new");
    assert_eq!(dir.read("kept"), b"one");
    assert_eq!(dir.names(), ["kept", "name"]);
}

/// The plain rename, which a filesystem without POSIX renames gets.
#[cfg(windows)]
#[test]
fn the_plain_rename_replaces_only_when_told() {
    use windows::Wdk::Storage::FileSystem::FileRenameInformation;
    let dir = Dir::new("plain");
    let place = dir.place();
    let new = staged(&dir, &place);
    let rename = |flag| {
        super::win::set_name(
            &new.file,
            None,
            FileRenameInformation,
            flag,
            &dir.at("name"),
        )
    };
    let taken = rename(0).expect_err("taken");
    assert_eq!(taken.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(dir.read("name"), b"one");
    rename(1).expect("replaced");
    assert_eq!(dir.read("name"), b"new");
}

/// While files are kept, staged and swapped, the held folder and every
/// folder above it stay where they are, also against another thread that
/// keeps trying to move them.
#[cfg(windows)]
#[test]
fn the_held_folder_and_those_above_it_stay_during_swaps() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    let top = Dir::new("hold-above");
    let a = top.at("a");
    let b = a.join("b");
    std::fs::create_dir_all(&b).expect("b");
    std::fs::write(b.join("name"), b"one").expect("name");
    let place = Place::hold(&b.join("name")).expect("place");
    let file = place.open().expect("open").expect("file");
    let kept = place.keep(&file, &b.join("kept")).expect("keep");
    let mut staged = place.stage(&b.join("staged")).expect("stage");
    staged.write(b"new").expect("write");
    for (what, from) in [("b", &b), ("a", &a), ("top", &top.dir)] {
        let to = from.with_extension("moved");
        assert!(std::fs::rename(from, &to).is_err(), "renamed {what}");
        assert!(std::fs::remove_dir(from).is_err(), "deleted {what}");
    }
    let stop = Arc::new(AtomicBool::new(false));
    let moved = Arc::new(AtomicUsize::new(0));
    let racer = {
        let (stop, moved, a, b) = (stop.clone(), moved.clone(), a.clone(), b.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for from in [&b, &a] {
                    if std::fs::rename(from, from.with_extension("raced")).is_ok() {
                        moved.fetch_add(1, Ordering::Relaxed);
                        let _ = std::fs::rename(from.with_extension("raced"), from);
                    }
                }
            }
        })
    };
    place.swap(&staged, Some((file, &kept))).expect("swap");
    drop(staged);
    for round in 0..50 {
        let file = place.open().expect("open").expect("file");
        let kept = place
            .keep(&file, &b.join(format!("kept-{round}")))
            .expect("keep");
        let mut staged = place.stage(&b.join("staged")).expect("stage");
        staged.write(b"again").expect("write");
        place.swap(&staged, Some((file, &kept))).expect("swap");
        drop(staged);
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().expect("racer");
    assert_eq!(
        moved.load(Ordering::Relaxed),
        0,
        "a folder moved while held"
    );
    drop(place);
    std::fs::rename(&b, b.with_extension("moved")).expect("released");
}

/// Stream names and device paths are not held as a plain file, and a
/// device-like name that is held is an ordinary file in the folder.
#[cfg(windows)]
#[test]
fn stream_and_device_spellings_are_not_taken_for_a_plain_file() {
    let dir = Dir::new("device-names");
    for name in [
        "CON",
        "con",
        "PRN",
        "AUX",
        "COM1",
        "com9",
        "LPT1",
        "COM\u{b9}",
        "COM\u{b2}",
        "LPT\u{b3}",
        "CONIN$",
        "CONOUT$",
        "CON.jsonl",
        "nul.txt",
        "NUL ",
        "con.",
        "name:$DATA",
        "name::$DATA",
        "name:s:$DATA",
        "name:$I30:$INDEX_ALLOCATION",
    ] {
        if let Ok(place) = Place::hold(&dir.at(name)) {
            let _ = place.open();
        }
    }
    for path in [
        r"\\.\CON".to_owned(),
        r"\\.\pipe\x".to_owned(),
        r"\\?\GLOBALROOT\Device\Null".to_owned(),
        format!(r"\\.\{}", dir.at("name").display()),
    ] {
        assert!(Place::hold(Path::new(&path)).is_err(), "{path} was held");
    }
    assert_eq!(dir.names(), ["name"]);
    for name in ["name:$DATA", "name::$DATA", "NUL "] {
        assert!(Place::hold(&dir.at(name)).is_err(), "{name} was held");
    }
    // A device name that is held must be an ordinary file in the folder
    // (Windows 11 no longer maps a full path's last part to a device): put a
    // new file there and look for it.
    for name in [
        "CON",
        "AUX",
        "COM1",
        "COM\u{b9}",
        "CONIN$",
        "CONOUT$",
        "nul.txt",
    ] {
        let Ok(place) = Place::hold(&dir.at(name)) else {
            continue;
        };
        let mut staged = place.stage(&dir.at("staged")).expect("stage");
        staged.write(b"device?").expect("write");
        let swapped = place.swap(&staged, None);
        if swapped.is_ok() {
            assert!(
                dir.names().iter().any(|it| it == name),
                "{name}: not in the folder"
            );
            assert_eq!(dir.read(name), b"device?", "{name}");
        } else {
            staged.discard();
        }
    }
}

/// A GLOBALROOT spelling of the held folder is refused.
#[cfg(windows)]
#[test]
fn a_globalroot_spelling_of_the_folder_is_refused() {
    let dir = Dir::new("globalroot");
    let path = PathBuf::from(format!(r"\\?\GLOBALROOT\??\{}", dir.at("name").display()));
    assert!(Place::hold(&path).is_err(), "a GLOBALROOT path was held");
    assert_eq!(dir.names(), ["name"]);
}

/// A hard link at the place to a file in another folder is kept and replaced
/// in the held folder only; the other folder's name stays as it was.
#[cfg(windows)]
#[test]
fn a_hard_link_from_another_folder_is_kept_and_replaced_in_the_held_one() {
    let dir = Dir::new("linked-in");
    let other = Dir::new("linked-in-other");
    std::fs::remove_file(dir.at("name")).expect("name");
    std::fs::hard_link(other.at("name"), dir.at("name")).expect("hard link");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let mut staged = place.stage(&dir.at("staged")).expect("stage");
    staged.write(b"new").expect("write");
    place.swap(&staged, Some((file, &kept))).expect("swap");
    assert_eq!(dir.names(), ["kept", "name"]);
    assert_eq!(other.names(), ["name"]);
    assert_eq!(other.read("name"), b"one");
    assert_eq!(dir.read("kept"), b"one");
    assert_eq!(dir.read("name"), b"new");
}

/// A file is held and opened at its own name only: its short (8.3) name,
/// which leads to the same file, is refused, and so is a file opened at it.
/// Another letter case of the own name is the same name.
#[cfg(windows)]
#[test]
fn a_short_name_of_the_file_is_refused() {
    let dir = Dir::new("short-name");
    let long = dir.at("audit-chain.jsonl");
    std::fs::write(&long, b"one").expect("file");
    let short = short_path(&long);
    if short.file_name() == long.file_name() {
        // This volume makes no short names.
        return;
    }
    let error = Place::hold(&short).expect_err("a short name is held");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let opened = File::open(&short).expect("open at the short name");
    assert!(super::win::has_own_name(&opened, &short).is_err());
    assert!(super::win::has_own_name(&opened, &long).is_ok());
    let upper = dir.at("AUDIT-CHAIN.JSONL");
    let place = Place::hold(&upper).expect("another letter case");
    assert!(place.open().expect("open").is_some());
    assert_eq!(dir.names(), ["audit-chain.jsonl", "name"]);
    assert_eq!(dir.read("audit-chain.jsonl"), b"one");
}

/// The 8.3 spelling of `path` (as cmd's `%~s` gives it), or `path` itself.
#[cfg(windows)]
fn short_path(path: &Path) -> PathBuf {
    use std::os::windows::process::CommandExt as _;
    let out = std::process::Command::new("cmd")
        .raw_arg(format!(
            "/C for %I in (\"{}\") do @echo %~sI",
            path.display()
        ))
        .output()
        .expect("cmd");
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if text.is_empty() {
        path.to_path_buf()
    } else {
        PathBuf::from(text)
    }
}

/// A copy is compared by its bytes: a change of the same length whose last
/// write time is set back is not replaced.
#[test]
fn a_copy_is_compared_by_content_not_by_length_and_time() {
    let dir = Dir::new("copy-content");
    let place = dir.place();
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
    // So that the file can be changed at all.
    let_go(&kept);
    let staged = staged(&dir, &place);
    let modified = file.metadata().expect("meta").modified().expect("modified");
    {
        let writer = OpenOptions::new()
            .write(true)
            .open(dir.at("name"))
            .expect("writer");
        (&writer).write_all(b"ONE").expect("same length");
        writer.sync_all().expect("sync");
        writer.set_modified(modified).expect("time set back");
    }
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("changed");
    assert!(!error.landed);
    assert!(error.error.to_string().contains("after it was copied"));
    staged.discard();
    assert_eq!(dir.read("name"), b"ONE");
    assert_eq!(dir.read("kept"), b"one");
    assert_eq!(dir.names(), ["kept", "name"]);
}

/// A copy whose file is changed through a handle that stays open is not
/// replaced either.
#[test]
fn a_copy_changed_through_an_open_handle_is_not_replaced() {
    let dir = Dir::new("copy-open-writer");
    let place = dir.place();
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
    // So that the file can be changed at all.
    let_go(&kept);
    let staged = staged(&dir, &place);
    let writer = OpenOptions::new()
        .write(true)
        .open(dir.at("name"))
        .expect("writer");
    (&writer).write_all(b"0N3").expect("same length");
    let swapped = place.swap(&staged, Some((file, &kept)));
    drop(writer);
    assert!(!swapped.expect_err("changed").landed);
    staged.discard();
    assert_eq!(dir.read("name"), b"0N3");
    assert_eq!(dir.read("kept"), b"one");
}

/// The swap checks that the kept name still has the old file (or its copy):
/// when another file took that name, nothing is replaced.
#[test]
fn a_kept_name_that_another_file_took_stops_the_swap() {
    for keep in KEEPERS {
        let dir = Dir::new("kept-taken");
        let place = dir.place();
        let file = old(&place);
        let mut kept = keep(&place, &file, &dir.at("kept")).expect("keep");
        let staged = staged(&dir, &place);
        // A copy is held open until it is dropped; let it go so that
        // another file can take its name.
        kept.copy = None;
        dir.take("kept");
        let error = place
            .swap(&staged, Some((file, &kept)))
            .expect_err("kept name taken");
        assert!(!error.landed);
        assert!(error.error.to_string().contains("kept name"));
        staged.discard();
        assert_eq!(dir.read("name"), b"one");
        assert_eq!(dir.read("kept"), b"taken");
        assert_eq!(dir.read("kept-away"), b"one");
    }
}

/// The old file is opened to be replaced: one that another program has open
/// without sharing it for deletion is refused when it is opened, before
/// anything is kept or staged, and while it is open nobody can open it so.
#[cfg(windows)]
#[test]
fn a_file_open_without_sharing_deletion_is_refused_when_opened() {
    use std::os::windows::fs::OpenOptionsExt as _;
    const READ_AND_WRITE: u32 = 0x1 | 0x2;
    let dir = Dir::new("no-share-delete");
    let place = dir.place();
    let holder = OpenOptions::new()
        .read(true)
        .share_mode(READ_AND_WRITE)
        .open(dir.at("name"))
        .expect("holder");
    let error = place.open().expect_err("opened");
    assert!(error
        .to_string()
        .contains("sharing it for writing or deletion"));
    drop(holder);
    assert_eq!(dir.names(), ["name"]);
    let file = old(&place);
    let late = OpenOptions::new()
        .read(true)
        .share_mode(READ_AND_WRITE)
        .open(dir.at("name"));
    assert!(late.is_err(), "opened without sharing deletion meanwhile");
    // Replaced while it is open.
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let staged = staged(&dir, &place);
    place.swap(&staged, Some((file, &kept))).expect("swap");
    assert_eq!(dir.read("name"), b"new");
    assert_eq!(dir.read("kept"), b"one");
}

/// Sets or clears the read-only attribute of `path`.
#[cfg(windows)]
fn set_read_only(path: &Path, on: bool) {
    let mut permissions = std::fs::metadata(path).expect("meta").permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(on);
    std::fs::set_permissions(path, permissions).expect("permissions");
}

/// Where the file is copied, no other handle can write to it from before the
/// copy is made until it is replaced, so nothing written meanwhile is lost;
/// dropped unswapped, the copy lets it go again.
#[cfg(windows)]
#[test]
fn a_copied_file_cannot_be_written_elsewhere_until_it_is_replaced() {
    let dir = Dir::new("copy-locked");
    let place = dir.place();
    let file = old(&place);
    let writer = OpenOptions::new()
        .write(true)
        .open(dir.at("name"))
        .expect("writer");
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
    assert!((&writer).write_all(b"Z").is_err(), "written while kept");
    let staged = staged(&dir, &place);
    place.swap(&staged, Some((file, &kept))).expect("swap");
    drop(staged);
    assert_eq!(dir.read("kept"), b"one");
    assert_eq!(dir.read("name"), b"new");
    drop(kept);
    // Not swapped: the old file can be written again.
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept-2")).expect("keep");
    let writer = OpenOptions::new()
        .write(true)
        .open(dir.at("name"))
        .expect("writer");
    assert!((&writer).write_all(b"N").is_err(), "written while kept");
    drop(kept);
    (&writer).write_all(b"N").expect("written once let go");
}

/// A file made read-only after it was opened to be replaced is replaced all
/// the same.
#[cfg(windows)]
#[test]
fn a_file_made_read_only_after_it_was_opened_is_replaced() {
    for keep in KEEPERS {
        let dir = Dir::new("read-only-later");
        let place = dir.place();
        let file = old(&place);
        let kept = keep(&place, &file, &dir.at("kept")).expect("keep");
        let staged = staged(&dir, &place);
        set_read_only(&dir.at("name"), true);
        place.swap(&staged, Some((file, &kept))).expect("swap");
        assert_eq!(dir.read("name"), b"new");
        assert_eq!(dir.read("kept"), b"one");
        set_read_only(&dir.at("kept"), false);
    }
}

/// A kept name of a file made read-only meanwhile is taken away again, and
/// so is a staged file.
#[cfg(windows)]
#[test]
fn a_read_only_file_loses_its_spare_names() {
    let dir = Dir::new("read-only-spare");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    set_read_only(&dir.at("name"), true);
    kept.try_remove_spare().expect("taken away");
    let staged = staged(&dir, &place);
    set_read_only(&dir.at("staged"), true);
    staged.try_discard().expect("discarded");
    set_read_only(&dir.at("name"), false);
    assert_eq!(dir.names(), ["name"]);
    assert_eq!(dir.read("name"), b"one");
}

/// A staged file can be neither moved, renamed, deleted nor written by
/// another handle, and the swap then puts it at the place, in its folder.
#[cfg(windows)]
#[test]
fn a_staged_file_is_closed_to_others_until_it_is_swapped() {
    let dir = Dir::new("staged-closed");
    let other = Dir::new("staged-closed-other");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let staged = staged(&dir, &place);
    assert!(std::fs::rename(dir.at("staged"), other.at("name")).is_err());
    assert!(std::fs::remove_file(dir.at("staged")).is_err());
    let writer = OpenOptions::new().write(true).open(dir.at("staged"));
    assert!(writer.is_err(), "opened for writing");
    place.swap(&staged, Some((file, &kept))).expect("swap");
    assert_eq!(dir.names(), ["kept", "name"]);
    assert_eq!(dir.read("name"), b"new");
    assert_eq!(other.names(), ["name"]);
    assert_eq!(other.read("name"), b"one");
}

/// A link made through a handle goes into the held folder, never into the
/// folder the file is in now.
#[cfg(windows)]
#[test]
fn a_link_is_made_in_the_held_folder() {
    let dir = Dir::new("link-held");
    let other = Dir::new("link-held-other");
    let place = dir.place();
    let elsewhere = File::open(other.at("name")).expect("open");
    super::win::link(&elsewhere, &place.directory, &dir.at("linked")).expect("link");
    assert_eq!(dir.names(), ["linked", "name"]);
    assert_eq!(other.names(), ["name"]);
}

/// An old file moved to another folder after it was opened is not kept, and
/// no name is made for it in either folder.
#[cfg(windows)]
#[test]
fn an_old_file_moved_away_after_it_was_opened_is_not_kept() {
    let dir = Dir::new("old-moved");
    let other = Dir::new("old-moved-other");
    let place = dir.place();
    let file = old(&place);
    std::fs::rename(dir.at("name"), other.at("moved")).expect("moved");
    let error = place
        .keep(&file, &dir.at("kept"))
        .expect_err("kept a file that left the folder");
    assert!(error.to_string().contains("directory"), "{error}");
    assert_eq!(dir.names(), Vec::<String>::new());
    assert_eq!(other.names(), ["moved", "name"]);
}

/// A file held open without sharing deletion, as the chain's lock is, keeps
/// its name against a POSIX rename, a replacing link, a rename by path and a
/// POSIX delete.
#[cfg(windows)]
#[test]
fn a_file_held_without_delete_sharing_keeps_its_name() {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows::Wdk::Storage::FileSystem::{
        FileLinkInformation, FileRenameInformationEx, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE,
        FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
    };
    const READ_AND_WRITE: u32 = 0x1 | 0x2;
    const DELETE_AND_WRITE_ATTRIBUTES: u32 = 0x0001_0000 | 0x100;
    let dir = Dir::new("held-lock");
    dir.write("lock", b"");
    let held = OpenOptions::new()
        .read(true)
        .append(true)
        .share_mode(READ_AND_WRITE)
        .open(dir.at("lock"))
        .expect("held");
    let place = dir.place();
    let other = place.stage(&dir.at("other")).expect("other file");
    let flags = FILE_RENAME_REPLACE_IF_EXISTS
        | FILE_RENAME_POSIX_SEMANTICS
        | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
    let lock = dir.at("lock");
    let renamed = super::win::set_name(&other.file, None, FileRenameInformationEx, flags, &lock);
    let linked = super::win::set_name(&other.file, None, FileLinkInformation, 1, &lock);
    let deleted = OpenOptions::new()
        .access_mode(DELETE_AND_WRITE_ATTRIBUTES)
        .open(&lock)
        .and_then(|it| super::win::delete(&it));
    let same = identity(&held).ok() == identity_at(&lock).ok();
    drop(held);
    other.discard();
    assert!(renamed.is_err(), "renamed over");
    assert!(linked.is_err(), "linked over");
    assert!(deleted.is_err(), "deleted");
    assert!(same, "the name lost its file");
}

/// A program that mapped the old file for writing before it was copied can
/// still write through the mapping (a byte lock does not stop that); the
/// content compared before the rename then stops the swap, and the copy and
/// the changed file both stay.
#[cfg(windows)]
#[test]
fn a_write_through_an_earlier_mapping_stops_the_swap() {
    let dir = Dir::new("mapped-write");
    let control = Dir::new("mapped-write-control");
    let (go, done, ready) = (control.at("go"), control.at("done"), control.at("ready"));
    let script = "$ErrorActionPreference='Stop'; \
        $fs=[System.IO.File]::Open($env:MAP_FILE,'Open','ReadWrite','ReadWrite, Delete'); \
        $m=[System.IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile($fs,[NullString]::Value,0,'ReadWrite',$null,'None',$false); \
        $v=$m.CreateViewAccessor(0,0,'ReadWrite'); \
        [System.IO.File]::WriteAllText($env:MAP_READY,'x'); \
        while (-not [System.IO.File]::Exists($env:MAP_GO)) { Start-Sleep -Milliseconds 20 }; \
        $v.Write(0,[byte]88); $v.Flush(); \
        [System.IO.File]::WriteAllText($env:MAP_DONE,'x'); \
        Start-Sleep -Seconds 3; $v.Dispose(); $m.Dispose(); $fs.Dispose()";
    let mut child = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("MAP_FILE", dir.at("name"))
        .env("MAP_READY", &ready)
        .env("MAP_GO", &go)
        .env("MAP_DONE", &done)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("powershell");
    let wait = |path: &Path| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !path.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        path.exists()
    };
    if !wait(&ready) {
        let _ = child.kill();
        panic!("the mapper did not start");
    }
    let place = dir.place();
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
    std::fs::write(&go, b"x").expect("go");
    let wrote = wait(&done);
    let staged = staged(&dir, &place);
    let swapped = place.swap(&staged, Some((file, &kept)));
    let _ = child.wait();
    if swapped.is_err() {
        staged.discard();
    }
    assert!(wrote, "the mapping program never wrote");
    if dir.read("name") != b"one" {
        let error = swapped.expect_err("swapped although the file changed");
        assert!(!error.landed);
        assert!(
            error.error.to_string().contains("changed"),
            "{}",
            error.error
        );
        assert_eq!(dir.read("kept"), b"one");
    }
}

/// A copy that stays is named when it is to be taken away.
#[test]
fn a_copy_that_stays_is_named() {
    let dir = Dir::new("copy-stays");
    let place = dir.place();
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
    drop(file);
    let error = kept.try_remove_spare().expect_err("a copy stays");
    assert!(error.to_string().contains("kept"), "{error}");
    assert_eq!(dir.names(), ["kept", "name"]);
}

/// A kept name of a file no longer at its place stays, as it may be the
/// file's only name, and is named.
#[test]
fn a_kept_name_of_a_file_gone_from_its_place_is_named() {
    let dir = Dir::new("kept-of-gone");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    drop(file);
    std::fs::remove_file(dir.at("name")).expect("gone");
    let error = kept.try_remove_spare().expect_err("the kept name stays");
    assert!(error.to_string().contains("kept"), "{error}");
    assert_eq!(dir.names(), ["kept"]);
    assert_eq!(dir.read("kept"), b"one");
}

/// A staged file that grew behind the swap's back is not put in place.
#[test]
fn a_staged_file_not_as_it_was_written_is_not_swapped() {
    let dir = Dir::new("staged-grown");
    let place = dir.place();
    let mut staged = staged(&dir, &place);
    // As if written by someone else: the count of what was written is not
    // told about it.
    staged.file.write_all(b"more").expect("more");
    let error = place.swap(&staged, None).expect_err("swapped");
    assert!(!error.landed);
    assert!(
        error.error.to_string().contains("written"),
        "{}",
        error.error
    );
    staged.discard();
    assert_eq!(dir.names(), ["name"]);
}

/// The kept copy stays open until the swap: on Windows nobody else can
/// rewrite it; wherever it was changed (by another program on Unix, through
/// its own handle here), the swap refuses and the old file stays.
#[test]
fn a_kept_copy_that_changed_is_not_swapped() {
    let dir = Dir::new("copy-kept-open");
    let place = dir.place();
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("copy");
    let rewritten = OpenOptions::new()
        .write(true)
        .open(dir.at("kept"))
        .and_then(|mut copy| copy.write_all(b"two"));
    #[cfg(windows)]
    assert!(rewritten.is_err(), "the copy was opened for writing");
    if rewritten.is_err() {
        // Changed all the same, through the handle that keeps it.
        let mut copy = &kept.copy.as_ref().expect("the copy's handle").file;
        copy.rewind().expect("rewind");
        copy.write_all(b"two").expect("written");
    }
    let staged = staged(&dir, &place);
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("swapped over a changed copy");
    assert!(!error.landed);
    assert!(error.error.to_string().contains("copy"), "{}", error.error);
    staged.discard();
    assert_eq!(dir.read("name"), b"one");
}

/// A staged file that another program gave a read-only attribute, a named
/// stream, or another name in another folder, is not swapped in. Such a
/// name is reported when the staged file is discarded.
#[cfg(windows)]
#[test]
fn a_staged_file_given_attributes_or_another_name_is_not_swapped() {
    use std::os::windows::fs::OpenOptionsExt as _;
    const READ_AND_WRITE_ATTRIBUTES: u32 = 0x80 | 0x100;
    const SHARE_ALL: u32 = 7;
    let dir = Dir::new("staged-attributes");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let staged = staged(&dir, &place);
    {
        let mut stream = OpenOptions::new()
            .write(true)
            .create(true)
            .open(format!("{}:side", dir.at("staged").display()))
            .expect("a stream");
        stream.write_all(b"side").expect("written");
    }
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("swapped a file with a stream");
    assert!(!error.landed);
    assert!(
        error.error.to_string().contains("stream"),
        "{}",
        error.error
    );
    staged.discard();
    drop(kept);
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept-2")).expect("keep");
    let staged = self::staged(&dir, &place);
    {
        let attributes = OpenOptions::new()
            .access_mode(READ_AND_WRITE_ATTRIBUTES)
            .share_mode(SHARE_ALL)
            .open(dir.at("staged"))
            .expect("attributes");
        let mut permissions = attributes.metadata().expect("meta").permissions();
        permissions.set_readonly(true);
        attributes.set_permissions(permissions).expect("read-only");
    }
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("swapped a read-only file");
    assert!(!error.landed);
    assert!(
        error.error.to_string().contains("attributes"),
        "{}",
        error.error
    );
    staged.try_discard().expect("discarded");
    assert_eq!(dir.read("name"), b"one");
    drop(kept);

    let dir = Dir::new("staged-other-name");
    let other = Dir::new("staged-other-name-other");
    let place = dir.place();
    let file = old(&place);
    let kept = place.keep(&file, &dir.at("kept")).expect("keep");
    let staged = self::staged(&dir, &place);
    std::fs::hard_link(dir.at("staged"), other.at("alias")).expect("another name");
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("swapped a file with another name");
    assert!(!error.landed);
    assert!(
        error.error.to_string().contains("other name"),
        "{}",
        error.error
    );
    let left = staged
        .try_discard()
        .expect_err("the other name is reported");
    assert!(left.to_string().contains("other name"), "{left}");
    assert_eq!(dir.read("name"), b"one");
}

/// The old file shares deletion (it must, to be replaced), so another
/// thread can move it out just before the rename. Whenever it does, the
/// kept name still has the old bytes.
#[cfg(windows)]
#[test]
fn an_old_file_moved_out_at_the_last_moment_is_still_kept() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    for round in 0..100_u32 {
        let dir = Dir::new("last-moment");
        let other = Dir::new("last-moment-other");
        let place = dir.place();
        let file = old(&place);
        let kept = place.keep(&file, &dir.at("kept")).expect("keep");
        let staged = staged(&dir, &place);
        let go = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let (from, to) = (dir.at("name"), other.at("moved"));
        let mover = {
            let (go, done) = (Arc::clone(&go), Arc::clone(&done));
            std::thread::spawn(move || {
                while !go.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                for _ in 0..(round % 40) * 50 {
                    std::hint::spin_loop();
                }
                while !done.load(Ordering::Acquire) {
                    if std::fs::rename(&from, &to).is_ok() {
                        return;
                    }
                }
            })
        };
        go.store(true, Ordering::Release);
        let _ = place.swap(&staged, Some((file, &kept)));
        std::thread::sleep(std::time::Duration::from_millis(2));
        done.store(true, Ordering::Release);
        mover.join().expect("mover");
        assert_eq!(dir.read("kept"), b"one", "round {round}");
        drop(staged);
        drop(kept);
    }
}

/// What other programs can change on a staged or copied file without
/// writing its data (on Windows): each refuses the swap.
#[cfg(windows)]
mod held_state {
    use super::*;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::fs::MetadataExt as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::IO::DeviceIoControl;

    const SHARE_ALL: u32 = 7;
    const READ_ATTRIBUTES: u32 = 0x80;
    const WRITE_ATTRIBUTES: u32 = 0x100;
    const WRITE_EA: u32 = 0x10;
    const READ_EA: u32 = 0x8;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;

    #[repr(C)]
    struct IoStatus {
        status: usize,
        information: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSetEaFile(
            handle: *mut std::ffi::c_void,
            status: *mut IoStatus,
            buffer: *const std::ffi::c_void,
            length: u32,
        ) -> i32;
    }

    /// An attribute-only (plus `extra`) handle of `path`: sharing does not
    /// govern such access.
    fn attribute_handle(path: &Path, extra: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(READ_ATTRIBUTES | WRITE_ATTRIBUTES | extra)
            .share_mode(SHARE_ALL)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(path)
    }

    /// Gives `file` one extended attribute.
    fn set_extended_attribute(file: &File) -> i32 {
        // FILE_FULL_EA_INFORMATION: next, flags, name length, value length,
        // name, NUL, value.
        let (name, value) = (b"ORCELTEST", b"value");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.push(0);
        bytes.push(name.len() as u8);
        bytes.extend_from_slice(&(value.len() as u16).to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.push(0);
        bytes.extend_from_slice(value);
        let mut buffer = vec![0_u32; bytes.len().div_ceil(4)];
        // SAFETY: `buffer` holds at least `bytes.len()` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.as_mut_ptr().cast(), bytes.len());
        }
        let mut status = IoStatus {
            status: 0,
            information: 0,
        };
        // SAFETY: the handle is open; the buffer holds one entry.
        unsafe {
            NtSetEaFile(
                file.as_raw_handle(),
                &mut status,
                buffer.as_ptr().cast(),
                (buffer.len() * 4) as u32,
            )
        }
    }

    /// Puts a (test) reparse point on `path` through an attribute-only
    /// handle; whether the filesystem took it.
    fn set_reparse_point(path: &Path) -> bool {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&0x0000_7ABC_u32.to_le_bytes());
        buffer.extend_from_slice(&4_u32.to_le_bytes());
        buffer.extend_from_slice(&[0x5A; 16]);
        buffer.extend_from_slice(b"data");
        let handle = attribute_handle(path, 0).expect("attribute handle");
        let mut returned = 0;
        // SAFETY: the handle is open, `buffer` holds what is named.
        unsafe {
            DeviceIoControl(
                HANDLE(handle.as_raw_handle()),
                FSCTL_SET_REPARSE_POINT,
                Some(buffer.as_ptr().cast()),
                buffer.len() as u32,
                None,
                0,
                Some(&mut returned),
                None,
            )
        }
        .is_ok()
    }

    /// The swap of `staged` with no old file refuses, and nothing lands.
    fn refused_alone(dir: &Dir, place: &Place, staged: Staged, what: &str) {
        let error = place.swap(&staged, None).expect_err(what);
        assert!(!error.landed, "{what}");
        assert!(
            error.error.to_string().contains("new file"),
            "{what}: {}",
            error.error
        );
        staged.discard();
        assert!(!dir.at("name").exists(), "{what}");
    }

    /// The byte lock on a copied old file does not stop another handle
    /// from changing its length; the swap then refuses, and the copy, the
    /// only whole one of the file as it was, is to be kept.
    #[test]
    fn a_copied_file_whose_length_changes_elsewhere_is_not_replaced_and_its_copy_kept() {
        for new_length in [2_u64, 64] {
            let dir = Dir::new("copy-length");
            dir.write("name", b"line-1\nline-2\n");
            let place = dir.place();
            let file = old(&place);
            let other = OpenOptions::new()
                .write(true)
                .open(dir.at("name"))
                .expect("other writer");
            let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
            other.set_len(new_length).expect("length changed");
            let staged = staged(&dir, &place);
            let error = place
                .swap(&staged, Some((file, &kept)))
                .expect_err("swapped over a changed file");
            assert!(!error.landed);
            assert!(
                error.error.to_string().contains("changed the file"),
                "{}",
                error.error
            );
            staged.discard();
            let left = kept.try_remove_spare().expect_err("the copy stays");
            assert!(left.to_string().contains("keep it"), "{left}");
            assert!(!left.to_string().contains("can be deleted"), "{left}");
            assert_eq!(dir.read("kept"), b"line-1\nline-2\n");
        }
    }

    /// A range of a copied old file cannot be zeroed through another handle.
    #[test]
    fn a_copied_file_cannot_be_zeroed_elsewhere() {
        let dir = Dir::new("copy-zero");
        dir.write("name", b"line-1\nline-2\n");
        let place = dir.place();
        let file = old(&place);
        let other = OpenOptions::new()
            .write(true)
            .open(dir.at("name"))
            .expect("other writer");
        let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
        let range: [i64; 2] = [0, 4];
        let mut returned = 0;
        // SAFETY: the handle is open; `range` is one FILE_ZERO_DATA_INFORMATION.
        let zeroed = unsafe {
            DeviceIoControl(
                HANDLE(other.as_raw_handle()),
                FSCTL_SET_ZERO_DATA,
                Some(range.as_ptr().cast()),
                16,
                None,
                0,
                Some(&mut returned),
                None,
            )
        };
        assert!(zeroed.is_err(), "zeroed");
        assert_eq!(dir.read("name"), b"line-1\nline-2\n");
        drop(kept);
    }

    /// A staged file given an extended attribute is not swapped in.
    #[test]
    fn a_staged_file_given_an_extended_attribute_is_not_swapped() {
        let dir = Dir::new("staged-ea");
        std::fs::remove_file(dir.at("name")).expect("rm");
        let place = dir.place();
        let staged = staged(&dir, &place);
        let handle = attribute_handle(&dir.at("staged"), WRITE_EA | READ_EA).expect("EA handle");
        assert!(set_extended_attribute(&handle) >= 0, "set");
        drop(handle);
        refused_alone(&dir, &place, staged, "an extended attribute");
    }

    /// A staged file given attributes no check names (not indexed, no
    /// scrub) is not swapped in: what it was made with is compared.
    #[test]
    fn a_staged_file_given_any_other_attribute_is_not_swapped() {
        for bit in [0x2000_u32, 0x2_0000] {
            let dir = Dir::new("staged-attribute");
            std::fs::remove_file(dir.at("name")).expect("rm");
            let place = dir.place();
            let staged = staged(&dir, &place);
            let path: Vec<u16> = dir
                .at("staged")
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            let base = staged.file.metadata().expect("meta").file_attributes();
            // SAFETY: `path` is NUL-terminated.
            unsafe {
                windows::Win32::Storage::FileSystem::SetFileAttributesW(
                    windows::core::PCWSTR(path.as_ptr()),
                    windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(base | bit),
                )
            }
            .expect("set");
            refused_alone(&dir, &place, staged, &format!("attribute 0x{bit:x}"));
        }
    }

    /// A staged file whose access control list another program changed is
    /// not swapped in.
    #[test]
    fn a_staged_file_whose_access_changed_is_not_swapped() {
        let dir = Dir::new("staged-dacl");
        std::fs::remove_file(dir.at("name")).expect("rm");
        let place = dir.place();
        let staged = staged(&dir, &place);
        let granted = std::process::Command::new("icacls")
            .arg(dir.at("staged"))
            .args(["/grant", "*S-1-1-0:(R)"])
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        assert!(granted, "icacls");
        refused_alone(&dir, &place, staged, "a changed access control list");
    }

    /// A reparse point put on the kept copy, or on the staged file, through
    /// an attribute-only handle refuses the swap, and the old file stays.
    #[test]
    fn a_reparse_point_on_the_copy_or_the_new_file_refuses_the_swap() {
        for on in ["kept", "staged"] {
            let dir = Dir::new("reparse-held");
            let place = dir.place();
            let file = old(&place);
            let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
            let staged = staged(&dir, &place);
            if !set_reparse_point(&dir.at(on)) {
                // This filesystem takes no such reparse point.
                staged.discard();
                continue;
            }
            let error = place
                .swap(&staged, Some((file, &kept)))
                .expect_err("swapped");
            assert!(!error.landed, "{on}");
            assert!(
                error.error.to_string().contains("0x400"),
                "{on}: {}",
                error.error
            );
            staged.discard();
            drop(kept);
            assert_eq!(dir.read("name"), b"one", "{on}");
        }
    }
}

/// Changes the old file "name" (kept as a copy) in place, keeping its
/// length.
fn change_old(dir: &Dir) {
    let writer = OpenOptions::new()
        .write(true)
        .open(dir.at("name"))
        .expect("writer");
    (&writer).write_all(b"ONE").expect("same length");
    writer.sync_all().expect("sync");
}

/// An old file changed after it was copied is told even when a check that
/// used to run before its comparison refuses the swap too: the copy is
/// never called spare while the old file differs.
#[test]
fn a_changed_old_file_is_told_whatever_else_refuses_the_swap() {
    let dir = Dir::new("changed-first");
    let place = dir.place();
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
    let_go(&kept);
    let mut staged = staged(&dir, &place);
    // The new file is not as it was written, which is checked first.
    staged.file.write_all(b"more").expect("more");
    change_old(&dir);
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("swapped");
    assert!(!error.landed);
    assert!(error.changed, "{}", error.error);
    assert!(kept.changed());
    assert!(found_changed(&error.error), "{}", error.error);
    staged.discard();
    let left = kept.try_remove_spare().expect_err("the copy stays");
    assert!(found_changed(&left), "{left}");
    assert!(left.to_string().contains("keep it"), "{left}");
    assert!(!left.to_string().contains("can be deleted"), "{left}");
    assert_eq!(dir.read("kept"), b"one");
}

/// Without a swap, a copy is still compared with the old file before it is
/// called spare: changed, it is to be kept; unchanged, it can be deleted.
/// A copy of a file no longer at its place may be the only one.
#[test]
fn a_copy_is_compared_before_it_is_called_spare() {
    for case in ["same", "changed", "gone"] {
        let dir = Dir::new("copy-spare");
        let place = dir.place();
        let file = old(&place);
        let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
        let_go(&kept);
        drop(file);
        match case {
            "changed" => change_old(&dir),
            "gone" => std::fs::remove_file(dir.at("name")).expect("gone"),
            _ => {}
        }
        let left = kept.try_remove_spare().expect_err("the copy stays");
        // Only a change found is told as one, by the error's type.
        assert_eq!(found_changed(&left), case == "changed", "{case}: {left}");
        let left = left.to_string();
        let spare = case == "same";
        assert_eq!(left.contains("keep it"), !spare, "{case}: {left}");
        assert_eq!(left.contains("can be deleted"), spare, "{case}: {left}");
        assert_eq!(dir.read("kept"), b"one", "{case}");
    }
}

/// A failed swap of an old file that did not change does not say it did.
#[test]
fn a_swap_refused_for_another_reason_is_not_told_as_changed() {
    let dir = Dir::new("not-changed");
    let place = dir.place();
    let file = old(&place);
    let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
    let mut staged = staged(&dir, &place);
    staged.file.write_all(b"more").expect("more");
    let error = place
        .swap(&staged, Some((file, &kept)))
        .expect_err("swapped");
    assert!(!error.landed && !error.changed, "{}", error.error);
    assert!(
        error.error.to_string().contains("written"),
        "{}",
        error.error
    );
    staged.discard();
}

/// A file with a second name in its own folder passes; one with a name in
/// another folder does not.
#[test]
fn a_name_in_another_folder_is_found() {
    let dir = Dir::new("names-here");
    let other = Dir::new("names-other");
    let path = dir.at("name");
    let file = File::open(&path).expect("open");
    named_only_in_its_folder(&file, &path).expect("one name");
    std::fs::hard_link(&path, dir.at("kept")).expect("a name beside it");
    named_only_in_its_folder(&file, &path).expect("two names in one folder");
    std::fs::hard_link(&path, other.at("alias")).expect("a name elsewhere");
    let error = named_only_in_its_folder(&file, &path).expect_err("a name elsewhere");
    assert!(error.to_string().contains("another folder"), "{error}");
    std::fs::remove_file(other.at("alias")).expect("alias");
    named_only_in_its_folder(&file, &path).expect("back in one folder");
}

/// On Unix a staged file moved away before it is discarded is not deleted,
/// and that is told.
#[cfg(not(windows))]
#[test]
fn a_staged_file_moved_away_is_told_when_discarded() {
    let dir = Dir::new("discard-moved");
    let place = dir.place();
    let new = staged(&dir, &place);
    std::fs::rename(dir.at("staged"), dir.at("staged-away")).expect("moved");
    let left = new.try_discard().expect_err("told");
    assert!(left.to_string().contains("not deleted"), "{left}");
    assert_eq!(dir.read("staged-away"), b"new");
}

#[cfg(windows)]
mod followups {
    use super::*;
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::windows::io::AsRawHandle as _;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileBasicInfo, SetFileInformationByHandle, FILE_BASIC_INFO,
    };

    const NORMAL: u32 = 0x80;
    const PINNED: u32 = 0x8_0000;
    const DIRECTORY: u32 = 0x10;

    /// Sets the attributes of what is at `path` to `attributes` through an
    /// attribute-only handle, and returns those it then has.
    fn set_attributes(path: &Path, attributes: u32) -> u32 {
        // READ_ATTRIBUTES | WRITE_ATTRIBUTES, shared with all; a folder
        // itself (backup semantics), never what a link leads to.
        let handle = OpenOptions::new()
            .access_mode(0x80 | 0x100)
            .share_mode(7)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(path)
            .expect("attribute handle");
        let info = FILE_BASIC_INFO {
            FileAttributes: attributes,
            ..FILE_BASIC_INFO::default()
        };
        // SAFETY: the handle is open; `info` is one FILE_BASIC_INFO, whose
        // zero times leave the file's times as they are.
        unsafe {
            SetFileInformationByHandle(
                HANDLE(handle.as_raw_handle()),
                FileBasicInfo,
                std::ptr::from_ref(&info).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        }
        .expect("attributes set");
        handle.metadata().expect("meta").file_attributes()
    }

    /// Another program clearing the archive bit of the new file or of the
    /// kept copy while it is staged (which leaves NORMAL) is no change that
    /// refuses the swap.
    #[test]
    fn a_cleared_archive_bit_does_not_refuse_the_swap() {
        for on in ["kept", "staged"] {
            let dir = Dir::new("archive");
            let place = dir.place();
            let file = old(&place);
            let kept = keep_copy(&place, &file, &dir.at("kept")).expect("keep");
            let staged = staged(&dir, &place);
            assert_eq!(set_attributes(&dir.at(on), NORMAL), NORMAL, "{on}");
            let swapped = place.swap(&staged, Some((file, &kept)));
            assert!(swapped.is_ok(), "{on}: {:?}", swapped.err());
            assert_eq!(dir.read("name"), b"new", "{on}");
            assert_eq!(dir.read("kept"), b"one", "{on}");
        }
    }

    /// A copy refused as soon as it is made (its folder gives new files an
    /// attribute none should have) is called the copy, not the new file.
    #[test]
    fn a_copy_refused_when_it_is_made_is_called_the_copy() {
        let dir = Dir::new("pinned");
        let place = dir.place();
        let file = old(&place);
        set_attributes(&dir.dir, DIRECTORY | PINNED);
        let Err(refused) = place.stage(&dir.at("probe")) else {
            // This filesystem gives new files no such attribute.
            set_attributes(&dir.dir, DIRECTORY);
            return;
        };
        assert!(refused.to_string().contains("the new file"), "{refused}");
        let error = keep_copy(&place, &file, &dir.at("kept")).expect_err("a copy was kept");
        assert!(error.to_string().contains("the copy"), "{error}");
        assert!(!error.to_string().contains("the new file"), "{error}");
        set_attributes(&dir.dir, DIRECTORY);
        assert_eq!(dir.names(), ["name"]);
    }

    /// A security descriptor reported as empty, or as longer than what was
    /// written, is an error.
    #[test]
    fn a_security_descriptor_of_no_length_is_an_error() {
        let buffer = [0_u64; 4];
        assert!(super::super::win::descriptor(&buffer, 0).is_err());
        assert!(super::super::win::descriptor(&buffer, 33).is_err());
        let described = super::super::win::descriptor(&buffer, 20).map(|bytes| bytes.len());
        assert_eq!(described.ok(), Some(20));
    }

    /// The short 8.3 name of an existing file is not its own.
    #[test]
    fn a_short_name_is_not_a_files_own() {
        let dir = Dir::new("own-name");
        let long = dir.at("audit-chain.jsonl");
        std::fs::write(&long, b"one").expect("file");
        is_own_name(&long).expect("its own name");
        is_own_name(&dir.at("missing.jsonl")).expect("nothing has that name");
        let short = short_path(&long);
        if short.file_name() == long.file_name() {
            // This volume makes no short names.
            return;
        }
        assert!(is_own_name(&short).is_err());
    }
}

/// The marks of an error stay told when the step that made it was given up
/// at a deadline, and a given-up error without one has none.
#[test]
fn swap_marks_are_told_through_a_given_up_error() {
    let changed = given_up(changed_error(
        io::ErrorKind::Other,
        "x is changed".to_owned(),
    ));
    assert!(waited_too_long(&changed));
    assert!(found_changed(&changed), "{changed}");
    assert!(!left_behind(&changed), "{changed}");
    let left = given_up(left_error(io::ErrorKind::Other, "x stays".to_owned()));
    assert!(waited_too_long(&left));
    assert!(left_behind(&left), "{left}");
    assert!(!found_changed(&left), "{left}");
    assert!(left.to_string().contains("x stays"), "{left}");
    let plain = given_up(io::Error::other("why"));
    assert!(!found_changed(&plain) && !left_behind(&plain), "{plain}");
    assert!(!left_behind(&io::Error::other("x stays")));
}
