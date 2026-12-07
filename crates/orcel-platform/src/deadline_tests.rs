//! Tests of `deadline` (`cargo test -p orcel-platform deadline`).

use super::*;
use std::path::PathBuf;

/// A folder of its own under the temporary folder, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "orcel-platform-deadline-{label}-{}",
            crate::files::unique_token()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        Self(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, b"one").expect("file");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deadline_work_that_does_not_wait_runs_as_it_would() {
    let dir = Dir::new("plain");
    let path = dir.file("name");
    let started = Instant::now();
    let read = bounded(Instant::now() + Duration::from_secs(10), || {
        std::fs::read(&path)
    });
    assert_eq!(read.expect("read"), b"one");
    assert!(started.elapsed() < Duration::from_secs(5));
    // Past its deadline already, work that does not wait still completes.
    let read = bounded(Instant::now(), || std::fs::read(&path));
    assert_eq!(read.expect("read"), b"one");
    let error = bounded(Instant::now(), || {
        std::fs::read(dir.0.join("missing")).map(drop)
    })
    .expect_err("missing");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(!waited_too_long(&error));
}

#[test]
fn deadline_work_that_panics_still_returns() {
    let caught = std::panic::catch_unwind(|| {
        bounded(
            Instant::now() + Duration::from_millis(50),
            || -> io::Result<()> { panic!("work panicked") },
        )
    });
    assert!(caught.is_err());
}

#[test]
fn deadline_given_up_errors_are_told() {
    let error = given_up(io::Error::other("why"));
    assert!(waited_too_long(&error));
    assert!(error.to_string().ends_with(": why"), "{error}");
    assert_eq!(
        work_error(&error).map(ToString::to_string).as_deref(),
        Some("why")
    );
    assert!(work_error(&io::Error::other("why")).is_none());
    assert!(!waited_too_long(&io::Error::from(io::ErrorKind::TimedOut)));
}

#[cfg(windows)]
mod oplocked {
    use super::*;
    use crate::deadline::oplock_holder::Oplocked;
    use std::path::Path;

    const WAIT: Duration = Duration::from_secs(1);

    /// Runs `operation` on the file `name`, whose opportunistic lock is never
    /// let go, within [`WAIT`]: it must be given up about then, having asked
    /// for the lock. Returns the folder and the file's path.
    fn given_up_on(name: &str, operation: impl FnOnce(&Path) -> io::Result<()>) -> (Dir, PathBuf) {
        let dir = Dir::new(name);
        let path = dir.file(name);
        let held = Oplocked::hold(&path).expect("oplock");
        assert!(!held.broken());
        let started = Instant::now();
        let error = bounded(started + WAIT, || operation(&path)).expect_err("given up");
        let took = started.elapsed();
        assert!(waited_too_long(&error), "{error}");
        assert!(held.broken(), "the operation did not ask for the lock");
        assert!(took >= WAIT, "{took:?}");
        assert!(took < WAIT * 5, "{took:?}");
        drop(held);
        (dir, path)
    }

    #[test]
    fn deadline_gives_up_an_open() {
        let (_dir, path) = given_up_on("open", |path| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map(drop)
        });
        assert_eq!(std::fs::read(path).expect("still there"), b"one");
    }

    #[test]
    fn deadline_gives_up_a_rename() {
        let (dir, path) = given_up_on("rename", |path| {
            std::fs::rename(path, path.with_file_name("renamed"))
        });
        assert_eq!(std::fs::read(&path).expect("still there"), b"one");
        assert!(!dir.0.join("renamed").exists());
    }

    #[test]
    fn deadline_gives_up_a_delete() {
        let (_dir, path) = given_up_on("delete", |path| std::fs::remove_file(path));
        assert_eq!(std::fs::read(path).expect("still there"), b"one");
    }

    #[test]
    fn deadline_oplock_holds_an_open_until_it_is_let_go() {
        // What `bounded` is for: without it the open waits as long as the
        // lock is held, and goes on once it is let go.
        let dir = Dir::new("held");
        let path = dir.file("held");
        let held = Oplocked::hold(&path).expect("oplock");
        let (sender, receiver) = std::sync::mpsc::channel();
        let opener = {
            let path = path.clone();
            std::thread::spawn(move || {
                let _ = sender.send(std::fs::File::open(path).map(drop).is_ok());
            })
        };
        assert!(matches!(
            receiver.recv_timeout(WAIT * 2),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        assert!(held.broken());
        drop(held);
        assert_eq!(receiver.recv_timeout(Duration::from_secs(30)), Ok(true));
        opener.join().expect("opener");
    }

    /// `operation` under [`bounded`] within [`WAIT`], while `held` is never
    /// let go: given up about then, having asked for the lock.
    fn given_up_while<T: std::fmt::Debug>(
        held: Oplocked,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Error {
        assert!(!held.broken());
        let started = Instant::now();
        let error = bounded(started + WAIT, operation).expect_err("given up");
        let took = started.elapsed();
        assert!(waited_too_long(&error), "{error}");
        assert!(held.broken(), "the operation did not ask for the lock");
        assert!(took >= WAIT && took < WAIT * 5, "{took:?}");
        error
    }

    /// A place whose file is open to be replaced, kept as `kept` and with a
    /// new file staged as `staged`.
    fn ready(
        dir: &Dir,
    ) -> (
        crate::swap::Place,
        std::fs::File,
        crate::swap::Kept,
        crate::swap::Staged,
    ) {
        let place = crate::swap::Place::hold(&dir.file("name")).expect("place");
        let old = place.open().expect("open").expect("there");
        let kept = place.keep(&old, &dir.0.join("kept")).expect("kept");
        let mut staged = place.stage(&dir.0.join("staged")).expect("staged");
        staged.write(b"two").expect("written");
        (place, old, kept, staged)
    }

    #[test]
    fn deadline_gives_up_opening_a_place() {
        let dir = Dir::new("place-open");
        let place = crate::swap::Place::hold(&dir.file("name")).expect("place");
        let held = Oplocked::hold(&dir.0.join("name")).expect("oplock");
        given_up_while(held, || place.open());
        assert_eq!(std::fs::read(dir.0.join("name")).expect("there"), b"one");
    }

    #[test]
    fn deadline_a_link_through_a_handle_does_not_wait() {
        // While the file is open to be replaced, another program can hold
        // only a lock that this handle shares (read, or read and handle
        // caching, here or on the folder), and linking lets neither wait.
        let dir = Dir::new("place-link");
        let place = crate::swap::Place::hold(&dir.file("name")).expect("place");
        let old = place.open().expect("open").expect("there");
        assert!(Oplocked::hold(&dir.0.join("name")).is_err());
        let file = Oplocked::hold_handle(&dir.0.join("name")).expect("oplock");
        let folder = Oplocked::hold_handle(&dir.0).expect("folder oplock");
        let started = Instant::now();
        let kept = bounded(started + WAIT, || place.keep(&old, &dir.0.join("kept")));
        assert!(started.elapsed() < WAIT, "{:?}", started.elapsed());
        // Deleting the kept name would wait for the lock: let go first.
        drop((file, folder));
        kept.expect("kept")
            .try_remove_spare()
            .expect("kept name taken away");
    }

    #[test]
    fn deadline_gives_up_a_rename_through_a_handle() {
        let dir = Dir::new("place-rename");
        let (place, old, kept, staged) = ready(&dir);
        let held = Oplocked::hold_handle(&dir.0.join("name")).expect("oplock");
        let ((), cancelled) = watched(Instant::now() + WAIT, || {
            let swapped = place.swap(&staged, Some((old, &kept)));
            let error = swapped.expect_err("given up");
            assert!(!error.landed && !error.changed);
        })
        .expect("watched");
        assert!(cancelled);
        assert!(held.broken());
        drop(held);
        assert_eq!(std::fs::read(dir.0.join("name")).expect("there"), b"one");
        kept.try_remove_spare().expect("kept name taken away");
        staged.try_discard().expect("staged file taken away");
    }

    #[test]
    fn deadline_gives_up_deletes_through_a_handle() {
        let dir = Dir::new("place-delete");
        let (_place, old, kept, staged) = ready(&dir);
        drop(old);
        let held = Oplocked::hold_handle(&dir.0.join("staged")).expect("oplock");
        given_up_while(held, || staged.try_discard());
        assert!(dir.0.join("staged").exists());
        let held = Oplocked::hold_handle(&dir.0.join("kept")).expect("oplock");
        given_up_while(held, || kept.try_remove_spare());
        assert!(dir.0.join("kept").exists());
        assert_eq!(std::fs::read(dir.0.join("name")).expect("there"), b"one");
    }
}
