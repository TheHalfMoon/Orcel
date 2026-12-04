//! A bounded, cross-process lock beside a policy store file.
//!
//! Every read-modify-write of a store takes `<store>.lock` first, so two
//! changes, from this process or another `orceld` or CLI process, can't
//! interleave and lose one of the two. The lock is released when dropped,
//! including when the process dies. A change waits a bounded time for it and
//! then gives up as busy; it never writes without the lock.
//!
//! Changes in one process first wait their turn in the order they came (a
//! [`FairTurn`] per lock file), so only one of them at a time tries the OS
//! lock, and a change that lets go and asks again at once goes behind every
//! change already waiting. No change, a revoke included, is starved by the
//! others in its process; it is refused only when the store stays held for
//! its whole wait.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Held for one read-modify-write of a store. The OS lock is let go before
/// the turn (fields drop in order), so the next in line finds it free.
pub(crate) struct StoreLock {
    _file: std::fs::File,
    _turn: Turn,
}

/// Why a store's lock was not taken.
#[derive(Debug)]
pub(crate) enum StoreLockError {
    /// Another change held the lock for the whole wait.
    Busy,
    /// The lock file could not be made or opened.
    Io(std::io::Error),
}

/// How often the change whose turn it is tries the OS lock again while
/// another process holds it.
const RETRY: Duration = Duration::from_millis(10);

/// Takes the lock beside `path`, waiting at most `wait` in all: for its turn
/// in this process, then for the OS lock.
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
    let turn = process_turn(&lock_path)
        .take(deadline)
        .ok_or(StoreLockError::Busy)?;
    loop {
        if let Some(file) = try_lock_file(&lock_path).map_err(StoreLockError::Io)? {
            return Ok(StoreLock {
                _file: file,
                _turn: turn,
            });
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(StoreLockError::Busy);
        }
        std::thread::sleep(RETRY.min(deadline - now));
    }
}

/// A first-come-first-served turn with a bounded wait, like the audit
/// chain's: waiters are served in the order they asked, and one gives up
/// only when its own deadline passes. The inner mutex is held only to take a
/// place, leave it or check it, never while anything else is waited for.
pub(crate) struct FairTurn {
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    /// The next waiter's number.
    next: u64,
    /// Who waits, in the order they asked; the first is served next.
    waiting: VecDeque<u64>,
    /// Whether someone has the turn.
    taken: bool,
}

/// One's turn, given back when dropped (also when unwinding from a panic).
pub(crate) struct Turn(&'static FairTurn);

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.queue().taken = false;
        self.0.changed.notify_all();
    }
}

impl FairTurn {
    fn new() -> Self {
        Self {
            queue: Mutex::new(Queue::default()),
            changed: Condvar::new(),
        }
    }

    /// Every change to the queue is one step, so a poisoned one is still
    /// whole and is used anyway.
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits in line for the turn until `deadline`; `None`, having left the
    /// line, when the deadline passes first.
    fn take(&'static self, deadline: Instant) -> Option<Turn> {
        let mut queue = self.queue();
        let me = queue.next;
        queue.next = queue.next.wrapping_add(1);
        queue.waiting.push_back(me);
        loop {
            if !queue.taken && queue.waiting.front() == Some(&me) {
                queue.waiting.pop_front();
                queue.taken = true;
                return Some(Turn(self));
            }
            let now = Instant::now();
            if now >= deadline {
                queue.waiting.retain(|waiter| *waiter != me);
                // Whoever is first now may be free to go.
                drop(queue);
                self.changed.notify_all();
                return None;
            }
            queue = self
                .changed
                .wait_timeout(queue, deadline - now)
                .map(|(queue, _)| queue)
                .unwrap_or_else(|poisoned| poisoned.into_inner().0);
        }
    }
}

/// The turn for one lock file in this process, made once and kept for the
/// process's life.
fn process_turn(lock_path: &Path) -> &'static FairTurn {
    type Turns = Mutex<HashMap<PathBuf, &'static FairTurn>>;
    static TURNS: OnceLock<Turns> = OnceLock::new();
    let mut turns = TURNS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    turns
        .entry(lock_path.to_path_buf())
        .or_insert_with(|| Box::leak(Box::new(FairTurn::new())))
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

/// Unix: an exclusive advisory `flock` on a lock file created 0600, never opened through
/// a link at its name. Each open is its own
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
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if orcel_platform::paths::try_lock_exclusive(&file)? {
        Ok(Some(file))
    } else {
        Ok(None)
    }
}
