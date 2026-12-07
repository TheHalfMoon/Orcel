//! Giving up a file operation that still waits at a deadline.
//!
//! On Windows an open, a link, a rename or a delete can wait for another
//! program's opportunistic lock on the file to be let go, and a program
//! running as the same user can hold one without ever letting it go. Such a
//! wait has no limit of its own. [`bounded`] runs the work on the calling
//! thread while a helper thread watches the deadline: from then on it cancels
//! whatever synchronous I/O of the calling thread is waiting (with
//! `CancelSynchronousIo`), again every [`RETRY`] until the work returns. An
//! operation that was cancelled did not happen; one that was not waiting
//! completes as it would have. The helper thread and its handle of the
//! calling thread are gone when [`bounded`] returns, and so they are when the
//! work panics. Elsewhere [`bounded`] only runs the work: no such wait
//! exists there.
//!
//! The work must not do synchronous I/O that is meant to wait longer than the
//! deadline (a pipe to another process, say): it is cancelled too.

use std::io;
use std::time::{Duration, Instant};

/// How often the helper thread cancels again once the deadline passed, for
/// work that goes on to another operation that waits.
pub const RETRY: Duration = Duration::from_millis(10);

/// Runs `work`, giving up what in it still waits at `deadline`. An error of
/// `work` while something was given up is an error that
/// [`waited_too_long`] tells, with the work's own error in its text and
/// kept whole ([`work_error`]). An error too when the helper thread cannot
/// be started; `work` is not run then.
pub fn bounded<T>(deadline: Instant, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    match watched(deadline, work)? {
        (Err(error), true) => Err(given_up(error)),
        (result, _) => result,
    }
}

/// Runs `work` as [`bounded`] does, for work whose result is not an
/// [`io::Result`]: also returns whether anything in it was given up.
pub fn watched<T>(deadline: Instant, work: impl FnOnce() -> T) -> io::Result<(T, bool)> {
    #[cfg(windows)]
    {
        win::watched(deadline, work)
    }
    #[cfg(not(windows))]
    {
        let _ = deadline;
        Ok((work(), false))
    }
}

/// The error of an operation that [`bounded`] gave up, saying so, with
/// the operation's own `error` kept whole ([`work_error`]).
pub fn given_up(error: io::Error) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, GivenUp(error))
}

/// The operation's own error inside one that [`given_up`] made, so that
/// what that error carries (a mark of its type, say) is not lost.
pub fn work_error(error: &io::Error) -> Option<&io::Error> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<GivenUp>())
        .map(|given_up| &given_up.0)
}

/// Whether `error` is one that [`bounded`] or [`given_up`] made.
pub fn waited_too_long(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::TimedOut
        && error.get_ref().is_some_and(|inner| inner.is::<GivenUp>())
}

#[derive(Debug)]
struct GivenUp(io::Error);

impl std::fmt::Display for GivenUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "it was still waiting at its deadline and was given up (another program may hold \
             an opportunistic lock on the file and not let it go): {}",
            self.0
        )
    }
}

impl std::error::Error for GivenUp {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[cfg(windows)]
mod win {
    use super::RETRY;
    use crate::files::windows_error;
    use std::io;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
    use std::time::Instant;
    use windows::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
    use windows::Win32::System::IO::CancelSynchronousIo;

    #[derive(Default)]
    struct State {
        /// The work returned (or panicked): nothing more is cancelled.
        done: bool,
        /// Something of the work's was cancelled.
        cancelled: bool,
    }

    #[derive(Default)]
    struct Watch {
        state: Mutex<State>,
        wake: Condvar,
    }

    impl Watch {
        fn state(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Until the work is done: from `deadline` on, cancels what of
        /// `thread`'s waits. The work's thread marks it done under the lock
        /// before it does anything else, so what is cancelled is the work's.
        fn over(&self, thread: &OwnedHandle, deadline: Instant) {
            let mut state = self.state();
            while !state.done {
                let now = Instant::now();
                let wait = if now < deadline {
                    deadline - now
                } else {
                    // SAFETY: the handle is open for the call; it was
                    // duplicated with the same access as the thread's
                    // pseudo-handle (all of it, THREAD_TERMINATE included,
                    // which the call needs).
                    if unsafe { CancelSynchronousIo(HANDLE(thread.as_raw_handle())) }.is_ok() {
                        state.cancelled = true;
                    }
                    RETRY
                };
                state = self
                    .wake
                    .wait_timeout(state, wait)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }

        /// Marks the work done and returns whether something was cancelled.
        fn done(&self) -> bool {
            let mut state = self.state();
            state.done = true;
            self.wake.notify_all();
            state.cancelled
        }
    }

    /// Marks the work done when dropped, so that the helper thread ends,
    /// and the scope that joins it returns, also when the work panics.
    struct Done<'a>(&'a Watch);

    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.done();
        }
    }

    /// A real handle of the calling thread, with the access of its
    /// pseudo-handle (all of it, THREAD_TERMINATE included, which cancelling
    /// its I/O needs), usable from the helper thread.
    fn this_thread() -> io::Result<OwnedHandle> {
        let mut thread = HANDLE::default();
        // SAFETY: the pseudo-handles need no closing; the handle written to
        // `thread` is owned here and closed when the `OwnedHandle` is
        // dropped.
        unsafe {
            let process = GetCurrentProcess();
            DuplicateHandle(
                process,
                GetCurrentThread(),
                process,
                &mut thread,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
            .map_err(windows_error)?;
            Ok(OwnedHandle::from_raw_handle(thread.0))
        }
    }

    pub(super) fn watched<T>(deadline: Instant, work: impl FnOnce() -> T) -> io::Result<(T, bool)> {
        let thread = this_thread()?;
        let watch = Watch::default();
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("orcel-deadline".to_owned())
                .spawn_scoped(scope, || watch.over(&thread, deadline))?;
            let done = Done(&watch);
            let result = work();
            Ok((result, done.0.done()))
        })
    }
}

/// An opportunistic lock that is never let go, for tests.
#[cfg(all(windows, any(test, feature = "oplock-holder")))]
pub mod oplock_holder {
    use crate::files::windows_error;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::path::Path;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0};
    use windows::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
    use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows::Win32::System::IO::{
        CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
    };

    /// `FSCTL_REQUEST_BATCH_OPLOCK`.
    const REQUEST_BATCH_OPLOCK: u32 = 0x0009_0008;
    /// `FSCTL_REQUEST_OPLOCK`.
    const REQUEST_OPLOCK: u32 = 0x0009_0240;

    /// `REQUEST_OPLOCK_INPUT_BUFFER`.
    #[repr(C)]
    struct Request {
        version: u16,
        length: u16,
        level: u32,
        flags: u32,
    }

    /// `REQUEST_OPLOCK_OUTPUT_BUFFER`.
    #[repr(C)]
    #[derive(Default)]
    struct Granted {
        version: u16,
        length: u16,
        original: u32,
        new: u32,
        flags: u32,
        access: u32,
        share: u16,
    }

    /// What the system writes to until the request completes, boxed so that
    /// it stays where it is.
    struct Pending {
        overlapped: OVERLAPPED,
        granted: Granted,
    }

    /// An opportunistic lock on a file, held through a handle of this
    /// process that shares the file for everything, and never acknowledged:
    /// what asks for it to be let go waits until this is dropped.
    pub struct Oplocked {
        file: File,
        event: OwnedHandle,
        pending: Box<Pending>,
    }

    impl Oplocked {
        /// A batch lock on the file at `path`, which must not be open
        /// anywhere else. Any other open of the file's data, and a link,
        /// rename or delete of it, asks for it to be let go.
        pub fn hold(path: &Path) -> io::Result<Self> {
            Self::request(path, REQUEST_BATCH_OPLOCK, None)
        }

        /// A read and handle caching lock on the file at `path`, which may
        /// be open elsewhere. A link, rename or delete of the file asks for
        /// it to be let go, and so does an open that would otherwise be
        /// refused for sharing.
        pub fn hold_handle(path: &Path) -> io::Result<Self> {
            // OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE, and
            // REQUEST_OPLOCK_INPUT_FLAG_REQUEST.
            let request = Request {
                version: 1,
                length: size_of::<Request>() as u16,
                level: 0x1 | 0x2,
                flags: 0x1,
            };
            Self::request(path, REQUEST_OPLOCK, Some(&request))
        }

        fn request(path: &Path, code: u32, request: Option<&Request>) -> io::Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .share_mode(0x1 | 0x2 | 0x4)
                // FILE_FLAG_BACKUP_SEMANTICS: a folder can be held too.
                .custom_flags(FILE_FLAG_OVERLAPPED.0 | 0x0200_0000)
                .open(path)?;
            // SAFETY: a plain call; the handle returned is owned here.
            let event = unsafe {
                let event =
                    CreateEventW(None, true, false, PCWSTR::null()).map_err(windows_error)?;
                OwnedHandle::from_raw_handle(event.0)
            };
            let mut pending = Box::new(Pending {
                overlapped: OVERLAPPED {
                    hEvent: HANDLE(event.as_raw_handle()),
                    ..OVERLAPPED::default()
                },
                granted: Granted {
                    version: 1,
                    length: size_of::<Granted>() as u16,
                    ..Granted::default()
                },
            });
            let (input, output, sizes) = match request {
                Some(request) => (
                    Some(std::ptr::from_ref(request).cast()),
                    Some(std::ptr::from_mut(&mut pending.granted).cast()),
                    (size_of::<Request>() as u32, size_of::<Granted>() as u32),
                ),
                None => (None, None, (0, 0)),
            };
            // SAFETY: the input lives for the call. The file, the event and
            // `pending` stay open and where they are until a request that
            // is pending completes: `Drop` cancels it and waits for that
            // before any of them is closed or freed. One that did not pend is
            // not kept.
            let asked = unsafe {
                DeviceIoControl(
                    HANDLE(file.as_raw_handle()),
                    code,
                    input,
                    sizes.0,
                    output,
                    sizes.1,
                    None,
                    Some(&mut pending.overlapped),
                )
            };
            match asked {
                Err(error) if error.code() == ERROR_IO_PENDING.to_hresult() => Ok(Self {
                    file,
                    event,
                    pending,
                }),
                Err(error) => Err(windows_error(error)),
                Ok(()) => Err(io::Error::other("the opportunistic lock was not granted")),
            }
        }

        /// Whether something asked for the lock to be let go.
        pub fn broken(&self) -> bool {
            // SAFETY: the event is open for the call.
            unsafe { WaitForSingleObject(HANDLE(self.event.as_raw_handle()), 0) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for Oplocked {
        fn drop(&mut self) {
            let handle = HANDLE(self.file.as_raw_handle());
            let mut moved = 0;
            // SAFETY: the request was made with this handle and OVERLAPPED,
            // both still valid; once the wait returns the system no longer
            // writes to `pending`. Closing the file after that lets the lock
            // go.
            unsafe {
                let _ = CancelIoEx(handle, Some(&self.pending.overlapped));
                let _ = GetOverlappedResult(handle, &self.pending.overlapped, &mut moved, true);
            }
        }
    }
}

#[cfg(test)]
#[path = "deadline_tests.rs"]
mod tests;
