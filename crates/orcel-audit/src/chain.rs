//! The hash-chained audit log (spec 4.8, WP1-03).
//!
//! One file per device and user (`audit-chain.jsonl` beside the plain
//! `audit.jsonl`), shared by every orceld: one contract
//! [`AuditEvent`] per line, each carrying the previous event's digest, its
//! own `seq` (0-based, gapless) and `digest` = SHA-256 of
//! [`AuditEvent::digest_input`] (canonical JSON of the event without its
//! digest, so `prev_digest` and `seq` are covered).
//!
//! Event 0 is a `rotation` event (`action: open`) that opens the file; its
//! digest is the file id anchors name. It records the file it follows: the
//! previous file's id, head seq and head digest ([`ChainLink`]), or
//! `previous_file_id: "none"` for a log's first file; its `prev_digest` is
//! that head digest, or [`GENESIS_PREV_DIGEST`]. A file is replaced only by
//! [`move_aside`], which keeps the old file and opens the new one linked to
//! the old file's last verifiable record: never a clean slate. (After an
//! owner reset, [`open_after_reset`] opens a first file that names it.) The
//! old file gets its second name and the new one is whole on disk before one
//! rename puts it in place: a crash at any point leaves the old file or the
//! new one at the chain's path, never neither.
//!
//! Such a crash can leave files beside the chain, which nothing removes: a
//! `<chain>.recovering-*` file, and a `<chain>.quarantine-moved-*` or
//! `<chain>.quarantine-reset-*` name that no opening record gives as
//! `moved_aside.file` (a second name of the file that was at the chain's
//! path, or, where the filesystem has no hard links, a copy of it as it was
//! then; a failed swap leaves that copy too). They hold up neither writers
//! nor another run. Either kind blocks a migration of that state root: it
//! takes any `.recovering-*` for an interrupted write, and
//! [`check_migration_entry`](orcel_platform::paths::check_migration_entry)
//! refuses a chain file that has a second name (as the install check on macOS
//! does). What to do about them is in `SG132_INSTALL_RUNBOOK.md`.
//!
//! Only a regular file is replaced. A link at the chain's path, which a
//! writer does follow, is refused by both operations, and so is, on Windows,
//! any other reparse point there, a path with a link, junction, substituted
//! or mapped drive on it, a name that is not a plain file name or not the
//! file's own (a short 8.3 name, whose lock would be another file), and a
//! file that cannot be opened to be flushed and replaced (a read-only one, or
//! one that another program has open without sharing it for writing and
//! deletion). A chain or lock in a cloud-synced folder whose files carry
//! reparse tags (online-only or synced placeholders) is refused too. A
//! writer refuses a short 8.3 name when it is made, and before each append a
//! chain file with a name in another folder (a hard link there would have a
//! lock of its own); more names beside the chain (what a crash in the middle
//! of a replacement leaves) are no reason to refuse.
//! [`prepare_reset`] does every step of a reset but writing the
//! new file's opening record and the rename, so that what would fail fails
//! before the reset is asked for. A link at the lock's path is refused by
//! writers too.
//!
//! Appending takes an OS lock on `<chain>.lock` (several orcelds append to
//! one file), waiting for it until [`LOCK_WAIT`] passes in which no writer
//! in this process let go of it, and at most [`LOCK_WAIT_MOST`] (writers in
//! one process line up for it first and are served in the order they came,
//! see `FairTurn`, so a line that keeps moving is not taken for a stuck
//! holder),
//! brings this writer's view up to the file's end (verifying
//! what other writers added, and following a linked replacement), writes
//! one whole line and `sync_data`s it before returning. A file that shrank,
//! was replaced by an unlinked file, or whose added records do not chain,
//! is refused: nothing is appended and the caller gets
//! [`ChainError::Broken`]. A file read from its start is checked against what
//! the anchor holder holds before a record is appended, also when syncs that
//! failed read part of it. (No answer counts as no holder, unless the holder
//! refused this file before, or, since the check is owed, answered, or did not
//! when it was asked again and given [`HELD_WAIT`]: then every append is
//! refused until it answers, or orceld restarts.)
//!
//! A torn last line (a crash in the middle of a write) is moved to
//! `<chain>.quarantine-<ms>-<pid>-<token>`, cut from the file and recorded as
//! a `rotation` event before anything else is appended, so the cut is itself
//! in the chain. A last line that is a whole valid event without its line end
//! is not what a crash leaves, and is refused.
//!
//! Kept evidence is never replaced: a file or tail moved aside only takes a
//! name nothing has, and after [`ASIDE_ATTEMPTS`] taken names the operation
//! fails with the chain as it was. An opening record carries a `nonce`, so
//! two files opened in one millisecond still have different ids (a file
//! opened before there was a nonce has none, and verifies the same).
//!
//! On Windows, opening a file waits for another program to let go of an
//! opportunistic lock on it, and so does renaming or deleting it; a program
//! running as the same user can hold one without ever letting it go. Every
//! such step is given up when it still waits at the deadline its operation
//! had once it got this process's turn for the chain's lock (see [`Held`]):
//! [`LOCK_WAIT`] after the operation began to wait or after a writer in this
//! process last let go of the lock, whichever is later, and never later than
//! the record's longest wait ([`LockWait`]); a step that begins after that
//! deadline still gets about 1 s ([`STEP_GRACE`]). So a record can end about
//! that much past its own bound: a [`LockWait::Brief`] record about 2 s
//! after it began rather than 1 s. For an append these steps are opening the
//! lock file, opening the chain file to read it or to write to it, and
//! opening it and cutting a torn tail; a write and its flush are never given
//! up, so [`ChainError::Busy`] means that nothing was appended. For
//! [`move_aside`] and [`prepare_reset`] they are also holding the chain's
//! folder, opening the chain to replace it, linking its kept name, creating
//! the new file, the rename that puts it in place and the deletes that take
//! names away again after a failure. What was given up did not happen: the
//! old file stays at its path as it was, and the operation fails with
//! [`ChainError::Busy`]. When the rename is given up, the names made ready
//! are taken away by the same deadline (each delete with its grace), so one
//! whose delete still waits then stays beside the chain and is named in the
//! error (a [`ChainError::Io`] whose text holds the busy one). A reset's
//! [`ResetReady::open`] and [`ResetReady::abandon`], which come after the
//! Orcel Authority box closes, each get a fresh bound, [`LOCK_WAIT`] from
//! then, and so does dropping a [`ResetReady`]. The link is made through the
//! old file's handle, and while that is open no other program can hold a
//! lock that linking waits for; it is bounded all the same.
//!
//! A writer whose step waits like this keeps this process's turn until it
//! gives up, by its own deadline (or about 1 s after a step that began
//! later). Giving a step up is not letting go of the lock: it does not move
//! the deadline of the writers queued behind it, so each still has its own
//! whole wait and no more, and gives up with [`ChainError::Busy`] only when
//! that is over, [`LOCK_WAIT`] after it began or after the last writer that
//! did let go, whichever is later.
//!
//! Every [`ANCHOR_INTERVAL_EVENTS`] events the writer asks its
//! [`Anchorer`] to hold `(log, file id, seq, digest)` and records the answer
//! as an `anchor` event (see [`crate::anchor`]).
//!
//! Limits (WP1-03 slice 1): one file grows without rotation (a writer reads
//! it whole once per process); a writer follows one linked replacement, and
//! refuses a file two replacements on until it restarts.

use crate::anchor::{AnchorOutcome, Anchorer, HeldState, LocalMarker};
use crate::redact::{bounded, field_text, sha256_hex};
use crate::{MAX_FIELD_CHARS, MAX_TARGET_CHARS};
use orcel_contracts::event::{
    AnchorRef, AuditEvent, AuditEventKind, ANCHOR_INTERVAL_EVENTS, GENESIS_PREV_DIGEST,
};
use orcel_contracts::job::ExecutionState;
use orcel_contracts::lease::DispatchAuthority;
use orcel_contracts::Contract;
use orcel_platform::deadline::{given_up, waited_too_long, watched};
use orcel_platform::files::{sync_parent_dir, unique_token};
use orcel_platform::swap::{open_itself, Kept, Place, Staged, SwapError};
use serde_json::{json, Value};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The longest line the writer writes. A larger event keeps a digest of its
/// detail instead of the detail.
pub const MAX_EVENT_BYTES: usize = 16 * 1024;
/// The longest line a reader accepts.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// How long an append waits for another writer's lock while no writer in
/// this process lets go of it (see [`patience_ends`]); the opens it makes
/// under the lock are given up by the same deadline (see [`Held`]). So do
/// [`move_aside`] and [`prepare_reset`].
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(10);
/// How long a step that can wait on another program and begins after its
/// operation's deadline still has: one whose wait ends at once is not given
/// up for starting late.
const STEP_GRACE: Duration = Duration::from_secs(1);
/// How long an append waits for the lock at most, also while writers ahead
/// of it in this process keep letting go of it (a slow disk, a long line).
pub(crate) const LOCK_WAIT_MOST: Duration = Duration::from_secs(60);
/// How long the dispatch record of something that takes authority away
/// waits for the lock at most ([`LockWait::Brief`]).
pub(crate) const BRIEF_WAIT: Duration = Duration::from_secs(1);

/// How long one record waits for the chain's lock at most, over every
/// attempt it makes to take it (an append takes the lock two or three
/// times: the opening check, the record, an anchor when one is due), all
/// counted from when the record began. An anchor marker that a record
/// makes due is written within the same record's wait: for a record that
/// takes authority away, within what is left of its short wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockWait {
    /// While the line of writers in this process keeps moving, up to
    /// [`LOCK_WAIT_MOST`] (60 s): an ordinary dispatch, which is refused
    /// when its record is not written.
    Patient,
    /// [`LOCK_WAIT`] (10 s) from when it began, however the line moves: a
    /// record of something that takes authority away (a revoke, a task
    /// stop), which must not wait long behind ordinary records.
    Prompt,
    /// [`BRIEF_WAIT`] (1 s) from when it began: the dispatch record of
    /// something that takes authority away and runs whether or not it is
    /// recorded, so that a busy chain delays it by about a second at most.
    /// It is still written first whenever the lock is free. On Windows, a
    /// step under the lock that waits on another program's opportunistic
    /// lock still gets [`STEP_GRACE`] (1 s) when it begins near that bound,
    /// so such a record can take about 2 s.
    Brief,
}

impl LockWait {
    fn most(self) -> Duration {
        match self {
            Self::Patient => LOCK_WAIT_MOST,
            Self::Prompt => LOCK_WAIT,
            Self::Brief => BRIEF_WAIT,
        }
    }
}

/// One record's wait for the chain's lock: every attempt it makes shares
/// this start and this longest wait.
#[derive(Clone, Copy)]
struct Budget {
    started: Instant,
    most: Duration,
}

impl Budget {
    fn from_now(wait: LockWait) -> Self {
        Self {
            started: Instant::now(),
            most: wait.most(),
        }
    }
}
/// How long a writer waits for the holder to hold a reset file's opening.
pub const OPENING_ANCHOR_WAIT: Duration = Duration::from_secs(3);
/// How long a writer that asked already waits for what the holder holds: the
/// file lock is held meanwhile, so well under [`LOCK_WAIT`].
pub(crate) const HELD_WAIT: Duration = Duration::from_secs(3);
/// How long it does not ask again after a holder took longer than that.
pub(crate) const HELD_BACK_OFF: Duration = Duration::from_secs(15);

/// How many names an operation that keeps evidence aside tries.
pub(crate) const ASIDE_ATTEMPTS: usize = 16;

/// Why [`within`] has no answer.
enum Unanswered<T> {
    NotAsked(io::Error),
    /// Not in time; the thread goes on, and its answer comes here.
    Late(mpsc::Receiver<T>),
    /// Asking panicked.
    Failed,
}

/// Runs `ask` on a thread of its own and waits at most `wait` for its answer.
fn within<T: Send + 'static>(
    wait: Duration,
    ask: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Unanswered<T>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("orcel-audit-ask-holder".to_owned())
        .spawn(move || {
            let _ = sender.send(ask());
        })
        .map_err(Unanswered::NotAsked)?;
    receiver.recv_timeout(wait).map_err(|error| match error {
        mpsc::RecvTimeoutError::Timeout => Unanswered::Late(receiver),
        mpsc::RecvTimeoutError::Disconnected => Unanswered::Failed,
    })
}

impl<T> Unanswered<T> {
    fn reason(&self, wait: Duration) -> String {
        match self {
            Self::NotAsked(error) => format!("could not ask the anchor holder: {error}"),
            Self::Late(_) => format!(
                "the anchor holder did not answer within {} s",
                wait.as_secs()
            ),
            Self::Failed => "asking the anchor holder failed (it panicked)".to_owned(),
        }
    }
}

/// Asks `anchorer` within `wait`; no answer in time is an unanchored outcome
/// (the thread is left to finish).
fn ask_within(
    anchorer: Arc<dyn Anchorer>,
    at: AnchorRef,
    reset: Option<String>,
    wait: Duration,
) -> AnchorOutcome {
    within(wait, move || anchorer.anchor(&at, None, reset.as_deref())).unwrap_or_else(
        |unanswered| AnchorOutcome::Unanchored {
            reason: unanswered.reason(wait),
        },
    )
}

/// `previous_file_id` of a log's first file.
pub const NO_PREVIOUS_FILE: &str = "none";
/// The `status` of an anchor event whose holder refused the file.
pub const LINK_REFUSED: &str = "link_refused";

/// What the operator is told when a chain does not verify.
pub const RECOVERY_HINT: &str = "run `orceld audit-verify` to see where; \
     `orceld audit-move-aside` keeps this file and opens a new one linked to its last \
     verifiable record (a continuation, not a clean slate); until then every dispatch is refused";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// The file could not be read or written.
    Io(String),
    /// The lock was not had in time: [`LOCK_WAIT`] passed in which no
    /// writer in this process let go of it, or the writer's longest wait
    /// was over ([`LOCK_WAIT_MOST`], 60 s, for an ordinary record; for one
    /// that takes authority away, [`LOCK_WAIT`] from when it began, see
    /// [`LockWait`]). Both bounds are per record, over the two or three
    /// times one append takes the lock. Or an operation on the chain or its
    /// lock still waited at its deadline (on Windows, another program did
    /// not let go of an opportunistic lock on the file). Nothing was
    /// appended or replaced.
    Busy,
    /// The file on disk does not verify at `seq`; nothing was appended.
    Broken { seq: u64, reason: String },
    /// The event could not be encoded, or is too large even without its
    /// detail.
    Encode(String),
    /// A replacement kept the old file as a copy (the filesystem has no hard
    /// links) and found it changed after it was copied: nothing was
    /// replaced, and the copy, the only whole one of the file as it was,
    /// stays. Its text reads as [`Self::Io`]'s.
    OldChanged(String),
}

/// How each [`ChainError`] text starts.
const IO_TEXT: &str = "audit chain I/O: ";
const BUSY_TEXT: &str = "audit chain busy: ";
const BROKEN_TEXT: &str = "audit chain broken at seq ";
const ENCODE_TEXT: &str = "audit chain encoding: ";

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) | Self::OldChanged(message) => write!(f, "{IO_TEXT}{message}"),
            Self::Busy => write!(
                f,
                "{BUSY_TEXT}another writer held its lock, or another program kept the chain or \
                 its lock waiting"
            ),
            Self::Broken { seq, reason } => write!(
                f,
                "{BROKEN_TEXT}{seq}: {reason}; nothing was appended ({RECOVERY_HINT})"
            ),
            Self::Encode(message) => write!(f, "{ENCODE_TEXT}{message}"),
        }
    }
}

/// Whether a text holds a [`ChainError`]'s, as a process that only has
/// orceld's message reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainErrorText {
    /// The chain does not verify ([`RECOVERY_HINT`] is the way back).
    Broken,
    /// Any other chain error: the file, its lock or the event.
    Other,
}

/// The kind of [`ChainError`] whose text is in `message`, if one is.
pub fn chain_error_in(message: &str) -> Option<ChainErrorText> {
    if message.contains(BROKEN_TEXT) {
        return Some(ChainErrorText::Broken);
    }
    [IO_TEXT, BUSY_TEXT, ENCODE_TEXT]
        .iter()
        .any(|text| message.contains(text))
        .then_some(ChainErrorText::Other)
}

impl std::error::Error for ChainError {}

impl From<ChainError> for io::Error {
    fn from(error: ChainError) -> Self {
        io::Error::other(error.to_string())
    }
}

/// Runs `work`, giving up what in it still waits on another program at
/// `deadline`, or [`STEP_GRACE`] from now if that is later. A step that ends
/// given up is counted for this thread, so that the lock it was done under
/// is not taken for let go ([`Held`]).
fn give_up_at<T>(deadline: Instant, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let done = orcel_platform::deadline::bounded(deadline.max(Instant::now() + STEP_GRACE), work);
    if done.as_ref().is_err_and(waited_too_long) {
        note_given_up();
    }
    done
}

/// `error` of `what`; [`ChainError::Busy`] when it was given up at its
/// deadline and left nothing behind. One that names a file it left (a
/// partial copy or a new file whose delete was given up too) keeps its
/// text, so that the file is told. Whether the old file was found changed
/// is for the caller to tell first ([`orcel_platform::swap::found_changed`]
/// sees through a given-up error).
pub(crate) fn io_error(what: &str, error: io::Error) -> ChainError {
    if waited_too_long(&error) && !orcel_platform::swap::left_behind(&error) {
        return ChainError::Busy;
    }
    ChainError::Io(format!("{what}: {error}"))
}

/// The file a chain file follows, as its opening event records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    pub previous_file_id: String,
    pub previous_head_seq: u64,
    pub previous_head_digest: String,
}

impl ChainLink {
    /// The link an opening event records, or `None` for a first file.
    pub(crate) fn of_opening(event: &AuditEvent) -> Result<Option<Self>, String> {
        if event.kind != AuditEventKind::Rotation || event.detail["action"] != "open" {
            return Err("the first record does not open the file".to_owned());
        }
        let previous = event.detail["previous_file_id"]
            .as_str()
            .ok_or("the opening record names no previous file")?;
        if previous == NO_PREVIOUS_FILE {
            return Ok(None);
        }
        let seq = event.detail["previous_head_seq"]
            .as_u64()
            .ok_or("the opening record names no previous head seq")?;
        let digest = event.detail["previous_head_digest"]
            .as_str()
            .ok_or("the opening record names no previous head digest")?;
        Ok(Some(Self {
            previous_file_id: previous.to_owned(),
            previous_head_seq: seq,
            previous_head_digest: digest.to_owned(),
        }))
    }
}

/// An event before the writer gives it its place in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDraft {
    pub at_ms: u64,
    pub kind: AuditEventKind,
    pub request_id: Option<String>,
    pub job_id: Option<String>,
    pub principal_id: Option<String>,
    pub capability: Option<String>,
    pub operation: Option<String>,
    pub authority: Option<DispatchAuthority>,
    pub state: Option<ExecutionState>,
    pub asserted_by_session: bool,
    pub caller_pid: Option<u32>,
    pub caller_image: Option<String>,
    /// Bounded and redacted by the caller; replaced by its digest when the
    /// event would pass [`MAX_EVENT_BYTES`].
    pub detail: Value,
}

impl EventDraft {
    /// A draft of `kind` stamped now, with no request fields. Everything
    /// orceld writes is a claim of the user session (C-27 e), so
    /// `asserted_by_session` starts true.
    pub fn new(kind: AuditEventKind, detail: Value) -> Self {
        Self {
            at_ms: now_ms(),
            kind,
            request_id: None,
            job_id: None,
            principal_id: None,
            capability: None,
            operation: None,
            authority: None,
            state: None,
            asserted_by_session: true,
            caller_pid: None,
            caller_image: None,
            detail,
        }
    }
}

/// An event as written, and its anchor's outcome when it was due one.
#[derive(Debug, Clone, PartialEq)]
pub struct Appended {
    pub event: AuditEvent,
    /// Where the event sits: `(log, file id, seq, digest)`.
    pub at: AnchorRef,
    /// `Some` when this event was due an anchor: what the anchorer
    /// answered, or why the anchor event could not be written.
    pub anchor: Option<Result<AnchorOutcome, String>>,
}

pub(crate) fn now_ms() -> u64 {
    #[cfg(test)]
    if let Some(forced) = forced::now_ms() {
        return forced;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The clock a slow holder is timed by.
fn clock() -> Instant {
    #[cfg(test)]
    return Instant::now() + forced::clock_ahead();
    #[cfg(not(test))]
    Instant::now()
}

fn held_wait() -> Duration {
    #[cfg(test)]
    return forced::held_wait();
    #[cfg(not(test))]
    HELD_WAIT
}

fn opening_wait() -> Duration {
    #[cfg(test)]
    if forced::patient_opening() {
        return forced::PATIENT;
    }
    OPENING_ANCHOR_WAIT
}

/// The chain file kept beside the plain log `plain`: `audit.jsonl` keeps
/// `audit-chain.jsonl` (the registered `AUDIT_CHAIN` store).
pub fn chain_path_for(plain: &Path) -> PathBuf {
    let stem = plain
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| "audit".to_owned());
    plain.with_file_name(format!("{stem}-chain.jsonl"))
}

/// SHA-256 of the event's canonical digest input.
pub(crate) fn digest_of(event: &AuditEvent) -> Result<String, String> {
    event
        .digest_input()
        .map(|input| sha256_hex(input.as_bytes()))
        .map_err(|error| format!("{error:?}"))
}

/// Whether `event` is due an anchor: every [`ANCHOR_INTERVAL_EVENTS`]th
/// event, anchor events themselves excepted.
pub(crate) fn anchor_due(event: &AuditEvent) -> bool {
    event.kind != AuditEventKind::Anchor && (event.seq + 1) % ANCHOR_INTERVAL_EVENTS == 0
}

/// One step of reading a chain file.
pub(crate) enum Step {
    /// A whole line that chains; its length in bytes.
    Event(Box<AuditEvent>, u64),
    End,
    /// Bytes after the last line end.
    Torn(Vec<u8>),
    /// A whole line that does not chain, or an oversized one.
    Broken(String),
}

/// Reads a chain file line by line from a known position, checking each
/// event against the one before.
pub(crate) struct Scanner<R> {
    reader: R,
    pub next_seq: u64,
    pub head: String,
    pub file_id: Option<String>,
    pub link: Option<ChainLink>,
    /// The holder's anchor reset record digest the opening names.
    pub reset: Option<String>,
}

impl<R: BufRead> Scanner<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader,
            next_seq: 0,
            head: GENESIS_PREV_DIGEST.to_owned(),
            file_id: None,
            link: None,
            reset: None,
        }
    }

    fn resume(reader: R, cursor: &Cursor) -> Self {
        Self {
            reader,
            next_seq: cursor.next_seq,
            head: cursor.head.clone(),
            file_id: cursor.file_id.clone(),
            link: cursor.link.clone(),
            reset: cursor.reset.clone(),
        }
    }

    pub(crate) fn step(&mut self) -> io::Result<Step> {
        let mut line = Vec::new();
        let read = self
            .reader
            .by_ref()
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(Step::End);
        }
        if line.len() > MAX_LINE_BYTES {
            return Ok(Step::Broken(format!(
                "a line longer than {MAX_LINE_BYTES} bytes"
            )));
        }
        if line.last() != Some(&b'\n') {
            return Ok(Step::Torn(line));
        }
        let length = line.len() as u64;
        match self.check(&line[..line.len() - 1]) {
            Ok((event, link)) => {
                if event.seq == 0 {
                    self.file_id = Some(event.digest.clone());
                    self.link = link;
                    self.reset = event.detail["anchor_reset"]["event_digest"]
                        .as_str()
                        .map(str::to_owned);
                }
                self.next_seq += 1;
                self.head.clone_from(&event.digest);
                Ok(Step::Event(Box::new(event), length))
            }
            Err(reason) => Ok(Step::Broken(reason)),
        }
    }

    /// The event on `line` if it is the next link of the chain, and, for an
    /// opening event, the file it follows.
    pub(crate) fn check(&self, line: &[u8]) -> Result<(AuditEvent, Option<ChainLink>), String> {
        let event: AuditEvent =
            serde_json::from_slice(line).map_err(|error| format!("not an audit event: {error}"))?;
        if event.contract != AuditEvent::CONTRACT {
            return Err(format!("contract {:?}", event.contract));
        }
        if event.seq != self.next_seq {
            return Err(format!(
                "seq {} where {} was next (a record removed, added or moved)",
                event.seq, self.next_seq
            ));
        }
        let link = if event.seq == 0 {
            let link = ChainLink::of_opening(&event)?;
            let expected = link.as_ref().map_or(GENESIS_PREV_DIGEST, |link| {
                link.previous_head_digest.as_str()
            });
            if event.prev_digest != expected {
                return Err(
                    "the opening record's prev_digest is not the head it follows".to_owned(),
                );
            }
            link
        } else {
            if event.prev_digest != self.head {
                return Err("prev_digest is not the previous record's digest".to_owned());
            }
            None
        };
        if digest_of(&event)? != event.digest {
            return Err("digest does not match the record (edited)".to_owned());
        }
        Ok((event, link))
    }
}

/// This writer's view of the file: everything before `len` verified.
#[derive(Clone)]
struct Cursor {
    verified: bool,
    len: u64,
    next_seq: u64,
    head: String,
    file_id: Option<String>,
    link: Option<ChainLink>,
    /// The holder's reset record digest the file's opening names.
    reset: Option<String>,
    /// The file starts from the holder's pending owner reset and its
    /// opening record is not anchored yet: it is anchored before anything
    /// else is appended, so no other file naming the same reset is adopted.
    opening_unanchored: bool,
    /// Why this chain refuses further records: the anchor holder refused a
    /// file that does not continue the one it holds anchors of, or this
    /// file conflicts with the head the holder holds. Fail closed until the
    /// operator restores the file the holder knows.
    refused: Option<String>,
    /// The file was read from its start and not yet checked against what the
    /// holder holds. A sync that fails leaves the check owed.
    check_owed: bool,
    /// The holder was asked since the check is owed: asking again is bounded.
    holder_asked: bool,
    /// There is a holder: since the check is owed it answered, or was not
    /// given the time to. No answer is then no reason to go without the check.
    holder_answered: bool,
    /// The holder took too long: it is not asked before this.
    ask_after: Option<Instant>,
    /// The file that was being read when this cursor last started over with
    /// one, and why it was refused: still so while it is that file, until the
    /// holder answers (and so is `opening_unanchored`). One file is
    /// remembered: reading part of another and starting over again forgets
    /// it.
    carried: Option<Carried>,
}

/// What a cursor that started over remembers of the file it read.
#[derive(Clone)]
struct Carried {
    file_id: String,
    refused: Option<String>,
    /// How far it was read, and the digest of the last record.
    next_seq: u64,
    head: String,
}

impl Cursor {
    fn empty() -> Self {
        Self {
            verified: false,
            len: 0,
            next_seq: 0,
            head: GENESIS_PREV_DIGEST.to_owned(),
            file_id: None,
            link: None,
            reset: None,
            opening_unanchored: false,
            refused: None,
            check_owed: true,
            holder_asked: false,
            holder_answered: false,
            ask_after: None,
            carried: None,
        }
    }

    /// Reads the file from its start next, whichever it then is.
    fn start_over(&mut self) {
        let mut opening_unanchored = self.opening_unanchored;
        let mut carried = self.carried.take();
        if let Some(file_id) = self.file_id.take() {
            let mut now = Carried {
                file_id,
                refused: self.refused.take(),
                next_seq: self.next_seq,
                head: self.head.clone(),
            };
            match carried {
                Some(before) if before.file_id == now.file_id => {
                    now.refused = now.refused.or(before.refused);
                    if before.next_seq > now.next_seq {
                        (now.next_seq, now.head) = (before.next_seq, before.head);
                    }
                }
                Some(_) => opening_unanchored = false,
                None => {}
            }
            carried = Some(now);
        }
        *self = Self {
            opening_unanchored,
            carried,
            ..self.another_file()
        };
    }

    /// Refuses the file `file_id`, also when this cursor has to read it again,
    /// but not another one that it reads by now.
    fn refuse(&mut self, file_id: &str, reason: String) {
        match (self.file_id.as_deref(), &mut self.carried) {
            (Some(read), _) if read == file_id => self.refused = Some(reason),
            (Some(_), _) => {}
            (None, Some(carried)) if carried.file_id == file_id => carried.refused = Some(reason),
            (None, carried) => {
                *carried = Some(Carried {
                    file_id: file_id.to_owned(),
                    refused: Some(reason),
                    next_seq: 0,
                    head: GENESIS_PREV_DIGEST.to_owned(),
                });
            }
        }
    }

    /// The last records (seq and digest) that were read of the file `file_id`.
    fn heads_of(&self, file_id: &str) -> Vec<(u64, String)> {
        let here = self.file_id.as_deref() == Some(file_id);
        let here = here.then(|| (self.next_seq, self.head.clone()));
        let carried = self.carried.as_ref().filter(|it| it.file_id == file_id);
        let carried = carried.map(|it| (it.next_seq, it.head.clone()));
        let heads = here.into_iter().chain(carried);
        heads
            .filter_map(|(next_seq, head)| Some((next_seq.checked_sub(1)?, head)))
            .collect()
    }

    /// Reads another file from its start. What the holder did since the check
    /// is owed holds for it too.
    fn another_file(&self) -> Self {
        Self {
            holder_asked: self.holder_asked,
            holder_answered: self.holder_answered,
            ask_after: self.ask_after,
            ..Self::empty()
        }
    }
}

/// What the check against the holder needs of the records read.
#[derive(Default)]
struct Seen {
    digest_at_held: Option<String>,
    opening_anchored: bool,
}

impl Seen {
    fn note(&mut self, event: &AuditEvent, held: Option<&HeldState>) {
        if held
            .and_then(|held| held.anchor.as_ref())
            .is_some_and(|held| held.seq == event.seq)
        {
            self.digest_at_held = Some(event.digest.clone());
        }
        self.opening_anchored |= anchors_opening(event);
    }

    /// Notes the records of `file` that earlier, failed syncs read up to
    /// `cursor`. They are read again each time: nothing else shows that they
    /// are still the ones that were read.
    fn note_read(
        &mut self,
        mut file: &File,
        cursor: &Cursor,
        held: Option<&HeldState>,
    ) -> Result<(), ChainError> {
        let failed = |error| io_error("read the chain", error);
        file.rewind().map_err(failed)?;
        let mut scanner = Scanner::new(BufReader::new(file.take(cursor.len)));
        while let Step::Event(event, _) = scanner.step().map_err(failed)? {
            self.note(&event, held);
        }
        if (scanner.next_seq, &scanner.head) != (cursor.next_seq, &cursor.head) {
            return Err(ChainError::Broken {
                seq: scanner.next_seq,
                reason: "the records are not the ones this writer read".to_owned(),
            });
        }
        Ok(())
    }
}

fn refused_by_holder(reason: &str) -> String {
    format!("the anchor holder refused this file: {reason}")
}

/// Whether `event` records that the holder holds the file's opening.
fn anchors_opening(event: &AuditEvent) -> bool {
    event.kind == AuditEventKind::Anchor
        && event.detail["anchor"]["seq"] == 0
        && event.detail["status"] == "anchored"
}

/// Why the current file conflicts with `held`, the anchor the holder holds
/// for this log, or `None` when it continues it: the same file holding that
/// record, or a file linked to the held file at or past the held seq.
pub(crate) fn held_conflict(
    held: &AnchorRef,
    file_id: &str,
    link: Option<&ChainLink>,
    next_seq: u64,
    digest_at_held: Option<&str>,
) -> Option<String> {
    if held.file_id == file_id {
        if held.seq >= next_seq {
            return Some(format!(
                "the anchor holder holds seq {} of this file, past its end (records were cut)",
                held.seq
            ));
        }
        if digest_at_held != Some(held.digest.as_str()) {
            return Some(format!(
                "the record at seq {} is not the one the anchor holder holds",
                held.seq
            ));
        }
        return None;
    }
    match link {
        Some(link) if link.previous_file_id == held.file_id => {
            if link.previous_head_seq > held.seq
                || (link.previous_head_seq == held.seq && link.previous_head_digest == held.digest)
            {
                None
            } else {
                Some(
                    "this file links to the held file at a head before, or other than, the \
                     anchored record"
                        .to_owned(),
                )
            }
        }
        _ => Some(
            "this file does not continue the file the anchor holder holds anchors of \
             (the chain was replaced, not continued)"
                .to_owned(),
        ),
    }
}

/// The opening event of the file at `path`, if it has a whole first line,
/// opened by `deadline`.
fn opening_of(
    path: &Path,
    deadline: Instant,
) -> io::Result<Option<(AuditEvent, Option<ChainLink>)>> {
    let file = match give_up_at(deadline, || File::open(path)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut scanner = Scanner::new(BufReader::new(file));
    Ok(match scanner.step()? {
        Step::Event(event, _) => Some((*event, scanner.link)),
        _ => None,
    })
}

/// Appends to one chain file. Every writer of the file, in this process or
/// another, takes the file's OS lock for each append.
pub struct ChainWriter {
    path: PathBuf,
    lock_path: PathBuf,
    log: String,
    /// Threads sharing this writer wait here first, in the order they came,
    /// before they take the cursor.
    entry: FairTurn,
    cursor: Mutex<Cursor>,
    anchorer: RwLock<Arc<dyn Anchorer>>,
    /// Where the answer of an ask that took too long comes.
    late: Mutex<Option<mpsc::Receiver<Option<HeldState>>>>,
}

impl fmt::Debug for ChainWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainWriter")
            .field("path", &self.path)
            .field("log", &self.log)
            .finish_non_exhaustive()
    }
}

fn lock_path_of(path: &Path) -> PathBuf {
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    PathBuf::from(lock_name)
}

/// A first-come-first-served turn with a bounded wait: the waiters are
/// served in the order they asked, so a writer that lets go and asks again
/// at once goes behind everyone already waiting, and one that waits gives
/// up only when its own deadline passes. The inner mutex is held only to
/// take a place, leave it or check it, never while anything else is waited
/// for, so it is never part of a lock order.
pub(crate) struct FairTurn {
    queue: Mutex<Queue>,
    changed: std::sync::Condvar,
}

#[derive(Default)]
struct Queue {
    /// The next waiter's number.
    next: u64,
    /// Who waits, in the order they asked; the first is served next.
    waiting: std::collections::VecDeque<u64>,
    /// Whether someone has the turn.
    taken: bool,
}

/// One's turn, given back when dropped (also when unwinding from a panic,
/// so a panic while it is had never leaves it taken).
pub(crate) struct Turn<'a>(&'a FairTurn);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.queue().taken = false;
        self.0.changed.notify_all();
    }
}

impl FairTurn {
    pub(crate) fn new() -> Self {
        Self {
            queue: Mutex::new(Queue::default()),
            changed: std::sync::Condvar::new(),
        }
    }

    /// The queue. Nothing panics while it is held, but a poisoned one is
    /// still whole (every change to it is one step), so it is used anyway.
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Waits in line for the turn until `deadline`, then gives up with
    /// [`ChainError::Busy`] and leaves the line.
    #[cfg(test)]
    pub(crate) fn take(&self, deadline: Instant) -> Result<Turn<'_>, ChainError> {
        self.take_until(|| deadline)
    }

    /// Waits in line as `take` does, with a deadline that may move:
    /// `deadline` is asked again each time this waiter wakes, never while the
    /// queue is held.
    fn take_until(&self, deadline: impl Fn() -> Instant) -> Result<Turn<'_>, ChainError> {
        let me = {
            let mut queue = self.queue();
            let me = queue.next;
            queue.next = queue.next.wrapping_add(1);
            queue.waiting.push_back(me);
            me
        };
        loop {
            let deadline = deadline();
            let mut queue = self.queue();
            if !queue.taken && queue.waiting.front() == Some(&me) {
                queue.waiting.pop_front();
                queue.taken = true;
                return Ok(Turn(self));
            }
            let now = Instant::now();
            if now >= deadline {
                queue.waiting.retain(|waiter| *waiter != me);
                // Whoever is first now may be free to go.
                drop(queue);
                self.changed.notify_all();
                return Err(ChainError::Busy);
            }
            // Whatever changed meanwhile is checked again above, so no
            // wake-up is lost while the queue is not held.
            drop(
                self.changed
                    .wait_timeout(queue, deadline - now)
                    .map(|(queue, _)| queue)
                    .unwrap_or_else(|poisoned| poisoned.into_inner().0),
            );
        }
    }

    /// How many wait in line (not counting who has the turn).
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.queue().waiting.len()
    }
}

/// How long after this process let go of the OS lock taking it again counts
/// as passing it straight on: about as long as another process's writer
/// sleeps between tries.
const HANDOFF: Duration = Duration::from_millis(3);
/// How long this process passes the OS lock straight on from writer to
/// writer before it leaves it free for a moment, so writers in other
/// processes (which poll it) get it too. This process cannot tell whether
/// anyone else is waiting, so the pause is paid whether or not anyone is:
/// a writer appending back to back, even a single thread in a tight loop,
/// loses about 4 to 6 ms in every 50 ms (roughly 10%).
const PASS_ON_BUDGET: Duration = Duration::from_millis(50);

/// One chain's turn in this process, and how this process has been passing
/// its OS lock on.
struct PathTurn {
    turn: FairTurn,
    /// Changed only by whoever has `turn`; also read by writers waiting for
    /// it, for when to give up (see [`Patience`]).
    passing: Mutex<Passing>,
}

#[derive(Default)]
struct Passing {
    /// When this process last let go of the OS lock.
    released: Option<Instant>,
    /// Since when it has been passing it straight on, if it has.
    since: Option<Instant>,
}

impl PathTurn {
    fn passing(&self) -> MutexGuard<'_, Passing> {
        self.passing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Writers of one chain in this process take their turn here first, in the
/// order they came, so the OS lock is contended by one thread per process
/// and no thread starves waiting for it. One turn per chain path, made once
/// and kept for the process's life.
fn process_turn(lock_path: &Path) -> &'static PathTurn {
    type Turns = Mutex<std::collections::HashMap<PathBuf, &'static PathTurn>>;
    static TURNS: std::sync::OnceLock<Turns> = std::sync::OnceLock::new();
    let turns = TURNS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let mut turns = turns
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    turns.entry(lock_path.to_path_buf()).or_insert_with(|| {
        Box::leak(Box::new(PathTurn {
            turn: FairTurn::new(),
            passing: Mutex::new(Passing::default()),
        }))
    })
}

/// How many wait for the turn at `lock_path` in this process.
#[cfg(test)]
pub(crate) fn waiting_for_turn(lock_path: &Path) -> usize {
    process_turn(lock_path).turn.waiting()
}

/// When a writer that began to wait for the chain's lock at `started` gives
/// up with [`ChainError::Busy`], if this process last let go of the lock at
/// `released`: [`LOCK_WAIT`] after it began or after the lock was last let go
/// of, whichever is later, and never later than `most` after it began
/// ([`LockWait`]). A line of writers in this process that keeps moving,
/// however slowly each append goes (a slow disk syncing every line), is not
/// a stuck holder; one that holds the lock and does not let go is, and so
/// is a writer in another process that does not. A time past what an
/// `Instant` can hold gives up at once (fail closed).
pub(crate) fn patience_ends(
    started: Instant,
    released: Option<Instant>,
    most: Duration,
) -> Instant {
    let moved = released
        .filter(|released| *released > started)
        .unwrap_or(started);
    let last = started.checked_add(most).unwrap_or(started);
    moved.checked_add(LOCK_WAIT).unwrap_or(started).min(last)
}

/// How long one attempt to take the chain's lock waits, see
/// [`patience_ends`]; it counts from when its record began.
#[derive(Clone, Copy)]
struct Patience {
    path_turn: &'static PathTurn,
    started: Instant,
    most: Duration,
}

impl Patience {
    fn new(lock_path: &Path, budget: Budget) -> Self {
        Self {
            path_turn: process_turn(lock_path),
            started: budget.started,
            most: budget.most,
        }
    }

    /// When to give up, as things are now: later each time a writer in this
    /// process lets go of the lock.
    fn deadline(&self) -> Instant {
        let released = self.path_turn.passing().released;
        patience_ends(self.started, released, self.most)
    }
}

/// The chain's lock: this process's turn, then the file's OS lock, waiting
/// for both together as [`Patience`] says (so a writer queued behind others
/// in this process can get [`ChainError::Busy`] too, but only once the line
/// stopped moving or its longest wait is over: the turn is served in
/// order); released when dropped, including
/// when the process dies. On Windows the lock file is open to nobody who
/// would delete or rename it meanwhile, so no other lock file can take its
/// name while it is held.
struct Held {
    file: File,
    path_turn: &'static PathTurn,
    _turn: Turn<'static>,
    /// What is done under the lock and can wait on another program is given
    /// up at this deadline ([`give_up_at`]): the one [`Patience`] gave once
    /// this writer had this process's turn, that is [`LOCK_WAIT`] after the
    /// lock was last let go of in this process or after the record began,
    /// whichever is later, and never later than the record's longest wait
    /// ([`patience_ends`]). It stays where it is while the lock is held, as
    /// nobody else in this process lets go of the lock meanwhile. It may be
    /// near, or past, when the lock is had (a writer that got its turn near
    /// its longest wait): each step still gets [`STEP_GRACE`].
    deadline: Instant,
    /// The thread that took the lock, and how many steps it had given up
    /// then ([`given_up_steps`]).
    holder: std::thread::ThreadId,
    given_up_before: u64,
}

impl Drop for Held {
    fn drop(&mut self) {
        // A holder that gave up a step did not let go in time: that is not a
        // release, so it gives the writers queued behind it no more time
        // (giving up is not a release, see `patience_ends`). One dropped on
        // another thread than it was taken on cannot be told, and is not
        // counted as one either.
        let gave_up = std::thread::current().id() != self.holder
            || given_up_steps() != Some(self.given_up_before);
        if !gave_up {
            // The OS lock goes with `file`, just after this and before the
            // turn is given back.
            self.path_turn.passing().released = Some(Instant::now());
        }
    }
}

thread_local! {
    /// How many steps this thread gave up at their deadline.
    static GIVEN_UP_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many steps this thread gave up at their deadline ([`give_up_at`],
/// [`swap_by`]); `None` once its thread-locals are gone.
fn given_up_steps() -> Option<u64> {
    GIVEN_UP_STEPS.try_with(std::cell::Cell::get).ok()
}

/// Counts a step this thread gave up, for [`Held`]'s drop.
fn note_given_up() {
    let _ = GIVEN_UP_STEPS.try_with(|steps| steps.set(steps.get().wrapping_add(1)));
}

/// The chain's lock at `lock_path` ([`Held`]), giving up with
/// [`ChainError::Busy`] as `patience` says.
fn lock_until(lock_path: &Path, patience: Patience) -> Result<Held, ChainError> {
    let path_turn = patience.path_turn;
    let turn = path_turn.turn.take_until(|| patience.deadline())?;
    // Nobody in this process lets go of the lock while this has the turn, so
    // from here the deadline stays where it is.
    let deadline = patience.deadline();
    // The OS lock is not served in order: a writer here that takes it the
    // moment the last one let go wins against writers in other processes,
    // which poll it. So after passing it straight on for a while, this
    // process leaves it free for longer than they sleep between tries,
    // also when nobody else is waiting (see PASS_ON_BUDGET).
    let passed_on = {
        let passing = path_turn.passing();
        passing.released.is_some_and(|at| at.elapsed() < HANDOFF)
            && passing
                .since
                .is_some_and(|since| since.elapsed() >= PASS_ON_BUDGET)
    };
    if passed_on {
        let pause = Duration::from_millis(POLL_MAX_MS + 1 + jitter_ms(2));
        std::thread::sleep(pause.min(deadline.saturating_duration_since(Instant::now())));
    }
    let file = os_lock(lock_path, deadline)?;
    {
        let mut passing = path_turn.passing();
        let straight_on = !passed_on && passing.released.is_some_and(|at| at.elapsed() < HANDOFF);
        if !straight_on {
            passing.since = Some(Instant::now());
        }
    }
    Ok(Held {
        file,
        path_turn,
        _turn: turn,
        deadline,
        holder: std::thread::current().id(),
        given_up_before: given_up_steps().unwrap_or_default(),
    })
}

/// The longest sleep between tries of the OS lock, in ms.
const POLL_MAX_MS: u64 = 3;

/// A number of ms from 0 to `most`, different from call to call, so that
/// writers in several processes do not try in step.
fn jitter_ms(most: u64) -> u64 {
    use std::hash::BuildHasher;
    let random = std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    random % (most + 1)
}

fn os_lock(lock_path: &Path, deadline: Instant) -> Result<File, ChainError> {
    let mut options = crate::open_options();
    options.read(true);
    #[cfg(windows)]
    {
        // FILE_SHARE_READ | FILE_SHARE_WRITE: not FILE_SHARE_DELETE.
        const READ_AND_WRITE: u32 = 0x1 | 0x2;
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, READ_AND_WRITE);
    }
    let file = give_up_at(deadline, || open_itself(&mut options, lock_path))
        .map_err(|error| io_error("open the chain lock", error))?;
    loop {
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => return Ok(file),
            Err(fs4::TryLockError::WouldBlock) if Instant::now() < deadline => {
                // 1 to POLL_MAX_MS ms: as often as before on average, but
                // not in step with another process's writer.
                let pause = Duration::from_millis(1 + jitter_ms(POLL_MAX_MS - 1));
                std::thread::sleep(pause.min(deadline.saturating_duration_since(Instant::now())));
            }
            Err(fs4::TryLockError::WouldBlock) => return Err(ChainError::Busy),
            Err(fs4::TryLockError::Error(error)) => return Err(io_error("lock the chain", error)),
        }
    }
}

/// What a test makes collide on purpose, in its own thread.
#[cfg(test)]
pub(crate) mod forced {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::time::Duration;

    type Action = Box<dyn FnMut() -> std::io::Result<()>>;

    thread_local! {
        static FAULT: RefCell<Option<(&'static str, Action)>> = const { RefCell::new(None) };
        static NOW_MS: Cell<Option<u64>> = const { Cell::new(None) };
        static ASIDE_TOKENS: RefCell<VecDeque<String>> = const { RefCell::new(VecDeque::new()) };
    }

    thread_local! {
        static CLOCK_AHEAD: Cell<Duration> = const { Cell::new(Duration::ZERO) };
        static HELD_WAIT: Cell<Duration> = const { Cell::new(PATIENT) };
        static PATIENT_OPENING: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn now_ms() -> Option<u64> {
        NOW_MS.get()
    }

    pub(super) fn clock_ahead() -> Duration {
        CLOCK_AHEAD.get()
    }

    /// Lets `time` pass for this thread's writers.
    pub(crate) fn pass(time: Duration) {
        CLOCK_AHEAD.set(CLOCK_AHEAD.get() + time);
    }

    /// Long enough for any holder that answers, however busy the machine.
    pub(crate) const PATIENT: Duration = Duration::from_secs(120);

    pub(super) fn held_wait() -> Duration {
        HELD_WAIT.get()
    }

    pub(super) fn patient_opening() -> bool {
        PATIENT_OPENING.get()
    }

    /// Whether this thread's writers wait long for an opening's anchor.
    pub(crate) fn be_patient_with_openings(on: bool) {
        PATIENT_OPENING.set(on);
    }

    /// This thread's writers wait a moment for a holder asked again, until
    /// dropped.
    pub(crate) struct Impatient(());

    impl Impatient {
        pub(crate) fn new() -> Self {
            HELD_WAIT.set(Duration::from_millis(20));
            Self(())
        }
    }

    impl Drop for Impatient {
        fn drop(&mut self) {
            HELD_WAIT.set(PATIENT);
        }
    }

    pub(super) fn aside_token() -> Option<String> {
        ASIDE_TOKENS.with_borrow_mut(VecDeque::pop_front)
    }

    /// What happens or goes wrong at `step`, if anything.
    pub(super) fn step(step: &'static str) -> std::io::Result<()> {
        FAULT.with_borrow_mut(|fault| match fault {
            Some((at, action)) if *at == step => action(),
            _ => Ok(()),
        })
    }

    /// Makes one step fail, or (a panic, which nothing here handles) crash,
    /// in this thread until dropped.
    pub(crate) struct Fault(());

    impl Fault {
        pub(crate) fn at(step: &'static str, crash: bool) -> Self {
            Self::run(step, move || {
                if crash {
                    std::panic::panic_any("crashed");
                }
                Err(std::io::ErrorKind::StorageFull.into())
            })
        }

        /// Runs `action` at the step.
        pub(crate) fn run(
            step: &'static str,
            action: impl FnMut() -> std::io::Result<()> + 'static,
        ) -> Self {
            FAULT.set(Some((step, Box::new(action))));
            Self(())
        }
    }

    impl Drop for Fault {
        fn drop(&mut self) {
            FAULT.set(None);
        }
    }

    /// Stops this thread's clock at `ms` until dropped.
    pub(crate) struct Collisions(());

    impl Collisions {
        pub(crate) fn at(ms: u64) -> Self {
            NOW_MS.set(Some(ms));
            Self(())
        }

        /// The tokens of the next aside names; random again after them.
        pub(crate) fn tokens(&self, tokens: &[&str]) {
            ASIDE_TOKENS.set(tokens.iter().map(|&token| token.to_owned()).collect());
        }

        /// How many of them no aside name has used yet.
        pub(crate) fn tokens_left(&self) -> usize {
            ASIDE_TOKENS.with_borrow(VecDeque::len)
        }
    }

    impl Drop for Collisions {
        fn drop(&mut self) {
            NOW_MS.set(None);
            ASIDE_TOKENS.take();
        }
    }
}

fn aside_token() -> String {
    #[cfg(test)]
    if let Some(token) = forced::aside_token() {
        return token;
    }
    unique_token()
}

/// Nothing outside tests; see [`forced::step`].
fn step(_step: &'static str) -> io::Result<()> {
    #[cfg(test)]
    forced::step(_step)?;
    Ok(())
}

/// A fresh name beside `path`, owned by the chain's registered store
/// (`.quarantine-` and `.recovering-` siblings).
fn aside_name(path: &Path, what: &str) -> String {
    format!(
        "{}.{what}{}-{}-{}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        now_ms(),
        std::process::id(),
        aside_token()
    )
}

/// Runs `keep` on one fresh aside path after another until one is not taken,
/// and returns its name. `keep` must create the path exclusively, so that
/// whatever already has the name is left as it is.
fn keep_aside<T>(
    path: &Path,
    what: &str,
    action: &str,
    keep: impl Fn(&Path) -> io::Result<T>,
) -> Result<(String, T), ChainError> {
    for _ in 0..ASIDE_ATTEMPTS {
        let name = aside_name(path, what);
        match keep(&path.with_file_name(&name)) {
            Ok(kept) => return Ok((name, kept)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) if orcel_platform::swap::found_changed(&error) => {
                return Err(ChainError::OldChanged(format!("{action}: {error}")))
            }
            Err(error) => return Err(io_error(action, error)),
        }
    }
    Err(ChainError::Io(format!(
        "{action}: all {ASIDE_ATTEMPTS} names tried are taken; nothing was moved or replaced"
    )))
}

/// The old file [`replace_file`] keeps.
struct Old {
    file: File,
    /// The kept name's part.
    what: &'static str,
    /// What keeping it is called.
    action: &'static str,
    /// Why it ended.
    stopped: String,
}

/// The chain's place, and its lock: its folder is held before the lock in it
/// is opened. Both share one start: the hold is given up [`LOCK_WAIT`] after
/// it, and the lock is waited for as [`Patience`] says from it.
fn lock_place(path: &Path) -> Result<(Place, Held), ChainError> {
    let lock_path = lock_path_of(path);
    let patience = Patience::new(&lock_path, Budget::from_now(LockWait::Patient));
    let failed = |error| io_error("look at the chain's path", error);
    let place = give_up_at(patience.deadline(), || Place::hold(path)).map_err(failed)?;
    let lock = lock_until(&lock_path, patience)?;
    place.contains(&lock.file).map_err(failed)?;
    Ok((place, lock))
}

/// The chain file at `place`, if there is one, opened by `deadline`.
fn open_old(place: &Place, deadline: Instant) -> Result<Option<File>, ChainError> {
    give_up_at(deadline, || place.open()).map_err(|error| io_error("open the chain", error))
}

/// How [`finish`] opens the new file.
struct Opening<'a> {
    log: &'a str,
    link: Option<&'a ChainLink>,
    reset: Option<Value>,
}

/// What [`prepare`] made ready under the chain's lock: the old file, if any,
/// kept under a fresh name too, and an empty new file beside it. Dropped
/// unused, both names are taken away again (where the filesystem has no hard
/// links, a whole copy of the old file stays).
struct Ready {
    /// The old file, open to be replaced.
    old: Option<File>,
    /// What can wait on another program is given up at this deadline.
    deadline: Instant,
    kept: Option<(String, Kept)>,
    staged: Option<(String, Staged)>,
    /// The opening record's `moved_aside`.
    moved: Option<Value>,
}

impl Ready {
    /// The rename was made: neither name is spare any longer.
    fn landed(&mut self) -> Option<String> {
        self.staged = None;
        self.kept.take().map(|(name, _)| name)
    }

    /// Takes the names made ready away again. Returns what could not be
    /// taken away, if anything, to be told.
    fn undo(&mut self) -> Left {
        let mut left = Vec::new();
        let mut changed = false;
        let deadline = self.deadline;
        if let Some((_, staged)) = self.staged.take() {
            // It names the file and says what happened to it.
            if let Err(error) = give_up_at(deadline, || staged.try_discard()) {
                left.push(error.to_string());
            }
        }
        // Closed first, so that nothing of ours keeps the kept name.
        self.old = None;
        if let Some((_, kept)) = self.kept.take() {
            // It says which name stays, and why.
            if let Err(error) = give_up_at(deadline, || kept.try_remove_spare()) {
                changed = orcel_platform::swap::found_changed(&error);
                left.push(error.to_string());
            }
        }
        Left {
            told: (!left.is_empty())
                .then(|| format!("names beside the chain: {}", left.join("; "))),
            changed,
        }
    }

    /// `error`, telling also what [`Self::undo`] left: an
    /// [`ChainError::OldChanged`] when `changed` (a swap found the old file
    /// changed after it was copied) or when taking the copy away found that.
    fn undone(mut self, error: ChainError, changed: bool) -> ChainError {
        let left = self.undo();
        let changed = changed || left.changed || matches!(error, ChainError::OldChanged(_));
        let error = match left.told {
            Some(told) => ChainError::Io(format!("{error}; {told}")),
            None => error,
        };
        if !changed {
            return error;
        }
        ChainError::OldChanged(match error {
            ChainError::Io(message) | ChainError::OldChanged(message) => message,
            other => other.to_string(),
        })
    }
}

/// What [`Ready::undo`] could not take away, to be told, and whether it
/// found the old file, kept as a copy, changed after it was copied.
struct Left {
    told: Option<String>,
    changed: bool,
}

impl Drop for Ready {
    fn drop(&mut self) {
        // Dropped unused (a reset made ready and not opened), a while after
        // the deadline it was made ready with, maybe.
        self.deadline = self.deadline.max(Instant::now() + LOCK_WAIT);
        let _ = self.undo();
    }
}

/// Every step of putting a new file at `path` but the rename, each of which
/// can be taken back: keeps the old file, if any, under a fresh name (it was
/// opened to be replaced, which shows that it may be) and creates the new
/// file beside it, empty. On an error nothing is kept (or, where the
/// filesystem has no hard links, at most a whole copy). What still waits on
/// another program at `deadline` is given up.
fn prepare(
    place: &Place,
    path: &Path,
    old: Option<Old>,
    deadline: Instant,
) -> Result<Ready, ChainError> {
    const ACTION: &str = "open the new chain file";
    let mut ready = Ready {
        old: None,
        deadline,
        kept: None,
        staged: None,
        moved: None,
    };
    if let Some(old) = old {
        let keep = |to: &Path| give_up_at(deadline, || place.keep(&old.file, to));
        let (name, kept) = keep_aside(path, old.what, old.action, keep)?;
        ready.moved = Some(json!({"file": &name, "stopped": old.stopped}));
        ready.kept = Some((name, kept));
        ready.old = Some(old.file);
    }
    let staged = step("kept")
        .map_err(|error| io_error(ACTION, error))
        .and_then(|()| {
            keep_aside(path, "recovering-", ACTION, |to| {
                give_up_at(deadline, || place.stage(to))
            })
        });
    match staged {
        Ok(staged) => {
            ready.staged = Some(staged);
            Ok(ready)
        }
        Err(error) => Err(ready.undone(error, false)),
    }
}

/// Writes the new file's opening record into what [`prepare`] made ready and
/// swaps it in with one rename. On an error before the rename everything is
/// as it was (where the filesystem has no hard links, a whole copy of the
/// old file stays). Returns the kept name and the new file's id.
fn finish(
    place: &Place,
    path: &Path,
    mut ready: Ready,
    opening: Opening<'_>,
) -> Result<(Option<String>, String), ChainError> {
    const IN_PLACE: &str = "the new chain file was put in place, but";
    const NEXT: &str = "run `orceld audit-verify` before another try";
    match write_and_swap(place, &mut ready, opening) {
        Ok(file_id) => {
            let name = ready.landed();
            step("swapped")
                .and_then(|()| sync_parent_dir(path))
                .map_err(|error| {
                    let kept = name.as_deref().map_or(String::new(), |name| {
                        format!("; the old chain is kept as {name}, beside it: keep that file")
                    });
                    ChainError::Io(format!("{IN_PLACE} not synced: {error}{kept}; {NEXT}"))
                })?;
            Ok((name, file_id))
        }
        Err((error, true, _)) => {
            // Given up, the check could not be made: the file may well be
            // there.
            let found = match error {
                ChainError::Busy => {
                    "whether it is still there could not be checked in time".to_owned()
                }
                error => format!("is not there now ({error})"),
            };
            let kept = match ready.landed() {
                Some(name) => {
                    format!("; the old chain's only name is now {name}, beside it: keep that file")
                }
                None => String::new(),
            };
            Err(ChainError::Io(format!("{IN_PLACE} {found}{kept}; {NEXT}")))
        }
        Err((error, false, changed)) => Err(ready.undone(error, changed)),
    }
}

/// The new file's id, or an error, whether the rename was made, and whether
/// the old file, kept as a copy, was found changed since it was copied.
fn write_and_swap(
    place: &Place,
    ready: &mut Ready,
    opening: Opening<'_>,
) -> Result<String, (ChainError, bool, bool)> {
    const ACTION: &str = "open the new chain file";
    let Opening { log, link, reset } = opening;
    let head = link.map_or(GENESIS_PREV_DIGEST, |link| &link.previous_head_digest);
    let draft = opening_draft(log, link, ready.moved.clone(), reset);
    let (event, line) = event_line(draft, 0, head).map_err(|error| (error, false, false))?;
    let old = ready.old.take();
    let kept = ready.kept.as_ref().map(|(_, kept)| kept);
    let Some((_, staged)) = ready.staged.as_mut() else {
        return Err((
            io_error(ACTION, io::ErrorKind::NotFound.into()),
            false,
            false,
        ));
    };
    let swapped = staged
        .write(&line)
        .and_then(|()| step("staged"))
        .map_err(|error| SwapError {
            error,
            landed: false,
            changed: false,
        })
        .and_then(|()| swap_by(place, staged, old.zip(kept), ready.deadline));
    match swapped {
        Ok(()) => Ok(event.digest),
        Err(SwapError {
            error,
            landed,
            changed,
        }) => Err((io_error(ACTION, error), landed, changed)),
    }
}

/// [`Place::swap`], given up as [`give_up_at`] gives up: then
/// whether the rename was made is told as the swap found it.
fn swap_by(
    place: &Place,
    staged: &Staged,
    old: Option<(File, &Kept)>,
    deadline: Instant,
) -> Result<(), SwapError> {
    match watched(deadline.max(Instant::now() + STEP_GRACE), || {
        place.swap(staged, old)
    }) {
        Ok((Err(failed), true)) => {
            note_given_up();
            Err(SwapError {
                error: given_up(failed.error),
                landed: failed.landed,
                changed: failed.changed,
            })
        }
        Ok((swapped, _)) => swapped,
        // Not tried: the old file is as it was.
        Err(error) => Err(SwapError {
            error,
            landed: false,
            changed: false,
        }),
    }
}

/// Puts a new file with its opening record at `path`, under `lock`:
/// [`prepare`], then [`finish`].
fn replace_file(
    place: &Place,
    path: &Path,
    old: Option<Old>,
    opening: Opening<'_>,
    lock: &Held,
) -> Result<(Option<String>, String), ChainError> {
    let ready = prepare(place, path, old, lock.deadline)?;
    finish(place, path, ready, opening)
}

impl ChainWriter {
    /// A writer for the chain at `path`, named `log` in its anchors (for
    /// example `orceld`). Creates missing parent directories (owner only on
    /// Unix); the file itself is read and created at the first append.
    /// Anchors are local, unanchored markers until [`Self::set_anchorer`].
    /// On Windows a short 8.3 name of an existing file is refused: the lock
    /// named after it would be another file than other writers' lock.
    pub fn open(path: impl Into<PathBuf>, log: &str) -> io::Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            crate::create_parent_dirs(parent)?;
        }
        orcel_platform::swap::is_own_name(&path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("the audit chain {}: {error}", path.display()),
            )
        })?;
        Ok(Self {
            lock_path: lock_path_of(&path),
            path,
            log: log.to_owned(),
            entry: FairTurn::new(),
            cursor: Mutex::new(Cursor::empty()),
            anchorer: RwLock::new(Arc::new(LocalMarker)),
            late: Mutex::new(None),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Who holds this chain's anchors from now on.
    pub fn set_anchorer(&self, anchorer: Arc<dyn Anchorer>) {
        match self.anchorer.write() {
            Ok(mut slot) => *slot = anchorer,
            Err(poisoned) => *poisoned.into_inner() = anchorer,
        }
    }

    fn anchorer(&self) -> Arc<dyn Anchorer> {
        match self.anchorer.read() {
            Ok(slot) => Arc::clone(&slot),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// The cursor and the chain's lock, waiting for both together as
    /// [`Patience`] says, so that every thread sharing this writer gives up
    /// with [`ChainError::Busy`] about [`LOCK_WAIT`] after the lock was last
    /// let go of in this process (or after it began, if later), and none
    /// while the line keeps moving, nor ever after more than
    /// [`LOCK_WAIT_MOST`]: they line up at the writer's entry first, so only
    /// the first in line tries the cursor (which only the short
    /// [`Self::cursor`] takes otherwise). The order is entry, cursor, this
    /// process's turn, OS lock; the entry is let go once the cursor is had.
    /// Every attempt of one record shares its `budget`, so its bound holds
    /// for the whole record, not for each attempt.
    fn cursor_and_lock(
        &self,
        budget: Budget,
    ) -> Result<(MutexGuard<'_, Cursor>, Held), ChainError> {
        let patience = Patience::new(&self.lock_path, budget);
        let entry = self.entry.take_until(|| patience.deadline())?;
        let cursor = loop {
            match self.cursor.try_lock() {
                Ok(cursor) => break cursor,
                // As in `cursor`.
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    let mut cursor = poisoned.into_inner();
                    cursor.verified = false;
                    break cursor;
                }
                Err(std::sync::TryLockError::WouldBlock)
                    if Instant::now() < patience.deadline() =>
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(std::sync::TryLockError::WouldBlock) => return Err(ChainError::Busy),
            }
        };
        drop(entry);
        let lock = lock_until(&self.lock_path, patience)?;
        Ok((cursor, lock))
    }

    fn cursor(&self) -> MutexGuard<'_, Cursor> {
        // A panic while the cursor was held can have left it anywhere: start
        // over from the file.
        self.cursor.lock().unwrap_or_else(|poisoned| {
            let mut cursor = poisoned.into_inner();
            cursor.verified = false;
            cursor
        })
    }

    /// Starts over, as after a failed write or a panic.
    #[cfg(test)]
    pub(crate) fn lose_view(&self) {
        self.cursor().verified = false;
    }

    /// Whether an ask that took too long goes on.
    fn still_asking(&self) -> bool {
        let mut late = self
            .late
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A late answer is dropped: the file may have changed since. That
        // there is a holder is known already.
        let asking = late
            .as_ref()
            .is_some_and(|late| matches!(late.try_recv(), Err(mpsc::TryRecvError::Empty)));
        if !asking {
            *late = None;
        }
        asking
    }

    #[cfg(test)]
    pub(crate) fn asking(&self) -> bool {
        self.still_asking()
    }

    /// Appends `draft`, flushed to disk before this returns. When the event
    /// is due an anchor, asks the anchorer (outside the file lock) and
    /// records its answer as an `anchor` event.
    pub fn append(&self, draft: EventDraft) -> Result<Appended, ChainError> {
        self.append_waiting(draft, LockWait::Patient)
    }

    /// [`Self::append`], waiting for the chain's lock as `wait` says, over
    /// every attempt this record makes to take it, from now: an anchor
    /// marker it makes due gets only what is left of that wait.
    pub fn append_waiting(
        &self,
        draft: EventDraft,
        wait: LockWait,
    ) -> Result<Appended, ChainError> {
        let budget = Budget::from_now(wait);
        self.anchor_opening_if_due(budget)?;
        let (mut appended, link, reset) = self.append_one(draft, None, budget)?;
        if anchor_due(&appended.event) {
            let outcome = self
                .anchorer()
                .anchor(&appended.at, link.as_ref(), reset.as_deref());
            let marker = EventDraft {
                asserted_by_session: false,
                ..EventDraft::new(AuditEventKind::Anchor, outcome.detail(&appended.at))
            };
            // A refusal is recorded even though it stops the chain, and stops
            // it even when it cannot be recorded.
            let refused = matches!(outcome, AnchorOutcome::Refused { .. });
            if let AnchorOutcome::Refused { reason } = &outcome {
                self.cursor()
                    .refuse(&appended.at.file_id, refused_by_holder(reason));
            }
            let refused = refused.then(|| appended.at.clone());
            appended.anchor = Some(
                self.append_one(marker, refused.as_ref(), budget)
                    .map(|_| outcome)
                    .map_err(|error| error.to_string()),
            );
        }
        Ok(appended)
    }

    /// Appends `draft`, also to a refused file when it records the holder's
    /// refusal of the anchor `refused`.
    fn append_one(
        &self,
        draft: EventDraft,
        refused: Option<&AnchorRef>,
        budget: Budget,
    ) -> Result<(Appended, Option<ChainLink>, Option<String>), ChainError> {
        let record_refusal = refused.is_some();
        let (mut cursor, lock) = self.cursor_and_lock(budget)?;
        let deadline = lock.deadline;
        match refused {
            Some(refused) => self.sync_to_record(&mut cursor, refused, deadline)?,
            None => self.sync(&mut cursor, deadline)?,
        }
        if let (Some(reason), false) = (&cursor.refused, record_refusal) {
            return Err(ChainError::Broken {
                seq: cursor.next_seq,
                reason: format!("refused: {reason}"),
            });
        }
        if cursor.opening_unanchored && !record_refusal {
            return Err(ChainError::Io(
                "the opening record after an owner reset is not anchored yet; nothing was appended"
                    .to_owned(),
            ));
        }
        if draft.kind == AuditEventKind::Anchor && record_refusal {
            let reason = draft.detail["reason"].as_str().unwrap_or_default();
            cursor.refused = Some(refused_by_holder(reason));
        }
        let appended = self.write_event(&mut cursor, draft, deadline)?;
        Ok((appended, cursor.link.clone(), cursor.reset.clone()))
    }

    /// Anchors the opening record of a file that starts from the holder's
    /// pending owner reset, before any other record, and records the answer.
    /// The holder is asked with neither the file lock nor the cursor held,
    /// and for at most [`OPENING_ANCHOR_WAIT`], so a hung holder never stalls
    /// other writers or this one for long. A refusal fails the chain closed;
    /// no answer in time, or an unavailable holder, refuses this append and
    /// the next one tries again.
    fn anchor_opening_if_due(&self, budget: Budget) -> Result<(), ChainError> {
        let pending = {
            let (mut cursor, lock) = self.cursor_and_lock(budget)?;
            self.sync(&mut cursor, lock.deadline)?;
            match (&cursor.file_id, cursor.opening_unanchored, &cursor.refused) {
                (Some(file_id), true, None) => Some((file_id.clone(), cursor.reset.clone())),
                _ => None,
            }
        };
        let Some((file_id, reset)) = pending else {
            return Ok(());
        };
        let at = AnchorRef {
            log: self.log.clone(),
            digest: file_id.clone(),
            file_id,
            seq: 0,
        };
        let outcome = ask_within(self.anchorer(), at.clone(), reset, opening_wait());
        if let AnchorOutcome::Unanchored { reason } = &outcome {
            return Err(ChainError::Io(format!(
                "the opening record after an owner reset must be anchored first, and the anchor \
                 holder did not hold it: {reason}"
            )));
        }
        let (mut cursor, lock) = self.cursor_and_lock(budget)?;
        let deadline = lock.deadline;
        match &outcome {
            AnchorOutcome::Refused { .. } => self.sync_to_record(&mut cursor, &at, deadline)?,
            _ => self.sync(&mut cursor, deadline)?,
        }
        if cursor.file_id.as_deref() != Some(at.file_id.as_str()) || !cursor.opening_unanchored {
            // Another writer recorded it, or the file changed meanwhile.
            return Ok(());
        }
        self.write_event(
            &mut cursor,
            EventDraft {
                asserted_by_session: false,
                ..EventDraft::new(AuditEventKind::Anchor, outcome.detail(&at))
            },
            deadline,
        )?;
        cursor.opening_unanchored = false;
        if let AnchorOutcome::Refused { reason } = outcome {
            let reason = refused_by_holder(&reason);
            cursor.refused = Some(reason.clone());
            return Err(ChainError::Broken {
                seq: cursor.next_seq,
                reason: format!("refused: {reason}"),
            });
        }
        Ok(())
    }

    /// Brings `cursor` to the file's end under the lock: follows a linked
    /// replacement, verifies what was added since, quarantines a torn last
    /// line, opens an empty file, and checks a file that was read from its
    /// start, in this sync or in ones that failed, against what the holder
    /// holds. An error leaves `cursor` where it got to and the check owed, so
    /// nothing of the caller's is appended before a check was made.
    ///
    /// Asking is a round trip to the authority service for orceld: one for a
    /// file, and after a failed sync, or while a kept refusal meets no answer,
    /// one per sync until the check is made.
    ///
    /// A holder that gives no answer has nothing to check against (there may
    /// be none) and is not asked again; but once it answered while the check
    /// was owed, the check waits for its next answer.
    ///
    /// The holder is asked with the file lock held, as an older answer could
    /// miss an anchor or a reset that came after it. The first time it is
    /// waited for as long as it takes (it bounds itself), as a new process
    /// always did. While the check stays owed it is asked again for at most
    /// [`HELD_WAIT`], and after it took longer than that not at all for
    /// [`HELD_BACK_OFF`], nor while an earlier ask goes on: the append is then
    /// refused, never made unchecked, and other writers get the lock. What it
    /// would have answered is not known, so from then on no answer is not
    /// taken for no holder: the refusals end when it answers, or when orceld
    /// restarts.
    ///
    /// Opening the file is given up when it still waits at `deadline`, the
    /// lock's.
    fn sync(&self, cursor: &mut Cursor, deadline: Instant) -> Result<(), ChainError> {
        self.sync_to_end(cursor, deadline)?.map_or(Ok(()), Err)
    }

    /// [`Self::sync`] to record that the holder refused the anchor `refused`:
    /// also where only the check stands in the way, because the holder gives
    /// no answer, so that the refusal outlives this process. Then only if the
    /// file, read from its start, holds the record the anchor names (which no
    /// other file does) and the last one this writer had read of it.
    fn sync_to_record(
        &self,
        cursor: &mut Cursor,
        refused: &AnchorRef,
        deadline: Instant,
    ) -> Result<(), ChainError> {
        let mut wanted = cursor.heads_of(&refused.file_id);
        wanted.push((refused.seq, refused.digest.clone()));
        let Some(unchecked) = self.sync_to_end(cursor, deadline)? else {
            return Ok(());
        };
        let failed = |error| io_error("read the chain", error);
        let file = give_up_at(deadline, || File::open(&self.path)).map_err(failed)?;
        let mut scanner = Scanner::new(BufReader::new(file));
        while let Step::Event(event, _) = scanner.step().map_err(failed)? {
            wanted.retain(|(seq, digest)| (*seq, digest) != (event.seq, &event.digest));
        }
        if wanted.is_empty() {
            Ok(())
        } else {
            Err(unchecked)
        }
    }

    /// [`Self::sync`], and as a value why the check it owes could not be made.
    fn sync_to_end(
        &self,
        cursor: &mut Cursor,
        deadline: Instant,
    ) -> Result<Option<ChainError>, ChainError> {
        if !cursor.verified {
            cursor.start_over();
        }
        if let Some(known) = cursor.file_id.clone() {
            match opening_of(&self.path, deadline)
                .map_err(|error| io_error("read the chain", error))?
            {
                Some((opening, _)) if opening.digest == known => {}
                Some((_, Some(link))) if link.previous_file_id == known => {
                    // Moved aside and continued by a linked file, which must
                    // keep every record this writer verified.
                    let verified_head = cursor.next_seq.saturating_sub(1);
                    if link.previous_head_seq < verified_head
                        || (link.previous_head_seq == verified_head
                            && link.previous_head_digest != cursor.head)
                    {
                        return Err(ChainError::Broken {
                            seq: cursor.next_seq,
                            reason: format!(
                                "the linked file continues from seq {}, before the head this \
                                 writer verified (seq {verified_head}): records were dropped",
                                link.previous_head_seq
                            ),
                        });
                    }
                    *cursor = cursor.another_file();
                }
                Some(_) => {
                    return Err(ChainError::Broken {
                        seq: cursor.next_seq,
                        reason: "the chain file was replaced by a file that does not link to it"
                            .to_owned(),
                    })
                }
                None => {
                    return Err(ChainError::Broken {
                        seq: cursor.next_seq,
                        reason: "the chain file was removed or emptied".to_owned(),
                    })
                }
            }
        }
        let file = match give_up_at(deadline, || File::open(&self.path)) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(io_error("open the chain", error)),
        };
        // A name in another folder would have a lock of its own. Checked
        // under the lock, which a replacement holds while the old file has
        // its kept name too; a name a crash leaves beside the chain passes.
        // A crash during a legacy state migration can leave a name of the
        // chain in a `legacy-import-*` folder, but `legacy::gate` keeps
        // orceld from starting until a rerun of the migration clears it, so
        // no writer that should run is refused for it.
        if let Some(file) = &file {
            orcel_platform::swap::named_only_in_its_folder(file, &self.path)
                .map_err(|error| io_error("open the chain", error))?;
        }
        let end = match &file {
            Some(file) => file
                .metadata()
                .map_err(|error| io_error("read the chain's size", error))?
                .len(),
            None => 0,
        };
        if end < cursor.len {
            return Err(ChainError::Broken {
                seq: cursor.next_seq,
                reason: format!(
                    "the file shrank from {} to {end} bytes (records were cut)",
                    cursor.len
                ),
            });
        }
        // A writer that read the file from its start (a new process, or a
        // linked replacement) checks it against the anchor the holder holds.
        let held = if cursor.check_owed {
            self.ask_held(cursor)
        } else {
            Ok(None)
        };
        let answer = held.as_ref().ok().and_then(Option::as_ref);
        let read_before = cursor.clone();
        let mut seen = Seen::default();
        let mut torn = None;
        if let Some(mut file) = file.as_ref().filter(|_| end > cursor.len) {
            file.seek(SeekFrom::Start(cursor.len))
                .map_err(|error| io_error("read the chain", error))?;
            let mut scanner = Scanner::resume(BufReader::new(file), cursor);
            loop {
                match scanner
                    .step()
                    .map_err(|error| io_error("read the chain", error))?
                {
                    Step::Event(event, length) => {
                        seen.note(&event, answer);
                        if anchors_opening(&event) {
                            cursor.opening_unanchored = false;
                        }
                        if event.kind == AuditEventKind::Anchor
                            && event.detail["status"] == LINK_REFUSED
                        {
                            let reason = event.detail["reason"].as_str().unwrap_or_default();
                            cursor.refused = Some(refused_by_holder(reason));
                        }
                        cursor.len += length;
                        cursor.next_seq = scanner.next_seq;
                        cursor.head.clone_from(&scanner.head);
                        cursor.file_id.clone_from(&scanner.file_id);
                        cursor.link.clone_from(&scanner.link);
                        cursor.reset.clone_from(&scanner.reset);
                        cursor.verified = true;
                    }
                    Step::End => break,
                    Step::Broken(reason) => {
                        return Err(ChainError::Broken {
                            seq: cursor.next_seq,
                            reason,
                        })
                    }
                    Step::Torn(bytes) => {
                        // A whole valid event that lost only its line end is
                        // not a torn write; cutting it would delete a record.
                        if scanner.check(&bytes).is_ok() {
                            return Err(ChainError::Broken {
                                seq: cursor.next_seq,
                                reason: "the last record lost its line end, which a crash \
                                         does not do"
                                    .to_owned(),
                            });
                        }
                        torn = Some(bytes);
                        break;
                    }
                }
            }
        }
        if let (Some(file), Some(_), true) = (&file, answer, read_before.len > 0) {
            seen.note_read(file, &read_before, answer)?;
        }
        cursor.verified = true;
        if let Some(bytes) = torn {
            self.quarantine_tail(cursor, &bytes, deadline)?;
        }
        self.open_file_if_empty(cursor, deadline)?;
        let (true, Some(file_id)) = (cursor.check_owed, cursor.file_id.clone()) else {
            return Ok(None);
        };
        let carried = cursor
            .carried
            .as_ref()
            .filter(|carried| carried.file_id == file_id);
        if let Some(held) = answer {
            cursor.opening_unanchored = false;
            let conflict = match (&held.reset, &held.anchor) {
                (Some(reset), _) if cursor.reset.as_deref() == Some(reset.as_str()) => {
                    cursor.opening_unanchored = !seen.opening_anchored;
                    None
                }
                (Some(reset), _) => (cursor.reset.as_deref() != Some(reset.as_str())).then(|| {
                    format!(
                        "the owner reset the anchor holder's anchor (record {reset}); this file \
                         does not start from that reset"
                    )
                }),
                (None, Some(anchor)) => held_conflict(
                    anchor,
                    &file_id,
                    cursor.link.as_ref(),
                    cursor.next_seq,
                    seen.digest_at_held.as_deref(),
                ),
                (None, None) => None,
            };
            if let Some(conflict) = conflict {
                cursor.refused = Some(conflict);
            }
        } else if held.is_err() || cursor.holder_answered {
            let why = held.err().unwrap_or_else(|| {
                "the anchor holder answered before, or took too long to, and does not now"
                    .to_owned()
            });
            return Ok(Some(ChainError::Io(format!(
                "{why}, and this file must be checked against what it holds; nothing was \
                 appended (start the authority service, or, if it was removed, restart orceld)"
            ))));
        } else if let Some(refused) = carried.and_then(|carried| carried.refused.as_ref()) {
            return Ok(Some(ChainError::Broken {
                seq: cursor.next_seq,
                reason: format!("refused: {refused}"),
            }));
        } else {
            cursor.opening_unanchored &= carried.is_some();
        }
        cursor.check_owed = false;
        cursor.holder_asked = false;
        cursor.holder_answered = false;
        cursor.ask_after = None;
        cursor.carried = None;
        Ok(None)
    }

    /// What the holder holds, for the check `cursor` owes; an error when a
    /// holder that was asked before did not answer in time, or is not asked
    /// again yet. At most one ask that took too long goes on at a time.
    fn ask_held(&self, cursor: &mut Cursor) -> Result<Option<HeldState>, String> {
        let started = clock();
        let waits = cursor.ask_after.is_some_and(|after| started < after);
        if waits || (cursor.holder_asked && self.still_asking()) {
            cursor.holder_answered = true;
            return Err("the anchor holder did not answer in time and is asked again soon".into());
        }
        cursor.ask_after = None;
        let anchorer = self.anchorer();
        let held = if cursor.holder_asked {
            let (asked, log) = (Arc::clone(&anchorer), self.log.clone());
            match within(held_wait(), move || asked.held(&log)) {
                Ok(held) => held,
                // Without a thread it is asked as the first time.
                Err(Unanswered::NotAsked(_)) => anchorer.held(&self.log),
                Err(unanswered) => {
                    let reason = unanswered.reason(held_wait());
                    if let Unanswered::Late(answer) = unanswered {
                        cursor.holder_answered = true;
                        cursor.ask_after = Some(clock() + HELD_BACK_OFF);
                        *self
                            .late
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(answer);
                    }
                    return Err(reason);
                }
            }
        } else {
            cursor.holder_asked = true;
            anchorer.held(&self.log)
        };
        if held.is_some() {
            cursor.holder_answered = true;
        } else if clock() >= started + held_wait() {
            cursor.ask_after = Some(clock() + HELD_BACK_OFF);
        }
        Ok(held)
    }

    /// Moves a torn last line aside, cuts it from the chain and records
    /// both in the chain.
    fn quarantine_tail(
        &self,
        cursor: &mut Cursor,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), ChainError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let action = "quarantine the torn tail";
        let (name, mut kept) =
            keep_aside(&self.path, "quarantine-", action, |to| options.open(to))?;
        kept.write_all(bytes)
            .and_then(|()| kept.sync_all())
            .map_err(|error| io_error(action, error))?;
        // The open and the cut are given up when they wait; the flush that
        // follows is not. When the tail is not cut, the copy just made is
        // named: the next try makes another.
        give_up_at(deadline, || {
            let file = OpenOptions::new().write(true).open(&self.path)?;
            file.set_len(cursor.len).map(|()| file)
        })
        .and_then(|file| file.sync_all())
        .map_err(|error| {
            let why = match io_error("cut the torn tail", error) {
                ChainError::Busy => "cut the torn tail: it was given up at its deadline".to_owned(),
                ChainError::Io(text) => text,
                other => other.to_string(),
            };
            ChainError::Io(format!(
                "{why}; {name}, a copy of the torn tail made beside the chain, stays: the tail \
                 is still in the chain, and the next try copies it again, so {name} can be \
                 deleted"
            ))
        })?;
        self.open_file_if_empty(cursor, deadline)?;
        let detail = json!({
            "action": "quarantined_torn_tail",
            "bytes": bytes.len(),
            "sha256": sha256_hex(bytes),
            "quarantine_file": name,
        });
        self.write_event(
            cursor,
            EventDraft {
                asserted_by_session: false,
                ..EventDraft::new(AuditEventKind::Rotation, detail)
            },
            deadline,
        )
        .map(|_| ())
    }

    /// Opens a first file where there is no record.
    fn open_file_if_empty(&self, cursor: &mut Cursor, deadline: Instant) -> Result<(), ChainError> {
        if cursor.next_seq > 0 {
            return Ok(());
        }
        GENESIS_PREV_DIGEST.clone_into(&mut cursor.head);
        self.write_event(cursor, opening_draft(&self.log, None, None, None), deadline)
            .map(|_| ())
    }

    /// Appends `draft`, flushed to disk; opening the file is given up when it
    /// still waits at `deadline`.
    fn write_event(
        &self,
        cursor: &mut Cursor,
        draft: EventDraft,
        deadline: Instant,
    ) -> Result<Appended, ChainError> {
        let (event, line) = event_line(draft, cursor.next_seq, &cursor.head)?;
        // Only the open is given up: once a byte may be written, the write
        // and its flush run to their end, so a given-up append (Busy) wrote
        // nothing. The test step runs after the open, outside its bound.
        let mut file = give_up_at(deadline, || crate::open_options().open(&self.path))
            .map_err(|error| io_error("open the chain", error))?;
        let written = step("writing")
            .and_then(|()| file.write_all(&line))
            .and_then(|()| file.sync_data());
        if let Err(error) = written {
            // Part of the line may be on disk: read the file again next time.
            cursor.verified = false;
            return Err(io_error("write the chain", error));
        }
        cursor.len += line.len() as u64;
        cursor.next_seq += 1;
        cursor.head.clone_from(&event.digest);
        if event.seq == 0 {
            cursor.file_id = Some(event.digest.clone());
        }
        let at = AnchorRef {
            log: self.log.clone(),
            file_id: cursor.file_id.clone().unwrap_or_default(),
            seq: event.seq,
            digest: event.digest.clone(),
        };
        Ok(Appended {
            event,
            at,
            anchor: None,
        })
    }
}

/// `draft` as the event `seq` after `prev_digest`, and its line.
fn event_line(
    draft: EventDraft,
    seq: u64,
    prev_digest: &str,
) -> Result<(AuditEvent, Vec<u8>), ChainError> {
    let field = |value: Option<String>| value.map(|value| field_text(&value, MAX_FIELD_CHARS));
    let mut event = AuditEvent {
        contract: AuditEvent::CONTRACT.to_owned(),
        seq,
        prev_digest: prev_digest.to_owned(),
        at_ms: draft.at_ms,
        kind: draft.kind,
        request_id: field(draft.request_id),
        job_id: field(draft.job_id),
        principal_id: field(draft.principal_id),
        capability: field(draft.capability),
        operation: field(draft.operation),
        authority: draft.authority,
        state: draft.state,
        asserted_by_session: draft.asserted_by_session,
        caller_pid: draft.caller_pid,
        caller_image: draft
            .caller_image
            .map(|image| field_text(&image, MAX_TARGET_CHARS)),
        detail: draft.detail,
        digest: String::new(),
    };
    let mut line = encode(&mut event)?;
    if line.len() >= MAX_EVENT_BYTES {
        let detail = serde_json::to_vec(&event.detail)
            .map_err(|error| ChainError::Encode(error.to_string()))?;
        event.detail = json!({
            "oversized_detail": {"bytes": detail.len(), "sha256": sha256_hex(&detail)},
        });
        line = encode(&mut event)?;
        if line.len() >= MAX_EVENT_BYTES {
            return Err(ChainError::Encode(format!(
                "an event of {} bytes without its detail",
                line.len()
            )));
        }
    }
    line.push(b'\n');
    Ok((event, line))
}

/// Event 0 of a new file: a `rotation` event opening it, linked to the file
/// it follows, with a nonce so that its digest (the file's id) is no other
/// file's.
fn opening_draft(
    log: &str,
    link: Option<&ChainLink>,
    moved: Option<Value>,
    reset: Option<Value>,
) -> EventDraft {
    let detail = json!({
        "action": "open",
        "log": log,
        "contract": AuditEvent::CONTRACT,
        "anchor_interval_events": ANCHOR_INTERVAL_EVENTS,
        "previous_file_id": link.map_or(NO_PREVIOUS_FILE, |link| link.previous_file_id.as_str()),
        "previous_head_seq": link.map(|link| link.previous_head_seq),
        "previous_head_digest": link.map(|link| link.previous_head_digest.as_str()),
        "moved_aside": moved,
        "anchor_reset": reset,
        "nonce": unique_token(),
    });
    EventDraft {
        asserted_by_session: false,
        ..EventDraft::new(AuditEventKind::Rotation, detail)
    }
}

/// What [`move_aside`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedAside {
    /// The old file's new name, beside the chain.
    pub moved_to: String,
    /// The new file's link to the old one (`None` when the old file held no
    /// verifiable record).
    pub link: Option<ChainLink>,
    /// The new file's id.
    pub file_id: String,
}

/// Operator recovery for a chain that does not verify: under the chain's
/// lock, keeps the file as `<chain>.quarantine-moved-<ms>-<pid>-<token>` and
/// opens a new file whose opening event links to the old file's last
/// verifiable record and names where the old file went. Running writers follow the
/// linked file. A continuation, never a clean slate: everything the old
/// file held stays, and the gap is recorded.
pub fn move_aside(path: &Path, log: &str) -> Result<MovedAside, ChainError> {
    let (place, lock) = lock_place(path)?;
    let file = open_old(&place, lock.deadline)?
        .ok_or_else(|| io_error("open the chain", io::ErrorKind::NotFound.into()))?;
    let mut scanner = Scanner::new(BufReader::new(&file));
    let mut stopped = "end".to_owned();
    loop {
        match scanner
            .step()
            .map_err(|error| io_error("read the chain", error))?
        {
            Step::Event(..) => {}
            Step::End => break,
            Step::Torn(_) => {
                "torn tail".clone_into(&mut stopped);
                break;
            }
            Step::Broken(reason) => {
                stopped = format!("broken at seq {}: {reason}", scanner.next_seq);
                break;
            }
        }
    }
    let link = scanner.file_id.clone().map(|file_id| ChainLink {
        previous_file_id: file_id,
        previous_head_seq: scanner.next_seq.saturating_sub(1),
        previous_head_digest: scanner.head.clone(),
    });
    let old = Old {
        file,
        what: "quarantine-moved-",
        action: "move the chain aside",
        stopped: bounded(&stopped, MAX_FIELD_CHARS).into_owned(),
    };
    let opening = Opening {
        log,
        link: link.as_ref(),
        reset: None,
    };
    let (moved_to, file_id) = replace_file(&place, path, Some(old), opening, &lock)?;
    Ok(MovedAside {
        moved_to: moved_to.unwrap_or_default(),
        link,
        file_id,
    })
}

/// What [`open_after_reset`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetOpened {
    /// Where the abandoned file went, if there was one.
    pub moved_to: Option<String>,
    /// The new file's id.
    pub file_id: String,
}

/// After the owner reset the anchor holder's anchor of this log (an
/// elevated, confirmed `orcel audit reset-anchor`): keeps the current file,
/// if any, as `<chain>.quarantine-reset-<ms>-<pid>-<token>` and opens a new
/// first file whose opening record names the reset (`anchor_reset`: the holder's
/// reset record digest and seq). The verifier reports such a file as
/// `reset_by_owner`, never silently intact. [`prepare_reset`], then
/// [`ResetReady::open`].
pub fn open_after_reset(path: &Path, log: &str, reset: Value) -> Result<ResetOpened, ChainError> {
    prepare_reset(path, log)?.open(reset)
}

/// [`open_after_reset`] up to its last step, for a reset that is yet to be
/// asked for and cannot be taken back: under the chain's lock, which it
/// holds until it is opened or dropped, the current file, if any, is opened
/// to be replaced and kept under its `quarantine-reset-` name, and the new
/// file is created beside it, empty. What would make the replacement fail
/// fails here (a file another program has open without sharing it for
/// writing and deletion, a folder that takes no new names, a name too long
/// for either new name, and whatever [`move_aside`] refuses). Only writing
/// the opening record and one rename are left. Dropped unopened, the two
/// names are taken away again (where the filesystem has no hard links, a
/// whole copy of the old file stays).
pub fn prepare_reset(path: &Path, log: &str) -> Result<ResetReady, ChainError> {
    let (place, lock) = lock_place(path)?;
    let old = open_old(&place, lock.deadline)?.map(|file| Old {
        file,
        what: "quarantine-reset-",
        action: "move the abandoned chain aside",
        stopped: "abandoned by an owner anchor reset".to_owned(),
    });
    let ready = prepare(&place, path, old, lock.deadline)?;
    Ok(ResetReady {
        ready,
        _lock: lock,
        place,
        path: path.to_path_buf(),
        log: log.to_owned(),
    })
}

/// A reset [`prepare_reset`] made ready. Dropped in field order: what was
/// made ready is taken away under the lock, in the held folder.
#[must_use]
pub struct ResetReady {
    ready: Ready,
    _lock: Held,
    place: Place,
    path: PathBuf,
    log: String,
}

impl fmt::Debug for ResetReady {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResetReady")
            .field("path", &self.path)
            .field("log", &self.log)
            .finish_non_exhaustive()
    }
}

impl ResetReady {
    /// Opens the new first file, naming `reset` (the holder's reset record),
    /// and puts it at the chain's path with one rename, which is given up when
    /// it still waits [`LOCK_WAIT`] from now.
    pub fn open(self, reset: Value) -> Result<ResetOpened, ChainError> {
        // The lock is let go before the folder.
        let Self {
            mut ready,
            place,
            _lock,
            path,
            log,
        } = self;
        let opening = Opening {
            log: &log,
            link: None,
            reset: Some(reset),
        };
        ready.deadline = Instant::now() + LOCK_WAIT;
        let (moved_to, file_id) = finish(&place, &path, ready, opening)?;
        Ok(ResetOpened { moved_to, file_id })
    }

    /// Gives the reset up (it was not asked for, or refused): takes the
    /// names made ready away again, giving up a delete that still waits
    /// [`LOCK_WAIT`] from now. An error tells which could not be.
    pub fn abandon(self) -> Result<(), ChainError> {
        let Self {
            mut ready,
            place,
            _lock,
            ..
        } = self;
        ready.deadline = Instant::now() + LOCK_WAIT;
        let Left { told, changed } = ready.undo();
        drop(ready);
        drop(_lock);
        drop(place);
        told.map_or(Ok(()), |told| {
            Err(if changed {
                ChainError::OldChanged(told)
            } else {
                ChainError::Io(told)
            })
        })
    }
}

/// Digests `event` and encodes it as one JSON line (without its line end).
fn encode(event: &mut AuditEvent) -> Result<Vec<u8>, ChainError> {
    event.digest = digest_of(event).map_err(ChainError::Encode)?;
    serde_json::to_vec(event).map_err(|error| ChainError::Encode(error.to_string()))
}
