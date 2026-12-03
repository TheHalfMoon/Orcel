//! SG-000108 worker process supervision on Windows.
//!
//! The worker (Node.js running the private browser worker) starts
//! suspended, is assigned to a kill-on-close Job Object with the SG-000074
//! active-process limit, and only then resumes, so neither it nor the engine
//! it launches ever runs outside the job. Inheritance is restricted with
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` to exactly the child's stdin read end,
//! stdout write end and a `NUL` stderr: no other inheritable handle of the
//! host reaches the worker. The job can be inspected (process ids, image
//! paths, OS command lines split with `CommandLineToArgvW`) and is
//! terminated, with confirmation, when supervision ends.

use crate::error::HostError;
use crate::supervise::platform::{Job, OwnedHandle};
use crate::supervise::CleanEnv;
use crate::worker_launch::JobProcess;
use std::ffi::c_void;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, BOOL, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
    STATUS_INFO_LENGTH_MISMATCH, STILL_ACTIVE, UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_ALWAYS, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, SYNCHRONIZE,
};
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
    QueryInformationJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcess, QueryFullProcessImageNameW, ResumeThread,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

/// Process ids the first job snapshot query has room for (twice the job's
/// active-process limit).
const MAX_JOB_SNAPSHOT: usize = 64;

/// Upper bound on the id buffer a snapshot grows to when the OS reports the
/// list does not fit; a job that needs more is refused.
const MAX_JOB_ID_CAPACITY: usize = 1024;

/// How long a snapshot waits for a job's id list to agree with its process
/// count before it fails closed.
const ID_LIST_SETTLE: Duration = Duration::from_secs(2);

/// What to do with one `JobObjectBasicProcessIdList` answer.
#[derive(Debug, PartialEq, Eq)]
enum IdListStep {
    /// Every member is listed.
    Complete,
    /// The list did not fit: query again with room for this many ids.
    Grow(usize),
    /// Fewer ids than members, with room to spare: a member is exiting
    /// (counted but no longer listed). Query again.
    Retry,
    /// The list cannot be read completely: fail closed.
    Refuse,
}

/// Decide from the counts the OS returned (`more_data`: the call failed with
/// `ERROR_MORE_DATA`) whether the id list is complete. A list is used only
/// when it holds at least as many ids as the job has members.
fn id_list_step(more_data: bool, assigned: usize, listed: usize, capacity: usize) -> IdListStep {
    if more_data || (listed >= capacity && assigned > listed) {
        let next = assigned.max(capacity * 2);
        return if next <= MAX_JOB_ID_CAPACITY {
            IdListStep::Grow(next)
        } else {
            IdListStep::Refuse
        };
    }
    if listed > capacity {
        IdListStep::Refuse
    } else if assigned > listed {
        IdListStep::Retry
    } else {
        IdListStep::Complete
    }
}

/// The worker process and its job. Dropping it terminates the job.
pub(crate) struct WorkerProcess {
    job: std::sync::Arc<Job>,
    process: OwnedHandle,
    pid: u32,
}

/// The host's ends of the worker's stdio pipes.
pub(crate) struct WorkerPipes {
    pub stdin: File,
    pub stdout: File,
}

fn platform_error(context: &str) -> HostError {
    HostError::Platform(format!("{context}: {}", std::io::Error::last_os_error()))
}

fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

/// Quote one argument with the rules `CommandLineToArgvW` reverses:
/// backslashes are literal unless they precede a quote, so runs before a
/// quote (or the closing quote) are doubled.
pub(crate) fn quote_argument(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_owned();
    }
    let mut quoted = String::from("\"");
    let mut slashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => slashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(slashes * 2 + 1));
                quoted.push('"');
                slashes = 0;
            }
            _ => {
                quoted.push_str(&"\\".repeat(slashes));
                quoted.push(ch);
                slashes = 0;
            }
        }
    }
    quoted.push_str(&"\\".repeat(slashes * 2));
    quoted.push('"');
    quoted
}

/// Split a command line with the OS function the comparison relies on.
pub(crate) fn split_command_line(line: &[u16]) -> Result<Vec<String>, HostError> {
    let mut terminated: Vec<u16> = line.to_vec();
    terminated.push(0);
    let mut count: i32 = 0;
    // SAFETY: `terminated` is NUL-terminated and outlives the call; the
    // returned block is freed once below.
    let argv = unsafe { CommandLineToArgvW(terminated.as_ptr(), &mut count) };
    if argv.is_null() {
        return Err(platform_error("CommandLineToArgvW"));
    }
    let mut out = Vec::with_capacity(count.max(0) as usize);
    for index in 0..count.max(0) as usize {
        // SAFETY: CommandLineToArgvW returns `count` NUL-terminated strings.
        let arg = unsafe { *argv.add(index) };
        let mut len = 0usize;
        // SAFETY: walk to the terminator of a string owned by the block.
        while unsafe { *arg.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `len` code units are readable.
        let slice = unsafe { std::slice::from_raw_parts(arg, len) };
        out.push(String::from_utf16_lossy(slice));
    }
    // SAFETY: the block came from CommandLineToArgvW and is freed once.
    unsafe { LocalFree(argv as _) };
    Ok(out)
}

struct AttributeList {
    buffer: Vec<u64>,
}

impl AttributeList {
    /// A one-entry attribute list restricting inheritance to `handles`.
    fn handle_list(handles: &[HANDLE]) -> Result<Self, HostError> {
        let mut size = 0usize;
        // SAFETY: a null list with a size query is the documented first call.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
        if size == 0 {
            return Err(platform_error("InitializeProcThreadAttributeList size"));
        }
        let mut list = Self {
            buffer: vec![0u64; size.div_ceil(8)],
        };
        // SAFETY: the buffer is at least `size` bytes and 8-byte aligned.
        if unsafe { InitializeProcThreadAttributeList(list.raw(), 1, 0, &mut size) } == 0 {
            let error = platform_error("InitializeProcThreadAttributeList");
            // Never initialized: Drop must not delete it.
            list.buffer.clear();
            return Err(error);
        }
        // SAFETY: `handles` outlives CreateProcessW (the caller keeps it
        // alive); the size covers exactly the slice.
        if unsafe {
            UpdateProcThreadAttribute(
                list.raw(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr() as *const c_void,
                std::mem::size_of_val(handles),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            let error = platform_error("UpdateProcThreadAttribute(HANDLE_LIST)");
            // SAFETY: the list was initialized above.
            unsafe { DeleteProcThreadAttributeList(list.raw()) };
            list.buffer.clear();
            return Err(error);
        }
        Ok(list)
    }

    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        if !self.buffer.is_empty() {
            // SAFETY: initialized list, deleted exactly once.
            unsafe { DeleteProcThreadAttributeList(self.raw()) };
        }
    }
}

fn inheritable() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1 as BOOL,
    }
}

/// An anonymous pipe whose `child` end is inheritable and whose `host` end
/// is not.
fn pipe(child_reads: bool) -> Result<(OwnedHandle, OwnedHandle), HostError> {
    let attributes = inheritable();
    let mut read: HANDLE = 0;
    let mut write: HANDLE = 0;
    // SAFETY: out-pointers are valid; attributes outlive the call.
    if unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } == 0 {
        return Err(platform_error("CreatePipe"));
    }
    let read = OwnedHandle::new(read).ok_or_else(|| platform_error("CreatePipe read"))?;
    let write = OwnedHandle::new(write).ok_or_else(|| platform_error("CreatePipe write"))?;
    let (child, host) = if child_reads {
        (read, write)
    } else {
        (write, read)
    };
    // SAFETY: valid handle; clears only the inherit flag of the host end.
    if unsafe { SetHandleInformation(host.raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(platform_error("SetHandleInformation"));
    }
    Ok((child, host))
}

fn null_output() -> Result<OwnedHandle, HostError> {
    let attributes = inheritable();
    let name = wide(std::ffi::OsStr::new("NUL"));
    // SAFETY: NUL-terminated name and valid attributes for the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes,
            OPEN_EXISTING,
            0,
            0,
        )
    };
    OwnedHandle::new(handle).ok_or_else(|| platform_error("CreateFileW(NUL)"))
}

/// #438 (test builds only): the worker's stderr into a new file, so a
/// failed launch's reason can be read back.
fn file_output(path: &Path) -> Result<OwnedHandle, HostError> {
    let attributes = inheritable();
    let name = wide(path.as_os_str());
    // SAFETY: NUL-terminated name and valid attributes for the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes,
            CREATE_ALWAYS,
            0,
            0,
        )
    };
    OwnedHandle::new(handle).ok_or_else(|| platform_error("CreateFileW(stderr log)"))
}

/// Start `program args…` suspended in a fresh job with exactly the stdio
/// handles inherited and the given environment, then resume it. Stderr goes
/// to `NUL`, or (test builds only, #438) to `stderr_log`.
pub(crate) fn spawn(
    program: &Path,
    args: &[String],
    env: &CleanEnv,
    stderr_log: Option<&Path>,
) -> Result<(WorkerProcess, WorkerPipes), HostError> {
    let job = Job::create()?;
    let (child_stdin, host_stdin) = pipe(true)?;
    let (child_stdout, host_stdout) = pipe(false)?;
    let child_stderr = match stderr_log {
        // Best effort: a log that cannot be created (held by a scanner, say)
        // falls back to NUL rather than failing the launch.
        Some(path) => match file_output(path) {
            Ok(handle) => handle,
            Err(_) => null_output()?,
        },
        None => null_output()?,
    };
    let inherited = [child_stdin.raw(), child_stdout.raw(), child_stderr.raw()];
    let mut attributes = AttributeList::handle_list(&inherited)?;

    let program_text = program.to_string_lossy();
    let mut command = quote_argument(&program_text);
    for arg in args {
        command.push(' ');
        command.push_str(&quote_argument(arg));
    }
    let mut command: Vec<u16> = command.encode_utf16().chain(Some(0)).collect();
    let mut environment: Vec<u16> = Vec::new();
    for (key, value) in env {
        environment.extend(key.encode_wide());
        environment.push('=' as u16);
        environment.extend(value.encode_wide());
        environment.push(0);
    }
    environment.push(0);
    let application = wide(program.as_os_str());

    // SAFETY: zeroed STARTUPINFOEXW is valid before the fields are set.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = child_stdin.raw();
    startup.StartupInfo.hStdOutput = child_stdout.raw();
    startup.StartupInfo.hStdError = child_stderr.raw();
    startup.lpAttributeList = attributes.raw();
    // SAFETY: zeroed PROCESS_INFORMATION is a valid out-parameter.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every buffer is NUL-terminated and outlives the call; the
    // attribute list restricts inheritance to `inherited`, which is alive.
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | DETACHED_PROCESS,
            environment.as_ptr() as *const c_void,
            ptr::null(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    drop(attributes);
    if created == 0 {
        // node.exe was validated as an existing file; a failure here is a
        // launch failure (access, resources), not a runtime refusal.
        return Err(platform_error("CreateProcessW(worker)"));
    }
    let process =
        OwnedHandle::new(info.hProcess).ok_or_else(|| platform_error("CreateProcessW process"))?;
    let thread =
        OwnedHandle::new(info.hThread).ok_or_else(|| platform_error("CreateProcessW thread"))?;
    // The child owns its copies now.
    drop(child_stdin);
    drop(child_stdout);
    drop(child_stderr);
    if let Err(error) = job.assign(process.raw()) {
        // SAFETY: valid handle of the still-suspended process.
        unsafe { TerminateProcess(process.raw(), 1) };
        return Err(error);
    }
    // SAFETY: valid primary thread handle of a suspended process.
    if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
        let error = platform_error("ResumeThread");
        job.terminate();
        return Err(error);
    }
    // SAFETY: the host ends are owned here and transferred to `File`.
    let stdin = unsafe { File::from_raw_handle(host_stdin.into_raw() as _) };
    // SAFETY: as above.
    let stdout = unsafe { File::from_raw_handle(host_stdout.into_raw() as _) };
    Ok((
        WorkerProcess {
            job: std::sync::Arc::new(job),
            process,
            pid: info.dwProcessId,
        },
        WorkerPipes { stdin, stdout },
    ))
}

impl WorkerProcess {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Wait up to `timeout` for the worker to exit; its exit code if it did.
    pub(crate) fn wait_exit(&self, timeout: Duration) -> Option<u32> {
        let millis = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        // SAFETY: valid process handle.
        if unsafe { WaitForSingleObject(self.process.raw(), millis) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: valid process handle and out-pointer.
        (unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } != 0).then_some(code)
    }

    /// Processes currently assigned to the job.
    pub(crate) fn active_processes(&self) -> Result<u32, HostError> {
        // SAFETY: zeroed accounting information is a valid out-parameter.
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: pointer and size describe `info`.
        if unsafe {
            QueryInformationJobObject(
                self.job.handle(),
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(platform_error("QueryInformationJobObject(accounting)"));
        }
        Ok(info.ActiveProcesses)
    }

    /// M-BR-04 (test builds only): the most memory the job's processes, the worker and
    /// the engine, have had committed at once. Committed memory, not resident.
    #[cfg(test)]
    pub(crate) fn peak_committed_bytes(&self) -> Result<usize, HostError> {
        use windows_sys::Win32::System::JobObjects::{
            JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        };
        // SAFETY: zeroed limit information is a valid out-parameter.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: pointer and size describe `info`.
        if unsafe {
            QueryInformationJobObject(
                self.job.handle(),
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(platform_error("QueryInformationJobObject(limits)"));
        }
        Ok(info.PeakJobMemoryUsed)
    }

    /// Every process in the job with its image path and OS command line. A
    /// process that exits during the snapshot is skipped; any other failure
    /// to inspect a member fails closed.
    pub(crate) fn snapshot(&self) -> Result<Vec<JobProcess>, HostError> {
        // One settle budget for the whole snapshot, re-listings included.
        let settle = Settle::Until(Instant::now() + ID_LIST_SETTLE);
        let ids = self.member_ids(settle)?;
        let mut processes = Vec::with_capacity(ids.len());
        for pid in ids {
            match inspect(pid) {
                Ok(Some(process)) => processes.push(process),
                Ok(None) => {}
                // A member that cannot be inspected is acceptable only if it
                // has left the job in the meantime; otherwise fail closed.
                Err(error) => {
                    if self.member_ids(settle)?.contains(&pid) {
                        return Err(error);
                    }
                }
            }
        }
        Ok(processes)
    }

    /// The process ids currently in the job: the complete list or an error.
    ///
    /// The OS counts a member that has begun to exit in
    /// `NumberOfAssignedProcesses` but leaves it out of the id list, so on a
    /// loaded machine the list can briefly be shorter than the count. Such a
    /// list is never used: the query is repeated until the two agree, and a
    /// list that does not settle by the caller's deadline (one
    /// `ID_LIST_SETTLE` per snapshot) fails closed. Termination alone asks
    /// once, best effort, with `Settle::Once`. A buffer the OS reports as too
    /// small grows, up to `MAX_JOB_ID_CAPACITY`.
    fn member_ids(&self, settle: Settle) -> Result<Vec<u32>, HostError> {
        job_member_ids(self.job.handle(), MAX_JOB_SNAPSHOT, settle)
    }

    /// A reference to the job that never keeps it alive (for cancellation
    /// from another thread).
    pub(crate) fn job_weak(&self) -> std::sync::Weak<Job> {
        std::sync::Arc::downgrade(&self.job)
    }

    /// Terminate the whole job and wait until no process remains; true when
    /// the job's active count reached zero in time (containment). #483:
    /// Edge's main process can leave that count seconds before it releases
    /// its profile databases, so the profile removal that follows raced it.
    /// Within the same deadline, this also waits (best effort) for every
    /// process that was a member when termination began to have fully
    /// exited (its process object signaled, its handles closed). A member
    /// still releasing its files at the deadline does not change the
    /// containment answer; it shows up, accurately, as a profile that could
    /// not be removed.
    pub(crate) fn terminate_and_confirm(&self, timeout: Duration) -> bool {
        // Pinned before termination: a synchronize handle keeps each member's
        // pid from being reused, and only processes confirmed to be in this
        // job are kept. Best effort and without a settle wait: the job keeps
        // running until it is terminated, and termination ends every member
        // whether or not it was listed here.
        let members: Vec<OwnedHandle> = self
            .member_ids(Settle::Once)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|pid| {
                // SAFETY: plain open with synchronize and query rights.
                let handle =
                    unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                let handle = OwnedHandle::new(handle)?;
                let mut in_job: BOOL = 0;
                // SAFETY: valid process and job handles and an out-pointer.
                let checked =
                    unsafe { IsProcessInJob(handle.raw(), self.job.handle(), &mut in_job) } != 0;
                (checked && in_job != 0).then_some(handle)
            })
            .collect();
        self.job.terminate();
        let deadline = Instant::now() + timeout;
        loop {
            if matches!(self.active_processes(), Ok(0)) {
                break;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        for member in &members {
            let left = deadline.saturating_duration_since(Instant::now());
            // Never INFINITE (u32::MAX): clamped one below it.
            let millis = u32::try_from(left.as_millis())
                .unwrap_or(u32::MAX)
                .min(u32::MAX - 1);
            // SAFETY: a valid process handle; bounded wait.
            unsafe { WaitForSingleObject(member.raw(), millis) };
        }
        true
    }

    /// Test-only: the job handle, to ask whether a process is a member.
    #[cfg(test)]
    pub(crate) fn job_handle(&self) -> HANDLE {
        self.job.handle()
    }

    /// Test-only: put another process into the worker's job.
    #[cfg(test)]
    pub(crate) fn assign_pid(&self, pid: u32) -> Result<(), HostError> {
        use windows_sys::Win32::System::Threading::{PROCESS_SET_QUOTA, PROCESS_TERMINATE};
        // SAFETY: plain open of a process the test owns.
        let handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        let handle = OwnedHandle::new(handle).ok_or_else(|| platform_error("OpenProcess"))?;
        self.job.assign(handle.raw())
    }
}

/// How a job id query treats a list that is shorter than the job's count.
#[derive(Clone, Copy, Debug)]
enum Settle {
    /// A complete list is required: query again until this instant, then
    /// fail closed.
    Until(Instant),
    /// Best effort (termination only, which ends every member anyway):
    /// one query, and a short list is returned as it is.
    Once,
}

/// `WorkerProcess::member_ids` for any job handle, starting with room for
/// `capacity` ids (tests start small to reach the growth path).
fn job_member_ids(job: HANDLE, capacity: usize, settle: Settle) -> Result<Vec<u32>, HostError> {
    const ERROR_MORE_DATA: u32 = 234;
    // JOBOBJECT_BASIC_PROCESS_ID_LIST: two u32 counts, then pointer-sized
    // ids at the next aligned offset (one usize on 64-bit, two on 32-bit).
    const HEADER: usize = (2 * std::mem::size_of::<u32>()).div_ceil(std::mem::size_of::<usize>());
    let mut capacity = capacity.max(1);
    loop {
        // Exactly `capacity` id slots, so the OS never lists more than that.
        let mut buffer = vec![0usize; HEADER + capacity];
        // SAFETY: the buffer is laid out as JOBOBJECT_BASIC_PROCESS_ID_LIST
        // and its size covers the header and `capacity` ids.
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                buffer.as_mut_ptr() as *mut c_void,
                std::mem::size_of_val(buffer.as_slice()) as u32,
                ptr::null_mut(),
            )
        } != 0;
        let more_data =
            !ok && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_MORE_DATA as i32);
        if !ok && !more_data {
            return Err(platform_error("QueryInformationJobObject(process ids)"));
        }
        // SAFETY: the first 8 bytes hold the two u32 counts (zero if the
        // OS wrote none).
        let counts = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const u32, 2) };
        let (assigned, listed) = (counts[0] as usize, counts[1] as usize);
        match id_list_step(more_data, assigned, listed, capacity) {
            IdListStep::Complete => {
                let ids = &buffer[HEADER..][..listed];
                return Ok(ids.iter().map(|&pid| pid as u32).collect());
            }
            IdListStep::Grow(next) => capacity = next,
            IdListStep::Retry => match settle {
                Settle::Once => {
                    let ids = &buffer[HEADER..][..listed];
                    return Ok(ids.iter().map(|&pid| pid as u32).collect());
                }
                Settle::Until(deadline) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Settle::Until(_) => {
                    return Err(HostError::Invalid(
                        "browser job process list did not settle".into(),
                    ));
                }
            },
            IdListStep::Refuse => {
                return Err(HostError::Invalid(
                    "browser job holds more processes than can be inspected".into(),
                ));
            }
        }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        self.job.terminate();
    }
}

/// Every process on the machine whose command line contains `marker`,
/// except the calling process. Processes that cannot be opened (other
/// users, protected) are skipped: an engine this host started can always be
/// opened by it.
#[cfg(test)]
pub(crate) fn processes_with_command_line_containing(marker: &str) -> Vec<JobProcess> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: a process snapshot with documented flags.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let snapshot = OwnedHandle::new(snapshot).expect("process snapshot");
    // SAFETY: zeroed PROCESSENTRY32W with dwSize set is the documented input.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = Vec::new();
    // SAFETY: valid snapshot handle and entry out-pointer.
    let mut more = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0;
    while more {
        let pid = entry.th32ProcessID;
        if pid != std::process::id() && pid != 0 {
            if let Ok(Some(process)) = inspect(pid) {
                if process.argv.iter().any(|arg| arg.contains(marker)) {
                    found.push(process);
                }
            }
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.raw(), &mut entry) } != 0;
    }
    found
}

pub(crate) fn inspect(pid: u32) -> Result<Option<JobProcess>, HostError> {
    // SAFETY: plain open with query-only rights.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(handle) = OwnedHandle::new(handle) else {
        return Err(platform_error("OpenProcess(job member)"));
    };
    // Chromium starts and ends short-lived helpers; a member that exits
    // while it is inspected is skipped, a live one that cannot be inspected
    // fails closed.
    match read_member(&handle, pid) {
        Ok(process) => Ok(Some(process)),
        Err(_) if has_exited(&handle) => Ok(None),
        Err(error) => Err(error),
    }
}

fn has_exited(handle: &OwnedHandle) -> bool {
    let mut code = 0u32;
    // SAFETY: valid handle and out-pointer.
    let queried = unsafe { GetExitCodeProcess(handle.raw(), &mut code) } != 0;
    queried && code != STILL_ACTIVE as u32
}

fn read_member(handle: &OwnedHandle, pid: u32) -> Result<JobProcess, HostError> {
    let mut image = vec![0u16; 32_768];
    let mut size = image.len() as u32;
    // SAFETY: buffer and size describe `image`.
    if unsafe { QueryFullProcessImageNameW(handle.raw(), 0, image.as_mut_ptr(), &mut size) } == 0 {
        return Err(platform_error("QueryFullProcessImageNameW"));
    }
    let image = PathBuf::from(String::from_utf16_lossy(&image[..size as usize]));
    let mut buffer = vec![0u64; 8192];
    let mut needed = 0u32;
    // Bounded: a size that does not grow (or a persistent mismatch) fails
    // closed instead of retrying forever.
    let mut attempts = 0;
    loop {
        attempts += 1;
        let bytes = std::mem::size_of_val(buffer.as_slice()) as u32;
        // SAFETY: buffer and size describe `buffer`; the API writes a
        // UNICODE_STRING followed by its characters.
        let status = unsafe {
            NtQueryInformationProcess(
                handle.raw(),
                ProcessCommandLineInformation,
                buffer.as_mut_ptr() as *mut c_void,
                bytes,
                &mut needed,
            )
        };
        let current = std::mem::size_of_val(buffer.as_slice());
        if status == STATUS_INFO_LENGTH_MISMATCH
            && attempts < 4
            && (needed as usize) > current
            && (needed as usize) <= 1 << 20
        {
            buffer = vec![0u64; (needed as usize).div_ceil(8) + 1];
            continue;
        }
        if status < 0 {
            return Err(HostError::Platform(format!(
                "NtQueryInformationProcess(command line) status {status:#x}"
            )));
        }
        break;
    }
    // SAFETY: the buffer starts with the UNICODE_STRING the API wrote (the
    // u64 buffer satisfies its alignment).
    let string = unsafe { &*(buffer.as_ptr() as *const UNICODE_STRING) };
    let text: &[u16] = if string.Buffer.is_null() || string.Length == 0 {
        // An empty command line may come with a null Buffer, which must not
        // reach from_raw_parts.
        &[]
    } else {
        // SAFETY: a non-null Buffer points into `buffer` and holds `Length`
        // bytes of UTF-16.
        unsafe { std::slice::from_raw_parts(string.Buffer, string.Length as usize / 2) }
    };
    let argv = split_command_line(text)?;
    Ok(JobProcess { pid, image, argv })
}

/// Test-only: a job's complete id list read starting from room for
/// `capacity` ids, with the snapshot settle budget.
#[cfg(test)]
pub(crate) fn job_member_ids_from(job: HANDLE, capacity: usize) -> Result<Vec<u32>, HostError> {
    job_member_ids(
        job,
        capacity,
        Settle::Until(Instant::now() + ID_LIST_SETTLE),
    )
}

#[cfg(test)]
mod id_list_tests {
    use super::*;

    #[test]
    fn an_id_list_is_used_only_when_it_holds_every_member() {
        assert_eq!(id_list_step(false, 12, 12, 64), IdListStep::Complete);
        assert_eq!(id_list_step(false, 0, 0, 64), IdListStep::Complete);
        // A member that has begun to exit is counted but not listed: ask
        // again rather than use (or refuse) a short list.
        assert_eq!(id_list_step(false, 13, 12, 64), IdListStep::Retry);
        // A list the OS could not fit grows, from the count it reported or
        // by doubling when it reported none.
        assert_eq!(id_list_step(true, 3, 1, 1), IdListStep::Grow(3));
        assert_eq!(id_list_step(true, 0, 0, 64), IdListStep::Grow(128));
        assert_eq!(id_list_step(false, 70, 64, 64), IdListStep::Grow(128));
        // Never more than the bound, and never a count beyond the buffer.
        assert_eq!(
            id_list_step(true, MAX_JOB_ID_CAPACITY + 1, 64, 64),
            IdListStep::Refuse
        );
        assert_eq!(
            id_list_step(true, 0, 0, MAX_JOB_ID_CAPACITY),
            IdListStep::Refuse
        );
        assert_eq!(id_list_step(false, 65, 65, 64), IdListStep::Refuse);
    }
}
