//! OS network confinement evidence (design:
//! `docs/security/SG-000108_OS_NETWORK_CONFINEMENT.md`).
//!
//! Native Windows tests, ignored in a plain `cargo test` and run by name by
//! `npm run browser-launcher:native`. Each runs a process in an AppContainer
//! that holds no capability at all, created one of two ways:
//!
//! - **Lowbox:** a lowbox token made from this process's own token
//!   (`NtCreateLowBoxToken`), with the container's named-object directory
//!   created by this process. No profile is registered. Every object is a
//!   kernel object that ends with its handles.
//! - **Registered profile:** `CreateAppContainerProfile`, the per-user
//!   mechanism `orcel-contain` already uses, deleted when the test ends.
//!
//! What they hold in place:
//!
//! 1. In either container, a TCP connection to a public address (TEST-NET-1)
//!    is refused by the OS at once, and no TCP connection or UDP datagram
//!    reaches a listener on the host's loopback. A control run outside the
//!    container reaches both listeners. (These tests do not measure UDP to
//!    public addresses; the design records that measurement.)
//! 2. In a lowbox container, the installed engine's browser process stops
//!    with a fatal check: its crash handler cannot create its named pipe.
//! 3. In a registered-profile container, the engine renders no page within
//!    60 seconds (the measured pipe wait). Chrome 158 (CI) stops with the same crash-handler failure.
//!    Edge 158 keeps running but, as the design records, never services its
//!    DevTools pipe. Any other ending fails the test, and so does a rendered
//!    page.
//!
//! The tests grant the container access to their own temporary folder, which
//! is deleted.

use crate::discovery::{discover_engine, SearchConfig};
use std::ffi::c_void;
use std::net::{TcpListener, UdpSocket};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, HANDLE, PSID, UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{FreeSid, SID_AND_ATTRIBUTES};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, OpenProcessToken, ResumeThread,
    TerminateProcess, WaitForSingleObject, PROCESS_INFORMATION, STARTUPINFOW,
};

const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const DIRECTORY_ALL_ACCESS: u32 = 0x000F_000F;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;
const STILL_ACTIVE: u32 = 259;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
/// STATUS_BREAKPOINT: how the engine's fatal checks end the process.
const STATUS_BREAKPOINT: u32 = 0x8000_0003;

#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: PSID,
    capabilities: *mut SID_AND_ATTRIBUTES,
    capability_count: u32,
    reserved: u32,
}

#[repr(C)]
struct StartupInfoEx {
    startup: STARTUPINFOW,
    attributes: *mut c_void,
}

#[link(name = "userenv")]
extern "system" {
    fn DeriveAppContainerSidFromAppContainerName(name: *const u16, sid: *mut PSID) -> i32;
    fn CreateAppContainerProfile(
        name: *const u16,
        display_name: *const u16,
        description: *const u16,
        capabilities: *const SID_AND_ATTRIBUTES,
        capability_count: u32,
        sid: *mut PSID,
    ) -> i32;
    fn DeleteAppContainerProfile(name: *const u16) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertSidToStringSidW(sid: PSID, out: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn CreateProcessAsUserW(
        token: HANDLE,
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: i32,
        flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup: *const StartupInfoEx,
        information: *mut PROCESS_INFORMATION,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *const c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: i32,
        flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup: *const StartupInfoEx,
        information: *mut PROCESS_INFORMATION,
    ) -> i32;
    fn SetHandleInformation(handle: HANDLE, mask: u32, flags: u32) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateLowBoxToken(
        token: *mut HANDLE,
        existing: HANDLE,
        access: u32,
        attributes: *const OBJECT_ATTRIBUTES,
        package_sid: PSID,
        capability_count: u32,
        capabilities: *const SID_AND_ATTRIBUTES,
        handle_count: u32,
        handles: *const HANDLE,
    ) -> i32;
    fn NtCreateDirectoryObject(
        handle: *mut HANDLE,
        access: u32,
        attributes: *const OBJECT_ATTRIBUTES,
    ) -> i32;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: a handle this module opened and owns.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// The test's own temporary folder, removed on drop (also when a test
/// panics). Removal retries briefly while terminated processes release it.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sg108-osnet-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create the test folder");
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

fn sid_string(sid: PSID) -> String {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: valid SID and out-pointer; the string is freed with LocalFree.
    assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut text) }, 0);
    // SAFETY: ConvertSidToStringSidW returned a NUL-terminated string.
    unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as _);
        value
    }
}

/// How the container is made.
enum Kind {
    /// A lowbox token and the container's named-object directory, both held
    /// open for the container's lifetime. No profile is registered.
    Lowbox { token: Owned, _directory: Owned },
    /// A registered per-user profile, deleted on drop.
    Profile { name: Vec<u16>, sid: PSID },
}

/// An AppContainer with no capability at all.
struct Container {
    sid: String,
    kind: Kind,
}

impl Drop for Container {
    fn drop(&mut self) {
        if let Kind::Profile { name, sid } = &self.kind {
            // SAFETY: the NUL-terminated name of the profile this value
            // created, and the SID CreateAppContainerProfile returned.
            unsafe {
                DeleteAppContainerProfile(name.as_ptr());
                FreeSid(*sid);
            }
        }
    }
}

fn unique_name(label: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("Orcel.SG108.OsNet.{label}.{}.{nanos}", std::process::id())
}

impl Container {
    fn lowbox(label: &str) -> Container {
        let mut sid: PSID = std::ptr::null_mut();
        let name = wide(&unique_name(label));
        // SAFETY: valid NUL-terminated name and out-pointer; the SID is freed below.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        assert_eq!(hr, 0, "derive the container SID");
        let sid_text = sid_string(sid);
        // The container's named-object directory:
        // \Sessions\<n>\AppContainerNamedObjects\<SID>, full access for the
        // owner, SYSTEM and the container only. A temporary kernel object.
        let mut session = 0u32;
        // SAFETY: out-pointer is valid.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
        let path: Vec<u16> = format!("\\Sessions\\{session}\\AppContainerNamedObjects\\{sid_text}")
            .encode_utf16()
            .collect();
        let object_name = UNICODE_STRING {
            Length: (path.len() * 2) as u16,
            MaximumLength: (path.len() * 2) as u16,
            Buffer: path.as_ptr() as *mut u16,
        };
        let sddl = wide(&format!("D:(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;{sid_text})"));
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid SDDL and out-pointer; freed with LocalFree below.
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: 0,
            ObjectName: &object_name,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_OPENIF,
            SecurityDescriptor: descriptor,
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut directory: HANDLE = 0;
        // SAFETY: valid attributes; `path` and `descriptor` outlive the call.
        let status =
            unsafe { NtCreateDirectoryObject(&mut directory, DIRECTORY_ALL_ACCESS, &attributes) };
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(descriptor as _) };
        assert!(status >= 0, "create the container directory: {status:#x}");
        let directory = Owned(directory);
        let mut own: HANDLE = 0;
        // SAFETY: the current-process pseudo handle and a valid out-pointer.
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                    &mut own,
                )
            },
            0
        );
        let own = Owned(own);
        let mut token: HANDLE = 0;
        let handles = [directory.0];
        // SAFETY: valid token, SID and handle array; no capabilities at all.
        let status = unsafe {
            NtCreateLowBoxToken(
                &mut token,
                own.0,
                MAXIMUM_ALLOWED,
                std::ptr::null(),
                sid,
                0,
                std::ptr::null(),
                handles.len() as u32,
                handles.as_ptr(),
            )
        };
        // SAFETY: allocated by DeriveAppContainerSidFromAppContainerName.
        unsafe { FreeSid(sid) };
        assert!(status >= 0, "create the lowbox token: {status:#x}");
        Container {
            sid: sid_text,
            kind: Kind::Lowbox {
                token: Owned(token),
                _directory: directory,
            },
        }
    }

    fn registered(label: &str) -> Container {
        let name = wide(&unique_name(label));
        let display = wide("Orcel OS network test");
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: NUL-terminated strings that outlive the call, no
        // capabilities, and a valid out-pointer.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        assert!(
            hr >= 0 && !sid.is_null(),
            "create the AppContainer profile: {hr:#x}"
        );
        Container {
            sid: sid_string(sid),
            kind: Kind::Profile { name, sid },
        }
    }

    /// Give the container full access to `dir` (the test's own folder).
    fn grant(&self, dir: &Path) {
        let status = Command::new("icacls")
            .arg(dir)
            .arg("/grant")
            .arg(format!("*{}:(OI)(CI)F", self.sid))
            .output()
            .expect("run icacls");
        assert!(status.status.success(), "grant the container its folder");
    }

    /// Run `command_line` in the container inside a kill-on-close job, its
    /// stdout and stderr in files under `dir`; wait up to `timeout`.
    /// Returns the exit code (None if it was still running, and it is then
    /// terminated with the job) and what it wrote to stdout and stderr.
    fn run(&self, dir: &Path, command_line: &str, timeout: Duration) -> Run {
        // SAFETY: an unnamed job with default security.
        let job = Owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
        assert_ne!(job.0, 0);
        // SAFETY: zero is a valid initial value for this plain-data struct.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: valid job handle and a correctly sized struct.
        assert_ne!(
            unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    &limits as *const _ as *const c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            },
            0
        );
        let stdout_path = dir.join("stdout.txt");
        let stderr_path = dir.join("stderr.txt");
        let stdout = std::fs::File::create(&stdout_path).expect("stdout file");
        let stderr = std::fs::File::create(&stderr_path).expect("stderr file");
        let inherited: [HANDLE; 2] = [
            stdout.as_raw_handle() as HANDLE,
            stderr.as_raw_handle() as HANDLE,
        ];
        for handle in inherited {
            // SAFETY: a file handle owned by this function.
            assert_ne!(
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) },
                0
            );
        }
        let profile = match &self.kind {
            Kind::Profile { sid, .. } => Some(SecurityCapabilities {
                app_container_sid: *sid,
                capabilities: std::ptr::null_mut(),
                capability_count: 0,
                reserved: 0,
            }),
            Kind::Lowbox { .. } => None,
        };
        let count = if profile.is_some() { 2 } else { 1 };
        let mut size = 0usize;
        // SAFETY: a size query with a null list.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size) };
        let mut list_buffer = vec![0u8; size];
        let list = list_buffer.as_mut_ptr() as *mut c_void;
        // SAFETY: `list_buffer` is `size` bytes and outlives the list.
        assert_ne!(
            unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut size) },
            0
        );
        // Only the two log files are inherited.
        // SAFETY: the handle array and the capabilities outlive process creation.
        unsafe {
            assert_ne!(
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inherited.as_ptr() as *const c_void,
                    std::mem::size_of_val(&inherited),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ),
                0
            );
            if let Some(capabilities) = &profile {
                assert_ne!(
                    UpdateProcThreadAttribute(
                        list,
                        0,
                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                        capabilities as *const SecurityCapabilities as *const c_void,
                        std::mem::size_of::<SecurityCapabilities>(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    ),
                    0
                );
            }
        }
        // SAFETY: zero is a valid initial value for these plain-data structs.
        let mut startup: StartupInfoEx = unsafe { std::mem::zeroed() };
        startup.startup.cb = std::mem::size_of::<StartupInfoEx>() as u32;
        startup.startup.dwFlags = STARTF_USESTDHANDLES;
        startup.startup.hStdOutput = inherited[0];
        startup.startup.hStdError = inherited[1];
        startup.attributes = list;
        // SAFETY: zero is a valid initial value for this plain-data struct.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let mut line = wide(command_line);
        let cwd = wide("C:\\Windows\\System32");
        let flags = CREATE_SUSPENDED
            | CREATE_NO_WINDOW
            | CREATE_UNICODE_ENVIRONMENT
            | EXTENDED_STARTUPINFO_PRESENT;
        // SAFETY: valid token (lowbox), mutable command line, attribute list
        // and out-structs; only the listed handles are inherited.
        let created = unsafe {
            match &self.kind {
                Kind::Lowbox { token, .. } => CreateProcessAsUserW(
                    token.0,
                    std::ptr::null(),
                    line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    flags,
                    std::ptr::null(),
                    cwd.as_ptr(),
                    &startup,
                    &mut info,
                ),
                Kind::Profile { .. } => CreateProcessW(
                    std::ptr::null(),
                    line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    flags,
                    std::ptr::null(),
                    cwd.as_ptr(),
                    &startup,
                    &mut info,
                ),
            }
        };
        // SAFETY: the list was initialised above.
        unsafe { DeleteProcThreadAttributeList(list) };
        // SAFETY: reads the calling thread's last error.
        let error = unsafe { GetLastError() };
        assert_ne!(created, 0, "start in the container: {error}");
        let process = Owned(info.hProcess);
        let thread = Owned(info.hThread);
        // Never let a process run outside the kill-on-close job: if it cannot
        // be assigned, it is terminated while still suspended.
        // SAFETY: valid handles from process creation.
        if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
            // SAFETY: reads the calling thread's last error, then terminates
            // the suspended process this function created.
            let error = unsafe { GetLastError() };
            unsafe { TerminateProcess(process.0, 1) };
            panic!("assign the contained process to its job: {error}");
        }
        // SAFETY: valid thread handle.
        unsafe { ResumeThread(thread.0) };
        drop(stdout);
        drop(stderr);
        // SAFETY: valid process handle.
        let waited = unsafe { WaitForSingleObject(process.0, timeout.as_millis() as u32) };
        let mut code = 0u32;
        // SAFETY: valid process handle and out-pointer.
        unsafe { GetExitCodeProcess(process.0, &mut code) };
        let exit = if waited != WAIT_OBJECT_0 || code == STILL_ACTIVE {
            // SAFETY: valid process handle; closing the job takes any children.
            unsafe { TerminateProcess(process.0, 1) };
            None
        } else {
            Some(code)
        };
        drop(job);
        std::thread::sleep(Duration::from_millis(500));
        Run {
            exit,
            stdout: std::fs::read_to_string(&stdout_path).unwrap_or_default(),
            stderr: std::fs::read_to_string(&stderr_path).unwrap_or_default(),
        }
    }
}

struct Run {
    exit: Option<u32>,
    stdout: String,
    stderr: String,
}

fn node() -> PathBuf {
    PathBuf::from(
        std::env::var_os("ORCEL_SG108_NODE").expect("ORCEL_SG108_NODE (absolute node.exe)"),
    )
}

/// Whether node.exe's own access list names the containers' group. The
/// container does not need it to start Node (the image is opened by the
/// creating process), so this is reported as evidence only.
fn node_acl_names_app_packages() -> bool {
    Command::new("icacls")
        .arg(node())
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).contains("ALL APPLICATION PACKAGES"))
        .unwrap_or(false)
}

/// The probe every socket test runs, in and out of the container. It writes
/// one JSON line of outcomes to argv[2].
const SOCKET_PROBE: &str = r#"
const net = require("node:net");
const dgram = require("node:dgram");
const fs = require("node:fs");
const [out, tcpPort, udpPort] = process.argv.slice(2);
const tcp = (host, port) => new Promise((resolve) => {
  const s = net.connect({ host, port: Number(port) });
  const t = setTimeout(() => { s.destroy(); resolve("timeout"); }, 3000);
  s.on("connect", () => { clearTimeout(t); s.destroy(); resolve("connected"); });
  s.on("error", (e) => { clearTimeout(t); resolve(e.code || "error"); });
});
const udp = (host, port) => new Promise((resolve) => {
  const s = dgram.createSocket("udp4");
  s.on("error", (e) => { resolve(e.code || "error"); try { s.close(); } catch {} });
  s.send(Buffer.from("orcel-probe"), Number(port), host, (e) => {
    resolve(e ? e.code || "error" : "accepted");
    try { s.close(); } catch {}
  });
});
(async () => {
  const result = {
    loopbackTcp: await tcp("127.0.0.1", tcpPort),
    publicTcp: await tcp("192.0.2.1", 443),
    loopbackUdp: [await udp("127.0.0.1", udpPort), await udp("127.0.0.1", udpPort), await udp("127.0.0.1", udpPort)],
  };
  fs.writeFileSync(out, JSON.stringify(result));
})();
"#;

struct Listeners {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl Listeners {
    fn open() -> Listeners {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("tcp listener");
        tcp.set_nonblocking(true).expect("nonblocking");
        let udp = UdpSocket::bind("127.0.0.1:0").expect("udp listener");
        udp.set_nonblocking(true).expect("nonblocking");
        Listeners { tcp, udp }
    }

    /// Connections and datagrams that reached the listeners so far.
    fn reached(&self) -> (usize, usize) {
        let mut connections = 0;
        while self.tcp.accept().is_ok() {
            connections += 1;
        }
        let mut datagrams = 0;
        let mut buffer = [0u8; 64];
        while self.udp.recv_from(&mut buffer).is_ok() {
            datagrams += 1;
        }
        (connections, datagrams)
    }
}

/// The socket check, shared by both container kinds.
fn refuses_public_tcp_and_reaches_no_loopback_listener(container: Container, label: &str) {
    let dir = TempDir::new(label);
    let probe = dir.path().join("probe.js");
    std::fs::write(&probe, SOCKET_PROBE).expect("write the probe");

    // Control, outside any container: the same probe reaches both loopback
    // listeners, so the listeners and the probe can see a working path.
    let listeners = Listeners::open();
    let control_out = dir.path().join("control.json");
    let status = Command::new(node())
        .arg(&probe)
        .arg(&control_out)
        .arg(listeners.tcp.local_addr().unwrap().port().to_string())
        .arg(listeners.udp.local_addr().unwrap().port().to_string())
        .status()
        .expect("run the control probe");
    assert!(status.success());
    std::thread::sleep(Duration::from_millis(300));
    let control = std::fs::read_to_string(&control_out).expect("control outcome");
    let (control_connections, control_datagrams) = listeners.reached();
    assert!(
        control.contains("\"loopbackTcp\":\"connected\""),
        "control: {control}"
    );
    assert!(
        control_connections >= 1 && control_datagrams >= 1,
        "the control probe reached the listeners ({control_connections}, {control_datagrams})"
    );

    container.grant(dir.path());
    let listeners = Listeners::open();
    let out = dir.path().join("contained.json");
    let run = container.run(
        dir.path(),
        &format!(
            "\"{}\" --preserve-symlinks-main --preserve-symlinks \"{}\" \"{}\" {} {}",
            node().display(),
            probe.display(),
            out.display(),
            listeners.tcp.local_addr().unwrap().port(),
            listeners.udp.local_addr().unwrap().port()
        ),
        Duration::from_secs(60),
    );
    assert_eq!(
        run.exit,
        Some(0),
        "Node did not complete the probe in the {label} container (node.exe {} names ALL APPLICATION PACKAGES; stderr: {})",
        if node_acl_names_app_packages() { "" } else { "never" },
        run.stderr
    );
    std::thread::sleep(Duration::from_millis(300));
    let contained = std::fs::read_to_string(&out).expect("contained outcome");
    let (connections, datagrams) = listeners.reached();
    println!(
        "SG108-EVIDENCE os-network {label} container sockets: {contained}; loopback listeners reached: {connections} connections, {datagrams} datagrams; node.exe ACL names ALL APPLICATION PACKAGES: {} (control: {control})",
        node_acl_names_app_packages()
    );
    // The OS refuses a TCP connection to a public address at once.
    assert!(
        contained.contains("\"publicTcp\":\"EACCES\""),
        "{contained}"
    );
    // Nothing reaches the host's loopback over TCP or UDP.
    assert!(
        !contained.contains("\"loopbackTcp\":\"connected\""),
        "{contained}"
    );
    assert_eq!((connections, datagrams), (0, 0), "{contained}");
    drop(container);
}

#[test]
#[ignore = "native OS network evidence (needs ORCEL_SG108_NODE and an installed engine); run by npm run browser-launcher:native"]
fn a_lowbox_container_refuses_public_tcp_and_reaches_no_loopback_listener() {
    refuses_public_tcp_and_reaches_no_loopback_listener(Container::lowbox("Sockets"), "lowbox");
}

#[test]
#[ignore = "native OS network evidence (needs ORCEL_SG108_NODE and an installed engine); run by npm run browser-launcher:native"]
fn a_registered_profile_container_refuses_public_tcp_and_reaches_no_loopback_listener() {
    refuses_public_tcp_and_reaches_no_loopback_listener(
        Container::registered("Sockets"),
        "registered-profile",
    );
}

fn engine_line(engine: &Path, profile: &Path) -> String {
    format!(
        "\"{}\" --headless --no-first-run --no-default-browser-check --disable-extensions --disable-background-networking --disable-sync --no-service-autorun --enable-logging=stderr --user-data-dir=\"{}\" --dump-dom data:text/html,<p>inside-the-box</p>",
        engine.display(),
        profile.display()
    )
}

/// The crash handler's fatal check, as the engine logs it.
const CRASH_HANDLER_PIPE_DENIED: &str = "CreateNamedPipe: Access is denied";

#[test]
#[ignore = "native OS network evidence (needs ORCEL_SG108_NODE and an installed engine); run by npm run browser-launcher:native"]
fn the_engine_stops_in_a_lowbox_container_because_its_crash_handler_pipe_is_denied() {
    let engine = discover_engine(&SearchConfig::production()).expect("an installed engine");
    let dir = TempDir::new("engine-lowbox");
    let container = Container::lowbox("Engine");
    container.grant(dir.path());
    let started = Instant::now();
    let run = container.run(
        dir.path(),
        &engine_line(engine.path(), &dir.path().join("profile")),
        Duration::from_secs(60),
    );
    println!(
        "SG108-EVIDENCE os-network engine {:?} {} in a lowbox container: exit {:?} after {:.1} s; crash-handler pipe denied: {}",
        engine.kind(),
        engine.version(),
        run.exit.map(|c| format!("{c:#x}")),
        started.elapsed().as_secs_f64(),
        run.stderr.contains(CRASH_HANDLER_PIPE_DENIED)
    );
    assert_eq!(
        run.exit,
        Some(STATUS_BREAKPOINT),
        "the engine did not stop with a fatal check in the lowbox container: revisit the SG-000108 OS network design (stderr: {})",
        run.stderr
    );
    assert!(
        run.stderr.contains(CRASH_HANDLER_PIPE_DENIED),
        "the engine stopped for another reason: {}",
        run.stderr
    );
    drop(container);
}

#[test]
#[ignore = "native OS network evidence (needs ORCEL_SG108_NODE and an installed engine); run by npm run browser-launcher:native"]
fn the_engine_does_not_render_in_a_registered_profile_container() {
    let engine = discover_engine(&SearchConfig::production()).expect("an installed engine");
    let dir = TempDir::new("engine-profile");
    let container = Container::registered("Engine");
    container.grant(dir.path());
    let run = container.run(
        dir.path(),
        &engine_line(engine.path(), &dir.path().join("profile")),
        Duration::from_secs(60),
    );
    println!(
        "SG108-EVIDENCE os-network engine {:?} {} in a registered-profile container: exit {:?} within 60 s; crash-handler pipe denied: {}; page printed: {}; stderr lines: {}",
        engine.kind(),
        engine.version(),
        run.exit.map(|c| format!("{c:#x}")),
        run.stderr.contains(CRASH_HANDLER_PIPE_DENIED),
        run.stdout.contains("inside-the-box"),
        run.stderr.lines().count()
    );
    // Measured outcomes differ by engine: Chrome 158 (CI) stops with the
    // crash handler's pipe denied; Edge 158 (the design's PC) keeps running
    // but never services its DevTools pipe. What both share, and what the
    // design rests on, is that no page is rendered.
    assert!(
        !run.stdout.contains("inside-the-box"),
        "the engine rendered a page in a registered-profile container: the SG-000108 OS network design assumes it cannot, revisit it (exit {:?})",
        run.exit
    );
    assert!(
        run.exit.is_none()
            || (run.exit == Some(STATUS_BREAKPOINT)
                && run.stderr.contains(CRASH_HANDLER_PIPE_DENIED)),
        "the engine ended for an unrecorded reason in the registered-profile container (exit {:?}): {}",
        run.exit.map(|c| format!("{c:#x}")),
        run.stderr
    );
    drop(container);
}
