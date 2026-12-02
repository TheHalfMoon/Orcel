//! OS network confinement evidence (design:
//! `docs/security/SG-000108_OS_NETWORK_CONFINEMENT.md`).
//!
//! Native Windows tests, ignored in a plain `cargo test` and run by name by
//! `npm run browser-launcher:native`. They hold the design's two measured
//! facts in place:
//!
//! 1. A process in an AppContainer that holds no network capability cannot
//!    open a connection anywhere: a TCP connection to a public address is
//!    refused by the OS at once, and nothing it sends over TCP or UDP
//!    reaches a listener on the host's loopback. The container is created
//!    in user mode, with no profile registration (a lowbox token made from
//!    this process's own token), so it changes no registry, firewall or
//!    system setting and needs no elevation.
//! 2. The installed engine cannot start in such a container: its browser
//!    process stops before it loads a page (the engine creates named pipes
//!    for its crash handler and its own IPC, which an AppContainer may not
//!    create). So the container cannot confine the engine today. If an
//!    engine ever starts there, the test fails, and the design is revisited.
//!
//! Every container object here is a kernel object that lives only as long as
//! its handles: the token, the container's named-object directory and a
//! kill-on-close job. The only lasting change is an access entry for the
//! container on the test's own temporary folder, which is deleted.

use crate::discovery::{discover_engine, SearchConfig};
use std::ffi::c_void;
use std::net::{TcpListener, UdpSocket};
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
    CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess,
    OpenProcessToken, ResumeThread, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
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

#[link(name = "userenv")]
extern "system" {
    fn DeriveAppContainerSidFromAppContainerName(name: *const u16, sid: *mut PSID) -> i32;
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
}

#[link(name = "kernel32")]
extern "system" {
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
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

/// A user-mode AppContainer with no capability at all: the lowbox token, the
/// container's SID string and its named-object directory (held open for the
/// container's lifetime).
struct Container {
    sid: String,
    token: Owned,
    _directory: Owned,
}

impl Container {
    fn new(name: &str) -> Container {
        let mut sid: PSID = std::ptr::null_mut();
        let name = wide(name);
        // SAFETY: valid NUL-terminated name and out-pointer; the SID is freed below.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        assert_eq!(hr, 0, "derive the container SID");
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: valid SID and out-pointer; the string is freed with LocalFree.
        assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut text) }, 0);
        // SAFETY: ConvertSidToStringSidW returned a NUL-terminated string.
        let sid_string = unsafe {
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            let value = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text as _);
            value
        };
        // The container's named-object directory, as the OS would create it
        // for a registered profile: \Sessions\<n>\AppContainerNamedObjects\<SID>,
        // full access for the owner, SYSTEM and the container only. It is a
        // temporary kernel object.
        let mut session = 0u32;
        // SAFETY: out-pointer is valid.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
        let path: Vec<u16> =
            format!("\\Sessions\\{session}\\AppContainerNamedObjects\\{sid_string}")
                .encode_utf16()
                .collect();
        let object_name = UNICODE_STRING {
            Length: (path.len() * 2) as u16,
            MaximumLength: (path.len() * 2) as u16,
            Buffer: path.as_ptr() as *mut u16,
        };
        let sddl = wide(&format!("D:(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;{sid_string})"));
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
            sid: sid_string,
            token: Owned(token),
            _directory: directory,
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

    /// Run `command_line` in the container inside a kill-on-close job; wait
    /// up to `timeout`. Returns the exit code, or None if it was still
    /// running (it is then terminated with the job).
    fn run(&self, command_line: &str, timeout: Duration) -> Option<u32> {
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
        // SAFETY: zero is a valid initial value for these plain-data structs.
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let mut line = wide(command_line);
        let cwd = wide("C:\\Windows\\System32");
        // SAFETY: valid token, mutable command line and out-structs; no handle
        // is inherited.
        let created = unsafe {
            CreateProcessAsUserW(
                self.token.0,
                std::ptr::null(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                std::ptr::null(),
                cwd.as_ptr(),
                &startup,
                &mut info,
            )
        };
        assert_ne!(created, 0, "start in the container: {}", unsafe {
            GetLastError()
        });
        let process = Owned(info.hProcess);
        let thread = Owned(info.hThread);
        // SAFETY: valid handles from CreateProcessAsUserW.
        unsafe {
            assert_ne!(AssignProcessToJobObject(job.0, process.0), 0);
            ResumeThread(thread.0);
        }
        // SAFETY: valid process handle.
        let waited = unsafe { WaitForSingleObject(process.0, timeout.as_millis() as u32) };
        let mut code = 0u32;
        // SAFETY: valid process handle and out-pointer.
        unsafe { GetExitCodeProcess(process.0, &mut code) };
        if waited != WAIT_OBJECT_0 || code == STILL_ACTIVE {
            // SAFETY: valid process handle; the job takes any children.
            unsafe { TerminateProcess(process.0, 1) };
            return None;
        }
        Some(code)
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "sg108-osnet-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create the test folder");
    dir
}

fn node() -> PathBuf {
    PathBuf::from(
        std::env::var_os("ORCEL_SG108_NODE").expect("ORCEL_SG108_NODE (absolute node.exe)"),
    )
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

fn probe_line(dir: &Path, out: &Path, listeners: &Listeners) -> String {
    format!(
        "\"{}\" --preserve-symlinks-main --preserve-symlinks \"{}\" \"{}\" {} {}",
        node().display(),
        dir.join("probe.js").display(),
        out.display(),
        listeners.tcp.local_addr().unwrap().port(),
        listeners.udp.local_addr().unwrap().port()
    )
}

#[test]
#[ignore = "native: needs ORCEL_SG108_NODE (run by npm run browser-launcher:native)"]
fn a_container_without_network_capability_refuses_every_socket() {
    let dir = temp_dir("sockets");
    std::fs::write(dir.join("probe.js"), SOCKET_PROBE).expect("write the probe");

    // Control, outside any container: the same probe reaches both loopback
    // listeners, so the listeners and the probe can see a working path.
    let listeners = Listeners::open();
    let control_out = dir.join("control.json");
    let status = Command::new(node())
        .arg(dir.join("probe.js"))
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

    // The same probe in a container with no capability.
    let container = Container::new(&format!(
        "Orcel.SG108.OsNetwork.Sockets.{}",
        std::process::id()
    ));
    container.grant(&dir);
    let listeners = Listeners::open();
    let out = dir.join("contained.json");
    let code = container.run(&probe_line(&dir, &out, &listeners), Duration::from_secs(60));
    assert_eq!(code, Some(0), "the contained probe ran to completion");
    std::thread::sleep(Duration::from_millis(300));
    let contained = std::fs::read_to_string(&out).expect("contained outcome");
    let (connections, datagrams) = listeners.reached();
    println!(
        "SG108-EVIDENCE os-network contained sockets: {contained}; loopback listeners reached: {connections} connections, {datagrams} datagrams (control: {control})"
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
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "native: needs an installed engine (run by npm run browser-launcher:native)"]
fn the_engine_cannot_start_in_a_container_without_network_capability() {
    let engine = discover_engine(&SearchConfig::production()).expect("an installed engine");
    let dir = temp_dir("engine");
    let container = Container::new(&format!(
        "Orcel.SG108.OsNetwork.Engine.{}",
        std::process::id()
    ));
    container.grant(&dir);
    let profile = dir.join("profile");
    let started = Instant::now();
    let code = container.run(
        &format!(
            "\"{}\" --headless --no-first-run --no-default-browser-check --disable-extensions --disable-background-networking --disable-sync --no-service-autorun --user-data-dir=\"{}\" --dump-dom about:blank",
            engine.path().display(),
            profile.display()
        ),
        Duration::from_secs(60),
    );
    println!(
        "SG108-EVIDENCE os-network engine {:?} {} in a no-capability container: exit {:?} after {:.1} s",
        engine.kind(),
        engine.version(),
        code.map(|c| format!("{c:#x}")),
        started.elapsed().as_secs_f64()
    );
    let _ = std::fs::remove_dir_all(&dir);
    match code {
        None => panic!(
            "the engine kept running inside the container: the SG-000108 OS network design assumes it cannot, revisit it"
        ),
        Some(0) => panic!(
            "the engine completed a page inside the container: the SG-000108 OS network design assumes it cannot, revisit it"
        ),
        Some(_) => {}
    }
}
