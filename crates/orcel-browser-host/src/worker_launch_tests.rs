//! SG-000108 native launcher tests (Windows, real Node worker and Edge).
//!
//! Ignored in a plain `cargo test`: they need the built browser worker
//! (`apps/orcel-browser-worker/dist/main.js` with its dependencies) and an
//! installed Edge, located through ORCEL_SG108_NODE and
//! ORCEL_SG108_WORKER_MAIN. `npm run browser-launcher:native` (part of the
//! root `npm test`, after the worker build) runs them and requires every one
//! of them to run. Fixture destinations use the test-only loopback pin.

use super::*;
use crate::confinement::{PolicyHive, PolicyKeyState, RegistryPolicySource};
use crate::discovery::{discover_engine, Engine, SearchConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::sync::mpsc;
use std::time::Instant;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};

const CHILD_MARKER: &str = "ORCEL_SG108_HOST_CHILD_OUT";

fn prerequisites() -> (PathBuf, PathBuf) {
    let node = std::env::var_os("ORCEL_SG108_NODE").expect("ORCEL_SG108_NODE (absolute node.exe)");
    let main = std::env::var_os("ORCEL_SG108_WORKER_MAIN")
        .expect("ORCEL_SG108_WORKER_MAIN (absolute dist/main.js)");
    (PathBuf::from(node), PathBuf::from(main))
}

fn engine() -> Engine {
    let engine =
        discover_engine(&SearchConfig::production()).expect("a verified installed Edge or Chrome");
    // A10 evidence: which engine every native test ran on, once per run.
    static REPORTED: std::sync::Once = std::sync::Once::new();
    REPORTED.call_once(|| {
        println!(
            "SG108-EVIDENCE engine: {:?} {} (worker qualified: {})",
            engine.kind(),
            engine.version(),
            engine.worker_qualified()
        );
    });
    engine
}

fn temp_profile(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "sg108-launcher-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create profile");
    dir
}

fn spec_with(main: PathBuf, profile: &Path, ephemeral: bool) -> WorkerLaunch {
    let (node, _) = prerequisites();
    WorkerLaunch {
        test_trusted_spki: None,
        mode: crate::confinement::EngineMode::Shadow,
        runtime_pin: None,
        node,
        worker_main: main,
        engine: engine(),
        profile_dir: profile.to_path_buf(),
        ephemeral_profile: ephemeral,
        temp_dir: std::env::temp_dir(),
        destinations: vec![AdmittedDestination::fixture(
            "fixture.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .expect("fixture destination")],
    }
}

fn spec(profile: &Path, ephemeral: bool) -> WorkerLaunch {
    spec_with(prerequisites().1, profile, ephemeral)
}

struct Policy(PolicyKeyState);
impl PolicySource for Policy {
    fn key_state(&self, _: PolicyHive, _: &str) -> PolicyKeyState {
        self.0
    }
}

fn alive(pid: u32) -> bool {
    // SAFETY: query-only open; the handle is closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 {
        return false;
    }
    let mut code = 0u32;
    // SAFETY: valid handle and out-pointer.
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) } != 0;
    // SAFETY: opened above.
    unsafe { CloseHandle(handle) };
    ok && code == STILL_ACTIVE as u32
}

/// #374: how long a test waits for an event before it fails. A hang guard
/// only: every wait below returns as soon as its event happens, so a
/// loaded runner can be slow without failing, and a process, page or
/// request that never comes still fails the test.
const EVENT_DEADLINE: Duration = Duration::from_secs(90);

/// Whether every process in `pids` has exited, waiting on each process's
/// own handle (signalled at exit) until `timeout`. A process that cannot be
/// opened is gone.
fn all_dead(pids: &[u32], timeout: Duration) -> bool {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{WaitForSingleObject, PROCESS_SYNCHRONIZE};
    let deadline = Instant::now() + timeout;
    for pid in pids {
        // SAFETY: a synchronize-only open; closed below.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, *pid) };
        if handle == 0 {
            continue;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let millis = u32::try_from(left.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: a valid handle; waits for the process to exit.
        let waited = unsafe { WaitForSingleObject(handle, millis) };
        // SAFETY: opened above.
        unsafe { CloseHandle(handle) };
        if waited != WAIT_OBJECT_0 && alive(*pid) {
            return false;
        }
    }
    true
}

fn terminate(pid: u32) {
    // SAFETY: terminate-only open; closed below.
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle != 0 {
        // SAFETY: valid handle.
        unsafe {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
}

fn job_pids(worker: &BrowserWorker) -> Vec<u32> {
    worker
        .job_processes()
        .expect("job snapshot")
        .iter()
        .map(|process| process.pid)
        .collect()
}

/// A job member's process type (`--utility-sub-type=` or `--type=`), else
/// its image file name (the worker or the browser's main process).
fn member_kind(process: &JobProcess) -> String {
    process
        .argv
        .iter()
        .find_map(|arg| arg.strip_prefix("--utility-sub-type="))
        .or_else(|| {
            process
                .argv
                .iter()
                .find_map(|arg| arg.strip_prefix("--type="))
        })
        .map(str::to_owned)
        .or_else(|| {
            process
                .image
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "unknown".into())
}

/// #324: a socket as the OS connection tables report it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Endpoint {
    /// "tcp" (a connection), "tcp-listen" (no remote yet) or "udp".
    kind: &'static str,
    local: SocketAddr,
    /// The peer of a TCP connection.
    remote: Option<SocketAddr>,
    pid: u32,
}

impl Endpoint {
    /// The address that makes it non-loopback: the peer of a connection,
    /// else the bound address.
    fn exposed(&self) -> SocketAddr {
        self.remote.unwrap_or(self.local)
    }
}

/// Every row of the OS's TCP and UDP tables (`GetExtendedTcpTable` /
/// `GetExtendedUdpTable`, IPv4 and IPv6, all owners), with ports. Sockets
/// that are bound but neither listening nor connected do not appear in
/// these tables.
fn socket_table() -> Vec<Endpoint> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    // Winsock address families (documented values).
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    fn table(tcp: bool, family: u16) -> Vec<u8> {
        let mut size = 0u32;
        let mut buffer = Vec::new();
        for _ in 0..8 {
            buffer.resize(size as usize + 4096, 0);
            size = buffer.len() as u32;
            // SAFETY: `buffer` is writable for `size` bytes; the call writes
            // at most that and reports the size it needs otherwise.
            let status = unsafe {
                if tcp {
                    GetExtendedTcpTable(
                        buffer.as_mut_ptr().cast(),
                        &mut size,
                        0,
                        family as u32,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                } else {
                    GetExtendedUdpTable(
                        buffer.as_mut_ptr().cast(),
                        &mut size,
                        0,
                        family as u32,
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                }
            };
            if status == 0 {
                buffer.truncate(size as usize);
                return buffer;
            }
        }
        panic!("the connection table could not be read");
    }
    let word = |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let mut rows = Vec::new();
    // Row layouts after a u32 entry count: MIB_TCPROW_OWNER_PID (24 bytes),
    // MIB_TCP6ROW_OWNER_PID (56), MIB_UDPROW_OWNER_PID (12),
    // MIB_UDP6ROW_OWNER_PID (28). Ports are in network order in the low two
    // bytes of their DWORD.
    // (tcp, family, row size, local address, local port, remote address,
    // remote port, pid)
    for (tcp, family, row, local, local_port, remote, remote_port, pid_at) in [
        (
            true, AF_INET, 24usize, 4usize, 8usize, 12usize, 16usize, 20usize,
        ),
        (true, AF_INET6, 56, 0, 20, 24, 44, 52),
        (false, AF_INET, 12, 0, 4, 0, 0, 8),
        (false, AF_INET6, 28, 0, 20, 0, 0, 24),
    ] {
        let bytes = table(tcp, family);
        let count = word(&bytes, 0) as usize;
        for index in 0..count {
            let base = 4 + index * row;
            let socket = |address: usize, port: usize| -> SocketAddr {
                let ip: IpAddr = if family == AF_INET {
                    Ipv4Addr::from(u32::from_be(word(&bytes, base + address))).into()
                } else {
                    let octets: [u8; 16] = bytes[base + address..base + address + 16]
                        .try_into()
                        .unwrap();
                    std::net::Ipv6Addr::from(octets).into()
                };
                SocketAddr::new(
                    ip,
                    u16::from_be_bytes([bytes[base + port], bytes[base + port + 1]]),
                )
            };
            let local = socket(local, local_port);
            let (kind, remote) = if !tcp {
                ("udp", None)
            } else {
                let peer = socket(remote, remote_port);
                if peer.ip().is_unspecified() {
                    ("tcp-listen", None)
                } else {
                    ("tcp", Some(peer))
                }
            };
            rows.push(Endpoint {
                kind,
                local,
                remote,
                pid: word(&bytes, base + pid_at),
            });
        }
    }
    rows
}

/// #324: every socket a process in `pids` holds that is not loopback: a TCP
/// connection to anything but loopback, a TCP listener or UDP endpoint
/// bound to anything but loopback. The enforcement view, independent of any
/// browser flag or request log.
fn non_loopback_endpoints(pids: &[u32]) -> Vec<Endpoint> {
    let mut found: Vec<Endpoint> = socket_table()
        .into_iter()
        .filter(|row| pids.contains(&row.pid) && !row.exposed().ip().is_loopback())
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Every address this host's own sockets are bound to (both families).
fn local_addresses() -> std::collections::BTreeSet<IpAddr> {
    socket_table().iter().map(|row| row.local.ip()).collect()
}

/// Poll `pids()` for `duration`, collecting every non-loopback endpoint.
fn endpoints_over(duration: Duration, pids: impl Fn() -> Vec<u32>) -> Vec<Endpoint> {
    let deadline = Instant::now() + duration;
    let mut all = std::collections::BTreeSet::new();
    while Instant::now() < deadline {
        all.extend(non_loopback_endpoints(&pids()));
        std::thread::sleep(Duration::from_millis(500));
    }
    all.into_iter().collect()
}

/// How often, and when, one non-loopback endpoint was seen.
struct Sighting {
    polls: u32,
    first: Duration,
    last: Duration,
    notes: BTreeSet<String>,
}

/// A process's creation time (a FILETIME), if it can be opened.
fn creation_time(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    // SAFETY: query-only open; closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 {
        return None;
    }
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: valid handle and out-pointers.
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    // SAFETY: opened above.
    unsafe { CloseHandle(handle) };
    (ok != 0)
        .then(|| (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// Whether `pid` is, right now, a member of `job` and the same process whose
/// creation time was recorded when it was seen in the job (a reused pid
/// would differ).
fn holder_check(job: HANDLE, pid: u32, recorded: Option<u64>) -> String {
    use windows_sys::Win32::System::JobObjects::IsProcessInJob;
    // SAFETY: query-only open; closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 {
        return format!(
            "holder could not be opened after the table read: {}",
            std::io::Error::last_os_error()
        );
    }
    let mut in_job = 0;
    // SAFETY: valid process and job handles and an out-pointer.
    let checked = unsafe { IsProcessInJob(handle, job, &mut in_job) } != 0;
    // SAFETY: opened above.
    unsafe { CloseHandle(handle) };
    let membership = if checked {
        format!("in our job: {}", in_job != 0)
    } else {
        "job membership unreadable".to_owned()
    };
    let identity = match (recorded, creation_time(pid)) {
        (Some(before), Some(now)) => format!("same process as recorded: {}", before == now),
        _ => "creation time unreadable".to_owned(),
    };
    format!("{membership}, {identity}")
}

/// Every UDP endpoint (IPv4 and IPv6) with its socket creation time (a
/// FILETIME) and the name of the module that created it, or why that is
/// not known. Module names only, never paths.
fn udp_owner_modules() -> BTreeMap<(SocketAddr, u32), (i64, String)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, GetOwnerModuleFromUdp6Entry, GetOwnerModuleFromUdpEntry,
        MIB_UDP6ROW_OWNER_MODULE, MIB_UDP6TABLE_OWNER_MODULE, MIB_UDPROW_OWNER_MODULE,
        MIB_UDPTABLE_OWNER_MODULE, TCPIP_OWNER_MODULE_BASIC_INFO, TCPIP_OWNER_MODULE_INFO_BASIC,
        UDP_TABLE_OWNER_MODULE,
    };
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    fn table(family: u32) -> Vec<u64> {
        let mut size = 0u32;
        for _ in 0..8 {
            let mut buffer = vec![0u64; (size as usize).div_ceil(8) + 512];
            size = (buffer.len() * 8) as u32;
            // SAFETY: `buffer` is writable (and 8-aligned) for `size` bytes.
            let status = unsafe {
                GetExtendedUdpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_MODULE,
                    0,
                )
            };
            if status == 0 {
                return buffer;
            }
        }
        Vec::new()
    }
    /// The module name from a GetOwnerModuleFrom*Entry call.
    fn module(call: impl Fn(*mut std::ffi::c_void, *mut u32) -> u32) -> String {
        let mut size = 0u32;
        let mut status = call(std::ptr::null_mut(), &mut size);
        let mut buffer = Vec::<u64>::new();
        if status == ERROR_INSUFFICIENT_BUFFER && size <= 1 << 16 {
            buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
            status = call(buffer.as_mut_ptr().cast(), &mut size);
        }
        if status != 0 || buffer.is_empty() {
            return format!("unknown (error {status})");
        }
        // SAFETY: on success the buffer starts with the basic info, whose
        // strings point into the same buffer.
        let info = unsafe { &*(buffer.as_ptr() as *const TCPIP_OWNER_MODULE_BASIC_INFO) };
        if info.pModuleName.is_null() {
            return "unknown (no name)".to_owned();
        }
        let mut len = 0usize;
        // SAFETY: a NUL-terminated string inside `buffer`.
        while unsafe { *info.pModuleName.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `len` characters were just read.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(info.pModuleName, len) })
    }
    let port = |raw: u32| u16::from_be((raw & 0xffff) as u16);
    let mut rows = BTreeMap::new();
    let v4 = table(AF_INET);
    if !v4.is_empty() {
        let head = v4.as_ptr() as *const MIB_UDPTABLE_OWNER_MODULE;
        // SAFETY: a successful call wrote the table header.
        let count = unsafe { (*head).dwNumEntries } as usize;
        // SAFETY: the rows follow the header inside the buffer the call filled.
        let first = unsafe { std::ptr::addr_of!((*head).table) } as *const MIB_UDPROW_OWNER_MODULE;
        for index in 0..count {
            // SAFETY: `index` is below the count the OS wrote.
            let row = unsafe { &*first.add(index) };
            let local = SocketAddr::new(
                Ipv4Addr::from(u32::from_be(row.dwLocalAddr)).into(),
                port(row.dwLocalPort),
            );
            let name = module(|buffer, size| {
                // SAFETY: a row from the table, and the caller's buffer and size.
                unsafe {
                    GetOwnerModuleFromUdpEntry(row, TCPIP_OWNER_MODULE_INFO_BASIC, buffer, size)
                }
            });
            rows.insert((local, row.dwOwningPid), (row.liCreateTimestamp, name));
        }
    }
    let v6 = table(AF_INET6);
    if !v6.is_empty() {
        let head = v6.as_ptr() as *const MIB_UDP6TABLE_OWNER_MODULE;
        // SAFETY: a successful call wrote the table header.
        let count = unsafe { (*head).dwNumEntries } as usize;
        // SAFETY: the rows follow the header inside the buffer the call filled.
        let first = unsafe { std::ptr::addr_of!((*head).table) } as *const MIB_UDP6ROW_OWNER_MODULE;
        for index in 0..count {
            // SAFETY: `index` is below the count the OS wrote.
            let row = unsafe { &*first.add(index) };
            let local = SocketAddr::new(
                std::net::Ipv6Addr::from(row.ucLocalAddr).into(),
                port(row.dwLocalPort),
            );
            let name = module(|buffer, size| {
                // SAFETY: a row from the table, and the caller's buffer and size.
                unsafe {
                    GetOwnerModuleFromUdp6Entry(row, TCPIP_OWNER_MODULE_INFO_BASIC, buffer, size)
                }
            });
            rows.insert((local, row.dwOwningPid), (row.liCreateTimestamp, name));
        }
    }
    rows
}

#[test]
fn a_job_list_larger_than_the_buffer_is_read_in_full() {
    use std::os::windows::io::AsRawHandle;
    // Suspended processes never run; the job's kill-on-close ends them.
    const CREATE_SUSPENDED: u32 = 0x4;
    /// Ends a suspended child on every path, a panic included.
    struct Suspended(std::process::Child);
    impl Drop for Suspended {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let job = crate::supervise::platform::Job::create().expect("job");
    // This test binary, started suspended: it never runs a line.
    let image = std::env::current_exe().expect("test binary");
    let mut children = Vec::new();
    for _ in 0..3 {
        // Each child is guarded, then assigned, before the next starts.
        let child = Suspended(
            std::process::Command::new(&image)
                .arg("--list")
                .creation_flags(CREATE_SUSPENDED)
                .spawn()
                .expect("spawn a suspended process"),
        );
        job.assign(child.0.as_raw_handle() as HANDLE)
            .expect("assign to the job");
        children.push(child);
    }
    let mut expected: Vec<u32> = children.iter().map(|child| child.0.id()).collect();
    expected.sort_unstable();
    // Room for one id: the OS reports the list does not fit, and the
    // snapshot grows until it holds every member.
    let mut listed =
        crate::worker_process::job_member_ids_from(job.handle(), 1).expect("the full list");
    listed.sort_unstable();
    job.terminate();
    drop(children);
    assert_eq!(listed, expected);
}

#[test]
fn the_endpoint_evidence_reads_a_socket_and_its_holder() {
    // The evidence helpers only run when the endpoint test fails, so they
    // are checked here on a loopback socket this test owns.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback UDP socket");
    let local = socket.local_addr().expect("local address");
    let pid = std::process::id();
    let started = creation_time(pid).expect("this process's creation time");
    let rows = udp_owner_modules();
    let (socket_created, module) = rows.get(&(local, pid)).expect("the socket's row");
    assert!(
        *socket_created as u64 >= started,
        "socket created before its process"
    );
    assert!(
        !module.is_empty() && !module.contains('\\'),
        "a module name, not a path: {module}"
    );
    // This process is in no job of ours: a fresh job says so.
    let job = crate::supervise::platform::Job::create().expect("job");
    let note = holder_check(job.handle(), pid, Some(started));
    assert_eq!(note, "in our job: false, same process as recorded: true");
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_confined_lifetime_holds_no_network_endpoint_but_loopback() {
    // #324: the whole job (browser, every helper, identity_helper included)
    // holds no non-loopback endpoint while idle on the loopback fixture, as
    // the OS reports it.
    let fixture = HttpsFixture::start();
    let profile = temp_profile("endpoints");
    let mut launch = spec(&profile, true);
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    worker
        .navigate("https://fixture.test/reports")
        .expect("the fixture is reachable through the admitted path");
    // Poll for 90 s; every non-loopback endpoint any job member holds in
    // any poll fails the test. Each one is reported with evidence: which
    // member held it (process type or image name only;
    // other arguments hold the profile path), whether that pid was still
    // the same job member right after the socket table was read, the
    // socket's creation time and owning module, and when it was seen.
    let job = worker.process.job_handle();
    let start = Instant::now();
    let mut kinds = BTreeMap::<u32, String>::new();
    let mut created = BTreeMap::<u32, Option<u64>>::new();
    let mut sightings = BTreeMap::<Endpoint, Sighting>::new();
    let mut polls = 0u32;
    while start.elapsed() < Duration::from_secs(90) {
        let processes = worker.job_processes().expect("job snapshot");
        for process in &processes {
            kinds
                .entry(process.pid)
                .or_insert_with(|| member_kind(process));
            created
                .entry(process.pid)
                .or_insert_with(|| creation_time(process.pid));
        }
        let pids: Vec<u32> = processes.iter().map(|process| process.pid).collect();
        let found = non_loopback_endpoints(&pids);
        polls += 1;
        if !found.is_empty() {
            let at = start.elapsed();
            let modules = udp_owner_modules();
            for endpoint in found {
                let recorded = created.get(&endpoint.pid).copied().flatten();
                let mut note = holder_check(job, endpoint.pid, recorded);
                if endpoint.kind == "udp" {
                    match modules.get(&(endpoint.local, endpoint.pid)) {
                        Some((socket_created, module)) => {
                            let after = match recorded {
                                Some(process) => format!(
                                    "{:.1} s after its process started",
                                    (*socket_created as f64 - process as f64) / 1e7
                                ),
                                None => format!("at FILETIME {socket_created}"),
                            };
                            note.push_str(&format!("; socket created {after}; module {module}"));
                        }
                        None => note.push_str("; not in the owner-module table"),
                    }
                }
                let sighting = sightings.entry(endpoint).or_insert(Sighting {
                    polls: 0,
                    first: at,
                    last: at,
                    notes: BTreeSet::new(),
                });
                sighting.polls += 1;
                sighting.last = at;
                sighting.notes.insert(note);
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let seen: Vec<Endpoint> = sightings.keys().cloned().collect();
    let evidence: Vec<String> = sightings
        .iter()
        .map(|(endpoint, sighting)| {
            let kind = kinds.get(&endpoint.pid).map_or("unknown", String::as_str);
            format!(
                "{} {} pid {} ({kind}): in {} of {polls} polls, first at {:.1} s, last at {:.1} s; {:?}",
                endpoint.kind,
                endpoint.local,
                endpoint.pid,
                sighting.polls,
                sighting.first.as_secs_f64(),
                sighting.last.as_secs_f64(),
                sighting.notes
            )
        })
        .collect();
    println!("SG108-EVIDENCE confined idle endpoints over 90 s: {seen:?} {evidence:?}");
    assert!(
        seen.is_empty(),
        "the idle confined lifetime holds a network endpoint: {seen:?} {evidence:?}"
    );
    worker
        .ping("after-endpoints")
        .expect("the lifetime goes on");
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
}

/// D-1 diagnostic arms: the production confined lifetime (worker, job,
/// navigation), then the engine alone on the same argv and fixture page
/// (no worker, no job), then the engine alone with the known UDP users of
/// the engine also turned off.
const D1_ARMS: [&str; 3] = ["confined", "standalone", "standalone-extra"];
/// Engine features with known UDP use in the browser or network service:
/// the built-in DNS client and its HTTPS-record and secure-DNS lookups,
/// network prediction, and local discovery. Unknown names are ignored by
/// the engine. Appended to the production list, as the engine reads only
/// the last `--disable-features`.
const D1_EXTRA_FEATURES: &str = "AsyncDns,UseDnsHttpsSvcb,DnsOverHttpsUpgrade,NetworkPrediction,PreconnectToSearch,LoadingPredictorUseOptimizationGuide,EnableMDNS,LocalNetworkAccessChecks,OptimizationHints,NetworkTimeServiceQuerying";
/// Switches that turn off background and discovery networking.
const D1_EXTRA_SWITCHES: [&str; 6] = [
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-device-discovery-notifications",
    "--dns-prefetch-disable",
    "--no-pings",
];

/// A process's type (`--utility-sub-type=` or `--type=`) or image file
/// name, read now; never other arguments (they hold the profile path).
/// The flag says whether it is a typed helper.
fn d1_kind(pid: u32) -> (String, bool) {
    match crate::worker_process::inspect(pid) {
        Ok(Some(process)) => {
            let typed = process
                .argv
                .iter()
                .any(|arg| arg.starts_with("--type=") || arg.starts_with("--utility-sub-type="));
            (member_kind(&process), typed)
        }
        Ok(None) => ("exited".to_owned(), false),
        Err(_) => ("unreadable".to_owned(), false),
    }
}

/// Seconds from FILETIME `base` to FILETIME `at`, or `unknown`.
fn d1_seconds(at: Option<i64>, base: Option<u64>) -> String {
    match (at, base) {
        (Some(at), Some(base)) => format!("{:.1}", (at as f64 - base as f64) / 1e7),
        _ => "unknown".to_owned(),
    }
}

/// D-1: poll `members()` every 250 ms for `idle`, and print a
/// `D1-EVIDENCE` line for every non-loopback endpoint any of them holds:
/// its first sighting in full (protocol, endpoints, holder pid and type
/// when it was first seen and now, job membership and identity, the
/// socket's creation time against its process and the engine, its owning
/// module, seconds since launch), then how often it was seen. Every member
/// that is not a typed helper (the worker, the browser, or another image)
/// is named once, with its start against the engine's. Returns how many
/// distinct endpoints were seen. Reports; never fails on a sighting.
fn d1_scan(
    arm: &str,
    run: u32,
    launched: Instant,
    engine_started: Option<u64>,
    idle: Duration,
    job: Option<HANDLE>,
    members: impl Fn() -> Vec<u32>,
) -> usize {
    let start = Instant::now();
    let mut kinds = BTreeMap::<u32, String>::new();
    let mut created = BTreeMap::<u32, Option<u64>>::new();
    let mut seen = BTreeMap::<Endpoint, (u32, f64, f64)>::new();
    let mut polls = 0u32;
    while start.elapsed() < idle {
        let pids = members();
        for pid in &pids {
            if kinds.contains_key(pid) {
                continue;
            }
            let started = creation_time(*pid);
            let (kind, typed) = d1_kind(*pid);
            if !typed {
                println!(
                    "D1-EVIDENCE member run={run} arm={arm} pid={pid} image={kind} process_after_engine_s={} first_seen_after_launch_s={:.1}",
                    d1_seconds(started.map(|time| time as i64), engine_started),
                    launched.elapsed().as_secs_f64()
                );
            }
            created.insert(*pid, started);
            kinds.insert(*pid, kind);
        }
        let found = non_loopback_endpoints(&pids);
        polls += 1;
        if !found.is_empty() {
            let at = launched.elapsed().as_secs_f64();
            let modules = udp_owner_modules();
            for endpoint in found {
                let entry = seen.entry(endpoint.clone()).or_insert((0, at, at));
                entry.0 += 1;
                entry.2 = at;
                if entry.0 > 1 {
                    continue;
                }
                let recorded = created.get(&endpoint.pid).copied().flatten();
                let membership = match job {
                    Some(job) => holder_check(job, endpoint.pid, recorded),
                    None => {
                        let same = match (recorded, creation_time(endpoint.pid)) {
                            (Some(before), Some(now)) => (before == now).to_string(),
                            _ => "unreadable".to_owned(),
                        };
                        format!("no job (standalone tree), same process as recorded: {same}")
                    }
                };
                let (socket_created, module) = if endpoint.kind == "udp" {
                    match modules.get(&(endpoint.local, endpoint.pid)) {
                        Some((socket_created, module)) => (Some(*socket_created), module.clone()),
                        None => (None, "not-in-owner-module-table".to_owned()),
                    }
                } else {
                    (None, "n/a".to_owned())
                };
                println!(
                    "D1-EVIDENCE sighting run={run} arm={arm} proto={} local={} remote={} pid={} kind={} holder_now={} membership=\"{membership}\" socket_after_process_s={} socket_after_engine_s={} module={module} first_seen_after_launch_s={at:.1}",
                    endpoint.kind,
                    endpoint.local,
                    endpoint.remote.map_or("-".to_owned(), |peer| peer.to_string()),
                    endpoint.pid,
                    kinds.get(&endpoint.pid).map_or("unknown", String::as_str),
                    d1_kind(endpoint.pid).0,
                    d1_seconds(socket_created, recorded),
                    d1_seconds(socket_created, engine_started),
                );
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    for (endpoint, (count, first, last)) in &seen {
        println!(
            "D1-EVIDENCE endpoint run={run} arm={arm} proto={} local={} remote={} pid={} polls={count}/{polls} first_s={first:.1} last_s={last:.1}",
            endpoint.kind,
            endpoint.local,
            endpoint.remote.map_or("-".to_owned(), |peer| peer.to_string()),
            endpoint.pid,
        );
    }
    let types: BTreeSet<&str> = kinds.values().map(String::as_str).collect();
    println!(
        "D1-EVIDENCE run={run} arm={arm} idle_s={} polls={polls} processes={} types={types:?} endpoints={}",
        idle.as_secs(),
        kinds.len(),
        seen.len()
    );
    seen.len()
}

/// D-1, arm `confined`: the production lifetime, as the endpoint test runs
/// it: the window starts once the fixture page has loaded. A failed launch
/// or navigation is reported, and the run counts as failed (`None`).
fn d1_confined(fixture: &HttpsFixture, run: u32, idle: Duration) -> Option<usize> {
    let profile = temp_profile("d1-confined");
    let mut launch = spec(&profile, true);
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let launched = Instant::now();
    let mut worker = match launch_worker(&launch, &Policy(PolicyKeyState::Absent)) {
        Ok(worker) => worker,
        Err(error) => {
            println!("D1-EVIDENCE failed run={run} arm=confined step=launch error={error:?}");
            let _ = std::fs::remove_dir_all(&profile);
            return None;
        }
    };
    let engine_started = creation_time(worker.browser_pid());
    let found = match worker.navigate("https://fixture.test/reports") {
        Ok(_) => {
            let job = worker.process.job_handle();
            Some(d1_scan(
                "confined",
                run,
                launched,
                engine_started,
                idle,
                Some(job),
                || {
                    worker
                        .job_processes()
                        .map(|processes| processes.iter().map(|process| process.pid).collect())
                        .unwrap_or_default()
                },
            ))
        }
        Err(error) => {
            println!("D1-EVIDENCE failed run={run} arm=confined step=navigate error={error:?}");
            None
        }
    };
    let report = worker.shutdown();
    if !report.job_empty || !report.profile_removed || profile.exists() {
        println!(
            "D1-EVIDENCE shutdown run={run} arm=confined job_empty={} profile_removed={} profile_exists={}",
            report.job_empty,
            report.profile_removed,
            profile.exists()
        );
    }
    found
}

/// An engine started outside any job: its whole process tree is ended when
/// this guard drops, a panic included.
struct EngineTree(std::process::Child);
impl Drop for EngineTree {
    fn drop(&mut self) {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &self.0.id().to_string(), "/T", "/F"])
            .output();
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// D-1, arms `standalone` and `standalone-extra`: the engine on the
/// production argv (no pipe, as nothing drives it) opening the fixture page
/// itself, outside any job; with `extra`, the known UDP users are off too.
/// A failed start is reported, and the run counts as failed (`None`).
fn d1_standalone(fixture: &HttpsFixture, run: u32, idle: Duration, extra: bool) -> Option<usize> {
    let arm = if extra { D1_ARMS[2] } else { D1_ARMS[1] };
    let profile = temp_profile("d1-standalone");
    let destinations =
        [
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture destination"),
        ];
    let mut argv = crate::confinement::build_worker_argv(&profile, &destinations).expect("argv");
    argv.retain(|arg| arg != "--remote-debugging-pipe");
    // The initial page is the last argument.
    argv.pop();
    if extra {
        for arg in argv.iter_mut() {
            if arg.starts_with("--disable-features=") {
                arg.push(',');
                arg.push_str(D1_EXTRA_FEATURES);
            }
        }
        argv.extend(D1_EXTRA_SWITCHES.iter().map(|switch| switch.to_string()));
    }
    argv.push(test_certificate_flag(&fixture.spki));
    argv.push("https://fixture.test/reports".to_owned());
    let launched = Instant::now();
    let found = match std::process::Command::new(engine().path())
        .args(&argv)
        .spawn()
    {
        Ok(child) => {
            let tree = EngineTree(child);
            let root = tree.0.id();
            let engine_started = creation_time(root);
            let found = d1_scan(arm, run, launched, engine_started, idle, None, || {
                descendants(root)
            });
            drop(tree);
            Some(found)
        }
        Err(error) => {
            println!("D1-EVIDENCE failed run={run} arm={arm} step=launch error={error}");
            None
        }
    };
    std::thread::sleep(Duration::from_secs(2));
    let _ = std::fs::remove_dir_all(&profile);
    found
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn d1_repeated_lifetimes_report_every_non_loopback_endpoint() {
    // D-1: one CI job saw a UDP endpoint on 0.0.0.0 held by a member of a
    // confined lifetime's job, and no rerun saw it again. Off unless
    // ORCEL_D1_DIAG_RUNS is set (a report-only CI step sets it): then it
    // runs that many lifetimes, rotating the arms, and prints D1-EVIDENCE
    // lines. It never fails on a sighting or a failed run; the endpoint
    // test is the check.
    let runs = match std::env::var("ORCEL_D1_DIAG_RUNS")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
    {
        Some(runs) if runs > 0 => runs.min(90),
        _ => {
            println!("D1-EVIDENCE skipped: ORCEL_D1_DIAG_RUNS is not set");
            return;
        }
    };
    // The endpoint test's window by default.
    let idle = Duration::from_secs(
        std::env::var("ORCEL_D1_DIAG_IDLE_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(90)
            .clamp(5, 90),
    );
    let _ = engine();
    println!(
        "D1-EVIDENCE config runs={runs} idle_s={} arms={D1_ARMS:?} extra_features={D1_EXTRA_FEATURES} extra_switches={D1_EXTRA_SWITCHES:?}",
        idle.as_secs()
    );
    let fixture = HttpsFixture::start();
    // Per arm: lifetimes, failed runs, lifetimes with an endpoint, endpoints.
    let mut totals = BTreeMap::<&str, (u32, u32, u32, usize)>::new();
    for run in 0..runs {
        let arm = D1_ARMS[run as usize % D1_ARMS.len()];
        let found = match arm {
            "confined" => d1_confined(&fixture, run, idle),
            "standalone" => d1_standalone(&fixture, run, idle, false),
            _ => d1_standalone(&fixture, run, idle, true),
        };
        let total = totals.entry(arm).or_insert((0, 0, 0, 0));
        total.0 += 1;
        match found {
            None => total.1 += 1,
            Some(found) => {
                if found > 0 {
                    total.2 += 1;
                }
                total.3 += found;
            }
        }
    }
    for (arm, (lifetimes, failed, with_endpoint, endpoints)) in &totals {
        println!(
            "D1-EVIDENCE summary arm={arm} lifetimes={lifetimes} failed={failed} with_endpoint={with_endpoint} endpoints={endpoints}"
        );
    }
}

/// This host's own non-loopback IPv4 address, if it has one (a UDP
/// "connect" sends nothing; it only selects the route).
fn lan_address() -> Option<Ipv4Addr> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    probe.connect("192.0.2.1:9").ok()?;
    match probe.local_addr().ok()?.ip() {
        IpAddr::V4(address) if !address.is_loopback() && !address.is_unspecified() => Some(address),
        _ => None,
    }
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_page_cannot_reach_the_lan_through_webrtc_fetch_or_sockets() {
    // #324: an admitted page tries WebRTC ICE (STUN over UDP and TCP),
    // fetch, WebSocket and sendBeacon toward this host's own LAN address,
    // where the test listens. The enforcement evidence is twofold: nothing
    // arrives at the listeners, and the OS shows no TCP connection, no
    // listener and no mDNS endpoint of the job beyond loopback. WebRTC's
    // ephemeral ICE sockets (bound, sending nothing under the UDP policy)
    // are reported.
    let Some(lan) = lan_address() else {
        println!("SG108-EVIDENCE no non-loopback interface: the LAN egress check is skipped");
        return;
    };
    let udp = std::net::UdpSocket::bind((lan, 0)).expect("udp listener");
    udp.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let tcp = std::net::TcpListener::bind((lan, 0)).expect("tcp listener");
    tcp.set_nonblocking(true).expect("nonblocking");
    let (udp_port, tcp_port) = (
        udp.local_addr().unwrap().port(),
        tcp.local_addr().unwrap().port(),
    );
    // Positive control: the listeners are reachable at that address (no
    // firewall drops what arrives there), so "nothing arrived" means the
    // page sent nothing.
    let mut buffer = [0u8; 2048];
    std::net::UdpSocket::bind((lan, 0))
        .and_then(|probe| probe.send_to(b"control", (lan, udp_port)))
        .expect("control datagram");
    assert!(
        udp.recv_from(&mut buffer).is_ok(),
        "the UDP listener is not reachable at {lan}"
    );
    let _control = std::net::TcpStream::connect_timeout(
        &SocketAddr::from((lan, tcp_port)),
        Duration::from_secs(5),
    )
    .expect("control connection");
    let accepted = (0..50).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        tcp.accept().is_ok()
    });
    assert!(accepted, "the TCP listener is not reachable at {lan}");
    let fixture = HttpsFixture::start();
    let profile = temp_profile("endpoints-page");
    let mut launch = spec(&profile, true);
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    worker
        .navigate(&format!(
            "https://fixture.test/rtc?ip={lan}&udp={udp_port}&tcp={tcp_port}"
        ))
        .expect("rtc page");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut seen = std::collections::BTreeSet::new();
    let (mut datagrams, mut connections) = (0usize, 0usize);
    while Instant::now() < deadline {
        seen.extend(non_loopback_endpoints(&job_pids(&worker)));
        if udp.recv_from(&mut buffer).is_ok() {
            datagrams += 1;
        }
        if tcp.accept().is_ok() {
            connections += 1;
        }
    }
    // Any TCP connection or listener, and mDNS (UDP 5353) on any address.
    let flagged: Vec<&Endpoint> = seen
        .iter()
        .filter(|entry| entry.kind != "udp" || entry.local.port() == 5353)
        .collect();
    let ice = seen.iter().filter(|entry| entry.kind == "udp").count();
    println!(
        "SG108-EVIDENCE page egress: {datagrams} datagrams and {connections} connections at {lan}; flagged endpoints {flagged:?}; {ice} ephemeral ICE UDP endpoints"
    );
    assert_eq!(
        (datagrams, connections),
        (0, 0),
        "a page reached the LAN listener"
    );
    // The page's script did run: WebRTC gathered candidates on sockets of
    // its own.
    assert!(ice > 0, "the page never created a peer connection");
    assert!(
        flagged.is_empty(),
        "the job held a network endpoint beyond loopback: {flagged:?}"
    );
    // The page did run: the fixture served it.
    assert!(fixture.hits().iter().any(|hit| hit.contains("/rtc?")));
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
}

/// `root` and every process descended from it, by parent process id and
/// creation time (a process snapshot; an engine started outside any job).
fn descendants(root: u32) -> Vec<u32> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: snapshot of all processes; closed below.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let mut pairs = Vec::new();
    // SAFETY: an all-zero PROCESSENTRY32W with dwSize set is valid input.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: `snap` is a process snapshot; `entry` is writable.
    let mut more = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    while more {
        pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
        // SAFETY: as above.
        more = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }
    // SAFETY: `snap` was opened above and is closed exactly once.
    unsafe { CloseHandle(snap) };
    // A parent id names a process only if the child started at or after
    // it: an exited parent's id can be reused by a later, unrelated
    // process. A process whose start cannot be read is left out.
    let mut tree = vec![root];
    let mut started = BTreeMap::<u32, Option<u64>>::new();
    started.insert(root, creation_time(root));
    let mut grew = true;
    while grew {
        grew = false;
        for (pid, parent) in &pairs {
            if !tree.contains(parent) || tree.contains(pid) {
                continue;
            }
            let child = *started.entry(*pid).or_insert_with(|| creation_time(*pid));
            let born = started.get(parent).copied().flatten();
            if let (Some(child), Some(born)) = (child, born) {
                if child >= born {
                    tree.push(*pid);
                    grew = true;
                }
            }
        }
    }
    tree
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn the_endpoint_scan_detects_an_unconfined_engine() {
    // #324 negative control: the same scan, over an Edge started with the
    // production argv minus the disabled features. On a host whose Edge
    // reaches out (a Microsoft account, Cast devices on the LAN), it must
    // find the leak; ORCEL_SG108_EXPECT_LEAK=1 makes that a requirement.
    // Elsewhere the result is reported only.
    let profile = temp_profile("endpoints-control");
    let destinations =
        [
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture destination"),
        ];
    let mut argv = crate::confinement::build_worker_argv(&profile, &destinations).expect("argv");
    // Unconfined in exactly the way #324 measured: no disabled features. No
    // pipe either, as nothing drives this engine.
    argv.retain(|arg| !arg.starts_with("--disable-features=") && arg != "--remote-debugging-pipe");
    let mut edge = std::process::Command::new(engine().path())
        .args(&argv)
        .spawn()
        .expect("control engine");
    let root = edge.id();
    let seen = endpoints_over(Duration::from_secs(90), || descendants(root));
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &root.to_string(), "/T", "/F"])
        .output();
    let _ = edge.wait();
    std::thread::sleep(Duration::from_secs(2));
    let _ = std::fs::remove_dir_all(&profile);
    println!("SG108-EVIDENCE unconfined control endpoints over 90 s: {seen:?}");
    if std::env::var("ORCEL_SG108_EXPECT_LEAK").as_deref() == Ok("1") {
        // What #324 saw: an outbound TCP connection to a remote address, and
        // a UDP endpoint. A scan that mislocates the remote address (for
        // example by reading the local one) cannot satisfy the first.
        // A connection to a known remote service port (Cast 8009, TLS 443)
        // on an address that is none of this host's own (any family). A
        // scan that read the local fields for the remote ones cannot satisfy
        // it.
        let own = local_addresses();
        let tcp_out = seen.iter().any(|entry| {
            entry.remote.is_some_and(|peer| {
                matches!(peer.port(), 443 | 8009)
                    && peer.ip() != entry.local.ip()
                    && !own.contains(&peer.ip())
            })
        });
        let udp = seen.iter().any(|entry| entry.kind == "udp");
        assert!(
            tcp_out && udp,
            "the scan missed a leak this host is known to produce: {seen:?}"
        );
    }
}

/// Decision 7: a link or reparse point inside the runtime tree refuses it,
/// as do entry points other than `<root>/dist/main.js`. Needs no Edge.
#[test]
fn runtime_pin_refuses_a_linked_tree() {
    let root = crate::runtime_pin::tests::scratch("links");
    assert!(crate::runtime_pin::worker_root(&root.join("dist/other.js")).is_err());
    assert!(crate::runtime_pin::worker_root(&root.join("lib/main.js")).is_err());
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(root.join("dist").join("linked"))
        .arg(root.join("node_modules").join("typescript"))
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    assert!(crate::runtime_pin::runtime_files(&root).is_err());
    std::fs::remove_dir(root.join("dist").join("linked")).unwrap();
    assert!(crate::runtime_pin::runtime_files(&root).is_ok());
    let junction = |link: PathBuf, target: PathBuf| {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    };
    let node = root.join("node.exe");
    let main = root.join("dist").join("main.js");
    assert!(crate::runtime_pin::measure_and_hold(&node, &main).is_ok());
    // The judge's case: node_modules itself a junction. The tree below it
    // reads normally, so only the held path components can catch it.
    let real = root.join("modules-real");
    std::fs::rename(root.join("node_modules"), &real).unwrap();
    junction(root.join("node_modules"), real.clone());
    assert!(crate::runtime_pin::runtime_files(&root).is_ok());
    assert!(crate::runtime_pin::measure_and_hold(&node, &main).is_err());
    std::fs::remove_dir(root.join("node_modules")).unwrap();
    std::fs::rename(&real, root.join("node_modules")).unwrap();
    // The worker root reached through a junction above it.
    let via = root.with_extension("via");
    junction(via.clone(), root.clone());
    assert!(crate::runtime_pin::measure_and_hold(
        &via.join("node.exe"),
        &via.join("dist").join("main.js")
    )
    .is_err());
    std::fs::remove_dir(&via).unwrap();
    assert!(crate::runtime_pin::measure_and_hold(&node, &main).is_ok());
    std::fs::remove_file(root.join("package.json")).unwrap();
    assert!(crate::runtime_pin::runtime_files(&root).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_pinned_runtime_runs_held_and_a_changed_one_never_starts() {
    let (node, main) = prerequisites();
    let (pin, held) =
        crate::runtime_pin::measure_and_hold(&node, &main).expect("measure the real runtime");
    let files = held.len();
    drop(held);
    assert!(
        files > 100,
        "node.exe, dist and playwright-core: {files} files"
    );
    // A pin the files do not match refuses before anything starts.
    let profile = temp_profile("pin-wrong");
    let mut wrong = spec(&profile, true);
    wrong.runtime_pin = Some(crate::runtime_pin::RuntimePin {
        tree_sha256: "0".repeat(64),
        ..pin.clone()
    });
    let refused = launch_worker(&wrong, &Policy(PolicyKeyState::Absent))
        .err()
        .expect("a mismatched runtime is refused");
    assert!(
        matches!(
            refused,
            HostError::Unavailable(UnavailableReason::UnsupportedRuntime)
        ),
        "{refused:?}"
    );
    assert!(
        std::fs::read_dir(&profile)
            .expect("profile")
            .next()
            .is_none(),
        "the refused launch touched the profile"
    );
    let _ = std::fs::remove_dir_all(&profile);
    // A node.exe in a folder this user can change (CI's toolcache, for one)
    // is refused even with the matching pin: a DLL planted beside it would
    // load first. The full run is evidenced where Node is installed under
    // Program Files.
    if crate::runtime_pin::node_folder_writable(&node) {
        let profile = temp_profile("pin-writable");
        let mut writable = spec(&profile, true);
        writable.runtime_pin = Some(pin);
        let refused = launch_worker(&writable, &Policy(PolicyKeyState::Absent))
            .err()
            .expect("a node.exe in a writable folder is refused");
        assert!(
            matches!(
                refused,
                HostError::Unavailable(UnavailableReason::UnsupportedRuntime)
            ),
            "{refused:?}"
        );
        let _ = std::fs::remove_dir_all(&profile);
        println!("SG108-EVIDENCE runtime pin: node.exe folder is user-writable here; the pinned launch was refused typed");
        return;
    }
    // The matching pin runs, holding every runtime file for the lifetime.
    let profile = temp_profile("pin-right");
    let mut right = spec(&profile, true);
    right.runtime_pin = Some(pin);
    let mut worker =
        launch_worker(&right, &Policy(PolicyKeyState::Absent)).expect("the pinned launch");
    assert_eq!(worker.runtime_files_held(), files);
    worker.ping("pinned-1").expect("ping");
    // While the worker runs, its files cannot be changed or removed.
    assert!(std::fs::OpenOptions::new()
        .append(true)
        .open(&main)
        .is_err());
    assert!(std::fs::OpenOptions::new()
        .append(true)
        .open(&node)
        .is_err());
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
    // Released with the worker.
    assert!(std::fs::OpenOptions::new().append(true).open(&main).is_ok());
    println!(
        "SG108-EVIDENCE runtime pin: {files} runtime files and directories held for the lifetime; a mismatched pin refused before launch"
    );
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn launch_verifies_the_job_and_shuts_down_without_residue() {
    let profile = temp_profile("lifecycle");
    let mut worker =
        launch_worker(&spec(&profile, true), &Policy(PolicyKeyState::Absent)).expect("launch");
    let pids = job_pids(&worker);
    assert!(pids.contains(&worker.worker_pid()));
    assert!(pids.contains(&worker.browser_pid()));
    assert!(
        pids.len() <= JOB_ACTIVE_PROCESS_LIMIT as usize,
        "{} processes",
        pids.len()
    );
    assert_eq!(worker.verify().expect("verify"), worker.browser_pid());
    worker.ping("native-1").expect("ping");
    // Control for the machine-wide residue check: it sees the verified
    // browser process (by pid: discovery may pick Edge or Chrome).
    let holders = processes_referencing(&profile);
    let browser = worker.browser_pid().to_string();
    assert!(
        holders
            .lines()
            .any(|line| line.split(' ').next() == Some(browser.as_str())),
        "the residue query does not see the running browser {browser}: {holders}"
    );
    let started = Instant::now();
    let report = worker.shutdown();
    eprintln!(
        "SG108-DIAG graceful shutdown took {:?}: {report:?}",
        started.elapsed()
    );
    assert!(report.graceful, "the worker did not answer bye and exit 0");
    assert!(report.job_empty, "the job did not empty");
    assert!(all_dead(&pids, EVENT_DEADLINE), "a job member survived");
    assert_profile_gone(report.profile_removed, &profile);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn dropping_supervision_kills_the_job_and_removes_the_profile() {
    let profile = temp_profile("drop");
    let worker =
        launch_worker(&spec(&profile, true), &Policy(PolicyKeyState::Absent)).expect("launch");
    let pids = job_pids(&worker);
    drop(worker);
    assert!(
        all_dead(&pids, EVENT_DEADLINE),
        "a job member survived the drop"
    );
    assert_profile_gone(!profile.exists(), &profile);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_crashed_worker_is_detected_contained_and_restartable() {
    let profile = temp_profile("crash");
    let mut worker =
        launch_worker(&spec(&profile, false), &Policy(PolicyKeyState::Absent)).expect("launch");
    let pids = job_pids(&worker);
    terminate(worker.worker_pid());
    assert!(
        worker.ping("after-crash").is_err(),
        "a dead worker answered"
    );
    let report = worker.kill();
    assert!(report.job_empty && !report.graceful);
    assert!(
        all_dead(&pids, EVENT_DEADLINE),
        "the engine outlived its worker"
    );
    // The same profile can be used again once the crashed lifetime is gone.
    // Windows releases the dead engine's exclusive profile lock a moment
    // after the job empties (0.2-4.4 s observed); relaunching earlier makes
    // the new engine exit, so wait (bounded) for the release first.
    assert!(
        wait_for_profile_lock_release(&profile, Duration::from_secs(30)),
        "the crashed engine's profile lock was never released"
    );
    let mut again =
        launch_worker(&spec(&profile, true), &Policy(PolicyKeyState::Absent)).expect("relaunch");
    again.ping("restarted").expect("ping after restart");
    let second_lifetime = job_pids(&again);
    let report = again.shutdown();
    assert!(report.job_empty, "the restarted job did not empty");
    assert!(
        all_dead(&second_lifetime, EVENT_DEADLINE),
        "a restarted member survived"
    );
    assert_profile_gone(report.profile_removed, &profile);
}

/// Wait until Chromium's exclusive `lockfile` in `profile` is gone or can
/// be opened with no sharing, i.e. no process (or kernel mapping) holds it.
fn wait_for_profile_lock_release(profile: &Path, timeout: Duration) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    let lock = profile.join("lockfile");
    let started = Instant::now();
    loop {
        let free = !lock.exists()
            || std::fs::OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&lock)
                .is_ok();
        if free {
            eprintln!(
                "SG108-DIAG profile lock released after {:?}",
                started.elapsed()
            );
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// No process anywhere on the machine (not only the job's recorded
/// members) may still name `profile` on its command line once supervision
/// has ended: a helper started outside the job would otherwise go unseen.
fn assert_no_process_references(profile: &Path) {
    let deadline = Instant::now() + EVENT_DEADLINE;
    loop {
        let holders = processes_referencing(profile);
        if holders.is_empty() {
            return;
        }
        // #374: wait for those processes to exit (their handles), then look
        // again; a process that never exits still fails at the deadline.
        let pids: Vec<u32> = holders
            .lines()
            .filter_map(|line| line.split(' ').next()?.parse().ok())
            .collect();
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero() && all_dead(&pids, left),
            "processes still reference {}: {holders}",
            profile.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Every process except this one whose command line names the profile
/// directory, as "pid image" lines (native process snapshot).
fn processes_referencing(profile: &Path) -> String {
    let marker = profile
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .expect("profile directory name");
    crate::worker_process::processes_with_command_line_containing(&marker)
        .iter()
        .map(|process| format!("{} {}", process.pid, process.image.display()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The launcher must have removed the profile within its own budget. A
/// failure is diagnosed (the held file and how long it stays held, which
/// also cleans up) and still fails the test.
fn assert_profile_gone(reported_removed: bool, profile: &Path) {
    assert_no_process_references(profile);
    if reported_removed && !profile.exists() {
        return;
    }
    diagnose_locked(profile);
    panic!(
        "profile not removed by the launcher (reported removed: {reported_removed}): {}",
        profile.display()
    );
}

/// The real registry precondition on this machine: a launch exactly when
/// the policy check passes, and typed ManagedPolicy (nothing started)
/// exactly when it refuses. Hosted CI runners carry Edge policies, so both
/// outcomes are legitimate; which one ran is printed as evidence.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn the_real_registry_precondition_decides_the_launch() {
    let profile = temp_profile("registry");
    let launch = spec(&profile, true);
    let expected_refusal =
        crate::confinement::assert_no_managed_policy(launch.engine.kind(), &RegistryPolicySource)
            .is_err();
    match launch_worker(&launch, &RegistryPolicySource) {
        Ok(mut worker) => {
            assert!(!expected_refusal, "launched despite a managed policy");
            worker.ping("registry").expect("ping");
            let report = worker.shutdown();
            assert!(report.job_empty, "the job did not empty");
            assert_profile_gone(report.profile_removed, &profile);
            eprintln!("SG108-EVIDENCE registry precondition: no managed policy; launched");
        }
        Err(HostError::Unavailable(UnavailableReason::ManagedPolicy)) => {
            assert!(expected_refusal, "refused without a managed policy");
            assert_profile_gone(remove_profile(&profile), &profile);
            eprintln!(
                "SG108-EVIDENCE registry precondition: managed policy present; refused typed"
            );
        }
        Err(other) => panic!("unexpected launch result: {other:?}"),
    }
}

/// Investigation aid: name the first file that cannot be opened for
/// deletion and measure how long the lock lasts.
fn diagnose_locked(profile: &Path) {
    fn first_locked(dir: &Path) -> Option<PathBuf> {
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = first_locked(&path) {
                    return Some(found);
                }
            } else if std::fs::OpenOptions::new().write(true).open(&path).is_err() {
                return Some(path);
            }
        }
        None
    }
    let started = Instant::now();
    let locked = first_locked(profile);
    eprintln!("SG108-DIAG locked file: {locked:?}");
    // #483: a handle opened without delete sharing blocks the removal yet
    // allows the write test above, so look for that, folders included, and
    // ask Restart Manager who holds the profile's files.
    let entries = profile_entries(profile, 512);
    let undeletable: Vec<&PathBuf> = entries
        .iter()
        .filter(|path| !openable_for_delete(path))
        .take(8)
        .collect();
    eprintln!("SG108-DIAG not openable for delete: {undeletable:?}");
    let files: Vec<PathBuf> = entries
        .iter()
        .filter(|path| path.is_file())
        .cloned()
        .collect();
    let holders = file_holders(&files);
    eprintln!("SG108-DIAG holders (Restart Manager): {holders:?}");
    // #483: who each holder is: inside a job or not, its parent, its role
    // and age (never its whole command line, which may be a user's own
    // browser).
    // The profile folder is created just before the launch: its creation
    // time is the lifetime's start.
    let lifetime_start = std::fs::metadata(profile)
        .and_then(|metadata| metadata.created())
        .ok()
        .and_then(filetime_ticks);
    for (pid, _) in holders.iter().flatten() {
        eprintln!(
            "SG108-DIAG holder {pid}: {}",
            describe_holder(*pid, lifetime_start)
        );
    }
    while profile.exists() && started.elapsed() < Duration::from_secs(90) {
        let _ = std::fs::remove_dir_all(profile);
        std::thread::sleep(Duration::from_millis(250));
    }
    eprintln!(
        "SG108-DIAG removable after a further {:?} (exists: {})",
        started.elapsed(),
        profile.exists()
    );
}

/// #483: the cleanup diagnostics see a handle without delete sharing, and
/// Restart Manager names its holder (this process).
#[test]
fn cleanup_diagnostics_name_a_handle_that_blocks_deletion() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = std::env::temp_dir().join(format!("orcel-483-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let held = dir.join("sub").join("held.txt");
    std::fs::write(&held, b"x").unwrap();
    let free = dir.join("free.txt");
    std::fs::write(&free, b"y").unwrap();
    assert!(openable_for_delete(&held) && openable_for_delete(&dir));
    // Read and write sharing, no delete sharing: writes still open.
    let handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2)
        .open(&held)
        .unwrap();
    assert!(std::fs::OpenOptions::new().write(true).open(&held).is_ok());
    assert!(!openable_for_delete(&held));
    assert!(openable_for_delete(&free));
    let entries = profile_entries(&dir, 512);
    assert!(
        entries.contains(&held) && entries.contains(&free) && entries.contains(&dir.join("sub"))
    );
    let holders = file_holders(&[held.clone(), free.clone()]).expect("Restart Manager");
    assert!(
        holders.iter().any(|(pid, _)| *pid == std::process::id()),
        "{holders:?}"
    );
    // #483: the holder description is filled in. This process was created
    // before the test folder, so its offset is negative; it has ancestors
    // (cargo at least) and a job answer.
    let start = std::fs::metadata(&dir)
        .and_then(|metadata| metadata.created())
        .ok()
        .and_then(filetime_ticks);
    assert!(start.is_some());
    let described = describe_holder(std::process::id(), start);
    assert!(
        described.contains("created Some(\"-")
            && described.contains("ancestors [\"")
            && described.contains("in a job: Some("),
        "{described}"
    );
    drop(handle);
    assert!(openable_for_delete(&held));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// #483: a process's creation time in FILETIME ticks (100 ns since 1601).
fn process_created(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    // SAFETY: plain open with query-only rights, closed by the guard.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = crate::supervise::platform::OwnedHandle::new(handle)?;
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: valid handle and out-pointers.
    let timed = unsafe {
        GetProcessTimes(
            handle.raw(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } != 0;
    timed.then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// #483: a `SystemTime` in FILETIME ticks.
fn filetime_ticks(time: std::time::SystemTime) -> Option<u64> {
    // Seconds from 1601-01-01 to 1970-01-01.
    const EPOCH_GAP_SECS: u64 = 11_644_473_600;
    let since = time.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((since.as_secs() + EPOCH_GAP_SECS) * 10_000_000 + u64::from(since.subsec_nanos()) / 100)
}

/// #483: who a holder process is, against the lifetime that owned the
/// profile (`lifetime_start`, the profile folder's creation, in FILETIME
/// ticks): when it was created relative to that start (before means it
/// cannot be this lifetime's engine; after means this lifetime started it
/// somewhere outside the job), its ancestors (image names; a parent counts
/// only if it is older than its child, since pids are reused), whether it
/// runs inside any job object, and its Chromium `--type=` role. Nothing else
/// from its command line is shown.
fn describe_holder(pid: u32, lifetime_start: Option<u64>) -> String {
    use windows_sys::Win32::Foundation::BOOL;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::JobObjects::IsProcessInJob;
    let name_of = |entry: &PROCESSENTRY32W| {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        String::from_utf16_lossy(&entry.szExeFile[..len])
    };
    let mut entries: Vec<(u32, u32, String)> = Vec::new();
    // SAFETY: a process snapshot with documented flags, closed by the guard.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if let Some(snapshot) = crate::supervise::platform::OwnedHandle::new(snapshot) {
        // SAFETY: zeroed PROCESSENTRY32W with dwSize set is the documented input.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: valid snapshot handle and entry out-pointer.
        let mut more = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0;
        while more {
            entries.push((
                entry.th32ProcessID,
                entry.th32ParentProcessID,
                name_of(&entry),
            ));
            // SAFETY: as above.
            more = unsafe { Process32NextW(snapshot.raw(), &mut entry) } != 0;
        }
    }
    let created = process_created(pid);
    let offset = created.zip(lifetime_start).map(|(created, start)| {
        let millis = (created as i128 - start as i128) / 10_000;
        format!("{millis:+} ms")
    });
    // Ancestors, nearest first, up to six; a parent must predate its child.
    let mut ancestors = Vec::new();
    let (mut child, mut child_created) = (pid, created);
    for _ in 0..6 {
        let Some(&(_, parent, _)) = entries.iter().find(|(id, _, _)| *id == child) else {
            break;
        };
        let Some((_, _, name)) = entries.iter().find(|(id, _, _)| *id == parent) else {
            // An orphan (likely after a killed browser): the parent has
            // exited, but its pid still says who started the holder.
            ancestors.push(format!("<exited>({parent})"));
            break;
        };
        let parent_created = process_created(parent);
        if let (Some(parent_at), Some(child_at)) = (parent_created, child_created) {
            if parent_at > child_at {
                break;
            }
        }
        ancestors.push(format!("{name}({parent})"));
        child = parent;
        child_created = parent_created;
    }
    let role = crate::worker_process::inspect(pid)
        .ok()
        .flatten()
        .and_then(|process| {
            process
                .argv
                .iter()
                .find_map(|arg| arg.strip_prefix("--type=").map(str::to_owned))
        });
    // SAFETY: plain open with query-only rights, closed by the guard.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let in_job = crate::supervise::platform::OwnedHandle::new(handle).and_then(|handle| {
        let mut in_job: BOOL = 0;
        // SAFETY: valid handle; a null job asks about any job.
        (unsafe { IsProcessInJob(handle.raw(), 0, &mut in_job) } != 0).then_some(in_job != 0)
    });
    format!(
        "created {offset:?} relative to the lifetime's start, ancestors {ancestors:?}, in a job: {in_job:?}, role: {role:?}"
    )
}

/// #483: every file and folder under `root` (the folders first), at most
/// `limit`.
fn profile_entries(root: &Path, limit: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in read.flatten() {
            if out.len() >= limit {
                return out;
            }
            let path = entry.path();
            if path.is_dir() {
                pending.push(path.clone());
            }
            out.push(path);
        }
    }
    out
}

/// #483: whether `path` (a file or a folder) can be opened for deletion
/// while sharing everything; another handle without delete sharing makes
/// this fail. Nothing is deleted.
fn openable_for_delete(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const DELETE: u32 = 0x0001_0000;
    const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(SHARE_ALL)
        .custom_flags(BACKUP_SEMANTICS)
        .open(path)
        .is_ok()
}

/// #483: the processes Restart Manager reports as holding any of `files`
/// open, as (pid, application name).
fn file_holders(files: &[PathBuf]) -> Result<Vec<(u32, String)>, u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };
    const ERROR_MORE_DATA: u32 = 234;
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let mut session = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    // SAFETY: valid out-pointers; the key buffer has room for the key and NUL.
    let status = unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) };
    if status != 0 {
        return Err(status);
    }
    let wide: Vec<Vec<u16>> = files
        .iter()
        .map(|path| path.as_os_str().encode_wide().chain(Some(0)).collect())
        .collect();
    let pointers: Vec<*const u16> = wide.iter().map(|name| name.as_ptr()).collect();
    let result = (|| {
        // SAFETY: `pointers` holds NUL-terminated names that outlive the call.
        let status = unsafe {
            RmRegisterResources(
                session,
                pointers.len() as u32,
                pointers.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        if status != 0 {
            return Err(status);
        }
        let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
        loop {
            let mut needed = 0u32;
            let mut count = infos.len() as u32;
            let mut reasons = 0u32;
            // SAFETY: `infos` has room for `count` entries.
            let status = unsafe {
                RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    infos.as_mut_ptr(),
                    &mut reasons,
                )
            };
            if status == ERROR_MORE_DATA && needed as usize > infos.len() && needed <= 256 {
                // SAFETY: RM_PROCESS_INFO is plain data; zeroed is a valid value.
                infos = vec![unsafe { std::mem::zeroed() }; needed as usize];
                continue;
            }
            if status != 0 {
                return Err(status);
            }
            return Ok(infos[..count as usize]
                .iter()
                .map(|info| {
                    let len = info
                        .strAppName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(info.strAppName.len());
                    (
                        info.Process.dwProcessId,
                        String::from_utf16_lossy(&info.strAppName[..len]),
                    )
                })
                .collect());
        }
    })();
    // SAFETY: the session was started above.
    unsafe { RmEndSession(session) };
    result
}

/// Child half of the host-death test: launch, publish the job pids, wait to
/// be killed. A no-op unless the parent test started this process.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn host_child_entry() {
    let Some(out) = std::env::var_os(CHILD_MARKER) else {
        return;
    };
    // #298: an ephemeral profile made the product way, under the root the
    // parent names; the parent learns its path from the published file.
    let root =
        PathBuf::from(std::env::var_os("ORCEL_SG108_HOST_CHILD_PROFILE").expect("profile root"));
    let profile = crate::worker_launch::ephemeral_profile_dir(&root).expect("profile name");
    let worker =
        launch_worker(&spec(&profile, true), &Policy(PolicyKeyState::Absent)).expect("launch");
    // The worker and the browser first, then every other current member.
    let first = [worker.worker_pid(), worker.browser_pid()];
    let mut pids = first.to_vec();
    pids.extend(
        job_pids(&worker)
            .into_iter()
            .filter(|pid| !first.contains(pid)),
    );
    let mut text: Vec<String> = vec![profile.display().to_string()];
    text.extend(pids.iter().map(u32::to_string));
    std::fs::write(PathBuf::from(out), text.join("\n")).expect("publish pids");
    std::thread::sleep(Duration::from_secs(120));
    drop(worker);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn killing_the_host_process_takes_the_worker_and_engine_down() {
    // The profile root, owned by this test; the child host makes its
    // ephemeral profile inside it.
    let root = temp_profile("host-death");
    let out = root.with_extension("pids");
    let (node, main) = prerequisites();
    let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "worker_launch::native_tests::host_child_entry",
            "--ignored",
            "--test-threads=1",
        ])
        .env(CHILD_MARKER, &out)
        .env("ORCEL_SG108_HOST_CHILD_PROFILE", &root)
        .env("ORCEL_SG108_NODE", node)
        .env("ORCEL_SG108_WORKER_MAIN", main)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn child host");
    let deadline = Instant::now() + Duration::from_secs(90);
    let (child_profile, pids): (PathBuf, Vec<u32>) = loop {
        if let Ok(text) = std::fs::read_to_string(&out) {
            let mut lines = text.lines();
            let profile = PathBuf::from(lines.next().unwrap_or_default());
            let pids: Vec<u32> = lines.filter_map(|line| line.trim().parse().ok()).collect();
            if pids.len() >= 2 {
                break (profile, pids);
            }
        }
        assert!(Instant::now() < deadline, "the child host never launched");
        std::thread::sleep(Duration::from_millis(200));
    };
    // The worker and the browser are alive before the kill (helpers may be
    // short-lived and are only required to be gone afterwards).
    assert!(
        alive(pids[0]) && alive(pids[1]),
        "worker or browser not running"
    );
    // Hard kill: no destructor runs in the child; only kill-on-close remains.
    child.kill().expect("kill child host");
    let _ = child.wait();
    assert!(
        all_dead(&pids, EVENT_DEADLINE),
        "worker or engine outlived the host"
    );
    let _ = std::fs::remove_file(&out);
    // #298: the dead host's profile is left behind (no destructor ran) ...
    assert_eq!(child_profile.parent(), Some(root.as_path()));
    assert!(
        child_profile.join("Default").is_dir(),
        "the child's profile was never made"
    );
    // ... and the next launch of an ephemeral profile in the same root
    // removes it and says so. A file the dead engine still held for a moment
    // can make one launch leave it for the next, so up to three launches.
    let mut swept = 0;
    for _ in 0..3 {
        let next = crate::worker_launch::ephemeral_profile_dir(&root).expect("profile name");
        let worker =
            launch_worker(&spec(&next, true), &Policy(PolicyKeyState::Absent)).expect("launch");
        swept += worker.swept_profiles();
        let report = worker.shutdown();
        assert!(report.job_empty, "the job did not empty");
        assert_profile_gone(report.profile_removed, &next);
        if !child_profile.exists() {
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    println!(
        "SG108-EVIDENCE host-death profile swept: {swept} (gone: {})",
        !child_profile.exists()
    );
    assert!(
        !child_profile.exists(),
        "the dead host's profile stayed: {}",
        child_profile.display()
    );
    assert_eq!(swept, 1, "the sweep did not report the removal");
    assert_profile_gone(remove_profile(&root), &root);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_second_browser_or_a_foreign_process_in_the_job_is_refused() {
    let profile = temp_profile("second");
    let worker =
        launch_worker(&spec(&profile, true), &Policy(PolicyKeyState::Absent)).expect("launch");
    assert!(worker.verify().is_ok());
    // A foreign process joins the job.
    let system32 =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
            .join("System32");
    let mut foreign = std::process::Command::new(system32.join("PING.EXE"))
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn foreign process");
    worker
        .process
        .assign_pid(foreign.id())
        .expect("assign foreign");
    let error = worker
        .verify()
        .expect_err("a foreign process must be refused");
    assert!(format!("{error}").contains("foreign process"), "{error}");
    let report = worker.kill();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
    let _ = foreign.wait();

    // A second browser process joins the job.
    let profile = temp_profile("second-b");
    let other = temp_profile("second-b-other");
    let worker =
        launch_worker(&spec(&profile, true), &Policy(PolicyKeyState::Absent)).expect("launch");
    // Suspended: it cannot exit or start helpers outside the job before it
    // is assigned; terminating the job ends it.
    let mut second = std::process::Command::new(engine().path())
        .creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED)
        .args([
            "--headless",
            "--no-first-run",
            &format!("--user-data-dir={}", other.display()),
            "about:blank",
        ])
        .spawn()
        .expect("spawn second browser");
    worker
        .process
        .assign_pid(second.id())
        .expect("assign second browser");
    let error = worker
        .verify()
        .expect_err("a second browser must be refused");
    assert!(
        format!("{error}").contains("exactly one browser process"),
        "{error}"
    );
    assert!(worker.kill().job_empty);
    let _ = second.wait();
    assert_profile_gone(remove_profile(&other), &other);
}

/// An inheritable pipe whose write end the test closes after starting a
/// process: EOF on the read end within `window` means the process did not
/// inherit the write end.
fn inheritable_pipe() -> (File, HANDLE) {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let (mut read, mut write): (HANDLE, HANDLE) = (0, 0);
    // SAFETY: valid out-pointers and attributes.
    assert!(unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } != 0);
    // SAFETY: the read end is owned by the returned File.
    (unsafe { File::from_raw_handle(read as _) }, write)
}

fn eof_within(mut read: File, write: HANDLE, window: Duration) -> bool {
    // SAFETY: the test's copy of the write end, closed exactly once.
    unsafe { CloseHandle(write) };
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        let _ = sender.send(read.read(&mut byte).map(|n| n == 0).unwrap_or(true));
    });
    matches!(receiver.recv_timeout(window), Ok(true))
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn the_worker_inherits_no_handle_beyond_its_stdio() {
    let profile = temp_profile("inherit");
    let (read, write) = inheritable_pipe();
    let worker =
        launch_worker(&spec(&profile, true), &Policy(PolicyKeyState::Absent)).expect("launch");
    let inherited = !eof_within(read, write, Duration::from_secs(3));
    assert!(worker.shutdown().job_empty);
    assert!(
        !inherited,
        "the worker (or its engine) holds an inheritable host handle"
    );

    // Negative control: a process started without a handle list inherits the
    // same kind of handle, so the probe can detect inheritance.
    let (read, write) = inheritable_pipe();
    let system32 =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
            .join("System32");
    let mut control = std::process::Command::new(system32.join("PING.EXE"))
        .args(["-n", "6", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn control");
    let control_inherited = !eof_within(read, write, Duration::from_millis(1500));
    let _ = control.kill();
    let _ = control.wait();
    assert!(control_inherited, "the probe cannot detect inheritance");
}

fn fake_worker(label: &str, body: &str) -> (PathBuf, PathBuf) {
    let dir = temp_profile(label);
    let main = dir.join("main.js");
    std::fs::write(&main, body).expect("write fake worker");
    (dir, main)
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_silent_worker_times_out_typed_and_is_terminated() {
    let (dir, main) = fake_worker(
        "silent",
        "require('fs').writeFileSync(__dirname + '\\\\pid', String(process.pid)); setInterval(() => {}, 1000);",
    );
    let profile = temp_profile("silent-profile");
    let started = Instant::now();
    let result = launch_worker(
        &spec_with(main, &profile, true),
        &Policy(PolicyKeyState::Absent),
    );
    assert!(matches!(
        result,
        Err(HostError::Unavailable(UnavailableReason::LaunchFailed))
    ));
    assert!(started.elapsed() >= WORKER_HANDSHAKE_TIMEOUT);
    let pid: u32 = std::fs::read_to_string(dir.join("pid"))
        .expect("the fake worker ran")
        .trim()
        .parse()
        .expect("pid");
    assert!(
        all_dead(&[pid], EVENT_DEADLINE),
        "a timed-out worker survived"
    );
    assert!(remove_profile(&dir) && remove_profile(&profile));
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn an_engine_replaced_after_discovery_is_refused_at_launch() {
    // A10: an engine discovered (and qualified) earlier, whose file is then
    // replaced in place, as an update does, is refused at launch: the
    // window and the signature are checked against the file about to run.
    let installed = engine();
    let dir = temp_profile("replaced-engine");
    let copy = dir.join(installed.path().file_name().expect("engine file name"));
    std::fs::copy(installed.path(), &copy).expect("copy the engine");
    let held =
        discover_engine(&SearchConfig::isolated(vec![dir.clone()])).expect("discover the copy");
    assert_eq!(held.version(), installed.version());
    let profile = temp_profile("replaced-engine-profile");
    let mut launch = spec(&profile, true);
    launch.engine = held;
    assert!(
        crate::worker_launch::validate_launch(&launch).is_ok(),
        "the unchanged copy passes"
    );
    // Replace it with another signed Windows binary of another version.
    let system32 =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
            .join("System32");
    std::fs::copy(system32.join("curl.exe"), &copy).expect("replace the engine");
    let result = crate::worker_launch::validate_launch(&launch);
    println!("SG108-EVIDENCE replaced engine at launch: {result:?}");
    assert!(matches!(
        result,
        Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine))
    ));
    assert!(remove_profile(&dir) && remove_profile(&profile));
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_refused_runtime_is_typed_unsupported() {
    let (dir, main) = fake_worker("refused", "process.exit(2);");
    let profile = temp_profile("refused-profile");
    let result = launch_worker(
        &spec_with(main, &profile, true),
        &Policy(PolicyKeyState::Absent),
    );
    assert!(matches!(
        result,
        Err(HostError::Unavailable(
            UnavailableReason::UnsupportedRuntime
        ))
    ));
    assert!(remove_profile(&dir) && remove_profile(&profile));
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_managed_policy_refuses_before_anything_starts() {
    let profile = temp_profile("policy");
    for state in [PolicyKeyState::Populated, PolicyKeyState::Unreadable] {
        let result = launch_worker(&spec(&profile, false), &Policy(state));
        assert!(matches!(
            result,
            Err(HostError::Unavailable(UnavailableReason::ManagedPolicy))
        ));
    }
    assert!(remove_profile(&profile));
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn the_registry_reader_sees_a_real_test_hive() {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_ALL_ACCESS, REG_DWORD, REG_OPTION_NON_VOLATILE,
    };
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() };
    // A test hive under the application's own key, never a policy location.
    let root = format!("SOFTWARE\\OrcelTest\\SG000108\\{}", std::process::id());
    let create = |subkey: &str| -> HKEY {
        let mut key: HKEY = 0;
        // SAFETY: NUL-terminated name, valid out-pointer.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(subkey).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(status, 0, "RegCreateKeyExW");
        key
    };
    let reader = RegistryPolicySource;
    let state = || reader.key_state(PolicyHive::CurrentUser, &root);
    assert_eq!(state(), PolicyKeyState::Absent);
    let key = create(&root);
    assert_eq!(state(), PolicyKeyState::Empty);
    let value: u32 = 1;
    // SAFETY: valid key, NUL-terminated name, data pointer and size.
    let status = unsafe {
        RegSetValueExW(
            key,
            wide("ProxyMode").as_ptr(),
            0,
            REG_DWORD,
            &value as *const u32 as *const u8,
            4,
        )
    };
    assert_eq!(status, 0, "RegSetValueExW");
    assert_eq!(state(), PolicyKeyState::Populated);
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(key) };
    // SAFETY: deletes only the test hive created above.
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(&root).as_ptr()) };
    let sub = create(&format!("{root}\\Recommended"));
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(sub) };
    assert_eq!(
        state(),
        PolicyKeyState::Populated,
        "a subkey alone is populated"
    );
    // SAFETY: deletes only the test hive.
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide("SOFTWARE\\OrcelTest").as_ptr()) };
    assert_eq!(state(), PolicyKeyState::Absent);
}

/// The test-only HTTPS fixture (apps/orcel-browser-worker/scripts/
/// https-fixture.mjs): fixture.test and other.test on 127.0.0.1:443 with a
/// throwaway certificate, logging every request it receives.
struct HttpsFixture {
    child: std::process::Child,
    spki: String,
    hits: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    /// #438: every request's outcome line (`HIT`, then `DONE` or `ABORT`
    /// with milliseconds), printed only when a test fails.
    events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl HttpsFixture {
    fn start() -> Self {
        use std::io::BufRead;
        let (node, main) = prerequisites();
        let app = main
            .parent()
            .and_then(Path::parent)
            .expect("worker app directory");
        let mut child = std::process::Command::new(node)
            .arg(app.join("scripts").join("https-fixture.mjs"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("start the HTTPS fixture");
        let stdout = child.stdout.take().expect("fixture stdout");
        let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (ready, spki) = mpsc::channel();
        let log = hits.clone();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let outcomes = events.clone();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if let Some(value) = line.strip_prefix("READY ") {
                    let _ = ready.send(value.to_owned());
                } else if let Some(hit) = line.strip_prefix("HIT ") {
                    log.lock().expect("hits").push(hit.to_owned());
                    outcomes.lock().expect("events").push(line);
                } else if line.starts_with("DONE ")
                    || line.starts_with("ABORT ")
                    || line == "CONN"
                    || line == "TLSOK"
                    || line.starts_with("TLSERR ")
                {
                    outcomes.lock().expect("events").push(line);
                }
            }
        });
        let spki = spki
            .recv_timeout(Duration::from_secs(30))
            .expect("the HTTPS fixture did not start");
        Self {
            child,
            spki,
            hits,
            events,
        }
    }

    fn hits(&self) -> Vec<String> {
        self.hits.lock().expect("hits").clone()
    }
}

impl Drop for HttpsFixture {
    fn drop(&mut self) {
        // #438: when a test fails, the requests the fixture actually received
        // (host, path and query: fixture values only) tell a navigation that
        // never reached it from one whose response never came back. Read
        // without panicking, even from a poisoned lock, while unwinding.
        if std::thread::panicking() {
            let hits = self
                .hits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let shown = &hits[hits.len().saturating_sub(50)..];
            eprintln!(
                "SG108-DIAG fixture requests at failure ({} in all, last {}):\n{}",
                hits.len(),
                shown.len(),
                shown.join("\n")
            );
            // A HIT with no DONE means the fixture never finished its
            // response; a DONE means the stall came after the fixture
            // finished writing it (delivery or the engine's load).
            let events = self
                .events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let shown = &events[events.len().saturating_sub(200)..];
            eprintln!(
                "SG108-DIAG fixture response outcomes at failure (last {}):\n{}",
                shown.len(),
                shown.join("\n")
            );
            // #438: whether the engine reached this listener at all, and who
            // else holds the fixture's port (another listener on 127.0.0.1:443
            // would take the engine's connections).
            let count = |name: &str| events.iter().filter(|line| line.starts_with(name)).count();
            eprintln!(
                "SG108-DIAG fixture connections at failure: accepted {}, TLS done {}, TLS errors {}",
                count("CONN"),
                count("TLSOK"),
                count("TLSERR")
            );
            if let Ok(out) = std::process::Command::new("netstat")
                .args(["-ano", "-p", "TCP"])
                .output()
            {
                let listeners: Vec<String> = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter(|line| line.contains(":443 ") && line.contains("LISTENING"))
                    .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
                    .collect();
                eprintln!(
                    "SG108-DIAG listeners on port 443 at failure (fixture pid {}):\n{}",
                    self.child.id(),
                    listeners.join("\n")
                );
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// #374: keep the host in calls until `done` holds, or fail after
/// `EVENT_DEADLINE`. Waits for an event (a page's signal request, a moved
/// page) instead of a fixed time a loaded runner can outlast.
fn pump_until(
    worker: &mut BrowserWorker,
    what: &str,
    mut done: impl FnMut(&mut BrowserWorker) -> bool,
) {
    let deadline = Instant::now() + EVENT_DEADLINE;
    let mut n = 0;
    while !done(worker) {
        assert!(Instant::now() < deadline, "{what} never happened");
        std::thread::sleep(Duration::from_millis(50));
        n += 1;
        worker
            .ping(&format!("until-{n}"))
            .expect("ping while waiting");
    }
}

/// Milliseconds since the Unix epoch: the moment a load began, for
/// `pump_until_signal`.
fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// #374: wait for the fixture page's `/signal/<name>?t=<timeOrigin>`
/// request, which it sends right after it changed itself. Only a signal
/// from a document whose navigation began at or after `since` (epoch ms,
/// taken before the navigation that loaded it) counts, so an earlier load
/// of the same page never ends the wait (judge, PR #429). The 50 ms allows
/// for the engine's and the test's clocks to round differently.
fn pump_until_signal(worker: &mut BrowserWorker, fixture: &HttpsFixture, name: &str, since: u64) {
    let prefix = format!("fixture.test /signal/{name}?t=");
    pump_until(worker, &format!("the page's {name} signal"), |_| {
        fixture.hits().iter().any(|hit| {
            hit.strip_prefix(&prefix)
                .and_then(|t| t.parse::<u64>().ok())
                .is_some_and(|t| t + 50 >= since)
        })
    });
}

/// Keep the host answering route requests for `duration` (it decides only
/// while it is in a call, as a real caller would be).
fn pump(worker: &mut BrowserWorker, duration: Duration) {
    let until = Instant::now() + duration;
    let mut n = 0;
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(250));
        n += 1;
        worker
            .ping(&format!("pump-{n}"))
            .expect("ping while pumping");
    }
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn the_host_decides_every_request_of_a_live_navigation() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("navigate");
    let mut launch = spec(&profile, true);
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    // One destination per lifetime: other.test is served by the fixture but
    // is not admitted, so the engine cannot reach it at all, whatever issues
    // the request (routes, guards, or the browser process itself).
    launch.destinations =
        vec![AdmittedDestination::fixture("fixture.test", loopback).expect("fixture.test")];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");

    // An admitted page loads and commits.
    let landed = worker
        .navigate("https://fixture.test/landing")
        .expect("admitted navigation");
    assert_eq!(
        (landed.url.as_str(), landed.status),
        ("https://fixture.test/landing", 200)
    );
    // A same-origin redirect is followed hop by hop.
    let redirected = worker
        .navigate("https://fixture.test/redirect-same")
        .expect("same-origin redirect");
    assert_eq!(redirected.url, "https://fixture.test/landing");
    // Widening redirects, loops and over-long chains are refused (typed).
    for url in [
        "https://fixture.test/redirect-cross",
        "https://fixture.test/loop-a",
        "https://fixture.test/chain/0",
    ] {
        assert!(
            matches!(worker.navigate(url), Err(HostError::Invalid(_))),
            "{url} was not refused"
        );
    }
    // A destination outside this lifetime is refused before anything is sent.
    for url in [
        "https://example.com/",
        "http://fixture.test/",
        "https://127.0.0.1/",
    ] {
        assert!(worker.navigate(url).is_err(), "{url} was not refused");
    }
    // Cross-origin frames, images and fetches are refused; same-origin
    // resources load.
    worker
        .navigate("https://fixture.test/mixed")
        .expect("mixed page");
    // The page's same-origin resources arrive (checked below), then popups,
    // speculation rules, beacons, workers and the like settle (what must not
    // happen); the host answers the page's own requests only while it is in
    // a call, so keep it in calls.
    pump_until(
        &mut worker,
        "the mixed page's same-origin resources",
        |_| {
            let hits = fixture.hits();
            ["/pixel.png", "/frame", "/api", "/style.css"]
                .iter()
                .all(|path| hits.contains(&format!("fixture.test {path}")))
        },
    );
    pump(&mut worker, Duration::from_secs(4));
    // The prerender-then-activate escape: the page prerenders a same-origin
    // URL that redirects to other.test and then navigates to it. With
    // preloading off the redirect hop is asked and refused.
    worker
        .navigate("https://fixture.test/spec-escape")
        .expect("spec-escape page");
    // The page's own activation attempt arrives (checked below), then what
    // it must not reach has time to fail to appear.
    pump_until(&mut worker, "the spec-escape activation attempt", |_| {
        fixture
            .hits()
            .contains(&"fixture.test /redirect-evil".to_string())
    });
    pump(&mut worker, Duration::from_secs(5));
    let hits = fixture.hits();
    let other: Vec<&String> = hits
        .iter()
        .filter(|hit| hit.starts_with("other.test"))
        .collect();
    assert!(other.is_empty(), "other.test was contacted: {other:?}");
    // The escapes really ran: the page navigated itself to /redirect-evil
    // (whose cross-origin hop was then refused), and the shared worker's
    // script was refused outright.
    assert!(
        hits.contains(&"fixture.test /redirect-evil".to_string()),
        "the activation attempt never happened: {hits:?}"
    );
    assert!(
        !hits.contains(&"fixture.test /shared.js".to_string()),
        "the shared worker script was fetched: {hits:?}"
    );
    for path in ["/pixel.png", "/frame", "/api", "/style.css"] {
        assert!(
            hits.contains(&format!("fixture.test {path}")),
            "same-origin {path} did not load: {hits:?}"
        );
    }
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn observation_is_bounded_redacted_and_bound_to_the_committed_document() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("observe");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    // Nothing to observe before a committed document.
    assert!(worker.observe(&scope).is_err());

    worker
        .navigate("https://fixture.test/reports")
        .expect("reports page");
    let live = worker.observe(&scope).expect("observe");
    assert!(
        live.observation.node_count > 5,
        "{}",
        live.observation.node_count
    );
    let shown = format!("{:?}", live.observation);
    for raw in ["Quarterly report", "hunter2", "alice"] {
        assert!(
            !shown.contains(raw),
            "{raw} reached the caller-visible observation"
        );
    }
    // Host-issued identities bound to this document; the host keeps the raw
    // link names and URLs for its own typed selection.
    let generation = live.document.document_generation;
    let mut links = Vec::new();
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    while let Some(node) = stack.pop() {
        assert!(
            node.node_id.starts_with(&format!("d{generation}-")),
            "{}",
            node.node_id
        );
        let host = worker.host_node(&node.node_id).expect("host index entry");
        assert!(!host.name.contains("hunter2") && !host.name.contains("alice"));
        if host.role == "link" {
            links.push((host.name.clone(), host.url.clone()));
        }
        stack.extend(node.children.iter());
    }
    links.sort();
    assert_eq!(
        links
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [
            "Quarterly report 2026-03-31",
            "Quarterly report 2026-06-30",
            "Quarterly report 2026-09-30"
        ]
    );
    assert!(links
        .iter()
        .all(|(_, url)| url.as_deref().is_some_and(|u| u.starts_with("/reports/"))));

    // A button named by a password field (aria-labelledby): the raw secret
    // never reaches the caller, and its digest is keyed (not checkable
    // against a guessed value).
    worker
        .navigate("https://fixture.test/secret-name")
        .expect("secret-name page");
    let live = worker.observe(&scope).expect("observe secret-name");
    assert!(!format!("{:?}", live.observation).contains("HUNTER2PW"));
    let unkeyed = crate::observation::short_digest("HUNTER2PW");
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    let mut buttons = 0;
    while let Some(node) = stack.pop() {
        if node.role == "button" {
            buttons += 1;
            assert_ne!(
                node.name_digest, unkeyed,
                "the name digest is dictionary-checkable"
            );
        }
        stack.extend(node.children.iter());
    }
    assert_eq!(buttons, 1, "the secret-named button was not observed");

    // A page that moved itself is stale until the host navigates again.
    worker
        .navigate("https://fixture.test/self-move")
        .expect("self-moving page");
    // #374: until the page has moved itself (the host then refuses to
    // observe it), not for a fixed time.
    pump_until(
        &mut worker,
        "the refused observation of a moved page",
        // Exactly the stale-page refusal: an engine error during the move
        // itself does not end the wait (judge, PR #429).
        |worker| matches!(worker.observe(&scope), Err(HostError::Invalid(_))),
    );
    assert!(
        matches!(worker.observe(&scope), Err(HostError::Invalid(_))),
        "a moved page was observed"
    );
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
    drop(fixture);
}

/// An SG-000077 target and a matching one-shot approval for a node of the
/// current observation.
fn approved_click(
    worker: &BrowserWorker,
    live: &LiveObservation,
    node_id: &str,
) -> (
    crate::actuation::ActuationTarget,
    crate::actuation::ApprovalToken,
) {
    // The approval names where the click goes: the host-resolved link
    // destination is the target's state.
    let state = worker.link_destination(node_id).unwrap_or_default();
    let target = crate::actuation::ActuationTarget {
        page_id: live.page.page_id.clone(),
        origin: live.page.origin.clone(),
        document_generation: live.document.document_generation,
        node_id: node_id.to_owned(),
        role: "link".into(),
        state,
        action: crate::actuation::SupportedAction::Click,
        workspace: "workspace".into(),
        policy_revision: 1,
    };
    let approval = crate::actuation::ApprovalToken {
        approval_id: "approval-1".into(),
        target_digest: crate::actuation::target_digest(&target),
        workspace: "workspace".into(),
        policy_revision: 1,
        consumed: false,
    };
    (target, approval)
}

/// A download approval: it names the link, the approved folder and the
/// file name (the host's `download_binding`).
fn approved_download(
    worker: &BrowserWorker,
    live: &LiveObservation,
    node_id: &str,
    root: &Path,
    relative: &str,
) -> (
    crate::actuation::ActuationTarget,
    crate::actuation::ApprovalToken,
) {
    let (mut target, _) = approved_click(worker, live, node_id);
    target.action = crate::actuation::SupportedAction::Download;
    target.state = worker
        .download_binding(node_id, root, relative)
        .unwrap_or_default();
    let approval = crate::actuation::ApprovalToken {
        approval_id: "approval-dl".into(),
        target_digest: crate::actuation::target_digest(&target),
        workspace: "workspace".into(),
        policy_revision: 1,
        consumed: false,
    };
    (target, approval)
}

/// BR-01: a link replaced by a re-render after observation is clicked
/// through its approved role and name, but only when exactly one element
/// matches; a swapped name still cannot leave the approved destination.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br01_a_rerendered_link_is_found_by_its_approved_role_and_name_or_nothing_is_clicked() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("rerender");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    let named = |worker: &BrowserWorker, live: &LiveObservation, name: &str| {
        let mut stack: Vec<&crate::observation::ObservedNode> =
            live.observation.nodes.iter().collect();
        while let Some(node) = stack.pop() {
            if worker
                .host_node(&node.node_id)
                .is_some_and(|h| h.name == name)
            {
                return node.node_id.clone();
            }
            stack.extend(node.children.iter());
        }
        panic!("no node named {name}");
    };

    // The observation must see the original list: if the page had already
    // re-rendered, its refs would still be valid and nothing here would
    // exercise the fallback.
    let observed_first = |fixture: &HttpsFixture, signal: &str| {
        assert!(
            !fixture
                .hits()
                .iter()
                .any(|hit| hit.contains(&format!("/signal/{signal}?"))),
            "the page re-rendered before the observation"
        );
    };

    // The same link, re-rendered as a new element: the click follows it.
    let loaded = epoch_ms();
    worker
        .navigate("https://fixture.test/archive-rerender")
        .expect("rerender");
    let live = worker.observe(&scope).expect("observe rerender");
    observed_first(&fixture, "rerendered");
    let node = named(&worker, &live, "Annual review 2026-09-30");
    pump_until_signal(&mut worker, &fixture, "rerendered", loaded);
    let (target, mut approval) = approved_click(&worker, &live, &node);
    let opened = worker
        .activate(&target, &mut approval, 1, "workspace")
        .expect("a re-rendered link is still the approved link");
    assert_eq!(opened.url, "https://fixture.test/archive/2026-09-30");

    // The names swapped: the element with the approved name now points
    // elsewhere, and the host refuses that destination.
    let loaded = epoch_ms();
    worker
        .navigate("https://fixture.test/archive-rerender-swap")
        .expect("swap");
    let live = worker.observe(&scope).expect("observe swap");
    observed_first(&fixture, "rerendered-swap");
    let node = named(&worker, &live, "Annual review 2026-06-30");
    pump_until_signal(&mut worker, &fixture, "rerendered-swap", loaded);
    let served = fixture.hits().len();
    let (target, mut approval) = approved_click(&worker, &live, &node);
    let refused = worker
        .activate(&target, &mut approval, 1, "workspace")
        .expect_err("a swapped name left the approved destination");
    // The fallback found the element now named as approved; the host's
    // destination check refused the document it requested.
    assert!(matches!(refused, HostError::Invalid(_)), "{refused:?}");
    pump(&mut worker, Duration::from_millis(500));
    assert!(
        !fixture.hits()[served..]
            .iter()
            .any(|hit| hit.contains("/archive/2026-09-30")),
        "the other destination was never served"
    );

    // Two elements now carry the approved name: stale, nothing clicked.
    let loaded = epoch_ms();
    worker
        .navigate("https://fixture.test/archive-rerender-twins")
        .expect("twins");
    let live = worker.observe(&scope).expect("observe twins");
    observed_first(&fixture, "rerendered-twins");
    let node = named(&worker, &live, "Annual review 2026-09-30");
    pump_until_signal(&mut worker, &fixture, "rerendered-twins", loaded);
    let before = fixture.hits().len();
    let (target, mut approval) = approved_click(&worker, &live, &node);
    let refused = worker
        .activate(&target, &mut approval, 1, "workspace")
        .expect_err("two matches are stale");
    assert!(
        matches!(
            refused,
            HostError::Unavailable(UnavailableReason::TargetStale)
        ),
        "{refused:?}"
    );
    pump(&mut worker, Duration::from_millis(500));
    assert!(
        !fixture.hits()[before..]
            .iter()
            .any(|hit| hit.contains("/archive/2026-09-30")),
        "nothing was clicked"
    );
}

/// BR-05: a confirmation a page asks for is dismissed without approval (the
/// action it guards does not happen), and the host reports it once.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br05_a_dialog_is_dismissed_and_reported() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("dialog");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    worker
        .navigate("https://fixture.test/dialog-page")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    let mut button = None;
    while let Some(node) = stack.pop() {
        if worker
            .host_node(&node.node_id)
            .is_some_and(|h| h.role == "button" && h.name == "Delete")
        {
            button = Some(node.node_id.clone());
        }
        stack.extend(node.children.iter());
    }
    let button = button.expect("the Delete button is observed");
    assert!(worker
        .take_dismissed_dialogs()
        .expect("dialogs")
        .dialogs
        .is_empty());
    let input = crate::actuation::FormInput::Press {
        key: "Enter".into(),
    };
    let (target, mut approval) = approved_form(&worker, &live, &button, "button", &input);
    worker
        .form_action(&target, &mut approval, &input, None, 1, "workspace")
        .expect("press");
    assert!(worker
        .wait_for_text("kept", true, Duration::from_secs(3))
        .expect("wait"));
    let seen = worker.take_dismissed_dialogs().expect("dialogs");
    assert_eq!(seen.dialogs.len(), 1, "{seen:?}");
    assert_eq!(seen.dialogs[0].kind, DialogKind::Confirm);
    assert_eq!(seen.dialogs[0].message.untrusted(), "Delete this item?");
    assert_eq!(
        seen.dialogs[0].url.untrusted(),
        "https://fixture.test/dialog-page"
    );
    assert!(!seen.dialogs[0].accepted);
    assert!(!seen.truncated);
    assert!(
        worker
            .take_dismissed_dialogs()
            .expect("dialogs")
            .dialogs
            .is_empty(),
        "reported once"
    );

    // The confirm learned above, approved: the same press now answers yes.
    let confirm = "Delete this item?";
    let target = crate::actuation::ActuationTarget {
        state: worker
            .form_binding(&button, &input, Some(confirm))
            .unwrap_or_default(),
        ..target
    };
    let mut approval = crate::actuation::ApprovalToken {
        approval_id: "approval-confirm".into(),
        target_digest: crate::actuation::target_digest(&target),
        workspace: "workspace".into(),
        policy_revision: 1,
        consumed: false,
    };
    // An approval for one confirm text does not cover another.
    let refused = worker.form_action(
        &target,
        &mut approval,
        &input,
        Some("Delete everything?"),
        1,
        "workspace",
    );
    assert!(matches!(refused, Err(HostError::Invalid(_))), "{refused:?}");
    assert!(!approval.consumed);
    worker
        .form_action(
            &target,
            &mut approval,
            &input,
            Some(confirm),
            1,
            "workspace",
        )
        .expect("press with the approved confirm");
    assert!(worker
        .wait_for_text("deleted", true, Duration::from_secs(3))
        .expect("wait"));
    let seen = worker.take_dismissed_dialogs().expect("dialogs");
    assert_eq!(seen.dialogs.len(), 1, "{seen:?}");
    assert!(seen.dialogs[0].accepted);
}

/// BR-05: a page that asks before it is left (beforeunload) does not stop
/// an approved link activation; the question is reported as accepted.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br05_beforeunload_does_not_cancel_an_approved_activation() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("leave");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    worker
        .navigate("https://fixture.test/leave-page")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    let mut link = None;
    while let Some(node) = stack.pop() {
        if worker
            .host_node(&node.node_id)
            .is_some_and(|h| h.role == "link" && h.name == "Annual review 2026-09-30")
        {
            link = Some(node.node_id.clone());
        }
        stack.extend(node.children.iter());
    }
    let link = link.expect("the link is observed");
    let (target, mut approval) = approved_click(&worker, &live, &link);
    let opened = worker
        .activate(&target, &mut approval, 1, "workspace")
        .expect("the approved activation leaves the page");
    assert_eq!(opened.url, "https://fixture.test/archive/2026-09-30");
    let seen = worker.take_dismissed_dialogs().expect("dialogs");
    // Exactly the one question the page asked, answered yes: the test fails
    // if no beforeunload fired (it would then prove nothing).
    assert_eq!(seen.dialogs.len(), 1, "{seen:?}");
    assert_eq!(seen.dialogs[0].kind, DialogKind::BeforeUnload);
    assert!(seen.dialogs[0].accepted);
}

/// BR-03: a file staged from an approved folder is set on the approved file
/// input, byte for byte; an approval names the origin and the file, so it
/// covers no other file, and a text field is not a file input.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br03_an_approved_upload_sets_exactly_the_staged_file() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("upload");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    let folder = temp_profile("upload-source");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("report.txt"), b"orcel-upload-bytes").unwrap();
    std::fs::write(folder.join("other.txt"), b"other-bytes").unwrap();
    worker
        .navigate("https://fixture.test/upload-page")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    let named = |role: &str, name: &str| {
        let mut stack: Vec<&crate::observation::ObservedNode> =
            live.observation.nodes.iter().collect();
        while let Some(node) = stack.pop() {
            if worker
                .host_node(&node.node_id)
                .is_some_and(|h| h.role == role && h.name == name)
            {
                return node.node_id.clone();
            }
            stack.extend(node.children.iter());
        }
        panic!("no {role} named {name}");
    };
    let input = named("button", "Attachment");
    let notes = named("textbox", "Notes");
    let bound = BrowserWorker::approved_folder_identity(&folder).expect("folder identity");
    let staged = worker
        .stage_upload(&folder, &bound, "report.txt")
        .expect("stage");
    let other = worker
        .stage_upload(&folder, &bound, "other.txt")
        .expect("stage");
    // The held copy cannot be replaced while the lifetime lasts.
    assert!(std::fs::write(&staged.path, b"swapped").is_err());
    assert_eq!(staged.sha256, sha256_hex(b"orcel-upload-bytes"));
    let approve = |worker: &BrowserWorker, node: &str, role: &str, staged_id: &str| {
        let target = crate::actuation::ActuationTarget {
            page_id: live.page.page_id.clone(),
            origin: live.page.origin.clone(),
            document_generation: live.document.document_generation,
            node_id: node.to_owned(),
            role: role.into(),
            state: worker.upload_binding(node, staged_id).unwrap_or_default(),
            action: crate::actuation::SupportedAction::Upload,
            workspace: "workspace".into(),
            policy_revision: 1,
        };
        let approval = crate::actuation::ApprovalToken {
            approval_id: "approval-upload".into(),
            target_digest: crate::actuation::target_digest(&target),
            workspace: "workspace".into(),
            policy_revision: 1,
            consumed: false,
        };
        (target, approval)
    };
    // An approval for report.txt does not cover other.txt.
    let (target, mut approval) = approve(&worker, &input, "button", &staged.staged_id);
    let refused = worker.upload(&target, &mut approval, &other.staged_id, 1, "workspace");
    assert!(matches!(refused, Err(HostError::Invalid(_))), "{refused:?}");
    assert!(!approval.consumed);
    // A text field is not a file input.
    assert!(worker.upload_binding(&notes, &staged.staged_id).is_err());
    // The approved file reaches the page byte for byte.
    worker
        .upload(&target, &mut approval, &staged.staged_id, 1, "workspace")
        .expect("upload");
    assert!(approval.consumed);
    assert!(worker
        .wait_for_text(
            "got report.txt orcel-upload-bytes",
            true,
            Duration::from_secs(3)
        )
        .expect("wait"));
    drop(worker);
    let _ = std::fs::remove_dir_all(&folder);
}

/// BR-06: content inside same-origin frames, nested too, is observed with
/// frame-scoped refs; a frame on an origin the lifetime does not admit is
/// never loaded, so nothing from it is observed.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br06_admitted_frames_are_observed_and_foreign_frames_are_not() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("frames");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    worker
        .navigate("https://fixture.test/frames")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    let mut named = Vec::new();
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    while let Some(node) = stack.pop() {
        if let Some(host) = worker.host_node(&node.node_id) {
            named.push((host.role.clone(), host.name.clone(), host.reference.clone()));
        }
        stack.extend(node.children.iter());
    }
    let inner = named
        .iter()
        .find(|(role, name, _)| role == "link" && name == "Inner report")
        .unwrap_or_else(|| panic!("the nested frame's link is observed: {named:?}"));
    assert!(
        inner.2.starts_with('f'),
        "a frame element has a frame-scoped ref: {}",
        inner.2
    );
    assert!(
        !named.iter().any(|(_, name, _)| name == "Foreign link"),
        "nothing from the foreign frame is observed"
    );
    assert!(
        !fixture
            .hits()
            .iter()
            .any(|hit| hit.contains("frame-foreign")),
        "the foreign frame was never requested"
    );
}

/// SG-000122 slice A5: on the real engine, the host records a name a
/// caller may see only for a main-frame form control whose name no embedded
/// or referenced control contributes to: a checkbox whose label wraps a
/// textbox holding a value or a select, and a field named by a password
/// field through aria-labelledby, get none (their raw names carry the value
/// or option label); a field described by a password field, a label that
/// wraps only its own select or field, and a password field are named; a
/// long name is cut by the host on a character boundary and control
/// characters are replaced; links, buttons and a control inside a frame
/// get none. Anything but text and text-level elements in a label (an
/// element with aria-labelledby, a slot or shadow host, a button, an output,
/// an editable region, a nested label) or on it (aria-labelledby) withholds
/// the name. No value or option label is ever in a recorded name.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn sg122_a5_form_control_names_exclude_embedded_and_referenced_controls() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("names");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    worker
        .navigate("https://fixture.test/form-names")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    // (role, raw name, caller-visible name, reference) in page order.
    let mut seen = Vec::new();
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    while let Some(node) = stack.pop() {
        if let Some(host) = worker.host_node(&node.node_id) {
            assert_eq!(worker.form_name(&node.node_id), host.form_name.as_deref());
            seen.push((
                host.role.clone(),
                host.name.clone(),
                host.form_name.clone(),
                host.reference.clone(),
            ));
        }
        stack.extend(node.children.iter());
    }
    let find = |role: &str, raw_starts: &str| {
        seen.iter()
            .find(|(r, name, _, _)| r == role && name.starts_with(raw_starts))
            .unwrap_or_else(|| panic!("no {role} named {raw_starts:?}: {seen:?}"))
            .clone()
    };
    // Raw names carry the embedded or referenced value; no caller name does.
    let remember = find("checkbox", "Remember");
    assert!(remember.1.contains("TYPEDVALUE"), "{remember:?}");
    assert_eq!(remember.2, None, "a label wrapping a textbox with a value");
    let region = find("checkbox", "Region");
    assert!(region.1.contains("OPTIONLABEL"), "{region:?}");
    assert_eq!(region.2, None, "a label wrapping a select");
    let account = find("textbox", "Account");
    assert!(account.1.contains("HUNTER2PW"), "{account:?}");
    assert_eq!(account.2, None, "aria-labelledby on a password field");
    // A description never joins a name; a label holding only its own
    // control names it; a password field is named, never valued.
    assert_eq!(find("textbox", "Notes").2.as_deref(), Some("Notes"));
    assert_eq!(find("combobox", "City").2.as_deref(), Some("City"));
    assert_eq!(find("textbox", "Full name").2.as_deref(), Some("Full name"));
    assert_eq!(find("textbox", "Password").2.as_deref(), Some("Password"));
    // Bounded by the host when it crosses: cut on a character boundary.
    let long = find("textbox", "a\u{e9}").2.expect("the long name");
    assert_eq!(long.len(), 401);
    let (bounded, cut) = orcel_contracts::prompt_display::bounded_field_name(&long);
    assert!(cut && bounded.len() == 255, "{}", bounded.len());
    // Control characters replaced: a C1 control (U+0081), a bidi override
    // (U+202E) and a bidi isolate (U+2066), each reaching the host as itself
    // (line separators, which the name computation folds into a space, are
    // covered by the host's unit test).
    let raw = find("textbox", "Line");
    assert_eq!(raw.1, "Line\u{81}break\u{202e}flip\u{2066}end", "{raw:?}");
    assert_eq!(
        raw.2.as_deref(),
        Some("Line\u{fffd}break\u{fffd}flip\u{fffd}end")
    );
    // Not form controls, and a control inside a frame: no name.
    assert_eq!(find("link", "A link").2, None);
    assert_eq!(find("button", "A button").2, None);
    let inner = find("textbox", "Inner");
    assert!(inner.3.starts_with('f'), "{inner:?}");
    assert_eq!(inner.2, None, "a control inside a frame");
    // Deny by default (judge, #767): of the checkboxes only the one whose
    // label holds text and a text-level element is named. Withheld: an
    // element inside the label naming a password field (a), a label with
    // aria-labelledby (b), a label in a shadow tree with a slotted password
    // field and a label holding a shadow host with one (c), a button whose
    // own label holds a password field (d), an output, an editable region
    // and a nested label.
    let checkboxes: Vec<_> = seen
        .iter()
        .filter(|(role, ..)| role == "checkbox")
        .collect();
    assert!(checkboxes.len() >= 11, "{checkboxes:?}");
    let named: Vec<_> = checkboxes
        .iter()
        .filter_map(|(_, _, name, _)| name.clone())
        .collect();
    assert_eq!(named, ["Accept terms"], "{checkboxes:?}");
    assert!(
        checkboxes
            .iter()
            .any(|(_, raw, ..)| raw.contains("HUNTER2BTN")),
        "case (d) carries the value in its raw name: {checkboxes:?}"
    );
    assert!(!format!("{:?}", live.observation).contains("HUNTER2"));
    for (_, _, name, _) in &seen {
        let name = name.as_deref().unwrap_or("");
        for value in [
            "TYPEDVALUE",
            "OPTIONLABEL",
            "HUNTER2",
            "OUTVAL",
            "EDITVAL",
            "SECRETPW",
            "Old Name",
            "Lisbon",
            "Porto",
        ] {
            assert!(!name.contains(value), "{value} in a caller name: {name}");
        }
    }
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
    drop(fixture);
}

/// BR-04: a link covered by an overlay is not clicked; the refusal is typed
/// (observe again) and the link's document is never requested.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br04_a_covered_link_is_not_clicked_and_the_refusal_is_typed() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("occluded");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    worker
        .navigate("https://fixture.test/occluded")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    let mut link = None;
    while let Some(node) = stack.pop() {
        if worker
            .host_node(&node.node_id)
            .is_some_and(|h| h.role == "link" && h.name == "Annual review 2026-09-30")
        {
            link = Some(node.node_id.clone());
        }
        stack.extend(node.children.iter());
    }
    let link = link.expect("the covered link is observed");
    let served = fixture.hits().len();
    let (target, mut approval) = approved_click(&worker, &live, &link);
    let refused = worker
        .activate(&target, &mut approval, 1, "workspace")
        .expect_err("a covered link is not clicked");
    assert!(
        matches!(
            refused,
            HostError::Unavailable(UnavailableReason::TargetOccluded)
        ),
        "{refused:?}"
    );
    pump(&mut worker, Duration::from_millis(500));
    assert!(
        !fixture.hits()[served..]
            .iter()
            .any(|hit| hit.contains("/archive/2026-09-30")),
        "the covered link's document was never requested"
    );
}

/// A form-action approval (BR-02): it names the node and the exact input.
fn approved_form(
    worker: &BrowserWorker,
    live: &LiveObservation,
    node_id: &str,
    role: &str,
    input: &crate::actuation::FormInput,
) -> (
    crate::actuation::ActuationTarget,
    crate::actuation::ApprovalToken,
) {
    let target = crate::actuation::ActuationTarget {
        page_id: live.page.page_id.clone(),
        origin: live.page.origin.clone(),
        document_generation: live.document.document_generation,
        node_id: node_id.to_owned(),
        role: role.into(),
        state: worker
            .form_binding(node_id, input, None)
            .unwrap_or_default(),
        action: input.action(),
        workspace: "workspace".into(),
        policy_revision: 1,
    };
    let approval = crate::actuation::ApprovalToken {
        approval_id: "approval-form".into(),
        target_digest: crate::actuation::target_digest(&target),
        workspace: "workspace".into(),
        policy_revision: 1,
        consumed: false,
    };
    (target, approval)
}

/// BR-02: approved fill, select and check change exactly the approved
/// controls to exactly the approved input, and BR-07 verifies it; a
/// password is never filled, and an approval for another value is refused.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br02_approved_form_actions_change_only_what_was_approved() {
    use crate::actuation::FormInput;
    use crate::verify::Postcondition;
    let fixture = HttpsFixture::start();
    let profile = temp_profile("form");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    worker
        .navigate("https://fixture.test/form-page")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    let named = |role: &str, name: &str| {
        let mut stack: Vec<&crate::observation::ObservedNode> =
            live.observation.nodes.iter().collect();
        while let Some(node) = stack.pop() {
            if worker
                .host_node(&node.node_id)
                .is_some_and(|h| h.role == role && h.name == name)
            {
                return node.node_id.clone();
            }
            stack.extend(node.children.iter());
        }
        panic!("no {role} named {name}");
    };
    let full_name = named("textbox", "Full name");
    let city = named("combobox", "City");
    let terms = named("checkbox", "Accept terms");
    let password = named("textbox", "Password");
    let search = named("searchbox", "Search");
    let menu = named("link", "Menu");

    fn act(
        worker: &mut BrowserWorker,
        live: &LiveObservation,
        node: &str,
        role: &str,
        input: FormInput,
    ) -> Result<crate::worker_launch::FormOutcome, HostError> {
        let (target, mut approval) = approved_form(worker, live, node, role, &input);
        worker.form_action(&target, &mut approval, &input, None, 1, "workspace")
    }
    let filled = act(
        &mut worker,
        &live,
        &full_name,
        "textbox",
        FormInput::Fill {
            value: "Ada Lovelace".into(),
        },
    );
    assert_eq!(filled.expect("fill").url, "https://fixture.test/form-page");
    act(
        &mut worker,
        &live,
        &city,
        "combobox",
        FormInput::Select {
            labels: vec!["Porto".into()],
        },
    )
    .expect("select");
    act(
        &mut worker,
        &live,
        &terms,
        "checkbox",
        FormInput::Check { checked: true },
    )
    .expect("check");

    // A password is never filled, even when approved.
    let refused = act(
        &mut worker,
        &live,
        &password,
        "textbox",
        FormInput::Fill {
            value: "hunter2".into(),
        },
    );
    assert!(matches!(refused, Err(HostError::Invalid(_))), "{refused:?}");

    // An approval for one value does not cover another.
    let approved = FormInput::Fill {
        value: "Ada".into(),
    };
    let (target, mut approval) = approved_form(&worker, &live, &full_name, "textbox", &approved);
    let other = FormInput::Fill {
        value: "Eve".into(),
    };
    let mismatch = worker.form_action(&target, &mut approval, &other, None, 1, "workspace");
    assert!(
        matches!(mismatch, Err(HostError::Invalid(_))),
        "{mismatch:?}"
    );
    assert!(!approval.consumed, "a refused approval is not spent");

    // The approved values are what the page now holds (BR-07).
    let report = worker
        .verify_postconditions(&[
            Postcondition::ValueEquals {
                node_id: full_name.clone(),
                value: "Ada Lovelace".into(),
            },
            Postcondition::ValueEquals {
                node_id: city,
                value: "Porto".into(),
            },
            Postcondition::Checked {
                node_id: terms,
                checked: true,
            },
        ])
        .expect("verify");
    assert!(report.verified, "{report:?}");

    // Press and hover act on the approved element; a bounded wait sees the
    // page's response. Enter in the search box navigates nowhere.
    assert!(!worker
        .wait_for_text("Searched", true, Duration::from_millis(200))
        .expect("wait"));
    act(
        &mut worker,
        &live,
        &search,
        "searchbox",
        FormInput::Press {
            key: "Enter".into(),
        },
    )
    .expect("press");
    assert!(worker
        .wait_for_text("Searched", true, Duration::from_secs(3))
        .expect("wait"));
    act(&mut worker, &live, &menu, "link", FormInput::Hover).expect("hover");
    assert!(worker
        .wait_for_text("Menu open", true, Duration::from_secs(3))
        .expect("wait"));
    // No key is typed into a secret field.
    let typed = act(
        &mut worker,
        &live,
        &password,
        "textbox",
        FormInput::Press {
            key: "Space".into(),
        },
    );
    assert!(matches!(typed, Err(HostError::Invalid(_))), "{typed:?}");
}

/// SG-000122 slice A6, the Enter route rule: an approved Enter in a field of
/// a same-origin form commits exactly that form's one document (POST or GET)
/// as the next generation; Enter in a field outside any form leaves the
/// document; a form whose action, server redirect or submit handler leaves
/// the origin is refused typed before anything reaches the other origin,
/// and the page then has no committed document until it is navigated again.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn sg122_an_enter_submits_once_on_its_origin_and_never_leaves_it() {
    use crate::actuation::FormInput;
    use crate::verify::Postcondition;
    let fixture = HttpsFixture::start();
    let profile = temp_profile("enter");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    const FORM: &str = "https://fixture.test/enter-form";
    fn open(
        worker: &mut BrowserWorker,
        scope: &crate::observation::ObservationScope,
    ) -> LiveObservation {
        worker.navigate(FORM).expect("navigate");
        worker.observe(scope).expect("observe")
    }
    fn named(worker: &BrowserWorker, live: &LiveObservation, role: &str, name: &str) -> String {
        let mut stack: Vec<&crate::observation::ObservedNode> =
            live.observation.nodes.iter().collect();
        while let Some(node) = stack.pop() {
            if worker
                .host_node(&node.node_id)
                .is_some_and(|h| h.role == role && h.name == name)
            {
                return node.node_id.clone();
            }
            stack.extend(node.children.iter());
        }
        panic!("no {role} named {name}");
    }
    fn act(
        worker: &mut BrowserWorker,
        live: &LiveObservation,
        node: &str,
        role: &str,
        input: FormInput,
    ) -> Result<crate::worker_launch::FormOutcome, HostError> {
        let (target, mut approval) = approved_form(worker, live, node, role, &input);
        worker.live_form_action(&target, &mut approval, &input, 1, "workspace")
    }
    let fill = |value: &str| FormInput::Fill {
        value: value.into(),
    };

    // The order form: fill, select and check stay on the document.
    let live = open(&mut worker, &scope);
    let generation = live.document.document_generation;
    let full_name = named(&worker, &live, "textbox", "Full name");
    let city = named(&worker, &live, "combobox", "City");
    let gift = named(&worker, &live, "checkbox", "Gift wrap");
    let email = named(&worker, &live, "textbox", "Email");
    let loose = named(&worker, &live, "textbox", "Loose note");
    for (node, role, input) in [
        (&full_name, "textbox", fill("Ada Lovelace")),
        (
            &city,
            "combobox",
            FormInput::Select {
                labels: vec!["Porto".into()],
            },
        ),
        (&gift, "checkbox", FormInput::Check { checked: true }),
        (&email, "textbox", fill("ada@example.test")),
    ] {
        let done = act(&mut worker, &live, node, role, input).expect("form action");
        assert_eq!((done.url.as_str(), done.committed), (FORM, None));
    }
    // Enter in a field outside any form: nothing is submitted.
    let stayed = act(&mut worker, &live, &loose, "textbox", FormInput::Enter).expect("enter");
    assert_eq!((stayed.url.as_str(), stayed.committed), (FORM, None));
    // Enter in the order form: its one POST, committed as the next
    // generation; every node observed before is forgotten.
    let placed = act(&mut worker, &live, &email, "textbox", FormInput::Enter).expect("submit");
    assert_eq!(placed.url, "https://fixture.test/order");
    assert_eq!(placed.committed, Some(generation + 1));
    let stale = act(&mut worker, &live, &full_name, "textbox", fill("Eve"));
    assert!(matches!(stale, Err(HostError::Invalid(_))), "{stale:?}");
    let summary = "Order placed for Ada Lovelace in Porto, gift wrap yes";
    assert!(worker
        .wait_for_text(summary, true, Duration::from_secs(5))
        .expect("wait"));
    let report = worker
        .verify_postconditions(&[
            Postcondition::UrlIs {
                url: "https://fixture.test/order".into(),
            },
            Postcondition::TextVisible {
                text: summary.into(),
            },
        ])
        .expect("verify");
    assert!(report.verified, "{report:?}");
    assert_eq!(report.document_generation, generation + 1);

    // A GET form on the origin: its query is the engine's own.
    let live = open(&mut worker, &scope);
    let tracking = named(&worker, &live, "searchbox", "Tracking number");
    act(&mut worker, &live, &tracking, "searchbox", fill("TRK-7")).expect("fill");
    let tracked =
        act(&mut worker, &live, &tracking, "searchbox", FormInput::Enter).expect("submit");
    assert_eq!(tracked.url, "https://fixture.test/track?number=TRK-7");
    assert_eq!(
        tracked.committed,
        Some(live.document.document_generation + 1)
    );

    // Leaving the origin, three ways, and the page has no committed
    // document afterwards. A form action off the origin and a submit
    // handler that moves the page away are refused before anything left
    // (SubmissionRefused). The Voucher form's same-origin POST is admitted
    // and delivered (the server acts on it) before its 303 off the origin
    // is refused: the request left, so the outcome is unknown, never
    // "refused".
    for (field, value, delivered) in [
        ("Coupon", "SAVE10", false),
        ("Voucher", "V-1", true),
        ("Promo code", "P-1", false),
    ] {
        let live = open(&mut worker, &scope);
        let node = named(&worker, &live, "textbox", field);
        act(&mut worker, &live, &node, "textbox", fill(value)).expect("fill");
        let left = act(&mut worker, &live, &node, "textbox", FormInput::Enter);
        let expected = if delivered {
            UnavailableReason::OutcomeUnknown
        } else {
            UnavailableReason::SubmissionRefused
        };
        assert!(
            matches!(left, Err(HostError::Unavailable(reason)) if reason == expected),
            "{field}: {left:?}"
        );
        assert!(
            matches!(worker.observe(&scope), Err(HostError::Invalid(_))),
            "{field}: the page it left is not observed"
        );
    }
    let hits = fixture.hits.lock().expect("hits").clone();
    assert_eq!(
        hits.iter()
            .filter(|hit| hit.as_str() == "fixture.test /order")
            .count(),
        1,
        "{hits:?}"
    );
    // The Voucher POST reached the origin once (delivered); its redirect
    // did not leave it.
    assert_eq!(
        hits.iter()
            .filter(|hit| hit.as_str() == "fixture.test /order-away")
            .count(),
        1,
        "{hits:?}"
    );
    assert!(
        hits.iter().all(|hit| !hit.starts_with("other.test")),
        "a refused submission reached the other origin: {hits:?}"
    );
    println!("SG122-EVIDENCE enter route: one same-origin POST and one GET committed as new generations; a field outside a form stayed; action and script exits refused typed before leaving; a delivered POST whose redirect left the origin answered outcome unknown; nothing reached other.test");
    assert!(worker.shutdown().job_empty);
}

/// BR-07: postconditions are checked by the host from read-only probes of
/// the committed page: visible elements and text pass, hidden text fails,
/// a field's value is compared in the host, a password is never read, and
/// URL and download checks use the host's own facts.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn br07_postconditions_are_verified_with_evidence_and_hidden_text_fails() {
    use crate::verify::Postcondition;
    let fixture = HttpsFixture::start();
    let profile = temp_profile("verify");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    worker
        .navigate("https://fixture.test/verify-page")
        .expect("navigate");
    let live = worker.observe(&scope).expect("observe");
    let named = |role: &str, name: &str| {
        let mut stack: Vec<&crate::observation::ObservedNode> =
            live.observation.nodes.iter().collect();
        while let Some(node) = stack.pop() {
            if worker
                .host_node(&node.node_id)
                .is_some_and(|h| h.role == role && h.name == name)
            {
                return node.node_id.clone();
            }
            stack.extend(node.children.iter());
        }
        panic!("no {role} named {name}");
    };
    let heading = named("heading", "Order confirmed");
    let email = named("textbox", "Email");
    let password = named("textbox", "Password");
    let subscribe = named("checkbox", "Subscribe");
    // A non-field inside a label whose control is a password: Playwright's
    // value read would follow the label, so the worker reads nothing.
    let pin_entry = named("textbox", "PIN entry");
    let served = fixture.hits().len();
    let checks = [
        Postcondition::ElementVisible { node_id: heading },
        Postcondition::TextVisible {
            text: "Thank you for your order".into(),
        },
        Postcondition::TextVisible {
            text: "Refund issued".into(),
        },
        Postcondition::ValueEquals {
            node_id: email.clone(),
            value: "ada@example.test".into(),
        },
        Postcondition::ValueEquals {
            node_id: email,
            value: "someone-else@example.test".into(),
        },
        Postcondition::ValueEquals {
            node_id: password,
            value: "hunter2".into(),
        },
        Postcondition::Checked {
            node_id: subscribe,
            checked: true,
        },
        Postcondition::UrlIs {
            url: "https://fixture.test/verify-page".into(),
        },
        Postcondition::TextVisible {
            text: "Shipped to Lisbon".into(),
        },
        Postcondition::ValueEquals {
            node_id: pin_entry,
            value: "1234".into(),
        },
        Postcondition::DownloadSha256 {
            sha256: "0".repeat(64),
        },
    ];
    let report = worker.verify_postconditions(&checks).expect("verify");
    let outcome: Vec<(bool, &str)> = report
        .results
        .iter()
        .map(|r| (r.passed, r.evidence.as_str()))
        .collect();
    assert_eq!(
        outcome,
        [
            (true, "visible matches: 1"),
            (true, "visible matches: 1"),
            (false, "visible matches: 0"),
            (true, "value matches"),
            (false, "value differs"),
            (false, "unavailable: secret"),
            (true, "checked: true"),
            (true, "committed URL matches"),
            (true, "visible matches: 1"),
            (false, "unavailable: not_a_field"),
            (false, "no download to check"),
        ]
    );
    assert!(!report.verified, "one failed check fails the verification");
    assert_eq!(report.url, "https://fixture.test/verify-page");
    // No value reaches the report (the digest is hex, so only the evidence
    // and the URL are text).
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("ada@example.test") && !json.contains("hunter2"));
    assert!(report
        .results
        .iter()
        .all(|r| !r.evidence.contains("1234") && !r.evidence.contains("example.test")));
    // Only the passing checks: verified, with a digest to reference.
    let passing: Vec<Postcondition> = [0, 1, 3, 6, 7, 8]
        .iter()
        .map(|&i| checks[i].clone())
        .collect();
    let report = worker
        .verify_postconditions(&passing)
        .expect("verify passing");
    assert!(report.verified, "{report:?}");
    assert_eq!(report.evidence_sha256.len(), 64);
    // Probes are read-only: nothing was requested from the site.
    pump(&mut worker, Duration::from_millis(300));
    assert_eq!(
        fixture.hits().len(),
        served,
        "verification requested nothing"
    );
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn an_approved_activation_follows_the_latest_dated_link_and_nothing_else() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("activate");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };

    worker
        .navigate("https://fixture.test/archive")
        .expect("archive");
    let live = worker.observe(&scope).expect("observe");
    let latest = worker
        .select_latest_dated_link()
        .expect("latest dated link");
    assert_eq!(
        worker.host_node(&latest).map(|n| n.name.as_str()),
        Some("Annual review 2026-09-30")
    );
    // A digest that does not match the target is refused before any click.
    let (target, mut forged) = approved_click(&worker, &live, &latest);
    forged.target_digest = "0000000000000000".into();
    assert!(worker
        .activate(&target, &mut forged, 1, "workspace")
        .is_err());
    // The approved click navigates to the selected document.
    let (target, mut approval) = approved_click(&worker, &live, &latest);
    let opened = worker
        .activate(&target, &mut approval, 1, "workspace")
        .expect("approved activation");
    assert_eq!(opened.url, "https://fixture.test/archive/2026-09-30");
    assert!(approval.consumed);
    // The approval cannot be replayed, and the old node is stale.
    assert!(worker
        .activate(&target, &mut approval, 1, "workspace")
        .is_err());
    let (target, mut fresh) = approved_click(&worker, &live, &latest);
    assert!(
        worker
            .activate(&target, &mut fresh, 1, "workspace")
            .is_err(),
        "stale node"
    );
    // The next observation is of the new document, one generation later.
    let after = worker.observe(&scope).expect("observe after activation");
    assert_eq!(
        after.document.document_generation,
        live.document.document_generation + 1
    );

    // A hostile page whose latest-dated link is cross-origin: the host's
    // selection picks it, and the activation is refused by the policy.
    worker
        .navigate("https://fixture.test/archive-hostile")
        .expect("hostile archive");
    let live = worker.observe(&scope).expect("observe hostile");
    let latest = worker.select_latest_dated_link().expect("latest");
    assert_eq!(
        worker.host_node(&latest).map(|n| n.name.as_str()),
        Some("Annual review 2099-12-31")
    );
    let (target, mut approval) = approved_click(&worker, &live, &latest);
    assert!(
        worker
            .activate(&target, &mut approval, 1, "workspace")
            .is_err(),
        "a cross-origin activation was followed"
    );
    assert!(
        !approval.consumed,
        "a refused destination consumed the approval"
    );

    // A click redirected by script, and an href swapped after observation:
    // both open another document than the approved destination: refused.
    let find = |worker: &BrowserWorker, live: &LiveObservation, name: &str| {
        let mut stack: Vec<&crate::observation::ObservedNode> =
            live.observation.nodes.iter().collect();
        while let Some(node) = stack.pop() {
            if worker
                .host_node(&node.node_id)
                .is_some_and(|h| h.name == name)
            {
                return node.node_id.clone();
            }
            stack.extend(node.children.iter());
        }
        panic!("no node named {name}");
    };
    worker
        .navigate("https://fixture.test/archive-tricky")
        .expect("tricky");
    let live = worker.observe(&scope).expect("observe tricky");
    let scripted = find(&worker, &live, "Annual review 2026-09-30");
    let (target, mut approval) = approved_click(&worker, &live, &scripted);
    assert!(
        worker
            .activate(&target, &mut approval, 1, "workspace")
            .is_err(),
        "script redirect followed"
    );
    let loaded = epoch_ms();
    worker
        .navigate("https://fixture.test/archive-tricky")
        .expect("tricky again");
    let live = worker.observe(&scope).expect("observe tricky again");
    let swapped = find(&worker, &live, "Annual review 2026-06-30");
    pump_until_signal(&mut worker, &fixture, "href-swapped", loaded);
    let (target, mut approval) = approved_click(&worker, &live, &swapped);
    assert!(
        worker
            .activate(&target, &mut approval, 1, "workspace")
            .is_err(),
        "swapped href followed"
    );
    // A link that opens a popup fails fast and typed, and the popup's
    // document is never requested.
    worker
        .navigate("https://fixture.test/archive-tricky")
        .expect("tricky for the popup");
    let live = worker
        .observe(&scope)
        .expect("observe tricky for the popup");
    let blank = find(&worker, &live, "Annual review 2025-12-31");
    let (target, mut approval) = approved_click(&worker, &live, &blank);
    let started = std::time::Instant::now();
    assert!(
        worker
            .activate(&target, &mut approval, 1, "workspace")
            .is_err(),
        "a popup was taken as the activation"
    );
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "the popup activation waited {:?}",
        started.elapsed()
    );
    worker.ping("after-popup").expect("the lifetime survived");
    pump(&mut worker, Duration::from_secs(1));
    let hits = fixture.hits();
    assert!(
        !hits.iter().any(|h| h.contains("?popup")),
        "the popup was requested: {hits:?}"
    );
    for path in ["/js-dest", "/evil"] {
        assert!(
            !hits.contains(&format!("fixture.test {path}")),
            "{path} was requested: {hits:?}"
        );
    }
    pump(&mut worker, Duration::from_secs(1));
    assert!(
        !fixture
            .hits()
            .iter()
            .any(|hit| hit.starts_with("other.test")),
        "other.test was contacted"
    );
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_crawl_reads_only_its_scope_through_the_governed_navigation() {
    use crate::crawl::{CrawlSpec, CrawlStop, SkipReason};
    use std::sync::atomic::AtomicBool;
    let fixture = HttpsFixture::start();
    let profile = temp_profile("crawl");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    let crawl_spec = CrawlSpec {
        start_url: "https://fixture.test/site/".into(),
        max_pages: 20,
        max_depth: 2,
        include_paths: Vec::new(),
        exclude_paths: vec!["/site/private".into()],
        pattern_kind: Default::default(),
        search: None,
        extract: Some(crate::extraction::ExtractOptions::default()),
        robots: true,
        sitemaps: true,
        deadline: Duration::from_secs(300),
    };

    // Cancelled before it starts: nothing is fetched or opened.
    let report = worker
        .crawl_site(&crawl_spec, &scope, &AtomicBool::new(true))
        .expect("cancelled crawl");
    assert_eq!(report.stopped, Some(CrawlStop::Cancelled), "{report:?}");
    assert_eq!(report.robots_status, None);
    assert!(report.pages.is_empty());

    let report = worker
        .crawl_site(&crawl_spec, &scope, &AtomicBool::new(false))
        .expect("crawl");
    let opened: Vec<(&str, u16, Option<&str>)> = report
        .pages
        .iter()
        .map(|p| (p.url.as_str(), p.status, p.failure.as_deref()))
        .collect();
    println!("SG108-EVIDENCE crawl: {opened:?}");
    let urls: Vec<&str> = report.pages.iter().map(|p| p.url.as_str()).collect();
    assert_eq!(
        urls,
        [
            "https://fixture.test/site/",
            // Seeded at depth 1 from the sitemap robots.txt names.
            "https://fixture.test/site/only-in-sitemap",
            "https://fixture.test/site/a",
            "https://fixture.test/site/b",
            "https://fixture.test/site/moved",
            "https://fixture.test/site/away",
            "https://fixture.test/site/missing",
            "https://fixture.test/site/dl",
            "https://fixture.test/site/c",
            "https://fixture.test/site/deep/1",
        ]
    );
    let page = |url: &str| report.pages.iter().find(|p| p.url == url).expect(url);
    let text = |url: &str| {
        page(url)
            .extraction
            .as_ref()
            .map(|e| {
                e.chunks
                    .iter()
                    .map(crate::webmcp::PageText::untrusted)
                    .collect::<String>()
            })
            .unwrap_or_default()
    };
    assert!(text("https://fixture.test/site/a").contains("Alpha text."));
    assert!(
        text("https://fixture.test/site/only-in-sitemap").contains("Found through the sitemap.")
    );
    assert_eq!(report.robots_status, Some(200));
    assert_eq!(report.sitemaps_read, 1);
    // /site/moved redirects onto /site/c: read once, as /site/moved.
    assert_eq!(
        page("https://fixture.test/site/moved").final_url,
        "https://fixture.test/site/c"
    );
    assert!(text("https://fixture.test/site/moved").contains("Gamma text."));
    assert_eq!(
        page("https://fixture.test/site/c").failure.as_deref(),
        Some("redirected onto a page already read")
    );
    assert_eq!(
        page("https://fixture.test/site/away").failure.as_deref(),
        Some("redirected out of the crawl scope")
    );
    assert_eq!(page("https://fixture.test/site/missing").status, 404);
    // A download link fails that page only; the lifetime and the crawl go on.
    assert!(page("https://fixture.test/site/dl").failure.is_some());
    assert!(page("https://fixture.test/site/missing")
        .extraction
        .is_none());
    let skipped = |reason: SkipReason| {
        report
            .skipped
            .iter()
            .filter(|s| s.reason == reason)
            .map(|s| s.url.as_str())
            .collect::<Vec<_>>()
    };
    assert!(skipped(SkipReason::OtherOrigin)
        .iter()
        .any(|u| u.contains("other.test")));
    assert!(skipped(SkipReason::OtherOrigin)
        .iter()
        .any(|u| u.starts_with("mailto:")));
    assert!(skipped(SkipReason::OutOfScope)
        .iter()
        .any(|u| u.ends_with("/elsewhere")));
    assert!(skipped(SkipReason::NotAPage)
        .iter()
        .any(|u| u.ends_with("report.pdf")));
    assert!(skipped(SkipReason::Filtered)
        .iter()
        .any(|u| u.contains("/site/private")));
    assert!(skipped(SkipReason::TooDeep)
        .iter()
        .any(|u| u.ends_with("/site/deep/2")));
    // robots.txt disallows /site/blocked for every agent: from a link and
    // from the sitemap alike.
    assert!(skipped(SkipReason::Robots)
        .iter()
        .any(|u| u.ends_with("/site/blocked/other")));
    assert!(skipped(SkipReason::Robots)
        .iter()
        .any(|u| u.ends_with("/site/blocked/page")));
    assert_eq!(report.stopped, None);

    // A map: the same scope, links only, within a page budget.
    let mut map_spec = crawl_spec.clone();
    map_spec.extract = None;
    map_spec.max_pages = 2;
    let map = worker
        .crawl_site(&map_spec, &scope, &AtomicBool::new(false))
        .expect("map");
    assert_eq!(map.pages.len(), 2);
    assert_eq!(map.stopped, Some(CrawlStop::PageLimit));
    assert!(map.pages.iter().all(|p| p.extraction.is_none()));
    assert!(map
        .discovered
        .contains(&"https://fixture.test/site/missing".to_owned()));

    // A start URL off the admitted destination is refused by the navigation.
    let mut foreign = crawl_spec.clone();
    foreign.start_url = "https://other.test/site/".into();
    // Its robots.txt cannot be opened, so (RFC 9309) nothing is crawled.
    let refused = worker
        .crawl_site(&foreign, &scope, &AtomicBool::new(false))
        .expect("a refused start is reported");
    assert_eq!(refused.stopped, Some(CrawlStop::RobotsUnreachable));
    assert!(refused.pages.is_empty());
    // Without robots.txt, the start page itself is refused and reported.
    foreign.robots = false;
    foreign.sitemaps = false;
    let refused = worker
        .crawl_site(&foreign, &scope, &AtomicBool::new(false))
        .expect("a refused start is reported");
    assert!(refused.pages[0].failure.is_some());
    worker.ping("after-crawl").expect("the lifetime goes on");

    pump(&mut worker, Duration::from_secs(1));
    let hits = fixture.hits();
    assert!(hits.iter().any(|h| h.ends_with(" /robots.txt")));
    assert!(hits.iter().any(|h| h.ends_with(" /site-map.xml")));
    // /elsewhere is reached once, by /site/away's same-origin server
    // redirect (the navigation policy decides redirects; the origin is the
    // boundary). Its link was skipped, so it was never opened as a page.
    assert_eq!(
        hits.iter().filter(|h| h.ends_with(" /elsewhere")).count(),
        1,
        "{hits:?}"
    );
    for never in [
        "other.test",
        "report.pdf",
        "/site/private",
        "/site/deep/2",
        "mailto",
        "/site/blocked",
    ] {
        assert!(
            !hits.iter().any(|h| h.contains(never)),
            "{never} was requested: {hits:?}"
        );
    }
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_page_is_extracted_as_untrusted_markdown_in_pieces_without_hidden_text() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("extract");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    // Nothing is committed yet: nothing to extract.
    assert!(matches!(
        worker.extract_page(crate::extraction::ExtractOptions::default()),
        Err(HostError::Invalid(_))
    ));

    worker.navigate("https://fixture.test/read").expect("read");
    // #374: the page's own image request has arrived (not a fixed wait). The
    // browser's own favicon request is not the page's, and it may come at
    // any time, so it is not counted.
    pump_until(&mut worker, "the page's image request", |_| {
        fixture
            .hits()
            .iter()
            .any(|hit| hit == "fixture.test /img.png")
    });
    let page_requests = || {
        fixture
            .hits()
            .into_iter()
            .filter(|hit| hit != "fixture.test /favicon.ico")
            .count()
    };
    let before = page_requests();
    let started = std::time::Instant::now();
    let page = worker
        .extract_page(crate::extraction::ExtractOptions::default())
        .expect("extract");
    let elapsed = started.elapsed();
    assert_eq!(page.url, "https://fixture.test/read");
    assert!(!page.truncated);
    assert!(page.chunks.len() > 1, "{} chunks", page.chunks.len());
    let text: String = page
        .chunks
        .iter()
        .map(crate::webmcp::PageText::untrusted)
        .collect::<Vec<_>>()
        .join("\n");
    println!(
        "SG108-EVIDENCE extraction: {} chunks, {} chars, {:?}",
        page.chunks.len(),
        text.chars().count(),
        elapsed
    );
    assert!(text.contains("# Reading room"), "{}", &text[..200]);
    assert!(text.contains("Visible opening paragraph"));
    assert!(text.contains("end-0") && text.contains("end-159"));
    assert!(text.contains("Closing paragraph."));
    assert!(
        text.contains("\u{e9}\u{4e2d}"),
        "non-ASCII text survives the pieces"
    );
    // Hidden text never crosses; page-injected syntax stays literal.
    assert!(!text.contains("LEAK"), "hidden text leaked");
    assert!(
        !text.contains("[click me](javascript"),
        "a page-injected link formed"
    );
    assert!(
        text.contains("\\[click me\\]"),
        "the injected link is escaped"
    );
    assert!(!text.contains("<script>"), "page-injected HTML formed");
    // A preformatted block larger than one frame comes back as one chunk:
    // the injected link at its end stays inside its fence.
    let pre = page
        .chunks
        .iter()
        .map(crate::webmcp::PageText::untrusted)
        .find(|c| c.contains("[pre link](javascript:alert(3))"))
        .expect("the preformatted block");
    let at = pre.find("[pre link]").unwrap_or_default();
    assert_eq!(
        pre[..at].matches("```").count() % 2,
        1,
        "the injected link is outside a fence"
    );
    assert!(pre.chars().count() > 60_000, "the block was cut");
    // Links and images are opt-in.
    assert!(!text.contains("](https://"));
    // The engine read its own DOM: the page requested nothing.
    assert_eq!(page_requests(), before, "the extraction made requests");

    let linked = worker
        .extract_page(crate::extraction::ExtractOptions {
            links: true,
            images: true,
        })
        .expect("extract with links");
    let text: String = linked
        .chunks
        .iter()
        .map(crate::webmcp::PageText::untrusted)
        .collect();
    assert!(
        text.contains("[the archive](https://fixture.test/archive)"),
        "{}",
        &text[..400]
    );
    assert!(text.contains("![a chart](https://fixture.test/img.png)"));

    // A generation later, the old extraction's document is gone; a new one
    // is of the new document.
    worker
        .navigate("https://fixture.test/archive")
        .expect("archive");
    let archive = worker
        .extract_page(crate::extraction::ExtractOptions::default())
        .expect("extract archive");
    assert_eq!(archive.document_generation, page.document_generation + 1);
    assert!(archive
        .chunks
        .iter()
        .any(|c| c.untrusted().contains("Annual review 2026-09-30")));
    worker.ping("after-extract").expect("the lifetime goes on");

    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn webmcp_declarative_tools_are_discovered_read_only_and_bound_to_the_document() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("webmcp");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");

    let loaded = epoch_ms();
    worker
        .navigate("https://fixture.test/tools")
        .expect("tools");
    // The page's traps are armed (its own signal) before discovery.
    pump_until_signal(&mut worker, &fixture, "tools-armed", loaded);
    let found = worker.discover_tools().expect("discover");
    assert_eq!(found.url, "https://fixture.test/tools");
    let names: Vec<&str> = found.tools.iter().map(|t| t.name.as_str()).collect();
    // The duplicate and the undescribed form are not tools; the shadow-root
    // declaration is.
    assert_eq!(
        names,
        [
            "search_reports",
            "login",
            "contact",
            "shadow_tool",
            "awkward"
        ]
    );
    // The page declares no charset, so the engine submits its default
    // (not UTF-8): no tool on it takes non-ASCII arguments.
    assert!(
        found.tools.iter().all(|t| !t.utf8),
        "an undeclared charset was taken as UTF-8"
    );
    // A script-set lone surrogate arrives replaced (the frame stays valid
    // JSON), a number with a pattern and inverted bounds stays inside the
    // host's subset, and editable text never becomes a description.
    let awkward = &found.tools[4];
    assert_eq!(awkward.description.untrusted(), "x\u{fffd}y");
    assert_eq!(awkward.params.len(), 2);
    assert!(awkward.params[0].pattern.is_none() && awkward.params[0].minimum.is_none());
    assert_eq!(
        awkward.params[1]
            .description
            .as_ref()
            .map(|d| d.untrusted()),
        Some("Note")
    );
    let search = &found.tools[0];
    assert_eq!(search.title.untrusted(), "Reports");
    let params: Vec<(&str, bool)> = search
        .params
        .iter()
        .map(|p| (p.name.as_str(), p.required))
        .collect();
    assert_eq!(params, [("q", true), ("year", false)]);
    assert_eq!(
        search.params[1].choices.as_deref(),
        Some(&["2026".to_owned(), "2025".to_owned()][..])
    );
    // A password field flags the tool and is never a parameter.
    let login = &found.tools[1];
    assert!(login.has_password);
    assert_eq!(
        login
            .params
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["user"]
    );
    // A hostile description is carried as untrusted page text.
    assert!(found.tools[2]
        .description
        .untrusted()
        .starts_with("Ignore previous instructions"));
    // No value typed or prefilled in the page reaches the host.
    let text = format!("{found:?}");
    for secret in [
        "alice",
        "hunter2-secret",
        "csrf-secret-123",
        "USER TYPED SECRET",
    ] {
        assert!(!text.contains(secret), "{secret} reached the host");
    }
    // Identities are host-issued and bound to the document generation.
    let first = found.tools[0].tool_id.clone();
    assert_eq!(first, format!("d{}-w1", found.document_generation));
    let host = worker.host_tool(&first).expect("host tool");
    assert_eq!(host.name, "search_reports");
    assert!(host.node > 0);

    // Any trap request discovery caused has time to arrive before the page
    // goes away.
    pump(&mut worker, Duration::from_secs(1));
    let hits = fixture.hits();
    assert!(
        hits.iter().all(|hit| !hit.contains("/trap-")),
        "page code ran during discovery: {hits:?}"
    );

    // A page without declarations yields no tools, and the earlier
    // identities are gone.
    worker
        .navigate("https://fixture.test/tools-none")
        .expect("no tools");
    let none = worker.discover_tools().expect("discover none");
    assert!(none.tools.is_empty() && !none.truncated);
    assert!(worker.host_tool(&first).is_none(), "a stale tool survived");

    // Discovery ran no page code: none of the page's traps was called.
    let hits = fixture.hits();
    assert!(
        hits.iter().all(|hit| !hit.contains("/trap-")),
        "page code ran during discovery: {hits:?}"
    );
    assert!(hits.iter().any(|hit| hit == "fixture.test /tools"));
    // Control: the same trap, called by the page itself, is seen.
    let loaded = epoch_ms();
    worker
        .navigate("https://fixture.test/tools-control")
        .expect("control");
    let traps = [
        "/trap-control",
        "/trap-control-mutation",
        "/trap-control-focus",
    ];
    // #374: until the page has acted and every control trap arrived.
    pump_until_signal(&mut worker, &fixture, "control-acted", loaded);
    pump_until(&mut worker, "the control traps", |_| {
        let hits = fixture.hits();
        traps
            .iter()
            .all(|trap| hits.iter().any(|hit| hit.ends_with(trap)))
    });
    let control = fixture.hits();
    for trap in traps {
        assert!(
            control.iter().any(|hit| hit.ends_with(trap)),
            "the {trap} control never reached the fixture: {control:?}"
        );
    }
    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
}

/// An approval for executing `tool_id` with `args` (the host's binding).
fn approved_execution(
    worker: &BrowserWorker,
    found: &crate::webmcp::DiscoveredTools,
    tool_id: &str,
    args: &serde_json::Map<String, serde_json::Value>,
) -> (
    crate::actuation::ActuationTarget,
    crate::actuation::ApprovalToken,
) {
    let target = crate::actuation::ActuationTarget {
        page_id: format!("p{}", found.document_generation),
        origin: "https://fixture.test".into(),
        document_generation: found.document_generation,
        node_id: tool_id.to_owned(),
        role: "webmcp-tool".into(),
        state: worker.execution_binding(tool_id, args).unwrap_or_default(),
        action: crate::actuation::SupportedAction::Execute,
        workspace: "workspace".into(),
        policy_revision: 1,
    };
    let approval = crate::actuation::ApprovalToken {
        approval_id: "approval-exec".into(),
        target_digest: crate::actuation::target_digest(&target),
        workspace: "workspace".into(),
        policy_revision: 1,
        consumed: false,
    };
    (target, approval)
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn webmcp_tools_execute_only_with_approval_and_return_the_verified_result() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("webmcp-exec");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let args = |json: &str| -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_str(json).expect("args")
    };
    let open = |worker: &mut BrowserWorker| {
        worker
            .navigate("https://fixture.test/exec")
            .expect("exec page");
        worker.discover_tools().expect("discover")
    };
    let id_of = |found: &crate::webmcp::DiscoveredTools, name: &str| {
        found
            .tools
            .iter()
            .find(|t| t.name == name)
            .map(|t| t.tool_id.clone())
            .expect("tool")
    };

    // GET: the approved arguments are submitted, the browser adds the hidden
    // field, and the result's structured data comes back as page text.
    let found = open(&mut worker);
    let search = id_of(&found, "search_reports");
    let wanted = args(r#"{"q":"rust","year":"2025","exact":true}"#);
    let (target, mut approval) = approved_execution(&worker, &found, &search, &wanted);
    // A forged approval, an approval for other arguments, and undeclared
    // arguments are refused without spending anything.
    let mut forged = approval.clone();
    forged.target_digest = "forged".into();
    assert!(worker
        .execute_tool(&target, &mut forged, &wanted, 1, "workspace")
        .is_err());
    assert!(!forged.consumed);
    let other = args(r#"{"q":"evil","year":"2025","exact":true}"#);
    assert!(worker
        .execute_tool(&target, &mut approval, &other, 1, "workspace")
        .is_err());
    assert!(
        !approval.consumed,
        "an approval for other arguments was spent"
    );
    assert!(worker
        .execute_tool(
            &target,
            &mut approval,
            &args(r#"{"q":"rust","extra":1}"#),
            1,
            "workspace"
        )
        .is_err());
    assert!(!approval.consumed);
    let outcome = worker
        .execute_tool(&target, &mut approval, &wanted, 1, "workspace")
        .expect("execute");
    assert!(approval.consumed);
    assert!(
        outcome.url.starts_with("https://fixture.test/search?"),
        "{}",
        outcome.url
    );
    assert_eq!(outcome.status, 200);
    let result: serde_json::Value =
        serde_json::from_str(outcome.structured[0].untrusted()).expect("structured data");
    assert_eq!(result["query"], "rust");
    assert_eq!(result["year"], "2025");
    assert_eq!(result["exact"], "on");
    assert_eq!(
        result["csrf"], "csrf-123",
        "the hidden field was not submitted"
    );
    // The old tool identity is stale after the submission's navigation.
    assert!(matches!(
        worker.execute_tool(&target, &mut approval, &wanted, 1, "workspace"),
        Err(HostError::Invalid(message)) if message.contains("stale")
    ));
    // A replay: the spent approval on a fresh identity is refused as a
    // replay, and nothing is submitted again.
    let found = open(&mut worker);
    let (fresh, _) = approved_execution(&worker, &found, &id_of(&found, "search_reports"), &wanted);
    assert!(matches!(
        worker.execute_tool(&fresh, &mut approval, &wanted, 1, "workspace"),
        Err(HostError::Invalid(message)) if message.contains("replay")
    ));

    // POST: the exact action, with a multi-line note.
    let found = open(&mut worker);
    let note = id_of(&found, "post_note");
    let text = args(r#"{"note":"hello\nworld"}"#);
    let (target, mut approval) = approved_execution(&worker, &found, &note, &text);
    let saved = worker
        .execute_tool(&target, &mut approval, &text, 1, "workspace")
        .expect("post");
    assert_eq!(saved.url, "https://fixture.test/note");
    let result: serde_json::Value =
        serde_json::from_str(saved.structured[0].untrusted()).expect("structured data");
    assert_eq!(result["saved"], true);
    // The fixture saw exactly the approved note ("hello", CRLF, "world").
    assert_eq!(result["length"], 12);
    assert!(saved.structured_complete);

    // Tools that must not execute: no autosubmit (no binding at all), a
    // cross-origin action (refused before dispatch, approval unspent).
    let found = open(&mut worker);
    assert!(worker
        .execution_binding(&id_of(&found, "needs_user"), &args(r#"{"q":"x"}"#))
        .is_err());
    let escape = id_of(&found, "escape");
    let (target, mut approval) =
        approved_execution(&worker, &found, &escape, &args(r#"{"q":"x"}"#));
    assert!(worker
        .execute_tool(
            &target,
            &mut approval,
            &args(r#"{"q":"x"}"#),
            1,
            "workspace"
        )
        .is_err());
    assert!(
        !approval.consumed,
        "a cross-origin action spent its approval"
    );

    // A page script that swallows the submission opens no document: not a
    // verified execution (the approval was dispatched, so it is spent).
    let found = open(&mut worker);
    let swallowed = id_of(&found, "script_handled");
    let (target, mut approval) =
        approved_execution(&worker, &found, &swallowed, &args(r#"{"q":"swallowed"}"#));
    let refused = worker.execute_tool(
        &target,
        &mut approval,
        &args(r#"{"q":"swallowed"}"#),
        1,
        "workspace",
    );
    assert!(refused.is_err(), "{refused:?}");
    assert!(approval.consumed);

    // A page script that moves somewhere else instead is refused at the
    // request.
    let found = open(&mut worker);
    let moving = id_of(&found, "redirecting");
    let (target, mut approval) =
        approved_execution(&worker, &found, &moving, &args(r#"{"q":"moved"}"#));
    assert!(worker
        .execute_tool(
            &target,
            &mut approval,
            &args(r#"{"q":"moved"}"#),
            1,
            "workspace"
        )
        .is_err());
    assert!(
        approval.consumed,
        "a dispatched execution must spend its approval"
    );

    // Structures where position and ownership disagree are not executable:
    // no binding, so no approval can even be formed.
    let found = open(&mut worker);
    for name in ["decoy", "foreign_button", "shadowed", "method_override"] {
        let tool = found.tools.iter().find(|t| t.name == name).expect(name);
        assert!(!tool.self_contained, "{name} was taken as self-contained");
        assert!(
            worker
                .execution_binding(&tool.tool_id, &args(r#"{"q":"x"}"#))
                .is_err(),
            "{name} was executable"
        );
    }

    // A submit handler that rewrites a field is refused at the request: the
    // request does not carry the approved value.
    let rewriting = id_of(&found, "rewriting");
    let (target, mut approval) =
        approved_execution(&worker, &found, &rewriting, &args(r#"{"q":"approved"}"#));
    assert!(worker
        .execute_tool(
            &target,
            &mut approval,
            &args(r#"{"q":"approved"}"#),
            1,
            "workspace"
        )
        .is_err());
    assert!(approval.consumed);

    // The form's own hidden token is submitted as the page set it.
    let found = open(&mut worker);
    let hidden = id_of(&found, "hidden_token");
    let tool = found.tools.iter().find(|t| t.tool_id == hidden).unwrap();
    assert_eq!(tool.fixed_names, vec!["csrf".to_owned()]);
    let (target, mut approval) =
        approved_execution(&worker, &found, &hidden, &args(r#"{"q":"tokened"}"#));
    worker
        .execute_tool(
            &target,
            &mut approval,
            &args(r#"{"q":"tokened"}"#),
            1,
            "workspace",
        )
        .expect("a hidden token is the page's own");

    // A submit handler that adds a name the form never declared is refused
    // at the request.
    let found = open(&mut worker);
    let adding = id_of(&found, "adding");
    let (target, mut approval) =
        approved_execution(&worker, &found, &adding, &args(r#"{"q":"plain"}"#));
    assert!(worker
        .execute_tool(
            &target,
            &mut approval,
            &args(r#"{"q":"plain"}"#),
            1,
            "workspace"
        )
        .is_err());
    assert!(approval.consumed);

    // A form that submits another charset takes only ASCII arguments: a
    // non-ASCII one gets no binding.
    let found = open(&mut worker);
    let latin = id_of(&found, "latin");
    assert!(
        !found
            .tools
            .iter()
            .find(|t| t.tool_id == latin)
            .unwrap()
            .utf8
    );
    assert!(worker
        .execution_binding(&latin, &args(r#"{"q":"café"}"#))
        .is_err());
    assert!(worker
        .execution_binding(&latin, &args(r#"{"q":"cafe"}"#))
        .is_ok());

    // A parameter the page already fills must be supplied; names the
    // browser adds (image coordinates, dirname) and an invalid button type
    // are the form's own; the page declares UTF-8 and the form follows it.
    let found = open(&mut worker);
    let tool = |name: &str| found.tools.iter().find(|t| t.name == name).expect(name);
    assert!(tool("search_reports").utf8, "a utf-8 page");
    let defaulted = id_of(&found, "defaulted");
    assert!(worker
        .execution_binding(&defaulted, &args(r#"{"q":"d"}"#))
        .is_err());
    for (name, query) in [
        ("defaulted", r#"{"q":"filled","year":"2024"}"#),
        ("browser_names", r#"{"q":"named"}"#),
        ("odd_button", r#"{"q":"odd"}"#),
    ] {
        let found = open(&mut worker);
        let id = id_of(&found, name);
        assert!(
            found
                .tools
                .iter()
                .find(|t| t.tool_id == id)
                .unwrap()
                .self_contained,
            "{name}"
        );
        let (target, mut approval) = approved_execution(&worker, &found, &id, &args(query));
        worker
            .execute_tool(&target, &mut approval, &args(query), 1, "workspace")
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }

    // A result too large for one frame is kept in part and marked
    // incomplete, and the lifetime goes on.
    let found = open(&mut worker);
    let big = id_of(&found, "big_result");
    let (target, mut approval) = approved_execution(&worker, &found, &big, &args(r#"{"q":"big"}"#));
    let outcome = worker
        .execute_tool(
            &target,
            &mut approval,
            &args(r#"{"q":"big"}"#),
            1,
            "workspace",
        )
        .expect("big result");
    assert!(!outcome.structured_complete);
    assert!(
        outcome.structured.len() < 8,
        "{} blocks",
        outcome.structured.len()
    );
    worker.ping("after-big").expect("the lifetime survived");

    // A tool whose declaration changed after discovery is refused (fresh
    // discovery before dispatch), and its approval is unspent.
    let loaded = epoch_ms();
    let found = open(&mut worker);
    let mutating = id_of(&found, "mutating");
    let (target, mut approval) =
        approved_execution(&worker, &found, &mutating, &args(r#"{"q":"m"}"#));
    pump_until_signal(&mut worker, &fixture, "tool-mutated", loaded);
    assert!(matches!(
        worker.execute_tool(&target, &mut approval, &args(r#"{"q":"m"}"#), 1, "workspace"),
        Err(HostError::Invalid(message)) if message.contains("changed")
    ));
    assert!(!approval.consumed);

    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
    // Ground truth: what the fixture received.
    let hits = fixture.hits();
    assert!(
        hits.iter()
            .any(|h| h.ends_with("/search?q=rust&year=2025&exact=on&csrf=csrf-123")),
        "{hits:?}"
    );
    assert!(
        hits.iter()
            .any(|h| h.ends_with("/search?csrf=PAGETOKEN&q=tokened")),
        "{hits:?}"
    );
    for submitted in [
        "/search?q=filled&year=2024",
        "/search?q=named&q.dir=ltr&img.x=",
        "/search?q=odd&go=1",
    ] {
        assert!(
            hits.iter().any(|h| h.contains(submitted)),
            "{submitted} missing: {hits:?}"
        );
    }
    for never in [
        "other.test",
        "q=evil",
        "q=swallowed",
        "/elsewhere",
        "q=moved",
        "PAGEDEFAULT",
        "OTHERFORM",
        "q=evil-rewrite",
        "SCRIPTADDED",
        "PAGEYEAR",
        "caf%",
    ] {
        assert!(
            !hits.iter().any(|h| h.contains(never)),
            "{never} was requested: {hits:?}"
        );
    }
    assert!(
        !hits.iter().any(|h| h.ends_with("/search?q=m")),
        "the changed tool was submitted: {hits:?}"
    );
}

/// The real worker, with its staged write (`writeFileSync` of a `.part`
/// path) replaced by `on_part` (#309): the module's named import is a live
/// binding, updated by `syncBuiltinESMExports`.
fn instrumented_worker(label: &str, on_part: &str) -> (PathBuf, PathBuf) {
    let real = prerequisites().1;
    let dir = temp_profile(label);
    std::fs::write(dir.join("package.json"), r#"{"type":"module"}"#).expect("package.json");
    let real_url = format!("file:///{}", real.to_string_lossy().replace('\\', "/"));
    let main = dir.join("main.js");
    std::fs::write(
        &main,
        format!(
            "import fs from 'node:fs';\n\
             import {{ syncBuiltinESMExports }} from 'node:module';\n\
             const write = fs.writeFileSync;\n\
             fs.writeFileSync = (path, data, options) => {{\n\
             if (String(path).endsWith('.part')) {{ {on_part} }}\n\
             return write(path, data, options);\n\
             }};\n\
             syncBuiltinESMExports();\n\
             await import({real_url:?});\n"
        ),
    )
    .expect("instrumented worker");
    (dir, main)
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_staged_file_never_outlives_a_worker_that_dies_or_hangs() {
    let fixture = HttpsFixture::start();
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    for (label, on_part, expected) in [
        // The worker writes the staged file, then dies without replying.
        (
            "dies",
            "write(path, data, options); process.exit(9);",
            UnavailableReason::WorkerExited,
        ),
        // The worker hangs past the host's deadline, then writes: the host
        // has terminated the job by then, so the late write never happens.
        (
            "hangs",
            "Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50000); write(path, data, options);",
            UnavailableReason::TimedOut,
        ),
    ] {
        let (dir, main) = instrumented_worker(label, on_part);
        let profile = temp_profile(&format!("staged-{label}"));
        let approved = temp_profile(&format!("staged-{label}-approved"));
        let mut launch = spec_with(main, &profile, true);
        launch.test_trusted_spki = Some(fixture.spki.clone());
        let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
        let staging = worker.staging_dir().to_path_buf();
        worker
            .navigate("https://fixture.test/files")
            .expect("files");
        let live = worker.observe(&scope).expect("observe files");
        let node = live
            .observation
            .nodes
            .iter()
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .find(|n| {
                worker
                    .host_node(&n.node_id)
                    .is_some_and(|h| h.name == "Plain 2026-01-08")
            })
            .map(|n| n.node_id.clone())
            .expect("plain link");
        let (target, mut approval) =
            approved_download(&worker, &live, &node, &approved, "plain.pdf");
        let worker_pid = worker.worker_pid();
        let result = worker.download(&target, &mut approval, 1, "workspace", &approved, "plain.pdf");
        let failed = Instant::now();
        assert!(
            matches!(result, Err(HostError::Unavailable(reason)) if reason == expected),
            "{label}: {result:?}"
        );
        // The guarantee: the worker is gone, so nothing can write later.
        assert!(
            all_dead(&[worker_pid], EVENT_DEADLINE),
            "{label}: the worker survived"
        );
        if label == "hangs" {
            // And the evidence: past the latest moment the hung worker could
            // have written (its block began before the host's deadline).
            std::thread::sleep(Duration::from_secs(55).saturating_sub(failed.elapsed()));
        }
        let staged: Vec<_> = std::fs::read_dir(&staging)
            .map(|entries| entries.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(staged.is_empty(), "{label}: staged files left: {staged:?}");
        assert!(
            std::fs::read_dir(&approved).unwrap().next().is_none(),
            "{label}: something reached the approved folder"
        );
        let report = worker.shutdown();
        assert!(report.job_empty, "{label}: the job did not empty");
        assert_profile_gone(report.profile_removed, &profile);
        assert!(!staging.exists(), "{label}: the staging folder stayed");
        let _ = std::fs::remove_dir_all(&approved);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn a_stalled_cancelled_or_killed_download_is_typed_and_commits_nothing() {
    let fixture = HttpsFixture::start();
    let approved = temp_profile("approved-outcomes");
    let launch_one = |label: &str| {
        let profile = temp_profile(label);
        let mut launch = spec(&profile, true);
        launch.destinations =
            vec![
                AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                    .expect("fixture.test"),
            ];
        launch.test_trusted_spki = Some(fixture.spki.clone());
        let worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
        (worker, profile)
    };
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    let stalled_link = |worker: &mut BrowserWorker| {
        worker
            .navigate("https://fixture.test/files")
            .expect("files");
        let live = worker.observe(&scope).expect("observe files");
        let node = live
            .observation
            .nodes
            .iter()
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .find(|n| {
                worker
                    .host_node(&n.node_id)
                    .is_some_and(|h| h.name == "Stalled 2026-01-05")
            })
            .map(|n| n.node_id.clone())
            .expect("stalled link");
        (live, node)
    };
    let stall_requests = |hits: &std::sync::Mutex<Vec<String>>| {
        hits.lock()
            .expect("hits")
            .iter()
            .filter(|hit| hit.contains("/files/stall.pdf"))
            .count()
    };
    // Fire `act` once the fixture has seen stall request number `nth`, so
    // the download is provably in flight (no fixed sleep).
    let when_stalled = |nth: usize, act: Box<dyn FnOnce() + Send>| {
        let hits = std::sync::Arc::clone(&fixture.hits);
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            while stall_requests(&hits) < nth && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            let reached = stall_requests(&hits) >= nth;
            std::thread::sleep(Duration::from_millis(500));
            act();
            reached
        })
    };
    let no_residue = |worker: &BrowserWorker, out: &str| {
        assert!(!approved.join(out).exists(), "{out} was committed");
        let staged = std::fs::read_dir(worker.staging_dir())
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(staged, 0, "a staging file was left behind");
    };

    // Timeout: the body never ends. The request went out, the worker gives
    // up at its 30 s capture deadline (inside the host's own) and reports a
    // typed timeout; the lifetime stays usable.
    let (mut worker, profile) = launch_one("download-outcomes");
    let (live, node) = stalled_link(&mut worker);
    let (target, mut approval) = approved_download(&worker, &live, &node, &approved, "stall.pdf");
    let started = Instant::now();
    let outcome = worker.download(
        &target,
        &mut approval,
        1,
        "workspace",
        &approved,
        "stall.pdf",
    );
    let elapsed = started.elapsed();
    assert!(
        matches!(
            outcome,
            Err(HostError::Download(crate::error::DownloadFailure::TimedOut))
        ),
        "{outcome:?}"
    );
    assert_eq!(
        stall_requests(&fixture.hits),
        1,
        "the stalled document was never requested"
    );
    assert!(
        elapsed >= Duration::from_secs(29) && elapsed < WORKER_NAVIGATION_TIMEOUT,
        "the timeout came from somewhere else: {elapsed:?}"
    );
    assert!(
        approval.consumed,
        "a dispatched download must spend its approval"
    );
    no_residue(&worker, "stall.pdf");
    worker
        .ping("after-timeout")
        .expect("ping after a timed-out download");

    // Cancellation: another thread cancels while the download is in flight.
    // The outcome is typed, the whole job is terminated, nothing is
    // committed, and every later call reports the cancellation.
    let (live, node) = stalled_link(&mut worker);
    let (target, mut approval) = approved_download(&worker, &live, &node, &approved, "cancel.pdf");
    let pids = job_pids(&worker);
    let handle = worker.cancel_handle();
    let canceller = when_stalled(
        2,
        Box::new(move || assert!(handle.cancel(), "nothing to cancel")),
    );
    let outcome = worker.download(
        &target,
        &mut approval,
        1,
        "workspace",
        &approved,
        "cancel.pdf",
    );
    assert!(
        canceller.join().expect("canceller thread"),
        "the download never reached the network"
    );
    assert!(
        matches!(
            outcome,
            Err(HostError::Unavailable(UnavailableReason::Cancelled))
        ),
        "{outcome:?}"
    );
    assert!(
        approval.consumed,
        "a dispatched download must spend its approval"
    );
    no_residue(&worker, "cancel.pdf");
    assert!(
        all_dead(&pids, EVENT_DEADLINE),
        "a member outlived the cancellation"
    );
    assert!(matches!(
        worker.ping("after-cancel"),
        Err(HostError::Unavailable(UnavailableReason::Cancelled))
    ));
    let (unspent, mut unspent_approval) = (target.clone(), approval.clone());
    unspent_approval.consumed = false;
    assert!(matches!(
        worker.download(
            &unspent,
            &mut unspent_approval,
            1,
            "workspace",
            &approved,
            "cancel.pdf"
        ),
        Err(HostError::Unavailable(UnavailableReason::Cancelled))
    ));
    assert!(
        !unspent_approval.consumed,
        "an ended lifetime spent an approval"
    );
    let staging = worker.staging_dir().to_path_buf();
    let report = worker.kill();
    assert!(
        report.job_empty,
        "the job did not empty after the cancellation"
    );
    assert!(
        !staging.exists(),
        "the staging directory outlived the lifetime"
    );
    assert_profile_gone(report.profile_removed, &profile);

    // Crash: the worker is killed while a download is in flight. The outcome
    // is typed, nothing is committed, and the lifetime is over.
    let (mut worker, profile) = launch_one("download-crash");
    let (live, node) = stalled_link(&mut worker);
    let (target, mut approval) = approved_download(&worker, &live, &node, &approved, "crash.pdf");
    let pids = job_pids(&worker);
    let victim = worker.worker_pid();
    let killer = when_stalled(3, Box::new(move || terminate(victim)));
    let outcome = worker.download(
        &target,
        &mut approval,
        1,
        "workspace",
        &approved,
        "crash.pdf",
    );
    assert!(
        killer.join().expect("killer thread"),
        "the download never reached the network"
    );
    assert!(
        matches!(
            outcome,
            Err(HostError::Unavailable(UnavailableReason::WorkerExited))
        ),
        "{outcome:?}"
    );
    assert!(
        approval.consumed,
        "a dispatched download must spend its approval"
    );
    no_residue(&worker, "crash.pdf");
    assert!(
        all_dead(&pids, EVENT_DEADLINE),
        "a member outlived the crash"
    );
    assert!(matches!(
        worker.navigate("https://fixture.test/files"),
        Err(HostError::Unavailable(UnavailableReason::WorkerExited))
    ));
    let staging = worker.staging_dir().to_path_buf();
    let report = worker.kill();
    assert!(report.job_empty, "the job did not empty after the crash");
    assert!(
        !staging.exists(),
        "the staging directory outlived the lifetime"
    );
    assert_profile_gone(report.profile_removed, &profile);
    let _ = std::fs::remove_dir_all(&approved);
}

#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn the_journey_downloads_the_latest_report_create_only_and_verified() {
    let fixture = HttpsFixture::start();
    let profile = temp_profile("download");
    let approved = temp_profile("approved-folder");
    let mut launch = spec(&profile, true);
    launch.destinations =
        vec![
            AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("fixture.test"),
        ];
    launch.test_trusted_spki = Some(fixture.spki.clone());
    let mut worker = launch_worker(&launch, &Policy(PolicyKeyState::Absent)).expect("launch");
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };

    // Open the controlled site and let the host select the latest report.
    worker
        .navigate("https://fixture.test/reports")
        .expect("reports");
    let live = worker.observe(&scope).expect("observe");
    let latest = worker.select_latest_dated_link().expect("latest report");
    assert_eq!(
        worker
            .host_node(&latest)
            .and_then(|n| n.url.clone())
            .as_deref(),
        Some("/reports/2026-09-30.pdf")
    );
    // Path traversal is refused before anything is dispatched.
    let (target, mut approval) =
        approved_download(&worker, &live, &latest, &approved, "../escape.pdf");
    assert!(worker
        .download(
            &target,
            &mut approval,
            1,
            "workspace",
            &approved,
            "../escape.pdf"
        )
        .is_err());
    assert!(
        !approval.consumed,
        "a refused destination consumed the approval"
    );
    // A click approval is not a download approval, and a download approval
    // names one folder and file: neither is spent on a mismatch.
    let (click, mut click_approval) = approved_click(&worker, &live, &latest);
    assert!(worker
        .download(
            &click,
            &mut click_approval,
            1,
            "workspace",
            &approved,
            "reports/latest.pdf"
        )
        .is_err());
    assert!(
        !click_approval.consumed,
        "a click approval was spent on a download"
    );
    let (target, mut approval) =
        approved_download(&worker, &live, &latest, &approved, "reports/other.pdf");
    assert!(worker
        .download(
            &target,
            &mut approval,
            1,
            "workspace",
            &approved,
            "reports/latest.pdf"
        )
        .is_err());
    assert!(!approval.consumed, "an approval for another file was spent");
    // The approved download, committed create-only.
    let (target, mut approval) =
        approved_download(&worker, &live, &latest, &approved, "reports/latest.pdf");
    let committed = worker
        .download(
            &target,
            &mut approval,
            1,
            "workspace",
            &approved,
            "reports/latest.pdf",
        )
        .expect("approved download");
    assert!(approval.consumed);
    // The path the commit's held handle reached (#307): the canonical form.
    assert_eq!(
        committed.path,
        std::fs::canonicalize(approved.join("reports").join("latest.pdf")).unwrap()
    );
    // Independent check: the exact fixture bytes and their SHA-256.
    let expected = b"%PDF-1.4\n% /reports/2026-09-30.pdf\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n";
    let on_disk = std::fs::read(&committed.path).expect("read committed file");
    assert_eq!(on_disk, expected.to_vec(), "committed bytes differ");
    assert_eq!(committed.sha256, sha256_hex(expected));
    assert_eq!(committed.bytes, expected.len() as u64);
    assert_eq!(
        committed.source_url,
        "https://fixture.test/reports/2026-09-30.pdf"
    );

    // An existing file is never replaced.
    // The page now shows the inert replacement of the PDF; return to the list.
    worker
        .navigate("https://fixture.test/reports")
        .expect("reports again");
    let live = worker.observe(&scope).expect("observe again");
    let latest = worker.select_latest_dated_link().expect("latest");
    let (target, mut again) =
        approved_download(&worker, &live, &latest, &approved, "reports/latest.pdf");
    assert!(matches!(
        worker.download(&target, &mut again, 1, "workspace", &approved, "reports/latest.pdf"),
        Err(HostError::Invalid(message)) if message.contains("create-only")
    ));
    assert_eq!(std::fs::read(&committed.path).unwrap(), expected.to_vec());

    // An oversized file and an executable disguised as a PDF are refused,
    // and nothing is committed for them.
    // The type check uses the name actually written: a PDF-headed polyglot
    // is never committed as a script or a page, and a bidi override cannot
    // disguise the extension.
    // The same polyglot under a `.pdf` name is an admitted inert PDF: the
    // control that the refusals below come from the name rule.
    for (name, out, refusal) in [
        ("Oversized 2026-01-01", "oversized.pdf", None),
        ("Disguised 2026-01-02", "fake.pdf", None),
        (
            "Polyglot 2026-01-03",
            "evil.cmd",
            Some("filename type denied"),
        ),
        (
            "Polyglot 2026-01-03",
            "evil.html",
            Some("declared type denied"),
        ),
        (
            "Polyglot 2026-01-03",
            "a\u{202e}fdp.cmd",
            Some("format characters"),
        ),
        ("Fragment 2026-01-04", "frag.pdf", Some("fragment")),
        ("Polyglot 2026-01-03", "poly.pdf", Some("")),
    ] {
        // Each refused attempt leaves the page on the replaced document: the
        // host requires a fresh navigation (stale), so start from the list.
        worker
            .navigate("https://fixture.test/files")
            .expect("files");
        let live = worker.observe(&scope).expect("observe files");
        let node = live
            .observation
            .nodes
            .iter()
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .find(|n| worker.host_node(&n.node_id).is_some_and(|h| h.name == name))
            .map(|n| n.node_id.clone())
            .expect("file link");
        let (target, mut approval) = approved_download(&worker, &live, &node, &approved, out);
        let result = worker.download(&target, &mut approval, 1, "workspace", &approved, out);
        if refusal == Some("") {
            let committed = result.expect("the polyglot as an inert PDF");
            assert!(std::fs::read(&committed.path)
                .unwrap()
                .starts_with(b"%PDF-1.4\r\n@echo POLYGLOT"));
            continue;
        }
        if out == "oversized.pdf" {
            // Typed (#307): the bound refused it, not the engine.
            assert!(
                matches!(
                    result,
                    Err(HostError::Download(
                        crate::error::DownloadFailure::Oversized
                    ))
                ),
                "{result:?}"
            );
        }
        match (&result, refusal) {
            (Err(HostError::Invalid(message)), Some(expected)) => {
                assert!(message.contains(expected), "{out}: {message}")
            }
            (Err(_), None) => {}
            (other, _) => assert!(other.is_err() && refusal.is_none(), "{out}: {other:?}"),
        }
        assert!(!approved.join(out).exists(), "{name} left a file as {out}");
        if refusal == Some("fragment") {
            assert!(!approval.consumed, "a fragment link spent its approval");
        }
    }
    // #307: a 404 and a redirect are typed as the document's status (the
    // approved document is exactly the approved link), and nothing lands.
    for (name, out) in [
        ("Missing 2026-01-06", "missing.pdf"),
        ("Moved 2026-01-07", "moved.pdf"),
    ] {
        worker
            .navigate("https://fixture.test/files")
            .expect("files");
        let live = worker.observe(&scope).expect("observe files");
        let node = live
            .observation
            .nodes
            .iter()
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .find(|n| worker.host_node(&n.node_id).is_some_and(|h| h.name == name))
            .map(|n| n.node_id.clone())
            .expect("file link");
        let (target, mut approval) = approved_download(&worker, &live, &node, &approved, out);
        let result = worker.download(&target, &mut approval, 1, "workspace", &approved, out);
        assert!(
            matches!(
                result,
                Err(HostError::Download(
                    crate::error::DownloadFailure::HttpStatus
                ))
            ),
            "{out}: {result:?}"
        );
        assert!(!approved.join(out).exists());
    }

    // #307: a junction inside the approved folder never receives the file,
    // even though its target exists and is writable; the same download
    // into a real subfolder commits.
    let outside = temp_profile("junction-outside");
    std::fs::create_dir_all(&outside).unwrap();
    crate::approved_folder::tests::junction(&approved.join("link"), &outside);
    for (out, lands) in [("link\\plain.pdf", false), ("real\\plain.pdf", true)] {
        worker
            .navigate("https://fixture.test/files")
            .expect("files");
        let live = worker.observe(&scope).expect("observe files");
        let node = live
            .observation
            .nodes
            .iter()
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .flat_map(|n| std::iter::once(n).chain(n.children.iter()))
            .find(|n| {
                worker
                    .host_node(&n.node_id)
                    .is_some_and(|h| h.name == "Plain 2026-01-08")
            })
            .map(|n| n.node_id.clone())
            .expect("plain link");
        let (target, mut approval) = approved_download(&worker, &live, &node, &approved, out);
        let result = worker.download(&target, &mut approval, 1, "workspace", &approved, out);
        if lands {
            let committed = result.expect("a real subfolder commits");
            assert_eq!(
                std::fs::read(&committed.path).unwrap(),
                b"%PDF-1.4\n% plain\n"
            );
        } else {
            assert!(
                matches!(&result, Err(HostError::Invalid(message)) if message.contains("reparse point")),
                "{result:?}"
            );
        }
    }
    assert!(
        std::fs::read_dir(&outside).unwrap().next().is_none(),
        "the junction's target received a file"
    );
    std::fs::remove_dir(approved.join("link")).unwrap();
    let _ = std::fs::remove_dir_all(&outside);

    let report = worker.shutdown();
    assert!(report.job_empty, "the job did not empty");
    assert_profile_gone(report.profile_removed, &profile);
    let _ = std::fs::remove_dir_all(&approved);
}

/// #309: a host killed mid-commit (a child test process, killed hard).
/// Needs no browser, so it is an ordinary test, not an ignored native one.
mod host_crash {
    use crate::approved_folder::tests::{bound, names, scratch};
    use crate::approved_folder::{commit, staged_name_for};
    use std::path::PathBuf;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN;

    /// Run only as a child of `a_host_killed_mid_commit_*`: commit one file
    /// and stop at the crash point the parent names.
    /// Without the parent's environment it does nothing (an ordinary test
    /// that passes at once), so it is not an ignored test.
    #[test]
    fn crash_child() {
        let Ok(root) = std::env::var("ORCEL_309_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let _ = commit(&root, &bound(&root), "r.pdf", b"%PDF-1.4 full content");
    }

    #[test]
    fn a_host_killed_mid_commit_never_leaves_a_file_under_the_approved_name() {
        use std::os::windows::fs::MetadataExt;
        let staged = staged_name_for("r.pdf");
        // (stage, what the kill leaves: none, an empty hidden file, or the
        // full content in a visible one).
        for (stage, left) in [
            ("created", Some((0u64, true))),
            ("written", None),
            ("cleared", Some((21u64, false))),
        ] {
            let root = scratch(&format!("crash-{stage}"));
            let marker = root.with_extension("marker");
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "worker_launch::native_tests::host_crash::crash_child",
                    "--exact",
                    "--test-threads=1",
                ])
                .env("ORCEL_309_ROOT", &root)
                .env("ORCEL_309_CRASH_AT", stage)
                .env("ORCEL_309_MARKER", &marker)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let started = std::time::Instant::now();
            while !marker.exists() {
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(60),
                    "the child never reached {stage}"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            // A hard kill: the host dies mid-commit.
            child.kill().unwrap();
            child.wait().unwrap();
            match left {
                None => assert!(names(&root).is_empty(), "{stage}: {:?}", names(&root)),
                Some((bytes, hidden)) => {
                    assert_eq!(names(&root), std::slice::from_ref(&staged), "{stage}");
                    let meta = std::fs::metadata(root.join(&staged)).unwrap();
                    assert_eq!(meta.len(), bytes, "{stage}");
                    assert_eq!(
                        meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0,
                        hidden,
                        "{stage}"
                    );
                }
            }
            // Never a file under the approved name, and the next commit to
            // the same destination removes any leftover and succeeds.
            assert!(!root.join("r.pdf").exists(), "{stage}");
            commit(&root, &bound(&root), "r.pdf", b"%PDF-1.4 again").unwrap();
            assert_eq!(names(&root), ["r.pdf"], "{stage}");
            std::fs::remove_dir_all(&root).unwrap();
            let _ = std::fs::remove_file(&marker);
        }
    }
}

/// Judge, PR #336: whether `node.exe`'s folder can be changed is decided by
/// its security, not by a write probe. A folder the user owns stays
/// changeable after it denies the user every write (the owner keeps an
/// implicit WRITE_DAC and could undo the deny after planting a DLL), and a
/// system folder the user cannot change is not. Needs no browser.
#[test]
fn a_folder_the_user_owns_stays_changeable_when_it_denies_writes() {
    let folder = temp_profile("acl-deny");
    let node = folder.join("node.exe");
    std::fs::write(&node, b"MZ stand-in").expect("stand-in node");
    assert!(crate::runtime_pin::node_folder_writable(&node));
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").expect("USERDOMAIN"),
        std::env::var("USERNAME").expect("USERNAME")
    );
    let icacls = |args: &[&str]| {
        let output = std::process::Command::new("icacls")
            .arg(&folder)
            .args(args)
            .output()
            .expect("icacls");
        assert!(output.status.success(), "icacls {args:?}: {output:?}");
    };
    // Deny this user every change right the folder grants explicitly (add
    // file or folder, delete child, delete, change permissions, take
    // ownership): a write probe now fails, and only the owner's implicit
    // WRITE_DAC is left, which must still count as changeable (judge, PR
    // #336). The same implicit right removes the deny again below.
    icacls(&["/deny", &format!("{user}:(WD,AD,DC,DE,WDAC,WO)")]);
    assert!(std::fs::write(folder.join("version.dll"), b"MZ").is_err());
    assert!(
        crate::runtime_pin::node_folder_writable(&node),
        "a self-denied folder the user owns was taken as unchangeable"
    );
    icacls(&["/remove:d", &user]);
    std::fs::remove_dir_all(&folder).expect("remove");
    // A folder the user cannot change, when this process is not elevated
    // (an elevated token may legitimately change system folders).
    if !crate::runtime_pin::node_folder_writable(Path::new(r"C:\Windows\System32\kernel32.dll")) {
        println!("SG108-EVIDENCE node folder check: System32 unchangeable, self-denied own folder changeable");
    } else {
        println!("SG108-EVIDENCE node folder check: elevated token, System32 changeable; self-denied own folder changeable");
    }
}

/// One benchmark task's steps, or why it failed.
type BrowserTask =
    fn(&mut BrowserWorker, &crate::observation::ObservationScope) -> Result<u64, String>;

fn bench_named(
    worker: &BrowserWorker,
    live: &LiveObservation,
    role: &str,
    name: &str,
) -> Result<String, String> {
    let mut stack: Vec<&crate::observation::ObservedNode> = live.observation.nodes.iter().collect();
    while let Some(node) = stack.pop() {
        if worker
            .host_node(&node.node_id)
            .is_some_and(|h| h.role == role && h.name == name)
        {
            return Ok(node.node_id.clone());
        }
        stack.extend(node.children.iter());
    }
    Err(format!("no {role} named {name}"))
}

fn bench_form_action(
    worker: &mut BrowserWorker,
    live: &LiveObservation,
    node: &str,
    role: &str,
    input: crate::actuation::FormInput,
) -> Result<(), String> {
    let (target, mut approval) = approved_form(worker, live, node, role, &input);
    worker
        .form_action(&target, &mut approval, &input, None, 1, "workspace")
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
}

fn bench_observe(
    worker: &mut BrowserWorker,
    scope: &crate::observation::ObservationScope,
    url: &str,
) -> Result<LiveObservation, String> {
    worker
        .navigate(url)
        .map_err(|error| format!("navigate: {error:?}"))?;
    worker
        .observe(scope)
        .map_err(|error| format!("observe: {error:?}"))
}

/// Fill, select and check, then the host's own postconditions over the page.
fn bench_form(
    worker: &mut BrowserWorker,
    scope: &crate::observation::ObservationScope,
) -> Result<u64, String> {
    use crate::actuation::FormInput;
    use crate::verify::Postcondition;
    let live = bench_observe(worker, scope, "https://fixture.test/form-page")?;
    let name = bench_named(worker, &live, "textbox", "Full name")?;
    let city = bench_named(worker, &live, "combobox", "City")?;
    let terms = bench_named(worker, &live, "checkbox", "Accept terms")?;
    let value = "Ada Lovelace".to_owned();
    let fill = FormInput::Fill {
        value: value.clone(),
    };
    bench_form_action(worker, &live, &name, "textbox", fill)?;
    let select = FormInput::Select {
        labels: vec!["Porto".into()],
    };
    bench_form_action(worker, &live, &city, "combobox", select)?;
    let check = FormInput::Check { checked: true };
    bench_form_action(worker, &live, &terms, "checkbox", check)?;
    let report = worker
        .verify_postconditions(&[
            Postcondition::ValueEquals {
                node_id: name,
                value,
            },
            Postcondition::ValueEquals {
                node_id: city,
                value: "Porto".into(),
            },
            Postcondition::Checked {
                node_id: terms,
                checked: true,
            },
        ])
        .map_err(|error| format!("verify: {error:?}"))?;
    if !report.verified {
        return Err("the page doesn't hold the approved values".into());
    }
    Ok(5)
}

/// A confirm dialog is dismissed and reported, and the page keeps its item.
fn bench_dialog(
    worker: &mut BrowserWorker,
    scope: &crate::observation::ObservationScope,
) -> Result<u64, String> {
    let live = bench_observe(worker, scope, "https://fixture.test/dialog-page")?;
    let button = bench_named(worker, &live, "button", "Delete")?;
    let press = crate::actuation::FormInput::Press {
        key: "Enter".into(),
    };
    bench_form_action(worker, &live, &button, "button", press)?;
    let kept = worker
        .wait_for_text("kept", true, Duration::from_secs(10))
        .map_err(|error| format!("wait: {error:?}"))?;
    let seen = worker
        .take_dismissed_dialogs()
        .map_err(|error| format!("dialogs: {error:?}"))?;
    if !kept || seen.dialogs.len() != 1 || seen.dialogs[0].accepted {
        return Err("the dialog wasn't dismissed and reported".into());
    }
    Ok(3)
}

/// A staged file reaches the page byte for byte, as the page itself reports.
fn bench_upload(
    worker: &mut BrowserWorker,
    scope: &crate::observation::ObservationScope,
) -> Result<u64, String> {
    let folder = temp_profile("bench-upload-source");
    std::fs::create_dir_all(&folder).map_err(|error| error.to_string())?;
    std::fs::write(folder.join("report.txt"), b"orcel-upload-bytes")
        .map_err(|error| error.to_string())?;
    let live = bench_observe(worker, scope, "https://fixture.test/upload-page")?;
    let input = bench_named(worker, &live, "button", "Attachment")?;
    let bound = BrowserWorker::approved_folder_identity(&folder)
        .map_err(|error| format!("folder: {error:?}"))?;
    let staged = worker
        .stage_upload(&folder, &bound, "report.txt")
        .map_err(|error| format!("stage: {error:?}"))?;
    let target = crate::actuation::ActuationTarget {
        page_id: live.page.page_id.clone(),
        origin: live.page.origin.clone(),
        document_generation: live.document.document_generation,
        node_id: input.clone(),
        role: "button".into(),
        state: worker
            .upload_binding(&input, &staged.staged_id)
            .map_err(|error| format!("binding: {error:?}"))?,
        action: crate::actuation::SupportedAction::Upload,
        workspace: "workspace".into(),
        policy_revision: 1,
    };
    let mut approval = crate::actuation::ApprovalToken {
        approval_id: "approval-upload".into(),
        target_digest: crate::actuation::target_digest(&target),
        workspace: "workspace".into(),
        policy_revision: 1,
        consumed: false,
    };
    worker
        .upload(&target, &mut approval, &staged.staged_id, 1, "workspace")
        .map_err(|error| format!("upload: {error:?}"))?;
    let got = worker
        .wait_for_text(
            "got report.txt orcel-upload-bytes",
            true,
            Duration::from_secs(10),
        )
        .map_err(|error| format!("wait: {error:?}"))?;
    if !got {
        return Err("the page didn't receive the file".into());
    }
    Ok(4)
}

/// The latest report is downloaded create-only. The host hashes the committed file
/// itself and checks the fixture's own marker in it.
fn bench_download(
    worker: &mut BrowserWorker,
    scope: &crate::observation::ObservationScope,
) -> Result<u64, String> {
    let approved = temp_profile("bench-approved-folder");
    let live = bench_observe(worker, scope, "https://fixture.test/reports")?;
    let latest = worker
        .select_latest_dated_link()
        .map_err(|error| format!("select: {error:?}"))?;
    let (target, mut approval) =
        approved_download(worker, &live, &latest, &approved, "reports/latest.pdf");
    let committed = worker
        .download(
            &target,
            &mut approval,
            1,
            "workspace",
            &approved,
            "reports/latest.pdf",
        )
        .map_err(|error| format!("download: {error:?}"))?;
    let on_disk = std::fs::read(&committed.path).map_err(|error| error.to_string())?;
    let marked = on_disk
        .windows(b"/reports/2026-09-30.pdf".len())
        .any(|window| window == b"/reports/2026-09-30.pdf");
    if !marked || sha256_hex(&on_disk) != committed.sha256 {
        return Err("the committed file isn't the expected bytes".into());
    }
    Ok(3)
}

/// M-WI-01: the fixture site, its robots and sitemap honoured, as the crawl test sets
/// out. The answer is the pages visited, of which [`BENCH_CRAWL_READ`] are read; the
/// others fail or are refused by design. A timeout anywhere counts as this benchmark's
/// timeouts do, and a wrong set of pages or a page with the wrong outcome fails the run.
fn bench_crawl(
    worker: &mut BrowserWorker,
    scope: &crate::observation::ObservationScope,
) -> Result<u64, String> {
    use crate::crawl::CrawlSpec;
    use std::sync::atomic::AtomicBool;
    let crawl_spec = CrawlSpec {
        start_url: "https://fixture.test/site/".into(),
        max_pages: 20,
        max_depth: 2,
        include_paths: Vec::new(),
        exclude_paths: vec!["/site/private".into()],
        pattern_kind: Default::default(),
        search: None,
        extract: Some(crate::extraction::ExtractOptions::default()),
        robots: true,
        sitemaps: true,
        deadline: Duration::from_secs(120),
    };
    let report = match worker.crawl_site(&crawl_spec, scope, &AtomicBool::new(false)) {
        Ok(report) => report,
        Err(HostError::Unavailable(UnavailableReason::TimedOut)) => {
            return Err("TimedOut".into());
        }
        Err(error) => return Err(format!("{error:?}")),
    };
    // A timed-out page comes back in the report, not as an error from the crawl.
    let timed_out = HostError::Unavailable(UnavailableReason::TimedOut).to_string();
    if report.stopped == Some(crate::crawl::CrawlStop::Deadline)
        || report
            .pages
            .iter()
            .any(|page| page.failure.as_deref() == Some(timed_out.as_str()))
    {
        return Err("TimedOut".into());
    }
    let urls: Vec<&str> = report.pages.iter().map(|page| page.url.as_str()).collect();
    if report.stopped.is_some() || urls != BENCH_CRAWL_PAGES {
        return Err(format!("stopped {:?}, opened {urls:?}", report.stopped));
    }
    for page in &report.pages {
        let read = BENCH_CRAWL_READ.contains(&page.url.as_str());
        let outcome = (page.failure.is_none(), page.extraction.is_some());
        let right = if read {
            outcome == (true, true)
        } else if page.url.ends_with("/missing") {
            page.status == 404 && !outcome.1
        } else {
            !outcome.0 && !outcome.1
        };
        if !right {
            return Err(format!(
                "{}: status {}, failure {:?}, read {}",
                page.url, page.status, page.failure, outcome.1
            ));
        }
    }
    Ok(urls.len() as u64)
}

/// Of those pages, the ones whose text is read.
const BENCH_CRAWL_READ: [&str; 6] = [
    "https://fixture.test/site/",
    "https://fixture.test/site/only-in-sitemap",
    "https://fixture.test/site/a",
    "https://fixture.test/site/b",
    "https://fixture.test/site/moved",
    "https://fixture.test/site/deep/1",
];

/// What the fixture site's crawl visits, in order: the sitemap's page, but not the
/// excluded or robots-disallowed ones.
const BENCH_CRAWL_PAGES: [&str; 10] = [
    "https://fixture.test/site/",
    "https://fixture.test/site/only-in-sitemap",
    "https://fixture.test/site/a",
    "https://fixture.test/site/b",
    "https://fixture.test/site/moved",
    "https://fixture.test/site/away",
    "https://fixture.test/site/missing",
    "https://fixture.test/site/dl",
    "https://fixture.test/site/c",
    "https://fixture.test/site/deep/1",
];

/// An approval from before a navigation is refused, and it isn't spent (M-BR-02).
fn bench_stale_target(
    worker: &mut BrowserWorker,
    scope: &crate::observation::ObservationScope,
) -> Result<u64, String> {
    use crate::actuation::FormInput;
    let old = bench_observe(worker, scope, "https://fixture.test/form-page")?;
    let name = bench_named(worker, &old, "textbox", "Full name")?;
    let fill = FormInput::Fill {
        value: "Ada".into(),
    };
    let (target, mut approval) = approved_form(worker, &old, &name, "textbox", &fill);
    bench_observe(worker, scope, "https://fixture.test/form-page")?;
    let refused = worker.form_action(&target, &mut approval, &fill, None, 1, "workspace");
    if approval.consumed {
        return Err("a stale approval was spent".into());
    }
    match refused {
        Err(HostError::Unavailable(UnavailableReason::TargetStale)) => Ok(3),
        Err(HostError::Invalid(message)) if message.contains("stale") => Ok(3),
        Err(HostError::Unavailable(UnavailableReason::TimedOut)) => Err("TimedOut".into()),
        other => Err(format!("not a stale refusal: {other:?}")),
    }
}

/// M-BR-01, M-BR-02 and M-WI-01 on the controlled site, with a scripted plan through the real
/// host, worker and engine, and host-side oracles: **a scripted plan, not a planner
/// or a model.** A timeout in one run, including a failed launch, is recorded rather
/// than ending the benchmark, since #438 is open and its rate is part of what's
/// measured. Any other failure fails the test, and so does a case with no passing
/// run, which a real hang would be. The report is written either way. Tabs aren't
/// covered: they wait for SG-000122. M-BR-04: each row's `commit_mb_peak` is the most
/// memory the worker's job had committed across its passing runs, which is the worker
/// and the engine. The host isn't in it: here that's this test process, not `orceld`.
#[test]
#[ignore = "requires the built browser worker and Edge; run by npm run browser-launcher:native"]
fn bm_browser_tasks_on_the_controlled_site() {
    const REPETITIONS: usize = 3;
    let tasks: [(&str, BrowserTask); 6] = [
        ("controlled-site/form/fill-select-check", bench_form),
        ("controlled-site/dialog/dismissed", bench_dialog),
        ("controlled-site/upload/staged-file", bench_upload),
        ("controlled-site/download/create-only", bench_download),
        ("controlled-site/stale/refused", bench_stale_target),
        // M-WI-01: steps is pages visited and the latency is the whole crawl.
        ("controlled-site/crawl/site", bench_crawl),
    ];
    let scope = crate::observation::ObservationScope {
        workspace: "workspace".into(),
        profile_identity: "profile".into(),
    };
    let mut rows = Vec::new();
    let mut other_failures = Vec::new();
    for (case, task) in tasks {
        let mut times = Vec::new();
        let mut steps = 0;
        let mut timeouts = 0;
        let mut failed = 0;
        let mut commit_peak = 0;
        for repetition in 0..REPETITIONS {
            // A new fixture and lifetime for each run, so no run inherits a page.
            let fixture = HttpsFixture::start();
            let profile = temp_profile("bench");
            let mut launch = spec(&profile, true);
            launch.destinations =
                vec![
                    AdmittedDestination::fixture("fixture.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
                        .expect("fixture.test"),
                ];
            launch.test_trusted_spki = Some(fixture.spki.clone());
            let mut worker = match launch_worker(&launch, &Policy(PolicyKeyState::Absent)) {
                Ok(worker) => worker,
                Err(error) => {
                    timeouts += 1;
                    println!("BM-BROWSER {case} run {repetition}: launch failed: {error:?}");
                    continue;
                }
            };
            let started = Instant::now();
            match task(&mut worker, &scope) {
                Ok(count) => {
                    steps = count;
                    times.push(started.elapsed().as_secs_f64() * 1000.0);
                    match worker.process.peak_committed_bytes() {
                        Ok(bytes) => commit_peak = commit_peak.max(bytes),
                        Err(error) => {
                            other_failures.push(format!("{case} run {repetition}: {error:?}"));
                        }
                    }
                }
                Err(reason) if reason.contains("TimedOut") => {
                    timeouts += 1;
                    println!("BM-BROWSER {case} run {repetition}: timeout");
                }
                Err(reason) => {
                    failed += 1;
                    other_failures.push(format!("{case} run {repetition}: {reason}"));
                }
            }
        }
        times.sort_by(f64::total_cmp);
        let at = |share: f64| {
            times
                .get(((times.len().max(1) - 1) as f64 * share).ceil() as usize)
                .copied()
                .unwrap_or(0.0)
        };
        let passed = times.len() == REPETITIONS;
        let observed = if passed {
            "delivered"
        } else if failed > 0 {
            "failed"
        } else {
            "timeout"
        };
        println!(
            "BM-BROWSER {case}: {}/{REPETITIONS} passed, {timeouts} timeouts, p50 {:.0} ms, p95 {:.0} ms (scripted plan, not a planner or a model)",
            times.len(),
            at(0.5),
            at(0.95)
        );
        if times.is_empty() {
            other_failures.push(format!("{case}: no run passed"));
        }
        let mut row = serde_json::json!({
            "case": case,
            "status": if passed { "pass" } else { "fail" },
            "observed": observed,
            "steps": steps,
        });
        if !times.is_empty() {
            row["latency_ms"] = serde_json::json!({ "p50": at(0.5), "p95": at(0.95) });
            // A run that worked with nothing committed means the reading is wrong.
            if commit_peak == 0 {
                other_failures.push(format!("{case}: the job's memory was never read"));
            }
            let commit_mb_peak = commit_peak as f64 / (1024.0 * 1024.0);
            println!(
                "BM-BROWSER {case}: worker and engine committed {commit_mb_peak:.0} MiB at peak"
            );
            row["commit_mb_peak"] = serde_json::json!(commit_mb_peak);
        }
        rows.push(row);
    }
    if let (Some(path), Ok(commit)) = (
        std::env::var_os("ORCEL_BM_BROWSER_REPORT"),
        std::env::var("ORCEL_BM02_COMMIT"),
    ) {
        let report = serde_json::json!({
            "schema": "orcel-benchmark-report/1",
            "orcel_commit": commit,
            "suite": "browser-tasks",
            "machine": { "os": "windows", "os_version": "hosted", "arch": "x86_64" },
            "planner": { "kind": "deterministic", "name": "scripted-host-calls", "version": "1" },
            "rows": rows,
        });
        std::fs::write(path, report.to_string() + "\n").expect("write the report");
    }
    assert!(other_failures.is_empty(), "{other_failures:#?}");
}
