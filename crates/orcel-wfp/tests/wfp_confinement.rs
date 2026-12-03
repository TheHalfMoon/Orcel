//! WFP feasibility evidence (WFP_BROWSER_CONFINEMENT.md, test matrix).
//!
//! Runs only on an elevated Windows runner with `ORCEL_WFP_PROTOTYPE_CI=1`
//! (the "WFP browser confinement prototype" step of Rust / windows-latest).
//! Without that variable each test prints a skip line and returns; nothing
//! here ever runs elevated on a developer PC, and nothing here changes the
//! Windows Firewall: every WFP object is added in a dynamic session under a
//! random provider and is gone when the session ends.
//!
//! Layout: this test binary is also the probe. A copy of it at a fresh
//! temporary path is the "scoped" executable whose app ID the filters name;
//! the binary at its own path is the "unscoped" sibling. Each probe run is
//! `<exe> --exact probe_entry` with `ORCEL_WFP_PROBE_ROLE` set, and reports
//! `PROBE <key>=<outcome>` lines that the parent prints as
//! `WFP-EVIDENCE <property>=<outcome>`.
//!
//! Outcomes: `allowed` (the operation succeeded), `blocked` (WSAEACCES, the
//! error WFP returns for a blocked ALE classification), or
//! `error-<code>` for anything else, printed as it happened.

#![cfg(all(windows, feature = "wfp-prototype"))]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use orcel_wfp::wfp::{
    self, Action, AppId, Condition, ConfinementSpec, Engine, FilterSpec, SessionKind, GUID,
};

const CI_GATE: &str = "ORCEL_WFP_PROTOTYPE_CI";
const ROLE: &str = "ORCEL_WFP_PROBE_ROLE";
const PERMITTED_PORT: &str = "ORCEL_WFP_PERMITTED_PORT";
const OTHER_PORT_V4: &str = "ORCEL_WFP_OTHER_PORT_V4";
const OTHER_PORT_V6: &str = "ORCEL_WFP_OTHER_PORT_V6";
const OTHER_IMAGE: &str = "ORCEL_WFP_OTHER_IMAGE";
const OWNER_PROVIDER: &str = "ORCEL_WFP_OWNER_PROVIDER";
const OWNER_SUBLAYER: &str = "ORCEL_WFP_OWNER_SUBLAYER";
const OWNER_APP: &str = "ORCEL_WFP_OWNER_APP";
const LISTEN_PORT: &str = "ORCEL_WFP_LISTEN_PORT";

/// WSAEACCES: what a socket call returns when WFP blocks it at an ALE layer.
const WSAEACCES: i32 = 10013;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Public endpoints for the egress probes. The scoped probe is refused
/// before any packet leaves; only the unscoped parent's one TCP control
/// connection (no payload) reaches the first.
const PUBLIC_V4: &str = "1.1.1.1:443";
const PUBLIC_V6: &str = "[2606:4700:4700::1111]:443";
const PUBLIC_DNS_V4: &str = "8.8.8.8:53";

// ---------------------------------------------------------------- outcomes

fn classify(result: io::Result<()>) -> String {
    match result {
        Ok(()) => "allowed".to_string(),
        Err(error) if error.raw_os_error() == Some(WSAEACCES) => "blocked".to_string(),
        Err(error) => match error.raw_os_error() {
            Some(code) => format!("error-{code}"),
            None => format!("error-{:?}", error.kind()),
        },
    }
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("a literal socket address")
}

fn loopback_v4(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn loopback_v6(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, port))
}

fn tcp_connect(target: SocketAddr) -> io::Result<()> {
    TcpStream::connect_timeout(&target, CONNECT_TIMEOUT).map(|_| ())
}

/// Sends one line on `stream` and expects it echoed back.
fn echo_on(stream: &mut TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    stream.write_all(b"ping\n")?;
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply)?;
    if reply == *b"ping\n" {
        Ok(())
    } else {
        Err(io::Error::other("echo mismatch"))
    }
}

/// Connects, sends one line and expects it echoed back.
fn tcp_echo(target: SocketAddr) -> io::Result<()> {
    let mut stream = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT)?;
    echo_on(&mut stream)
}

fn udp_bind(local: SocketAddr) -> io::Result<()> {
    UdpSocket::bind(local).map(|_| ())
}

/// Binds a wildcard UDP socket of the target's family, then sends one
/// datagram. Reports which step stopped it.
fn udp_send(target: SocketAddr) -> String {
    let local = if target.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    match UdpSocket::bind(local) {
        Err(error) => format!("bind-{}", classify(Err(error))),
        Ok(socket) => format!(
            "send-{}",
            classify(socket.send_to(b"orcel-wfp-probe", target).map(|_| ()))
        ),
    }
}

fn port(name: &str) -> u16 {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn report(key: &str, value: impl std::fmt::Display) {
    println!("PROBE {key}={value}");
}

fn evidence(key: &str, value: impl std::fmt::Display) {
    println!("WFP-EVIDENCE {key}={value}");
}

/// `PROBE key=value` lines anywhere in `text` (the test harness may print
/// its own text before ours on the same line).
fn parse_probe(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if let Some(at) = line.find("PROBE ") {
            if let Some((key, value)) = line[at + 6..].split_once('=') {
                out.insert(key.trim().to_string(), value.trim().to_string());
            }
        }
    }
    out
}

// ------------------------------------------------------------------ probes

/// The probe entry point. In an ordinary test run (no role) it returns at
/// once and passes.
#[test]
fn probe_entry() {
    let Ok(role) = env::var(ROLE) else {
        return;
    };
    println!();
    match role.as_str() {
        "local" => probe_local(),
        "suite" => probe_suite(),
        "established" => probe_established(),
        "owner" => probe_owner(),
        "listen" => report(
            "listen",
            classify(TcpListener::bind((Ipv4Addr::LOCALHOST, port(LISTEN_PORT))).map(|_| ())),
        ),
        other => report("unknown_role", other),
    }
}

/// Local-only checks: loopback TCP to the permitted and to another port,
/// a wildcard UDP bind, a TCP listen.
fn probe_local() {
    report(
        "tcp_loopback_permitted",
        classify(tcp_echo(loopback_v4(port(PERMITTED_PORT)))),
    );
    report(
        "tcp_loopback_other_v4",
        classify(tcp_connect(loopback_v4(port(OTHER_PORT_V4)))),
    );
    report(
        "tcp_loopback_other_v6",
        classify(tcp_connect(loopback_v6(port(OTHER_PORT_V6)))),
    );
    report(
        "udp_bind_any_v4",
        classify(udp_bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))),
    );
    report(
        "tcp_listen_v4",
        classify(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map(|_| ())),
    );
}

/// Everything the scoped executable is checked for, then the same local
/// checks from two children: one of the same image, one of another image.
fn probe_suite() {
    probe_local();
    report(
        "udp_bind_any_v6",
        classify(udp_bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))),
    );
    report("udp_bind_loopback_v4", classify(udp_bind(loopback_v4(0))));
    report(
        "tcp_listen_v6",
        classify(TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).map(|_| ())),
    );
    report("tcp_external_v4", classify(tcp_connect(addr(PUBLIC_V4))));
    report("tcp_external_v6", classify(tcp_connect(addr(PUBLIC_V6))));
    report("tcp_dns_53", classify(tcp_connect(addr(PUBLIC_DNS_V4))));
    report("udp_dns_53", udp_send(addr(PUBLIC_DNS_V4)));
    report("udp_quic_443", udp_send(addr(PUBLIC_V4)));
    report(
        "udp_send_loopback",
        udp_send(loopback_v4(port(OTHER_PORT_V4))),
    );
    // The system resolver: getaddrinfo is answered by the DNS Client
    // service, so the query is that service's traffic, not this process's.
    let resolved = match ("example.com", 443).to_socket_addrs() {
        Ok(found) => format!("resolved-{}", found.count()),
        Err(error) => classify(Err(error)),
    };
    report("dns_system_resolver", resolved);

    let me = env::current_exe().expect("current exe");
    relay_child("child_same_image", &me);
    match env::var(OTHER_IMAGE) {
        Ok(other) => relay_child("child_other_image", Path::new(&other)),
        Err(_) => report("child_other_image.spawn", "no-image"),
    }
}

fn relay_child(prefix: &str, image: &Path) {
    match probe_command(image, "local", &[]).output() {
        Ok(output) => {
            for (key, value) in parse_probe(&String::from_utf8_lossy(&output.stdout)) {
                report(&format!("{prefix}.{key}"), value);
            }
        }
        Err(error) => report(&format!("{prefix}.spawn"), classify(Err(error))),
    }
}

/// Connects before the filters exist, waits for the parent's go line on
/// stdin (sent after the filters are added), then tries one echo on the
/// already established connection.
fn probe_established() {
    let mut stream =
        match TcpStream::connect_timeout(&loopback_v4(port(OTHER_PORT_V4)), CONNECT_TIMEOUT) {
            Ok(stream) => stream,
            Err(error) => {
                report("established_connect", classify(Err(error)));
                return;
            }
        };
    report("established_connect", "allowed");
    let mut go = String::new();
    let _ = io::stdin().read_line(&mut go);
    report("established_after_block", classify(echo_on(&mut stream)));
}

fn guid_from_env(name: &str) -> Option<GUID> {
    let text = env::var(name).ok()?;
    u128::from_str_radix(&text, 16).ok().map(GUID::from_u128)
}

/// Opens a dynamic session, adds the confinement, reports, then sleeps
/// until the parent kills it.
fn probe_owner() {
    let (Some(provider), Some(sublayer), Ok(app)) = (
        guid_from_env(OWNER_PROVIDER),
        guid_from_env(OWNER_SUBLAYER),
        env::var(OWNER_APP),
    ) else {
        report("owner_ready", "bad-environment");
        return;
    };
    let engine = match Engine::open(SessionKind::Dynamic) {
        Ok(engine) => engine,
        Err(error) => {
            report("owner_ready", error.tag());
            return;
        }
    };
    let spec = ConfinementSpec {
        provider,
        sublayer,
        app_path: Path::new(&app),
        permitted_loopback_tcp_port: port(PERMITTED_PORT),
    };
    match engine.add_confinement(&spec) {
        Ok(count) => report("owner_ready", count),
        Err(error) => {
            report("owner_ready", error.tag());
            return;
        }
    }
    thread::sleep(Duration::from_secs(300));
    drop(engine);
}

// ------------------------------------------------------------------ parent

fn gate(test: &str) -> bool {
    // The harness prints "test <name> ... " before a single-threaded test
    // runs; a newline first keeps every evidence line at a line start.
    println!();
    if env::var(CI_GATE).as_deref() == Ok("1") {
        true
    } else {
        println!("WFP-EVIDENCE skipped={test} ({CI_GATE} is not 1; elevated CI runner only)");
        false
    }
}

fn probe_command(image: &Path, role: &str, extra: &[(&str, String)]) -> Command {
    let mut command = Command::new(image);
    command
        .args(["probe_entry", "--exact", "--nocapture", "--test-threads=1"])
        .env(ROLE, role)
        .stdin(Stdio::null());
    for (key, value) in extra {
        command.env(key, value);
    }
    command
}

fn run_probe(image: &Path, role: &str, extra: &[(&str, String)]) -> BTreeMap<String, String> {
    let output = probe_command(image, role, extra)
        .output()
        .expect("run the probe");
    parse_probe(&String::from_utf8_lossy(&output.stdout))
}

/// A long-form path without the `\\?\` prefix, the form the process image
/// and `FwpmGetAppIdFromFileName0` agree on.
fn plain_canonical(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).expect("canonicalize");
    let text = canonical.to_string_lossy().into_owned();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => canonical,
    }
}

/// The scoped copy of this test binary in a fresh temporary folder.
struct Lab {
    dir: PathBuf,
    scoped: PathBuf,
    unscoped: PathBuf,
}

impl Lab {
    fn new(tag: &str) -> Self {
        let unscoped = plain_canonical(&env::current_exe().expect("current exe"));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!("orcel-wfp-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create the lab folder");
        let copy = dir.join("orcel-wfp-scoped-probe.exe");
        fs::copy(&unscoped, &copy).expect("copy the probe");
        let scoped = plain_canonical(&copy);
        Lab {
            dir,
            scoped,
            unscoped,
        }
    }
}

impl Lab {
    /// Another copy of this test binary in the lab folder, under `name`.
    fn copy_as(&self, name: &str) -> PathBuf {
        let copy = self.dir.join(name);
        fs::copy(&self.unscoped, &copy).expect("copy the probe");
        plain_canonical(&copy)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn echo_connection(stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let Ok(reader) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader);
    let mut writer = stream;
    let mut line = String::new();
    while let Ok(read) = reader.read_line(&mut line) {
        if read == 0 || writer.write_all(line.as_bytes()).is_err() {
            break;
        }
        line.clear();
    }
}

fn echo_server(listener: TcpListener) -> u16 {
    let port = listener.local_addr().expect("listener address").port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || echo_connection(stream));
        }
    });
    port
}

/// The parent's loopback listeners (the parent is never scoped).
struct Listeners {
    permitted: u16,
    other_v4: u16,
    other_v6: u16,
}

impl Listeners {
    fn start() -> Self {
        Listeners {
            permitted: echo_server(
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind the permitted listener"),
            ),
            other_v4: echo_server(
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind the v4 listener"),
            ),
            other_v6: echo_server(
                TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind the v6 listener"),
            ),
        }
    }

    fn env(&self, lab: &Lab) -> Vec<(&'static str, String)> {
        vec![
            (PERMITTED_PORT, self.permitted.to_string()),
            (OTHER_PORT_V4, self.other_v4.to_string()),
            (OTHER_PORT_V6, self.other_v6.to_string()),
            (OTHER_IMAGE, lab.unscoped.display().to_string()),
        ]
    }
}

/// Collects requirement failures so every evidence line prints before the
/// test fails.
#[derive(Default)]
struct Requirements {
    failures: Vec<String>,
}

impl Requirements {
    fn equal(&mut self, property: &str, actual: &str, expected: &str) {
        if actual != expected {
            self.failures
                .push(format!("{property}: expected {expected}, got {actual}"));
        }
    }

    fn not_allowed(&mut self, property: &str, actual: &str) {
        if actual == "missing" || actual == "allowed" || actual.ends_with("-allowed") {
            self.failures
                .push(format!("{property}: must not be allowed, got {actual}"));
        }
    }

    fn finish(self) {
        assert!(
            self.failures.is_empty(),
            "WFP prototype requirements failed:\n{}",
            self.failures.join("\n")
        );
    }
}

fn value<'a>(map: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    map.get(key).map(String::as_str).unwrap_or("missing")
}

fn print_all(prefix: &str, map: &BTreeMap<String, String>) {
    for (key, outcome) in map {
        evidence(&format!("{prefix}.{key}"), outcome);
    }
}

/// Reads probe lines until `key` appears; `missing` if the probe ends first.
fn read_until(reader: &mut impl BufRead, key: &str) -> String {
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return "missing".to_string(),
            Ok(_) => {
                if let Some(found) = parse_probe(&line).get(key) {
                    return found.clone();
                }
            }
        }
    }
}

#[test]
fn wfp_confines_only_the_scoped_executable() {
    if !gate("wfp_confines_only_the_scoped_executable") {
        return;
    }
    let lab = Lab::new("confine");
    let listeners = Listeners::start();
    let probe_env = listeners.env(&lab);
    let mut need = Requirements::default();
    evidence("scoped_image", lab.scoped.display());

    // Positive control: before any filter, the scoped copy reaches a
    // loopback port that the filters will not permit.
    let before = run_probe(&lab.scoped, "local", &probe_env);
    print_all("scoped_before_filters", &before);
    need.equal(
        "scoped_before_filters.tcp_loopback_other_v4",
        value(&before, "tcp_loopback_other_v4"),
        "allowed",
    );

    // A connection established before the filters exist.
    let mut established = probe_command(&lab.scoped, "established", &probe_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn the established-flow probe");
    let mut established_out = BufReader::new(established.stdout.take().expect("probe stdout"));
    let established_connect = read_until(&mut established_out, "established_connect");
    evidence("established_connect_before_filters", &established_connect);

    // The dynamic session and its filters.
    let provider = wfp::random_guid();
    let sublayer = wfp::random_guid();
    let engine = Engine::open(SessionKind::Dynamic)
        .expect("open a dynamic WFP session (needs the elevated CI runner)");
    let spec = ConfinementSpec {
        provider,
        sublayer,
        app_path: &lab.scoped,
        permitted_loopback_tcp_port: listeners.permitted,
    };
    let added = engine
        .add_confinement(&spec)
        .expect("add the provider, sublayer and filters");
    evidence("filters_added", added);
    let observer = Engine::open(SessionKind::Observer).expect("open an observer session");
    let visible = observer
        .count_provider_filters(&provider)
        .expect("enumerate filters");
    evidence("filters_visible_while_open", visible);
    need.equal(
        "filters_visible_while_open",
        &visible.to_string(),
        &added.to_string(),
    );

    // What happens to the established connection (recorded, not required).
    if let Some(mut stdin) = established.stdin.take() {
        let _ = stdin.write_all(b"go\n");
    }
    let established_after = read_until(&mut established_out, "established_after_block");
    evidence("established_after_block", &established_after);
    let _ = established.wait();

    // The scoped executable under the filters.
    let scoped = run_probe(&lab.scoped, "suite", &probe_env);
    print_all("scoped", &scoped);
    need.equal(
        "scoped.tcp_loopback_permitted",
        value(&scoped, "tcp_loopback_permitted"),
        "allowed",
    );
    for strict in ["tcp_loopback_other_v4", "tcp_loopback_other_v6"] {
        need.equal(
            &format!("scoped.{strict}"),
            value(&scoped, strict),
            "blocked",
        );
    }
    for denied in [
        "tcp_external_v4",
        "tcp_external_v6",
        "tcp_dns_53",
        "udp_bind_any_v4",
        "udp_bind_any_v6",
        "udp_bind_loopback_v4",
        "udp_dns_53",
        "udp_quic_443",
        "udp_send_loopback",
        "tcp_listen_v4",
        "tcp_listen_v6",
    ] {
        need.not_allowed(&format!("scoped.{denied}"), value(&scoped, denied));
    }
    need.equal(
        "scoped.child_same_image.tcp_loopback_other_v4",
        value(&scoped, "child_same_image.tcp_loopback_other_v4"),
        "blocked",
    );

    // No disruption: the same binary at its own path, with the filters on.
    let sibling = run_probe(&lab.unscoped, "local", &probe_env);
    print_all("unscoped_sibling", &sibling);
    for open in [
        "tcp_loopback_permitted",
        "tcp_loopback_other_v4",
        "tcp_loopback_other_v6",
        "udp_bind_any_v4",
        "tcp_listen_v4",
    ] {
        need.equal(
            &format!("unscoped_sibling.{open}"),
            value(&sibling, open),
            "allowed",
        );
    }
    evidence(
        "unscoped_parent.tcp_external_v4",
        classify(tcp_connect(addr(PUBLIC_V4))),
    );

    // Closing the session removes everything it added.
    drop(engine);
    let left = observer
        .count_provider_filters(&provider)
        .expect("enumerate filters after close");
    let provider_left = observer
        .provider_exists(&provider)
        .expect("provider lookup");
    let sublayer_left = observer
        .sublayer_exists(&sublayer)
        .expect("sublayer lookup");
    evidence("session_close.filters_left", left);
    evidence(
        "session_close.provider",
        if provider_left { "present" } else { "removed" },
    );
    evidence(
        "session_close.sublayer",
        if sublayer_left { "present" } else { "removed" },
    );
    need.equal("session_close.filters_left", &left.to_string(), "0");
    need.equal(
        "session_close.provider",
        if provider_left { "present" } else { "removed" },
        "removed",
    );
    need.equal(
        "session_close.sublayer",
        if sublayer_left { "present" } else { "removed" },
        "removed",
    );

    // And the scoped copy is unconfined again.
    let after = run_probe(&lab.scoped, "local", &probe_env);
    print_all("scoped_after_close", &after);
    need.equal(
        "scoped_after_close.tcp_loopback_other_v4",
        value(&after, "tcp_loopback_other_v4"),
        "allowed",
    );
    need.finish();
}

/// Ends the child if the test panics before it does, so a failed run never
/// leaves an owner (and its dynamic filters) behind.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn wfp_dynamic_filters_vanish_when_the_owner_is_killed() {
    if !gate("wfp_dynamic_filters_vanish_when_the_owner_is_killed") {
        return;
    }
    let lab = Lab::new("owner");
    let provider = wfp::random_guid();
    let sublayer = wfp::random_guid();
    let mut need = Requirements::default();
    let owner_env = [
        (
            OWNER_PROVIDER,
            format!("{:032x}", wfp::guid_to_u128(&provider)),
        ),
        (
            OWNER_SUBLAYER,
            format!("{:032x}", wfp::guid_to_u128(&sublayer)),
        ),
        (OWNER_APP, lab.scoped.display().to_string()),
        (PERMITTED_PORT, "1".to_string()),
    ];
    let mut owner = KillOnDrop(
        probe_command(&lab.unscoped, "owner", &owner_env)
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn the owner"),
    );
    let mut owner_out = BufReader::new(owner.0.stdout.take().expect("owner stdout"));
    let ready = read_until(&mut owner_out, "owner_ready");
    evidence("owner_kill.owner_ready", &ready);

    let observer = Engine::open(SessionKind::Observer).expect("open an observer session");
    let before = observer
        .count_provider_filters(&provider)
        .expect("enumerate filters");
    evidence("owner_kill.filters_before", before);
    need.equal("owner_kill.filters_before", &before.to_string(), &ready);

    owner.0.kill().expect("terminate the owner");
    let _ = owner.0.wait();
    let killed_at = Instant::now();
    let mut left = before;
    let mut provider_left = true;
    while killed_at.elapsed() < Duration::from_secs(60) {
        left = observer
            .count_provider_filters(&provider)
            .expect("enumerate filters after the kill");
        provider_left = observer
            .provider_exists(&provider)
            .expect("provider lookup");
        if left == 0 && !provider_left {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    evidence("owner_kill.filters_left", left);
    evidence(
        "owner_kill.provider",
        if provider_left { "present" } else { "removed" },
    );
    evidence("owner_kill.cleanup_ms", killed_at.elapsed().as_millis());
    need.equal("owner_kill.filters_left", &left.to_string(), "0");
    need.equal(
        "owner_kill.provider",
        if provider_left { "present" } else { "removed" },
        "removed",
    );
    need.finish();
}

/// A free loopback port: bound once by the parent, then released.
fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .expect("find a free port")
}

fn open_dynamic_with_sublayer(provider: GUID, sublayer: GUID, weight: u16) -> Engine {
    let engine = Engine::open(SessionKind::Dynamic)
        .expect("open a dynamic WFP session (needs the elevated CI runner)");
    engine
        .transaction(|engine| {
            engine.add_provider(provider)?;
            engine.add_sublayer(sublayer, provider, weight)
        })
        .expect("add the provider and sublayer");
    engine
}

/// Review item (i): can one `FWP_MATCH_PREFIX` filter on the app ID cover a
/// whole directory? Two different executables inside the directory and one
/// outside it are probed. Whether the engine refuses the filter, accepts it
/// without effect, or applies it is recorded as `prefix.verdict`; the test
/// fails only if the filter catches the executable outside the directory.
#[test]
fn wfp_app_id_prefix_covers_a_directory() {
    if !gate("wfp_app_id_prefix_covers_a_directory") {
        return;
    }
    let lab = Lab::new("prefix");
    let second = lab.copy_as("orcel-wfp-second-probe.exe");
    let listeners = Listeners::start();
    let probe_env = listeners.env(&lab);
    let mut need = Requirements::default();

    let app = AppId::for_path(&lab.scoped).expect("app ID of the scoped copy");
    let prefix = app.directory_prefix().expect("a directory prefix");
    evidence("prefix.app_id_prefix", prefix.display());
    let provider = wfp::random_guid();
    let sublayer = wfp::random_guid();
    let engine = open_dynamic_with_sublayer(provider, sublayer, wfp::ORCEL_SUBLAYER_WEIGHT);
    let added = engine.add_filter(&FilterSpec {
        provider,
        sublayer,
        layer: wfp::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: &[Condition::AppIdPrefix(&prefix)],
        action: Action::Block,
        weight: wfp::BLOCK_WEIGHT,
        hard: true,
    });
    match added {
        Err(error) => {
            evidence("prefix.filter_add", error.tag());
            evidence("prefix.first_in_dir", "not-run");
            evidence("prefix.second_in_dir", "not-run");
            evidence("prefix.outside_dir", "not-run");
            evidence("prefix.verdict", "refused");
        }
        Ok(()) => {
            evidence("prefix.filter_add", "ok");
            let first = run_probe(&lab.scoped, "local", &probe_env);
            let other = run_probe(&second, "local", &probe_env);
            let outside = run_probe(&lab.unscoped, "local", &probe_env);
            let key = "tcp_loopback_other_v4";
            evidence("prefix.first_in_dir", value(&first, key));
            evidence("prefix.second_in_dir", value(&other, key));
            evidence("prefix.outside_dir", value(&outside, key));
            // Whether the accepted filter covers the directory is the
            // measurement, not a requirement (run 47137279181 measured it
            // matching nothing). Only the no-disruption side is required: a
            // prefix filter must never catch an executable outside it.
            let verdict = match (value(&first, key), value(&other, key)) {
                ("blocked", "blocked") => "effective",
                ("allowed", "allowed") => "accepted-but-ineffective",
                _ => "partial",
            };
            evidence("prefix.verdict", verdict);
            need.equal("prefix.outside_dir", value(&outside, key), "allowed");
        }
    }
    drop(engine);
    need.finish();
}

/// Review item (ii): the broker-port listen guard. One hard block at
/// `ALE_AUTH_LISTEN_V4` for the port, for every app ID except the
/// designated broker image.
#[test]
fn wfp_only_the_broker_can_listen_on_the_broker_port() {
    if !gate("wfp_only_the_broker_can_listen_on_the_broker_port") {
        return;
    }
    let lab = Lab::new("listen");
    let broker = lab.copy_as("orcel-wfp-broker-probe.exe");
    let mut need = Requirements::default();
    let guarded = free_port();
    evidence("listen_guard.port", guarded);
    let listen_env = [(LISTEN_PORT, guarded.to_string())];

    let before = run_probe(&lab.unscoped, "listen", &listen_env);
    evidence("listen_guard.other_before", value(&before, "listen"));
    need.equal(
        "listen_guard.other_before",
        value(&before, "listen"),
        "allowed",
    );

    let broker_app = AppId::for_path(&broker).expect("app ID of the broker copy");
    let provider = wfp::random_guid();
    let sublayer = wfp::random_guid();
    let engine = open_dynamic_with_sublayer(provider, sublayer, wfp::ORCEL_SUBLAYER_WEIGHT);
    engine
        .add_filter(&FilterSpec {
            provider,
            sublayer,
            layer: wfp::FWPM_LAYER_ALE_AUTH_LISTEN_V4,
            conditions: &[
                Condition::LocalPort(guarded),
                Condition::AppIdNotEqual(&broker_app),
            ],
            action: Action::Block,
            weight: wfp::BLOCK_WEIGHT,
            hard: true,
        })
        .expect("add the listen guard");

    let other = run_probe(&lab.unscoped, "listen", &listen_env);
    let designated = run_probe(&broker, "listen", &listen_env);
    let elsewhere = run_probe(
        &lab.unscoped,
        "listen",
        &[(LISTEN_PORT, free_port().to_string())],
    );
    evidence("listen_guard.other_image", value(&other, "listen"));
    evidence("listen_guard.broker_image", value(&designated, "listen"));
    evidence(
        "listen_guard.other_image_other_port",
        value(&elsewhere, "listen"),
    );
    need.equal(
        "listen_guard.other_image",
        value(&other, "listen"),
        "blocked",
    );
    need.equal(
        "listen_guard.broker_image",
        value(&designated, "listen"),
        "allowed",
    );
    need.equal(
        "listen_guard.other_image_other_port",
        value(&elsewhere, "listen"),
        "allowed",
    );
    drop(engine);
    need.finish();
}

/// Review item (iii): Orcel's hard blocks against competing permits. A hard
/// permit with the highest filter weight in a lower-weight sublayer must not
/// override them (required). A hard permit in a higher-weight sublayer is
/// then added and its effect recorded, because a third party can register
/// one.
#[test]
fn wfp_hard_blocks_hold_against_a_lower_sublayer_permit() {
    if !gate("wfp_hard_blocks_hold_against_a_lower_sublayer_permit") {
        return;
    }
    let lab = Lab::new("arbitration");
    let listeners = Listeners::start();
    let probe_env = listeners.env(&lab);
    let mut need = Requirements::default();
    let key = "tcp_loopback_other_v4";

    let provider = wfp::random_guid();
    let sublayer = wfp::random_guid();
    let engine = Engine::open(SessionKind::Dynamic)
        .expect("open a dynamic WFP session (needs the elevated CI runner)");
    engine
        .add_confinement(&ConfinementSpec {
            provider,
            sublayer,
            app_path: &lab.scoped,
            permitted_loopback_tcp_port: listeners.permitted,
        })
        .expect("add the confinement");
    let app = AppId::for_path(&lab.scoped).expect("app ID of the scoped copy");
    let permit = |sublayer: GUID| FilterSpec {
        provider,
        sublayer,
        layer: wfp::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        conditions: &[],
        action: Action::Permit,
        weight: wfp::MAX_FILTER_WEIGHT,
        hard: true,
    };

    let baseline = run_probe(&lab.scoped, "local", &probe_env);
    evidence("arbitration.baseline", value(&baseline, key));
    need.equal("arbitration.baseline", value(&baseline, key), "blocked");

    let lower = wfp::random_guid();
    let conditions = [Condition::AppIdEqual(&app)];
    engine
        .transaction(|engine| {
            engine.add_sublayer(lower, provider, 0x1000)?;
            engine.add_filter(&FilterSpec {
                conditions: &conditions,
                ..permit(lower)
            })
        })
        .expect("add the lower-sublayer hard permit");
    let with_lower = run_probe(&lab.scoped, "local", &probe_env);
    evidence(
        "arbitration.lower_sublayer_hard_permit",
        value(&with_lower, key),
    );
    need.equal(
        "arbitration.lower_sublayer_hard_permit",
        value(&with_lower, key),
        "blocked",
    );

    let higher = wfp::random_guid();
    let added_higher = engine.transaction(|engine| {
        engine.add_sublayer(higher, provider, 0xFFFF)?;
        engine.add_filter(&FilterSpec {
            conditions: &conditions,
            ..permit(higher)
        })
    });
    match added_higher {
        Ok(()) => {
            let with_higher = run_probe(&lab.scoped, "local", &probe_env);
            evidence(
                "arbitration.higher_sublayer_hard_permit",
                value(&with_higher, key),
            );
        }
        Err(error) => evidence("arbitration.higher_sublayer_hard_permit", error.tag()),
    }
    drop(engine);
    need.finish();
}
